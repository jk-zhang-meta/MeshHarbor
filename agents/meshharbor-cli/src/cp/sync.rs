// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Unified copy/sync planner and executor across all directions:
//! Local->Remote, Remote->Local, Local->Local, Remote->Remote, and Stdin/Stdout (`-`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io::{ErrorKind, IsTerminal as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use futures::stream::{FuturesUnordered, StreamExt as _};
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::Mutex;

use super::args::{CpCliArgs, ProgressMode, StreamsSpec, is_constrained_host};
use super::endpoint::{
    Endpoint, has_glob_meta, parse_endpoint, remote_join, remote_parent_and_name,
    split_glob_prefix,
};
use super::filters::{FilterSet, expand_local_glob, is_already_compressed_path};
use super::journal::{
    DebouncedJournal, FileJobStatus, JOURNAL_SCHEMA_VERSION, JobDirection, JobJournalStore,
    JobPhase, JobPolicy, JobRecord, JournalEntry, generate_job_id, now_unix_ms,
};
use super::pipeline::{
    BandwidthLimiter, MULTISTREAM_EXTENT_BYTES, SharedCompressibilityBreaker,
    effective_pipeline_window, hash_remote_handle_pipelined, max_reorder_bytes,
    maybe_deflate_chunk_async, pop_next_pipelined_read_range, saves_at_least_five_percent,
};
use super::ledger::{patient_retry_backoff_ms, spawn_graceful_cancel_watcher};
use super::progress::{ProgressTracker, format_bytes};
use super::r2r::{R2rFileState, r2r_file_over_sessions};
use super::remote_ops::connect_sftp_with_retries;
use super::walker::{
    EntryKind, WalkOptions, expand_remote_glob, join_rel_local, system_time_to_unix_secs,
    walk_local_source, walk_remote_source,
};
use crate::cpcmd::{
    DownloadFileState, LocalLockGuard, MeshHarborSftpConnector, RETRY_BACKOFF_MS, SftpClient,
    SftpConnector, TransferAttemptErr, UploadFileState, classify_sftp,
    commit_local_atomic_with_opts, commit_remote_atomic, download_file_over_sessions_with_cancel,
    generate_run_id, hash_file_sha256, hash_remote_range, is_not_found_sftp_err,
    is_remote_parent_swap_safe, is_remote_private_dir, local_lock_path, local_stage_dir_path,
    open_extra_download_sessions, open_local_private_stage_dir_pinned, part_tag,
    private_remote_attrs, private_remote_dir_attrs, resolve_remote_parent_canon,
    safe_cleanup_remote_stage, upload_file_over_session_with_checkpoint,
    validate_remote_upload_leaf, validate_safe_basename,
};

#[derive(Debug, Clone, Copy)]
pub struct SyncPolicy {
    pub sync: bool,
    pub update: bool,
    pub checksum: bool,
    pub ignore_existing: bool,
    pub modify_window: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncAction {
    Create,
    Resume { offset: u64 },
    Update,
    Skip { reason: String },
    Delete,
}

impl SyncAction {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::Resume { .. } => "RESUME",
            Self::Update => "UPDATE",
            Self::Skip { .. } => "SKIP",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedOpView {
    pub action: &'static str,
    pub src: String,
    pub dst: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CpSummaryJson {
    pub job_id: Option<String>,
    pub files_transferred: usize,
    pub files_skipped: usize,
    pub files_deleted: usize,
    pub bytes_transferred: u64,
    pub resumed_bytes: u64,
    pub reconnects: usize,
    pub dry_run: bool,
}

/// Pure sync-action decision helper (unit-tested independently of SFTP/FS).
#[allow(clippy::too_many_arguments)]
pub fn decide_file_action(
    dst_exists: bool,
    dst_is_dir: bool,
    src_size: u64,
    src_mtime: Option<i64>,
    dst_size: Option<u64>,
    dst_mtime: Option<i64>,
    resumed_offset: Option<u64>,
    src_sha: Option<&str>,
    dst_sha: Option<&str>,
    policy: SyncPolicy,
) -> Result<SyncAction> {
    if dst_exists && dst_is_dir {
        bail!("cannot overwrite directory destination with a non-directory");
    }
    if !dst_exists {
        if let Some(off) = resumed_offset
            && off > 0
        {
            return Ok(SyncAction::Resume { offset: off });
        }
        return Ok(SyncAction::Create);
    }
    if policy.ignore_existing {
        return Ok(SyncAction::Skip {
            reason: "destination exists (--ignore-existing)".into(),
        });
    }
    if policy.update
        && let (Some(sm), Some(dm)) = (src_mtime, dst_mtime)
        && (dm as f64) > (sm as f64) + policy.modify_window
    {
        return Ok(SyncAction::Skip {
            reason: "destination is newer (-u)".into(),
        });
    }
    if policy.sync {
        if policy.checksum {
            if dst_size == Some(src_size)
                && let (Some(s_sha), Some(d_sha)) = (src_sha, dst_sha)
                && s_sha == d_sha
            {
                return Ok(SyncAction::Skip {
                    reason: "checksum unchanged (-c)".into(),
                });
            }
        } else if dst_size == Some(src_size)
            && let (Some(sm), Some(dm)) = (src_mtime, dst_mtime)
            && ((sm - dm).abs() as f64) <= policy.modify_window
        {
            return Ok(SyncAction::Skip {
                reason: "unchanged (size & mtime)".into(),
            });
        }
    }
    if let Some(off) = resumed_offset
        && off > 0
    {
        return Ok(SyncAction::Resume { offset: off });
    }
    Ok(SyncAction::Update)
}

pub fn unix_secs_to_system_time(secs: Option<i64>) -> Option<SystemTime> {
    let s = secs?;
    if s >= 0 {
        Some(UNIX_EPOCH + Duration::from_secs(s as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(s.unsigned_abs()))
    }
}

fn sync_policy_from_args(args: &CpCliArgs) -> SyncPolicy {
    SyncPolicy {
        sync: args.sync,
        update: args.update,
        checksum: args.checksum,
        ignore_existing: args.ignore_existing,
        modify_window: args.modify_window,
    }
}

fn walk_opts_from_args(args: &CpCliArgs) -> WalkOptions {
    WalkOptions {
        recursive: args.effective_recursive(),
        copy_links: args.copy_links,
        preserve_links: args.effective_links(),
        unsafe_links: args.unsafe_links,
        max_depth: args.depth,
    }
}

fn make_progress_tracker(args: &CpCliArgs, total_files: usize, total_bytes: u64) -> ProgressTracker {
    let mut mode = args.effective_progress();
    if args.json && mode == ProgressMode::Auto {
        mode = ProgressMode::None;
    }
    ProgressTracker::new(mode, total_files, total_bytes)
}

fn emit_summary(args: &CpCliArgs, summary: &CpSummaryJson) -> Result<()> {
    if args.json {
        println!("{}", serde_json::to_string_pretty(summary)?);
        return Ok(());
    }
    if !args.quiet && !summary.dry_run {
        let mut extra = Vec::new();
        if summary.files_skipped > 0 {
            extra.push(format!("{} skipped", summary.files_skipped));
        }
        if summary.files_deleted > 0 {
            extra.push(format!("{} deleted", summary.files_deleted));
        }
        if summary.resumed_bytes > 0 {
            extra.push(format!("resumed {}", format_bytes(summary.resumed_bytes)));
        }
        if summary.reconnects > 0 {
            extra.push(format!("{} reconnects", summary.reconnects));
        }
        let suffix = if extra.is_empty() {
            String::new()
        } else {
            format!(" ({})", extra.join(", "))
        };
        eprintln!(
            "done: {} files, {} ({} bytes){suffix}",
            summary.files_transferred,
            format_bytes(summary.bytes_transferred),
            summary.bytes_transferred
        );
    }
    Ok(())
}

/// Top-level entry point for copy, sync, stdio streaming, and `--resume`.
pub async fn run_copy_or_sync(args: &CpCliArgs) -> Result<i32> {
    if let Some(ref job_id) = args.resume {
        return run_resumed_job(args, job_id).await;
    }

    if args.paths.len() < 2 {
        bail!("expected <SRC>... <DST>");
    }
    let dst_raw = args.paths.last().unwrap();
    let src_raws = &args.paths[..args.paths.len() - 1];

    let dst_ep = parse_endpoint(dst_raw)?;
    let mut src_eps = Vec::with_capacity(src_raws.len());
    for raw in src_raws {
        src_eps.push(parse_endpoint(raw)?);
    }

    if src_eps.iter().any(|e| e.is_stdio()) || dst_ep.is_stdio() {
        return run_stdio_transfer(args, &src_eps, &dst_ep).await;
    }

    // Determine direction consistency across source operands.
    let any_remote_src = src_eps.iter().any(|e| e.is_remote());
    let all_remote_src = src_eps.iter().all(|e| e.is_remote());
    if any_remote_src && !all_remote_src {
        bail!("cannot mix local and remote sources in a single `mh cp` invocation");
    }

    if let Endpoint::Remote(ref src_first) = src_eps[0] {
        let src_device = src_first.device.clone();
        for ep in &src_eps {
            if let Endpoint::Remote(r) = ep
                && r.device != src_device
            {
                bail!(
                    "all remote sources in one copy must reside on the same device ({:?} vs {:?})",
                    src_device,
                    r.device
                );
            }
        }
        match &dst_ep {
            Endpoint::Local { .. } => run_remote_to_local(args, &src_eps, &dst_ep, None).await,
            Endpoint::Remote(dst_r) => {
                run_remote_to_remote(args, &src_eps, &dst_r.device, &dst_ep, None).await
            }
            Endpoint::Stdio => unreachable!(),
        }
    } else {
        match &dst_ep {
            Endpoint::Local { .. } => run_local_to_local(args, &src_eps, &dst_ep).await,
            Endpoint::Remote(dst_r) => {
                run_local_to_remote(args, &src_eps, &dst_r.device, &dst_ep, None).await
            }
            Endpoint::Stdio => unreachable!(),
        }
    }
}

pub(crate) fn prepare_resumed_job(
    args: &CpCliArgs,
    record: &JobRecord,
) -> Result<(CpCliArgs, Vec<Endpoint>, Endpoint)> {
    if (record.effective_schema_version() < JOURNAL_SCHEMA_VERSION || record.policy.is_none())
        && (record.delete || args.delete)
    {
        bail!(
            "refusing destructive --resume of legacy job {} (schema v{}): journal is missing persisted --exclude/--include/--max-delete safeguards",
            record.job_id,
            record.effective_schema_version()
        );
    }

    let mut effective = args.clone();
    if let Some(ref pol) = record.policy {
        if args.delete && !pol.delete {
            bail!(
                "cannot enable --delete on --resume for job {} (originally planned without --delete)",
                record.job_id
            );
        }
        effective.recursive = pol.recursive;
        effective.preserve = pol.preserve;
        effective.links = pol.links;
        effective.copy_links = pol.copy_links;
        effective.unsafe_links = pol.unsafe_links;
        effective.archive = false;
        effective.sync = pol.sync;
        effective.update = pol.update;
        effective.checksum = pol.checksum;
        effective.modify_window = pol.modify_window;
        effective.delete = pol.delete;
        effective.max_delete = match (pol.max_delete, args.max_delete) {
            (Some(p), Some(a)) => Some(p.min(a)),
            (Some(p), None) => Some(p),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        effective.ignore_existing = pol.ignore_existing;
        effective.exclude = pol.exclude.clone();
        effective.include = pol.include.clone();
        effective.literal = pol.literal;
        effective.depth = pol.depth;
        effective.compress = pol.compress;
        effective.verify = pol.verify;
        effective.bwlimit = args.bwlimit.clone().or_else(|| pol.bwlimit.clone());
    } else {
        effective.recursive = effective.recursive || record.recursive;
        effective.preserve = effective.preserve || record.preserve;
        effective.links = effective.links || record.links;
        effective.copy_links = effective.copy_links || record.copy_links;
        effective.sync = effective.sync || record.sync;
        effective.compress = effective.compress || record.compress;
        effective.verify = effective.verify || record.verify;
        effective.delete = false;
    }

    let dst_ep = parse_endpoint(&record.dst)?;
    let mut src_eps = Vec::with_capacity(record.sources.len());
    for s in &record.sources {
        src_eps.push(parse_endpoint(s)?);
    }
    if record.effective_schema_version() >= JOURNAL_SCHEMA_VERSION {
        if let Endpoint::Local { path, .. } = &dst_ep
            && !path.is_absolute()
        {
            bail!(
                "resumed job {} has non-absolute local destination {:?}",
                record.job_id,
                record.dst
            );
        }
        for ep in &src_eps {
            if let Endpoint::Local { path, .. } = ep
                && !path.is_absolute()
            {
                bail!(
                    "resumed job {} has non-absolute local source {}",
                    record.job_id,
                    path.display()
                );
            }
        }
    }
    Ok((effective, src_eps, dst_ep))
}

async fn run_resumed_job(args: &CpCliArgs, job_id: &str) -> Result<i32> {
    let store = JobJournalStore::open_default()?;
    let record = store.load(job_id)?;
    if record.is_complete() {
        if !args.quiet {
            eprintln!("cp job {job_id} is already complete ({} files)", record.entries.len());
        }
        return Ok(0);
    }

    let (effective, src_eps, dst_ep) = prepare_resumed_job(args, &record)?;

    match record.direction {
        JobDirection::Upload => {
            let dst_dev = record
                .dst_device
                .clone()
                .or_else(|| dst_ep.as_remote().map(|r| r.device.clone()))
                .ok_or_else(|| anyhow!("job journal missing destination device"))?;
            run_local_to_remote(&effective, &src_eps, &dst_dev, &dst_ep, Some(record)).await
        }
        JobDirection::Download => {
            run_remote_to_local(&effective, &src_eps, &dst_ep, Some(record)).await
        }
        JobDirection::LocalToLocal => run_local_to_local(&effective, &src_eps, &dst_ep).await,
        JobDirection::RemoteToRemote => {
            let dst_dev = record
                .dst_device
                .clone()
                .or_else(|| dst_ep.as_remote().map(|r| r.device.clone()))
                .ok_or_else(|| anyhow!("job journal missing destination device"))?;
            run_remote_to_remote(&effective, &src_eps, &dst_dev, &dst_ep, Some(record)).await
        }
    }
}

fn note_remote_user_if_custom(user: Option<&str>, quiet: bool) {
    if let Some(u) = user
        && u != "meshharbor"
        && !quiet
    {
        eprintln!(
            "note: MeshHarbor uses the target device's configured SSH policy account (ignoring explicit user {u:?})"
        );
    }
}

/// Stdin/Stdout streaming (`-`).
async fn run_stdio_transfer(
    args: &CpCliArgs,
    srcs: &[Endpoint],
    dst: &Endpoint,
) -> Result<i32> {
    if srcs.len() != 1 {
        bail!("stdin/stdout `-` supports a single source and single destination");
    }
    let src = &srcs[0];
    if src.is_stdio() && dst.is_stdio() {
        bail!("cannot copy `-` to `-`");
    }
    if args.effective_recursive() {
        bail!("stdin/stdout `-` cannot be used with recursive directory copy");
    }
    let bw = args.bwlimit_bytes_per_sec()?.map(|r| Arc::new(BandwidthLimiter::new(r)));

    match (src, dst) {
        (Endpoint::Stdio, Endpoint::Remote(rem)) => {
            note_remote_user_if_custom(rem.user.as_deref(), args.quiet);
            let mut connector =
                MeshHarborSftpConnector::new(rem.device.clone(), args.session_secs);
            let mut stdin = tokio::io::stdin();
            run_stdio_remote_upload_with_connector(args, &mut connector, rem, bw, &mut stdin).await
        }
        (Endpoint::Remote(rem), Endpoint::Stdio) => {
            note_remote_user_if_custom(rem.user.as_deref(), args.quiet);
            let mut connector =
                MeshHarborSftpConnector::new(rem.device.clone(), args.session_secs);
            let mut stdout = tokio::io::stdout();
            run_stdio_remote_download_with_connector(args, &mut connector, rem, bw, &mut stdout)
                .await
        }
        (Endpoint::Stdio, Endpoint::Local { path, .. }) => {
            let mut stdin = tokio::io::stdin();
            run_stdio_local_upload(args, path, dst.has_trailing_sep(), bw, &mut stdin).await
        }
        (Endpoint::Local { path, .. }, Endpoint::Stdio) => {
            let mut stdout = tokio::io::stdout();
            run_stdio_local_download(args, path, bw, &mut stdout).await
        }
        _ => unreachable!(),
    }
}

async fn run_stdio_remote_upload_with_connector<C: SftpConnector, R: AsyncRead + Unpin>(
    args: &CpCliArgs,
    connector: &mut C,
    rem: &super::endpoint::RemoteEndpoint,
    bw: Option<Arc<BandwidthLimiter>>,
    reader: &mut R,
) -> Result<i32> {
    if rem.path.is_empty() || rem.path == "/" || rem.raw_path.ends_with('/') {
        bail!("cannot stream stdin `-` into a directory without a destination filename");
    }
    let conn = connect_sftp_with_retries(connector, args.max_retries, args.quiet).await?;
    let dst_lstat = match conn.sftp.lstat(&rem.path).await {
        Ok(m) => Some(m),
        Err(ref e) if is_not_found_sftp_err(e) => None,
        Err(e) => {
            let _ = conn.sftp.close_session();
            return Err(anyhow!(e)).with_context(|| format!("lstat remote destination {:?}", rem.path));
        }
    };
    if let Some(ref lm) = dst_lstat {
        let is_dir = if lm.is_symlink() {
            conn.sftp.stat(&rem.path).await.is_ok_and(|sm| sm.is_dir())
        } else {
            lm.is_dir()
        };
        if is_dir {
            let _ = conn.sftp.close_session();
            bail!("remote destination {:?} is a directory", rem.path);
        }
    }
    let dst_exists = dst_lstat.is_some();

    if args.ignore_existing && dst_exists {
        let _ = conn.sftp.close_session();
        if args.dry_run {
            format_and_print_dry_run(
                &[PlannedOpView {
                    action: "SKIP",
                    src: "-".into(),
                    dst: rem.path.clone(),
                    size: 0,
                    detail: Some("destination exists (--ignore-existing)".into()),
                }],
                args.json,
            )?;
        } else {
            emit_summary(
                args,
                &CpSummaryJson {
                    job_id: None,
                    files_transferred: 0,
                    files_skipped: 1,
                    files_deleted: 0,
                    bytes_transferred: 0,
                    resumed_bytes: 0,
                    reconnects: 0,
                    dry_run: false,
                },
            )?;
        }
        return Ok(0);
    }
    if args.dry_run {
        let _ = conn.sftp.close_session();
        format_and_print_dry_run(
            &[PlannedOpView {
                action: if dst_exists { "UPDATE" } else { "CREATE" },
                src: "-".into(),
                dst: rem.path.clone(),
                size: 0,
                detail: None,
            }],
            args.json,
        )?;
        return Ok(0);
    }

    let outcome = upload_reader_over_session(
        &conn.sftp,
        connector.target_scope(),
        &rem.path,
        args.compress,
        args.verify,
        args.ignore_existing,
        args.effective_concurrency(),
        bw,
        &make_progress_tracker(args, 1, 0),
        reader,
    )
    .await;
    let _ = conn.sftp.close_session();
    let (bytes, sha256_hex) = outcome?;
    emit_summary(
        args,
        &CpSummaryJson {
            job_id: None,
            files_transferred: 1,
            files_skipped: 0,
            files_deleted: 0,
            bytes_transferred: bytes,
            resumed_bytes: 0,
            reconnects: 0,
            dry_run: false,
        },
    )?;
    if args.json {
        let _ = sha256_hex;
    }
    Ok(0)
}

async fn run_stdio_remote_download_with_connector<C: SftpConnector, W: AsyncWrite + Unpin>(
    args: &CpCliArgs,
    connector: &mut C,
    rem: &super::endpoint::RemoteEndpoint,
    bw: Option<Arc<BandwidthLimiter>>,
    writer: &mut W,
) -> Result<i32> {
    // Auto-quiet progress on non-TTY stderr when streaming raw file bytes to stdout.
    let mut eff_args = args.clone();
    if !std::io::stderr().is_terminal() && eff_args.progress == ProgressMode::Auto {
        eff_args.quiet = true;
    }
    let conn = connect_sftp_with_retries(connector, args.max_retries, eff_args.quiet).await?;
    if args.dry_run {
        let query = if rem.path.is_empty() {
            "."
        } else {
            rem.path.as_str()
        };
        let rmeta = match conn.sftp.stat(query).await {
            Ok(m) => m,
            Err(e) => {
                let _ = conn.sftp.close_session();
                return Err(anyhow!(e)).with_context(|| format!("stat remote source {query:?}"));
            }
        };
        if rmeta.is_dir() {
            let _ = conn.sftp.close_session();
            bail!("remote source {query:?} is a directory; cannot stream to stdout");
        }
        let Some(total_size) = rmeta.size else {
            let _ = conn.sftp.close_session();
            bail!("remote source size unknown");
        };
        let _ = conn.sftp.close_session();
        format_and_print_dry_run(
            &[PlannedOpView {
                action: "CREATE",
                src: rem.path.clone(),
                dst: "-".into(),
                size: total_size,
                detail: None,
            }],
            args.json,
        )?;
        return Ok(0);
    }

    let progress = make_progress_tracker(&eff_args, 1, 0);
    let res = download_writer_over_session(
        &conn.sftp,
        &rem.path,
        args.compress,
        args.effective_concurrency(),
        bw,
        &progress,
        writer,
    )
    .await;
    let _ = conn.sftp.close_session();
    let (_bytes, _sha) = res?;
    progress.finish();
    Ok(0)
}

async fn run_stdio_local_upload<R: AsyncRead + Unpin>(
    args: &CpCliArgs,
    path: &Path,
    dst_trailing_sep: bool,
    bw: Option<Arc<BandwidthLimiter>>,
    reader: &mut R,
) -> Result<i32> {
    if path.is_dir() || dst_trailing_sep {
        bail!("cannot stream stdin `-` into a directory without a destination filename");
    }
    let dst_exists = match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            return Err(anyhow!(e))
                .with_context(|| format!("stat local destination {}", path.display()));
        }
    };
    if args.ignore_existing && dst_exists {
        if args.dry_run {
            format_and_print_dry_run(
                &[PlannedOpView {
                    action: "SKIP",
                    src: "-".into(),
                    dst: path.to_string_lossy().to_string(),
                    size: 0,
                    detail: Some("destination exists (--ignore-existing)".into()),
                }],
                args.json,
            )?;
        } else {
            emit_summary(
                args,
                &CpSummaryJson {
                    job_id: None,
                    files_transferred: 0,
                    files_skipped: 1,
                    files_deleted: 0,
                    bytes_transferred: 0,
                    resumed_bytes: 0,
                    reconnects: 0,
                    dry_run: false,
                },
            )?;
        }
        return Ok(0);
    }
    if args.dry_run {
        format_and_print_dry_run(
            &[PlannedOpView {
                action: if dst_exists { "UPDATE" } else { "CREATE" },
                src: "-".into(),
                dst: path.to_string_lossy().to_string(),
                size: 0,
                detail: None,
            }],
            args.json,
        )?;
        return Ok(0);
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tag = part_tag("stdin", "local", "stdin", &path.to_string_lossy());
    let stage_dir = local_stage_dir_path(path, &tag);
    let pinned = open_local_private_stage_dir_pinned(&stage_dir)?;
    let _lock = LocalLockGuard::acquire(&local_lock_path(&tag)?)?;
    let mut part = tokio::fs::File::from_std(pinned.open_private_file("data.part", true, true, true)?);
    part.set_len(0).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    let mut hasher = Sha256::new();
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if let Some(ref limiter) = bw {
            limiter.acquire(n).await;
        }
        part.write_all(&buf[..n]).await?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    part.flush().await?;
    part.sync_all().await?;
    let expected_sha = hex::encode(hasher.finalize());
    let std_part = part.into_std().await;
    commit_local_atomic_with_opts(std_part, &pinned, "data.part", path, None, false, None)?;
    drop(pinned);
    drop(_lock);
    let _ = tokio::fs::remove_dir(&stage_dir).await;
    if args.verify {
        let actual_sha = hash_file_sha256(path)?;
        if actual_sha != expected_sha {
            bail!(
                "post-commit --verify mismatch on {}: expected {expected_sha}, got {actual_sha}",
                path.display()
            );
        }
    }
    emit_summary(
        args,
        &CpSummaryJson {
            job_id: None,
            files_transferred: 1,
            files_skipped: 0,
            files_deleted: 0,
            bytes_transferred: total,
            resumed_bytes: 0,
            reconnects: 0,
            dry_run: false,
        },
    )?;
    Ok(0)
}

async fn run_stdio_local_download<W: AsyncWrite + Unpin>(
    args: &CpCliArgs,
    path: &Path,
    bw: Option<Arc<BandwidthLimiter>>,
    writer: &mut W,
) -> Result<i32> {
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("opening local file {}", path.display()))?;
    if meta.is_dir() {
        bail!(
            "local source {} is a directory; cannot stream to stdout",
            path.display()
        );
    }
    if args.dry_run {
        format_and_print_dry_run(
            &[PlannedOpView {
                action: "CREATE",
                src: path.to_string_lossy().to_string(),
                dst: "-".into(),
                size: meta.len(),
                detail: None,
            }],
            args.json,
        )?;
        return Ok(0);
    }
    let mut f = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("opening local file {}", path.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if let Some(ref limiter) = bw {
            limiter.acquire(n).await;
        }
        writer.write_all(&buf[..n]).await?;
    }
    writer.flush().await?;
    Ok(0)
}

/// Stream stdin directly into a remote `.stage/data.part` and commit atomically at EOF.
#[allow(clippy::too_many_arguments)]
pub async fn upload_stdin_over_session(
    sftp: &SftpClient,
    scope: &str,
    remote_dst_raw: &str,
    compress: bool,
    verify: bool,
    concurrency: usize,
    bw: Option<Arc<BandwidthLimiter>>,
    progress: &ProgressTracker,
) -> Result<(u64, String)> {
    let mut stdin = tokio::io::stdin();
    upload_reader_over_session(
        sftp,
        scope,
        remote_dst_raw,
        compress,
        verify,
        false,
        concurrency,
        bw,
        progress,
        &mut stdin,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn upload_reader_over_session<R: AsyncRead + Unpin>(
    sftp: &SftpClient,
    scope: &str,
    remote_dst_raw: &str,
    compress: bool,
    verify: bool,
    ignore_existing: bool,
    concurrency: usize,
    bw: Option<Arc<BandwidthLimiter>>,
    progress: &ProgressTracker,
    reader: &mut R,
) -> Result<(u64, String)> {
    match sftp.lstat(remote_dst_raw).await {
        Ok(m) => {
            let is_dir = if m.is_symlink() {
                sftp.stat(remote_dst_raw).await.is_ok_and(|sm| sm.is_dir())
            } else {
                m.is_dir()
            };
            if is_dir {
                bail!("remote destination {remote_dst_raw:?} is a directory");
            }
            if ignore_existing {
                bail!("remote destination {remote_dst_raw:?} already exists (--ignore-existing)");
            }
        }
        Err(ref e) if is_not_found_sftp_err(e) => {}
        Err(e) => {
            return Err(anyhow!(e))
                .with_context(|| format!("lstat remote destination {remote_dst_raw:?}"));
        }
    }
    let (remote_parent_raw, dst_leaf) = remote_parent_and_name(remote_dst_raw);
    if dst_leaf.is_empty() {
        bail!("remote destination {remote_dst_raw:?} has empty file name");
    }
    let canon_parent = resolve_remote_parent_canon(sftp, remote_parent_raw)
        .await
        .ok_or_else(|| anyhow!("server failed to canonicalize destination parent {remote_parent_raw:?}"))?;
    let remote_dst = remote_join(&canon_parent, dst_leaf);
    let run_id = generate_run_id();
    let tag = part_tag("stdin", scope, "stdin", &remote_dst);
    let stage_dir = remote_join(&canon_parent, &format!(".meshharbor-cp-{tag}-{run_id}.stage"));
    let remote_part = remote_join(&stage_dir, "data.part");

    sftp.mkdir(&stage_dir, private_remote_dir_attrs())
        .await
        .context("creating remote staging dir for stdin")?;
    let dmeta = sftp.lstat(&stage_dir).await?;
    if !is_remote_private_dir(&dmeta, None) {
        let _ = sftp.rmdir(&stage_dir).await;
        bail!("remote staging dir {stage_dir} is not private 0700");
    }
    let uid = dmeta.uid;
    let parent_swap_safe = sftp
        .lstat(&canon_parent)
        .await
        .ok()
        .is_some_and(|pm| is_remote_parent_swap_safe(&pm, uid));
    if !sftp.has_commit_handle && !parent_swap_safe {
        let _ = sftp.rmdir(&stage_dir).await;
        bail!("refusing unsafe staging in non-sticky directory without commit-handle@meshharbor.net");
    }

    let handle = sftp
        .open(
            &remote_part,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
            private_remote_attrs(),
        )
        .await
        .context("creating remote partial for stdin")?;

    let chunk_size = sftp.max_write_len.max(1);
    let window = effective_pipeline_window(concurrency, chunk_size);
    let mut inflight = FuturesUnordered::new();
    let mut offset = 0u64;
    let mut hasher = Sha256::new();
    let use_compress = compress && sftp.has_write_deflate && !is_already_compressed_path(dst_leaf);
    let deflate_allowed = Arc::new(AtomicBool::new(use_compress));
    let breaker = SharedCompressibilityBreaker::new();
    let mut eof = false;
    progress.start_worker(0, dst_leaf, 0, "stdin");

    let stream_res: Result<()> = async {
        loop {
            while inflight.len() < window && !eof {
                let mut buf = vec![0u8; chunk_size];
                let mut filled = 0usize;
                while filled < chunk_size {
                    let n = reader.read(&mut buf[filled..]).await?;
                    if n == 0 {
                        eof = true;
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                buf.truncate(filled);
                hasher.update(&buf);
                if let Some(ref limiter) = bw {
                    limiter.acquire(filled).await;
                }
                let off = offset;
                offset += filled as u64;
                let h = handle.as_str();
                let df = deflate_allowed.clone();
                let breaker_c = breaker.clone();
                inflight.push(async move {
                    let mut raw = buf;
                    if df.load(Ordering::Relaxed) && breaker_c.should_try_compress(filled) {
                        let (returned_raw, maybe_comp) = match maybe_deflate_chunk_async(raw).await {
                            Ok(pair) => pair,
                            Err(e) => {
                                breaker_c.cancel_probe();
                                return Err(russh_sftp::client::error::Error::IO(format!(
                                    "deflate stdin chunk at {off}: {e}"
                                )));
                            }
                        };
                        raw = returned_raw;
                        breaker_c.record_outcome(filled, maybe_comp.as_ref().map(Vec::len));
                        if let Some(c) = maybe_comp
                            && saves_at_least_five_percent(filled, c.len())
                        {
                            match sftp.write_deflate_chunk(h, off, filled as u32, c).await {
                                Ok(()) => return Ok(filled),
                                Err(russh_sftp::client::error::Error::Status(s))
                                    if s.status_code == StatusCode::OpUnsupported =>
                                {
                                    df.store(false, Ordering::Relaxed);
                                }
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    sftp.write_chunk(h, off, raw).await.map(|()| filled)
                });
            }
            let Some(res) = inflight.next().await else {
                break;
            };
            let n = res?;
            progress.advance_worker(0, n as u64, offset);
        }
        Ok(())
    }
    .await;

    if let Err(e) = stream_res {
        let _ = sftp.close_handle(&handle).await;
        safe_cleanup_remote_stage(sftp, &remote_part, uid).await;
        return Err(e);
    }

    let expected_sha = hex::encode(hasher.finalize());
    if !sftp.has_commit_handle
        && let Err(e) = sftp.fsync(&handle).await
    {
        let _ = sftp.close_handle(&handle).await;
        safe_cleanup_remote_stage(sftp, &remote_part, uid).await;
        return Err(anyhow!(e));
    }

    let staged_sha = if sftp.has_hash_handle {
        sftp.hash_handle(&handle, 0, offset).await?
    } else if sftp.has_hash_file && parent_swap_safe {
        hash_remote_range(sftp, &remote_part, 0, offset).await?
    } else {
        hash_remote_handle_pipelined(sftp, &handle, &remote_part, 0, offset, concurrency).await?
    };
    if staged_sha != expected_sha {
        let _ = sftp.close_handle(&handle).await;
        safe_cleanup_remote_stage(sftp, &remote_part, uid).await;
        bail!("stdin remote SHA-256 mismatch before commit: {expected_sha} != {staged_sha}");
    }

    if ignore_existing && sftp.lstat(&remote_dst).await.is_ok() {
        let _ = sftp.close_handle(&handle).await;
        safe_cleanup_remote_stage(sftp, &remote_part, uid).await;
        bail!("remote destination {remote_dst:?} already exists (--ignore-existing)");
    }

    if sftp.has_commit_handle {
        sftp.commit_handle(&handle, &remote_dst).await?;
    } else {
        sftp.close_handle(&handle).await?;
        commit_remote_atomic(sftp, &remote_part, &remote_dst)
            .await
            .map_err(|e| match e {
                TransferAttemptErr::Fatal(err) | TransferAttemptErr::Transient(err) => err,
            })?;
    }
    let _ = sftp.rmdir(&stage_dir).await;
    if verify {
        let post_sha = hash_remote_range(sftp, &remote_dst, 0, offset).await?;
        if post_sha != expected_sha {
            bail!("post-commit --verify failed on {remote_dst}");
        }
    }
    progress.finish_worker(0, true);
    progress.finish();
    Ok((offset, expected_sha))
}

/// Stream a remote file directly to stdout (`-`).
pub async fn download_stdout_over_session(
    sftp: &SftpClient,
    remote_src: &str,
    compress: bool,
    concurrency: usize,
    bw: Option<Arc<BandwidthLimiter>>,
    progress: &ProgressTracker,
) -> Result<(u64, String)> {
    let mut stdout = tokio::io::stdout();
    download_writer_over_session(
        sftp,
        remote_src,
        compress,
        concurrency,
        bw,
        progress,
        &mut stdout,
    )
    .await
}

pub(crate) async fn download_writer_over_session<W: AsyncWrite + Unpin>(
    sftp: &SftpClient,
    remote_src: &str,
    compress: bool,
    concurrency: usize,
    bw: Option<Arc<BandwidthLimiter>>,
    progress: &ProgressTracker,
    writer: &mut W,
) -> Result<(u64, String)> {
    let query = if remote_src.is_empty() { "." } else { remote_src };
    let rmeta = sftp
        .stat(query)
        .await
        .with_context(|| format!("stat remote source {query:?}"))?;
    if rmeta.is_dir() {
        bail!("remote source {query:?} is a directory; cannot stream to stdout");
    }
    let total_size = rmeta
        .size
        .ok_or_else(|| anyhow!("remote source size unknown"))?;
    progress.set_totals(1, total_size);
    progress.start_worker(0, query, total_size, "stdout");

    let handle = sftp
        .open(query, OpenFlags::READ, FileAttributes::empty())
        .await?;
    let mut effective_chunk = sftp.max_read_len.max(1);
    let mut cursor = 0u64;
    let mut next_req = 0u64;
    let mut pending_subranges: BTreeMap<u64, u32> = BTreeMap::new();
    let mut reorder: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut reorder_bytes = 0usize;
    let reorder_cap = max_reorder_bytes();
    let mut hasher = Sha256::new();
    let mut inflight = FuturesUnordered::new();
    let deflate_allowed = Arc::new(AtomicBool::new(
        compress && sftp.has_read_deflate && !is_already_compressed_path(query),
    ));
    let breaker = SharedCompressibilityBreaker::new();

    while cursor < total_size {
        let window = effective_pipeline_window(concurrency, effective_chunk);
        while inflight.len() < window {
            let Some((off, want)) = pop_next_pipelined_read_range(
                cursor,
                &mut next_req,
                total_size,
                effective_chunk,
                &mut pending_subranges,
                reorder_bytes,
                reorder_cap,
            ) else {
                break;
            };
            let h = handle.as_str();
            let df = deflate_allowed.clone();
            let breaker_c = breaker.clone();
            inflight.push(async move {
                if df.load(Ordering::Relaxed) && breaker_c.should_try_compress(want as usize) {
                    match sftp.read_deflate_chunk_meta(h, off, want).await {
                        Ok(chunk) => {
                            let comp_len = if chunk.was_compressed {
                                Some(chunk.wire_len)
                            } else {
                                None
                            };
                            breaker_c.record_outcome(chunk.data.len(), comp_len);
                            return (off, want, Ok(chunk.data));
                        }
                        Err(russh_sftp::client::error::Error::Status(s))
                            if s.status_code == StatusCode::OpUnsupported =>
                        {
                            df.store(false, Ordering::Relaxed);
                            breaker_c.cancel_probe();
                        }
                        Err(e) => {
                            breaker_c.cancel_probe();
                            return (off, want, Err(e));
                        }
                    }
                }
                (off, want, sftp.read_chunk(h, off, want).await)
            });
        }
        let Some((off, want, res)) = inflight.next().await else {
            break;
        };
        let chunk = match res {
            Ok(v) => v,
            Err(e) => {
                let _ = sftp.close_handle(&handle).await;
                return Err(anyhow!(e));
            }
        };
        if chunk.is_empty() {
            let _ = sftp.close_handle(&handle).await;
            bail!("unexpected EOF reading remote file {query:?} at {off}/{total_size}");
        }
        if let Some(ref limiter) = bw {
            limiter.acquire(chunk.len()).await;
        }
        let take = (chunk.len() as u64).min(total_size - off) as usize;
        if take < want as usize && off + (take as u64) < total_size {
            let rem_off = off + take as u64;
            let rem_len = want - take as u32;
            pending_subranges
                .entry(rem_off)
                .and_modify(|prev| *prev = (*prev).max(rem_len))
                .or_insert(rem_len);
            if take >= 4096 && take < effective_chunk && off + (want as u64) <= total_size {
                effective_chunk = take;
            }
        }
        reorder_bytes += take;
        reorder.insert(off, chunk[..take].to_vec());
        while let Some(ordered) = reorder.remove(&cursor) {
            reorder_bytes -= ordered.len();
            if let Err(e) = writer.write_all(&ordered).await {
                let _ = sftp.close_handle(&handle).await;
                return Err(anyhow!(e));
            }
            hasher.update(&ordered);
            cursor += ordered.len() as u64;
            progress.advance_worker(0, ordered.len() as u64, cursor);
        }
    }
    if cursor != total_size {
        let _ = sftp.close_handle(&handle).await;
        progress.finish_worker(0, false);
        return Err(anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "remote stdout stream {query:?} truncated at {cursor}/{total_size} (pending_gaps={}, reorder_bytes={reorder_bytes})",
                pending_subranges.len()
            ),
        )));
    }
    if let Err(e) = writer.flush().await {
        let _ = sftp.close_handle(&handle).await;
        return Err(anyhow!(e));
    }
    let _ = sftp.close_handle(&handle).await;
    progress.finish_worker(0, true);
    Ok((total_size, hex::encode(hasher.finalize())))
}

fn lexical_normalize_abs(abs: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn canonicalize_existing_ancestor(abs: &Path) -> Result<PathBuf> {
    let norm = lexical_normalize_abs(abs);
    let mut missing_tail: Vec<OsString> = Vec::new();
    let mut cur = norm.as_path();
    while std::fs::symlink_metadata(cur).is_err() {
        let Some(name) = cur.file_name() else {
            break;
        };
        let Some(parent) = cur.parent() else {
            break;
        };
        missing_tail.push(name.to_os_string());
        cur = parent;
    }
    let mut resolved = if std::fs::symlink_metadata(cur).is_ok() {
        std::fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf())
    } else {
        cur.to_path_buf()
    };
    for seg in missing_tail.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}

fn absolutize_local_path_for_transfer(
    path: &Path,
    preserve_symlink_leaf: bool,
) -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("resolving current working directory")?;
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let norm = lexical_normalize_abs(&abs);
    if preserve_symlink_leaf
        && let Ok(meta) = std::fs::symlink_metadata(&norm)
        && meta.file_type().is_symlink()
        && let Some(leaf) = norm.file_name()
        && let Some(parent) = norm.parent()
    {
        let canon_parent = canonicalize_existing_ancestor(parent)?;
        return Ok(canon_parent.join(leaf));
    }
    canonicalize_existing_ancestor(&norm)
}

fn canonicalize_local_path_allow_missing(path: &Path) -> Result<PathBuf> {
    absolutize_local_path_for_transfer(path, false)
}

fn local_roots_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn format_local_path_with_trailing(path: &Path, trailing: bool) -> String {
    let s = path.to_string_lossy().to_string();
    if trailing && !s.ends_with('/') && !s.ends_with('\\') {
        format!("{s}{}", std::path::MAIN_SEPARATOR)
    } else {
        s
    }
}

fn format_remote_endpoint_string(rem: &super::endpoint::RemoteEndpoint) -> String {
    let user_prefix = rem
        .user
        .as_deref()
        .map(|u| format!("{u}@"))
        .unwrap_or_default();
    let host = if rem.device.contains(':') {
        format!("[{}]", rem.device)
    } else {
        rem.device.clone()
    };
    format!("{user_prefix}{host}:{}", rem.raw_path)
}

fn endpoint_to_journal_string(ep: &Endpoint, literal: bool) -> Result<String> {
    match ep {
        Endpoint::Stdio => Ok("-".to_string()),
        Endpoint::Remote(r) => Ok(format_remote_endpoint_string(r)),
        Endpoint::Local { path, raw } => {
            if !literal && has_glob_meta(raw) {
                let (prefix_str, tail_pat) = split_glob_prefix(raw);
                let prefix_path = if prefix_str.is_empty() {
                    PathBuf::from(".")
                } else if prefix_str.len() == 2
                    && prefix_str.as_bytes()[0].is_ascii_alphabetic()
                    && prefix_str.as_bytes()[1] == b':'
                {
                    PathBuf::from(format!("{prefix_str}/"))
                } else {
                    PathBuf::from(&prefix_str)
                };
                let canon_prefix = canonicalize_local_path_allow_missing(&prefix_path)?;
                let mut prefix_s = canon_prefix.to_string_lossy().to_string();
                if !prefix_s.ends_with('/') && !prefix_s.ends_with('\\') {
                    prefix_s.push('/');
                }
                Ok(format!("{prefix_s}{tail_pat}"))
            } else {
                let trailing = ep.has_trailing_sep();
                let abs = absolutize_local_path_for_transfer(path, !trailing)?;
                Ok(format_local_path_with_trailing(&abs, trailing))
            }
        }
    }
}

fn sources_to_journal_strings(
    srcs: &[Endpoint],
    fallback_paths: &[String],
    literal: bool,
) -> Result<Vec<String>> {
    if srcs.is_empty() {
        return Ok(fallback_paths[..fallback_paths.len().saturating_sub(1)].to_vec());
    }
    let mut out = Vec::with_capacity(srcs.len());
    for (idx, ep) in srcs.iter().enumerate() {
        match ep {
            Endpoint::Local { .. } => out.push(endpoint_to_journal_string(ep, literal)?),
            Endpoint::Remote(_) => {
                if let Some(raw) = fallback_paths.get(idx)
                    && matches!(parse_endpoint(raw), Ok(Endpoint::Remote(_)))
                {
                    out.push(raw.clone());
                } else {
                    out.push(endpoint_to_journal_string(ep, literal)?);
                }
            }
            Endpoint::Stdio => out.push("-".to_string()),
        }
    }
    Ok(out)
}

fn normalize_remote_segments(raw: &str, cwd_canon: Option<&str>) -> (bool, Vec<String>) {
    let mut norm = raw.replace('\\', "/");
    let mut is_abs = norm.starts_with('/');
    if !is_abs
        && let Some(cwd) = cwd_canon
        && cwd.starts_with('/')
    {
        norm = remote_join(cwd, &norm);
        is_abs = true;
    }
    let mut segs: Vec<String> = Vec::new();
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if is_abs {
                    segs.pop();
                } else if segs.last().is_some_and(|s| s != "..") {
                    segs.pop();
                } else {
                    segs.push("..".to_string());
                }
            }
            other => segs.push(other.to_string()),
        }
    }
    let treat_as_root_relative = cwd_canon.is_none_or(|c| !c.starts_with('/'));
    let effective_abs = if treat_as_root_relative { true } else { is_abs };
    (effective_abs, segs)
}

async fn resolve_remote_canonical_segments(
    sftp: &SftpClient,
    raw: &str,
) -> Result<(bool, Vec<String>)> {
    let cwd_canon = sftp.realpath(".").await.ok();
    let mut cur = raw.replace('\\', "/");
    let mut tail: Vec<String> = Vec::new();
    let mut resolved = None;
    for _ in 0..256 {
        let query = if cur.is_empty() { "." } else { cur.as_str() };
        match sftp.realpath(query).await {
            Ok(canon) if !canon.is_empty() => {
                resolved = Some(canon);
                break;
            }
            _ => {
                let trimmed = cur.trim_end_matches('/');
                if trimmed.is_empty() || trimmed == "." {
                    break;
                }
                let (parent, name) = remote_parent_and_name(trimmed);
                if name.is_empty() {
                    break;
                }
                tail.push(name.to_string());
                cur = parent.to_string();
            }
        }
    }
    let base = resolved.unwrap_or_else(|| raw.to_string());
    let mut combined = base;
    for seg in tail.into_iter().rev() {
        combined = remote_join(&combined, &seg);
    }
    Ok(normalize_remote_segments(&combined, cwd_canon.as_deref()))
}

fn remote_roots_overlap(a: &(bool, Vec<String>), b: &(bool, Vec<String>)) -> bool {
    a.0 == b.0 && (a.1 == b.1 || a.1.starts_with(&b.1) || b.1.starts_with(&a.1))
}

#[allow(clippy::too_many_arguments)]
fn reconcile_or_create_journal_record(
    args: &CpCliArgs,
    direction: JobDirection,
    sources: Vec<String>,
    dst: String,
    src_device: Option<String>,
    src_resolved_node: Option<String>,
    src_host_pubkey: Option<String>,
    src_transport: Option<String>,
    dst_device: Option<String>,
    dst_resolved_node: Option<String>,
    dst_host_pubkey: Option<String>,
    dst_transport: Option<String>,
    planned_items: &[PlannedTransferItem],
    resume_job: Option<JobRecord>,
) -> JobRecord {
    if let Some(mut existing) = resume_job {
        let mut prev_by_key: HashMap<String, JournalEntry> = existing
            .entries
            .into_iter()
            .map(|e| (e.transfer_key().to_string(), e))
            .collect();
        existing.entries = planned_items
            .iter()
            .map(|item| {
                let size = match item.kind {
                    TransferItemKind::File { size } => size,
                    _ => 0,
                };
                if let Some(mut prev) = prev_by_key.remove(&item.dst_path) {
                    prev.rel_path = item.rel_path.clone();
                    prev.src_path = item.src_path.clone();
                    prev.run_id = item.run_id.clone();
                    prev.total_bytes = size;
                    if matches!(item.action, SyncAction::Skip { .. }) {
                        prev.status = FileJobStatus::Committed;
                        prev.acked_bytes = size;
                    } else {
                        prev.acked_bytes = item.resumed_acked;
                        prev.remote_stage_part = item.resumed_stage_part.clone();
                        prev.remote_stage_uid = item.resumed_stage_uid;
                    }
                    prev
                } else {
                    JournalEntry {
                        rel_path: item.rel_path.clone(),
                        src_path: item.src_path.clone(),
                        dst_path: item.dst_path.clone(),
                        run_id: item.run_id.clone(),
                        status: if matches!(item.action, SyncAction::Skip { .. }) {
                            FileJobStatus::Committed
                        } else {
                            FileJobStatus::Planned
                        },
                        total_bytes: size,
                        acked_bytes: item.resumed_acked,
                        prefix_sha256: None,
                        full_sha256: None,
                        remote_stage_part: item.resumed_stage_part.clone(),
                        remote_stage_uid: item.resumed_stage_uid,
                    }
                }
            })
            .collect();
        existing.version = JOURNAL_SCHEMA_VERSION;
        existing.schema_version = JOURNAL_SCHEMA_VERSION;
        existing.phase = JobPhase::Planned;
        existing.updated_unix_ms = now_unix_ms();
        return existing;
    }

    JobRecord {
        version: JOURNAL_SCHEMA_VERSION,
        schema_version: JOURNAL_SCHEMA_VERSION,
        job_id: generate_job_id(),
        created_unix_ms: now_unix_ms(),
        updated_unix_ms: now_unix_ms(),
        direction,
        phase: JobPhase::Planned,
        sources,
        dst,
        src_device,
        src_resolved_node,
        src_host_pubkey,
        src_transport,
        dst_device,
        dst_resolved_node,
        dst_host_pubkey,
        dst_transport,
        recursive: args.effective_recursive(),
        preserve: args.effective_preserve(),
        links: args.effective_links(),
        copy_links: args.copy_links,
        sync: args.sync,
        compress: args.compress,
        verify: args.verify,
        delete: args.delete,
        policy: Some(JobPolicy::from_args(args)),
        entries: planned_items
            .iter()
            .map(|item| JournalEntry {
                rel_path: item.rel_path.clone(),
                src_path: item.src_path.clone(),
                dst_path: item.dst_path.clone(),
                run_id: item.run_id.clone(),
                status: if matches!(item.action, SyncAction::Skip { .. }) {
                    FileJobStatus::Committed
                } else {
                    FileJobStatus::Planned
                },
                total_bytes: match item.kind {
                    TransferItemKind::File { size } => size,
                    _ => 0,
                },
                acked_bytes: item.resumed_acked,
                prefix_sha256: None,
                full_sha256: None,
                remote_stage_part: item.resumed_stage_part.clone(),
                remote_stage_uid: item.resumed_stage_uid,
            })
            .collect(),
    }
}

async fn create_remote_symlink_atomic(
    sftp: &SftpClient,
    target: &str,
    dst_path: &str,
) -> std::result::Result<(), TransferAttemptErr> {
    match sftp.lstat(dst_path).await {
        Ok(m) if !m.is_symlink() && m.is_dir() => {
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "cannot replace directory {dst_path:?} with symlink"
            )));
        }
        Ok(_) => {}
        Err(ref e) if is_not_found_sftp_err(e) => {}
        Err(e) => return Err(classify_sftp(e, &format!("lstat symlink destination {dst_path}"))),
    }

    let (parent_raw, _) = remote_parent_and_name(dst_path);
    let parent = if parent_raw.is_empty() { "." } else { parent_raw };
    let tmp_path = remote_join(parent, &format!(".meshharbor-symlink-{}", generate_run_id()));
    if let Err(e) = sftp.symlink(target, &tmp_path).await {
        return Err(classify_sftp(e, &format!("symlink {dst_path}")));
    }
    if let Err(err) = commit_remote_atomic(sftp, &tmp_path, dst_path).await {
        let _ = sftp.remove(&tmp_path).await;
        return Err(err);
    }
    Ok(())
}

/// Resolve local source paths with optional glob expansion, canonicalizing/absolutizing
/// local roots while preserving symlink leaf names.
fn resolve_local_sources(srcs: &[Endpoint], literal: bool) -> Result<Vec<(PathBuf, bool)>> {
    let mut out = Vec::new();
    for ep in srcs {
        let Endpoint::Local { path, raw } = ep else {
            bail!("expected local source path");
        };
        let trailing = ep.has_trailing_sep();
        if !literal && has_glob_meta(raw) {
            for p in expand_local_glob(raw)? {
                let abs = absolutize_local_path_for_transfer(&p, true)?;
                out.push((abs, false));
            }
        } else {
            let abs = absolutize_local_path_for_transfer(path, !trailing)?;
            out.push((abs, trailing));
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum TransferItemKind {
    File { size: u64 },
    Symlink { target: String },
}

#[derive(Debug, Clone)]
struct PlannedTransferItem {
    rel_path: String,
    src_path: String,
    dst_path: String,
    kind: TransferItemKind,
    mode: Option<u32>,
    atime_secs: Option<i64>,
    mtime_secs: Option<i64>,
    action: SyncAction,
    run_id: String,
    resumed_stage_part: Option<String>,
    resumed_stage_uid: Option<u32>,
    resumed_acked: u64,
}

fn format_and_print_dry_run(plans: &[PlannedOpView], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(plans)?);
        return Ok(());
    }
    for p in plans {
        match &p.detail {
            Some(d) => println!("[{}] {} -> {} ({d})", p.action, p.src, p.dst),
            None => println!("[{}] {} -> {}", p.action, p.src, p.dst),
        }
    }
    Ok(())
}

/// Local -> Remote upload / tree / sync engine.
async fn run_local_to_remote(
    args: &CpCliArgs,
    srcs: &[Endpoint],
    device: &str,
    dst_ep: &Endpoint,
    resume_job: Option<JobRecord>,
) -> Result<i32> {
    let Endpoint::Remote(dst_rem) = dst_ep else {
        bail!("expected remote destination");
    };
    note_remote_user_if_custom(dst_rem.user.as_deref(), args.quiet);
    let filters = FilterSet::new(args.include.clone(), args.exclude.clone());
    let walk_opts = walk_opts_from_args(args);
    let policy = sync_policy_from_args(args);
    let bw = args.bwlimit_bytes_per_sec()?.map(|r| Arc::new(BandwidthLimiter::new(r)));

    let mut connector = if let Some(ref rec) = resume_job {
        MeshHarborSftpConnector::with_pinned(
            device.to_string(),
            args.session_secs,
            rec.dst_resolved_node.clone(),
            rec.dst_host_pubkey.clone(),
            rec.dst_transport.as_deref(),
        )?
    } else {
        MeshHarborSftpConnector::new(device.to_string(), args.session_secs)
    };

    run_local_to_remote_with_connector(
        args,
        &mut connector,
        srcs,
        &dst_rem.path,
        dst_ep.has_trailing_sep(),
        &filters,
        walk_opts,
        policy,
        bw,
        resume_job,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_local_to_remote_with_connector<C: SftpConnector>(
    args: &CpCliArgs,
    connector: &mut C,
    srcs: &[Endpoint],
    dst_remote_raw: &str,
    dst_trailing_sep: bool,
    filters: &FilterSet,
    walk_opts: WalkOptions,
    policy: SyncPolicy,
    bw: Option<Arc<BandwidthLimiter>>,
    resume_job: Option<JobRecord>,
    use_default_journal: bool,
) -> Result<i32> {
    let journal_store = if use_default_journal {
        JobJournalStore::open_default().ok()
    } else {
        None
    };
    run_local_to_remote_with_store(
        args,
        connector,
        srcs,
        dst_remote_raw,
        dst_trailing_sep,
        filters,
        walk_opts,
        policy,
        bw,
        resume_job,
        journal_store,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_local_to_remote_with_store<C: SftpConnector>(
    args: &CpCliArgs,
    connector: &mut C,
    srcs: &[Endpoint],
    dst_remote_raw: &str,
    dst_trailing_sep: bool,
    filters: &FilterSet,
    walk_opts: WalkOptions,
    policy: SyncPolicy,
    bw: Option<Arc<BandwidthLimiter>>,
    resume_job: Option<JobRecord>,
    journal_store: Option<JobJournalStore>,
) -> Result<i32> {
    let resolved_srcs = resolve_local_sources(srcs, args.literal)?;
    if resolved_srcs.is_empty() {
        bail!("no local source files matched");
    }

    let conn = connect_sftp_with_retries(connector, args.max_retries, args.quiet).await?;
    let mut reconnects = 0usize;

    let dst_query = if dst_remote_raw.is_empty() { "." } else { dst_remote_raw };
    let dst_meta = match conn.sftp.stat(dst_query).await {
        Ok(m) => Some(m),
        Err(ref e) if is_not_found_sftp_err(e) => None,
        Err(e) => return Err(anyhow!(e)).with_context(|| format!("stat remote destination {dst_query:?}")),
    };
    let dst_exists_dir = dst_meta.as_ref().is_some_and(|m| m.is_dir());
    let dst_exists_file = dst_meta.as_ref().is_some_and(|m| !m.is_dir());

    if resolved_srcs.len() > 1 && dst_exists_file {
        bail!("remote destination {dst_query:?} is not a directory");
    }

    // Collect source entries and map each to its destination remote path.
    let mut planned_dirs: Vec<(String, Option<u32>, Option<i64>, Option<i64>)> = Vec::new();
    let mut planned_items: Vec<PlannedTransferItem> = Vec::new();
    let mut expected_dst_rels: HashSet<String> = HashSet::new();
    let mut sync_root_remote: Option<String> = None;

    let resume_map: BTreeMap<String, JournalEntry> = resume_job
        .as_ref()
        .map(|r| {
            r.entries
                .iter()
                .map(|e| (e.transfer_key().to_string(), e.clone()))
                .collect()
        })
        .unwrap_or_default();

    for (src_path, src_trailing) in &resolved_srcs {
        let entries = walk_local_source(src_path, walk_opts, filters)?;
        let src_is_dir = entries.first().is_some_and(|e| e.kind == EntryKind::Dir);
        let src_leaf = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("item");

        let root_remote = if resolved_srcs.len() > 1 {
            validate_remote_upload_leaf(src_leaf)?;
            if src_is_dir {
                remote_join(dst_query, src_leaf)
            } else {
                dst_query.to_string()
            }
        } else if src_is_dir {
            if *src_trailing || (args.sync && !dst_trailing_sep) || !dst_exists_dir {
                if dst_exists_file {
                    bail!("cannot overwrite non-directory remote {dst_query:?} with directory");
                }
                dst_query.to_string()
            } else {
                validate_remote_upload_leaf(src_leaf)?;
                remote_join(dst_query, src_leaf)
            }
        } else if dst_trailing_sep || dst_exists_dir {
            validate_remote_upload_leaf(src_leaf)?;
            dst_query.to_string()
        } else {
            dst_query.to_string()
        };
        if sync_root_remote.is_none() && src_is_dir && resolved_srcs.len() == 1 {
            sync_root_remote = Some(root_remote.clone());
        }

        for entry in entries {
            match entry.kind {
                EntryKind::Dir => {
                    let target_dir = if entry.rel_path.is_empty() {
                        root_remote.clone()
                    } else {
                        for seg in entry.rel_path.split('/') {
                            validate_remote_upload_leaf(seg)?;
                        }
                        expected_dst_rels.insert(entry.rel_path.clone());
                        remote_join(&root_remote, &entry.rel_path)
                    };
                    planned_dirs.push((
                        target_dir,
                        entry.mode,
                        entry.atime_secs,
                        entry.mtime_secs,
                    ));
                }
                EntryKind::File => {
                    let target_file = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || resolved_srcs.len() > 1 {
                            validate_remote_upload_leaf(src_leaf)?;
                            remote_join(&root_remote, src_leaf)
                        } else {
                            root_remote.clone()
                        }
                    } else {
                        for seg in entry.rel_path.split('/') {
                            validate_remote_upload_leaf(seg)?;
                        }
                        expected_dst_rels.insert(entry.rel_path.clone());
                        remote_join(&root_remote, &entry.rel_path)
                    };
                    let (run_id, prev_status, resumed_part, resumed_uid, acked) =
                        if let Some(je) = resume_map.get(&target_file) {
                            (
                                je.run_id.clone(),
                                Some(je.status),
                                je.remote_stage_part.clone(),
                                je.remote_stage_uid,
                                je.acked_bytes,
                            )
                        } else {
                            (generate_run_id(), None, None, None, 0)
                        };
                    if prev_status == Some(FileJobStatus::Committed) {
                        planned_items.push(PlannedTransferItem {
                            rel_path: entry.rel_path,
                            src_path: entry.abs_path,
                            dst_path: target_file,
                            kind: TransferItemKind::File { size: entry.size },
                            mode: entry.mode,
                            atime_secs: entry.atime_secs,
                            mtime_secs: entry.mtime_secs,
                            action: SyncAction::Skip {
                                reason: "already committed in resumed job".into(),
                            },
                            run_id,
                            resumed_stage_part: None,
                            resumed_stage_uid: None,
                            resumed_acked: entry.size,
                        });
                        continue;
                    }

                    let action = classify_remote_upload_target(
                        &conn.sftp,
                        &entry.abs_path,
                        &target_file,
                        entry.size,
                        entry.mtime_secs,
                        if acked > 0 { Some(acked) } else { None },
                        policy,
                    )
                    .await?;

                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_file,
                        kind: TransferItemKind::File { size: entry.size },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id,
                        resumed_stage_part: resumed_part,
                        resumed_stage_uid: resumed_uid,
                        resumed_acked: acked,
                    });
                }
                EntryKind::Symlink { target } => {
                    let target_link = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || resolved_srcs.len() > 1 {
                            validate_remote_upload_leaf(src_leaf)?;
                            remote_join(&root_remote, src_leaf)
                        } else {
                            root_remote.clone()
                        }
                    } else {
                        for seg in entry.rel_path.split('/') {
                            validate_remote_upload_leaf(seg)?;
                        }
                        expected_dst_rels.insert(entry.rel_path.clone());
                        remote_join(&root_remote, &entry.rel_path)
                    };
                    let (run_id, prev_status) = if let Some(je) = resume_map.get(&target_link) {
                        (je.run_id.clone(), Some(je.status))
                    } else {
                        (generate_run_id(), None)
                    };
                    let action = if prev_status == Some(FileJobStatus::Committed) {
                        SyncAction::Skip {
                            reason: "already committed in resumed job".into(),
                        }
                    } else if policy.ignore_existing {
                        match conn.sftp.lstat(&target_link).await {
                            Ok(_) => SyncAction::Skip {
                                reason: "symlink exists (--ignore-existing)".into(),
                            },
                            Err(ref e) if is_not_found_sftp_err(e) => SyncAction::Create,
                            Err(e) => {
                                return Err(anyhow!(e)).with_context(|| {
                                    format!("lstat remote target {target_link:?}")
                                });
                            }
                        }
                    } else {
                        SyncAction::Create
                    };
                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_link,
                        kind: TransferItemKind::Symlink { target },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id,
                        resumed_stage_part: None,
                        resumed_stage_uid: None,
                        resumed_acked: 0,
                    });
                }
            }
        }
    }

    // Plan extraneous deletions if `--sync --delete`.
    let mut delete_targets: Vec<(String, bool)> = Vec::new(); // (remote_path, is_dir)
    if args.sync
        && args.delete
        && let Some(ref root_remote) = sync_root_remote
        && conn.sftp.stat(root_remote).await.is_ok_and(|m| m.is_dir())
    {
        let existing_remote = walk_remote_source(
            &conn.sftp,
            root_remote,
            WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: true,
                unsafe_links: true,
                max_depth: args.depth,
            },
            filters,
        )
        .await?;
        for e in existing_remote {
            if e.rel_path.is_empty() {
                continue;
            }
            if !expected_dst_rels.contains(&e.rel_path) {
                delete_targets.push((e.abs_path, e.kind == EntryKind::Dir));
            }
        }
        // Delete files/symlinks first, then directories deepest-first!
        delete_targets.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.len().cmp(&a.0.len())));
        if let Some(max_del) = args.max_delete
            && delete_targets.len() > max_del
        {
            bail!(
                "refusing to delete {} extraneous remote entries (exceeds --max-delete {max_del})",
                delete_targets.len()
            );
        }
    }

    if args.dry_run {
        let mut views = Vec::new();
        for item in &planned_items {
            let sz = match item.kind {
                TransferItemKind::File { size } => size,
                TransferItemKind::Symlink { .. } => 0,
            };
            let detail = match &item.action {
                SyncAction::Resume { offset } => Some(format!("from {offset}/{sz}")),
                SyncAction::Skip { reason } => Some(reason.clone()),
                _ => None,
            };
            views.push(PlannedOpView {
                action: item.action.tag(),
                src: item.src_path.clone(),
                dst: item.dst_path.clone(),
                size: sz,
                detail,
            });
        }
        for (del_path, _) in &delete_targets {
            views.push(PlannedOpView {
                action: "DELETE",
                src: String::new(),
                dst: del_path.clone(),
                size: 0,
                detail: None,
            });
        }
        let _ = conn.sftp.close_session();
        format_and_print_dry_run(&views, args.json)?;
        return Ok(0);
    }

    // Create destination parent directory when multi-source.
    if resolved_srcs.len() > 1 {
        ensure_remote_dir_parents(&conn.sftp, dst_query).await?;
    }
    for (dir_path, _, _, _) in &planned_dirs {
        ensure_remote_dir_parents(&conn.sftp, dir_path).await?;
    }

    // Remote free-space preflight for all active uploads combined.
    let total_needed_bytes: u64 = planned_items
        .iter()
        .filter(|i| !matches!(i.action, SyncAction::Skip { .. }))
        .map(|i| match i.kind {
            TransferItemKind::File { size } => size.saturating_sub(i.resumed_acked),
            _ => 0,
        })
        .sum();
    if total_needed_bytes > 0
        && let Some(first_dst) = planned_items.first().map(|i| i.dst_path.as_str())
    {
        let parent = remote_parent_and_name(first_dst).0;
        let query = if parent.is_empty() { "." } else { parent };
        if let Ok(Some(sv)) = conn.sftp.statvfs(query).await {
            let unit = sv.fragment_size.max(sv.block_size);
            if sv.blocks > 0 && unit > 0 {
                let avail = sv.blocks_avail.saturating_mul(unit);
                if avail < total_needed_bytes {
                    let _ = conn.sftp.close_session();
                    bail!(
                        "insufficient remote free space in {query}: need {total_needed_bytes} bytes, only {avail} bytes available"
                    );
                }
            }
        }
    }

    let journal_sources = sources_to_journal_strings(srcs, &args.paths, args.literal)?;
    let journal_dst = args
        .paths
        .last()
        .filter(|p| matches!(parse_endpoint(p), Ok(Endpoint::Remote(_))))
        .cloned()
        .unwrap_or_else(|| {
            let suffix = if dst_trailing_sep && !dst_remote_raw.ends_with('/') {
                "/"
            } else {
                ""
            };
            format!("{}:{dst_remote_raw}{suffix}", connector.target_scope())
        });
    let journal_rec = reconcile_or_create_journal_record(
        args,
        JobDirection::Upload,
        journal_sources,
        journal_dst,
        None,
        None,
        None,
        None,
        Some(connector.target_scope().to_string()),
        connector.pinned_node_id().map(str::to_string),
        connector.pinned_host_pubkey_openssh(),
        connector.pinned_transport_name().map(str::to_string),
        &planned_items,
        resume_job,
    );
    let fallback_job_id = Some(journal_rec.job_id.clone());
    let mut debounced_journal = journal_store.map(|store| DebouncedJournal::new(store, journal_rec));
    if let Some(dj) = debounced_journal.as_mut() {
        let _ = dj.flush_async().await;
    }

    let active_indices: Vec<usize> = planned_items
        .iter()
        .enumerate()
        .filter(|(_, item)| !matches!(item.action, SyncAction::Skip { .. }))
        .map(|(idx, _)| idx)
        .collect();
    let skipped_count = planned_items.len() - active_indices.len();
    let active_bytes: u64 = active_indices
        .iter()
        .map(|&idx| match planned_items[idx].kind {
            TransferItemKind::File { size } => size,
            _ => 0,
        })
        .sum();
    let progress = make_progress_tracker(args, active_indices.len(), active_bytes);

    // Prepare per-file upload states. Enable multi-stream directory concurrency:
    // single file gets full `--streams`, 2 files share up to 2 streams each, and
    // >= 3 files run concurrent multi-file jobs without over-subscribing sockets.
    let mut upload_states: BTreeMap<usize, UploadFileState> = BTreeMap::new();
    let scope = connector.target_scope().to_string();
    let upload_bulk_streams = if active_indices.len() <= 1 {
        args.streams
    } else if active_indices.len() == 2 {
        match args.streams {
            StreamsSpec::Auto => StreamsSpec::Fixed(2),
            StreamsSpec::Fixed(n) => StreamsSpec::Fixed(n.min(2)),
        }
    } else {
        StreamsSpec::Fixed(1)
    };
    for &idx in &active_indices {
        let item = &planned_items[idx];
        if let TransferItemKind::File { size } = item.kind {
            let src_path = PathBuf::from(&item.src_path);
            let local_name = src_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            let mut st = UploadFileState {
                scope: scope.clone(),
                run_id: item.run_id.clone(),
                local_src: src_path,
                local_name,
                total_size: size,
                initial_mtime: unix_secs_to_system_time(item.mtime_secs),
                local_atime: unix_secs_to_system_time(item.atime_secs),
                local_mode: item.mode.map(|m| m & 0o777),
                preserve: args.effective_preserve(),
                compress: args.compress,
                verify: args.verify,
                concurrency: args.effective_concurrency(),
                streams: upload_bulk_streams,
                bw: bw.clone(),
                remote_dst_raw: item.dst_path.clone(),
                initial_resumed_from: None,
                active_remote_part: item.resumed_stage_part.clone(),
                active_remote_uid: item.resumed_stage_uid,
                known_contiguous_offset: if item.resumed_acked > 0 {
                    Some(item.resumed_acked)
                } else {
                    None
                },
                computed_sha256: None,
                resumed_from_journal: item.resumed_stage_part.is_some(),
            };
            if let Ok(m) = std::fs::metadata(&st.local_src) {
                st.initial_mtime = m.modified().ok();
                st.local_atime = m.accessed().ok();
            }
            upload_states.insert(idx, st);
        }
    }

    let mut remaining: Vec<usize> = active_indices.clone();
    let mut total_bytes_transferred = 0u64;
    let mut total_resumed = 0u64;
    let mut files_transferred = 0usize;
    if !remaining.is_empty()
        && let Some(dj) = debounced_journal.as_mut()
    {
        dj.record_mut().phase = JobPhase::Transferring;
        let _ = dj.flush_async().await;
    }
    let journal_mutex = Arc::new(Mutex::new(debounced_journal));

    let mut active_session: Option<Arc<crate::cpcmd::ConnectedSftp>> = Some(Arc::new(conn));
    let (cancel_flag, cancel_watcher) = spawn_graceful_cancel_watcher();
    let mut stalled_retries: usize = 0;

    loop {
        if remaining.is_empty() {
            break;
        }
        if cancel_flag.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(s) = active_session.take() {
                let _ = s.sftp.close_session();
            }
            let job_id = {
                let mut jg = journal_mutex.lock().await;
                if let Some(dj) = jg.as_mut() {
                    dj.record_mut().phase = JobPhase::Transferring;
                    let _ = dj.flush_async().await;
                    Some(dj.job_id().to_string())
                } else {
                    fallback_job_id.clone()
                }
            };
            cancel_watcher.abort();
            progress.finish();
            if let Some(id) = job_id {
                bail!("upload paused on interrupt; remote .stage preserved (resume with: mh cp --resume {id})");
            }
            bail!("upload paused on interrupt; remote .stage preserved");
        }
        let session = if let Some(c) = active_session.take() {
            c
        } else {
            let delay = patient_retry_backoff_ms(
                stalled_retries.saturating_sub(1),
                args.wait_online,
                reconnects as u64,
            );
            progress.record_reconnect();
            progress.print_notice(&format!(
                "reconnecting upload session (attempt {stalled_retries}{}) in {delay}ms...",
                if args.wait_online {
                    " --wait-online".to_string()
                } else {
                    format!("/{}", args.max_retries)
                }
            ));
            tokio::time::sleep(Duration::from_millis(delay)).await;
            reconnects += 1;
            let reconnected = match connect_sftp_with_retries(
                connector,
                if args.wait_online {
                    1
                } else {
                    args.max_retries.saturating_sub(stalled_retries)
                },
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(e) if args.wait_online && !cancel_flag.load(std::sync::atomic::Ordering::Acquire) => {
                    progress.print_notice(&format!("target offline ({e}); waiting to reconnect..."));
                    stalled_retries = stalled_retries.saturating_add(1);
                    continue;
                }
                Err(e) => {
                    cancel_watcher.abort();
                    if let Some(dj) = journal_mutex.lock().await.as_mut() {
                        let _ = dj.flush_if_dirty_async().await;
                    }
                    return Err(e);
                }
            };
            Arc::new(reconnected)
        };
        let max_by_handles = session
            .sftp
            .max_open_handles
            .map(|h| (h / 2).max(1) as usize)
            .unwrap_or(usize::MAX);
        let max_workers = args.effective_jobs().min(max_by_handles).max(1);

        let states_arc = Arc::new(Mutex::new(std::mem::take(&mut upload_states)));
        let next_queue = Arc::new(Mutex::new(std::collections::VecDeque::from(remaining)));
        let failed_transient = Arc::new(Mutex::new(Vec::<usize>::new()));
        let fatal_err = Arc::new(Mutex::new(Option::<anyhow::Error>::None));
        let done_stats = Arc::new(Mutex::new((0usize, 0u64, 0u64)));

        let mut workers = FuturesUnordered::new();
        for slot in 0..max_workers {
            let sftp = session.clone();
            let q = next_queue.clone();
            let states_arc = states_arc.clone();
            let failed_t = failed_transient.clone();
            let fatal = fatal_err.clone();
            let done_stats = done_stats.clone();
            let progress = progress.clone();
            let j_mtx = journal_mutex.clone();
            let item_clone = planned_items.clone();

            workers.push(async move {
                loop {
                    if fatal.lock().await.is_some() {
                        break;
                    }
                    let idx = { q.lock().await.pop_front() };
                    let Some(idx) = idx else {
                        break;
                    };
                    let item = &item_clone[idx];
                    match &item.kind {
                        TransferItemKind::Symlink { target } => {
                            progress.start_worker(slot, &item.dst_path, 0, "symlink");
                            match create_remote_symlink_atomic(&sftp.sftp, target, &item.dst_path).await {
                                Ok(()) => {
                                    let mut ds = done_stats.lock().await;
                                    ds.0 += 1;
                                    progress.finish_worker(slot, true);
                                    let mut jg = j_mtx.lock().await;
                                    if let Some(dj) = jg.as_mut() {
                                        if let Some(ent) = dj.record_mut().entry_mut_by_key(&item.dst_path) {
                                            ent.status = FileJobStatus::Committed;
                                        }
                                        let _ = dj.save_async().await;
                                    }
                                }
                                Err(TransferAttemptErr::Transient(_)) => {
                                    progress.finish_worker(slot, false);
                                    failed_t.lock().await.push(idx);
                                    break;
                                }
                                Err(TransferAttemptErr::Fatal(e)) => {
                                    progress.finish_worker(slot, false);
                                    *fatal.lock().await = Some(e);
                                    break;
                                }
                            }
                        }
                        TransferItemKind::File { size } => {
                            let mut st = {
                                states_arc
                                    .lock()
                                    .await
                                    .remove(&idx)
                                    .expect("upload state missing")
                            };
                            progress.start_worker(slot, &item.dst_path, *size, "uploading");
                            let run_id_cp = st.run_id.clone();
                            let item_key_cp = item.dst_path.clone();
                            let j_mtx_cp = j_mtx.clone();
                            let res = upload_file_over_session_with_checkpoint(
                                &sftp.sftp,
                                &mut st,
                                Some((&progress, slot)),
                                move |part: String, uid: Option<u32>, acked: u64| {
                                    let j_mtx = j_mtx_cp.clone();
                                    let item_key = item_key_cp.clone();
                                    let run_id = run_id_cp.clone();
                                    async move {
                                        let mut jg = j_mtx.lock().await;
                                        if let Some(dj) = jg.as_mut() {
                                            if let Some(ent) =
                                                dj.record_mut().entry_mut_by_key(&item_key)
                                            {
                                                ent.status = FileJobStatus::Transferring;
                                                ent.run_id = run_id;
                                                ent.acked_bytes = acked;
                                                ent.remote_stage_part = Some(part);
                                                ent.remote_stage_uid = uid;
                                            }
                                            dj.flush_async().await.map_err(|e| {
                                                anyhow!("flush upload checkpoint journal: {e}")
                                            })?;
                                        }
                                        Ok(())
                                    }
                                },
                            )
                            .await;
                            match res {
                                Ok((bytes, sha)) => {
                                    let resumed = st.initial_resumed_from.unwrap_or(0);
                                    let mut ds = done_stats.lock().await;
                                    ds.0 += 1;
                                    ds.1 += bytes;
                                    ds.2 += resumed;
                                    progress.finish_worker(slot, true);

                                    let mut jg = j_mtx.lock().await;
                                    if let Some(dj) = jg.as_mut() {
                                        if let Some(ent) = dj.record_mut().entry_mut_by_key(&item.dst_path) {
                                            ent.status = FileJobStatus::Committed;
                                            ent.acked_bytes = bytes;
                                            ent.full_sha256 = Some(sha);
                                        }
                                        let _ = dj.save_async().await;
                                    }
                                }
                                Err(TransferAttemptErr::Transient(e)) => {
                                    let kept = st.known_contiguous_offset.unwrap_or(0);
                                    progress.reset_worker_bytes(slot, *size, kept);
                                    progress.finish_worker(slot, false);
                                    {
                                        let mut jg = j_mtx.lock().await;
                                        if let Some(dj) = jg.as_mut() {
                                            if let Some(ent) = dj.record_mut().entry_mut_by_key(&item.dst_path) {
                                                ent.status = FileJobStatus::Transferring;
                                                ent.run_id = st.run_id.clone();
                                                ent.acked_bytes = kept;
                                                ent.remote_stage_part = st.active_remote_part.clone();
                                                ent.remote_stage_uid = st.active_remote_uid;
                                            }
                                            let _ = dj.flush_async().await;
                                        }
                                    }
                                    states_arc.lock().await.insert(idx, st);
                                    failed_t.lock().await.push(idx);
                                    let _ = e;
                                    break;
                                }
                                Err(TransferAttemptErr::Fatal(e)) => {
                                    progress.finish_worker(slot, false);
                                    if let Some(ref part) = st.active_remote_part {
                                        safe_cleanup_remote_stage(&sftp.sftp, part, st.active_remote_uid).await;
                                    }
                                    *fatal.lock().await = Some(e);
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
        while workers.next().await.is_some() {}

        let (done_f, done_b, done_r) = *done_stats.lock().await;
        files_transferred += done_f;
        total_bytes_transferred += done_b;
        total_resumed += done_r;

        if let Some(err) = fatal_err.lock().await.take() {
            cancel_watcher.abort();
            if let Some(dj) = journal_mutex.lock().await.as_mut() {
                let _ = dj.flush_if_dirty_async().await;
            }
            let _ = session.sftp.close_session();
            progress.finish();
            return Err(err);
        }

        upload_states = Arc::try_unwrap(states_arc)
            .map(|m| m.into_inner())
            .unwrap_or_default();
        let mut rem = failed_transient.lock().await.clone();
        while let Some(idx) = next_queue.lock().await.pop_front() {
            rem.push(idx);
        }
        rem.sort_unstable();
        rem.dedup();
        remaining = rem;

        if remaining.is_empty() {
            active_session = Some(session);
            break;
        }

        let _ = session.sftp.close_session();
        // Progress-resetting retry budget: forward progress resets stalled retry counter!
        if done_b > 0 || done_f > 0 {
            stalled_retries = 1;
        } else {
            stalled_retries = stalled_retries.saturating_add(1);
        }
        if !args.wait_online && stalled_retries > args.max_retries {
            cancel_watcher.abort();
            let job_id = {
                let mut jg = journal_mutex.lock().await;
                if let Some(dj) = jg.as_mut() {
                    dj.record_mut().phase = JobPhase::Transferring;
                    let _ = dj.flush_async().await;
                    Some(dj.job_id().to_string())
                } else {
                    fallback_job_id.clone()
                }
            };
            progress.finish();
            if let Some(id) = job_id {
                bail!("upload paused after exceeding max retries; remote .stage preserved (resume with: mh cp --resume {id})");
            }
            bail!("upload paused after exceeding max retries; remote .stage preserved");
        }
    }
    cancel_watcher.abort();

    let final_session = match active_session.take() {
        Some(s) => s,
        None => Arc::new(connect_sftp_with_retries(connector, args.max_retries, true).await?),
    };

    // Apply directory modes & mtimes bottom-up when `-p` / `-a`.
    if args.effective_preserve() {
        for (dir_path, mode, atime, mtime) in planned_dirs.iter().rev() {
            let attrs = FileAttributes {
                permissions: mode.map(|m| m & 0o777),
                atime: atime.and_then(|s| u32::try_from(s).ok()),
                mtime: mtime.and_then(|s| u32::try_from(s).ok()),
                ..FileAttributes::empty()
            };
            if attrs.permissions.is_some() || attrs.atime.is_some() || attrs.mtime.is_some() {
                let _ = final_session.sftp.setstat(dir_path, attrs).await;
            }
        }
    }

    // Fail-closed `--delete`: executes ONLY after all transfers succeeded with 0 errors!
    let mut deleted_count = 0usize;
    if args.sync && args.delete && !delete_targets.is_empty() {
        {
            let mut jg = journal_mutex.lock().await;
            if let Some(dj) = jg.as_mut() {
                dj.record_mut().phase = JobPhase::Pruning;
                let _ = dj.flush_async().await;
            }
        }
        for (del_path, is_dir) in &delete_targets {
            let res = if *is_dir {
                final_session
                    .sftp
                    .rmdir(del_path)
                    .await
                    .with_context(|| format!("--delete rmdir {del_path:?}"))
            } else {
                final_session
                    .sftp
                    .remove(del_path)
                    .await
                    .with_context(|| format!("--delete remove {del_path:?}"))
            };
            if let Err(err) = res {
                if let Some(dj) = journal_mutex.lock().await.as_mut() {
                    let _ = dj.flush_if_dirty_async().await;
                }
                let _ = final_session.sftp.close_session();
                progress.finish();
                return Err(err);
            }
            deleted_count += 1;
        }
    }

    let _ = final_session.sftp.close_session();
    progress.finish();

    let job_id = {
        let mut jg = journal_mutex.lock().await;
        if let Some(dj) = jg.as_mut() {
            dj.record_mut().phase = JobPhase::Completed;
            let _ = dj.flush_async().await;
            Some(dj.job_id().to_string())
        } else {
            fallback_job_id.clone()
        }
    };
    emit_summary(
        args,
        &CpSummaryJson {
            job_id,
            files_transferred,
            files_skipped: skipped_count,
            files_deleted: deleted_count,
            bytes_transferred: total_bytes_transferred,
            resumed_bytes: total_resumed,
            reconnects,
            dry_run: false,
        },
    )?;
    Ok(0)
}

async fn classify_remote_upload_target(
    sftp: &SftpClient,
    local_src_path: &str,
    remote_target: &str,
    src_size: u64,
    src_mtime: Option<i64>,
    resumed_offset: Option<u64>,
    policy: SyncPolicy,
) -> Result<SyncAction> {
    let dst_meta = match sftp.lstat(remote_target).await {
        Ok(m) => Some(m),
        Err(ref e) if is_not_found_sftp_err(e) => None,
        Err(e) => {
            return Err(anyhow!(e))
                .with_context(|| format!("lstat remote target {remote_target:?}"));
        }
    };
    let (dst_exists, dst_is_dir, dst_size, dst_mtime) = match dst_meta {
        Some(m) => (true, m.is_dir(), m.size, m.mtime.map(i64::from)),
        None => (false, false, None, None),
    };
    let (src_sha, dst_sha) = if dst_exists
        && !dst_is_dir
        && policy.sync
        && policy.checksum
        && dst_size == Some(src_size)
    {
        let s = hash_file_sha256(Path::new(local_src_path))?;
        let d = hash_remote_range(sftp, remote_target, 0, src_size)
            .await
            .ok();
        (Some(s), d)
    } else {
        (None, None)
    };
    decide_file_action(
        dst_exists,
        dst_is_dir,
        src_size,
        src_mtime,
        dst_size,
        dst_mtime,
        resumed_offset,
        src_sha.as_deref(),
        dst_sha.as_deref(),
        policy,
    )
}

async fn ensure_remote_dir_parents(sftp: &SftpClient, dir: &str) -> Result<()> {
    if dir.is_empty() || dir == "." || dir == "/" {
        return Ok(());
    }
    let norm = dir.replace('\\', "/");
    let abs = norm.starts_with('/');
    let mut cur = if abs { "/".to_string() } else { String::new() };
    let attrs = FileAttributes {
        permissions: Some(0o755),
        ..FileAttributes::empty()
    };
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        cur = if cur.is_empty() {
            seg.to_string()
        } else if cur == "/" {
            format!("/{seg}")
        } else {
            format!("{cur}/{seg}")
        };
        match sftp.stat(&cur).await {
            Ok(m) if m.is_dir() => continue,
            Ok(_) => bail!("remote path {cur:?} exists and is not a directory"),
            Err(ref e) if is_not_found_sftp_err(e) => {
                if let Err(me) = sftp.mkdir(&cur, attrs.clone()).await
                    && !matches!(sftp.stat(&cur).await, Ok(m) if m.is_dir())
                {
                    return Err(anyhow!(me)).with_context(|| format!("mkdir remote {cur:?}"));
                }
            }
            Err(e) => return Err(anyhow!(e)).with_context(|| format!("stat remote {cur:?}")),
        }
    }
    Ok(())
}

/// Remote -> Local download / tree / sync engine.
async fn run_remote_to_local(
    args: &CpCliArgs,
    srcs: &[Endpoint],
    dst_ep: &Endpoint,
    resume_job: Option<JobRecord>,
) -> Result<i32> {
    let Endpoint::Remote(first_rem) = &srcs[0] else {
        bail!("expected remote source");
    };
    for ep in srcs {
        if let Endpoint::Remote(r) = ep {
            note_remote_user_if_custom(r.user.as_deref(), args.quiet);
        }
    }
    let Endpoint::Local { path: dst_local, .. } = dst_ep else {
        bail!("expected local destination");
    };

    let mut connector = if let Some(ref rec) = resume_job {
        MeshHarborSftpConnector::with_pinned(
            first_rem.device.clone(),
            args.session_secs,
            rec.src_resolved_node.clone(),
            rec.src_host_pubkey.clone(),
            rec.src_transport.as_deref(),
        )?
    } else {
        MeshHarborSftpConnector::new(first_rem.device.clone(), args.session_secs)
    };

    let filters = FilterSet::new(args.include.clone(), args.exclude.clone());
    let walk_opts = walk_opts_from_args(args);
    let policy = sync_policy_from_args(args);
    let bw = args.bwlimit_bytes_per_sec()?.map(|r| Arc::new(BandwidthLimiter::new(r)));

    run_remote_to_local_with_connector(
        args,
        &mut connector,
        srcs,
        dst_local,
        dst_ep.has_trailing_sep(),
        &filters,
        walk_opts,
        policy,
        bw,
        resume_job,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_remote_to_local_with_connector<C: SftpConnector>(
    args: &CpCliArgs,
    connector: &mut C,
    srcs: &[Endpoint],
    dst_local_raw: &Path,
    dst_trailing_sep: bool,
    filters: &FilterSet,
    walk_opts: WalkOptions,
    policy: SyncPolicy,
    bw: Option<Arc<BandwidthLimiter>>,
    resume_job: Option<JobRecord>,
    use_default_journal: bool,
) -> Result<i32> {
    let journal_store = if use_default_journal {
        JobJournalStore::open_default().ok()
    } else {
        None
    };
    run_remote_to_local_with_store(
        args,
        connector,
        srcs,
        dst_local_raw,
        dst_trailing_sep,
        filters,
        walk_opts,
        policy,
        bw,
        resume_job,
        journal_store,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_remote_to_local_with_store<C: SftpConnector>(
    args: &CpCliArgs,
    connector: &mut C,
    srcs: &[Endpoint],
    dst_local_raw: &Path,
    dst_trailing_sep: bool,
    filters: &FilterSet,
    walk_opts: WalkOptions,
    policy: SyncPolicy,
    bw: Option<Arc<BandwidthLimiter>>,
    resume_job: Option<JobRecord>,
    journal_store: Option<JobJournalStore>,
) -> Result<i32> {
    let dst_local_abs = absolutize_local_path_for_transfer(dst_local_raw, !dst_trailing_sep)?;
    let dst_local_ref = dst_local_abs.as_path();

    let conn = connect_sftp_with_retries(connector, args.max_retries, args.quiet).await?;
    let mut reconnects = 0usize;

    // Expand remote globs if `!args.literal`.
    let mut expanded_srcs: Vec<(String, bool)> = Vec::new();
    for ep in srcs {
        let Endpoint::Remote(r) = ep else {
            bail!("expected remote source");
        };
        let query = if r.path.is_empty() { "." } else { r.path.as_str() };
        if !args.literal && has_glob_meta(query) {
            for p in expand_remote_glob(&conn.sftp, query).await? {
                expanded_srcs.push((p, false));
            }
        } else {
            expanded_srcs.push((query.to_string(), ep.has_trailing_sep()));
        }
    }

    let dst_meta = std::fs::symlink_metadata(dst_local_ref).ok();
    let dst_exists_dir = dst_meta.as_ref().is_some_and(|m| m.is_dir());
    let dst_exists_file = dst_meta.as_ref().is_some_and(|m| !m.is_dir());
    if expanded_srcs.len() > 1 && dst_exists_file {
        bail!(
            "local destination {} is not a directory",
            dst_local_ref.display()
        );
    }

    let resume_map: BTreeMap<String, JournalEntry> = resume_job
        .as_ref()
        .map(|r| {
            r.entries
                .iter()
                .map(|e| (e.transfer_key().to_string(), e.clone()))
                .collect()
        })
        .unwrap_or_default();

    let scope = connector.target_scope().to_string();
    let mut planned_dirs: Vec<(PathBuf, Option<u32>, Option<i64>, Option<i64>)> = Vec::new();
    let mut planned_items: Vec<PlannedTransferItem> = Vec::new();
    let mut expected_dst_rels: HashSet<String> = HashSet::new();
    let mut sync_root_local: Option<PathBuf> = None;

    for (src_remote, src_trailing) in &expanded_srcs {
        let entries = walk_remote_source(&conn.sftp, src_remote, walk_opts, filters).await?;
        let src_is_dir = entries.first().is_some_and(|e| e.kind == EntryKind::Dir);
        let src_leaf = remote_parent_and_name(src_remote).1;

        let root_local = if expanded_srcs.len() > 1 {
            if !src_leaf.is_empty() {
                validate_safe_basename(src_leaf)?;
            }
            if src_is_dir {
                dst_local_ref.join(src_leaf)
            } else {
                dst_local_ref.to_path_buf()
            }
        } else if src_is_dir {
            if *src_trailing || (args.sync && !dst_trailing_sep) || !dst_exists_dir {
                if dst_exists_file {
                    bail!(
                        "cannot overwrite non-directory local {} with directory",
                        dst_local_ref.display()
                    );
                }
                dst_local_ref.to_path_buf()
            } else {
                validate_safe_basename(src_leaf)?;
                dst_local_ref.join(src_leaf)
            }
        } else {
            dst_local_ref.to_path_buf()
        };
        if sync_root_local.is_none() && src_is_dir && expanded_srcs.len() == 1 {
            sync_root_local = Some(root_local.clone());
        }

        for entry in entries {
            match entry.kind {
                EntryKind::Dir => {
                    let target_dir = if entry.rel_path.is_empty() {
                        root_local.clone()
                    } else {
                        expected_dst_rels.insert(entry.rel_path.clone());
                        join_rel_local(&root_local, &entry.rel_path)?
                    };
                    planned_dirs.push((
                        target_dir,
                        entry.mode,
                        entry.atime_secs,
                        entry.mtime_secs,
                    ));
                }
                EntryKind::File => {
                    let target_file = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || expanded_srcs.len() > 1 {
                            validate_safe_basename(src_leaf)?;
                            root_local.join(src_leaf)
                        } else {
                            root_local.clone()
                        }
                    } else {
                        expected_dst_rels.insert(entry.rel_path.clone());
                        join_rel_local(&root_local, &entry.rel_path)?
                    };
                    let target_str = target_file.to_string_lossy().to_string();
                    let (run_id, prev_status) = if let Some(je) = resume_map.get(&target_str) {
                        (je.run_id.clone(), Some(je.status))
                    } else {
                        (generate_run_id(), None)
                    };
                    if prev_status == Some(FileJobStatus::Committed) {
                        planned_items.push(PlannedTransferItem {
                            rel_path: entry.rel_path,
                            src_path: entry.abs_path,
                            dst_path: target_str,
                            kind: TransferItemKind::File { size: entry.size },
                            mode: entry.mode,
                            atime_secs: entry.atime_secs,
                            mtime_secs: entry.mtime_secs,
                            action: SyncAction::Skip {
                                reason: "already committed in resumed job".into(),
                            },
                            run_id,
                            resumed_stage_part: None,
                            resumed_stage_uid: None,
                            resumed_acked: entry.size,
                        });
                        continue;
                    }

                    // Check local staging `.part.meta` for potential resume offset.
                    let tag = part_tag("dn", &scope, &entry.abs_path, &target_str);
                    let stage_dir = local_stage_dir_path(&target_file, &tag);
                    let meta_path = stage_dir.join("data.part.meta");
                    let resumed_bytes = std::fs::read(&meta_path)
                        .ok()
                        .and_then(|b| {
                            serde_json::from_slice::<crate::cpcmd::DownloadMeta>(&b).ok()
                        })
                        .filter(|m| {
                            m.remote_size == entry.size
                                && m.prefix_bytes > 0
                                && m.prefix_bytes <= entry.size
                        })
                        .map(|m| m.prefix_bytes);

                    let action = classify_local_download_target(
                        &conn.sftp,
                        &entry.abs_path,
                        &target_file,
                        entry.size,
                        entry.mtime_secs,
                        resumed_bytes,
                        policy,
                    )
                    .await?;

                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_str,
                        kind: TransferItemKind::File { size: entry.size },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id,
                        resumed_stage_part: None,
                        resumed_stage_uid: None,
                        resumed_acked: resumed_bytes.unwrap_or(0),
                    });
                }
                EntryKind::Symlink { target } => {
                    let target_link = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || expanded_srcs.len() > 1 {
                            validate_safe_basename(src_leaf)?;
                            root_local.join(src_leaf)
                        } else {
                            root_local.clone()
                        }
                    } else {
                        expected_dst_rels.insert(entry.rel_path.clone());
                        join_rel_local(&root_local, &entry.rel_path)?
                    };
                    let action = if policy.ignore_existing {
                        match std::fs::symlink_metadata(&target_link) {
                            Ok(_) => SyncAction::Skip {
                                reason: "symlink exists (--ignore-existing)".into(),
                            },
                            Err(e) if e.kind() == ErrorKind::NotFound => SyncAction::Create,
                            Err(e) => {
                                return Err(anyhow!(e)).with_context(|| {
                                    format!("lstat local target {}", target_link.display())
                                });
                            }
                        }
                    } else {
                        SyncAction::Create
                    };
                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_link.to_string_lossy().to_string(),
                        kind: TransferItemKind::Symlink { target },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id: generate_run_id(),
                        resumed_stage_part: None,
                        resumed_stage_uid: None,
                        resumed_acked: 0,
                    });
                }
            }
        }
    }

    // Plan extraneous local deletions if `--sync --delete`.
    let mut delete_targets: Vec<(PathBuf, bool)> = Vec::new();
    if args.sync
        && args.delete
        && let Some(ref root_local) = sync_root_local
        && root_local.is_dir()
    {
        let existing_local = walk_local_source(
            root_local,
            WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: true,
                unsafe_links: true,
                max_depth: args.depth,
            },
            filters,
        )?;
        for e in existing_local {
            if e.rel_path.is_empty() {
                continue;
            }
            if !expected_dst_rels.contains(&e.rel_path) {
                delete_targets.push((PathBuf::from(&e.abs_path), e.kind == EntryKind::Dir));
            }
        }
        delete_targets.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.as_os_str().len().cmp(&a.0.as_os_str().len())));
        if let Some(max_del) = args.max_delete
            && delete_targets.len() > max_del
        {
            bail!(
                "refusing to delete {} extraneous local entries (exceeds --max-delete {max_del})",
                delete_targets.len()
            );
        }
    }

    if args.dry_run {
        let mut views = Vec::new();
        for item in &planned_items {
            let sz = match item.kind {
                TransferItemKind::File { size } => size,
                TransferItemKind::Symlink { .. } => 0,
            };
            let detail = match &item.action {
                SyncAction::Resume { offset } => Some(format!("from {offset}/{sz}")),
                SyncAction::Skip { reason } => Some(reason.clone()),
                _ => None,
            };
            views.push(PlannedOpView {
                action: item.action.tag(),
                src: item.src_path.clone(),
                dst: item.dst_path.clone(),
                size: sz,
                detail,
            });
        }
        for (del_path, _) in &delete_targets {
            views.push(PlannedOpView {
                action: "DELETE",
                src: String::new(),
                dst: del_path.to_string_lossy().to_string(),
                size: 0,
                detail: None,
            });
        }
        let _ = conn.sftp.close_session();
        format_and_print_dry_run(&views, args.json)?;
        return Ok(0);
    }

    if expanded_srcs.len() > 1 {
        tokio::fs::create_dir_all(dst_local_ref).await?;
    }
    for (dir_path, _, _, _) in &planned_dirs {
        tokio::fs::create_dir_all(dir_path).await?;
    }

    let journal_sources = sources_to_journal_strings(srcs, &args.paths, args.literal)?;
    let journal_dst = format_local_path_with_trailing(dst_local_ref, dst_trailing_sep);
    let journal_rec = reconcile_or_create_journal_record(
        args,
        JobDirection::Download,
        journal_sources,
        journal_dst,
        Some(connector.target_scope().to_string()),
        connector.pinned_node_id().map(str::to_string),
        connector.pinned_host_pubkey_openssh(),
        connector.pinned_transport_name().map(str::to_string),
        None,
        None,
        None,
        None,
        &planned_items,
        resume_job,
    );
    let fallback_job_id = Some(journal_rec.job_id.clone());
    let mut debounced_journal = journal_store.map(|store| DebouncedJournal::new(store, journal_rec));
    if let Some(dj) = debounced_journal.as_mut() {
        let _ = dj.flush_async().await;
    }

    let active_indices: Vec<usize> = planned_items
        .iter()
        .enumerate()
        .filter(|(_, item)| !matches!(item.action, SyncAction::Skip { .. }))
        .map(|(idx, _)| idx)
        .collect();
    let skipped_count = planned_items.len() - active_indices.len();
    let active_bytes: u64 = active_indices
        .iter()
        .map(|&idx| match planned_items[idx].kind {
            TransferItemKind::File { size } => size,
            _ => 0,
        })
        .sum();
    let progress = make_progress_tracker(args, active_indices.len(), active_bytes);

    let mut resumed_from_map: BTreeMap<usize, Option<u64>> = BTreeMap::new();
    let mut durable_offset_map: BTreeMap<usize, u64> = planned_items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.resumed_acked > 0)
        .map(|(idx, item)| (idx, item.resumed_acked))
        .collect();
    let mut remaining = active_indices;
    if !remaining.is_empty()
        && let Some(dj) = debounced_journal.as_mut()
    {
        dj.record_mut().phase = JobPhase::Transferring;
        let _ = dj.flush_async().await;
    }

    let mut active_session: Option<Arc<crate::cpcmd::ConnectedSftp>> = Some(Arc::new(conn));
    let mut files_transferred = 0usize;
    let mut total_bytes_transferred = 0u64;
    let mut total_resumed = 0u64;
    let journal_mutex = Arc::new(Mutex::new(debounced_journal));
    let (dl_cancel_flag, dl_cancel_watcher) = spawn_graceful_cancel_watcher();
    let mut dl_stalled_retries: usize = 0;

    loop {
        if remaining.is_empty() {
            break;
        }
        if dl_cancel_flag.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(s) = active_session.take() {
                let _ = s.sftp.close_session();
            }
            let job_id = {
                let mut jg = journal_mutex.lock().await;
                if let Some(dj) = jg.as_mut() {
                    dj.record_mut().phase = JobPhase::Transferring;
                    let _ = dj.flush_async().await;
                    Some(dj.job_id().to_string())
                } else {
                    fallback_job_id.clone()
                }
            };
            dl_cancel_watcher.abort();
            progress.finish();
            if let Some(id) = job_id {
                bail!("download paused on interrupt; local .stage preserved (resume with: mh cp --resume {id})");
            }
            bail!("download paused on interrupt; local .stage preserved");
        }
        let session = if let Some(c) = active_session.take() {
            c
        } else {
            let delay = patient_retry_backoff_ms(
                dl_stalled_retries.saturating_sub(1),
                args.wait_online,
                reconnects as u64,
            );
            progress.record_reconnect();
            progress.print_notice(&format!(
                "reconnecting download session (attempt {dl_stalled_retries}{}) in {delay}ms...",
                if args.wait_online {
                    " --wait-online".to_string()
                } else {
                    format!("/{}", args.max_retries)
                }
            ));
            tokio::time::sleep(Duration::from_millis(delay)).await;
            reconnects += 1;
            let reconnected = match connect_sftp_with_retries(
                connector,
                if args.wait_online {
                    1
                } else {
                    args.max_retries.saturating_sub(dl_stalled_retries)
                },
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(e) if args.wait_online && !dl_cancel_flag.load(std::sync::atomic::Ordering::Acquire) => {
                    progress.print_notice(&format!("target offline ({e}); waiting to reconnect..."));
                    dl_stalled_retries = dl_stalled_retries.saturating_add(1);
                    continue;
                }
                Err(e) => {
                    dl_cancel_watcher.abort();
                    if let Some(dj) = journal_mutex.lock().await.as_mut() {
                        let _ = dj.flush_if_dirty_async().await;
                    }
                    return Err(e);
                }
            };
            Arc::new(reconnected)
        };
        let max_by_handles = session
            .sftp
            .max_open_handles
            .map(|h| (h / 2).max(1) as usize)
            .unwrap_or(usize::MAX);

        // Multi-stream ranged download (`--streams auto|1..=8`):
        // - When direct kernel-overlay `bulk-channel` (`v2`/`v1`) is active, keep
        //   1 SSH session (zero extra SSH grant handshakes) and fan out adaptive
        //   parallel ranged bulk TCP streams directly over that single SFTP handle.
        // - On plain SFTP fallback (or `--compress` / `--bwlimit`), open extra
        //   independent SFTP sessions to work-steal 4 MiB extents.
        let constrained = is_constrained_host();
        let download_bulk_streams = if remaining.len() <= 1 {
            args.streams
        } else if remaining.len() == 2 {
            match args.streams {
                StreamsSpec::Auto => StreamsSpec::Fixed(2),
                StreamsSpec::Fixed(n) => StreamsSpec::Fixed(n.min(2)),
            }
        } else {
            StreamsSpec::Fixed(1)
        };
        let mut extra_sessions_vec: Vec<crate::cpcmd::ConnectedSftp> = Vec::new();
        if !constrained
            && remaining.len() == 1
            && let TransferItemKind::File { size } = planned_items[remaining[0]].kind
        {
            let will_compress =
                args.compress && !is_already_compressed_path(&planned_items[remaining[0]].src_path);
            let bulk_active = session.sftp.can_use_bulk_channel() && !will_compress && bw.is_none();
            if !bulk_active {
                let desired = args.resolve_download_streams_for(size, constrained);
                if desired > 1 {
                    let prev_durable = durable_offset_map.get(&remaining[0]).copied().unwrap_or(0);
                    let rem_bytes = size.saturating_sub(prev_durable);
                    let useful = rem_bytes.div_ceil(MULTISTREAM_EXTENT_BYTES).max(1) as usize;
                    let target = desired.min(useful);
                    if target > 1 {
                        extra_sessions_vec = open_extra_download_sessions(connector, target).await;
                    }
                }
            }
        }
        let extra_sessions = Arc::new(extra_sessions_vec);
        let max_workers = if !extra_sessions.is_empty() {
            1
        } else {
            args.effective_jobs().min(max_by_handles).max(1)
        };

        let resumed_from_arc = Arc::new(Mutex::new(std::mem::take(&mut resumed_from_map)));
        let durable_offset_arc = Arc::new(Mutex::new(std::mem::take(&mut durable_offset_map)));
        let next_queue = Arc::new(Mutex::new(std::collections::VecDeque::from(remaining)));
        let failed_transient = Arc::new(Mutex::new(Vec::<usize>::new()));
        let fatal_err = Arc::new(Mutex::new(Option::<anyhow::Error>::None));
        let done_stats = Arc::new(Mutex::new((0usize, 0u64, 0u64)));
        let preserve = args.effective_preserve();
        let compress = args.compress;
        let verify = args.verify;
        let concurrency = args.effective_concurrency();

        let mut workers = FuturesUnordered::new();
        for slot in 0..max_workers {
            let sftp = session.clone();
            let extra_sftps = extra_sessions.clone();
            let q = next_queue.clone();
            let resumed_from_arc = resumed_from_arc.clone();
            let durable_offset_arc = durable_offset_arc.clone();
            let failed_t = failed_transient.clone();
            let fatal = fatal_err.clone();
            let done_stats = done_stats.clone();
            let progress = progress.clone();
            let j_mtx = journal_mutex.clone();
            let item_clone = planned_items.clone();
            let scope = scope.clone();
            let bw_clone = bw.clone();
            let worker_cancel = dl_cancel_flag.clone();

            workers.push(async move {
                loop {
                    if fatal.lock().await.is_some()
                        || worker_cancel.load(std::sync::atomic::Ordering::Acquire)
                    {
                        break;
                    }
                    let idx = { q.lock().await.pop_front() };
                    let Some(idx) = idx else {
                        break;
                    };
                    let item = &item_clone[idx];
                    match &item.kind {
                        TransferItemKind::Symlink { target } => {
                            let link_path = PathBuf::from(&item.dst_path);
                            if let Some(parent) = link_path.parent()
                                && !parent.as_os_str().is_empty()
                                && let Err(e) = tokio::fs::create_dir_all(parent).await
                            {
                                *fatal.lock().await = Some(anyhow!(e).context(format!(
                                    "creating parent directory {}",
                                    parent.display()
                                )));
                                break;
                            }
                            if let Err(e) = create_local_symlink(target, &link_path) {
                                *fatal.lock().await = Some(e);
                                break;
                            }
                            let mut ds = done_stats.lock().await;
                            ds.0 += 1;
                            let mut jg = j_mtx.lock().await;
                            if let Some(dj) = jg.as_mut() {
                                if let Some(ent) = dj.record_mut().entry_mut_by_key(&item.dst_path) {
                                    ent.status = FileJobStatus::Committed;
                                }
                                let _ = dj.save_async().await;
                            }
                        }
                        TransferItemKind::File { size } => {
                            let local_dst = PathBuf::from(&item.dst_path);
                            if let Some(parent) = local_dst.parent()
                                && !parent.as_os_str().is_empty()
                                && let Err(e) = tokio::fs::create_dir_all(parent).await
                            {
                                *fatal.lock().await = Some(anyhow!(e).context(format!(
                                    "creating parent directory {}",
                                    parent.display()
                                )));
                                break;
                            }
                            let tag = part_tag("dn", &scope, &item.src_path, &item.dst_path);
                            let local_stage_dir = local_stage_dir_path(&local_dst, &tag);
                            let pinned_stage =
                                match open_local_private_stage_dir_pinned(&local_stage_dir) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        *fatal.lock().await = Some(e);
                                        break;
                                    }
                                };
                            let lock_file = match local_lock_path(&tag) {
                                Ok(p) => p,
                                Err(e) => {
                                    drop(pinned_stage);
                                    *fatal.lock().await = Some(e);
                                    break;
                                }
                            };
                            let local_lock = match LocalLockGuard::acquire(&lock_file) {
                                Ok(g) => g,
                                Err(e) => {
                                    drop(pinned_stage);
                                    *fatal.lock().await = Some(e);
                                    break;
                                }
                            };
                            let initial_resumed_from =
                                resumed_from_arc.lock().await.get(&idx).copied().flatten();
                            let prev_durable =
                                durable_offset_arc.lock().await.get(&idx).copied().unwrap_or(0);
                            let mut st = DownloadFileState {
                                remote_src: item.src_path.clone(),
                                local_dst,
                                local_stage_dir: local_stage_dir.clone(),
                                pinned_stage: Arc::new(pinned_stage),
                                _local_lock: local_lock,
                                preserve,
                                compress,
                                verify,
                                concurrency,
                                streams: download_bulk_streams,
                                bw: bw_clone.clone(),
                                initial_resumed_from,
                                durable_offset: prev_durable,
                            };

                            progress.start_worker(slot, &item.src_path, *size, "downloading");
                            let res = if !extra_sftps.is_empty() {
                                let mut sftp_refs: Vec<&SftpClient> =
                                    Vec::with_capacity(1 + extra_sftps.len());
                                sftp_refs.push(&sftp.sftp);
                                for extra in extra_sftps.iter() {
                                    sftp_refs.push(&extra.sftp);
                                }
                                download_file_over_sessions_with_cancel(
                                    &sftp_refs,
                                    &mut st,
                                    Some((&progress, slot)),
                                    Some(worker_cancel.as_ref()),
                                )
                                .await
                            } else {
                                download_file_over_sessions_with_cancel(
                                    &[&sftp.sftp],
                                    &mut st,
                                    Some((&progress, slot)),
                                    Some(worker_cancel.as_ref()),
                                )
                                .await
                            };
                            let next_resumed = st.initial_resumed_from;
                            let durable_offset = st.durable_offset;
                            let stage_dir = st.local_stage_dir.clone();
                            // Release PinnedStageDir & LocalLockGuard FDs immediately!
                            drop(st);
                            match res {
                                Ok((bytes, sha)) => {
                                    let resumed = next_resumed.unwrap_or(0);
                                    let _ = tokio::fs::remove_dir(&stage_dir).await;

                                    let mut ds = done_stats.lock().await;
                                    ds.0 += 1;
                                    ds.1 += bytes;
                                    ds.2 += resumed;
                                    progress.finish_worker(slot, true);

                                    let mut jg = j_mtx.lock().await;
                                    if let Some(dj) = jg.as_mut() {
                                        if let Some(ent) =
                                            dj.record_mut().entry_mut_by_key(&item.dst_path)
                                        {
                                            ent.status = FileJobStatus::Committed;
                                            ent.acked_bytes = bytes;
                                            ent.full_sha256 = Some(sha);
                                        }
                                        let _ = dj.save_async().await;
                                    }
                                }
                                Err(TransferAttemptErr::Transient(_)) => {
                                    progress.finish_worker(slot, false);
                                    resumed_from_arc.lock().await.insert(idx, next_resumed);
                                    durable_offset_arc.lock().await.insert(idx, durable_offset);
                                    {
                                        let mut jg = j_mtx.lock().await;
                                        if let Some(dj) = jg.as_mut() {
                                            if let Some(ent) =
                                                dj.record_mut().entry_mut_by_key(&item.dst_path)
                                            {
                                                ent.status = FileJobStatus::Transferring;
                                                ent.acked_bytes = durable_offset;
                                            }
                                            let _ = dj.flush_async().await;
                                        }
                                    }
                                    failed_t.lock().await.push(idx);
                                    break;
                                }
                                Err(TransferAttemptErr::Fatal(e)) => {
                                    progress.finish_worker(slot, false);
                                    *fatal.lock().await = Some(e);
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
        while workers.next().await.is_some() {}
        for extra in extra_sessions.iter() {
            let _ = extra.sftp.close_session();
        }

        let (done_f, done_b, done_r) = *done_stats.lock().await;
        files_transferred += done_f;
        total_bytes_transferred += done_b;
        total_resumed += done_r;

        if let Some(err) = fatal_err.lock().await.take() {
            dl_cancel_watcher.abort();
            if let Some(dj) = journal_mutex.lock().await.as_mut() {
                let _ = dj.flush_if_dirty_async().await;
            }
            let _ = session.sftp.close_session();
            progress.finish();
            return Err(err);
        }

        resumed_from_map = Arc::try_unwrap(resumed_from_arc)
            .map(|m| m.into_inner())
            .unwrap_or_default();
        durable_offset_map = Arc::try_unwrap(durable_offset_arc)
            .map(|m| m.into_inner())
            .unwrap_or_default();
        let mut rem = failed_transient.lock().await.clone();
        while let Some(idx) = next_queue.lock().await.pop_front() {
            rem.push(idx);
        }
        rem.sort_unstable();
        rem.dedup();
        remaining = rem;

        if remaining.is_empty() {
            active_session = Some(session);
            break;
        }

        let _ = session.sftp.close_session();
        if done_b > 0 || done_f > 0 {
            dl_stalled_retries = 1;
        } else {
            dl_stalled_retries = dl_stalled_retries.saturating_add(1);
        }
        if !args.wait_online && dl_stalled_retries > args.max_retries {
            dl_cancel_watcher.abort();
            let job_id = {
                let mut jg = journal_mutex.lock().await;
                if let Some(dj) = jg.as_mut() {
                    dj.record_mut().phase = JobPhase::Transferring;
                    let _ = dj.flush_async().await;
                    Some(dj.job_id().to_string())
                } else {
                    fallback_job_id.clone()
                }
            };
            progress.finish();
            if let Some(id) = job_id {
                bail!("download paused after exceeding max retries; local .stage preserved (resume with: mh cp --resume {id})");
            }
            bail!("download paused after exceeding max retries; local .stage preserved");
        }
    }
    dl_cancel_watcher.abort();

    if let Some(session) = active_session.take() {
        let _ = session.sftp.close_session();
    }
    if args.effective_preserve() {
        for (dir_path, mode, atime, mtime) in planned_dirs.iter().rev() {
            apply_local_dir_metadata(dir_path, *mode, *atime, *mtime);
        }
    }

    // Fail-closed `--delete`: executes ONLY after all transfers succeeded with 0 errors!
    let mut deleted_count = 0usize;
    if args.sync && args.delete && !delete_targets.is_empty() {
        {
            let mut jg = journal_mutex.lock().await;
            if let Some(dj) = jg.as_mut() {
                dj.record_mut().phase = JobPhase::Pruning;
                let _ = dj.flush_async().await;
            }
        }
        for (del_path, is_dir) in &delete_targets {
            let res = if *is_dir {
                tokio::fs::remove_dir(del_path)
                    .await
                    .with_context(|| format!("--delete rmdir {}", del_path.display()))
            } else {
                tokio::fs::remove_file(del_path)
                    .await
                    .with_context(|| format!("--delete remove {}", del_path.display()))
            };
            if let Err(err) = res {
                if let Some(dj) = journal_mutex.lock().await.as_mut() {
                    let _ = dj.flush_if_dirty_async().await;
                }
                progress.finish();
                return Err(err);
            }
            deleted_count += 1;
        }
    }

    progress.finish();
    let job_id = {
        let mut jg = journal_mutex.lock().await;
        if let Some(dj) = jg.as_mut() {
            dj.record_mut().phase = JobPhase::Completed;
            let _ = dj.flush_async().await;
            Some(dj.job_id().to_string())
        } else {
            fallback_job_id.clone()
        }
    };
    emit_summary(
        args,
        &CpSummaryJson {
            job_id,
            files_transferred,
            files_skipped: skipped_count,
            files_deleted: deleted_count,
            bytes_transferred: total_bytes_transferred,
            resumed_bytes: total_resumed,
            reconnects,
            dry_run: false,
        },
    )?;
    Ok(0)
}

async fn classify_local_download_target(
    sftp: &SftpClient,
    remote_src: &str,
    local_dst: &Path,
    src_size: u64,
    src_mtime: Option<i64>,
    resumed_offset: Option<u64>,
    policy: SyncPolicy,
) -> Result<SyncAction> {
    let dst_meta = std::fs::symlink_metadata(local_dst).ok();
    let (dst_exists, dst_is_dir, dst_size, dst_mtime) = match dst_meta {
        Some(m) => (
            true,
            m.is_dir(),
            Some(m.len()),
            m.modified().ok().and_then(system_time_to_unix_secs),
        ),
        None => (false, false, None, None),
    };
    let (src_sha, dst_sha) = if dst_exists
        && !dst_is_dir
        && policy.sync
        && policy.checksum
        && dst_size == Some(src_size)
    {
        let s = hash_remote_range(sftp, remote_src, 0, src_size).await.ok();
        let d = hash_file_sha256(local_dst).ok();
        (s, d)
    } else {
        (None, None)
    };
    decide_file_action(
        dst_exists,
        dst_is_dir,
        src_size,
        src_mtime,
        dst_size,
        dst_mtime,
        resumed_offset,
        src_sha.as_deref(),
        dst_sha.as_deref(),
        policy,
    )
}

fn create_local_symlink(target: &str, link_path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(link_path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
            bail!(
                "cannot replace directory {} with symlink",
                link_path.display()
            );
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(anyhow!(e))
                .with_context(|| format!("lstat symlink destination {}", link_path.display()));
        }
    }

    let parent = link_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".meshharbor-symlink-{}", generate_run_id()));

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, &tmp_path).with_context(|| {
            format!(
                "creating symlink {} -> {target}",
                link_path.display()
            )
        })?;
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, &tmp_path).with_context(|| {
            format!(
                "creating symlink {} -> {target}",
                link_path.display()
            )
        })?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, &tmp_path);
        bail!("symlinks are not supported on this platform")
    }

    #[cfg(any(unix, windows))]
    {
        if let Err(e) = std::fs::rename(&tmp_path, link_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(anyhow!(e)).with_context(|| {
                format!(
                    "atomically committing symlink {} -> {target}",
                    link_path.display()
                )
            });
        }
        Ok(())
    }
}

fn apply_local_dir_metadata(
    dir_path: &Path,
    mode: Option<u32>,
    atime_secs: Option<i64>,
    mtime_secs: Option<i64>,
) {
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir_path, std::fs::Permissions::from_mode(m & 0o777));
    }
    #[cfg(not(unix))]
    let _ = mode;
    if let Ok(f) = std::fs::File::open(dir_path) {
        let mut times = std::fs::FileTimes::new();
        let mut set_any = false;
        if let Some(a) = unix_secs_to_system_time(atime_secs) {
            times = times.set_accessed(a);
            set_any = true;
        }
        if let Some(m) = unix_secs_to_system_time(mtime_secs) {
            times = times.set_modified(m);
            set_any = true;
        }
        if set_any {
            let _ = f.set_times(times);
        }
    }
}

/// Local -> Local copy / sync engine (reusing atomic staging + `-p` + `--verify` + `--delete`).
pub async fn run_local_to_local(
    args: &CpCliArgs,
    srcs: &[Endpoint],
    dst_ep: &Endpoint,
) -> Result<i32> {
    let Endpoint::Local { path: dst_local_raw, .. } = dst_ep else {
        bail!("expected local destination");
    };
    let dst_trailing_sep = dst_ep.has_trailing_sep();
    let filters = FilterSet::new(args.include.clone(), args.exclude.clone());
    let walk_opts = walk_opts_from_args(args);
    let policy = sync_policy_from_args(args);
    let bw = args.bwlimit_bytes_per_sec()?.map(|r| Arc::new(BandwidthLimiter::new(r)));

    let resolved_srcs = resolve_local_sources(srcs, args.literal)?;
    if resolved_srcs.is_empty() {
        bail!("no local source files matched");
    }

    if args.delete {
        let dst_canon = canonicalize_local_path_allow_missing(dst_local_raw)?;
        for (src_path, _) in &resolved_srcs {
            let src_canon = canonicalize_local_path_allow_missing(src_path)?;
            if local_roots_overlap(&src_canon, &dst_canon) {
                bail!(
                    "refusing destructive --delete sync with overlapping local roots: source {} and destination {}",
                    src_canon.display(),
                    dst_canon.display()
                );
            }
        }
    }

    let dst_local = absolutize_local_path_for_transfer(dst_local_raw, !dst_trailing_sep)?;
    let dst_local_raw = dst_local.as_path();

    let dst_meta = std::fs::symlink_metadata(dst_local_raw).ok();
    let dst_exists_dir = dst_meta.as_ref().is_some_and(|m| m.is_dir());
    let dst_exists_file = dst_meta.as_ref().is_some_and(|m| !m.is_dir());
    if resolved_srcs.len() > 1 && dst_exists_file {
        bail!("destination {} is not a directory", dst_local_raw.display());
    }

    let mut planned_dirs: Vec<(PathBuf, Option<u32>, Option<i64>, Option<i64>)> = Vec::new();
    let mut planned_items: Vec<PlannedTransferItem> = Vec::new();
    let mut expected_dst_rels: HashSet<String> = HashSet::new();
    let mut sync_root_local: Option<PathBuf> = None;

    for (src_path, src_trailing) in &resolved_srcs {
        let entries = walk_local_source(src_path, walk_opts, &filters)?;
        let src_is_dir = entries.first().is_some_and(|e| e.kind == EntryKind::Dir);
        let src_leaf = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("item");
        let root_local = if resolved_srcs.len() > 1 {
            if src_is_dir {
                dst_local_raw.join(src_leaf)
            } else {
                dst_local_raw.to_path_buf()
            }
        } else if src_is_dir {
            if *src_trailing || (args.sync && !dst_trailing_sep) || !dst_exists_dir {
                if dst_exists_file {
                    bail!("cannot overwrite non-directory {} with directory", dst_local_raw.display());
                }
                dst_local_raw.to_path_buf()
            } else {
                dst_local_raw.join(src_leaf)
            }
        } else {
            dst_local_raw.to_path_buf()
        };
        if sync_root_local.is_none() && src_is_dir && resolved_srcs.len() == 1 {
            sync_root_local = Some(root_local.clone());
        }

        for entry in entries {
            match entry.kind {
                EntryKind::Dir => {
                    let target_dir = if entry.rel_path.is_empty() {
                        root_local.clone()
                    } else {
                        expected_dst_rels.insert(entry.rel_path.clone());
                        join_rel_local(&root_local, &entry.rel_path)?
                    };
                    planned_dirs.push((target_dir, entry.mode, entry.atime_secs, entry.mtime_secs));
                }
                EntryKind::File => {
                    let target_file = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || resolved_srcs.len() > 1 {
                            root_local.join(src_leaf)
                        } else {
                            root_local.clone()
                        }
                    } else {
                        expected_dst_rels.insert(entry.rel_path.clone());
                        join_rel_local(&root_local, &entry.rel_path)?
                    };
                    let dmeta = std::fs::symlink_metadata(&target_file).ok();
                    let (de, dd, ds, dm) = match dmeta {
                        Some(m) => (
                            true,
                            m.is_dir(),
                            Some(m.len()),
                            m.modified().ok().and_then(system_time_to_unix_secs),
                        ),
                        None => (false, false, None, None),
                    };
                    let (s_sha, d_sha) = if de && !dd && policy.sync && policy.checksum && ds == Some(entry.size) {
                        (
                            hash_file_sha256(Path::new(&entry.abs_path)).ok(),
                            hash_file_sha256(&target_file).ok(),
                        )
                    } else {
                        (None, None)
                    };
                    let action = decide_file_action(
                        de,
                        dd,
                        entry.size,
                        entry.mtime_secs,
                        ds,
                        dm,
                        None,
                        s_sha.as_deref(),
                        d_sha.as_deref(),
                        policy,
                    )?;
                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_file.to_string_lossy().to_string(),
                        kind: TransferItemKind::File { size: entry.size },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id: generate_run_id(),
                        resumed_stage_part: None,
                        resumed_stage_uid: None,
                        resumed_acked: 0,
                    });
                }
                EntryKind::Symlink { target } => {
                    let target_link = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || resolved_srcs.len() > 1 {
                            root_local.join(src_leaf)
                        } else {
                            root_local.clone()
                        }
                    } else {
                        expected_dst_rels.insert(entry.rel_path.clone());
                        join_rel_local(&root_local, &entry.rel_path)?
                    };
                    let action = if policy.ignore_existing {
                        match std::fs::symlink_metadata(&target_link) {
                            Ok(_) => SyncAction::Skip {
                                reason: "symlink exists (--ignore-existing)".into(),
                            },
                            Err(e) if e.kind() == ErrorKind::NotFound => SyncAction::Create,
                            Err(e) => {
                                return Err(anyhow!(e)).with_context(|| {
                                    format!("lstat local target {}", target_link.display())
                                });
                            }
                        }
                    } else {
                        SyncAction::Create
                    };
                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_link.to_string_lossy().to_string(),
                        kind: TransferItemKind::Symlink { target },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id: generate_run_id(),
                        resumed_stage_part: None,
                        resumed_stage_uid: None,
                        resumed_acked: 0,
                    });
                }
            }
        }
    }

    let mut delete_targets: Vec<(PathBuf, bool)> = Vec::new();
    if args.sync
        && args.delete
        && let Some(ref root_local) = sync_root_local
        && root_local.is_dir()
    {
        let existing_local = walk_local_source(
            root_local,
            WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: true,
                unsafe_links: true,
                max_depth: args.depth,
            },
            &filters,
        )?;
        for e in existing_local {
            if !e.rel_path.is_empty() && !expected_dst_rels.contains(&e.rel_path) {
                delete_targets.push((PathBuf::from(&e.abs_path), e.kind == EntryKind::Dir));
            }
        }
        delete_targets.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.as_os_str().len().cmp(&a.0.as_os_str().len())));
        if let Some(max_del) = args.max_delete
            && delete_targets.len() > max_del
        {
            bail!(
                "refusing to delete {} extraneous local entries (exceeds --max-delete {max_del})",
                delete_targets.len()
            );
        }
    }

    if args.dry_run {
        let mut views = Vec::new();
        for item in &planned_items {
            let sz = match item.kind {
                TransferItemKind::File { size } => size,
                TransferItemKind::Symlink { .. } => 0,
            };
            let detail = match &item.action {
                SyncAction::Skip { reason } => Some(reason.clone()),
                _ => None,
            };
            views.push(PlannedOpView {
                action: item.action.tag(),
                src: item.src_path.clone(),
                dst: item.dst_path.clone(),
                size: sz,
                detail,
            });
        }
        for (del_path, _) in &delete_targets {
            views.push(PlannedOpView {
                action: "DELETE",
                src: String::new(),
                dst: del_path.to_string_lossy().to_string(),
                size: 0,
                detail: None,
            });
        }
        format_and_print_dry_run(&views, args.json)?;
        return Ok(0);
    }

    if resolved_srcs.len() > 1 {
        tokio::fs::create_dir_all(dst_local_raw).await?;
    }
    for (dir_path, _, _, _) in &planned_dirs {
        tokio::fs::create_dir_all(dir_path).await?;
    }

    let active: Vec<PlannedTransferItem> = planned_items
        .iter()
        .filter(|i| !matches!(i.action, SyncAction::Skip { .. }))
        .cloned()
        .collect();
    let skipped_count = planned_items.len() - active.len();
    let total_bytes: u64 = active
        .iter()
        .map(|i| match i.kind {
            TransferItemKind::File { size } => size,
            _ => 0,
        })
        .sum();
    let progress = make_progress_tracker(args, active.len(), total_bytes);
    let preserve = args.effective_preserve();
    let verify = args.verify;

    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(active)));
    let stats = Arc::new(Mutex::new((0usize, 0u64)));
    let mut workers = FuturesUnordered::new();
    for slot in 0..args.effective_jobs() {
        let q = queue.clone();
        let stats = stats.clone();
        let progress = progress.clone();
        let bw = bw.clone();
        workers.push(async move {
            loop {
                let item = { q.lock().await.pop_front() };
                let Some(item) = item else {
                    break;
                };
                match item.kind {
                    TransferItemKind::Symlink { target } => {
                        create_local_symlink(&target, Path::new(&item.dst_path))?;
                        let mut st = stats.lock().await;
                        st.0 += 1;
                    }
                    TransferItemKind::File { size } => {
                        progress.start_worker(slot, &item.dst_path, size, "copying");
                        let src = PathBuf::from(&item.src_path);
                        let dst = PathBuf::from(&item.dst_path);
                        if let Some(parent) = dst.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            tokio::fs::create_dir_all(parent).await?;
                        }
                        let tag = part_tag("l2l", "local", &item.src_path, &item.dst_path);
                        let stage_dir = local_stage_dir_path(&dst, &tag);
                        let pinned = open_local_private_stage_dir_pinned(&stage_dir)?;
                        let lock = LocalLockGuard::acquire(&local_lock_path(&tag)?)?;
                        let part = pinned.open_private_file("data.part", true, true, true)?;
                        let mut async_part = tokio::fs::File::from_std(part);
                        async_part.set_len(0).await?;
                        let mut src_file = tokio::fs::File::open(&src).await?;
                        let mut buf = vec![0u8; 256 * 1024];
                        let mut hasher = Sha256::new();
                        let mut copied = 0u64;
                        loop {
                            let n = src_file.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            if let Some(ref limiter) = bw {
                                limiter.acquire(n).await;
                            }
                            async_part.write_all(&buf[..n]).await?;
                            hasher.update(&buf[..n]);
                            copied += n as u64;
                            progress.advance_worker(slot, n as u64, copied);
                        }
                        async_part.flush().await?;
                        async_part.sync_all().await?;
                        let expected_sha = hex::encode(hasher.finalize());
                        let std_part = async_part.into_std().await;
                        let times = if preserve {
                            Some((
                                unix_secs_to_system_time(item.atime_secs),
                                unix_secs_to_system_time(item.mtime_secs),
                            ))
                        } else {
                            None
                        };
                        commit_local_atomic_with_opts(
                            std_part,
                            &pinned,
                            "data.part",
                            &dst,
                            item.mode,
                            preserve,
                            times,
                        )?;
                        drop(pinned);
                        drop(lock);
                        let _ = tokio::fs::remove_dir(&stage_dir).await;
                        if verify {
                            let actual_sha = hash_file_sha256(&dst)?;
                            if actual_sha != expected_sha {
                                bail!(
                                    "post-commit --verify mismatch on {}: expected {expected_sha}, got {actual_sha}",
                                    dst.display()
                                );
                            }
                        }
                        let mut st = stats.lock().await;
                        st.0 += 1;
                        st.1 += copied;
                        progress.finish_worker(slot, true);
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(res) = workers.next().await {
        res?;
    }

    if preserve {
        for (dir_path, mode, atime, mtime) in planned_dirs.iter().rev() {
            apply_local_dir_metadata(dir_path, *mode, *atime, *mtime);
        }
    }

    let mut deleted_count = 0usize;
    if args.sync && args.delete && !delete_targets.is_empty() {
        for (del_path, is_dir) in &delete_targets {
            if *is_dir {
                tokio::fs::remove_dir(del_path).await?;
            } else {
                tokio::fs::remove_file(del_path).await?;
            }
            deleted_count += 1;
        }
    }

    progress.finish();
    let (files_transferred, bytes_transferred) = *stats.lock().await;
    emit_summary(
        args,
        &CpSummaryJson {
            job_id: None,
            files_transferred,
            files_skipped: skipped_count,
            files_deleted: deleted_count,
            bytes_transferred,
            resumed_bytes: 0,
            reconnects: 0,
            dry_run: false,
        },
    )?;
    Ok(0)
}

/// Remote -> Remote zero-local-disk tree/sync engine.
async fn run_remote_to_remote(
    args: &CpCliArgs,
    srcs: &[Endpoint],
    dst_device: &str,
    dst_ep: &Endpoint,
    resume_job: Option<JobRecord>,
) -> Result<i32> {
    let Endpoint::Remote(first_src) = &srcs[0] else {
        bail!("expected remote source");
    };
    for ep in srcs {
        if let Endpoint::Remote(r) = ep {
            note_remote_user_if_custom(r.user.as_deref(), args.quiet);
        }
    }
    let Endpoint::Remote(dst_rem) = dst_ep else {
        bail!("expected remote destination");
    };
    note_remote_user_if_custom(dst_rem.user.as_deref(), args.quiet);

    let (mut src_conn, mut dst_conn) = if let Some(ref rec) = resume_job {
        (
            MeshHarborSftpConnector::with_pinned(
                first_src.device.clone(),
                args.session_secs,
                rec.src_resolved_node.clone(),
                rec.src_host_pubkey.clone(),
                rec.src_transport.as_deref(),
            )?,
            MeshHarborSftpConnector::with_pinned(
                dst_device.to_string(),
                args.session_secs,
                rec.dst_resolved_node.clone(),
                rec.dst_host_pubkey.clone(),
                rec.dst_transport.as_deref(),
            )?,
        )
    } else {
        (
            MeshHarborSftpConnector::new(first_src.device.clone(), args.session_secs),
            MeshHarborSftpConnector::new(dst_device.to_string(), args.session_secs),
        )
    };

    let filters = FilterSet::new(args.include.clone(), args.exclude.clone());
    let walk_opts = walk_opts_from_args(args);
    let policy = sync_policy_from_args(args);
    let bw = args.bwlimit_bytes_per_sec()?.map(|r| Arc::new(BandwidthLimiter::new(r)));

    run_remote_to_remote_with_connectors(
        args,
        &mut src_conn,
        &mut dst_conn,
        srcs,
        &dst_rem.path,
        dst_ep.has_trailing_sep(),
        &filters,
        walk_opts,
        policy,
        bw,
        resume_job,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_remote_to_remote_with_connectors<C1: SftpConnector, C2: SftpConnector>(
    args: &CpCliArgs,
    src_conn: &mut C1,
    dst_conn: &mut C2,
    srcs: &[Endpoint],
    dst_remote_raw: &str,
    dst_trailing_sep: bool,
    filters: &FilterSet,
    walk_opts: WalkOptions,
    policy: SyncPolicy,
    bw: Option<Arc<BandwidthLimiter>>,
    resume_job: Option<JobRecord>,
    use_default_journal: bool,
) -> Result<i32> {
    let journal_store = if use_default_journal {
        JobJournalStore::open_default().ok()
    } else {
        None
    };
    run_remote_to_remote_with_store(
        args,
        src_conn,
        dst_conn,
        srcs,
        dst_remote_raw,
        dst_trailing_sep,
        filters,
        walk_opts,
        policy,
        bw,
        resume_job,
        journal_store,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_remote_to_remote_with_store<C1: SftpConnector, C2: SftpConnector>(
    args: &CpCliArgs,
    src_conn: &mut C1,
    dst_conn: &mut C2,
    srcs: &[Endpoint],
    dst_remote_raw: &str,
    dst_trailing_sep: bool,
    filters: &FilterSet,
    walk_opts: WalkOptions,
    policy: SyncPolicy,
    bw: Option<Arc<BandwidthLimiter>>,
    resume_job: Option<JobRecord>,
    journal_store: Option<JobJournalStore>,
) -> Result<i32> {
    let sc = connect_sftp_with_retries(src_conn, args.max_retries, args.quiet).await?;
    let dc = connect_sftp_with_retries(dst_conn, args.max_retries, args.quiet).await?;
    let mut reconnects = 0usize;

    let mut expanded_srcs: Vec<(String, bool)> = Vec::new();
    for ep in srcs {
        let Endpoint::Remote(r) = ep else {
            bail!("expected remote source");
        };
        let query = if r.path.is_empty() { "." } else { r.path.as_str() };
        if !args.literal && has_glob_meta(query) {
            for p in expand_remote_glob(&sc.sftp, query).await? {
                expanded_srcs.push((p, false));
            }
        } else {
            expanded_srcs.push((query.to_string(), ep.has_trailing_sep()));
        }
    }

    let dst_query = if dst_remote_raw.is_empty() { "." } else { dst_remote_raw };

    // P0-3: Reject overlapping roots before planning/walking/deleting when syncing on the same device.
    let same_device = (src_conn.pinned_node_id().is_some()
        && src_conn.pinned_node_id() == dst_conn.pinned_node_id())
        || (src_conn.pinned_host_pubkey_openssh().is_some()
            && src_conn.pinned_host_pubkey_openssh() == dst_conn.pinned_host_pubkey_openssh())
        || src_conn.target_scope() == dst_conn.target_scope();
    if args.delete && same_device {
        let dst_canon = resolve_remote_canonical_segments(&dc.sftp, dst_query).await?;
        for (src_remote, _) in &expanded_srcs {
            let src_canon = resolve_remote_canonical_segments(&sc.sftp, src_remote).await?;
            if remote_roots_overlap(&src_canon, &dst_canon) {
                let _ = sc.sftp.close_session();
                let _ = dc.sftp.close_session();
                bail!(
                    "refusing destructive --delete sync with overlapping remote roots on the same device: source {src_remote:?} and destination {dst_query:?}"
                );
            }
        }
    }

    let dst_meta = match dc.sftp.stat(dst_query).await {
        Ok(m) => Some(m),
        Err(ref e) if is_not_found_sftp_err(e) => None,
        Err(e) => return Err(anyhow!(e)).with_context(|| format!("stat remote destination {dst_query:?}")),
    };
    let dst_exists_dir = dst_meta.as_ref().is_some_and(|m| m.is_dir());
    let dst_exists_file = dst_meta.as_ref().is_some_and(|m| !m.is_dir());
    if expanded_srcs.len() > 1 && dst_exists_file {
        bail!("remote destination {dst_query:?} is not a directory");
    }

    let resume_map: BTreeMap<String, JournalEntry> = resume_job
        .as_ref()
        .map(|r| {
            r.entries
                .iter()
                .map(|e| (e.transfer_key().to_string(), e.clone()))
                .collect()
        })
        .unwrap_or_default();

    let mut planned_dirs: Vec<(String, Option<u32>, Option<i64>, Option<i64>)> = Vec::new();
    let mut planned_items: Vec<PlannedTransferItem> = Vec::new();
    let mut expected_dst_rels: HashSet<String> = HashSet::new();
    let mut sync_root_remote: Option<String> = None;

    for (src_remote, src_trailing) in &expanded_srcs {
        let entries = walk_remote_source(&sc.sftp, src_remote, walk_opts, filters).await?;
        let src_is_dir = entries.first().is_some_and(|e| e.kind == EntryKind::Dir);
        let src_leaf = remote_parent_and_name(src_remote).1;

        let root_remote = if expanded_srcs.len() > 1 {
            validate_remote_upload_leaf(src_leaf)?;
            if src_is_dir {
                remote_join(dst_query, src_leaf)
            } else {
                dst_query.to_string()
            }
        } else if src_is_dir {
            if *src_trailing || (args.sync && !dst_trailing_sep) || !dst_exists_dir {
                if dst_exists_file {
                    bail!("cannot overwrite non-directory remote {dst_query:?} with directory");
                }
                dst_query.to_string()
            } else {
                validate_remote_upload_leaf(src_leaf)?;
                remote_join(dst_query, src_leaf)
            }
        } else {
            dst_query.to_string()
        };
        if sync_root_remote.is_none() && src_is_dir && expanded_srcs.len() == 1 {
            sync_root_remote = Some(root_remote.clone());
        }

        for entry in entries {
            match entry.kind {
                EntryKind::Dir => {
                    let target_dir = if entry.rel_path.is_empty() {
                        root_remote.clone()
                    } else {
                        for seg in entry.rel_path.split('/') {
                            validate_remote_upload_leaf(seg)?;
                        }
                        expected_dst_rels.insert(entry.rel_path.clone());
                        remote_join(&root_remote, &entry.rel_path)
                    };
                    planned_dirs.push((target_dir, entry.mode, entry.atime_secs, entry.mtime_secs));
                }
                EntryKind::File => {
                    let target_file = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || expanded_srcs.len() > 1 {
                            validate_remote_upload_leaf(src_leaf)?;
                            remote_join(&root_remote, src_leaf)
                        } else {
                            root_remote.clone()
                        }
                    } else {
                        for seg in entry.rel_path.split('/') {
                            validate_remote_upload_leaf(seg)?;
                        }
                        expected_dst_rels.insert(entry.rel_path.clone());
                        remote_join(&root_remote, &entry.rel_path)
                    };
                    let (run_id, prev_status, rpart, ruid, acked) =
                        if let Some(je) = resume_map.get(&target_file) {
                            (
                                je.run_id.clone(),
                                Some(je.status),
                                je.remote_stage_part.clone(),
                                je.remote_stage_uid,
                                je.acked_bytes,
                            )
                        } else {
                            (generate_run_id(), None, None, None, 0)
                        };
                    if prev_status == Some(FileJobStatus::Committed) {
                        planned_items.push(PlannedTransferItem {
                            rel_path: entry.rel_path,
                            src_path: entry.abs_path,
                            dst_path: target_file,
                            kind: TransferItemKind::File { size: entry.size },
                            mode: entry.mode,
                            atime_secs: entry.atime_secs,
                            mtime_secs: entry.mtime_secs,
                            action: SyncAction::Skip {
                                reason: "already committed in resumed job".into(),
                            },
                            run_id,
                            resumed_stage_part: None,
                            resumed_stage_uid: None,
                            resumed_acked: entry.size,
                        });
                        continue;
                    }
                    let dst_m = dc.sftp.lstat(&target_file).await.ok();
                    let (de, dd, ds, dm) = match dst_m {
                        Some(m) => (true, m.is_dir(), m.size, m.mtime.map(i64::from)),
                        None => (false, false, None, None),
                    };
                    let (s_sha, d_sha) = if de && !dd && policy.sync && policy.checksum && ds == Some(entry.size) {
                        (
                            hash_remote_range(&sc.sftp, &entry.abs_path, 0, entry.size).await.ok(),
                            hash_remote_range(&dc.sftp, &target_file, 0, entry.size).await.ok(),
                        )
                    } else {
                        (None, None)
                    };
                    let action = decide_file_action(
                        de,
                        dd,
                        entry.size,
                        entry.mtime_secs,
                        ds,
                        dm,
                        if acked > 0 { Some(acked) } else { None },
                        s_sha.as_deref(),
                        d_sha.as_deref(),
                        policy,
                    )?;
                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_file,
                        kind: TransferItemKind::File { size: entry.size },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id,
                        resumed_stage_part: rpart,
                        resumed_stage_uid: ruid,
                        resumed_acked: acked,
                    });
                }
                EntryKind::Symlink { target } => {
                    let target_link = if entry.rel_path.is_empty() {
                        if dst_trailing_sep || dst_exists_dir || expanded_srcs.len() > 1 {
                            validate_remote_upload_leaf(src_leaf)?;
                            remote_join(&root_remote, src_leaf)
                        } else {
                            root_remote.clone()
                        }
                    } else {
                        for seg in entry.rel_path.split('/') {
                            validate_remote_upload_leaf(seg)?;
                        }
                        expected_dst_rels.insert(entry.rel_path.clone());
                        remote_join(&root_remote, &entry.rel_path)
                    };
                    let (run_id, prev_status) = if let Some(je) = resume_map.get(&target_link) {
                        (je.run_id.clone(), Some(je.status))
                    } else {
                        (generate_run_id(), None)
                    };
                    let action = if prev_status == Some(FileJobStatus::Committed) {
                        SyncAction::Skip {
                            reason: "already committed in resumed job".into(),
                        }
                    } else if policy.ignore_existing {
                        match dc.sftp.lstat(&target_link).await {
                            Ok(_) => SyncAction::Skip {
                                reason: "symlink exists (--ignore-existing)".into(),
                            },
                            Err(ref e) if is_not_found_sftp_err(e) => SyncAction::Create,
                            Err(e) => {
                                return Err(anyhow!(e)).with_context(|| {
                                    format!("lstat remote target {target_link:?}")
                                });
                            }
                        }
                    } else {
                        SyncAction::Create
                    };
                    planned_items.push(PlannedTransferItem {
                        rel_path: entry.rel_path,
                        src_path: entry.abs_path,
                        dst_path: target_link,
                        kind: TransferItemKind::Symlink { target },
                        mode: entry.mode,
                        atime_secs: entry.atime_secs,
                        mtime_secs: entry.mtime_secs,
                        action,
                        run_id,
                        resumed_stage_part: None,
                        resumed_stage_uid: None,
                        resumed_acked: 0,
                    });
                }
            }
        }
    }

    let mut delete_targets: Vec<(String, bool)> = Vec::new();
    if args.sync
        && args.delete
        && let Some(ref root_remote) = sync_root_remote
        && dc.sftp.stat(root_remote).await.is_ok_and(|m| m.is_dir())
    {
        let existing = walk_remote_source(
            &dc.sftp,
            root_remote,
            WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: true,
                unsafe_links: true,
                max_depth: args.depth,
            },
            filters,
        )
        .await?;
        for e in existing {
            if !e.rel_path.is_empty() && !expected_dst_rels.contains(&e.rel_path) {
                delete_targets.push((e.abs_path, e.kind == EntryKind::Dir));
            }
        }
        delete_targets.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.len().cmp(&a.0.len())));
        if let Some(max_del) = args.max_delete
            && delete_targets.len() > max_del
        {
            bail!(
                "refusing to delete {} extraneous remote entries (exceeds --max-delete {max_del})",
                delete_targets.len()
            );
        }
    }

    if args.dry_run {
        let mut views = Vec::new();
        for item in &planned_items {
            let sz = match item.kind {
                TransferItemKind::File { size } => size,
                _ => 0,
            };
            let detail = match &item.action {
                SyncAction::Resume { offset } => Some(format!("from {offset}/{sz}")),
                SyncAction::Skip { reason } => Some(reason.clone()),
                _ => None,
            };
            views.push(PlannedOpView {
                action: item.action.tag(),
                src: item.src_path.clone(),
                dst: item.dst_path.clone(),
                size: sz,
                detail,
            });
        }
        for (del_path, _) in &delete_targets {
            views.push(PlannedOpView {
                action: "DELETE",
                src: String::new(),
                dst: del_path.clone(),
                size: 0,
                detail: None,
            });
        }
        let _ = sc.sftp.close_session();
        let _ = dc.sftp.close_session();
        format_and_print_dry_run(&views, args.json)?;
        return Ok(0);
    }

    if expanded_srcs.len() > 1 {
        ensure_remote_dir_parents(&dc.sftp, dst_query).await?;
    }
    for (dir_path, _, _, _) in &planned_dirs {
        ensure_remote_dir_parents(&dc.sftp, dir_path).await?;
    }

    let journal_sources = sources_to_journal_strings(srcs, &args.paths, args.literal)?;
    let journal_dst = args
        .paths
        .last()
        .filter(|p| matches!(parse_endpoint(p), Ok(Endpoint::Remote(_))))
        .cloned()
        .unwrap_or_else(|| {
            let suffix = if dst_trailing_sep && !dst_remote_raw.ends_with('/') {
                "/"
            } else {
                ""
            };
            format!("{}:{dst_remote_raw}{suffix}", dst_conn.target_scope())
        });
    let journal_rec = reconcile_or_create_journal_record(
        args,
        JobDirection::RemoteToRemote,
        journal_sources,
        journal_dst,
        Some(src_conn.target_scope().to_string()),
        src_conn.pinned_node_id().map(str::to_string),
        src_conn.pinned_host_pubkey_openssh(),
        src_conn.pinned_transport_name().map(str::to_string),
        Some(dst_conn.target_scope().to_string()),
        dst_conn.pinned_node_id().map(str::to_string),
        dst_conn.pinned_host_pubkey_openssh(),
        dst_conn.pinned_transport_name().map(str::to_string),
        &planned_items,
        resume_job,
    );
    let fallback_job_id = Some(journal_rec.job_id.clone());
    let mut debounced_journal = journal_store.map(|store| DebouncedJournal::new(store, journal_rec));
    if let Some(dj) = debounced_journal.as_mut() {
        let _ = dj.flush_async().await;
    }

    let active_indices: Vec<usize> = planned_items
        .iter()
        .enumerate()
        .filter(|(_, item)| !matches!(item.action, SyncAction::Skip { .. }))
        .map(|(idx, _)| idx)
        .collect();
    let skipped_count = planned_items.len() - active_indices.len();
    let active_bytes: u64 = active_indices
        .iter()
        .map(|&idx| match planned_items[idx].kind {
            TransferItemKind::File { size } => size,
            _ => 0,
        })
        .sum();
    let progress = make_progress_tracker(args, active_indices.len(), active_bytes);

    let dst_scope = dst_conn.target_scope().to_string();
    let mut r2r_states: BTreeMap<usize, R2rFileState> = BTreeMap::new();
    for &idx in &active_indices {
        let item = &planned_items[idx];
        if matches!(item.kind, TransferItemKind::File { .. }) {
            let mut st = R2rFileState::new(
                dst_scope.clone(),
                item.src_path.clone(),
                item.dst_path.clone(),
                args.effective_preserve(),
                args.compress,
                args.verify,
                args.effective_concurrency(),
                bw.clone(),
            );
            st.run_id = item.run_id.clone();
            st.active_remote_part = item.resumed_stage_part.clone();
            st.active_remote_uid = item.resumed_stage_uid;
            st.known_contiguous_offset = if item.resumed_acked > 0 {
                Some(item.resumed_acked)
            } else {
                None
            };
            st.resumed_from_journal = item.resumed_stage_part.is_some();
            r2r_states.insert(idx, st);
        }
    }

    let mut remaining = active_indices;
    if !remaining.is_empty()
        && let Some(dj) = debounced_journal.as_mut()
    {
        dj.record_mut().phase = JobPhase::Transferring;
        let _ = dj.flush_async().await;
    }
    let mut active_pair: Option<(Arc<crate::cpcmd::ConnectedSftp>, Arc<crate::cpcmd::ConnectedSftp>)> =
        Some((Arc::new(sc), Arc::new(dc)));
    let mut files_transferred = 0usize;
    let mut total_bytes_transferred = 0u64;
    let mut total_resumed = 0u64;
    let journal_mutex = Arc::new(Mutex::new(debounced_journal));

    for retry in 0..=args.max_retries {
        if remaining.is_empty() {
            break;
        }
        let (sc_cur, dc_cur) = if let Some(pair) = active_pair.take() {
            pair
        } else {
            let delay = RETRY_BACKOFF_MS
                .get((retry - 1).min(RETRY_BACKOFF_MS.len() - 1))
                .copied()
                .unwrap_or(5000);
            progress.record_reconnect();
            progress.print_notice(&format!(
                "reconnecting r2r sessions (attempt {retry}/{}) in {delay}ms...",
                args.max_retries
            ));
            tokio::time::sleep(Duration::from_millis(delay)).await;
            reconnects += 1;
            let s = match connect_sftp_with_retries(src_conn, args.max_retries.saturating_sub(retry), true)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    if let Some(dj) = journal_mutex.lock().await.as_mut() {
                        let _ = dj.flush_if_dirty_async().await;
                    }
                    return Err(e);
                }
            };
            let d = match connect_sftp_with_retries(dst_conn, args.max_retries.saturating_sub(retry), true)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    let _ = s.sftp.close_session();
                    if let Some(dj) = journal_mutex.lock().await.as_mut() {
                        let _ = dj.flush_if_dirty_async().await;
                    }
                    return Err(e);
                }
            };
            (Arc::new(s), Arc::new(d))
        };
        let max_workers = args.effective_jobs().max(1);

        let states_arc = Arc::new(Mutex::new(std::mem::take(&mut r2r_states)));
        let next_queue = Arc::new(Mutex::new(std::collections::VecDeque::from(remaining)));
        let failed_transient = Arc::new(Mutex::new(Vec::<usize>::new()));
        let fatal_err = Arc::new(Mutex::new(Option::<anyhow::Error>::None));
        let done_stats = Arc::new(Mutex::new((0usize, 0u64, 0u64)));

        let mut workers = FuturesUnordered::new();
        for slot in 0..max_workers {
            let src_sftp = sc_cur.clone();
            let dst_sftp = dc_cur.clone();
            let q = next_queue.clone();
            let states_arc = states_arc.clone();
            let failed_t = failed_transient.clone();
            let fatal = fatal_err.clone();
            let done_stats = done_stats.clone();
            let progress = progress.clone();
            let j_mtx = journal_mutex.clone();
            let item_clone = planned_items.clone();

            workers.push(async move {
                loop {
                    if fatal.lock().await.is_some() {
                        break;
                    }
                    let idx = { q.lock().await.pop_front() };
                    let Some(idx) = idx else {
                        break;
                    };
                    let item = &item_clone[idx];
                    match &item.kind {
                        TransferItemKind::Symlink { target } => {
                            progress.start_worker(slot, &item.dst_path, 0, "symlink");
                            match create_remote_symlink_atomic(&dst_sftp.sftp, target, &item.dst_path)
                                .await
                            {
                                Ok(()) => {
                                    done_stats.lock().await.0 += 1;
                                    progress.finish_worker(slot, true);
                                    let mut jg = j_mtx.lock().await;
                                    if let Some(dj) = jg.as_mut() {
                                        if let Some(ent) = dj.record_mut().entry_mut_by_key(&item.dst_path) {
                                            ent.status = FileJobStatus::Committed;
                                        }
                                        let _ = dj.save_async().await;
                                    }
                                }
                                Err(TransferAttemptErr::Transient(_)) => {
                                    progress.finish_worker(slot, false);
                                    failed_t.lock().await.push(idx);
                                    break;
                                }
                                Err(TransferAttemptErr::Fatal(e)) => {
                                    progress.finish_worker(slot, false);
                                    *fatal.lock().await = Some(e);
                                    break;
                                }
                            }
                        }
                        TransferItemKind::File { size } => {
                            let mut st = {
                                states_arc
                                    .lock()
                                    .await
                                    .remove(&idx)
                                    .expect("r2r state missing")
                            };
                            progress.start_worker(slot, &item.dst_path, *size, "r2r");
                            match r2r_file_over_sessions(
                                &src_sftp.sftp,
                                &dst_sftp.sftp,
                                &mut st,
                                Some((&progress, slot)),
                            )
                            .await
                            {
                                Ok((bytes, sha, _)) => {
                                    let resumed = st.initial_resumed_from.unwrap_or(0);
                                    let mut ds = done_stats.lock().await;
                                    ds.0 += 1;
                                    ds.1 += bytes;
                                    ds.2 += resumed;
                                    progress.finish_worker(slot, true);
                                    let mut jg = j_mtx.lock().await;
                                    if let Some(dj) = jg.as_mut() {
                                        if let Some(ent) = dj.record_mut().entry_mut_by_key(&item.dst_path) {
                                            ent.status = FileJobStatus::Committed;
                                            ent.acked_bytes = bytes;
                                            ent.full_sha256 = Some(sha);
                                        }
                                        let _ = dj.save_async().await;
                                    }
                                }
                                Err(TransferAttemptErr::Transient(_)) => {
                                    let kept = st.known_contiguous_offset.unwrap_or(0);
                                    progress.reset_worker_bytes(slot, *size, kept);
                                    progress.finish_worker(slot, false);
                                    let mut jg = j_mtx.lock().await;
                                    if let Some(dj) = jg.as_mut() {
                                        if let Some(ent) = dj.record_mut().entry_mut_by_key(&item.dst_path) {
                                            ent.status = FileJobStatus::Transferring;
                                            ent.run_id = st.run_id.clone();
                                            ent.acked_bytes = kept;
                                            ent.remote_stage_part = st.active_remote_part.clone();
                                            ent.remote_stage_uid = st.active_remote_uid;
                                        }
                                        let _ = dj.flush_async().await;
                                    }
                                    states_arc.lock().await.insert(idx, st);
                                    failed_t.lock().await.push(idx);
                                    break;
                                }
                                Err(TransferAttemptErr::Fatal(e)) => {
                                    progress.finish_worker(slot, false);
                                    if let Some(ref part) = st.active_remote_part {
                                        safe_cleanup_remote_stage(
                                            &dst_sftp.sftp,
                                            part,
                                            st.active_remote_uid,
                                        )
                                        .await;
                                    }
                                    *fatal.lock().await = Some(e);
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
        while workers.next().await.is_some() {}

        let (done_f, done_b, done_r) = *done_stats.lock().await;
        files_transferred += done_f;
        total_bytes_transferred += done_b;
        total_resumed += done_r;

        if let Some(err) = fatal_err.lock().await.take() {
            if let Some(dj) = journal_mutex.lock().await.as_mut() {
                let _ = dj.flush_if_dirty_async().await;
            }
            let _ = sc_cur.sftp.close_session();
            let _ = dc_cur.sftp.close_session();
            progress.finish();
            return Err(err);
        }

        r2r_states = Arc::try_unwrap(states_arc)
            .map(|m| m.into_inner())
            .unwrap_or_default();
        let mut rem = failed_transient.lock().await.clone();
        while let Some(idx) = next_queue.lock().await.pop_front() {
            rem.push(idx);
        }
        rem.sort_unstable();
        rem.dedup();
        remaining = rem;

        if remaining.is_empty() {
            active_pair = Some((sc_cur, dc_cur));
            break;
        }

        let _ = sc_cur.sftp.close_session();
        let _ = dc_cur.sftp.close_session();
        if retry >= args.max_retries {
            let job_id = {
                let mut jg = journal_mutex.lock().await;
                if let Some(dj) = jg.as_mut() {
                    dj.record_mut().phase = JobPhase::Transferring;
                    let _ = dj.flush_async().await;
                    Some(dj.job_id().to_string())
                } else {
                    fallback_job_id.clone()
                }
            };
            progress.finish();
            if let Some(id) = job_id {
                bail!("r2r transfer interrupted and exceeded max retries (resume with: mh cp --resume {id})");
            }
            bail!("r2r transfer interrupted and exceeded max retries");
        }
    }

    let (sc_final, dc_final) = match active_pair.take() {
        Some(pair) => pair,
        None => (
            Arc::new(connect_sftp_with_retries(src_conn, args.max_retries, true).await?),
            Arc::new(connect_sftp_with_retries(dst_conn, args.max_retries, true).await?),
        ),
    };

    if args.effective_preserve() {
        for (dir_path, mode, atime, mtime) in planned_dirs.iter().rev() {
            let attrs = FileAttributes {
                permissions: mode.map(|m| m & 0o777),
                atime: atime.and_then(|s| u32::try_from(s).ok()),
                mtime: mtime.and_then(|s| u32::try_from(s).ok()),
                ..FileAttributes::empty()
            };
            if attrs.permissions.is_some() || attrs.atime.is_some() || attrs.mtime.is_some() {
                let _ = dc_final.sftp.setstat(dir_path, attrs).await;
            }
        }
    }

    let mut deleted_count = 0usize;
    if args.sync && args.delete && !delete_targets.is_empty() {
        {
            let mut jg = journal_mutex.lock().await;
            if let Some(dj) = jg.as_mut() {
                dj.record_mut().phase = JobPhase::Pruning;
                let _ = dj.flush_async().await;
            }
        }
        for (del_path, is_dir) in &delete_targets {
            let res = if *is_dir {
                dc_final
                    .sftp
                    .rmdir(del_path)
                    .await
                    .with_context(|| format!("--delete rmdir {del_path:?}"))
            } else {
                dc_final
                    .sftp
                    .remove(del_path)
                    .await
                    .with_context(|| format!("--delete remove {del_path:?}"))
            };
            if let Err(err) = res {
                if let Some(dj) = journal_mutex.lock().await.as_mut() {
                    let _ = dj.flush_if_dirty_async().await;
                }
                let _ = sc_final.sftp.close_session();
                let _ = dc_final.sftp.close_session();
                progress.finish();
                return Err(err);
            }
            deleted_count += 1;
        }
    }
    let _ = sc_final.sftp.close_session();
    let _ = dc_final.sftp.close_session();
    progress.finish();
    let job_id = {
        let mut jg = journal_mutex.lock().await;
        if let Some(dj) = jg.as_mut() {
            dj.record_mut().phase = JobPhase::Completed;
            let _ = dj.flush_async().await;
            Some(dj.job_id().to_string())
        } else {
            fallback_job_id.clone()
        }
    };
    emit_summary(
        args,
        &CpSummaryJson {
            job_id,
            files_transferred,
            files_skipped: skipped_count,
            files_deleted: deleted_count,
            bytes_transferred: total_bytes_transferred,
            resumed_bytes: total_resumed,
            reconnects,
            dry_run: false,
        },
    )?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decide_file_action_handles_sync_update_checksum_and_resume() {
        let sync_pol = SyncPolicy {
            sync: true,
            update: false,
            checksum: false,
            ignore_existing: false,
            modify_window: 1.0,
        };
        assert_eq!(
            decide_file_action(false, false, 100, Some(1000), None, None, None, None, None, sync_pol)
                .unwrap(),
            SyncAction::Create
        );
        assert_eq!(
            decide_file_action(false, false, 100, Some(1000), None, None, Some(64), None, None, sync_pol)
                .unwrap(),
            SyncAction::Resume { offset: 64 }
        );
        assert!(matches!(
            decide_file_action(
                true,
                false,
                100,
                Some(1000),
                Some(100),
                Some(1001),
                None,
                None,
                None,
                sync_pol
            )
            .unwrap(),
            SyncAction::Skip { .. }
        ));
        assert_eq!(
            decide_file_action(
                true,
                false,
                100,
                Some(1010),
                Some(100),
                Some(1000),
                None,
                None,
                None,
                sync_pol
            )
            .unwrap(),
            SyncAction::Update
        );

        let update_pol = SyncPolicy {
            sync: false,
            update: true,
            checksum: false,
            ignore_existing: false,
            modify_window: 1.0,
        };
        assert!(matches!(
            decide_file_action(
                true,
                false,
                100,
                Some(1000),
                Some(50),
                Some(1010),
                None,
                None,
                None,
                update_pol
            )
            .unwrap(),
            SyncAction::Skip { .. }
        ));

        let csum_pol = SyncPolicy {
            sync: true,
            update: false,
            checksum: true,
            ignore_existing: false,
            modify_window: 1.0,
        };
        assert!(matches!(
            decide_file_action(
                true,
                false,
                100,
                Some(1000),
                Some(100),
                Some(900),
                None,
                Some("deadbeef"),
                Some("deadbeef"),
                csum_pol
            )
            .unwrap(),
            SyncAction::Skip { .. }
        ));
        assert_eq!(
            decide_file_action(
                true,
                false,
                100,
                Some(1000),
                Some(100),
                Some(1000),
                None,
                Some("aaaa"),
                Some("bbbb"),
                csum_pol
            )
            .unwrap(),
            SyncAction::Update
        );
    }

    #[tokio::test]
    async fn local_to_local_sync_dry_run_and_fail_closed_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let dst_dir = tmp.path().join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        std::fs::write(src_dir.join("keep.txt"), b"hello").unwrap();
        std::fs::write(dst_dir.join("extraneous.txt"), b"old").unwrap();

        let mut dry_args = CpCliArgs::default();
        dry_args.recursive = true;
        dry_args.sync = true;
        dry_args.delete = true;
        dry_args.dry_run = true;
        dry_args.quiet = true;
        dry_args.paths = vec![
            format!("{}/", src_dir.display()),
            format!("{}/", dst_dir.display()),
        ];

        run_local_to_local(
            &dry_args,
            &[parse_endpoint(&dry_args.paths[0]).unwrap()],
            &parse_endpoint(&dry_args.paths[1]).unwrap(),
        )
        .await
        .unwrap();
        assert!(!dst_dir.join("keep.txt").exists(), "dry-run must not write");
        assert!(dst_dir.join("extraneous.txt").exists(), "dry-run must not delete");

        // Exceeding --max-delete must fail BEFORE transferring/deleting anything!
        let mut max_del_args = dry_args.clone();
        max_del_args.dry_run = false;
        max_del_args.max_delete = Some(0);
        assert!(
            run_local_to_local(
                &max_del_args,
                &[parse_endpoint(&max_del_args.paths[0]).unwrap()],
                &parse_endpoint(&max_del_args.paths[1]).unwrap(),
            )
            .await
            .is_err()
        );
        assert!(dst_dir.join("extraneous.txt").exists());

        // Real sync + delete + preserve + verify!
        let mut real_args = dry_args;
        real_args.dry_run = false;
        real_args.preserve = true;
        real_args.verify = true;
        real_args.max_delete = Some(1);
        run_local_to_local(
            &real_args,
            &[parse_endpoint(&real_args.paths[0]).unwrap()],
            &parse_endpoint(&real_args.paths[1]).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(dst_dir.join("keep.txt")).unwrap(), b"hello");
        assert!(!dst_dir.join("extraneous.txt").exists());
    }

    static CWD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct CwdRestoreGuard(PathBuf);
    impl Drop for CwdRestoreGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    // P0-1 + P1-7: stdio --dry-run, --ignore-existing (local + remote), and stale partial truncation.
    #[tokio::test]
    async fn stdio_dry_run_ignore_existing_and_stale_partial_truncation() {
        use super::super::endpoint::RemoteEndpoint;
        use crate::cpcmd::tests::FaultySftpConnector;

        let tmp = tempfile::tempdir().unwrap();

        // 1. Local stdin -> existing local file with --dry-run and --ignore-existing.
        let local_dst = tmp.path().join("local_out.txt");
        std::fs::write(&local_dst, b"original-local").unwrap();

        let mut dry_args = CpCliArgs {
            dry_run: true,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let mut stdin_bytes = std::io::Cursor::new(b"new-payload".to_vec());
        run_stdio_local_upload(&dry_args, &local_dst, false, None, &mut stdin_bytes)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&local_dst).unwrap(), b"original-local");

        let mut ign_args = CpCliArgs {
            ignore_existing: true,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let mut stdin_bytes2 = std::io::Cursor::new(b"new-payload".to_vec());
        run_stdio_local_upload(&ign_args, &local_dst, false, None, &mut stdin_bytes2)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&local_dst).unwrap(), b"original-local");

        // Missing local destination with --dry-run must NOT create parent dirs or stage dirs.
        let missing_dst = tmp.path().join("new_sub/missing.txt");
        let mut stdin_bytes3 = std::io::Cursor::new(b"should-not-write".to_vec());
        run_stdio_local_upload(&dry_args, &missing_dst, false, None, &mut stdin_bytes3)
            .await
            .unwrap();
        assert!(!missing_dst.exists());
        assert!(!tmp.path().join("new_sub").exists());

        // Local -> stdout with --dry-run must emit no file bytes to writer.
        let mut out_buf = Vec::new();
        run_stdio_local_download(&dry_args, &local_dst, None, &mut out_buf)
            .await
            .unwrap();
        assert!(out_buf.is_empty());

        // 2. P1-7: Interrupted local stdin partial (`abcdef`) followed by `XY` commits exact `XY`.
        let partial_dst = tmp.path().join("partial_stdin.txt");
        let tag = part_tag("stdin", "local", "stdin", &partial_dst.to_string_lossy());
        let stage_dir = local_stage_dir_path(&partial_dst, &tag);
        {
            let pinned = open_local_private_stage_dir_pinned(&stage_dir).unwrap();
            let mut f = pinned.open_private_file("data.part", true, true, true).unwrap();
            std::io::Write::write_all(&mut f, b"abcdef").unwrap();
        }
        let real_args = CpCliArgs {
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let mut xy_reader = std::io::Cursor::new(b"XY".to_vec());
        run_stdio_local_upload(&real_args, &partial_dst, false, None, &mut xy_reader)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&partial_dst).unwrap(), b"XY");
        assert!(!stage_dir.exists());

        // 3. Remote stdin -> existing remote file under --dry-run and --ignore-existing.
        let remote_root = tmp.path().join("remote");
        std::fs::create_dir_all(&remote_root).unwrap();
        let rem_file = remote_root.join("rem_out.txt");
        std::fs::write(&rem_file, b"original-remote").unwrap();

        let rem_ep = RemoteEndpoint {
            user: None,
            device: "box".into(),
            path: "/rem_out.txt".into(),
            raw_path: "/rem_out.txt".into(),
        };
        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None, None]);

        dry_args.json = false;
        let mut r_in1 = std::io::Cursor::new(b"overwrite-me".to_vec());
        run_stdio_remote_upload_with_connector(&dry_args, &mut conn, &rem_ep, None, &mut r_in1)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&rem_file).unwrap(), b"original-remote");
        assert!(
            !std::fs::read_dir(&remote_root)
                .unwrap()
                .any(|e| e.unwrap().file_name().to_string_lossy().contains(".stage")),
            "dry-run must not create remote stage dirs"
        );

        ign_args.json = false;
        let mut r_in2 = std::io::Cursor::new(b"overwrite-me".to_vec());
        run_stdio_remote_upload_with_connector(&ign_args, &mut conn, &rem_ep, None, &mut r_in2)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&rem_file).unwrap(), b"original-remote");
        assert!(
            !std::fs::read_dir(&remote_root)
                .unwrap()
                .any(|e| e.unwrap().file_name().to_string_lossy().contains(".stage")),
            "ignore-existing must not create remote stage dirs"
        );

        // Remote -> stdout under --dry-run must not write file bytes to writer.
        let mut rem_out_buf = Vec::new();
        run_stdio_remote_download_with_connector(&dry_args, &mut conn, &rem_ep, None, &mut rem_out_buf)
            .await
            .unwrap();
        assert!(rem_out_buf.is_empty());
    }

    // P0-2 + P1-10: Resume from a different CWD preserves --delete/--exclude/--max-delete 0
    // and refuses legacy v1 destructive journals.
    #[tokio::test]
    async fn resume_from_different_cwd_preserves_delete_safeguards_and_rejects_v1() {
        use crate::cpcmd::tests::FaultySftpConnector;

        let _cwd_guard = CWD_TEST_LOCK.lock().unwrap();
        let orig_cwd = std::env::current_dir().unwrap();
        let _restore = CwdRestoreGuard(orig_cwd);

        let tmp = tempfile::tempdir().unwrap();
        let cwd_a = tmp.path().join("cwd_a");
        let cwd_b = tmp.path().join("cwd_b");
        let remote_root = tmp.path().join("remote");
        let journal_dir = tmp.path().join("cp-jobs");
        std::fs::create_dir_all(cwd_a.join("src")).unwrap();
        std::fs::create_dir_all(cwd_b.join("src")).unwrap();
        std::fs::create_dir_all(remote_root.join("dst")).unwrap();

        let payload_a = vec![b'A'; 40 * 1024];
        let payload_b = vec![b'B'; 120 * 1024];
        std::fs::write(cwd_a.join("src/a.bin"), &payload_a).unwrap();
        std::fs::write(cwd_a.join("src/b.bin"), &payload_b).unwrap();
        // Decoy file in cwd_b/src that MUST NOT be used when resuming from cwd_b!
        std::fs::write(cwd_b.join("src/decoy.txt"), b"wrong-cwd").unwrap();
        // Protected file at remote destination matching `--exclude *.keep`.
        std::fs::write(remote_root.join("dst/keep_me.keep"), b"keep-data").unwrap();

        std::env::set_current_dir(&cwd_a).unwrap();
        let store = JobJournalStore::open_at(journal_dir).unwrap();

        let mut args = CpCliArgs {
            recursive: true,
            sync: true,
            delete: true,
            max_delete: Some(0),
            exclude: vec!["*.keep".into()],
            jobs: 1,
            max_retries: 0,
            quiet: true,
            progress: ProgressMode::None,
            paths: vec!["./src/".into(), "box:/dst".into()],
            ..Default::default()
        };
        let srcs = vec![parse_endpoint("./src/").unwrap()];
        let filters = FilterSet::new(args.include.clone(), args.exclude.clone());
        let walk_opts = walk_opts_from_args(&args);
        let policy = sync_policy_from_args(&args);

        // Interrupt after ~50 KiB so `a.bin` commits and `b.bin` fails with max_retries=0.
        let mut conn1 = FaultySftpConnector::new(remote_root.clone(), vec![Some(55 * 1024)]);
        let err = run_local_to_remote_with_store(
            &args,
            &mut conn1,
            &srcs,
            "/dst",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            Some(store.clone()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("resume with: mh cp --resume"));

        let jobs = store.list().unwrap();
        assert_eq!(jobs.len(), 1);
        let job_id = jobs[0].job_id.clone();
        assert_eq!(jobs[0].effective_schema_version(), JOURNAL_SCHEMA_VERSION);
        assert_eq!(jobs[0].phase, JobPhase::Transferring);
        assert!(!jobs[0].is_complete());
        assert!(jobs[0].policy.is_some());
        assert!(Path::new(&jobs[0].sources[0].trim_end_matches('/')).is_absolute());

        // Switch to completely different CWD `cwd_b`.
        std::env::set_current_dir(&cwd_b).unwrap();

        // Add an unexcluded extraneous file: resuming with NO flags must obey persisted `--max-delete 0`!
        std::fs::write(remote_root.join("dst/extra.txt"), b"boom").unwrap();
        let bare_resume_args = CpCliArgs {
            resume: Some(job_id.clone()),
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let loaded = store.load(&job_id).unwrap();
        let (eff_args, res_srcs, res_dst) = prepare_resumed_job(&bare_resume_args, &loaded).unwrap();
        assert!(eff_args.delete);
        assert_eq!(eff_args.exclude, vec!["*.keep".to_string()]);
        assert_eq!(eff_args.max_delete, Some(0));

        let res_filters = FilterSet::new(eff_args.include.clone(), eff_args.exclude.clone());
        let mut conn2 = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        let dst_rem = res_dst.as_remote().unwrap();
        let max_del_err = run_local_to_remote_with_store(
            &eff_args,
            &mut conn2,
            &res_srcs,
            &dst_rem.path,
            res_dst.has_trailing_sep(),
            &res_filters,
            walk_opts_from_args(&eff_args),
            sync_policy_from_args(&eff_args),
            None,
            Some(loaded),
            Some(store.clone()),
        )
        .await
        .unwrap_err();
        assert!(max_del_err.to_string().contains("--max-delete 0"));
        assert!(remote_root.join("dst/keep_me.keep").exists());
        assert!(remote_root.join("dst/extra.txt").exists());

        // Remove `extra.txt`, leaving only `keep_me.keep`, and resume again from `cwd_b`.
        std::fs::remove_file(remote_root.join("dst/extra.txt")).unwrap();
        let loaded2 = store.load(&job_id).unwrap();
        let (eff_args2, res_srcs2, res_dst2) =
            prepare_resumed_job(&bare_resume_args, &loaded2).unwrap();
        let mut conn3 = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        let dst_rem2 = res_dst2.as_remote().unwrap();
        run_local_to_remote_with_store(
            &eff_args2,
            &mut conn3,
            &res_srcs2,
            &dst_rem2.path,
            res_dst2.has_trailing_sep(),
            &FilterSet::new(eff_args2.include.clone(), eff_args2.exclude.clone()),
            walk_opts_from_args(&eff_args2),
            sync_policy_from_args(&eff_args2),
            None,
            Some(loaded2),
            Some(store.clone()),
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read(remote_root.join("dst/a.bin")).unwrap(), payload_a);
        assert_eq!(std::fs::read(remote_root.join("dst/b.bin")).unwrap(), payload_b);
        assert_eq!(
            std::fs::read(remote_root.join("dst/keep_me.keep")).unwrap(),
            b"keep-data"
        );
        assert!(!remote_root.join("dst/decoy.txt").exists());
        let completed = store.load(&job_id).unwrap();
        assert!(completed.is_complete());
        assert_eq!(completed.phase, JobPhase::Completed);

        // Legacy v1 journal missing policy must refuse destructive resume.
        let v1_json = r#"{
            "version": 1,
            "job_id": "cp-legacy-1",
            "created_unix_ms": 1,
            "updated_unix_ms": 2,
            "direction": "upload",
            "sources": ["./src/"],
            "dst": "box:/dst",
            "delete": true,
            "sync": true,
            "entries": []
        }"#;
        let v1_rec: JobRecord = serde_json::from_str(v1_json).unwrap();
        args.resume = Some("cp-legacy-1".into());
        let v1_err = prepare_resumed_job(&args, &v1_rec).unwrap_err();
        assert!(v1_err.to_string().contains("refusing destructive --resume"));
    }

    // P0-3: Overlapping sync roots refused in both local-to-local and same-device remote-to-remote.
    #[tokio::test]
    async fn overlapping_delete_sync_roots_refused_local_and_same_device_r2r() {
        use super::super::endpoint::RemoteEndpoint;
        use crate::cpcmd::tests::FaultySftpConnector;

        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let src = work.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("keep.txt"), b"important-source").unwrap();

        let args = CpCliArgs {
            recursive: true,
            sync: true,
            delete: true,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };

        // 1. Local: work/src/ -> work/
        let l_srcs = vec![Endpoint::Local {
            path: src.clone(),
            raw: format!("{}/", src.display()),
        }];
        let l_dst = Endpoint::Local {
            path: work.clone(),
            raw: format!("{}/", work.display()),
        };
        let err = run_local_to_local(&args, &l_srcs, &l_dst).await.unwrap_err();
        assert!(err.to_string().contains("overlapping local roots"));
        assert_eq!(std::fs::read(src.join("keep.txt")).unwrap(), b"important-source");

        // Local ancestor -> descendant: work/ -> work/src/
        let err_rev = run_local_to_local(&args, &[l_dst], &l_srcs[0]).await.unwrap_err();
        assert!(err_rev.to_string().contains("overlapping local roots"));
        assert_eq!(std::fs::read(src.join("keep.txt")).unwrap(), b"important-source");

        // 2. Same-device R2R: box:/work/src/ -> box:/work/
        let mut sc = FaultySftpConnector::new(tmp.path().to_path_buf(), vec![None]);
        let mut dc = FaultySftpConnector::new(tmp.path().to_path_buf(), vec![None]);
        let r_srcs = vec![Endpoint::Remote(RemoteEndpoint {
            user: None,
            device: "box".into(),
            path: "/work/src".into(),
            raw_path: "/work/src/".into(),
        })];
        let r_err = run_remote_to_remote_with_connectors(
            &args,
            &mut sc,
            &mut dc,
            &r_srcs,
            "/work",
            true,
            &FilterSet::default(),
            walk_opts_from_args(&args),
            sync_policy_from_args(&args),
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(r_err.to_string().contains("overlapping remote roots"));
        assert_eq!(std::fs::read(src.join("keep.txt")).unwrap(), b"important-source");
    }

    // P0-4: Remote symlink creation failure (OpUnsupported) preserves existing destination file.
    #[tokio::test]
    async fn remote_symlink_op_unsupported_preserves_existing_file() {
        use crate::cpcmd::tests::FaultySftpConnector;

        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let src_dir = tmp.path().join("src");
            let remote_root = tmp.path().join("remote");
            std::fs::create_dir_all(&src_dir).unwrap();
            std::fs::create_dir_all(remote_root.join("dst")).unwrap();

            std::fs::write(src_dir.join("target.txt"), b"target-bytes").unwrap();
            std::os::unix::fs::symlink("target.txt", src_dir.join("entry")).unwrap();
            let existing_dst = remote_root.join("dst/entry");
            std::fs::write(&existing_dst, b"precious-existing-file").unwrap();

            let args = CpCliArgs {
                recursive: true,
                links: true,
                quiet: true,
                progress: ProgressMode::None,
                ..Default::default()
            };
            let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
            conn.fail_symlink_op_unsupported = true;

            let srcs = vec![Endpoint::Local {
                path: src_dir.clone(),
                raw: format!("{}/", src_dir.display()),
            }];
            let err = run_local_to_remote_with_connector(
                &args,
                &mut conn,
                &srcs,
                "/dst",
                false,
                &FilterSet::default(),
                walk_opts_from_args(&args),
                sync_policy_from_args(&args),
                None,
                None,
                false,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("symlink"));
            assert_eq!(std::fs::read(&existing_dst).unwrap(), b"precious-existing-file");
            assert!(
                !std::fs::read_dir(remote_root.join("dst"))
                    .unwrap()
                    .any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".meshharbor-symlink-"))
            );
        }
    }

    // P1-5: Empty dir, all-unchanged sync, and deletion-only sync across all 3 remote directions.
    #[tokio::test]
    async fn empty_unchanged_and_delete_only_syncs_never_panic() {
        use super::super::endpoint::RemoteEndpoint;
        use crate::cpcmd::tests::FaultySftpConnector;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let empty_dir = tmp.path().join("empty_src");
        let rem_a = tmp.path().join("rem_a");
        let rem_b = tmp.path().join("rem_b");
        let dl_dir = tmp.path().join("dl");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::create_dir_all(rem_a.join("tree")).unwrap();
        std::fs::create_dir_all(rem_b.join("tree")).unwrap();
        std::fs::create_dir_all(&dl_dir).unwrap();

        let args = CpCliArgs {
            recursive: true,
            preserve: true,
            sync: true,
            delete: true,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let walk_opts = walk_opts_from_args(&args);
        let policy = sync_policy_from_args(&args);
        let filters = FilterSet::default();

        // 1. Empty directory upload + download + r2r
        let empty_src_ep = vec![Endpoint::Local {
            path: empty_dir.clone(),
            raw: format!("{}/", empty_dir.display()),
        }];
        let mut c_up = FaultySftpConnector::new(rem_a.clone(), vec![None, None, None]);
        run_local_to_remote_with_connector(
            &args,
            &mut c_up,
            &empty_src_ep,
            "/empty_dst",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        let empty_rem_ep = vec![Endpoint::Remote(RemoteEndpoint {
            user: None,
            device: "a".into(),
            path: "/empty_dst".into(),
            raw_path: "/empty_dst/".into(),
        })];
        run_remote_to_local_with_connector(
            &args,
            &mut c_up,
            &empty_rem_ep,
            &dl_dir.join("empty_out"),
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        let mut c_b = FaultySftpConnector::new(rem_b.clone(), vec![None, None, None]);
        run_remote_to_remote_with_connectors(
            &args,
            &mut c_up,
            &mut c_b,
            &empty_rem_ep,
            "/empty_out",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        // 2. Populated sync, then unchanged sync + deletion-only sync across all 3 remote directions.
        std::fs::write(src_dir.join("same.txt"), b"steady").unwrap();
        let src_ep = vec![Endpoint::Local {
            path: src_dir.clone(),
            raw: format!("{}/", src_dir.display()),
        }];
        let mut conn_a = FaultySftpConnector::new(rem_a.clone(), vec![None, None, None, None]);
        run_local_to_remote_with_connector(
            &args,
            &mut conn_a,
            &src_ep,
            "/tree",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        // All-unchanged upload
        run_local_to_remote_with_connector(
            &args,
            &mut conn_a,
            &src_ep,
            "/tree",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();

        // Deletion-only upload
        std::fs::write(rem_a.join("tree/stale.txt"), b"stale").unwrap();
        run_local_to_remote_with_connector(
            &args,
            &mut conn_a,
            &src_ep,
            "/tree",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(!rem_a.join("tree/stale.txt").exists());

        // Download populated, then unchanged + deletion-only download
        let rem_tree_ep = vec![Endpoint::Remote(RemoteEndpoint {
            user: None,
            device: "a".into(),
            path: "/tree".into(),
            raw_path: "/tree/".into(),
        })];
        let dl_tree = dl_dir.join("tree");
        let mut conn_a2 = FaultySftpConnector::new(rem_a.clone(), vec![None, None, None]);
        run_remote_to_local_with_connector(
            &args,
            &mut conn_a2,
            &rem_tree_ep,
            &dl_tree,
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        std::fs::write(dl_tree.join("stale_local.txt"), b"stale").unwrap();
        run_remote_to_local_with_connector(
            &args,
            &mut conn_a2,
            &rem_tree_ep,
            &dl_tree,
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(!dl_tree.join("stale_local.txt").exists());

        // R2R populated, then unchanged + deletion-only R2R
        let mut conn_a3 = FaultySftpConnector::new(rem_a.clone(), vec![None, None]);
        let mut conn_b3 = FaultySftpConnector::new(rem_b.clone(), vec![None, None]);
        run_remote_to_remote_with_connectors(
            &args,
            &mut conn_a3,
            &mut conn_b3,
            &rem_tree_ep,
            "/tree",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        std::fs::write(rem_b.join("tree/stale_r2r.txt"), b"stale").unwrap();
        run_remote_to_remote_with_connectors(
            &args,
            &mut conn_a3,
            &mut conn_b3,
            &rem_tree_ep,
            "/tree",
            false,
            &filters,
            walk_opts,
            policy,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(!rem_b.join("tree/stale_r2r.txt").exists());
    }

    // P1-6: Non-UTF-8 source entry aborts sync before --delete can remove destination files.
    #[cfg(unix)]
    #[tokio::test]
    async fn walker_non_utf8_source_aborts_before_delete() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("a.txt"), b"a").unwrap();
        std::fs::write(src.join(OsString::from_vec(b"bad-\xff.txt".to_vec())), b"b").unwrap();
        std::fs::write(dst.join("must_survive.txt"), b"keep").unwrap();

        let args = CpCliArgs {
            recursive: true,
            sync: true,
            delete: true,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let err = run_local_to_local(
            &args,
            &[Endpoint::Local {
                path: src.clone(),
                raw: format!("{}/", src.display()),
            }],
            &Endpoint::Local {
                path: dst.clone(),
                raw: format!("{}/", dst.display()),
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("non-UTF-8"));
        assert_eq!(std::fs::read(dst.join("must_survive.txt")).unwrap(), b"keep");
    }

    // P1-8: >24-chunk R2R transfer fails immediately when destination fails at chunk 2 (no deadlock).
    #[tokio::test]
    async fn r2r_destination_write_failure_beyond_channel_capacity_does_not_deadlock() {
        use crate::cpcmd::tests::FaultySftpConnector;

        let tmp = tempfile::tempdir().unwrap();
        let src_root = tmp.path().join("src_dev");
        let dst_root = tmp.path().join("dst_dev");
        std::fs::create_dir_all(&src_root).unwrap();
        std::fs::create_dir_all(&dst_root).unwrap();

        // 50 chunks at 4 KiB/chunk (> BRIDGE_CHANNEL_CAPACITY = 24).
        let payload = vec![0x5Au8; 50 * 4096];
        std::fs::write(src_root.join("big.bin"), &payload).unwrap();

        let mut sc = FaultySftpConnector::new(src_root, vec![None]);
        sc.limits_override = Some((4096, 4096));
        let mut dc = FaultySftpConnector::new(dst_root, vec![None]);
        dc.limits_override = Some((4096, 4096));
        dc.fail_writes_after = Some(1); // fails on chunk 2

        let res = tokio::time::timeout(
            Duration::from_secs(5),
            super::super::r2r::r2r_with_connectors(
                &mut sc,
                &mut dc,
                "/big.bin",
                "/out.bin",
                false,
                false,
                false,
                4,
                None,
                0,
                true,
                &[0],
            ),
        )
        .await
        .expect("r2r must return promptly instead of deadlocking when writer fails");
        assert!(res.is_err());
    }

    // P1-9: Recursive download acquires stage/lock FDs lazily per active worker and cleans up.
    #[tokio::test]
    async fn recursive_download_lazy_stage_and_lock_handles() {
        use super::super::endpoint::RemoteEndpoint;
        use crate::cpcmd::tests::FaultySftpConnector;

        let tmp = tempfile::tempdir().unwrap();
        let rem_root = tmp.path().join("remote");
        let dl_root = tmp.path().join("dl");
        std::fs::create_dir_all(rem_root.join("many")).unwrap();
        std::fs::create_dir_all(&dl_root).unwrap();

        for i in 0..64 {
            std::fs::write(rem_root.join(format!("many/f{i:03}.txt")), format!("data-{i}")).unwrap();
        }

        let args = CpCliArgs {
            recursive: true,
            jobs: 4,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let mut conn = FaultySftpConnector::new(rem_root.clone(), vec![Some(8 * 1024), None]);
        let r_srcs = vec![Endpoint::Remote(RemoteEndpoint {
            user: None,
            device: "box".into(),
            path: "/many".into(),
            raw_path: "/many/".into(),
        })];
        run_remote_to_local_with_connector(
            &args,
            &mut conn,
            &r_srcs,
            &dl_root,
            false,
            &FilterSet::default(),
            walk_opts_from_args(&args),
            sync_policy_from_args(&args),
            None,
            None,
            false,
        )
        .await
        .unwrap();

        for i in 0..64 {
            assert_eq!(
                std::fs::read_to_string(dl_root.join(format!("f{i:03}.txt"))).unwrap(),
                format!("data-{i}")
            );
        }
        assert!(
            !std::fs::read_dir(&dl_root)
                .unwrap()
                .any(|e| e.unwrap().file_name().to_string_lossy().contains(".stage"))
        );
    }

    // P1-10: Journal stays incomplete during Pruning and reconciles by stable key when sources change.
    #[tokio::test]
    async fn journal_phase_and_key_reconciliation_across_source_changes() {
        use crate::cpcmd::tests::FaultySftpConnector;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let rem_root = tmp.path().join("remote");
        let journal_dir = tmp.path().join("cp-jobs");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(rem_root.join("dst")).unwrap();
        let store = JobJournalStore::open_at(journal_dir).unwrap();

        let data_b = vec![b'B'; 90 * 1024];
        let data_c = vec![b'C'; 20 * 1024];
        std::fs::write(src_dir.join("b.bin"), &data_b).unwrap();
        std::fs::write(src_dir.join("c.bin"), &data_c).unwrap();

        let args = CpCliArgs {
            recursive: true,
            sync: true,
            delete: true,
            exclude: vec!["*.keep".into()],
            jobs: 1,
            max_retries: 0,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let srcs = vec![Endpoint::Local {
            path: src_dir.clone(),
            raw: format!("{}/", src_dir.display()),
        }];
        let mut conn1 = FaultySftpConnector::new(rem_root.clone(), vec![Some(32 * 1024)]);
        let _ = run_local_to_remote_with_store(
            &args,
            &mut conn1,
            &srcs,
            "/dst",
            false,
            &FilterSet::new(vec![], vec!["*.keep".into()]),
            walk_opts_from_args(&args),
            sync_policy_from_args(&args),
            None,
            None,
            Some(store.clone()),
        )
        .await
        .unwrap_err();

        let job_id = store.list().unwrap()[0].job_id.clone();

        // Add `a_new.bin` (shifts vector indices!) and remove `c.bin` before resume.
        // Also place an excluded file inside an extraneous subdir so rmdir fails during Pruning!
        let data_a = b"alpha-new".to_vec();
        std::fs::write(src_dir.join("a_new.bin"), &data_a).unwrap();
        std::fs::remove_file(src_dir.join("c.bin")).unwrap();
        std::fs::create_dir_all(rem_root.join("dst/stale_dir")).unwrap();
        std::fs::write(rem_root.join("dst/stale_dir/hold.keep"), b"keep").unwrap();

        let loaded = store.load(&job_id).unwrap();
        let mut conn2 = FaultySftpConnector::new(rem_root.clone(), vec![None]);
        let prune_err = run_local_to_remote_with_store(
            &args,
            &mut conn2,
            &srcs,
            "/dst",
            false,
            &FilterSet::new(vec![], vec!["*.keep".into()]),
            walk_opts_from_args(&args),
            sync_policy_from_args(&args),
            None,
            Some(loaded),
            Some(store.clone()),
        )
        .await
        .unwrap_err();
        assert!(prune_err.to_string().contains("--delete rmdir"));

        // All active transfers committed, but job MUST be in Pruning phase (NOT Completed)!
        let mid_rec = store.load(&job_id).unwrap();
        assert_eq!(mid_rec.phase, JobPhase::Pruning);
        assert!(!mid_rec.is_complete());
        assert_eq!(mid_rec.entries.len(), 2);
        let a_ent = mid_rec
            .entries
            .iter()
            .find(|e| e.dst_path == "/dst/a_new.bin")
            .unwrap();
        let b_ent = mid_rec
            .entries
            .iter()
            .find(|e| e.dst_path == "/dst/b.bin")
            .unwrap();
        assert_eq!(a_ent.status, FileJobStatus::Committed);
        assert_eq!(a_ent.acked_bytes, data_a.len() as u64);
        assert_eq!(b_ent.status, FileJobStatus::Committed);
        assert_eq!(b_ent.acked_bytes, data_b.len() as u64);
        assert_eq!(
            a_ent.full_sha256.as_deref(),
            Some(hex::encode(Sha256::digest(&data_a)).as_str())
        );
        assert_eq!(
            b_ent.full_sha256.as_deref(),
            Some(hex::encode(Sha256::digest(&data_b)).as_str())
        );

        // Remove the blocker inside `stale_dir`, resume again -> Pruning finishes -> Completed!
        std::fs::remove_file(rem_root.join("dst/stale_dir/hold.keep")).unwrap();
        let mut conn3 = FaultySftpConnector::new(rem_root.clone(), vec![None]);
        let loaded2 = store.load(&job_id).unwrap();
        run_local_to_remote_with_store(
            &args,
            &mut conn3,
            &srcs,
            "/dst",
            false,
            &FilterSet::new(vec![], vec!["*.keep".into()]),
            walk_opts_from_args(&args),
            sync_policy_from_args(&args),
            None,
            Some(loaded2),
            Some(store.clone()),
        )
        .await
        .unwrap();

        let done_rec = store.load(&job_id).unwrap();
        assert_eq!(done_rec.phase, JobPhase::Completed);
        assert!(done_rec.is_complete());
        assert!(!rem_root.join("dst/stale_dir").exists());
    }
}

