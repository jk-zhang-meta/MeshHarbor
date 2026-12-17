// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-local-disk Remote-to-Remote (`devA:path devB:path`) streamed SFTP bridge.
//!
//! Two pinned SFTP sessions pump pipelined chunks through a bounded in-memory
//! channel directly into `devB`'s private `.stage/data.part` with end-to-end
//! SHA-256 verification before atomic `commit-handle` / `posix-rename`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow};
use futures::FutureExt as _;
use futures::stream::{FuturesUnordered, StreamExt as _};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;

use super::filters::is_already_compressed_path;
use super::pipeline::{
    BandwidthLimiter, ContiguousTracker, SharedCompressibilityBreaker, effective_pipeline_window,
    max_reorder_bytes, maybe_deflate_chunk_async, pop_next_pipelined_read_range,
    saves_at_least_five_percent,
};
use super::progress::ProgressTracker;
use crate::cpcmd::{
    COMMIT_HANDLE_EXT, ConnectFailure, CpOutcome, SftpClient, SftpConnector, TransferAttemptErr,
    classify_sftp, commit_remote_atomic, generate_run_id, hash_remote_handle_range,
    hash_remote_range, is_not_found_sftp_err, is_remote_parent_swap_safe, is_remote_private_dir,
    is_remote_regular, part_tag, private_remote_attrs, private_remote_dir_attrs, remote_join,
    remote_parent_and_name, resolve_remote_parent_canon, safe_cleanup_remote_stage,
    validate_remote_upload_leaf,
};

const BRIDGE_CHANNEL_CAPACITY: usize = 24;

#[derive(Debug, Clone)]
pub struct R2rFileState {
    pub dst_scope: String,
    pub run_id: String,
    pub src_path: String,
    pub dst_path_raw: String,
    pub preserve: bool,
    pub compress: bool,
    pub verify: bool,
    pub concurrency: usize,
    pub bw: Option<Arc<BandwidthLimiter>>,
    pub initial_resumed_from: Option<u64>,
    pub active_remote_part: Option<String>,
    pub active_remote_uid: Option<u32>,
    pub known_contiguous_offset: Option<u64>,
    pub resumed_from_journal: bool,
}

impl R2rFileState {
    pub fn new(
        dst_scope: String,
        src_path: String,
        dst_path_raw: String,
        preserve: bool,
        compress: bool,
        verify: bool,
        concurrency: usize,
        bw: Option<Arc<BandwidthLimiter>>,
    ) -> Self {
        Self {
            dst_scope,
            run_id: generate_run_id(),
            src_path,
            dst_path_raw,
            preserve,
            compress,
            verify,
            concurrency,
            bw,
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            resumed_from_journal: false,
        }
    }
}

/// Transfer one remote file from `src_sftp` -> `dst_sftp` with ZERO local disk usage.
pub(crate) async fn r2r_file_over_sessions(
    src_sftp: &SftpClient,
    dst_sftp: &SftpClient,
    state: &mut R2rFileState,
    progress: Option<(&ProgressTracker, usize)>,
) -> std::result::Result<(u64, String, String), TransferAttemptErr> {
    let src_query = if state.src_path.is_empty() {
        "."
    } else {
        state.src_path.as_str()
    };
    let src_meta = src_sftp
        .stat(src_query)
        .await
        .map_err(|e| classify_sftp(e, "stat remote source"))?;
    if src_meta.is_dir() {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote source {src_query:?} is a directory"
        )));
    }
    let total_size = src_meta
        .size
        .ok_or_else(|| TransferAttemptErr::Fatal(anyhow!("remote source size unknown")))?;

    let src_leaf = remote_parent_and_name(src_query).1;
    if src_leaf.is_empty() {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote source {src_query:?} has empty filename"
        )));
    }

    let remote_dst = if state.dst_path_raw == "/" {
        validate_remote_upload_leaf(src_leaf).map_err(TransferAttemptErr::Fatal)?;
        format!("/{src_leaf}")
    } else if state.dst_path_raw.is_empty() || state.dst_path_raw.ends_with('/') {
        validate_remote_upload_leaf(src_leaf).map_err(TransferAttemptErr::Fatal)?;
        remote_join(state.dst_path_raw.trim_end_matches('/'), src_leaf)
    } else {
        match dst_sftp.stat(&state.dst_path_raw).await {
            Ok(m) if m.is_dir() => {
                validate_remote_upload_leaf(src_leaf).map_err(TransferAttemptErr::Fatal)?;
                remote_join(&state.dst_path_raw, src_leaf)
            }
            Ok(_) => state.dst_path_raw.clone(),
            Err(ref e) if is_not_found_sftp_err(e) => state.dst_path_raw.clone(),
            Err(e) => return Err(classify_sftp(e, "stat remote destination")),
        }
    };

    let (remote_parent_raw, dst_leaf) = {
        let (p, n) = remote_parent_and_name(&remote_dst);
        (p.to_string(), n.to_string())
    };
    if dst_leaf.is_empty() {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote destination {remote_dst:?} has empty file name"
        )));
    }
    let Some(canon_parent) = resolve_remote_parent_canon(dst_sftp, &remote_parent_raw).await else {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "refusing remote staging: destination server failed to canonicalize parent {remote_parent_raw:?}"
        )));
    };
    let remote_dst = remote_join(&canon_parent, &dst_leaf);

    // Remote free-space preflight on destination via `statvfs@openssh.com` when supported.
    if total_size > 0
        && let Ok(Some(sv)) = dst_sftp.statvfs(&canon_parent).await
    {
        let block_unit = sv.fragment_size.max(sv.block_size);
        if sv.blocks > 0 && block_unit > 0 {
            let avail = sv.blocks_avail.saturating_mul(block_unit);
            let need = total_size.saturating_sub(state.known_contiguous_offset.unwrap_or(0));
            if avail < need {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "insufficient remote free space in {canon_parent}: need {need} bytes, only {avail} bytes available"
                )));
            }
        }
    }

    let tag = part_tag("r2r", &state.dst_scope, src_query, &remote_dst);
    if state.active_remote_part.is_some() {
        let still_swap_safe = dst_sftp
            .lstat(&canon_parent)
            .await
            .ok()
            .is_some_and(|pm| is_remote_parent_swap_safe(&pm, state.active_remote_uid));
        if !still_swap_safe {
            state.run_id = generate_run_id();
            state.active_remote_part = None;
            state.known_contiguous_offset = None;
        }
    }

    let mut remote_stage_dir =
        remote_join(&canon_parent, &format!(".meshharbor-cp-{tag}-{}.stage", state.run_id));
    let mut remote_part = remote_join(&remote_stage_dir, "data.part");

    if state.active_remote_part.as_deref() != Some(remote_part.as_str()) {
        dst_sftp
            .mkdir(&remote_stage_dir, private_remote_dir_attrs())
            .await
            .map_err(|e| classify_sftp(e, "create private remote staging directory"))?;
        let dmeta = dst_sftp
            .lstat(&remote_stage_dir)
            .await
            .map_err(|e| classify_sftp(e, "lstat remote staging directory"))?;
        if !is_remote_private_dir(&dmeta, None) {
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "remote staging directory {remote_stage_dir} is not a private 0700 directory"
            )));
        }
        state.active_remote_uid = dmeta.uid;
    } else {
        match dst_sftp.lstat(&remote_stage_dir).await {
            Ok(dmeta) => {
                if !is_remote_private_dir(&dmeta, state.active_remote_uid) {
                    state.active_remote_part = None;
                    state.active_remote_uid = None;
                    return Err(TransferAttemptErr::Fatal(anyhow!(
                        "remote staging directory {remote_stage_dir} changed type, owner, or permissions"
                    )));
                }
            }
            Err(ref e) if state.resumed_from_journal && is_not_found_sftp_err(e) => {
                state.run_id = generate_run_id();
                state.active_remote_part = None;
                state.known_contiguous_offset = None;
                state.resumed_from_journal = false;
                remote_stage_dir = remote_join(
                    &canon_parent,
                    &format!(".meshharbor-cp-{tag}-{}.stage", state.run_id),
                );
                remote_part = remote_join(&remote_stage_dir, "data.part");
                dst_sftp
                    .mkdir(&remote_stage_dir, private_remote_dir_attrs())
                    .await
                    .map_err(|e| classify_sftp(e, "create private remote staging directory"))?;
                let dmeta = dst_sftp
                    .lstat(&remote_stage_dir)
                    .await
                    .map_err(|e| classify_sftp(e, "lstat remote staging directory"))?;
                if !is_remote_private_dir(&dmeta, None) {
                    return Err(TransferAttemptErr::Fatal(anyhow!(
                        "remote staging directory {remote_stage_dir} is not private 0700"
                    )));
                }
                state.active_remote_uid = dmeta.uid;
            }
            Err(e) => {
                return Err(classify_sftp(e, "lstat remote staging directory on resume"));
            }
        }
    }

    let parent_swap_safe = dst_sftp
        .lstat(&canon_parent)
        .await
        .ok()
        .is_some_and(|pm| is_remote_parent_swap_safe(&pm, state.active_remote_uid));
    if !dst_sftp.has_commit_handle && !parent_swap_safe {
        let _ = dst_sftp.rmdir(&remote_stage_dir).await;
        state.active_remote_part = None;
        state.active_remote_uid = None;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "refusing unsafe remote staging in non-sticky shared writable directory \
             {canon_parent} without server support for handle-bound {COMMIT_HANDLE_EXT}"
        )));
    }

    let mut resume_offset: u64 = 0;
    let mut prefix_hash_hex: Option<String> = None;

    let dst_handle = match dst_sftp
        .open(
            &remote_part,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
            private_remote_attrs(),
        )
        .await
    {
        Ok(h) => {
            state.active_remote_part = Some(remote_part.clone());
            let fmeta = dst_sftp
                .fstat(&h)
                .await
                .map_err(|e| classify_sftp(e, "fstat newly created remote partial"))?;
            if !is_remote_regular(&fmeta)
                || (state.active_remote_uid.is_some() && fmeta.uid != state.active_remote_uid)
            {
                let _ = dst_sftp.close_handle(&h).await;
                state.active_remote_part = None;
                state.active_remote_uid = None;
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote partial {remote_part} is not a regular file owned by uploader"
                )));
            }
            if state.active_remote_uid.is_none() {
                state.active_remote_uid = fmeta.uid;
            }
            h
        }
        Err(SftpError::Status(s)) if s.status_code == StatusCode::Failure => {
            if state.active_remote_part.as_deref() != Some(remote_part.as_str()) {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote staging path {remote_part} already exists and was not created by this transfer"
                )));
            }
            let lmeta = dst_sftp
                .lstat(&remote_part)
                .await
                .map_err(|e| classify_sftp(e, "lstat existing remote partial"))?;
            if !is_remote_regular(&lmeta) {
                state.active_remote_part = None;
                state.active_remote_uid = None;
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "refusing non-regular remote staging file {remote_part}"
                )));
            }
            let h = dst_sftp
                .open(
                    &remote_part,
                    OpenFlags::READ | OpenFlags::WRITE,
                    private_remote_attrs(),
                )
                .await
                .map_err(|e| classify_sftp(e, "reopen remote partial for resume"))?;
            let fmeta = match dst_sftp.fstat(&h).await {
                Ok(m) => m,
                Err(e) => {
                    let _ = dst_sftp.close_handle(&h).await;
                    return Err(classify_sftp(e, "fstat resumed remote partial"));
                }
            };
            if !is_remote_regular(&fmeta)
                || (state.active_remote_uid.is_some() && fmeta.uid != state.active_remote_uid)
            {
                let _ = dst_sftp.close_handle(&h).await;
                state.active_remote_part = None;
                state.active_remote_uid = None;
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote partial {remote_part} changed type or owner across reconnect"
                )));
            }
            let fmeta_len = fmeta.size.unwrap_or(0);
            let candidate_len = state
                .known_contiguous_offset
                .map_or(fmeta_len, |c| fmeta_len.min(c))
                .min(total_size);
            let mut valid_resume = false;
            if candidate_len > 0 {
                let dst_prefix_sha = if dst_sftp.has_hash_handle {
                    match dst_sftp.hash_handle(&h, 0, candidate_len).await {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = dst_sftp.close_handle(&h).await;
                            return Err(classify_sftp(e, "hash destination partial prefix"));
                        }
                    }
                } else if dst_sftp.has_hash_file && parent_swap_safe {
                    match hash_remote_range(dst_sftp, &remote_part, 0, candidate_len).await {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = dst_sftp.close_handle(&h).await;
                            return Err(classify_sftp(e, "hash destination partial prefix"));
                        }
                    }
                } else {
                    match hash_remote_handle_range(dst_sftp, &h, &remote_part, 0, candidate_len)
                        .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = dst_sftp.close_handle(&h).await;
                            return Err(classify_sftp(e, "hash destination partial prefix"));
                        }
                    }
                };
                let src_prefix_sha = match hash_remote_range(src_sftp, src_query, 0, candidate_len).await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = dst_sftp.close_handle(&h).await;
                        return Err(classify_sftp(e, "hash source prefix on r2r resume"));
                    }
                };
                if dst_prefix_sha == src_prefix_sha {
                    if fmeta_len > candidate_len {
                        if let Err(e) = dst_sftp
                            .fsetstat(
                                &h,
                                FileAttributes {
                                    size: Some(candidate_len),
                                    ..FileAttributes::empty()
                                },
                            )
                            .await
                        {
                            let _ = dst_sftp.close_handle(&h).await;
                            return Err(classify_sftp(e, "truncate remote partial to contiguous checkpoint"));
                        }
                    }
                    resume_offset = candidate_len;
                    prefix_hash_hex = Some(src_prefix_sha);
                    valid_resume = true;
                }
            }
            if !valid_resume {
                if let Err(e) = dst_sftp
                    .fsetstat(
                        &h,
                        FileAttributes {
                            size: Some(0),
                            ..FileAttributes::empty()
                        },
                    )
                    .await
                {
                    let _ = dst_sftp.close_handle(&h).await;
                    return Err(classify_sftp(e, "truncate corrupt remote partial"));
                }
            }
            h
        }
        Err(e) => return Err(classify_sftp(e, "create remote partial exclusively")),
    };

    if state.initial_resumed_from.is_none() {
        state.initial_resumed_from = Some(resume_offset);
    }
    if let Some((prog, _)) = progress
        && resume_offset > 0
    {
        prog.add_resumed_bytes(resume_offset);
    }

    let src_handle = match src_sftp
        .open(src_query, OpenFlags::READ, FileAttributes::empty())
        .await
    {
        Ok(h) => h,
        Err(e) => {
            let _ = dst_sftp.close_handle(&dst_handle).await;
            return Err(classify_sftp(e, "open remote source"));
        }
    };

    // Stream `[resume_offset .. total_size)` through a bounded memory channel directly
    // from `src_sftp` -> `dst_sftp` (zero local disk).
    let skip_compress = is_already_compressed_path(src_leaf);
    let use_read_compress = state.compress && !skip_compress && src_sftp.has_read_deflate;
    let use_write_compress = state.compress && !skip_compress && dst_sftp.has_write_deflate;
    let (tx, rx) = mpsc::channel::<(u64, Vec<u8>)>(BRIDGE_CHANNEL_CAPACITY);

    let reader_fut = async {
        let tx = tx;
        let mut effective_chunk = src_sftp.max_read_len.max(1);
        let mut cursor = resume_offset;
        let mut next_req = resume_offset;
        let mut pending_subranges: BTreeMap<u64, u32> = BTreeMap::new();
        let mut reorder: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut reorder_bytes = 0usize;
        let reorder_cap = max_reorder_bytes();
        let deflate_allowed = Arc::new(AtomicBool::new(use_read_compress));
        let breaker = SharedCompressibilityBreaker::new();
        let mut inflight = FuturesUnordered::new();

        loop {
            let window = effective_pipeline_window(state.concurrency, effective_chunk);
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
                let df = deflate_allowed.clone();
                let breaker_c = breaker.clone();
                let src_h = src_handle.as_str();
                inflight.push(async move {
                    if df.load(Ordering::Relaxed) && breaker_c.should_try_compress(want as usize) {
                        match src_sftp.read_deflate_chunk_meta(src_h, off, want).await {
                            Ok(chunk) => {
                                let comp_len = if chunk.was_compressed {
                                    Some(chunk.wire_len)
                                } else {
                                    None
                                };
                                breaker_c.record_outcome(chunk.data.len(), comp_len);
                                return (off, want, Ok(chunk.data));
                            }
                            Err(SftpError::Status(s))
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
                    let res = src_sftp.read_chunk(src_h, off, want).await;
                    (off, want, res)
                });
            }

            let Some((off, want, res)) = inflight.next().await else {
                break;
            };
            let chunk = res.map_err(|e| classify_sftp(e, &format!("SFTP r2r read at {off}")))?;
            if chunk.is_empty() {
                return Err(TransferAttemptErr::Transient(anyhow!(
                    "unexpected EOF reading remote source {src_query:?} at {off}/{total_size}"
                )));
            }
            if let Some(ref limiter) = state.bw {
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
            reorder_bytes = reorder_bytes.saturating_add(take);
            reorder.insert(off, chunk[..take].to_vec());

            while let Some(ordered) = reorder.remove(&cursor) {
                reorder_bytes = reorder_bytes.saturating_sub(ordered.len());
                let len = ordered.len() as u64;
                if tx.send((cursor, ordered)).await.is_err() {
                    return Err(TransferAttemptErr::Transient(anyhow!(
                        "r2r writer closed early"
                    )));
                }
                cursor += len;
            }
        }
        if cursor != total_size {
            let err = std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "r2r remote source {src_query:?} truncated at {cursor}/{total_size} (pending_gaps={}, reorder_bytes={reorder_bytes})",
                    pending_subranges.len()
                ),
            );
            return Err(TransferAttemptErr::Transient(anyhow::Error::new(err)));
        }
        drop(tx);
        Ok::<(), TransferAttemptErr>(())
    };

    let writer_fut = async {
        enum WriterEvent {
            Chunk(u64, Vec<u8>),
            RxClosed,
            WriteDone(u64, usize, std::result::Result<(), SftpError>),
        }

        let mut rx = rx;
        let chunk_size = dst_sftp.max_write_len.max(1);
        let window = effective_pipeline_window(state.concurrency, chunk_size);
        let mut tracker = ContiguousTracker::new(resume_offset);
        let deflate_allowed = Arc::new(AtomicBool::new(use_write_compress));
        let breaker = SharedCompressibilityBreaker::new();
        let mut inflight = FuturesUnordered::new();
        let mut rx_open = true;

        loop {
            let event = if inflight.is_empty() {
                if !rx_open {
                    break;
                }
                match rx.recv().await {
                    Some((base_off, data)) => WriterEvent::Chunk(base_off, data),
                    None => WriterEvent::RxClosed,
                }
            } else if inflight.len() < window && rx_open {
                // Concurrently poll incoming source chunks AND pending write completions
                // so in-flight deflate/write futures always drain even while waiting for
                // slow source reads (prevents deflate CPU semaphore deadlock).
                tokio::select! {
                    maybe_chunk = rx.recv() => match maybe_chunk {
                        Some((base_off, data)) => WriterEvent::Chunk(base_off, data),
                        None => WriterEvent::RxClosed,
                    },
                    Some((off, len, res)) = inflight.next() => WriterEvent::WriteDone(off, len, res),
                }
            } else {
                let Some((off, len, res)) = inflight.next().await else {
                    continue;
                };
                WriterEvent::WriteDone(off, len, res)
            };

            match event {
                WriterEvent::RxClosed => {
                    rx_open = false;
                }
                WriterEvent::Chunk(base_off, data) => {
                    // Split into `dst_sftp.max_write_len` slices if source chunk was larger.
                    let mut pos = 0usize;
                    while pos < data.len() {
                        let end = (pos + chunk_size).min(data.len());
                        let slice = data[pos..end].to_vec();
                        let off = base_off + pos as u64;
                        let slen = slice.len();
                        pos = end;
                        let df = deflate_allowed.clone();
                        let breaker_c = breaker.clone();
                        let dst_h = dst_handle.as_str();
                        inflight.push(async move {
                            let mut raw = slice;
                            if df.load(Ordering::Relaxed) && breaker_c.should_try_compress(slen) {
                                let (returned_raw, maybe_comp) =
                                    match maybe_deflate_chunk_async(raw).await {
                                        Ok(pair) => pair,
                                        Err(e) => {
                                            breaker_c.cancel_probe();
                                            return (
                                                off,
                                                slen,
                                                Err(SftpError::IO(format!(
                                                    "deflate r2r chunk at {off}: {e}"
                                                ))),
                                            );
                                        }
                                    };
                                raw = returned_raw;
                                breaker_c.record_outcome(slen, maybe_comp.as_ref().map(Vec::len));
                                if let Some(compressed) = maybe_comp
                                    && saves_at_least_five_percent(slen, compressed.len())
                                {
                                    match dst_sftp
                                        .write_deflate_chunk(dst_h, off, slen as u32, compressed)
                                        .await
                                    {
                                        Ok(()) => return (off, slen, Ok(())),
                                        Err(SftpError::Status(s))
                                            if s.status_code == StatusCode::OpUnsupported =>
                                        {
                                            df.store(false, Ordering::Relaxed);
                                        }
                                        Err(e) => return (off, slen, Err(e)),
                                    }
                                }
                            }
                            let res = dst_sftp.write_chunk(dst_h, off, raw).await;
                            (off, slen, res)
                        });
                    }
                }
                WriterEvent::WriteDone(off, len, res) => match res {
                    Ok(()) => {
                        let contig = tracker.mark_acked(off, len as u64);
                        if let Some((prog, slot)) = progress {
                            prog.advance_worker(slot, len as u64, contig);
                        }
                    }
                    Err(e) => {
                        rx.close();
                        drop(rx);
                        while let Some(ready) = inflight.next().now_or_never() {
                            if let Some((roff, rlen, Ok(()))) = ready {
                                tracker.mark_acked(roff, rlen as u64);
                            } else {
                                break;
                            }
                        }
                        return (
                            tracker.contiguous(),
                            Err(classify_sftp(e, &format!("SFTP r2r write at {off}"))),
                        );
                    }
                },
            }
        }
        rx.close();
        drop(rx);
        (tracker.contiguous(), Ok(()))
    };

    let (read_res, (contig_acked, write_res)) = tokio::join!(reader_fut, writer_fut);
    if let Err(e) = write_res {
        state.known_contiguous_offset = Some(contig_acked);
        let _ = src_sftp.close_handle(&src_handle).await;
        let _ = dst_sftp.close_handle(&dst_handle).await;
        return Err(e);
    }
    if let Err(e) = read_res {
        state.known_contiguous_offset = Some(contig_acked);
        let _ = src_sftp.close_handle(&src_handle).await;
        let _ = dst_sftp.close_handle(&dst_handle).await;
        return Err(e);
    }

    // Verify source did not grow or mutate during transfer.
    let trailing = src_sftp
        .read_chunk(&src_handle, total_size, 1)
        .await
        .map_err(|e| {
            let _ = src_sftp.close_handle(&src_handle);
            let _ = dst_sftp.close_handle(&dst_handle);
            classify_sftp(e, "check EOF past remote source size")
        })?;
    let src_fmeta = src_sftp.fstat(&src_handle).await.ok();
    let _ = src_sftp.close_handle(&src_handle).await;
    if !trailing.is_empty()
        || src_fmeta
            .as_ref()
            .and_then(|m| m.size)
            .is_some_and(|sz| sz != total_size)
    {
        let _ = dst_sftp.close_handle(&dst_handle).await;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote source {src_query:?} changed size during r2r transfer"
        )));
    }

    // Compute authoritative source whole-file SHA-256 on `src_sftp` (1-RTT via `hash-file`).
    let src_whole_sha = hash_remote_range(src_sftp, src_query, 0, total_size)
        .await
        .map_err(|e| {
            let _ = dst_sftp.close_handle(&dst_handle);
            classify_sftp(e, "verify remote source whole-file SHA-256")
        })?;
    let after_src = src_sftp.stat(src_query).await.map_err(|e| {
        let _ = dst_sftp.close_handle(&dst_handle);
        classify_sftp(e, "re-stat remote source after hash")
    })?;
    if after_src.size != Some(total_size) || after_src.mtime != src_meta.mtime {
        let _ = dst_sftp.close_handle(&dst_handle).await;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote source {src_query:?} mutated during r2r transfer"
        )));
    }
    let _ = prefix_hash_hex; // already validated on resume before streaming

    // When `commit-handle@meshharbor.net` is advertised, the server performs the
    // authoritative `sync_all()` + atomic rename + parent-dir sync in one RTT,
    // eliminating the redundant pre-commit `fsync@openssh.com` round-trip.
    if !dst_sftp.has_commit_handle
        && let Err(e) = dst_sftp.fsync(&dst_handle).await
    {
        let _ = dst_sftp.close_handle(&dst_handle).await;
        return Err(classify_sftp(e, "fsync remote partial"));
    }

    // Preserve mode & timestamps BEFORE commit!
    let target_perms = if state.preserve {
        src_meta.permissions.map(|p| p & 0o777)
    } else {
        match dst_sftp.lstat(&remote_dst).await {
            Ok(existing) if !existing.is_dir() && !existing.is_symlink() => {
                existing.permissions.map(|p| p & 0o777)
            }
            _ => src_meta.permissions.map(|p| p & 0o777).or(Some(0o644)),
        }
    };
    let mut set_attrs = FileAttributes {
        permissions: target_perms,
        ..FileAttributes::empty()
    };
    if state.preserve {
        set_attrs.atime = src_meta.atime;
        set_attrs.mtime = src_meta.mtime;
    }
    if set_attrs.permissions.is_some() || set_attrs.atime.is_some() || set_attrs.mtime.is_some() {
        match dst_sftp.fsetstat(&dst_handle, set_attrs).await {
            Ok(()) => {}
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {}
            Err(e) => {
                let _ = dst_sftp.close_handle(&dst_handle).await;
                return Err(classify_sftp(e, "fsetstat attributes on remote partial"));
            }
        }
    }

    let handle_meta = dst_sftp.fstat(&dst_handle).await.map_err(|e| {
        let _ = dst_sftp.close_handle(&dst_handle);
        classify_sftp(e, "fstat completed remote partial")
    })?;
    if !is_remote_regular(&handle_meta)
        || handle_meta.size != Some(total_size)
        || (state.active_remote_uid.is_some() && handle_meta.uid != state.active_remote_uid)
    {
        let _ = dst_sftp.close_handle(&dst_handle).await;
        state.active_remote_part = None;
        state.active_remote_uid = None;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote partial metadata mismatch after r2r stream: expected {total_size}, got {:?}",
            handle_meta.size
        )));
    }

    let dst_staged_sha = if dst_sftp.has_hash_handle {
        dst_sftp
            .hash_handle(&dst_handle, 0, total_size)
            .await
            .map_err(|e| {
                let _ = dst_sftp.close_handle(&dst_handle);
                classify_sftp(e, "verify remote destination staged SHA-256 via handle")
            })?
    } else if dst_sftp.has_hash_file && parent_swap_safe {
        hash_remote_range(dst_sftp, &remote_part, 0, total_size)
            .await
            .map_err(|e| {
                let _ = dst_sftp.close_handle(&dst_handle);
                classify_sftp(e, "verify remote destination staged SHA-256")
            })?
    } else {
        hash_remote_handle_range(dst_sftp, &dst_handle, &remote_part, 0, total_size)
            .await
            .map_err(|e| {
                let _ = dst_sftp.close_handle(&dst_handle);
                classify_sftp(e, "verify remote destination staged SHA-256")
            })?
    };

    if dst_staged_sha != src_whole_sha {
        let _ = dst_sftp
            .fsetstat(
                &dst_handle,
                FileAttributes {
                    size: Some(0),
                    ..FileAttributes::empty()
                },
            )
            .await;
        let _ = dst_sftp.close_handle(&dst_handle).await;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote-to-remote SHA-256 mismatch before commit: source={src_whole_sha}, dest={dst_staged_sha}"
        )));
    }

    if dst_sftp.has_commit_handle {
        if let Err(e) = dst_sftp.commit_handle(&dst_handle, &remote_dst).await {
            let _ = dst_sftp.close_handle(&dst_handle).await;
            return Err(classify_sftp(e, "commit-handle r2r partial into place"));
        }
    } else {
        let parent_still_safe = dst_sftp
            .lstat(&canon_parent)
            .await
            .ok()
            .is_some_and(|pm| is_remote_parent_swap_safe(&pm, state.active_remote_uid));
        if !parent_still_safe {
            let _ = dst_sftp.close_handle(&dst_handle).await;
            state.active_remote_part = None;
            state.active_remote_uid = None;
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "destination parent {canon_parent} is no longer swap-safe before commit"
            )));
        }
        dst_sftp
            .close_handle(&dst_handle)
            .await
            .map_err(|e| classify_sftp(e, "close r2r partial"))?;
        commit_remote_atomic(dst_sftp, &remote_part, &remote_dst).await?;
    }
    let _ = dst_sftp.rmdir(&remote_stage_dir).await;

    if state.verify {
        let verified_sha = hash_remote_range(dst_sftp, &remote_dst, 0, total_size)
            .await
            .map_err(|e| classify_sftp(e, "post-commit --verify remote SHA-256"))?;
        if verified_sha != src_whole_sha {
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "post-commit --verify failed on {remote_dst}: expected {src_whole_sha}, got {verified_sha}"
            )));
        }
    }

    let _ = Sha256::new(); // keeps import clean if needed
    Ok((total_size, src_whole_sha, remote_dst))
}

/// Transfer a single remote file between two `SftpConnector`s with automatic reconnect & resume.
pub async fn r2r_with_connectors<C1: SftpConnector, C2: SftpConnector>(
    src_conn: &mut C1,
    dst_conn: &mut C2,
    src_path: &str,
    dst_path_raw: &str,
    preserve: bool,
    compress: bool,
    verify: bool,
    concurrency: usize,
    bw: Option<Arc<BandwidthLimiter>>,
    max_retries: usize,
    quiet: bool,
    backoff_ms: &[u64],
) -> Result<CpOutcome> {
    let dst_scope = dst_conn.target_scope().to_string();
    let mut state = R2rFileState::new(
        dst_scope,
        src_path.to_string(),
        dst_path_raw.to_string(),
        preserve,
        compress,
        verify,
        concurrency,
        bw,
    );
    let mut reconnects = 0usize;

    for attempt in 0..=max_retries {
        if attempt > 0 {
            let delay = backoff_ms
                .get((attempt - 1).min(backoff_ms.len().saturating_sub(1)))
                .copied()
                .unwrap_or(5000);
            if !quiet {
                eprintln!("\nreconnecting remote-to-remote transfer (attempt {attempt}/{max_retries}) in {delay}ms...");
            }
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            reconnects += 1;
        }

        let sc = match src_conn.connect().await {
            Ok(c) => c,
            Err(ConnectFailure::Fatal(e)) => return Err(e),
            Err(ConnectFailure::Transient(e)) => {
                if attempt >= max_retries {
                    return Err(e.context("r2r source connect failed after max retries"));
                }
                continue;
            }
        };
        let dc = match dst_conn.connect().await {
            Ok(c) => c,
            Err(ConnectFailure::Fatal(e)) => return Err(e),
            Err(ConnectFailure::Transient(e)) => {
                if attempt >= max_retries {
                    return Err(e.context("r2r destination connect failed after max retries"));
                }
                continue;
            }
        };

        match r2r_file_over_sessions(&sc.sftp, &dc.sftp, &mut state, None).await {
            Ok((bytes, sha256_hex, _)) => {
                let _ = sc.sftp.close_session();
                let _ = dc.sftp.close_session();
                return Ok(CpOutcome {
                    bytes,
                    resumed_from: state.initial_resumed_from.unwrap_or(0),
                    reconnects,
                    sha256_hex,
                });
            }
            Err(TransferAttemptErr::Fatal(e)) => {
                if let Some(ref part) = state.active_remote_part {
                    safe_cleanup_remote_stage(&dc.sftp, part, state.active_remote_uid).await;
                }
                let _ = sc.sftp.close_session();
                let _ = dc.sftp.close_session();
                return Err(e);
            }
            Err(TransferAttemptErr::Transient(e)) => {
                let _ = sc.sftp.close_session();
                let _ = dc.sftp.close_session();
                if attempt >= max_retries {
                    if let Some(ref part) = state.active_remote_part
                        && let Ok(clean) = dst_conn.connect().await
                    {
                        safe_cleanup_remote_stage(&clean.sftp, part, state.active_remote_uid).await;
                        let _ = clean.sftp.close_session();
                    }
                    return Err(e.context("r2r transfer interrupted and exceeded max retries"));
                }
            }
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::pipeline::with_test_deflate_semaphore;
    use crate::cpcmd::tests::FaultySftpConnector;
    use tokio::sync::Semaphore;

    #[tokio::test]
    async fn compressed_r2r_completes_without_deadlock_under_single_deflate_permit() {
        let tmp = tempfile::tempdir().unwrap();
        let src_root = tmp.path().join("src_remote");
        let dst_root = tmp.path().join("dst_remote");
        std::fs::create_dir_all(&src_root).unwrap();
        std::fs::create_dir_all(&dst_root).unwrap();

        // 2 MiB compressible payload with 64 KiB chunk limit => 32 chunks (> BRIDGE_CHANNEL_CAPACITY)
        // under a 1-permit compression semaphore: previously deadlocked between reader inflate
        // and unpolled writer deflate futures!
        let mut payload = Vec::with_capacity(2 * 1024 * 1024);
        for i in 0..(2 * 1024 * 1024 / 64) {
            let byte = b'A' + (i % 26) as u8;
            payload.extend(std::iter::repeat_n(byte, 64));
        }
        let expected_sha = hex::encode(Sha256::digest(&payload));
        std::fs::write(src_root.join("big.txt"), &payload).unwrap();

        let mut src_conn = FaultySftpConnector::new(src_root, vec![None]);
        src_conn.advertise_deflate = true;
        src_conn.advertise_handle_ops = true;
        src_conn.limits_override = Some((64 * 1024, 64 * 1024));

        let mut dst_conn = FaultySftpConnector::new(dst_root.clone(), vec![None]);
        dst_conn.advertise_deflate = true;
        dst_conn.advertise_handle_ops = true;
        dst_conn.limits_override = Some((64 * 1024, 64 * 1024));

        let single_permit_sem = Arc::new(Semaphore::new(1));
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            with_test_deflate_semaphore(
                single_permit_sem,
                r2r_with_connectors(
                    &mut src_conn,
                    &mut dst_conn,
                    "/big.txt",
                    "/big.txt",
                    false,
                    true, // compress = true!
                    true,
                    16, // concurrency = 16 > 1 permit!
                    None,
                    0,
                    true,
                    &[0],
                ),
            ),
        )
        .await
        .expect("compressed R2R MUST NOT deadlock under 1-permit deflate semaphore")
        .unwrap();

        assert_eq!(outcome.bytes, payload.len() as u64);
        assert_eq!(outcome.sha256_hex, expected_sha);
        assert_eq!(std::fs::read(dst_root.join("big.txt")).unwrap(), payload);
        assert!(
            src_conn.deflate_calls.load(Ordering::SeqCst) > 0,
            "expected source read-deflate to execute"
        );
        assert!(
            dst_conn.deflate_calls.load(Ordering::SeqCst) > 0,
            "expected destination write-deflate to execute"
        );
    }
}
