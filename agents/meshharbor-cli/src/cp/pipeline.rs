// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! High-throughput pipelined async SFTP I/O (`16–64` in-flight requests bounded
//! by an `8 MiB` window), contiguous ACK checkpointing, adaptive deflate
//! compression, and shared reservation-based token-bucket bandwidth limiting.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read as _, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use futures::FutureExt as _;
use futures::stream::{FuturesUnordered, StreamExt as _};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::StatusCode;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Mutex;

use super::progress::ProgressTracker;
use crate::cpcmd::{SftpClient, TransferAttemptErr, classify_sftp};

/// Maximum in-flight bytes per file pipeline (8 MiB).
pub const MAX_INFLIGHT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum buffered out-of-order bytes before pausing speculative read dispatch.
const MAX_REORDER_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
    rate_bps: f64,
    capacity: f64,
}

/// Shared async reservation-based token-bucket rate limiter across `-j` workers.
#[derive(Debug)]
pub struct BandwidthLimiter {
    state: Mutex<BucketState>,
}

impl BandwidthLimiter {
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = (bytes_per_sec.max(1)) as f64;
        // Allow small initial burst (capped at 512 KiB) while smoothing pacing.
        let capacity = (rate * 0.25).clamp(rate.min(65_536.0), 512.0 * 1024.0);
        Self {
            state: Mutex::new(BucketState {
                tokens: capacity,
                last_refill: Instant::now(),
                rate_bps: rate,
                capacity,
            }),
        }
    }

    pub async fn acquire(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let sleep_dur = {
            let mut st = self.state.lock().await;
            let now = Instant::now();
            let elapsed = now.duration_since(st.last_refill).as_secs_f64();
            if elapsed > 0.0 {
                st.tokens = (st.tokens + elapsed * st.rate_bps).min(st.capacity);
                st.last_refill = now;
            }
            st.tokens -= bytes as f64;
            if st.tokens >= 0.0 {
                None
            } else {
                Some(Duration::from_secs_f64((-st.tokens) / st.rate_bps))
            }
        };
        if let Some(d) = sleep_dur
            && !d.is_zero()
        {
            tokio::time::sleep(d).await;
        }
    }
}

/// Tracks out-of-order chunk acknowledgements and advances the exact contiguous
/// verified byte offset so partial reconnects resume cleanly without gaps.
#[derive(Debug, Clone)]
pub struct ContiguousTracker {
    contiguous: u64,
    completed: BTreeMap<u64, u64>,
}

impl ContiguousTracker {
    pub fn new(start_offset: u64) -> Self {
        Self {
            contiguous: start_offset,
            completed: BTreeMap::new(),
        }
    }

    pub fn contiguous(&self) -> u64 {
        self.contiguous
    }

    pub fn mark_acked(&mut self, offset: u64, len: u64) -> u64 {
        if len == 0 {
            return self.contiguous;
        }
        let end = offset.saturating_add(len);
        if end <= self.contiguous {
            return self.contiguous;
        }
        self.completed
            .entry(offset)
            .and_modify(|prev| *prev = (*prev).max(len))
            .or_insert(len);

        while let Some(&start) = self.completed.keys().next() {
            if start <= self.contiguous {
                let l = self.completed.remove(&start).unwrap_or(0);
                let chunk_end = start.saturating_add(l);
                if chunk_end > self.contiguous {
                    self.contiguous = chunk_end;
                }
            } else {
                break;
            }
        }
        self.contiguous
    }
}

/// Compress a chunk with raw deflate (`flate2::Compression::fast()`), returning
/// `None` if compression does not reduce byte size.
pub fn maybe_deflate_chunk(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 128 {
        return None;
    }
    let mut enc = DeflateEncoder::new(Vec::with_capacity(raw.len()), Compression::fast());
    if enc.write_all(raw).is_err() {
        return None;
    }
    let compressed = enc.finish().ok()?;
    if compressed.len() < raw.len() {
        Some(compressed)
    } else {
        None
    }
}

/// Decompress a raw-deflate chunk bounded strictly to `expected_len` bytes.
pub fn inflate_chunk_bounded(compressed: &[u8], expected_len: usize) -> std::io::Result<Vec<u8>> {
    let dec = DeflateDecoder::new(compressed);
    let mut out = Vec::with_capacity(expected_len);
    dec.take((expected_len as u64).saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() != expected_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "deflate length mismatch: expected {expected_len}, got {}",
                out.len()
            ),
        ));
    }
    Ok(out)
}

pub fn effective_pipeline_window(concurrency: usize, chunk_size: usize) -> usize {
    let max_by_bytes = (MAX_INFLIGHT_BYTES / chunk_size.max(1)).max(1);
    concurrency.clamp(1, 64).min(max_by_bytes)
}

/// Read `[start_offset .. total_size)` sequentially from `local_file` (computing
/// `Sha256` on-the-fly in 1 pass) and dispatch pipelined async SFTP writes.
///
/// Returns `(running_hasher, contiguous_acked_offset, Result<()>)`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pipelined_upload_range(
    sftp: &SftpClient,
    handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    initial_hasher: Sha256,
    concurrency: usize,
    use_compress: bool,
    bw: Option<&Arc<BandwidthLimiter>>,
    progress: Option<(&ProgressTracker, usize)>,
) -> (Sha256, u64, std::result::Result<(), TransferAttemptErr>) {
    let chunk_size = sftp.max_write_len.max(1);
    let window = effective_pipeline_window(concurrency, chunk_size);
    let mut hasher = initial_hasher;
    let mut tracker = ContiguousTracker::new(start_offset);
    let mut read_offset = start_offset;
    let deflate_allowed = Arc::new(AtomicBool::new(use_compress && sftp.has_write_deflate));

    let mut inflight = FuturesUnordered::new();
    let mut read_err: Option<TransferAttemptErr> = None;

    loop {
        while inflight.len() < window && read_offset < total_size && read_err.is_none() {
            let want = (total_size - read_offset).min(chunk_size as u64) as usize;
            let mut buf = vec![0u8; want];
            let mut filled = 0usize;
            while filled < want {
                match local_file.read(&mut buf[filled..want]).await {
                    Ok(0) => {
                        read_err = Some(TransferAttemptErr::Fatal(anyhow!(
                            "local source file shrank during upload at offset {}/{total_size}",
                            read_offset + filled as u64
                        )));
                        break;
                    }
                    Ok(n) => filled += n,
                    Err(e) => {
                        read_err = Some(TransferAttemptErr::Fatal(anyhow!(
                            "read local source: {e}"
                        )));
                        break;
                    }
                }
            }
            if read_err.is_some() {
                break;
            }
            hasher.update(&buf);
            let off = read_offset;
            read_offset += want as u64;

            if let Some(limiter) = bw {
                limiter.acquire(want).await;
            }

            let deflate_flag = deflate_allowed.clone();
            let fut = async move {
                if deflate_flag.load(Ordering::Relaxed)
                    && let Some(compressed) = maybe_deflate_chunk(&buf)
                {
                    match sftp
                        .write_deflate_chunk(handle, off, buf.len() as u32, compressed)
                        .await
                    {
                        Ok(()) => return (off, want, Ok(())),
                        Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {
                            deflate_flag.store(false, Ordering::Relaxed);
                        }
                        Err(e) => return (off, want, Err(e)),
                    }
                }
                let res = sftp.write_chunk(handle, off, buf).await;
                (off, want, res)
            };
            inflight.push(fut);
        }

        let Some((off, len, res)) = inflight.next().await else {
            break;
        };
        match res {
            Ok(()) => {
                let contig = tracker.mark_acked(off, len as u64);
                if let Some((prog, slot)) = progress {
                    prog.advance_worker(slot, len as u64, contig);
                }
            }
            Err(e) => {
                // Drain any completions already queued locally before failing so
                // contiguous checkpoint preserves maximal acknowledged progress.
                while let Some(ready) = inflight.next().now_or_never() {
                    if let Some((roff, rlen, Ok(()))) = ready {
                        let contig = tracker.mark_acked(roff, rlen as u64);
                        if let Some((prog, slot)) = progress {
                            prog.advance_worker(slot, rlen as u64, contig);
                        }
                    } else {
                        break;
                    }
                }
                return (
                    hasher,
                    tracker.contiguous(),
                    Err(classify_sftp(e, &format!("SFTP write at {off}"))),
                );
            }
        }
    }

    if let Some(err) = read_err {
        return (hasher, tracker.contiguous(), Err(err));
    }
    (hasher, tracker.contiguous(), Ok(()))
}

/// Pipelined SFTP download starting at `start_offset`, reordering out-of-order
/// read responses into sequential local writes and incremental SHA-256 updates.
///
/// Handles arbitrary SFTP short reads cleanly by re-queueing gaps and adapting
/// chunk size to the server's actual per-read return ceiling.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pipelined_download_range<F>(
    sftp: &SftpClient,
    remote_handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    initial_hasher: Sha256,
    concurrency: usize,
    use_compress: bool,
    bw: Option<&Arc<BandwidthLimiter>>,
    progress: Option<(&ProgressTracker, usize)>,
    checkpoint_interval: u64,
    mut on_checkpoint: F,
) -> (u64, Sha256, std::result::Result<(), TransferAttemptErr>)
where
    F: FnMut(u64, &Sha256) -> anyhow::Result<()>,
{
    let mut effective_chunk = sftp.max_read_len.max(1);
    let mut hasher = initial_hasher;
    let mut write_cursor = start_offset;
    let mut next_req_offset = start_offset;
    let mut last_checkpoint_offset = start_offset;
    let mut pending_subranges: VecDeque<(u64, u32)> = VecDeque::new();
    let mut reorder: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut reorder_bytes = 0usize;
    let deflate_allowed = Arc::new(AtomicBool::new(use_compress && sftp.has_read_deflate));

    let mut inflight = FuturesUnordered::new();

    loop {
        let window = effective_pipeline_window(concurrency, effective_chunk);
        while inflight.len() < window
            && reorder_bytes < MAX_REORDER_BYTES
            && (!pending_subranges.is_empty() || next_req_offset < total_size)
        {
            let (off, want) = if let Some(pair) = pending_subranges.pop_front() {
                pair
            } else {
                let w = (total_size - next_req_offset).min(effective_chunk as u64) as u32;
                let o = next_req_offset;
                next_req_offset += w as u64;
                (o, w)
            };

            let deflate_flag = deflate_allowed.clone();
            let fut = async move {
                if deflate_flag.load(Ordering::Relaxed) {
                    match sftp.read_deflate_chunk(remote_handle, off, want).await {
                        Ok(data) => return (off, want, Ok(data)),
                        Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {
                            deflate_flag.store(false, Ordering::Relaxed);
                        }
                        Err(e) => return (off, want, Err(e)),
                    }
                }
                let res = sftp.read_chunk(remote_handle, off, want).await;
                (off, want, res)
            };
            inflight.push(fut);
        }

        let Some((off, want, res)) = inflight.next().await else {
            break;
        };
        let data = match res {
            Ok(d) => d,
            Err(e) => {
                let _ = local_file.flush().await;
                let _ = local_file.sync_all().await;
                let _ = on_checkpoint(write_cursor, &hasher);
                return (
                    write_cursor,
                    hasher,
                    Err(classify_sftp(e, &format!("SFTP read at {off}"))),
                );
            }
        };

        if data.is_empty() {
            let _ = local_file.flush().await;
            let _ = local_file.sync_all().await;
            let _ = on_checkpoint(write_cursor, &hasher);
            return (
                write_cursor,
                hasher,
                Err(TransferAttemptErr::Transient(anyhow!(
                    "unexpected EOF reading remote file at {off}/{total_size}"
                ))),
            );
        }

        if let Some(limiter) = bw {
            limiter.acquire(data.len()).await;
        }

        let take = (data.len() as u64).min(total_size - off) as usize;
        if take < want as usize && off + (take as u64) < total_size {
            let rem_off = off + (take as u64);
            let rem_len = want - (take as u32);
            pending_subranges.push_front((rem_off, rem_len));
            if take >= 4096 && take < effective_chunk && off + (want as u64) <= total_size {
                effective_chunk = take;
            }
        }
        reorder_bytes = reorder_bytes.saturating_add(take);
        reorder.insert(off, data[..take].to_vec());

        while let Some(chunk) = reorder.remove(&write_cursor) {
            reorder_bytes = reorder_bytes.saturating_sub(chunk.len());
            if let Err(e) = local_file.write_all(&chunk).await {
                return (
                    write_cursor,
                    hasher,
                    Err(TransferAttemptErr::Fatal(anyhow!(
                        "write local partial: {e}"
                    ))),
                );
            }
            hasher.update(&chunk);
            write_cursor += chunk.len() as u64;
            if let Some((prog, slot)) = progress {
                prog.advance_worker(slot, chunk.len() as u64, write_cursor);
            }
            if checkpoint_interval > 0 && write_cursor - last_checkpoint_offset >= checkpoint_interval
            {
                if let Err(e) = local_file.flush().await {
                    return (
                        write_cursor,
                        hasher,
                        Err(TransferAttemptErr::Fatal(anyhow!(
                            "flush local partial: {e}"
                        ))),
                    );
                }
                if let Err(e) = local_file.sync_all().await {
                    return (
                        write_cursor,
                        hasher,
                        Err(TransferAttemptErr::Fatal(anyhow!(
                            "fsync local partial: {e}"
                        ))),
                    );
                }
                if let Err(e) = on_checkpoint(write_cursor, &hasher) {
                    return (write_cursor, hasher, Err(TransferAttemptErr::Fatal(e)));
                }
                last_checkpoint_offset = write_cursor;
            }
        }
    }

    (write_cursor, hasher, Ok(()))
}

/// Pipelined streaming SHA-256 of `[start_offset, start_offset + len)` through an
/// already-open remote SFTP handle (fallback when `hash-file` / `hash-handle` is
/// unavailable or times out).
pub async fn hash_remote_handle_pipelined(
    sftp: &SftpClient,
    handle: &str,
    label: &str,
    start_offset: u64,
    len: u64,
    concurrency: usize,
) -> std::result::Result<String, SftpError> {
    let mut effective_chunk = sftp.max_read_len.max(1);
    let end = start_offset.saturating_add(len);
    let mut cursor = start_offset;
    let mut next_req = start_offset;
    let mut pending_subranges: VecDeque<(u64, u32)> = VecDeque::new();
    let mut reorder: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut reorder_bytes = 0usize;
    let mut hasher = Sha256::new();
    let mut inflight = FuturesUnordered::new();

    while cursor < end {
        let window = effective_pipeline_window(concurrency, effective_chunk);
        while inflight.len() < window
            && reorder_bytes < MAX_REORDER_BYTES
            && (!pending_subranges.is_empty() || next_req < end)
        {
            let (off, want) = if let Some(pair) = pending_subranges.pop_front() {
                pair
            } else {
                let w = (end - next_req).min(effective_chunk as u64) as u32;
                let o = next_req;
                next_req += w as u64;
                (o, w)
            };
            inflight.push(async move {
                let res = sftp.read_chunk(handle, off, want).await;
                (off, want, res)
            });
        }

        let Some((off, want, res)) = inflight.next().await else {
            break;
        };
        let chunk = res?;
        if chunk.is_empty() {
            return Err(SftpError::IO(format!(
                "remote file {label} ended early at {off}/{end}"
            )));
        }
        let take = (chunk.len() as u64).min(end - off) as usize;
        if take < want as usize && off + (take as u64) < end {
            pending_subranges.push_front((off + take as u64, want - take as u32));
            if take >= 4096 && take < effective_chunk && off + want as u64 <= end {
                effective_chunk = take;
            }
        }
        reorder_bytes = reorder_bytes.saturating_add(take);
        reorder.insert(off, chunk[..take].to_vec());

        while let Some(ordered) = reorder.remove(&cursor) {
            reorder_bytes = reorder_bytes.saturating_sub(ordered.len());
            hasher.update(&ordered);
            cursor += ordered.len() as u64;
        }
    }

    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_tracker_handles_out_of_order_and_gaps() {
        let mut t = ContiguousTracker::new(100);
        assert_eq!(t.contiguous(), 100);
        // Out-of-order chunks 200..300 and 300..400 arrive before 100..200.
        assert_eq!(t.mark_acked(200, 100), 100);
        assert_eq!(t.mark_acked(300, 100), 100);
        // Gap fills at 100..200 -> contiguous jumps cleanly to 400!
        assert_eq!(t.mark_acked(100, 100), 400);
        // Duplicate earlier range is ignored.
        assert_eq!(t.mark_acked(150, 50), 400);
        // Another gap: 500..600 arrives while 400..500 is missing -> stays 400.
        assert_eq!(t.mark_acked(500, 100), 400);
    }

    #[test]
    fn deflate_round_trip_and_incompressible_bypass() {
        let compressible = vec![b'A'; 64 * 1024];
        let compressed = maybe_deflate_chunk(&compressible).expect("should compress");
        assert!(compressed.len() < compressible.len() / 10);
        let decoded = inflate_chunk_bounded(&compressed, compressible.len()).unwrap();
        assert_eq!(decoded, compressible);

        // High-entropy pseudo-random bytes should auto-bypass.
        let mut x = 0x1234_5678u32;
        let incompressible: Vec<u8> = (0..16 * 1024)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        assert!(maybe_deflate_chunk(&incompressible).is_none());
    }

    #[tokio::test]
    async fn bandwidth_limiter_enforces_rate_across_concurrent_tasks() {
        // 200 KiB/s; initial burst <= 50 KiB; acquiring 150 KiB across 3 tasks takes >= ~400ms.
        let limiter = Arc::new(BandwidthLimiter::new(200 * 1024));
        let start = Instant::now();
        let mut joins = Vec::new();
        for _ in 0..3 {
            let l = limiter.clone();
            joins.push(tokio::spawn(async move {
                l.acquire(50 * 1024).await;
            }));
        }
        for j in joins {
            j.await.unwrap();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(350),
            "expected >=350ms pacing for 150KiB @ 200KiB/s, got {elapsed:?}"
        );
    }
}
