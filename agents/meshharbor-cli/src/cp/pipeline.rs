// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! High-throughput pipelined async SFTP I/O (`16–64` in-flight requests bounded
//! by a `16 MiB` window / `1 MiB` constrained), 4-offset durable download
//! checkpointing, non-blocking adaptive deflate compression with a runtime
//! compressibility circuit breaker, multi-stream work-stealing ranged downloads,
//! and shared reservation-based token-bucket bandwidth limiting.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{Read as _, SeekFrom, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use futures::FutureExt as _;
use futures::stream::{FuturesUnordered, StreamExt as _};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::StatusCode;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
use tokio::sync::{Mutex, Notify, Semaphore};

use super::args::is_constrained_host;
use super::progress::ProgressTracker;
use crate::cpcmd::{SftpClient, TransferAttemptErr, classify_sftp};

/// Maximum in-flight bytes per file pipeline on normal hosts (16 MiB).
pub const MAX_INFLIGHT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum in-flight bytes per file pipeline on constrained/router hosts (1 MiB).
pub const CONSTRAINED_MAX_INFLIGHT_BYTES: usize = 1024 * 1024;
/// Maximum buffered out-of-order bytes before pausing speculative read dispatch (32 MiB).
pub const MAX_REORDER_BYTES: usize = 32 * 1024 * 1024;
/// Constrained/router cap on out-of-order reorder buffering (4 MiB).
pub const CONSTRAINED_MAX_REORDER_BYTES: usize = 4 * 1024 * 1024;

/// Early recovery checkpoint threshold after transfer start/resume (256 KiB).
pub const EARLY_CHECKPOINT_BYTES: u64 = 256 * 1024;
/// Steady-state dirty-byte threshold between durable download checkpoints (32 MiB).
pub const STEADY_CHECKPOINT_BYTES: u64 = 32 * 1024 * 1024;
/// Steady-state elapsed-time threshold between durable download checkpoints (5 s).
pub const STEADY_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum remaining payload bytes to use the direct kernel-overlay bulk TCP channel (64 KiB).
pub const BULK_MIN_BYTES: u64 = 64 * 1024;
/// Crisp connect timeout for direct kernel-overlay bulk TCP dials before silent SFTP fallback.
pub const BULK_CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);
/// Short timeout before the first payload/ACK byte on a `bulk-channel-v2`
/// kernel WireGuard fast-lane socket so a stalled/blackholed WG path trips
/// `bulk_v2_disabled` and falls back to v1/SFTP instead of stalling 60 s.
pub const BULK_V2_FIRST_DATA_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-chunk idle timeout for bulk TCP reads/writes.
pub const BULK_IO_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bulk TCP streaming buffer size on normal hosts (512 KiB).
pub const BULK_CHUNK_SIZE: usize = 512 * 1024;
/// Bulk TCP streaming buffer size on constrained/router hosts (64 KiB).
pub const CONSTRAINED_BULK_CHUNK_SIZE: usize = 64 * 1024;

pub(crate) const BULK_OP_DOWNLOAD: u8 = 0;
pub(crate) const BULK_OP_UPLOAD: u8 = 1;
const BULK_STATUS_OK: u8 = 0;
const BULK_STATUS_IO_ERR: u8 = 2;

/// Number of initial chunks sampled before the compressibility breaker may trip.
pub const COMPRESS_WARMUP_SAMPLES: usize = 4;
/// Consecutive chunks saving `< 5%` before temporarily bypassing deflate.
pub const COMPRESS_MISS_THRESHOLD: usize = 8;
/// Raw bytes bypassed before probing 1 chunk for compressibility again (16 MiB).
pub const COMPRESS_BYPASS_BYTES: u64 = 16 * 1024 * 1024;

/// Work-stealing extent size for multi-stream ranged downloads (4 MiB).
pub const MULTISTREAM_EXTENT_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum speculative lead ahead of the contiguous prefix for multi-stream downloads (32 MiB).
pub const MULTISTREAM_MAX_SPECULATIVE_LEAD: u64 = 32 * 1024 * 1024;

pub fn max_inflight_bytes_for(constrained: bool) -> usize {
    if constrained {
        CONSTRAINED_MAX_INFLIGHT_BYTES
    } else {
        MAX_INFLIGHT_BYTES
    }
}

pub fn max_inflight_bytes() -> usize {
    max_inflight_bytes_for(is_constrained_host())
}

pub fn max_reorder_bytes_for(constrained: bool) -> usize {
    if constrained {
        CONSTRAINED_MAX_REORDER_BYTES
    } else {
        MAX_REORDER_BYTES
    }
}

#[cfg(test)]
tokio::task_local! {
    static TEST_DEFLATE_CPU_SEMAPHORE: Arc<Semaphore>;
    static TEST_MAX_REORDER_BYTES: usize;
    static TEST_BULK_V2_FIRST_DATA_TIMEOUT: Duration;
}

#[cfg(test)]
pub(crate) async fn with_test_bulk_v2_first_data_timeout<F, T>(timeout: Duration, fut: F) -> T
where
    F: Future<Output = T>,
{
    TEST_BULK_V2_FIRST_DATA_TIMEOUT.scope(timeout, fut).await
}

fn bulk_v2_first_data_timeout() -> Duration {
    #[cfg(test)]
    {
        if let Ok(d) = TEST_BULK_V2_FIRST_DATA_TIMEOUT.try_with(|v| *v) {
            return d;
        }
    }
    BULK_V2_FIRST_DATA_TIMEOUT
}

/// Bind an unprivileged TCP socket strictly to BOTH the local `mh-kwg0` device
/// (`SO_BINDTODEVICE` on Linux 5.7+) AND the local `100.126.x.y` IPv4 address so
/// `bulk-channel-v2` traffic can ONLY egress via `mh-kwg0` and NEVER spills out
/// the host's default gateway even if a peer's `/32` route disappears locally.
fn bind_bulk_v2_socket(
    local_bind_ip: std::net::IpAddr,
    ifname: &str,
) -> std::io::Result<tokio::net::TcpSocket> {
    let local_v4 = match local_bind_ip {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "bulk-channel-v2 requires an IPv4 local mh-kwg0 bind address",
            )
        })?,
    };
    let sock = tokio::net::TcpSocket::new_v4()?;
    #[cfg(target_os = "linux")]
    {
        sock.bind_device(Some(ifname.as_bytes()))?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ifname;
    }
    sock.bind(std::net::SocketAddr::new(
        std::net::IpAddr::V4(local_v4),
        0,
    ))?;
    Ok(sock)
}

#[cfg(test)]
pub(crate) async fn with_test_deflate_semaphore<F: Future>(
    sem: Arc<Semaphore>,
    fut: F,
) -> F::Output {
    TEST_DEFLATE_CPU_SEMAPHORE.scope(sem, fut).await
}

#[cfg(test)]
pub(crate) async fn with_test_reorder_cap<F: Future>(cap: usize, fut: F) -> F::Output {
    TEST_MAX_REORDER_BYTES.scope(cap, fut).await
}

pub fn max_reorder_bytes() -> usize {
    #[cfg(test)]
    if let Ok(cap) = TEST_MAX_REORDER_BYTES.try_with(|c| *c) {
        return cap;
    }
    max_reorder_bytes_for(is_constrained_host())
}

fn deflate_cpu_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let permits = if is_constrained_host() {
            cpus.clamp(1, 2)
        } else {
            cpus.clamp(2, 8)
        };
        Arc::new(Semaphore::new(permits))
    })
}

fn current_deflate_cpu_semaphore() -> Arc<Semaphore> {
    #[cfg(test)]
    if let Ok(sem) = TEST_DEFLATE_CPU_SEMAPHORE.try_with(Arc::clone) {
        return sem;
    }
    deflate_cpu_semaphore().clone()
}

/// Explicit 4-offset download progress state.
///
/// Invariant:
/// `durable_offset <= verified_contiguous_offset <= written_offset <= received_offset`.
/// ONLY `durable_offset` is ever persisted as crash-resumable progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadOffsets {
    /// High-water mark of bytes received over SFTP.
    pub received_offset: u64,
    /// Contiguous bytes written to the local `.part` file.
    pub written_offset: u64,
    /// Contiguous bytes written AND hashed into the running SHA-256 prefix state.
    pub verified_contiguous_offset: u64,
    /// Contiguous bytes durably `sync_all()`'d in `.part` AND persisted in `data.part.meta`.
    pub durable_offset: u64,
}

impl DownloadOffsets {
    pub fn new(start_offset: u64) -> Self {
        Self {
            received_offset: start_offset,
            written_offset: start_offset,
            verified_contiguous_offset: start_offset,
            durable_offset: start_offset,
        }
    }
}

/// Configurable trigger thresholds for durable download checkpointing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointPolicy {
    pub early_bytes: u64,
    pub steady_bytes: u64,
    pub steady_interval: Duration,
}

impl Default for CheckpointPolicy {
    fn default() -> Self {
        Self {
            early_bytes: EARLY_CHECKPOINT_BYTES,
            steady_bytes: STEADY_CHECKPOINT_BYTES,
            steady_interval: STEADY_CHECKPOINT_INTERVAL,
        }
    }
}

/// Tracks the 4 download offsets and decides when a durable checkpoint
/// (`sync_all()` + `write_private_meta_in_stage`) should execute.
#[derive(Debug, Clone)]
pub struct DownloadCheckpointTracker {
    offsets: DownloadOffsets,
    policy: CheckpointPolicy,
    start_offset: u64,
    early_done: bool,
    last_checkpoint_at: Instant,
}

impl DownloadCheckpointTracker {
    pub fn new(start_offset: u64, policy: CheckpointPolicy, now: Instant) -> Self {
        Self {
            offsets: DownloadOffsets::new(start_offset),
            policy,
            start_offset,
            early_done: policy.early_bytes == 0,
            last_checkpoint_at: now,
        }
    }

    pub fn offsets(&self) -> DownloadOffsets {
        self.offsets
    }

    pub fn record_received(&mut self, end_offset: u64) {
        if end_offset > self.offsets.received_offset {
            self.offsets.received_offset = end_offset;
        }
    }

    pub fn record_written(&mut self, contiguous_written: u64) {
        if contiguous_written > self.offsets.written_offset {
            self.offsets.written_offset = contiguous_written;
        }
        if self.offsets.received_offset < self.offsets.written_offset {
            self.offsets.received_offset = self.offsets.written_offset;
        }
    }

    pub fn record_verified(&mut self, contiguous_verified: u64) {
        let clamped = contiguous_verified.min(self.offsets.written_offset);
        if clamped > self.offsets.verified_contiguous_offset {
            self.offsets.verified_contiguous_offset = clamped;
        }
    }

    pub fn dirty_bytes(&self) -> u64 {
        self.offsets
            .verified_contiguous_offset
            .saturating_sub(self.offsets.durable_offset)
    }

    pub fn has_dirty_bytes(&self) -> bool {
        self.dirty_bytes() > 0
    }

    /// Returns `true` when a durable checkpoint should be triggered:
    /// 1. First `256 KiB` completed (early small-file recovery checkpoint), OR
    /// 2. At least `32 MiB` of verified dirty bytes accumulated, OR
    /// 3. At least `5 seconds` elapsed since last checkpoint with dirty bytes.
    pub fn should_checkpoint(&self, now: Instant) -> bool {
        let dirty = self.dirty_bytes();
        if dirty == 0 {
            return false;
        }
        if !self.early_done && self.policy.early_bytes > 0 && dirty >= self.policy.early_bytes {
            return true;
        }
        if self.policy.steady_bytes > 0 && dirty >= self.policy.steady_bytes {
            return true;
        }
        if !self.policy.steady_interval.is_zero()
            && now.saturating_duration_since(self.last_checkpoint_at) >= self.policy.steady_interval
        {
            return true;
        }
        false
    }

    /// Advance `durable_offset` ONLY after `sync_all()` AND metadata persistence
    /// BOTH succeed. Never call this when a checkpoint fails!
    pub fn mark_durable(&mut self, persisted_offset: u64, now: Instant) {
        let clamped = persisted_offset.min(self.offsets.verified_contiguous_offset);
        if clamped > self.offsets.durable_offset {
            self.offsets.durable_offset = clamped;
        }
        if self.offsets.durable_offset.saturating_sub(self.start_offset) >= self.policy.early_bytes
        {
            self.early_done = true;
        }
        self.last_checkpoint_at = now;
    }
}

/// Per-file runtime compressibility circuit breaker:
/// samples at least the first `4` chunks; if `8` consecutive chunks save `< 5%`
/// (`compressed_len * 100 >= raw_len * 95`), bypasses deflate for the next
/// `16 MiB` of raw bytes, then probes 1 chunk again.
#[derive(Debug, Clone)]
pub struct CompressibilityBreaker {
    samples_seen: usize,
    consecutive_misses: usize,
    bypass_remaining_bytes: u64,
    probe_inflight: bool,
    warmup_samples: usize,
    miss_threshold: usize,
    bypass_bytes: u64,
}

impl Default for CompressibilityBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl CompressibilityBreaker {
    pub fn new() -> Self {
        Self::with_params(
            COMPRESS_WARMUP_SAMPLES,
            COMPRESS_MISS_THRESHOLD,
            COMPRESS_BYPASS_BYTES,
        )
    }

    pub fn with_params(warmup_samples: usize, miss_threshold: usize, bypass_bytes: u64) -> Self {
        Self {
            samples_seen: 0,
            consecutive_misses: 0,
            bypass_remaining_bytes: 0,
            probe_inflight: false,
            warmup_samples,
            miss_threshold: miss_threshold.max(1),
            bypass_bytes,
        }
    }

    /// Returns `true` if this chunk should attempt compression/deflate, or
    /// `false` if the circuit breaker is bypassing compression for this region.
    pub fn should_try_compress(&mut self, raw_len: usize) -> bool {
        if self.bypass_remaining_bytes > 0 {
            self.bypass_remaining_bytes = self
                .bypass_remaining_bytes
                .saturating_sub(raw_len as u64);
            return false;
        }
        if self.probe_inflight {
            return false;
        }
        if self.samples_seen >= self.warmup_samples
            && self.consecutive_misses >= self.miss_threshold
        {
            // Re-probe 1 chunk after completing a bypass window.
            self.probe_inflight = true;
            return true;
        }
        true
    }

    /// Record compression outcome for a chunk of `raw_len` bytes.
    /// Pass `Some(compressed_len)` if deflate produced a compressed buffer, or
    /// `None` if deflate did not shrink the chunk.
    pub fn record_outcome(&mut self, raw_len: usize, compressed_len: Option<usize>) {
        self.probe_inflight = false;
        self.samples_seen = self.samples_seen.saturating_add(1);
        let saved_at_least_5pct = match compressed_len {
            Some(c_len) if raw_len > 0 => c_len.saturating_mul(100) < raw_len.saturating_mul(95),
            _ => false,
        };
        if saved_at_least_5pct {
            self.consecutive_misses = 0;
            self.bypass_remaining_bytes = 0;
        } else {
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
            if self.samples_seen >= self.warmup_samples
                && self.consecutive_misses >= self.miss_threshold
            {
                self.bypass_remaining_bytes = self.bypass_bytes;
            }
        }
    }

    /// Clear `probe_inflight` if an in-flight probe aborted due to transport error
    /// or `OpUnsupported` before producing a compression measurement.
    pub fn cancel_probe(&mut self) {
        self.probe_inflight = false;
    }

    pub fn is_bypassing(&self) -> bool {
        self.bypass_remaining_bytes > 0
    }

    pub fn bypass_remaining_bytes(&self) -> u64 {
        self.bypass_remaining_bytes
    }

    pub fn consecutive_misses(&self) -> usize {
        self.consecutive_misses
    }
}

/// Thread-safe handle to a per-file [`CompressibilityBreaker`] shared across
/// pipelined chunks or parallel download streams.
#[derive(Debug, Clone, Default)]
pub struct SharedCompressibilityBreaker {
    inner: Arc<std::sync::Mutex<CompressibilityBreaker>>,
}

impl SharedCompressibilityBreaker {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(CompressibilityBreaker::new())),
        }
    }

    pub fn should_try_compress(&self, raw_len: usize) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .should_try_compress(raw_len)
    }

    pub fn record_outcome(&self, raw_len: usize, compressed_len: Option<usize>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_outcome(raw_len, compressed_len);
    }

    pub fn cancel_probe(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancel_probe();
    }
}

/// Returns `true` iff `compressed_len` saves at least 5% relative to `raw_len`.
pub fn saves_at_least_five_percent(raw_len: usize, compressed_len: usize) -> bool {
    raw_len > 0 && compressed_len.saturating_mul(100) < raw_len.saturating_mul(95)
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
    rate_bps: f64,
    capacity: f64,
}

/// Shared async reservation-based token-bucket rate limiter across `-j` workers
/// and `--streams` download flows.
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

    /// Return the exact disjoint sub-ranges within `[self.contiguous .. range_end)`
    /// that have NOT yet been acknowledged/written.
    pub fn unwritten_gaps(&self, range_end: u64) -> Vec<DownloadExtent> {
        let mut gaps = Vec::new();
        let mut cur = self.contiguous;
        for (&start, &len) in &self.completed {
            if cur >= range_end {
                break;
            }
            if start > cur {
                gaps.push(DownloadExtent {
                    start: cur,
                    end: start.min(range_end),
                });
            }
            let seg_end = start.saturating_add(len);
            if seg_end > cur {
                cur = seg_end;
            }
        }
        if cur < range_end {
            gaps.push(DownloadExtent {
                start: cur,
                end: range_end,
            });
        }
        gaps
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

/// Non-blocking raw-deflate compression offloaded onto `tokio::task::spawn_blocking`
/// under a bounded CPU semaphore so Tokio async worker threads are never blocked.
///
/// The `OwnedSemaphorePermit` is moved INSIDE the blocking closure so it is always
/// released as soon as CPU compression finishes, independent of future polling.
pub async fn maybe_deflate_chunk_async(
    raw: Vec<u8>,
) -> std::io::Result<(Vec<u8>, Option<Vec<u8>>)> {
    if raw.len() < 128 {
        return Ok((raw, None));
    }
    let permit = current_deflate_cpu_semaphore()
        .acquire_owned()
        .await
        .map_err(|_| std::io::Error::other("deflate semaphore closed"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let compressed = maybe_deflate_chunk(&raw);
        (raw, compressed)
    })
    .await
    .map_err(|e| std::io::Error::other(format!("join deflate task: {e}")))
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

/// Non-blocking raw-deflate decompression offloaded onto `tokio::task::spawn_blocking`
/// under a bounded CPU semaphore so Tokio async worker threads are never blocked.
///
/// The `OwnedSemaphorePermit` is moved INSIDE the blocking closure so it is always
/// released as soon as CPU decompression finishes, independent of future polling.
pub async fn inflate_chunk_bounded_async(
    compressed: Vec<u8>,
    expected_len: usize,
) -> std::io::Result<Vec<u8>> {
    let permit = current_deflate_cpu_semaphore()
        .acquire_owned()
        .await
        .map_err(|_| std::io::Error::other("deflate semaphore closed"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        inflate_chunk_bounded(&compressed, expected_len)
    })
    .await
    .map_err(|e| std::io::Error::other(format!("join inflate task: {e}")))?
}

/// Compute active multi-stream worker budgets given available sessions and the
/// user's effective `--concurrency` budget.
///
/// Caps active streams to `effective_concurrency` and distributes the budget
/// across active streams with a minimum of `1` request per stream so total
/// in-flight reads never exceed `effective_concurrency`.
pub fn multistream_request_budgets(available_streams: usize, concurrency: usize) -> Vec<usize> {
    let effective_concurrency = concurrency.clamp(1, 64);
    let active_streams = available_streams.max(1).min(effective_concurrency);
    let base = effective_concurrency / active_streams;
    let remainder = effective_concurrency % active_streams;
    (0..active_streams)
        .map(|i| base + usize::from(i < remainder))
        .collect()
}

/// Select the next `(offset, len)` read range for a pipelined SFTP reader with
/// an out-of-order reorder buffer.
///
/// Always dispatches a range starting at `cursor` (`range.start == cursor`)
/// regardless of current reorder buffer occupancy so a delayed short read at
/// the contiguous frontier can never deadlock or silently truncate output.
pub(crate) fn pop_next_pipelined_read_range(
    cursor: u64,
    next_req: &mut u64,
    end: u64,
    effective_chunk: usize,
    pending_subranges: &mut BTreeMap<u64, u32>,
    reorder_bytes: usize,
    reorder_cap: usize,
) -> Option<(u64, u32)> {
    while let Some((&off, &len)) = pending_subranges.first_key_value() {
        let seg_end = off.saturating_add(u64::from(len));
        if seg_end <= cursor {
            pending_subranges.remove(&off);
        } else if off < cursor {
            pending_subranges.remove(&off);
            let trimmed = (seg_end - cursor).min(u64::from(u32::MAX)) as u32;
            pending_subranges
                .entry(cursor)
                .and_modify(|prev| *prev = (*prev).max(trimmed))
                .or_insert(trimmed);
            break;
        } else {
            break;
        }
    }

    let earliest_pending = pending_subranges.first_key_value().map(|(&off, _)| off);
    let next_start = match earliest_pending {
        Some(off) if *next_req >= end || off <= *next_req => off,
        _ if *next_req < end => *next_req,
        _ => return None,
    };

    if reorder_bytes >= reorder_cap && next_start != cursor {
        return None;
    }

    if earliest_pending == Some(next_start) {
        let len = pending_subranges.remove(&next_start).expect("key exists");
        Some((next_start, len))
    } else {
        let w = (end - *next_req).min(effective_chunk as u64) as u32;
        let o = *next_req;
        *next_req += u64::from(w);
        Some((o, w))
    }
}

pub fn effective_pipeline_window_for(
    concurrency: usize,
    chunk_size: usize,
    constrained: bool,
) -> usize {
    let max_by_bytes = (max_inflight_bytes_for(constrained) / chunk_size.max(1)).max(1);
    concurrency.clamp(1, 64).min(max_by_bytes)
}

pub fn effective_pipeline_window(concurrency: usize, chunk_size: usize) -> usize {
    effective_pipeline_window_for(concurrency, chunk_size, is_constrained_host())
}

/// Hardware-accelerated SHA-256 hasher backed by `ring::digest::SHA256`
/// (uses x86 SHA-NI / AVX2 and ARMv8 SHA2 extensions automatically, matching
/// `meshharbord::sftp_builtin` and avoiding pure-Rust `sha2` CPU bottlenecks on
/// bulk transfers).
#[derive(Clone)]
pub(crate) struct FastSha256(ring::digest::Context);

impl FastSha256 {
    #[inline]
    pub(crate) fn new() -> Self {
        Self(ring::digest::Context::new(&ring::digest::SHA256))
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    pub(crate) fn finalize(self) -> [u8; 32] {
        let digest = self.0.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Outcome of attempting a direct kernel-overlay bulk TCP transfer.
pub(crate) enum BulkAttemptOutcome<T> {
    /// Bulk TCP transfer ran (succeeded or encountered an in-transfer / fatal error).
    Ran(T),
    /// Bulk channel could not be used before transferring any payload bytes;
    /// caller must fall back silently to pipelined SFTP with the returned [`FastSha256`].
    FallbackToSftp(FastSha256),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BulkProtocol {
    V2,
    V1,
}

/// Attempt to upload `[start_offset .. total_size)` over the direct bulk TCP
/// data channel (`bulk-channel-v2@meshharbor.net` kernel WireGuard fast-lane
/// first, then `bulk-channel@meshharbor.net` v1), silently returning
/// [`BulkAttemptOutcome::FallbackToSftp`] when ineligible or blocked by a host firewall.
///
/// `initial_hasher` holds the running SHA-256 of `[0 .. start_offset)` (freshly
/// initialized when `start_offset == 0`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bulk_upload_range(
    sftp: &SftpClient,
    handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    initial_hasher: FastSha256,
    use_compress: bool,
    bw: Option<&Arc<BandwidthLimiter>>,
    progress: Option<(&ProgressTracker, usize)>,
) -> BulkAttemptOutcome<(FastSha256, u64, std::result::Result<(), TransferAttemptErr>)> {
    let remaining = total_size.saturating_sub(start_offset);
    let Some(peer_overlay_ip) = sftp.peer_overlay_ip else {
        return BulkAttemptOutcome::FallbackToSftp(initial_hasher);
    };
    if use_compress
        || bw.is_some()
        || remaining < BULK_MIN_BYTES
        || !sftp.can_use_bulk_channel()
    {
        return BulkAttemptOutcome::FallbackToSftp(initial_hasher);
    }

    let mut protocols = Vec::with_capacity(2);
    if sftp.can_use_bulk_channel_v2() {
        protocols.push(BulkProtocol::V2);
    }
    if sftp.can_use_bulk_channel_v1() {
        protocols.push(BulkProtocol::V1);
    }

    let chunk_size = if is_constrained_host() {
        CONSTRAINED_BULK_CHUNK_SIZE
    } else {
        BULK_CHUNK_SIZE
    };
    let mut hasher = initial_hasher;

    for proto in protocols {
        let disabled_flag = match proto {
            BulkProtocol::V2 => &sftp.bulk_v2_disabled,
            BulkProtocol::V1 => &sftp.bulk_disabled,
        };
        if disabled_flag.load(Ordering::Relaxed) {
            continue;
        }

        // For v2, bind to BOTH local `mh-kwg0` device (`SO_BINDTODEVICE` on Linux)
        // AND local `100.126.x.y` IP BEFORE opening the server-side bulk listener
        // so hosts without a live `mh-kwg0` immediately trip ONLY v2 and fall
        // through to v1 without dialing out the default route.
        let prebound_v2_sock = if proto == BulkProtocol::V2 {
            let (Some(local_kwg_ip), Some(kwg_ifname)) =
                (sftp.local_kwg_ip, sftp.local_kwg_ifname.as_deref())
            else {
                disabled_flag.store(true, Ordering::Relaxed);
                continue;
            };
            match bind_bulk_v2_socket(local_kwg_ip, kwg_ifname) {
                Ok(sock) => Some(sock),
                Err(_) => {
                    disabled_flag.store(true, Ordering::Relaxed);
                    continue;
                }
            }
        } else {
            None
        };

        let open_res = match proto {
            BulkProtocol::V2 => {
                sftp.open_bulk_channel_v2(BULK_OP_UPLOAD, handle, start_offset, remaining)
                    .await
            }
            BulkProtocol::V1 => {
                sftp.open_bulk_channel(BULK_OP_UPLOAD, handle, start_offset, remaining)
                    .await
            }
        };
        let offer = match open_res {
            Ok(o) => o,
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {
                disabled_flag.store(true, Ordering::Relaxed);
                continue;
            }
            Err(e) if !crate::cpcmd::is_transient_sftp_err(&e) => {
                if proto == BulkProtocol::V2 {
                    disabled_flag.store(true, Ordering::Relaxed);
                }
                continue;
            }
            Err(e) => {
                return BulkAttemptOutcome::Ran((
                    hasher,
                    start_offset,
                    Err(classify_sftp(e, "open bulk upload channel")),
                ));
            }
        };
        if offer.transfer_len != remaining {
            if proto == BulkProtocol::V2 {
                disabled_flag.store(true, Ordering::Relaxed);
            }
            continue;
        }
        let connect_ip = match proto {
            BulkProtocol::V2 => match offer.connect_ip {
                Some(ip) => ip,
                None => {
                    disabled_flag.store(true, Ordering::Relaxed);
                    continue;
                }
            },
            BulkProtocol::V1 => peer_overlay_ip,
        };

        let mut stream = match proto {
            BulkProtocol::V2 => {
                let sock = prebound_v2_sock.expect("prebound v2 socket");
                match tokio::time::timeout(
                    BULK_CONNECT_TIMEOUT,
                    sock.connect(std::net::SocketAddr::new(connect_ip, offer.port)),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    _ => {
                        disabled_flag.store(true, Ordering::Relaxed);
                        continue;
                    }
                }
            }
            BulkProtocol::V1 => match tokio::time::timeout(
                BULK_CONNECT_TIMEOUT,
                tokio::net::TcpStream::connect((connect_ip, offer.port)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                _ => {
                    disabled_flag.store(true, Ordering::Relaxed);
                    continue;
                }
            },
        };
        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
        if tokio::time::timeout(BULK_CONNECT_TIMEOUT, stream.write_all(&offer.token))
            .await
            .ok()
            .and_then(Result::ok)
            .is_none()
        {
            drop(stream);
            disabled_flag.store(true, Ordering::Relaxed);
            continue;
        }

        let mut buf = vec![0u8; chunk_size];
        // Fresh transfers (`start_offset == 0`) hash every chunk once into `hasher`
        // and reuse its digest for both the range ACK and the full-file digest.
        // Only resumed transfers (`start_offset > 0`) maintain a separate `range_hasher`.
        let mut range_hasher = (start_offset > 0).then(FastSha256::new);
        let mut sent: u64 = 0;
        let mut socket_payload_written: u64 = 0;
        let mut fallback_next_proto = false;

        let mut stream = Some(stream);
        while sent < remaining {
            let want = (remaining - sent).min(chunk_size as u64) as usize;
            let mut filled = 0usize;
            while filled < want {
                match local_file.read(&mut buf[filled..want]).await {
                    Ok(0) => {
                        stream.take();
                        return BulkAttemptOutcome::Ran((
                            hasher,
                            start_offset + sent,
                            Err(TransferAttemptErr::Fatal(anyhow!(
                                "local source file shrank during upload at offset {}/{total_size}",
                                start_offset + sent + filled as u64
                            ))),
                        ));
                    }
                    Ok(n) => filled += n,
                    Err(e) => {
                        stream.take();
                        return BulkAttemptOutcome::Ran((
                            hasher,
                            start_offset + sent,
                            Err(TransferAttemptErr::Fatal(anyhow!("read local source: {e}"))),
                        ));
                    }
                }
            }
            // Write via `stream.write` (not opaque `write_all`) so we know with
            // exact precision whether ZERO payload bytes entered the socket vs.
            // uncertain partial delivery already queued in the TCP send buffer.
            let mut chunk_off = 0usize;
            let mut write_err: Option<std::io::Error> = None;
            let mut write_timed_out = false;
            let sock = stream.as_mut().expect("bulk upload stream open");
            while chunk_off < want {
                let write_timeout = if proto == BulkProtocol::V2 && socket_payload_written == 0 {
                    bulk_v2_first_data_timeout()
                } else {
                    BULK_IO_IDLE_TIMEOUT
                };
                match tokio::time::timeout(write_timeout, sock.write(&buf[chunk_off..want])).await {
                    Ok(Ok(0)) => {
                        write_err = Some(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "bulk upload socket returned WriteZero",
                        ));
                        break;
                    }
                    Ok(Ok(n)) => {
                        chunk_off += n;
                        socket_payload_written += n as u64;
                    }
                    Ok(Err(e)) => {
                        write_err = Some(e);
                        break;
                    }
                    Err(_) => {
                        write_timed_out = true;
                        break;
                    }
                }
            }

            if write_err.is_none() && !write_timed_out {
                hasher.update(&buf[..want]);
                if let Some(ref mut rh) = range_hasher {
                    rh.update(&buf[..want]);
                }
                sent += want as u64;
                if let Some((prog, slot)) = progress {
                    prog.advance_worker(slot, want as u64, start_offset + sent);
                }
            } else if socket_payload_written == 0 && proto == BulkProtocol::V2 {
                // Literally ZERO payload bytes entered the v2 socket; close it
                // explicitly BEFORE falling through inline to v1 so the server
                // immediately releases any pending range guard.
                stream.take();
                disabled_flag.store(true, Ordering::Relaxed);
                if let Err(se) = local_file.seek(SeekFrom::Start(start_offset)).await {
                    return BulkAttemptOutcome::Ran((
                        hasher,
                        start_offset,
                        Err(TransferAttemptErr::Fatal(anyhow!(
                            "rewind local source after bulk v2 fallback: {se}"
                        ))),
                    ));
                }
                fallback_next_proto = true;
                break;
            } else {
                // At least one payload byte entered the socket (uncertain delivery):
                // drop the v2 socket, trip ONLY `bulk_v2_disabled`, and return
                // `Transient` so verified resume queries exact remote bytes over v1.
                stream.take();
                if proto == BulkProtocol::V2 {
                    disabled_flag.store(true, Ordering::Relaxed);
                }
                let err = if let Some(e) = write_err {
                    anyhow!(
                        "bulk upload write failed at offset {}: {e}",
                        start_offset + socket_payload_written
                    )
                } else {
                    anyhow!(
                        "bulk upload timed out writing at offset {}",
                        start_offset + socket_payload_written
                    )
                };
                return BulkAttemptOutcome::Ran((
                    hasher,
                    start_offset + socket_payload_written,
                    Err(TransferAttemptErr::Transient(err)),
                ));
            }
        }
        if fallback_next_proto {
            stream.take();
            continue;
        }
        let mut stream = stream.expect("bulk upload stream open");

        if let Err(e) = tokio::time::timeout(BULK_IO_IDLE_TIMEOUT, async {
            stream.flush().await?;
            stream.shutdown().await
        })
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "bulk upload shutdown timeout")
        })
        .and_then(|r| r)
        {
            drop(stream);
            if proto == BulkProtocol::V2 {
                disabled_flag.store(true, Ordering::Relaxed);
            }
            return BulkAttemptOutcome::Ran((
                hasher,
                start_offset + socket_payload_written,
                Err(TransferAttemptErr::Transient(anyhow!(
                    "bulk upload flush/shutdown failed: {e}"
                ))),
            ));
        }

        let mut ack = [0u8; 41];
        let ack_res = if proto == BulkProtocol::V2 {
            // Enforce the short first-data timeout on the first ACK byte so a
            // blackholed/stalled v2 path fails over quickly instead of waiting 60 s.
            match tokio::time::timeout(bulk_v2_first_data_timeout(), stream.read_exact(&mut ack[..1]))
                .await
            {
                Ok(Ok(_)) => {
                    tokio::time::timeout(BULK_IO_IDLE_TIMEOUT, stream.read_exact(&mut ack[1..])).await
                }
                other => other,
            }
        } else {
            tokio::time::timeout(BULK_IO_IDLE_TIMEOUT, stream.read_exact(&mut ack)).await
        };
        drop(stream);
        match ack_res {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                if proto == BulkProtocol::V2 {
                    disabled_flag.store(true, Ordering::Relaxed);
                }
                return BulkAttemptOutcome::Ran((
                    hasher,
                    start_offset + socket_payload_written,
                    Err(TransferAttemptErr::Transient(anyhow!(
                        "bulk upload ack read failed: {e}"
                    ))),
                ));
            }
            Err(_) => {
                if proto == BulkProtocol::V2 {
                    disabled_flag.store(true, Ordering::Relaxed);
                }
                return BulkAttemptOutcome::Ran((
                    hasher,
                    start_offset + socket_payload_written,
                    Err(TransferAttemptErr::Transient(anyhow!(
                        "bulk upload ack timed out"
                    ))),
                ));
            }
        }

        let status = ack[0];
        let server_written = u64::from_be_bytes(ack[1..9].try_into().expect("8 bytes"));
        let server_sha = &ack[9..41];
        let local_range_sha = match range_hasher {
            Some(rh) => rh.finalize(),
            None => hasher.clone().finalize(),
        };

        if status == BULK_STATUS_OK
            && server_written == remaining
            && server_sha == local_range_sha.as_slice()
        {
            return BulkAttemptOutcome::Ran((hasher, start_offset + remaining, Ok(())));
        } else if status == BULK_STATUS_IO_ERR {
            return BulkAttemptOutcome::Ran((
                hasher,
                start_offset + server_written.min(remaining),
                Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote bulk write I/O error after {server_written}/{remaining} bytes"
                ))),
            ));
        } else {
            if proto == BulkProtocol::V2 {
                disabled_flag.store(true, Ordering::Relaxed);
            }
            return BulkAttemptOutcome::Ran((
                hasher,
                start_offset + server_written.min(remaining),
                Err(TransferAttemptErr::Transient(anyhow!(
                    "bulk upload verification mismatch (status={status}, written={server_written}/{remaining})"
                ))),
            ));
        }
    }

    BulkAttemptOutcome::FallbackToSftp(hasher)
}

/// Attempt to download `[start_offset .. total_size)` over the direct bulk TCP
/// data channel (`bulk-channel-v2@meshharbor.net` kernel WireGuard fast-lane
/// first, then `bulk-channel@meshharbor.net` v1), silently returning
/// [`BulkAttemptOutcome::FallbackToSftp`] when ineligible or blocked by a host firewall.
///
/// `initial_hasher` holds the running SHA-256 of `[0 .. start_offset)` (freshly
/// initialized when `start_offset == 0`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bulk_download_range<F, Fut>(
    sftp: &SftpClient,
    remote_handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    initial_hasher: FastSha256,
    use_compress: bool,
    bw: Option<&Arc<BandwidthLimiter>>,
    progress: Option<(&ProgressTracker, usize)>,
    checkpoint_policy: CheckpointPolicy,
    cancel: Option<&AtomicBool>,
    on_checkpoint: &mut F,
) -> BulkAttemptOutcome<(DownloadOffsets, FastSha256, std::result::Result<(), TransferAttemptErr>)>
where
    F: FnMut(u64, String) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let remaining = total_size.saturating_sub(start_offset);
    let Some(peer_overlay_ip) = sftp.peer_overlay_ip else {
        return BulkAttemptOutcome::FallbackToSftp(initial_hasher);
    };
    if use_compress
        || bw.is_some()
        || remaining < BULK_MIN_BYTES
        || !sftp.can_use_bulk_channel()
    {
        return BulkAttemptOutcome::FallbackToSftp(initial_hasher);
    }

    let mut protocols = Vec::with_capacity(2);
    if sftp.can_use_bulk_channel_v2() {
        protocols.push(BulkProtocol::V2);
    }
    if sftp.can_use_bulk_channel_v1() {
        protocols.push(BulkProtocol::V1);
    }

    let chunk_size = if is_constrained_host() {
        CONSTRAINED_BULK_CHUNK_SIZE
    } else {
        BULK_CHUNK_SIZE
    };
    let mut hasher = initial_hasher;

    for proto in protocols {
        let disabled_flag = match proto {
            BulkProtocol::V2 => &sftp.bulk_v2_disabled,
            BulkProtocol::V1 => &sftp.bulk_disabled,
        };
        if disabled_flag.load(Ordering::Relaxed) {
            continue;
        }

        // For v2, bind to BOTH local `mh-kwg0` device (`SO_BINDTODEVICE` on Linux)
        // AND local `100.126.x.y` IP BEFORE opening the server-side bulk listener
        // so hosts without a live `mh-kwg0` immediately trip ONLY v2 and fall
        // through to v1 without dialing out the default route.
        let prebound_v2_sock = if proto == BulkProtocol::V2 {
            let (Some(local_kwg_ip), Some(kwg_ifname)) =
                (sftp.local_kwg_ip, sftp.local_kwg_ifname.as_deref())
            else {
                disabled_flag.store(true, Ordering::Relaxed);
                continue;
            };
            match bind_bulk_v2_socket(local_kwg_ip, kwg_ifname) {
                Ok(sock) => Some(sock),
                Err(_) => {
                    disabled_flag.store(true, Ordering::Relaxed);
                    continue;
                }
            }
        } else {
            None
        };

        let open_res = match proto {
            BulkProtocol::V2 => {
                sftp.open_bulk_channel_v2(BULK_OP_DOWNLOAD, remote_handle, start_offset, remaining)
                    .await
            }
            BulkProtocol::V1 => {
                sftp.open_bulk_channel(BULK_OP_DOWNLOAD, remote_handle, start_offset, remaining)
                    .await
            }
        };
        let offer = match open_res {
            Ok(o) => o,
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {
                disabled_flag.store(true, Ordering::Relaxed);
                continue;
            }
            Err(e) if !crate::cpcmd::is_transient_sftp_err(&e) => {
                if proto == BulkProtocol::V2 {
                    disabled_flag.store(true, Ordering::Relaxed);
                }
                continue;
            }
            Err(e) => {
                return BulkAttemptOutcome::Ran((
                    DownloadOffsets::new(start_offset),
                    hasher,
                    Err(classify_sftp(e, "open bulk download channel")),
                ));
            }
        };
        if offer.transfer_len != remaining {
            return BulkAttemptOutcome::Ran((
                DownloadOffsets::new(start_offset),
                hasher,
                Err(TransferAttemptErr::Transient(anyhow!(
                    "remote file size changed before bulk download: expected {remaining}, got {}",
                    offer.transfer_len
                ))),
            ));
        }
        let connect_ip = match proto {
            BulkProtocol::V2 => match offer.connect_ip {
                Some(ip) => ip,
                None => {
                    disabled_flag.store(true, Ordering::Relaxed);
                    continue;
                }
            },
            BulkProtocol::V1 => peer_overlay_ip,
        };

        let mut stream = match proto {
            BulkProtocol::V2 => {
                let sock = prebound_v2_sock.expect("prebound v2 socket");
                match tokio::time::timeout(
                    BULK_CONNECT_TIMEOUT,
                    sock.connect(std::net::SocketAddr::new(connect_ip, offer.port)),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    _ => {
                        disabled_flag.store(true, Ordering::Relaxed);
                        continue;
                    }
                }
            }
            BulkProtocol::V1 => match tokio::time::timeout(
                BULK_CONNECT_TIMEOUT,
                tokio::net::TcpStream::connect((connect_ip, offer.port)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                _ => {
                    disabled_flag.store(true, Ordering::Relaxed);
                    continue;
                }
            },
        };
        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
        if tokio::time::timeout(BULK_CONNECT_TIMEOUT, stream.write_all(&offer.token))
            .await
            .ok()
            .and_then(Result::ok)
            .is_none()
        {
            drop(stream);
            disabled_flag.store(true, Ordering::Relaxed);
            continue;
        }

        let mut buf = vec![0u8; chunk_size];
        // Fresh transfers (`start_offset == 0`) hash every chunk once into `hasher`
        // and reuse its digest for both the trailer check and full-file verification.
        // Only resumed transfers (`start_offset > 0`) maintain a separate `range_hasher`.
        let mut range_hasher = (start_offset > 0).then(FastSha256::new);
        let mut write_cursor = start_offset;
        let mut received: u64 = 0;
        let mut cp =
            DownloadCheckpointTracker::new(start_offset, checkpoint_policy, Instant::now());
        let mut fallback_next_proto = false;

        let mut stream = Some(stream);
        while received < offer.transfer_len {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                stream.take();
                best_effort_checkpoint_async(local_file, &mut cp, &hasher, on_checkpoint).await;
                return BulkAttemptOutcome::Ran((
                    cp.offsets(),
                    hasher,
                    Err(TransferAttemptErr::Fatal(anyhow!("download cancelled"))),
                ));
            }
            let want = (offer.transfer_len - received).min(chunk_size as u64) as usize;
            let read_timeout = if proto == BulkProtocol::V2 && received == 0 {
                bulk_v2_first_data_timeout()
            } else {
                BULK_IO_IDLE_TIMEOUT
            };
            let sock = stream.as_mut().expect("bulk download stream open");
            let n = match tokio::time::timeout(read_timeout, sock.read(&mut buf[..want])).await {
                Ok(Ok(0)) => {
                    stream.take();
                    if received == 0 {
                        // Server closed immediately before sending payload (e.g. source-IP mismatch);
                        // trip ONLY this protocol's breaker and fall back inline with zero bytes written.
                        disabled_flag.store(true, Ordering::Relaxed);
                        fallback_next_proto = true;
                        break;
                    }
                    if proto == BulkProtocol::V2 {
                        disabled_flag.store(true, Ordering::Relaxed);
                    }
                    best_effort_checkpoint_async(local_file, &mut cp, &hasher, on_checkpoint).await;
                    return BulkAttemptOutcome::Ran((
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Transient(anyhow!(
                            "unexpected EOF on bulk download at {write_cursor}/{total_size}"
                        ))),
                    ));
                }
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    stream.take();
                    if received == 0
                        && (proto == BulkProtocol::V2
                            || matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::BrokenPipe
                            ))
                    {
                        disabled_flag.store(true, Ordering::Relaxed);
                        fallback_next_proto = true;
                        break;
                    }
                    if proto == BulkProtocol::V2 {
                        disabled_flag.store(true, Ordering::Relaxed);
                    }
                    best_effort_checkpoint_async(local_file, &mut cp, &hasher, on_checkpoint).await;
                    return BulkAttemptOutcome::Ran((
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Transient(anyhow!(
                            "bulk download read error at {write_cursor}/{total_size}: {e}"
                        ))),
                    ));
                }
                Err(_) => {
                    stream.take();
                    if received == 0 && proto == BulkProtocol::V2 {
                        // Established v2 socket stalled before first payload byte;
                        // trip ONLY `bulk_v2_disabled` and fall straight through to v1.
                        disabled_flag.store(true, Ordering::Relaxed);
                        fallback_next_proto = true;
                        break;
                    }
                    if proto == BulkProtocol::V2 {
                        disabled_flag.store(true, Ordering::Relaxed);
                    }
                    best_effort_checkpoint_async(local_file, &mut cp, &hasher, on_checkpoint).await;
                    return BulkAttemptOutcome::Ran((
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Transient(anyhow!(
                            "bulk download timed out at {write_cursor}/{total_size}"
                        ))),
                    ));
                }
            };

            received += n as u64;
            cp.record_received(write_cursor + n as u64);
            if let Err(e) = local_file.write_all(&buf[..n]).await {
                return BulkAttemptOutcome::Ran((
                    cp.offsets(),
                    hasher,
                    Err(TransferAttemptErr::Fatal(anyhow!(
                        "write local partial: {e}"
                    ))),
                ));
            }
            write_cursor += n as u64;
            cp.record_written(write_cursor);
            hasher.update(&buf[..n]);
            if let Some(ref mut rh) = range_hasher {
                rh.update(&buf[..n]);
            }
            cp.record_verified(write_cursor);
            if let Some((prog, slot)) = progress {
                prog.advance_worker(slot, n as u64, write_cursor);
            }
            let now = Instant::now();
            if cp.should_checkpoint(now) {
                if let Err(e) = local_file.flush().await {
                    return BulkAttemptOutcome::Ran((
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Fatal(anyhow!(
                            "flush local partial: {e}"
                        ))),
                    ));
                }
                if let Err(e) = local_file.sync_all().await {
                    return BulkAttemptOutcome::Ran((
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Fatal(anyhow!(
                            "fsync local partial: {e}"
                        ))),
                    ));
                }
                let verified = cp.offsets().verified_contiguous_offset;
                let digest = if verified > 0 {
                    hex::encode(hasher.clone().finalize())
                } else {
                    String::new()
                };
                if let Err(e) = on_checkpoint(verified, digest).await {
                    return BulkAttemptOutcome::Ran((
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Fatal(e)),
                    ));
                }
                cp.mark_durable(verified, Instant::now());
            }
        }
        if fallback_next_proto {
            stream.take();
            continue;
        }
        let mut stream = stream.expect("bulk download stream open");

        let mut trailer = [0u8; 41];
        match tokio::time::timeout(BULK_IO_IDLE_TIMEOUT, stream.read_exact(&mut trailer)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                if proto == BulkProtocol::V2 {
                    disabled_flag.store(true, Ordering::Relaxed);
                }
                best_effort_checkpoint_async(local_file, &mut cp, &hasher, on_checkpoint).await;
                return BulkAttemptOutcome::Ran((
                    cp.offsets(),
                    hasher,
                    Err(TransferAttemptErr::Transient(anyhow!(
                        "bulk download trailer read failed: {e}"
                    ))),
                ));
            }
            Err(_) => {
                if proto == BulkProtocol::V2 {
                    disabled_flag.store(true, Ordering::Relaxed);
                }
                best_effort_checkpoint_async(local_file, &mut cp, &hasher, on_checkpoint).await;
                return BulkAttemptOutcome::Ran((
                    cp.offsets(),
                    hasher,
                    Err(TransferAttemptErr::Transient(anyhow!(
                        "bulk download trailer timed out"
                    ))),
                ));
            }
        }

        let status = trailer[0];
        let server_bytes = u64::from_be_bytes(trailer[1..9].try_into().expect("8 bytes"));
        let server_sha = &trailer[9..41];
        let local_range_sha = match range_hasher {
            Some(rh) => rh.finalize(),
            None => hasher.clone().finalize(),
        };
        if status != BULK_STATUS_OK
            || server_bytes != offer.transfer_len
            || server_sha != local_range_sha.as_slice()
        {
            if proto == BulkProtocol::V2 {
                disabled_flag.store(true, Ordering::Relaxed);
            }
            return BulkAttemptOutcome::Ran((
                cp.offsets(),
                hasher,
                Err(TransferAttemptErr::Transient(anyhow!(
                    "bulk download trailer verification failed (status={status}, sent={server_bytes}/{})",
                    offer.transfer_len
                ))),
            ));
        }

        return BulkAttemptOutcome::Ran((cp.offsets(), hasher, Ok(())));
    }

    BulkAttemptOutcome::FallbackToSftp(hasher)
}

/// Read `[start_offset .. total_size)` sequentially from `local_file` (computing
/// [`FastSha256`] on-the-fly in 1 pass) and dispatch pipelined async SFTP writes.
///
/// Returns `(running_hasher, contiguous_acked_offset, Result<()>)`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pipelined_upload_range(
    sftp: &SftpClient,
    handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    initial_hasher: FastSha256,
    concurrency: usize,
    use_compress: bool,
    bw: Option<&Arc<BandwidthLimiter>>,
    progress: Option<(&ProgressTracker, usize)>,
) -> (FastSha256, u64, std::result::Result<(), TransferAttemptErr>) {
    let chunk_size = sftp.max_write_len.max(1);
    let window = effective_pipeline_window(concurrency, chunk_size);
    let mut hasher = initial_hasher;
    let mut tracker = ContiguousTracker::new(start_offset);
    let mut read_offset = start_offset;
    let deflate_allowed = Arc::new(AtomicBool::new(use_compress && sftp.has_write_deflate));
    let breaker = SharedCompressibilityBreaker::new();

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
            let breaker_c = breaker.clone();
            let fut = async move {
                let mut raw = buf;
                if deflate_flag.load(Ordering::Relaxed) && breaker_c.should_try_compress(want) {
                    let (returned_raw, maybe_comp) = match maybe_deflate_chunk_async(raw).await {
                        Ok(pair) => pair,
                        Err(e) => {
                            breaker_c.cancel_probe();
                            return (
                                off,
                                want,
                                Err(SftpError::IO(format!("deflate chunk at {off}: {e}"))),
                            );
                        }
                    };
                    raw = returned_raw;
                    breaker_c.record_outcome(want, maybe_comp.as_ref().map(Vec::len));
                    if let Some(compressed) = maybe_comp
                        && saves_at_least_five_percent(want, compressed.len())
                    {
                        match sftp
                            .write_deflate_chunk(handle, off, want as u32, compressed)
                            .await
                        {
                            Ok(()) => return (off, want, Ok(())),
                            Err(SftpError::Status(s))
                                if s.status_code == StatusCode::OpUnsupported =>
                            {
                                deflate_flag.store(false, Ordering::Relaxed);
                            }
                            Err(e) => return (off, want, Err(e)),
                        }
                    }
                }
                let res = sftp.write_chunk(handle, off, raw).await;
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
/// read responses into sequential local writes, incremental SHA-256 updates,
/// and 4-offset durable checkpointing (`256 KiB` early, then `16 MiB` or `1s`).
///
/// Handles arbitrary SFTP short reads cleanly by re-queueing gaps and adapting
/// chunk size to the server's actual per-read return ceiling.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pipelined_download_range<F, Fut>(
    sftp: &SftpClient,
    remote_handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    initial_hasher: FastSha256,
    concurrency: usize,
    use_compress: bool,
    bw: Option<&Arc<BandwidthLimiter>>,
    progress: Option<(&ProgressTracker, usize)>,
    checkpoint_policy: CheckpointPolicy,
    cancel: Option<&AtomicBool>,
    mut on_checkpoint: F,
) -> (DownloadOffsets, FastSha256, std::result::Result<(), TransferAttemptErr>)
where
    F: FnMut(u64, String) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let mut effective_chunk = sftp.max_read_len.max(1);
    let reorder_cap = max_reorder_bytes();
    let mut hasher = initial_hasher;
    let mut write_cursor = start_offset;
    let mut next_req_offset = start_offset;
    let mut cp = DownloadCheckpointTracker::new(start_offset, checkpoint_policy, Instant::now());
    let mut pending_subranges: BTreeMap<u64, u32> = BTreeMap::new();
    let mut reorder: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut reorder_bytes = 0usize;
    let deflate_allowed = Arc::new(AtomicBool::new(use_compress && sftp.has_read_deflate));
    let breaker = SharedCompressibilityBreaker::new();

    let mut inflight = FuturesUnordered::new();

    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            best_effort_checkpoint_async(local_file, &mut cp, &hasher, &mut on_checkpoint).await;
            return (
                cp.offsets(),
                hasher,
                Err(TransferAttemptErr::Fatal(anyhow!("download cancelled"))),
            );
        }

        let window = effective_pipeline_window(concurrency, effective_chunk);
        while inflight.len() < window {
            let Some((off, want)) = pop_next_pipelined_read_range(
                write_cursor,
                &mut next_req_offset,
                total_size,
                effective_chunk,
                &mut pending_subranges,
                reorder_bytes,
                reorder_cap,
            ) else {
                break;
            };

            let deflate_flag = deflate_allowed.clone();
            let breaker_c = breaker.clone();
            let fut = async move {
                if deflate_flag.load(Ordering::Relaxed)
                    && breaker_c.should_try_compress(want as usize)
                {
                    match sftp.read_deflate_chunk_meta(remote_handle, off, want).await {
                        Ok(chunk) => {
                            let comp_len = if chunk.was_compressed {
                                Some(chunk.wire_len)
                            } else {
                                None
                            };
                            breaker_c.record_outcome(chunk.data.len(), comp_len);
                            return (off, want, Ok(chunk.data));
                        }
                        Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {
                            deflate_flag.store(false, Ordering::Relaxed);
                            breaker_c.cancel_probe();
                        }
                        Err(e) => {
                            breaker_c.cancel_probe();
                            return (off, want, Err(e));
                        }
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
                best_effort_checkpoint_async(local_file, &mut cp, &hasher, &mut on_checkpoint)
                    .await;
                return (
                    cp.offsets(),
                    hasher,
                    Err(classify_sftp(e, &format!("SFTP read at {off}"))),
                );
            }
        };

        if data.is_empty() {
            best_effort_checkpoint_async(local_file, &mut cp, &hasher, &mut on_checkpoint).await;
            return (
                cp.offsets(),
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
        cp.record_received(off.saturating_add(take as u64));
        if take < want as usize && off + (take as u64) < total_size {
            let rem_off = off + (take as u64);
            let rem_len = want - (take as u32);
            pending_subranges
                .entry(rem_off)
                .and_modify(|prev| *prev = (*prev).max(rem_len))
                .or_insert(rem_len);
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
                    cp.offsets(),
                    hasher,
                    Err(TransferAttemptErr::Fatal(anyhow!(
                        "write local partial: {e}"
                    ))),
                );
            }
            write_cursor += chunk.len() as u64;
            cp.record_written(write_cursor);
            hasher.update(&chunk);
            cp.record_verified(write_cursor);
            if let Some((prog, slot)) = progress {
                prog.advance_worker(slot, chunk.len() as u64, write_cursor);
            }
            let now = Instant::now();
            if cp.should_checkpoint(now) {
                if let Err(e) = local_file.flush().await {
                    return (
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Fatal(anyhow!(
                            "flush local partial: {e}"
                        ))),
                    );
                }
                if let Err(e) = local_file.sync_all().await {
                    return (
                        cp.offsets(),
                        hasher,
                        Err(TransferAttemptErr::Fatal(anyhow!(
                            "fsync local partial: {e}"
                        ))),
                    );
                }
                let verified = cp.offsets().verified_contiguous_offset;
                let digest = if verified > 0 {
                    hex::encode(hasher.clone().finalize())
                } else {
                    String::new()
                };
                if let Err(e) = on_checkpoint(verified, digest).await {
                    // Never advance `durable_offset` if metadata persistence fails!
                    return (cp.offsets(), hasher, Err(TransferAttemptErr::Fatal(e)));
                }
                cp.mark_durable(verified, Instant::now());
            }
        }
    }

    if write_cursor != total_size {
        best_effort_checkpoint_async(local_file, &mut cp, &hasher, &mut on_checkpoint).await;
        let err = std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "pipelined download incomplete at {write_cursor}/{total_size} (pending_gaps={}, reorder_bytes={reorder_bytes})",
                pending_subranges.len()
            ),
        );
        return (
            cp.offsets(),
            hasher,
            Err(TransferAttemptErr::Transient(anyhow::Error::new(err))),
        );
    }

    (cp.offsets(), hasher, Ok(()))
}

async fn best_effort_checkpoint_async<F, Fut>(
    local_file: &mut tokio::fs::File,
    cp: &mut DownloadCheckpointTracker,
    hasher: &FastSha256,
    on_checkpoint: &mut F,
) where
    F: FnMut(u64, String) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    if !cp.has_dirty_bytes() {
        return;
    }
    if local_file.flush().await.is_err() || local_file.sync_all().await.is_err() {
        return;
    }
    let verified = cp.offsets().verified_contiguous_offset;
    let digest = if verified > 0 {
        hex::encode(hasher.clone().finalize())
    } else {
        String::new()
    };
    if on_checkpoint(verified, digest).await.is_ok() {
        cp.mark_durable(verified, Instant::now());
    }
}

/// One contiguous byte range assigned to a multi-stream download worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadExtent {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimResult {
    Claimed(DownloadExtent),
    WaitForLead,
    Done,
}

/// Dynamic work-stealing `4 MiB` extent scheduler that generates untouched
/// extents lazily from `next_unassigned_offset` (O(1) memory even for multi-TiB
/// sparse files), always prioritizes the earliest incomplete extent, and caps
/// speculative lead ahead of the contiguous prefix at `32 MiB`.
#[derive(Debug, Clone)]
pub struct ExtentScheduler {
    retry_extents: BTreeMap<u64, DownloadExtent>,
    next_unassigned_offset: u64,
    end: u64,
    extent_bytes: u64,
    max_speculative_lead: u64,
}

impl ExtentScheduler {
    pub fn new(
        start_offset: u64,
        total_size: u64,
        extent_bytes: u64,
        max_speculative_lead: u64,
    ) -> Self {
        Self {
            retry_extents: BTreeMap::new(),
            next_unassigned_offset: start_offset.min(total_size),
            end: total_size,
            extent_bytes: extent_bytes.max(1),
            max_speculative_lead,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.retry_extents.is_empty() && self.next_unassigned_offset >= self.end
    }

    pub fn remaining_count(&self) -> usize {
        let untouched = self
            .end
            .saturating_sub(self.next_unassigned_offset)
            .div_ceil(self.extent_bytes);
        usize::try_from(untouched)
            .unwrap_or(usize::MAX)
            .saturating_add(self.retry_extents.len())
    }

    pub fn retry_map_len(&self) -> usize {
        self.retry_extents.len()
    }

    pub fn try_claim(&mut self, contiguous_prefix: u64) -> ClaimResult {
        let retry_start = self.retry_extents.first_key_value().map(|(&s, _)| s);
        let lazy_start = (self.next_unassigned_offset < self.end)
            .then_some(self.next_unassigned_offset);
        let (candidate_start, from_retry) = match (retry_start, lazy_start) {
            (Some(r), Some(l)) if r <= l => (r, true),
            (Some(r), None) => (r, true),
            (_, Some(l)) => (l, false),
            (None, None) => return ClaimResult::Done,
        };
        let lead_ceiling = contiguous_prefix.saturating_add(self.max_speculative_lead);
        if candidate_start <= contiguous_prefix || candidate_start < lead_ceiling {
            if from_retry {
                let ext = self
                    .retry_extents
                    .remove(&candidate_start)
                    .expect("first key exists");
                ClaimResult::Claimed(ext)
            } else {
                let start = self.next_unassigned_offset;
                let end = start.saturating_add(self.extent_bytes).min(self.end);
                self.next_unassigned_offset = end;
                ClaimResult::Claimed(DownloadExtent { start, end })
            }
        } else {
            ClaimResult::WaitForLead
        }
    }

    pub fn requeue(&mut self, extent: DownloadExtent) {
        let clamped_end = extent.end.min(self.end);
        if extent.start < clamped_end {
            self.retry_extents
                .entry(extent.start)
                .and_modify(|prev| prev.end = prev.end.max(clamped_end))
                .or_insert(DownloadExtent {
                    start: extent.start,
                    end: clamped_end,
                });
        }
    }
}

#[cfg(unix)]
fn write_all_at_file(file: &std::fs::File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    file.write_all_at(buf, offset)
}

#[cfg(windows)]
fn write_all_at_file(file: &std::fs::File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt as _;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seek_write returned 0 bytes",
            ));
        }
        buf = &buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}

#[cfg(unix)]
fn read_exact_at_file(
    file: &std::fs::File,
    mut buf: &mut [u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during read_at",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset = offset.saturating_add(n as u64);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn read_exact_at_file(
    file: &std::fs::File,
    mut buf: &mut [u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt as _;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF during seek_read",
            ));
        }
        buf = &mut buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn write_all_at_file(_file: &std::fs::File, _buf: &[u8], _offset: u64) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "positioned pwrite unsupported on this platform",
    ))
}

#[cfg(not(any(unix, windows)))]
fn read_exact_at_file(
    _file: &std::fs::File,
    _buf: &mut [u8],
    _offset: u64,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "positioned pread unsupported on this platform",
    ))
}

async fn hash_file_range_at(
    file: Arc<std::fs::File>,
    #[cfg(windows)] win_io_lock: Arc<std::sync::Mutex<()>>,
    mut hasher: FastSha256,
    start: u64,
    end: u64,
) -> std::io::Result<FastSha256> {
    tokio::task::spawn_blocking(move || -> std::io::Result<FastSha256> {
        let mut cur = start;
        let mut buf = vec![0u8; 256 * 1024];
        while cur < end {
            let want = (end - cur).min(buf.len() as u64) as usize;
            #[cfg(windows)]
            {
                let _guard = win_io_lock.lock().unwrap_or_else(|e| e.into_inner());
                read_exact_at_file(&file, &mut buf[..want], cur)?;
            }
            #[cfg(not(windows))]
            {
                read_exact_at_file(&file, &mut buf[..want], cur)?;
            }
            hasher.update(&buf[..want]);
            cur += want as u64;
        }
        Ok(hasher)
    })
    .await
    .map_err(|e| std::io::Error::other(format!("join hash_file_range_at: {e}")))?
}

struct MultiStreamCoord {
    scheduler: ExtentScheduler,
    tracker: ContiguousTracker,
    received_offset: u64,
    inflight_extents: usize,
    live_workers: usize,
    aborted: bool,
    fatal_err: Option<anyhow::Error>,
    last_transient_err: Option<anyhow::Error>,
}

struct MultiStreamCheckpointState {
    hasher: FastSha256,
    cp: DownloadCheckpointTracker,
}

/// Multi-stream parallel ranged SFTP download across `N` independent
/// [`SftpClient`] connections using dynamic work-stealing `4 MiB` extents,
/// a `32 MiB` speculative lead cap, positioned `pwrite` into the shared staged
/// `.part` file, incremental contiguous SHA-256 hashing, 4-offset durable
/// checkpointing (`256 KiB` early, then `16 MiB` / `1s`), and shared `--bwlimit`.
///
/// If a subset of streams drops transiently mid-download, surviving streams
/// steal the unfinished extents transparently.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pipelined_download_multistream<F, Fut>(
    sftps: &[&SftpClient],
    remote_handles: &[String],
    local_file: Arc<std::fs::File>,
    start_offset: u64,
    total_size: u64,
    initial_hasher: FastSha256,
    concurrency: usize,
    use_compress: bool,
    bw: Option<&Arc<BandwidthLimiter>>,
    progress: Option<(&ProgressTracker, usize)>,
    checkpoint_policy: CheckpointPolicy,
    cancel: Option<&AtomicBool>,
    on_checkpoint: F,
) -> (DownloadOffsets, FastSha256, std::result::Result<(), TransferAttemptErr>)
where
    F: Fn(u64, String) -> Fut + Send + Sync,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    debug_assert_eq!(sftps.len(), remote_handles.len());
    let stream_budgets = multistream_request_budgets(sftps.len(), concurrency);
    let active_streams = stream_budgets.len();
    let coord = Arc::new(std::sync::Mutex::new(MultiStreamCoord {
        scheduler: ExtentScheduler::new(
            start_offset,
            total_size,
            MULTISTREAM_EXTENT_BYTES,
            MULTISTREAM_MAX_SPECULATIVE_LEAD,
        ),
        tracker: ContiguousTracker::new(start_offset),
        received_offset: start_offset,
        inflight_extents: 0,
        live_workers: active_streams,
        aborted: false,
        fatal_err: None,
        last_transient_err: None,
    }));
    let lead_notify = Arc::new(Notify::new());
    let cp_lock = Arc::new(Mutex::new(MultiStreamCheckpointState {
        hasher: initial_hasher,
        cp: DownloadCheckpointTracker::new(start_offset, checkpoint_policy, Instant::now()),
    }));
    let durable_hint = Arc::new(AtomicU64::new(start_offset));
    let breaker = SharedCompressibilityBreaker::new();
    #[cfg(windows)]
    let win_io_lock = Arc::new(std::sync::Mutex::new(()));

    let on_checkpoint_ref = &on_checkpoint;

    let mut workers = FuturesUnordered::new();
    for (stream_idx, ((&sftp, remote_handle), per_stream_conc)) in sftps
        .iter()
        .zip(remote_handles.iter())
        .zip(stream_budgets.into_iter())
        .enumerate()
    {
        let coord = coord.clone();
        let lead_notify = lead_notify.clone();
        let cp_lock = cp_lock.clone();
        let durable_hint = durable_hint.clone();
        let file_arc = local_file.clone();
        let breaker_c = breaker.clone();
        let deflate_allowed = Arc::new(AtomicBool::new(use_compress && sftp.has_read_deflate));
        #[cfg(windows)]
        let win_io = win_io_lock.clone();

        workers.push(async move {
            let mut effective_chunk = sftp.max_read_len.max(1);
            loop {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    let mut st = coord.lock().unwrap_or_else(|e| e.into_inner());
                    st.aborted = true;
                    lead_notify.notify_waiters();
                    break;
                }

                let ext = loop {
                    let notified = lead_notify.notified();
                    let next_action = {
                        let mut st = coord.lock().unwrap_or_else(|e| e.into_inner());
                        if st.aborted || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            st.aborted = true;
                            None
                        } else {
                            let contig = st.tracker.contiguous();
                            match st.scheduler.try_claim(contig) {
                                ClaimResult::Claimed(ext) => {
                                    st.inflight_extents += 1;
                                    Some(Some(ext))
                                }
                                ClaimResult::Done => {
                                    if st.inflight_extents == 0 {
                                        None
                                    } else {
                                        Some(None)
                                    }
                                }
                                ClaimResult::WaitForLead => Some(None),
                            }
                        }
                    };
                    match next_action {
                        None => break None,
                        Some(Some(ext)) => break Some(ext),
                        Some(None) => notified.await,
                    }
                };

                let Some(ext) = ext else {
                    break;
                };

                let mut next_req = ext.start;
                let mut pending_subranges: VecDeque<(u64, u32)> = VecDeque::new();
                let mut ext_tracker = ContiguousTracker::new(ext.start);
                let mut inflight = FuturesUnordered::new();
                let mut worker_failed: Option<TransferAttemptErr> = None;

                while ext_tracker.contiguous() < ext.end && worker_failed.is_none() {
                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                        || coord.lock().unwrap_or_else(|e| e.into_inner()).aborted
                    {
                        break;
                    }

                    let window = effective_pipeline_window(per_stream_conc, effective_chunk);
                    while inflight.len() < window
                        && (!pending_subranges.is_empty() || next_req < ext.end)
                    {
                        let (off, want) = if let Some(pair) = pending_subranges.pop_front() {
                            pair
                        } else {
                            let w = (ext.end - next_req).min(effective_chunk as u64) as u32;
                            let o = next_req;
                            next_req += w as u64;
                            (o, w)
                        };
                        let df = deflate_allowed.clone();
                        let br = breaker_c.clone();
                        let handle_s = remote_handle.as_str();
                        inflight.push(async move {
                            if df.load(Ordering::Relaxed) && br.should_try_compress(want as usize) {
                                match sftp.read_deflate_chunk_meta(handle_s, off, want).await {
                                    Ok(chunk) => {
                                        let comp_len = if chunk.was_compressed {
                                            Some(chunk.wire_len)
                                        } else {
                                            None
                                        };
                                        br.record_outcome(chunk.data.len(), comp_len);
                                        return (off, want, Ok(chunk.data));
                                    }
                                    Err(SftpError::Status(s))
                                        if s.status_code == StatusCode::OpUnsupported =>
                                    {
                                        df.store(false, Ordering::Relaxed);
                                        br.cancel_probe();
                                    }
                                    Err(e) => {
                                        br.cancel_probe();
                                        return (off, want, Err(e));
                                    }
                                }
                            }
                            let res = sftp.read_chunk(handle_s, off, want).await;
                            (off, want, res)
                        });
                    }

                    let Some((off, want, res)) = inflight.next().await else {
                        if ext_tracker.contiguous() < ext.end
                            && worker_failed.is_none()
                            && !cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                            && !coord.lock().unwrap_or_else(|e| e.into_inner()).aborted
                        {
                            worker_failed = Some(TransferAttemptErr::Transient(anyhow!(
                                "SFTP stream#{stream_idx} ended extent early at {}/{}",
                                ext_tracker.contiguous(),
                                ext.end
                            )));
                        }
                        break;
                    };
                    let data = match res {
                        Ok(d) => d,
                        Err(e) => {
                            worker_failed = Some(classify_sftp(
                                e,
                                &format!("SFTP stream#{stream_idx} read at {off}"),
                            ));
                            break;
                        }
                    };
                    if data.is_empty() {
                        worker_failed = Some(TransferAttemptErr::Transient(anyhow!(
                            "unexpected EOF reading remote file on stream#{stream_idx} at {off}/{total_size}"
                        )));
                        break;
                    }

                    if let Some(limiter) = bw {
                        limiter.acquire(data.len()).await;
                    }

                    let take = (data.len() as u64).min(ext.end - off) as usize;
                    if take < want as usize && off + (take as u64) < ext.end {
                        let rem_off = off + (take as u64);
                        let rem_len = want - (take as u32);
                        pending_subranges.push_front((rem_off, rem_len));
                        if take >= 4096 && take < effective_chunk && off + (want as u64) <= ext.end
                        {
                            effective_chunk = take;
                        }
                    }

                    let write_buf = data[..take].to_vec();
                    let f_wr = file_arc.clone();
                    #[cfg(windows)]
                    let win_io_w = win_io.clone();
                    let write_res = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                        #[cfg(windows)]
                        {
                            let _g = win_io_w.lock().unwrap_or_else(|e| e.into_inner());
                            write_all_at_file(&f_wr, &write_buf, off)?;
                        }
                        #[cfg(not(windows))]
                        {
                            write_all_at_file(&f_wr, &write_buf, off)?;
                        }
                        Ok(write_buf)
                    })
                    .await;
                    let written_chunk = match write_res {
                        Ok(Ok(buf)) => buf,
                        Ok(Err(e)) => {
                            worker_failed = Some(TransferAttemptErr::Fatal(anyhow!(
                                "pwrite local partial at {off}: {e}"
                            )));
                            break;
                        }
                        Err(e) => {
                            worker_failed = Some(TransferAttemptErr::Fatal(anyhow!(
                                "join pwrite task at {off}: {e}"
                            )));
                            break;
                        }
                    };

                    ext_tracker.mark_acked(off, take as u64);
                    let (received_now, prev_contig, new_contig) = {
                        let mut st = coord.lock().unwrap_or_else(|e| e.into_inner());
                        st.received_offset = st.received_offset.max(off.saturating_add(take as u64));
                        let prev = st.tracker.contiguous();
                        let next = st.tracker.mark_acked(off, take as u64);
                        if next > prev {
                            lead_notify.notify_waiters();
                        }
                        (st.received_offset, prev, next)
                    };

                    if let Some((prog, slot)) = progress {
                        prog.advance_worker(slot, take as u64, new_contig);
                    }

                    if new_contig > prev_contig {
                        let must_wait = new_contig
                            .saturating_sub(durable_hint.load(Ordering::Relaxed))
                            >= checkpoint_policy.steady_bytes.max(1);
                        let guard_opt = if must_wait {
                            Some(cp_lock.lock().await)
                        } else {
                            cp_lock.try_lock().ok()
                        };
                        if let Some(mut cpg) = guard_opt {
                            let (cur_recv, cur_written) = {
                                let st = coord.lock().unwrap_or_else(|e| e.into_inner());
                                (st.received_offset.max(received_now), st.tracker.contiguous())
                            };
                            cpg.cp.record_received(cur_recv);
                            cpg.cp.record_written(cur_written);
                            let verified_before = cpg.cp.offsets().verified_contiguous_offset;
                            if cur_written > verified_before {
                                if verified_before == off
                                    && cur_written == off.saturating_add(take as u64)
                                {
                                    // Contiguous frontier chunk is still in RAM — zero pread!
                                    cpg.hasher.update(&written_chunk);
                                    cpg.cp.record_verified(cur_written);
                                } else {
                                    let prev_hasher =
                                        std::mem::replace(&mut cpg.hasher, FastSha256::new());
                                    match hash_file_range_at(
                                        file_arc.clone(),
                                        #[cfg(windows)]
                                        win_io.clone(),
                                        prev_hasher,
                                        verified_before,
                                        cur_written,
                                    )
                                    .await
                                    {
                                        Ok(updated_hasher) => {
                                            cpg.hasher = updated_hasher;
                                            cpg.cp.record_verified(cur_written);
                                        }
                                        Err(e) => {
                                            worker_failed = Some(TransferAttemptErr::Fatal(anyhow!(
                                                "hash contiguous range [{verified_before}..{cur_written}): {e}"
                                            )));
                                            break;
                                        }
                                    }
                                }
                            }
                            let now = Instant::now();
                            if cpg.cp.should_checkpoint(now) {
                                let f_sync = file_arc.clone();
                                let sync_res = tokio::task::spawn_blocking(move || f_sync.sync_all()).await;
                                match sync_res {
                                    Ok(Ok(())) => {}
                                    Ok(Err(e)) => {
                                        worker_failed = Some(TransferAttemptErr::Fatal(anyhow!(
                                            "fsync local partial: {e}"
                                        )));
                                        break;
                                    }
                                    Err(e) => {
                                        worker_failed = Some(TransferAttemptErr::Fatal(anyhow!(
                                            "join fsync local partial: {e}"
                                        )));
                                        break;
                                    }
                                }
                                let verified = cpg.cp.offsets().verified_contiguous_offset;
                                let digest = if verified > 0 {
                                    hex::encode(cpg.hasher.clone().finalize())
                                } else {
                                    String::new()
                                };
                                match on_checkpoint_ref(verified, digest).await {
                                    Ok(()) => {
                                        cpg.cp.mark_durable(verified, Instant::now());
                                        durable_hint.store(
                                            cpg.cp.offsets().durable_offset,
                                            Ordering::Relaxed,
                                        );
                                    }
                                    Err(e) => {
                                        worker_failed = Some(TransferAttemptErr::Fatal(e));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                // Finished or failed this extent: release inflight slot and requeue ONLY
                // the exact unwritten gaps (never re-exposing any already-written or verified offset!).
                let mut st = coord.lock().unwrap_or_else(|e| e.into_inner());
                st.inflight_extents = st.inflight_extents.saturating_sub(1);
                let contig_floor = st.tracker.contiguous();
                for gap in ext_tracker.unwritten_gaps(ext.end) {
                    let start = gap.start.max(contig_floor);
                    if start < gap.end {
                        st.scheduler.requeue(DownloadExtent {
                            start,
                            end: gap.end,
                        });
                    }
                }
                match worker_failed {
                    None => {
                        lead_notify.notify_waiters();
                    }
                    Some(TransferAttemptErr::Fatal(e)) => {
                        if st.fatal_err.is_none() {
                            st.fatal_err = Some(e);
                        }
                        st.aborted = true;
                        lead_notify.notify_waiters();
                        break;
                    }
                    Some(TransferAttemptErr::Transient(e)) => {
                        st.last_transient_err = Some(e);
                        st.live_workers = st.live_workers.saturating_sub(1);
                        if st.live_workers == 0 {
                            st.aborted = true;
                        }
                        lead_notify.notify_waiters();
                        break;
                    }
                }
            }
        });
    }

    while workers.next().await.is_some() {}

    // Catch up verified contiguous hashing & run final error/cancellation checkpoint if needed.
    let mut cpg = cp_lock.lock().await;
    let (final_recv, final_written, fatal_err, last_transient_err) = {
        let mut st = coord.lock().unwrap_or_else(|e| e.into_inner());
        (
            st.received_offset,
            st.tracker.contiguous(),
            st.fatal_err.take(),
            st.last_transient_err.take(),
        )
    };
    cpg.cp.record_received(final_recv);
    cpg.cp.record_written(final_written);
    let verified_before = cpg.cp.offsets().verified_contiguous_offset;
    if final_written > verified_before {
        let prev_hasher = std::mem::replace(&mut cpg.hasher, FastSha256::new());
        match hash_file_range_at(
            local_file.clone(),
            #[cfg(windows)]
            win_io_lock.clone(),
            prev_hasher,
            verified_before,
            final_written,
        )
        .await
        {
            Ok(updated_hasher) => {
                cpg.hasher = updated_hasher;
                cpg.cp.record_verified(final_written);
            }
            Err(e) => {
                let offsets = cpg.cp.offsets();
                let hasher = std::mem::replace(&mut cpg.hasher, FastSha256::new());
                return (
                    offsets,
                    hasher,
                    Err(TransferAttemptErr::Fatal(anyhow!(
                        "final contiguous hash [{verified_before}..{final_written}): {e}"
                    ))),
                );
            }
        }
    }

    let cancelled = cancel.is_some_and(|c| c.load(Ordering::Relaxed));
    if let Some(err) = fatal_err {
        let offsets = cpg.cp.offsets();
        let hasher = std::mem::replace(&mut cpg.hasher, FastSha256::new());
        return (offsets, hasher, Err(TransferAttemptErr::Fatal(err)));
    }
    if cancelled || final_written < total_size {
        if cpg.cp.has_dirty_bytes() {
            let f_sync = local_file.clone();
            if tokio::task::spawn_blocking(move || f_sync.sync_all())
                .await
                .is_ok_and(|r| r.is_ok())
            {
                let verified = cpg.cp.offsets().verified_contiguous_offset;
                let digest = if verified > 0 {
                    hex::encode(cpg.hasher.clone().finalize())
                } else {
                    String::new()
                };
                if on_checkpoint(verified, digest).await.is_ok() {
                    cpg.cp.mark_durable(verified, Instant::now());
                }
            }
        }
        let offsets = cpg.cp.offsets();
        let hasher = std::mem::replace(&mut cpg.hasher, FastSha256::new());
        let err = if cancelled {
            TransferAttemptErr::Fatal(anyhow!("download cancelled"))
        } else {
            TransferAttemptErr::Transient(last_transient_err.unwrap_or_else(|| {
                anyhow!(
                    "multi-stream download incomplete at {final_written}/{total_size}"
                )
            }))
        };
        return (offsets, hasher, Err(err));
    }

    let offsets = cpg.cp.offsets();
    let hasher = std::mem::replace(&mut cpg.hasher, FastSha256::new());
    (offsets, hasher, Ok(()))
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
    let reorder_cap = max_reorder_bytes();
    let end = start_offset.saturating_add(len);
    let mut cursor = start_offset;
    let mut next_req = start_offset;
    let mut pending_subranges: BTreeMap<u64, u32> = BTreeMap::new();
    let mut reorder: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut reorder_bytes = 0usize;
    let mut hasher = FastSha256::new();
    let mut inflight = FuturesUnordered::new();

    while cursor < end {
        let window = effective_pipeline_window(concurrency, effective_chunk);
        while inflight.len() < window {
            let Some((off, want)) = pop_next_pipelined_read_range(
                cursor,
                &mut next_req,
                end,
                effective_chunk,
                &mut pending_subranges,
                reorder_bytes,
                reorder_cap,
            ) else {
                break;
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
            let rem_off = off + take as u64;
            let rem_len = want - take as u32;
            pending_subranges
                .entry(rem_off)
                .and_modify(|prev| *prev = (*prev).max(rem_len))
                .or_insert(rem_len);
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

    if cursor != end {
        let err = std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "remote file {label} hash truncated at {cursor}/{end} (pending_gaps={}, reorder_bytes={reorder_bytes})",
                pending_subranges.len()
            ),
        );
        return Err(SftpError::IO(err.to_string()));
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

    #[test]
    fn checkpoint_tracker_4_offset_policy_and_failure_preserves_durable_offset() {
        let t0 = Instant::now();
        let mut tracker = DownloadCheckpointTracker::new(0, CheckpointPolicy::default(), t0);

        // Receive out-of-order up to 512 KiB while only 128 KiB is written/verified.
        tracker.record_received(512 * 1024);
        tracker.record_written(128 * 1024);
        tracker.record_verified(128 * 1024);
        assert_eq!(tracker.offsets().received_offset, 512 * 1024);
        assert_eq!(tracker.offsets().written_offset, 128 * 1024);
        assert_eq!(tracker.offsets().verified_contiguous_offset, 128 * 1024);
        assert_eq!(tracker.offsets().durable_offset, 0);
        assert!(!tracker.should_checkpoint(t0 + Duration::from_millis(100)));

        // Reaching 256 KiB triggers early recovery checkpoint!
        tracker.record_written(256 * 1024);
        tracker.record_verified(256 * 1024);
        assert!(tracker.should_checkpoint(t0 + Duration::from_millis(120)));

        // Simulate checkpoint failure: do NOT call mark_durable -> durable_offset stays 0!
        assert_eq!(tracker.offsets().durable_offset, 0);
        assert!(tracker.should_checkpoint(t0 + Duration::from_millis(130)));

        // Checkpoint succeeds at 256 KiB:
        let t1 = t0 + Duration::from_millis(150);
        tracker.mark_durable(256 * 1024, t1);
        assert_eq!(tracker.offsets().durable_offset, 256 * 1024);
        assert!(!tracker.should_checkpoint(t1 + Duration::from_secs(5))); // 0 dirty bytes => never fsync!

        // Steady state: 10 MiB within <5s does NOT trigger checkpoint (no 1 Hz fsync storm!).
        tracker.record_received(256 * 1024 + 10 * 1024 * 1024);
        tracker.record_written(256 * 1024 + 10 * 1024 * 1024);
        tracker.record_verified(256 * 1024 + 10 * 1024 * 1024);
        assert!(!tracker.should_checkpoint(t1 + Duration::from_secs(4)));

        // At 5 seconds elapsed with dirty bytes -> triggers checkpoint!
        assert!(tracker.should_checkpoint(t1 + Duration::from_secs(5)));

        // Or at 32 MiB dirty even before 5 seconds -> triggers checkpoint!
        tracker.record_written(256 * 1024 + 32 * 1024 * 1024);
        tracker.record_verified(256 * 1024 + 32 * 1024 * 1024);
        assert!(tracker.should_checkpoint(t1 + Duration::from_millis(200)));
        tracker.mark_durable(256 * 1024 + 32 * 1024 * 1024, t1 + Duration::from_millis(200));
        assert_eq!(
            tracker.offsets().durable_offset,
            256 * 1024 + 32 * 1024 * 1024
        );
    }

    #[test]
    fn compressibility_circuit_breaker_bypasses_16mib_after_8_misses_and_reprobes() {
        let mut br = CompressibilityBreaker::new();
        let chunk_len = 256 * 1024usize;

        // First 7 misses (< 5% savings: 96% size or None) keep sampling.
        for i in 0..7 {
            assert!(br.should_try_compress(chunk_len), "chunk {i} should sample");
            br.record_outcome(chunk_len, Some((chunk_len * 96) / 100));
            assert!(!br.is_bypassing(), "must not bypass after {} misses", i + 1);
        }

        // 8th consecutive miss trips the 16 MiB bypass window!
        assert!(br.should_try_compress(chunk_len));
        br.record_outcome(chunk_len, None);
        assert!(br.is_bypassing());
        assert_eq!(br.bypass_remaining_bytes(), COMPRESS_BYPASS_BYTES);

        // Next 16 MiB (64 x 256 KiB) are bypassed without calling deflate!
        for i in 0..64 {
            assert!(
                !br.should_try_compress(chunk_len),
                "bypass chunk {i} must skip deflate"
            );
        }
        assert_eq!(br.bypass_remaining_bytes(), 0);

        // After 16 MiB, exactly 1 probe chunk is allowed (concurrent sibling sees false).
        assert!(br.should_try_compress(chunk_len), "probe chunk must be allowed");
        assert!(
            !br.should_try_compress(chunk_len),
            "concurrent sibling must not duplicate probe while probe is inflight"
        );

        // Probe misses again (`compressed * 100 >= raw * 95`, i.e. < 5% saved) ->
        // trips another 16 MiB bypass!
        let bare_miss = (chunk_len * 95).div_ceil(100);
        assert!(bare_miss * 100 >= chunk_len * 95);
        assert!(!saves_at_least_five_percent(chunk_len, bare_miss));
        br.record_outcome(chunk_len, Some(bare_miss));
        assert_eq!(br.bypass_remaining_bytes(), COMPRESS_BYPASS_BYTES);
        for _ in 0..64 {
            assert!(!br.should_try_compress(chunk_len));
        }

        // Next probe saves > 5% (50% size) -> resumes active compression immediately!
        assert!(br.should_try_compress(chunk_len));
        br.record_outcome(chunk_len, Some(chunk_len / 2));
        assert!(!br.is_bypassing());
        assert_eq!(br.consecutive_misses(), 0);
        assert!(br.should_try_compress(chunk_len));
    }

    #[test]
    fn extent_scheduler_prioritizes_earliest_caps_lead_at_32mib_and_requeues_failures() {
        let mut sched = ExtentScheduler::new(
            0,
            48 * 1024 * 1024,
            MULTISTREAM_EXTENT_BYTES,
            MULTISTREAM_MAX_SPECULATIVE_LEAD,
        );
        assert_eq!(sched.remaining_count(), 12);

        // With contiguous prefix at 0, can claim extents starting at 0, 4M, ..., 28M (8 extents = 32 MiB lead).
        for idx in 0..8u64 {
            assert_eq!(
                sched.try_claim(0),
                ClaimResult::Claimed(DownloadExtent {
                    start: idx * MULTISTREAM_EXTENT_BYTES,
                    end: (idx + 1) * MULTISTREAM_EXTENT_BYTES,
                })
            );
        }
        // Next extent starts at 32 MiB == 0 + 32 MiB lead cap -> MUST wait!
        assert_eq!(sched.try_claim(0), ClaimResult::WaitForLead);

        // Requeue failed extent [4M..8M) tail [5M..8M): earliest incomplete extent is stolen FIRST!
        sched.requeue(DownloadExtent {
            start: 5 * 1024 * 1024,
            end: 8 * 1024 * 1024,
        });
        assert_eq!(
            sched.try_claim(0),
            ClaimResult::Claimed(DownloadExtent {
                start: 5 * 1024 * 1024,
                end: 8 * 1024 * 1024,
            })
        );

        // Once contiguous prefix advances to 4 MiB, extent starting at 32 MiB unlocks!
        assert_eq!(
            sched.try_claim(4 * 1024 * 1024),
            ClaimResult::Claimed(DownloadExtent {
                start: 32 * 1024 * 1024,
                end: 36 * 1024 * 1024,
            })
        );
    }

    #[test]
    fn pipeline_limits_scale_between_normal_and_constrained_hosts() {
        assert_eq!(max_inflight_bytes_for(false), 16 * 1024 * 1024);
        assert_eq!(max_inflight_bytes_for(true), 1024 * 1024);
        assert_eq!(max_reorder_bytes_for(false), 32 * 1024 * 1024);
        assert_eq!(max_reorder_bytes_for(true), 4 * 1024 * 1024);
        // Normal: 32 x 256 KiB = 8 MiB <= 16 MiB -> full 32 window!
        assert_eq!(effective_pipeline_window_for(32, 256 * 1024, false), 32);
        // Constrained: 1 MiB / 256 KiB = 4 -> capped cleanly at 4!
        assert_eq!(effective_pipeline_window_for(32, 256 * 1024, true), 4);
    }

    #[tokio::test]
    async fn async_deflate_and_inflate_run_off_worker_thread_and_roundtrip() {
        let raw = vec![b'M'; 128 * 1024];
        let (returned, comp) = maybe_deflate_chunk_async(raw.clone()).await.unwrap();
        assert_eq!(returned, raw);
        let comp = comp.expect("compressible payload must deflate");
        let inflated = inflate_chunk_bounded_async(comp, raw.len()).await.unwrap();
        assert_eq!(inflated, raw);

        // Closed deflate semaphore must return Err(io::Error), NEVER an empty Vec!
        let closed_sem = Arc::new(Semaphore::new(1));
        closed_sem.close();
        let err = with_test_deflate_semaphore(closed_sem, maybe_deflate_chunk_async(raw))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("closed"));
    }

    #[test]
    fn extent_scheduler_64tib_is_lazy_o1_memory_with_bounded_retry_map() {
        let huge_end: u64 = 64u64 << 40; // 64 TiB!
        let mut sched = ExtentScheduler::new(
            0,
            huge_end,
            MULTISTREAM_EXTENT_BYTES,
            MULTISTREAM_MAX_SPECULATIVE_LEAD,
        );
        assert_eq!(sched.retry_map_len(), 0);
        assert!(!sched.is_empty());
        assert_eq!(
            sched.remaining_count(),
            (huge_end / MULTISTREAM_EXTENT_BYTES) as usize
        );

        // Claim 8 extents (32 MiB speculative lead) without allocating anything in retry map.
        for idx in 0..8u64 {
            assert_eq!(
                sched.try_claim(0),
                ClaimResult::Claimed(DownloadExtent {
                    start: idx * MULTISTREAM_EXTENT_BYTES,
                    end: (idx + 1) * MULTISTREAM_EXTENT_BYTES,
                })
            );
        }
        assert_eq!(sched.retry_map_len(), 0);
        assert_eq!(sched.try_claim(0), ClaimResult::WaitForLead);

        // Requeue two disjoint unwritten gaps -> retry map only tracks those 2 gaps!
        sched.requeue(DownloadExtent {
            start: 0,
            end: 256 * 1024,
        });
        sched.requeue(DownloadExtent {
            start: 512 * 1024,
            end: MULTISTREAM_EXTENT_BYTES,
        });
        assert_eq!(sched.retry_map_len(), 2);
        assert_eq!(
            sched.try_claim(0),
            ClaimResult::Claimed(DownloadExtent {
                start: 0,
                end: 256 * 1024,
            })
        );
        assert_eq!(
            sched.try_claim(0),
            ClaimResult::Claimed(DownloadExtent {
                start: 512 * 1024,
                end: MULTISTREAM_EXTENT_BYTES,
            })
        );
        assert_eq!(sched.retry_map_len(), 0);
    }

    #[test]
    fn multistream_request_budgets_respect_effective_concurrency_including_one() {
        // `--concurrency 1 --streams auto` (4 streams offered) => 1 active stream with budget 1!
        assert_eq!(multistream_request_budgets(4, 1), vec![1]);
        assert_eq!(multistream_request_budgets(4, 2), vec![1, 1]);
        assert_eq!(multistream_request_budgets(4, 3), vec![1, 1, 1]);
        assert_eq!(multistream_request_budgets(4, 4), vec![1, 1, 1, 1]);
        assert_eq!(multistream_request_budgets(4, 6), vec![2, 2, 1, 1]);
        assert_eq!(multistream_request_budgets(4, 32), vec![8, 8, 8, 8]);
        for streams in 1..=8 {
            for conc in [1usize, 2, 3, 4, 5, 7, 16, 32, 64] {
                let budgets = multistream_request_budgets(streams, conc);
                assert!(budgets.len() <= streams);
                assert!(budgets.len() <= conc);
                assert!(budgets.iter().all(|&b| b >= 1));
                assert_eq!(budgets.iter().sum::<usize>(), conc);
            }
        }
    }

    #[test]
    fn contiguous_tracker_unwritten_gaps_never_reexposes_written_chunks() {
        let mut t = ContiguousTracker::new(0);
        // Chunk B [256K..512K) and Chunk D [1M..1.25M) written before Chunk A [0..256K).
        t.mark_acked(256 * 1024, 256 * 1024);
        t.mark_acked(1024 * 1024, 256 * 1024);
        assert_eq!(t.contiguous(), 0);
        assert_eq!(
            t.unwritten_gaps(4 * 1024 * 1024),
            vec![
                DownloadExtent {
                    start: 0,
                    end: 256 * 1024,
                },
                DownloadExtent {
                    start: 512 * 1024,
                    end: 1024 * 1024,
                },
                DownloadExtent {
                    start: 1280 * 1024,
                    end: 4 * 1024 * 1024,
                },
            ]
        );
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

    #[test]
    fn fast_sha256_matches_sha2_and_ring_for_empty_incremental_and_cloned_checkpoints() {
        use sha2::{Digest as _, Sha256};

        // Empty payload
        assert_eq!(FastSha256::new().finalize().as_slice(), Sha256::digest(b"").as_slice());

        // Incremental multi-chunk stream + mid-stream clone checkpointing (matches bulk_download / bulk_upload)
        let payload: Vec<u8> = (0..(1_200_000usize))
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xff) as u8)
            .collect();
        let mid = 512 * 1024 + 17;

        let mut fast = FastSha256::new();
        for chunk in payload[..mid].chunks(65_537) {
            fast.update(chunk);
        }
        let mid_digest = fast.clone().finalize();
        assert_eq!(mid_digest.as_slice(), Sha256::digest(&payload[..mid]).as_slice());
        assert_eq!(
            mid_digest.as_slice(),
            ring::digest::digest(&ring::digest::SHA256, &payload[..mid]).as_ref()
        );

        for chunk in payload[mid..].chunks(131_071) {
            fast.update(chunk);
        }
        let full_digest = fast.finalize();
        assert_eq!(full_digest.as_slice(), Sha256::digest(&payload).as_slice());
        assert_eq!(
            full_digest.as_slice(),
            ring::digest::digest(&ring::digest::SHA256, &payload).as_ref()
        );
    }
}
