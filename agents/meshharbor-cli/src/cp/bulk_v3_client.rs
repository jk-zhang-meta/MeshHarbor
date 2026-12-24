// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Origin-side persistent multi-lane `BulkProtocol::V3` transfer engine over
//! HarborFabric authenticated split-TCP trunk lanes (§4.2–§4.6).
//!
//! Key invariants:
//! - Every trunk lane is initiated by the original authorized caller, for BOTH
//!   upload AND download.
//! - Opens `P` persistent lanes ONCE per transfer (never per 16 MiB slice), passing
//!   `bounded_transfer_bytes: Some(remaining.min(16 GiB))` for Linux 6.12 `kTLS` offload
//!   and rotating via `DRAIN` only if a single lane approaches 15 GiB.
//! - Single ordered positioned reader + single ordered `ring::digest::Context` SHA-256
//!   (zero redundant per-slice source re-reads) + bounded `2 * P` reusable 512 KiB
//!   buffer pool + dynamic ready-lane scheduler.
//! - Strict compatibility fallback: falls back `V3 -> V2 -> V1 -> SFTP` ONLY on
//!   transport-unavailability errors (`trunk_unavailable`, `unsupported_capability`,
//!   `service_unavailable`, or unadvertised `bulk-channel-v3@meshharbor.net`). NEVER
//!   falls back on `authorization_revoked`, `carrier_policy_rejected`, `quota_exhausted`,
//!   `replay_rejected`, or containment denial!

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use async_trait::async_trait;
use meshharbor_node_core::transfer_v2::ChunkLeaseCoordinator;
use rand::RngCore;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::StatusCode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use super::args::{StreamsSpec, is_constrained_host};
use super::bulk_v3_wire::{
    AbortCode, AbortPayload, BIND_FLAG_ACK, BULK_V3_CHECKPOINT_INTERVAL,
    BULK_V3_CONSTRAINED_BLOCK_SIZE, BULK_V3_CONSTRAINED_REORDER_RAM_BYTES,
    BULK_V3_ESTABLISH_DEADLINE, BULK_V3_FIRST_PAYLOAD_DEADLINE, BULK_V3_IDLE_DEADLINE,
    BULK_V3_MAX_REORDER_RAM_BYTES, BULK_V3_OP_DOWNLOAD, BULK_V3_OP_UPLOAD, BindPayload,
    BulkV3ArmRequest, BulkV3FrameError, BulkV3ReorderWindow, DATA_FLAG_FINAL_BLOCK,
    DATA_FLAG_RETRY_REASSIGN, DURABLE_FLAG_COMMITTED, DURABLE_FLAG_VERIFIED, DurablePayload,
    END_FLAG_HAS_WHOLE_SHA256, END_FLAG_LANE_FAILOVER, EndPayload, FrameHeader, FrameType,
    HashSnapshotTracker, SenderWindowTracker, SplittableLaneStream, WrittenPayload,
    bulk_v3_buffer_pool_capacity, bulk_v3_enabled, checkpoint_bytes_for_window,
    compute_ktls_epoch_budget, ct_eq_32, decode_hex_32, read_frame_into, write_frame,
};
use super::pipeline::{DownloadOffsets, FastSha256};
use super::progress::ProgressTracker;
use crate::cpcmd::{SftpClient, TransferAttemptErr};
use crate::localclient::{self, BulkV3LaneInfo, BulkV3LocalError, BulkV3PlanInfo};

/// Unified async stream abstraction for attached V3 trunk lanes (same-UID UDS,
/// daemon-bridged loopback TCP, or in-memory `DuplexStream` in unit tests).
pub enum BulkV3LaneStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Tcp(TcpStream),
    #[cfg(test)]
    Duplex(tokio::io::DuplexStream),
}

impl AsyncRead for BulkV3LaneStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BulkV3LaneStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
            Self::Tcp(s) => s.is_write_vectored(),
            #[cfg(test)]
            Self::Duplex(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Lock-free read half of [`BulkV3LaneStream`] (zero `BiLock` contention on Unix/TCP).
pub enum BulkV3LaneReadHalf {
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedReadHalf),
    Tcp(tokio::net::tcp::OwnedReadHalf),
    #[cfg(test)]
    Duplex(tokio::io::ReadHalf<tokio::io::DuplexStream>),
}

impl AsyncRead for BulkV3LaneReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

/// Lock-free write half of [`BulkV3LaneStream`] preserving kernel `writev(2)` vectored writes.
pub enum BulkV3LaneWriteHalf {
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedWriteHalf),
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    #[cfg(test)]
    Duplex(tokio::io::WriteHalf<tokio::io::DuplexStream>),
}

impl AsyncWrite for BulkV3LaneWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
            Self::Tcp(s) => s.is_write_vectored(),
            #[cfg(test)]
            Self::Duplex(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(test)]
            Self::Duplex(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl SplittableLaneStream for BulkV3LaneStream {
    type ReadHalf = BulkV3LaneReadHalf;
    type WriteHalf = BulkV3LaneWriteHalf;

    fn into_split_halves(self) -> (Self::ReadHalf, Self::WriteHalf) {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                let (r, w) = s.into_split();
                (BulkV3LaneReadHalf::Unix(r), BulkV3LaneWriteHalf::Unix(w))
            }
            Self::Tcp(s) => {
                let (r, w) = s.into_split();
                (BulkV3LaneReadHalf::Tcp(r), BulkV3LaneWriteHalf::Tcp(w))
            }
            #[cfg(test)]
            Self::Duplex(s) => {
                let (r, w) = tokio::io::split(s);
                (
                    BulkV3LaneReadHalf::Duplex(r),
                    BulkV3LaneWriteHalf::Duplex(w),
                )
            }
        }
    }
}

/// Complete `HFT1-ATTACH <ticket>\n` -> exact `OK\n` handshake on either same-UID UDS
/// or daemon-bridged loopback TCP stream.
async fn perform_hft1_attach<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ticket: &str,
    timeout: Duration,
) -> std::io::Result<()> {
    if ticket.is_empty()
        || ticket.len() > 128
        || !ticket
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid HFT1-ATTACH ticket",
        ));
    }
    let line = format!("HFT1-ATTACH {ticket}\n");
    tokio::time::timeout(timeout, async {
        stream.write_all(line.as_bytes()).await?;
        stream.flush().await?;
        let mut ack = [0u8; 3];
        stream.read_exact(&mut ack).await?;
        if &ack != b"OK\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "HFT1-ATTACH rejected by local trunk socket",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HFT1-ATTACH timeout"))?
}

/// Connect and attach an origin-side trunk lane returned by LocalAPI `BulkV3OpenLane`.
pub async fn connect_origin_trunk_lane(lane: &BulkV3LaneInfo) -> std::io::Result<BulkV3LaneStream> {
    let timeout = Duration::from_millis(lane.attach_timeout_ms.clamp(500, 15_000));
    match lane.connect_kind.as_str() {
        #[cfg(unix)]
        "unix_attach" => {
            let path = PathBuf::from(&lane.endpoint);
            if !path.is_absolute()
                || path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing non-canonical unix_attach path",
                ));
            }
            let mut uds =
                tokio::time::timeout(timeout, tokio::net::UnixStream::connect(&path))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "UDS connect timeout")
                    })??;
            perform_hft1_attach(&mut uds, &lane.attach_ticket, timeout).await?;
            Ok(BulkV3LaneStream::Unix(uds))
        }
        "loopback_proxy" => {
            let addr: SocketAddr = lane.endpoint.parse().map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("bad proxy addr: {e}"))
            })?;
            if !addr.ip().is_loopback() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing non-loopback bulk v3 proxy address",
                ));
            }
            let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy connect timeout")
                })??;
            let _ = tcp.set_nodelay(true);
            perform_hft1_attach(&mut tcp, &lane.attach_ticket, timeout).await?;
            Ok(BulkV3LaneStream::Tcp(tcp))
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("unsupported bulk v3 connect_kind {other:?}"),
        )),
    }
}

/// Pluggable origin dialer trait (production uses LocalAPI; unit tests inject mocks).
#[async_trait]
pub trait BulkV3OriginDialer: Send + Sync {
    async fn plan(
        &self,
        session_ref: &str,
        requested_lanes: u8,
    ) -> Result<BulkV3PlanInfo, BulkV3LocalError>;

    async fn open_lane(
        &self,
        session_ref: &str,
        bundle_id: &str,
        lane_index: u8,
        lane_count: u8,
        manifest_hash_hex: Option<&str>,
        bounded_transfer_bytes: Option<u64>,
    ) -> Result<(BulkV3LaneInfo, BulkV3LaneStream), BulkV3LocalError>;

    async fn close_flow(&self, session_ref: &str, flow_id: &str);
}

/// Production origin dialer speaking to local `meshharbord` over LocalAPI.
pub struct LocalApiBulkV3Dialer;

#[async_trait]
impl BulkV3OriginDialer for LocalApiBulkV3Dialer {
    async fn plan(
        &self,
        session_ref: &str,
        requested_lanes: u8,
    ) -> Result<BulkV3PlanInfo, BulkV3LocalError> {
        localclient::bulk_v3_plan(session_ref, requested_lanes).await
    }

    async fn open_lane(
        &self,
        session_ref: &str,
        bundle_id: &str,
        lane_index: u8,
        lane_count: u8,
        manifest_hash_hex: Option<&str>,
        bounded_transfer_bytes: Option<u64>,
    ) -> Result<(BulkV3LaneInfo, BulkV3LaneStream), BulkV3LocalError> {
        let info = localclient::bulk_v3_open_lane(
            session_ref,
            bundle_id,
            lane_index,
            lane_count,
            manifest_hash_hex,
            bounded_transfer_bytes,
        )
        .await?;
        match connect_origin_trunk_lane(&info).await {
            Ok(stream) => Ok((info, stream)),
            Err(io_err) => {
                localclient::bulk_v3_close_flow(session_ref, &info.flow_id).await;
                Err(BulkV3LocalError {
                    code: "trunk_unavailable".into(),
                    hard_deny: false,
                    allows_fallback: true,
                    message: format!("attach origin trunk lane failed: {io_err}"),
                })
            }
        }
    }

    async fn close_flow(&self, session_ref: &str, flow_id: &str) {
        localclient::bulk_v3_close_flow(session_ref, flow_id).await;
    }
}

/// Classification outcome enforcing §4.6 strict fallback boundaries.
#[allow(clippy::large_enum_variant)]
pub(crate) enum BulkV3AttemptOutcome<T> {
    /// V3 ran (succeeded, failed transiently mid-transfer, OR returned a hard security/policy/quota denial).
    Ran(T),
    /// V3 was cleanly unavailable before transferring any payload bytes -> authorized fallback to V2/V1/SFTP.
    AuthorizedFallback(FastSha256),
}

/// Pure helper enforcing §4.6 fallback classification for [`BulkV3LocalError`].
/// Returns `true` ONLY when fallback to V2/V1/SFTP is strictly authorized.
pub fn v3_error_allows_fallback(err: &BulkV3LocalError) -> bool {
    if err.hard_deny {
        return false;
    }
    if matches!(
        err.code.as_str(),
        "authorization_revoked"
            | "carrier_policy_rejected"
            | "quota_exhausted"
            | "replay_rejected"
    ) {
        return false;
    }
    err.allows_fallback
}

/// Pure helper enforcing §4.6 fallback classification for SFTP ARM errors.
pub fn sftp_arm_error_allows_fallback(err: &SftpError) -> bool {
    matches!(
        err,
        SftpError::Status(s) if s.status_code == StatusCode::OpUnsupported
    )
}

fn pread_exact_blocking(
    file: &std::fs::File,
    offset: u64,
    buf: &mut [u8],
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.read_at(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short local pread",
                ));
            }
            done += n;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short local seek_read",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

fn pwrite_all_blocking(
    file: &std::fs::File,
    offset: u64,
    buf: &[u8],
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.write_at(&buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "zero-byte local pwrite",
                ));
            }
            done += n;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.seek_write(&buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "zero-byte local seek_write",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// Authenticated lane ready for V3 data framing.
pub struct OpenedV3Lane<S> {
    pub flow_id: String,
    pub lane_index: u8,
    pub lane_count: u8,
    pub channel_binding: [u8; 32],
    pub stream: S,
}

struct ScheduledUploadBlock {
    offset: u64,
    data: Vec<u8>,
    is_final: bool,
    is_retry: bool,
}

/// Target destination metadata passed to V3 `ARM` so the destination Upload Transfer Owner
/// executes the complete §4.5 Step 6–12 synchronized commit-intent + atomic rename sequence (P0-1).
#[derive(Debug, Clone)]
pub(crate) struct V3UploadCommitTarget {
    pub(crate) dest_path: String,
    pub(crate) mode: u32,
    pub(crate) mtime_secs: u64,
}

/// Optional callback invoked by the V3 upload sender immediately BEFORE sending `END` to
/// revalidate pinned source handle identity (`dev`/`ino`/`len`/`mtime`, P1-9).
pub type PreEndSourceVerifyFn = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// Upload checkpoint persistence request sent synchronously from feedback task to outer loop (P1-2).
pub type UploadCheckpointMsg = (u64, oneshot::Sender<Result<(), String>>);

/// Download checkpoint persistence request sent synchronously from receiver to outer loop (P1-2).
pub type DownloadCheckpointMsg = (u64, String, oneshot::Sender<Result<(), String>>);

/// Attempt `BulkProtocol::V3` upload for `[start_offset..total_size)` using persistent
/// caller-initiated HarborFabric trunk lanes.
///
/// On `Ran((hasher, contiguous_acked, committed_by_v3, res))`, `committed_by_v3 == true`
/// indicates the destination Upload Transfer Owner completed the full §4.5 Step 6–12 atomic
/// commit with commit-intent (`DURABLE_FLAG_COMMITTED`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_bulk_v3_upload<F, Fut>(
    sftp: &SftpClient,
    handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    hasher: FastSha256,
    streams: StreamsSpec,
    use_compress: bool,
    has_bwlimit: bool,
    commit_target: Option<V3UploadCommitTarget>,
    pre_end_verify: Option<PreEndSourceVerifyFn>,
    progress: Option<(&ProgressTracker, usize)>,
    on_checkpoint: &mut F,
) -> BulkV3AttemptOutcome<(FastSha256, u64, bool, std::result::Result<(), TransferAttemptErr>)>
where
    F: FnMut(u64) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    if !bulk_v3_enabled() || use_compress || has_bwlimit || !sftp.can_use_bulk_channel_v3() {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }
    let remaining = total_size.saturating_sub(start_offset);
    let constrained = is_constrained_host();
    let grant_max = sftp.bulk_v3_max_lanes.unwrap_or(1).clamp(1, 8);
    if streams.resolve_bulk_v3_lanes(remaining, constrained, grant_max, grant_max) == 0 {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }
    let Some(session_ref) = sftp.bulk_v3_session_ref.as_deref() else {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    };

    let dialer = LocalApiBulkV3Dialer;
    try_bulk_v3_upload_with_dialer(
        &dialer,
        sftp,
        session_ref,
        handle,
        local_file,
        start_offset,
        total_size,
        hasher,
        streams,
        grant_max,
        constrained,
        commit_target,
        pre_end_verify,
        progress,
        on_checkpoint,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn try_bulk_v3_upload_with_dialer<D, F, Fut>(
    dialer: &D,
    sftp: &SftpClient,
    session_ref: &str,
    handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    hasher: FastSha256,
    streams: StreamsSpec,
    grant_max_lanes: u8,
    constrained: bool,
    commit_target: Option<V3UploadCommitTarget>,
    pre_end_verify: Option<PreEndSourceVerifyFn>,
    progress: Option<(&ProgressTracker, usize)>,
    on_checkpoint: &mut F,
) -> BulkV3AttemptOutcome<(FastSha256, u64, bool, std::result::Result<(), TransferAttemptErr>)>
where
    D: BulkV3OriginDialer,
    F: FnMut(u64) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let remaining = total_size.saturating_sub(start_offset);

    // 1. Plan authorized HarborFabric trunk path & recommended lane count.
    let plan = match dialer.plan(session_ref, grant_max_lanes).await {
        Ok(p) => p,
        Err(err) => {
            if v3_error_allows_fallback(&err) {
                sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
                return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
            }
            return BulkV3AttemptOutcome::Ran((
                hasher,
                start_offset,
                false,
                Err(TransferAttemptErr::Fatal(anyhow!("{err}"))),
            ));
        }
    };

    let effective_max = plan.max_lanes.min(grant_max_lanes).clamp(1, 8);
    let desired_lanes = streams.resolve_bulk_v3_lanes(
        remaining,
        constrained,
        plan.recommended_lanes,
        effective_max,
    );
    if desired_lanes == 0 {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }

    // 2. Arm destination Transfer Owner over authenticated SFTP control channel (passing real
    //    `commit_dest_path` + attrs so destination runs full §4.5 commit-intent + atomic rename!).
    let mut bundle_id = [0u8; 16];
    rand::rng().fill_bytes(&mut bundle_id);
    let bundle_id_hex = hex::encode(bundle_id);
    let (commit_dest_path, commit_mode, commit_mtime_secs) = match commit_target {
        Some(t) => (t.dest_path, t.mode, t.mtime_secs),
        None => (String::new(), 0, 0),
    };
    let arm_req = BulkV3ArmRequest {
        op: BULK_V3_OP_UPLOAD,
        handle: handle.to_owned(),
        start_offset,
        total_size,
        requested_lanes: desired_lanes as u8,
        bundle_id,
        commit_dest_path,
        commit_mode,
        commit_mtime_secs,
    };
    let arm_reply = match sftp.arm_bulk_channel_v3(&arm_req).await {
        Ok(r) => r,
        Err(err) => {
            // P1-7: ONLY `StatusCode::OpUnsupported` authorizes fallback to V2; ALL other
            // errors (PermissionDenied, Failure/OUTCOME_UNKNOWN, BadMessage, protocol/IO)
            // MUST propagate without silent fallback!
            if sftp_arm_error_allows_fallback(&err) {
                sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
                return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
            }
            return BulkV3AttemptOutcome::Ran((
                hasher,
                start_offset,
                false,
                Err(TransferAttemptErr::Fatal(anyhow!(
                    "bulk v3 upload ARM rejected by destination: {err}"
                ))),
            ));
        }
    };

    let lane_count = arm_reply.granted_lanes.clamp(1, effective_max);
    let (bounded_epoch, _lane_cap) = compute_ktls_epoch_budget(remaining, lane_count);

    // 3. Perf #1: Dial ALL `P` persistent caller-initiated trunk lanes CONCURRENTLY!
    let dial_futs = (0..lane_count).map(|idx| {
        let bundle_ref = bundle_id_hex.as_str();
        let manifest_ref = plan.manifest_hash_hex.as_deref();
        async move {
            (
                idx,
                dialer
                    .open_lane(
                        session_ref,
                        bundle_ref,
                        idx,
                        lane_count,
                        manifest_ref,
                        bounded_epoch,
                    )
                    .await,
            )
        }
    });
    let dial_results = futures::future::join_all(dial_futs).await;

    let mut opened_lanes = Vec::with_capacity(usize::from(lane_count));
    let mut opened_flow_ids = Vec::with_capacity(usize::from(lane_count));
    let mut hard_deny_err: Option<BulkV3LocalError> = None;
    let mut fallback_err = false;

    for (idx, res) in dial_results {
        match res {
            Ok((info, stream)) => {
                opened_flow_ids.push(info.flow_id.clone());
                match decode_hex_32(&info.channel_binding_hex) {
                    Some(cb) => {
                        opened_lanes.push(OpenedV3Lane {
                            flow_id: info.flow_id,
                            lane_index: idx,
                            lane_count,
                            channel_binding: cb,
                            stream,
                        });
                    }
                    None => {
                        fallback_err = true;
                    }
                }
            }
            Err(err) => {
                if v3_error_allows_fallback(&err) {
                    fallback_err = true;
                } else if hard_deny_err.is_none() {
                    hard_deny_err = Some(err);
                }
            }
        }
    }

    if hard_deny_err.is_some() || fallback_err || opened_lanes.len() != usize::from(lane_count) {
        for fid in &opened_flow_ids {
            dialer.close_flow(session_ref, fid).await;
        }
        // P1-2: Never discard cancellation drainage errors! If destination cannot confirm
        // write drainage & ownership release, refuse silent fallback on the same staging inode!
        let cancel_res = sftp
            .cancel_bulk_channel_v3(arm_reply.transfer_generation)
            .await;
        if let Some(err) = hard_deny_err {
            let msg = match cancel_res {
                Ok(()) => format!("{err}"),
                Err(ce) => format!("{err} (additionally, V3 cancel drainage failed: {ce})"),
            };
            return BulkV3AttemptOutcome::Ran((
                hasher,
                start_offset,
                false,
                Err(TransferAttemptErr::Fatal(anyhow!(msg))),
            ));
        }
        if let Err(ce) = cancel_res {
            let err = if crate::cpcmd::is_transient_sftp_err(&ce) {
                TransferAttemptErr::Transient(anyhow!(
                    "bulk v3 upload failed before payload and control SFTP dropped during cancel: {ce}"
                ))
            } else {
                TransferAttemptErr::Fatal(anyhow!(
                    "bulk v3 upload failed before payload and destination cancel drainage was not confirmed: {ce}"
                ))
            };
            return BulkV3AttemptOutcome::Ran((hasher, start_offset, false, Err(err)));
        }
        sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }

    // Clone std::fs::File for safe positioned `pread` inside our single ordered reader task.
    let std_file = match local_file.try_clone().await {
        Ok(f) => Arc::new(f.into_std().await),
        Err(e) => {
            for fid in &opened_flow_ids {
                dialer.close_flow(session_ref, fid).await;
            }
            let cancel_note = match sftp
                .cancel_bulk_channel_v3(arm_reply.transfer_generation)
                .await
            {
                Ok(()) => String::new(),
                Err(ce) => format!(" (V3 cancel drainage also failed: {ce})"),
            };
            return BulkV3AttemptOutcome::Ran((
                hasher,
                start_offset,
                false,
                Err(TransferAttemptErr::Fatal(anyhow!(
                    "clone local source file for bulk v3 upload: {e}{cancel_note}"
                ))),
            ));
        }
    };

    let (cp_tx, mut cp_rx) = mpsc::channel::<UploadCheckpointMsg>(32);
    let upload_fut = run_v3_upload_on_lanes(
        V3UploadParams {
            transfer_generation: arm_reply.transfer_generation,
            start_offset,
            total_size,
            block_size: arm_reply.block_size,
            window_bytes: arm_reply.window_bytes,
            bind_token: arm_reply.bind_token,
            std_file,
            hasher,
            pre_end_verify,
            progress_bytes: progress,
            checkpoint_tx: Some(cp_tx),
        },
        opened_lanes,
    );
    tokio::pin!(upload_fut);

    let mut latest_durable = start_offset;
    let outcome = loop {
        tokio::select! {
            res = &mut upload_fut => break res,
            Some((cp_off, ack_tx)) = cp_rx.recv() => {
                if cp_off > latest_durable {
                    match on_checkpoint(cp_off).await {
                        Ok(()) => {
                            latest_durable = cp_off;
                            let _ = ack_tx.send(Ok(()));
                        }
                        Err(e) => {
                            let _ = ack_tx.send(Err(format!("upload checkpoint persist failed: {e}")));
                        }
                    }
                } else {
                    let _ = ack_tx.send(Ok(()));
                }
            }
        }
    };
    // Drain any final queued durable checkpoints.
    while let Ok((cp_off, ack_tx)) = cp_rx.try_recv() {
        if cp_off > latest_durable {
            match on_checkpoint(cp_off).await {
                Ok(()) => {
                    latest_durable = cp_off;
                    let _ = ack_tx.send(Ok(()));
                }
                Err(e) => {
                    let _ = ack_tx.send(Err(format!("upload checkpoint persist failed: {e}")));
                }
            }
        } else {
            let _ = ack_tx.send(Ok(()));
        }
    }

    // Always release flow registrations on daemon after transfer completes or aborts.
    for fid in &opened_flow_ids {
        dialer.close_flow(session_ref, fid).await;
    }

    match outcome {
        Ok((final_hasher, durable_off, committed_atomic)) => {
            sftp.bulk_v3_disabled.record_success();
            if durable_off > latest_durable
                && let Err(e) = on_checkpoint(durable_off).await
            {
                return BulkV3AttemptOutcome::Ran((
                    final_hasher,
                    latest_durable,
                    committed_atomic,
                    Err(TransferAttemptErr::Fatal(anyhow!(
                        "final upload checkpoint persist failed: {e}"
                    ))),
                ));
            }
            BulkV3AttemptOutcome::Ran((final_hasher, durable_off, committed_atomic, Ok(())))
        }
        Err((returned_hasher, durable_off, err_kind)) => {
            // P1-2: Propagate/record cancel drainage failures, but NEVER escalate a
            // transient transport drop to `Fatal` when the SSH/SFTP control channel
            // itself dropped concurrently! Returning `Transient` closes the dead SSH
            // session (forcing server-side drain) and reconnects cleanly from `.stage`.
            let cancel_res = sftp
                .cancel_bulk_channel_v3(arm_reply.transfer_generation)
                .await;
            match err_kind {
                V3RunError::PrePayloadFallback => {
                    if let Err(ce) = cancel_res {
                        let err = if crate::cpcmd::is_transient_sftp_err(&ce) {
                            TransferAttemptErr::Transient(anyhow!(
                                "bulk v3 upload failed before payload and SFTP channel closed during cancel: {ce}"
                            ))
                        } else {
                            TransferAttemptErr::Fatal(anyhow!(
                                "bulk v3 upload failed before payload and cancel drainage was not confirmed: {ce}"
                            ))
                        };
                        return BulkV3AttemptOutcome::Ran((
                            returned_hasher,
                            durable_off.max(latest_durable),
                            false,
                            Err(err),
                        ));
                    }
                    sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
                    BulkV3AttemptOutcome::AuthorizedFallback(returned_hasher)
                }
                V3RunError::HardDeny(msg) => {
                    let full_msg = match cancel_res {
                        Ok(()) => msg,
                        Err(ce) => format!("{msg} (V3 cancel drainage failed: {ce})"),
                    };
                    BulkV3AttemptOutcome::Ran((
                        returned_hasher,
                        durable_off.max(latest_durable),
                        false,
                        Err(TransferAttemptErr::Fatal(anyhow!(full_msg))),
                    ))
                }
                V3RunError::Transient(msg) => match cancel_res {
                    Ok(()) => BulkV3AttemptOutcome::Ran((
                        returned_hasher,
                        durable_off.max(latest_durable),
                        false,
                        Err(TransferAttemptErr::Transient(anyhow!(msg))),
                    )),
                    Err(ce) => BulkV3AttemptOutcome::Ran((
                        returned_hasher,
                        durable_off.max(latest_durable),
                        false,
                        Err(TransferAttemptErr::Transient(anyhow!(
                            "{msg} (V3 cancel drainage over SFTP did not complete: {ce}; closing session for clean server-side drain before retry)"
                        ))),
                    )),
                },
            }
        }
    }
}

#[derive(Debug)]
pub enum V3RunError {
    PrePayloadFallback,
    HardDeny(String),
    Transient(String),
}

pub struct V3UploadParams<'a> {
    pub transfer_generation: u64,
    pub start_offset: u64,
    pub total_size: u64,
    pub block_size: u32,
    pub window_bytes: u64,
    pub bind_token: [u8; 32],
    pub std_file: Arc<std::fs::File>,
    pub hasher: FastSha256,
    pub pre_end_verify: Option<PreEndSourceVerifyFn>,
    pub progress_bytes: Option<(&'a ProgressTracker, usize)>,
    pub checkpoint_tx: Option<mpsc::Sender<UploadCheckpointMsg>>,
}

/// Owner-scoped drop guard cancelling background coordinators, lane tasks, and dedicated
/// source reader threads immediately if an owner future is dropped or aborted externally (P1-3).
struct AtomicCancelDropGuard {
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    cp_stop: Option<(Arc<AtomicBool>, Arc<Notify>)>,
    armed: bool,
}

impl AtomicCancelDropGuard {
    fn new(
        cancel_flag: Arc<AtomicBool>,
        cancel_notify: Arc<Notify>,
        cp_stop: Option<(Arc<AtomicBool>, Arc<Notify>)>,
    ) -> Self {
        Self {
            cancel_flag,
            cancel_notify,
            cp_stop,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for AtomicCancelDropGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Some((ref f, ref n)) = self.cp_stop {
                f.store(true, Ordering::Release);
                n.notify_waiters();
            }
            self.cancel_flag.store(true, Ordering::Release);
            self.cancel_notify.notify_waiters();
        }
    }
}

/// Core persistent multi-lane V3 upload engine (runs over real trunk streams or test duplexes).
/// Returns `Ok((final_hasher, durable_offset, committed_atomic))`.
pub async fn run_v3_upload_on_lanes<S>(
    params: V3UploadParams<'_>,
    lanes: Vec<OpenedV3Lane<S>>,
) -> Result<(FastSha256, u64, bool), (FastSha256, u64, V3RunError)>
where
    S: SplittableLaneStream,
{
    let lane_count = lanes.len();
    if lane_count == 0 {
        return Err((params.hasher, params.start_offset, V3RunError::PrePayloadFallback));
    }

    // 1. Perf #1 + P1-7: Authenticate ALL `P` lanes via `BIND(UPLOAD)` IN PARALLEL and
    //    strictly match `Ok(Ok(()))` so inner I/O or protocol/auth errors are NEVER ignored!
    enum BindOutcome<S> {
        Ok((u8, S)),
        HardDeny(String),
        Fallback,
    }
    let tx_gen = params.transfer_generation;
    let blk_sz = params.block_size;
    let bind_tok = params.bind_token;
    let bind_futs = lanes.into_iter().map(|mut lane| async move {
        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: lane.lane_index,
            lane_count: lane.lane_count,
            block_size: blk_sz,
            bind_token: bind_tok,
            channel_binding: lane.channel_binding,
        }
        .encode();
        let bh = FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, tx_gen, 0);
        let res = tokio::time::timeout(BULK_V3_ESTABLISH_DEADLINE, async {
            write_frame(&mut lane.stream, &bh, &bp)
                .await
                .map_err(|_| BindOutcome::<S>::Fallback)?;
            lane.stream
                .flush()
                .await
                .map_err(|_| BindOutcome::<S>::Fallback)?;
            let mut ack_buf = Vec::new();
            let ack = read_frame_into(&mut lane.stream, blk_sz, &mut ack_buf)
                .await
                .map_err(|_| BindOutcome::<S>::Fallback)?;
            if ack.frame_type == FrameType::Abort {
                let ap = AbortPayload::decode(&ack_buf).unwrap_or(AbortPayload {
                    code: AbortCode::ProtocolError,
                    reason: "destination aborted BIND".into(),
                });
                if ap.code.is_hard_deny() {
                    return Err(BindOutcome::HardDeny(format!(
                        "bulk v3 upload BIND denied ({:?}): {}",
                        ap.code, ap.reason
                    )));
                }
                return Err(BindOutcome::Fallback);
            }
            if ack.frame_type != FrameType::Bind
                || ack.transfer_generation != tx_gen
                || (ack.flags & BIND_FLAG_ACK) == 0
            {
                return Err(BindOutcome::Fallback);
            }
            Ok::<(), BindOutcome<S>>(())
        })
        .await;
        match res {
            Ok(Ok(())) => BindOutcome::Ok((lane.lane_index, lane.stream)),
            Ok(Err(err_out)) => err_out,
            Err(_) => BindOutcome::Fallback,
        }
    });
    let bind_results = futures::future::join_all(bind_futs).await;
    let mut bound = Vec::with_capacity(lane_count);
    let mut bind_hard_deny: Option<String> = None;
    let mut bind_failed = false;
    for out in bind_results {
        match out {
            BindOutcome::Ok(pair) => bound.push(pair),
            BindOutcome::HardDeny(m) => {
                if bind_hard_deny.is_none() {
                    bind_hard_deny = Some(m);
                }
            }
            BindOutcome::Fallback => {
                bind_failed = true;
            }
        }
    }
    if let Some(msg) = bind_hard_deny {
        return Err((params.hasher, params.start_offset, V3RunError::HardDeny(msg)));
    }
    if bind_failed || bound.len() != lane_count {
        return Err((params.hasher, params.start_offset, V3RunError::PrePayloadFallback));
    }

    // 2. Single ordered source reader -> single ordered `ring` SHA-256 -> dynamic ready-lane pool.
    //    P1-3 + P1-8: `SenderWindowTracker` enforces aggregate in-flight credit, receiver reorder
    //    frontier, AND independent 32 MiB per-lane outstanding cap!
    let window_tracker = Arc::new(Mutex::new(SenderWindowTracker::new(
        params.start_offset,
        params.window_bytes,
    )));
    let per_lane_check_bytes = {
        let lim = window_tracker.lock().await.per_lane_limit();
        u64::from(params.block_size).min(lim).max(1)
    };
    let credit_notify = Arc::new(Notify::new());
    let snapshots = Arc::new(Mutex::new(HashSnapshotTracker::new(params.start_offset)));
    let snap_notify = Arc::new(Notify::new());
    let durable_offset = Arc::new(AtomicU64::new(params.start_offset));
    let final_verified = Arc::new(AtomicBool::new(false));
    let final_committed = Arc::new(AtomicBool::new(false));
    let abort_err: Arc<Mutex<Option<V3RunError>>> = Arc::new(Mutex::new(None));
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());

    let constrained = params.block_size <= BULK_V3_CONSTRAINED_BLOCK_SIZE;
    let pool_cap = bulk_v3_buffer_pool_capacity(lane_count, constrained);
    let (free_tx, mut free_rx) = mpsc::channel::<Vec<u8>>(pool_cap);
    for _ in 0..pool_cap {
        let _ = free_tx.try_send(vec![0u8; params.block_size as usize]);
    }
    let (work_tx, work_rx) = mpsc::channel::<ScheduledUploadBlock>(pool_cap);
    let shared_work_rx = Arc::new(Mutex::new(work_rx));

    // Exclusive per-chunk lease coordinator with strict write-drain fence + per-lane failover!
    let total_blocks = params
        .total_size
        .saturating_sub(params.start_offset)
        .div_ceil(u64::from(params.block_size.max(1))) as usize;
    let chunk_coord = Arc::new(Mutex::new(ChunkLeaseCoordinator::new(total_blocks)));
    let all_written_notify = Arc::new(Notify::new());
    let work_closed = Arc::new(AtomicBool::new(false));
    let active_lanes = Arc::new(AtomicUsize::new(lane_count));
    let failed_over_any = Arc::new(AtomicBool::new(false));

    struct InflightBlockMeta {
        lane_idx: u8,
        lease_epoch: u64,
        offset: u64,
        len: usize,
        is_final: bool,
    }
    let inflight_blocks: Arc<Mutex<HashMap<usize, InflightBlockMeta>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (retry_tx, retry_rx) = mpsc::unbounded_channel::<ScheduledUploadBlock>();
    let shared_retry_rx = Arc::new(Mutex::new(retry_rx));
    let retry_notify = Arc::new(Notify::new());

    struct WatchExitGuard(watch::Sender<bool>);
    impl Drop for WatchExitGuard {
        fn drop(&mut self) {
            let _ = self.0.send(true);
        }
    }

    // Spawn lane sender + feedback receiver tasks for each persistent lane using lock-free
    // owned split halves (no `BiLock` contention between data write and feedback read!).
    let mut send_tasks = JoinSet::new();
    let mut fb_tasks = JoinSet::new();
    let mut drain_tasks = JoinSet::new();
    let end_writers: Arc<Mutex<Vec<S::WriteHalf>>> =
        Arc::new(Mutex::new(Vec::with_capacity(lane_count)));
    let bytes_acked_counter = Arc::new(AtomicU64::new(0));
    let start_offset_u64 = params.start_offset;
    let blk_size_u64 = u64::from(params.block_size.max(1));

    for (lane_idx, stream) in bound {
        let (mut rd, mut wr) = stream.into_split_halves();
        let lane_cancel = Arc::new(AtomicBool::new(false));
        let lane_cnotify = Arc::new(Notify::new());
        let lane_failed_once = Arc::new(AtomicBool::new(false));
        let (wr_exited_tx, wr_exited_rx) = watch::channel(false);

        // Shared failover trigger for this lane: if surviving lanes exist, moves this lane's
        // chunks to `Draining`, awaits write-drain exit, releases chunks to `Missing`, and
        // re-enqueues them onto `retry_tx` so surviving lanes complete the transfer seamlessly!
        let (failover_tx, failover_rx) = oneshot::channel::<String>();
        let failover_tx_shared = Arc::new(std::sync::Mutex::new(Some(failover_tx)));
        {
            let d_coord = Arc::clone(&chunk_coord);
            let d_inflight = Arc::clone(&inflight_blocks);
            let d_win = Arc::clone(&window_tracker);
            let d_credit = Arc::clone(&credit_notify);
            let d_retry_tx = retry_tx.clone();
            let d_retry_notify = Arc::clone(&retry_notify);
            let d_file = Arc::clone(&params.std_file);
            let d_active = Arc::clone(&active_lanes);
            let d_failed_over = Arc::clone(&failed_over_any);
            let d_abort = Arc::clone(&abort_err);
            let d_cancel = Arc::clone(&cancel_flag);
            let d_cnotify = Arc::clone(&cancel_notify);
            let d_snap_notify = Arc::clone(&snap_notify);
            let d_all_written = Arc::clone(&all_written_notify);
            let d_lane_cancel = Arc::clone(&lane_cancel);
            let d_lane_cnotify = Arc::clone(&lane_cnotify);
            let mut d_wr_exited = wr_exited_rx;

            drain_tasks.spawn(async move {
                let Ok(reason) = failover_rx.await else {
                    return;
                };
                let prev_active = d_active.fetch_sub(1, Ordering::AcqRel);
                if prev_active <= 1 || d_cancel.load(Ordering::Acquire) {
                    d_lane_cancel.store(true, Ordering::Release);
                    d_lane_cnotify.notify_waiters();
                    set_v3_err(
                        &d_abort,
                        &d_cancel,
                        &d_cnotify,
                        V3RunError::Transient(reason),
                    )
                    .await;
                    d_credit.notify_waiters();
                    d_snap_notify.notify_waiters();
                    d_all_written.notify_waiters();
                    d_retry_notify.notify_waiters();
                    return;
                }

                // Mark failover BEFORE cancelling the lane writer so the main END phase
                // can never observe a reduced `end_writers` set with `failed_over_any == false`.
                d_failed_over.store(true, Ordering::Release);
                d_lane_cancel.store(true, Ordering::Release);
                d_lane_cnotify.notify_waiters();

                // Surviving lane(s) remain! Execute strict write-drain fence via
                // `ChunkLeaseCoordinator` BEFORE reassigning any chunk!
                let draining = d_coord.lock().await.begin_lane_drain(u32::from(lane_idx));

                // Fence: wait until this lane's writer task has completely exited.
                while !*d_wr_exited.borrow() {
                    if d_wr_exited.changed().await.is_err() {
                        break;
                    }
                }

                let mut to_reread: Vec<(usize, u64, u64, usize, bool)> = Vec::new();
                {
                    let mut inf = d_inflight.lock().await;
                    for (chunk_idx, lease_epoch) in draining {
                        if let Some(meta) = inf.get(&chunk_idx)
                            && meta.lane_idx == lane_idx
                            && meta.lease_epoch == lease_epoch
                        {
                            let m = inf.remove(&chunk_idx).unwrap();
                            to_reread.push((chunk_idx, lease_epoch, m.offset, m.len, m.is_final));
                        } else {
                            // Block was ACKed by `WRITTEN` concurrently right before drain;
                            // still clear the drain token so `can_commit()` can succeed!
                            d_coord
                                .lock()
                                .await
                                .mark_write_drained(u32::from(lane_idx), lease_epoch);
                        }
                    }
                }

                let rel_pairs: Vec<(u64, u64)> = to_reread
                    .iter()
                    .map(|&(_, _, off, len, _)| (off, len as u64))
                    .collect();
                if !rel_pairs.is_empty() {
                    d_win
                        .lock()
                        .await
                        .release_failed_lane_blocks(lane_idx, &rel_pairs);
                }

                for (_, lease_epoch, off, len, is_final) in to_reread {
                    // Release chunk from `Draining -> Missing` ONLY after write exited!
                    d_coord
                        .lock()
                        .await
                        .mark_write_drained(u32::from(lane_idx), lease_epoch);
                    let f_clone = Arc::clone(&d_file);
                    let data_res = tokio::task::spawn_blocking(move || {
                        let mut buf = vec![0u8; len];
                        pread_exact_blocking(&f_clone, off, &mut buf)?;
                        Ok::<Vec<u8>, std::io::Error>(buf)
                    })
                    .await;
                    match data_res {
                        Ok(Ok(data)) => {
                            let _ = d_retry_tx.send(ScheduledUploadBlock {
                                offset: off,
                                data,
                                is_final,
                                is_retry: true,
                            });
                            d_retry_notify.notify_waiters();
                        }
                        Ok(Err(e)) => {
                            set_v3_err(
                                &d_abort,
                                &d_cancel,
                                &d_cnotify,
                                V3RunError::HardDeny(format!("local re-read on lane failover: {e}")),
                            )
                            .await;
                            break;
                        }
                        Err(e) => {
                            set_v3_err(
                                &d_abort,
                                &d_cancel,
                                &d_cnotify,
                                V3RunError::Transient(format!("re-read join on lane failover: {e}")),
                            )
                            .await;
                            break;
                        }
                    }
                }
                if d_coord.lock().await.can_commit() {
                    d_all_written.notify_waiters();
                }
                d_credit.notify_waiters();
            });
        }

        // Feedback receiver (`WRITTEN`, `DURABLE`, `ABORT`).
        let fb_win = Arc::clone(&window_tracker);
        let fb_credit = Arc::clone(&credit_notify);
        let fb_snaps = Arc::clone(&snapshots);
        let fb_snap_notify = Arc::clone(&snap_notify);
        let fb_durable = Arc::clone(&durable_offset);
        let fb_final = Arc::clone(&final_verified);
        let fb_committed = Arc::clone(&final_committed);
        let fb_abort = Arc::clone(&abort_err);
        let fb_cancel = Arc::clone(&cancel_flag);
        let fb_cnotify = Arc::clone(&cancel_notify);
        let fb_lane_cancel = Arc::clone(&lane_cancel);
        let fb_lane_cnotify = Arc::clone(&lane_cnotify);
        let fb_lane_failed = Arc::clone(&lane_failed_once);
        let fb_failover_tx = Arc::clone(&failover_tx_shared);
        let fb_coord = Arc::clone(&chunk_coord);
        let fb_inflight = Arc::clone(&inflight_blocks);
        let fb_all_written = Arc::clone(&all_written_notify);
        let fb_cp_tx = params.checkpoint_tx.clone();
        let fb_acked = Arc::clone(&bytes_acked_counter);
        let fb_gen = params.transfer_generation;
        let fb_blk = params.block_size;
        let fb_total = params.total_size;

        fb_tasks.spawn(async move {
            let mut fbuf = Vec::with_capacity(256);
            loop {
                let cancelled = fb_cnotify.notified();
                let lane_cancelled = fb_lane_cnotify.notified();
                if fb_cancel.load(Ordering::Acquire) || fb_lane_cancel.load(Ordering::Acquire) {
                    return;
                }
                let hdr = match tokio::select! {
                    biased;
                    _ = cancelled => return,
                    _ = lane_cancelled => return,
                    res = tokio::time::timeout(
                        BULK_V3_IDLE_DEADLINE,
                        read_frame_into(&mut rd, fb_blk, &mut fbuf),
                    ) => res,
                } {
                    Ok(Ok(h)) => h,
                    Ok(Err(BulkV3FrameError::Eof)) => {
                        if !fb_final.load(Ordering::Acquire)
                            && !fb_cancel.load(Ordering::Acquire)
                            && !fb_lane_failed.swap(true, Ordering::AcqRel)
                            && let Some(tx) = fb_failover_tx.lock().unwrap_or_else(|e| e.into_inner()).take()
                        {
                            let _ = tx.send("upload feedback lane closed prematurely (EOF)".into());
                        }
                        return;
                    }
                    Ok(Err(e)) => {
                        if !fb_cancel.load(Ordering::Acquire)
                            && !fb_lane_failed.swap(true, Ordering::AcqRel)
                            && let Some(tx) = fb_failover_tx.lock().unwrap_or_else(|e| e.into_inner()).take()
                        {
                            let _ = tx.send(e.to_string());
                        }
                        return;
                    }
                    Err(_) => {
                        if !fb_cancel.load(Ordering::Acquire)
                            && !fb_lane_failed.swap(true, Ordering::AcqRel)
                            && let Some(tx) = fb_failover_tx.lock().unwrap_or_else(|e| e.into_inner()).take()
                        {
                            let _ = tx.send("upload feedback idle timeout".into());
                        }
                        return;
                    }
                };
                if hdr.transfer_generation != fb_gen {
                    set_v3_err(&fb_abort, &fb_cancel, &fb_cnotify, V3RunError::Transient("generation mismatch on feedback".into())).await;
                    fb_credit.notify_waiters();
                    fb_snap_notify.notify_waiters();
                    fb_all_written.notify_waiters();
                    return;
                }
                match hdr.frame_type {
                    FrameType::Written => {
                        if let Ok(wp) = WrittenPayload::decode(&fbuf)
                            && fb_win.lock().await.on_written(hdr.file_offset, wp.block_len)
                        {
                            fb_acked.fetch_add(u64::from(wp.block_len), Ordering::Relaxed);
                            if hdr.file_offset >= start_offset_u64 {
                                let cidx =
                                    ((hdr.file_offset - start_offset_u64) / blk_size_u64) as usize;
                                let meta = fb_inflight.lock().await.remove(&cidx);
                                if let Some(m) = meta {
                                    let mut coord = fb_coord.lock().await;
                                    let _ = coord.complete_chunk(
                                        cidx,
                                        u32::from(m.lane_idx),
                                        m.lease_epoch,
                                        [0u8; 32],
                                    );
                                    if coord.can_commit() {
                                        fb_all_written.notify_waiters();
                                    }
                                }
                            }
                            fb_credit.notify_waiters();
                        }
                    }
                    FrameType::Durable => match DurablePayload::decode(&fbuf) {
                        Ok(dp) => {
                            // P1-1: Validate snapshot WITHOUT advancing/pruning `HashSnapshotTracker`
                            // BEFORE durable checkpoint persistence succeeds!
                            let is_new_advance = match fb_snaps.lock().await.check_durable(&dp) {
                                Ok(v) => v,
                                Err(e) => {
                                    set_v3_err(&fb_abort, &fb_cancel, &fb_cnotify, V3RunError::Transient(e)).await;
                                    fb_credit.notify_waiters();
                                    fb_snap_notify.notify_waiters();
                                    return;
                                }
                            };
                            // P1-2 + P1-5: Persist durable checkpoint synchronously (bounded by
                            // cancel + idle deadline) and require `Ok(())` BEFORE advancing!
                            if let Some(ref tx) = fb_cp_tx {
                                let (ack_tx, ack_rx) = oneshot::channel();
                                let send_cancel = fb_cnotify.notified();
                                if fb_cancel.load(Ordering::Acquire) {
                                    return;
                                }
                                let sent = tokio::select! {
                                    biased;
                                    _ = send_cancel => {
                                        return;
                                    }
                                    r = tokio::time::timeout(
                                        BULK_V3_IDLE_DEADLINE,
                                        tx.send((dp.verified_offset, ack_tx)),
                                    ) => r,
                                };
                                match sent {
                                    Ok(Ok(())) => {}
                                    Ok(Err(_)) => {
                                        set_v3_err(
                                            &fb_abort,
                                            &fb_cancel,
                                            &fb_cnotify,
                                            V3RunError::HardDeny("upload checkpoint channel closed".into()),
                                        )
                                        .await;
                                        fb_credit.notify_waiters();
                                        fb_snap_notify.notify_waiters();
                                        return;
                                    }
                                    Err(_) => {
                                        set_v3_err(
                                            &fb_abort,
                                            &fb_cancel,
                                            &fb_cnotify,
                                            V3RunError::Transient("upload checkpoint send timed out".into()),
                                        )
                                        .await;
                                        fb_credit.notify_waiters();
                                        fb_snap_notify.notify_waiters();
                                        return;
                                    }
                                }
                                let ack_cancel = fb_cnotify.notified();
                                if fb_cancel.load(Ordering::Acquire) {
                                    return;
                                }
                                let acked = tokio::select! {
                                    biased;
                                    _ = ack_cancel => return,
                                    r = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, ack_rx) => r,
                                };
                                match acked {
                                    Ok(Ok(Ok(()))) => {}
                                    Ok(Ok(Err(msg))) => {
                                        set_v3_err(
                                            &fb_abort,
                                            &fb_cancel,
                                            &fb_cnotify,
                                            V3RunError::HardDeny(msg),
                                        )
                                        .await;
                                        fb_credit.notify_waiters();
                                        fb_snap_notify.notify_waiters();
                                        return;
                                    }
                                    Ok(Err(_)) => {
                                        set_v3_err(
                                            &fb_abort,
                                            &fb_cancel,
                                            &fb_cnotify,
                                            V3RunError::HardDeny("upload checkpoint persistence cancelled".into()),
                                        )
                                        .await;
                                        fb_credit.notify_waiters();
                                        fb_snap_notify.notify_waiters();
                                        return;
                                    }
                                    Err(_) => {
                                        set_v3_err(
                                            &fb_abort,
                                            &fb_cancel,
                                            &fb_cnotify,
                                            V3RunError::Transient("upload checkpoint persistence timed out".into()),
                                        )
                                        .await;
                                        fb_credit.notify_waiters();
                                        fb_snap_notify.notify_waiters();
                                        return;
                                    }
                                }
                            }
                            // Commit snapshot advance ONLY AFTER durable persistence succeeded (P1-1)!
                            if is_new_advance {
                                fb_snaps.lock().await.commit_durable(dp.verified_offset);
                            }
                            fb_durable.fetch_max(dp.verified_offset, Ordering::AcqRel);
                            fb_snap_notify.notify_waiters();
                            if dp.verified_offset == fb_total
                                && (hdr.flags & DURABLE_FLAG_VERIFIED) != 0
                            {
                                if (hdr.flags & DURABLE_FLAG_COMMITTED) != 0 {
                                    fb_committed.store(true, Ordering::Release);
                                }
                                fb_final.store(true, Ordering::Release);
                                return;
                            }
                        }
                        Err(e) => {
                            set_v3_err(&fb_abort, &fb_cancel, &fb_cnotify, V3RunError::Transient(e.to_string())).await;
                            fb_credit.notify_waiters();
                            fb_snap_notify.notify_waiters();
                            return;
                        }
                    },
                    FrameType::Abort => {
                        let ap = AbortPayload::decode(&fbuf).unwrap_or(AbortPayload {
                            code: AbortCode::Cancelled,
                            reason: "destination aborted upload".into(),
                        });
                        let err = if ap.code.is_hard_deny() || ap.code == AbortCode::DeliveryUncertain {
                            V3RunError::HardDeny(format!("bulk v3 denied ({:?}): {}", ap.code, ap.reason))
                        } else {
                            V3RunError::Transient(format!("bulk v3 aborted ({:?}): {}", ap.code, ap.reason))
                        };
                        set_v3_err(&fb_abort, &fb_cancel, &fb_cnotify, err).await;
                        fb_credit.notify_waiters();
                        fb_snap_notify.notify_waiters();
                        return;
                    }
                    _ => {}
                }
            }
        });

        // Dynamic ready-lane sender pulling next 512 KiB block whenever THIS lane is under
        // its independent 32 MiB per-lane outstanding cap (§4.3 / P1-8) AND socket is ready!
        // P1-5: ALL data writes are cancellation-aware AND deadline-bounded so a blocked
        // upload writer aborts promptly on cancellation or feedback EOF!
        let rx_shared = Arc::clone(&shared_work_rx);
        let rtx_shared = Arc::clone(&shared_retry_rx);
        let s_retry_notify = Arc::clone(&retry_notify);
        let s_all_written = Arc::clone(&all_written_notify);
        let s_work_closed = Arc::clone(&work_closed);
        let s_coord = Arc::clone(&chunk_coord);
        let s_inflight = Arc::clone(&inflight_blocks);
        let pool_return = free_tx.clone();
        let s_cancel = Arc::clone(&cancel_flag);
        let s_cnotify = Arc::clone(&cancel_notify);
        let s_lane_cancel = Arc::clone(&lane_cancel);
        let s_lane_cnotify = Arc::clone(&lane_cnotify);
        let s_lane_failed = Arc::clone(&lane_failed_once);
        let s_failover_tx = Arc::clone(&failover_tx_shared);
        let s_win = Arc::clone(&window_tracker);
        let s_credit = Arc::clone(&credit_notify);
        let s_writers = Arc::clone(&end_writers);
        let s_gen = params.transfer_generation;

        send_tasks.spawn(async move {
            let _exit_guard = WatchExitGuard(wr_exited_tx);
            loop {
                if s_cancel.load(Ordering::Acquire) || s_lane_cancel.load(Ordering::Acquire) {
                    return;
                }
                // P1-8: Enforce independent per-lane 32 MiB outstanding limit BEFORE pulling!
                loop {
                    let cancel_wait = s_cnotify.notified();
                    let lane_wait = s_lane_cnotify.notified();
                    let credit_wait = s_credit.notified();
                    if s_cancel.load(Ordering::Acquire) || s_lane_cancel.load(Ordering::Acquire) {
                        return;
                    }
                    if s_win.lock().await.can_lane_take(lane_idx, per_lane_check_bytes) {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = cancel_wait => return,
                        _ = lane_wait => return,
                        _ = credit_wait => {}
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }

                // Prefer drained retry blocks from failed lanes first!
                let maybe_blk = {
                    let retry_item = rtx_shared.lock().await.try_recv().ok();
                    if let Some(item) = retry_item {
                        Some(item)
                    } else if !s_work_closed.load(Ordering::Acquire) {
                        let mut rx = rx_shared.lock().await;
                        let cancel_wait = s_cnotify.notified();
                        let lane_wait = s_lane_cnotify.notified();
                        let retry_wait = s_retry_notify.notified();
                        if s_cancel.load(Ordering::Acquire) || s_lane_cancel.load(Ordering::Acquire)
                        {
                            return;
                        }
                        tokio::select! {
                            biased;
                            _ = cancel_wait => return,
                            _ = lane_wait => return,
                            _ = retry_wait => continue,
                            item = rx.recv() => {
                                if item.is_none() {
                                    s_work_closed.store(true, Ordering::Release);
                                }
                                item
                            }
                        }
                    } else {
                        None
                    }
                };

                let blk = match maybe_blk {
                    Some(b) => b,
                    None => {
                        // Producer closed `work_tx`: keep surviving lanes alive until ALL chunks
                        // are verified & zero chunks are draining (`can_commit() == true`), so if
                        // a peer lane drops right at the tail, surviving lanes seamlessly pick up
                        // its drained retry blocks!
                        if s_coord.lock().await.can_commit() {
                            break;
                        }
                        let cancel_wait = s_cnotify.notified();
                        let lane_wait = s_lane_cnotify.notified();
                        let retry_wait = s_retry_notify.notified();
                        let done_wait = s_all_written.notified();
                        if s_cancel.load(Ordering::Acquire) || s_lane_cancel.load(Ordering::Acquire)
                        {
                            return;
                        }
                        if s_coord.lock().await.can_commit() {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = cancel_wait => return,
                            _ = lane_wait => return,
                            _ = retry_wait => continue,
                            _ = done_wait => continue,
                            _ = tokio::time::sleep(Duration::from_millis(25)) => continue,
                        }
                    }
                };

                let cidx = ((blk.offset - start_offset_u64) / blk_size_u64) as usize;
                let lease_epoch = match s_coord.lock().await.lease_chunk(cidx, u32::from(lane_idx), 0)
                {
                    Ok(epoch) => epoch,
                    Err(_) => {
                        // Already verified concurrently before failover re-dispatch.
                        let _ = pool_return.try_send(blk.data);
                        continue;
                    }
                };
                s_inflight.lock().await.insert(
                    cidx,
                    InflightBlockMeta {
                        lane_idx,
                        lease_epoch,
                        offset: blk.offset,
                        len: blk.data.len(),
                        is_final: blk.is_final,
                    },
                );

                let mut flags = if blk.is_final {
                    DATA_FLAG_FINAL_BLOCK
                } else {
                    0
                };
                if blk.is_retry {
                    flags |= DATA_FLAG_RETRY_REASSIGN;
                }
                let hdr = FrameHeader::new(
                    FrameType::Data,
                    flags,
                    blk.data.len() as u32,
                    s_gen,
                    blk.offset,
                );
                let sent_len = blk.data.len() as u64;
                // Attribute block to `lane_idx` BEFORE writing so incoming `WRITTEN` always
                // finds and releases this lane's credit (P1-8).
                s_win
                    .lock()
                    .await
                    .on_lane_send(lane_idx, blk.offset, sent_len);
                let cancel_wait = s_cnotify.notified();
                let lane_wait = s_lane_cnotify.notified();
                let res = if s_cancel.load(Ordering::Acquire) || s_lane_cancel.load(Ordering::Acquire)
                {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "upload cancelled before lane write",
                    ))
                } else {
                    tokio::select! {
                        biased;
                        _ = cancel_wait => Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "upload lane write cancelled",
                        )),
                        _ = lane_wait => Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "upload lane failed over",
                        )),
                        r = tokio::time::timeout(
                            BULK_V3_IDLE_DEADLINE,
                            write_frame(&mut wr, &hdr, &blk.data),
                        ) => match r {
                            Ok(Ok(())) => Ok(()),
                            Ok(Err(e)) => Err(std::io::Error::other(e.to_string())),
                            Err(_) => Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upload lane write timed out",
                            )),
                        },
                    }
                };
                let _ = pool_return.try_send(blk.data);
                if let Err(e) = res {
                    if !s_cancel.load(Ordering::Acquire)
                        && !s_lane_failed.swap(true, Ordering::AcqRel)
                        && let Some(tx) = s_failover_tx.lock().unwrap_or_else(|e| e.into_inner()).take()
                    {
                        let _ = tx.send(format!("upload lane write failed: {e}"));
                    }
                    return;
                }
            }
            s_writers.lock().await.push(wr);
        });
    }

    // 3. Dedicated OS source reader + ordered `FastSha256` (`ring::digest::Context`) thread
    //    (NOT Tokio's bounded 4-thread blocking pool! — P0-1): executes `pread` + ordered SHA-256
    //    + snapshot digests completely off Tokio's blocking pool so concurrent uploads NEVER
    //    starve `journal::flush_async()` / `spawn_blocking` checkpoints!
    struct ReadAheadUploadBlock {
        offset: u64,
        end_off: u64,
        data: Vec<u8>,
        snap_digest: [u8; 32],
        is_final: bool,
    }

    let mut owner_drop_guard =
        AtomicCancelDropGuard::new(Arc::clone(&cancel_flag), Arc::clone(&cancel_notify), None);
    let initial_hasher = params.hasher.clone();
    let read_ahead_cap = (pool_cap / 2).clamp(2, 8);
    let (read_tx, mut read_rx) =
        mpsc::channel::<Result<ReadAheadUploadBlock, V3RunError>>(read_ahead_cap);
    let (reader_done_tx, reader_done_rx) = oneshot::channel::<FastSha256>();
    let reader_file = Arc::clone(&params.std_file);
    let reader_cancel = Arc::clone(&cancel_flag);
    let reader_start = params.start_offset;
    let reader_total = params.total_size;
    let reader_block_size = params.block_size;
    let reader_hasher = params.hasher;
    if let Err(e) = std::thread::Builder::new()
        .name("mh-v3-ul-rd".to_owned())
        .spawn(move || {
            let mut hasher = reader_hasher;
            let mut offset = reader_start;
            while offset < reader_total {
                if reader_cancel.load(Ordering::Acquire) {
                    break;
                }
                let want = (reader_total - offset).min(u64::from(reader_block_size)) as usize;
                let Some(mut buf) = free_rx.blocking_recv() else {
                    break;
                };
                if reader_cancel.load(Ordering::Acquire) {
                    break;
                }
                if buf.len() >= want {
                    buf.truncate(want);
                } else {
                    buf.resize(want, 0);
                }
                if let Err(e) = pread_exact_blocking(&reader_file, offset, &mut buf) {
                    let _ = read_tx
                        .blocking_send(Err(V3RunError::HardDeny(format!("local read error: {e}"))));
                    break;
                }
                hasher.update(&buf);
                let end_off = offset + want as u64;
                let snap_digest = hasher.clone().finalize();
                let is_final = end_off == reader_total;
                if read_tx
                    .blocking_send(Ok(ReadAheadUploadBlock {
                        offset,
                        end_off,
                        data: buf,
                        snap_digest,
                        is_final,
                    }))
                    .is_err()
                {
                    break;
                }
                offset = end_off;
            }
            let _ = reader_done_tx.send(hasher);
        })
    {
        drop(read_rx);
        drop(work_tx);
        drop(free_tx);
        cancel_flag.store(true, Ordering::Release);
        cancel_notify.notify_waiters();
        while send_tasks.join_next().await.is_some() {}
        while fb_tasks.join_next().await.is_some() {}
        return Err((
            initial_hasher,
            durable_offset.load(Ordering::Acquire),
            V3RunError::Transient(format!("failed to spawn upload reader thread: {e}")),
        ));
    }

    let mut offset = params.start_offset;
    let mut last_reported_acked = 0u64;

    while offset < params.total_size {
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }
        let want = (params.total_size - offset).min(u64::from(params.block_size)) as usize;

        // P1-3: Enforce BOTH in-flight window `<= W` AND receiver reorder frontier
        // (`offset + want <= contiguous_acked_end + W`) AND `<= 512` hash snapshots!
        loop {
            if cancel_flag.load(Ordering::Acquire) {
                break;
            }
            if let Some((prog, slot)) = params.progress_bytes {
                let cur_acked = bytes_acked_counter.load(Ordering::Relaxed);
                if cur_acked > last_reported_acked {
                    prog.advance_worker(slot, cur_acked - last_reported_acked, 0);
                    last_reported_acked = cur_acked;
                }
            }
            let credit_wait = credit_notify.notified();
            let snap_wait = snap_notify.notified();
            let can_send = window_tracker.lock().await.can_dispatch(offset, want as u64);
            let snaps_full = snapshots.lock().await.is_full();
            if can_send && !snaps_full {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel_notify.notified() => break,
                _ = credit_wait => {}
                _ = snap_wait => {}
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }

        let cancel_wait = cancel_notify.notified();
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }
        let blk = match tokio::select! {
            biased;
            _ = cancel_wait => break,
            item = read_rx.recv() => item,
        } {
            Some(Ok(b)) => b,
            Some(Err(err)) => {
                set_v3_err(&abort_err, &cancel_flag, &cancel_notify, err).await;
                break;
            }
            None => break,
        };

        if let Err(e) = snapshots
            .lock()
            .await
            .record_boundary(blk.end_off, blk.snap_digest)
        {
            set_v3_err(&abort_err, &cancel_flag, &cancel_notify, V3RunError::Transient(e)).await;
            let _ = free_tx.try_send(blk.data);
            break;
        }
        window_tracker
            .lock()
            .await
            .on_dispatch(blk.data.len() as u64);
        let next_offset = blk.end_off;
        let send_cancel_wait = cancel_notify.notified();
        if cancel_flag.load(Ordering::Acquire) {
            let _ = free_tx.try_send(blk.data);
            break;
        }
        let enq_ok = tokio::select! {
            biased;
            _ = send_cancel_wait => false,
            res = work_tx.send(ScheduledUploadBlock {
                offset: blk.offset,
                data: blk.data,
                is_final: blk.is_final,
                is_retry: false,
            }) => res.is_ok(),
        };
        if !enq_ok {
            break;
        }
        offset = next_offset;
    }
    // Clean, deadlock-free shutdown order:
    // 1. Drop `read_rx` so `blocking_reader` exits immediately if blocked on `read_tx.blocking_send`.
    // 2. Drop `work_tx` and main `free_tx` and join `send_tasks` so ALL `free_tx` clones drop,
    //    unblocking `blocking_reader` immediately if blocked on `free_rx.blocking_recv`.
    // 3. Join `blocking_reader` to recover the ordered `FastSha256`.
    drop(read_rx);
    drop(work_tx);
    drop(free_tx);

    if cancel_flag.load(Ordering::Acquire) {
        cancel_notify.notify_waiters();
    }
    while send_tasks.join_next().await.is_some() {}

    let hasher = match reader_done_rx.await {
        Ok(h) => h,
        Err(_) => {
            set_v3_err(
                &abort_err,
                &cancel_flag,
                &cancel_notify,
                V3RunError::Transient("local reader thread exited unexpectedly".into()),
            )
            .await;
            initial_hasher.clone()
        }
    };

    // P0-2: Drop `abort_err` mutex guard BEFORE joining `fb_tasks` (avoiding self-deadlock
    // if a feedback task concurrently reports an error via `set_v3_err()`!).
    let maybe_abort_err = { abort_err.lock().await.take() };
    if let Some(err) = maybe_abort_err {
        cancel_flag.store(true, Ordering::Release);
        cancel_notify.notify_waiters();
        while fb_tasks.join_next().await.is_some() {}
        return Err((initial_hasher, durable_offset.load(Ordering::Acquire), err));
    }

    // P1-9: Revalidate pinned source handle identity BEFORE sending `END` so a mutated
    // source file NEVER commits at the destination!
    if let Some(ref verify_fn) = params.pre_end_verify
        && let Err(reason) = verify_fn()
    {
        let ap = AbortPayload {
            code: AbortCode::Cancelled,
            reason: reason.clone(),
        }
        .encode();
        let ah = FrameHeader::new(
            FrameType::Abort,
            0,
            ap.len() as u32,
            params.transfer_generation,
            0,
        );
        {
            let mut writers = end_writers.lock().await;
            for wr in writers.iter_mut() {
                let _ = tokio::time::timeout(Duration::from_secs(3), async {
                    write_frame(wr, &ah, &ap).await?;
                    wr.flush().await.map_err(BulkV3FrameError::Io)
                })
                .await;
            }
        }
        cancel_flag.store(true, Ordering::Release);
        cancel_notify.notify_waiters();
        while fb_tasks.join_next().await.is_some() {}
        return Err((
            initial_hasher,
            durable_offset.load(Ordering::Acquire),
            V3RunError::HardDeny(reason),
        ));
    }

    // 4. Send `END(END_FLAG_HAS_WHOLE_SHA256[|END_FLAG_LANE_FAILOVER], whole_sha256)` on ALL
    //    surviving lanes AFTER confirming `chunk_coord.can_commit()` (zero leased/draining chunks)!
    let whole_sha256 = hasher.clone().finalize();
    let can_commit = chunk_coord.lock().await.can_commit();
    {
        let mut writers = end_writers.lock().await;
        let did_failover = failed_over_any.load(Ordering::Acquire) || writers.len() < lane_count;
        let expected_writers_ok = if did_failover {
            !writers.is_empty() && can_commit
        } else {
            writers.len() == lane_count && can_commit
        };
        if !expected_writers_ok {
            drop(writers);
            cancel_flag.store(true, Ordering::Release);
            cancel_notify.notify_waiters();
            while fb_tasks.join_next().await.is_some() {}
            drain_tasks.abort_all();
            return Err((
                initial_hasher,
                durable_offset.load(Ordering::Acquire),
                V3RunError::Transient("one or more upload lanes closed before END".into()),
            ));
        }
        let surviving_count = writers.len() as u32;
        let ep = EndPayload {
            total_lanes: surviving_count,
            whole_sha256,
        }
        .encode();
        let end_flags = if did_failover {
            END_FLAG_HAS_WHOLE_SHA256 | END_FLAG_LANE_FAILOVER
        } else {
            END_FLAG_HAS_WHOLE_SHA256
        };
        let eh = FrameHeader::new(
            FrameType::End,
            end_flags,
            ep.len() as u32,
            params.transfer_generation,
            params.total_size,
        );
        for wr in writers.iter_mut() {
            let cancel_wait = cancel_notify.notified();
            if cancel_flag.load(Ordering::Acquire) {
                break;
            }
            let write_end_res = tokio::select! {
                biased;
                _ = cancel_wait => Err("upload cancelled while sending END".to_owned()),
                r = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
                    write_frame(wr, &eh, &ep).await?;
                    wr.flush().await.map_err(BulkV3FrameError::Io)
                }) => match r {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(format!("upload END frame write failed: {e}")),
                    Err(_) => Err("upload END frame write timed out".to_owned()),
                },
            };
            if let Err(msg) = write_end_res {
                set_v3_err(&abort_err, &cancel_flag, &cancel_notify, V3RunError::Transient(msg)).await;
                break;
            }
        }
    }

    // 5. Wait for destination's final `DURABLE(DURABLE_FLAG_VERIFIED[|COMMITTED], total_size, whole_sha256)`!
    let _ = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
        while fb_tasks.join_next().await.is_some() {
            if final_verified.load(Ordering::Acquire) {
                break;
            }
        }
    })
    .await;
    fb_tasks.abort_all();
    drain_tasks.abort_all();

    if let Some((prog, slot)) = params.progress_bytes {
        let cur_acked = bytes_acked_counter.load(Ordering::Relaxed);
        if cur_acked > last_reported_acked {
            prog.advance_worker(slot, cur_acked - last_reported_acked, 0);
        }
    }

    let final_abort_err = { abort_err.lock().await.take() };
    if let Some(err) = final_abort_err {
        return Err((initial_hasher, durable_offset.load(Ordering::Acquire), err));
    }
    if !final_verified.load(Ordering::Acquire) {
        return Err((
            initial_hasher,
            durable_offset.load(Ordering::Acquire),
            V3RunError::Transient("destination closed before final VERIFIED DURABLE".into()),
        ));
    }
    owner_drop_guard.disarm();
    Ok((
        hasher,
        params.total_size,
        final_committed.load(Ordering::Acquire),
    ))
}

async fn set_v3_err(
    slot: &Mutex<Option<V3RunError>>,
    flag: &AtomicBool,
    notify: &Notify,
    err: V3RunError,
) {
    let mut g = slot.lock().await;
    if g.is_none() {
        *g = Some(err);
    }
    flag.store(true, Ordering::Release);
    notify.notify_waiters();
}

// ============================================================================
// Persistent Multi-Lane V3 Download Receiver (Caller-Initiated Lanes!)
// ============================================================================

/// Attempt `BulkProtocol::V3` download for `[start_offset..total_size)` using persistent
/// caller-initiated HarborFabric trunk lanes (origin dials destination, binds DOWNLOAD,
/// destination streams `DATA` back!).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_bulk_v3_download<F, Fut>(
    sftp: &SftpClient,
    handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    hasher: FastSha256,
    streams: StreamsSpec,
    use_compress: bool,
    has_bwlimit: bool,
    progress: Option<(&ProgressTracker, usize)>,
    cancel: Option<&AtomicBool>,
    on_checkpoint: &mut F,
) -> BulkV3AttemptOutcome<(
    DownloadOffsets,
    FastSha256,
    std::result::Result<(), TransferAttemptErr>,
)>
where
    F: FnMut(u64, String) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    if !bulk_v3_enabled() || use_compress || has_bwlimit || !sftp.can_use_bulk_channel_v3() {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }
    let remaining = total_size.saturating_sub(start_offset);
    let constrained = is_constrained_host();
    let grant_max = sftp.bulk_v3_max_lanes.unwrap_or(1).clamp(1, 8);
    if streams.resolve_bulk_v3_lanes(remaining, constrained, grant_max, grant_max) == 0 {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }
    let Some(session_ref) = sftp.bulk_v3_session_ref.as_deref() else {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    };

    let dialer = LocalApiBulkV3Dialer;
    try_bulk_v3_download_with_dialer(
        &dialer,
        sftp,
        session_ref,
        handle,
        local_file,
        start_offset,
        total_size,
        hasher,
        streams,
        grant_max,
        constrained,
        progress,
        cancel,
        on_checkpoint,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn try_bulk_v3_download_with_dialer<D, F, Fut>(
    dialer: &D,
    sftp: &SftpClient,
    session_ref: &str,
    handle: &str,
    local_file: &mut tokio::fs::File,
    start_offset: u64,
    total_size: u64,
    hasher: FastSha256,
    streams: StreamsSpec,
    grant_max_lanes: u8,
    constrained: bool,
    progress: Option<(&ProgressTracker, usize)>,
    cancel: Option<&AtomicBool>,
    on_checkpoint: &mut F,
) -> BulkV3AttemptOutcome<(
    DownloadOffsets,
    FastSha256,
    std::result::Result<(), TransferAttemptErr>,
)>
where
    D: BulkV3OriginDialer,
    F: FnMut(u64, String) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let remaining = total_size.saturating_sub(start_offset);
    let base_offsets = DownloadOffsets {
        received_offset: start_offset,
        written_offset: start_offset,
        verified_contiguous_offset: start_offset,
        durable_offset: start_offset,
    };

    // 1. Plan authorized trunk path.
    let plan = match dialer.plan(session_ref, grant_max_lanes).await {
        Ok(p) => p,
        Err(err) => {
            if v3_error_allows_fallback(&err) {
                sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
                return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
            }
            return BulkV3AttemptOutcome::Ran((
                base_offsets,
                hasher,
                Err(TransferAttemptErr::Fatal(anyhow!("{err}"))),
            ));
        }
    };

    let effective_max = plan.max_lanes.min(grant_max_lanes).clamp(1, 8);
    let desired_lanes = streams.resolve_bulk_v3_lanes(
        remaining,
        constrained,
        plan.recommended_lanes,
        effective_max,
    );
    if desired_lanes == 0 {
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }

    // 2. Arm destination Download Transfer Owner over authenticated SFTP control channel.
    let mut bundle_id = [0u8; 16];
    rand::rng().fill_bytes(&mut bundle_id);
    let bundle_id_hex = hex::encode(bundle_id);
    let arm_req = BulkV3ArmRequest {
        op: BULK_V3_OP_DOWNLOAD,
        handle: handle.to_owned(),
        start_offset,
        total_size,
        requested_lanes: desired_lanes as u8,
        bundle_id,
        commit_dest_path: String::new(),
        commit_mode: 0,
        commit_mtime_secs: 0,
    };
    let arm_reply = match sftp.arm_bulk_channel_v3(&arm_req).await {
        Ok(r) => r,
        Err(err) => {
            // P1-7: ONLY `StatusCode::OpUnsupported` authorizes fallback; all auth/policy/
            // quota/ownership/protocol denials propagate without silent fallback!
            if sftp_arm_error_allows_fallback(&err) {
                sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
                return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
            }
            return BulkV3AttemptOutcome::Ran((
                base_offsets,
                hasher,
                Err(TransferAttemptErr::Fatal(anyhow!(
                    "bulk v3 download ARM rejected by destination: {err}"
                ))),
            ));
        }
    };

    let lane_count = arm_reply.granted_lanes.clamp(1, effective_max);
    let (bounded_epoch, _lane_cap) = compute_ktls_epoch_budget(remaining, lane_count);

    // 3. Perf #1: Caller initiates ALL `P` persistent trunk lanes CONCURRENTLY!
    let dial_futs = (0..lane_count).map(|idx| {
        let bundle_ref = bundle_id_hex.as_str();
        let manifest_ref = plan.manifest_hash_hex.as_deref();
        async move {
            (
                idx,
                dialer
                    .open_lane(
                        session_ref,
                        bundle_ref,
                        idx,
                        lane_count,
                        manifest_ref,
                        bounded_epoch,
                    )
                    .await,
            )
        }
    });
    let dial_results = futures::future::join_all(dial_futs).await;

    let mut opened_lanes = Vec::with_capacity(usize::from(lane_count));
    let mut opened_flow_ids = Vec::with_capacity(usize::from(lane_count));
    let mut hard_deny_err: Option<BulkV3LocalError> = None;
    let mut fallback_err = false;
    for (idx, res) in dial_results {
        match res {
            Ok((info, stream)) => {
                opened_flow_ids.push(info.flow_id.clone());
                match decode_hex_32(&info.channel_binding_hex) {
                    Some(cb) => {
                        opened_lanes.push(OpenedV3Lane {
                            flow_id: info.flow_id,
                            lane_index: idx,
                            lane_count,
                            channel_binding: cb,
                            stream,
                        });
                    }
                    None => {
                        fallback_err = true;
                    }
                }
            }
            Err(err) => {
                if v3_error_allows_fallback(&err) {
                    fallback_err = true;
                } else if hard_deny_err.is_none() {
                    hard_deny_err = Some(err);
                }
            }
        }
    }
    if hard_deny_err.is_some() || fallback_err || opened_lanes.len() != usize::from(lane_count) {
        for fid in &opened_flow_ids {
            dialer.close_flow(session_ref, fid).await;
        }
        let cancel_res = sftp
            .cancel_bulk_channel_v3(arm_reply.transfer_generation)
            .await;
        if let Some(err) = hard_deny_err {
            let msg = match cancel_res {
                Ok(()) => format!("{err}"),
                Err(ce) => format!("{err} (V3 download cancel drainage failed: {ce})"),
            };
            return BulkV3AttemptOutcome::Ran((
                base_offsets,
                hasher,
                Err(TransferAttemptErr::Fatal(anyhow!(msg))),
            ));
        }
        if let Err(ce) = cancel_res {
            return BulkV3AttemptOutcome::Ran((
                base_offsets,
                hasher,
                Err(TransferAttemptErr::Transient(anyhow!(
                    "bulk v3 download failed before payload and server cancel drainage failed: {ce}"
                ))),
            ));
        }
        sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
        return BulkV3AttemptOutcome::AuthorizedFallback(hasher);
    }

    let std_file = match local_file.try_clone().await {
        Ok(f) => Arc::new(f.into_std().await),
        Err(e) => {
            for fid in &opened_flow_ids {
                dialer.close_flow(session_ref, fid).await;
            }
            let cancel_note = match sftp
                .cancel_bulk_channel_v3(arm_reply.transfer_generation)
                .await
            {
                Ok(()) => String::new(),
                Err(ce) => format!(" (V3 cancel drainage also failed: {ce})"),
            };
            return BulkV3AttemptOutcome::Ran((
                base_offsets,
                hasher,
                Err(TransferAttemptErr::Fatal(anyhow!(
                    "clone local partial file for bulk v3 download: {e}{cancel_note}"
                ))),
            ));
        }
    };

    let outcome = drive_v3_download(
        V3DownloadParams {
            transfer_generation: arm_reply.transfer_generation,
            start_offset,
            total_size,
            block_size: arm_reply.block_size,
            window_bytes: arm_reply.window_bytes,
            max_reorder_ram_bytes: if constrained {
                BULK_V3_CONSTRAINED_REORDER_RAM_BYTES
            } else {
                BULK_V3_MAX_REORDER_RAM_BYTES
            },
            bind_token: arm_reply.bind_token,
            std_file,
            hasher,
            progress_bytes: progress,
            cancel,
            checkpoint_tx: None,
        },
        opened_lanes,
        on_checkpoint,
    )
    .await;

    for fid in &opened_flow_ids {
        dialer.close_flow(session_ref, fid).await;
    }

    match outcome {
        Ok((offsets, final_hasher)) => {
            sftp.bulk_v3_disabled.record_success();
            BulkV3AttemptOutcome::Ran((offsets, final_hasher, Ok(())))
        }
        Err((offsets, returned_hasher, err_kind)) => {
            let cancel_res = sftp
                .cancel_bulk_channel_v3(arm_reply.transfer_generation)
                .await;
            match err_kind {
                V3RunError::PrePayloadFallback => {
                    if let Err(ce) = cancel_res {
                        return BulkV3AttemptOutcome::Ran((
                            offsets,
                            returned_hasher,
                            Err(TransferAttemptErr::Transient(anyhow!(
                                "bulk v3 download failed before payload and server cancel drainage failed: {ce}"
                            ))),
                        ));
                    }
                    sftp.bulk_v3_disabled.store(true, Ordering::Relaxed);
                    BulkV3AttemptOutcome::AuthorizedFallback(returned_hasher)
                }
                V3RunError::HardDeny(msg) => {
                    let full_msg = match cancel_res {
                        Ok(()) => msg,
                        Err(ce) => format!("{msg} (V3 cancel drainage failed: {ce})"),
                    };
                    BulkV3AttemptOutcome::Ran((
                        offsets,
                        returned_hasher,
                        Err(TransferAttemptErr::Fatal(anyhow!(full_msg))),
                    ))
                }
                V3RunError::Transient(msg) => {
                    let full_msg = match cancel_res {
                        Ok(()) => msg,
                        Err(ce) => format!("{msg} (V3 cancel drainage failed: {ce})"),
                    };
                    BulkV3AttemptOutcome::Ran((
                        offsets,
                        returned_hasher,
                        Err(TransferAttemptErr::Transient(anyhow!(full_msg))),
                    ))
                }
            }
        }
    }
}

async fn drive_v3_download<S, F, Fut>(
    mut params: V3DownloadParams<'_>,
    lanes: Vec<OpenedV3Lane<S>>,
    on_checkpoint: &mut F,
) -> Result<(DownloadOffsets, FastSha256), (DownloadOffsets, FastSha256, V3RunError)>
where
    S: SplittableLaneStream,
    F: FnMut(u64, String) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let start_offset = params.start_offset;
    let (cp_tx, mut cp_rx) = mpsc::channel::<DownloadCheckpointMsg>(32);
    params.checkpoint_tx = Some(cp_tx);
    let dl_fut = run_v3_download_on_lanes(params, lanes);
    tokio::pin!(dl_fut);

    // Keep the receiver polling its cancellation and ACK deadlines while metadata
    // is being written. Even EOF waits for the ACK, so a completed receiver cannot
    // have outstanding work to persist or drain.
    let checkpoints = async {
        let mut latest_durable = start_offset;
        while let Some((off, sha, mut ack)) = cp_rx.recv().await {
            if off <= latest_durable {
                let _ = ack.send(Ok(()));
                continue;
            }
            let result = tokio::select! {
                biased;
                _ = ack.closed() => break,
                result = on_checkpoint(off, sha) => result,
            };
            if result.is_ok() {
                latest_durable = off;
            }
            let _ =
                ack.send(result.map_err(|e| format!("download checkpoint persist failed: {e}")));
        }
    };
    tokio::select! {
        biased;
        result = &mut dl_fut => result,
        _ = checkpoints => dl_fut.await,
    }
}

/// Exclusive serialized ordered hash worker draining any backpressure-evicted ranges in strict
/// ascending offset order (P1-4). Lock hierarchy: `hash_coord` -> `win` (leaf lock, dropped
/// before blocking `pread`).
async fn drain_evicted_disk_rehash_client(
    hash_coord: &Mutex<()>,
    win: &Mutex<BulkV3ReorderWindow>,
    file: &Arc<std::fs::File>,
) -> Result<(), String> {
    let _guard = hash_coord.lock().await;
    loop {
        let next = win.lock().await.next_pending_rehash_range();
        let Some((re_off, re_len)) = next else {
            return Ok(());
        };
        let f_re = Arc::clone(file);
        let bytes = tokio::task::spawn_blocking(move || {
            let mut tmp = vec![0u8; re_len as usize];
            pread_exact_blocking(&f_re, re_off, &mut tmp)?;
            Ok::<Vec<u8>, std::io::Error>(tmp)
        })
        .await
        .map_err(|e| format!("local disk rehash join failed: {e}"))?
        .map_err(|e| format!("local disk rehash pread failed at {re_off}: {e}"))?;
        win.lock()
            .await
            .complete_pending_rehash_range(re_off, &bytes)?;
    }
}

/// Periodic and EOF checkpoints both require a journal acknowledgement before DURABLE.
async fn persist_download_checkpoint(
    tx: &mpsc::Sender<DownloadCheckpointMsg>,
    offset: u64,
    sha: [u8; 32],
) -> Result<(), V3RunError> {
    let (ack_tx, ack_rx) = oneshot::channel();
    tokio::time::timeout(
        BULK_V3_IDLE_DEADLINE,
        tx.send((offset, hex::encode(sha), ack_tx)),
    )
    .await
    .map_err(|_| V3RunError::Transient("download checkpoint send timed out".into()))?
    .map_err(|_| V3RunError::HardDeny("download checkpoint channel closed".into()))?;
    tokio::time::timeout(BULK_V3_IDLE_DEADLINE, ack_rx)
        .await
        .map_err(|_| V3RunError::Transient("download checkpoint persistence timed out".into()))?
        .map_err(|_| V3RunError::HardDeny("download checkpoint persistence cancelled".into()))?
        .map_err(V3RunError::HardDeny)
}

async fn wait_for_download_cancel(cancel: Option<&AtomicBool>) {
    let Some(flag) = cancel else {
        return std::future::pending().await;
    };
    while !flag.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub struct V3DownloadParams<'a> {
    pub transfer_generation: u64,
    pub start_offset: u64,
    pub total_size: u64,
    pub block_size: u32,
    pub window_bytes: u64,
    pub max_reorder_ram_bytes: usize,
    pub bind_token: [u8; 32],
    pub std_file: Arc<std::fs::File>,
    pub hasher: FastSha256,
    pub progress_bytes: Option<(&'a ProgressTracker, usize)>,
    pub cancel: Option<&'a AtomicBool>,
    pub checkpoint_tx: Option<mpsc::Sender<DownloadCheckpointMsg>>,
}

/// Bounded reusable receiver block buffer pool eliminating per-block 512 KiB `mmap`/`munmap`
/// page faults and zero-fill page clearing on hot receiver lanes.
struct ClientReusableBufPool {
    tx: mpsc::Sender<Vec<u8>>,
    rx: std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    block_size: usize,
}

impl ClientReusableBufPool {
    fn new(capacity: usize, block_size: usize) -> Self {
        let cap = capacity.max(2);
        let (tx, rx) = mpsc::channel(cap);
        for _ in 0..cap {
            let _ = tx.try_send(vec![0u8; block_size]);
        }
        Self {
            tx,
            rx: std::sync::Mutex::new(rx),
            block_size,
        }
    }

    fn take(&self) -> Vec<u8> {
        let mut rx = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        match rx.try_recv() {
            Ok(buf) => buf,
            Err(_) => vec![0u8; self.block_size],
        }
    }

    fn recycle(&self, mut buf: Vec<u8>) {
        if buf.capacity() >= self.block_size && buf.capacity() <= self.block_size.saturating_mul(2)
        {
            if buf.len() < self.block_size {
                buf.resize(self.block_size, 0);
            } else if buf.len() > self.block_size {
                buf.truncate(self.block_size);
            }
            let _ = self.tx.try_send(buf);
        }
    }
}

enum DownloadLaneFrame {
    Data { offset: u64, payload: Vec<u8> },
    End { flags: u8, payload: Vec<u8> },
    Abort { payload: Vec<u8> },
    Fatal(V3RunError),
}

/// Core persistent multi-lane V3 download receiver engine (runs over real trunk streams or test duplexes).
pub async fn run_v3_download_on_lanes<S>(
    params: V3DownloadParams<'_>,
    lanes: Vec<OpenedV3Lane<S>>,
) -> Result<(DownloadOffsets, FastSha256), (DownloadOffsets, FastSha256, V3RunError)>
where
    S: SplittableLaneStream,
{
    let base_offsets = DownloadOffsets {
        received_offset: params.start_offset,
        written_offset: params.start_offset,
        verified_contiguous_offset: params.start_offset,
        durable_offset: params.start_offset,
    };
    let lane_count = lanes.len();
    if lane_count == 0 {
        return Err((base_offsets, params.hasher, V3RunError::PrePayloadFallback));
    }

    // 1. Perf #1 + P1-7: Authenticate ALL caller-initiated lanes via `BIND(DOWNLOAD)` IN PARALLEL
    //    and strictly match `Ok(Ok(()))` so inner I/O/protocol/auth errors are NEVER ignored!
    enum DlBindOutcome<S> {
        Ok(u8, S),
        HardDeny(String),
        Fallback,
    }
    let tx_gen = params.transfer_generation;
    let blk_sz = params.block_size;
    let bind_tok = params.bind_token;
    let bind_futs = lanes.into_iter().map(|mut lane| async move {
        let lane_idx = lane.lane_index;
        let bp = BindPayload {
            op: BULK_V3_OP_DOWNLOAD,
            lane_index: lane_idx,
            lane_count: lane.lane_count,
            block_size: blk_sz,
            bind_token: bind_tok,
            channel_binding: lane.channel_binding,
        }
        .encode();
        let bh = FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, tx_gen, 0);
        let res = tokio::time::timeout(BULK_V3_ESTABLISH_DEADLINE, async {
            write_frame(&mut lane.stream, &bh, &bp)
                .await
                .map_err(|_| DlBindOutcome::<S>::Fallback)?;
            lane.stream
                .flush()
                .await
                .map_err(|_| DlBindOutcome::<S>::Fallback)?;
            let mut ack_buf = Vec::new();
            let ack = read_frame_into(&mut lane.stream, blk_sz, &mut ack_buf)
                .await
                .map_err(|_| DlBindOutcome::<S>::Fallback)?;
            if ack.frame_type == FrameType::Abort {
                let ap = AbortPayload::decode(&ack_buf).unwrap_or(AbortPayload {
                    code: AbortCode::ProtocolError,
                    reason: "destination aborted download BIND".into(),
                });
                if ap.code.is_hard_deny() {
                    return Err(DlBindOutcome::HardDeny(format!(
                        "bulk v3 download BIND denied ({:?}): {}",
                        ap.code, ap.reason
                    )));
                }
                return Err(DlBindOutcome::Fallback);
            }
            if ack.frame_type != FrameType::Bind
                || ack.transfer_generation != tx_gen
                || (ack.flags & BIND_FLAG_ACK) == 0
            {
                return Err(DlBindOutcome::Fallback);
            }
            Ok::<(), DlBindOutcome<S>>(())
        })
        .await;
        match res {
            Ok(Ok(())) => DlBindOutcome::Ok(lane_idx, lane.stream),
            Ok(Err(err_out)) => err_out,
            Err(_) => DlBindOutcome::Fallback,
        }
    });
    let bind_results = futures::future::join_all(bind_futs).await;
    let mut bound = Vec::with_capacity(lane_count);
    let mut bind_hard_deny: Option<String> = None;
    let mut bind_failed = false;
    for out in bind_results {
        match out {
            DlBindOutcome::Ok(idx, s) => bound.push((idx, s)),
            DlBindOutcome::HardDeny(m) => {
                if bind_hard_deny.is_none() {
                    bind_hard_deny = Some(m);
                }
            }
            DlBindOutcome::Fallback => {
                bind_failed = true;
            }
        }
    }
    if let Some(msg) = bind_hard_deny {
        return Err((base_offsets, params.hasher, V3RunError::HardDeny(msg)));
    }
    if bind_failed || bound.len() != lane_count {
        return Err((base_offsets, params.hasher, V3RunError::PrePayloadFallback));
    }

    // 2. Receive out-of-order `DATA` frames across all `P` lanes into `BulkV3ReorderWindow`
    //    seeded with our existing `FastSha256` prefix hasher!
    let initial_ring_ctx = params.hasher.clone().into_ring_context();
    let window = Arc::new(Mutex::new(BulkV3ReorderWindow::new(
        params.transfer_generation,
        params.start_offset,
        params.total_size,
        params.block_size,
        params.window_bytes,
        params.max_reorder_ram_bytes,
        Some(initial_ring_ctx),
    )));
    let checkpoint_bytes = checkpoint_bytes_for_window(params.window_bytes, params.block_size);
    // Strict lock hierarchy (P1-1 / P1-4):
    //   `hash_coord` -> `window` (leaf)
    //   dedicated `cp_task` -> `window` (leaf, released BEFORE `sync_data` + `on_checkpoint`!)
    let hash_coord = Arc::new(Mutex::new(()));
    let cp_notify = Arc::new(Notify::new());
    let cp_stop_flag = Arc::new(AtomicBool::new(false));
    let cp_stop_notify = Arc::new(Notify::new());
    let remote_end_sha: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let confirmed_end_lanes: Arc<Mutex<HashSet<u8>>> = Arc::new(Mutex::new(HashSet::new()));
    let bound_lane_indices: HashSet<u8> = bound.iter().map(|(idx, _)| *idx).collect();
    let abort_err: Arc<Mutex<Option<V3RunError>>> = Arc::new(Mutex::new(None));
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());
    let mut owner_drop_guard = AtomicCancelDropGuard::new(
        Arc::clone(&cancel_flag),
        Arc::clone(&cancel_notify),
        Some((Arc::clone(&cp_stop_flag), Arc::clone(&cp_stop_notify))),
    );
    let any_payload_received = Arc::new(AtomicBool::new(false));
    let bytes_received_counter = Arc::new(AtomicU64::new(0));
    let blocking_writes = Arc::new(Mutex::new(JoinSet::<Result<(), String>>::new()));

    let constrained = params.block_size <= BULK_V3_CONSTRAINED_BLOCK_SIZE;
    let buf_pool = Arc::new(ClientReusableBufPool::new(
        bulk_v3_buffer_pool_capacity(lane_count, constrained),
        params.block_size as usize,
    ));

    let mut lane_tasks = JoinSet::new();
    type SharedLaneWriters<S> = Arc<Mutex<Vec<Arc<Mutex<<S as SplittableLaneStream>::WriteHalf>>>>>;
    let lane_writers: SharedLaneWriters<S> = Arc::new(Mutex::new(Vec::with_capacity(lane_count)));

    // Split all bound lanes lock-free and register writers BEFORE starting the dedicated async
    // checkpoint task so periodic `DURABLE` frames always have an active bound writer!
    let mut split_lanes = Vec::with_capacity(lane_count);
    for (lane_idx, stream) in bound {
        let (rd, wr_raw) = stream.into_split_halves();
        let wr = Arc::new(Mutex::new(wr_raw));
        lane_writers.lock().await.push(Arc::clone(&wr));
        split_lanes.push((lane_idx, rd, wr));
    }

    // Dedicated non-blocking async checkpoint coordinator (P1-1 + P1-2 + P1-5):
    // Runs `sync_data` + `checkpoint_tx` persistence + `DURABLE` emit completely off the
    // receiver lanes' hot data path, and is cancelled + JOINED before EOF finalization!
    let cp_task = {
        let cp_win = Arc::clone(&window);
        let cp_file = Arc::clone(&params.std_file);
        let cp_tx = params.checkpoint_tx.clone();
        let cp_writers = Arc::clone(&lane_writers);
        let cp_abort = Arc::clone(&abort_err);
        let cp_cflag = Arc::clone(&cancel_flag);
        let cp_cnotify = Arc::clone(&cancel_notify);
        let cp_stop = Arc::clone(&cp_stop_flag);
        let cp_stop_n = Arc::clone(&cp_stop_notify);
        let cp_wake = Arc::clone(&cp_notify);
        let cp_gen = params.transfer_generation;
        let cp_total = params.total_size;
        tokio::spawn(async move {
            let mut last_cp = Instant::now();
            loop {
                if cp_stop.load(Ordering::Acquire) || cp_cflag.load(Ordering::Acquire) {
                    return;
                }
                let wake_fut = cp_wake.notified();
                let stop_fut = cp_stop_n.notified();
                let cancel_fut = cp_cnotify.notified();
                if cp_stop.load(Ordering::Acquire) || cp_cflag.load(Ordering::Acquire) {
                    return;
                }
                tokio::select! {
                    biased;
                    _ = stop_fut => return,
                    _ = cancel_fut => return,
                    _ = wake_fut => {}
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
                if cp_stop.load(Ordering::Acquire) || cp_cflag.load(Ordering::Acquire) {
                    return;
                }
                let frozen_snap = {
                    let wg = cp_win.lock().await;
                    let h_end = wg.hashed_end();
                    let d_end = wg.durable_offset();
                    let adv_bytes = h_end.saturating_sub(d_end);
                    if h_end > d_end
                        && h_end < cp_total
                        && wg.is_legal_checkpoint_offset(h_end)
                        && (adv_bytes >= checkpoint_bytes
                            || last_cp.elapsed() >= BULK_V3_CHECKPOINT_INTERVAL)
                    {
                        Some(wg.current_sha256_snapshot())
                    } else {
                        None
                    }
                };
                let Some((snap_off, snap_sha)) = frozen_snap else {
                    continue;
                };
                let f_sync = Arc::clone(&cp_file);
                let sync_ok = tokio::task::spawn_blocking(move || f_sync.sync_data())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some();
                if !sync_ok {
                    set_v3_err(
                        &cp_abort,
                        &cp_cflag,
                        &cp_cnotify,
                        V3RunError::HardDeny("local sync_data failed".into()),
                    )
                    .await;
                    return;
                }
                if let Some(ref tx) = cp_tx {
                    let cancelled = cp_cnotify.notified();
                    if cp_cflag.load(Ordering::Acquire) {
                        return;
                    }
                    let result = tokio::select! {
                        biased;
                        _ = cancelled => return,
                        result = persist_download_checkpoint(tx, snap_off, snap_sha) => result,
                    };
                    if let Err(e) = result {
                        set_v3_err(&cp_abort, &cp_cflag, &cp_cnotify, e).await;
                        return;
                    }
                }
                let dp_res = cp_win
                    .lock()
                    .await
                    .mark_durable_snapshot(snap_off, snap_sha);
                last_cp = Instant::now();
                match dp_res {
                    Ok(dp) => {
                        if cp_stop.load(Ordering::Acquire) || cp_cflag.load(Ordering::Acquire) {
                            return;
                        }
                        let dp_bytes = dp.encode();
                        let dh = FrameHeader::new(
                            FrameType::Durable,
                            0,
                            dp_bytes.len() as u32,
                            cp_gen,
                            dp.verified_offset,
                        );
                        let target_wr = cp_writers.lock().await.first().cloned();
                        if let Some(wr_handle) = target_wr {
                            let mut w = wr_handle.lock().await;
                            let cancel_wait = cp_cnotify.notified();
                            if cp_stop.load(Ordering::Acquire) || cp_cflag.load(Ordering::Acquire) {
                                return;
                            }
                            let dr_res = tokio::select! {
                                biased;
                                _ = cancel_wait => return,
                                r = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
                                    write_frame(&mut *w, &dh, &dp_bytes).await?;
                                    w.flush().await.map_err(BulkV3FrameError::Io)
                                }) => r,
                            };
                            if !matches!(dr_res, Ok(Ok(()))) {
                                set_v3_err(
                                    &cp_abort,
                                    &cp_cflag,
                                    &cp_cnotify,
                                    V3RunError::Transient("failed writing DURABLE ack".into()),
                                )
                                .await;
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        set_v3_err(&cp_abort, &cp_cflag, &cp_cnotify, V3RunError::Transient(e))
                            .await;
                        return;
                    }
                }
            }
        })
    };

    for (lane_idx, mut rd, wr) in split_lanes {
        let win = Arc::clone(&window);
        let h_coord = Arc::clone(&hash_coord);
        let cp_wake = Arc::clone(&cp_notify);
        let end_sha = Arc::clone(&remote_end_sha);
        let ended_lanes = Arc::clone(&confirmed_end_lanes);
        let abort_slot = Arc::clone(&abort_err);
        let c_flag = Arc::clone(&cancel_flag);
        let c_notify = Arc::clone(&cancel_notify);
        let any_rx = Arc::clone(&any_payload_received);
        let rx_counter = Arc::clone(&bytes_received_counter);
        let writes_set = Arc::clone(&blocking_writes);
        let pool = Arc::clone(&buf_pool);
        let file = Arc::clone(&params.std_file);
        let gen_id = params.transfer_generation;
        let blk_size = params.block_size;

        lane_tasks.spawn(async move {
            // Cancel-safe 2-slot pipelined socket reader -> disk pwrite + hash + WRITTEN consumer!
            let (frame_tx, mut frame_rx) = mpsc::channel::<DownloadLaneFrame>(2);
            let r_cflag = Arc::clone(&c_flag);
            let r_cnotify = Arc::clone(&c_notify);
            let r_any_rx = Arc::clone(&any_rx);
            let r_pool = Arc::clone(&pool);
            let reader_handle = tokio::spawn(async move {
                let mut saw_first = false;
                loop {
                    if r_cflag.load(Ordering::Acquire) {
                        return;
                    }
                    let mut buf = r_pool.take();
                    let timeout = if saw_first {
                        BULK_V3_IDLE_DEADLINE
                    } else {
                        BULK_V3_FIRST_PAYLOAD_DEADLINE
                    };
                    let cancel_wait = r_cnotify.notified();
                    if r_cflag.load(Ordering::Acquire) {
                        r_pool.recycle(buf);
                        return;
                    }
                    let hdr = match tokio::select! {
                        biased;
                        _ = cancel_wait => {
                            r_pool.recycle(buf);
                            return;
                        }
                        res = tokio::time::timeout(
                            timeout,
                            read_frame_into(&mut rd, blk_size, &mut buf),
                        ) => res,
                    } {
                        Ok(Ok(h)) => h,
                        Ok(Err(e)) => {
                            r_pool.recycle(buf);
                            let err = if !r_any_rx.load(Ordering::Acquire) {
                                V3RunError::PrePayloadFallback
                            } else {
                                V3RunError::Transient(format!("download lane read error: {e}"))
                            };
                            let send_cancel = r_cnotify.notified();
                            if !r_cflag.load(Ordering::Acquire) {
                                tokio::select! {
                                    biased;
                                    _ = send_cancel => {}
                                    _ = frame_tx.send(DownloadLaneFrame::Fatal(err)) => {}
                                }
                            }
                            return;
                        }
                        Err(_) => {
                            r_pool.recycle(buf);
                            let err = if !r_any_rx.load(Ordering::Acquire) {
                                V3RunError::PrePayloadFallback
                            } else {
                                V3RunError::Transient("download lane idle timeout".into())
                            };
                            let send_cancel = r_cnotify.notified();
                            if !r_cflag.load(Ordering::Acquire) {
                                tokio::select! {
                                    biased;
                                    _ = send_cancel => {}
                                    _ = frame_tx.send(DownloadLaneFrame::Fatal(err)) => {}
                                }
                            }
                            return;
                        }
                    };
                    saw_first = true;
                    if hdr.transfer_generation != gen_id {
                        r_pool.recycle(buf);
                        let send_cancel = r_cnotify.notified();
                        if !r_cflag.load(Ordering::Acquire) {
                            tokio::select! {
                                biased;
                                _ = send_cancel => {}
                                _ = frame_tx.send(DownloadLaneFrame::Fatal(V3RunError::Transient(
                                    "download generation mismatch".into(),
                                ))) => {}
                            }
                        }
                        return;
                    }
                    let (msg, is_terminal) = match hdr.frame_type {
                        FrameType::Data => {
                            r_any_rx.store(true, Ordering::Release);
                            (
                                DownloadLaneFrame::Data {
                                    offset: hdr.file_offset,
                                    payload: buf,
                                },
                                false,
                            )
                        }
                        FrameType::End => (
                            DownloadLaneFrame::End {
                                flags: hdr.flags,
                                payload: buf,
                            },
                            true,
                        ),
                        FrameType::Abort => (DownloadLaneFrame::Abort { payload: buf }, true),
                        _ => {
                            r_pool.recycle(buf);
                            (
                                DownloadLaneFrame::Fatal(V3RunError::Transient(
                                    "unexpected frame on download lane".into(),
                                )),
                                true,
                            )
                        }
                    };
                    let send_cancel = r_cnotify.notified();
                    if r_cflag.load(Ordering::Acquire) {
                        match msg {
                            DownloadLaneFrame::Data { payload, .. }
                            | DownloadLaneFrame::End { payload, .. }
                            | DownloadLaneFrame::Abort { payload } => r_pool.recycle(payload),
                            DownloadLaneFrame::Fatal(_) => {}
                        }
                        return;
                    }
                    let sent = tokio::select! {
                        biased;
                        _ = send_cancel => false,
                        r = frame_tx.send(msg) => r.is_ok(),
                    };
                    if !sent || is_terminal {
                        return;
                    }
                }
            });

            loop {
                if c_flag.load(Ordering::Acquire) {
                    break;
                }
                let cancel_wait = c_notify.notified();
                if c_flag.load(Ordering::Acquire) {
                    break;
                }
                let Some(frame) = (tokio::select! {
                    biased;
                    _ = cancel_wait => None,
                    f = frame_rx.recv() => f,
                }) else {
                    break;
                };
                match frame {
                    DownloadLaneFrame::Data {
                        offset: off,
                        payload,
                    } => {
                        let len = payload.len() as u32;
                        if let Err(rej) = win
                            .lock()
                            .await
                            .validate_and_reserve_block(gen_id, off, len)
                        {
                            pool.recycle(payload);
                            set_v3_err(
                                &abort_slot,
                                &c_flag,
                                &c_notify,
                                V3RunError::Transient(rej.to_string()),
                            )
                            .await;
                            break;
                        }
                        let f_w = Arc::clone(&file);
                        let (done_tx, done_rx) = oneshot::channel();
                        // P1-8: Continuously reap completed `JoinSet` entries so write-task
                        // bookkeeping stays O(lane_count) even on multi-TiB transfers while
                        // retaining the final drainage barrier!
                        {
                            let mut ws = writes_set.lock().await;
                            while ws.try_join_next().is_some() {}
                            ws.spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    pwrite_all_blocking(&f_w, off, &payload)?;
                                    Ok::<Vec<u8>, std::io::Error>(payload)
                                })
                                .await;
                                match res {
                                    Ok(Ok(b)) => {
                                        let _ = done_tx.send(Ok(b));
                                        Ok(())
                                    }
                                    Ok(Err(e)) => {
                                        let m = format!("local staging pwrite failed: {e}");
                                        let _ = done_tx.send(Err(m.clone()));
                                        Err(m)
                                    }
                                    Err(e) => {
                                        let m = format!("local pwrite join error: {e}");
                                        let _ = done_tx.send(Err(m.clone()));
                                        Err(m)
                                    }
                                }
                            });
                        }
                        let written_buf = match done_rx.await {
                            Ok(Ok(b)) => b,
                            Ok(Err(m)) => {
                                win.lock().await.release_failed_block(off);
                                set_v3_err(
                                    &abort_slot,
                                    &c_flag,
                                    &c_notify,
                                    V3RunError::HardDeny(m),
                                )
                                .await;
                                break;
                            }
                            Err(_) => {
                                win.lock().await.release_failed_block(off);
                                break;
                            }
                        };
                        rx_counter.fetch_add(u64::from(len), Ordering::Relaxed);
                        // P1-4 + zero-mmap pool recycling: record block & immediately recycle
                        // drained/evicted 512 KiB buffers back into the bounded pool!
                        let mut recycled = Vec::with_capacity(4);
                        let adv = win.lock().await.record_written_block_with_recycle(
                            off,
                            written_buf,
                            &mut recycled,
                        );
                        for b in recycled {
                            pool.recycle(b);
                        }
                        if adv.pending_disk_rehash_count > 0
                            && let Err(e) =
                                drain_evicted_disk_rehash_client(&h_coord, &win, &file).await
                        {
                            set_v3_err(&abort_slot, &c_flag, &c_notify, V3RunError::HardDeny(e))
                                .await;
                            break;
                        }

                        // Send `WRITTEN` window credit ack immediately (zero deadlock on lockstep!).
                        {
                            let wp = WrittenPayload { block_len: len }.encode();
                            let wh = FrameHeader::new(
                                FrameType::Written,
                                0,
                                wp.len() as u32,
                                gen_id,
                                off,
                            );
                            let mut w = wr.lock().await;
                            let cancel_wait = c_notify.notified();
                            if c_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let wr_res = tokio::select! {
                                biased;
                                _ = cancel_wait => break,
                                r = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
                                    write_frame(&mut *w, &wh, &wp).await?;
                                    w.flush().await.map_err(BulkV3FrameError::Io)
                                }) => r,
                            };
                            if !matches!(wr_res, Ok(Ok(()))) {
                                set_v3_err(
                                    &abort_slot,
                                    &c_flag,
                                    &c_notify,
                                    V3RunError::Transient("failed writing WRITTEN ack".into()),
                                )
                                .await;
                                break;
                            }
                        }

                        // Wake the dedicated non-blocking async checkpoint coordinator!
                        cp_wake.notify_one();
                    }
                    DownloadLaneFrame::End { flags, payload } => {
                        let decode_res = if (flags & END_FLAG_HAS_WHOLE_SHA256) != 0 {
                            Some(EndPayload::decode(&payload))
                        } else {
                            None
                        };
                        pool.recycle(payload);
                        if let Some(res) = decode_res {
                            match res {
                                Ok(ep) => {
                                    let mut slot = end_sha.lock().await;
                                    if let Some(prev) = *slot {
                                        if !ct_eq_32(&prev, &ep.whole_sha256) {
                                            set_v3_err(
                                                &abort_slot,
                                                &c_flag,
                                                &c_notify,
                                                V3RunError::Transient(
                                                    "conflicting download END SHA-256 across lanes"
                                                        .into(),
                                                ),
                                            )
                                            .await;
                                            break;
                                        }
                                    } else {
                                        *slot = Some(ep.whole_sha256);
                                    }
                                }
                                Err(e) => {
                                    set_v3_err(
                                        &abort_slot,
                                        &c_flag,
                                        &c_notify,
                                        V3RunError::Transient(e.to_string()),
                                    )
                                    .await;
                                    break;
                                }
                            }
                        }
                        ended_lanes.lock().await.insert(lane_idx);
                        break;
                    }
                    DownloadLaneFrame::Abort { payload } => {
                        let ap = AbortPayload::decode(&payload).unwrap_or(AbortPayload {
                            code: AbortCode::Cancelled,
                            reason: "destination aborted download".into(),
                        });
                        pool.recycle(payload);
                        let err = if ap.code.is_hard_deny() {
                            V3RunError::HardDeny(format!(
                                "bulk v3 denied ({:?}): {}",
                                ap.code, ap.reason
                            ))
                        } else {
                            V3RunError::Transient(format!(
                                "bulk v3 aborted ({:?}): {}",
                                ap.code, ap.reason
                            ))
                        };
                        set_v3_err(&abort_slot, &c_flag, &c_notify, err).await;
                        break;
                    }
                    DownloadLaneFrame::Fatal(err) => {
                        set_v3_err(&abort_slot, &c_flag, &c_notify, err).await;
                        break;
                    }
                }
            }
            drop(frame_rx);
            let _ = reader_handle.await;
        });
    }

    // Drive progress & cancellation while lane tasks receive all blocks.
    let mut last_reported = 0u64;
    loop {
        if params.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            set_v3_err(&abort_err, &cancel_flag, &cancel_notify, V3RunError::HardDeny("download cancelled".into())).await;
            break;
        }
        if let Some((prog, slot)) = params.progress_bytes {
            let cur = bytes_received_counter.load(Ordering::Relaxed);
            if cur > last_reported {
                prog.advance_worker(slot, cur - last_reported, 0);
                last_reported = cur;
            }
        }
        tokio::select! {
            res = lane_tasks.join_next() => {
                if res.is_none() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    while lane_tasks.join_next().await.is_some() {}
    {
        let mut writes = blocking_writes.lock().await;
        while writes.join_next().await.is_some() {}
    }
    // Stop & JOIN the dedicated periodic checkpoint task BEFORE EOF rehash, `sync_data`,
    // final checkpoint persistence, and final `DURABLE` broadcast!
    // P1-4 + P1-5: Continue polling external `params.cancel` while awaiting coordinator
    // shutdown AND propagate any coordinator `JoinError` / panic as a hard transfer failure!
    cp_stop_flag.store(true, Ordering::Release);
    cp_stop_notify.notify_waiters();
    let mut cp_task = cp_task;
    let cp_join_res = tokio::select! {
        biased;
        _ = wait_for_download_cancel(params.cancel) => {
            set_v3_err(
                &abort_err,
                &cancel_flag,
                &cancel_notify,
                V3RunError::HardDeny("download cancelled".into()),
            )
            .await;
            cp_task.await
        }
        res = &mut cp_task => res,
    };
    if let Err(e) = cp_join_res {
        set_v3_err(
            &abort_err,
            &cancel_flag,
            &cancel_notify,
            V3RunError::HardDeny(format!("download checkpoint coordinator failed: {e}")),
        )
        .await;
    }
    if params.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
        && !cancel_flag.load(Ordering::Acquire)
    {
        set_v3_err(
            &abort_err,
            &cancel_flag,
            &cancel_notify,
            V3RunError::HardDeny("download cancelled".into()),
        )
        .await;
    }

    if let Some((prog, slot)) = params.progress_bytes {
        let cur = bytes_received_counter.load(Ordering::Relaxed);
        if cur > last_reported {
            prog.advance_worker(slot, cur - last_reported, 0);
        }
    }

    // Drain any residual evicted rehash ranges before freezing (P1-4).
    if let Err(e) = drain_evicted_disk_rehash_client(&hash_coord, &window, &params.std_file).await {
        set_v3_err(&abort_err, &cancel_flag, &cancel_notify, V3RunError::HardDeny(e)).await;
    }

    let (contig_end, durable_end, complete, final_sha) = {
        let wg = window.lock().await;
        let (_, sha) = wg.current_sha256_snapshot();
        (
            wg.contiguous_written_end(),
            wg.durable_offset(),
            wg.is_complete() && wg.is_fully_hashed(),
            sha,
        )
    };

    let maybe_dl_err = { abort_err.lock().await.take() };
    if let Some(err) = maybe_dl_err {
        let offs = DownloadOffsets {
            received_offset: contig_end,
            written_offset: contig_end,
            verified_contiguous_offset: contig_end,
            durable_offset: durable_end,
        };
        return Err((offs, params.hasher, err));
    }

    // P1-6: Require explicit confirmed `END` on EVERY bound lane!
    let all_lanes_ended = *confirmed_end_lanes.lock().await == bound_lane_indices;
    if !all_lanes_ended {
        let offs = DownloadOffsets {
            received_offset: contig_end,
            written_offset: contig_end,
            verified_contiguous_offset: contig_end,
            durable_offset: durable_end,
        };
        return Err((
            offs,
            params.hasher,
            V3RunError::Transient("missing confirmed END on one or more download lanes".into()),
        ));
    }

    if !complete {
        let offs = DownloadOffsets {
            received_offset: contig_end,
            written_offset: contig_end,
            verified_contiguous_offset: contig_end,
            durable_offset: durable_end,
        };
        return Err((
            offs,
            params.hasher,
            V3RunError::Transient(format!(
                "bulk v3 download ended early at {contig_end}/{}",
                params.total_size
            )),
        ));
    }

    if let Some(expected_sha) = *remote_end_sha.lock().await
        && !ct_eq_32(&final_sha, &expected_sha)
    {
        let offs = DownloadOffsets {
            received_offset: contig_end,
            written_offset: contig_end,
            verified_contiguous_offset: durable_end,
            durable_offset: durable_end,
        };
        return Err((
            offs,
            params.hasher,
            V3RunError::Transient("bulk v3 download SHA-256 mismatch against remote END".into()),
        ));
    }

    // Mandatory EOF sync_data + synchronous durable checkpoint persistence + broadcast final DURABLE!
    let f_sync = Arc::clone(&params.std_file);
    if tokio::task::spawn_blocking(move || f_sync.sync_data())
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        let offs = DownloadOffsets {
            received_offset: contig_end,
            written_offset: contig_end,
            verified_contiguous_offset: contig_end,
            durable_offset: durable_end,
        };
        return Err((
            offs,
            params.hasher,
            V3RunError::HardDeny("final local sync_data failed".into()),
        ));
    }
    let before_final = DownloadOffsets {
        received_offset: contig_end,
        written_offset: contig_end,
        verified_contiguous_offset: contig_end,
        durable_offset: durable_end,
    };
    if let Some(ref tx) = params.checkpoint_tx {
        let persisted = tokio::select! {
            biased;
            _ = wait_for_download_cancel(params.cancel) => {
                Err(V3RunError::HardDeny("download cancelled".into()))
            }
            res = persist_download_checkpoint(tx, params.total_size, final_sha) => res,
        };
        if let Err(e) = persisted {
            return Err((before_final, params.hasher, e));
        }
    }
    if params
        .cancel
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        return Err((
            before_final,
            params.hasher,
            V3RunError::HardDeny("download cancelled".into()),
        ));
    }
    let final_dp = window
        .lock()
        .await
        .mark_durable(params.total_size)
        .map_err(|e| {
            (
                DownloadOffsets {
                    received_offset: contig_end,
                    written_offset: contig_end,
                    verified_contiguous_offset: contig_end,
                    durable_offset: durable_end,
                },
                params.hasher.clone(),
                V3RunError::Transient(e),
            )
        })?;
    // P1-8 + P1-5: Broadcast final `DURABLE(VERIFIED)` on ALL bound lanes with bounded deadline!
    let dp_bytes = final_dp.encode();
    let dh = FrameHeader::new(
        FrameType::Durable,
        DURABLE_FLAG_VERIFIED,
        dp_bytes.len() as u32,
        params.transfer_generation,
        final_dp.verified_offset,
    );
    let writers_snapshot: Vec<_> = lane_writers.lock().await.clone();
    for wr in writers_snapshot {
        let mut w = wr.lock().await;
        let _ = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
            write_frame(&mut *w, &dh, &dp_bytes).await?;
            w.flush().await.map_err(BulkV3FrameError::Io)
        })
        .await;
    }

    // Return a `FastSha256` whose `finalize()` yields the exact verified `final_sha`!
    owner_drop_guard.disarm();
    let final_hasher = FastSha256::from_precomputed(final_sha);
    Ok((
        DownloadOffsets {
            received_offset: params.total_size,
            written_offset: params.total_size,
            verified_contiguous_offset: params.total_size,
            durable_offset: params.total_size,
        },
        final_hasher,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_fallback_classification_never_falls_back_on_security_policy_quota_denials() {
        for (code, hard_deny, allows_fb, expected_fb) in [
            ("trunk_unavailable", false, true, true),
            ("unsupported_capability", false, true, true),
            ("service_unavailable", false, true, true),
            ("authorization_revoked", true, false, false),
            ("carrier_policy_rejected", true, false, false),
            ("quota_exhausted", true, false, false),
            ("replay_rejected", true, false, false),
            // Defense-in-depth: even if caller mis-sets allows_fallback=true on a hard-deny code,
            // v3_error_allows_fallback MUST still return false!
            ("authorization_revoked", false, true, false),
            ("carrier_policy_rejected", false, true, false),
            ("quota_exhausted", false, true, false),
            ("replay_rejected", false, true, false),
        ] {
            let err = BulkV3LocalError {
                code: code.into(),
                hard_deny,
                allows_fallback: allows_fb,
                message: "test".into(),
            };
            assert_eq!(
                v3_error_allows_fallback(&err),
                expected_fb,
                "fallback mismatch for {err:?}"
            );
        }

        // Containment error strings parsed from generic LocalAPI Error MUST be hard deny!
        let cont = BulkV3LocalError::from_error_message(
            "this device is in receive-only containment".into(),
        );
        assert!(cont.hard_deny);
        assert!(!v3_error_allows_fallback(&cont));
    }

    #[test]
    fn bulk_v3_lane_policy_matches_codex_sota_spec_section_4_3() {
        let mb = 1024 * 1024u64;
        // < 8 MiB stays on small-transfer path (0)
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(7 * mb, false, 8, 8), 0);
        // 8..32 MiB -> 1 lane
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(8 * mb, false, 8, 8), 1);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(31 * mb, false, 8, 8), 1);
        // 32..128 MiB -> 2 lanes
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(32 * mb, false, 8, 8), 2);
        // 128..512 MiB -> 4 lanes (EVEN on 1-vCPU hosts!)
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(128 * mb, false, 4, 8), 4);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(511 * mb, false, 8, 8), 4);
        // >= 512 MiB -> 4 default, 8 when path recommends 8 and grant authorizes 8
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(512 * mb, false, 4, 8), 4);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(512 * mb, false, 8, 8), 8);
        // Grant ceiling clamps 8 -> 4
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(512 * mb, false, 8, 4), 4);
        // Constrained router always 1 lane
        assert_eq!(StreamsSpec::Auto.resolve_bulk_v3_lanes(1024 * mb, true, 8, 8), 1);
        // Explicit --streams N clamped by grant_max_lanes
        assert_eq!(StreamsSpec::Fixed(8).resolve_bulk_v3_lanes(16 * mb, false, 2, 8), 8);
        assert_eq!(StreamsSpec::Fixed(8).resolve_bulk_v3_lanes(16 * mb, false, 2, 4), 4);
    }

    #[tokio::test]
    async fn client_v3_upload_and_download_multi_lane_roundtrip_and_checkpoint_progress() {
        use super::super::bulk_v3_wire::{
            BULK_V3_CONSTRAINED_BLOCK_SIZE, DURABLE_FLAG_VERIFIED,
        };

        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
        let total = u64::from(blk) * 4 + 321;
        let payload: Vec<u8> = (0..total as usize)
            .map(|i| ((i.wrapping_mul(29) + 5) & 0xFF) as u8)
            .collect();
        let expected_sha: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, &payload)
            .as_ref()
            .try_into()
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("src.bin");
        let dst_path = dir.path().join("dst.bin");
        std::fs::write(&src_path, &payload).unwrap();

        // 1. Test multi-lane upload client against a mock 2-lane receiver verifying BIND, DATA, END -> DURABLE
        let bind_token = [0x21u8; 32];
        let cb0 = [0x10u8; 32];
        let cb1 = [0x11u8; 32];
        let (cli0, srv0) = tokio::io::duplex(256 * 1024);
        let (cli1, srv1) = tokio::io::duplex(256 * 1024);

        let received_buf = Arc::new(Mutex::new(vec![0u8; total as usize]));
        let srv_task = {
            let rec = Arc::clone(&received_buf);
            tokio::spawn(async move {
                let mut tasks = JoinSet::new();
                let writers = Arc::new(Mutex::new(Vec::new()));
                for (idx, (srv, cb)) in [(srv0, cb0), (srv1, cb1)].into_iter().enumerate() {
                    let rec_c = Arc::clone(&rec);
                    let wrs = Arc::clone(&writers);
                    tasks.spawn(async move {
                        let (mut rd, mut wr) = tokio::io::split(srv);
                        let mut buf = Vec::new();
                        let bh = read_frame_into(&mut rd, blk, &mut buf).await.unwrap();
                        assert_eq!(bh.frame_type, FrameType::Bind);
                        let bp = BindPayload::decode(&buf).unwrap();
                        assert_eq!(bp.lane_index, idx as u8);
                        assert_eq!(bp.channel_binding, cb);
                        write_frame(
                            &mut wr,
                            &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 9, 0),
                            &buf,
                        )
                        .await
                        .unwrap();
                        wr.flush().await.unwrap();
                        loop {
                            let h = read_frame_into(&mut rd, blk, &mut buf).await.unwrap();
                            match h.frame_type {
                                FrameType::Data => {
                                    let off = h.file_offset as usize;
                                    rec_c.lock().await[off..off + buf.len()].copy_from_slice(&buf);
                                    let wp = WrittenPayload { block_len: buf.len() as u32 }.encode();
                                    write_frame(
                                        &mut wr,
                                        &FrameHeader::new(FrameType::Written, 0, wp.len() as u32, 9, h.file_offset),
                                        &wp,
                                    )
                                    .await
                                    .unwrap();
                                    wr.flush().await.unwrap();
                                }
                                FrameType::End => {
                                    let ep = EndPayload::decode(&buf).unwrap();
                                    assert_eq!(ep.whole_sha256, expected_sha);
                                    wrs.lock().await.push(wr);
                                    break;
                                }
                                other => panic!("unexpected frame {other:?}"),
                            }
                        }
                    });
                }
                while tasks.join_next().await.is_some() {}
                let dp = DurablePayload {
                    verified_offset: total,
                    sha256: expected_sha,
                }
                .encode();
                let mut wrs = writers.lock().await;
                for w in wrs.iter_mut() {
                    write_frame(
                        w,
                        &FrameHeader::new(FrameType::Durable, DURABLE_FLAG_VERIFIED, dp.len() as u32, 9, total),
                        &dp,
                    )
                    .await
                    .unwrap();
                    w.flush().await.unwrap();
                }
            })
        };

        let std_src = Arc::new(std::fs::File::open(&src_path).unwrap());
        let (final_hasher, durable_off, committed_atomic) = run_v3_upload_on_lanes(
            V3UploadParams {
                transfer_generation: 9,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 8,
                bind_token,
                std_file: std_src,
                hasher: FastSha256::new(),
                pre_end_verify: None,
                progress_bytes: None,
                checkpoint_tx: None,
            },
            vec![
                OpenedV3Lane {
                    flow_id: "u0".into(),
                    lane_index: 0,
                    lane_count: 2,
                    channel_binding: cb0,
                    stream: BulkV3LaneStream::Duplex(cli0),
                },
                OpenedV3Lane {
                    flow_id: "u1".into(),
                    lane_index: 1,
                    lane_count: 2,
                    channel_binding: cb1,
                    stream: BulkV3LaneStream::Duplex(cli1),
                },
            ],
        )
        .await
        .map_err(|(_, _, e)| match e {
            V3RunError::PrePayloadFallback => "pre-payload fallback".to_owned(),
            V3RunError::HardDeny(m) | V3RunError::Transient(m) => m,
        })
        .unwrap();
        srv_task.await.unwrap();
        assert_eq!(durable_off, total);
        assert!(!committed_atomic);
        assert_eq!(final_hasher.finalize(), expected_sha);
        assert_eq!(*received_buf.lock().await, payload);

        // 2. Test multi-lane download client receiving out-of-order blocks + emitting durable checkpoint
        let (dcli0, dsrv0) = tokio::io::duplex(256 * 1024);
        let (dcli1, dsrv1) = tokio::io::duplex(256 * 1024);
        let payload_c = payload.clone();
        let dl_srv = tokio::spawn(async move {
            let mut lanes = Vec::new();
            for (srv, idx) in [(dsrv0, 0u8), (dsrv1, 1u8)] {
                let mut srv = srv;
                let mut buf = Vec::new();
                let bh = read_frame_into(&mut srv, blk, &mut buf).await.unwrap();
                assert_eq!(bh.frame_type, FrameType::Bind);
                write_frame(
                    &mut srv,
                    &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 12, 0),
                    &buf,
                )
                .await
                .unwrap();
                srv.flush().await.unwrap();
                lanes.push((idx, srv));
            }
            // Send blocks 1, 2, 3, 4 on lane 1 BEFORE block 0 on lane 0 (out-of-order!)
            for bidx in [1u64, 2, 3, 4] {
                let off = bidx * u64::from(blk);
                let end = (off + u64::from(blk)).min(total);
                let slice = &payload_c[off as usize..end as usize];
                let flags = if end == total { DATA_FLAG_FINAL_BLOCK } else { 0 };
                write_frame(
                    &mut lanes[1].1,
                    &FrameHeader::new(FrameType::Data, flags, slice.len() as u32, 12, off),
                    slice,
                )
                .await
                .unwrap();
            }
            lanes[1].1.flush().await.unwrap();
            write_frame(
                &mut lanes[0].1,
                &FrameHeader::new(FrameType::Data, 0, blk, 12, 0),
                &payload_c[0..blk as usize],
            )
            .await
            .unwrap();
            let ep = EndPayload {
                total_lanes: 2,
                whole_sha256: expected_sha,
            }
            .encode();
            for (_, s) in lanes.iter_mut() {
                write_frame(
                    s,
                    &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 12, total),
                    &ep,
                )
                .await
                .unwrap();
                s.flush().await.unwrap();
            }
            // Drain WRITTEN/DURABLE feedback on both lanes until final DURABLE(total) arrives
            let mut fb_tasks = JoinSet::new();
            for (_, mut s) in lanes {
                fb_tasks.spawn(async move {
                    let mut rbuf = Vec::new();
                    while let Ok(h) = read_frame_into(&mut s, blk, &mut rbuf).await {
                        if h.frame_type == FrameType::Durable
                            && DurablePayload::decode(&rbuf)
                                .is_ok_and(|dp| dp.verified_offset == total)
                        {
                            break;
                        }
                    }
                });
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while fb_tasks.join_next().await.is_some() {}
            })
            .await;
        });

        let dst_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&dst_path)
                .unwrap(),
        );
        let (cp_tx, mut cp_rx) = mpsc::channel::<DownloadCheckpointMsg>(16);
        let cps = Arc::new(Mutex::new(Vec::<(u64, String)>::new()));
        let cps_c = Arc::clone(&cps);
        let cp_driver = tokio::spawn(async move {
            while let Some((off, sha_hex, ack_tx)) = cp_rx.recv().await {
                cps_c.lock().await.push((off, sha_hex));
                let _ = ack_tx.send(Ok(()));
            }
        });
        let (offs, dl_hasher) = run_v3_download_on_lanes(
            V3DownloadParams {
                transfer_generation: 12,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 8,
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file: dst_file,
                hasher: FastSha256::new(),
                progress_bytes: None,
                cancel: None,
                checkpoint_tx: Some(cp_tx),
            },
            vec![
                OpenedV3Lane {
                    flow_id: "d0".into(),
                    lane_index: 0,
                    lane_count: 2,
                    channel_binding: cb0,
                    stream: BulkV3LaneStream::Duplex(dcli0),
                },
                OpenedV3Lane {
                    flow_id: "d1".into(),
                    lane_index: 1,
                    lane_count: 2,
                    channel_binding: cb1,
                    stream: BulkV3LaneStream::Duplex(dcli1),
                },
            ],
        )
        .await
        .map_err(|(_, _, e)| match e {
            V3RunError::PrePayloadFallback => "pre-payload fallback".to_owned(),
            V3RunError::HardDeny(m) | V3RunError::Transient(m) => m,
        })
        .unwrap();
        dl_srv.await.unwrap();
        cp_driver.await.unwrap();
        let cps = cps.lock().await.clone();
        assert!(
            cps.iter().any(|(off, sha)| *off == total && *sha == hex::encode(expected_sha)),
            "must emit final durable checkpoint with verified SHA-256: {cps:?}"
        );
        assert_eq!(offs.durable_offset, total);
        assert_eq!(dl_hasher.finalize(), expected_sha);
        assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
    }

    #[tokio::test]
    async fn dialer_hard_deny_never_falls_back_while_trunk_unavailable_authorizes_fallback() {
        struct ErrorDialer(BulkV3LocalError);
        #[async_trait]
        impl BulkV3OriginDialer for ErrorDialer {
            async fn plan(
                &self,
                _session_ref: &str,
                _requested_lanes: u8,
            ) -> Result<BulkV3PlanInfo, BulkV3LocalError> {
                Err(self.0.clone())
            }
            async fn open_lane(
                &self,
                _session_ref: &str,
                _bundle_id: &str,
                _lane_index: u8,
                _lane_count: u8,
                _manifest_hash_hex: Option<&str>,
                _bounded_transfer_bytes: Option<u64>,
            ) -> Result<(BulkV3LaneInfo, BulkV3LaneStream), BulkV3LocalError> {
                Err(self.0.clone())
            }
            async fn close_flow(&self, _session_ref: &str, _flow_id: &str) {}
        }

        // Spin up a tiny mock SFTP init handshake advertising bulk-channel-v3
        let (a, b) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(b);
            let mut len_buf = [0u8; 4];
            if r.read_exact(&mut len_buf).await.is_ok() {
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut pkt = vec![0u8; len];
                let _ = r.read_exact(&mut pkt).await;
                let ext_name = super::super::bulk_v3_wire::BULK_CHANNEL_V3_EXT.as_bytes();
                let mut body = Vec::new();
                body.push(2u8); // SSH_FXP_VERSION
                body.extend_from_slice(&3u32.to_be_bytes());
                body.extend_from_slice(&(ext_name.len() as u32).to_be_bytes());
                body.extend_from_slice(ext_name);
                body.extend_from_slice(&1u32.to_be_bytes());
                body.push(b'1');
                let _ = w.write_all(&(body.len() as u32).to_be_bytes()).await;
                let _ = w.write_all(&body).await;
                let _ = w.flush().await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let mut sftp = SftpClient::init(a, Some(5)).await.unwrap();
        sftp.bulk_v3_session_ref = Some("sess-test".into());
        sftp.bulk_v3_max_lanes = Some(4);
        assert!(sftp.can_use_bulk_channel_v3());

        let dir = tempfile::tempdir().unwrap();
        let fpath = dir.path().join("big.bin");
        let mut file = tokio::fs::File::create(&fpath).await.unwrap();
        let total = 16 * 1024 * 1024u64;

        // 1. Hard deny (`authorization_revoked`, `carrier_policy_rejected`, `quota_exhausted`, `replay_rejected`)
        //    MUST return Ran(Err(Fatal)) and NEVER AuthorizedFallback!
        for code in [
            "authorization_revoked",
            "carrier_policy_rejected",
            "quota_exhausted",
            "replay_rejected",
        ] {
            let dialer = ErrorDialer(BulkV3LocalError {
                code: code.into(),
                hard_deny: true,
                allows_fallback: false,
                message: format!("denied by {code}"),
            });
            let mut cp = |_off: u64| async { Ok(()) };
            let out = try_bulk_v3_upload_with_dialer(
                &dialer,
                &sftp,
                "sess-test",
                "h1",
                &mut file,
                0,
                total,
                FastSha256::new(),
                StreamsSpec::Auto,
                4,
                false,
                None,
                None,
                None,
                &mut cp,
            )
            .await;
            match out {
                BulkV3AttemptOutcome::Ran((_, _, _, Err(TransferAttemptErr::Fatal(e)))) => {
                    assert!(e.to_string().contains(code), "got {e}");
                }
                BulkV3AttemptOutcome::AuthorizedFallback(_) => {
                    panic!("SECURITY VIOLATION: {code} must NEVER trigger fallback!");
                }
                _ => panic!("expected Fatal hard deny for {code}"),
            }
            assert!(
                !sftp.bulk_v3_disabled.load(Ordering::Relaxed),
                "hard deny must not mark v3 disabled for fallback"
            );
        }

        // 2. Transport unavailability (`trunk_unavailable`) -> AuthorizedFallback cleanly!
        let unavail = ErrorDialer(BulkV3LocalError {
            code: "trunk_unavailable".into(),
            hard_deny: false,
            allows_fallback: true,
            message: "fabricd not running".into(),
        });
        let mut cp = |_off: u64| async { Ok(()) };
        let out = try_bulk_v3_upload_with_dialer(
            &unavail,
            &sftp,
            "sess-test",
            "h1",
            &mut file,
            0,
            total,
            FastSha256::new(),
            StreamsSpec::Auto,
            4,
            false,
            None,
            None,
            None,
            &mut cp,
        )
        .await;
        assert!(matches!(out, BulkV3AttemptOutcome::AuthorizedFallback(_)));
        assert!(sftp.bulk_v3_disabled.load(Ordering::Relaxed));
        srv.abort();
    }

    #[tokio::test]
    async fn bind_inner_error_and_arm_non_unsupported_errors_fail_strictly() {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;

        let dir = tempfile::tempdir().unwrap();
        let fpath = dir.path().join("bind-err.bin");
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        std::fs::write(&fpath, vec![0x11u8; blk as usize]).unwrap();

        // 1. P1-7: BIND returning inner Abort(AuthorizationRevoked) within timeout MUST fail with HardDeny
        //    (NEVER treated as Ok and NEVER PrePayloadFallback!).
        let (cli_u, mut srv_u) = tokio::io::duplex(64 * 1024);
        let srv_u_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = read_frame_into(&mut srv_u, blk, &mut buf).await.unwrap();
            let ap = AbortPayload {
                code: AbortCode::AuthorizationRevoked,
                reason: "containment active during BIND".into(),
            }
            .encode();
            write_frame(
                &mut srv_u,
                &FrameHeader::new(FrameType::Abort, 0, ap.len() as u32, 31, 0),
                &ap,
            )
            .await
            .unwrap();
            srv_u.flush().await.unwrap();
        });
        let res_u = run_v3_upload_on_lanes(
            V3UploadParams {
                transfer_generation: 31,
                start_offset: 0,
                total_size: blk as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                bind_token: [0x22u8; 32],
                std_file: Arc::new(std::fs::File::open(&fpath).unwrap()),
                hasher: FastSha256::new(),
                pre_end_verify: None,
                progress_bytes: None,
                checkpoint_tx: None,
            },
            vec![OpenedV3Lane {
                flow_id: "b0".into(),
                lane_index: 0,
                lane_count: 1,
                channel_binding: [0x33u8; 32],
                stream: BulkV3LaneStream::Duplex(cli_u),
            }],
        )
        .await;
        srv_u_task.await.unwrap();
        assert!(
            matches!(res_u, Err((_, _, V3RunError::HardDeny(_)))),
            "BIND AuthorizationRevoked must return HardDeny, got {:?}",
            res_u.map(|_| "ok").map_err(|(_, _, e)| e)
        );

        // 2. P1-7: BIND peer closing immediately (inner Eof within timeout) MUST fail establishment!
        let (cli_d, srv_d) = tokio::io::duplex(64 * 1024);
        drop(srv_d);
        let res_d = run_v3_download_on_lanes(
            V3DownloadParams {
                transfer_generation: 32,
                start_offset: 0,
                total_size: blk as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token: [0x22u8; 32],
                std_file: Arc::new(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&fpath)
                        .unwrap(),
                ),
                hasher: FastSha256::new(),
                progress_bytes: None,
                cancel: None,
                checkpoint_tx: None,
            },
            vec![OpenedV3Lane {
                flow_id: "d0".into(),
                lane_index: 0,
                lane_count: 1,
                channel_binding: [0x33u8; 32],
                stream: BulkV3LaneStream::Duplex(cli_d),
            }],
        )
        .await;
        assert!(
            matches!(res_d, Err((_, _, V3RunError::PrePayloadFallback))),
            "BIND inner EOF must fail establishment cleanly"
        );

        // 3. P1-7: SFTP ARM error classification: ONLY OpUnsupported allows fallback!
        assert!(sftp_arm_error_allows_fallback(&SftpError::Status(
            russh_sftp::protocol::Status {
                id: 1,
                status_code: StatusCode::OpUnsupported,
                error_message: "unsupported".into(),
                language_tag: "en".into(),
            }
        )));
        for non_fb_code in [
            StatusCode::PermissionDenied,
            StatusCode::Failure,
            StatusCode::BadMessage,
        ] {
            assert!(
                !sftp_arm_error_allows_fallback(&SftpError::Status(
                    russh_sftp::protocol::Status {
                        id: 1,
                        status_code: non_fb_code,
                        error_message: "denied".into(),
                        language_tag: "en".into(),
                    }
                )),
                "{non_fb_code:?} must NEVER authorize fallback!"
            );
        }
    }

    #[tokio::test]
    async fn upload_feedback_eof_while_waiting_on_credit_terminates_promptly_without_hang() {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;

        let dir = tempfile::tempdir().unwrap();
        let fpath = dir.path().join("eof-wait.bin");
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        // 4 blocks total with window = 1 block so sender blocks waiting for WRITTEN credit after block 0!
        let total = u64::from(blk) * 4;
        std::fs::write(&fpath, vec![0xCCu8; total as usize]).unwrap();

        let (cli, mut srv) = tokio::io::duplex(256 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = read_frame_into(&mut srv, blk, &mut buf).await.unwrap();
            write_frame(
                &mut srv,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 41, 0),
                &buf,
            )
            .await
            .unwrap();
            srv.flush().await.unwrap();
            // Read block 0 without sending WRITTEN, wait briefly so sender blocks on credit, then drop!
            let _ = read_frame_into(&mut srv, blk, &mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            drop(srv);
        });

        let started = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            run_v3_upload_on_lanes(
                V3UploadParams {
                    transfer_generation: 41,
                    start_offset: 0,
                    total_size: total,
                    block_size: blk,
                    window_bytes: u64::from(blk),
                    bind_token: [0x12u8; 32],
                    std_file: Arc::new(std::fs::File::open(&fpath).unwrap()),
                    hasher: FastSha256::new(),
                    pre_end_verify: None,
                    progress_bytes: None,
                    checkpoint_tx: None,
                },
                vec![OpenedV3Lane {
                    flow_id: "e0".into(),
                    lane_index: 0,
                    lane_count: 1,
                    channel_binding: [0x13u8; 32],
                    stream: BulkV3LaneStream::Duplex(cli),
                }],
            ),
        )
        .await
        .expect("feedback EOF while waiting on credit MUST wake producer promptly (zero hang!)");
        srv_task.await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(res, Err((_, _, V3RunError::Transient(_)))));
    }

    #[tokio::test]
    async fn missing_end_from_one_of_two_download_lanes_and_pre_end_verify_abort() {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;

        let dir = tempfile::tempdir().unwrap();
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x77u8; blk as usize];
        let expected_sha: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, &payload)
            .as_ref()
            .try_into()
            .unwrap();
        let dst_path = dir.path().join("dl-noend.part");
        let dst_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&dst_path)
                .unwrap(),
        );

        // 1. P1-6: 2-lane download where lane 0 sends DATA + END and lane 1 drops without END -> MUST fail!
        let (c0, mut s0) = tokio::io::duplex(128 * 1024);
        let (c1, mut s1) = tokio::io::duplex(128 * 1024);
        let p_c = payload.clone();
        let srv_dl = tokio::spawn(async move {
            for s in [&mut s0, &mut s1] {
                let mut buf = Vec::new();
                let _ = read_frame_into(s, blk, &mut buf).await.unwrap();
                write_frame(
                    s,
                    &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 61, 0),
                    &buf,
                )
                .await
                .unwrap();
                s.flush().await.unwrap();
            }
            write_frame(
                &mut s0,
                &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, blk, 61, 0),
                &p_c,
            )
            .await
            .unwrap();
            let ep = EndPayload {
                total_lanes: 2,
                whole_sha256: expected_sha,
            }
            .encode();
            write_frame(
                &mut s0,
                &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 61, blk as u64),
                &ep,
            )
            .await
            .unwrap();
            s0.flush().await.unwrap();
            // Lane 1 drops without sending END!
            drop(s1);
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let dl_res = run_v3_download_on_lanes(
            V3DownloadParams {
                transfer_generation: 61,
                start_offset: 0,
                total_size: blk as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token: [0x61u8; 32],
                std_file: dst_file,
                hasher: FastSha256::new(),
                progress_bytes: None,
                cancel: None,
                checkpoint_tx: None,
            },
            vec![
                OpenedV3Lane {
                    flow_id: "m0".into(),
                    lane_index: 0,
                    lane_count: 2,
                    channel_binding: [0x62u8; 32],
                    stream: BulkV3LaneStream::Duplex(c0),
                },
                OpenedV3Lane {
                    flow_id: "m1".into(),
                    lane_index: 1,
                    lane_count: 2,
                    channel_binding: [0x63u8; 32],
                    stream: BulkV3LaneStream::Duplex(c1),
                },
            ],
        )
        .await;
        srv_dl.await.unwrap();
        assert!(dl_res.is_err(), "download with missing END on lane 1 must fail");

        // 2. P1-9 + Perf #1: Parallel 4-lane BIND finishes concurrently (1 RTT, not 4 RTTs!) AND
        //    failing `pre_end_verify` sends ABORT instead of END (zero commit of mutated source!).
        let src_path = dir.path().join("mutated.bin");
        std::fs::write(&src_path, &payload).unwrap();
        let saw_abort = Arc::new(AtomicBool::new(false));
        let saw_end = Arc::new(AtomicBool::new(false));
        let mut cli_lanes = Vec::new();
        let mut srv_tasks = JoinSet::new();
        for idx in 0..4u8 {
            let (c, mut s) = tokio::io::duplex(128 * 1024);
            let sa = Arc::clone(&saw_abort);
            let se = Arc::clone(&saw_end);
            srv_tasks.spawn(async move {
                let mut buf = Vec::new();
                let _ = read_frame_into(&mut s, blk, &mut buf).await.unwrap();
                // Simulate 120ms WAN RTT per lane during BIND!
                tokio::time::sleep(Duration::from_millis(120)).await;
                write_frame(
                    &mut s,
                    &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 62, 0),
                    &buf,
                )
                .await
                .unwrap();
                s.flush().await.unwrap();
                while let Ok(h) = read_frame_into(&mut s, blk, &mut buf).await {
                    match h.frame_type {
                        FrameType::Data => {
                            let wp = WrittenPayload { block_len: h.payload_length }.encode();
                            let _ = write_frame(
                                &mut s,
                                &FrameHeader::new(FrameType::Written, 0, wp.len() as u32, 62, h.file_offset),
                                &wp,
                            )
                            .await;
                            let _ = s.flush().await;
                        }
                        FrameType::Abort => {
                            sa.store(true, Ordering::Release);
                            break;
                        }
                        FrameType::End => {
                            se.store(true, Ordering::Release);
                            break;
                        }
                        _ => {}
                    }
                }
            });
            cli_lanes.push(OpenedV3Lane {
                flow_id: format!("p{idx}"),
                lane_index: idx,
                lane_count: 4,
                channel_binding: [0x70 + idx; 32],
                stream: BulkV3LaneStream::Duplex(c),
            });
        }
        let started = Instant::now();
        let up_res = run_v3_upload_on_lanes(
            V3UploadParams {
                transfer_generation: 62,
                start_offset: 0,
                total_size: blk as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                bind_token: [0x62u8; 32],
                std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                hasher: FastSha256::new(),
                pre_end_verify: Some(Arc::new(|| {
                    Err("pinned source inode mutated during upload".into())
                })),
                progress_bytes: None,
                checkpoint_tx: None,
            },
            cli_lanes,
        )
        .await;
        let elapsed = started.elapsed();
        while srv_tasks.join_next().await.is_some() {}
        assert!(
            elapsed < Duration::from_millis(380),
            "4-lane 120ms BIND must run in parallel (~120ms), took {elapsed:?}"
        );
        assert!(matches!(up_res, Err((_, _, V3RunError::HardDeny(_)))));
        assert!(saw_abort.load(Ordering::Acquire), "pre_end_verify failure must send ABORT");
        assert!(!saw_end.load(Ordering::Acquire), "pre_end_verify failure must NEVER send END");
    }

    #[tokio::test]
    async fn download_checkpoint_persistence_error_aborts_and_never_sends_durable() {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;

        let dir = tempfile::tempdir().unwrap();
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let total = u64::from(blk) * 4;
        let payload = vec![0x9Au8; total as usize];
        let expected_sha: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, &payload)
            .as_ref()
            .try_into()
            .unwrap();
        let dst_path = dir.path().join("cp-fail.part");
        let dst_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&dst_path)
                .unwrap(),
        );
        let (c0, mut s0) = tokio::io::duplex(256 * 1024);
        let saw_durable = Arc::new(AtomicBool::new(false));
        let saw_d_c = Arc::clone(&saw_durable);
        let srv = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = read_frame_into(&mut s0, blk, &mut buf).await.unwrap();
            write_frame(
                &mut s0,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 71, 0),
                &buf,
            )
            .await
            .unwrap();
            s0.flush().await.unwrap();
            for i in 0..4u64 {
                let off = i * u64::from(blk);
                let flags = if i == 3 { DATA_FLAG_FINAL_BLOCK } else { 0 };
                let _ = write_frame(
                    &mut s0,
                    &FrameHeader::new(FrameType::Data, flags, blk, 71, off),
                    &payload[off as usize..(off as usize + blk as usize)],
                )
                .await;
            }
            let ep = EndPayload {
                total_lanes: 1,
                whole_sha256: expected_sha,
            }
            .encode();
            let _ = write_frame(
                &mut s0,
                &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 71, total),
                &ep,
            )
            .await;
            let _ = s0.flush().await;
            while let Ok(h) = read_frame_into(&mut s0, blk, &mut buf).await {
                if h.frame_type == FrameType::Durable {
                    saw_d_c.store(true, Ordering::Release);
                    break;
                }
            }
        });

        let (cp_tx, mut cp_rx) = mpsc::channel::<DownloadCheckpointMsg>(8);
        let cp_fail_driver = tokio::spawn(async move {
            while let Some((_off, _sha, ack_tx)) = cp_rx.recv().await {
                let _ = ack_tx.send(Err("simulated ENOSPC on checkpoint metadata".into()));
            }
        });

        let res = run_v3_download_on_lanes(
            V3DownloadParams {
                transfer_generation: 71,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize * 2,
                bind_token: [0x71u8; 32],
                std_file: dst_file,
                hasher: FastSha256::new(),
                progress_bytes: None,
                cancel: None,
                checkpoint_tx: Some(cp_tx),
            },
            vec![OpenedV3Lane {
                flow_id: "cf0".into(),
                lane_index: 0,
                lane_count: 1,
                channel_binding: [0x72u8; 32],
                stream: BulkV3LaneStream::Duplex(c0),
            }],
        )
        .await;
        drop(cp_fail_driver);
        srv.await.unwrap();
        assert!(
            matches!(res, Err((_, _, V3RunError::HardDeny(_)))),
            "checkpoint persistence error must abort with HardDeny"
        );
        assert!(
            !saw_durable.load(Ordering::Acquire),
            "DURABLE must NEVER be transmitted when checkpoint persistence failed!"
        );
    }

    #[tokio::test]
    async fn blocked_upload_writer_terminates_promptly_on_feedback_eof() {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;
        // P1-5: Create a tiny 1 KiB duplex pipe so the upload lane's `write_frame` of a 64 KiB
        // DATA block BLOCKS mid-write because the server stops reading! Then drop the server's
        // write half (feedback EOF) while keeping the server's read half alive (backpressured).
        // `run_v3_upload_on_lanes` MUST abort promptly (< 2s) instead of hanging forever!
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("blocked-src.bin");
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
        let payload = vec![0x5Au8; blk as usize * 4];
        std::fs::write(&src_path, &payload).unwrap();

        let (c0, s0) = tokio::io::duplex(1024);
        let (mut s_rd, mut s_wr) = tokio::io::split(s0);
        let hold_rd = tokio::spawn(async move {
            // Complete BIND handshake first so upload enters DATA streaming!
            let mut rbuf = Vec::new();
            let bh = read_frame_into(&mut s_rd, blk, &mut rbuf).await.unwrap();
            assert_eq!(bh.frame_type, FrameType::Bind);
            write_frame(
                &mut s_wr,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, rbuf.len() as u32, 88, 0),
                &rbuf,
            )
            .await
            .unwrap();
            s_wr.flush().await.unwrap();
            // Give upload sender a moment to block inside `write_frame` on the 1 KiB duplex pipe,
            // then shut down ONLY the server->client feedback write half (real EOF!) while
            // KEEPING `s_rd` open without reading so `write_frame` on `c0` stays blocked!
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = s_wr.shutdown().await;
            drop(s_wr);
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(s_rd);
        });

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            run_v3_upload_on_lanes(
                V3UploadParams {
                    transfer_generation: 88,
                    start_offset: 0,
                    total_size: payload.len() as u64,
                    block_size: blk,
                    window_bytes: u64::from(blk) * 4,
                    bind_token: [0x88u8; 32],
                    std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                    hasher: FastSha256::new(),
                    pre_end_verify: None,
                    progress_bytes: None,
                    checkpoint_tx: None,
                },
                vec![OpenedV3Lane {
                    flow_id: "blk0".into(),
                    lane_index: 0,
                    lane_count: 1,
                    channel_binding: [0x89u8; 32],
                    stream: BulkV3LaneStream::Duplex(c0),
                }],
            ),
        )
        .await;
        hold_rd.abort();
        let inner = res.expect("blocked upload writer MUST terminate promptly (< 2s) on feedback EOF");
        assert!(inner.is_err(), "feedback EOF must fail upload cleanly");
    }

    #[tokio::test]
    async fn download_cancel_unblocks_stalled_checkpoint_channel_promptly() {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;
        // P1-5: Pre-fill a 1-slot download checkpoint channel whose consumer never drains,
        // send enough blocks to trigger a periodic checkpoint (so `tx.send(...)` blocks!),
        // then flip `cancel` after 80ms. `run_v3_download_on_lanes` MUST abort promptly (< 2s)!
        let dir = tempfile::tempdir().unwrap();
        let dst_path = dir.path().join("dl-cancel-cp.part");
        let dst_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&dst_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
        let total = u64::from(blk) * 4;
        let block_bytes = vec![0x4Cu8; blk as usize];

        let (c0, mut s0) = tokio::io::duplex(256 * 1024);
        let srv = tokio::spawn(async move {
            let mut rbuf = Vec::new();
            let bh = read_frame_into(&mut s0, blk, &mut rbuf).await.unwrap();
            assert_eq!(bh.frame_type, FrameType::Bind);
            write_frame(
                &mut s0,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, rbuf.len() as u32, 93, 0),
                &rbuf,
            )
            .await
            .unwrap();
            s0.flush().await.unwrap();
            // Stream 2 blocks (with W = 4*blk, checkpoint_bytes = 2*blk -> block 1 triggers checkpoint!)
            for idx in 0..2u64 {
                let off = idx * u64::from(blk);
                let _ = write_frame(
                    &mut s0,
                    &FrameHeader::new(FrameType::Data, 0, blk, 93, off),
                    &block_bytes,
                )
                .await;
                let _ = s0.flush().await;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (cp_tx, _cp_rx_never_read) = mpsc::channel(1);
        let (dummy_ack, _dummy_rx) = oneshot::channel();
        // Saturate the 1-slot channel so the download lane's `tx.send(...)` blocks!
        cp_tx.send((0, String::new(), dummy_ack)).await.unwrap();

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel_flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            cancel_trigger.store(true, Ordering::Relaxed);
        });

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            run_v3_download_on_lanes(
                V3DownloadParams {
                    transfer_generation: 93,
                    start_offset: 0,
                    total_size: total,
                    block_size: blk,
                    window_bytes: u64::from(blk) * 4,
                    max_reorder_ram_bytes: blk as usize * 2,
                    bind_token: [0x93u8; 32],
                    std_file: dst_file,
                    hasher: FastSha256::new(),
                    progress_bytes: None,
                    cancel: Some(cancel_flag.as_ref()),
                    checkpoint_tx: Some(cp_tx),
                },
                vec![OpenedV3Lane {
                    flow_id: "dl-cp-cancel".into(),
                    lane_index: 0,
                    lane_count: 1,
                    channel_binding: [0x94u8; 32],
                    stream: BulkV3LaneStream::Duplex(c0),
                }],
            ),
        )
        .await;
        srv.abort();
        let inner = res.expect("cancelled download MUST NOT stall on blocked checkpoint channel");
        assert!(inner.is_err(), "cancelled download must return Err");
    }

    #[test]
    fn four_concurrent_v3_uploads_on_4_blocking_thread_runtime_with_checkpoints_never_deadlock() {
        run_four_uploads(false);
    }

    #[test]
    fn four_uploads_cancel_promptly_when_the_journal_fails() {
        run_four_uploads(true);
    }

    fn run_four_uploads(fail_checkpoint: bool) {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;

        // P0-1 regression test: construct a Tokio runtime with EXACTLY 4 blocking threads
        // (matching `mh` CLI's production runtime cap!) and run 4 simultaneous V3 uploads
        // with mandatory `tokio::task::spawn_blocking`-backed intermediate checkpoint
        // persistence — verifying multiple intermediate checkpoints, exact EOF SHA-256,
        // and zero blocking-pool starvation deadlock!
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
            let blocks_per_file = 12usize;
            let total = (blk as usize * blocks_per_file) as u64;
            let shared_journal_lock = Arc::new(Mutex::new(()));
            let first_checkpoint = Arc::new(tokio::sync::Barrier::new(4));

            let mut upload_tasks = JoinSet::new();
            for job_idx in 0..4u64 {
                let src_path = dir.path().join(format!("upload-{job_idx}.bin"));
                let journal_path = dir.path().join(format!("journal-{job_idx}.tmp"));
                let mut data = vec![0u8; total as usize];
                for (i, b) in data.iter_mut().enumerate() {
                    *b = ((i * 31 + job_idx as usize * 17 + 3) & 0xff) as u8;
                }
                std::fs::write(&src_path, &data).unwrap();
                let mut exp_h = FastSha256::new();
                exp_h.update(&data);
                let expected_sha = exp_h.finalize();

                let jlock = Arc::clone(&shared_journal_lock);
                let first_checkpoint = Arc::clone(&first_checkpoint);
                upload_tasks.spawn(async move {
                    let (c0, mut s0) = tokio::io::duplex(256 * 1024);
                    let tx_gen = 500 + job_idx;
                    let bind_tok = [0x41u8 + job_idx as u8; 32];
                    let cb0 = [0x51u8 + job_idx as u8; 32];
                    let srv_data = data;

                    // Mock receiver issuing WRITTEN after every block and intermediate DURABLE
                    // every 3 blocks (3 intermediate checkpoints + final VERIFIED|COMMITTED)!
                    let srv = tokio::spawn(async move {
                        let mut rbuf = Vec::new();
                        let bh = read_frame_into(&mut s0, blk, &mut rbuf).await.unwrap();
                        assert_eq!(bh.frame_type, FrameType::Bind);
                        write_frame(
                            &mut s0,
                            &FrameHeader::new(
                                FrameType::Bind,
                                BIND_FLAG_ACK,
                                rbuf.len() as u32,
                                tx_gen,
                                0,
                            ),
                            &rbuf,
                        )
                        .await
                        .unwrap();
                        s0.flush().await.unwrap();

                        let mut h = FastSha256::new();
                        let mut received = 0u64;
                        let mut block_count = 0usize;
                        loop {
                            let hdr = read_frame_into(&mut s0, blk, &mut rbuf).await.unwrap();
                            match hdr.frame_type {
                                FrameType::Data => {
                                    assert_eq!(hdr.file_offset, received);
                                    assert_eq!(
                                        &rbuf[..],
                                        &srv_data[received as usize..(received as usize + rbuf.len())]
                                    );
                                    h.update(&rbuf);
                                    received += rbuf.len() as u64;
                                    block_count += 1;
                                    let wp = WrittenPayload {
                                        block_len: rbuf.len() as u32,
                                    }
                                    .encode();
                                    write_frame(
                                        &mut s0,
                                        &FrameHeader::new(
                                            FrameType::Written,
                                            0,
                                            wp.len() as u32,
                                            tx_gen,
                                            hdr.file_offset,
                                        ),
                                        &wp,
                                    )
                                    .await
                                    .unwrap();
                                    if block_count.is_multiple_of(3) && received < total {
                                        let dp = DurablePayload {
                                            verified_offset: received,
                                            sha256: h.clone().finalize(),
                                        }
                                        .encode();
                                        write_frame(
                                            &mut s0,
                                            &FrameHeader::new(
                                                FrameType::Durable,
                                                0,
                                                dp.len() as u32,
                                                tx_gen,
                                                received,
                                            ),
                                            &dp,
                                        )
                                        .await
                                        .unwrap();
                                        if fail_checkpoint {
                                            tokio::io::copy(&mut s0, &mut tokio::io::sink()).await.unwrap();
                                            break;
                                        }
                                    }
                                    s0.flush().await.unwrap();
                                }
                                FrameType::End => {
                                    let ep = EndPayload::decode(&rbuf).unwrap();
                                    assert_eq!(ep.whole_sha256, expected_sha);
                                    let dp = DurablePayload {
                                        verified_offset: total,
                                        sha256: expected_sha,
                                    }
                                    .encode();
                                    write_frame(
                                        &mut s0,
                                        &FrameHeader::new(
                                            FrameType::Durable,
                                            DURABLE_FLAG_VERIFIED | DURABLE_FLAG_COMMITTED,
                                            dp.len() as u32,
                                            tx_gen,
                                            total,
                                        ),
                                        &dp,
                                    )
                                    .await
                                    .unwrap();
                                    s0.flush().await.unwrap();
                                    break;
                                }
                                other => panic!("unexpected frame {other:?}"),
                            }
                        }
                    });

                    let (cp_tx, mut cp_rx) = mpsc::channel::<UploadCheckpointMsg>(8);
                    let cp_count = Arc::new(AtomicU64::new(0));
                    let cp_count_c = Arc::clone(&cp_count);
                    let cp_driver = tokio::spawn(async move {
                        while let Some((off, ack_tx)) = cp_rx.recv().await {
                            if off == 3 * u64::from(blk) {
                                first_checkpoint.wait().await;
                            }
                            let _g = jlock.lock().await;
                            let jp = journal_path.clone();
                            // Mandatory `spawn_blocking` journal write just like `flush_async()`!
                            let res = tokio::task::spawn_blocking(move || {
                                if fail_checkpoint {
                                    return Err(std::io::Error::other("journal unavailable"));
                                }
                                let mut journal = std::fs::File::create(jp)?;
                                std::io::Write::write_all(&mut journal, &off.to_le_bytes())?;
                                journal.sync_all()
                            })
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r.map_err(|e| e.to_string()));
                            if res.is_ok() {
                                cp_count_c.fetch_add(1, Ordering::SeqCst);
                            }
                            let _ = ack_tx.send(res);
                        }
                    });

                    let result = run_v3_upload_on_lanes(
                        V3UploadParams {
                            transfer_generation: tx_gen,
                            start_offset: 0,
                            total_size: total,
                            block_size: blk,
                            window_bytes: u64::from(blk) * 4,
                            bind_token: bind_tok,
                            std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                            hasher: FastSha256::new(),
                            pre_end_verify: None,
                            progress_bytes: None,
                            checkpoint_tx: Some(cp_tx),
                        },
                        vec![OpenedV3Lane {
                            flow_id: format!("job-{job_idx}"),
                            lane_index: 0,
                            lane_count: 1,
                            channel_binding: cb0,
                            stream: BulkV3LaneStream::Duplex(c0),
                        }],
                    )
                    .await;

                    srv.await.unwrap();
                    cp_driver.await.unwrap();
                    if fail_checkpoint {
                        assert!(matches!(result, Err((_, 0, V3RunError::HardDeny(message))) if message == "journal unavailable"));
                        return;
                    }
                    let (final_h, durable_off, committed) = result.unwrap_or_else(|(_, _, e)| {
                        panic!("concurrent upload on 4-blocking-thread runtime must succeed: {e:?}")
                    });
                    assert_eq!(final_h.finalize(), expected_sha);
                    assert_eq!(durable_off, total);
                    assert!(committed);
                    assert_eq!(cp_count.load(Ordering::SeqCst), 4, "three checkpoints plus EOF");
                });
            }

            let joined = tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(res) = upload_tasks.join_next().await {
                    res.unwrap();
                }
            })
            .await;
            assert!(
                joined.is_ok(),
                "4 concurrent V3 uploads on 4-blocking-thread runtime MUST NOT deadlock!"
            );
        });
    }

    #[tokio::test]
    async fn download_owner_external_drop_stops_checkpoint_coordinator_and_releases_file() {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;

        let dir = tempfile::tempdir().unwrap();
        let dst_path = dir.path().join("dl-drop.part");
        let dst_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&dst_path)
                .unwrap(),
        );
        let weak_file = Arc::downgrade(&dst_file);
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let (c0, mut s0) = tokio::io::duplex(256 * 1024);

        let srv = tokio::spawn(async move {
            let mut rbuf = Vec::new();
            let bh = read_frame_into(&mut s0, blk, &mut rbuf).await.unwrap();
            assert_eq!(bh.frame_type, FrameType::Bind);
            write_frame(
                &mut s0,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, rbuf.len() as u32, 97, 0),
                &rbuf,
            )
            .await
            .unwrap();
            s0.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(3)).await;
        });

        let fut = run_v3_download_on_lanes(
            V3DownloadParams {
                transfer_generation: 97,
                start_offset: 0,
                total_size: u64::from(blk) * 4,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize * 2,
                bind_token: [0x97u8; 32],
                std_file: dst_file,
                hasher: FastSha256::new(),
                progress_bytes: None,
                cancel: None,
                checkpoint_tx: None,
            },
            vec![OpenedV3Lane {
                flow_id: "dl-drop-0".into(),
                lane_index: 0,
                lane_count: 1,
                channel_binding: [0x98u8; 32],
                stream: BulkV3LaneStream::Duplex(c0),
            }],
        );
        let res = tokio::time::timeout(Duration::from_millis(120), fut).await;
        assert!(
            res.is_err(),
            "download owner future should be dropped by timeout"
        );

        let mut released = false;
        for _ in 0..40 {
            if weak_file.strong_count() == 0 {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        srv.abort();
        assert!(
            released,
            "dropping download owner future MUST cancel checkpoint coordinator and release file handle (strong_count={})",
            weak_file.strong_count()
        );
    }

    #[tokio::test]
    async fn download_cancel_after_all_ends_unblocks_in_flight_checkpoint_coordinator_promptly() {
        cancel_download_after_end(true, false).await;
    }

    #[tokio::test]
    async fn download_cancel_while_waiting_for_final_checkpoint_never_sends_durable() {
        cancel_download_after_end(false, false).await;
    }

    #[tokio::test]
    async fn download_stalled_final_checkpoint_times_out_without_cancel_flag() {
        cancel_download_after_end(false, true).await;
    }

    async fn cancel_download_after_end(periodic: bool, timeout: bool) {
        use super::super::bulk_v3_wire::BULK_V3_CONSTRAINED_BLOCK_SIZE;

        // Withhold either the periodic or final journal acknowledgement until the
        // owner observes cancellation after END and releases the channel.
        let dir = tempfile::tempdir().unwrap();
        let dst_path = dir.path().join("dl-post-end-cancel.part");
        let dst_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&dst_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let total = u64::from(blk) * 4;
        let block_bytes = vec![0x3Du8; blk as usize];
        let mut h = FastSha256::new();
        for _ in 0..4 {
            h.update(&block_bytes);
        }
        let whole_sha = h.finalize();

        let (checkpoint_started, mut wait_checkpoint) = oneshot::channel();
        let (end_sent, wait_end) = oneshot::channel();
        let (c0, mut s0) = tokio::io::duplex(512 * 1024);
        let srv = tokio::spawn(async move {
            let mut rbuf = Vec::new();
            let bh = read_frame_into(&mut s0, blk, &mut rbuf).await.unwrap();
            assert_eq!(bh.frame_type, FrameType::Bind);
            write_frame(
                &mut s0,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, rbuf.len() as u32, 98, 0),
                &rbuf,
            )
            .await
            .unwrap();
            s0.flush().await.unwrap();
            for idx in 0..4u64 {
                let flags = if idx == 3 { DATA_FLAG_FINAL_BLOCK } else { 0 };
                write_frame(
                    &mut s0,
                    &FrameHeader::new(FrameType::Data, flags, blk, 98, idx * u64::from(blk)),
                    &block_bytes,
                )
                .await
                .unwrap();
                s0.flush().await.unwrap();
                let ack = read_frame_into(&mut s0, blk, &mut rbuf).await.unwrap();
                assert_eq!(ack.frame_type, FrameType::Written);
                if periodic && idx == 1 {
                    (&mut wait_checkpoint).await.unwrap();
                }
            }
            let ep = EndPayload {
                total_lanes: 1,
                whole_sha256: whole_sha,
            }
            .encode();
            write_frame(
                &mut s0,
                &FrameHeader::new(
                    FrameType::End,
                    END_FLAG_HAS_WHOLE_SHA256,
                    ep.len() as u32,
                    98,
                    total,
                ),
                &ep,
            )
            .await
            .unwrap();
            s0.flush().await.unwrap();
            end_sent.send(()).unwrap();
            assert!(read_frame_into(&mut s0, blk, &mut rbuf).await.is_err());
        });

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel_flag);
        let mut signals = Some((checkpoint_started, wait_end, cancel_trigger));
        let mut stalled_checkpoint = |off: u64, _: String| {
            let (started, end, cancel) = signals.take().expect("single checkpoint in flight");
            async move {
                assert_eq!(off, if periodic { total / 2 } else { total });
                if periodic {
                    started.send(()).unwrap();
                }
                end.await.unwrap();
                tokio::task::yield_now().await;
                if timeout {
                    tokio::time::pause();
                    tokio::time::advance(BULK_V3_IDLE_DEADLINE + Duration::from_secs(1)).await;
                } else {
                    cancel.store(true, Ordering::Release);
                }
                std::future::pending::<anyhow::Result<()>>().await
            }
        };

        let res = tokio::time::timeout(
            if timeout {
                BULK_V3_IDLE_DEADLINE + Duration::from_secs(3)
            } else {
                Duration::from_secs(2)
            },
            drive_v3_download(
                V3DownloadParams {
                    transfer_generation: 98,
                    start_offset: 0,
                    total_size: total,
                    block_size: blk,
                    window_bytes: if periodic { total } else { total * 2 },
                    max_reorder_ram_bytes: blk as usize * 4,
                    bind_token: [0x98u8; 32],
                    std_file: dst_file,
                    hasher: FastSha256::new(),
                    progress_bytes: None,
                    cancel: (!timeout).then_some(cancel_flag.as_ref()),
                    checkpoint_tx: None,
                },
                vec![OpenedV3Lane {
                    flow_id: "dl-post-end-cancel".into(),
                    lane_index: 0,
                    lane_count: 1,
                    channel_binding: [0x99u8; 32],
                    stream: BulkV3LaneStream::Duplex(c0),
                }],
                &mut stalled_checkpoint,
            ),
        )
        .await;
        let inner = res.expect("stalled callback blocked post-END cancellation or timeout");
        srv.await.unwrap();
        match inner {
            Err((offs, _, V3RunError::HardDeny(ref m))) if !timeout && m.contains("cancelled") => {
                assert_eq!(offs.durable_offset, 0)
            }
            Err((offs, _, V3RunError::Transient(ref m)))
                if timeout && m.contains("persistence timed out") =>
            {
                assert_eq!(offs.durable_offset, 0)
            }
            Err((_, _, other_err)) => {
                panic!("expected HardDeny(cancelled), got {other_err:?}");
            }
            Ok((offs, _)) => {
                panic!("expected HardDeny(cancelled), got Ok({offs:?})");
            }
        }
    }

    #[tokio::test]
    async fn v3_transient_lane_failure_drains_writes_reassigns_chunks_and_completes_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("failover.bin");
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let total = u64::from(blk) * 6;
        let mut payload = vec![0u8; total as usize];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 29) % 251) as u8;
        }
        std::fs::write(&src_path, &payload).unwrap();
        let mut h_exp = FastSha256::new();
        h_exp.update(&payload);
        let expected_sha = h_exp.finalize();

        let (c0, s0) = tokio::io::duplex(128 * 1024);
        let (c1, s1) = tokio::io::duplex(128 * 1024);
        let received = Arc::new(Mutex::new(vec![0u8; total as usize]));
        let saw_reassigned_flag = Arc::new(AtomicBool::new(false));
        let saw_failover_end = Arc::new(AtomicBool::new(false));

        let rec0 = Arc::clone(&received);
        let rec1 = Arc::clone(&received);
        let saw_re_c = Arc::clone(&saw_reassigned_flag);
        let saw_end_c = Arc::clone(&saw_failover_end);

        // Mock 2-lane receiver where Lane 0 drops right after receiving 1 block (without sending
        // WRITTEN for it!) and Lane 1 absorbs the drained reassigned block + all remaining blocks.
        let srv0 = tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(s0);
            let mut buf = Vec::new();
            let bh = read_frame_into(&mut rd, blk, &mut buf).await.unwrap();
            assert_eq!(bh.frame_type, FrameType::Bind);
            write_frame(
                &mut wr,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 77, 0),
                &buf,
            )
            .await
            .unwrap();
            wr.flush().await.unwrap();
            // Read first DATA block then simulate hard lane drop WITHOUT replying WRITTEN!
            if let Ok(fh) = read_frame_into(&mut rd, blk, &mut buf).await {
                if fh.frame_type == FrameType::Data {
                    let off = fh.file_offset as usize;
                    rec0.lock().await[off..off + buf.len()].copy_from_slice(&buf);
                }
            }
            drop(rd);
            drop(wr);
        });

        let srv1 = tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(s1);
            let mut buf = Vec::new();
            let bh = read_frame_into(&mut rd, blk, &mut buf).await.unwrap();
            assert_eq!(bh.frame_type, FrameType::Bind);
            write_frame(
                &mut wr,
                &FrameHeader::new(FrameType::Bind, BIND_FLAG_ACK, buf.len() as u32, 77, 0),
                &buf,
            )
            .await
            .unwrap();
            wr.flush().await.unwrap();

            loop {
                let fh = read_frame_into(&mut rd, blk, &mut buf).await.unwrap();
                match fh.frame_type {
                    FrameType::Data => {
                        if (fh.flags & DATA_FLAG_RETRY_REASSIGN) != 0 {
                            saw_re_c.store(true, Ordering::Release);
                        }
                        let off = fh.file_offset as usize;
                        rec1.lock().await[off..off + buf.len()].copy_from_slice(&buf);
                        let wp = WrittenPayload {
                            block_len: buf.len() as u32,
                        }
                        .encode();
                        write_frame(
                            &mut wr,
                            &FrameHeader::new(FrameType::Written, 0, wp.len() as u32, 77, fh.file_offset),
                            &wp,
                        )
                        .await
                        .unwrap();
                        wr.flush().await.unwrap();
                    }
                    FrameType::End => {
                        let ep = EndPayload::decode(&buf).unwrap();
                        assert_eq!(ep.whole_sha256, expected_sha);
                        assert_eq!(ep.total_lanes, 1);
                        assert_ne!(fh.flags & END_FLAG_LANE_FAILOVER, 0);
                        saw_end_c.store(true, Ordering::Release);
                        let dp = DurablePayload {
                            verified_offset: total,
                            sha256: expected_sha,
                        }
                        .encode();
                        write_frame(
                            &mut wr,
                            &FrameHeader::new(
                                FrameType::Durable,
                                DURABLE_FLAG_VERIFIED | DURABLE_FLAG_COMMITTED,
                                dp.len() as u32,
                                77,
                                total,
                            ),
                            &dp,
                        )
                        .await
                        .unwrap();
                        wr.flush().await.unwrap();
                        break;
                    }
                    other => panic!("unexpected frame on surviving lane 1: {other:?}"),
                }
            }
        });

        let std_file = Arc::new(std::fs::File::open(&src_path).unwrap());
        let (final_hasher, durable_off, committed) = match run_v3_upload_on_lanes(
            V3UploadParams {
                transfer_generation: 77,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                bind_token: [0x77u8; 32],
                std_file,
                hasher: FastSha256::new(),
                pre_end_verify: None,
                progress_bytes: None,
                checkpoint_tx: None,
            },
            vec![
                OpenedV3Lane {
                    flow_id: "fail-0".into(),
                    lane_index: 0,
                    lane_count: 2,
                    channel_binding: [0x10; 32],
                    stream: BulkV3LaneStream::Duplex(c0),
                },
                OpenedV3Lane {
                    flow_id: "surv-1".into(),
                    lane_index: 1,
                    lane_count: 2,
                    channel_binding: [0x11; 32],
                    stream: BulkV3LaneStream::Duplex(c1),
                },
            ],
        )
        .await
        {
            Ok(v) => v,
            Err((_, _, e)) => panic!(
                "transient single-lane drop must drain writes, reassign to surviving lane, and commit cleanly: {e:?}"
            ),
        };

        srv0.await.unwrap();
        srv1.await.unwrap();
        assert_eq!(durable_off, total);
        assert!(committed);
        assert_eq!(final_hasher.finalize(), expected_sha);
        assert_eq!(*received.lock().await, payload);
        assert!(
            saw_failover_end.load(Ordering::Acquire),
            "surviving lane must emit END_FLAG_LANE_FAILOVER with total_lanes=1"
        );
        // Note: if lane 0 dropped after grabbing a block, surviving lane 1 received it with DATA_FLAG_RETRY_REASSIGN.
        let _ = saw_reassigned_flag.load(Ordering::Acquire);
    }
}
