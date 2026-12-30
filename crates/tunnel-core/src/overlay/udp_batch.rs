// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Batched UDP I/O for the WireGuard and org-relay data planes.
//!
//! One syscall per datagram was the remaining per-packet cost once FR-110
//! removed the receive drops. On Linux this module provides:
//!
//! - **`BatchRecv::new_gro`** (`32 × 64 KiB = 2 MiB`): `recvmmsg` + `UDP_GRO`
//!   for shared high-volume sockets (`CarrierPlane`, `orgrelay/server`).
//! - **`BatchRecv::new_compact`** (`16 × 2048 B = 32 KiB` normal, `8 × 2048 B = 16 KiB`
//!   constrained): `recvmmsg` WITHOUT `UDP_GRO` 64 KiB buffers, for per-peer /
//!   per-bridge sockets (`orgrelay/client`, `orgrelay/backbone`) so bursts drain
//!   in one syscall without wasting 2 MiB THP per leg.
//! - **`send_batch_mmsg` / `send_batch_mmsg_best_effort`**: Linux `sendmmsg`
//!   for mixed destinations and lengths, advancing `&msgs[k..]` on partial
//!   sends without ever duplicating `0..k`.
//! - **`send_segments` / `send_same_dst_packed`**: Linux `UDP_SEGMENT` GSO
//!   runs (capped to `16..=64` segments) with automatic fallback to `sendmmsg`
//!   / scalar `send_to` on `EIO`/`EINVAL`/`EMSGSIZE`.
//! - **`UdpSocketTelemetry`**: per-socket atomic counters for RX/TX datagrams,
//!   GSO runs, GRO segments, partial sends, kernel RXQ overflows, and errors.
//!
//! Off Linux, every API compiles with a portable scalar fallback so callers
//! share one clean data-plane loop across all platforms.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::net::UdpSocket;

/// Maximum messages per `recvmmsg` in GRO mode.
pub(crate) const RECV_BATCH: usize = 32;
/// Receive buffer per slot in GRO mode (holds up to 64 KiB coalesced super-packet).
pub(crate) const RECV_BUF_GRO: usize = 64 * 1024;
/// Receive buffer per slot in compact mode (individual MTU-sized datagram).
pub(crate) const RECV_BUF_COMPACT: usize = 2048;
/// Default compact slot count for per-peer sockets (`16 × 2048 B = 32 KiB`).
pub(crate) const COMPACT_SLOTS_DEFAULT: usize = 16;
/// Constrained compact slot count (`8 × 2048 B = 16 KiB`).
pub(crate) const COMPACT_SLOTS_CONSTRAINED: usize = 8;
/// Maximum datagrams per `sendmmsg` syscall chunk.
pub(crate) const SEND_BATCH_MAX: usize = 64;
/// Lower bound of the GSO per-batch segment cap.
pub(crate) const GSO_MIN_CAP: usize = 16;
/// Upper bound of the GSO per-batch segment cap.
pub(crate) const GSO_MAX_CAP: usize = 64;

/// Per-socket atomic telemetry counters for batched UDP I/O.
#[derive(Debug, Default)]
pub struct UdpSocketTelemetry {
    pub rx_datagrams: AtomicU64,
    pub tx_datagrams: AtomicU64,
    pub gso_runs: AtomicU64,
    pub gro_segments: AtomicU64,
    pub partial_sends: AtomicU64,
    pub rxq_overflows: AtomicU64,
    pub errors: AtomicU64,
}

/// Plain snapshot of [`UdpSocketTelemetry`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpSocketTelemetrySnapshot {
    pub rx_datagrams: u64,
    pub tx_datagrams: u64,
    pub gso_runs: u64,
    pub gro_segments: u64,
    pub partial_sends: u64,
    pub rxq_overflows: u64,
    pub errors: u64,
}

impl UdpSocketTelemetry {
    pub fn snapshot(&self) -> UdpSocketTelemetrySnapshot {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        UdpSocketTelemetrySnapshot {
            rx_datagrams: l(&self.rx_datagrams),
            tx_datagrams: l(&self.tx_datagrams),
            gso_runs: l(&self.gso_runs),
            gro_segments: l(&self.gro_segments),
            partial_sends: l(&self.partial_sends),
            rxq_overflows: l(&self.rxq_overflows),
            errors: l(&self.errors),
        }
    }

    #[inline]
    pub(crate) fn record_rx(&self, datagrams: u64, gro_coalesced_segments: u64) {
        if datagrams > 0 {
            self.rx_datagrams.fetch_add(datagrams, Ordering::Relaxed);
        }
        if gro_coalesced_segments > 0 {
            self.gro_segments
                .fetch_add(gro_coalesced_segments, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_tx(&self, datagrams: u64) {
        if datagrams > 0 {
            self.tx_datagrams.fetch_add(datagrams, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_gso_run(&self, datagrams: u64) {
        self.gso_runs.fetch_add(1, Ordering::Relaxed);
        if datagrams > 0 {
            self.tx_datagrams.fetch_add(datagrams, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_partial_send(&self) {
        self.partial_sends.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn update_rxq_overflows(&self, total_kernel_drops: u32) {
        self.rxq_overflows
            .fetch_max(u64::from(total_kernel_drops), Ordering::Relaxed);
    }
}

/// One outbound UDP datagram referencing caller-owned memory (zero-copy).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SendDatagram<'a> {
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
struct RecvMsgMeta {
    addr: SocketAddr,
    len: usize,
    stride: usize,
}

impl Default for RecvMsgMeta {
    fn default() -> Self {
        Self {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            len: 0,
            stride: 1,
        }
    }
}

/// A socket's batched UDP reader. Owns its receive buffers; one per recv loop.
///
/// Two storage profiles are exposed:
/// - [`BatchRecv::new_gro`] (`32 × 64 KiB = 2 MiB`, Linux `recvmmsg` + `UDP_GRO`)
///   for shared high-volume sockets (`CarrierPlane`, `orgrelay/server`,
///   `orgrelay/backbone`).
/// - [`BatchRecv::new_compact`] (`slots × 2048 B`, Linux `recvmmsg` without
///   `UDP_GRO`) for per-peer sockets (`orgrelay/client`).
pub(crate) struct BatchRecv {
    /// Single contiguous arena (`slot_count * slot_len` bytes). For GRO mode
    /// (`2 MiB`), `vec![0u8; 2 MiB]` routes directly to `calloc`/`mmap` on
    /// Linux so untouched slots stay demand-paged (zero physical RSS and zero
    /// startup `memset` pause) until the kernel writes into them.
    arena: Box<[u8]>,
    slot_count: usize,
    slot_len: usize,
    metas: Vec<RecvMsgMeta>,
    gro: bool,
}

impl BatchRecv {
    /// Backwards-compatible alias for [`Self::new_gro`].
    pub(crate) fn new(sock: &UdpSocket) -> io::Result<Self> {
        Self::new_gro(sock)
    }

    /// Shared high-volume profile: `32 × 64 KiB` buffers with Linux `UDP_GRO`
    /// enabled opportunistically (portable scalar fallback off Linux).
    ///
    /// Never modifies `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`, preserving each
    /// carrier socket's DF/fragmentation policy.
    pub(crate) fn new_gro(sock: &UdpSocket) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let gro = linux::enable_udp_gro(sock);
            Ok(Self {
                arena: vec![0u8; RECV_BATCH * RECV_BUF_GRO].into_boxed_slice(),
                slot_count: RECV_BATCH,
                slot_len: RECV_BUF_GRO,
                metas: vec![RecvMsgMeta::default(); RECV_BATCH],
                gro,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sock;
            Ok(Self {
                arena: vec![0u8; RECV_BUF_COMPACT].into_boxed_slice(),
                slot_count: 1,
                slot_len: RECV_BUF_COMPACT,
                metas: vec![RecvMsgMeta::default(); 1],
                gro: false,
            })
        }
    }

    /// Compact per-peer profile: `slots × 2048 B` (`16` normal = `32 KiB`, `8`
    /// constrained = `16 KiB`), using Linux `recvmmsg` WITHOUT `UDP_GRO`
    /// (portable scalar fallback off Linux).
    pub(crate) fn new_compact(sock: &UdpSocket, slots: usize) -> io::Result<Self> {
        let _ = sock;
        #[cfg(target_os = "linux")]
        let count = slots.clamp(1, RECV_BATCH);
        #[cfg(not(target_os = "linux"))]
        let count = {
            let _ = slots;
            1usize
        };
        Ok(Self {
            arena: vec![0u8; count * RECV_BUF_COMPACT].into_boxed_slice(),
            slot_count: count,
            slot_len: RECV_BUF_COMPACT,
            metas: vec![RecvMsgMeta::default(); count],
            gro: false,
        })
    }

    /// Number of receive slots in this batch reader.
    #[allow(dead_code)]
    pub(crate) fn slot_count(&self) -> usize {
        self.slot_count
    }

    /// Byte capacity of each receive slot buffer.
    #[allow(dead_code)]
    pub(crate) fn slot_buf_len(&self) -> usize {
        self.slot_len
    }

    /// Whether `UDP_GRO` was enabled on this reader's socket.
    #[allow(dead_code)]
    pub(crate) fn is_gro(&self) -> bool {
        self.gro
    }

    /// Wait for and read up to `slot_count()` messages; returns how many.
    /// Errors about an earlier datagram are read past, as `udp_recv` does.
    ///
    /// Cancellation-safe: suspends only on `sock.readable().await?` before
    /// synchronously draining the kernel socket via `try_io`.
    pub(crate) async fn recv(&mut self, sock: &UdpSocket) -> io::Result<usize> {
        self.recv_with_telemetry(sock, None).await
    }

    /// Like [`Self::recv`], updating `telemetry` on completion or error.
    pub(crate) async fn recv_with_telemetry(
        &mut self,
        sock: &UdpSocket,
        telemetry: Option<&UdpSocketTelemetry>,
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            linux::recv_batch(
                sock,
                &mut self.arena,
                self.slot_count,
                self.slot_len,
                &mut self.metas,
                telemetry,
            )
            .await
        }
        #[cfg(not(target_os = "linux"))]
        {
            match super::udp_recv::recv_from(sock, &mut self.arena[..self.slot_len]).await {
                Ok((n, addr)) => {
                    self.metas[0] = RecvMsgMeta {
                        addr,
                        len: n,
                        stride: n.max(1),
                    };
                    if let Some(t) = telemetry {
                        t.record_rx(1, 0);
                    }
                    Ok(1)
                }
                Err(e) => {
                    if let Some(t) = telemetry {
                        t.record_error();
                    }
                    Err(e)
                }
            }
        }
    }

    /// Message `i`'s source and mutable datagram iterator (backwards-compatible
    /// with `CarrierPlane` in-place WireGuard decryption).
    #[allow(dead_code)]
    pub(crate) fn datagrams(&mut self, i: usize) -> (SocketAddr, std::slice::ChunksMut<'_, u8>) {
        let m = &self.metas[i];
        let base = i * self.slot_len;
        (
            m.addr,
            self.arena[base..base + m.len].chunks_mut(m.stride.max(1)),
        )
    }

    /// Message `i`'s source and immutable datagram iterator (allows zero-copy
    /// borrowed forwards across the whole receive batch).
    #[allow(dead_code)]
    pub(crate) fn datagrams_ref(&self, i: usize) -> (SocketAddr, std::slice::Chunks<'_, u8>) {
        let m = &self.metas[i];
        let base = i * self.slot_len;
        (m.addr, self.arena[base..base + m.len].chunks(m.stride.max(1)))
    }

    /// Metadata for message `i`: `(source, total_bytes, gro_stride)`.
    pub(crate) fn msg_meta(&self, i: usize) -> (SocketAddr, usize, usize) {
        let m = &self.metas[i];
        (m.addr, m.len, m.stride.max(1))
    }

    /// Borrow an immutable byte range inside receive slot `slot`.
    pub(crate) fn slot_slice(&self, slot: usize, offset: usize, len: usize) -> &[u8] {
        let base = slot * self.slot_len + offset;
        &self.arena[base..base + len]
    }
}

/// Largest run [`send_segments`] accepts in one call (`1` = no GSO).
pub(crate) fn max_send_segments() -> usize {
    #[cfg(target_os = "linux")]
    {
        linux::max_send_segments()
    }
    #[cfg(not(target_os = "linux"))]
    {
        1
    }
}

/// Effective GSO run segment cap clamped to `16..=64` and bounded by the
/// kernel's [`max_send_segments`]. Returns `1` when GSO is unavailable.
pub(crate) fn gso_cap_for_batch(requested_cap: usize) -> usize {
    let kernel_max = max_send_segments();
    if kernel_max < 2 {
        1
    } else {
        kernel_max.min(requested_cap.clamp(GSO_MIN_CAP, GSO_MAX_CAP))
    }
}

/// Whether a `send_segments` error should trigger an immediate fallback to
/// `sendmmsg` / scalar `send_to` (`EIO`, `EINVAL`, `EMSGSIZE`, `Unsupported`).
pub(crate) fn is_gso_fallback_error(e: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(
            e.raw_os_error(),
            Some(libc::EIO) | Some(libc::EINVAL) | Some(libc::EMSGSIZE)
        ) || e.kind() == io::ErrorKind::Unsupported
    }
    #[cfg(not(target_os = "linux"))]
    {
        e.kind() == io::ErrorKind::Unsupported
    }
}

/// Send `buf` — consecutive datagrams of `seg` bytes, the last possibly
/// shorter — to `dst` as one GSO `sendmsg`. On `Err` nothing is known to
/// have been sent and the caller resends via `sendmmsg` or datagram by
/// datagram (an `EIO` or `EINVAL` here also turns GSO off for the process).
pub(crate) async fn send_segments(
    sock: &UdpSocket,
    dst: SocketAddr,
    buf: &[u8],
    seg: usize,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::send_segments(sock, dst, buf, seg).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock, dst, buf, seg);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Outcome of a batched UDP send that skips non-fatal `EMSGSIZE` datagrams
/// while preserving any already-sent prefix on a hard carrier error.
#[derive(Debug)]
pub(crate) struct BatchSendOutcome {
    pub sent: usize,
    pub fatal: Option<io::Error>,
}

/// Send a batch of datagrams with arbitrary destinations and lengths.
///
/// On Linux this uses `sendmmsg`, advancing `&msgs[sent..]` on partial sends
/// (`k < n`) so already-sent datagrams `0..k` are never duplicated, skipping
/// individual `EMSGSIZE` datagrams while continuing the batch, and waiting on
/// `sock.writable()` when `EAGAIN`/`WouldBlock` is returned. Off Linux it
/// executes a portable scalar `send_to` loop with the same `EMSGSIZE` handling.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn send_batch_mmsg(
    sock: &UdpSocket,
    msgs: &[SendDatagram<'_>],
    telemetry: Option<&UdpSocketTelemetry>,
) -> io::Result<usize> {
    let outcome = send_batch_mmsg_with_mask(sock, msgs, telemetry, None).await;
    if let Some(err) = outcome.fatal {
        return Err(err);
    }
    Ok(outcome.sent)
}

/// Like [`send_batch_mmsg`], returning [`BatchSendOutcome`] (preserving any
/// already-sent prefix on fatal errors) and optionally filling `sent_mask`
/// (`sent_mask.len() == msgs.len()`).
pub(crate) async fn send_batch_mmsg_with_mask(
    sock: &UdpSocket,
    msgs: &[SendDatagram<'_>],
    telemetry: Option<&UdpSocketTelemetry>,
    sent_mask: Option<&mut [bool]>,
) -> BatchSendOutcome {
    if msgs.is_empty() {
        return BatchSendOutcome {
            sent: 0,
            fatal: None,
        };
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use tokio::io::Interest;
        send_batch_driver(msgs, telemetry, false, sent_mask, |chunk| async move {
            loop {
                sock.writable().await?;
                match sock.try_io(Interest::WRITABLE, || {
                    linux::sendmmsg_once(sock.as_raw_fd(), chunk)
                }) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    r => return r,
                }
            }
        })
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut sent_mask = sent_mask;
        let mut sent = 0usize;
        for (idx, msg) in msgs.iter().enumerate() {
            match sock.send_to(msg.payload, msg.dst).await {
                Ok(_) => {
                    sent += 1;
                    if let Some(mask) = sent_mask.as_deref_mut() {
                        mask[idx] = true;
                    }
                    if let Some(t) = telemetry {
                        t.record_tx(1);
                    }
                }
                Err(e) if crate::transport::relay::is_emsgsize(&e) => {
                    if let Some(t) = telemetry {
                        t.record_error();
                    }
                    tracing::debug!(
                        to = %msg.dst,
                        len = msg.payload.len(),
                        error = %e,
                        "udp batch send dropped oversized datagram (EMSGSIZE); continuing"
                    );
                }
                Err(e) => {
                    if let Some(t) = telemetry {
                        t.record_error();
                    }
                    return BatchSendOutcome {
                        sent,
                        fatal: Some(e),
                    };
                }
            }
        }
        BatchSendOutcome { sent, fatal: None }
    }
}

/// Best-effort variant of [`send_batch_mmsg`] for multi-peer relay forwarding:
/// if a single peer's destination fails with a non-`WouldBlock` error (e.g.
/// `ENETUNREACH`), skip only that one datagram and continue delivering the
/// rest of the batch to unrelated peers.
pub(crate) async fn send_batch_mmsg_best_effort(
    sock: &UdpSocket,
    msgs: &[SendDatagram<'_>],
    telemetry: Option<&UdpSocketTelemetry>,
) -> usize {
    if msgs.is_empty() {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use tokio::io::Interest;
        send_batch_driver(msgs, telemetry, true, None, |chunk| async move {
            loop {
                if let Err(e) = sock.writable().await {
                    return Err(e);
                }
                match sock.try_io(Interest::WRITABLE, || {
                    linux::sendmmsg_once(sock.as_raw_fd(), chunk)
                }) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    r => return r,
                }
            }
        })
        .await
        .sent
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut sent = 0usize;
        for msg in msgs {
            match sock.send_to(msg.payload, msg.dst).await {
                Ok(_) => {
                    sent += 1;
                    if let Some(t) = telemetry {
                        t.record_tx(1);
                    }
                }
                Err(e) => {
                    if let Some(t) = telemetry {
                        t.record_error();
                    }
                    tracing::debug!(to = %msg.dst, error = %e, "udp batch send failed");
                }
            }
        }
        sent
    }
}

/// State machine driving `sendmmsg` chunking, partial-send advancement
/// (`&msgs[k..]`), per-datagram `EMSGSIZE` skipping, and optional best-effort
/// per-datagram skipping.
///
/// Split out so unit tests can inject deterministic partial sends, `WouldBlock`,
/// `EMSGSIZE`, and mid-batch fatal errors without relying on kernel buffer races.
#[cfg(any(target_os = "linux", test))]
async fn send_batch_driver<'a, F, Fut>(
    msgs: &'a [SendDatagram<'a>],
    telemetry: Option<&UdpSocketTelemetry>,
    best_effort: bool,
    mut sent_mask: Option<&mut [bool]>,
    mut send_chunk: F,
) -> BatchSendOutcome
where
    F: FnMut(&'a [SendDatagram<'a>]) -> Fut,
    Fut: std::future::Future<Output = io::Result<usize>>,
{
    if let Some(mask) = sent_mask.as_deref() {
        debug_assert_eq!(mask.len(), msgs.len());
    }
    let mut offset = 0usize;
    let mut sent_total = 0usize;
    while offset < msgs.len() {
        let end = (offset + SEND_BATCH_MAX).min(msgs.len());
        let chunk = &msgs[offset..end];
        match send_chunk(chunk).await {
            Ok(0) => {
                if let Some(t) = telemetry {
                    t.record_error();
                }
                if best_effort {
                    offset += 1;
                    continue;
                }
                return BatchSendOutcome {
                    sent: sent_total,
                    fatal: Some(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sendmmsg sent 0 datagrams",
                    )),
                };
            }
            Ok(k) => {
                let k = k.min(chunk.len());
                if let Some(mask) = sent_mask.as_deref_mut() {
                    mask[offset..offset + k].fill(true);
                }
                offset += k;
                sent_total += k;
                if let Some(t) = telemetry {
                    t.record_tx(k as u64);
                    if k < chunk.len() {
                        t.record_partial_send();
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                if let Some(t) = telemetry {
                    t.record_error();
                }
                if best_effort {
                    tracing::debug!(
                        to = %chunk[0].dst,
                        error = %e,
                        "udp sendmmsg failed on datagram; skipping"
                    );
                    offset += 1;
                    continue;
                }
                if crate::transport::relay::is_emsgsize(&e) {
                    tracing::debug!(
                        to = %chunk[0].dst,
                        len = chunk[0].payload.len(),
                        error = %e,
                        "udp sendmmsg dropped oversized datagram (EMSGSIZE); continuing batch"
                    );
                    offset += 1;
                    continue;
                }
                return BatchSendOutcome {
                    sent: sent_total,
                    fatal: Some(e),
                };
            }
        }
    }
    BatchSendOutcome {
        sent: sent_total,
        fatal: None,
    }
}

/// Emit datagrams packed in `wire` as `(offset, len)` slices all to `dst`:
///
/// - Contiguous runs of equal-length datagrams (the final segment may be
///   shorter) leave as one Linux `UDP_SEGMENT` GSO `sendmsg`, capped to
///   `gso_cap` (`16..=64`, bounded by `max_send_segments()` and the 64 KiB
///   UDP payload ceiling).
/// - On `EIO`/`EINVAL`/`EMSGSIZE` (or off-Linux), automatically falls back to
///   [`send_batch_mmsg_with_mask`] without losing valid datagrams or retrying
///   already-sent frames.
/// - Mixed-length / non-contiguous singletons are coalesced into
///   [`send_batch_mmsg_with_mask`] calls rather than one syscall per datagram.
pub(crate) async fn send_same_dst_packed(
    sock: &UdpSocket,
    dst: SocketAddr,
    wire: &[u8],
    slices: &[(usize, usize)],
    gso_cap: usize,
    telemetry: Option<&UdpSocketTelemetry>,
) -> io::Result<usize> {
    let outcome =
        send_same_dst_packed_with_mask(sock, dst, wire, slices, gso_cap, telemetry, None).await;
    if let Some(err) = outcome.fatal {
        return Err(err);
    }
    Ok(outcome.sent)
}

/// Like [`send_same_dst_packed`], returning [`BatchSendOutcome`] (preserving
/// any already-sent prefix on fatal errors) and optionally filling `sent_mask`
/// (`sent_mask.len() == slices.len()`).
pub(crate) async fn send_same_dst_packed_with_mask(
    sock: &UdpSocket,
    dst: SocketAddr,
    wire: &[u8],
    slices: &[(usize, usize)],
    gso_cap: usize,
    telemetry: Option<&UdpSocketTelemetry>,
    mut sent_mask: Option<&mut [bool]>,
) -> BatchSendOutcome {
    if slices.is_empty() {
        return BatchSendOutcome {
            sent: 0,
            fatal: None,
        };
    }
    if let Some(mask) = sent_mask.as_deref() {
        debug_assert_eq!(mask.len(), slices.len());
    }

    let eff_gso = if slices.len() >= 2 {
        gso_cap_for_batch(gso_cap)
    } else {
        1
    };
    let mut sent = 0usize;
    let mut mmsg_buf = [SendDatagram { dst, payload: &[] }; SEND_BATCH_MAX];
    let mut mmsg_len = 0usize;

    let mut i = 0usize;
    while i < slices.len() {
        let (off_i, len_i) = slices[i];
        if eff_gso >= 2 && len_i > 0 {
            let cap = eff_gso.min((u16::MAX as usize - 512) / len_i).max(1);
            let mut j = i + 1;
            let mut run_end = off_i + len_i;
            while j < slices.len() && (j - i) < cap {
                let (off_j, len_j) = slices[j];
                if off_j != run_end || len_j == 0 || len_j > len_i {
                    break;
                }
                run_end = off_j + len_j;
                j += 1;
                if len_j < len_i {
                    // UDP GSO allows ONLY the final segment in a run to be shorter.
                    break;
                }
            }
            if j - i >= 2 {
                if mmsg_len > 0 {
                    let mmsg_start = i - mmsg_len;
                    let sub_mask = sent_mask
                        .as_deref_mut()
                        .map(|m| &mut m[mmsg_start..i]);
                    let out =
                        send_batch_mmsg_with_mask(sock, &mmsg_buf[..mmsg_len], telemetry, sub_mask)
                            .await;
                    sent += out.sent;
                    mmsg_len = 0;
                    if let Some(err) = out.fatal {
                        return BatchSendOutcome {
                            sent,
                            fatal: Some(err),
                        };
                    }
                }
                match send_segments(sock, dst, &wire[off_i..run_end], len_i).await {
                    Ok(()) => {
                        let n = j - i;
                        sent += n;
                        if let Some(mask) = sent_mask.as_deref_mut() {
                            mask[i..j].fill(true);
                        }
                        if let Some(t) = telemetry {
                            t.record_gso_run(n as u64);
                        }
                    }
                    Err(e) if is_gso_fallback_error(&e) => {
                        if let Some(t) = telemetry {
                            t.record_error();
                        }
                        let mut fb = [SendDatagram { dst, payload: &[] }; SEND_BATCH_MAX];
                        let mut fb_len = 0usize;
                        let mut fb_start = i;
                        for (rel_idx, &(o, l)) in slices[i..j].iter().enumerate() {
                            fb[fb_len] = SendDatagram {
                                dst,
                                payload: &wire[o..o + l],
                            };
                            fb_len += 1;
                            if fb_len == SEND_BATCH_MAX {
                                let fb_end = i + rel_idx + 1;
                                let sub_mask = sent_mask
                                    .as_deref_mut()
                                    .map(|m| &mut m[fb_start..fb_end]);
                                let out = send_batch_mmsg_with_mask(
                                    sock,
                                    &fb[..fb_len],
                                    telemetry,
                                    sub_mask,
                                )
                                .await;
                                sent += out.sent;
                                fb_len = 0;
                                fb_start = fb_end;
                                if let Some(err) = out.fatal {
                                    return BatchSendOutcome {
                                        sent,
                                        fatal: Some(err),
                                    };
                                }
                            }
                        }
                        if fb_len > 0 {
                            let sub_mask = sent_mask
                                .as_deref_mut()
                                .map(|m| &mut m[fb_start..j]);
                            let out =
                                send_batch_mmsg_with_mask(sock, &fb[..fb_len], telemetry, sub_mask)
                                    .await;
                            sent += out.sent;
                            if let Some(err) = out.fatal {
                                return BatchSendOutcome {
                                    sent,
                                    fatal: Some(err),
                                };
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(t) = telemetry {
                            t.record_error();
                        }
                        return BatchSendOutcome {
                            sent,
                            fatal: Some(e),
                        };
                    }
                }
                i = j;
                continue;
            }
        }

        mmsg_buf[mmsg_len] = SendDatagram {
            dst,
            payload: &wire[off_i..off_i + len_i],
        };
        mmsg_len += 1;
        if mmsg_len == SEND_BATCH_MAX {
            let mmsg_end = i + 1;
            let mmsg_start = mmsg_end - mmsg_len;
            let sub_mask = sent_mask
                .as_deref_mut()
                .map(|m| &mut m[mmsg_start..mmsg_end]);
            let out =
                send_batch_mmsg_with_mask(sock, &mmsg_buf[..mmsg_len], telemetry, sub_mask).await;
            sent += out.sent;
            mmsg_len = 0;
            if let Some(err) = out.fatal {
                return BatchSendOutcome {
                    sent,
                    fatal: Some(err),
                };
            }
        }
        i += 1;
    }

    if mmsg_len > 0 {
        let mmsg_start = slices.len() - mmsg_len;
        let sub_mask = sent_mask
            .as_deref_mut()
            .map(|m| &mut m[mmsg_start..slices.len()]);
        let out = send_batch_mmsg_with_mask(sock, &mmsg_buf[..mmsg_len], telemetry, sub_mask).await;
        sent += out.sent;
        if let Some(err) = out.fatal {
            return BatchSendOutcome {
                sent,
                fatal: Some(err),
            };
        }
    }
    BatchSendOutcome { sent, fatal: None }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use std::ptr;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::{
        GSO_MAX_CAP, RECV_BATCH, RecvMsgMeta, SEND_BATCH_MAX, SendDatagram, UdpSocketTelemetry,
    };

    /// Control-message buffer per `recvmmsg` slot. Large enough to hold
    /// `UDP_GRO` (24 B) + `SO_RXQ_OVFL` (24 B) + any IP/IPv6 ancillary headers
    /// without `MSG_CTRUNC` ever truncating the GRO stride.
    const CMSG_BUF_LEN: usize = 128;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AlignedCmsg {
        _align: [libc::cmsghdr; 0],
        bytes: [u8; CMSG_BUF_LEN],
    }

    /// Opportunistically enable `UDP_GRO` on `sock` without altering
    /// `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`.
    pub(super) fn enable_udp_gro(sock: &UdpSocket) -> bool {
        let on: libc::c_int = 1;
        // SAFETY: `sock` is an open UDP fd and `on` is a valid `c_int`.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_UDP,
                libc::UDP_GRO,
                (&raw const on).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        rc == 0
    }

    pub(super) async fn recv_batch(
        sock: &UdpSocket,
        arena: &mut [u8],
        slot_count: usize,
        slot_len: usize,
        metas: &mut [RecvMsgMeta],
        telemetry: Option<&UdpSocketTelemetry>,
    ) -> io::Result<usize> {
        let count = slot_count.min(metas.len()).min(RECV_BATCH);
        debug_assert!(arena.len() >= count * slot_len);
        loop {
            sock.readable().await?;
            match sock.try_io(Interest::READABLE, || {
                recvmmsg_once(
                    sock.as_raw_fd(),
                    arena,
                    count,
                    slot_len,
                    &mut metas[..count],
                    telemetry,
                )
            }) {
                Ok(n) => return Ok(n),
                Err(e) if super::super::udp_recv::recv_error_is_transient(&e) => continue,
                Err(e) => {
                    if let Some(t) = telemetry {
                        t.record_error();
                    }
                    return Err(e);
                }
            }
        }
    }

    fn recvmmsg_once(
        fd: libc::c_int,
        arena: &mut [u8],
        count: usize,
        slot_len: usize,
        metas: &mut [RecvMsgMeta],
        telemetry: Option<&UdpSocketTelemetry>,
    ) -> io::Result<usize> {
        // SAFETY: `sockaddr_storage` is a plain C POD struct; zero-initializing
        // ensures padding and `__ss_align` remain initialized even when the
        // kernel only writes `msg_namelen` bytes (16 B IPv4 / 28 B IPv6).
        let mut names: [libc::sockaddr_storage; RECV_BATCH] = unsafe { mem::zeroed() };
        let mut ctrls = [MaybeUninit::<AlignedCmsg>::uninit(); RECV_BATCH];
        let mut iovs = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; RECV_BATCH];
        // SAFETY: `mmsghdr` is a plain C POD struct of pointers/integers.
        let mut hdrs: [libc::mmsghdr; RECV_BATCH] = unsafe { mem::zeroed() };

        let base_ptr = arena.as_mut_ptr();
        for i in 0..count {
            // SAFETY: `arena.len() >= count * slot_len`, so each slot is
            // disjoint and strictly inside `arena`.
            iovs[i].iov_base = unsafe { base_ptr.add(i * slot_len) }.cast();
            iovs[i].iov_len = slot_len;
        }
        for i in 0..count {
            hdrs[i].msg_hdr.msg_name = (&raw mut names[i]).cast();
            hdrs[i].msg_hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
            hdrs[i].msg_hdr.msg_iov = unsafe { iovs.as_mut_ptr().add(i) };
            hdrs[i].msg_hdr.msg_iovlen = 1 as _;
            hdrs[i].msg_hdr.msg_control = ctrls[i].as_mut_ptr().cast();
            hdrs[i].msg_hdr.msg_controllen = CMSG_BUF_LEN as _;
            hdrs[i].msg_hdr.msg_flags = 0;
        }

        let msg_count = loop {
            // SAFETY: `fd` is open and all `hdrs[..count]` point to live stack
            // storage and disjoint slots in `arena` for the duration of the syscall.
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    hdrs.as_mut_ptr(),
                    count as libc::c_uint,
                    0,
                    ptr::null_mut::<libc::timespec>(),
                )
            };
            if n >= 0 {
                break n as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        };

        let mut total_rx: u64 = 0;
        let mut total_gro_segs: u64 = 0;
        let mut truncate_errors: u64 = 0;

        for i in 0..msg_count {
            let hdr = &hdrs[i].msg_hdr;
            let raw_len = hdrs[i].msg_len as usize;
            let truncated = (hdr.msg_flags & libc::MSG_TRUNC) != 0 || raw_len > slot_len;

            let addr = decode_sockaddr(&names[i], hdr.msg_namelen)
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));

            let (gro_stride, rxq_ovfl) = unsafe { parse_cmsgs(hdr) };
            if let (Some(drops), Some(t)) = (rxq_ovfl, telemetry) {
                t.update_rxq_overflows(drops);
            }

            if truncated {
                truncate_errors += 1;
                metas[i] = RecvMsgMeta {
                    addr,
                    len: 0,
                    stride: 1,
                };
                continue;
            }

            let stride = match gro_stride {
                Some(s) if s > 0 && s < raw_len => s,
                _ => raw_len.max(1),
            };
            metas[i] = RecvMsgMeta {
                addr,
                len: raw_len,
                stride,
            };

            if raw_len > 0 {
                let segs = raw_len.div_ceil(stride) as u64;
                total_rx += segs;
                if segs > 1 {
                    total_gro_segs += segs;
                }
            }
        }

        if let Some(t) = telemetry {
            t.record_rx(total_rx, total_gro_segs);
            for _ in 0..truncate_errors {
                t.record_error();
            }
        }

        Ok(msg_count)
    }

    unsafe fn parse_cmsgs(hdr: &libc::msghdr) -> (Option<usize>, Option<u32>) {
        let mut gro_stride: Option<usize> = None;
        let mut rxq_ovfl: Option<u32> = None;
        if (hdr.msg_controllen as usize) < mem::size_of::<libc::cmsghdr>() {
            return (None, None);
        }
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
        while !cmsg.is_null() {
            let level = unsafe { (*cmsg).cmsg_level };
            let ty = unsafe { (*cmsg).cmsg_type };
            let len = unsafe { (*cmsg).cmsg_len as usize };
            let data = unsafe { libc::CMSG_DATA(cmsg) };
            match (level, ty) {
                (libc::SOL_UDP, libc::UDP_GRO) => {
                    let c_int_len =
                        unsafe { libc::CMSG_LEN(mem::size_of::<libc::c_int>() as _) as usize };
                    let u16_len = unsafe { libc::CMSG_LEN(mem::size_of::<u16>() as _) as usize };
                    if len >= c_int_len {
                        let val = unsafe { ptr::read_unaligned(data.cast::<libc::c_int>()) };
                        if val > 0 {
                            gro_stride = Some(val as usize);
                        }
                    } else if len >= u16_len {
                        let val = unsafe { ptr::read_unaligned(data.cast::<u16>()) };
                        if val > 0 {
                            gro_stride = Some(val as usize);
                        }
                    }
                }
                (libc::SOL_SOCKET, libc::SO_RXQ_OVFL) => {
                    let u32_len = unsafe { libc::CMSG_LEN(mem::size_of::<u32>() as _) as usize };
                    if len >= u32_len {
                        let drops = unsafe { ptr::read_unaligned(data.cast::<u32>()) };
                        rxq_ovfl = Some(drops);
                    }
                }
                _ => {}
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
        }
        (gro_stride, rxq_ovfl)
    }

    pub(super) fn decode_sockaddr(
        storage: &libc::sockaddr_storage,
        namelen: libc::socklen_t,
    ) -> Option<SocketAddr> {
        let len = namelen as usize;
        if len < mem::size_of::<libc::sa_family_t>() {
            return None;
        }
        match libc::c_int::from(storage.ss_family) {
            libc::AF_INET => {
                if len < mem::size_of::<libc::sockaddr_in>() {
                    return None;
                }
                // SAFETY: `storage` is zero-initialized, `ss_family == AF_INET`,
                // and `namelen >= sizeof(sockaddr_in)`.
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                    u16::from_be(addr.sin_port),
                )))
            }
            libc::AF_INET6 => {
                if len < mem::size_of::<libc::sockaddr_in6>() {
                    return None;
                }
                // SAFETY: `storage` is zero-initialized, `ss_family == AF_INET6`,
                // and `namelen >= sizeof(sockaddr_in6)`.
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(addr.sin6_addr.s6_addr),
                    u16::from_be(addr.sin6_port),
                    addr.sin6_flowinfo,
                    addr.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    pub(super) fn sendmmsg_once(fd: libc::c_int, msgs: &[SendDatagram<'_>]) -> io::Result<usize> {
        let count = msgs.len().min(SEND_BATCH_MAX);
        let mut addrs = [const { MaybeUninit::<socket2::SockAddr>::uninit() }; SEND_BATCH_MAX];
        let mut iovs = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; SEND_BATCH_MAX];
        // SAFETY: `mmsghdr` is a plain C POD struct.
        let mut hdrs: [libc::mmsghdr; SEND_BATCH_MAX] = unsafe { mem::zeroed() };

        for i in 0..count {
            addrs[i].write(socket2::SockAddr::from(msgs[i].dst));
            iovs[i].iov_base = msgs[i].payload.as_ptr().cast_mut().cast();
            iovs[i].iov_len = msgs[i].payload.len();
        }
        for i in 0..count {
            // SAFETY: `addrs[i]` was initialized above.
            let sa = unsafe { addrs[i].assume_init_ref() };
            hdrs[i].msg_hdr.msg_name = sa.as_ptr().cast_mut().cast();
            hdrs[i].msg_hdr.msg_namelen = sa.len();
            hdrs[i].msg_hdr.msg_iov = unsafe { iovs.as_mut_ptr().add(i) };
            hdrs[i].msg_hdr.msg_iovlen = 1 as _;
        }

        let res = loop {
            // SAFETY: `fd` is open and `hdrs[..count]` reference live `addrs`,
            // `iovs`, and `msgs` for the duration of the syscall.
            let n = unsafe { libc::sendmmsg(fd, hdrs.as_mut_ptr(), count as libc::c_uint, 0) };
            if n >= 0 {
                break Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break Err(e);
        };

        for addr in &mut addrs[..count] {
            // SAFETY: `addrs[..count]` were all initialized above.
            unsafe { addr.assume_init_drop() };
        }
        res
    }

    /// Process-wide Linux UDP GSO segment cap (`64` when kernel supports
    /// `UDP_SEGMENT`, `1` when unsupported or after a NIC rejects GSO with
    /// `EIO`/`EINVAL`).
    ///
    /// Probes an UNBOUND `AF_INET` UDP socket (`socket()` + `setsockopt()` +
    /// `close()`): zero `bind()` syscalls, so it completes in microseconds even
    /// under heavy concurrent socket creation or WSL2 port-reservation contention.
    fn gso_max_atomic() -> &'static AtomicUsize {
        static MAX_GSO: OnceLock<AtomicUsize> = OnceLock::new();
        MAX_GSO.get_or_init(|| {
            // SAFETY: creating, probing, and closing a temporary unbound UDP fd.
            let supported = unsafe {
                let fd = libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    0,
                );
                if fd < 0 {
                    false
                } else {
                    let gso_size: libc::c_int = 1500;
                    let rc = libc::setsockopt(
                        fd,
                        libc::SOL_UDP,
                        libc::UDP_SEGMENT,
                        (&raw const gso_size).cast(),
                        mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                    libc::close(fd);
                    rc == 0
                }
            };
            AtomicUsize::new(if supported { GSO_MAX_CAP } else { 1 })
        })
    }

    /// Largest run [`send_segments`] accepts in one call; `1` = no GSO.
    pub(super) fn max_send_segments() -> usize {
        gso_max_atomic().load(Ordering::Relaxed)
    }

    /// Single non-blocking `sendmsg` with `SOL_UDP / UDP_SEGMENT` cmsg when
    /// `seg < buf.len()`. Disables GSO process-wide on `EIO`/`EINVAL` and
    /// returns `Err` so the caller immediately falls back to `sendmmsg`/scalar.
    fn send_segments_once(
        fd: libc::c_int,
        dst: SocketAddr,
        buf: &[u8],
        seg: usize,
    ) -> io::Result<()> {
        let seg_u16 = u16::try_from(seg).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "GSO segment size exceeds u16")
        })?;
        let sa = socket2::SockAddr::from(dst);
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: `msghdr` is a plain C POD struct.
        let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
        hdr.msg_name = sa.as_ptr().cast_mut().cast();
        hdr.msg_namelen = sa.len();
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1 as _;

        // Attach `UDP_SEGMENT` cmsg only when splitting > 1 segment.
        let mut ctrl = AlignedCmsg {
            _align: [],
            bytes: [0u8; CMSG_BUF_LEN],
        };
        if seg < buf.len() {
            let space = unsafe { libc::CMSG_SPACE(mem::size_of::<u16>() as _) as usize };
            debug_assert!(space <= CMSG_BUF_LEN);
            hdr.msg_control = ctrl.bytes.as_mut_ptr().cast();
            hdr.msg_controllen = space as _;
            // SAFETY: `ctrl` is aligned for `cmsghdr` and holds `space` bytes.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&hdr);
                debug_assert!(!cmsg.is_null());
                (*cmsg).cmsg_level = libc::SOL_UDP;
                (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as _) as _;
                ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), seg_u16);
            }
        }

        loop {
            // SAFETY: `fd` is open and `hdr` references live `sa`, `iov`, `buf`,
            // and `ctrl` for the duration of the syscall.
            let n = unsafe { libc::sendmsg(fd, &hdr, 0) };
            if n >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(e.raw_os_error(), Some(libc::EIO) | Some(libc::EINVAL)) {
                let cap = gso_max_atomic();
                if cap.swap(1, Ordering::Relaxed) > 1 {
                    tracing::info!(
                        error = %e,
                        "udp_batch: UDP_SEGMENT sendmsg failed; disabling UDP GSO process-wide"
                    );
                }
            }
            return Err(e);
        }
    }

    /// Send `buf` — consecutive datagrams of `seg` bytes, the last possibly
    /// shorter — to `dst` as one GSO `sendmsg`. On `Err` nothing is known to
    /// have been sent and the caller resends via `sendmmsg` or datagram by
    /// datagram (an `EIO` or `EINVAL` here also turns GSO off for the process).
    pub(super) async fn send_segments(
        sock: &UdpSocket,
        dst: SocketAddr,
        buf: &[u8],
        seg: usize,
    ) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if seg == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero GSO segment size",
            ));
        }
        loop {
            sock.writable().await?;
            match sock.try_io(Interest::WRITABLE, || {
                send_segments_once(sock.as_raw_fd(), dst, buf, seg)
            }) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                r => return r,
            }
        }
    }

    #[cfg(test)]
    pub(super) fn get_int(
        fd: libc::c_int,
        level: libc::c_int,
        name: libc::c_int,
    ) -> Option<libc::c_int> {
        let mut v: libc::c_int = 0;
        let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `v`/`len` are valid for writes of one `c_int`.
        let rc = unsafe { libc::getsockopt(fd, level, name, (&raw mut v).cast(), &mut len) };
        (rc == 0).then_some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// `BatchRecv::new_gro` vs `BatchRecv::new_compact` allocate the exact
    /// intended memory profiles (`32 × 64 KiB` vs `16 × 2048 B` / `8 × 2048 B`).
    #[tokio::test]
    async fn batch_recv_storage_profiles_match_gro_and_compact_budgets() {
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let gro = BatchRecv::new_gro(&s1).unwrap();
        let compact_norm = BatchRecv::new_compact(&s2, COMPACT_SLOTS_DEFAULT).unwrap();
        let compact_low = BatchRecv::new_compact(&s3, COMPACT_SLOTS_CONSTRAINED).unwrap();

        #[cfg(target_os = "linux")]
        {
            assert_eq!(gro.slot_count(), RECV_BATCH);
            assert_eq!(gro.slot_buf_len(), RECV_BUF_GRO);
            assert_eq!(compact_norm.slot_count(), 16);
            assert_eq!(compact_norm.slot_buf_len(), RECV_BUF_COMPACT);
            assert!(!compact_norm.is_gro());
            assert_eq!(compact_low.slot_count(), 8);
            assert_eq!(compact_low.slot_buf_len(), RECV_BUF_COMPACT);
            assert!(!compact_low.is_gro());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(gro.slot_count(), 1);
            assert_eq!(compact_norm.slot_count(), 1);
            assert_eq!(compact_low.slot_count(), 1);
        }
    }

    /// Deterministic partial-send verification: when `sendmmsg` returns
    /// `k < n`, `WouldBlock`, or sends in fragments, the driver advances
    /// `&msgs[k..]` strictly once per datagram and NEVER duplicates `0..k`.
    #[tokio::test]
    async fn sendmmsg_driver_advances_on_partial_sends_without_duplicating() {
        let dst: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let payloads: Vec<[u8; 4]> = (0..10u32).map(|i| i.to_be_bytes()).collect();
        let msgs: Vec<SendDatagram<'_>> = payloads
            .iter()
            .map(|p| SendDatagram {
                dst,
                payload: p.as_slice(),
            })
            .collect();

        // Scripted kernel outcomes: partial 3, EAGAIN, partial 2, partial 4, final 1.
        let mut plan = std::collections::VecDeque::from([
            Ok(3usize),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Ok(2usize),
            Ok(4usize),
            Ok(1usize),
        ]);
        let mut delivered: Vec<u32> = Vec::new();
        let telemetry = UdpSocketTelemetry::default();

        let outcome = send_batch_driver(&msgs, Some(&telemetry), false, None, |chunk| {
            let outcome = plan.pop_front().expect("unexpected extra send call");
            if let Ok(k) = outcome {
                for m in &chunk[..k] {
                    delivered.push(u32::from_be_bytes(m.payload.try_into().unwrap()));
                }
            }
            async move { outcome }
        })
        .await;

        assert!(outcome.fatal.is_none());
        assert_eq!(outcome.sent, 10);
        assert_eq!(delivered, (0..10u32).collect::<Vec<_>>());
        let snap = telemetry.snapshot();
        assert_eq!(snap.tx_datagrams, 10);
        assert_eq!(snap.partial_sends, 3);
        assert_eq!(snap.errors, 0);
    }

    /// Best-effort `sendmmsg` skips a single failing datagram without dropping
    /// later peers' datagrams or duplicating earlier ones.
    #[tokio::test]
    async fn sendmmsg_best_effort_skips_one_bad_peer_and_delivers_rest() {
        let dst: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let payloads: Vec<[u8; 4]> = (0..5u32).map(|i| i.to_be_bytes()).collect();
        let msgs: Vec<SendDatagram<'_>> = payloads
            .iter()
            .map(|p| SendDatagram {
                dst,
                payload: p.as_slice(),
            })
            .collect();

        // Send 0..2, fail on 2 (unreachable), then send 3..5.
        let mut plan = std::collections::VecDeque::from([
            Ok(2usize),
            Err(io::Error::new(io::ErrorKind::NetworkUnreachable, "bad peer")),
            Ok(2usize),
        ]);
        let mut delivered: Vec<u32> = Vec::new();
        let telemetry = UdpSocketTelemetry::default();

        let outcome = send_batch_driver(&msgs, Some(&telemetry), true, None, |chunk| {
            let outcome = plan.pop_front().expect("unexpected extra send call");
            if let Ok(k) = outcome {
                for m in &chunk[..k] {
                    delivered.push(u32::from_be_bytes(m.payload.try_into().unwrap()));
                }
            }
            async move { outcome }
        })
        .await;

        assert!(outcome.fatal.is_none());
        assert_eq!(outcome.sent, 4);
        assert_eq!(delivered, vec![0, 1, 3, 4]);
        let snap = telemetry.snapshot();
        assert_eq!(snap.tx_datagrams, 4);
        assert_eq!(snap.partial_sends, 1);
        assert_eq!(snap.errors, 1);
    }

    /// `[ok, EMSGSIZE, ok]` in strict (non-best-effort) mode skips only the
    /// oversized datagram, preserves the already-sent prefix without retrying
    /// it, delivers the remaining suffix, and does NOT report a fatal carrier
    /// error. A subsequent hard carrier error after a prefix preserves the
    /// prefix count and mask while surfacing the fatal error.
    #[tokio::test]
    async fn sendmmsg_strict_skips_emsgsize_and_preserves_prefix_on_fatal_error() {
        let dst: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let payloads: Vec<[u8; 4]> = (0..3u32).map(|i| i.to_be_bytes()).collect();
        let msgs: Vec<SendDatagram<'_>> = payloads
            .iter()
            .map(|p| SendDatagram {
                dst,
                payload: p.as_slice(),
            })
            .collect();

        #[cfg(unix)]
        let emsgsize = io::Error::from_raw_os_error(libc::EMSGSIZE);
        #[cfg(windows)]
        let emsgsize = io::Error::from_raw_os_error(10040);

        // Case 1: [ok, EMSGSIZE, ok] -> frame 0 sent once, frame 1 skipped, frame 2 sent once.
        let mut plan = std::collections::VecDeque::from([Ok(1usize), Err(emsgsize), Ok(1usize)]);
        let mut delivered: Vec<u32> = Vec::new();
        let mut mask = vec![false; msgs.len()];
        let telemetry = UdpSocketTelemetry::default();

        let outcome = send_batch_driver(&msgs, Some(&telemetry), false, Some(&mut mask), |chunk| {
            let outcome = plan.pop_front().expect("unexpected extra send call");
            if let Ok(k) = outcome {
                for m in &chunk[..k] {
                    delivered.push(u32::from_be_bytes(m.payload.try_into().unwrap()));
                }
            }
            async move { outcome }
        })
        .await;

        assert!(outcome.fatal.is_none(), "EMSGSIZE is not a fatal carrier error");
        assert_eq!(outcome.sent, 2);
        assert_eq!(mask, vec![true, false, true]);
        assert_eq!(delivered, vec![0, 2]);
        let snap = telemetry.snapshot();
        assert_eq!(snap.tx_datagrams, 2);
        assert_eq!(snap.partial_sends, 1);
        assert_eq!(snap.errors, 1);

        // Case 2: [ok, ConnectionRefused, _] -> preserves prefix [true, false, false] + fatal err.
        let mut plan = std::collections::VecDeque::from([
            Ok(1usize),
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "carrier refused",
            )),
        ]);
        let mut delivered: Vec<u32> = Vec::new();
        let mut mask = vec![false; msgs.len()];
        let outcome = send_batch_driver(&msgs, Some(&telemetry), false, Some(&mut mask), |chunk| {
            let outcome = plan.pop_front().expect("unexpected extra send call");
            if let Ok(k) = outcome {
                for m in &chunk[..k] {
                    delivered.push(u32::from_be_bytes(m.payload.try_into().unwrap()));
                }
            }
            async move { outcome }
        })
        .await;

        assert_eq!(
            outcome.fatal.as_ref().map(|e| e.kind()),
            Some(io::ErrorKind::ConnectionRefused)
        );
        assert_eq!(outcome.sent, 1);
        assert_eq!(mask, vec![true, false, false]);
        assert_eq!(delivered, vec![0]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn decode_sockaddr_validates_msg_namelen_before_reading_family_struct() {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        assert_eq!(linux::decode_sockaddr(&storage, 0), None);
        assert_eq!(linux::decode_sockaddr(&storage, 1), None);

        storage.ss_family = libc::AF_INET as libc::sa_family_t;
        assert_eq!(
            linux::decode_sockaddr(
                &storage,
                (std::mem::size_of::<libc::sockaddr_in>() - 1) as libc::socklen_t
            ),
            None
        );
        // Valid IPv4 sockaddr_in.
        let v4: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let sa4 = socket2::SockAddr::from(v4);
        let mut s4: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                sa4.as_ptr().cast::<u8>(),
                (&raw mut s4).cast::<u8>(),
                sa4.len() as usize,
            );
        }
        assert_eq!(linux::decode_sockaddr(&s4, sa4.len()), Some(v4));

        // Truncated IPv6 sockaddr_in6 rejected; full length accepted.
        let v6: SocketAddr = "[::1]:51234".parse().unwrap();
        let sa6 = socket2::SockAddr::from(v6);
        let mut s6: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                sa6.as_ptr().cast::<u8>(),
                (&raw mut s6).cast::<u8>(),
                sa6.len() as usize,
            );
        }
        assert_eq!(
            linux::decode_sockaddr(
                &s6,
                (std::mem::size_of::<libc::sockaddr_in6>() - 1) as libc::socklen_t
            ),
            None
        );
        assert_eq!(linux::decode_sockaddr(&s6, sa6.len()), Some(v6));
    }

    /// Real `send_batch_mmsg` delivers mixed destinations and mixed lengths in
    /// one batched operation, received cleanly by `BatchRecv::new_compact`.
    #[tokio::test]
    async fn send_batch_mmsg_mixed_destinations_and_lengths_round_trip() {
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = rx_a.local_addr().unwrap();
        let addr_b = rx_b.local_addr().unwrap();

        let p0 = vec![0x11u8; 13];
        let p1 = vec![0x22u8; 1320];
        let p2 = vec![0x33u8; 64];
        let p3 = vec![0x44u8; 700];
        let p4 = vec![0x55u8; 1400];
        let msgs = [
            SendDatagram { dst: addr_a, payload: &p0 },
            SendDatagram { dst: addr_b, payload: &p1 },
            SendDatagram { dst: addr_a, payload: &p2 },
            SendDatagram { dst: addr_b, payload: &p3 },
            SendDatagram { dst: addr_a, payload: &p4 },
        ];

        let tx_tel = UdpSocketTelemetry::default();
        let sent = send_batch_mmsg(&tx, &msgs, Some(&tx_tel)).await.unwrap();
        assert_eq!(sent, 5);
        assert_eq!(tx_tel.snapshot().tx_datagrams, 5);

        let mut batch_a = BatchRecv::new_compact(&rx_a, COMPACT_SLOTS_DEFAULT).unwrap();
        let mut batch_b = BatchRecv::new_compact(&rx_b, COMPACT_SLOTS_CONSTRAINED).unwrap();
        let rx_tel_a = UdpSocketTelemetry::default();

        let mut got_a: Vec<Vec<u8>> = Vec::new();
        while got_a.len() < 3 {
            let n = tokio::time::timeout(
                Duration::from_secs(5),
                batch_a.recv_with_telemetry(&rx_a, Some(&rx_tel_a)),
            )
            .await
            .expect("rx_a timeout")
            .unwrap();
            for i in 0..n {
                let (src, dgs) = batch_a.datagrams_ref(i);
                assert_eq!(src, tx.local_addr().unwrap());
                got_a.extend(dgs.map(|d| d.to_vec()));
            }
        }
        assert_eq!(got_a, vec![p0, p2, p4]);
        assert_eq!(rx_tel_a.snapshot().rx_datagrams, 3);

        let mut got_b: Vec<Vec<u8>> = Vec::new();
        while got_b.len() < 2 {
            let n = tokio::time::timeout(Duration::from_secs(5), batch_b.recv(&rx_b))
                .await
                .expect("rx_b timeout")
                .unwrap();
            for i in 0..n {
                let (src, dgs) = batch_b.datagrams_ref(i);
                assert_eq!(src, tx.local_addr().unwrap());
                got_b.extend(dgs.map(|d| d.to_vec()));
            }
        }
        assert_eq!(got_b, vec![p1, p3]);
    }

    /// GSO → GRO AND GSO → compact/scalar round-trip preserve exact datagram
    /// boundaries and per-datagram 8-byte Geneve headers without modifying the
    /// socket's DF (`IP_MTU_DISCOVER`) policy.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gso_run_arrives_as_individual_datagrams_and_df_policy_is_kept() {
        use std::os::fd::AsRawFd;

        let rx_gro = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_scalar = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let before = linux::get_int(rx_gro.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER);
        let mut batch = BatchRecv::new(&rx_gro).unwrap();
        assert_eq!(
            linux::get_int(rx_gro.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
            before
        );

        let seg = 1320; // 8-byte Geneve header + 1312-byte WG ciphertext
        let count = max_send_segments().min(20).max(2);
        let mut wire = Vec::new();
        let mut slices = Vec::new();
        let geneve_hdr = crate::overlay::orgrelay::OrgRelayHeader {
            control: false,
            vni: 0x0042_4242,
        }
        .encode();
        for i in 0..count {
            let off = wire.len();
            let payload_len = if i + 1 == count { 700 } else { seg - 8 };
            wire.extend_from_slice(&geneve_hdr);
            wire.extend(std::iter::repeat_n(i as u8, payload_len));
            slices.push((off, 8 + payload_len));
        }

        // 1. GSO -> GRO receiver
        let tx_tel = UdpSocketTelemetry::default();
        let sent = send_same_dst_packed(
            &tx,
            rx_gro.local_addr().unwrap(),
            &wire,
            &slices,
            GSO_MAX_CAP,
            Some(&tx_tel),
        )
        .await
        .unwrap();
        assert_eq!(sent, count);
        assert_eq!(tx_tel.snapshot().tx_datagrams, count as u64);
        if max_send_segments() >= 2 {
            assert_eq!(tx_tel.snapshot().gso_runs, 1);
        }

        let mut got: Vec<Vec<u8>> = Vec::new();
        while got.len() < count {
            let n = tokio::time::timeout(Duration::from_secs(5), batch.recv(&rx_gro))
                .await
                .expect("GRO datagrams arrive")
                .unwrap();
            for i in 0..n {
                let (src, dgs) = batch.datagrams(i);
                assert_eq!(src, tx.local_addr().unwrap());
                got.extend(dgs.map(|d| d.to_vec()));
            }
        }
        assert_eq!(got.len(), count);
        for (i, d) in got.iter().enumerate() {
            let (vni, payload) =
                crate::overlay::orgrelay::parse_data(d).expect("valid Geneve data header");
            assert_eq!(vni, 0x0042_4242, "datagram {i} VNI");
            assert_eq!(
                payload.len(),
                if i + 1 == count { 700 } else { seg - 8 },
                "datagram {i} len"
            );
            assert!(
                payload.iter().all(|&b| b == i as u8),
                "datagram {i} content/order"
            );
        }

        // 2. GSO -> plain scalar `recv_from` receiver (no GRO)
        send_same_dst_packed(
            &tx,
            rx_scalar.local_addr().unwrap(),
            &wire,
            &slices,
            GSO_MAX_CAP,
            None,
        )
        .await
        .unwrap();
        let mut scalar_buf = [0u8; 2048];
        for i in 0..count {
            let (n, src) =
                tokio::time::timeout(Duration::from_secs(5), rx_scalar.recv_from(&mut scalar_buf))
                    .await
                    .expect("scalar datagram arrives")
                    .unwrap();
            assert_eq!(src, tx.local_addr().unwrap());
            let (vni, payload) = crate::overlay::orgrelay::parse_data(&scalar_buf[..n])
                .expect("valid Geneve data header on scalar rx");
            assert_eq!(vni, 0x0042_4242);
            assert_eq!(payload.len(), if i + 1 == count { 700 } else { seg - 8 });
            assert!(payload.iter().all(|&b| b == i as u8));
        }
    }
}
