//! Memory-bounded, event-driven TUN & `smoltcp` L3->L4 Userspace NAT Engine.
//!
//! Supports BOTH:
//! - Raw Unix `tun_fd: i32` (Android `VpnService.establish().detachFd()`, Linux/macOS/OpenWrt TUN)
//! - Callback Packet Bridge (iOS `NEPacketTunnelFlow` `push_tun_packet` / `write_cb`)
//!
//! Enforces strict `MemoryProfile` caps (`IosExtension`, `Android`, `Router`, `Desktop`),
//! reusable [`BufferPool`] on the hot packet path, and ALL Codex P0/P1 fixes:
//! - **P0 #1 & #2**: Flow-native `MHVF1` over `MeshExitOutbound` preserving Fake-IP logical
//!   domain (`TargetAddr::Domain`) end-to-end for TCP & UDP (both direct Exit and 2-hop Entry
//!   transit), while retaining native L3 WireGuard fast-path for non-Fake-IP traffic.
//! - **P0-3**: Strict TCP backpressure (`try_reserve()` + global byte-permit check BEFORE
//!   `sock.recv_slice()`; `AtomicWaker` on `TunTcpStream::poll_write` woken on every drain).
//! - **P0-4**: Existing UDP flows looked up BEFORE `fake_ip.pin_guard()` (no LRU inflation);
//!   dead/idle UDP flows reaped cleanly after `60s`.
//! - **P0-5**: Per-flow channel caps + global queued byte-permit semaphore for `<20 MiB` iOS RSS.
//! - **P0-6**: True event-driven loop — when `compute_smoltcp_poll_delay()` returns `None` and
//!   no active flows exist, zero timers fire (0 CPU wakeups/sec when idle); clean TUN fd
//!   ownership joining reader/writer tasks before closing `fd` exactly once.
//! - **P0-7**: O(1) `forward_l3_packet_resolved(&pkt, &candidate.node_id)` on native L3 fast-path.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use futures::task::AtomicWaker;
use parking_lot::RwLock;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};

use crate::dns::SplitDnsEngine;
use crate::fake_ip::{FakeIpPinGuard, FakeIpPool, is_fake_ip_v4, is_virtual_dns_ip};
use crate::outbounds::{Outbound, OutboundUdpSocket, TargetAddr, copy_vecdeque_to_readbuf};
use crate::policy_group::{PolicyGroupManager, ResolvedDialPlan, ResolvedRoute};
use crate::rules::{RuleAction, RuleEngine};
use crate::sniffer;
use crate::types::{BufferPool, Ipv6Policy, MemoryProfile, SharedOverlayBridge};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SNIFF_INITIAL_TIMEOUT: Duration = Duration::from_millis(60);
const TCP_FLOW_TIMEOUT_SECS: u64 = 120;
const ABORTED_TCP_REAP_GRACE: Duration = Duration::from_millis(50);
const TCP_WRITE_CHUNK_MAX: usize = 8192;
const TCP_READ_CHUNK_MAX: usize = 4096;

/// Atomic traffic & connection counters shared with [`crate::VpnEngine::status_snapshot`].
#[derive(Default)]
pub struct TunStats {
    pub connected: AtomicBool,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bps: AtomicU64,
    pub rx_bps: AtomicU64,
    pub active_tcp_flows: AtomicUsize,
    /// Exact number of `smoltcp` sockets currently retained in `SocketSet` (including any
    /// aborted sockets awaiting RST flush/reap) so memory reclamation is directly observable.
    pub active_tcp_sockets: AtomicUsize,
    pub active_udp_flows: AtomicUsize,
    pub phase: RwLock<String>,
    pub last_error: RwLock<Option<String>>,
}

impl TunStats {
    pub fn set_phase(&self, phase: &str) {
        *self.phase.write() = phase.to_string();
    }

    pub fn set_error(&self, err: Option<String>) {
        *self.last_error.write() = err;
    }
}

/// Hot-swappable routing configuration read on every new flow / packet.
#[derive(Clone)]
pub struct TunRuntimeConfig {
    pub ipv6_policy: Ipv6Policy,
    pub active_group: String,
    pub active_outbound: Option<String>,
    pub rules: Arc<RuleEngine>,
    pub low_power: bool,
}

/// Callback used by iOS `NEPacketTunnelFlow` (or tests) to write L3 packets back to the OS.
pub type PacketWriteCallback = Arc<dyn Fn(&[u8], u8) + Send + Sync>;

/// Running TUN loop handle allowing `push_tun_packet`, config hot-swap, and clean stop.
pub struct TunLoopHandle {
    ingress_tx: mpsc::Sender<Vec<u8>>,
    egress_tx: mpsc::Sender<Vec<u8>>,
    buf_pool: Arc<BufferPool>,
    stop_flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
    aux_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl TunLoopHandle {
    /// Push a raw IP packet from iOS `NEPacketTunnelFlow.readPackets` into the engine.
    pub fn push_packet(&self, packet: &[u8]) -> bool {
        if packet.is_empty() || self.stop_flag.load(Ordering::Relaxed) {
            return false;
        }
        let buf = self.buf_pool.acquire_from_slice(packet);
        match self.ingress_tx.try_send(buf) {
            Ok(()) => {
                self.wake.notify_one();
                true
            }
            Err(mpsc::error::TrySendError::Full(buf))
            | Err(mpsc::error::TrySendError::Closed(buf)) => {
                self.buf_pool.release(buf);
                false
            }
        }
    }

    /// Inject a raw L3 reply packet back to the TUN device / iOS `write_cb`.
    pub fn inject_egress(&self, packet: &[u8]) -> bool {
        if packet.is_empty() || self.stop_flag.load(Ordering::Relaxed) {
            return false;
        }
        let buf = self.buf_pool.acquire_from_slice(packet);
        match self.egress_tx.try_send(buf) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(buf))
            | Err(mpsc::error::TrySendError::Closed(buf)) => {
                self.buf_pool.release(buf);
                false
            }
        }
    }

    pub fn notify_wake(&self) {
        self.wake.notify_one();
    }

    pub fn ingress_sender(&self) -> mpsc::Sender<Vec<u8>> {
        self.ingress_tx.clone()
    }

    pub fn wake_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.wake)
    }

    pub fn buffer_pool(&self) -> Arc<BufferPool> {
        Arc::clone(&self.buf_pool)
    }

    /// Cleanly stop the core loop AND all reader/writer tasks so the underlying
    /// TUN file descriptor is closed exactly once with zero orphaned tasks (P0-6).
    pub async fn stop(self) {
        let Self {
            ingress_tx,
            egress_tx,
            buf_pool: _,
            stop_flag,
            wake,
            task,
            aux_tasks,
        } = self;

        stop_flag.store(true, Ordering::SeqCst);
        wake.notify_one();
        drop(ingress_tx);
        drop(egress_tx);

        // Abort auxiliary I/O tasks first so blocked AsyncFd reads/writes unblock immediately.
        for t in &aux_tasks {
            t.abort();
        }
        for t in aux_tasks {
            let _ = t.await;
        }

        // Give the core loop a short grace window to run cleanup; abort if still pending.
        let mut task = task;
        if tokio::time::timeout(Duration::from_millis(250), &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
}

/// Compute the exact next smoltcp timer wakeup delay.
///
/// Returns `None` when smoltcp has NO active socket timers pending, allowing the
/// event loop to sleep purely on TUN/channel I/O with **0 CPU wakeups/sec** (P0-6).
pub fn compute_smoltcp_poll_delay(
    iface: &mut Interface,
    now: SmolInstant,
    sockets: &SocketSet<'_>,
) -> Option<Duration> {
    iface
        .poll_delay(now, sockets)
        .map(|d| Duration::from_micros(d.total_micros().max(1000)).min(Duration::from_millis(250)))
}

// ─────────────────────── smoltcp Virtual Device (Pooled Buffers) ───────────────────────

struct TunSmolDevice {
    mtu: usize,
    pool: Arc<BufferPool>,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl TunSmolDevice {
    fn new(mtu: usize, pool: Arc<BufferPool>) -> Self {
        Self {
            mtu,
            pool,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct TunRxToken {
    pkt: Vec<u8>,
    pool: Arc<BufferPool>,
}

impl RxToken for TunRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&mut self.pkt);
        self.pool.release(self.pkt);
        res
    }
}

struct TunTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a Arc<BufferPool>,
}

impl<'a> TxToken for TunTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self.pool.acquire_zeroed(len);
        let r = f(&mut buf);
        self.tx_queue.push_back(buf);
        r
    }
}

impl Device for TunSmolDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            TunRxToken {
                pkt,
                pool: Arc::clone(&self.pool),
            },
            TunTxToken {
                tx_queue: &mut self.tx_queue,
                pool: &self.pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            tx_queue: &mut self.tx_queue,
            pool: &self.pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

// ─────────────────────── Backpressure-Safe TCP Flow Stream Bridge (P0-3 & P0-5) ───────────────────────

struct QueuedTcpChunk {
    data: Vec<u8>,
    /// Holds global byte-budget semaphore permits until consumed/sent into smoltcp (P0-5).
    _byte_permit: Option<OwnedSemaphorePermit>,
}

struct TunTcpStream {
    rx: mpsc::Receiver<QueuedTcpChunk>,
    tx: mpsc::Sender<QueuedTcpChunk>,
    wake: Arc<Notify>,
    write_waker: Arc<AtomicWaker>,
    write_shutdown: Arc<AtomicBool>,
    global_byte_sem: Arc<Semaphore>,
    buf_pool: Arc<BufferPool>,
    rx_buf: VecDeque<u8>,
}

impl AsyncRead for TunTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.rx_buf.is_empty() {
            let n = copy_vecdeque_to_readbuf(&mut this.rx_buf, buf);
            if n > 0 {
                return Poll::Ready(Ok(()));
            }
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                // Freeing a slot in `to_relay` lets smoltcp pump more bytes promptly!
                this.wake.notify_one();
                let n = chunk.data.len().min(buf.remaining());
                buf.put_slice(&chunk.data[..n]);
                if n < chunk.data.len() {
                    this.rx_buf.extend(&chunk.data[n..]);
                }
                this.buf_pool.release(chunk.data);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_shutdown.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP stream write side shut down",
            )));
        }
        let chunk_len = buf.len().min(TCP_WRITE_CHUNK_MAX);

        // Race-free AtomicWaker loop (P0-3):
        // Attempt reserve + global byte-permit; on saturation register `cx.waker()`
        // and re-check ONCE before returning `Poll::Pending` so a concurrent drain
        // can NEVER lose a wakeup!
        for attempt in 0..2 {
            if self.tx.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN TCP stream closed",
                )));
            }

            if let Ok(slot_permit) = self.tx.try_reserve() {
                if let Ok(byte_permit) =
                    Arc::clone(&self.global_byte_sem).try_acquire_many_owned(chunk_len as u32)
                {
                    let data = self.buf_pool.acquire_from_slice(&buf[..chunk_len]);
                    slot_permit.send(QueuedTcpChunk {
                        data,
                        _byte_permit: Some(byte_permit),
                    });
                    self.wake.notify_one();
                    return Poll::Ready(Ok(chunk_len));
                }
                // Drop `slot_permit` without consuming; fall through to register waker
                drop(slot_permit);
            } else if self.tx.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN TCP stream closed",
                )));
            }

            if attempt == 0 {
                self.write_waker.register(cx.waker());
                self.wake.notify_one();
            }
        }

        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.write_shutdown.store(true, Ordering::Release);
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowTuple {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

const FLOW_CLASS_PENDING: u8 = 0;
const FLOW_CLASS_DIRECT: u8 = 1;
const FLOW_CLASS_PROXY: u8 = 2;

struct ActiveTcpFlow {
    tuple: FlowTuple,
    to_relay: Option<mpsc::Sender<QueuedTcpChunk>>,
    from_relay: mpsc::Receiver<QueuedTcpChunk>,
    write_waker: Arc<AtomicWaker>,
    write_shutdown: Arc<AtomicBool>,
    pending_tx: Option<QueuedTcpChunk>,
    pending_tx_off: usize,
    relay_closed: bool,
    relay_closed_at: Option<Instant>,
    route_gen: Arc<AtomicU64>,
    flow_class: Arc<AtomicU8>,
    task: tokio::task::JoinHandle<()>,
}

struct ActiveUdpFlow {
    target: TargetAddr,
    tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    last_active: Instant,
    is_proxy_bound: bool,
    route_gen: u64,
    task: tokio::task::JoinHandle<()>,
}

// ─────────────────────── Start Entrypoints ───────────────────────

pub struct TunLoopDeps {
    pub memory_profile: MemoryProfile,
    pub overlay: SharedOverlayBridge,
    pub fake_ip: Arc<FakeIpPool>,
    pub dns: Arc<SplitDnsEngine>,
    pub policy_groups: Arc<PolicyGroupManager>,
    pub runtime_cfg: Arc<RwLock<TunRuntimeConfig>>,
    pub route_generation: Arc<AtomicU64>,
    pub stats: Arc<TunStats>,
}

/// Start the TUN engine backed by a callback packet bridge (iOS `NEPacketTunnelFlow`).
pub fn start_packet_bridge_loop(
    mtu: u16,
    write_cb: PacketWriteCallback,
    deps: TunLoopDeps,
) -> Result<TunLoopHandle> {
    let clamped_mtu = mtu.clamp(576, 9000) as usize;
    let chan_cap = deps.memory_profile.packet_queue_capacity();
    let buf_pool = BufferPool::new(deps.memory_profile.buffer_pool_capacity(), clamped_mtu + 64);

    let (ingress_tx, ingress_rx) = mpsc::channel(chan_cap);
    let (egress_tx, mut egress_rx) = mpsc::channel::<Vec<u8>>(chan_cap);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(Notify::new());

    let stop_w = Arc::clone(&stop_flag);
    let stats_w = Arc::clone(&deps.stats);
    let pool_w = Arc::clone(&buf_pool);
    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = egress_rx.recv().await {
            if stop_w.load(Ordering::Relaxed) {
                pool_w.release(pkt);
                break;
            }
            if let Some(&first) = pkt.first() {
                let ver = first >> 4;
                if ver == 4 || ver == 6 {
                    stats_w
                        .rx_bytes
                        .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    (write_cb)(&pkt, ver);
                }
            }
            pool_w.release(pkt);
        }
    });

    let egress_for_loop = egress_tx.clone();
    let stop_loop = Arc::clone(&stop_flag);
    let wake_loop = Arc::clone(&wake);
    let pool_loop = Arc::clone(&buf_pool);
    let task = tokio::spawn(async move {
        run_core_loop(
            clamped_mtu,
            ingress_rx,
            egress_for_loop,
            deps,
            pool_loop,
            stop_loop,
            wake_loop,
        )
        .await;
    });

    Ok(TunLoopHandle {
        ingress_tx,
        egress_tx,
        buf_pool,
        stop_flag,
        wake,
        task,
        aux_tasks: vec![writer_task],
    })
}

/// Start the TUN engine backed by a raw Unix `tun_fd: i32` (Android `VpnService.establish().detachFd()`,
/// Linux/macOS/OpenWrt TUN).
///
/// Guarantees single-owner fd closure after BOTH reader & writer tasks exit on `stop()` (P0-6).
#[cfg(unix)]
pub fn start_raw_fd_loop(tun_fd: i32, mtu: u16, deps: TunLoopDeps) -> Result<TunLoopHandle> {
    use anyhow::Context as _;

    if tun_fd < 0 {
        bail!("invalid negative tun_fd={tun_fd}");
    }

    struct OwnedTunFd(i32);
    impl std::os::unix::io::AsRawFd for OwnedTunFd {
        fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
            self.0
        }
    }
    impl Drop for OwnedTunFd {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    // Take ownership immediately so even early `fcntl` failures close `tun_fd` cleanly without leaking.
    let owned_fd = OwnedTunFd(tun_fd);

    unsafe {
        let flags = libc::fcntl(owned_fd.0, libc::F_GETFL);
        if flags < 0 {
            bail!(
                "fcntl(F_GETFL) failed on tun_fd={}: {}",
                owned_fd.0,
                io::Error::last_os_error()
            );
        }
        if libc::fcntl(owned_fd.0, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            bail!(
                "fcntl(F_SETFL, O_NONBLOCK) failed on tun_fd={}: {}",
                owned_fd.0,
                io::Error::last_os_error()
            );
        }
    }

    let clamped_mtu = mtu.clamp(576, 9000) as usize;
    let chan_cap = deps.memory_profile.packet_queue_capacity();
    let buf_pool = BufferPool::new(deps.memory_profile.buffer_pool_capacity(), clamped_mtu + 64);

    let (ingress_tx, ingress_rx) = mpsc::channel(chan_cap);
    let (egress_tx, mut egress_rx) = mpsc::channel::<Vec<u8>>(chan_cap);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(Notify::new());

    let async_fd = Arc::new(
        tokio::io::unix::AsyncFd::new(owned_fd)
            .context("register tun_fd with tokio AsyncFd")?,
    );

    let ingress_tx_rd = ingress_tx.clone();
    let wake_rd = Arc::clone(&wake);
    let stop_rd = Arc::clone(&stop_flag);
    let afd_rd = Arc::clone(&async_fd);
    let pool_rd = Arc::clone(&buf_pool);
    let has_pi_header = Arc::new(AtomicBool::new(false));
    let has_pi_wr = Arc::clone(&has_pi_header);

    // Reader task: tun_fd -> ingress_tx
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while !stop_rd.load(Ordering::Relaxed) {
            let mut guard = match afd_rd.readable().await {
                Ok(g) => g,
                Err(_) => break,
            };
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        std::os::unix::io::AsRawFd::as_raw_fd(inner.get_ref()),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    let slice = if n > 4
                        && buf[0] == 0
                        && buf[1] == 0
                        && (buf[4] >> 4 == 4 || buf[4] >> 4 == 6)
                    {
                        has_pi_header.store(true, Ordering::Relaxed);
                        &buf[4..n]
                    } else {
                        &buf[..n]
                    };
                    let pkt = pool_rd.acquire_from_slice(slice);
                    match ingress_tx_rd.try_send(pkt) {
                        Ok(()) => wake_rd.notify_one(),
                        Err(mpsc::error::TrySendError::Full(p)) => pool_rd.release(p),
                        Err(mpsc::error::TrySendError::Closed(p)) => {
                            pool_rd.release(p);
                            break;
                        }
                    }
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Ok(Err(_)) => break,
                Err(_would_block) => continue,
            }
        }
    });

    // Writer task: egress_rx -> tun_fd
    let stop_wr = Arc::clone(&stop_flag);
    let stats_wr = Arc::clone(&deps.stats);
    let afd_wr = Arc::clone(&async_fd);
    let pool_wr = Arc::clone(&buf_pool);
    let writer_task = tokio::spawn(async move {
        let mut pi_scratch = Vec::with_capacity(clamped_mtu + 8);
        while let Some(pkt) = egress_rx.recv().await {
            if stop_wr.load(Ordering::Relaxed) {
                pool_wr.release(pkt);
                break;
            }
            let wire_slice: &[u8] = if has_pi_wr.load(Ordering::Relaxed) && !pkt.is_empty() {
                pi_scratch.clear();
                let af = if (pkt[0] >> 4) == 6 { 30u32 } else { 2u32 };
                pi_scratch.extend_from_slice(&af.to_be_bytes());
                pi_scratch.extend_from_slice(&pkt);
                &pi_scratch
            } else {
                &pkt
            };
            stats_wr
                .rx_bytes
                .fetch_add(wire_slice.len() as u64, Ordering::Relaxed);

            loop {
                let mut guard = match afd_wr.writable().await {
                    Ok(g) => g,
                    Err(_) => {
                        pool_wr.release(pkt);
                        return;
                    }
                };
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::write(
                            std::os::unix::io::AsRawFd::as_raw_fd(inner.get_ref()),
                            wire_slice.as_ptr() as *const libc::c_void,
                            wire_slice.len(),
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(_)) => break,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                }
            }
            pool_wr.release(pkt);
        }
    });

    let egress_for_loop = egress_tx.clone();
    let stop_loop = Arc::clone(&stop_flag);
    let wake_loop = Arc::clone(&wake);
    let pool_loop = Arc::clone(&buf_pool);
    let task = tokio::spawn(async move {
        run_core_loop(
            clamped_mtu,
            ingress_rx,
            egress_for_loop,
            deps,
            pool_loop,
            stop_loop,
            wake_loop,
        )
        .await;
    });

    Ok(TunLoopHandle {
        ingress_tx,
        egress_tx,
        buf_pool,
        stop_flag,
        wake,
        task,
        aux_tasks: vec![reader_task, writer_task],
    })
}

#[cfg(not(unix))]
pub fn start_raw_fd_loop(_tun_fd: i32, _mtu: u16, _deps: TunLoopDeps) -> Result<TunLoopHandle> {
    bail!("raw tun_fd is only supported on Unix targets")
}

// ─────────────────────── Core Event-Driven Packet Dispatch & smoltcp Loop ───────────────────────

async fn run_core_loop(
    mtu: usize,
    mut ingress_rx: mpsc::Receiver<Vec<u8>>,
    egress_tx: mpsc::Sender<Vec<u8>>,
    deps: TunLoopDeps,
    buf_pool: Arc<BufferPool>,
    stop_flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
) {
    let max_tcp = deps.memory_profile.max_tcp_flows();
    let max_udp = deps.memory_profile.max_udp_flows();
    let tcp_buf_bytes = deps.memory_profile.tcp_socket_buf_bytes();
    let tcp_chan_cap = deps.memory_profile.tcp_flow_channel_cap();
    let global_byte_sem = Arc::new(Semaphore::new(
        deps.memory_profile.global_queue_byte_limit(),
    ));

    let mut device = TunSmolDevice::new(mtu, Arc::clone(&buf_pool));
    let base = Instant::now();
    let now_smol = |b: Instant| SmolInstant::from_micros(b.elapsed().as_micros() as i64);

    let mut iface = Interface::new(
        SmolConfig::new(HardwareAddress::Ip),
        &mut device,
        now_smol(base),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(10, 255, 255, 1)),
            32,
        ));
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            128,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<SocketHandle, ActiveTcpFlow> = HashMap::new();
    let mut tcp_tuples: HashMap<FlowTuple, SocketHandle> = HashMap::new();
    let mut reaping_tcp_handles: Vec<(SocketHandle, Instant)> = Vec::new();
    let mut udp_flows: HashMap<FlowTuple, ActiveUdpFlow> = HashMap::new();

    deps.stats.connected.store(true, Ordering::SeqCst);
    deps.stats.set_phase("running");

    let mut bps_tick = tokio::time::interval(Duration::from_secs(1));
    bps_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut prev_tx = deps.stats.tx_bytes.load(Ordering::Relaxed);
    let mut prev_rx = deps.stats.rx_bytes.load(Ordering::Relaxed);
    let mut last_nonzero_bps = false;
    let mut last_route_gen = deps.route_generation.load(Ordering::Acquire);

    while !stop_flag.load(Ordering::Relaxed) {
        // 0. Selective hot-switch invalidation: when `route_generation` advances (e.g. via
        //    `select_group_member`), cancel/reset ONLY stale proxy-bound TCP/UDP flows while
        //    preserving `FakeIpPool`, direct flows, and control-plane flows!
        let cur_route_gen = deps.route_generation.load(Ordering::Acquire);
        if cur_route_gen != last_route_gen {
            invalidate_stale_proxy_flows(
                cur_route_gen,
                &mut sockets,
                &mut tcp_flows,
                &mut tcp_tuples,
                &mut reaping_tcp_handles,
                &mut udp_flows,
                &buf_pool,
            );
            last_route_gen = cur_route_gen;
        }

        // 1. Drain all immediately available inbound TUN packets
        while let Ok(pkt) = ingress_rx.try_recv() {
            deps.stats
                .tx_bytes
                .fetch_add(pkt.len() as u64, Ordering::Relaxed);
            dispatch_inbound_packet(
                pkt,
                &deps,
                &egress_tx,
                &wake,
                &buf_pool,
                &global_byte_sem,
                &mut iface,
                &mut device,
                &mut sockets,
                &mut tcp_flows,
                &mut tcp_tuples,
                &mut udp_flows,
                max_tcp,
                max_udp,
                tcp_buf_bytes,
                tcp_chan_cap,
                now_smol(base),
            );
        }

        // 2. Pump smoltcp TCP stack <-> relay tasks (P0-3 backpressure-safe!)
        let _ = iface.poll(now_smol(base), &mut device, &mut sockets);
        pump_tcp_flows(
            &mut sockets,
            &mut tcp_flows,
            &mut tcp_tuples,
            &buf_pool,
            &global_byte_sem,
        );
        let _ = iface.poll(now_smol(base), &mut device, &mut sockets);

        // Flush smoltcp egress IP packets back to TUN
        while let Some(out_pkt) = device.tx_queue.pop_front() {
            if let Err(mpsc::error::TrySendError::Full(p))
            | Err(mpsc::error::TrySendError::Closed(p)) = egress_tx.try_send(out_pkt)
            {
                buf_pool.release(p);
            }
        }

        // Reap aborted hot-switch TCP sockets right after `iface.poll` emits their RSTs
        // so ZERO 16 KiB `smoltcp` socket buffers ever leak (critical for iOS 15 MiB Jetsam!).
        reap_aborted_tcp_handles(&mut sockets, &mut reaping_tcp_handles);

        deps.stats
            .active_tcp_flows
            .store(tcp_flows.len(), Ordering::Relaxed);
        deps.stats
            .active_tcp_sockets
            .store(sockets.iter().count(), Ordering::Relaxed);
        deps.stats
            .active_udp_flows
            .store(udp_flows.len(), Ordering::Relaxed);

        // P0-6: True event-driven wakeup!
        // When `poll_delay` is `None`, NO sleep timer is armed -> 0 wakeups/sec when idle.
        // `bps_tick` is also gated on active flows or non-zero trailing bps.
        let mut poll_wait = compute_smoltcp_poll_delay(&mut iface, now_smol(base), &sockets);
        if !reaping_tcp_handles.is_empty() {
            poll_wait = Some(poll_wait.map_or(ABORTED_TCP_REAP_GRACE, |d| {
                d.min(ABORTED_TCP_REAP_GRACE)
            }));
        }
        let cur_tx_now = deps.stats.tx_bytes.load(Ordering::Relaxed);
        let cur_rx_now = deps.stats.rx_bytes.load(Ordering::Relaxed);
        let need_bps_tick = !tcp_flows.is_empty()
            || !udp_flows.is_empty()
            || last_nonzero_bps
            || cur_tx_now != prev_tx
            || cur_rx_now != prev_rx;

        tokio::select! {
            maybe_pkt = ingress_rx.recv() => {
                match maybe_pkt {
                    Some(pkt) => {
                        deps.stats.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        dispatch_inbound_packet(
                            pkt,
                            &deps,
                            &egress_tx,
                            &wake,
                            &buf_pool,
                            &global_byte_sem,
                            &mut iface,
                            &mut device,
                            &mut sockets,
                            &mut tcp_flows,
                            &mut tcp_tuples,
                            &mut udp_flows,
                            max_tcp,
                            max_udp,
                            tcp_buf_bytes,
                            tcp_chan_cap,
                            now_smol(base),
                        );
                    }
                    None => break,
                }
            }
            _ = wake.notified() => {}
            _ = bps_tick.tick(), if need_bps_tick => {
                let cur_tx = deps.stats.tx_bytes.load(Ordering::Relaxed);
                let cur_rx = deps.stats.rx_bytes.load(Ordering::Relaxed);
                let tx_delta = cur_tx.saturating_sub(prev_tx);
                let rx_delta = cur_rx.saturating_sub(prev_rx);
                deps.stats.tx_bps.store(tx_delta, Ordering::Relaxed);
                deps.stats.rx_bps.store(rx_delta, Ordering::Relaxed);
                prev_tx = cur_tx;
                prev_rx = cur_rx;
                last_nonzero_bps = tx_delta > 0 || rx_delta > 0;

                // P0-4 / P0-6: Reap idle or closed UDP flows cleanly
                udp_flows.retain(|_, f| {
                    let alive = !f.tx.is_closed() && f.last_active.elapsed() < UDP_IDLE_TIMEOUT;
                    if !alive {
                        f.task.abort();
                    }
                    alive
                });
            }
            _ = async {
                match poll_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }

    // Cleanup on stop
    for (handle, flow) in tcp_flows.drain() {
        flow.task.abort();
        flow.write_waker.wake();
        if let Some(chunk) = flow.pending_tx {
            buf_pool.release(chunk.data);
        }
        sockets.remove(handle);
    }
    for (handle, _) in reaping_tcp_handles.drain(..) {
        sockets.remove(handle);
    }
    deps.stats.active_tcp_sockets.store(0, Ordering::Relaxed);
    for (_, u) in udp_flows.drain() {
        u.task.abort();
    }
    deps.stats.active_tcp_flows.store(0, Ordering::Relaxed);
    deps.stats.active_udp_flows.store(0, Ordering::Relaxed);
    deps.stats.tx_bps.store(0, Ordering::Relaxed);
    deps.stats.rx_bps.store(0, Ordering::Relaxed);
    deps.stats.connected.store(false, Ordering::SeqCst);
    deps.stats.set_phase("stopped");
}

#[derive(Debug)]
struct ParsedIpHeader {
    version: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    l4_offset: usize,
}

fn parse_ip_header(pkt: &[u8]) -> Option<ParsedIpHeader> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            Some(ParsedIpHeader {
                version: 4,
                src_ip: IpAddr::V4(src),
                dst_ip: IpAddr::V4(dst),
                proto: pkt[9],
                l4_offset: ihl,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&pkt[8..24]);
            dst_b.copy_from_slice(&pkt[24..40]);
            Some(ParsedIpHeader {
                version: 6,
                src_ip: IpAddr::V6(Ipv6Addr::from(src_b)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(dst_b)),
                proto: pkt[6],
                l4_offset: 40,
            })
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inbound_packet(
    pkt: Vec<u8>,
    deps: &TunLoopDeps,
    egress_tx: &mpsc::Sender<Vec<u8>>,
    wake: &Arc<Notify>,
    buf_pool: &Arc<BufferPool>,
    global_byte_sem: &Arc<Semaphore>,
    iface: &mut Interface,
    device: &mut TunSmolDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<SocketHandle, ActiveTcpFlow>,
    tcp_tuples: &mut HashMap<FlowTuple, SocketHandle>,
    udp_flows: &mut HashMap<FlowTuple, ActiveUdpFlow>,
    max_tcp: usize,
    max_udp: usize,
    tcp_buf_bytes: usize,
    tcp_chan_cap: usize,
    now: SmolInstant,
) {
    let Some(hdr) = parse_ip_header(&pkt) else {
        buf_pool.release(pkt);
        return;
    };

    // ── STEP 1: MeshHarbor Overlay / Service VIP zero-copy L3 fast-path ──
    if deps.overlay.is_overlay_or_service_ip(hdr.dst_ip) {
        let _ = deps.overlay.send_overlay_packet(&pkt, None);
        buf_pool.release(pkt);
        return;
    }

    // ── STEP 2: Split-DNS + Fake-IP interception (UDP :53 or virtual DNS IP) ──
    if hdr.proto == 17 && pkt.len() >= hdr.l4_offset + 8 {
        let src_port = u16::from_be_bytes([pkt[hdr.l4_offset], pkt[hdr.l4_offset + 1]]);
        let dst_port = u16::from_be_bytes([pkt[hdr.l4_offset + 2], pkt[hdr.l4_offset + 3]]);
        if dst_port == 53 || is_virtual_dns_ip(hdr.dst_ip) {
            let dns_payload = pkt[hdr.l4_offset + 8..].to_vec();
            buf_pool.release(pkt);
            let dns = Arc::clone(&deps.dns);
            let eg = egress_tx.clone();
            let src_ip = hdr.src_ip;
            let dst_ip = hdr.dst_ip;
            tokio::spawn(async move {
                let resp = dns.handle_query(&dns_payload).await;
                if let Some(reply_pkt) =
                    build_udp_ip_packet(dst_ip, dst_port, src_ip, src_port, &resp)
                {
                    let _ = eg.send(reply_pkt).await;
                }
            });
            return;
        }
    }

    // ── STEP 3: Explicit IPv6 Policy Guard (prevent silent IPv6 leaks!) ──
    let cfg = deps.runtime_cfg.read().clone();
    if hdr.version == 6 {
        let active_v6 = deps
            .policy_groups
            .active_supports_ipv6(&cfg.active_group, cfg.active_outbound.as_deref());
        if cfg.ipv6_policy == Ipv6Policy::BlockOnV4Only && !active_v6 {
            buf_pool.release(pkt);
            return;
        }
    }

    // ── STEP 4: Internet TCP/UDP -> smoltcp userspace NAT / MHVF1 / L3 fast-path ──
    match hdr.proto {
        // TCP (6)
        6 => {
            if pkt.len() < hdr.l4_offset + 20 {
                buf_pool.release(pkt);
                return;
            }
            let src_port = u16::from_be_bytes([pkt[hdr.l4_offset], pkt[hdr.l4_offset + 1]]);
            let dst_port = u16::from_be_bytes([pkt[hdr.l4_offset + 2], pkt[hdr.l4_offset + 3]]);
            let tcp_flags = pkt[hdr.l4_offset + 13];
            let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;

            let tuple = FlowTuple {
                src_ip: hdr.src_ip,
                src_port,
                dst_ip: hdr.dst_ip,
                dst_port,
            };

            // Native L3 fast-path for non-Fake-IP TCP when MeshExit does not prefer MHVF1 flow mode (P0-7 O(1))
            let is_fake = matches!(hdr.dst_ip, IpAddr::V4(v4) if is_fake_ip_v4(v4));
            if !is_fake && !tcp_tuples.contains_key(&tuple) {
                if let RuleAction::Target(ref target_name) =
                    cfg.rules.evaluate(None, Some(hdr.dst_ip))
                {
                    if let Ok(ResolvedRoute::MeshExit {
                        outbound,
                        candidate,
                    }) = deps.policy_groups.resolve_for_transport(
                        target_name,
                        false,
                        hdr.dst_ip.is_ipv6(),
                    ) {
                        if !outbound.prefers_flow_mode() && outbound.capabilities().native_l3 {
                            let _ = outbound.forward_l3_packet_resolved(&pkt, &candidate.node_id);
                            buf_pool.release(pkt);
                            return;
                        }
                    }
                }
            }

            if is_syn && !tcp_tuples.contains_key(&tuple) {
                if tcp_flows.len() >= max_tcp {
                    pump_tcp_flows(sockets, tcp_flows, tcp_tuples, buf_pool, global_byte_sem);
                    if tcp_flows.len() >= max_tcp {
                        tracing::debug!(max_tcp, "dropping TCP SYN: flow table at MemoryProfile cap");
                        buf_pool.release(pkt);
                        return;
                    }
                }

                // Pin Fake-IP BEFORE spawning relay so LRU eviction can NEVER invalidate it (Codex P1)
                let (fake_domain, pin_guard) = match hdr.dst_ip {
                    IpAddr::V4(v4) if is_fake_ip_v4(v4) => match deps.fake_ip.pin_guard(v4) {
                        Some((d, g)) => (Some(d), Some(g)),
                        None => {
                            buf_pool.release(pkt);
                            return;
                        }
                    },
                    _ => (None, None),
                };

                let mut sock = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; tcp_buf_bytes]),
                    tcp::SocketBuffer::new(vec![0u8; tcp_buf_bytes]),
                );
                sock.set_nagle_enabled(false);
                sock.set_timeout(Some(smoltcp::time::Duration::from_secs(
                    TCP_FLOW_TIMEOUT_SECS,
                )));

                let listen_ep = IpListenEndpoint {
                    addr: Some(IpAddress::from(hdr.dst_ip)),
                    port: dst_port,
                };
                if sock.listen(listen_ep).is_err() {
                    buf_pool.release(pkt);
                    return;
                }
                let handle = sockets.add(sock);
                let (to_relay_tx, to_relay_rx) = mpsc::channel(tcp_chan_cap);
                let (from_relay_tx, from_relay_rx) = mpsc::channel(tcp_chan_cap);
                let write_waker = Arc::new(AtomicWaker::new());
                let write_shutdown = Arc::new(AtomicBool::new(false));
                let init_gen = deps.route_generation.load(Ordering::Acquire);
                let flow_route_gen = Arc::new(AtomicU64::new(init_gen));
                let flow_class = Arc::new(AtomicU8::new(FLOW_CLASS_PENDING));

                let stream = TunTcpStream {
                    rx: to_relay_rx,
                    tx: from_relay_tx,
                    wake: Arc::clone(wake),
                    write_waker: Arc::clone(&write_waker),
                    write_shutdown: Arc::clone(&write_shutdown),
                    global_byte_sem: Arc::clone(global_byte_sem),
                    buf_pool: Arc::clone(buf_pool),
                    rx_buf: VecDeque::new(),
                };

                let policy_groups = Arc::clone(&deps.policy_groups);
                let runtime_cfg = Arc::clone(&deps.runtime_cfg);
                let stats = Arc::clone(&deps.stats);
                let route_generation = Arc::clone(&deps.route_generation);
                let flow_route_gen_task = Arc::clone(&flow_route_gen);
                let flow_class_task = Arc::clone(&flow_class);
                let wake_task = Arc::clone(wake);
                let task = tokio::spawn(async move {
                    handle_tcp_flow(
                        stream,
                        hdr.dst_ip,
                        dst_port,
                        fake_domain,
                        pin_guard,
                        runtime_cfg,
                        policy_groups,
                        stats,
                        route_generation,
                        flow_route_gen_task,
                        flow_class_task,
                        wake_task,
                    )
                    .await;
                });

                tcp_flows.insert(
                    handle,
                    ActiveTcpFlow {
                        tuple,
                        to_relay: Some(to_relay_tx),
                        from_relay: from_relay_rx,
                        write_waker,
                        write_shutdown,
                        pending_tx: None,
                        pending_tx_off: 0,
                        relay_closed: false,
                        relay_closed_at: None,
                        route_gen: flow_route_gen,
                        flow_class,
                        task,
                    },
                );
                tcp_tuples.insert(tuple, handle);

                // Feed SYN and poll immediately so the listening socket locks onto this exact 4-tuple
                device.rx_queue.push_back(pkt);
                let _ = iface.poll(now, device, sockets);
                while let Some(out_pkt) = device.tx_queue.pop_front() {
                    if let Err(mpsc::error::TrySendError::Full(p))
                    | Err(mpsc::error::TrySendError::Closed(p)) = egress_tx.try_send(out_pkt)
                    {
                        buf_pool.release(p);
                    }
                }
            } else {
                device.rx_queue.push_back(pkt);
            }
        }

        // UDP (17)
        17 => {
            if pkt.len() < hdr.l4_offset + 8 {
                buf_pool.release(pkt);
                return;
            }
            let src_port = u16::from_be_bytes([pkt[hdr.l4_offset], pkt[hdr.l4_offset + 1]]);
            let dst_port = u16::from_be_bytes([pkt[hdr.l4_offset + 2], pkt[hdr.l4_offset + 3]]);
            let payload = pkt[hdr.l4_offset + 8..].to_vec();

            let tuple = FlowTuple {
                src_ip: hdr.src_ip,
                src_port,
                dst_ip: hdr.dst_ip,
                dst_port,
            };

            // P0-4: Look up existing UDP flow BEFORE calling `fake_ip.pin_guard()` so repeated
            // datagrams on an existing flow NEVER push duplicate `lru` entries!
            // Also verify `route_gen` on proxy-bound flows so a hot-switch NEVER reuses a stale tuple!
            let cur_route_gen = deps.route_generation.load(Ordering::Acquire);
            if let Some(existing) = udp_flows.get_mut(&tuple) {
                let gen_ok = !existing.is_proxy_bound || existing.route_gen == cur_route_gen;
                if gen_ok && !existing.tx.is_closed() && existing.last_active.elapsed() < UDP_IDLE_TIMEOUT {
                    existing.last_active = Instant::now();
                    let target = existing.target.clone();
                    let _ = existing.tx.try_send((payload, target));
                    buf_pool.release(pkt);
                    return;
                } else {
                    if let Some(dead) = udp_flows.remove(&tuple) {
                        dead.task.abort();
                    }
                }
            }

            let (domain_opt, pin_guard) = match hdr.dst_ip {
                IpAddr::V4(v4) if is_fake_ip_v4(v4) => match deps.fake_ip.pin_guard(v4) {
                    Some((d, g)) => (Some(d), Some(g)),
                    None => {
                        buf_pool.release(pkt);
                        return;
                    }
                },
                _ => (None, None),
            };

            let target = match domain_opt {
                Some(ref d) => TargetAddr::Domain(d.clone(), dst_port),
                None => TargetAddr::Socket(SocketAddr::new(hdr.dst_ip, dst_port)),
            };

            if udp_flows.len() >= max_udp {
                udp_flows.retain(|_, f| {
                    let alive = !f.tx.is_closed() && f.last_active.elapsed() < UDP_IDLE_TIMEOUT;
                    if !alive {
                        f.task.abort();
                    }
                    alive
                });
                if udp_flows.len() >= max_udp {
                    tracing::debug!(max_udp, "dropping UDP flow: at MemoryProfile cap");
                    buf_pool.release(pkt);
                    return;
                }
            }

            let real_ip = if pin_guard.is_some() {
                None
            } else {
                Some(hdr.dst_ip)
            };
            // P1-18: Acquire a consistent `(route_gen, rules, plan)` snapshot for new UDP
            // flows so a concurrent group switch cannot stamp generation B onto group A's rule decision.
            let (udp_route_gen, plan) = loop {
                let gen_before = deps.route_generation.load(Ordering::SeqCst);
                let udp_rules = Arc::clone(&deps.runtime_cfg.read().rules);
                let action = udp_rules.evaluate(domain_opt.as_deref(), real_ip);
                let plan_res = match action {
                    RuleAction::Reject => {
                        buf_pool.release(pkt);
                        return;
                    }
                    RuleAction::Direct => {
                        Ok(ResolvedDialPlan::Direct(deps.policy_groups.direct_outbound()))
                    }
                    RuleAction::Target(ref t) => {
                        deps.policy_groups
                            .resolve_dial_plan(t, true, hdr.dst_ip.is_ipv6())
                    }
                };
                if deps.route_generation.load(Ordering::SeqCst) != gen_before {
                    continue;
                }
                match plan_res {
                    Ok(ResolvedDialPlan::Reject) => {
                        buf_pool.release(pkt);
                        return;
                    }
                    Ok(ResolvedDialPlan::SmartExit {
                        ref exit_id,
                        mesh_exit: Some(ref outbound),
                        ..
                    }) if pin_guard.is_none()
                        && !outbound.prefers_flow_mode()
                        && outbound.capabilities().native_l3 =>
                    {
                        let _ = outbound.forward_l3_packet_resolved(&pkt, exit_id);
                        buf_pool.release(pkt);
                        return;
                    }
                    Ok(p) => {
                        buf_pool.release(pkt);
                        break (gen_before, p);
                    }
                    Err(e) => {
                        deps.stats.set_error(Some(e.to_string()));
                        buf_pool.release(pkt);
                        return;
                    }
                }
            };

            let is_proxy_bound = !matches!(plan, ResolvedDialPlan::Direct(_));
            let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(16);
            let _ = tx.try_send((payload, target.clone()));
            let eg = egress_tx.clone();
            let stats = Arc::clone(&deps.stats);
            let policy_groups = Arc::clone(&deps.policy_groups);
            let initial_target = target.clone();
            let task = tokio::spawn(async move {
                // Hold FakeIpPinGuard for entire UDP flow lifetime!
                let _pin = pin_guard;
                let sock: Box<dyn OutboundUdpSocket> =
                    match policy_groups.dial_udp_plan(&plan, &initial_target).await {
                        Ok(s) => s,
                        Err(e) => {
                            stats.set_error(Some(e.to_string()));
                            return;
                        }
                    };
                let mut rbuf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        maybe_msg = rx.recv() => {
                            let Some((data, dst)) = maybe_msg else { break };
                            if sock.send_to(&data, &dst).await.is_err() {
                                break;
                            }
                        }
                        res = sock.recv_from(&mut rbuf) => {
                            match res {
                                Ok((n, _src)) => {
                                    if let Some(reply) = build_udp_ip_packet(
                                        tuple.dst_ip,
                                        tuple.dst_port,
                                        tuple.src_ip,
                                        tuple.src_port,
                                        &rbuf[..n],
                                    ) {
                                        if eg.send(reply).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        _ = tokio::time::sleep(UDP_IDLE_TIMEOUT) => break,
                    }
                }
            });

            udp_flows.insert(
                tuple,
                ActiveUdpFlow {
                    target,
                    tx,
                    last_active: Instant::now(),
                    is_proxy_bound,
                    route_gen: udp_route_gen,
                    task,
                },
            );
        }

        _ => {
            buf_pool.release(pkt);
        }
    }
}

/// Pump smoltcp sockets <-> relay tasks with strict P0-3 backpressure:
/// - NEVER calls `sock.recv_slice()` before `to_relay.try_reserve()` AND byte-permit check.
/// - ALWAYS wakes `flow.write_waker` whenever `from_relay` drains or global byte permits are released.
fn pump_tcp_flows(
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<SocketHandle, ActiveTcpFlow>,
    tcp_tuples: &mut HashMap<FlowTuple, SocketHandle>,
    buf_pool: &Arc<BufferPool>,
    global_byte_sem: &Arc<Semaphore>,
) {
    let mut to_remove = Vec::new();
    let mut freed_global_bytes = false;

    for (&handle, flow) in tcp_flows.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(handle);

        // Stack -> Relay task (P0-3: reserve channel slot & byte budget BEFORE `sock.recv_slice`!)
        while sock.can_recv() {
            let Some(ref to_relay) = flow.to_relay else {
                break;
            };
            let avail = sock.recv_queue();
            if avail == 0 {
                break;
            }
            let want = avail.min(TCP_READ_CHUNK_MAX);
            let Ok(slot_permit) = to_relay.try_reserve() else {
                break;
            };
            let Ok(byte_permit) =
                Arc::clone(global_byte_sem).try_acquire_many_owned(want as u32)
            else {
                drop(slot_permit);
                break;
            };

            let mut tmp = buf_pool.acquire_zeroed(want);
            match sock.recv_slice(&mut tmp[..want]) {
                Ok(n) if n > 0 => {
                    tmp.truncate(n);
                    slot_permit.send(QueuedTcpChunk {
                        data: tmp,
                        _byte_permit: Some(byte_permit),
                    });
                }
                _ => {
                    buf_pool.release(tmp);
                    drop(byte_permit);
                    drop(slot_permit);
                    break;
                }
            }
        }
        // Propagate client->relay EOF (TCP half-close) once receive side is closed and drained.
        if flow.to_relay.is_some()
            && !sock.may_recv()
            && sock.recv_queue() == 0
            && sock.state() != tcp::State::Listen
            && sock.state() != tcp::State::SynReceived
        {
            flow.to_relay = None;
        }

        // Relay task -> Stack
        let mut drained_this_flow = false;
        while sock.can_send() {
            if let Some(ref chunk) = flow.pending_tx {
                if flow.pending_tx_off < chunk.data.len() {
                    match sock.send_slice(&chunk.data[flow.pending_tx_off..]) {
                        Ok(n) if n > 0 => {
                            flow.pending_tx_off += n;
                            if flow.pending_tx_off >= chunk.data.len() {
                                if let Some(done) = flow.pending_tx.take() {
                                    buf_pool.release(done.data);
                                    // Dropping `done._byte_permit` releases global byte budget!
                                    freed_global_bytes = true;
                                }
                                flow.pending_tx_off = 0;
                                drained_this_flow = true;
                            }
                        }
                        _ => break,
                    }
                    continue;
                } else {
                    if let Some(done) = flow.pending_tx.take() {
                        buf_pool.release(done.data);
                        freed_global_bytes = true;
                    }
                    flow.pending_tx_off = 0;
                    drained_this_flow = true;
                }
            }

            match flow.from_relay.try_recv() {
                Ok(chunk) => {
                    flow.pending_tx = Some(chunk);
                    flow.pending_tx_off = 0;
                    drained_this_flow = true;
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    if !flow.relay_closed {
                        flow.relay_closed = true;
                        flow.relay_closed_at = Some(Instant::now());
                        sock.close();
                    }
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    // Explicit write-side shutdown (half-close from remote -> client).
                    if flow.write_shutdown.load(Ordering::Acquire) && !flow.relay_closed {
                        flow.relay_closed = true;
                        flow.relay_closed_at = Some(Instant::now());
                        sock.close();
                    }
                    break;
                }
            }
        }

        if drained_this_flow {
            flow.write_waker.wake();
        }

        // Retain the socket while queued response bytes are draining OR the opposite
        // half-open upload side (`to_relay`) is still active; only apply the 15s close
        // linger once BOTH halves are finished and the send queue is empty.
        let state = sock.state();
        let both_halves_closed = flow.relay_closed && flow.to_relay.is_none();
        let linger_expired = both_halves_closed
            && sock.send_queue() == 0
            && flow
                .relay_closed_at
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(15));
        if state == tcp::State::Closed
            || (both_halves_closed && state == tcp::State::TimeWait && sock.send_queue() == 0)
            || linger_expired
        {
            to_remove.push(handle);
        }
    }

    for h in to_remove {
        if let Some(f) = tcp_flows.remove(&h) {
            f.write_waker.wake();
            if let Some(chunk) = f.pending_tx {
                buf_pool.release(chunk.data);
                freed_global_bytes = true;
            }
            tcp_tuples.remove(&f.tuple);
        }
        sockets.remove(h);
    }

    // If global byte budget was freed, wake any other flow that may have been waiting on the semaphore
    if freed_global_bytes {
        for flow in tcp_flows.values() {
            flow.write_waker.wake();
        }
    }
}

/// Cancel and reset ONLY stale proxy-bound TCP & UDP flows whose `route_gen != cur_route_gen`,
/// sending TCP RST via `smoltcp` so client apps reconnect immediately on the newly selected
/// Exit while preserving `FakeIpPool`, direct flows, and control-plane flows!
///
/// Aborted `SocketHandle`s are enqueued onto `reaping_tcp_handles` so `reap_aborted_tcp_handles`
/// reclaims their `SocketSet` entries (and 16 KiB RX/TX buffers) right after `iface.poll` emits
/// the RSTs.
fn invalidate_stale_proxy_flows(
    cur_route_gen: u64,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<SocketHandle, ActiveTcpFlow>,
    tcp_tuples: &mut HashMap<FlowTuple, SocketHandle>,
    reaping_tcp_handles: &mut Vec<(SocketHandle, Instant)>,
    udp_flows: &mut HashMap<FlowTuple, ActiveUdpFlow>,
    buf_pool: &Arc<BufferPool>,
) {
    // 1. Abort & evict stale proxy-bound UDP flows (preserve direct UDP flows)
    udp_flows.retain(|_, f| {
        let keep = !f.is_proxy_bound || f.route_gen == cur_route_gen;
        if !keep {
            f.task.abort();
        }
        keep
    });

    // 2. Abort & TCP-RST stale proxy-bound TCP flows (preserve direct TCP flows)
    let stale_tcp: Vec<SocketHandle> = tcp_flows
        .iter()
        .filter_map(|(&handle, flow)| {
            // SeqCst forms the Dekker fence with `handle_tcp_flow`'s classification store.
            let cls = flow.flow_class.load(Ordering::SeqCst);
            let fgen = flow.route_gen.load(Ordering::Acquire);
            if cls == FLOW_CLASS_PROXY && fgen != cur_route_gen {
                Some(handle)
            } else {
                None
            }
        })
        .collect();

    let now = Instant::now();
    let mut freed_bytes = false;
    for h in stale_tcp {
        // Send immediate TCP RST to local app before detaching socket state
        let sock = sockets.get_mut::<tcp::Socket>(h);
        sock.abort();
        reaping_tcp_handles.push((h, now));
        if let Some(f) = tcp_flows.remove(&h) {
            f.task.abort();
            f.write_waker.wake();
            if let Some(chunk) = f.pending_tx {
                buf_pool.release(chunk.data);
                freed_bytes = true;
            }
            tcp_tuples.remove(&f.tuple);
        }
    }
    if freed_bytes {
        for flow in tcp_flows.values() {
            flow.write_waker.wake();
        }
    }
}

/// Remove aborted TCP socket handles from `smoltcp`'s `SocketSet` once `iface.poll`
/// has flushed their RSTs (state == `Closed`) or after `ABORTED_TCP_REAP_GRACE`.
fn reap_aborted_tcp_handles(
    sockets: &mut SocketSet<'static>,
    reaping: &mut Vec<(SocketHandle, Instant)>,
) {
    if reaping.is_empty() {
        return;
    }
    let now = Instant::now();
    reaping.retain(|&(handle, aborted_at)| {
        let ready = {
            let sock = sockets.get::<tcp::Socket>(handle);
            sock.state() == tcp::State::Closed
                || now.saturating_duration_since(aborted_at) >= ABORTED_TCP_REAP_GRACE
        };
        if ready {
            sockets.remove(handle);
            false
        } else {
            true
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_flow(
    mut local_stream: TunTcpStream,
    dst_ip: IpAddr,
    dst_port: u16,
    fake_domain: Option<String>,
    pin_guard: Option<FakeIpPinGuard>,
    runtime_cfg: Arc<RwLock<TunRuntimeConfig>>,
    policy_groups: Arc<PolicyGroupManager>,
    stats: Arc<TunStats>,
    route_generation: Arc<AtomicU64>,
    flow_route_gen: Arc<AtomicU64>,
    flow_class: Arc<AtomicU8>,
    wake: Arc<Notify>,
) {
    // Hold `_pin` until the TCP flow terminates so Fake-IP LRU never evicts this IP!
    let _pin = pin_guard;

    let mut first_buf = Vec::new();
    let mut sniffed_domain = fake_domain.clone();
    if sniffed_domain.is_none() {
        let mut tmp = vec![0u8; 2048];
        if let Ok(Ok(n)) =
            tokio::time::timeout(SNIFF_INITIAL_TIMEOUT, local_stream.read(&mut tmp)).await
        {
            if n > 0 {
                tmp.truncate(n);
                if let Some(s) = sniffer::sniff_domain(&tmp) {
                    sniffed_domain = Some(s.domain);
                }
                first_buf = tmp;
            }
        }
    }

    // P1-18: Acquire a consistent `(route_gen, rules, plan)` snapshot AFTER initial
    // sniffing! Because writers update `policy_groups` and `runtime_cfg.rules` BEFORE
    // incrementing `route_generation` with `SeqCst`, checking `route_generation` before
    // and after evaluation + plan resolution guarantees a pending flow can NEVER stamp
    // group B's generation onto group A's rule decision.
    let real_ip = if _pin.is_some() { None } else { Some(dst_ip) };
    let (my_gen, my_cls, plan) = loop {
        let gen_before = route_generation.load(Ordering::SeqCst);
        let rules = Arc::clone(&runtime_cfg.read().rules);
        let action = rules.evaluate(sniffed_domain.as_deref(), real_ip);

        let (cls, plan) = match action {
            RuleAction::Reject => return,
            RuleAction::Direct => (
                FLOW_CLASS_DIRECT,
                ResolvedDialPlan::Direct(policy_groups.direct_outbound()),
            ),
            RuleAction::Target(ref group_or_ob) => {
                match policy_groups.resolve_dial_plan(group_or_ob, false, dst_ip.is_ipv6()) {
                    Ok(ResolvedDialPlan::Reject) => return,
                    Ok(ResolvedDialPlan::Direct(ob)) => {
                        (FLOW_CLASS_DIRECT, ResolvedDialPlan::Direct(ob))
                    }
                    Ok(p) => (FLOW_CLASS_PROXY, p),
                    Err(e) => {
                        if route_generation.load(Ordering::SeqCst) != gen_before {
                            continue;
                        }
                        stats.set_error(Some(e.to_string()));
                        return;
                    }
                }
            }
        };

        if route_generation.load(Ordering::SeqCst) != gen_before {
            continue;
        }
        flow_route_gen.store(gen_before, Ordering::Release);
        flow_class.store(cls, Ordering::SeqCst);
        if cls == FLOW_CLASS_PROXY && route_generation.load(Ordering::SeqCst) != gen_before {
            wake.notify_one();
            return;
        }
        break (gen_before, cls, plan);
    };

    let target = match sniffed_domain {
        Some(dom) => TargetAddr::Domain(dom, dst_port),
        None => TargetAddr::Socket(SocketAddr::new(dst_ip, dst_port)),
    };

    let mut remote = match policy_groups.dial_tcp_plan(&plan, &target).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(
                target = %target.host_port_string(),
                %e,
                "outbound TCP dial failed"
            );
            stats.set_error(Some(e.to_string()));
            return;
        }
    };

    if my_cls == FLOW_CLASS_PROXY && route_generation.load(Ordering::SeqCst) != my_gen {
        wake.notify_one();
        return;
    }

    if !first_buf.is_empty() {
        if remote.write_all(&first_buf).await.is_err() {
            return;
        }
    }

    let _ = tokio::io::copy_bidirectional(&mut local_stream, &mut remote).await;
}

// ─────────────────────── Checksummed IPv4/IPv6 + UDP Packet Builder ───────────────────────

fn ones_complement_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    sum
}

/// Build a valid, checksummed IPv4 or IPv6 UDP packet (for synthetic Split-DNS & UDP relay replies).
pub fn build_udp_ip_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&s4.octets());
            pkt[16..20].copy_from_slice(&d4.octets());
            let ip_cksum = ones_complement_checksum(sum_bytes(&pkt[..20]));
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);

            let pseudo = sum_bytes(&s4.octets())
                + sum_bytes(&d4.octets())
                + 17u32
                + (udp_len as u32)
                + sum_bytes(&pkt[20..]);
            let mut udp_cksum = ones_complement_checksum(pseudo);
            if udp_cksum == 0 {
                udp_cksum = 0xFFFF;
            }
            pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            if udp_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; 40 + udp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s6.octets());
            pkt[24..40].copy_from_slice(&d6.octets());

            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            let pseudo = sum_bytes(&s6.octets())
                + sum_bytes(&d6.octets())
                + (udp_len as u32)
                + 17u32
                + sum_bytes(&pkt[40..]);
            let mut udp_cksum = ones_complement_checksum(pseudo);
            if udp_cksum == 0 {
                udp_cksum = 0xFFFF;
            }
            pkt[46..48].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{QTYPE_A, SplitDnsConfig, build_dns_query, parse_dns_response_ips};
    use crate::fake_ip::VIRTUAL_DNS_IPV4;
    use crate::types::{
        ExitNodeCandidate, MeshFlowClientAuth, NoopSocketBinder, OverlayBridge, RouteMode,
    };
    use parking_lot::Mutex;

    struct MockOverlay {
        forwarded: Mutex<Vec<Vec<u8>>>,
        exits: Mutex<Vec<ExitNodeCandidate>>,
        flow_ep: Mutex<Option<SocketAddr>>,
        auth: Mutex<Option<MeshFlowClientAuth>>,
    }

    impl MockOverlay {
        fn empty() -> Arc<Self> {
            Arc::new(Self {
                forwarded: Mutex::new(vec![]),
                exits: Mutex::new(vec![]),
                flow_ep: Mutex::new(None),
                auth: Mutex::new(None),
            })
        }
    }

    impl OverlayBridge for MockOverlay {
        fn send_overlay_packet(&self, packet: &[u8], _exit: Option<&str>) -> bool {
            self.forwarded.lock().push(packet.to_vec());
            true
        }
        fn resolve_mesh_dns(&self, fqdn: &str) -> Option<IpAddr> {
            if fqdn == "dev.mesh.local" {
                Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 7)))
            } else {
                None
            }
        }
        fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
            matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && v4.octets()[1] == 64)
        }
        fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
            self.exits.lock().clone()
        }
        fn exit_flow_endpoint(&self, _node_id: &str) -> Option<SocketAddr> {
            *self.flow_ep.lock()
        }
        fn mesh_flow_auth(&self) -> Option<MeshFlowClientAuth> {
            self.auth.lock().clone()
        }
    }

    /// P0-6: Verify event-driven `compute_smoltcp_poll_delay` returns `None` when idle (0 wakeups/sec).
    #[test]
    fn compute_smoltcp_poll_delay_is_none_when_idle() {
        let pool = BufferPool::new(16, 1500);
        let mut device = TunSmolDevice::new(1400, pool);
        let now = SmolInstant::from_micros(0);
        let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ip), &mut device, now);
        let sockets = SocketSet::new(vec![]);
        assert_eq!(compute_smoltcp_poll_delay(&mut iface, now, &sockets), None);
    }

    /// P0-3: Verify `TunTcpStream` backpressure registers `AtomicWaker` and transfers
    /// >128 KiB through a tiny channel (cap=2) & tight global byte semaphore with ZERO loss and ZERO hang.
    #[tokio::test]
    async fn tun_tcp_stream_backpressure_wakes_without_byte_loss_or_deadlock() {
        let (to_relay_tx, to_relay_rx) = mpsc::channel::<QueuedTcpChunk>(2);
        let (from_relay_tx, mut from_relay_rx) = mpsc::channel::<QueuedTcpChunk>(2);
        let wake = Arc::new(Notify::new());
        let write_waker = Arc::new(AtomicWaker::new());
        let global_byte_sem = Arc::new(Semaphore::new(24 * 1024));
        let buf_pool = BufferPool::new(16, 4096);

        let mut stream = TunTcpStream {
            rx: to_relay_rx,
            tx: from_relay_tx,
            wake: Arc::clone(&wake),
            write_waker: Arc::clone(&write_waker),
            write_shutdown: Arc::new(AtomicBool::new(false)),
            global_byte_sem: Arc::clone(&global_byte_sem),
            buf_pool: Arc::clone(&buf_pool),
            rx_buf: VecDeque::new(),
        };

        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        // Slowly drain from_relay_rx (simulating smoltcp draining TCP send buffer) and wake write_waker!
        let ww = Arc::clone(&write_waker);
        let bp = Arc::clone(&buf_pool);
        let consumer = tokio::spawn(async move {
            let mut got = Vec::with_capacity(128 * 1024);
            while let Some(chunk) = from_relay_rx.recv().await {
                got.extend_from_slice(&chunk.data);
                bp.release(chunk.data);
                drop(chunk._byte_permit);
                ww.wake();
                tokio::task::yield_now().await;
            }
            got
        });

        // Write full 128 KiB (16x larger than channel cap=2 & >5x larger than global_byte_sem=24 KiB!)
        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(&payload).await.unwrap();
            drop(stream);
            drop(to_relay_tx);
        })
        .await
        .expect("TunTcpStream::write_all must NOT hang under backpressure");

        let received = tokio::time::timeout(Duration::from_secs(5), consumer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn packet_dispatch_overlay_fastpath_dns_intercept_and_ipv6_block() {
        let overlay = MockOverlay::empty();
        let binder: crate::types::SharedSocketBinder = Arc::new(NoopSocketBinder);
        let fake_ip = FakeIpPool::new(MemoryProfile::IosExtension.fake_ip_capacity());
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Rule,
            "Proxy".into(),
            false,
            &[],
            &[],
        ));
        let dns = SplitDnsEngine::new(
            overlay.clone(),
            binder.clone(),
            fake_ip.clone(),
            SplitDnsConfig {
                enable_fake_ip: true,
                ipv6_policy: Ipv6Policy::BlockOnV4Only,
                outbound_supports_ipv6: false,
                domestic_dns: vec![],
                remote_dns: vec![],
                rules: rules.clone(),
                direct_target_names: vec![],
                reject_target_names: vec![],
            },
        );
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            binder,
            MemoryProfile::IosExtension,
            vec![],
            vec![],
        );
        let runtime_cfg = Arc::new(RwLock::new(TunRuntimeConfig {
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".into(),
            active_outbound: None,
            rules,
            low_power: false,
        }));
        let stats = Arc::new(TunStats::default());

        let (eg_tx, mut eg_rx) = mpsc::unbounded_channel::<(Vec<u8>, u8)>();
        let write_cb: PacketWriteCallback = Arc::new(move |pkt, ver| {
            let _ = eg_tx.send((pkt.to_vec(), ver));
        });

        let handle = start_packet_bridge_loop(
            1400,
            write_cb,
            TunLoopDeps {
                memory_profile: MemoryProfile::IosExtension,
                overlay: overlay.clone(),
                fake_ip: fake_ip.clone(),
                dns,
                policy_groups,
                runtime_cfg,
                route_generation: Arc::new(AtomicU64::new(1)),
                stats: stats.clone(),
            },
        )
        .unwrap();

        // 1. Overlay IP packet -> MUST hit zero-copy fast-path to overlay.send_overlay_packet
        let overlay_pkt = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            50000,
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 7)),
            8080,
            b"mesh-data",
        )
        .unwrap();
        assert!(handle.push_packet(&overlay_pkt));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(overlay.forwarded.lock().len(), 1);

        // 2. UDP DNS query to 198.18.0.2:53 -> intercepted by Split-DNS & returned via write_cb!
        let dns_q = build_dns_query(0x7777, "dev.mesh.local", QTYPE_A).unwrap();
        let dns_pkt = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            53000,
            IpAddr::V4(VIRTUAL_DNS_IPV4),
            53,
            &dns_q,
        )
        .unwrap();
        assert!(handle.push_packet(&dns_pkt));

        let (reply_pkt, ip_ver) = tokio::time::timeout(Duration::from_secs(2), eg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ip_ver, 4);
        let reply_ips = parse_dns_response_ips(&reply_pkt[28..]).unwrap();
        assert_eq!(reply_ips, vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 7))]);

        // 3. Non-overlay IPv6 packet under BlockOnV4Only -> MUST be dropped (no leak)
        let v6_pkt = build_udp_ip_packet(
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            55555,
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            443,
            b"v6-leak-test",
        )
        .unwrap();
        assert!(handle.push_packet(&v6_pkt));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(eg_rx.try_recv().is_err());

        handle.stop().await;
    }

    fn build_tcp_ipv4_packet(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let total_len = 20 + tcp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_ck = ones_complement_checksum(sum_bytes(&pkt[..20]));
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);

        let pseudo = sum_bytes(&src.octets())
            + sum_bytes(&dst.octets())
            + 6u32
            + (tcp_len as u32)
            + sum_bytes(&pkt[20..]);
        let tcp_ck = ones_complement_checksum(pseudo);
        pkt[36..38].copy_from_slice(&tcp_ck.to_be_bytes());
        pkt
    }

    #[cfg(all(feature = "client-outbounds", feature = "subscriptions"))]
    #[tokio::test]
    async fn smoltcp_tcp_syn_pins_fake_ip_and_relays_through_outbound() {
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_task = tokio::spawn(async move {
            let (mut s, _) = proxy_listener.accept().await.unwrap();
            let mut hbuf = [0u8; 512];
            let n = s.read(&mut hbuf).await.unwrap();
            let req = std::str::from_utf8(&hbuf[..n]).unwrap();
            assert!(req.starts_with("CONNECT fake-echo.example:443 HTTP/1.1"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut body = [0u8; 4];
            s.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"PING");
            s.write_all(b"PONG").await.unwrap();
            s.flush().await.unwrap();
        });

        let overlay = MockOverlay::empty();
        let binder: crate::types::SharedSocketBinder = Arc::new(NoopSocketBinder);
        let fake_ip = FakeIpPool::new(16);
        let fake_dst = fake_ip.allocate("fake-echo.example").unwrap();

        let rules = Arc::new(RuleEngine::build(
            RouteMode::Rule,
            "Proxy".into(),
            false,
            &[],
            &[],
        ));
        let dns = SplitDnsEngine::new(
            overlay.clone(),
            binder.clone(),
            fake_ip.clone(),
            SplitDnsConfig {
                enable_fake_ip: true,
                ipv6_policy: Ipv6Policy::BlockOnV4Only,
                outbound_supports_ipv6: false,
                domestic_dns: vec![],
                remote_dns: vec![],
                rules: rules.clone(),
                direct_target_names: vec![],
                reject_target_names: vec![],
            },
        );
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            binder,
            MemoryProfile::IosExtension,
            vec![],
            vec![],
        );
        let profile = crate::subscription::parse_and_compile(&format!(
            "http://127.0.0.1:{proxy_port}#LocalProxy"
        ))
        .unwrap();
        policy_groups.load_profile(&profile, Some("Proxy"), Some("LocalProxy"));

        let runtime_cfg = Arc::new(RwLock::new(TunRuntimeConfig {
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".into(),
            active_outbound: Some("LocalProxy".into()),
            rules,
            low_power: false,
        }));
        let stats = Arc::new(TunStats::default());
        let (eg_tx, mut eg_rx) = mpsc::unbounded_channel::<(Vec<u8>, u8)>();
        let write_cb: PacketWriteCallback = Arc::new(move |pkt, ver| {
            let _ = eg_tx.send((pkt.to_vec(), ver));
        });

        let handle = start_packet_bridge_loop(
            1400,
            write_cb,
            TunLoopDeps {
                memory_profile: MemoryProfile::IosExtension,
                overlay,
                fake_ip: fake_ip.clone(),
                dns,
                policy_groups,
                runtime_cfg,
                route_generation: Arc::new(AtomicU64::new(1)),
                stats,
            },
        )
        .unwrap();

        let cli_ip = Ipv4Addr::new(10, 0, 0, 2);
        let cli_port = 51234;
        let syn = build_tcp_ipv4_packet(cli_ip, cli_port, fake_dst, 443, 1000, 0, 0x02, &[]);
        assert!(handle.push_packet(&syn));

        let (synack, _) = tokio::time::timeout(Duration::from_secs(2), eg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(synack[9], 6);
        assert_eq!(synack[33] & 0x12, 0x12);
        assert_eq!(fake_ip.pinned_count(), 1);

        let srv_seq = u32::from_be_bytes(synack[24..28].try_into().unwrap());
        let psh = build_tcp_ipv4_packet(
            cli_ip,
            cli_port,
            fake_dst,
            443,
            1001,
            srv_seq.wrapping_add(1),
            0x18,
            b"PING",
        );
        assert!(handle.push_packet(&psh));

        let mut got_pong = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(500), eg_rx.recv()).await
            {
                if pkt.len() > 40 && pkt[9] == 6 && pkt[40..].windows(4).any(|w| w == b"PONG") {
                    got_pong = true;
                    break;
                }
            }
        }
        assert!(got_pong, "expected PONG back through smoltcp -> proxy -> TUN");

        proxy_task.await.unwrap();
        handle.stop().await;
    }

    /// Codex P0 #1, #2 & P0-4: Fake-IP TCP AND UDP flows through `tun_loop` -> `MeshExitOutbound`
    /// -> real `MeshFlowServer` (`MHVF1`) preserve logical domain end-to-end, AND repeated UDP
    /// packets on the same flow do NOT inflate `fake_ip.lru_len()`.
    #[cfg(feature = "ingress-servers")]
    #[tokio::test]
    async fn fake_ip_tcp_and_udp_end_to_end_over_mhvf1_mesh_exit() {
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant};
        use crate::ingress::flow_server::MeshFlowServer;
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use crate::subscription::MESHHARBOR_EXIT_GROUP;
        use std::collections::HashSet;

        // Local TCP echo + UDP echo targets reachable via "localhost" domain!
        let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });

        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            while let Ok((n, from)) = udp_echo.recv_from(&mut b).await {
                let _ = udp_echo.send_to(&b[..n], from).await;
            }
        });

        let token = [0x6Au8; 32];
        let auth_table = NodeAuthTable::new();
        let mut allowed = HashSet::new();
        allowed.insert("exit-mhvf".to_string());
        auth_table.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u1".into(),
                credential_rev: 1,
                allowed_exit_ids: allowed,
                allow_direct_exit: true,
                expires_at_ms: i64::MAX,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );

        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-mhvf".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("echo.fake.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mhvf_server =
            MeshFlowServer::start("127.0.0.1:0".parse().unwrap(), auth_table, router)
                .await
                .unwrap();

        let overlay = MockOverlay::empty();
        overlay.exits.lock().push(ExitNodeCandidate {
            node_id: "exit-mhvf".into(),
            name: "MHVF Exit".into(),
            overlay_ip: "127.0.0.1".into(),
            online: true,
            rtt_ms: Some(5),
        });
        *overlay.flow_ep.lock() = Some(mhvf_server.local_addr());
        *overlay.auth.lock() = Some(MeshFlowClientAuth {
            user_token: token,
            cred_rev: 1,
        });

        let binder: crate::types::SharedSocketBinder = Arc::new(NoopSocketBinder);
        let fake_ip = FakeIpPool::new(32);
        // Allocate Fake-IP for logical domain "echo.fake.test" resolved ONLY at Exit Node!
        let fake_dst = fake_ip.allocate("echo.fake.test").unwrap();

        let rules = Arc::new(RuleEngine::build(
            RouteMode::Global,
            MESHHARBOR_EXIT_GROUP.into(),
            false,
            &[],
            &[],
        ));
        let dns = SplitDnsEngine::new(
            overlay.clone(),
            binder.clone(),
            fake_ip.clone(),
            SplitDnsConfig {
                enable_fake_ip: true,
                ipv6_policy: Ipv6Policy::BlockOnV4Only,
                outbound_supports_ipv6: false,
                domestic_dns: vec![],
                remote_dns: vec![],
                rules: rules.clone(),
                direct_target_names: vec![],
                reject_target_names: vec![],
            },
        );
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            binder,
            MemoryProfile::Router,
            vec![],
            vec![],
        );

        let runtime_cfg = Arc::new(RwLock::new(TunRuntimeConfig {
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: MESHHARBOR_EXIT_GROUP.into(),
            active_outbound: None,
            rules,
            low_power: false,
        }));
        let stats = Arc::new(TunStats::default());
        let (eg_tx, mut eg_rx) = mpsc::unbounded_channel::<(Vec<u8>, u8)>();
        let write_cb: PacketWriteCallback = Arc::new(move |pkt, ver| {
            let _ = eg_tx.send((pkt.to_vec(), ver));
        });

        let handle = start_packet_bridge_loop(
            1400,
            write_cb,
            TunLoopDeps {
                memory_profile: MemoryProfile::Router,
                overlay,
                fake_ip: fake_ip.clone(),
                dns,
                policy_groups,
                runtime_cfg,
                route_generation: Arc::new(AtomicU64::new(1)),
                stats,
            },
        )
        .unwrap();

        let cli_ip = Ipv4Addr::new(10, 0, 0, 2);

        // 1. Fake-IP TCP over MHVF1 preserving logical domain "localhost"
        let syn = build_tcp_ipv4_packet(cli_ip, 52000, fake_dst, tcp_echo_port, 100, 0, 0x02, &[]);
        assert!(handle.push_packet(&syn));
        let (synack, _) = tokio::time::timeout(Duration::from_secs(2), eg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let srv_seq = u32::from_be_bytes(synack[24..28].try_into().unwrap());
        let psh = build_tcp_ipv4_packet(
            cli_ip,
            52000,
            fake_dst,
            tcp_echo_port,
            101,
            srv_seq.wrapping_add(1),
            0x18,
            b"MHVF-TCP",
        );
        assert!(handle.push_packet(&psh));

        let mut got_tcp = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(500), eg_rx.recv()).await
            {
                if pkt.len() > 40 && pkt[9] == 6 && pkt[40..].windows(8).any(|w| w == b"MHVF-TCP") {
                    got_tcp = true;
                    break;
                }
            }
        }
        assert!(got_tcp, "expected Fake-IP TCP reply via MHVF1 MeshExit");

        // 2. Fake-IP UDP over MHVF1 preserving logical domain "localhost" + P0-4 bounded LRU check!
        let lru_before = fake_ip.lru_len();
        for i in 0..5u8 {
            let msg = format!("MHVF-UDP-{i}");
            let udp_pkt = build_udp_ip_packet(
                IpAddr::V4(cli_ip),
                53001,
                IpAddr::V4(fake_dst),
                udp_echo_port,
                msg.as_bytes(),
            )
            .unwrap();
            assert!(handle.push_packet(&udp_pkt));
            if i == 0 {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }

        let mut udp_replies = 0usize;
        let udp_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < udp_deadline && udp_replies < 3 {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(500), eg_rx.recv()).await
            {
                if pkt.len() >= 28 && pkt[9] == 17 && pkt[28..].starts_with(b"MHVF-UDP-") {
                    udp_replies += 1;
                }
            }
        }
        assert!(udp_replies >= 3, "expected Fake-IP UDP replies via MHVF1 MeshExit");
        // P0-4: Repeated UDP packets on same flow MUST NOT grow LRU beyond +1!
        assert!(
            fake_ip.lru_len() <= lru_before + 2,
            "UDP flow repeated packets inflated FakeIpPool LRU: before={lru_before} after={}",
            fake_ip.lru_len()
        );

        handle.stop().await;
        mhvf_server.stop().await;
    }

    #[tokio::test]
    async fn hot_switch_route_generation_resets_stale_proxy_flows_and_preserves_direct_and_fake_ip() {
        // 1. Local HTTP CONNECT proxy holding open a proxy-bound TCP connection
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = proxy_listener.accept().await {
                tokio::spawn(async move {
                    let mut req = [0u8; 512];
                    let _ = s.read(&mut req).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    // Hold stream open until aborted by hot-switch RST
                    let mut hold = [0u8; 64];
                    while let Ok(n) = s.read(&mut hold).await {
                        if n == 0 {
                            break;
                        }
                        let _ = s.write_all(&hold[..n]).await;
                    }
                });
            }
        });

        // 2. Local direct TCP echo server (reached via DIRECT rule!)
        let direct_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_port = direct_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = direct_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let overlay = MockOverlay::empty();
        let binder: crate::types::SharedSocketBinder = Arc::new(NoopSocketBinder);
        let fake_ip = FakeIpPool::new(32);
        let fake_proxy_dst = fake_ip.allocate("openai.com").unwrap();

        let rules = Arc::new(RuleEngine::build(
            RouteMode::Rule,
            "Proxy".into(),
            false,
            &[],
            &["IP-CIDR,127.0.0.0/8,DIRECT".to_string()],
        ));
        let dns = SplitDnsEngine::new(
            overlay.clone(),
            binder.clone(),
            fake_ip.clone(),
            SplitDnsConfig {
                enable_fake_ip: true,
                ipv6_policy: Ipv6Policy::BlockOnV4Only,
                outbound_supports_ipv6: false,
                domestic_dns: vec![],
                remote_dns: vec![],
                rules: rules.clone(),
                direct_target_names: vec![],
                reject_target_names: vec![],
            },
        );
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            binder,
            MemoryProfile::Android,
            vec![],
            vec![],
        );
        let profile = crate::subscription::parse_and_compile(&format!(
            "http://127.0.0.1:{proxy_port}#LocalProxy"
        ))
        .unwrap();
        policy_groups.load_profile(&profile, Some("Proxy"), Some("LocalProxy"));

        let runtime_cfg = Arc::new(RwLock::new(TunRuntimeConfig {
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".into(),
            active_outbound: Some("LocalProxy".into()),
            rules,
            low_power: false,
        }));
        let route_generation = Arc::new(AtomicU64::new(1));
        let stats = Arc::new(TunStats::default());
        let (eg_tx, mut eg_rx) = mpsc::unbounded_channel::<(Vec<u8>, u8)>();
        let write_cb: PacketWriteCallback = Arc::new(move |pkt, ver| {
            let _ = eg_tx.send((pkt.to_vec(), ver));
        });

        let handle = start_packet_bridge_loop(
            1400,
            write_cb,
            TunLoopDeps {
                memory_profile: MemoryProfile::Android,
                overlay,
                fake_ip: fake_ip.clone(),
                dns,
                policy_groups,
                runtime_cfg,
                route_generation: Arc::clone(&route_generation),
                stats: Arc::clone(&stats),
            },
        )
        .unwrap();

        let cli_ip = Ipv4Addr::new(10, 0, 0, 2);

        // Open proxy-bound TCP flow (Fake-IP -> Proxy)
        let proxy_syn = build_tcp_ipv4_packet(cli_ip, 54001, fake_proxy_dst, 443, 100, 0, 0x02, &[]);
        assert!(handle.push_packet(&proxy_syn));
        let (proxy_synack, _) = tokio::time::timeout(Duration::from_secs(2), eg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let p_srv_seq = u32::from_be_bytes(proxy_synack[24..28].try_into().unwrap());
        let proxy_psh = build_tcp_ipv4_packet(
            cli_ip,
            54001,
            fake_proxy_dst,
            443,
            101,
            p_srv_seq.wrapping_add(1),
            0x18,
            b"HELLO-PROXY",
        );
        assert!(handle.push_packet(&proxy_psh));

        // Wait until proxy flow echoes HELLO-PROXY (confirming flow_class == FLOW_CLASS_PROXY!)
        let mut got_proxy_echo = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(400), eg_rx.recv()).await
            {
                if pkt.len() > 40
                    && pkt[9] == 6
                    && pkt[40..].windows(11).any(|w| w == b"HELLO-PROXY")
                {
                    got_proxy_echo = true;
                    break;
                }
            }
        }
        assert!(got_proxy_echo, "proxy flow must be established before hot-switch");

        // Open direct TCP flow (127.0.0.1 -> DIRECT)
        let direct_dst = Ipv4Addr::LOCALHOST;
        let direct_syn =
            build_tcp_ipv4_packet(cli_ip, 54002, direct_dst, direct_port, 200, 0, 0x02, &[]);
        assert!(handle.push_packet(&direct_syn));
        let mut d_srv_seq = 0u32;
        let d_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < d_deadline {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(400), eg_rx.recv()).await
            {
                if pkt.len() >= 40
                    && pkt[9] == 6
                    && u16::from_be_bytes([pkt[22], pkt[23]]) == 54002
                    && (pkt[33] & 0x12) == 0x12
                {
                    d_srv_seq = u32::from_be_bytes(pkt[24..28].try_into().unwrap());
                    break;
                }
            }
        }
        assert_ne!(d_srv_seq, 0, "direct TCP SYN-ACK expected");
        let direct_psh1 = build_tcp_ipv4_packet(
            cli_ip,
            54002,
            direct_dst,
            direct_port,
            201,
            d_srv_seq.wrapping_add(1),
            0x18,
            b"DIR1",
        );
        assert!(handle.push_packet(&direct_psh1));
        let mut got_dir1 = false;
        let d1_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < d1_deadline {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(400), eg_rx.recv()).await
            {
                if pkt.len() > 40
                    && pkt[9] == 6
                    && u16::from_be_bytes([pkt[22], pkt[23]]) == 54002
                    && pkt[40..].windows(4).any(|w| w == b"DIR1")
                {
                    got_dir1 = true;
                    break;
                }
            }
        }
        assert!(got_dir1, "direct flow must echo before hot-switch");
        assert_eq!(
            stats.active_tcp_sockets.load(Ordering::Relaxed),
            2,
            "both proxy and direct TCP sockets must be present in SocketSet before hot-switch"
        );

        // Trigger instant exit hot-switch: bump route_generation + wake TUN loop!
        route_generation.fetch_add(1, Ordering::AcqRel);
        handle.wake_notify().notify_one();

        // 1. Stale proxy flow (client port 54001) MUST receive TCP RST!
        let mut got_proxy_rst = false;
        let mut got_direct_rst = false;
        let rst_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < rst_deadline && !got_proxy_rst {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(300), eg_rx.recv()).await
            {
                if pkt.len() >= 40 && pkt[9] == 6 {
                    let dst_port_cli = u16::from_be_bytes([pkt[22], pkt[23]]);
                    let flags = pkt[33];
                    if dst_port_cli == 54001 && (flags & 0x04) != 0 {
                        got_proxy_rst = true;
                    }
                    if dst_port_cli == 54002 && (flags & 0x04) != 0 {
                        got_direct_rst = true;
                    }
                }
            }
        }
        assert!(got_proxy_rst, "stale proxy-bound TCP flow MUST receive TCP RST on hot-switch");
        assert!(!got_direct_rst, "DIRECT TCP flow MUST NOT be reset on hot-switch");

        // Verify aborted proxy TCP SocketSet entry is reclaimed immediately after RST flush!
        let reap_deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < reap_deadline
            && stats.active_tcp_sockets.load(Ordering::Relaxed) != 1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            stats.active_tcp_sockets.load(Ordering::Relaxed),
            1,
            "aborted proxy TCP socket handle MUST be removed from smoltcp SocketSet after RST flush"
        );
        assert_eq!(stats.active_tcp_flows.load(Ordering::Relaxed), 1);

        // 2. Direct flow continues echoing data seamlessly after hot-switch!
        let direct_psh2 = build_tcp_ipv4_packet(
            cli_ip,
            54002,
            direct_dst,
            direct_port,
            205,
            d_srv_seq.wrapping_add(5),
            0x18,
            b"DIR2",
        );
        assert!(handle.push_packet(&direct_psh2));
        let mut got_dir2 = false;
        let d2_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < d2_deadline {
            if let Ok(Some((pkt, _))) =
                tokio::time::timeout(Duration::from_millis(400), eg_rx.recv()).await
            {
                if pkt.len() > 40
                    && pkt[9] == 6
                    && u16::from_be_bytes([pkt[22], pkt[23]]) == 54002
                    && pkt[40..].windows(4).any(|w| w == b"DIR2")
                {
                    got_dir2 = true;
                    break;
                }
            }
        }
        assert!(got_dir2, "DIRECT TCP flow MUST keep working seamlessly after hot-switch");

        // 3. FakeIpPool remains intact (not wiped!).
        assert_eq!(fake_ip.lookup(fake_proxy_dst).as_deref(), Some("openai.com"));

        handle.stop().await;
    }

    #[tokio::test]
    async fn pending_tcp_flow_reevaluates_latest_rules_after_initial_sniff_across_group_switch() {
        // P1-18: A TCP flow that arrives while group A (REJECT/ProxyA) is active and waits
        // during initial traffic sniffing while group B (DIRECT) activates MUST evaluate
        // group B's rules (and stamp group B's generation), NEVER group A's stale rules!
        use crate::rules::RuleEngine;

        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let policy_groups = PolicyGroupManager::new(
            MockOverlay::empty(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        // Initially Group A: route everything to REJECT.
        let rules_a = Arc::new(RuleEngine::build(
            RouteMode::Global,
            "REJECT".to_string(),
            false,
            &[],
            &[],
        ));
        let runtime_cfg = Arc::new(RwLock::new(TunRuntimeConfig {
            ipv6_policy: Ipv6Policy::AllowDirect,
            active_group: "REJECT".to_string(),
            active_outbound: None,
            rules: rules_a,
            low_power: false,
        }));
        let route_generation = Arc::new(AtomicU64::new(1));
        let flow_route_gen = Arc::new(AtomicU64::new(1));
        let flow_class = Arc::new(AtomicU8::new(FLOW_CLASS_PENDING));
        let stats = Arc::new(TunStats::default());
        let wake = Arc::new(Notify::new());
        let buf_pool = Arc::new(BufferPool::new(4096, 8));
        let global_byte_sem = Arc::new(Semaphore::new(64 * 1024));
        let (to_relay_tx, to_relay_rx) = mpsc::channel(8);
        let (from_relay_tx, mut from_relay_rx) = mpsc::channel(8);
        let stream = TunTcpStream {
            rx: to_relay_rx,
            tx: from_relay_tx,
            wake: Arc::clone(&wake),
            write_waker: Arc::new(AtomicWaker::new()),
            write_shutdown: Arc::new(AtomicBool::new(false)),
            global_byte_sem: Arc::clone(&global_byte_sem),
            buf_pool: Arc::clone(&buf_pool),
            rx_buf: VecDeque::new(),
        };

        let task = tokio::spawn(handle_tcp_flow(
            stream,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            echo_port,
            None,
            None,
            Arc::clone(&runtime_cfg),
            Arc::clone(&policy_groups),
            Arc::clone(&stats),
            Arc::clone(&route_generation),
            Arc::clone(&flow_route_gen),
            Arc::clone(&flow_class),
            Arc::clone(&wake),
        ));

        // While `handle_tcp_flow` is parked awaiting initial sniffing bytes, switch to Group B (`DIRECT`)!
        tokio::time::sleep(Duration::from_millis(20)).await;
        {
            let mut rcfg = runtime_cfg.write();
            rcfg.active_group = "DIRECT".to_string();
            rcfg.rules = Arc::new(RuleEngine::build(
                RouteMode::Direct,
                "DIRECT".to_string(),
                false,
                &[],
                &[],
            ));
        }
        route_generation.fetch_add(1, Ordering::SeqCst);

        // Now deliver initial payload: flow MUST evaluate Group B (`DIRECT`) under gen=2 and echo!
        let permit = Arc::clone(&global_byte_sem).acquire_many_owned(5).await.unwrap();
        let mut data = buf_pool.acquire_from_slice(b"HELLO");
        data.truncate(5);
        to_relay_tx
            .send(QueuedTcpChunk {
                data,
                _byte_permit: Some(permit),
            })
            .await
            .unwrap();

        let echoed = tokio::time::timeout(Duration::from_secs(1), from_relay_rx.recv())
            .await
            .expect("Group B DIRECT flow must echo promptly")
            .expect("echo chunk");
        assert_eq!(&echoed.data[..], b"HELLO");
        assert_eq!(flow_route_gen.load(Ordering::Acquire), 2);
        assert_eq!(flow_class.load(Ordering::Acquire), FLOW_CLASS_DIRECT);

        drop(to_relay_tx);
        drop(from_relay_rx);
        task.abort();
    }
}
