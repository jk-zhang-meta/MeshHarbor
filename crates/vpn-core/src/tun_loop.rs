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

use crate::dns::{RoutingSnapshot, SplitDnsEngine};
use crate::fake_ip::{FakeIpPinGuard, FakeIpPool, is_fake_ip_v4, is_virtual_dns_ip};
use crate::outbounds::{Outbound, OutboundUdpSocket, TargetAddr, copy_vecdeque_to_readbuf};
use crate::policy_group::{PolicyGroupManager, ResolvedDialPlan, ResolvedRoute};
#[cfg(test)]
use crate::rules::RuleEngine;
use crate::rules::RuleActionRef;
use crate::sniffer;
use crate::types::{
    AmortizedIdleState, BufferPool, CancelToken, Ipv6Policy, MemoryProfile, SharedOverlayBridge,
};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const SNIFF_INITIAL_TIMEOUT: Duration = Duration::from_millis(60);
const TCP_FLOW_TIMEOUT_SECS: u64 = 120;
const TCP_CLOSE_LINGER: Duration = Duration::from_secs(15);
const TCP_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const PENDING_LISTEN_TIMEOUT: Duration = Duration::from_secs(5);
const ABORTED_TCP_REAP_GRACE: Duration = Duration::from_millis(50);
const MAX_CONCURRENT_DNS_QUERIES: usize = 32;
const TCP_WRITE_CHUNK_MAX: usize = 8192;
const TCP_READ_CHUNK_MAX: usize = 4096;

/// RAII guard that notifies `run_core_loop` AFTER `handle_tcp_flow` (and its `TunTcpStream`
/// channel sender) has been completely dropped, preventing lost close/abort wakeups (P1-13).
struct WakeOnDrop(Arc<Notify>);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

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
    /// Active TCP/UDP relay flows served by `local_proxy` (`MixedProxyServer` / `REDIRECT` / `TPROXY`),
    /// tracked separately so `tun_loop` `.store(...)` never clobbers proxy flow counts in Mix mode.
    pub proxy_tcp_flows: AtomicUsize,
    pub proxy_udp_flows: AtomicUsize,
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

/// Hot-swappable immutable routing snapshot alias shared across TUN, local proxy, and DNS.
pub type TunRuntimeConfig = RoutingSnapshot;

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

/// Compute the exact next smoltcp timer wakeup delay (event-driven, unclamped!).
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
        .map(|d| Duration::from_micros(d.total_micros().max(1000)))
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

type PendingGlobalPermitFut = Pin<
    Box<
        dyn std::future::Future<Output = Result<OwnedSemaphorePermit, tokio::sync::AcquireError>>
            + Send,
    >,
>;

struct TunTcpStream {
    rx: mpsc::Receiver<QueuedTcpChunk>,
    tx: mpsc::Sender<QueuedTcpChunk>,
    wake: Arc<Notify>,
    write_waker: Arc<AtomicWaker>,
    write_shutdown: Arc<AtomicBool>,
    global_byte_sem: Arc<Semaphore>,
    /// FIFO pollable waiter on `global_byte_sem` used ONLY when the shared global byte
    /// budget is saturated (P0.4: zero O(N) `write_waker` broadcast, zero writer stalls!).
    pending_global_permit: Option<(usize, PendingGlobalPermitFut)>,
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
            Poll::Ready(Some(QueuedTcpChunk { data, _byte_permit })) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    this.rx_buf.extend(&data[n..]);
                }
                this.buf_pool.release(data);
                // P1-14: Release the owned global byte-budget permit BEFORE notifying
                // `run_core_loop` so the RX pump immediately sees the freed credits!
                drop(_byte_permit);
                this.wake.notify_one();
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for TunTcpStream {
    fn drop(&mut self) {
        // P1-14: Close & drain unread RX chunks (returning their global byte permits)
        // BEFORE notifying `run_core_loop` so budget-blocked sockets never strand!
        self.rx.close();
        while let Ok(chunk) = self.rx.try_recv() {
            self.buf_pool.release(chunk.data);
            drop(chunk._byte_permit);
        }
        self.pending_global_permit = None;
        self.wake.notify_one();
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_shutdown.load(Ordering::Acquire) {
            this.pending_global_permit = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP stream write side shut down",
            )));
        }
        if this.tx.is_closed() {
            this.pending_global_permit = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP stream closed",
            )));
        }
        let chunk_len = buf.len().min(TCP_WRITE_CHUNK_MAX);

        // If previously parked waiting on the shared global byte semaphore, poll that
        // FIFO waiter first so we never lose permits or stall behind other flows!
        if let Some((requested, mut fut)) = this.pending_global_permit.take() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    this.pending_global_permit = Some((requested, fut));
                    // Also register `write_waker` so flow close/eviction wakes us promptly.
                    this.write_waker.register(cx.waker());
                    if this.tx.is_closed() {
                        this.pending_global_permit = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "TUN TCP stream closed",
                        )));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "global byte semaphore closed",
                    )));
                }
                Poll::Ready(Ok(mut byte_permit)) => {
                    let write_len = chunk_len.min(requested);
                    if write_len < requested {
                        if let Some(exact) = byte_permit.split(write_len) {
                            byte_permit = exact;
                        }
                    }
                    match this.tx.try_reserve() {
                        Ok(slot_permit) => {
                            let data = this.buf_pool.acquire_from_slice(&buf[..write_len]);
                            slot_permit.send(QueuedTcpChunk {
                                data,
                                _byte_permit: Some(byte_permit),
                            });
                            this.wake.notify_one();
                            return Poll::Ready(Ok(write_len));
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            drop(byte_permit);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "TUN TCP stream closed",
                            )));
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            // Never hold global byte permits while waiting for a per-flow slot.
                            drop(byte_permit);
                        }
                    }
                }
            }
        }

        // Fast path + race-free targeted wakeup loop (P0-3 + P0.4):
        // - Per-flow channel backpressure wakes via targeted `this.write_waker`.
        // - Global byte semaphore saturation queues onto `global_byte_sem`'s FIFO waiter.
        for attempt in 0..2 {
            if this.tx.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN TCP stream closed",
                )));
            }

            if let Ok(slot_permit) = this.tx.try_reserve() {
                if let Ok(byte_permit) =
                    Arc::clone(&this.global_byte_sem).try_acquire_many_owned(chunk_len as u32)
                {
                    let data = this.buf_pool.acquire_from_slice(&buf[..chunk_len]);
                    slot_permit.send(QueuedTcpChunk {
                        data,
                        _byte_permit: Some(byte_permit),
                    });
                    this.wake.notify_one();
                    return Poll::Ready(Ok(chunk_len));
                }
                // Release per-flow slot BEFORE queueing on the shared global byte semaphore.
                drop(slot_permit);

                let mut fut: PendingGlobalPermitFut = Box::pin(
                    Arc::clone(&this.global_byte_sem).acquire_many_owned(chunk_len as u32),
                );
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(byte_permit)) => {
                        match this.tx.try_reserve() {
                            Ok(sp) => {
                                let data = this.buf_pool.acquire_from_slice(&buf[..chunk_len]);
                                sp.send(QueuedTcpChunk {
                                    data,
                                    _byte_permit: Some(byte_permit),
                                });
                                this.wake.notify_one();
                                return Poll::Ready(Ok(chunk_len));
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                drop(byte_permit);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "TUN TCP stream closed",
                                )));
                            }
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                drop(byte_permit);
                            }
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "global byte semaphore closed",
                        )));
                    }
                    Poll::Pending => {
                        this.pending_global_permit = Some((chunk_len, fut));
                        this.write_waker.register(cx.waker());
                        this.wake.notify_one();
                        if this.tx.is_closed() {
                            this.pending_global_permit = None;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "TUN TCP stream closed",
                            )));
                        }
                        return Poll::Pending;
                    }
                }
            } else if this.tx.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN TCP stream closed",
                )));
            }

            if attempt == 0 {
                this.write_waker.register(cx.waker());
                this.wake.notify_one();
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
    abort_on_close: Arc<AtomicBool>,
    pending_tx: Option<QueuedTcpChunk>,
    pending_tx_off: usize,
    created_at: Instant,
    relay_closed: bool,
    relay_closed_at: Option<Instant>,
    route_gen: Arc<AtomicU64>,
    flow_class: Arc<AtomicU8>,
    task: tokio::task::JoinHandle<()>,
}

struct ActiveUdpFlow {
    generation: u64,
    target: TargetAddr,
    tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    cancel: CancelToken,
    task: tokio::task::JoinHandle<()>,
    is_proxy_bound: bool,
    route_gen: u64,
}

struct TunUdpFlowGuard {
    tuple: Option<FlowTuple>,
    generation: u64,
    permit: Option<OwnedSemaphorePermit>,
    done_tx: mpsc::UnboundedSender<(FlowTuple, u64, OwnedSemaphorePermit)>,
}

impl Drop for TunUdpFlowGuard {
    fn drop(&mut self) {
        if let (Some(tuple), Some(permit)) = (self.tuple.take(), self.permit.take()) {
            let _ = self.done_tx.send((tuple, self.generation, permit));
        }
    }
}

// ─────────────────────── Start Entrypoints ───────────────────────

pub struct TunLoopDeps {
    pub memory_profile: MemoryProfile,
    pub overlay: SharedOverlayBridge,
    pub fake_ip: Arc<FakeIpPool>,
    pub dns: Arc<SplitDnsEngine>,
    pub policy_groups: Arc<PolicyGroupManager>,
    pub runtime_cfg: Arc<RwLock<Arc<RoutingSnapshot>>>,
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
    let dns_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_QUERIES));
    let udp_sem = Arc::new(Semaphore::new(max_udp));
    let (udp_done_tx, mut udp_done_rx) =
        mpsc::unbounded_channel::<(FlowTuple, u64, OwnedSemaphorePermit)>();
    let mut next_udp_gen: u64 = 0;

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
    let mut draining_tcp_tasks: Vec<(tokio::task::JoinHandle<()>, Instant)> = Vec::new();
    let mut udp_flows: HashMap<FlowTuple, ActiveUdpFlow> = HashMap::new();
    let loop_cancel = CancelToken::new();

    deps.stats.connected.store(true, Ordering::SeqCst);
    deps.stats.set_phase("running");

    let mut prev_tx = deps.stats.tx_bytes.load(Ordering::Relaxed);
    let mut prev_rx = deps.stats.rx_bytes.load(Ordering::Relaxed);
    let mut last_nonzero_bps = false;
    let mut bps_deadline: Option<Instant> = None;
    let mut last_route_gen = deps.route_generation.load(Ordering::Acquire);

    while !stop_flag.load(Ordering::Relaxed) {
        // Drain completed UDP workers (generation-fenced so stale completions never evict replacements).
        drain_completed_udp_flows(&mut udp_done_rx, &mut udp_flows);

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
                &loop_cancel,
                &buf_pool,
                &global_byte_sem,
                &dns_sem,
                &udp_sem,
                &udp_done_tx,
                &mut udp_done_rx,
                &mut next_udp_gen,
                &mut iface,
                &mut device,
                &mut sockets,
                &mut tcp_flows,
                &mut tcp_tuples,
                &mut reaping_tcp_handles,
                &mut draining_tcp_tasks,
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
            &mut reaping_tcp_handles,
            &mut draining_tcp_tasks,
            &buf_pool,
            &global_byte_sem,
            &wake,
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

        // Reap aborted TCP sockets right after `iface.poll` emits their RSTs
        // so ZERO 16 KiB `smoltcp` socket buffers ever leak (critical for iOS 15 MiB Jetsam!).
        reap_aborted_tcp_handles(&mut sockets, &mut reaping_tcp_handles);
        reap_draining_tcp_tasks(&mut draining_tcp_tasks);

        // Update 1s bps counter ONLY when armed and due; disarm cleanly after emitting one trailing `0`.
        let now_inst = Instant::now();
        if let Some(due) = bps_deadline {
            if now_inst >= due {
                let cur_tx = deps.stats.tx_bytes.load(Ordering::Relaxed);
                let cur_rx = deps.stats.rx_bytes.load(Ordering::Relaxed);
                let tx_delta = cur_tx.saturating_sub(prev_tx);
                let rx_delta = cur_rx.saturating_sub(prev_rx);
                deps.stats.tx_bps.store(tx_delta, Ordering::Relaxed);
                deps.stats.rx_bps.store(rx_delta, Ordering::Relaxed);
                prev_tx = cur_tx;
                prev_rx = cur_rx;
                last_nonzero_bps = tx_delta > 0 || rx_delta > 0;
                bps_deadline = if last_nonzero_bps {
                    Some(now_inst + Duration::from_secs(1))
                } else {
                    None
                };
            }
        } else {
            let cur_tx_now = deps.stats.tx_bytes.load(Ordering::Relaxed);
            let cur_rx_now = deps.stats.rx_bytes.load(Ordering::Relaxed);
            if last_nonzero_bps || cur_tx_now != prev_tx || cur_rx_now != prev_rx {
                bps_deadline = Some(now_inst + Duration::from_secs(1));
            }
        }

        deps.stats
            .active_tcp_flows
            .store(tcp_flows.len(), Ordering::Relaxed);
        deps.stats
            .active_tcp_sockets
            .store(sockets.iter().count(), Ordering::Relaxed);
        deps.stats
            .active_udp_flows
            .store(udp_flows.len(), Ordering::Relaxed);

        // Unified event-driven deadline selector (Phase 3.5):
        // min(smoltcp_delay, pending_connect, drop_linger, aborted_reap, armed_bps_tick)
        // When idle with no pending deadlines -> `None` -> ZERO timer wakeups/sec!
        let smoltcp_delay = compute_smoltcp_poll_delay(&mut iface, now_smol(base), &sockets);
        let mut pending_connect_delay: Option<Duration> = None;
        let mut drop_linger_delay: Option<Duration> = None;
        for (&handle, flow) in &tcp_flows {
            let sock = sockets.get::<tcp::Socket>(handle);
            if sock.state() == tcp::State::Listen {
                let rem = (flow.created_at + PENDING_LISTEN_TIMEOUT)
                    .saturating_duration_since(now_inst);
                pending_connect_delay = Some(pending_connect_delay.map_or(rem, |d| d.min(rem)));
            }
            if flow.relay_closed && flow.to_relay.is_none() && sock.send_queue() == 0 {
                if let Some(closed_at) = flow.relay_closed_at {
                    let rem = (closed_at + TCP_CLOSE_LINGER).saturating_duration_since(now_inst);
                    drop_linger_delay = Some(drop_linger_delay.map_or(rem, |d| d.min(rem)));
                }
            }
        }
        let aborted_reap_delay = reaping_tcp_handles
            .iter()
            .map(|&(_, aborted_at)| {
                (aborted_at + ABORTED_TCP_REAP_GRACE).saturating_duration_since(now_inst)
            })
            .min();
        let draining_task_delay = draining_tcp_tasks
            .iter()
            .map(|(_, started_at)| {
                (*started_at + TCP_GRACEFUL_DRAIN_TIMEOUT).saturating_duration_since(now_inst)
            })
            .min();
        let bps_delay = bps_deadline.map(|due| due.saturating_duration_since(now_inst));

        let poll_wait = [
            smoltcp_delay,
            pending_connect_delay,
            drop_linger_delay,
            aborted_reap_delay,
            draining_task_delay,
            bps_delay,
        ]
        .into_iter()
        .flatten()
        .min();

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
                            &loop_cancel,
                            &buf_pool,
                            &global_byte_sem,
                            &dns_sem,
                            &udp_sem,
                            &udp_done_tx,
                            &mut udp_done_rx,
                            &mut next_udp_gen,
                            &mut iface,
                            &mut device,
                            &mut sockets,
                            &mut tcp_flows,
                            &mut tcp_tuples,
                            &mut reaping_tcp_handles,
                            &mut draining_tcp_tasks,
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
            done = udp_done_rx.recv() => {
                if let Some((tuple, exited_gen, _permit)) = done {
                    if udp_flows.get(&tuple).is_some_and(|f| f.generation == exited_gen) {
                        udp_flows.remove(&tuple);
                    }
                    drain_completed_udp_flows(&mut udp_done_rx, &mut udp_flows);
                }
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
    loop_cancel.cancel();
    for (handle, flow) in tcp_flows.drain() {
        flow.task.abort();
        flow.write_waker.wake();
        if let Some(chunk) = flow.pending_tx {
            buf_pool.release(chunk.data);
        }
        sockets.remove(handle);
    }
    for (task, _) in draining_tcp_tasks.drain(..) {
        task.abort();
    }
    for (handle, _) in reaping_tcp_handles.drain(..) {
        sockets.remove(handle);
    }
    deps.stats.active_tcp_sockets.store(0, Ordering::Relaxed);
    for (_, u) in udp_flows.drain() {
        u.cancel.cancel();
        u.task.abort();
    }
    deps.stats.active_tcp_flows.store(0, Ordering::Relaxed);
    deps.stats.active_udp_flows.store(0, Ordering::Relaxed);
    deps.stats.tx_bps.store(0, Ordering::Relaxed);
    deps.stats.rx_bps.store(0, Ordering::Relaxed);
    deps.stats.connected.store(false, Ordering::SeqCst);
    deps.stats.set_phase("stopped");
}

fn drain_completed_udp_flows(
    udp_done_rx: &mut mpsc::UnboundedReceiver<(FlowTuple, u64, OwnedSemaphorePermit)>,
    udp_flows: &mut HashMap<FlowTuple, ActiveUdpFlow>,
) {
    while let Ok((tuple, exited_gen, _permit)) = udp_done_rx.try_recv() {
        if udp_flows
            .get(&tuple)
            .is_some_and(|f| f.generation == exited_gen)
        {
            udp_flows.remove(&tuple);
        }
    }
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
    loop_cancel: &CancelToken,
    buf_pool: &Arc<BufferPool>,
    global_byte_sem: &Arc<Semaphore>,
    dns_sem: &Arc<Semaphore>,
    udp_sem: &Arc<Semaphore>,
    udp_done_tx: &mpsc::UnboundedSender<(FlowTuple, u64, OwnedSemaphorePermit)>,
    udp_done_rx: &mut mpsc::UnboundedReceiver<(FlowTuple, u64, OwnedSemaphorePermit)>,
    next_udp_gen: &mut u64,
    iface: &mut Interface,
    device: &mut TunSmolDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<SocketHandle, ActiveTcpFlow>,
    tcp_tuples: &mut HashMap<FlowTuple, SocketHandle>,
    reaping_tcp_handles: &mut Vec<(SocketHandle, Instant)>,
    draining_tcp_tasks: &mut Vec<(tokio::task::JoinHandle<()>, Instant)>,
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

    // ── STEP 2: Split-DNS + Fake-IP interception (UDP :53 or virtual DNS IP), bounded by Semaphore(32) ──
    if hdr.proto == 17 && pkt.len() >= hdr.l4_offset + 8 {
        let src_port = u16::from_be_bytes([pkt[hdr.l4_offset], pkt[hdr.l4_offset + 1]]);
        let dst_port = u16::from_be_bytes([pkt[hdr.l4_offset + 2], pkt[hdr.l4_offset + 3]]);
        if dst_port == 53 || is_virtual_dns_ip(hdr.dst_ip) {
            let Ok(dns_permit) = Arc::clone(dns_sem).try_acquire_owned() else {
                tracing::debug!("dropping DNS query: max concurrent DNS cap (32) reached");
                buf_pool.release(pkt);
                return;
            };
            let dns_payload = pkt[hdr.l4_offset + 8..].to_vec();
            buf_pool.release(pkt);
            let dns = Arc::clone(&deps.dns);
            let eg = egress_tx.clone();
            let dns_cancel = loop_cancel.clone();
            let src_ip = hdr.src_ip;
            let dst_ip = hdr.dst_ip;
            tokio::spawn(async move {
                let _dns_permit = dns_permit;
                tokio::select! {
                    biased;
                    _ = dns_cancel.cancelled() => {}
                    resp = dns.handle_query(&dns_payload) => {
                        if let Some(reply_pkt) =
                            build_udp_ip_packet(dst_ip, dst_port, src_ip, src_port, &resp)
                        {
                            let _ = eg.send(reply_pkt).await;
                        }
                    }
                }
            });
            return;
        }
    }

    // ── STEP 3: Explicit IPv6 Policy Guard via zero-alloc RoutingSnapshot (prevent silent IPv6 leaks!) ──
    let snap = Arc::clone(&*deps.runtime_cfg.read());
    if hdr.version == 6
        && snap.ipv6_policy == Ipv6Policy::BlockOnV4Only
        && !snap.outbound_supports_ipv6
    {
        buf_pool.release(pkt);
        return;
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

            // Native L3 fast-path for non-Fake-IP TCP when MeshExit does not prefer MHVF1 flow mode (P0-7 O(1)).
            // Uses non-mutating `peek_for_transport` so flow-mode connections through a LoadBalance
            // group advance the round-robin cursor ONLY ONCE on actual dispatch inside `handle_tcp_flow`!
            let is_fake = matches!(hdr.dst_ip, IpAddr::V4(v4) if is_fake_ip_v4(v4));
            if !is_fake && !tcp_tuples.contains_key(&tuple) {
                if let RuleActionRef::Target(target_name) =
                    snap.rules.evaluate_ref(None, Some(hdr.dst_ip))
                {
                    if let Ok(ResolvedRoute::MeshExit {
                        outbound,
                        candidate,
                    }) = deps.policy_groups.peek_for_transport(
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
                    pump_tcp_flows(
                        sockets,
                        tcp_flows,
                        tcp_tuples,
                        reaping_tcp_handles,
                        draining_tcp_tasks,
                        buf_pool,
                        global_byte_sem,
                        wake,
                    );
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
                let abort_on_close = Arc::new(AtomicBool::new(false));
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
                    pending_global_permit: None,
                    buf_pool: Arc::clone(buf_pool),
                    rx_buf: VecDeque::new(),
                };

                let policy_groups = Arc::clone(&deps.policy_groups);
                let runtime_cfg = Arc::clone(&deps.runtime_cfg);
                let stats = Arc::clone(&deps.stats);
                let route_generation = Arc::clone(&deps.route_generation);
                let flow_route_gen_task = Arc::clone(&flow_route_gen);
                let flow_class_task = Arc::clone(&flow_class);
                let abort_on_close_task = Arc::clone(&abort_on_close);
                let wake_task = Arc::clone(wake);
                let wake_on_drop = Arc::clone(wake);
                let task = tokio::spawn(async move {
                    // P1-13: Wake `run_core_loop` AFTER `handle_tcp_flow` and its
                    // `TunTcpStream` channel sender have dropped!
                    let _wake_guard = WakeOnDrop(wake_on_drop);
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
                        abort_on_close_task,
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
                        abort_on_close,
                        pending_tx: None,
                        pending_tx_off: 0,
                        created_at: Instant::now(),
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

            let tuple = FlowTuple {
                src_ip: hdr.src_ip,
                src_port,
                dst_ip: hdr.dst_ip,
                dst_port,
            };

            // P0-4: Look up existing UDP flow BEFORE calling `fake_ip.pin_guard()` so repeated
            // datagrams on an existing flow NEVER push duplicate `lru` entries!
            // Also verify `route_gen` on proxy-bound flows so a hot-switch NEVER reuses a stale tuple!
            drain_completed_udp_flows(udp_done_rx, udp_flows);
            let cur_route_gen = deps.route_generation.load(Ordering::Acquire);
            if let Some(existing) = udp_flows.get(&tuple) {
                let gen_ok = !existing.is_proxy_bound || existing.route_gen == cur_route_gen;
                if gen_ok && !existing.tx.is_closed() {
                    let payload = pkt[hdr.l4_offset + 8..].to_vec();
                    let target = existing.target.clone();
                    let _ = existing.tx.try_send((payload, target));
                    buf_pool.release(pkt);
                    return;
                } else if let Some(dead) = udp_flows.remove(&tuple) {
                    dead.cancel.cancel();
                }
            }

            let is_fake = matches!(hdr.dst_ip, IpAddr::V4(v4) if is_fake_ip_v4(v4));
            let mut udp_permit: Option<tokio::sync::OwnedSemaphorePermit> = None;
            let (domain_opt, pin_guard) = if is_fake {
                // Acquire bounded UDP flow permit BEFORE pinning Fake-IP!
                let Ok(permit) = Arc::clone(udp_sem).try_acquire_owned() else {
                    tracing::debug!(max_udp, "dropping UDP flow: at MemoryProfile cap");
                    buf_pool.release(pkt);
                    return;
                };
                udp_permit = Some(permit);
                match hdr.dst_ip {
                    IpAddr::V4(v4) => match deps.fake_ip.pin_guard(v4) {
                        Some((d, g)) => (Some(d), Some(g)),
                        None => {
                            drop(udp_permit);
                            buf_pool.release(pkt);
                            return;
                        }
                    },
                    _ => unreachable!(),
                }
            } else {
                (None, None)
            };

            let target = match domain_opt {
                Some(ref d) => TargetAddr::Domain(d.clone(), dst_port),
                None => TargetAddr::Socket(SocketAddr::new(hdr.dst_ip, dst_port)),
            };

            let real_ip = if pin_guard.is_some() {
                None
            } else {
                Some(hdr.dst_ip)
            };
            // P1-18 + P2-1 + P2-2: Resolve the route ONCE inside a Dekker-fenced loop
            // WITHOUT acquiring a `FlowLoadLease` yet, so:
            // - LoadBalance round-robin cursors advance EXACTLY ONCE (never double-advanced!),
            // - Raw numeric-IP native L3 UDP fast-path forwards without acquiring/dropping
            //   a `FlowLoadLease` or inflating `total_flows`, and
            // - Flow-mode forwarding commits the `FlowLoadLease` only after confirmation!
            let (udp_route_gen, plan) = loop {
                let gen_before = deps.route_generation.load(Ordering::SeqCst);
                let udp_snap = Arc::clone(&*deps.runtime_cfg.read());
                let action = udp_snap.rules.evaluate_ref(domain_opt.as_deref(), real_ip);
                let plan_res = match action {
                    RuleActionRef::Reject => {
                        drop(udp_permit);
                        buf_pool.release(pkt);
                        return;
                    }
                    RuleActionRef::Direct => {
                        Ok(ResolvedDialPlan::Direct(deps.policy_groups.direct_outbound()))
                    }
                    RuleActionRef::Target(t) => deps
                        .policy_groups
                        .resolve_dial_plan_for_target_unleased(
                            t,
                            domain_opt.as_deref(),
                            dst_port,
                            true,
                            hdr.dst_ip.is_ipv6(),
                        ),
                };
                if deps.route_generation.load(Ordering::SeqCst) != gen_before {
                    continue;
                }
                match plan_res {
                    Ok(ResolvedDialPlan::Reject) => {
                        drop(udp_permit);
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
                        drop(udp_permit);
                        buf_pool.release(pkt);
                        return;
                    }
                    Ok(p) => {
                        break (gen_before, p);
                    }
                    Err(e) => {
                        deps.stats.set_error(Some(e.to_string()));
                        drop(udp_permit);
                        buf_pool.release(pkt);
                        return;
                    }
                }
            };

            // Flow-mode forwarding confirmed: acquire UDP flow permit (for numeric IP flows)
            // and commit the deferred `FlowLoadLease` (P2-2)!
            let udp_permit = match udp_permit {
                Some(p) => p,
                None => match Arc::clone(udp_sem).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::debug!(max_udp, "dropping UDP flow: at MemoryProfile cap");
                        buf_pool.release(pkt);
                        return;
                    }
                },
            };
            deps.policy_groups.acquire_plan_load_lease(&plan);
            let payload = pkt[hdr.l4_offset + 8..].to_vec();
            buf_pool.release(pkt);

            let is_proxy_bound = !matches!(plan, ResolvedDialPlan::Direct(_));
            *next_udp_gen = next_udp_gen.wrapping_add(1).max(1);
            let flow_gen = *next_udp_gen;
            let flow_cancel = CancelToken::new();
            let flow_guard = TunUdpFlowGuard {
                tuple: Some(tuple),
                generation: flow_gen,
                permit: Some(udp_permit),
                done_tx: udp_done_tx.clone(),
            };
            let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(16);
            let _ = tx.try_send((payload, target.clone()));
            let eg = egress_tx.clone();
            let stats = Arc::clone(&deps.stats);
            let policy_groups = Arc::clone(&deps.policy_groups);
            let initial_target = target.clone();
            let cancel_task = flow_cancel.clone();
            let udp_task = tokio::spawn(async move {
                let _guard = flow_guard;
                // Hold FakeIpPinGuard for entire UDP flow lifetime!
                let _pin = pin_guard;
                // P1-6 + P1-7: Race `cancel_task` against the ENTIRE dial + relay lifecycle
                // and bound outbound dial & send operations so cancellation ALWAYS releases
                // permits, sockets, and Fake-IP pins promptly!
                tokio::select! {
                    biased;
                    _ = cancel_task.cancelled() => {}
                    _ = async {
                        let dial_deadline = Instant::now() + UDP_DIAL_TIMEOUT;
                        let sock: Box<dyn OutboundUdpSocket> = match tokio::time::timeout(
                            UDP_DIAL_TIMEOUT,
                            policy_groups.dial_udp_plan_with_deadline(
                                &plan,
                                &initial_target,
                                dial_deadline,
                            ),
                        )
                        .await
                        {
                            Ok(Ok(s)) => s,
                            Ok(Err(e)) => {
                                stats.set_error(Some(e.to_string()));
                                return;
                            }
                            Err(_) => {
                                stats.set_error(Some("UDP outbound dial timed out".into()));
                                return;
                            }
                        };
                        let mut rbuf = vec![0u8; 4096];
                        let (mut idle_state, deadline) = AmortizedIdleState::new(UDP_IDLE_TIMEOUT);
                        let idle_sleep = tokio::time::sleep_until(deadline);
                        tokio::pin!(idle_sleep);
                        loop {
                            tokio::select! {
                                maybe_msg = rx.recv() => {
                                    let Some((data, dst)) = maybe_msg else { break };
                                    idle_state.record_activity(idle_sleep.as_mut());
                                    if !matches!(
                                        tokio::time::timeout(
                                            UDP_SEND_TIMEOUT,
                                            sock.send_to(&data, &dst),
                                        )
                                        .await,
                                        Ok(Ok(_))
                                    ) {
                                        break;
                                    }
                                }
                                res = sock.recv_from(&mut rbuf) => {
                                    match res {
                                        Ok((n, _src)) => {
                                            idle_state.record_activity(idle_sleep.as_mut());
                                            if let Some(reply) = build_udp_ip_packet(
                                                tuple.dst_ip,
                                                tuple.dst_port,
                                                tuple.src_ip,
                                                tuple.src_port,
                                                &rbuf[..n],
                                            ) {
                                                if !matches!(
                                                    tokio::time::timeout(
                                                        UDP_SEND_TIMEOUT,
                                                        eg.send(reply),
                                                    )
                                                    .await,
                                                    Ok(Ok(()))
                                                ) {
                                                    break;
                                                }
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                _ = &mut idle_sleep => {
                                    if idle_state.check_expired(idle_sleep.as_mut()) {
                                        break;
                                    }
                                }
                            }
                        }
                    } => {}
                }
            });

            if let Some(prev) = udp_flows.insert(
                tuple,
                ActiveUdpFlow {
                    generation: flow_gen,
                    target,
                    tx,
                    cancel: flow_cancel,
                    task: udp_task,
                    is_proxy_bound,
                    route_gen: udp_route_gen,
                },
            ) {
                prev.cancel.cancel();
                prev.task.abort();
            }
        }

        _ => {
            buf_pool.release(pkt);
        }
    }
}

/// Pump smoltcp sockets <-> relay tasks with strict P0-3 backpressure and P0.4 targeted wakeups:
/// - NEVER calls `sock.recv_slice()` before `to_relay.try_reserve()` AND byte-permit check.
/// - Wakes `flow.write_waker` per-flow when `from_relay` drains; global byte-budget releases
///   directly wake FIFO waiters registered on `global_byte_sem` (ZERO O(N) broadcast!).
/// - Always aborts relay tasks on eviction; uses `sock.abort()` + 50ms RST reap on dial failure
///   or route invalidation while preserving graceful FIN on normal EOF.
#[allow(clippy::too_many_arguments)]
fn pump_tcp_flows(
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<SocketHandle, ActiveTcpFlow>,
    tcp_tuples: &mut HashMap<FlowTuple, SocketHandle>,
    reaping_tcp_handles: &mut Vec<(SocketHandle, Instant)>,
    draining_tcp_tasks: &mut Vec<(tokio::task::JoinHandle<()>, Instant)>,
    buf_pool: &Arc<BufferPool>,
    global_byte_sem: &Arc<Semaphore>,
    wake: &Arc<Notify>,
) {
    let mut to_remove: Vec<(SocketHandle, bool)> = Vec::new();
    let mut to_abort = Vec::new();
    let mut budget_blocked_rx = false;
    let mut released_global_credits = false;

    for (&handle, flow) in tcp_flows.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(handle);

        // P1-13: Honor `abort_on_close` immediately without requiring `from_relay`
        // `Disconnected` first so dial/reject errors never lose their final wakeup!
        if flow.abort_on_close.load(Ordering::Acquire) {
            to_abort.push(handle);
            continue;
        }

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
                budget_blocked_rx = true;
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
        let mut abort_now = false;
        while sock.can_send() {
            if let Some(ref chunk) = flow.pending_tx {
                if flow.pending_tx_off < chunk.data.len() {
                    match sock.send_slice(&chunk.data[flow.pending_tx_off..]) {
                        Ok(n) if n > 0 => {
                            flow.pending_tx_off += n;
                            if flow.pending_tx_off >= chunk.data.len() {
                                if let Some(done) = flow.pending_tx.take() {
                                    buf_pool.release(done.data);
                                    if done._byte_permit.is_some() {
                                        released_global_credits = true;
                                    }
                                    // Dropping `done._byte_permit` directly wakes FIFO semaphore waiters!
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
                        if done._byte_permit.is_some() {
                            released_global_credits = true;
                        }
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
                    if flow.abort_on_close.load(Ordering::Acquire) {
                        abort_now = true;
                    } else if !flow.relay_closed {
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

        if !abort_now && flow.abort_on_close.load(Ordering::Acquire) {
            abort_now = true;
        }

        if abort_now {
            to_abort.push(handle);
            continue;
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
                .is_some_and(|t| t.elapsed() >= TCP_CLOSE_LINGER);
        let listen_stuck =
            state == tcp::State::Listen && flow.created_at.elapsed() >= PENDING_LISTEN_TIMEOUT;
        if state == tcp::State::Closed
            || (both_halves_closed && state == tcp::State::TimeWait && sock.send_queue() == 0)
            || linger_expired
            || listen_stuck
        {
            // P1-12: On graceful teardown (remote half-closed + local final upload queued
            // into `to_relay` and EOF sent -> TimeWait/Closed), allow the relay task a
            // bounded drain window (`TCP_GRACEFUL_DRAIN_TIMEOUT`) to flush queued upload
            // bytes upstream instead of aborting it immediately!
            let allow_graceful_drain = both_halves_closed && !listen_stuck && !linger_expired;
            to_remove.push((handle, allow_graceful_drain));
        }
    }

    let now = Instant::now();
    for h in to_abort {
        let sock = sockets.get_mut::<tcp::Socket>(h);
        sock.abort();
        reaping_tcp_handles.push((h, now));
        if let Some(f) = tcp_flows.remove(&h) {
            f.task.abort();
            f.write_waker.wake();
            if let Some(chunk) = f.pending_tx {
                buf_pool.release(chunk.data);
                if chunk._byte_permit.is_some() {
                    released_global_credits = true;
                }
            }
            tcp_tuples.remove(&f.tuple);
        }
    }

    for (h, allow_graceful_drain) in to_remove {
        if let Some(f) = tcp_flows.remove(&h) {
            if allow_graceful_drain && !f.task.is_finished() {
                draining_tcp_tasks.push((f.task, now));
            } else {
                f.task.abort();
            }
            f.write_waker.wake();
            if let Some(chunk) = f.pending_tx {
                buf_pool.release(chunk.data);
                if chunk._byte_permit.is_some() {
                    released_global_credits = true;
                }
            }
            tcp_tuples.remove(&f.tuple);
        }
        sockets.remove(h);
    }

    // P1-14: If an earlier flow was skipped due to global byte-budget exhaustion and a
    // later flow (or cleanup) freed credits in this pass, immediately re-wake the pump!
    if budget_blocked_rx && released_global_credits {
        wake.notify_one();
    }
}

fn reap_draining_tcp_tasks(draining: &mut Vec<(tokio::task::JoinHandle<()>, Instant)>) {
    if draining.is_empty() {
        return;
    }
    let now = Instant::now();
    draining.retain(|(task, started_at)| {
        if task.is_finished() {
            return false;
        }
        if now.saturating_duration_since(*started_at) >= TCP_GRACEFUL_DRAIN_TIMEOUT {
            task.abort();
            return false;
        }
        true
    });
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
    // 1. Cancel & evict stale proxy-bound UDP flows (preserve direct UDP flows)
    udp_flows.retain(|_, f| {
        let keep = !f.is_proxy_bound || f.route_gen == cur_route_gen;
        if !keep {
            f.cancel.cancel();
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
            }
            tcp_tuples.remove(&f.tuple);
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
    runtime_cfg: Arc<RwLock<Arc<RoutingSnapshot>>>,
    policy_groups: Arc<PolicyGroupManager>,
    stats: Arc<TunStats>,
    route_generation: Arc<AtomicU64>,
    flow_route_gen: Arc<AtomicU64>,
    flow_class: Arc<AtomicU8>,
    abort_on_close: Arc<AtomicBool>,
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
    // sniffing! Because writers update `policy_groups` and `runtime_cfg` BEFORE
    // incrementing `route_generation` with `SeqCst`, checking `route_generation` before
    // and after evaluation + plan resolution guarantees a pending flow can NEVER stamp
    // group B's generation onto group A's rule decision.
    let real_ip = if _pin.is_some() { None } else { Some(dst_ip) };
    let (my_gen, my_cls, plan) = loop {
        let gen_before = route_generation.load(Ordering::SeqCst);
        let snap = Arc::clone(&*runtime_cfg.read());
        let action = snap.rules.evaluate_ref(sniffed_domain.as_deref(), real_ip);

        let (cls, plan) = match action {
            RuleActionRef::Reject => {
                abort_on_close.store(true, Ordering::Release);
                wake.notify_one();
                return;
            }
            RuleActionRef::Direct => (
                FLOW_CLASS_DIRECT,
                ResolvedDialPlan::Direct(policy_groups.direct_outbound()),
            ),
            RuleActionRef::Target(group_or_ob) => {
                match policy_groups.resolve_dial_plan_for_target(
                    group_or_ob,
                    sniffed_domain.as_deref(),
                    dst_port,
                    false,
                    dst_ip.is_ipv6(),
                ) {
                    Ok(ResolvedDialPlan::Reject) => {
                        abort_on_close.store(true, Ordering::Release);
                        wake.notify_one();
                        return;
                    }
                    Ok(ResolvedDialPlan::Direct(ob)) => {
                        (FLOW_CLASS_DIRECT, ResolvedDialPlan::Direct(ob))
                    }
                    Ok(p) => (FLOW_CLASS_PROXY, p),
                    Err(e) => {
                        if route_generation.load(Ordering::SeqCst) != gen_before {
                            continue;
                        }
                        stats.set_error(Some(e.to_string()));
                        abort_on_close.store(true, Ordering::Release);
                        wake.notify_one();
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
            abort_on_close.store(true, Ordering::Release);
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
            abort_on_close.store(true, Ordering::Release);
            wake.notify_one();
            return;
        }
    };

    if my_cls == FLOW_CLASS_PROXY && route_generation.load(Ordering::SeqCst) != my_gen {
        abort_on_close.store(true, Ordering::Release);
        wake.notify_one();
        return;
    }

    if !first_buf.is_empty() {
        if remote.write_all(&first_buf).await.is_err() {
            abort_on_close.store(true, Ordering::Release);
            wake.notify_one();
            return;
        }
    }

    let _ = tokio::io::copy_bidirectional_with_sizes(
        &mut local_stream,
        &mut remote,
        64 * 1024,
        64 * 1024,
    )
    .await;
    // Normal EOF: leave `abort_on_close == false` so smoltcp sends graceful FIN!
    wake.notify_one();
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
            pending_global_permit: None,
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
        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            "Proxy",
            None,
            rules,
            false,
        ))));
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
        let profile = crate::subscription::CompiledProfile {
            version: crate::subscription::COMPILED_PROFILE_VERSION,
            outbounds: vec![crate::subscription::OutboundConfig {
                name: "LocalProxy".into(),
                protocol: crate::subscription::OutboundProtocol::Http {
                    server: "127.0.0.1".into(),
                    port: proxy_port,
                    username: None,
                    password: None,
                    tls: false,
                    sni: None,
                    skip_cert_verify: false,
                },
            }],
            groups: vec![crate::subscription::PolicyGroupConfig {
                name: "Proxy".into(),
                kind: crate::subscription::PolicyGroupKind::Select,
                proxies: vec!["LocalProxy".into()],
                url: None,
                interval_secs: 0,
                tolerance_ms: 0,
            }],
            rules: vec![],
        };
        policy_groups.load_profile(&profile, Some("Proxy"), Some("LocalProxy"));

        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            "Proxy",
            Some("LocalProxy".into()),
            rules,
            false,
        ))));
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

        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            MESHHARBOR_EXIT_GROUP,
            None,
            rules,
            false,
        ))));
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
        let profile = crate::subscription::CompiledProfile {
            version: crate::subscription::COMPILED_PROFILE_VERSION,
            outbounds: vec![crate::subscription::OutboundConfig {
                name: "LocalProxy".into(),
                protocol: crate::subscription::OutboundProtocol::Http {
                    server: "127.0.0.1".into(),
                    port: proxy_port,
                    username: None,
                    password: None,
                    tls: false,
                    sni: None,
                    skip_cert_verify: false,
                },
            }],
            groups: vec![crate::subscription::PolicyGroupConfig {
                name: "Proxy".into(),
                kind: crate::subscription::PolicyGroupKind::Select,
                proxies: vec!["LocalProxy".into()],
                url: None,
                interval_secs: 0,
                tolerance_ms: 0,
            }],
            rules: vec![],
        };
        policy_groups.load_profile(&profile, Some("Proxy"), Some("LocalProxy"));

        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            "Proxy",
            Some("LocalProxy".into()),
            rules,
            false,
        ))));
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
        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::AllowDirect,
            false,
            "REJECT",
            None,
            rules_a,
            false,
        ))));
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
            pending_global_permit: None,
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
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&wake),
        ));

        // While `handle_tcp_flow` is parked awaiting initial sniffing bytes, switch to Group B (`DIRECT`)!
        tokio::time::sleep(Duration::from_millis(20)).await;
        {
            let next_rules = Arc::new(crate::rules::RuleEngine::build(
                RouteMode::Direct,
                "DIRECT".to_string(),
                false,
                &[],
                &[],
            ));
            *runtime_cfg.write() = Arc::new(RoutingSnapshot::for_tun(
                Ipv6Policy::AllowDirect,
                false,
                "DIRECT",
                None,
                next_rules,
                false,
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

    #[tokio::test]
    async fn tcp_abort_honored_immediately_and_byte_permit_released_before_wake() {
        // P1-14 part 1: `TunTcpStream::poll_read` MUST release its owned global byte permit
        // BEFORE notifying `wake`, so a concurrently woken pump immediately sees freed credits!
        let buf_pool = BufferPool::new(8, 256);
        let global_byte_sem = Arc::new(Semaphore::new(64));
        let wake = Arc::new(Notify::new());
        let (to_relay_tx, to_relay_rx) = mpsc::channel(4);
        let (from_relay_tx, _from_relay_rx) = mpsc::channel(4);

        let full_permit = Arc::clone(&global_byte_sem)
            .try_acquire_many_owned(64)
            .unwrap();
        assert_eq!(global_byte_sem.available_permits(), 0);
        to_relay_tx
            .send(QueuedTcpChunk {
                data: buf_pool.acquire_from_slice(&[0xAB; 64]),
                _byte_permit: Some(full_permit),
            })
            .await
            .unwrap();

        let mut stream = TunTcpStream {
            rx: to_relay_rx,
            tx: from_relay_tx,
            wake: Arc::clone(&wake),
            write_waker: Arc::new(AtomicWaker::new()),
            write_shutdown: Arc::new(AtomicBool::new(false)),
            global_byte_sem: Arc::clone(&global_byte_sem),
            pending_global_permit: None,
            buf_pool: Arc::clone(&buf_pool),
            rx_buf: VecDeque::new(),
        };

        let sem_check = Arc::clone(&global_byte_sem);
        let wake_check = Arc::clone(&wake);
        let notified = wake_check.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let mut out = [0u8; 64];
        let n = stream.read(&mut out).await.unwrap();
        assert_eq!(n, 64);
        // The wakeup is already pending, AND the 64-byte permit MUST already be released!
        notified.await;
        assert_eq!(
            sem_check.available_permits(),
            64,
            "global_byte_sem permit must already be returned when wake.notified() fires"
        );

        // P1-13: `pump_tcp_flows` MUST honor `abort_on_close` immediately even while the
        // `from_relay` sender is STILL alive (not yet Disconnected)!
        let mut sockets = SocketSet::new(vec![]);
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        sock.listen(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 10))),
            port: 443,
        })
        .unwrap();
        let handle = sockets.add(sock);
        let tuple = FlowTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 55000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)),
            dst_port: 443,
        };
        let (tr_tx, _tr_rx) = mpsc::channel(4);
        let (_kept_alive_fr_tx, fr_rx) = mpsc::channel(4);
        let abort_flag = Arc::new(AtomicBool::new(true));
        let mut tcp_flows = HashMap::new();
        let mut tcp_tuples = HashMap::new();
        let mut reaping = Vec::new();
        let mut draining = Vec::new();
        tcp_tuples.insert(tuple, handle);
        tcp_flows.insert(
            handle,
            ActiveTcpFlow {
                tuple,
                to_relay: Some(tr_tx),
                from_relay: fr_rx,
                write_waker: Arc::new(AtomicWaker::new()),
                write_shutdown: Arc::new(AtomicBool::new(false)),
                abort_on_close: abort_flag,
                pending_tx: None,
                pending_tx_off: 0,
                created_at: Instant::now(),
                relay_closed: false,
                relay_closed_at: None,
                route_gen: Arc::new(AtomicU64::new(1)),
                flow_class: Arc::new(AtomicU8::new(FLOW_CLASS_PROXY)),
                task: tokio::spawn(async {}),
            },
        );

        pump_tcp_flows(
            &mut sockets,
            &mut tcp_flows,
            &mut tcp_tuples,
            &mut reaping,
            &mut draining,
            &buf_pool,
            &global_byte_sem,
            &wake,
        );
        assert!(
            tcp_flows.is_empty(),
            "pump_tcp_flows must abort flow immediately on abort_on_close even before channel Disconnected"
        );
        assert_eq!(reaping.len(), 1);
    }

    #[cfg(feature = "smart-route")]
    #[tokio::test]
    async fn native_l3_udp_fast_path_does_not_inflate_smart_route_total_flows_p1_5() {
        use crate::smart_route::{AdminTransitPolicy, VpnExitNodeInfo, VpnTopologySnapshot};
        use crate::subscription::MESHHARBOR_EXIT_GROUP;
        use crate::types::{ExitNodeCandidate, NoopSocketBinder, OverlayBridge, RouteMode};
        use std::sync::atomic::AtomicUsize;

        struct L3CountOverlay {
            l3_packets: AtomicUsize,
        }
        impl OverlayBridge for L3CountOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                self.l3_packets.fetch_add(1, Ordering::Relaxed);
                true
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, _ip: IpAddr) -> bool {
                false
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![ExitNodeCandidate {
                    node_id: "exit-l3".into(),
                    name: "L3 Exit".into(),
                    overlay_ip: "100.64.0.99".into(),
                    online: true,
                    rtt_ms: Some(12),
                }]
            }
        }

        let overlay = Arc::new(L3CountOverlay {
            l3_packets: AtomicUsize::new(0),
        });
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        policy_groups.update_topology(VpnTopologySnapshot {
            tenant_id: "t-l3".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-l3".into(),
                name: "L3 Exit".into(),
                overlay_ip: "100.64.0.99".into(),
                flow_port: 18443,
                region_code: "HK".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(12),
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x11u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        });

        let fake_ip = FakeIpPool::new(64);
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Global,
            MESHHARBOR_EXIT_GROUP.into(),
            false,
            &[],
            &[],
        ));
        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            MESHHARBOR_EXIT_GROUP,
            None,
            rules,
            false,
        ))));
        let dns = SplitDnsEngine::new_with_snapshot(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            Arc::clone(&fake_ip),
            Arc::clone(&runtime_cfg),
            32,
        );
        let stats = Arc::new(TunStats::default());
        let deps = TunLoopDeps {
            memory_profile: MemoryProfile::Desktop,
            overlay: overlay.clone(),
            fake_ip,
            dns,
            policy_groups: Arc::clone(&policy_groups),
            runtime_cfg,
            route_generation: Arc::new(AtomicU64::new(1)),
            stats,
        };
        let handle = start_packet_bridge_loop(1400, Arc::new(|_, _| {}), deps).unwrap();

        // Send 10 raw numeric-IP UDP datagrams (not Fake-IP, !prefers_flow_mode()).
        for i in 0u16..10 {
            let pkt = build_udp_ip_packet(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                40000 + i,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
                b"raw-l3-udp",
            )
            .unwrap();
            assert!(handle.push_packet(&pkt));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while overlay.l3_packets.load(Ordering::Relaxed) < 10 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all 10 raw L3 UDP packets must forward via native L3 path");

        let counts = policy_groups
            .smart_route()
            .load_counts_for_path("direct:exit-l3:mhvf1");
        assert_eq!(
            counts.3, 0,
            "native L3 UDP packets must NOT acquire/drop FlowLoadLease or inflate total_flows"
        );
        handle.stop().await;
    }

    #[cfg(feature = "ingress-servers")]
    #[tokio::test]
    async fn numeric_udp_load_balance_advances_cursor_once_and_defers_lease_p2_1_p2_2() {
        use anyhow::anyhow;
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant, now_unix_ms};
        use crate::ingress::flow_server::serve_mhvf_stream;
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use crate::policy_group::{PolicyGroupManager, ResolvedDialPlan};
        use crate::rules::RuleEngine;
        use crate::subscription::{
            COMPILED_PROFILE_VERSION, CompiledProfile, OutboundConfig, PolicyGroupConfig,
            PolicyGroupKind,
        };
        use crate::topology::{
            AdminTransitPolicy, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };
        use crate::types::{
            ExitNodeCandidate, NoopSocketBinder, OutboundStream, OverlayBridge, OverlayTcpDialer,
            SharedOverlayBridge,
        };
        use std::collections::{HashMap, HashSet};
        use tokio::net::UdpSocket;

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let token = [0x61u8; 32];
        let entry_addr: SocketAddr = "100.64.88.10:18443".parse().unwrap();
        let exit_a_addr: SocketAddr = "100.64.88.1:18443".parse().unwrap();
        let exit_b_addr: SocketAddr = "100.64.88.2:18443".parse().unwrap();

        let grant = UserVpnGrant {
            user_id: "u-lb".into(),
            credential_rev: 1,
            allowed_exit_ids: HashSet::from(["exit-a".into(), "exit-b".into()]),
            allow_direct_exit: false,
            expires_at_ms: now_unix_ms() + 120_000,
            vless_uuid: None,
            ss2022_user_psk: None,
            hy2_auth_token: None,
        };
        let make_exit = |id: &str| {
            let auth = NodeAuthTable::new();
            auth.upsert_with_raw_token(&token, grant.clone());
            let router = IngressRouter::with_loopback_egress(
                IngressNodeRole::Exit { node_id: id.into() },
                Arc::new(NoopSocketBinder),
                vec![],
                true,
            );
            (auth, router)
        };
        let nodes = Arc::new(RwLock::new(HashMap::from([
            (exit_a_addr, make_exit("exit-a")),
            (exit_b_addr, make_exit("exit-b")),
        ])));

        let dials_a = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dials_b = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        struct LbDialer {
            src_ip: IpAddr,
            nodes: Arc<RwLock<HashMap<SocketAddr, (Arc<NodeAuthTable>, Arc<IngressRouter>)>>>,
            exit_a_addr: SocketAddr,
            exit_b_addr: SocketAddr,
            dials_a: Arc<std::sync::atomic::AtomicUsize>,
            dials_b: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for LbDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                crate::types::is_mesh_overlay_ip(addr.ip())
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<OutboundStream> {
                if addr == self.exit_a_addr {
                    self.dials_a.fetch_add(1, Ordering::SeqCst);
                } else if addr == self.exit_b_addr {
                    self.dials_b.fetch_add(1, Ordering::SeqCst);
                }
                let (auth, router) = self
                    .nodes
                    .read()
                    .get(&addr)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown node {addr}"))?;
                let (cli, srv) = tokio::io::duplex(64 * 1024);
                let src_ip = self.src_ip;
                tokio::spawn(async move {
                    let _ = serve_mhvf_stream(srv, src_ip, auth, router).await;
                });
                Ok(Box::new(cli))
            }
        }

        // Entry node forwarding to Exit A / Exit B so `prefers_flow_mode() == true` for numeric-IP UDP!
        let entry_auth = NodeAuthTable::new();
        entry_auth.upsert_with_raw_token(&token, grant);
        let entry_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "entry-lb".into(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::from([
                    ("exit-a".to_string(), exit_a_addr),
                    ("exit-b".to_string(), exit_b_addr),
                ]))),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        entry_router.set_overlay_dialer(Some(Arc::new(LbDialer {
            src_ip: "100.64.88.10".parse().unwrap(),
            nodes: Arc::clone(&nodes),
            exit_a_addr,
            exit_b_addr,
            dials_a: Arc::clone(&dials_a),
            dials_b: Arc::clone(&dials_b),
        })));
        nodes.write().insert(entry_addr, (entry_auth, entry_router));

        struct LbOverlay {
            dialer: Arc<dyn OverlayTcpDialer>,
        }
        impl OverlayBridge for LbOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![
                    ExitNodeCandidate {
                        node_id: "exit-a".into(),
                        name: "Exit A".into(),
                        overlay_ip: "100.64.88.1".into(),
                        online: true,
                        rtt_ms: Some(10),
                    },
                    ExitNodeCandidate {
                        node_id: "exit-b".into(),
                        name: "Exit B".into(),
                        overlay_ip: "100.64.88.2".into(),
                        online: true,
                        rtt_ms: Some(10),
                    },
                ]
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                Some(Arc::clone(&self.dialer))
            }
        }

        let overlay: SharedOverlayBridge = Arc::new(LbOverlay {
            dialer: Arc::new(LbDialer {
                src_ip: "100.64.88.200".parse().unwrap(),
                nodes,
                exit_a_addr,
                exit_b_addr,
                dials_a: Arc::clone(&dials_a),
                dials_b: Arc::clone(&dials_b),
            }),
        });
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        policy_groups.load_profile(
            &CompiledProfile {
                version: COMPILED_PROFILE_VERSION,
                outbounds: Vec::<OutboundConfig>::new(),
                groups: vec![PolicyGroupConfig {
                    name: "LB-EXITS".into(),
                    kind: PolicyGroupKind::LoadBalance,
                    proxies: vec!["Exit A".into(), "Exit B".into()],
                    url: None,
                    interval_secs: 300,
                    tolerance_ms: 50,
                }],
                rules: vec![],
            },
            None,
            None,
        );
        policy_groups.update_topology(VpnTopologySnapshot {
            tenant_id: "t-lb".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-a".into(),
                    name: "Exit A".into(),
                    overlay_ip: "100.64.88.1".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(10),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-b".into(),
                    name: "Exit B".into(),
                    overlay_ip: "100.64.88.2".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(10),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-lb".into(),
                name: "Entry LB".into(),
                overlay_ip: "100.64.88.10".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(5),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "mhvf1".into(),
                    host: "100.64.88.10".into(),
                    port: 18443,
                    sni: None,
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
                schedule_hint: Default::default(),
            }],
            allow_direct_exit: false,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: token,
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        });

        let p_a = "relay:exit-a:entry-lb:mhvf1:18443";
        let p_b = "relay:exit-b:entry-lb:mhvf1:18443";

        // 1. Direct verification of deferred lease + single-resolution LB alternation
        let p1 = policy_groups
            .resolve_dial_plan_for_target_unleased("LB-EXITS", None, echo_port, true, false)
            .unwrap();
        assert_eq!(
            policy_groups.smart_route().load_counts_for_path(p_a).3,
            0,
            "unleased resolution must NOT inflate total_flows before flow-mode confirmation (P2-2)"
        );
        let p2 = policy_groups
            .resolve_dial_plan_for_target_unleased("LB-EXITS", None, echo_port, true, false)
            .unwrap();
        let id1 = match &p1 {
            ResolvedDialPlan::SmartExit { exit_id, .. } => exit_id.clone(),
            _ => panic!("expected SmartExit for p1"),
        };
        let id2 = match &p2 {
            ResolvedDialPlan::SmartExit { exit_id, .. } => exit_id.clone(),
            _ => panic!("expected SmartExit for p2"),
        };
        assert_ne!(id1, id2, "LoadBalance must alternate Exit A -> Exit B");

        // 2. End-to-end TUN numeric-IP UDP loop: 2 distinct numeric UDP flows MUST hit Exit A once and Exit B once!
        let (eg_tx, eg_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let fake_ip = FakeIpPool::new(64);
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Global,
            "LB-EXITS".into(),
            false,
            &[],
            &[],
        ));
        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            "LB-EXITS",
            None,
            rules,
            false,
        ))));
        let dns = SplitDnsEngine::new_with_snapshot(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            Arc::clone(&fake_ip),
            Arc::clone(&runtime_cfg),
            32,
        );
        let deps = TunLoopDeps {
            memory_profile: MemoryProfile::Desktop,
            overlay: overlay.clone(),
            fake_ip,
            dns,
            policy_groups: Arc::clone(&policy_groups),
            runtime_cfg,
            route_generation: Arc::new(AtomicU64::new(1)),
            stats: Arc::new(TunStats::default()),
        };
        let handle = start_packet_bridge_loop(
            1400,
            Arc::new(move |pkt, _| {
                let _ = eg_tx.send(pkt.to_vec());
            }),
            deps,
        )
        .unwrap();

        // Send 2 distinct numeric public-IP UDP flows (198.51.100.10 avoids safety loopback bypass!).
        for (src_port, payload) in [(45001u16, b"flow-1"), (45002u16, b"flow-2")] {
            let pkt = build_udp_ip_packet(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                src_port,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                echo_port,
                payload,
            )
            .unwrap();
            assert!(handle.push_packet(&pkt));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while dials_a.load(Ordering::SeqCst) + dials_b.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both numeric-IP UDP flows must dial through LB-EXITS");

        // Because the LB cursor advances ONCE per flow (not twice!), Flow 1 hits Exit A (total_flows == 1)
        // and Flow 2 hits Exit B (total_flows == 1) instead of skipping Exit B and hitting Exit A twice!
        assert_eq!(
            (dials_a.load(Ordering::SeqCst), dials_b.load(Ordering::SeqCst)),
            (1, 1),
            "wire dials through Entry MUST alternate Exit A then Exit B (cursor advanced once per flow)"
        );
        let a_total = policy_groups.smart_route().load_counts_for_path(p_a).3;
        let b_total = policy_groups.smart_route().load_counts_for_path(p_b).3;
        assert_eq!(
            (a_total, b_total),
            (1, 1),
            "numeric-IP UDP LoadBalance MUST advance cursor ONCE per flow (exit-a=1, exit-b=1), got ({a_total}, {b_total})"
        );

        let _ = eg_rx;
        handle.stop().await;
        echo_task.abort();
    }

    #[cfg(feature = "smart-route")]
    #[tokio::test]
    async fn numeric_ip_tcp_flow_mode_advances_load_balance_cursor_only_once() {
        use crate::outbounds::OutboundStream;
        use crate::policy_group::PolicyGroupManager;
        use crate::rules::RuleEngine;
        use crate::subscription::{
            COMPILED_PROFILE_VERSION, CompiledProfile, OutboundConfig, PolicyGroupConfig,
            PolicyGroupKind,
        };
        use crate::topology::{
            AdminTransitPolicy, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };
        use crate::types::{
            ExitNodeCandidate, Ipv6Policy, MemoryProfile, NoopSocketBinder, OverlayBridge,
            OverlayTcpDialer, RouteMode, SharedOverlayBridge,
        };

        let entry_dials = Arc::new(AtomicUsize::new(0));

        struct CountingTcpDialer {
            entry_dials: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl OverlayTcpDialer for CountingTcpDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                crate::types::is_mesh_overlay_ip(addr.ip())
            }
            async fn dial_overlay_tcp(
                &self,
                _addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<OutboundStream> {
                self.entry_dials.fetch_add(1, Ordering::SeqCst);
                let (cli, _srv) = tokio::io::duplex(4096);
                Ok(Box::new(cli))
            }
        }

        struct TwoExitTcpOverlay {
            dialer: Arc<dyn OverlayTcpDialer>,
        }
        impl OverlayBridge for TwoExitTcpOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![
                    ExitNodeCandidate {
                        node_id: "exit-a".into(),
                        name: "Exit A".into(),
                        overlay_ip: "100.64.89.1".into(),
                        online: true,
                        rtt_ms: Some(10),
                    },
                    ExitNodeCandidate {
                        node_id: "exit-b".into(),
                        name: "Exit B".into(),
                        overlay_ip: "100.64.89.2".into(),
                        online: true,
                        rtt_ms: Some(10),
                    },
                ]
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                Some(Arc::clone(&self.dialer))
            }
        }

        let overlay: SharedOverlayBridge = Arc::new(TwoExitTcpOverlay {
            dialer: Arc::new(CountingTcpDialer {
                entry_dials: Arc::clone(&entry_dials),
            }),
        });
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        policy_groups.load_profile(
            &CompiledProfile {
                version: COMPILED_PROFILE_VERSION,
                outbounds: Vec::<OutboundConfig>::new(),
                groups: vec![PolicyGroupConfig {
                    name: "LB-EXITS".into(),
                    kind: PolicyGroupKind::LoadBalance,
                    proxies: vec!["Exit A".into(), "Exit B".into()],
                    url: None,
                    interval_secs: 300,
                    tolerance_ms: 50,
                }],
                rules: vec![],
            },
            None,
            None,
        );
        // Configure an Entry relay (`allow_direct_exit = false`) so MeshExit `prefers_flow_mode() == true`
        // for numeric-IP TCP connections, exercising BOTH the native-L3 peek at TUN ingress AND the
        // actual flow dispatch inside `handle_tcp_flow`!
        policy_groups.update_topology(VpnTopologySnapshot {
            tenant_id: "t-lb-tcp".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-a".into(),
                    name: "Exit A".into(),
                    overlay_ip: "100.64.89.1".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(10),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-b".into(),
                    name: "Exit B".into(),
                    overlay_ip: "100.64.89.2".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(10),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-lb".into(),
                name: "Entry LB".into(),
                overlay_ip: "100.64.89.10".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(5),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "mhvf1".into(),
                    host: "100.64.89.10".into(),
                    port: 18443,
                    sni: None,
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
                schedule_hint: Default::default(),
            }],
            allow_direct_exit: false,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x55u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        });

        let p_a = "relay:exit-a:entry-lb:mhvf1:18443";
        let p_b = "relay:exit-b:entry-lb:mhvf1:18443";

        let (eg_tx, mut eg_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let fake_ip = FakeIpPool::new(64);
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Global,
            "LB-EXITS".into(),
            false,
            &[],
            &[],
        ));
        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            "LB-EXITS",
            None,
            rules,
            false,
        ))));
        let dns = SplitDnsEngine::new_with_snapshot(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            Arc::clone(&fake_ip),
            Arc::clone(&runtime_cfg),
            32,
        );
        let deps = TunLoopDeps {
            memory_profile: MemoryProfile::Desktop,
            overlay: overlay.clone(),
            fake_ip,
            dns,
            policy_groups: Arc::clone(&policy_groups),
            runtime_cfg,
            route_generation: Arc::new(AtomicU64::new(1)),
            stats: Arc::new(TunStats::default()),
        };
        let handle = start_packet_bridge_loop(
            1400,
            Arc::new(move |pkt, _| {
                let _ = eg_tx.send(pkt.to_vec());
            }),
            deps,
        )
        .unwrap();

        let cli_ip = Ipv4Addr::new(10, 0, 0, 2);
        let dst_ip = Ipv4Addr::new(198, 51, 100, 20);
        for cli_port in [46001u16, 46002u16] {
            let syn = build_tcp_ipv4_packet(cli_ip, cli_port, dst_ip, 8443, 1000, 0, 0x02, &[]);
            assert!(handle.push_packet(&syn));

            let synack = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let pkt = eg_rx.recv().await.expect("egress channel open");
                    if pkt.len() >= 40 && pkt[9] == 6 {
                        let dst_p = u16::from_be_bytes([pkt[22], pkt[23]]);
                        if dst_p == cli_port && (pkt[33] & 0x12) == 0x12 {
                            return pkt;
                        }
                    }
                }
            })
            .await
            .expect("expected SYN-ACK for numeric-IP TCP connection");

            let srv_seq = u32::from_be_bytes(synack[24..28].try_into().unwrap());
            let psh = build_tcp_ipv4_packet(
                cli_ip,
                cli_port,
                dst_ip,
                8443,
                1001,
                srv_seq.wrapping_add(1),
                0x18,
                b"HELLO",
            );
            assert!(handle.push_packet(&psh));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while entry_dials.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both numeric-IP TCP connections must dispatch through LB-EXITS");

        let a_total = policy_groups.smart_route().load_counts_for_path(p_a).3;
        let b_total = policy_groups.smart_route().load_counts_for_path(p_b).3;
        assert_eq!(
            (a_total, b_total),
            (1, 1),
            "numeric-IP TCP flow-mode connections MUST advance LB cursor ONCE per connection (exit-a=1, exit-b=1), got ({a_total}, {b_total})"
        );

        handle.stop().await;
    }
}
