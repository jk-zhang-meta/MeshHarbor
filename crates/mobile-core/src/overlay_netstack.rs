//! Lightweight, strictly WebRTC-free in-process `smoltcp` userspace TCP stack
//! bridged directly to [`crate::overlay::OverlayEngine`].
//!
//! Why this exists:
//! - On Android, `MeshHarborVpnService` excludes our own app via
//!   `addDisallowedApplication(packageName)` to prevent VPN routing loops.
//!   Therefore OS `TcpStream::connect("100.65.x.x:2222")` from inside our app
//!   process NEVER enters `tun0` — even when VPN is ON!
//! - When VPN is OFF (on both Android and iOS), there is no OS overlay TUN at all.
//!
//! By running a compact, 0-Hz-when-idle `smoltcp` TCP stack in-process on top of
//! `OverlayEngine` (WireGuard via BoringTun + direct UDP / DERP floor), SSH and
//! SFTP dial `<peer_overlay_ip>:2222` reliably whether OS VPN is OFF or ON.
//! Ephemeral ports are allocated from `61000..=65000` (disjoint from Android's
//! Linux kernel ephemeral range `32768..=60999`), and inbound decrypted TCP
//! packets matching an active local port are intercepted before `tun0` so the
//! OS kernel never sees them or emits spurious TCP RSTs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use futures::task::AtomicWaker;
use parking_lot::{Mutex, RwLock};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, trace};

use crate::overlay::derive_overlay_v6;
use crate::types::MemoryProfile;

/// MTU matching MeshHarbor mobile overlay join (`mtu: 1280`).
const OVERLAY_NETSTACK_MTU: usize = 1280;

/// Per-profile memory ceilings for the in-process overlay `smoltcp` stack
/// (keeps iOS `NEPacketTunnelProvider` well inside its Jetsam budget).
#[derive(Debug, Clone, Copy)]
struct NetstackLimits {
    tcp_rx_buf_bytes: usize,
    tcp_tx_buf_bytes: usize,
    max_concurrent_sockets: usize,
    stream_chan_cap: usize,
    inbound_pkt_cap: usize,
    read_chunk_max: usize,
}

impl NetstackLimits {
    const fn for_profile(profile: MemoryProfile) -> Self {
        match profile {
            MemoryProfile::IosExtension => Self {
                tcp_rx_buf_bytes: 16 * 1024,
                tcp_tx_buf_bytes: 16 * 1024,
                max_concurrent_sockets: 12,
                stream_chan_cap: 8,
                inbound_pkt_cap: 64,
                read_chunk_max: 4 * 1024,
            },
            MemoryProfile::Android => Self {
                tcp_rx_buf_bytes: 64 * 1024,
                tcp_tx_buf_bytes: 64 * 1024,
                max_concurrent_sockets: 32,
                stream_chan_cap: 32,
                inbound_pkt_cap: 256,
                read_chunk_max: 16 * 1024,
            },
        }
    }
}

/// Disjoint ephemeral TCP port range above Android/Linux `ip_local_port_range` (`32768..=60999`).
const EPHEMERAL_PORT_MIN: u16 = 61_000;
const EPHEMERAL_PORT_MAX: u16 = 65_000;

/// TCP socket keepalive & idle timeout inside smoltcp.
const TCP_KEEPALIVE_SECS: u64 = 15;
const TCP_TIMEOUT_SECS: u64 = 60;

/// Maximum linger time after the app drops a stream while FIN drains.
const DROP_LINGER_MAX: Duration = Duration::from_secs(2);

/// Callback invoked by `smoltcp` to transmit an outbound L3 IP packet over `OverlayEngine`.
pub type OutboundIpSender = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

enum Control {
    Connect {
        dst: SocketAddr,
        timeout: Duration,
        resp: oneshot::Sender<io::Result<OverlayTcpStream>>,
    },
    #[cfg(test)]
    Listen {
        port: u16,
        accepted: mpsc::Sender<OverlayTcpStream>,
        ready: oneshot::Sender<io::Result<()>>,
    },
    UpdateSelfIp(Option<Ipv4Addr>),
    Reset,
}

/// Exact 3-tuple identifying return traffic for an outbound TCP connection
/// initiated by this mobile device (`local_port` + remote `(ip, port)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OutboundFlowKey {
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

/// Shared flow ownership registry allowing O(1) stateful inbound packet interception
/// before packets reach ingress ACL checks or the OS TUN fd.
///
/// Matching exact `(remote_ip, remote_port, local_port)` guarantees:
/// 1. Return traffic (SYN-ACK / data / FIN) for outbound SSH/SFTP connections we
///    initiated is delivered even under unidirectional `ingress_rules: Some([])`.
/// 2. Unsolicited packets from other peers/ports can NEVER bypass `ingress_rules`.
/// 3. Matched packets never reach Android `tun0`, preventing spurious kernel RSTs.
struct PortRegistry {
    flows: RwLock<HashSet<OutboundFlowKey>>,
    #[cfg(test)]
    listen_ports: RwLock<HashMap<u16, usize>>,
    /// Total active registrations; 0 means a single atomic load on the VPN hot path.
    total_count: AtomicUsize,
}

impl PortRegistry {
    fn new() -> Self {
        Self {
            flows: RwLock::new(HashSet::new()),
            #[cfg(test)]
            listen_ports: RwLock::new(HashMap::new()),
            total_count: AtomicUsize::new(0),
        }
    }

    fn insert_flow(&self, key: OutboundFlowKey) {
        if self.flows.write().insert(key) {
            self.total_count.fetch_add(1, Ordering::Release);
        }
    }

    fn remove_flow(&self, key: OutboundFlowKey) {
        if self.flows.write().remove(&key) {
            self.total_count.fetch_sub(1, Ordering::Release);
        }
    }

    #[cfg(test)]
    fn insert_listen_port(&self, port: u16) {
        let mut g = self.listen_ports.write();
        *g.entry(port).or_insert(0) += 1;
        self.total_count.fetch_add(1, Ordering::Release);
    }

    #[cfg(test)]
    fn remove_listen_port(&self, port: u16) {
        let mut g = self.listen_ports.write();
        if let Some(cnt) = g.get_mut(&port) {
            if *cnt <= 1 {
                g.remove(&port);
            } else {
                *cnt -= 1;
            }
            self.total_count.fetch_sub(1, Ordering::Release);
        }
    }

    fn clear(&self) {
        self.flows.write().clear();
        #[cfg(test)]
        self.listen_ports.write().clear();
        self.total_count.store(0, Ordering::Release);
    }

    fn matches_inbound(&self, src_ip: IpAddr, src_port: u16, dst_port: u16) -> bool {
        if self.total_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let key = OutboundFlowKey {
            local_port: dst_port,
            remote_ip: src_ip,
            remote_port: src_port,
        };
        if self.flows.read().contains(&key) {
            return true;
        }
        #[cfg(test)]
        if self.listen_ports.read().contains_key(&dst_port) {
            return true;
        }
        false
    }

    fn has_any(&self) -> bool {
        self.total_count.load(Ordering::Acquire) > 0
    }
}

/// Running poll-loop channels & task handle (lazily spawned on first dial/listen).
struct RunningLoop {
    ctl_tx: mpsc::Sender<Control>,
    in_tx: mpsc::Sender<Vec<u8>>,
    wake: Arc<Notify>,
    task: JoinHandle<()>,
}

impl Drop for RunningLoop {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// In-process userspace TCP stack bound to an [`crate::overlay::OverlayEngine`].
pub struct OverlayNetstack {
    send_outbound: OutboundIpSender,
    limits: NetstackLimits,
    self_ip: RwLock<Option<Ipv4Addr>>,
    ports: Arc<PortRegistry>,
    running: Mutex<Option<RunningLoop>>,
}

impl OverlayNetstack {
    /// Construct a dormant netstack (spawns no Tokio tasks until first use).
    pub fn new(send_outbound: OutboundIpSender) -> Arc<Self> {
        Self::new_with_profile(send_outbound, MemoryProfile::Android)
    }

    /// Construct a dormant netstack sized for `memory_profile` (strict Jetsam ceilings on iOS).
    pub fn new_with_profile(
        send_outbound: OutboundIpSender,
        memory_profile: MemoryProfile,
    ) -> Arc<Self> {
        Arc::new(Self {
            send_outbound,
            limits: NetstackLimits::for_profile(memory_profile),
            self_ip: RwLock::new(None),
            ports: Arc::new(PortRegistry::new()),
            running: Mutex::new(None),
        })
    }

    /// Update the local node's assigned overlay IPv4 (and derived overlay IPv6 ULA).
    pub fn set_self_ip(&self, ip: Option<Ipv4Addr>) {
        *self.self_ip.write() = ip;
        if let Some(ref loop_ref) = *self.running.lock() {
            let _ = loop_ref.ctl_tx.try_send(Control::UpdateSelfIp(ip));
            loop_ref.wake.notify_one();
        }
    }

    /// Abort any active in-process TCP sockets (e.g., on sign-out / netmap reset).
    pub fn reset(&self) {
        *self.self_ip.write() = None;
        if let Some(ref loop_ref) = *self.running.lock() {
            let _ = loop_ref.ctl_tx.try_send(Control::Reset);
            loop_ref.wake.notify_one();
        } else {
            self.ports.clear();
        }
    }

    /// Intercept an inbound decrypted overlay IP packet if it belongs to an active
    /// in-process userspace TCP socket.
    ///
    /// Returns `true` when the packet was claimed by this netstack (so the caller
    /// MUST NOT forward it to the OS TUN device, preventing bogus kernel TCP RSTs).
    pub fn try_deliver_inbound(&self, pkt: &[u8]) -> bool {
        if !self.ports.has_any() {
            return false;
        }
        let Some((src_ip, src_port, dst_port)) = parse_tcp_inbound_tuple(pkt) else {
            return false;
        };
        if !self.ports.matches_inbound(src_ip, src_port, dst_port) {
            return false;
        }
        let guard = self.running.lock();
        if let Some(ref loop_ref) = *guard {
            let _ = loop_ref.in_tx.try_send(pkt.to_vec());
            loop_ref.wake.notify_one();
            return true;
        }
        false
    }

    fn ensure_loop_started(&self) -> (mpsc::Sender<Control>, Arc<Notify>) {
        let mut guard = self.running.lock();
        if let Some(ref existing) = *guard
            && !existing.ctl_tx.is_closed()
        {
            return (existing.ctl_tx.clone(), Arc::clone(&existing.wake));
        }

        let (ctl_tx, ctl_rx) = mpsc::channel(64);
        let (in_tx, in_rx) = mpsc::channel(self.limits.inbound_pkt_cap);
        let wake = Arc::new(Notify::new());
        let initial_ip = *self.self_ip.read();

        let state = PollLoop::new(
            initial_ip,
            self.limits,
            Arc::clone(&self.send_outbound),
            Arc::clone(&self.ports),
            in_rx,
            ctl_rx,
            Arc::clone(&wake),
        );
        let task = tokio::spawn(state.run());
        let ret = (ctl_tx.clone(), Arc::clone(&wake));
        *guard = Some(RunningLoop {
            ctl_tx,
            in_tx,
            wake,
            task,
        });
        ret
    }

    /// Open a TCP stream to `dst` through the in-process `smoltcp` stack over WireGuard/DERP.
    pub async fn connect(&self, dst: SocketAddr, timeout: Duration) -> io::Result<OverlayTcpStream> {
        if self.self_ip.read().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "overlay self_ip not assigned yet",
            ));
        }
        let (ctl_tx, wake) = self.ensure_loop_started();
        let (resp, rx) = oneshot::channel();
        ctl_tx
            .send(Control::Connect { dst, timeout, resp })
            .await
            .map_err(|_| io::Error::other("overlay netstack poll loop stopped"))?;
        wake.notify_one();

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(io::Error::other("overlay netstack dropped connect request")),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("overlay userspace TCP connect to {dst} timed out"),
            )),
        }
    }

    /// Listen on an overlay TCP port (used by loopback/WireGuard unit tests to accept
    /// connections completely in-process without any OS TUN device).
    #[cfg(test)]
    pub(crate) async fn listen(&self, port: u16) -> io::Result<mpsc::Receiver<OverlayTcpStream>> {
        if self.self_ip.read().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "overlay self_ip not assigned yet",
            ));
        }
        let (ctl_tx, wake) = self.ensure_loop_started();
        let (accepted_tx, accepted_rx) = mpsc::channel(16);
        let (ready_tx, ready_rx) = oneshot::channel();
        ctl_tx
            .send(Control::Listen {
                port,
                accepted: accepted_tx,
                ready: ready_tx,
            })
            .await
            .map_err(|_| io::Error::other("overlay netstack poll loop stopped"))?;
        wake.notify_one();
        ready_rx
            .await
            .map_err(|_| io::Error::other("overlay netstack dropped listen request"))??;
        Ok(accepted_rx)
    }
}

/// Established in-process userspace TCP stream implementing `AsyncRead + AsyncWrite`.
pub struct OverlayTcpStream {
    from_stack: mpsc::Receiver<Vec<u8>>,
    read_rem: Vec<u8>,
    read_off: usize,
    to_stack: Option<mpsc::Sender<Vec<u8>>>,
    write_waker: Arc<AtomicWaker>,
    wake: Arc<Notify>,
    peer: SocketAddr,
    max_chunk_bytes: usize,
}

impl OverlayTcpStream {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl Drop for OverlayTcpStream {
    fn drop(&mut self) {
        self.from_stack.close();
        self.to_stack = None;
        self.wake.notify_one();
    }
}

impl AsyncRead for OverlayTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_off < this.read_rem.len() {
            let n = (this.read_rem.len() - this.read_off).min(buf.remaining());
            buf.put_slice(&this.read_rem[this.read_off..this.read_off + n]);
            this.read_off += n;
            if this.read_off == this.read_rem.len() {
                this.read_rem.clear();
                this.read_off = 0;
            }
            return Poll::Ready(Ok(()));
        }

        match this.from_stack.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF
            Poll::Ready(Some(chunk)) => {
                // Notify poll loop so smoltcp can drain more bytes into `from_stack`.
                this.wake.notify_one();
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_rem = chunk;
                    this.read_off = n;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for OverlayTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(tx) = this.to_stack.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "overlay TCP stream already shut down",
            )));
        };
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = data.len().min(this.max_chunk_bytes);
        match tx.try_reserve() {
            Ok(permit) => {
                permit.send(data[..chunk_len].to_vec());
                this.wake.notify_one();
                Poll::Ready(Ok(chunk_len))
            }
            Err(mpsc::error::TrySendError::Closed(())) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "overlay TCP peer closed",
            ))),
            Err(mpsc::error::TrySendError::Full(())) => {
                // Register waker BEFORE re-checking to prevent missed wakeups.
                this.write_waker.register(cx.waker());
                match tx.try_reserve() {
                    Ok(permit) => {
                        permit.send(data[..chunk_len].to_vec());
                        this.wake.notify_one();
                        Poll::Ready(Ok(chunk_len))
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "overlay TCP peer closed",
                    ))),
                    Err(mpsc::error::TrySendError::Full(())) => {
                        this.wake.notify_one();
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Dropping `to_stack` signals the poll loop to emit a TCP FIN once buffered bytes flush.
        this.to_stack = None;
        this.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

// ─────────────────────────── smoltcp Virtual Device ─────────────────────────

struct OverlaySmolDevice {
    rx: VecDeque<Vec<u8>>,
    send_outbound: OutboundIpSender,
    mtu: usize,
}

struct OverlayRxToken(Vec<u8>);

impl RxToken for OverlayRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct OverlayTxToken {
    send_outbound: OutboundIpSender,
}

impl TxToken for OverlayTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        let _ = (self.send_outbound)(&buf);
        res
    }
}

impl Device for OverlaySmolDevice {
    type RxToken<'a>
        = OverlayRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = OverlayTxToken
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((
            OverlayRxToken(pkt),
            OverlayTxToken {
                send_outbound: Arc::clone(&self.send_outbound),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(OverlayTxToken {
            send_outbound: Arc::clone(&self.send_outbound),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ─────────────────────────────── Poll Loop ──────────────────────────────────

struct PendingConnect {
    resp: Option<oneshot::Sender<io::Result<OverlayTcpStream>>>,
    dst: SocketAddr,
    flow_key: OutboundFlowKey,
    deadline: Instant,
}

#[cfg(test)]
struct PendingListen {
    port: u16,
    accepted: mpsc::Sender<OverlayTcpStream>,
}

#[derive(Clone, Copy)]
enum FlowRegistration {
    Outbound(OutboundFlowKey),
    #[cfg(test)]
    Listen(u16),
}

struct ActiveConn {
    local_port: u16,
    registration: FlowRegistration,
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    from_app: mpsc::Receiver<Vec<u8>>,
    pending_tx: Option<Vec<u8>>,
    pending_off: usize,
    write_waker: Arc<AtomicWaker>,
    app_write_closed: bool,
    fin_sent: bool,
    drop_linger_since: Option<Instant>,
}

impl Drop for ActiveConn {
    fn drop(&mut self) {
        // Close the bounded channel BEFORE waking any writer parked in
        // `poll_write` (`try_reserve()` does not register an async channel
        // waiter), so reset/removal/poll-loop exit always unblocks SSH/SFTP.
        self.from_app.close();
        self.write_waker.wake();
    }
}

struct PollLoop {
    iface: Interface,
    device: OverlaySmolDevice,
    sockets: SocketSet<'static>,
    limits: NetstackLimits,
    ports: Arc<PortRegistry>,
    in_rx: mpsc::Receiver<Vec<u8>>,
    ctl_rx: mpsc::Receiver<Control>,
    wake: Arc<Notify>,
    base: Instant,
    self_ip: Option<Ipv4Addr>,
    next_ephemeral_port: u16,
    pending_connect: HashMap<SocketHandle, PendingConnect>,
    #[cfg(test)]
    pending_listen: HashMap<SocketHandle, PendingListen>,
    conns: HashMap<SocketHandle, ActiveConn>,
}

impl PollLoop {
    fn new(
        initial_ip: Option<Ipv4Addr>,
        limits: NetstackLimits,
        send_outbound: OutboundIpSender,
        ports: Arc<PortRegistry>,
        in_rx: mpsc::Receiver<Vec<u8>>,
        ctl_rx: mpsc::Receiver<Control>,
        wake: Arc<Notify>,
    ) -> Self {
        let mut device = OverlaySmolDevice {
            rx: VecDeque::with_capacity(limits.inbound_pkt_cap.min(64)),
            send_outbound,
            mtu: OVERLAY_NETSTACK_MTU,
        };
        let base = Instant::now();
        let mut cfg = SmolConfig::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_micros(0));
        configure_iface_ip(&mut iface, initial_ip);

        // Randomize starting ephemeral port inside `61000..=65000`.
        let span = u32::from(EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN + 1);
        let start_port = EPHEMERAL_PORT_MIN + (rand::random::<u32>() % span) as u16;

        Self {
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            limits,
            ports,
            in_rx,
            ctl_rx,
            wake,
            base,
            self_ip: initial_ip,
            next_ephemeral_port: start_port,
            pending_connect: HashMap::new(),
            #[cfg(test)]
            pending_listen: HashMap::new(),
            conns: HashMap::new(),
        }
    }

    fn now_smol(&self) -> SmolInstant {
        SmolInstant::from_micros(self.base.elapsed().as_micros() as i64)
    }

    fn alloc_ephemeral_port(&mut self) -> u16 {
        let used: HashSet<u16> = self
            .pending_connect
            .values()
            .map(|p| p.flow_key.local_port)
            .chain(self.conns.values().map(|c| c.local_port))
            .collect();
        for _ in 0..=(EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN) {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = if p >= EPHEMERAL_PORT_MAX {
                EPHEMERAL_PORT_MIN
            } else {
                p + 1
            };
            if !used.contains(&p) {
                return p;
            }
        }
        EPHEMERAL_PORT_MIN
    }

    fn make_tcp_socket(&self) -> tcp::Socket<'static> {
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; self.limits.tcp_rx_buf_bytes]),
            tcp::SocketBuffer::new(vec![0u8; self.limits.tcp_tx_buf_bytes]),
        );
        sock.set_nagle_enabled(false);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(TCP_KEEPALIVE_SECS)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(TCP_TIMEOUT_SECS)));
        sock
    }

    fn total_sockets(&self) -> usize {
        #[cfg(test)]
        let listens = self.pending_listen.len();
        #[cfg(not(test))]
        let listens = 0;
        self.pending_connect.len() + self.conns.len() + listens
    }

    async fn run(mut self) {
        loop {
            // 1. Drain control commands.
            while let Ok(cmd) = self.ctl_rx.try_recv() {
                self.handle_control(cmd);
            }

            // 2. Drain inbound L3 packets from OverlayEngine.
            while let Ok(pkt) = self.in_rx.try_recv() {
                if self.device.rx.len() < self.limits.inbound_pkt_cap {
                    self.device.rx.push_back(pkt);
                }
            }

            // 3. Drive smoltcp + socket data pumps to quiescence.
            loop {
                let now = self.now_smol();
                let iface_changed = !matches!(
                    self.iface.poll(now, &mut self.device, &mut self.sockets),
                    smoltcp::iface::PollResult::None
                );
                let promoted = self.promote_pending();
                let pumped = self.pump_connections();
                if !iface_changed && !promoted && !pumped && self.device.rx.is_empty() {
                    break;
                }
            }

            // 4. Compute exact next event deadline (0 Hz when idle; zero 250ms busy clamp!).
            let has_sockets = self.total_sockets() > 0;
            let next_delay = if has_sockets {
                let now = self.now_smol();
                let now_inst = Instant::now();
                let smol_delay = self
                    .iface
                    .poll_delay(now, &self.sockets)
                    .map(|d| Duration::from_micros(d.total_micros().max(1_000)));
                let pending_deadline_delay = self
                    .pending_connect
                    .values()
                    .map(|p| p.deadline.saturating_duration_since(now_inst))
                    .min();
                let drop_linger_delay = self
                    .conns
                    .values()
                    .filter_map(|c| c.drop_linger_since)
                    .map(|since| (since + DROP_LINGER_MAX).saturating_duration_since(now_inst))
                    .min();
                [smol_delay, pending_deadline_delay, drop_linger_delay]
                    .into_iter()
                    .flatten()
                    .min()
            } else {
                None
            };

            match next_delay {
                Some(delay) => {
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = self.wake.notified() => {}
                        cmd = self.ctl_rx.recv() => {
                            match cmd {
                                Some(c) => self.handle_control(c),
                                None => break,
                            }
                        }
                        pkt = self.in_rx.recv() => {
                            if let Some(p) = pkt {
                                self.device.rx.push_back(p);
                            }
                        }
                    }
                }
                None => {
                    // Completely parked — 0 Hz CPU usage while idle!
                    tokio::select! {
                        _ = self.wake.notified() => {}
                        cmd = self.ctl_rx.recv() => {
                            match cmd {
                                Some(c) => self.handle_control(c),
                                None => break,
                            }
                        }
                        pkt = self.in_rx.recv() => {
                            if let Some(p) = pkt {
                                self.device.rx.push_back(p);
                            }
                        }
                    }
                }
            }
        }
        self.ports.clear();
    }

    fn handle_control(&mut self, cmd: Control) {
        match cmd {
            Control::UpdateSelfIp(ip) => {
                if self.self_ip != ip {
                    self.self_ip = ip;
                    configure_iface_ip(&mut self.iface, ip);
                    debug!(?ip, "overlay netstack: updated self IP");
                }
            }
            Control::Reset => {
                self.self_ip = None;
                configure_iface_ip(&mut self.iface, None);
                for (h, mut pc) in self.pending_connect.drain() {
                    if let Some(resp) = pc.resp.take() {
                        let _ = resp.send(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "overlay netstack reset",
                        )));
                    }
                    self.sockets.get_mut::<tcp::Socket>(h).abort();
                    self.sockets.remove(h);
                }
                for (h, _conn) in self.conns.drain() {
                    self.sockets.get_mut::<tcp::Socket>(h).abort();
                    self.sockets.remove(h);
                }
                #[cfg(test)]
                for (h, _) in self.pending_listen.drain() {
                    self.sockets.get_mut::<tcp::Socket>(h).abort();
                    self.sockets.remove(h);
                }
                self.ports.clear();
            }
            Control::Connect { dst, timeout, resp } => {
                self.do_connect(dst, timeout, resp);
            }
            #[cfg(test)]
            Control::Listen {
                port,
                accepted,
                ready,
            } => {
                self.do_listen(port, accepted, ready);
            }
        }
    }

    fn do_connect(
        &mut self,
        dst: SocketAddr,
        timeout: Duration,
        resp: oneshot::Sender<io::Result<OverlayTcpStream>>,
    ) {
        if self.self_ip.is_none() {
            let _ = resp.send(Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "overlay self_ip not assigned yet",
            )));
            return;
        }
        if self.total_sockets() >= self.limits.max_concurrent_sockets {
            let _ = resp.send(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "overlay netstack socket limit reached",
            )));
            return;
        }

        let local_port = self.alloc_ephemeral_port();
        let flow_key = OutboundFlowKey {
            local_port,
            remote_ip: dst.ip(),
            remote_port: dst.port(),
        };
        // Register exact 3-tuple BEFORE emitting SYN so SYN-ACK is intercepted immediately.
        self.ports.insert_flow(flow_key);

        let sock = self.make_tcp_socket();
        let handle = self.sockets.add(sock);
        let local = IpListenEndpoint {
            addr: None,
            port: local_port,
        };
        let remote = (IpAddress::from(dst.ip()), dst.port());
        let cx = self.iface.context();
        match self
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(cx, remote, local)
        {
            Ok(()) => {
                trace!(%dst, local_port, "overlay netstack: SYN initiated");
                self.pending_connect.insert(
                    handle,
                    PendingConnect {
                        resp: Some(resp),
                        dst,
                        flow_key,
                        deadline: Instant::now() + timeout + Duration::from_secs(1),
                    },
                );
            }
            Err(e) => {
                self.sockets.remove(handle);
                self.ports.remove_flow(flow_key);
                let _ = resp.send(Err(io::Error::other(format!(
                    "overlay netstack connect({dst}): {e}"
                ))));
            }
        }
    }

    #[cfg(test)]
    fn do_listen(
        &mut self,
        port: u16,
        accepted: mpsc::Sender<OverlayTcpStream>,
        ready: oneshot::Sender<io::Result<()>>,
    ) {
        self.ports.insert_listen_port(port);
        let mut sock = self.make_tcp_socket();
        if let Err(e) = sock.listen(port) {
            self.ports.remove_listen_port(port);
            let _ = ready.send(Err(io::Error::other(format!(
                "overlay netstack listen({port}): {e}"
            ))));
            return;
        }
        let handle = self.sockets.add(sock);
        self.pending_listen
            .insert(handle, PendingListen { port, accepted });
        let _ = ready.send(Ok(()));
    }

    fn make_pair(
        &self,
        local_port: u16,
        registration: FlowRegistration,
        peer: SocketAddr,
    ) -> (ActiveConn, OverlayTcpStream) {
        let (to_app, from_stack) = mpsc::channel(self.limits.stream_chan_cap);
        let (to_stack, from_app) = mpsc::channel(self.limits.stream_chan_cap);
        let write_waker = Arc::new(AtomicWaker::new());
        let conn = ActiveConn {
            local_port,
            registration,
            to_app: Some(to_app),
            from_app,
            pending_tx: None,
            pending_off: 0,
            write_waker: Arc::clone(&write_waker),
            app_write_closed: false,
            fin_sent: false,
            drop_linger_since: None,
        };
        let stream = OverlayTcpStream {
            from_stack,
            read_rem: Vec::new(),
            read_off: 0,
            to_stack: Some(to_stack),
            write_waker,
            wake: Arc::clone(&self.wake),
            peer,
            max_chunk_bytes: self.limits.read_chunk_max,
        };
        (conn, stream)
    }

    fn release_registration(&self, reg: FlowRegistration) {
        match reg {
            FlowRegistration::Outbound(key) => self.ports.remove_flow(key),
            #[cfg(test)]
            FlowRegistration::Listen(port) => self.ports.remove_listen_port(port),
        }
    }

    fn promote_pending(&mut self) -> bool {
        let mut progressed = false;
        let now = Instant::now();

        let mut established = Vec::new();
        let mut failed = Vec::new();
        let mut canceled = Vec::new();

        for (&h, pc) in &self.pending_connect {
            let caller_gone = pc.resp.as_ref().is_none_or(oneshot::Sender::is_closed);
            if caller_gone || now >= pc.deadline {
                canceled.push(h);
                continue;
            }
            match self.sockets.get::<tcp::Socket>(h).state() {
                tcp::State::Established => established.push(h),
                tcp::State::Closed => failed.push(h),
                _ => {}
            }
        }

        for h in canceled {
            if let Some(mut pc) = self.pending_connect.remove(&h) {
                if let Some(resp) = pc.resp.take() {
                    let _ = resp.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("overlay userspace TCP connect to {} timed out", pc.dst),
                    )));
                }
                self.sockets.get_mut::<tcp::Socket>(h).abort();
                self.sockets.remove(h);
                self.ports.remove_flow(pc.flow_key);
                progressed = true;
            }
        }

        for h in established {
            if let Some(mut pc) = self.pending_connect.remove(&h) {
                let (conn, stream) = self.make_pair(
                    pc.flow_key.local_port,
                    FlowRegistration::Outbound(pc.flow_key),
                    pc.dst,
                );
                self.conns.insert(h, conn);
                if let Some(resp) = pc.resp.take() {
                    let _ = resp.send(Ok(stream));
                }
                trace!(peer = %pc.dst, local_port = pc.flow_key.local_port, "overlay netstack: TCP established");
                progressed = true;
            }
        }

        for h in failed {
            if let Some(mut pc) = self.pending_connect.remove(&h) {
                self.sockets.remove(h);
                self.ports.remove_flow(pc.flow_key);
                if let Some(resp) = pc.resp.take() {
                    let _ = resp.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("overlay userspace TCP connection refused by {}", pc.dst),
                    )));
                }
                progressed = true;
            }
        }

        #[cfg(test)]
        {
            let mut accepted_listens = Vec::new();
            let mut closed_listens = Vec::new();
            for (&h, pl) in &self.pending_listen {
                if pl.accepted.is_closed() {
                    closed_listens.push(h);
                    continue;
                }
                let sock = self.sockets.get::<tcp::Socket>(h);
                if sock.state() == tcp::State::Established {
                    let peer = sock
                        .remote_endpoint()
                        .map(|ep| SocketAddr::new(IpAddr::from(ep.addr), ep.port))
                        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                    accepted_listens.push((h, peer));
                }
            }
            for h in closed_listens {
                if let Some(pl) = self.pending_listen.remove(&h) {
                    self.sockets.get_mut::<tcp::Socket>(h).abort();
                    self.sockets.remove(h);
                    self.ports.remove_listen_port(pl.port);
                    progressed = true;
                }
            }
            for (h, peer) in accepted_listens {
                if let Some(pl) = self.pending_listen.remove(&h) {
                    let (conn, stream) =
                        self.make_pair(pl.port, FlowRegistration::Listen(pl.port), peer);
                    self.conns.insert(h, conn);
                    let _ = pl.accepted.try_send(stream);
                    // Re-arm a fresh listening socket on the same port if caller is still alive.
                    if !pl.accepted.is_closed() {
                        self.ports.insert_listen_port(pl.port);
                        let mut next_sock = self.make_tcp_socket();
                        if next_sock.listen(pl.port).is_ok() {
                            let next_h = self.sockets.add(next_sock);
                            self.pending_listen.insert(next_h, pl);
                        } else {
                            self.ports.remove_listen_port(pl.port);
                        }
                    }
                    progressed = true;
                }
            }
        }

        progressed
    }

    fn pump_connections(&mut self) -> bool {
        let mut progressed = false;
        let mut dead = Vec::new();
        let handles: Vec<SocketHandle> = self.conns.keys().copied().collect();

        for h in handles {
            let Some(conn) = self.conns.get_mut(&h) else {
                continue;
            };
            let sock = self.sockets.get_mut::<tcp::Socket>(h);

            // 1. Stack -> App (drain received TCP bytes when app channel has capacity).
            if let Some(to_app) = conn.to_app.as_ref() {
                if to_app.is_closed() {
                    conn.to_app = None;
                } else {
                    while sock.can_recv() {
                        let Ok(permit) = to_app.try_reserve() else {
                            break;
                        };
                        let mut chunk = vec![0u8; self.limits.read_chunk_max];
                        match sock.recv_slice(&mut chunk) {
                            Ok(n) if n > 0 => {
                                chunk.truncate(n);
                                permit.send(chunk);
                                progressed = true;
                            }
                            _ => break,
                        }
                    }
                }
            }

            // Signal EOF to app once peer sent FIN and we drained all unread bytes.
            if conn.to_app.is_some() && !sock.may_recv() && !sock.can_recv() {
                conn.to_app = None;
                progressed = true;
            }

            // 2. App -> Stack (push queued outbound bytes into smoltcp TX ring).
            loop {
                if conn.pending_tx.is_none() && !conn.app_write_closed {
                    match conn.from_app.try_recv() {
                        Ok(buf) => {
                            conn.pending_tx = Some(buf);
                            conn.pending_off = 0;
                            conn.write_waker.wake();
                            progressed = true;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            conn.app_write_closed = true;
                            break;
                        }
                    }
                }

                let Some(ref pending) = conn.pending_tx else {
                    break;
                };
                if !sock.can_send() {
                    break;
                }
                let slice = &pending[conn.pending_off..];
                match sock.send_slice(slice) {
                    Ok(n) if n > 0 => {
                        conn.pending_off += n;
                        progressed = true;
                        if conn.pending_off >= pending.len() {
                            conn.pending_tx = None;
                            conn.pending_off = 0;
                        }
                    }
                    Ok(_) => break,
                    Err(_) => {
                        conn.pending_tx = None;
                        conn.pending_off = 0;
                        conn.app_write_closed = true;
                        break;
                    }
                }
            }

            // 3. Half-close (FIN) once app shut down write half and all buffered bytes flushed.
            if conn.app_write_closed && conn.pending_tx.is_none() && !conn.fin_sent {
                sock.close();
                conn.fin_sent = true;
                progressed = true;
            }

            // 4. Reap closed or dropped sockets cleanly.
            let state = sock.state();
            let app_dropped_both = conn.to_app.is_none() && conn.app_write_closed;
            if state == tcp::State::Closed {
                dead.push((h, false));
            } else if app_dropped_both {
                if state == tcp::State::TimeWait {
                    dead.push((h, true));
                } else {
                    let since = *conn.drop_linger_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= DROP_LINGER_MAX {
                        dead.push((h, true));
                    }
                }
            }
        }

        for (h, abort) in dead {
            if abort {
                self.sockets.get_mut::<tcp::Socket>(h).abort();
            }
            if let Some(conn) = self.conns.remove(&h) {
                self.release_registration(conn.registration);
            }
            self.sockets.remove(h);
            progressed = true;
        }

        progressed
    }
}

fn configure_iface_ip(iface: &mut Interface, self_ip: Option<Ipv4Addr>) {
    iface.update_ip_addrs(|addrs| {
        addrs.clear();
        if let Some(v4) = self_ip {
            let _ = addrs.push(IpCidr::new(IpAddress::from(v4), 32));
            let v6 = derive_overlay_v6(v4);
            let _ = addrs.push(IpCidr::new(IpAddress::from(v6), 128));
        }
    });
    iface.routes_mut().remove_default_ipv4_route();
    iface.routes_mut().remove_default_ipv6_route();
    if let Some(v4) = self_ip {
        let _ = iface.routes_mut().add_default_ipv4_route(v4);
        let v6 = derive_overlay_v6(v4);
        let _ = iface.routes_mut().add_default_ipv6_route(v6);
    }
}

/// Extract `(src_ip, src_port, dst_port)` from a raw non-fragmented IPv4 or IPv6 TCP packet.
pub(crate) fn parse_tcp_inbound_tuple(pkt: &[u8]) -> Option<(IpAddr, u16, u16)> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 24 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 4 {
                return None;
            }
            if pkt[9] != 6 {
                return None;
            }
            let frag_off = (((pkt[6] & 0x1f) as u16) << 8) | pkt[7] as u16;
            if frag_off != 0 {
                return None;
            }
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            Some((src_ip, src_port, dst_port))
        }
        6 if pkt.len() >= 44 => {
            if pkt[6] != 6 {
                return None;
            }
            let raw_src: [u8; 16] = pkt[8..24].try_into().ok()?;
            let src_ip = IpAddr::V6(std::net::Ipv6Addr::from(raw_src));
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            Some((src_ip, src_port, dst_port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn userspace_overlay_netstack_completes_tcp_echo_without_os_tun() {
        // Wire two independent in-process OverlayNetstacks directly back-to-back
        // with ZERO OS TUN devices, simulating `100.65.0.6` (phone) -> `100.65.0.5:2222` (PC).
        let (a_to_b_tx, mut a_to_b_rx) = mpsc::channel::<Vec<u8>>(256);
        let (b_to_a_tx, mut b_to_a_rx) = mpsc::channel::<Vec<u8>>(256);

        let ns_phone = OverlayNetstack::new(Arc::new(move |pkt: &[u8]| {
            a_to_b_tx.try_send(pkt.to_vec()).is_ok()
        }));
        let ns_pc = OverlayNetstack::new(Arc::new(move |pkt: &[u8]| {
            b_to_a_tx.try_send(pkt.to_vec()).is_ok()
        }));

        ns_phone.set_self_ip(Some(Ipv4Addr::new(100, 65, 0, 6)));
        ns_pc.set_self_ip(Some(Ipv4Addr::new(100, 65, 0, 5)));

        // Pump raw IP packets between the two stacks.
        let pc_ref = Arc::clone(&ns_pc);
        let pump_ab = tokio::spawn(async move {
            while let Some(pkt) = a_to_b_rx.recv().await {
                assert!(pc_ref.try_deliver_inbound(&pkt));
            }
        });
        let phone_ref = Arc::clone(&ns_phone);
        let pump_ba = tokio::spawn(async move {
            while let Some(pkt) = b_to_a_rx.recv().await {
                assert!(phone_ref.try_deliver_inbound(&pkt));
            }
        });

        let mut listener = ns_pc.listen(2222).await.expect("listen :2222");

        // Echo server task (simulates remote PC SSH server banner + echo).
        let server_task = tokio::spawn(async move {
            let mut srv = listener.recv().await.expect("accept");
            srv.write_all(b"SSH-2.0-MeshHarbor_Test\r\n").await.unwrap();
            let mut buf = [0u8; 256];
            let n = srv.read(&mut buf).await.unwrap();
            srv.write_all(&buf[..n]).await.unwrap();
            srv.shutdown().await.unwrap();
        });

        // Phone dials `100.65.0.5:2222` purely in userspace!
        let mut client = ns_phone
            .connect(
                SocketAddr::from(([100, 65, 0, 5], 2222)),
                Duration::from_secs(5),
            )
            .await
            .expect("userspace TCP connect");

        let mut banner = [0u8; 25];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-MeshHarbor_Test\r\n");

        client.write_all(b"S23_SSH_USERSPACE_OK").await.unwrap();
        let mut echoed = [0u8; 20];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"S23_SSH_USERSPACE_OK");

        // Peer shut down -> clean EOF.
        let mut eof_buf = [0u8; 16];
        assert_eq!(client.read(&mut eof_buf).await.unwrap(), 0);

        server_task.await.unwrap();
        pump_ab.abort();
        pump_ba.abort();
    }

    #[test]
    fn non_matching_inbound_packets_are_not_intercepted() {
        let ns = OverlayNetstack::new(Arc::new(|_| true));
        // Build a TCP packet destined to port 8080 (owned by external Android app on tun0).
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6; // TCP
        pkt[22..24].copy_from_slice(&8080u16.to_be_bytes());
        assert!(!ns.try_deliver_inbound(&pkt));
    }
}
