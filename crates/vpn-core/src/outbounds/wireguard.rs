//! Real external WireGuard peer outbound using `boringtun::noise::Tunn` +
//! protected UDP socket + embedded memory-bounded `smoltcp` virtual client stack.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures::task::AtomicWaker;
use ipnet::Ipv4Net;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};

use crate::outbounds::{
    Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps,
    copy_vecdeque_to_readbuf,
};
use crate::socket_protect::{
    DEFAULT_DIAL_TIMEOUT, bind_udp_protected, resolve_host_protected, unspecified_for,
};
use crate::subscription::decode_b64_flexible;
use crate::types::{MemoryProfile, SharedSocketBinder};

const WG_BUF_SIZE: usize = 65536;
const EPHEMERAL_START: u16 = 40000;
/// Idle cached WireGuard actor eviction timeout (Codex P0-5).
const WG_ACTOR_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

fn parse_wg_key32(b64: &str, label: &str) -> Result<[u8; 32]> {
    let raw =
        decode_b64_flexible(b64.trim()).with_context(|| format!("decode WireGuard {label}"))?;
    if raw.len() != 32 {
        bail!("WireGuard {label} must be 32 bytes (got {})", raw.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn apply_wg_reserved(pkt: &mut [u8], reserved: Option<[u8; 3]>) {
    if let Some(r) = reserved {
        if pkt.len() >= 4 {
            pkt[1] = r[0];
            pkt[2] = r[1];
            pkt[3] = r[2];
        }
    }
}

pub fn strip_wg_reserved(pkt: &mut [u8], reserved: Option<[u8; 3]>) {
    if reserved.is_some() && pkt.len() >= 4 {
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
    }
}

struct WgVirtualDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl WgVirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct WgRxToken(Vec<u8>);
impl RxToken for WgRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct WgTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for WgTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for WgVirtualDevice {
    type RxToken<'a> = WgRxToken;
    type TxToken<'a> = WgTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((WgRxToken(pkt), WgTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WgTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

enum WgControl {
    DialTcp {
        dst: SocketAddr,
        resp: oneshot::Sender<Result<WgTcpStream>>,
    },
    DialUdp {
        resp: oneshot::Sender<Result<WgUdpHandle>>,
    },
    Shutdown,
}

struct TcpFlowState {
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    from_app: mpsc::Receiver<Vec<u8>>,
    write_waker: Arc<AtomicWaker>,
    pending_tx: Vec<u8>,
    pending_tx_off: usize,
    app_closed: bool,
    connect_resp: Option<oneshot::Sender<Result<WgTcpStream>>>,
    connect_stream: Option<WgTcpStream>,
    started: Instant,
    half_closed_at: Option<Instant>,
}

struct UdpFlowState {
    to_app: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    from_app: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    pending_tx: Option<(SocketAddr, Vec<u8>)>,
}

struct WgActorHandle {
    ctl_tx: mpsc::Sender<WgControl>,
    wake: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for WgActorHandle {
    fn drop(&mut self) {
        let _ = self.ctl_tx.try_send(WgControl::Shutdown);
        self.wake.notify_one();
        self.task.abort();
    }
}

pub struct WireguardOutbound {
    name: String,
    server: String,
    port: u16,
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    local_v4: Ipv4Addr,
    local_prefix: u8,
    mtu: u16,
    reserved: Option<[u8; 3]>,
    keepalive_secs: u16,
    memory_profile: MemoryProfile,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    actor: Mutex<Option<WgActorHandle>>,
}

impl WireguardOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        private_key_b64: &str,
        peer_public_key_b64: &str,
        preshared_key_b64: Option<&str>,
        local_ip_str: &str,
        _local_ipv6_str: Option<&str>,
        mtu: u16,
        reserved: Option<[u8; 3]>,
        keepalive_secs: u16,
        memory_profile: MemoryProfile,
        binder: SharedSocketBinder,
        domestic_dns: Vec<String>,
    ) -> Result<Self> {
        let private_key = parse_wg_key32(private_key_b64, "private_key")?;
        let peer_public_key = parse_wg_key32(peer_public_key_b64, "peer_public_key")?;
        let preshared_key = preshared_key_b64
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_wg_key32(s, "preshared_key"))
            .transpose()?;

        let (local_v4, local_prefix) = if let Ok(net) = local_ip_str.trim().parse::<Ipv4Net>() {
            (net.addr(), net.prefix_len())
        } else if let Ok(ip) = local_ip_str.trim().parse::<Ipv4Addr>() {
            (ip, 32)
        } else {
            bail!("invalid WireGuard local_ip '{local_ip_str}'");
        };

        Ok(Self {
            name,
            server,
            port,
            private_key,
            peer_public_key,
            preshared_key,
            local_v4,
            local_prefix,
            mtu: mtu.clamp(576, 1500),
            reserved,
            keepalive_secs,
            memory_profile,
            binder,
            domestic_dns,
            actor: Mutex::new(None),
        })
    }

    async fn ensure_actor(&self) -> Result<(mpsc::Sender<WgControl>, Arc<Notify>)> {
        let mut g = self.actor.lock().await;
        if let Some(ref h) = *g {
            if !h.ctl_tx.is_closed() {
                return Ok((h.ctl_tx.clone(), Arc::clone(&h.wake)));
            }
        }

        let addrs = resolve_host_protected(
            &self.server,
            self.port,
            &self.domestic_dns,
            &self.binder,
            true,
        )
        .await?;
        let endpoint = *addrs
            .first()
            .ok_or_else(|| anyhow!("failed to resolve WireGuard endpoint '{}'", self.server))?;

        let udp = bind_udp_protected(unspecified_for(endpoint), &self.binder)?;
        udp.connect(endpoint).await?;

        let tunn = Tunn::new(
            StaticSecret::from(self.private_key),
            PublicKey::from(self.peer_public_key),
            self.preshared_key,
            Some(self.keepalive_secs.max(1)),
            rand::random::<u32>() & 0x00FF_FFFF,
            None,
        );

        let (ctl_tx, ctl_rx) = mpsc::channel(64);
        let wake = Arc::new(Notify::new());
        let wake_bg = Arc::clone(&wake);

        let local_v4 = self.local_v4;
        let local_prefix = self.local_prefix;
        let mtu = self.mtu as usize;
        let reserved = self.reserved;
        let buf_bytes = self.memory_profile.tcp_socket_buf_bytes();
        let flow_chan_cap = self.memory_profile.tcp_flow_channel_cap();

        let task = tokio::spawn(async move {
            run_wg_actor(
                udp,
                tunn,
                local_v4,
                local_prefix,
                mtu,
                reserved,
                buf_bytes,
                flow_chan_cap,
                ctl_rx,
                wake_bg,
            )
            .await;
        });

        *g = Some(WgActorHandle {
            ctl_tx: ctl_tx.clone(),
            wake: Arc::clone(&wake),
            task,
        });
        Ok((ctl_tx, wake))
    }

    async fn resolve_target_v4(&self, target: &TargetAddr) -> Result<SocketAddr> {
        match target {
            TargetAddr::Socket(SocketAddr::V4(v4)) => Ok(SocketAddr::V4(*v4)),
            TargetAddr::Socket(SocketAddr::V6(_)) => {
                bail!(
                    "WireGuard outbound '{}' currently routes IPv4 targets",
                    self.name
                )
            }
            TargetAddr::Domain(host, port) => {
                let addrs = resolve_host_protected(
                    host,
                    *port,
                    &self.domestic_dns,
                    &self.binder,
                    true,
                )
                .await?;
                addrs
                    .into_iter()
                    .find(|a| a.is_ipv4())
                    .ok_or_else(|| {
                        anyhow!("no IPv4 address resolved for WireGuard target {host}:{port}")
                    })
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_wg_actor(
    udp: tokio::net::UdpSocket,
    mut tunn: Tunn,
    local_v4: Ipv4Addr,
    local_prefix: u8,
    mtu: usize,
    reserved: Option<[u8; 3]>,
    tcp_buf_bytes: usize,
    flow_chan_cap: usize,
    mut ctl_rx: mpsc::Receiver<WgControl>,
    wake: Arc<Notify>,
) {
    let mut device = WgVirtualDevice::new(mtu);
    let base = Instant::now();
    let now_smol = |b: Instant| SmolInstant::from_micros(b.elapsed().as_micros() as i64);

    let mut iface = Interface::new(
        SmolConfig::new(HardwareAddress::Ip),
        &mut device,
        now_smol(base),
    );
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local_v4), local_prefix));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<SocketHandle, TcpFlowState> = HashMap::new();
    let mut udp_flows: HashMap<SocketHandle, UdpFlowState> = HashMap::new();
    let mut next_port: u16 = EPHEMERAL_START;
    let mut wg_scratch = vec![0u8; WG_BUF_SIZE];
    let mut udp_rx_buf = vec![0u8; WG_BUF_SIZE];
    let mut last_activity = Instant::now();

    if let TunnResult::WriteToNetwork(init_pkt) =
        tunn.format_handshake_initiation(&mut wg_scratch, false)
    {
        let wire_len = init_pkt.len();
        apply_wg_reserved(&mut wg_scratch[..wire_len], reserved);
        let _ = udp.send(&wg_scratch[..wire_len]).await;
    }

    let mut wg_timer = tokio::time::interval(Duration::from_secs(1));
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        while let Ok(cmd) = ctl_rx.try_recv() {
            last_activity = Instant::now();
            if !handle_wg_ctl(
                cmd,
                &mut iface,
                &mut sockets,
                &mut tcp_flows,
                &mut udp_flows,
                &mut next_port,
                local_v4,
                tcp_buf_bytes,
                flow_chan_cap,
                &wake,
            ) {
                return;
            }
        }

        let _ = iface.poll(now_smol(base), &mut device, &mut sockets);

        let mut remove_tcp = Vec::new();
        for (&handle, flow) in &mut tcp_flows {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            if flow.connect_resp.is_some() {
                if sock.may_send() && sock.may_recv() {
                    if let (Some(tx), Some(st)) =
                        (flow.connect_resp.take(), flow.connect_stream.take())
                    {
                        let _ = tx.send(Ok(st));
                    }
                } else if !sock.is_open() || flow.started.elapsed() > DEFAULT_DIAL_TIMEOUT {
                    if let Some(tx) = flow.connect_resp.take() {
                        let _ = tx.send(Err(anyhow!("WireGuard TCP connect timed out or reset")));
                    }
                    remove_tcp.push(handle);
                    continue;
                }
            }

            // P0-3: Reserve channel permit BEFORE sock.recv_slice() so bytes are NEVER lost!
            while sock.can_recv() {
                let Some(ref to_app) = flow.to_app else {
                    break;
                };
                let Ok(permit) = to_app.try_reserve() else {
                    break;
                };
                let mut tmp = vec![0u8; 4096];
                match sock.recv_slice(&mut tmp) {
                    Ok(n) if n > 0 => {
                        last_activity = Instant::now();
                        tmp.truncate(n);
                        permit.send(tmp);
                    }
                    _ => break,
                }
            }
            // P1-17: Propagate TCP receive EOF on remote half-close (`CloseWait`/`TimeWait`/etc.)
            // once all buffered RX bytes have been drained into `to_app`!
            if flow.to_app.is_some()
                && flow.connect_resp.is_none()
                && !sock.may_recv()
                && sock.recv_queue() == 0
            {
                flow.to_app = None;
                flow.half_closed_at.get_or_insert_with(Instant::now);
            }

            // App -> Stack (wake AtomicWaker on channel drain so Poll::Pending writers resume!)
            while sock.can_send() {
                if flow.pending_tx_off < flow.pending_tx.len() {
                    match sock.send_slice(&flow.pending_tx[flow.pending_tx_off..]) {
                        Ok(n) if n > 0 => {
                            last_activity = Instant::now();
                            flow.pending_tx_off += n;
                            if flow.pending_tx_off >= flow.pending_tx.len() {
                                flow.pending_tx.clear();
                                flow.pending_tx_off = 0;
                            }
                        }
                        _ => break,
                    }
                } else {
                    match flow.from_app.try_recv() {
                        Ok(chunk) => {
                            flow.write_waker.wake();
                            flow.pending_tx = chunk;
                            flow.pending_tx_off = 0;
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            if !flow.app_closed {
                                flow.app_closed = true;
                                flow.half_closed_at.get_or_insert_with(Instant::now);
                                sock.close();
                            }
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
            }

            let abandoned_half_close = flow
                .half_closed_at
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(60));
            if sock.state() == tcp::State::Closed
                || (flow.to_app.is_none()
                    && flow.app_closed
                    && sock.state() == tcp::State::TimeWait
                    && sock.send_queue() == 0)
                || abandoned_half_close
            {
                remove_tcp.push(handle);
            }
        }
        for h in remove_tcp {
            if let Some(f) = tcp_flows.remove(&h) {
                f.write_waker.wake();
            }
            sockets.remove(h);
        }

        // P1-18: Hold back unsent UDP datagrams on smoltcp `BufferFull`, poll interface
        // to drain TX capacity, and retry instead of silently dropping!
        let mut any_udp_tx_pending = false;
        for _pass in 0..4 {
            any_udp_tx_pending = false;
            let mut remove_udp = Vec::new();
            for (&handle, flow) in &mut udp_flows {
                let sock = sockets.get_mut::<udp::Socket>(handle);
                loop {
                    let (dst, data) = if let Some(held) = flow.pending_tx.take() {
                        held
                    } else {
                        match flow.from_app.try_recv() {
                            Ok(item) => item,
                            Err(_) => break,
                        }
                    };
                    let ep = IpEndpoint::new(IpAddress::from(dst.ip()), dst.port());
                    match sock.send_slice(&data, ep) {
                        Ok(()) => {
                            last_activity = Instant::now();
                        }
                        Err(udp::SendError::BufferFull) => {
                            flow.pending_tx = Some((dst, data));
                            any_udp_tx_pending = true;
                            break;
                        }
                        Err(udp::SendError::Unaddressable) => {
                            tracing::debug!(%dst, "WireGuard UDP unaddressable target dropped");
                        }
                    }
                }
                while sock.can_recv() {
                    let Ok(permit) = flow.to_app.try_reserve() else {
                        break;
                    };
                    if let Ok((data, meta)) = sock.recv() {
                        last_activity = Instant::now();
                        let src_ip: IpAddr = match meta.endpoint.addr {
                            IpAddress::Ipv4(v4) => IpAddr::V4(v4),
                            IpAddress::Ipv6(v6) => IpAddr::V6(v6),
                        };
                        let src = SocketAddr::new(src_ip, meta.endpoint.port);
                        permit.send((src, data.to_vec()));
                    } else {
                        break;
                    }
                }
                if flow.to_app.is_closed() && flow.pending_tx.is_none() {
                    remove_udp.push(handle);
                }
            }
            for h in remove_udp {
                udp_flows.remove(&h);
                sockets.remove(h);
            }

            let _ = iface.poll(now_smol(base), &mut device, &mut sockets);
            if !any_udp_tx_pending {
                break;
            }
        }
        if any_udp_tx_pending {
            wake.notify_one();
        }

        // P0-6: Patch WARP 3-byte reserved header IN-PLACE inside wg_scratch (zero to_vec!)
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            match tunn.encapsulate(&ip_pkt, &mut wg_scratch) {
                TunnResult::WriteToNetwork(wire) => {
                    let wire_len = wire.len();
                    apply_wg_reserved(&mut wg_scratch[..wire_len], reserved);
                    let _ = udp.send(&wg_scratch[..wire_len]).await;
                }
                TunnResult::Err(e) => {
                    tracing::debug!(?e, "boringtun encapsulate error");
                }
                _ => {}
            }
        }

        // P0-5: Evict idle cached WireGuard actor after 120s with zero active flows
        let is_idle = tcp_flows.is_empty() && udp_flows.is_empty();
        if is_idle && last_activity.elapsed() >= WG_ACTOR_IDLE_TIMEOUT {
            return;
        }

        // P1.1: Schedule smoltcp purely via iface.poll_delay() AND pending TCP dial deadlines
        // (zero fixed 250ms busy spin; missing read/drop/UDP wakeups fixed below!).
        let smol_wait = iface
            .poll_delay(now_smol(base), &sockets)
            .map(|d| Duration::from_micros(d.total_micros().max(1_000)));
        let now_inst = Instant::now();
        let pending_dial_wait = tcp_flows
            .values()
            .filter(|f| f.connect_resp.is_some())
            .map(|f| (f.started + DEFAULT_DIAL_TIMEOUT).saturating_duration_since(now_inst))
            .min();
        let half_close_wait = tcp_flows
            .values()
            .filter_map(|f| f.half_closed_at)
            .map(|t| (t + Duration::from_secs(60)).saturating_duration_since(now_inst))
            .min();
        let next_wait = [smol_wait, pending_dial_wait, half_close_wait]
            .into_iter()
            .flatten()
            .min();

        let idle_deadline = if is_idle {
            Some(WG_ACTOR_IDLE_TIMEOUT.saturating_sub(last_activity.elapsed()))
        } else {
            None
        };

        tokio::select! {
            res = udp.recv(&mut udp_rx_buf) => {
                if let Ok(n) = res {
                    // P0-6: Strip WARP reserved header IN-PLACE inside udp_rx_buf!
                    strip_wg_reserved(&mut udp_rx_buf[..n], reserved);
                    let mut res_tunn = tunn.decapsulate(None, &udp_rx_buf[..n], &mut wg_scratch);
                    loop {
                        match res_tunn {
                            TunnResult::WriteToNetwork(reply) => {
                                let reply_len = reply.len();
                                apply_wg_reserved(&mut wg_scratch[..reply_len], reserved);
                                let _ = udp.send(&wg_scratch[..reply_len]).await;
                                res_tunn = tunn.decapsulate(None, &[], &mut wg_scratch);
                            }
                            TunnResult::WriteToTunnelV4(ip_pkt, _)
                            | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                last_activity = Instant::now();
                                device.rx_queue.push_back(ip_pkt.to_vec());
                                break;
                            }
                            _ => break,
                        }
                    }
                }
            }
            Some(cmd) = ctl_rx.recv() => {
                last_activity = Instant::now();
                if !handle_wg_ctl(
                    cmd,
                    &mut iface,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut next_port,
                    local_v4,
                    tcp_buf_bytes,
                    flow_chan_cap,
                    &wake,
                ) {
                    return;
                }
            }
            _ = wake.notified() => {}
            _ = async {
                match next_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = async {
                if !is_idle {
                    wg_timer.tick().await;
                } else if let Some(rem) = idle_deadline {
                    tokio::time::sleep(rem).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if is_idle && last_activity.elapsed() >= WG_ACTOR_IDLE_TIMEOUT {
                    return;
                }
                if let TunnResult::WriteToNetwork(wire) = tunn.update_timers(&mut wg_scratch) {
                    let wire_len = wire.len();
                    apply_wg_reserved(&mut wg_scratch[..wire_len], reserved);
                    let _ = udp.send(&wg_scratch[..wire_len]).await;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_wg_ctl(
    cmd: WgControl,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlowState>,
    udp_flows: &mut HashMap<SocketHandle, UdpFlowState>,
    next_port: &mut u16,
    local_v4: Ipv4Addr,
    tcp_buf_bytes: usize,
    flow_chan_cap: usize,
    wake: &Arc<Notify>,
) -> bool {
    match cmd {
        WgControl::Shutdown => return false,
        WgControl::DialTcp { dst, resp } => {
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; tcp_buf_bytes]),
                tcp::SocketBuffer::new(vec![0u8; tcp_buf_bytes]),
            );
            sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
            let handle = sockets.add(sock);
            let port = *next_port;
            *next_port = next_port.wrapping_add(1).max(EPHEMERAL_START);
            let remote = (IpAddress::from(dst.ip()), dst.port());
            let local = IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(local_v4)),
                port,
            };
            if let Err(e) = sockets
                .get_mut::<tcp::Socket>(handle)
                .connect(iface.context(), remote, local)
            {
                sockets.remove(handle);
                let _ = resp.send(Err(anyhow!("WG smoltcp connect error: {e}")));
            } else {
                let (to_app_tx, to_app_rx) = mpsc::channel(flow_chan_cap);
                let (from_app_tx, from_app_rx) = mpsc::channel(flow_chan_cap);
                let write_waker = Arc::new(AtomicWaker::new());
                let stream = WgTcpStream {
                    rx: to_app_rx,
                    tx: Some(from_app_tx),
                    wake: Arc::clone(wake),
                    write_waker: Arc::clone(&write_waker),
                    rx_buf: VecDeque::new(),
                };
                tcp_flows.insert(
                    handle,
                    TcpFlowState {
                        to_app: Some(to_app_tx),
                        from_app: from_app_rx,
                        write_waker,
                        pending_tx: Vec::new(),
                        pending_tx_off: 0,
                        app_closed: false,
                        connect_resp: Some(resp),
                        connect_stream: Some(stream),
                        started: Instant::now(),
                        half_closed_at: None,
                    },
                );
            }
        }
        WgControl::DialUdp { resp } => {
            let mut sock = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 16384]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 16384]),
            );
            let port = *next_port;
            *next_port = next_port.wrapping_add(1).max(EPHEMERAL_START);
            if let Err(e) = sock.bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(local_v4)),
                port,
            }) {
                let _ = resp.send(Err(anyhow!("WG smoltcp UDP bind error: {e}")));
            } else {
                let handle = sockets.add(sock);
                let (to_app_tx, to_app_rx) = mpsc::channel(flow_chan_cap.max(8));
                let (from_app_tx, from_app_rx) = mpsc::channel(flow_chan_cap.max(8));
                udp_flows.insert(
                    handle,
                    UdpFlowState {
                        to_app: to_app_tx,
                        from_app: from_app_rx,
                        pending_tx: None,
                    },
                );
                let _ = resp.send(Ok(WgUdpHandle {
                    tx: Some(from_app_tx),
                    rx: Mutex::new(to_app_rx),
                    wake: Arc::clone(wake),
                }));
            }
        }
    }
    true
}

pub struct WgTcpStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: Option<mpsc::Sender<Vec<u8>>>,
    wake: Arc<Notify>,
    write_waker: Arc<AtomicWaker>,
    rx_buf: VecDeque<u8>,
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        // Close both channels BEFORE notifying the WireGuard actor so it immediately
        // observes closed halves and reaps the smoltcp socket without waiting for a timer.
        self.rx.close();
        self.tx = None;
        self.wake.notify_one();
    }
}

impl AsyncRead for WgTcpStream {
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
                // P1.1: Notify actor so smoltcp can immediately drain more RX bytes into `to_app`.
                this.wake.notify_one();
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.rx_buf.extend(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(tx) = self.tx.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard TCP stream shut down",
            )));
        };
        let chunk = buf[..buf.len().min(8192)].to_vec();
        let len = chunk.len();
        match tx.try_send(chunk) {
            Ok(()) => {
                self.wake.notify_one();
                Poll::Ready(Ok(len))
            }
            Err(mpsc::error::TrySendError::Full(returned)) => {
                // P0-3: Register waker BEFORE re-checking capacity so writer NEVER deadlocks!
                self.write_waker.register(cx.waker());
                self.wake.notify_one();
                match tx.try_send(returned) {
                    Ok(()) => {
                        self.wake.notify_one();
                        Poll::Ready(Ok(len))
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                    Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard TCP stream closed",
                    ))),
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard TCP stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.tx = None;
        this.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

struct WgUdpHandle {
    tx: Option<mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    wake: Arc<Notify>,
}

impl Drop for WgUdpHandle {
    fn drop(&mut self) {
        self.rx.get_mut().close();
        self.tx = None;
        self.wake.notify_one();
    }
}

struct WgUdpSocket {
    handle: WgUdpHandle,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
}

#[async_trait]
impl OutboundUdpSocket for WgUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        let dst = match target {
            TargetAddr::Socket(sa) => *sa,
            TargetAddr::Domain(host, port) => {
                let addrs =
                    resolve_host_protected(host, *port, &self.domestic_dns, &self.binder, true)
                        .await?;
                addrs
                    .into_iter()
                    .find(|a| a.is_ipv4())
                    .ok_or_else(|| anyhow!("no IPv4 for WG UDP target {host}:{port}"))?
            }
        };
        let tx = self
            .handle
            .tx
            .as_ref()
            .ok_or_else(|| anyhow!("WireGuard UDP tunnel closed"))?;
        tx.send((dst, payload.to_vec()))
            .await
            .map_err(|_| anyhow!("WireGuard UDP tunnel closed"))?;
        self.handle.wake.notify_one();
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.handle.rx.lock().await;
        let (src, data) = rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("WireGuard UDP socket closed"))?;
        // P1.1: Wake actor after dequeue so smoltcp can immediately drain queued UDP datagrams.
        self.handle.wake.notify_one();
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, TargetAddr::Socket(src)))
    }
}

#[async_trait]
impl Outbound for WireguardOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "wireguard"
    }

    fn capabilities(&self) -> TransportCaps {
        TransportCaps {
            tcp: true,
            udp: true,
            domain_dst: false,
            ipv4: true,
            ipv6: false,
            max_udp_payload: 1232,
            half_close: true,
            native_l3: false,
        }
    }

    async fn rebind(&self, _low_power: bool) {
        self.shutdown().await;
    }

    async fn shutdown(&self) {
        let mut g = self.actor.lock().await;
        *g = None;
    }

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let dst = self.resolve_target_v4(target).await?;
        let (ctl_tx, wake) = self.ensure_actor().await?;
        let (tx, rx) = oneshot::channel();
        ctl_tx
            .send(WgControl::DialTcp { dst, resp: tx })
            .await
            .map_err(|_| anyhow!("WireGuard actor unavailable"))?;
        wake.notify_one();
        let stream = tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, rx)
            .await
            .map_err(|_| anyhow!("WireGuard TCP dial timed out"))?
            .map_err(|_| anyhow!("WireGuard actor dropped dial response"))??;
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, _target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        let (ctl_tx, wake) = self.ensure_actor().await?;
        let (tx, rx) = oneshot::channel();
        ctl_tx
            .send(WgControl::DialUdp { resp: tx })
            .await
            .map_err(|_| anyhow!("WireGuard actor unavailable"))?;
        wake.notify_one();
        let handle = rx
            .await
            .map_err(|_| anyhow!("WireGuard actor dropped UDP dial"))??;
        Ok(Box::new(WgUdpSocket {
            handle,
            binder: Arc::clone(&self.binder),
            domestic_dns: self.domestic_dns.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NoopSocketBinder;
    use base64::Engine as _;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn boringtun_handshake_and_udp_roundtrip_with_reserved_bytes() {
        let cli_sec = StaticSecret::from([0x10u8; 32]);
        let cli_pub = PublicKey::from(&cli_sec);
        let srv_sec = StaticSecret::from([0x20u8; 32]);
        let srv_pub = PublicKey::from(&srv_sec);
        let reserved = Some([0xAA, 0xBB, 0xCC]);

        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut tunn = Tunn::new(srv_sec, cli_pub, None, None, 2, None);
            let mut rx_buf = [0u8; 2048];
            let mut scratch = vec![0u8; WG_BUF_SIZE];
            for _ in 0..16 {
                let (n, peer) = srv_udp.recv_from(&mut rx_buf).await.unwrap();
                let mut wire = rx_buf[..n].to_vec();
                assert_eq!(&wire[1..4], &[0xAA, 0xBB, 0xCC]);
                strip_wg_reserved(&mut wire, reserved);

                match tunn.decapsulate(None, &wire, &mut scratch) {
                    TunnResult::WriteToNetwork(reply) => {
                        let mut out = reply.to_vec();
                        apply_wg_reserved(&mut out, reserved);
                        srv_udp.send_to(&out, peer).await.unwrap();
                    }
                    TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                        if ip_pkt.len() >= 28 && ip_pkt[9] == 17 {
                            let mut reply_ip = ip_pkt.to_vec();
                            let src_ip: [u8; 4] = reply_ip[12..16].try_into().unwrap();
                            let dst_ip: [u8; 4] = reply_ip[16..20].try_into().unwrap();
                            reply_ip[12..16].copy_from_slice(&dst_ip);
                            reply_ip[16..20].copy_from_slice(&src_ip);
                            let ihl = ((reply_ip[0] & 0x0F) * 4) as usize;
                            let sp: [u8; 2] = reply_ip[ihl..ihl + 2].try_into().unwrap();
                            let dp: [u8; 2] = reply_ip[ihl + 2..ihl + 4].try_into().unwrap();
                            reply_ip[ihl..ihl + 2].copy_from_slice(&dp);
                            reply_ip[ihl + 2..ihl + 4].copy_from_slice(&sp);
                            reply_ip[ihl + 6] = 0;
                            reply_ip[ihl + 7] = 0;
                            if let TunnResult::WriteToNetwork(enc) =
                                tunn.encapsulate(&reply_ip, &mut scratch)
                            {
                                let mut out = enc.to_vec();
                                apply_wg_reserved(&mut out, reserved);
                                srv_udp.send_to(&out, peer).await.unwrap();
                                return;
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        let b64 = base64::engine::general_purpose::STANDARD;
        let ob = WireguardOutbound::new(
            "wg-test".into(),
            "127.0.0.1".into(),
            srv_addr.port(),
            &b64.encode(cli_sec.to_bytes()),
            &b64.encode(srv_pub.as_bytes()),
            None,
            "10.10.0.2/24",
            None,
            1280,
            reserved,
            25,
            MemoryProfile::IosExtension,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();

        let target = TargetAddr::Socket("10.10.0.1:5353".parse().unwrap());
        let udp_sock = ob.dial_udp(&target).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        udp_sock.send_to(b"wg-ping", &target).await.unwrap();
        let mut resp = [0u8; 64];
        let (n, src) = tokio::time::timeout(Duration::from_secs(3), udp_sock.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp[..n], b"wg-ping");
        assert_eq!(src, target);

        srv_task.await.unwrap();
    }
}
