// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Port-intercept TUN shim — lets an in-process service own a TCP port on this
//! node's overlay address **without binding an OS socket**.
//!
//! # Why this exists
//!
//! MeshHarbor SSH (and any future in-daemon overlay service) has to answer on
//! `<self overlay ip>:<port>`. The obvious implementation — bind a listener on
//! that address — fails on most of the fleet, as the 2026-08-19 survey showed:
//!
//! * `buildhost` / `fleet-host-2` / `fleet-host-1` run `sshd` on `0.0.0.0:22`, which *covers* the
//!   overlay address. A second bind is impossible.
//! * `devbox` runs `sshd` bound to `100.65.4.2:22` — the overlay address itself.
//! * `corplap-3` has no `sshd` at all (the OpenSSH capability is `NotPresent`
//!   and corp policy owns the box) AND its loopback `:22` is held by WSL's
//!   `wslrelay`. It also runs with all three firewall profiles enabled, so a new
//!   listener would need a rule an unprivileged corp user cannot add.
//!
//! So we do what Tailscale does, one layer lower: **intercept the packets before
//! the OS ever sees them.** [`super::bridge::run_bridge`] is device-agnostic —
//! it pumps an [`Arc<dyn TunIo>`] — and [`super::netstack::Netstack`] is a
//! complete userspace TCP/IP stack that already implements `TunIo`. [`SplitTun`]
//! sits between them:
//!
//! ```text
//!                                  ┌── dst == self_ip && tcp && dport == port
//!   mesh ─▶ WgDevice ─decrypt─▶ SplitTun ──┤        → Netstack (smoltcp) → service
//!                                  └── everything else → SystemTun → OS stack
//! ```
//!
//! What that buys, in order of how much it matters here:
//!
//! * **No port conflict.** `sshd` keeps `0.0.0.0:22`; we answer for overlay-
//!   addressed packets we peel off first. Both can coexist on one host.
//! * **No firewall rule.** Nothing binds, so there is no listener for a host
//!   firewall to permit or an EDR agent to object to. (Kaspersky terminating
//!   `sshd.exe` as a *service* is what parked `regal` outbound-only in 2026-07.)
//! * **Off-mesh unreachable by construction.** The only way into this stack is a
//!   packet that already passed WireGuard authentication and decryption. That is
//!   a property of the topology, not a policy someone can misconfigure.
//! * **Same code path on a locked-down laptop.** In netstack mode the inner
//!   device is itself a [`NetstackTun`](super::netstack::NetstackTun) and the
//!   split still works, so a host with no winnable routing table behaves
//!   identically to a server.
//!
//! # What this module is NOT
//!
//! It does not authenticate, authorize or audit anything — it is a packet
//! demultiplexer. Every gate lives above it in the service that accepts from
//! [`SplitTun::listen`]. Interception is also **opt-in per node** (`ssh_enabled`,
//! default off): switching it on for a port an OS daemon already serves on the
//! overlay address silently changes who answers, which is exactly why the agent
//! logs a warning when it detects that case.
//!
//! # Teardown
//!
//! Both pump tasks are aborted in [`Drop`], which cancels the in-flight
//! `read_packet` on the inner device. That is the same cancellation the runtime
//! already performs when it drops a session's bridge, and it matters here
//! because the OS TUN is cached for the process lifetime: without the abort, a
//! previous session's pump would still be reading the shared device and would
//! steal the next session's first packet.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::task::AtomicWaker;
use meshharbor_remote_control::signaling::{ServiceProto, ServiceTargetWire};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Packet,
    Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::netstack::{Netstack, NetstackHandle, NsListener};
use super::router::{OVERLAY_V6_ONLINK_PREFIX, derive_overlay_v6, embedded_v4_of_overlay_v6};
use super::tun::TunIo;

/// Depth of the merged outbound queue. Deep enough that a busy interactive
/// session never head-of-line blocks the bulk path, shallow enough that a
/// stalled bridge applies backpressure instead of growing without bound —
/// the same contract a real NIC ring gives.
const OUTBOUND_QUEUE: usize = 1024;

/// IPv4/IPv6 protocol numbers for L4 demux.
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const SVC_TCP_RX_BUF: usize = 512 * 1024;
const SVC_TCP_TX_BUF: usize = 512 * 1024;
const SVC_TCP_CONSTRAINED_BUF: usize = 64 * 1024;
const SVC_TCP_BUF_MIN: usize = 16 * 1024;
const SVC_MAX_TOTAL_TCP_BUF: usize = 32 * 1024 * 1024;
const SVC_MAX_TOTAL_TCP_BUF_CONSTRAINED: usize = 8 * 1024 * 1024;
const SVC_PKT_QUEUE_CAP: usize = 512;
const SVC_PKT_QUEUE_CAP_CONSTRAINED: usize = 256;
/// Pre-arm 1 compact idle listener per port (`poll_step` processes ingress
/// packets one-by-one and replenishes immediately on `SocketStateChanged`, so
/// burst SYNs still accept cleanly without 4 MiB/port idle preallocation).
const SVC_IDLE_LISTENER_BACKLOG: usize = 1;
const SVC_CHAN_CAP: usize = 64;
const SVC_CHUNK: usize = 16 * 1024;
const SVC_ACCEPT_QUEUE: usize = 256;
const SVC_UDP_QUEUE: usize = 512;
const SVC_MAX_UDP_SESSIONS: usize = 512;
/// Strictly greater than `RELAY_RX_STALE_DEADLINE` (90 s) so UDP NAT bindings
/// survive relay carrier failover / re-coordination instead of dropping at 60 s.
const SVC_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Tolerate high-RTT weak links and mid-connect carrier failover (30 s vs 10 s).
const SVC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const SVC_CLOSE_LINGER: Duration = Duration::from_secs(5);
const SVC_DROP_LOG_THROTTLE_MS: u64 = 10_000;

/// Internal rule table storing `Arc<ServiceInterceptRule>` so the hot packet
/// path never deep-clones `ServiceInterceptRule` / `HashSet<Ipv4Addr>`.
type SharedServiceRuleMap = HashMap<ServiceInterceptKey, Arc<ServiceInterceptRule>>;

static NEXT_SVC_NS_ID: AtomicU64 = AtomicU64::new(1);

struct AbortOnDrop(JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Lookup key for a dynamically intercepted Service VIP rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceInterceptKey {
    pub vip_v4: Ipv4Addr,
    pub proto: ServiceProto,
    pub listen_port: u16,
}

/// Runtime rule describing one local gateway's service VIP intercept target and
/// fail-closed allowed overlay client source IPv4 set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInterceptRule {
    pub service_id: String,
    pub name: String,
    pub vip_v4: Ipv4Addr,
    pub listen_port: u16,
    pub proto: ServiceProto,
    pub target: ServiceTargetWire,
    pub allowed_source_ips: HashSet<Ipv4Addr>,
    pub revision: u64,
}

/// Dynamic Service VIP intercept rules keyed by `(vip_v4, proto, listen_port)`.
pub type ServiceInterceptTable = HashMap<ServiceInterceptKey, ServiceInterceptRule>;

/// Accepted in-process TCP stream targeting a Service VIP.
pub struct ServiceTcpAccept {
    pub stream: ServiceTcpStream,
    pub rule: ServiceInterceptRule,
    pub vip_v4: Ipv4Addr,
    pub listen_port: u16,
    pub src_v4: Ipv4Addr,
    pub target: ServiceTargetWire,
}

/// Authenticated UDP datagram intercepted for a Service VIP.
#[derive(Debug, Clone)]
pub struct ServiceUdpPacket {
    pub rule: ServiceInterceptRule,
    pub vip_v4: Ipv4Addr,
    pub listen_port: u16,
    pub src_v4: Ipv4Addr,
    pub src_port: u16,
    pub is_v6: bool,
    pub payload: Vec<u8>,
}

/// Bounded per-client UDP NAT session key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceUdpSessionKey {
    pub src_v4: Ipv4Addr,
    pub src_port: u16,
    pub dst_vip: Ipv4Addr,
    pub listen_port: u16,
    pub is_v6: bool,
}

/// Shared dynamic Service VIP intercept state accessed by both `SplitTun::write_packet`
/// (inbound WireGuard traffic) and Pump A (local host outbound self-consumption).
struct ServiceDispatch {
    self_ip: Ipv4Addr,
    service_rules: Arc<RwLock<SharedServiceRuleMap>>,
    has_services: AtomicBool,
    internal_udp_ports: Arc<RwLock<HashSet<u16>>>,
    has_internal_udp: AtomicBool,
    service_ns: Arc<std::sync::Mutex<Option<Arc<ServiceNetstack>>>>,
    service_tcp_tx: mpsc::Sender<ServiceTcpAccept>,
    udp_mux: Arc<ServiceUdpMux>,
    use_external_udp: AtomicBool,
    service_udp_tx: mpsc::Sender<ServiceUdpPacket>,
    intercepted: AtomicU64,
    service_tcp_intercepted: AtomicU64,
    service_udp_intercepted: AtomicU64,
    unauthorized_drops: AtomicU64,
    drop_logged_at_ms: AtomicU64,
}

impl ServiceDispatch {
    fn try_intercept_packet(&self, packet: &[u8]) -> bool {
        let has_services = self.has_services.load(Ordering::Acquire);
        let has_internal_udp = self.has_internal_udp.load(Ordering::Acquire);
        if !has_services && !has_internal_udp {
            return false;
        }
        let Some(parsed) = parse_service_l4(packet) else {
            return false;
        };
        if has_internal_udp
            && parsed.proto == ServiceProto::Udp
            && parsed.dst_v4 == self.self_ip
            && self
                .internal_udp_ports
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&parsed.dst_port)
        {
            self.intercepted.fetch_add(1, Ordering::Relaxed);
            self.service_udp_intercepted.fetch_add(1, Ordering::Relaxed);
            if self.use_external_udp.load(Ordering::Acquire)
                && let Ok(permit) = self.service_udp_tx.try_reserve()
            {
                let mut allowed_source_ips = HashSet::new();
                allowed_source_ips.insert(parsed.src_v4);
                permit.send(ServiceUdpPacket {
                    rule: ServiceInterceptRule {
                        service_id: super::service_udp_demux::INTERNAL_OVERLAY_UDP_SERVICE_ID
                            .to_string(),
                        name: format!("internal-udp-{}", parsed.dst_port),
                        vip_v4: self.self_ip,
                        listen_port: parsed.dst_port,
                        proto: ServiceProto::Udp,
                        target: ServiceTargetWire::Loopback {
                            port: parsed.dst_port,
                            bind_ip: None,
                        },
                        allowed_source_ips,
                        revision: 0,
                    },
                    vip_v4: parsed.dst_v4,
                    listen_port: parsed.dst_port,
                    src_v4: parsed.src_v4,
                    src_port: parsed.src_port,
                    is_v6: parsed.is_v6,
                    payload: parsed.l4_payload.to_vec(),
                });
            }
            return true;
        }
        if !has_services {
            return false;
        }
        let key = ServiceInterceptKey {
            vip_v4: parsed.dst_v4,
            proto: parsed.proto,
            listen_port: parsed.dst_port,
        };
        enum DispatchDecision {
            PassThrough,
            Unauthorized,
            Tcp,
            Udp(Arc<ServiceInterceptRule>),
        }
        let decision = {
            let guard = self.service_rules.read().unwrap_or_else(|e| e.into_inner());
            match guard.get(&key) {
                None => DispatchDecision::PassThrough,
                Some(rule) => {
                    if !rule.allowed_source_ips.contains(&parsed.src_v4) {
                        let drops = self.unauthorized_drops.fetch_add(1, Ordering::Relaxed) + 1;
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        let last = self.drop_logged_at_ms.load(Ordering::Relaxed);
                        if (last == 0 || now_ms.saturating_sub(last) >= SVC_DROP_LOG_THROTTLE_MS)
                            && self
                                .drop_logged_at_ms
                                .compare_exchange(
                                    last,
                                    now_ms,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                )
                                .is_ok()
                        {
                            warn!(
                                service = %rule.name,
                                vip = %rule.vip_v4,
                                port = rule.listen_port,
                                src = %parsed.src_v4,
                                unauthorized_drops = drops,
                                "split-tun: DROPPED unauthorized packet targeting Service VIP"
                            );
                        }
                        DispatchDecision::Unauthorized
                    } else {
                        match parsed.proto {
                            // TCP never needs the rule cloned per packet — only
                            // accepted connections look up the rule once.
                            ServiceProto::Tcp => DispatchDecision::Tcp,
                            // O(1) Arc refcount clone instead of deep-cloning
                            // ServiceInterceptRule + HashSet<Ipv4Addr>.
                            ServiceProto::Udp => DispatchDecision::Udp(Arc::clone(rule)),
                        }
                    }
                }
            }
        };

        match decision {
            DispatchDecision::PassThrough => false,
            DispatchDecision::Unauthorized => true,
            DispatchDecision::Tcp => {
                self.intercepted.fetch_add(1, Ordering::Relaxed);
                self.service_tcp_intercepted.fetch_add(1, Ordering::Relaxed);
                let svc_ns = {
                    self.service_ns
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                };
                if let Some(svc_ns) = svc_ns {
                    svc_ns.feed_packet(packet);
                    return true;
                }
                false
            }
            DispatchDecision::Udp(rule) => {
                self.intercepted.fetch_add(1, Ordering::Relaxed);
                self.service_udp_intercepted.fetch_add(1, Ordering::Relaxed);
                if self.use_external_udp.load(Ordering::Acquire) {
                    if let Ok(permit) = self.service_udp_tx.try_reserve() {
                        permit.send(ServiceUdpPacket {
                            rule: (*rule).clone(),
                            vip_v4: parsed.dst_v4,
                            listen_port: parsed.dst_port,
                            src_v4: parsed.src_v4,
                            src_port: parsed.src_port,
                            is_v6: parsed.is_v6,
                            payload: parsed.l4_payload.to_vec(),
                        });
                    }
                } else {
                    self.udp_mux.enqueue_shared(SharedServiceUdpPacket {
                        rule,
                        vip_v4: parsed.dst_v4,
                        listen_port: parsed.dst_port,
                        src_v4: parsed.src_v4,
                        src_port: parsed.src_port,
                        is_v6: parsed.is_v6,
                        payload: parsed.l4_payload.to_vec(),
                    });
                }
                true
            }
        }
    }
}

/// Extract the embedded IPv4 overlay destination address from a raw IPv4 or
/// derived-ULA IPv6 packet so local self-consumption replies loop back to `inner`.
fn dst_overlay_v4(pkt: &[u8]) -> Option<Ipv4Addr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        6 if pkt.len() >= 40 => {
            let dst: [u8; 16] = pkt[24..40].try_into().ok()?;
            embedded_v4_of_overlay_v6(Ipv6Addr::from(dst))
        }
        _ => None,
    }
}

struct SplitReadState {
    /// Merged outbound queue fed by active pumps (Pump A / Pump B / Pump C).
    out_rx: mpsc::Receiver<Vec<u8>>,
    /// Tracks `(pump_active, generation)` so `Direct <-> ActivePump` transitions
    /// wake a parked `read_packet` / `read_packets` immediately without losing a
    /// single wakeup.
    mode_rx: watch::Receiver<(bool, u64)>,
    /// Signals that `inner` died (`Err`), so `SplitTun::read_packet(s)` returns
    /// cleanly instead of hanging on idle internal senders.
    dead_rx: watch::Receiver<bool>,
}

enum DirectLockAcquire<'a> {
    Acquired(tokio::sync::MutexGuard<'a, ()>),
    ModeChanged,
    Dead,
    Out(Option<Vec<u8>>),
}

struct TxControlState {
    active: bool,
    generation: u64,
    svc_egress_rx: Option<mpsc::Receiver<Vec<u8>>>,
}

/// A [`TunIo`] that diverts:
/// 1. Optional static TCP ports on `self_ip` (in-process MeshHarbor SSH), AND
/// 2. Dynamic hot-reloadable Service VIP TCP/UDP traffic (`ServiceInterceptTable`)
///    using a dedicated `smoltcp` stack with `Interface::set_any_ip(true)` (supporting
///    100+ Service VIPs without OS binds) plus a bounded per-client UDP NAT mux.
///
/// Everything else passes straight through to `inner`. When constructed via
/// [`SplitTun::wrap_services`] with 0 active service rules, both `write_packets`
/// and `read_packets` bypass internal pumps and channels directly to `inner`.
pub struct SplitTun {
    /// The real device (OS TUN, or a netstack in OS-free mode).
    inner: Arc<dyn TunIo>,
    /// Static in-process stack for SSH on `self_ip` (None when `wrap_services` is used
    /// without SSH interception).
    ns: Option<Arc<Netstack>>,
    /// This node's overlay address + prefix + MTU (needed when lazily spawning ServiceNetstack).
    self_ip: Ipv4Addr,
    prefix: u8,
    mtu: u16,
    /// The statically intercepted SSH TCP ports on `self_ip`.
    ports: Vec<u16>,
    /// Serialized reader state (`out_rx`, `mode_rx`, `dead_rx`) for `read_packet(s)`.
    read_state: Mutex<SplitReadState>,
    /// Sender half of `read_state.out_rx`, cloned into lazily spawned Pump A / Pump C.
    out_tx: mpsc::Sender<Vec<u8>>,
    /// Service-egress router input (TCP stack + UDP mux + external proxy write here;
    /// replies addressed to `self_ip` loop back to `inner.write_packet`, remote replies
    /// forward to `out_rx` -> WireGuard).
    svc_egress_tx: mpsc::Sender<Vec<u8>>,
    /// Shared death signal for `inner` read errors across Direct and ActivePump modes.
    inner_dead_tx: watch::Sender<bool>,
    /// Exclusive read ownership lock on `inner` so `Direct` fast-path and Pump A
    /// never hold concurrent `inner.read_packets` futures across transitions.
    inner_read_lock: Arc<Mutex<()>>,
    /// Publishes `(pump_active, generation)` transitions (`Direct <-> ActivePump`).
    tx_mode_tx: watch::Sender<(bool, u64)>,
    /// Serializes lazy Pump A / Pump C lifecycle transitions in `set_service_rules`.
    tx_ctl: std::sync::Mutex<TxControlState>,
    /// Set once any service egress pump has been activated so `Direct` mode also
    /// drains late revocation RSTs / replies queued on `out_rx`. Stays `false` on
    /// hosts that never configure services so `Direct` skips `out_rx` entirely.
    ever_active_tx: AtomicBool,
    /// Background task handles, aborted on drop.
    pumps: std::sync::Mutex<Vec<JoinHandle<()>>>,
    /// Shared dynamic Service VIP intercept state (also held by Pump A).
    svc: Arc<ServiceDispatch>,
    service_tcp_rx: Mutex<Option<mpsc::Receiver<ServiceTcpAccept>>>,
    service_udp_rx: Mutex<Option<mpsc::Receiver<ServiceUdpPacket>>>,
    /// Set once we log the first diverted packet, so the log is a signal and
    /// not a per-packet flood.
    announced: AtomicBool,
}

impl SplitTun {
    /// Wrap `inner` so TCP traffic to `self_ip:port` terminates in-process.
    ///
    /// `prefix` is the overlay block's prefix length and `mtu` the overlay MTU —
    /// both are handed to the inner [`Netstack`] so it agrees with the real
    /// device about what is on-link and how big a segment may be.
    ///
    /// Must be called from within a Tokio runtime (it spawns the pumps and the
    /// netstack poll loop).
    pub fn wrap(
        inner: Arc<dyn TunIo>,
        self_ip: Ipv4Addr,
        prefix: u8,
        mtu: u16,
        port: u16,
    ) -> Arc<Self> {
        Self::wrap_ports(inner, self_ip, prefix, mtu, &[port])
    }

    /// [`SplitTun::wrap`] for several ports at once, served by the one
    /// in-process stack. The first is [`SplitTun::listen`]'s; every port is
    /// [`SplitTun::listen_on`]'s.
    pub fn wrap_ports(
        inner: Arc<dyn TunIo>,
        self_ip: Ipv4Addr,
        prefix: u8,
        mtu: u16,
        ports: &[u16],
    ) -> Arc<Self> {
        assert!(!ports.is_empty(), "split-tun: nothing to intercept");
        Self::wrap_inner(inner, self_ip, prefix, mtu, ports)
    }

    /// Wrap `inner` solely for dynamic Service VIP TCP/UDP interception without
    /// spawning a static SSH [`Netstack`]. When `ServiceInterceptTable` is
    /// empty, `write_packet` has a lock-free atomic bypass (`has_services`).
    pub fn wrap_services(
        inner: Arc<dyn TunIo>,
        self_ip: Ipv4Addr,
        prefix: u8,
        mtu: u16,
    ) -> Arc<Self> {
        Self::wrap_inner(inner, self_ip, prefix, mtu, &[])
    }

    fn spawn_pump_a(
        inner: Arc<dyn TunIo>,
        out_tx: mpsc::Sender<Vec<u8>>,
        svc: Arc<ServiceDispatch>,
        inner_dead_tx: watch::Sender<bool>,
        inner_read_lock: Arc<Mutex<()>>,
        mut mode_rx: watch::Receiver<(bool, u64)>,
        my_gen: u64,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(64);
            loop {
                batch.clear();
                let read_res = {
                    let _guard = tokio::select! {
                        biased;
                        _ = mode_rx.wait_for(|&m| m != (true, my_gen)) => break,
                        guard = inner_read_lock.lock() => guard,
                    };
                    if *mode_rx.borrow_and_update() != (true, my_gen) {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = mode_rx.wait_for(|&m| m != (true, my_gen)) => break,
                        res = inner.read_packets(&mut batch) => res,
                    }
                };
                match read_res {
                    Ok(()) => {
                        for pkt in batch.drain(..) {
                            if svc.try_intercept_packet(&pkt) {
                                continue;
                            }
                            if out_tx.send(pkt).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        debug!(%e, "split-tun: inner device read ended; egress pump exiting");
                        let _ = inner_dead_tx.send(true);
                        break;
                    }
                }
            }
        })
    }

    /// Notify any embedded userspace netstack(s) that an underlying overlay
    /// carrier just healed or failed over so sockets wake immediately.
    pub fn notify_carrier_healed(&self) {
        if let Some(ns) = &self.ns {
            ns.handle.notify_carrier_healed();
        }
        if let Some(svc_ns) = self
            .svc
            .service_ns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            svc_ns.wake.notify_one();
        }
    }

    fn spawn_pump_c(
        inner: Arc<dyn TunIo>,
        self_ip: Ipv4Addr,
        out_tx: mpsc::Sender<Vec<u8>>,
        mut svc_egress_rx: mpsc::Receiver<Vec<u8>>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(pkt) = svc_egress_rx.recv().await {
                if dst_overlay_v4(&pkt) == Some(self_ip) {
                    if let Err(e) = inner.write_packet(&pkt).await {
                        debug!(%e, "split-tun: local service loopback TUN write failed");
                    }
                } else if out_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        })
    }

    fn activate_dynamic_tx_pumps(&self) {
        let mut ctl = self.tx_ctl.lock().unwrap_or_else(|e| e.into_inner());
        let mut spawned = Vec::new();
        if let Some(svc_egress_rx) = ctl.svc_egress_rx.take() {
            spawned.push(Self::spawn_pump_c(
                self.inner.clone(),
                self.self_ip,
                self.out_tx.clone(),
                svc_egress_rx,
            ));
        }
        self.ever_active_tx.store(true, Ordering::Release);
        if !ctl.active {
            ctl.generation = ctl.generation.wrapping_add(1);
            ctl.active = true;
            let my_gen = ctl.generation;
            let _ = self.tx_mode_tx.send((true, my_gen));
            spawned.push(Self::spawn_pump_a(
                self.inner.clone(),
                self.out_tx.clone(),
                self.svc.clone(),
                self.inner_dead_tx.clone(),
                self.inner_read_lock.clone(),
                self.tx_mode_tx.subscribe(),
                my_gen,
            ));
        }
        drop(ctl);
        if !spawned.is_empty() {
            let mut pumps = self.pumps.lock().unwrap_or_else(|e| e.into_inner());
            pumps.retain(|h| !h.is_finished());
            pumps.extend(spawned);
        }
    }

    fn deactivate_dynamic_tx_pump(&self) {
        let mut ctl = self.tx_ctl.lock().unwrap_or_else(|e| e.into_inner());
        if ctl.active {
            ctl.generation = ctl.generation.wrapping_add(1);
            ctl.active = false;
            let my_gen = ctl.generation;
            let _ = self.tx_mode_tx.send((false, my_gen));
        }
    }

    fn wrap_inner(
        inner: Arc<dyn TunIo>,
        self_ip: Ipv4Addr,
        prefix: u8,
        mtu: u16,
        ports: &[u16],
    ) -> Arc<Self> {
        let ports = ports.to_vec();
        let has_ns = !ports.is_empty();
        let (out_tx, out_rx) = mpsc::channel(OUTBOUND_QUEUE);
        let (svc_egress_tx, svc_egress_rx) = mpsc::channel(OUTBOUND_QUEUE);
        let (inner_dead_tx, inner_dead_rx) = watch::channel(false);
        let initial_gen = if has_ns { 1u64 } else { 0u64 };
        let (tx_mode_tx, tx_mode_rx) = watch::channel((has_ns, initial_gen));
        let inner_read_lock = Arc::new(Mutex::new(()));
        let mut pumps = Vec::with_capacity(if has_ns { 3 } else { 0 });

        let (service_tcp_tx, service_tcp_rx) = mpsc::channel(SVC_ACCEPT_QUEUE);
        let (service_udp_tx, service_udp_rx) = mpsc::channel(SVC_UDP_QUEUE);
        let udp_mux = ServiceUdpMux::new(
            svc_egress_tx.clone(),
            SVC_MAX_UDP_SESSIONS,
            SVC_UDP_IDLE_TIMEOUT,
        );
        let svc = Arc::new(ServiceDispatch {
            self_ip,
            service_rules: Arc::new(RwLock::new(HashMap::new())),
            has_services: AtomicBool::new(false),
            internal_udp_ports: Arc::new(RwLock::new(HashSet::new())),
            has_internal_udp: AtomicBool::new(false),
            service_ns: Arc::new(std::sync::Mutex::new(None)),
            service_tcp_tx,
            udp_mux,
            use_external_udp: AtomicBool::new(false),
            service_udp_tx,
            intercepted: AtomicU64::new(0),
            service_tcp_intercepted: AtomicU64::new(0),
            service_udp_intercepted: AtomicU64::new(0),
            unauthorized_drops: AtomicU64::new(0),
            drop_logged_at_ms: AtomicU64::new(0),
        });

        let (ns, pending_svc_egress_rx) = if has_ns {
            // Static SSH intercept mode: spawn Pump A (inner), Pump C (service
            // egress router), and Pump B (SSH netstack) up front.
            pumps.push(Self::spawn_pump_a(
                inner.clone(),
                out_tx.clone(),
                svc.clone(),
                inner_dead_tx.clone(),
                inner_read_lock.clone(),
                tx_mode_tx.subscribe(),
                initial_gen,
            ));
            pumps.push(Self::spawn_pump_c(
                inner.clone(),
                self_ip,
                out_tx.clone(),
                svc_egress_rx,
            ));
            let ns = Arc::new(Netstack::start(self_ip, prefix, mtu));
            // Pump B — static SSH netstack egress.
            let b_ns = ns.clone();
            let b_tx = out_tx.clone();
            pumps.push(tokio::spawn(async move {
                let mut batch = Vec::with_capacity(64);
                loop {
                    batch.clear();
                    match b_ns.tun.read_packets(&mut batch).await {
                        Ok(()) => {
                            for pkt in batch.drain(..) {
                                if b_tx.send(pkt).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            debug!(%e, "split-tun: netstack read ended; egress pump exiting");
                            break;
                        }
                    }
                }
            }));
            info!(
                %self_ip, ?ports,
                "split-tun: intercepting overlay TCP — the service answers in-process, no OS socket"
            );
            (Some(ns), None)
        } else {
            // `wrap_services` starts idle in zero-hop Direct fast-path: Pump A
            // and Pump C stay unspawned until the first non-empty rule set arrives.
            (None, Some(svc_egress_rx))
        };

        Arc::new(Self {
            inner,
            ns,
            self_ip,
            prefix,
            mtu,
            ports,
            read_state: Mutex::new(SplitReadState {
                out_rx,
                mode_rx: tx_mode_rx,
                dead_rx: inner_dead_rx,
            }),
            out_tx,
            svc_egress_tx,
            inner_dead_tx,
            inner_read_lock,
            tx_mode_tx,
            tx_ctl: std::sync::Mutex::new(TxControlState {
                active: has_ns,
                generation: initial_gen,
                svc_egress_rx: pending_svc_egress_rx,
            }),
            ever_active_tx: AtomicBool::new(has_ns),
            pumps: std::sync::Mutex::new(pumps),
            svc,
            service_tcp_rx: Mutex::new(Some(service_tcp_rx)),
            service_udp_rx: Mutex::new(Some(service_udp_rx)),
            announced: AtomicBool::new(false),
        })
    }

    /// Hot-reload the dynamic Service VIP intercept rules (`ServiceInterceptTable`).
    ///
    /// Lazily spawns the `any_ip = true` `ServiceNetstack` on the first TCP rule
    /// and syncs both TCP wildcard listeners and the bounded UDP NAT mux so
    /// removed services or revoked `allowed_source_ips` take effect immediately.
    /// On a `wrap_services` shim (`ns.is_none()`), activates Pump A / Pump C on
    /// `0 -> non-empty` and returns to the direct zero-hop TX fast-path on
    /// `non-empty -> 0`.
    pub fn set_service_rules(&self, rules: ServiceInterceptTable) {
        let tcp_ports: HashSet<u16> = rules
            .values()
            .filter(|r| r.proto == ServiceProto::Tcp)
            .map(|r| r.listen_port)
            .collect();
        let has_any = !rules.is_empty();
        let shared: SharedServiceRuleMap = rules
            .into_iter()
            .map(|(k, v)| (k, Arc::new(v)))
            .collect();

        let svc_ns = {
            let mut ns_guard = self.svc.service_ns.lock().unwrap_or_else(|e| e.into_inner());
            if ns_guard.as_ref().is_some_and(|ns| !ns.is_alive()) {
                *ns_guard = None;
            }
            if ns_guard.is_none() && !tcp_ports.is_empty() {
                let (svc_ns, pump) = ServiceNetstack::start(
                    self.self_ip,
                    self.prefix,
                    self.mtu,
                    self.svc_egress_tx.clone(),
                    self.svc.service_rules.clone(),
                    self.svc.service_tcp_tx.clone(),
                    self.svc.service_ns.clone(),
                );
                let mut pumps = self.pumps.lock().unwrap_or_else(|e| e.into_inner());
                pumps.retain(|h| !h.is_finished());
                pumps.push(pump);
                *ns_guard = Some(svc_ns);
            }
            ns_guard.clone()
        };

        {
            let mut guard = self.svc.service_rules.write().unwrap_or_else(|e| e.into_inner());
            *guard = shared.clone();
        }
        self.svc.has_services.store(has_any, Ordering::Release);
        self.svc.udp_mux.sync_shared_rules_blocking(shared);

        if let Some(svc_ns) = svc_ns {
            svc_ns.sync_ports_and_rules(tcp_ports);
        }

        if has_any || self.svc.has_internal_udp.load(Ordering::Acquire) {
            self.activate_dynamic_tx_pumps();
        } else if self.ns.is_none() {
            self.deactivate_dynamic_tx_pump();
        }
    }

    /// Synchronize internal overlay UDP service ports intercepted on `self_ip`
    /// and routed into `overlay/runtime.rs`'s shared [`super::service_udp_demux::ServiceUdpDemux`].
    pub fn set_internal_udp_ports(&self, ports: HashSet<u16>) {
        let has_internal = !ports.is_empty();
        {
            let mut guard = self
                .svc
                .internal_udp_ports
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = ports;
        }
        self.svc
            .has_internal_udp
            .store(has_internal, Ordering::Release);
        if has_internal || self.svc.has_services.load(Ordering::Acquire) {
            self.activate_dynamic_tx_pumps();
        } else if self.ns.is_none() {
            self.deactivate_dynamic_tx_pump();
        }
    }

    #[cfg(test)]
    pub(crate) fn is_direct_tx_fast_path(&self) -> bool {
        self.ns.is_none() && !self.tx_mode_tx.borrow().0
    }

    #[cfg(test)]
    pub(crate) fn live_pump_count_for_test(&self) -> usize {
        self.pumps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|h| !h.is_finished())
            .count()
    }

    /// Snapshot of currently installed dynamic Service VIP intercept rules.
    pub fn service_rules_snapshot(&self) -> ServiceInterceptTable {
        self.svc
            .service_rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(&k, v)| (k, (**v).clone()))
            .collect()
    }

    /// Take the receiver for accepted Service VIP TCP streams (callable once,
    /// typically by `overlay_service_proxy`).
    pub async fn take_service_tcp_rx(&self) -> Option<mpsc::Receiver<ServiceTcpAccept>> {
        self.service_tcp_rx.lock().await.take()
    }

    /// Forward a non-internal Service VIP UDP packet into the built-in UDP NAT
    /// mux when `overlay/runtime.rs` owns `take_service_udp_rx()` without an
    /// external `ServiceProxySink`.
    pub(crate) fn enqueue_builtin_service_udp(&self, pkt: ServiceUdpPacket) {
        self.svc.udp_mux.enqueue(pkt);
    }

    /// Take the receiver for authenticated Service VIP UDP packets to be
    /// handled externally (disabling built-in automatic UDP mux dispatch).
    pub async fn take_service_udp_rx(&self) -> Option<mpsc::Receiver<ServiceUdpPacket>> {
        let rx = self.service_udp_rx.lock().await.take();
        if rx.is_some() {
            self.svc.use_external_udp.store(true, Ordering::Release);
        }
        rx
    }

    /// Service egress queue (routes replies to `self_ip` back up `inner`, and
    /// remote client replies into `WgDevice` via `SplitTun::read_packet`).
    pub fn raw_out_tx(&self) -> mpsc::Sender<Vec<u8>> {
        self.svc_egress_tx.clone()
    }

    /// Accept connections to the intercepted port. Each yielded stream is an
    /// ordinary `AsyncRead + AsyncWrite` whose peer address is the overlay
    /// address of the calling node — which is the caller's *authenticated*
    /// identity, since nothing reaches this stack without clearing WireGuard.
    pub async fn listen(&self) -> std::io::Result<NsListener> {
        let Some(ns) = &self.ns else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "split-tun: static SSH netstack is not active",
            ));
        };
        self.ports
            .first()
            .copied()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "split-tun: no static intercepted port",
                )
            })?;
        ns.handle.listen(self.ports[0]).await
    }

    /// Accept connections to `port`, one of the intercepted ports. Any other
    /// port is refused: nothing would ever reach a listener on it.
    pub async fn listen_on(&self, port: u16) -> std::io::Result<NsListener> {
        let Some(ns) = &self.ns else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "split-tun: static SSH netstack is not active",
            ));
        };
        if !self.ports.contains(&port) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("split-tun: port {port} is not intercepted"),
            ));
        }
        ns.handle.listen(port).await
    }

    /// The netstack handle, for callers that need to originate as well as
    /// accept (the SSH client's loopback path in a later slice).
    pub fn netstack(&self) -> NetstackHandle {
        self.ns
            .as_ref()
            .expect("split-tun: static SSH netstack not started")
            .handle
            .clone()
    }

    /// Count of packets diverted into the in-process stack. Surfaced in
    /// diagnostics so "is the intercept live?" is answerable without a capture.
    pub fn intercepted(&self) -> u64 {
        self.svc.intercepted.load(Ordering::Relaxed)
    }

    /// Count of intercepted Service VIP TCP packets.
    pub fn service_tcp_intercepted(&self) -> u64 {
        self.svc.service_tcp_intercepted.load(Ordering::Relaxed)
    }

    /// Count of intercepted Service VIP UDP packets.
    pub fn service_udp_intercepted(&self) -> u64 {
        self.svc.service_udp_intercepted.load(Ordering::Relaxed)
    }

    /// Count of fail-closed drops caused by source IPs absent from
    /// `ServiceInterceptRule::allowed_source_ips` (e.g. `temporary` guests).
    pub fn unauthorized_drops(&self) -> u64 {
        self.svc.unauthorized_drops.load(Ordering::Relaxed)
    }

    /// Active UDP NAT session count inside the built-in UDP mux.
    pub async fn udp_session_count(&self) -> usize {
        self.svc.udp_mux.session_count().await
    }

    async fn acquire_direct_inner_read_lock<'a>(
        &'a self,
        out_rx: &mut mpsc::Receiver<Vec<u8>>,
        mode_rx: &mut watch::Receiver<(bool, u64)>,
        dead_rx: &mut watch::Receiver<bool>,
        observed_gen: u64,
        listen_out: bool,
    ) -> DirectLockAcquire<'a> {
        if let Ok(guard) = self.inner_read_lock.try_lock() {
            return DirectLockAcquire::Acquired(guard);
        }
        tokio::select! {
            biased;
            _ = mode_rx.wait_for(|&(active, generation)| active || generation != observed_gen) => {
                DirectLockAcquire::ModeChanged
            }
            maybe = out_rx.recv(), if listen_out => DirectLockAcquire::Out(maybe),
            _ = dead_rx.wait_for(|&dead| dead) => DirectLockAcquire::Dead,
            guard = self.inner_read_lock.lock() => DirectLockAcquire::Acquired(guard),
        }
    }

    fn drain_out_rx_batch(
        out_rx: &mut mpsc::Receiver<Vec<u8>>,
        first: Vec<u8>,
        out: &mut Vec<Vec<u8>>,
    ) {
        out.push(first);
        // Drain any immediately ready queued packets into the same batch so
        // `WgDevice::send_ip_batch` can GSO-coalesce the run in one lock.
        for _ in 0..63 {
            match out_rx.try_recv() {
                Ok(pkt) => out.push(pkt),
                Err(_) => break,
            }
        }
    }
}

impl Drop for SplitTun {
    fn drop(&mut self) {
        if let Ok(pumps) = self.pumps.lock() {
            for p in pumps.iter() {
                p.abort();
            }
        }
    }
}

struct ParsedServicePacket<'a> {
    is_v6: bool,
    src_v4: Ipv4Addr,
    dst_v4: Ipv4Addr,
    proto: ServiceProto,
    src_port: u16,
    dst_port: u16,
    l4_payload: &'a [u8],
}

/// Bounds-checked parser for unfragmented IPv4 or derived-ULA IPv6 TCP/UDP
/// packets targeting an exposed Service VIP.
fn parse_service_l4(pkt: &[u8]) -> Option<ParsedServicePacket<'_>> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            let pkt_end = if total_len == 0 {
                pkt.len()
            } else {
                total_len.min(pkt.len())
            };
            if pkt_end < ihl {
                return None;
            }
            let frag_offset = u16::from_be_bytes([pkt[6] & 0x1f, pkt[7]]);
            let more_frags = (pkt[6] & 0x20) != 0;
            let proto = match pkt[9] {
                IPPROTO_TCP => {
                    if frag_offset != 0 {
                        return None;
                    }
                    ServiceProto::Tcp
                }
                IPPROTO_UDP => {
                    if frag_offset != 0 || more_frags {
                        return None;
                    }
                    ServiceProto::Udp
                }
                _ => return None,
            };
            let src_v4 = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_v4 = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            parse_l4_slice(false, src_v4, dst_v4, proto, &pkt[ihl..pkt_end])
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let pkt_end = (40 + payload_len).min(pkt.len());
            let proto = match pkt[6] {
                IPPROTO_TCP => ServiceProto::Tcp,
                IPPROTO_UDP => ServiceProto::Udp,
                _ => return None,
            };
            let src_octets: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_octets: [u8; 16] = pkt[24..40].try_into().ok()?;
            let src_v4 = embedded_v4_of_overlay_v6(Ipv6Addr::from(src_octets))?;
            let dst_v4 = embedded_v4_of_overlay_v6(Ipv6Addr::from(dst_octets))?;
            parse_l4_slice(true, src_v4, dst_v4, proto, &pkt[40..pkt_end])
        }
        _ => None,
    }
}

fn parse_l4_slice(
    is_v6: bool,
    src_v4: Ipv4Addr,
    dst_v4: Ipv4Addr,
    proto: ServiceProto,
    l4: &[u8],
) -> Option<ParsedServicePacket<'_>> {
    match proto {
        ServiceProto::Tcp => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            Some(ParsedServicePacket {
                is_v6,
                src_v4,
                dst_v4,
                proto,
                src_port,
                dst_port,
                l4_payload: &[],
            })
        }
        ServiceProto::Udp => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if udp_len < 8 || l4.len() < udp_len {
                return None;
            }
            Some(ParsedServicePacket {
                is_v6,
                src_v4,
                dst_v4,
                proto,
                src_port,
                dst_port,
                l4_payload: &l4[8..udp_len],
            })
        }
    }
}

/// Encapsulate a Service VIP UDP backend reply into a valid IPv4/UDP (or
/// derived-ULA IPv6/UDP) packet with RFC IPv4 header + UDP pseudo-header
/// checksums suitable for direct injection into `WgDevice`.
pub fn encode_udp_reply_packet(
    vip_v4: Ipv4Addr,
    listen_port: u16,
    client_v4: Ipv4Addr,
    client_port: u16,
    is_v6: bool,
    payload: &[u8],
) -> Vec<u8> {
    let checksum_caps = ChecksumCapabilities::default();
    let udp_repr = UdpRepr {
        src_port: listen_port,
        dst_port: client_port,
    };
    let udp_len = udp_repr.header_len() + payload.len();

    if !is_v6 {
        let ip_repr = Ipv4Repr {
            src_addr: vip_v4,
            dst_addr: client_v4,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let ip_hdr_len = ip_repr.buffer_len();
        let mut buf = vec![0u8; ip_hdr_len + udp_len];
        {
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf[..ip_hdr_len + udp_len]);
            ip_repr.emit(&mut ip_pkt, &checksum_caps);
        }
        let mut udp_pkt = UdpPacket::new_unchecked(&mut buf[ip_hdr_len..]);
        udp_repr.emit(
            &mut udp_pkt,
            &IpAddress::Ipv4(vip_v4),
            &IpAddress::Ipv4(client_v4),
            payload.len(),
            |dst| dst.copy_from_slice(payload),
            &checksum_caps,
        );
        buf
    } else {
        let src_v6 = derive_overlay_v6(vip_v4);
        let dst_v6 = derive_overlay_v6(client_v4);
        let ip_repr = Ipv6Repr {
            src_addr: src_v6,
            dst_addr: dst_v6,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let ip_hdr_len = ip_repr.buffer_len();
        let mut buf = vec![0u8; ip_hdr_len + udp_len];
        {
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf[..ip_hdr_len + udp_len]);
            ip_repr.emit(&mut ip_pkt);
        }
        let mut udp_pkt = UdpPacket::new_unchecked(&mut buf[ip_hdr_len..]);
        udp_repr.emit(
            &mut udp_pkt,
            &IpAddress::Ipv6(src_v6),
            &IpAddress::Ipv6(dst_v6),
            payload.len(),
            |dst| dst.copy_from_slice(payload),
            &checksum_caps,
        );
        buf
    }
}

/// Internal zero-clone UDP packet envelope carrying `Arc<ServiceInterceptRule>`.
struct SharedServiceUdpPacket {
    rule: Arc<ServiceInterceptRule>,
    vip_v4: Ipv4Addr,
    listen_port: u16,
    src_v4: Ipv4Addr,
    src_port: u16,
    is_v6: bool,
    payload: Vec<u8>,
}

enum UdpMuxMsg {
    SharedPacket(SharedServiceUdpPacket),
    SyncSharedRules(SharedServiceRuleMap),
}

struct UdpSessionEntry {
    target: ServiceTargetWire,
    tx: mpsc::Sender<Vec<u8>>,
    last_active_ms: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

/// Bounded per-client UDP NAT session mux mapping
/// `(src_v4, src_port, dst_vip, listen_port, is_v6)` to an outbound host
/// `UdpSocket` dialed to the local/LAN backend target.
pub struct ServiceUdpMux {
    msg_tx: mpsc::Sender<UdpMuxMsg>,
    sessions: Arc<Mutex<HashMap<ServiceUdpSessionKey, UdpSessionEntry>>>,
    dropped_sessions: Arc<AtomicU64>,
    _worker: AbortOnDrop,
}

impl ServiceUdpMux {
    /// Start a bounded UDP NAT mux with its own non-blocking dispatcher task.
    pub fn new(
        out_tx: mpsc::Sender<Vec<u8>>,
        max_sessions: usize,
        idle_timeout: Duration,
    ) -> Arc<Self> {
        let (msg_tx, mut msg_rx) = mpsc::channel(SVC_UDP_QUEUE);
        let sessions: Arc<Mutex<HashMap<ServiceUdpSessionKey, UdpSessionEntry>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let dropped_sessions = Arc::new(AtomicU64::new(0));
        let sessions_w = sessions.clone();
        let drops_w = dropped_sessions.clone();
        let start = Instant::now();

        let worker = tokio::spawn(async move {
            let mut prune_tick = tokio::time::interval(Duration::from_secs(5));
            prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut has_sessions = false;
            loop {
                tokio::select! {
                    msg = msg_rx.recv() => {
                        let Some(msg) = msg else { break; };
                        match msg {
                            UdpMuxMsg::SharedPacket(pkt) => {
                                Self::handle_packet_inner(
                                    &sessions_w,
                                    &out_tx,
                                    &drops_w,
                                    max_sessions,
                                    idle_timeout,
                                    start,
                                    pkt,
                                ).await;
                                has_sessions = !sessions_w.lock().await.is_empty();
                                if has_sessions {
                                    prune_tick.reset();
                                }
                            }
                            UdpMuxMsg::SyncSharedRules(rules) => {
                                Self::apply_sync_shared_rules(&sessions_w, &rules).await;
                                has_sessions = !sessions_w.lock().await.is_empty();
                            }
                        }
                    }
                    _ = prune_tick.tick(), if has_sessions => {
                        Self::prune_idle(&sessions_w, idle_timeout, start).await;
                        has_sessions = !sessions_w.lock().await.is_empty();
                    }
                }
            }
            let mut guard = sessions_w.lock().await;
            for (_, entry) in guard.drain() {
                entry.task.abort();
            }
        });

        Arc::new(Self {
            msg_tx,
            sessions,
            dropped_sessions,
            _worker: AbortOnDrop(worker),
        })
    }

    fn now_ms(start: Instant) -> u64 {
        start.elapsed().as_millis().max(1) as u64
    }

    fn to_shared_packet(pkt: ServiceUdpPacket) -> SharedServiceUdpPacket {
        SharedServiceUdpPacket {
            rule: Arc::new(pkt.rule),
            vip_v4: pkt.vip_v4,
            listen_port: pkt.listen_port,
            src_v4: pkt.src_v4,
            src_port: pkt.src_port,
            is_v6: pkt.is_v6,
            payload: pkt.payload,
        }
    }

    fn enqueue_shared(&self, pkt: SharedServiceUdpPacket) {
        if self.msg_tx.try_send(UdpMuxMsg::SharedPacket(pkt)).is_err() {
            self.dropped_sessions.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Non-blocking enqueue from `SplitTun::write_packet` (never stalls TUN I/O).
    pub fn enqueue(&self, pkt: ServiceUdpPacket) {
        self.enqueue_shared(Self::to_shared_packet(pkt));
    }

    /// Direct async dispatch for callers/tests driving UDP packets directly.
    pub async fn dispatch(&self, pkt: ServiceUdpPacket) {
        let _ = self
            .msg_tx
            .send(UdpMuxMsg::SharedPacket(Self::to_shared_packet(pkt)))
            .await;
    }

    fn sync_shared_rules_blocking(&self, rules: SharedServiceRuleMap) {
        if self
            .msg_tx
            .try_send(UdpMuxMsg::SyncSharedRules(rules.clone()))
            .is_err()
        {
            let sessions = self.sessions.clone();
            tokio::spawn(async move {
                Self::apply_sync_shared_rules(&sessions, &rules).await;
            });
        }
    }

    /// Synchronously schedule rule pruning (safe inside non-async `set_service_rules`).
    pub fn sync_rules_blocking(&self, rules: ServiceInterceptTable) {
        let shared: SharedServiceRuleMap = rules
            .into_iter()
            .map(|(k, v)| (k, Arc::new(v)))
            .collect();
        self.sync_shared_rules_blocking(shared);
    }

    /// Immediately cancel UDP NAT sessions whose service, target, or source IP
    /// was removed or revoked.
    pub async fn sync_rules(&self, rules: &ServiceInterceptTable) {
        Self::apply_sync_rules(&self.sessions, rules).await;
    }

    pub async fn session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }

    pub fn dropped_sessions(&self) -> u64 {
        self.dropped_sessions.load(Ordering::Relaxed)
    }

    async fn prune_idle(
        sessions: &Arc<Mutex<HashMap<ServiceUdpSessionKey, UdpSessionEntry>>>,
        idle_timeout: Duration,
        start: Instant,
    ) {
        let now = Self::now_ms(start);
        let max_idle_ms = idle_timeout.as_millis() as u64;
        let mut guard = sessions.lock().await;
        guard.retain(|_, entry| {
            let expired = entry.task.is_finished()
                || now.saturating_sub(entry.last_active_ms.load(Ordering::Relaxed)) >= max_idle_ms;
            if expired {
                entry.task.abort();
            }
            !expired
        });
    }

    async fn apply_sync_shared_rules(
        sessions: &Arc<Mutex<HashMap<ServiceUdpSessionKey, UdpSessionEntry>>>,
        rules: &SharedServiceRuleMap,
    ) {
        let mut guard = sessions.lock().await;
        guard.retain(|skey, entry| {
            let key = ServiceInterceptKey {
                vip_v4: skey.dst_vip,
                proto: ServiceProto::Udp,
                listen_port: skey.listen_port,
            };
            let allowed = rules.get(&key).is_some_and(|rule| {
                rule.allowed_source_ips.contains(&skey.src_v4) && rule.target == entry.target
            });
            if !allowed {
                entry.task.abort();
            }
            allowed
        });
    }

    async fn apply_sync_rules(
        sessions: &Arc<Mutex<HashMap<ServiceUdpSessionKey, UdpSessionEntry>>>,
        rules: &ServiceInterceptTable,
    ) {
        let mut guard = sessions.lock().await;
        guard.retain(|skey, entry| {
            let key = ServiceInterceptKey {
                vip_v4: skey.dst_vip,
                proto: ServiceProto::Udp,
                listen_port: skey.listen_port,
            };
            let allowed = rules.get(&key).is_some_and(|rule| {
                rule.allowed_source_ips.contains(&skey.src_v4) && rule.target == entry.target
            });
            if !allowed {
                entry.task.abort();
            }
            allowed
        });
    }

    async fn handle_packet_inner(
        sessions: &Arc<Mutex<HashMap<ServiceUdpSessionKey, UdpSessionEntry>>>,
        out_tx: &mpsc::Sender<Vec<u8>>,
        dropped: &Arc<AtomicU64>,
        max_sessions: usize,
        idle_timeout: Duration,
        start: Instant,
        pkt: SharedServiceUdpPacket,
    ) {
        let key = ServiceUdpSessionKey {
            src_v4: pkt.src_v4,
            src_port: pkt.src_port,
            dst_vip: pkt.vip_v4,
            listen_port: pkt.listen_port,
            is_v6: pkt.is_v6,
        };
        let now = Self::now_ms(start);

        let existing_tx = {
            let mut guard = sessions.lock().await;
            if let Some(entry) = guard.get(&key) {
                if !entry.task.is_finished() && entry.target == pkt.rule.target {
                    entry.last_active_ms.store(now, Ordering::Relaxed);
                    Some(entry.tx.clone())
                } else {
                    if let Some(old) = guard.remove(&key) {
                        old.task.abort();
                    }
                    None
                }
            } else {
                None
            }
        };

        if let Some(tx) = existing_tx {
            if tx.try_send(pkt.payload).is_err() {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }

        if matches!(pkt.rule.target, ServiceTargetWire::UnixSocket { .. }) {
            warn!(
                service = %pkt.rule.name,
                vip = %pkt.vip_v4,
                port = pkt.listen_port,
                "service-udp-mux: rejecting UDP packet for unix_socket target (unsupported)"
            );
            dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }

        // Prune dead/expired entries, then evict oldest-idle if at `max_sessions`.
        let max_idle_ms = idle_timeout.as_millis() as u64;
        {
            let mut guard = sessions.lock().await;
            guard.retain(|_, entry| {
                let expired = entry.task.is_finished()
                    || now.saturating_sub(entry.last_active_ms.load(Ordering::Relaxed))
                        >= max_idle_ms;
                if expired {
                    entry.task.abort();
                }
                !expired
            });
            while guard.len() >= max_sessions {
                let oldest_key = guard
                    .iter()
                    .min_by_key(|(_, e)| e.last_active_ms.load(Ordering::Relaxed))
                    .map(|(k, _)| *k);
                let Some(evict_key) = oldest_key else { break };
                if let Some(evicted) = guard.remove(&evict_key) {
                    evicted.task.abort();
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let (to_backend_tx, mut to_backend_rx) = mpsc::channel::<Vec<u8>>(64);
        let _ = to_backend_tx.try_send(pkt.payload);
        let last_active_ms = Arc::new(AtomicU64::new(now));
        let last_task = last_active_ms.clone();
        let sessions_ref = sessions.clone();
        let out_tx_c = out_tx.clone();
        let target = pkt.rule.target.clone();
        let target_c = target.clone();
        let svc_name = pkt.rule.name.clone();

        let task = tokio::spawn(async move {
            let sock = match dial_udp_target(&target_c).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(service = %svc_name, %e, "service-udp-mux: failed to dial UDP target");
                    let mut guard = sessions_ref.lock().await;
                    if guard.get(&key).is_some_and(|e| Arc::ptr_eq(&e.last_active_ms, &last_task)) {
                        guard.remove(&key);
                    }
                    return;
                }
            };

            let mut recv_buf = vec![0u8; 65535];
            let idle_sleep = tokio::time::sleep(idle_timeout);
            tokio::pin!(idle_sleep);

            loop {
                tokio::select! {
                    maybe_dgram = to_backend_rx.recv() => {
                        let Some(dgram) = maybe_dgram else { break; };
                        last_task.store(Self::now_ms(start), Ordering::Relaxed);
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        if let Err(e) = sock.send(&dgram).await {
                            debug!(service = %svc_name, %e, "service-udp-mux: backend send failed");
                            break;
                        }
                    }
                    recv_res = sock.recv(&mut recv_buf) => {
                        match recv_res {
                            Ok(n) => {
                                last_task.store(Self::now_ms(start), Ordering::Relaxed);
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                                let reply_pkt = encode_udp_reply_packet(
                                    key.dst_vip,
                                    key.listen_port,
                                    key.src_v4,
                                    key.src_port,
                                    key.is_v6,
                                    &recv_buf[..n],
                                );
                                if out_tx_c.send(reply_pkt).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                debug!(service = %svc_name, %e, "service-udp-mux: backend recv failed");
                                break;
                            }
                        }
                    }
                    _ = &mut idle_sleep => {
                        break;
                    }
                }
            }

            let mut guard = sessions_ref.lock().await;
            if guard
                .get(&key)
                .is_some_and(|e| Arc::ptr_eq(&e.last_active_ms, &last_task))
            {
                guard.remove(&key);
            }
        });

        sessions.lock().await.insert(
            key,
            UdpSessionEntry {
                target,
                tx: to_backend_tx,
                last_active_ms,
                task,
            },
        );
    }
}

/// Resolve a `ServiceTargetWire::Loopback` `bind_ip` (defaulting to `127.0.0.1`)
/// and `port` into a validated loopback [`SocketAddr`].
pub fn resolve_loopback_addr(bind_ip: Option<&str>, port: u16) -> io::Result<SocketAddr> {
    let raw = bind_ip.unwrap_or("127.0.0.1").trim();
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let ip: IpAddr = trimmed.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid loopback bind_ip {raw:?}: {e}"),
        )
    })?;
    if !ip.is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("non-loopback bind_ip {ip} rejected for loopback target"),
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

async fn dial_udp_target(target: &ServiceTargetWire) -> io::Result<UdpSocket> {
    match target {
        ServiceTargetWire::Loopback { port, bind_ip } => {
            let addr = resolve_loopback_addr(bind_ip.as_deref(), *port)?;
            let bind_addr: SocketAddr = if addr.is_ipv4() {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            };
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.connect(addr).await?;
            Ok(sock)
        }
        ServiceTargetWire::Lan { host, port } => {
            let addr = tokio::net::lookup_host((host.as_str(), *port))
                .await?
                .next()
                .ok_or_else(|| io::Error::other(format!("no resolved address for {host}:{port}")))?;
            let bind_addr: SocketAddr = if addr.is_ipv4() {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            };
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.connect(addr).await?;
            Ok(sock)
        }
        ServiceTargetWire::UnixSocket { .. } => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unix_socket target is not valid for UDP",
        )),
    }
}

/// An accepted Service VIP TCP stream with both `local_addr()` (the Service VIP
/// + listen port) and `peer_addr()` (the authenticated client overlay IP).
pub struct ServiceTcpStream {
    from_stack: mpsc::Receiver<Vec<u8>>,
    read_rem: Vec<u8>,
    read_off: usize,
    to_stack: Option<mpsc::Sender<Vec<u8>>>,
    write_waker: Arc<AtomicWaker>,
    wake: Arc<Notify>,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
}

impl ServiceTcpStream {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

impl Drop for ServiceTcpStream {
    fn drop(&mut self) {
        self.from_stack.close();
        self.to_stack = None;
        self.wake.notify_one();
    }
}

impl AsyncRead for ServiceTcpStream {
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
            this.wake.notify_one();
            return Poll::Ready(Ok(()));
        }
        match this.from_stack.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                this.read_rem = chunk;
                this.read_off = n;
                this.wake.notify_one();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ServiceTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(tx) = this.to_stack.as_ref() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        let n = buf.len().min(SVC_CHUNK);
        match tx.try_reserve() {
            Ok(permit) => {
                permit.send(buf[..n].to_vec());
                this.wake.notify_one();
                Poll::Ready(Ok(n))
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                this.write_waker.register(cx.waker());
                match tx.try_reserve() {
                    Ok(permit) => {
                        permit.send(buf[..n].to_vec());
                        this.wake.notify_one();
                        Poll::Ready(Ok(n))
                    }
                    Err(mpsc::error::TrySendError::Full(())) => Poll::Pending,
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
                    }
                }
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.to_stack = None;
        this.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

struct ServiceDevice {
    rx: VecDeque<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    out_backpressured: Arc<AtomicBool>,
    mtu: usize,
}

impl ServiceDevice {
    fn try_reserve_tx(&self) -> Option<mpsc::Permit<'_, Vec<u8>>> {
        match self.out_tx.try_reserve() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Full(())) => {
                self.out_backpressured.store(true, Ordering::SeqCst);
                self.out_tx.try_reserve().ok()
            }
            Err(mpsc::error::TrySendError::Closed(())) => None,
        }
    }

    fn is_tx_full(&self) -> bool {
        self.out_tx.capacity() == 0
    }
}

struct SvcRxToken(Vec<u8>);
struct SvcTxToken<'a>(mpsc::Permit<'a, Vec<u8>>);

impl RxToken for SvcRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for SvcTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.send(buf);
        r
    }
}

impl Device for ServiceDevice {
    type RxToken<'a> = SvcRxToken;
    type TxToken<'a> = SvcTxToken<'a>;

    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx.is_empty() {
            return None;
        }
        match self.out_tx.try_reserve() {
            Ok(permit) => {
                let pkt = self.rx.pop_front()?;
                Some((SvcRxToken(pkt), SvcTxToken(permit)))
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                self.out_backpressured.store(true, Ordering::SeqCst);
                let permit = self.out_tx.try_reserve().ok()?;
                let pkt = self.rx.pop_front()?;
                Some((SvcRxToken(pkt), SvcTxToken(permit)))
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                let _ = self.rx.pop_front();
                None
            }
        }
    }

    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        self.try_reserve_tx().map(SvcTxToken)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

struct PendingSvcListen {
    port: u16,
    syn_seen_at: Option<Instant>,
}

struct SvcConnState {
    vip_v4: Ipv4Addr,
    listen_port: u16,
    src_v4: Ipv4Addr,
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    from_app: mpsc::Receiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    pending_off: usize,
    write_waker: Arc<AtomicWaker>,
    app_write_closed: bool,
    peer_eof: bool,
    fin_sent: bool,
    app_drop_linger_since: Option<Instant>,
    revoked: bool,
}

/// Dedicated userspace TCP stack configured with `Interface::set_any_ip(true)`
/// so 100+ Service VIPs terminate cleanly inside `SplitTun` without OS binds
/// or hitting `IFACE_MAX_ADDR_COUNT`.
struct ServiceNetstack {
    id: u64,
    in_tx: mpsc::Sender<Vec<u8>>,
    in_drops: AtomicU64,
    ctl_tx: watch::Sender<(u64, HashSet<u16>)>,
    ctl_gen: AtomicU64,
    wake: Arc<Notify>,
    alive: Arc<AtomicBool>,
    #[cfg(test)]
    poll_ticks: Arc<AtomicU64>,
    #[cfg(test)]
    total_tcp_buf_bytes: Arc<AtomicU64>,
    _poll: AbortOnDrop,
}

impl ServiceNetstack {
    fn start(
        self_ip: Ipv4Addr,
        prefix: u8,
        mtu: u16,
        split_out_tx: mpsc::Sender<Vec<u8>>,
        service_rules: Arc<RwLock<SharedServiceRuleMap>>,
        accept_tx: mpsc::Sender<ServiceTcpAccept>,
        owner_slot: Arc<std::sync::Mutex<Option<Arc<ServiceNetstack>>>>,
    ) -> (Arc<Self>, JoinHandle<()>) {
        let constrained = crate::env::is_constrained_memory_host();
        let pkt_cap = if constrained {
            SVC_PKT_QUEUE_CAP_CONSTRAINED
        } else {
            SVC_PKT_QUEUE_CAP
        };
        let tcp_rx_buf = if constrained {
            SVC_TCP_CONSTRAINED_BUF
        } else {
            SVC_TCP_RX_BUF
        };
        let tcp_tx_buf = if constrained {
            SVC_TCP_CONSTRAINED_BUF
        } else {
            SVC_TCP_TX_BUF
        };
        let max_total_tcp_buf_bytes = if constrained {
            SVC_MAX_TOTAL_TCP_BUF_CONSTRAINED
        } else {
            SVC_MAX_TOTAL_TCP_BUF
        };

        let id = NEXT_SVC_NS_ID.fetch_add(1, Ordering::Relaxed);
        let (dev_out_tx, mut dev_out_rx) = mpsc::channel(pkt_cap);
        let (in_tx, in_rx) = mpsc::channel(pkt_cap);
        let (ctl_tx, ctl_rx) = watch::channel((0u64, HashSet::new()));
        let wake = Arc::new(Notify::new());
        let out_backpressured = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(true));
        #[cfg(test)]
        let poll_ticks = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let total_tcp_buf_bytes = Arc::new(AtomicU64::new(0));

        let pump_wake = wake.clone();
        let pump_bp = out_backpressured.clone();
        let pump = tokio::spawn(async move {
            while let Some(pkt) = dev_out_rx.recv().await {
                if pump_bp.swap(false, Ordering::SeqCst) {
                    pump_wake.notify_one();
                }
                if split_out_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });

        let mut device = ServiceDevice {
            rx: VecDeque::new(),
            out_tx: dev_out_tx,
            out_backpressured,
            mtu: mtu as usize,
        };
        let base = Instant::now();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(
            config,
            &mut device,
            SmolInstant::from_micros(base.elapsed().as_micros() as i64),
        );
        iface.set_any_ip(true);
        let self_v6 = derive_overlay_v6(self_ip);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::from(self_ip), prefix));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(self_v6),
                OVERLAY_V6_ONLINK_PREFIX,
            ));
        });

        let poll_loop = ServicePollLoop {
            id,
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            in_rx,
            ctl_rx,
            wake: wake.clone(),
            alive: alive.clone(),
            owner_slot,
            service_rules,
            accept_tx,
            rx_cap: pkt_cap,
            tcp_rx_buf,
            tcp_tx_buf,
            max_total_tcp_buf_bytes,
            socket_buf_bytes: HashMap::new(),
            total_tcp_buf_bytes: 0,
            #[cfg(test)]
            poll_ticks: poll_ticks.clone(),
            #[cfg(test)]
            total_tcp_buf_gauge: total_tcp_buf_bytes.clone(),
            seen_sync: false,
            desired_ports: HashSet::new(),
            pending_listen: HashMap::new(),
            conns: HashMap::new(),
            conn_handles: Vec::new(),
            base,
        };
        let poll_handle = tokio::spawn(poll_loop.run());

        (
            Arc::new(Self {
                id,
                in_tx,
                in_drops: AtomicU64::new(0),
                ctl_tx,
                ctl_gen: AtomicU64::new(0),
                wake,
                alive,
                #[cfg(test)]
                poll_ticks,
                #[cfg(test)]
                total_tcp_buf_bytes,
                _poll: AbortOnDrop(poll_handle),
            }),
            pump,
        )
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn feed_packet(&self, pkt: &[u8]) {
        match self.in_tx.try_reserve() {
            Ok(permit) => {
                permit.send(pkt.to_vec());
                self.wake.notify_one();
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                self.in_drops.fetch_add(1, Ordering::Relaxed);
                self.wake.notify_one();
            }
            Err(mpsc::error::TrySendError::Closed(())) => {}
        }
    }

    fn sync_ports_and_rules(&self, ports: HashSet<u16>) {
        let seq = self.ctl_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.ctl_tx.send_replace((seq, ports));
        self.wake.notify_one();
    }
}

struct ServicePollLoop {
    id: u64,
    iface: Interface,
    sockets: SocketSet<'static>,
    device: ServiceDevice,
    in_rx: mpsc::Receiver<Vec<u8>>,
    ctl_rx: watch::Receiver<(u64, HashSet<u16>)>,
    wake: Arc<Notify>,
    alive: Arc<AtomicBool>,
    owner_slot: Arc<std::sync::Mutex<Option<Arc<ServiceNetstack>>>>,
    service_rules: Arc<RwLock<SharedServiceRuleMap>>,
    accept_tx: mpsc::Sender<ServiceTcpAccept>,
    rx_cap: usize,
    tcp_rx_buf: usize,
    tcp_tx_buf: usize,
    max_total_tcp_buf_bytes: usize,
    socket_buf_bytes: HashMap<SocketHandle, usize>,
    total_tcp_buf_bytes: usize,
    #[cfg(test)]
    poll_ticks: Arc<AtomicU64>,
    #[cfg(test)]
    total_tcp_buf_gauge: Arc<AtomicU64>,
    seen_sync: bool,
    desired_ports: HashSet<u16>,
    pending_listen: HashMap<SocketHandle, PendingSvcListen>,
    conns: HashMap<SocketHandle, SvcConnState>,
    conn_handles: Vec<SocketHandle>,
    base: Instant,
}

fn ip_to_overlay_v4(addr: IpAddr) -> Option<Ipv4Addr> {
    match addr {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => embedded_v4_of_overlay_v6(v6),
    }
}

fn ep_to_sockaddr(ep: IpEndpoint) -> SocketAddr {
    match ep.addr {
        IpAddress::Ipv4(v4) => SocketAddr::from((v4, ep.port)),
        IpAddress::Ipv6(v6) => SocketAddr::from((v6, ep.port)),
    }
}

impl ServicePollLoop {
    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.base.elapsed().as_micros() as i64)
    }

    fn new_tcp_socket_sized(rx: usize, tx: usize) -> tcp::Socket<'static> {
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; rx]),
            tcp::SocketBuffer::new(vec![0u8; tx]),
        );
        super::netstack::TcpSocketPolicy::from_env().apply(&mut sock);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        // Strictly above RELAY_RX_STALE_DEADLINE (90 s) so service TCP streams
        // ride out relay failover without prematurely aborting at 60 s.
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
        sock
    }

    fn plan_tcp_socket_bufs(&self) -> Option<(usize, usize)> {
        let remaining = self
            .max_total_tcp_buf_bytes
            .saturating_sub(self.total_tcp_buf_bytes);
        if remaining < 2 * SVC_TCP_BUF_MIN {
            return None;
        }
        let target_cap = if self.total_tcp_buf_bytes >= self.max_total_tcp_buf_bytes / 2 {
            (remaining / 2).max(2 * SVC_TCP_BUF_MIN).min(remaining)
        } else {
            remaining
        };
        let mut rx = self.tcp_rx_buf.max(SVC_TCP_BUF_MIN);
        let mut tx = self.tcp_tx_buf.max(SVC_TCP_BUF_MIN);
        while rx.saturating_add(tx) > target_cap && (rx > SVC_TCP_BUF_MIN || tx > SVC_TCP_BUF_MIN) {
            rx = (rx / 2).max(SVC_TCP_BUF_MIN);
            tx = (tx / 2).max(SVC_TCP_BUF_MIN);
        }
        if rx.saturating_add(tx) > remaining {
            let half = (remaining / 2).max(SVC_TCP_BUF_MIN);
            rx = half;
            tx = remaining.saturating_sub(half).max(SVC_TCP_BUF_MIN);
            if rx.saturating_add(tx) > remaining {
                return None;
            }
        }
        Some((rx, tx))
    }

    fn track_socket(&mut self, h: SocketHandle, bytes: usize) {
        self.socket_buf_bytes.insert(h, bytes);
        self.total_tcp_buf_bytes = self.total_tcp_buf_bytes.saturating_add(bytes);
        #[cfg(test)]
        self.total_tcp_buf_gauge
            .store(self.total_tcp_buf_bytes as u64, Ordering::Release);
    }

    fn remove_socket(&mut self, h: SocketHandle) {
        if let Some(bytes) = self.socket_buf_bytes.remove(&h) {
            self.total_tcp_buf_bytes = self.total_tcp_buf_bytes.saturating_sub(bytes);
            #[cfg(test)]
            self.total_tcp_buf_gauge
                .store(self.total_tcp_buf_bytes as u64, Ordering::Release);
        }
        self.sockets.remove(h);
    }

    fn arm_listener(&mut self, port: u16) -> bool {
        let Some((rx, tx)) = self.plan_tcp_socket_bufs() else {
            debug!(
                %port,
                total_tcp_buf_bytes = self.total_tcp_buf_bytes,
                cap = self.max_total_tcp_buf_bytes,
                "split-tun: service TCP buffer cap reached; skipping extra listener"
            );
            return false;
        };
        let mut sock = Self::new_tcp_socket_sized(rx, tx);
        if sock
            .listen(IpListenEndpoint {
                addr: None,
                port,
            })
            .is_err()
        {
            return false;
        }
        let h = self.sockets.add(sock);
        self.track_socket(h, rx + tx);
        self.pending_listen
            .insert(h, PendingSvcListen { port, syn_seen_at: None });
        true
    }

    fn sync_ports_and_enforce_revocations(&mut self, ports: HashSet<u16>) {
        self.seen_sync = true;
        self.desired_ports = ports;
        // Abort idle `Listen` sockets for removed ports.
        let remove_listens: Vec<SocketHandle> = self
            .pending_listen
            .iter()
            .filter_map(|(&h, pl)| {
                let s = self.sockets.get::<tcp::Socket>(h);
                if !self.desired_ports.contains(&pl.port) && s.state() == tcp::State::Listen {
                    Some(h)
                } else {
                    None
                }
            })
            .collect();
        for h in remove_listens {
            self.pending_listen.remove(&h);
            self.sockets.get_mut::<tcp::Socket>(h).abort();
            self.remove_socket(h);
        }

        // Enforce immediate revocation on any established ServiceNetstack connection
        // whose service or allowed_source_ips entry disappeared.
        {
            let rules = self.service_rules.read().unwrap_or_else(|e| e.into_inner());
            for (&h, conn) in &mut self.conns {
                let key = ServiceInterceptKey {
                    vip_v4: conn.vip_v4,
                    proto: ServiceProto::Tcp,
                    listen_port: conn.listen_port,
                };
                let allowed = rules
                    .get(&key)
                    .is_some_and(|r| r.allowed_source_ips.contains(&conn.src_v4));
                if !allowed && !conn.revoked {
                    conn.revoked = true;
                    conn.to_app = None;
                    conn.pending = None;
                    self.sockets.get_mut::<tcp::Socket>(h).abort();
                }
            }
        }

        self.replenish_listeners();
    }

    fn replenish_listeners(&mut self) {
        if self.desired_ports.is_empty() {
            return;
        }
        let target_backlog = SVC_IDLE_LISTENER_BACKLOG;
        let mut idle_counts: HashMap<u16, usize> = HashMap::with_capacity(self.desired_ports.len());
        for (&h, pl) in &self.pending_listen {
            if self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen {
                *idle_counts.entry(pl.port).or_insert(0) += 1;
            }
        }
        let ports: Vec<u16> = self.desired_ports.iter().copied().collect();
        for port in ports {
            let idle_count = idle_counts.get(&port).copied().unwrap_or(0);
            for _ in idle_count..target_backlog {
                if !self.arm_listener(port) {
                    return;
                }
            }
        }
    }

    fn promote_listeners(&mut self) {
        let now = Instant::now();
        let mut stale = Vec::new();
        let mut ready = Vec::new();
        let mut closed = Vec::new();

        for (&h, pl) in &mut self.pending_listen {
            let s = self.sockets.get::<tcp::Socket>(h);
            match s.state() {
                tcp::State::Listen => {}
                tcp::State::SynReceived => {
                    let seen = *pl.syn_seen_at.get_or_insert(now);
                    if now.saturating_duration_since(seen) > SVC_HANDSHAKE_TIMEOUT {
                        stale.push(h);
                    }
                }
                tcp::State::Closed => closed.push(h),
                _ => ready.push(h),
            }
        }

        for h in stale {
            self.pending_listen.remove(&h);
            self.sockets.get_mut::<tcp::Socket>(h).abort();
            self.remove_socket(h);
        }
        for h in closed {
            self.pending_listen.remove(&h);
            self.remove_socket(h);
        }

        for h in ready {
            let Some(pl) = self.pending_listen.remove(&h) else {
                continue;
            };
            let (local_ep, remote_ep) = {
                let s = self.sockets.get::<tcp::Socket>(h);
                (s.local_endpoint(), s.remote_endpoint())
            };
            let (Some(local_ep), Some(remote_ep)) = (local_ep, remote_ep) else {
                self.sockets.get_mut::<tcp::Socket>(h).abort();
                self.remove_socket(h);
                continue;
            };
            let local_addr = ep_to_sockaddr(local_ep);
            let peer_addr = ep_to_sockaddr(remote_ep);
            let (Some(vip_v4), Some(src_v4)) = (
                ip_to_overlay_v4(local_addr.ip()),
                ip_to_overlay_v4(peer_addr.ip()),
            ) else {
                self.sockets.get_mut::<tcp::Socket>(h).abort();
                self.remove_socket(h);
                continue;
            };

            let rule_opt = {
                let rules = self.service_rules.read().unwrap_or_else(|e| e.into_inner());
                let key = ServiceInterceptKey {
                    vip_v4,
                    proto: ServiceProto::Tcp,
                    listen_port: local_addr.port(),
                };
                rules
                    .get(&key)
                    .filter(|r| r.allowed_source_ips.contains(&src_v4))
                    .cloned()
            };

            let Some(rule) = rule_opt else {
                // Fail-closed: source IP was revoked or unpermitted between SYN and ACK.
                self.sockets.get_mut::<tcp::Socket>(h).abort();
                let write_waker = Arc::new(AtomicWaker::new());
                let (_to_app, _) = mpsc::channel::<Vec<u8>>(1);
                let (_to_stack, from_app) = mpsc::channel(1);
                self.conns.insert(
                    h,
                    SvcConnState {
                        vip_v4,
                        listen_port: pl.port,
                        src_v4,
                        to_app: None,
                        from_app,
                        pending: None,
                        pending_off: 0,
                        write_waker,
                        app_write_closed: true,
                        peer_eof: false,
                        fin_sent: false,
                        app_drop_linger_since: None,
                        revoked: true,
                    },
                );
                continue;
            };

            let (to_app, from_stack) = mpsc::channel(SVC_CHAN_CAP);
            let (to_stack, from_app) = mpsc::channel(SVC_CHAN_CAP);
            let write_waker = Arc::new(AtomicWaker::new());
            self.conns.insert(
                h,
                SvcConnState {
                    vip_v4,
                    listen_port: local_addr.port(),
                    src_v4,
                    to_app: Some(to_app),
                    from_app,
                    pending: None,
                    pending_off: 0,
                    write_waker: write_waker.clone(),
                    app_write_closed: false,
                    peer_eof: false,
                    fin_sent: false,
                    app_drop_linger_since: None,
                    revoked: false,
                },
            );
            let stream = ServiceTcpStream {
                from_stack,
                read_rem: Vec::new(),
                read_off: 0,
                to_stack: Some(to_stack),
                write_waker,
                wake: self.wake.clone(),
                local_addr,
                peer_addr,
            };
            let target = rule.target.clone();
            let _ = self.accept_tx.try_send(ServiceTcpAccept {
                stream,
                rule: (*rule).clone(),
                vip_v4,
                listen_port: local_addr.port(),
                src_v4,
                target,
            });
        }

        self.replenish_listeners();
    }

    fn service_conns(&mut self) -> bool {
        if self.conns.is_empty() {
            return false;
        }
        let mut progressed = false;
        let mut dead = Vec::new();
        let now = Instant::now();
        let mut handles = std::mem::take(&mut self.conn_handles);
        handles.clear();
        handles.extend(self.conns.keys().copied());

        for &h in &handles {
            let sock = self.sockets.get_mut::<tcp::Socket>(h);
            let conn = self.conns.get_mut(&h).unwrap();

            while !conn.revoked && sock.can_recv() {
                let Some(tx) = conn.to_app.as_ref() else {
                    break;
                };
                let Ok(permit) = tx.try_reserve() else { break };
                let chunk = sock
                    .recv(|data| {
                        let n = data.len().min(SVC_CHUNK);
                        (n, data[..n].to_vec())
                    })
                    .unwrap_or_default();
                if chunk.is_empty() {
                    break;
                }
                permit.send(chunk);
                progressed = true;
            }
            if conn.to_app.is_some() && !sock.may_recv() && !sock.can_recv() {
                conn.peer_eof = true;
                conn.to_app = None;
                progressed = true;
            }

            if !conn.revoked {
                loop {
                    if conn.pending.is_none() {
                        match conn.from_app.try_recv() {
                            Ok(chunk) => {
                                conn.pending = Some(chunk);
                                conn.pending_off = 0;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                conn.app_write_closed = true;
                                break;
                            }
                        }
                    }
                    let Some(chunk) = conn.pending.as_ref() else {
                        break;
                    };
                    if !sock.can_send() {
                        break;
                    }
                    match sock.send_slice(&chunk[conn.pending_off..]) {
                        Ok(0) => break,
                        Ok(sent) => {
                            conn.pending_off += sent;
                            progressed = true;
                            if conn.pending_off >= chunk.len() {
                                conn.pending = None;
                                conn.pending_off = 0;
                            }
                        }
                        Err(_) => {
                            conn.pending = None;
                            break;
                        }
                    }
                }
                conn.write_waker.wake();
            }

            let reader_dropped =
                !conn.peer_eof && conn.to_app.as_ref().is_none_or(mpsc::Sender::is_closed);
            let app_dropped_both = reader_dropped && conn.app_write_closed && conn.pending.is_none();

            if app_dropped_both && sock.is_open() {
                if sock.send_queue() > 0 && !conn.revoked {
                    if !conn.fin_sent && sock.may_send() {
                        sock.close();
                        conn.fin_sent = true;
                        progressed = true;
                    }
                    let since = *conn.app_drop_linger_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= SVC_CLOSE_LINGER {
                        sock.abort();
                    }
                } else if let Some(since) = conn.app_drop_linger_since {
                    if !sock.may_recv() && matches!(sock.state(), tcp::State::Closed) {
                    } else if sock.can_recv()
                        || now.saturating_duration_since(since) >= SVC_CLOSE_LINGER
                    {
                        sock.abort();
                    }
                } else {
                    sock.abort();
                }
            } else if conn.app_write_closed
                && conn.pending.is_none()
                && !conn.fin_sent
                && sock.may_send()
                && !conn.revoked
            {
                sock.close();
                conn.fin_sent = true;
                progressed = true;
            }

            if matches!(sock.state(), tcp::State::Closed)
                && !sock.is_active()
                && sock.remote_endpoint().is_none()
            {
                dead.push(h);
            }
        }
        self.conn_handles = handles;

        for h in dead {
            self.conns.remove(&h);
            self.remove_socket(h);
            progressed = true;
        }
        if progressed {
            self.replenish_listeners();
        }
        progressed
    }

    fn next_sleep_delay(&mut self) -> Option<Duration> {
        let mut best = self
            .iface
            .poll_delay(self.now(), &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()).max(Duration::from_millis(1)));

        let mut fold = |candidate: Duration| {
            best = Some(match best {
                Some(cur) => cur.min(candidate),
                None => candidate,
            });
        };

        if self
            .pending_listen
            .values()
            .any(|pl| pl.syn_seen_at.is_some())
            || self
                .conns
                .values()
                .any(|c| c.app_drop_linger_since.is_some())
        {
            let now = Instant::now();
            for pl in self.pending_listen.values() {
                if let Some(seen) = pl.syn_seen_at {
                    fold(
                        SVC_HANDSHAKE_TIMEOUT
                            .saturating_sub(now.saturating_duration_since(seen)),
                    );
                }
            }
            for conn in self.conns.values() {
                if let Some(since) = conn.app_drop_linger_since {
                    fold(SVC_CLOSE_LINGER.saturating_sub(now.saturating_duration_since(since)));
                }
            }
        }
        best
    }

    fn poll_step(&mut self) -> bool {
        let ts = self.now();
        self.iface.poll_maintenance(ts);

        // Process ingress packets ONE BY ONE and replenish consumed wildcard
        // listening sockets immediately after each SYN/state change before
        // polling the next ingress packet — preventing burst SYNs from RSTing.
        let mut ingress_progressed = false;
        while !self.device.rx.is_empty() {
            match self
                .iface
                .poll_ingress_single(ts, &mut self.device, &mut self.sockets)
            {
                smoltcp::iface::PollIngressSingleResult::None => break,
                smoltcp::iface::PollIngressSingleResult::PacketProcessed => {
                    ingress_progressed = true;
                }
                smoltcp::iface::PollIngressSingleResult::SocketStateChanged => {
                    ingress_progressed = true;
                    self.promote_listeners();
                }
            }
        }

        loop {
            match self
                .iface
                .poll_egress(ts, &mut self.device, &mut self.sockets)
            {
                smoltcp::iface::PollResult::None => break,
                smoltcp::iface::PollResult::SocketStateChanged => {}
            }
        }
        self.promote_listeners();
        let app_progressed = self.service_conns();
        if app_progressed {
            let ts = self.now();
            loop {
                match self
                    .iface
                    .poll_egress(ts, &mut self.device, &mut self.sockets)
                {
                    smoltcp::iface::PollResult::None => break,
                    smoltcp::iface::PollResult::SocketStateChanged => {}
                }
            }
        }
        ingress_progressed || app_progressed
    }

    async fn run(mut self) {
        let mut last_ctl_gen = 0u64;
        loop {
            #[cfg(test)]
            self.poll_ticks.fetch_add(1, Ordering::Release);
            let pending_ports = {
                let latest = self.ctl_rx.borrow_and_update();
                if latest.0 != last_ctl_gen {
                    last_ctl_gen = latest.0;
                    Some(latest.1.clone())
                } else {
                    None
                }
            };
            if let Some(ports) = pending_ports {
                self.sync_ports_and_enforce_revocations(ports);
            }
            while self.device.rx.len() < self.rx_cap {
                match self.in_rx.try_recv() {
                    Ok(pkt) => self.device.rx.push_back(pkt),
                    Err(_) => break,
                }
            }

            let mut spin = 0usize;
            loop {
                let progressed = self.poll_step();
                spin += 1;
                if (!progressed && (self.device.rx.is_empty() || self.device.is_tx_full()))
                    || spin >= 16
                {
                    break;
                }
            }

            // Shut down cleanly once the last TCP service was removed and all
            // revoked connections have flushed their RSTs and been reaped.
            if self.seen_sync
                && self.desired_ports.is_empty()
                && self.pending_listen.is_empty()
                && self.conns.is_empty()
                && self.device.rx.is_empty()
            {
                break;
            }

            let delay = self.next_sleep_delay();
            let can_recv_in = self.device.rx.len() < self.rx_cap;

            tokio::select! {
                biased;
                res = self.ctl_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
                _ = self.wake.notified() => {}
                pkt = self.in_rx.recv(), if can_recv_in => match pkt {
                    Some(pkt) => self.device.rx.push_back(pkt),
                    None => break,
                },
                _ = async {
                    if let Some(d) = delay {
                        tokio::time::sleep(d).await;
                    }
                }, if delay.is_some() => {}
            }
        }
        self.alive.store(false, Ordering::Release);
        if let Ok(mut slot) = self.owner_slot.lock()
            && slot.as_ref().is_some_and(|ns| ns.id == self.id)
        {
            *slot = None;
        }
    }
}

/// Does this packet belong to the service on `port`? The tests' view of
/// [`tcp_dport_to`].
#[cfg(test)]
fn is_intercepted(pkt: &[u8], self_ip: Ipv4Addr, port: u16) -> bool {
    tcp_dport_to(pkt, self_ip) == Some(port)
}

/// The TCP destination port of a packet that may belong to an intercepted
/// service: a complete, unfragmented IPv4/TCP packet addressed to `self_ip`.
/// Everything else — v6, other protocols, other destinations, non-initial
/// fragments, truncated or malformed headers — is `None`, and is passed to
/// the OS, which is both the safe default and the correct one.
///
/// This parses attacker-influenced bytes (a peer that cleared WireGuard is
/// authenticated, not trusted), so every field access is bounds-checked and the
/// function is total: it returns `None` rather than panicking on any input.
fn tcp_dport_to(pkt: &[u8], self_ip: Ipv4Addr) -> Option<u16> {
    // IPv4 fixed header is 20 bytes.
    if pkt.len() < 20 {
        return None;
    }
    // Version must be 4. (IPv6 overlay traffic is never intercepted: the
    // service is reached over the v4 overlay address today.)
    if pkt[0] >> 4 != 4 {
        return None;
    }
    if pkt[9] != IPPROTO_TCP {
        return None;
    }
    // Only the first fragment carries the TCP header; later ones must go to the
    // OS so it can reassemble. Overlay MTU makes this vanishingly rare for TCP.
    let frag_offset = u16::from_be_bytes([pkt[6] & 0x1f, pkt[7]]);
    if frag_offset != 0 {
        return None;
    }
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if dst != self_ip {
        return None;
    }
    // IHL is in 32-bit words and must be at least 5; the TCP destination port
    // sits at bytes 2..4 of the TCP header.
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 4 {
        return None;
    }
    Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
}

#[async_trait]
impl TunIo for SplitTun {
    async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
        let mut state = self.read_state.lock().await;
        let SplitReadState {
            out_rx,
            mode_rx,
            dead_rx,
        } = &mut *state;
        loop {
            if *dead_rx.borrow() {
                return Err(std::io::Error::other(
                    "split-tun: inner device read ended",
                ));
            }
            let (active, observed_gen) = *mode_rx.borrow_and_update();
            let pump_active = self.ns.is_some() || active;
            if !pump_active {
                let listen_out = self.ever_active_tx.load(Ordering::Acquire);
                if listen_out && let Ok(pkt) = out_rx.try_recv() {
                    return Ok(pkt);
                }
                let _inner_guard = match self
                    .acquire_direct_inner_read_lock(
                        out_rx,
                        mode_rx,
                        dead_rx,
                        observed_gen,
                        listen_out,
                    )
                    .await
                {
                    DirectLockAcquire::Acquired(guard) => guard,
                    DirectLockAcquire::ModeChanged => continue,
                    DirectLockAcquire::Dead => {
                        return Err(std::io::Error::other(
                            "split-tun: inner device read ended",
                        ));
                    }
                    DirectLockAcquire::Out(Some(pkt)) => return Ok(pkt),
                    DirectLockAcquire::Out(None) => {
                        return Err(std::io::Error::other(
                            "split-tun: both egress pumps ended",
                        ));
                    }
                };
                let (active, observed_gen) = *mode_rx.borrow_and_update();
                if active {
                    continue;
                }
                if *dead_rx.borrow() {
                    return Err(std::io::Error::other(
                        "split-tun: inner device read ended",
                    ));
                }
                let listen_out = self.ever_active_tx.load(Ordering::Acquire);
                if listen_out && let Ok(pkt) = out_rx.try_recv() {
                    return Ok(pkt);
                }
                enum DirectSingleEvent {
                    ModeChanged,
                    Inner(std::io::Result<Vec<u8>>),
                    Out(Option<Vec<u8>>),
                }
                let ev = tokio::select! {
                    biased;
                    _ = mode_rx.wait_for(|&(active, generation)| active || generation != observed_gen) => {
                        DirectSingleEvent::ModeChanged
                    }
                    res = self.inner.read_packet() => DirectSingleEvent::Inner(res),
                    maybe = out_rx.recv(), if listen_out => DirectSingleEvent::Out(maybe),
                };
                match ev {
                    DirectSingleEvent::ModeChanged => continue,
                    DirectSingleEvent::Inner(Ok(pkt)) => {
                        if self.svc.has_services.load(Ordering::Acquire)
                            && self.svc.try_intercept_packet(&pkt)
                        {
                            continue;
                        }
                        return Ok(pkt);
                    }
                    DirectSingleEvent::Inner(Err(e)) => {
                        let _ = self.inner_dead_tx.send(true);
                        return Err(e);
                    }
                    DirectSingleEvent::Out(Some(pkt)) => return Ok(pkt),
                    DirectSingleEvent::Out(None) => {
                        return Err(std::io::Error::other(
                            "split-tun: both egress pumps ended",
                        ));
                    }
                }
            }

            let allow_direct_fallback = self.ns.is_none();
            tokio::select! {
                biased;
                maybe = out_rx.recv() => {
                    return maybe.ok_or_else(|| {
                        std::io::Error::other("split-tun: both egress pumps ended")
                    });
                }
                _ = dead_rx.wait_for(|&dead| dead) => {
                    return Err(std::io::Error::other(
                        "split-tun: inner device read ended",
                    ));
                }
                _ = mode_rx.wait_for(|&(active, _)| !active), if allow_direct_fallback => {
                    continue;
                }
            }
        }
    }

    async fn read_packets(&self, out: &mut Vec<Vec<u8>>) -> std::io::Result<()> {
        let mut state = self.read_state.lock().await;
        let SplitReadState {
            out_rx,
            mode_rx,
            dead_rx,
        } = &mut *state;
        loop {
            if *dead_rx.borrow() {
                return Err(std::io::Error::other(
                    "split-tun: inner device read ended",
                ));
            }
            let (active, observed_gen) = *mode_rx.borrow_and_update();
            let pump_active = self.ns.is_some() || active;
            if !pump_active {
                let listen_out = self.ever_active_tx.load(Ordering::Acquire);
                if listen_out && let Ok(first) = out_rx.try_recv() {
                    Self::drain_out_rx_batch(out_rx, first, out);
                    return Ok(());
                }
                let _inner_guard = match self
                    .acquire_direct_inner_read_lock(
                        out_rx,
                        mode_rx,
                        dead_rx,
                        observed_gen,
                        listen_out,
                    )
                    .await
                {
                    DirectLockAcquire::Acquired(guard) => guard,
                    DirectLockAcquire::ModeChanged => continue,
                    DirectLockAcquire::Dead => {
                        return Err(std::io::Error::other(
                            "split-tun: inner device read ended",
                        ));
                    }
                    DirectLockAcquire::Out(Some(first)) => {
                        Self::drain_out_rx_batch(out_rx, first, out);
                        return Ok(());
                    }
                    DirectLockAcquire::Out(None) => {
                        return Err(std::io::Error::other(
                            "split-tun: both egress pumps ended",
                        ));
                    }
                };
                let (active, observed_gen) = *mode_rx.borrow_and_update();
                if active {
                    continue;
                }
                if *dead_rx.borrow() {
                    return Err(std::io::Error::other(
                        "split-tun: inner device read ended",
                    ));
                }
                let listen_out = self.ever_active_tx.load(Ordering::Acquire);
                if listen_out && let Ok(first) = out_rx.try_recv() {
                    Self::drain_out_rx_batch(out_rx, first, out);
                    return Ok(());
                }
                let start_len = out.len();
                enum DirectBatchEvent {
                    ModeChanged,
                    Inner(std::io::Result<()>),
                    Out(Option<Vec<u8>>),
                }
                let ev = tokio::select! {
                    biased;
                    _ = mode_rx.wait_for(|&(active, generation)| active || generation != observed_gen) => {
                        DirectBatchEvent::ModeChanged
                    }
                    res = self.inner.read_packets(out) => DirectBatchEvent::Inner(res),
                    maybe = out_rx.recv(), if listen_out => DirectBatchEvent::Out(maybe),
                };
                match ev {
                    DirectBatchEvent::ModeChanged => continue,
                    DirectBatchEvent::Inner(Ok(())) => {
                        if self.svc.has_services.load(Ordering::Acquire) {
                            let mut w = start_len;
                            for r in start_len..out.len() {
                                if !self.svc.try_intercept_packet(&out[r]) {
                                    if w != r {
                                        out.swap(w, r);
                                    }
                                    w += 1;
                                }
                            }
                            out.truncate(w);
                            if out.len() == start_len {
                                continue;
                            }
                        }
                        return Ok(());
                    }
                    DirectBatchEvent::Inner(Err(e)) => {
                        let _ = self.inner_dead_tx.send(true);
                        return Err(e);
                    }
                    DirectBatchEvent::Out(Some(first)) => {
                        Self::drain_out_rx_batch(out_rx, first, out);
                        return Ok(());
                    }
                    DirectBatchEvent::Out(None) => {
                        return Err(std::io::Error::other(
                            "split-tun: both egress pumps ended",
                        ));
                    }
                }
            }

            let allow_direct_fallback = self.ns.is_none();
            let first = tokio::select! {
                biased;
                maybe = out_rx.recv() => match maybe {
                    Some(pkt) => pkt,
                    None => {
                        return Err(std::io::Error::other(
                            "split-tun: both egress pumps ended",
                        ));
                    }
                },
                _ = dead_rx.wait_for(|&dead| dead) => {
                    return Err(std::io::Error::other(
                        "split-tun: inner device read ended",
                    ));
                }
                _ = mode_rx.wait_for(|&(active, _)| !active), if allow_direct_fallback => {
                    continue;
                }
            };
            Self::drain_out_rx_batch(out_rx, first, out);
            return Ok(());
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> std::io::Result<()> {
        if let Some(ns) = &self.ns
            && let Some(port) = tcp_dport_to(packet, self.self_ip).filter(|p| self.ports.contains(p))
        {
            self.svc.intercepted.fetch_add(1, Ordering::Relaxed);
            if !self.announced.swap(true, Ordering::Relaxed) {
                info!(
                    self_ip = %self.self_ip, port,
                    "split-tun: first intercepted connection — serving it in-process"
                );
            }
            return ns.tun.write_packet(packet).await;
        }

        if self.svc.try_intercept_packet(packet) {
            return Ok(());
        }

        self.inner.write_packet(packet).await
    }

    async fn write_packets(&self, packets: &mut Vec<Vec<u8>>) -> std::io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        let has_ns = self.ns.is_some();
        let has_svc = self.svc.has_services.load(Ordering::Acquire);
        if !has_ns && !has_svc {
            return self.inner.write_packets(packets).await;
        }

        // Partition pass-through packets in place (preserving order, zero extra
        // Vec allocation) so all non-intercepted packets reach `inner.write_packets`
        // in one batch and preserve Linux `VnetIo` GRO coalescing.
        let mut write_idx = 0usize;
        for read_idx in 0..packets.len() {
            let intercepted = if let Some(ns) = &self.ns
                && let Some(port) =
                    tcp_dport_to(&packets[read_idx], self.self_ip).filter(|p| self.ports.contains(p))
            {
                self.svc.intercepted.fetch_add(1, Ordering::Relaxed);
                if !self.announced.swap(true, Ordering::Relaxed) {
                    info!(
                        self_ip = %self.self_ip, port,
                        "split-tun: first intercepted connection — serving it in-process"
                    );
                }
                ns.tun.write_packet(&packets[read_idx]).await?;
                true
            } else if has_svc && self.svc.try_intercept_packet(&packets[read_idx]) {
                true
            } else {
                false
            };
            if !intercepted {
                if write_idx != read_idx {
                    packets.swap(write_idx, read_idx);
                }
                write_idx += 1;
            }
        }
        packets.truncate(write_idx);
        if !packets.is_empty() {
            self.inner.write_packets(packets).await?;
        }
        Ok(())
    }

    // ── Everything below is pure delegation. The route guard, the block-floor
    // defence and the peer-path checks all reason about the REAL device; a
    // shim that swallowed them would silently disable them. ──

    fn os_name(&self) -> Option<String> {
        self.inner.os_name()
    }

    async fn add_peer_route(&self, peer: Ipv4Addr) -> std::io::Result<()> {
        self.inner.add_peer_route(peer).await
    }

    async fn del_peer_route(&self, peer: Ipv4Addr) {
        self.inner.del_peer_route(peer).await
    }

    async fn defend_self_route(&self, self_ip: Ipv4Addr) {
        self.inner.defend_self_route(self_ip).await
    }

    async fn add_cidr_route(&self, cidr: &str) -> std::io::Result<()> {
        self.inner.add_cidr_route(cidr).await
    }

    async fn del_cidr_route(&self, cidr: &str) {
        self.inner.del_cidr_route(cidr).await
    }

    async fn defend_block_floor(&self) {
        self.inner.defend_block_floor().await
    }

    async fn defend_block_floor_of(&self, net: Ipv4Addr, plen: u8) {
        self.inner.defend_block_floor_of(net, plen).await
    }

    async fn verify_peer_path_ownership(&self, peers: &[Ipv4Addr]) {
        self.inner.verify_peer_path_ownership(peers).await
    }

    async fn add_host_exemption(&self, ip: std::net::IpAddr) -> std::io::Result<()> {
        self.inner.add_host_exemption(ip).await
    }

    async fn del_host_exemption(&self, ip: std::net::IpAddr) {
        self.inner.del_host_exemption(ip).await
    }

    async fn stale_host_exemptions(&self, pinned: &[std::net::IpAddr]) -> Vec<std::net::IpAddr> {
        self.inner.stale_host_exemptions(pinned).await
    }
}

/// Warn when an OS daemon already answers on the address+port we are about to
/// take over, so flipping `ssh_enabled` on `devbox` (sshd bound to the overlay
/// IP) or `buildhost` (sshd on `0.0.0.0:22`) is a logged decision rather than a
/// silent change of who serves SSH.
///
/// Best-effort and non-fatal: a bind probe that fails for any other reason must
/// not stop the overlay from coming up.
pub fn warn_if_os_listener(self_ip: Ipv4Addr, port: u16) {
    use std::net::{SocketAddr, TcpListener};
    // If we can bind it, nothing else holds it — the common case.
    match TcpListener::bind(SocketAddr::from((self_ip, port))) {
        Ok(l) => drop(l),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            warn!(
                %self_ip, port,
                "split-tun: an OS listener already serves this overlay address and port. \
                 Interception takes precedence for MESH traffic, so peers now reach the \
                 in-process service instead of that daemon. Set a different `ssh_port` \
                 if both must stay reachable over the overlay."
            );
        }
        Err(e) => debug!(%e, "split-tun: listener probe inconclusive; continuing"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SELF_IP: Ipv4Addr = Ipv4Addr::new(100, 65, 4, 30);
    const PORT: u16 = 2222;

    /// Minimal IPv4+TCP packet builder: 20-byte IP header, `ihl_words * 4` total
    /// header, then a TCP header whose destination port is `dport`.
    fn ipv4_tcp(dst: Ipv4Addr, dport: u16, proto: u8, ihl_words: u8, frag_offset: u16) -> Vec<u8> {
        let ihl = usize::from(ihl_words) * 4;
        let mut p = vec![0u8; ihl + 20];
        p[0] = 0x40 | ihl_words;
        p[9] = proto;
        let frag = frag_offset & 0x1fff;
        p[6] = (frag >> 8) as u8;
        p[7] = (frag & 0xff) as u8;
        p[16..20].copy_from_slice(&dst.octets());
        p[ihl + 2..ihl + 4].copy_from_slice(&dport.to_be_bytes());
        p
    }

    #[test]
    fn intercepts_tcp_to_self_on_the_service_port() {
        let p = ipv4_tcp(SELF_IP, PORT, IPPROTO_TCP, 5, 0);
        assert!(is_intercepted(&p, SELF_IP, PORT));
    }

    #[test]
    fn honours_a_longer_options_header() {
        // IHL 8 words = 12 bytes of IP options before the TCP header. Reading the
        // port at a fixed offset would find zeros here and pass it to the OS.
        let p = ipv4_tcp(SELF_IP, PORT, IPPROTO_TCP, 8, 0);
        assert!(is_intercepted(&p, SELF_IP, PORT));
    }

    #[test]
    fn passes_through_other_ports_hosts_and_protocols() {
        assert!(!is_intercepted(
            &ipv4_tcp(SELF_IP, 22, IPPROTO_TCP, 5, 0),
            SELF_IP,
            PORT
        ));
        assert!(!is_intercepted(
            &ipv4_tcp(Ipv4Addr::new(100, 65, 4, 2), PORT, IPPROTO_TCP, 5, 0),
            SELF_IP,
            PORT
        ));
        // UDP to the same address+port stays with the OS.
        assert!(!is_intercepted(
            &ipv4_tcp(SELF_IP, PORT, 17, 5, 0),
            SELF_IP,
            PORT
        ));
    }

    #[test]
    fn passes_through_non_initial_fragments() {
        let p = ipv4_tcp(SELF_IP, PORT, IPPROTO_TCP, 5, 185);
        assert!(!is_intercepted(&p, SELF_IP, PORT));
    }

    // ── Behavioural tests: the demux, and the whole path over real WireGuard ──

    /// Stands in for the OS TUN. Records everything the shim decided the kernel
    /// should see, and never originates traffic of its own.
    struct MockOsTun {
        seen: mpsc::UnboundedSender<Vec<u8>>,
        /// Kept so `read_packet` parks forever instead of erroring, which is how
        /// a real idle device behaves (an immediate `Err` would let the egress
        /// pump exit and mask a bug).
        _idle_tx: mpsc::UnboundedSender<Vec<u8>>,
        idle: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    #[async_trait]
    impl TunIo for MockOsTun {
        async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
            self.idle
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| std::io::Error::other("mock closed"))
        }
        async fn write_packet(&self, packet: &[u8]) -> std::io::Result<()> {
            let _ = self.seen.send(packet.to_vec());
            Ok(())
        }
        /// Everything is stale, so a shim that kept the trait's empty default
        /// shows up as an empty answer.
        async fn stale_host_exemptions(
            &self,
            pinned: &[std::net::IpAddr],
        ) -> Vec<std::net::IpAddr> {
            pinned.to_vec()
        }
    }

    /// FR-97 P1a — the stale-exemption check reaches the real device. Keeping
    /// the trait's empty default here would quietly switch off the re-pin on
    /// every host that serves SSH, which is when the OS device sits under
    /// this shim.
    #[tokio::test]
    async fn the_stale_exemption_check_reaches_the_os_device() {
        let (mock, _seen) = mock_os_tun();
        let split = SplitTun::wrap(mock, SELF_IP, 10, 1280, PORT);
        let pinned = [std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))];
        assert_eq!(split.stale_host_exemptions(&pinned).await, pinned.to_vec());
    }

    fn mock_os_tun() -> (Arc<MockOsTun>, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (seen, seen_rx) = mpsc::unbounded_channel();
        let (idle_tx, idle_rx) = mpsc::unbounded_channel();
        (
            Arc::new(MockOsTun {
                seen,
                _idle_tx: idle_tx,
                idle: Mutex::new(idle_rx),
            }),
            seen_rx,
        )
    }

    /// The load-bearing property: the service port is peeled off, and
    /// **everything else still reaches the OS**. A shim that swallowed the rest
    /// would take the host off the overlay while looking perfectly healthy.
    #[tokio::test]
    async fn diverts_only_the_service_port_and_passes_the_rest_to_the_os() {
        let (mock, mut seen) = mock_os_tun();
        let split = SplitTun::wrap(mock, SELF_IP, 10, 1280, PORT);

        // Service port → in-process stack; the OS must not see it.
        split
            .write_packet(&ipv4_tcp(SELF_IP, PORT, IPPROTO_TCP, 5, 0))
            .await
            .unwrap();
        assert_eq!(split.intercepted(), 1);
        assert!(
            seen.try_recv().is_err(),
            "an intercepted packet must never reach the OS device"
        );

        // Another port on the same address → straight through, unmodified.
        let passthru = ipv4_tcp(SELF_IP, 3389, IPPROTO_TCP, 5, 0);
        split.write_packet(&passthru).await.unwrap();
        assert_eq!(split.intercepted(), 1, "pass-through must not be counted");
        assert_eq!(
            seen.try_recv().expect("the OS device receives it"),
            passthru
        );
    }

    /// FR-105 — two services on one stack: meshharbor SSH's port and the Windows
    /// SYSTEM service's. Each is diverted, a third port is not, and only an
    /// intercepted port can be listened on.
    #[tokio::test]
    async fn diverts_every_listed_port_and_only_those() {
        const SERVICE: u16 = 2223;
        let (mock, mut seen) = mock_os_tun();
        let split = SplitTun::wrap_ports(mock, SELF_IP, 10, 1280, &[PORT, SERVICE]);

        for port in [PORT, SERVICE] {
            split
                .write_packet(&ipv4_tcp(SELF_IP, port, IPPROTO_TCP, 5, 0))
                .await
                .unwrap();
        }
        assert_eq!(split.intercepted(), 2);
        assert!(seen.try_recv().is_err(), "neither reached the OS device");

        let passthru = ipv4_tcp(SELF_IP, 2224, IPPROTO_TCP, 5, 0);
        split.write_packet(&passthru).await.unwrap();
        assert_eq!(split.intercepted(), 2);
        assert_eq!(seen.try_recv().unwrap(), passthru);

        assert!(split.listen_on(SERVICE).await.is_ok());
        assert!(matches!(
            split.listen_on(2224).await,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput
        ));
    }

    /// End-to-end over a real WireGuard pair: peer A dials peer B's overlay
    /// address on the intercepted port and is served by B's in-process stack,
    /// while B's "OS" device never sees the traffic. This is the P1 claim in one
    /// test — encryption, routing, interception, termination.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_reaches_the_intercepted_port_over_wireguard() {
        use std::net::SocketAddr;
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UdpSocket;

        use crate::overlay::WgKeypair;
        use crate::overlay::bridge::run_bridge;
        use crate::overlay::netstack::NsTcpStream;
        use crate::overlay::wg::{Carrier, WgDevice};

        let a_ip = Ipv4Addr::new(100, 65, 4, 2);
        let b_ip = SELF_IP;

        let ka = WgKeypair::generate();
        let kb = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let (mut dev_a, rx_a) = WgDevice::new(ka.secret.clone());
        let (mut dev_b, rx_b) = WgDevice::new(kb.secret.clone());
        dev_a.add_peer(
            kb.public.to_bytes(),
            b_ip,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            ka.public.to_bytes(),
            a_ip,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        let (dev_a, dev_b) = (Arc::new(dev_a), Arc::new(dev_b));

        // A is an ordinary netstack node. B is an OS-TUN node whose service port
        // is intercepted — the shape a real fleet host has.
        let a = Netstack::start(a_ip, 10, 1280);
        let (mock, mut seen) = mock_os_tun();
        let split = SplitTun::wrap(mock, b_ip, 10, 1280, PORT);

        tokio::spawn(run_bridge(a.tun.clone() as Arc<dyn TunIo>, dev_a, rx_a));
        tokio::spawn(run_bridge(split.clone() as Arc<dyn TunIo>, dev_b, rx_b));

        let mut listener = split.listen().await.unwrap();
        tokio::spawn(async move {
            if let Some(mut s) = listener.accept().await {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });

        let dst = SocketAddr::from((b_ip, PORT));
        let payload = b"ssh-p1-over-wireguard";
        let echoed = tokio::time::timeout(Duration::from_secs(20), async {
            let mut s: NsTcpStream = a.handle.connect(dst).await.expect("connect");
            s.write_all(payload).await.expect("write");
            let mut got = vec![0u8; payload.len()];
            s.read_exact(&mut got).await.expect("read");
            got
        })
        .await
        .expect("round trip over the WG bridge in time");

        assert_eq!(echoed, payload);
        assert!(split.intercepted() > 0, "the shim recorded the diversion");
        assert!(
            seen.try_recv().is_err(),
            "B's OS device must never see the intercepted session"
        );
    }

    #[test]
    fn never_panics_on_malformed_input() {
        // Truncations at every length, a v6 packet, and a bogus IHL must all be
        // answered with "not ours" rather than an index panic.
        let full = ipv4_tcp(SELF_IP, PORT, IPPROTO_TCP, 5, 0);
        for n in 0..full.len() {
            assert!(!is_intercepted(&full[..n], SELF_IP, PORT) || n >= 24);
        }
        let mut v6 = full.clone();
        v6[0] = 0x60;
        assert!(!is_intercepted(&v6, SELF_IP, PORT));

        let mut bad_ihl = full.clone();
        bad_ihl[0] = 0x41; // IHL 1 word — shorter than the fixed header
        assert!(!is_intercepted(&bad_ihl, SELF_IP, PORT));

        // IHL points past the end of the buffer.
        let mut long_ihl = full.clone();
        long_ihl[0] = 0x4f;
        assert!(!is_intercepted(&long_ihl, SELF_IP, PORT));

        assert!(!is_intercepted(&[], SELF_IP, PORT));
    }

    fn udp_packet_v4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let caps = ChecksumCapabilities::default();
        let udp_repr = UdpRepr {
            src_port: sport,
            dst_port: dport,
        };
        let udp_len = udp_repr.header_len() + payload.len();
        let ip_repr = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let ip_hdr = ip_repr.buffer_len();
        let mut buf = vec![0u8; ip_hdr + udp_len];
        ip_repr.emit(&mut Ipv4Packet::new_unchecked(&mut buf), &caps);
        udp_repr.emit(
            &mut UdpPacket::new_unchecked(&mut buf[ip_hdr..]),
            &IpAddress::Ipv4(src),
            &IpAddress::Ipv4(dst),
            payload.len(),
            |d| d.copy_from_slice(payload),
            &caps,
        );
        buf
    }

    fn udp_packet_v6(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let caps = ChecksumCapabilities::default();
        let src6 = derive_overlay_v6(src);
        let dst6 = derive_overlay_v6(dst);
        let udp_repr = UdpRepr {
            src_port: sport,
            dst_port: dport,
        };
        let udp_len = udp_repr.header_len() + payload.len();
        let ip_repr = Ipv6Repr {
            src_addr: src6,
            dst_addr: dst6,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let ip_hdr = ip_repr.buffer_len();
        let mut buf = vec![0u8; ip_hdr + udp_len];
        ip_repr.emit(&mut Ipv6Packet::new_unchecked(&mut buf));
        udp_repr.emit(
            &mut UdpPacket::new_unchecked(&mut buf[ip_hdr..]),
            &IpAddress::Ipv6(src6),
            &IpAddress::Ipv6(dst6),
            payload.len(),
            |d| d.copy_from_slice(payload),
            &caps,
        );
        buf
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_intercept_fail_closed_drops_temporary_guest_and_routes_100_plus_vips() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let guest_ip = Ipv4Addr::new(100, 64, 0, 99);
        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);

        let (mock, mut os_seen) = mock_os_tun();
        let split = SplitTun::wrap_services(mock, gateway_ip, 10, 1280);
        let mut accept_rx = split.take_service_tcp_rx().await.unwrap();

        // Install 105 TCP Service VIPs (far beyond smoltcp's default IFACE_MAX_ADDR_COUNT = 8!)
        // plus one UDP echo rule on Loopback.
        let udp_backend = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_backend.recv_from(&mut buf).await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp_backend.send_to(&reply, peer).await;
            }
        });

        let mut table = ServiceInterceptTable::new();
        let mut allowed = HashSet::new();
        allowed.insert(client_ip);

        for i in 1u8..=105 {
            let vip = Ipv4Addr::new(100, 64, 250, i);
            let port = 5000 + u16::from(i % 5);
            table.insert(
                ServiceInterceptKey {
                    vip_v4: vip,
                    proto: ServiceProto::Tcp,
                    listen_port: port,
                },
                ServiceInterceptRule {
                    service_id: format!("svc-{i}"),
                    name: format!("svc-{i}"),
                    vip_v4: vip,
                    listen_port: port,
                    proto: ServiceProto::Tcp,
                    target: ServiceTargetWire::Loopback {
                        port: 8080,
                        bind_ip: None,
                    },
                    allowed_source_ips: allowed.clone(),
                    revision: 1,
                },
            );
        }
        let udp_vip = Ipv4Addr::new(100, 64, 251, 9);
        table.insert(
            ServiceInterceptKey {
                vip_v4: udp_vip,
                proto: ServiceProto::Udp,
                listen_port: 5353,
            },
            ServiceInterceptRule {
                service_id: "udp-svc".into(),
                name: "dns-lan".into(),
                vip_v4: udp_vip,
                listen_port: 5353,
                proto: ServiceProto::Udp,
                target: ServiceTargetWire::Loopback {
                    port: udp_port,
                    bind_ip: None,
                },
                allowed_source_ips: allowed.clone(),
                revision: 1,
            },
        );
        split.set_service_rules(table);

        // Unauthorized / `temporary` node packet to TCP Service VIP #105 is dropped fail-closed!
        let vip_105 = Ipv4Addr::new(100, 64, 250, 105);
        let unauth_tcp = {
            let mut p = ipv4_tcp(vip_105, 5000 + u16::from(105u8 % 5), IPPROTO_TCP, 5, 0);
            p[12..16].copy_from_slice(&guest_ip.octets());
            p
        };
        split.write_packet(&unauth_tcp).await.unwrap();
        assert_eq!(split.unauthorized_drops(), 1);
        assert!(os_seen.try_recv().is_err(), "guest packet must NEVER reach OS TUN");

        // Unauthorized guest UDP packet (both IPv4 & derived ULA v6) is dropped fail-closed!
        let unauth_udp4 = udp_packet_v4(guest_ip, 40001, udp_vip, 5353, b"secret");
        split.write_packet(&unauth_udp4).await.unwrap();
        let unauth_udp6 = udp_packet_v6(guest_ip, 40002, udp_vip, 5353, b"secret6");
        split.write_packet(&unauth_udp6).await.unwrap();
        assert_eq!(split.unauthorized_drops(), 3);
        assert!(os_seen.try_recv().is_err());

        // Authorized client connects to TCP VIP #105 (verified through any_ip Netstack!).
        let client_ns = Netstack::start(client_ip, 10, 1280);
        let c_tun = client_ns.tun.clone();
        let s_tun = split.clone();
        let pump_c2s = tokio::spawn(async move {
            while let Ok(pkt) = c_tun.read_packet().await {
                let _ = s_tun.write_packet(&pkt).await;
            }
        });
        let c_tun2 = client_ns.tun.clone();
        let s_tun2 = split.clone();
        let pump_s2c = tokio::spawn(async move {
            while let Ok(pkt) = s_tun2.read_packet().await {
                let _ = c_tun2.write_packet(&pkt).await;
            }
        });

        tokio::spawn(async move {
            while let Some(mut accepted) = accept_rx.recv().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = accepted.stream.read(&mut buf).await
                        && n > 0
                    {
                        let mut out = format!("vip={}:", accepted.vip_v4).into_bytes();
                        out.extend_from_slice(&buf[..n]);
                        let _ = accepted.stream.write_all(&out).await;
                        let _ = accepted.stream.shutdown().await;
                    }
                });
            }
        });

        // Connect to VIP #105 via IPv4 AND VIP #42 via derived ULA IPv6!
        let port_105 = 5000 + u16::from(105u8 % 5);
        let mut s1 = client_ns
            .handle
            .connect(SocketAddr::from((vip_105, port_105)))
            .await
            .unwrap();
        s1.write_all(b"hello-vip105").await.unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).await.unwrap();
        assert_eq!(resp1, b"vip=100.64.250.105:hello-vip105");

        let vip_42 = Ipv4Addr::new(100, 64, 250, 42);
        let port_42 = 5000 + u16::from(42u8 % 5);
        let mut s2 = client_ns
            .handle
            .connect(SocketAddr::from((derive_overlay_v6(vip_42), port_42)))
            .await
            .unwrap();
        s2.write_all(b"hello-v6").await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        assert_eq!(resp2, b"vip=100.64.250.42:hello-v6");

        // UDP Service VIP roundtrip via IPv4 AND derived ULA IPv6!
        let udp_sock = client_ns.handle.udp_bind().await.unwrap();
        udp_sock
            .send_to(b"ping4", SocketAddr::from((udp_vip, 5353)))
            .await
            .unwrap();
        let (rx4, from4) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut sock = udp_sock;
            let res = sock.recv_from().await.unwrap();
            (res, sock)
        })
        .await
        .unwrap();
        assert_eq!(rx4.0, b"echo:ping4");
        assert_eq!(rx4.1, SocketAddr::from((udp_vip, 5353)));
        let mut udp_sock = from4;

        udp_sock
            .send_to(b"ping6", SocketAddr::from((derive_overlay_v6(udp_vip), 5353)))
            .await
            .unwrap();
        let rx6 = tokio::time::timeout(Duration::from_secs(5), udp_sock.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx6.0, b"echo:ping6");
        assert_eq!(rx6.1, SocketAddr::from((derive_overlay_v6(udp_vip), 5353)));

        pump_c2s.abort();
        pump_s2c.abort();
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_packet_v4(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        control: smoltcp::wire::TcpControl,
        seq: i32,
        ack: Option<i32>,
        payload: &[u8],
    ) -> Vec<u8> {
        use smoltcp::wire::{TcpPacket, TcpRepr, TcpSeqNumber};
        let caps = ChecksumCapabilities::default();
        let tcp_repr = TcpRepr {
            src_port: sport,
            dst_port: dport,
            control,
            seq_number: TcpSeqNumber(seq),
            ack_number: ack.map(TcpSeqNumber),
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1240),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let tcp_len = tcp_repr.header_len() + payload.len();
        let ip_repr = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_len,
            hop_limit: 64,
        };
        let ip_hdr = ip_repr.buffer_len();
        let mut buf = vec![0u8; ip_hdr + tcp_len];
        ip_repr.emit(&mut Ipv4Packet::new_unchecked(&mut buf), &caps);
        tcp_repr.emit(
            &mut TcpPacket::new_unchecked(&mut buf[ip_hdr..]),
            &IpAddress::Ipv4(src),
            &IpAddress::Ipv4(dst),
            &caps,
        );
        buf
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_burst_8_simultaneous_syns_on_port_443_produces_zero_rsts_and_all_succeed() {
        use smoltcp::wire::{TcpControl, TcpPacket, TcpRepr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 43);
        let listen_port = 443u16;

        let (mock, _os_seen) = mock_os_tun();
        let split = SplitTun::wrap_services(mock, gateway_ip, 10, 1280);
        let mut accept_rx = split.take_service_tcp_rx().await.unwrap();

        let mut table = ServiceInterceptTable::new();
        table.insert(
            ServiceInterceptKey {
                vip_v4: vip,
                proto: ServiceProto::Tcp,
                listen_port,
            },
            ServiceInterceptRule {
                service_id: "svc-https".into(),
                name: "https".into(),
                vip_v4: vip,
                listen_port,
                proto: ServiceProto::Tcp,
                target: ServiceTargetWire::Loopback {
                    port: 8443,
                    bind_ip: None,
                },
                allowed_source_ips: [client_ip].into_iter().collect(),
                revision: 1,
            },
        );
        split.set_service_rules(table);

        // Echo handler for all 8 accepted TCP streams.
        let accept_task = tokio::spawn(async move {
            let mut count = 0usize;
            while let Some(mut acc) = accept_rx.recv().await {
                count += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = acc.stream.read(&mut buf).await
                        && n > 0
                    {
                        let mut reply = b"ok:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = acc.stream.write_all(&reply).await;
                        let _ = acc.stream.shutdown().await;
                    }
                });
                if count >= 8 {
                    break;
                }
            }
            count
        });

        // Fire 8 simultaneous TCP SYNs in a single tight burst to :443!
        let base_sport = 41000u16;
        let base_seq = 1000i32;
        for i in 0..8u16 {
            let syn = tcp_packet_v4(
                client_ip,
                base_sport + i,
                vip,
                listen_port,
                TcpControl::Syn,
                base_seq + i32::from(i) * 100,
                None,
                &[],
            );
            split.write_packet(&syn).await.unwrap();
        }

        // Collect all 8 SYN-ACK replies and verify 0 RSTs!
        let mut syn_acks: HashMap<u16, i32> = HashMap::new();
        let caps = ChecksumCapabilities::default();
        while syn_acks.len() < 8 {
            let pkt = tokio::time::timeout(Duration::from_secs(5), split.read_packet())
                .await
                .expect("expected SYN-ACK for all 8 burst connections")
                .unwrap();
            let ip = Ipv4Packet::new_checked(&pkt).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let repr = TcpRepr::parse(
                &tcp,
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
                &caps,
            )
            .unwrap();
            assert!(
                !tcp.rst(),
                "burst SYN to :443 must NEVER receive RST (dport={})",
                repr.dst_port
            );
            if tcp.syn() && tcp.ack() {
                syn_acks.insert(repr.dst_port, repr.seq_number.0);
            }
        }
        assert_eq!(syn_acks.len(), 8);

        // Complete all 8 handshakes and exchange payloads across every one!
        for i in 0..8u16 {
            let sport = base_sport + i;
            let srv_seq = syn_acks[&sport];
            let seq_base = base_seq + i32::from(i) * 100;
            let ack = tcp_packet_v4(
                client_ip,
                sport,
                vip,
                listen_port,
                TcpControl::None,
                seq_base + 1,
                Some(srv_seq + 1),
                &[],
            );
            split.write_packet(&ack).await.unwrap();
            let msg = format!("req-{i}");
            let data = tcp_packet_v4(
                client_ip,
                sport,
                vip,
                listen_port,
                TcpControl::Psh,
                seq_base + 1,
                Some(srv_seq + 1),
                msg.as_bytes(),
            );
            split.write_packet(&data).await.unwrap();
        }

        let mut echoed: HashMap<u16, Vec<u8>> = HashMap::new();
        while echoed.len() < 8 {
            let pkt = tokio::time::timeout(Duration::from_secs(5), split.read_packet())
                .await
                .expect("expected echoed payload for all 8 burst connections")
                .unwrap();
            let ip = Ipv4Packet::new_checked(&pkt).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let repr = TcpRepr::parse(
                &tcp,
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
                &caps,
            )
            .unwrap();
            assert!(!tcp.rst(), "established burst stream must NEVER receive RST");
            if !repr.payload.is_empty() {
                echoed.insert(repr.dst_port, repr.payload.to_vec());
            }
        }
        for i in 0..8u16 {
            let sport = base_sport + i;
            assert_eq!(echoed[&sport], format!("ok:req-{i}").into_bytes());
        }

        let accepted_count = tokio::time::timeout(Duration::from_secs(5), accept_task)
            .await
            .expect("all 8 handshook burst connections must accept")
            .unwrap();
        assert_eq!(accepted_count, 8);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_gateway_self_consumption_tcp_and_udp_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let vip_tcp = Ipv4Addr::new(100, 64, 250, 60);
        let vip_udp = Ipv4Addr::new(100, 64, 250, 61);

        let udp_backend = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_backend.recv_from(&mut buf).await {
                let mut reply = b"self-udp:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp_backend.send_to(&reply, peer).await;
            }
        });

        // Local host's TUN wrapped in SplitTun, with NO WireGuard peer/bridge running.
        let local_ns = Netstack::start(gateway_ip, 10, 1280);
        let split = SplitTun::wrap_services(local_ns.tun.clone(), gateway_ip, 10, 1280);
        let mut accept_rx = split.take_service_tcp_rx().await.unwrap();

        let mut table = ServiceInterceptTable::new();
        table.insert(
            ServiceInterceptKey {
                vip_v4: vip_tcp,
                proto: ServiceProto::Tcp,
                listen_port: 443,
            },
            ServiceInterceptRule {
                service_id: "self-tcp".into(),
                name: "self-tcp".into(),
                vip_v4: vip_tcp,
                listen_port: 443,
                proto: ServiceProto::Tcp,
                target: ServiceTargetWire::Loopback {
                    port: 8443,
                    bind_ip: None,
                },
                allowed_source_ips: [gateway_ip].into_iter().collect(),
                revision: 1,
            },
        );
        table.insert(
            ServiceInterceptKey {
                vip_v4: vip_udp,
                proto: ServiceProto::Udp,
                listen_port: 5353,
            },
            ServiceInterceptRule {
                service_id: "self-udp".into(),
                name: "self-udp".into(),
                vip_v4: vip_udp,
                listen_port: 5353,
                proto: ServiceProto::Udp,
                target: ServiceTargetWire::Loopback {
                    port: udp_port,
                    bind_ip: None,
                },
                allowed_source_ips: [gateway_ip].into_iter().collect(),
                revision: 1,
            },
        );
        split.set_service_rules(table);

        tokio::spawn(async move {
            while let Some(mut acc) = accept_rx.recv().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = acc.stream.read(&mut buf).await
                        && n > 0
                    {
                        let mut out = b"self-tcp:".to_vec();
                        out.extend_from_slice(&buf[..n]);
                        let _ = acc.stream.write_all(&out).await;
                        let _ = acc.stream.shutdown().await;
                    }
                });
            }
        });

        let mut s = local_ns
            .handle
            .connect(SocketAddr::from((vip_tcp, 443)))
            .await
            .expect("local gateway TCP connect to own VIP");
        s.write_all(b"hello").await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"self-tcp:hello");

        let mut u = local_ns.handle.udp_bind().await.unwrap();
        u.send_to(b"ping", SocketAddr::from((vip_udp, 5353)))
            .await
            .unwrap();
        let (rx, from) = tokio::time::timeout(Duration::from_secs(3), u.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx, b"self-udp:ping");
        assert_eq!(from, SocketAddr::from((vip_udp, 5353)));

        // Nothing targeting our own hosted Service VIP may escape toward WireGuard.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), split.read_packet())
                .await
                .is_err(),
            "local self-consumption traffic must NOT leak onto SplitTun outbound WG queue"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_loopback_respects_explicit_bind_ip_and_rejects_unix_socket() {
        // Explicit IPv4 loopback bind_ip (127.0.0.2)
        let backend_v4 = tokio::net::UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let port_v4 = backend_v4.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = backend_v4.recv_from(&mut buf).await {
                let mut r = b"v4-bind:".to_vec();
                r.extend_from_slice(&buf[..n]);
                let _ = backend_v4.send_to(&r, peer).await;
            }
        });

        // Explicit IPv6 loopback bind_ip (::1)
        let backend_v6 = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let port_v6 = backend_v6.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = backend_v6.recv_from(&mut buf).await {
                let mut r = b"v6-bind:".to_vec();
                r.extend_from_slice(&buf[..n]);
                let _ = backend_v6.send_to(&r, peer).await;
            }
        });

        let (out_tx, mut out_rx) = mpsc::channel(16);
        let mux = ServiceUdpMux::new(out_tx, 16, Duration::from_secs(30));
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 70);

        mux.dispatch(ServiceUdpPacket {
            rule: ServiceInterceptRule {
                service_id: "s-v4".into(),
                name: "s-v4".into(),
                vip_v4: vip,
                listen_port: 5000,
                proto: ServiceProto::Udp,
                target: ServiceTargetWire::Loopback {
                    port: port_v4,
                    bind_ip: Some("127.0.0.2".into()),
                },
                allowed_source_ips: [client_ip].into_iter().collect(),
                revision: 1,
            },
            vip_v4: vip,
            listen_port: 5000,
            src_v4: client_ip,
            src_port: 40001,
            is_v6: false,
            payload: b"hi".to_vec(),
        })
        .await;

        let pkt4 = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ihl4 = usize::from(pkt4[0] & 0x0f) * 4;
        assert_eq!(&pkt4[ihl4 + 8..], b"v4-bind:hi");

        mux.dispatch(ServiceUdpPacket {
            rule: ServiceInterceptRule {
                service_id: "s-v6".into(),
                name: "s-v6".into(),
                vip_v4: vip,
                listen_port: 5001,
                proto: ServiceProto::Udp,
                target: ServiceTargetWire::Loopback {
                    port: port_v6,
                    bind_ip: Some("::1".into()),
                },
                allowed_source_ips: [client_ip].into_iter().collect(),
                revision: 1,
            },
            vip_v4: vip,
            listen_port: 5001,
            src_v4: client_ip,
            src_port: 40002,
            is_v6: false,
            payload: b"hi6".to_vec(),
        })
        .await;

        let pkt6 = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ihl6 = usize::from(pkt6[0] & 0x0f) * 4;
        assert_eq!(&pkt6[ihl6 + 8..], b"v6-bind:hi6");

        // UnixSocket on UDP must be explicitly rejected and counted as dropped.
        let unix_err = dial_udp_target(&ServiceTargetWire::UnixSocket {
            path: "/tmp/nonexistent.sock".into(),
        })
        .await
        .unwrap_err();
        assert_eq!(unix_err.kind(), io::ErrorKind::InvalidInput);
        let before_drops = mux.dropped_sessions();
        mux.dispatch(ServiceUdpPacket {
            rule: ServiceInterceptRule {
                service_id: "s-unix".into(),
                name: "s-unix".into(),
                vip_v4: vip,
                listen_port: 5002,
                proto: ServiceProto::Udp,
                target: ServiceTargetWire::UnixSocket {
                    path: "/tmp/nonexistent.sock".into(),
                },
                allowed_source_ips: [client_ip].into_iter().collect(),
                revision: 1,
            },
            vip_v4: vip,
            listen_port: 5002,
            src_v4: client_ip,
            src_port: 40003,
            is_v6: false,
            payload: b"bad".to_vec(),
        })
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mux.dropped_sessions(), before_drops + 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_netstack_compact_listeners_zero_hz_idle_and_shuts_down_when_empty() {
        let (mock, _seen) = mock_os_tun();
        let split = SplitTun::wrap_services(
            mock as Arc<dyn TunIo>,
            Ipv4Addr::new(100, 64, 0, 1),
            10,
            1280,
        );

        // Install 25 distinct TCP listening ports (previously 25 * 4 MiB = 100 MiB!).
        let mut table = ServiceInterceptTable::new();
        let mut allowed = HashSet::new();
        allowed.insert(Ipv4Addr::new(100, 64, 0, 2));
        for i in 0..25u16 {
            let port = 8000 + i;
            let vip = Ipv4Addr::new(100, 64, 10, (i + 1) as u8);
            table.insert(
                ServiceInterceptKey {
                    vip_v4: vip,
                    proto: ServiceProto::Tcp,
                    listen_port: port,
                },
                ServiceInterceptRule {
                    service_id: format!("svc-{i}"),
                    name: format!("svc-{i}"),
                    vip_v4: vip,
                    listen_port: port,
                    proto: ServiceProto::Tcp,
                    target: ServiceTargetWire::Loopback {
                        port,
                        bind_ip: None,
                    },
                    allowed_source_ips: allowed.clone(),
                    revision: 1,
                },
            );
        }
        split.set_service_rules(table);

        // Wait for SyncPorts to arm listeners.
        let ns = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let maybe = split.svc.service_ns.lock().unwrap().clone();
                if let Some(ns) = maybe
                    && ns.total_tcp_buf_bytes.load(Ordering::Acquire) > 0
                {
                    break ns;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("ServiceNetstack must arm listeners");

        // 25 ports * 1 listener * <=256 KiB = <=6.4 MiB (16x-32x below legacy 100 MiB).
        let allocated = ns.total_tcp_buf_bytes.load(Ordering::Acquire);
        assert!(
            allocated <= 25 * (SVC_TCP_RX_BUF + SVC_TCP_TX_BUF) as u64,
            "25 ports should preallocate at most 1 compact listener/port, got {allocated} bytes"
        );

        // Settle, then assert 0 idle timer wakeups over 250ms (was 20 Hz = ~5 ticks).
        tokio::time::sleep(Duration::from_millis(40)).await;
        let before_ticks = ns.poll_ticks.load(Ordering::Acquire);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let after_ticks = ns.poll_ticks.load(Ordering::Acquire);
        assert_eq!(
            after_ticks, before_ticks,
            "idle ServiceNetstack must park at 0 Hz (saw {} wakeups)",
            after_ticks - before_ticks
        );

        // Removing all services must shut down ServiceNetstack and clear its slot.
        split.set_service_rules(ServiceInterceptTable::new());
        tokio::time::timeout(Duration::from_secs(2), async {
            while ns.is_alive() || split.svc.service_ns.lock().unwrap().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("ServiceNetstack must shut down cleanly when desired_ports is empty");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_tun_preserves_write_packets_and_read_packets_batching() {
        struct RecordingBatchTun {
            read_batches: Mutex<VecDeque<Vec<Vec<u8>>>>,
            write_calls: std::sync::Mutex<Vec<Vec<Vec<u8>>>>,
        }

        #[async_trait]
        impl TunIo for RecordingBatchTun {
            async fn read_packet(&self) -> io::Result<Vec<u8>> {
                std::future::pending().await
            }
            async fn read_packets(&self, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
                if let Some(batch) = self.read_batches.lock().await.pop_front() {
                    out.extend(batch);
                    return Ok(());
                }
                std::future::pending().await
            }
            async fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
                self.write_calls
                    .lock()
                    .unwrap()
                    .push(vec![packet.to_vec()]);
                Ok(())
            }
            async fn write_packets(&self, packets: &mut Vec<Vec<u8>>) -> io::Result<()> {
                self.write_calls
                    .lock()
                    .unwrap()
                    .push(packets.drain(..).collect());
                Ok(())
            }
        }

        let self_ip = Ipv4Addr::new(100, 64, 0, 1);
        let peer_ip = Ipv4Addr::new(100, 64, 0, 2);
        let vip_ip = Ipv4Addr::new(100, 64, 99, 1);

        let p0 = tcp_packet_v4(peer_ip, 50000, self_ip, 8080, smoltcp::wire::TcpControl::Syn, 1, None, &[]);
        let p1 = tcp_packet_v4(peer_ip, 50001, self_ip, 8081, smoltcp::wire::TcpControl::Syn, 1, None, &[]);
        let p2 = tcp_packet_v4(peer_ip, 50002, self_ip, 8082, smoltcp::wire::TcpControl::Syn, 1, None, &[]);
        // Unauthorized packet to Service VIP: intercepted and dropped by SplitTun.
        let intercepted_svc = tcp_packet_v4(
            Ipv4Addr::new(100, 64, 0, 99),
            51000,
            vip_ip,
            443,
            smoltcp::wire::TcpControl::Syn,
            1,
            None,
            &[],
        );

        let inner = Arc::new(RecordingBatchTun {
            read_batches: Mutex::new(VecDeque::from([vec![p0.clone(), p1.clone(), p2.clone()]])),
            write_calls: std::sync::Mutex::new(Vec::new()),
        });
        let split = SplitTun::wrap_services(inner.clone() as Arc<dyn TunIo>, self_ip, 10, 1280);

        let mut table = ServiceInterceptTable::new();
        table.insert(
            ServiceInterceptKey {
                vip_v4: vip_ip,
                proto: ServiceProto::Tcp,
                listen_port: 443,
            },
            ServiceInterceptRule {
                service_id: "svc-batch".into(),
                name: "svc-batch".into(),
                vip_v4: vip_ip,
                listen_port: 443,
                proto: ServiceProto::Tcp,
                target: ServiceTargetWire::Loopback {
                    port: 8443,
                    bind_ip: None,
                },
                allowed_source_ips: [peer_ip].into_iter().collect(),
                revision: 1,
            },
        );
        split.set_service_rules(table);

        // Inbound write_packets with mixed pass-through + intercepted packet must
        // coalesce all pass-through packets into ONE inner.write_packets call in order.
        let mut burst = vec![p0.clone(), intercepted_svc, p1.clone(), p2.clone()];
        split.write_packets(&mut burst).await.unwrap();
        assert_eq!(split.unauthorized_drops(), 1);
        {
            let calls = inner.write_calls.lock().unwrap();
            assert_eq!(
                calls.len(),
                1,
                "pass-through packets must reach inner.write_packets in a single GRO batch"
            );
            assert_eq!(calls[0], vec![p0.clone(), p1.clone(), p2.clone()]);
        }

        // Outbound read_packets must drain the batched egress run from Pump A.
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while got.len() < 3 {
                split.read_packets(&mut got).await.unwrap();
            }
        })
        .await
        .expect("read_packets must yield batched egress packets");
        assert_eq!(got, vec![p0, p1, p2]);
    }

    #[test]
    fn service_tcp_socket_uses_shared_policy_and_raised_buffers() {
        assert_eq!(SVC_TCP_RX_BUF, 512 * 1024);
        assert_eq!(SVC_TCP_TX_BUF, 512 * 1024);
        assert_eq!(SVC_TCP_CONSTRAINED_BUF, 64 * 1024);
        let policy = super::super::netstack::TcpSocketPolicy::from_env();
        let sock = ServicePollLoop::new_tcp_socket_sized(64 * 1024, 64 * 1024);
        assert_eq!(sock.congestion_control(), policy.cc);
        assert_eq!(sock.rack_enabled(), policy.rack);
        assert_eq!(sock.tlp_enabled(), policy.tlp);
        assert_eq!(
            sock.ack_delay(),
            Some(smoltcp::time::Duration::from_millis(policy.ack_delay_ms))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_tun_idle_direct_fast_path_and_dynamic_reload_without_lost_wakeups() {
        use smoltcp::wire::{TcpControl, TcpPacket, TcpRepr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct ControllableBatchTun {
            rx: Mutex<mpsc::UnboundedReceiver<Vec<Vec<u8>>>>,
            read_calls: AtomicU64,
        }

        #[async_trait]
        impl TunIo for ControllableBatchTun {
            async fn read_packet(&self) -> io::Result<Vec<u8>> {
                self.read_calls.fetch_add(1, Ordering::Relaxed);
                let mut rx = self.rx.lock().await;
                let mut batch = rx
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::other("controllable tun closed"))?;
                Ok(batch.remove(0))
            }

            async fn read_packets(&self, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
                self.read_calls.fetch_add(1, Ordering::Relaxed);
                let mut rx = self.rx.lock().await;
                let batch = rx
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::other("controllable tun closed"))?;
                out.extend(batch);
                Ok(())
            }

            async fn write_packet(&self, _packet: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }

        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 88);
        let listen_port = 8443u16;

        let (inner_tx, inner_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(ControllableBatchTun {
            rx: Mutex::new(inner_rx),
            read_calls: AtomicU64::new(0),
        });
        let split = SplitTun::wrap_services(inner.clone() as Arc<dyn TunIo>, gateway_ip, 10, 1280);
        let mut accept_rx = split.take_service_tcp_rx().await.unwrap();

        // 1. Idle (0 services): zero-hop Direct fast-path, 0 background pumps!
        assert!(split.is_direct_tx_fast_path());
        assert_eq!(split.live_pump_count_for_test(), 0);
        assert_eq!(inner.read_calls.load(Ordering::Relaxed), 0);

        let p0 = tcp_packet_v4(gateway_ip, 50000, client_ip, 9000, TcpControl::Syn, 1, None, &[]);
        let p1 = tcp_packet_v4(gateway_ip, 50001, client_ip, 9001, TcpControl::Syn, 2, None, &[]);
        inner_tx.send(vec![p0.clone(), p1.clone()]).unwrap();
        let mut got = Vec::new();
        split.read_packets(&mut got).await.unwrap();
        assert_eq!(got, vec![p0, p1]);
        assert_eq!(
            inner.read_calls.load(Ordering::Relaxed),
            1,
            "direct fast-path must call inner.read_packets once with zero Pump A hop"
        );
        assert_eq!(split.live_pump_count_for_test(), 0);

        // 2. Park a reader on `split.read_packets()` while `inner` stays completely
        //    silent, THEN dynamically add a Service VIP rule (0 -> 1 transition!).
        let split_reader = split.clone();
        let parked_read = tokio::spawn(async move {
            let mut batch = Vec::new();
            split_reader.read_packets(&mut batch).await.unwrap();
            batch
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        let make_rule_table = || {
            let mut table = ServiceInterceptTable::new();
            table.insert(
                ServiceInterceptKey {
                    vip_v4: vip,
                    proto: ServiceProto::Tcp,
                    listen_port,
                },
                ServiceInterceptRule {
                    service_id: "svc-reload".into(),
                    name: "svc-reload".into(),
                    vip_v4: vip,
                    listen_port,
                    proto: ServiceProto::Tcp,
                    target: ServiceTargetWire::Loopback {
                        port: 8443,
                        bind_ip: None,
                    },
                    allowed_source_ips: [client_ip].into_iter().collect(),
                    revision: 1,
                },
            );
            table
        };
        split.set_service_rules(make_rule_table());
        assert!(!split.is_direct_tx_fast_path());

        let echo_task = tokio::spawn(async move {
            if let Some(mut acc) = accept_rx.recv().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = acc.stream.read(&mut buf).await
                    && n > 0
                {
                    let mut reply = b"ok:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = acc.stream.write_all(&reply).await;
                    // Hold stream open until revoked by empty rule reload!
                    let mut drain = [0u8; 16];
                    let _ = acc.stream.read(&mut drain).await;
                }
            }
        });

        // Remote SYN arrives; parked reader must wake and emit SYN-ACK immediately
        // even though `inner` never delivered another packet!
        let syn = tcp_packet_v4(client_ip, 42000, vip, listen_port, TcpControl::Syn, 1000, None, &[]);
        split.write_packet(&syn).await.unwrap();
        let syn_ack_batch = tokio::time::timeout(Duration::from_secs(3), parked_read)
            .await
            .expect("0->1 reload must wake parked read_packets without losing a wakeup")
            .unwrap();
        let caps = ChecksumCapabilities::default();
        let syn_ack_pkt = syn_ack_batch
            .into_iter()
            .find(|pkt| {
                Ipv4Packet::new_checked(pkt)
                    .ok()
                    .and_then(|ip| TcpPacket::new_checked(ip.payload()).ok())
                    .is_some_and(|t| t.syn() && t.ack())
            })
            .expect("expected SYN-ACK from lazily activated ServiceNetstack");
        let ip = Ipv4Packet::new_checked(&syn_ack_pkt).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        let syn_ack_repr = TcpRepr::parse(
            &tcp,
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
            &caps,
        )
        .unwrap();
        let srv_seq = syn_ack_repr.seq_number.0;

        // Complete handshake + send payload -> receive echoed reply.
        let ack = tcp_packet_v4(
            client_ip,
            42000,
            vip,
            listen_port,
            TcpControl::None,
            1001,
            Some(srv_seq + 1),
            &[],
        );
        let data = tcp_packet_v4(
            client_ip,
            42000,
            vip,
            listen_port,
            TcpControl::Psh,
            1001,
            Some(srv_seq + 1),
            b"ping",
        );
        split.write_packet(&ack).await.unwrap();
        split.write_packet(&data).await.unwrap();

        let mut echoed = None;
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut batch = Vec::new();
            while echoed.is_none() {
                batch.clear();
                split.read_packets(&mut batch).await.unwrap();
                for pkt in batch.drain(..) {
                    if let Ok(ip) = Ipv4Packet::new_checked(&pkt)
                        && let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                        && let Ok(repr) = TcpRepr::parse(
                            &tcp,
                            &IpAddress::Ipv4(ip.src_addr()),
                            &IpAddress::Ipv4(ip.dst_addr()),
                            &caps,
                        )
                        && !repr.payload.is_empty()
                    {
                        echoed = Some(repr.payload.to_vec());
                    }
                }
            }
        })
        .await
        .expect("service TCP echo must flow after dynamic 0->1 reload");
        assert_eq!(echoed.as_deref(), Some(b"ok:ping".as_slice()));

        // 3. Remove all services (1 -> 0): must revoke open connection (emit RST)
        //    AND return `SplitTun` to the zero-hop Direct fast-path!
        split.set_service_rules(ServiceInterceptTable::new());
        assert!(split.is_direct_tx_fast_path());

        let mut saw_rst = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut batch = Vec::new();
            while !saw_rst {
                batch.clear();
                split.read_packets(&mut batch).await.unwrap();
                for pkt in batch.drain(..) {
                    if let Ok(ip) = Ipv4Packet::new_checked(&pkt)
                        && let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                        && tcp.rst()
                    {
                        saw_rst = true;
                    }
                }
            }
        })
        .await
        .expect("revocation RST must still flush cleanly after 1->0 transition");
        let _ = tokio::time::timeout(Duration::from_secs(2), echo_task).await;

        // 4. Rapid toggle `0 -> 1 -> 0 -> 1 -> 0`, then verify Direct fast-path
        //    still delivers inner packets cleanly with zero lost wakeups.
        for _ in 0..3 {
            split.set_service_rules(make_rule_table());
            split.set_service_rules(ServiceInterceptTable::new());
        }
        assert!(split.is_direct_tx_fast_path());
        tokio::time::sleep(Duration::from_millis(30)).await;

        let p2 = tcp_packet_v4(gateway_ip, 50002, client_ip, 9002, TcpControl::Syn, 3, None, &[]);
        inner_tx.send(vec![p2.clone()]).unwrap();
        let mut after_batch = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), split.read_packets(&mut after_batch))
            .await
            .expect("direct fast-path must resume cleanly after service removal")
            .unwrap();
        assert_eq!(after_batch, vec![p2]);
    }

    #[tokio::test]
    async fn split_tun_rapid_zero_one_zero_toggle_delivers_queued_egress_immediately() {
        use smoltcp::wire::TcpControl;

        struct SilentSignalingTun {
            entered: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl TunIo for SilentSignalingTun {
            async fn read_packet(&self) -> io::Result<Vec<u8>> {
                self.entered.notify_one();
                std::future::pending().await
            }

            async fn read_packets(&self, _out: &mut Vec<Vec<u8>>) -> io::Result<()> {
                self.entered.notify_one();
                std::future::pending().await
            }

            async fn write_packet(&self, _packet: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }

        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 99);
        let make_rule_table = || {
            let mut table = ServiceInterceptTable::new();
            table.insert(
                ServiceInterceptKey {
                    vip_v4: vip,
                    proto: ServiceProto::Tcp,
                    listen_port: 8443,
                },
                ServiceInterceptRule {
                    service_id: "svc-toggle".into(),
                    name: "svc-toggle".into(),
                    vip_v4: vip,
                    listen_port: 8443,
                    proto: ServiceProto::Tcp,
                    target: ServiceTargetWire::Loopback {
                        port: 8443,
                        bind_ip: None,
                    },
                    allowed_source_ips: [client_ip].into_iter().collect(),
                    revision: 1,
                },
            );
            table
        };

        // Case 1: parked `read_packets` captures `listen_out = false` at gen 0,
        // then synchronous `0 -> 1 -> 0` completes before the reader polls again.
        let entered_batch = Arc::new(tokio::sync::Notify::new());
        let inner_batch = Arc::new(SilentSignalingTun {
            entered: entered_batch.clone(),
        });
        let split_batch =
            SplitTun::wrap_services(inner_batch as Arc<dyn TunIo>, gateway_ip, 10, 1280);
        let reader_split = split_batch.clone();
        let reader = tokio::spawn(async move {
            let mut batch = Vec::new();
            reader_split.read_packets(&mut batch).await.unwrap();
            batch
        });
        entered_batch.notified().await;

        let queued_rst =
            tcp_packet_v4(vip, 8443, client_ip, 45000, TcpControl::Rst, 1, None, &[]);
        // No `.await` between these three calls on a current_thread runtime guarantees
        // the parked reader never observes `active == true` (only gen 0 -> gen 2).
        split_batch.set_service_rules(make_rule_table());
        split_batch
            .svc_egress_tx
            .try_send(queued_rst.clone())
            .unwrap();
        split_batch.set_service_rules(ServiceInterceptTable::new());
        assert!(split_batch.is_direct_tx_fast_path());

        let got = tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .expect("rapid 0->1->0 toggle must wake parked read_packets and drain queued egress")
            .unwrap();
        assert_eq!(got, vec![queued_rst.clone()]);

        // Case 2: identical rapid `0 -> 1 -> 0` race for single-packet `read_packet`.
        let entered_single = Arc::new(tokio::sync::Notify::new());
        let inner_single = Arc::new(SilentSignalingTun {
            entered: entered_single.clone(),
        });
        let split_single =
            SplitTun::wrap_services(inner_single as Arc<dyn TunIo>, gateway_ip, 10, 1280);
        let reader_split2 = split_single.clone();
        let reader2 = tokio::spawn(async move { reader_split2.read_packet().await.unwrap() });
        entered_single.notified().await;

        split_single.set_service_rules(make_rule_table());
        split_single
            .svc_egress_tx
            .try_send(queued_rst.clone())
            .unwrap();
        split_single.set_service_rules(ServiceInterceptTable::new());
        assert!(split_single.is_direct_tx_fast_path());

        let got_single = tokio::time::timeout(Duration::from_secs(2), reader2)
            .await
            .expect("rapid 0->1->0 toggle must wake parked read_packet and drain queued egress")
            .unwrap();
        assert_eq!(got_single, queued_rst);
    }

    #[tokio::test]
    async fn split_tun_contended_inner_read_lock_does_not_strand_service_replies() {
        use smoltcp::wire::TcpControl;

        struct IdleSignalingTun {
            entered: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl TunIo for IdleSignalingTun {
            async fn read_packet(&self) -> io::Result<Vec<u8>> {
                self.entered.notify_one();
                std::future::pending().await
            }

            async fn read_packets(&self, _out: &mut Vec<Vec<u8>>) -> io::Result<()> {
                self.entered.notify_one();
                std::future::pending().await
            }

            async fn write_packet(&self, _packet: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }

        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 101);
        let make_rule_table = || {
            let mut table = ServiceInterceptTable::new();
            table.insert(
                ServiceInterceptKey {
                    vip_v4: vip,
                    proto: ServiceProto::Tcp,
                    listen_port: 8443,
                },
                ServiceInterceptRule {
                    service_id: "svc-lock-race".into(),
                    name: "svc-lock-race".into(),
                    vip_v4: vip,
                    listen_port: 8443,
                    proto: ServiceProto::Tcp,
                    target: ServiceTargetWire::Loopback {
                        port: 8443,
                        bind_ip: None,
                    },
                    allowed_source_ips: [client_ip].into_iter().collect(),
                    revision: 1,
                },
            );
            table
        };

        // Case 1: `read_packets` observed `!pump_active` and hit a contended
        // `inner_read_lock` when services activate (0 -> 1); must break out to
        // `out_rx` immediately instead of waiting for `inner_read_lock`.
        let entered = Arc::new(tokio::sync::Notify::new());
        let inner = Arc::new(IdleSignalingTun {
            entered: entered.clone(),
        });
        let split = SplitTun::wrap_services(inner as Arc<dyn TunIo>, gateway_ip, 10, 1280);
        let held = split.inner_read_lock.lock().await;
        let reader_split = split.clone();
        let reader = tokio::spawn(async move {
            let mut batch = Vec::new();
            reader_split.read_packets(&mut batch).await.unwrap();
            batch
        });
        while split.read_state.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }

        let reply1 =
            tcp_packet_v4(vip, 8443, client_ip, 45100, TcpControl::Syn, 10, Some(1), &[]);
        split.set_service_rules(make_rule_table());
        split.svc_egress_tx.try_send(reply1.clone()).unwrap();

        let got1 = tokio::time::timeout(Duration::from_millis(100), reader)
            .await
            .expect("read_packets must break out of contended inner_read_lock on activation (< 100ms)")
            .unwrap();
        assert_eq!(got1, vec![reply1]);

        // Case 2: release the guard so real Pump A acquires `inner_read_lock`
        // and parks indefinitely on the idle physical TUN; queued service
        // replies in `out_rx` must still be delivered immediately (< 100ms).
        drop(held);
        tokio::time::timeout(Duration::from_millis(100), entered.notified())
            .await
            .expect("Pump A must acquire inner_read_lock and enter idle inner.read_packets");
        assert!(
            split.inner_read_lock.try_lock().is_err(),
            "Pump A must hold inner_read_lock while awaiting idle physical TUN"
        );

        let reply2 =
            tcp_packet_v4(vip, 8443, client_ip, 45101, TcpControl::Psh, 20, Some(2), b"hi");
        split.svc_egress_tx.try_send(reply2.clone()).unwrap();
        // Verify that even if a reader observed pre-activation `observed_gen = 0`
        // just before Pump A acquired `inner_read_lock`, lock acquisition breaks
        // out immediately to `ModeChanged` instead of waiting on Pump A.
        {
            let mut state = split.read_state.lock().await;
            let SplitReadState {
                out_rx,
                mode_rx,
                dead_rx,
            } = &mut *state;
            let acquired = tokio::time::timeout(
                Duration::from_millis(100),
                split.acquire_direct_inner_read_lock(out_rx, mode_rx, dead_rx, 0, false),
            )
            .await
            .expect("acquire_direct_inner_read_lock must not block on Pump A (< 100ms)");
            assert!(
                matches!(acquired, DirectLockAcquire::ModeChanged),
                "already-active mode must immediately break out of inner_read_lock wait"
            );
        }
        let mut batch2 = Vec::new();
        tokio::time::timeout(Duration::from_millis(100), split.read_packets(&mut batch2))
            .await
            .expect("read_packets must deliver queued service reply while Pump A holds inner_read_lock (< 100ms)")
            .unwrap();
        assert_eq!(batch2, vec![reply2]);
        assert!(
            split.inner_read_lock.try_lock().is_err(),
            "Pump A must still hold inner_read_lock on idle physical TUN"
        );

        // Case 3: back in Direct mode (`1 -> 0`) with `ever_active_tx == true`,
        // a late service reply / RST queued in `out_rx` must be delivered
        // immediately (< 100ms) even if `inner_read_lock` is still contended.
        split.set_service_rules(ServiceInterceptTable::new());
        assert!(split.is_direct_tx_fast_path());
        let held_direct = tokio::time::timeout(
            Duration::from_millis(100),
            split.inner_read_lock.lock(),
        )
        .await
        .expect("deactivated Pump A must release inner_read_lock promptly");
        let reader_split3 = split.clone();
        let reader3 = tokio::spawn(async move {
            let mut batch = Vec::new();
            reader_split3.read_packets(&mut batch).await.unwrap();
            batch
        });
        while split.read_state.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
        let late_rst =
            tcp_packet_v4(vip, 8443, client_ip, 45102, TcpControl::Rst, 30, None, &[]);
        split.svc_egress_tx.try_send(late_rst.clone()).unwrap();
        let got3 = tokio::time::timeout(Duration::from_millis(100), reader3)
            .await
            .expect("read_packets must deliver out_rx while inner_read_lock is contended (< 100ms)")
            .unwrap();
        assert_eq!(got3, vec![late_rst]);
        drop(held_direct);

        // Case 4: identical activation race for single-packet `read_packet`.
        let entered_single = Arc::new(tokio::sync::Notify::new());
        let inner_single = Arc::new(IdleSignalingTun {
            entered: entered_single.clone(),
        });
        let split_single =
            SplitTun::wrap_services(inner_single as Arc<dyn TunIo>, gateway_ip, 10, 1280);
        let held_single = split_single.inner_read_lock.lock().await;
        let reader_single_split = split_single.clone();
        let reader_single = tokio::spawn(async move { reader_single_split.read_packet().await.unwrap() });
        while split_single.read_state.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }

        let reply_single =
            tcp_packet_v4(vip, 8443, client_ip, 45103, TcpControl::Syn, 40, Some(3), &[]);
        split_single.set_service_rules(make_rule_table());
        split_single
            .svc_egress_tx
            .try_send(reply_single.clone())
            .unwrap();
        let got_single = tokio::time::timeout(Duration::from_millis(100), reader_single)
            .await
            .expect("read_packet must break out of contended inner_read_lock on activation (< 100ms)")
            .unwrap();
        assert_eq!(got_single, reply_single);
        drop(held_single);
    }
}
