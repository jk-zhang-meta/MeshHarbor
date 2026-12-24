// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Userspace TCP/IP stack (netstack) — the overlay's OS-free twin.
//!
//! [`SystemTun`](super::tun::SystemTun) hands the overlay's IP packets to the
//! OS kernel via a real TUN device, which means the OS routing table decides
//! where overlay traffic goes — and on a full-tunnel corporate VPN (Check
//! Point) that table is exactly what the VPN captures. The netstack removes the
//! OS from the overlay data path entirely: it terminates the overlay CIDR's
//! TCP/UDP/ICMP **in userspace** with [smoltcp], so there is no OS route for the
//! VPN to hijack and no TUN device it can see.
//!
//! ```text
//!            app (SOCKS front)                overlay peers
//!                  │  connect(100.64.0.5:3389)      ▲
//!                  ▼                                 │ WG ciphertext
//!         ┌──────────────────┐  IP pkts   ┌──────────┴─────────┐
//!         │  Netstack        │───────────▶│ NetstackTun(TunIo) │──▶ run_bridge
//!         │  (smoltcp poll   │◀───────────│  out_rx / in_tx    │◀── WgDevice
//!         │   loop actor)    │  IP pkts   └────────────────────┘
//!         └──────────────────┘
//! ```
//!
//! The [`NetstackTun`] is a drop-in [`TunIo`](super::tun::TunIo): the WG
//! [`bridge`](super::bridge) pumps it exactly like the real device
//! (`read_packet` = "the next IP packet the stack wants to send into the mesh";
//! `write_packet` = "an IP packet that arrived from the mesh, feed it to the
//! stack"). Apps reach the mesh through [`NetstackHandle::connect`], which opens
//! a smoltcp TCP socket to an overlay address; the SYN rides the WG carriers to
//! the owning peer and the established stream is surfaced as an
//! [`AsyncRead`]+[`AsyncWrite`] [`NsTcpStream`] a SOCKS front can
//! [`copy_bidirectional`](tokio::io::copy_bidirectional) against.
//!
//! **Concurrency model.** smoltcp is sans-I/O and not `Sync`, so a single
//! **poll-loop task** owns the [`Interface`] + [`SocketSet`] + the
//! [`NetstackDevice`] and is the sole mutator of stack state. Everything else —
//! the TUN read/write halves, the app-facing sockets — talks to it over
//! channels, and a shared [`Notify`] wakes it whenever there is new work
//! (an inbound packet, an app write, a control request). This is the standard
//! "netstack actor" shape.
//!
//! Scope: TCP `connect` (the SOCKS-CONNECT backend) + `listen`, UDP via
//! [`NetstackHandle::udp_bind`] (the SOCKS UDP-ASSOCIATE backend — one socket
//! per association, sending to arbitrary overlay peers), and ICMP
//! [`NetstackHandle::ping`] (an OS-free reachability probe). The iface also
//! auto-answers inbound echo requests, so a netstack host is itself pingable.
//! All three ride the same device + poll loop.
//!
//! [smoltcp]: https://docs.rs/smoltcp

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::task::AtomicWaker;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress, IpCidr,
    IpEndpoint, IpListenEndpoint,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::{debug, trace, warn};

use super::tun::TunIo;

/// Per-socket smoltcp RECEIVE buffer default on standard hosts (4 MiB).
/// Sized to cover WAN BDP (e.g. 500 Mbit/s × 60 ms ≈ 3.75 MiB) under BBRv1 +
/// RACK + TLP while still governed by the hard global ceiling
/// ([`MAX_TOTAL_TCP_BUF_DEFAULT`] = 128 MiB) and 50% adaptive halving in
/// [`PollLoop::plan_tcp_socket_bufs_with_target`].
/// Constrained/router hosts default further down to [`TCP_CONSTRAINED_BUF`]
/// (256 KiB/direction) and a tighter 8 MiB global ceiling
/// ([`MAX_TOTAL_TCP_BUF_CONSTRAINED`]).
/// `OVERLAY_NETSTACK_TCP_RX_BUF` overrides it ([`TCP_BUF_MIN`]..=[`TCP_BUF_MAX`]).
const TCP_RX_BUF: usize = 4 * 1024 * 1024;
/// Per-socket smoltcp SEND buffer default on standard hosts (4 MiB).
/// Constrained/router hosts default to [`TCP_CONSTRAINED_BUF`] (256 KiB).
/// `OVERLAY_NETSTACK_TCP_TX_BUF` overrides it.
const TCP_TX_BUF: usize = 4 * 1024 * 1024;
/// Conservative per-direction TCP socket buffer default on constrained/router
/// hosts (OpenWrt musl, <=512 MiB RAM, or `OVERLAY_NETSTACK_LOW_MEM=1`).
const TCP_CONSTRAINED_BUF: usize = 256 * 1024;
/// Lightweight per-direction TCP socket buffer for short-lived latency and
/// reachability probes (32 KiB RX + 32 KiB TX = 64 KiB total per socket).
const TCP_LIGHTWEIGHT_BUF: usize = 32 * 1024;
const TCP_BUF_MIN: usize = 16 * 1024;
const TCP_BUF_MAX: usize = 16 * 1024 * 1024;
/// Default global ceiling on total smoltcp TCP RX+TX buffer bytes across all
/// live sockets (listening, connecting, established) in one [`Netstack`].
const MAX_TOTAL_TCP_BUF_DEFAULT: usize = 128 * 1024 * 1024;
/// Tighter global TCP buffer ceiling for constrained/router hosts (~100 MiB RAM).
const MAX_TOTAL_TCP_BUF_CONSTRAINED: usize = 8 * 1024 * 1024;
const MAX_TOTAL_TCP_BUF_MIN: usize = 2 * TCP_BUF_MIN;
const MAX_TOTAL_TCP_BUF_MAX: usize = 256 * 1024 * 1024;
/// Bounded packet queue depth for each direction of [`NetstackTun`] (in packets).
const PACKET_QUEUE_CAP_DEFAULT: usize = 512;
const PACKET_QUEUE_CAP_CONSTRAINED: usize = 256;

/// Memory and queue bounds for a [`Netstack`] instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetstackConfig {
    /// Target per-socket smoltcp TCP RX buffer size (bytes).
    pub tcp_rx_buf: usize,
    /// Target per-socket smoltcp TCP TX buffer size (bytes).
    pub tcp_tx_buf: usize,
    /// Hard global byte ceiling across all live TCP sockets (RX + TX) in this stack.
    pub max_total_tcp_buf_bytes: usize,
    /// Bounded packet queue capacity (in packets) for inbound and outbound TUN queues.
    pub packet_queue_cap: usize,
}

impl NetstackConfig {
    /// Build configuration from environment / host memory profile.
    pub fn from_env() -> Self {
        let constrained = crate::env::is_constrained_memory_host();
        let default_rx = if constrained {
            TCP_CONSTRAINED_BUF
        } else {
            TCP_RX_BUF
        };
        let default_tx = if constrained {
            TCP_CONSTRAINED_BUF
        } else {
            TCP_TX_BUF
        };
        let default_max_total = if constrained {
            MAX_TOTAL_TCP_BUF_CONSTRAINED
        } else {
            MAX_TOTAL_TCP_BUF_DEFAULT
        };
        let default_pkt_cap = if constrained {
            PACKET_QUEUE_CAP_CONSTRAINED
        } else {
            PACKET_QUEUE_CAP_DEFAULT
        };
        let tcp_rx_buf = tcp_buf("OVERLAY_NETSTACK_TCP_RX_BUF", default_rx);
        let tcp_tx_buf = tcp_buf("OVERLAY_NETSTACK_TCP_TX_BUF", default_tx);
        let max_total_tcp_buf_bytes = crate::env::node_env("OVERLAY_NETSTACK_MAX_TCP_MEM_BYTES")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| (MAX_TOTAL_TCP_BUF_MIN..=MAX_TOTAL_TCP_BUF_MAX).contains(n))
            .unwrap_or(default_max_total)
            .max(tcp_rx_buf.saturating_add(tcp_tx_buf).min(MAX_TOTAL_TCP_BUF_MAX));
        Self {
            tcp_rx_buf,
            tcp_tx_buf,
            max_total_tcp_buf_bytes,
            packet_queue_cap: default_pkt_cap,
        }
    }

    /// Preset for router / constrained-memory (~100 MiB RAM) environments.
    pub const fn constrained() -> Self {
        Self {
            tcp_rx_buf: TCP_CONSTRAINED_BUF,
            tcp_tx_buf: TCP_CONSTRAINED_BUF,
            max_total_tcp_buf_bytes: MAX_TOTAL_TCP_BUF_CONSTRAINED,
            packet_queue_cap: PACKET_QUEUE_CAP_CONSTRAINED,
        }
    }

    fn normalized(mut self) -> Self {
        self.tcp_rx_buf = self.tcp_rx_buf.clamp(TCP_BUF_MIN, TCP_BUF_MAX);
        self.tcp_tx_buf = self.tcp_tx_buf.clamp(TCP_BUF_MIN, TCP_BUF_MAX);
        self.max_total_tcp_buf_bytes = self
            .max_total_tcp_buf_bytes
            .clamp(MAX_TOTAL_TCP_BUF_MIN, MAX_TOTAL_TCP_BUF_MAX);
        self.packet_queue_cap = self.packet_queue_cap.max(16);
        self
    }
}

impl Default for NetstackConfig {
    fn default() -> Self {
        Self::from_env()
    }
}
/// The floor under the netstack TCP retransmission timeout in ms (the
/// vendored smoltcp's `set_min_rto`): Linux's `TCP_RTO_MIN` and gVisor's, not
/// RFC 6298's 1 s, which idles a connection for 20 round trips on every
/// timeout of a lossy 50 ms path. `OVERLAY_NETSTACK_TCP_MIN_RTO_MS` overrides
/// it within [`TCP_MIN_RTO_RANGE`]; 1000 restores the RFC floor.
const TCP_MIN_RTO_MS: u64 = 200;
const TCP_MIN_RTO_RANGE: std::ops::RangeInclusive<u64> = 10..=1000;
/// For how long into an outage (ms) a thin netstack TCP stream, one with
/// less than four segments' worth in flight, resends at the same RTO before
/// the timer starts doubling (the vendored smoltcp's `set_linear_timeouts`;
/// Linux's `tcp_thin_linear_timeouts` allows six such timeouts). An SSH or
/// remote-desktop control stream has nothing to shed by backing off, and the
/// backoff is what decides how long it stalls after its carrier fails over:
/// the resends land at 1, 3, 7 and 15 x RTO, so a path healed 2.3 s after a
/// relay froze was not used until 3.5-4.6 s (field, 2026-11-12, RTO
/// 0.23-0.31 s). Linear, the next resend is at most one RTO after the path
/// heals, for any outage up to this long. `OVERLAY_NETSTACK_TCP_LINEAR_MS`
/// overrides it within [`TCP_LINEAR_MS_MAX`]; `0` restores the backoff on
/// every timeout.
const TCP_LINEAR_MS: u64 = 4_000;
const TCP_LINEAR_MS_MAX: u64 = 10_000;
/// Delayed-ACK timer on standard hosts (down from smoltcp's 10 ms default so
/// BBR delivery-rate sampling and RTT estimation stay sharp without excessive
/// ACK traffic). Constrained/router hosts keep 10 ms.
const TCP_ACK_DELAY_MS: u64 = 2;
const TCP_ACK_DELAY_CONSTRAINED_MS: u64 = 10;
/// Max bytes moved between a smoltcp socket buffer and an app channel in one
/// chunk — bounds per-copy allocation and keeps chunks SCTP-friendly.
const CHUNK: usize = 16 * 1024;
/// Depth of each app⇄stack byte channel (in chunks). Backpressure kicks in
/// past this; the smoltcp window then closes and the peer slows.
const CHAN_CAP: usize = 32;
/// First ephemeral local port handed to outbound connects (IANA dynamic range).
const EPHEMERAL_BASE: u16 = 49152;
/// Default connect timeout — smoltcp will retransmit SYNs for far longer, but
/// an app expects a bounded failure when the peer is unreachable. Raised to
/// 30 s so high-RTT weak links and mid-connect carrier failover can complete
/// TCP SYN/SYN-ACK handshakes cleanly.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time a passive listener may stay in `SynReceived` waiting for the
/// client's final ACK before it is aborted and the port is re-armed. Prevents a
/// single half-open handshake from wedging inbound SSH/p2pctl acceptance while
/// tolerating high-RTT/roaming clients.
const PASSIVE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Grace window to flush queued outbound bytes + FIN when the app writes a
/// final reply (e.g. `p2pctl::serve_conn`) and immediately drops `NsTcpStream`.
const CLOSE_LINGER_TIMEOUT: Duration = Duration::from_secs(5);
/// Default TCP keepalive probe interval and dead-peer timeout so orphaned
/// half-open sockets (each holding up to 16 MiB of buffers) are reaped.
const TCP_KEEPALIVE_SECS: u64 = 30;
const TCP_TIMEOUT_SECS: u64 = 120;
/// Per-UDP-socket payload ring (each direction). A UDP association funnels every
/// datagram the app addresses through one socket, so give it a healthy buffer;
/// datagrams past it are dropped at the IP layer (UDP is lossy).
const UDP_BUF: usize = 64 * 1024;
/// Per-UDP-socket datagram-metadata slots (each direction).
const UDP_META: usize = 64;
/// Depth of each app⇄stack UDP datagram channel. Backpressures (not drops) past
/// this — a full channel just stalls delivery until the app drains it.
const UDP_CHAN_CAP: usize = 256;
/// ICMP socket buffers — `ping` is low-volume, so a few packets suffice.
const ICMP_BUF: usize = 4 * 1024;
const ICMP_META: usize = 8;
/// Payload carried in each echo request (the peer echoes it back verbatim).
const PING_PAYLOAD: &[u8] = b"meshharbor-netstack-ping";

use super::router::OVERLAY_V6_ONLINK_PREFIX;
/// Overlay-v6 derivation lives in [`super::router`] (compiled under plain
/// `overlay`, where the crypto-router unmaps derived-v6 destinations); this
/// re-export keeps `netstack::derive_overlay_v6` working for existing callers.
pub use super::router::derive_overlay_v6;

// ===========================================================================
// Device — a smoltcp `phy::Device` backed by two packet queues.
// ===========================================================================

/// smoltcp's link layer, wired to the overlay instead of a NIC. Owned solely by
/// the poll loop, so it needs no interior locking: inbound packets (from the
/// mesh) are pushed onto `rx` before each poll; outbound packets smoltcp emits
/// are handed to `out_tx` (drained by [`NetstackTun::read_packet`]).
struct NetstackDevice {
    rx: VecDeque<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    out_backpressured: Arc<AtomicBool>,
    mtu: usize,
}

impl NetstackDevice {
    fn try_reserve_tx(&self) -> Option<mpsc::Permit<'_, Vec<u8>>> {
        match self.out_tx.try_reserve() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Full(())) => {
                // Set flag with SeqCst before re-checking once so a concurrent
                // drain in `NetstackTun::read_packet` cannot miss the wake.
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

/// Owns one received packet; smoltcp borrows it immutably to parse.
struct NsRxToken(Vec<u8>);
/// Carries a pre-reserved outbound channel permit so smoltcp only allocates
/// and emits a packet when the bounded outbound queue has capacity.
struct NsTxToken<'a>(mpsc::Permit<'a, Vec<u8>>);

impl RxToken for NsRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for NsTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.send(buf);
        r
    }
}

impl Device for NetstackDevice {
    type RxToken<'a> = NsRxToken;
    type TxToken<'a> = NsTxToken<'a>;

    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx.is_empty() {
            return None;
        }
        match self.out_tx.try_reserve() {
            Ok(permit) => {
                let pkt = self.rx.pop_front()?;
                Some((NsRxToken(pkt), NsTxToken(permit)))
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                self.out_backpressured.store(true, Ordering::SeqCst);
                let permit = self.out_tx.try_reserve().ok()?;
                let pkt = self.rx.pop_front()?;
                Some((NsRxToken(pkt), NsTxToken(permit)))
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                let _ = self.rx.pop_front();
                None
            }
        }
    }

    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        self.try_reserve_tx().map(NsTxToken)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ===========================================================================
// TUN seam — the `TunIo` the WG bridge pumps.
// ===========================================================================

/// The netstack presented as a [`TunIo`]. `read_packet` yields packets the
/// stack wants on the wire (overlay-bound); `write_packet` injects packets that
/// arrived from the mesh and nudges the poll loop to process them.
pub struct NetstackTun {
    out_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    out_backpressured: Arc<AtomicBool>,
    in_tx: mpsc::Sender<Vec<u8>>,
    in_drops: AtomicU64,
    wake: Arc<Notify>,
    #[cfg(test)]
    poll_ticks: Arc<AtomicU64>,
    #[cfg(test)]
    total_tcp_buf_bytes: Arc<AtomicUsize>,
}

impl NetstackTun {
    /// Count of inbound mesh packets dropped because the bounded netstack RX
    /// queue was full (tail-drop NIC backpressure instead of unbounded growth).
    pub fn inbound_drops(&self) -> u64 {
        self.in_drops.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn poll_ticks_for_test(&self) -> u64 {
        self.poll_ticks.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn total_tcp_buf_bytes_for_test(&self) -> usize {
        self.total_tcp_buf_bytes.load(Ordering::Acquire)
    }

    fn wake_if_backpressured(&self) {
        if self.out_backpressured.swap(false, Ordering::SeqCst) {
            self.wake.notify_one();
        }
    }
}

#[async_trait]
impl TunIo for NetstackTun {
    async fn read_packet(&self) -> io::Result<Vec<u8>> {
        let pkt = self
            .out_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("netstack outbound channel closed"))?;
        self.wake_if_backpressured();
        Ok(pkt)
    }

    async fn read_packets(&self, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        let mut rx = self.out_rx.lock().await;
        let first = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::other("netstack outbound channel closed"))?;
        out.push(first);
        for _ in 0..63 {
            match rx.try_recv() {
                Ok(pkt) => out.push(pkt),
                Err(_) => break,
            }
        }
        drop(rx);
        self.wake_if_backpressured();
        Ok(())
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
        match self.in_tx.try_reserve() {
            Ok(permit) => {
                permit.send(packet.to_vec());
                self.wake.notify_one();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                // Bounded NIC RX ring tail-drop: prevents unbounded RAM growth
                // and avoids head-of-line blocking the shared WG inbound pump.
                self.in_drops.fetch_add(1, Ordering::Relaxed);
                self.wake.notify_one();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                Err(io::Error::other("netstack inbound channel closed"))
            }
        }
    }
}

// ===========================================================================
// Control plane — app requests to the poll loop.
// ===========================================================================

enum Control {
    Connect {
        dst: SocketAddr,
        buf_override: Option<(usize, usize)>,
        resp: oneshot::Sender<io::Result<NsTcpStream>>,
    },
    Listen {
        port: u16,
        accepted: mpsc::Sender<NsTcpStream>,
    },
    /// The [`NsListener`] for `port` was dropped: stop listening on it.
    Unlisten { port: u16 },
    UdpBind {
        resp: oneshot::Sender<io::Result<NsUdpSocket>>,
    },
    Ping {
        dst: IpAddr,
        /// Fires with the measured round-trip time when the echo reply lands.
        resp: oneshot::Sender<Duration>,
    },
    /// Carrier healed / promoted / recovered: wake the stack immediately and
    /// nudge idle established sockets with a keepalive probe so stalled peer
    /// ACKs resume without waiting out idle timers.
    PokeCarrierHeal,
}

/// App-facing handle to a running netstack. Cheap to clone; each clone can open
/// connections concurrently (all serialised through the one poll loop).
#[derive(Clone)]
pub struct NetstackHandle {
    ctl: mpsc::Sender<Control>,
    wake: Arc<Notify>,
}

impl NetstackHandle {
    /// Open a TCP connection to an overlay address. Resolves once the smoltcp
    /// handshake completes (or errors / times out). This is the SOCKS-CONNECT
    /// backend: the returned [`NsTcpStream`] is [`AsyncRead`]+[`AsyncWrite`].
    pub async fn connect(&self, dst: SocketAddr) -> io::Result<NsTcpStream> {
        self.connect_with_bufs(dst, None).await
    }

    /// Open a lightweight TCP connection to an overlay address sized for
    /// short-lived latency/reachability probes (`32 KiB RX + 32 KiB TX = 64 KiB`
    /// clamped to `[TCP_BUF_MIN, TCP_BUF_MAX]`), preventing concurrent probes
    /// from exhausting the shared global TCP buffer ceiling.
    pub async fn connect_lightweight(&self, dst: SocketAddr) -> io::Result<NsTcpStream> {
        self.connect_with_bufs(dst, Some((TCP_LIGHTWEIGHT_BUF, TCP_LIGHTWEIGHT_BUF)))
            .await
    }

    async fn connect_with_bufs(
        &self,
        dst: SocketAddr,
        buf_override: Option<(usize, usize)>,
    ) -> io::Result<NsTcpStream> {
        struct WakeOnCancel<'a> {
            wake: &'a Notify,
            armed: bool,
        }
        impl Drop for WakeOnCancel<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.wake.notify_one();
                }
            }
        }

        let (resp, rx) = oneshot::channel();
        self.ctl
            .send(Control::Connect {
                dst,
                buf_override,
                resp,
            })
            .await
            .map_err(|_| io::Error::other("netstack poll loop gone"))?;
        let mut cancel_wake = WakeOnCancel {
            wake: &self.wake,
            armed: true,
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, rx).await {
            Ok(Ok(res)) => {
                cancel_wake.armed = false;
                res
            }
            Ok(Err(_)) => {
                cancel_wake.armed = false;
                Err(io::Error::other("netstack dropped the connect request"))
            }
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("netstack connect to {dst} timed out"),
            )),
        }
    }

    /// Listen on an overlay TCP port and accept connections. Primarily exercises
    /// the inbound path in tests; a real deployment mostly uses [`connect`].
    ///
    /// [`connect`]: NetstackHandle::connect
    pub async fn listen(&self, port: u16) -> io::Result<NsListener> {
        let (accepted, rx) = mpsc::channel(CHAN_CAP);
        self.ctl
            .send(Control::Listen { port, accepted })
            .await
            .map_err(|_| io::Error::other("netstack poll loop gone"))?;
        Ok(NsListener {
            rx,
            port,
            ctl: self.ctl.clone(),
            wake: self.wake.clone(),
        })
    }

    /// Bind a UDP socket on an ephemeral overlay port. The returned
    /// [`NsUdpSocket`] can `send_to` any overlay address and `recv_from`
    /// whoever replies — the datagram backend for a SOCKS5 UDP ASSOCIATE.
    pub async fn udp_bind(&self) -> io::Result<NsUdpSocket> {
        let (resp, rx) = oneshot::channel();
        self.ctl
            .send(Control::UdpBind { resp })
            .await
            .map_err(|_| io::Error::other("netstack poll loop gone"))?;
        rx.await
            .map_err(|_| io::Error::other("netstack dropped the udp_bind request"))?
    }

    /// Send an ICMP echo request to an overlay address and resolve with the
    /// round-trip time once the reply lands. `Err(TimedOut)` if no reply arrives
    /// within `timeout`. The OS-free reachability probe for a netstack host,
    /// which can't use the OS `ping` (there's no OS route to the overlay).
    pub async fn ping(&self, dst: IpAddr, timeout: Duration) -> io::Result<Duration> {
        let (resp, rx) = oneshot::channel();
        self.ctl
            .send(Control::Ping { dst, resp })
            .await
            .map_err(|_| io::Error::other("netstack poll loop gone"))?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(rtt)) => Ok(rtt),
            // Sender dropped ⇒ the request couldn't be emitted (unaddressable).
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::HostUnreachable,
                format!("netstack could not send ping to {dst}"),
            )),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("ping to {dst} timed out"),
            )),
        }
    }

    /// Notify the userspace TCP stack that an underlying overlay carrier just
    /// healed, promoted, or rebuilt. Non-blocking; wakes the poll loop and
    /// nudges live sockets immediately so traffic resumes without waiting out
    /// idle keepalive timers.
    pub fn notify_carrier_healed(&self) {
        let _ = self.ctl.try_send(Control::PokeCarrierHeal);
        self.wake.notify_one();
    }
}

/// Yields inbound connections to a listened port, in arrival order.
pub struct NsListener {
    rx: mpsc::Receiver<NsTcpStream>,
    port: u16,
    ctl: mpsc::Sender<Control>,
    wake: Arc<Notify>,
}

impl Drop for NsListener {
    /// Dropping the listener stops listening: the queue is closed first, so the
    /// poll loop sees it gone, then the loop is told to close the idle socket
    /// rather than accept the next connection onto a queue nobody reads.
    fn drop(&mut self) {
        self.rx.close();
        let _ = self.ctl.try_send(Control::Unlisten { port: self.port });
        self.wake.notify_one();
    }
}

impl NsListener {
    /// Next accepted connection, or `None` once the netstack shuts down.
    pub async fn accept(&mut self) -> Option<NsTcpStream> {
        self.rx.recv().await
    }
}

// ===========================================================================
// UDP socket — the datagram backend for SOCKS5 UDP ASSOCIATE.
// ===========================================================================

/// The send half of an [`NsUdpSocket`], cheaply cloneable so a relay loop can
/// hold it to `send_to` while `recv_from` borrows the socket in the same
/// `select!`.
#[derive(Clone)]
pub struct NsUdpSender {
    to_stack: Option<mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    wake: Arc<Notify>,
}

impl Drop for NsUdpSender {
    fn drop(&mut self) {
        self.to_stack = None;
        self.wake.notify_one();
    }
}

impl NsUdpSender {
    /// Queue `data` for delivery to `dst` over the overlay. Applies
    /// backpressure once the channel to the stack is full (rather than
    /// silently dropping), then nudges the poll loop to flush it.
    pub async fn send_to(&self, data: &[u8], dst: SocketAddr) -> io::Result<()> {
        let Some(tx) = self.to_stack.as_ref() else {
            return Err(io::Error::other("netstack udp socket closed"));
        };
        tx.send((dst, data.to_vec()))
            .await
            .map_err(|_| io::Error::other("netstack udp socket closed"))?;
        self.wake.notify_one();
        Ok(())
    }
}

/// A UDP socket inside the netstack. Datagrams shuttle to/from the poll loop
/// over bounded channels: the stack sends them to arbitrary overlay peers and
/// delivers replies back with their source address. One socket backs one SOCKS
/// UDP association (it is connectionless — every datagram carries its own dst).
pub struct NsUdpSocket {
    tx: NsUdpSender,
    from_stack: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    local_port: u16,
}

impl Drop for NsUdpSocket {
    fn drop(&mut self) {
        self.from_stack.close();
        self.tx.to_stack = None;
        self.tx.wake.notify_one();
    }
}

impl NsUdpSocket {
    /// A cloneable send handle (see [`NsUdpSender`]).
    pub fn sender(&self) -> NsUdpSender {
        self.tx.clone()
    }

    /// Send a datagram to `dst` (convenience for `self.sender().send_to`).
    pub async fn send_to(&self, data: &[u8], dst: SocketAddr) -> io::Result<()> {
        self.tx.send_to(data, dst).await
    }

    /// The next datagram delivered from the overlay, with its source address.
    /// `Err` once the netstack shuts down.
    pub async fn recv_from(&mut self) -> io::Result<(Vec<u8>, SocketAddr)> {
        self.from_stack
            .recv()
            .await
            .map(|(src, data)| (data, src))
            .ok_or_else(|| io::Error::other("netstack udp socket closed"))
    }

    /// The ephemeral overlay port this socket is bound to.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }
}

// ===========================================================================
// Stream — the AsyncRead/AsyncWrite the app drives.
// ===========================================================================

/// One established TCP connection inside the netstack, as an
/// [`AsyncRead`]+[`AsyncWrite`] handle. Bytes shuttle to/from the poll loop over
/// bounded channels: reads pull chunks the stack delivered; writes push chunks
/// the stack will segment onto the wire. Dropping the stream aborts the socket;
/// [`poll_shutdown`](AsyncWrite::poll_shutdown) half-closes it (FIN).
pub struct NsTcpStream {
    /// Stack → app. `None`/closed ⇒ EOF (peer FIN or socket gone).
    from_stack: mpsc::Receiver<Vec<u8>>,
    /// Leftover of a delivered chunk not yet fully copied into a read buffer.
    read_rem: Vec<u8>,
    read_off: usize,
    /// App → stack. `None` after shutdown (its drop tells the stack to FIN).
    to_stack: Option<mpsc::Sender<Vec<u8>>>,
    /// Woken by the stack when `to_stack` drains, so a backpressured writer
    /// re-polls.
    write_waker: Arc<AtomicWaker>,
    /// Nudge the poll loop after an app read/write so it refills/flushes.
    wake: Arc<Notify>,
    peer: SocketAddr,
}

impl Drop for NsTcpStream {
    /// The stack aborts a stream its app dropped; close both channels BEFORE
    /// waking so the poll loop immediately observes the closed halves even when
    /// parked with zero idle timer.
    fn drop(&mut self) {
        self.from_stack.close();
        self.to_stack = None;
        self.wake.notify_one();
    }
}

impl NsTcpStream {
    /// The overlay address this stream is connected to (or accepted from).
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl AsyncRead for NsTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        // Drain any leftover from a previous chunk first.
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
            // Channel closed ⇒ clean EOF (0 bytes filled).
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for NsTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(tx) = this.to_stack.as_ref() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        let n = buf.len().min(CHUNK);
        match tx.try_reserve() {
            Ok(permit) => {
                permit.send(buf[..n].to_vec());
                this.wake.notify_one();
                Poll::Ready(Ok(n))
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                // Register for a wake when the stack drains a slot, then re-check
                // once so a concurrent drain cannot lose the wakeup.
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
        // Bytes are queued to the stack; the wire flush is the stack's job.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Dropping the sender signals the stack to FIN once its queue drains.
        this.to_stack = None;
        this.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

// ===========================================================================
// Poll loop — the single owner of smoltcp state.
// ===========================================================================

/// Stack-side bookkeeping for one established connection (keyed by its
/// [`SocketHandle`] in [`PollLoop::conns`]).
struct Conn {
    /// Stack → app. `None` after we've signalled EOF (dropped to close it).
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    /// True once the remote peer half-closed and all inbound bytes were drained
    /// (distinguishes clean peer EOF from the app dropping its read half early).
    peer_eof: bool,
    /// App → stack.
    from_app: mpsc::Receiver<Vec<u8>>,
    /// A chunk pulled from `from_app` but not yet fully written into smoltcp.
    pending: Option<Vec<u8>>,
    pending_off: usize,
    write_waker: Arc<AtomicWaker>,
    app_write_closed: bool,
    fin_sent: bool,
    /// Set once the app dropped both halves while outbound bytes were still
    /// queued in smoltcp, so we flush gracefully up to [`CLOSE_LINGER_TIMEOUT`]
    /// instead of aborting and dropping the final reply.
    app_drop_linger_since: Option<Instant>,
}

/// A connect awaiting its handshake; fires `resp` on Established / failure.
/// Keyed by its [`SocketHandle`] in [`PollLoop::pending_connect`].
struct PendingConnect {
    resp: Option<oneshot::Sender<io::Result<NsTcpStream>>>,
    dst: SocketAddr,
    started: Instant,
}

/// A listening socket; each accepted connection is sent on `accepted`, then a
/// fresh listening socket is armed for the same port (single-backlog accept).
/// Keyed by its [`SocketHandle`] in [`PollLoop::pending_listen`].
struct PendingListen {
    port: u16,
    accepted: mpsc::Sender<NsTcpStream>,
    syn_received_since: Option<Instant>,
}

/// Stack-side bookkeeping for one UDP socket (keyed by its [`SocketHandle`] in
/// [`PollLoop::udp_conns`]).
struct UdpConn {
    /// Stack → app: `(source addr, datagram)`.
    to_app: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    /// App → stack: `(destination addr, datagram)`.
    from_app: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    /// A datagram pulled from `from_app` but not yet accepted by smoltcp's tx
    /// buffer (transient backpressure); retried next pass.
    pending: Option<(SocketAddr, Vec<u8>)>,
    app_send_closed: bool,
    /// Datagrams dropped because they do not fit the overlay MTU, and when
    /// that was last logged.
    oversize_drops: u64,
    oversize_logged: Option<std::time::Instant>,
}

/// The largest UDP payload to `dst` that fits one overlay packet of `mtu`
/// bytes. The stack does not fragment, so a larger datagram is lost.
fn max_udp_payload(mtu: usize, dst: &SocketAddr) -> usize {
    let ip_header = if dst.is_ipv4() { 20 } else { 40 };
    mtu.saturating_sub(ip_header + 8)
}

struct PollLoop {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: NetstackDevice,
    in_rx: mpsc::Receiver<Vec<u8>>,
    ctl_rx: mpsc::Receiver<Control>,
    wake: Arc<Notify>,
    config: NetstackConfig,
    /// Tracked RX+TX buffer bytes per live TCP socket so `total_tcp_buf_bytes`
    /// never exceeds `config.max_total_tcp_buf_bytes`.
    socket_buf_bytes: HashMap<SocketHandle, usize>,
    total_tcp_buf_bytes: usize,
    /// Listeners awaiting TCP buffer budget headroom after a socket closes.
    deferred_listens: Vec<(u16, mpsc::Sender<NsTcpStream>)>,
    conns: HashMap<SocketHandle, Conn>,
    /// Reusable scratch handle list for [`Self::service_conns`] (avoids a
    /// per-poll `Vec<SocketHandle>` heap allocation on the hot path).
    conn_handles: Vec<SocketHandle>,
    pending_connect: HashMap<SocketHandle, PendingConnect>,
    pending_listen: HashMap<SocketHandle, PendingListen>,
    udp_conns: HashMap<SocketHandle, UdpConn>,
    /// The one ICMP socket (bound to `ping_ident`) that all pings ride.
    icmp: SocketHandle,
    /// ICMP echo identifier for our outgoing pings — a per-instance random value
    /// so a peer's own ping socket never intercepts our request (and vice-versa;
    /// its iface auto-answers instead).
    ping_ident: u16,
    /// In-flight pings: echo `seq_no` → (send time, waiter). Resolved with the
    /// RTT when the matching echo reply arrives.
    pending_pings: HashMap<u16, (Instant, oneshot::Sender<Duration>)>,
    next_ping_seq: u16,
    next_port: u16,
    base: Instant,
    /// This iface's derived overlay v6 (`fd72:6f6f:6d6c::<self-v4>`), the source
    /// address for the ICMPv6 echo pseudo-header checksum.
    self_v6: Ipv6Addr,
    #[cfg(test)]
    poll_ticks: Arc<AtomicU64>,
    #[cfg(test)]
    total_tcp_buf_bytes_obs: Arc<AtomicUsize>,
}

/// Shared TCP congestion/recovery/ACK-delay policy used by both the main
/// overlay [`Netstack`] and [`super::split_tun`]'s dynamic Service VIP stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TcpSocketPolicy {
    pub cc: tcp::CongestionControl,
    pub pacing: bool,
    pub sack: bool,
    pub rack: bool,
    pub tlp: bool,
    pub min_rto_ms: u64,
    pub linear_ms: u64,
    pub ack_delay_ms: u64,
}

impl TcpSocketPolicy {
    pub(super) fn from_env() -> Self {
        Self::from_env_for_host(crate::env::is_constrained_memory_host())
    }

    pub(super) fn from_env_for_host(constrained: bool) -> Self {
        Self::resolve(
            constrained,
            crate::env::node_env("OVERLAY_NETSTACK_TCP_CC").as_deref(),
            tcp_pacing(),
            tcp_sack(),
            crate::env::flag("OVERLAY_NETSTACK_TCP_RACK", !constrained),
            crate::env::flag("OVERLAY_NETSTACK_TCP_TLP", !constrained),
            tcp_min_rto_ms(),
            tcp_linear_ms(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve(
        constrained: bool,
        cc_raw: Option<&str>,
        pacing: bool,
        sack: bool,
        rack_pref: bool,
        tlp_pref: bool,
        min_rto_ms: u64,
        linear_ms: u64,
    ) -> Self {
        let cc = tcp_cc_for(cc_raw, constrained, pacing);
        let rack = sack && rack_pref;
        let tlp = sack && tlp_pref;
        let ack_delay_ms = if constrained {
            TCP_ACK_DELAY_CONSTRAINED_MS
        } else {
            TCP_ACK_DELAY_MS
        };
        Self {
            cc,
            pacing,
            sack,
            rack,
            tlp,
            min_rto_ms,
            linear_ms,
            ack_delay_ms,
        }
    }

    pub(super) fn apply(&self, sock: &mut tcp::Socket<'_>) {
        // Small SSH/SOCKS writes must keep reaching a recovered path while
        // older data is in flight, allowing normal ACK-driven TCP recovery.
        sock.set_nagle_enabled(false);
        sock.set_congestion_control(self.cc);
        sock.set_pacing_enabled(self.pacing);
        sock.set_sack_recovery_enabled(self.sack);
        sock.set_rack_enabled(self.rack);
        sock.set_tlp_enabled(self.tlp);
        sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(
            self.ack_delay_ms,
        )));
        sock.set_min_rto(smoltcp::time::Duration::from_millis(self.min_rto_ms));
        sock.set_linear_timeouts(smoltcp::time::Duration::from_millis(self.linear_ms));
    }
}

/// Resolve `OVERLAY_NETSTACK_TCP_CC` (`auto` | `bbr` | `cubic` | `reno` | `none`).
/// `auto` (the default) selects BBRv1 on standard hosts when pacing is enabled,
/// and falls back to CUBIC on constrained/router hosts or when pacing is
/// explicitly disabled. Explicit `bbr` also falls back to CUBIC when pacing is
/// disabled because unpaced BBR is unsupported.
fn tcp_cc_for(raw: Option<&str>, constrained: bool, pacing: bool) -> tcp::CongestionControl {
    match raw.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("none") => tcp::CongestionControl::None,
        Some(v) if v.eq_ignore_ascii_case("reno") => tcp::CongestionControl::Reno,
        Some(v) if v.eq_ignore_ascii_case("cubic") => tcp::CongestionControl::Cubic,
        Some(v) if v.eq_ignore_ascii_case("bbr") => {
            if pacing {
                tcp::CongestionControl::Bbr
            } else {
                warn!(
                    "OVERLAY_NETSTACK_TCP_CC=bbr requires pacing, but OVERLAY_NETSTACK_TCP_PACING=0; falling back to cubic"
                );
                tcp::CongestionControl::Cubic
            }
        }
        // `auto`, unset, or unrecognized -> auto policy.
        _ => {
            if !constrained && pacing {
                tcp::CongestionControl::Bbr
            } else {
                tcp::CongestionControl::Cubic
            }
        }
    }
}

/// The netstack TCP congestion controller (`OVERLAY_NETSTACK_TCP_CC`):
/// `auto` (default: BBRv1 on standard hosts when pacing is enabled, CUBIC on
/// constrained hosts or when pacing is off), `bbr`, `cubic`, `reno`, or `none`.
#[cfg(test)]
fn tcp_cc() -> tcp::CongestionControl {
    tcp_cc_for(
        crate::env::node_env("OVERLAY_NETSTACK_TCP_CC").as_deref(),
        crate::env::is_constrained_memory_host(),
        tcp_pacing(),
    )
}

/// The netstack TCP sender's pacing (the vendored smoltcp's
/// `set_pacing_enabled`): data leaves at gain × cwnd / srtt (or BBR's exact
/// pacing rate) instead of a whole window at once. ON unless
/// `OVERLAY_NETSTACK_TCP_PACING=0` (the kill switch).
fn tcp_pacing() -> bool {
    crate::env::flag("OVERLAY_NETSTACK_TCP_PACING", true)
}

/// The netstack TCP SACK loss recovery (the vendored smoltcp's
/// `set_sack_recovery_enabled`): a loss resends only the holes the peer's SACK
/// blocks reveal instead of everything after it (go-back-N), and the receiver
/// reports three blocks instead of one. ON unless `OVERLAY_NETSTACK_TCP_SACK=0`
/// (the kill switch). It is inert against a peer that does not negotiate SACK.
fn tcp_sack() -> bool {
    crate::env::flag("OVERLAY_NETSTACK_TCP_SACK", true)
}

/// [`TCP_MIN_RTO_MS`], or `OVERLAY_NETSTACK_TCP_MIN_RTO_MS` when in range.
fn tcp_min_rto_ms() -> u64 {
    crate::env::node_env("OVERLAY_NETSTACK_TCP_MIN_RTO_MS")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| TCP_MIN_RTO_RANGE.contains(ms))
        .unwrap_or(TCP_MIN_RTO_MS)
}

/// [`TCP_LINEAR_MS`], or `OVERLAY_NETSTACK_TCP_LINEAR_MS` when in range.
fn tcp_linear_ms() -> u64 {
    crate::env::node_env("OVERLAY_NETSTACK_TCP_LINEAR_MS")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| *ms <= TCP_LINEAR_MS_MAX)
        .unwrap_or(TCP_LINEAR_MS)
}

fn tcp_buf(name: &str, default: usize) -> usize {
    crate::env::node_env(name)
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| (TCP_BUF_MIN..=TCP_BUF_MAX).contains(n))
        .unwrap_or(default)
}

impl PollLoop {
    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.base.elapsed().as_micros() as i64)
    }

    fn ephemeral_port(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port = self.next_port.checked_add(1).unwrap_or(EPHEMERAL_BASE);
        p
    }

    #[cfg(test)]
    fn new_tcp_socket() -> tcp::Socket<'static> {
        let cfg = NetstackConfig::from_env();
        Self::new_tcp_socket_sized(cfg.tcp_rx_buf, cfg.tcp_tx_buf)
    }

    fn new_tcp_socket_sized(rx: usize, tx: usize) -> tcp::Socket<'static> {
        Self::new_tcp_socket_policy(rx, tx, TcpSocketPolicy::from_env())
    }

    fn new_tcp_socket_policy(
        rx: usize,
        tx: usize,
        policy: TcpSocketPolicy,
    ) -> tcp::Socket<'static> {
        // A buffer's pages are touched only as data flows through it, so an
        // idle socket stays cheap whatever the window.
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; rx]),
            tcp::SocketBuffer::new(vec![0u8; tx]),
        );
        policy.apply(&mut sock);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(TCP_KEEPALIVE_SECS)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(TCP_TIMEOUT_SECS)));
        sock
    }

    /// Choose `(rx, tx)` buffer sizes for a new TCP socket within the global
    /// `config.max_total_tcp_buf_bytes` ceiling, scaling down gracefully as
    /// concurrent socket count grows and returning `None` if even the minimum
    /// `2 * TCP_BUF_MIN` would exceed the cap.
    fn plan_tcp_socket_bufs(&self) -> Option<(usize, usize)> {
        self.plan_tcp_socket_bufs_with_target(self.config.tcp_rx_buf, self.config.tcp_tx_buf)
    }

    /// Choose `(rx, tx)` buffer sizes targeting `(target_rx, target_tx)`
    /// (clamped to `[TCP_BUF_MIN, TCP_BUF_MAX]`) while strictly respecting the
    /// global `config.max_total_tcp_buf_bytes` ceiling.
    fn plan_tcp_socket_bufs_with_target(
        &self,
        target_rx: usize,
        target_tx: usize,
    ) -> Option<(usize, usize)> {
        let remaining = self
            .config
            .max_total_tcp_buf_bytes
            .saturating_sub(self.total_tcp_buf_bytes);
        if remaining < 2 * TCP_BUF_MIN {
            return None;
        }
        let target_cap = if self.total_tcp_buf_bytes >= self.config.max_total_tcp_buf_bytes / 2 {
            (remaining / 2).max(2 * TCP_BUF_MIN).min(remaining)
        } else {
            remaining
        };
        let mut rx = target_rx.clamp(TCP_BUF_MIN, TCP_BUF_MAX);
        let mut tx = target_tx.clamp(TCP_BUF_MIN, TCP_BUF_MAX);
        while rx.saturating_add(tx) > target_cap && (rx > TCP_BUF_MIN || tx > TCP_BUF_MIN) {
            rx = (rx / 2).max(TCP_BUF_MIN);
            tx = (tx / 2).max(TCP_BUF_MIN);
        }
        if rx.saturating_add(tx) > remaining {
            let half = (remaining / 2).max(TCP_BUF_MIN);
            rx = half;
            tx = remaining.saturating_sub(half).max(TCP_BUF_MIN);
            if rx.saturating_add(tx) > remaining {
                return None;
            }
        }
        Some((rx, tx))
    }

    fn allocate_tcp_socket(&mut self) -> Option<(tcp::Socket<'static>, usize)> {
        let (rx, tx) = self.plan_tcp_socket_bufs()?;
        let sock = Self::new_tcp_socket_sized(rx, tx);
        Some((sock, rx + tx))
    }

    fn allocate_tcp_socket_with_target(
        &mut self,
        target_rx: usize,
        target_tx: usize,
    ) -> Option<(tcp::Socket<'static>, usize)> {
        let (rx, tx) = self.plan_tcp_socket_bufs_with_target(target_rx, target_tx)?;
        let sock = Self::new_tcp_socket_sized(rx, tx);
        Some((sock, rx + tx))
    }

    fn track_tcp_socket(&mut self, handle: SocketHandle, bytes: usize) {
        self.socket_buf_bytes.insert(handle, bytes);
        self.total_tcp_buf_bytes = self.total_tcp_buf_bytes.saturating_add(bytes);
        #[cfg(test)]
        self.total_tcp_buf_bytes_obs
            .store(self.total_tcp_buf_bytes, Ordering::Release);
    }

    fn remove_tcp_socket(&mut self, handle: SocketHandle) {
        if let Some(bytes) = self.socket_buf_bytes.remove(&handle) {
            self.total_tcp_buf_bytes = self.total_tcp_buf_bytes.saturating_sub(bytes);
            #[cfg(test)]
            self.total_tcp_buf_bytes_obs
                .store(self.total_tcp_buf_bytes, Ordering::Release);
        }
        self.sockets.remove(handle);
        self.try_arm_deferred_listeners();
    }

    fn try_arm_deferred_listeners(&mut self) {
        if self.deferred_listens.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.deferred_listens);
        for (port, accepted) in pending {
            if accepted.is_closed() {
                continue;
            }
            self.arm_listener(port, accepted);
        }
    }

    #[cfg(test)]
    fn new_tcp_socket_with(
        rx: usize,
        tx: usize,
        cc: tcp::CongestionControl,
        pacing: bool,
        sack: bool,
        min_rto_ms: u64,
    ) -> tcp::Socket<'static> {
        let bbr_defaults = matches!(cc, tcp::CongestionControl::Bbr);
        Self::new_tcp_socket_policy(
            rx,
            tx,
            TcpSocketPolicy {
                cc,
                pacing,
                sack,
                rack: sack && bbr_defaults,
                tlp: sack && bbr_defaults,
                min_rto_ms,
                linear_ms: 0,
                ack_delay_ms: if bbr_defaults {
                    TCP_ACK_DELAY_MS
                } else {
                    TCP_ACK_DELAY_CONSTRAINED_MS
                },
            },
        )
    }

    fn do_connect(
        &mut self,
        dst: SocketAddr,
        buf_override: Option<(usize, usize)>,
        resp: oneshot::Sender<io::Result<NsTcpStream>>,
    ) {
        let (target_rx, target_tx) = match buf_override {
            Some((rx, tx)) => (
                rx.min(self.config.tcp_rx_buf).clamp(TCP_BUF_MIN, TCP_BUF_MAX),
                tx.min(self.config.tcp_tx_buf).clamp(TCP_BUF_MIN, TCP_BUF_MAX),
            ),
            None => (self.config.tcp_rx_buf, self.config.tcp_tx_buf),
        };
        let Some((mut sock, buf_bytes)) =
            self.allocate_tcp_socket_with_target(target_rx, target_tx)
        else {
            warn!(
                %dst,
                total_tcp_buf_bytes = self.total_tcp_buf_bytes,
                cap = self.config.max_total_tcp_buf_bytes,
                "netstack: TCP buffer budget exhausted; refusing outbound connect"
            );
            let _ = resp.send(Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "netstack TCP buffer budget exhausted",
            )));
            return;
        };
        let local = IpListenEndpoint {
            addr: None,
            port: self.ephemeral_port(),
        };
        let remote = (IpAddress::from(dst.ip()), dst.port());
        let handle = self.sockets.add(sock_taken(&mut sock));
        self.track_tcp_socket(handle, buf_bytes);
        let cx = self.iface.context();
        match self
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(cx, remote, local)
        {
            Ok(()) => {
                self.pending_connect.insert(
                    handle,
                    PendingConnect {
                        resp: Some(resp),
                        dst,
                        started: Instant::now(),
                    },
                );
            }
            Err(e) => {
                self.remove_tcp_socket(handle);
                let _ = resp.send(Err(io::Error::other(format!("connect: {e}"))));
            }
        }
    }

    fn do_listen(&mut self, port: u16, accepted: mpsc::Sender<NsTcpStream>) {
        self.arm_listener(port, accepted);
    }

    /// Close `port`'s idle listening sockets whose [`NsListener`] is gone, so a
    /// SYN arriving next is refused. A live listener on the same port (its own
    /// queue still open) is untouched.
    fn do_unlisten(&mut self, port: u16) {
        self.deferred_listens
            .retain(|(p, tx)| !(*p == port && tx.is_closed()));
        let gone: Vec<SocketHandle> = self
            .pending_listen
            .iter()
            .filter(|(h, pl)| {
                pl.port == port
                    && pl.accepted.is_closed()
                    && self.sockets.get::<tcp::Socket>(**h).state() == tcp::State::Listen
            })
            .map(|(h, _)| *h)
            .collect();
        for h in gone {
            self.pending_listen.remove(&h);
            self.remove_tcp_socket(h);
        }
    }

    fn arm_listener(&mut self, port: u16, accepted: mpsc::Sender<NsTcpStream>) {
        let Some((mut sock, buf_bytes)) = self.allocate_tcp_socket() else {
            debug!(
                %port,
                total_tcp_buf_bytes = self.total_tcp_buf_bytes,
                cap = self.config.max_total_tcp_buf_bytes,
                "netstack: TCP buffer budget exhausted; deferring listener re-arm"
            );
            if !accepted.is_closed() {
                self.deferred_listens.push((port, accepted));
            }
            return;
        };
        if let Err(e) = sock.listen(port) {
            debug!(%port, error = %e, "netstack: listen failed");
            return;
        }
        let handle = self.sockets.add(sock);
        self.track_tcp_socket(handle, buf_bytes);
        self.pending_listen.insert(
            handle,
            PendingListen {
                port,
                accepted,
                syn_received_since: None,
            },
        );
    }

    fn do_udp_bind(&mut self, resp: oneshot::Sender<io::Result<NsUdpSocket>>) {
        let mut sock = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META],
                vec![0u8; UDP_BUF],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META],
                vec![0u8; UDP_BUF],
            ),
        );
        // Bind to a non-zero ephemeral port (smoltcp requires a bound local
        // port to send) on any of our addresses.
        let port = self.ephemeral_port();
        if let Err(e) = sock.bind(port) {
            let _ = resp.send(Err(io::Error::other(format!("udp bind: {e}"))));
            return;
        }
        let handle = self.sockets.add(sock);
        let (to_app, from_stack) = mpsc::channel(UDP_CHAN_CAP);
        let (to_stack, from_app) = mpsc::channel(UDP_CHAN_CAP);
        self.udp_conns.insert(
            handle,
            UdpConn {
                to_app,
                from_app,
                pending: None,
                app_send_closed: false,
                oversize_drops: 0,
                oversize_logged: None,
            },
        );
        let socket = NsUdpSocket {
            tx: NsUdpSender {
                to_stack: Some(to_stack),
                wake: self.wake.clone(),
            },
            from_stack,
            local_port: port,
        };
        let _ = resp.send(Ok(socket));
    }

    fn do_ping(&mut self, dst: IpAddr, resp: oneshot::Sender<Duration>) {
        let seq = self.next_ping_seq;
        self.next_ping_seq = self.next_ping_seq.wrapping_add(1);
        let Some(buf) = self.emit_echo_request(dst, seq) else {
            // Family not yet wired (v6 lands in the next commit) ⇒ drop `resp`
            // so `ping()` fails fast instead of hanging to the timeout.
            return;
        };
        let sock = self.sockets.get_mut::<icmp::Socket>(self.icmp);
        match sock.send_slice(&buf, IpAddress::from(dst)) {
            // Record the send time; `service_icmp` fires `resp` with the RTT when
            // the matching reply arrives.
            Ok(()) => {
                self.pending_pings.insert(seq, (Instant::now(), resp));
            }
            // Unaddressable / buffer full ⇒ drop `resp`; `ping()` errors at once.
            Err(e) => debug!(%dst, error = %e, "netstack: ping send failed"),
        }
    }

    /// Serialise an ICMP echo request (`seq`, our `ping_ident`, [`PING_PAYLOAD`])
    /// for `dst`'s address family into a fresh buffer. `None` if the family is
    /// not wired yet — v6 arrives with the dual-address iface in a follow-up.
    fn emit_echo_request(&self, dst: IpAddr, seq: u16) -> Option<Vec<u8>> {
        match dst {
            IpAddr::V4(_) => {
                let repr = Icmpv4Repr::EchoRequest {
                    ident: self.ping_ident,
                    seq_no: seq,
                    data: PING_PAYLOAD,
                };
                let mut buf = vec![0u8; repr.buffer_len()];
                repr.emit(
                    &mut Icmpv4Packet::new_unchecked(&mut buf),
                    &ChecksumCapabilities::default(),
                );
                Some(buf)
            }
            IpAddr::V6(dst6) => {
                let repr = Icmpv6Repr::EchoRequest {
                    ident: self.ping_ident,
                    seq_no: seq,
                    data: PING_PAYLOAD,
                };
                let mut buf = vec![0u8; repr.buffer_len()];
                // ICMPv6's checksum covers a pseudo-header (src + dst), unlike
                // v4. Emit with our derived v6 as source; the iface recomputes
                // the checksum on dispatch with the source it selects — the same
                // single v6 — so the two always agree.
                repr.emit(
                    &self.self_v6,
                    &dst6,
                    &mut Icmpv6Packet::new_unchecked(&mut buf),
                    &ChecksumCapabilities::default(),
                );
                Some(buf)
            }
        }
    }

    /// Build the paired stack-side [`Conn`] + app-side [`NsTcpStream`] for a
    /// freshly established socket.
    fn make_pair(&self, peer: SocketAddr) -> (Conn, NsTcpStream) {
        let (to_app, from_stack) = mpsc::channel(CHAN_CAP);
        let (to_stack, from_app) = mpsc::channel(CHAN_CAP);
        let write_waker = Arc::new(AtomicWaker::new());
        let conn = Conn {
            to_app: Some(to_app),
            peer_eof: false,
            from_app,
            pending: None,
            pending_off: 0,
            write_waker: write_waker.clone(),
            app_write_closed: false,
            fin_sent: false,
            app_drop_linger_since: None,
        };
        let stream = NsTcpStream {
            from_stack,
            read_rem: Vec::new(),
            read_off: 0,
            to_stack: Some(to_stack),
            write_waker,
            wake: self.wake.clone(),
            peer,
        };
        (conn, stream)
    }

    /// Promote pending connects/listens whose sockets have established, fail
    /// connects whose sockets died during the handshake, and reap canceled /
    /// timed-out active and passive handshakes so sockets cannot leak or wedge
    /// a listening port.
    fn promote_pending(&mut self) {
        let now = Instant::now();
        // Connects.
        let mut established = Vec::new();
        let mut failed = Vec::new();
        let mut canceled = Vec::new();
        for (h, pc) in self.pending_connect.iter() {
            let caller_gone = pc.resp.as_ref().is_none_or(oneshot::Sender::is_closed);
            let expired = now.saturating_duration_since(pc.started)
                > CONNECT_TIMEOUT + Duration::from_secs(2);
            if caller_gone || expired {
                canceled.push((*h, pc.dst));
                continue;
            }
            let s = self.sockets.get::<tcp::Socket>(*h);
            match s.state() {
                tcp::State::Established => established.push(*h),
                tcp::State::Closed => failed.push((*h, pc.dst)),
                _ => {}
            }
        }
        for (h, dst) in canceled {
            if let Some(mut pc) = self.pending_connect.remove(&h) {
                if let Some(resp) = pc.resp.take() {
                    let _ = resp.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("netstack connect to {dst} timed out"),
                    )));
                }
            }
            self.sockets.get_mut::<tcp::Socket>(h).abort();
            self.remove_tcp_socket(h);
            trace!(peer = %dst, "netstack: reaped canceled/timed-out pending connect");
        }
        for h in established {
            let mut pc = self.pending_connect.remove(&h).unwrap();
            let (conn, stream) = self.make_pair(pc.dst);
            self.conns.insert(h, conn);
            if let Some(resp) = pc.resp.take() {
                let _ = resp.send(Ok(stream));
            }
            trace!(peer = %pc.dst, "netstack: connect established");
        }
        for (h, dst) in failed {
            let mut pc = self.pending_connect.remove(&h).unwrap();
            self.remove_tcp_socket(h);
            if let Some(resp) = pc.resp.take() {
                let _ = resp.send(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("netstack connect to {dst} failed"),
                )));
            }
        }

        // Listens. Past SYN-RECEIVED a listener carries a connection, even
        // one the peer's FIN completed: with the handshake's last ACK lost,
        // one segment takes it SYN-RECEIVED → ESTABLISHED → CLOSE-WAIT
        // before this runs, and waiting for ESTABLISHED alone never re-armed
        // the port (field 2026-10-27, rf-a728a26325a1: after a lossy phase
        // every new connect to it was refused). One back at CLOSED — or stuck
        // in SYN-RECEIVED past `PASSIVE_HANDSHAKE_TIMEOUT` — is re-armed.
        let mut stale_listens = Vec::new();
        let mut ready = Vec::new();
        for (h, pl) in self.pending_listen.iter_mut() {
            let state = self.sockets.get::<tcp::Socket>(*h).state();
            match state {
                tcp::State::Listen => {
                    pl.syn_received_since = None;
                    if pl.accepted.is_closed() {
                        stale_listens.push(*h);
                    }
                }
                tcp::State::SynReceived => {
                    let since = *pl.syn_received_since.get_or_insert(now);
                    if pl.accepted.is_closed()
                        || now.saturating_duration_since(since) > PASSIVE_HANDSHAKE_TIMEOUT
                    {
                        stale_listens.push(*h);
                    }
                }
                _ => {
                    ready.push(*h);
                }
            }
        }
        for h in stale_listens {
            let pl = self.pending_listen.remove(&h).unwrap();
            let listening = !pl.accepted.is_closed();
            self.sockets.get_mut::<tcp::Socket>(h).abort();
            self.remove_tcp_socket(h);
            if listening {
                debug!(
                    port = pl.port,
                    "netstack: reaped half-open passive listener; re-arming"
                );
                self.arm_listener(pl.port, pl.accepted);
            }
        }
        for h in ready {
            let pl = self.pending_listen.remove(&h).unwrap();
            // A listener whose `NsListener` was dropped is not re-armed, so the
            // port stops listening instead of accepting into a closed queue.
            let listening = !pl.accepted.is_closed();
            if self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Closed {
                self.remove_tcp_socket(h);
                if listening {
                    self.arm_listener(pl.port, pl.accepted);
                }
                continue;
            }
            let peer = self
                .sockets
                .get::<tcp::Socket>(h)
                .remote_endpoint()
                .and_then(sockaddr_of)
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), pl.port));
            let (conn, stream) = self.make_pair(peer);
            self.conns.insert(h, conn);
            // Re-arm a fresh listener for the next connection before delivering.
            if listening {
                self.arm_listener(pl.port, pl.accepted.clone());
            }
            if pl.accepted.try_send(stream).is_err() {
                debug!(
                    port = pl.port,
                    "netstack: accept queue full/closed; dropping conn"
                );
            }
        }
    }

    /// Move bytes between smoltcp sockets and the app channels for every live
    /// connection. Returns `true` if it made progress (⇒ poll again).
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

            // Stack → app.
            while sock.can_recv() {
                let Some(tx) = conn.to_app.as_ref() else {
                    break;
                };
                let Ok(permit) = tx.try_reserve() else { break }; // app slow ⇒ window closes
                let chunk = sock
                    .recv(|data| {
                        let n = data.len().min(CHUNK);
                        (n, data[..n].to_vec())
                    })
                    .unwrap_or_default();
                if chunk.is_empty() {
                    break;
                }
                permit.send(chunk);
                progressed = true;
            }
            // Peer half-closed and the buffer is drained ⇒ signal EOF to the app.
            if conn.to_app.is_some() && !sock.may_recv() && !sock.can_recv() {
                conn.peer_eof = true;
                conn.to_app = None; // dropping the sender = EOF for the reader
                progressed = true;
            }

            // App → stack (always drain before evaluating app-drop teardown so
            // write-then-drop handlers like `p2pctl::serve_conn` flush cleanly
            // instead of aborting with RST and losing their final reply).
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
                    Ok(0) => break, // no room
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
            // A drained queue may unblock a backpressured writer.
            conn.write_waker.wake();

            let reader_dropped =
                !conn.peer_eof && conn.to_app.as_ref().is_none_or(mpsc::Sender::is_closed);
            let app_dropped_both = reader_dropped && conn.app_write_closed && conn.pending.is_none();

            if app_dropped_both && sock.is_open() {
                if sock.send_queue() > 0 {
                    // App wrote a final payload and dropped the stream: send
                    // FIN and linger briefly so the peer receives the payload
                    // instead of an abrupt RST (`early eof`).
                    if !conn.fin_sent && sock.may_send() {
                        sock.close();
                        conn.fin_sent = true;
                        progressed = true;
                    }
                    let since = *conn.app_drop_linger_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= CLOSE_LINGER_TIMEOUT {
                        sock.abort();
                    }
                } else if let Some(since) = conn.app_drop_linger_since {
                    // Outbound reply drained cleanly; once FIN-WAIT completes
                    // or linger expires (or unread peer bytes pile up for a
                    // gone reader), abort so the socket cannot linger forever.
                    if !sock.may_recv() && matches!(sock.state(), tcp::State::Closed) {
                        // Already closed cleanly.
                    } else if sock.can_recv()
                        || now.saturating_duration_since(since) >= CLOSE_LINGER_TIMEOUT
                    {
                        sock.abort();
                    }
                } else {
                    // Both halves dropped with nothing left to flush (e.g. an
                    // abrupt SOCKS reset): emit RST immediately so the peer
                    // tears down instead of waiting out idle timeouts.
                    sock.abort();
                }
            } else if conn.app_write_closed
                && conn.pending.is_none()
                && !conn.fin_sent
                && sock.may_send()
            {
                // App finished writing (clean shutdown / half-close) and we've
                // flushed everything ⇒ FIN.
                sock.close();
                conn.fin_sent = true;
                progressed = true;
            }

            // Fully closed both ways ⇒ reap. An aborted socket keeps its
            // remote until the stack has sent the RST (smoltcp forgets it
            // after that one segment); reaping it sooner dropped the RST, so
            // the peer never learned of the reset (field, 2026-10-26: every
            // SOCKS client that reset left the remote SSH session to its
            // 10-minute idle timeout, ~0.4 MB each, until an OOM kill).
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
            self.remove_tcp_socket(h);
            progressed = true;
        }
        progressed
    }

    /// Move datagrams between the UDP sockets and their app channels. Returns
    /// `true` if it made progress.
    fn service_udp(&mut self) -> bool {
        if self.udp_conns.is_empty() {
            return false;
        }
        let mtu = self.device.mtu;
        let mut progressed = false;
        let mut dead = Vec::new();
        let handles: Vec<SocketHandle> = self.udp_conns.keys().copied().collect();
        for h in handles {
            let sock = self.sockets.get_mut::<udp::Socket>(h);
            let conn = self.udp_conns.get_mut(&h).unwrap();

            // Stack → app: deliver each buffered datagram with its source. A
            // slow app (no channel capacity) leaves datagrams in smoltcp's rx
            // buffer, which back-pressures the IP layer rather than dropping.
            while sock.can_recv() {
                let Ok(permit) = conn.to_app.try_reserve() else {
                    break;
                };
                match sock.recv() {
                    Ok((data, meta)) => {
                        let datav = data.to_vec();
                        if let Some(src) = sockaddr_of(meta.endpoint) {
                            permit.send((src, datav));
                            progressed = true;
                        }
                    }
                    Err(_) => break,
                }
            }

            // App → stack: send queued datagrams to their targets.
            loop {
                if conn.pending.is_none() {
                    match conn.from_app.try_recv() {
                        Ok(d) => conn.pending = Some(d),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            conn.app_send_closed = true;
                            break;
                        }
                    }
                }
                let Some((dst, payload)) = conn.pending.as_ref() else {
                    break;
                };
                if payload.len() > max_udp_payload(mtu, dst) {
                    // Lost on the wire anyway: say so (the sender sees no
                    // error), at most every 10 s per socket.
                    conn.oversize_drops += 1;
                    let now = std::time::Instant::now();
                    if conn
                        .oversize_logged
                        .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(10))
                    {
                        conn.oversize_logged = Some(now);
                        warn!(
                            %dst,
                            len = payload.len(),
                            max = max_udp_payload(mtu, dst),
                            mtu,
                            drops = conn.oversize_drops,
                            "netstack: UDP datagram larger than the overlay MTU dropped (no fragmentation)"
                        );
                    }
                    conn.pending = None;
                    progressed = true;
                    continue;
                }
                if !sock.can_send() {
                    break;
                }
                let meta = IpEndpoint::from((IpAddress::from(dst.ip()), dst.port()));
                match sock.send_slice(payload, meta) {
                    Ok(()) => {
                        conn.pending = None;
                        progressed = true;
                    }
                    // Unaddressable / buffer full ⇒ drop this datagram (lossy).
                    Err(_) => {
                        conn.pending = None;
                        break;
                    }
                }
            }

            // App dropped both halves of the socket ⇒ reap.
            if conn.to_app.is_closed() && conn.app_send_closed {
                dead.push(h);
            }
        }
        for h in dead {
            self.udp_conns.remove(&h);
            self.sockets.remove(h);
            progressed = true;
        }
        progressed
    }

    /// Match inbound ICMP echo replies to in-flight pings and resolve each
    /// waiter with its round-trip time. Returns `true` if a ping resolved.
    /// (Inbound echo *requests* are auto-answered by the iface — feature
    /// `auto-icmp-echo-reply` — so a netstack host is pingable without a socket.)
    fn service_icmp(&mut self) -> bool {
        let mut matched: Vec<u16> = Vec::new();
        {
            let ident = self.ping_ident;
            let self_v6 = self.self_v6;
            let sock = self.sockets.get_mut::<icmp::Socket>(self.icmp);
            while sock.can_recv() {
                let Ok((data, src)) = sock.recv() else { break };
                // One ident-bound icmp socket receives both families; pick the
                // parser by the reply's source-address family.
                let seq = match src {
                    IpAddress::Ipv4(_) => echo_reply_seq(data, ident),
                    IpAddress::Ipv6(peer6) => echo_reply_seq6(data, peer6, self_v6, ident),
                };
                if let Some(seq) = seq {
                    matched.push(seq);
                }
            }
        }
        let mut progressed = false;
        for seq in matched {
            if let Some((sent, resp)) = self.pending_pings.remove(&seq) {
                let _ = resp.send(sent.elapsed());
                progressed = true;
            }
        }
        progressed
    }

    /// One settle pass: poll smoltcp, promote handshakes, shuttle bytes —
    /// repeated until it quiesces (bounded), so an inbound packet and the app
    /// I/O it unblocks flush in the same wake.
    fn run_stack(&mut self) {
        for _ in 0..8 {
            let now = self.now();
            let _ = self.iface.poll(now, &mut self.device, &mut self.sockets);
            self.promote_pending();
            let tcp = self.service_conns();
            let udp = self.service_udp();
            let icmp = self.service_icmp();
            if !tcp
                && !udp
                && !icmp
                && (self.device.rx.is_empty() || self.device.is_tx_full())
            {
                break;
            }
        }
    }

    /// Next timer deadline needed by smoltcp or our handshake/linger guards.
    /// Returns `None` when completely idle (no active timers, pending connects,
    /// half-open listens, or lingering drops) so `PollLoop::run` parks at 0 Hz
    /// purely on channel/I/O wakeups.
    fn next_sleep_delay(&mut self) -> Option<Duration> {
        let mut best = self
            .iface
            .poll_delay(self.now(), &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()));

        let mut fold = |candidate: Duration| {
            best = Some(match best {
                Some(cur) => cur.min(candidate),
                None => candidate,
            });
        };

        if !self.pending_connect.is_empty()
            || self
                .pending_listen
                .values()
                .any(|pl| pl.syn_received_since.is_some())
            || self
                .conns
                .values()
                .any(|c| c.app_drop_linger_since.is_some())
        {
            let now = Instant::now();
            let connect_cap = CONNECT_TIMEOUT + Duration::from_secs(2);
            for pc in self.pending_connect.values() {
                fold(connect_cap.saturating_sub(now.saturating_duration_since(pc.started)));
            }
            for pl in self.pending_listen.values() {
                if let Some(since) = pl.syn_received_since {
                    fold(
                        PASSIVE_HANDSHAKE_TIMEOUT
                            .saturating_sub(now.saturating_duration_since(since)),
                    );
                }
            }
            for conn in self.conns.values() {
                if let Some(since) = conn.app_drop_linger_since {
                    fold(
                        CLOSE_LINGER_TIMEOUT
                            .saturating_sub(now.saturating_duration_since(since)),
                    );
                }
            }
        }
        best
    }

    fn do_poke_carrier_heal(&mut self) {
        let keepalive = Some(smoltcp::time::Duration::from_secs(TCP_KEEPALIVE_SECS));
        for &h in self.conns.keys() {
            let sock = self.sockets.get_mut::<tcp::Socket>(h);
            if matches!(sock.state(), tcp::State::Established) && sock.send_queue() == 0 {
                // Re-arming keepalive on an idle socket winds smoltcp's
                // keep-alive deadline to t=0 so an immediate probe ACK leaves
                // on the healed carrier, eliciting a fresh peer ACK without
                // disturbing RTT estimation or timeout clocks.
                sock.set_keep_alive(None);
                sock.set_keep_alive(keepalive);
            }
        }
    }

    async fn run(mut self) {
        let rx_cap = self.config.packet_queue_cap;
        loop {
            #[cfg(test)]
            self.poll_ticks.fetch_add(1, Ordering::Release);
            while self.device.rx.len() < rx_cap {
                match self.in_rx.try_recv() {
                    Ok(p) => self.device.rx.push_back(p),
                    Err(_) => break,
                }
            }
            self.run_stack();
            let delay = self.next_sleep_delay();
            let can_recv_in = self.device.rx.len() < rx_cap;
            tokio::select! {
                biased;
                ctl = self.ctl_rx.recv() => match ctl {
                    Some(Control::Connect {
                        dst,
                        buf_override,
                        resp,
                    }) => self.do_connect(dst, buf_override, resp),
                    Some(Control::Listen { port, accepted }) => self.do_listen(port, accepted),
                    Some(Control::Unlisten { port }) => self.do_unlisten(port),
                    Some(Control::UdpBind { resp }) => self.do_udp_bind(resp),
                    Some(Control::Ping { dst, resp }) => self.do_ping(dst, resp),
                    Some(Control::PokeCarrierHeal) => self.do_poke_carrier_heal(),
                    None => break, // handle dropped ⇒ shut down
                },
                pkt = self.in_rx.recv(), if can_recv_in => match pkt {
                    Some(p) => self.device.rx.push_back(p),
                    // TUN write half dropped (e.g. SplitTun retired): exit
                    // cleanly so we never busy-spin on `None` and so every
                    // `NsListener` accept queue closes instead of leaking.
                    None => break,
                },
                _ = self.wake.notified() => {}
                _ = async {
                    if let Some(d) = delay {
                        tokio::time::sleep(d).await;
                    }
                }, if delay.is_some() => {}
            }
        }
        debug!("netstack: poll loop exiting");
    }
}

/// Move a socket out by value (smoltcp `Socket::new` gives an owned socket; this
/// keeps [`PollLoop::do_connect`] readable where a temporary is needed).
fn sock_taken(s: &mut tcp::Socket<'static>) -> tcp::Socket<'static> {
    std::mem::replace(
        s,
        tcp::Socket::new(
            tcp::SocketBuffer::new(vec![]),
            tcp::SocketBuffer::new(vec![]),
        ),
    )
}

/// Parse an ICMPv4 packet; return the echo-reply `seq_no` iff it's an
/// `EchoReply` whose identifier matches `ident` (our ping socket's). `None` for
/// a malformed packet or any other ICMP message.
fn echo_reply_seq(data: &[u8], ident: u16) -> Option<u16> {
    let pkt = Icmpv4Packet::new_checked(data).ok()?;
    match Icmpv4Repr::parse(&pkt, &ChecksumCapabilities::default()).ok()? {
        Icmpv4Repr::EchoReply {
            ident: id, seq_no, ..
        } if id == ident => Some(seq_no),
        _ => None,
    }
}

/// Parse an ICMPv6 packet; return the echo-reply `seq_no` iff it's an
/// `EchoReply` whose identifier matches `ident`. `src`/`dst` are the reply's
/// addresses (smoltcp's parser wants them for the pseudo-header); the checksum
/// is not re-verified (`ignored()`) — the iface already validated it inbound and
/// we only need the ident + seq. `None` for a malformed / non-echo-reply packet.
fn echo_reply_seq6(data: &[u8], src: Ipv6Addr, dst: Ipv6Addr, ident: u16) -> Option<u16> {
    let pkt = Icmpv6Packet::new_checked(data).ok()?;
    match Icmpv6Repr::parse(&src, &dst, &pkt, &ChecksumCapabilities::ignored()).ok()? {
        Icmpv6Repr::EchoReply {
            ident: id, seq_no, ..
        } if id == ident => Some(seq_no),
        _ => None,
    }
}

/// smoltcp `IpEndpoint` → `std::net::SocketAddr`, either family. smoltcp 0.12+
/// carries `std::net` addresses directly, so this is a straight rewrap; the
/// `Option` mirrors the callers' existing `and_then`/`if let` shape (an
/// `IpEndpoint` addr is always a concrete v4/v6, so it is in practice `Some`).
fn sockaddr_of(ep: smoltcp::wire::IpEndpoint) -> Option<SocketAddr> {
    match ep.addr {
        IpAddress::Ipv4(v4) => Some(SocketAddr::from((v4, ep.port))),
        IpAddress::Ipv6(v6) => Some(SocketAddr::from((v6, ep.port))),
    }
}

// ===========================================================================
// Constructor.
// ===========================================================================

/// A running netstack: the [`TunIo`] the bridge pumps + the app-facing handle.
pub struct Netstack {
    /// Plug into [`run_bridge`](super::bridge::run_bridge) as the `tun`.
    pub tun: Arc<NetstackTun>,
    /// Open connections / listeners against the mesh.
    pub handle: NetstackHandle,
}

impl Netstack {
    /// Start a netstack that owns `self_ip` on a `prefix`-length overlay network
    /// (e.g. `/10` for `100.64.0.0/10`), with the given `mtu`. Spawns the poll
    /// loop on the current Tokio runtime. Assigning the network prefix makes
    /// every overlay peer on-link, so no route table is needed for peer-to-peer
    /// traffic (LAN-subnet routing via the netstack is a follow-up).
    ///
    /// Dual-stack: the iface also gets this node's *derived* overlay IPv6
    /// ([`derive_overlay_v6`]) on the ULA `/96`, so a v6 peer address routes and
    /// answers ICMPv6 with no server allocation — inert until a surface targets
    /// it (see `docs/overlay-communication.md`).
    pub fn start(self_ip: Ipv4Addr, prefix: u8, mtu: u16) -> Self {
        Self::start_with_config(self_ip, prefix, mtu, NetstackConfig::from_env())
    }

    /// Start a netstack with explicit memory and queue limits (for constrained
    /// router builds, custom deployments, or deterministic unit tests).
    pub fn start_with_config(
        self_ip: Ipv4Addr,
        prefix: u8,
        mtu: u16,
        config: NetstackConfig,
    ) -> Self {
        let config = config.normalized();
        let (out_tx, out_rx) = mpsc::channel(config.packet_queue_cap);
        let (in_tx, in_rx) = mpsc::channel(config.packet_queue_cap);
        let (ctl_tx, ctl_rx) = mpsc::channel(CHAN_CAP);
        let wake = Arc::new(Notify::new());
        let out_backpressured = Arc::new(AtomicBool::new(false));
        #[cfg(test)]
        let poll_ticks = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let total_tcp_buf_bytes_obs = Arc::new(AtomicUsize::new(0));

        let mut device = NetstackDevice {
            rx: VecDeque::new(),
            out_tx,
            out_backpressured: out_backpressured.clone(),
            mtu: mtu as usize,
        };

        let base = Instant::now();
        let mut iface_cfg = Config::new(HardwareAddress::Ip);
        iface_cfg.random_seed = rand::random();
        let mut iface = Interface::new(
            iface_cfg,
            &mut device,
            SmolInstant::from_micros(base.elapsed().as_micros() as i64),
        );
        // Dual-stack: the server-assigned v4 CIDR, plus this node's derived
        // overlay v6 on the ULA /96 so every peer's `fd72:6f6f:6d6c::<their-v4>`
        // is on-link (the v6 mirror of the v4 network prefix — no route table).
        let self_v6 = derive_overlay_v6(self_ip);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::from(self_ip), prefix));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(self_v6),
                OVERLAY_V6_ONLINK_PREFIX,
            ));
        });

        // The single ICMP socket every ping rides, bound to a per-instance
        // random identifier (so a peer's own ping socket never intercepts our
        // requests — its iface auto-answers them instead).
        let mut sockets = SocketSet::new(Vec::new());
        let mut icmp_sock = icmp::Socket::new(
            icmp::PacketBuffer::new(
                vec![icmp::PacketMetadata::EMPTY; ICMP_META],
                vec![0u8; ICMP_BUF],
            ),
            icmp::PacketBuffer::new(
                vec![icmp::PacketMetadata::EMPTY; ICMP_META],
                vec![0u8; ICMP_BUF],
            ),
        );
        let ping_ident: u16 = rand::random();
        let _ = icmp_sock.bind(icmp::Endpoint::Ident(ping_ident));
        let icmp = sockets.add(icmp_sock);

        let poll_loop = PollLoop {
            iface,
            sockets,
            device,
            in_rx,
            ctl_rx,
            wake: wake.clone(),
            config,
            socket_buf_bytes: HashMap::new(),
            total_tcp_buf_bytes: 0,
            deferred_listens: Vec::new(),
            conns: HashMap::new(),
            conn_handles: Vec::new(),
            pending_connect: HashMap::new(),
            pending_listen: HashMap::new(),
            udp_conns: HashMap::new(),
            icmp,
            ping_ident,
            pending_pings: HashMap::new(),
            next_ping_seq: 0,
            next_port: EPHEMERAL_BASE,
            base,
            self_v6,
            #[cfg(test)]
            poll_ticks: poll_ticks.clone(),
            #[cfg(test)]
            total_tcp_buf_bytes_obs: total_tcp_buf_bytes_obs.clone(),
        };
        tokio::spawn(poll_loop.run());

        Self {
            tun: Arc::new(NetstackTun {
                out_rx: Mutex::new(out_rx),
                out_backpressured,
                in_tx,
                in_drops: AtomicU64::new(0),
                wake: wake.clone(),
                #[cfg(test)]
                poll_ticks,
                #[cfg(test)]
                total_tcp_buf_bytes: total_tcp_buf_bytes_obs,
            }),
            handle: NetstackHandle { ctl: ctl_tx, wake },
        }
    }
}

#[cfg(test)]
mod tests {
    //! Two proofs of the userspace path:
    //! * `direct_pair_tcp_echo` — two netstacks cross-linked at L3 (no WG): the
    //!   smoltcp wrapper alone carries a TCP echo.
    //! * `bridge_tcp_echo_over_wireguard` — two netstacks bridged through a real
    //!   [`WgDevice`] pair (mirrors [`super::super::bridge`]'s loopback test):
    //!   the full `app → smoltcp → WG → carrier → WG → smoltcp → app` path
    //!   carries a TCP echo entirely in userspace, no OS device, no privilege.

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Echo everything received back to the sender until EOF.
    async fn echo(stream: NsTcpStream) {
        let (mut r, mut w) = tokio::io::split(stream);
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    }

    /// Drive an app request/echo round-trip against a connected stack.
    async fn round_trip(handle: &NetstackHandle, dst: SocketAddr, msg: &[u8]) {
        let mut s = handle.connect(dst).await.expect("connect");
        s.write_all(msg).await.expect("write");
        s.flush().await.expect("flush");
        let mut got = vec![0u8; msg.len()];
        s.read_exact(&mut got).await.expect("read echo");
        assert_eq!(got, msg, "echo must round-trip through the netstack");
    }

    #[test]
    fn small_stream_recovers_via_real_duplicate_acks_after_carrier_loss() {
        fn run(enable_rack: bool) -> (usize, Option<i64>) {
            fn node(
                ip: Ipv4Addr,
            ) -> (
                NetstackDevice,
                Interface,
                SocketSet<'static>,
                mpsc::Receiver<Vec<u8>>,
            ) {
                let (out_tx, out_rx) = mpsc::channel(4096);
                let mut dev = NetstackDevice {
                    rx: VecDeque::new(),
                    out_tx,
                    out_backpressured: Arc::new(AtomicBool::new(false)),
                    mtu: 1280,
                };
                let mut cfg = Config::new(HardwareAddress::Ip);
                cfg.random_seed = 7;
                let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
                iface.update_ip_addrs(|a| {
                    a.push(IpCidr::new(IpAddress::from(ip), 24)).unwrap();
                });
                (dev, iface, SocketSet::new(vec![]), out_rx)
            }
            let a_ip = Ipv4Addr::new(100, 64, 0, 1);
            let b_ip = Ipv4Addr::new(100, 64, 0, 2);
            let (mut ad, mut ai, mut sockets_a, mut a_out) = node(a_ip);
            let (mut bd, mut bi, mut sockets_b, mut b_out) = node(b_ip);
            // The exact production helper serves both connect() and listen().
            let mut server = PollLoop::new_tcp_socket();
            server.set_rack_enabled(enable_rack);
            server.listen(2222).unwrap();
            let sh = sockets_b.add(server);
            let mut client = PollLoop::new_tcp_socket();
            client.set_rack_enabled(enable_rack);
            client
                .connect(ai.context(), (IpAddress::from(b_ip), 2222), 49152)
                .unwrap();
            let ch = sockets_a.add(client);
            let mut expected = Vec::new();
            let mut received = Vec::new();
            let mut first_after_recovery = None;
            let mut original_seq = None;
            let mut duplicate_acks = 0usize;
            // Virtual interface time only: this test runs without wall-clock sleeps.
            // Drop real IP packets at 5 s; the carrier returns at 13.5 s, between
            // the sender's exponentially backed-off 12 s and 20 s retransmissions.
            for ms in 0..30_000 {
                let now = SmolInstant::from_millis(ms);
                let lost = (5_000..13_500).contains(&ms);
                if (1_000..20_000).contains(&ms) && ms % 500 == 0 {
                    let payload =
                        format!("record_{:03}:abcdefghijklmnopqrstuvwxyz012345\n", ms / 500);
                    sockets_b
                        .get_mut::<tcp::Socket>(sh)
                        .send_slice(payload.as_bytes())
                        .unwrap();
                    expected.extend_from_slice(payload.as_bytes());
                }
                for _ in 0..8 {
                    let _ = ai.poll(now, &mut ad, &mut sockets_a);
                    while let Ok(pkt) = a_out.try_recv() {
                        if ms >= 13_500 {
                            let ip =
                                smoltcp::wire::Ipv4Packet::new_checked(pkt.as_slice()).unwrap();
                            let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
                            if original_seq.is_some_and(|seq| tcp.ack_number() == seq) {
                                duplicate_acks += 1;
                            }
                        }
                        if !lost {
                            bd.rx.push_back(pkt);
                        }
                    }
                    let _ = bi.poll(now, &mut bd, &mut sockets_b);
                    while let Ok(pkt) = b_out.try_recv() {
                        if original_seq.is_none() && ms >= 5_000 {
                            let ip =
                                smoltcp::wire::Ipv4Packet::new_checked(pkt.as_slice()).unwrap();
                            let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
                            if !tcp.payload().is_empty() {
                                original_seq = Some(tcp.seq_number());
                            }
                        }
                        if !lost {
                            ad.rx.push_back(pkt);
                        }
                    }
                }
                if sockets_a.get::<tcp::Socket>(ch).can_recv() {
                    sockets_a
                        .get_mut::<tcp::Socket>(ch)
                        .recv(|b| {
                            received.extend_from_slice(b);
                            (b.len(), ())
                        })
                        .unwrap();
                    if ms >= 13_500 && first_after_recovery.is_none() {
                        first_after_recovery = Some(ms);
                    }
                }
            }
            assert_eq!(
                received, expected,
                "the same TCP socket must deliver every byte (rack={enable_rack})"
            );
            (duplicate_acks, first_after_recovery)
        }

        // Production default (RACK enabled): recovers on the very first real
        // peer-generated SACK dupACK instead of waiting for 3 × 500 ms!
        let (rack_dups, rack_recovered) = run(true);
        assert!(
            rack_dups >= 1,
            "real peer-generated SACK dupACK must trigger RACK recovery (got {rack_dups})"
        );
        assert!(
            rack_recovered.is_some_and(|ms| ms <= 14_050),
            "RACK should recover on the first write after carrier return: {rack_recovered:?}"
        );

        // Constrained / RACK-off path: classic 3-dupACK fast recovery still holds.
        let (classic_dups, classic_recovered) = run(false);
        assert!(
            classic_dups >= 3,
            "without RACK, 3 real peer-generated duplicate ACKs accelerate recovery (got {classic_dups})"
        );
        assert!(
            classic_recovered.is_some_and(|ms| ms <= 14_550),
            "small ongoing writes should recover shortly after the carrier, not wait for 20 s RTO: {classic_recovered:?}"
        );
    }

    /// When a record written at 5.0 s, into a carrier that is down from 5.0 s
    /// to 7.3 s, reaches the peer (ms). One write and then nothing, the way a
    /// keystroke enters an interactive session, so no later segment draws
    /// duplicate ACKs and only the retransmission timer can deliver it.
    /// `linear_ms` overrides the production helper's linear-timeout window.
    fn thin_write_delivered_at(linear_ms: Option<u64>) -> Option<i64> {
        fn node(
            ip: Ipv4Addr,
        ) -> (
            NetstackDevice,
            Interface,
            SocketSet<'static>,
            mpsc::Receiver<Vec<u8>>,
        ) {
            let (out_tx, out_rx) = mpsc::channel(4096);
            let mut dev = NetstackDevice {
                rx: VecDeque::new(),
                out_tx,
                out_backpressured: Arc::new(AtomicBool::new(false)),
                mtu: 1280,
            };
            let mut cfg = Config::new(HardwareAddress::Ip);
            cfg.random_seed = 7;
            let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|a| {
                a.push(IpCidr::new(IpAddress::from(ip), 24)).unwrap();
            });
            (dev, iface, SocketSet::new(vec![]), out_rx)
        }
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);
        let (mut ad, mut ai, mut sockets_a, mut a_out) = node(a_ip);
        let (mut bd, mut bi, mut sockets_b, mut b_out) = node(b_ip);
        let mut server = PollLoop::new_tcp_socket();
        let mut client = PollLoop::new_tcp_socket();
        if let Some(ms) = linear_ms {
            let window = smoltcp::time::Duration::from_millis(ms);
            server.set_linear_timeouts(window);
            client.set_linear_timeouts(window);
        }
        server.listen(2222).unwrap();
        let sh = sockets_b.add(server);
        client
            .connect(ai.context(), (IpAddress::from(b_ip), 2222), 49152)
            .unwrap();
        let ch = sockets_a.add(client);
        let mut delivered_at = None;
        let mut received = 0usize;
        for ms in 0..12_000i64 {
            let now = SmolInstant::from_millis(ms);
            let lost = (5_000..7_300).contains(&ms);
            // A few answered records first, so the RTO is the measured one.
            if (1_000..4_000).contains(&ms) && ms % 500 == 0 || ms == 5_000 {
                sockets_b
                    .get_mut::<tcp::Socket>(sh)
                    .send_slice(b"one keystroke and its line of output\n")
                    .unwrap();
            }
            for _ in 0..8 {
                let _ = ai.poll(now, &mut ad, &mut sockets_a);
                while let Ok(pkt) = a_out.try_recv() {
                    if !lost {
                        bd.rx.push_back(pkt);
                    }
                }
                let _ = bi.poll(now, &mut bd, &mut sockets_b);
                while let Ok(pkt) = b_out.try_recv() {
                    if !lost {
                        ad.rx.push_back(pkt);
                    }
                }
            }
            if sockets_a.get::<tcp::Socket>(ch).can_recv() {
                received += sockets_a
                    .get_mut::<tcp::Socket>(ch)
                    .recv(|b| (b.len(), b.len()))
                    .unwrap();
                if ms >= 5_000 && delivered_at.is_none() {
                    delivered_at = Some(ms);
                }
            }
        }
        assert_eq!(received, 7 * 37, "every record arrives exactly once");
        delivered_at
    }

    /// Item 6 — early in an outage a thin stream resends at the same RTO, so
    /// what it wrote into a 2.3 s outage crosses within one RTO (200 ms) of
    /// the path healing. Backing off on every timeout, the resends fall at
    /// 0.2, 0.6, 1.4 and 3.0 s: the one that crosses is 0.7 s late, and in
    /// the field (RTO 0.23-0.31 s) it was 1.2-2.3 s late.
    #[test]
    fn a_thin_stream_crosses_a_healed_outage_within_one_rto() {
        let linear = thin_write_delivered_at(None).expect("delivered");
        assert!(
            (7_300..=7_500).contains(&linear),
            "the production socket resends linearly: delivered at {linear} ms"
        );
        let backed_off = thin_write_delivered_at(Some(0)).expect("delivered");
        assert!(
            (7_900..=8_100).contains(&backed_off),
            "with the window off the fourth resend delivers it: {backed_off} ms"
        );
    }

    /// One direction of a simulated carrier: serialization at `bytes_per_ms`
    /// behind a drop-tail queue of `queue_bytes`, then `delay_ms` in flight.
    /// `batch_ms > 0` releases arrivals only on that period (ACK compression:
    /// a relay, a WG batch or a poll loop handing a burst of ACKs over at once).
    struct SimLink {
        delay_ms: i64,
        bytes_per_ms: i64,
        queue_bytes: i64,
        busy_until_us: i64,
        flight: VecDeque<(i64, Vec<u8>)>,
        dropped: usize,
        batch_ms: i64,
        /// A token-bucket policer ahead of the queue: (bytes per ms, bucket
        /// bytes). Over-rate packets are dropped, not queued (a provider's
        /// UDP policer, as on the field's relay leg).
        police: Option<(i64, i64)>,
        tokens: i64,
        tokens_at_us: i64,
        /// Random loss per million packets (deterministic xorshift): a busy
        /// receiver host dropping bursts, a lossy wireless hop.
        loss_ppm: u64,
        rng: u64,
    }

    impl SimLink {
        fn new(delay_ms: i64, mbit_per_s: i64, queue_bytes: i64) -> Self {
            Self {
                delay_ms,
                bytes_per_ms: mbit_per_s * 1000 / 8,
                queue_bytes,
                busy_until_us: 0,
                flight: VecDeque::new(),
                dropped: 0,
                batch_ms: 0,
                police: None,
                tokens: 0,
                tokens_at_us: 0,
                loss_ppm: 0,
                rng: 0x9e37_79b9_7f4a_7c15,
            }
        }
        fn send(&mut self, now_us: i64, pkt: Vec<u8>) {
            if self.loss_ppm > 0 {
                self.rng ^= self.rng << 13;
                self.rng ^= self.rng >> 7;
                self.rng ^= self.rng << 17;
                if self.rng % 1_000_000 < self.loss_ppm {
                    self.dropped += 1;
                    return;
                }
            }
            if let Some((rate, bucket)) = self.police {
                self.tokens =
                    (self.tokens + (now_us - self.tokens_at_us) * rate / 1000).min(bucket);
                self.tokens_at_us = now_us;
                if self.tokens < pkt.len() as i64 {
                    self.dropped += 1;
                    return;
                }
                self.tokens -= pkt.len() as i64;
            }
            let start = self.busy_until_us.max(now_us);
            if (start - now_us) * self.bytes_per_ms / 1000 + pkt.len() as i64 > self.queue_bytes {
                self.dropped += 1;
                return;
            }
            self.busy_until_us = start + pkt.len() as i64 * 1000 / self.bytes_per_ms;
            self.flight
                .push_back((self.busy_until_us + self.delay_ms * 1000, pkt));
        }
        fn next_deliver_us(&self) -> Option<i64> {
            let &(at, _) = self.flight.front()?;
            if self.batch_ms > 0 {
                let period_us = self.batch_ms * 1000;
                Some(((at + period_us - 1) / period_us) * period_us)
            } else {
                Some(at)
            }
        }
        fn deliver(&mut self, now_us: i64, into: &mut VecDeque<Vec<u8>>) {
            if self.batch_ms > 0 && now_us % (self.batch_ms * 1000) != 0 {
                return;
            }
            while self.flight.front().is_some_and(|(at, _)| *at <= now_us) {
                into.push_back(self.flight.pop_front().unwrap().1);
            }
        }
    }

    /// One bulk TCP stream between two production-built smoltcp sockets over
    /// a [`SimLink`] pair, in virtual time (deterministic, no wall clock):
    /// (goodput Mbit/s after `warm_ms`, data-link drops, bytes the sender put
    /// on the wire per byte delivered).
    fn sim_bulk(
        bufs: (usize, usize),
        cc: (tcp::CongestionControl, bool, bool),
        one_way_ms: i64,
        queue_bytes: i64,
        sim_ms: i64,
        warm_ms: i64,
    ) -> (f64, usize, f64) {
        sim_bulk_acks(bufs, cc, one_way_ms, queue_bytes, sim_ms, warm_ms, 0, None)
    }

    /// [`sim_bulk`] with the ACK direction released every `ack_batch_ms`, and
    /// the data direction optionally policed at (Mbit/s, bucket bytes).
    #[allow(clippy::too_many_arguments)]
    fn sim_bulk_acks(
        bufs: (usize, usize),
        cc: (tcp::CongestionControl, bool, bool),
        one_way_ms: i64,
        queue_bytes: i64,
        sim_ms: i64,
        warm_ms: i64,
        ack_batch_ms: i64,
        police: Option<(i64, i64)>,
    ) -> (f64, usize, f64) {
        sim_bulk_with(
            bufs,
            cc,
            one_way_ms,
            queue_bytes,
            sim_ms,
            warm_ms,
            ack_batch_ms,
            police,
            0,
            TCP_MIN_RTO_MS,
        )
    }

    /// [`sim_bulk_acks`] with random loss of `ack_loss_ppm` on the ACK
    /// direction as well, and the sockets' RTO floor. Kept on the historical
    /// 1 ms step grid so the legacy Reno/CUBIC comparison baselines stay
    /// calibrated; production-clock BBRv1+RACK+TLP simulations use
    /// [`sim_bulk_policy`], which mirrors [`PollLoop::run`]'s exact microsecond
    /// `poll_delay` wakeups.
    #[allow(clippy::too_many_arguments)]
    fn sim_bulk_with(
        (rx, tx): (usize, usize),
        (cc, pacing, sack): (tcp::CongestionControl, bool, bool),
        one_way_ms: i64,
        queue_bytes: i64,
        sim_ms: i64,
        warm_ms: i64,
        ack_batch_ms: i64,
        police: Option<(i64, i64)>,
        ack_loss_ppm: u64,
        min_rto_ms: u64,
    ) -> (f64, usize, f64) {
        if matches!(cc, tcp::CongestionControl::Bbr) {
            return sim_bulk_policy(
                (rx, tx),
                TcpSocketPolicy {
                    cc,
                    pacing,
                    sack,
                    rack: sack,
                    tlp: sack,
                    min_rto_ms,
                    linear_ms: 0,
                    ack_delay_ms: TCP_ACK_DELAY_MS,
                },
                one_way_ms,
                queue_bytes,
                sim_ms,
                warm_ms,
                ack_batch_ms,
                police,
                ack_loss_ppm,
            );
        }
        fn node(
            ip: Ipv4Addr,
        ) -> (
            NetstackDevice,
            Interface,
            SocketSet<'static>,
            mpsc::Receiver<Vec<u8>>,
        ) {
            let (out_tx, out_rx) = mpsc::channel(4096);
            let mut dev = NetstackDevice {
                rx: VecDeque::new(),
                out_tx,
                out_backpressured: Arc::new(AtomicBool::new(false)),
                mtu: 1280,
            };
            let mut cfg = Config::new(HardwareAddress::Ip);
            cfg.random_seed = 7;
            let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|a| {
                a.push(IpCidr::new(IpAddress::from(ip), 24)).unwrap();
            });
            (dev, iface, SocketSet::new(vec![]), out_rx)
        }
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);
        let (mut ad, mut ai, mut sockets_a, mut a_out) = node(a_ip);
        let (mut bd, mut bi, mut sockets_b, mut b_out) = node(b_ip);
        let mut server = PollLoop::new_tcp_socket_with(rx, tx, cc, pacing, sack, min_rto_ms);
        server.listen(2222).unwrap();
        let sh = sockets_b.add(server);
        let mut client = PollLoop::new_tcp_socket_with(rx, tx, cc, pacing, sack, min_rto_ms);
        client
            .connect(ai.context(), (IpAddress::from(b_ip), 2222), 49152)
            .unwrap();
        let ch = sockets_a.add(client);
        let mut a_to_b = SimLink::new(one_way_ms, 100, queue_bytes);
        let mut b_to_a = SimLink::new(one_way_ms, 100, queue_bytes);
        a_to_b.batch_ms = ack_batch_ms;
        a_to_b.loss_ppm = ack_loss_ppm;
        a_to_b.rng = 0x2545_f491_4f6c_dd1d;
        if let Some((mbit, bucket)) = police {
            if mbit > 0 {
                b_to_a.police = Some((mbit * 1000 / 8, bucket));
                b_to_a.tokens = bucket;
            } else {
                b_to_a.loss_ppm = bucket as u64;
            }
        }
        let chunk = vec![0x5au8; 64 * 1024];
        let (mut received, mut at_warm, mut wire) = (0usize, 0usize, 0usize);
        for ms in 0..sim_ms {
            let (now, now_us) = (SmolInstant::from_millis(ms), ms * 1000);
            let sender = sockets_b.get_mut::<tcp::Socket>(sh);
            while sender.can_send() {
                if sender.send_slice(&chunk).unwrap() == 0 {
                    break;
                }
            }
            a_to_b.deliver(now_us, &mut bd.rx);
            b_to_a.deliver(now_us, &mut ad.rx);
            for _ in 0..256 {
                let mut moved = false;
                let _ = ai.poll(now, &mut ad, &mut sockets_a);
                while let Ok(pkt) = a_out.try_recv() {
                    a_to_b.send(now_us, pkt);
                    moved = true;
                }
                let _ = bi.poll(now, &mut bd, &mut sockets_b);
                while let Ok(pkt) = b_out.try_recv() {
                    wire += pkt.len();
                    b_to_a.send(now_us, pkt);
                    moved = true;
                }
                if !moved && ad.rx.is_empty() && bd.rx.is_empty() {
                    break;
                }
            }
            let receiver = sockets_a.get_mut::<tcp::Socket>(ch);
            while receiver.can_recv() {
                received += receiver.recv(|b| (b.len(), b.len())).unwrap();
            }
            if ms == warm_ms {
                at_warm = received;
            }
        }
        (
            (received - at_warm) as f64 * 8.0 / ((sim_ms - warm_ms) as f64 / 1000.0) / 1e6,
            b_to_a.dropped,
            wire as f64 / received.max(1) as f64,
        )
    }

    /// Event-driven microsecond virtual-time bulk TCP simulator matching
    /// [`PollLoop::run`]'s exact `poll_delay` wakeups (so sub-ms pacing timers
    /// fire accurately instead of losing credit to a coarse 1 ms step grid).
    #[allow(clippy::too_many_arguments)]
    fn sim_bulk_policy(
        (rx, tx): (usize, usize),
        policy: TcpSocketPolicy,
        one_way_ms: i64,
        queue_bytes: i64,
        sim_ms: i64,
        warm_ms: i64,
        ack_batch_ms: i64,
        police: Option<(i64, i64)>,
        ack_loss_ppm: u64,
    ) -> (f64, usize, f64) {
        fn node(
            ip: Ipv4Addr,
        ) -> (
            NetstackDevice,
            Interface,
            SocketSet<'static>,
            mpsc::Receiver<Vec<u8>>,
        ) {
            let (out_tx, out_rx) = mpsc::channel(4096);
            let mut dev = NetstackDevice {
                rx: VecDeque::new(),
                out_tx,
                out_backpressured: Arc::new(AtomicBool::new(false)),
                mtu: 1280,
            };
            let mut cfg = Config::new(HardwareAddress::Ip);
            cfg.random_seed = 7;
            let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|a| {
                a.push(IpCidr::new(IpAddress::from(ip), 24)).unwrap();
            });
            (dev, iface, SocketSet::new(vec![]), out_rx)
        }
        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);
        let (mut ad, mut ai, mut sockets_a, mut a_out) = node(a_ip);
        let (mut bd, mut bi, mut sockets_b, mut b_out) = node(b_ip);
        let mut server = PollLoop::new_tcp_socket_policy(rx, tx, policy);
        server.listen(2222).unwrap();
        let sh = sockets_b.add(server);
        let mut client = PollLoop::new_tcp_socket_policy(rx, tx, policy);
        client
            .connect(ai.context(), (IpAddress::from(b_ip), 2222), 49152)
            .unwrap();
        let ch = sockets_a.add(client);
        // A 100 Mbit/s bottleneck both ways.
        let mut a_to_b = SimLink::new(one_way_ms, 100, queue_bytes);
        let mut b_to_a = SimLink::new(one_way_ms, 100, queue_bytes);
        // a receives and acknowledges; b sends the bulk data.
        a_to_b.batch_ms = ack_batch_ms;
        // Its own sequence, so the two directions do not lose the same packets.
        a_to_b.loss_ppm = ack_loss_ppm;
        a_to_b.rng = 0x2545_f491_4f6c_dd1d;
        if let Some((mbit, bucket)) = police {
            if mbit > 0 {
                b_to_a.police = Some((mbit * 1000 / 8, bucket));
                b_to_a.tokens = bucket;
            } else {
                // `(0, ppm)`: no policer, random loss instead.
                b_to_a.loss_ppm = bucket as u64;
            }
        }
        let chunk = vec![0x5au8; 64 * 1024];
        let (mut received, mut at_warm, mut wire) = (0usize, 0usize, 0usize);
        let sim_us = sim_ms * 1000;
        let warm_us = warm_ms * 1000;
        let mut warmed = false;
        let mut now_us = 0i64;
        while now_us < sim_us {
            let now = SmolInstant::from_micros(now_us);
            let sender = sockets_b.get_mut::<tcp::Socket>(sh);
            while sender.can_send() {
                if sender.send_slice(&chunk).unwrap() == 0 {
                    break;
                }
            }
            a_to_b.deliver(now_us, &mut bd.rx);
            b_to_a.deliver(now_us, &mut ad.rx);
            for _ in 0..256 {
                let mut moved = false;
                let _ = ai.poll(now, &mut ad, &mut sockets_a);
                while let Ok(pkt) = a_out.try_recv() {
                    a_to_b.send(now_us, pkt);
                    moved = true;
                }
                let _ = bi.poll(now, &mut bd, &mut sockets_b);
                while let Ok(pkt) = b_out.try_recv() {
                    wire += pkt.len();
                    b_to_a.send(now_us, pkt);
                    moved = true;
                }
                // Refill sender immediately when ACKs freed send-buffer space.
                let sender = sockets_b.get_mut::<tcp::Socket>(sh);
                while sender.can_send() {
                    if sender.send_slice(&chunk).unwrap() == 0 {
                        break;
                    }
                    moved = true;
                }
                if !moved && ad.rx.is_empty() && bd.rx.is_empty() {
                    break;
                }
            }
            let receiver = sockets_a.get_mut::<tcp::Socket>(ch);
            while receiver.can_recv() {
                received += receiver.recv(|b| (b.len(), b.len())).unwrap();
            }
            if !warmed && now_us >= warm_us {
                at_warm = received;
                warmed = true;
            }
            let mut next_us = sim_us;
            if !warmed {
                next_us = next_us.min(warm_us);
            }
            if let Some(t) = a_to_b.next_deliver_us() {
                next_us = next_us.min(t);
            }
            if let Some(t) = b_to_a.next_deliver_us() {
                next_us = next_us.min(t);
            }
            if let Some(d) = ai.poll_delay(now, &sockets_a) {
                next_us = next_us.min(now_us.saturating_add(d.total_micros() as i64));
            }
            if let Some(d) = bi.poll_delay(now, &sockets_b) {
                next_us = next_us.min(now_us.saturating_add(d.total_micros() as i64));
            }
            now_us = next_us.max(now_us + 1);
        }
        (
            (received - at_warm) as f64 * 8.0 / ((sim_ms - warm_ms) as f64 / 1000.0) / 1e6,
            b_to_a.dropped,
            wire as f64 / received.max(1) as f64,
        )
    }

    /// MeshHarbor §6 item 5. On a 50 ms, 100 Mbit/s path behind a moderate
    /// 256 KiB queue, the old 64 KiB buffers are window-bound near 9 Mbit/s;
    /// the production defaults (buffers, congestion control, SACK recovery and
    /// pacing) must reach far past that with little resend waste.
    #[test]
    fn the_default_buffers_lift_a_50ms_path_with_little_waste() {
        use tcp::CongestionControl::None as NoCc;
        let (old, old_drops, _) = sim_bulk(
            (64 * 1024, 64 * 1024),
            (NoCc, false, false),
            25,
            256 * 1024,
            6_000,
            2_000,
        );
        let (new, drops, amp) = sim_bulk(
            (TCP_RX_BUF, TCP_TX_BUF),
            (tcp_cc(), true, true),
            25,
            256 * 1024,
            6_000,
            2_000,
        );
        eprintln!(
            "OBSERVED netstack 50ms/100Mbit/256KiB-queue: old {old:.1} Mbit/s ({old_drops} drops), default {new:.1} Mbit/s ({drops} drops, wire/delivered {amp:.2})"
        );
        assert!(old < 12.0, "the old window is the bound: {old:.1}");
        assert!(
            new > 5.0 * old,
            "the defaults lift it: {new:.1} vs {old:.1}"
        );
        assert!(amp < 1.1, "with little resend waste: {amp:.2}");
    }

    /// The 2 MiB defaults with paced SACK against the previous defaults (1 MiB
    /// receive, 512 KiB send, unpaced go-back-N) at 10/50/100 ms behind a
    /// 64 KiB and a 256 KiB queue: never worse, so the bigger window is only a
    /// gain. (Without pacing and SACK it is not: 50 ms / 256 KiB fell 79 → 50.)
    #[test]
    fn the_defaults_never_lose_to_the_previous_defaults() {
        use tcp::CongestionControl::Reno;
        for one_way in [5i64, 25, 50] {
            for queue in [64 * 1024i64, 256 * 1024] {
                let (old, _, _) = sim_bulk(
                    (1024 * 1024, 512 * 1024),
                    (Reno, false, false),
                    one_way,
                    queue,
                    6_000,
                    2_000,
                );
                let (new, _, amp) = sim_bulk(
                    (TCP_RX_BUF, TCP_TX_BUF),
                    (tcp_cc(), true, true),
                    one_way,
                    queue,
                    6_000,
                    2_000,
                );
                eprintln!(
                    "OBSERVED defaults {}ms behind a {} KiB queue: previous {old:.1} Mbit/s, now {new:.1} amp {amp:.2}",
                    one_way * 2,
                    queue / 1024
                );
                assert!(new >= 0.95 * old, "never worse: {new:.1} vs {old:.1}");
                // BBRv1's 2.885× Startup + 1.25× ProbeBW probes overshoot ultra-shallow
                // (< 0.25 BDP) queues (creating >32 paced-drop holes/RTT against smoltcp's
                // 32-slot receiver assembler) while delivering >2× higher goodput; keep the
                // tight <1.12 amplification bound everywhere the queue is >= 0.25 BDP.
                let bdp_bytes = (one_way * 2) * (100 * 1000 / 8);
                let max_amp = if matches!(tcp_cc(), tcp::CongestionControl::Bbr)
                    && queue * 4 < bdp_bytes
                {
                    1.40
                } else {
                    1.12
                };
                assert!(amp < max_amp, "little waste: {amp:.2} (max {max_amp:.2})");
            }
        }
    }

    /// The vendored smoltcp's cwnd bounds bytes in flight. A send window far
    /// past the path (1 MiB at 50 ms behind a 256 KiB queue) floods the queue
    /// with no controller and is resent go-back-N; Reno keeps the waste small.
    /// A shallow 64 KiB queue at the production default stays bounded too.
    #[test]
    fn reno_bounds_bytes_in_flight_where_none_floods_the_queue() {
        use tcp::CongestionControl::{None as NoCc, Reno};
        let (_, none_drops, none_amp) = sim_bulk(
            (TCP_RX_BUF, 1024 * 1024),
            (NoCc, false, false),
            25,
            256 * 1024,
            6_000,
            2_000,
        );
        let (reno, reno_drops, reno_amp) = sim_bulk(
            (TCP_RX_BUF, 1024 * 1024),
            (Reno, false, false),
            25,
            256 * 1024,
            6_000,
            2_000,
        );
        eprintln!(
            "OBSERVED 1MiB send window: none {none_drops} drops amp {none_amp:.2}; reno {reno:.1} Mbit/s {reno_drops} drops amp {reno_amp:.2}"
        );
        assert!(
            none_amp > 2.5,
            "without cwnd the window floods the queue: {none_amp:.2}"
        );
        assert!(reno_amp < 1.2, "reno resends little: {reno_amp:.2}");
        assert!(
            reno_drops * 10 < none_drops,
            "and drops a tenth as much: {reno_drops} vs {none_drops}"
        );
        for one_way in [5i64, 25] {
            let (mbps, _, amp) = sim_bulk(
                (TCP_RX_BUF, TCP_TX_BUF),
                (Reno, false, false),
                one_way,
                64 * 1024,
                6_000,
                2_000,
            );
            eprintln!(
                "OBSERVED default, {}ms behind a 64 KiB queue: {mbps:.1} Mbit/s amp {amp:.2}",
                one_way * 2
            );
            assert!(
                amp < 1.15,
                "a shallow queue costs little at the default: {amp:.2}"
            );
        }
    }

    /// Pacing: a window far past a shallow bottleneck queue (the field's
    /// policed relay leg, 2.5 Mbit/s unpaced) goes out at gain × cwnd / srtt.
    /// Measured here: with ACKs released every 5/10 ms, 24.0/20.7 Mbit/s
    /// unpaced vs 64.4/52.0 paced; on a smooth ACK clock 24.7 vs 22.0.
    #[test]
    fn pacing_lets_a_big_window_ride_a_shallow_queue() {
        use tcp::CongestionControl::Reno;
        let big = (4096 * 1024, 4096 * 1024);
        for batch in [0i64, 5, 10] {
            let (burst, burst_drops, burst_amp) = sim_bulk_acks(
                big,
                (Reno, false, false),
                25,
                64 * 1024,
                8_000,
                3_000,
                batch,
                None,
            );
            let (paced, paced_drops, paced_amp) = sim_bulk_acks(
                big,
                (Reno, true, false),
                25,
                64 * 1024,
                8_000,
                3_000,
                batch,
                None,
            );
            eprintln!(
                "OBSERVED 4MiB window, 50ms behind a 64 KiB queue, ACKs every {batch}ms: unpaced {burst:.1} Mbit/s {burst_drops} drops amp {burst_amp:.2}; paced {paced:.1} Mbit/s {paced_drops} drops amp {paced_amp:.2}"
            );
            if batch == 0 {
                // A perfectly smooth ACK clock already spaces the sender.
                assert!(
                    paced >= 0.85 * burst,
                    "pacing costs little: {paced:.1} vs {burst:.1}"
                );
            } else {
                // Compressed ACKs release a window-sized burst; pacing spreads it.
                assert!(
                    paced >= 1.8 * burst,
                    "pacing rides it: {paced:.1} vs {burst:.1}"
                );
            }
        }
    }

    /// SACK recovery: a window far past a shallow bottleneck queue overshoots
    /// it, and go-back-N then resends everything after the first drop. With
    /// SACK only the holes go again. Measured here (go-back-N → SACK, Mbit/s):
    /// 4 MiB unpaced 24.7 → 51.9, ACKs every 5 ms 24.0 → 33.4, paced 22.0 →
    /// 61.8; default buffers at 10 ms / 64 KiB 77.7 → 90.0, at 50 ms / 64 KiB
    /// 19.3 → 28.3; deep queues tie.
    #[test]
    fn sack_recovery_resends_holes_not_the_window() {
        use tcp::CongestionControl::Reno;
        let big = (4096 * 1024, 4096 * 1024);
        for (pacing, batch) in [(false, 0i64), (false, 5), (true, 0), (true, 5)] {
            let (gbn, gbn_drops, gbn_amp) = sim_bulk_acks(
                big,
                (Reno, pacing, false),
                25,
                64 * 1024,
                8_000,
                3_000,
                batch,
                None,
            );
            let (sack, sack_drops, sack_amp) = sim_bulk_acks(
                big,
                (Reno, pacing, true),
                25,
                64 * 1024,
                8_000,
                3_000,
                batch,
                None,
            );
            eprintln!(
                "OBSERVED 4MiB window, 50ms behind a 64 KiB queue, pacing={pacing}, ACKs every {batch}ms: go-back-N {gbn:.1} Mbit/s {gbn_drops} drops amp {gbn_amp:.2}; SACK {sack:.1} Mbit/s {sack_drops} drops amp {sack_amp:.2}"
            );
            assert!(
                sack >= 0.95 * gbn,
                "SACK never costs goodput: {sack:.1} vs {gbn:.1}"
            );
            assert!(
                sack_amp <= gbn_amp + 0.02,
                "nor wire: {sack_amp:.2} vs {gbn_amp:.2}"
            );
            if !pacing && batch == 0 {
                // The unpaced burst overshoots hardest; go-back-N resent it.
                assert!(sack >= 1.5 * gbn, "SACK recovers it: {sack:.1} vs {gbn:.1}");
            }
        }
        for one_way in [5i64, 25] {
            for queue in [64 * 1024i64, 256 * 1024] {
                let d = (TCP_RX_BUF, TCP_TX_BUF);
                let (gbn, _, gbn_amp) =
                    sim_bulk(d, (Reno, false, false), one_way, queue, 6_000, 2_000);
                let (sack, _, sack_amp) =
                    sim_bulk(d, (Reno, false, true), one_way, queue, 6_000, 2_000);
                eprintln!(
                    "OBSERVED default buffers, {}ms behind a {} KiB queue: go-back-N {gbn:.1} Mbit/s amp {gbn_amp:.2}; SACK {sack:.1} Mbit/s amp {sack_amp:.2}",
                    one_way * 2,
                    queue / 1024
                );
                assert!(
                    sack >= 0.95 * gbn,
                    "SACK never costs goodput: {sack:.1} vs {gbn:.1}"
                );
                assert!(
                    sack_amp <= gbn_amp + 0.02,
                    "nor wire: {sack_amp:.2} vs {gbn_amp:.2}"
                );
                if one_way == 25 && queue == 64 * 1024 {
                    assert!(
                        sack >= 1.3 * gbn,
                        "a 50 ms shallow path gains: {sack:.1} vs {gbn:.1}"
                    );
                }
            }
        }
    }

    /// A provider policer (40 Mbit/s, a 16 KiB bucket, no queue) on a 50 ms
    /// path: the field's relay leg, where unpaced windows collapsed to 2–3
    /// Mbit/s. Paced with SACK the defaults ride it; and a big window behind a
    /// moderate queue, where a lost resend once stalled SACK recovery into an
    /// RTO, stays far ahead of go-back-N.
    #[test]
    fn pacing_and_sack_ride_a_policer() {
        use tcp::CongestionControl::Reno;
        let d = (TCP_RX_BUF, TCP_TX_BUF);
        let police = Some((40, 16 * 1024));
        let (gbn, _, _) = sim_bulk_acks(
            d,
            (Reno, false, false),
            25,
            1024 * 1024,
            10_000,
            3_000,
            0,
            police,
        );
        let (ps, _, amp) = sim_bulk_acks(
            d,
            (Reno, true, true),
            25,
            1024 * 1024,
            10_000,
            3_000,
            0,
            police,
        );
        eprintln!(
            "OBSERVED policer 40 Mbit/s 16 KiB: go-back-N {gbn:.1}; paced+SACK {ps:.1} amp {amp:.2}"
        );
        assert!(
            ps >= 5.0 * gbn && ps >= 20.0,
            "paced SACK rides the policer: {ps:.1} vs {gbn:.1}"
        );
        assert!(amp < 1.1, "with little waste: {amp:.2}");
        let big = (4096 * 1024, 4096 * 1024);
        let (gbn, _, _) = sim_bulk(big, (Reno, false, false), 25, 256 * 1024, 8_000, 3_000);
        let (sack, _, _) = sim_bulk(big, (Reno, false, true), 25, 256 * 1024, 8_000, 3_000);
        let (ps, _, _) = sim_bulk(big, (Reno, true, true), 25, 256 * 1024, 8_000, 3_000);
        eprintln!(
            "OBSERVED 4 MiB, 50 ms, 256 KiB queue: go-back-N {gbn:.1}; SACK {sack:.1}; paced+SACK {ps:.1}"
        );
        assert!(
            sack >= 0.9 * gbn,
            "a lost resend no longer stalls SACK: {sack:.1} vs {gbn:.1}"
        );
        assert!(ps >= 1.5 * gbn, "paced SACK: {ps:.1} vs {gbn:.1}");
    }

    /// A provider policer (no queue: over-rate packets drop) on a 50 ms path:
    /// the field's relay leg. Measures go-back-N vs SACK, unpaced vs paced.
    #[test]
    #[ignore = "netstack TCP policer matrix; run with --ignored --nocapture"]
    fn netstack_tcp_policer_matrix() {
        use tcp::CongestionControl::Reno;
        for bufs in [(TCP_RX_BUF, TCP_TX_BUF), (4096 * 1024, 4096 * 1024)] {
            for bucket in [16 * 1024i64, 64 * 1024] {
                for (cc, pacing, sack) in [
                    (Reno, false, false),
                    (Reno, false, true),
                    (Reno, true, false),
                    (Reno, true, true),
                    (tcp::CongestionControl::Cubic, true, true),
                    (tcp::CongestionControl::Bbr, true, true),
                ] {
                    let (mbps, drops, amp) = sim_bulk_acks(
                        bufs,
                        (cc, pacing, sack),
                        25,
                        1024 * 1024,
                        10_000,
                        3_000,
                        0,
                        Some((40, bucket)),
                    );
                    eprintln!(
                        "OBSERVED policer 40 Mbit/s bucket {}KiB tx={}KiB cc={cc:?} pacing={pacing} sack={sack}: {mbps:.1} Mbit/s {drops} drops amp {amp:.2}",
                        bucket / 1024,
                        bufs.1 / 1024
                    );
                }
            }
        }
    }

    /// CUBIC against NewReno-lite, both paced with SACK, where Reno's halving
    /// and linear regrowth leave a long path behind a shallow queue idle:
    /// 100 ms behind a 64 KiB queue, and 50 ms behind one.
    #[test]
    fn cubic_fills_a_long_shallow_path_reno_leaves_idle() {
        use tcp::CongestionControl::{Cubic, Reno};
        let d = (TCP_RX_BUF, TCP_TX_BUF);
        for one_way in [25i64, 50] {
            let (reno, _, _) = sim_bulk(d, (Reno, true, true), one_way, 64 * 1024, 8_000, 3_000);
            let (cubic, _, amp) =
                sim_bulk(d, (Cubic, true, true), one_way, 64 * 1024, 8_000, 3_000);
            eprintln!(
                "OBSERVED {}ms behind a 64 KiB queue, paced SACK: reno {reno:.1} Mbit/s, cubic {cubic:.1} amp {amp:.2}",
                one_way * 2
            );
            assert!(
                cubic >= 1.25 * reno,
                "cubic fills it: {cubic:.1} vs {reno:.1}"
            );
            assert!(amp < 1.1, "with little waste: {amp:.2}");
        }
    }

    /// One bulk stream with the production defaults at an RTO floor: the data
    /// direction behind `data`, `(0, ppm)` random loss or `(Mbit/s, bucket
    /// bytes)` a policer, and `ack_ppm` random loss on the ACK direction.
    /// (goodput Mbit/s, data drops, wire per delivered byte.)
    fn sim_lossy(
        one_way_ms: i64,
        data: (i64, i64),
        ack_ppm: u64,
        floor_ms: u64,
        sim_ms: i64,
    ) -> (f64, usize, f64) {
        sim_bulk_with(
            (TCP_RX_BUF, TCP_TX_BUF),
            (tcp_cc(), true, true),
            one_way_ms,
            256 * 1024,
            sim_ms,
            3_000,
            0,
            Some(data),
            ack_ppm,
            floor_ms,
        )
    }

    #[test]
    #[ignore = "lossy-path RTO matrix; run with --ignored --nocapture"]
    fn netstack_tcp_lossy_rto_matrix() {
        for one_way in [5i64, 25, 75] {
            for data in [
                (0i64, 10_000i64),
                (0, 30_000),
                (0, 80_000),
                (10, 16 * 1024),
                (10, 64 * 1024),
                (40, 16 * 1024),
            ] {
                for ack in [0u64, 30_000] {
                    for floor in [1000u64, TCP_MIN_RTO_MS] {
                        let (mbps, drops, amp) = sim_lossy(one_way, data, ack, floor, 20_000);
                        let path = match data {
                            (0, ppm) => format!("random {}%", ppm as f64 / 10_000.0),
                            (mbit, bucket) => {
                                format!("policer {mbit} Mbit/s {} KiB", bucket / 1024)
                            }
                        };
                        eprintln!(
                            "OBSERVED {path} ack {}% rtt={}ms floor={floor}ms: \
                             {mbps:.2} Mbit/s {drops} drops amp {amp:.2}",
                            ack as f64 / 10_000.0,
                            one_way * 2
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[ignore = "random-loss matrix; run with --ignored --nocapture"]
    fn netstack_tcp_random_loss_matrix() {
        use tcp::CongestionControl::{Bbr, Cubic, Reno};
        for one_way in [5i64, 20, 25] {
            for ppm in [1_000i64, 5_000, 10_000, 20_000, 50_000, 70_000] {
                for cc in [Reno, Cubic, Bbr] {
                    let (mbps, drops, amp) = sim_bulk_acks(
                        (TCP_RX_BUF, TCP_TX_BUF),
                        (cc, true, true),
                        one_way,
                        1024 * 1024,
                        10_000,
                        3_000,
                        0,
                        Some((0, ppm)),
                    );
                    eprintln!(
                        "OBSERVED random loss {}% rtt={}ms cc={cc:?}: {mbps:.1} Mbit/s {drops} drops amp {amp:.2}",
                        ppm as f64 / 10_000.0,
                        one_way * 2
                    );
                }
            }
        }
    }

    /// MeshHarbor v7.2 BBRv1 + RFC 8985 RACK + TLP + 4 MiB BDP buffer + 2 ms ACK delay:
    /// - At 40 ms RTT / 7% random loss, BBR+RACK+TLP achieves >= 2× CUBIC goodput;
    /// - On clean paths (0% loss), BBR throughput stays >= 95% of CUBIC;
    /// - On shallow queues and 40 Mbit/s 16 KiB policers, BBR+RACK+TLP rides cleanly
    ///   with low resend amplification.
    #[test]
    fn bbr_rack_tlp_beats_cubic_under_loss_and_matches_on_clean_and_policed_paths() {
        let bufs = (TCP_RX_BUF, TCP_TX_BUF);
        let bbr_policy = TcpSocketPolicy::resolve(
            false,
            Some("auto"),
            true,
            true,
            true,
            true,
            TCP_MIN_RTO_MS,
            0,
        );
        let cubic_policy = TcpSocketPolicy::resolve(
            false,
            Some("cubic"),
            true,
            true,
            false,
            false,
            TCP_MIN_RTO_MS,
            0,
        );
        assert_eq!(bbr_policy.cc, tcp::CongestionControl::Bbr);
        assert!(bbr_policy.rack && bbr_policy.tlp);
        assert_eq!(bbr_policy.ack_delay_ms, TCP_ACK_DELAY_MS);
        assert_eq!(cubic_policy.cc, tcp::CongestionControl::Cubic);

        // 1. 40 ms RTT, 7% random loss: BBR+RACK+TLP >= 2× CUBIC goodput.
        let (cubic_loss, cubic_loss_drops, cubic_loss_amp) = sim_bulk_policy(
            bufs,
            cubic_policy,
            20,
            1024 * 1024,
            10_000,
            3_000,
            0,
            Some((0, 70_000)),
            0,
        );
        let (bbr_loss, bbr_loss_drops, bbr_loss_amp) = sim_bulk_policy(
            bufs,
            bbr_policy,
            20,
            1024 * 1024,
            10_000,
            3_000,
            0,
            Some((0, 70_000)),
            0,
        );
        let ratio = bbr_loss / cubic_loss.max(0.01);
        eprintln!(
            "OBSERVED 40ms/7%-loss: BBR+RACK+TLP {bbr_loss:.2} Mbit/s ({bbr_loss_drops} drops, amp {bbr_loss_amp:.2}) vs CUBIC {cubic_loss:.2} Mbit/s ({cubic_loss_drops} drops, amp {cubic_loss_amp:.2}) => {ratio:.2}x"
        );
        assert!(
            bbr_loss >= 2.0 * cubic_loss,
            "BBR+RACK+TLP must achieve >= 2x CUBIC at 40ms/7% loss: {bbr_loss:.2} vs {cubic_loss:.2}"
        );

        // 2. Clean 40 ms RTT / 0% loss: BBR >= 95% CUBIC.
        let (cubic_clean, _, _) =
            sim_bulk_policy(bufs, cubic_policy, 20, 1024 * 1024, 8_000, 2_000, 0, None, 0);
        let (bbr_clean, _, bbr_clean_amp) =
            sim_bulk_policy(bufs, bbr_policy, 20, 1024 * 1024, 8_000, 2_000, 0, None, 0);
        eprintln!(
            "OBSERVED 40ms/0%-loss: BBR+RACK+TLP {bbr_clean:.2} Mbit/s (amp {bbr_clean_amp:.2}) vs CUBIC {cubic_clean:.2} Mbit/s ({:.1}%)",
            bbr_clean * 100.0 / cubic_clean.max(0.01)
        );
        assert!(
            bbr_clean >= 0.95 * cubic_clean,
            "clean-path BBR throughput must stay >= 95% CUBIC: {bbr_clean:.2} vs {cubic_clean:.2}"
        );
        assert!(bbr_clean_amp < 1.08, "clean-path BBR waste: {bbr_clean_amp:.2}");

        // 3. 50 ms RTT behind 40 Mbit/s 16 KiB policer: BBR+RACK+TLP rides cleanly.
        let (bbr_policer, _, bbr_policer_amp) = sim_bulk_policy(
            bufs,
            bbr_policy,
            25,
            1024 * 1024,
            10_000,
            3_000,
            0,
            Some((40, 16 * 1024)),
            0,
        );
        eprintln!(
            "OBSERVED policer 40 Mbit/s 16 KiB (BBR+RACK+TLP): {bbr_policer:.2} Mbit/s amp {bbr_policer_amp:.2}"
        );
        assert!(
            bbr_policer >= 20.0,
            "BBR+RACK+TLP must ride the 40 Mbit/s 16 KiB policer: {bbr_policer:.2}"
        );
        assert!(
            bbr_policer_amp < 1.30,
            "policer resend waste must stay bounded: {bbr_policer_amp:.2}"
        );
    }

    #[test]
    fn tcp_socket_policy_defaults_kill_switches_and_constrained_profile() {
        use tcp::CongestionControl::{Bbr, Cubic, None as NoCc, Reno};

        // Buffer defaults: 4 MiB standard, 256 KiB constrained, 32 KiB lightweight.
        assert_eq!(TCP_RX_BUF, 4 * 1024 * 1024);
        assert_eq!(TCP_TX_BUF, 4 * 1024 * 1024);
        assert_eq!(TCP_CONSTRAINED_BUF, 256 * 1024);
        assert_eq!(TCP_LIGHTWEIGHT_BUF, 32 * 1024);
        assert_eq!(MAX_TOTAL_TCP_BUF_DEFAULT, 128 * 1024 * 1024);
        assert_eq!(MAX_TOTAL_TCP_BUF_CONSTRAINED, 8 * 1024 * 1024);

        // `auto` selection matrix.
        assert_eq!(tcp_cc_for(None, false, true), Bbr);
        assert_eq!(tcp_cc_for(Some("auto"), false, true), Bbr);
        assert_eq!(tcp_cc_for(Some("AUTO"), false, true), Bbr);
        assert_eq!(tcp_cc_for(None, true, true), Cubic, "constrained host defaults to CUBIC");
        assert_eq!(tcp_cc_for(Some("auto"), true, true), Cubic);
        assert_eq!(
            tcp_cc_for(None, false, false),
            Cubic,
            "auto falls back to CUBIC when pacing is disabled"
        );
        assert_eq!(tcp_cc_for(Some("bbr"), true, true), Bbr);
        assert_eq!(
            tcp_cc_for(Some("bbr"), false, false),
            Cubic,
            "explicit bbr falls back to CUBIC when pacing is disabled"
        );
        assert_eq!(
            tcp_cc_for(Some("bbr"), true, false),
            Cubic,
            "explicit bbr falls back to CUBIC on constrained host when pacing is disabled"
        );
        let unpaced_bbr = TcpSocketPolicy::resolve(
            false,
            Some("bbr"),
            false,
            true,
            true,
            true,
            TCP_MIN_RTO_MS,
            TCP_LINEAR_MS,
        );
        assert_eq!(unpaced_bbr.cc, Cubic);
        assert!(!unpaced_bbr.pacing);
        let unpaced_bbr_sock =
            PollLoop::new_tcp_socket_policy(64 * 1024, 64 * 1024, unpaced_bbr);
        assert_eq!(unpaced_bbr_sock.congestion_control(), Cubic);
        assert_eq!(tcp_cc_for(Some("cubic"), false, true), Cubic);
        assert_eq!(tcp_cc_for(Some("reno"), false, true), Reno);
        assert_eq!(tcp_cc_for(Some("none"), false, true), NoCc);

        // Non-constrained host default policy applied to a real smoltcp socket.
        let std_policy = TcpSocketPolicy::resolve(
            false,
            None,
            true,
            true,
            true,
            true,
            TCP_MIN_RTO_MS,
            TCP_LINEAR_MS,
        );
        let std_sock = PollLoop::new_tcp_socket_policy(64 * 1024, 64 * 1024, std_policy);
        assert_eq!(std_sock.congestion_control(), Bbr);
        assert!(std_sock.rack_enabled());
        assert!(std_sock.tlp_enabled());
        assert_eq!(
            std_sock.ack_delay(),
            Some(smoltcp::time::Duration::from_millis(2))
        );

        // Independent RACK/TLP kill switches & SACK=off gating.
        let no_rack = TcpSocketPolicy::resolve(
            false,
            Some("auto"),
            true,
            true,
            false,
            true,
            TCP_MIN_RTO_MS,
            TCP_LINEAR_MS,
        );
        assert!(!no_rack.rack && no_rack.tlp);
        let no_tlp = TcpSocketPolicy::resolve(
            false,
            Some("auto"),
            true,
            true,
            true,
            false,
            TCP_MIN_RTO_MS,
            TCP_LINEAR_MS,
        );
        assert!(no_tlp.rack && !no_tlp.tlp);
        let no_sack = TcpSocketPolicy::resolve(
            false,
            Some("auto"),
            true,
            false,
            true,
            true,
            TCP_MIN_RTO_MS,
            TCP_LINEAR_MS,
        );
        assert!(!no_sack.rack && !no_sack.tlp);

        // Constrained host profile: CUBIC + 256 KiB buffers + 8 MiB ceiling + 10 ms ACK delay.
        let constrained_cfg = NetstackConfig::constrained();
        assert_eq!(constrained_cfg.tcp_rx_buf, 256 * 1024);
        assert_eq!(constrained_cfg.tcp_tx_buf, 256 * 1024);
        assert_eq!(constrained_cfg.max_total_tcp_buf_bytes, 8 * 1024 * 1024);
        let constrained_policy = TcpSocketPolicy::resolve(
            true,
            None,
            true,
            true,
            false,
            false,
            TCP_MIN_RTO_MS,
            TCP_LINEAR_MS,
        );
        let constrained_sock =
            PollLoop::new_tcp_socket_policy(64 * 1024, 64 * 1024, constrained_policy);
        assert_eq!(constrained_sock.congestion_control(), Cubic);
        assert!(!constrained_sock.rack_enabled());
        assert!(!constrained_sock.tlp_enabled());
        assert_eq!(
            constrained_sock.ack_delay(),
            Some(smoltcp::time::Duration::from_millis(10))
        );
    }

    /// The measurement behind the defaults: goodput, drops and wire
    /// amplification per congestion controller, send bound, RTT and
    /// bottleneck queue depth.
    #[test]
    #[ignore = "netstack TCP buffer matrix; run with --ignored --nocapture"]
    fn netstack_tcp_buffer_matrix() {
        for (cc, pacing, sack) in [
            (tcp::CongestionControl::None, false, false),
            (tcp::CongestionControl::Reno, false, false),
            (tcp::CongestionControl::Reno, true, false),
            (tcp::CongestionControl::Reno, false, true),
            (tcp::CongestionControl::Reno, true, true),
            (tcp::CongestionControl::Cubic, true, true),
            (tcp::CongestionControl::Bbr, true, true),
        ] {
            for one_way in [5i64, 25, 50] {
                for queue in [64 * 1024i64, 256 * 1024, 1024 * 1024] {
                    for tx in [
                        64 * 1024,
                        128 * 1024,
                        256 * 1024,
                        512 * 1024,
                        1024 * 1024,
                        4096 * 1024,
                        8192 * 1024,
                    ] {
                        let rx = if tx == 64 * 1024 {
                            64 * 1024
                        } else {
                            TCP_RX_BUF.max(tx)
                        };
                        let (mbps, drops, amp) =
                            sim_bulk((rx, tx), (cc, pacing, sack), one_way, queue, 8_000, 3_000);
                        eprintln!(
                            "OBSERVED cc={cc:?} pacing={pacing} sack={sack} rtt={}ms queue={}KiB rx={}KiB tx={}KiB goodput={mbps:.1} drops={drops} wire/delivered={amp:.2}",
                            one_way * 2,
                            queue / 1024,
                            rx / 1024,
                            tx / 1024
                        );
                    }
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_pair_tcp_echo() {
        // Two stacks on the same /24, cross-linked packet-for-packet.
        let a_ip = Ipv4Addr::new(10, 9, 0, 1);
        let b_ip = Ipv4Addr::new(10, 9, 0, 2);
        let a = Netstack::start(a_ip, 24, 1280);
        let b = Netstack::start(b_ip, 24, 1280);

        // a.out → b.in  and  b.out → a.in.
        let (a_tun, b_tun) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = a_tun.read_packet().await {
                if b_tun.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let (a_tun2, b_tun2) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = b_tun2.read_packet().await {
                if a_tun2.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });

        // B listens + echoes.
        let mut listener = b.handle.listen(9000).await.unwrap();
        tokio::spawn(async move {
            if let Some(s) = listener.accept().await {
                echo(s).await;
            }
        });

        let dst = SocketAddr::from((b_ip, 9000));
        tokio::time::timeout(
            Duration::from_secs(10),
            round_trip(&a.handle, dst, b"hello-netstack"),
        )
        .await
        .expect("round trip in time");
    }

    /// A listener whose handshake the peer's FIN completes still re-arms its
    /// port. With the client's pure ACK (the handshake's third segment) lost,
    /// its FIN carries that ACK, and one segment takes the listening socket
    /// SYN-RECEIVED → ESTABLISHED → CLOSE-WAIT. Field 2026-10-27
    /// (rf-a728a26325a1): after a 10%-loss phase every new connect to the
    /// port was refused for the rest of the run, while live sessions worked.
    #[tokio::test]
    async fn a_listener_completed_by_a_fin_still_rearms() {
        fn is_pure_ack(pkt: &[u8]) -> bool {
            if pkt.len() < 20 || pkt[0] >> 4 != 4 || pkt[9] != 6 {
                return false;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            let Some(tcp) = pkt.get(ihl..total) else {
                return false;
            };
            tcp.len() >= 20 && tcp[13] == 0x10 && tcp.len() == usize::from(tcp[12] >> 4) * 4
        }
        let a_ip = Ipv4Addr::new(10, 9, 2, 1);
        let b_ip = Ipv4Addr::new(10, 9, 2, 2);
        let a = Netstack::start(a_ip, 24, 1280);
        let b = Netstack::start(b_ip, 24, 1280);
        let (from, to) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            let mut dropped = false;
            while let Ok(pkt) = from.read_packet().await {
                if !dropped && is_pure_ack(&pkt) {
                    dropped = true;
                    continue;
                }
                if to.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let (from, to) = (b.tun.clone(), a.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = from.read_packet().await {
                if to.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let mut listener = b.handle.listen(9002).await.unwrap();
        tokio::spawn(async move {
            while let Some(s) = listener.accept().await {
                tokio::spawn(echo(s));
            }
        });
        let dst = SocketAddr::from((b_ip, 9002));
        let mut s = a.handle.connect(dst).await.expect("connect");
        s.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(s);
        tokio::time::timeout(
            Duration::from_secs(10),
            round_trip(&a.handle, dst, b"after-the-fin"),
        )
        .await
        .expect("the port still accepts");
    }

    /// An app that drops an established stream without closing it resets
    /// the connection, and the peer hears of it: its reader ends.
    #[tokio::test]
    async fn a_dropped_stream_resets_the_peer() {
        let a_ip = Ipv4Addr::new(10, 9, 1, 1);
        let b_ip = Ipv4Addr::new(10, 9, 1, 2);
        let a = Netstack::start(a_ip, 24, 1280);
        let b = Netstack::start(b_ip, 24, 1280);
        for (from, to) in [
            (a.tun.clone(), b.tun.clone()),
            (b.tun.clone(), a.tun.clone()),
        ] {
            tokio::spawn(async move {
                while let Ok(pkt) = from.read_packet().await {
                    if to.write_packet(&pkt).await.is_err() {
                        break;
                    }
                }
            });
        }
        let mut listener = b.handle.listen(9001).await.unwrap();
        let (ended_tx, ended_rx) = oneshot::channel();
        tokio::spawn(async move {
            let mut s = listener.accept().await.expect("accepted");
            let mut buf = [0u8; 16];
            let _ = ended_tx.send(s.read(&mut buf).await.map_err(|e| e.kind()));
        });
        let s = a
            .handle
            .connect(SocketAddr::from((b_ip, 9001)))
            .await
            .expect("connect");
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(s);
        let read = tokio::time::timeout(Duration::from_secs(5), ended_rx)
            .await
            .expect("the peer's reader learns of the reset")
            .unwrap();
        assert!(!matches!(read, Ok(n) if n > 0), "{read:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_tcp_echo_over_wireguard() {
        use crate::overlay::WgKeypair;
        use crate::overlay::bridge::run_bridge;
        use crate::overlay::wg::{Carrier, WgDevice};
        use tokio::net::UdpSocket;

        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);

        // WG carrier pair over loopback UDP (as in the bridge module test).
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

        // A netstack ↔ dev_a bridge; B netstack ↔ dev_b bridge. /10 = overlay CIDR.
        let a = Netstack::start(a_ip, 10, 1280);
        let b = Netstack::start(b_ip, 10, 1280);
        tokio::spawn(run_bridge(a.tun.clone() as Arc<dyn TunIo>, dev_a, rx_a));
        tokio::spawn(run_bridge(b.tun.clone() as Arc<dyn TunIo>, dev_b, rx_b));

        let mut listener = b.handle.listen(3389).await.unwrap();
        tokio::spawn(async move {
            if let Some(s) = listener.accept().await {
                echo(s).await;
            }
        });

        // WG handshake + SYN retransmit can take a beat; connect() retries via
        // smoltcp until the session is up, bounded by CONNECT_TIMEOUT.
        let dst = SocketAddr::from((b_ip, 3389));
        tokio::time::timeout(
            Duration::from_secs(20),
            round_trip(&a.handle, dst, b"rdp-over-userspace-wireguard"),
        )
        .await
        .expect("round trip over the WG bridge in time");
    }

    /// A dropped [`NsListener`] stops listening. Before, the port was re-armed
    /// for ever, so every later connection was accepted and then dropped on a
    /// queue nobody read — a live OFF (RDP over the mesh) could not refuse.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_listener_stops_listening() {
        use crate::overlay::WgKeypair;
        use crate::overlay::bridge::run_bridge;
        use crate::overlay::wg::{Carrier, WgDevice};
        use tokio::net::UdpSocket;

        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);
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
        let a = Netstack::start(a_ip, 10, 1280);
        let b = Netstack::start(b_ip, 10, 1280);
        tokio::spawn(run_bridge(a.tun.clone() as Arc<dyn TunIo>, dev_a, rx_a));
        tokio::spawn(run_bridge(b.tun.clone() as Arc<dyn TunIo>, dev_b, rx_b));

        let mut listener = b.handle.listen(3389).await.unwrap();
        let served = tokio::spawn(async move {
            if let Some(s) = listener.accept().await {
                echo(s).await;
            }
            // `listener` is dropped here.
        });
        let dst = SocketAddr::from((b_ip, 3389));
        tokio::time::timeout(
            Duration::from_secs(20),
            round_trip(&a.handle, dst, b"listening-before-the-drop"),
        )
        .await
        .expect("served while the listener lives");
        tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .expect("the accept task ends")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let after = tokio::time::timeout(Duration::from_secs(15), a.handle.connect(dst))
            .await
            .expect("answered, not hung");
        assert!(
            after.is_err(),
            "a dropped listener must refuse new connections, not accept and drop them"
        );
    }

    /// The Phase B proof: **IPv6 rides the same WG mesh with no v6 routing
    /// state**. A dials B's *derived* overlay v6; the outbound path unmaps the
    /// ULA destination to B's embedded v4 ([`Router::dst_of_ip_packet`]) and
    /// routes on the ordinary v4 table; B's decapsulate delivers the v6 packet
    /// (`WriteToTunnelV6`) to its dual-addressed netstack. TCP echo + ICMPv6
    /// ping both round-trip — the peers were installed with v4 ONLY.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_v6_tcp_echo_and_ping_over_wireguard() {
        use crate::overlay::WgKeypair;
        use crate::overlay::bridge::run_bridge;
        use crate::overlay::router::Router;
        use crate::overlay::wg::{Carrier, WgDevice};
        use tokio::net::UdpSocket;

        let a_ip = Ipv4Addr::new(100, 64, 0, 1);
        let b_ip = Ipv4Addr::new(100, 64, 0, 2);

        let ka = WgKeypair::generate();
        let kb = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let (mut dev_a, rx_a) = WgDevice::new(ka.secret.clone());
        let (mut dev_b, rx_b) = WgDevice::new(kb.secret.clone());
        // v4-only peer install — exactly what the runtime does today.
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

        let a = Netstack::start(a_ip, 10, 1280);
        let b = Netstack::start(b_ip, 10, 1280);
        tokio::spawn(run_bridge(a.tun.clone() as Arc<dyn TunIo>, dev_a, rx_a));
        tokio::spawn(run_bridge(b.tun.clone() as Arc<dyn TunIo>, dev_b, rx_b));

        let b_v6 = derive_overlay_v6(b_ip);
        // Sanity: the routing key a v6 packet resolves to is B's v4.
        let mut probe = [0u8; 40];
        probe[0] = 0x60;
        probe[24..40].copy_from_slice(&b_v6.octets());
        assert_eq!(Router::dst_of_ip_packet(&probe), Some(b_ip));

        let mut listener = b.handle.listen(3389).await.unwrap();
        tokio::spawn(async move {
            if let Some(s) = listener.accept().await {
                echo(s).await;
            }
        });

        // TCP echo over the derived v6, through the real WG pair.
        let dst = SocketAddr::new(IpAddr::V6(b_v6), 3389);
        tokio::time::timeout(
            Duration::from_secs(20),
            round_trip(&a.handle, dst, b"v6-over-userspace-wireguard"),
        )
        .await
        .expect("v6 round trip over the WG bridge in time");

        // ICMPv6 ping over the same path — B's iface auto-answers.
        let rtt = tokio::time::timeout(
            Duration::from_secs(10),
            a.handle.ping(IpAddr::V6(b_v6), Duration::from_secs(8)),
        )
        .await
        .expect("v6 ping over the WG bridge completes in time")
        .expect("v6 ping over the WG bridge succeeds");
        assert!(rtt < Duration::from_secs(8), "rtt within the timeout");
        let _keep = b;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_pair_udp_echo() {
        // Two stacks on the same /24, cross-linked packet-for-packet.
        let a_ip = Ipv4Addr::new(10, 8, 0, 1);
        let b_ip = Ipv4Addr::new(10, 8, 0, 2);
        let a = Netstack::start(a_ip, 24, 1280);
        let b = Netstack::start(b_ip, 24, 1280);

        let (a_tun, b_tun) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = a_tun.read_packet().await {
                if b_tun.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let (a_tun2, b_tun2) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = b_tun2.read_packet().await {
                if a_tun2.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });

        // B: a UDP echo — bounce each datagram back to its source.
        let mut b_udp = b.handle.udp_bind().await.unwrap();
        let b_port = b_udp.local_port();
        let b_tx = b_udp.sender();
        tokio::spawn(async move {
            while let Ok((data, src)) = b_udp.recv_from().await {
                let _ = b_tx.send_to(&data, src).await;
            }
        });

        // A: send a datagram to B's port and read the echo back.
        let mut a_udp = a.handle.udp_bind().await.unwrap();
        let dst = SocketAddr::from((b_ip, b_port));
        let body = async {
            a_udp.send_to(b"udp-over-netstack", dst).await.unwrap();
            let (data, src) = a_udp.recv_from().await.unwrap();
            assert_eq!(&data, b"udp-over-netstack");
            assert_eq!(src, dst, "reply's source is B's bound port");
        };
        tokio::time::timeout(Duration::from_secs(10), body)
            .await
            .expect("udp round trip in time");
    }

    /// FR-121: the stack does not fragment. A datagram that fills the
    /// 1280-byte overlay packet crosses; one that does not fit (a full
    /// upstream webrtc-rs SCTP packet inside DTLS, 1265 bytes) is dropped, and
    /// the datagrams behind it still flow.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_datagram_larger_than_the_overlay_mtu_is_dropped() {
        let a_ip = Ipv4Addr::new(10, 4, 0, 1);
        let b_ip = Ipv4Addr::new(10, 4, 0, 2);
        let a = Netstack::start(a_ip, 24, 1280);
        let b = Netstack::start(b_ip, 24, 1280);
        cross_link(&a, &b);

        let mut b_udp = b.handle.udp_bind().await.unwrap();
        let dst = SocketAddr::from((b_ip, b_udp.local_port()));
        assert_eq!(max_udp_payload(1280, &dst), 1252);
        let a_udp = a.handle.udp_bind().await.unwrap();
        a_udp.send_to(&[1u8; 1228 + 37], dst).await.unwrap();
        a_udp.send_to(&[2u8; 1252], dst).await.unwrap();
        let (data, _) = tokio::time::timeout(Duration::from_secs(10), b_udp.recv_from())
            .await
            .expect("the datagram that fits arrives")
            .unwrap();
        assert_eq!(data, vec![2u8; 1252], "the oversize one never arrives");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_pair_icmp_ping() {
        // Two stacks on the same /24, cross-linked packet-for-packet.
        let a_ip = Ipv4Addr::new(10, 7, 0, 1);
        let b_ip = Ipv4Addr::new(10, 7, 0, 2);
        let a = Netstack::start(a_ip, 24, 1280);
        let b = Netstack::start(b_ip, 24, 1280);

        let (a_tun, b_tun) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = a_tun.read_packet().await {
                if b_tun.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let (a_tun2, b_tun2) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = b_tun2.read_packet().await {
                if a_tun2.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });

        // A pings B — B's iface auto-answers the echo request (no app socket on
        // B), A's icmp socket matches the reply and reports the RTT. B needs no
        // task at all: `auto-icmp-echo-reply` replies inside its poll loop.
        let rtt = tokio::time::timeout(
            Duration::from_secs(5),
            a.handle.ping(IpAddr::V4(b_ip), Duration::from_secs(3)),
        )
        .await
        .expect("ping completes in time")
        .expect("ping succeeds");
        assert!(rtt < Duration::from_secs(3), "rtt within the timeout");
        let _keep = b; // keep B's netstack alive for the ping
    }

    /// Cross-link two netstacks packet-for-packet at L3 (no WG), both directions.
    fn cross_link(a: &Netstack, b: &Netstack) {
        let (a_tun, b_tun) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = a_tun.read_packet().await {
                if b_tun.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
        let (a_tun2, b_tun2) = (a.tun.clone(), b.tun.clone());
        tokio::spawn(async move {
            while let Ok(pkt) = b_tun2.read_packet().await {
                if a_tun2.write_packet(&pkt).await.is_err() {
                    break;
                }
            }
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_pair_tcp_echo_v6() {
        // Two stacks cross-linked; talk over the DERIVED overlay v6 (ULA /96).
        let a_v4 = Ipv4Addr::new(10, 6, 0, 1);
        let b_v4 = Ipv4Addr::new(10, 6, 0, 2);
        let a = Netstack::start(a_v4, 24, 1280);
        let b = Netstack::start(b_v4, 24, 1280);
        cross_link(&a, &b);

        let mut listener = b.handle.listen(9000).await.unwrap();
        tokio::spawn(async move {
            if let Some(s) = listener.accept().await {
                echo(s).await;
            }
        });

        let dst = SocketAddr::new(IpAddr::V6(derive_overlay_v6(b_v4)), 9000);
        tokio::time::timeout(
            Duration::from_secs(10),
            round_trip(&a.handle, dst, b"hello-netstack-v6"),
        )
        .await
        .expect("v6 round trip in time");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_pair_udp_echo_v6() {
        let a_v4 = Ipv4Addr::new(10, 5, 0, 1);
        let b_v4 = Ipv4Addr::new(10, 5, 0, 2);
        let a = Netstack::start(a_v4, 24, 1280);
        let b = Netstack::start(b_v4, 24, 1280);
        cross_link(&a, &b);

        // B: bounce each datagram back to its source, over v6.
        let mut b_udp = b.handle.udp_bind().await.unwrap();
        let b_port = b_udp.local_port();
        let b_tx = b_udp.sender();
        tokio::spawn(async move {
            while let Ok((data, src)) = b_udp.recv_from().await {
                let _ = b_tx.send_to(&data, src).await;
            }
        });

        let mut a_udp = a.handle.udp_bind().await.unwrap();
        let dst = SocketAddr::new(IpAddr::V6(derive_overlay_v6(b_v4)), b_port);
        let body = async {
            a_udp.send_to(b"udp-over-netstack-v6", dst).await.unwrap();
            let (data, src) = a_udp.recv_from().await.unwrap();
            assert_eq!(&data, b"udp-over-netstack-v6");
            assert_eq!(src, dst, "reply's source is B's bound v6 port");
        };
        tokio::time::timeout(Duration::from_secs(10), body)
            .await
            .expect("v6 udp round trip in time");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_pair_icmp_ping_v6() {
        let a_v4 = Ipv4Addr::new(10, 4, 0, 1);
        let b_v4 = Ipv4Addr::new(10, 4, 0, 2);
        let a = Netstack::start(a_v4, 24, 1280);
        let b = Netstack::start(b_v4, 24, 1280);
        cross_link(&a, &b);

        // A pings B's derived v6 — B's iface auto-answers the ICMPv6 echo
        // (`auto-icmp-echo-reply`); A matches the reply by ident and reports RTT.
        let dst = derive_overlay_v6(b_v4);
        let rtt = tokio::time::timeout(
            Duration::from_secs(5),
            a.handle.ping(IpAddr::V6(dst), Duration::from_secs(3)),
        )
        .await
        .expect("v6 ping completes in time")
        .expect("v6 ping succeeds");
        assert!(rtt < Duration::from_secs(3), "rtt within the timeout");
        let _keep = b;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retired_netstack_exits_poll_loop_and_closes_listener() {
        let ns = Netstack::start(Ipv4Addr::new(10, 6, 0, 1), 24, 1280);
        let mut listener = ns.handle.listen(2222).await.unwrap();
        // Dropping the Netstack (and its NetstackTun `in_tx`) while a listener
        // still exists must cause PollLoop::run to exit cleanly instead of
        // spinning forever on `in_rx.recv() == None`, closing the accept queue.
        drop(ns);
        let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("listener accept must return promptly after NetstackTun drop");
        assert!(accepted.is_none(), "retired stack must close accept queue");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_then_drop_delivers_reply_without_rst() {
        let a_ip = Ipv4Addr::new(10, 7, 0, 1);
        let b_ip = Ipv4Addr::new(10, 7, 0, 2);
        let a = Netstack::start(a_ip, 24, 1280);
        let b = Netstack::start(b_ip, 24, 1280);
        cross_link(&a, &b);

        let mut listener = b.handle.listen(2224).await.unwrap();
        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("accept conn");
            let mut req = [0u8; 4];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"ping");
            // Mirror `p2pctl::serve_conn`: write final reply and drop the
            // stream immediately without awaiting peer close.
            stream.write_all(b"pong-reply-payload").await.unwrap();
            stream.flush().await.unwrap();
            drop(stream);
        });

        let mut client = a
            .handle
            .connect(SocketAddr::new(IpAddr::V4(b_ip), 2224))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut reply))
            .await
            .expect("reply must arrive within 5s")
            .expect("clean EOF, not RST");
        assert_eq!(reply, b"pong-reply-payload");
        server.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_netstack_parks_with_zero_timer_wakeups() {
        let ns = Netstack::start(Ipv4Addr::new(10, 8, 0, 1), 24, 1280);
        let _listener = ns.handle.listen(2222).await.unwrap();
        // Give the initial Listen control message time to settle.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let before = ns.tun.poll_ticks_for_test();
        // Previously `SLEEP_BACKSTOP = 50ms` caused ~5 wakeups in 250ms while idle.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let after = ns.tun.poll_ticks_for_test();
        assert_eq!(
            after, before,
            "idle netstack must park at 0 Hz (saw {} spurious wakeups)",
            after - before
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn global_tcp_buffer_ceiling_bounds_sockets_and_reclaims_on_drop() {
        // Tiny 64 KiB global cap: 2 * TCP_BUF_MIN (32 KiB) fits 2 sockets max.
        let cfg = NetstackConfig {
            tcp_rx_buf: 16 * 1024,
            tcp_tx_buf: 16 * 1024,
            max_total_tcp_buf_bytes: 64 * 1024,
            packet_queue_cap: 32,
        };
        let ns = Netstack::start_with_config(Ipv4Addr::new(10, 8, 1, 1), 24, 1280, cfg);
        let l1 = ns.handle.listen(3001).await.unwrap();
        let l2 = ns.handle.listen(3002).await.unwrap();
        // Let both listeners register inside PollLoop.
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Budget (64 KiB) is now full: an outbound connect must fail cleanly
        // with OutOfMemory instead of allocating unboundedly.
        let err = ns
            .handle
            .connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 8, 1, 2)), 80))
            .await
            .err()
            .expect("third TCP socket must hit global buffer ceiling");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);

        // Dropping one listener reclaims its 32 KiB immediately, allowing a
        // new outbound connect attempt to be admitted (times out/refused only
        // on the wire, never OutOfMemory).
        drop(l1);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let res = tokio::time::timeout(
            Duration::from_millis(60),
            ns.handle
                .connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 8, 1, 2)), 80)),
        )
        .await;
        assert!(
            res.is_err(),
            "after reclaiming budget, connect should be admitted and wait for SYN-ACK instead of failing with OutOfMemory"
        );
        drop(l2);
    }

    #[test]
    fn constrained_netstack_config_stays_router_safe() {
        assert_eq!(MAX_TOTAL_TCP_BUF_DEFAULT, 128 * 1024 * 1024);
        assert_eq!(MAX_TOTAL_TCP_BUF_CONSTRAINED, 8 * 1024 * 1024);
        let cfg = NetstackConfig::constrained();
        assert_eq!(cfg.tcp_rx_buf, 256 * 1024);
        assert_eq!(cfg.tcp_tx_buf, 256 * 1024);
        assert!(cfg.max_total_tcp_buf_bytes <= 8 * 1024 * 1024);
        assert!(cfg.packet_queue_cap <= 256);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_lightweight_allocates_small_buffers_and_fits_many_concurrent_sockets() {
        // Tight 512 KiB global budget with 256 KiB/dir default buffers:
        // a single full-size connect() consumes the entire 512 KiB budget so a 2nd full-size
        // connect() fails with OutOfMemory, whereas connect_lightweight() uses <= 64 KiB
        // (32 KiB RX + 32 KiB TX) and admits many concurrent streams comfortably.
        let a_ip = Ipv4Addr::new(10, 8, 2, 1);
        let b_ip = Ipv4Addr::new(10, 8, 2, 2);
        let tight_cfg = NetstackConfig {
            tcp_rx_buf: 256 * 1024,
            tcp_tx_buf: 256 * 1024,
            max_total_tcp_buf_bytes: 512 * 1024,
            packet_queue_cap: 64,
        };
        let a = Netstack::start_with_config(a_ip, 24, 1280, tight_cfg);
        let b = Netstack::start(b_ip, 24, 1280);
        cross_link(&a, &b);

        let mut listener = b.handle.listen(4444).await.unwrap();
        let server = tokio::spawn(async move {
            while let Some(stream) = listener.accept().await {
                tokio::spawn(echo(stream));
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let dst = SocketAddr::new(IpAddr::V4(b_ip), 4444);

        // 1. Full-size connect consumes 512 KiB -> 2nd full-size connect fails with OutOfMemory.
        let full1 = tokio::time::timeout(Duration::from_secs(5), a.handle.connect(dst))
            .await
            .expect("full1 connect in time")
            .expect("full1 connect succeeds");
        assert_eq!(a.tun.total_tcp_buf_bytes_for_test(), 512 * 1024);
        let err = a
            .handle
            .connect(dst)
            .await
            .err()
            .expect("2nd full-size connect must exhaust 512 KiB budget");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
        drop(full1);

        // Wait for the dropped full-size socket to be reaped back to 0 bytes.
        let deadline = Instant::now() + Duration::from_secs(3);
        while a.tun.total_tcp_buf_bytes_for_test() != 0 {
            assert!(
                Instant::now() < deadline,
                "dropped full-size socket failed to reclaim budget (remaining={})",
                a.tun.total_tcp_buf_bytes_for_test()
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // 2. Single lightweight connect allocates <= 64 KiB (32 KiB RX + 32 KiB TX).
        let mut lw_streams = Vec::new();
        let mut lw0 = tokio::time::timeout(
            Duration::from_secs(5),
            a.handle.connect_lightweight(dst),
        )
        .await
        .expect("lw0 connect in time")
        .expect("lw0 connect succeeds");
        let single_bytes = a.tun.total_tcp_buf_bytes_for_test();
        assert!(
            single_bytes > 0 && single_bytes <= 64 * 1024,
            "connect_lightweight must allocate <= 64 KiB, got {single_bytes}"
        );
        lw0.write_all(b"lw-0").await.unwrap();
        let mut buf = [0u8; 4];
        lw0.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"lw-0");
        lw_streams.push(lw0);

        // 3. Open 7 more concurrent lightweight sockets (8 total simultaneously alive) in the
        //    same 512 KiB budget where 2 full-size sockets exhausted!
        for idx in 1..8usize {
            let mut s = tokio::time::timeout(
                Duration::from_secs(5),
                a.handle.connect_lightweight(dst),
            )
            .await
            .expect("lw connect in time")
            .unwrap_or_else(|e| panic!("lightweight socket #{idx} must fit in 512 KiB budget: {e}"));
            let msg = format!("lw-{idx}");
            s.write_all(msg.as_bytes()).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg.as_bytes());
            lw_streams.push(s);
        }
        let total_live = a.tun.total_tcp_buf_bytes_for_test();
        assert!(
            total_live <= 512 * 1024,
            "8 lightweight sockets must stay within global 512 KiB cap, got {total_live}"
        );
        assert!(
            total_live <= 8 * 64 * 1024,
            "8 lightweight sockets must average <= 64 KiB each, got {total_live}"
        );

        drop(lw_streams);
        server.abort();
    }
}
