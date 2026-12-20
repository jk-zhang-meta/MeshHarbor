// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Userspace WireGuard device (boringtun) bridged to a pluggable
//! carrier.
//!
//! boringtun's [`Tunn`] is a pure packet transform — it owns neither a
//! socket nor a TUN. This module wires one `Tunn` per peer to a
//! [`Carrier`] (a direct UDP socket, or a coturn TURN allocation — the
//! DERP-equivalent), so the same WG ciphertext rides whichever path the
//! NAT-traversal tier selected, unchanged. Decrypted inbound IP packets
//! are delivered on an mpsc channel that the TUN bridge (Phase 3) — or
//! the Phase-2 tests — drains.
//!
//! Per-peer wiring:
//! * a **recv task** loops `carrier.recv()` → `Tunn::decapsulate` →
//!   either echoes handshake/cookie bytes back over the carrier or
//!   pushes a decrypted IP packet to `tun_tx`;
//! * a **timer task** ticks `Tunn::update_timers` (handshake retries +
//!   keepalives);
//! * `send_to_peer` / `send_ip_packet` `Tunn::encapsulate` an outbound
//!   IP packet and write the ciphertext over the carrier.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::Bytes;
use meshharbor_id::ObjectId;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::disco::derp_follow as follow;
use super::ingress::{CompiledRules, dst_ip_of, parse_l4};
use super::router::{LocalScope, Router, RpfMode, RpfVerdict};
use crate::transport::quic::QuicPeer;
use crate::transport::relay::{RelayConn, RelayUdpSocket};
#[cfg(test)]
use meshharbor_remote_control::models::OverlayRule;

mod multipath_runtime;
pub(crate) use multipath_runtime::MultipathFailure;

/// Scratch buffer size for encap/decap + carrier I/O. The overlay MTU is
/// 1280; a WG datagram adds ~32 B of overhead, so 2048 is comfortable
/// headroom and equals the relay's `MAX_DATAGRAM` cap (no fragmentation
/// at this size).
pub(crate) const WG_BUF: usize = 2048;

/// Maximum plaintext IP packet length that fits inside [`WG_BUF`] after
/// WireGuard's 32-byte transport encapsulation overhead (16 B header + 16 B tag).
/// `boringtun::noise::Tunn::encapsulate` panics if `src.len() + 32 > dst.len()`.
pub(crate) const MAX_WG_PLAINTEXT: usize = WG_BUF - 32;

#[inline]
fn drop_if_oversized_plaintext(packet: &[u8]) -> bool {
    if packet.len() > MAX_WG_PLAINTEXT {
        warn!(
            len = packet.len(),
            max = MAX_WG_PLAINTEXT,
            "overlay: dropping oversized IP packet exceeding WireGuard plaintext buffer"
        );
        return true;
    }
    false
}

/// Bounded per-thread scratch buffer pool (`<= 16 * 2 KiB = 32 KiB/thread`)
/// so the WireGuard encap/decap hot path reuses `WG_BUF` allocations without
/// locking or allocating+zeroing 2 KiB on every packet.
const WG_SCRATCH_POOL_CAP: usize = 16;

thread_local! {
    static WG_SCRATCH_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

struct PooledWgBuf(Option<Vec<u8>>);

impl PooledWgBuf {
    #[inline]
    fn take() -> Self {
        let mut buf = WG_SCRATCH_POOL
            .try_with(|pool| pool.borrow_mut().pop())
            .ok()
            .flatten()
            .unwrap_or_else(|| vec![0u8; WG_BUF]);
        if buf.len() != WG_BUF {
            buf.resize(WG_BUF, 0);
        }
        Self(Some(buf))
    }

    #[inline]
    fn take_inner(mut self) -> Vec<u8> {
        self.0.take().unwrap_or_default()
    }
}

impl std::ops::Deref for PooledWgBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.0.as_deref().unwrap_or(&[])
    }
}

impl std::ops::DerefMut for PooledWgBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.0.as_deref_mut().unwrap_or(&mut [])
    }
}

impl Drop for PooledWgBuf {
    fn drop(&mut self) {
        let Some(buf) = self.0.take() else {
            return;
        };
        if buf.capacity() == WG_BUF {
            let _ = WG_SCRATCH_POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < WG_SCRATCH_POOL_CAP {
                    pool.push(buf);
                }
            });
        }
    }
}

/// Bounded process-wide pool of reusable batch encapsulation workspaces
/// (`wire` arena + `(offset, len)` slice descriptors) so `SendPeer::send_batch`
/// and `send_batch_controlled` avoid allocating up to 128 KiB per burst
/// without permanently attaching scratch memory to every idle peer.
const WG_BATCH_POOL_CAP_DEFAULT: usize = 4;
const WG_BATCH_POOL_CAP_CONSTRAINED: usize = 1;
const WG_BATCH_MAX_RETAINED_WIRE_BYTES: usize = 128 * 1024;
const WG_BATCH_MAX_RETAINED_WIRE_BYTES_CONSTRAINED: usize = 64 * 1024;
const WG_BATCH_MAX_RETAINED_SLICES: usize = 256;

struct BatchWorkspace {
    wire: Vec<u8>,
    slices: Vec<(usize, usize)>,
}

impl BatchWorkspace {
    fn new() -> Self {
        Self {
            wire: Vec::new(),
            slices: Vec::new(),
        }
    }

    /// Clear logical contents and drop oversized capacities so an isolated
    /// huge burst never pins unbounded scratch memory in the pool.
    fn reset_for_pool(&mut self, max_wire_cap: usize) {
        self.wire.clear();
        if self.wire.capacity() > max_wire_cap {
            self.wire = Vec::new();
        }
        self.slices.clear();
        if self.slices.capacity() > WG_BATCH_MAX_RETAINED_SLICES {
            self.slices = Vec::new();
        }
    }
}

struct BatchWorkspacePool {
    cap: usize,
    max_wire: usize,
    entries: std::sync::Mutex<Vec<BatchWorkspace>>,
}

impl BatchWorkspacePool {
    fn new(cap: usize, max_wire: usize) -> Self {
        Self {
            cap,
            max_wire,
            entries: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn global() -> &'static Self {
        static WG_BATCH_POOL: std::sync::OnceLock<BatchWorkspacePool> = std::sync::OnceLock::new();
        WG_BATCH_POOL.get_or_init(|| {
            if crate::env::is_constrained_memory_host() {
                Self::new(
                    WG_BATCH_POOL_CAP_CONSTRAINED,
                    WG_BATCH_MAX_RETAINED_WIRE_BYTES_CONSTRAINED,
                )
            } else {
                Self::new(WG_BATCH_POOL_CAP_DEFAULT, WG_BATCH_MAX_RETAINED_WIRE_BYTES)
            }
        })
    }

    #[inline]
    fn take(&self) -> PooledBatchWorkspace<'_> {
        let ws = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop()
            .unwrap_or_else(BatchWorkspace::new);
        PooledBatchWorkspace {
            pool: self,
            ws: Some(ws),
        }
    }
}

struct PooledBatchWorkspace<'a> {
    pool: &'a BatchWorkspacePool,
    ws: Option<BatchWorkspace>,
}

impl PooledBatchWorkspace<'static> {
    #[inline]
    fn take() -> Self {
        BatchWorkspacePool::global().take()
    }
}

impl PooledBatchWorkspace<'_> {
    #[inline]
    fn reserve_for_packets(&mut self, count: usize) {
        let ws = self.ws.as_mut().expect("workspace present");
        let hint = count
            .saturating_mul(1400)
            .saturating_add(WG_BUF)
            .min(self.pool.max_wire);
        if ws.wire.capacity() < hint {
            ws.wire.reserve(hint - ws.wire.len());
        }
        let slice_hint = count.min(WG_BATCH_MAX_RETAINED_SLICES);
        if ws.slices.capacity() < slice_hint {
            ws.slices.reserve(slice_hint - ws.slices.len());
        }
    }

    #[inline]
    fn wire_mut(&mut self) -> &mut Vec<u8> {
        &mut self.ws.as_mut().expect("workspace present").wire
    }

    #[inline]
    fn wire(&self) -> &[u8] {
        &self.ws.as_ref().expect("workspace present").wire
    }

    #[inline]
    fn slices(&self) -> &[(usize, usize)] {
        &self.ws.as_ref().expect("workspace present").slices
    }

    #[inline]
    fn parts_mut(&mut self) -> (&mut Vec<u8>, &mut Vec<(usize, usize)>) {
        let ws = self.ws.as_mut().expect("workspace present");
        (&mut ws.wire, &mut ws.slices)
    }
}

impl Drop for PooledBatchWorkspace<'_> {
    fn drop(&mut self) {
        let Some(mut ws) = self.ws.take() else {
            return;
        };
        ws.reset_for_pool(self.pool.max_wire);
        let mut pool = self
            .pool
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if pool.len() < self.pool.cap {
            pool.push(ws);
        }
    }
}

/// WireGuard persistent-keepalive interval. Keeps a relayed/NAT mapping
/// warm so a mostly-idle overlay link stays reachable.
pub(crate) const KEEPALIVE_SECS: u16 = 25;

/// How often the timer task drives `update_timers` (handshake retries +
/// keepalive scheduling). WG's own timers are second-granular; 250 ms
/// keeps handshake setup snappy without busy-looping.
const TIMER_TICK_MS: u64 = 250;

/// Bytes a WG data message adds over the inner IP packet (16 B header +
/// 16 B Poly1305 tag). The QUIC datagram carrier's budget must fit
/// `overlay_mtu + WG_OVERHEAD`.
pub const WG_OVERHEAD: usize = 32;

/// How long to wait for the QUIC-over-TURN handshake before falling back to
/// the raw relay carrier. This is the rendezvous window: the QUIC server's
/// `accept()` and the client's `connect()` must overlap, but the two ends
/// install peers at slightly different times (sequential per-peer install +
/// staggered restarts), so a too-short window makes one side time out → raw
/// while the other lands on QUIC (a silent split). 8 s tolerates that skew;
/// residual skew self-heals via the health sweep (both sides see rx flat on a
/// split and re-request). Bounded so a dead relay still falls back promptly.
pub const QUIC_BUILD_TIMEOUT: Duration = Duration::from_secs(8);

/// W6 phase 3 — the BACKGROUND rendezvous window for the raw-first QUIC
/// upgrade. Long enough that two unsynchronized ~60 s retry clocks MUST
/// overlap: the server side holds one continuous `accept()` for the whole
/// window while the client side retries `connect()` attempts inside it.
/// The pair is never dark during this — its raw carrier committed first.
pub const QUIC_UPGRADE_DEADLINE: Duration = Duration::from_secs(90);

/// Gap between client-side connect attempts inside
/// [`QUIC_UPGRADE_DEADLINE`] (each attempt itself runs up to
/// [`QUIC_BUILD_TIMEOUT`], so the cycle is ~12 s).
pub const QUIC_UPGRADE_RETRY_GAP: Duration = Duration::from_secs(4);

/// Opt-in gate for the QUIC-over-TURN carrier (`MESHHARBORD_OVERLAY_QUIC`;
/// the older `MESHHARBOR_NODE_OVERLAY_QUIC` still honoured — see
/// [`crate::env::node_env`]). **Default OFF** — the raw relay is the proven
/// path; QUIC is enabled per-host only after field-proving (mirrors the
/// direct-path arc). Truthy = `1`/`true`/`yes`/`on` (case-insensitive);
/// anything else (incl. unset) is off.
pub fn overlay_quic_enabled() -> bool {
    match crate::env::node_env("OVERLAY_QUIC") {
        Some(v) => {
            let t = v.trim();
            t.eq_ignore_ascii_case("1")
                || t.eq_ignore_ascii_case("true")
                || t.eq_ignore_ascii_case("yes")
                || t.eq_ignore_ascii_case("on")
        }
        None => false,
    }
}

/// W6 phase-2 — open the coturn permission toward `dst` and SAY what
/// happened. The turn client's `send_to` blocks on CreatePermission (with
/// retries), so this 1-byte stray's latency IS the permission round trip,
/// and its error means coturn drops EVERY inbound from that peer until a
/// later send re-asserts. This was `let _ = conn.send_to(…)` at three
/// sites — three silent drops (field 2026-08-15: every QUIC rendezvous on
/// winhost-a timed out with rx=0 on BOTH sides and nothing said why).
/// Returns (elapsed_ms, ok) so callers can fold it into their own logs.
pub(crate) async fn assert_relay_permission(
    conn: &Arc<dyn RelayConn>,
    dst: SocketAddr,
    context: &'static str,
) -> (u64, bool) {
    let t0 = std::time::Instant::now();
    let res = conn.send_to(b"\x00", dst).await;
    let ms = t0.elapsed().as_millis() as u64;
    match &res {
        Ok(_) if ms >= 500 => {
            info!(%dst, ms, context, "overlay relay: permission bootstrap SLOW");
        }
        Ok(_) => {
            debug!(%dst, ms, context, "overlay relay: permission bootstrap ok");
        }
        Err(e) => {
            warn!(%dst, ms, %e, context,
                  "overlay relay: permission bootstrap FAILED — coturn drops this \
                   peer's inbound until a later send re-asserts");
        }
    }
    (ms, res.is_ok())
}

/// How a peer's WG datagrams reach it. Both arms are "send bytes to a
/// dst / recv bytes"; boringtun output rides either unchanged.
pub enum Carrier {
    /// Tier 1: direct UDP to the peer's (possibly hole-punched) endpoint.
    Direct {
        sock: std::sync::RwLock<Arc<UdpSocket>>,
        /// A3 (WG-style roaming) — interior-mutable so an AUTHENTICATED
        /// inbound from a new source can repoint our outbound in place
        /// ([`Carrier::set_direct_dst`]): every holder of this `Arc` (the
        /// send pump's `SendPeer` mirror, the timer task) follows instantly,
        /// with no channel round-trip through the runtime. Uncontended
        /// `RwLock` read per send — noise next to the syscall.
        dst: std::sync::RwLock<SocketAddr>,
        /// Latched when `send` reports that the LOCAL end is gone — the bound
        /// source address vanished, or its interface lost its route. See the
        /// errno filter in [`Carrier::send`]: an ordinary dropped datagram
        /// must never set this.
        dead: AtomicBool,
    },
    /// Tier 2/3: through a coturn TURN allocation (`RelayConn`), dialing
    /// the peer's relayed address. The DERP-equivalent carrier.
    Relay {
        conn: Arc<dyn RelayConn>,
        dst: SocketAddr,
        /// rc.181 — latched when `send` hard-errors (a TURNS/TCP reset: the
        /// `tcp-turn write: connection reset` the next send returns after a
        /// corp middlebox reaps the idle control TCP). The runtime's health
        /// sweep reads it via [`WgDevice::peer_carrier_dead`] and re-allocates
        /// on the next tick, instead of waiting out the ~20 s rx-flat heuristic.
        dead: AtomicBool,
    },
    /// Tier 2/3 + QUIC (opt-in): WG datagrams ride an unreliable QUIC
    /// datagram stream over a coturn allocation. QUIC's congestion control
    /// smooths the relay's buffer-bloat latency spikes and its keepalive holds
    /// the TURN permission fresh — the carrier stays healthier on a hostile
    /// (corp-VPN) relay path than raw fire-and-forget. `_peer` owns the QUIC
    /// endpoint (→ `RelayUdpSocket` → `RelayConn` → TURN allocation); it is
    /// held only to keep that stack alive for the connection's lifetime.
    QuicRelay {
        _peer: QuicPeer,
        conn: quinn::Connection,
        /// rc.181 — latched when `send_datagram` reports `ConnectionLost` (the
        /// QUIC-over-TURN carrier died). Same fast re-allocate signal as
        /// [`Carrier::Relay`]'s `dead`.
        dead: AtomicBool,
    },
}

impl Carrier {
    /// Logical end-to-end path key for authenticated disco correlation. For a
    /// relay this is the peer destination (possibly synthetic), NOT the relay
    /// server's address; the receiver verifies the expected peer's MAC.
    fn disco_endpoint(&self) -> SocketAddr {
        match self {
            Self::Direct { dst, .. } => *dst.read().unwrap_or_else(|e| e.into_inner()),
            Self::Relay { dst, .. } => *dst,
            Self::QuicRelay { conn, .. } => conn.remote_address(),
        }
    }

    /// Diagnostic probes must never set the carrier's data-plane dead latch.
    /// A refusal/lost reply is a sample, not authority to evict a live path.
    pub(crate) async fn send_disco(&self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Direct { .. } => {
                let (sock, dst) = self.direct_parts().expect("direct carrier");
                sock.send_to(bytes, dst).await
            }
            Self::Relay { conn, dst, .. } => conn.send_to(bytes, *dst).await,
            Self::QuicRelay { conn, .. } => conn
                .send_datagram(Bytes::copy_from_slice(bytes))
                .map(|_| bytes.len())
                .map_err(io::Error::other),
        }
    }

    pub fn direct(sock: Arc<UdpSocket>, dst: SocketAddr) -> Arc<Self> {
        Arc::new(Carrier::Direct {
            sock: std::sync::RwLock::new(sock),
            dst: std::sync::RwLock::new(dst),
            dead: AtomicBool::new(false),
        })
    }

    /// How this carrier's relay leg is reached, `None` when it is direct.
    ///
    /// `(transport, server)` — e.g. `(Udp, Some("5.9.157.221:3478"))`. The
    /// relay KIND (turn/derp) is an overlay decision already carried by
    /// `Installed::relay_kind`; this adds the transport-layer half so
    /// `mh peers` can print `relay:turn/udp` rather than a bare `relay`
    /// — a 52 ms coturn/UDP hop and a 175 ms DERP/TCP hop used to look
    /// identical, as did a healthy PoP and a dead one (2026-08-12: a coturn
    /// worker was down 90 min while this column said nothing).
    pub fn relay_transport_info(
        &self,
    ) -> Option<(crate::transport::relay::RelayTransport, Option<String>)> {
        match self {
            Carrier::Relay { conn, .. } => Some((conn.relay_transport(), conn.relay_server())),
            // QUIC rides a coturn allocation; the QUIC framing is the payload,
            // the relay underneath is still TURN-over-UDP.
            Carrier::QuicRelay { .. } => Some((crate::transport::relay::RelayTransport::Udp, None)),
            Carrier::Direct { .. } => None,
        }
    }

    /// A3 — the current direct dst, `None` for relay/QUIC carriers.
    pub fn direct_dst(&self) -> Option<SocketAddr> {
        match self {
            Carrier::Direct { dst, .. } => Some(*dst.read().unwrap_or_else(|e| e.into_inner())),
            _ => None,
        }
    }

    /// A3 (WG-style roaming) — repoint a direct carrier's dst in place.
    /// Returns the previous dst; no-op `None` on non-direct carriers. Callers
    /// gate on CRYPTOGRAPHIC evidence (an inbound that decapsulated without
    /// error against this peer's session) — never on packet shape alone.
    pub fn set_direct_dst(&self, new: SocketAddr) -> Option<SocketAddr> {
        match self {
            Carrier::Direct { dst, .. } => {
                let mut d = dst.write().unwrap_or_else(|e| e.into_inner());
                Some(std::mem::replace(&mut *d, new))
            }
            _ => None,
        }
    }

    pub fn relay(conn: Arc<dyn RelayConn>, dst: SocketAddr) -> Arc<Self> {
        Arc::new(Carrier::Relay {
            conn,
            dst,
            dead: AtomicBool::new(false),
        })
    }

    /// Build a QUIC-over-TURN carrier over an existing TURN allocation `conn`,
    /// with the peer's relayed `dst`. `am_server` (deterministic — the
    /// lexicographically-smaller pubkey serves) picks the QUIC role; the client
    /// accepts any cert because WireGuard authenticates end-to-end INSIDE the
    /// datagrams. Returns `Err` (→ the caller falls back to the raw
    /// `Carrier::relay`) on a handshake timeout, or if the negotiated datagram
    /// budget can't hold a WG packet (`min_datagram`). Both ends install the
    /// coturn permission (stray `\x00`) before the bidirectional handshake.
    pub async fn quic_relay(
        conn: Arc<dyn RelayConn>,
        dst: SocketAddr,
        am_server: bool,
        min_datagram: usize,
        timeout: Duration,
    ) -> anyhow::Result<Arc<Self>> {
        use anyhow::{Context as _, bail};

        let (perm_ms, perm_ok) = assert_relay_permission(&conn, dst, "quic-build").await;
        let perm = if perm_ok {
            format!("perm={perm_ms}ms")
        } else {
            format!("perm=FAILED@{perm_ms}ms")
        };
        let sock = Arc::new(RelayUdpSocket::new(conn)?);
        // W6 — rendezvous instrumentation. Field 2026-08-14 (winhost-a): EVERY
        // relay build logged "accept timed out → raw relay", but the log
        // could not say WHY — dialer never dialed (rendezvous miss), dialer's
        // packets dropped at coturn (permission-IP mismatch), or handshake
        // broke mid-flight. The rx counters + the permission dst in the
        // failure text discriminate those; widen/retry decisions (W6 phase 2)
        // are made from this data, not blind.
        let rx_stats = sock.rx_stats();

        let (peer, quic) = if am_server {
            let peer = QuicPeer::server_over_relay_datagram(sock)?;
            let quic = tokio::time::timeout(timeout, peer.accept())
                .await
                .with_context(|| {
                    format!(
                        "QUIC-over-TURN server accept timed out ({}s window, permission_dst={dst}, {perm}, {})",
                        timeout.as_secs(),
                        rx_stats.describe()
                    )
                })?
                .with_context(|| {
                    format!(
                        "QUIC-over-TURN server: no incoming connection (permission_dst={dst}, {perm}, {})",
                        rx_stats.describe()
                    )
                })?
                .context("QUIC-over-TURN server handshake failed")?;
            // The dialer's source as coturn observed it vs what it advertised.
            // The permission is IP-scoped, so a different IP could never get
            // this far; a different PORT is the dialer's NAT allocating
            // per-destination mappings — symmetric-NAT evidence worth keeping
            // visible while the rendezvous field data accumulates.
            let observed = quic.remote_address();
            if observed == dst {
                debug!(%observed, "QUIC-over-TURN server: dialer arrived from its advertised srflx");
            } else {
                info!(%observed, advertised = %dst,
                      "QUIC-over-TURN server: dialer's observed source differs from its \
                       advertised srflx (per-destination NAT mapping)");
            }
            (peer, quic)
        } else {
            let peer = QuicPeer::client_over_relay_datagram(sock)?;
            let quic = tokio::time::timeout(timeout, peer.connect(dst))
                .await
                .with_context(|| {
                    format!(
                        "QUIC-over-TURN client connect timed out ({}s window, dst={dst}, {perm}, {})",
                        timeout.as_secs(),
                        rx_stats.describe()
                    )
                })?
                .with_context(|| {
                    format!(
                        "QUIC-over-TURN client handshake failed (dst={dst}, {perm}, {})",
                        rx_stats.describe()
                    )
                })?;
            (peer, quic)
        };

        let budget = quic.max_datagram_size().unwrap_or(0);
        if budget < min_datagram {
            bail!(
                "QUIC datagram budget {budget} < WG packet {min_datagram}; falling back to raw relay"
            );
        }
        Ok(Arc::new(Carrier::QuicRelay {
            _peer: peer,
            conn: quic,
            dead: AtomicBool::new(false),
        }))
    }

    /// The socket and current destination of a direct carrier — what a GSO
    /// batch send needs; `None` for relay carriers.
    ///
    /// Benchmark note (B1+B2 merge): snapshotting `sock` alongside `dst` adds
    /// one uncontended `std::sync::RwLock` read and one `Arc<UdpSocket>` clone
    /// per send call (~few ns, negligible beside ChaCha20-Poly1305 AEAD and the
    /// UDP send syscall) so in-place birthday spray socket adoption can swap
    /// `(sock, dst)` atomically without recreating `Peer` or `Tunn`.
    pub(crate) fn direct_parts(&self) -> Option<(Arc<UdpSocket>, SocketAddr)> {
        match self {
            Carrier::Direct { sock, dst, .. } => {
                // Lock destination first for an atomic socket/destination snapshot.
                let dst = dst.read().unwrap_or_else(|e| e.into_inner());
                let sock = sock.read().unwrap_or_else(|e| e.into_inner());
                Some((sock.clone(), *dst))
            }
            _ => None,
        }
    }

    /// Move the complete direct endpoint for a freshly authenticated probe.
    /// Every sender snapshots both fields under the same lock order.
    fn set_direct_endpoint(&self, new_sock: Arc<UdpSocket>, new_dst: SocketAddr) -> bool {
        let Carrier::Direct { sock, dst, dead } = self else {
            return false;
        };
        let mut dst = dst.write().unwrap_or_else(|e| e.into_inner());
        let mut sock = sock.write().unwrap_or_else(|e| e.into_inner());
        *sock = new_sock;
        *dst = new_dst;
        dead.store(false, Ordering::Relaxed);
        true
    }

    /// A direct UDP carrier (vs a coturn relay). The runtime uses this to
    /// decide handshake direction: a direct carrier needs BOTH ends to
    /// initiate (bilateral hole-punch — see `install_ready`).
    pub fn is_direct(&self) -> bool {
        matches!(self, Carrier::Direct { .. })
    }

    /// rc.181 — a carrier whose `send` hard-errored (a TURNS/TCP reset, a lost
    /// QUIC-over-TURN connection, or — since the uplink work — a direct socket
    /// whose interface went away). The runtime's health sweep treats this as an
    /// immediate carrier death and rebuilds on the next tick, without waiting
    /// out the rx-staleness bound.
    pub fn is_dead(&self) -> bool {
        match self {
            Carrier::Direct { dead, .. }
            | Carrier::Relay { dead, .. }
            | Carrier::QuicRelay { dead, .. } => dead.load(Ordering::Relaxed),
        }
    }

    /// Latch dead from OUTSIDE the send path.
    ///
    /// For evidence that the session is over which does not arrive as a send
    /// error — specifically boringtun's `ConnectionExpired`, which the timer
    /// task sees when a rekey attempt finally gives up. That verdict is
    /// conclusive and was previously discarded, leaving the carrier to be
    /// rediscovered by the rx-staleness bound.
    pub fn mark_dead(&self) {
        match self {
            Carrier::Direct { dead, .. }
            | Carrier::Relay { dead, .. }
            | Carrier::QuicRelay { dead, .. } => dead.store(true, Ordering::Relaxed),
        }
    }

    async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            // A direct send failing is USUALLY just a dropped datagram (ICMP
            // port-unreachable surfacing as WSAECONNRESET, an MTU refusal) and
            // says nothing about the session — which is why this arm latched
            // nothing for years. But two errno classes are not about the
            // datagram at all, they are the LOCAL end reporting it no longer
            // exists:
            //
            //   AddrNotAvailable — the source address we bound is gone (the
            //     adapter was removed or renumbered);
            //   NetworkUnreachable — the pinned interface has no route.
            //
            // Both mean every subsequent send on this socket fails too, so
            // waiting out the rx-staleness bound is pure dead time. Latching
            // here turns "my dock/Wi-Fi/VPN adapter changed" into a sub-second
            // carrier death instead of a 60 s one. Deliberately NOT a catch-all
            // `is_err()`: that would kill a healthy carrier on the first
            // ICMP-induced error, which is exactly the trap the old
            // always-false behaviour was avoiding.
            Carrier::Direct { dead, .. } => {
                let (sock, d) = self.direct_parts().expect("direct carrier");
                let r = sock.send_to(buf, d).await;
                if let Err(e) = &r
                    && matches!(
                        e.kind(),
                        io::ErrorKind::AddrNotAvailable | io::ErrorKind::NetworkUnreachable
                    )
                {
                    dead.store(true, Ordering::Relaxed);
                }
                r
            }
            // A TURNS/TCP write error (`tcp-turn write: connection reset`) or a
            // dead UDP relay means the allocation is gone — latch `dead` so the
            // health sweep re-allocates promptly (next ≤5 s tick) instead of
            // waiting out the ~20 s rx-flat heuristic.
            Carrier::Relay { conn, dst, dead } => {
                let r = conn.send_to(buf, *dst).await;
                if let Err(e) = &r
                    && !crate::transport::relay::is_emsgsize(e)
                {
                    dead.store(true, Ordering::Relaxed);
                }
                r
            }
            // send_datagram queues on the connection (quinn's driver flushes it
            // over the RelayUdpSocket). `ConnectionLost` = the carrier died →
            // latch `dead`; `TooLarge`/`Disabled`/`UnsupportedByPeer` are a
            // healthy conn refusing THIS datagram, so the WG layer just treats
            // them like any dropped datagram.
            Carrier::QuicRelay { conn, dead, .. } => {
                match conn.send_datagram(Bytes::copy_from_slice(buf)) {
                    Ok(()) => Ok(buf.len()),
                    Err(e) => {
                        if matches!(e, quinn::SendDatagramError::ConnectionLost(_)) {
                            dead.store(true, Ordering::Relaxed);
                        }
                        Err(io::Error::other(e))
                    }
                }
            }
        }
    }

    /// Batch-send `slices` packed inside `wire` over a `Carrier::Relay`,
    /// preserving per-frame delivery across non-fatal `EMSGSIZE` drops and
    /// latching `dead` only on hard carrier errors while keeping any already-sent
    /// prefix intact. Returns `None` for non-relay carriers.
    async fn send_relay_batch(
        &self,
        wire: &[u8],
        slices: &[(usize, usize)],
    ) -> Option<crate::transport::relay::RelayBatchOutcome> {
        let Carrier::Relay { conn, dst, dead } = self else {
            return None;
        };
        let outcome = conn.send_batch_outcome(wire, slices, *dst).await;
        if outcome.fatal_err.is_some() {
            dead.store(true, Ordering::Relaxed);
        }
        Some(outcome)
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Carrier::Direct { .. } => {
                let (sock, _) = self.direct_parts().expect("direct carrier");
                Ok(sock.recv_from(buf).await?.0)
            }
            Carrier::Relay { conn, .. } => Ok(conn.recv_from(buf).await?.0),
            // A dead QUIC connection errors here → the recv task exits → the
            // runtime's health sweep sees rx go flat and rebuilds the carrier.
            Carrier::QuicRelay { conn, .. } => {
                let d = conn.read_datagram().await.map_err(io::Error::other)?;
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok(n)
            }
        }
    }
}

/// Item 3 kill switch: `OVERLAY_INPLACE_RELAY=0` restores the replace path
/// wherever a live session would be moved onto a relay carrier in place
/// ([`WgDevice::rehome_peer_onto_relay`]). Read once. `transport::derp` reads
/// the same switch for its half (an unrouted data frame taken by a standby
/// sink).
pub(crate) fn inplace_relay_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("OVERLAY_INPLACE_RELAY", true))
}

/// T9-2 kill switch: `MESHHARBORD_OVERLAY_ACL_REJECT_REPLY=0` disables
/// returning rate-limited TCP RST / ICMP Administratively Prohibited frames
/// over the arriving WireGuard carrier when an inbound packet is dropped by
/// `IngressDeny::NotPermitted`.
pub(crate) fn acl_reject_reply_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("OVERLAY_ACL_REJECT_REPLY", true))
}

/// T9-3 kill switch: `MESHHARBORD_OVERLAY_ACL_WARN_PREVIEW=0` disables
/// evaluating `ingress_rules_preview` (`rx_would_deny` counting and throttled
/// preview logging) when the tenant's overlay ACL posture is `warn`.
pub(crate) fn acl_warn_preview_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::env::flag("OVERLAY_ACL_WARN_PREVIEW", true))
}

/// T9-2 per-peer maximum ACL reject replies per 1-second window
/// (`MESHHARBORD_OVERLAY_ACL_REJECT_RATE`, default `20`).
pub(crate) fn acl_reject_rate_per_sec() -> u32 {
    static RATE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *RATE.get_or_init(|| {
        crate::env::node_env("OVERLAY_ACL_REJECT_RATE")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(20)
    })
}

/// F2 — a standby sink logs the first copy after this long without one.
const STANDBY_SINK_LOG_GAP: Duration = Duration::from_secs(2);
/// Rate-limit repeated standby-sink INFO lines per peer while keeping first
/// arrival and `on_derp` state transitions visible at INFO and repeats at DEBUG.
const STANDBY_SINK_INFO_LOG_GAP: Duration = Duration::from_secs(300);

/// rc.137 — lock-free per-peer traffic counters. `tx` = IP packets we
/// encapsulated + sent; `rx` = inbound IP packets we decapsulated to the TUN.
/// The runtime's direct→relay fallback reads these WITHOUT locking the `Tunn`
/// (locking it on a timer inside the packet loop is what added a ~660 ms
/// latency spike every sweep in rc.136), and uses "tx climbing while rx is
/// flat" as a fast, lock-free "this carrier is one-way / dead" signal.
/// F2 — one peer's standby tee: while armed, every WG data datagram the peer's
/// carrier sends is ALSO sent as a STANDBY copy over the node's DERP mux, so
/// the stream rides out a suspected direct carrier. Lock-free while disarmed.
#[derive(Default)]
pub(crate) struct StandbyTee {
    armed: AtomicBool,
    /// A standby sink is attached for this peer instance.
    sink: AtomicBool,
    to: std::sync::Mutex<Option<(Arc<crate::transport::derp::DerpMux>, [u8; 32])>>,
    /// F6 — reciprocal copies: mono-ms until which the tee stays armed
    /// because the PEER's copies reached us ahead of their direct originals
    /// ([`Self::reciprocate`]), and when that window last opened (0 = never).
    recip_until: AtomicU64,
    recip_opened: AtomicU64,
}

/// F6 — how long a peer's copies keep our own tee armed. Long enough for our
/// own proof to take the tee over (the F5 watch arms one 0.75–1.0 s after our
/// first unanswered reply, and its copies start 0.2–0.3 s later), no longer.
const STANDBY_RECIP_WINDOW_MS: u64 = 1_500;
/// F6 — at most one reciprocal window per this long, so two healthy ends can
/// never keep each other copying: a window is opened only by a copy that
/// beat its direct original, and only this often.
const STANDBY_RECIP_HOLDOFF_MS: u64 = 10_000;

impl StandbyTee {
    fn set(&self, to: Option<(Arc<crate::transport::derp::DerpMux>, [u8; 32])>) {
        let mut slot = self.to.lock().unwrap_or_else(|e| e.into_inner());
        self.armed.store(to.is_some(), Ordering::Relaxed);
        *slot = to;
    }

    fn armed(&self) -> bool {
        self.armed.load(Ordering::Relaxed)
    }

    /// F6 — the peer's copy carried a packet its direct original had not
    /// delivered. The direct path is failing toward us, and our answers ride
    /// the same path the other way, where WE cannot see them die until our
    /// own traffic has gone unanswered for a while — or at all, if we were
    /// idle and only answer. So copy back at once, for
    /// [`STANDBY_RECIP_WINDOW_MS`]. Without it the first answer to a copied
    /// packet left on the dead path, and the stream waited for our own
    /// detection plus a TCP retransmission (0.6–1.4 s more).
    fn reciprocate(&self, mux: &Arc<crate::transport::derp::DerpMux>, pk: [u8; 32]) -> bool {
        let now = mono_ms_now().max(1);
        let opened = self.recip_opened.load(Ordering::Relaxed);
        if opened != 0 && now.saturating_sub(opened) < STANDBY_RECIP_HOLDOFF_MS {
            return false;
        }
        self.recip_opened.store(now, Ordering::Relaxed);
        self.recip_until
            .store(now + STANDBY_RECIP_WINDOW_MS, Ordering::Relaxed);
        if !self.armed() {
            self.set(Some((mux.clone(), pk)));
        }
        true
    }

    /// F6 — is a reciprocal window open?
    fn reciprocal(&self) -> bool {
        self.recip_until.load(Ordering::Relaxed) > mono_ms_now()
    }

    /// Copy `datagram` when armed and it is WG data (type 4); a handshake or a
    /// cookie stays on its own carrier.
    fn copy(&self, datagram: &[u8]) {
        if !self.armed() || datagram.first() != Some(&4) {
            return;
        }
        if let Some((mux, pk)) = self.to.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            mux.send_standby(pk, datagram);
        }
    }
}

#[derive(Default)]
pub struct PeerStats {
    mp_owned: AtomicBool,
    mp_owner: std::sync::OnceLock<([u8; 32], std::sync::Weak<std::sync::RwLock<SendState>>)>,
    mp_control: std::sync::OnceLock<Arc<super::multipath_control::Control>>,
    mp_replies: std::sync::OnceLock<Arc<Semaphore>>,
    mp_primary: std::sync::Mutex<std::sync::Weak<Carrier>>,
    mp_secondary: std::sync::Mutex<std::sync::Weak<Carrier>>,
    mp_primary_leg: AtomicU32,
    mp_primary_rx: AtomicU64,
    mp_primary_rx_any: AtomicU64,
    mp_primary_hs_response: AtomicU64,
    /// F2 — see [`StandbyTee`].
    standby: StandbyTee,
    // Carrier role is set by the runtime on this exact owner, never inherited
    // by a replacement Peer. The send mirror additionally fences Tunn/carrier.
    derp_role: AtomicBool,
    recovery_hold: Arc<AtomicU64>,
    org_role: AtomicBool,
    sent_inits: std::sync::Mutex<std::collections::VecDeque<[u8; 32]>>,
    last_init: std::sync::Mutex<Option<Vec<u8>>>,
    follow_init: std::sync::Mutex<Option<([u8; 32], Instant)>>,
    follow_ack: std::sync::Mutex<Option<follow::Frame>>,
    follow_proof: std::sync::Mutex<Option<follow::Frame>>,
    follow_reply_at: AtomicU64,
    tx: AtomicU64,
    /// Encapsulated business sends submitted to the carrier, including errors.
    /// Only SendPeer::send advances this; handshake/keepalive timer sends do not.
    tx_attempted: AtomicU64,
    /// F6 — mono-ms (0 = none) of the OLDEST business send that no business
    /// packet has answered: stamped by the first send after an rx
    /// ([`Self::note_business_tx`]), cleared by the next rx
    /// ([`Self::note_business_rx`]). Exact, where the F5 watch's 250 ms
    /// samples place the same instant 0.25–0.5 s late; the early standby
    /// reads it. One relaxed load per packet either way.
    biz_unanswered_since: AtomicU64,
    rx: AtomicU64,
    /// rc.206 — count of authenticated inbound packets from this peer since the
    /// health sweep last drained it (`peer_take_rx_any`): data, a handshake step,
    /// OR a content-free persistent-keepalive. A keepalive decapsulates to
    /// `TunnResult::Done` and never touches `rx`, so this — not `rx` — is the
    /// LIVENESS signal the sweep drives `last_rx_at` off. A mostly-idle-but-alive
    /// carrier's only inbound is keepalives; keying "last heard" on the IP-data
    /// `rx` would freeze it and the rx-staleness watchdog would reap a healthy
    /// link. Single-consumer: only the sweep reads (and zeroes) it.
    rx_any: AtomicU64,
    /// #22 — authenticated handshake INITIATIONS received from this peer
    /// since the sweep last drained it (`peer_take_reinits`). A healthy peer
    /// initiates a rekey about every 2 minutes; a peer that cannot hear our
    /// responses retries its initiation every ~5 s (boringtun's rekey
    /// timeout), so a BURST of these against an established session is
    /// one-way evidence: our inbound works, our outbound does not — the
    /// exact signature the 08-18 zombie-leg wedge broadcast unheard for 30
    /// minutes (a rebirthing DERP floor re-initiating every ~70 s). The
    /// sweep turns sustained pressure into an immediate revalidation poke.
    reinit_seen: AtomicU64,
    /// Phase C — latched `true` the moment a WG handshake to this peer
    /// completes (a session exists), for EITHER role (the responder establishes
    /// on receiving the init, the initiator on receiving the response). The
    /// srflx / public-direct health deadline reads this LOCK-FREE to tell a live
    /// punch from a pre-handshake zombie — whose `tx`/`rx` counters stay flat
    /// (handshake packets touch neither), so the rx-flat heuristic can't see it
    /// and boringtun stops even keepalives once the attempt expires at ~90 s.
    pub(crate) handshake: AtomicBool,
    /// P3 PR-B — mono-ms (against [`wg_epoch`]) when `handshake` first
    /// latched; 0 = not yet (stamps are `max(1)`-floored so 0 stays the unset
    /// sentinel). Stamped in `process_inbound` — the RECV path, the instant
    /// the session appears — so the PathMonitor's probe-latch quality credit
    /// gets a REAL latency; the health sweep only observes the latch at its
    /// 5 s tick, and that quantization would be worse than no number at all
    /// (why PR-A passed `None`).
    pub(crate) handshake_at: AtomicU64,
    /// Stage 2 — mono-ms (against [`wg_epoch`]) when we last processed a valid
    /// handshake RESPONSE from this peer, i.e. when a handshake WE INITIATED
    /// last completed; 0 = never (stamps are `max(1)`-floored). Unlike the
    /// set-once [`handshake`](Self::handshake) latch this ADVANCES on every
    /// initiator-role completion — it is the active-revalidation poke's
    /// answer signal. Initiator-role only, deliberately: a responder-role
    /// session (we answered THEIR init) proves the peer can reach us but says
    /// nothing about our own outbound — and in the exact failure this exists
    /// to catch (our tx dead, field 2026-08-08 winhost-a→devbox), the peer
    /// hammers initiations at us every ~5 s, so an either-role stamp would
    /// read permanently alive.
    pub(crate) hs_response_at: AtomicU64,
    /// #279 — the instant (mono ms, `0` = never) the PRIMARY carrier last
    /// delivered an authenticated WireGuard TRANSPORT datagram (type 4: data,
    /// or a content-free keepalive). [`Self::hs_response_at`] proves the
    /// handshake path only, and the two are routed differently — type 1/2 by
    /// key, type 4 by receiver index — so one can work while the other drops.
    /// Field 2026-11-03 (native Windows ↔ WSL node): business probes were
    /// "answered" by handshakes for ~40 s while every data packet was lost.
    /// Standby copies (`decap_standby`) never stamp this: a copy is not
    /// evidence for the direct carrier.
    pub(crate) data_rx_at: AtomicU64,
    /// #280 — the instant (mono ms, `0` = never) we last ANSWERED an
    /// authenticated handshake initiation on the primary leg. The initiator
    /// sends a keepalive on the new session the moment our response lands
    /// (boringtun `handle_handshake_response`: "Send a keepalive as a
    /// response"), so a [`Self::data_rx_at`] still older than this after a
    /// round trip means the path dropped the response or the confirmation —
    /// broken in at least one direction.
    pub(crate) resp_hs_at: AtomicU64,
    /// P4 — inbound IP packets from this peer whose SOURCE address it does not
    /// own ([`Router::rpf_check`]). Counted in `warn` AND `enforce` (only
    /// `enforce` also drops), so a fleet read of this counter is exactly the
    /// blast radius of flipping the mode. Monotonic — never drained.
    rx_denied: AtomicU64,
    /// The subset of [`Self::rx_denied`] whose reason was `Rpf(NoRoute)` — a
    /// source NO installed peer owns. Split out because this class is worse
    /// than a plain denial even in `warn`: the packet is delivered, but any
    /// reply to that source is unroutable from this node, so the flow fails
    /// silently (field 2026-08-09: a multi-org sender's OS picking the wrong
    /// org's overlay address). Monotonic.
    rx_denied_noroute: AtomicU64,
    /// P4 — mono-ms (against [`wg_epoch`]) of the last reverse-path log line
    /// emitted for this peer; 0 = never. Throttles the warning to ≤1 per peer
    /// per [`RPF_LOG_THROTTLE_MS`] so neither a spoofing flood nor a
    /// misconfigured subnet router turns a per-packet check into a log flood.
    rpf_logged_at: AtomicU64,
    /// T9-2 — packed `(window_sec: u32, count: u32)` bucket rate-limiting
    /// outbound TCP RST / ICMP Administratively Prohibited replies per peer.
    acl_reject_bucket: AtomicU64,
    /// T9-3 — inbound packets from this peer that matched NO rule in
    /// `ingress_rules_preview` while the tenant's overlay ACL posture is `warn`.
    /// Monotonic; never drops packets and never increments `rx_denied`.
    rx_would_deny: AtomicU64,
    /// T9-3 — mono-ms (against [`wg_epoch`]) of the last `warn`-preview log
    /// line emitted for this peer; 0 = never.
    preview_logged_at: AtomicU64,
    /// Passive loss of the WG stream this peer sends us, from the counters of
    /// the transport packets that authenticated ([`Self::note_rx_counter`]).
    /// `rx_ctr_span` grows by how far a session's highest counter advanced,
    /// `rx_ctr_accepted` by one per packet; boringtun's replay window accepts
    /// each counter once, so a standby copy of a delivered packet never counts.
    /// Written only under the peer's `Tunn` lock, read as deltas by the health
    /// sweep ([`WgDevice::peer_rx_loss`]). Monotonic.
    rx_ctr_session: AtomicU64,
    rx_ctr_hi: AtomicU64,
    rx_ctr_span: AtomicU64,
    rx_ctr_accepted: AtomicU64,
    /// B5 — latched by the runtime's carrier health sweep when a peer's carrier
    /// is stalled or accumulating one-way `bad_sweeps`, so Subnet-Router HA
    /// fails over to a healthy standby router immediately on the send path.
    stalled: AtomicBool,
    /// B7 — per-peer optional post-quantum PSK state machine handle.
    pub(crate) pq: std::sync::OnceLock<Arc<super::pq_psk::PqPeerHandle>>,
    /// B7 — true while `PqPskMode::Required` has not yet established a valid
    /// ML-KEM-768 PSK (or after mismatch/expiry), blocking classical WG traffic.
    pub(crate) pq_guard_active: AtomicBool,
    /// MeshHarbor B6 — per-peer on-demand dormancy state machine and wire
    /// background/data traffic counters.
    pub(crate) on_demand: super::on_demand::PeerOnDemand,
}

fn compute_router_health(carrier: &Carrier, stats: &PeerStats) -> super::router::RouterHealth {
    use super::router::RouterHealth;
    if carrier.is_dead() || stats.stalled.load(Ordering::Relaxed) {
        RouterHealth::Stalled
    } else if !stats.handshake.load(Ordering::Relaxed) {
        RouterHealth::Unproven
    } else if carrier.is_direct() {
        RouterHealth::HealthyDirect
    } else {
        RouterHealth::HealthyRelay
    }
}

impl PeerStats {
    /// `n` business sends submitted to the carrier (see `tx_attempted`).
    #[inline]
    fn note_business_tx(&self, n: u64) {
        self.tx_attempted.fetch_add(n, Ordering::Relaxed);
        if n != 0 && self.biz_unanswered_since.load(Ordering::Relaxed) == 0 {
            let _ = self.biz_unanswered_since.compare_exchange(
                0,
                mono_ms_now().max(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }

    /// One business packet delivered by the carrier the sweep judges.
    #[inline]
    fn note_business_rx(&self) {
        self.rx.fetch_add(1, Ordering::Relaxed);
        if self.biz_unanswered_since.load(Ordering::Relaxed) != 0 {
            self.biz_unanswered_since.store(0, Ordering::Relaxed);
        }
    }

    /// T9-2 — claim one per-peer ACL reject-reply slot in the current 1 s window.
    #[inline]
    fn take_acl_reject_slot(&self, now_ms: u64) -> bool {
        let rate = acl_reject_rate_per_sec();
        if rate == 0 {
            return false;
        }
        let win = (now_ms / 1000) as u32;
        loop {
            let cur = self.acl_reject_bucket.load(Ordering::Relaxed);
            let cur_win = (cur >> 32) as u32;
            let cur_cnt = (cur & 0xffff_ffff) as u32;
            let next_cnt = if cur_win == win {
                if cur_cnt >= rate {
                    return false;
                }
                cur_cnt + 1
            } else {
                1
            };
            let next = ((win as u64) << 32) | (next_cnt as u64);
            if self
                .acl_reject_bucket
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Outer None is the unchanged B7 path; Some(None) freezes an initial
    /// B8 session which has not activated yet, rather than waiving the fence.
    pub(super) fn multipath_pending_binding(
        &self,
    ) -> Option<Option<super::multipath_control::Binding>> {
        self.mp_control.get().map(|c| c.binding())
    }

    /// Release B7 IPs through the current installed primary and normal B8
    /// authorization, never the carrier on which a PQ confirmation arrived.
    pub(super) async fn release_multipath_pending(
        self: &Arc<Self>,
        tunn: &Arc<Mutex<Tunn>>,
        binding: Option<super::multipath_control::Binding>,
        packets: &[Vec<u8>],
    ) -> usize {
        let peer = self.mp_owner.get().and_then(|(key, mirror)| {
            let mirror = mirror.upgrade()?;
            let g = mirror.read().unwrap();
            g.peers
                .get(key)
                .filter(|p| Arc::ptr_eq(&p.tunn, tunn) && Arc::ptr_eq(&p.stats, self))
                .cloned()
        });
        let Some(peer) = peer else {
            return packets.len();
        };
        let mut dropped = 0;
        for packet in packets {
            if !peer
                .send_inner(packet, SendAuthorization::PqPending(binding))
                .await
            {
                dropped += 1;
            }
        }
        dropped
    }

    /// Call while holding this owner's Tunn lock, immediately at an actual
    /// session reset. Ordinary in-place PSK rotation does not call this.
    pub(crate) fn multipath_session_reset(&self) {
        if let Some(control) = self.mp_control.get() {
            control.session_reset(Instant::now());
            self.mp_primary_hs_response.store(0, Ordering::Relaxed);
            self.mp_primary_rx_any.store(0, Ordering::Relaxed);
        }
    }

    /// [`Self::multipath_session_reset`] for B6 Dormant entry: no recovery
    /// hold is armed ([`super::multipath_control::Control::idle_reset`]).
    pub(crate) fn multipath_idle_reset(&self) {
        if let Some(control) = self.mp_control.get() {
            control.idle_reset();
            self.mp_primary_hs_response.store(0, Ordering::Relaxed);
            self.mp_primary_rx_any.store(0, Ordering::Relaxed);
        }
    }
    fn multipath_tx_allowed(&self) -> bool {
        self.mp_control
            .get()
            .is_none_or(|c| c.ready(Instant::now()))
    }

    fn wire_leg(&self, carrier: &Arc<Carrier>) -> u32 {
        let current = self
            .mp_primary
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade();
        let primary = current.is_some_and(|p| {
            Arc::ptr_eq(&p, carrier)
                || p.direct_parts()
                    .zip(carrier.direct_parts())
                    .is_some_and(|((a, dst_a), (b, dst_b))| Arc::ptr_eq(&a, &b) && dst_a == dst_b)
        });
        if primary { 0 } else { 1 }
    }

    fn inbound_leg(&self, physical_leg: u32) -> u32 {
        u32::from(physical_leg != self.mp_primary_leg.load(Ordering::Acquire))
    }

    fn note_primary_rx(&self, wire: &[u8], physical_leg: u32) {
        if self.mp_control.get().is_some() && self.inbound_leg(physical_leg) == 0 {
            self.mp_primary_rx_any.fetch_add(1, Ordering::Relaxed);
            if wire.len() > 32 && wire.get(..4) == Some(&[4, 0, 0, 0]) {
                self.mp_primary_rx.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    #[inline]
    pub(crate) fn has_local_hold(&self) -> bool {
        self.standby.armed() || self.recovery_hold.load(Ordering::Relaxed) > mono_ms_now()
    }

    /// Book one authenticated datagram toward the passive loss counters if it
    /// is a transport packet (type 4: data or keepalive, each one counter).
    /// Its receiver index names the session (counters restart with each), its
    /// counter its place there. A late, reordered packet adds to `accepted`
    /// only, so a short window can read slightly negative; a session change
    /// starts over without booking the gap as loss.
    fn note_rx_counter(&self, datagram: &[u8]) {
        if datagram.len() < 16 || datagram[..4] != [4, 0, 0, 0] {
            return;
        }
        // The receiver index (+1, so 0 means no session yet), then the counter.
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&datagram[4..8]);
        let session = u64::from_le_bytes(b) + 1;
        b.copy_from_slice(&datagram[8..16]);
        let ctr = u64::from_le_bytes(b);
        self.rx_ctr_accepted.fetch_add(1, Ordering::Relaxed);
        if self.rx_ctr_session.load(Ordering::Relaxed) != session {
            self.rx_ctr_session.store(session, Ordering::Relaxed);
            self.rx_ctr_hi.store(ctr, Ordering::Relaxed);
            self.rx_ctr_span.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let hi = self.rx_ctr_hi.load(Ordering::Relaxed);
        if ctr > hi {
            self.rx_ctr_hi.store(ctr, Ordering::Relaxed);
            self.rx_ctr_span.fetch_add(ctr - hi, Ordering::Relaxed);
        }
    }
}

/// P3 PR-B — process-monotonic epoch for [`PeerStats::handshake_at`] stamps.
/// Initialized when the first [`WgDevice`] is built — before any probe can
/// start — so every stamp and every probe-start `Instant` is ≥ the epoch and
/// `latch_ms − start_ms` can never wrap.
static WG_EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn wg_epoch() -> Instant {
    *WG_EPOCH.get_or_init(Instant::now)
}

/// Milliseconds of `wg_epoch()` elapsed — the `handshake_at` clock.
pub(crate) fn mono_ms_now() -> u64 {
    wg_epoch().elapsed().as_millis() as u64
}

/// [`mono_ms_now`] for an instant the caller already read, so a hot path that
/// holds one `Instant` per datagram or batch does not read the clock again.
pub(crate) fn mono_ms_at(at: Instant) -> u64 {
    at.saturating_duration_since(wg_epoch()).as_millis() as u64
}

/// Nanoseconds of `wg_epoch()` elapsed — the high-resolution on-demand wakeup
/// latency and idle-timeout clock.
fn mono_ns_now() -> u64 {
    wg_epoch().elapsed().as_nanos() as u64
}

/// P4 — min interval between reverse-path warnings for the SAME peer.
const RPF_LOG_THROTTLE_MS: u64 = 60_000;

/// Short hex prefix of a WG public key, for logs.
pub(crate) fn short_key(k: &[u8; 32]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", k[0], k[1], k[2], k[3])
}

/// P4 — everything the INGRESS path needs to authorize one peer's decapsulated
/// packets: **who** is sending (its WG public key), the shared routing table
/// that says which source addresses that peer owns, the mode, and the peer's
/// counters.
///
/// Bundled into one parameter rather than four more arguments to
/// [`process_inbound`] — and it is the seam the per-peer L4 ACL (server-compiled
/// ingress rules on `NetmapPeer`) slots into, since it is already threaded to
/// every inbound call site and already carries peer identity.
/// Why an inbound packet was refused. Distinguishes the two ingress tiers in
/// logs and field reports: a forged SOURCE (the peer lying about who it is) vs.
/// an out-of-scope DESTINATION (the peer aiming past us at something we never
/// advertised).
#[derive(Debug, Clone, Copy)]
enum IngressDeny {
    /// `NoRoute` = a source nobody here owns (reply-unroutable — see
    /// [`PeerStats::rx_denied_noroute`]); `OtherPeer` = an actual forgery.
    Rpf(super::router::RpfDeny),
    OutOfScope,
    /// The destination is inside this node's scope, but the tenant's ACL grants
    /// this particular peer no rule covering it (or its port/protocol).
    NotPermitted,
}

#[derive(Clone)]
pub(crate) struct Ingress {
    pub(crate) peer: [u8; 32],
    /// Read-only here: the routing table doubles as the allowed-IPs table.
    send: WgSender,
    pub(crate) stats: Arc<PeerStats>,
    mode: RpfMode,
    pub(crate) multipath: Arc<super::multipath::PeerMultipathState>,
    pub(crate) leg_id: u32,
}

impl Ingress {
    pub(crate) fn multipath_path_changed(&self) {
        if let Some(control) = self.stats.mp_control.get() {
            control.role_changed();
            self.multipath.clear_crypto_observations();
            self.multipath.set_leg_healthy(1, false);
        }
    }

    /// B5 — called from `decap_inbound` the moment a peer's `handshake_done`
    /// latch flips from `false` to `true`, so `Router::peer_health` is updated
    /// immediately without waiting for the 5-second carrier health sweep.
    fn on_handshake_latched(&self) {
        let mut g = self.send.0.write().unwrap();
        if g.peers
            .get(&self.peer)
            .is_some_and(|sp| Arc::ptr_eq(&sp.stats, &self.stats))
        {
            g.sync_peer_and_co_claimants(&self.peer, &[]);
        }
    }

    pub(crate) fn with_leg_id(&self, leg_id: u32) -> Self {
        let mut c = self.clone();
        c.leg_id = leg_id;
        c
    }
    /// May this peer deliver this packet? Two independent questions, answered
    /// from ONE lock acquisition:
    ///
    /// 1. **Source** — does `src` route back to this peer? (address forgery)
    /// 2. **Destination** — is the packet addressed inside this node's own
    ///    scope? (a peer aiming *past* a subnet router at something the router
    ///    never advertised)
    ///
    /// Counts and throttled-logs every failure; returns `false` (drop) ONLY in
    /// [`RpfMode::Enforce`].
    fn permits(&self, src: IpAddr, packet: &[u8]) -> bool {
        self.permits_inner(src, packet, false).0
    }

    fn permits_with_reject(&self, src: IpAddr, packet: &[u8]) -> (bool, bool) {
        self.permits_inner(src, packet, true)
    }

    fn permits_inner(&self, src: IpAddr, packet: &[u8], allow_reject: bool) -> (bool, bool) {
        // ONE tight sync block for every check. `SendState`'s guard is a std
        // (!Send) one, so the compiler rejects holding it across the
        // `tun_tx.send().await` below.
        let routing_dst = Router::dst_of_ip_packet(packet);
        let off = self.mode == RpfMode::Off;
        let (verdict, in_scope, rules, preview_rules, reply, p2pctl_spoofed, reply_only_denied) = {
            let g = self.send.0.read().unwrap();
            // FR-139 — UNCONDITIONAL exact `/32` WG-key source gate for the
            // overlay P2P control plane (`P2P_CTL_PORT = 41642`). Enforced even
            // under `RpfMode::Warn` or `RpfMode::Off`, refusing spoofed peer
            // IPs and routed subnet sources behind a subnet router. Fail-closed
            // if `self_ip` has not yet been installed. Tenant inbound WG ACLs
            // (`rules`) still apply below when enforcing.
            let p2pctl_spoofed = (!g.scope.has_self_ip() || g.scope.is_self_dst(routing_dst))
                && parse_l4(packet).is_some_and(|l4| {
                    l4.dst_port == Some(meshharbor_remote_control::p2pctl::P2P_CTL_PORT)
                })
                && !g.router.is_exact_peer_src(&self.peer, src);
            if p2pctl_spoofed {
                (
                    RpfVerdict::Deny(super::router::RpfDeny::OtherPeer),
                    true,
                    None,
                    None,
                    false,
                    true,
                    None,
                )
            } else if let Some(&allow_routed_replies) = g.reply_only_peers.get(&self.peer) {
                // External-Access Zero-Trust Containment (`reply_only_peer`):
                // UNCONDITIONALLY enforce strict reply-only ingress regardless of
                // `OverlayAclMode` (`Off`/`Warn`/`Enforce`) and regardless of
                // `RpfMode` (`Off`/`Warn`/`Enforce`), across IPv4, IPv6, TUN,
                // and userspace netstack.
                // A manager can initiate through an approved subnet, exit or
                // service gateway. Require both route ownership and a tracked
                // reply. Ordinary guest isolation always requires the exact IP.
                let exact = g.router.is_exact_peer_src(&self.peer, src);
                let src_ok = exact
                    || (allow_routed_replies
                        && g.router.rpf_check(&self.peer, src) == RpfVerdict::Allow);
                let dst_self = g.scope.has_self_ip() && g.scope.is_self_dst(routing_dst);
                if dst_self
                    && src_ok
                    && super::ingress::strict_reply_admitted(packet, &g.flows, mono_ms_now())
                {
                    return (true, false);
                }
                let deny = if !src_ok {
                    match g.router.rpf_check(&self.peer, src) {
                        RpfVerdict::Deny(r) => IngressDeny::Rpf(r),
                        RpfVerdict::Allow => IngressDeny::Rpf(super::router::RpfDeny::OtherPeer),
                    }
                } else if !dst_self {
                    IngressDeny::OutOfScope
                } else {
                    IngressDeny::NotPermitted
                };
                (RpfVerdict::Allow, true, None, None, false, false, Some(deny))
            } else {
                let rules = g.ingress_acls.get(&self.peer).cloned();
                let preview_rules = if rules.is_none() {
                    g.ingress_acls_preview.get(&self.peer).cloned()
                } else {
                    None
                };
                if off && rules.is_none() && preview_rules.is_none() {
                    return (true, false);
                }
                // #18 — a packet addressed to THIS node is judged by the rules too,
                // unless it belongs to a flow already admitted (a reply).
                let reply = (rules.is_some() || preview_rules.is_some())
                    && g.scope.is_self_dst(routing_dst)
                    && match rules.as_ref() {
                        Some(rules) => rules.timed_reply_permitted(
                            packet,
                            &g.flows,
                            mono_ms_now(),
                            super::ingress::wall_ms_now(),
                        ),
                        None => super::ingress::admitted_reply(packet, &g.flows, mono_ms_now()),
                    };
                (
                    if off {
                        RpfVerdict::Allow
                    } else {
                        g.router.rpf_check(&self.peer, src)
                    },
                    off || g.scope.permits_dst(routing_dst),
                    rules,
                    preview_rules,
                    reply,
                    false,
                    None,
                )
            }
        };
        if p2pctl_spoofed {
            let denied = self.stats.rx_denied.fetch_add(1, Ordering::Relaxed) + 1;
            let now = mono_ms_now();
            let last = self.stats.rpf_logged_at.load(Ordering::Relaxed);
            if (last == 0 || now.saturating_sub(last) >= RPF_LOG_THROTTLE_MS)
                && self
                    .stats
                    .rpf_logged_at
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                let peer = short_key(&self.peer);
                warn!(
                    %peer, %src, port = meshharbor_remote_control::p2pctl::P2P_CTL_PORT,
                    rx_denied = denied,
                    "overlay p2pctl: DROPPED inbound packet whose source is not the decrypting peer's exact /32 overlay IP"
                );
            }
            return (false, false);
        }
        if let Some(reason) = reply_only_denied {
            if matches!(reason, IngressDeny::Rpf(super::router::RpfDeny::NoRoute)) {
                self.stats.rx_denied_noroute.fetch_add(1, Ordering::Relaxed);
            }
            let denied = self.stats.rx_denied.fetch_add(1, Ordering::Relaxed) + 1;
            let now = mono_ms_now();
            let last = self.stats.rpf_logged_at.load(Ordering::Relaxed);
            if (last == 0 || now.saturating_sub(last) >= RPF_LOG_THROTTLE_MS)
                && self
                    .stats
                    .rpf_logged_at
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                let peer = short_key(&self.peer);
                let (dst, l4) = (dst_ip_of(packet), parse_l4(packet));
                warn!(
                    %src, ?dst, ?l4, ?reason, %peer, denied,
                    "overlay containment: DROPPED unsolicited inbound packet from reply_only_peer"
                );
            }
            return (false, false);
        }
        if let Some(preview) = preview_rules
            && in_scope
            && !reply
        {
            let dst = dst_ip_of(packet);
            let l4 = parse_l4(packet);
            let preview_denied = match dst {
                Some(dst) => !preview.permits(dst, l4.as_ref()),
                None => true,
            };
            if preview_denied {
                let count = self.stats.rx_would_deny.fetch_add(1, Ordering::Relaxed) + 1;
                let now = mono_ms_now();
                let last = self.stats.preview_logged_at.load(Ordering::Relaxed);
                if (last == 0 || now.saturating_sub(last) >= RPF_LOG_THROTTLE_MS)
                    && self
                        .stats
                        .preview_logged_at
                        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    let peer = short_key(&self.peer);
                    let proto = l4.as_ref().map(|x| x.proto);
                    let dst_port = l4.as_ref().and_then(|x| x.dst_port);
                    warn!(
                        %peer, %src, ?dst, ?proto, ?dst_port, rx_would_deny = count,
                        "overlay acl [warn]: inbound packet WOULD BE DENIED under `enforce` — delivered anyway"
                    );
                }
            }
        }
        // Per-source rules govern what a peer may reach through us AND on us
        // (#18: the tenant's ACL narrows node-to-node traffic by protocol and
        // port, not only by visibility). Parsing is deferred to here so the
        // common in-scope, no-ACL packet never touches the L4 path.
        let rule_denied = match rules {
            Some(rules) if in_scope && !reply => {
                let dst = dst_ip_of(packet);
                match dst {
                    Some(dst) => !rules.permits(dst, parse_l4(packet).as_ref()),
                    // No parseable destination but it passed the scope check —
                    // fail closed, the same stance the rules take on a packet
                    // that hides its port.
                    None => true,
                }
            }
            _ => false,
        };
        // Same counter + throttle as a reverse-path failure, distinct reasons so
        // a field report separates "forged its source" from "aimed past us"
        // from "not granted this destination".
        // T9-2 review — a reject answers only a source the sending peer owns.
        // `NotPermitted` outranks a reverse-path failure below, so without this
        // a packet with a forged source would still be answered (to an address
        // the peer does not hold); it is dropped and counted, never answered.
        let source_owned = matches!(verdict, RpfVerdict::Allow);
        let reason = match verdict {
            _ if !in_scope => IngressDeny::OutOfScope,
            _ if rule_denied => IngressDeny::NotPermitted,
            RpfVerdict::Deny(r) => IngressDeny::Rpf(r),
            RpfVerdict::Allow => return (true, false),
        };
        // The precedence above makes this subset exact: OutOfScope and
        // NotPermitted win over Rpf, so `noroute` counts ONLY packets whose
        // final verdict was "a source nobody owns".
        let noroute = matches!(reason, IngressDeny::Rpf(super::router::RpfDeny::NoRoute));
        if noroute {
            self.stats.rx_denied_noroute.fetch_add(1, Ordering::Relaxed);
        }
        // The tenant's ACL is enforced whatever `overlay_rpf` says: the server
        // ships rules only when the tenant enforces it. The reverse-path and
        // scope checks keep their own warn/enforce switch.
        let drop = matches!(reason, IngressDeny::NotPermitted) || self.mode == RpfMode::Enforce;
        let denied = self.stats.rx_denied.fetch_add(1, Ordering::Relaxed) + 1;
        let now = mono_ms_now();
        let last = self.stats.rpf_logged_at.load(Ordering::Relaxed);
        // `last == 0` ⇒ never logged, so the FIRST denial always surfaces even
        // when the process is younger than the throttle window. CAS so N
        // concurrent recv tasks emit one line, not N.
        if (last == 0 || now.saturating_sub(last) >= RPF_LOG_THROTTLE_MS)
            && self
                .stats
                .rpf_logged_at
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let peer = short_key(&self.peer);
            if drop {
                let (dst, l4) = (dst_ip_of(packet), parse_l4(packet));
                warn!(
                    %src, ?dst, ?l4, ?reason, %peer, denied,
                    "overlay: DROPPED an inbound packet the sending peer is not entitled to send"
                );
            } else if noroute {
                // The delivery is a trap here: replies to a source nobody owns
                // are unroutable from this node, so the flow fails silently
                // whatever we do — say so instead of implying warn is harmless.
                warn!(
                    %src, %peer, denied,
                    "overlay: inbound packet from a source NO installed peer owns — \
                     delivered (overlay_rpf=warn), but replies to this source cannot be \
                     routed back from this node, so the flow will fail silently. If the \
                     sender is a multi-org host, its OS likely picked the wrong org's \
                     overlay address as source"
                );
            } else {
                warn!(
                    %src, ?reason, %peer, denied,
                    "overlay: inbound packet the sending peer is not entitled to send — \
                     delivered anyway (overlay_rpf=warn; set `enforce` to drop, `off` to stop checking)"
                );
            }
        }
        let send_reject = allow_reject
            && drop
            && matches!(reason, IngressDeny::NotPermitted)
            && source_owned
            && acl_reject_reply_enabled()
            && self.stats.take_acl_reject_slot(now);
        (!drop, send_reject)
    }
}

/// Demux routing table: a direct peer's source address → its `Tunn` + ingress
/// context. One shared map drives the single direct-socket recv loop (rc.134).
type DemuxRoutes = HashMap<SocketAddr, (Arc<Mutex<Tunn>>, Ingress)>;

/// Phase A — a WireGuard **handshake initiation** that arrived on a shared
/// direct socket from a source address NO demux route matches. Two real cases
/// produce this: a NAT'd peer dialling our advertised PUBLIC endpoint (its
/// NAT'd source can't be known in advance — the direct-to-public accept), and
/// an already-known peer that restarted/roamed onto a new ephemeral port (the
/// field-observed stale-port race: its 148-byte init arrived and was silently
/// dropped, so the handshake died until the "restart the exit last" workaround).
/// The demux can't act on it — it has no `&mut WgDevice` — so it forwards the
/// packet to the runtime's select loop, which authenticates it (a probe `Tunn`
/// performs the full Noise-IK validation; `parse_handshake_anon` alone is NOT
/// proof of identity) and only then installs/re-points the peer.
pub struct DirectInbound {
    pub src: SocketAddr,
    pub sock: Arc<UdpSocket>,
    pub packet: Vec<u8>,
}

/// Phase A — min interval between forwarded unknown-source initiations from
/// the SAME source, and the cap on tracked sources. WG retransmits an
/// unanswered init every ~5 s, so 2 s forwards every genuine attempt while a
/// junk flood collapses to ≤1 event per source per 2 s (and ≤64 sources).
pub(crate) const UNKNOWN_INIT_MIN_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const UNKNOWN_INIT_MAX_SOURCES: usize = 64;

/// One installed peer: its `Tunn`, its carrier, and the background tasks
/// that pump it. Dropping aborts the tasks.
struct Peer {
    tunn: Arc<Mutex<Tunn>>,
    carrier: Arc<Carrier>,
    overlay_ip: Ipv4Addr,
    tasks: Vec<JoinHandle<()>>,
    stats: Arc<PeerStats>,
    /// rc.134 — for a SHARED-direct peer, the source address it sends from
    /// (== the carrier dst). `Some` ⇒ its inbound is handled by the device's
    /// shared demux loop (no per-peer recv task), and `remove_peer` must
    /// un-register it from the demux routing table. `None` for relay /
    /// dedicated-socket carriers (those own a per-peer recv task).
    direct_src: Option<SocketAddr>,
    /// Multi-org v2 — the plane-registered session index, when this peer's
    /// route lives on the shared [`CarrierPlane`](super::carrier_plane)
    /// instead of the device demux. Removal/replacement unregisters by THIS
    /// key (indices never alias; source addresses can).
    plane_idx: Option<u32>,
    /// A3 — the session index in the DEVICE demux's roaming side-map
    /// ([`DirectDemux::index_routes`]), for device-mode direct peers. After a
    /// roam the source-keyed entry lives under the ADOPTED source, so removal
    /// resolves the current key through this index (the stale `direct_src`
    /// would miss it). `None` for plane-mode (plane_idx covers it) and
    /// relay peers.
    direct_index: Option<u32>,
    /// B8 — per-peer multipath scheduler, cryptographic deduplicator, and
    /// counter-ordered reassembly state.
    multipath: Arc<super::multipath::PeerMultipathState>,
    retained: Option<RetainedMultipathCarrier>,
    /// F2 — the standby sink task ([`WgDevice::attach_standby_sink`]). It
    /// belongs to the SESSION, not to the carrier, so it is not one of
    /// `tasks`: a carrier swapped in place under the same `Tunn`
    /// ([`WgDevice::rehome_peer_onto_relay`]) keeps taking the peer's copies.
    standby_sink: Option<JoinHandle<()>>,
}

struct RetainedMultipathCarrier {
    carrier: Arc<Carrier>,
    kind: super::relay_link::RelayKind,
    attached: bool,
    was_ready: bool,
    failure_at: Option<Instant>,
    /// Session generation in which B8 negotiation first ran out on this leg.
    /// The leg is released only if negotiation runs out again in a NEWER
    /// session: crossed bring-up handshakes can leave the two ends on
    /// different current sessions for a while, and every control frame is
    /// bound to its sender's session, so one session's exhaustion is not
    /// evidence that the peer lacks B8 (real network, R6 rn-fo-r).
    exhausted_in: Option<u64>,
}

/// A3 — one session's roaming state in the device demux's index side-map:
/// the CURRENT source key of its `DemuxRoutes` entry, the peer's carrier (to
/// repoint outbound in place), and the last adoption instant (rate limit).
struct IndexSlot {
    src: SocketAddr,
    carrier: std::sync::Weak<Carrier>,
    last_roam: Option<Instant>,
}

impl Peer {
    /// Non-secret identity of the actual carrier/session, not runtime intent.
    fn direct_identity(&self) -> Option<(u32, SocketAddr, SocketAddr)> {
        let (sock, dst) = self.carrier.direct_parts()?;
        Some((
            self.plane_idx.or(self.direct_index)?,
            sock.local_addr().ok()?,
            dst,
        ))
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(control) = self.stats.mp_control.get() {
            control.retire();
        }
        self.multipath.clear_secondary_legs();
        for t in &self.tasks {
            t.abort();
        }
        if let Some(t) = &self.standby_sink {
            t.abort();
        }
    }
}

/// rc.134/143 — shared-routes demux for N direct-LAN peers. One UDP socket
/// **per usable LAN interface** (each bound to its interface IP, not `0.0.0.0`
/// — rc.143), and one recv loop per socket, all routing into a single shared
/// `routes` map that dispatches each datagram to the peer whose endpoint matches
/// the source address (the WireGuard model). Many same-subnet peers can be
/// direct at once (lifting the rc.131 "one direct peer" cap), and each peer is
/// sent/received on the socket bound to the interface it shares a subnet with —
/// so a full-tunnel VPN can't hijack the egress (a single `0.0.0.0` socket let
/// the OS route the reply out the VPN, breaking direct on VPN'd hosts).
struct DirectDemux {
    routes: Arc<Mutex<DemuxRoutes>>,
    /// The per-interface sockets that have a live demux recv loop (deduped by
    /// local address so `ensure_direct_demux` is idempotent per interface).
    socks: Vec<Arc<UdpSocket>>,
    tasks: Vec<JoinHandle<()>>,
    /// PR-B1 — per-socket receive liveness, in lockstep with `socks`/`tasks`
    /// (snapshotted into `NodeStatus.direct_socks`).
    stats: Vec<Arc<super::direct::SockStat>>,
    /// A3 — session index → roaming slot, shared with every recv loop: lets
    /// an AUTHENTICATED sessionful datagram from an unexpected source find
    /// its session (the wire receiver index survives a source change; the
    /// source key doesn't) and be adopted. Keyed `receiver_idx >> 8`.
    /// `std::sync` mutex: never held across an await, and the sync
    /// replacement paths (`promote_direct_probe`) must purge slots too.
    index_routes: Arc<std::sync::Mutex<HashMap<u32, IndexSlot>>>,
}

/// P1 (S6) — the send-relevant triple of one routed peer, mirrored from
/// [`Peer`] into the shared [`SendState`] so the outbound pump task can
/// encapsulate + send without touching the loop-owned [`WgDevice`].
#[derive(Clone)]
struct SendPeer {
    tunn: Arc<Mutex<Tunn>>,
    carrier: Arc<Carrier>,
    stats: Arc<PeerStats>,
    multipath: Arc<super::multipath::PeerMultipathState>,
}

#[derive(Clone, Copy)]
enum SendAuthorization {
    Normal,
    Held(super::multipath_control::Binding),
    PqPending(Option<super::multipath_control::Binding>),
}

/// B8 — one target leg's share of a controlled batch: the leg, its carrier,
/// and (frame index, position in that frame's target list) for each frame.
type LegGroup = (u32, Arc<Carrier>, Vec<(usize, usize)>);

/// B8 — what one packet's locked send decision ([`PeerHandle::send_step_locked`])
/// leaves to do after the Tunn lock is released.
enum SendStep {
    /// Finished: this is the packet's send result.
    Done(bool),
    /// Offered to the B8 recovery FIFO with no current session: send this
    /// handshake initiation, if one was formatted; the bool is whether the
    /// FIFO retained the packet (counts as sent).
    HeldWake(Option<Vec<u8>>, bool),
    /// Buffer behind the B7 PQ negotiation.
    PqBuffer,
    /// Emit the encapsulated WireGuard frame the caller's buffer now holds
    /// in its first `len` bytes.
    Frame {
        len: usize,
        just_woke: bool,
        binding: Option<super::multipath_control::Binding>,
    },
}

/// P1 (S6) — everything the outbound data path needs, shared between the
/// loop-owned [`WgDevice`] (sole writer, via its `&mut self` mutators) and
/// the outbound pump task (reader). The [`Router`] lives HERE — single
/// source of truth; the device reaches it through the lock.
struct SendState {
    router: Router,
    /// P4 — this node's own destination scope (its overlay IP + the subnets it
    /// advertises). Lives HERE so the ingress check reads it under the SAME
    /// lock it already takes for the reverse-path lookup: no extra
    /// synchronisation on the per-packet path.
    scope: LocalScope,
    /// P4 — server-compiled per-source ingress rules, keyed by the sending
    /// peer's WG public key. Present only for peers whose netmap entry carried
    /// `ingress_rules` (i.e. the tenant is ENFORCING); an absent key means the
    /// ACL compiled nothing for that peer and only [`scope`](Self::scope)
    /// applies. `Arc` so the per-packet path clones a pointer, not the rules.
    ingress_acls: HashMap<[u8; 32], Arc<CompiledRules>>,
    /// T9-3 — server-compiled per-source preview rules for `warn` mode, keyed
    /// by the sending peer's WG public key. Evaluated ONLY when `ingress_acls`
    /// has no entry for that peer; never drops packets, only increments
    /// `PeerStats::rx_would_deny` and emits a throttled log line.
    ingress_acls_preview: HashMap<[u8; 32], Arc<CompiledRules>>,
    /// External-Access Zero-Trust Containment: peers marked `reply_only_peer == true`
    /// in the netmap. Enforced unconditionally regardless of `OverlayAclMode` and
    /// `RpfMode`: only strict replies to locally-initiated outbound flows pass.
    /// The value is true only for tracked replies through approved routes.
    reply_only_peers: HashMap<[u8; 32], bool>,
    /// External-Access Zero-Trust Containment: last observed `origin_exposure_epoch`
    /// per peer public key, used to invalidate stale `ReplyFlows` on epoch bump.
    peer_exposure_epochs: HashMap<[u8; 32], u64>,
    /// #18 — the UDP flows and ICMP echoes this node sent toward peers in
    /// `ingress_acls` or `ingress_acls_preview`, so their replies pass those peers' rules.
    flows: super::ingress::ReplyFlows,
    /// Mirror of `WgDevice::peers`' send triples, maintained at the same
    /// mutation choke points ([`WgDevice::send_install`] /
    /// [`WgDevice::send_uninstall`]). Key-set equality with `peers` is
    /// debug-asserted after every mutator.
    peers: HashMap<[u8; 32], SendPeer>,
    /// FR-139 — netmap-authorized peer static keys allowed to exchange direct
    /// Disco pings/pongs (every peer in the current netmap with
    /// `!backbone_only`). `None` until [`WgDevice::sync_peer_ingress`] runs
    /// (preserves direct `add_peer` unit tests); once `Some`, strictly
    /// authoritative so cold authorized peers answer before any carrier is
    /// installed while `backbone_only` peers are always denied even when a
    /// relay carrier is installed.
    disco_authorized: Option<std::collections::HashSet<[u8; 32]>>,
    /// FR-139 — bounded queue of authenticated inbound Disco ping sources
    /// `(peer_pubkey, src)` collected on carrier sockets for candidate hints.
    /// Never promotes directly; the runtime only probes/validates these hints.
    inbound_disco_pings: Vec<([u8; 32], SocketAddr)>,
}

/// P1 (S6) — cloneable send half of the WG device, handed to the runtime's
/// dedicated outbound pump task so the select! loop carries NO data-plane
/// work (the structural fix behind the rc.206→rc.218 inline-await arc).
///
/// Lock discipline: this is a **std** `RwLock` deliberately (not tokio, not
/// ArcSwap) — the std guard is `!Send`, so holding it across an `.await`
/// inside the spawned (hence `Send`) pump future is a COMPILE ERROR. Guards
/// live in tight sync blocks, always dropped before the encapsulate/send
/// awaits. Lock poisoning ⇒ panic ⇒ the pump's JoinHandle resolves ⇒ the
/// runtime loop exits ⇒ the agent's WS lifecycle rebuilds the session (the
/// same disposition as a TUN death).
///
/// Accepted micro-race (by design): the pump may clone a [`SendPeer`]
/// immediately before the loop removes/replaces that peer and send ≤1 packet
/// into the just-torn-down carrier — indistinguishable from the existing
/// best-effort drop semantics, and the `Arc`s keep the socket alive for the
/// in-flight send. On an MBB promote the whole triple is swapped under one
/// write lock, so the pump sees the complete old carrier or the complete new
/// one, never a mix.
#[derive(Clone)]
pub struct WgSender(Arc<std::sync::RwLock<SendState>>);

impl WgSender {
    /// Shared-socket B8 receive seam. Only the exact active direct owner may
    /// negotiate; old/Off peers allocate no control and silently ignore frames.
    pub(crate) fn receive_multipath_control(&self, bytes: &[u8], src: SocketAddr) {
        let Some(key) = super::multipath_control::claimed_sender(bytes) else {
            return;
        };
        let peer = self.0.read().unwrap().peers.get(&key).cloned();
        let Some(peer) = peer else { return };
        if !peer.carrier.is_direct()
            || peer.carrier.direct_dst() != Some(src)
            || peer.stats.on_demand.is_dormant_or_waking()
            || peer.stats.pq_guard_active.load(Ordering::Acquire)
        {
            return;
        }
        self.receive_multipath_leg(
            &key,
            &peer.tunn,
            &peer.carrier,
            peer.stats.mp_primary_leg.load(Ordering::Acquire),
            bytes,
        );
    }

    fn owns_multipath_carrier(
        &self,
        key: &[u8; 32],
        tunn: &Arc<Mutex<Tunn>>,
        carrier: &Arc<Carrier>,
    ) -> bool {
        let g = self.0.read().unwrap();
        let Some(peer) = g.peers.get(key) else {
            return false;
        };
        Arc::ptr_eq(&peer.tunn, tunn)
            && (Arc::ptr_eq(&peer.carrier, carrier)
                || peer
                    .stats
                    .mp_secondary
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .upgrade()
                    .is_some_and(|secondary| Arc::ptr_eq(&secondary, carrier)))
    }

    fn owns_multipath_ingress(
        &self,
        key: &[u8; 32],
        stats: &Arc<PeerStats>,
        carrier: &Arc<Carrier>,
    ) -> bool {
        let g = self.0.read().unwrap();
        let Some(peer) = g.peers.get(key) else {
            return false;
        };
        Arc::ptr_eq(&peer.stats, stats)
            && (Arc::ptr_eq(&peer.carrier, carrier)
                || match (peer.carrier.direct_parts(), carrier.direct_parts()) {
                    // Existing A3 first authenticates a changed UDP tuple on
                    // this exact current Tunn/owner, then commits the roam.
                    (Some((a, _)), Some((b, _))) => Arc::ptr_eq(&a, &b),
                    (None, Some(_)) => true,
                    _ => false,
                }
                || stats
                    .mp_secondary
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .upgrade()
                    .is_some_and(|c| Arc::ptr_eq(&c, carrier)))
    }

    fn receive_multipath_leg(
        &self,
        key: &[u8; 32],
        tunn: &Arc<Mutex<Tunn>>,
        carrier: &Arc<Carrier>,
        physical_leg: u32,
        bytes: &[u8],
    ) {
        if !self.owns_multipath_carrier(key, tunn, carrier) {
            return;
        }
        let Some(peer) = self.0.read().unwrap().peers.get(key).cloned() else {
            return;
        };
        if peer.stats.on_demand.is_dormant_or_waking()
            || peer.stats.pq_guard_active.load(Ordering::Acquire)
        {
            return;
        }
        let leg = peer.stats.inbound_leg(physical_leg);
        if matches!(bytes.get(8), Some(0x20 | 0x21)) && (leg != 0 || !carrier.is_direct()) {
            return;
        }
        let Some(control) = peer.stats.mp_control.get().cloned() else {
            return;
        };
        let Some(binding) = control.binding() else {
            return;
        };
        let response = control.receive(bytes, leg, Instant::now());
        if response.is_some() || control.peer_on(Instant::now()) {
            peer.multipath.set_mode(control.mode());
        }
        let Some(response) = response else { return };
        let Some(limit) = peer.stats.mp_replies.get() else {
            return;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            return;
        };
        let sender = self.clone();
        let key = *key;
        let tunn = tunn.clone();
        let carrier = carrier.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if control.binding() != Some(binding)
                || control.retired()
                || !sender.owns_multipath_carrier(&key, &tunn, &carrier)
                || peer.stats.on_demand.is_dormant_or_waking()
                || peer.stats.pq_guard_active.load(Ordering::Acquire)
            {
                return;
            }
            let _ = tokio::time::timeout(Duration::from_millis(100), carrier.send_disco(&response))
                .await;
        });
    }
    /// Send the same authenticated, out-of-tunnel disco frame over the
    /// CURRENT carrier, direct or relay. The runtime still treats these as
    /// diagnostics; a response is not a quality-based promotion grant.
    pub(crate) async fn send_disco_raw(
        &self,
        peer_public: &[u8; 32],
        bytes: &[u8],
    ) -> Option<SocketAddr> {
        let carrier = {
            let g = self.0.read().unwrap();
            g.peers.get(peer_public)?.carrier.clone()
        };
        let dst = carrier.disco_endpoint();
        tokio::time::timeout(Duration::from_millis(100), carrier.send_disco(bytes))
            .await
            .ok()?
            .ok()
            .map(|_| dst)
    }

    /// The relay transport + server for `pk`'s carrier, `None` when direct or
    /// unknown. Reads the same send-side mirror `send_disco_raw` uses.
    pub(crate) fn relay_transport_info(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<(crate::transport::relay::RelayTransport, Option<String>)> {
        let g = self.0.read().unwrap();
        g.peers.get(peer_public)?.carrier.relay_transport_info()
    }

    /// C1 (disco) — is `pk` an installed peer? Reuses the send-side mirror
    /// (kept key-for-key with `WgDevice::peers`, debug-asserted) so the disco
    /// responder can reject an unknown sender BEFORE spending an X25519.
    pub(crate) fn has_peer(&self, pk: &[u8; 32]) -> bool {
        self.0.read().unwrap().peers.contains_key(pk)
    }

    /// FR-139 — is `pk` authorized to exchange direct Disco frames?
    /// Once the netmap has been synced via [`WgDevice::sync_peer_ingress`],
    /// this answers `true` for every netmap peer with `!backbone_only` (even
    /// before any carrier is installed) and `false` for `backbone_only`,
    /// removed, or unknown peers. Before any netmap sync (low-level WG tests),
    /// falls back to installed peers.
    pub(crate) fn allows_disco(&self, pk: &[u8; 32]) -> bool {
        let g = self.0.read().unwrap();
        match g.disco_authorized.as_ref() {
            Some(authorized) => authorized.contains(pk),
            None => g.peers.contains_key(pk),
        }
    }

    /// FR-139 — record the source address of an authenticated inbound Disco
    /// ping as a bounded candidate hint for the runtime prober.
    pub(crate) fn record_inbound_disco_ping(&self, peer: [u8; 32], src: SocketAddr) {
        const MAX_INBOUND_DISCO_HINTS: usize = 128;
        let mut g = self.0.write().unwrap();
        if g.inbound_disco_pings.contains(&(peer, src)) {
            return;
        }
        if g.inbound_disco_pings.len() >= MAX_INBOUND_DISCO_HINTS {
            g.inbound_disco_pings.remove(0);
        }
        g.inbound_disco_pings.push((peer, src));
    }

    /// FR-139 — drain recorded authenticated inbound Disco ping sources.
    #[allow(dead_code)] // Consumed by candidates.rs in the next commit.
    pub(crate) fn take_inbound_disco_pings(&self) -> Vec<([u8; 32], SocketAddr)> {
        let mut g = self.0.write().unwrap();
        std::mem::take(&mut g.inbound_disco_pings)
    }

    pub(crate) fn pq_peer(&self, pk: &[u8; 32]) -> Option<Arc<super::pq_psk::PqPeerHandle>> {
        let g = self.0.read().unwrap();
        g.peers.get(pk).and_then(|p| p.stats.pq.get().cloned())
    }

    fn attest_active_derp(
        &self,
        public: &[u8; 32],
        tunn: &Arc<Mutex<Tunn>>,
        carrier: &Arc<Carrier>,
        init: &[u8; 32],
    ) -> bool {
        let g = self.0.read().unwrap();
        let Some(p) = g.peers.get(public) else {
            return false;
        };
        if !Arc::ptr_eq(&p.tunn, tunn)
            || !Arc::ptr_eq(&p.carrier, carrier)
            || !p.stats.derp_role.load(Ordering::Relaxed)
            || !p
                .stats
                .sent_inits
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(init)
        {
            return false;
        }
        p.stats
            .recovery_hold
            .fetch_max(mono_ms_now().saturating_add(60_000), Ordering::Relaxed);
        p.stats.on_demand.note_hold_active(mono_ns_now());
        true
    }

    fn same_owner(
        &self,
        public: &[u8; 32],
        tunn: &Arc<Mutex<Tunn>>,
        carrier: &Arc<Carrier>,
        derp: bool,
    ) -> bool {
        self.0.read().unwrap().peers.get(public).is_some_and(|p| {
            Arc::ptr_eq(&p.tunn, tunn)
                && Arc::ptr_eq(&p.carrier, carrier)
                && (!derp || p.stats.derp_role.load(Ordering::Relaxed))
        })
    }

    pub(crate) fn new() -> Self {
        Self(Arc::new(std::sync::RwLock::new(SendState {
            router: Router::new(),
            scope: LocalScope::default(),
            ingress_acls: HashMap::new(),
            ingress_acls_preview: HashMap::new(),
            reply_only_peers: HashMap::new(),
            peer_exposure_epochs: HashMap::new(),
            flows: Default::default(),
            peers: HashMap::new(),
            disco_authorized: None,
            inbound_disco_pings: Vec::new(),
        })))
    }

    /// Encapsulate + send a raw IP packet to whichever peer owns its
    /// destination. v4 (or an overlay-internal derived-ULA v6 — see
    /// [`Router::dst_of_ip_packet`]) routes on the v4 table. P5/S3b — a GLOBAL
    /// v6 destination ([`Router::is_global_v6_dst`]) routes to the configured
    /// v6-exit peer if set, else is dropped (fail-closed, no leak). `false` if
    /// no route or no session.
    pub async fn send_ip_packet(&self, packet: &[u8]) -> bool {
        // Route lookup + triple clone in ONE tight read-guard block; the
        // guard is dropped before any await (enforced by !Send — see above).
        let sp = {
            let g = self.0.read().unwrap();
            Self::route(&g, packet).and_then(|pk| {
                g.note_outbound(&pk, packet);
                g.peers.get(&pk).cloned()
            })
        };
        match sp {
            Some(sp) => sp.send(packet).await,
            None => false,
        }
    }

    /// The peer owning `packet`'s destination: v4 or derived-ULA v6 → the v4
    /// routing table (a miss is final — no fall-through to the v6 exit); a
    /// global v6 destination → the configured v6 exit.
    fn route(g: &SendState, packet: &[u8]) -> Option<[u8; 32]> {
        if let Some(dst) = Router::dst_of_ip_packet(packet) {
            if g.scope.service_vips().contains(&dst)
                && g.router
                    .service_routes()
                    .get(&dst)
                    .is_none_or(Vec::is_empty)
            {
                // Sole local Service VIP hosted on this node: never encapsulate
                // back through a remote exit or subnet router.
                return None;
            }
            g.router
                .route_with_live(&dst, |pk| g.live_router_health(pk))
        } else if Router::is_global_v6_dst(packet).is_some() {
            g.router.v6_exit()
        } else {
            None
        }
    }

    /// Send a burst of outbound IP packets — what the outbound pump has
    /// queued at once. One routing pass under one read guard; each peer's
    /// share is then encapsulated under ONE Tunn lock and, on a direct
    /// carrier, sent as GSO runs ([`SendPeer::send_batch`]). Per-peer packet
    /// order is preserved. Returns how many were handed to a carrier.
    pub async fn send_ip_batch(&self, packets: &[Vec<u8>]) -> usize {
        if packets.is_empty() {
            return 0;
        }
        let mut groups: Vec<([u8; 32], SendPeer, Vec<usize>)> = Vec::new();
        {
            let g = self.0.read().unwrap();
            let mut last: Option<([u8; 32], usize)> = None;
            let mut index_map: Option<HashMap<[u8; 32], usize>> = None;
            for (i, p) in packets.iter().enumerate() {
                let Some(pk) = Self::route(&g, p) else {
                    continue;
                };
                if let Some((last_pk, last_idx)) = last
                    && last_pk == pk
                {
                    g.note_outbound(&pk, p);
                    groups[last_idx].2.push(i);
                    continue;
                }
                let Some(sp) = g.peers.get(&pk) else { continue };
                g.note_outbound(&pk, p);
                let existing = if let Some(map) = index_map.as_ref() {
                    map.get(&pk).copied()
                } else {
                    groups.iter().position(|(k, _, _)| *k == pk)
                };
                let group_idx = match existing {
                    Some(idx) => {
                        groups[idx].2.push(i);
                        idx
                    }
                    None => {
                        let idx = groups.len();
                        groups.push((pk, sp.clone(), vec![i]));
                        if let Some(map) = index_map.as_mut() {
                            map.insert(pk, idx);
                        } else if groups.len() == 4 {
                            let mut map = HashMap::with_capacity(8);
                            for (gidx, (k, _, _)) in groups.iter().enumerate() {
                                map.insert(*k, gidx);
                            }
                            index_map = Some(map);
                        }
                        idx
                    }
                };
                last = Some((pk, group_idx));
            }
        }
        let mut sent = 0;
        for (_, sp, idxs) in groups {
            sent += sp.send_batch(packets, &idxs).await;
        }
        sent
    }

    /// Encapsulate + send `packet` to a specific peer. `false` if the peer is
    /// unknown, the handshake hasn't completed (boringtun queues the packet
    /// and emits a handshake initiation instead), or the carrier send failed.
    pub async fn send_to_peer(&self, peer_public: &[u8; 32], packet: &[u8]) -> bool {
        let sp = {
            let g = self.0.read().unwrap();
            g.note_outbound(peer_public, packet);
            g.peers.get(peer_public).cloned()
        };
        match sp {
            Some(sp) => sp.send(packet).await,
            None => false,
        }
    }
}

impl SendState {
    /// #18 — remember a flow this node starts toward a peer whose ingress the
    /// tenant's ACL or zero-trust containment governs, so that peer's replies pass.
    fn note_outbound(&self, peer: &[u8; 32], packet: &[u8]) {
        if self.reply_only_peers.is_empty()
            && self.ingress_acls.is_empty()
            && self.ingress_acls_preview.is_empty()
        {
            return;
        }
        if self.reply_only_peers.contains_key(peer)
            || self.ingress_acls.contains_key(peer)
            || self.ingress_acls_preview.contains_key(peer)
        {
            self.flows.note_outbound(packet, mono_ms_now());
        }
    }

    /// B5 — lock-free live health tier of `pk` for Subnet-Router HA active/standby
    /// selection on the outbound packet path.
    fn live_router_health(&self, pk: &[u8; 32]) -> super::router::RouterHealth {
        match self.peers.get(pk) {
            Some(sp) => compute_router_health(&sp.carrier, &sp.stats),
            None => super::router::RouterHealth::Stalled,
        }
    }

    /// B5 — synchronize `Router::peer_health` for a SINGLE peer (`pk`) from its
    /// live lock-free carrier/handshake/stalled state. Reconciles active HA
    /// subnets only when `pk`'s health tier changed and `pk` participates in a
    /// multi-claimant CIDR (`>= 2` claimants).
    fn sync_peer_router_health(&mut self, pk: &[u8; 32]) {
        if let Some(sp) = self.peers.get(pk) {
            let health = compute_router_health(&sp.carrier, &sp.stats);
            self.router.set_peer_health(*pk, health);
        }
    }

    /// B5 — synchronize `pk` and any HA co-claimants sharing a subnet with `pk`
    /// (or `extra_cidrs`). For non-HA peers (`ha_co_claimants` empty), this is
    /// an $O(1)$ single-peer update.
    fn sync_peer_and_co_claimants(&mut self, pk: &[u8; 32], extra_cidrs: &[super::router::Cidr]) {
        for co_pk in self.router.ha_co_claimants(pk, extra_cidrs) {
            self.sync_peer_router_health(&co_pk);
        }
        self.sync_peer_router_health(pk);
    }
}

impl SendPeer {
    fn multipath_target_current(
        &self,
        binding: Option<super::multipath_control::Binding>,
        leg: u32,
        carrier: &Arc<Carrier>,
    ) -> bool {
        let Some(control) = self.stats.mp_control.get() else {
            return true;
        };
        let owned = self.stats.mp_owner.get().is_some_and(|(key, mirror)| {
            mirror.upgrade().is_some_and(|mirror| {
                let g = mirror.read().unwrap();
                g.peers.get(key).is_some_and(|p| {
                    Arc::ptr_eq(&p.tunn, &self.tunn)
                        && Arc::ptr_eq(&p.stats, &self.stats)
                        && Arc::ptr_eq(&p.carrier, &self.carrier)
                })
            })
        });
        owned
            && !control.retired()
            && control.binding() == binding
            && !self.stats.pq_guard_active.load(Ordering::Acquire)
            && !self.stats.on_demand.is_dormant()
            && self
                .stats
                .mp_primary
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .upgrade()
                .is_some_and(|p| Arc::ptr_eq(&p, &self.carrier))
            && (leg == 0
                || control.ready(Instant::now())
                    && self
                        .stats
                        .mp_secondary
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .upgrade()
                        .is_some_and(|p| Arc::ptr_eq(&p, carrier)))
    }

    /// Dispatch a single encapsulated WireGuard frame according to the peer's
    /// multipath scheduler (`Off`, `ActiveStandby`, `Redundant`, `Aggregate`).
    async fn send_wire_frame(
        &self,
        frame: &[u8],
        binding: Option<super::multipath_control::Binding>,
    ) -> bool {
        if !self.multipath_target_current(binding, 0, &self.carrier) {
            return false;
        }
        if !self.multipath.is_active() || !self.stats.multipath_tx_allowed() {
            return send_wg_recorded(&self.carrier, &self.stats, frame)
                .await
                .is_ok();
        }
        let mode = self.multipath.mode();
        let targets = self.multipath.select_tx_targets(&self.carrier, frame);
        match mode {
            super::multipath::MultipathMode::Redundant => {
                let mut any_ok = false;
                for (idx, (leg_id, leg_carrier)) in targets.iter().enumerate() {
                    if !self.multipath_target_current(binding, *leg_id, leg_carrier) {
                        continue;
                    }
                    let ok = send_wg_recorded(leg_carrier, &self.stats, frame)
                        .await
                        .is_ok();
                    self.multipath
                        .record_leg_tx_outcome(*leg_id, frame.len(), ok, idx > 0);
                    if ok {
                        any_ok = true;
                    }
                }
                any_ok
            }
            _ => {
                for (leg_id, leg_carrier) in targets.iter() {
                    if !self.multipath_target_current(binding, *leg_id, leg_carrier) {
                        continue;
                    }
                    let ok = send_wg_recorded(leg_carrier, &self.stats, frame)
                        .await
                        .is_ok();
                    self.multipath
                        .record_leg_tx_outcome(*leg_id, frame.len(), ok, false);
                    if ok {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// The single encapsulate-and-send implementation (moved verbatim from
    /// the pre-P1 `WgDevice::send_to_peer`).
    async fn send(&self, packet: &[u8]) -> bool {
        self.send_inner(packet, SendAuthorization::Normal).await
    }

    async fn send_inner(&self, packet: &[u8], authorization: SendAuthorization) -> bool {
        if drop_if_oversized_plaintext(packet) {
            return false;
        }
        if self.stats.mp_control.get().is_none()
            && self.stats.pq_guard_active.load(Ordering::Acquire)
        {
            if let Some(pq) = self.stats.pq.get() {
                return pq.buffer_outbound_if_negotiating(packet).await;
            }
            return false;
        }
        let mut buf = PooledWgBuf::take();
        // rc.211 — encapsulate UNDER the lock, send AFTER releasing it (see
        // the timer tasks): never hold the Tunn lock across a carrier send.
        let step = {
            let mut t = self.tunn.lock().await;
            self.send_step_locked(&mut t, packet, authorization, &mut buf)
        };
        self.finish_send_step(step, packet, &buf).await
    }

    /// The locked half of [`Self::send_inner`] for ONE packet: every B6/B7/B8
    /// gate, hold and encapsulation decision, with no await. The single-packet
    /// path and the batched path ([`Self::send_batch_controlled`]) both run
    /// exactly this function, so a batch cannot decide differently from N
    /// single sends; only the carrier emission after unlock is batched.
    fn send_step_locked(
        &self,
        t: &mut Tunn,
        packet: &[u8],
        authorization: SendAuthorization,
        buf: &mut [u8],
    ) -> SendStep {
        if drop_if_oversized_plaintext(packet) {
            return SendStep::Done(false);
        }
        let releasing_hold = matches!(authorization, SendAuthorization::Held(_));
        let expected_binding = match authorization {
            SendAuthorization::Normal => None,
            SendAuthorization::Held(binding) => Some(Some(binding)),
            SendAuthorization::PqPending(binding) => Some(binding),
        };
        if let Some(binding) = expected_binding
            && self.stats.mp_control.get().and_then(|c| c.binding()) != binding
        {
            return SendStep::Done(false);
        }
        // An older B7 batch must not jump ahead of, or be appended behind,
        // the recovery FIFO. The caller counts these explicit drops.
        if let SendAuthorization::PqPending(binding) = authorization
            && (self.stats.on_demand.is_dormant_or_waking()
                || !t.has_current_session() && binding.is_some()
                || self.stats.mp_control.get().is_none_or(|c| {
                    c.retired() || c.holding() || (!t.has_current_session() && c.recovery_allowed())
                })
                || !self.multipath_target_current(binding, 0, &self.carrier))
        {
            return SendStep::Done(false);
        }
        if matches!(authorization, SendAuthorization::PqPending(None)) && !t.has_current_session() {
            // Initial B7 establishment (never a proven B8 recovery) keeps
            // its existing bounded native FIFO. Encapsulate can enqueue
            // while returning Done during an outstanding INIT; treating
            // that as a drop would miscount an IP later flushed by WG.
            t.queue_packet_only(packet);
            return SendStep::Done(true);
        }
        if releasing_hold && self.stats.on_demand.is_dormant_or_waking() {
            return SendStep::Done(false);
        }
        let just_woke = self
            .stats
            .on_demand
            .prepare_outbound_under_lock(t, mono_ns_now());
        if !t.has_current_session()
            && self
                .stats
                .mp_control
                .get()
                .is_some_and(|c| c.binding().is_some())
        {
            self.stats.multipath_session_reset();
        }
        if just_woke {
            self.stats.handshake.store(false, Ordering::Relaxed);
            if let Some(control) = self.stats.mp_control.get() {
                control.role_changed();
                self.multipath.clear_crypto_observations();
                self.multipath.set_leg_healthy(1, false);
            }
        }
        if let Some(control) = self.stats.mp_control.get() {
            if control.retired() {
                return SendStep::Done(false);
            }
            if !t.has_current_session() && control.recovery_allowed() {
                control.begin_hold(Instant::now());
            }
            if !releasing_hold && let Some(held) = control.queue_if_held_with(packet, Instant::now)
            {
                if held {
                    self.stats.note_business_tx(1);
                } else {
                    let snapshot = control.hold_snapshot();
                    if snapshot.overflow.is_power_of_two() {
                        warn!(
                            event = "multipath_hold_overflow",
                            overflow = snapshot.overflow,
                            packets = snapshot.packets,
                            bytes = snapshot.bytes,
                            global_bytes = snapshot.global_bytes,
                            "overlay: bounded multipath recovery queue rejected packet"
                        );
                    }
                }
                if just_woke || !t.has_current_session() {
                    // The existing B6 wake may send its INIT, but the new
                    // business packet stays behind older B8-held packets.
                    // Without a current session a packet offered to the hold
                    // must still start a handshake, as an unheld one does
                    // inside `encapsulate`: a peer brought out of Dormant by a
                    // hold (`set_external_hold`/`note_hold_active`, never
                    // `just_woke`) has had its sessions cleared, and nothing
                    // else would ever initiate (real network, R6 rn-od: no
                    // initiation on any path for ~10 s after the wake). That
                    // holds when the hold refuses the packet too (expired or
                    // full): refusal must not also mean silence. An initiation
                    // already in flight is not repeated.
                    let wake = match t.format_handshake_initiation(buf, just_woke) {
                        TunnResult::WriteToNetwork(out) => Some(out.to_vec()),
                        _ => None,
                    };
                    return SendStep::HeldWake(wake, held);
                }
                return SendStep::Done(held);
            }
            if self.stats.pq_guard_active.load(Ordering::Acquire) {
                if releasing_hold {
                    return SendStep::Done(false);
                }
                return SendStep::PqBuffer;
            }
        }
        let (encap, just_woke, binding) = (
            self.stats
                .on_demand
                .encapsulate_for_send(t, packet, buf, just_woke),
            just_woke,
            expected_binding
                .unwrap_or_else(|| self.stats.mp_control.get().and_then(|c| c.binding())),
        );
        match encap {
            super::on_demand::OutboundEncap::SendWire(n) => {
                if !releasing_hold {
                    self.stats.note_business_tx(1);
                }
                SendStep::Frame {
                    len: n,
                    just_woke,
                    binding,
                }
            }
            super::on_demand::OutboundEncap::QueuedForWake => {
                if !releasing_hold {
                    self.stats.note_business_tx(1);
                }
                SendStep::Done(true)
            }
            super::on_demand::OutboundEncap::Dropped => SendStep::Done(false),
        }
    }

    /// The unlocked half of [`Self::send_inner`]: carry out what the locked
    /// decision left to do, in the same order the original single path did.
    async fn finish_send_step(&self, step: SendStep, packet: &[u8], wire: &[u8]) -> bool {
        match step {
            SendStep::Done(result) => result,
            SendStep::HeldWake(wake, held) => {
                if let Some(wake) = wake {
                    let _ = send_wg_recorded(&self.carrier, &self.stats, &wake).await;
                }
                held
            }
            SendStep::PqBuffer => match self.stats.pq.get() {
                Some(pq) => pq.buffer_outbound_if_negotiating(packet).await,
                None => false,
            },
            SendStep::Frame {
                len,
                just_woke,
                binding,
            } => {
                let frame = &wire[..len];
                let ok = self.send_wire_frame(frame, binding).await;
                if ok {
                    self.stats.tx.fetch_add(1, Ordering::Relaxed);
                } else if just_woke && frame.first() == Some(&1) {
                    self.stats.on_demand.note_wake_init_send_failed();
                }
                self.stats.standby.copy(frame);
                ok
            }
        }
    }

    /// B8 — [`Self::send`] for a batch while multipath control is installed.
    /// Every packet runs the SAME locked decision as a single send
    /// ([`Self::send_step_locked`]), all under ONE Tunn lock; afterwards each
    /// run of consecutive frames with one binding is emitted together
    /// ([`Self::send_wire_frames`]: GSO per target leg where the leg is a direct
    /// carrier). Holds, PQ buffering and wake INITs keep their order relative
    /// to the frames around them. Before this, a controlled batch was N
    /// separate lock/encapsulate/sendmsg round trips, which cost ~80% of
    /// goodput in the B8 throughput lane (handoff 222).
    async fn send_batch_controlled(&self, packets: &[Vec<u8>], idxs: &[usize]) -> usize {
        // Frames are encapsulated straight into one pooled arena, back to back,
        // as the uncontrolled batch path does: a run of frames is then already
        // the contiguous GSO / relay-batch buffer — no per-burst heap alloc.
        let mut ws = PooledBatchWorkspace::take();
        ws.reserve_for_packets(idxs.len());
        let steps: Vec<(usize, SendStep, usize)> = {
            let arena = ws.wire_mut();
            let mut t = self.tunn.lock().await;
            let mut steps = Vec::with_capacity(idxs.len());
            for &i in idxs {
                let off = arena.len();
                if drop_if_oversized_plaintext(&packets[i]) {
                    steps.push((i, SendStep::Done(false), off));
                    continue;
                }
                arena.resize(off + WG_BUF, 0);
                let step = self.send_step_locked(
                    &mut t,
                    &packets[i],
                    SendAuthorization::Normal,
                    &mut arena[off..],
                );
                match &step {
                    SendStep::Frame { len, .. } => arena.truncate(off + len),
                    _ => arena.truncate(off),
                }
                steps.push((i, step, off));
            }
            steps
        };
        let arena = ws.wire();
        let mut sent = 0;
        let mut run: Vec<(std::ops::Range<usize>, bool)> = Vec::new();
        let mut run_binding = None;
        for (i, step, off) in steps {
            match step {
                SendStep::Frame {
                    len,
                    just_woke,
                    binding,
                } => {
                    if !run.is_empty() && run_binding != binding {
                        sent += self
                            .emit_controlled_run(arena, std::mem::take(&mut run), run_binding)
                            .await;
                    }
                    run_binding = binding;
                    run.push((off..off + len, just_woke));
                }
                other => {
                    sent += self
                        .emit_controlled_run(arena, std::mem::take(&mut run), run_binding)
                        .await;
                    if self.finish_send_step(other, &packets[i], &[]).await {
                        sent += 1;
                    }
                }
            }
        }
        sent + self.emit_controlled_run(arena, run, run_binding).await
    }

    /// Emit one run of frames and apply the per-frame accounting the single
    /// path applies in [`Self::finish_send_step`].
    async fn emit_controlled_run(
        &self,
        arena: &[u8],
        run: Vec<(std::ops::Range<usize>, bool)>,
        binding: Option<super::multipath_control::Binding>,
    ) -> usize {
        if run.is_empty() {
            return 0;
        }
        let ranges: Vec<std::ops::Range<usize>> = run.iter().map(|(r, _)| r.clone()).collect();
        let oks = self.send_wire_frames(arena, &ranges, binding).await;
        let mut sent = 0;
        for ((range, just_woke), ok) in run.iter().zip(oks) {
            let frame = &arena[range.clone()];
            if ok {
                self.stats.tx.fetch_add(1, Ordering::Relaxed);
                sent += 1;
            } else if *just_woke && frame.first() == Some(&1) {
                self.stats.on_demand.note_wake_init_send_failed();
            }
            self.stats.standby.copy(frame);
        }
        sent
    }

    /// [`Self::send_wire_frame`] for several frames sharing one binding:
    /// identical target selection, binding checks, leg accounting and
    /// in-frame failover, but each leg's frames leave together
    /// ([`Self::emit_members_on`]). Per-leg order is preserved.
    async fn send_wire_frames(
        &self,
        arena: &[u8],
        ranges: &[std::ops::Range<usize>],
        binding: Option<super::multipath_control::Binding>,
    ) -> Vec<bool> {
        let frames: Vec<&[u8]> = ranges.iter().map(|r| &arena[r.clone()]).collect();
        let mut oks = vec![false; frames.len()];
        if !self.multipath_target_current(binding, 0, &self.carrier) {
            return oks;
        }
        if !self.multipath.is_active() || !self.stats.multipath_tx_allowed() {
            let members: Vec<(usize, usize)> = (0..frames.len()).map(|k| (k, 0)).collect();
            return self
                .emit_members_on(&self.carrier, arena, ranges, &members)
                .await;
        }
        let redundant = matches!(
            self.multipath.mode(),
            super::multipath::MultipathMode::Redundant
        );
        // Each frame's ordered targets, as send_wire_frame would see them.
        let targets: Vec<Vec<(u32, Arc<Carrier>)>> = frames
            .iter()
            .map(|f| {
                self.multipath
                    .select_tx_targets(&self.carrier, f)
                    .iter()
                    .map(|(leg, c)| (*leg, c.clone()))
                    .collect()
            })
            .collect();
        // (leg, carrier, [(frame index, position in that frame's targets)])
        let mut groups: Vec<LegGroup> = Vec::new();
        let mut next_try: Vec<usize> = vec![0; frames.len()];
        // The grouping below is synchronous, so one batch asks each distinct
        // (leg, carrier) target once instead of once per frame (each ask is
        // a mirror read lock, a peer-map hash and several mutexes). The
        // failover pass after the sends still re-asks per frame.
        let mut checked: Vec<(u32, Arc<Carrier>, bool)> = vec![(0, self.carrier.clone(), true)];
        for (k, list) in targets.iter().enumerate() {
            for (pos, (leg, carrier)) in list.iter().enumerate() {
                let current = match checked
                    .iter()
                    .find(|(l, c, _)| *l == *leg && Arc::ptr_eq(c, carrier))
                {
                    Some((_, _, ok)) => *ok,
                    None => {
                        let ok = self.multipath_target_current(binding, *leg, carrier);
                        checked.push((*leg, carrier.clone(), ok));
                        ok
                    }
                };
                if !current {
                    continue;
                }
                match groups
                    .iter_mut()
                    .find(|(l, c, _)| *l == *leg && Arc::ptr_eq(c, carrier))
                {
                    Some((_, _, members)) => members.push((k, pos)),
                    None => groups.push((*leg, carrier.clone(), vec![(k, pos)])),
                }
                next_try[k] = pos + 1;
                if !redundant {
                    break;
                }
            }
        }
        for (leg, carrier, members) in &groups {
            let sent = self.emit_members_on(carrier, arena, ranges, members).await;
            // One clock read per leg run, not one per frame.
            let sent_ms = mono_ms_now();
            for ((k, pos), ok) in members.iter().zip(sent) {
                self.multipath.record_leg_tx_outcome_at(
                    *leg,
                    frames[*k].len(),
                    ok,
                    redundant && *pos > 0,
                    sent_ms,
                );
                oks[*k] |= ok;
            }
        }
        if !redundant {
            // In-frame failover, exactly as send_wire_frame: a frame whose
            // chosen leg refused it tries its remaining targets in order.
            for k in 0..frames.len() {
                if oks[k] {
                    continue;
                }
                for (leg, carrier) in targets[k].iter().skip(next_try[k]) {
                    if !self.multipath_target_current(binding, *leg, carrier) {
                        continue;
                    }
                    let ok = send_wg_recorded(carrier, &self.stats, frames[k])
                        .await
                        .is_ok();
                    self.multipath
                        .record_leg_tx_outcome(*leg, frames[k].len(), ok, false);
                    if ok {
                        oks[k] = true;
                        break;
                    }
                }
            }
        }
        oks
    }

    /// Emit frames on ONE carrier in order. Runs of equal-size WG data frames
    /// on a direct carrier leave as GSO `sendmsg`s (the same run builder and
    /// fallback as the uncontrolled batch path); anything else, or a refused
    /// GSO run, goes datagram by datagram through `send_wg_recorded`.
    /// Emit the frames `members` (indices into `ranges` over `arena`) on ONE
    /// carrier in order. A contiguous ascending run — every active-standby
    /// run — is handed to [`Self::emit_wire_on`] as the arena slice itself;
    /// otherwise (frames of another leg interleaved) it is gathered first.
    async fn emit_members_on(
        &self,
        carrier: &Arc<Carrier>,
        arena: &[u8],
        ranges: &[std::ops::Range<usize>],
        members: &[(usize, usize)],
    ) -> Vec<bool> {
        let lens: Vec<usize> = members.iter().map(|(k, _)| ranges[*k].len()).collect();
        let contiguous = members
            .windows(2)
            .all(|w| ranges[w[0].0].end == ranges[w[1].0].start);
        match (members.first(), members.last()) {
            (Some(first), Some(last)) if contiguous => {
                let wire = &arena[ranges[first.0].start..ranges[last.0].end];
                self.emit_wire_on(carrier, wire, &lens).await
            }
            _ => {
                let mut gather = PooledBatchWorkspace::take();
                let wire = gather.wire_mut();
                let total: usize = lens.iter().sum();
                wire.reserve(total);
                for &(k, _) in members {
                    wire.extend_from_slice(&arena[ranges[k].clone()]);
                }
                self.emit_wire_on(carrier, wire, &lens).await
            }
        }
    }

    /// Emit `wire`, the frames of lengths `lens` back to back, on ONE carrier
    /// in order. Runs of equal-size WG data frames on a direct carrier leave
    /// as GSO `sendmsg`s; runs of WG data frames on a relay carrier leave via
    /// `RelayConn::send_batch_to`; anything else, or a refused GSO run, goes
    /// datagram by datagram through `send_wg_recorded`.
    async fn emit_wire_on(&self, carrier: &Arc<Carrier>, wire: &[u8], lens: &[usize]) -> Vec<bool> {
        let mut oks = vec![false; lens.len()];
        if self.stats.mp_control.get().is_some_and(|c| c.retired()) {
            return oks;
        }
        let max_segs = super::udp_batch::max_send_segments();
        let mut all_data = true;
        let mut off = 0;
        for &len in lens {
            all_data &= wire.get(off) == Some(&4);
            off += len;
        }
        if all_data && lens.len() >= 2 && matches!(**carrier, Carrier::Relay { .. }) {
            let mut stack_slices = [(0usize, 0usize); 64];
            let mut heap_slices = Vec::new();
            let slices: &[(usize, usize)] = if lens.len() <= stack_slices.len() {
                let mut off = 0;
                for (slot, &len) in stack_slices.iter_mut().zip(lens.iter()) {
                    *slot = (off, len);
                    off += len;
                }
                &stack_slices[..lens.len()]
            } else {
                heap_slices.reserve(lens.len());
                let mut off = 0;
                for &len in lens {
                    heap_slices.push((off, len));
                    off += len;
                }
                &heap_slices
            };
            if let Some(outcome) = carrier.send_relay_batch(wire, slices).await {
                let mut ok_n = 0u64;
                let mut bytes = 0u64;
                for ((ok_slot, &len), &sent_ok) in oks
                    .iter_mut()
                    .zip(lens.iter())
                    .zip(outcome.sent_mask.iter())
                {
                    if sent_ok {
                        *ok_slot = true;
                        ok_n += 1;
                        bytes += len as u64;
                    }
                }
                if ok_n > 0 {
                    self.stats
                        .on_demand
                        .record_wire_tx_data_batch(ok_n, bytes);
                }
            }
            return oks;
        }
        let direct = carrier.direct_parts();
        let Some((sock, dst)) = direct.filter(|_| max_segs >= 2 && lens.len() >= 2 && all_data)
        else {
            let mut off = 0;
            for (k, len) in lens.iter().enumerate() {
                oks[k] = send_wg_recorded(carrier, &self.stats, &wire[off..off + len])
                    .await
                    .is_ok();
                off += len;
            }
            return oks;
        };
        let mut start = 0;
        let mut i = 0;
        while i < lens.len() {
            let seg = lens[i];
            let cap = max_segs.min((u16::MAX as usize - 512) / seg.max(1)).max(1);
            let mut j = i + 1;
            while j < lens.len() && j - i < cap && lens[j] <= seg {
                let last = lens[j] < seg;
                j += 1;
                if last {
                    break;
                }
            }
            let end = start + lens[i..j].iter().sum::<usize>();
            let ok = if j - i == 1 {
                send_wg_recorded(carrier, &self.stats, &wire[start..end])
                    .await
                    .is_ok()
            } else {
                let gso_ok = super::udp_batch::send_segments(&sock, dst, &wire[start..end], seg)
                    .await
                    .is_ok();
                if gso_ok {
                    self.stats
                        .on_demand
                        .record_wire_tx_data_batch((j - i) as u64, (end - start) as u64);
                }
                gso_ok
            };
            if ok {
                oks[i..j].iter_mut().for_each(|o| *o = true);
            } else if j - i > 1 {
                let mut off = start;
                for k in i..j {
                    oks[k] = send_wg_recorded(carrier, &self.stats, &wire[off..off + lens[k]])
                        .await
                        .is_ok();
                    off += lens[k];
                }
            }
            start = end;
            i = j;
        }
        oks
    }

    /// [`Self::send`] for several packets to this peer, in order. All are
    /// encapsulated under ONE Tunn lock straight into a pooled batch workspace
    /// (zero per-burst 128 KiB heap allocation); outside the lock, direct
    /// carriers emit runs of equal-size WG data datagrams via GSO `sendmsg`
    /// and relay carriers dispatch the packed buffer + slices straight to
    /// [`RelayConn::send_batch_to`]. Handshake/cookie output (no session yet)
    /// keeps the recorded single send; a refused GSO send is retried datagram
    /// by datagram, so every path still ends in [`Carrier::send`]'s semantics.
    async fn send_batch(&self, packets: &[Vec<u8>], idxs: &[usize]) -> usize {
        if idxs.is_empty() {
            return 0;
        }
        if self.stats.mp_control.get().is_some() {
            return self.send_batch_controlled(packets, idxs).await;
        }
        if self.stats.pq_guard_active.load(Ordering::Acquire) {
            let mut buffered = 0;
            if let Some(pq) = self.stats.pq.get() {
                for &i in idxs {
                    if drop_if_oversized_plaintext(&packets[i]) {
                        continue;
                    }
                    if pq.buffer_outbound_if_negotiating(&packets[i]).await {
                        buffered += 1;
                    }
                }
            }
            return buffered;
        }
        if self.multipath.is_active() {
            if self.stats.on_demand.is_dormant_or_waking() || idxs.len() < 2 {
                let mut sent = 0;
                for &i in idxs {
                    if self.send(&packets[i]).await {
                        sent += 1;
                    }
                }
                return sent;
            }
            // Encapsulate the entire batch under a single Tunn lock acquisition
            // into a pooled workspace, then dispatch per-leg runs through
            // `send_wire_frames` so direct legs use GSO and relay legs use
            // `RelayConn::send_batch_to`.
            let mut ws = PooledBatchWorkspace::take();
            ws.reserve_for_packets(idxs.len());
            let mut ranges: Vec<std::ops::Range<usize>> = Vec::with_capacity(idxs.len());
            let mut queued_for_wake: usize = 0;
            let mut woke_on_batch = false;
            {
                let wire = ws.wire_mut();
                let mut t = self.tunn.lock().await;
                let mut just_woke = self
                    .stats
                    .on_demand
                    .prepare_outbound_under_lock(&mut t, mono_ns_now());
                if just_woke {
                    woke_on_batch = true;
                    self.stats.handshake.store(false, Ordering::Relaxed);
                }
                for &i in idxs {
                    if drop_if_oversized_plaintext(&packets[i]) {
                        continue;
                    }
                    let off = wire.len();
                    wire.resize(off + WG_BUF, 0);
                    match self.stats.on_demand.encapsulate_for_send(
                        &mut t,
                        &packets[i],
                        &mut wire[off..],
                        just_woke,
                    ) {
                        super::on_demand::OutboundEncap::SendWire(n) => {
                            just_woke = false;
                            wire.truncate(off + n);
                            ranges.push(off..off + n);
                        }
                        super::on_demand::OutboundEncap::QueuedForWake => {
                            just_woke = false;
                            wire.truncate(off);
                            queued_for_wake += 1;
                        }
                        super::on_demand::OutboundEncap::Dropped => {
                            just_woke = false;
                            wire.truncate(off);
                        }
                    }
                }
            }
            self.stats
                .note_business_tx((ranges.len() + queued_for_wake) as u64);
            if ranges.is_empty() {
                return queued_for_wake;
            }
            let arena = ws.wire();
            let oks = self.send_wire_frames(arena, &ranges, None).await;
            let mut sent = 0;
            for (range, ok) in ranges.iter().zip(oks) {
                let frame = &arena[range.clone()];
                if ok {
                    sent += 1;
                } else if woke_on_batch && frame.first() == Some(&1) {
                    self.stats.on_demand.note_wake_init_send_failed();
                }
                if frame.first() == Some(&4) {
                    self.stats.standby.copy(frame);
                }
            }
            self.stats.tx.fetch_add(sent as u64, Ordering::Relaxed);
            return sent + queued_for_wake;
        }
        if idxs.len() < 2 {
            return usize::from(self.send(&packets[idxs[0]]).await);
        }
        let mut ws = PooledBatchWorkspace::take();
        ws.reserve_for_packets(idxs.len());
        let mut control: Vec<Vec<u8>> = Vec::new();
        let mut queued_for_wake: usize = 0;
        let mut woke_on_batch = false;
        {
            let (wire, slices) = ws.parts_mut();
            let mut t = self.tunn.lock().await;
            let mut just_woke = self
                .stats
                .on_demand
                .prepare_outbound_under_lock(&mut t, mono_ns_now());
            if just_woke {
                woke_on_batch = true;
                self.stats.handshake.store(false, Ordering::Relaxed);
            }
            for &i in idxs {
                if drop_if_oversized_plaintext(&packets[i]) {
                    continue;
                }
                let off = wire.len();
                wire.resize(off + WG_BUF, 0);
                match self.stats.on_demand.encapsulate_for_send(
                    &mut t,
                    &packets[i],
                    &mut wire[off..],
                    just_woke,
                ) {
                    // Type 4 = transport data; anything else is a handshake step.
                    super::on_demand::OutboundEncap::SendWire(n) if wire[off] == 4 => {
                        just_woke = false;
                        wire.truncate(off + n);
                        slices.push((off, n));
                    }
                    super::on_demand::OutboundEncap::SendWire(n) => {
                        just_woke = false;
                        control.push(wire[off..off + n].to_vec());
                        wire.truncate(off);
                    }
                    super::on_demand::OutboundEncap::QueuedForWake => {
                        just_woke = false;
                        queued_for_wake += 1;
                        wire.truncate(off);
                    }
                    super::on_demand::OutboundEncap::Dropped => {
                        just_woke = false;
                        wire.truncate(off);
                    }
                }
            }
        }
        let wire = ws.wire();
        let slices = ws.slices();
        let stats = &self.stats;
        stats.note_business_tx((slices.len() + control.len() + queued_for_wake) as u64);
        let mut sent = 0;
        for c in &control {
            if send_wg_recorded(&self.carrier, stats, c).await.is_ok() {
                sent += 1;
            } else if woke_on_batch && c.first() == Some(&1) {
                stats.on_demand.note_wake_init_send_failed();
            }
        }
        if !slices.is_empty() {
            if let Some(outcome) = self.carrier.send_relay_batch(wire, slices).await {
                let mut ok_n = 0usize;
                let mut bytes = 0u64;
                for (&(_, len), &sent_ok) in slices.iter().zip(outcome.sent_mask.iter()) {
                    if sent_ok {
                        ok_n += 1;
                        bytes += len as u64;
                    }
                }
                if ok_n > 0 {
                    stats
                        .on_demand
                        .record_wire_tx_data_batch(ok_n as u64, bytes);
                    sent += ok_n;
                }
            } else {
                let max_segs = super::udp_batch::max_send_segments();
                if let Some((sock, dst)) = self.carrier.direct_parts().filter(|_| max_segs >= 2) {
                    let mut i = 0;
                    while i < slices.len() {
                        // A GSO run: equal-size datagrams, the last possibly shorter, at
                        // most `max_segs` of them and within one UDP datagram's length.
                        let (start, seg) = slices[i];
                        let cap = max_segs.min((u16::MAX as usize - 512) / seg.max(1)).max(1);
                        let mut j = i + 1;
                        while j < slices.len() && j - i < cap && slices[j].1 <= seg {
                            let last = slices[j].1 < seg;
                            j += 1;
                            if last {
                                break;
                            }
                        }
                        let (last_off, last_len) = slices[j - 1];
                        let end = last_off + last_len;
                        let ok = if j - i == 1 {
                            send_wg_recorded(&self.carrier, stats, &wire[start..end])
                                .await
                                .is_ok()
                        } else {
                            let gso_ok = super::udp_batch::send_segments(
                                &sock,
                                dst,
                                &wire[start..end],
                                seg,
                            )
                            .await
                            .is_ok();
                            if gso_ok {
                                stats.on_demand.record_wire_tx_data_batch(
                                    (j - i) as u64,
                                    (end - start) as u64,
                                );
                            }
                            gso_ok
                        };
                        if ok {
                            sent += j - i;
                        } else if j - i > 1 {
                            for &(off, len) in &slices[i..j] {
                                if send_wg_recorded(&self.carrier, stats, &wire[off..off + len])
                                    .await
                                    .is_ok()
                                {
                                    sent += 1;
                                }
                            }
                        }
                        i = j;
                    }
                } else {
                    for &(off, len) in slices {
                        if send_wg_recorded(&self.carrier, stats, &wire[off..off + len])
                            .await
                            .is_ok()
                        {
                            sent += 1;
                        }
                    }
                }
            }
        }
        stats.tx.fetch_add(sent as u64, Ordering::Relaxed);
        if stats.standby.armed() {
            for &(off, len) in slices {
                stats.standby.copy(&wire[off..off + len]);
            }
        }
        sent + queued_for_wake
    }
}

/// A candidate owns a private receive/timer/crypto session without changing
/// the active sender. After commit, the incumbent stays receiving until both
/// peers acknowledge and the coordinator finalizes this exact trial.
struct FollowRound {
    nonce: [u8; 16],
    init: [u8; 32],
    started: Instant,
    sent: u8,
    last_sent: Option<Instant>,
}
struct DerpFollowState {
    org: std::sync::Weak<Mutex<Tunn>>,
    floor: std::sync::Weak<Mutex<Tunn>>,
    hello: FollowRound,
    capable: bool,
    pending: Option<FollowRound>,
    next_round: Instant,
}
impl FollowRound {
    fn new(init: [u8; 32]) -> Self {
        Self {
            nonce: follow::nonce(),
            init,
            started: Instant::now(),
            sent: 0,
            last_sent: None,
        }
    }
    fn fresh(&self) -> bool {
        self.started.elapsed() < Duration::from_secs(3)
    }
    fn due(&self) -> bool {
        self.fresh()
            && self.sent < 3
            && self
                .last_sent
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
    }
}

struct OrgUpgradePeer {
    candidate: Peer,
    incumbent_tunn: std::sync::Weak<Mutex<Tunn>>,
}

struct PathTrialPeer {
    public_key: [u8; 32],
    candidate: Option<Peer>,
    incumbent: Option<Peer>,
    incumbent_tunn: std::sync::Weak<Mutex<Tunn>>,
    committed_tunn: Option<std::sync::Weak<Mutex<Tunn>>>,
    pongs: mpsc::Receiver<super::disco::DiscoInbound>,
    committed: bool,
    returned: bool,
}

/// A node's userspace WireGuard device: one static keypair, N peers,
/// and the `overlay_ip → pubkey` routing table.
pub struct WgDevice {
    secret: StaticSecret,
    public: PublicKey,
    peers: HashMap<[u8; 32], Peer>,
    /// Make-before-break (rc.208) — shadow direct-carrier probes. A relay→direct
    /// UPGRADE installs the candidate direct carrier HERE (its own `Tunn`, keyed
    /// by the same pubkey as its active relay peer in `peers`), so routing stays
    /// on the working relay until the probe's handshake latches. Promoted into
    /// `peers` on success, dropped on the deadline — the active carrier never
    /// stalls (the freeze the destructive break-before-make upgrade caused on a
    /// peer that can only relay). Empty unless the feature is on + an upgrade is
    /// in flight.
    probes: HashMap<[u8; 32], Peer>,
    path_trials: HashMap<ObjectId, PathTrialPeer>,
    /// Authorized DERP-to-ORG upgrades keep a private WG candidate until an
    /// actual response to our own initiation proves both directions.
    org_upgrades: HashMap<[u8; 32], OrgUpgradePeer>,
    /// Receive-only incumbent ownership prevents delayed floor ciphertext
    /// from becoming a false Unrouted/demote-follow signal after cutover.
    /// Removed with the active peer; its counters never prove ORG health.
    org_floor_receivers: HashMap<[u8; 32], Peer>,
    derp_follow: HashMap<[u8; 32], DerpFollowState>,
    recovery: HashMap<[u8; 32], (Ipv4Addr, Arc<AtomicU64>)>,
    /// Brief receive-only drain after a coordinated rollback. Still owned by
    /// this device and removed immediately on peer removal/rekey.
    path_trial_drains: HashMap<ObjectId, ([u8; 32], Instant, Peer)>,
    /// MeshHarbor B6 — buffered wakeup IP packets drained across a `remove_peer`
    /// -> fallback `add_peer` / `add_direct_peer` transition when a waking
    /// direct carrier's NAT pinhole timed out (`waking_timeout`) and `sweep_carrier_health`
    /// tears down the dead carrier before installing the relay fallback.
    pending_wake_queues: HashMap<[u8; 32], Vec<Vec<u8>>>,
    /// P1 (S6) — the shared send half (Router + send-triple mirror). This
    /// device is the SOLE writer; the outbound pump reads. See [`WgSender`].
    send: WgSender,
    tun_tx: mpsc::Sender<Vec<u8>>,
    next_index: u32,
    /// rc.134 — the shared direct-LAN socket + demux loop, lazily created on
    /// the first direct peer (`ensure_direct_demux`). `None` until then.
    direct: Option<DirectDemux>,
    /// Phase A — unknown-source handshake initiations forwarded by the demux
    /// loops. The sender is cloned into each demux loop; the receiver is taken
    /// once by the runtime ([`take_direct_events`](Self::take_direct_events)).
    direct_events_tx: mpsc::Sender<DirectInbound>,
    direct_events_rx: Option<mpsc::Receiver<DirectInbound>>,
    /// C2 — this engine's disco-pong sink (per-engine; see `take_disco_events`).
    disco_events_tx: mpsc::Sender<super::disco::DiscoInbound>,
    disco_events_rx: Option<mpsc::Receiver<super::disco::DiscoInbound>>,
    /// Phase C — STUN Binding responses forwarded by the demux loops (a
    /// datagram carrying the STUN cookie that is not WG-shaped). The srflx
    /// keepalive task's query rides a shared direct socket whose `recv_from`
    /// the demux owns, so the response can't be read directly; it arrives here.
    /// Cloned into each demux loop; the receiver is taken once by the runtime
    /// ([`take_stun_events`](Self::take_stun_events)). Dropped harmlessly if
    /// nobody took it (the srflx tier is off).
    stun_events_tx: mpsc::Sender<crate::transport::stun::StunInbound>,
    stun_events_rx: Option<mpsc::Receiver<crate::transport::stun::StunInbound>>,
    /// P4 — reverse-path filtering mode, resolved once at construction and
    /// copied into every peer's [`Ingress`]. Process-lifetime by design: a
    /// data-plane gate that could change under a live session would make a
    /// field report ("which packets did this node drop?") unanswerable.
    rpf: RpfMode,
    /// Multi-org v2 — when attached to the process-wide
    /// [`CarrierPlane`](super::carrier_plane::CarrierPlane): session indices
    /// come from the plane (unique across every attached engine — they key
    /// its receiver-index demux) and direct-session routes register THERE;
    /// the plane's recv loops replace this device's own source-keyed demux.
    plane: Option<super::carrier_plane::PlaneHandle>,
    /// B7 — optional post-quantum PSK configuration for peers installed on
    /// this device (default `PqPskMode::Off` unless `OVERLAY_PQ_PSK` is set).
    pq_psk: super::pq_psk::PqPskConfig,
    /// MeshHarbor B6 — device-wide on-demand pair tunneling configuration.
    on_demand: super::on_demand::OnDemandConfig,
    multipath_mode: super::multipath::MultipathMode,
}

impl Drop for WgDevice {
    fn drop(&mut self) {
        if let Some(d) = &self.direct {
            for t in &d.tasks {
                t.abort();
            }
        }
    }
}

impl WgDevice {
    fn initialize_multipath_control(
        &self,
        stats: &Arc<PeerStats>,
        carrier: &Arc<Carrier>,
        peer: [u8; 32],
    ) {
        if self.multipath_mode == super::multipath::MultipathMode::Off {
            return;
        }
        *stats.mp_primary.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(carrier);
        let _ = stats.mp_owner.set((peer, Arc::downgrade(&self.send.0)));
        let shared = super::disco::shared_secret(&self.secret, &PublicKey::from(peer));
        let _ = stats
            .mp_control
            .set(Arc::new(super::multipath_control::Control::new(
                self.multipath_mode,
                self.public.to_bytes(),
                peer,
                shared,
            )));
        let _ = stats.mp_replies.set(Arc::new(Semaphore::new(1)));
    }
    /// Build a device from a static secret. Returns the device plus the
    /// receiver for decrypted inbound IP packets (the TUN bridge / tests
    /// drain it).
    pub fn new(secret: StaticSecret) -> (Self, mpsc::Receiver<Vec<u8>>) {
        // P3 PR-B — pin the handshake_at epoch before any probe can exist.
        wg_epoch();
        let public = PublicKey::from(&secret);
        let (tun_tx, tun_rx) = mpsc::channel(256);
        let (direct_events_tx, direct_events_rx) = mpsc::channel(16);
        let (disco_events_tx, disco_events_rx) = mpsc::channel(64);
        let (stun_events_tx, stun_events_rx) = mpsc::channel(16);
        let rpf = RpfMode::parse(crate::env::node_env("OVERLAY_RPF").as_deref());
        let on_demand = super::on_demand::OnDemandConfig::from_env();
        let multipath_mode = crate::env::node_env("OVERLAY_MULTIPATH_MODE")
            .and_then(|raw| {
                let parsed = super::multipath::MultipathMode::parse_str(&raw);
                if parsed.is_none() {
                    warn!("overlay: invalid local multipath mode; keeping Off");
                }
                parsed
            })
            .unwrap_or_default();
        tracing::info!(
            mode = rpf.as_str(),
            on_demand_enabled = on_demand.enabled,
            on_demand_idle_s = on_demand.idle_timeout.as_secs(),
            "overlay: reverse-path filtering (inbound source validation)"
        );
        let send = WgSender::new();
        send.0
            .write()
            .unwrap()
            .router
            .set_self_pubkey(public.to_bytes());
        (
            Self {
                secret,
                public,
                peers: HashMap::new(),
                probes: HashMap::new(),
                path_trials: HashMap::new(),
                org_upgrades: HashMap::new(),
                org_floor_receivers: HashMap::new(),
                derp_follow: HashMap::new(),
                recovery: HashMap::new(),
                path_trial_drains: HashMap::new(),
                pending_wake_queues: HashMap::new(),
                send,
                tun_tx,
                next_index: 1,
                direct: None,
                direct_events_tx,
                disco_events_tx,
                disco_events_rx: Some(disco_events_rx),
                direct_events_rx: Some(direct_events_rx),
                stun_events_tx,
                stun_events_rx: Some(stun_events_rx),
                rpf,
                plane: None,
                pq_psk: super::pq_psk::PqPskConfig::default(),
                on_demand,
                multipath_mode,
            },
            tun_rx,
        )
    }

    /// B7 — configure optional post-quantum PSK agreement and rotation for
    /// peers installed on this device. Must be called before installing peers
    /// whose initial policy it governs.
    pub fn set_pq_psk_config(&mut self, config: super::pq_psk::PqPskConfig) {
        self.pq_psk = config;
    }

    /// B7 — current post-quantum PSK mode for this device.
    pub fn pq_psk_mode(&self) -> super::pq_psk::PqPskMode {
        self.pq_psk.mode
    }

    /// B7 — inspect the non-sensitive PQ-PSK lifecycle snapshot for `peer_public`.
    pub async fn peer_pq_psk_snapshot(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<super::pq_psk::PqPeerSnapshot> {
        let pq = self.peers.get(peer_public)?.stats.pq.get()?.clone();
        Some(pq.snapshot().await)
    }

    /// B7 — explicitly trigger a post-quantum PSK exchange or key rotation
    /// toward `peer_public`. Returns `false` if the peer is unknown or PQ-PSK
    /// mode is `Off`.
    pub async fn rotate_peer_pq_psk(&self, peer_public: &[u8; 32]) -> bool {
        let Some(pq) = self
            .peers
            .get(peer_public)
            .and_then(|p| p.stats.pq.get().cloned())
        else {
            return false;
        };
        pq.start_or_rotate().await
    }

    /// MeshHarbor B6 — current on-demand pair tunneling configuration.
    pub fn on_demand_config(&self) -> super::on_demand::OnDemandConfig {
        self.on_demand
    }

    /// MeshHarbor B6 — configure or disable on-demand pair tunneling on this
    /// device and propagate the configuration to all currently installed peers.
    pub fn set_on_demand_config(&mut self, cfg: super::on_demand::OnDemandConfig) {
        self.on_demand = cfg;
        let now_ns = mono_ns_now();
        let keys: Vec<[u8; 32]> = self.peers.keys().copied().collect();
        for pk in keys {
            let held = self.peer_has_external_hold(&pk);
            if let Some(p) = self.peers.get(&pk) {
                let effective_cfg = if p.stats.handshake.load(Ordering::Relaxed) {
                    cfg.with_defer_initial_handshake(false)
                } else {
                    cfg
                };
                let defer =
                    p.stats
                        .on_demand
                        .configure(effective_cfg, self.secret.clone(), held, now_ns);
                if defer {
                    p.stats.handshake.store(false, Ordering::Relaxed);
                }
            }
        }
    }

    /// MeshHarbor B6 — whether any shadow probe, bilateral path trial, ORG
    /// relay upgrade, unsettled DERP follow state, or ORG recovery hold is
    /// currently active for `peer_public`.
    pub(crate) fn peer_has_external_hold(&self, peer_public: &[u8; 32]) -> bool {
        self.probes.contains_key(peer_public)
            || self.org_upgrades.contains_key(peer_public)
            || self
                .derp_follow
                .get(peer_public)
                .is_some_and(|s| !s.capable || s.pending.is_some())
            || self.org_recovery_held(peer_public)
            || self
                .path_trials
                .values()
                .any(|t| &t.public_key == peer_public)
            || self
                .path_trial_drains
                .values()
                .any(|(pk, _, _)| pk == peer_public)
    }

    fn sync_peer_on_demand_hold(&self, peer_public: &[u8; 32]) {
        let held = self.peer_has_external_hold(peer_public);
        if let Some(p) = self.peers.get(peer_public) {
            p.stats.on_demand.set_external_hold(held, mono_ns_now());
        }
    }

    fn sync_promoted_peer_on_demand(&self, peer_public: &[u8; 32]) {
        let held = self.peer_has_external_hold(peer_public);
        if let Some(p) = self.peers.get(peer_public) {
            p.stats.on_demand.configure(
                self.on_demand.with_defer_initial_handshake(false),
                self.secret.clone(),
                held,
                mono_ns_now(),
            );
        }
    }

    /// MeshHarbor B6 — synchronize external hold state across all installed
    /// peers (called by the runtime's carrier sweep).
    pub fn tick_on_demand(&self) {
        let now_ns = mono_ns_now();
        for (pk, p) in &self.peers {
            let held = self.peer_has_external_hold(pk);
            p.stats.on_demand.set_external_hold(held, now_ns);
            if p.stats.on_demand.check_and_note_waking_timeout(now_ns) {
                p.carrier.mark_dead();
            }
        }
    }

    /// MeshHarbor B6 — whether `peer_public` is currently in
    /// [`OnDemandPhase::Dormant`](super::on_demand::OnDemandPhase::Dormant).
    pub fn peer_is_dormant(&self, peer_public: &[u8; 32]) -> Option<bool> {
        Some(self.peers.get(peer_public)?.stats.on_demand.is_dormant())
    }

    /// MeshHarbor B6 — whether `peer_public` is currently in
    /// `Dormant` or `Waking`.
    pub fn peer_is_dormant_or_waking(&self, peer_public: &[u8; 32]) -> Option<bool> {
        Some(
            self.peers
                .get(peer_public)?
                .stats
                .on_demand
                .is_dormant_or_waking(),
        )
    }

    /// MeshHarbor B6 — consume and return whether `peer_public` entered or
    /// was in `Dormant` since the last health sweep.
    pub(crate) fn take_peer_dormant_since_last_sweep(&self, peer_public: &[u8; 32]) -> bool {
        self.peers
            .get(peer_public)
            .is_some_and(|p| p.stats.on_demand.take_dormant_since_last_sweep())
    }

    /// MeshHarbor B6 — current [`OnDemandPhase`](super::on_demand::OnDemandPhase)
    /// of `peer_public`.
    pub fn peer_on_demand_phase(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<super::on_demand::OnDemandPhase> {
        Some(self.peers.get(peer_public)?.stats.on_demand.phase())
    }

    /// MeshHarbor B6 — full wire-traffic and on-demand state snapshot for
    /// `peer_public`.
    pub fn peer_on_demand_snapshot(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<super::on_demand::PeerOnDemandSnapshot> {
        let p = self.peers.get(peer_public)?;
        let local_hold = p.stats.has_local_hold() || self.peer_has_external_hold(peer_public);
        Some(p.stats.on_demand.snapshot(local_hold))
    }

    /// Multi-org v2 — attach this device to the shared carrier plane. Must be
    /// called BEFORE any peer is installed; direct sessions then register on
    /// the plane and demux by receiver index on its shared sockets.
    pub fn set_plane(&mut self, handle: super::carrier_plane::PlaneHandle) {
        self.plane = Some(handle);
    }

    /// Multi-org v2 — the hook bundle the embedder hands to
    /// [`CarrierPlane::attach`](super::carrier_plane::CarrierPlane::attach)
    /// for this device (unknown-source inits and decrypted inbound flow
    /// through the same channels the device's own demux used).
    pub fn plane_hooks(&self) -> super::carrier_plane::EngineHooks {
        super::carrier_plane::EngineHooks {
            secret: self.secret.clone(),
            public: self.public,
            send: self.send.clone(),
            direct_events: self.direct_events_tx.clone(),
            disco_events: self.disco_events_tx.clone(),
            tun_tx: self.tun_tx.clone(),
        }
    }

    /// Session index for a new `Tunn` — plane-allocated when attached (the
    /// index keys the plane's cross-engine receiver-index demux), else the
    /// device-local counter (sessions are per-socket; no cross-device demux).
    fn alloc_index(&mut self) -> u32 {
        match &self.plane {
            Some(h) => h.alloc_index(),
            None => {
                let i = self.next_index;
                self.next_index = self.next_index.wrapping_add(1);
                i
            }
        }
    }

    /// Sync half of demux cleanup: drop a replaced/removed peer's PLANE route
    /// (index-keyed, so a replacement never aliases it). The source-keyed
    /// legacy entry is NOT touched here — a same-`dst` replacement already
    /// overwrote it in place, and removing by source would kill the new
    /// peer's route.
    fn unregister_plane_route(&self, p: &Peer) {
        if let (Some(idx), Some(h)) = (p.plane_idx, &self.plane) {
            h.unregister_route(idx);
        }
        // A3 — the device-mode twin: drop the replaced peer's roaming slot
        // (index-keyed, never aliases the replacement's). If the old session
        // ROAMED, its source-keyed entry no longer sits under the key the
        // replacement overwrote — best-effort remove it (`try_lock`: the
        // rare contended miss leaves a dead-Tunn entry whose inbound
        // decap-fails harmlessly).
        if let (Some(idx), Some(demux)) = (p.direct_index, &self.direct) {
            let slot = demux
                .index_routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&idx);
            if let Some(slot) = slot
                && Some(slot.src) != p.direct_src
            {
                match demux.routes.try_lock() {
                    Ok(mut routes) => {
                        routes.remove(&slot.src);
                    }
                    Err(_) => debug!(
                        src = %slot.src,
                        "wg: roamed source entry left behind on contended replacement"
                    ),
                }
            }
        }
    }

    /// Full demux cleanup for a peer leaving entirely (no replacement):
    /// plane route by index, or the device-local source-keyed entry.
    /// (`unregister_plane_route` above already dropped the A3 roaming slot
    /// and any roamed-away source entry; the original-key remove below is a
    /// harmless miss when the session had roamed.)
    async fn unregister_direct(&self, p: &Peer) {
        self.unregister_plane_route(p);
        if p.plane_idx.is_none()
            && let (Some(src), Some(demux)) = (p.direct_src, &self.direct)
        {
            demux.routes.lock().await.remove(&src);
        }
    }

    /// P4 — the [`Ingress`] context for one peer's inbound path: its identity,
    /// the shared routing table, its counters, and this device's mode.
    fn ingress_for(
        &self,
        peer_public: [u8; 32],
        stats: Arc<PeerStats>,
        multipath: Arc<super::multipath::PeerMultipathState>,
    ) -> Ingress {
        Ingress {
            peer: peer_public,
            send: self.send.clone(),
            stats,
            mode: self.rpf,
            multipath,
            leg_id: 0,
        }
    }

    /// C2 — take THIS device.s disco-pong receiver (per-engine: N org
    /// engines share one plane, so a plane-wide sink would blind all but the
    /// first taker). `None` after the first take.
    pub(crate) fn take_disco_events(
        &mut self,
    ) -> Option<mpsc::Receiver<super::disco::DiscoInbound>> {
        self.disco_events_rx.take()
    }

    /// Phase A — take the receiver for unknown-source handshake initiations
    /// (see [`DirectInbound`]). `None` after the first take. A device whose
    /// receiver is never taken just drops events once the small channel fills
    /// (`try_send` in the demux) — harmless for tests that don't care.
    pub fn take_direct_events(&mut self) -> Option<mpsc::Receiver<DirectInbound>> {
        self.direct_events_rx.take()
    }

    /// Phase C — take the receiver for demux-routed STUN Binding responses (see
    /// [`stun_events_tx`](Self::stun_events_tx) and
    /// [`crate::transport::stun::StunInbound`]). `None` after the first take.
    /// The srflx keepalive task owns it and matches responses to its own
    /// queries by source + transaction id.
    pub fn take_stun_events(
        &mut self,
    ) -> Option<mpsc::Receiver<crate::transport::stun::StunInbound>> {
        self.stun_events_rx.take()
    }

    /// R3 — mint a FRESH stun-events channel and return its receiver. The
    /// take above is once-only, and the srflx keepalive task OWNS the taken
    /// receiver — so after a direct-plane rebuild aborts that task, the old
    /// receiver is gone with it and a respawned keepalive would have no
    /// event source. Call AFTER retiring the old demux slots and BEFORE
    /// registering the new ones: retired loops still hold the OLD sender
    /// (their sends now go nowhere, which is exactly right for loops being
    /// torn down), and every loop registered after this clones the NEW one.
    pub fn replace_stun_events(&mut self) -> mpsc::Receiver<crate::transport::stun::StunInbound> {
        let (tx, rx) = mpsc::channel(16);
        self.stun_events_tx = tx;
        self.stun_events_rx = None;
        rx
    }

    /// Phase A — the demux source address a SHARED-direct peer is currently
    /// registered under (`None` for relay/dedicated-socket peers or unknown
    /// pubkeys). Lets the runtime tell a duplicate event for an
    /// already-current source from a genuine roam to a new one.
    pub fn direct_src_of(&self, peer_public: &[u8; 32]) -> Option<SocketAddr> {
        self.peers.get(peer_public)?.direct_src
    }

    /// Re-assert a plane-registered peer's `(engine, src)` reverse entry from
    /// an AUTHENTICATED inbound init (the ForwardInit livelock breaker): a
    /// session whose reverse entry was clobbered by a replacement's
    /// register-then-unregister, or moved by a roam the device's `direct_src`
    /// never learned about, cycles auth → Drop → ForwardInit → feed → auth
    /// forever, each pass costing a DH and terminating nowhere. Same-`src`
    /// heals the entry in place; a differing `src` commits a full roam.
    /// No-op off the plane or for unknown/relay-only peers.
    pub fn reassert_plane_src(&self, peer_public: &[u8; 32], src: SocketAddr) {
        if let (Some(h), Some(p)) = (&self.plane, self.peers.get(peer_public))
            && let Some(idx) = p.plane_idx
        {
            h.reassert_src(idx, src);
        }
    }

    pub fn reassert_probe_plane_src(&self, peer_public: &[u8; 32], src: SocketAddr) {
        if let (Some(h), Some(p)) = (&self.plane, self.probes.get(peer_public))
            && let Some(idx) = p.plane_idx
        {
            h.reassert_src(idx, src);
        }
    }

    /// Phase A — EXTRACT + AUTHENTICATE a WireGuard handshake INITIATION with
    /// no per-peer state, returning the initiator's static public key **only if
    /// the init is cryptographically genuine**. Used by the runtime before it
    /// acts on a [`DirectInbound`] (installs / re-points a peer's carrier to the
    /// packet's source), so a forger can't hijack a peer's route.
    ///
    /// Two steps, because they prove different things:
    /// 1. `parse_handshake_anon` decrypts the *claimed* static — but a forger
    ///    who copies a victim's PUBLIC key (public data) can craft an init that
    ///    parses to that key (the encrypted-static key derives from the
    ///    initiator's own ephemeral + our public static, both attacker-known).
    ///    So the parsed key is a CLAIM, not proof.
    /// 2. A throwaway [`Tunn`] built with that claimed key decapsulates the
    ///    init: WireGuard also AEAD-seals the timestamp under a key derived from
    ///    `DH(our_static_priv, initiator_static_pub)`. Only the holder of the
    ///    claimed key's PRIVATE half computes the matching
    ///    `DH(initiator_static_priv, our_static_pub)`; a forger cannot, so the
    ///    timestamp open fails and `decapsulate` returns `Done`/`Err`. A genuine
    ///    init yields a `WriteToNetwork` handshake RESPONSE ⇒ authenticated.
    ///
    /// The probe Tunn's response is discarded; the real installed Tunn re-runs
    /// the same init and emits the response that reaches the peer (each Tunn has
    /// independent anti-replay state, so the re-run isn't rejected).
    pub fn authenticate_init(&self, init: &[u8]) -> Option<[u8; 32]> {
        authenticate_init_with(&self.secret, &self.public, init)
    }

    /// This node's public key.
    pub fn public(&self) -> PublicKey {
        self.public
    }

    /// P1 (S6) — clone the send half for the runtime's outbound pump task.
    pub fn sender(&self) -> WgSender {
        self.send.clone()
    }

    /// P1 (S6) — install/replace a peer's send triple + host route in the
    /// shared [`SendState`], under ONE write lock so the pump sees either the
    /// complete old entry or the complete new one, never a mix (the MBB
    /// promote swaps Tunn + carrier together). One of the two choke points
    /// every routing mutator must go through (with [`send_uninstall`]) — the
    /// ONLY code allowed to touch both `peers` and the mirror.
    fn send_install(
        &mut self,
        peer_public: [u8; 32],
        overlay_ip: Ipv4Addr,
        tunn: Arc<Mutex<Tunn>>,
        carrier: Arc<Carrier>,
        stats: Arc<PeerStats>,
        multipath: Arc<super::multipath::PeerMultipathState>,
    ) {
        let mut g = self.send.0.write().unwrap();
        Self::send_install_locked(
            &mut g,
            peer_public,
            overlay_ip,
            tunn,
            carrier,
            stats,
            multipath,
        );
    }
    fn send_install_locked(
        g: &mut SendState,
        peer_public: [u8; 32],
        overlay_ip: Ipv4Addr,
        tunn: Arc<Mutex<Tunn>>,
        carrier: Arc<Carrier>,
        stats: Arc<PeerStats>,
        multipath: Arc<super::multipath::PeerMultipathState>,
    ) {
        stats.mp_owned.store(true, Ordering::Release);
        if let Some(old) = g.peers.get(&peer_public)
            && !Arc::ptr_eq(&old.stats, &stats)
            && let Some(control) = old.stats.mp_control.get()
        {
            // A restored trial owner must negotiate fresh role evidence too.
            control.role_changed();
            old.multipath.clear_crypto_observations();
            old.multipath.set_leg_healthy(1, false);
        }
        if let Some(prev) = g.router.upsert(overlay_ip, peer_public) {
            // Expected once, right after the server recycled a removed device's
            // address to a new machine and we haven't reaped the old peer yet.
            // If it repeats, two live peers are claiming one overlay address.
            let short = |k: &[u8; 32]| format!("{:02x}{:02x}{:02x}{:02x}", k[0], k[1], k[2], k[3]);
            tracing::warn!(
                %overlay_ip,
                prev = %short(&prev),
                now = %short(&peer_public),
                "overlay: overlay IP reassigned to a different peer"
            );
        }
        g.peers.insert(
            peer_public,
            SendPeer {
                tunn,
                carrier,
                stats,
                multipath,
            },
        );
        g.sync_peer_and_co_claimants(&peer_public, &[]);
    }

    /// P1 (S6) — remove a peer's send triple + host route (+ clear the
    /// v6-exit pin if it pointed at this peer), under one write lock. The
    /// second mutation choke point (see [`send_install`]).
    ///
    /// Routes are dropped BY PUBKEY, not by the peer's address: overlay IPs are
    /// recycled between machines, so `by_ip[overlay_ip]` may already belong to
    /// the address's new owner by the time this peer is reaped.
    fn send_uninstall(&mut self, peer_public: &[u8; 32]) {
        let mut g = self.send.0.write().unwrap();
        for co_pk in g.router.ha_co_claimants(peer_public, &[]) {
            g.sync_peer_router_health(&co_pk);
        }
        g.router.remove_by_pubkey(peer_public);
        g.peers.remove(peer_public);
        // P5/S3b — if this was the global-v6 exit peer, stop routing v6 to a
        // now-dead pubkey (defensive; the reconcile re-asserts on its next
        // pass if the peer is still the valid, reachable exit).
        if g.router.v6_exit() == Some(*peer_public) {
            g.router.set_v6_exit(None);
        }
    }

    /// P1 (S6) — the send mirror must track `peers` key-for-key; a mutator
    /// that forgets its choke-point call would silently route the pump on
    /// stale state. No-op in release builds.
    fn debug_assert_send_synced(&self) {
        #[cfg(debug_assertions)]
        {
            let g = self.send.0.read().unwrap();
            debug_assert_eq!(
                g.peers.len(),
                self.peers.len(),
                "send mirror out of sync with peers (len)"
            );
            debug_assert!(
                self.peers.keys().all(|k| g.peers.contains_key(k)),
                "send mirror out of sync with peers (keys)"
            );
        }
    }

    /// Install a peer and spawn its recv + timer tasks. `initiate` ⇒
    /// proactively send a handshake initiation now (the dialing side);
    /// the other end reacts to the inbound init.
    pub fn add_peer(
        &mut self,
        peer_public: [u8; 32],
        overlay_ip: Ipv4Addr,
        carrier: Arc<Carrier>,
        initiate: bool,
    ) {
        self.cancel_org_upgrade(&peer_public);
        self.drop_org_floor_receiver(&peer_public);
        let mut carried_wake_pkts = self
            .pending_wake_queues
            .remove(&peer_public)
            .unwrap_or_default();
        let prev_waking_or_active = if let Some(old) = self.peers.get(&peer_public) {
            let was_active = matches!(
                old.stats.on_demand.phase(),
                super::on_demand::OnDemandPhase::Waking | super::on_demand::OnDemandPhase::Active
            );
            let q = old.stats.on_demand.take_wake_queue();
            if !q.is_empty() {
                carried_wake_pkts = q;
            }
            was_active || !carried_wake_pkts.is_empty()
        } else {
            !carried_wake_pkts.is_empty()
        };
        let on_demand_cfg = if prev_waking_or_active {
            self.on_demand.with_defer_initial_handshake(false)
        } else {
            self.on_demand
        };
        let incumbent_pq = self
            .peers
            .get(&peer_public)
            .and_then(|p| p.stats.pq.get().cloned());
        let peer = self.make_carrier_peer(
            peer_public,
            overlay_ip,
            carrier,
            initiate || !carried_wake_pkts.is_empty(),
            self.disco_events_tx.clone(),
            on_demand_cfg,
            carried_wake_pkts,
            incumbent_pq,
            false,
        );
        let (tunn, carrier, stats, multipath) = (
            peer.tunn.clone(),
            peer.carrier.clone(),
            peer.stats.clone(),
            peer.multipath.clone(),
        );
        if let Some(old) = self.peers.insert(peer_public, peer) {
            self.unregister_plane_route(&old);
        }
        self.send_install(peer_public, overlay_ip, tunn, carrier, stats, multipath);
        self.sync_peer_on_demand_hold(&peer_public);
        self.debug_assert_send_synced();
    }

    /// Builds a fully live but UNROUTED carrier/Tunn pair. Used both by normal
    /// installs and path-trial shadows, so crypto/timers/ingress stay identical.
    #[allow(clippy::too_many_arguments)]
    fn make_carrier_peer(
        &mut self,
        peer_public: [u8; 32],
        overlay_ip: Ipv4Addr,
        carrier: Arc<Carrier>,
        initiate: bool,
        disco_sink: mpsc::Sender<super::disco::DiscoInbound>,
        on_demand_cfg: super::on_demand::OnDemandConfig,
        carried_wake_pkts: Vec<Vec<u8>>,
        incumbent_pq: Option<Arc<super::pq_psk::PqPeerHandle>>,
        pq_candidate: bool,
    ) -> Peer {
        let index = self.alloc_index();
        let initial_psk = match (&incumbent_pq, pq_candidate) {
            (Some(h), true) => h.provisional_tunn_psk(),
            _ => super::pq_psk::PqPeerHandle::initial_tunn_psk(&self.pq_psk),
        };

        let mut tunn_inner = Tunn::new(
            self.secret.clone(),
            PublicKey::from(peer_public),
            initial_psk,
            Some(KEEPALIVE_SECS),
            index,
            None,
        );

        let stats = Arc::new(PeerStats {
            recovery_hold: self.recovery_for(peer_public, overlay_ip),
            ..PeerStats::default()
        });
        stats
            .on_demand
            .set_peer_identity(self.secret.clone(), peer_public, index);
        let defer_init = stats.on_demand.configure(
            on_demand_cfg,
            self.secret.clone(),
            self.peer_has_external_hold(&peer_public),
            mono_ns_now(),
        );
        if !carried_wake_pkts.is_empty() {
            stats
                .on_demand
                .inherit_wake_queue(&mut tunn_inner, carried_wake_pkts, mono_ns_now());
        }
        let tunn = Arc::new(Mutex::new(tunn_inner));
        let pq_handle = if let Some(existing_pq) = incumbent_pq {
            // A candidate is attached by its caller (`attach_candidate`, under
            // the handle's lock); only a real install rebinds the primary.
            if !pq_candidate {
                existing_pq.rebind_primary(index, &tunn, &carrier, &stats);
            }
            existing_pq
        } else {
            super::pq_psk::PqPeerHandle::new(
                self.pq_psk.clone(),
                self.secret.clone(),
                self.public.to_bytes(),
                peer_public,
                index,
                Some(KEEPALIVE_SECS),
                tunn.clone(),
                carrier.clone(),
                stats.clone(),
            )
        };
        let _ = stats.pq.set(pq_handle.clone());
        let multipath = Arc::new(super::multipath::PeerMultipathState::default());

        self.initialize_multipath_control(&stats, &carrier, peer_public);

        // Multi-org v2 — register this session on the plane's receiver-index
        // demux even though it is NOT a direct install.
        //
        // Only `add_direct_peer` used to register, so a peer installed on a
        // RELAY carrier had a live session whose receiver index the plane did
        // not know. When the FAR end held a direct carrier and sent WG data
        // straight to the shared socket, `route_by_index` found nothing and
        // dropped it — silently, pre-decrypt. Carriers are negotiated per
        // side, so this asymmetry is normal, not exotic.
        //
        // Field 2026-08-12 (winhost-a, dual-org): the org whose peers sat on
        // relay was unreachable inbound from EVERY peer while the other org
        // was fine, and a restart flipped which one — whichever org happened
        // to get direct on both ends won. Its carrier socket rx climbed the
        // whole time (packets arriving) while its TUN rx stayed at idle
        // (nothing decrypted), and disco kept answering at 39 ms because disco
        // is demuxed by SHAPE before WG and needs no route at all.
        //
        // `expected_src` is UNSPECIFIED: a relay session has no direct source
        // to expect, so the first authenticated direct inbound takes the A3
        // roam path, which commits only after the payload authenticates and
        // then repoints the carrier in place. Strictly additive — these
        // datagrams were dropped before. Indices are unique process-wide
        // (`index_alloc`, locked by a test), so this cannot capture another
        // engine's traffic.
        if let Some(h) = &self.plane {
            let ingress = self.ingress_for(peer_public, stats.clone(), multipath.clone());
            h.register_route(
                index,
                tunn.clone(),
                ingress,
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                Arc::downgrade(&carrier),
                false,
            );
        }

        let recv_task =
            self.spawn_carrier_recv(peer_public, &tunn, &carrier, &stats, &multipath, disco_sink);

        let timer_task = Self::spawn_carrier_timer(
            tunn.clone(),
            carrier.clone(),
            stats.clone(),
            multipath.clone(),
        );

        let peer = Peer {
            tunn: tunn.clone(),
            carrier: carrier.clone(),
            overlay_ip,
            tasks: vec![recv_task, timer_task],
            stats: stats.clone(),
            direct_src: None,
            plane_idx: self.plane.as_ref().map(|_| index),
            direct_index: self.plane.is_none().then_some(index),
            multipath,
            retained: None,
            standby_sink: None,
        };
        if !defer_init
            && self.pq_psk.mode != super::pq_psk::PqPskMode::Off
            && (initiate || pq_handle.is_primary_initiator())
        {
            let pq_init = pq_handle.clone();
            tokio::spawn(async move {
                if !pq_init.is_primary_initiator() {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                let _ = pq_init.start_initial().await;
            });
        }
        if initiate && !defer_init && !pq_handle.should_defer_initial_wg_handshake() {
            let init_stats = stats.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; WG_BUF];
                // rc.211 — same lock-then-send split as the timer tasks.
                let out = {
                    let mut t = tunn.lock().await;
                    match t.format_handshake_initiation(&mut buf, false) {
                        TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                        _ => None,
                    }
                };
                if let Some(b) = out {
                    let _ = send_wg_recorded(&carrier, &init_stats, &b).await;
                }
            });
        }
        peer
    }

    /// The per-peer receive task of a relay-style carrier: carrier →
    /// decapsulate into `tunn` → TUN, with the B8 / DERP-follow / disco / PQ
    /// control frames split off first. One body for a peer built on the
    /// carrier ([`Self::make_carrier_peer`]) and for a live session moved onto
    /// it in place ([`Self::rehome_peer_onto_relay`]), so the two cannot drift.
    fn spawn_carrier_recv(
        &self,
        peer_public: [u8; 32],
        tunn: &Arc<Mutex<Tunn>>,
        carrier: &Arc<Carrier>,
        stats: &Arc<PeerStats>,
        multipath: &Arc<super::multipath::PeerMultipathState>,
        disco_sink: mpsc::Sender<super::disco::DiscoInbound>,
    ) -> JoinHandle<()> {
        // recv task: carrier → decapsulate → tun / network echo.
        let recv_tunn = tunn.clone();
        let recv_carrier = carrier.clone();
        let recv_sender = self.sender();
        let recv_stats = stats.clone();
        let follow_shared =
            super::disco::shared_secret(&self.secret, &PublicKey::from(peer_public));
        let tun_tx = self.tun_tx.clone();
        let recv_ingress = self.ingress_for(peer_public, stats.clone(), multipath.clone());
        let disco_secret = self.secret.clone();
        let disco_public = self.public;
        let disco_replies = Arc::new(Semaphore::new(1));
        tokio::spawn(async move {
            let mut buf = vec![0u8; WG_BUF];
            loop {
                let n = match recv_carrier.recv(&mut buf).await {
                    Ok(n) => n,
                    Err(e) => {
                        debug!(%e, "wg carrier recv ended; peer recv task exiting");
                        break;
                    }
                };
                if super::multipath_control::shaped(&buf[..n]) {
                    recv_sender.receive_multipath_leg(
                        &peer_public,
                        &recv_tunn,
                        &recv_carrier,
                        recv_ingress.leg_id,
                        &buf[..n],
                    );
                    continue;
                }
                if follow::shaped(&buf[..n]) {
                    if let Some(frame) = follow::decode(
                        &buf[..n],
                        &peer_public,
                        disco_public.as_bytes(),
                        &follow_shared,
                    ) {
                        match frame.kind {
                            follow::Kind::HelloAck => {
                                *recv_stats
                                    .follow_ack
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = Some(frame);
                            }
                            follow::Kind::Proof => {
                                *recv_stats
                                    .follow_proof
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = Some(frame);
                            }
                            follow::Kind::Hello | follow::Kind::Challenge => {
                                let challenge = frame.kind == follow::Kind::Challenge;
                                let allowed = if challenge {
                                    recv_sender.same_owner(
                                        &peer_public,
                                        &recv_tunn,
                                        &recv_carrier,
                                        true,
                                    ) && recv_stats
                                        .sent_inits
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .contains(&frame.init)
                                } else {
                                    recv_stats.org_role.load(Ordering::Relaxed)
                                        && recv_sender.same_owner(
                                            &peer_public,
                                            &recv_tunn,
                                            &recv_carrier,
                                            false,
                                        )
                                };
                                let now = mono_ms_now().max(1);
                                let last = recv_stats.follow_reply_at.load(Ordering::Relaxed);
                                if allowed
                                    && (last == 0 || now.saturating_sub(last) >= 1_000)
                                    && recv_stats
                                        .follow_reply_at
                                        .compare_exchange(
                                            last,
                                            now,
                                            Ordering::Relaxed,
                                            Ordering::Relaxed,
                                        )
                                        .is_ok()
                                    && let Ok(permit) = disco_replies.clone().try_acquire_owned()
                                {
                                    let reply = follow::Frame {
                                        kind: if challenge {
                                            follow::Kind::Proof
                                        } else {
                                            follow::Kind::HelloAck
                                        },
                                        ..frame
                                    };
                                    if let Some(bytes) = follow::encode(
                                        &reply,
                                        disco_public.as_bytes(),
                                        &peer_public,
                                        &follow_shared,
                                    ) {
                                        let (sender, tunn, carrier, stats) = (
                                            recv_sender.clone(),
                                            recv_tunn.clone(),
                                            recv_carrier.clone(),
                                            recv_stats.clone(),
                                        );
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            // Recheck after queueing: a stale owner never attests DERP.
                                            if challenge {
                                                if !sender.attest_active_derp(
                                                    &peer_public,
                                                    &tunn,
                                                    &carrier,
                                                    &reply.init,
                                                ) {
                                                    return;
                                                }
                                            } else if !stats.org_role.load(Ordering::Relaxed)
                                                || !sender.same_owner(
                                                    &peer_public,
                                                    &tunn,
                                                    &carrier,
                                                    false,
                                                )
                                            {
                                                return;
                                            }
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(100),
                                                carrier.send(&bytes),
                                            )
                                            .await;
                                        });
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                // Authenticated end-to-end echo rides the SAME carrier as
                // WG, but never enters Tunn or refreshes WG liveness counters.
                // Exact expected peer matching rejects another tenant member.
                if super::disco::is_disco_shaped(&buf[..n]) {
                    match super::disco::classify(
                        &buf[..n],
                        recv_carrier.disco_endpoint(),
                        &disco_secret,
                        &disco_public,
                        |pk| pk == &peer_public,
                    ) {
                        super::disco::Verdict::Answer(pong) => {
                            if super::direct::disco_respond_enabled()
                                && let Ok(permit) = disco_replies.clone().try_acquire_owned()
                            {
                                // Never await a congested relay's reply write
                                // on the WG receive loop; one bounded reply
                                // task per peer, with no Tunn/route lock held.
                                let carrier = recv_carrier.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(100),
                                        carrier.send_disco(&pong),
                                    )
                                    .await;
                                });
                            }
                        }
                        super::disco::Verdict::Pong(pong) => {
                            let _ = disco_sink.try_send(pong);
                        }
                        super::disco::Verdict::Ignore => {}
                    }
                    continue;
                }
                if super::pq_psk::is_pq_psk_shaped(&buf[..n]) {
                    if let Some(pq) = recv_stats.pq.get() {
                        pq.handle_inbound(&buf[..n], &recv_carrier).await;
                    }
                    continue;
                }
                let packet = {
                    let mut t = recv_tunn.lock().await;
                    decap_inbound(&mut t, n, &mut buf, &recv_carrier, &recv_ingress).1
                };
                deliver_inbound(packet, &tun_tx, &recv_ingress).await;
            }
        })
    }

    fn spawn_carrier_timer(
        tunn: Arc<Mutex<Tunn>>,
        carrier: Arc<Carrier>,
        stats: Arc<PeerStats>,
        multipath: Arc<super::multipath::PeerMultipathState>,
    ) -> JoinHandle<()> {
        // timer task: drive handshake retries + keepalives.
        let timer_tunn = tunn;
        let timer_carrier = carrier;
        let timer_multipath = multipath;
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tick = tokio::time::interval(Duration::from_millis(TIMER_TICK_MS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if !stats.has_local_hold() && stats.on_demand.is_dormant() {
                    // MeshHarbor B6 — while `Dormant`, park completely on
                    // `on_demand.timer_notified()` (0 timer ticks/s and 0 KiB
                    // timer scratch buffer) until outbound traffic, inbound
                    // handshake/data, a hold, or config disables dormancy.
                    let notified = stats.on_demand.timer_notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !stats.has_local_hold() && stats.on_demand.is_dormant() {
                        buf = Vec::new();
                        notified.await;
                        tick.reset();
                        continue;
                    }
                }
                tick.tick().await;
                #[cfg(test)]
                stats.on_demand.record_timer_wakeup_for_test();
                let now_ns = mono_ns_now();
                let local_hold = stats.has_local_hold();
                if local_hold {
                    stats.on_demand.note_hold_active(now_ns);
                } else if stats.on_demand.is_dormant() {
                    continue;
                }
                if buf.len() != WG_BUF {
                    buf.resize(WG_BUF, 0);
                }
                if let Some(pq) = stats.pq.get()
                    && pq.is_primary_stats(&stats)
                {
                    pq.tick_timer().await;
                }
                if stats.pq_guard_active.load(Ordering::Acquire) {
                    continue;
                }
                // rc.211 — capture the handshake/keepalive bytes UNDER the
                // lock, then RELEASE it before the carrier send. Holding the
                // per-peer Tunn lock across `carrier.send().await` (a slow
                // relay/QUIC send under churn) stalls every other task that
                // needs the same Tunn — including the SHARED direct recv loop,
                // which then stops reading the socket and the OS drops inbound
                // UDP for ALL direct peers.
                let out = {
                    let mut t = timer_tunn.lock().await;
                    let now_ns = mono_ns_now();
                    let local_hold = stats.has_local_hold();
                    if local_hold {
                        stats.on_demand.note_hold_active(now_ns);
                    }
                    stats.on_demand.sync_tunn_if_needed_under_lock(&mut t);
                    if !local_hold && stats.on_demand.is_dormant() {
                        None
                    } else if stats.on_demand.check_and_note_waking_timeout(now_ns) {
                        timer_carrier.mark_dead();
                        None
                    } else if !local_hold
                        && stats
                            .on_demand
                            .try_enter_dormant_under_lock(local_hold, &mut t, now_ns)
                    {
                        stats.handshake.store(false, Ordering::Relaxed);
                        stats.multipath_idle_reset();
                        None
                    } else {
                        match t.update_timers(&mut buf) {
                            TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                            // boringtun gives up re-handshaking once a rekey
                            // attempt expires and reports the session over. That
                            // verdict is conclusive, and dropping it (as this arm
                            // did) left the carrier to be rediscovered the slow
                            // way, by the rx-staleness bound.
                            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                                timer_carrier.mark_dead();
                                None
                            }
                            _ => None,
                        }
                    }
                };
                if let Some(b) = out {
                    if timer_multipath.is_active() && stats.mp_control.get().is_none() {
                        let mode = timer_multipath.mode();
                        let is_redundant = mode == super::multipath::MultipathMode::Redundant;
                        let targets = timer_multipath.select_tx_targets(&timer_carrier, &b);
                        for (idx, (leg_id, leg_carrier)) in targets.iter().enumerate() {
                            let ok = send_wg_recorded(leg_carrier, &stats, &b).await.is_ok();
                            timer_multipath.record_leg_tx_outcome(
                                *leg_id,
                                b.len(),
                                ok,
                                is_redundant && idx > 0,
                            );
                            if ok && !is_redundant {
                                break;
                            }
                        }
                    } else {
                        let _ = send_wg_recorded(&timer_carrier, &stats, &b).await;
                    }
                }
            }
        })
    }

    /// Start only over the exact current non-direct incumbent. Both ends
    /// initiate: a responder-only session is insufficient promotion proof.
    pub(crate) async fn start_org_upgrade(
        &mut self,
        public: [u8; 32],
        ip: Ipv4Addr,
        carrier: Arc<Carrier>,
    ) -> bool {
        if self.org_recovery_held(&public) {
            return false;
        }
        let Some(active) = self.peers.get(&public) else {
            return false;
        };
        if active.carrier.is_direct() || active.overlay_ip != ip {
            return false;
        }
        if self
            .org_upgrades
            .get(&public)
            .is_some_and(|u| Arc::ptr_eq(&u.candidate.carrier, &carrier))
        {
            return false; // an identical completion never re-arms its handshake
        }
        let incumbent_tunn = Arc::downgrade(&active.tunn);
        let incumbent_pq = active.stats.pq.get().cloned();
        self.cancel_org_upgrade(&public);
        let mut candidate = self.make_carrier_peer(
            public,
            ip,
            carrier,
            true,
            self.disco_events_tx.clone(),
            super::on_demand::OnDemandConfig::disabled(),
            Vec::new(),
            incumbent_pq.clone(),
            true,
        );
        if let Some(pq) = &incumbent_pq {
            pq.attach_candidate(
                candidate.plane_idx.unwrap_or(0),
                &candidate.tunn,
                &candidate.carrier,
                &candidate.stats,
            )
            .await;
        }
        candidate.stats.org_role.store(true, Ordering::Relaxed);
        Self::drive_initiator_proof(&mut candidate);
        self.org_upgrades.insert(
            public,
            OrgUpgradePeer {
                candidate,
                incumbent_tunn,
            },
        );
        self.sync_peer_on_demand_hold(&public);
        true
    }

    fn recovery_for(&mut self, public: [u8; 32], ip: Ipv4Addr) -> Arc<AtomicU64> {
        self.recovery.retain(|_, (_, hold)| {
            hold.load(Ordering::Relaxed) > mono_ms_now() || Arc::strong_count(hold) > 1
        });
        let entry = self
            .recovery
            .entry(public)
            .or_insert_with(|| (ip, Arc::new(AtomicU64::new(0))));
        if entry.0 != ip {
            *entry = (ip, Arc::new(AtomicU64::new(0)));
        }
        entry.1.clone()
    }
    pub(crate) fn org_recovery_until(&self, public: &[u8; 32]) -> Option<Instant> {
        let at = self.recovery.get(public)?.1.load(Ordering::Relaxed);
        (at != 0).then(|| wg_epoch() + Duration::from_millis(at))
    }
    pub(crate) fn finish_org_recovery_query(&self, public: &[u8; 32]) -> bool {
        let Some((_, hold)) = self.recovery.get(public) else {
            return true;
        };
        let at = hold.load(Ordering::Relaxed);
        if at > mono_ms_now() {
            return false;
        }
        hold.compare_exchange(at, 0, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
    pub(crate) fn org_recovery_held(&self, public: &[u8; 32]) -> bool {
        self.org_recovery_until(public)
            .is_some_and(|until| Instant::now() < until)
    }

    #[cfg(test)]
    pub(crate) fn test_follow_capable(&self, public: &[u8; 32]) -> bool {
        self.derp_follow.get(public).is_some_and(|s| s.capable)
    }
    #[cfg(test)]
    pub(crate) fn test_expire_recovery_hold(&self, public: &[u8; 32]) {
        // Clock-boundary fixture only; never creates an INIT, proof or authorization.
        if let Some((_, at)) = self.recovery.get(public) {
            at.store(mono_ms_now().saturating_sub(1).max(1), Ordering::Relaxed);
        }
    }
    pub(crate) fn set_peer_relay_role(&self, public: &[u8; 32], derp: bool, org: bool) {
        if let Some(p) = self.peers.get(public) {
            p.stats.derp_role.store(derp, Ordering::Relaxed);
            p.stats.org_role.store(org, Ordering::Relaxed);
        }
    }

    pub(crate) fn cancel_derp_follow(&mut self, public: &[u8; 32]) {
        self.derp_follow.remove(public);
        if let Some(p) = self.org_floor_receivers.get(public) {
            *p.stats
                .follow_init
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *p.stats
                .follow_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
        self.sync_peer_on_demand_hold(public);
    }

    pub(crate) fn peer_relay_addrs(
        &self,
        public: &[u8; 32],
    ) -> (Option<SocketAddr>, Option<SocketAddr>) {
        match self.peers.get(public).map(|p| p.carrier.as_ref()) {
            Some(Carrier::Relay { conn, dst, .. }) => (conn.local_addr().ok(), Some(*dst)),
            _ => (None, None),
        }
    }

    /// Cheap control-loop poll. It never changes routing for an unanswered
    /// capability exchange, challenge, late packet, or bad authentication.
    pub(crate) fn poll_derp_follow(&mut self, public: &[u8; 32]) -> bool {
        let Some(active) = self.peers.get(public) else {
            return false;
        };
        if active.stats.on_demand.is_dormant() {
            return false;
        }
        let Some(floor) = self.org_floor_receivers.get(public) else {
            return false;
        };
        let Some(state) = self.derp_follow.get_mut(public) else {
            return false;
        };
        if !active.stats.org_role.load(Ordering::Relaxed)
            || !floor.stats.derp_role.load(Ordering::Relaxed)
            || !std::sync::Weak::ptr_eq(&state.org, &Arc::downgrade(&active.tunn))
            || !std::sync::Weak::ptr_eq(&state.floor, &Arc::downgrade(&floor.tunn))
        {
            return false;
        }
        let prev_hold = !state.capable || state.pending.is_some();
        if let Some(ack) = active
            .stats
            .follow_ack
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            && state.hello.fresh()
            && state.hello.sent > 0
            && ack.kind == follow::Kind::HelloAck
            && ack.nonce == state.hello.nonce
            && ack.init == [0; 32]
        {
            state.capable = true;
        }

        let shared = super::disco::shared_secret(&self.secret, &PublicKey::from(*public));
        let send = self.send.clone();
        let self_public = self.public.to_bytes();
        let emit = |frame: follow::Frame,
                    carrier: Arc<Carrier>,
                    org: Arc<Mutex<Tunn>>,
                    org_carrier: Arc<Carrier>| {
            if let Some(bytes) = follow::encode(&frame, &self_public, public, &shared) {
                let send = send.clone();
                let public = *public;
                tokio::spawn(async move {
                    if !send.same_owner(&public, &org, &org_carrier, false) {
                        return;
                    }
                    let _ = tokio::time::timeout(Duration::from_millis(100), carrier.send(&bytes))
                        .await;
                });
            }
        };
        if !state.capable {
            if state.hello.started.elapsed() >= Duration::from_secs(5) {
                state.hello = FollowRound::new([0; 32]);
            }
            if state.hello.due() {
                let frame = follow::Frame {
                    kind: follow::Kind::Hello,
                    nonce: state.hello.nonce,
                    init: [0; 32],
                };
                state.hello.sent += 1;
                state.hello.last_sent = Some(Instant::now());
                emit(
                    frame,
                    active.carrier.clone(),
                    active.tunn.clone(),
                    active.carrier.clone(),
                );
            }
            // Unknown/old peer: no new packet is ever sent on DERP. Ordinary
            // carrier health remains solely responsible for fallback.
            return false;
        }
        let proof = floor
            .stats
            .follow_proof
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(proof) = proof
            && let Some(round) = state.pending.as_ref()
            && round.fresh()
            && round.sent > 0
            && proof.kind == follow::Kind::Proof
            && proof.nonce == round.nonce
            && proof.init == round.init
        {
            // Exclusive device owner; neither current Tunn can change between
            // the exact-owner check above and this atomic sender restoration.
            return self.restore_org_floor(public);
        }
        if state.pending.as_ref().is_some_and(|r| !r.fresh()) {
            state.pending = None;
        }
        if state.pending.is_none()
            && Instant::now() >= state.next_round
            && let Some((digest, at)) = floor
                .stats
                .follow_init
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            && at.elapsed() < Duration::from_secs(5)
        {
            state.pending = Some(FollowRound::new(digest));
            state.next_round = Instant::now() + Duration::from_secs(5);
        }
        if let Some(round) = state.pending.as_mut()
            && round.due()
        {
            let frame = follow::Frame {
                kind: follow::Kind::Challenge,
                nonce: round.nonce,
                init: round.init,
            };
            round.sent += 1;
            round.last_sent = Some(Instant::now());
            emit(
                frame,
                floor.carrier.clone(),
                active.tunn.clone(),
                active.carrier.clone(),
            );
        }
        let new_hold = !state.capable || state.pending.is_some();
        if new_hold != prev_hold {
            self.sync_peer_on_demand_hold(public);
        }
        false
    }

    pub(crate) fn restore_org_floor(&mut self, public: &[u8; 32]) -> bool {
        let Some(mut floor) = self.org_floor_receivers.remove(public) else {
            return false;
        };
        floor
            .stats
            .recovery_hold
            .fetch_max(mono_ms_now().saturating_add(60_000), Ordering::Relaxed);
        floor.stats.on_demand.note_hold_active(mono_ns_now());
        self.derp_follow.remove(public); // consume nonce before any new owner
        self.cancel_org_upgrade(public);
        floor.tasks.push(Self::spawn_carrier_timer(
            floor.tunn.clone(),
            floor.carrier.clone(),
            floor.stats.clone(),
            floor.multipath.clone(),
        ));
        let (ip, tunn, carrier, stats, multipath) = (
            floor.overlay_ip,
            floor.tunn.clone(),
            floor.carrier.clone(),
            floor.stats.clone(),
            floor.multipath.clone(),
        );
        if let Some(old_org) = self.peers.insert(*public, floor) {
            self.unregister_plane_route(&old_org);
        }
        self.send_install(*public, ip, tunn, carrier, stats, multipath);
        self.sync_promoted_peer_on_demand(public);
        self.debug_assert_send_synced();
        true
    }

    pub(crate) fn org_upgrade_ready(&self, public: &[u8; 32]) -> bool {
        self.org_upgrades.get(public).is_some_and(|u| {
            !u.candidate.carrier.is_dead()
                && u.candidate.stats.hs_response_at.load(Ordering::Relaxed) != 0
                && self.peers.get(public).is_some_and(|p| {
                    p.overlay_ip == u.candidate.overlay_ip
                        && p.stats.recovery_hold.load(Ordering::Relaxed) <= mono_ms_now()
                        && std::sync::Weak::ptr_eq(&u.incumbent_tunn, &Arc::downgrade(&p.tunn))
                })
        })
    }

    pub(crate) fn cancel_org_upgrade(&mut self, public: &[u8; 32]) {
        if let Some(u) = self.org_upgrades.remove(public) {
            if let Some(pq) = u.candidate.stats.pq.get() {
                pq.clear_candidate(&u.candidate.stats);
            }
            self.unregister_plane_route(&u.candidate);
        }
        self.sync_peer_on_demand_hold(public);
    }

    fn drop_org_floor_receiver(&mut self, public: &[u8; 32]) {
        self.derp_follow.remove(public);
        if let Some(p) = self.org_floor_receivers.remove(public) {
            self.unregister_plane_route(&p);
        }
        self.sync_peer_on_demand_hold(public);
    }

    pub(crate) fn promote_org_upgrade(&mut self, public: &[u8; 32]) -> bool {
        let sender = self.send.clone();
        let mut locked = sender.0.write().unwrap();
        if !self.org_upgrade_ready(public) {
            return false;
        }
        let u = self.org_upgrades.remove(public).expect("ready candidate");
        let candidate = u.candidate;
        if let Some(pq) = candidate.stats.pq.get() {
            pq.promote_candidate_to_primary(&candidate.stats);
        }
        let (ip, tunn, carrier, stats, multipath) = (
            candidate.overlay_ip,
            candidate.tunn.clone(),
            candidate.carrier.clone(),
            candidate.stats.clone(),
            candidate.multipath.clone(),
        );
        if let Some(mut old) = self.peers.insert(*public, candidate) {
            // make_carrier_peer owns [receive, timer, reorder]. Retain receive only;
            // old keepalives/retries must not imply that DERP remains active.
            old.multipath.clear_secondary_legs();
            for timer in old.tasks.drain(1..) {
                timer.abort();
            }
            self.drop_org_floor_receiver(public);
            *old.stats
                .follow_init
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *old.stats
                .follow_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            self.derp_follow.insert(
                *public,
                DerpFollowState {
                    org: Arc::downgrade(&tunn),
                    floor: Arc::downgrade(&old.tunn),
                    hello: FollowRound::new([0; 32]),
                    capable: false,
                    pending: None,
                    next_round: Instant::now(),
                },
            );
            self.org_floor_receivers.insert(*public, old);
        }
        Self::send_install_locked(&mut locked, *public, ip, tunn, carrier, stats, multipath);
        drop(locked);
        self.sync_promoted_peer_on_demand(public);
        self.debug_assert_send_synced();
        true
    }

    fn drive_initiator_proof(candidate: &mut Peer) {
        // A candidate can establish as RESPONDER after its own initial init
        // was lost (e.g. before the peer bound). Boringtun then has a session
        // and need not retry our init, but promotion deliberately still needs
        // a response to OUR initiation. Recover that proof, never replace it
        // with the weaker responder latch or authenticated stateless echo.
        // This task owns only cloneable candidate fields, NOT Peer itself;
        // Peer::drop aborts it on retire/remove/rekey, with no ownership cycle.
        let (proof_tunn, proof_carrier, proof_stats) = (
            candidate.tunn.clone(),
            candidate.carrier.clone(),
            candidate.stats.clone(),
        );
        candidate.tasks.push(tokio::spawn(async move {
            let mut sent = 0u8;
            for _ in 0..8 {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if proof_carrier.is_dead()
                    || proof_stats.hs_response_at.load(Ordering::Relaxed) != 0
                {
                    return;
                }
                if !proof_stats.handshake.load(Ordering::Relaxed) {
                    continue;
                }
                let out = {
                    let Ok(mut t) =
                        tokio::time::timeout(Duration::from_millis(100), proof_tunn.lock()).await
                    else {
                        continue;
                    };
                    if proof_stats.hs_response_at.load(Ordering::Relaxed) != 0 {
                        return;
                    }
                    let mut buf = vec![0u8; WG_BUF];
                    match t.format_handshake_initiation(&mut buf, true) {
                        TunnResult::WriteToNetwork(bytes) => Some(bytes.to_vec()),
                        _ => None,
                    }
                };
                if let Some(bytes) = out {
                    sent += 1;
                    if !proof_carrier.is_dead() {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(100),
                            send_wg_recorded(&proof_carrier, &proof_stats, &bytes),
                        )
                        .await;
                    }
                    if sent >= 3 {
                        return;
                    }
                }
            }
        }));
    }

    /// Start a bilateral-protocol candidate. No router/send entry is changed.
    /// Only one trial per peer, and never start without a live direct or relay incumbent.
    pub(crate) fn start_path_trial(
        &mut self,
        trial: ObjectId,
        public: [u8; 32],
        ip: Ipv4Addr,
        carrier: Arc<Carrier>,
    ) -> bool {
        if self.path_trials.contains_key(&trial)
            || self.path_trials.values().any(|p| p.public_key == public)
        {
            return false;
        }
        let Some(active) = self.peers.get(&public) else {
            return false;
        };
        if active.carrier.is_dead()
            || !matches!(
                &*active.carrier,
                Carrier::Direct { .. } | Carrier::Relay { .. }
            )
            || active.overlay_ip != ip
        {
            return false;
        }
        let incumbent_tunn = Arc::downgrade(&active.tunn);
        let (tx, pongs) = mpsc::channel(32);
        let mut candidate = self.make_carrier_peer(
            public,
            ip,
            carrier,
            true,
            tx,
            super::on_demand::OnDemandConfig::disabled(),
            Vec::new(),
            None,
            false,
        );
        Self::drive_initiator_proof(&mut candidate);
        self.path_trials.insert(
            trial,
            PathTrialPeer {
                public_key: public,
                candidate: Some(candidate),
                incumbent: None,
                incumbent_tunn,
                committed_tunn: None,
                pongs,
                committed: false,
                returned: false,
            },
        );
        self.sync_peer_on_demand_hold(&public);
        true
    }

    pub(crate) fn path_trial_handshake_done(&self, trial: ObjectId) -> bool {
        let Some(t) = self.path_trials.get(&trial) else {
            return false;
        };
        let peer = if t.committed {
            self.peers.get(&t.public_key).filter(|p| {
                t.committed_tunn.as_ref().is_some_and(|committed| {
                    std::sync::Weak::ptr_eq(committed, &Arc::downgrade(&p.tunn))
                })
            })
        } else {
            t.candidate.as_ref()
        };
        peer.is_some_and(|p| {
            !p.carrier.is_dead() && p.stats.hs_response_at.load(Ordering::Relaxed) != 0
        })
    }

    pub(crate) async fn send_path_trial_disco(
        &self,
        trial: ObjectId,
        bytes: &[u8],
    ) -> Option<SocketAddr> {
        let t = self.path_trials.get(&trial)?;
        let peer = if t.returned {
            t.incumbent.as_ref()?
        } else if t.committed {
            self.peers.get(&t.public_key)?
        } else {
            t.candidate.as_ref()?
        };
        let carrier = peer.carrier.clone();
        let dst = carrier.disco_endpoint();
        tokio::time::timeout(Duration::from_millis(100), carrier.send_disco(bytes))
            .await
            .ok()?
            .ok()
            .map(|_| dst)
    }

    /// The standing incumbent endpoint has a separate Tunn and receive ownership;
    /// active candidate relay probes must never be credited as incumbent measurements.
    pub(crate) async fn send_path_trial_direct_disco(
        &self,
        trial: ObjectId,
        bytes: &[u8],
    ) -> Option<SocketAddr> {
        let t = self.path_trials.get(&trial)?;
        let p = if !t.committed || t.returned {
            self.peers.get(&t.public_key)?
        } else {
            t.incumbent.as_ref()?
        };
        if t.committed && !t.returned && !p.carrier.is_direct() {
            return None;
        }
        let carrier = p.carrier.clone();
        let dst = carrier.disco_endpoint();
        tokio::time::timeout(Duration::from_millis(100), carrier.send_disco(bytes))
            .await
            .ok()?
            .ok()
            .map(|_| dst)
    }
    pub(crate) fn path_trial_direct_ready(&self, trial: ObjectId) -> bool {
        let Some(t) = self.path_trials.get(&trial) else {
            return false;
        };
        let direct = if !t.committed || t.returned {
            self.peers
                .get(&t.public_key)
                .filter(|p| std::sync::Weak::ptr_eq(&t.incumbent_tunn, &Arc::downgrade(&p.tunn)))
        } else {
            t.incumbent.as_ref()
        };
        direct.is_some_and(|p| {
            p.carrier.is_direct()
                && !p.carrier.is_dead()
                && p.stats.handshake.load(Ordering::Relaxed)
        })
    }
    /// Repair ONLY a retained direct shadow. The active relay/send triple and
    /// its authorization lifetime are untouched. Fresh Tunn/index/stats replace
    /// a conclusively dead or never-established session; no dead flag is reset.
    /// The caller still requires fresh paired quality and bilateral Return2PC.
    pub(crate) async fn rebuild_path_trial_direct(&mut self, trial: ObjectId) -> bool {
        if self.path_trial_direct_ready(trial) {
            return false;
        }
        let Some(t) = self.path_trials.get(&trial) else {
            return false;
        };
        if !t.committed || t.returned {
            return false;
        }
        let Some(active) = self.peers.get(&t.public_key) else {
            return false;
        };
        if active.carrier.is_direct()
            || active.carrier.is_dead()
            || !t
                .committed_tunn
                .as_ref()
                .is_some_and(|w| std::sync::Weak::ptr_eq(w, &Arc::downgrade(&active.tunn)))
        {
            return false;
        }
        let Some(old) = t.incumbent.as_ref() else {
            return false;
        };
        let Some((sock, dst)) = old.carrier.direct_parts() else {
            return false;
        };
        // Reuse the CURRENT authenticated/roamed endpoint and its existing
        // interface socket. Socket/NIC rebuild belongs to the existing direct
        // plane executor, not a second network scheduler here.
        let (sock, dst, public, ip) = (sock, dst, t.public_key, old.overlay_ip);
        let Some(fresh) = self
            .make_direct_peer(
                sock,
                public,
                ip,
                dst,
                true,
                false,
                super::on_demand::OnDemandConfig::disabled(),
                Vec::new(),
            )
            .await
        else {
            return false;
        };
        let t = self
            .path_trials
            .get_mut(&trial)
            .expect("exclusive device owner");
        t.incumbent_tunn = Arc::downgrade(&fresh.tunn);
        let old = t
            .incumbent
            .replace(fresh)
            .expect("retained shadow checked above");
        // make_direct_peer may register the SAME source first. Exact Tunn/index
        // ownership prevents old cleanup deleting the new receiver registration.
        self.unregister_trial_owned(&old).await;
        drop(old);
        true
    }

    pub(crate) fn path_trial_direct_endpoint(&self, trial: ObjectId) -> Option<SocketAddr> {
        let t = self.path_trials.get(&trial)?;
        if t.returned || !t.committed {
            return None;
        }
        t.incumbent.as_ref()?.carrier.direct_dst()
    }

    #[cfg(feature = "path-trial-test-support")]
    pub(crate) fn fail_retained_path_trial_direct(&self, trial: ObjectId) -> bool {
        let Some(t) = self.path_trials.get(&trial) else {
            return false;
        };
        if !t.committed || t.returned {
            return false;
        }
        let Some(p) = t.incumbent.as_ref() else {
            return false;
        };
        p.carrier.mark_dead();
        true
    }

    pub(crate) fn commit_path_trial_return(&mut self, trial: ObjectId) -> bool {
        // Echo quality cannot revive a dead/never-established retained Tunn.
        // Recheck at the actual atomic sender convergence, not just Ready.
        if !self.path_trial_direct_ready(trial) {
            return false;
        }
        let Some(t) = self.path_trials.get_mut(&trial) else {
            return false;
        };
        if !t.committed {
            return false;
        }
        let Some(current) = self.peers.get(&t.public_key) else {
            return false;
        };
        if t.returned {
            return std::sync::Weak::ptr_eq(&t.incumbent_tunn, &Arc::downgrade(&current.tunn));
        }
        if !t
            .committed_tunn
            .as_ref()
            .is_some_and(|w| std::sync::Weak::ptr_eq(w, &Arc::downgrade(&current.tunn)))
        {
            return false;
        }
        let Some(direct) = t.incumbent.take() else {
            return false;
        };
        let (ip, tunn, carrier, stats, multipath) = (
            direct.overlay_ip,
            direct.tunn.clone(),
            direct.carrier.clone(),
            direct.stats.clone(),
            direct.multipath.clone(),
        );
        t.incumbent = self.peers.insert(t.public_key, direct);
        t.returned = true;
        let public = t.public_key;
        self.send_install(public, ip, tunn, carrier, stats, multipath);
        self.sync_promoted_peer_on_demand(&public);
        self.debug_assert_send_synced();
        true
    }
    pub(crate) fn abort_path_trial_return(&mut self, trial: ObjectId) -> bool {
        let Some(t) = self.path_trials.get_mut(&trial) else {
            return false;
        };
        if !t.returned {
            return true;
        }
        let Some(current) = self.peers.get(&t.public_key) else {
            return false;
        };
        if !std::sync::Weak::ptr_eq(&t.incumbent_tunn, &Arc::downgrade(&current.tunn)) {
            return false;
        }
        let Some(relay) = t.incumbent.take() else {
            return false;
        };
        if !t
            .committed_tunn
            .as_ref()
            .is_some_and(|w| std::sync::Weak::ptr_eq(w, &Arc::downgrade(&relay.tunn)))
        {
            t.incumbent = Some(relay);
            return false;
        }
        let (ip, tunn, carrier, stats, multipath) = (
            relay.overlay_ip,
            relay.tunn.clone(),
            relay.carrier.clone(),
            relay.stats.clone(),
            relay.multipath.clone(),
        );
        t.incumbent = self.peers.insert(t.public_key, relay);
        t.returned = false;
        let public = t.public_key;
        self.send_install(public, ip, tunn, carrier, stats, multipath);
        self.sync_promoted_peer_on_demand(&public);
        self.debug_assert_send_synced();
        true
    }
    pub(crate) fn finalize_path_trial_return(&mut self, trial: ObjectId) -> bool {
        let Some(t) = self.path_trials.get(&trial) else {
            return false;
        };
        if !t.returned
            || !self.peers.get(&t.public_key).is_some_and(|p| {
                std::sync::Weak::ptr_eq(&t.incumbent_tunn, &Arc::downgrade(&p.tunn))
            })
        {
            return false;
        }
        let mut t = self.path_trials.remove(&trial).unwrap();
        let public = t.public_key;
        if let Some(relay) = t.incumbent.take() {
            self.unregister_plane_route(&relay);
        }
        self.sync_peer_on_demand_hold(&public);
        true
    }

    /// Separate sink means a candidate pong can never be mistaken for an
    /// active-path pong, even if physical/synthetic endpoint numbers coincide.
    pub(crate) fn drain_path_trial_disco(
        &mut self,
        trial: ObjectId,
    ) -> Vec<super::disco::DiscoInbound> {
        let Some(t) = self.path_trials.get_mut(&trial) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(p) = t.pongs.try_recv() {
            out.push(p);
        }
        out
    }

    /// Called ONLY after the runtime validates a fresh bilateral Commit.
    /// Exact incumbent Tunn identity prevents a late commit overwriting a
    /// recovered/rekeyed/reinstalled path; handshake alone never authorizes it.
    pub(crate) fn commit_path_trial(&mut self, trial: ObjectId) -> bool {
        if !self.path_trial_handshake_done(trial) {
            return false;
        }
        let Some(t) = self.path_trials.get_mut(&trial) else {
            return false;
        };
        if t.committed {
            return true;
        }
        let Some(current) = self.peers.get(&t.public_key) else {
            return false;
        };
        if !std::sync::Weak::ptr_eq(&t.incumbent_tunn, &Arc::downgrade(&current.tunn)) {
            return false;
        }
        let Some(candidate) = t.candidate.take() else {
            return false;
        };
        let (ip, tunn, carrier, stats, multipath) = (
            candidate.overlay_ip,
            candidate.tunn.clone(),
            candidate.carrier.clone(),
            candidate.stats.clone(),
            candidate.multipath.clone(),
        );
        t.committed_tunn = Some(Arc::downgrade(&tunn));
        t.incumbent = self.peers.insert(t.public_key, candidate);
        t.committed = true;
        let public = t.public_key;
        // DO NOT unregister/drop the incumbent. Its receive path must remain
        // valid while the other end is still prepared and sends over direct.
        self.send_install(public, ip, tunn, carrier, stats, multipath);
        self.sync_promoted_peer_on_demand(&public);
        self.debug_assert_send_synced();
        true
    }

    pub(crate) fn finalize_path_trial(&mut self, trial: ObjectId) -> bool {
        if !self.path_trials.get(&trial).is_some_and(|t| t.committed) {
            return false;
        }
        // Preserve incumbent receiver/identity until negotiated return or revoke.
        true
    }

    /// Strict authorization/identity retirement. Never rolls the old peer back.
    /// Returns true only if this trial owned and removed the active sender.
    async fn unregister_trial_owned(&self, p: &Peer) {
        if let (Some(index), Some(plane)) = (p.plane_idx, &self.plane) {
            plane.unregister_route(index);
        }
        if p.plane_idx.is_some() {
            return;
        }
        if p.direct_src.is_none() && p.direct_index.is_none() {
            return;
        }
        let Some(demux) = &self.direct else { return };
        let roam = p.direct_index.and_then(|idx| {
            demux
                .index_routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&idx)
                .map(|s| s.src)
        });
        let mut routes = demux.routes.lock().await;
        for src in [p.direct_src, roam].into_iter().flatten() {
            if routes
                .get(&src)
                .is_some_and(|(tunn, _)| Arc::ptr_eq(tunn, &p.tunn))
            {
                routes.remove(&src);
            }
        }
    }

    /// Permanently drop a committed trial's retained direct shadow without
    /// restoring it or disturbing the active committed relay carrier (e.g.,
    /// when a peer flips to `backbone_only = true`).
    pub(crate) async fn retire_path_trial_direct_shadow(&mut self, trial: ObjectId) -> bool {
        let Some(t) = self.path_trials.get_mut(&trial) else {
            return false;
        };
        if !t.committed || t.returned {
            return false;
        }
        let Some(direct) = t.incumbent.take() else {
            return false;
        };
        let pk = t.public_key;
        self.unregister_trial_owned(&direct).await;
        self.sync_peer_on_demand_hold(&pk);
        true
    }

    /// Detach a finalized `PathTrialPeer` from `self.path_trials` without
    /// disturbing the active promoted carrier in `self.peers[&public]` so a
    /// subsequent make-before-break relay upgrade trial (`R1 -> R2`) can run
    /// for the same peer. Any residual candidate/shadow owned by `trial` is
    /// unregistered and dropped.
    pub(crate) async fn promote_finalized_path_trial(&mut self, trial: ObjectId) -> bool {
        if !self
            .path_trials
            .get(&trial)
            .is_some_and(|t| t.committed && !t.returned)
        {
            return false;
        }
        let Some(mut t) = self.path_trials.remove(&trial) else {
            return false;
        };
        if let Some(p) = t.candidate.take() {
            self.unregister_trial_owned(&p).await;
        }
        if let Some(p) = t.incumbent.take() {
            self.unregister_trial_owned(&p).await;
        }
        self.sync_peer_on_demand_hold(&t.public_key);
        true
    }

    pub(crate) async fn retire_path_trial(&mut self, trial: ObjectId) -> bool {
        let Some(mut t) = self.path_trials.remove(&trial) else {
            return false;
        };
        let owned = t.committed
            && self.peers.get(&t.public_key).is_some_and(|p| {
                if t.returned {
                    std::sync::Weak::ptr_eq(&t.incumbent_tunn, &Arc::downgrade(&p.tunn))
                } else {
                    t.committed_tunn
                        .as_ref()
                        .is_some_and(|x| std::sync::Weak::ptr_eq(x, &Arc::downgrade(&p.tunn)))
                }
            });
        // Remove the send route before awaiting demux cleanup. Exact Tunn
        // ownership prevents a stale trial from touching a newer same-key peer.
        let active = if owned {
            let p = self.peers.remove(&t.public_key);
            self.send_uninstall(&t.public_key);
            p
        } else {
            None
        };
        if let Some(p) = t.candidate.take() {
            self.unregister_trial_owned(&p).await;
        }
        if let Some(p) = t.incumbent.take() {
            self.unregister_trial_owned(&p).await;
        }
        if let Some(p) = active {
            self.unregister_trial_owned(&p).await;
        }
        self.sync_peer_on_demand_hold(&t.public_key);
        owned
    }

    pub(crate) fn reap_path_trial_drains(&mut self, now: Instant) {
        self.path_trial_drains
            .retain(|_, (_, until, _)| now < *until);
    }

    async fn discard_path_trials_for(&mut self, public: &[u8; 32]) {
        let ids: Vec<_> = self
            .path_trials
            .iter()
            .filter(|(_, t)| &t.public_key == public)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(t) = self.path_trials.remove(&id) {
                if let Some(p) = t.candidate {
                    self.unregister_trial_owned(&p).await;
                }
                if let Some(p) = t.incumbent {
                    self.unregister_trial_owned(&p).await;
                }
            }
        }
        self.path_trial_drains.retain(|_, (p, _, _)| p != public);
        self.sync_peer_on_demand_hold(public);
    }

    /// rc.134 — ensure the shared direct-LAN socket + its demux loop exist.
    /// Idempotent; the first direct peer triggers it. The demux loop reads the
    /// socket forever and routes each datagram to the peer matching its source
    /// address (replacing the per-peer recv loop for direct carriers).
    pub fn ensure_direct_demux(&mut self, sock: Arc<UdpSocket>) {
        if self.plane.is_some() {
            // Multi-org v2 — the plane owns the recv loops on its shared
            // sockets; a per-device source-keyed loop double-reading them
            // would steal datagrams from every other attached engine.
            return;
        }
        let local = match sock.local_addr() {
            Ok(a) => a,
            Err(e) => {
                warn!(%e, "wg: direct socket has no local_addr; skipping demux loop");
                return;
            }
        };
        let tun_tx = self.tun_tx.clone();
        // C1 — captured BEFORE the `&mut self` demux borrow below.
        let secret_for_disco = self.secret.clone();
        let public_for_disco = self.public;
        let send_for_disco = self.send.clone();
        let demux = self.direct.get_or_insert_with(|| DirectDemux {
            routes: Arc::new(Mutex::new(HashMap::new())),
            socks: Vec::new(),
            tasks: Vec::new(),
            stats: Vec::new(),
            index_routes: Arc::new(std::sync::Mutex::new(HashMap::new())),
        });
        // One recv loop per interface socket, all feeding the shared `routes`.
        // Idempotent per interface so repeated installs don't spawn duplicates.
        if demux
            .socks
            .iter()
            .any(|s| s.local_addr().map(|a| a == local).unwrap_or(false))
        {
            return;
        }
        let stat = super::direct::SockStat::new(local.to_string());
        let task = tokio::spawn(run_direct_demux(
            sock.clone(),
            demux.routes.clone(),
            demux.index_routes.clone(),
            secret_for_disco,
            public_for_disco,
            send_for_disco,
            self.disco_events_tx.clone(),
            tun_tx,
            self.direct_events_tx.clone(),
            self.stun_events_tx.clone(),
            stat.clone(),
        ));
        demux.socks.push(sock);
        demux.tasks.push(task);
        demux.stats.push(stat);
    }

    /// Birthday spray — receive on a short-lived extra socket exactly as on a
    /// direct one: disco answered, a WG init forwarded as an inbound dial,
    /// session traffic demuxed. On the plane the loop is the caller's (the
    /// returned task); in device mode it is a demux slot, retired by
    /// [`Self::release_spray_socket`].
    pub(crate) fn adopt_spray_socket(&mut self, sock: Arc<UdpSocket>) -> Option<JoinHandle<()>> {
        match &self.plane {
            Some(p) => Some(p.adopt_ephemeral(sock)),
            None => {
                self.ensure_direct_demux(sock);
                None
            }
        }
    }

    /// Close a socket from [`Self::adopt_spray_socket`].
    pub(crate) fn release_spray_socket(&mut self, local: SocketAddr, rx: Option<JoinHandle<()>>) {
        match rx {
            Some(rx) => rx.abort(),
            None => {
                self.retire_direct_socket(local);
            }
        }
    }

    /// R2 — retire one direct socket's demux slot: abort its recv loop and
    /// drop the slot's socket Arc. Without this, a direct-plane rebuild that
    /// re-binds the SAME stable `ip:port` is silently defeated by
    /// [`ensure_direct_demux`]'s local-addr dedupe — the rebuilt socket is
    /// treated as already-demuxed while the DEAD socket keeps the slot (and
    /// the port, until every Arc holder is gone). Per-peer `routes` entries
    /// are NOT touched here: they belong to carriers, and the rebuild tears
    /// those down via `remove_peer` (which unregisters its own route) before
    /// retiring sockets. `true` when a slot was found.
    pub fn retire_direct_socket(&mut self, local: SocketAddr) -> bool {
        let Some(demux) = &mut self.direct else {
            return false;
        };
        let Some(i) = demux
            .socks
            .iter()
            .position(|s| s.local_addr().map(|a| a == local).unwrap_or(false))
        else {
            return false;
        };
        // `socks`/`tasks`/`stats` are pushed in lockstep (above), so index
        // `i` names every half of the slot.
        demux.socks.remove(i);
        demux.tasks.remove(i).abort();
        demux.stats.remove(i);
        true
    }

    /// PR-B1 — per-socket receive liveness for `NodeStatus.direct_socks`
    /// (device mode; the plane twin is `CarrierPlane::socket_stats`).
    pub fn direct_sock_stats(&self) -> Vec<crate::localapi::DirectSockStatus> {
        self.direct
            .as_ref()
            .map(|d| d.stats.iter().map(|s| s.status()).collect())
            .unwrap_or_default()
    }

    /// Phase A — process ONE datagram for an already-registered direct route
    /// (the runtime calls this right after installing/re-pointing a peer from a
    /// [`DirectInbound`] event, so the very initiation that triggered the event
    /// is answered immediately instead of waiting ~5 s for the initiator's
    /// retransmit). No-op if `src` has no route (nothing was installed).
    pub async fn feed_direct(&self, src: SocketAddr, sock: Arc<UdpSocket>, packet: &[u8]) {
        if let Some(h) = &self.plane {
            h.feed(src, sock, packet).await;
            return;
        }
        let Some(demux) = &self.direct else {
            return;
        };
        let entry = demux.routes.lock().await.get(&src).cloned();
        let Some((tunn, ingress)) = entry else {
            return;
        };
        let reply = Carrier::direct(sock, src);
        let mut buf = packet.to_vec();
        let n = buf.len();
        let packet = {
            let mut t = tunn.lock().await;
            decap_inbound(&mut t, n, &mut buf, &reply, &ingress).1
        };
        deliver_inbound(packet, &self.tun_tx, &ingress).await;
    }

    /// rc.134 — install a peer reached over the SHARED direct socket. Its
    /// inbound is handled by the device's single demux loop (routed by source
    /// address), so N direct peers share one socket without racing — unlike
    /// `add_peer`, which spawns a per-peer recv loop. `ensure_direct_demux`
    /// must have run. `initiate` ⇒ send a handshake init now (direct carriers
    /// initiate bilaterally so both firewalls open — rc.133).
    pub async fn add_direct_peer(
        &mut self,
        sock: Arc<UdpSocket>,
        peer_public: [u8; 32],
        overlay_ip: Ipv4Addr,
        dst: SocketAddr,
        initiate: bool,
    ) {
        self.cancel_org_upgrade(&peer_public);
        self.drop_org_floor_receiver(&peer_public);
        let mut carried_wake_pkts = self
            .pending_wake_queues
            .remove(&peer_public)
            .unwrap_or_default();
        let prev_waking_or_active = if let Some(old) = self.peers.get(&peer_public) {
            let was_active = matches!(
                old.stats.on_demand.phase(),
                super::on_demand::OnDemandPhase::Waking | super::on_demand::OnDemandPhase::Active
            );
            let q = old.stats.on_demand.take_wake_queue();
            if !q.is_empty() {
                carried_wake_pkts = q;
            }
            was_active || !carried_wake_pkts.is_empty()
        } else {
            !carried_wake_pkts.is_empty()
        };
        let on_demand_cfg = if prev_waking_or_active {
            self.on_demand.with_defer_initial_handshake(false)
        } else {
            self.on_demand
        };
        if let Some(peer) = self
            .make_direct_peer(
                sock,
                peer_public,
                overlay_ip,
                dst,
                initiate || !carried_wake_pkts.is_empty(),
                false,
                on_demand_cfg,
                carried_wake_pkts,
            )
            .await
        {
            let (tunn, carrier, stats, multipath) = (
                peer.tunn.clone(),
                peer.carrier.clone(),
                peer.stats.clone(),
                peer.multipath.clone(),
            );
            if let Some(old) = self.peers.insert(peer_public, peer) {
                self.unregister_plane_route(&old);
            }
            self.send_install(peer_public, overlay_ip, tunn, carrier, stats, multipath);
            self.sync_peer_on_demand_hold(&peer_public);
            self.debug_assert_send_synced();
        }
    }

    /// Build a direct-carrier [`Peer`] (fresh `Tunn` + demux registration +
    /// keepalive/retransmit timer task; a handshake init when `initiate`).
    /// Shared by [`add_direct_peer`] (installs into the routing `peers` map) and
    /// [`start_direct_probe`] (installs into the shadow `probes` map). `None` if
    /// the direct demux hasn't been set up — `ensure_direct_demux` must precede.
    #[allow(clippy::too_many_arguments)]
    async fn make_direct_peer(
        &mut self,
        sock: Arc<UdpSocket>,
        peer_public: [u8; 32],
        overlay_ip: Ipv4Addr,
        dst: SocketAddr,
        initiate: bool,
        probing: bool,
        on_demand_cfg: super::on_demand::OnDemandConfig,
        carried_wake_pkts: Vec<Vec<u8>>,
    ) -> Option<Peer> {
        if self.plane.is_none() && self.direct.is_none() {
            warn!("wg: make_direct_peer before ensure_direct_demux; ignoring");
            return None;
        }
        // Send from the interface-bound socket that shares the peer's subnet
        // (rc.143) — forces egress out the right NIC past a full-tunnel VPN.
        let carrier = Carrier::direct(sock, dst);

        let index = self.alloc_index();
        let initial_psk = super::pq_psk::PqPeerHandle::initial_tunn_psk(&self.pq_psk);
        let mut tunn_inner = Tunn::new(
            self.secret.clone(),
            PublicKey::from(peer_public),
            initial_psk,
            Some(KEEPALIVE_SECS),
            index,
            None,
        );

        let stats = Arc::new(PeerStats {
            recovery_hold: self.recovery_for(peer_public, overlay_ip),
            ..PeerStats::default()
        });
        stats
            .on_demand
            .set_peer_identity(self.secret.clone(), peer_public, index);
        let defer_init = stats.on_demand.configure(
            on_demand_cfg,
            self.secret.clone(),
            self.peer_has_external_hold(&peer_public),
            mono_ns_now(),
        );
        if !carried_wake_pkts.is_empty() {
            stats
                .on_demand
                .inherit_wake_queue(&mut tunn_inner, carried_wake_pkts, mono_ns_now());
        }
        let tunn = Arc::new(Mutex::new(tunn_inner));
        let in_committed_trial = self
            .path_trials
            .values()
            .any(|t| t.public_key == peer_public && t.committed && !t.returned);
        let incumbent_pq = if probing || !in_committed_trial {
            self.peers
                .get(&peer_public)
                .and_then(|p| p.stats.pq.get().cloned())
        } else {
            None
        };
        let (pq_handle, attached_to_incumbent) = if let Some(existing_pq) = incumbent_pq {
            if probing {
                existing_pq
                    .attach_shadow_probe(index, &tunn, &carrier, &stats, initiate && !defer_init)
                    .await;
                (existing_pq, true)
            } else {
                existing_pq.rebind_primary(index, &tunn, &carrier, &stats);
                (existing_pq, false)
            }
        } else {
            (
                super::pq_psk::PqPeerHandle::new(
                    self.pq_psk.clone(),
                    self.secret.clone(),
                    self.public.to_bytes(),
                    peer_public,
                    index,
                    Some(KEEPALIVE_SECS),
                    tunn.clone(),
                    carrier.clone(),
                    stats.clone(),
                ),
                false,
            )
        };
        let _ = stats.pq.set(pq_handle.clone());
        let multipath = Arc::new(super::multipath::PeerMultipathState::default());
        self.initialize_multipath_control(&stats, &carrier, peer_public);
        let ingress = self.ingress_for(peer_public, stats.clone(), multipath.clone());
        // Register for demux BEFORE the handshake so inbound is routed —
        // on the plane by session index (unique across every attached
        // engine), else in the device's source-keyed table. Both register
        // the carrier weakly (A3) so an authenticated roam can repoint the
        // outbound in place without a runtime round-trip.
        let (plane_idx, direct_index) = match &self.plane {
            Some(h) => {
                h.register_route(
                    index,
                    tunn.clone(),
                    ingress,
                    dst,
                    Arc::downgrade(&carrier),
                    probing,
                );
                (Some(index), None)
            }
            None => {
                let demux = self.direct.as_ref().expect("checked above");
                demux
                    .routes
                    .lock()
                    .await
                    .insert(dst, (tunn.clone(), ingress));
                demux
                    .index_routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        index,
                        IndexSlot {
                            src: dst,
                            carrier: Arc::downgrade(&carrier),
                            last_roam: None,
                        },
                    );
                (None, Some(index))
            }
        };

        // Timer task — no recv task; the shared demux loop delivers this peer's
        // inbound. Reorder flush task is spawned lazily only when multipath is
        // configured or a secondary leg is attached.
        let timer_task = Self::spawn_carrier_timer(
            tunn.clone(),
            carrier.clone(),
            stats.clone(),
            multipath.clone(),
        );

        if !attached_to_incumbent
            && !defer_init
            && self.pq_psk.mode != super::pq_psk::PqPskMode::Off
            && (initiate || pq_handle.is_primary_initiator())
        {
            let pq_init = pq_handle.clone();
            tokio::spawn(async move {
                if !pq_init.is_primary_initiator() {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                let _ = pq_init.start_initial().await;
            });
        }
        if initiate && !defer_init && !pq_handle.should_defer_initial_wg_handshake() {
            let it = tunn.clone();
            let ic = carrier.clone();
            let init_stats = stats.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; WG_BUF];
                // rc.211 — same lock-then-send split as the timer tasks.
                let out = {
                    let mut t = it.lock().await;
                    match t.format_handshake_initiation(&mut buf, false) {
                        TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                        _ => None,
                    }
                };
                if let Some(b) = out {
                    let _ = send_wg_recorded(&ic, &init_stats, &b).await;
                }
            });
        } else if initiate && !defer_init {
            // B7 — under the `Required` guard the INIT waits for the PQ PSK,
            // which rides the relay and lands 1.5–3 s later. Without the INIT
            // this side sent NOTHING toward `dst` for that long, while the
            // peer (told of us by the same netmap fan-out) was already
            // sending to our srflx. Behind a Linux NAT (MASQUERADE) the
            // peer's packet that arrives first is confirmed as an unreplied
            // local flow on exactly the tuple our later send needs, so our
            // send leaves from ANOTHER public port, the peer's NAT drops it,
            // and the peer's own retries keep that entry alive past the 30 s
            // UDP timeout — the direct path never forms (realnet rn-pq, 7/7).
            // Open the mapping NOW with one authenticated disco ping from the
            // same socket, as the classical INIT does. An unmatched pong is
            // ignored by every prober, so the ping has no other effect.
            let shared = super::disco::shared_secret(&self.secret, &PublicKey::from(peer_public));
            let punch = super::disco::build(
                super::disco::KIND_PING,
                rand::random(),
                self.public.as_bytes(),
                None,
                &shared,
            );
            let pc = carrier.clone();
            tokio::spawn(async move {
                let _ = pc.send(&punch).await;
            });
        }

        Some(Peer {
            tunn,
            carrier,
            overlay_ip,
            tasks: vec![timer_task],
            stats,
            direct_src: Some(dst),
            plane_idx,
            direct_index,
            multipath,
            retained: None,
            standby_sink: None,
        })
    }

    /// Make-before-break (rc.208) — start a shadow direct-carrier PROBE for a
    /// peer that currently has an ACTIVE carrier (typically relay). The probe
    /// gets its own `Tunn` toward `dst`, but is held in `probes` (NOT the routing
    /// `peers` map), so the peer's traffic keeps flowing over its active carrier,
    /// untouched. Promote with [`promote_direct_probe`] once
    /// [`probe_handshake_done`] latches (proof the direct path works BOTH ways),
    /// or drop it with [`drop_direct_probe`] on the tier deadline — the active
    /// carrier never stalls. Idempotent: replaces any prior probe for this peer.
    ///
    /// `initiate` ⇒ send a handshake init now (the OUTBOUND upgrade — we dial the
    /// peer). `false` ⇒ don't initiate (the INBOUND accept — the peer already
    /// sent us an init; the caller answers it via [`feed_direct`] on the probe's
    /// `dst`, which the probe registered in the demux).
    pub async fn start_direct_probe(
        &mut self,
        sock: Arc<UdpSocket>,
        peer_public: [u8; 32],
        overlay_ip: Ipv4Addr,
        dst: SocketAddr,
        initiate: bool,
    ) {
        self.drop_direct_probe(&peer_public).await;
        if let Some(peer) = self
            .make_direct_peer(
                sock,
                peer_public,
                overlay_ip,
                dst,
                initiate,
                true,
                super::on_demand::OnDemandConfig::disabled(),
                Vec::new(),
            )
            .await
        {
            // Deliberately NOT added to the router — routing stays on the active
            // (relay) peer in `peers` until this probe is promoted.
            self.probes.insert(peer_public, peer);
            self.sync_peer_on_demand_hold(&peer_public);
        }
    }

    /// Make-before-break — has the shadow probe for `peer_public` completed its
    /// WG handshake? A latched handshake means our INIT reached the peer AND its
    /// response reached us, so the direct path is proven BIDIRECTIONAL. `None`
    /// when no probe is in flight.
    pub fn probe_handshake_done(&self, peer_public: &[u8; 32]) -> Option<bool> {
        Some(
            self.probes
                .get(peer_public)?
                .stats
                .handshake
                .load(Ordering::Relaxed),
        )
    }

    /// Make-before-break — is a shadow probe in flight for `peer_public`?
    pub fn has_direct_probe(&self, peer_public: &[u8; 32]) -> bool {
        self.probes.contains_key(peer_public)
    }

    pub(crate) fn direct_probe_identity(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<(u32, SocketAddr, SocketAddr)> {
        self.probes.get(peer_public)?.direct_identity()
    }

    #[cfg(test)]
    pub(crate) fn direct_peer_identity(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<(u32, SocketAddr, SocketAddr)> {
        self.peers.get(peer_public)?.direct_identity()
    }

    #[cfg(test)]
    pub(crate) fn peer_session_index(&self, peer_public: &[u8; 32]) -> Option<u32> {
        let p = self.peers.get(peer_public)?;
        p.plane_idx.or(p.direct_index)
    }

    /// Birthday spray — adopt a spray socket and source onto the EXISTING
    /// shadow probe for `peer_public` ONLY when `packet` is a handshake
    /// initiation that decapsulates against that probe's `Tunn`, preserving
    /// its session index and anti-replay timestamp state.
    pub(crate) async fn try_adopt_direct_probe_init(
        &mut self,
        peer_public: &[u8; 32],
        sock: Arc<UdpSocket>,
        src: SocketAddr,
        packet: &[u8],
    ) -> bool {
        self.try_adopt_direct_map_init(true, peer_public, sock, src, packet)
            .await
    }

    /// Repoint an EXISTING installed peer's endpoint (`sock`, `src`) in
    /// place ONLY when `packet` is a HandshakeInit that passes boringtun's
    /// cryptographic and TAI64N anti-replay check on that peer's installed
    /// `Tunn` (whether that peer is currently on a direct or relay carrier).
    /// Prevents a replayed or forged unknown-source INIT from tearing down an
    /// established direct or relay session.
    pub(crate) async fn try_repoint_direct_peer_init(
        &mut self,
        peer_public: &[u8; 32],
        sock: Arc<UdpSocket>,
        src: SocketAddr,
        packet: &[u8],
    ) -> bool {
        self.try_adopt_direct_map_init(false, peer_public, sock, src, packet)
            .await
    }

    pub(crate) fn has_installed_peer(&self, peer_public: &[u8; 32]) -> bool {
        self.peers.contains_key(peer_public)
    }

    /// Note (e) — verify that an inbound `HandshakeInit` is strictly newer than
    /// the last `HandshakeInit` accepted by the installed peer's `Tunn`
    /// (`self.peers[peer_public]`), without mutating that `Tunn`. Used when
    /// `make_before_break` is enabled so a replayed/older `HandshakeInit` cannot
    /// create or adopt a shadow probe against a relay-carried incumbent.
    pub(crate) fn init_is_fresh_for_installed_peer(
        &self,
        peer_public: &[u8; 32],
        packet: &[u8],
    ) -> bool {
        let Some(last) = self.peers.get(peer_public).and_then(|p| {
            p.stats
                .last_init
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }) else {
            return true;
        };
        let mut probe = Tunn::new(
            self.secret.clone(),
            PublicKey::from(*peer_public),
            None,
            None,
            0,
            None,
        );
        let mut out = [0u8; 256];
        if !matches!(
            probe.decapsulate(None, &last, &mut out),
            TunnResult::WriteToNetwork(_)
        ) {
            return true;
        }
        matches!(
            probe.decapsulate(None, packet, &mut out),
            TunnResult::WriteToNetwork(_)
        )
    }

    async fn try_adopt_direct_map_init(
        &mut self,
        in_probes: bool,
        peer_public: &[u8; 32],
        sock: Arc<UdpSocket>,
        src: SocketAddr,
        packet: &[u8],
    ) -> bool {
        if !matches!(
            Tunn::parse_incoming_packet(packet),
            Ok(Packet::HandshakeInit(_))
        ) {
            return false;
        }
        let map = if in_probes { &self.probes } else { &self.peers };
        let Some((tunn, stats, multipath)) = map
            .get(peer_public)
            .filter(|p| !in_probes || p.carrier.is_direct())
            .map(|p| (p.tunn.clone(), p.stats.clone(), p.multipath.clone()))
        else {
            return false;
        };
        let ingress = self.ingress_for(*peer_public, stats, multipath);
        let reply = Carrier::direct(sock.clone(), src);
        let mut buf = packet.to_vec();
        let n = buf.len();
        let (authenticated, packet) = {
            let mut t = tunn.lock().await;
            let (ok, packet) = decap_inbound(&mut t, n, &mut buf, &reply, &ingress);
            if ok && in_probes {
                // Clear the probe handshake latch inside the Tunn critical
                // section so a follow-up packet processed immediately after
                // unlock cannot have its newly-latched handshake overwritten.
                ingress.stats.handshake.store(false, Ordering::Relaxed);
                ingress.stats.handshake_at.store(0, Ordering::Relaxed);
            }
            (ok, packet)
        };
        deliver_inbound(packet, &self.tun_tx, &ingress).await;
        if !authenticated {
            return false;
        }
        if !in_probes {
            self.cancel_org_upgrade(peer_public);
            self.drop_org_floor_receiver(peer_public);
        }
        self.ensure_direct_demux(sock.clone());
        let map = if in_probes {
            &mut self.probes
        } else {
            &mut self.peers
        };
        let Some(peer) = map.get_mut(peer_public) else {
            return false;
        };
        let mut send_mirror_update = None;
        let carrier_weak = if peer.carrier.set_direct_endpoint(sock.clone(), src) {
            Arc::downgrade(&peer.carrier)
        } else {
            if in_probes {
                return false;
            }
            // Relay -> Direct in-place promotion: preserve `peer.tunn` (and its
            // TAI64N watermark + session index), abort the per-peer relay recv
            // task + relay timer task, and spawn a direct carrier + timer task.
            let new_carrier = Carrier::direct(sock, src);
            if let Some(pq) = peer.stats.pq.get() {
                pq.set_carrier(&new_carrier);
            }
            let timer_task = Self::spawn_carrier_timer(
                peer.tunn.clone(),
                new_carrier.clone(),
                peer.stats.clone(),
                peer.multipath.clone(),
            );
            for t in peer.tasks.drain(..) {
                t.abort();
            }
            peer.stats.derp_role.store(false, Ordering::Relaxed);
            peer.stats.org_role.store(false, Ordering::Relaxed);
            peer.stats.standby.sink.store(false, Ordering::Relaxed);
            peer.tasks.push(timer_task);
            peer.carrier = new_carrier.clone();
            send_mirror_update = Some((
                peer.overlay_ip,
                peer.tunn.clone(),
                new_carrier.clone(),
                peer.stats.clone(),
                peer.multipath.clone(),
            ));
            Arc::downgrade(&new_carrier)
        };
        let old_src = peer.direct_src.replace(src);
        if !in_probes
            && old_src != Some(src)
            && let Some(control) = peer.stats.mp_control.get()
        {
            control.role_changed();
            peer.multipath.clear_crypto_observations();
            peer.multipath.set_leg_healthy(1, false);
            *peer
                .stats
                .mp_primary
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&peer.carrier);
            peer.stats.mp_primary_leg.store(0, Ordering::Release);
        }
        let plane_idx = peer.plane_idx;
        let direct_index = peer.direct_index;
        let tunn = peer.tunn.clone();
        if let Some((overlay_ip, tunn_c, carrier_c, stats_c, multipath_c)) = send_mirror_update {
            self.send_install(
                *peer_public,
                overlay_ip,
                tunn_c,
                carrier_c,
                stats_c,
                multipath_c,
            );
            self.sync_promoted_peer_on_demand(peer_public);
            self.debug_assert_send_synced();
        }
        if let (Some(idx), Some(h)) = (plane_idx, &self.plane) {
            h.reassert_route_carrier_and_src(idx, carrier_weak, src);
        } else if let Some(demux) = &self.direct {
            {
                let mut routes = demux.routes.lock().await;
                if let Some(old_src) = old_src
                    && old_src != src
                    && routes
                        .get(&old_src)
                        .is_some_and(|(t, _)| Arc::ptr_eq(t, &tunn))
                {
                    routes.remove(&old_src);
                }
                routes.insert(src, (tunn, ingress));
            }
            if let Some(idx) = direct_index {
                let mut m = demux.index_routes.lock().unwrap_or_else(|e| e.into_inner());
                m.insert(
                    idx,
                    IndexSlot {
                        src,
                        carrier: carrier_weak,
                        last_roam: Some(Instant::now()),
                    },
                );
            }
        }
        true
    }

    /// P3 PR-B — the probe's REAL latch latency: ms between `since` (the
    /// probe start the runtime recorded) and the instant `process_inbound`
    /// latched its handshake. `None` while unlatched or with no probe in
    /// flight. Read BEFORE [`promote_direct_probe`](Self::promote_direct_probe)
    /// — the promote moves the probe out of the probes map.
    pub fn probe_handshake_latency_ms(
        &self,
        peer_public: &[u8; 32],
        since: Instant,
    ) -> Option<u64> {
        let at = self
            .probes
            .get(peer_public)?
            .stats
            .handshake_at
            .load(Ordering::Relaxed);
        if at == 0 {
            return None;
        }
        let since_ms = since.saturating_duration_since(wg_epoch()).as_millis() as u64;
        Some(at.saturating_sub(since_ms))
    }

    /// Make-before-break — promote a latched probe to the ACTIVE carrier: the
    /// probe `Tunn` replaces the peer's current carrier in the routing `peers`
    /// map, and the old carrier is dropped (its `Peer::drop` aborts the recv/
    /// timer tasks). The probe's demux registration stays — it is the active
    /// carrier's inbound now. `false` if there was no probe. The caller updates
    /// its own per-peer bookkeeping and forgets the now-unused relay allocation.
    pub fn promote_direct_probe(&mut self, peer_public: &[u8; 32]) -> bool {
        if let Some(probe) = self.probes.remove(peer_public) {
            let identity = probe.direct_identity();
            let probe_idx = probe.plane_idx.or(probe.direct_index).unwrap_or(0);
            if let Some(pq) = probe.stats.pq.get() {
                pq.promote_shadow_to_primary(probe_idx, &probe.tunn, &probe.carrier, &probe.stats);
            }
            let handshake_done = probe.stats.handshake.load(Ordering::Relaxed);
            self.cancel_org_upgrade(peer_public);
            self.drop_org_floor_receiver(peer_public);
            let overlay_ip = probe.overlay_ip;
            let (tunn, carrier, stats, multipath) = (
                probe.tunn.clone(),
                probe.carrier.clone(),
                probe.stats.clone(),
                probe.multipath.clone(),
            );
            if let (Some(idx), Some(h)) = (probe.plane_idx, &self.plane) {
                h.mark_route_promoted(idx);
            }
            // Insert replaces + drops the old (relay) peer; Drop aborts its task.
            if let Some(old) = self.peers.insert(*peer_public, probe) {
                self.unregister_plane_route(&old);
            }
            // P1 (S6) — swap the pump's view atomically: the whole triple
            // replaces the old one under a single write lock.
            self.send_install(*peer_public, overlay_ip, tunn, carrier, stats, multipath);
            self.sync_promoted_peer_on_demand(peer_public);
            self.debug_assert_send_synced();
            if let Some((session_idx, actual_local, actual_dst)) = identity {
                info!(event = "direct_probe_promoted", peer_key = %hex::encode(peer_public),
                    session_idx, %actual_local, %actual_dst, handshake_done,
                    "overlay: actual direct probe carrier promoted");
            }
            true
        } else {
            false
        }
    }

    /// Make-before-break — discard the shadow probe for `peer_public` (handshake
    /// never latched within the deadline ⇒ the direct path is unreachable).
    /// Un-registers its demux entry and aborts its timer task; the ACTIVE carrier
    /// is untouched, so there is no stall. No-op if there is no probe.
    pub async fn drop_direct_probe(&mut self, peer_public: &[u8; 32]) {
        if let Some(probe) = self.probes.remove(peer_public) {
            if let Some(pq) = probe.stats.pq.get() {
                pq.clear_shadow_probe(&probe.stats);
            }
            self.unregister_direct(&probe).await;
        }
        self.sync_peer_on_demand_hold(peer_public);
    }

    #[cfg(test)]
    pub(crate) async fn peer_tunn_psk(&self, peer_public: &[u8; 32]) -> Option<Option<[u8; 32]>> {
        let p = self.peers.get(peer_public)?;
        let psk = p.tunn.lock().await.preshared_key();
        Some(psk)
    }

    #[cfg(test)]
    pub(crate) async fn probe_tunn_psk(&self, peer_public: &[u8; 32]) -> Option<Option<[u8; 32]>> {
        let p = self.probes.get(peer_public)?;
        let psk = p.tunn.lock().await.preshared_key();
        Some(psk)
    }

    /// Did an MBB upgrade probe hear ANYTHING back from the far end?
    ///
    /// Non-draining, unlike `peer_take_rx_any` (single-consumer, owned by the
    /// health sweep). This is the field that splits a probe failure into the
    /// two cases that imply DIFFERENT fixes: nothing heard ⇒ the two ends'
    /// probe windows are not aligned; something heard but no session ⇒ the
    /// handshake deadline is too tight. `did not handshake within deadline`
    /// alone cannot tell them apart, which is why a 4.7-minute convergence on
    /// a 4 ms LAN path could not be explained from the log (2026-08-13).
    pub fn probe_saw_inbound(&self, peer_public: &[u8; 32]) -> bool {
        self.probes.get(peer_public).is_some_and(|p| {
            p.stats.rx_any.load(Ordering::Relaxed) > 0
                || p.stats.rx.load(Ordering::Relaxed) > 0
                || p.stats.handshake.load(Ordering::Relaxed)
        })
    }

    /// Test-only: latch a probe's handshake-done flag without a live two-device
    /// session (mirrors [`test_latch_handshake_done`] for the shadow map).
    #[cfg(test)]
    pub fn test_latch_probe_handshake_done(&self, peer_public: &[u8; 32]) {
        if let Some(p) = self.probes.get(peer_public) {
            p.stats.handshake.store(true, Ordering::Relaxed);
            p.stats
                .handshake_at
                .store(mono_ms_now().max(1), Ordering::Relaxed);
        }
    }

    /// Test-only: number of shadow probes currently in flight.
    #[cfg(test)]
    pub fn probe_count(&self) -> usize {
        self.probes.len()
    }

    /// Which peer the crypto-router currently resolves `ip` to — so the
    /// recycled-address and Subnet-Router HA tests can assert the live routing
    /// table directly.
    #[cfg(test)]
    pub fn test_route(&self, ip: &Ipv4Addr) -> Option<[u8; 32]> {
        let g = self.send.0.read().unwrap();
        g.router.route_with_live(ip, |pk| g.live_router_health(pk))
    }

    /// B5 — update `peer_public`'s stalled flag from the carrier health sweep
    /// and reconcile the router's sticky HA subnet owners when the peer's
    /// health tier actually changes.
    ///
    /// Fast path: if `p.stats.stalled` already equals `stalled` AND the peer's
    /// recorded `Router::peer_health` already matches its live `RouterHealth`,
    /// returns immediately without acquiring the `SendState` write lock.
    pub fn set_peer_router_stalled(&mut self, peer_public: &[u8; 32], stalled: bool) {
        let Some(p) = self.peers.get(peer_public) else {
            return;
        };
        let prev_stalled = p.stats.stalled.swap(stalled, Ordering::Relaxed);
        let new_health = compute_router_health(&p.carrier, &p.stats);
        if prev_stalled == stalled {
            let g = self.send.0.read().unwrap();
            if g.router.peer_health(peer_public) == new_health {
                return;
            }
        }
        let mut g = self.send.0.write().unwrap();
        for co_pk in g.router.ha_co_claimants(peer_public, &[]) {
            g.sync_peer_router_health(&co_pk);
        }
        g.router.set_peer_health(*peer_public, new_health);
    }

    /// Service Exposure — replace the Service VIP -> gateway candidate map inside
    /// `WgDevice`'s outbound crypto-router so client packets addressed to any
    /// published Service VIP (IPv4 or derived ULA IPv6) route through B5 sticky
    /// HA failover to the active healthy gateway.
    pub fn set_service_routes(&self, mut routes: HashMap<Ipv4Addr, Vec<[u8; 32]>>) {
        let self_pk = self.public.to_bytes();
        routes.retain(|_, gws| {
            gws.retain(|pk| *pk != self_pk);
            !gws.is_empty()
        });
        self.send.0.write().unwrap().router.set_service_routes(routes);
    }

    /// Service Exposure — install explicit active Service VIPs into `LocalScope`
    /// so gateway `WgDevice` admits inbound packets addressed to local Service
    /// VIPs without setting `unconstrained`.
    pub fn set_service_vips(&self, vips: std::collections::HashSet<Ipv4Addr>) {
        self.send.0.write().unwrap().scope.set_service_vips(vips);
    }

    /// B5 — whether any peer in the crypto-router currently claims `cidr`.
    pub fn any_peer_claims_subnet(&self, cidr: &super::router::Cidr) -> bool {
        self.send.0.read().unwrap().router.any_claims_subnet(cidr)
    }

    /// B5 — the currently pinned sticky active owner for `cidr`, if any.
    pub fn active_subnet_owner(&self, cidr: &super::router::Cidr) -> Option<[u8; 32]> {
        let g = self.send.0.read().unwrap();
        g.router
            .active_subnet_owner_with_live(cidr, |pk| g.live_router_health(pk))
    }

    /// Item 3 — may `peer_public`'s session be moved onto a relay carrier in
    /// place ([`Self::rehome_peer_onto_relay`])? It holds a session that can
    /// still seal a packet, on a direct carrier or a plain relay one (DERP,
    /// raw TURN), and nothing else owns its carrier: no ORG session (that
    /// tier has its own upgrade and follow protocol), no QUIC stream, no B8
    /// leg or control, no path trial, not dormant or waking (B6), not behind
    /// the B7 guard.
    pub(crate) async fn peer_rehomable(&self, peer_public: &[u8; 32]) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        if matches!(*p.carrier, Carrier::QuicRelay { .. })
            || p.stats.org_role.load(Ordering::Relaxed)
            || self.org_upgrades.contains_key(peer_public)
            || self.org_floor_receivers.contains_key(peer_public)
            || !p.stats.handshake.load(Ordering::Relaxed)
            || p.stats.mp_control.get().is_some()
            || p.retained.is_some()
            || p.stats.on_demand.is_dormant_or_waking()
            || p.stats.pq_guard_active.load(Ordering::Acquire)
            || self
                .path_trials
                .values()
                .any(|t| &t.public_key == peer_public)
            || self
                .path_trial_drains
                .values()
                .any(|(pk, _, _)| pk == peer_public)
        {
            return false;
        }
        // The latch above is set-once; this is "a session exists right now".
        let tunn = p.tunn.clone();
        tunn.lock().await.has_current_session()
    }

    /// Item 3 — move `peer_public`'s LIVE session off the carrier it rides
    /// (direct, or another plain relay) and onto `carrier` (a relay carrier),
    /// IN PLACE: the `Tunn` and its sessions, the stats, the standby sink and
    /// every route stay, and only the transport under them changes. Nothing
    /// has to handshake before data flows again.
    ///
    /// That is the point. The fall used to be `remove_peer` + `add_peer`, and
    /// `add_peer` starts from a NEW `Tunn`: over a 620 ms relay its first
    /// handshake was a second stall of 1.0–2.7 s on every direct→relay fall,
    /// and the peer's standby copies, sealed for the session just thrown
    /// away, were dropped until it had fallen too (field 2026-11-12, lab:
    /// 40 of 40 breaks).
    ///
    /// The session ends up registered exactly as [`Self::make_carrier_peer`]
    /// registers a relay peer's: by receiver index with no expected source.
    /// So a far end that still sends this session DIRECT (it has not left its
    /// own direct carrier yet, or the path came back) is heard, and its
    /// upgrade probe's initiation still reaches the runtime as a probe. The
    /// way back to direct is unchanged: a make-before-break probe with its
    /// own `Tunn`, promoted when it latches.
    ///
    /// `initiate` ⇒ also start a fresh handshake over the new carrier — the
    /// end `add_peer` would have made the initiator. The live session carries
    /// data meanwhile; the handshake is what re-syncs a far end that did NOT
    /// keep its session (an older build replaces its peer on the same event),
    /// and it is the health sweep's proof of the relay path.
    ///
    /// The same move serves a relay-to-relay change (the DERP floor giving
    /// way to a TURN link, and the follow back when the peer stays on
    /// `/derp`): replacing the peer there reset the session twice within
    /// milliseconds whenever the two ends did not switch together.
    ///
    /// `false`, with nothing changed, unless [`Self::peer_rehomable`]. The
    /// caller then falls back to the replace path, which is always safe.
    pub(crate) async fn rehome_peer_onto_relay(
        &mut self,
        peer_public: &[u8; 32],
        carrier: Arc<Carrier>,
        initiate: bool,
    ) -> bool {
        if !matches!(*carrier, Carrier::Relay { .. })
            || carrier.is_dead()
            || !self.peer_rehomable(peer_public).await
        {
            return false;
        }
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        let (tunn, stats, multipath, overlay_ip) = (
            p.tunn.clone(),
            p.stats.clone(),
            p.multipath.clone(),
            p.overlay_ip,
        );
        let index = p.plane_idx.or(p.direct_index);
        self.cancel_org_upgrade(peer_public);
        self.drop_org_floor_receiver(peer_public);
        if let Some(p) = self.peers.get(peer_public) {
            self.unregister_direct(p).await;
        }
        if let (Some(h), Some(index)) = (&self.plane, index) {
            h.register_route(
                index,
                tunn.clone(),
                self.ingress_for(*peer_public, stats.clone(), multipath.clone()),
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                Arc::downgrade(&carrier),
                false,
            );
        }
        let on_plane = self.plane.is_some();
        let disco_sink = self.disco_events_tx.clone();
        let Some(p) = self.peers.get_mut(peer_public) else {
            return false; // unreachable: `&mut self` held since the lookup
        };
        // The old carrier's tasks (its timer, and a relay's recv). The standby
        // sink is the session's and stays: the peer may copy for a while yet.
        for t in p.tasks.drain(..) {
            t.abort();
        }
        p.carrier = carrier.clone();
        p.direct_src = None;
        p.plane_idx = index.filter(|_| on_plane);
        p.direct_index = index.filter(|_| !on_plane);
        // Our copies' path is the carrier itself now.
        stats.standby.set(None);
        if let Some(pq) = stats.pq.get() {
            pq.set_carrier(&carrier);
        }
        let recv_task = self.spawn_carrier_recv(
            *peer_public,
            &tunn,
            &carrier,
            &stats,
            &multipath,
            disco_sink,
        );
        let timer_task = Self::spawn_carrier_timer(
            tunn.clone(),
            carrier.clone(),
            stats.clone(),
            multipath.clone(),
        );
        if let Some(p) = self.peers.get_mut(peer_public) {
            p.tasks = vec![recv_task, timer_task];
        }
        // One write lock: the pump sees the old triple or the new one.
        self.send_install(*peer_public, overlay_ip, tunn, carrier, stats, multipath);
        self.sync_peer_on_demand_hold(peer_public);
        self.debug_assert_send_synced();
        if initiate {
            self.poke_handshake(peer_public);
        }
        info!(event = "session_rehomed", peer_key = %short_key(peer_public), initiate,
            "overlay: live session moved onto the relay carrier in place (no new session)");
        true
    }

    /// Remove a peer (drops its `Tunn` + aborts its tasks + clears its
    /// route). Used when the netmap drops a peer (ACL change / leave) or to
    /// re-install it with a different carrier (relay→direct upgrade, rc.134).
    /// `async` because un-registering a shared-direct peer locks the demux
    /// routing table.
    pub async fn remove_peer(&mut self, peer_public: &[u8; 32]) {
        self.cancel_org_upgrade(peer_public);
        self.drop_org_floor_receiver(peer_public);
        // Withdraw the sender before any asynchronous backup demux cleanup.
        let active = self.peers.remove(peer_public);
        if let Some(ref p) = active {
            let wake_pkts = p.stats.on_demand.take_wake_queue();
            if !wake_pkts.is_empty() {
                self.pending_wake_queues.insert(*peer_public, wake_pkts);
            }
            self.send_uninstall(peer_public);
            self.debug_assert_send_synced();
        }
        self.discard_path_trials_for(peer_public).await;
        if let Some(p) = active {
            self.unregister_direct(&p).await;
        }
    }

    /// Clear any buffered wakeup IP packets saved for `peer_public` when that
    /// peer is permanently evicted from the netmap.
    pub fn clear_pending_wake_queue(&mut self, peer_public: &[u8; 32]) {
        self.pending_wake_queues.remove(peer_public);
    }

    /// Phase 1 — set the subnet routes a peer is a router for, so packets to
    /// those CIDRs are encapsulated to it (longest-prefix after the host `/32`s).
    /// Replaces any previously-set subnets for the peer; empty clears them.
    ///
    /// Passes through [`set_subnets`](super::router::Router::set_subnets)'s
    /// duplicate-claim report — CIDRs
    /// another peer also claims. Callers must log it (never a silent drop):
    /// the router keeps both claims and tie-breaks deterministically, but a
    /// duplicate claim means one claimant's traffic is being RPF-denied.
    pub fn set_peer_subnets(
        &mut self,
        peer_public: [u8; 32],
        subnets: &[super::router::Cidr],
    ) -> Vec<(super::router::Cidr, [u8; 32])> {
        let mut g = self.send.0.write().unwrap();
        g.sync_peer_and_co_claimants(&peer_public, subnets);
        g.router.set_subnets(peer_public, subnets)
    }

    /// P5/S3b exit-node — route this node's GLOBAL IPv6 egress through `pubkey`
    /// (or `None` to clear → global v6 drops fail-closed). Set by the exit-routing
    /// reconcile once the v6 carrier exemptions are pinned.
    pub fn set_v6_exit(&mut self, pubkey: Option<[u8; 32]>) {
        self.send.0.write().unwrap().router.set_v6_exit(pubkey);
    }

    /// The current global-v6 exit peer's pubkey, if any — lets the reconcile
    /// re-assert it (idempotent) after a `remove_peer` may have cleared it.
    pub fn v6_exit(&self) -> Option<[u8; 32]> {
        self.send.0.read().unwrap().router.v6_exit()
    }

    /// The subnet routes a peer holds right now — lets the exit reconcile see
    /// that a re-install replaced the split-default it set (FR-97).
    pub fn peer_subnets(&self, peer_public: &[u8; 32]) -> Vec<super::router::Cidr> {
        self.send.0.read().unwrap().router.subnets_of(peer_public)
    }

    /// Number of installed peers.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Encapsulate + send a raw IP packet to whichever peer owns its destination.
    /// P1 (S6) — delegates to the shared [`WgSender`] so this is structurally
    /// the SAME implementation the outbound pump runs (one send path).
    pub async fn send_ip_packet(&self, packet: &[u8]) -> bool {
        self.send.send_ip_packet(packet).await
    }

    /// A burst of outbound IP packets through the shared [`WgSender`].
    pub async fn send_ip_batch(&self, packets: &[Vec<u8>]) -> usize {
        self.send.send_ip_batch(packets).await
    }

    /// Encapsulate + send `packet` to a specific peer. `false` if the
    /// peer is unknown, the handshake hasn't completed, or the carrier send
    /// failed. P1 (S6) — delegates to the shared [`WgSender`].
    pub async fn send_to_peer(&self, peer_public: &[u8; 32], packet: &[u8]) -> bool {
        self.send.send_to_peer(peer_public, packet).await
    }

    /// Whether a WG session to `peer_public` has completed a handshake.
    /// Tests poll this to know when data will flow.
    pub async fn is_connected(&self, peer_public: &[u8; 32]) -> bool {
        let Some(peer) = self.peers.get(peer_public) else {
            return false;
        };
        peer.tunn.lock().await.time_since_last_handshake().is_some()
    }

    /// rc.137 — LOCK-FREE `(tx, rx)` IP-packet counts for `peer_public`
    /// (`None` if unknown). Read by the runtime's fallback sweep WITHOUT
    /// locking the `Tunn`, so the periodic health check can't stall the packet
    /// path (the rc.136 regression). `tx` climbing while `rx` is flat ⇒ the
    /// carrier is one-way / dead ⇒ fall back to relay.
    pub fn peer_traffic(&self, peer_public: &[u8; 32]) -> Option<(u64, u64)> {
        let peer = self.peers.get(peer_public)?;
        Some((
            peer.stats.tx.load(Ordering::Relaxed),
            peer.stats.rx.load(Ordering::Relaxed),
        ))
    }

    /// rc.206 — consume and return how many authenticated inbound packets we've
    /// heard from this peer since the last call (see `PeerStats::rx_any`),
    /// resetting the counter to 0. The health sweep calls this once per peer per
    /// tick: a non-zero result means the carrier is genuinely alive — even if the
    /// only inbound was content-free keepalives — so it advances `last_rx_at`
    /// (which the rx-staleness watchdog reads). Returns 0 for an unknown peer.
    /// Single-consumer by contract: only the sweep calls it (the swap resets it).
    /// P4 — how many inbound packets from `peer_public` failed the reverse-path
    /// check since it was installed (see [`PeerStats::rx_denied`]). Monotonic,
    /// never drained: a non-zero read means this peer has sourced addresses it
    /// does not own, whether or not the mode actually dropped them. 0 for an
    /// unknown peer.
    pub fn peer_rx_denied(&self, peer_public: &[u8; 32]) -> u64 {
        self.peers
            .get(peer_public)
            .map(|p| p.stats.rx_denied.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// The peer's passive WG loss counters ([`PeerStats::note_rx_counter`]):
    /// `(counter span, packets accepted)`, both monotonic. Over an interval,
    /// `span − accepted` is what the peer sent that never authenticated here.
    /// `None` for an unknown peer.
    pub fn peer_rx_loss(&self, peer_public: &[u8; 32]) -> Option<(u64, u64)> {
        self.peers.get(peer_public).map(|p| {
            (
                p.stats.rx_ctr_span.load(Ordering::Relaxed),
                p.stats.rx_ctr_accepted.load(Ordering::Relaxed),
            )
        })
    }

    /// The subset of [`Self::peer_rx_denied`] whose reason was `Rpf(NoRoute)`:
    /// packets from a source NO installed peer owns, i.e. flows whose replies
    /// this node cannot route back — they fail silently even in `warn`. The
    /// signature of a multi-org sender whose OS picked the wrong org's
    /// overlay address (field 2026-08-09). Monotonic; 0 for an unknown peer.
    pub fn peer_rx_denied_noroute(&self, peer_public: &[u8; 32]) -> u64 {
        self.peers
            .get(peer_public)
            .map(|p| p.stats.rx_denied_noroute.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// T9-3 — inbound packets from `peer_public` that matched NO rule in
    /// `ingress_rules_preview` while the tenant's overlay ACL posture is `warn`.
    /// Monotonic; 0 for an unknown peer.
    pub fn peer_rx_would_deny(&self, peer_public: &[u8; 32]) -> u64 {
        self.peers
            .get(peer_public)
            .map(|p| p.stats.rx_would_deny.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// P4 — the device's reverse-path mode, for status/diagnostics.
    pub fn rpf_mode(&self) -> RpfMode {
        self.rpf
    }

    /// P4 — publish this node's own destination scope: its overlay address plus
    /// the subnets it advertises. Called once at overlay bring-up, from the same
    /// `advertised_routes` that `overlay::nat::enable` provisions forwarding for
    /// — so the filter and the forwarding it guards can never disagree.
    ///
    /// Before this runs the scope is [`LocalScope::default`], which is
    /// UNCONSTRAINED — the bring-up window fails open rather than blackholing
    /// every destination while the node's own address is still unknown.
    pub fn set_local_scope(&mut self, self_ip: Option<Ipv4Addr>, advertised_routes: &[String]) {
        let scope = LocalScope::new(self_ip, advertised_routes);
        tracing::info!(
            ?self_ip,
            routes = advertised_routes.len(),
            unconstrained = scope.is_unconstrained(),
            "overlay: ingress destination scope set"
        );
        self.send.0.write().unwrap().scope = scope;
    }

    /// P4 — replace the per-source ingress rule table from the current netmap.
    ///
    /// Rebuilt WHOLESALE on every netmap/delta rather than patched per install,
    /// which is what keeps it correct: the table is keyed by pubkey, and a peer
    /// whose grant was revoked must lose its entry even though no install or
    /// removal happened for it. Rebuilding is O(peers) on a control-plane
    /// event, never on the packet path.
    ///
    /// A peer whose entry carries `ingress_rules: None` (the ACL compiled
    /// nothing — pre-P4 server, or the tenant isn't enforcing) gets NO entry, so
    /// only the coarse [`LocalScope`] applies to it. `Some(vec![])` DOES get an
    /// entry, and denies everything it forwards — that distinction is the whole
    /// reason the wire field is an `Option`.
    pub fn sync_peer_ingress(
        &mut self,
        peers: &HashMap<meshharbor_id::ObjectId, meshharbor_remote_control::signaling::NetmapPeer>,
    ) {
        let mut table: HashMap<[u8; 32], Arc<CompiledRules>> = HashMap::new();
        let mut preview_table: HashMap<[u8; 32], Arc<CompiledRules>> = HashMap::new();
        let mut reply_only_peers = HashMap::new();
        let mut peer_exposure_epochs: HashMap<[u8; 32], u64> = HashMap::new();
        let mut peer_ips: HashMap<[u8; 32], Ipv4Addr> = HashMap::new();
        let mut disco_authorized: std::collections::HashSet<[u8; 32]> =
            std::collections::HashSet::new();
        for p in peers.values() {
            let Some(pk) = super::decode_public(&p.wg_public_key) else {
                continue;
            };
            if let Ok(ip) = p.overlay_ip.parse::<Ipv4Addr>() {
                peer_ips.insert(pk, ip);
            }
            if !p.backbone_only {
                disco_authorized.insert(pk);
            }
            if let Some(ep) = p.origin_exposure_epoch {
                peer_exposure_epochs.insert(pk, ep);
            }
            if p.reply_only_peer {
                reply_only_peers.insert(pk, p.allow_routed_replies);
                // Force an empty rule set (`Some(&[])`) regardless of any
                // tenant ACL posture so `note_outbound` and rule diagnostics
                // always treat this peer as strictly reply-only.
                table.insert(pk, Arc::new(CompiledRules::compile(&[])));
            } else if let Some(rules) = p.ingress_rules.as_ref() {
                table.insert(pk, Arc::new(CompiledRules::compile(rules)));
            } else if acl_warn_preview_enabled()
                && let Some(preview) = p.ingress_rules_preview.as_ref()
            {
                preview_table.insert(pk, Arc::new(CompiledRules::compile(preview)));
            }
        }
        let mut g = self.send.0.write().unwrap();
        // Invalidate existing ReplyFlows entries for any peer that just entered
        // `reply_only_peer == true` OR whose `origin_exposure_epoch` increased.
        let mut invalidated_pks: Vec<[u8; 32]> = Vec::new();
        let mut invalidated_ips: Vec<IpAddr> = Vec::new();
        for &pk in reply_only_peers.keys().chain(peer_exposure_epochs.keys()) {
            let newly_reply_only = reply_only_peers.get(&pk).is_some_and(|&routed| {
                g.reply_only_peers
                    .get(&pk)
                    .is_none_or(|&old_routed| old_routed && !routed)
            });
            let prev_epoch = g.peer_exposure_epochs.get(&pk).copied().unwrap_or(0);
            let next_epoch = peer_exposure_epochs.get(&pk).copied().unwrap_or(0);
            if (newly_reply_only || next_epoch > prev_epoch) && !invalidated_pks.contains(&pk) {
                invalidated_pks.push(pk);
                if let Some(&v4) = peer_ips.get(&pk) {
                    invalidated_ips.push(IpAddr::V4(v4));
                    invalidated_ips.push(IpAddr::V6(super::router::derive_overlay_v6(v4)));
                }
            }
        }
        if !invalidated_pks.is_empty() {
            let router = &g.router;
            g.flows.clear_matching(|remote| {
                invalidated_ips.contains(&remote)
                    || invalidated_pks
                        .iter()
                        .any(|pk| router.rpf_check(pk, remote) == RpfVerdict::Allow)
            });
            tracing::info!(
                invalidated_peers = invalidated_pks.len(),
                "overlay containment: cleared ReplyFlows for newly contained or epoch-bumped peers"
            );
        }
        // Any change, not only a count change: a narrowed or widened grant
        // keeps the count, and is exactly what an operator needs to see land.
        let changed = table
            .iter()
            .filter(|(k, v)| g.ingress_acls.get(*k) != Some(*v))
            .count()
            + g.ingress_acls
                .keys()
                .filter(|k| !table.contains_key(*k))
                .count();
        let preview_changed = preview_table
            .iter()
            .filter(|(k, v)| g.ingress_acls_preview.get(*k) != Some(*v))
            .count()
            + g.ingress_acls_preview
                .keys()
                .filter(|k| !preview_table.contains_key(*k))
                .count();
        if changed > 0 {
            tracing::info!(
                peers_with_rules = table.len(),
                changed_peers = changed,
                "overlay: per-source ingress rules updated"
            );
        }
        if preview_changed > 0 {
            tracing::info!(
                peers_with_preview = preview_table.len(),
                changed_peers = preview_changed,
                "overlay: per-source warn preview rules updated"
            );
        }
        g.ingress_acls = table;
        g.ingress_acls_preview = preview_table;
        g.reply_only_peers = reply_only_peers;
        g.peer_exposure_epochs = peer_exposure_epochs;
        g.inbound_disco_pings
            .retain(|(pk, _)| disco_authorized.contains(pk));
        g.disco_authorized = Some(disco_authorized);
    }

    /// Test-only — override the reverse-path mode. Must run BEFORE `add_peer`:
    /// each peer's [`Ingress`] copies the mode once, at install. Exists so the
    /// enforce path is provable without mutating process-wide env (which would
    /// race every other test in the binary).
    #[cfg(test)]
    pub(crate) fn set_rpf_mode(&mut self, mode: RpfMode) {
        self.rpf = mode;
    }

    /// Lock-free business activity for the fast scout. Keep the public traffic
    /// counters' successful-send meaning unchanged when a local send fails.
    /// F2 — arm (`Some(mux)`) or disarm (`None`) `peer_public`'s standby tee.
    pub(crate) fn set_standby_tee(
        &self,
        peer_public: &[u8; 32],
        mux: Option<Arc<crate::transport::derp::DerpMux>>,
    ) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        if p.stats.mp_control.get().is_some() {
            p.stats.standby.set(None);
            return false;
        }
        let armed = mux.is_some();
        // A state change tells "the copies never left" from "they left and
        // never arrived" in a field log (debug: a slow peer can toggle it).
        if p.stats.standby.armed() != armed {
            debug!(peer_key = %short_key(peer_public), armed,
                "overlay: standby copies over /derp {}",
                if armed { "started" } else { "stopped" });
        }
        p.stats.standby.set(mux.map(|m| (m, *peer_public)));
        if armed {
            p.stats.on_demand.note_hold_active(mono_ns_now());
        }
        true
    }

    /// F2 — take `peer_public`'s STANDBY copies (`rx`, from
    /// `DerpMux::standby_route`) into its WG session via [`decap_standby`]:
    /// the ingress gate of any inbound packet, no rx stat. The task is the
    /// peer's, so it ends with the peer; a rebuilt peer needs a new sink.
    ///
    /// F6 — `reciprocate`: the mux to copy BACK on when a copy beats its
    /// direct original (`StandbyTee::reciprocate`); `None` = never.
    pub(crate) fn attach_standby_sink(
        &mut self,
        peer_public: &[u8; 32],
        mut rx: mpsc::Receiver<Vec<u8>>,
        reciprocate: Option<Arc<crate::transport::derp::DerpMux>>,
    ) -> bool {
        let Some((stats, multipath)) = self
            .peers
            .get(peer_public)
            .map(|p| (p.stats.clone(), p.multipath.clone()))
        else {
            return false;
        };
        let ingress = self.ingress_for(*peer_public, stats, multipath);
        let tun_tx = self.tun_tx.clone();
        let Some(p) = self.peers.get_mut(peer_public) else {
            return false;
        };
        let tunn = p.tunn.clone();
        p.stats.standby.sink.store(true, Ordering::Relaxed);
        let pk = *peer_public;
        let sink = tokio::spawn(async move {
            // When the last copy arrived: first arrival and `on_derp` state
            // changes emit INFO (and at most one summary per 5 minutes);
            // steady-state bursts after silence emit DEBUG.
            let mut last: Option<Instant> = None;
            let mut last_info: Option<(Instant, bool)> = None;
            let mut suppressed_bursts: u64 = 0;
            while let Some(copy) = rx.recv().await {
                let now = Instant::now();
                let on_derp = ingress.stats.derp_role.load(Ordering::Relaxed);
                if last.is_none_or(|t| now.saturating_duration_since(t) >= STANDBY_SINK_LOG_GAP) {
                    let info_due = match last_info {
                        None => true,
                        Some((at, prev_on_derp)) => {
                            prev_on_derp != on_derp
                                || now.saturating_duration_since(at) >= STANDBY_SINK_INFO_LOG_GAP
                        }
                    };
                    if info_due {
                        let suppressed = suppressed_bursts;
                        suppressed_bursts = 0;
                        last_info = Some((now, on_derp));
                        info!(
                            peer_key = %short_key(&pk),
                            on_derp,
                            suppressed,
                            "overlay: the peer's /derp copies are arriving (standby sink)"
                        );
                    } else {
                        suppressed_bursts = suppressed_bursts.saturating_add(1);
                        debug!(
                            peer_key = %short_key(&pk),
                            on_derp,
                            "overlay: the peer's /derp copies are arriving (standby sink)"
                        );
                    }
                }
                last = Some(now);
                let packet = {
                    let mut t = tunn.lock().await;
                    decap_standby(&mut t, &copy, &ingress)
                };
                // F6 — a copy that decrypted is one its direct original did
                // not deliver first (that one would have made this a replay).
                // Arm our own tee BEFORE the packet reaches the stack, so the
                // answer it provokes is already copied. Not on a session that
                // rides /derp itself: its carrier is the copies' path.
                if packet.is_some()
                    && let Some(mux) = &reciprocate
                    && !ingress.stats.derp_role.load(Ordering::Relaxed)
                    && ingress.stats.mp_control.get().is_none()
                    && ingress.stats.standby.reciprocate(mux, pk)
                {
                    ingress.stats.on_demand.note_hold_active(mono_ns_now());
                    info!(peer_key = %short_key(&pk),
                        "overlay: the peer's /derp copies are ahead of its direct packets — copying back (reciprocal standby)");
                }
                if let Some(packet) = packet
                    && tun_tx.send(packet).await.is_err()
                {
                    break;
                }
                if ingress.multipath.is_active() {
                    for extra in ingress.multipath.drain_ready_packets() {
                        if tun_tx.send(extra).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        if let Some(old) = p.standby_sink.replace(sink) {
            old.abort();
        }
        true
    }

    /// F6 — is `peer_public`'s reciprocal-copy window open (its copies were
    /// arriving ahead of its direct packets moments ago)?
    pub(crate) fn peer_standby_reciprocal(&self, peer_public: &[u8; 32]) -> bool {
        self.peers
            .get(peer_public)
            .is_some_and(|p| p.stats.standby.reciprocal())
    }

    /// F6 — how long `peer_public`'s oldest unanswered business send has
    /// waited (`None` = everything sent since the last rx was answered, or
    /// nothing was sent). Lock-free; see `PeerStats::biz_unanswered_since`.
    pub(crate) fn peer_unanswered_for(&self, peer_public: &[u8; 32]) -> Option<Duration> {
        let at = self
            .peers
            .get(peer_public)?
            .stats
            .biz_unanswered_since
            .load(Ordering::Relaxed);
        (at != 0).then(|| Duration::from_millis(mono_ms_now().saturating_sub(at)))
    }

    /// F2 — is a standby sink attached for `peer_public`'s current session?
    pub(crate) fn has_standby_sink(&self, peer_public: &[u8; 32]) -> bool {
        self.peers
            .get(peer_public)
            .is_some_and(|p| p.stats.standby.sink.load(Ordering::Relaxed))
    }

    pub(crate) fn peer_business_traffic(&self, peer_public: &[u8; 32]) -> Option<(u64, u64)> {
        let p = self.peers.get(peer_public)?;
        Some((
            p.stats.tx_attempted.load(Ordering::Relaxed),
            if p.stats.mp_control.get().is_some() {
                p.stats.mp_primary_rx.load(Ordering::Relaxed)
            } else {
                p.stats.rx.load(Ordering::Relaxed)
            },
        ))
    }

    pub fn peer_take_rx_any(&self, peer_public: &[u8; 32]) -> u64 {
        match self.peers.get(peer_public) {
            Some(p) => {
                let all = p.stats.rx_any.swap(0, Ordering::Relaxed);
                if p.stats.mp_control.get().is_some() {
                    p.stats.mp_primary_rx_any.swap(0, Ordering::Relaxed)
                } else {
                    all
                }
            }
            None => 0,
        }
    }

    /// #22 — authenticated handshake INITIATIONS from this peer since the
    /// last call (single-consumer drain, same discipline as
    /// [`peer_take_rx_any`](Self::peer_take_rx_any)). The sweep accumulates
    /// these into a re-init-pressure window; see `PeerStats::reinit_seen`.
    pub fn peer_take_reinits(&self, peer_public: &[u8; 32]) -> u64 {
        match self.peers.get(peer_public) {
            Some(p) => p.stats.reinit_seen.swap(0, Ordering::Relaxed),
            None => 0,
        }
    }

    /// rc.181 — `true` if `peer_public`'s carrier has latched a hard send error
    /// (a TURNS/TCP reset or a lost QUIC-over-TURN connection); `false` for a
    /// healthy or direct carrier; `None` if the peer is unknown. Lock-free. The
    /// health sweep uses this as a FAST carrier-death signal — re-allocate on
    /// the next tick instead of waiting for the multi-sweep rx-flat heuristic.
    pub fn peer_carrier_dead(&self, peer_public: &[u8; 32]) -> Option<bool> {
        Some(self.peers.get(peer_public)?.carrier.is_dead())
    }

    /// Fixture-only observation for a dedicated relay peer's receive task.
    #[cfg(feature = "path-trial-test-support")]
    pub fn fixture_relay_receive_task_live(&self, peer_public: &[u8; 32]) -> Option<bool> {
        let peer = self.peers.get(peer_public)?;
        if peer.direct_src.is_some() {
            return None;
        }
        Some(!peer.tasks.first()?.is_finished())
    }

    /// Phase C — LOCK-FREE: has the WG handshake to `peer_public` completed (a
    /// session exists)? `None` if the peer is unknown. The health sweep reads
    /// this to time out a srflx / public-direct punch carrier that NEVER
    /// established — its `tx`/`rx` counters stay flat pre-handshake, so the
    /// rx-flat heuristic can't detect it. Latched by `process_inbound` the
    /// instant a session appears; never cleared for the carrier's life (a fresh
    /// carrier gets a fresh `PeerStats`).
    pub fn peer_handshake_done(&self, peer_public: &[u8; 32]) -> Option<bool> {
        Some(
            self.peers
                .get(peer_public)?
                .stats
                .handshake
                .load(Ordering::Relaxed),
        )
    }

    /// Stage 2 — did an INITIATOR-role handshake to `peer_public` complete
    /// at-or-after `since`? Lock-free (reads the recv-path
    /// [`PeerStats::hs_response_at`] stamp). This is the poke's answer check:
    /// only a response WE processed proves our own outbound works — see the
    /// field note on the stats field for why responder-role handshakes must
    /// not count. `false` for an unknown peer or if never stamped.
    pub fn peer_initiator_hs_answered(&self, peer_public: &[u8; 32], since: Instant) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        let at = if let Some(control) = p.stats.mp_control.get() {
            let at = p.stats.mp_primary_hs_response.load(Ordering::Relaxed);
            if control.primary_answered_since(since)
                || at != 0 && at >= since.saturating_duration_since(wg_epoch()).as_millis() as u64
            {
                return true;
            }
            if control
                .take_primary_fallback(Instant::now(), super::lifecycle::BUSINESS_POKE_RETAP_AFTER)
            {
                self.poke_handshake(peer_public);
            }
            at
        } else {
            p.stats.hs_response_at.load(Ordering::Relaxed)
        };
        at != 0 && at >= since.saturating_duration_since(wg_epoch()).as_millis() as u64
    }

    /// #279 — whether `peer_public`'s primary carrier delivered an
    /// authenticated transport datagram (data or keepalive) at-or-after
    /// `since` (the [`PeerStats::data_rx_at`] stamp). A business proof is
    /// settled by this AND [`Self::peer_initiator_hs_answered`].
    pub fn peer_data_rx_since(&self, peer_public: &[u8; 32], since: Instant) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        let at = p.stats.data_rx_at.load(Ordering::Relaxed);
        at != 0 && at >= since.saturating_duration_since(wg_epoch()).as_millis() as u64
    }

    /// #280 — how long ago we answered a handshake initiation that no
    /// authenticated transport datagram has confirmed since (`None` = no
    /// answered init, or it was confirmed).
    pub fn peer_responder_unconfirmed_age(&self, peer_public: &[u8; 32]) -> Option<Duration> {
        let p = self.peers.get(peer_public)?;
        let resp = p.stats.resp_hs_at.load(Ordering::Relaxed);
        let data = p.stats.data_rx_at.load(Ordering::Relaxed);
        (resp != 0 && data < resp)
            .then(|| Duration::from_millis(mono_ms_now().saturating_sub(resp)))
    }

    /// #280 — retire the pending confirmation of every handshake answered
    /// at-or-before `upto`: a verification round trip WE initiated after it
    /// completed, so the path it was judged on works both ways. A handshake
    /// answered later stays pending (compare-and-clear, never a blind zero).
    pub fn peer_retire_responder_unconfirmed(&self, peer_public: &[u8; 32], upto: Instant) {
        let Some(p) = self.peers.get(peer_public) else {
            return;
        };
        let upto = upto.saturating_duration_since(wg_epoch()).as_millis() as u64;
        let _ = p
            .stats
            .resp_hs_at
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |at| {
                (at != 0 && at <= upto).then_some(0)
            });
    }

    /// Stage 2 — how long since the last INITIATOR-role handshake completion
    /// for `peer_public` (`None` = never, or unknown peer). Drives the
    /// stale-proof poke trigger (`lifecycle::should_poke`).
    pub fn peer_initiator_hs_age(&self, peer_public: &[u8; 32]) -> Option<Duration> {
        if let Some(p) = self.peers.get(peer_public)
            && let Some(control) = p.stats.mp_control.get()
        {
            let at = p.stats.mp_primary_hs_response.load(Ordering::Relaxed);
            let handshake =
                (at != 0).then(|| Duration::from_millis(mono_ms_now().saturating_sub(at)));
            return match (handshake, control.primary_answer_age(Instant::now())) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        let at = self
            .peers
            .get(peer_public)?
            .stats
            .hs_response_at
            .load(Ordering::Relaxed);
        (at != 0).then(|| Duration::from_millis(mono_ms_now().saturating_sub(at)))
    }

    /// Stage 2 — force a WG rekey toward `peer_public` NOW
    /// (`format_handshake_initiation(force_resend: true)`), off this call path.
    /// The active-revalidation poke: a healthy peer MUST answer a valid
    /// initiation, so the (lock-free) [`Self::peer_initiator_hs_answered`]
    /// stamp advancing is proof the round trip works, and its silence past the
    /// tier's handshake deadline is proof it doesn't — boringtun auto-retries
    /// the in-flight initiation every ~5 s either way. `false` if the peer is
    /// unknown. Same lock-then-send split as the timer tasks (rc.211): the
    /// `Tunn` lock is never held across a carrier send, and never touched by
    /// the sweep itself (rc.137).
    pub fn poke_handshake(&self, peer_public: &[u8; 32]) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        if p.stats.on_demand.is_dormant() {
            return false;
        }
        let (tunn, carrier, stats, multipath) = (
            p.tunn.clone(),
            p.carrier.clone(),
            p.stats.clone(),
            p.multipath.clone(),
        );
        tokio::spawn(async move {
            let mut buf = vec![0u8; WG_BUF];
            let out = {
                let mut t = tunn.lock().await;
                if stats.on_demand.is_dormant() {
                    None
                } else {
                    match t.format_handshake_initiation(&mut buf, true) {
                        TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                        _ => None,
                    }
                }
            };
            if let Some(b) = out {
                if multipath.is_active() && stats.mp_control.get().is_none() {
                    let is_redundant =
                        multipath.mode() == super::multipath::MultipathMode::Redundant;
                    let targets = multipath.select_tx_targets(&carrier, &b);
                    for (idx, (leg_id, leg_carrier)) in targets.iter().enumerate() {
                        let ok = send_wg_recorded(leg_carrier, &stats, &b).await.is_ok();
                        multipath.record_leg_tx_outcome(
                            *leg_id,
                            b.len(),
                            ok,
                            is_redundant && idx > 0,
                        );
                        if ok && !is_redundant {
                            break;
                        }
                    }
                } else {
                    let _ = send_wg_recorded(&carrier, &stats, &b).await;
                }
            }
        });
        true
    }

    /// Test-only: set how long `peer_public`'s oldest business send has gone
    /// unanswered (`None` = nothing unanswered), as the data path would.
    #[cfg(test)]
    pub(crate) fn test_set_unanswered_for(&self, peer_public: &[u8; 32], ago: Option<Duration>) {
        if let Some(p) = self.peers.get(peer_public) {
            let at = ago.map_or(0, |d| {
                mono_ms_now().saturating_sub(d.as_millis() as u64).max(1)
            });
            p.stats.biz_unanswered_since.store(at, Ordering::Relaxed);
        }
    }

    /// Test-only: an identity for `peer_public`'s `Tunn` (its address), so a
    /// test can tell a session moved in place from a peer replaced.
    #[cfg(test)]
    pub(crate) fn test_tunn_id(&self, peer_public: &[u8; 32]) -> Option<usize> {
        Some(Arc::as_ptr(&self.peers.get(peer_public)?.tunn) as usize)
    }

    /// Test fixture for the carrier sweep's lock-free IP traffic inputs.
    #[cfg(test)]
    pub fn test_set_ip_traffic(&self, peer_public: &[u8; 32], tx: u64, rx: u64) {
        let p = self.peers.get(peer_public).expect("installed test peer");
        p.stats.tx.store(tx, Ordering::Relaxed);
        p.stats.tx_attempted.store(tx, Ordering::Relaxed);
        p.stats.rx.store(rx, Ordering::Relaxed);
    }

    /// Test-only: stamp `peer_public`'s initiator-handshake instant to NOW, as
    /// if a poke had just been answered (mirrors the recv-path stamp without a
    /// live two-device session).
    #[cfg(test)]
    pub fn test_stamp_initiator_hs(&self, peer_public: &[u8; 32]) {
        if let Some(p) = self.peers.get(peer_public) {
            p.stats
                .hs_response_at
                .store(mono_ms_now().max(1), Ordering::Relaxed);
        }
    }

    /// Test-only: stamp `peer_public`'s answered-initiation instant to NOW.
    #[cfg(test)]
    pub fn test_stamp_responder_hs(&self, peer_public: &[u8; 32], ago: Duration) {
        if let Some(p) = self.peers.get(peer_public) {
            p.stats.resp_hs_at.store(
                mono_ms_now().saturating_sub(ago.as_millis() as u64).max(1),
                Ordering::Relaxed,
            );
        }
    }

    /// Test-only: stamp `peer_public`'s data-path proof to NOW, as if an
    /// authenticated transport datagram had just arrived on the primary leg.
    #[cfg(test)]
    pub fn test_stamp_data_rx(&self, peer_public: &[u8; 32]) {
        if let Some(p) = self.peers.get(peer_public) {
            p.stats
                .data_rx_at
                .store(mono_ms_now().max(1), Ordering::Relaxed);
        }
    }

    /// Test-only: latch `peer_public`'s handshake-done flag true without a live
    /// two-device session. The health-sweep tests that exercise the
    /// ESTABLISHED-carrier paths (rc.206 rx-staleness) need `peer_handshake_done`
    /// to read `Some(true)`, which otherwise requires a full handshake dance over
    /// real sockets (see `peer_handshake_done_latches_on_session_establish`).
    /// This flips only the latch the sweep reads; nothing else about the peer.
    #[cfg(test)]
    pub fn test_latch_handshake_done(&self, peer_public: &[u8; 32]) {
        if let Some(p) = self.peers.get(peer_public) {
            p.stats.handshake.store(true, Ordering::Relaxed);
            p.stats
                .handshake_at
                .store(mono_ms_now().max(1), Ordering::Relaxed);
            self.send
                .0
                .write()
                .unwrap()
                .sync_peer_and_co_claimants(peer_public, &[]);
        }
    }

    /// Test-only: simulate an authenticated inbound packet (e.g. a keepalive)
    /// from `peer_public` by bumping its `rx_any` liveness counter, so the sweep
    /// tests can exercise the "heard-within-deadline → survives" path (rc.206)
    /// without driving a live session's keepalive traffic.
    #[cfg(test)]
    pub fn test_bump_rx_any(&self, peer_public: &[u8; 32]) {
        if let Some(p) = self.peers.get(peer_public) {
            p.stats.rx_any.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// #22 test hook — simulate authenticated handshake initiations from
    /// `peer_public` (the re-init-pressure input; see `peer_take_reinits`).
    pub fn test_bump_reinits(&self, peer_public: &[u8; 32], n: u64) {
        if let Some(p) = self.peers.get(peer_public) {
            p.stats.reinit_seen.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// B8 — Configure multipath mode and parameters (`Off`, `ActiveStandby`,
    /// `Redundant`, `Aggregate`) for an installed peer.
    pub fn set_peer_multipath_config(
        &self,
        peer_public: &[u8; 32],
        config: super::multipath::MultipathConfig,
    ) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        let sess_plus_one = p.stats.rx_ctr_session.load(Ordering::Relaxed);
        if sess_plus_one > 0 {
            let hi = p.stats.rx_ctr_hi.load(Ordering::Relaxed);
            p.multipath.seed_rx_counter((sess_plus_one - 1) as u32, hi);
        }
        p.multipath.set_config(config);
        if p.multipath.is_active() {
            p.multipath.ensure_reorder_flush_task(self.tun_tx.clone());
        }
        true
    }

    /// B8 — Query the current [`MultipathMode`](super::multipath::MultipathMode)
    /// of `peer_public`.
    pub fn peer_multipath_mode(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<super::multipath::MultipathMode> {
        Some(self.peers.get(peer_public)?.multipath.mode())
    }

    /// B8 — Attach or replace a secondary multipath carrier leg (`leg_id > 0`)
    /// for `peer_public`, spawning its dedicated receive loop (with out-of-tunnel
    /// disco responder + `process_inbound` on the shared `Tunn` session).
    pub fn add_multipath_leg(
        &mut self,
        peer_public: &[u8; 32],
        leg_id: u32,
        carrier: Arc<Carrier>,
        priority: u8,
        weight: u16,
    ) -> bool {
        self.add_multipath_leg_with_health(peer_public, leg_id, carrier, priority, weight, true)
    }

    fn add_multipath_leg_with_health(
        &mut self,
        peer_public: &[u8; 32],
        leg_id: u32,
        carrier: Arc<Carrier>,
        priority: u8,
        weight: u16,
        healthy: bool,
    ) -> bool {
        if leg_id == 0 || leg_id >= 64 {
            return false;
        }
        let Some(peer) = self.peers.get(peer_public) else {
            return false;
        };
        let multipath = peer.multipath.clone();
        // If `carrier` shares a bound UDP socket with `CarrierPlane`, `DirectDemux`,
        // or the peer's own primary carrier, inbound datagrams are already read and
        // demuxed by that shared socket loop (which attributes secondary-leg traffic
        // via `leg_id_for_direct_src`). Only spawn a dedicated `recv_task` when the
        // secondary leg owns a separate socket or relay allocation.
        let shared_demux_socket = Arc::ptr_eq(&peer.carrier, &carrier)
            || carrier.direct_parts().is_some_and(|(ref sock, _)| {
                self.plane.as_ref().is_some_and(|h| h.owns_socket(sock))
                    || self
                        .direct
                        .as_ref()
                        .is_some_and(|d| d.socks.iter().any(|s| Arc::ptr_eq(s, sock)))
                    || peer
                        .carrier
                        .direct_parts()
                        .is_some_and(|(ref ps, _)| Arc::ptr_eq(ps, sock))
            });

        let mut tasks = Vec::new();
        if !shared_demux_socket {
            let recv_tunn = peer.tunn.clone();
            let recv_carrier = carrier.clone();
            let recv_sender = self.sender();
            let stats = peer.stats.clone();
            let tun_tx = self.tun_tx.clone();
            let leg_ingress = self
                .ingress_for(*peer_public, stats, multipath.clone())
                .with_leg_id(leg_id);
            let disco_secret = self.secret.clone();
            let disco_public = self.public;
            let disco_sink = self.disco_events_tx.clone();
            let expected_peer = *peer_public;
            let disco_replies = Arc::new(Semaphore::new(1));

            let recv_task = tokio::spawn(async move {
                let mut buf = vec![0u8; WG_BUF];
                loop {
                    let n = match recv_carrier.recv(&mut buf).await {
                        Ok(n) => n,
                        Err(e) => {
                            debug!(%e, leg_id, "wg multipath secondary leg recv ended");
                            recv_carrier.mark_dead();
                            leg_ingress.multipath.set_leg_healthy(leg_id, false);
                            break;
                        }
                    };
                    if super::multipath_control::shaped(&buf[..n]) {
                        recv_sender.receive_multipath_leg(
                            &expected_peer,
                            &recv_tunn,
                            &recv_carrier,
                            leg_id,
                            &buf[..n],
                        );
                        continue;
                    }
                    if super::disco::is_disco_shaped(&buf[..n]) {
                        match super::disco::classify(
                            &buf[..n],
                            recv_carrier.disco_endpoint(),
                            &disco_secret,
                            &disco_public,
                            |pk| pk == &expected_peer,
                        ) {
                            super::disco::Verdict::Answer(pong) => {
                                if super::direct::disco_respond_enabled()
                                    && let Ok(permit) = disco_replies.clone().try_acquire_owned()
                                {
                                    let c = recv_carrier.clone();
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(100),
                                            c.send_disco(&pong),
                                        )
                                        .await;
                                    });
                                }
                            }
                            super::disco::Verdict::Pong(pong) => {
                                let _ = disco_sink.try_send(pong);
                            }
                            super::disco::Verdict::Ignore => {}
                        }
                        continue;
                    }
                    if super::pq_psk::is_pq_psk_shaped(&buf[..n]) {
                        if let Some(pq) = leg_ingress.stats.pq.get() {
                            pq.handle_inbound(&buf[..n], &recv_carrier).await;
                        }
                        continue;
                    }
                    if leg_ingress.stats.mp_control.get().is_some()
                        && !recv_sender.owns_multipath_carrier(
                            &expected_peer,
                            &recv_tunn,
                            &recv_carrier,
                        )
                    {
                        break;
                    }
                    let packet = {
                        let mut t = recv_tunn.lock().await;
                        decap_inbound(&mut t, n, &mut buf, &recv_carrier, &leg_ingress).1
                    };
                    deliver_inbound(packet, &tun_tx, &leg_ingress).await;
                }
            });
            tasks.push(recv_task);
        }

        let sess_plus_one = peer.stats.rx_ctr_session.load(Ordering::Relaxed);
        if sess_plus_one > 0 {
            let hi = peer.stats.rx_ctr_hi.load(Ordering::Relaxed);
            multipath.seed_rx_counter((sess_plus_one - 1) as u32, hi);
        }
        let ok = multipath
            .upsert_secondary_leg_with_health(leg_id, carrier, priority, weight, tasks, healthy);
        if ok && multipath.mode() == super::multipath::MultipathMode::Aggregate {
            multipath.ensure_reorder_flush_task(self.tun_tx.clone());
        }
        ok
    }

    /// B8 — Remove a secondary multipath leg (`leg_id > 0`) from `peer_public`.
    pub fn remove_multipath_leg(&self, peer_public: &[u8; 32], leg_id: u32) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        let removed = p.multipath.remove_secondary_leg(leg_id);
        if removed && p.multipath.is_active() {
            p.multipath.ensure_reorder_flush_task(self.tun_tx.clone());
        }
        removed
    }

    /// B8 — Remove all secondary multipath legs from `peer_public`.
    pub fn clear_multipath_legs(&self, peer_public: &[u8; 32]) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        p.multipath.clear_secondary_legs();
        if p.multipath.is_active() {
            p.multipath.ensure_reorder_flush_task(self.tun_tx.clone());
        }
        true
    }

    /// B8 — Update the administrative / path-monitor health of `leg_id` (`0` =
    /// primary carrier, `> 0` = secondary leg).
    pub fn set_multipath_leg_healthy(
        &self,
        peer_public: &[u8; 32],
        leg_id: u32,
        healthy: bool,
    ) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        let ok = p.multipath.set_leg_healthy(leg_id, healthy);
        if ok && p.multipath.is_active() {
            p.multipath.ensure_reorder_flush_task(self.tun_tx.clone());
        }
        ok
    }

    /// B8 — Update the priority and weight of `leg_id` (`0` = primary carrier,
    /// `> 0` = secondary leg).
    pub fn set_multipath_leg_policy(
        &self,
        peer_public: &[u8; 32],
        leg_id: u32,
        priority: u8,
        weight: u16,
    ) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        p.multipath.set_leg_policy(leg_id, priority, weight)
    }

    /// B8 — Record an observed RTT sample for `leg_id` (`0` = primary carrier,
    /// `> 0` = secondary leg).
    pub fn record_multipath_leg_rtt(
        &self,
        peer_public: &[u8; 32],
        leg_id: u32,
        rtt: Duration,
    ) -> bool {
        let Some(p) = self.peers.get(peer_public) else {
            return false;
        };
        p.multipath.record_leg_rtt(leg_id, rtt)
    }

    /// B8 — Snapshot the peer's multipath scheduler, deduplicator, reorder
    /// buffer, and per-leg counters.
    pub fn peer_multipath_snapshot(
        &self,
        peer_public: &[u8; 32],
    ) -> Option<super::multipath::MultipathPeerSnapshot> {
        let p = self.peers.get(peer_public)?;
        let mut snapshot = p.multipath.snapshot(&p.carrier);
        if p.stats
            .mp_control
            .get()
            .is_some_and(|c| !c.ready(Instant::now()))
            || p.stats.pq_guard_active.load(Ordering::Acquire)
        {
            for leg in snapshot.legs.iter_mut().filter(|l| l.leg_id != 0) {
                leg.healthy = false;
                leg.effective_up = false;
            }
        }
        Some(snapshot)
    }

    /// B8 — Manually flush any expired packets in `peer_public`'s reorder buffer.
    pub fn flush_peer_multipath_reorder(&self, peer_public: &[u8; 32]) -> Vec<Vec<u8>> {
        let Some(p) = self.peers.get(peer_public) else {
            return Vec::new();
        };
        p.multipath.flush_expired_reorder(Instant::now())
    }
}

pub(crate) async fn send_wg_recorded(
    carrier: &Arc<Carrier>,
    stats: &PeerStats,
    bytes: &[u8],
) -> io::Result<usize> {
    if let Some(control) = stats.mp_control.get() {
        if control.retired() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "retired multipath peer",
            ));
        }
        control.note_tx_handshake(bytes, stats.wire_leg(carrier), Instant::now());
    }
    let n = carrier.send(bytes).await?;
    if n == bytes.len() {
        stats.on_demand.record_wire_tx(&bytes[..n]);
        if let Some(digest) = follow::init_digest(bytes) {
            let mut sent = stats.sent_inits.lock().unwrap_or_else(|e| e.into_inner());
            if !sent.contains(&digest) {
                if sent.len() == 4 {
                    sent.pop_front();
                }
                sent.push_back(digest);
            }
        }
    }
    Ok(n)
}

/// Handle one inbound carrier datagram: decapsulate, echo any
/// handshake/cookie/queued bytes back over the carrier, and deliver a
/// decrypted IP packet to the TUN channel.
///
/// A3 — returns `true` iff the datagram AUTHENTICATED: non-empty and
/// decapsulated without error against this session (data, a handshake step,
/// or a keepalive — the same predicate `rx_any` liveness keys on). This is
/// the roaming gate: an endpoint is adopted only on cryptographic proof,
/// never on packet shape.
/// Deliver decrypted inbound IP packets to the TUN channel AFTER the peer's
/// `Tunn` mutex has been dropped so TUN backpressure can never block the WG
/// timer task or org-relay bind challenge handling.
pub(crate) async fn deliver_inbound(
    packet: Option<Vec<u8>>,
    tun_tx: &mpsc::Sender<Vec<u8>>,
    ingress: &Ingress,
) {
    if let Some(p) = packet {
        let _ = tun_tx.send(p).await;
    }
    if ingress.multipath.is_active() {
        for extra in ingress.multipath.drain_ready_packets() {
            let _ = tun_tx.send(extra).await;
        }
    }
}

/// Decapsulate one WireGuard datagram without delivering it (`decap_inbound` +
/// `deliver_inbound` are split so callers drop the `Tunn` lock before awaiting
/// `tun_tx.send`).
/// F2 — decapsulate one STANDBY copy into the peer's session: WG data only,
/// through the same ingress gate as [`decap_inbound`], and counted in NO rx
/// stat. A copy is not evidence that the direct carrier works, so the business
/// scout and the health sweep keep judging that carrier by what it delivers
/// itself. A replay (its direct original got here first), a handshake or a
/// cookie is dropped, and nothing is ever sent in reply.
pub(crate) fn decap_standby(t: &mut Tunn, datagram: &[u8], ingress: &Ingress) -> Option<Vec<u8>> {
    if ingress.stats.pq_guard_active.load(Ordering::Acquire) {
        return None;
    }
    if datagram.len() < 16 || datagram[..4] != [4, 0, 0, 0] {
        return None;
    }
    ingress
        .stats
        .on_demand
        .prepare_inbound_while_dormant_under_lock(t, false);
    let mut out = vec![0u8; WG_BUF];
    let (src, pkt) = match t.decapsulate(None, datagram, &mut out) {
        TunnResult::WriteToTunnelV4(pkt, src) => (IpAddr::V4(src), pkt),
        TunnResult::WriteToTunnelV6(pkt, src) => (IpAddr::V6(src), pkt),
        _ => return None,
    };
    // The packet arrived, whichever carrier delivered it: it is not loss.
    ingress.stats.note_rx_counter(datagram);
    // Item 3 — once this peer's session rides /derp itself
    // ([`WgDevice::rehome_peer_onto_relay`]), a copy came over the very
    // carrier the sweep judges, so it is evidence for it: a peer still copying
    // (it has not left its own direct carrier yet) must not read as a one-way
    // relay here. On a direct carrier it stays uncounted, as before.
    let on_derp = ingress.stats.derp_role.load(Ordering::Relaxed);
    if on_derp {
        ingress.stats.rx_any.fetch_add(1, Ordering::Relaxed);
        ingress
            .stats
            .data_rx_at
            .store(mono_ms_now().max(1), Ordering::Relaxed);
    }
    let delivered = if ingress.permits(src, pkt) {
        if on_derp {
            ingress.stats.note_business_rx();
        }
        ingress
            .stats
            .on_demand
            .on_inbound_business_packet(mono_ns_now());
        let (at, len) = (pkt.as_ptr() as usize, pkt.len());
        let span = (at - out.as_ptr() as usize, len);
        Some(into_packet(out, span))
    } else {
        None
    };
    if ingress.multipath.is_active() {
        ingress
            .multipath
            .post_decap_standby_record(datagram, delivered)
    } else {
        delivered
    }
}

pub(crate) fn decap_inbound(
    t: &mut Tunn,
    n: usize,
    buf: &mut [u8],
    carrier: &Arc<Carrier>,
    ingress: &Ingress,
) -> (bool, Option<Vec<u8>>) {
    let stats = &ingress.stats;
    if let Some(control) = stats.mp_control.get()
        && stats
            .mp_secondary
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()
            .is_some_and(|p| Arc::ptr_eq(&p, carrier))
        && !control.ready(Instant::now())
        && (n > 32 && buf[..4] == [4, 0, 0, 0]
            || n >= 4 && matches!(buf[0], 1..=3) && !control.recovery_allowed())
    {
        return (false, None);
    }
    if stats.mp_control.get().is_some()
        && stats.mp_owned.load(Ordering::Acquire)
        && !ingress
            .send
            .owns_multipath_ingress(&ingress.peer, stats, carrier)
    {
        return (false, None);
    }
    if stats.pq_guard_active.load(Ordering::Acquire) {
        return (false, None);
    }
    if ingress.multipath.is_active()
        && let super::multipath::PreDecapVerdict::AuthenticatedDuplicate { first_on_leg } =
            ingress.multipath.pre_decap_check(&buf[..n], ingress.leg_id)
    {
        if first_on_leg {
            stats.rx_any.fetch_add(1, Ordering::Relaxed);
            if let Some(control) = stats.mp_control.get()
                && control.is_current_transport(&buf[..n])
            {
                // The production dedup table now requires the complete
                // ciphertext digest from prior successful AEAD, not just tag.
                stats.note_primary_rx(&buf[..n], ingress.leg_id);
                control.note_authenticated(
                    &buf[..n],
                    stats.inbound_leg(ingress.leg_id),
                    Instant::now(),
                );
            }
        }
        // Return `authenticated = false` so a duplicate/replayed Type-4 datagram
        // can never authorize an A3 endpoint roam (`commit_roam` / `set_direct_dst`).
        return (false, None);
    }
    let mut delivered = None;
    let is_handshake_init = n >= 4 && buf[0] == 1 && buf[1..4] == [0, 0, 0];
    let is_handshake_resp = n >= 4 && buf[0] == 2 && buf[1..4] == [0, 0, 0];
    stats
        .on_demand
        .prepare_inbound_while_dormant_under_lock(t, is_handshake_init);
    if !t.has_current_session()
        && stats
            .mp_control
            .get()
            .is_some_and(|c| c.binding().is_some())
    {
        stats.multipath_session_reset();
    }
    // Decapsulate writes into a pooled scratch buffer so the borrow on
    // the result doesn't alias the inbound `buf` and non-delivered frames
    // (keepalives, handshakes, drops) perform zero heap allocations.
    let mut out = PooledWgBuf::take();
    let res = t.decapsulate(None, &buf[..n], &mut out);
    let authenticated_init = matches!(&res, TunnResult::WriteToNetwork(p)
        if p.len() == 92 && p[..4] == [2, 0, 0, 0]);
    if authenticated_init {
        // #280 — we answered this initiation; its keepalive must follow.
        if stats.mp_control.get().is_none() || stats.inbound_leg(ingress.leg_id) == 0 {
            stats
                .resp_hs_at
                .store(mono_ms_now().max(1), Ordering::Relaxed);
        }
        *stats.last_init.lock().unwrap_or_else(|e| e.into_inner()) = Some(buf[..n].to_vec());
        if let Some(digest) = follow::init_digest(&buf[..n]) {
            *stats.follow_init.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((digest, Instant::now()));
        }
    }
    let authenticated = n > 0 && !matches!(res, TunnResult::Err(_));
    let now_ns = mono_ns_now();
    // rc.206 — a non-empty inbound datagram that passed WG decapsulation (data, a
    // handshake step, OR a content-free persistent-keepalive → `Done`) proves we
    // HEARD from this peer: the liveness signal the health sweep keys rx-staleness
    // on. `rx` (below) advances only on delivered IP DATA, so a keepalive-only
    // idle link would look silent. Guard on `n > 0`: an EMPTY datagram also
    // decapsulates to `Done` (boringtun's poll-for-queued-output shape — what the
    // flush loop below relies on), but a 0-byte UDP payload is never a real WG
    // packet, so it must not count as liveness. `Err` (replay / garbage) isn't.
    // One clock read shared by every B8 hook below (only when B8 is live).
    let mp_now =
        (stats.mp_control.get().is_some() || ingress.multipath.is_active()).then(Instant::now);
    if authenticated {
        if let Some(control) = stats.mp_control.get()
            && (!is_handshake_init || authenticated_init)
        {
            let (binding_changed, current_transport) = control.note_authenticated_observed(
                &buf[..n],
                stats.inbound_leg(ingress.leg_id),
                mp_now.unwrap_or_else(Instant::now),
            );
            if binding_changed {
                ingress.multipath.clear_crypto_observations();
                ingress.multipath.set_leg_healthy(1, false);
            }
            if current_transport || is_handshake_init || is_handshake_resp {
                stats.note_primary_rx(&buf[..n], ingress.leg_id);
            }
            if is_handshake_resp && stats.inbound_leg(ingress.leg_id) == 0 {
                stats
                    .mp_primary_hs_response
                    .store(mono_ms_now().max(1), Ordering::Relaxed);
            }
        }
        stats.rx_any.fetch_add(1, Ordering::Relaxed);
        // #279 — data-path proof: an authenticated transport datagram (header
        // 16 + tag 16 = 32 bytes for a bare keepalive) on the primary leg.
        if n >= 32
            && buf[..4] == [4, 0, 0, 0]
            && (stats.mp_control.get().is_none() || stats.inbound_leg(ingress.leg_id) == 0)
        {
            stats
                .data_rx_at
                .store(mono_ms_now().max(1), Ordering::Relaxed);
        }
        stats.note_rx_counter(&buf[..n]);
        stats.on_demand.record_wire_rx(&buf[..n]);
        // #22 — a HANDSHAKE INITIATION (type 1) from the peer: counted so
        // the sweep can spot re-init PRESSURE (a ~5 s retry cadence means
        // the peer cannot hear our responses — see `PeerStats::reinit_seen`).
        // boringtun authenticated it (mac1/cookie), so a spoofed flood
        // cannot bump this.
        if is_handshake_init {
            if !stats.on_demand.is_dormant_or_waking()
                && (stats.mp_control.get().is_none() || stats.inbound_leg(ingress.leg_id) == 0)
            {
                stats.reinit_seen.fetch_add(1, Ordering::Relaxed);
            }
            stats.on_demand.on_inbound_handshake_init(now_ns);
        }
        // Stage 2 — a HANDSHAKE RESPONSE (type 2) that decapsulated without
        // error means a handshake WE initiated just completed: boringtun only
        // accepts a response against our own outstanding initiator state, so
        // this proves our init reached the peer AND its reply reached us —
        // the round-trip evidence the active-revalidation poke waits for.
        // (boringtun rejects any size ≠ 92 or crypto/state mismatch as `Err`,
        // so the byte-shape check alone can't be spoofed into a stamp.)
        if is_handshake_resp {
            stats
                .hs_response_at
                .store(mono_ms_now().max(1), Ordering::Relaxed);
        }
    }
    let flush_ready_session_queue = |t: &mut Tunn| {
        if authenticated && t.has_current_session() && t.has_queued_packets() {
            let mut outs: Vec<Vec<u8>> = Vec::new();
            let mut flush = PooledWgBuf::take();
            loop {
                match t.decapsulate(None, &[], &mut flush) {
                    TunnResult::WriteToNetwork(b2) => outs.push(b2.to_vec()),
                    _ => break,
                }
            }
            let flushed_data = outs
                .iter()
                .filter(|frame| super::on_demand::is_wg_transport_data_frame(frame))
                .count() as u64;
            let extra_tx = if stats.on_demand.is_waking() {
                stats
                    .on_demand
                    .on_inbound_handshake_response(now_ns, flushed_data)
            } else {
                flushed_data
            };
            if extra_tx > 0 {
                stats.tx.fetch_add(extra_tx, Ordering::Relaxed);
            }
            if !outs.is_empty() {
                let c = carrier.clone();
                let send_stats = stats.clone();
                tokio::spawn(async move {
                    for b in outs {
                        if super::on_demand::is_wg_transport_data_frame(&b) {
                            send_stats.standby.copy(&b);
                        }
                        let _ = send_wg_recorded(&c, &send_stats, &b).await;
                    }
                });
            }
        }
    };
    match res {
        TunnResult::WriteToNetwork(b) => {
            // rc.211 — collect the handshake response + any flushed follow-ups
            // (each needs `t` to decapsulate; a handshake step can complete a
            // session with queued data, which boringtun signals by returning
            // WriteToNetwork on empty-datagram decapsulate calls — drain until
            // Done), then SEND them OFF this call path. Sending inline held the
            // caller (the SHARED direct recv loop, or a per-peer recv task) and
            // this peer's Tunn lock across a possibly-slow carrier send, so the
            // recv loop stopped reading the socket and the OS dropped inbound
            // UDP for every direct peer.
            let mut outs: Vec<Vec<u8>> = vec![b.to_vec()];
            // Only drain `t.decapsulate(None, &[], ...)` when a current session
            // is populated (`has_current_session() && has_queued_packets()`): on
            // an inbound `HandshakeInit` before the responder session is promoted,
            // calling `decapsulate(None, &[], ...)` would pop a queued packet,
            // format a competing `HandshakeInit` (clobbering the responder's
            // `HandshakeCreated` state), and re-queue the packet out of order.
            if t.has_current_session() && t.has_queued_packets() {
                let mut flush = PooledWgBuf::take();
                loop {
                    match t.decapsulate(None, &[], &mut flush) {
                        TunnResult::WriteToNetwork(b2) => outs.push(b2.to_vec()),
                        _ => break,
                    }
                }
            }
            let flushed_data = outs
                .iter()
                .filter(|frame| super::on_demand::is_wg_transport_data_frame(frame))
                .count() as u64;
            if authenticated && is_handshake_resp {
                let extra_tx = stats
                    .on_demand
                    .on_inbound_handshake_response(now_ns, flushed_data);
                if extra_tx > 0 {
                    stats.tx.fetch_add(extra_tx, Ordering::Relaxed);
                }
            } else if flushed_data > 0 {
                stats.tx.fetch_add(flushed_data, Ordering::Relaxed);
            }
            let c = carrier.clone();
            let send_stats = stats.clone();
            tokio::spawn(async move {
                for b in outs {
                    if super::on_demand::is_wg_transport_data_frame(&b) {
                        send_stats.standby.copy(&b);
                    }
                    let _ = send_wg_recorded(&c, &send_stats, &b).await;
                }
            });
        }
        // P4 — the second field is boringtun's own parse of the decapsulated
        // packet's SOURCE address (already validated against the IP header's
        // length), handed to the caller precisely so cryptokey routing can be
        // enforced on ingress. It was discarded until P4, which is what let any
        // peer with a live session write an arbitrary source into our TUN.
        TunnResult::WriteToTunnelV4(pkt, src) => {
            flush_ready_session_queue(t);
            let (permitted, send_reject) = ingress.permits_with_reject(IpAddr::V4(src), pkt);
            if permitted {
                stats.note_business_rx();
                stats.on_demand.on_inbound_business_packet(now_ns);
                delivered = Some(if pkt.len() <= 256 {
                    // Small packets (e.g. TCP ACKs): copy exact bytes so the
                    // 2 KiB pooled scratch buffer returns to the pool immediately
                    // instead of pinning 2 KiB in TUN queues.
                    pkt.to_vec()
                } else {
                    let (at, len) = (pkt.as_ptr() as usize, pkt.len());
                    let span = (at - out.as_ptr() as usize, len);
                    into_packet(out.take_inner(), span)
                });
            } else if send_reject
                && let Some(reply_ip) = super::ingress::build_acl_reject_packet(pkt)
                && !drop_if_oversized_plaintext(&reply_ip)
            {
                let mut enc = PooledWgBuf::take();
                if let TunnResult::WriteToNetwork(b) = t.encapsulate(&reply_ip, &mut enc) {
                    let frame = b.to_vec();
                    let c = carrier.clone();
                    let send_stats = stats.clone();
                    tokio::spawn(async move {
                        let _ = send_wg_recorded(&c, &send_stats, &frame).await;
                    });
                }
            }
        }
        TunnResult::WriteToTunnelV6(pkt, src) => {
            flush_ready_session_queue(t);
            let (permitted, send_reject) = ingress.permits_with_reject(IpAddr::V6(src), pkt);
            if permitted {
                stats.note_business_rx();
                stats.on_demand.on_inbound_business_packet(now_ns);
                delivered = Some(if pkt.len() <= 256 {
                    pkt.to_vec()
                } else {
                    let (at, len) = (pkt.as_ptr() as usize, pkt.len());
                    let span = (at - out.as_ptr() as usize, len);
                    into_packet(out.take_inner(), span)
                });
            } else if send_reject
                && let Some(reply_ip) = super::ingress::build_acl_reject_packet(pkt)
                && !drop_if_oversized_plaintext(&reply_ip)
            {
                let mut enc = PooledWgBuf::take();
                if let TunnResult::WriteToNetwork(b) = t.encapsulate(&reply_ip, &mut enc) {
                    let frame = b.to_vec();
                    let c = carrier.clone();
                    let send_stats = stats.clone();
                    tokio::spawn(async move {
                        let _ = send_wg_recorded(&c, &send_stats, &frame).await;
                    });
                }
            }
        }
        TunnResult::Done => {
            if authenticated && is_handshake_resp {
                let _ = stats.on_demand.on_inbound_handshake_response(now_ns, 0);
            }
            flush_ready_session_queue(t);
        }
        TunnResult::Err(e) => debug!(?e, "wg decapsulate error"),
    }
    if authenticated && ingress.multipath.is_active() {
        delivered = ingress.multipath.post_decap_record_at(
            &buf[..n],
            ingress.leg_id,
            delivered,
            mp_now.unwrap_or_else(Instant::now),
        );
    }
    // Phase C — latch "handshake completed" the moment this peer's session is
    // live. `process_inbound` only runs on a packet FROM the peer, so a set flag
    // means the peer reached us AND a session exists (the responder establishes
    // on the init it just answered; the initiator on the response it just got) —
    // exactly the "punch succeeded" signal the health deadline needs. Set-once;
    // the Tunn lock is already held here (rc.137: never lock it from the sweep).
    if !stats.handshake.load(Ordering::Relaxed) && t.time_since_last_handshake().is_some() {
        stats.handshake.store(true, Ordering::Relaxed);
        // P3 PR-B — stamp the latch instant (recv-path precision; the sweep's
        // 5 s tick only OBSERVES it later). `max(1)`: 0 is the unset sentinel.
        stats
            .handshake_at
            .store(mono_ms_now().max(1), Ordering::Relaxed);
        ingress.on_handshake_latched();
    }
    (authenticated, delivered)
}

/// The decrypted packet at `(offset, len)` of the decapsulation buffer, as an
/// owned packet without a second allocation (boringtun writes it at offset 0).
fn into_packet(mut out: Vec<u8>, (off, len): (usize, usize)) -> Vec<u8> {
    if off != 0 {
        out.copy_within(off..off + len, 0);
    }
    out.truncate(len);
    out
}

/// Phase C — the WireGuard datagram shape: a 4-byte little-endian message type
/// in `1..=4` (Init / Response / Cookie / Data), so bytes `1..4` are always
/// zero. Used to EXCLUDE WG traffic from the STUN-cookie demux check — a WG data
/// packet whose receiver-index bytes happen to equal the STUN magic cookie must
/// still route as WG. A real STUN Binding message can never satisfy this (its
/// big-endian 16-bit type puts `0x01` in byte 1), so the two classes are
/// disjoint. Intentionally does NOT validate length/contents — it's only the
/// exclusion half of the STUN discriminator.
pub(crate) fn is_wg_shaped(pkt: &[u8]) -> bool {
    pkt.len() >= 4 && matches!(pkt[0], 1..=4) && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0
}

/// A handshake INITIATION's mac1 covers everything before its own offset:
/// 4 type/reserved + 4 sender_idx + 32 ephemeral + 48 enc_static + 28
/// enc_timestamp = 116 bytes; mac1 is the 16 bytes at 116..132 (mac2 fills
/// 132..148).
const INIT_MAC1_OFFSET: usize = 116;

/// Precompute the mac1 verification key for a responder static:
/// `Blake2s256("mac1----" || responder_pub)` — WireGuard's LABEL_MAC1
/// construction. Derived from PUBLIC data, so a matching mac1 proves only
/// "addressed to this key", never authenticity — it is a ROUTER's
/// pre-filter (which engine should spend the DH), not an authenticator.
pub(crate) fn mac1_key_for(public: &PublicKey) -> [u8; 32] {
    use blake2::{Blake2s256, Digest};
    let mut h = Blake2s256::new();
    h.update(b"mac1----");
    h.update(public.as_bytes());
    h.finalize().into()
}

/// Verify a type-1 packet's mac1 against a precomputed [`mac1_key_for`]
/// key. ~1 µs of keyed Blake2s vs the X25519 that
/// [`authenticate_init_with`] spends — run per candidate engine BEFORE the
/// DH, so a spoofed or foreign initiation costs no asymmetric crypto.
/// Plain (non-constant-time) compare is fine: the key derives from a
/// public key, so timing leaks nothing secret.
pub(crate) fn init_mac1_matches(mac1_key: &[u8; 32], packet: &[u8]) -> bool {
    use blake2::digest::Mac;
    type Mac1 = blake2::Blake2sMac<blake2::digest::consts::U16>;
    if packet.len() < INIT_MAC1_OFFSET + 16 {
        return false;
    }
    let Ok(mut m) = <Mac1 as Mac>::new_from_slice(mac1_key) else {
        return false;
    };
    m.update(&packet[..INIT_MAC1_OFFSET]);
    m.finalize().into_bytes().as_slice() == &packet[INIT_MAC1_OFFSET..INIT_MAC1_OFFSET + 16]
}

/// Phase A / carrier plane — the keypair-parameterized core of
/// [`WgDevice::authenticate_init`], so the shared carrier plane can trial a
/// handshake initiation against EACH attached engine's static (an init is
/// sealed to exactly one) without borrowing a device. See the method's doc
/// for why BOTH steps (anon parse, then a throwaway-`Tunn` decapsulate) are
/// required — the parsed key alone is a claim, not proof.
pub(crate) fn authenticate_init_with(
    secret: &StaticSecret,
    public: &PublicKey,
    init: &[u8],
) -> Option<[u8; 32]> {
    let claimed = {
        let Ok(Packet::HandshakeInit(hi)) = Tunn::parse_incoming_packet(init) else {
            return None;
        };
        boringtun::noise::handshake::parse_handshake_anon(secret, public, &hi)
            .ok()?
            .peer_static_public
    };
    let mut probe = Tunn::new(
        secret.clone(),
        PublicKey::from(claimed),
        None,
        None,
        0,
        None,
    );
    let mut out = vec![0u8; WG_BUF];
    match probe.decapsulate(None, init, &mut out) {
        TunnResult::WriteToNetwork(_) => Some(claimed),
        _ => None,
    }
}

/// rc.134 — the shared direct-socket recv loop. Reads every datagram and
/// routes it to the peer registered for its SOURCE address (a direct peer
/// sends from the same address we send to), processing it with that peer's
/// `Tunn` and replying over the same socket. One loop serves all direct peers,
/// so N same-subnet peers share one socket without racing. Exits when the
/// socket itself errors (device gone / dropped); an error about an earlier
/// datagram is read past (#2220).
#[allow(clippy::too_many_arguments)] // C1 — plus the disco responder identity
async fn run_direct_demux(
    sock: Arc<UdpSocket>,
    routes: Arc<Mutex<DemuxRoutes>>,
    index_routes: Arc<std::sync::Mutex<HashMap<u32, IndexSlot>>>,
    // C1 — disco responder identity + the installed-peer mirror.
    disco_secret: StaticSecret,
    disco_public: PublicKey,
    disco_routes: WgSender,
    // C2 — where a verified PONG goes. This seam used to answer pings via
    // `disco::respond` and DROP pongs on the floor, so any path whose carrier
    // socket was served here measured 100 % loss while carrying WG data fine.
    disco_events: mpsc::Sender<super::disco::DiscoInbound>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    events: mpsc::Sender<DirectInbound>,
    stun_events: mpsc::Sender<crate::transport::stun::StunInbound>,
    stat: Arc<super::direct::SockStat>,
) {
    let mut buf = vec![0u8; WG_BUF];
    // Phase A — per-source rate limit for forwarded unknown-source initiations
    // (local to this loop task: no lock needed, one map per interface socket).
    let mut recent_unknown: HashMap<SocketAddr, Instant> = HashMap::new();
    loop {
        // #2220 — read on past the errors about an EARLIER datagram (Windows
        // reports a peer's ICMP port-unreachable as 10054 on the next
        // receive), as the carrier plane's loop does.
        let (n, src) = match super::udp_recv::recv_from(&sock, &mut buf).await {
            Ok(v) => v,
            Err(e) => {
                // PR-B1 tripwire — a dead recv loop leaves the socket bound +
                // advertised but reader-less; WARN, not a DEBUG nobody sees.
                warn!(%e, local = %stat.local, "wg direct demux recv ended; loop exiting");
                break;
            }
        };
        stat.bump();
        // Phase C — demux-routed STUN. A datagram carrying the STUN magic
        // cookie that is NOT WireGuard-shaped is a Binding response for the
        // srflx keepalive task, whose query rides this shared socket (which the
        // task can't `recv_from` itself). Forward it to the STUN sink and skip
        // WG routing. The two shapes are DISJOINT — WG's 4-byte LE type header
        // leaves bytes 1..4 == 0 while a real STUN Binding message always has
        // 0x01 in byte 1 — so this never steals a WG datagram (and a WG data
        // packet whose index bytes happen to equal the cookie is kept by the
        // `is_wg_shaped` exclusion). Checked BEFORE the routes lookup so a STUN
        // reply is never mistaken for peer traffic. `try_send` drops it if
        // nobody took the receiver (srflx tier off) — harmless.
        if crate::transport::stun::has_stun_cookie(&buf[..n]) && !is_wg_shaped(&buf[..n]) {
            let _ = stun_events.try_send(crate::transport::stun::StunInbound {
                src,
                packet: buf[..n].to_vec(),
            });
            continue;
        }
        // C1 — disco: an out-of-tunnel carrier echo, answered unconditionally
        // by the daemon (no OS, no firewall, no tunnel session). Its shape is
        // disjoint from WG and STUN by construction (see `overlay::disco`), so
        // this can never steal a live datagram.
        if super::multipath_control::shaped(&buf[..n]) {
            disco_routes.receive_multipath_control(&buf[..n], src);
            continue;
        }
        if super::disco::is_disco_shaped(&buf[..n]) {
            // Use `classify`, NOT `respond`. `respond` only yields a value for
            // a PING; a PONG arriving here returned `None` and fell through to
            // `continue`, i.e. it was dropped. That broke C2's measurement for
            // every path whose carrier socket is served by this seam rather
            // than the carrier plane: the peer answered (its DISCO_ANSWERED
            // climbed), the reply arrived, and the prober never saw it — so a
            // healthy carrier read `loss=100%`. Field 2026-08-12: fleet-host-2→fleet-host-1
            // and fleet-host-2→devbox-wsl on grox, both 0 % by ping, both 100 % by
            // disco, while the SAME fleet-host-1 measured correctly on the other
            // org's engine. `classify`'s own doc already promised the two
            // seams could not diverge; now they don't.
            let claimed = super::disco::claimed_sender(&buf[..n]);
            match super::disco::classify(&buf[..n], src, &disco_secret, &disco_public, |pk| {
                disco_routes.allows_disco(pk)
            }) {
                super::disco::Verdict::Answer(pong) => {
                    if let Some(sender) = claimed {
                        disco_routes.record_inbound_disco_ping(sender, src);
                    }
                    if super::direct::disco_respond_enabled() {
                        let s = sock.clone();
                        tokio::spawn(async move {
                            let _ = s.send_to(&pong, src).await;
                        });
                        crate::evidence::DISCO_ANSWERED.fetch_add(1, Ordering::Relaxed);
                    }
                }
                super::disco::Verdict::Pong(p) => {
                    let _ = disco_events.try_send(p);
                }
                super::disco::Verdict::Ignore => {}
            }
            continue;
        }
        if super::pq_psk::is_pq_psk_shaped(&buf[..n]) {
            let sender_pk = super::pq_psk::claimed_sender(&buf[..n]);
            let pq_handle = {
                let g = routes.lock().await;
                let by_src = g.get(&src).and_then(|(_, ing)| ing.stats.pq.get().cloned());
                by_src
                    .or_else(|| {
                        sender_pk.and_then(|pk| {
                            g.values()
                                .find(|(_, ing)| ing.peer == pk)
                                .and_then(|(_, ing)| ing.stats.pq.get().cloned())
                        })
                    })
                    .or_else(|| sender_pk.and_then(|pk| disco_routes.pq_peer(&pk)))
            };
            if let Some(pq) = pq_handle {
                let pkt = buf[..n].to_vec();
                let reply = Carrier::direct(sock.clone(), src);
                tokio::spawn(async move {
                    pq.handle_inbound(&pkt, &reply).await;
                });
            }
            continue;
        }
        // Clone the Arcs out under the routes lock, then release it before the
        // (potentially awaiting) process_inbound so the demux map stays
        // contended only briefly.
        let entry = routes.lock().await.get(&src).cloned();
        let Some((tunn, ingress)) = entry else {
            // A3 (WG-style roaming, `OVERLAY_ROAM`) — a SESSIONFUL datagram
            // (response / data / cookie) from an unknown source still names
            // its session by RECEIVER INDEX; adopt the observed source iff
            // the payload AUTHENTICATES against that session (rate-limited
            // per session). This is what completes a punch from a
            // symmetric-NAT peer: its real per-destination mapping differs
            // from its advert, so its packets arrive from a source nobody
            // registered — and what follows a mid-session NAT rebind.
            if let Ok(pkt) = Tunn::parse_incoming_packet(&buf[..n])
                && let Some(idx) = match &pkt {
                    Packet::HandshakeResponse(p) => Some(p.receiver_idx >> 8),
                    Packet::PacketCookieReply(p) => Some(p.receiver_idx >> 8),
                    Packet::PacketData(p) => Some(p.receiver_idx >> 8),
                    Packet::HandshakeInit(_) => None,
                }
            {
                let slot = {
                    let m = index_routes.lock().unwrap_or_else(|e| e.into_inner());
                    m.get(&idx).map(|s| (s.src, s.carrier.clone(), s.last_roam))
                };
                if let Some((old_src, weak, last)) = slot
                    && old_src != src
                {
                    let sess = routes.lock().await.get(&old_src).cloned();
                    if let Some((tunn, ingress)) = sess {
                        // B8 — if `src` matches an attached secondary direct leg,
                        // route on that leg's `leg_id` without roaming `old_src`.
                        if let Some(leg_id) = ingress.multipath.leg_id_for_direct_src(src) {
                            let reply = Carrier::direct(sock.clone(), src);
                            let leg_ingress = ingress.with_leg_id(leg_id);
                            let packet = {
                                let mut t = tunn.lock().await;
                                decap_inbound(&mut t, n, &mut buf, &reply, &leg_ingress).1
                            };
                            deliver_inbound(packet, &tun_tx, &leg_ingress).await;
                            continue;
                        }
                        if super::direct::roam_enabled()
                            && (!ingress.multipath.has_secondary_legs()
                                || old_src.ip().is_unspecified())
                            && last.is_none_or(|t| t.elapsed() >= super::direct::ROAM_MIN_INTERVAL)
                        {
                            let reply = Carrier::direct(sock.clone(), src);
                            let (authenticated, packet) = {
                                let mut t = tunn.lock().await;
                                decap_inbound(&mut t, n, &mut buf, &reply, &ingress)
                            };
                            deliver_inbound(packet, &tun_tx, &ingress).await;
                            if authenticated {
                                ingress.multipath_path_changed();
                                {
                                    let mut r = routes.lock().await;
                                    if let Some(e) = r.remove(&old_src) {
                                        r.insert(src, e);
                                    }
                                }
                                {
                                    let mut m =
                                        index_routes.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(s) = m.get_mut(&idx) {
                                        s.src = src;
                                        s.last_roam = Some(Instant::now());
                                    }
                                }
                                if let Some(c) = weak.upgrade() {
                                    c.set_direct_dst(src);
                                }
                                crate::evidence::ROAM_ADOPTIONS.fetch_add(1, Ordering::Relaxed);
                                info!(
                                    %old_src, new_src = %src, idx,
                                    "wg: peer endpoint ROAMED — authenticated inbound from a new \
                                     source adopted (outbound repointed)"
                                );
                            }
                            continue;
                        }
                    }
                }
            }
            // Phase A — an UNKNOWN source is no longer unconditionally dropped:
            // if the datagram is a well-formed WG handshake INITIATION, forward
            // it to the runtime (a NAT'd peer dialling our public endpoint, or
            // a known peer that restarted onto a new port — the stale-port
            // race). The runtime authenticates before acting; rate-limited so
            // a junk flood can't churn the channel. Anything else from an
            // unknown source stays dropped.
            if matches!(
                Tunn::parse_incoming_packet(&buf[..n]),
                Ok(Packet::HandshakeInit(_))
            ) {
                if recent_unknown.len() >= UNKNOWN_INIT_MAX_SOURCES {
                    recent_unknown.retain(|_, t| t.elapsed() < UNKNOWN_INIT_MIN_INTERVAL);
                }
                let fresh = recent_unknown
                    .get(&src)
                    .is_none_or(|t| t.elapsed() >= UNKNOWN_INIT_MIN_INTERVAL);
                if fresh && recent_unknown.len() < UNKNOWN_INIT_MAX_SOURCES {
                    recent_unknown.insert(src, Instant::now());
                    if events
                        .try_send(DirectInbound {
                            src,
                            sock: sock.clone(),
                            packet: buf[..n].to_vec(),
                        })
                        .is_err()
                    {
                        crate::evidence::DIRECT_INBOUND_DROPS.fetch_add(1, Ordering::Relaxed);
                        debug!(%src, "wg demux: accept channel full — initiation dropped");
                    }
                }
            }
            continue;
        };
        let reply = Carrier::direct(sock.clone(), src);
        let packet = {
            let mut t = tunn.lock().await;
            decap_inbound(&mut t, n, &mut buf, &reply, &ingress).1
        };
        deliver_inbound(packet, &tun_tx, &ingress).await;
    }
}

/// Test-only: build a genuine WG handshake INITIATION from `initiator_secret`,
/// sealed to `responder_public`, so a [`WgDevice`] holding that responder key
/// `authenticate_init`s it (recovering the initiator's public key). Used by the
/// runtime's inbound-accept tests, which live in `runtime.rs` and can't reach
/// boringtun's `Tunn` directly.
#[cfg(test)]
pub(crate) fn test_genuine_init(
    initiator_secret: &StaticSecret,
    responder_public: [u8; 32],
) -> Vec<u8> {
    let mut tunn = Tunn::new(
        initiator_secret.clone(),
        PublicKey::from(responder_public),
        None,
        None,
        1,
        None,
    );
    let mut buf = vec![0u8; WG_BUF];
    match tunn.format_handshake_initiation(&mut buf, false) {
        TunnResult::WriteToNetwork(b) => b.to_vec(),
        _ => panic!("expected a handshake initiation"),
    }
}

#[cfg(test)]
mod tests {
    //! Phase 2 proof: two userspace WG devices complete a handshake and
    //! round-trip a synthetic IP packet over **both** carriers — a
    //! direct UDP socket and the [`RelayConn`] bridge — terminating at
    //! the device's `tun_rx` (no real TUN). Mirrors the structure of the
    //! QUIC two-allocation tests in [`crate::transport::relay`].

    use super::*;
    use crate::overlay::WgKeypair;
    use std::time::Duration;

    /// The passive loss counters read the gaps in a WG transport stream as
    /// loss, and neither a reordered packet nor a new session.
    #[test]
    fn rx_counters_read_gaps_as_loss_not_reorder_or_a_new_session() {
        let s = PeerStats::default();
        let pkt = |session: u32, ctr: u64| {
            let mut d = vec![4u8, 0, 0, 0];
            d.extend_from_slice(&session.to_le_bytes());
            d.extend_from_slice(&ctr.to_le_bytes());
            d.extend_from_slice(&[0u8; 16]);
            d
        };
        let read = |s: &PeerStats| {
            (
                s.rx_ctr_span.load(Ordering::Relaxed),
                s.rx_ctr_accepted.load(Ordering::Relaxed),
            )
        };
        // Counters 0..=9 of one session: 3 and 6 lost, 9 ahead of 8.
        for c in [0, 1, 2, 4, 5, 7, 9, 8] {
            s.note_rx_counter(&pkt(7, c));
        }
        let (span, acc) = read(&s);
        assert_eq!((span, acc), (10, 8), "two of ten lost");
        // A rekey: the next session starts again at 0.
        for c in 0..5 {
            s.note_rx_counter(&pkt(8, c));
        }
        let (span2, acc2) = read(&s);
        assert_eq!(span2 - span, acc2 - acc, "a new session is no loss");
        // Handshake messages and runts are not transport packets.
        s.note_rx_counter(&[1, 0, 0, 0, 9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
        s.note_rx_counter(&[4, 0, 0, 0]);
        assert_eq!(read(&s), (span2, acc2));
    }

    /// The mac1 pre-filter against boringtun ground truth: a genuine
    /// initiation's mac1 matches ONLY the responder static it is sealed
    /// to, breaks on any covered-byte tamper, and short inputs never
    /// match. This is what lets the plane pick the one engine worth an
    /// X25519 for ~1 µs.
    #[test]
    fn init_mac1_binds_to_the_sealed_responder_only() {
        let (initiator, r1, r2) = (
            WgKeypair::generate(),
            WgKeypair::generate(),
            WgKeypair::generate(),
        );
        let init = test_genuine_init(&initiator.secret, r1.public.to_bytes());
        let k1 = mac1_key_for(&r1.public);
        let k2 = mac1_key_for(&r2.public);
        assert!(
            init_mac1_matches(&k1, &init),
            "mac1 must match the responder the init is sealed to"
        );
        assert!(
            !init_mac1_matches(&k2, &init),
            "mac1 must not match any other responder"
        );
        assert!(!init_mac1_matches(&k1, &init[..100]), "short input");
        let mut tampered = init.clone();
        tampered[10] ^= 1;
        assert!(
            !init_mac1_matches(&k1, &tampered),
            "a covered-byte tamper must break the mac"
        );
    }

    /// A3 — a direct carrier's dst is interior-mutable so an authenticated
    /// roam repoints it in place for every `Arc` holder; relay/QUIC carriers
    /// have no direct dst.
    #[tokio::test]
    async fn carrier_direct_dst_roundtrips() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a: SocketAddr = "203.0.113.9:41000".parse().unwrap();
        let b: SocketAddr = "198.51.100.5:52000".parse().unwrap();
        let c = Carrier::direct(sock, a);
        assert_eq!(c.direct_dst(), Some(a));
        assert_eq!(c.set_direct_dst(b), Some(a)); // returns the previous dst
        assert_eq!(c.direct_dst(), Some(b)); // every Arc holder now sees b
    }

    /// Minimal well-formed IPv4 packet so boringtun routes it to
    /// `WriteToTunnelV4` (correct version nibble + total-length field +
    /// dst at bytes 16..20).
    fn synthetic_ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45; // IPv4, IHL=5
        p[2] = (total >> 8) as u8;
        p[3] = (total & 0xff) as u8;
        p[8] = 64; // TTL
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..].copy_from_slice(payload);
        p
    }

    /// rc.208 make-before-break primitives — a shadow probe is isolated from the
    /// routing `peers` map until PROMOTED, and dropping a probe never disturbs
    /// the active carrier.
    #[tokio::test(flavor = "multi_thread")]
    async fn direct_probe_is_isolated_from_routing_until_promoted() {
        let kp = WgKeypair::generate();
        let peer = WgKeypair::generate();
        let (mut dev, _rx) = WgDevice::new(kp.secret.clone());
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        dev.ensure_direct_demux(sock.clone());
        let pk = peer.public.to_bytes();
        let overlay_ip = Ipv4Addr::new(100, 64, 0, 3);
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();

        dev.start_direct_probe(sock, pk, overlay_ip, dst, true)
            .await;
        assert!(dev.has_direct_probe(&pk));
        assert_eq!(dev.probe_count(), 1);
        assert_eq!(dev.probe_handshake_done(&pk), Some(false));
        // The probe is NOT in the routing map — traffic still can't reach the
        // peer over it (routing stays on the active/relay carrier).
        assert!(
            dev.peer_traffic(&pk).is_none(),
            "a probe must not join routing before it is promoted"
        );

        // The direct handshake completes → promote to the ACTIVE carrier.
        dev.test_latch_probe_handshake_done(&pk);
        assert_eq!(dev.probe_handshake_done(&pk), Some(true));
        assert!(dev.promote_direct_probe(&pk));
        assert_eq!(dev.probe_count(), 0, "promoted out of the shadow map");
        assert!(!dev.has_direct_probe(&pk));
        assert!(
            dev.peer_traffic(&pk).is_some(),
            "the promoted probe is now the active routing carrier"
        );

        // A later probe that fails is dropped WITHOUT disturbing the active
        // carrier (distinct dst so the demux keys don't alias).
        let sock2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dst2: SocketAddr = "127.0.0.1:10".parse().unwrap();
        dev.start_direct_probe(sock2, pk, overlay_ip, dst2, true)
            .await;
        assert_eq!(dev.probe_count(), 1);
        dev.drop_direct_probe(&pk).await;
        assert_eq!(dev.probe_count(), 0);
        assert!(
            dev.peer_traffic(&pk).is_some(),
            "the active carrier survives an unrelated probe drop"
        );
    }

    /// P1 (S6) — the shared send half must track every routing mutation:
    /// add routes, promote swaps the pump's view to the probe's carrier
    /// atomically, remove unroutes. Observed from the OUTSIDE via a
    /// [`WgSender`] clone (exactly what the outbound pump holds) and real
    /// loopback sockets — bytes land where the CURRENT carrier points.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_table_tracks_add_remove_and_promote() {
        let kp = WgKeypair::generate();
        let peer = WgKeypair::generate();
        let (mut dev, _rx) = WgDevice::new(kp.secret.clone());
        let sender = dev.sender();
        let pk = peer.public.to_bytes();
        let ip = Ipv4Addr::new(100, 64, 0, 7);
        let pkt = synthetic_ipv4(Ipv4Addr::new(100, 64, 0, 1), ip, b"send-table");
        let mut buf = [0u8; 2048];

        // No route yet — the sender drops.
        assert!(
            !sender.send_ip_packet(&pkt).await,
            "unrouted before add_peer"
        );

        // add_peer → routed. The first send emits the handshake INIT (boringtun
        // queues the data packet pre-session), observed at the old carrier dst.
        let old_listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let old_dst = old_listener.local_addr().unwrap();
        let out_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        dev.add_peer(pk, ip, Carrier::direct(out_sock, old_dst), false);
        assert!(
            sender.send_ip_packet(&pkt).await,
            "routed after add_peer (emits the init)"
        );
        let n = tokio::time::timeout(Duration::from_secs(5), old_listener.recv(&mut buf))
            .await
            .expect("old carrier dst must receive the sender's emission")
            .unwrap();
        assert!(n > 0);

        // Shadow probe → latch → promote: the pump's view swaps to the probe's
        // carrier under one write lock — the next emission lands at the PROBE
        // dst (fresh Tunn ⇒ a fresh init), not the old one.
        let probe_listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probe_dst = probe_listener.local_addr().unwrap();
        let demux_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        dev.ensure_direct_demux(demux_sock.clone());
        dev.start_direct_probe(demux_sock, pk, ip, probe_dst, false)
            .await;
        dev.test_latch_probe_handshake_done(&pk);
        assert!(dev.promote_direct_probe(&pk));
        assert!(
            sender.send_ip_packet(&pkt).await,
            "still routed after promote"
        );
        let n = tokio::time::timeout(Duration::from_secs(5), probe_listener.recv(&mut buf))
            .await
            .expect("post-promote emission must land at the probe dst")
            .unwrap();
        assert!(n > 0);

        // remove_peer → unrouted again (route + triple gone in one uninstall).
        dev.remove_peer(&pk).await;
        assert!(
            !sender.send_ip_packet(&pkt).await,
            "unrouted after remove_peer"
        );
    }

    /// Poll `is_connected` until the handshake completes or we give up.
    /// Generous budget so heavy parallel CI load (these are
    /// `multi_thread` tests sharing cores) can't starve the handshake
    /// tasks into a false failure.
    async fn wait_connected(dev: &WgDevice, peer: &[u8; 32]) {
        for _ in 0..300 {
            if dev.is_connected(peer).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("WG handshake did not complete in time");
    }

    /// Encapsulate-send with retry (the first packet right after the
    /// handshake occasionally races the session install).
    async fn send_until_ok(dev: &WgDevice, peer: &[u8; 32], pkt: &[u8]) {
        for _ in 0..100 {
            if dev.send_to_peer(peer, pkt).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("WG encapsulate never produced a network packet");
    }

    const IP_A: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const IP_B: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

    /// Minimal well-formed IPv4 + TCP packet with a real destination port, so
    /// the P4 rule matcher sees a parseable L4 header. Payload starts at 24.
    fn synthetic_tcp(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let total = 24 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2] = (total >> 8) as u8;
        p[3] = (total & 0xff) as u8;
        p[8] = 64;
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..].copy_from_slice(payload);
        p
    }

    /// A netmap entry for `kp` at `ip`, with no ingress rules compiled.
    fn netmap_peer_for(
        kp: &WgKeypair,
        ip: Ipv4Addr,
    ) -> meshharbor_remote_control::signaling::NetmapPeer {
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
        meshharbor_remote_control::signaling::NetmapPeer {
            node_id: meshharbor_id::ObjectId::new(),
            overlay_ip: ip.to_string(),
            name: String::new(),
            wg_public_key: B64.encode(kp.public.to_bytes()),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            supports_derp_floor: false,
            supports_org_relay: false,
            caps: None,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            routes: vec![],
            agent_id: None,
            ingress_rules: None,
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            backbone_only: false,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        }
    }

    // -----------------------------------------------------------------------
    // P4 — reverse-path filtering, end to end over a real carrier
    // -----------------------------------------------------------------------

    /// Two handshaked devices over loopback UDP. `mode` is the RECEIVER's
    /// (`dev_b`) reverse-path mode. Returns both devices (dropping either kills
    /// its tasks), B's TUN receiver, and A's pubkey.
    async fn rpf_pair(mode: RpfMode) -> (WgDevice, WgDevice, mpsc::Receiver<Vec<u8>>, [u8; 32]) {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_b.set_rpf_mode(mode);

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        wait_connected(&dev_a, &b.public.to_bytes()).await;

        // A packet A legitimately sources from its OWN overlay IP must arrive
        // in every mode — the false-deny guard. (It also flushes anything
        // boringtun queued during the handshake, so the assertions below see
        // only what they sent.)
        send_until_ok(
            &dev_a,
            &b.public.to_bytes(),
            &synthetic_ipv4(IP_A, IP_B, b"ok"),
        )
        .await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("a peer's own source address must never be filtered")
            .unwrap();
        assert_eq!(&got[20..], b"ok");
        while tokio::time::timeout(Duration::from_millis(200), rx_b.recv())
            .await
            .is_ok()
        {}
        assert_eq!(
            dev_b.peer_rx_denied(&a.public.to_bytes()),
            0,
            "legitimate traffic must not be counted as a reverse-path failure"
        );
        (dev_a, dev_b, rx_b, a.public.to_bytes())
    }

    /// The spoofing hole this filter closes: a peer holding a live WG session
    /// forges a THIRD party's source address. Under `enforce` the packet never
    /// reaches the TUN.
    #[tokio::test(flavor = "multi_thread")]
    async fn rpf_enforce_drops_a_forged_source_address() {
        let (dev_a, dev_b, mut rx_b, pk_a) = rpf_pair(RpfMode::Enforce).await;
        let forged = Ipv4Addr::new(10, 66, 51, 147);
        send_until_ok(
            &dev_a,
            &dev_b.public().to_bytes(),
            &synthetic_ipv4(forged, IP_B, b"spoof"),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
                .await
                .is_err(),
            "a forged source must never reach the TUN under enforce"
        );
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 1);
    }

    /// `warn` (the built-in default) is non-destructive: it counts the same
    /// packet and DELIVERS it, so a fleet can measure the blast radius of
    /// `enforce` before flipping. A regression here would silently blackhole
    /// every node on upgrade.
    #[tokio::test(flavor = "multi_thread")]
    async fn rpf_warn_counts_a_forged_source_but_still_delivers_it() {
        let (dev_a, dev_b, mut rx_b, pk_a) = rpf_pair(RpfMode::Warn).await;
        let forged = Ipv4Addr::new(10, 66, 51, 147);
        send_until_ok(
            &dev_a,
            &dev_b.public().to_bytes(),
            &synthetic_ipv4(forged, IP_B, b"spoof"),
        )
        .await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("warn mode must not drop")
            .unwrap();
        assert_eq!(&got[20..], b"spoof");
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fr139_p2pctl_port_enforces_exact_32_src_even_under_rpf_warn_and_refuses_routed_subnet()
    {
        fn synthetic_tcp_ipv4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
            let total_len: u16 = 40;
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6; // TCP
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&sport.to_be_bytes());
            pkt[22..24].copy_from_slice(&dport.to_be_bytes());
            pkt[32] = 0x50; // data offset = 5 (20 bytes)
            pkt[33] = 0x02; // SYN
            pkt
        }

        let port = meshharbor_remote_control::p2pctl::P2P_CTL_PORT;
        let (dev_a, mut dev_b, mut rx_b, pk_a) = rpf_pair(RpfMode::Warn).await;
        dev_b.set_local_scope(Some(IP_B), &[]);
        let pk_b = dev_b.public().to_bytes();
        // Give peer A an approved routed subnet 192.168.77.0/24.
        dev_b.set_peer_subnets(
            pk_a,
            &[crate::overlay::router::Cidr::parse("192.168.77.0/24").unwrap()],
        );

        // 1. Spoofed source to P2P_CTL_PORT MUST be DROPPED even under RpfMode::Warn!
        let spoofed = Ipv4Addr::new(100, 64, 0, 99);
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_tcp_ipv4(spoofed, IP_B, 55000, port),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(250), rx_b.recv())
                .await
                .is_err(),
            "spoofed src to p2pctl port must be unconditionally dropped even under RpfMode::Warn"
        );

        // 2. Routed subnet source behind peer A MUST ALSO be dropped for P2P_CTL_PORT!
        let routed_lan = Ipv4Addr::new(192, 168, 77, 42);
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_tcp_ipv4(routed_lan, IP_B, 55001, port),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(250), rx_b.recv())
                .await
                .is_err(),
            "routed subnet src to p2pctl port must be dropped"
        );

        // 3. Exact /32 overlay IP of peer A IS permitted (when tenant ACL allows).
        send_until_ok(&dev_a, &pk_b, &synthetic_tcp_ipv4(IP_A, IP_B, 55002, port)).await;
        let got = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("exact /32 peer src to p2pctl port must be delivered")
            .unwrap();
        assert_eq!(&got[12..16], &IP_A.octets());

        // 4. Tenant inbound WG ACL under `enforce` (`Some(vec![])`) STILL denies port 41642!
        let mut peers_map = HashMap::new();
        let np = meshharbor_remote_control::signaling::NetmapPeer {
            node_id: meshharbor_id::ObjectId::new(),
            overlay_ip: IP_A.to_string(),
            name: "peer-a".into(),
            wg_public_key: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, pk_a),
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            supports_org_relay: false,
            caps: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            reachable: true,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: false,
            supports_forced_derp: false,
            relay_strategy: None,
            prefer_relay_ms: None,
            backbone_only: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_derp_floor: false,
            routes: vec![],
            agent_id: None,
            ingress_rules: Some(vec![]),
            ingress_rules_preview: None,
            kwg_pubkey: None,
            kwg_port: None,
            kwg_ip: None,
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
        };
        peers_map.insert(np.node_id, np);
        dev_b.sync_peer_ingress(&peers_map);
        send_until_ok(&dev_a, &pk_b, &synthetic_tcp_ipv4(IP_A, IP_B, 55003, port)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(250), rx_b.recv())
                .await
                .is_err(),
            "p2pctl port must remain subject to tenant inbound WG ACL under enforce"
        );
    }

    /// The `NoRoute` subset counter splits exactly: a source NOBODY owns
    /// counts in both `rx_denied` and `rx_denied_noroute` (its replies are
    /// unroutable from this node — the multi-org wrong-source signature),
    /// while forging ANOTHER installed peer's address (`OtherPeer`) counts
    /// only in the total. Both delivered — this is `warn`.
    #[tokio::test(flavor = "multi_thread")]
    async fn rpf_warn_splits_the_noroute_counter() {
        let (dev_a, mut dev_b, mut rx_b, pk_a) = rpf_pair(RpfMode::Warn).await;
        let pk_b = dev_b.public().to_bytes();

        let nobody = Ipv4Addr::new(10, 66, 51, 147);
        send_until_ok(&dev_a, &pk_b, &synthetic_ipv4(nobody, IP_B, b"lost")).await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("warn mode must not drop")
            .unwrap();
        assert_eq!(&got[20..], b"lost");
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 1);
        assert_eq!(dev_b.peer_rx_denied_noroute(&pk_a), 1);

        // A third identity B has installed: forging ITS address is OtherPeer —
        // total climbs, the NoRoute subset does not.
        let c = WgKeypair::generate();
        let sock_c = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_c = sock_c.local_addr().unwrap();
        let ip_c = Ipv4Addr::new(100, 64, 0, 9);
        dev_b.add_peer(
            c.public.to_bytes(),
            ip_c,
            Carrier::direct(sock_c, addr_c),
            false,
        );
        send_until_ok(&dev_a, &pk_b, &synthetic_ipv4(ip_c, IP_B, b"forge")).await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("warn mode must not drop")
            .unwrap();
        assert_eq!(&got[20..], b"forge");
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 2);
        assert_eq!(
            dev_b.peer_rx_denied_noroute(&pk_a),
            1,
            "OtherPeer must not count as NoRoute"
        );
    }

    /// The destination half: a peer with a perfectly legitimate SOURCE aims
    /// past us at a LAN address this node never advertised. Before P4 the
    /// packet went to the TUN and the OS forwarded it if it had any route —
    /// which is how "approved for one subnet" became "reaches everything".
    #[tokio::test(flavor = "multi_thread")]
    async fn ingress_scope_drops_a_destination_this_node_never_advertised() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_b.set_rpf_mode(RpfMode::Enforce);
        // B is a subnet router for 10.66.0.0/16 and nothing else.
        dev_b.set_local_scope(Some(IP_B), &["10.66.0.0/16".to_string()]);

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        wait_connected(&dev_a, &b.public.to_bytes()).await;
        let pk_b = dev_b.public().to_bytes();

        // In scope: addressed into the advertised LAN. Honest source throughout.
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_ipv4(IP_A, Ipv4Addr::new(10, 66, 51, 147), b"lan"),
        )
        .await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("an advertised destination must be delivered")
            .unwrap();
        assert_eq!(&got[20..], b"lan");
        assert_eq!(dev_b.peer_rx_denied(&a.public.to_bytes()), 0);

        // Out of scope: a different RFC1918 range B never advertised.
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_ipv4(IP_A, Ipv4Addr::new(10, 84, 6, 5), b"past"),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
                .await
                .is_err(),
            "a destination outside the node's advertised scope must not reach the TUN"
        );
        assert_eq!(dev_b.peer_rx_denied(&a.public.to_bytes()), 1);

        // Traffic addressed to B ITSELF is always in scope.
        send_until_ok(&dev_a, &pk_b, &synthetic_ipv4(IP_A, IP_B, b"self")).await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("traffic to the node's own overlay IP must be delivered")
            .unwrap();
        assert_eq!(&got[20..], b"self");
    }

    /// P4 per-source narrowing: two peers, identical honest traffic into the
    /// same advertised subnet, but only one is granted :22 — the tier neither
    /// the netmap `routes` list nor `LocalScope` can express.
    #[tokio::test(flavor = "multi_thread")]
    async fn per_source_rules_narrow_one_peer_without_touching_another() {
        use meshharbor_remote_control::models::{PortRange, ProtocolKind};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_b.set_rpf_mode(RpfMode::Enforce);
        dev_b.set_local_scope(Some(IP_B), &["10.66.0.0/16".to_string()]);

        // The server granted A only TCP/22 into the LAN B fronts.
        let mut np = netmap_peer_for(&a, IP_A);
        np.ingress_rules = Some(vec![OverlayRule {
            expires_at_ms: None,
            cidr: "10.66.0.0/16".into(),
            port_range: PortRange { low: 22, high: 22 },
            proto: ProtocolKind::Tcp,
        }]);
        let mut peers = HashMap::new();
        peers.insert(np.node_id, np);
        dev_b.sync_peer_ingress(&peers);

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        wait_connected(&dev_a, &b.public.to_bytes()).await;
        let pk_b = dev_b.public().to_bytes();
        let lan = Ipv4Addr::new(10, 66, 51, 147);

        // Granted: TCP/22 into the advertised LAN.
        send_until_ok(&dev_a, &pk_b, &synthetic_tcp(IP_A, lan, 22, b"ssh")).await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("a granted destination+port must be delivered")
            .unwrap();
        assert_eq!(&got[24..], b"ssh");

        // Same peer, same subnet, NOT granted port — this is what LocalScope
        // alone could never have stopped.
        send_until_ok(&dev_a, &pk_b, &synthetic_tcp(IP_A, lan, 443, b"web")).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
                .await
                .is_err(),
            "a port the ACL did not grant must not reach the TUN"
        );

        // #18 — traffic addressed to B ITSELF is narrowed too: the grant covers
        // only the LAN, so a new flow to B's own address is refused.
        send_until_ok(&dev_a, &pk_b, &synthetic_tcp(IP_A, IP_B, 443, b"self")).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
                .await
                .is_err(),
            "a new flow to the node's own address is judged by the rules"
        );
    }

    /// A TCP segment with real flags, or a UDP datagram, for the #18 tests.
    /// GEO-02 (#21) — a peer the netmap withdrew cannot reach us through the
    /// endpoint it cached: the removal drops its WireGuard peer, so neither its
    /// old session nor a fresh handshake to the same address gets through.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_withdrawn_peer_cannot_reach_us_through_its_cached_endpoint() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());
        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a.clone(), addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b.clone(), addr_a), false);
        wait_connected(&dev_a, &pk_b).await;
        let pkt = synthetic_l4(IP_A, IP_B, true, (5000, 6000), 0);
        send_until_ok(&dev_a, &pk_b, &pkt).await;
        assert!(
            tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .is_ok(),
            "the control: delivered before the withdrawal"
        );

        dev_b.remove_peer(&pk_a).await;
        for _ in 0..5 {
            let _ = dev_a.send_to_peer(&pk_b, &pkt).await;
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(800), rx_b.recv())
                .await
                .is_err(),
            "the old session delivers nothing"
        );
        // A forgets its session and dials the cached endpoint afresh.
        dev_a.remove_peer(&pk_b).await;
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a.clone(), addr_b), true);
        for _ in 0..20 {
            let _ = dev_a.send_to_peer(&pk_b, &pkt).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            !dev_a.is_connected(&pk_b).await,
            "a fresh handshake is never answered"
        );
        assert!(rx_b.try_recv().is_err(), "and nothing was delivered");
    }

    fn synthetic_l4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        udp: bool,
        ports: (u16, u16),
        flags: u8,
    ) -> Vec<u8> {
        let hl = if udp { 8 } else { 20 };
        let mut p = vec![0u8; 20 + hl];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + hl) as u16).to_be_bytes());
        p[8] = 64;
        p[9] = if udp { 17 } else { 6 };
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&ports.0.to_be_bytes());
        p[22..24].copy_from_slice(&ports.1.to_be_bytes());
        if !udp {
            p[32] = 0x50;
            p[33] = flags;
        }
        p
    }

    /// Cached netmap only: no reaper, delta or second sync occurs at expiry.
    #[tokio::test(flavor = "multi_thread")]
    async fn invitation_deadline_expires_packets_without_netmap_refresh() {
        use meshharbor_remote_control::models::{PortRange, ProtocolKind};
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_b.set_rpf_mode(RpfMode::Off);
        dev_b.set_local_scope(Some(IP_B), &[]);
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());
        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::direct(sock_a.clone(), sock_b.local_addr().unwrap()),
            true,
        );
        dev_b.add_peer(
            pk_a,
            IP_A,
            Carrier::direct(sock_b.clone(), sock_a.local_addr().unwrap()),
            false,
        );
        wait_connected(&dev_a, &pk_b).await;
        let deadline = super::super::ingress::wall_ms_now() + 500;
        let mut np = netmap_peer_for(&a, IP_A);
        np.ingress_rules = Some(vec![
            OverlayRule {
                cidr: format!("{IP_B}/32"),
                port_range: PortRange { low: 22, high: 22 },
                proto: ProtocolKind::Any,
                expires_at_ms: Some(deadline),
            },
            OverlayRule {
                cidr: format!("{IP_B}/32"),
                port_range: PortRange {
                    low: 8443,
                    high: 8443,
                },
                proto: ProtocolKind::Tcp,
                expires_at_ms: Some(deadline + 60_000),
            },
        ]);
        dev_b.sync_peer_ingress(&HashMap::from([(np.node_id, np)]));
        async fn arrives(rx: &mut mpsc::Receiver<Vec<u8>>) -> bool {
            tokio::time::timeout(Duration::from_millis(150), rx.recv())
                .await
                .ok()
                .flatten()
                .is_some()
        }
        let ssh_syn = synthetic_l4(IP_A, IP_B, false, (40000, 22), 0x02);
        send_until_ok(&dev_a, &pk_b, &ssh_syn).await;
        assert!(arrives(&mut rx_b).await, "BASELINE short SSH SYN admitted");
        let ssh_ack = synthetic_l4(IP_A, IP_B, false, (40000, 22), 0x10);
        send_until_ok(&dev_a, &pk_b, &ssh_ack).await;
        assert!(
            arrives(&mut rx_b).await,
            "BASELINE SSH established packet admitted"
        );
        // Populate the existing UDP reply cache with B's response to A.
        send_until_ok(
            &dev_b,
            &pk_a,
            &synthetic_l4(IP_B, IP_A, true, (22, 40000), 0),
        )
        .await;
        // An actual locally originated TCP flow must still receive its answer.
        send_until_ok(
            &dev_b,
            &pk_a,
            &synthetic_l4(IP_B, IP_A, false, (41000, 443), 0x02),
        )
        .await;
        let remaining = deadline.saturating_sub(super::super::ingress::wall_ms_now());
        tokio::time::sleep(Duration::from_millis(remaining + 30)).await;
        for packet in [
            ssh_syn,
            ssh_ack,
            synthetic_l4(IP_A, IP_B, true, (40000, 22), 0),
            synthetic_l4(IP_A, IP_B, false, (40000, 9999), 0x10),
        ] {
            send_until_ok(&dev_a, &pk_b, &packet).await;
            assert!(
                !arrives(&mut rx_b).await,
                "expired/new/ACK/cached UDP cannot borrow long files grant"
            );
        }
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (40000, 8443), 0x02),
        )
        .await;
        assert!(
            arrives(&mut rx_b).await,
            "long files grant remains independently live"
        );
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (443, 41000), 0x12),
        )
        .await;
        assert!(
            arrives(&mut rx_b).await,
            "true outbound TCP reply preserved"
        );
        println!(
            "cached netmap: baseline SSH allowed; expired SYN/ACK/UDP and forged ACK denied; long files and true outbound reply allowed (RPF off)"
        );
    }

    /// #18 — the tenant's rules decide whatever `overlay_rpf` says (here its
    /// default, warn), and they narrow traffic to the node itself statefully:
    /// a new connection or datagram is judged, a reply to a flow the node
    /// started is not.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_acl_narrows_traffic_to_the_node_itself_and_admits_its_replies() {
        use meshharbor_remote_control::models::{PortRange, ProtocolKind};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        assert_eq!(dev_b.rpf_mode(), RpfMode::Warn, "the default posture");
        dev_b.set_local_scope(Some(IP_B), &[]);
        // The server granted A only TCP/22 on B.
        let mut np = netmap_peer_for(&a, IP_A);
        np.ingress_rules = Some(vec![OverlayRule {
            expires_at_ms: None,
            cidr: format!("{IP_B}/32"),
            port_range: PortRange { low: 22, high: 22 },
            proto: ProtocolKind::Tcp,
        }]);
        let mut peers = HashMap::new();
        peers.insert(np.node_id, np);
        dev_b.sync_peer_ingress(&peers);
        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        wait_connected(&dev_a, &b.public.to_bytes()).await;
        let (pk_a, pk_b) = (a.public.to_bytes(), dev_b.public().to_bytes());
        async fn delivered(rx: &mut mpsc::Receiver<Vec<u8>>) -> Option<Vec<u8>> {
            tokio::time::timeout(Duration::from_millis(600), rx.recv())
                .await
                .ok()
                .flatten()
        }

        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (40000, 22), 0x02),
        )
        .await;
        assert!(delivered(&mut rx_b).await.is_some(), "a granted SYN");
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (40001, 443), 0x02),
        )
        .await;
        assert!(
            delivered(&mut rx_b).await.is_none(),
            "a SYN to a port not granted, under warn"
        );
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, true, (5353, 4000), 0),
        )
        .await;
        assert!(
            delivered(&mut rx_b).await.is_none(),
            "an unsolicited datagram"
        );

        // B starts a UDP flow to A; A's answer is a reply, not new traffic.
        send_until_ok(
            &dev_b,
            &pk_a,
            &synthetic_l4(IP_B, IP_A, true, (4000, 5353), 0),
        )
        .await;
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, true, (5353, 4000), 0),
        )
        .await;
        assert!(
            delivered(&mut rx_b).await.is_some(),
            "the reply to B's own flow"
        );
        // An established TCP segment (B's own connection to A:443).
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (443, 40002), 0x10),
        )
        .await;
        assert!(
            delivered(&mut rx_b).await.is_some(),
            "an ACK segment of an established connection"
        );
    }

    /// T9-2 — when `Ingress::permits` drops an inbound packet for
    /// `IngressDeny::NotPermitted`, B sends a per-peer rate-limited reject
    /// packet (TCP RST for TCP SYN, ICMPv4 Admin Prohibited for UDP) back over
    /// the arriving WireGuard carrier while still incrementing `rx_denied` on
    /// every denied packet, so A gets immediate refusal and A's `data_rx_at` +
    /// business `rx` both advance (preventing false one-way convictions).
    #[tokio::test(flavor = "multi_thread")]
    async fn t9_2_acl_not_permitted_sends_rate_limited_reject_on_source_carrier() {
        use meshharbor_remote_control::models::{PortRange, ProtocolKind};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());
        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.set_local_scope(Some(IP_A), &[]);
        dev_b.set_local_scope(Some(IP_B), &[]);

        // One-way grant A -> B:22/tcp: A has `Some([])` for B, B has `:22/tcp` for A.
        let mut np_b_on_a = netmap_peer_for(&b, IP_B);
        np_b_on_a.ingress_rules = Some(Vec::new());
        dev_a.sync_peer_ingress(&HashMap::from([(np_b_on_a.node_id, np_b_on_a)]));

        let mut np_a_on_b = netmap_peer_for(&a, IP_A);
        np_a_on_b.ingress_rules = Some(vec![OverlayRule {
            expires_at_ms: None,
            cidr: format!("{IP_B}/32"),
            port_range: PortRange { low: 22, high: 22 },
            proto: ProtocolKind::Tcp,
        }]);
        dev_b.sync_peer_ingress(&HashMap::from([(np_a_on_b.node_id, np_a_on_b)]));

        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a.clone(), addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b.clone(), addr_a), false);
        wait_connected(&dev_a, &pk_b).await;

        let (_, rx_before) = dev_a.peer_business_traffic(&pk_b).unwrap();
        let before_poke = Instant::now();
        tokio::time::sleep(Duration::from_millis(5)).await;

        // 1. Denied TCP SYN to B:3389 -> dropped on B, encrypted TCP RST arrives on A.
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (49152, 3389), 0x02),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), rx_b.recv())
                .await
                .is_err(),
            "denied TCP SYN must not reach B's TUN"
        );
        let rst = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .expect("A must receive encrypted TCP RST from B over direct carrier")
            .unwrap();
        assert_eq!(rst[9], 6, "TCP protocol");
        assert_eq!(rst[33] & 0x04, 0x04, "TCP RST flag set");
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 1);
        assert!(
            dev_a.peer_data_rx_since(&pk_b, before_poke),
            "reject frame stamps A's data_rx_at (#279)"
        );
        let (_, rx_after) = dev_a.peer_business_traffic(&pk_b).unwrap();
        assert!(
            rx_after > rx_before,
            "reject packet passes admitted_reply on A and advances business rx"
        );

        // 2. Burst of 50 denied UDP datagrams within one second: rx_denied counts
        //    every single packet (1 + 50 = 51), while reject replies are capped by
        //    the per-peer rate limit (<= 20/s).
        for i in 0..50u16 {
            let _ = dev_a
                .send_to_peer(&pk_b, &synthetic_l4(IP_A, IP_B, true, (50000 + i, 9999), 0))
                .await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            dev_b.peer_rx_denied(&pk_a),
            51,
            "rx_denied must still count every denied packet regardless of rate limit"
        );
        let mut icmp_replies = 0usize;
        while let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(50), rx_a.recv()).await
        {
            if pkt.get(9) == Some(&1) && pkt.get(20) == Some(&3) && pkt.get(21) == Some(&13) {
                icmp_replies += 1;
            }
        }
        assert!(
            (1..=20).contains(&icmp_replies),
            "expected rate-limited ICMP Admin Prohibited replies in 1..=20, got {icmp_replies}"
        );
    }

    /// T9-2 review — a denied packet whose source the sending peer does not own
    /// (reverse-path failure) is dropped and counted but never answered: the
    /// reject would go to an address the peer does not hold.
    #[tokio::test(flavor = "multi_thread")]
    async fn t9_2_a_denied_packet_from_a_source_the_peer_does_not_own_gets_no_reject() {
        use meshharbor_remote_control::models::{PortRange, ProtocolKind};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());
        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.set_local_scope(Some(IP_A), &[]);
        dev_b.set_local_scope(Some(IP_B), &[]);

        let mut np_a_on_b = netmap_peer_for(&a, IP_A);
        np_a_on_b.ingress_rules = Some(vec![OverlayRule {
            expires_at_ms: None,
            cidr: format!("{IP_B}/32"),
            port_range: PortRange { low: 22, high: 22 },
            proto: ProtocolKind::Tcp,
        }]);
        dev_b.sync_peer_ingress(&HashMap::from([(np_a_on_b.node_id, np_a_on_b)]));

        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a.clone(), addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b.clone(), addr_a), false);
        wait_connected(&dev_a, &pk_b).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let before = Instant::now();
        tokio::time::sleep(Duration::from_millis(5)).await;

        // A source A does not own, to a port A is not granted.
        let forged = Ipv4Addr::new(100, 64, 9, 9);
        let _ = dev_a
            .send_to_peer(
                &pk_b,
                &synthetic_l4(forged, IP_B, false, (49152, 3389), 0x02),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(rx_b.try_recv().is_err(), "the packet never reaches B's TUN");
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 1, "it is counted");
        assert!(
            !dev_a.peer_data_rx_since(&pk_b, before),
            "B sends nothing back: no reject to a source the peer does not own"
        );

        // Control: the same packet from A's own address is answered.
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (49153, 3389), 0x02),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            dev_a.peer_data_rx_since(&pk_b, before),
            "the control is answered with a reject"
        );
    }

    /// A peer with NO compiled rules keeps the pre-P4 behaviour: only the coarse
    /// scope applies. This is the compatibility guarantee for a pre-P4 server
    /// and for any tenant that isn't enforcing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_without_compiled_rules_is_governed_only_by_scope() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_b.set_rpf_mode(RpfMode::Enforce);
        dev_b.set_local_scope(Some(IP_B), &["10.66.0.0/16".to_string()]);

        // Netmap entry with ingress_rules = None ⇒ no table entry at all.
        let mut peers = HashMap::new();
        let np = netmap_peer_for(&a, IP_A);
        peers.insert(np.node_id, np);
        dev_b.sync_peer_ingress(&peers);

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        wait_connected(&dev_a, &b.public.to_bytes()).await;
        let pk_b = dev_b.public().to_bytes();

        // Any port into the advertised LAN is fine — nothing narrowed it.
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_tcp(IP_A, Ipv4Addr::new(10, 66, 51, 147), 443, b"web"),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
                .await
                .is_ok(),
            "with no compiled rules only the coarse scope applies"
        );
    }

    #[tokio::test]
    async fn managed_direction_requires_route_and_local_flow_even_with_rpf_off() {
        use super::super::router::Cidr;
        let manager = WgKeypair::generate();
        let gateway = WgKeypair::generate();
        let pk = gateway.public.to_bytes();
        let local = Ipv4Addr::new(100, 64, 0, 1);
        let peer = Ipv4Addr::new(100, 64, 0, 2);
        let vip = Ipv4Addr::new(100, 127, 0, 33);
        let lan = Ipv4Addr::new(10, 20, 0, 8);
        let via_exit = Ipv4Addr::new(198, 51, 100, 8);
        let (mut dev, _rx) = WgDevice::new(manager.secret.clone());
        dev.set_local_scope(Some(local), &["192.168.5.0/24".into()]);
        dev.set_rpf_mode(RpfMode::Off);
        dev.send.0.write().unwrap().router.upsert(peer, pk);
        dev.set_service_routes(HashMap::from([(vip, vec![pk])]));
        dev.set_peer_subnets(
            pk,
            &[
                Cidr::parse("10.20.0.0/16").unwrap(),
                Cidr::parse("128.0.0.0/1").unwrap(),
            ],
        );
        let ingress = dev.ingress_for(pk, Arc::default(), Arc::default());
        let mut row = netmap_peer_for(&gateway, peer);
        row.reply_only_peer = true;
        row.allow_routed_replies = true;
        row.ingress_rules = Some(Vec::new());
        let apply = |dev: &mut WgDevice, row: &meshharbor_remote_control::signaling::NetmapPeer| {
            dev.sync_peer_ingress(&HashMap::from([(row.node_id, row.clone())]));
        };
        apply(&mut dev, &row);
        let permit = |src: Ipv4Addr, dst: Ipv4Addr, flags| {
            ingress.permits(
                src.into(),
                &synthetic_l4(src, dst, false, (443, 50001), flags),
            )
        };
        let initiate = |dev: &WgDevice, remote| {
            let packet = synthetic_l4(local, remote, false, (50001, 443), 0x02);
            dev.send.0.read().unwrap().note_outbound(&pk, &packet);
        };
        for remote in [peer, vip, lan, via_exit] {
            assert!(
                !permit(remote, local, 0x12),
                "unsolicited reply from {remote}"
            );
            initiate(&dev, remote);
            assert!(permit(remote, local, 0x12), "tracked reply from {remote}");
            assert!(!permit(remote, local, 0x02), "new SYN from {remote}");
            assert!(!permit(remote, Ipv4Addr::new(192, 168, 5, 1), 0x10));
        }
        let unrelated = Ipv4Addr::new(10, 30, 0, 9);
        initiate(&dev, unrelated);
        assert!(
            !permit(unrelated, local, 0x12),
            "source outside the approved routes"
        );
        apply(&mut dev, &row);
        assert!(
            permit(lan, local, 0x10),
            "routine refresh preserves replies"
        );

        // A more specific route moves to another authenticated peer.
        // A matching local flow cannot authorize the old exit to reply.
        let other = WgKeypair::generate().public.to_bytes();
        dev.set_peer_subnets(other, &[Cidr::parse("198.51.100.0/24").unwrap()]);
        assert!(!permit(via_exit, local, 0x10));
        dev.set_peer_subnets(other, &[]);

        // The same peer becomes a guest. Even a still-installed route and a
        // fresh local flow cannot authorize replies from behind that peer.
        row.allow_routed_replies = false;
        apply(&mut dev, &row);
        assert!(!permit(peer, local, 0x10), "old flows were discarded");
        for remote in [vip, lan, via_exit] {
            initiate(&dev, remote);
            assert!(!permit(remote, local, 0x12));
        }
        initiate(&dev, peer);
        assert!(permit(peer, local, 0x12));
    }

    /// Stage 2 External-Access Zero-Trust Containment:
    /// A peer marked `reply_only_peer == true` is UNCONDITIONALLY enforced in
    /// strict reply-only mode REGARDLESS of `RpfMode` (`Off`/`Warn`/`Enforce`)
    /// and REGARDLESS of `OverlayAclMode` (no rules / warn preview / permissive
    /// rules), across IPv4 and derived-ULA IPv6. Replies to X -> B outbound
    /// flows (TCP bare SYN, UDP, ICMPv4/ICMPv6 echo) pass; all unsolicited
    /// TCP SYN/ACK, UDP, ICMPv4/ICMPv6 echo requests, routed/forwarded traffic,
    /// and spoofed sources are dropped; and an `origin_exposure_epoch` bump
    /// immediately invalidates pre-bump `ReplyFlows`.
    #[tokio::test(flavor = "multi_thread")]
    async fn reply_only_peer_drops_unsolicited_tcp_udp_icmp_even_with_acl_off_and_admits_replies() {
        use super::super::router::derive_overlay_v6;
        use meshharbor_remote_control::models::{OverlayRule, PortRange, ProtocolKind};

        fn synthetic_icmp4(src: Ipv4Addr, dst: Ipv4Addr, ty: u8, id: u16) -> Vec<u8> {
            let total = 28usize;
            let mut p = vec![0u8; total];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            p[8] = 64;
            p[9] = 1; // ICMPv4
            p[12..16].copy_from_slice(&src.octets());
            p[16..20].copy_from_slice(&dst.octets());
            p[20] = ty;
            p[24..26].copy_from_slice(&id.to_be_bytes());
            p[26..28].copy_from_slice(&1u16.to_be_bytes());
            p
        }

        fn synthetic_v6_l4(
            src: std::net::Ipv6Addr,
            dst: std::net::Ipv6Addr,
            nh: u8,
            l4: &[u8],
        ) -> Vec<u8> {
            let mut p = vec![0u8; 40 + l4.len()];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
            p[6] = nh;
            p[7] = 64;
            p[8..24].copy_from_slice(&src.octets());
            p[24..40].copy_from_slice(&dst.octets());
            p[40..].copy_from_slice(l4);
            p
        }

        fn tcp_hdr(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
            let mut h = vec![0u8; 20];
            h[0..2].copy_from_slice(&sport.to_be_bytes());
            h[2..4].copy_from_slice(&dport.to_be_bytes());
            h[12] = 0x50;
            h[13] = flags;
            h
        }

        fn icmp6_hdr(ty: u8, id: u16) -> Vec<u8> {
            let mut h = vec![0u8; 8];
            h[0] = ty;
            h[4..6].copy_from_slice(&id.to_be_bytes());
            h[6..8].copy_from_slice(&1u16.to_be_bytes());
            h
        }

        let ip_x = IP_A;
        let ip_b = IP_B;
        let ip6_x = derive_overlay_v6(ip_x);
        let ip6_b = derive_overlay_v6(ip_b);

        for (rpf_mode, acl_kind) in [
            (RpfMode::Off, "acl_off"),
            (RpfMode::Warn, "acl_warn"),
            (RpfMode::Enforce, "acl_enforce_permissive"),
        ] {
            let x = WgKeypair::generate();
            let b = WgKeypair::generate();
            let sock_x = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let (addr_x, addr_b) = (sock_x.local_addr().unwrap(), sock_b.local_addr().unwrap());

            let (mut dev_x, mut rx_x) = WgDevice::new(x.secret.clone());
            let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
            dev_x.set_rpf_mode(rpf_mode);
            // X advertises a LAN subnet — B MUST NOT be able to route to it.
            dev_x.set_local_scope(Some(ip_x), &["10.66.0.0/16".to_string()]);
            dev_b.set_local_scope(Some(ip_b), &[]);

            let mut np_b_on_x = netmap_peer_for(&b, ip_b);
            np_b_on_x.reply_only_peer = true;
            np_b_on_x.origin_exposure_epoch = Some(1);
            match acl_kind {
                "acl_off" => {
                    np_b_on_x.ingress_rules = None;
                    np_b_on_x.ingress_rules_preview = None;
                }
                "acl_warn" => {
                    np_b_on_x.ingress_rules = None;
                    np_b_on_x.ingress_rules_preview = Some(vec![OverlayRule {
                        expires_at_ms: None,
                        cidr: "0.0.0.0/0".into(),
                        port_range: PortRange { low: 1, high: 65535 },
                        proto: ProtocolKind::Any,
                    }]);
                }
                _ => {
                    // Even if permissive rules were somehow present, reply_only_peer
                    // MUST override them to empty (`Some(&[])`).
                    np_b_on_x.ingress_rules = Some(vec![OverlayRule {
                        expires_at_ms: None,
                        cidr: "0.0.0.0/0".into(),
                        port_range: PortRange { low: 1, high: 65535 },
                        proto: ProtocolKind::Any,
                    }]);
                }
            }
            dev_x.sync_peer_ingress(&HashMap::from([(np_b_on_x.node_id, np_b_on_x.clone())]));

            let (pk_x, pk_b) = (x.public.to_bytes(), b.public.to_bytes());
            dev_x.add_peer(pk_b, ip_b, Carrier::direct(sock_x.clone(), addr_b), true);
            dev_b.add_peer(pk_x, ip_x, Carrier::direct(sock_b.clone(), addr_x), false);
            wait_connected(&dev_x, &pk_b).await;
            wait_connected(&dev_b, &pk_x).await;

            // 1. ALL unsolicited traffic from B -> X MUST be DROPPED across IPv4 & IPv6.
            let unsolicited = vec![
                // Unsolicited TCP SYN (v4)
                synthetic_l4(ip_b, ip_x, false, (40001, 22), 0x02),
                // Unsolicited TCP ACK without prior outbound SYN (v4)
                synthetic_l4(ip_b, ip_x, false, (40002, 22), 0x10),
                // Unsolicited UDP (v4)
                synthetic_l4(ip_b, ip_x, true, (50001, 5353), 0),
                // Unsolicited ICMPv4 echo request (type 8)
                synthetic_icmp4(ip_b, ip_x, 8, 99),
                // Forwarded/routed TCP SYN to LAN behind X
                synthetic_l4(ip_b, Ipv4Addr::new(10, 66, 0, 5), false, (40003, 80), 0x02),
                // Spoofed source IP even under RpfMode::Off
                synthetic_l4(Ipv4Addr::new(100, 64, 9, 9), ip_x, false, (40004, 22), 0x02),
                // Unsolicited TCP SYN (v6)
                synthetic_v6_l4(ip6_b, ip6_x, 6, &tcp_hdr(41001, 22, 0x02)),
                // Unsolicited ICMPv6 echo request (type 128)
                synthetic_v6_l4(ip6_b, ip6_x, 58, &icmp6_hdr(128, 88)),
            ];
            let denied_before = dev_x.peer_rx_denied(&pk_b);
            for pkt in &unsolicited {
                send_until_ok(&dev_b, &pk_x, pkt).await;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert!(
                rx_x.try_recv().is_err(),
                "mode={rpf_mode:?} {acl_kind}: unsolicited packet from reply_only_peer leaked to X"
            );
            assert!(
                dev_x.peer_rx_denied(&pk_b) >= denied_before + unsolicited.len() as u64,
                "mode={rpf_mode:?} {acl_kind}: every unsolicited packet must be counted as denied"
            );

            // 2. Replies to locally-initiated X -> B outbound flows MUST PASS (v4 TCP, UDP, ICMP + v6 ICMP/TCP).
            // 2a. IPv4 TCP (bare SYN from X -> SYN-ACK from B)
            send_until_ok(&dev_x, &pk_b, &synthetic_l4(ip_x, ip_b, false, (51000, 22), 0x02)).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
                    .await
                    .is_ok()
            );
            send_until_ok(&dev_b, &pk_x, &synthetic_l4(ip_b, ip_x, false, (22, 51000), 0x12)).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3), rx_x.recv())
                    .await
                    .is_ok(),
                "mode={rpf_mode:?} {acl_kind}: TCP SYN-ACK reply to X->B SYN must pass"
            );

            // 2b. IPv4 UDP
            send_until_ok(&dev_x, &pk_b, &synthetic_l4(ip_x, ip_b, true, (52000, 51820), 0)).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await;
            send_until_ok(&dev_b, &pk_x, &synthetic_l4(ip_b, ip_x, true, (51820, 52000), 0)).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3), rx_x.recv())
                    .await
                    .is_ok(),
                "mode={rpf_mode:?} {acl_kind}: UDP reply to X->B flow must pass"
            );

            // 2c. IPv4 ICMP Echo Reply
            send_until_ok(&dev_x, &pk_b, &synthetic_icmp4(ip_x, ip_b, 8, 42)).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await;
            send_until_ok(&dev_b, &pk_x, &synthetic_icmp4(ip_b, ip_x, 0, 42)).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3), rx_x.recv())
                    .await
                    .is_ok(),
                "mode={rpf_mode:?} {acl_kind}: ICMPv4 echo reply to X->B ping must pass"
            );

            // 2d. IPv6 ICMPv6 Echo Reply
            send_until_ok(
                &dev_x,
                &pk_b,
                &synthetic_v6_l4(ip6_x, ip6_b, 58, &icmp6_hdr(128, 77)),
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await;
            send_until_ok(
                &dev_b,
                &pk_x,
                &synthetic_v6_l4(ip6_b, ip6_x, 58, &icmp6_hdr(129, 77)),
            )
            .await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3), rx_x.recv())
                    .await
                    .is_ok(),
                "mode={rpf_mode:?} {acl_kind}: ICMPv6 echo reply to X->B ping must pass"
            );

            // 2e. Idempotent netmap resync with UNCHANGED `origin_exposure_epoch`
            //     MUST NOT clear active `ReplyFlows` (e.g. routine 10-minute invite sync).
            dev_x.sync_peer_ingress(&HashMap::from([(np_b_on_x.node_id, np_b_on_x.clone())]));
            send_until_ok(&dev_b, &pk_x, &synthetic_l4(ip_b, ip_x, false, (22, 51000), 0x10)).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3), rx_x.recv())
                    .await
                    .is_ok(),
                "mode={rpf_mode:?} {acl_kind}: unchanged origin_exposure_epoch must preserve active ReplyFlows"
            );

            // 3. Bumping `origin_exposure_epoch` MUST immediately invalidate pre-bump ReplyFlows!
            let mut bumped = np_b_on_x.clone();
            bumped.origin_exposure_epoch = Some(2);
            dev_x.sync_peer_ingress(&HashMap::from([(bumped.node_id, bumped)]));

            // Stale TCP ACK, UDP reply, and ICMPv4/ICMPv6 replies from pre-bump flows MUST DROP.
            send_until_ok(&dev_b, &pk_x, &synthetic_l4(ip_b, ip_x, false, (22, 51000), 0x10)).await;
            send_until_ok(&dev_b, &pk_x, &synthetic_l4(ip_b, ip_x, true, (51820, 52000), 0)).await;
            send_until_ok(&dev_b, &pk_x, &synthetic_icmp4(ip_b, ip_x, 0, 42)).await;
            send_until_ok(
                &dev_b,
                &pk_x,
                &synthetic_v6_l4(ip6_b, ip6_x, 58, &icmp6_hdr(129, 77)),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                rx_x.try_recv().is_err(),
                "mode={rpf_mode:?} {acl_kind}: pre-epoch-bump flows must be invalidated immediately"
            );

            // Fresh post-bump X -> B TCP SYN opens a new flow whose reply passes.
            send_until_ok(&dev_x, &pk_b, &synthetic_l4(ip_x, ip_b, false, (51001, 22), 0x02)).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await;
            send_until_ok(&dev_b, &pk_x, &synthetic_l4(ip_b, ip_x, false, (22, 51001), 0x12)).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3), rx_x.recv())
                    .await
                    .is_ok(),
                "mode={rpf_mode:?} {acl_kind}: fresh post-bump X->B flow reply must pass"
            );
        }
    }

    /// `off` restores the pre-P4 behaviour exactly: delivered AND not counted.
    #[tokio::test(flavor = "multi_thread")]
    async fn rpf_off_does_not_even_count() {
        let (dev_a, dev_b, mut rx_b, pk_a) = rpf_pair(RpfMode::Off).await;
        send_until_ok(
            &dev_a,
            &dev_b.public().to_bytes(),
            &synthetic_ipv4(Ipv4Addr::new(10, 66, 51, 147), IP_B, b"spoof"),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
                .await
                .is_ok(),
            "off mode must deliver"
        );
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 0);
    }

    /// T9-3 — `ingress_rules_preview` (`warn` mode) evaluates port/protocol
    /// grants WITHOUT dropping any packet and WITHOUT incrementing `rx_denied`,
    /// counting only `rx_would_deny` on packets that `enforce` would block (and
    /// never counting allowed ports or admitted replies).
    #[tokio::test(flavor = "multi_thread")]
    async fn t9_3_ingress_rules_preview_counts_rx_would_deny_without_dropping_or_touching_rx_denied()
     {
        use meshharbor_remote_control::models::{PortRange, ProtocolKind};
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_b.set_rpf_mode(RpfMode::Warn);
        dev_b.set_local_scope(Some(IP_B), &[]);
        dev_a.set_rpf_mode(RpfMode::Warn);
        dev_a.set_local_scope(Some(IP_A), &[]);

        // Wire-compatibility check: `None` omits `ingress_rules_preview` on the
        // wire, and an older peer struct without `ingress_rules_preview` ignores
        // the unknown field when `Some` is serialized.
        let mut wire_np = netmap_peer_for(&a, IP_A);
        let wire_clean = serde_json::to_string(&wire_np).unwrap();
        assert!(
            !wire_clean.contains("ingress_rules_preview"),
            "None must omit ingress_rules_preview on the wire"
        );
        wire_np.ingress_rules_preview = Some(vec![OverlayRule {
            expires_at_ms: None,
            cidr: format!("{IP_B}/32"),
            port_range: PortRange {
                low: 2222,
                high: 2222,
            },
            proto: ProtocolKind::Tcp,
        }]);
        let wire_preview = serde_json::to_string(&wire_np).unwrap();
        assert!(wire_preview.contains("ingress_rules_preview"));
        #[derive(serde::Deserialize)]
        struct OldNetmapPeer {
            node_id: meshharbor_id::ObjectId,
            #[serde(default)]
            ingress_rules: Option<Vec<OverlayRule>>,
        }
        let old_parsed: OldNetmapPeer = serde_json::from_str(&wire_preview).unwrap();
        assert_eq!(old_parsed.node_id, wire_np.node_id);
        assert!(
            old_parsed.ingress_rules.is_none(),
            "old nodes ignore ingress_rules_preview and keep ingress_rules=None (never dropping)"
        );

        let mut peers_b = HashMap::new();
        peers_b.insert(wire_np.node_id, wire_np);
        dev_b.sync_peer_ingress(&peers_b);

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        wait_connected(&dev_a, &b.public.to_bytes()).await;
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();

        // 1. Allowed TCP port 2222: delivered AND rx_would_deny stays 0.
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (40000, 2222), 0x02),
        )
        .await;
        let got_ok = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("allowed port 2222 must be delivered")
            .unwrap();
        assert_eq!(got_ok.len(), 40);
        assert_eq!(dev_b.peer_rx_would_deny(&pk_a), 0);
        assert_eq!(dev_b.peer_rx_denied(&pk_a), 0);

        // 2. Unlisted TCP port 3389: STILL delivered (`warn` never drops!),
        //    rx_denied stays 0, AND rx_would_deny increments to 1.
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, false, (40001, 3389), 0x02),
        )
        .await;
        let got_warn = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("warn mode MUST deliver unlisted port 3389 without dropping")
            .unwrap();
        assert_eq!(got_warn.len(), 40);
        assert_eq!(
            dev_b.peer_rx_denied(&pk_a),
            0,
            "warn preview must not increment rx_denied"
        );
        assert_eq!(
            dev_b.peer_rx_would_deny(&pk_a),
            1,
            "warn preview MUST increment rx_would_deny for unlisted port 3389"
        );

        // 3. Outbound UDP flow started by B -> A: A's UDP reply back to B must
        //    be recognized by ReplyFlows and NOT counted in B's rx_would_deny.
        send_until_ok(
            &dev_b,
            &pk_a,
            &synthetic_l4(IP_B, IP_A, true, (55000, 5353), 0),
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
            .await
            .expect("A receives B's UDP query");
        send_until_ok(
            &dev_a,
            &pk_b,
            &synthetic_l4(IP_A, IP_B, true, (5353, 55000), 0),
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("B receives A's UDP reply");
        assert_eq!(
            dev_b.peer_rx_would_deny(&pk_a),
            1,
            "admitted reply to B's own outbound UDP flow must not increment rx_would_deny"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wg_handshake_and_data_over_direct_udp() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );

        wait_connected(&dev_a, &b.public.to_bytes()).await;

        let pkt = synthetic_ipv4(IP_A, IP_B, b"hello-over-direct-wg");
        send_until_ok(&dev_a, &b.public.to_bytes(), &pkt).await;

        let got = tokio::time::timeout(Duration::from_secs(15), rx_b.recv())
            .await
            .expect("B did not receive a decrypted packet in time")
            .expect("tun channel closed");
        assert_eq!(got, pkt, "decrypted IP packet must arrive intact");
    }

    /// Phase C — `peer_handshake_done` latches once the WG session establishes
    /// (the lock-free signal the srflx/public health deadline reads). Unknown
    /// peers report `None`; a fresh peer reports `Some(false)` until the
    /// handshake completes, then `Some(true)` on BOTH the initiator and the
    /// responder (each sets it from an inbound packet).
    /// F2 — a STANDBY copy is taken into the peer's session through the ingress
    /// gate and reaches the TUN, while the data rx counter the business scout
    /// reads stays untouched; the same copy again (a replay) is dropped.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_standby_copy_reaches_the_tun_without_counting_as_carrier_rx() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());
        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a.clone(), addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b.clone(), addr_a), false);
        wait_connected(&dev_a, &pk_b).await;

        let mux_b = crate::transport::derp::DerpMux::new(pk_b).0;
        assert!(dev_b.attach_standby_sink(&pk_a, mux_b.standby_route(pk_a), None));
        // One packet A's session seals that travels ONLY as a standby copy.
        let pkt = synthetic_ipv4(IP_A, IP_B, b"standby-copy");
        let mut wire = vec![0u8; WG_BUF];
        let n = {
            let mut t = dev_a.peers[&pk_b].tunn.lock().await;
            match t.encapsulate(&pkt, &mut wire) {
                TunnResult::WriteToNetwork(b) => b.len(),
                other => panic!("expected WriteToNetwork, got {other:?}"),
            }
        };
        assert_eq!(wire[0], 4, "WG data");
        let rx_before = dev_b.peers[&pk_a].stats.rx.load(Ordering::Relaxed);
        let mut frame = pk_a.to_vec();
        frame.extend_from_slice(crate::transport::derp::STANDBY_MAGIC);
        frame.extend_from_slice(&wire[..n]);

        mux_b.deliver(&frame);
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("the copy reaches B's TUN")
            .expect("tun channel open");
        assert_eq!(got, pkt);
        assert_eq!(
            dev_b.peers[&pk_a].stats.rx.load(Ordering::Relaxed),
            rx_before,
            "a copy is not carrier rx"
        );
        mux_b.deliver(&frame);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), rx_b.recv())
                .await
                .is_err(),
            "a replayed copy is dropped"
        );
    }

    /// F6 — the exact unanswered clock: the first business send after a
    /// receive stamps it, later sends leave it, a receive clears it.
    #[test]
    fn the_unanswered_clock_starts_at_the_first_send_after_a_receive() {
        let s = PeerStats::default();
        assert_eq!(s.biz_unanswered_since.load(Ordering::Relaxed), 0);
        s.note_business_tx(0);
        assert_eq!(
            s.biz_unanswered_since.load(Ordering::Relaxed),
            0,
            "nothing sent"
        );
        s.note_business_tx(1);
        let first = s.biz_unanswered_since.load(Ordering::Relaxed);
        assert_ne!(first, 0, "stamped by the first send");
        std::thread::sleep(Duration::from_millis(5));
        s.note_business_tx(3);
        assert_eq!(
            s.biz_unanswered_since.load(Ordering::Relaxed),
            first,
            "the OLDEST unanswered send keeps the stamp"
        );
        assert_eq!(s.tx_attempted.load(Ordering::Relaxed), 4);
        s.note_business_rx();
        assert_eq!(
            s.biz_unanswered_since.load(Ordering::Relaxed),
            0,
            "answered"
        );
        assert_eq!(s.rx.load(Ordering::Relaxed), 1);
    }

    /// F6 — a reciprocal window opens once per holdoff, arms the tee itself,
    /// and a second copy inside the holdoff opens nothing: two healthy ends
    /// cannot keep each other copying.
    #[test]
    fn a_reciprocal_window_opens_once_per_holdoff() {
        let tee = StandbyTee::default();
        let mux = crate::transport::derp::DerpMux::new([1; 32]).0;
        // The stamps are ms on the process clock, where 0 means "never":
        // step off its first milliseconds so `1` below is in the past.
        let _ = mono_ms_now();
        std::thread::sleep(Duration::from_millis(5));
        assert!(!tee.reciprocal() && !tee.armed());
        assert!(tee.reciprocate(&mux, [2; 32]));
        assert!(tee.reciprocal() && tee.armed(), "copies back at once");
        assert!(
            !tee.reciprocate(&mux, [2; 32]),
            "one window per holdoff, however many copies arrive"
        );
        // The window lapses; the holdoff has not.
        tee.recip_until.store(1, Ordering::Relaxed);
        assert!(!tee.reciprocal());
        assert!(!tee.reciprocate(&mux, [2; 32]), "still inside the holdoff");
        const { assert!(STANDBY_RECIP_WINDOW_MS < STANDBY_RECIP_HOLDOFF_MS) };
        // Never opened (or long enough ago): it may open again.
        tee.recip_opened.store(0, Ordering::Relaxed);
        assert!(tee.reciprocate(&mux, [2; 32]));
    }

    /// Item 3 — a live session moved onto a relay carrier IN PLACE keeps
    /// carrying data, and needs no handshake to do it: the relay here drops
    /// every handshake frame, so a REPLACED peer (a new `Tunn`) could never
    /// pass a packet through it. The three states a real fall goes through:
    ///
    /// 1. A has fallen and B is still direct: A's plain `/derp` data reaches
    ///    B's session through B's standby sink; B, hearing A on `/derp` ahead
    ///    of anything direct, copies back at once (F6); and B's copies reach
    ///    A's session through the sink A kept, counted as carrier rx now;
    /// 2. B falls too: plain data both ways over the two relay carriers;
    /// 3. only a direct peer with a live session is ever moved.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rehomed_session_carries_data_with_no_new_handshake() {
        use crate::transport::derp::{DerpMux, STANDBY_MAGIC};
        async fn expect(rx: &mut mpsc::Receiver<Vec<u8>>, want: &[u8], why: &str) {
            let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("nothing arrived: {why}"))
                .expect("tun channel open");
            assert_eq!(got, want, "{why}");
        }
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());
        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a.clone(), addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b.clone(), addr_a), false);
        wait_connected(&dev_a, &pk_b).await;
        wait_connected(&dev_b, &pk_a).await;

        // The two nodes' `/derp` muxes, joined by a relay that carries data
        // and standby copies but never a handshake.
        let (mux_a, out_a) = DerpMux::new(pk_a);
        let (mux_b, out_b) = DerpMux::new(pk_b);
        let lost_handshakes = Arc::new(AtomicU64::new(0));
        for (from, mut out, to) in [(pk_a, out_a, mux_b.clone()), (pk_b, out_b, mux_a.clone())] {
            let lost = lost_handshakes.clone();
            tokio::spawn(async move {
                while let Some((_, frame)) = out.recv().await {
                    let payload = &frame[32..];
                    let wg = payload
                        .strip_prefix(STANDBY_MAGIC.as_slice())
                        .unwrap_or(payload);
                    if matches!(wg.first(), Some(1 | 2)) {
                        lost.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let mut inbound = from.to_vec();
                    inbound.extend_from_slice(payload);
                    to.deliver(&inbound);
                }
            });
        }
        assert!(dev_a.attach_standby_sink(&pk_b, mux_a.standby_route(pk_b), Some(mux_a.clone())));
        assert!(dev_b.attach_standby_sink(&pk_a, mux_b.standby_route(pk_a), Some(mux_b.clone())));
        let derp = |mux: &Arc<DerpMux>, peer: [u8; 32]| {
            let conn = mux.conn_for(peer);
            let dst = conn.synth_peer();
            Carrier::relay(Arc::new(conn), dst)
        };

        // 3. Nothing to move: an unknown peer, and a "relay" that is direct.
        assert!(
            !dev_a
                .rehome_peer_onto_relay(&[9; 32], derp(&mux_a, [9; 32]), false)
                .await
        );
        assert!(
            !dev_a
                .rehome_peer_onto_relay(&pk_b, Carrier::direct(sock_a.clone(), addr_b), false)
                .await
        );

        // 1. A falls in place; its fresh handshake is lost on this relay.
        let tunn_a = Arc::as_ptr(&dev_a.peers[&pk_b].tunn);
        assert!(
            dev_a
                .rehome_peer_onto_relay(&pk_b, derp(&mux_a, pk_b), true)
                .await
        );
        dev_a.set_peer_relay_role(&pk_b, true, false);
        assert_eq!(
            Arc::as_ptr(&dev_a.peers[&pk_b].tunn),
            tunn_a,
            "the session keeps its Tunn"
        );
        assert!(!dev_a.peers[&pk_b].carrier.is_direct());
        assert!(dev_a.has_standby_sink(&pk_b), "the sink survives the swap");
        let p1 = synthetic_ipv4(IP_A, IP_B, b"a-fell-first");
        assert!(
            dev_a.send_to_peer(&pk_b, &p1).await,
            "the session still seals"
        );
        expect(
            &mut rx_b,
            &p1,
            "A's plain /derp data reaches B's session through B's standby sink",
        )
        .await;
        // B, still on its direct carrier, heard A on /derp ahead of anything
        // direct, so it copies back without being told (F6).
        assert!(
            dev_b.peer_standby_reciprocal(&pk_a),
            "a copy that beat its direct original opens B's reciprocal window"
        );
        let rx_before = dev_a.peers[&pk_b].stats.rx.load(Ordering::Relaxed);
        let p2 = synthetic_ipv4(IP_B, IP_A, b"b-still-copies");
        assert!(dev_b.send_to_peer(&pk_a, &p2).await);
        expect(&mut rx_a, &p2, "B's copy reaches A through the sink A kept").await;
        assert!(
            dev_a.peers[&pk_b].stats.rx.load(Ordering::Relaxed) > rx_before,
            "on a /derp-homed session a copy is carrier rx"
        );
        assert!(
            !dev_a.peer_standby_reciprocal(&pk_b),
            "a session that rides /derp itself has nothing to copy back"
        );

        // 2. B falls too: plain frames both ways, carrier to carrier.
        assert!(
            dev_b
                .rehome_peer_onto_relay(&pk_a, derp(&mux_b, pk_a), false)
                .await
        );
        dev_b.set_peer_relay_role(&pk_a, true, false);
        let p3 = synthetic_ipv4(IP_A, IP_B, b"both-on-derp-ab");
        assert!(dev_a.send_to_peer(&pk_b, &p3).await);
        expect(&mut rx_b, &p3, "A→B over the two relay carriers").await;
        let p4 = synthetic_ipv4(IP_B, IP_A, b"both-on-derp-ba");
        assert!(dev_b.send_to_peer(&pk_a, &p4).await);
        expect(&mut rx_a, &p4, "B→A over the two relay carriers").await;
        // A relay-to-relay move keeps the session as well (the floor giving
        // way to another relay link): B onto a second conn of the same mux.
        let tunn_b = Arc::as_ptr(&dev_b.peers[&pk_a].tunn);
        assert!(
            dev_b
                .rehome_peer_onto_relay(&pk_a, derp(&mux_b, pk_a), false)
                .await
        );
        assert_eq!(Arc::as_ptr(&dev_b.peers[&pk_a].tunn), tunn_b);
        let p5 = synthetic_ipv4(IP_A, IP_B, b"relay-to-relay");
        assert!(dev_a.send_to_peer(&pk_b, &p5).await);
        expect(&mut rx_b, &p5, "the moved session still hears A").await;
        for _ in 0..50 {
            if lost_handshakes.load(Ordering::Relaxed) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            lost_handshakes.load(Ordering::Relaxed) > 0,
            "the initiating end did start a fresh handshake over the relay"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn peer_handshake_done_latches_on_session_establish() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, _rx_b) = WgDevice::new(b.secret.clone());

        // Unknown peer → None.
        assert_eq!(dev_a.peer_handshake_done(&b.public.to_bytes()), None);

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );

        // Freshly added, pre-handshake → Some(false).
        assert_eq!(dev_a.peer_handshake_done(&b.public.to_bytes()), Some(false));

        wait_connected(&dev_a, &b.public.to_bytes()).await;
        wait_connected(&dev_b, &a.public.to_bytes()).await;

        // Both ends latch true (each established via an inbound packet).
        assert_eq!(dev_a.peer_handshake_done(&b.public.to_bytes()), Some(true));
        assert_eq!(dev_b.peer_handshake_done(&a.public.to_bytes()), Some(true));
    }

    /// rc.134 — one HUB device serves TWO peers over a SINGLE shared socket
    /// (the source-address demux). Proves N direct peers coexist without the
    /// per-peer-recv-loop race the old "one direct peer" cap worked around:
    /// both handshakes complete and the hub's data reaches the correct peer.
    #[tokio::test(flavor = "multi_thread")]
    async fn shared_direct_socket_demuxes_multiple_peers() {
        const IP_C: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 3);
        let hub = WgKeypair::generate();
        let b = WgKeypair::generate();
        let c = WgKeypair::generate();

        let hub_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_c = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let hub_addr = hub_sock.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let addr_c = sock_c.local_addr().unwrap();

        let (mut dev_hub, _rx_hub) = WgDevice::new(hub.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let (mut dev_c, mut rx_c) = WgDevice::new(c.secret.clone());

        // Hub: BOTH peers over the ONE shared socket (inbound demuxed by src).
        dev_hub.ensure_direct_demux(hub_sock.clone());
        dev_hub
            .add_direct_peer(hub_sock.clone(), b.public.to_bytes(), IP_B, addr_b, true)
            .await;
        dev_hub
            .add_direct_peer(hub_sock.clone(), c.public.to_bytes(), IP_C, addr_c, true)
            .await;

        // Peers: dedicated sockets, respond to the hub's initiation.
        dev_b.add_peer(
            hub.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), hub_addr),
            false,
        );
        dev_c.add_peer(
            hub.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_c.clone(), hub_addr),
            false,
        );

        // Both handshakes complete THROUGH the one shared socket — the hub's
        // demux routed each peer's response to the right Tunn.
        wait_connected(&dev_hub, &b.public.to_bytes()).await;
        wait_connected(&dev_hub, &c.public.to_bytes()).await;

        // And the hub's data reaches the correct peer (no cross-talk).
        let pkt_b = synthetic_ipv4(IP_A, IP_B, b"hub-to-b");
        send_until_ok(&dev_hub, &b.public.to_bytes(), &pkt_b).await;
        let got_b = tokio::time::timeout(Duration::from_secs(15), rx_b.recv())
            .await
            .expect("B did not receive its packet")
            .expect("tun channel closed");
        assert_eq!(got_b, pkt_b);

        let pkt_c = synthetic_ipv4(IP_A, IP_C, b"hub-to-c");
        send_until_ok(&dev_hub, &c.public.to_bytes(), &pkt_c).await;
        let got_c = tokio::time::timeout(Duration::from_secs(15), rx_c.recv())
            .await
            .expect("C did not receive its packet")
            .expect("tun channel closed");
        assert_eq!(got_c, pkt_c);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wg_handshake_and_data_over_relay_conn() {
        use crate::transport::relay::UdpRelayConn;

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        // Drive the carrier through the `RelayConn` trait (the same trait
        // a coturn `TurnRelayConn` implements) to prove boringtun rides
        // it directly — no `RelayUdpSocket` quinn wrapper.
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let conn_a: Arc<dyn RelayConn> = Arc::new(UdpRelayConn(sock_a));
        let conn_b: Arc<dyn RelayConn> = Arc::new(UdpRelayConn(sock_b));

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(conn_a, addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::relay(conn_b, addr_a),
            false,
        );

        wait_connected(&dev_a, &b.public.to_bytes()).await;

        let pkt = synthetic_ipv4(IP_A, IP_B, b"hello-over-relay-wg");
        send_until_ok(&dev_a, &b.public.to_bytes(), &pkt).await;

        let got = tokio::time::timeout(Duration::from_secs(15), rx_b.recv())
            .await
            .expect("B did not receive a decrypted packet in time")
            .expect("tun channel closed");
        assert_eq!(
            got, pkt,
            "decrypted IP packet must arrive over the relay carrier"
        );
    }

    /// DERP carrier: two nodes carry WG over a pubkey-addressed relay with NO
    /// UDP anywhere (the both-UDP-blocked tier). Mirrors
    /// `wg_handshake_and_data_over_relay_conn`, but each side's `RelayConn` is a
    /// `DerpConn` fed by a `DerpMux`, and a mock in-process relay plays the
    /// server (`crate::ws::derp`): read a node's outbound `[dst||payload]`,
    /// deliver `[src||payload]` to the dst's mux. Proves RAW WG rides DERP both
    /// ways — the pubkey pinning makes the recv-source discard harmless.
    #[tokio::test(flavor = "multi_thread")]
    async fn wg_handshake_and_data_over_derp() {
        use crate::transport::derp::DerpMux;

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let a_pk = a.public.to_bytes();
        let b_pk = b.public.to_bytes();

        let (mux_a, mut a_out) = DerpMux::new(a_pk);
        let (mux_b, mut b_out) = DerpMux::new(b_pk);

        // Mock relay A→B: A frames [B||payload]; deliver to B as [A||payload].
        {
            let mux_b = Arc::clone(&mux_b);
            tokio::spawn(async move {
                while let Some((_queued_at, frame)) = a_out.recv().await {
                    let mut out = a_pk.to_vec();
                    out.extend_from_slice(&frame[32..]);
                    mux_b.deliver(&out);
                }
            });
        }
        // Mock relay B→A.
        {
            let mux_a = Arc::clone(&mux_a);
            tokio::spawn(async move {
                while let Some((_queued_at, frame)) = b_out.recv().await {
                    let mut out = b_pk.to_vec();
                    out.extend_from_slice(&frame[32..]);
                    mux_a.deliver(&out);
                }
            });
        }

        let conn_a: Arc<dyn RelayConn> = Arc::new(mux_a.conn_for(b_pk));
        let conn_b: Arc<dyn RelayConn> = Arc::new(mux_b.conn_for(a_pk));

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        // Synthetic dsts — `DerpConn` is pubkey-addressed and ignores them.
        let dst_b: SocketAddr = "100.64.0.2:51820".parse().unwrap();
        let dst_a: SocketAddr = "100.64.0.1:51820".parse().unwrap();

        dev_a.add_peer(b_pk, IP_B, Carrier::relay(conn_a, dst_b), true);
        dev_b.add_peer(a_pk, IP_A, Carrier::relay(conn_b, dst_a), false);

        wait_connected(&dev_a, &b_pk).await;

        let pkt = synthetic_ipv4(IP_A, IP_B, b"hello-over-derp");
        send_until_ok(&dev_a, &b_pk, &pkt).await;

        let got = tokio::time::timeout(Duration::from_secs(15), rx_b.recv())
            .await
            .expect("B did not receive a decrypted packet over DERP in time")
            .expect("tun channel closed");
        assert_eq!(
            got, pkt,
            "decrypted IP packet must arrive over the DERP carrier"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wg_handshake_and_data_over_quic_relay() {
        use crate::transport::relay::UdpRelayConn;

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let conn_a: Arc<dyn RelayConn> = Arc::new(UdpRelayConn(sock_a));
        let conn_b: Arc<dyn RelayConn> = Arc::new(UdpRelayConn(sock_b));

        // Same deterministic role rule as `install_ready`: the smaller pubkey is
        // BOTH the WG initiator AND the QUIC server. Build both carriers
        // CONCURRENTLY — the server's `accept()` blocks on the client's dial.
        let a_is_server = a.public.to_bytes() < b.public.to_bytes();
        let (car_a, car_b) = tokio::join!(
            Carrier::quic_relay(conn_a, addr_b, a_is_server, 1312, Duration::from_secs(10)),
            Carrier::quic_relay(conn_b, addr_a, !a_is_server, 1312, Duration::from_secs(10)),
        );
        let car_a = car_a.expect("A: QUIC-over-relay carrier");
        let car_b = car_b.expect("B: QUIC-over-relay carrier");

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        dev_a.add_peer(b.public.to_bytes(), IP_B, car_a, a_is_server);
        dev_b.add_peer(a.public.to_bytes(), IP_A, car_b, !a_is_server);

        wait_connected(&dev_a, &b.public.to_bytes()).await;

        // A → B
        let pkt_ab = synthetic_ipv4(IP_A, IP_B, b"hello-over-quic-relay");
        send_until_ok(&dev_a, &b.public.to_bytes(), &pkt_ab).await;
        let got_b = tokio::time::timeout(Duration::from_secs(15), rx_b.recv())
            .await
            .expect("B did not receive a decrypted packet over QUIC")
            .expect("tun channel closed");
        assert_eq!(got_b, pkt_ab);

        // B → A (bidirectional over the same QUIC datagram carrier)
        let pkt_ba = synthetic_ipv4(IP_B, IP_A, b"reply-over-quic-relay");
        send_until_ok(&dev_b, &a.public.to_bytes(), &pkt_ba).await;
        let got_a = tokio::time::timeout(Duration::from_secs(15), rx_a.recv())
            .await
            .expect("A did not receive a decrypted packet over QUIC")
            .expect("tun channel closed");
        assert_eq!(got_a, pkt_ba);
    }

    /// A `RelayConn` that models **coturn's PERMISSION rule**: an allocation
    /// only receives datagrams from a peer **IP** it has previously SENT to
    /// (coturn installs a permission on send, then drops inbound from any peer
    /// it has no permission for). A plain [`UdpRelayConn`] can't reproduce the
    /// cross-NAT relay deadlock because it has no such gate — this can.
    ///
    /// **Permissions are IP-only** (RFC 8656 §9 — the port is ignored; verified
    /// in webrtc-rs `turn` client `permission.rs` + server `allocation/mod.rs`).
    /// This is load-bearing for Phase D single-relay: a symmetric-NAT dialer's
    /// source PORT varies per destination, but the anchor's permission (keyed by
    /// the dialer's IP) still matches — so a permit installed by sending to one
    /// port accepts inbound from the SAME IP on a DIFFERENT port. Keying by full
    /// `SocketAddr` (the pre-fix bug) would wrongly drop it.
    struct PermissionedRelayConn {
        sock: UdpSocket,
        permitted: std::sync::Mutex<std::collections::HashSet<std::net::IpAddr>>,
    }
    impl PermissionedRelayConn {
        fn new(sock: UdpSocket) -> Self {
            Self {
                sock,
                permitted: std::sync::Mutex::new(std::collections::HashSet::new()),
            }
        }
    }
    #[async_trait::async_trait]
    impl RelayConn for PermissionedRelayConn {
        async fn send_to(&self, buf: &[u8], dst: std::net::SocketAddr) -> std::io::Result<usize> {
            // Sending to a peer opens (permits) its IP — exactly coturn's
            // CreatePermission-on-send behaviour (IP-only, port ignored).
            self.permitted.lock().unwrap().insert(dst.ip());
            self.sock.send_to(buf, dst).await
        }
        async fn recv_from(
            &self,
            buf: &mut [u8],
        ) -> std::io::Result<(usize, std::net::SocketAddr)> {
            loop {
                let (n, src) = self.sock.recv_from(buf).await?;
                if self.permitted.lock().unwrap().contains(&src.ip()) {
                    return Ok((n, src));
                }
                // Unpermitted peer IP → coturn drops it. Keep waiting.
            }
        }
        fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
            self.sock.local_addr()
        }
    }

    /// rc.199 regression — reproduces the cross-NAT relay deadlock and proves
    /// the mutual permission bootstrap fixes it. With coturn's permission model
    /// (`PermissionedRelayConn`) and a SINGLE WG initiator (the relay's rule),
    /// the passive responder never sends first → never permits the initiator →
    /// coturn drops the INIT → `HANDSHAKE(REKEY_TIMEOUT)` forever. `install_ready`
    /// now sends a stray `\x00` from BOTH ends before the handshake; here we
    /// prove (1) it deadlocks WITHOUT the bootstrap and (2) completes WITH it.
    #[tokio::test(flavor = "multi_thread")]
    async fn relay_wg_deadlocks_without_permission_bootstrap_and_works_with_it() {
        // ── (1) WITHOUT the bootstrap: single initiator deadlocks. ──
        {
            let a = WgKeypair::generate();
            let b = WgKeypair::generate();
            let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr_a = sock_a.local_addr().unwrap();
            let addr_b = sock_b.local_addr().unwrap();
            let conn_a: Arc<dyn RelayConn> = Arc::new(PermissionedRelayConn::new(sock_a));
            let conn_b: Arc<dyn RelayConn> = Arc::new(PermissionedRelayConn::new(sock_b));
            let a_init = a.public.to_bytes() < b.public.to_bytes();
            let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
            let (mut dev_b, _rx_b) = WgDevice::new(b.secret.clone());
            // Single initiator (the smaller pubkey), exactly like install_ready.
            dev_a.add_peer(
                b.public.to_bytes(),
                IP_B,
                Carrier::relay(conn_a, addr_b),
                a_init,
            );
            dev_b.add_peer(
                a.public.to_bytes(),
                IP_A,
                Carrier::relay(conn_b, addr_a),
                !a_init,
            );
            let initiator = if a_init { &dev_a } else { &dev_b };
            let peer = if a_init {
                b.public.to_bytes()
            } else {
                a.public.to_bytes()
            };
            // Must NOT connect: the responder's allocation never permits the
            // initiator, so coturn drops every INIT.
            let connected =
                tokio::time::timeout(Duration::from_secs(3), wait_connected(initiator, &peer))
                    .await
                    .is_ok();
            assert!(
                !connected,
                "single-initiator relay must DEADLOCK without the permission bootstrap"
            );
        }
        // ── (2) WITH the mutual bootstrap: the handshake completes. ──
        {
            let a = WgKeypair::generate();
            let b = WgKeypair::generate();
            let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr_a = sock_a.local_addr().unwrap();
            let addr_b = sock_b.local_addr().unwrap();
            let conn_a: Arc<dyn RelayConn> = Arc::new(PermissionedRelayConn::new(sock_a));
            let conn_b: Arc<dyn RelayConn> = Arc::new(PermissionedRelayConn::new(sock_b));
            // The rc.199 fix: BOTH ends bootstrap their coturn permission before
            // the handshake (what install_ready now does for every relay carrier).
            conn_a.send_to(b"\x00", addr_b).await.unwrap();
            conn_b.send_to(b"\x00", addr_a).await.unwrap();
            let a_init = a.public.to_bytes() < b.public.to_bytes();
            let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
            let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
            // Register both, single initiator (exactly install_ready's rule).
            dev_a.add_peer(
                b.public.to_bytes(),
                IP_B,
                Carrier::relay(conn_a, addr_b),
                a_init,
            );
            dev_b.add_peer(
                a.public.to_bytes(),
                IP_A,
                Carrier::relay(conn_b, addr_a),
                !a_init,
            );
            // A → B completes now that both permissions are open.
            wait_connected(&dev_a, &b.public.to_bytes()).await;
            let pkt = synthetic_ipv4(IP_A, IP_B, b"relay-after-bootstrap");
            send_until_ok(&dev_a, &b.public.to_bytes(), &pkt).await;
            let got = tokio::time::timeout(Duration::from_secs(15), rx_b.recv())
                .await
                .expect("B did not receive a decrypted packet after the bootstrap")
                .expect("tun channel closed");
            assert_eq!(
                got, pkt,
                "handshake + data must flow once both ends bootstrap"
            );
        }
    }

    /// Phase D single-relay — WG completes over ONE coturn allocation with a RAW
    /// dialer whose source PORT differs from the port the anchor permitted (the
    /// symmetric-NAT-safe path). The ANCHOR (smaller pubkey) is the QUIC server
    /// over a `PermissionedRelayConn` (its "allocation"), permitting only the
    /// dialer's IP via a send to a DIFFERENT port (9); the DIALER (larger pubkey)
    /// is the QUIC client over a plain `UdpRelayConn` (no allocation) dialing the
    /// anchor's relayed addr. IP-only permission ⇒ the dialer's real-port traffic
    /// is accepted and WG handshakes + data flows both ways — no both-allocate
    /// hairpin, one permission. This is the wg-level guard for V-D1 (which proved
    /// the same live over coturn).
    #[tokio::test(flavor = "multi_thread")]
    async fn wg_single_relay_symmetric_over_quic() {
        use crate::transport::relay::UdpRelayConn;

        // Anchor = smaller pubkey, dialer = larger (the single-relay role rule,
        // which == install_ready's existing am_server/initiate rule, so v1 needs
        // no role decoupling).
        let (anchor, dialer) = {
            let k1 = WgKeypair::generate();
            let k2 = WgKeypair::generate();
            if k1.public.to_bytes() < k2.public.to_bytes() {
                (k1, k2)
            } else {
                (k2, k1)
            }
        };

        let sock_anchor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_dialer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r_anchor = sock_anchor.local_addr().unwrap(); // relayed addr the dialer dials
        let addr_dialer = sock_dialer.local_addr().unwrap();

        // Anchor's "allocation" enforces IP-only permissions; the dialer is a
        // plain raw socket (no allocation).
        let conn_anchor: Arc<dyn RelayConn> = Arc::new(PermissionedRelayConn::new(sock_anchor));
        let conn_dialer: Arc<dyn RelayConn> = Arc::new(UdpRelayConn(sock_dialer));

        // The anchor permits the dialer's IP by sending its \x00 bootstrap to a
        // DIFFERENT port than the dialer's real one (a live dummy socket, so no
        // ICMP-unreachable poisons the anchor's recv on Windows) — modelling a
        // symmetric NAT where coturn observes a port the advertised srflx didn't
        // name. IP-only permission ⇒ the dialer's real-port traffic is still
        // accepted (permit port ≠ accept port, same IP).
        let _permit_dummy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let permit_target = _permit_dummy.local_addr().unwrap();
        assert_ne!(
            permit_target.port(),
            addr_dialer.port(),
            "permit port must differ from the dialer's real port to prove IP-only"
        );

        // Anchor = QUIC server + WG initiator; dialer = QUIC client + responder.
        // Build concurrently — the server's accept() blocks on the client's dial.
        let (car_anchor, car_dialer) = tokio::join!(
            Carrier::quic_relay(
                conn_anchor,
                permit_target,
                true,
                1312,
                Duration::from_secs(10)
            ),
            Carrier::quic_relay(conn_dialer, r_anchor, false, 1312, Duration::from_secs(10)),
        );
        let car_anchor = car_anchor.expect("anchor: QUIC-over-single-relay carrier");
        let car_dialer = car_dialer.expect("dialer: QUIC-over-single-relay carrier");

        let (mut dev_anchor, mut rx_anchor) = WgDevice::new(anchor.secret.clone());
        let (mut dev_dialer, mut rx_dialer) = WgDevice::new(dialer.secret.clone());

        dev_anchor.add_peer(dialer.public.to_bytes(), IP_B, car_anchor, true);
        dev_dialer.add_peer(anchor.public.to_bytes(), IP_A, car_dialer, false);

        wait_connected(&dev_anchor, &dialer.public.to_bytes()).await;

        // anchor → dialer
        let pkt_ad = synthetic_ipv4(IP_A, IP_B, b"hello-single-relay");
        send_until_ok(&dev_anchor, &dialer.public.to_bytes(), &pkt_ad).await;
        let got_d = tokio::time::timeout(Duration::from_secs(15), rx_dialer.recv())
            .await
            .expect("dialer received no decrypted packet")
            .expect("tun channel closed");
        assert_eq!(got_d, pkt_ad);

        // dialer → anchor (bidirectional over the single-relay carrier)
        let pkt_da = synthetic_ipv4(IP_B, IP_A, b"reply-single-relay");
        send_until_ok(&dev_dialer, &anchor.public.to_bytes(), &pkt_da).await;
        let got_a = tokio::time::timeout(Duration::from_secs(15), rx_anchor.recv())
            .await
            .expect("anchor received no decrypted packet")
            .expect("tun channel closed");
        assert_eq!(got_a, pkt_da);
    }

    // ───────────── LIVE coturn smoke (two real TURN allocations) ─────────────
    //
    // Mirrors `relay::turn_tests::relay_against_real_coturn_udp`: two WG
    // devices, each riding its own coturn allocation, complete a
    // handshake + round-trip a packet over the live cluster. `#[ignore]`
    // + env-gated. Provide:
    //   MESHHARBOR_TEST_TURN_HOST   = coturn.meshharbor.itachi.fans
    //   MESHHARBOR_TEST_TURN_SECRET = coturn's static-auth-secret
    // and run on a host with outbound UDP/3478 (or TCP/443 for the TURNS
    // variant) to coturn:
    //   cargo test -p meshharbor-tunnel-core --features overlay --ignored wg_against_real_coturn

    fn live_coturn_creds(
        url_fmt: impl Fn(&str) -> Vec<String>,
    ) -> Option<(Vec<String>, String, String)> {
        let host = std::env::var("MESHHARBOR_TEST_TURN_HOST").ok()?;
        let secret = std::env::var("MESHHARBOR_TEST_TURN_SECRET").ok()?;
        let cfg = meshharbor_remote_control::turn_creds::TurnConfig {
            workers: vec![],
            urls: url_fmt(&host),
            shared_secret: secret,
            ttl_secs: 600,
        };
        let ice = cfg.issue("wg-coturn-smoke");
        Some((ice.urls, ice.username?, ice.credential?))
    }

    async fn wg_over_two_live_allocations(urls: &[String], user: &str, cred: &str) {
        use crate::transport::relay::allocate_relay_from_ice;

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();

        let relay_a = allocate_relay_from_ice(urls, user, cred)
            .await
            .expect("device A relay allocate (live coturn)");
        let relay_b = allocate_relay_from_ice(urls, user, cred)
            .await
            .expect("device B relay allocate (live coturn)");
        let r_a = relay_a.local_addr().unwrap();
        let r_b = relay_b.local_addr().unwrap();
        assert_ne!(r_a, r_b, "two allocations get distinct relay addrs");

        // Mutual TURN-permission bootstrap (one stray datagram each way).
        relay_a.send_to(b"\x00", r_b).await.unwrap();
        relay_b.send_to(b"\x00", r_a).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(Arc::new(relay_a), r_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::relay(Arc::new(relay_b), r_a),
            false,
        );

        wait_connected(&dev_a, &b.public.to_bytes()).await;
        let pkt = synthetic_ipv4(IP_A, IP_B, b"hello-over-coturn-wg");
        send_until_ok(&dev_a, &b.public.to_bytes(), &pkt).await;

        let got = tokio::time::timeout(Duration::from_secs(30), rx_b.recv())
            .await
            .expect("B did not receive a decrypted packet over coturn in time")
            .expect("tun channel closed");
        assert_eq!(got, pkt, "WG packet must round-trip over live coturn");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "hits live coturn; set MESHHARBOR_TEST_TURN_HOST + MESHHARBOR_TEST_TURN_SECRET"]
    async fn wg_against_real_coturn_udp() {
        let Some((urls, user, cred)) =
            live_coturn_creds(|h| vec![format!("turn:{h}:3478?transport=udp")])
        else {
            eprintln!("SKIP wg_against_real_coturn_udp: env unset");
            return;
        };
        wg_over_two_live_allocations(&urls, &user, &cred).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "hits live coturn over TLS/TCP; set MESHHARBOR_TEST_TURN_HOST + MESHHARBOR_TEST_TURN_SECRET"]
    async fn wg_against_real_coturn_turns_tcp() {
        let Some((urls, user, cred)) =
            live_coturn_creds(|h| vec![format!("turns:{h}:443?transport=tcp")])
        else {
            eprintln!("SKIP wg_against_real_coturn_turns_tcp: env unset");
            return;
        };
        wg_over_two_live_allocations(&urls, &user, &cred).await;
    }

    /// ROOT-CAUSE DIAG for the both-allocate `REKEY_TIMEOUT`: full WG over TWO
    /// allocations pinned to the SAME worker (`MESHHARBOR_TEST_TURN_WORKER`). The
    /// raw relay-to-relay hairpin already flows (see relay.rs
    /// `relay_to_relay_hairpin_against_real_coturn`), so if THIS passes the
    /// both-allocate CARRIER is sound when both allocations co-locate — meaning
    /// the field REKEY is the two ends landing on DIFFERENT workers (worker-pin
    /// miss / cross-worker drop), not a carrier bug. If it REKEYs even pinned,
    /// there's a WG-layer both-allocate bug the single-allocation single-relay
    /// path sidesteps. Set HOST/SECRET + WORKER (off-host).
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "hits live coturn; set MESHHARBOR_TEST_TURN_HOST/SECRET + MESHHARBOR_TEST_TURN_WORKER"]
    async fn wg_both_allocate_pinned_against_real_coturn() {
        let Some(worker) = std::env::var("MESHHARBOR_TEST_TURN_WORKER").ok() else {
            eprintln!("SKIP wg_both_allocate_pinned: MESHHARBOR_TEST_TURN_WORKER unset");
            return;
        };
        let Some((urls, user, cred)) =
            live_coturn_creds(|_h| vec![format!("turn:{worker}:3478?transport=udp")])
        else {
            eprintln!("SKIP wg_both_allocate_pinned: env unset");
            return;
        };
        eprintln!("wg_both_allocate_pinned: both allocations pinned to {worker}");
        wg_over_two_live_allocations(&urls, &user, &cred).await;
        eprintln!("wg_both_allocate_pinned: WG round-tripped over two SAME-worker allocations OK");
    }

    /// Phase D single-relay LIVE — WG completes over ONE real coturn allocation
    /// (the anchor) + a RAW-UDP dialer with NO allocation: the production
    /// single-relay carrier, end to end over prod coturn. The anchor allocates on
    /// a REMOTE worker (`MESHHARBOR_TEST_TURN_WORKER` — a worker that is NOT a local
    /// IP of this host, so the dialer's packet crosses the real network + coturn's
    /// PREROUTING DNAT rather than hair-pinning on loopback, the same-host artifact
    /// V-D1 hit). The dialer STUN-discovers its own public srflx so the anchor can
    /// install the IP-only coturn permission; both ends build QUIC-over-relay
    /// carriers (anchor server, dialer client) and WG handshakes + round-trips a
    /// packet BOTH ways. This is V-D1 (the raw-dialer QUIC round-trip, proven live
    /// 2026-07-20) PLUS the WG layer — exactly the leg the both-allocate relay
    /// carrier deadlocked on (`HANDSHAKE(REKEY_TIMEOUT)`), now over a single
    /// allocation with one IP-only permission.
    ///
    /// Run on a host with UDP/3478 to the worker (e.g. buildhost → fleet-host-1's worker):
    ///   MESHHARBOR_TEST_TURN_HOST=coturn.meshharbor.itachi.fans \
    ///   MESHHARBOR_TEST_TURN_SECRET=<coturn static-auth-secret> \
    ///   MESHHARBOR_TEST_TURN_WORKER=5.9.157.221 \
    ///   cargo test -p meshharbor-tunnel-core --features overlay-l3 \
    ///     --lib wg_single_relay_against_real_coturn_udp -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "hits live coturn; set MESHHARBOR_TEST_TURN_HOST/SECRET + MESHHARBOR_TEST_TURN_WORKER"]
    async fn wg_single_relay_against_real_coturn_udp() {
        use crate::transport::relay::{UdpRelayConn, allocate_relay_from_ice};
        use crate::transport::stun::srflx_query;

        let Some(worker) = std::env::var("MESHHARBOR_TEST_TURN_WORKER").ok() else {
            eprintln!(
                "SKIP wg_single_relay_against_real_coturn_udp: MESHHARBOR_TEST_TURN_WORKER unset"
            );
            return;
        };
        // Creds are host-independent HMAC; pin the URL to the remote worker.
        let Some((urls, user, cred)) =
            live_coturn_creds(|_h| vec![format!("turn:{worker}:3478?transport=udp")])
        else {
            eprintln!("SKIP wg_single_relay_against_real_coturn_udp: TURN env unset");
            return;
        };
        let worker_ip: std::net::IpAddr = worker
            .parse()
            .expect("MESHHARBOR_TEST_TURN_WORKER is an IP");
        let stun_server = SocketAddr::new(worker_ip, 3478);

        // Anchor = smaller pubkey (QUIC server + WG initiator, install_ready's
        // rule); dialer = larger (QUIC client + WG responder).
        let (anchor, dialer) = {
            let k1 = WgKeypair::generate();
            let k2 = WgKeypair::generate();
            if k1.public.to_bytes() < k2.public.to_bytes() {
                (k1, k2)
            } else {
                (k2, k1)
            }
        };

        // Anchor: the SOLE real coturn allocation, on the remote worker.
        let alloc = allocate_relay_from_ice(&urls, &user, &cred)
            .await
            .expect("anchor: live coturn allocation");
        let r_anchor = alloc.local_addr().unwrap();
        eprintln!("single-relay-wg: anchor R={r_anchor}");

        // Dialer: a raw socket (NO allocation). Discover its public srflx so the
        // anchor can permit its IP (IP-only); the QUIC dial reuses this same
        // socket, so coturn observes the same source.
        let dialer_sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let dialer_srflx = srflx_query(&dialer_sock, stun_server, Duration::from_secs(3))
            .await
            .expect("dialer: srflx via STUN on the worker");
        eprintln!("single-relay-wg: dialer srflx={dialer_srflx}");

        let conn_anchor: Arc<dyn RelayConn> = Arc::new(alloc);
        let conn_dialer: Arc<dyn RelayConn> = Arc::new(UdpRelayConn(dialer_sock));

        // Build concurrently (the server's accept() blocks on the client dial).
        // The anchor's quic_relay sends its own `\x00` to dialer_srflx →
        // installs the IP-only permission before the handshake; the dialer's
        // sends `\x00` to R → opens its path + reaches coturn (rc.199 bootstrap).
        // min_datagram = 1312 = OVERLAY_MTU(1280) + WG_OVERHEAD(32) — the exact
        // budget install_ready demands, so a pass here proves the live coturn
        // QUIC datagram budget suffices for the production carrier.
        let (car_anchor, car_dialer) = tokio::join!(
            Carrier::quic_relay(
                conn_anchor,
                dialer_srflx,
                true,
                1312,
                Duration::from_secs(15)
            ),
            Carrier::quic_relay(conn_dialer, r_anchor, false, 1312, Duration::from_secs(15)),
        );
        let car_anchor = car_anchor.expect("anchor: single-relay QUIC carrier over live coturn");
        let car_dialer = car_dialer.expect("dialer: single-relay QUIC carrier over live coturn");

        let (mut dev_anchor, mut rx_anchor) = WgDevice::new(anchor.secret.clone());
        let (mut dev_dialer, mut rx_dialer) = WgDevice::new(dialer.secret.clone());
        dev_anchor.add_peer(dialer.public.to_bytes(), IP_B, car_anchor, true);
        dev_dialer.add_peer(anchor.public.to_bytes(), IP_A, car_dialer, false);

        wait_connected(&dev_anchor, &dialer.public.to_bytes()).await;

        // anchor → dialer
        let pkt_ad = synthetic_ipv4(IP_A, IP_B, b"hello-single-relay-live");
        send_until_ok(&dev_anchor, &dialer.public.to_bytes(), &pkt_ad).await;
        let got_d = tokio::time::timeout(Duration::from_secs(30), rx_dialer.recv())
            .await
            .expect("dialer received no packet over live coturn")
            .expect("tun channel closed");
        assert_eq!(got_d, pkt_ad);

        // dialer → anchor (bidirectional over the single allocation)
        let pkt_da = synthetic_ipv4(IP_B, IP_A, b"reply-single-relay-live");
        send_until_ok(&dev_dialer, &anchor.public.to_bytes(), &pkt_da).await;
        let got_a = tokio::time::timeout(Duration::from_secs(30), rx_anchor.recv())
            .await
            .expect("anchor received no packet over live coturn")
            .expect("tun channel closed");
        assert_eq!(got_a, pkt_da);
        eprintln!("single-relay-wg: bidirectional WG over ONE live coturn allocation OK");
    }

    // rc.181 — a `RelayConn` whose `send_to` always hard-errors, mirroring a
    // TURNS/TCP `tcp-turn write: connection reset` after a corp middlebox reaps
    // the idle control TCP. `recv_from` parks forever; `local_addr` is a stub.
    struct FailingRelay;
    #[async_trait::async_trait]
    impl RelayConn for FailingRelay {
        async fn send_to(&self, _buf: &[u8], _dst: SocketAddr) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "tcp-turn write: connection reset (os error 10054)",
            ))
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }

    /// A `RelayConn` whose `send_to` always succeeds.
    struct OkRelay;
    #[async_trait::async_trait]
    impl RelayConn for OkRelay {
        async fn send_to(&self, buf: &[u8], _dst: SocketAddr) -> io::Result<usize> {
            Ok(buf.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }

    #[tokio::test]
    async fn relay_send_error_latches_carrier_dead() {
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let carrier = Carrier::relay(Arc::new(FailingRelay), dst);
        assert!(!carrier.is_dead(), "a fresh relay carrier is alive");
        let r = carrier.send(b"wg-datagram").await;
        assert!(r.is_err(), "the mock relay hard-errors on send");
        assert!(
            carrier.is_dead(),
            "a hard send error must latch the carrier dead so the sweep re-allocates on the next tick"
        );
    }

    #[tokio::test]
    async fn healthy_relay_send_keeps_carrier_alive() {
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let carrier = Carrier::relay(Arc::new(OkRelay), dst);
        carrier.send(b"wg-datagram").await.expect("send ok");
        assert!(
            !carrier.is_dead(),
            "a successful send must not mark the carrier dead"
        );
    }

    /// A direct carrier dies ONLY when the local end reports it is gone.
    ///
    /// The old contract was "never dead", on the reasoning that a failed
    /// datagram is a drop and not a session death. That is still true for the
    /// ordinary failures — and this test's first half keeps pinning it, because
    /// a catch-all `is_err()` here would kill healthy carriers on the first
    /// ICMP-induced `ConnectionReset`. What changed is that
    /// `AddrNotAvailable` / `NetworkUnreachable` are not statements about the
    /// datagram at all: the bound source address is gone, so every later send
    /// fails too, and waiting out the rx-staleness bound is dead time.
    #[tokio::test]
    async fn direct_carrier_dies_only_on_local_end_gone() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dst: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let carrier = Carrier::direct(sock, dst);
        // An ordinary send (or an ordinary failure) leaves it alive.
        let _ = carrier.send(b"x").await;
        assert!(
            !carrier.is_dead(),
            "a dropped datagram must not kill a direct carrier"
        );

        // The latch itself: only the two local-end errno classes set it.
        let Carrier::Direct { dead, .. } = &*carrier else {
            unreachable!("constructed as Direct")
        };
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::WouldBlock,
        ] {
            assert!(
                !matches!(
                    kind,
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::NetworkUnreachable
                ),
                "{kind:?} must not be treated as a dead local end"
            );
        }
        dead.store(true, Ordering::Relaxed);
        assert!(
            carrier.is_dead(),
            "a latched local-end failure must surface to the health sweep"
        );
    }

    /// Phase A — `authenticate_init` extracts + AUTHENTICATES an inbound
    /// handshake initiation with no per-peer state: it must accept a genuine
    /// init (yielding the initiator's real key), and reject one sealed to a
    /// DIFFERENT responder (a forger can't have produced it) plus any garbage.
    #[tokio::test(flavor = "multi_thread")]
    async fn authenticate_init_accepts_genuine_rejects_misaddressed_and_garbage() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let c = WgKeypair::generate();
        let (dev_b, _rx_b) = WgDevice::new(b.secret.clone());
        let (dev_c, _rx_c) = WgDevice::new(c.secret.clone());

        // A genuine init from A, sealed to B's static public key.
        let mut tunn_ab = Tunn::new(a.secret.clone(), b.public, None, None, 1, None);
        let mut buf = vec![0u8; WG_BUF];
        let init = match tunn_ab.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            _ => panic!("expected a handshake initiation"),
        };

        // B is the intended responder → authenticates it, recovering A's key.
        assert_eq!(dev_b.authenticate_init(&init), Some(a.public.to_bytes()));
        // C is NOT the intended responder → the init's DHs don't resolve under
        // C's secret, so the timestamp AEAD fails ⇒ rejected.
        assert_eq!(dev_c.authenticate_init(&init), None);
        // Garbage (right-length + short) is rejected, never panics.
        assert_eq!(dev_b.authenticate_init(&[0u8; 148]), None);
        assert_eq!(dev_b.authenticate_init(b"short"), None);
    }

    /// Phase A CORE — a CLIENT dials a HUB's endpoint and the HUB, which never
    /// dials back (`initiate=false`), completes the handshake purely by
    /// ACCEPTING the inbound init its demux forwarded as a [`DirectInbound`]
    /// event (the exit-side accept: the HUB can't know a NAT'd client's source
    /// ahead of time). Proves single-initiator direct works + data flows.
    #[tokio::test(flavor = "multi_thread")]
    async fn public_direct_single_initiator_accept_via_inbound_event() {
        let hub = WgKeypair::generate();
        let client = WgKeypair::generate();
        let sock_hub = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let hub_addr = sock_hub.local_addr().unwrap();
        let client_addr = sock_client.local_addr().unwrap();

        let (mut dev_hub, mut rx_hub) = WgDevice::new(hub.secret.clone());
        let (mut dev_client, _rx_client) = WgDevice::new(client.secret.clone());

        // HUB: start the demux loop eagerly (as the runtime does when the tier
        // is on) and take the inbound-init receiver.
        dev_hub.ensure_direct_demux(sock_hub.clone());
        let mut events = dev_hub.take_direct_events().unwrap();

        // CLIENT dials HUB (initiate=true), keyed by HUB's addr (IP_B = hub).
        dev_client.ensure_direct_demux(sock_client.clone());
        dev_client
            .add_direct_peer(
                sock_client.clone(),
                hub.public.to_bytes(),
                IP_B,
                hub_addr,
                true,
            )
            .await;

        // HUB receives the init as an event from CLIENT's (unregistered) source.
        let inb = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("no inbound-init event")
            .expect("event channel closed");
        assert_eq!(inb.src, client_addr, "event carries the client's source");
        assert_eq!(
            dev_hub.authenticate_init(&inb.packet),
            Some(client.public.to_bytes()),
            "the forwarded init authenticates to the client's key"
        );

        // HUB installs the client direct (initiate=false — it only responds),
        // keyed by the init's source, then feeds the init so the response goes
        // out immediately (IP_A = client).
        dev_hub
            .add_direct_peer(
                inb.sock.clone(),
                client.public.to_bytes(),
                IP_A,
                inb.src,
                false,
            )
            .await;
        dev_hub
            .feed_direct(inb.src, inb.sock.clone(), &inb.packet)
            .await;

        // Both ends complete the handshake single-initiator.
        wait_connected(&dev_client, &hub.public.to_bytes()).await;
        wait_connected(&dev_hub, &client.public.to_bytes()).await;

        // CLIENT → HUB data arrives decrypted.
        let pkt = synthetic_ipv4(IP_A, IP_B, b"hello-public-direct");
        send_until_ok(&dev_client, &hub.public.to_bytes(), &pkt).await;
        let got = tokio::time::timeout(Duration::from_secs(15), rx_hub.recv())
            .await
            .expect("HUB never received the decrypted packet")
            .expect("tun channel closed");
        assert_eq!(got, pkt, "decrypted IP packet must arrive intact");
    }

    /// Phase C — the demux discriminates STUN Binding messages (→ the STUN
    /// sink, for the srflx keepalive) from WireGuard traffic (unknown-source
    /// inits → `direct_events`; everything else dropped), and a WG datagram
    /// whose receiver-index bytes collide with the STUN magic cookie is NOT
    /// mis-forwarded to the sink.
    #[tokio::test(flavor = "multi_thread")]
    async fn demux_routes_stun_to_sink_and_wg_to_events() {
        let hub = WgKeypair::generate();
        let client = WgKeypair::generate();
        let sock_hub = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let hub_addr = sock_hub.local_addr().unwrap();

        let (mut dev_hub, _rx_hub) = WgDevice::new(hub.secret.clone());
        dev_hub.ensure_direct_demux(sock_hub.clone());
        let mut direct_events = dev_hub.take_direct_events().unwrap();
        let mut stun_events = dev_hub.take_stun_events().unwrap();

        // An external socket standing in for the STUN server / a peer.
        let ext = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ext_addr = ext.local_addr().unwrap();

        // (1) A STUN Binding message → the STUN sink, carrying its source.
        let stun_msg = crate::transport::stun::encode_binding_request([7u8; 12]);
        ext.send_to(&stun_msg, hub_addr).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), stun_events.recv())
            .await
            .expect("STUN datagram never reached the sink")
            .expect("stun sink closed");
        assert_eq!(got.src, ext_addr, "sink item carries the STUN source");
        assert_eq!(
            got.packet,
            stun_msg.to_vec(),
            "sink item is the STUN datagram"
        );
        assert!(
            direct_events.try_recv().is_err(),
            "a STUN datagram must NOT reach direct_events"
        );

        // (2) A WG-shaped datagram whose index bytes equal the STUN cookie is
        // kept as WG (dropped here — unknown source, not an init), NOT sent to
        // the sink. Follow it with a sentinel STUN; FIFO per socket guarantees
        // the lookalike was handled first, so receiving the sentinel proves the
        // lookalike went nowhere.
        let mut wg_lookalike = vec![0u8; 48];
        wg_lookalike[0] = 4; // Data type (LE 4-byte type → bytes 1..4 == 0)
        wg_lookalike[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes()); // STUN cookie
        ext.send_to(&wg_lookalike, hub_addr).await.unwrap();
        let sentinel = crate::transport::stun::encode_binding_request([9u8; 12]);
        ext.send_to(&sentinel, hub_addr).await.unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(5), stun_events.recv())
            .await
            .expect("sentinel STUN never reached the sink")
            .expect("stun sink closed");
        assert_eq!(
            got2.packet,
            sentinel.to_vec(),
            "sink got the sentinel, not the WG-cookie-lookalike"
        );
        assert!(
            direct_events.try_recv().is_err(),
            "a WG-shaped datagram must NOT reach direct_events from an unknown source"
        );

        // (3) A genuine unknown-source WG handshake init → direct_events, and
        // NOT the STUN sink.
        let (mut dev_client, _rx_client) = WgDevice::new(client.secret.clone());
        let sock_client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        dev_client.ensure_direct_demux(sock_client.clone());
        dev_client
            .add_direct_peer(
                sock_client.clone(),
                hub.public.to_bytes(),
                IP_B,
                hub_addr,
                true,
            )
            .await;
        let inb = tokio::time::timeout(Duration::from_secs(5), direct_events.recv())
            .await
            .expect("WG init never reached direct_events")
            .expect("direct_events closed");
        assert_eq!(
            dev_hub.authenticate_init(&inb.packet),
            Some(client.public.to_bytes()),
            "the forwarded init authenticates to the client's key"
        );
        assert!(
            stun_events.try_recv().is_err(),
            "a WG init must NOT reach the STUN sink"
        );
    }

    /// R2 — retiring a demux slot aborts its recv loop and frees the
    /// local-addr dedupe, so a direct-plane rebuild's re-ensure for the SAME
    /// `ip:port` spawns a FRESH loop instead of being silently absorbed by
    /// the dead slot (the trap that would defeat a same-stable-port
    /// rebuild).
    #[tokio::test(flavor = "multi_thread")]
    async fn retire_direct_socket_frees_the_slot_for_reensure() {
        let kp = WgKeypair::generate();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let local = sock.local_addr().unwrap();
        let (mut dev, _rx) = WgDevice::new(kp.secret.clone());
        dev.ensure_direct_demux(sock.clone());
        let mut stun_events = dev.take_stun_events().unwrap();

        let ext = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ping = crate::transport::stun::encode_binding_request([1u8; 12]);
        ext.send_to(&ping, local).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), stun_events.recv())
            .await
            .expect("the first loop reads")
            .expect("sink open");

        assert!(dev.retire_direct_socket(local), "slot found and retired");
        assert!(
            !dev.retire_direct_socket(local),
            "a second retire finds nothing"
        );

        // The dedupe no longer blocks: a re-ensure spawns a fresh loop that
        // reads the same socket again.
        dev.ensure_direct_demux(sock.clone());
        let ping2 = crate::transport::stun::encode_binding_request([2u8; 12]);
        ext.send_to(&ping2, local).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), stun_events.recv())
            .await
            .expect("the fresh loop reads after retire + re-ensure")
            .expect("sink open");
        assert_eq!(got.packet, ping2.to_vec());
    }

    /// #2220 — the per-device demux loop (the plane off) reads on past the
    /// port-unreachables Windows reports as `WSAECONNRESET` on the NEXT
    /// receive, as the plane's loop does. It used to END on the first,
    /// leaving the socket bound and unread. Linux never reports the ICMP on an
    /// unconnected socket, so this passes there either way.
    #[tokio::test(flavor = "multi_thread")]
    async fn port_unreachables_do_not_end_the_direct_demux() {
        let kp = WgKeypair::generate();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let local = sock.local_addr().unwrap();
        let (mut dev, _rx) = WgDevice::new(kp.secret.clone());
        dev.ensure_direct_demux(sock.clone());
        let mut stun_events = dev.take_stun_events().unwrap();
        for _ in 0..3 {
            let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let closed = gone.local_addr().unwrap();
            drop(gone);
            sock.send_to(b"to nobody", closed).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        let ext = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ping = crate::transport::stun::encode_binding_request([3u8; 12]);
        ext.send_to(&ping, local).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), stun_events.recv())
            .await
            .expect("the demux loop must still read after the port-unreachables")
            .expect("sink open");
        assert_eq!(got.packet, ping.to_vec());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn carrier_disco_authenticated_echo_over_relay_keeps_wg_data_working() {
        use crate::transport::relay::UdpRelayConn;
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let aa = sa.local_addr().unwrap();
        let ab = sb.local_addr().unwrap();
        let (mut da, _ra) = WgDevice::new(a.secret.clone());
        let (mut db, mut rb) = WgDevice::new(b.secret.clone());
        let mut echoes = da.take_disco_events().unwrap();
        da.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(sa)), ab),
            true,
        );
        db.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::relay(Arc::new(UdpRelayConn(sb)), aa),
            false,
        );
        wait_connected(&da, &b.public.to_bytes()).await;
        let nonce = [17; 8];
        let frame = super::super::disco::build(
            super::super::disco::KIND_PING,
            nonce,
            a.public.as_bytes(),
            None,
            &super::super::disco::shared_secret(&a.secret, &b.public),
        );
        assert_eq!(
            da.sender()
                .send_disco_raw(&b.public.to_bytes(), &frame)
                .await,
            Some(ab)
        );
        let echo = tokio::time::timeout(Duration::from_secs(2), echoes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo.sender, b.public.to_bytes());
        assert_eq!(echo.nonce, nonce);
        assert_eq!(
            echo.src, ab,
            "measurement is keyed by this installed end-to-end path"
        );
        let pkt = synthetic_ipv4(IP_A, IP_B, b"WG data survives authenticated carrier echo");
        send_until_ok(&da, &b.public.to_bytes(), &pkt).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rb.recv())
                .await
                .unwrap()
                .unwrap(),
            pkt
        );
        assert_eq!(da.peer_count(), 1);
        assert_eq!(db.peer_count(), 1);
        da.remove_peer(&b.public.to_bytes()).await;
        db.remove_peer(&a.public.to_bytes()).await;
    }

    /// #280 — a completed handshake is confirmed on the RESPONDER by the
    /// initiator's immediate keepalive, with no application data at all.
    #[tokio::test(flavor = "multi_thread")]
    async fn responder_session_is_confirmed_by_the_initiators_keepalive() {
        use crate::transport::relay::UdpRelayConn;
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let aa = sa.local_addr().unwrap();
        let ab = sb.local_addr().unwrap();
        let (mut da, _ra) = WgDevice::new(a.secret.clone());
        let (mut db, _rb) = WgDevice::new(b.secret.clone());
        da.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(sa)), ab),
            true,
        );
        db.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::relay(Arc::new(UdpRelayConn(sb)), aa),
            false,
        );
        wait_connected(&da, &b.public.to_bytes()).await;
        let pa = a.public.to_bytes();
        let deadline = Instant::now() + Duration::from_secs(2);
        while db.peer_responder_unconfirmed_age(&pa).is_some() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            db.peer_responder_unconfirmed_age(&pa).is_none(),
            "B answered A's init and A's keepalive confirmed it"
        );
        assert_ne!(
            db.peers
                .get(&pa)
                .unwrap()
                .stats
                .resp_hs_at
                .load(Ordering::Relaxed),
            0,
            "B did record answering an initiation"
        );
        da.remove_peer(&b.public.to_bytes()).await;
        db.remove_peer(&pa).await;
    }

    /// #279 — the data-path stamp moves on an authenticated TRANSPORT datagram
    /// only: a completed handshake (types 1/2) leaves it where it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn data_rx_stamp_needs_transport_data_not_a_handshake() {
        use crate::transport::relay::UdpRelayConn;
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let aa = sa.local_addr().unwrap();
        let ab = sb.local_addr().unwrap();
        let (mut da, _ra) = WgDevice::new(a.secret.clone());
        let (mut db, mut rb) = WgDevice::new(b.secret.clone());
        da.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(sa)), ab),
            true,
        );
        db.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::relay(Arc::new(UdpRelayConn(sb)), aa),
            false,
        );
        let before = Instant::now();
        wait_connected(&da, &b.public.to_bytes()).await;
        // A initiated: its handshake response is in, but B has sent A no data.
        assert!(da.peer_initiator_hs_answered(&b.public.to_bytes(), before));
        let quiet = Instant::now();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !db.peer_data_rx_since(&a.public.to_bytes(), quiet),
            "nothing has arrived at B since"
        );
        let pkt = synthetic_ipv4(IP_A, IP_B, b"business data proves the data path");
        send_until_ok(&da, &b.public.to_bytes(), &pkt).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rb.recv())
                .await
                .unwrap()
                .unwrap(),
            pkt
        );
        assert!(
            db.peer_data_rx_since(&a.public.to_bytes(), quiet),
            "an authenticated transport datagram stamps the data path"
        );
        da.remove_peer(&b.public.to_bytes()).await;
        db.remove_peer(&a.public.to_bytes()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn carrier_disco_rejects_valid_frame_from_wrong_peer_without_wg_liveness_credit() {
        use crate::transport::relay::UdpRelayConn;
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let c = WgKeypair::generate();
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let aa = sa.local_addr().unwrap();
        let ab = sb.local_addr().unwrap();
        let (mut da, _rx) = WgDevice::new(a.secret.clone());
        let mut echoes = da.take_disco_events().unwrap();
        da.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(sa)), ab),
            false,
        );
        let forged = super::super::disco::build(
            super::super::disco::KIND_PONG,
            [23; 8],
            c.public.as_bytes(),
            Some(ab),
            &super::super::disco::shared_secret(&c.secret, &a.public),
        );
        sb.send_to(&forged, aa).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), echoes.recv())
                .await
                .is_err()
        );
        assert_eq!(
            da.peer_take_rx_any(&b.public.to_bytes()),
            0,
            "disco cannot fake WG health"
        );
        da.remove_peer(&b.public.to_bytes()).await;
    }

    /// Real candidate-carrier fault: drop outgoing handshake initiations,
    /// while still delivering the other peer's initiation and our response.
    /// No Tunn state, nonce, key, liveness stamp, or time is fabricated.
    struct CandidateInitLoss {
        socket: UdpSocket,
        block_initiations: std::sync::atomic::AtomicBool,
        dropped: std::sync::atomic::AtomicUsize,
    }
    #[async_trait::async_trait]
    impl crate::transport::relay::RelayConn for CandidateInitLoss {
        async fn send_to(&self, bytes: &[u8], dst: SocketAddr) -> std::io::Result<usize> {
            if bytes.starts_with(&[1, 0, 0, 0]) && self.block_initiations.load(Ordering::Relaxed) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return Ok(bytes.len());
            }
            self.socket.send_to(bytes, dst).await
        }
        async fn recv_from(&self, bytes: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            self.socket.recv_from(bytes).await
        }
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            self.socket.local_addr()
        }
    }
    struct CandidateProofFixture {
        a: WgDevice,
        b: WgDevice,
        a_key: [u8; 32],
        b_key: [u8; 32],
        old_a: Arc<Mutex<Tunn>>,
        old_b: Arc<Mutex<Tunn>>,
        trial: ObjectId,
        fault: Arc<CandidateInitLoss>,
        a_inbox: mpsc::Receiver<Vec<u8>>,
        b_inbox: mpsc::Receiver<Vec<u8>>,
    }
    impl CandidateProofFixture {
        async fn new() -> Self {
            use crate::transport::relay::UdpRelayConn;
            let a = WgKeypair::generate();
            let b = WgKeypair::generate();
            let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let (mut da, a_inbox) = WgDevice::new(a.secret.clone());
            let (mut db, b_inbox) = WgDevice::new(b.secret.clone());
            da.ensure_direct_demux(sa.clone());
            db.ensure_direct_demux(sb.clone());
            da.add_direct_peer(
                sa.clone(),
                b.public.to_bytes(),
                IP_B,
                sb.local_addr().unwrap(),
                true,
            )
            .await;
            db.add_direct_peer(
                sb.clone(),
                a.public.to_bytes(),
                IP_A,
                sa.local_addr().unwrap(),
                false,
            )
            .await;
            wait_connected(&da, &b.public.to_bytes()).await;
            let old_a = da.peers[&b.public.to_bytes()].tunn.clone();
            let old_b = db.peers[&a.public.to_bytes()].tunn.clone();
            let ca = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let cb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let aa = ca.local_addr().unwrap();
            let ab = cb.local_addr().unwrap();
            let fault = Arc::new(CandidateInitLoss {
                socket: cb,
                block_initiations: std::sync::atomic::AtomicBool::new(true),
                dropped: std::sync::atomic::AtomicUsize::new(0),
            });
            let trial = ObjectId::new();
            assert!(db.start_path_trial(
                trial,
                a.public.to_bytes(),
                IP_A,
                Carrier::relay(fault.clone(), aa)
            ));
            tokio::time::timeout(Duration::from_secs(1), async {
                while fault.dropped.load(Ordering::Relaxed) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the first real candidate initiation must actually be dropped");
            assert!(!db.path_trial_handshake_done(trial));
            assert!(da.start_path_trial(
                trial,
                b.public.to_bytes(),
                IP_B,
                Carrier::relay(Arc::new(UdpRelayConn(ca)), ab)
            ));
            tokio::time::timeout(Duration::from_secs(1), async {
                while !da.path_trial_handshake_done(trial)
                    || !db.path_trials[&trial]
                        .candidate
                        .as_ref()
                        .unwrap()
                        .stats
                        .handshake
                        .load(Ordering::Relaxed)
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("B must establish a REAL responder session from A's delivered initiation");
            assert!(
                !db.path_trial_handshake_done(trial),
                "responder-only session cannot fake our strict initiator proof"
            );
            assert!(Arc::ptr_eq(&old_a, &da.peers[&b.public.to_bytes()].tunn));
            assert!(Arc::ptr_eq(&old_b, &db.peers[&a.public.to_bytes()].tunn));
            Self {
                a: da,
                b: db,
                a_key: a.public.to_bytes(),
                b_key: b.public.to_bytes(),
                old_a,
                old_b,
                trial,
                fault,
                a_inbox,
                b_inbox,
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn path_trial_candidate_proof_recovers_real_responder_after_lost_initial_init() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut f = CandidateProofFixture::new().await;
            // Removing a packet fault cannot itself satisfy crypto readiness.
            f.fault.block_initiations.store(false, Ordering::Relaxed);
            tokio::time::timeout(Duration::from_secs(4), async {
                while !f.b.path_trial_handshake_done(f.trial) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("candidate-owned bounded poke must obtain a REAL WG response");
            assert!(Arc::ptr_eq(&f.old_a, &f.a.peers[&f.b_key].tunn));
            assert!(
                Arc::ptr_eq(&f.old_b, &f.b.peers[&f.a_key].tunn),
                "proof must not promote or replace the incumbent"
            );
            assert!(f.a.commit_path_trial(f.trial));
            assert!(f.b.commit_path_trial(f.trial));
            let packet = synthetic_ipv4(
                IP_A,
                IP_B,
                b"real cryptographic candidate proof, not a responder latch substitution",
            );
            send_until_ok(&f.a, &f.b_key, &packet).await;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), f.b_inbox.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                packet
            );
            let packet = synthetic_ipv4(
                IP_B,
                IP_A,
                b"candidate response proof supports real reverse WG payload",
            );
            send_until_ok(&f.b, &f.a_key, &packet).await;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), f.a_inbox.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                packet
            );
        })
        .await
        .expect("bounded candidate initiator-proof regression");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn path_trial_candidate_proof_pokes_are_bounded_and_abort_stops_owned_tasks() {
        let mut f = CandidateProofFixture::new().await;
        tokio::time::sleep(Duration::from_millis(6500)).await;
        assert!(
            !f.b.path_trial_handshake_done(f.trial),
            "dropped initiations never become a successful response"
        );
        assert_eq!(
            f.fault.dropped.load(Ordering::Relaxed),
            4,
            "one initial initiation plus at most THREE candidate proof pokes"
        );
        assert!(Arc::ptr_eq(&f.old_b, &f.b.peers[&f.a_key].tunn));
        assert!(
            !f.b.retire_path_trial(f.trial).await,
            "retiring an unpromoted candidate must not remove active direct"
        );
        let before = f.fault.dropped.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(2200)).await;
        assert_eq!(
            f.fault.dropped.load(Ordering::Relaxed),
            before,
            "no candidate task may outlive exact owner retirement"
        );
        assert!(Arc::ptr_eq(&f.old_b, &f.b.peers[&f.a_key].tunn));
        assert!(!f.b.path_trial_handshake_done(f.trial));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn path_trial_shadow_bilateral_commit_keeps_both_old_receivers_until_finalize() {
        use crate::transport::relay::UdpRelayConn;
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (mut da, mut ra) = WgDevice::new(a.secret.clone());
        let (mut db, mut rb) = WgDevice::new(b.secret.clone());
        da.ensure_direct_demux(sa.clone());
        db.ensure_direct_demux(sb.clone());
        da.add_direct_peer(
            sa.clone(),
            b.public.to_bytes(),
            IP_B,
            sb.local_addr().unwrap(),
            true,
        )
        .await;
        db.add_direct_peer(
            sb.clone(),
            a.public.to_bytes(),
            IP_A,
            sa.local_addr().unwrap(),
            false,
        )
        .await;
        wait_connected(&da, &b.public.to_bytes()).await;
        let old_a = da.peers[&b.public.to_bytes()].tunn.clone();
        let old_b = db.peers[&a.public.to_bytes()].tunn.clone();
        let ca = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let aa = ca.local_addr().unwrap();
        let ab = cb.local_addr().unwrap();
        let trial = ObjectId::new();
        assert!(da.start_path_trial(
            trial,
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(ca)), ab)
        ));
        assert!(db.start_path_trial(
            trial,
            a.public.to_bytes(),
            IP_A,
            Carrier::relay(Arc::new(UdpRelayConn(cb)), aa)
        ));
        for _ in 0..200 {
            if da.path_trial_handshake_done(trial) && db.path_trial_handshake_done(trial) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(da.path_trial_handshake_done(trial) && db.path_trial_handshake_done(trial));
        assert!(
            Arc::ptr_eq(&old_a, &da.peers[&b.public.to_bytes()].tunn),
            "shadow never moves sender"
        );
        assert!(Arc::ptr_eq(&old_b, &db.peers[&a.public.to_bytes()].tunn));
        let frame = super::super::disco::build(
            super::super::disco::KIND_PING,
            [31; 8],
            a.public.as_bytes(),
            None,
            &super::super::disco::shared_secret(&a.secret, &b.public),
        );
        assert_eq!(da.send_path_trial_disco(trial, &frame).await, Some(ab));
        let mut candidate_echo = Vec::new();
        for _ in 0..100 {
            candidate_echo = da.drain_path_trial_disco(trial);
            if !candidate_echo.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(candidate_echo.len(), 1);
        assert_eq!(candidate_echo[0].sender, b.public.to_bytes());
        assert!(da.commit_path_trial(trial)); // B is still prepared/direct
        let ab_pkt = synthetic_ipv4(IP_A, IP_B, b"A trial -> B prepared");
        send_until_ok(&da, &b.public.to_bytes(), &ab_pkt).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rb.recv())
                .await
                .unwrap()
                .unwrap(),
            ab_pkt
        );
        let ba_pkt = synthetic_ipv4(IP_B, IP_A, b"B old direct -> A retained old receiver");
        send_until_ok(&db, &a.public.to_bytes(), &ba_pkt).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), ra.recv())
                .await
                .unwrap()
                .unwrap(),
            ba_pkt
        );
        assert!(db.commit_path_trial(trial));
        assert!(da.finalize_path_trial(trial));
        assert!(db.finalize_path_trial(trial));
        assert!(da.path_trials.contains_key(&trial));
        assert!(da.path_trials[&trial].incumbent.is_some());
        assert!(
            da.peers[&b.public.to_bytes()]
                .carrier
                .relay_transport_info()
                .is_some()
        );
        assert!(da.path_trial_direct_ready(trial));
        let retained_stats = da.path_trials[&trial]
            .incumbent
            .as_ref()
            .unwrap()
            .stats
            .clone();
        retained_stats.handshake.store(false, Ordering::Relaxed);
        assert!(!da.path_trial_direct_ready(trial));
        assert!(!da.commit_path_trial_return(trial));
        retained_stats.handshake.store(true, Ordering::Relaxed);
        let retained_carrier = da.path_trials[&trial]
            .incumbent
            .as_ref()
            .unwrap()
            .carrier
            .clone();
        retained_carrier.mark_dead();
        assert!(!da.path_trial_direct_ready(trial));
        assert!(!da.commit_path_trial_return(trial));
        assert!(
            !da.peers[&b.public.to_bytes()].carrier.is_direct(),
            "refused return preserves the healthy relay sender"
        );
        let relay_a = da.peers[&b.public.to_bytes()].tunn.clone();
        assert!(da.rebuild_path_trial_direct(trial).await);
        assert!(
            retained_carrier.is_dead(),
            "old sticky-dead carrier never revives"
        );
        assert!(
            Arc::ptr_eq(&relay_a, &da.peers[&b.public.to_bytes()].tunn),
            "fresh direct preparation cannot touch active relay sender"
        );
        assert!(
            !std::sync::Weak::ptr_eq(
                &da.path_trials[&trial].incumbent_tunn,
                &Arc::downgrade(&old_a)
            ),
            "fresh independent Tunn, not a dead-flag reset"
        );
        tokio::time::timeout(Duration::from_secs(6), async {
            while !da.path_trial_direct_ready(trial) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            !da.rebuild_path_trial_direct(trial).await,
            "healthy repaired shadow is reused, not endlessly replaced"
        );
        let held = synthetic_ipv4(
            IP_A,
            IP_B,
            b"fresh shadow ready but relay still owns sender",
        );
        send_until_ok(&da, &b.public.to_bytes(), &held).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rb.recv())
                .await
                .unwrap()
                .unwrap(),
            held
        );
        assert!(da.commit_path_trial_return(trial)); // B remains relay sender
        assert!(da.peers[&b.public.to_bytes()].carrier.is_direct());
        let d_to_r = synthetic_ipv4(IP_A, IP_B, b"return direct -> retained B direct");
        send_until_ok(&da, &b.public.to_bytes(), &d_to_r).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rb.recv())
                .await
                .unwrap()
                .unwrap(),
            d_to_r
        );
        let r_to_d = synthetic_ipv4(IP_B, IP_A, b"B relay -> retained A relay");
        send_until_ok(&db, &a.public.to_bytes(), &r_to_d).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), ra.recv())
                .await
                .unwrap()
                .unwrap(),
            r_to_d
        );
        // A dedicated ReturnAbort rolls back partial return without destroying
        // either receive path or reusing an old candidate Tunn/index.
        assert!(da.abort_path_trial_return(trial));
        assert!(!da.peers[&b.public.to_bytes()].carrier.is_direct());
        assert!(da.commit_path_trial_return(trial));
        assert!(db.commit_path_trial_return(trial));
        assert!(da.finalize_path_trial_return(trial));
        assert!(db.finalize_path_trial_return(trial));
        assert!(!da.path_trials.contains_key(&trial));
        assert!(!da.commit_path_trial(trial)); // late initial Commit cannot revive
        assert!(!da.abort_path_trial_return(trial)); // late abort cannot revive relay
        let done = synthetic_ipv4(IP_A, IP_B, b"both returned direct payload");
        send_until_ok(&da, &b.public.to_bytes(), &done).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rb.recv())
                .await
                .unwrap()
                .unwrap(),
            done
        );
        let ca = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let aa = ca.local_addr().unwrap();
        let ab = cb.local_addr().unwrap();
        let late = ObjectId::new();
        assert!(da.start_path_trial(
            late,
            b.public.to_bytes(),
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(ca)), ab)
        ));
        assert!(db.start_path_trial(
            late,
            a.public.to_bytes(),
            IP_A,
            Carrier::relay(Arc::new(UdpRelayConn(cb)), aa)
        ));
        for _ in 0..200 {
            if da.path_trial_handshake_done(late) && db.path_trial_handshake_done(late) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(da.commit_path_trial(late));
        assert!(db.commit_path_trial(late));
        // An actual task-owned silent endpoint prevents the repaired Tunn
        // establishing. Probe timeout must leave both working relay senders,
        // not revive the dead retained session or unilaterally return direct.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let old = da.path_trials[&late]
            .incumbent
            .as_ref()
            .unwrap()
            .carrier
            .clone();
        old.set_direct_dst(blackhole.local_addr().unwrap());
        old.mark_dead();
        let active_relay = da.peers[&b.public.to_bytes()].tunn.clone();
        assert!(da.rebuild_path_trial_direct(late).await);
        let fresh = da.path_trials[&late]
            .incumbent
            .as_ref()
            .unwrap()
            .tunn
            .clone();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), async {
                while !da.path_trial_direct_ready(late) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_err(),
            "silent endpoint must not produce a fresh handshake"
        );
        assert!(old.is_dead());
        assert!(!da.commit_path_trial_return(late));
        assert!(Arc::ptr_eq(
            &active_relay,
            &da.peers[&b.public.to_bytes()].tunn
        ));
        let held = synthetic_ipv4(IP_A, IP_B, b"fresh direct timeout keeps working relay");
        send_until_ok(&da, &b.public.to_bytes(), &held).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rb.recv())
                .await
                .unwrap()
                .unwrap(),
            held
        );
        da.remove_peer(&b.public.to_bytes()).await;
        db.remove_peer(&a.public.to_bytes()).await;
        assert!(
            !da.rebuild_path_trial_direct(late).await,
            "late repair cannot resurrect removed/rekeyed trial identity"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&fresh) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("removed shadow tasks and demux entries must release its Tunn");
        assert!(
            da.direct
                .as_ref()
                .unwrap()
                .index_routes
                .lock()
                .unwrap()
                .is_empty()
        );
        assert!(
            da.direct.as_ref().unwrap().routes.lock().await.is_empty(),
            "removed committed trial cannot leave authorized direct Tunn behind"
        );
        assert!(db.direct.as_ref().unwrap().routes.lock().await.is_empty());
        assert!(!da.commit_path_trial(late));
        assert!(!da.commit_path_trial_return(late));
    }

    /// Process CPU seconds (user + system) from `/proc/self/stat`; benches only.
    fn process_cpu_secs() -> f64 {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let tail = stat.rsplit_once(')').map(|(_, t)| t).unwrap_or("");
        let f: Vec<&str> = tail.split_whitespace().collect();
        let ticks = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        (ticks(11) + ticks(12)) / 100.0
    }

    /// Data-plane throughput baseline (not a correctness test; `--ignored`).
    /// Two handshaked devices over real UDP: one task pushes packets through
    /// `send_to_peer` as fast as it returns; the receiver counts what the TUN
    /// channel delivers. Env: MH_BENCH_PACKETS (200000), MH_BENCH_SIZE (1280),
    /// MH_BENCH_A / MH_BENCH_B bind addresses (127.0.0.1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn bench_direct_udp_throughput() {
        let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        let n: usize = env("MH_BENCH_PACKETS", "200000").parse().unwrap();
        let size: usize = env("MH_BENCH_SIZE", "1280").parse().unwrap();
        let (bind_a, bind_b) = (
            env("MH_BENCH_A", "127.0.0.1"),
            env("MH_BENCH_B", "127.0.0.1"),
        );
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind(format!("{bind_a}:0")).await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind(format!("{bind_b}:0")).await.unwrap());
        for s in [&sock_a, &sock_b] {
            super::super::sockbuf::tune_carrier(s, "bench");
        }
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());
        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.add_peer(
            b.public.to_bytes(),
            IP_B,
            Carrier::direct(sock_a.clone(), addr_b),
            true,
        );
        dev_b.add_peer(
            a.public.to_bytes(),
            IP_A,
            Carrier::direct(sock_b.clone(), addr_a),
            false,
        );
        let pk_b = b.public.to_bytes();
        wait_connected(&dev_a, &pk_b).await;
        let pkt = synthetic_ipv4(IP_A, IP_B, &vec![0x5a; size.saturating_sub(20)]);
        send_until_ok(&dev_a, &pk_b, &pkt).await;
        while tokio::time::timeout(Duration::from_millis(200), rx_b.recv())
            .await
            .is_ok()
        {}

        let counter = tokio::spawn(async move {
            let (mut got, mut bytes, mut last) = (0usize, 0usize, Instant::now());
            while let Ok(Some(p)) = tokio::time::timeout(Duration::from_secs(2), rx_b.recv()).await
            {
                got += 1;
                bytes += p.len();
                last = Instant::now();
            }
            (got, bytes, last)
        });
        let (cpu0, t0) = (process_cpu_secs(), Instant::now());
        let mut sent_ok = 0usize;
        for _ in 0..n {
            if dev_a.send_to_peer(&pk_b, &pkt).await {
                sent_ok += 1;
            }
        }
        let send_secs = t0.elapsed().as_secs_f64();
        let (got, bytes, last) = counter.await.unwrap();
        let secs = last.duration_since(t0).as_secs_f64().max(1e-9);
        let cpu = process_cpu_secs() - cpu0;
        println!(
            "BENCH direct-udp size={size} sent={n} encap_ok={sent_ok} delivered={got} loss={:.2}% \
             send_pps={:.0} delivered_pps={:.0} delivered_mbps={:.1} wall={secs:.2}s cpu={cpu:.2}s cpu_per_gbit={:.2}s",
            100.0 * (n - got.min(n)) as f64 / n as f64,
            n as f64 / send_secs,
            got as f64 / secs,
            bytes as f64 * 8.0 / secs / 1e6,
            cpu / (bytes as f64 * 8.0 / 1e9).max(1e-9),
        );
        drop((dev_a, dev_b));
    }

    #[tokio::test]
    async fn pq_psk_default_off_preserves_classical_wg_with_zero_pq_state() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        assert_eq!(dev_a.pq_psk_mode(), super::super::pq_psk::PqPskMode::Off);
        assert_eq!(dev_b.pq_psk_mode(), super::super::pq_psk::PqPskMode::Off);

        dev_a.ensure_direct_demux(sock_a.clone());
        dev_b.ensure_direct_demux(sock_b.clone());
        dev_a
            .add_direct_peer(sock_a, b.public.to_bytes(), IP_B, addr_b, true)
            .await;
        dev_b
            .add_direct_peer(sock_b, a.public.to_bytes(), IP_A, addr_a, false)
            .await;

        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        wait_connected(&dev_a, &pk_b).await;
        wait_connected(&dev_b, &pk_a).await;

        let snap_a = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
        let snap_b = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
        assert_eq!(snap_a.status, super::super::pq_psk::PqPeerStatus::Disabled);
        assert_eq!(snap_b.status, super::super::pq_psk::PqPeerStatus::Disabled);
        assert_eq!(snap_a.current_epoch, 0);
        assert!(snap_a.psk_fingerprint.is_none());
        assert!(!dev_a.rotate_peer_pq_psk(&pk_b).await);

        let pkt = synthetic_ipv4(IP_A, IP_B, b"classical default-off payload");
        send_until_ok(&dev_a, &pk_b, &pkt).await;
        let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, pkt);

        let reply = synthetic_ipv4(IP_B, IP_A, b"classical default-off reply");
        send_until_ok(&dev_b, &pk_a, &reply).await;
        let got_reply = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_reply, reply);
    }

    #[tokio::test]
    async fn pq_psk_required_establishes_mlkem768_hybrid_session_on_direct_and_carrier_peers() {
        use super::super::pq_psk::{PqPeerStatus, PqPskConfig, PqPskMode};

        // 1. Shared direct demux carrier with Required + configured_psk
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = PqPskConfig {
            mode: PqPskMode::Required,
            configured_psk: Some([0x42; 32]),
            ..PqPskConfig::default()
        };
        dev_a.set_pq_psk_config(cfg.clone());
        dev_b.set_pq_psk_config(cfg);

        dev_a.ensure_direct_demux(sock_a.clone());
        dev_b.ensure_direct_demux(sock_b.clone());
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        dev_a
            .add_direct_peer(sock_a, pk_b, IP_B, addr_b, true)
            .await;
        dev_b
            .add_direct_peer(sock_b, pk_a, IP_A, addr_a, false)
            .await;

        // Queue an outbound packet while PQ negotiation may still be in progress
        let early_pkt = synthetic_ipv4(IP_A, IP_B, b"early packet buffered under pq-psk");
        assert!(dev_a.send_ip_packet(&early_pkt).await);

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if matches!(sa.status, PqPeerStatus::Established { epoch: 1 })
                    && matches!(sb.status, PqPeerStatus::Established { epoch: 1 })
                {
                    assert!(sa.psk_fingerprint.is_some());
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("PQ-PSK Required handshake must establish epoch 1 on direct demux");

        wait_connected(&dev_a, &pk_b).await;
        wait_connected(&dev_b, &pk_a).await;

        let pkt_ab = synthetic_ipv4(IP_A, IP_B, b"ml-kem-768 direct payload A->B");
        send_until_ok(&dev_a, &pk_b, &pkt_ab).await;
        let mut saw_ab = false;
        for _ in 0..4 {
            let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .unwrap()
                .unwrap();
            if got == pkt_ab {
                saw_ab = true;
                break;
            }
        }
        assert!(
            saw_ab,
            "expected direct A->B payload over ML-KEM-768 session"
        );

        let pkt_ba = synthetic_ipv4(IP_B, IP_A, b"ml-kem-768 direct payload B->A");
        send_until_ok(&dev_b, &pk_a, &pkt_ba).await;
        let got_ba = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_ba, pkt_ba);

        // 2. Dedicated carrier peer (`add_peer`) in Required mode
        let c = WgKeypair::generate();
        let d = WgKeypair::generate();
        let sock_c = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_d = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_c = sock_c.local_addr().unwrap();
        let addr_d = sock_d.local_addr().unwrap();
        let (mut dev_c, _rx_c) = WgDevice::new(c.secret.clone());
        let (mut dev_d, mut rx_d) = WgDevice::new(d.secret.clone());
        let req_cfg = PqPskConfig {
            mode: PqPskMode::Required,
            ..PqPskConfig::default()
        };
        dev_c.set_pq_psk_config(req_cfg.clone());
        dev_d.set_pq_psk_config(req_cfg);
        let pk_c = c.public.to_bytes();
        let pk_d = d.public.to_bytes();
        dev_c.add_peer(pk_d, IP_B, Carrier::direct(sock_c, addr_d), true);
        dev_d.add_peer(pk_c, IP_A, Carrier::direct(sock_d, addr_c), false);

        wait_connected(&dev_c, &pk_d).await;
        let sc = dev_c.peer_pq_psk_snapshot(&pk_d).await.unwrap();
        let sd = dev_d.peer_pq_psk_snapshot(&pk_c).await.unwrap();
        assert_eq!(sc.status, PqPeerStatus::Established { epoch: 1 });
        assert_eq!(sd.status, PqPeerStatus::Established { epoch: 1 });
        assert_eq!(sc.psk_fingerprint, sd.psk_fingerprint);

        let pkt_cd = synthetic_ipv4(IP_A, IP_B, b"ml-kem-768 carrier peer payload");
        send_until_ok(&dev_c, &pk_d, &pkt_cd).await;
        let got_cd = tokio::time::timeout(Duration::from_secs(2), rx_d.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_cd, pkt_cd);
    }

    #[tokio::test]
    async fn pq_psk_required_vs_off_and_mismatched_psk_fail_closed() {
        use super::super::pq_psk::{PqPeerStatus, PqPskConfig, PqPskMode};

        // Case 1: Required vs Off -> fails closed with PeerMismatch
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Required,
            ..PqPskConfig::default()
        });
        dev_b.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Off,
            ..PqPskConfig::default()
        });

        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a, addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b, addr_a), true);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                if sa.status == PqPeerStatus::PeerMismatch {
                    assert_eq!(sa.mismatch_count, 1);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Required peer must detect Off peer and fail closed");

        assert!(!dev_a.is_connected(&pk_b).await);
        assert!(!dev_b.is_connected(&pk_a).await);
        let pkt = synthetic_ipv4(IP_A, IP_B, b"must never cross mismatch boundary");
        assert!(!dev_a.send_ip_packet(&pkt).await);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx_b.recv())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx_a.recv())
                .await
                .is_err()
        );

        // Case 2: Required vs Required with mismatched configured_psk -> fails closed
        let c = WgKeypair::generate();
        let d = WgKeypair::generate();
        let sock_c = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_d = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_c = sock_c.local_addr().unwrap();
        let addr_d = sock_d.local_addr().unwrap();
        let (mut dev_c, _rx_c) = WgDevice::new(c.secret.clone());
        let (mut dev_d, mut rx_d) = WgDevice::new(d.secret.clone());
        dev_c.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Required,
            configured_psk: Some([0x11; 32]),
            ..PqPskConfig::default()
        });
        dev_d.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Required,
            configured_psk: Some([0x22; 32]),
            ..PqPskConfig::default()
        });
        let pk_c = c.public.to_bytes();
        let pk_d = d.public.to_bytes();
        dev_c.add_peer(pk_d, IP_B, Carrier::direct(sock_c, addr_d), true);
        dev_d.add_peer(pk_c, IP_A, Carrier::direct(sock_d, addr_c), false);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sc = dev_c.peer_pq_psk_snapshot(&pk_d).await.unwrap();
                let sd = dev_d.peer_pq_psk_snapshot(&pk_c).await.unwrap();
                if sc.status == PqPeerStatus::PeerMismatch
                    && sd.status == PqPeerStatus::PeerMismatch
                {
                    assert!(sc.mismatch_count >= 1);
                    assert!(sd.mismatch_count >= 1);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Mismatched configured_psk must transition both peers to PeerMismatch");

        assert!(!dev_c.is_connected(&pk_d).await);
        assert!(!dev_d.is_connected(&pk_c).await);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx_d.recv())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn pq_psk_optional_downgrades_with_off_peer_and_upgrades_with_pq_peer() {
        use super::super::pq_psk::{PqPeerStatus, PqPskConfig, PqPskMode};

        // 1. Optional vs Off -> DowngradedToClassical and classical traffic flows
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        dev_a.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Optional,
            ..PqPskConfig::default()
        });
        dev_b.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Off,
            ..PqPskConfig::default()
        });
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a, addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b, addr_a), false);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                if sa.status == PqPeerStatus::DowngradedToClassical {
                    assert_eq!(sa.downgraded_count, 1);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Optional peer must downgrade cleanly when remote peer has PQ-PSK Off");

        wait_connected(&dev_a, &pk_b).await;
        let pkt = synthetic_ipv4(IP_A, IP_B, b"optional downgraded classical traffic");
        send_until_ok(&dev_a, &pk_b, &pkt).await;
        let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, pkt);

        // 2. Optional vs Optional -> Upgrades to ML-KEM-768 PSK
        let c = WgKeypair::generate();
        let d = WgKeypair::generate();
        let sock_c = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_d = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_c = sock_c.local_addr().unwrap();
        let addr_d = sock_d.local_addr().unwrap();
        let (mut dev_c, _rx_c) = WgDevice::new(c.secret.clone());
        let (mut dev_d, mut rx_d) = WgDevice::new(d.secret.clone());
        let opt_cfg = PqPskConfig {
            mode: PqPskMode::Optional,
            ..PqPskConfig::default()
        };
        dev_c.set_pq_psk_config(opt_cfg.clone());
        dev_d.set_pq_psk_config(opt_cfg);
        let pk_c = c.public.to_bytes();
        let pk_d = d.public.to_bytes();
        dev_c.add_peer(pk_d, IP_B, Carrier::direct(sock_c, addr_d), true);
        dev_d.add_peer(pk_c, IP_A, Carrier::direct(sock_d, addr_c), false);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sc = dev_c.peer_pq_psk_snapshot(&pk_d).await.unwrap();
                let sd = dev_d.peer_pq_psk_snapshot(&pk_c).await.unwrap();
                if matches!(sc.status, PqPeerStatus::Established { .. })
                    && matches!(sd.status, PqPeerStatus::Established { .. })
                {
                    assert_eq!(sc.psk_fingerprint, sd.psk_fingerprint);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Optional vs Optional must upgrade to ML-KEM-768 PSK");

        wait_connected(&dev_c, &pk_d).await;
        let pkt_up = synthetic_ipv4(IP_A, IP_B, b"optional upgraded pq traffic");
        send_until_ok(&dev_c, &pk_d, &pkt_up).await;
        let got_up = tokio::time::timeout(Duration::from_secs(2), rx_d.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_up, pkt_up);
    }

    #[tokio::test]
    async fn pq_psk_live_rotation_expiry_and_peer_restart_recovery() {
        use super::super::pq_psk::{PqPeerStatus, PqPskConfig, PqPskMode};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = PqPskConfig {
            mode: PqPskMode::Required,
            rekey_interval: Duration::from_millis(600),
            max_lifetime: Duration::from_secs(30),
            retry_interval: Duration::from_millis(150),
            max_retries: 6,
            configured_psk: None,
        };
        dev_a.set_pq_psk_config(cfg.clone());
        dev_b.set_pq_psk_config(cfg.clone());

        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a.clone(), addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b.clone(), addr_a), false);

        // Wait for epoch 1
        let fp1 = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch >= 1 && sa.current_epoch == sb.current_epoch {
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    return sa.psk_fingerprint.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("initial epoch 1 established");

        // Trigger explicit rotation (`rotate_peer_pq_psk`) and verify epoch advances + key changes
        assert!(dev_a.rotate_peer_pq_psk(&pk_b).await);
        let (epoch2, fp2) = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch >= 2 && sa.current_epoch == sb.current_epoch {
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    return (sa.current_epoch, sa.psk_fingerprint.unwrap());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("explicit rotation must advance epoch");
        assert_ne!(fp1, fp2, "rotated ML-KEM-768 PSK must differ from epoch 1");

        // Wait for automatic timer rotation (`rekey_interval = 600ms`) to advance further
        let (epoch3, fp3) = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch > epoch2 && sa.current_epoch == sb.current_epoch {
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    assert!(sa.rotations_completed >= 2);
                    return (sa.current_epoch, sa.psk_fingerprint.unwrap());
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("periodic timer rotation must advance epoch");
        assert_ne!(fp2, fp3);

        wait_connected(&dev_a, &pk_b).await;
        let pkt_rot = synthetic_ipv4(IP_A, IP_B, b"traffic after automatic pq rotation");
        send_until_ok(&dev_a, &pk_b, &pkt_rot).await;
        let got_rot = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_rot, pkt_rot);

        // Simulate Peer B restart on the same socket: Peer B resets to epoch 0 while Peer A is at >= epoch3.
        dev_b.remove_peer(&pk_a).await;
        drop(dev_b);
        let (mut dev_b2, mut rx_b2) = WgDevice::new(b.secret.clone());
        dev_b2.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Required,
            rekey_interval: Duration::from_secs(60),
            max_lifetime: Duration::from_millis(500),
            retry_interval: Duration::from_millis(150),
            max_retries: 6,
            configured_psk: None,
        });
        dev_b2.add_peer(pk_a, IP_A, Carrier::direct(sock_b, addr_a), true);

        let restart_epoch = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b2.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sb.current_epoch > epoch3
                    && sa.current_epoch == sb.current_epoch
                    && matches!(sb.status, PqPeerStatus::Established { .. })
                {
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    return sb.current_epoch;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("restarted peer must negotiate monotonic epoch > previous epoch");
        assert!(restart_epoch > epoch3);

        // Verify max_lifetime expiration triggers re-negotiation and increments expired_count
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let sb = dev_b2.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                if sb.expired_count >= 1
                    && sb.current_epoch > restart_epoch
                    && sa.current_epoch == sb.current_epoch
                    && matches!(sb.status, PqPeerStatus::Established { .. })
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect(
            "expired key must increment expired_count and recover via fresh ML-KEM-768 exchange",
        );

        wait_connected(&dev_a, &pk_b).await;
        wait_connected(&dev_b2, &pk_a).await;
        let pkt_after_exp = synthetic_ipv4(IP_B, IP_A, b"traffic after key expiry recovery");
        send_until_ok(&dev_b2, &pk_a, &pkt_after_exp).await;
        let got_after_exp = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_after_exp, pkt_after_exp);
        let _ = &mut rx_b2;
    }

    #[tokio::test]
    async fn pq_psk_strict_1280_mtu_carrier_and_zero_loss_in_flight_rotation() {
        use super::super::pq_psk::{
            MAX_WIRE_CONTROL_FRAME_LEN, PqPeerStatus, PqPskConfig, PqPskMode,
        };
        use std::sync::atomic::AtomicUsize;

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let proxy_addr_a = proxy_a.local_addr().unwrap();
        let proxy_addr_b = proxy_b.local_addr().unwrap();
        let drops = Arc::new(AtomicUsize::new(0));

        // Enforce a strict 700 B UDP payload cap on the wire between `sock_a`
        // and `sock_b` (strictly tighter than a 1280 B IPv6 minimum MTU minus
        // IPv6/UDP/TURN/DERP headers). Unfragmented 1282 B KIND_INIT or 1202 B
        // KIND_RESP would be 100% dropped here.
        let pump_ab = {
            let rx_sock = proxy_a.clone();
            let tx_sock = proxy_b.clone();
            let drops = drops.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, _)) = rx_sock.recv_from(&mut buf).await {
                    if n > 700 {
                        drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let _ = tx_sock.send_to(&buf[..n], addr_b).await;
                }
            })
        };
        let pump_ba = {
            let rx_sock = proxy_b.clone();
            let tx_sock = proxy_a.clone();
            let drops = drops.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, _)) = rx_sock.recv_from(&mut buf).await {
                    if n > 700 {
                        drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let _ = tx_sock.send_to(&buf[..n], addr_a).await;
                }
            })
        };
        const { assert!(MAX_WIRE_CONTROL_FRAME_LEN <= 700) };

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = PqPskConfig {
            mode: PqPskMode::Required,
            rekey_interval: Duration::from_secs(60),
            max_lifetime: Duration::from_secs(120),
            retry_interval: Duration::from_millis(150),
            max_retries: 6,
            configured_psk: None,
        };
        dev_a.set_pq_psk_config(cfg.clone());
        dev_b.set_pq_psk_config(cfg);

        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a, proxy_addr_a), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b, proxy_addr_b), false);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch >= 1
                    && sa.current_epoch == sb.current_epoch
                    && matches!(sa.status, PqPeerStatus::Established { .. })
                    && matches!(sb.status, PqPeerStatus::Established { .. })
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Required-mode PQ-PSK must establish over strict 700B-MTU carrier");

        wait_connected(&dev_a, &pk_b).await;
        wait_connected(&dev_b, &pk_a).await;

        // Warm up bidirectional transport session before rotating.
        let warmup = synthetic_ipv4(IP_A, IP_B, b"mtu-warmup");
        send_until_ok(&dev_a, &pk_b, &warmup).await;
        let got_warm = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_warm, warmup);

        // Trigger PQ-PSK rotation while streaming 20 in-flight packets at 5ms intervals
        // across the rotation window: verify ZERO packet loss and ZERO oversized drops.
        let sender = dev_a.sender();
        assert!(dev_a.rotate_peer_pq_psk(&pk_b).await);
        let mut expected_payloads = Vec::new();
        for seq in 0..20u32 {
            let msg = format!("in-flight-rot-seq-{seq:02}");
            let pkt = synthetic_ipv4(IP_A, IP_B, msg.as_bytes());
            expected_payloads.push(pkt.clone());
            assert!(sender.send_ip_packet(&pkt).await);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        for expected in &expected_payloads {
            let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .expect("in-flight packet during PQ-PSK rotation must not be dropped")
                .unwrap();
            assert_eq!(&got, expected);
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch >= 2 && sa.current_epoch == sb.current_epoch {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("rotation to epoch 2 must complete over strict 700B-MTU carrier");

        assert_eq!(
            drops.load(Ordering::Relaxed),
            0,
            "zero control or data frames may exceed the 700B strict MTU limit"
        );
        pump_ab.abort();
        pump_ba.abort();
        let _ = &mut rx_a;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pq_psk_direct_probe_shares_handle_and_preserves_psk_across_promotion_and_rotation() {
        use super::super::pq_psk::{PqPeerStatus, PqPskConfig, PqPskMode};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();

        // Relay carrier sockets for initial incumbent peer installation.
        let relay_sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr_a = relay_sock_a.local_addr().unwrap();
        let relay_addr_b = relay_sock_b.local_addr().unwrap();

        // Direct demux sockets for make-before-break shadow direct probes.
        let direct_sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let direct_sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let direct_addr_a = direct_sock_a.local_addr().unwrap();
        let direct_addr_b = direct_sock_b.local_addr().unwrap();

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = PqPskConfig {
            mode: PqPskMode::Required,
            rekey_interval: Duration::from_secs(60),
            max_lifetime: Duration::from_secs(300),
            retry_interval: Duration::from_millis(100),
            max_retries: 6,
            configured_psk: None,
        };
        dev_a.set_pq_psk_config(cfg.clone());
        dev_b.set_pq_psk_config(cfg);

        dev_a.ensure_direct_demux(direct_sock_a.clone());
        dev_b.ensure_direct_demux(direct_sock_b.clone());

        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::direct(relay_sock_a.clone(), relay_addr_b),
            true,
        );
        dev_b.add_peer(
            pk_a,
            IP_A,
            Carrier::direct(relay_sock_b, relay_addr_a),
            false,
        );

        let fp1 = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch == 1
                    && sb.current_epoch == 1
                    && matches!(sa.status, PqPeerStatus::Established { epoch: 1 })
                    && matches!(sb.status, PqPeerStatus::Established { epoch: 1 })
                {
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    return sa.psk_fingerprint.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("epoch 1 must establish on relay carrier");

        let psk1_a = dev_a.peer_tunn_psk(&pk_b).await.unwrap().expect("psk1");
        let psk1_b = dev_b.peer_tunn_psk(&pk_a).await.unwrap().expect("psk1");
        assert_eq!(psk1_a, psk1_b);

        // Start shadow direct probe on B first and verify a classical (`PSK = None`)
        // HandshakeInit fails to complete because the shadow probe uses `Some(psk1_b)`.
        dev_b
            .start_direct_probe(direct_sock_b.clone(), pk_a, IP_A, direct_addr_a, false)
            .await;
        assert_eq!(dev_b.probe_tunn_psk(&pk_a).await.unwrap(), Some(psk1_b));
        {
            let mut classical_attacker =
                Tunn::new(a.secret.clone(), b.public, None, None, 999, None);
            let mut buf_att = vec![0u8; WG_BUF];
            let mut buf_probe = vec![0u8; WG_BUF];
            let classical_init =
                match classical_attacker.format_handshake_initiation(&mut buf_att, false) {
                    TunnResult::WriteToNetwork(b) => b.to_vec(),
                    other => panic!("expected classical HandshakeInit, got {other:?}"),
                };
            let probe_tunn = dev_b.probes.get(&pk_a).unwrap().tunn.clone();
            let resp_bytes = {
                let mut pt = probe_tunn.lock().await;
                match pt.decapsulate(None, &classical_init, &mut buf_probe) {
                    TunnResult::WriteToNetwork(b) => b.to_vec(),
                    other => panic!("expected HandshakeResponse, got {other:?}"),
                }
            };
            assert!(
                matches!(
                    classical_attacker.decapsulate(None, &resp_bytes, &mut buf_att),
                    TunnResult::Err(_)
                ),
                "classical PSK=None peer must never complete a handshake with a Required-mode shadow probe"
            );
        }

        // Now start fresh shadow direct probes (`probing = true`) on both sides.
        dev_b
            .start_direct_probe(direct_sock_b.clone(), pk_a, IP_A, direct_addr_a, false)
            .await;
        dev_a
            .start_direct_probe(direct_sock_a.clone(), pk_b, IP_B, direct_addr_b, true)
            .await;

        // Verify shadow probes immediately inherited `psk1` (not classical `None` and not a random guard PSK).
        assert_eq!(dev_a.probe_tunn_psk(&pk_b).await.unwrap(), Some(psk1_a));
        assert_eq!(dev_b.probe_tunn_psk(&pk_a).await.unwrap(), Some(psk1_b));

        // Wait for the PQ-keyed shadow direct probe handshake to latch bidirectionally.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if dev_a.probe_handshake_done(&pk_b) == Some(true)
                    && dev_b.probe_handshake_done(&pk_a) == Some(true)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("shadow direct probe must complete WG handshake using inherited PQ-PSK");

        // Trigger a live PQ-PSK rotation to epoch = 2 WHILE the shadow probe is still in `probes` (before promotion).
        assert!(dev_a.rotate_peer_pq_psk(&pk_b).await);
        let fp2 = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch == 2 && sb.current_epoch == 2 {
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    return sa.psk_fingerprint.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("rotation to epoch 2 while probe is in flight must succeed");
        assert_ne!(fp1, fp2);

        // Both the incumbent `Peer` AND the shadow `probe` must now hold the rotated `epoch = 2` PSK!
        let psk2_a = dev_a.peer_tunn_psk(&pk_b).await.unwrap().expect("psk2");
        let psk2_b = dev_b.peer_tunn_psk(&pk_a).await.unwrap().expect("psk2");
        assert_eq!(psk2_a, psk2_b);
        assert_ne!(psk2_a, psk1_a);
        assert_eq!(dev_a.probe_tunn_psk(&pk_b).await.unwrap(), Some(psk2_a));
        assert_eq!(dev_b.probe_tunn_psk(&pk_a).await.unwrap(), Some(psk2_b));

        // Rebuild the primary relay Peer in-place (`add_peer`) while the shadow probe is active
        // and verify `rebind_primary` preserves the shared `PqPeerHandle`, `epoch = 2`, and `psk2_a`.
        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::direct(relay_sock_a.clone(), relay_addr_b),
            true,
        );
        assert_eq!(
            dev_a
                .peer_pq_psk_snapshot(&pk_b)
                .await
                .unwrap()
                .current_epoch,
            2
        );
        assert_eq!(dev_a.peer_tunn_psk(&pk_b).await.unwrap(), Some(psk2_a));
        assert_eq!(dev_a.probe_tunn_psk(&pk_b).await.unwrap(), Some(psk2_a));

        // Promote the shadow direct probes on both sides and verify epoch = 2, rotations_completed = 1,
        // and `peer_tunn_psk == Some(psk2)` are preserved on the promoted direct peers.
        assert!(dev_a.promote_direct_probe(&pk_b));
        assert!(dev_b.promote_direct_probe(&pk_a));

        let sa_after = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
        let sb_after = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
        assert_eq!(sa_after.current_epoch, 2);
        assert_eq!(sb_after.current_epoch, 2);
        assert_eq!(sa_after.rotations_completed, 1);
        assert_eq!(sb_after.rotations_completed, 1);
        assert_eq!(sa_after.psk_fingerprint, Some(fp2));
        assert_eq!(sb_after.psk_fingerprint, Some(fp2));
        assert_eq!(dev_a.peer_tunn_psk(&pk_b).await.unwrap(), Some(psk2_a));
        assert_eq!(dev_b.peer_tunn_psk(&pk_a).await.unwrap(), Some(psk2_b));

        // Verify data traffic flows over the promoted direct carrier and a subsequent rotation (epoch = 3) succeeds.
        assert!(dev_a.rotate_peer_pq_psk(&pk_b).await);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if sa.current_epoch == 3 && sb.current_epoch == 3 {
                    assert_eq!(sa.psk_fingerprint, sb.psk_fingerprint);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("rotation to epoch 3 on promoted direct peer must succeed");

        wait_connected(&dev_a, &pk_b).await;
        let payload = synthetic_ipv4(IP_A, IP_B, b"direct-promoted-pq-psk-epoch3");
        send_until_ok(&dev_a, &pk_b, &payload).await;
        let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
        let _ = &mut rx_a;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pq_psk_direct_probe_created_during_initial_guard_blocks_classical_and_unlocks_on_establish()
     {
        for a_is_preferred in [true, false] {
            pq_psk_direct_probe_initial_guard_scenario(a_is_preferred).await;
        }
    }

    async fn pq_psk_direct_probe_initial_guard_scenario(a_is_preferred: bool) {
        use super::super::pq_psk::{PqPeerStatus, PqPskConfig, PqPskMode};

        let mut a = WgKeypair::generate();
        let mut b = WgKeypair::generate();
        if (a.public.to_bytes() < b.public.to_bytes()) != a_is_preferred {
            std::mem::swap(&mut a, &mut b);
        }
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        assert_eq!(pk_a < pk_b, a_is_preferred);

        // Bind dead/unconnected relay sockets first so initial PQ negotiation stays in `Negotiating { epoch: 1 }`
        // with `guard_active == true`.
        let dead_sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dead_sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let blackhole_dst: SocketAddr = "127.0.0.1:9".parse().unwrap();

        let direct_sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let direct_sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let direct_addr_a = direct_sock_a.local_addr().unwrap();
        let direct_addr_b = direct_sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, _rx_b) = WgDevice::new(b.secret.clone());
        let cfg = PqPskConfig {
            mode: PqPskMode::Required,
            rekey_interval: Duration::from_secs(60),
            max_lifetime: Duration::from_secs(300),
            retry_interval: Duration::from_millis(80),
            max_retries: 10,
            configured_psk: None,
        };
        dev_a.set_pq_psk_config(cfg.clone());
        dev_b.set_pq_psk_config(cfg);
        dev_a.ensure_direct_demux(direct_sock_a.clone());
        dev_b.ensure_direct_demux(direct_sock_b.clone());

        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::direct(dead_sock_a.clone(), blackhole_dst),
            true,
        );
        dev_b.add_peer(
            pk_a,
            IP_A,
            Carrier::direct(dead_sock_b.clone(), blackhole_dst),
            false,
        );

        // Start shadow direct probes WHILE `epoch = 1` is still `Negotiating` (`guard_active == true`).
        dev_b
            .start_direct_probe(direct_sock_b.clone(), pk_a, IP_A, direct_addr_a, false)
            .await;
        dev_a
            .start_direct_probe(direct_sock_a.clone(), pk_b, IP_B, direct_addr_b, true)
            .await;

        assert!(
            dev_a.probe_tunn_psk(&pk_b).await.unwrap().is_some(),
            "shadow probe created under Required guard must have a non-None guard PSK"
        );
        assert!(
            dev_b.probe_tunn_psk(&pk_a).await.unwrap().is_some(),
            "shadow probe created under Required guard must have a non-None guard PSK"
        );
        assert_eq!(dev_a.probe_handshake_done(&pk_b), Some(false));

        // Connect the incumbents through their own dedicated-reader sockets.
        // The shadow sockets already have demux readers: migrating a primary
        // onto one adds competing readers and a shadow source route can then
        // consume its WG records. This test exercises PQ guard unlock, not
        // carrier socket migration.
        dev_a
            .peers
            .get(&pk_b)
            .unwrap()
            .carrier
            .set_direct_dst(dead_sock_b.local_addr().unwrap());
        dev_b
            .peers
            .get(&pk_a)
            .unwrap()
            .carrier
            .set_direct_dst(dead_sock_a.local_addr().unwrap());

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let sa = dev_a.peer_pq_psk_snapshot(&pk_b).await.unwrap();
                let sb = dev_b.peer_pq_psk_snapshot(&pk_a).await.unwrap();
                if matches!(sa.status, PqPeerStatus::Established { epoch: 1 })
                    && matches!(sb.status, PqPeerStatus::Established { epoch: 1 })
                    && dev_a.probe_handshake_done(&pk_b) == Some(true)
                    && dev_b.probe_handshake_done(&pk_a) == Some(true)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("shadow probe must unlock and complete WG handshake once epoch 1 establishes");

        let negotiated_psk = dev_a.peer_tunn_psk(&pk_b).await.unwrap().expect("psk");
        assert_eq!(
            dev_a.probe_tunn_psk(&pk_b).await.unwrap(),
            Some(negotiated_psk)
        );
        assert_eq!(
            dev_b.probe_tunn_psk(&pk_a).await.unwrap(),
            Some(negotiated_psk)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pq_required_probe_punches_its_nat_mapping_before_the_psk_lands() {
        // Realnet rn-pq: with the INIT deferred until the PQ PSK, the probing
        // side sent nothing toward the peer for 1.5–3 s, so the peer's first
        // packet reached our Linux NAT first and took the tuple. The probe
        // must open its mapping at once with an authenticated disco ping.
        use super::super::disco;
        use super::super::pq_psk::{PqPskConfig, PqPskMode};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        // A dead relay keeps epoch 1 `Negotiating`, i.e. the guard active.
        let dead = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let probe_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        dev_a.set_pq_psk_config(PqPskConfig {
            mode: PqPskMode::Required,
            rekey_interval: Duration::from_secs(60),
            max_lifetime: Duration::from_secs(300),
            retry_interval: Duration::from_secs(30),
            max_retries: 10,
            configured_psk: None,
        });
        dev_a.ensure_direct_demux(probe_sock.clone());
        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::direct(dead.clone(), "127.0.0.1:9".parse().unwrap()),
            true,
        );
        dev_a
            .start_direct_probe(probe_sock.clone(), pk_b, IP_B, peer_addr, true)
            .await;

        let mut buf = [0u8; 2048];
        let (n, from) =
            tokio::time::timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf))
                .await
                .expect(
                    "the probe sent nothing toward the peer while the PQ guard deferred its INIT",
                )
                .unwrap();
        assert_eq!(
            from,
            probe_sock.local_addr().unwrap(),
            "punch must leave the probe's own socket"
        );
        let shared = disco::shared_secret(&b.secret, &a.public);
        let ping = disco::parse(&buf[..n], &shared).expect("an authenticated disco frame");
        assert_eq!((ping.kind, ping.sender), (disco::KIND_PING, pk_a));
        // The guard still holds: no classical INIT followed the punch.
        let more =
            tokio::time::timeout(Duration::from_millis(300), peer_sock.recv_from(&mut buf)).await;
        assert!(
            more.is_err(),
            "nothing but the punch may leave while the guard is active"
        );
    }

    // -----------------------------------------------------------------------
    // MeshHarbor B6 — On-demand pair tunneling (`按需pair隧道`)
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn b6_idle_background_traffic_baseline_and_deferred_initial_dormancy() {
        // 1. Classic always-on baseline (`OnDemandConfig::disabled()`):
        //    Installing a pair immediately emits a 148-byte Type 1 Handshake
        //    Initiation + 92-byte Type 2 Handshake Response + 32-byte Type 4
        //    empty keepalive (272 bytes total across the pair) with 0 business
        //    IP packets sent.
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());

        let (mut classic_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut classic_b, _rx_b) = WgDevice::new(b.secret.clone());
        assert!(!classic_a.on_demand_config().enabled);
        classic_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a, addr_b), true);
        classic_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b, addr_a), false);
        wait_connected(&classic_a, &pk_b).await;
        wait_connected(&classic_b, &pk_a).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let snap_classic_a = classic_a.peer_on_demand_snapshot(&pk_b).unwrap();
        let snap_classic_b = classic_b.peer_on_demand_snapshot(&pk_a).unwrap();
        assert_eq!(
            snap_classic_a.phase,
            super::super::on_demand::OnDemandPhase::Disabled
        );
        assert!(
            snap_classic_a.background_tx_packets >= 1 && snap_classic_a.background_tx_bytes >= 148,
            "classic initiator must emit at least the 148-byte Handshake Initiation at install: {snap_classic_a:?}"
        );
        assert!(
            snap_classic_b.background_tx_packets >= 1 && snap_classic_b.background_tx_bytes >= 92,
            "classic responder must emit at least the 92-byte Handshake Response at install: {snap_classic_b:?}"
        );
        assert_eq!(classic_a.peer_traffic(&pk_b), Some((0, 0)));
        drop((classic_a, classic_b));

        // 2. On-demand pair (`OnDemandConfig::enabled(...)`):
        //    Installing a pair starts both ends in `OnDemandPhase::Dormant` with
        //    ZERO wire packets and ZERO background bytes across multiple 250 ms
        //    timer ticks, while routes remain installed.
        let sock_od_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_od_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (od_addr_a, od_addr_b) = (
            sock_od_a.local_addr().unwrap(),
            sock_od_b.local_addr().unwrap(),
        );
        let (mut od_a, _od_rx_a) = WgDevice::new(a.secret.clone());
        let (mut od_b, _od_rx_b) = WgDevice::new(b.secret.clone());
        let cfg = super::super::on_demand::OnDemandConfig::enabled(Duration::from_millis(300));
        od_a.set_on_demand_config(cfg);
        od_b.set_on_demand_config(cfg);

        od_a.ensure_direct_demux(sock_od_a.clone());
        od_b.ensure_direct_demux(sock_od_b.clone());
        od_a.add_direct_peer(sock_od_a, pk_b, IP_B, od_addr_b, true)
            .await;
        od_b.add_direct_peer(sock_od_b, pk_a, IP_A, od_addr_a, true)
            .await;

        assert_eq!(
            od_a.test_route(&IP_B),
            Some(pk_b),
            "cryptokey route must stay installed while Dormant"
        );
        assert_eq!(od_b.test_route(&IP_A), Some(pk_a));
        assert_eq!(
            od_a.peer_on_demand_phase(&pk_b),
            Some(super::super::on_demand::OnDemandPhase::Dormant)
        );
        assert_eq!(
            od_b.peer_on_demand_phase(&pk_a),
            Some(super::super::on_demand::OnDemandPhase::Dormant)
        );

        // Wait across >2 timer ticks (600 ms) and verify 0 wire packets / 0 bytes.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let snap_od_a = od_a.peer_on_demand_snapshot(&pk_b).unwrap();
        let snap_od_b = od_b.peer_on_demand_snapshot(&pk_a).unwrap();
        assert_eq!(
            snap_od_a.phase,
            super::super::on_demand::OnDemandPhase::Dormant
        );
        assert_eq!(
            snap_od_b.phase,
            super::super::on_demand::OnDemandPhase::Dormant
        );
        assert_eq!(
            snap_od_a.wire_tx_packets, 0,
            "Dormant peer must emit 0 wire packets"
        );
        assert_eq!(
            snap_od_a.wire_tx_bytes, 0,
            "Dormant peer must emit 0 wire bytes"
        );
        assert_eq!(snap_od_a.background_tx_packets, 0);
        assert_eq!(snap_od_a.background_tx_bytes, 0);
        assert_eq!(snap_od_b.wire_tx_packets, 0);
        assert_eq!(snap_od_b.wire_tx_bytes, 0);
        assert!(!od_a.is_connected(&pk_b).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn b6_on_demand_direct_wake_and_idle_retirement_zero_packet_loss() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = super::super::on_demand::OnDemandConfig::enabled(Duration::from_millis(350));
        dev_a.set_on_demand_config(cfg);
        dev_b.set_on_demand_config(cfg);

        dev_a.ensure_direct_demux(sock_a.clone());
        dev_b.ensure_direct_demux(sock_b.clone());
        dev_a
            .add_direct_peer(sock_a, pk_b, IP_B, addr_b, true)
            .await;
        dev_b
            .add_direct_peer(sock_b, pk_a, IP_A, addr_a, true)
            .await;

        assert_eq!(dev_a.peer_is_dormant(&pk_b), Some(true));
        assert_eq!(dev_b.peer_is_dormant(&pk_a), Some(true));

        // 1. First-packet burst wakeup from initial `Dormant` state:
        //    Send a 5-packet burst back-to-back while `Dormant`. All 5 packets
        //    must be queued and flushed in FIFO order upon Handshake Response
        //    with ZERO packet loss.
        let burst: Vec<Vec<u8>> = (0..5u8)
            .map(|i| synthetic_ipv4(IP_A, IP_B, &[b'w', b'a', b'k', b'e', i]))
            .collect();
        let sent = dev_a.send_ip_batch(&burst).await;
        assert_eq!(
            sent,
            burst.len(),
            "all packets in the wake burst must be accepted"
        );

        for expected in &burst {
            let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .expect("burst packet must arrive after on-demand wake")
                .unwrap();
            assert_eq!(
                &got, expected,
                "FIFO delivery with zero packet loss on wake"
            );
        }

        let snap_a1 = dev_a.peer_on_demand_snapshot(&pk_b).unwrap();
        let snap_b1 = dev_b.peer_on_demand_snapshot(&pk_a).unwrap();
        assert_eq!(
            snap_a1.phase,
            super::super::on_demand::OnDemandPhase::Active
        );
        assert_eq!(
            snap_b1.phase,
            super::super::on_demand::OnDemandPhase::Active
        );
        assert_eq!(snap_a1.outbound_wake_count, 1);
        assert_eq!(snap_a1.wake_count, 1);
        assert_eq!(snap_a1.queued_on_wake_packets, 5);
        assert_eq!(snap_a1.flushed_on_wake_packets, 5);
        assert!(
            snap_a1
                .last_wake_latency
                .is_some_and(|d| !d.is_zero() && d < Duration::from_secs(1)),
            "first-packet wake establishment latency must be quantified: {:?}",
            snap_a1.last_wake_latency
        );
        assert_eq!(snap_b1.inbound_wake_count, 1);
        assert_eq!(dev_a.peer_traffic(&pk_b), Some((5, 0)));
        assert_eq!(dev_b.peer_traffic(&pk_a), Some((0, 5)));

        // 2. Idle retirement (`Active -> Dormant`):
        //    Wait past `idle_timeout` (350 ms) + one 250 ms timer tick. Both
        //    peers must transition to `Dormant` in-place without dropping routes
        //    or carrier registrations, and background traffic must freeze at 0.
        tokio::time::timeout(Duration::from_secs(3), async {
            while dev_a.peer_is_dormant(&pk_b) != Some(true)
                || dev_b.peer_is_dormant(&pk_a) != Some(true)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("peers must transition from Active to Dormant after idle_timeout");

        let snap_dormant = dev_a.peer_on_demand_snapshot(&pk_b).unwrap();
        assert_eq!(
            snap_dormant.phase,
            super::super::on_demand::OnDemandPhase::Dormant
        );
        assert_eq!(snap_dormant.dormant_transitions, 1);
        assert_eq!(
            dev_a.test_route(&IP_B),
            Some(pk_b),
            "route preserved across Dormant transition"
        );

        // Verify zero wire emissions while `Dormant`.
        tokio::time::sleep(Duration::from_millis(550)).await;
        let snap_dormant_after = dev_a.peer_on_demand_snapshot(&pk_b).unwrap();
        assert_eq!(
            snap_dormant_after.wire_tx_packets, snap_dormant.wire_tx_packets,
            "zero wire packets emitted while Dormant"
        );
        assert_eq!(
            snap_dormant_after.background_tx_bytes, snap_dormant.background_tx_bytes,
            "zero background bytes emitted while Dormant"
        );

        // 3. Re-wakeup from post-idle `Dormant` in the reverse direction (`B -> A`):
        //    `dev_b` clears its stale `Tunn` sessions in-place via
        //    `reset_sessions_preserving_replay_and_psk` (preserving its peer
        //    index, TAI64N replay watermark, and PSK), initiates a fresh
        //    handshake, and delivers the triggering packet to `dev_a` with
        //    zero loss.
        let reply = synthetic_ipv4(IP_B, IP_A, b"reverse-wake-after-idle");
        assert!(dev_b.send_ip_packet(&reply).await);
        let got_reply = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .expect("reverse wake packet must arrive with zero loss")
            .unwrap();
        assert_eq!(got_reply, reply);

        let snap_b2 = dev_b.peer_on_demand_snapshot(&pk_a).unwrap();
        let snap_a2 = dev_a.peer_on_demand_snapshot(&pk_b).unwrap();
        assert_eq!(
            snap_b2.phase,
            super::super::on_demand::OnDemandPhase::Active
        );
        assert_eq!(
            snap_a2.phase,
            super::super::on_demand::OnDemandPhase::Active
        );
        assert_eq!(snap_b2.outbound_wake_count, 1);
        assert_eq!(snap_b2.flushed_on_wake_packets, 1);
        assert!(snap_b2.last_wake_latency.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn b6_on_demand_relay_carrier_wake_and_hold_coordination() {
        use crate::transport::relay::UdpRelayConn;
        // Verify on-demand wake and idle retirement over a `Carrier::Relay`
        // pair, and verify that active holds (direct upgrade probe, bilateral
        // path trial, and global disable) prevent premature dormancy.
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();

        let relay_sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (ra_addr, rb_addr) = (
            relay_sock_a.local_addr().unwrap(),
            relay_sock_b.local_addr().unwrap(),
        );

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = super::super::on_demand::OnDemandConfig::enabled(Duration::from_millis(300));
        dev_a.set_on_demand_config(cfg);
        dev_b.set_on_demand_config(cfg);

        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(relay_sock_a)), rb_addr),
            true,
        );
        dev_b.add_peer(
            pk_a,
            IP_A,
            Carrier::relay(Arc::new(UdpRelayConn(relay_sock_b)), ra_addr),
            false,
        );

        assert_eq!(dev_a.peer_is_dormant(&pk_b), Some(true));
        assert_eq!(dev_b.peer_is_dormant(&pk_a), Some(true));

        // First packet over Relay wakes the pair with 0 packet loss.
        let pkt1 = synthetic_ipv4(IP_A, IP_B, b"relay-on-demand-first-packet");
        assert!(dev_a.send_ip_packet(&pkt1).await);
        let got1 = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("relay on-demand wake packet must arrive")
            .unwrap();
        assert_eq!(got1, pkt1);
        assert_eq!(dev_a.peer_is_dormant(&pk_b), Some(false));

        // Start a shadow direct upgrade probe on `dev_a`: this places an
        // external hold on `pk_b`, preventing `dev_a` from entering `Dormant`
        // even after `idle_timeout` (300 ms) elapses.
        let direct_sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        dev_a.ensure_direct_demux(direct_sock_a.clone());
        dev_a
            .start_direct_probe(
                direct_sock_a,
                pk_b,
                IP_B,
                blackhole.local_addr().unwrap(),
                false,
            )
            .await;
        assert!(dev_a.peer_on_demand_snapshot(&pk_b).unwrap().held);

        tokio::time::sleep(Duration::from_millis(650)).await;
        assert_eq!(
            dev_a.peer_is_dormant(&pk_b),
            Some(false),
            "active direct upgrade probe must hold the incumbent peer out of Dormant"
        );

        // Drop the shadow probe -> hold clears -> peer retires to `Dormant` on
        // the next timer tick after `idle_timeout`.
        dev_a.drop_direct_probe(&pk_b).await;
        assert!(!dev_a.peer_on_demand_snapshot(&pk_b).unwrap().held);
        tokio::time::timeout(Duration::from_secs(3), async {
            while dev_a.peer_is_dormant(&pk_b) != Some(true) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("peer must enter Dormant once the upgrade probe hold is dropped");

        // Disabling on-demand globally transitions the peer to `Disabled`.
        dev_a.set_on_demand_config(super::super::on_demand::OnDemandConfig::disabled());
        assert_eq!(
            dev_a.peer_on_demand_phase(&pk_b),
            Some(super::super::on_demand::OnDemandPhase::Disabled)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn b6_on_demand_simultaneous_wake_standby_sink_and_poke_preserve_dormancy() {
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());

        let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = super::super::on_demand::OnDemandConfig::enabled(Duration::from_millis(350));
        dev_a.set_on_demand_config(cfg);
        dev_b.set_on_demand_config(cfg);

        dev_a.ensure_direct_demux(sock_a.clone());
        dev_b.ensure_direct_demux(sock_b.clone());
        dev_a
            .add_direct_peer(sock_a, pk_b, IP_B, addr_b, true)
            .await;
        dev_b
            .add_direct_peer(sock_b, pk_a, IP_A, addr_a, true)
            .await;

        // 1. Attaching a standby sink (as `OverlayRuntime::sweep_standby` does
        //    for every direct peer) must NOT count as a hold or wake `Dormant`.
        let (_st_tx_a, st_rx_a) = mpsc::channel(8);
        let (_st_tx_b, st_rx_b) = mpsc::channel(8);
        assert!(dev_a.attach_standby_sink(&pk_b, st_rx_a, None));
        assert!(dev_b.attach_standby_sink(&pk_a, st_rx_b, None));
        assert!(!dev_a.peer_on_demand_snapshot(&pk_b).unwrap().held);
        assert_eq!(dev_a.peer_is_dormant(&pk_b), Some(true));
        assert_eq!(dev_b.peer_is_dormant(&pk_a), Some(true));

        // 2. Simultaneous wake: both `dev_a` and `dev_b` send 3-packet bursts
        //    concurrently while `Dormant`. Even if both sides enter `Waking`
        //    simultaneously and cross `HandshakeInit`s on the wire, all 3
        //    packets in each direction must arrive in FIFO order with 0 loss.
        let burst_ab: Vec<Vec<u8>> = (0..3u8)
            .map(|i| synthetic_ipv4(IP_A, IP_B, &[b'a', b'2', b'b', i]))
            .collect();
        let burst_ba: Vec<Vec<u8>> = (0..3u8)
            .map(|i| synthetic_ipv4(IP_B, IP_A, &[b'b', b'2', b'a', i]))
            .collect();
        let (sent_ab, sent_ba) = tokio::join!(
            dev_a.send_ip_batch(&burst_ab),
            dev_b.send_ip_batch(&burst_ba)
        );
        assert_eq!(sent_ab, 3);
        assert_eq!(sent_ba, 3);

        for expected in &burst_ab {
            let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .expect("A->B simultaneous wake packet must arrive")
                .unwrap();
            assert_eq!(
                &got, expected,
                "A->B FIFO order preserved on simultaneous wake"
            );
        }
        for expected in &burst_ba {
            let got = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
                .await
                .expect("B->A simultaneous wake packet must arrive")
                .unwrap();
            assert_eq!(
                &got, expected,
                "B->A FIFO order preserved on simultaneous wake"
            );
        }

        // 3. Background `poke_handshake` (silence/rekey) while `Active` must NOT
        //    refresh `last_business_ns` or block `Active -> Dormant` retirement.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(dev_a.poke_handshake(&pk_b));
        tokio::time::timeout(Duration::from_secs(3), async {
            while dev_a.peer_is_dormant(&pk_b) != Some(true)
                || dev_b.peer_is_dormant(&pk_a) != Some(true)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("poke_handshake while Active must not prevent idle retirement to Dormant");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn b6_on_demand_replay_rejected_while_dormant_and_expired_nat_pinhole_falls_back_with_zero_packet_loss()
     {
        use crate::transport::relay::UdpRelayConn;
        use std::sync::atomic::{AtomicBool, Ordering};

        // 1. Setup a UDP NAT proxy between `dev_a` (`sock_a`) and `dev_b`
        //    (`sock_b`) whose NAT pinhole can be closed (`pinhole_expired = true`)
        //    during `Dormant`, plus an attacker socket (`attacker_sock`) that
        //    captures the first authenticated `HandshakeInit` and replays it
        //    after `dev_b` retires to `Dormant`.
        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let pk_a = a.public.to_bytes();
        let pk_b = b.public.to_bytes();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let nat_proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (addr_a, addr_b, addr_nat) = (
            sock_a.local_addr().unwrap(),
            sock_b.local_addr().unwrap(),
            nat_proxy.local_addr().unwrap(),
        );

        let pinhole_expired = Arc::new(AtomicBool::new(false));
        let captured_init: Arc<std::sync::Mutex<Option<Vec<u8>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let proxy_sock = nat_proxy.clone();
        let proxy_expired = pinhole_expired.clone();
        let proxy_captured = captured_init.clone();
        let proxy_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, src)) = proxy_sock.recv_from(&mut buf).await {
                if src == addr_a {
                    if n == 148 && buf[..4] == [1, 0, 0, 0] {
                        let mut g = proxy_captured.lock().unwrap();
                        if g.is_none() {
                            *g = Some(buf[..n].to_vec());
                        }
                    }
                    if !proxy_expired.load(Ordering::Acquire) {
                        let _ = proxy_sock.send_to(&buf[..n], addr_b).await;
                    }
                } else if src == addr_b && !proxy_expired.load(Ordering::Acquire) {
                    let _ = proxy_sock.send_to(&buf[..n], addr_a).await;
                }
            }
        });

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
        let cfg = super::super::on_demand::OnDemandConfig::enabled(Duration::from_millis(300))
            .with_waking_timeout(Duration::from_millis(180));
        dev_a.set_on_demand_config(cfg);
        dev_b.set_on_demand_config(cfg);

        dev_a.ensure_direct_demux(sock_a.clone());
        dev_b.ensure_direct_demux(sock_b.clone());
        dev_a
            .add_direct_peer(sock_a.clone(), pk_b, IP_B, addr_nat, true)
            .await;
        dev_b
            .add_direct_peer(sock_b.clone(), pk_a, IP_A, addr_nat, true)
            .await;

        // 2. Wake the direct pair with packet 1 so `dev_b` establishes a session
        //    and records `a`'s TAI64N anti-replay watermark.
        let pkt1 = synthetic_ipv4(IP_A, IP_B, b"initial-direct-wake-before-dormant");
        assert!(dev_a.send_ip_packet(&pkt1).await);
        let got1 = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("initial direct wake packet must arrive")
            .unwrap();
        assert_eq!(got1, pkt1);
        let init_bytes = captured_init
            .lock()
            .unwrap()
            .clone()
            .expect("NAT proxy must have captured the initial 148-byte HandshakeInit");

        // 3. Wait for both peers to retire to `Dormant` after `idle_timeout` (300 ms).
        tokio::time::timeout(Duration::from_secs(3), async {
            while dev_a.peer_is_dormant(&pk_b) != Some(true)
                || dev_b.peer_is_dormant(&pk_a) != Some(true)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("both peers must enter Dormant after idle_timeout");

        let snap_b_dormant = dev_b.peer_on_demand_snapshot(&pk_a).unwrap();
        assert_eq!(
            snap_b_dormant.phase,
            super::super::on_demand::OnDemandPhase::Dormant
        );
        let tx_before_replay = snap_b_dormant.wire_tx_packets;
        let inbound_wakes_before = snap_b_dormant.inbound_wake_count;

        // 4. Replay the captured pre-dormancy `HandshakeInit` to `dev_b` both
        //    from the registered direct route (`nat_proxy -> sock_b`) and from an
        //    unknown attacker address (`attacker_sock -> sock_b`).
        //    Neither replay may wake `dev_b`, emit a HandshakeResponse, or
        //    repoint `dev_b`'s direct carrier!
        nat_proxy.send_to(&init_bytes, addr_b).await.unwrap();
        let attacker_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        attacker_sock.send_to(&init_bytes, addr_b).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let snap_b_after_replay = dev_b.peer_on_demand_snapshot(&pk_a).unwrap();
        assert_eq!(
            snap_b_after_replay.phase,
            super::super::on_demand::OnDemandPhase::Dormant,
            "replayed pre-dormancy HandshakeInit must NEVER wake a Dormant peer"
        );
        assert_eq!(
            snap_b_after_replay.inbound_wake_count, inbound_wakes_before,
            "replayed HandshakeInit must not increment inbound_wake_count"
        );
        assert_eq!(
            snap_b_after_replay.wire_tx_packets, tx_before_replay,
            "replayed HandshakeInit must not elicit any wire response from Dormant peer"
        );
        assert_eq!(
            dev_b.direct_src_of(&pk_a),
            Some(addr_nat),
            "replayed HandshakeInit from attacker socket must not repoint direct carrier"
        );

        // 5. Simulate NAT UDP pinhole expiry while `Dormant`, then send a 4-packet
        //    burst on `dev_a`. `dev_a` enters `Waking` and buffers all 4 packets,
        //    then marks its dead direct carrier after `waking_timeout` (180 ms).
        pinhole_expired.store(true, Ordering::Release);
        let burst: Vec<Vec<u8>> = (0..4u8)
            .map(|i| {
                synthetic_ipv4(
                    IP_A,
                    IP_B,
                    &[b'f', b'a', b'l', b'l', b'b', b'a', b'c', b'k', i],
                )
            })
            .collect();
        let sent = dev_a.send_ip_batch(&burst).await;
        assert_eq!(sent, 4);
        assert_eq!(
            dev_a.peer_on_demand_phase(&pk_b),
            Some(super::super::on_demand::OnDemandPhase::Waking)
        );

        tokio::time::timeout(Duration::from_secs(2), async {
            while dev_a.peer_carrier_dead(&pk_b) != Some(true) {
                dev_a.tick_on_demand();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("expired direct NAT pinhole must mark carrier dead within waking_timeout");
        assert!(
            dev_a
                .peer_on_demand_snapshot(&pk_b)
                .unwrap()
                .wake_timeout_count
                >= 1,
            "wake_timeout_count must record the waking timeout"
        );

        // 6. Tear down the dead direct carrier via `remove_peer` (as
        //    `sweep_carrier_health` does) and install a relay fallback carrier.
        //    `dev_a` must inherit all 4 buffered wakeup packets across
        //    `remove_peer -> add_peer` and deliver them in FIFO order with 0 loss!
        dev_a.remove_peer(&pk_b).await;
        let relay_sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (ra_addr, rb_addr) = (
            relay_sock_a.local_addr().unwrap(),
            relay_sock_b.local_addr().unwrap(),
        );
        dev_b.add_peer(
            pk_a,
            IP_A,
            Carrier::relay(Arc::new(UdpRelayConn(relay_sock_b)), ra_addr),
            false,
        );
        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::relay(Arc::new(UdpRelayConn(relay_sock_a)), rb_addr),
            true,
        );

        for expected in &burst {
            let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .expect(
                    "buffered wake packet must arrive over fallback relay carrier with zero loss",
                )
                .unwrap();
            assert_eq!(
                &got, expected,
                "FIFO order preserved across direct->relay wake fallback"
            );
        }
        proxy_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn b6_on_demand_real_linux_netns_nat_wake_and_expired_conntrack_fallback() {
        const INNER_ENV: &str = "MESHHARBOR_B6_NETNS_INNER";
        if std::env::var_os(INNER_ENV).is_none() {
            // Outer process: spawn `unshare -Urn` to construct a real 3-namespace
            // Linux network topology (`ns_a` behind stateful masquerading NAT ->
            // `ns_wan` -> `ns_b`) with zero impact on the host's network namespace.
            let exe = std::env::current_exe().expect("current test binary path");
            let script = r#"
                set -eu
                ip link set lo up
                # Keep the namespace files on a tmpfs private to this mount
                # namespace: `ip netns add` otherwise creates /run/netns/<ns> on
                # the host filesystem, and the empty files left behind failed
                # every later run in the same instance with "File exists".
                mkdir -p /run/netns
                mount -t tmpfs netns-b6 /run/netns
                for ns in ns_a ns_wan ns_b; do
                    ip netns add "$ns"
                    ip -n "$ns" link set lo up
                done
                ip link add veth_a type veth peer name veth_wan_a
                ip link set veth_a netns ns_a
                ip link set veth_wan_a netns ns_wan
                ip link add veth_b type veth peer name veth_wan_b
                ip link set veth_b netns ns_b
                ip link set veth_wan_b netns ns_wan

                ip -n ns_a addr add 10.201.1.2/24 dev veth_a
                ip -n ns_a link set veth_a up
                ip -n ns_a route add default via 10.201.1.1

                ip -n ns_wan addr add 10.201.1.1/24 dev veth_wan_a
                ip -n ns_wan link set veth_wan_a up
                ip -n ns_wan addr add 198.51.100.1/24 dev veth_wan_b
                ip -n ns_wan link set veth_wan_b up
                ip netns exec ns_wan sysctl -qw net.ipv4.ip_forward=1

                # Configure stateful NAT + firewall on ns_wan:
                # Forward from ns_b (198.51.100.2) to ns_a (10.201.1.2) is only
                # permitted when an ESTABLISHED/RELATED UDP conntrack pinhole exists.
                if ip netns exec ns_wan iptables -t nat -A POSTROUTING -s 10.201.1.0/24 -o veth_wan_b -j MASQUERADE 2>/dev/null; then
                    ip netns exec ns_wan iptables -P FORWARD DROP
                    ip netns exec ns_wan iptables -A FORWARD -i veth_wan_a -o veth_wan_b -j ACCEPT
                    ip netns exec ns_wan iptables -A FORWARD -i veth_wan_b -o veth_wan_a -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                elif ip netns exec ns_wan nft -f - <<'NFT' 2>/dev/null
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.201.1.0/24 oifname "veth_wan_b" masquerade
    }
}
table ip filter {
    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "veth_wan_a" oifname "veth_wan_b" accept
        iifname "veth_wan_b" oifname "veth_wan_a" ct state established,related accept
    }
}
NFT
                then
                    :
                else
                    echo "SKIP: neither iptables nor nft available inside unshare -Urn"
                    exit 0
                fi

                ip -n ns_b addr add 198.51.100.2/24 dev veth_b
                ip -n ns_b link set veth_b up
                ip -n ns_b route add default via 198.51.100.1

                MESHHARBOR_B6_NETNS_INNER=1 "$TEST_EXE" --exact overlay::wg::tests::b6_on_demand_real_linux_netns_nat_wake_and_expired_conntrack_fallback --nocapture
            "#;
            let status = std::process::Command::new("unshare")
                .args(["-Urnm", "sh", "-c", script])
                .env("TEST_EXE", exe)
                .status();
            match status {
                Ok(s) => assert!(s.success(), "inner netns NAT test failed with status {s}"),
                Err(e) => eprintln!("skipping netns test (unshare unavailable): {e}"),
            }
            return;
        }

        // Inner process: we have CAP_SYS_ADMIN inside the unshared user+network
        // namespace and `ns_a` (`10.201.1.2` behind stateful NAT `198.51.100.1`)
        // and `ns_b` (`198.51.100.2`) are configured.
        use crate::transport::relay::UdpRelayConn;
        use std::os::fd::AsRawFd;

        fn setns_net(fd: std::os::fd::RawFd) {
            // SAFETY: `fd` is a valid open file descriptor referring to a Linux
            // network namespace (`/proc/self/ns/net` or `/var/run/netns/<ns>`).
            let rc = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
            assert_eq!(
                rc,
                0,
                "libc::setns(CLONE_NEWNET) failed: {}",
                std::io::Error::last_os_error()
            );
        }

        fn bind_std_udp_in_netns(ns: &str, addr: &str) -> std::net::UdpSocket {
            let orig = std::fs::File::open("/proc/self/ns/net").expect("open current netns");
            let target =
                std::fs::File::open(format!("/var/run/netns/{ns}")).expect("open target netns");
            setns_net(target.as_raw_fd());
            let sock = std::net::UdpSocket::bind(addr).expect("bind UDP in target netns");
            sock.set_nonblocking(true).expect("set_nonblocking");
            setns_net(orig.as_raw_fd());
            sock
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let a = WgKeypair::generate();
            let b = WgKeypair::generate();
            let pk_a = a.public.to_bytes();
            let pk_b = b.public.to_bytes();

            let std_sock_a = bind_std_udp_in_netns("ns_a", "10.201.1.2:41820");
            let std_sock_b = bind_std_udp_in_netns("ns_b", "198.51.100.2:51820");
            let sock_a = Arc::new(UdpSocket::from_std(std_sock_a).unwrap());
            let sock_b = Arc::new(UdpSocket::from_std(std_sock_b).unwrap());
            let addr_b_wan: SocketAddr = "198.51.100.2:51820".parse().unwrap();

            // `a` is behind NAT (`10.201.1.2:41820`, masqueraded as `198.51.100.1:41820`).
            // Punch the initial NAT conntrack entry from `ns_a -> ns_b` so `ns_b` can
            // reach `ns_a` via `198.51.100.1:41820`.
            sock_a.send_to(b"punch", addr_b_wan).await.unwrap();
            let mut punch_buf = [0u8; 16];
            let (_, nat_mapped_a) = tokio::time::timeout(
                Duration::from_secs(2),
                sock_b.recv_from(&mut punch_buf),
            )
            .await
            .expect("NAT punch packet must arrive at ns_b")
            .unwrap();

            let (mut dev_a, mut rx_a) = WgDevice::new(a.secret.clone());
            let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());
            let cfg = super::super::on_demand::OnDemandConfig::enabled(Duration::from_millis(300))
                .with_waking_timeout(Duration::from_millis(200));
            dev_a.set_on_demand_config(cfg);
            dev_b.set_on_demand_config(cfg);

            dev_a.ensure_direct_demux(sock_a.clone());
            dev_b.ensure_direct_demux(sock_b.clone());
            dev_a
                .add_direct_peer(sock_a.clone(), pk_b, IP_B, addr_b_wan, true)
                .await;
            dev_b
                .add_direct_peer(sock_b.clone(), pk_a, IP_A, nat_mapped_a, true)
                .await;

            // Phase 1: Outbound wake from `ns_a` (behind NAT) -> `ns_b` (`198.51.100.2:51820`).
            let t0 = Instant::now();
            let pkt1 = synthetic_ipv4(IP_A, IP_B, b"netns-nat-outbound-wake-1");
            assert!(dev_a.send_ip_packet(&pkt1).await);
            let got1 = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .expect("NAT outbound wake packet must arrive at ns_b")
                .unwrap();
            let nat_wake_rtt = t0.elapsed();
            assert_eq!(got1, pkt1);
            let snap_a1 = dev_a.peer_on_demand_snapshot(&pk_b).unwrap();
            eprintln!(
                "B6_NETNS_NAT_METRICS: outbound_nat_wake_rtt_us={} last_wake_latency_us={}",
                nat_wake_rtt.as_micros(),
                snap_a1.last_wake_latency.unwrap_or_default().as_micros()
            );

            // Wait for both ends to retire to `Dormant`.
            tokio::time::timeout(Duration::from_secs(3), async {
                while dev_a.peer_is_dormant(&pk_b) != Some(true)
                    || dev_b.peer_is_dormant(&pk_a) != Some(true)
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("peers must enter Dormant across real Linux netns NAT");

            // Phase 2: Expire the NAT pinhole on `ns_wan` by dropping inbound
            // UDP from `ns_b` (`198.51.100.2`) to `ns_a` on `veth_wan_b` (simulating
            // conntrack UDP mapping timeout while `Dormant`).
            let drop_ok = std::process::Command::new("ip")
                .args([
                    "netns",
                    "exec",
                    "ns_wan",
                    "iptables",
                    "-I",
                    "FORWARD",
                    "1",
                    "-i",
                    "veth_wan_b",
                    "-p",
                    "udp",
                    "--dport",
                    "41820",
                    "-j",
                    "DROP",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !drop_ok {
                let _ = std::process::Command::new("ip")
                    .args([
                        "netns",
                        "exec",
                        "ns_wan",
                        "nft",
                        "insert",
                        "rule",
                        "ip",
                        "filter",
                        "forward",
                        "iifname",
                        "veth_wan_b",
                        "udp",
                        "dport",
                        "41820",
                        "drop",
                    ])
                    .status();
            }

            // Now `dev_b` (`ns_b`) sends a 3-packet burst to `dev_a` (`ns_a`).
            // Because the NAT pinhole on `ns_wan` has expired, `dev_b`'s
            // `HandshakeInit` is dropped by `ns_wan`'s firewall!
            let t_fail_start = Instant::now();
            let burst_ba: Vec<Vec<u8>> = (0..3u8)
                .map(|i| synthetic_ipv4(IP_B, IP_A, &[b'n', b'a', b't', b'-', b'f', b'b', i]))
                .collect();
            assert_eq!(dev_b.send_ip_batch(&burst_ba).await, 3);
            assert_eq!(
                dev_b.peer_on_demand_phase(&pk_a),
                Some(super::super::on_demand::OnDemandPhase::Waking)
            );

            // `dev_b` must convict the dead direct NAT carrier within `waking_timeout` (200 ms)
            // instead of waiting 90 s!
            tokio::time::timeout(Duration::from_secs(2), async {
                while dev_b.peer_carrier_dead(&pk_a) != Some(true) {
                    dev_b.tick_on_demand();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("ns_b must mark dead NAT carrier within waking_timeout");
            let conviction_ms = t_fail_start.elapsed().as_millis();

            // Fall back to relay carrier (bound in `ns_a` and `ns_b` on port 3478,
            // where `ns_a` dials outbound to `ns_b:3478` so NAT allows it).
            dev_b.remove_peer(&pk_a).await;
            let relay_sock_a =
                UdpSocket::from_std(bind_std_udp_in_netns("ns_a", "10.201.1.2:0")).unwrap();
            let relay_sock_b =
                UdpSocket::from_std(bind_std_udp_in_netns("ns_b", "198.51.100.2:3478")).unwrap();
            let relay_b_wan: SocketAddr = "198.51.100.2:3478".parse().unwrap();
            relay_sock_a.send_to(b"punch", relay_b_wan).await.unwrap();
            let (_, relay_a_mapped) = tokio::time::timeout(
                Duration::from_secs(2),
                relay_sock_b.recv_from(&mut punch_buf),
            )
            .await
            .unwrap()
            .unwrap();

            dev_a.add_peer(
                pk_b,
                IP_B,
                Carrier::relay(Arc::new(UdpRelayConn(relay_sock_a)), relay_b_wan),
                true,
            );
            dev_b.add_peer(
                pk_a,
                IP_A,
                Carrier::relay(Arc::new(UdpRelayConn(relay_sock_b)), relay_a_mapped),
                true,
            );

            for expected in &burst_ba {
                let got = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
                    .await
                    .expect("buffered packet must arrive over fallback relay in netns NAT")
                    .unwrap();
                assert_eq!(&got, expected);
            }
            let total_fallback_delivery_ms = t_fail_start.elapsed().as_millis();
            eprintln!(
                "B6_NETNS_NAT_METRICS: expired_nat_conviction_ms={conviction_ms} total_fallback_zero_loss_delivery_ms={total_fallback_delivery_ms}"
            );
        });
    }

    #[tokio::test]
    async fn b8_active_standby_fails_over_on_primary_death_and_fails_back_without_rekey() {
        use super::super::multipath::{MultipathConfig, MultipathMode};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());

        let sock_a0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_a1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_a2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let (addr_a0, addr_b0) = (sock_a0.local_addr().unwrap(), sock_b0.local_addr().unwrap());
        let (addr_a1, addr_b1) = (sock_a1.local_addr().unwrap(), sock_b1.local_addr().unwrap());
        let (addr_a2, addr_b2) = (sock_a2.local_addr().unwrap(), sock_b2.local_addr().unwrap());

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a0.clone(), addr_b0), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b0.clone(), addr_a0), false);
        wait_connected(&dev_a, &pk_b).await;

        let orig_tunn_a = dev_a.peers[&pk_b].tunn.clone();

        // Attach secondary legs 1 (priority 10) and 2 (priority 20) on both ends.
        assert!(dev_a.add_multipath_leg(
            &pk_b,
            1,
            Carrier::direct(sock_a1.clone(), addr_b1),
            10,
            1,
        ));
        assert!(dev_a.add_multipath_leg(
            &pk_b,
            2,
            Carrier::direct(sock_a2.clone(), addr_b2),
            20,
            1,
        ));
        assert!(dev_b.add_multipath_leg(
            &pk_a,
            1,
            Carrier::direct(sock_b1.clone(), addr_a1),
            10,
            1,
        ));
        assert!(dev_b.add_multipath_leg(
            &pk_a,
            2,
            Carrier::direct(sock_b2.clone(), addr_a2),
            20,
            1,
        ));

        assert!(
            dev_a.set_peer_multipath_config(
                &pk_b,
                MultipathConfig::new(MultipathMode::ActiveStandby),
            )
        );
        assert!(
            dev_b.set_peer_multipath_config(
                &pk_a,
                MultipathConfig::new(MultipathMode::ActiveStandby),
            )
        );

        // 1. Primary leg 0 is healthy: traffic rides leg 0.
        let p0 = synthetic_ipv4(IP_A, IP_B, b"on-primary-leg-0");
        assert!(dev_a.send_to_peer(&pk_b, &p0).await);
        let got0 = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got0, p0);
        let snap0 = dev_a.peer_multipath_snapshot(&pk_b).unwrap();
        assert_eq!(snap0.active_tx_leg_id, 0);
        assert_eq!(snap0.legs[0].tx_packets, 1);

        // 2. Mark primary leg 0 unhealthy: next packet immediately fails over to leg 1 (priority 10).
        assert!(dev_a.set_multipath_leg_healthy(&pk_b, 0, false));
        let p1 = synthetic_ipv4(IP_A, IP_B, b"failover-to-leg-1");
        assert!(dev_a.send_to_peer(&pk_b, &p1).await);
        let got1 = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got1, p1);
        let snap1 = dev_a.peer_multipath_snapshot(&pk_b).unwrap();
        assert_eq!(snap1.active_tx_leg_id, 1);
        assert_eq!(snap1.failover_switches, 1);
        assert_eq!(snap1.legs[1].tx_packets, 1);
        assert!(
            Arc::ptr_eq(&orig_tunn_a, &dev_a.peers[&pk_b].tunn),
            "ActiveStandby failover must preserve Tunn session without rekeying"
        );

        // 3. Mark leg 1 unhealthy too: next packet fails over to leg 2 (priority 20).
        assert!(dev_a.set_multipath_leg_healthy(&pk_b, 1, false));
        let p2 = synthetic_ipv4(IP_A, IP_B, b"failover-to-leg-2");
        assert!(dev_a.send_to_peer(&pk_b, &p2).await);
        let got2 = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, p2);
        let snap2 = dev_a.peer_multipath_snapshot(&pk_b).unwrap();
        assert_eq!(snap2.active_tx_leg_id, 2);
        assert_eq!(snap2.failover_switches, 2);
        assert_eq!(snap2.legs[2].tx_packets, 1);

        // 4. Restore primary leg 0 health: immediately fails back to leg 0.
        assert!(dev_a.set_multipath_leg_healthy(&pk_b, 0, true));
        let p3 = synthetic_ipv4(IP_A, IP_B, b"failback-to-leg-0");
        assert!(dev_a.send_to_peer(&pk_b, &p3).await);
        let got3 = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got3, p3);
        let snap3 = dev_a.peer_multipath_snapshot(&pk_b).unwrap();
        assert_eq!(snap3.active_tx_leg_id, 0);
        assert_eq!(snap3.failover_switches, 3);

        // 5. Removing the peer must abort all secondary-leg tasks and break the Arc cycle.
        drop(orig_tunn_a);
        let (tunn_ref, mp_ref) = {
            let p = dev_a.peers.get(&pk_b).unwrap();
            (p.tunn.clone(), p.multipath.clone())
        };
        dev_a.remove_peer(&pk_b).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(Arc::strong_count(&mp_ref), 1);
        assert_eq!(Arc::strong_count(&tunn_ref), 1);
    }

    #[tokio::test]
    async fn b8_redundant_duplicate_send_survives_single_leg_blackhole_and_deduplicates_both_legs()
    {
        use super::super::multipath::{MultipathConfig, MultipathMode};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());

        let sock_a0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_a1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let (addr_a0, addr_b0) = (sock_a0.local_addr().unwrap(), sock_b0.local_addr().unwrap());
        let (addr_a1, addr_b1) = (sock_a1.local_addr().unwrap(), sock_b1.local_addr().unwrap());

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        let primary_a = Carrier::direct(sock_a0.clone(), addr_b0);
        dev_a.add_peer(pk_b, IP_B, primary_a.clone(), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b0.clone(), addr_a0), false);
        wait_connected(&dev_a, &pk_b).await;

        assert!(dev_a.add_multipath_leg(
            &pk_b,
            1,
            Carrier::direct(sock_a1.clone(), addr_b1),
            10,
            1,
        ));
        assert!(dev_b.add_multipath_leg(
            &pk_a,
            1,
            Carrier::direct(sock_b1.clone(), addr_a1),
            10,
            1,
        ));
        assert!(
            dev_a.set_peer_multipath_config(&pk_b, MultipathConfig::new(MultipathMode::Redundant),)
        );
        assert!(
            dev_b.set_peer_multipath_config(&pk_a, MultipathConfig::new(MultipathMode::Redundant),)
        );
        let leg0_rx_baseline = dev_b.peer_multipath_snapshot(&pk_a).unwrap().legs[0].rx_packets;

        // Send 20 packets duplicated across both leg 0 and leg 1.
        for seq in 0u32..20 {
            let pkt = synthetic_ipv4(IP_A, IP_B, &seq.to_be_bytes());
            assert!(dev_a.send_to_peer(&pk_b, &pkt).await);
            let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, pkt);
        }
        // Let all in-flight second copies settle on the receiver.
        tokio::time::sleep(Duration::from_millis(40)).await;
        // Receiver TUN channel must have ZERO duplicate packets queued!
        assert!(
            rx_b.try_recv().is_err(),
            "duplicate copy must never reach TUN"
        );

        let snap_a = dev_a.peer_multipath_snapshot(&pk_b).unwrap();
        assert_eq!(snap_a.redundant_extra_tx_packets, 20);
        assert_eq!(snap_a.legs[0].tx_packets, 20);
        assert_eq!(snap_a.legs[1].tx_packets, 20);

        let snap_b = dev_b.peer_multipath_snapshot(&pk_a).unwrap();
        assert_eq!(snap_b.dedup_dropped, 20);
        assert_eq!(snap_b.legs[0].rx_packets - leg0_rx_baseline, 20);
        assert_eq!(snap_b.legs[1].rx_packets, 20);
        assert_eq!(
            snap_b.legs[0].rx_dedup_hits + snap_b.legs[1].rx_dedup_hits,
            20
        );
        // Passive WG counter loss must report 0 lost packets (span == accepted).
        let (span, accepted) = dev_b.peer_rx_loss(&pk_a).unwrap();
        assert_eq!(span, accepted);

        // Now silently blackhole leg 0 (without even marking it unhealthy yet):
        // Redundant mode still delivers 100% of packets immediately over leg 1 with 0 loss!
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        primary_a.set_direct_dst(blackhole.local_addr().unwrap());
        for seq in 20u32..30 {
            let pkt = synthetic_ipv4(IP_A, IP_B, &seq.to_be_bytes());
            assert!(dev_a.send_to_peer(&pk_b, &pkt).await);
            let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, pkt);
        }
    }

    #[tokio::test]
    async fn b8_aggregate_weighted_striping_and_asymmetric_rtt_reorder_buffer_delivers_strict_in_order()
     {
        use super::super::multipath::{MultipathConfig, MultipathMode};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());

        // Leg 0: goes through an in-test delay proxy adding 18 ms latency A -> B.
        // Leg 1: direct 0 ms loopback socket A -> B.
        let sock_a0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_a1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let addr_a0 = sock_a0.local_addr().unwrap();
        let addr_proxy = sock_proxy.local_addr().unwrap();
        let addr_b0 = sock_b0.local_addr().unwrap();
        let (addr_a1, addr_b1) = (sock_a1.local_addr().unwrap(), sock_b1.local_addr().unwrap());

        // Spawn bidirectional proxy between sock_a0 and sock_b0 that delays A -> B Type-4 data by 18 ms.
        let proxy_sock = sock_proxy.clone();
        let proxy_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, src)) = proxy_sock.recv_from(&mut buf).await {
                let data = buf[..n].to_vec();
                let ps = proxy_sock.clone();
                if src == addr_a0 {
                    let is_type4_data = data.len() > 32 && data[..4] == [4, 0, 0, 0];
                    tokio::spawn(async move {
                        if is_type4_data {
                            tokio::time::sleep(Duration::from_millis(18)).await;
                        }
                        let _ = ps.send_to(&data, addr_b0).await;
                    });
                } else {
                    let _ = ps.send_to(&data, addr_a0).await;
                }
            }
        });

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        dev_a.add_peer(
            pk_b,
            IP_B,
            Carrier::direct(sock_a0.clone(), addr_proxy),
            true,
        );
        dev_b.add_peer(
            pk_a,
            IP_A,
            Carrier::direct(sock_b0.clone(), addr_proxy),
            false,
        );
        wait_connected(&dev_a, &pk_b).await;

        // Attach fast leg 1 with weight = 2 (primary slow leg 0 has weight = 1).
        assert!(dev_a.add_multipath_leg(
            &pk_b,
            1,
            Carrier::direct(sock_a1.clone(), addr_b1),
            10,
            2,
        ));
        assert!(dev_b.add_multipath_leg(
            &pk_a,
            1,
            Carrier::direct(sock_b1.clone(), addr_a1),
            10,
            2,
        ));
        assert!(dev_a.set_peer_multipath_config(
            &pk_b,
            MultipathConfig::new(MultipathMode::Aggregate).with_primary_weight(1),
        ));
        assert!(
            dev_b.set_peer_multipath_config(
                &pk_a,
                MultipathConfig::new(MultipathMode::Aggregate)
                    .with_max_reorder_depth(64)
                    .with_reorder_hold_timeout(Duration::from_millis(80)),
            )
        );

        // Send a burst of 30 packets via `send_ip_batch`.
        let mut batch = Vec::with_capacity(30);
        for seq in 0u32..30 {
            batch.push(synthetic_ipv4(IP_A, IP_B, &seq.to_be_bytes()));
        }
        assert_eq!(dev_a.send_ip_batch(&batch).await, 30);

        let mut received = Vec::with_capacity(30);
        for _ in 0..30 {
            let p = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .unwrap()
                .unwrap();
            received.push(p);
        }
        assert_eq!(
            received, batch,
            "MultipathReorderBuffer must deliver all 30 packets in strict ascending WG counter order despite 18 ms leg RTT asymmetry"
        );

        let snap_a = dev_a.peer_multipath_snapshot(&pk_b).unwrap();
        assert_eq!(snap_a.legs[0].tx_packets, 10);
        assert_eq!(snap_a.legs[1].tx_packets, 20);

        let snap_b = dev_b.peer_multipath_snapshot(&pk_a).unwrap();
        assert!(snap_b.reorder_buffered > 0);
        assert!(snap_b.reorder_reordered_delivered > 0);
        assert_eq!(snap_b.reorder_current_depth, 0);

        proxy_task.abort();
    }

    #[tokio::test]
    async fn b8_aggregate_packet_loss_flushes_parked_tail_after_hold_timeout_without_hanging() {
        use super::super::multipath::{MultipathConfig, MultipathMode};

        let a = WgKeypair::generate();
        let b = WgKeypair::generate();
        let (pk_a, pk_b) = (a.public.to_bytes(), b.public.to_bytes());

        let sock_a0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_a1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let (addr_a0, addr_b0) = (sock_a0.local_addr().unwrap(), sock_b0.local_addr().unwrap());
        let (addr_a1, addr_b1) = (sock_a1.local_addr().unwrap(), sock_b1.local_addr().unwrap());

        let (mut dev_a, _rx_a) = WgDevice::new(a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(b.secret.clone());

        let primary_a = Carrier::direct(sock_a0.clone(), addr_b0);
        dev_a.add_peer(pk_b, IP_B, primary_a.clone(), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b0.clone(), addr_a0), false);
        wait_connected(&dev_a, &pk_b).await;

        assert!(dev_a.add_multipath_leg(
            &pk_b,
            1,
            Carrier::direct(sock_a1.clone(), addr_b1),
            10,
            2,
        ));
        assert!(dev_b.add_multipath_leg(
            &pk_a,
            1,
            Carrier::direct(sock_b1.clone(), addr_a1),
            10,
            2,
        ));
        assert!(dev_a.set_peer_multipath_config(
            &pk_b,
            MultipathConfig::new(MultipathMode::Aggregate).with_primary_weight(1),
        ));
        assert!(
            dev_b.set_peer_multipath_config(
                &pk_a,
                MultipathConfig::new(MultipathMode::Aggregate)
                    .with_reorder_hold_timeout(Duration::from_millis(30)),
            )
        );

        // Blackhole leg 0 so packet #0 (sent on leg 0 by WRR) is LOST, while packets #1 and #2
        // (sent on leg 1 by WRR) arrive at dev_b and are parked waiting for counter #0.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        primary_a.set_direct_dst(blackhole.local_addr().unwrap());

        let p0 = synthetic_ipv4(IP_A, IP_B, b"lost-0");
        let p1 = synthetic_ipv4(IP_A, IP_B, b"tail-1");
        let p2 = synthetic_ipv4(IP_A, IP_B, b"tail-2");
        assert!(dev_a.send_to_peer(&pk_b, &p0).await);
        assert!(dev_a.send_to_peer(&pk_b, &p1).await);
        assert!(dev_a.send_to_peer(&pk_b, &p2).await);

        // No further packets are sent! `spawn_reorder_flush_task` must wake after ~30 ms
        // and flush `p1` and `p2` in order to `rx_b`.
        let got1 = tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
            .await
            .expect("reorder flush task must deliver p1 after hold_timeout")
            .unwrap();
        let got2 = tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
            .await
            .expect("reorder flush task must deliver p2 after hold_timeout")
            .unwrap();
        assert_eq!(got1, p1);
        assert_eq!(got2, p2);

        let snap_b = dev_b.peer_multipath_snapshot(&pk_a).unwrap();
        assert_eq!(snap_b.reorder_timeout_flushed, 2);
        assert_eq!(snap_b.reorder_current_depth, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dormant_peer_timer_parks_at_zero_hz_and_wakes_on_first_packet() {
        use crate::overlay::on_demand::{OnDemandConfig, OnDemandPhase};
        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let pk_a = kp_a.public.to_bytes();
        let pk_b = kp_b.public.to_bytes();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let cfg = OnDemandConfig::enabled(Duration::from_secs(60));
        let (mut dev_a, _rx_a) = WgDevice::new(kp_a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(kp_b.secret.clone());
        dev_a.set_on_demand_config(cfg);
        dev_b.set_on_demand_config(cfg);

        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a, addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b, addr_a), false);

        assert_eq!(
            dev_a.peer_on_demand_snapshot(&pk_b).unwrap().phase,
            OnDemandPhase::Dormant
        );
        // Previously the 250ms timer woke ~2-3 times in 600ms even while Dormant.
        let wakes_a_before = dev_a.peers.get(&pk_b).unwrap().stats.on_demand.timer_wakeups_for_test();
        let wakes_b_before = dev_b.peers.get(&pk_a).unwrap().stats.on_demand.timer_wakeups_for_test();
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            dev_a.peers.get(&pk_b).unwrap().stats.on_demand.timer_wakeups_for_test(),
            wakes_a_before,
            "dormant peer A timer must not wake while idle"
        );
        assert_eq!(
            dev_b.peers.get(&pk_a).unwrap().stats.on_demand.timer_wakeups_for_test(),
            wakes_b_before,
            "dormant peer B timer must not wake while idle"
        );

        // Sending a business IP packet must immediately wake both peers and deliver it.
        let pkt = synthetic_ipv4(IP_A, IP_B, b"wake-dormant-timer");
        assert!(dev_a.send_ip_batch(std::slice::from_ref(&pkt)).await >= 1);
        let got = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("woken peer must deliver first business packet")
            .unwrap();
        assert_eq!(got, pkt);
        assert_eq!(
            dev_a.peer_on_demand_snapshot(&pk_b).unwrap().phase,
            OnDemandPhase::Active
        );
        // Timer must resume once Active.
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            dev_a.peers.get(&pk_b).unwrap().stats.on_demand.timer_wakeups_for_test() > wakes_a_before,
            "timer task must resume once peer wakes to Active"
        );
    }

    #[test]
    fn pooled_batch_workspace_reuses_buffer_and_reclaims_oversized() {
        // Test-local pool isolates reuse assertions from parallel tests sharing the global pool.
        let pool = BatchWorkspacePool::new(
            WG_BATCH_POOL_CAP_DEFAULT,
            WG_BATCH_MAX_RETAINED_WIRE_BYTES,
        );
        let mut ws = pool.take();
        ws.wire_mut().reserve_exact(16 * 1024);
        let ptr_before = ws.wire().as_ptr();
        let cap_before = ws.wire_mut().capacity();
        ws.wire_mut().extend_from_slice(&[0xAB; 1024]);
        ws.parts_mut().1.push((0, 1024));
        drop(ws);

        // Immediately leasing again must reuse the warm allocation (zero realloc)
        // with logical length cleared to 0.
        let mut ws2 = pool.take();
        assert!(ws2.wire().is_empty());
        assert!(ws2.slices().is_empty());
        assert_eq!(ws2.wire().as_ptr(), ptr_before);
        assert_eq!(ws2.wire_mut().capacity(), cap_before);
        drop(ws2);

        // An oversized burst (> WG_BATCH_MAX_RETAINED_WIRE_BYTES) must be
        // reclaimed on drop rather than pinned in the pool.
        let mut big = BatchWorkspace::new();
        big.wire = Vec::with_capacity(WG_BATCH_MAX_RETAINED_WIRE_BYTES + 4096);
        big.wire.extend_from_slice(&[1u8; 64]);
        big.slices = Vec::with_capacity(WG_BATCH_MAX_RETAINED_SLICES + 64);
        big.slices.push((0, 64));
        big.reset_for_pool(WG_BATCH_MAX_RETAINED_WIRE_BYTES);
        assert_eq!(big.wire.capacity(), 0);
        assert_eq!(big.slices.capacity(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn send_batch_over_relay_carrier_uses_send_batch_to_and_latches_dead_on_error() {
        use std::sync::atomic::AtomicUsize;

        struct SpyRelayConn {
            sock: UdpSocket,
            batch_calls: Arc<AtomicUsize>,
            batch_slices_total: Arc<AtomicUsize>,
            fail_batches: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl RelayConn for SpyRelayConn {
            async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> io::Result<usize> {
                self.sock.send_to(buf, dst).await
            }

            async fn send_batch_outcome(
                &self,
                wire: &[u8],
                slices: &[(usize, usize)],
                dst: SocketAddr,
            ) -> crate::transport::relay::RelayBatchOutcome {
                self.batch_calls.fetch_add(1, Ordering::Relaxed);
                self.batch_slices_total
                    .fetch_add(slices.len(), Ordering::Relaxed);
                let mut sent_mask = vec![false; slices.len()];
                if self.fail_batches.load(Ordering::Relaxed) {
                    return crate::transport::relay::RelayBatchOutcome {
                        sent_mask,
                        fatal_err: Some(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "simulated relay reset",
                        )),
                    };
                }
                for (idx, &(off, len)) in slices.iter().enumerate() {
                    if let Err(e) = self.sock.send_to(&wire[off..off + len], dst).await {
                        return crate::transport::relay::RelayBatchOutcome {
                            sent_mask,
                            fatal_err: Some(e),
                        };
                    }
                    sent_mask[idx] = true;
                }
                crate::transport::relay::RelayBatchOutcome {
                    sent_mask,
                    fatal_err: None,
                }
            }

            async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
                self.sock.recv_from(buf).await
            }

            fn local_addr(&self) -> io::Result<SocketAddr> {
                self.sock.local_addr()
            }
        }

        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let pk_a = kp_a.public.to_bytes();
        let pk_b = kp_b.public.to_bytes();

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let batch_calls = Arc::new(AtomicUsize::new(0));
        let batch_slices_total = Arc::new(AtomicUsize::new(0));
        let fail_batches = Arc::new(AtomicBool::new(false));
        let relay_a: Arc<dyn RelayConn> = Arc::new(SpyRelayConn {
            sock: sock_a,
            batch_calls: Arc::clone(&batch_calls),
            batch_slices_total: Arc::clone(&batch_slices_total),
            fail_batches: Arc::clone(&fail_batches),
        });
        let relay_b: Arc<dyn RelayConn> = Arc::new(SpyRelayConn {
            sock: sock_b,
            batch_calls: Arc::new(AtomicUsize::new(0)),
            batch_slices_total: Arc::new(AtomicUsize::new(0)),
            fail_batches: Arc::new(AtomicBool::new(false)),
        });

        let carrier_a = Carrier::relay(relay_a, addr_b);
        let carrier_b = Carrier::relay(relay_b, addr_a);
        let (mut dev_a, _rx_a) = WgDevice::new(kp_a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(kp_b.secret.clone());
        dev_a.add_peer(pk_b, IP_B, Arc::clone(&carrier_a), true);
        dev_b.add_peer(pk_a, IP_A, carrier_b, false);

        // Complete the WireGuard handshake via one probe packet first so the
        // burst below emits pure type-4 data datagrams.
        let warmup = synthetic_ipv4(IP_A, IP_B, b"warmup-relay-batch");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let _ = dev_a.send_to_peer(&pk_b, &warmup).await;
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(150), rx_b.recv()).await
            {
                assert_eq!(got, warmup);
                break;
            }
            assert!(Instant::now() < deadline, "handshake timed out");
        }

        // Send a 6-packet burst: must go through `RelayConn::send_batch_to`
        // in ONE batch call carrying all 6 encrypted slices.
        let burst: Vec<Vec<u8>> = (0u8..6)
            .map(|i| synthetic_ipv4(IP_A, IP_B, &[0x30 + i; 48]))
            .collect();
        let sent = dev_a.send_ip_batch(&burst).await;
        assert_eq!(sent, burst.len());
        assert_eq!(
            batch_calls.load(Ordering::Relaxed),
            1,
            "6-packet relay burst must dispatch in a single send_batch_to call"
        );
        assert_eq!(
            batch_slices_total.load(Ordering::Relaxed),
            burst.len(),
            "send_batch_to must receive all 6 encrypted slices"
        );
        for (i, expected) in burst.iter().enumerate() {
            let got = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out receiving packet {i}"))
                .unwrap();
            assert_eq!(&got, expected, "decrypted payload mismatch at {i}");
        }

        // A hard relay batch error must latch `carrier.is_dead()` cleanly.
        assert!(!carrier_a.is_dead());
        fail_batches.store(true, Ordering::Relaxed);
        let failed = dev_a.send_ip_batch(&burst[..2]).await;
        assert_eq!(failed, 0);
        assert!(
            carrier_a.is_dead(),
            "send_batch_to error must latch Carrier::Relay dead"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversized_2048_ip_packet_is_dropped_cleanly_without_panicking() {
        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let pk_a = kp_a.public.to_bytes();
        let pk_b = kp_b.public.to_bytes();

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (mut dev_a, _rx_a) = WgDevice::new(kp_a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(kp_b.secret.clone());
        dev_a.add_peer(pk_b, IP_B, Carrier::direct(sock_a, addr_b), true);
        dev_b.add_peer(pk_a, IP_A, Carrier::direct(sock_b, addr_a), false);

        // Complete handshake so outbound data packets go directly into `Tunn::encapsulate`.
        let warmup = synthetic_ipv4(IP_A, IP_B, b"warmup-oversize-guard");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let _ = dev_a.send_to_peer(&pk_b, &warmup).await;
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(150), rx_b.recv()).await
            {
                assert_eq!(got, warmup);
                break;
            }
            assert!(Instant::now() < deadline, "handshake timed out");
        }

        // Build a 2048-byte IPv4 packet (`2048 > MAX_WG_PLAINTEXT (2016)` — would panic boringtun).
        let oversized = synthetic_ipv4(IP_A, IP_B, &vec![0xEE; 2048 - 20]);
        assert_eq!(oversized.len(), 2048);
        assert!(oversized.len() > MAX_WG_PLAINTEXT);

        // Single-packet paths drop cleanly without panicking.
        assert!(!dev_a.send_ip_packet(&oversized).await);
        assert!(!dev_a.send_to_peer(&pk_b, &oversized).await);

        // Batched path drops the oversized packet while still delivering valid neighbors.
        let valid_before = synthetic_ipv4(IP_A, IP_B, b"before-oversize");
        let valid_after = synthetic_ipv4(IP_A, IP_B, b"after-oversize");
        let sent = dev_a
            .send_ip_batch(&[valid_before.clone(), oversized, valid_after.clone()])
            .await;
        assert_eq!(sent, 2);

        let got0 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("valid_before timeout")
            .unwrap();
        let got1 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("valid_after timeout")
            .unwrap();
        assert_eq!(got0, valid_before);
        assert_eq!(got1, valid_after);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_batch_skips_emsgsize_and_preserves_prefix_on_fatal_error() {
        use std::sync::atomic::AtomicUsize;

        struct ScriptedRelayConn {
            sock: UdpSocket,
            send_index: Arc<AtomicUsize>,
            /// 0 = normal, 1 = [ok, EMSGSIZE, ok], 2 = [ok, ConnectionReset, ok]
            mode: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl RelayConn for ScriptedRelayConn {
            async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> io::Result<usize> {
                let mode = self.mode.load(Ordering::SeqCst);
                if mode != 0 {
                    let idx = self.send_index.fetch_add(1, Ordering::SeqCst);
                    if idx == 1 {
                        if mode == 1 {
                            #[cfg(unix)]
                            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
                            #[cfg(windows)]
                            return Err(io::Error::from_raw_os_error(10040));
                        } else {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "simulated mid-batch carrier death",
                            ));
                        }
                    }
                }
                self.sock.send_to(buf, dst).await
            }

            async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
                self.sock.recv_from(buf).await
            }

            fn local_addr(&self) -> io::Result<SocketAddr> {
                self.sock.local_addr()
            }
        }

        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let pk_a = kp_a.public.to_bytes();
        let pk_b = kp_b.public.to_bytes();

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let send_index = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(AtomicUsize::new(0));
        let relay_a: Arc<dyn RelayConn> = Arc::new(ScriptedRelayConn {
            sock: sock_a,
            send_index: Arc::clone(&send_index),
            mode: Arc::clone(&mode),
        });
        let relay_b: Arc<dyn RelayConn> = Arc::new(ScriptedRelayConn {
            sock: sock_b,
            send_index: Arc::new(AtomicUsize::new(0)),
            mode: Arc::new(AtomicUsize::new(0)),
        });

        let carrier_a = Carrier::relay(relay_a, addr_b);
        let carrier_b = Carrier::relay(relay_b, addr_a);
        let (mut dev_a, _rx_a) = WgDevice::new(kp_a.secret.clone());
        let (mut dev_b, mut rx_b) = WgDevice::new(kp_b.secret.clone());
        dev_a.add_peer(pk_b, IP_B, Arc::clone(&carrier_a), true);
        dev_b.add_peer(pk_a, IP_A, carrier_b, false);

        let warmup = synthetic_ipv4(IP_A, IP_B, b"warmup-emsgsize");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let _ = dev_a.send_to_peer(&pk_b, &warmup).await;
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(150), rx_b.recv()).await
            {
                assert_eq!(got, warmup);
                break;
            }
            assert!(Instant::now() < deadline, "handshake timed out");
        }

        // Case 1: [ok, EMSGSIZE, ok] skips frame 1 without killing carrier or retrying frame 0.
        mode.store(1, Ordering::SeqCst);
        send_index.store(0, Ordering::SeqCst);
        let batch_emsg = vec![
            synthetic_ipv4(IP_A, IP_B, b"frame-0-ok"),
            synthetic_ipv4(IP_A, IP_B, b"frame-1-emsgsize"),
            synthetic_ipv4(IP_A, IP_B, b"frame-2-ok"),
        ];
        let sent = dev_a.send_ip_batch(&batch_emsg).await;
        assert_eq!(sent, 2, "frame 0 and frame 2 must both succeed");
        assert!(
            !carrier_a.is_dead(),
            "non-fatal EMSGSIZE must NOT latch Carrier::Relay dead"
        );
        let got0 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("frame 0 timeout")
            .unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("frame 2 timeout")
            .unwrap();
        assert_eq!(got0, batch_emsg[0]);
        assert_eq!(got2, batch_emsg[2]);

        // Case 2: [ok, ConnectionReset, ok] preserves prefix count (1) and latches carrier dead.
        mode.store(2, Ordering::SeqCst);
        send_index.store(0, Ordering::SeqCst);
        let batch_fatal = vec![
            synthetic_ipv4(IP_A, IP_B, b"fatal-prefix-0"),
            synthetic_ipv4(IP_A, IP_B, b"fatal-1-reset"),
            synthetic_ipv4(IP_A, IP_B, b"fatal-2-unreached"),
        ];
        let sent_fatal = dev_a.send_ip_batch(&batch_fatal).await;
        assert_eq!(
            sent_fatal, 1,
            "already-sent prefix frame 0 must be preserved in WG accounting"
        );
        assert!(
            carrier_a.is_dead(),
            "hard carrier error must latch Carrier::Relay dead"
        );
        let got_prefix = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("prefix frame 0 timeout")
            .unwrap();
        assert_eq!(got_prefix, batch_fatal[0]);
    }
}
