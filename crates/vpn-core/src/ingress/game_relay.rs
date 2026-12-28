// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure-Rust Native Bidirectional UDP Game Relay (`GameRelayServer`).
//!
//! Zero TCP-over-TCP, zero Mihomo, zero Go GC pauses. Runs directly over UDP on
//! HarborFabric Exit/Hybrid nodes reusing [`NodeAuthTable`], [`IngressRouter`],
//! protected unconnected UDP sockets, and [`GameFecEncoder`]/[`GameFecDecoder`]:
//!
//! - **True RFC 4787 Endpoint-Independent Mapping**: persistent unconnected protected
//!   egress UDP socket keyed strictly by `(user_id, device_id, local_endpoint_key, addr_family)`
//!   — NEVER including remote destination!
//! - **Hitless Entry A -> Entry B failover**: separate public mapping lifecycle (`300 s` idle)
//!   vs transit reconnect grace (`15 s`), preserving identical Exit public `IP:port` and
//!   deduplication state across Entry changes.
//! - **Restrictive inbound filtering by default** with explicit opt-in bounded, rate-limited
//!   Endpoint-Independent Filtering (`GAME_FEAT_EIF_INBOUND`) for authorized console/P2P sessions.
//! - **Instant revocation**: `FlowRevokeWatch::cancelled()` halts forwarding immediately,
//!   closes the egress socket, and releases [`ActiveFlowPermit`].
//! - **Bounded memory & negotiated MTU**: enforces global session/FEC byte ceilings and
//!   negotiated `max_payload` without silent UDP truncation.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use parking_lot::RwLock;
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, Semaphore, mpsc};

use crate::flow_proto::{AuthenticatedUser, FlowRevokeWatch, MhvfStatus, NodeAuthTable};
use crate::game_fec::{
    GameFecDecoder, GameFecEncoder, GameFecMode, MAX_DECODER_BUFFERED_BYTES, MAX_GAME_FEC_PAYLOAD,
};
use crate::game_session::{
    AdaptiveFecController, DecodedGameUdpFrame, DownlinkTelemetryV1, GAME_DEFAULT_SAFE_MAX_PAYLOAD,
    GAME_FEAT_BACKUP_ATTACH, GAME_FEAT_DUAL_PATH, GAME_FEAT_EIF_INBOUND, GAME_FEAT_FRAGMENT,
    GAME_FEAT_KEEPALIVE, GAME_FEAT_RS_FEC, GAME_FEAT_STAGGERED_BURST, GAME_FEAT_XOR_FEC,
    GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD, GAME_OVERLAY_MAX_UDP_WIRE_BYTES, GAME_STATUS_BUSY,
    GAME_STATUS_DEVICE_LIMIT_EXCEEDED, GAME_STATUS_EXIT_DENIED, GAME_STATUS_FLOW_LIMIT_EXCEEDED,
    GAME_STATUS_INTERNAL_ERROR, GAME_STATUS_INVALID_REQUEST, GAME_STATUS_OK,
    GAME_STATUS_QUOTA_EXCEEDED, GAME_STATUS_RESOURCE_EXHAUSTED, GAME_STATUS_SUSPENDED,
    GAME_STATUS_UNAUTHORIZED, GameAcceptV1, GameControlMsg, GameFecPolicy, GameUdpFrameBody,
    GameUdpFragmentReassembler, GameUdpProbePacket, MHGP_PROBE_MAGIC, MHGS_CONTROL_MAGIC,
    OpenGameV1, RegisterDestV1, decode_game_udp_frame, encode_game_udp_fragments,
    encode_game_udp_inline_into, encode_game_udp_into, encode_game_udp_keepalive_into,
    encode_game_udp_probe_into, set_udp_dscp_ef,
};
use crate::ingress::{IngressRouter, IngressServerHandle};
use crate::quota::{ActiveFlowPermit, FlowRejectReason};
use crate::socket_protect::bind_udp_protected;
use crate::types::{CancelToken, TargetAddr};

/// Return `true` iff `ip` is loopback or within MeshHarbor's ChaCha20-Poly1305 encrypted
/// WireGuard/QUIC overlay address space (`100.64.0.0/10` IPv4 CGNAT or `fd72:6f6f:6d6c::/48` IPv6).
///
/// Plaintext bearer `OpenGameV1` control packets MUST arrive over loopback or encrypted overlay
/// transport rather than raw unencrypted public UDP.
pub fn is_loopback_or_overlay_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback() || (seg[0] == 0xfd72 && seg[1] == 0x6f6f && seg[2] == 0x6d6c)
        }
    }
}

/// Configuration limits and timers for [`GameRelayServer`].
#[derive(Debug, Clone)]
pub struct GameRelayConfig {
    /// Maximum concurrent game mappings across all users on this relay.
    pub max_sessions: usize,
    /// Maximum registered short `dst_id` entries per session.
    pub max_destinations_per_session: usize,
    /// Global ceiling on total FEC recovery bytes buffered across all active decoders.
    pub max_global_fec_bytes: usize,
    /// Idle lifetime for the persistent public Exit UDP mapping (default `300 s`).
    pub mapping_idle_timeout: Duration,
    /// Authenticated transit reconnect / Entry failover grace period (default `15 s`).
    pub transit_reconnect_grace: Duration,
    /// Optional NAT-mapping keepalive interval (default `25 s`).
    pub mapping_keepalive_interval: Option<Duration>,
    /// Absolute 10 ms tail-flush deadline from the first packet of a downlink XOR group.
    pub downlink_tail_flush_deadline: Duration,
    /// Default negotiated max raw UDP payload size (default `1312` B for TUN MTU 1360).
    pub default_max_payload: u16,
    /// Allow authorized sessions to opt into bounded Endpoint-Independent Filtering.
    pub allow_eif_opt_in: bool,
    /// Per-mapping rate limit (packets/sec) for unsolicited inbound EIF packets.
    pub eif_unsolicited_pps_limit: u32,
    /// Initial downlink FEC mode (updatable per session via `SetDownlinkFec`).
    pub initial_downlink_fec_mode: GameFecMode,
    /// Optional explicit initial downlink [`GameFecPolicy`] overriding `initial_downlink_fec_mode`
    /// (e.g. `Some(GameFecPolicy::Adaptive)` or `Some(GameFecPolicy::StaggeredBurst { stagger_ms: 4 })`).
    pub initial_downlink_fec_policy: Option<GameFecPolicy>,
    /// Per-session bounded uplink channel depth.
    pub uplink_queue_depth: usize,
    /// Stale FEC decoder group expiry age in milliseconds (enforced inline on every packet).
    pub fec_group_max_age_ms: u64,
    /// Bounded concurrency cap for offloaded async `OpenGameV1` / migration control tasks.
    pub max_concurrent_control_tasks: usize,
    /// Require `OpenGameV1` bearer handshakes to arrive over loopback or encrypted overlay
    /// transport (`100.64.0.0/10` / `fd72:6f6f:6d6c::/48`) — default `true` fail-closed.
    pub require_encrypted_transport_for_open: bool,
    /// Optional shared Entry/Hybrid -> Exit `mhgame1` UDP transit endpoint table keyed by Exit `node_id`.
    /// Enables Entry-only and Hybrid nodes to forward authenticated `MHGS1`/`MHG1` sessions to
    /// remote Exit nodes without ever opening local Internet egress sockets on Entry nodes.
    pub transit_exit_game_endpoints: Option<Arc<RwLock<HashMap<String, SocketAddr>>>>,
}

impl Default for GameRelayConfig {
    fn default() -> Self {
        Self {
            max_sessions: 512,
            max_destinations_per_session: 64,
            max_global_fec_bytes: 16 * 1024 * 1024,
            mapping_idle_timeout: Duration::from_secs(300),
            transit_reconnect_grace: Duration::from_secs(15),
            mapping_keepalive_interval: Some(Duration::from_secs(25)),
            downlink_tail_flush_deadline: Duration::from_millis(10),
            default_max_payload: GAME_DEFAULT_SAFE_MAX_PAYLOAD,
            allow_eif_opt_in: true,
            eif_unsolicited_pps_limit: 60,
            initial_downlink_fec_mode: GameFecMode::Off,
            initial_downlink_fec_policy: None,
            uplink_queue_depth: 256,
            fec_group_max_age_ms: 250,
            max_concurrent_control_tasks: 64,
            require_encrypted_transport_for_open: true,
            transit_exit_game_endpoints: None,
        }
    }
}

/// Strictly destination-independent RFC 4787 mapping pool key.
/// NEVER includes remote destination IP or port!
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MappingPoolKey {
    user_id: String,
    device_id: String,
    local_endpoint_key: u64,
    addr_family_v6: bool,
}

/// Atomic global FEC payload byte budget enforced via CAS loops across all concurrent sessions.
struct GlobalFecBudget {
    used: AtomicUsize,
    limit: usize,
}

impl GlobalFecBudget {
    fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn limit(&self) -> usize {
        self.limit
    }

    /// Atomically reserve `bytes` via CAS loop. Returns `true` iff `used + bytes <= limit`.
    fn try_reserve(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically release `bytes` back to the global FEC budget.
    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.used.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Bounded LRU set of contacted remote peers (`len <= cap` ALWAYS holds).
struct BoundedPeerSet {
    cap: usize,
    tick: u64,
    entries: HashMap<SocketAddr, u64>,
}

impl BoundedPeerSet {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            tick: 0,
            entries: HashMap::new(),
        }
    }

    fn contains(&self, addr: &SocketAddr) -> bool {
        self.entries.contains_key(addr)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn touch_or_insert(&mut self, addr: SocketAddr, registered: &HashMap<SocketAddr, u16>) {
        self.tick = self.tick.wrapping_add(1);
        if let Some(ts) = self.entries.get_mut(&addr) {
            *ts = self.tick;
            return;
        }
        if self.entries.len() >= self.cap {
            // Prefer evicting the oldest unregistered inline peer before registered destinations.
            let victim = self
                .entries
                .iter()
                .filter(|(a, _)| !registered.contains_key(*a))
                .min_by_key(|(_, ts)| **ts)
                .or_else(|| self.entries.iter().min_by_key(|(_, ts)| **ts))
                .map(|(a, _)| *a);
            if let Some(v) = victim {
                self.entries.remove(&v);
            }
        }
        self.entries.insert(addr, self.tick);
    }
}

const MIGRATE_PENDING: u8 = 0;
const MIGRATE_COMMITTED: u8 = 1;
const MIGRATE_CANCELLED: u8 = 2;

enum SessionCommand {
    UplinkDatagram {
        peer: SocketAddr,
        bytes: Vec<u8>,
    },
    MigrateTransit {
        new_peer: SocketAddr,
        initial_destination: Option<SocketAddr>,
        requested_features: u16,
        requested_max_payload: u16,
        mig_state: Arc<AtomicU8>,
        reply_tx: tokio::sync::oneshot::Sender<GameAcceptV1>,
    },
    RegisterDest {
        peer: SocketAddr,
        reg: RegisterDestV1,
    },
    SetDownlinkFec {
        peer: SocketAddr,
        policy: GameFecPolicy,
    },
    RegisterBackupPeer {
        peer: SocketAddr,
        backup_peer: Option<SocketAddr>,
    },
    DownlinkTelemetry {
        peer: SocketAddr,
        telemetry: DownlinkTelemetryV1,
    },
    Close {
        peer: SocketAddr,
    },
}

enum TransitCommand {
    ForwardToExit {
        bytes: Vec<u8>,
    },
    ForwardControlAndClose {
        bytes: Vec<u8>,
    },
}

#[derive(Clone)]
struct TransitSessionEntry {
    generation: u64,
    tx: mpsc::Sender<TransitCommand>,
}

#[derive(Clone)]
struct SessionEntry {
    user_id: String,
    mapping_key: MappingPoolKey,
    tx: mpsc::Sender<SessionCommand>,
    allow_fragment: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MappingSlot {
    Opening,
    Active(u64),
}

/// Shared concurrent lookup tables for [`GameRelayServer`].
///
/// ## Lock Ordering Invariant (P0-1)
/// NEVER hold `by_mapping_key` and `by_session_id` locks simultaneously anywhere in this module!
/// Every read/write acquires at most ONE `RwLock` at a time and releases its guard before touching
/// the other table (if a future change ever requires holding both together, it MUST acquire
/// `by_mapping_key` strictly BEFORE `by_session_id`).
struct SharedRelayState {
    by_session_id: RwLock<HashMap<u64, SessionEntry>>,
    by_mapping_key: RwLock<HashMap<MappingPoolKey, MappingSlot>>,
    /// Entry/Hybrid -> remote Exit transit sessions keyed strictly by `(client_peer, exit_session_id)`
    /// so different clients and different Exits can NEVER collide or hijack each other!
    by_transit_peer_session: RwLock<HashMap<(SocketAddr, u64), TransitSessionEntry>>,
    next_transit_gen: AtomicU64,
    next_frag_id: AtomicU64,
    live_owners: AtomicUsize,
    owners_zero_notify: Notify,
    fec_budget: GlobalFecBudget,
    total_uplink_packets: AtomicU64,
    total_downlink_packets: AtomicU64,
}

impl SharedRelayState {
    fn new(max_global_fec_bytes: usize) -> Self {
        Self {
            by_session_id: RwLock::new(HashMap::new()),
            by_mapping_key: RwLock::new(HashMap::new()),
            by_transit_peer_session: RwLock::new(HashMap::new()),
            next_transit_gen: AtomicU64::new(1),
            next_frag_id: AtomicU64::new(1),
            live_owners: AtomicUsize::new(0),
            owners_zero_notify: Notify::new(),
            fec_budget: GlobalFecBudget::new(max_global_fec_bytes),
            total_uplink_packets: AtomicU64::new(0),
            total_downlink_packets: AtomicU64::new(0),
        }
    }

    fn session_allows_fragment(&self, session_id: u64) -> bool {
        self.by_session_id
            .read()
            .get(&session_id)
            .is_some_and(|e| e.allow_fragment.load(Ordering::Acquire))
    }

    fn set_session_allow_fragment(&self, session_id: u64, allow: bool) {
        if let Some(e) = self.by_session_id.read().get(&session_id) {
            e.allow_fragment.store(allow, Ordering::Release);
        }
    }

    fn active_sessions(&self) -> usize {
        self.live_owners.load(Ordering::Acquire)
    }

    fn try_acquire_owner_slot(&self, max_sessions: usize) -> bool {
        let mut cur = self.live_owners.load(Ordering::Acquire);
        loop {
            if cur >= max_sessions {
                return false;
            }
            match self.live_owners.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_owner_slot(&self) {
        if self.live_owners.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.owners_zero_notify.notify_waiters();
        }
    }

    /// Atomically allocate a unique CSPRNG `session_id` and publish `entry` in `by_session_id`
    /// under a SINGLE `by_session_id` write lock (never touches `by_mapping_key`).
    fn allocate_and_insert_session(&self, entry: SessionEntry) -> Result<u64> {
        let mhgs_prefix = u32::from_be_bytes(MHGS_CONTROL_MAGIC);
        let mhgp_prefix = u32::from_be_bytes(MHGP_PROBE_MAGIC);
        let mut map = self.by_session_id.write();
        let mut raw = [0u8; 8];
        for _ in 0..32 {
            rand::rng().fill_bytes(&mut raw);
            let id = u64::from_be_bytes(raw);
            let top = (id >> 32) as u32;
            if id != 0 && top != mhgs_prefix && top != mhgp_prefix && !map.contains_key(&id) {
                map.insert(id, entry);
                return Ok(id);
            }
        }
        bail!("failed to allocate unique CSPRNG game session_id")
    }

    fn remove_session(&self, session_id: u64, mapping_key: &MappingPoolKey) {
        // Strictly single-lock scopes (P0-1): never hold both locks simultaneously.
        {
            let mut pool = self.by_mapping_key.write();
            if pool.get(mapping_key) == Some(&MappingSlot::Active(session_id)) {
                pool.remove(mapping_key);
            }
        }
        self.by_session_id.write().remove(&session_id);
    }
}

/// RAII reservation guard during session initialization before handing ownership to
/// [`SessionOwnerGuard`]. Cleans up `MappingSlot::Opening` and `live_owners` on any early error.
struct OpeningSessionGuard {
    state: Arc<SharedRelayState>,
    mapping_key: Option<MappingPoolKey>,
    slot_acquired: bool,
}

impl OpeningSessionGuard {
    fn new(state: Arc<SharedRelayState>, mapping_key: MappingPoolKey) -> Self {
        Self {
            state,
            mapping_key: Some(mapping_key),
            slot_acquired: false,
        }
    }

    fn acquire_slot(&mut self, max_sessions: usize) -> bool {
        if self.state.try_acquire_owner_slot(max_sessions) {
            self.slot_acquired = true;
            true
        } else {
            false
        }
    }

    fn commit_into_owner_guard(
        mut self,
        session_id: u64,
        session_fec_bytes: Arc<AtomicUsize>,
        egress_sock: Arc<UdpSocket>,
        permit: Arc<ActiveFlowPermit>,
    ) -> SessionOwnerGuard {
        let mapping_key = self.mapping_key.take().expect("mapping_key still reserved");
        debug_assert!(self.slot_acquired);
        self.slot_acquired = false;
        SessionOwnerGuard {
            session_id,
            mapping_key,
            state: Arc::clone(&self.state),
            session_fec_bytes,
            egress_sock: Some(egress_sock),
            permit: Some(permit),
        }
    }
}

impl Drop for OpeningSessionGuard {
    fn drop(&mut self) {
        if let Some(mk) = self.mapping_key.take() {
            let mut pool = self.state.by_mapping_key.write();
            if pool.get(&mk) == Some(&MappingSlot::Opening) {
                pool.remove(&mk);
            }
        }
        if self.slot_acquired {
            self.state.release_owner_slot();
        }
    }
}

/// RAII session owner guard dropped ONLY when the owner task exits:
/// closes the egress socket, releases [`ActiveFlowPermit`], frees all reserved global FEC bytes,
/// removes session/mapping map entries, and decrements the concurrent-session owner slot LAST!
struct SessionOwnerGuard {
    session_id: u64,
    mapping_key: MappingPoolKey,
    state: Arc<SharedRelayState>,
    session_fec_bytes: Arc<AtomicUsize>,
    egress_sock: Option<Arc<UdpSocket>>,
    permit: Option<Arc<ActiveFlowPermit>>,
}

impl SessionOwnerGuard {
    fn egress_sock(&self) -> &UdpSocket {
        self.egress_sock
            .as_deref()
            .expect("egress_sock alive for session owner lifetime")
    }

    fn permit(&self) -> &ActiveFlowPermit {
        self.permit
            .as_deref()
            .expect("ActiveFlowPermit alive for session owner lifetime")
    }
}

impl Drop for SessionOwnerGuard {
    fn drop(&mut self) {
        drop(self.egress_sock.take());
        drop(self.permit.take());
        let remaining_fec = self.session_fec_bytes.swap(0, Ordering::AcqRel);
        self.state.fec_budget.release(remaining_fec);
        self.state.remove_session(self.session_id, &self.mapping_key);
        self.state.release_owner_slot();
    }
}

/// RAII owner guard for an Entry/Hybrid -> remote Exit game UDP transit bridge task.
struct TransitOwnerGuard {
    key: (SocketAddr, u64),
    generation: u64,
    state: Arc<SharedRelayState>,
    upstream_sock: Option<Arc<UdpSocket>>,
    permit: Option<Arc<ActiveFlowPermit>>,
}

impl Drop for TransitOwnerGuard {
    fn drop(&mut self) {
        drop(self.upstream_sock.take());
        drop(self.permit.take());
        {
            let mut map = self.state.by_transit_peer_session.write();
            if map
                .get(&self.key)
                .is_some_and(|entry| entry.generation == self.generation)
            {
                map.remove(&self.key);
            }
        }
        self.state.release_owner_slot();
    }
}

/// Live telemetry snapshot for a running [`GameRelayServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameRelayStats {
    pub active_sessions: usize,
    pub global_fec_bytes: usize,
    pub total_uplink_packets: u64,
    pub total_downlink_packets: u64,
}

/// Running native UDP Game Relay server handle.
pub struct GameRelayHandle {
    inner: IngressServerHandle,
    state: Arc<SharedRelayState>,
}

impl GameRelayHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    pub fn stats(&self) -> GameRelayStats {
        GameRelayStats {
            active_sessions: self.state.active_sessions(),
            global_fec_bytes: self.state.fec_budget.used(),
            total_uplink_packets: self.state.total_uplink_packets.load(Ordering::Relaxed),
            total_downlink_packets: self.state.total_downlink_packets.load(Ordering::Relaxed),
        }
    }

    pub async fn stop(self) {
        self.inner.stop().await;
        // Wait for all live session owners to finish closing egress sockets & dropping guards.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while self.state.active_sessions() > 0 {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let notified = self.state.owners_zero_notify.notified();
            if self.state.active_sessions() == 0 {
                break;
            }
            let _ = tokio::time::timeout(rem, notified).await;
        }
    }
}

/// Native UDP Game Accelerator Exit/Hybrid Relay Server (`MHGS1` + `MHG1`).
pub struct GameRelayServer;

impl GameRelayServer {
    pub async fn start(
        listen_addr: SocketAddr,
        auth_table: Arc<NodeAuthTable>,
        router: Arc<IngressRouter>,
    ) -> Result<GameRelayHandle> {
        Self::start_with_config(listen_addr, auth_table, router, GameRelayConfig::default()).await
    }

    pub async fn start_with_config(
        listen_addr: SocketAddr,
        auth_table: Arc<NodeAuthTable>,
        router: Arc<IngressRouter>,
        cfg: GameRelayConfig,
    ) -> Result<GameRelayHandle> {
        let relay_sock = Arc::new(
            UdpSocket::bind(listen_addr)
                .await
                .with_context(|| format!("bind GameRelayServer UDP on {listen_addr}"))?,
        );
        let _ = set_udp_dscp_ef(&relay_sock);
        let local_addr = relay_sock.local_addr()?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());
        let cancel = CancelToken::new();
        let state = Arc::new(SharedRelayState::new(cfg.max_global_fec_bytes));
        let control_sem = Arc::new(Semaphore::new(cfg.max_concurrent_control_tasks.max(4)));
        let cfg = Arc::new(cfg);

        let sf = Arc::clone(&stop_flag);
        let sn = Arc::clone(&stop_notify);
        let cancel_loop = cancel.clone();
        let state_loop = Arc::clone(&state);

        let task = tokio::spawn(async move {
            let mut recv_buf = vec![0u8; 4096];
            let cancel_fut = cancel_loop.cancelled();
            tokio::pin!(cancel_fut);
            let stop_fut = sn.notified();
            tokio::pin!(stop_fut);

            while !sf.load(Ordering::Relaxed) {
                tokio::select! {
                    biased;
                    _ = &mut cancel_fut => break,
                    _ = &mut stop_fut => break,
                    res = relay_sock.recv_from(&mut recv_buf) => {
                        let (n, peer) = match res {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::debug!(%e, "GameRelayServer recv_from error");
                                continue;
                            }
                        };
                        let pkt = &recv_buf[..n];

                        // 1. Standalone native UDP Echo Probe (`MHGP`) — instant ultra-low-latency reply!
                        if n >= 4 && pkt[0..4] == MHGP_PROBE_MAGIC {
                            if let Ok(req) = GameUdpProbePacket::decode(pkt)
                                && !req.is_response
                                && let Ok(resp) = req.to_response().encode()
                            {
                                let _ = relay_sock.send_to(&resp, peer).await;
                            }
                            continue;
                        }

                        // 2. Control-plane message (`MHGS1`) — `OpenGameV1` & migration are offloaded
                        //    onto bounded async control tasks so unrelated sessions NEVER stall!
                        if n >= 4 && pkt[0..4] == MHGS_CONTROL_MAGIC {
                            handle_control_datagram(
                                pkt,
                                peer,
                                local_addr.port(),
                                &relay_sock,
                                &auth_table,
                                &router,
                                &cfg,
                                &state_loop,
                                &cancel_loop,
                                &control_sem,
                            )
                            .await;
                            continue;
                        }

                        // 3. Steady-state / inline UDP data-plane frame (`[session_id: 8B][dst_id: 2B]...`)
                        if n < 11 {
                            continue;
                        }
                        let session_id = u64::from_be_bytes(pkt[0..8].try_into().unwrap());
                        let sender_opt = state_loop
                            .by_session_id
                            .read()
                            .get(&session_id)
                            .map(|e| e.tx.clone());
                        if let Some(tx) = sender_opt {
                            let _ = tx.try_send(SessionCommand::UplinkDatagram {
                                peer,
                                bytes: pkt.to_vec(),
                            });
                        } else if let Some(tx) = state_loop
                            .by_transit_peer_session
                            .read()
                            .get(&(peer, session_id))
                            .map(|e| e.tx.clone())
                        {
                            let _ = tx.try_send(TransitCommand::ForwardToExit {
                                bytes: pkt.to_vec(),
                            });
                        }
                    }
                }
            }

            // Signal every live session owner to exit immediately.
            cancel_loop.cancel();
        });

        let inner = IngressServerHandle::new(
            local_addr,
            stop_flag,
            stop_notify,
            cancel,
            None,
            vec![task],
        );
        Ok(GameRelayHandle { inner, state })
    }
}

fn map_mhvf_status(status: MhvfStatus) -> u8 {
    match status {
        MhvfStatus::Ok => GAME_STATUS_OK,
        MhvfStatus::Unauthorized => GAME_STATUS_UNAUTHORIZED,
        MhvfStatus::ExitDenied => GAME_STATUS_EXIT_DENIED,
        MhvfStatus::QuotaExceeded => GAME_STATUS_QUOTA_EXCEEDED,
        MhvfStatus::DeviceLimitExceeded => GAME_STATUS_DEVICE_LIMIT_EXCEEDED,
        MhvfStatus::Suspended => GAME_STATUS_SUSPENDED,
        MhvfStatus::FlowLimitExceeded => GAME_STATUS_FLOW_LIMIT_EXCEEDED,
        MhvfStatus::DialFailed | MhvfStatus::Unsupported => GAME_STATUS_RESOURCE_EXHAUSTED,
    }
}

fn map_flow_reject(reason: FlowRejectReason) -> u8 {
    match reason {
        FlowRejectReason::Suspended => GAME_STATUS_SUSPENDED,
        FlowRejectReason::QuotaExceeded => GAME_STATUS_QUOTA_EXCEEDED,
        FlowRejectReason::AccountExpired => GAME_STATUS_UNAUTHORIZED,
        FlowRejectReason::DeviceLimitExceeded => GAME_STATUS_DEVICE_LIMIT_EXCEEDED,
        FlowRejectReason::FlowLimitExceeded => GAME_STATUS_FLOW_LIMIT_EXCEEDED,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_control_datagram(
    pkt: &[u8],
    peer: SocketAddr,
    relay_udp_port: u16,
    relay_sock: &Arc<UdpSocket>,
    auth_table: &Arc<NodeAuthTable>,
    router: &Arc<IngressRouter>,
    cfg: &Arc<GameRelayConfig>,
    state: &Arc<SharedRelayState>,
    cancel: &CancelToken,
    control_sem: &Arc<Semaphore>,
) {
    let msg = match GameControlMsg::decode(pkt) {
        Ok(m) => m,
        Err(e) => {
            tracing::debug!(peer = %peer, error = %e, "GameRelayServer rejected malformed MHGS1 control");
            return;
        }
    };

    match msg {
        GameControlMsg::OpenGame(req) => {
            // Offload OpenGameV1 & Entry migration handoff onto a bounded async task so the
            // single relay UDP receive loop NEVER blocks awaiting a 500 ms migration ack (P1 #8)!
            let Ok(ctrl_permit) = Arc::clone(control_sem).try_acquire_owned() else {
                let busy = GameAcceptV1::err(
                    GAME_STATUS_BUSY,
                    "GameRelayServer control plane busy; retry",
                );
                if let Ok(wire) = GameControlMsg::GameAccept(busy).encode() {
                    let _ = relay_sock.send_to(&wire, peer).await;
                }
                return;
            };
            let relay_sock = Arc::clone(relay_sock);
            let auth_table = Arc::clone(auth_table);
            let router = Arc::clone(router);
            let cfg = Arc::clone(cfg);
            let state = Arc::clone(state);
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = ctrl_permit;
                let resp = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    r = handle_open_game(
                        req,
                        peer,
                        relay_udp_port,
                        &relay_sock,
                        &auth_table,
                        &router,
                        &cfg,
                        &state,
                        &cancel,
                    ) => r,
                };
                if let Ok(wire) = GameControlMsg::GameAccept(resp).encode() {
                    let _ = relay_sock.send_to(&wire, peer).await;
                }
            });
        }
        GameControlMsg::RegisterDest(reg) => {
            let tx_opt = state
                .by_session_id
                .read()
                .get(&reg.session_id)
                .map(|e| e.tx.clone());
            if let Some(tx) = tx_opt {
                let _ = tx.try_send(SessionCommand::RegisterDest { peer, reg });
            } else if let Some(tx) = state
                .by_transit_peer_session
                .read()
                .get(&(peer, reg.session_id))
                .map(|e| e.tx.clone())
            {
                let _ = tx.try_send(TransitCommand::ForwardToExit {
                    bytes: pkt.to_vec(),
                });
            } else if let Ok(wire) = (GameControlMsg::RegisterDestAck {
                session_id: reg.session_id,
                dst_id: 0,
                status: GAME_STATUS_UNAUTHORIZED,
            })
            .encode()
            {
                let _ = relay_sock.send_to(&wire, peer).await;
            }
        }
        GameControlMsg::SetDownlinkFec { session_id, policy } => {
            let tx_opt = state
                .by_session_id
                .read()
                .get(&session_id)
                .map(|e| e.tx.clone());
            if let Some(tx) = tx_opt {
                let _ = tx.try_send(SessionCommand::SetDownlinkFec { peer, policy });
            } else if let Some(tx) = state
                .by_transit_peer_session
                .read()
                .get(&(peer, session_id))
                .map(|e| e.tx.clone())
            {
                let _ = tx.try_send(TransitCommand::ForwardToExit {
                    bytes: pkt.to_vec(),
                });
            }
        }
        GameControlMsg::RegisterBackupPeer {
            session_id,
            backup_peer,
        } => {
            let tx_opt = state
                .by_session_id
                .read()
                .get(&session_id)
                .map(|e| e.tx.clone());
            if let Some(tx) = tx_opt {
                let _ = tx.try_send(SessionCommand::RegisterBackupPeer { peer, backup_peer });
            } else if let Some(tx) = state
                .by_transit_peer_session
                .read()
                .get(&(peer, session_id))
                .map(|e| e.tx.clone())
            {
                let _ = tx.try_send(TransitCommand::ForwardToExit {
                    bytes: pkt.to_vec(),
                });
            }
        }
        GameControlMsg::DownlinkTelemetry {
            session_id,
            telemetry,
        } => {
            let tx_opt = state
                .by_session_id
                .read()
                .get(&session_id)
                .map(|e| e.tx.clone());
            if let Some(tx) = tx_opt {
                let _ = tx.try_send(SessionCommand::DownlinkTelemetry { peer, telemetry });
            } else if let Some(tx) = state
                .by_transit_peer_session
                .read()
                .get(&(peer, session_id))
                .map(|e| e.tx.clone())
            {
                let _ = tx.try_send(TransitCommand::ForwardToExit {
                    bytes: pkt.to_vec(),
                });
            }
        }
        GameControlMsg::CloseSession { session_id, .. } => {
            // P0 Control Ownership: NEVER cancel a session by `session_id` alone without
            // verifying `peer` matches the session's authenticated active or backup owner!
            let tx_opt = state
                .by_session_id
                .read()
                .get(&session_id)
                .map(|e| e.tx.clone());
            if let Some(tx) = tx_opt {
                let _ = tx.try_send(SessionCommand::Close { peer });
            } else if let Some(tx) = state
                .by_transit_peer_session
                .read()
                .get(&(peer, session_id))
                .map(|e| e.tx.clone())
            {
                let _ = tx.try_send(TransitCommand::ForwardControlAndClose {
                    bytes: pkt.to_vec(),
                });
            }
        }
        GameControlMsg::GameAccept(_) | GameControlMsg::RegisterDestAck { .. } => {}
    }
}

fn supported_features_for_cfg(cfg: &GameRelayConfig) -> u16 {
    let mut supported_features = GAME_FEAT_XOR_FEC
        | GAME_FEAT_RS_FEC
        | GAME_FEAT_DUAL_PATH
        | GAME_FEAT_STAGGERED_BURST
        | GAME_FEAT_KEEPALIVE
        | GAME_FEAT_FRAGMENT;
    if cfg.allow_eif_opt_in {
        supported_features |= GAME_FEAT_EIF_INBOUND;
    }
    supported_features
}

#[allow(clippy::too_many_arguments)]
async fn handle_entry_transit_open(
    req: OpenGameV1,
    peer: SocketAddr,
    relay_udp_port: u16,
    relay_sock: &Arc<UdpSocket>,
    auth_table: &Arc<NodeAuthTable>,
    router: &Arc<IngressRouter>,
    cfg: &Arc<GameRelayConfig>,
    state: &Arc<SharedRelayState>,
    cancel: &CancelToken,
) -> GameAcceptV1 {
    if req.requested_exit.is_empty() {
        return GameAcceptV1::err(
            GAME_STATUS_EXIT_DENIED,
            "Entry-only node requires explicit requested_exit (no local Internet egress)",
        );
    }

    // Authenticate user grant for `req.requested_exit` BEFORE touching any transit socket!
    let (user, mut revoke) = match auth_table.authenticate_mhvf(
        &req.user_token,
        req.credential_revision,
        Some(req.requested_exit.as_str()),
        false,
    ) {
        Ok(ok) => ok,
        Err(status) => {
            return GameAcceptV1::err(
                map_mhvf_status(status),
                format!("entry transit authentication failed ({status:?})"),
            );
        }
    };

    let Some(exit_game_addr) = cfg
        .transit_exit_game_endpoints
        .as_ref()
        .and_then(|map| map.read().get(&req.requested_exit).copied())
    else {
        return GameAcceptV1::err(
            GAME_STATUS_EXIT_DENIED,
            format!(
                "requested exit '{}' has no authorized mhgame1 transit endpoint",
                req.requested_exit
            ),
        );
    };

    if cfg.require_encrypted_transport_for_open && !is_loopback_or_overlay_ip(exit_game_addr.ip()) {
        return GameAcceptV1::err(
            GAME_STATUS_EXIT_DENIED,
            "refusing plaintext MHGS1 transit to non-overlay Exit endpoint",
        );
    }

    if !state.try_acquire_owner_slot(cfg.max_sessions) {
        return GameAcceptV1::err(
            GAME_STATUS_RESOURCE_EXHAUSTED,
            "GameRelayServer active session cap reached",
        );
    }

    struct SlotCleanup {
        state: Arc<SharedRelayState>,
        armed: bool,
    }
    impl Drop for SlotCleanup {
        fn drop(&mut self) {
            if self.armed {
                self.state.release_owner_slot();
            }
        }
    }
    let mut slot_cleanup = SlotCleanup {
        state: Arc::clone(state),
        armed: true,
    };

    let permit = match auth_table.check_and_acquire_flow(&user.user_id, Some(peer.ip())) {
        Ok(p) => Arc::new(p),
        Err(reason) => {
            return GameAcceptV1::err(map_flow_reject(reason), reason.to_string());
        }
    };

    // Bind dedicated per-client protected upstream UDP socket matching the Exit's IP family.
    let bind_addr = if exit_game_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let upstream_sock = match bind_udp_protected(bind_addr, router.binder()) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            return GameAcceptV1::err(
                GAME_STATUS_INTERNAL_ERROR,
                format!("failed to bind Entry->Exit transit UDP socket: {e}"),
            );
        }
    };
    let _ = set_udp_dscp_ef(&upstream_sock);

    let wire_open = match GameControlMsg::OpenGame(req).encode() {
        Ok(b) => b,
        Err(e) => return GameAcceptV1::err(GAME_STATUS_INVALID_REQUEST, e.to_string()),
    };
    if let Err(e) = upstream_sock.send_to(&wire_open, exit_game_addr).await {
        return GameAcceptV1::err(
            GAME_STATUS_RESOURCE_EXHAUSTED,
            format!("Entry->Exit OpenGameV1 send failed: {e}"),
        );
    }

    let mut resp_buf = vec![0u8; 1024];
    let recv_res = tokio::select! {
        biased;
        _ = cancel.cancelled() => return GameAcceptV1::err(GAME_STATUS_BUSY, "relay shutting down"),
        _ = revoke.cancelled() => return GameAcceptV1::err(GAME_STATUS_UNAUTHORIZED, "user revoked"),
        r = tokio::time::timeout(Duration::from_millis(1500), upstream_sock.recv_from(&mut resp_buf)) => r,
    };
    let (n, src) = match recv_res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return GameAcceptV1::err(
                GAME_STATUS_RESOURCE_EXHAUSTED,
                format!("Entry->Exit GameAcceptV1 recv failed: {e}"),
            );
        }
        Err(_) => {
            return GameAcceptV1::err(
                GAME_STATUS_BUSY,
                "Entry->Exit GameAcceptV1 handshake timed out",
            );
        }
    };
    if src != exit_game_addr {
        return GameAcceptV1::err(
            GAME_STATUS_UNAUTHORIZED,
            "unexpected responder address during Entry->Exit handshake",
        );
    }
    let mut accept = match GameControlMsg::decode(&resp_buf[..n]) {
        Ok(GameControlMsg::GameAccept(a)) => a,
        _ => {
            return GameAcceptV1::err(
                GAME_STATUS_INTERNAL_ERROR,
                "invalid GameAcceptV1 response from Exit",
            );
        }
    };
    if !accept.is_ok() {
        return accept;
    }

    // Preserve the client-facing Entry UDP port — an Exit's port is NOT a port on this Entry!
    accept.relay_udp_port = relay_udp_port;
    let session_id = accept.session_id;
    let transit_key = (peer, session_id);

    // Idempotent retry: if an active transit bridge for `(peer, session_id)` already exists,
    // keep it intact instead of churning tasks or racing a displaced owner guard!
    if state
        .by_transit_peer_session
        .read()
        .get(&transit_key)
        .is_some_and(|e| !e.tx.is_closed())
    {
        return accept;
    }

    let (tx, mut rx) = mpsc::channel::<TransitCommand>(cfg.uplink_queue_depth.max(32));
    let generation = state.next_transit_gen.fetch_add(1, Ordering::Relaxed);

    // Register transit owner strictly keyed by `(client_peer, exit_session_id)` with
    // monotonic `generation` so a displaced task's Drop can NEVER delete a replacement!
    state
        .by_transit_peer_session
        .write()
        .insert(transit_key, TransitSessionEntry { generation, tx });

    slot_cleanup.armed = false;
    let owner_guard = TransitOwnerGuard {
        key: transit_key,
        generation,
        state: Arc::clone(state),
        upstream_sock: Some(Arc::clone(&upstream_sock)),
        permit: Some(permit),
    };

    let relay_sock_task = Arc::clone(relay_sock);
    let auth_table_task = Arc::clone(auth_table);
    let state_task = Arc::clone(state);
    let cancel_task = cancel.clone();
    let idle_timeout = cfg.mapping_idle_timeout;

    tokio::spawn(async move {
        let mut up_buf = vec![0u8; 4096];
        let mut last_client_rx_at = Instant::now();
        let mut verified_ver = auth_table_task.table_version();
        let maint_dur = idle_timeout
            .div_f32(4.0)
            .clamp(Duration::from_millis(25), Duration::from_secs(1));
        let mut maint_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + maint_dur,
            maint_dur,
        );
        maint_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let cancel_fut = cancel_task.cancelled();
        tokio::pin!(cancel_fut);
        let mut revoke = revoke;

        loop {
            tokio::select! {
                biased;
                _ = &mut cancel_fut => break,
                _ = revoke.cancelled() => break,
                _ = maint_tick.tick() => {
                    if !revoke.is_valid()
                        || auth_table_task.is_carrier_hard_exhausted()
                        || last_client_rx_at.elapsed() >= idle_timeout
                    {
                        break;
                    }
                }
                cmd = rx.recv() => {
                    let Some(cmd) = cmd else {
                        break;
                    };
                    let cur_ver = auth_table_task.table_version();
                    if cur_ver != verified_ver {
                        if !revoke.is_valid() {
                            break;
                        }
                        verified_ver = cur_ver;
                    }
                    let permit_ref = owner_guard.permit.as_deref().unwrap();
                    if !permit_ref.is_flow_allowed() || auth_table_task.is_carrier_hard_exhausted() {
                        break;
                    }
                    last_client_rx_at = Instant::now();
                    match cmd {
                        TransitCommand::ForwardToExit { bytes } => {
                            let len = bytes.len() as u64;
                            if !permit_ref.record_tx_sync(len)
                                || !auth_table_task.record_carrier_bytes(len, 0)
                            {
                                break;
                            }
                            if upstream_sock.send_to(&bytes, exit_game_addr).await.is_ok() {
                                state_task.total_uplink_packets.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        TransitCommand::ForwardControlAndClose { bytes } => {
                            let _ = upstream_sock.send_to(&bytes, exit_game_addr).await;
                            break;
                        }
                    }
                }
                res = upstream_sock.recv_from(&mut up_buf) => {
                    let Ok((dn, src)) = res else {
                        break;
                    };
                    if src != exit_game_addr || dn == 0 {
                        continue;
                    }
                    let cur_ver = auth_table_task.table_version();
                    if cur_ver != verified_ver {
                        if !revoke.is_valid() {
                            break;
                        }
                        verified_ver = cur_ver;
                    }
                    let permit_ref = owner_guard.permit.as_deref().unwrap();
                    if !permit_ref.is_flow_allowed()
                        || auth_table_task.is_carrier_hard_exhausted()
                        || !permit_ref.record_rx_sync(dn as u64)
                        || !auth_table_task.record_carrier_bytes(0, dn as u64)
                    {
                        break;
                    }
                    if relay_sock_task.send_to(&up_buf[..dn], peer).await.is_ok() {
                        state_task.total_downlink_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        drop(owner_guard);
    });

    accept
}

#[allow(clippy::too_many_arguments)]
async fn handle_open_game(
    req: OpenGameV1,
    peer: SocketAddr,
    relay_udp_port: u16,
    relay_sock: &Arc<UdpSocket>,
    auth_table: &Arc<NodeAuthTable>,
    router: &Arc<IngressRouter>,
    cfg: &Arc<GameRelayConfig>,
    state: &Arc<SharedRelayState>,
    cancel: &CancelToken,
) -> GameAcceptV1 {
    // P0 Token Confidentiality: reject plaintext-bearer `OpenGameV1` arriving over unencrypted
    // non-overlay public UDP unless `require_encrypted_transport_for_open` is explicitly disabled.
    if cfg.require_encrypted_transport_for_open && !is_loopback_or_overlay_ip(peer.ip()) {
        return GameAcceptV1::err(
            GAME_STATUS_UNAUTHORIZED,
            "plaintext MHGS1 OpenGame requires encrypted overlay transport",
        );
    }

    let is_local_exit = match router.exit_node_id() {
        Some(my_exit_id) => req.requested_exit.is_empty() || req.requested_exit == my_exit_id,
        None => false,
    };
    if !is_local_exit {
        return handle_entry_transit_open(
            req,
            peer,
            relay_udp_port,
            relay_sock,
            auth_table,
            router,
            cfg,
            state,
            cancel,
        )
        .await;
    }

    let my_exit_id = router.exit_node_id().expect("checked above");

    // Determine whether peer arrived via an authorized Entry relay or directly.
    let peer_is_entry = auth_table
        .is_authorized_entry_ip_for_token(&req.user_token, peer.ip())
        .unwrap_or_else(|| router.is_authorized_entry_ip(peer.ip()));
    let require_direct_exit = !peer_is_entry;

    let (user, revoke) = match auth_table.authenticate_mhvf(
        &req.user_token,
        req.credential_revision,
        Some(my_exit_id),
        require_direct_exit,
    ) {
        Ok(ok) => ok,
        Err(status) => {
            return GameAcceptV1::err(
                map_mhvf_status(status),
                format!("authentication failed ({status:?})"),
            );
        }
    };

    // Validate optional initial destination against Exit SSRF policy before allocating state.
    if let Some(dst) = req.initial_destination
        && let Err(e) = router.resolve_egress_target(&TargetAddr::Socket(dst)).await
    {
        return GameAcceptV1::err(GAME_STATUS_INVALID_REQUEST, e.to_string());
    }

    // True RFC 4787 mapping pool key — NEVER includes remote destination!
    let mapping_key = MappingPoolKey {
        user_id: user.user_id.clone(),
        device_id: req.device_id.clone(),
        local_endpoint_key: req.mapping_id,
        addr_family_v6: req.addr_family_v6,
    };

    // Atomically inspect or reserve the mapping pool slot (P1 #7 & P0-1):
    // - NEVER hold `by_mapping_key` and `by_session_id` simultaneously!
    // - If an existing active mapping matches, migrate hitlessly and NEVER fall through to
    //   allocating a duplicate egress socket if migration is busy or times out!
    // - If another concurrent OpenGameV1 is already initializing this exact mapping, return BUSY.
    enum MappingLookup {
        ReservedNew(OpeningSessionGuard),
        BusyOpening,
        ExistingActive(u64),
    }

    let lookup = {
        let mut pool = state.by_mapping_key.write();
        match pool.get(&mapping_key).copied() {
            Some(MappingSlot::Opening) => MappingLookup::BusyOpening,
            Some(MappingSlot::Active(sid)) => MappingLookup::ExistingActive(sid),
            None => {
                pool.insert(mapping_key.clone(), MappingSlot::Opening);
                MappingLookup::ReservedNew(OpeningSessionGuard::new(
                    Arc::clone(state),
                    mapping_key.clone(),
                ))
            }
        }
    };

    let mut opening_guard = match lookup {
        MappingLookup::BusyOpening => {
            return GameAcceptV1::err(
                GAME_STATUS_BUSY,
                "existing game mapping initialization in progress; retry",
            );
        }
        MappingLookup::ExistingActive(sid) => {
            let tx_opt = state
                .by_session_id
                .read()
                .get(&sid)
                .filter(|e| e.user_id == user.user_id && e.mapping_key == mapping_key)
                .map(|e| e.tx.clone());
            let Some(tx) = tx_opt else {
                return GameAcceptV1::err(
                    GAME_STATUS_BUSY,
                    "existing game mapping is closing; retry",
                );
            };
            let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
            let mig_state = Arc::new(AtomicU8::new(MIGRATE_PENDING));
            if tx
                .try_send(SessionCommand::MigrateTransit {
                    new_peer: peer,
                    initial_destination: req.initial_destination,
                    requested_features: req.requested_features,
                    requested_max_payload: req.requested_max_payload,
                    mig_state: Arc::clone(&mig_state),
                    reply_tx,
                })
                .is_err()
            {
                return GameAcceptV1::err(
                    GAME_STATUS_BUSY,
                    "session migration queue busy; retry (existing Exit IP:port preserved)",
                );
            }
            return match tokio::time::timeout(Duration::from_millis(500), &mut reply_rx).await {
                Ok(Ok(accept)) => accept,
                Ok(Err(_)) => GameAcceptV1::err(
                    GAME_STATUS_BUSY,
                    "session closed during migration; retry",
                ),
                Err(_) => {
                    // P1-2: Atomically cancel the queued migration BEFORE returning BUSY so the
                    // owner task can NEVER mutate `active_transit_peer` after a BUSY response!
                    if mig_state
                        .compare_exchange(
                            MIGRATE_PENDING,
                            MIGRATE_CANCELLED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        drop(reply_rx);
                        GameAcceptV1::err(
                            GAME_STATUS_BUSY,
                            "session migration acknowledgement timed out; retry (existing Exit IP:port preserved)",
                        )
                    } else {
                        // P1-2: Owner already won `MIGRATE_COMMITTED` and completes all state
                        // updates synchronously with ZERO awaited I/O before `reply_tx.send`.
                        // Await the committed reply directly so a committed migration NEVER
                        // returns a false `BUSY`!
                        match reply_rx.await {
                            Ok(accept) => accept,
                            Err(_) => GameAcceptV1::err(
                                GAME_STATUS_BUSY,
                                "session closed during migration; retry",
                            ),
                        }
                    }
                }
            };
        }
        MappingLookup::ReservedNew(guard) => guard,
    };

    // Enforce global session & memory caps atomically BEFORE allocating socket / permit (P1 #12).
    if !opening_guard.acquire_slot(cfg.max_sessions) {
        return GameAcceptV1::err(
            GAME_STATUS_RESOURCE_EXHAUSTED,
            "GameRelayServer active session cap reached",
        );
    }
    if state.fec_budget.used() >= state.fec_budget.limit() && state.fec_budget.limit() > 0 {
        return GameAcceptV1::err(
            GAME_STATUS_RESOURCE_EXHAUSTED,
            "GameRelayServer global FEC memory ceiling reached",
        );
    }

    let permit = match auth_table.check_and_acquire_flow(&user.user_id, Some(peer.ip())) {
        Ok(p) => Arc::new(p),
        Err(reason) => {
            return GameAcceptV1::err(map_flow_reject(reason), reason.to_string());
        }
    };

    // Bind persistent unconnected protected Exit UDP socket!
    let bind_addr = if req.addr_family_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let egress_sock = match bind_udp_protected(bind_addr, router.binder()) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            return GameAcceptV1::err(
                GAME_STATUS_INTERNAL_ERROR,
                format!("failed to bind protected Exit UDP socket: {e}"),
            );
        }
    };
    let _ = set_udp_dscp_ef(&egress_sock);
    let public_bind_port = egress_sock.local_addr().map(|a| a.port()).unwrap_or(0);

    // P1-8: Enforce worst-case 1492 B PPPoE fragmentation-safe ceiling (`1492 - 128 - 52 = 1312 B`)
    // covering Registered, Inline IPv4 (+7 B), Inline IPv6 (+19 B), and 6-byte RS shard framing.
    let safe_ceiling = (GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD as u16)
        .min(MAX_GAME_FEC_PAYLOAD as u16);
    let server_cap = cfg.default_max_payload.clamp(64, safe_ceiling);
    let negotiated_max_payload = if req.requested_max_payload == 0 {
        server_cap
    } else {
        req.requested_max_payload.min(server_cap).clamp(64, safe_ceiling)
    };

    // P1-4: Strict capability intersection `accepted = requested & supported` — NEVER force-OR
    // RS FEC, Staggered Burst, XOR FEC, or Keepalive when the client did not advertise them!
    let accepted_features = req.requested_features & supported_features_for_cfg(cfg);
    let allow_eif = (accepted_features & GAME_FEAT_EIF_INBOUND) != 0;

    let session_cancel = CancelToken::new();
    let (tx, rx) = mpsc::channel(cfg.uplink_queue_depth.max(32));

    // P0-1: Strictly single-lock publication (NEVER hold `by_session_id` & `by_mapping_key`
    // simultaneously!). While `by_mapping_key` holds `MappingSlot::Opening`, concurrent opens for
    // `mapping_key` see `Opening` -> BUSY; once `by_session_id` has `session_id` published, we
    // atomically flip `by_mapping_key` from `Opening` to `Active(session_id)` under its own lock.
    let session_id = match state.allocate_and_insert_session(SessionEntry {
        user_id: user.user_id.clone(),
        mapping_key: mapping_key.clone(),
        tx,
        allow_fragment: Arc::new(std::sync::atomic::AtomicBool::new(
            (accepted_features & GAME_FEAT_FRAGMENT) != 0,
        )),
    }) {
        Ok(id) => id,
        Err(e) => return GameAcceptV1::err(GAME_STATUS_INTERNAL_ERROR, e.to_string()),
    };
    state
        .by_mapping_key
        .write()
        .insert(mapping_key.clone(), MappingSlot::Active(session_id));

    let session_fec_bytes = Arc::new(AtomicUsize::new(0));
    let owner_guard = opening_guard.commit_into_owner_guard(
        session_id,
        Arc::clone(&session_fec_bytes),
        egress_sock,
        permit,
    );

    let initial_dst_id = u16::from(req.initial_destination.is_some());
    let idle_timeout_secs = cfg
        .mapping_idle_timeout
        .as_secs()
        .clamp(1, u16::MAX as u64) as u16;

    let task_args = SessionTaskArgs {
        session_id,
        relay_udp_port,
        public_bind_port,
        negotiated_max_payload,
        idle_timeout_secs,
        accepted_features,
        allow_eif,
        initial_transit_peer: peer,
        initial_destination: req.initial_destination,
        user,
        revoke,
        owner_guard,
        session_fec_bytes,
        relay_sock: Arc::clone(relay_sock),
        auth_table: Arc::clone(auth_table),
        router: Arc::clone(router),
        cfg: Arc::clone(cfg),
        state: Arc::clone(state),
        cancel: cancel.clone(),
        session_cancel,
        rx,
    };

    tokio::spawn(run_game_session_owner(task_args));

    GameAcceptV1 {
        status: GAME_STATUS_OK,
        session_id,
        relay_udp_port,
        destination_id: initial_dst_id,
        max_payload: negotiated_max_payload,
        idle_timeout_secs,
        accepted_features,
        public_bind_port,
        message: String::new(),
    }
}

struct SessionTaskArgs {
    session_id: u64,
    relay_udp_port: u16,
    public_bind_port: u16,
    negotiated_max_payload: u16,
    idle_timeout_secs: u16,
    accepted_features: u16,
    allow_eif: bool,
    initial_transit_peer: SocketAddr,
    initial_destination: Option<SocketAddr>,
    user: AuthenticatedUser,
    revoke: FlowRevokeWatch,
    owner_guard: SessionOwnerGuard,
    session_fec_bytes: Arc<AtomicUsize>,
    relay_sock: Arc<UdpSocket>,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    cfg: Arc<GameRelayConfig>,
    state: Arc<SharedRelayState>,
    cancel: CancelToken,
    session_cancel: CancelToken,
    rx: mpsc::Receiver<SessionCommand>,
}

struct EndpointUplinkDecoder {
    decoder: GameFecDecoder,
    last_used: u64,
}

struct EndpointDownlinkEncoder {
    encoder: GameFecEncoder,
    initial_seq: u32,
    next_group_id: u32,
    tail_deadline: Option<tokio::time::Instant>,
    last_used: u64,
}

impl EndpointDownlinkEncoder {
    fn with_state(
        mode: GameFecMode,
        initial_seq: u32,
        initial_group_id: u32,
        last_used: u64,
    ) -> Self {
        let encoder = GameFecEncoder::with_initial_state(mode, initial_seq, initial_group_id)
            .unwrap_or_else(|_| {
                GameFecEncoder::with_initial_state(GameFecMode::Off, initial_seq, initial_group_id)
                    .expect("Off is always valid")
            });
        Self {
            encoder,
            initial_seq,
            next_group_id: initial_group_id,
            tail_deadline: None,
            last_used,
        }
    }

    fn next_seq(&self) -> u32 {
        self.initial_seq
            .wrapping_add((self.encoder.raw_sent() & 0xFFFF_FFFF) as u32)
    }

    fn observe_emitted_mhg1(&mut self, mhg1: &[u8]) {
        if mhg1.len() >= 13 {
            let gid = u32::from_be_bytes([mhg1[9], mhg1[10], mhg1[11], mhg1[12]]);
            let candidate = gid.wrapping_add(1);
            if (candidate.wrapping_sub(self.next_group_id) as i32) > 0 {
                self.next_group_id = candidate;
            }
        }
    }
}

/// Bounded LRU history of evicted downlink endpoint `(next_seq, next_group_id)` state,
/// paired with monotonic high-water floor values if the LRU itself overflows, ensuring NO
/// evicted and recreated endpoint can EVER reset to sequence `0` or reuse an older sequence!
struct EvictedEndpointSeqMap {
    cap: usize,
    tick: u64,
    entries: HashMap<SocketAddr, (u32, u32, u64)>,
    seq_floor: u32,
    group_floor: u32,
}

impl EvictedEndpointSeqMap {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            tick: 0,
            entries: HashMap::new(),
            seq_floor: 0,
            group_floor: 0,
        }
    }

    fn record(&mut self, addr: SocketAddr, next_seq: u32, next_group_id: u32) {
        self.tick = self.tick.wrapping_add(1);
        if let Some(slot) = self.entries.get_mut(&addr) {
            if (next_seq.wrapping_sub(slot.0) as i32) > 0 {
                slot.0 = next_seq;
            }
            if (next_group_id.wrapping_sub(slot.1) as i32) > 0 {
                slot.1 = next_group_id;
            }
            slot.2 = self.tick;
            return;
        }
        if self.entries.len() >= self.cap
            && let Some(oldest_addr) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, _, ts))| *ts)
                .map(|(a, _)| *a)
            && let Some((old_seq, old_gid, _)) = self.entries.remove(&oldest_addr)
        {
            if (old_seq.wrapping_sub(self.seq_floor) as i32) > 0 {
                self.seq_floor = old_seq;
            }
            if (old_gid.wrapping_sub(self.group_floor) as i32) > 0 {
                self.group_floor = old_gid;
            }
        }
        self.entries
            .insert(addr, (next_seq, next_group_id, self.tick));
    }

    fn take_initial_state(&mut self, addr: &SocketAddr) -> (u32, u32) {
        if let Some((seq, gid, _)) = self.entries.remove(addr) {
            (seq, gid)
        } else {
            (self.seq_floor, self.group_floor)
        }
    }
}

/// One queued delayed secondary copy inside [`RelayStaggeredQueue`], tagged with its
/// originating `remote_endpoint` so EIF withdrawal / peer eviction can prune unauthorized
/// unsolicited staggered duplicates deterministically (P1-4).
struct RelayStaggeredPacket {
    due_at_ms: u64,
    expires_at_ms: u64,
    target: SocketAddr,
    remote_endpoint: SocketAddr,
    data: Vec<u8>,
}

/// Per-session bounded deadline queue for downlink staggered burst duplicates.
struct RelayStaggeredQueue {
    max_entries: usize,
    max_copy_age_ms: u64,
    queue: VecDeque<RelayStaggeredPacket>,
}

impl RelayStaggeredQueue {
    fn new(max_entries: usize, max_copy_age_ms: u64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_copy_age_ms: max_copy_age_ms.max(1),
            queue: VecDeque::with_capacity(max_entries.min(256)),
        }
    }

    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.queue.len()
    }

    fn clear(&mut self) {
        self.queue.clear();
    }

    /// Retain only queued staggered duplicates whose originating `remote_endpoint` satisfies `keep`.
    fn retain_endpoints(&mut self, mut keep: impl FnMut(SocketAddr) -> bool) {
        self.queue.retain(|pkt| keep(pkt.remote_endpoint));
    }

    fn enqueue(
        &mut self,
        now_ms: u64,
        stagger_ms: u16,
        target: SocketAddr,
        remote_endpoint: SocketAddr,
        data: Vec<u8>,
    ) -> bool {
        while self
            .queue
            .front()
            .is_some_and(|front| now_ms > front.expires_at_ms)
        {
            self.queue.pop_front();
        }
        if self.queue.len() >= self.max_entries {
            return false;
        }
        let due_at_ms = now_ms.saturating_add(stagger_ms as u64);
        let expires_at_ms = due_at_ms.saturating_add(self.max_copy_age_ms);
        self.queue.push_back(RelayStaggeredPacket {
            due_at_ms,
            expires_at_ms,
            target,
            remote_endpoint,
            data,
        });
        true
    }

    fn next_due_ms(&self) -> Option<u64> {
        self.queue.iter().map(|e| e.due_at_ms).min()
    }

    fn drain_due(
        &mut self,
        now_ms: u64,
        mut emit: impl FnMut(SocketAddr, SocketAddr, Vec<u8>),
    ) -> (usize, usize) {
        let mut emitted = 0usize;
        let mut expired = 0usize;
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(item) = self.queue.pop_front() {
            if now_ms > item.expires_at_ms {
                expired += 1;
            } else if now_ms >= item.due_at_ms {
                emit(item.target, item.remote_endpoint, item.data);
                emitted += 1;
            } else {
                remaining.push_back(item);
            }
        }
        self.queue = remaining;
        (emitted, expired)
    }
}

fn is_downlink_endpoint_authorized(
    ep: &SocketAddr,
    allow_eif: bool,
    id_by_dest: &HashMap<SocketAddr, u16>,
    contacted_peers: &BoundedPeerSet,
) -> bool {
    allow_eif || id_by_dest.contains_key(ep) || contacted_peers.contains(ep)
}

/// Discard pending unsolicited parity groups (preserving monotonic `(next_seq, next_group_id)`
/// continuity) and drop unsolicited staggered duplicates whenever EIF is disabled.
fn prune_unauthorized_downlink_work(
    downlink_encoders: &mut HashMap<SocketAddr, EndpointDownlinkEncoder>,
    staggered_queue: &mut RelayStaggeredQueue,
    id_by_dest: &HashMap<SocketAddr, u16>,
    contacted_peers: &BoundedPeerSet,
) {
    for (src, ep) in downlink_encoders.iter_mut() {
        if !is_downlink_endpoint_authorized(src, false, id_by_dest, contacted_peers) {
            ep.encoder.discard_pending_group();
            ep.tail_deadline = None;
        }
    }
    staggered_queue.retain_endpoints(|ep| {
        is_downlink_endpoint_authorized(&ep, false, id_by_dest, contacted_peers)
    });
}

fn default_policy_for_mode(mode: GameFecMode) -> GameFecPolicy {
    match mode {
        GameFecMode::Off => GameFecPolicy::Off,
        GameFecMode::XorParity { group_size } => GameFecPolicy::XorParity(group_size),
        GameFecMode::RsParity { k, r } => GameFecPolicy::RsParity { k, r },
        GameFecMode::DualDuplicate => GameFecPolicy::StaggeredBurst { stagger_ms: 4 },
    }
}

/// Strict ownership check for mutating or closing an established game session:
/// ONLY the authenticated active primary peer or registered backup peer owns session control
/// (NEVER arbitrary third-party IPs even when `user.allow_direct_exit == true`).
fn is_session_owner_peer(
    peer: SocketAddr,
    active_transit_peer: SocketAddr,
    backup_transit_peer: Option<SocketAddr>,
) -> bool {
    peer == active_transit_peer || backup_transit_peer == Some(peer)
}

/// True ONLY when `peer_ip` is an explicitly authorized Entry relay IP for this user/router
/// (does NOT return true for arbitrary IPs merely because `user.allow_direct_exit == true`).
fn is_explicitly_authorized_entry_ip(
    user: &AuthenticatedUser,
    auth_table: &NodeAuthTable,
    router: &IngressRouter,
    peer_ip: IpAddr,
) -> bool {
    user.raw_user_token
        .as_ref()
        .and_then(|tok| auth_table.is_authorized_entry_ip_for_token(tok, peer_ip))
        .unwrap_or_else(|| router.is_authorized_entry_ip(peer_ip))
}

/// True if `candidate_ip` may be registered as a backup transit peer for a session owned by
/// `active_transit_peer`: either same client IP (dual-socket direct client) or an explicitly
/// authorized Entry relay IP.
fn is_backup_peer_ip_permitted(
    user: &AuthenticatedUser,
    auth_table: &NodeAuthTable,
    router: &IngressRouter,
    active_transit_peer: SocketAddr,
    candidate_ip: IpAddr,
) -> bool {
    (user.allow_direct_exit && candidate_ip == active_transit_peer.ip())
        || is_explicitly_authorized_entry_ip(user, auth_table, router, candidate_ip)
}

fn is_seq_strictly_newer(prev: Option<u32>, cur: Option<u32>) -> bool {
    match (prev, cur) {
        (None, Some(_)) => true,
        (Some(old), Some(new)) => (new.wrapping_sub(old) as i32) > 0,
        _ => false,
    }
}

/// Dedicated per-session owner task: ZERO mutex contention on the hot packet path,
/// strictly per-endpoint FEC isolation (zero cross-endpoint recovery corruption),
/// guaranteed 10 ms downlink tail-flush deadline, end-to-end negotiated downlink policies
/// (`Adaptive` / `XorParity` / `RsParity` / `DualPathRace` / `StaggeredBurst`),
/// atomic global FEC byte reservation, immediate revocation/close teardown via RAII
/// [`SessionOwnerGuard`], and strict client-liveness idle/grace timers.
async fn run_game_session_owner(mut args: SessionTaskArgs) {
    let epoch = Instant::now();
    let mut max_payload = args.negotiated_max_payload as usize;
    let max_destinations = args.cfg.max_destinations_per_session.max(1);
    let per_session_fec_cap = MAX_DECODER_BUFFERED_BYTES.min(args.cfg.max_global_fec_bytes);

    let mut active_transit_peer = args.initial_transit_peer;
    let mut backup_transit_peer: Option<SocketAddr> = None;
    let mut migrated_away_peer: Option<SocketAddr> = None;
    let mut highest_keepalive_seq: Option<u32> = None;

    // Track client liveness SEPARATELY from inbound egress traffic (P1 #13)!
    let mut last_client_rx_at = Instant::now();
    let mut last_keepalive_tx_at = Instant::now();
    let mut keepalive_tx_seq: u32 = 0;

    let mut dest_by_id: HashMap<u16, SocketAddr> = HashMap::new();
    let mut id_by_dest: HashMap<SocketAddr, u16> = HashMap::new();
    let mut contacted_peers = BoundedPeerSet::new(max_destinations);
    let mut next_dst_id: u16 = 1;

    if let Some(dst) = args.initial_destination {
        dest_by_id.insert(1, dst);
        id_by_dest.insert(dst, 1);
        contacted_peers.touch_or_insert(dst, &id_by_dest);
        next_dst_id = 2;
    }

    // Strictly per-endpoint FEC codecs (P1 #3): prevents ANY cross-endpoint recovery corruption!
    let mut uplink_decoders: HashMap<SocketAddr, EndpointUplinkDecoder> = HashMap::new();
    let mut uplink_tick: u64 = 0;
    let mut uplink_reassembler = GameUdpFragmentReassembler::new();

    let mut downlink_adaptive = AdaptiveFecController::with_capabilities(args.accepted_features);
    let mut negotiated_downlink_policy = args
        .cfg
        .initial_downlink_fec_policy
        .unwrap_or_else(|| default_policy_for_mode(args.cfg.initial_downlink_fec_mode));
    let (mut effective_downlink_policy, mut current_downlink_mode) = negotiated_downlink_policy
        .resolve_effective_downlink(&downlink_adaptive, false, args.accepted_features)
        .unwrap_or((GameFecPolicy::Off, GameFecMode::Off));
    // Strictly per-endpoint contiguous downlink FEC encoders (P1 #3 & P1-6):
    // symmetric with `uplink_decoders`, each endpoint owns contiguous `0, 1, 2, ...` sequences
    // with ZERO stride pre-reservation so interleaved multi-endpoint partial groups NEVER
    // create phantom sequence holes or falsely trigger adaptive FEC escalation!
    let mut downlink_encoders: HashMap<SocketAddr, EndpointDownlinkEncoder> = HashMap::new();
    let mut evicted_endpoint_seq =
        EvictedEndpointSeqMap::new(max_destinations.saturating_mul(8).clamp(64, 4096));
    let mut downlink_tick: u64 = 0;
    let mut staggered_queue = RelayStaggeredQueue::new(256, 25);

    let mut egress_buf = vec![0u8; MAX_GAME_FEC_PAYLOAD + 128];
    let mut tx_scratch = Vec::with_capacity(MAX_GAME_FEC_PAYLOAD + 64);
    // Reusable zero-allocation downlink frame slots (up to 1 data + 4 RS parity = 5 frames).
    let mut dl_slots: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::with_capacity(MAX_GAME_FEC_PAYLOAD + 32));
    let mut verified_table_version = args.auth_table.table_version();

    let mut maint_period = args
        .cfg
        .mapping_idle_timeout
        .min(args.cfg.transit_reconnect_grace);
    if let Some(ka) = args.cfg.mapping_keepalive_interval {
        maint_period = maint_period.min(ka);
    }
    let maint_interval_dur = maint_period
        .div_f32(4.0)
        .clamp(Duration::from_millis(15), Duration::from_secs(1));
    let mut maintenance_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + maint_interval_dur,
        maint_interval_dur,
    );
    maintenance_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Bounded unsolicited inbound EIF rate limiter (1 s sliding counter).
    let mut eif_window_start = Instant::now();
    let mut eif_window_count: u32 = 0;

    // Pin CancelToken futures ONCE outside the hot packet loop (zero `watch::subscribe()` per packet!).
    let cancel_fut = args.cancel.cancelled();
    tokio::pin!(cancel_fut);
    let session_cancel_fut = args.session_cancel.cancelled();
    tokio::pin!(session_cancel_fut);

    loop {
        let next_tail_deadline = if matches!(
            current_downlink_mode,
            GameFecMode::XorParity { .. } | GameFecMode::RsParity { .. }
        ) {
            downlink_encoders
                .values()
                .filter_map(|ep| ep.tail_deadline)
                .min()
        } else {
            None
        };
        let next_stagger_deadline = if staggered_queue.is_empty() {
            None
        } else {
            staggered_queue
                .next_due_ms()
                .map(|due_ms| tokio::time::Instant::from_std(epoch) + Duration::from_millis(due_ms))
        };

        let flush_sleep = async {
            if let Some(dl) = next_tail_deadline {
                tokio::time::sleep_until(dl).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let stagger_sleep = async {
            if let Some(dl) = next_stagger_deadline {
                tokio::time::sleep_until(dl).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            biased;
            _ = &mut cancel_fut => break,
            _ = &mut session_cancel_fut => break,
            _ = args.revoke.cancelled() => {
                tracing::debug!(
                    session_id = args.session_id,
                    user_id = %args.user.user_id,
                    "GameRelayServer terminating session immediately on FlowRevokeWatch"
                );
                break;
            }
            // P1-1: Maintenance timer sits ABOVE both traffic branches in `biased; select!` so
            // continuously ready UDP/channel traffic can NEVER starve mapping expiry or FEC cleanup!
            _ = maintenance_tick.tick() => {
                if !args.revoke.is_valid() || args.auth_table.is_carrier_hard_exhausted() {
                    break;
                }
                let now_ms = epoch.elapsed().as_millis() as u64;
                expire_all_uplink_decoders(
                    &mut uplink_decoders,
                    now_ms,
                    args.cfg.fec_group_max_age_ms,
                    &args.session_fec_bytes,
                    &args.state,
                );
                let now_std = Instant::now();
                let client_idle = now_std.saturating_duration_since(last_client_rx_at);
                // P1 #13: Expire abandoned mappings based strictly on authenticated client liveness!
                if client_idle >= args.cfg.mapping_idle_timeout {
                    break;
                }
                // P1-3: Discard pending tail-parity & staggered queues as soon as grace expires.
                let grace_deadline = last_client_rx_at + args.cfg.transit_reconnect_grace;
                if now_std >= grace_deadline {
                    drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                } else if (args.accepted_features & GAME_FEAT_KEEPALIVE) != 0
                    && let Some(ka_interval) = args.cfg.mapping_keepalive_interval
                    && last_keepalive_tx_at.elapsed() >= ka_interval
                {
                    let now_us = epoch.elapsed().as_micros() as u64;
                    if encode_game_udp_keepalive_into(
                        args.session_id,
                        keepalive_tx_seq,
                        now_us,
                        &mut tx_scratch,
                    )
                    .is_ok()
                    {
                        if !send_wire_before_deadline(
                            &args.relay_sock,
                            active_transit_peer,
                            &tx_scratch,
                            grace_deadline,
                            None,
                        )
                        .await
                        {
                            drop_pending_downlink_queues(
                                &mut downlink_encoders,
                                &mut staggered_queue,
                            );
                        } else {
                            keepalive_tx_seq = keepalive_tx_seq.wrapping_add(1);
                            last_keepalive_tx_at = Instant::now();
                        }
                    }
                }
            }
            // Prioritize deadline timers BEFORE traffic so sustained packets NEVER starve
            // the 10 ms absolute FEC tail-flush deadline or staggered burst dispatch (P1 #5, #6),
            // while strictly enforcing `transit_reconnect_grace` throughout async sends (P1-3)!
            _ = flush_sleep, if next_tail_deadline.is_some() => {
                let grace_deadline = last_client_rx_at + args.cfg.transit_reconnect_grace;
                if Instant::now() >= grace_deadline {
                    drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                } else {
                    let expired = flush_overdue_downlink_groups(
                        tokio::time::Instant::now(),
                        grace_deadline,
                        args.allow_eif,
                        &mut downlink_encoders,
                        &id_by_dest,
                        &contacted_peers,
                        &args.relay_sock,
                        active_transit_peer,
                        args.session_id,
                        &mut dl_slots,
                        &mut tx_scratch,
                        &args.state,
                    )
                    .await;
                    if expired {
                        drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                    }
                }
            }
            _ = stagger_sleep, if next_stagger_deadline.is_some() => {
                let grace_deadline = last_client_rx_at + args.cfg.transit_reconnect_grace;
                if Instant::now() >= grace_deadline {
                    drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                } else {
                    let now_ms = epoch.elapsed().as_millis() as u64;
                    let expired = drain_due_staggered_packets(
                        now_ms,
                        grace_deadline,
                        args.allow_eif,
                        &id_by_dest,
                        &contacted_peers,
                        &mut staggered_queue,
                        &args.relay_sock,
                        &args.state,
                    )
                    .await;
                    if expired {
                        drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                    }
                }
            }
            cmd = args.rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };
                let cur_ver = args.auth_table.table_version();
                if cur_ver != verified_table_version {
                    if !args.revoke.is_valid() {
                        break;
                    }
                    verified_table_version = cur_ver;
                }
                if !args.owner_guard.permit().is_flow_allowed()
                    || args.auth_table.is_carrier_hard_exhausted()
                {
                    break;
                }
                match cmd {
                    SessionCommand::Close { peer } => {
                        if !is_session_owner_peer(peer, active_transit_peer, backup_transit_peer) {
                            continue;
                        }
                        break;
                    }
                    SessionCommand::SetDownlinkFec { peer, policy } => {
                        if !is_session_owner_peer(peer, active_transit_peer, backup_transit_peer) {
                            continue;
                        }
                        if policy.validate().is_ok() {
                            last_client_rx_at = Instant::now();
                            let grace_deadline =
                                last_client_rx_at + args.cfg.transit_reconnect_grace;
                            negotiated_downlink_policy = policy;
                            let has_second = (args.accepted_features & GAME_FEAT_DUAL_PATH) != 0
                                && backup_transit_peer.is_some_and(|b| b != active_transit_peer);
                            let expired = apply_downlink_policy_transition(
                                negotiated_downlink_policy,
                                &downlink_adaptive,
                                has_second,
                                args.accepted_features,
                                args.allow_eif,
                                grace_deadline,
                                &mut effective_downlink_policy,
                                &mut current_downlink_mode,
                                &mut downlink_encoders,
                                &id_by_dest,
                                &contacted_peers,
                                &args.relay_sock,
                                active_transit_peer,
                                args.session_id,
                                &mut tx_scratch,
                                &args.state,
                            )
                            .await;
                            if expired {
                                drop_pending_downlink_queues(
                                    &mut downlink_encoders,
                                    &mut staggered_queue,
                                );
                            }
                        }
                    }
                    SessionCommand::RegisterBackupPeer { peer, backup_peer } => {
                        // Allow active primary owner to register an explicit backup address, OR
                        // allow a secondary socket from the same client IP / an explicitly
                        // authorized Entry relay IP to self-register (`backup_peer: None`).
                        let allowed_sender = match backup_peer {
                            Some(_) => peer == active_transit_peer,
                            None => {
                                peer == active_transit_peer
                                    || is_backup_peer_ip_permitted(
                                        &args.user,
                                        &args.auth_table,
                                        &args.router,
                                        active_transit_peer,
                                        peer.ip(),
                                    )
                            }
                        };
                        if !allowed_sender {
                            continue;
                        }
                        let candidate = backup_peer.unwrap_or(peer);
                        if !is_backup_peer_ip_permitted(
                            &args.user,
                            &args.auth_table,
                            &args.router,
                            active_transit_peer,
                            candidate.ip(),
                        ) {
                            continue;
                        }
                        last_client_rx_at = Instant::now();
                        let grace_deadline = last_client_rx_at + args.cfg.transit_reconnect_grace;
                        if candidate == active_transit_peer {
                            backup_transit_peer = None;
                        } else {
                            backup_transit_peer = Some(candidate);
                        }
                        let has_second = (args.accepted_features & GAME_FEAT_DUAL_PATH) != 0
                            && backup_transit_peer.is_some_and(|b| b != active_transit_peer);
                        let expired = apply_downlink_policy_transition(
                            negotiated_downlink_policy,
                            &downlink_adaptive,
                            has_second,
                            args.accepted_features,
                            args.allow_eif,
                            grace_deadline,
                            &mut effective_downlink_policy,
                            &mut current_downlink_mode,
                            &mut downlink_encoders,
                            &id_by_dest,
                            &contacted_peers,
                            &args.relay_sock,
                            active_transit_peer,
                            args.session_id,
                            &mut tx_scratch,
                            &args.state,
                        )
                        .await;
                        if expired {
                            drop_pending_downlink_queues(
                                &mut downlink_encoders,
                                &mut staggered_queue,
                            );
                        }
                    }
                    SessionCommand::DownlinkTelemetry { peer, telemetry } => {
                        if !is_session_owner_peer(peer, active_transit_peer, backup_transit_peer) {
                            continue;
                        }
                        last_client_rx_at = Instant::now();
                        let grace_deadline = last_client_rx_at + args.cfg.transit_reconnect_grace;
                        let mut sample = telemetry.to_sample();
                        let has_second = (args.accepted_features & GAME_FEAT_DUAL_PATH) != 0
                            && backup_transit_peer.is_some_and(|b| b != active_transit_peer);
                        sample.has_independent_second_path &= has_second;
                        let _ = downlink_adaptive.observe_window(sample);
                        let expired = apply_downlink_policy_transition(
                            negotiated_downlink_policy,
                            &downlink_adaptive,
                            has_second,
                            args.accepted_features,
                            args.allow_eif,
                            grace_deadline,
                            &mut effective_downlink_policy,
                            &mut current_downlink_mode,
                            &mut downlink_encoders,
                            &id_by_dest,
                            &contacted_peers,
                            &args.relay_sock,
                            active_transit_peer,
                            args.session_id,
                            &mut tx_scratch,
                            &args.state,
                        )
                        .await;
                        if expired {
                            drop_pending_downlink_queues(
                                &mut downlink_encoders,
                                &mut staggered_queue,
                            );
                        }
                    }
                    SessionCommand::MigrateTransit {
                        new_peer,
                        initial_destination,
                        requested_features,
                        requested_max_payload,
                        mig_state,
                        reply_tx,
                    } => {
                        // P1-2: Never mutate `active_transit_peer` if the caller already timed out
                        // and returned `BUSY` (or cancelled the task)!
                        if reply_tx.is_closed()
                            || mig_state
                                .compare_exchange(
                                    MIGRATE_PENDING,
                                    MIGRATE_COMMITTED,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_err()
                        {
                            continue;
                        }
                        // Distinct backup Entry attach (`GAME_FEAT_BACKUP_ATTACH`): register
                        // `new_peer` as secondary `backup_transit_peer` WITHOUT migrating
                        // `active_transit_peer` or disturbing primary FEC/downlink state!
                        if (requested_features & GAME_FEAT_BACKUP_ATTACH) != 0 {
                            if (args.accepted_features & GAME_FEAT_DUAL_PATH) != 0
                                && new_peer != active_transit_peer
                            {
                                backup_transit_peer = Some(new_peer);
                                let has_second = true;
                                if let Ok((new_pol, new_mode)) = negotiated_downlink_policy
                                    .resolve_effective_downlink(
                                        &downlink_adaptive,
                                        has_second,
                                        args.accepted_features,
                                    )
                                {
                                    effective_downlink_policy = new_pol;
                                    if new_mode != current_downlink_mode {
                                        for ep in downlink_encoders.values_mut() {
                                            let _ = ep.encoder.set_mode_flushing(new_mode);
                                            ep.tail_deadline = None;
                                        }
                                        current_downlink_mode = new_mode;
                                    }
                                }
                            }
                            last_client_rx_at = Instant::now();
                            let _ = reply_tx.send(GameAcceptV1 {
                                status: GAME_STATUS_OK,
                                session_id: args.session_id,
                                relay_udp_port: args.relay_udp_port,
                                destination_id: 0,
                                max_payload: args.negotiated_max_payload,
                                idle_timeout_secs: args.idle_timeout_secs,
                                accepted_features: args.accepted_features,
                                public_bind_port: args.public_bind_port,
                                message: String::new(),
                            });
                            continue;
                        }
                        if requested_max_payload >= 64
                            && (requested_max_payload as usize) < max_payload
                        {
                            max_payload = requested_max_payload as usize;
                            args.negotiated_max_payload = requested_max_payload;
                        }
                        if new_peer != active_transit_peer {
                            migrated_away_peer = Some(active_transit_peer);
                            active_transit_peer = new_peer;
                            staggered_queue.clear();
                            if backup_transit_peer == Some(new_peer) {
                                backup_transit_peer = None;
                            }
                        }
                        // P1-4: Renegotiate capabilities strictly against the migrating client's
                        // advertised features (`requested & supported`) and reconcile adaptive FEC,
                        // downlink encoders, and pending parity/stagger queues synchronously BEFORE
                        // sending `OK(new_accepted)`!
                        let new_accepted =
                            requested_features & supported_features_for_cfg(&args.cfg);
                        args.accepted_features = new_accepted;
                        args.allow_eif = (new_accepted & GAME_FEAT_EIF_INBOUND) != 0;
                        args.state.set_session_allow_fragment(
                            args.session_id,
                            (new_accepted & GAME_FEAT_FRAGMENT) != 0,
                        );
                        if (new_accepted & GAME_FEAT_DUAL_PATH) == 0 {
                            backup_transit_peer = None;
                        }
                        downlink_adaptive.set_capabilities(new_accepted);
                        let has_second = (new_accepted & GAME_FEAT_DUAL_PATH) != 0
                            && backup_transit_peer.is_some_and(|b| b != active_transit_peer);
                        let (new_eff_pol, new_eff_mode) = negotiated_downlink_policy
                            .resolve_effective_downlink(
                                &downlink_adaptive,
                                has_second,
                                new_accepted,
                            )
                            .unwrap_or((GameFecPolicy::Off, GameFecMode::Off));
                        if !matches!(new_eff_pol, GameFecPolicy::StaggeredBurst { .. }) {
                            staggered_queue.clear();
                        }
                        if new_eff_mode != current_downlink_mode {
                            for ep in downlink_encoders.values_mut() {
                                // Discard partial pending parity groups from the prior mode so
                                // disallowed parity (e.g. RS/XOR) is NEVER emitted after migration!
                                ep.encoder.discard_pending_group();
                                let _ = ep.encoder.set_mode_flushing(new_eff_mode);
                                ep.tail_deadline = None;
                            }
                            current_downlink_mode = new_eff_mode;
                        }
                        effective_downlink_policy = new_eff_pol;
                        // P1-4: On EIF withdrawal, immediately discard pending unsolicited parity
                        // groups (preserving monotonic `(next_seq, next_group_id)` continuity!)
                        // and drop unsolicited staggered duplicates BEFORE acknowledging migration,
                        // even when the FEC/staggered policy and transit peer remain unchanged!
                        if !args.allow_eif {
                            prune_unauthorized_downlink_work(
                                &mut downlink_encoders,
                                &mut staggered_queue,
                                &id_by_dest,
                                &contacted_peers,
                            );
                        }

                        last_client_rx_at = Instant::now();
                        let dst_id = if let Some(dst) = initial_destination {
                            register_dest_in_session(
                                dst,
                                0,
                                max_destinations,
                                &mut dest_by_id,
                                &mut id_by_dest,
                                &mut contacted_peers,
                                &mut next_dst_id,
                            )
                            .unwrap_or(0)
                        } else {
                            0
                        };
                        if !args.allow_eif && initial_destination.is_some() {
                            prune_unauthorized_downlink_work(
                                &mut downlink_encoders,
                                &mut staggered_queue,
                                &id_by_dest,
                                &contacted_peers,
                            );
                        }
                        // P1-2: Send reply synchronously right after committing with ZERO awaited
                        // I/O between `MIGRATE_COMMITTED` and `reply_tx.send`.
                        let _ = reply_tx.send(GameAcceptV1 {
                            status: GAME_STATUS_OK,
                            session_id: args.session_id,
                            relay_udp_port: args.relay_udp_port,
                            destination_id: dst_id,
                            max_payload: args.negotiated_max_payload,
                            idle_timeout_secs: args.idle_timeout_secs,
                            accepted_features: new_accepted,
                            public_bind_port: args.public_bind_port,
                            message: String::new(),
                        });
                    }
                    SessionCommand::RegisterDest { peer, reg } => {
                        if !is_session_owner_peer(peer, active_transit_peer, backup_transit_peer) {
                            continue;
                        }
                        last_client_rx_at = Instant::now();
                        let allowed = args
                            .router
                            .resolve_egress_target(&TargetAddr::Socket(reg.destination))
                            .await
                            .is_ok();
                        let (ack_id, status) = if !allowed {
                            (0, GAME_STATUS_INVALID_REQUEST)
                        } else {
                            match register_dest_in_session(
                                reg.destination,
                                reg.dst_id,
                                max_destinations,
                                &mut dest_by_id,
                                &mut id_by_dest,
                                &mut contacted_peers,
                                &mut next_dst_id,
                            ) {
                                Some(id) => (id, GAME_STATUS_OK),
                                None => (0, GAME_STATUS_RESOURCE_EXHAUSTED),
                            }
                        };
                        if let Ok(wire) = (GameControlMsg::RegisterDestAck {
                            session_id: args.session_id,
                            dst_id: ack_id,
                            status,
                        })
                        .encode()
                        {
                            let grace_deadline =
                                last_client_rx_at + args.cfg.transit_reconnect_grace;
                            if !send_wire_before_deadline(
                                &args.relay_sock,
                                peer,
                                &wire,
                                grace_deadline,
                                None,
                            )
                            .await
                            {
                                drop_pending_downlink_queues(
                                    &mut downlink_encoders,
                                    &mut staggered_queue,
                                );
                            }
                        }
                    }
                    SessionCommand::UplinkDatagram { peer, bytes } => {
                        // 1. Validate session ownership or explicitly authorized Entry transit
                        //    BEFORE any state mutation (P0 ownership + P1 #9).
                        if !is_session_owner_peer(peer, active_transit_peer, backup_transit_peer)
                            && !is_explicitly_authorized_entry_ip(
                                &args.user,
                                &args.auth_table,
                                &args.router,
                                peer.ip(),
                            )
                        {
                            continue;
                        }

                        // 2. Decode outer frame BEFORE updating `active_transit_peer` or liveness!
                        //    If this datagram is an L7 fragment (`GAME_UDP_SUBTYPE_FRAGMENT`),
                        //    reassemble transparently and decode the inner complete MHGS1 frame.
                        let reassembled_owned: Option<Vec<u8>> = match decode_game_udp_frame(&bytes)
                        {
                            Ok(DecodedGameUdpFrame {
                                session_id: frag_sid,
                                body:
                                    GameUdpFrameBody::Fragment {
                                        frag_id,
                                        frag_idx,
                                        frag_total,
                                        chunk,
                                    },
                            }) if frag_sid == args.session_id => {
                                match uplink_reassembler.ingest(
                                    frag_id,
                                    frag_idx,
                                    frag_total,
                                    chunk,
                                    Instant::now(),
                                ) {
                                    Some(full) => Some(full),
                                    None => continue,
                                }
                            }
                            Ok(_) => None,
                            Err(_) => continue,
                        };
                        let frame_bytes: &[u8] =
                            reassembled_owned.as_deref().unwrap_or(&bytes);
                        let Ok(decoded) = decode_game_udp_frame(frame_bytes) else {
                            continue;
                        };
                        if decoded.session_id != args.session_id {
                            continue;
                        }
                        let can_switch_peer = peer != active_transit_peer
                            && Some(peer) != backup_transit_peer
                            && migrated_away_peer != Some(peer);

                        match decoded.body {
                            GameUdpFrameBody::Fragment { .. } => {
                                // Never allow nested fragmentation.
                                continue;
                            }
                            GameUdpFrameBody::ProbeReq(probe) => {
                                last_client_rx_at = Instant::now();
                                let resp = probe.to_response();
                                if encode_game_udp_probe_into(
                                    args.session_id,
                                    true,
                                    &resp,
                                    &mut tx_scratch,
                                )
                                .is_ok()
                                {
                                    let grace_deadline =
                                        last_client_rx_at + args.cfg.transit_reconnect_grace;
                                    if !send_wire_before_deadline(
                                        &args.relay_sock,
                                        peer,
                                        &tx_scratch,
                                        grace_deadline,
                                        None,
                                    )
                                    .await
                                    {
                                        drop_pending_downlink_queues(
                                            &mut downlink_encoders,
                                            &mut staggered_queue,
                                        );
                                    }
                                }
                            }
                            GameUdpFrameBody::ProbeResp(_) => {}
                            GameUdpFrameBody::Keepalive { seq, timestamp_us } => {
                                last_client_rx_at = Instant::now();
                                if is_seq_strictly_newer(highest_keepalive_seq, Some(seq)) {
                                    highest_keepalive_seq = Some(seq);
                                    if can_switch_peer {
                                        active_transit_peer = peer;
                                    }
                                }
                                if encode_game_udp_keepalive_into(
                                    args.session_id,
                                    seq,
                                    timestamp_us,
                                    &mut tx_scratch,
                                )
                                .is_ok()
                                {
                                    let grace_deadline =
                                        last_client_rx_at + args.cfg.transit_reconnect_grace;
                                    if !send_wire_before_deadline(
                                        &args.relay_sock,
                                        peer,
                                        &tx_scratch,
                                        grace_deadline,
                                        None,
                                    )
                                    .await
                                    {
                                        drop_pending_downlink_queues(
                                            &mut downlink_encoders,
                                            &mut staggered_queue,
                                        );
                                    }
                                }
                            }
                            GameUdpFrameBody::Registered { dst_id, mhg1 } => {
                                let Some(&dst) = dest_by_id.get(&dst_id) else {
                                    continue;
                                };
                                let now_std = Instant::now();
                                let now_ms = now_std.saturating_duration_since(epoch).as_millis() as u64;
                                let Some(strictly_newer) = process_uplink_mhg1_per_endpoint(
                                    dst,
                                    mhg1,
                                    max_payload,
                                    now_ms,
                                    max_destinations,
                                    per_session_fec_cap,
                                    args.cfg.fec_group_max_age_ms,
                                    &mut uplink_decoders,
                                    &mut uplink_tick,
                                    &args.session_fec_bytes,
                                    args.owner_guard.egress_sock(),
                                    args.owner_guard.permit(),
                                    &args.auth_table,
                                    &args.state,
                                )
                                .await
                                else {
                                    break;
                                };
                                if peer == active_transit_peer
                                    || Some(peer) == backup_transit_peer
                                    || strictly_newer
                                {
                                    last_client_rx_at = now_std;
                                }
                                if can_switch_peer && strictly_newer {
                                    active_transit_peer = peer;
                                }
                            }
                            GameUdpFrameBody::InlineAddr { addr, mhg1 } => {
                                // Validate destination against Exit SSRF policy BEFORE touching state!
                                if args
                                    .router
                                    .resolve_egress_target(&TargetAddr::Socket(addr))
                                    .await
                                    .is_err()
                                {
                                    continue;
                                }
                                // P1 #10 & #11: Enforce bounded contacted_peers cap (64) AND NEVER
                                // silently assign an unannounced short `dst_id` for inline destinations!
                                contacted_peers.touch_or_insert(addr, &id_by_dest);

                                let now_std = Instant::now();
                                let now_ms = now_std.saturating_duration_since(epoch).as_millis() as u64;
                                let Some(strictly_newer) = process_uplink_mhg1_per_endpoint(
                                    addr,
                                    mhg1,
                                    max_payload,
                                    now_ms,
                                    max_destinations,
                                    per_session_fec_cap,
                                    args.cfg.fec_group_max_age_ms,
                                    &mut uplink_decoders,
                                    &mut uplink_tick,
                                    &args.session_fec_bytes,
                                    args.owner_guard.egress_sock(),
                                    args.owner_guard.permit(),
                                    &args.auth_table,
                                    &args.state,
                                )
                                .await
                                else {
                                    break;
                                };
                                if peer == active_transit_peer
                                    || Some(peer) == backup_transit_peer
                                    || strictly_newer
                                {
                                    last_client_rx_at = now_std;
                                }
                                if can_switch_peer && strictly_newer {
                                    active_transit_peer = peer;
                                }
                            }
                        }
                    }
                }
            }
            res = args.owner_guard.egress_sock().recv_from(&mut egress_buf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let cur_ver = args.auth_table.table_version();
                if cur_ver != verified_table_version {
                    if !args.revoke.is_valid() {
                        break;
                    }
                    verified_table_version = cur_ver;
                }
                if !args.owner_guard.permit().is_flow_allowed()
                    || args.auth_table.is_carrier_hard_exhausted()
                {
                    break;
                }

                // P1-3 & P1 #13: Enforce `transit_reconnect_grace` BEFORE flushing overdue tail
                // parity OR forwarding incoming downlink packets, and NEVER refresh `last_client_rx_at`
                // on inbound egress traffic!
                let now_std = Instant::now();
                let now_tokio = tokio::time::Instant::from_std(now_std);
                let grace_deadline = last_client_rx_at + args.cfg.transit_reconnect_grace;
                if now_std >= grace_deadline {
                    drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                    continue;
                }

                // P1 #5 & P1-3: BEFORE encoding ANY newly arriving downlink packet, flush ALL
                // overdue XOR/RS groups while enforcing `grace_deadline` across every send!
                if next_tail_deadline.is_some_and(|dl| now_tokio >= dl) {
                    let expired = flush_overdue_downlink_groups(
                        now_tokio,
                        grace_deadline,
                        args.allow_eif,
                        &mut downlink_encoders,
                        &id_by_dest,
                        &contacted_peers,
                        &args.relay_sock,
                        active_transit_peer,
                        args.session_id,
                        &mut dl_slots,
                        &mut tx_scratch,
                        &args.state,
                    )
                    .await;
                    if expired || Instant::now() >= grace_deadline {
                        drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                        continue;
                    }
                }

                // P1 #11: Only registered destinations use short `dst_id`; all others use InlineAddr!
                let dst_id_opt = id_by_dest.get(&src).copied();

                // Inbound filtering: restrictive by default; explicit opt-in bounded EIF!
                let is_known_peer = dst_id_opt.is_some() || contacted_peers.contains(&src);
                if !is_known_peer {
                    if !args.allow_eif {
                        continue;
                    }
                    // P1-6: Explicitly drop untracked unsolicited EIF overflow packets when
                    // `downlink_encoders` is saturated rather than resetting sequence numbers to 0!
                    if !downlink_encoders.contains_key(&src)
                        && downlink_encoders.len() >= max_destinations
                    {
                        tracing::debug!(
                            session_id = args.session_id,
                            %src,
                            "GameRelayServer dropped unsolicited EIF downlink packet: encoder table saturated"
                        );
                        continue;
                    }
                    if now_std.saturating_duration_since(eif_window_start) >= Duration::from_secs(1)
                    {
                        eif_window_start = now_std;
                        eif_window_count = 0;
                    }
                    if eif_window_count >= args.cfg.eif_unsolicited_pps_limit {
                        continue;
                    }
                    eif_window_count += 1;
                }
                // Enforce negotiated max payload — NEVER silently truncate UDP datagrams!
                if n > max_payload {
                    tracing::debug!(
                        session_id = args.session_id,
                        len = n,
                        max_payload,
                        "GameRelayServer dropped oversized downlink UDP datagram"
                    );
                    continue;
                }
                if !args.owner_guard.permit().record_rx_sync(n as u64) {
                    break;
                }
                if !args.auth_table.record_carrier_bytes(0, n as u64) {
                    break;
                }

                // P1 #3 & P1-6: Strictly per-endpoint downlink FEC encoder (bounded to
                // `max_destinations`) with contiguous monotonic sequences across eviction &
                // recreation (NEVER resets to seq 0!).
                downlink_tick = downlink_tick.wrapping_add(1);
                let mut dl_count = 0usize;

                let ep = if let Some(existing) = downlink_encoders.get_mut(&src) {
                    existing.last_used = downlink_tick;
                    existing
                } else {
                    if downlink_encoders.len() >= max_destinations {
                        let victim = downlink_encoders
                            .iter()
                            .filter(|(a, _)| !id_by_dest.contains_key(*a))
                            .min_by_key(|(_, ep)| ep.last_used)
                            .or_else(|| downlink_encoders.iter().min_by_key(|(_, ep)| ep.last_used))
                            .map(|(a, _)| *a);
                        if let Some(v) = victim
                            && let Some(removed) = downlink_encoders.remove(&v)
                        {
                            evicted_endpoint_seq.record(
                                v,
                                removed.next_seq(),
                                removed.next_group_id,
                            );
                        }
                    }
                    let (init_seq, init_gid) = evicted_endpoint_seq.take_initial_state(&src);
                    downlink_encoders.entry(src).or_insert_with(|| {
                        EndpointDownlinkEncoder::with_state(
                            current_downlink_mode,
                            init_seq,
                            init_gid,
                            downlink_tick,
                        )
                    })
                };

                let encode_ok = ep
                    .encoder
                    .encode_into(&egress_buf[..n], |mhg1| {
                        if dl_count < dl_slots.len() {
                            dl_slots[dl_count].clear();
                            dl_slots[dl_count].extend_from_slice(mhg1);
                            dl_count += 1;
                        }
                    })
                    .is_ok();
                if encode_ok {
                    for frame in &dl_slots[..dl_count] {
                        ep.observe_emitted_mhg1(frame);
                    }
                    if ep.encoder.has_pending_fec_group() {
                        if ep.tail_deadline.is_none() {
                            ep.tail_deadline =
                                Some(now_tokio + args.cfg.downlink_tail_flush_deadline);
                        }
                    } else {
                        ep.tail_deadline = None;
                    }
                }

                if encode_ok && dl_count > 0 {
                    let now_ms = now_std.saturating_duration_since(epoch).as_millis() as u64;
                    let expired = dispatch_downlink_frames(
                        effective_downlink_policy,
                        grace_deadline,
                        &args.relay_sock,
                        active_transit_peer,
                        backup_transit_peer,
                        args.session_id,
                        dst_id_opt,
                        src,
                        &dl_slots[..dl_count],
                        now_ms,
                        &mut staggered_queue,
                        &mut tx_scratch,
                        &args.state,
                    )
                    .await;
                    if expired {
                        drop_pending_downlink_queues(&mut downlink_encoders, &mut staggered_queue);
                    }
                }
            }
        }
    }

    // SessionOwnerGuard drops here automatically: closes egress_sock, drops ActiveFlowPermit,
    // releases all reserved global FEC bytes, removes session/mapping maps, and decrements live_owners!
    drop(args.owner_guard);
}

fn expire_all_uplink_decoders(
    uplink_decoders: &mut HashMap<SocketAddr, EndpointUplinkDecoder>,
    now_ms: u64,
    max_age_ms: u64,
    session_fec_bytes: &AtomicUsize,
    state: &SharedRelayState,
) {
    let mut total_freed = 0usize;
    for ep in uplink_decoders.values_mut() {
        let before = ep.decoder.buffered_bytes();
        let _ = ep.decoder.expire_stale_groups(now_ms, max_age_ms);
        total_freed = total_freed.saturating_add(before.saturating_sub(ep.decoder.buffered_bytes()));
    }
    if total_freed > 0 {
        session_fec_bytes.fetch_sub(total_freed, Ordering::AcqRel);
        state.fec_budget.release(total_freed);
    }
}

fn register_dest_in_session(
    addr: SocketAddr,
    requested_id: u16,
    max_destinations: usize,
    dest_by_id: &mut HashMap<u16, SocketAddr>,
    id_by_dest: &mut HashMap<SocketAddr, u16>,
    contacted_peers: &mut BoundedPeerSet,
    next_dst_id: &mut u16,
) -> Option<u16> {
    if let Some(&existing) = id_by_dest.get(&addr) {
        contacted_peers.touch_or_insert(addr, id_by_dest);
        return Some(existing);
    }
    // P1 #10: Enforce `max_destinations` BEFORE inserting into `contacted_peers`!
    if dest_by_id.len() >= max_destinations {
        return None;
    }
    let assigned = if requested_id != 0 && !dest_by_id.contains_key(&requested_id) {
        requested_id
    } else {
        let mut candidate = (*next_dst_id).max(1);
        let mut tries = 0usize;
        while dest_by_id.contains_key(&candidate) {
            candidate = candidate.wrapping_add(1).max(1);
            tries += 1;
            if tries > max_destinations + 4 {
                return None;
            }
        }
        *next_dst_id = candidate.wrapping_add(1).max(1);
        candidate
    };
    dest_by_id.insert(assigned, addr);
    id_by_dest.insert(addr, assigned);
    contacted_peers.touch_or_insert(addr, id_by_dest);
    Some(assigned)
}

/// Decode one uplink `MHG1` frame inside `dst`'s isolated per-endpoint decoder with
/// atomic global FEC budget reservation and inline stale-group expiry.
///
/// Returns `None` if session quota/carrier limits are exhausted (caller must terminate session),
/// or `Some(strictly_newer)` indicating whether this datagram accepted a strictly newer
/// non-duplicate sequence number (`seq > previous highest_seen_seq`).
#[allow(clippy::too_many_arguments)]
async fn process_uplink_mhg1_per_endpoint(
    dst: SocketAddr,
    mhg1: &[u8],
    max_payload: usize,
    now_ms: u64,
    max_endpoints: usize,
    per_session_fec_cap: usize,
    fec_group_max_age_ms: u64,
    uplink_decoders: &mut HashMap<SocketAddr, EndpointUplinkDecoder>,
    uplink_tick: &mut u64,
    session_fec_bytes: &AtomicUsize,
    egress_sock: &UdpSocket,
    permit: &ActiveFlowPermit,
    auth_table: &NodeAuthTable,
    state: &SharedRelayState,
) -> Option<bool> {
    // If global or per-session FEC budget is under pressure, prune expired groups across all
    // endpoints first so live endpoints get priority without violating the hard byte cap!
    let cur_session = session_fec_bytes.load(Ordering::Acquire);
    let cur_global = state.fec_budget.used();
    if cur_session.saturating_add(mhg1.len()) > per_session_fec_cap
        || cur_global.saturating_add(mhg1.len()) > state.fec_budget.limit()
    {
        expire_all_uplink_decoders(
            uplink_decoders,
            now_ms,
            fec_group_max_age_ms,
            session_fec_bytes,
            state,
        );
    }

    *uplink_tick = uplink_tick.wrapping_add(1);
    if uplink_decoders.len() >= max_endpoints
        && !uplink_decoders.contains_key(&dst)
        && let Some(victim) = uplink_decoders
            .iter()
            .min_by_key(|(_, ep)| ep.last_used)
            .map(|(a, _)| *a)
        && let Some(removed) = uplink_decoders.remove(&victim)
    {
        let freed = removed.decoder.buffered_bytes();
        if freed > 0 {
            session_fec_bytes.fetch_sub(freed, Ordering::AcqRel);
            state.fec_budget.release(freed);
        }
    }

    let ep = if let Some(existing) = uplink_decoders.get_mut(&dst) {
        existing.last_used = *uplink_tick;
        existing
    } else {
        uplink_decoders
            .entry(dst)
            .or_insert_with(|| EndpointUplinkDecoder {
                decoder: GameFecDecoder::with_limits(per_session_fec_cap, fec_group_max_age_ms),
                last_used: *uplink_tick,
            })
    };

    let prev_highest = ep.decoder.highest_seen_seq();
    let decode_res = ep.decoder.decode_packet_at_with_budget(mhg1, now_ms, |delta| {
        if delta == 0 {
            return true;
        }
        if delta < 0 {
            let rel = delta.unsigned_abs();
            session_fec_bytes.fetch_sub(rel, Ordering::AcqRel);
            state.fec_budget.release(rel);
            return true;
        }
        let add = delta as usize;
        let cur_sess = session_fec_bytes.load(Ordering::Acquire);
        if cur_sess.saturating_add(add) > per_session_fec_cap {
            return false;
        }
        if !state.fec_budget.try_reserve(add) {
            return false;
        }
        session_fec_bytes.fetch_add(add, Ordering::AcqRel);
        true
    });

    let Ok(packets) = decode_res else {
        return Some(false);
    };
    let new_highest = ep.decoder.highest_seen_seq();
    let strictly_newer = !packets.is_empty() && is_seq_strictly_newer(prev_highest, new_highest);

    for pkt in packets {
        // Enforce negotiated max_payload — NEVER silently truncate!
        if pkt.payload.len() > max_payload {
            continue;
        }
        let n = pkt.payload.len() as u64;
        if !permit.record_tx_sync(n) {
            return None;
        }
        if !auth_table.record_carrier_bytes(n, 0) {
            return None;
        }
        if egress_sock.send_to(&pkt.payload, dst).await.is_ok() {
            state.total_uplink_packets.fetch_add(1, Ordering::Relaxed);
        }
    }
    Some(strictly_newer)
}

fn drop_pending_downlink_queues(
    downlink_encoders: &mut HashMap<SocketAddr, EndpointDownlinkEncoder>,
    staggered_queue: &mut RelayStaggeredQueue,
) {
    for ep in downlink_encoders.values_mut() {
        ep.tail_deadline = None;
        ep.encoder.discard_pending_group();
    }
    staggered_queue.clear();
}

/// Apply a downlink FEC policy transition while strictly enforcing `grace_deadline` across
/// every flushed parity frame AND rechecking endpoint authorization (P1-3 & P1-4).
/// Returns `true` if `grace_deadline` expired (caller must drop remaining pending queues).
#[allow(clippy::too_many_arguments)]
async fn apply_downlink_policy_transition(
    negotiated: GameFecPolicy,
    adaptive: &AdaptiveFecController,
    has_backup_peer: bool,
    accepted_features: u16,
    allow_eif: bool,
    grace_deadline: Instant,
    effective_policy: &mut GameFecPolicy,
    current_mode: &mut GameFecMode,
    downlink_encoders: &mut HashMap<SocketAddr, EndpointDownlinkEncoder>,
    id_by_dest: &HashMap<SocketAddr, u16>,
    contacted_peers: &BoundedPeerSet,
    relay_sock: &UdpSocket,
    active_transit_peer: SocketAddr,
    session_id: u64,
    tx_scratch: &mut Vec<u8>,
    state: &SharedRelayState,
) -> bool {
    let mut expired = Instant::now() >= grace_deadline;
    let Ok((eff_pol, eff_mode)) =
        negotiated.resolve_effective_downlink(adaptive, has_backup_peer, accepted_features)
    else {
        return expired;
    };
    if eff_mode != *current_mode {
        for (&src, ep) in downlink_encoders.iter_mut() {
            ep.tail_deadline = None;
            if expired
                || !is_downlink_endpoint_authorized(&src, allow_eif, id_by_dest, contacted_peers)
            {
                ep.encoder.discard_pending_group();
                let _ = ep.encoder.set_mode_flushing(eff_mode);
                continue;
            }
            if let Ok(flushed) = ep.encoder.set_mode_flushing(eff_mode) {
                let dst_id_opt = id_by_dest.get(&src).copied();
                for parity in flushed {
                    ep.observe_emitted_mhg1(&parity);
                    if !send_downlink_frame(
                        relay_sock,
                        active_transit_peer,
                        session_id,
                        dst_id_opt,
                        src,
                        &parity,
                        grace_deadline,
                        tx_scratch,
                        state,
                    )
                    .await
                    {
                        expired = true;
                        break;
                    }
                }
            }
        }
        *current_mode = eff_mode;
    }
    *effective_policy = eff_pol;
    expired
}

/// Flush overdue partial XOR/RS groups while strictly enforcing `grace_deadline` before and
/// across every awaited `send_to` AND rechecking endpoint authorization (P1-3 & P1-4).
/// Returns `true` if `grace_deadline` expired (and discards all remaining pending parity groups).
#[allow(clippy::too_many_arguments)]
async fn flush_overdue_downlink_groups(
    now: tokio::time::Instant,
    grace_deadline: Instant,
    allow_eif: bool,
    downlink_encoders: &mut HashMap<SocketAddr, EndpointDownlinkEncoder>,
    id_by_dest: &HashMap<SocketAddr, u16>,
    contacted_peers: &BoundedPeerSet,
    relay_sock: &UdpSocket,
    active_transit_peer: SocketAddr,
    session_id: u64,
    dl_slots: &mut [Vec<u8>; 5],
    tx_scratch: &mut Vec<u8>,
    state: &SharedRelayState,
) -> bool {
    let mut expired = Instant::now() >= grace_deadline;

    if !expired {
        for (&src, ep) in downlink_encoders.iter_mut() {
            if Instant::now() >= grace_deadline {
                expired = true;
                break;
            }
            let Some(dl) = ep.tail_deadline else {
                continue;
            };
            // P1-4 defensive recheck: discard pending parity for any unauthorized endpoint
            // (preserving monotonic encoder `(next_seq, next_group_id)` continuity).
            if !is_downlink_endpoint_authorized(&src, allow_eif, id_by_dest, contacted_peers) {
                ep.tail_deadline = None;
                ep.encoder.discard_pending_group();
                continue;
            }
            if now < dl {
                continue;
            }
            ep.tail_deadline = None;
            let mut count = 0usize;
            let emitted = ep.encoder.flush_parity_into(false, |frame| {
                if count < dl_slots.len() {
                    dl_slots[count].clear();
                    dl_slots[count].extend_from_slice(frame);
                    count += 1;
                }
            });
            if emitted {
                for frame in &dl_slots[..count] {
                    ep.observe_emitted_mhg1(frame);
                }
                let dst_id_opt = id_by_dest.get(&src).copied();
                for frame in &dl_slots[..count] {
                    if !send_downlink_frame(
                        relay_sock,
                        active_transit_peer,
                        session_id,
                        dst_id_opt,
                        src,
                        frame,
                        grace_deadline,
                        tx_scratch,
                        state,
                    )
                    .await
                    {
                        expired = true;
                        break;
                    }
                }
                if expired {
                    break;
                }
            }
        }
    }

    if expired {
        for ep in downlink_encoders.values_mut() {
            ep.tail_deadline = None;
            ep.encoder.discard_pending_group();
        }
    }
    expired
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_downlink_frames(
    effective_policy: GameFecPolicy,
    grace_deadline: Instant,
    relay_sock: &UdpSocket,
    active_transit_peer: SocketAddr,
    backup_transit_peer: Option<SocketAddr>,
    session_id: u64,
    dst_id_opt: Option<u16>,
    src_addr: SocketAddr,
    frames: &[Vec<u8>],
    now_ms: u64,
    staggered_queue: &mut RelayStaggeredQueue,
    tx_scratch: &mut Vec<u8>,
    state: &SharedRelayState,
) -> bool {
    if Instant::now() >= grace_deadline {
        staggered_queue.clear();
        return true;
    }
    match effective_policy {
        GameFecPolicy::DualPathRace => {
            if let Some(primary) = frames.first()
                && !send_downlink_frame(
                    relay_sock,
                    active_transit_peer,
                    session_id,
                    dst_id_opt,
                    src_addr,
                    primary,
                    grace_deadline,
                    tx_scratch,
                    state,
                )
                .await
            {
                staggered_queue.clear();
                return true;
            }
            if let (Some(backup_frame), Some(backup_peer)) = (frames.get(1), backup_transit_peer)
                && backup_peer != active_transit_peer
                && !send_downlink_frame(
                    relay_sock,
                    backup_peer,
                    session_id,
                    dst_id_opt,
                    src_addr,
                    backup_frame,
                    grace_deadline,
                    tx_scratch,
                    state,
                )
                .await
            {
                staggered_queue.clear();
                return true;
            }
            false
        }
        GameFecPolicy::StaggeredBurst { stagger_ms } => {
            if let Some(primary) = frames.first()
                && !send_downlink_frame(
                    relay_sock,
                    active_transit_peer,
                    session_id,
                    dst_id_opt,
                    src_addr,
                    primary,
                    grace_deadline,
                    tx_scratch,
                    state,
                )
                .await
            {
                staggered_queue.clear();
                return true;
            }
            if Instant::now() >= grace_deadline {
                staggered_queue.clear();
                return true;
            }
            if let Some(backup_frame) = frames.get(1)
                && encode_downlink_wire(session_id, dst_id_opt, src_addr, backup_frame, tx_scratch)
                    .is_ok()
            {
                let _ = staggered_queue.enqueue(
                    now_ms,
                    stagger_ms,
                    active_transit_peer,
                    src_addr,
                    tx_scratch.clone(),
                );
            }
            false
        }
        _ => {
            for frame in frames {
                if !send_downlink_frame(
                    relay_sock,
                    active_transit_peer,
                    session_id,
                    dst_id_opt,
                    src_addr,
                    frame,
                    grace_deadline,
                    tx_scratch,
                    state,
                )
                .await
                {
                    staggered_queue.clear();
                    return true;
                }
            }
            false
        }
    }
}

/// Drain due staggered duplicate packets while strictly enforcing `grace_deadline` before and
/// across every awaited `send_to` AND rechecking endpoint authorization (P1-3 & P1-4).
/// Returns `true` if `grace_deadline` expired (clearing any remaining queued packets immediately).
#[allow(clippy::too_many_arguments)]
async fn drain_due_staggered_packets(
    now_ms: u64,
    grace_deadline: Instant,
    allow_eif: bool,
    id_by_dest: &HashMap<SocketAddr, u16>,
    contacted_peers: &BoundedPeerSet,
    staggered_queue: &mut RelayStaggeredQueue,
    relay_sock: &UdpSocket,
    state: &SharedRelayState,
) -> bool {
    if Instant::now() >= grace_deadline {
        staggered_queue.clear();
        return true;
    }
    let mut ready: Vec<(SocketAddr, SocketAddr, Vec<u8>)> = Vec::new();
    let _ = staggered_queue.drain_due(now_ms, |target, remote_endpoint, wire| {
        ready.push((target, remote_endpoint, wire));
    });
    if ready.is_empty() {
        return false;
    }

    for (target, remote_endpoint, wire) in ready {
        // P1-4 defensive recheck: drop any staggered duplicate for an unauthorized endpoint.
        if !is_downlink_endpoint_authorized(
            &remote_endpoint,
            allow_eif,
            id_by_dest,
            contacted_peers,
        ) {
            continue;
        }
        if !send_wire_before_deadline(relay_sock, target, &wire, grace_deadline, Some(state)).await
        {
            staggered_queue.clear();
            return true;
        }
    }
    false
}

fn encode_downlink_wire(
    session_id: u64,
    dst_id_opt: Option<u16>,
    src_addr: SocketAddr,
    mhg1: &[u8],
    tx_scratch: &mut Vec<u8>,
) -> Result<()> {
    if let Some(dst_id) = dst_id_opt {
        encode_game_udp_into(session_id, dst_id, mhg1, tx_scratch)
    } else {
        // Preserve exact remote SocketAddr back to client for unregistered / unsolicited senders!
        encode_game_udp_inline_into(session_id, src_addr, mhg1, tx_scratch)
    }
}

/// Send pre-encoded wire bytes over `relay_sock` while strictly enforcing `grace_deadline`
/// before and across the awaited `send_to` (P1-3).
///
/// Returns `true` if `grace_deadline` has NOT expired, or `false` if `grace_deadline` elapsed
/// before or during transmission.
async fn send_wire_before_deadline(
    relay_sock: &UdpSocket,
    transit_peer: SocketAddr,
    wire: &[u8],
    grace_deadline: Instant,
    count_downlink: Option<&SharedRelayState>,
) -> bool {
    if Instant::now() >= grace_deadline {
        return false;
    }
    if wire.len() > GAME_OVERLAY_MAX_UDP_WIRE_BYTES
        && let Some(state) = count_downlink
        && wire.len() >= 8
    {
        let sid = u64::from_be_bytes(wire[0..8].try_into().unwrap());
        if state.session_allows_fragment(sid)
            && let Some(frags) = encode_game_udp_fragments(
                wire,
                GAME_OVERLAY_MAX_UDP_WIRE_BYTES,
                state.next_frag_id.fetch_add(1, Ordering::Relaxed) as u16,
            )
        {
            let grace_sleep =
                tokio::time::sleep_until(tokio::time::Instant::from_std(grace_deadline));
            tokio::pin!(grace_sleep);
            let mut all_ok = true;
            for frag in frags {
                if Instant::now() >= grace_deadline {
                    return false;
                }
                let ok = tokio::select! {
                    biased;
                    _ = &mut grace_sleep => return false,
                    res = relay_sock.send_to(&frag, transit_peer) => res.is_ok(),
                };
                if !ok {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                state.total_downlink_packets.fetch_add(1, Ordering::Relaxed);
            }
            return Instant::now() < grace_deadline;
        }
    }
    let grace_sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(grace_deadline));
    tokio::pin!(grace_sleep);
    tokio::select! {
        biased;
        _ = &mut grace_sleep => false,
        res = relay_sock.send_to(wire, transit_peer) => {
            if res.is_ok()
                && let Some(state) = count_downlink
            {
                state.total_downlink_packets.fetch_add(1, Ordering::Relaxed);
            }
            Instant::now() < grace_deadline
        }
    }
}

/// Encode and transmit one downlink `MHG1` frame while strictly enforcing `grace_deadline`
/// before and across the awaited `send_to` (P1-3).
///
/// Returns `true` if `grace_deadline` has NOT expired, or `false` on grace expiry.
#[allow(clippy::too_many_arguments)]
async fn send_downlink_frame(
    relay_sock: &UdpSocket,
    transit_peer: SocketAddr,
    session_id: u64,
    dst_id_opt: Option<u16>,
    src_addr: SocketAddr,
    mhg1: &[u8],
    grace_deadline: Instant,
    tx_scratch: &mut Vec<u8>,
    state: &SharedRelayState,
) -> bool {
    if Instant::now() >= grace_deadline {
        return false;
    }
    if encode_downlink_wire(session_id, dst_id_opt, src_addr, mhg1, tx_scratch).is_err() {
        return true;
    }
    send_wire_before_deadline(
        relay_sock,
        transit_peer,
        tx_scratch,
        grace_deadline,
        Some(state),
    )
    .await
}

// ────────────────────────────────────────────────────────────────────────────
// Live Loopback Integration & Performance Benchmarks (Codex Section 10 Gates!)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use crate::flow_proto::{UserVpnGrant, now_unix_ms};
    use crate::game_fec::GameFecHeader;
    use crate::game_session::AdaptiveWindowSample;
    use crate::ingress::IngressNodeRole;
    use crate::types::NoopSocketBinder;

    fn test_auth_and_router(token: &[u8; 32]) -> (Arc<NodeAuthTable>, Arc<IngressRouter>) {
        let auth = NodeAuthTable::new();
        let mut exits = HashSet::new();
        exits.insert("exit-jp-01".to_string());
        auth.upsert_with_raw_token(
            token,
            UserVpnGrant {
                user_id: "gamer-01".to_string(),
                credential_rev: 3,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 120_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );
        let binder = Arc::new(NoopSocketBinder);
        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-jp-01".to_string(),
            },
            binder,
            vec![],
            true, // loopback enabled strictly inside unit tests
        );
        (auth, router)
    }

    async fn open_test_session(
        client_sock: &UdpSocket,
        relay_addr: SocketAddr,
        token: [u8; 32],
        mapping_id: u64,
        initial_dst: Option<SocketAddr>,
        features: u16,
    ) -> GameAcceptV1 {
        let req = GameControlMsg::OpenGame(OpenGameV1 {
            version: 1,
            credential_revision: 3,
            user_token: token,
            device_id: "ps5-livingroom".to_string(),
            requested_exit: "exit-jp-01".to_string(),
            mapping_id,
            addr_family_v6: false,
            initial_destination: initial_dst,
            requested_features: features,
            requested_max_payload: 1312,
        });
        client_sock
            .send_to(&req.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut buf))
            .await
            .expect("open game timeout")
            .unwrap();
        match GameControlMsg::decode(&buf[..n]).unwrap() {
            GameControlMsg::GameAccept(acc) => acc,
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn gate1_loopback_relay_added_latency_p99_under_1ms_over_250_packets() {
        let token = [0xAAu8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        // Loopback echo "game server".
        let game_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let game_addr = game_server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            while let Ok((n, src)) = game_server.recv_from(&mut b).await {
                let _ = game_server.send_to(&b[..n], src).await;
            }
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let accept = open_test_session(
            &client,
            relay_addr,
            token,
            1001,
            Some(game_addr),
            GAME_FEAT_XOR_FEC,
        )
        .await;
        assert!(accept.is_ok());
        assert_eq!(accept.destination_id, 1);

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut dec = GameFecDecoder::new();
        let mut wire_tx = Vec::with_capacity(256);
        let mut recv_buf = [0u8; 2048];

        // Warmup 20 packets to eliminate cold-start scheduling jitter.
        for i in 0..20u32 {
            let payload = [i as u8; 64];
            enc.encode_into(&payload, |mhg1| {
                encode_game_udp_into(accept.session_id, 1, mhg1, &mut wire_tx).unwrap();
            })
            .unwrap();
            client.send_to(&wire_tx, relay_addr).await.unwrap();
            let (n, _) = client.recv_from(&mut recv_buf).await.unwrap();
            if let GameUdpFrameBody::Registered { mhg1, .. } =
                decode_game_udp_frame(&recv_buf[..n]).unwrap().body
            {
                let _ = dec.decode_packet(mhg1).unwrap();
            }
        }

        // Measure direct loopback baseline RTT first (250 packets) to compute exact added relay overhead.
        let direct_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sample_count = 250usize;
        let mut direct_us: Vec<u64> = Vec::with_capacity(sample_count);
        for i in 0..sample_count {
            let mut payload = [0u8; 64];
            payload[0..4].copy_from_slice(&(i as u32).to_be_bytes());
            let t0 = Instant::now();
            direct_client.send_to(&payload, game_addr).await.unwrap();
            let (n, _) = direct_client.recv_from(&mut recv_buf).await.unwrap();
            let elapsed_us = t0.elapsed().as_micros() as u64;
            assert_eq!(&recv_buf[..n], &payload);
            direct_us.push(elapsed_us);
        }
        direct_us.sort_unstable();
        let direct_p50_us = direct_us[sample_count / 2];

        // Measure 250 roundtrips across the live GameRelayServer.
        let mut rtt_us: Vec<u64> = Vec::with_capacity(sample_count);
        for i in 0..sample_count {
            let mut payload = [0u8; 64];
            payload[0..4].copy_from_slice(&(i as u32).to_be_bytes());
            enc.encode_into(&payload, |mhg1| {
                encode_game_udp_into(accept.session_id, 1, mhg1, &mut wire_tx).unwrap();
            })
            .unwrap();

            let t0 = Instant::now();
            client.send_to(&wire_tx, relay_addr).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut recv_buf))
                .await
                .unwrap()
                .unwrap();
            let elapsed_us = t0.elapsed().as_micros() as u64;

            let frame = decode_game_udp_frame(&recv_buf[..n]).unwrap();
            match frame.body {
                GameUdpFrameBody::Registered { mhg1, .. } => {
                    let out = dec.decode_packet(mhg1).unwrap();
                    assert_eq!(out.len(), 1);
                    assert_eq!(out[0].payload, payload);
                }
                other => panic!("expected Registered frame, got {other:?}"),
            }
            rtt_us.push(elapsed_us);
        }

        rtt_us.sort_unstable();
        let p50_us = rtt_us[sample_count / 2];
        let p95_us = rtt_us[(sample_count * 95) / 100];
        let p99_us = rtt_us[(sample_count * 99) / 100];
        let added_p50_us = p50_us.saturating_sub(direct_p50_us);
        let added_p99_us = p99_us.saturating_sub(direct_p50_us);
        // Report real benchmark numbers cleanly in test output (`--nocapture`).
        eprintln!(
            "[BENCH gate1] GameRelayServer 250-pkt loopback: direct_p50={}us, relay_p50={}us, relay_p95={}us, relay_p99={}us, added_p50={}us ({:.3}ms), added_p99={}us ({:.3}ms)",
            direct_p50_us,
            p50_us,
            p95_us,
            p99_us,
            added_p50_us,
            added_p50_us as f64 / 1000.0,
            added_p99_us,
            added_p99_us as f64 / 1000.0,
        );
        assert!(
            added_p99_us < 1_000,
            "loopback relay added p99 processing latency {added_p99_us}us exceeded 1000us (1 ms) SOTA gate!"
        );

        server_task.abort();
        relay.stop().await;
    }

    #[tokio::test]
    async fn gate6_and_gate7_rfc4787_eim_and_hitless_entry_failover_preserve_exact_exit_ip_port() {
        let token = [0xBBu8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        // Two distinct remote loopback destinations (Game Server A & Game Server B / STUN).
        let remote_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = remote_a.local_addr().unwrap();
        let addr_b = remote_b.local_addr().unwrap();

        // Entry A transit socket opens session for mapping_id = 7777.
        let entry_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc_a = open_test_session(
            &entry_a,
            relay_addr,
            token,
            7777,
            Some(addr_a),
            GAME_FEAT_XOR_FEC | GAME_FEAT_EIF_INBOUND,
        )
        .await;
        assert!(acc_a.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();

        // 1. Send packet via Entry A to Remote Destination A (registered dst_id = 1).
        enc.encode_into(b"hello-server-A", |m| {
            encode_game_udp_into(acc_a.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        entry_a.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 256];
        let (n_a, seen_by_a) =
            tokio::time::timeout(Duration::from_secs(1), remote_a.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rb[..n_a], b"hello-server-A");

        // 2. Gate #7 (RFC 4787 Endpoint-Independent Mapping):
        //    Send packet from the SAME mapping to a SECOND distinct remote destination B
        //    using dst_id=0 InlineAddr (zero control-RTT stall!) -> MUST observe EXACT SAME Exit IP:port!
        enc.encode_into(b"hello-server-B", |m| {
            encode_game_udp_inline_into(acc_a.session_id, addr_b, m, &mut wire).unwrap();
        })
        .unwrap();
        entry_a.send_to(&wire, relay_addr).await.unwrap();
        let (n_b, seen_by_b) =
            tokio::time::timeout(Duration::from_secs(1), remote_b.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rb[..n_b], b"hello-server-B");
        assert_eq!(
            seen_by_a, seen_by_b,
            "RFC 4787 EIM violated: Remote A saw {seen_by_a} while Remote B saw {seen_by_b}"
        );

        // 3. Gate #6 (Hitless Entry Failover):
        //    Entry A disappears! New transit socket Entry B migrates the SAME mapping (7777)
        //    -> Remote A MUST observe the EXACT SAME Exit public IP:port AND downlink replies
        //    MUST now arrive cleanly at Entry B!
        let entry_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc_b = open_test_session(
            &entry_b,
            relay_addr,
            token,
            7777,
            Some(addr_a),
            GAME_FEAT_XOR_FEC | GAME_FEAT_EIF_INBOUND,
        )
        .await;
        assert!(acc_b.is_ok());
        assert_eq!(
            acc_b.session_id, acc_a.session_id,
            "Entry failover must preserve logical session_id and dedup state"
        );
        assert_eq!(acc_b.public_bind_port, acc_a.public_bind_port);

        enc.encode_into(b"after-entry-failover", |m| {
            encode_game_udp_into(acc_b.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        entry_b.send_to(&wire, relay_addr).await.unwrap();
        let (n_a2, seen_after_failover) =
            tokio::time::timeout(Duration::from_secs(1), remote_a.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rb[..n_a2], b"after-entry-failover");
        assert_eq!(
            seen_after_failover, seen_by_a,
            "Entry failover changed Exit public IP:port ({seen_by_a} -> {seen_after_failover})!"
        );

        // Return packet from Remote A MUST arrive at Entry B!
        remote_a
            .send_to(b"reply-to-entry-b", seen_after_failover)
            .await
            .unwrap();
        let (dn, _) = tokio::time::timeout(Duration::from_secs(1), entry_b.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        let mut client_dec = GameFecDecoder::new();
        match decode_game_udp_frame(&rb[..dn]).unwrap().body {
            GameUdpFrameBody::Registered { mhg1, .. } => {
                let d = client_dec.decode_packet(mhg1).unwrap();
                assert_eq!(d[0].payload, b"reply-to-entry-b");
            }
            other => panic!("unexpected downlink frame: {other:?}"),
        }

        // Unsolicited inbound from a 3rd uncontacted remote peer (EIF opt-in enabled!) MUST
        // preserve its exact remote SocketAddr via dst_id=0 InlineAddr (decoded per-endpoint)!
        let remote_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_c = remote_c.local_addr().unwrap();
        remote_c
            .send_to(b"unsolicited-p2p-peer", seen_after_failover)
            .await
            .unwrap();
        let (dn_c, _) = tokio::time::timeout(Duration::from_secs(1), entry_b.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        let mut client_dec_c = GameFecDecoder::new();
        match decode_game_udp_frame(&rb[..dn_c]).unwrap().body {
            GameUdpFrameBody::InlineAddr { addr, mhg1 } => {
                assert_eq!(addr, addr_c, "exact remote SocketAddr must be preserved");
                let d = client_dec_c.decode_packet(mhg1).unwrap();
                assert_eq!(d[0].payload, b"unsolicited-p2p-peer");
            }
            other => panic!("expected InlineAddr for unsolicited EIF packet, got {other:?}"),
        }

        relay.stop().await;
    }

    #[tokio::test]
    async fn gate8_revocation_halts_forwarding_immediately_and_releases_session() {
        let token = [0xCCu8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay =
            GameRelayServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&auth), router)
                .await
                .unwrap();
        let relay_addr = relay.local_addr();

        let game_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let game_addr = game_server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(&client, relay_addr, token, 9001, Some(game_addr), 0).await;
        assert!(acc.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"before-revoke", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();

        let mut rb = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), game_server.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rb[..n], b"before-revoke");

        // Trigger immediate user revocation via NodeAuthTable -> FlowRevokeWatch!
        auth.revoke_user("gamer-01");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            relay.stats().active_sessions,
            0,
            "revoked session must be terminated and removed immediately"
        );

        // Subsequent packets MUST NOT reach the game server!
        enc.encode_into(b"after-revoke-must-drop", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(80), game_server.recv_from(&mut rb))
                .await
                .is_err(),
            "revoked session MUST NOT forward any packets after revocation"
        );

        // Re-opening after revocation MUST be rejected with Unauthorized!
        let denied = open_test_session(&client, relay_addr, token, 9002, Some(game_addr), 0).await;
        assert_eq!(denied.status, GAME_STATUS_UNAUTHORIZED);

        relay.stop().await;
    }

    #[tokio::test]
    async fn gate3_downlink_xor_10ms_tail_flush_recovers_erasure_and_suppresses_singleton() {
        let token = [0xDDu8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            initial_downlink_fec_mode: GameFecMode::xor_parity(4).unwrap(),
            downlink_tail_flush_deadline: Duration::from_millis(10),
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let game_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let game_addr = game_server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(
            &client,
            relay_addr,
            token,
            5555,
            Some(game_addr),
            GAME_FEAT_XOR_FEC,
        )
        .await;
        assert!(acc.is_ok());

        // Send 1 uplink packet so game_server learns Exit's public SocketAddr.
        let mut c_enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        c_enc
            .encode_into(b"ping", |m| {
                encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
            })
            .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 1024];
        let (_, exit_pub_addr) = game_server.recv_from(&mut rb).await.unwrap();

        // Part A: Send ONLY 1 downlink packet and wait 30 ms -> normal XOR tail timer MUST
        // suppress singleton parity (client receives ONLY 1 data packet, NO parity!).
        game_server
            .send_to(b"lone-60hz-pkt", exit_pub_addr)
            .await
            .unwrap();
        let (n1, _) = tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        let mut c_dec = GameFecDecoder::new();
        if let GameUdpFrameBody::Registered { mhg1, .. } =
            decode_game_udp_frame(&rb[..n1]).unwrap().body
        {
            let d = c_dec.decode_packet(mhg1).unwrap();
            assert_eq!(d.len(), 1);
            assert_eq!(d[0].payload, b"lone-60hz-pkt");
        } else {
            panic!("expected Registered downlink frame");
        }
        // Confirm NO singleton parity arrives within 35 ms!
        assert!(
            tokio::time::timeout(Duration::from_millis(35), client.recv_from(&mut rb))
                .await
                .is_err(),
            "normal XOR 10 ms tail timer MUST suppress wasteful singleton parity!"
        );

        // Part B: Send 2 downlink packets (partial group of k=4) -> 10 ms tail timer MUST emit
        // partial parity allowing 100% recovery when packet #2 is simulated lost!
        let t_start = Instant::now();
        game_server
            .send_to(b"down-partial-0", exit_pub_addr)
            .await
            .unwrap();
        game_server
            .send_to(b"down-partial-1-lost", exit_pub_addr)
            .await
            .unwrap();

        let mut received_frames = Vec::new();
        for _ in 0..3 {
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rb))
                    .await
                    .unwrap()
                    .unwrap();
            received_frames.push(rb[..n].to_vec());
        }
        let elapsed_ms = t_start.elapsed().as_millis();
        assert_eq!(received_frames.len(), 3, "expected 2 data + 1 flushed tail parity");
        assert!(
            elapsed_ms < 80,
            "tail parity arrived too late ({elapsed_ms}ms)"
        );

        // Feed data[0] and tail parity (dropping data[1]!) -> MUST recover "down-partial-1-lost"!
        let mut recovered_payloads = Vec::new();
        for idx in [0usize, 2usize] {
            if let GameUdpFrameBody::Registered { mhg1, .. } =
                decode_game_udp_frame(&received_frames[idx]).unwrap().body
            {
                for pkt in c_dec.decode_packet(mhg1).unwrap() {
                    recovered_payloads.push((pkt.payload, pkt.recovered_by_fec));
                }
            }
        }
        assert_eq!(recovered_payloads.len(), 2);
        assert_eq!(recovered_payloads[0], (b"down-partial-0".to_vec(), false));
        assert_eq!(
            recovered_payloads[1],
            (b"down-partial-1-lost".to_vec(), true)
        );

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_2_global_fec_budget_atomic_ceiling_enforced_across_sessions() {
        // 1. Direct atomic GlobalFecBudget CAS ceiling invariant.
        let budget = GlobalFecBudget::new(200);
        assert!(budget.try_reserve(120));
        assert_eq!(budget.used(), 120);
        assert!(!budget.try_reserve(100), "120 + 100 > 200 must fail");
        assert_eq!(budget.used(), 120);
        assert!(budget.try_reserve(80));
        assert_eq!(budget.used(), 200);
        budget.release(50);
        assert_eq!(budget.used(), 150);
        budget.release(999);
        assert_eq!(budget.used(), 0);

        // 2. End-to-end relay global ceiling across 2 concurrent live sessions.
        let token = [0x21u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            max_global_fec_bytes: 200,
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();

        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a1 = open_test_session(&c1, relay_addr, token, 2001, Some(srv_addr), GAME_FEAT_XOR_FEC)
            .await;
        let a2 = open_test_session(&c2, relay_addr, token, 2002, Some(srv_addr), GAME_FEAT_XOR_FEC)
            .await;
        assert!(a1.is_ok() && a2.is_ok());

        // Each session sends an incomplete 150-byte XOR packet -> 150 + 150 = 300 > 200 ceiling!
        // Both systematic data packets MUST still arrive at `srv`, while global_fec_bytes <= 200!
        let mut e1 = GameFecEncoder::new(GameFecMode::xor_parity(4).unwrap()).unwrap();
        let mut e2 = GameFecEncoder::new(GameFecMode::xor_parity(4).unwrap()).unwrap();
        let mut wire = Vec::new();
        let p1 = vec![0xA1u8; 150];
        let p2 = vec![0xB2u8; 150];

        e1.encode_into(&p1, |m| {
            encode_game_udp_into(a1.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        c1.send_to(&wire, relay_addr).await.unwrap();

        e2.encode_into(&p2, |m| {
            encode_game_udp_into(a2.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        c2.send_to(&wire, relay_addr).await.unwrap();

        let mut rb = [0u8; 512];
        let mut received = Vec::new();
        for _ in 0..2 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), srv.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
            received.push(rb[..n].to_vec());
        }
        assert!(received.contains(&p1));
        assert!(received.contains(&p2));
        assert!(
            relay.stats().global_fec_bytes <= 200,
            "global FEC ceiling exceeded: {} > 200",
            relay.stats().global_fec_bytes
        );

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_3_per_endpoint_fec_eliminates_cross_endpoint_recovery_corruption() {
        let token = [0x31u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            initial_downlink_fec_mode: GameFecMode::xor_parity(2).unwrap(),
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let remote_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = remote_a.local_addr().unwrap();
        let addr_b = remote_b.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(&client, relay_addr, token, 3001, Some(addr_a), GAME_FEAT_XOR_FEC)
            .await;
        assert!(acc.is_ok());

        // Uplink per-endpoint XOR groups: interleave Remote A (registered dst_id=1) & Remote B (inline)!
        let mut enc_a = GameFecEncoder::new(GameFecMode::xor_parity(2).unwrap()).unwrap();
        let mut enc_b = GameFecEncoder::new(GameFecMode::xor_parity(2).unwrap()).unwrap();
        let mut wire = Vec::new();

        let a_p0 = enc_a.encode_packet(b"UPLINK-A-0").unwrap();
        let a_p1_and_par = enc_a.encode_packet(b"UPLINK-A-1-RECOVERED").unwrap();
        let b_p0 = enc_b.encode_packet(b"UPLINK-B-0-RECOVERED").unwrap();
        let b_p1_and_par = enc_b.encode_packet(b"UPLINK-B-1").unwrap();

        // Interleave: send A[0], B[1], A[parity] (dropping A[1]), B[parity] (dropping B[0]).
        encode_game_udp_into(acc.session_id, 1, &a_p0[0], &mut wire).unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        encode_game_udp_inline_into(acc.session_id, addr_b, &b_p1_and_par[0], &mut wire).unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        encode_game_udp_into(acc.session_id, 1, &a_p1_and_par[1], &mut wire).unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        encode_game_udp_inline_into(acc.session_id, addr_b, &b_p1_and_par[1], &mut wire).unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let _ = b_p0;

        let mut rb = [0u8; 512];
        let mut got_a = Vec::new();
        let mut exit_pub_addr = None;
        for _ in 0..2 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(1), remote_a.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
            exit_pub_addr = Some(src);
            got_a.push(rb[..n].to_vec());
        }
        let mut got_b = Vec::new();
        for _ in 0..2 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), remote_b.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
            got_b.push(rb[..n].to_vec());
        }
        assert_eq!(got_a, vec![b"UPLINK-A-0".to_vec(), b"UPLINK-A-1-RECOVERED".to_vec()]);
        assert_eq!(got_b, vec![b"UPLINK-B-1".to_vec(), b"UPLINK-B-0-RECOVERED".to_vec()]);

        // Downlink per-endpoint XOR groups: interleave Remote A & Remote B downlink packets!
        let exit_addr = exit_pub_addr.unwrap();
        remote_a.send_to(b"DOWN-A-0", exit_addr).await.unwrap();
        remote_b.send_to(b"DOWN-B-0", exit_addr).await.unwrap();
        remote_a.send_to(b"DOWN-A-1-LOST", exit_addr).await.unwrap();
        remote_b.send_to(b"DOWN-B-1-LOST", exit_addr).await.unwrap();

        // Expect 3 frames for A (Registered dst_id=1) + 3 frames for B (InlineAddr addr_b) = 6 frames!
        let mut frames_a = Vec::new();
        let mut frames_b = Vec::new();
        for _ in 0..6 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
            match decode_game_udp_frame(&rb[..n]).unwrap().body {
                GameUdpFrameBody::Registered { dst_id: 1, mhg1 } => frames_a.push(mhg1.to_vec()),
                GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == addr_b => {
                    frames_b.push(mhg1.to_vec())
                }
                other => panic!("unexpected downlink frame tagging: {other:?}"),
            }
        }
        assert_eq!(frames_a.len(), 3);
        assert_eq!(frames_b.len(), 3);

        // Drop packet 1 for A and packet 1 for B -> recover each independently with ZERO mixing!
        let mut dec_a = GameFecDecoder::new();
        let mut dec_b = GameFecDecoder::new();
        let mut out_a = dec_a.decode_packet(&frames_a[0]).unwrap();
        out_a.extend(dec_a.decode_packet(&frames_a[2]).unwrap());
        let mut out_b = dec_b.decode_packet(&frames_b[0]).unwrap();
        out_b.extend(dec_b.decode_packet(&frames_b[2]).unwrap());

        assert_eq!(out_a[0].payload, b"DOWN-A-0");
        assert_eq!(out_a[1].payload, b"DOWN-A-1-LOST");
        assert!(out_a[1].recovered_by_fec);
        assert_eq!(out_b[0].payload, b"DOWN-B-0");
        assert_eq!(out_b[1].payload, b"DOWN-B-1-LOST");
        assert!(out_b[1].recovered_by_fec);

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_5_overdue_group_flushed_before_late_packet_even_under_traffic() {
        let token = [0x51u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            initial_downlink_fec_mode: GameFecMode::xor_parity(4).unwrap(),
            downlink_tail_flush_deadline: Duration::from_millis(12),
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(&client, relay_addr, token, 5001, Some(srv_addr), GAME_FEAT_XOR_FEC)
            .await;
        assert!(acc.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"init", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 512];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Send 2 packets (half of k=4 group), wait 22ms (> 12ms deadline), then send packet 3 + 4.
        srv.send_to(b"g0-p0", exit_addr).await.unwrap();
        srv.send_to(b"g0-p1", exit_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(22)).await;
        srv.send_to(b"g1-p0", exit_addr).await.unwrap();
        srv.send_to(b"g1-p1", exit_addr).await.unwrap();

        let mut headers = Vec::new();
        for _ in 0..5 {
            let (n, _) = tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
            if let GameUdpFrameBody::Registered { mhg1, .. } =
                decode_game_udp_frame(&rb[..n]).unwrap().body
            {
                headers.push(GameFecHeader::decode(mhg1).unwrap().0);
            }
        }
        // Group 0 MUST have flushed with parity `k == 2, idx == 2` BEFORE g1-p0 (seq 2, group_id 1)!
        let parity_pos = headers
            .iter()
            .position(|h| h.mode == 3 && h.group_id == 0 && h.k == 2)
            .expect("overdue group 0 must flush with k=2 parity");
        let g1_p0_pos = headers
            .iter()
            .position(|h| h.mode == 2 && h.seq == 2)
            .expect("late packet seq 2 received");
        assert!(
            parity_pos < g1_p0_pos,
            "overdue group 0 parity must be flushed BEFORE late packet seq 2"
        );
        assert_eq!(
            headers[g1_p0_pos].group_id, 1,
            "late packet seq 2 must start new group 1, never join overdue group 0"
        );

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_6_downlink_adaptive_dual_path_race_and_staggered_burst_end_to_end() {
        let token = [0x61u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let peer_primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let acc = open_test_session(
            &peer_primary,
            relay_addr,
            token,
            6001,
            Some(srv_addr),
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC | GAME_FEAT_DUAL_PATH | GAME_FEAT_STAGGERED_BURST,
        )
        .await;
        assert!(acc.is_ok());

        let mut c_enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        c_enc
            .encode_into(b"hello", |m| {
                encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
            })
            .unwrap();
        peer_primary.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 1024];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // A. StaggeredBurst { stagger_ms: 20 }: primary copy arrives immediately, backup after >= 12 ms!
        let set_stagger = GameControlMsg::SetDownlinkFec {
            session_id: acc.session_id,
            policy: GameFecPolicy::StaggeredBurst { stagger_ms: 20 },
        };
        peer_primary
            .send_to(&set_stagger.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;

        let t0 = Instant::now();
        srv.send_to(b"stagger-test", exit_addr).await.unwrap();
        let (n0, _) = tokio::time::timeout(Duration::from_millis(100), peer_primary.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        let t_first = t0.elapsed();
        let (n1, _) = tokio::time::timeout(Duration::from_millis(100), peer_primary.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        let t_second = t0.elapsed();
        assert!(t_second.saturating_sub(t_first) >= Duration::from_millis(12));
        let _ = (n0, n1);

        // B. DualPathRace with registered backup peer: idx=0 -> peer_primary, idx=1 -> peer_backup!
        let reg_bp = GameControlMsg::RegisterBackupPeer {
            session_id: acc.session_id,
            backup_peer: None, // registers peer_backup's own address!
        };
        peer_backup
            .send_to(&reg_bp.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        let set_dual = GameControlMsg::SetDownlinkFec {
            session_id: acc.session_id,
            policy: GameFecPolicy::DualPathRace,
        };
        peer_primary
            .send_to(&set_dual.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;

        srv.send_to(b"dual-race-pkt", exit_addr).await.unwrap();
        let (np, _) = tokio::time::timeout(Duration::from_millis(200), peer_primary.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        let h_primary = match decode_game_udp_frame(&rb[..np]).unwrap().body {
            GameUdpFrameBody::Registered { mhg1, .. } => GameFecHeader::decode(mhg1).unwrap().0,
            other => panic!("unexpected primary frame: {other:?}"),
        };
        let (nb, _) = tokio::time::timeout(Duration::from_millis(200), peer_backup.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        let h_backup = match decode_game_udp_frame(&rb[..nb]).unwrap().body {
            GameUdpFrameBody::Registered { mhg1, .. } => GameFecHeader::decode(mhg1).unwrap().0,
            other => panic!("unexpected backup frame: {other:?}"),
        };
        assert_eq!(h_primary.idx, 0);
        assert_eq!(h_backup.idx, 1);
        assert_eq!(h_primary.seq, h_backup.seq);

        // C. Adaptive downlink: feed 3 windows of 2.0% loss @ 600 pps -> escalates to RsParity(4, 2)!
        let set_adapt = GameControlMsg::SetDownlinkFec {
            session_id: acc.session_id,
            policy: GameFecPolicy::Adaptive,
        };
        peer_primary
            .send_to(&set_adapt.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        let tele = GameControlMsg::DownlinkTelemetry {
            session_id: acc.session_id,
            telemetry: DownlinkTelemetryV1::from_sample(AdaptiveWindowSample {
                loss_pct: 2.0,
                burst_loss_detected: false,
                pps: 600.0,
                rtt_inflation_ms: 1.0,
                has_independent_second_path: false,
            }),
        };
        let tele_wire = tele.encode().unwrap();
        for _ in 0..3 {
            peer_primary.send_to(&tele_wire, relay_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Send 4 downlink packets -> relay emits 4 RsData + 2 RsParity = 6 frames!
        for i in 0..4u8 {
            srv.send_to(&[0xC0 + i; 48], exit_addr).await.unwrap();
        }
        let mut rs_frames = Vec::new();
        for _ in 0..6 {
            let (n, _) = tokio::time::timeout(Duration::from_millis(200), peer_primary.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
            if let GameUdpFrameBody::Registered { mhg1, .. } =
                decode_game_udp_frame(&rb[..n]).unwrap().body
            {
                rs_frames.push(mhg1.to_vec());
            }
        }
        assert_eq!(rs_frames.len(), 6, "Adaptive tier 2 must emit RS(4,2) = 6 frames");
        // Drop 2 consecutive downlink packets (index 1 & 2) and recover BOTH from RS parities!
        let mut dec = GameFecDecoder::new();
        let mut delivered = Vec::new();
        for idx in [0usize, 3, 4, 5] {
            delivered.extend(dec.decode_packet(&rs_frames[idx]).unwrap());
        }
        assert_eq!(delivered.len(), 4);
        assert!(delivered.iter().any(|p| p.payload == vec![0xC1; 48] && p.recovered_by_fec));
        assert!(delivered.iter().any(|p| p.payload == vec![0xC2; 48] && p.recovered_by_fec));

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_7_and_p1_8_migration_failure_never_duplicates_and_never_stalls_other_sessions() {
        let token = [0x71u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        let srv_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = srv_a.local_addr().unwrap();
        let addr_b = srv_b.local_addr().unwrap();

        let client_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc_a = open_test_session(&client_a, relay_addr, token, 7001, Some(addr_a), 0).await;
        let acc_b = open_test_session(&client_b, relay_addr, token, 7002, Some(addr_b), 0).await;
        assert!(acc_a.is_ok() && acc_b.is_ok());
        assert_eq!(relay.stats().active_sessions, 2);

        // Simulate a stalled/unresponsive Session A owner by swapping its lookup sender with a
        // parked channel whose receiver never replies (triggering a 500 ms migration timeout!)
        // while keeping `_keep_old_tx` alive so Session A's owner & mapping remain live!
        let (parked_tx, _parked_rx) = mpsc::channel(1);
        let _keep_old_tx = {
            let mut map = relay.state.by_session_id.write();
            let entry = map.get_mut(&acc_a.session_id).unwrap();
            std::mem::replace(&mut entry.tx, parked_tx)
        };

        // Launch a migration for Session A from a new Entry socket (this WILL time out at 500 ms!).
        let migrator = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mig_req = GameControlMsg::OpenGame(OpenGameV1 {
            version: 1,
            credential_revision: 3,
            user_token: token,
            device_id: "ps5-livingroom".to_string(),
            requested_exit: "exit-jp-01".to_string(),
            mapping_id: 7001,
            addr_family_v6: false,
            initial_destination: Some(addr_a),
            requested_features: 0,
            requested_max_payload: 1312,
        });
        migrator
            .send_to(&mig_req.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        // Give the relay loop 10 ms to receive `mig_req` and spawn its 500 ms wait task.
        tokio::time::sleep(Duration::from_millis(10)).await;

        // P1 #8: While Session A's migration is blocked waiting 500 ms, Session B MUST continue
        // forwarding UDP datagrams with ZERO 500 ms stall!
        let mut enc_b = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc_b
            .encode_into(b"session-b-no-stall", |m| {
                encode_game_udp_into(acc_b.session_id, 1, m, &mut wire).unwrap();
            })
            .unwrap();
        let t_b = Instant::now();
        client_b.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 512];
        let (nb, _) = tokio::time::timeout(Duration::from_millis(250), srv_b.recv_from(&mut rb))
            .await
            .expect("Session B stalled by Session A migration!")
            .unwrap();
        assert_eq!(&rb[..nb], b"session-b-no-stall");
        assert!(
            t_b.elapsed() < Duration::from_millis(350),
            "Session B took {:?} (stalled by 500 ms migration!)",
            t_b.elapsed()
        );

        // P1 #7: When Session A's migration times out, relay MUST return GAME_STATUS_BUSY and
        // MUST NOT allocate a duplicate session/egress socket!
        let (nm, _) = tokio::time::timeout(Duration::from_secs(2), migrator.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        match GameControlMsg::decode(&rb[..nm]).unwrap() {
            GameControlMsg::GameAccept(resp) => {
                assert_eq!(resp.status, GAME_STATUS_BUSY);
            }
            other => panic!("expected GameAccept(BUSY), got {other:?}"),
        }
        assert_eq!(
            relay.stats().active_sessions,
            2,
            "failed migration MUST NOT allocate a duplicate session"
        );

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_9_delayed_duplicate_from_old_entry_never_reverses_migration() {
        let token = [0x91u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let entry_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let entry_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let acc_a = open_test_session(&entry_a, relay_addr, token, 9001, Some(srv_addr), 0).await;
        assert!(acc_a.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let p0 = enc.encode_packet(b"seq-0").unwrap().pop().unwrap();
        let p1 = enc.encode_packet(b"seq-1").unwrap().pop().unwrap();
        let mut wire0 = Vec::new();
        let mut wire1 = Vec::new();
        encode_game_udp_into(acc_a.session_id, 1, &p0, &mut wire0).unwrap();
        encode_game_udp_into(acc_a.session_id, 1, &p1, &mut wire1).unwrap();

        entry_a.send_to(&wire0, relay_addr).await.unwrap();
        entry_a.send_to(&wire1, relay_addr).await.unwrap();
        let mut rb = [0u8; 512];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();
        let _ = srv.recv_from(&mut rb).await.unwrap();

        // Explicitly migrate to Entry B!
        let acc_b = open_test_session(&entry_b, relay_addr, token, 9001, Some(srv_addr), 0).await;
        assert!(acc_b.is_ok());
        assert_eq!(acc_b.session_id, acc_a.session_id);

        // Delayed duplicate seq-0 AND seq-1 arrive from old Entry A!
        entry_a.send_to(&wire0, relay_addr).await.unwrap();
        entry_a.send_to(&wire1, relay_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Server sends downlink reply -> MUST still go to Entry B, NEVER reverted to Entry A!
        srv.send_to(b"reply-must-reach-entry-b", exit_addr)
            .await
            .unwrap();
        let (nb, _) = tokio::time::timeout(Duration::from_millis(200), entry_b.recv_from(&mut rb))
            .await
            .expect("downlink reply reversed away from Entry B!")
            .unwrap();
        if let GameUdpFrameBody::Registered { mhg1, .. } =
            decode_game_udp_frame(&rb[..nb]).unwrap().body
        {
            let mut dec = GameFecDecoder::new();
            let pkts = dec.decode_packet(mhg1).unwrap();
            assert_eq!(pkts[0].payload, b"reply-must-reach-entry-b");
        } else {
            panic!("expected Registered downlink frame at Entry B");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), entry_a.recv_from(&mut rb))
                .await
                .is_err(),
            "old Entry A MUST NOT receive downlink after migration"
        );

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_10_and_p1_11_bounded_contacted_peers_and_no_silent_inline_dst_id() {
        // Direct unit check on BoundedPeerSet hard cap of 64.
        let mut set = BoundedPeerSet::new(64);
        let empty_reg = HashMap::new();
        for port in 10_000..10_200u16 {
            set.touch_or_insert(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                &empty_reg,
            );
            assert!(set.len() <= 64);
        }
        assert_eq!(set.len(), 64);

        let token = [0xA1u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            max_destinations_per_session: 2,
            allow_eif_opt_in: false,
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s3_overcap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s_inline = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(
            &client,
            relay_addr,
            token,
            10001,
            Some(s1.local_addr().unwrap()),
            0,
        )
        .await;
        assert!(acc.is_ok());

        // Register 2nd destination (fills cap=2).
        let mut rb = [0u8; 512];
        let reg2 = GameControlMsg::RegisterDest(RegisterDestV1 {
            session_id: acc.session_id,
            dst_id: 2,
            destination: s2.local_addr().unwrap(),
        });
        client
            .send_to(&reg2.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        let (n, _) = client.recv_from(&mut rb).await.unwrap();
        assert_eq!(
            GameControlMsg::decode(&rb[..n]).unwrap(),
            GameControlMsg::RegisterDestAck {
                session_id: acc.session_id,
                dst_id: 2,
                status: GAME_STATUS_OK,
            }
        );

        // 3rd registration exceeds cap=2 -> MUST fail with RESOURCE_EXHAUSTED AND NOT enter contacted_peers!
        let reg3 = GameControlMsg::RegisterDest(RegisterDestV1 {
            session_id: acc.session_id,
            dst_id: 0,
            destination: s3_overcap.local_addr().unwrap(),
        });
        client
            .send_to(&reg3.encode().unwrap(), relay_addr)
            .await
            .unwrap();
        let (n, _) = client.recv_from(&mut rb).await.unwrap();
        assert_eq!(
            GameControlMsg::decode(&rb[..n]).unwrap(),
            GameControlMsg::RegisterDestAck {
                session_id: acc.session_id,
                dst_id: 0,
                status: GAME_STATUS_RESOURCE_EXHAUSTED,
            }
        );

        // Send 1 packet to s1 so we know exit_addr, then send from s3_overcap -> MUST be dropped!
        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"ping-s1", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let (_, exit_addr) = s1.recv_from(&mut rb).await.unwrap();

        s3_overcap.send_to(b"must-be-filtered", exit_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), client.recv_from(&mut rb))
                .await
                .is_err(),
            "failed RegisterDest address must NOT enter contacted_peers"
        );

        // P1 #11: Open a fresh session and send via InlineAddr to `s_inline` (NOT registered!).
        // Reply from `s_inline` MUST arrive as `InlineAddr` (dst_id == 0), NEVER an unannounced dst_id!
        let client2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc2 = open_test_session(&client2, relay_addr, token, 10002, None, 0).await;
        assert!(acc2.is_ok());
        let inline_addr = s_inline.local_addr().unwrap();
        enc.encode_into(b"hello-inline", |m| {
            encode_game_udp_inline_into(acc2.session_id, inline_addr, m, &mut wire).unwrap();
        })
        .unwrap();
        client2.send_to(&wire, relay_addr).await.unwrap();
        let (_, exit_addr2) = s_inline.recv_from(&mut rb).await.unwrap();

        s_inline.send_to(b"reply-inline", exit_addr2).await.unwrap();
        let (dn, _) = tokio::time::timeout(Duration::from_millis(200), client2.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        match decode_game_udp_frame(&rb[..dn]).unwrap().body {
            GameUdpFrameBody::InlineAddr { addr, mhg1 } => {
                assert_eq!(addr, inline_addr);
                let mut dec = GameFecDecoder::new();
                assert_eq!(dec.decode_packet(mhg1).unwrap()[0].payload, b"reply-inline");
            }
            other => panic!("inline destination reply MUST use InlineAddr (dst_id=0), got {other:?}"),
        }

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_12_close_session_releases_slot_strictly_via_raii_owner_guard() {
        let token = [0xC1u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            max_sessions: 1,
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc1 = open_test_session(&c1, relay_addr, token, 12001, None, 0).await;
        assert!(acc1.is_ok());
        assert_eq!(relay.stats().active_sessions, 1);

        // Concurrent cap = 1 blocks 2nd session.
        let denied = open_test_session(&c2, relay_addr, token, 12002, None, 0).await;
        assert_eq!(denied.status, GAME_STATUS_RESOURCE_EXHAUSTED);

        // Close Session 1 -> owner cancels immediately & drops SessionOwnerGuard releasing slot.
        let close = GameControlMsg::CloseSession {
            session_id: acc1.session_id,
            reason: 0,
        };
        c1.send_to(&close.encode().unwrap(), relay_addr).await.unwrap();
        for _ in 0..40 {
            if relay.stats().active_sessions == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(relay.stats().active_sessions, 0);

        // Now Session 2 cleanly acquires the released slot!
        let acc2 = open_test_session(&c2, relay_addr, token, 12002, None, 0).await;
        assert!(acc2.is_ok());
        assert_eq!(relay.stats().active_sessions, 1);

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_p1_13_abandoned_mapping_stops_downlink_after_grace_and_expires_under_inbound_flood() {
        let token = [0xD1u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            transit_reconnect_grace: Duration::from_millis(60),
            mapping_idle_timeout: Duration::from_millis(160),
            mapping_keepalive_interval: Some(Duration::from_millis(25)),
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(
            &client,
            relay_addr,
            token,
            13001,
            Some(srv_addr),
            GAME_FEAT_KEEPALIVE,
        )
        .await;
        assert!(acc.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"one-uplink", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 512];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Client goes silent! Meanwhile `srv` continuously floods inbound UDP every 15 ms!
        let flood_task = tokio::spawn(async move {
            for _ in 0..25 {
                let _ = srv.send_to(b"inbound-flood-pkt", exit_addr).await;
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        });

        // Wait past transit_reconnect_grace (85 ms), drain buffered packets, then verify NO
        // further stale downlink packets are forwarded after grace!
        tokio::time::sleep(Duration::from_millis(90)).await;
        while tokio::time::timeout(Duration::from_millis(5), client.recv_from(&mut rb))
            .await
            .is_ok()
        {}
        assert!(
            tokio::time::timeout(Duration::from_millis(45), client.recv_from(&mut rb))
                .await
                .is_err(),
            "stale downlink traffic MUST stop once transit_reconnect_grace expires"
        );

        // Wait past mapping_idle_timeout (total > 220 ms): mapping MUST expire even under flood!
        tokio::time::sleep(Duration::from_millis(110)).await;
        assert_eq!(
            relay.stats().active_sessions,
            0,
            "abandoned mapping MUST expire at mapping_idle_timeout despite continuous inbound UDP flood"
        );

        flood_task.abort();
        relay.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn codex_r3_p0_1_concurrent_open_and_migration_stress_zero_deadlock() {
        let token = [0xE0u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            max_sessions: 128,
            max_concurrent_control_tasks: 64,
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        // Hammer concurrent new session opens AND concurrent migrations across 4 Tokio workers!
        // Previously, lock-order inversion between `by_mapping_key` and `by_session_id` could
        // deadlock runtime workers indefinitely.
        let mut handles = Vec::new();
        for worker in 0..16u64 {
            handles.push(tokio::spawn(async move {
                let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut ok_or_busy = 0usize;
                for iter in 0..12u64 {
                    // Alternate between unique new mappings and shared hot mappings (0..4) to
                    // collide new-session publication with existing-mapping migration lookup!
                    let mapping_id = if iter % 2 == 0 {
                        (worker * 100) + iter + 10
                    } else {
                        iter % 4
                    };
                    let req = GameControlMsg::OpenGame(OpenGameV1 {
                        version: 1,
                        credential_revision: 3,
                        user_token: token,
                        device_id: format!("stress-dev-{}", mapping_id % 8),
                        requested_exit: "exit-jp-01".to_string(),
                        mapping_id,
                        addr_family_v6: false,
                        initial_destination: None,
                        requested_features: GAME_FEAT_XOR_FEC,
                        requested_max_payload: 1312,
                    });
                    sock.send_to(&req.encode().unwrap(), relay_addr).await.unwrap();
                    let mut buf = [0u8; 512];
                    let (n, _) =
                        tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                            .await
                            .expect("deadlock or stall in concurrent open/migration stress")
                            .unwrap();
                    match GameControlMsg::decode(&buf[..n]).unwrap() {
                        GameControlMsg::GameAccept(acc)
                            if acc.status == GAME_STATUS_OK || acc.status == GAME_STATUS_BUSY =>
                        {
                            ok_or_busy += 1;
                        }
                        other => panic!("unexpected stress response: {other:?}"),
                    }
                }
                ok_or_busy
            }));
        }

        let mut total_completed = 0usize;
        for h in handles {
            total_completed += tokio::time::timeout(Duration::from_secs(15), h)
                .await
                .expect("stress task deadlocked")
                .unwrap();
        }
        assert_eq!(total_completed, 16 * 12);
        relay.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn codex_r3_p1_1_continuous_zero_sleep_inbound_flood_never_starves_maintenance_expiry() {
        let token = [0xE1u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            transit_reconnect_grace: Duration::from_millis(45),
            mapping_idle_timeout: Duration::from_millis(120),
            mapping_keepalive_interval: None,
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(&client, relay_addr, token, 20001, Some(srv_addr), 0).await;
        assert!(acc.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"seed-uplink", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 512];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Tight-loop ZERO-sleep inbound flood keeping `egress_sock` continuously ready!
        let flood_stop = Arc::new(AtomicBool::new(false));
        let flood_stop_c = Arc::clone(&flood_stop);
        let flood_task = tokio::spawn(async move {
            let pkt = [0xABu8; 64];
            while !flood_stop_c.load(Ordering::Relaxed) {
                let _ = srv.send_to(&pkt, exit_addr).await;
            }
        });

        // Maintenance MUST win `biased; select!` and expire the abandoned mapping on schedule!
        let deadline = Instant::now() + Duration::from_millis(400);
        while relay.stats().active_sessions > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        flood_stop.store(true, Ordering::Relaxed);
        let _ = flood_task.await;
        assert_eq!(
            relay.stats().active_sessions,
            0,
            "continuous zero-sleep inbound flood MUST NOT starve mapping_idle_timeout expiration!"
        );
        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_r3_p1_2_timed_out_migration_returning_busy_never_mutates_active_peer() {
        let token = [0xE2u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let entry_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let migrator = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let acc = open_test_session(&entry_a, relay_addr, token, 20002, Some(srv_addr), 0).await;
        assert!(acc.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"hello-from-a", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        entry_a.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 512];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Intercept the `MigrateTransit` command so it delays past the 500 ms timeout, then
        // deliver that exact late command to the real owner task AFTER `BUSY` was returned!
        let (intercept_tx, mut intercept_rx) = mpsc::channel(4);
        let real_tx = {
            let mut map = relay.state.by_session_id.write();
            let entry = map.get_mut(&acc.session_id).unwrap();
            std::mem::replace(&mut entry.tx, intercept_tx)
        };

        let mig_req = GameControlMsg::OpenGame(OpenGameV1 {
            version: 1,
            credential_revision: 3,
            user_token: token,
            device_id: "ps5-livingroom".to_string(),
            requested_exit: "exit-jp-01".to_string(),
            mapping_id: 20002,
            addr_family_v6: false,
            initial_destination: Some(srv_addr),
            requested_features: 0,
            requested_max_payload: 1312,
        });
        migrator
            .send_to(&mig_req.encode().unwrap(), relay_addr)
            .await
            .unwrap();

        let delayed_cmd = tokio::time::timeout(Duration::from_millis(300), intercept_rx.recv())
            .await
            .expect("intercepted MigrateTransit")
            .unwrap();

        // Wait for caller to time out and receive `GAME_STATUS_BUSY`.
        let (nm, _) = tokio::time::timeout(Duration::from_secs(2), migrator.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        match GameControlMsg::decode(&rb[..nm]).unwrap() {
            GameControlMsg::GameAccept(resp) => assert_eq!(resp.status, GAME_STATUS_BUSY),
            other => panic!("expected GameAccept(BUSY), got {other:?}"),
        }

        // Restore `real_tx` and forward the stale timed-out `MigrateTransit` into the owner!
        {
            let mut map = relay.state.by_session_id.write();
            map.get_mut(&acc.session_id).unwrap().tx = real_tx.clone();
        }
        real_tx.send(delayed_cmd).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Server sends downlink reply -> MUST still arrive at `entry_a`, NEVER `migrator`!
        srv.send_to(b"still-owned-by-a", exit_addr).await.unwrap();
        let (na, _) = tokio::time::timeout(Duration::from_millis(200), entry_a.recv_from(&mut rb))
            .await
            .expect("active_transit_peer was mutated by timed-out BUSY migration!")
            .unwrap();
        match decode_game_udp_frame(&rb[..na]).unwrap().body {
            GameUdpFrameBody::Registered { mhg1, .. } => {
                let mut dec = GameFecDecoder::new();
                assert_eq!(dec.decode_packet(mhg1).unwrap()[0].payload, b"still-owned-by-a");
            }
            other => panic!("unexpected frame: {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), migrator.recv_from(&mut rb))
                .await
                .is_err(),
            "timed-out migrator MUST NOT receive downlink after receiving BUSY"
        );

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_r3_p1_3_reconnect_grace_blocks_tail_parity_overdue_flush_and_staggered_sends() {
        let token = [0xE3u8; 32];
        let (auth, router) = test_auth_and_router(&token);

        // Part A: Tail parity deadline + synchronous overdue flush on incoming downlink packet
        // MUST both be suppressed once `transit_reconnect_grace` expires!
        let cfg_tail = GameRelayConfig {
            initial_downlink_fec_mode: GameFecMode::xor_parity(4).unwrap(),
            transit_reconnect_grace: Duration::from_millis(45),
            downlink_tail_flush_deadline: Duration::from_millis(75),
            mapping_idle_timeout: Duration::from_millis(400),
            mapping_keepalive_interval: None,
            ..GameRelayConfig::default()
        };
        let relay_tail = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            Arc::clone(&router),
            cfg_tail,
        )
        .await
        .unwrap();
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(
            &client,
            relay_tail.local_addr(),
            token,
            20003,
            Some(srv_addr),
            GAME_FEAT_XOR_FEC,
        )
        .await;
        assert!(acc.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"init", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client
            .send_to(&wire, relay_tail.local_addr())
            .await
            .unwrap();
        let mut rb = [0u8; 512];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Within grace: send 2 packets (forms partial XOR group whose tail deadline is +75 ms,
        // AFTER grace expires at +45 ms!).
        srv.send_to(b"in-grace-0", exit_addr).await.unwrap();
        srv.send_to(b"in-grace-1", exit_addr).await.unwrap();
        for _ in 0..2 {
            let _ = tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
        }

        // Wait past grace (60 ms > 45 ms), then ALSO send a late downlink packet at 60 ms
        // (triggering the incoming-downlink path) and wait past the 75 ms tail deadline!
        tokio::time::sleep(Duration::from_millis(60)).await;
        srv.send_to(b"post-grace-trigger", exit_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(70), client.recv_from(&mut rb))
                .await
                .is_err(),
            "ZERO tail-parity or overdue-flushed packets may be emitted once reconnect grace expires!"
        );
        relay_tail.stop().await;

        // Part B: Queued staggered burst copy scheduled AFTER reconnect grace expires MUST NOT send!
        let cfg_stagger = GameRelayConfig {
            initial_downlink_fec_policy: Some(GameFecPolicy::StaggeredBurst { stagger_ms: 45 }),
            transit_reconnect_grace: Duration::from_millis(30),
            mapping_idle_timeout: Duration::from_millis(400),
            mapping_keepalive_interval: None,
            ..GameRelayConfig::default()
        };
        let relay_stagger = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg_stagger,
        )
        .await
        .unwrap();
        let client2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc2 = open_test_session(
            &client2,
            relay_stagger.local_addr(),
            token,
            20004,
            Some(srv_addr),
            GAME_FEAT_STAGGERED_BURST,
        )
        .await;
        assert!(acc2.is_ok());
        enc.encode_into(b"init-stagger", |m| {
            encode_game_udp_into(acc2.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client2
            .send_to(&wire, relay_stagger.local_addr())
            .await
            .unwrap();
        let (_, exit_addr2) = srv.recv_from(&mut rb).await.unwrap();

        // Send 1 downlink packet while within grace -> primary arrives immediately, staggered copy
        // is scheduled +45 ms later (AFTER the 30 ms grace expires!).
        srv.send_to(b"stagger-before-grace-end", exit_addr2)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(100), client2.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(85), client2.recv_from(&mut rb))
                .await
                .is_err(),
            "ZERO staggered duplicate packets may be emitted once reconnect grace expires!"
        );
        relay_stagger.stop().await;
    }

    #[tokio::test]
    async fn codex_r3_p1_4_non_rs_non_staggered_client_never_receives_rs_or_staggered_frames() {
        let token = [0xE4u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            initial_downlink_fec_policy: Some(GameFecPolicy::Adaptive),
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Client advertises ONLY GAME_FEAT_XOR_FEC (no RS, no StaggeredBurst, no DualPath!).
        let acc = open_test_session(
            &client,
            relay_addr,
            token,
            20005,
            Some(srv_addr),
            GAME_FEAT_XOR_FEC,
        )
        .await;
        assert!(acc.is_ok());
        assert_eq!(
            acc.accepted_features, GAME_FEAT_XOR_FEC,
            "relay MUST NOT force-OR RS or Staggered capabilities not requested by client!"
        );

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"hello", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 1024];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Drive Adaptive controller to Tier 2 (2.0% loss, 3 windows) -> MUST emit XOR, NEVER RS!
        let tier2_tele = GameControlMsg::DownlinkTelemetry {
            session_id: acc.session_id,
            telemetry: DownlinkTelemetryV1::from_sample(AdaptiveWindowSample {
                loss_pct: 2.0,
                burst_loss_detected: false,
                pps: 600.0,
                rtt_inflation_ms: 1.0,
                has_independent_second_path: false,
            }),
        }
        .encode()
        .unwrap();
        for _ in 0..3 {
            client.send_to(&tier2_tele, relay_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;

        for i in 0..4u8 {
            srv.send_to(&[0x50 + i; 32], exit_addr).await.unwrap();
        }
        // XorParity(4) emits 4 XorData (mode=2) + 1 XorParity (mode=3) = 5 frames; ZERO RS (mode 4/5)!
        let mut modes_t2 = Vec::new();
        for _ in 0..5 {
            let (n, _) = tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
            if let GameUdpFrameBody::Registered { mhg1, .. } =
                decode_game_udp_frame(&rb[..n]).unwrap().body
            {
                modes_t2.push(GameFecHeader::decode(mhg1).unwrap().0.mode);
            }
        }
        assert!(
            modes_t2.iter().all(|&m| m == 2 || m == 3),
            "non-RS client MUST receive XOR fallback (mode 2/3), NEVER RS (mode 4/5): {modes_t2:?}"
        );

        // Drive Adaptive controller to Tier 3 (4.5% burst loss, no backup, no stagger cap) ->
        // MUST fall back to Off (mode=0), NEVER DualDuplicate/Staggered (mode=1)!
        let tier3_tele = GameControlMsg::DownlinkTelemetry {
            session_id: acc.session_id,
            telemetry: DownlinkTelemetryV1::from_sample(AdaptiveWindowSample {
                loss_pct: 4.5,
                burst_loss_detected: true,
                pps: 600.0,
                rtt_inflation_ms: 1.0,
                has_independent_second_path: false,
            }),
        }
        .encode()
        .unwrap();
        for _ in 0..3 {
            client.send_to(&tier3_tele, relay_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;

        srv.send_to(b"tier3-no-stagger", exit_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        if let GameUdpFrameBody::Registered { mhg1, .. } =
            decode_game_udp_frame(&rb[..n]).unwrap().body
        {
            let hdr = GameFecHeader::decode(mhg1).unwrap().0;
            assert_eq!(
                hdr.mode, 0,
                "non-staggered client in Tier 3 without backup MUST fall back to Off (mode=0)"
            );
        } else {
            panic!("expected Registered frame");
        }
        // Confirm NO staggered duplicate arrives!
        assert!(
            tokio::time::timeout(Duration::from_millis(35), client.recv_from(&mut rb))
                .await
                .is_err(),
            "non-staggered client MUST NOT receive a staggered duplicate frame"
        );

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_r3_p1_6_interleaved_multi_endpoint_partial_groups_zero_phantom_loss() {
        let token = [0xE6u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            initial_downlink_fec_mode: GameFecMode::xor_parity(4).unwrap(),
            downlink_tail_flush_deadline: Duration::from_millis(12),
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let remote_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = remote_a.local_addr().unwrap();
        let addr_b = remote_b.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(
            &client,
            relay_addr,
            token,
            20006,
            Some(addr_a),
            GAME_FEAT_XOR_FEC,
        )
        .await;
        assert!(acc.is_ok());

        // Seed both endpoints so both are contacted (A registered dst_id=1, B inline).
        let mut enc_a = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut enc_b = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc_a
            .encode_into(b"seed-a", |m| {
                encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
            })
            .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        enc_b
            .encode_into(b"seed-b", |m| {
                encode_game_udp_inline_into(acc.session_id, addr_b, m, &mut wire).unwrap();
            })
            .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();

        let mut rb = [0u8; 1024];
        let (_, exit_addr) = remote_a.recv_from(&mut rb).await.unwrap();
        let _ = remote_b.recv_from(&mut rb).await.unwrap();

        // Interleave 3 rounds of PARTIAL k=4 groups (2 packets per endpoint per round -> tail flush!).
        // Total sent per endpoint = 6 data packets (+ 3 partial parities = 9 frames per endpoint = 18 total).
        let mut dec_a = GameFecDecoder::new();
        let mut dec_b = GameFecDecoder::new();
        for round in 0..3u8 {
            remote_a
                .send_to(&[0xA0 + round * 2; 32], exit_addr)
                .await
                .unwrap();
            remote_b
                .send_to(&[0xB0 + round * 2; 32], exit_addr)
                .await
                .unwrap();
            remote_a
                .send_to(&[0xA1 + round * 2; 32], exit_addr)
                .await
                .unwrap();
            remote_b
                .send_to(&[0xB1 + round * 2; 32], exit_addr)
                .await
                .unwrap();

            // Receive all 6 frames for this round (2 data + 1 tail parity per endpoint).
            for _ in 0..6 {
                let (n, _) =
                    tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut rb))
                        .await
                        .unwrap()
                        .unwrap();
                match decode_game_udp_frame(&rb[..n]).unwrap().body {
                    GameUdpFrameBody::Registered { dst_id: 1, mhg1 } => {
                        let _ = dec_a.decode_packet(mhg1).unwrap();
                    }
                    GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == addr_b => {
                        let _ = dec_b.decode_packet(mhg1).unwrap();
                    }
                    other => panic!("unexpected downlink frame: {other:?}"),
                }
            }
        }

        // Assert EXACT 0.0% phantom loss (both receiver-only AND with accurate raw_sent = 6)!
        let ta_recv = dec_a.telemetry(0);
        let ta_sync = dec_a.telemetry(6);
        let tb_recv = dec_b.telemetry(0);
        let tb_sync = dec_b.telemetry(6);
        assert_eq!(ta_recv.original_received, 6);
        assert_eq!(ta_recv.raw_lost, 0);
        assert_eq!(ta_recv.raw_loss_pct, 0.0);
        assert_eq!(ta_sync.raw_lost, 0);
        assert_eq!(ta_sync.raw_loss_pct, 0.0);
        assert_eq!(tb_recv.original_received, 6);
        assert_eq!(tb_recv.raw_lost, 0);
        assert_eq!(tb_recv.raw_loss_pct, 0.0);
        assert_eq!(tb_sync.raw_lost, 0);
        assert_eq!(tb_sync.raw_loss_pct, 0.0);

        // Feeding observed telemetry into AdaptiveFecController MUST stay at Tier 0 (Off)!
        let mut ctrl = AdaptiveFecController::new();
        for _ in 0..5 {
            let d = ctrl.observe_window(AdaptiveWindowSample {
                loss_pct: ta_recv.raw_loss_pct.max(tb_recv.raw_loss_pct),
                burst_loss_detected: false,
                pps: 60.0,
                rtt_inflation_ms: 0.0,
                has_independent_second_path: false,
            });
            assert_eq!(d.policy, GameFecPolicy::Off);
        }

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_r3_p1_8_relay_negotiated_max_payload_fits_inline_ipv6_and_rs_within_path_mtu() {
        use crate::game_session::{
            GAME_RS_PARITY_EXTRA_OVERHEAD, GAME_UDP_FIXED_OVERHEAD, GAME_UDP_INLINE_IPV6_OVERHEAD,
            PPPOE_UNDERLAY_MTU,
        };

        let token = [0xE8u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        // Even if an operator configures a huge `default_max_payload` and client asks for 1320,
        // 1400, or 1450 B, the relay MUST hard-clamp advertised `max_payload <= 1312` B (worst-case
        // 1492 B PPPoE IPv6-over-IPv6 WG + Inline IPv6 + RS budget)!
        let cfg = GameRelayConfig {
            default_max_payload: 1450,
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let pppoe_budget = PPPOE_UNDERLAY_MTU - (40 + 8 + 32) - (40 + 8);
        assert_eq!(pppoe_budget, 1364);
        assert_eq!(GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD, 1312);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (idx, requested_max_payload) in [0u16, 1320, 1400, 1450].into_iter().enumerate() {
            let req = GameControlMsg::OpenGame(OpenGameV1 {
                version: 1,
                credential_revision: 3,
                user_token: token,
                device_id: format!("mtu-check-{idx}"),
                requested_exit: "exit-jp-01".to_string(),
                mapping_id: 20008 + idx as u64,
                addr_family_v6: false,
                initial_destination: None,
                requested_features: GAME_FEAT_RS_FEC,
                requested_max_payload,
            });
            client
                .send_to(&req.encode().unwrap(), relay.local_addr())
                .await
                .unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = client.recv_from(&mut buf).await.unwrap();
            let acc = match GameControlMsg::decode(&buf[..n]).unwrap() {
                GameControlMsg::GameAccept(a) => a,
                other => panic!("unexpected response: {other:?}"),
            };
            assert!(acc.is_ok());
            assert!(
                acc.max_payload <= 1312,
                "requested {requested_max_payload}: negotiated max_payload={} exceeded 1312 B PPPoE hard cap",
                acc.max_payload
            );
            assert_eq!(acc.max_payload as usize, GAME_MAX_FRAGMENTATION_SAFE_PAYLOAD);
            assert!(
                GAME_UDP_FIXED_OVERHEAD
                    + GAME_UDP_INLINE_IPV6_OVERHEAD
                    + GAME_RS_PARITY_EXTRA_OVERHEAD
                    + (acc.max_payload as usize)
                    <= pppoe_budget,
                "advertised max_payload={} exceeds worst-case PPPoE Inline IPv6 + RS budget ({pppoe_budget})",
                acc.max_payload
            );
        }

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_r4_p1_2_committed_migration_awaits_reply_without_false_busy_after_timeout() {
        let token = [0xF2u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let entry_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let migrator = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let acc = open_test_session(&entry_a, relay_addr, token, 21002, Some(srv_addr), 0).await;
        assert!(acc.is_ok());

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"hello-before-commit", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        entry_a.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 512];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Intercept `MigrateTransit` to simulate an owner task that wins `MIGRATE_COMMITTED`
        // BEFORE the 500 ms caller timeout, then gets OS-preempted for 600 ms (longer than both
        // the 500 ms initial timeout AND the old 50 ms secondary timeout!) before sending `OK`.
        let (intercept_tx, mut intercept_rx) = mpsc::channel(4);
        let real_tx = {
            let mut map = relay.state.by_session_id.write();
            let entry = map.get_mut(&acc.session_id).unwrap();
            std::mem::replace(&mut entry.tx, intercept_tx)
        };

        let mig_req = GameControlMsg::OpenGame(OpenGameV1 {
            version: 1,
            credential_revision: 3,
            user_token: token,
            device_id: "ps5-livingroom".to_string(),
            requested_exit: "exit-jp-01".to_string(),
            mapping_id: 21002,
            addr_family_v6: false,
            initial_destination: Some(srv_addr),
            requested_features: 0,
            requested_max_payload: 1312,
        });
        migrator
            .send_to(&mig_req.encode().unwrap(), relay_addr)
            .await
            .unwrap();

        let (new_peer, initial_destination, requested_features, requested_max_payload, mig_state, reply_tx) =
            match tokio::time::timeout(Duration::from_millis(300), intercept_rx.recv())
                .await
                .expect("intercepted MigrateTransit")
                .unwrap()
            {
                SessionCommand::MigrateTransit {
                    new_peer,
                    initial_destination,
                    requested_features,
                    requested_max_payload,
                    mig_state,
                    reply_tx,
                } => (
                    new_peer,
                    initial_destination,
                    requested_features,
                    requested_max_payload,
                    mig_state,
                    reply_tx,
                ),
                _ => panic!("expected MigrateTransit"),
            };

        // Simulate owner winning `MIGRATE_COMMITTED` CAS, then sleeping past 500 ms + 100 ms!
        assert!(
            mig_state
                .compare_exchange(
                    MIGRATE_PENDING,
                    MIGRATE_COMMITTED,
                    Ordering::AcqRel,
                    Ordering::Acquire
                )
                .is_ok()
        );
        tokio::time::sleep(Duration::from_millis(620)).await;

        // Caller MUST still be awaiting `reply_rx` (NEVER returned a premature `BUSY` after commit!).
        assert!(
            tokio::time::timeout(Duration::from_millis(20), migrator.recv_from(&mut rb))
                .await
                .is_err(),
            "committed migration MUST NOT return premature BUSY after secondary timeout!"
        );

        // Now deliver the committed handoff into the real owner task using the exact `reply_tx`!
        {
            let mut map = relay.state.by_session_id.write();
            map.get_mut(&acc.session_id).unwrap().tx = real_tx.clone();
        }
        real_tx
            .send(SessionCommand::MigrateTransit {
                new_peer,
                initial_destination,
                requested_features,
                requested_max_payload,
                mig_state: Arc::new(AtomicU8::new(MIGRATE_PENDING)),
                reply_tx,
            })
            .await
            .unwrap();

        let (nm, _) = tokio::time::timeout(Duration::from_millis(500), migrator.recv_from(&mut rb))
            .await
            .expect("migrator receives committed OK reply")
            .unwrap();
        match GameControlMsg::decode(&rb[..nm]).unwrap() {
            GameControlMsg::GameAccept(resp) => {
                assert_eq!(resp.status, GAME_STATUS_OK);
                assert_eq!(resp.session_id, acc.session_id);
            }
            other => panic!("expected GameAccept(OK), got {other:?}"),
        }

        // Verify `migrator` now owns downlink traffic cleanly!
        srv.send_to(b"owned-by-migrator", exit_addr).await.unwrap();
        let (nd, _) = tokio::time::timeout(Duration::from_millis(200), migrator.recv_from(&mut rb))
            .await
            .expect("migrator must receive downlink after committed handoff")
            .unwrap();
        match decode_game_udp_frame(&rb[..nd]).unwrap().body {
            GameUdpFrameBody::Registered { mhg1, .. } => {
                let mut dec = GameFecDecoder::new();
                assert_eq!(
                    dec.decode_packet(mhg1).unwrap()[0].payload,
                    b"owned-by-migrator"
                );
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_r4_p1_3_mid_batch_grace_expiry_stops_parity_flush_and_staggered_sends() {
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        let state = SharedRelayState::new(1024 * 1024);
        let id_by_dest: HashMap<SocketAddr, u16> = HashMap::new();
        let contacted_peers = BoundedPeerSet::new(64);
        let mut dl_slots: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::with_capacity(1400));
        let mut tx_scratch = Vec::with_capacity(1400);

        // Part A: `flush_overdue_downlink_groups` with already-expired grace emits ZERO packets
        // and discards ALL pending partial RS parity groups!
        let mut encoders_expired: HashMap<SocketAddr, EndpointDownlinkEncoder> = HashMap::new();
        let past_tokio = tokio::time::Instant::now() - Duration::from_millis(20);
        for port in 30_000..30_008u16 {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let mut ep = EndpointDownlinkEncoder::with_state(
                GameFecMode::rs_parity(4, 4).unwrap(),
                0,
                0,
                port as u64,
            );
            ep.encoder.encode_into(&[0x11u8; 64], |_| {}).unwrap();
            ep.encoder.encode_into(&[0x22u8; 64], |_| {}).unwrap();
            ep.tail_deadline = Some(past_tokio);
            encoders_expired.insert(src, ep);
        }
        let expired_a = flush_overdue_downlink_groups(
            tokio::time::Instant::now(),
            Instant::now() - Duration::from_millis(1),
            true,
            &mut encoders_expired,
            &id_by_dest,
            &contacted_peers,
            &relay_sock,
            peer_addr,
            77,
            &mut dl_slots,
            &mut tx_scratch,
            &state,
        )
        .await;
        assert!(expired_a);
        assert_eq!(state.total_downlink_packets.load(Ordering::Relaxed), 0);
        assert!(
            encoders_expired
                .values()
                .all(|ep| !ep.encoder.has_pending_fec_group() && ep.tail_deadline.is_none()),
            "all remaining pending parity groups MUST be discarded on grace expiry"
        );

        // Part B: Mid-batch expiry during an overdue RS(4,4) parity batch (64 endpoints x 4
        // parities = 256 frames) stops immediately once `grace_deadline` elapses!
        let mut encoders_batch: HashMap<SocketAddr, EndpointDownlinkEncoder> = HashMap::new();
        let batch_payload = [0x5Au8; 256];
        for port in 31_000..31_064u16 {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let mut ep = EndpointDownlinkEncoder::with_state(
                GameFecMode::rs_parity(4, 4).unwrap(),
                0,
                0,
                port as u64,
            );
            ep.encoder.encode_into(&batch_payload, |_| {}).unwrap();
            ep.encoder.encode_into(&batch_payload, |_| {}).unwrap();
            ep.tail_deadline = Some(past_tokio);
            encoders_batch.insert(src, ep);
        }
        let total_possible_parity = 64u64 * 4;
        let grace_b = Instant::now() + Duration::from_micros(100);
        let expired_b = flush_overdue_downlink_groups(
            tokio::time::Instant::now(),
            grace_b,
            true,
            &mut encoders_batch,
            &id_by_dest,
            &contacted_peers,
            &relay_sock,
            peer_addr,
            77,
            &mut dl_slots,
            &mut tx_scratch,
            &state,
        )
        .await;
        let sent_b = state.total_downlink_packets.load(Ordering::Relaxed);
        assert!(
            expired_b,
            "256-frame RS parity batch must hit 100 us grace deadline mid-batch"
        );
        assert!(
            sent_b < total_possible_parity,
            "mid-batch grace expiry must halt remaining parity sends ({sent_b} < {total_possible_parity})"
        );
        assert!(
            encoders_batch
                .values()
                .all(|ep| !ep.encoder.has_pending_fec_group() && ep.tail_deadline.is_none()),
            "remaining pending parity groups must be discarded after mid-batch grace expiry"
        );

        // Part C: Mid-batch expiry during `drain_due_staggered_packets` (512 queued 512 B copies)
        // halts remaining staggered sends and clears any leftover queue items!
        let state_s = SharedRelayState::new(1024 * 1024);
        let mut stagger_q = RelayStaggeredQueue::new(512, 5_000);
        let remote_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32_000);
        for _ in 0..512 {
            assert!(stagger_q.enqueue(0, 1, peer_addr, remote_ep, vec![0x77u8; 512]));
        }
        // Also verify already-expired grace sends 0 and clears queue.
        let mut stagger_q_exp = RelayStaggeredQueue::new(32, 5_000);
        for _ in 0..16 {
            assert!(stagger_q_exp.enqueue(0, 1, peer_addr, remote_ep, vec![0x33u8; 64]));
        }
        assert!(
            drain_due_staggered_packets(
                10,
                Instant::now() - Duration::from_millis(1),
                true,
                &id_by_dest,
                &contacted_peers,
                &mut stagger_q_exp,
                &relay_sock,
                &state_s,
            )
            .await
        );
        assert_eq!(state_s.total_downlink_packets.load(Ordering::Relaxed), 0);
        assert!(stagger_q_exp.is_empty());

        let grace_c = Instant::now() + Duration::from_micros(100);
        let expired_c = drain_due_staggered_packets(
            10,
            grace_c,
            true,
            &id_by_dest,
            &contacted_peers,
            &mut stagger_q,
            &relay_sock,
            &state_s,
        )
        .await;
        let sent_c = state_s.total_downlink_packets.load(Ordering::Relaxed);
        assert!(
            expired_c,
            "512-frame staggered batch must hit 100 us grace deadline mid-batch"
        );
        assert!(
            sent_c < 512,
            "mid-batch grace expiry must stop remaining staggered sends ({sent_c} < 512)"
        );
        assert!(stagger_q.is_empty());
    }

    #[tokio::test]
    async fn codex_r4_p1_4_existing_session_migration_renegotiates_features_and_drops_disallowed_rs_and_stagger() {
        let token = [0xF4u8; 32];
        let (auth, router) = test_auth_and_router(&token);

        // Part A: Active RS(4, 2) session with pending partial RS group migrates onto a client
        // advertising ONLY `GAME_FEAT_XOR_FEC` (NO RS!) -> `accepted_features` narrows to XOR,
        // pending RS partial group is discarded, and ZERO RS (mode 4/5) frames are emitted afterward!
        let cfg_rs = GameRelayConfig {
            initial_downlink_fec_policy: Some(GameFecPolicy::RsParity { k: 4, r: 2 }),
            downlink_tail_flush_deadline: Duration::from_millis(35),
            ..GameRelayConfig::default()
        };
        let relay_rs = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            Arc::clone(&router),
            cfg_rs,
        )
        .await
        .unwrap();

        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let client_rs = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_xor_only = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let acc1 = open_test_session(
            &client_rs,
            relay_rs.local_addr(),
            token,
            21004,
            Some(srv_addr),
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC,
        )
        .await;
        assert!(acc1.is_ok());
        assert_eq!(acc1.accepted_features, GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC);

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"seed-rs", |m| {
            encode_game_udp_into(acc1.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client_rs
            .send_to(&wire, relay_rs.local_addr())
            .await
            .unwrap();
        let mut rb = [0u8; 1024];
        let (_, exit_addr) = srv.recv_from(&mut rb).await.unwrap();

        // Send 2 downlink packets -> creates an in-flight partial RS(4,2) group (tail deadline +35 ms)!
        srv.send_to(b"rs-before-mig-0", exit_addr).await.unwrap();
        srv.send_to(b"rs-before-mig-1", exit_addr).await.unwrap();
        for _ in 0..2 {
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(100), client_rs.recv_from(&mut rb))
                    .await
                    .unwrap()
                    .unwrap();
            if let GameUdpFrameBody::Registered { mhg1, .. } =
                decode_game_udp_frame(&rb[..n]).unwrap().body
            {
                assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 4); // RsData
            } else {
                panic!("expected Registered RsData");
            }
        }

        // Immediately migrate existing mapping 21004 onto `client_xor_only` (NO RS capability!).
        let acc2 = open_test_session(
            &client_xor_only,
            relay_rs.local_addr(),
            token,
            21004,
            Some(srv_addr),
            GAME_FEAT_XOR_FEC,
        )
        .await;
        assert!(acc2.is_ok());
        assert_eq!(acc2.session_id, acc1.session_id);
        assert_eq!(
            acc2.accepted_features, GAME_FEAT_XOR_FEC,
            "migrated session MUST renegotiate accepted_features strictly down to XOR only"
        );

        // Wait past the old 35 ms RS tail deadline -> ZERO stale RS parity frames may be emitted!
        assert!(
            tokio::time::timeout(Duration::from_millis(55), client_xor_only.recv_from(&mut rb))
                .await
                .is_err(),
            "stale pending RS parity from pre-migration group MUST be dropped on downgrade!"
        );

        // Send 4 new downlink packets -> MUST emit XOR (mode 2/3) ONLY, ZERO RS (mode 4/5)!
        for i in 0..4u8 {
            srv.send_to(&[0x90 + i; 32], exit_addr).await.unwrap();
        }
        let mut post_modes = Vec::new();
        for _ in 0..5 {
            let (n, _) = tokio::time::timeout(
                Duration::from_millis(200),
                client_xor_only.recv_from(&mut rb),
            )
            .await
            .unwrap()
            .unwrap();
            if let GameUdpFrameBody::Registered { mhg1, .. } =
                decode_game_udp_frame(&rb[..n]).unwrap().body
            {
                post_modes.push(GameFecHeader::decode(mhg1).unwrap().0.mode);
            }
        }
        assert!(
            post_modes.iter().all(|&m| m == 2 || m == 3),
            "post-downgrade client MUST receive XOR (mode 2/3) only, NEVER RS (mode 4/5): {post_modes:?}"
        );
        relay_rs.stop().await;

        // Part B: Active StaggeredBurst session with a queued staggered copy migrates (even from
        // the SAME client socket!) onto `requested_features = 0` (no stagger) -> queued staggered
        // copy MUST be dropped and subsequent downlink frames MUST be `Off` (mode 0) with NO duplicate!
        let cfg_stag = GameRelayConfig {
            initial_downlink_fec_policy: Some(GameFecPolicy::StaggeredBurst { stagger_ms: 40 }),
            ..GameRelayConfig::default()
        };
        let relay_stag = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg_stag,
        )
        .await
        .unwrap();
        let client_s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc_s1 = open_test_session(
            &client_s,
            relay_stag.local_addr(),
            token,
            21005,
            Some(srv_addr),
            GAME_FEAT_STAGGERED_BURST,
        )
        .await;
        assert!(acc_s1.is_ok());
        assert_eq!(acc_s1.accepted_features, GAME_FEAT_STAGGERED_BURST);

        enc.encode_into(b"seed-stagger", |m| {
            encode_game_udp_into(acc_s1.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client_s
            .send_to(&wire, relay_stag.local_addr())
            .await
            .unwrap();
        let (_, exit_addr_s) = srv.recv_from(&mut rb).await.unwrap();

        // Trigger 1 downlink packet -> primary arrives immediately (mode=1), backup queued at +40 ms.
        srv.send_to(b"stagger-pre-mig", exit_addr_s).await.unwrap();
        let (n_pre, _) =
            tokio::time::timeout(Duration::from_millis(100), client_s.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
        if let GameUdpFrameBody::Registered { mhg1, .. } =
            decode_game_udp_frame(&rb[..n_pre]).unwrap().body
        {
            assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 1);
        }

        // Migrate SAME socket with `requested_features = 0` (dropping STAGGERED_BURST!).
        let acc_s2 = open_test_session(
            &client_s,
            relay_stag.local_addr(),
            token,
            21005,
            Some(srv_addr),
            0,
        )
        .await;
        assert!(acc_s2.is_ok());
        assert_eq!(acc_s2.session_id, acc_s1.session_id);
        assert_eq!(acc_s2.accepted_features, 0);

        // Wait past the 40 ms stagger schedule -> ZERO staggered duplicate may arrive!
        assert!(
            tokio::time::timeout(Duration::from_millis(65), client_s.recv_from(&mut rb))
                .await
                .is_err(),
            "queued staggered copy MUST be dropped when migration revokes STAGGERED_BURST!"
        );

        // Subsequent downlink packet MUST arrive as a single `Off` (mode 0) frame!
        srv.send_to(b"after-stagger-downgrade", exit_addr_s)
            .await
            .unwrap();
        let (n_post, _) =
            tokio::time::timeout(Duration::from_millis(100), client_s.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
        if let GameUdpFrameBody::Registered { mhg1, .. } =
            decode_game_udp_frame(&rb[..n_post]).unwrap().body
        {
            assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 0);
        } else {
            panic!("expected Registered Off frame");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(55), client_s.recv_from(&mut rb))
                .await
                .is_err(),
            "no staggered duplicate may be emitted after downgrade"
        );

        relay_stag.stop().await;
    }

    #[tokio::test]
    async fn codex_r4_p1_6_overflow_drops_cleanly_and_eviction_recreation_preserves_monotonic_sequences() {
        let token = [0xF6u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let cfg = GameRelayConfig {
            max_destinations_per_session: 2,
            allow_eif_opt_in: true,
            initial_downlink_fec_mode: GameFecMode::Off,
            ..GameRelayConfig::default()
        };
        let relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg,
        )
        .await
        .unwrap();
        let relay_addr = relay.local_addr();

        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_eif_overflow = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = peer_a.local_addr().unwrap();
        let addr_b = peer_b.local_addr().unwrap();
        let addr_c = peer_c.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Register ONLY `peer_a` (dst_id=1); leave `peer_b` and `peer_c` as inline contacted peers.
        let acc = open_test_session(
            &client,
            relay_addr,
            token,
            21006,
            Some(addr_a),
            GAME_FEAT_EIF_INBOUND,
        )
        .await;
        assert!(acc.is_ok());

        // Seed uplink to peer_a (registered) and peer_b (inline) so both are known peers.
        let mut enc_u = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc_u
            .encode_into(b"seed-a", |m| {
                encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
            })
            .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        enc_u
            .encode_into(b"seed-b", |m| {
                encode_game_udp_inline_into(acc.session_id, addr_b, m, &mut wire).unwrap();
            })
            .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();

        let mut rb = [0u8; 512];
        let (_, exit_addr) = peer_a.recv_from(&mut rb).await.unwrap();
        let _ = peer_b.recv_from(&mut rb).await.unwrap();

        // Populate BOTH slots in `downlink_encoders` (cap = 2): peer_a (2 pkts) and peer_b (3 pkts).
        let mut dec_b = GameFecDecoder::new();
        for i in 0..2u8 {
            peer_a.send_to(&[0xA0 + i; 16], exit_addr).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rb))
                .await
                .unwrap()
                .unwrap();
        }
        let mut seqs_b = Vec::new();
        for i in 0..3u8 {
            peer_b.send_to(&[0xB0 + i; 16], exit_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rb))
                    .await
                    .unwrap()
                    .unwrap();
            match decode_game_udp_frame(&rb[..n]).unwrap().body {
                GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == addr_b => {
                    seqs_b.push(GameFecHeader::decode(mhg1).unwrap().0.seq);
                    assert_eq!(dec_b.decode_packet(mhg1).unwrap().len(), 1);
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert_eq!(seqs_b, vec![0, 1, 2]);

        // Part A: `downlink_encoders` is now saturated (2/2)! An unsolicited EIF sender MUST be
        // explicitly rejected/dropped (NEVER emitted with repeated `seq = 0`)!
        peer_eif_overflow
            .send_to(b"overflow-eif-1", exit_addr)
            .await
            .unwrap();
        peer_eif_overflow
            .send_to(b"overflow-eif-2", exit_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(45), client.recv_from(&mut rb))
                .await
                .is_err(),
            "saturated unsolicited EIF overflow packets MUST be dropped cleanly!"
        );

        // Part B: Contact `peer_c` inline (known peer; replaces `peer_b` in `contacted_peers` and
        // evicts `peer_b`'s unregistered encoder from `downlink_encoders` while preserving `peer_a`!).
        enc_u
            .encode_into(b"seed-c", |m| {
                encode_game_udp_inline_into(acc.session_id, addr_c, m, &mut wire).unwrap();
            })
            .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let _ = peer_c.recv_from(&mut rb).await.unwrap();

        // Touch `peer_a` so `peer_b` is strictly the oldest unregistered victim, then send from `peer_c`!
        peer_a.send_to(b"touch-a", exit_addr).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        peer_c.send_to(b"from-c-evicts-b", exit_addr).await.unwrap();
        let (nc, _) = tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        match decode_game_udp_frame(&rb[..nc]).unwrap().body {
            GameUdpFrameBody::InlineAddr { addr, .. } => assert_eq!(addr, addr_c),
            other => panic!("expected peer_c inline frame, got {other:?}"),
        }

        // Now re-contact `peer_b` inline so `peer_b` evicts `peer_c` and recreates its encoder!
        // `peer_b` MUST continue strictly monotonically from seq 3, 4 (NEVER reset to 0!) and
        // persistent receiver `dec_b` MUST deliver BOTH packets with ZERO duplicate rejections!
        enc_u
            .encode_into(b"reseed-b", |m| {
                encode_game_udp_inline_into(acc.session_id, addr_b, m, &mut wire).unwrap();
            })
            .unwrap();
        client.send_to(&wire, relay_addr).await.unwrap();
        let _ = peer_b.recv_from(&mut rb).await.unwrap();

        for i in 3..5u8 {
            peer_b.send_to(&[0xB0 + i; 16], exit_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rb))
                    .await
                    .unwrap()
                    .unwrap();
            match decode_game_udp_frame(&rb[..n]).unwrap().body {
                GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == addr_b => {
                    let hdr = GameFecHeader::decode(mhg1).unwrap().0;
                    seqs_b.push(hdr.seq);
                    let pkts = dec_b.decode_packet(mhg1).unwrap();
                    assert_eq!(
                        pkts.len(),
                        1,
                        "recreated encoder MUST NOT be rejected as duplicate by persistent decoder!"
                    );
                    assert_eq!(pkts[0].payload, vec![0xB0 + i; 16]);
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert_eq!(
            seqs_b,
            vec![0, 1, 2, 3, 4],
            "evicted + recreated endpoint encoder MUST continue strictly monotonic sequences!"
        );
        assert_eq!(dec_b.telemetry(5).raw_lost, 0);
        assert_eq!(dec_b.telemetry(5).duplicate_dropped, 0);

        // Also unit-test `EvictedEndpointSeqMap` LRU overflow monotonic floor!
        let mut hist = EvictedEndpointSeqMap::new(2);
        let a1: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let a2: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let a3: SocketAddr = "127.0.0.1:40003".parse().unwrap();
        hist.record(a1, 10, 5);
        hist.record(a2, 20, 8);
        // Recording a3 evicts oldest a1 (seq 10, gid 5) -> raises monotonic floor to (10, 5)!
        hist.record(a3, 30, 12);
        assert_eq!(hist.take_initial_state(&a2), (20, 8));
        assert_eq!(hist.take_initial_state(&a1), (10, 5));

        relay.stop().await;
    }

    #[tokio::test]
    async fn codex_r5_p1_3_live_dispatch_and_policy_transition_enforce_grace_deadline() {
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_peer.local_addr().unwrap();
        let backup_addr = backup_peer.local_addr().unwrap();
        let remote_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33_001);
        let mut tx_scratch = Vec::with_capacity(1400);

        let mut enc_dup = GameFecEncoder::new(GameFecMode::DualDuplicate).unwrap();
        let mut dup_frames: Vec<Vec<u8>> = Vec::new();
        enc_dup
            .encode_into(&[0x44u8; 128], |f| dup_frames.push(f.to_vec()))
            .unwrap();
        assert_eq!(dup_frames.len(), 2);

        // Part A: Already-expired `grace_deadline` across shared `send_downlink_frame` and ALL
        // `dispatch_downlink_frames` paths (`DualPathRace`, `StaggeredBurst`, multi-frame default)
        // emits ZERO packets, enqueues ZERO staggered duplicates, and clears pending staggered work!
        let state_exp = SharedRelayState::new(1024 * 1024);
        let past_grace = Instant::now() - Duration::from_millis(1);
        assert!(
            !send_downlink_frame(
                &relay_sock,
                primary_addr,
                99,
                Some(1),
                remote_ep,
                &dup_frames[0],
                past_grace,
                &mut tx_scratch,
                &state_exp,
            )
            .await
        );
        for policy in [
            GameFecPolicy::DualPathRace,
            GameFecPolicy::StaggeredBurst { stagger_ms: 4 },
            GameFecPolicy::RsParity { k: 4, r: 2 },
        ] {
            let mut stagger_q = RelayStaggeredQueue::new(32, 100);
            assert!(stagger_q.enqueue(0, 4, primary_addr, remote_ep, vec![0xAA; 32]));
            let expired = dispatch_downlink_frames(
                policy,
                past_grace,
                &relay_sock,
                primary_addr,
                Some(backup_addr),
                99,
                Some(1),
                remote_ep,
                &dup_frames,
                10,
                &mut stagger_q,
                &mut tx_scratch,
                &state_exp,
            )
            .await;
            assert!(expired, "policy {policy:?} MUST report grace expiry");
            assert!(
                stagger_q.is_empty(),
                "policy {policy:?} MUST clear pending staggered queue on grace expiry"
            );
        }
        assert_eq!(
            state_exp.total_downlink_packets.load(Ordering::Relaxed),
            0,
            "already-expired live dispatch MUST emit ZERO packets"
        );

        // Part B: Mid-batch grace expiry inside live `dispatch_downlink_frames` halts remaining
        // frame transmits immediately and clears pre-existing staggered work!
        let state_live = SharedRelayState::new(1024 * 1024);
        let mut enc_off = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut live_frames: Vec<Vec<u8>> = Vec::with_capacity(512);
        for i in 0..512u16 {
            enc_off
                .encode_into(&[(i & 0xFF) as u8; 512], |f| live_frames.push(f.to_vec()))
                .unwrap();
        }
        let mut stagger_live = RelayStaggeredQueue::new(32, 5_000);
        assert!(stagger_live.enqueue(0, 4, primary_addr, remote_ep, vec![0xBB; 32]));
        let grace_live = Instant::now() + Duration::from_micros(50);
        let expired_live = dispatch_downlink_frames(
            GameFecPolicy::Off,
            grace_live,
            &relay_sock,
            primary_addr,
            None,
            99,
            Some(1),
            remote_ep,
            &live_frames,
            10,
            &mut stagger_live,
            &mut tx_scratch,
            &state_live,
        )
        .await;
        let sent_live = state_live.total_downlink_packets.load(Ordering::Relaxed);
        assert!(
            expired_live,
            "512-frame live dispatch MUST hit 50 us grace deadline mid-batch"
        );
        assert!(
            sent_live < 512,
            "mid-batch grace expiry MUST halt remaining live frames ({sent_live} < 512)"
        );
        assert!(
            stagger_live.is_empty(),
            "live dispatch grace expiry MUST discard pre-existing staggered queue items"
        );

        // Part C: `apply_downlink_policy_transition` parity flush enforces `grace_deadline`
        // (both already-expired and mid-batch!) AND transitions every encoder cleanly to the new
        // mode while discarding remaining pending partial groups!
        let id_by_dest: HashMap<SocketAddr, u16> = HashMap::new();
        let contacted_peers = BoundedPeerSet::new(128);
        let adaptive = AdaptiveFecController::with_capabilities(GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC);

        // C1: Already-expired grace -> 0 parity packets flushed, all encoders switch to Off!
        let state_pt_exp = SharedRelayState::new(1024 * 1024);
        let mut encs_pt_exp: HashMap<SocketAddr, EndpointDownlinkEncoder> = HashMap::new();
        for port in 34_000..34_008u16 {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let mut ep = EndpointDownlinkEncoder::with_state(
                GameFecMode::rs_parity(4, 4).unwrap(),
                0,
                0,
                port as u64,
            );
            ep.encoder.encode_into(&[0x31u8; 64], |_| {}).unwrap();
            ep.encoder.encode_into(&[0x32u8; 64], |_| {}).unwrap();
            ep.tail_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(10));
            encs_pt_exp.insert(src, ep);
        }
        let mut eff_pol_exp = GameFecPolicy::RsParity { k: 4, r: 4 };
        let mut cur_mode_exp = GameFecMode::rs_parity(4, 4).unwrap();
        let expired_pt_a = apply_downlink_policy_transition(
            GameFecPolicy::Off,
            &adaptive,
            false,
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC,
            true,
            Instant::now() - Duration::from_millis(1),
            &mut eff_pol_exp,
            &mut cur_mode_exp,
            &mut encs_pt_exp,
            &id_by_dest,
            &contacted_peers,
            &relay_sock,
            primary_addr,
            99,
            &mut tx_scratch,
            &state_pt_exp,
        )
        .await;
        assert!(expired_pt_a);
        assert_eq!(state_pt_exp.total_downlink_packets.load(Ordering::Relaxed), 0);
        assert_eq!(cur_mode_exp, GameFecMode::Off);
        assert!(encs_pt_exp.values().all(|ep| {
            ep.encoder.mode() == GameFecMode::Off
                && !ep.encoder.has_pending_fec_group()
                && ep.tail_deadline.is_none()
        }));

        // C2: Mid-batch expiry across 64 endpoints x 4 RS parities (256 frames) transitioning
        // `RsParity(4,4) -> XorParity(4)` halts remaining flushes while switching every encoder!
        let state_pt_mid = SharedRelayState::new(1024 * 1024);
        let mut encs_pt_mid: HashMap<SocketAddr, EndpointDownlinkEncoder> = HashMap::new();
        for port in 35_000..35_064u16 {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let mut ep = EndpointDownlinkEncoder::with_state(
                GameFecMode::rs_parity(4, 4).unwrap(),
                0,
                0,
                port as u64,
            );
            ep.encoder.encode_into(&[0x61u8; 256], |_| {}).unwrap();
            ep.encoder.encode_into(&[0x62u8; 256], |_| {}).unwrap();
            ep.tail_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(10));
            encs_pt_mid.insert(src, ep);
        }
        let mut eff_pol_mid = GameFecPolicy::RsParity { k: 4, r: 4 };
        let mut cur_mode_mid = GameFecMode::rs_parity(4, 4).unwrap();
        let target_xor = GameFecMode::xor_parity(4).unwrap();
        let expired_pt_b = apply_downlink_policy_transition(
            GameFecPolicy::XorParity(4),
            &adaptive,
            false,
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC,
            true,
            Instant::now() + Duration::from_micros(50),
            &mut eff_pol_mid,
            &mut cur_mode_mid,
            &mut encs_pt_mid,
            &id_by_dest,
            &contacted_peers,
            &relay_sock,
            primary_addr,
            99,
            &mut tx_scratch,
            &state_pt_mid,
        )
        .await;
        let sent_pt_b = state_pt_mid.total_downlink_packets.load(Ordering::Relaxed);
        assert!(
            expired_pt_b,
            "256-frame policy-transition parity flush MUST hit 50 us grace deadline mid-batch"
        );
        assert!(
            sent_pt_b < 256,
            "mid-batch policy-transition grace expiry MUST stop remaining flushes ({sent_pt_b} < 256)"
        );
        assert_eq!(cur_mode_mid, target_xor);
        assert!(
            encs_pt_mid.values().all(|ep| {
                ep.encoder.mode() == target_xor
                    && !ep.encoder.has_pending_fec_group()
                    && ep.tail_deadline.is_none()
            }),
            "every encoder MUST finish transitioned to target_xor with zero pending parity groups"
        );
    }

    #[tokio::test]
    async fn codex_r5_p1_4_eif_withdrawal_on_migration_drops_unsolicited_parity_and_stagger_preserving_seq() {
        let token = [0xE5u8; 32];
        let (auth, router) = test_auth_and_router(&token);

        // Part A: Existing RS(4,2) session migrates on the SAME socket, withdrawing ONLY
        // `GAME_FEAT_EIF_INBOUND` while keeping `RsParity(4,2)` UNCHANGED.
        // Pending unsolicited EIF parity MUST be discarded BEFORE `OK(new_accepted)`, authorized
        // peer parity MUST still flush normally, and encoder `(next_seq, next_group_id)` MUST
        // stay strictly monotonic if the client later authorizes that endpoint!
        let cfg_rs = GameRelayConfig {
            allow_eif_opt_in: true,
            initial_downlink_fec_policy: Some(GameFecPolicy::RsParity { k: 4, r: 2 }),
            downlink_tail_flush_deadline: Duration::from_millis(40),
            ..GameRelayConfig::default()
        };
        let relay_rs = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            Arc::clone(&router),
            cfg_rs,
        )
        .await
        .unwrap();

        let srv_auth = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_eif = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = srv_auth.local_addr().unwrap();
        let eif_addr = srv_eif.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let acc1 = open_test_session(
            &client,
            relay_rs.local_addr(),
            token,
            22004,
            Some(auth_addr),
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC | GAME_FEAT_EIF_INBOUND,
        )
        .await;
        assert!(acc1.is_ok());
        assert_eq!(
            acc1.accepted_features,
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC | GAME_FEAT_EIF_INBOUND
        );

        let mut enc_u = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc_u
            .encode_into(b"seed-auth", |m| {
                encode_game_udp_into(acc1.session_id, 1, m, &mut wire).unwrap();
            })
            .unwrap();
        client
            .send_to(&wire, relay_rs.local_addr())
            .await
            .unwrap();
        let mut rb = [0u8; 1024];
        let (_, exit_addr) = srv_auth.recv_from(&mut rb).await.unwrap();

        // Both `srv_auth` (authorized) and `srv_eif` (unsolicited EIF) send 2 downlink packets ->
        // both build pending partial RS(4,2) groups scheduled to tail-flush at +40 ms.
        srv_auth.send_to(b"auth-pre-0", exit_addr).await.unwrap();
        srv_auth.send_to(b"auth-pre-1", exit_addr).await.unwrap();
        srv_eif.send_to(b"eif-pre-0", exit_addr).await.unwrap();
        srv_eif.send_to(b"eif-pre-1", exit_addr).await.unwrap();

        let mut dec_eif = GameFecDecoder::new();
        let mut eif_seqs = Vec::new();
        let mut eif_gids = Vec::new();
        let mut auth_data_seen = 0usize;
        for _ in 0..4 {
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(120), client.recv_from(&mut rb))
                    .await
                    .unwrap()
                    .unwrap();
            match decode_game_udp_frame(&rb[..n]).unwrap().body {
                GameUdpFrameBody::Registered { dst_id: 1, mhg1 } => {
                    assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 4);
                    auth_data_seen += 1;
                }
                GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == eif_addr => {
                    let hdr = GameFecHeader::decode(mhg1).unwrap().0;
                    assert_eq!(hdr.mode, 4);
                    eif_seqs.push(hdr.seq);
                    eif_gids.push(hdr.group_id);
                    assert_eq!(dec_eif.decode_packet(mhg1).unwrap().len(), 1);
                }
                other => panic!("unexpected pre-migration frame: {other:?}"),
            }
        }
        assert_eq!(auth_data_seen, 2);
        assert_eq!(eif_seqs, vec![0, 1]);
        assert_eq!(eif_gids, vec![0, 0]);

        // Migrate SAME socket keeping RS(4,2) UNCHANGED but withdrawing `GAME_FEAT_EIF_INBOUND`!
        let acc2 = open_test_session(
            &client,
            relay_rs.local_addr(),
            token,
            22004,
            Some(auth_addr),
            GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC,
        )
        .await;
        assert!(acc2.is_ok());
        assert_eq!(acc2.session_id, acc1.session_id);
        assert_eq!(acc2.accepted_features, GAME_FEAT_XOR_FEC | GAME_FEAT_RS_FEC);

        // Drain past the 40 ms tail deadline: `srv_auth` MUST flush 2 RS parities (mode 5),
        // while `srv_eif` MUST emit ZERO parity frames!
        let mut auth_parities = 0usize;
        let drain_until = Instant::now() + Duration::from_millis(85);
        while Instant::now() < drain_until {
            let rem = drain_until.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, client.recv_from(&mut rb)).await {
                Ok(Ok((n, _))) => match decode_game_udp_frame(&rb[..n]).unwrap().body {
                    GameUdpFrameBody::Registered { dst_id: 1, mhg1 } => {
                        assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 5);
                        auth_parities += 1;
                    }
                    GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == eif_addr => {
                        panic!(
                            "unsolicited EIF peer emitted post-withdrawal frame (mode={})!",
                            GameFecHeader::decode(mhg1).unwrap().0.mode
                        );
                    }
                    other => panic!("unexpected post-withdrawal frame: {other:?}"),
                },
                Ok(Err(e)) => panic!("recv_from error: {e}"),
                Err(_) => break,
            }
        }
        assert_eq!(
            auth_parities, 2,
            "authorized peer MUST still flush its 2 RS parity frames after EIF withdrawal"
        );

        // Fresh unsolicited packet from `srv_eif` MUST be dropped while EIF is withdrawn!
        srv_eif
            .send_to(b"eif-must-drop", exit_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(45), client.recv_from(&mut rb))
                .await
                .is_err(),
            "fresh unsolicited EIF packet MUST be dropped after EIF withdrawal"
        );

        // Now client explicitly contacts `srv_eif` via inline uplink (authorizing it in
        // `contacted_peers` while EIF remains OFF) -> `srv_eif` downlink MUST resume with
        // strictly monotonic `seq = [2, 3]` and advancing `group_id = [1, 1]`!
        enc_u
            .encode_into(b"authorize-eif-peer", |m| {
                encode_game_udp_inline_into(acc2.session_id, eif_addr, m, &mut wire).unwrap();
            })
            .unwrap();
        client
            .send_to(&wire, relay_rs.local_addr())
            .await
            .unwrap();
        let _ = srv_eif.recv_from(&mut rb).await.unwrap();

        srv_eif.send_to(b"eif-post-2", exit_addr).await.unwrap();
        srv_eif.send_to(b"eif-post-3", exit_addr).await.unwrap();
        for expected_seq in 2u32..4 {
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(120), client.recv_from(&mut rb))
                    .await
                    .unwrap()
                    .unwrap();
            match decode_game_udp_frame(&rb[..n]).unwrap().body {
                GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == eif_addr => {
                    let hdr = GameFecHeader::decode(mhg1).unwrap().0;
                    assert_eq!(hdr.mode, 4);
                    assert_eq!(
                        hdr.seq, expected_seq,
                        "encoder sequence continuity MUST be preserved across EIF withdrawal!"
                    );
                    assert_eq!(
                        hdr.group_id, 1,
                        "discarded partial group MUST advance group_id monotonically!"
                    );
                    let decoded = dec_eif.decode_packet(mhg1).unwrap();
                    assert_eq!(decoded.len(), 1);
                }
                other => panic!("unexpected post-authorization frame: {other:?}"),
            }
        }
        assert_eq!(dec_eif.telemetry(4).duplicate_dropped, 0);
        relay_rs.stop().await;

        // Part B: Existing `StaggeredBurst { stagger_ms: 40 }` session migrates on the SAME
        // socket withdrawing ONLY `GAME_FEAT_EIF_INBOUND` (policy & transit peer UNCHANGED!).
        // Queued unsolicited staggered duplicate MUST be dropped BEFORE `OK(new_accepted)`, while
        // authorized peer's staggered duplicate STILL arrives!
        let cfg_stag = GameRelayConfig {
            allow_eif_opt_in: true,
            initial_downlink_fec_policy: Some(GameFecPolicy::StaggeredBurst { stagger_ms: 40 }),
            ..GameRelayConfig::default()
        };
        let relay_stag = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            auth,
            router,
            cfg_stag,
        )
        .await
        .unwrap();
        let client_s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc_s1 = open_test_session(
            &client_s,
            relay_stag.local_addr(),
            token,
            22005,
            Some(auth_addr),
            GAME_FEAT_STAGGERED_BURST | GAME_FEAT_EIF_INBOUND,
        )
        .await;
        assert!(acc_s1.is_ok());
        assert_eq!(
            acc_s1.accepted_features,
            GAME_FEAT_STAGGERED_BURST | GAME_FEAT_EIF_INBOUND
        );

        enc_u
            .encode_into(b"seed-stag-auth", |m| {
                encode_game_udp_into(acc_s1.session_id, 1, m, &mut wire).unwrap();
            })
            .unwrap();
        client_s
            .send_to(&wire, relay_stag.local_addr())
            .await
            .unwrap();
        let (_, exit_addr_s) = srv_auth.recv_from(&mut rb).await.unwrap();

        // Both `srv_auth` and `srv_eif` send 1 downlink packet -> primaries arrive immediately and
        // staggered copies for BOTH are queued at +40 ms!
        srv_auth.send_to(b"stag-auth-0", exit_addr_s).await.unwrap();
        srv_eif.send_to(b"stag-eif-0", exit_addr_s).await.unwrap();
        let mut saw_auth_prim = false;
        let mut saw_eif_prim = false;
        for _ in 0..2 {
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(120), client_s.recv_from(&mut rb))
                    .await
                    .unwrap()
                    .unwrap();
            match decode_game_udp_frame(&rb[..n]).unwrap().body {
                GameUdpFrameBody::Registered { dst_id: 1, mhg1 } => {
                    assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 1);
                    saw_auth_prim = true;
                }
                GameUdpFrameBody::InlineAddr { addr, mhg1 } if addr == eif_addr => {
                    assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 1);
                    saw_eif_prim = true;
                }
                other => panic!("unexpected primary staggered frame: {other:?}"),
            }
        }
        assert!(saw_auth_prim && saw_eif_prim);

        // Migrate SAME socket keeping `StaggeredBurst` UNCHANGED, withdrawing EIF!
        let acc_s2 = open_test_session(
            &client_s,
            relay_stag.local_addr(),
            token,
            22005,
            Some(auth_addr),
            GAME_FEAT_STAGGERED_BURST,
        )
        .await;
        assert!(acc_s2.is_ok());
        assert_eq!(acc_s2.session_id, acc_s1.session_id);
        assert_eq!(acc_s2.accepted_features, GAME_FEAT_STAGGERED_BURST);

        // Wait past the 40 ms stagger window: ONLY `srv_auth`'s staggered duplicate may arrive!
        let mut auth_stagger_dups = 0usize;
        let stag_until = Instant::now() + Duration::from_millis(85);
        while Instant::now() < stag_until {
            let rem = stag_until.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, client_s.recv_from(&mut rb)).await {
                Ok(Ok((n, _))) => match decode_game_udp_frame(&rb[..n]).unwrap().body {
                    GameUdpFrameBody::Registered { dst_id: 1, mhg1 } => {
                        assert_eq!(GameFecHeader::decode(mhg1).unwrap().0.mode, 1);
                        auth_stagger_dups += 1;
                    }
                    GameUdpFrameBody::InlineAddr { addr, .. } if addr == eif_addr => {
                        panic!("unsolicited EIF staggered duplicate leaked after EIF withdrawal!");
                    }
                    other => panic!("unexpected post-withdrawal staggered frame: {other:?}"),
                },
                Ok(Err(e)) => panic!("recv_from error: {e}"),
                Err(_) => break,
            }
        }
        assert_eq!(
            auth_stagger_dups, 1,
            "authorized peer's staggered duplicate MUST still be delivered after EIF withdrawal"
        );
        relay_stag.stop().await;

        // Part C: Defensive rechecks directly inside `flush_overdue_downlink_groups` and
        // `drain_due_staggered_packets` drop unauthorized endpoints when `allow_eif == false`!
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        let state_def = SharedRelayState::new(1024 * 1024);
        let id_by_dest: HashMap<SocketAddr, u16> = HashMap::new();
        let mut contacted = BoundedPeerSet::new(8);
        contacted.touch_or_insert(auth_addr, &id_by_dest);

        let mut encs_def: HashMap<SocketAddr, EndpointDownlinkEncoder> = HashMap::new();
        let mut ep_unauth = EndpointDownlinkEncoder::with_state(
            GameFecMode::rs_parity(4, 2).unwrap(),
            10,
            5,
            1,
        );
        ep_unauth.encoder.encode_into(b"u0", |_| {}).unwrap();
        ep_unauth.encoder.encode_into(b"u1", |_| {}).unwrap();
        ep_unauth.tail_deadline = Some(tokio::time::Instant::now() - Duration::from_millis(5));
        encs_def.insert(eif_addr, ep_unauth);

        let mut dl_slots: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::with_capacity(256));
        let mut tx_scratch = Vec::with_capacity(256);
        let exp_def = flush_overdue_downlink_groups(
            tokio::time::Instant::now(),
            Instant::now() + Duration::from_secs(5),
            false,
            &mut encs_def,
            &id_by_dest,
            &contacted,
            &relay_sock,
            peer_addr,
            55,
            &mut dl_slots,
            &mut tx_scratch,
            &state_def,
        )
        .await;
        assert!(!exp_def);
        assert_eq!(state_def.total_downlink_packets.load(Ordering::Relaxed), 0);
        let ep_after = encs_def.get(&eif_addr).unwrap();
        assert!(!ep_after.encoder.has_pending_fec_group());
        assert_eq!(ep_after.next_seq(), 12);

        let mut stag_def = RelayStaggeredQueue::new(8, 5_000);
        assert!(stag_def.enqueue(0, 1, peer_addr, eif_addr, vec![0xEE; 32]));
        assert!(stag_def.enqueue(0, 1, peer_addr, auth_addr, vec![0xAA; 32]));
        assert_eq!(stag_def.len(), 2);
        let exp_stag_def = drain_due_staggered_packets(
            10,
            Instant::now() + Duration::from_secs(5),
            false,
            &id_by_dest,
            &contacted,
            &mut stag_def,
            &relay_sock,
            &state_def,
        )
        .await;
        assert!(!exp_stag_def);
        assert_eq!(
            state_def.total_downlink_packets.load(Ordering::Relaxed),
            1,
            "drain_due_staggered_packets MUST emit ONLY authorized endpoint and drop unauthorized EIF copy"
        );
        assert!(stag_def.is_empty());
    }

    #[tokio::test]
    async fn p0_control_ownership_rejects_unauthorized_close_and_mutations_and_public_open_guard() {
        // 1. Verify overlay/loopback transport guard helper
        assert!(is_loopback_or_overlay_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_loopback_or_overlay_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_loopback_or_overlay_ip("100.64.12.34".parse().unwrap()));
        assert!(is_loopback_or_overlay_ip("fd72:6f6f:6d6c::1".parse().unwrap()));
        assert!(!is_loopback_or_overlay_ip("203.0.113.5".parse().unwrap()));
        assert!(!is_loopback_or_overlay_ip("8.8.8.8".parse().unwrap()));

        // 2. Verify a different socket CANNOT close or mutate another client's session by session_id alone!
        let token = [0xD1u8; 32];
        let (auth, router) = test_auth_and_router(&token);
        let relay = GameRelayServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
            .await
            .unwrap();
        let relay_addr = relay.local_addr();

        let game_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let game_addr = game_srv.local_addr().unwrap();

        let owner = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc = open_test_session(&owner, relay_addr, token, 4401, Some(game_addr), 0).await;
        assert!(acc.is_ok());
        assert_eq!(relay.stats().active_sessions, 1);

        // Attacker tries CloseSession, RegisterDest, SetDownlinkFec, DownlinkTelemetry with stolen session_id!
        for msg in [
            GameControlMsg::CloseSession {
                session_id: acc.session_id,
                reason: 0,
            },
            GameControlMsg::SetDownlinkFec {
                session_id: acc.session_id,
                policy: GameFecPolicy::XorParity(2),
            },
            GameControlMsg::RegisterDest(RegisterDestV1 {
                session_id: acc.session_id,
                dst_id: 9,
                destination: game_addr,
            }),
            GameControlMsg::DownlinkTelemetry {
                session_id: acc.session_id,
                telemetry: DownlinkTelemetryV1::default(),
            },
        ] {
            attacker
                .send_to(&msg.encode().unwrap(), relay_addr)
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Session MUST still be alive and forwarding owner traffic!
        assert_eq!(
            relay.stats().active_sessions,
            1,
            "unauthorized CloseSession from non-owner socket MUST be ignored"
        );
        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"owner-still-alive", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        owner.send_to(&wire, relay_addr).await.unwrap();
        let mut rb = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_millis(300), game_srv.recv_from(&mut rb))
            .await
            .expect("owner session must remain alive after attacker CloseSession")
            .unwrap();
        assert_eq!(&rb[..n], b"owner-still-alive");

        // Owner CloseSession tears down cleanly.
        owner
            .send_to(
                &GameControlMsg::CloseSession {
                    session_id: acc.session_id,
                    reason: 0,
                }
                .encode()
                .unwrap(),
                relay_addr,
            )
            .await
            .unwrap();
        for _ in 0..40 {
            if relay.stats().active_sessions == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(relay.stats().active_sessions, 0);
        relay.stop().await;
    }

    #[tokio::test]
    async fn p0_entry_to_exit_and_hybrid_to_remote_exit_authenticated_udp_transit() {
        use crate::ingress::IngressNodeRole;

        let token = [0xE2u8; 32];
        let (exit_auth, exit_router) = test_auth_and_router(&token);
        let exit_relay = GameRelayServer::start(
            "127.0.0.1:0".parse().unwrap(),
            exit_auth,
            exit_router,
        )
        .await
        .unwrap();
        let exit_addr = exit_relay.local_addr();

        // Build an Entry-only node with transit map pointing to `exit-jp-01` -> `exit_addr`
        let (entry_auth, _) = test_auth_and_router(&token);
        let transit_map = Arc::new(RwLock::new(HashMap::from([(
            "exit-jp-01".to_string(),
            exit_addr,
        )])));
        let entry_router = IngressRouter::new(
            IngressNodeRole::Entry {
                node_id: "entry-gz-01".to_string(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec!["1.1.1.1:53".to_string()],
        );
        let entry_cfg = GameRelayConfig {
            transit_exit_game_endpoints: Some(Arc::clone(&transit_map)),
            ..GameRelayConfig::default()
        };
        let entry_relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            entry_auth,
            entry_router,
            entry_cfg,
        )
        .await
        .unwrap();
        let entry_addr = entry_relay.local_addr();

        // Real UDP game echo server
        let game_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let game_addr = game_srv.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. Entry-only node MUST reject empty `requested_exit` (never grant local Internet egress!)
        let empty_open = GameControlMsg::OpenGame(OpenGameV1 {
            version: 1,
            credential_revision: 3,
            user_token: token,
            device_id: "pc-01".into(),
            requested_exit: String::new(),
            mapping_id: 5001,
            addr_family_v6: false,
            initial_destination: Some(game_addr),
            requested_features: GAME_FEAT_RS_FEC,
            requested_max_payload: 1312,
        });
        client
            .send_to(&empty_open.encode().unwrap(), entry_addr)
            .await
            .unwrap();
        let mut rb = [0u8; 1024];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut rb))
            .await
            .unwrap()
            .unwrap();
        match GameControlMsg::decode(&rb[..n]).unwrap() {
            GameControlMsg::GameAccept(a) => assert_eq!(a.status, GAME_STATUS_EXIT_DENIED),
            other => panic!("expected EXIT_DENIED, got {other:?}"),
        }

        // 2. Entry-only -> Exit authenticated transit: succeeds, preserves Entry `relay_udp_port`,
        //    Exit owns the Internet egress socket, and bidirectional MHG1 traffic flows end-to-end!
        let acc = open_test_session(
            &client,
            entry_addr,
            token,
            5002,
            Some(game_addr),
            GAME_FEAT_RS_FEC | GAME_FEAT_KEEPALIVE,
        )
        .await;
        assert!(acc.is_ok(), "Entry->Exit OpenGame must succeed: {acc:?}");
        assert_eq!(
            acc.relay_udp_port,
            entry_addr.port(),
            "Entry transit MUST preserve client-facing Entry relay_udp_port"
        );
        assert_eq!(entry_relay.stats().active_sessions, 1);
        assert_eq!(exit_relay.stats().active_sessions, 1);

        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut wire = Vec::new();
        enc.encode_into(b"via-entry-transit", |m| {
            encode_game_udp_into(acc.session_id, 1, m, &mut wire).unwrap();
        })
        .unwrap();
        client.send_to(&wire, entry_addr).await.unwrap();

        let (gn, egress_src) =
            tokio::time::timeout(Duration::from_secs(1), game_srv.recv_from(&mut rb))
                .await
                .expect("Exit must deliver Entry-transited datagram to game server")
                .unwrap();
        assert_eq!(&rb[..gn], b"via-entry-transit");
        assert_eq!(
            egress_src.port(),
            acc.public_bind_port,
            "Exit owns the Internet egress UDP socket"
        );

        // Downlink reply: game_srv -> Exit -> Entry -> client!
        game_srv
            .send_to(b"reply-from-game-via-exit-entry", egress_src)
            .await
            .unwrap();
        let (dn, dsrc) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut rb))
            .await
            .expect("client must receive downlink reply via Entry")
            .unwrap();
        assert_eq!(dsrc, entry_addr);
        match decode_game_udp_frame(&rb[..dn]).unwrap().body {
            GameUdpFrameBody::Registered { dst_id: 1, mhg1 } => {
                let mut dec = GameFecDecoder::new();
                let pkts = dec.decode_packet(mhg1).unwrap();
                assert_eq!(pkts[0].payload, b"reply-from-game-via-exit-entry");
            }
            other => panic!("expected Registered downlink frame, got {other:?}"),
        }

        // CloseSession propagates Entry -> Exit cleanly tearing down BOTH relays!
        client
            .send_to(
                &GameControlMsg::CloseSession {
                    session_id: acc.session_id,
                    reason: 0,
                }
                .encode()
                .unwrap(),
                entry_addr,
            )
            .await
            .unwrap();
        for _ in 0..40 {
            if entry_relay.stats().active_sessions == 0 && exit_relay.stats().active_sessions == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(entry_relay.stats().active_sessions, 0);
        assert_eq!(exit_relay.stats().active_sessions, 0);

        // 3. Hybrid node (`exit-sg-01`) forwards remote `exit-jp-01` via transit (NEVER rejecting!)
        let (hyb_auth, _) = test_auth_and_router(&token);
        let hyb_router = IngressRouter::new(
            IngressNodeRole::Hybrid {
                node_id: "exit-sg-01".to_string(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec!["1.1.1.1:53".to_string()],
        );
        let hyb_relay = GameRelayServer::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            hyb_auth,
            hyb_router,
            GameRelayConfig {
                transit_exit_game_endpoints: Some(transit_map),
                ..GameRelayConfig::default()
            },
        )
        .await
        .unwrap();
        let hyb_addr = hyb_relay.local_addr();
        let client_hyb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acc_hyb =
            open_test_session(&client_hyb, hyb_addr, token, 5003, Some(game_addr), 0).await;
        assert!(acc_hyb.is_ok(), "Hybrid->Remote Exit transit must succeed");
        assert_eq!(acc_hyb.relay_udp_port, hyb_addr.port());

        hyb_relay.stop().await;
        entry_relay.stop().await;
        exit_relay.stop().await;
    }
}
