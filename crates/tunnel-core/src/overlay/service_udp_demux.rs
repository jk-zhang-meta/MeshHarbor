// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Shared bidirectional `ServiceUdpDemux` owned by [`super::runtime::OverlayRuntime`].
//!
//! Enforces strict overlay-peer identity isolation on BOTH ingress and egress:
//! - **Ingress**: Routes verified overlay UDP datagrams by
//!   `(tenant_id, authenticated_peer_agent_id, overlay_peer_epoch, internal_service_port)`
//!   into registered service channels tagged with an immutable [`PeerBinding`].
//! - **Authenticated Egress**: Registered services NEVER inject raw IPs or arbitrary
//!   destination ports into `SplitTun`. Return datagrams flow exclusively through a
//!   scoped [`DemuxTxHandle`] immutably bound to one [`PeerBinding`]; `overlay/runtime.rs`
//!   re-verifies `overlay_peer_epoch` and active `(tenant_id, peer_agent_id)` membership
//!   before encapsulating and sending over the peer's active carrier.
//! - **Deterministic Teardown & Admission**: Peer disconnect, org removal, revocation,
//!   or account logout increments `overlay_peer_epoch`, closes all associated
//!   [`DemuxTxHandle`] channels, drops queued datagrams immediately, and frees
//!   `max_transport_conns_node` admission slots.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use bytes::Bytes;
use meshharbor_id::ObjectId;
use tokio::sync::{Notify, mpsc};

/// Dedicated internal overlay UDP service port for interactive session QUIC.
/// Distinct from Quick Drop TCP `:19092`, local web `:19090`, local HTTP `:19091`,
/// SSH TCP `:22`, and `p2pctl` TCP `:41642`.
pub const SESSION_QUIC_UDP_PORT: u16 = 19094;

/// Synthetic `ServiceInterceptRule::service_id` marker tagging packets intercepted
/// for internal overlay UDP services (isolated from user-configured Service VIPs).
pub const INTERNAL_OVERLAY_UDP_SERVICE_ID: &str = "__meshharbor_internal_overlay_udp__";

/// Default node-wide admission ceiling for active demuxed transport connections
/// (matches `NodeSessionResourceEnvelope::compact_vps().max_transport_conns_node`).
pub const DEFAULT_MAX_TRANSPORT_CONNS_NODE: usize = 32;

/// Default per-service bounded ingress channel capacity.
pub const DEFAULT_INGRESS_QUEUE_CAP: usize = 256;

/// Default per-handle bounded egress datagram queue capacity.
pub const DEFAULT_EGRESS_QUEUE_CAP: usize = 256;

/// Maximum single IPv4 UDP datagram payload size.
pub const MAX_OVERLAY_UDP_PAYLOAD_BYTES: usize = 65_507;

/// Immutable authenticated identity binding attached to every ingress datagram
/// and every scoped outbound [`DemuxTxHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerBinding {
    pub tenant_id: ObjectId,
    pub peer_agent_id: ObjectId,
    pub overlay_peer_epoch: u64,
    pub local_service_port: u16,
}

/// Cause recorded when `overlay/runtime.rs` tears down peer or tenant transport state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeardownReason {
    PeerDisconnected,
    OrgRemoved,
    PeerRevoked,
    AccountLoggedOut,
    RuntimeShutdown,
}

/// Typed admission, epoch-fencing, and channel errors for [`ServiceUdpDemux`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DemuxError {
    #[error("service port must be non-zero")]
    ZeroPort,
    #[error("internal overlay UDP service port {0} is already registered")]
    ServicePortAlreadyRegistered(u16),
    #[error("internal overlay UDP service port {0} is not registered")]
    ServicePortNotRegistered(u16),
    #[error("peer {peer_agent_id} in tenant {tenant_id} is not active")]
    PeerNotActive {
        tenant_id: ObjectId,
        peer_agent_id: ObjectId,
    },
    #[error("stale overlay_peer_epoch: handle bound to {binding_epoch}, current is {current_epoch}")]
    StalePeerEpoch {
        binding_epoch: u64,
        current_epoch: u64,
    },
    #[error("demux tx handle is closed")]
    HandleClosed,
    #[error("demux queue is full")]
    QueueFull,
    #[error("node transport connection admission limit reached ({active}/{limit})")]
    AdmissionLimitExceeded { active: usize, limit: usize },
    #[error("UDP payload {len} bytes exceeds maximum {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },
}

/// Verified inbound overlay UDP datagram delivered to a registered service.
#[derive(Debug, Clone)]
pub struct DemuxIngressDatagram {
    pub binding: PeerBinding,
    pub remote_port: u16,
    pub is_v6: bool,
    pub payload: Bytes,
    /// Scoped egress handle immutably bound to `binding` and `(remote_port, is_v6)`.
    pub reply_tx: DemuxTxHandle,
}

/// Authenticated outbound datagram ready for `overlay/runtime.rs` to encapsulate
/// and inject into `SplitTun::raw_out_tx()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundVerifiedPacket {
    pub binding: PeerBinding,
    pub peer_overlay_ip: Ipv4Addr,
    pub remote_port: u16,
    pub is_v6: bool,
    pub payload: Bytes,
}

/// Summary returned by deterministic teardown operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TeardownReport {
    pub peers_torn_down: usize,
    pub handles_closed: usize,
    pub queued_datagrams_dropped: usize,
    pub new_epoch: Option<u64>,
}

/// Atomic telemetry snapshot exported by [`ServiceUdpDemux`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServiceUdpDemuxStatsSnapshot {
    pub ingress_delivered: u64,
    pub ingress_rejected_unknown_peer: u64,
    pub ingress_rejected_unregistered_port: u64,
    pub ingress_rejected_admission: u64,
    pub ingress_dropped_backpressure: u64,
    pub egress_enqueued: u64,
    pub egress_sent: u64,
    pub egress_rejected_stale_epoch: u64,
    pub egress_rejected_closed: u64,
    pub egress_dropped_on_teardown: u64,
    pub active_transport_conns: usize,
    pub max_transport_conns_node: usize,
}

#[derive(Debug, Default)]
struct DemuxStats {
    ingress_delivered: AtomicU64,
    ingress_rejected_unknown_peer: AtomicU64,
    ingress_rejected_unregistered_port: AtomicU64,
    ingress_rejected_admission: AtomicU64,
    ingress_dropped_backpressure: AtomicU64,
    egress_enqueued: AtomicU64,
    egress_sent: AtomicU64,
    egress_rejected_stale_epoch: AtomicU64,
    egress_rejected_closed: AtomicU64,
    egress_dropped_on_teardown: AtomicU64,
    active_transport_conns: AtomicUsize,
}

#[derive(Debug, Clone)]
struct PeerEntry {
    overlay_ip: Ipv4Addr,
    overlay_peer_epoch: u64,
    active: bool,
}

#[derive(Debug, Default)]
struct PeerDirectory {
    entries: HashMap<(ObjectId, ObjectId), PeerEntry>,
    /// Active `(tenant_id, overlay_ip) -> peer_agent_id` index for O(1) ingress lookup.
    ip_index: HashMap<(ObjectId, Ipv4Addr), ObjectId>,
}

struct ServiceSlot {
    ingress_tx: mpsc::Sender<DemuxIngressDatagram>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct HandleLookupKey {
    binding: PeerBinding,
    remote_port: u16,
    is_v6: bool,
}

struct DemuxTxSlot {
    slot_id: u64,
    binding: PeerBinding,
    remote_port: u16,
    is_v6: bool,
    closed: AtomicBool,
    released_from_admission: AtomicBool,
    queue_cap: usize,
    queue: Mutex<VecDeque<Bytes>>,
    space_notify: Notify,
}

impl DemuxTxSlot {
    fn queued_len(&self) -> usize {
        self.queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn close_and_drop_queued(&self) -> usize {
        self.closed.store(true, Ordering::Release);
        let dropped = {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            let n = q.len();
            q.clear();
            n
        };
        self.space_notify.notify_waiters();
        dropped
    }
}

struct DemuxHandleToken {
    slot: Arc<DemuxTxSlot>,
    demux: Weak<ServiceUdpDemux>,
}

impl Drop for DemuxHandleToken {
    fn drop(&mut self) {
        if let Some(demux) = self.demux.upgrade() {
            demux.on_handle_token_dropped(&self.slot);
        }
    }
}

/// Scoped outbound handle immutably bound to one [`PeerBinding`] and remote UDP port.
///
/// Registered services NEVER supply destination IPs or override peer/tenant identity;
/// `overlay/runtime.rs` resolves the peer's authenticated overlay IP and re-verifies
/// `overlay_peer_epoch` before injecting packets into `SplitTun`.
#[derive(Clone)]
pub struct DemuxTxHandle {
    token: Arc<DemuxHandleToken>,
}

impl std::fmt::Debug for DemuxTxHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemuxTxHandle")
            .field("binding", &self.token.slot.binding)
            .field("remote_port", &self.token.slot.remote_port)
            .field("is_v6", &self.token.slot.is_v6)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl DemuxTxHandle {
    pub fn binding(&self) -> PeerBinding {
        self.token.slot.binding
    }

    pub fn remote_port(&self) -> u16 {
        self.token.slot.remote_port
    }

    pub fn is_v6(&self) -> bool {
        self.token.slot.is_v6
    }

    pub fn is_closed(&self) -> bool {
        self.token.slot.closed.load(Ordering::Acquire)
            || self.token.demux.upgrade().is_none()
    }

    pub fn queued_len(&self) -> usize {
        self.token.slot.queued_len()
    }

    /// Explicitly close this handle, drop any queued datagrams, and free its admission slot.
    pub fn close(&self) {
        if let Some(demux) = self.token.demux.upgrade() {
            demux.close_slot(self.token.slot.slot_id);
        } else {
            self.token.slot.close_and_drop_queued();
        }
    }

    /// Non-blocking authenticated enqueue bound strictly to `self.binding()`.
    pub fn try_send(&self, payload: Bytes) -> Result<(), DemuxError> {
        if payload.len() > MAX_OVERLAY_UDP_PAYLOAD_BYTES {
            return Err(DemuxError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_OVERLAY_UDP_PAYLOAD_BYTES,
            });
        }
        let Some(demux) = self.token.demux.upgrade() else {
            return Err(DemuxError::HandleClosed);
        };
        demux.enqueue_from_slot(&self.token.slot, payload)
    }

    /// Async authenticated enqueue waiting for queue space unless closed or torn down.
    pub async fn send(&self, payload: Bytes) -> Result<(), DemuxError> {
        if payload.len() > MAX_OVERLAY_UDP_PAYLOAD_BYTES {
            return Err(DemuxError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_OVERLAY_UDP_PAYLOAD_BYTES,
            });
        }
        loop {
            let notified = self.token.slot.space_notify.notified();
            match self.try_send(payload.clone()) {
                Ok(()) => return Ok(()),
                Err(DemuxError::QueueFull) => {
                    if self.is_closed() {
                        return Err(DemuxError::HandleClosed);
                    }
                    notified.await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[derive(Default)]
struct HandleRegistry {
    next_slot_id: u64,
    by_slot: HashMap<u64, Arc<DemuxTxSlot>>,
    tokens_by_key: HashMap<HandleLookupKey, (u64, Weak<DemuxHandleToken>)>,
    rr_order: VecDeque<u64>,
}

/// Shared bidirectional overlay UDP demultiplexer owned by [`super::runtime::OverlayRuntime`].
pub struct ServiceUdpDemux {
    max_transport_conns_node: usize,
    egress_queue_cap_per_handle: usize,
    services: RwLock<HashMap<u16, ServiceSlot>>,
    peers: RwLock<PeerDirectory>,
    handles: Mutex<HandleRegistry>,
    egress_notify: Notify,
    ports_changed_notify: Notify,
    shutdown: AtomicBool,
    stats: DemuxStats,
}

impl std::fmt::Debug for ServiceUdpDemux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceUdpDemux")
            .field("max_transport_conns_node", &self.max_transport_conns_node)
            .field("stats", &self.stats())
            .finish()
    }
}

impl ServiceUdpDemux {
    /// Construct a new demuxer enforcing `max_transport_conns_node` node-wide.
    pub fn new(max_transport_conns_node: usize) -> Arc<Self> {
        Self::with_queue_cap(max_transport_conns_node, DEFAULT_EGRESS_QUEUE_CAP)
    }

    pub fn with_queue_cap(
        max_transport_conns_node: usize,
        egress_queue_cap_per_handle: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_transport_conns_node: max_transport_conns_node.max(1),
            egress_queue_cap_per_handle: egress_queue_cap_per_handle.max(1),
            services: RwLock::new(HashMap::new()),
            peers: RwLock::new(PeerDirectory::default()),
            handles: Mutex::new(HandleRegistry::default()),
            egress_notify: Notify::new(),
            ports_changed_notify: Notify::new(),
            shutdown: AtomicBool::new(false),
            stats: DemuxStats::default(),
        })
    }

    pub fn max_transport_conns_node(&self) -> usize {
        self.max_transport_conns_node
    }

    /// Register one internal overlay UDP service port (e.g. [`SESSION_QUIC_UDP_PORT`]).
    pub fn register_service(
        self: &Arc<Self>,
        local_service_port: u16,
        ingress_queue_cap: usize,
    ) -> Result<mpsc::Receiver<DemuxIngressDatagram>, DemuxError> {
        if local_service_port == 0 {
            return Err(DemuxError::ZeroPort);
        }
        let mut services = self.services.write().unwrap_or_else(|e| e.into_inner());
        if services.contains_key(&local_service_port) {
            return Err(DemuxError::ServicePortAlreadyRegistered(local_service_port));
        }
        let (tx, rx) = mpsc::channel(ingress_queue_cap.max(1));
        services.insert(local_service_port, ServiceSlot { ingress_tx: tx });
        drop(services);
        self.ports_changed_notify.notify_waiters();
        Ok(rx)
    }

    /// Unregister an internal overlay UDP service port.
    pub fn unregister_service(&self, local_service_port: u16) {
        let removed = self
            .services
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&local_service_port)
            .is_some();
        if removed {
            self.ports_changed_notify.notify_waiters();
        }
    }

    /// Snapshot of currently registered internal overlay UDP service ports.
    pub fn registered_ports(&self) -> HashSet<u16> {
        self.services
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// Notify hook awaited by `overlay/runtime.rs` to keep `SplitTun`'s internal
    /// UDP port intercept set synchronized dynamically.
    pub fn ports_changed_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.ports_changed_notify.notified()
    }

    /// Mark `(tenant_id, peer_agent_id)` active with its authenticated `overlay_ip`.
    ///
    /// Preserves the existing `overlay_peer_epoch` if the peer is already active on
    /// the same overlay IP; otherwise activates it at the next strictly monotonic epoch.
    pub fn upsert_active_peer(
        &self,
        tenant_id: ObjectId,
        peer_agent_id: ObjectId,
        overlay_ip: Ipv4Addr,
    ) -> u64 {
        let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
        let peers_ref = &mut *peers;
        let key = (tenant_id, peer_agent_id);
        let epoch = match peers_ref.entries.get_mut(&key) {
            Some(entry) if entry.active && entry.overlay_ip == overlay_ip => {
                entry.overlay_peer_epoch
            }
            Some(entry) => {
                let old_ip = entry.overlay_ip;
                if peers_ref.ip_index.get(&(tenant_id, old_ip)) == Some(&peer_agent_id) {
                    peers_ref.ip_index.remove(&(tenant_id, old_ip));
                }
                if entry.active {
                    // Overlay IP reassigned while active -> bump epoch so old IP bindings invalidate.
                    entry.overlay_peer_epoch = entry.overlay_peer_epoch.saturating_add(1).max(1);
                }
                entry.overlay_ip = overlay_ip;
                entry.active = true;
                entry.overlay_peer_epoch
            }
            None => {
                let initial_epoch = 1u64;
                peers_ref.entries.insert(
                    key,
                    PeerEntry {
                        overlay_ip,
                        overlay_peer_epoch: initial_epoch,
                        active: true,
                    },
                );
                initial_epoch
            }
        };
        peers_ref
            .ip_index
            .insert((tenant_id, overlay_ip), peer_agent_id);
        epoch
    }

    /// Reconcile the full active peer set for one tenant against `overlay/runtime.rs`.
    /// Any previously active peer absent from `active_peers` is torn down deterministically.
    pub fn sync_active_peers(
        &self,
        tenant_id: ObjectId,
        active_peers: &HashMap<ObjectId, Ipv4Addr>,
    ) {
        let stale_peers: Vec<ObjectId> = {
            let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
            peers
                .entries
                .iter()
                .filter_map(|((tid, pid), entry)| {
                    if *tid == tenant_id && entry.active && !active_peers.contains_key(pid) {
                        Some(*pid)
                    } else {
                        None
                    }
                })
                .collect()
        };
        for pid in stale_peers {
            let _ = self.teardown_peer(tenant_id, pid, TeardownReason::PeerDisconnected);
        }
        for (&pid, &ip) in active_peers {
            let _ = self.upsert_active_peer(tenant_id, pid, ip);
        }
    }

    /// Current epoch of `(tenant_id, peer_agent_id)` if ever seen (even when torn down).
    pub fn peer_epoch(&self, tenant_id: ObjectId, peer_agent_id: ObjectId) -> Option<u64> {
        self.peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(&(tenant_id, peer_agent_id))
            .map(|e| e.overlay_peer_epoch)
    }

    /// Resolve an authenticated source overlay IP inside `tenant_id` to `(peer_agent_id, epoch)`.
    pub fn lookup_active_peer_by_ip(
        &self,
        tenant_id: ObjectId,
        src_overlay_ip: Ipv4Addr,
    ) -> Option<(ObjectId, u64)> {
        let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
        let peer_id = *peers.ip_index.get(&(tenant_id, src_overlay_ip))?;
        let entry = peers.entries.get(&(tenant_id, peer_id))?;
        if entry.active && entry.overlay_ip == src_overlay_ip {
            Some((peer_id, entry.overlay_peer_epoch))
        } else {
            None
        }
    }

    /// Mint or reuse a scoped outbound [`DemuxTxHandle`] immutably bound to the peer's
    /// active verified [`PeerBinding`] while enforcing `max_transport_conns_node`.
    pub fn open_outbound_handle(
        self: &Arc<Self>,
        tenant_id: ObjectId,
        peer_agent_id: ObjectId,
        local_service_port: u16,
        remote_port: u16,
        is_v6: bool,
    ) -> Result<DemuxTxHandle, DemuxError> {
        if local_service_port == 0 || remote_port == 0 {
            return Err(DemuxError::ZeroPort);
        }
        if !self
            .services
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&local_service_port)
        {
            return Err(DemuxError::ServicePortNotRegistered(local_service_port));
        }
        let epoch = {
            let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
            match peers.entries.get(&(tenant_id, peer_agent_id)) {
                Some(entry) if entry.active => entry.overlay_peer_epoch,
                _ => {
                    return Err(DemuxError::PeerNotActive {
                        tenant_id,
                        peer_agent_id,
                    });
                }
            }
        };
        let binding = PeerBinding {
            tenant_id,
            peer_agent_id,
            overlay_peer_epoch: epoch,
            local_service_port,
        };
        self.acquire_or_reuse_handle(binding, remote_port, is_v6)
    }

    /// Route an authenticated inbound overlay UDP datagram resolved by `src_overlay_ip`.
    pub fn dispatch_ingress_by_ip(
        self: &Arc<Self>,
        tenant_id: ObjectId,
        src_overlay_ip: Ipv4Addr,
        local_service_port: u16,
        remote_port: u16,
        is_v6: bool,
        payload: Bytes,
    ) -> Result<(), DemuxError> {
        let Some((peer_agent_id, _epoch)) = self.lookup_active_peer_by_ip(tenant_id, src_overlay_ip)
        else {
            self.stats
                .ingress_rejected_unknown_peer
                .fetch_add(1, Ordering::Relaxed);
            return Err(DemuxError::PeerNotActive {
                tenant_id,
                peer_agent_id: ObjectId::from_bytes([0; 12]),
            });
        };
        self.dispatch_ingress(
            tenant_id,
            peer_agent_id,
            local_service_port,
            remote_port,
            is_v6,
            payload,
        )
    }

    /// Route an authenticated inbound overlay UDP datagram by explicit verified
    /// `(tenant_id, peer_agent_id, local_service_port)`.
    pub fn dispatch_ingress(
        self: &Arc<Self>,
        tenant_id: ObjectId,
        peer_agent_id: ObjectId,
        local_service_port: u16,
        remote_port: u16,
        is_v6: bool,
        payload: Bytes,
    ) -> Result<(), DemuxError> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(DemuxError::HandleClosed);
        }
        if payload.len() > MAX_OVERLAY_UDP_PAYLOAD_BYTES {
            return Err(DemuxError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_OVERLAY_UDP_PAYLOAD_BYTES,
            });
        }
        let epoch = {
            let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
            match peers.entries.get(&(tenant_id, peer_agent_id)) {
                Some(entry) if entry.active => entry.overlay_peer_epoch,
                _ => {
                    self.stats
                        .ingress_rejected_unknown_peer
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(DemuxError::PeerNotActive {
                        tenant_id,
                        peer_agent_id,
                    });
                }
            }
        };
        let tx = {
            let services = self.services.read().unwrap_or_else(|e| e.into_inner());
            match services.get(&local_service_port) {
                Some(slot) => slot.ingress_tx.clone(),
                None => {
                    self.stats
                        .ingress_rejected_unregistered_port
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(DemuxError::ServicePortNotRegistered(local_service_port));
                }
            }
        };
        let binding = PeerBinding {
            tenant_id,
            peer_agent_id,
            overlay_peer_epoch: epoch,
            local_service_port,
        };
        let reply_tx = match self.acquire_or_reuse_handle(binding, remote_port, is_v6) {
            Ok(h) => h,
            Err(err @ DemuxError::AdmissionLimitExceeded { .. }) => {
                self.stats
                    .ingress_rejected_admission
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
            Err(e) => return Err(e),
        };
        let dgram = DemuxIngressDatagram {
            binding,
            remote_port,
            is_v6,
            payload,
            reply_tx,
        };
        match tx.try_send(dgram) {
            Ok(()) => {
                self.stats.ingress_delivered.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats
                    .ingress_dropped_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                Err(DemuxError::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(DemuxError::HandleClosed),
        }
    }

    /// Deterministically tear down one peer: increment `overlay_peer_epoch`, mark
    /// inactive, close all associated [`DemuxTxHandle`] channels, immediately drop
    /// queued outbound datagrams, and release admission slots.
    pub fn teardown_peer(
        &self,
        tenant_id: ObjectId,
        peer_agent_id: ObjectId,
        _reason: TeardownReason,
    ) -> TeardownReport {
        let new_epoch = {
            let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
            let peers_ref = &mut *peers;
            if let Some(entry) = peers_ref.entries.get_mut(&(tenant_id, peer_agent_id)) {
                let ip = entry.overlay_ip;
                if peers_ref.ip_index.get(&(tenant_id, ip)) == Some(&peer_agent_id) {
                    peers_ref.ip_index.remove(&(tenant_id, ip));
                }
                entry.active = false;
                entry.overlay_peer_epoch = entry.overlay_peer_epoch.saturating_add(1).max(1);
                Some(entry.overlay_peer_epoch)
            } else {
                None
            }
        };
        let (handles_closed, queued_datagrams_dropped) = self.purge_handles(|slot| {
            slot.binding.tenant_id == tenant_id && slot.binding.peer_agent_id == peer_agent_id
        });
        TeardownReport {
            peers_torn_down: usize::from(new_epoch.is_some()),
            handles_closed,
            queued_datagrams_dropped,
            new_epoch,
        }
    }

    /// Deterministically tear down EVERY peer belonging to `tenant_id` (org removal,
    /// account logout, or tenant runtime shutdown).
    pub fn teardown_tenant(
        &self,
        tenant_id: ObjectId,
        _reason: TeardownReason,
    ) -> TeardownReport {
        let mut peers_torn_down = 0usize;
        {
            let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
            let peers_ref = &mut *peers;
            let keys: Vec<(ObjectId, ObjectId)> = peers_ref
                .entries
                .keys()
                .copied()
                .filter(|(tid, _)| *tid == tenant_id)
                .collect();
            for key in keys {
                if let Some(entry) = peers_ref.entries.get_mut(&key) {
                    let ip = entry.overlay_ip;
                    if peers_ref.ip_index.get(&(tenant_id, ip)) == Some(&key.1) {
                        peers_ref.ip_index.remove(&(tenant_id, ip));
                    }
                    entry.active = false;
                    entry.overlay_peer_epoch = entry.overlay_peer_epoch.saturating_add(1).max(1);
                    peers_torn_down += 1;
                }
            }
        }
        let (handles_closed, queued_datagrams_dropped) =
            self.purge_handles(|slot| slot.binding.tenant_id == tenant_id);
        TeardownReport {
            peers_torn_down,
            handles_closed,
            queued_datagrams_dropped,
            new_epoch: None,
        }
    }

    /// Deterministically tear down every peer across all tenants and wake waiters.
    pub fn teardown_all(&self, _reason: TeardownReason) -> TeardownReport {
        self.shutdown.store(true, Ordering::Release);
        let mut peers_torn_down = 0usize;
        {
            let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
            peers.ip_index.clear();
            for entry in peers.entries.values_mut() {
                entry.active = false;
                entry.overlay_peer_epoch = entry.overlay_peer_epoch.saturating_add(1).max(1);
                peers_torn_down += 1;
            }
        }
        let (handles_closed, queued_datagrams_dropped) = self.purge_handles(|_| true);
        self.egress_notify.notify_waiters();
        TeardownReport {
            peers_torn_down,
            handles_closed,
            queued_datagrams_dropped,
            new_epoch: None,
        }
    }

    /// Pop the next authenticated outbound datagram, re-verifying `overlay_peer_epoch`
    /// and active `(tenant_id, peer_agent_id)` membership right before returning.
    pub fn try_next_verified_outbound(&self) -> Option<OutboundVerifiedPacket> {
        loop {
            let popped = {
                let mut reg = self.handles.lock().unwrap_or_else(|e| e.into_inner());
                let n = reg.rr_order.len();
                let mut found: Option<(Arc<DemuxTxSlot>, Bytes)> = None;
                for _ in 0..n {
                    let Some(slot_id) = reg.rr_order.pop_front() else {
                        break;
                    };
                    let Some(slot) = reg.by_slot.get(&slot_id).cloned() else {
                        continue;
                    };
                    let (maybe_pkt, still_has_more) = {
                        let mut q = slot.queue.lock().unwrap_or_else(|e| e.into_inner());
                        let pkt = q.pop_front();
                        let more = !q.is_empty();
                        (pkt, more)
                    };
                    if let Some(pkt) = maybe_pkt {
                        slot.space_notify.notify_one();
                        if still_has_more || !slot.released_from_admission.load(Ordering::Acquire) {
                            reg.rr_order.push_back(slot_id);
                        } else {
                            reg.by_slot.remove(&slot_id);
                        }
                        found = Some((slot, pkt));
                        break;
                    } else if slot.released_from_admission.load(Ordering::Acquire)
                        || slot.closed.load(Ordering::Acquire)
                    {
                        reg.by_slot.remove(&slot_id);
                    } else {
                        reg.rr_order.push_back(slot_id);
                    }
                }
                found
            };

            let (slot, payload) = popped?;

            // Mandatory egress re-verification inside overlay/runtime.rs right before injection.
            if slot.closed.load(Ordering::Acquire) {
                self.stats
                    .egress_rejected_closed
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match self.verify_binding_live(&slot.binding) {
                Ok(peer_overlay_ip) => {
                    self.stats.egress_sent.fetch_add(1, Ordering::Relaxed);
                    return Some(OutboundVerifiedPacket {
                        binding: slot.binding,
                        peer_overlay_ip,
                        remote_port: slot.remote_port,
                        is_v6: slot.is_v6,
                        payload,
                    });
                }
                Err(_) => {
                    // Peer was revoked or its epoch changed while queued: close & drop immediately!
                    self.stats
                        .egress_rejected_stale_epoch
                        .fetch_add(1, Ordering::Relaxed);
                    let extra_dropped = slot.close_and_drop_queued();
                    if extra_dropped > 0 {
                        self.stats
                            .egress_dropped_on_teardown
                            .fetch_add(extra_dropped as u64, Ordering::Relaxed);
                    }
                    self.release_slot_admission(&slot);
                    continue;
                }
            }
        }
    }

    /// Async consumer owned by `overlay/runtime.rs`'s outbound egress pump.
    pub async fn next_verified_outbound(&self) -> Option<OutboundVerifiedPacket> {
        loop {
            let notified = self.egress_notify.notified();
            if let Some(pkt) = self.try_next_verified_outbound() {
                return Some(pkt);
            }
            if self.shutdown.load(Ordering::Acquire) {
                return None;
            }
            notified.await;
        }
    }

    /// Snapshot of all atomic ingress/egress/admission counters.
    pub fn stats(&self) -> ServiceUdpDemuxStatsSnapshot {
        ServiceUdpDemuxStatsSnapshot {
            ingress_delivered: self.stats.ingress_delivered.load(Ordering::Relaxed),
            ingress_rejected_unknown_peer: self
                .stats
                .ingress_rejected_unknown_peer
                .load(Ordering::Relaxed),
            ingress_rejected_unregistered_port: self
                .stats
                .ingress_rejected_unregistered_port
                .load(Ordering::Relaxed),
            ingress_rejected_admission: self
                .stats
                .ingress_rejected_admission
                .load(Ordering::Relaxed),
            ingress_dropped_backpressure: self
                .stats
                .ingress_dropped_backpressure
                .load(Ordering::Relaxed),
            egress_enqueued: self.stats.egress_enqueued.load(Ordering::Relaxed),
            egress_sent: self.stats.egress_sent.load(Ordering::Relaxed),
            egress_rejected_stale_epoch: self
                .stats
                .egress_rejected_stale_epoch
                .load(Ordering::Relaxed),
            egress_rejected_closed: self.stats.egress_rejected_closed.load(Ordering::Relaxed),
            egress_dropped_on_teardown: self
                .stats
                .egress_dropped_on_teardown
                .load(Ordering::Relaxed),
            active_transport_conns: self.stats.active_transport_conns.load(Ordering::Acquire),
            max_transport_conns_node: self.max_transport_conns_node,
        }
    }

    /// Construct a detached test-only handle with an arbitrary forged [`PeerBinding`]
    /// to verify egress epoch/membership rejection even if an adversarial service
    /// holds a stale or spoofed binding.
    #[cfg(test)]
    pub(crate) fn forge_handle_for_test(
        self: &Arc<Self>,
        binding: PeerBinding,
        remote_port: u16,
        is_v6: bool,
    ) -> DemuxTxHandle {
        let slot = Arc::new(DemuxTxSlot {
            slot_id: u64::MAX - 1,
            binding,
            remote_port,
            is_v6,
            closed: AtomicBool::new(false),
            released_from_admission: AtomicBool::new(true),
            queue_cap: self.egress_queue_cap_per_handle,
            queue: Mutex::new(VecDeque::new()),
            space_notify: Notify::new(),
        });
        DemuxTxHandle {
            token: Arc::new(DemuxHandleToken {
                slot,
                demux: Arc::downgrade(self),
            }),
        }
    }

    fn verify_binding_live(&self, binding: &PeerBinding) -> Result<Ipv4Addr, DemuxError> {
        let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = peers
            .entries
            .get(&(binding.tenant_id, binding.peer_agent_id))
        else {
            return Err(DemuxError::PeerNotActive {
                tenant_id: binding.tenant_id,
                peer_agent_id: binding.peer_agent_id,
            });
        };
        if !entry.active {
            return Err(DemuxError::PeerNotActive {
                tenant_id: binding.tenant_id,
                peer_agent_id: binding.peer_agent_id,
            });
        }
        if entry.overlay_peer_epoch != binding.overlay_peer_epoch {
            return Err(DemuxError::StalePeerEpoch {
                binding_epoch: binding.overlay_peer_epoch,
                current_epoch: entry.overlay_peer_epoch,
            });
        }
        Ok(entry.overlay_ip)
    }

    fn acquire_or_reuse_handle(
        self: &Arc<Self>,
        binding: PeerBinding,
        remote_port: u16,
        is_v6: bool,
    ) -> Result<DemuxTxHandle, DemuxError> {
        let lookup = HandleLookupKey {
            binding,
            remote_port,
            is_v6,
        };
        let mut reg = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((slot_id, weak_tok)) = reg.tokens_by_key.get(&lookup) {
            if let Some(tok) = weak_tok.upgrade()
                && !tok.slot.closed.load(Ordering::Acquire)
            {
                return Ok(DemuxTxHandle { token: tok });
            }
            let dead_id = *slot_id;
            reg.tokens_by_key.remove(&lookup);
            if let Some(dead_slot) = reg.by_slot.get(&dead_id)
                && dead_slot.queued_len() == 0
            {
                reg.by_slot.remove(&dead_id);
            }
        }

        // Enforce `max_transport_conns_node` atomically before admitting a new slot.
        let active = self.stats.active_transport_conns.load(Ordering::Acquire);
        if active >= self.max_transport_conns_node {
            return Err(DemuxError::AdmissionLimitExceeded {
                active,
                limit: self.max_transport_conns_node,
            });
        }

        reg.next_slot_id = reg.next_slot_id.wrapping_add(1).max(1);
        let slot_id = reg.next_slot_id;
        let slot = Arc::new(DemuxTxSlot {
            slot_id,
            binding,
            remote_port,
            is_v6,
            closed: AtomicBool::new(false),
            released_from_admission: AtomicBool::new(false),
            queue_cap: self.egress_queue_cap_per_handle,
            queue: Mutex::new(VecDeque::new()),
            space_notify: Notify::new(),
        });
        let token = Arc::new(DemuxHandleToken {
            slot: Arc::clone(&slot),
            demux: Arc::downgrade(self),
        });
        self.stats
            .active_transport_conns
            .fetch_add(1, Ordering::AcqRel);
        reg.by_slot.insert(slot_id, slot);
        reg.tokens_by_key.insert(lookup, (slot_id, Arc::downgrade(&token)));
        reg.rr_order.push_back(slot_id);
        Ok(DemuxTxHandle { token })
    }

    fn enqueue_from_slot(&self, slot: &DemuxTxSlot, payload: Bytes) -> Result<(), DemuxError> {
        if self.shutdown.load(Ordering::Acquire) || slot.closed.load(Ordering::Acquire) {
            self.stats
                .egress_rejected_closed
                .fetch_add(1, Ordering::Relaxed);
            return Err(DemuxError::HandleClosed);
        }
        if let Err(err) = self.verify_binding_live(&slot.binding) {
            self.stats
                .egress_rejected_stale_epoch
                .fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }
        {
            let mut q = slot.queue.lock().unwrap_or_else(|e| e.into_inner());
            if slot.closed.load(Ordering::Acquire) {
                self.stats
                    .egress_rejected_closed
                    .fetch_add(1, Ordering::Relaxed);
                return Err(DemuxError::HandleClosed);
            }
            if q.len() >= slot.queue_cap {
                return Err(DemuxError::QueueFull);
            }
            q.push_back(payload);
        }
        self.stats.egress_enqueued.fetch_add(1, Ordering::Relaxed);
        self.egress_notify.notify_one();
        Ok(())
    }

    fn release_slot_admission(&self, slot: &DemuxTxSlot) {
        if !slot.released_from_admission.swap(true, Ordering::AcqRel) {
            self.stats
                .active_transport_conns
                .fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn on_handle_token_dropped(&self, slot: &DemuxTxSlot) {
        let lookup = HandleLookupKey {
            binding: slot.binding,
            remote_port: slot.remote_port,
            is_v6: slot.is_v6,
        };
        let mut reg = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        if reg
            .tokens_by_key
            .get(&lookup)
            .is_some_and(|(id, _)| *id == slot.slot_id)
        {
            reg.tokens_by_key.remove(&lookup);
        }
        self.release_slot_admission(slot);
        if slot.queued_len() == 0 {
            reg.by_slot.remove(&slot.slot_id);
        }
    }

    fn close_slot(&self, slot_id: u64) {
        let removed = {
            let mut reg = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            let slot = reg.by_slot.remove(&slot_id);
            if let Some(s) = &slot {
                let lookup = HandleLookupKey {
                    binding: s.binding,
                    remote_port: s.remote_port,
                    is_v6: s.is_v6,
                };
                if reg
                    .tokens_by_key
                    .get(&lookup)
                    .is_some_and(|(id, _)| *id == slot_id)
                {
                    reg.tokens_by_key.remove(&lookup);
                }
            }
            slot
        };
        if let Some(slot) = removed {
            let dropped = slot.close_and_drop_queued();
            if dropped > 0 {
                self.stats
                    .egress_dropped_on_teardown
                    .fetch_add(dropped as u64, Ordering::Relaxed);
            }
            self.release_slot_admission(&slot);
        }
    }

    fn purge_handles<F>(&self, predicate: F) -> (usize, usize)
    where
        F: Fn(&DemuxTxSlot) -> bool,
    {
        let mut to_close = Vec::new();
        {
            let mut reg = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            let matching_ids: Vec<u64> = reg
                .by_slot
                .iter()
                .filter_map(|(&id, slot)| predicate(slot).then_some(id))
                .collect();
            for id in matching_ids {
                if let Some(slot) = reg.by_slot.remove(&id) {
                    let lookup = HandleLookupKey {
                        binding: slot.binding,
                        remote_port: slot.remote_port,
                        is_v6: slot.is_v6,
                    };
                    if reg
                        .tokens_by_key
                        .get(&lookup)
                        .is_some_and(|(existing, _)| *existing == id)
                    {
                        reg.tokens_by_key.remove(&lookup);
                    }
                    to_close.push(slot);
                }
            }
            if !to_close.is_empty() {
                let reg_ref = &mut *reg;
                let by_slot = &reg_ref.by_slot;
                reg_ref.rr_order.retain(|id| by_slot.contains_key(id));
            }
        }
        let mut dropped_total = 0usize;
        for slot in &to_close {
            dropped_total += slot.close_and_drop_queued();
            self.release_slot_admission(slot);
        }
        if dropped_total > 0 {
            self.stats
                .egress_dropped_on_teardown
                .fetch_add(dropped_total as u64, Ordering::Relaxed);
        }
        (to_close.len(), dropped_total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(n: u8) -> ObjectId {
        ObjectId::from_bytes([n; 12])
    }

    #[tokio::test]
    async fn ingress_demux_isolates_by_tenant_peer_and_service_port() {
        let demux = ServiceUdpDemux::new(16);
        let mut quic_rx = demux
            .register_service(SESSION_QUIC_UDP_PORT, 16)
            .expect("register session quic port");
        let aux_port = 19095;
        let mut aux_rx = demux
            .register_service(aux_port, 16)
            .expect("register aux port");

        let tenant_a = oid(1);
        let tenant_b = oid(2);
        let peer_a = oid(10);
        let peer_b = oid(20);
        let ip_shared = Ipv4Addr::new(100, 64, 0, 10);

        // Same overlay IP in two distinct tenants resolves to completely isolated PeerBindings.
        let epoch_a = demux.upsert_active_peer(tenant_a, peer_a, ip_shared);
        let epoch_b = demux.upsert_active_peer(tenant_b, peer_b, ip_shared);
        assert_eq!(epoch_a, 1);
        assert_eq!(epoch_b, 1);

        demux
            .dispatch_ingress_by_ip(
                tenant_a,
                ip_shared,
                SESSION_QUIC_UDP_PORT,
                40001,
                false,
                Bytes::from_static(b"hello-tenant-a"),
            )
            .unwrap();
        demux
            .dispatch_ingress_by_ip(
                tenant_b,
                ip_shared,
                aux_port,
                40002,
                false,
                Bytes::from_static(b"hello-tenant-b"),
            )
            .unwrap();

        let msg_a = quic_rx.recv().await.unwrap();
        assert_eq!(msg_a.binding.tenant_id, tenant_a);
        assert_eq!(msg_a.binding.peer_agent_id, peer_a);
        assert_eq!(msg_a.binding.overlay_peer_epoch, 1);
        assert_eq!(msg_a.binding.local_service_port, SESSION_QUIC_UDP_PORT);
        assert_eq!(msg_a.remote_port, 40001);
        assert_eq!(msg_a.payload, Bytes::from_static(b"hello-tenant-a"));
        assert!(quic_rx.try_recv().is_err());

        let msg_b = aux_rx.recv().await.unwrap();
        assert_eq!(msg_b.binding.tenant_id, tenant_b);
        assert_eq!(msg_b.binding.peer_agent_id, peer_b);
        assert_eq!(msg_b.binding.local_service_port, aux_port);
        assert_eq!(msg_b.payload, Bytes::from_static(b"hello-tenant-b"));

        // Unregistered port & unknown tenant/IP are rejected fail-closed.
        let err_port = demux.dispatch_ingress_by_ip(
            tenant_a,
            ip_shared,
            19092,
            40001,
            false,
            Bytes::from_static(b"nope"),
        );
        assert_eq!(err_port, Err(DemuxError::ServicePortNotRegistered(19092)));

        let err_unknown = demux.dispatch_ingress_by_ip(
            oid(99),
            ip_shared,
            SESSION_QUIC_UDP_PORT,
            40001,
            false,
            Bytes::from_static(b"nope"),
        );
        assert!(matches!(err_unknown, Err(DemuxError::PeerNotActive { .. })));

        // Return path via scoped reply_tx emits authoritative peer IP without caller supplying any IP.
        msg_a
            .reply_tx
            .try_send(Bytes::from_static(b"reply-a"))
            .unwrap();
        let out = demux.try_next_verified_outbound().unwrap();
        assert_eq!(out.binding, msg_a.binding);
        assert_eq!(out.peer_overlay_ip, ip_shared);
        assert_eq!(out.remote_port, 40001);
        assert_eq!(out.payload, Bytes::from_static(b"reply-a"));
    }

    #[tokio::test]
    async fn egress_rejects_spoofed_epoch_and_revoked_peer() {
        let demux = ServiceUdpDemux::new(8);
        let _rx = demux.register_service(SESSION_QUIC_UDP_PORT, 8).unwrap();
        let tenant = oid(3);
        let peer = oid(30);
        let ip = Ipv4Addr::new(100, 64, 1, 30);

        let epoch1 = demux.upsert_active_peer(tenant, peer, ip);
        assert_eq!(epoch1, 1);

        // Spoofed epoch handle is rejected immediately.
        let spoofed = demux.forge_handle_for_test(
            PeerBinding {
                tenant_id: tenant,
                peer_agent_id: peer,
                overlay_peer_epoch: 99,
                local_service_port: SESSION_QUIC_UDP_PORT,
            },
            50000,
            false,
        );
        assert_eq!(
            spoofed.try_send(Bytes::from_static(b"forged")),
            Err(DemuxError::StalePeerEpoch {
                binding_epoch: 99,
                current_epoch: 1
            })
        );

        // Valid handle succeeds while active.
        let handle_e1 = demux
            .open_outbound_handle(tenant, peer, SESSION_QUIC_UDP_PORT, 50000, false)
            .unwrap();
        handle_e1.try_send(Bytes::from_static(b"ok-e1")).unwrap();
        assert_eq!(
            demux.try_next_verified_outbound().unwrap().payload,
            Bytes::from_static(b"ok-e1")
        );

        // Revoke peer -> epoch increments to 2, handle closes, sends rejected.
        let rep = demux.teardown_peer(tenant, peer, TeardownReason::PeerRevoked);
        assert_eq!(rep.new_epoch, Some(2));
        assert_eq!(rep.handles_closed, 1);
        assert!(handle_e1.is_closed());
        assert_eq!(
            handle_e1.try_send(Bytes::from_static(b"after-revoke")),
            Err(DemuxError::HandleClosed)
        );

        // Even if peer reconnects at epoch 2, a handle bound to epoch 1 is permanently rejected!
        let epoch2 = demux.upsert_active_peer(tenant, peer, ip);
        assert_eq!(epoch2, 2);
        let stale_e1 = demux.forge_handle_for_test(
            PeerBinding {
                tenant_id: tenant,
                peer_agent_id: peer,
                overlay_peer_epoch: 1,
                local_service_port: SESSION_QUIC_UDP_PORT,
            },
            50000,
            false,
        );
        assert_eq!(
            stale_e1.try_send(Bytes::from_static(b"stale-e1")),
            Err(DemuxError::StalePeerEpoch {
                binding_epoch: 1,
                current_epoch: 2
            })
        );
        assert!(demux.try_next_verified_outbound().is_none());
        assert!(demux.stats().egress_rejected_stale_epoch >= 2);
    }

    #[tokio::test]
    async fn deterministic_teardown_drops_queued_datagrams_and_releases_slots() {
        let demux = ServiceUdpDemux::new(4);
        let _rx = demux.register_service(SESSION_QUIC_UDP_PORT, 16).unwrap();
        let tenant = oid(4);
        let peer_a = oid(41);
        let peer_b = oid(42);
        demux.upsert_active_peer(tenant, peer_a, Ipv4Addr::new(100, 64, 2, 1));
        demux.upsert_active_peer(tenant, peer_b, Ipv4Addr::new(100, 64, 2, 2));

        let h_a = demux
            .open_outbound_handle(tenant, peer_a, SESSION_QUIC_UDP_PORT, 51001, false)
            .unwrap();
        let h_b = demux
            .open_outbound_handle(tenant, peer_b, SESSION_QUIC_UDP_PORT, 51002, false)
            .unwrap();

        for i in 0..5u8 {
            h_a.try_send(Bytes::from(vec![i; 16])).unwrap();
        }
        h_b.try_send(Bytes::from_static(b"survivor")).unwrap();
        assert_eq!(h_a.queued_len(), 5);
        assert_eq!(demux.stats().active_transport_conns, 2);

        // Tear down peer_a -> all 5 queued datagrams drop immediately; peer_b untouched.
        let report = demux.teardown_peer(tenant, peer_a, TeardownReason::PeerDisconnected);
        assert_eq!(report.peers_torn_down, 1);
        assert_eq!(report.handles_closed, 1);
        assert_eq!(report.queued_datagrams_dropped, 5);
        assert_eq!(report.new_epoch, Some(2));
        assert_eq!(h_a.queued_len(), 0);
        assert_eq!(demux.stats().active_transport_conns, 1);
        assert_eq!(demux.stats().egress_dropped_on_teardown, 5);

        let out = demux.try_next_verified_outbound().unwrap();
        assert_eq!(out.binding.peer_agent_id, peer_b);
        assert_eq!(out.payload, Bytes::from_static(b"survivor"));
        assert!(demux.try_next_verified_outbound().is_none());

        // Org removal / logout tears down the remaining tenant peer immediately.
        h_b.try_send(Bytes::from_static(b"queued-before-logout"))
            .unwrap();
        let tenant_rep = demux.teardown_tenant(tenant, TeardownReason::AccountLoggedOut);
        assert_eq!(tenant_rep.handles_closed, 1);
        assert_eq!(tenant_rep.queued_datagrams_dropped, 1);
        assert_eq!(demux.stats().active_transport_conns, 0);
        assert!(demux.try_next_verified_outbound().is_none());
    }

    #[tokio::test]
    async fn enforces_max_transport_conns_node_admission_and_reclaims_on_close_or_drop() {
        let demux = ServiceUdpDemux::new(2);
        let mut rx = demux.register_service(SESSION_QUIC_UDP_PORT, 8).unwrap();
        let tenant = oid(5);
        let peer_1 = oid(51);
        let peer_2 = oid(52);
        let peer_3 = oid(53);
        demux.upsert_active_peer(tenant, peer_1, Ipv4Addr::new(100, 64, 3, 1));
        demux.upsert_active_peer(tenant, peer_2, Ipv4Addr::new(100, 64, 3, 2));
        demux.upsert_active_peer(tenant, peer_3, Ipv4Addr::new(100, 64, 3, 3));

        let h1 = demux
            .open_outbound_handle(tenant, peer_1, SESSION_QUIC_UDP_PORT, 60001, false)
            .unwrap();
        let h2 = demux
            .open_outbound_handle(tenant, peer_2, SESSION_QUIC_UDP_PORT, 60002, false)
            .unwrap();
        assert_eq!(demux.stats().active_transport_conns, 2);

        // Third distinct connection exceeds `max_transport_conns_node = 2`.
        assert_eq!(
            demux
                .open_outbound_handle(tenant, peer_3, SESSION_QUIC_UDP_PORT, 60003, false)
                .unwrap_err(),
            DemuxError::AdmissionLimitExceeded {
                active: 2,
                limit: 2
            }
        );

        // Ingress from a third peer is also rejected fail-closed while at capacity.
        let ingress_err = demux
            .dispatch_ingress(
                tenant,
                peer_3,
                SESSION_QUIC_UDP_PORT,
                60003,
                false,
                Bytes::from_static(b"over-cap"),
            )
            .unwrap_err();
        assert_eq!(
            ingress_err,
            DemuxError::AdmissionLimitExceeded {
                active: 2,
                limit: 2
            }
        );
        assert_eq!(demux.stats().ingress_rejected_admission, 1);

        // Reusing an already-admitted peer connection succeeds even at cap.
        demux
            .dispatch_ingress(
                tenant,
                peer_1,
                SESSION_QUIC_UDP_PORT,
                60001,
                false,
                Bytes::from_static(b"existing-conn"),
            )
            .unwrap();
        let dgram = rx.recv().await.unwrap();
        assert_eq!(dgram.payload, Bytes::from_static(b"existing-conn"));
        drop(dgram);

        // Dropping h2 frees its admission slot -> peer_3 is now admitted!
        drop(h2);
        assert_eq!(demux.stats().active_transport_conns, 1);
        let h3 = demux
            .open_outbound_handle(tenant, peer_3, SESSION_QUIC_UDP_PORT, 60003, false)
            .unwrap();
        assert_eq!(demux.stats().active_transport_conns, 2);

        h1.close();
        h3.close();
        assert_eq!(demux.stats().active_transport_conns, 0);
    }

    #[cfg(feature = "overlay-netstack")]
    #[tokio::test]
    async fn split_tun_intercepts_internal_session_quic_udp_and_routes_verified_reply() {
        use crate::overlay::split_tun::{SplitTun, encode_udp_reply_packet};
        use crate::overlay::tun::TunIo;

        struct TestTun {
            inbound_tx: mpsc::Sender<Vec<u8>>,
            outbound_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
        }

        #[async_trait::async_trait]
        impl TunIo for TestTun {
            async fn read_packet(&self) -> std::io::Result<Vec<u8>> {
                self.outbound_rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))
            }

            async fn write_packet(&self, packet: &[u8]) -> std::io::Result<()> {
                self.inbound_tx
                    .send(packet.to_vec())
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))
            }
        }

        let self_ip = Ipv4Addr::new(100, 64, 0, 1);
        let peer_ip = Ipv4Addr::new(100, 64, 0, 2);
        let tenant = oid(8);
        let peer_id = oid(88);

        let (inbound_tx, mut inner_rx_from_wg) = mpsc::channel(16);
        let (_inner_tx_to_wg, outbound_rx) = mpsc::channel(16);
        let mock_tun = TestTun {
            inbound_tx,
            outbound_rx: tokio::sync::Mutex::new(outbound_rx),
        };
        let split = SplitTun::wrap_services(Arc::new(mock_tun), self_ip, 10, 1280);
        let mut sole_udp_rx = split.take_service_udp_rx().await.expect("sole udp rx");

        let demux = ServiceUdpDemux::new(8);
        let mut quic_rx = demux
            .register_service(SESSION_QUIC_UDP_PORT, 16)
            .expect("register session quic port");
        split.set_internal_udp_ports(demux.registered_ports());
        demux.upsert_active_peer(tenant, peer_id, peer_ip);

        // 1. Unregistered UDP port (e.g. 55555) passes through to inner OS TUN untouched!
        let passthrough_pkt =
            encode_udp_reply_packet(peer_ip, 44000, self_ip, 55555, false, b"os-bound");
        split.write_packet(&passthrough_pkt).await.unwrap();
        let leaked = inner_rx_from_wg
            .recv()
            .await
            .expect("unregistered UDP reaches inner TUN");
        assert_eq!(leaked, passthrough_pkt);

        // 2. Registered internal SESSION_QUIC_UDP_PORT packet is intercepted BEFORE OS TUN!
        let inbound_quic = encode_udp_reply_packet(
            peer_ip,
            45000,
            self_ip,
            SESSION_QUIC_UDP_PORT,
            false,
            b"quic-init",
        );
        split.write_packet(&inbound_quic).await.unwrap();
        assert!(
            inner_rx_from_wg.try_recv().is_err(),
            "internal session QUIC UDP must not leak into OS TUN"
        );

        let svc_pkt = sole_udp_rx.recv().await.expect("sole split_tun udp rx");
        assert_eq!(svc_pkt.rule.service_id, INTERNAL_OVERLAY_UDP_SERVICE_ID);
        demux
            .dispatch_ingress_by_ip(
                tenant,
                svc_pkt.src_v4,
                svc_pkt.listen_port,
                svc_pkt.src_port,
                svc_pkt.is_v6,
                Bytes::from(svc_pkt.payload),
            )
            .unwrap();

        let dgram = quic_rx.recv().await.expect("demux ingress datagram");
        assert_eq!(dgram.binding.tenant_id, tenant);
        assert_eq!(dgram.binding.peer_agent_id, peer_id);
        assert_eq!(dgram.binding.local_service_port, SESSION_QUIC_UDP_PORT);
        assert_eq!(dgram.payload, Bytes::from_static(b"quic-init"));

        // 3. Return datagram travels exclusively via scoped DemuxTxHandle -> verified egress -> SplitTun::raw_out_tx()!
        dgram
            .reply_tx
            .try_send(Bytes::from_static(b"quic-ack"))
            .unwrap();
        let out = demux.try_next_verified_outbound().expect("verified egress");
        assert_eq!(out.peer_overlay_ip, peer_ip);
        let reply_ip = encode_udp_reply_packet(
            self_ip,
            out.binding.local_service_port,
            out.peer_overlay_ip,
            out.remote_port,
            out.is_v6,
            &out.payload,
        );
        split.raw_out_tx().send(reply_ip.clone()).await.unwrap();
        let wg_outbound = split.read_packet().await.expect("outbound to WireGuard");
        assert_eq!(wg_outbound, reply_ip);
    }
}
