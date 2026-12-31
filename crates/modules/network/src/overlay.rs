// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Overlay-network broker — the control plane for the Tailscale-style
//! L3 mesh (Phase 1 + 2).
//!
//! Overlay `rc:overlay.*` messages arrive on **both** WS roles (the
//! agent WS in [`super::remote_control`] and the tunnel-client WS in
//! [`super::tunnel`]), so this module exposes role-agnostic handlers
//! keyed by a [`NodeIdentity`] rather than owning its own socket loop.
//! Both read loops route their parsed overlay variants through
//! [`relay_overlay_msg_from_node`].
//!
//! Responsibilities:
//! * **IPAM** — allocate (or rehydrate) a stable overlay IP per node
//!   from the tenant's [`OverlayNetwork`].
//! * **Netmap distribution** — reply a full `rc:overlay.netmap` to a
//!   joiner and fan `rc:overlay.netmap_delta` upserts/removes to its
//!   permitted peers on join/endpoint-change/leave.
//! * **Relay grants** — mint short-lived coturn creds (keyed by a
//!   symmetric `pair_key`) on demand for a WG-over-coturn relay leg.
//!
//! The broker is **never** in the data path: the netmap travels the
//! authenticated TLS+JWT WS channel; the WG ciphertext rides UDP /
//! coturn directly between nodes.
//!
//! Reachability is ACL-precomputed server-side. Phase 1 ships
//! `reachable = same tenant + same network` (peers are sourced from a
//! tenant+network-scoped query, so the cross-tenant gate is structural);
//! Phase 4 swaps in `policy::evaluate_overlay`.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use dashmap::{DashMap, DashSet};
use meshharbor_core::containment::ContainmentFact;
use meshharbor_core::control_cache::SingleFlightCache;
use meshharbor_id::{ObjectId, now_ms_truncated};
type DateTime = chrono::DateTime<chrono::Utc>;
#[cfg(test)]
use meshharbor_id::DateTimeExt;
use meshharbor_remote_control::models::{OverlayAclMode, OverlayNetwork, OverlayPolicy};
use meshharbor_remote_control::{
    models::{AgentStatus, NodeRef, OverlayNode, PeerRelayMode},
    signaling::{
        ClientMsg, IceServer, NetmapPeer, OverlayJoinRefusal, OverlayNetworkInfo,
        RelayStrategyWire, ServerMsg,
    },
    turn_creds,
    worker_pick::pick_worker_fnv1a,
};
use meshharbor_services::dao::base::DaoError;
use meshharbor_services::dao::overlay_node::{
    AppliedWatermarkUpdate, KEY_PRE_EXPIRY_ROTATE_HORIZON_SECS, NewOverlayNode,
};
use sqlx::Row;
use tokio::net::lookup_host;
use tracing::{debug, warn};
use tunnel_core::policy::{
    OverlayPeerRef, OverlaySource, evaluate_overlay, evaluate_overlay_ingress,
};

use meshharbor_core::turn::build_turn_config;

use crate::NetworkState;
use crate::business_isolation::{self, Zones};

/// WS-1: Instance-owned, per-key epoch-fenced overlay caches and coordination
/// state held on [`NetworkState`]. Eliminates all process-global cache-gen
/// nukes (`CURRENT_NODE_CACHE_GEN`, `OVERLAY_SOURCE_CACHE_GEN`,
/// `AGENT_FRESH_CACHE_GEN`) so one node's mutation never invalidates unrelated
/// nodes and parallel tests never cross-contaminate.
pub struct OverlayCaches {
    /// Per-key cached `(tenant_id, machine_id)` per `NodeIdentity`.
    pub node_identity: SingleFlightCache<NodeIdentity, (ObjectId, String)>,
    /// Per-key cached live `OverlayNode` per `(tenant_id, machine_id)`.
    pub current_node: SingleFlightCache<(ObjectId, String), OverlayNode>,
    /// Per-key cached live `OverlayNode` per `node_id`.
    pub node_by_id: SingleFlightCache<ObjectId, OverlayNode>,
    /// Per-key cached `OverlaySource` per `(tenant_id, is_agent, backing_id)`.
    pub overlay_source: SingleFlightCache<(ObjectId, bool, ObjectId), OverlaySource>,
    /// Per-key cached agent heartbeat freshness per `agent_id`.
    pub agent_fresh: SingleFlightCache<ObjectId, bool>,
    /// Per-key cached `AclCtx` per `(tenant_id, PolicyLoad)`.
    pub acl: SingleFlightCache<(ObjectId, PolicyLoad), AclCtx>,
    /// Last known-good ACL per tenant (fail-preserving on transient DB blips).
    pub last_good_acl: DashMap<ObjectId, AclCtx>,
    /// Per-key cached `TenantZoneSnapshot` per `tenant_id`.
    pub zone_snapshot: SingleFlightCache<ObjectId, Arc<crate::network_zones::TenantZoneSnapshot>>,
    /// Per-key cached `true` when tenant has 0 overlay services (WS-2d).
    pub tenant_services_empty: SingleFlightCache<ObjectId, bool>,
    /// Latest observed `auth_revision` per tenant for 0-DB refan loop checks (WS-2b).
    pub tenant_auth_rev: DashMap<ObjectId, Arc<AtomicU64>>,
    /// Coalesced per-tenant repair refan guard on supersede (WS-2b P0.15).
    pub repair_refan_inflight: DashSet<ObjectId>,
    /// Active access-barrier revision per `node_id` (WS-5 / WS-2e).
    pub active_access_barriers: DashMap<ObjectId, u64>,
    /// Event-driven waiters for `wait_access_applied` (WS-2e P0.14).
    pub access_barrier_waiters: DashMap<ObjectId, Arc<tokio::sync::Notify>>,
    /// Coalesced pure-watermark ACK queue (`node_id -> (epoch, auth_revision)`, WS-5).
    pub pending_watermarks: DashMap<ObjectId, (u64, u64)>,
    /// WS-3: Per-agent token bucket (`10/s`, burst `20`) on `handle_overlay_relay_request`.
    pub relay_req_agent_buckets: DashMap<ObjectId, Mutex<(f64, Instant)>>,
    /// WS-3: Per-denied `(self_id, peer_id)` pair cooldown (`1 req / 5s`).
    pub relay_req_pair_denied: DashMap<(ObjectId, ObjectId), Instant>,
    /// WS-3 (P0.16): Narrow carrier-policy negative memo keyed by
    /// `(self_id, peer_id, zone_rev, auth_rev, eligibility_gen, derp_mux_failed)`.
    pub relay_carrier_neg_memo: DashMap<(ObjectId, ObjectId, u64, u64, u64, bool), Instant>,
    join_netmap_retry_slots: DashMap<(ObjectId, ObjectId), Arc<JoinNetmapRetrySlot>>,
    derp_rebuild_slots: DashMap<(ObjectId, ObjectId), Arc<DerpRebuildSlot>>,
    last_refanned_tenant_auth_rev: DashMap<ObjectId, u64>,
    last_published_tenant_auth_rev: DashMap<ObjectId, u64>,
    tenant_refan_locks: DashMap<ObjectId, Arc<tokio::sync::Mutex<()>>>,
    receiver_retry_inflight: DashSet<ObjectId>,
    grants_retry_inflight: DashSet<ObjectId>,
}

const RELAY_REQ_RATE_PER_SEC: f64 = 10.0;
const RELAY_REQ_BURST: f64 = 20.0;
const RELAY_REQ_DENIED_PAIR_COOLDOWN: Duration = Duration::from_secs(5);
const RELAY_CARRIER_NEG_MEMO_TTL: Duration = Duration::from_secs(30);
const MAX_RELAY_MEMO_ENTRIES: usize = 4096;

impl OverlayCaches {
    /// Construct instance-owned caches with environment-appropriate TTLs:
    /// 120s in `production` for authoritatively-invalidated node/identity maps
    /// (`node_identity`, `current_node`, `node_by_id`), 60s for ACL/source/service
    /// caches (15s for `agent_fresh`, 3s for `zone_snapshot`), or `0ms` in tests
    /// unless `MESHHARBOR_HOT_CACHE_MS` overrides it.
    pub fn new(environment: &str) -> Self {
        let base_hot = meshharbor_core::admission::hot_cache_ttl(environment);
        if base_hot.is_zero() {
            return Self::with_ttl(Duration::ZERO);
        }
        let has_override = std::env::var("MESHHARBOR_HOT_CACHE_MS").is_ok();
        let default_ttl = if has_override {
            base_hot
        } else {
            Duration::from_secs(60)
        };
        let node_ttl = if has_override {
            base_hot
        } else {
            Duration::from_secs(120)
        };
        Self {
            node_identity: SingleFlightCache::new(node_ttl),
            current_node: SingleFlightCache::new(node_ttl),
            node_by_id: SingleFlightCache::new(node_ttl),
            overlay_source: SingleFlightCache::new(default_ttl),
            agent_fresh: SingleFlightCache::new(default_ttl.min(Duration::from_secs(15))),
            acl: SingleFlightCache::new(default_ttl),
            last_good_acl: DashMap::new(),
            zone_snapshot: SingleFlightCache::new(base_hot.min(Duration::from_secs(3))),
            tenant_services_empty: SingleFlightCache::new(default_ttl),
            tenant_auth_rev: DashMap::new(),
            repair_refan_inflight: DashSet::new(),
            active_access_barriers: DashMap::new(),
            access_barrier_waiters: DashMap::new(),
            pending_watermarks: DashMap::new(),
            relay_req_agent_buckets: DashMap::new(),
            relay_req_pair_denied: DashMap::new(),
            relay_carrier_neg_memo: DashMap::new(),
            join_netmap_retry_slots: DashMap::new(),
            derp_rebuild_slots: DashMap::new(),
            last_refanned_tenant_auth_rev: DashMap::new(),
            last_published_tenant_auth_rev: DashMap::new(),
            tenant_refan_locks: DashMap::new(),
            receiver_retry_inflight: DashSet::new(),
            grants_retry_inflight: DashSet::new(),
        }
    }

    /// Construct with an explicit uniform TTL (used by unit tests).
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            node_identity: SingleFlightCache::new(ttl),
            current_node: SingleFlightCache::new(ttl),
            node_by_id: SingleFlightCache::new(ttl),
            overlay_source: SingleFlightCache::new(ttl),
            agent_fresh: SingleFlightCache::new(ttl),
            acl: SingleFlightCache::new(ttl),
            last_good_acl: DashMap::new(),
            zone_snapshot: SingleFlightCache::new(ttl.min(Duration::from_secs(3))),
            tenant_services_empty: SingleFlightCache::new(ttl),
            tenant_auth_rev: DashMap::new(),
            repair_refan_inflight: DashSet::new(),
            active_access_barriers: DashMap::new(),
            access_barrier_waiters: DashMap::new(),
            pending_watermarks: DashMap::new(),
            relay_req_agent_buckets: DashMap::new(),
            relay_req_pair_denied: DashMap::new(),
            relay_carrier_neg_memo: DashMap::new(),
            join_netmap_retry_slots: DashMap::new(),
            derp_rebuild_slots: DashMap::new(),
            last_refanned_tenant_auth_rev: DashMap::new(),
            last_published_tenant_auth_rev: DashMap::new(),
            tenant_refan_locks: DashMap::new(),
            receiver_retry_inflight: DashSet::new(),
            grants_retry_inflight: DashSet::new(),
        }
    }

    pub fn tenant_auth_rev_atomic(&self, tenant_id: ObjectId) -> Arc<AtomicU64> {
        if let Some(existing) = self.tenant_auth_rev.get(&tenant_id) {
            return Arc::clone(existing.value());
        }
        Arc::clone(
            self.tenant_auth_rev
                .entry(tenant_id)
                .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                .value(),
        )
    }

    pub fn record_tenant_auth_rev(&self, tenant_id: ObjectId, rev: u64) {
        if rev == 0 {
            return;
        }
        let atom = self.tenant_auth_rev_atomic(tenant_id);
        atom.fetch_max(rev, Ordering::AcqRel);
    }

    pub fn cached_tenant_auth_rev(&self, tenant_id: ObjectId) -> u64 {
        self.tenant_auth_rev
            .get(&tenant_id)
            .map(|a| a.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    pub fn notify_access_barrier(&self, node_id: ObjectId) {
        if let Some(waiter) = self.access_barrier_waiters.get(&node_id) {
            waiter.notify_waiters();
        }
    }

    /// WS-5: Coalesce pure-watermark `(epoch, auth_revision)` updates in RAM
    /// using lexicographic max on `(auth_revision, epoch)`. Bounded at 16,384
    /// distinct nodes so an extended DB outage cannot grow memory without bound.
    pub fn enqueue_watermark(&self, node_id: ObjectId, epoch: u64, auth_revision: u64) {
        const MAX_PENDING_WATERMARKS: usize = 16_384;
        if let Some(mut existing) = self.pending_watermarks.get_mut(&node_id) {
            let (prev_epoch, prev_rev) = *existing;
            if (auth_revision, epoch) > (prev_rev, prev_epoch) {
                *existing = (epoch, auth_revision);
            }
            return;
        }
        if self.pending_watermarks.len() < MAX_PENDING_WATERMARKS {
            self.pending_watermarks
                .entry(node_id)
                .and_modify(|(prev_epoch, prev_rev)| {
                    if (auth_revision, epoch) > (*prev_rev, *prev_epoch) {
                        *prev_epoch = epoch;
                        *prev_rev = auth_revision;
                    }
                })
                .or_insert((epoch, auth_revision));
        }
    }

    /// WS-5: Atomically drain all coalesced pure watermarks for one batched PG write.
    pub fn drain_watermarks(&self) -> Vec<AppliedWatermarkUpdate> {
        let keys: Vec<ObjectId> = self.pending_watermarks.iter().map(|e| *e.key()).collect();
        let mut out = Vec::with_capacity(keys.len());
        for node_id in keys {
            if let Some((_, (netmap_epoch, auth_revision))) = self.pending_watermarks.remove(&node_id)
            {
                out.push(AppliedWatermarkUpdate {
                    node_id,
                    netmap_epoch,
                    auth_revision,
                });
            }
        }
        out
    }

    /// WS-3: Per-agent inline token bucket (`10/s`, burst `20`).
    pub fn check_relay_request_agent_bucket(&self, agent_key: ObjectId, now: Instant) -> bool {
        if !self.relay_req_agent_buckets.contains_key(&agent_key)
            && self.relay_req_agent_buckets.len() >= MAX_RELAY_MEMO_ENTRIES
        {
            self.relay_req_agent_buckets.retain(|_, m| {
                m.lock()
                    .map(|g| now.saturating_duration_since(g.1) < Duration::from_secs(60))
                    .unwrap_or(false)
            });
        }
        let entry = self
            .relay_req_agent_buckets
            .entry(agent_key)
            .or_insert_with(|| Mutex::new((RELAY_REQ_BURST, now)));
        let mut guard = entry.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now.saturating_duration_since(guard.1).as_secs_f64();
        guard.0 = (guard.0 + elapsed * RELAY_REQ_RATE_PER_SEC).min(RELAY_REQ_BURST);
        guard.1 = now;
        if guard.0 >= 1.0 {
            guard.0 -= 1.0;
            true
        } else {
            false
        }
    }

    /// WS-3: Per-denied-pair cooldown (`1 req / 5s`), bypassed on `derp_mux_failed`.
    pub fn is_relay_pair_denied_cooldown(
        &self,
        self_id: ObjectId,
        peer_id: ObjectId,
        now: Instant,
    ) -> bool {
        self.relay_req_pair_denied
            .get(&(self_id, peer_id))
            .is_some_and(|at| now.saturating_duration_since(*at) < RELAY_REQ_DENIED_PAIR_COOLDOWN)
    }

    pub fn note_relay_pair_denied(&self, self_id: ObjectId, peer_id: ObjectId, now: Instant) {
        if !self.relay_req_pair_denied.contains_key(&(self_id, peer_id))
            && self.relay_req_pair_denied.len() >= MAX_RELAY_MEMO_ENTRIES
        {
            self.relay_req_pair_denied.retain(|_, at| {
                now.saturating_duration_since(*at) < RELAY_REQ_DENIED_PAIR_COOLDOWN
            });
        }
        self.relay_req_pair_denied.insert((self_id, peer_id), now);
    }

    /// WS-3 (P0.16): Narrow carrier-policy negative memo lookup.
    pub fn has_carrier_negative_memo(
        &self,
        key: &(ObjectId, ObjectId, u64, u64, u64, bool),
        now: Instant,
    ) -> bool {
        self.relay_carrier_neg_memo
            .get(key)
            .is_some_and(|at| now.saturating_duration_since(*at) < RELAY_CARRIER_NEG_MEMO_TTL)
    }

    pub fn note_carrier_negative_memo(
        &self,
        key: (ObjectId, ObjectId, u64, u64, u64, bool),
        now: Instant,
    ) {
        if !self.relay_carrier_neg_memo.contains_key(&key)
            && self.relay_carrier_neg_memo.len() >= MAX_RELAY_MEMO_ENTRIES
        {
            self.relay_carrier_neg_memo.retain(|_, at| {
                now.saturating_duration_since(*at) < RELAY_CARRIER_NEG_MEMO_TTL
            });
        }
        self.relay_carrier_neg_memo.insert(key, now);
    }
}

/// Read-only cached tenant `OverlayNetwork` lookup backed by
/// `core.control_cache.overlay_network` (`find_for_tenant`, NEVER allocates a
/// network row on GET/read paths; 0ms TTL in non-production tests).
pub async fn find_overlay_network_cached(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Result<Option<Arc<OverlayNetwork>>, DaoError> {
    if state.overlay_caches.current_node.ttl().is_zero() {
        let net = state.overlay_networks.find_for_tenant(tenant_id).await?;
        if let Some(ref n) = net {
            state
                .overlay_caches
                .record_tenant_auth_rev(tenant_id, n.auth_revision);
        }
        return Ok(net.map(Arc::new));
    }
    match state
        .core
        .control_cache
        .overlay_network
        .get_or_load(&tenant_id, || async {
            match state.overlay_networks.find_for_tenant(tenant_id).await {
                Ok(Some(n)) => Ok(Arc::new(n)),
                Ok(None) => Err(DaoError::NotFound),
                Err(e) => Err(e),
            }
        })
        .await
    {
        Ok(net) => {
            state
                .overlay_caches
                .record_tenant_auth_rev(tenant_id, net.auth_revision);
            Ok(Some(net))
        }
        Err(DaoError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Epoch-fenced batch warmer populating `current_node`, `node_by_id`, and
/// `node_identity` from a freshly loaded active-nodes snapshot. Because every
/// node/network invalidation bumps `control_cache.overlay_nodes_by_net` FIRST
/// and then invalidates per-node slots, capturing per-node epochs before
/// re-checking `overlay_nodes_by_net`'s epoch guarantees zero stale fills even
/// under concurrent revocations, leaves, or key rotations.
fn warm_node_caches_if_epoch_inner(
    control_cache: &meshharbor_core::ControlCache,
    overlay_caches: &OverlayCaches,
    network_id: ObjectId,
    expected_net_epoch: u64,
    nodes: &[OverlayNode],
) {
    let warm_current = !overlay_caches.current_node.ttl().is_zero();
    let warm_by_id = !overlay_caches.node_by_id.ttl().is_zero();
    let warm_ident = !overlay_caches.node_identity.ttl().is_zero();
    if !warm_current && !warm_by_id && !warm_ident {
        return;
    }
    let now = now_ms_truncated();
    for n in nodes {
        if n.deleted_at.is_some() || !n.is_key_authorized_at(now) {
            continue;
        }
        let cur_key = (n.tenant_id, n.machine_id.clone());
        let ident = match &n.node_ref {
            NodeRef::Agent { agent_id } => NodeIdentity::Agent(*agent_id),
            NodeRef::TunnelClient { tunnel_client_id } => {
                NodeIdentity::TunnelClient(*tunnel_client_id)
            }
        };
        let cur_ep = warm_current.then(|| overlay_caches.current_node.capture_epoch(&cur_key));
        let id_ep = n
            .id
            .filter(|_| warm_by_id)
            .map(|id| (id, overlay_caches.node_by_id.capture_epoch(&id)));
        let ident_ep = warm_ident.then(|| overlay_caches.node_identity.capture_epoch(&ident));

        if control_cache.overlay_nodes_by_net.capture_epoch(&network_id) != expected_net_epoch {
            return;
        }
        if let Some(ep) = cur_ep {
            overlay_caches
                .current_node
                .put_if_epoch(cur_key, ep, n.clone());
        }
        if let Some((id, ep)) = id_ep {
            overlay_caches.node_by_id.put_if_epoch(id, ep, n.clone());
        }
        if let Some(ep) = ident_ep {
            overlay_caches
                .node_identity
                .put_if_epoch(ident, ep, (n.tenant_id, n.machine_id.clone()));
        }
    }
}

fn warm_node_caches_if_epoch(
    state: &NetworkState,
    network_id: ObjectId,
    expected_net_epoch: u64,
    nodes: &[OverlayNode],
) {
    warm_node_caches_if_epoch_inner(
        &state.core.control_cache,
        &state.overlay_caches,
        network_id,
        expected_net_epoch,
        nodes,
    );
}

/// Cached active `OverlayNode` list for `(tenant_id, network_id)` backed by
/// `core.control_cache.overlay_nodes_by_net` (120s in production, invalidated
/// on every node write / invalidation; 0ms TTL in non-production tests).
/// On fresh load, epoch-fencedly warms `node_by_id`, `current_node`, and
/// `node_identity` so `handle_overlay_relay_request` never triggers per-node
/// `find_by_id` + `overlay_node_retired_keys` queries.
pub async fn list_active_nodes_cached(
    state: &NetworkState,
    tenant_id: ObjectId,
    network_id: ObjectId,
) -> Result<Vec<OverlayNode>, DaoError> {
    if state.overlay_caches.current_node.ttl().is_zero() {
        return state
            .overlay_nodes
            .list_active_in_network(tenant_id, network_id)
            .await;
    }
    let mut loaded_epoch: Option<u64> = None;
    let nodes = state
        .core
        .control_cache
        .overlay_nodes_by_net
        .get_or_load(&network_id, || {
            let ep = state
                .core
                .control_cache
                .overlay_nodes_by_net
                .capture_epoch(&network_id);
            loaded_epoch = Some(ep);
            async move {
                state
                    .overlay_nodes
                    .list_active_in_network(tenant_id, network_id)
                    .await
                    .map(Arc::new)
            }
        })
        .await?;
    if let Some(ep) = loaded_epoch {
        warm_node_caches_if_epoch(state, network_id, ep, &nodes);
    }
    Ok((*nodes).clone())
}

/// Cached tenant `OverlayNetwork` lookup backed by `core.control_cache.overlay_network`
/// (60s in production, bypassed in non-production tests so direct DB mutations are
/// immediately visible).
pub(crate) async fn overlay_network_cached(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Result<Arc<OverlayNetwork>, DaoError> {
    if state.overlay_caches.current_node.ttl().is_zero() {
        let net = state.overlay_networks.get_or_create(tenant_id).await?;
        state
            .overlay_caches
            .record_tenant_auth_rev(tenant_id, net.auth_revision);
        return Ok(Arc::new(net));
    }
    let net = state
        .core
        .control_cache
        .overlay_network
        .get_or_load(&tenant_id, || async {
            let n = state.overlay_networks.get_or_create(tenant_id).await?;
            Ok::<Arc<OverlayNetwork>, DaoError>(Arc::new(n))
        })
        .await?;
    state
        .overlay_caches
        .record_tenant_auth_rev(tenant_id, net.auth_revision);
    Ok(net)
}

/// Cached live `OverlayNode` lookup by `node_id` (0 DB reads on RAM hit).
pub(crate) async fn node_by_id_cached(
    state: &NetworkState,
    node_id: ObjectId,
) -> Result<OverlayNode, DaoError> {
    if state.overlay_caches.node_by_id.ttl().is_zero() {
        return state.overlay_nodes.find_by_id(node_id).await;
    }
    state
        .overlay_caches
        .node_by_id
        .get_or_load(&node_id, || async {
            state.overlay_nodes.find_by_id(node_id).await
        })
        .await
}

/// WS-2d: Returns `true` when `tenant_id` is known (from RAM cache) to have
/// zero overlay services, avoiding unnecessary `OverlayServiceMap` queries and
/// broadcasts on join/leave/refan.
async fn tenant_has_no_overlay_services(state: &NetworkState, tenant_id: ObjectId) -> bool {
    if state.overlay_caches.tenant_services_empty.ttl().is_zero() {
        return state
            .overlay_services
            .list_for_tenant(tenant_id)
            .await
            .map(|v| v.is_empty())
            .unwrap_or(false);
    }
    state
        .overlay_caches
        .tenant_services_empty
        .get_or_load(&tenant_id, || async {
            let empty = state.overlay_services.list_for_tenant(tenant_id).await?.is_empty();
            Ok::<bool, DaoError>(empty)
        })
        .await
        .unwrap_or(false)
}

fn watermark_flush_interval(state: &NetworkState) -> Duration {
    static OVERRIDE_MS: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    let override_ms = *OVERRIDE_MS.get_or_init(|| {
        std::env::var("MESHHARBOR_WATERMARK_FLUSH_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    if let Some(ms) = override_ms {
        return Duration::from_millis(ms);
    }
    if state
        .settings
        .app
        .environment
        .eq_ignore_ascii_case("production")
    {
        Duration::from_secs(15)
    } else {
        Duration::ZERO
    }
}

/// Drain coalesced pure watermarks once and persist them via a single
/// `batch_record_applied_watermarks` query under `telemetry_write_sem`.
/// Acquires the write permit BEFORE draining and re-queues failed entries by
/// lexicographic max `(auth_revision, epoch)` on DB error (`P1-10`, `P1-11`).
pub async fn flush_pending_watermarks(state: &NetworkState) {
    if state.overlay_caches.pending_watermarks.is_empty() {
        return;
    }
    let Ok(_permit) = state
        .core
        .control_cache
        .telemetry_write_sem
        .acquire()
        .await
    else {
        return;
    };
    let batch = state.overlay_caches.drain_watermarks();
    if batch.is_empty() {
        return;
    }
    if let Err(e) = state
        .overlay_nodes
        .batch_record_applied_watermarks(&batch)
        .await
    {
        warn!(
            count = batch.len(),
            %e,
            "overlay: batched watermark flush failed; re-queuing watermarks"
        );
        for item in batch {
            state.overlay_caches.enqueue_watermark(
                item.node_id,
                item.netmap_epoch,
                item.auth_revision,
            );
        }
    }
}

/// WS-5: Spawn the single 15s background pure-watermark flusher draining
/// `OverlayCaches::pending_watermarks` into `OverlayNodeDao::batch_record_applied_watermarks`
/// under `core.control_cache.telemetry_write_sem` (`0.067 QPS`).
pub fn spawn_watermark_flusher(state: NetworkState) {
    tokio::spawn(async move {
        let interval = watermark_flush_interval(&state);
        let period = if interval.is_zero() {
            Duration::from_secs(15)
        } else {
            interval
        };
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            flush_pending_watermarks(&state).await;
        }
    });
}

fn relay_request_guard_enabled(state: &NetworkState) -> bool {
    static OVERRIDE: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
    let override_val = *OVERRIDE.get_or_init(|| {
        std::env::var("MESHHARBOR_RELAY_REQUEST_GUARD")
            .ok()
            .map(|v| !matches!(v.trim(), "0" | "false" | "off"))
    });
    override_val.unwrap_or_else(|| {
        state
            .settings
            .app
            .environment
            .eq_ignore_ascii_case("production")
    })
}

/// Capability-gated denial frame stub (WS-3): NEVER emits unknown frames to
/// legacy agents (so zero `"DROPPED a meshharbor frame"` WARN spam). Ready for
/// explicit wire emission once the client protocol ships `OverlayRelayDenied`.
#[inline]
fn maybe_emit_relay_denied(
    _state: &NetworkState,
    _self_node: &OverlayNode,
    _peer_node_id: ObjectId,
    _reason: &'static str,
) {
    // Legacy agents ignore/warn on unrecognized ServerMsg variants; keep silent
    // until client capability negotiation (`supports_relay_denied`) is wired.
}

/// Which underlying host an overlay message arrived from, captured at
/// the WS handler so the broker can resolve the node + route replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeIdentity {
    Agent(ObjectId),
    TunnelClient(ObjectId),
}

impl NodeIdentity {
    pub(crate) fn connection_key(self) -> ObjectId {
        match self {
            Self::Agent(id) | Self::TunnelClient(id) => id,
        }
    }

    pub(crate) fn node_ref(self) -> NodeRef {
        match self {
            NodeIdentity::Agent(id) => NodeRef::Agent { agent_id: id },
            NodeIdentity::TunnelClient(id) => NodeRef::TunnelClient {
                tunnel_client_id: id,
            },
        }
    }
}

/// Intercept `rc:overlay.*` variants and drive the broker. Returns
/// `None` when the message was consumed, or `Some(parsed)` so the
/// caller's existing dispatch handles non-overlay traffic. Shared by
/// both WS read loops.
pub async fn relay_overlay_msg_from_node(
    state: &NetworkState,
    ident: NodeIdentity,
    connection_id: &str,
    parsed: ClientMsg,
) -> Option<ClientMsg> {
    match parsed {
        ClientMsg::OverlayJoin {
            supports_invite_deadlines,
            wg_public_key,
            key_epoch,
            instance,
            endpoints,
            supports_quic,
            supports_relay_single,
            supports_derp,
            supports_forced_derp,
            supports_server_relay_strategy,
            supports_derp_floor,
            supports_overlay_echo,
            supports_p2pctl,
            supports_org_relay,
            supports_org_relay_multi_candidate,
            supports_org_relay_discovery_cursor,
            supports_path_trial_v1,
            supports_path_backbone_v1,
            relay_backbone_ready,
            supports_backbone_only_v1,
            supports_join_refusal,
            org_primary,
            relay_port,
            advertised_routes,
            route_offer_withheld,
            kwg_pubkey,
            kwg_port,
            kwg_ip,
            ..
        } => {
            handle_overlay_join(
                state,
                ident,
                connection_id,
                supports_invite_deadlines,
                wg_public_key,
                key_epoch,
                instance,
                endpoints,
                supports_quic,
                supports_relay_single,
                supports_derp,
                supports_forced_derp,
                supports_server_relay_strategy,
                supports_derp_floor,
                supports_overlay_echo,
                supports_p2pctl,
                supports_org_relay,
                supports_org_relay_multi_candidate,
                supports_org_relay_discovery_cursor,
                supports_path_trial_v1,
                supports_path_backbone_v1,
                relay_backbone_ready,
                supports_backbone_only_v1,
                supports_join_refusal,
                org_primary,
                relay_port,
                advertised_routes,
                route_offer_withheld,
                kwg_pubkey,
                kwg_port,
                kwg_ip,
            )
            .await;
            None
        }
        ClientMsg::OverlayEndpoints { candidates } => {
            handle_overlay_endpoints(state, ident, candidates).await;
            None
        }
        ClientMsg::OverlaySrflx {
            candidates,
            nat,
            udp_dialer_ok,
        } => {
            handle_overlay_srflx(state, ident, candidates, nat, udp_dialer_ok).await;
            None
        }
        ClientMsg::OverlayNetcheck { caps } => {
            handle_overlay_netcheck(state, ident, caps).await;
            None
        }
        ClientMsg::OverlayLeave {} => {
            handle_overlay_leave(state, ident).await;
            None
        }
        ClientMsg::OverlayRelayRequest {
            peer_node_id,
            current_kind,
            reason,
            derp_mux_failed,
        } => {
            handle_overlay_relay_request(
                state,
                ident,
                peer_node_id,
                RelayRequestEvidence {
                    current_kind,
                    reason,
                    derp_mux_failed,
                },
            )
            .await;
            None
        }
        ClientMsg::OverlayOrgRelayFallbackRequest {
            peer_node_id,
            request_id,
        } => {
            handle_org_relay_fallback_request(state, ident, peer_node_id, request_id).await;
            None
        }
        ClientMsg::OverlayRelayBridgeOutcome {
            trial_id,
            generation,
            source_agent_id,
            target_agent_id,
            remote_endpoint,
            reason,
        } => {
            crate::org_relay::handle_relay_bridge_outcome(
                state,
                ident,
                connection_id,
                trial_id,
                generation,
                source_agent_id,
                target_agent_id,
                remote_endpoint,
                reason,
            )
            .await;
            None
        }
        ClientMsg::OverlayOrgRelayLoss {
            peer_node_id,
            vni,
            packets,
            lost,
            relay_node_id,
            escape_reason,
            uplink_loss_permille,
            ecn_ce_permille,
        } => {
            handle_org_relay_loss(
                state,
                ident,
                peer_node_id,
                vni,
                packets,
                lost,
                relay_node_id,
                escape_reason,
                uplink_loss_permille,
                ecn_ce_permille,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathQuality {
            peer_node_id,
            window_ms,
            direct_sent,
            direct_lost,
            direct_rtt_ms,
            direct_jitter_ms,
            relay_sent,
            relay_lost,
            relay_rtt_ms,
            relay_jitter_ms,
            on_relay,
        } => {
            crate::path_quality::handle(
                state,
                ident,
                peer_node_id,
                crate::path_quality::Report {
                    window_ms,
                    direct_sent,
                    direct_lost,
                    direct_rtt_ms,
                    direct_jitter_ms,
                    relay_sent,
                    relay_lost,
                    relay_rtt_ms,
                    relay_jitter_ms,
                    on_relay,
                },
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialRequest {
            peer_node_id,
            request_id,
            path,
            requester_at_exit,
        } => {
            crate::org_relay::path_trial_request(
                state,
                ident,
                peer_node_id,
                request_id,
                path,
                requester_at_exit,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialReady { trial_id } => {
            crate::org_relay::path_trial_update(
                state,
                ident,
                trial_id,
                crate::org_relay::PathTrialUpdate::Ready,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialCommitted { trial_id } => {
            crate::org_relay::path_trial_update(
                state,
                ident,
                trial_id,
                crate::org_relay::PathTrialUpdate::Committed,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialAbort { trial_id } => {
            crate::org_relay::path_trial_update(
                state,
                ident,
                trial_id,
                crate::org_relay::PathTrialUpdate::Abort,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialReturnRequest {
            trial_id,
            return_id,
        } => {
            crate::org_relay::path_trial_return_update(
                state,
                ident,
                trial_id,
                return_id,
                crate::org_relay::PathTrialReturnUpdate::Request,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialReturnReady {
            trial_id,
            return_id,
        } => {
            crate::org_relay::path_trial_return_update(
                state,
                ident,
                trial_id,
                return_id,
                crate::org_relay::PathTrialReturnUpdate::Ready,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialReturned {
            trial_id,
            return_id,
        } => {
            crate::org_relay::path_trial_return_update(
                state,
                ident,
                trial_id,
                return_id,
                crate::org_relay::PathTrialReturnUpdate::Returned,
            )
            .await;
            None
        }
        ClientMsg::OverlayPathTrialReturnAbort {
            trial_id,
            return_id,
        } => {
            crate::org_relay::path_trial_return_update(
                state,
                ident,
                trial_id,
                return_id,
                crate::org_relay::PathTrialReturnUpdate::Abort,
            )
            .await;
            None
        }
        ClientMsg::OverlayOrgRelayDiscover {
            peer_node_id,
            request_id,
            cursor,
            scan,
        } => {
            handle_org_relay_discover(state, ident, peer_node_id, request_id, cursor, scan).await;
            None
        }
        ClientMsg::OverlayWarmRelayRequest {} => {
            handle_overlay_warm_relay_request(state, ident).await;
            None
        }
        ClientMsg::OverlayRelayProbe {
            relay_node_id,
            endpoint,
            reachable,
            rtt_ms,
            jitter_ms,
            loss_permille,
            burst_loss_permille,
            burst_samples,
            demoted_remaining_secs,
            network_key_hash,
        } => {
            crate::org_relay::handle_relay_probe(
                state,
                ident,
                connection_id,
                relay_node_id,
                endpoint,
                reachable,
                rtt_ms,
                jitter_ms,
                loss_permille,
                burst_loss_permille,
                burst_samples,
                demoted_remaining_secs,
                network_key_hash,
            )
            .await;
            None
        }
        ClientMsg::OverlayNetmapAck {
            epoch,
            auth_revision,
        } => {
            handle_overlay_netmap_ack(state, ident, connection_id, epoch, auth_revision).await;
            None
        }
        other => Some(other),
    }
}

/// B3 + WS-5 — record a node's monotonic acknowledgement of the netmap epoch
/// and tenant `auth_revision` it has applied locally.
///
/// - When an active access barrier matches (or in immediate-flush test mode),
///   commits BOTH receipt and lexicographic watermark atomically in ONE PG
///   query (`OverlayNodeDao::record_ack_and_receipt_atomic`), wakes any local
///   `wait_access_applied` waiter, and publishes a cross-pod `access_ack` hint.
/// - Otherwise (pure watermark update), coalesces into `pending_watermarks`
///   drained every 15s by [`spawn_watermark_flusher`] (`0.067 QPS`).
async fn handle_overlay_netmap_ack(
    state: &NetworkState,
    ident: NodeIdentity,
    connection_id: &str,
    epoch: u64,
    auth_revision: u64,
) {
    if state.org_relay.live_conn(ident.connection_key()).as_deref() != Some(connection_id) {
        return;
    }
    let Some(self_node) = current_node(state, ident).await else {
        debug!(?ident, "overlay.netmap_ack before join; ignoring");
        return;
    };
    let Some(node_id) = self_node.id else { return };
    let has_active_barrier = state
        .overlay_caches
        .active_access_barriers
        .get(&node_id)
        .is_some_and(|rev| *rev == auth_revision)
        || state
            .overlay_caches
            .access_barrier_waiters
            .contains_key(&node_id);
    if !has_active_barrier && !watermark_flush_interval(state).is_zero() {
        state
            .overlay_caches
            .enqueue_watermark(node_id, epoch, auth_revision);
        return;
    }

    let origin = state.pod.origin();
    match state
        .overlay_nodes
        .record_ack_and_receipt_atomic(node_id, connection_id, &origin, epoch, auth_revision)
        .await
    {
        Ok(outcome) => {
            if outcome.receipt_matched {
                debug!(%node_id, auth_revision, "exact-connection access netmap applied");
                state
                    .overlay_caches
                    .active_access_barriers
                    .remove_if(&node_id, |_, rev| *rev == auth_revision);
                state.overlay_caches.notify_access_barrier(node_id);
                // Cross-pod barrier wakeup hint (WS-2e P0.14): wakes a remote
                // pod's `wait_access_applied` immediately instead of waiting on
                // the 300ms fallback poll.
                meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
                    state,
                    "overlay_policy_sync",
                    serde_json::json!({
                        "db": state.core.db.name(),
                        "tenant_id": self_node.tenant_id.to_hex(),
                        "auth_revision": auth_revision,
                        "reason": "access_ack",
                        "node_id": node_id.to_hex(),
                    }),
                )
                .await;
            }
        }
        Err(e) => {
            warn!(%node_id, epoch, auth_revision, %e, "overlay: failed to persist netmap_ack");
        }
    }
}

/// C4 stage 1 — pair-less coturn creds for the node's standing WARM
/// allocation (`docs/overlay-warm-relay.md`). Creds are keyed by the node's
/// own id (no pair exists yet), and the grant confers NO reach: coturn
/// permissions toward peers are opened at pairing time, and pairing still
/// goes through the ACL-checked `relay_request` path. Request-driven only —
/// never pushed — so it needs no hello capability flag.
async fn handle_overlay_warm_relay_request(state: &NetworkState, ident: NodeIdentity) {
    let Some(self_node) = current_node(state, ident).await else {
        debug!(?ident, "overlay.warm_relay_request before join; ignoring");
        return;
    };
    let Some(self_id) = self_node.id else { return };
    let warm_key = self_id.to_hex();
    // C4 stage 1.5 — long-lived creds: the cred timestamp bounds the
    // allocation's TOTAL life (refreshes re-authenticate with the same
    // username), and the warm allocation's whole point is surviving a
    // weekend into Monday's VPN connect. 72 h; the agent re-requests and
    // re-establishes fresh whenever it expires while UDP works.
    const WARM_CRED_TTL_SECS: u32 = 72 * 3600;
    let mut ice_servers = overlay_ice_servers_with_ttl(
        state,
        &warm_key,
        Some(self_node.tenant_id),
        self_node.relay_home.as_deref(),
        self_node.relay_home.as_deref(),
        Some(WARM_CRED_TTL_SECS),
        needs_tls_relay(&self_node),
    )
    .await;
    let snap = crate::network_zones::TenantZoneSnapshot::load(state, self_node.tenant_id).await;
    if snap.read_failed {
        warn!(node = %self_id, "overlay relay: network zones unreadable; withholding warm grant");
        return;
    }
    if snap.has_zones() {
        let policy = snap.ice_policy_for(snap.resolve_node_sync(&self_node));
        if policy.strict {
            ice_servers =
                filter_ice_for_allowed_countries(state, ice_servers, &policy.allowed_countries);
        }
    }
    debug!(node = %self_id, "overlay relay: warm-allocation creds granted (72h)");
    send_to_node(
        state,
        &self_node,
        ServerMsg::OverlayWarmRelayGrant { ice_servers },
    )
    .await;
}

const OVERLAY_JOIN_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const OVERLAY_JOIN_TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

fn remaining_join_budget(deadline: Option<Instant>) -> Option<std::time::Duration> {
    deadline.map(|dl| dl.saturating_duration_since(Instant::now()))
}

async fn await_with_join_budget<F, T>(deadline: Option<Instant>, fut: F) -> Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    match remaining_join_budget(deadline) {
        None => Ok(fut.await),
        Some(rem) if rem.is_zero() => Err(()),
        Some(rem) => tokio::time::timeout(rem, fut).await.map_err(|_| ()),
    }
}

fn tenant_overlay_join_lock(tenant_id: ObjectId) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static LOCKS: std::sync::LazyLock<
        dashmap::DashMap<ObjectId, std::sync::Arc<tokio::sync::Mutex<()>>>,
    > = std::sync::LazyLock::new(dashmap::DashMap::new);
    LOCKS
        .entry(tenant_id)
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Join: IPAM (allocate or rehydrate) → persist → full netmap to the
/// joiner → upsert delta to each permitted peer.
#[allow(clippy::too_many_arguments)]
async fn handle_overlay_join(
    state: &NetworkState,
    ident: NodeIdentity,
    connection_id: &str,
    supports_invite_deadlines: bool,
    wg_public_key: String,
    key_epoch: u32,
    instance: Option<String>,
    endpoints: Vec<String>,
    supports_quic: bool,
    supports_relay_single: bool,
    supports_derp: bool,
    supports_forced_derp: bool,
    supports_server_relay_strategy: bool,
    supports_derp_floor: bool,
    supports_overlay_echo: bool,
    supports_p2pctl: bool,
    supports_org_relay: bool,
    supports_org_relay_multi_candidate: bool,
    supports_org_relay_discovery_cursor: bool,
    supports_path_trial_v1: bool,
    supports_path_backbone_v1: bool,
    relay_backbone_ready: bool,
    supports_backbone_only_v1: bool,
    supports_join_refusal: bool,
    org_primary: Option<bool>,
    relay_port: Option<u16>,
    advertised_routes: Vec<String>,
    route_offer_withheld: Option<String>,
    kwg_pubkey: Option<String>,
    kwg_port: Option<u16>,
    kwg_ip: Option<String>,
) {
    let node_ref = ident.node_ref();
    // FR-97 P0b — the device's own words, shown to admins: bounded and kept to
    // printable text, whatever the device sent (it bounds its own to 200).
    let route_offer_withheld = route_offer_withheld
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(300)
                .collect::<String>()
        })
        .filter(|s| !s.trim().is_empty());
    // FR-47 — refuse OUT LOUD. Every early return below used to be a
    // server-side `warn!` and nothing else, leaving the node waiting on a
    // netmap that would never arrive; `refuse` sends the reason when the node
    // can read one and logs it either way.
    let refuse = |reason: OverlayJoinRefusal, detail: String| {
        let node_ref = node_ref.clone();
        async move {
            tracing::error!(
                ?node_ref, ?reason, %detail,
                alert = "overlay_join_refused",
                "overlay.join: refused"
            );
            if supports_join_refusal {
                send_to_node_ref(
                    state,
                    &node_ref,
                    ServerMsg::OverlayJoinRefused { reason, detail },
                )
                .await;
            }
        }
    };
    #[cfg(feature = "access-authority-test-support")]
    let pause_gate_active = matches!(node_ref, NodeRef::Agent { agent_id } if ACCESS_PROJECTION_PAUSES.contains_key(&(state.pod.origin(), agent_id)));
    #[cfg(not(feature = "access-authority-test-support"))]
    let pause_gate_active = false;
    let join_deadline = (!pause_gate_active).then(|| Instant::now() + OVERLAY_JOIN_TOTAL_TIMEOUT);

    state.overlay_caches.node_identity.invalidate(&ident);
    let ident_ep = (!state.overlay_caches.node_identity.ttl().is_zero())
        .then(|| state.overlay_caches.node_identity.capture_epoch(&ident));
    let resolved = if pause_gate_active {
        resolve_tenant_and_machine(state, ident).await
    } else {
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            resolve_tenant_and_machine(state, ident),
        )
        .await
        {
            Ok(v) => v,
            Err(_) => {
                refuse(
                    OverlayJoinRefusal::StoreUnavailable,
                    "overlay join identity lookup timed out; retry".into(),
                )
                .await;
                return;
            }
        }
    };
    let Some((tenant_id, machine_id, display_name)) = resolved else {
        warn!(?ident, "overlay.join from an unknown node; ignoring");
        return;
    };
    if let Some(ep) = ident_ep {
        state
            .overlay_caches
            .node_identity
            .put_if_epoch(ident, ep, (tenant_id, machine_id.clone()));
    }
    // Phase 0 — the DNS-safe base label from the node's display name.
    let base_name = dns_label(&display_name, &machine_id);
    // Phase 1 — drop malformed CIDRs so a bad advertisement can't poison state.
    let advertised_routes = sanitize_cidrs(advertised_routes);

    // P1-4: Under `business_isolation::Mode::Enforce`, wait up to 2 s for the
    // joiner's own connection-zone observation BEFORE acquiring
    // `tenant_overlay_join_lock`, so concurrent unresolved joins wait in
    // parallel instead of sequentially burning the 10 s tenant join lock
    // budget. We cheaply revalidate once (without sleeping) inside the lock.
    let iso = business_isolation::mode(state);
    if iso == business_isolation::Mode::Enforce {
        let probe_node = join_zone_probe_node(tenant_id, &node_ref, &machine_id, &endpoints);
        if await_with_join_budget(
            join_deadline,
            business_isolation::joiner_zone(state, iso, &probe_node),
        )
        .await
        .is_err()
        {
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out resolving zone; retry".into(),
            )
            .await;
            return;
        }
    }

    // Serialize per-tenant OverlayJoin (network bootstrap, IPAM/rehydrate,
    // `auth_revision` access-projection commit, and full-netmap + peer-delta
    // publication) so a 20+-node fleet reconnect storm never races
    // `get_or_create`, `unique_node_name`, `auth_revision`, or peer delta order.
    let mut tenant_join_guard = if pause_gate_active {
        None
    } else {
        let lock_wait = remaining_join_budget(join_deadline)
            .map(|rem| rem.min(OVERLAY_JOIN_LOCK_TIMEOUT))
            .unwrap_or(OVERLAY_JOIN_LOCK_TIMEOUT);
        if lock_wait.is_zero() {
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out waiting for queue; retry".into(),
            )
            .await;
            return;
        }
        match tokio::time::timeout(lock_wait, tenant_overlay_join_lock(tenant_id).lock_owned())
            .await
        {
            Ok(guard) => Some(guard),
            Err(_) => {
                refuse(
                    OverlayJoinRefusal::StoreUnavailable,
                    "overlay join queue busy; retry".into(),
                )
                .await;
                return;
            }
        }
    };

    let network = match await_with_join_budget(
        join_deadline,
        state.overlay_networks.get_or_create(tenant_id),
    )
    .await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            drop(tenant_join_guard.take());
            refuse(OverlayJoinRefusal::NetworkUnavailable, format!("{e}")).await;
            return;
        }
        Err(()) => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out loading network; retry".into(),
            )
            .await;
            return;
        }
    };
    let Some(network_id) = network.id else {
        warn!(%tenant_id, "overlay network missing _id");
        return;
    };

    // Rehydrate-on-rejoin (keeps the leased IP) or allocate a fresh one. The
    // lookup is LIVE-scoped: a machine that was removed from the fleet had its
    // node tombstoned and its host number recycled, so it must come back as a
    // brand-new node with a fresh lease rather than reviving the tombstone.
    // The WG public key is client-supplied but is used as an ADDRESSING key
    // (DERP registration authorizes against it; WireGuard keys peers by it).
    // Refuse a key already held by a DIFFERENT live node in this network —
    // otherwise a second enrolled device can advertise a peer's key and
    // black-hole its DERP traffic. Rotation by the SAME machine is unaffected.
    match await_with_join_budget(
        join_deadline,
        state
            .overlay_nodes
            .wg_key_taken_by_other(network_id, &wg_public_key, &machine_id),
    )
    .await
    {
        Ok(Ok(true)) => {
            // Keep `tenant_join_guard` held across the bounded rejected-key
            // lookup + revocation so a concurrent legitimate rejoin on the
            // same machine cannot install a fresh key before
            // `revoke_current_key` runs; if the lookup exceeds `join_deadline`,
            // drop the guard immediately and refuse `KeyUnauthorized`.
            match await_with_join_budget(
                join_deadline,
                state.overlay_nodes.find_same_machine_rejected_key_node(
                    network_id,
                    &machine_id,
                    &wg_public_key,
                ),
            )
            .await
            {
                Ok(Ok(Some(mut same_node))) => {
                    if same_node.deleted_at.is_none()
                        && !same_node.is_key_authorized_at(now_ms_truncated())
                        && let Some(id) = same_node.id
                    {
                        same_node = state
                            .overlay_nodes
                            .revoke_current_key(id, "expired")
                            .await
                            .unwrap_or(same_node);
                        enforce_node_key_revocation_or_expiry(state, &same_node).await;
                    }
                    same_node.node_ref = node_ref.clone();
                    same_node.wg_public_key = wg_public_key.clone();
                    order_auto_key_rotate_if_needed(state, &same_node, "auto_rejoin").await;
                }
                Ok(Ok(None)) | Ok(Err(_)) | Err(()) => {}
            }
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::KeyUnauthorized,
                "wg_public_key already held by another node or retired in network".to_string(),
            )
            .await;
            warn!(
                %tenant_id, %machine_id,
                "overlay.join: refused — wg_public_key already held by another node or retired in network"
            );
            return;
        }
        Ok(Ok(false)) => {}
        Ok(Err(e)) => {
            // Fail CLOSED: this check exists to stop one node hijacking
            // another's identity, so an unverifiable claim must not proceed.
            warn!(%tenant_id, %e, "overlay.join: wg key uniqueness check failed");
            return;
        }
        Err(()) => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out checking key uniqueness; retry".into(),
            )
            .await;
            return;
        }
    }

    // Temporary devices: the node carries its invitation's mark FROM ITS
    // INSERT, so no netmap ever ships it unmarked. Fails CLOSED regardless of
    // `native_device_invite_enabled`: disabling new invitations must never
    // drop isolation for already-enrolled temporary devices.
    let temporary_mark = match &node_ref {
        NodeRef::Agent { agent_id } => {
            match await_with_join_budget(
                join_deadline,
                meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, *agent_id),
            )
            .await
            {
                Ok(Ok(g)) => g.as_ref().map(temporary_mark_of),
                Ok(Err(_)) => {
                    drop(tenant_join_guard.take());
                    refuse(
                        OverlayJoinRefusal::StoreUnavailable,
                        "temporary-device lookup failed".to_string(),
                    )
                    .await;
                    return;
                }
                Err(()) => {
                    drop(tenant_join_guard.take());
                    refuse(
                        OverlayJoinRefusal::StoreUnavailable,
                        "overlay join timed out checking temporary invite; retry".into(),
                    )
                    .await;
                    return;
                }
            }
        }
        _ => None,
    };

    let existing_node = match await_with_join_budget(
        join_deadline,
        state
            .overlay_nodes
            .find_live_by_tenant_and_machine(tenant_id, &machine_id),
    )
    .await
    {
        Ok(res) => res,
        Err(()) => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out looking up node; retry".into(),
            )
            .await;
            return;
        }
    };

    let mut was_created = false;
    let mut key_changed = false;
    let mut self_node = match existing_node {
        Ok(Some(existing)) => {
            let Some(id) = existing.id else { return };
            // A temporary device's node is born marked; an unmarked row under
            // its machine id is not its node.
            if temporary_mark.is_some() && existing.temporary.is_none() {
                drop(tenant_join_guard.take());
                refuse(
                    OverlayJoinRefusal::NetworkUnavailable,
                    "temporary device: existing node is not its own".to_string(),
                )
                .await;
                warn!(%tenant_id, %machine_id, "overlay.join: temporary device met an unmarked node; refused");
                return;
            }
            // Keep the existing stable name (DNS mustn't churn on rejoin);
            // backfill a freshly-deduped one for a pre-Phase-0 empty row.
            let name = if existing.name.is_empty() {
                match await_with_join_budget(
                    join_deadline,
                    unique_node_name(state, tenant_id, network_id, &base_name, Some(id)),
                )
                .await
                {
                    Ok(n) => n,
                    Err(()) => {
                        drop(tenant_join_guard.take());
                        refuse(
                            OverlayJoinRefusal::StoreUnavailable,
                            "overlay join timed out selecting node name; retry".into(),
                        )
                        .await;
                        return;
                    }
                }
            } else {
                existing.name.clone()
            };
            let prev_wg_key = existing.wg_public_key.clone();
            match state
                .overlay_nodes
                .rehydrate(
                    id,
                    &node_ref,
                    &name,
                    &wg_public_key,
                    key_epoch,
                    &endpoints,
                    supports_quic,
                    supports_relay_single,
                    supports_derp,
                    supports_forced_derp,
                    supports_server_relay_strategy,
                    supports_derp_floor,
                    supports_overlay_echo,
                    supports_p2pctl,
                    supports_org_relay,
                    &advertised_routes,
                    route_offer_withheld.as_deref(),
                )
                .await
            {
                Ok(n) => {
                    if prev_wg_key != n.wg_public_key {
                        key_changed = true;
                        super::derp::evict_pubkey(state, network_id, &prev_wg_key);
                        crate::org_relay::revoke_node(state, id, "key_rotated").await;
                    }
                    n
                }
                Err(e) => {
                    if !existing.is_key_authorized_at(now_ms_truncated()) {
                        let evicted = state
                            .overlay_nodes
                            .revoke_current_key(id, "expired")
                            .await
                            .unwrap_or(existing);
                        enforce_node_key_revocation_or_expiry(state, &evicted).await;
                        order_auto_key_rotate_if_needed(state, &evicted, "auto_rejoin").await;
                    } else if matches!(&e, DaoError::Forbidden(_)) {
                        let mut target = existing;
                        target.node_ref = node_ref.clone();
                        order_auto_key_rotate_if_needed(state, &target, "auto_rejoin").await;
                    }
                    let refusal_reason = match &e {
                        DaoError::Forbidden(_) | DaoError::Validation(_) => {
                            OverlayJoinRefusal::KeyUnauthorized
                        }
                        _ => OverlayJoinRefusal::StoreUnavailable,
                    };
                    drop(tenant_join_guard.take());
                    refuse(refusal_reason, format!("{e}")).await;
                    warn!(%tenant_id, %e, "overlay.join: rehydrate failed");
                    return;
                }
            }
        }
        Ok(None) => {
            // Bound pre-allocation read-only name + block-list lookups by
            // `join_deadline` BEFORE allocating a new IPAM host ordinal; once
            // `allocate_host*` runs below, allocation-through-create is NEVER
            // cancelled mid-flight so no host ordinal can ever leak.
            let (mut name, blocks) = match await_with_join_budget(join_deadline, async {
                let name = unique_node_name(state, tenant_id, network_id, &base_name, None).await;
                let blocks = state.overlay_networks.block_list(&network).await;
                (name, blocks)
            })
            .await
            {
                Ok(v) => v,
                Err(()) => {
                    drop(tenant_join_guard.take());
                    refuse(
                        OverlayJoinRefusal::StoreUnavailable,
                        "overlay join timed out before address allocation; retry".into(),
                    )
                    .await;
                    return;
                }
            };
            if remaining_join_budget(join_deadline).is_some_and(|rem| rem.is_zero()) {
                drop(tenant_join_guard.take());
                refuse(
                    OverlayJoinRefusal::StoreUnavailable,
                    "overlay join timed out before address allocation; retry".into(),
                )
                .await;
                return;
            }
            const CREATE_ATTEMPTS: usize = 8;
            let mut created = None;
            let mut allocated_host: Option<(u32, String)> = None;
            let mut rejected_names: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            for attempt in 1..=CREATE_ATTEMPTS {
                let (host, ip) = match allocated_host.as_ref() {
                    Some((h, ip)) => (*h, ip.clone()),
                    None => {
                        // Multi-org P2a / FR-47 P5c: allocate a host ordinal
                        // (growing with a secondary block when multi-block is enabled).
                        let alloc = if state.settings.overlay.multi_block_enabled {
                            state
                                .overlay_networks
                                .allocate_host_or_grow(
                                    &network,
                                    state.settings.overlay.block_prefix,
                                )
                                .await
                        } else {
                            state
                                .overlay_networks
                                .allocate_host(network_id, blocks.capacity())
                                .await
                        };
                        let host = match alloc {
                            Ok(h) => h,
                            Err(e) => {
                                let reason = match e {
                                    DaoError::Validation(_) => {
                                        OverlayJoinRefusal::AddressSpaceExhausted
                                    }
                                    _ => OverlayJoinRefusal::StoreUnavailable,
                                };
                                drop(tenant_join_guard.take());
                                refuse(reason, format!("{e}")).await;
                                return;
                            }
                        };
                        let blocks = state.overlay_networks.block_list(&network).await;
                        let Some(ip) = blocks.ip_for_ordinal(host) else {
                            let _ = state.overlay_networks.release_host(network_id, host).await;
                            drop(tenant_join_guard.take());
                            refuse(
                                OverlayJoinRefusal::NetworkUnavailable,
                                format!(
                                    "the network's address space {:?} cannot express host \
                                     ordinal {host}",
                                    blocks.cidrs()
                                ),
                            )
                            .await;
                            return;
                        };
                        let existing_services =
                            match state.overlay_services.list_for_tenant(tenant_id).await {
                                Ok(svcs) => svcs,
                                Err(e) => {
                                    let _ = state
                                        .overlay_networks
                                        .release_host(network_id, host)
                                        .await;
                                    drop(tenant_join_guard.take());
                                    refuse(
                                        OverlayJoinRefusal::StoreUnavailable,
                                        format!("overlay service VIP check failed: {e}"),
                                    )
                                    .await;
                                    return;
                                }
                            };
                        if existing_services.iter().any(|s| s.vip_v4 == ip) {
                            warn!(%tenant_id, overlay_ip = %ip, attempt,
                                "overlay.join: allocated address collides with live service VIP; skipping");
                            if attempt == CREATE_ATTEMPTS {
                                drop(tenant_join_guard.take());
                                refuse(
                                    OverlayJoinRefusal::AddressSpaceExhausted,
                                    format!(
                                        "allocated address {ip} collides with live service VIP"
                                    ),
                                )
                                .await;
                                return;
                            }
                            continue;
                        }
                        allocated_host = Some((host, ip.clone()));
                        (host, ip)
                    }
                };
                match state
                    .overlay_nodes
                    .create(NewOverlayNode {
                        supports_invite_deadlines,
                        personal_access_owner_id: matches!(node_ref, NodeRef::Agent { .. })
                            .then(|| ObjectId::from_bytes([0; 12])),
                        tenant_id,
                        node_ref: node_ref.clone(),
                        network_id,
                        machine_id: machine_id.clone(),
                        name: name.clone(),
                        overlay_ip: ip.clone(),
                        wg_public_key: wg_public_key.clone(),
                        key_epoch,
                        endpoints: endpoints.clone(),
                        supports_quic,
                        supports_relay_single,
                        supports_derp,
                        supports_forced_derp,
                        supports_server_relay_strategy,
                        supports_derp_floor,
                        supports_overlay_echo,
                        supports_p2pctl,
                        supports_org_relay,
                        advertised_routes: advertised_routes.clone(),
                        route_offer_withheld: route_offer_withheld.clone(),
                        temporary: temporary_mark.clone(),
                    })
                    .await
                {
                    Ok(n) => {
                        was_created = true;
                        created = Some(n);
                        break;
                    }
                    Err(DaoError::DuplicateKey { constraint, detail }) => {
                        match classify_node_create_duplicate(constraint.as_deref(), &detail) {
                            CreateDuplicateKind::Name if attempt < CREATE_ATTEMPTS => {
                                // Keep our allocated `(host, ip)` and pick a fresh
                                // unique name instead of leaking an IP address (`P1-25`).
                                rejected_names.insert(name.clone());
                                let candidate = unique_node_name(
                                    state,
                                    tenant_id,
                                    network_id,
                                    &base_name,
                                    None,
                                )
                                .await;
                                name = if rejected_names.contains(&candidate) {
                                    format!("{base_name}-{}-{}", attempt + 1, next_epoch() % 10_000)
                                } else {
                                    candidate
                                };
                                warn!(
                                    %tenant_id,
                                    overlay_ip = %ip,
                                    attempt,
                                    next_name = %name,
                                    %detail,
                                    "overlay.join: node name conflicted; retrying with new name on same IP"
                                );
                            }
                            CreateDuplicateKind::Machine => {
                                // Concurrent join for the same machine won: release our
                                // unused IP ordinal and re-read the existing live node.
                                let _ =
                                    state.overlay_networks.release_host(network_id, host).await;
                                allocated_host = None;
                                match state
                                    .overlay_nodes
                                    .find_live_by_tenant_and_machine(tenant_id, &machine_id)
                                    .await
                                {
                                    Ok(Some(existing)) => {
                                        created = Some(existing);
                                        break;
                                    }
                                    Ok(None) if attempt < CREATE_ATTEMPTS => {
                                        warn!(
                                            %tenant_id,
                                            attempt,
                                            %detail,
                                            "overlay.join: concurrent live machine conflict disappeared; retrying"
                                        );
                                    }
                                    Ok(None) | Err(_) => {
                                        warn!(
                                            %tenant_id,
                                            attempt,
                                            %detail,
                                            "overlay.join: live machine conflict could not be re-read"
                                        );
                                        return;
                                    }
                                }
                            }
                            CreateDuplicateKind::Ip if attempt < CREATE_ATTEMPTS => {
                                // The IP is genuinely occupied by another live row; drop it
                                // (do not re-pool the poisoned slot) and allocate a fresh one.
                                allocated_host = None;
                                warn!(%tenant_id, overlay_ip = %ip, attempt, %detail,
                                    "overlay.join: allocated address is already taken; re-allocating");
                            }
                            kind => {
                                if !matches!(kind, CreateDuplicateKind::Ip) {
                                    let _ = state
                                        .overlay_networks
                                        .release_host(network_id, host)
                                        .await;
                                }
                                warn!(%tenant_id, ?kind, attempt, %detail, "overlay.join: node create exhausted retries");
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = state.overlay_networks.release_host(network_id, host).await;
                        warn!(%tenant_id, %e, "overlay.join: node create failed");
                        return;
                    }
                }
            }
            match created {
                Some(n) => n,
                None => return,
            }
        }
        Err(e) => {
            warn!(%tenant_id, %e, "overlay.join: node lookup failed");
            return;
        }
    };
    // WS-2 (P0.12): Split semantic `auth_revision` from per-node `connection_seq`.
    // Routine idempotent reconnects where membership, WG key, personal-owner
    // ceiling, temporary-access posture, and deadline capability are unchanged
    // rebind the connection in ONE PG UPDATE WITHOUT bumping `overlay_networks.auth_revision`
    // (killing the 284,471 auth_revision runaway!). Any semantic change (or an
    // active test pause hook) still reserves a fresh semantic `auth_revision`
    // and runs the full `store_access_projection` barrier.
    let mut semantic_changed = was_created || key_changed;
    let join_access_revision = if let NodeRef::Agent { agent_id } = node_ref {
        let result = async {
            let (owner, mark) = resolve_agent_access_posture(state, &self_node, agent_id).await?;
            let posture_changed = self_node.personal_access_owner_id != owner
                || self_node.temporary != mark
                || self_node.supports_invite_deadlines != supports_invite_deadlines
                || owner == Some(ObjectId::from_bytes([0; 12]));
            let needs_semantic_bump =
                was_created || key_changed || posture_changed || pause_gate_active;
            if needs_semantic_bump {
                let revision = reserve_access_revision(state, tenant_id)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("overlay network disappeared"))?;
                let node = store_access_projection(
                    state,
                    tenant_id,
                    agent_id,
                    revision,
                    Some((
                        connection_id,
                        instance.as_deref().unwrap_or(""),
                        supports_invite_deadlines,
                    )),
                )
                .await?
                .ok_or_else(|| anyhow::anyhow!("joining overlay node disappeared"))?;
                Ok::<_, anyhow::Error>((Some(revision), node, true))
            } else {
                let node = rebind_unchanged_join_connection(
                    state,
                    &self_node,
                    agent_id,
                    connection_id,
                    instance.as_deref().unwrap_or(""),
                    supports_invite_deadlines,
                )
                .await?;
                Ok::<_, anyhow::Error>((None, node, false))
            }
        }
        .await;
        match result {
            Ok((revision, node, changed)) => {
                self_node = node;
                semantic_changed = changed;
                revision
            }
            Err(error) => {
                drop(tenant_join_guard.take());
                refuse(
                    OverlayJoinRefusal::StoreUnavailable,
                    format!("access projection not committed: {error}"),
                )
                .await;
                return;
            }
        }
    } else {
        None
    };
    let network = match await_with_join_budget(
        join_deadline,
        state.overlay_networks.find_for_tenant(tenant_id),
    )
    .await
    {
        Ok(Ok(Some(network)))
            if join_access_revision.is_none_or(|r| network.auth_revision == r) =>
        {
            state
                .overlay_caches
                .record_tenant_auth_rev(tenant_id, network.auth_revision);
            network
        }
        Err(()) => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out confirming authority; retry".into(),
            )
            .await;
            return;
        }
        _ => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "authority changed during join".into(),
            )
            .await;
            return;
        }
    };
    invalidate_current_node(state, tenant_id, &machine_id);
    if let NodeRef::Agent { agent_id } = &self_node.node_ref {
        invalidate_agent_freshness(state, *agent_id);
    }
    // FR-19 P3c — what the join said beyond the row, for the mint: whether
    // this is the device's PRIMARY org and which port its relay server
    // listens on. Pod-local by design (the mint runs on this pod, by tenant
    // affinity) and overwritten on every rejoin so nothing stale survives a
    // build or an org that stopped saying it.
    if let Some(id) = self_node.id {
        let previous = state.org_relay.join_extras(id);
        let Some(listener_changed) = state.org_relay.note_join_from_connection(
            ident.connection_key(),
            connection_id,
            id,
            crate::org_relay::JoinExtras {
                org_primary,
                relay_port,
                relay_withdrawn: false,
                supports_org_relay_multi_candidate,
                supports_org_relay_discovery_cursor,
                supports_path_trial_v1,
                supports_path_backbone_v1,
                relay_backbone_ready,
                supports_backbone_only_v1,
            },
        ) else {
            debug!(?ident, "overlay: stale connection's join discarded");
            return;
        };
        let self_contained_join = self_node.temporary.is_some()
            || match &self_node.node_ref {
                NodeRef::Agent { agent_id } => !matches!(
                    meshharbor_core::containment::is_agent_contained(
                        &state.core,
                        *agent_id,
                        now_ms_truncated(),
                    )
                    .await,
                    Ok(false)
                ),
                NodeRef::TunnelClient { .. } => false,
            };
        let validated_kwg = if self_contained_join {
            None
        } else {
            meshharbor_remote_control::signaling::validate_kwg_advert(
                &self_node.overlay_ip,
                kwg_pubkey.as_deref(),
                kwg_port,
                kwg_ip.as_deref(),
            )
        };
        state
            .org_relay
            .set_kwg_advert(network_id, id, validated_kwg);
        crate::org_relay::resolve_and_cache_node_bucket(state, &self_node);
        if let NodeRef::Agent { agent_id } = &self_node.node_ref {
            state.org_relay.note_relay_agent_node(*agent_id, id);
        }
        let mut withdrawn = crate::org_relay::revoke_backbone_node_sync(
            state,
            tenant_id,
            id,
            previous.supports_path_backbone_v1 && !supports_path_backbone_v1,
            previous.relay_backbone_ready && !relay_backbone_ready,
        );
        if (previous.supports_backbone_only_v1 && !supports_backbone_only_v1)
            || (previous.relay_backbone_ready && !relay_backbone_ready)
        {
            withdrawn.extend(crate::org_relay::revoke_line_node_sync(
                state, tenant_id, id,
            ));
        }
        if listener_changed && let NodeRef::Agent { agent_id } = &self_node.node_ref {
            // The authenticated node withdrew or replaced its actual listener.
            // Retire only sessions it SERVES, never its healthy direct peers.
            crate::org_relay::revoke_relay_agent(state, tenant_id, *agent_id, "listener_changed")
                .await;
        }
        for event in withdrawn {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                state.peer_relay_audit.record(event),
            )
            .await;
        }
    }

    let sweep_now = now_ms_truncated();
    let (expiring_soon, expired_due) = match await_with_join_budget(join_deadline, async {
        let expiring = state
            .overlay_nodes
            .list_keys_expiring_soon(network_id, sweep_now)
            .await
            .unwrap_or_default();
        let due = state
            .overlay_nodes
            .list_keys_expired_due(network_id, sweep_now)
            .await
            .unwrap_or_default();
        (expiring, due)
    })
    .await
    {
        Ok(pair) => pair,
        Err(()) => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out during key sweep; retry".into(),
            )
            .await;
            return;
        }
    };
    for exp_soon in &expiring_soon {
        order_auto_key_rotate_if_needed(state, exp_soon, "auto_ttl").await;
    }
    for due_node in expired_due {
        let Some(due_id) = due_node.id else { continue };
        if let Ok(exp_node) = state
            .overlay_nodes
            .revoke_current_key(due_id, "expired")
            .await
        {
            enforce_node_key_revocation_or_expiry(state, &exp_node).await;
            order_auto_key_rotate_if_needed(state, &exp_node, "auto_ttl").await;
        }
    }

    // Bound ALL pre-publication read-only peer-listing and full-netmap shaping
    // phases by `join_deadline` so a slow Mongo read never retains
    // `tenant_join_guard` indefinitely while subsequent joins time out.
    let pre_shaping = await_with_join_budget(join_deadline, async {
        let net_ep = (!state.overlay_caches.current_node.ttl().is_zero()).then(|| {
            state
                .core
                .control_cache
                .overlay_nodes_by_net
                .capture_epoch(&network_id)
        });
        let all = match state
            .overlay_nodes
            .list_active_in_network(tenant_id, network_id)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                warn!(%tenant_id, %e, "overlay.join: peer list failed");
                return Err(false);
            }
        };
        if self_node.id.is_none() || !all.iter().any(|n| n.id == self_node.id) {
            debug!(
                ?ident,
                "overlay.join: node was tombstoned during join; aborting fan-out"
            );
            return Err(true);
        }
        if let Some(ep) = net_ep {
            warm_node_caches_if_epoch(state, network_id, ep, &all);
            state
                .core
                .control_cache
                .overlay_nodes_by_net
                .put_if_epoch(network_id, ep, Arc::new(all.clone()));
        }
        // P9 — presence: ghost rows (clean-leave Offline, or an agent whose
        // heartbeat went stale) ship `reachable = false` in the FULL netmap
        // instead of resurrecting as dialable peers on every rejoin.
        let reach = reachability(state, &all).await;
        // P1-4: we already waited for the joiner's observation BEFORE acquiring
        // `tenant_overlay_join_lock`; cheaply revalidate once here (0 ms sleep)
        // against the persisted `self_node` row.
        let joiner_zone = business_isolation::zone_of(state, iso, &self_node).await;
        let lines = business_isolation::lines(state, iso, self_node.tenant_id).await;
        // Batch source & zone lookups ONCE for the entire network and reuse them
        // across BOTH full-netmap shaping and peer-delta fan-out. Propagate
        // transient owner/membership errors rather than degrading to empty roles.
        let peer_sources = match try_resolve_peer_sources_batch(state, tenant_id, &all).await {
            Ok(map) => map,
            Err(e) => {
                warn!(%tenant_id, %e, "overlay.join: batched peer source/role lookup failed; refusing join for retry");
                return Err(false);
            }
        };
        let mut peer_zones = business_isolation::zones_of_batch(state, iso, tenant_id, &all).await;
        if let Some(self_id) = self_node.id {
            peer_zones.insert(self_id, joiner_zone);
        }
        let containment = match load_tenant_containment(state, tenant_id).await {
            Ok(map) => map,
            Err(e) => {
                warn!(%tenant_id, %e, "overlay.join: containment lookup failed; refusing join for retry");
                return Err(false);
            }
        };
        let shaped = shape_full_netmap_with_preloaded(
            state,
            &self_node,
            &all,
            &reach,
            Some(&lines),
            Some(&peer_sources),
            Some(&peer_zones),
            Some(&containment),
        )
        .await;
        Ok((
            all,
            joiner_zone,
            lines,
            peer_sources,
            peer_zones,
            containment,
            shaped,
        ))
    })
    .await;
    let (
        all,
        joiner_zone,
        lines,
        peer_sources,
        peer_zones,
        containment,
        ShapedNetmap {
            acl,
            self_src: joiner_src,
            peers,
        },
    ) = match pre_shaping {
        Ok(Ok(v)) => v,
        Ok(Err(true)) => return,
        Ok(Err(false)) => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join policy/peer lookup failed; retry".into(),
            )
            .await;
            return;
        }
        Err(()) => {
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out during shaping; retry".into(),
            )
            .await;
            return;
        }
    };
    // GEO-05 — a device that roamed into the other zone ends here, on its
    // rejoin: its sessions that no longer fit are revoked at once rather
    // than at expiry. Under `warn` only once its zone is known, so a late
    // observation is not logged as a refusal.
    let identity_id = match &self_node.node_ref {
        NodeRef::Agent { agent_id } => *agent_id,
        NodeRef::TunnelClient { tunnel_client_id } => *tunnel_client_id,
    };
    crate::org_relay::recheck_zones(state, identity_id, "zone_changed").await;

    if let Some(id) = self_node.id {
        state.admission_nodes.insert(id, self_node.clone());
        // Before the netmap, so the node's first requests already count afresh.
        let restarted = forget_restarted_grants(state, id, instance.as_deref());
        crate::org_relay::node_rejoined(state, id, instance.as_deref(), restarted).await;
    }

    if lines.restricted_read_failed
        || (lines.roles_read_failed && iso == business_isolation::Mode::Enforce)
    {
        warn!(
            tenant_id = %self_node.tenant_id,
            node = %self_node.name,
            restricted_read_failed = lines.restricted_read_failed,
            roles_read_failed = lines.roles_read_failed,
            "overlay.join: policy read failed; withholding degraded full netmap and peer deltas to preserve live peers, scheduling retry"
        );
        if state.org_relay.live_conn(ident.connection_key()).as_deref() == Some(connection_id)
            && let Some(self_id) = self_node.id
        {
            schedule_join_netmap_retry(
                state,
                tenant_id,
                network_id,
                self_id,
                ident.connection_key(),
                connection_id.to_string(),
            );
        }
        drop(tenant_join_guard.take());
        repush_forced_pairs_on_join(state, &self_node).await;
        return;
    }

    if let Some(self_id) = self_node.id {
        cancel_join_netmap_retry(state, tenant_id, self_id).await;
    }

    let self_fact = containment_fact_for(&self_node, &containment);
    let has_contained_in_tenant = containment.facts.values().any(|f| f.contained);

    // Overlay ACL — refresh the DERP relay allow table off the join path.
    // On unchanged routine reconnects where the network already has a live
    // table in RAM, the node's pubkey and permissions are unchanged (WS-2d).
    if (acl.gating()
        || iso == business_isolation::Mode::Enforce
        || lines.has_network_zones()
        || has_contained_in_tenant)
        && (semantic_changed || !state.derp_acl.contains_key(&network_id))
    {
        schedule_derp_acl_rebuild(state, tenant_id, network_id);
    }

    // Bound ALL remaining read-only metadata, probe-target, and offline-capability
    // reads by `join_deadline` BEFORE publication (`OverlayNetmap` + `peer_deltas`)
    // begins; once publication begins below, it runs uninterrupted to completion.
    let (
        magic_domain,
        nameservers,
        join_blocks,
        self_name_projection,
        relay_probe_targets,
        backbone_probe_targets,
        offline_cap_keys,
        offline_caps_not_before_ms,
        offline_max_age_s,
    ) = match await_with_join_budget(join_deadline, async {
        // Phase 2 MagicDNS — carry the tenant's DNS suffix + upstreams so the node
        // brings up its split-DNS resolver. Absent tenant settings → MagicDNS off.
        // Temporary and externally contained nodes never receive the org's MagicDNS zone.
        let (magic_domain, nameservers) = if self_fact.contained {
            magic_dns_for_node_with_containment(&self_node, true, None, Vec::new())
        } else {
            match state.tenants.find_by_id(tenant_id).await {
                Ok(t) => magic_dns_for_node_with_containment(
                    &self_node,
                    false,
                    t.settings.magic_dns_domain.clone(),
                    t.settings.magic_dns_nameservers.clone(),
                ),
                Err(e) => {
                    debug!(%tenant_id, %e, "overlay.join: tenant fetch for MagicDNS failed; DNS off");
                    (None, Vec::new())
                }
            }
        };
        // FR-47 P5d — the network's address space, read once for the netmap. Not
        // reused from the allocation path above: a node that REHYDRATED never went
        // near it, and a node that grew the space during its own join would hold a
        // list captured before the block it caused.
        let join_blocks = state.overlay_networks.block_list(&network).await;
        let self_name_projection = state
            .overlay_nodes
            .name_projection(&self_node)
            .await
            .ok()
            .flatten();
        let relay_probe_targets =
            crate::org_relay::probe_targets(state, &self_node, Some(&lines)).await;
        let backbone_probe_targets = if self_fact.contained {
            Vec::new()
        } else {
            crate::org_relay::backbone_probe_targets(state, &self_node, Some(&lines)).await
        };
        // FR-139 — attach tenant-scoped offline capability verification keys only
        // when the organization opted into `TenantSettings::offline_access`.
        let (offline_cap_keys, offline_caps_not_before_ms, offline_max_age_s) =
            offline_cap_netmap_fields(state, tenant_id).await;
        (
            magic_domain,
            nameservers,
            join_blocks,
            self_name_projection,
            relay_probe_targets,
            backbone_probe_targets,
            offline_cap_keys,
            offline_caps_not_before_ms,
            offline_max_age_s,
        )
    })
    .await
    {
        Ok(v) => v,
        Err(()) => {
            if state.org_relay.live_conn(ident.connection_key()).as_deref() == Some(connection_id)
                && let Some(self_id) = self_node.id
            {
                schedule_join_netmap_retry(
                    state,
                    tenant_id,
                    network_id,
                    self_id,
                    ident.connection_key(),
                    connection_id.to_string(),
                );
            }
            drop(tenant_join_guard.take());
            refuse(
                OverlayJoinRefusal::StoreUnavailable,
                "overlay join timed out before publication; retry".into(),
            )
            .await;
            return;
        }
    };
    let (stun_urls, strict_stun) = stun_policy_for_node(state, &self_node, &lines);
    let epoch = next_epoch();
    let auth_revision = network.auth_revision.max(1);
    let mut peer_deltas: Vec<(&OverlayNode, ServerMsg)> = Vec::with_capacity(all.len());
    for peer in all.iter().filter(|n| n.id != self_node.id) {
        let peer_id = peer.id.unwrap_or_default();
        let peer_src = peer_sources
            .get(&peer_id)
            .cloned()
            .unwrap_or(OverlaySource {
                node_id: peer_id,
                owner_user_id: None,
                role_ids: Vec::new(),
            });
        // The shaped peer here is the JOINER, whose identity we already have.
        let joiner_ingress = peer_identity_required(&acl, peer, &self_node).then_some(&joiner_src);
        // U2 — this recipient's edge is `peer → self_node` (the joiner).
        let verdict = server_relay_verdict(state, peer, &self_node);
        let recipient_zone = if iso == business_isolation::Mode::Off {
            None
        } else {
            peer_zones.get(&peer_id).copied().flatten()
        };
        let zones = lines.zones_for(
            iso,
            peer,
            recipient_zone,
            &self_node,
            joiner_zone,
            business_isolation::rides_lines(state, peer),
        );
        let peer_fact = containment_fact_for(peer, &containment);
        let (upserts, removes) = match shape_peer_with_containment(
            &acl,
            peer,
            &peer_src,
            &self_node,
            joiner_ingress,
            true,
            zones,
            peer_fact,
            self_fact,
        ) {
            Some(mut u) => {
                stamp_row_with_containment(
                    state,
                    &mut u,
                    peer,
                    &self_node,
                    verdict,
                    &containment,
                );
                (vec![u], vec![])
            }
            None => (vec![], vec![self_node.id.unwrap_or_default()]),
        };
        peer_deltas.push((
            peer,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts,
                removes,
            },
        ));
    }

    if await_with_join_budget(
        join_deadline,
        state.overlay_networks.current_auth_revision(tenant_id),
    )
    .await
    .ok()
    .and_then(Result::ok)
        != Some(auth_revision)
    {
        if state.org_relay.live_conn(ident.connection_key()).as_deref() == Some(connection_id)
            && let Some(self_id) = self_node.id
        {
            schedule_join_netmap_retry(
                state,
                tenant_id,
                network_id,
                self_id,
                ident.connection_key(),
                connection_id.to_string(),
            );
        }
        drop(tenant_join_guard.take());
        refuse(
            OverlayJoinRefusal::StoreUnavailable,
            "authority changed before join netmap; retry".into(),
        )
        .await;
        return;
    }

    // Full netmap → joiner, then deltas → peers, under `tenant_join_guard` so
    // no later join can overtake this revision's publication.
    let self_sent = send_to_node_checked(
        state,
        &self_node,
        ServerMsg::OverlayNetmap {
            org_relay_discovery: true,
            path_trial_v1: true,
            self_ip: self_node.overlay_ip.clone(),
            network: OverlayNetworkInfo {
                cidr: join_blocks
                    .cidr_for_ip(&self_node.overlay_ip)
                    .unwrap_or(&network.cidr)
                    .to_string(),
                cidrs: join_blocks.cidrs().to_vec(),
                org_relay_fallback_v1: true,
                org_relay_loss_v1: true,
                path_quality_v1: state.path_quality.mode() != crate::path_quality::Mode::Off,
                mtu: network.mtu,
                magic_domain,
                nameservers,
                self_name: self_name_projection
                    .as_ref()
                    .map(|(name, _)| name.clone())
                    .filter(|name| !name.is_empty()),
                self_node_id: self_node.id,
                self_name_revision: self_name_projection
                    .as_ref()
                    .and_then(|(_, revision)| *revision)
                    .map(|revision| revision.to_string()),
                stun_urls,
                strict_stun,
                central_relay_denied: central_relay_denied_for(&self_node, &lines),
                relay_probe_targets,
                backbone_probe_targets,
                auth_revision,
                network_id: network.id,
                offline_cap_keys,
                offline_caps_not_before_ms,
                offline_max_age_s,
                self_receive_only: self_fact.contained,
            },
            peers,
            epoch,
        },
        true,
    )
    .await;
    // FR-40 + live invite readiness — record BOTH the current-connection netmap
    // delivery receipt (`netmap_delivered_connection_id`) and `overlay_identity`
    // ONLY once the joiner's full netmap was actually sent.
    if self_sent {
        stamp_join_netmap_delivered(state, tenant_id, &self_node, Some(connection_id)).await;
    }
    let mut needs_retry = !self_sent;
    let has_peer_deltas = !peer_deltas.is_empty();

    for (peer, delta) in peer_deltas {
        if !send_to_node_checked(state, peer, delta, true).await {
            needs_retry = true;
        }
    }
    if (needs_retry
        || state
            .overlay_networks
            .current_auth_revision(tenant_id)
            .await
            .ok()
            != Some(auth_revision))
        && state.org_relay.live_conn(ident.connection_key()).as_deref() == Some(connection_id)
        && let Some(self_id) = self_node.id
    {
        schedule_join_netmap_retry(
            state,
            tenant_id,
            network_id,
            self_id,
            ident.connection_key(),
            connection_id.to_string(),
        );
    }
    drop(tenant_join_guard);

    // P7 — a node that restarted mid-escalation lost its client-side DERP pin
    // (it lives in process memory); re-push any unexpired forced pairs so it
    // can't resume the broken TURN tier against a still-pinned peer. This is
    // the ONLY re-delivery path a single-relay DIALER has — it never sends a
    // relay_request, so it can't pick the pin back up reactively.
    repush_forced_pairs_on_join(state, &self_node).await;
    // P1-3: reconcile serving relay backbone endpoints & authoritative probe
    // offers after an ordinary successful serving-relay rejoin (off the join lock).
    maybe_sync_serving_relay_backbone(state, &self_node, None).await;
    if !tenant_has_no_overlay_services(state, tenant_id).await {
        if self_node.temporary.is_none()
            && let Ok(services) = state.overlay_services.list_for_tenant(tenant_id).await
            && !services.is_empty()
            && (has_peer_deltas
                || services.iter().any(|svc| {
                    svc.backends.iter().any(|b| {
                        self_node.id.is_some_and(|nid| b.gateway_node_id == nid)
                            || matches!(self_node.node_ref, NodeRef::Agent { agent_id } if b.gateway_agent_id == agent_id)
                    })
                }))
        {
            crate::service_registry::broadcast_service_map_for_tenant(state, tenant_id).await;
        } else {
            crate::service_registry::push_service_map_for_node(state, &self_node).await;
        }
    }
}

/// FR-139 — compute `(offline_cap_keys, offline_caps_not_before_ms,
/// offline_max_age_s)` for an `OverlayNetworkInfo` snapshot. Returns empty
/// keys when offline access is off or management requires an online check.
async fn offline_cap_netmap_fields(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> (Vec<String>, Option<u64>, Option<u64>) {
    let Ok(tenant) = state
        .core
        .control_cache
        .tenants
        .get_or_load(&tenant_id, || async {
            state.core.tenants.find_by_id(tenant_id).await.map(Arc::new)
        })
        .await
    else {
        return (Vec::new(), None, None);
    };
    if !tenant.settings.offline_access
        || meshharbor_core::grants::configured(&state.core, tenant_id).await
    {
        return (Vec::new(), tenant.settings.offline_caps_not_before_ms, None);
    }
    (
        state.core.offline_cap.public_keys_b64().to_vec(),
        tenant.settings.offline_caps_not_before_ms,
        Some(meshharbor_remote_control::offline_cap::MAX_OFFLINE_CAP_TTL_SECS),
    )
}

struct JoinNetmapRetrySlot {
    generation: std::sync::atomic::AtomicU64,
    lock: tokio::sync::Mutex<()>,
}

fn cleanup_join_netmap_retry_slot(
    state: &NetworkState,
    key: (ObjectId, ObjectId),
    slot: std::sync::Arc<JoinNetmapRetrySlot>,
) {
    drop(slot);
    state
        .overlay_caches
        .join_netmap_retry_slots
        .remove_if(&key, |_, existing| {
            std::sync::Arc::strong_count(existing) == 1
        });
}

async fn cancel_join_netmap_retry(state: &NetworkState, tenant_id: ObjectId, self_id: ObjectId) {
    let key = (tenant_id, self_id);
    if let Some(slot) = state
        .overlay_caches
        .join_netmap_retry_slots
        .get(&key)
        .map(|e| e.value().clone())
    {
        slot.generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let _guard = slot.lock.lock().await;
        drop(_guard);
        cleanup_join_netmap_retry_slot(state, key, slot);
    }
}

const JOIN_RETRY_BACKOFF_MS: [u64; 6] = [200, 500, 1000, 2000, 4000, 8000];
const MAX_JOIN_NETMAP_RETRIES: usize = 20;

/// Full-jitter capped exponential backoff (`200ms -> 500ms -> 1s -> 2s -> 4s -> 8s` max).
/// `jitter_unit` in `[0.0, 1.0]` spreads concurrent retries across `[50ms, cap]`
/// so bursts never synchronize on the tenant join lock.
pub(crate) fn join_retry_backoff_ms(attempt: usize, jitter_unit: f64) -> u64 {
    let cap = JOIN_RETRY_BACKOFF_MS[attempt.min(JOIN_RETRY_BACKOFF_MS.len() - 1)];
    let clamped = jitter_unit.clamp(0.0, 1.0);
    let floor = 50u64.min(cap);
    floor + (((cap - floor) as f64) * clamped) as u64
}

fn retry_jitter_unit() -> f64 {
    use rand::Rng;
    rand::rng().random_range(0.0..1.0)
}

fn schedule_join_netmap_retry(
    state: &NetworkState,
    tenant_id: ObjectId,
    network_id: ObjectId,
    self_id: ObjectId,
    connection_key: ObjectId,
    expected_connection_id: String,
) {
    let key = (tenant_id, self_id);
    let slot = state
        .overlay_caches
        .join_netmap_retry_slots
        .entry(key)
        .or_insert_with(|| {
            std::sync::Arc::new(JoinNetmapRetrySlot {
                generation: std::sync::atomic::AtomicU64::new(0),
                lock: tokio::sync::Mutex::new(()),
            })
        })
        .clone();
    let my_gen = slot
        .generation
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
        + 1;
    let retry_state = state.clone();
    tokio::spawn(async move {
        for attempt in 0..MAX_JOIN_NETMAP_RETRIES {
            let delay_ms = join_retry_backoff_ms(attempt, retry_jitter_unit());
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            if slot.generation.load(std::sync::atomic::Ordering::Acquire) != my_gen
                || retry_state.org_relay.live_conn(connection_key).as_deref()
                    != Some(expected_connection_id.as_str())
            {
                cleanup_join_netmap_retry_slot(&retry_state, key, slot);
                return;
            }
            // Resolve the joiner's business zone OFF `tenant_overlay_join_lock`
            // so the up-to-2s `JOIN_ZONE_WAIT` poll never stalls serialized joins.
            let iso = business_isolation::mode(&retry_state);
            if iso == business_isolation::Mode::Enforce
                && let Ok(node) = retry_state.overlay_nodes.find_by_id(self_id).await
            {
                let _ = business_isolation::joiner_zone(&retry_state, iso, &node).await;
            }
            let outcome = {
                // Strict lock ordering: `tenant_overlay_join_lock` -> `slot.lock`
                // (matching `handle_overlay_join -> cancel_join_netmap_retry`) so
                // deferred full-netmap + peer-delta publication cannot be overtaken
                // by a newer concurrent join revision.
                let _tenant_guard = tenant_overlay_join_lock(tenant_id).lock_owned().await;
                let _guard = slot.lock.lock().await;
                if slot.generation.load(std::sync::atomic::Ordering::Acquire) != my_gen
                    || retry_state.org_relay.live_conn(connection_key).as_deref()
                        != Some(expected_connection_id.as_str())
                {
                    drop(_guard);
                    drop(_tenant_guard);
                    cleanup_join_netmap_retry_slot(&retry_state, key, slot);
                    return;
                }
                try_complete_join_netmap(
                    &retry_state,
                    tenant_id,
                    network_id,
                    self_id,
                    &slot.generation,
                    my_gen,
                    None,
                    Some((connection_key, expected_connection_id.as_str())),
                )
                .await
            };
            match outcome {
                JoinCompletionOutcome::Completed(post_work) => {
                    if let Some(work) = post_work {
                        run_join_post_work(&retry_state, tenant_id, work).await;
                    }
                    tracing::info!(
                        %tenant_id,
                        %self_id,
                        attempt,
                        "overlay.join: deferred full netmap and peer fan-out succeeded on retry"
                    );
                    cleanup_join_netmap_retry_slot(&retry_state, key, slot);
                    return;
                }
                JoinCompletionOutcome::Cancelled => {
                    cleanup_join_netmap_retry_slot(&retry_state, key, slot);
                    return;
                }
                JoinCompletionOutcome::Retry => {}
            }
        }
        warn!(
            %tenant_id,
            %self_id,
            max_retries = MAX_JOIN_NETMAP_RETRIES,
            "overlay.join: deferred full netmap retry exhausted bounded budget"
        );
        cleanup_join_netmap_retry_slot(&retry_state, key, slot);
    });
}

struct DerpRebuildSlot {
    dirty_gen: std::sync::atomic::AtomicU64,
    active: std::sync::atomic::AtomicBool,
}

fn cleanup_derp_rebuild_retry_slot(
    state: &NetworkState,
    key: (ObjectId, ObjectId),
    slot: std::sync::Arc<DerpRebuildSlot>,
) {
    drop(slot);
    state
        .overlay_caches
        .derp_rebuild_slots
        .remove_if(&key, |_, existing| {
            std::sync::Arc::strong_count(existing) == 1
                && !existing.active.load(std::sync::atomic::Ordering::Acquire)
        });
}

/// Genuine single-flight dirty-generation DERP ACL rebuild scheduler (WS-2d):
/// at most one active rebuild runs per `(tenant_id, network_id)`, bursts
/// arriving mid-rebuild coalesce into a single follow-up pass, and a short
/// production coalesce window (150ms) absorbs join-storm bursts without
/// delaying synchronous restrictive revocation rebuilds.
fn schedule_derp_acl_rebuild(state: &NetworkState, tenant_id: ObjectId, network_id: ObjectId) {
    let key = (tenant_id, network_id);
    let slot = state
        .overlay_caches
        .derp_rebuild_slots
        .entry(key)
        .or_insert_with(|| {
            std::sync::Arc::new(DerpRebuildSlot {
                dirty_gen: std::sync::atomic::AtomicU64::new(0),
                active: std::sync::atomic::AtomicBool::new(false),
            })
        })
        .value()
        .clone();
    slot.dirty_gen
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    if slot
        .active
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    let st = state.clone();
    let coalesce_burst = state
        .settings
        .app
        .environment
        .eq_ignore_ascii_case("production");
    tokio::spawn(async move {
        if coalesce_burst {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        loop {
            let seen_gen = slot.dirty_gen.load(std::sync::atomic::Ordering::Acquire);
            if !super::derp_acl::rebuild(&st, tenant_id, network_id).await {
                for attempt in 0..8usize {
                    let delay_ms = join_retry_backoff_ms(attempt, retry_jitter_unit());
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    if slot.dirty_gen.load(std::sync::atomic::Ordering::Acquire) != seen_gen {
                        break;
                    }
                    if super::derp_acl::rebuild(&st, tenant_id, network_id).await {
                        break;
                    }
                }
            }
            if slot.dirty_gen.load(std::sync::atomic::Ordering::Acquire) != seen_gen {
                continue;
            }
            slot.active
                .store(false, std::sync::atomic::Ordering::Release);
            if slot.dirty_gen.load(std::sync::atomic::Ordering::Acquire) != seen_gen
                && slot
                    .active
                    .compare_exchange(
                        false,
                        true,
                        std::sync::atomic::Ordering::AcqRel,
                        std::sync::atomic::Ordering::Acquire,
                    )
                    .is_ok()
            {
                continue;
            }
            break;
        }
        cleanup_derp_rebuild_retry_slot(&st, key, slot);
    });
}

struct CompletedJoinPostWork {
    self_node: OverlayNode,
    has_peer_deltas: bool,
    has_network_zones: bool,
}

enum JoinCompletionOutcome {
    Completed(Option<CompletedJoinPostWork>),
    Cancelled,
    Retry,
}

async fn run_join_post_work(
    state: &NetworkState,
    tenant_id: ObjectId,
    work: CompletedJoinPostWork,
) {
    let CompletedJoinPostWork {
        self_node,
        has_peer_deltas,
        has_network_zones,
    } = work;
    repush_forced_pairs_on_join(state, &self_node).await;
    if has_network_zones {
        maybe_sync_serving_relay_backbone(state, &self_node, None).await;
    }
    if !tenant_has_no_overlay_services(state, tenant_id).await {
        if self_node.temporary.is_none()
            && let Ok(services) = state.overlay_services.list_for_tenant(tenant_id).await
            && !services.is_empty()
            && (has_peer_deltas
                || services.iter().any(|svc| {
                    svc.backends.iter().any(|b| {
                        self_node.id.is_some_and(|nid| b.gateway_node_id == nid)
                            || matches!(self_node.node_ref, NodeRef::Agent { agent_id } if b.gateway_agent_id == agent_id)
                    })
                }))
        {
            crate::service_registry::broadcast_service_map_for_tenant(state, tenant_id).await;
        } else {
            crate::service_registry::push_service_map_for_node(state, &self_node).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_complete_join_netmap(
    state: &NetworkState,
    tenant_id: ObjectId,
    network_id: ObjectId,
    self_id: ObjectId,
    generation: &std::sync::atomic::AtomicU64,
    my_gen: u64,
    access: Option<(&str, u64)>,
    expected_connection: Option<(ObjectId, &str)>,
) -> JoinCompletionOutcome {
    let connection_still_current = || {
        expected_connection
            .is_none_or(|(key, conn)| state.org_relay.live_conn(key).as_deref() == Some(conn))
    };
    if !connection_still_current() {
        return if access.is_some() {
            JoinCompletionOutcome::Retry
        } else {
            JoinCompletionOutcome::Cancelled
        };
    }
    let self_node = match state.overlay_nodes.find_by_id(self_id).await {
        Ok(n) => n,
        Err(meshharbor_services::dao::base::DaoError::NotFound) => {
            return JoinCompletionOutcome::Completed(None);
        }
        Err(_) => return JoinCompletionOutcome::Retry,
    };
    if self_node.deleted_at.is_some() || !matches!(self_node.status, AgentStatus::Online) {
        return JoinCompletionOutcome::Completed(None);
    }
    let Ok(network) = overlay_network_cached(state, tenant_id).await else {
        return JoinCompletionOutcome::Retry;
    };
    let Ok(all) = state
        .overlay_nodes
        .list_active_in_network(tenant_id, network_id)
        .await
    else {
        return JoinCompletionOutcome::Retry;
    };
    let Some(self_node) = all.iter().find(|n| n.id == Some(self_id)).cloned() else {
        return JoinCompletionOutcome::Retry;
    };
    if access.is_some_and(|(_, revision)| network.auth_revision != revision) {
        return JoinCompletionOutcome::Retry;
    }
    let iso = business_isolation::mode(state);
    let identity_id = match &self_node.node_ref {
        NodeRef::Agent { agent_id } => *agent_id,
        NodeRef::TunnelClient { tunnel_client_id } => *tunnel_client_id,
    };
    if !crate::org_relay::recheck_zones(state, identity_id, "zone_changed").await {
        return JoinCompletionOutcome::Retry;
    }
    let lines = business_isolation::lines(state, iso, tenant_id).await;
    if lines.restricted_read_failed
        || (lines.roles_read_failed && iso == business_isolation::Mode::Enforce)
    {
        return JoinCompletionOutcome::Retry;
    }
    let reach = reachability(state, &all).await;
    // Reuse ONE batched source & zone lookup across both full-netmap shaping
    // and peer-delta fan-out (eliminating N+1 per-peer queries under the lock).
    let Ok(peer_sources) = try_resolve_peer_sources_batch(state, tenant_id, &all).await else {
        warn!(%tenant_id, %network_id, "overlay.join retry: batched peer source/role lookup failed; retrying");
        return JoinCompletionOutcome::Retry;
    };
    let peer_zones = business_isolation::zones_of_batch(state, iso, tenant_id, &all).await;
    let joiner_zone = if iso == business_isolation::Mode::Off {
        None
    } else {
        peer_zones.get(&self_id).copied().flatten()
    };
    let Ok(containment) = load_tenant_containment(state, tenant_id).await else {
        warn!(%tenant_id, %network_id, "overlay.join retry: containment lookup failed; retrying");
        return JoinCompletionOutcome::Retry;
    };
    let self_fact = containment_fact_for(&self_node, &containment);
    let has_contained_in_tenant = containment.facts.values().any(|f| f.contained);
    let ShapedNetmap {
        acl,
        self_src: joiner_src,
        peers,
    } = shape_full_netmap_with_preloaded(
        state,
        &self_node,
        &all,
        &reach,
        Some(&lines),
        Some(&peer_sources),
        Some(&peer_zones),
        Some(&containment),
    )
    .await;
    if (acl.gating()
        || iso == business_isolation::Mode::Enforce
        || lines.has_network_zones()
        || has_contained_in_tenant)
        && !super::derp_acl::rebuild(state, tenant_id, network_id).await
    {
        return JoinCompletionOutcome::Retry;
    }
    let (magic_domain, nameservers) = if self_fact.contained {
        magic_dns_for_node_with_containment(&self_node, true, None, Vec::new())
    } else {
        match state.tenants.find_by_id(tenant_id).await {
            Ok(t) => magic_dns_for_node_with_containment(
                &self_node,
                false,
                t.settings.magic_dns_domain.clone(),
                t.settings.magic_dns_nameservers.clone(),
            ),
            Err(_) => (None, Vec::new()),
        }
    };
    let join_blocks = state.overlay_networks.block_list(&network).await;
    let self_name_projection = state
        .overlay_nodes
        .name_projection(&self_node)
        .await
        .ok()
        .flatten();
    let relay_probe_targets =
        crate::org_relay::probe_targets(state, &self_node, Some(&lines)).await;
    let backbone_probe_targets = if self_fact.contained {
        Vec::new()
    } else {
        crate::org_relay::backbone_probe_targets(state, &self_node, Some(&lines)).await
    };
    if generation.load(std::sync::atomic::Ordering::Acquire) != my_gen {
        return JoinCompletionOutcome::Cancelled;
    }
    if !connection_still_current() {
        return if access.is_some() {
            JoinCompletionOutcome::Retry
        } else {
            JoinCompletionOutcome::Cancelled
        };
    }
    let epoch = next_epoch();
    let (stun_urls, strict_stun) = stun_policy_for_node(state, &self_node, &lines);
    let auth_revision = network.auth_revision.max(1);
    let self_reachable = is_reachable(&reach, &self_node);
    let mut peer_deltas: Vec<(&OverlayNode, ServerMsg)> = Vec::with_capacity(all.len());
    for peer in all.iter().filter(|n| n.id != self_node.id) {
        if generation.load(std::sync::atomic::Ordering::Acquire) != my_gen {
            return JoinCompletionOutcome::Cancelled;
        }
        let peer_id = peer.id.unwrap_or_default();
        let peer_src = peer_sources
            .get(&peer_id)
            .cloned()
            .unwrap_or(OverlaySource {
                node_id: peer_id,
                owner_user_id: None,
                role_ids: Vec::new(),
            });
        let joiner_ingress = peer_identity_required(&acl, peer, &self_node).then_some(&joiner_src);
        let verdict = server_relay_verdict(state, peer, &self_node);
        let recipient_zone = if iso == business_isolation::Mode::Off {
            None
        } else {
            peer_zones.get(&peer_id).copied().flatten()
        };
        let zones = lines.zones_for(
            iso,
            peer,
            recipient_zone,
            &self_node,
            joiner_zone,
            business_isolation::rides_lines(state, peer),
        );
        let peer_fact = containment_fact_for(peer, &containment);
        let (upserts, removes) = match shape_peer_with_containment(
            &acl,
            peer,
            &peer_src,
            &self_node,
            joiner_ingress,
            self_reachable,
            zones,
            peer_fact,
            self_fact,
        ) {
            Some(mut u) => {
                stamp_row_with_containment(
                    state,
                    &mut u,
                    peer,
                    &self_node,
                    verdict,
                    &containment,
                );
                (vec![u], vec![])
            }
            None => (vec![], vec![self_node.id.unwrap_or_default()]),
        };
        peer_deltas.push((
            peer,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts,
                removes,
            },
        ));
    }
    if generation.load(std::sync::atomic::Ordering::Acquire) != my_gen {
        return JoinCompletionOutcome::Cancelled;
    }
    // Capture & validate expected connection BEFORE sending or stamping delivery.
    let delivered_conn = match (access, expected_connection) {
        (Some((c, _)), _) => {
            if !connection_still_current() {
                return JoinCompletionOutcome::Retry;
            }
            Some(c.to_string())
        }
        (None, Some((key, expected))) => {
            if state.org_relay.live_conn(key).as_deref() != Some(expected) {
                return JoinCompletionOutcome::Cancelled;
            }
            Some(expected.to_string())
        }
        (None, None) => {
            if let NodeRef::Agent { agent_id } = self_node.node_ref {
                state.org_relay.live_conn(agent_id)
            } else {
                None
            }
        }
    };
    if state
        .overlay_networks
        .current_auth_revision(tenant_id)
        .await
        .ok()
        != Some(auth_revision)
    {
        return JoinCompletionOutcome::Retry;
    }
    if let Some((connection, revision)) = access {
        let written = sqlx::query(
            "UPDATE overlay_nodes \
             SET access_sent_auth_revision = $1, access_sent_epoch = $2 \
             WHERE id = $3 \
               AND deleted_at IS NULL \
               AND access_connection_id = $4 \
               AND access_connection_origin = $5 \
               AND access_projection_revision = $1",
        )
        .bind(revision as i64)
        .bind(epoch as i64)
        .bind(self_id)
        .bind(connection)
        .bind(state.pod.origin())
        .execute(state.core.db.pool())
        .await;
        if !written.is_ok_and(|r| r.rows_affected() == 1) {
            return JoinCompletionOutcome::Retry;
        }
        state
            .overlay_caches
            .active_access_barriers
            .insert(self_id, revision);
    }
    let (offline_cap_keys, offline_caps_not_before_ms, offline_max_age_s) =
        offline_cap_netmap_fields(state, tenant_id).await;
    if !send_to_node_checked(
        state,
        &self_node,
        ServerMsg::OverlayNetmap {
            org_relay_discovery: true,
            path_trial_v1: true,
            self_ip: self_node.overlay_ip.clone(),
            network: OverlayNetworkInfo {
                cidr: join_blocks
                    .cidr_for_ip(&self_node.overlay_ip)
                    .unwrap_or(&network.cidr)
                    .to_string(),
                cidrs: join_blocks.cidrs().to_vec(),
                org_relay_fallback_v1: true,
                org_relay_loss_v1: true,
                path_quality_v1: state.path_quality.mode() != crate::path_quality::Mode::Off,
                mtu: network.mtu,
                magic_domain,
                nameservers,
                self_name: self_name_projection
                    .as_ref()
                    .map(|(name, _)| name.clone())
                    .filter(|name| !name.is_empty()),
                self_node_id: self_node.id,
                self_name_revision: self_name_projection
                    .as_ref()
                    .and_then(|(_, revision)| *revision)
                    .map(|revision| revision.to_string()),
                stun_urls,
                strict_stun,
                central_relay_denied: central_relay_denied_for(&self_node, &lines),
                relay_probe_targets,
                backbone_probe_targets,
                auth_revision,
                network_id: network.id,
                offline_cap_keys,
                offline_caps_not_before_ms,
                offline_max_age_s,
                self_receive_only: self_fact.contained,
            },
            peers,
            epoch,
        },
        true,
    )
    .await
    {
        return JoinCompletionOutcome::Retry;
    }
    stamp_join_netmap_delivered(state, tenant_id, &self_node, delivered_conn.as_deref()).await;
    let mut all_peers_delivered = true;
    let has_peer_deltas = !peer_deltas.is_empty();
    for (peer, delta) in peer_deltas {
        if !send_to_node_checked(state, peer, delta, true).await {
            all_peers_delivered = false;
        }
    }
    if access.is_none()
        && (!all_peers_delivered
            || state
                .overlay_networks
                .current_auth_revision(tenant_id)
                .await
                .ok()
                != Some(auth_revision))
    {
        return JoinCompletionOutcome::Retry;
    }
    // Return post-publication work so callers execute it AFTER releasing
    // `tenant_overlay_join_lock` and the retry slot lock.
    JoinCompletionOutcome::Completed(Some(CompletedJoinPostWork {
        self_node,
        has_peer_deltas,
        has_network_zones: lines.has_network_zones(),
    }))
}

async fn stamp_join_netmap_delivered(
    state: &NetworkState,
    tenant_id: ObjectId,
    self_node: &OverlayNode,
    connection_id: Option<&str>,
) {
    if let (Some(node_id), Some(conn)) = (self_node.id, connection_id)
        && !conn.is_empty()
    {
        let origin = state.pod.origin();
        let _ = sqlx::query(
            "UPDATE overlay_nodes \
             SET netmap_delivered_connection_id = $1, netmap_delivered_origin = $2 \
             WHERE id = $3 \
               AND deleted_at IS NULL \
               AND access_connection_id = $1 \
               AND access_connection_origin = $2",
        )
        .bind(conn)
        .bind(&origin)
        .bind(node_id)
        .execute(state.core.db.pool())
        .await;
    }
    if let NodeRef::Agent { agent_id } = self_node.node_ref {
        let identity = meshharbor_remote_control::models::OverlayIdentity {
            public_key: self_node.wg_public_key.clone(),
            key_epoch: self_node.key_epoch,
            joined_at: now_ms_truncated(),
        };
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = st
                .fleet
                .agents
                .record_overlay_identity(tenant_id, agent_id, &identity)
                .await
            {
                warn!(%tenant_id, %agent_id, %e, "overlay.join: overlay_identity write failed");
            }
        });
    }
}

async fn maybe_sync_serving_relay_backbone(
    state: &NetworkState,
    node: &OverlayNode,
    preloaded: Option<&crate::network_zones::TenantZoneSnapshot>,
) {
    let NodeRef::Agent { agent_id } = node.node_ref else {
        return;
    };
    let has_zones = match preloaded {
        Some(snapshot) => snapshot.has_zones(),
        None => find_overlay_network_cached(state, node.tenant_id)
            .await
            .ok()
            .flatten()
            .is_some_and(|n| !n.zones.is_empty()),
    };
    if !has_zones {
        return;
    }
    let is_serving_relay = if let Some(projs) = state
        .core
        .control_cache
        .tenant_zone_agents
        .get_cached(&node.tenant_id)
        && let Some(proj) = projs.iter().find(|p| p.id == agent_id)
    {
        proj.peer_relay_serve
    } else {
        let Ok(agent) = state.fleet.agents.find_by_id(agent_id).await else {
            return;
        };
        agent.peer_relay_policy.serve && agent.deleted_at.is_none()
    };
    if !is_serving_relay {
        return;
    }
    // Trigger the async debounced, diff-suppressed reconciler OFF any
    // join lock so dynamic endpoint updates coalesce cleanly.
    crate::network_zones::schedule_relay_backbone_sync(state, node.tenant_id);
}

fn node_recently_seen_ms(last_seen: DateTime, now_ms: i64) -> bool {
    now_ms.saturating_sub(last_seen.timestamp_millis()) < (NODE_STALE_AFTER_MS / 2)
}

fn endpoints_fanout_unchanged(
    previous: Option<&OverlayNode>,
    candidates: &[String],
    now_ms: i64,
) -> bool {
    previous.is_some_and(|p| {
        p.endpoints == candidates
            && matches!(p.status, AgentStatus::Online)
            && node_recently_seen_ms(p.last_seen_at, now_ms)
    })
}

fn srflx_fanout_unchanged(
    previous: Option<&OverlayNode>,
    candidates: &[String],
    nat: Option<&str>,
    udp_dialer_ok: Option<bool>,
    now_ms: i64,
) -> bool {
    previous.is_some_and(|p| {
        p.srflx_endpoints == candidates
            && p.srflx_nat.as_deref() == nat
            && p.udp_dialer_ok == udp_dialer_ok
            && matches!(p.status, AgentStatus::Online)
            && node_recently_seen_ms(p.last_seen_at, now_ms)
    })
}

/// Refresh persisted `caps_measured_at` when an unchanged capability vector
/// arrives and the last measurement is at least 20 minutes old, preventing
/// stable networks from aging past the 60-minute `fresh_caps` window (`P1-26`).
const CAPS_REFRESH_INTERVAL_MS: i64 = 20 * 60 * 1000;

fn netcheck_fanout_unchanged(
    previous: Option<&OverlayNode>,
    caps: meshharbor_remote_control::signaling::CapVectorWire,
) -> bool {
    previous.is_some_and(|p| {
        p.caps == Some(caps) && fresh_caps(p).is_some() && matches!(p.status, AgentStatus::Online)
    })
}

fn netcheck_needs_persist(
    previous: Option<&OverlayNode>,
    caps: meshharbor_remote_control::signaling::CapVectorWire,
    now_ms: i64,
) -> bool {
    if !netcheck_fanout_unchanged(previous, caps) {
        return true;
    }
    previous
        .and_then(|p| p.caps_measured_at)
        .is_none_or(|at| now_ms.saturating_sub(at.timestamp_millis()) >= CAPS_REFRESH_INTERVAL_MS)
}

/// Trickle: update the node's candidates → fan an upsert delta so peers
/// learn the new endpoints.
/// WS-2c: Check-before-write against cached `self_node.endpoints` FIRST — if
/// unchanged (and recently seen online), return immediately with 0 DB writes
/// and 0 cache invalidations! On genuine change, write-through to RAM caches.
async fn handle_overlay_endpoints(
    state: &NetworkState,
    ident: NodeIdentity,
    candidates: Vec<String>,
) {
    let Some(self_node) = current_node(state, ident).await else {
        debug!(?ident, "overlay.endpoints before join; ignoring");
        return;
    };
    let Some(self_id) = self_node.id else { return };
    let now_ms = now_ms_truncated().timestamp_millis();
    if probe_cutoff_on_change_enabled()
        && endpoints_fanout_unchanged(Some(&self_node), &candidates, now_ms)
    {
        return;
    }
    let previous = match state
        .overlay_nodes
        .update_endpoints(self_id, &candidates)
        .await
    {
        Ok(previous) => previous,
        Err(e) => {
            warn!(%self_id, %e, "overlay.endpoints: update failed");
            return;
        }
    };
    let unchanged = endpoints_fanout_unchanged(
        previous.as_ref(),
        &candidates,
        now_ms_truncated().timestamp_millis(),
    );
    let before = previous.clone().unwrap_or_else(|| self_node.clone());
    note_probe_addresses(state, self_id, previous, |n| {
        n.endpoints = candidates.clone()
    });
    let mut updated = self_node;
    updated.endpoints = candidates;
    updated.last_seen_at = now_ms_truncated();
    updated.status = AgentStatus::Online;
    write_through_current_node(state, &updated);
    if unchanged {
        return;
    }
    let epoch = next_epoch();
    fan_upsert_shaped(state, &updated, epoch, true).await;
    if relay_addresses_moved(&before, &updated) {
        maybe_sync_serving_relay_backbone(state, &updated, None).await;
    }
}

fn probe_cutoff_on_change_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("MESHHARBOR__OVERLAY__PROBE_CUTOFF_ON_CHANGE").as_deref(),
            Ok("0") | Ok("false") | Ok("off")
        )
    })
}

/// Did a trickle change the addresses a serving relay is reached at
/// ([`crate::org_relay::relay_endpoints`], the only node input of the
/// backbone endpoints)? Clients re-advertise unchanged candidates on a timer
/// (the plane srflx forwarder, every NAT keepalive), and each sync bumps the
/// tenant's zone AND auth revision and re-pushes every relay's directive.
/// Field, 2026-11-17: once strict zones regained STUN, seven relays'
/// 20 s re-adverts made 21 bumps a minute, and a join that spanned one was
/// refused "authority changed before join netmap".
/// Measurement provenance after an address write: a measurement of or by this
/// node stays current while the addresses its relay endpoints are built from
/// ([`crate::org_relay::relay_endpoints`]) stay the same. `previous` is the
/// row as the write found it (atomic with the write, so concurrent writes
/// cannot each compare against the same stale read); `apply` is the write.
///
/// Field, 2026-11-22: nodes re-advertise their addresses on a timer and on
/// every relay link they bring up (a new local port, the same address). When
/// each re-advert advanced the cutoff, a link into a node counted only if it
/// was measured in the seconds since — the 25 ms line was never current, and
/// a pair whose end re-advertised had no measured crossing at all.
/// `MESHHARBOR__OVERLAY__PROBE_CUTOFF_ON_CHANGE=0` restores "every write
/// advances it".
fn note_probe_addresses(
    state: &NetworkState,
    node_id: ObjectId,
    previous: Option<OverlayNode>,
    apply: impl FnOnce(&mut OverlayNode),
) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let on = *ON.get_or_init(|| {
        !matches!(
            std::env::var("MESHHARBOR__OVERLAY__PROBE_CUTOFF_ON_CHANGE").as_deref(),
            Ok("0") | Ok("false") | Ok("off")
        )
    });
    let moved = match previous {
        Some(before) if on => {
            let mut after = before.clone();
            apply(&mut after);
            let addresses = |n: &OverlayNode| {
                crate::org_relay::relay_endpoints(n, 0, &[])
                    .map(|v| v.into_iter().collect::<std::collections::BTreeSet<_>>())
            };
            addresses(&before) != addresses(&after)
        }
        _ => true,
    };
    if moved {
        state.org_relay.note_probe_endpoint_change(node_id);
    }
}

fn relay_addresses_moved(before: &OverlayNode, after: &OverlayNode) -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| {
        !matches!(
            std::env::var("MESHHARBOR__OVERLAY__BACKBONE_SYNC_ON_CHANGE").as_deref(),
            Ok("0") | Ok("false") | Ok("off")
        )
    }) {
        return true;
    }
    // Canonical per-tier BTreeSet comparison (matching `note_probe_addresses`
    // while keeping source priority `srflx > LAN > trickled` observable when a
    // preferred tier genuinely changes).
    let tier_set = |eps: &[String]| -> std::collections::BTreeSet<String> {
        eps.iter()
            .filter_map(|cand| cand.parse::<std::net::SocketAddr>().ok())
            .filter(|sa| meshharbor_core::net::is_global_unicast(&sa.ip()))
            .map(|sa| std::net::SocketAddr::new(sa.ip(), 0).to_string())
            .collect()
    };
    let canonical = |n: &OverlayNode| {
        (
            tier_set(&n.srflx_endpoints),
            tier_set(&n.lan_endpoints),
            tier_set(&n.endpoints),
        )
    };
    canonical(before) != canonical(after)
}

/// NAT-traversal Phase B/C — the node trickled its server-reflexive (srflx)
/// candidates (and, Phase C, its probed `nat` type). Store them in the SEPARATE
/// `srflx_endpoints`/`srflx_nat` bucket (so a relay trickle can't clobber them)
/// → fan an upsert delta so peers learn the srflx + NAT type and can dial this
/// node directly through its NAT (skipping the punch only when both ends are
/// symmetric). Stored verbatim: the dial side already filters to public IPv4
/// (`direct::pick_public_endpoint`), and a peer only dials the srflx of an
/// ACL-authorised netmap peer — same trust model as `endpoints`/`lan_endpoints`.
async fn handle_overlay_srflx(
    state: &NetworkState,
    ident: NodeIdentity,
    candidates: Vec<String>,
    nat: Option<String>,
    udp_dialer_ok: Option<bool>,
) {
    let Some(self_node) = current_node(state, ident).await else {
        debug!(?ident, "overlay.srflx before join; ignoring");
        return;
    };
    let Some(self_id) = self_node.id else { return };
    // Dialer honesty — a latch flip is rare, role-flipping evidence; make it
    // greppable on the server the moment it lands.
    if udp_dialer_ok == Some(false) && self_node.udp_dialer_ok != Some(false) {
        tracing::info!(
            %self_id, node = %self_node.name,
            "overlay.srflx: node declared NOT dialer-capable (raw dials to relay-band ports don't land) — its pairs anchor from here"
        );
    }
    let now_ms = now_ms_truncated().timestamp_millis();
    if probe_cutoff_on_change_enabled()
        && srflx_fanout_unchanged(
            Some(&self_node),
            &candidates,
            nat.as_deref(),
            udp_dialer_ok,
            now_ms,
        )
    {
        return;
    }
    let previous = match state
        .overlay_nodes
        .update_srflx_endpoints(self_id, &candidates, nat.as_deref(), udp_dialer_ok)
        .await
    {
        Ok(previous) => previous,
        Err(e) => {
            warn!(%self_id, %e, "overlay.srflx: update failed");
            return;
        }
    };
    let unchanged = srflx_fanout_unchanged(
        previous.as_ref(),
        &candidates,
        nat.as_deref(),
        udp_dialer_ok,
        now_ms_truncated().timestamp_millis(),
    );
    let before = previous.clone().unwrap_or_else(|| self_node.clone());
    note_probe_addresses(state, self_id, previous, |n| {
        n.srflx_endpoints = candidates.clone()
    });
    let mut updated = self_node;
    updated.srflx_endpoints = candidates;
    updated.srflx_nat = nat;
    updated.udp_dialer_ok = udp_dialer_ok;
    updated.last_seen_at = now_ms_truncated();
    updated.status = AgentStatus::Online;
    crate::org_relay::resolve_and_cache_node_bucket(state, &updated);
    write_through_current_node(state, &updated);
    if unchanged {
        return;
    }
    let epoch = next_epoch();
    fan_upsert_shaped(state, &updated, epoch, true).await;
    // GEO-04 — a trickled address can contradict the zone the node's
    // sessions were minted on.
    let identity_id = match &updated.node_ref {
        NodeRef::Agent { agent_id } => *agent_id,
        NodeRef::TunnelClient { tunnel_client_id } => *tunnel_client_id,
    };
    if business_isolation::mode(state) == business_isolation::Mode::Enforce {
        crate::org_relay::recheck_zones(state, identity_id, "zone_conflict").await;
    } else {
        crate::org_relay::recheck_trial_zones(state, identity_id, "zone_conflict").await;
    }
    if relay_addresses_moved(&before, &updated) {
        maybe_sync_serving_relay_backbone(state, &updated, None).await;
    }
}

/// Phase B (overlay v3) — store a node's measured capability vector and fan
/// the delta (peers re-read `NetmapPeer.caps` behind the freshness gate).
/// A CHANGED vector logs at INFO — it is exactly the evidence the selection
/// layers act on from PR-B3.
async fn handle_overlay_netcheck(
    state: &NetworkState,
    ident: NodeIdentity,
    caps: meshharbor_remote_control::signaling::CapVectorWire,
) {
    let Some(self_node) = current_node(state, ident).await else {
        debug!(?ident, "overlay.netcheck before join; ignoring");
        return;
    };
    let Some(self_id) = self_node.id else { return };
    if self_node.caps != Some(caps) {
        tracing::info!(
            %self_id, node = %self_node.name,
            stun_udp = caps.stun_udp,
            relay_band_udp = ?caps.relay_band_udp,
            derp_ws_ok = caps.derp_ws_ok,
            "overlay.netcheck: capability vector changed"
        );
    }
    let now_ms = now_ms_truncated().timestamp_millis();
    if !netcheck_needs_persist(Some(&self_node), caps, now_ms) {
        return;
    }
    let previous = match state
        .overlay_nodes
        .update_netcheck_caps(self_id, caps)
        .await
    {
        Ok(previous) => previous,
        Err(e) => {
            warn!(%self_id, %e, "overlay.netcheck: store failed");
            return;
        }
    };
    let mut updated = self_node;
    updated.caps = Some(caps);
    updated.caps_measured_at = Some(now_ms_truncated());
    updated.last_seen_at = now_ms_truncated();
    updated.status = AgentStatus::Online;
    write_through_current_node(state, &updated);
    if netcheck_fanout_unchanged(previous.as_ref(), caps) {
        return;
    }
    let epoch = next_epoch();
    fan_upsert_shaped(state, &updated, epoch, true).await;
}

/// Phase B — the freshness gate: a vector older than 3× the measurement
/// cadence (20 min) is surfaced as ABSENT, so a stalled prober can never
/// stay fleet-authoritative (consumers then fall back to presence rules).
fn fresh_caps(node: &OverlayNode) -> Option<meshharbor_remote_control::signaling::CapVectorWire> {
    const CAPS_FRESH_MS: i64 = 60 * 60 * 1000; // 3 × the 20-min cadence
    let at = node.caps_measured_at?;
    let age_ms = now_ms_truncated().timestamp_millis() - at.timestamp_millis();
    if age_ms > CAPS_FRESH_MS {
        return None;
    }
    node.caps
}

/// Phase E — does this end need a TLS variant to reach coturn AT ALL?
/// Measured `!stun_udp` when a fresh vector exists, srflx-emptiness as the
/// legacy proxy otherwise. Feeds the region-level grant filter
/// (`select_pair_region`) so a TLS-only end is never granted a region
/// without a TLS listener.
fn needs_tls_relay(node: &OverlayNode) -> bool {
    fresh_caps(node)
        .map(|c| !c.stun_udp)
        .unwrap_or_else(|| node.srflx_endpoints.is_empty())
}

/// Graceful leave (or WS teardown): mark offline + tell peers to drop.
/// Security removal is not an ordinary offline event: recipients must drop
/// installed keys/routes, not retain a cached peer. Operates only on live
/// same-network join snapshots and bounded outbound queues; never queries DB.
pub fn revoke_agent_admission(state: &NetworkState, agent_id: ObjectId) {
    let victims: Vec<_> = state
        .admission_nodes
        .iter()
        .filter(|entry| matches!(entry.node_ref, NodeRef::Agent { agent_id: id } if id == agent_id))
        .map(|entry| entry.value().clone())
        .collect();
    invalidate_agent_freshness(state, agent_id);
    let mut affected_tenants = std::collections::HashSet::new();
    for node in victims {
        let Some(id) = node.id else { continue };
        affected_tenants.insert(node.tenant_id);
        invalidate_current_node(state, node.tenant_id, &node.machine_id);
        state.admission_nodes.remove(&id);
        let msg = ServerMsg::OverlayNetmapDelta {
            epoch: next_epoch(),
            auth_revision: 0,
            upserts: vec![],
            removes: vec![id],
        };
        for peer in state
            .admission_nodes
            .iter()
            .filter(|p| p.tenant_id == node.tenant_id && p.network_id == node.network_id)
        {
            match peer.node_ref {
                NodeRef::Agent { agent_id } => {
                    let _ = state.fleet.rc_hub.send_to_agent(agent_id, msg.clone());
                }
                NodeRef::TunnelClient { tunnel_client_id } => {
                    let tx = state
                        .overlay_nodes_by_id
                        .get(&tunnel_client_id)
                        .map(|e| e.value().clone());
                    if let Some(tx) = tx
                        && let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) =
                            tx.try_send(msg.clone())
                    {
                        disconnect_stalled_tunnel_client(state, tunnel_client_id, &tx);
                    }
                }
            }
        }
        if let Ok(bytes) = BASE64.decode(&node.wg_public_key)
            && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            state.derp_registry.remove(&(node.network_id, key));
            if let Some(cancel) = state.derp_cancels.get(&(node.network_id, key)) {
                cancel.notify_one();
            }
        }
    }
    if !affected_tenants.is_empty()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        let st = state.clone();
        handle.spawn(async move {
            for tenant_id in affected_tenants {
                if !tenant_has_no_overlay_services(&st, tenant_id).await {
                    crate::service_registry::broadcast_service_map_for_tenant(&st, tenant_id).await;
                }
            }
        });
    }
}

pub async fn handle_overlay_leave(state: &NetworkState, ident: NodeIdentity) {
    overlay_leave(state, ident, true).await;
}

/// An agent's control connection closed without a graceful leave: the same
/// as [`handle_overlay_leave`], except that its org-relay sessions get
/// [`crate::org_relay::DEVICE_LEFT_GRACE`] to see it back
/// ([`crate::org_relay::connection_lost`]).
pub async fn handle_overlay_disconnect(state: &NetworkState, ident: NodeIdentity) {
    overlay_leave(state, ident, false).await;
}

async fn overlay_leave(state: &NetworkState, ident: NodeIdentity, graceful: bool) {
    state.overlay_caches.node_identity.invalidate(&ident);
    if let NodeIdentity::Agent(agent_id) = ident {
        invalidate_agent_freshness(state, agent_id);
    }
    let Some((tenant_id, machine_id, _name)) = resolve_tenant_and_machine(state, ident).await
    else {
        return;
    };
    invalidate_current_node(state, tenant_id, &machine_id);
    let Ok(Some(self_node)) = state
        .overlay_nodes
        .find_live_by_tenant_and_machine(tenant_id, &machine_id)
        .await
    else {
        return; // never joined the overlay — nothing to tear down
    };
    let Some(self_id) = self_node.id else { return };
    state.admission_nodes.remove(&self_id);
    state.path_quality.forget_node(self_id);
    // FR-19 — a party that leaves takes its relay sessions with it: the
    // other member and the relay hear the revoke now rather than at the
    // session's absolute lifetime.
    if graceful {
        crate::org_relay::revoke_node(state, self_id, "device_left").await;
    } else {
        crate::org_relay::connection_lost(state, self_id).await;
    }
    let _ = state
        .overlay_nodes
        .mark_status(self_id, AgentStatus::Offline)
        .await;
    if !self_node.is_key_authorized_at(now_ms_truncated()) {
        let evicted = state
            .overlay_nodes
            .revoke_current_key(self_id, "expired")
            .await
            .unwrap_or(self_node);
        enforce_node_key_revocation_or_expiry(state, &evicted).await;
        order_auto_key_rotate_if_needed(state, &evicted, "auto_ttl").await;
        return;
    }
    let epoch = next_epoch();
    // Grey the row out; do NOT delete it. A `removes` delta made every
    // connected peer drop the node from `current_peers` entirely, so a host
    // that merely restarted VANISHED from `mh peers` — while a host that
    // was already down when you joined rendered a normal `offline` row (it
    // arrives in the full netmap with P9 presence). Same server state, two
    // renderings, decided purely by when you happened to join.
    //
    // An offline upsert is also strictly less work for the receiver than the
    // remove was: `peer_config_from_netmap` drops `reachable = false` peers,
    // so peers stop dialing/probing this node IMMEDIATELY rather than at
    // their next rejoin — which is the same goal P9 pursued from the join
    // side. `removes` keeps its one honest producer, `release_overlay_node`:
    // a device that was actually released does disappear.
    fan_upsert_shaped(state, &self_node, epoch, false).await;
}

/// U1 — the requester's self-reported evidence riding a relay request. All
/// fields default-inert for legacy clients.
struct RelayRequestEvidence {
    current_kind: Option<String>,
    reason: Option<String>,
    derp_mux_failed: bool,
}

/// Metadata-only discovery, not the TURN/session allocation path. Source
/// identity comes from the authenticated socket, never a caller-supplied id.
async fn handle_org_relay_discover(
    state: &NetworkState,
    ident: NodeIdentity,
    peer_node_id: ObjectId,
    request_id: u64,
    cursor: Option<meshharbor_remote_control::signaling::OrgRelayDiscoveryCursorWire>,
    scan: Option<meshharbor_remote_control::signaling::OrgRelayDiscoveryScanWire>,
) {
    let Some(requester) = current_node(state, ident).await else {
        return;
    };
    let Some(requester_id) = requester.id else {
        return;
    };
    // A reserved self-key on the existing limiter: mint candidates exclude
    // the requester, so this never consumes its requester->relay mint budget.
    // Bound before a peer lookup; arbitrary ids cannot create limiter keys.
    if !state
        .relay_rate_limiter
        .check_bounded(requester_id, requester_id, 6)
    {
        return;
    }
    let peer = match node_by_id_cached(state, peer_node_id).await {
        Ok(peer)
            if peer.tenant_id == requester.tenant_id
                && peer_node_id != requester_id
                && peer.deleted_at.is_none()
                && peer.is_key_authorized_at(now_ms_truncated()) =>
        {
            peer
        }
        _ => return,
    };
    // Same pair visibility guard as relay_request, with unreadable policy
    // inputs failing closed rather than leaking discovery metadata.
    if pair_both_contained(state, &requester, &peer).await {
        return;
    }
    let Ok(acl) = try_load_acl(state, requester.tenant_id, PolicyLoad::Always).await else {
        return;
    };
    if acl.enforcing() {
        let Ok(source) = try_overlay_source_of(state, &requester).await else {
            return;
        };
        let Ok(peer_source) = try_overlay_source_of(state, &peer).await else {
            return;
        };
        if !pair_any_direction_visible(&acl.policies, &requester, &source, &peer, &peer_source) {
            return;
        }
    }
    crate::org_relay::discover(state, &requester, &peer, request_id, cursor, scan).await;
}

/// ORG-only recovery is deliberately separate from TURN allocation/churn.
/// The authenticated socket supplies the requester; policy reads fail closed.
async fn handle_org_relay_fallback_request(
    state: &NetworkState,
    ident: NodeIdentity,
    peer_node_id: ObjectId,
    request_id: u64,
) {
    let Some(requester) = current_node(state, ident).await else {
        return;
    };
    let Some(requester_id) = requester.id else {
        return;
    };
    // One bounded key per authenticated requester, distinct from discovery's
    // self-key and every real requester->relay mint key. No arbitrary peer
    // lookup can grow the limiter; retries cannot bypass the mint ceiling.
    // A client queues at most 64 per 60s. Two adjacent batches may arrive
    // inside one server window; keep query admission separate from mint's 30.
    if !state
        .relay_rate_limiter
        .check_bounded(requester_id, ObjectId::from_bytes([0; 12]), 128)
    {
        return;
    }
    let peer = match node_by_id_cached(state, peer_node_id).await {
        Ok(peer)
            if peer.tenant_id == requester.tenant_id
                && peer_node_id != requester_id
                && peer.deleted_at.is_none()
                && peer.is_key_authorized_at(now_ms_truncated()) =>
        {
            peer
        }
        _ => return,
    };
    let pk = pair_key(requester_id, peer_node_id);
    if org_fallback_forced_derp(state, &pk) {
        return;
    }
    if pair_both_contained(state, &requester, &peer).await {
        return;
    }
    let Ok(acl) = try_load_acl(state, requester.tenant_id, PolicyLoad::Always).await else {
        return;
    };
    if acl.enforcing() {
        let Ok(source) = try_overlay_source_of(state, &requester).await else {
            return;
        };
        let Ok(peer_source) = try_overlay_source_of(state, &peer).await else {
            return;
        };
        if !pair_any_direction_visible(&acl.policies, &requester, &source, &peer, &peer_source) {
            return;
        }
    }
    debug!(requester = %requester_id, peer = %peer_node_id, request_id,
        "org-relay: ORG-only fallback requested");
    crate::org_relay::maybe_mint_fallback(state, &requester, &peer).await;
}

/// Read-only: ORG queries never consume a TURN grant or clear/refresh its pin.
pub(crate) fn org_fallback_forced_derp(state: &NetworkState, pk: &str) -> bool {
    state
        .relay_pair_churn
        .get(pk)
        .is_some_and(|pc| forced_active(&pc, Instant::now()))
}

/// Mint symmetric coturn creds for a relay leg to `peer_node_id`.
/// WS-3: Protected by per-agent token bucket (10/s burst 20), per-denied-pair
/// 5s cooldown, RAM cache resolution for node/peer/ACL/source/zones, and a
/// narrow carrier-policy negative memo keyed by
/// `(self_id, peer_id, zone_rev, auth_rev, eligibility_gen, derp_mux_failed)`.
async fn handle_overlay_relay_request(
    state: &NetworkState,
    ident: NodeIdentity,
    peer_node_id: ObjectId,
    evidence: RelayRequestEvidence,
) {
    let guard_on = relay_request_guard_enabled(state);
    let req_now = Instant::now();
    if guard_on
        && !state
            .overlay_caches
            .check_relay_request_agent_bucket(ident.connection_key(), req_now)
    {
        debug!(?ident, peer = %peer_node_id, "overlay.relay_request: per-agent rate limit absorbed storm");
        return;
    }

    let Some(self_node) = current_node(state, ident).await else {
        debug!(?ident, "overlay.relay_request before join; ignoring");
        return;
    };
    let Some(self_id) = self_node.id else { return };

    if guard_on
        && !evidence.derp_mux_failed
        && state
            .overlay_caches
            .is_relay_pair_denied_cooldown(self_id, peer_node_id, req_now)
    {
        maybe_emit_relay_denied(state, &self_node, peer_node_id, "pair_cooldown");
        return;
    }

    // Cross-tenant & live/authorized-key gate: the peer must be live and
    // key-authorized in the requester's tenant (resolved from RAM cache).
    let now_dt = now_ms_truncated();
    let peer = match node_by_id_cached(state, peer_node_id).await {
        Ok(p)
            if p.tenant_id == self_node.tenant_id
                && peer_node_id != self_id
                && p.deleted_at.is_none()
                && p.is_key_authorized_at(now_dt) =>
        {
            p
        }
        Ok(p) if p.tenant_id != self_node.tenant_id => {
            warn!(%self_id, peer = %peer_node_id, peer_tenant = %p.tenant_id,
                "overlay.relay_request across tenants; refusing");
            if guard_on {
                state
                    .overlay_caches
                    .note_relay_pair_denied(self_id, peer_node_id, req_now);
            }
            maybe_emit_relay_denied(state, &self_node, peer_node_id, "cross_tenant");
            return;
        }
        Ok(_) => {
            debug!(peer = %peer_node_id, "overlay.relay_request: peer deleted or key unauthorized; refusing");
            if guard_on {
                state
                    .overlay_caches
                    .note_relay_pair_denied(self_id, peer_node_id, req_now);
            }
            maybe_emit_relay_denied(state, &self_node, peer_node_id, "peer_unauthorized");
            return;
        }
        Err(e) => {
            debug!(peer = %peer_node_id, %e, "overlay.relay_request: peer not found");
            if guard_on {
                state
                    .overlay_caches
                    .note_relay_pair_denied(self_id, peer_node_id, req_now);
            }
            return;
        }
    };

    // WS-3 (P0.16): Narrow carrier-policy negative memo checked against the
    // exact `(self_id, peer_id, zone_rev, auth_rev, eligibility_gen, derp_mux_failed)`
    // tuple so an eligible org_relay, zone change, ACL change, or derp_mux_failed
    // recovery is NEVER suppressed.
    let snap = crate::network_zones::TenantZoneSnapshot::load(state, self_node.tenant_id).await;
    let auth_rev_fence = state
        .overlay_caches
        .cached_tenant_auth_rev(self_node.tenant_id);
    let elig_fence = state.org_relay.eligibility_generation();
    let neg_memo_key = (
        self_id,
        peer_node_id,
        snap.revision,
        auth_rev_fence,
        elig_fence,
        evidence.derp_mux_failed,
    );
    if guard_on
        && !evidence.derp_mux_failed
        && !snap.read_failed
        && state
            .overlay_caches
            .has_carrier_negative_memo(&neg_memo_key, req_now)
    {
        maybe_emit_relay_denied(state, &self_node, peer_node_id, "carrier_policy_denied");
        return;
    }

    // External-Access Zero-Trust Containment: two contained/temporary nodes
    // may NEVER obtain TURN/ORG relay credentials to communicate with each other.
    if pair_both_contained(state, &self_node, &peer).await {
        if guard_on {
            state
                .overlay_caches
                .note_relay_pair_denied(self_id, peer_node_id, req_now);
        }
        maybe_emit_relay_denied(state, &self_node, peer_node_id, "containment_denied");
        return;
    }

    // Overlay ACL — a TURN grant is a carrier for the very pair the netmap may
    // have just denied. Without this check a denied pair simply asks for relay
    // credentials and routes around the netmap, which would make the whole ACL
    // decorative. Enforced only in `Enforce` mode; `Warn` logs and grants.
    let acl = load_acl(state, self_node.tenant_id).await;
    if !matches!(acl.mode, OverlayAclMode::Off) {
        let src = overlay_source_of(state, &self_node).await;
        let peer_src = overlay_source_of(state, &peer).await;
        if !pair_any_direction_visible(&acl.policies, &self_node, &src, &peer, &peer_src) {
            if acl.enforcing() {
                warn!(%self_id, peer = %peer_node_id,
                    "overlay acl: relay_request for a peer this node may not reach; refusing");
                if guard_on {
                    state
                        .overlay_caches
                        .note_relay_pair_denied(self_id, peer_node_id, req_now);
                }
                maybe_emit_relay_denied(state, &self_node, peer_node_id, "acl_denied");
                return;
            }
            debug!(%self_id, peer = %peer_node_id,
                "overlay acl [warn]: would refuse relay_request");
        }
    }

    // FR-19 P3c — offer an org relay for this pair when the org allows one.
    // For conclusively resolved `backbone_only` pairs handled by ORG, finish
    // cleanly without falling through into TURN issuance + WARN spam; preserve
    // fail-closed refusal for unresolved/unreadable policy and preserve
    // same-zone ORG/TURN coexistence.
    let org_outcome = crate::org_relay::maybe_mint(state, &self_node, &peer).await;
    if org_outcome == crate::org_relay::MintOutcome::Handled
        && business_isolation::is_resolved_backbone_only_pair_with_snapshot(
            state, &snap, &self_node, &peer,
        )
        .await
    {
        return;
    }

    // #21 — no TURN or forced-DERP carrier across the mainland line, whatever
    // the ACL says. After the org offer, whose planner refuses (and audits)
    // the same pair on its own.
    if business_isolation::refuses_pair_with_snapshot(
        state,
        &snap,
        &self_node,
        &peer,
        "turn grant",
    )
    .await
    {
        if guard_on {
            state
                .overlay_caches
                .note_relay_pair_denied(self_id, peer_node_id, req_now);
            if !evidence.derp_mux_failed
                && !snap.read_failed
                && org_outcome != crate::org_relay::MintOutcome::Handled
                && state.org_relay.eligibility_generation() == elig_fence
            {
                state
                    .overlay_caches
                    .note_carrier_negative_memo(neg_memo_key, req_now);
            }
        }
        maybe_emit_relay_denied(state, &self_node, peer_node_id, "business_isolation");
        return;
    }

    let pair_key = pair_key(self_id, peer_node_id);

    // P7 — forced-DERP escalation: a request that lands shortly after a prior
    // grant for the same pair means that grant's carrier already died (the
    // corp-middlebox TURN-churn signature). Count those grant→re-request
    // cycles; past the threshold, push `rc:overlay.force_derp` to BOTH ends
    // (never grant-borne — the single-relay DIALER never requests, so it
    // would never see a grant field) and skip the TURN grant entirely. Gated
    // on BOTH ends advertising the capability, so a mixed-version pair can
    // never split tiers.
    // U1 — the silent-veto healer: a requester whose `/derp` mux open FAILED
    // cannot honor a pin, so an active pin for this pair is a hard dark
    // window (client ignores it, server refuses TURN for the TTL). Clear the
    // pin and fall through to a normal grant; the capability gate below also
    // refuses NEW escalations while the flag rides.
    if evidence.derp_mux_failed
        && let Some(mut pc) = state.relay_pair_churn.get_mut(&pair_key)
        && forced_active(&pc, Instant::now())
    {
        pc.forced_until = None;
        pc.forced_derp_url = None;
        warn!(
            %pair_key, requester = %self_id,
            "overlay relay: requester reports its /derp mux failed — clearing the forced-DERP pin (silent-veto healer)"
        );
    }
    let pair_supports_forced_derp = forced_derp_enabled()
        && !evidence.derp_mux_failed
        && self_node.supports_forced_derp
        && self_node.supports_derp
        && peer.supports_forced_derp
        && peer.supports_derp;
    // FR-124 — a pair a zone keeps off DERP never escalates to it, and its
    // churn is not even counted: a standing forced pin would also refuse the
    // pair its TURN grant for the pin's TTL.
    let derp_url = pair_supports_forced_derp
        .then(|| pair_derp_url(state, &self_node, &peer, &pair_key))
        .flatten();
    let zones_allow = !pair_supports_forced_derp
        || zones_allow_derp(state, &self_node, &peer, derp_url.as_deref()).await;
    if pair_supports_forced_derp
        && zones_allow
        && note_relay_request(state, &pair_key, evidence.current_kind.as_deref())
    {
        tracing::info!(
            %pair_key, requester = %self_id, peer = %peer_node_id,
            replacing = evidence.current_kind.as_deref().unwrap_or("-"),
            reason = evidence.reason.as_deref().unwrap_or("-"),
            relay = derp_url.as_deref().unwrap_or("central"),
            "overlay relay: TURN churn threshold — escalating pair to forced DERP"
        );
        push_pair_pin(
            state,
            (&self_node, self_id),
            (&peer, peer.id.unwrap_or(peer_node_id)),
            &pair_key,
            derp_url,
        )
        .await;
        return;
    }

    // Both ends derive identical creds from the symmetric pair_key, AND the
    // broker pins them to a single deterministic coturn worker (see
    // `overlay_ice_servers`) so the relay-to-relay leg is an intra-worker
    // hairpin that never crosses buildhost's dual-public-IP SNAT.
    let mut ice_servers = overlay_ice_servers(
        state,
        &pair_key,
        Some(self_node.tenant_id),
        self_node.relay_home.as_deref(),
        peer.relay_home.as_deref(),
        needs_tls_relay(&self_node) || needs_tls_relay(&peer),
    )
    .await;
    if snap.read_failed {
        warn!(%pair_key, requester = %self_id, "overlay relay: network zones unreadable; refusing grant");
        return;
    }
    if snap.has_zones() {
        if snap.nodes_require_backbone_only_sync(&self_node, &peer) {
            warn!(%pair_key, requester = %self_id, "overlay relay: strict cross-zone pair cannot use TURN relay; refusing grant");
            if guard_on {
                state
                    .overlay_caches
                    .note_relay_pair_denied(self_id, peer_node_id, req_now);
                if !evidence.derp_mux_failed
                    && org_outcome != crate::org_relay::MintOutcome::Handled
                    && state.org_relay.eligibility_generation() == elig_fence
                {
                    state
                        .overlay_caches
                        .note_carrier_negative_memo(neg_memo_key, req_now);
                }
            }
            maybe_emit_relay_denied(state, &self_node, peer_node_id, "zone_backbone_only");
            return;
        }
        let pa = snap.ice_policy_for(snap.resolve_node_sync(&self_node));
        let pb = snap.ice_policy_for(snap.resolve_node_sync(&peer));
        if pa.strict {
            ice_servers =
                filter_ice_for_allowed_countries(state, ice_servers, &pa.allowed_countries);
        }
        if pb.strict {
            ice_servers =
                filter_ice_for_allowed_countries(state, ice_servers, &pb.allowed_countries);
        }
    }

    // U1 — the evidence line for grants (the escalation path logs its own):
    // a died-carrier refresh names what died and why; a fresh establishment
    // carries neither. INFO because a died-DERP re-grant is exactly the
    // one-way-loop evidence the split-brain diagnosis greps for.
    if evidence.current_kind.is_some() || evidence.reason.is_some() {
        tracing::info!(
            %pair_key, requester = %self_id,
            replacing = evidence.current_kind.as_deref().unwrap_or("-"),
            reason = evidence.reason.as_deref().unwrap_or("-"),
            "overlay relay: re-granting after a died carrier"
        );
    }
    // P7 — arm the churn detector: a re-request for this pair arriving after
    // this grant (past the dedup gap) counts as one churn cycle. Armed before
    // the send so `pair_key` can move into the grant.
    note_grant_sent(state, &pair_key);
    send_to_node(
        state,
        &self_node,
        ServerMsg::OverlayRelayGrant {
            ice_servers,
            peer_node_id: peer.id.unwrap_or(peer_node_id),
            pair_key,
        },
    )
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// P7 — forced-DERP escalation (per-pair TURN-churn tracking)
// ─────────────────────────────────────────────────────────────────────────────

/// Sliding window a pair's churn cycles are counted within.
const CHURN_WINDOW: Duration = Duration::from_secs(600);
/// Grant→re-request cycles inside [`CHURN_WINDOW`] that trigger escalation.
/// At the client's ~30 s teardown/re-request cadence this is ~2 min of
/// sustained churn — fast enough to matter, slow enough that a transient
/// blip never escalates.
const CHURN_CYCLES_TO_ESCALATE: u32 = 3;
/// How long an escalated pair stays pinned to DERP (server TTL, mirrored to
/// both clients in `ttl_ms`). Stands alone — a forced pair stops sending
/// relay_requests, so nothing refreshes it; expiry simply lets the next
/// establishment cycle try TURN again.
const FORCED_DERP_TTL: Duration = Duration::from_secs(1800);
/// A request arriving within this gap of the pair's last grant is a client
/// retry/duplicate, not a died-carrier cycle.
const CYCLE_MIN_GAP: Duration = Duration::from_secs(5);
/// Hard cap on tracked pairs — a `retain` sweep drops stale entries past it
/// (reset-on-access TTLs alone never evict idle keys).
const CHURN_MAP_CAP: usize = 10_000;

/// P7 — per-pair TURN-relay churn state (see `AppState::relay_pair_churn`).
#[derive(Debug, Default)]
pub struct PairChurn {
    /// Completed grant→re-request cycles inside the current window.
    cycles: u32,
    /// When the current counting window opened.
    window_start: Option<Instant>,
    /// When the last TURN grant for this pair was sent; a re-request after it
    /// (past [`CYCLE_MIN_GAP`]) = one churn cycle. Cleared once consumed so a
    /// burst of retries counts once per grant.
    last_grant_at: Option<Instant>,
    /// While unexpired, the pair is escalated (mirrors the client-side pin).
    forced_until: Option<Instant>,
    /// Multi-region DERP: the regional relay URL this pair was escalated onto
    /// (`None` = central `/derp`). Stored at escalation so every repush hands
    /// both ends the SAME URL for the pin's whole lifetime.
    forced_derp_url: Option<String>,
}

/// P7 — is this pair currently under an unexpired forced-DERP TTL?
fn forced_active(pc: &PairChurn, now: Instant) -> bool {
    pc.forced_until.is_some_and(|t| now < t)
}

/// P7 — pure decision core: note a relay_request for a pair at `now`.
/// Returns `true` when the pair should be (or already is) escalated — the
/// caller then pushes `force_derp` to both ends instead of granting. Kept
/// state-free of `AppState` so the threshold arithmetic is unit-tested
/// directly.
pub fn churn_note_request(pc: &mut PairChurn, now: Instant) -> bool {
    if forced_active(pc, now) {
        // Mid-TTL re-request = a client that restarted and lost its pin;
        // re-escalate it (the peer keeps its own pin).
        return true;
    }
    pc.forced_until = None;
    let Some(granted) = pc.last_grant_at else {
        // No grant on record (fresh pair / post-restart / post-expiry first
        // contact) — a first request is never churn.
        return false;
    };
    if now.duration_since(granted) < CYCLE_MIN_GAP {
        return false; // client retry burst, not a died carrier
    }
    pc.last_grant_at = None; // consume: one cycle per grant
    match pc.window_start {
        Some(ws) if now.duration_since(ws) <= CHURN_WINDOW => pc.cycles += 1,
        _ => {
            pc.window_start = Some(now);
            pc.cycles = 1;
        }
    }
    if pc.cycles >= CHURN_CYCLES_TO_ESCALATE {
        pc.forced_until = Some(now + FORCED_DERP_TTL);
        pc.cycles = 0;
        pc.window_start = None;
        return true;
    }
    false
}

/// P7 — [`churn_note_request`] for a request that names the carrier it
/// replaces. An ORG carrier is not TURN: its session ended because the server
/// revoked it or its relay left, and the ORG planner has already judged that
/// (loss pin, next relay). So such a request counts no cycle and consumes no
/// grant; a standing pin still answers it.
pub fn churn_note_replacement(pc: &mut PairChurn, now: Instant, replacing: Option<&str>) -> bool {
    if replacing == Some("org") {
        return forced_active(pc, now);
    }
    churn_note_request(pc, now)
}

/// P7 — kill-switch: `MESHHARBOR__OVERLAY__FORCED_DERP=0|false` disables the
/// escalation entirely (default ON — it is additionally gated on both ends'
/// advertised capability and the churn threshold).
fn forced_derp_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("MESHHARBOR__OVERLAY__FORCED_DERP").as_deref(),
            Ok("0") | Ok("false") | Ok("off")
        )
    })
}

/// P7 — record + decide for a live request (the impure wrapper around
/// [`churn_note_replacement`]), with the size-capped stale sweep.
fn note_relay_request(state: &NetworkState, pair_key: &str, replacing: Option<&str>) -> bool {
    let now = Instant::now();
    if state.relay_pair_churn.len() > CHURN_MAP_CAP {
        state.relay_pair_churn.retain(|_, pc| {
            forced_active(pc, now)
                || pc
                    .window_start
                    .is_some_and(|ws| now.duration_since(ws) <= CHURN_WINDOW)
                || pc
                    .last_grant_at
                    .is_some_and(|g| now.duration_since(g) <= CHURN_WINDOW)
        });
    }
    let mut entry = state
        .relay_pair_churn
        .entry(pair_key.to_string())
        .or_default();
    churn_note_replacement(entry.value_mut(), now, replacing)
}

/// U1 — pure arming rule: stamp `last_grant_at` ONLY when unarmed.
///
/// The old unconditional re-stamp had a starvation hole: a sub-
/// [`CYCLE_MIN_GAP`] re-request is not counted (correct — retry burst), but
/// the grant it still received re-stamped `last_grant_at`, pushing the gap
/// anchor forward — so two ends alternating requests faster than the gap
/// could churn indefinitely without EVER counting a cycle. Anchoring on the
/// FIRST grant of a burst bounds the dedup window to one burst: a "burst"
/// that outlives the gap counts, as it should (a client re-requesting for
/// longer than the dedup window is not deduplicating, it is churning).
pub fn arm_grant(pc: &mut PairChurn, now: Instant) {
    if pc.last_grant_at.is_none() {
        pc.last_grant_at = Some(now);
    }
}

/// P7 — arm the cycle detector after sending a TURN grant.
fn note_grant_sent(state: &NetworkState, pair_key: &str) {
    if let Some(mut pc) = state.relay_pair_churn.get_mut(pair_key) {
        arm_grant(pc.value_mut(), Instant::now());
    } else {
        state.relay_pair_churn.insert(
            pair_key.to_string(),
            PairChurn {
                last_grant_at: Some(Instant::now()),
                ..Default::default()
            },
        );
    }
}

/// P7 — a join under a new process instance is a restart: the node's armed
/// TURN grants were for carriers that died with the old process, so its
/// fresh requests must not count as churn against them (field 2026-10-27,
/// rf-e17c20cfdb71: a relay restarted twice and its three pairs were pinned
/// to DERP for 30 min). Its pairs keep only a standing pin, which the rejoin
/// re-push re-delivers. A reconnect (same instance), a first-seen instance
/// and an older node (none) change nothing.
///
/// Returns whether this join is a different process from the last one this
/// server recorded for the node.
fn forget_restarted_grants(
    state: &NetworkState,
    node_id: ObjectId,
    instance: Option<&str>,
) -> bool {
    let Some(instance) = instance else {
        return false;
    };
    let previous = state.node_instances.insert(node_id, instance.to_owned());
    if previous.is_none_or(|p| p == instance) {
        return false;
    }
    let hex = node_id.to_hex();
    for mut e in state.relay_pair_churn.iter_mut() {
        if e.key().split(':').any(|k| k == hex) {
            let pc = e.value_mut();
            pc.last_grant_at = None;
            pc.cycles = 0;
            pc.window_start = None;
        }
    }
    true
}

/// P7 — on (re)join, re-push any unexpired forced-DERP pins involving this
/// node (its in-process pin died with the old process; the single-relay
/// DIALER has no reactive path to relearn it). Scans the pair map — tiny in
/// practice (forced pairs are rare + capped).
async fn repush_forced_pairs_on_join(state: &NetworkState, node: &OverlayNode) {
    if !forced_derp_enabled() || !node.supports_forced_derp || !node.supports_derp {
        return;
    }
    let Some(self_id) = node.id else { return };
    // FR-124 — a pin made before the zone changed is not re-pushed into it.
    let snap = crate::network_zones::TenantZoneSnapshot::load(state, node.tenant_id).await;
    if snap.has_zones() || snap.read_failed {
        let res = snap.resolve_node_sync(node);
        if !snap.central_relay_allowed(res) {
            return;
        }
    }
    let self_hex = self_id.to_hex();
    let now = Instant::now();
    let peers: Vec<(ObjectId, u64, Option<String>)> = state
        .relay_pair_churn
        .iter()
        .filter_map(|e| {
            // Remaining (not full) TTL, so both ends keep expiring together.
            let remaining = e.value().forced_until?.checked_duration_since(now)?;
            let (a, b) = e.key().split_once(':')?;
            let peer = if a == self_hex {
                ObjectId::parse_str(b).ok()?
            } else if b == self_hex {
                ObjectId::parse_str(a).ok()?
            } else {
                return None;
            };
            Some((
                peer,
                remaining.as_millis() as u64,
                e.value().forced_derp_url.clone(),
            ))
        })
        .collect();
    for (peer_id, ttl_ms, derp_url) in peers {
        tracing::info!(node = %self_id, peer = %peer_id, ttl_ms,
            relay = derp_url.as_deref().unwrap_or("central"),
            "overlay relay: re-pushing forced-DERP pin on rejoin");
        send_to_node(
            state,
            node,
            ServerMsg::OverlayForceDerp {
                peer_node_id: peer_id,
                ttl_ms,
                derp_url,
            },
        )
        .await;
    }
}

/// FR-124 — may this pair ride the DERP at `derp_url` (`None` = the centre)?
/// A zone is a boundary: each end in a strict zone may use only a relay whose
/// host sits in its zone's countries. No zones: yes. Unreadable zones: no
/// (a pin is an optimisation; refusing it costs nothing a TURN grant cannot
/// cover).
async fn zones_allow_derp(
    state: &NetworkState,
    a: &OverlayNode,
    b: &OverlayNode,
    derp_url: Option<&str>,
) -> bool {
    let snap = crate::network_zones::TenantZoneSnapshot::load(state, a.tenant_id).await;
    if !snap.has_zones() && !snap.read_failed {
        return true;
    }
    [a, b]
        .into_iter()
        .all(|n| snap.derp_url_allowed(state, snap.resolve_node_sync(n), derp_url))
}

/// Multi-region DERP: the pair's regional relay, from the same sticky region
/// the TURN grants use (symmetric — the server computes once and pushes the
/// SAME url to both ends). `None` = central.
fn pair_derp_url(
    state: &NetworkState,
    a: &OverlayNode,
    b: &OverlayNode,
    pair_key: &str,
) -> Option<String> {
    sticky_pair_region(
        &state.turn_map,
        &state.relay_load,
        pair_key,
        a.relay_home.as_deref(),
        b.relay_home.as_deref(),
        needs_tls_relay(a) || needs_tls_relay(b),
    )
    .and_then(|region| {
        state
            .turn_map
            .specs
            .iter()
            .find(|s| s.id == region)
            .and_then(|s| s.derp_url.clone())
    })
}

/// P7 — push the pair's standing pin to BOTH ends and re-stamp their
/// verdicts. `derp_url` is stored on the churn entry so every repush during
/// this pin reuses it.
async fn push_pair_pin(
    state: &NetworkState,
    (a, a_id): (&OverlayNode, ObjectId),
    (b, b_id): (&OverlayNode, ObjectId),
    pair_key: &str,
    derp_url: Option<String>,
) {
    // U1 — a mid-pin re-push must carry the REMAINING TTL, not restart
    // the clock: the escalation path re-pushed the full window on every
    // mid-pin re-request while the server's own `forced_until` stood
    // still, so the two ends' pins ratcheted apart (the join re-push
    // already used remaining; now both do). A FRESH escalation just set
    // `forced_until = now + FORCED_DERP_TTL`, so the same read yields
    // the full window there.
    let ttl_ms = state
        .relay_pair_churn
        .get(pair_key)
        .and_then(|pc| pc.forced_until)
        .map(|until| until.saturating_duration_since(Instant::now()))
        .filter(|d| !d.is_zero())
        .unwrap_or(FORCED_DERP_TTL)
        .as_millis() as u64;
    if let Some(mut pc) = state.relay_pair_churn.get_mut(pair_key) {
        pc.forced_derp_url = derp_url.clone();
    }
    send_to_node(
        state,
        a,
        ServerMsg::OverlayForceDerp {
            peer_node_id: b_id,
            ttl_ms,
            derp_url: derp_url.clone(),
        },
    )
    .await;
    send_to_node(
        state,
        b,
        ServerMsg::OverlayForceDerp {
            peer_node_id: a_id,
            ttl_ms,
            derp_url,
        },
    )
    .await;
    // D2 (overlay v3) — the pin through the VERDICT channel too: both
    // ends get the other's row re-stamped NOW (`pinned` resolves to
    // verdict=Derp inside `server_relay_verdict`), so a D1 consumer
    // flips tiers off the stamp at escalation time instead of waiting
    // for the next incidental trickle to re-fan it. `OverlayForceDerp`
    // above stays for wire compat (pre-D1 nodes) and as the TTL
    // carrier; when the pin lapses the next fan re-stamps the
    // capability-derived verdict and the pair regrades per Phase C.
    fan_pair_verdicts(state, a, b).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// ORG loss — a lossy org-relay carrier fails the pair's relay tier
// ─────────────────────────────────────────────────────────────────────────────

/// A window must span this many of the peer's packets to be judged.
const ORG_LOSS_MIN_PACKETS: u64 = 1000;
/// The share of a window's packets (percent) whose loss fails the pair's ORG
/// carrier. Loss-based TCP over a 50 ms path is held near 1.4 Mbit/s at 3%
/// loss and 0.7 Mbit/s at 8% (Mathis). Field, 2026-10-26: an org relay whose
/// ingress lost 7–10% carried ~2 Mbit/s, while DERP through the same host
/// carried 23–33.
const ORG_LOSS_FAIL_PCT: u64 = 5;
/// How long a failed pair stays pinned to DERP: a third of the churn pin,
/// because a relay's ingress loss follows its load. The members' ladder then
/// measures ORG again, at the cost of one ~30 s window on it.
const ORG_LOSS_PIN_TTL: Duration = Duration::from_secs(600);

/// Pure: does a window of `packets` with `lost` of them missing fail the
/// pair's ORG carrier? A smaller window fails too when its loss is clearly
/// over the line (`tunnel_core::loss::loss_clearly_at_least`): a member closes one
/// early for a light stream, which needs minutes for 1000 packets.
pub fn org_loss_fails(packets: u64, lost: u64) -> bool {
    (packets >= ORG_LOSS_MIN_PACKETS
        && lost.min(packets).saturating_mul(100) >= packets.saturating_mul(ORG_LOSS_FAIL_PCT))
        || tunnel_core::loss::loss_clearly_at_least(packets, lost, ORG_LOSS_FAIL_PCT as f64)
}

/// Pure: pin a pair for an ORG loss verdict. Never shortens a pin already
/// standing, such as a churn pin's 30 minutes.
pub fn org_loss_pin(pc: &mut PairChurn, now: Instant) {
    let until = now + ORG_LOSS_PIN_TTL;
    if pc.forced_until.is_none_or(|t| t < until) {
        pc.forced_until = Some(until);
    }
}

/// Kill switch: `MESHHARBOR__OVERLAY__ORG_LOSS_PIN=0|false|off` keeps every ORG
/// carrier whatever it loses; reports are then logged only. Default ON. The
/// pin also needs [`forced_derp_enabled`] and both ends' DERP capability.
fn org_loss_pin_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("MESHHARBOR__OVERLAY__ORG_LOSS_PIN").as_deref(),
            Ok("0") | Ok("false") | Ok("off")
        )
    })
}

/// A member's ORG loss report (`rc:overlay.org_relay_loss`): one closed
/// window of the stream its peer sends over their session. A window that
/// [`org_loss_fails`] marks that relay lossy for the pair for
/// [`ORG_LOSS_PIN_TTL`], and the session is revoked (audited
/// `org_relay_lossy`). If the planner still finds a relay for the pair (in
/// its zone, granted, live), the pair is minted there at once. Only when none
/// is left does it fail the pair's relay tier the way TURN churn does (P7):
/// both ends are pinned to DERP for the same TTL, and every mint path
/// refuses the pair until the pin lapses. Then the members' ladder climbs
/// back to ORG and the next windows measure it again. Direct re-upgrade is
/// untouched.
///
/// The server decides, over the measured counts. A report counts only for
/// the reporter's own live session (anything else is dropped), and one
/// member's report is enough: the loss is in its peer's direction, and one
/// crippled direction cripples the pair's TCP both ways, through its ACKs.
/// A member can fail only its own pair's ORG tier, which it could already
/// do by dropping packets.
#[allow(clippy::too_many_arguments)]
async fn handle_org_relay_loss(
    state: &NetworkState,
    ident: NodeIdentity,
    peer_node_id: ObjectId,
    vni: u32,
    packets: u64,
    lost: u64,
    relay_node_id: Option<ObjectId>,
    escape_reason: Option<String>,
    uplink_loss_permille: Option<u16>,
    ecn_ce_permille: Option<u16>,
) {
    let Some(reporter) = current_node(state, ident).await else {
        return;
    };
    let Some(reporter_id) = reporter.id else {
        return;
    };
    let loss_pct = format!(
        "{:.1}",
        lost.min(packets) as f64 * 100.0 / packets.max(1) as f64
    );
    let Some(session) = crate::org_relay::reported_session(state, reporter_id, peer_node_id, vni)
    else {
        debug!(reporter = %reporter_id, peer = %peer_node_id, vni, packets, %loss_pct,
            "org-relay: loss report names no live session of the reporter; dropped");
        return;
    };
    let member_relay = if session.hops.is_empty() {
        session.relay.node_id
    } else if session.members[0].party.node_id == reporter_id {
        session.relay.node_id
    } else if session.members[1].party.node_id == reporter_id {
        session
            .hops
            .last()
            .map(|h| h.relay.node_id)
            .unwrap_or(session.relay.node_id)
    } else {
        return;
    };
    if let Some(claimed) = relay_node_id
        && claimed != member_relay
    {
        debug!(
            reporter = %reporter_id,
            peer = %peer_node_id,
            vni,
            claimed_relay = %claimed,
            actual_relay = %member_relay,
            "org-relay: loss report relay_node_id disagrees with live session leg; dropped"
        );
        return;
    }
    let failed = org_loss_fails(packets, lost);
    let rx_loss_permille = if packets == 0 {
        0u16
    } else {
        ((lost.min(packets) as f64 / packets as f64) * 1000.0)
            .round()
            .clamp(0.0, 1000.0) as u16
    };
    let observed_loss_permille = rx_loss_permille.max(uplink_loss_permille.unwrap_or(0).min(1000));
    if (packets > 0 || uplink_loss_permille.is_some())
        && let Some(bucket) = crate::org_relay::resolve_and_cache_node_bucket(state, &reporter)
    {
        state.org_relay.ingress_quality.record_data_loss(
            reporter_id,
            &bucket,
            member_relay,
            observed_loss_permille,
            failed,
            Instant::now(),
        );
    }
    if !failed {
        debug!(
            reporter = %reporter_id,
            peer = %peer_node_id,
            relay = %member_relay,
            vni,
            packets,
            %loss_pct,
            ?escape_reason,
            ?uplink_loss_permille,
            ?ecn_ce_permille,
            "org-relay: loss report under the threshold; the carrier stays"
        );
        return;
    }
    if !matches!(
        crate::org_relay::peer_relay_mode(state, reporter.tenant_id).await,
        PeerRelayMode::On | PeerRelayMode::Auto
    ) {
        return;
    }
    let peer = match node_by_id_cached(state, peer_node_id).await {
        Ok(p)
            if p.tenant_id == reporter.tenant_id
                && p.deleted_at.is_none()
                && p.is_key_authorized_at(now_ms_truncated()) =>
        {
            p
        }
        _ => return,
    };
    let pk = session.pair_key.clone();
    if !org_loss_pin_enabled() {
        tracing::info!(
            %pk,
            reporter = %reporter_id,
            peer = %peer_node_id,
            relay = %member_relay,
            vni,
            packets,
            %loss_pct,
            ?escape_reason,
            ?uplink_loss_permille,
            ?ecn_ce_permille,
            "overlay relay: ORG carrier lossy, kept: the loss pin is switched off"
        );
        return;
    }
    // Cross-zone / multi-hop session escape: never fall back to DERP/TURN
    // across a restricted border, but escape to an alternate authorized
    // multi-hop path whose member-side gateway is healthy if one exists.
    if !session.hops.is_empty() {
        state
            .org_relay
            .mark_lossy(&pk, member_relay, Instant::now() + ORG_LOSS_PIN_TTL);
        if crate::org_relay::has_alternate_line_without_relay(state, &reporter, &peer, member_relay)
            .await
        {
            tracing::info!(
                %pk,
                reporter = %reporter_id,
                peer = %peer_node_id,
                vni,
                packets,
                %loss_pct,
                lossy_relay = %member_relay,
                ?escape_reason,
                ?uplink_loss_permille,
                ?ecn_ce_permille,
                "overlay relay: multi-hop line ingress lossy, moving to alternate authorized path for {}s",
                ORG_LOSS_PIN_TTL.as_secs()
            );
            crate::org_relay::revoke_where(state, "org_relay_lossy", |s| {
                s.pair_key == pk && s.vni == session.vni && s.generation == session.generation
            })
            .await;
            crate::org_relay::maybe_mint(state, &reporter, &peer).await;
            return;
        }
        tracing::info!(
            %pk,
            reporter = %reporter_id,
            peer = %peer_node_id,
            vni,
            packets,
            %loss_pct,
            lossy_relay = %member_relay,
            ?escape_reason,
            ?uplink_loss_permille,
            ?ecn_ce_permille,
            "overlay relay: multi-hop line lossy, kept: no alternate authorized path without lossy gateway"
        );
        return;
    }
    // Another relay in the zone first. This one sits out the pin for the
    // pair; if the planner still finds a relay, the pair moves there rather
    // than to DERP. The revoke frees the lossy relay's session first, so the
    // mint is the pair's only live one.
    let lossy_relay = member_relay;
    state
        .org_relay
        .mark_lossy(&pk, lossy_relay, Instant::now() + ORG_LOSS_PIN_TTL);
    if let Some(next) = crate::org_relay::next_relay(state, &reporter, &peer).await {
        tracing::info!(%pk, reporter = %reporter_id, peer = %peer_node_id, vni, packets, %loss_pct,
            %lossy_relay, next_relay = %next,
            "overlay relay: ORG carrier lossy, moving the pair to another relay for {}s",
            ORG_LOSS_PIN_TTL.as_secs());
        crate::org_relay::revoke_where(state, "org_relay_lossy", |s| {
            s.pair_key == pk && s.vni == session.vni && s.generation == session.generation
        })
        .await;
        crate::org_relay::maybe_mint(state, &reporter, &peer).await;
        return;
    }
    if !(forced_derp_enabled()
        && reporter.supports_forced_derp
        && reporter.supports_derp
        && peer.supports_forced_derp
        && peer.supports_derp)
    {
        tracing::info!(%pk, reporter = %reporter_id, peer = %peer_node_id, vni, packets, %loss_pct,
            "overlay relay: ORG carrier lossy, kept: no other relay, and an end cannot ride DERP");
        return;
    }
    // FR-124 — a zone that keeps the pair off DERP keeps its lossy org
    // carrier rather than moving it outside the zone.
    let derp_url = pair_derp_url(state, &reporter, &peer, &pk);
    if !zones_allow_derp(state, &reporter, &peer, derp_url.as_deref()).await {
        tracing::info!(%pk, reporter = %reporter_id, peer = %peer_node_id, vni, packets, %loss_pct,
            "overlay relay: ORG carrier lossy, kept: no other relay, and a zone keeps the pair off DERP");
        return;
    }
    // Pin first, so each member moves straight to DERP on the pin; the
    // revoke that follows then finds its session already gone, and frees
    // the relay's.
    org_loss_pin(
        state
            .relay_pair_churn
            .entry(pk.clone())
            .or_default()
            .value_mut(),
        Instant::now(),
    );
    tracing::info!(%pk, reporter = %reporter_id, peer = %peer_node_id, vni, packets, %loss_pct,
        relay = derp_url.as_deref().unwrap_or("central"),
        "overlay relay: ORG carrier lossy, pinning the pair to DERP for {}s",
        ORG_LOSS_PIN_TTL.as_secs());
    push_pair_pin(
        state,
        (&reporter, reporter_id),
        (&peer, peer_node_id),
        &pk,
        derp_url,
    )
    .await;
    crate::org_relay::revoke_where(state, "org_relay_lossy", |s| {
        s.pair_key == pk && s.vni == session.vni && s.generation == session.generation
    })
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Re-fan a node's current netmap entry to its peers as an upsert delta — used
/// when something OUT of band changes the node's wire shape (Phase 1: an admin
/// approving/revoking its subnet `routes`), so peers pick it up immediately
/// instead of waiting for the next join. Best-effort.
pub async fn refan_node(state: &NetworkState, node: &OverlayNode) -> bool {
    // P9 — an out-of-band refan (admin route approval) can target a node
    // that is currently offline; carry its real presence, not a blanket true.
    let reach = reachability(state, std::slice::from_ref(node)).await;
    fan_upsert_shaped(state, node, next_epoch(), is_reachable(&reach, node)).await
}

/// Propagate a fleet-level device rename onto the device's live overlay node:
/// derive the new MagicDNS label from the new display name, de-dup it within
/// the network (excluding the node itself, so a no-op rename keeps its label),
/// write it, and re-fan the node so every peer's netmap + MagicDNS resolve the
/// new name immediately.
///
/// Returns the label now on the node (`Some(new_or_unchanged_label)`) or
/// `None` when even the index-race retry lost — the fleet rename stands
/// either way, only the DNS label kept its old value.
///
/// Self resolution is updated by scoped metadata only, not a disruptive full
/// netmap. Old clients retain their existing join-time self-name behavior.
pub async fn propagate_node_rename(
    state: &NetworkState,
    node: &OverlayNode,
    new_display_name: &str,
) -> Option<String> {
    let node_id = node.id?;
    // An old HTTP/hook invocation must use the current canonical row, not
    // overwrite a later rename with its captured request body.
    let current = if let NodeRef::Agent { agent_id } = node.node_ref {
        Some(
            state
                .fleet
                .agents
                .find_live_in_tenant(node.tenant_id, agent_id)
                .await
                .ok()?,
        )
    } else {
        None
    };
    let revision = current
        .as_ref()
        .map(|a| a.name_sync.as_ref().map_or(0, |s| s.revision));
    if let Some(r) = revision {
        match state
            .overlay_nodes
            .name_projected_at_least(node_id, r)
            .await
        {
            Ok(Some(projected)) => {
                send_projected_self_name(state, &projected).await;
                return Some(projected.name);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "name projection revision read failed");
                return None;
            }
        }
    }
    let base = dns_label(
        current
            .as_ref()
            .map_or(new_display_name, |a| a.name.as_str()),
        &node.machine_id,
    );
    let wanted =
        unique_node_name(state, node.tenant_id, node.network_id, &base, Some(node_id)).await;
    if wanted == node.name && revision.is_none() {
        return Some(wanted); // label unchanged — nothing to write or fan
    }
    let write = if let Some(r) = revision {
        state
            .overlay_nodes
            .set_name_revision(node_id, &wanted, r)
            .await
    } else {
        state.overlay_nodes.set_name(node_id, &wanted).await
    };
    let updated = match write {
        Ok(n) => n,
        Err(DaoError::DuplicateKey { .. }) => {
            // Lost the in-flight race the best-effort de-dup couldn't see —
            // an epoch suffix is unique by construction.
            let fallback = format!("{base}-{}", next_epoch());
            let write = if let Some(r) = revision {
                state
                    .overlay_nodes
                    .set_name_revision(node_id, &fallback, r)
                    .await
            } else {
                state.overlay_nodes.set_name(node_id, &fallback).await
            };
            match write {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!(%e, node = %node_id.to_hex(),
                        "overlay rename lost the unique-name race twice — keeping the old DNS label");
                    return None;
                }
            }
        }
        Err(e) => {
            tracing::warn!(%e, node = %node_id.to_hex(),
                "overlay rename failed — keeping the old DNS label");
            return None;
        }
    };
    let label = updated.name.clone();
    invalidate_current_node(state, updated.tenant_id, &updated.machine_id);
    tracing::info!(node = %node_id.to_hex(), old = %node.name, new = %label,
        "overlay node renamed — refanning peers");
    refan_node(state, &updated).await;
    send_projected_self_name(state, &updated).await;
    Some(label)
}

/// Deliver only self-DNS metadata; never rebuild routes, keys, peers or sessions.
/// Repeated delivery is revision-idempotent and also repairs a missed push.
pub async fn send_projected_self_name(state: &NetworkState, node: &OverlayNode) {
    use meshharbor_remote_control::models::RpcCap;
    let NodeRef::Agent { agent_id } = node.node_ref else {
        return;
    };
    let Ok(agent) = state
        .fleet
        .agents
        .find_live_in_tenant(node.tenant_id, agent_id)
        .await
    else {
        return;
    };
    if !agent.capabilities.has_rpc(RpcCap::DeviceNameSync)
        && !agent.capabilities.has_rpc(RpcCap::OrganizationNameAlias)
    {
        return;
    }
    let Ok(Some((name, Some(revision)))) = state.overlay_nodes.name_projection(node).await else {
        return;
    };
    let Some(node_id) = node.id else {
        return;
    };
    let message = ServerMsg::OverlaySelfName {
        agent_id: agent_id.to_hex(),
        tenant_id: node.tenant_id.to_hex(),
        node_id,
        revision: revision.to_string(),
        name,
    };
    let _ = state
        .fleet
        .rc_hub
        .send_to_agent_in_tenant(agent_id, node.tenant_id, message.clone());
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
        state,
        "overlay_self_name",
        serde_json::json!({
            "tenant_id":node.tenant_id.to_hex(),"agent_id":agent_id.to_hex(),"message":message
        }),
    )
    .await;
}

/// What a successful [`release_overlay_node`] freed — for the route responses
/// and the operator-facing log line.
pub struct ReleasedNode {
    pub node_id: ObjectId,
    pub name: String,
    pub overlay_ip: String,
    /// `false` when the host number could NOT be returned to the pool (CIDR
    /// drift, or the pool is at its cap). The release still succeeded — the
    /// address just leaks out of the `/10` instead of being recycled.
    pub host_recycled: bool,
}

/// Release ONE overlay node: evict it from the mesh and return its host number
/// to the tenant's free pool. The single writer behind every removal path
/// (agent DELETE, admin evict, tunnel-client DELETE).
///
/// Idempotent — `None` means the node was already released and the caller must
/// do nothing further.
///
/// THE ORDER IS LOAD-BEARING:
///
/// 1. Read the peer list FIRST, while the node is still live. Afterwards it is
///    gone from `list_active_in_network`.
///
/// 2. CAS-tombstone via [`OverlayNodeDao::release`]. Winning that CAS is the
///    release TOKEN: only the winner proceeds, so two concurrent removal paths
///    can never both pool the same host number.
///
/// 3. Return the host to the pool ONLY AFTER the tombstone commits. NEVER
///    before — a crash between "pooled" and "tombstoned" would hand the address
///    to a second joiner while the first row still holds it, and the unique
///    `(tenant, network, overlay_ip)` index would then lock that joiner out of
///    the overlay for good. A crash in this order merely LEAKS one host number
///    out of a 4.2 M-address `/10`.
///
/// 4. Fan `removes` to the pinned peers, and to the released node itself so a
///    prune-aware client tears its carriers down instead of squatting an
///    address that is now recyclable.
pub async fn release_overlay_node(
    state: &NetworkState,
    node: &OverlayNode,
    reason: &str,
) -> Option<ReleasedNode> {
    let node_id = node.id?;

    // 1 — peers, read while the node is still live.
    let peers = state
        .overlay_nodes
        .list_active_in_network(node.tenant_id, node.network_id)
        .await
        .unwrap_or_default();

    // 2 — CAS. Losing it means someone else already released this node: do NOT
    //     re-fan and do NOT re-pool.
    let before = match state.overlay_nodes.release(node_id).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            invalidate_current_node(state, node.tenant_id, &node.machine_id);
            debug!(%node_id, "overlay release: already released; no-op");
            return None;
        }
        Err(e) => {
            warn!(%node_id, %e, "overlay release: tombstone failed");
            return None;
        }
    };
    invalidate_current_node(state, before.tenant_id, &before.machine_id);
    // FR-19 — trigger 4 of §7: a removed device's relay sessions (as member
    // or as relay) are torn down by push, not left to expire.
    crate::org_relay::revoke_node(state, node_id, "device_removed").await;

    // 3 — pool the host across primary AND secondary overlay blocks (`P2-13`).
    // Best-effort: a failure leaks, never conflicts.
    let host = match state.overlay_networks.find_by_id(before.network_id).await {
        Ok(net) => {
            let blocks = state.overlay_networks.block_list(&net).await;
            blocks.ordinal_for_ip(&before.overlay_ip)
        }
        Err(_) => None,
    };
    let host_recycled = match host {
        Some(h) => state
            .overlay_networks
            .release_host(before.network_id, h)
            .await
            .unwrap_or(false),
        None => {
            warn!(%node_id, ip = %before.overlay_ip,
                "overlay release: address is not derivable from the network CIDR; not recycling");
            false
        }
    };

    // 4 — tell the peers, then the node itself.
    let epoch = next_epoch();
    let auth_revision = state
        .overlay_networks
        .bump_auth_revision(before.tenant_id)
        .await
        .unwrap_or(1);
    state
        .overlay_caches
        .record_tenant_auth_rev(before.tenant_id, auth_revision);
    state
        .core
        .control_cache
        .invalidate_overlay_key(before.tenant_id, node_id, Some(before.network_id));
    fan_delta_to(
        state,
        &peers,
        Some(node_id),
        epoch,
        auth_revision,
        vec![],
        vec![node_id],
    )
    .await;
    send_to_node(
        state,
        &before,
        ServerMsg::OverlayNetmapDelta {
            epoch,
            auth_revision,
            upserts: vec![],
            removes: vec![node_id],
        },
    )
    .await;
    // #1186 — the two sends above reach only sockets homed on THIS pod, and
    // two removal initiators are not tenant-affine: `self/unenroll` has no
    // tenant in its path (IP-hashed by the LB) and the FR-51 reaper runs on
    // the NX-claim winner. Field-measured 2026-09-01: a live peer with a
    // stable WS on the affine pod never heard a self-unenroll's removes and
    // kept WG-handshaking at the dead peer until its next rejoin. Broadcast
    // the event so every OTHER pod re-fans to the sockets it holds — the
    // self-echo is filtered at the subscriber, a duplicate removes at a
    // client is an idempotent no-op, and a pod with no sockets fans to
    // nobody. Joins never need this: an upsert rides the joiner's own
    // tenant-affine WS.
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
        state,
        "overlay_removes",
        serde_json::json!({
            "db": state.core.db.name(),
            "tenant_id": before.tenant_id.to_hex(),
            "network_id": before.network_id.to_hex(),
            "node_id": node_id.to_hex(),
            "epoch": epoch,
            "auth_revision": auth_revision,
        }),
    )
    .await;
    if !tenant_has_no_overlay_services(state, before.tenant_id).await {
        crate::service_registry::broadcast_service_map_for_tenant_local(state, before.tenant_id)
            .await;
    }

    // Drop any DERP registration this node holds. Already inert (it is keyed by
    // pubkey and no peer carries this node's key any more, and `handle_derp_socket`
    // resolves through the live-only `current_node`), but tidy. C-5: also fire
    // the cancel so the socket actually closes (its teardown then releases the
    // directory record; a re-dial fails registration — the node row is gone).
    if let Ok(pk) = BASE64.decode(&before.wg_public_key)
        && let Ok(pk) = <[u8; 32]>::try_from(pk.as_slice())
    {
        state.derp_registry.remove(&(before.network_id, pk));
        if let Some(cancel) = state.derp_cancels.get(&(before.network_id, pk)) {
            cancel.notify_one();
        }
    }

    tracing::info!(
        tenant_id = %before.tenant_id, %node_id, name = %before.name,
        overlay_ip = %before.overlay_ip, host_recycled, reason,
        "overlay node released"
    );

    Some(ReleasedNode {
        node_id,
        name: before.name,
        overlay_ip: before.overlay_ip,
        host_recycled,
    })
}

/// #1186 — re-fan a removal that was initiated on ANOTHER pod to the sockets
/// THIS pod holds. The counterpart of the `overlay_removes` publish in
/// [`release_overlay_node`]; parsing is deliberately fail-silent (a malformed
/// envelope is a bug at the publisher, and dropping it costs one push that
/// the peer's next rejoin heals — the pre-#1186 status quo).
///
/// The removed node's row is already tombstoned when this runs, so the peer
/// list cannot contain it; the tombstone is still read so the released node
/// ITSELF also hears the delta when its socket is homed here (mirroring the
/// local path's second send).
pub async fn apply_removes_ctrl(state: &NetworkState, ctrl: &serde_json::Value) {
    if ctrl
        .get("db")
        .and_then(|v| v.as_str())
        .is_some_and(|db| db != state.core.db.name())
    {
        return;
    }
    let (Some(tid), Some(net), Some(node_id)) = (
        ctrl.get("tenant_id")
            .and_then(|v| v.as_str())
            .and_then(|s| ObjectId::parse_str(s).ok()),
        ctrl.get("network_id")
            .and_then(|v| v.as_str())
            .and_then(|s| ObjectId::parse_str(s).ok()),
        ctrl.get("node_id")
            .and_then(|v| v.as_str())
            .and_then(|s| ObjectId::parse_str(s).ok()),
    ) else {
        return;
    };
    let epoch = ctrl.get("epoch").and_then(|v| v.as_u64()).unwrap_or(0);
    let auth_revision = ctrl
        .get("auth_revision")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    invalidate_current_node_by_id(state, node_id);
    state.overlay_caches.record_tenant_auth_rev(tid, auth_revision);

    let peers = state
        .overlay_nodes
        .list_active_in_network(tid, net)
        .await
        .unwrap_or_default();
    fan_delta_to(
        state,
        &peers,
        Some(node_id),
        epoch,
        auth_revision,
        vec![],
        vec![node_id],
    )
    .await;
    if let Ok(tombstone) = state.overlay_nodes.find_by_id(node_id).await {
        send_to_node(
            state,
            &tombstone,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts: vec![],
                removes: vec![node_id],
            },
        )
        .await;
    }
    if !tenant_has_no_overlay_services(state, tid).await {
        crate::service_registry::broadcast_service_map_for_tenant_local(state, tid).await;
    }
    debug!(%tid, %node_id, peers = peers.len(),
        "overlay: removes re-fanned from another pod's removal");
}

/// B3 — invalidate the local pod's cached tenant ACL so the next read queries
/// PostgreSQL directly.
pub fn invalidate_tenant_acl_cache(state: &NetworkState, tenant_id: ObjectId) {
    state.overlay_caches.last_good_acl.remove(&tenant_id);
    state
        .overlay_caches
        .acl
        .invalidate_where(|(t, _)| *t == tenant_id);
}

/// B3 — re-fan local sockets, rebuild local DERP ACL, and reconcile local
/// org-relay state for `tenant_id` on this pod.
/// A temporary device's overlay mark: the union of its live invitations.
pub fn temporary_mark_of(
    g: &meshharbor_mod_fleet::device_invite::TemporaryGrant,
) -> meshharbor_remote_control::models::TemporaryMark {
    meshharbor_remote_control::models::TemporaryMark {
        feature_grants: g.feature_grants.clone(),
        ssh_port: g.ssh_port,
        invite_id: g.invite_id,
        inviter_user_id: g.inviter_user_id,
        allow_role_ids: g.allow_role_ids.clone(),
        also_user_ids: g.also_inviter_user_ids.clone(),
    }
}

/// Bring a temporary device's node mark in line with its live invitations
/// (one attached, one ended). Only ever writes a mark, never clears one: a
/// device with none left is being removed (or made ordinary, which unmarks
/// explicitly). `Ok(true)` = the mark changed.
async fn personal_owner(
    state: &NetworkState,
    agent_id: ObjectId,
) -> anyhow::Result<Option<ObjectId>> {
    if meshharbor_mod_fleet::device_invite::host_network_revocation_pending(&state.fleet, agent_id)
        .await
        .map_err(|e| anyhow::anyhow!("host revocation lookup: {e:?}"))?
    {
        // A temporary deny-all ingress marker, not a change to the agent's
        // trusted personal owner. Recomputed from the agent after ACK.
        return Ok(Some(ObjectId::from_bytes([0; 12])));
    }
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT owner_user_id, personal_access_owner_id FROM agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_optional(state.core.db.pool())
    .await?;
    let (owner_user_id_str, personal_owner_str) =
        row.ok_or_else(|| anyhow::anyhow!("agent missing"))?;
    let owner_user_id = ObjectId::parse_str(&owner_user_id_str).ok();
    // Preserve the ceiling even when ownership changes; only an explicit reviewed
    // profile migration may move it. No administrative reassign bypass.
    Ok(personal_owner_str
        .as_deref()
        .and_then(|s| ObjectId::parse_str(s).ok())
        .map(|owner| {
            if owner_user_id == Some(owner) {
                owner
            } else {
                ObjectId::from_bytes([0; 12])
            }
        }))
}

async fn resolve_agent_access_posture(
    state: &NetworkState,
    node: &OverlayNode,
    agent_id: ObjectId,
) -> anyhow::Result<(
    Option<ObjectId>,
    Option<meshharbor_remote_control::models::TemporaryMark>,
)> {
    let owner = personal_owner(state, agent_id).await?;
    // Always enforce existing temporary grants regardless of the issuance flag.
    let grant = meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .map_err(|e| anyhow::anyhow!("temporary-device lookup: {e:?}"))?;
    let mark = match grant.as_ref().map(temporary_mark_of) {
        Some(m) => Some(m),
        None => match node.temporary.clone() {
            Some(existing) => {
                // If an interrupted staged `make_temporary` conversion or a
                // `make_permanent` promotion already ended/deleted the invite
                // row, clear the stale mark so the ordinary device is not left
                // restricted. Fail closed on DB errors or live in-flight
                // `STATE_REDEEMED` stages.
                match meshharbor_mod_fleet::device_invite::invite_row_state(
                    &state.fleet,
                    existing.invite_id,
                )
                .await
                {
                    Ok(None) => None,
                    Ok(Some((ref st, _, _)))
                        if st == meshharbor_mod_fleet::device_invite::STATE_ENDED =>
                    {
                        None
                    }
                    _ => Some(existing),
                }
            }
            None => None,
        },
    };
    Ok((owner, mark))
}

/// WS-2 (P0.12): Rebind an unchanged routine reconnect's connection identity in
/// ONE PG SQL UPDATE (clearing stale per-connection apply/sent/delivered receipts
/// and bumping `connection_seq`) WITHOUT bumping tenant `auth_revision`!
async fn rebind_unchanged_join_connection(
    state: &NetworkState,
    node: &OverlayNode,
    agent_id: ObjectId,
    conn: &str,
    instance: &str,
    supports_deadlines: bool,
) -> anyhow::Result<OverlayNode> {
    anyhow::ensure!(
        state.org_relay.live_conn(agent_id).as_deref() == Some(conn),
        "stale overlay join connection"
    );
    let id = node
        .id
        .ok_or_else(|| anyhow::anyhow!("overlay node missing id"))?;
    let origin = state.pod.origin();
    let res = sqlx::query(
        "UPDATE overlay_nodes \
         SET access_connection_id = $1, \
             access_connection_origin = $2, \
             access_process_instance = $3, \
             supports_invite_deadlines = $4, \
             connection_seq = connection_seq + 1, \
             access_applied_connection_id = NULL, \
             access_applied_origin = NULL, \
             access_applied_auth_revision = NULL, \
             access_applied_epoch = NULL, \
             access_sent_auth_revision = NULL, \
             access_sent_epoch = NULL, \
             netmap_delivered_connection_id = NULL, \
             netmap_delivered_origin = NULL \
         WHERE id = $5 \
           AND tenant_id = $6 \
           AND deleted_at IS NULL",
    )
    .bind(conn)
    .bind(&origin)
    .bind(instance)
    .bind(supports_deadlines)
    .bind(id)
    .bind(node.tenant_id)
    .execute(state.core.db.pool())
    .await?;
    anyhow::ensure!(
        res.rows_affected() == 1,
        "joining overlay node disappeared"
    );
    state.overlay_caches.active_access_barriers.remove(&id);
    let mut updated = node.clone();
    updated.supports_invite_deadlines = supports_deadlines;
    Ok(updated)
}

/// Reserve the authority generation BEFORE reading any capability inputs.
pub(crate) async fn reserve_access_revision(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> anyhow::Result<Option<u64>> {
    if state
        .overlay_networks
        .find_for_tenant(tenant_id)
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let rev = state.overlay_networks.bump_auth_revision(tenant_id).await?;
    state.overlay_caches.record_tenant_auth_rev(tenant_id, rev);
    state
        .core
        .control_cache
        .overlay_network
        .invalidate(&tenant_id);
    Ok(Some(rev))
}

async fn store_access_projection(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    revision: u64,
    connection: Option<(&str, &str, bool)>,
) -> anyhow::Result<Option<OverlayNode>> {
    let Some(node) = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await?
    else {
        return Ok(None);
    };
    let (owner, mark) = resolve_agent_access_posture(state, &node, agent_id).await?;
    access_projection_pause(state, agent_id).await;
    anyhow::ensure!(
        state
            .overlay_networks
            .current_auth_revision(tenant_id)
            .await?
            == revision,
        "stale access projection generation before commit"
    );
    let id = node
        .id
        .ok_or_else(|| anyhow::anyhow!("overlay node missing id"))?;
    let owner_hex = owner.map(|o| o.to_hex());
    let mark_json = mark
        .as_ref()
        .map(serde_json::to_value)
        .transpose()?;
    let prev_temp_json = node
        .temporary
        .as_ref()
        .map(serde_json::to_value)
        .transpose()?;
    let check_prev_temp = mark.is_none();

    let rows_affected = if let Some((conn, instance, supports_deadlines)) = connection {
        anyhow::ensure!(
            state.org_relay.live_conn(agent_id).as_deref() == Some(conn),
            "stale overlay join connection"
        );
        let origin = state.pod.origin();
        sqlx::query(
            "UPDATE overlay_nodes \
             SET personal_access_owner_id = $1, \
                 temporary = $2, \
                 access_projection_revision = $3, \
                 access_connection_id = $4, \
                 access_connection_origin = $5, \
                 access_process_instance = $6, \
                 supports_invite_deadlines = $7, \
                 connection_seq = connection_seq + 1, \
                 access_applied_connection_id = NULL, \
                 access_applied_origin = NULL, \
                 access_applied_auth_revision = NULL, \
                 access_applied_epoch = NULL, \
                 access_sent_auth_revision = NULL, \
                 access_sent_epoch = NULL, \
                 netmap_delivered_connection_id = NULL, \
                 netmap_delivered_origin = NULL \
             WHERE id = $8 \
               AND tenant_id = $9 \
               AND deleted_at IS NULL \
               AND (access_projection_revision IS NULL OR access_projection_revision < $3) \
               AND (NOT $10 OR temporary IS NOT DISTINCT FROM $11)",
        )
        .bind(&owner_hex)
        .bind(&mark_json)
        .bind(revision as i64)
        .bind(conn)
        .bind(&origin)
        .bind(instance)
        .bind(supports_deadlines)
        .bind(id)
        .bind(tenant_id)
        .bind(check_prev_temp)
        .bind(&prev_temp_json)
        .execute(state.core.db.pool())
        .await?
        .rows_affected()
    } else {
        sqlx::query(
            "UPDATE overlay_nodes \
             SET personal_access_owner_id = $1, \
                 temporary = $2, \
                 access_projection_revision = $3 \
             WHERE id = $4 \
               AND tenant_id = $5 \
               AND deleted_at IS NULL \
               AND (access_projection_revision IS NULL OR access_projection_revision < $3) \
               AND (NOT $6 OR temporary IS NOT DISTINCT FROM $7)",
        )
        .bind(&owner_hex)
        .bind(&mark_json)
        .bind(revision as i64)
        .bind(id)
        .bind(tenant_id)
        .bind(check_prev_temp)
        .bind(&prev_temp_json)
        .execute(state.core.db.pool())
        .await?
        .rows_affected()
    };
    anyhow::ensure!(
        rows_affected == 1,
        "stale access projection writer rejected"
    );
    anyhow::ensure!(
        state
            .overlay_networks
            .current_auth_revision(tenant_id)
            .await?
            == revision,
        "access authority changed during projection commit"
    );
    invalidate_current_node_by_id(state, id);
    Ok(Some(state.overlay_nodes.find_by_id(id).await?))
}

pub async fn sync_temporary_mark(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) -> anyhow::Result<bool> {
    let Some(revision) = reserve_access_revision(state, tenant_id).await? else {
        return Ok(false);
    };
    Ok(
        store_access_projection(state, tenant_id, agent_id, revision, None)
            .await?
            .is_some(),
    )
}

#[cfg(feature = "access-authority-test-support")]
type AccessProjectionPauseGates = (
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<tokio::sync::Notify>,
);
#[cfg(feature = "access-authority-test-support")]
type AccessProjectionPauseMap = dashmap::DashMap<(String, ObjectId), AccessProjectionPauseGates>;
#[cfg(feature = "access-authority-test-support")]
static ACCESS_PROJECTION_PAUSES: std::sync::LazyLock<AccessProjectionPauseMap> =
    std::sync::LazyLock::new(dashmap::DashMap::new);
#[cfg(feature = "access-authority-test-support")]
pub fn pause_next_access_projection(
    state: &NetworkState,
    agent_id: ObjectId,
) -> (
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<tokio::sync::Notify>,
) {
    let gates = (
        std::sync::Arc::new(tokio::sync::Notify::new()),
        std::sync::Arc::new(tokio::sync::Notify::new()),
    );
    ACCESS_PROJECTION_PAUSES.insert((state.pod.origin(), agent_id), gates.clone());
    gates
}
async fn access_projection_pause(state: &NetworkState, agent_id: ObjectId) {
    #[cfg(feature = "access-authority-test-support")]
    if let Some((_, (ready, resume))) =
        ACCESS_PROJECTION_PAUSES.remove(&(state.pod.origin(), agent_id))
    {
        ready.notify_one();
        resume.notified().await;
    }
    let _ = (state, agent_id);
}

/// Strict authority path used only by holder-selected capability changes.
/// Offline sockets need no delivery, but every required read, local fan and
/// configured cluster publication must succeed before the API reports success.
pub async fn refresh_access_authority(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) -> anyhow::Result<()> {
    let Some(revision) = reserve_access_revision(state, tenant_id).await? else {
        return Ok(());
    };
    store_access_projection(state, tenant_id, agent_id, revision, None).await?;
    refresh_access_projection(state, tenant_id, revision).await?;
    access_refresh_checkpoint(state, tenant_id, "publish")?;
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl_checked(state, "overlay_policy_sync", serde_json::json!({
        "db":state.core.db.name(),"tenant_id":tenant_id.to_hex(),"auth_revision":revision,"reason":"agent_access_changed","agent_id":agent_id.to_hex()
    })).await?;
    push_access_barrier_if_local(state, tenant_id, agent_id, revision).await?;
    wait_access_applied(state, tenant_id, agent_id, revision).await?;
    Ok(())
}

async fn refresh_access_projection(
    state: &NetworkState,
    tenant_id: ObjectId,
    revision: u64,
) -> anyhow::Result<u64> {
    state.org_relay.invalidate_mode(tenant_id);
    state.org_relay.invalidate_eligibility();
    crate::org_relay::invalidate_relay_approved_cache(tenant_id);
    crate::network_zones::invalidate_tenant_cache(state, tenant_id);
    invalidate_tenant_overlay_caches(state, tenant_id);
    state.overlay_caches.record_tenant_auth_rev(tenant_id, revision);
    access_refresh_checkpoint(state, tenant_id, "network")?;
    let Some(network) = state.overlay_networks.find_for_tenant(tenant_id).await? else {
        return Ok(0);
    };
    let network_id = network
        .id
        .ok_or_else(|| anyhow::anyhow!("overlay network missing id"))?;
    anyhow::ensure!(
        state
            .overlay_networks
            .current_auth_revision(tenant_id)
            .await?
            == revision,
        "access authority generation changed before propagation"
    );
    let acl = try_load_acl(state, tenant_id, PolicyLoad::WhenGating).await?;
    state.overlay_caches.last_good_acl.insert(tenant_id, acl);
    access_refresh_checkpoint(state, tenant_id, "nodes")?;
    let nodes = state
        .overlay_nodes
        .list_active_in_network(tenant_id, network_id)
        .await?;
    if !crate::derp_acl::rebuild(state, tenant_id, network_id).await {
        anyhow::bail!("capability DERP authority rebuild failed");
    }
    let iso = business_isolation::mode(state);
    let batch_ctx = build_fan_batch_context(state, iso, tenant_id, revision, &nodes).await?;
    for node in &nodes {
        access_refresh_checkpoint(state, tenant_id, "refan")?;
        if !fan_upsert_shaped_with_context(
            state,
            node,
            next_epoch(),
            is_reachable(&batch_ctx.reach, node),
            true,
            Some(&batch_ctx),
        )
        .await
        {
            anyhow::bail!("capability node refan failed: {:?}", node.id);
        }
    }
    crate::org_relay::reconcile_acl(state, tenant_id).await;
    anyhow::ensure!(
        state
            .overlay_networks
            .current_auth_revision(tenant_id)
            .await?
            == revision,
        "access authority generation changed during propagation"
    );
    if !tenant_has_no_overlay_services(state, tenant_id).await {
        crate::service_registry::broadcast_service_map_for_tenant_local(state, tenant_id).await;
    }
    Ok(revision)
}

/// Only the pod actually holding this connection can deliver its full barrier.
async fn push_access_barrier_if_local(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    revision: u64,
) -> anyhow::Result<()> {
    if !state.fleet.rc_hub.is_agent_online(agent_id) {
        return Ok(());
    }
    let Some(node) = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await?
    else {
        return Ok(());
    };
    if !matches!(node.status, AgentStatus::Online) {
        return Ok(());
    }
    let connection = state
        .org_relay
        .live_conn(agent_id)
        .ok_or_else(|| anyhow::anyhow!("online access target lacks a connection binding"))?;
    access_refresh_checkpoint(state, tenant_id, "receiver")?;
    let generation = std::sync::atomic::AtomicU64::new(1);
    let post_work = {
        let _tenant_guard = tenant_overlay_join_lock(tenant_id).lock_owned().await;
        match try_complete_join_netmap(
            state,
            tenant_id,
            node.network_id,
            node.id.ok_or_else(|| anyhow::anyhow!("node missing id"))?,
            &generation,
            1,
            Some((&connection, revision)),
            Some((agent_id, &connection)),
        )
        .await
        {
            JoinCompletionOutcome::Completed(work) => work,
            JoinCompletionOutcome::Cancelled | JoinCompletionOutcome::Retry => {
                anyhow::bail!("access target full netmap barrier failed");
            }
        }
    };
    if let Some(work) = post_work {
        run_join_post_work(state, tenant_id, work).await;
    }
    Ok(())
}

/// A live target's actual apply receipt, not Redis PUBLISH, completes this
/// phase. Both connection identity and exact transmitted map epoch are bound.
async fn wait_access_applied(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    revision: u64,
) -> anyhow::Result<()> {
    let Some(node) = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await?
    else {
        return Ok(());
    };
    let presence = if let Some(redis) = &state.redis_pubsub {
        redis
            .agent_presence_get_many(&[agent_id.to_hex()])
            .await?
            .into_iter()
            .next()
            .flatten()
    } else {
        None
    };
    if !matches!(node.status, AgentStatus::Online) {
        return Ok(());
    }
    let id = node
        .id
        .ok_or_else(|| anyhow::anyhow!("access target node missing id"))?;

    struct AccessBarrierRow {
        access_connection_id: Option<String>,
        access_connection_origin: Option<String>,
        access_sent_auth_revision: Option<i64>,
        access_sent_epoch: Option<i64>,
        access_applied_connection_id: Option<String>,
        access_applied_origin: Option<String>,
        access_applied_auth_revision: Option<i64>,
        access_applied_epoch: Option<i64>,
    }

    let load_barrier_row = || async {
        let row = sqlx::query(
            "SELECT access_connection_id, access_connection_origin, \
                    access_sent_auth_revision, access_sent_epoch, \
                    access_applied_connection_id, access_applied_origin, \
                    access_applied_auth_revision, access_applied_epoch \
             FROM overlay_nodes \
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(state.core.db.pool())
        .await?;
        match row {
            None => Ok::<Option<AccessBarrierRow>, anyhow::Error>(None),
            Some(r) => Ok(Some(AccessBarrierRow {
                access_connection_id: r.try_get("access_connection_id")?,
                access_connection_origin: r.try_get("access_connection_origin")?,
                access_sent_auth_revision: r.try_get("access_sent_auth_revision")?,
                access_sent_epoch: r.try_get("access_sent_epoch")?,
                access_applied_connection_id: r.try_get("access_applied_connection_id")?,
                access_applied_origin: r.try_get("access_applied_origin")?,
                access_applied_auth_revision: r.try_get("access_applied_auth_revision")?,
                access_applied_epoch: r.try_get("access_applied_epoch")?,
            })),
        }
    };

    let raw = load_barrier_row()
        .await?
        .ok_or_else(|| anyhow::anyhow!("access target disappeared"))?;
    let connection = raw
        .access_connection_id
        .ok_or_else(|| anyhow::anyhow!("access target missing access_connection_id"))?;
    let origin = raw
        .access_connection_origin
        .ok_or_else(|| anyhow::anyhow!("access target missing access_connection_origin"))?;
    if let Some(token) = presence.as_deref() {
        let owner = meshharbor_core::cluster::directory::OwnerRecord::parse(token)
            .ok_or_else(|| anyhow::anyhow!("invalid connection owner record"))?;
        anyhow::ensure!(
            format!("{}/{}", owner.pod_id, owner.epoch) == origin && owner.extra == connection,
            "access target reconnected before apply barrier"
        );
    } else {
        anyhow::ensure!(
            state.fleet.rc_hub.is_agent_online(agent_id)
                && state.org_relay.live_conn(agent_id).as_deref() == Some(connection.as_str())
                && origin == state.pod.origin(),
            "online overlay target has no confirmed connection owner"
        );
    }

    // WS-2e (P0.14): Register per-node Notify waiter on OverlayCaches BEFORE
    // querying PG; clean up via RAII guard when done so 0 waiters linger at idle.
    struct BarrierWaiterGuard {
        caches: Arc<OverlayCaches>,
        node_id: ObjectId,
        notify: Arc<tokio::sync::Notify>,
    }
    impl Drop for BarrierWaiterGuard {
        fn drop(&mut self) {
            self.caches
                .access_barrier_waiters
                .remove_if(&self.node_id, |_, existing| {
                    Arc::ptr_eq(existing, &self.notify)
                });
        }
    }
    let notify = state
        .overlay_caches
        .access_barrier_waiters
        .entry(id)
        .or_insert_with(|| Arc::new(tokio::sync::Notify::new()))
        .value()
        .clone();
    let _waiter_guard = BarrierWaiterGuard {
        caches: Arc::clone(&state.overlay_caches),
        node_id: id,
        notify: Arc::clone(&notify),
    };

    let timeout = if cfg!(feature = "access-authority-test-support") {
        std::time::Duration::from_millis(1200)
    } else {
        std::time::Duration::from_secs(5)
    };
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        // P0.14 race-free registration: `.enable()` BEFORE querying PG so an
        // ACK landing mid-query can NEVER be missed!
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        anyhow::ensure!(
            state
                .overlay_networks
                .current_auth_revision(tenant_id)
                .await?
                == revision,
            "authority changed while waiting for access apply"
        );
        let raw = load_barrier_row()
            .await?
            .ok_or_else(|| anyhow::anyhow!("access target disappeared during apply"))?;
        anyhow::ensure!(
            raw.access_connection_id.as_deref() == Some(connection.as_str())
                && raw.access_connection_origin.as_deref() == Some(origin.as_str()),
            "access target connection changed during apply"
        );
        // Recheck the directory too: a reconnect whose new join has not yet
        // persisted must not inherit an old connection's receipt.
        if let Some(redis) = &state.redis_pubsub {
            let now = redis
                .agent_presence_get_many(&[agent_id.to_hex()])
                .await?
                .into_iter()
                .next()
                .flatten();
            anyhow::ensure!(now == presence, "access target owner changed during apply");
        }
        let sent_epoch = raw.access_sent_epoch;
        if raw.access_sent_auth_revision == Some(revision as i64)
            && raw.access_applied_auth_revision == Some(revision as i64)
            && sent_epoch.is_some()
            // A full-netmap ack carries epoch 0 (see `handle_overlay_netmap_ack`).
            && matches!(raw.access_applied_epoch, Some(e) if Some(e) == sent_epoch || e == 0)
            && raw.access_applied_connection_id.as_deref() == Some(connection.as_str())
            && raw.access_applied_origin.as_deref() == Some(origin.as_str())
        {
            return Ok(());
        }
        let now_inst = tokio::time::Instant::now();
        anyhow::ensure!(
            now_inst < deadline,
            "access target has not applied this connection-bound authority revision"
        );
        let remaining = deadline.saturating_duration_since(now_inst);
        let fallback_wait = std::time::Duration::from_millis(300).min(remaining);
        let _ = tokio::time::timeout(fallback_wait, notified).await;
    }
}

#[cfg(feature = "access-authority-test-support")]
type AccessRefreshFaultMap = dashmap::DashMap<(String, ObjectId), (&'static str, usize)>;
#[cfg(feature = "access-authority-test-support")]
static ACCESS_REFRESH_FAULTS: std::sync::LazyLock<AccessRefreshFaultMap> =
    std::sync::LazyLock::new(dashmap::DashMap::new);

/// Deterministic, per-tenant one-shot fault injection; compiled only in tests.
#[cfg(feature = "access-authority-test-support")]
pub fn inject_access_refresh_fault(tenant_id: ObjectId, stage: &'static str, skip: usize) {
    ACCESS_REFRESH_FAULTS.insert((String::new(), tenant_id), (stage, skip));
}
#[cfg(feature = "access-authority-test-support")]
pub fn inject_access_refresh_fault_on_pod(
    state: &NetworkState,
    tenant_id: ObjectId,
    stage: &'static str,
    skip: usize,
) {
    ACCESS_REFRESH_FAULTS.insert((state.pod.origin(), tenant_id), (stage, skip));
}
fn access_refresh_checkpoint(
    state: &NetworkState,
    tenant_id: ObjectId,
    stage: &str,
) -> anyhow::Result<()> {
    #[cfg(feature = "access-authority-test-support")]
    if let Some(mut fault) = ACCESS_REFRESH_FAULTS
        .get_mut(&(state.pod.origin(), tenant_id))
        .or_else(|| ACCESS_REFRESH_FAULTS.get_mut(&(String::new(), tenant_id)))
        && fault.0 == stage
    {
        if fault.1 > 0 {
            fault.1 -= 1;
        } else {
            let key = fault.key().clone();
            drop(fault);
            ACCESS_REFRESH_FAULTS.remove(&key);
            anyhow::bail!("injected capability refresh {stage} failure");
        }
    }
    let _ = (state, tenant_id, stage);
    Ok(())
}

const MAX_COALESCED_REFAN_TENANTS: usize = 2048;

fn acquire_tenant_refan_lock(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    state
        .overlay_caches
        .tenant_refan_locks
        .entry(tenant_id)
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .value()
        .clone()
}

fn cleanup_tenant_refan_lock(
    state: &NetworkState,
    tenant_id: ObjectId,
    lock: std::sync::Arc<tokio::sync::Mutex<()>>,
) {
    drop(lock);
    state
        .overlay_caches
        .tenant_refan_locks
        .remove_if(&tenant_id, |_, existing| {
            std::sync::Arc::strong_count(existing) == 1
        });
}

fn should_coalesce_tenant_refan(
    last_completed_auth_rev: Option<u64>,
    committed_auth_rev: u64,
    force: bool,
) -> bool {
    !force
        && committed_auth_rev > 0
        && last_completed_auth_rev.is_some_and(|done| done >= committed_auth_rev)
}

fn record_completed_tenant_refan(state: &NetworkState, tenant_id: ObjectId, auth_revision: u64) {
    if auth_revision == 0 {
        return;
    }
    let map = &state.overlay_caches.last_refanned_tenant_auth_rev;
    if !map.contains_key(&tenant_id) && map.len() >= MAX_COALESCED_REFAN_TENANTS {
        map.clear();
    }
    map.entry(tenant_id)
        .and_modify(|prev| *prev = (*prev).max(auth_revision))
        .or_insert(auth_revision);
}

fn record_published_tenant_refan(state: &NetworkState, tenant_id: ObjectId, auth_revision: u64) {
    if auth_revision == 0 {
        return;
    }
    let map = &state.overlay_caches.last_published_tenant_auth_rev;
    if !map.contains_key(&tenant_id) && map.len() >= MAX_COALESCED_REFAN_TENANTS {
        map.clear();
    }
    map.entry(tenant_id)
        .and_modify(|prev| *prev = (*prev).max(auth_revision))
        .or_insert(auth_revision);
}

/// WS-2b (P0.15): Schedule 1 coalesced repair refan after a superseded refan
/// aborts mid-loop so no peer retains a partially-fanned stale netmap.
fn schedule_repair_refan(state: &NetworkState, tenant_id: ObjectId, reason: &str) {
    if !state.overlay_caches.repair_refan_inflight.insert(tenant_id) {
        return;
    }
    let st = state.clone();
    let reason_owned = reason.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        st.overlay_caches.repair_refan_inflight.remove(&tenant_id);
        let lock = acquire_tenant_refan_lock(&st, tenant_id);
        {
            let _guard = lock.lock().await;
            let _ = refan_tenant_authority_local_checked(&st, tenant_id, &reason_owned).await;
        }
        cleanup_tenant_refan_lock(&st, tenant_id, lock);
    });
}

fn build_consolidated_tenant_refan_deliveries(
    state: &NetworkState,
    nodes: &[OverlayNode],
    acl: &AclCtx,
    iso: business_isolation::Mode,
    lines: &business_isolation::Lines,
    ctx: &FanBatchContext,
    epoch: u64,
) -> Vec<(OverlayNode, ServerMsg)> {
    let source_for = |id: ObjectId| -> OverlaySource {
        ctx.peer_sources
            .get(&id)
            .cloned()
            .unwrap_or(OverlaySource {
                node_id: id,
                owner_user_id: None,
                role_ids: Vec::new(),
            })
    };
    let zone_for = |id: ObjectId| -> Option<meshharbor_core::business_authority::BusinessZone> {
        if iso == business_isolation::Mode::Off {
            None
        } else {
            ctx.batch_zones.get(&id).copied().flatten()
        }
    };

    // Build ONE consolidated `OverlayNetmapDelta` per recipient node across all
    // peers (N frames total instead of N² per-source + reverse frames, and 0
    // per-source DB reloads).
    let mut deliveries = Vec::with_capacity(nodes.len());
    for recipient in nodes {
        let Some(recipient_id) = recipient.id else {
            continue;
        };
        let recipient_src = source_for(recipient_id);
        let recipient_zone = zone_for(recipient_id);
        let recipient_rides = business_isolation::rides_lines(state, recipient);
        let mut upserts = Vec::with_capacity(nodes.len().saturating_sub(1));
        let mut removes = Vec::new();

        let recipient_fact = containment_fact_for(recipient, &ctx.containment);
        for other in nodes {
            if other.id == recipient.id {
                continue;
            }
            let Some(other_id) = other.id else {
                continue;
            };
            let other_fact = containment_fact_for(other, &ctx.containment);
            let other_src = if peer_identity_required(acl, recipient, other) {
                Some(source_for(other_id))
            } else {
                None
            };
            let other_zone = zone_for(other_id);
            let verdict = server_relay_verdict(state, recipient, other);
            let zones = lines.zones_for(
                iso,
                recipient,
                recipient_zone,
                other,
                other_zone,
                recipient_rides,
            );
            let reachable = is_reachable(&ctx.reach, other);
            match shape_peer_with_containment(
                acl,
                recipient,
                &recipient_src,
                other,
                other_src.as_ref(),
                reachable,
                zones,
                recipient_fact,
                other_fact,
            ) {
                Some(mut u) => {
                    stamp_row_with_containment(
                        state,
                        &mut u,
                        recipient,
                        other,
                        verdict,
                        &ctx.containment,
                    );
                    upserts.push(u);
                }
                None => removes.push(other_id),
            }
        }

        if !upserts.is_empty() || !removes.is_empty() {
            deliveries.push((
                recipient.clone(),
                ServerMsg::OverlayNetmapDelta {
                    epoch,
                    auth_revision: ctx.auth_revision,
                    upserts,
                    removes,
                },
            ));
        }
    }
    deliveries
}

pub async fn refan_tenant_authority_local(state: &NetworkState, tenant_id: ObjectId, reason: &str) {
    let _ = refan_tenant_authority_local_checked(state, tenant_id, reason).await;
}

async fn refan_tenant_authority_local_checked(
    state: &NetworkState,
    tenant_id: ObjectId,
    reason: &str,
) -> Option<u64> {
    // Invalidate pod-local org-relay mode and eligibility caches BEFORE
    // checking whether an `OverlayNetwork` row exists so tenants without an
    // initialized overlay network still invalidate pod-local caches without
    // allocating a new `OverlayNetwork` row via `get_or_create`.
    state.org_relay.invalidate_mode(tenant_id);
    state.org_relay.invalidate_eligibility();
    crate::org_relay::invalidate_relay_approved_cache(tenant_id);
    crate::network_zones::invalidate_tenant_cache(state, tenant_id);
    invalidate_tenant_overlay_caches(state, tenant_id);
    let Ok(Some(network)) = state.overlay_networks.find_for_tenant(tenant_id).await else {
        return None;
    };
    state
        .overlay_caches
        .record_tenant_auth_rev(tenant_id, network.auth_revision);
    // B3 + #18 — Refresh `last_good_acl` in place only when PostgreSQL succeeds;
    // never evict `last_good_acl` before reading, so a transient DB blip
    // during authority refan preserves the last known-good policy instead of
    // failing closed with an empty policy set and tearing down the mesh.
    if let Ok(fresh_acl) = try_load_acl(state, tenant_id, PolicyLoad::WhenGating).await {
        state
            .overlay_caches
            .last_good_acl
            .insert(tenant_id, fresh_acl);
    }
    let Some(network_id) = network.id else {
        return None;
    };
    let Ok(nodes) = state
        .overlay_nodes
        .list_active_in_network(tenant_id, network_id)
        .await
    else {
        return None;
    };
    let mut completed_rev: Option<u64> = Some(network.auth_revision.max(1));
    if !matches!(reason, "peer_relay_policy" | "peer_relay_mode") {
        // B3 R7 — the relay allow table is an ENFORCEMENT point, so it must
        // reflect the new authority BEFORE any node is told about it.
        if !crate::derp_acl::rebuild(state, tenant_id, network_id).await {
            schedule_derp_acl_rebuild(state, tenant_id, network_id);
            completed_rev = None;
        }
        let iso = business_isolation::mode(state);
        let acl = load_acl(state, tenant_id).await;
        let lines = business_isolation::lines(state, iso, tenant_id).await;
        if lines.restricted_read_failed
            || (lines.roles_read_failed && iso == business_isolation::Mode::Enforce)
        {
            warn!(
                %tenant_id,
                reason,
                restricted_read_failed = lines.restricted_read_failed,
                roles_read_failed = lines.roles_read_failed,
                "overlay: policy read failed during tenant authority refan; preserving existing peer netmaps"
            );
            completed_rev = None;
        } else {
            let ctx_res = match state
                .overlay_networks
                .current_auth_revision(tenant_id)
                .await
            {
                Ok(ctx_rev) => {
                    state.overlay_caches.record_tenant_auth_rev(tenant_id, ctx_rev);
                    build_fan_batch_context(state, iso, tenant_id, ctx_rev, &nodes).await
                }
                Err(e) => Err(e),
            };
            match ctx_res {
                Ok(batch_ctx) => {
                    let epoch = next_epoch();
                    let deliveries = build_consolidated_tenant_refan_deliveries(
                        state,
                        &nodes,
                        &acl,
                        iso,
                        &lines,
                        &batch_ctx,
                        epoch,
                    );
                    // WS-2b (P0.15): Check atomic tenant `auth_revision` in RAM
                    // inside the recipient loop (0 DB reads per recipient!),
                    // then verify once against PG after the loop; if superseded,
                    // abort immediately and schedule 1 coalesced repair refan.
                    let rev_atomic = state.overlay_caches.tenant_auth_rev_atomic(tenant_id);
                    let mut superseded = false;
                    let mut delivery_failed = false;
                    for (recipient, msg) in deliveries {
                        if rev_atomic.load(Ordering::Acquire) > batch_ctx.auth_revision {
                            superseded = true;
                            break;
                        }
                        if !send_to_node_checked(state, &recipient, msg, true).await {
                            delivery_failed = true;
                        }
                    }
                    if !superseded
                        && state
                            .overlay_networks
                            .current_auth_revision(tenant_id)
                            .await
                            .ok()
                            != Some(batch_ctx.auth_revision)
                    {
                        superseded = true;
                    }
                    if superseded {
                        schedule_repair_refan(state, tenant_id, reason);
                        completed_rev = None;
                    } else if delivery_failed {
                        completed_rev = None;
                    } else if completed_rev.is_some() {
                        completed_rev = Some(batch_ctx.auth_revision);
                    }
                }
                Err(e) => {
                    warn!(
                        %tenant_id,
                        reason,
                        %e,
                        "overlay: batched peer source/role lookup failed during tenant refan; preserving existing peer netmaps"
                    );
                    completed_rev = None;
                }
            }
        }
    }
    crate::org_relay::reconcile_acl(state, tenant_id).await;
    if matches!(
        reason,
        "server_link_changed"
            | "role_changed"
            | "business_authority"
            | "acl_updated"
            | "zone_policy"
            | "network_zones_updated"
    ) {
        crate::tunnel::reconcile_tunnel_sessions(state, tenant_id).await;
        crate::managed_forward::reconcile_tenant_forwards(state, tenant_id).await;
        for n in &nodes {
            let identity_id = match n.node_ref {
                NodeRef::Agent { agent_id } => agent_id,
                NodeRef::TunnelClient { tunnel_client_id } => tunnel_client_id,
            };
            crate::org_relay::recheck_zones(state, identity_id, reason).await;
        }
    }
    if !tenant_has_no_overlay_services(state, tenant_id).await {
        crate::service_registry::broadcast_service_map_for_tenant_local(state, tenant_id).await;
    }
    if let Some(rev) = completed_rev {
        record_completed_tenant_refan(state, tenant_id, rev);
    }
    completed_rev
}

/// B3 — bump `OverlayNetwork.auth_revision` (when `bump_revision` is true and
/// the DAO method hasn't already bumped it), apply the authority change on
/// this pod, and publish `overlay_policy_sync` over Redis pub/sub so every
/// other control-plane pod invalidates its caches, rebuilds its DERP allow
/// table, reconciles its org-relay sessions, and re-fans the sockets it holds.
pub async fn publish_and_refan_tenant_authority(
    state: &NetworkState,
    tenant_id: ObjectId,
    bump_revision: bool,
    reason: &str,
) -> u64 {
    publish_and_refan_tenant_authority_for_agent(state, tenant_id, bump_revision, reason, None)
        .await
}

/// B3 — like [`publish_and_refan_tenant_authority`], with an optional `agent_id`
/// carried in `overlay_policy_sync` so receiving pods call
/// `note_probe_policy_change` specifically for that agent.
pub async fn publish_and_refan_tenant_authority_for_agent(
    state: &NetworkState,
    tenant_id: ObjectId,
    bump_revision: bool,
    reason: &str,
    agent_id: Option<ObjectId>,
) -> u64 {
    publish_and_refan_tenant_authority_inner(
        state,
        tenant_id,
        bump_revision,
        reason,
        agent_id,
        false,
    )
    .await
    .0
}

async fn publish_and_refan_tenant_authority_inner(
    state: &NetworkState,
    tenant_id: ObjectId,
    bump_revision: bool,
    reason: &str,
    agent_id: Option<ObjectId>,
    coalesce_same_revision: bool,
) -> (u64, bool) {
    if matches!(
        reason,
        "agent_updated" | "member_removed" | "peer_relay_policy" | "zone_policy"
    ) && state
        .overlay_networks
        .find_for_tenant(tenant_id)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        return (1, true);
    }
    let auth_revision = if bump_revision {
        state
            .overlay_networks
            .bump_auth_revision(tenant_id)
            .await
            .unwrap_or(1)
    } else {
        state
            .overlay_networks
            .current_auth_revision(tenant_id)
            .await
            .unwrap_or(1)
    };
    let ok = publish_and_refan_at_revision(
        state,
        tenant_id,
        auth_revision,
        reason,
        agent_id,
        coalesce_same_revision,
    )
    .await;
    (auth_revision, ok)
}

async fn publish_and_refan_at_revision(
    state: &NetworkState,
    tenant_id: ObjectId,
    auth_revision: u64,
    reason: &str,
    agent_id: Option<ObjectId>,
    coalesce_same_revision: bool,
) -> bool {
    state
        .overlay_caches
        .record_tenant_auth_rev(tenant_id, auth_revision);
    state
        .core
        .control_cache
        .overlay_network
        .invalidate(&tenant_id);
    let refan_lock = acquire_tenant_refan_lock(state, tenant_id);
    let all_ok = {
        let _guard = refan_lock.lock().await;
        let local_already_done = coalesce_same_revision
            && should_coalesce_tenant_refan(
                state
                    .overlay_caches
                    .last_refanned_tenant_auth_rev
                    .get(&tenant_id)
                    .map(|e| *e.value()),
                auth_revision,
                false,
            );
        let cluster_already_published = coalesce_same_revision
            && should_coalesce_tenant_refan(
                state
                    .overlay_caches
                    .last_published_tenant_auth_rev
                    .get(&tenant_id)
                    .map(|e| *e.value()),
                auth_revision,
                false,
            );
        if local_already_done && cluster_already_published {
            debug!(
                %tenant_id,
                auth_revision,
                reason,
                "overlay: coalesced redundant tenant authority refan and cluster publish on already-completed revision"
            );
            true
        } else {
            let local_ok = if local_already_done
                || matches!(reason, "peer_relay_policy" | "peer_relay_mode")
            {
                true
            } else {
                refan_tenant_authority_local_checked(state, tenant_id, reason)
                    .await
                    .is_some()
            };
            let remote_ok = if cluster_already_published {
                true
            } else {
                let mut payload = serde_json::json!({
                    "db": state.core.db.name(),
                    "tenant_id": tenant_id.to_hex(),
                    "auth_revision": auth_revision,
                    "reason": reason,
                });
                if let Some(aid) = agent_id
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert("agent_id".to_string(), serde_json::json!(aid.to_hex()));
                }
                match meshharbor_mod_fleet::ctrl::publish_rc_ctrl_checked(
                    state,
                    "overlay_policy_sync",
                    payload,
                )
                .await
                {
                    Ok(()) => {
                        record_published_tenant_refan(state, tenant_id, auth_revision);
                        true
                    }
                    Err(e) => {
                        warn!(%tenant_id, reason, %e, "overlay: cross-pod overlay_policy_sync publish failed");
                        false
                    }
                }
            };
            local_ok && remote_ok
        }
    };
    cleanup_tenant_refan_lock(state, tenant_id, refan_lock);
    all_ok
}

/// A management policy can remove the offline verification keys. A peer
/// delta has no network fields, so every pod must also send a full map.
pub(crate) async fn on_management_grants_changed(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> anyhow::Result<()> {
    let revision = state.overlay_networks.bump_auth_revision(tenant_id).await?;
    let published =
        publish_and_refan_at_revision(state, tenant_id, revision, "management_grants", None, false)
            .await;
    // Always attempt local delivery even when the cluster publication failed.
    let delivered = refresh_management_grants(state, tenant_id).await;
    anyhow::ensure!(
        published && delivered,
        "management grant propagation failed"
    );
    Ok(())
}

async fn refresh_management_paths(state: &NetworkState, tenant_id: ObjectId) -> bool {
    let tunnels = crate::tunnel::reconcile_tunnel_sessions(state, tenant_id).await;
    repush_full_netmap_for_tenant_checked(state, tenant_id).await && tunnels
}

async fn refresh_management_grants(state: &NetworkState, tenant_id: ObjectId) -> bool {
    state.core.control_cache.tenants.invalidate(&tenant_id);
    if refresh_management_paths(state, tenant_id).await {
        return true;
    }
    warn!(%tenant_id, "overlay: failed to deliver management grant netmaps");
    // A subscriber cannot report failure back to the original HTTP request.
    // Retry outside the shared control receiver, once per tenant on this pod.
    if state.overlay_caches.grants_retry_inflight.insert(tenant_id) {
        let state = state.clone();
        tokio::spawn(async move {
            for delay in [1, 2, 4, 8, 16] {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                invalidate_tenant_overlay_caches(&state, tenant_id);
                if refresh_management_paths(&state, tenant_id).await {
                    state
                        .overlay_caches
                        .grants_retry_inflight
                        .remove(&tenant_id);
                    return;
                }
            }
            state
                .overlay_caches
                .grants_retry_inflight
                .remove(&tenant_id);
            warn!(%tenant_id, "overlay: management grant netmap retries exhausted");
        });
    }
    false
}

/// B3 — apply an `overlay_policy_sync` control event received from another
/// pod on the cluster Redis channel.
pub async fn apply_policy_sync_ctrl(state: &NetworkState, ctrl: &serde_json::Value) {
    if ctrl
        .get("db")
        .and_then(|v| v.as_str())
        .is_some_and(|db| db != state.core.db.name())
    {
        return;
    }
    if let Some(edge_agent_id) =
        crate::public_ingress::parse_public_ingress_sync_edge_id(ctrl, state.core.db.name())
    {
        crate::public_ingress::broadcast_public_ingress_map_for_edge_local(state, edge_agent_id)
            .await;
        debug!(
            %edge_agent_id,
            "overlay: public ingress map sync applied from another pod"
        );
        return;
    }
    let Some(tid) = ctrl
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .and_then(|s| ObjectId::parse_str(s).ok())
    else {
        return;
    };
    if let Some(aid) = ctrl
        .get("agent_id")
        .and_then(|v| v.as_str())
        .and_then(|s| ObjectId::parse_str(s).ok())
    {
        state.org_relay.note_probe_policy_change(aid);
    }
    let auth_revision = ctrl
        .get("auth_revision")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let reason = ctrl
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("policy_sync");
    state
        .overlay_caches
        .record_tenant_auth_rev(tid, auth_revision);
    if reason == "access_ack" {
        if let Some(nid) = ctrl
            .get("node_id")
            .and_then(|v| v.as_str())
            .and_then(|s| ObjectId::parse_str(s).ok())
        {
            state.overlay_caches.notify_access_barrier(nid);
        }
        return;
    }
    if reason == "service_map_updated" {
        state.overlay_caches.tenant_services_empty.invalidate(&tid);
        crate::service_registry::broadcast_service_map_for_tenant_local(state, tid).await;
    } else if reason == "backbone_probe_refresh" {
        state.org_relay.invalidate_mode(tid);
        state.org_relay.invalidate_eligibility();
        crate::org_relay::invalidate_relay_approved_cache(tid);
        crate::network_zones::invalidate_tenant_cache(state, tid);
        if let Some(aid) = ctrl
            .get("agent_id")
            .and_then(|v| v.as_str())
            .and_then(|s| ObjectId::parse_str(s).ok())
            && state.fleet.rc_hub.agent_org(aid) == Some(tid)
            && !repush_full_netmap_for_agent_checked(state, tid, aid).await
        {
            schedule_backbone_probe_refresh_retry(state, tid, aid);
        }
    } else if reason == "agent_access_changed" {
        if let Err(error) = refresh_access_projection(state, tid, auth_revision).await {
            warn!(%tid, %error, "capability policy sync failed on receiving pod; scheduling persistent catch-up retry");
            if state.overlay_caches.receiver_retry_inflight.insert(tid) {
                let retry_state = state.clone();
                tokio::spawn(async move {
                    let mut delay_secs: u64 = 1;
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                        let Ok(cur_rev) = retry_state
                            .overlay_networks
                            .current_auth_revision(tid)
                            .await
                        else {
                            delay_secs = (delay_secs * 2).min(30);
                            continue;
                        };
                        match refresh_access_projection(&retry_state, tid, cur_rev).await {
                            Ok(_) => {
                                retry_state
                                    .overlay_caches
                                    .receiver_retry_inflight
                                    .remove(&tid);
                                break;
                            }
                            Err(_) => {
                                delay_secs = (delay_secs * 2).min(30);
                            }
                        }
                    }
                });
            }
            return;
        }
        if let Some(aid) = ctrl
            .get("agent_id")
            .and_then(|v| v.as_str())
            .and_then(|v| ObjectId::parse_str(v).ok())
            && let Err(error) = push_access_barrier_if_local(state, tid, aid, auth_revision).await
        {
            warn!(%tid,%error,"capability target apply barrier failed on receiving pod");
        }
    } else {
        let refan_lock = acquire_tenant_refan_lock(state, tid);
        {
            let _guard = refan_lock.lock().await;
            let skip_coalesced = reason == "zone_policy"
                && should_coalesce_tenant_refan(
                    state
                        .overlay_caches
                        .last_refanned_tenant_auth_rev
                        .get(&tid)
                        .map(|e| *e.value()),
                    auth_revision,
                    false,
                );
            if !skip_coalesced {
                let _ = refan_tenant_authority_local_checked(state, tid, reason).await;
            }
        }
        cleanup_tenant_refan_lock(state, tid, refan_lock);
        if reason == "zone_policy"
            && let Some(aid) = ctrl
                .get("agent_id")
                .and_then(|v| v.as_str())
                .and_then(|v| ObjectId::parse_str(v).ok())
        {
            repush_full_netmap_for_agent(state, tid, aid).await;
        } else if reason == "network_zones_updated" {
            repush_full_netmap_for_tenant(state, tid).await;
        } else if reason == "management_grants" && !refresh_management_grants(state, tid).await {
            return;
        }
    }
    debug!(%tid, auth_revision, reason,
        "overlay: policy sync applied from another pod");
}

/// #1186 + B3 — drain the channel the redis ctrl subscriber feeds
/// `overlay_removes` and `overlay_policy_sync` envelopes into.
pub fn spawn_removes_applier(
    state: NetworkState,
    mut rx: tokio::sync::mpsc::Receiver<serde_json::Value>,
) {
    meshharbor_mod_fleet::ctrl::register_local_overlay_ctrl_sink(
        state.core.db.name(),
        &state.overlay_ctrl_tx,
    );
    tokio::spawn(async move {
        while let Some(ctrl) = rx.recv().await {
            match ctrl.get("evt").and_then(|v| v.as_str()) {
                Some("overlay_policy_sync") => apply_policy_sync_ctrl(&state, &ctrl).await,
                _ => apply_removes_ctrl(&state, &ctrl).await,
            }
        }
    });
}

/// Release the live overlay node backing `expect` on `machine_id`, if any.
///
/// Resolves via the indexed `(tenant_id, machine_id)` lookup and THEN verifies
/// `node_ref`: an agent and a tunnel-client on the same box share a
/// `machine_id`, and the unique index means only ONE of them can own the
/// overlay node — so deleting the agent must not release a node the
/// still-enrolled tunnel-client owns.
pub async fn release_overlay_node_for(
    state: &NetworkState,
    tenant_id: ObjectId,
    machine_id: &str,
    expect: &NodeRef,
    reason: &str,
) -> Option<ReleasedNode> {
    let node = state
        .overlay_nodes
        .find_live_by_tenant_and_machine(tenant_id, machine_id)
        .await
        .ok()
        .flatten()?;
    if &node.node_ref != expect {
        debug!(%tenant_id, machine_id,
            "overlay release: the node on this machine belongs to another role; skipping");
        return None;
    }
    release_overlay_node(state, &node, reason).await
}

/// Fan a delta to every active peer of `self_node` in its network.
/// Fan an upsert of `node` to its peers, **shaped per recipient** by the
/// tenant's overlay ACL.
///
/// Replaces the old build-once-clone-N-times fan-out: the entry a recipient
/// receives now depends on what that recipient is allowed to see. A recipient
/// that may not see `node` is sent an explicit `removes` rather than simply
/// being skipped — omitting a peer from a delta (or shipping it with
/// `reachable: false`) does NOT tear down an already-installed peer; only the
/// removes branch drops the WG peer, its route and its carrier.
async fn fan_upsert_shaped(
    state: &NetworkState,
    node: &OverlayNode,
    epoch: u64,
    reachable: bool,
) -> bool {
    fan_upsert_shaped_mode(state, node, epoch, reachable, false).await
}

struct FanBatchContext {
    auth_revision: u64,
    peer_sources: HashMap<ObjectId, OverlaySource>,
    batch_zones: HashMap<ObjectId, Option<meshharbor_core::business_authority::BusinessZone>>,
    reach: HashMap<ObjectId, bool>,
    containment: TenantContainment,
}

impl FanBatchContext {
    fn matches_revision(&self, auth_revision: u64) -> bool {
        self.auth_revision == auth_revision
    }
}

async fn build_fan_batch_context(
    state: &NetworkState,
    iso: business_isolation::Mode,
    tenant_id: ObjectId,
    auth_revision: u64,
    nodes: &[OverlayNode],
) -> Result<FanBatchContext, DaoError> {
    let peer_sources = try_resolve_peer_sources_batch(state, tenant_id, nodes).await?;
    let batch_zones = business_isolation::try_zones_of_batch(state, iso, tenant_id, nodes).await?;
    let reach = reachability(state, nodes).await;
    let containment = load_tenant_containment(state, tenant_id)
        .await
        .map_err(|e| DaoError::Other(e.to_string()))?;
    Ok(FanBatchContext {
        auth_revision,
        peer_sources,
        batch_zones,
        reach,
        containment,
    })
}

async fn fan_upsert_shaped_mode(
    state: &NetworkState,
    node: &OverlayNode,
    epoch: u64,
    reachable: bool,
    strict: bool,
) -> bool {
    fan_upsert_shaped_with_context(state, node, epoch, reachable, strict, None).await
}

async fn fan_upsert_shaped_with_context(
    state: &NetworkState,
    node: &OverlayNode,
    epoch: u64,
    reachable: bool,
    strict: bool,
    preloaded: Option<&FanBatchContext>,
) -> bool {
    let auth_revision = match state
        .overlay_networks
        .current_auth_revision(node.tenant_id)
        .await
    {
        Ok(revision) => revision,
        Err(_) if strict => return false,
        Err(_) if preloaded.is_some() => return false,
        Err(_) => 1,
    };
    // Never reuse a preloaded roles/zones snapshot under a newer authority
    // revision (prevents a paused earlier refresh pass from stamping revoked
    // grants with a newer revision and higher epoch).
    if let Some(ctx) = preloaded
        && !ctx.matches_revision(auth_revision)
    {
        return false;
    }
    let peers = match state
        .overlay_nodes
        .list_active_in_network(node.tenant_id, node.network_id)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            warn!(%e, "overlay: peer list for delta fan-out failed");
            return false;
        }
    };
    if node.id.is_none() || !peers.iter().any(|p| p.id == node.id) {
        debug!(node = ?node.id, "overlay: skipping delta fan-out for tombstoned node");
        return true;
    }
    // The caller may hold a pre-change row. Never stamp that stale profile
    // with a revision read after the change; use this batch's current row.
    let node = peers
        .iter()
        .find(|p| p.id == node.id)
        .expect("live node checked above");
    let mut deliveries = Vec::new();
    let acl = if strict {
        match try_load_acl(state, node.tenant_id, PolicyLoad::WhenGating).await {
            Ok(acl) => acl,
            Err(_) => return false,
        }
    } else {
        load_acl(state, node.tenant_id).await
    };
    let iso = business_isolation::mode(state);
    let lines = business_isolation::lines(state, iso, node.tenant_id).await;
    if lines.restricted_read_failed
        || (lines.roles_read_failed && iso == business_isolation::Mode::Enforce)
    {
        warn!(
            tenant_id = %node.tenant_id,
            node = %node.name,
            restricted_read_failed = lines.restricted_read_failed,
            roles_read_failed = lines.roles_read_failed,
            "overlay: policy read failed during delta fan-out; preserving existing peer netmaps"
        );
        return false;
    }
    // Request-scoped batch reads for all nodes in this fan (zero global cache):
    // reuse outer tenant-refresh maps when provided (avoiding N^2 membership
    // reads across multi-owner tenants), fetching only any newly joined peers
    // not present in the preloaded snapshot.
    let owned_sources;
    let owned_zones;
    let missing_peers: Vec<OverlayNode> = match preloaded {
        Some(ctx) => peers
            .iter()
            .filter(|p| p.id.is_some_and(|id| !ctx.peer_sources.contains_key(&id)))
            .cloned()
            .collect(),
        None => Vec::new(),
    };
    let (peer_sources, extra_sources, batch_zones, extra_zones) = match preloaded {
        Some(ctx) => {
            let extra_s = if missing_peers.is_empty() {
                HashMap::new()
            } else {
                match try_resolve_peer_sources_batch(state, node.tenant_id, &missing_peers).await {
                    Ok(map) => map,
                    Err(e) => {
                        warn!(tenant_id = %node.tenant_id, %e, "overlay: batched peer source/role lookup failed during delta fan-out; preserving existing peer netmaps");
                        return false;
                    }
                }
            };
            let extra_z = if missing_peers.is_empty() || iso == business_isolation::Mode::Off {
                HashMap::new()
            } else {
                business_isolation::zones_of_batch(state, iso, node.tenant_id, &missing_peers).await
            };
            (&ctx.peer_sources, extra_s, &ctx.batch_zones, extra_z)
        }
        None => {
            owned_sources = match try_resolve_peer_sources_batch(state, node.tenant_id, &peers).await {
                Ok(map) => map,
                Err(e) => {
                    warn!(tenant_id = %node.tenant_id, %e, "overlay: batched peer source/role lookup failed during delta fan-out; preserving existing peer netmaps");
                    return false;
                }
            };
            owned_zones =
                business_isolation::zones_of_batch(state, iso, node.tenant_id, &peers).await;
            (&owned_sources, HashMap::new(), &owned_zones, HashMap::new())
        }
    };
    let source_for = |id: ObjectId| -> OverlaySource {
        peer_sources
            .get(&id)
            .or_else(|| extra_sources.get(&id))
            .cloned()
            .unwrap_or(OverlaySource {
                node_id: id,
                owner_user_id: None,
                role_ids: Vec::new(),
            })
    };
    let zone_for = |id: ObjectId| -> Option<meshharbor_core::business_authority::BusinessZone> {
        if iso == business_isolation::Mode::Off {
            None
        } else {
            batch_zones
                .get(&id)
                .or_else(|| extra_zones.get(&id))
                .copied()
                .flatten()
        }
    };
    let node_id = node.id.unwrap_or_default();
    let node_zone = zone_for(node_id);
    let node_source_entry = source_for(node_id);
    // P4 — the fanned node is the SHAPED peer for every recipient, so its
    // identity is resolved once, not per recipient.
    let node_src = if peers.iter().any(|p| peer_identity_required(&acl, p, node)) {
        Some(node_source_entry.clone())
    } else {
        None
    };
    // D0 (overlay v3) — the REVERSE direction. This fan re-stamps the
    // `peer → changed-node` verdict for every recipient, but the changed
    // node itself would receive nothing — so after a one-sided change its
    // OWN `node → peer` verdicts stay a generation behind. Under
    // server-authoritative selection (U3) that skew is a silent wedge:
    // both-anchor reads "blocked", and both-DIALER means neither end
    // allocates, no link forms, no handshake deadline fires, so no
    // conviction and no re-probe ever detect it. Push the changed node one
    // delta re-stamping its outgoing edges whenever it is present and
    // U2-capable (verdicts are the only per-edge data its change moves;
    // pre-U2 nodes ignore stamps, so the delta would be pure noise there).
    let owned_containment;
    let containment = match preloaded {
        Some(ctx) => &ctx.containment,
        None => match load_tenant_containment(state, node.tenant_id).await {
            Ok(map) => {
                owned_containment = map;
                &owned_containment
            }
            Err(e) => {
                warn!(tenant_id = %node.tenant_id, %e, "overlay: containment lookup failed during delta fan-out; preserving existing peer netmaps");
                return false;
            }
        },
    };
    let node_fact = containment_fact_for(node, containment);
    let reverse = reachable
        && (node.supports_server_relay_strategy
            || iso == business_isolation::Mode::Enforce
            || lines.has_network_zones()
            || node_fact.contained
            || node_fact.exposure_epoch > 0);
    let (node_recip_src, peer_reach) = if reverse {
        let reach_map = match preloaded {
            Some(ctx) if missing_peers.is_empty() => ctx.reach.clone(),
            _ => reachability(state, &peers).await,
        };
        (Some(node_source_entry), reach_map)
    } else {
        (None, HashMap::new())
    };
    let epoch = epoch.max(next_epoch());
    let mut reverse_rows: Vec<NetmapPeer> = Vec::new();
    let mut reverse_removes: Vec<ObjectId> = Vec::new();
    for peer in peers.iter().filter(|p| p.id != node.id) {
        let peer_id = peer.id.unwrap_or_default();
        let peer_fact = containment_fact_for(peer, containment);
        let src = source_for(peer_id);
        // U2 — the edge is `recipient=peer → this fanned node`; both full
        // rows are in hand, so stamp the server verdict onto the shaped peer.
        let verdict = server_relay_verdict(state, peer, node);
        let peer_zone = zone_for(peer_id);
        let zones = lines.zones_for(
            iso,
            peer,
            peer_zone,
            node,
            node_zone,
            business_isolation::rides_lines(state, peer),
        );
        let (upserts, removes) = match shape_peer_with_containment(
            &acl,
            peer,
            &src,
            node,
            node_src.as_ref(),
            reachable,
            zones,
            peer_fact,
            node_fact,
        ) {
            Some(mut u) => {
                stamp_row_with_containment(
                    state,
                    &mut u,
                    peer,
                    node,
                    verdict,
                    containment,
                );
                (vec![u], vec![])
            }
            None => (vec![], vec![node.id.unwrap_or_default()]),
        };
        deliveries.push((
            peer.clone(),
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts,
                removes,
            },
        ));
        // D0 — the mirror row for the changed node: recipient=node,
        // shaped=peer, verdict for the `node → peer` edge. Same shaping
        // rules as any row toward `node` (ACL from its source; the peer's
        // real presence, not the changed node's).
        if let Some(rsrc) = node_recip_src.as_ref() {
            let rev_verdict = server_relay_verdict(state, node, peer);
            let peer_src_arg = if peer_identity_required(&acl, node, peer) {
                Some(&src)
            } else {
                None
            };
            let back = lines.zones_for(
                iso,
                node,
                node_zone,
                peer,
                peer_zone,
                business_isolation::rides_lines(state, node),
            );
            if let Some(mut r) = shape_peer_with_containment(
                &acl,
                node,
                rsrc,
                peer,
                peer_src_arg,
                is_reachable(&peer_reach, peer),
                back,
                node_fact,
                peer_fact,
            ) {
                stamp_row_with_containment(
                    state,
                    &mut r,
                    node,
                    peer,
                    rev_verdict,
                    containment,
                );
                reverse_rows.push(r);
            } else if (iso == business_isolation::Mode::Enforce || node_fact.contained)
                && let Some(pid) = peer.id
            {
                reverse_removes.push(pid);
            }
        }
    }
    if !reverse_rows.is_empty() || !reverse_removes.is_empty() {
        debug!(
            node = %node.name,
            rows = reverse_rows.len(),
            removes = reverse_removes.len(),
            epoch,
            "overlay: reverse verdict delta — re-stamping the changed node's outgoing edges (D0)"
        );
        deliveries.push((
            node.clone(),
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts: reverse_rows,
                removes: reverse_removes,
            },
        ));
    }
    // A changed authority discards the prepared batch; an older batch must
    // not be relabeled with a newer revision. The next authority pass retries.
    if state
        .overlay_networks
        .current_auth_revision(node.tenant_id)
        .await
        .ok()
        != Some(auth_revision)
    {
        return false;
    }
    for (recipient, msg) in deliveries {
        if !send_to_node_checked(state, &recipient, msg, strict).await {
            return false;
        }
    }
    true
}

/// D2 — re-stamp ONE pair's verdicts on both ends, now.
///
/// Used by the P7 escalation so the forced-DERP decision rides the verdict
/// channel at the moment it is made (D1 consumers act on stamps; the live
/// `OverlayForceDerp` push covers pre-D1 nodes and carries the TTL). Each
/// end receives the OTHER's row, ACL-shaped from its own source, with the
/// verdict for its outgoing edge — the same two halves
/// [`fan_upsert_shaped`] maintains on ordinary changes.
async fn fan_pair_verdicts(state: &NetworkState, a: &OverlayNode, b: &OverlayNode) {
    fan_pair_rows(state, a, b, None).await;
}

/// Push the pair's prefer-relay verdict (`path_quality`) to both ends, now:
/// each end receives the other's row with the verdict's remaining lifetime,
/// or with `prefer_relay_ms: Some(0)` when `withdraw` takes it back. `a` is
/// the member whose report decided it, on a live socket by construction.
///
/// Unlike the relay-tier stamp this does not need
/// `supports_server_relay_strategy`: a member that reports path quality
/// reads the field, and one that does not ignores it.
pub(crate) async fn fan_pair_prefer_relay(
    state: &NetworkState,
    a: &OverlayNode,
    b: &OverlayNode,
    withdraw: bool,
) {
    fan_pair_rows(state, a, b, Some(withdraw)).await;
}

/// The two halves of a pair fan: `prefer` = `None` for a relay-tier re-stamp
/// (D2), `Some(withdraw)` for a prefer-relay verdict.
async fn fan_pair_rows(
    state: &NetworkState,
    a: &OverlayNode,
    b: &OverlayNode,
    prefer: Option<bool>,
) {
    let acl = load_acl(state, a.tenant_id).await;
    let auth_revision = state
        .overlay_networks
        .current_auth_revision(a.tenant_id)
        .await
        .unwrap_or(1);
    let a_src = overlay_source_of(state, a).await;
    let b_src = overlay_source_of(state, b).await;
    let reach = reachability(state, std::slice::from_ref(b)).await;
    let epoch = next_epoch();
    // Toward `a`: b's row, stamped with the a→b verdict. The requester `a`
    // is on a live WS by construction; `b`'s presence comes from the
    // snapshot so a dead peer's row does not read dialable.
    let b_reach = is_reachable(&reach, b);
    let iso = business_isolation::mode(state);
    let lines = business_isolation::lines(state, iso, a.tenant_id).await;
    let (a_zone, b_zone) = (
        business_isolation::zone_of_with_lines(state, iso, &lines, a).await,
        business_isolation::zone_of_with_lines(state, iso, &lines, b).await,
    );
    if lines.restricted_read_failed
        || (lines.roles_read_failed && iso == business_isolation::Mode::Enforce)
    {
        warn!(
            tenant_id = %a.tenant_id,
            a = %a.name,
            b = %b.name,
            restricted_read_failed = lines.restricted_read_failed,
            roles_read_failed = lines.roles_read_failed,
            "overlay: policy read failed during pair verdict fan-out; skipping"
        );
        return;
    }
    let Ok(containment) = load_tenant_containment(state, a.tenant_id).await else {
        warn!(
            tenant_id = %a.tenant_id,
            a = %a.name,
            b = %b.name,
            "overlay: containment read failed during pair verdict fan-out; skipping"
        );
        return;
    };
    let a_fact = containment_fact_for(a, &containment);
    let b_fact = containment_fact_for(b, &containment);
    if (prefer.is_some() || a.supports_server_relay_strategy)
        && let Some(mut row) = shape_peer_with_containment(
            &acl,
            a,
            &a_src,
            b,
            if peer_identity_required(&acl, a, b) {
                Some(&b_src)
            } else {
                None
            },
            b_reach,
            lines.zones_for(
                iso,
                a,
                a_zone,
                b,
                b_zone,
                business_isolation::rides_lines(state, a),
            ),
            a_fact,
            b_fact,
        )
    {
        stamp_row_with_containment(
            state,
            &mut row,
            a,
            b,
            server_relay_verdict(state, a, b),
            &containment,
        );
        withdraw_prefer_relay(&mut row, prefer);
        send_to_node(
            state,
            a,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts: vec![row],
                removes: vec![],
            },
        )
        .await;
    }
    if (prefer.is_some() || b.supports_server_relay_strategy)
        && let Some(mut row) = shape_peer_with_containment(
            &acl,
            b,
            &b_src,
            a,
            if peer_identity_required(&acl, b, a) {
                Some(&a_src)
            } else {
                None
            },
            true,
            lines.zones_for(
                iso,
                b,
                b_zone,
                a,
                a_zone,
                business_isolation::rides_lines(state, b),
            ),
            b_fact,
            a_fact,
        )
    {
        stamp_row_with_containment(
            state,
            &mut row,
            b,
            a,
            server_relay_verdict(state, b, a),
            &containment,
        );
        withdraw_prefer_relay(&mut row, prefer);
        send_to_node(
            state,
            b,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts: vec![row],
                removes: vec![],
            },
        )
        .await;
    }
    debug!(
        a = %a.name, b = %b.name, epoch, ?prefer,
        "overlay: pair verdicts re-stamped (D2, or a prefer-relay verdict)"
    );
}

/// Fan a delta to an EXPLICIT peer list, skipping `exclude`.
///
/// Split out of [`fan_delta_to_peers`] for the release path, which must read
/// its peers BEFORE the node is tombstoned — afterwards the released node is
/// gone from `list_active_in_network`. Pinning the list makes that ordering
/// visible in the code instead of implied, and saves a round-trip.
async fn fan_delta_to(
    state: &NetworkState,
    peers: &[OverlayNode],
    exclude: Option<ObjectId>,
    epoch: u64,
    auth_revision: u64,
    upserts: Vec<NetmapPeer>,
    removes: Vec<ObjectId>,
) {
    for peer in peers.iter().filter(|n| n.id != exclude) {
        send_to_node(
            state,
            peer,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts: upserts.clone(),
                removes: removes.clone(),
            },
        )
        .await;
    }
}

const TUNNEL_CLIENT_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);
const TUNNEL_CLIENT_DISPATCH_QUEUE_CAP: usize = 64;

static NEXT_TUNNEL_CLIENT_DISPATCHER_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

struct TunnelClientDispatchEntry {
    dispatcher_id: u64,
    target_tx: tokio::sync::mpsc::WeakSender<ServerMsg>,
    queue_tx: tokio::sync::mpsc::Sender<ServerMsg>,
}

static TUNNEL_CLIENT_DISPATCHERS: std::sync::LazyLock<
    dashmap::DashMap<ObjectId, TunnelClientDispatchEntry>,
> = std::sync::LazyLock::new(dashmap::DashMap::new);

fn disconnect_stalled_tunnel_client_in_map(
    cancels: &crate::TunnelClientCancels,
    tunnel_client_id: ObjectId,
    stalled_tx: &tokio::sync::mpsc::Sender<ServerMsg>,
) {
    if let Some(entry) = cancels.get(&tunnel_client_id) {
        let (weak_tx, flag, notify) = entry.value();
        if weak_tx
            .upgrade()
            .is_some_and(|cur| cur.same_channel(stalled_tx))
        {
            flag.store(true, std::sync::atomic::Ordering::Release);
            notify.notify_one();
        }
    }
}

/// Deliver a `ServerMsg` to one overlay node, resolving its `node_ref`:
pub(crate) fn disconnect_stalled_tunnel_client(
    state: &NetworkState,
    tunnel_client_id: ObjectId,
    stalled_tx: &tokio::sync::mpsc::Sender<ServerMsg>,
) {
    disconnect_stalled_tunnel_client_in_map(
        &state.tunnel_client_cancels,
        tunnel_client_id,
        stalled_tx,
    );
}

/// Non-blocking, per-recipient FIFO-ordered dispatch to a tunnel client's WS
/// outbound channel.
///
/// - Fast path (no backlog): calls `tx.try_send(msg)` directly in O(1) ns.
/// - Backpressured path: enqueues onto a bounded per-recipient overflow channel
///   (`TUNNEL_CLIENT_DISPATCH_QUEUE_CAP`) drained sequentially by a single
///   background task with `TUNNEL_CLIENT_SEND_TIMEOUT`, preserving strict FIFO
///   message order without ever blocking `tenant_overlay_join_lock`!
/// - Overflow saturation or drainer timeout disconnects the stalled WS via
///   `cancels` so the client reconnects and resyncs via full `OverlayNetmap`.
fn dispatch_to_tunnel_client_nonblocking_with_cancels(
    cancels: &crate::TunnelClientCancels,
    tunnel_client_id: ObjectId,
    tx: tokio::sync::mpsc::Sender<ServerMsg>,
    mut msg: ServerMsg,
) -> bool {
    loop {
        let entry = TUNNEL_CLIENT_DISPATCHERS.entry(tunnel_client_id);
        match entry {
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                let same_socket = occ
                    .get()
                    .target_tx
                    .upgrade()
                    .is_some_and(|cur| cur.same_channel(&tx));
                if same_socket {
                    match occ.get().queue_tx.try_send(msg) {
                        Ok(()) => return true,
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            occ.remove();
                            warn!(
                                %tunnel_client_id,
                                "overlay: client node overflow queue saturated; disconnecting WS to force full resync"
                            );
                            disconnect_stalled_tunnel_client_in_map(
                                cancels,
                                tunnel_client_id,
                                &tx,
                            );
                            return false;
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(returned)) => {
                            occ.remove();
                            msg = returned;
                            continue;
                        }
                    }
                } else {
                    occ.remove();
                    continue;
                }
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => match tx.try_send(msg) {
                Ok(()) => return true,
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    debug!(%tunnel_client_id, "overlay: client node channel closed; skipped");
                    return false;
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                    let (queue_tx, mut queue_rx) =
                        tokio::sync::mpsc::channel(TUNNEL_CLIENT_DISPATCH_QUEUE_CAP);
                    let _ = queue_tx.try_send(returned);
                    let my_id = NEXT_TUNNEL_CLIENT_DISPATCHER_ID
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    // Move the ONLY strong `queue_tx` into `TUNNEL_CLIENT_DISPATCHERS`
                    // (do NOT clone it into the worker task!), so replacing or evicting
                    // the entry immediately closes `queue_rx` and prevents task leaks.
                    vac.insert(TunnelClientDispatchEntry {
                        dispatcher_id: my_id,
                        target_tx: tx.downgrade(),
                        queue_tx,
                    });
                    let cancels = cancels.clone();
                    let target_tx = tx.clone();
                    tokio::spawn(async move {
                        loop {
                            let next_msg = match queue_rx.try_recv() {
                                Ok(m) => Some(m),
                                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                                    // Atomically verify ownership and remove our entry ONLY
                                    // if our `dispatcher_id` is still registered and the queue
                                    // is still empty under the shard write lock. If our entry
                                    // disappeared or was replaced by another socket, exit!
                                    let mut still_registered = false;
                                    let removed = TUNNEL_CLIENT_DISPATCHERS
                                        .remove_if(&tunnel_client_id, |_, e| {
                                            if e.dispatcher_id != my_id {
                                                return false;
                                            }
                                            still_registered = true;
                                            queue_rx.is_empty()
                                        })
                                        .is_some();
                                    if removed || !still_registered {
                                        break;
                                    }
                                    queue_rx.recv().await
                                }
                                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => None,
                            };
                            let Some(m) = next_msg else {
                                TUNNEL_CLIENT_DISPATCHERS.remove_if(&tunnel_client_id, |_, e| {
                                    e.dispatcher_id == my_id
                                });
                                break;
                            };
                            match tokio::time::timeout(
                                TUNNEL_CLIENT_SEND_TIMEOUT,
                                target_tx.send(m),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    debug!(%tunnel_client_id, %e, "overlay: client node channel closed while draining");
                                    TUNNEL_CLIENT_DISPATCHERS.remove_if(
                                        &tunnel_client_id,
                                        |_, e| e.dispatcher_id == my_id,
                                    );
                                    break;
                                }
                                Err(_) => {
                                    warn!(%tunnel_client_id, "overlay: client node channel backpressured; disconnecting WS to force full resync");
                                    TUNNEL_CLIENT_DISPATCHERS.remove_if(
                                        &tunnel_client_id,
                                        |_, e| e.dispatcher_id == my_id,
                                    );
                                    disconnect_stalled_tunnel_client_in_map(
                                        &cancels,
                                        tunnel_client_id,
                                        &target_tx,
                                    );
                                    break;
                                }
                            }
                        }
                    });
                    return true;
                }
            },
        }
    }
}

async fn send_to_tunnel_client_bounded(
    state: &NetworkState,
    tunnel_client_id: ObjectId,
    msg: ServerMsg,
) -> bool {
    // Clone the Sender out of the DashMap Ref before dispatching so no shard
    // guard is held across any dispatcher lock or `.await`. Non-blocking
    // ordered dispatch ensures stalled tunnel clients never consume the
    // tenant join lock budget.
    let tx = state
        .overlay_nodes_by_id
        .get(&tunnel_client_id)
        .map(|e| e.value().clone());
    match tx {
        Some(tx) => dispatch_to_tunnel_client_nonblocking_with_cancels(
            &state.tunnel_client_cancels,
            tunnel_client_id,
            tx,
            msg,
        ),
        None => {
            debug!(%tunnel_client_id, "overlay: client node not connected; skipped");
            true
        }
    }
}

/// agent nodes go through the Hub, tunnel-client nodes through the
/// connection-lifetime registry. Best-effort — an offline node is
/// simply skipped (it re-syncs on its next join).
async fn send_to_node_checked(
    state: &NetworkState,
    node: &OverlayNode,
    msg: ServerMsg,
    strict: bool,
) -> bool {
    if !strict {
        send_to_node(state, node, msg).await;
        return true;
    }
    match node.node_ref {
        NodeRef::Agent { agent_id } => {
            !state.fleet.rc_hub.is_agent_online(agent_id)
                || state.fleet.rc_hub.send_to_agent(agent_id, msg).is_ok()
        }
        NodeRef::TunnelClient { tunnel_client_id } => {
            send_to_tunnel_client_bounded(state, tunnel_client_id, msg).await
        }
    }
}

pub async fn send_to_node(state: &NetworkState, node: &OverlayNode, msg: ServerMsg) {
    match &node.node_ref {
        NodeRef::Agent { agent_id } => {
            if let Err(e) = state.fleet.rc_hub.send_to_agent(*agent_id, msg) {
                debug!(agent_id = %agent_id, %e, "overlay: agent node unreachable; skipped");
            }
        }
        NodeRef::TunnelClient { tunnel_client_id } => {
            let _ = send_to_tunnel_client_bounded(state, *tunnel_client_id, msg).await;
        }
    }
}

/// [`send_to_node`] by [`NodeRef`] alone — for callers that hold a session
/// record rather than a row (FR-19's mint re-push and revoke).
pub async fn send_to_node_ref(state: &NetworkState, node_ref: &NodeRef, msg: ServerMsg) {
    match node_ref {
        NodeRef::Agent { agent_id } => {
            if let Err(e) = state.fleet.rc_hub.send_to_agent(*agent_id, msg) {
                debug!(agent_id = %agent_id, %e, "overlay: agent node unreachable; skipped");
            }
        }
        NodeRef::TunnelClient { tunnel_client_id } => {
            let _ = send_to_tunnel_client_bounded(state, *tunnel_client_id, msg).await;
        }
    }
}

/// Resolve the underlying `(tenant_id, machine_id)` for a node identity.
/// Returns `(tenant_id, machine_id, display_name)` for the identity — the
/// display name is the underlying agent/tunnel-client `name` (Phase 0, for the
/// overlay node name / MagicDNS).
async fn resolve_tenant_and_machine(
    state: &NetworkState,
    ident: NodeIdentity,
) -> Option<(ObjectId, String, String)> {
    match ident {
        NodeIdentity::Agent(id) => state.fleet.agents.find_identity_by_id(id).await.ok(),
        NodeIdentity::TunnelClient(id) => state
            .tunnel_clients
            .find_by_id(id)
            .await
            .ok()
            .map(|c| (c.tenant_id, c.machine_id, c.name)),
    }
}

/// Instance-owned per-key cached `(tenant_id, machine_id)` for hot post-join
/// frame paths (`current_node`), invalidated on join/leave and disabled outside
/// production.
async fn resolve_tenant_and_machine_cached(
    state: &NetworkState,
    ident: NodeIdentity,
) -> Option<(ObjectId, String)> {
    if state.overlay_caches.node_identity.ttl().is_zero() {
        let (tenant_id, machine_id, _name) = resolve_tenant_and_machine(state, ident).await?;
        return Some((tenant_id, machine_id));
    }
    state
        .overlay_caches
        .node_identity
        .get_or_load(&ident, || async {
            let (tenant_id, machine_id, _name) = resolve_tenant_and_machine(state, ident)
                .await
                .ok_or(())?;
            Ok::<(ObjectId, String), ()>((tenant_id, machine_id))
        })
        .await
        .ok()
}

fn write_through_current_node(state: &NetworkState, node: &OverlayNode) {
    state
        .core
        .control_cache
        .overlay_nodes_by_net
        .invalidate(&node.network_id);
    if !state.overlay_caches.current_node.ttl().is_zero() {
        state
            .overlay_caches
            .current_node
            .put_direct((node.tenant_id, node.machine_id.clone()), node.clone());
    }
    if !state.overlay_caches.node_by_id.ttl().is_zero()
        && let Some(id) = node.id
    {
        state.overlay_caches.node_by_id.put_direct(id, node.clone());
    }
}

pub fn invalidate_current_node(state: &NetworkState, tenant_id: ObjectId, machine_id: &str) {
    let key = (tenant_id, machine_id.to_owned());
    let evicted = state.overlay_caches.current_node.get_cached(&key);
    let evicted_id = evicted.as_ref().and_then(|n| n.id);
    if let Some(ref n) = evicted {
        state
            .core
            .control_cache
            .overlay_nodes_by_net
            .invalidate(&n.network_id);
    } else if let Some(net) = state
        .core
        .control_cache
        .overlay_network
        .get_cached(&tenant_id)
        && let Some(nid) = net.id
    {
        state
            .core
            .control_cache
            .overlay_nodes_by_net
            .invalidate(&nid);
    } else {
        state
            .core
            .control_cache
            .overlay_nodes_by_net
            .invalidate_all();
    }
    state.overlay_caches.current_node.invalidate(&key);
    if let Some(id) = evicted_id {
        state.overlay_caches.node_by_id.invalidate(&id);
    } else {
        state
            .overlay_caches
            .node_by_id
            .invalidate_if_value(|n| n.tenant_id == tenant_id && n.machine_id == machine_id);
    }
}

pub fn invalidate_current_node_by_id(state: &NetworkState, node_id: ObjectId) {
    let evicted = state.overlay_caches.node_by_id.get_cached(&node_id);
    if let Some(ref n) = evicted {
        state
            .core
            .control_cache
            .overlay_nodes_by_net
            .invalidate(&n.network_id);
    } else {
        state
            .core
            .control_cache
            .overlay_nodes_by_net
            .invalidate_all();
    }
    state.overlay_caches.node_by_id.invalidate(&node_id);
    if let Some(n) = evicted {
        state
            .overlay_caches
            .current_node
            .invalidate(&(n.tenant_id, n.machine_id));
    } else {
        state
            .overlay_caches
            .current_node
            .invalidate_if_value(|n| n.id == Some(node_id));
    }
}

pub fn invalidate_current_node_for_agent(state: &NetworkState, agent_id: ObjectId) {
    state
        .core
        .control_cache
        .overlay_nodes_by_net
        .invalidate_all();
    state
        .overlay_caches
        .current_node
        .invalidate_if_value(|n| matches!(n.node_ref, NodeRef::Agent { agent_id: id } if id == agent_id));
    state
        .overlay_caches
        .node_by_id
        .invalidate_if_value(|n| matches!(n.node_ref, NodeRef::Agent { agent_id: id } if id == agent_id));
}

pub fn invalidate_agent_freshness(state: &NetworkState, agent_id: ObjectId) {
    state.overlay_caches.agent_fresh.invalidate(&agent_id);
}

pub fn invalidate_tenant_overlay_caches(state: &NetworkState, tenant_id: ObjectId) {
    state
        .core
        .control_cache
        .invalidate_tenant_overlay(tenant_id, None);
    state
        .overlay_caches
        .acl
        .invalidate_where(|(t, _)| *t == tenant_id);
    state
        .overlay_caches
        .overlay_source
        .invalidate_where(|(t, _, _)| *t == tenant_id);
    state
        .overlay_caches
        .current_node
        .invalidate_where(|(t, _)| *t == tenant_id);
    state
        .overlay_caches
        .node_by_id
        .invalidate_if_value(|n| n.tenant_id == tenant_id);
    state.overlay_caches.zone_snapshot.invalidate(&tenant_id);
}

/// Request-scoped batched resolution of [`OverlaySource`] for a slice of
/// overlay nodes in a single tenant. Propagates ALL backing-store/membership
/// errors (`DaoError`) so callers such as `derp_acl::rebuild`, join shaping,
/// and authority refan never silently degrade transient DB errors into empty
/// owner/role sets.
pub(crate) async fn try_resolve_peer_sources_batch(
    state: &NetworkState,
    tenant_id: ObjectId,
    nodes: &[OverlayNode],
) -> Result<HashMap<ObjectId, OverlaySource>, DaoError> {
    let mut agent_ids: Vec<ObjectId> = Vec::new();
    let mut seen_agents: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();
    let mut client_ids: Vec<ObjectId> = Vec::new();
    let mut seen_clients: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();

    for n in nodes {
        match &n.node_ref {
            NodeRef::Agent { agent_id } => {
                if seen_agents.insert(*agent_id) {
                    agent_ids.push(*agent_id);
                }
            }
            NodeRef::TunnelClient { tunnel_client_id } => {
                if seen_clients.insert(*tunnel_client_id) {
                    client_ids.push(*tunnel_client_id);
                }
            }
        }
    }

    let mut agent_owners: HashMap<ObjectId, ObjectId> = HashMap::with_capacity(agent_ids.len());
    let mut missing_agents: Vec<ObjectId> = Vec::new();
    for aid in agent_ids {
        if let Some(Some(adm)) = state.core.control_cache.agent_admission.get_cached(&aid)
            && adm.deleted_at.is_none()
        {
            agent_owners.insert(aid, adm.owner_user_id);
        } else {
            missing_agents.push(aid);
        }
    }
    if !missing_agents.is_empty() {
        agent_owners.extend(
            state
                .fleet
                .agents
                .find_owner_user_ids(&missing_agents)
                .await?,
        );
    }
    let client_owners = if client_ids.is_empty() {
        HashMap::new()
    } else {
        state.tunnel_clients.find_owner_user_ids(&client_ids).await?
    };

    let mut distinct_owners: Vec<ObjectId> = Vec::new();
    let mut seen_owners: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();
    for uid in agent_owners.values().chain(client_owners.values()) {
        if seen_owners.insert(*uid) {
            distinct_owners.push(*uid);
        }
    }

    let mut owner_roles: HashMap<ObjectId, Vec<ObjectId>> =
        HashMap::with_capacity(distinct_owners.len());
    let mut missing_owners: Vec<ObjectId> = Vec::new();
    for uid in distinct_owners {
        if let Some(member_opt) = state
            .core
            .control_cache
            .tenant_members
            .get_cached(&(tenant_id, uid))
        {
            owner_roles.insert(uid, member_opt.map(|m| m.role_ids).unwrap_or_default());
        } else {
            missing_owners.push(uid);
        }
    }
    if !missing_owners.is_empty() {
        let rows = sqlx::query(
            "SELECT user_id, role_ids FROM tenant_members \
             WHERE tenant_id = $1 AND user_id = ANY($2::text[])",
        )
        .bind(tenant_id)
        .bind(&missing_owners)
        .fetch_all(state.core.db.pool())
        .await
        .map_err(|e| DaoError::Other(format!("tenant_members batch lookup: {e}")))?;
        for row in rows {
            let user_id: ObjectId = row
                .try_get("user_id")
                .map_err(|e| DaoError::Other(e.to_string()))?;
            let role_strs: Vec<String> = row
                .try_get("role_ids")
                .map_err(|e| DaoError::Other(e.to_string()))?;
            let role_ids: Vec<ObjectId> = role_strs
                .into_iter()
                .filter_map(|s| ObjectId::parse_str(&s).ok())
                .collect();
            owner_roles.insert(user_id, role_ids);
        }
    }

    let mut out = HashMap::with_capacity(nodes.len());
    for n in nodes {
        let Some(node_id) = n.id else { continue };
        let owner_user_id = match &n.node_ref {
            NodeRef::Agent { agent_id } => agent_owners.get(agent_id).copied(),
            NodeRef::TunnelClient { tunnel_client_id } => {
                client_owners.get(tunnel_client_id).copied()
            }
        };
        let role_ids = owner_user_id
            .and_then(|uid| owner_roles.get(&uid).cloned())
            .unwrap_or_default();
        out.insert(
            node_id,
            OverlaySource {
                node_id,
                owner_user_id,
                role_ids,
            },
        );
    }
    Ok(out)
}

/// Compatibility wrapper around [`try_resolve_peer_sources_batch`] for callers
/// that cannot propagate `DaoError`. Security-critical callers (`derp_acl`,
/// `handle_overlay_join`, tenant refan) MUST call [`try_resolve_peer_sources_batch`].
pub(crate) async fn resolve_peer_sources_batch(
    state: &NetworkState,
    tenant_id: ObjectId,
    nodes: &[OverlayNode],
) -> HashMap<ObjectId, OverlaySource> {
    match try_resolve_peer_sources_batch(state, tenant_id, nodes).await {
        Ok(map) => map,
        Err(e) => {
            warn!(
                %tenant_id,
                %e,
                "overlay acl: batched peer source/role lookup failed; falling back to empty source map"
            );
            HashMap::new()
        }
    }
}

/// Lightweight probe `OverlayNode` used ONLY to await `business_isolation::joiner_zone`
/// BEFORE acquiring `tenant_overlay_join_lock` in `handle_overlay_join`.
fn join_zone_probe_node(
    tenant_id: ObjectId,
    node_ref: &NodeRef,
    machine_id: &str,
    endpoints: &[String],
) -> OverlayNode {
    let now = now_ms_truncated();
    OverlayNode {
        supports_invite_deadlines: false,
        personal_access_owner_id: None,
        temporary: None,
        id: None,
        tenant_id,
        node_ref: node_ref.clone(),
        network_id: ObjectId::new(),
        machine_id: machine_id.to_string(),
        name: String::new(),
        overlay_ip: String::new(),
        wg_public_key: String::new(),
        key_epoch: 0,
        retired_wg_keys: Vec::new(),
        key_issued_at: None,
        key_ttl_secs: None,
        key_expires_at: None,
        key_revoked_at: None,
        reauth_required: false,
        endpoints: endpoints.to_vec(),
        lan_endpoints: endpoints.to_vec(),
        srflx_endpoints: Vec::new(),
        srflx_nat: None,
        caps: None,
        caps_measured_at: None,
        udp_dialer_ok: None,
        relay_home: None,
        warm_relay_endpoint: None,
        supports_quic: false,
        supports_relay_single: false,
        supports_derp: false,
        supports_forced_derp: false,
        supports_server_relay_strategy: false,
        supports_derp_floor: false,
        supports_overlay_echo: false,
        supports_p2pctl: false,
        supports_org_relay: false,
        advertised_routes: Vec::new(),
        approved_routes: Vec::new(),
        is_exit_node: false,
        routes_zone: None,
        route_offer_withheld: None,
        status: AgentStatus::Online,
        last_seen_at: now,
        applied_auth_revision: 0,
        applied_netmap_epoch: 0,
        applied_auth_at: None,
        vpn_role: Default::default(),
        vpn_region: None,
        vpn_region_label: None,
        vpn_public_host: None,
        vpn_flow_port: None,
        vpn_endpoints: Vec::new(),
        vpn_node_secret_config: None,
        vpn_traffic_multiplier: 1.0,
        created_at: now,
        updated_at: now,
        deleted_at: None,
    }
}

/// Uncached fresh `OverlayNode` lookup for initial admission/registration
/// paths (e.g. `/derp` registration) that must immediately observe key
/// rotations without waiting on cached node entries.
pub async fn current_node_fresh(state: &NetworkState, ident: NodeIdentity) -> Option<OverlayNode> {
    let (tenant_id, machine_id) = resolve_tenant_and_machine_cached(state, ident).await?;
    let now = now_ms_truncated();
    let node = state
        .overlay_nodes
        .find_live_by_tenant_and_machine(tenant_id, &machine_id)
        .await
        .ok()
        .flatten()
        .filter(|n| n.is_key_authorized_at(now));
    match &node {
        Some(n) => write_through_current_node(state, n),
        None => invalidate_current_node(state, tenant_id, &machine_id),
    }
    node
}

/// Fetch the joined `OverlayNode` row for an identity (post-join ops).
///
/// Live-only, so every post-join handler (endpoints, srflx, leave,
/// relay_request) silently no-ops for a RELEASED node. Uses per-key
/// epoch-fenced `OverlayCaches::current_node` (60s in production, 0ms in tests)
/// while always enforcing `is_key_authorized_at(now)` on hits.
pub async fn current_node(state: &NetworkState, ident: NodeIdentity) -> Option<OverlayNode> {
    let (tenant_id, machine_id) = resolve_tenant_and_machine_cached(state, ident).await?;
    let now = now_ms_truncated();
    if state.overlay_caches.current_node.ttl().is_zero() {
        return state
            .overlay_nodes
            .find_live_by_tenant_and_machine(tenant_id, &machine_id)
            .await
            .ok()
            .flatten()
            .filter(|n| n.is_key_authorized_at(now));
    }
    let key = (tenant_id, machine_id.clone());
    let loaded = state
        .overlay_caches
        .current_node
        .get_or_load(&key, || async {
            state
                .overlay_nodes
                .find_live_by_tenant_and_machine(tenant_id, &machine_id)
                .await
                .ok()
                .flatten()
                .filter(|n| n.is_key_authorized_at(now))
                .ok_or(())
        })
        .await
        .ok()?;
    if loaded.deleted_at.is_none() && loaded.is_key_authorized_at(now) {
        if let Some(id) = loaded.id {
            state
                .overlay_caches
                .node_by_id
                .put_direct(id, loaded.clone());
        }
        Some(loaded)
    } else {
        invalidate_current_node(state, tenant_id, &machine_id);
        None
    }
}

/// B4 — Immediately evict a node whose current WireGuard key has been revoked
/// or expired: drop its admission cache entry, revoke active org-relay sessions,
/// evict its DERP registration/socket, rebuild the network's DERP allow table,
/// broadcast `removes: [node_id]` to all peers in its network (locally and
/// across pods), and clear the node's own peer list.
pub async fn enforce_node_key_revocation_or_expiry(state: &NetworkState, node: &OverlayNode) {
    let Some(node_id) = node.id else { return };
    invalidate_current_node(state, node.tenant_id, &node.machine_id);
    state
        .core
        .control_cache
        .invalidate_overlay_key(node.tenant_id, node_id, Some(node.network_id));
    state.admission_nodes.remove(&node_id);
    crate::org_relay::revoke_node(state, node_id, "key_revoked_or_expired").await;
    super::derp::evict_pubkey(state, node.network_id, &node.wg_public_key);
    super::derp_acl::rebuild(state, node.tenant_id, node.network_id).await;

    let peers = state
        .overlay_nodes
        .list_active_in_network(node.tenant_id, node.network_id)
        .await
        .unwrap_or_default();
    let epoch = next_epoch();
    let auth_revision = state
        .overlay_networks
        .bump_auth_revision(node.tenant_id)
        .await
        .unwrap_or(1);
    state
        .overlay_caches
        .record_tenant_auth_rev(node.tenant_id, auth_revision);
    let mut peer_ids_for_self = Vec::new();
    for peer in peers.iter().filter(|p| p.id != Some(node_id)) {
        if let Some(pid) = peer.id {
            peer_ids_for_self.push(pid);
        }
        send_to_node(
            state,
            peer,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts: Vec::new(),
                removes: vec![node_id],
            },
        )
        .await;
    }
    if !peer_ids_for_self.is_empty() {
        send_to_node(
            state,
            node,
            ServerMsg::OverlayNetmapDelta {
                epoch,
                auth_revision,
                upserts: Vec::new(),
                removes: peer_ids_for_self,
            },
        )
        .await;
    }
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
        state,
        "overlay_removes",
        serde_json::json!({
            "tenant_id": node.tenant_id.to_hex(),
            "network_id": node.network_id.to_hex(),
            "node_id": node_id.to_hex(),
            "epoch": epoch,
            "auth_revision": auth_revision,
        }),
    )
    .await;
    crate::service_registry::broadcast_service_map_for_tenant_local(state, node.tenant_id).await;
}

/// B4 — Ensure an agent node whose key expired or was revoked has an active
/// `KeyRotationRequest` and receives `ServerMsg::KeyRotate` (rate-bounded by
/// `should_redeliver` so repeated ticks do not spam duplicate rotation orders).
pub async fn order_auto_key_rotate_if_needed(
    state: &NetworkState,
    node: &OverlayNode,
    reason: &str,
) {
    let NodeRef::Agent { agent_id } = node.node_ref else {
        return;
    };
    let Ok(agent) = state
        .fleet
        .agents
        .find_live_in_tenant(node.tenant_id, agent_id)
        .await
    else {
        return;
    };
    let now = now_ms_truncated();
    if let Some(req) = &agent.key_rotation
        && !meshharbor_remote_control::models::order_is_satisfied(
            req,
            agent.overlay_identity.as_ref(),
        )
        && !meshharbor_remote_control::models::should_redeliver(
            req,
            agent.key_rotation_report.as_ref(),
            now,
        )
    {
        return;
    }
    let request_id = ObjectId::new().to_hex();
    let request = meshharbor_remote_control::models::KeyRotationRequest {
        request_id: request_id.clone(),
        requested_by: agent.owner_user_id,
        requested_at: now,
        delivered_at: None,
        public_key_before: Some(node.wg_public_key.clone()),
    };
    let _ = state
        .fleet
        .agents
        .record_key_rotation_request(node.tenant_id, agent_id, &request)
        .await;
    let supports_rotation = agent
        .capabilities
        .has_rpc(meshharbor_remote_control::models::RpcCap::KeyRotate);
    let delivered = supports_rotation
        && state
            .fleet
            .rc_hub
            .send_to_agent(
                agent_id,
                ServerMsg::KeyRotate {
                    request_id: request_id.clone(),
                },
            )
            .is_ok();
    if delivered {
        let _ = state
            .fleet
            .agents
            .mark_key_rotation_delivered(node.tenant_id, agent_id, &request_id)
            .await;
    }
    let _ = state
        .key_rotation_audit
        .record_with_reason(
            node.tenant_id,
            agent_id,
            agent.owner_user_id,
            &request_id,
            Some(if delivered { "pushed" } else { "queued" }),
            None,
            Some(reason),
        )
        .await;
}

/// B4 + WS-4 — Background reaper that sweeps active networks using ONE single
/// cross-network indexed PostgreSQL query every 5s (`0.20 QPS` total across ALL
/// networks!) against partial index `idx_overlay_nodes_key_expiry`. Only networks
/// with an imminent pre-expiry rotation or due expiration invoke per-network
/// rotation/eviction work.
pub fn spawn_key_expiry_reaper(state: NetworkState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let mut network_ids: std::collections::HashSet<ObjectId> = state
                .admission_nodes
                .iter()
                .map(|entry| entry.value().network_id)
                .collect();
            for entry in state.derp_registry.iter() {
                network_ids.insert(entry.key().0);
            }
            if network_ids.is_empty() {
                continue;
            }
            let now = now_ms_truncated();
            let horizon =
                now + chrono::Duration::seconds(KEY_PRE_EXPIRY_ROTATE_HORIZON_SECS as i64);
            let active_nets: Vec<ObjectId> = network_ids.into_iter().collect();
            let due_networks: Vec<ObjectId> = match sqlx::query_scalar(
                "SELECT DISTINCT network_id \
                 FROM overlay_nodes \
                 WHERE deleted_at IS NULL \
                   AND reauth_required = FALSE \
                   AND key_revoked_at IS NULL \
                   AND key_expires_at IS NOT NULL \
                   AND key_expires_at <= $1 \
                   AND network_id = ANY($2::text[])",
            )
            .bind(horizon)
            .bind(&active_nets)
            .fetch_all(state.core.db.pool())
            .await
            {
                Ok(nets) => nets,
                Err(e) => {
                    warn!(%e, "overlay key_expiry_reaper: cross-network sweep failed");
                    continue;
                }
            };
            for network_id in due_networks {
                if let Ok(expiring_soon) = state
                    .overlay_nodes
                    .list_keys_expiring_soon(network_id, now)
                    .await
                {
                    for exp_soon in &expiring_soon {
                        order_auto_key_rotate_if_needed(&state, exp_soon, "auto_ttl").await;
                    }
                }
                if let Ok(expired) = state.overlay_nodes.expire_keys_due(network_id, now).await {
                    for exp_node in &expired {
                        enforce_node_key_revocation_or_expiry(&state, exp_node).await;
                        order_auto_key_rotate_if_needed(&state, exp_node, "auto_ttl").await;
                    }
                }
            }
        }
    });
}

/// Sanitize a display name to a single DNS label — lowercase `[a-z0-9-]`, no
/// leading/trailing dashes, no dash runs, ≤63 chars. Falls back to `fallback`
/// (the machine_id) then `"node"` when the name yields no usable characters.
fn dns_label(display: &str, fallback: &str) -> String {
    fn sanitize(s: &str) -> String {
        let mut out = String::new();
        let mut prev_dash = false;
        for c in s.chars() {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_alphanumeric() {
                out.push(c);
                prev_dash = false;
            } else if !out.is_empty() && !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        }
        out.truncate(63);
        while out.ends_with('-') {
            out.pop();
        }
        out
    }
    let primary = sanitize(display);
    if !primary.is_empty() {
        return primary;
    }
    let fb = sanitize(fallback);
    if !fb.is_empty() {
        return fb;
    }
    "node".to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreateDuplicateKind {
    Name,
    Machine,
    Ip,
}

fn classify_node_create_duplicate(constraint: Option<&str>, detail: &str) -> CreateDuplicateKind {
    match constraint {
        Some("uq_overlay_nodes_live_name") => CreateDuplicateKind::Name,
        Some("uq_overlay_nodes_live_machine") => CreateDuplicateKind::Machine,
        Some("uq_overlay_nodes_live_ip") => CreateDuplicateKind::Ip,
        _ => {
            if detail.contains("(tenant_id, network_id, name)")
                || detail.contains("uq_overlay_nodes_live_name")
            {
                CreateDuplicateKind::Name
            } else if detail.contains("(tenant_id, machine_id)")
                || detail.contains("uq_overlay_nodes_live_machine")
            {
                CreateDuplicateKind::Machine
            } else {
                CreateDuplicateKind::Ip
            }
        }
    }
}

/// Make `base` unique among the network's node names (append `-2`, `-3`, …),
/// ignoring `exclude` (self, when backfilling). Best-effort — a lost race is
/// still caught by the unique `(tenant,network,name)` index.
async fn unique_node_name(
    state: &NetworkState,
    tenant_id: ObjectId,
    network_id: ObjectId,
    base: &str,
    exclude: Option<ObjectId>,
) -> String {
    let taken: std::collections::HashSet<String> = state
        .overlay_nodes
        .list_active_in_network(tenant_id, network_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.id != exclude)
        .map(|n| n.name)
        .filter(|s| !s.is_empty())
        .collect();
    if !taken.contains(base) {
        return base.to_string();
    }
    for i in 2..1000 {
        let candidate = format!("{base}-{i}");
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", next_epoch())
}

/// P9 — how stale a backing agent's heartbeat may be before its overlay row
/// ships `reachable = false`. Heartbeats refresh `agents.last_seen_at` every
/// ~30 s ([`meshharbor_services::dao::AgentDao::touch_heartbeat`]); 120 s =
/// four missed beats, tolerant of a transient stall but killing day-old
/// ghosts on the first netmap that carries them.
const NODE_STALE_AFTER_MS: i64 = 120_000;

/// P9 — presence for the netmap: `reachable = false` for a row that cleanly
/// left (status `Offline` — the leave handler's mark) or whose backing
/// agent's heartbeat went stale. Peers render such rows `offline` and stop
/// burning dials / probes / REKEY handshakes on them (field 2026-07-28: a
/// dead duplicate enrollment sat "blocked" in every netmap for a day while
/// both sides hammered its stale endpoints — full netmaps resurrected it as
/// dialable on every rejoin, undoing the leave-time remove delta).
/// Tunnel-client rows have no heartbeat trail — status alone decides (a pod
/// crash can leave one Online-but-gone until its next clean leave; a
/// periodic stale-sweep is the v2). FAIL-OPEN: a freshness-query error reads
/// as "everything reachable" — a DB blip must not mark the fleet offline.
pub async fn reachability(state: &NetworkState, nodes: &[OverlayNode]) -> HashMap<ObjectId, bool> {
    let caching = !state.overlay_caches.agent_fresh.ttl().is_zero();
    let mut fresh: HashMap<ObjectId, bool> = HashMap::new();
    let mut missing: Vec<ObjectId> = Vec::new();
    let mut seen_missing: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();
    for n in nodes {
        if let NodeRef::Agent { agent_id } = &n.node_ref {
            if caching
                && let Some(is_fresh) = state.overlay_caches.agent_fresh.get_cached(agent_id)
            {
                fresh.insert(*agent_id, is_fresh);
                continue;
            }
            if seen_missing.insert(*agent_id) {
                missing.push(*agent_id);
            }
        }
    }
    let mut query_failed = false;
    if !missing.is_empty() {
        match state
            .fleet
            .agents
            .last_seen_fresh(&missing, NODE_STALE_AFTER_MS)
            .await
        {
            Ok(m) => {
                for id in missing {
                    let is_fresh = m.get(&id).copied().unwrap_or(false);
                    if caching {
                        state.overlay_caches.agent_fresh.put_direct(id, is_fresh);
                    }
                    fresh.insert(id, is_fresh);
                }
            }
            Err(e) => {
                warn!(%e, "overlay: agent freshness query failed; failing open");
                query_failed = true;
            }
        }
    }
    nodes
        .iter()
        .filter_map(|n| {
            let id = n.id?;
            let up = matches!(n.status, AgentStatus::Online)
                && match &n.node_ref {
                    NodeRef::Agent { agent_id } => match fresh.get(agent_id).copied() {
                        Some(v) => v,
                        None => query_failed,
                    },
                    NodeRef::TunnelClient { .. } => true,
                };
            Some((id, up))
        })
        .collect()
}

/// The `reachable` a node's netmap row ships, from a [`reachability`] map.
/// Fail-open for a row that somehow missed the map (no `_id`).
fn is_reachable(reach: &HashMap<ObjectId, bool>, node: &OverlayNode) -> bool {
    node.id.and_then(|i| reach.get(&i)).copied().unwrap_or(true)
}

// ────────────────────────────────────────────────────────────────────────────
// Overlay ACL (L3)
// ────────────────────────────────────────────────────────────────────────────

/// One tenant's ACL posture + rules, loaded once per netmap event.
///
/// Cheap to build and short-lived on purpose: netmap events are joins, leaves,
/// endpoint trickles and admin edits — orders of magnitude rarer than the
/// per-flow tunnel gate, so there is nothing to cache yet.
#[derive(Clone)]
pub struct AclCtx {
    pub mode: OverlayAclMode,
    pub policies: Vec<OverlayPolicy>,
}

impl AclCtx {
    pub fn off() -> Self {
        Self {
            mode: OverlayAclMode::Off,
            policies: Vec::new(),
        }
    }
    pub fn enforcing(&self) -> bool {
        matches!(self.mode, OverlayAclMode::Enforce)
    }
    /// `true` when the ACL is doing anything at all (`Warn` or `Enforce`).
    /// `Warn` still evaluates — that's what produces the pre-cutover evidence —
    /// so "is a table worth building?" is this, not [`enforcing`](Self::enforcing).
    pub fn gating(&self) -> bool {
        !matches!(self.mode, OverlayAclMode::Off)
    }
}

/// Whether [`try_load_acl`] reads the policy rows when the tenant's mode is
/// `Off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyLoad {
    /// Netmap shaping: under `Off` the rules are never consulted, so the read
    /// is skipped — the pre-FR-19 read profile, byte for byte.
    WhenGating,
    /// FR-19 relay grants are an affirmative capability evaluated regardless
    /// of `acl_mode` (spec §4), so the rows are needed under `Off` too.
    Always,
}

/// Load the tenant's ACL posture and rules, surfacing a read failure to the
/// caller instead of deciding for it.
///
/// This exists because "fail closed" was not expressible through
/// [`load_acl`]: its error path returns [`AclCtx::off`], byte-identical to a
/// tenant that genuinely has ACLs disabled, so a caller shaped like the relay
/// gate would take the "no ACL configured" branch on a Mongo blip and GRANT
/// while its author believed it refused (FR-19 §4). The relay mint uses this
/// and answers `PolicyUnreadable`; the netmap path keeps its open posture via
/// the wrapper below.
pub async fn try_load_acl(
    state: &NetworkState,
    tenant_id: ObjectId,
    load: PolicyLoad,
) -> Result<AclCtx, DaoError> {
    let loader = || async {
        let mode = overlay_network_cached(state, tenant_id).await?.acl_mode;
        if load == PolicyLoad::WhenGating && matches!(mode, OverlayAclMode::Off) {
            return Ok(AclCtx::off());
        }
        let policies = state
            .overlay_policies
            .list_active_for_tenant(tenant_id)
            .await?;
        Ok::<AclCtx, DaoError>(AclCtx { mode, policies })
    };
    if state.overlay_caches.acl.ttl().is_zero() {
        return loader().await;
    }
    state
        .overlay_caches
        .acl
        .get_or_load(&(tenant_id, load), loader)
        .await
}

/// Load the tenant's ACL posture and rules for NETMAP shaping.
///
/// A read failure never becomes "ACL off" (#18, v039 ACL-02: an unavailable
/// policy must not turn into allow-all). It shapes with the last policy this
/// instance read for the tenant, which keeps the mesh as it was instead of
/// tearing it down on a transient DB blip; with none read yet it fails CLOSED.
pub async fn load_acl(state: &NetworkState, tenant_id: ObjectId) -> AclCtx {
    settle_acl(
        &state.overlay_caches.last_good_acl,
        tenant_id,
        try_load_acl(state, tenant_id, PolicyLoad::WhenGating).await,
    )
}

fn settle_acl<E: std::fmt::Display>(
    last_good: &DashMap<ObjectId, AclCtx>,
    tenant_id: ObjectId,
    read: Result<AclCtx, E>,
) -> AclCtx {
    match read {
        Ok(acl) => {
            last_good.insert(tenant_id, acl.clone());
            acl
        }
        Err(e) => match last_good.get(&tenant_id) {
            Some(last) => {
                tracing::error!(%tenant_id, %e, "overlay acl: read failed; shaping with the last policy read");
                last.clone()
            }
            None => {
                tracing::error!(%tenant_id, %e, "overlay acl: read failed and none read yet; failing CLOSED");
                AclCtx {
                    mode: OverlayAclMode::Enforce,
                    policies: Vec::new(),
                }
            }
        },
    }
}

fn overlay_source_cache_key(node: &OverlayNode) -> (ObjectId, bool, ObjectId) {
    match &node.node_ref {
        NodeRef::Agent { agent_id } => (node.tenant_id, true, *agent_id),
        NodeRef::TunnelClient { tunnel_client_id } => (node.tenant_id, false, *tunnel_client_id),
    }
}

pub async fn try_overlay_source_of(
    state: &NetworkState,
    node: &OverlayNode,
) -> Result<OverlaySource, DaoError> {
    let key = overlay_source_cache_key(node);
    let node_id = node.id.unwrap_or_default();
    let loader = || async {
        let owner_user_id = match &node.node_ref {
            NodeRef::Agent { agent_id } => {
                if let Some(Some(adm)) = state.core.control_cache.agent_admission.get_cached(agent_id)
                    && adm.deleted_at.is_none()
                {
                    adm.owner_user_id
                } else {
                    state.fleet.agents.find_owner_user_id(*agent_id).await?
                }
            }
            NodeRef::TunnelClient { tunnel_client_id } => {
                state
                    .tunnel_clients
                    .find_owner_user_id(*tunnel_client_id)
                    .await?
            }
        };
        let role_ids = state
            .core
            .control_cache
            .tenant_members
            .get_or_load(&(node.tenant_id, owner_user_id), || {
                state.tenants.find_member(node.tenant_id, owner_user_id)
            })
            .await?
            .map(|m| m.role_ids)
            .unwrap_or_default();
        Ok::<OverlaySource, DaoError>(OverlaySource {
            node_id,
            owner_user_id: Some(owner_user_id),
            role_ids,
        })
    };
    if state.overlay_caches.overlay_source.ttl().is_zero() {
        return loader().await;
    }
    let mut hit = state
        .overlay_caches
        .overlay_source
        .get_or_load(&key, loader)
        .await?;
    hit.node_id = node_id;
    Ok(hit)
}

/// [`try_overlay_source_of`] for NETMAP shaping: degrades instead of failing —
/// an unknown owner matches only `AllNodes` / `NodeId` rules and unreadable
/// roles match none — because a spurious error here would withhold peers.
pub async fn overlay_source_of(state: &NetworkState, node: &OverlayNode) -> OverlaySource {
    let node_id = node.id.unwrap_or_default();
    let key = overlay_source_cache_key(node);
    let caching = !state.overlay_caches.overlay_source.ttl().is_zero();
    if caching
        && let Some(mut hit) = state.overlay_caches.overlay_source.get_cached(&key)
    {
        hit.node_id = node_id;
        return hit;
    }
    let owner = match &node.node_ref {
        NodeRef::Agent { agent_id } => {
            if let Some(Some(adm)) = state.core.control_cache.agent_admission.get_cached(agent_id)
                && adm.deleted_at.is_none()
            {
                Ok(adm.owner_user_id)
            } else {
                state.fleet.agents.find_owner_user_id(*agent_id).await
            }
        }
        NodeRef::TunnelClient { tunnel_client_id } => {
            state
                .tunnel_clients
                .find_owner_user_id(*tunnel_client_id)
                .await
        }
    };
    let owner_user_id = match owner {
        Ok(uid) => Some(uid),
        Err(e) => {
            warn!(%node_id, %e,
                "overlay acl: backing row unreadable; owner-scoped rules will not match this node");
            None
        }
    };
    let mut roles_ok = false;
    let role_ids = match owner_user_id {
        Some(uid) => match state
            .core
            .control_cache
            .tenant_members
            .get_or_load(&(node.tenant_id, uid), || {
                state.tenants.find_member(node.tenant_id, uid)
            })
            .await
        {
            Ok(member_opt) => {
                roles_ok = true;
                member_opt.map(|m| m.role_ids).unwrap_or_default()
            }
            Err(e) => {
                warn!(%node_id, %e,
                    "overlay acl: roles unreadable; role-scoped rules will not match this node");
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let source = OverlaySource {
        node_id,
        owner_user_id,
        role_ids,
    };
    if caching && owner_user_id.is_some() && roles_ok {
        state
            .overlay_caches
            .overlay_source
            .put_direct(key, source.clone());
    }
    source
}

/// Shape one peer for one recipient. `None` = withhold it entirely.
///
/// In `Warn` mode the permissive peer is returned but every difference is
/// logged, which is what makes the cutover to `Enforce` evidence-driven rather
/// than a leap of faith.
/// `peer_src` is the PEER's own identity, needed to compile the ingress rules it
/// may use against this recipient — the reverse direction of the visibility
/// question. `None` ⇒ ship no rules (`ingress_rules: None`), which the node
/// reads as "the ACL compiled nothing, fall back to the coarse local scope".
/// Callers pass `None` unless the tenant is ENFORCING, so `warn` can never cause
/// a node to drop: warn's whole contract is that it observes and never denies.
/// U2 — the server's relay-tier verdict for the edge `recipient → peer`, or
/// `None` when the server must NOT stamp one (either end hasn't opted into
/// `supports_server_relay_strategy` — then that end computes locally from its
/// own view, and a one-sided verdict would manufacture anchor/dialer
/// disagreements). A pure port of the client's `relay_strategy()`: the server
/// holds a strict superset of the inputs at netmap-build time (both ends'
/// srflx presence, capabilities, pubkeys, and its OWN forced-DERP pin), and
/// is the only party that can flip both ends of a pair atomically.
///
/// Symmetric by construction: for the reverse edge the server swaps `my`/
/// `peer`, so exactly one end is stamped `SingleRelayAnchor` and the other
/// `SingleRelayDialer` (UDP-capability first, smaller-pubkey tie-break — the
/// same rule and the same raw-byte comparison the client uses).
fn server_relay_verdict(
    state: &NetworkState,
    recipient: &OverlayNode,
    peer: &OverlayNode,
) -> Option<RelayStrategyWire> {
    // Force-DERP pin wins first (the server owns it), gated on both ends'
    // DERP support exactly as the client's pin check is.
    let pinned = recipient.supports_derp
        && peer.supports_derp
        && matches!((recipient.id, peer.id), (Some(a), Some(b))
            if state
                .relay_pair_churn
                .get(&pair_key(a, b))
                .is_some_and(|pc| forced_active(&pc, Instant::now())));
    // FR-19 — an ACTIVE org-relay session for this pair outranks every rule
    // below: the mint already applied the gates, and the client cascade picks
    // Org over Turn/Derp when a session exists (§6). Gated on BOTH ends'
    // `supports_org_relay` like every other capability, and on both accepting
    // server verdicts at all, so a pre-FR-19 end never sees the tag.
    if recipient.supports_org_relay
        && peer.supports_org_relay
        && recipient.supports_server_relay_strategy
        && peer.supports_server_relay_strategy
        && let (Some(a), Some(b)) = (recipient.id, peer.id)
        && state.org_relay.active_session(&pair_key(a, b)).is_some()
    {
        return Some(RelayStrategyWire::OrgRelay);
    }
    verdict_from_nodes(recipient, peer, pinned)
}

/// U2 — the node-level verdict (the pin resolved to a bool by the caller so
/// this stays `AppState`-free and unit-testable). Applies the both-ends
/// capability gate, decodes the pubkeys for the tie-break, and delegates the
/// rule set to [`relay_verdict_core`].
fn verdict_from_nodes(
    recipient: &OverlayNode,
    peer: &OverlayNode,
    pinned: bool,
) -> Option<RelayStrategyWire> {
    if !(recipient.supports_server_relay_strategy && peer.supports_server_relay_strategy) {
        return None;
    }
    // The tie-break compares RAW pubkey bytes (base64 string order ≠ byte
    // order), so decode both. On a decode failure, withhold — never guess a
    // role, which could put both ends on the same anchor/dialer side.
    let (Ok(my_pk), Ok(peer_pk)) = (
        BASE64.decode(&recipient.wg_public_key),
        BASE64.decode(&peer.wg_public_key),
    ) else {
        return None;
    };
    // B3 — MEASURED capability supersedes the derived inputs when BOTH ends
    // hold a fresh vector carrying the relay-band bit (mirrors the client's
    // rule in `relay_strategy` exactly: one-sided measurement keeps the
    // legacy rules, so a mixed pair can never split roles; no srflx ANDing
    // on the measured branch — the probe ran over the exact dial path).
    let measured = match (
        fresh_caps(recipient).and_then(|c| c.relay_band_udp),
        fresh_caps(peer).and_then(|c| c.relay_band_udp),
    ) {
        (Some(mine), Some(theirs)) => Some((mine, theirs)),
        _ => None,
    };
    let (my_udp_ok, peer_udp_ok) = measured.unwrap_or((
        effective_udp_ok(
            !recipient.srflx_endpoints.is_empty(),
            recipient.udp_dialer_ok,
            peer.udp_dialer_ok,
        ),
        effective_udp_ok(
            !peer.srflx_endpoints.is_empty(),
            peer.udp_dialer_ok,
            recipient.udp_dialer_ok,
        ),
    ));
    Some(relay_verdict_core(
        pinned,
        recipient.supports_derp && peer.supports_derp,
        recipient.supports_relay_single && peer.supports_relay_single,
        my_udp_ok,
        peer_udp_ok,
        !recipient.srflx_endpoints.is_empty(),
        !peer.srflx_endpoints.is_empty(),
        &my_pk,
        &peer_pk,
    ))
}

/// Dialer honesty — one side's effective UDP-capability for the role split.
/// Mirrors the client's rule in `tunnel_core::overlay::relay_link` exactly:
/// a `Some(false)` verdict (this host proved its raw dials to relay-band
/// ports don't land) counts ONLY when the OTHER end carries the field too
/// (`None` = pre-honesty agent ⇒ both ends keep the legacy srflx-only
/// inputs, so a mixed-version pair can never split roles).
fn effective_udp_ok(srflx_ok: bool, own_flag: Option<bool>, other_flag: Option<bool>) -> bool {
    srflx_ok && (own_flag.unwrap_or(true) || other_flag.is_none())
}

/// U2 — the PURE relay-tier decision (the pin + capability lookups resolved
/// to booleans by [`server_relay_verdict`]). A verbatim transcription of the
/// client's `relay_strategy()` in `tunnel_core::overlay::relay_link`: the
/// pin first, then single-relay by UDP-capability with a smaller-raw-pubkey
/// tie-break, then DERP for a both-blocked pair, then both-allocate. The two
/// MUST stay in lockstep — the `server_verdict_matches_client_rules` matrix
/// is the lock, and U3 only deletes the client copy once this parity holds.
#[allow(clippy::too_many_arguments)]
fn relay_verdict_core(
    pinned: bool,
    both_derp: bool,
    both_single: bool,
    my_udp_ok: bool,
    peer_udp_ok: bool,
    my_srflx_ok: bool,
    peer_srflx_ok: bool,
    my_pk: &[u8],
    peer_pk: &[u8],
) -> RelayStrategyWire {
    if pinned {
        return RelayStrategyWire::Derp;
    }
    if both_single {
        match (my_udp_ok, peer_udp_ok) {
            (true, false) => return RelayStrategyWire::SingleRelayDialer,
            (false, true) => return RelayStrategyWire::SingleRelayAnchor,
            (true, true) => {
                return if my_pk < peer_pk {
                    RelayStrategyWire::SingleRelayAnchor
                } else {
                    RelayStrategyWire::SingleRelayDialer
                };
            }
            (false, false) => {} // neither can raw-dial → DERP below
        }
    }
    // DERP keyed on the RAW srflx signals (the client rule verbatim): the
    // lazy `/derp` mux only exists on srflx-empty nodes, so an honesty-
    // latched (srflx-present) host must land BothAllocate — its
    // client→:3478 allocation socket is exactly what still works there.
    if both_derp && !my_srflx_ok && !peer_srflx_ok {
        return RelayStrategyWire::Derp;
    }
    RelayStrategyWire::BothAllocate
}

/// What [`shape_full_netmap`] produced for one node: the peers its full
/// netmap carries, plus the ACL posture and the node's own identity the
/// shaping was made under — the join path keeps using both after the full
/// netmap (the delta fan-out compiles the joiner's ingress rules from
/// `self_src`; the DERP allow-table refresh keys on `acl.gating()`).
pub struct ShapedNetmap {
    pub acl: AclCtx,
    pub self_src: OverlaySource,
    pub peers: Vec<NetmapPeer>,
}

/// The full netmap ONE node receives: every live peer in `all` (self
/// excluded), shaped for that node under the tenant's ACL posture, with the
/// presence verdict from `reach` and the server's relay-tier verdict per edge.
///
/// This is the join path's shaping, verbatim (`handle_overlay_join` calls it),
/// extracted in FR-84 D5a because the device's own listing
/// (`GET /api/agent/self/devices`) must show exactly what the netmap carries
/// — a second implementation of "who may this node see" would drift from the
/// first, and the direction it drifts in is the one that lists a peer the
/// netmap withholds. The semantics therefore fall out of [`shape_peer`]:
/// `off` and `warn` return every live peer, `enforce` only the visible set.
///
/// ⚠️ `load_acl` goes through `get_or_create`, which can ALLOCATE a network
/// row (and, with blocks on, carve a block) for a tenant that has none. A
/// read-only caller must find the tenant's network and this node's live row
/// first — both of which the join path has by construction — and call this
/// only then. `self_node` must be a LIVE row of `all`'s network.
pub async fn shape_full_netmap(
    state: &NetworkState,
    self_node: &OverlayNode,
    all: &[OverlayNode],
    reach: &HashMap<ObjectId, bool>,
) -> ShapedNetmap {
    shape_full_netmap_with_lines(state, self_node, all, reach, None).await
}

pub async fn shape_full_netmap_with_lines(
    state: &NetworkState,
    self_node: &OverlayNode,
    all: &[OverlayNode],
    reach: &HashMap<ObjectId, bool>,
    preloaded_lines: Option<&business_isolation::Lines>,
) -> ShapedNetmap {
    shape_full_netmap_with_preloaded(
        state,
        self_node,
        all,
        reach,
        preloaded_lines,
        None,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn shape_full_netmap_with_preloaded(
    state: &NetworkState,
    self_node: &OverlayNode,
    all: &[OverlayNode],
    reach: &HashMap<ObjectId, bool>,
    preloaded_lines: Option<&business_isolation::Lines>,
    preloaded_sources: Option<&HashMap<ObjectId, OverlaySource>>,
    preloaded_zones: Option<
        &HashMap<ObjectId, Option<meshharbor_core::business_authority::BusinessZone>>,
    >,
    preloaded_containment: Option<&TenantContainment>,
) -> ShapedNetmap {
    let acl = load_acl(state, self_node.tenant_id).await;
    let self_src = match (self_node.id, preloaded_sources) {
        (Some(id), Some(map)) => map.get(&id).cloned().unwrap_or(OverlaySource {
            node_id: id,
            owner_user_id: None,
            role_ids: Vec::new(),
        }),
        _ => overlay_source_of(state, self_node).await,
    };
    if !self_node.is_key_authorized_at(now_ms_truncated()) {
        return ShapedNetmap {
            acl,
            self_src,
            peers: Vec::new(),
        };
    }
    let owned_containment;
    let containment = match preloaded_containment {
        Some(c) => c,
        None => match load_tenant_containment(state, self_node.tenant_id).await {
            Ok(map) => {
                owned_containment = map;
                &owned_containment
            }
            Err(e) => {
                warn!(
                    tenant_id = %self_node.tenant_id,
                    %e,
                    "overlay: containment lookup failed during full-netmap shaping; failing closed with empty peer set"
                );
                return ShapedNetmap {
                    acl,
                    self_src,
                    peers: Vec::new(),
                };
            }
        },
    };
    let self_fact = containment_fact_for(self_node, containment);
    let iso = business_isolation::mode(state);
    let owned_lines;
    let lines = match preloaded_lines {
        Some(l) => l,
        None => {
            owned_lines = business_isolation::lines(state, iso, self_node.tenant_id).await;
            &owned_lines
        }
    };
    let owned_zones;
    let batch_zones = match preloaded_zones {
        Some(z) => z,
        None => {
            owned_zones =
                business_isolation::zones_of_batch(state, iso, self_node.tenant_id, all).await;
            &owned_zones
        }
    };
    let self_zone = if iso == business_isolation::Mode::Off {
        None
    } else if let Some(self_id) = self_node.id
        && let Some(z) = batch_zones.get(&self_id)
    {
        *z
    } else {
        business_isolation::zone_of_with_lines(state, iso, lines, self_node).await
    };
    let owned_sources;
    let peer_sources = match preloaded_sources {
        Some(s) => s,
        None => {
            let needs_peer_ident: Vec<OverlayNode> = all
                .iter()
                .filter(|n| n.id != self_node.id && peer_identity_required(&acl, self_node, n))
                .cloned()
                .collect();
            owned_sources = if needs_peer_ident.is_empty() {
                HashMap::new()
            } else {
                resolve_peer_sources_batch(state, self_node.tenant_id, &needs_peer_ident).await
            };
            &owned_sources
        }
    };
    let rides = business_isolation::rides_lines(state, self_node);
    let mut peers: Vec<NetmapPeer> = Vec::new();
    let mut unknown_with_peers: Vec<String> = Vec::new();
    let self_role_known = lines.node_role_known(self_node);
    for n in all.iter().filter(|n| n.id != self_node.id) {
        let peer_zone = if iso == business_isolation::Mode::Off {
            None
        } else {
            n.id.and_then(|id| batch_zones.get(&id).copied().flatten())
        };
        let zones = lines.zones_for(iso, self_node, self_zone, n, peer_zone, rides);
        // Resolve identity for organization ACLs and device ceilings alike;
        // personal owner-only ingress still needs it when the ACL is off.
        let peer_src = if peer_identity_required(&acl, self_node, n) {
            let nid = n.id.unwrap_or_default();
            Some(peer_sources.get(&nid).cloned().unwrap_or(OverlaySource {
                node_id: nid,
                owner_user_id: None,
                role_ids: Vec::new(),
            }))
        } else {
            None
        };
        let peer_fact = containment_fact_for(n, containment);
        if let Some(mut p) = shape_peer_with_containment(
            &acl,
            self_node,
            &self_src,
            n,
            peer_src.as_ref(),
            is_reachable(reach, n),
            zones,
            self_fact,
            peer_fact,
        ) {
            if !lines.roles_read_failed
                && lines.unknown_role == business_isolation::Mode::Warn
                && !lines.node_role_known(n)
            {
                let label = business_isolation::Lines::node_label(n);
                if !unknown_with_peers.contains(&label) {
                    unknown_with_peers.push(label);
                }
            }
            // U2 — the recipient's full-netmap edge is `self_node → n`.
            stamp_row_with_containment(
                state,
                &mut p,
                self_node,
                n,
                server_relay_verdict(state, self_node, n),
                containment,
            );
            peers.push(p);
        }
    }
    dedup_netmap_kwg_ips(&self_node.overlay_ip, &mut peers);
    if !lines.roles_read_failed
        && lines.unknown_role == business_isolation::Mode::Warn
        && !peers.is_empty()
    {
        if !self_role_known {
            let self_label = business_isolation::Lines::node_label(self_node);
            if !unknown_with_peers.contains(&self_label) {
                unknown_with_peers.insert(0, self_label);
            }
        }
        business_isolation::log_unknown_role_with_peers(
            self_node.tenant_id,
            "netmap",
            &unknown_with_peers,
        );
    }
    ShapedNetmap {
        acl,
        self_src,
        peers,
    }
}

/// T9-1 — feature switch (`MESHHARBOR__OVERLAY__BIDIR_PEER_VISIBILITY`, default
/// `true`): under `enforce`, a one-way grant (`A -> B` or `B -> A`) makes both
/// nodes mutually visible in netmaps, DERP allow tables, and pair relay gates
/// so their WireGuard handshake and return packets work, while keeping routes
/// and new-flow ingress unidirectional via `ingress_rules`.
pub(crate) fn bidir_peer_visibility_enabled() -> bool {
    std::env::var("MESHHARBOR__OVERLAY__BIDIR_PEER_VISIBILITY")
        .ok()
        .map(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
        })
        .unwrap_or(true)
}

/// T9-3 — feature switch (`MESHHARBOR__OVERLAY__WARN_PREVIEW`, default `true`):
/// under `warn`, populate `ingress_rules_preview` on `NetmapPeer` so updated
/// nodes count `rx_would_deny` without dropping packets.
pub(crate) fn warn_preview_enabled() -> bool {
    std::env::var("MESHHARBOR__OVERLAY__WARN_PREVIEW")
        .ok()
        .map(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
        })
        .unwrap_or(true)
}

/// T9-1 — pair-level visibility check composed from `evaluate_overlay` in both
/// directions (without altering `evaluate_overlay` itself): true iff `a -> b`
/// is visible OR (`bidir_peer_visibility_enabled()` and `b -> a` is visible).
pub(crate) fn pair_any_direction_visible(
    policies: &[OverlayPolicy],
    a: &OverlayNode,
    a_src: &OverlaySource,
    b: &OverlayNode,
    b_src: &OverlaySource,
) -> bool {
    match (&a.temporary, &b.temporary) {
        (None, None) => {}
        (Some(_), Some(_)) => return false,
        (None, Some(mark)) => return mark.allows(a_src.owner_user_id, &a_src.role_ids),
        (Some(mark), None) => return mark.allows(b_src.owner_user_id, &b_src.role_ids),
    }
    let b_routes = b.effective_routes();
    if evaluate_overlay(
        policies,
        a_src,
        OverlayPeerRef {
            node_id: b.id.unwrap_or_default(),
            overlay_ip: &b.overlay_ip,
            approved_routes: &b_routes,
        },
    )
    .visible
    {
        return true;
    }
    if !bidir_peer_visibility_enabled() {
        return false;
    }
    let a_routes = a.effective_routes();
    evaluate_overlay(
        policies,
        b_src,
        OverlayPeerRef {
            node_id: a.id.unwrap_or_default(),
            overlay_ip: &a.overlay_ip,
            approved_routes: &a_routes,
        },
    )
    .visible
}

/// T9-1 review — the org-relay PATH TRIAL gate (`org_relay::path_trial_plan`).
/// Before T9 a pair qualified only when BOTH directions were granted; with
/// [`bidir_peer_visibility_enabled`] either direction suffices, as for the
/// netmap and the DERP table. Switching it off restores the old rule exactly,
/// which [`pair_any_direction_visible`] (forward-only when off, the rule the
/// relay REQUEST gate always had) would not.
pub(crate) fn pair_trial_visible(
    policies: &[OverlayPolicy],
    a: &OverlayNode,
    a_src: &OverlaySource,
    b: &OverlayNode,
    b_src: &OverlaySource,
) -> bool {
    pair_trial_visible_with(
        policies,
        a,
        a_src,
        b,
        b_src,
        bidir_peer_visibility_enabled(),
    )
}

fn pair_trial_visible_with(
    policies: &[OverlayPolicy],
    a: &OverlayNode,
    a_src: &OverlaySource,
    b: &OverlayNode,
    b_src: &OverlaySource,
    bidir: bool,
) -> bool {
    let sees = |src: &OverlaySource, peer: &OverlayNode| {
        let routes = peer.effective_routes();
        evaluate_overlay(
            policies,
            src,
            OverlayPeerRef {
                node_id: peer.id.unwrap_or_default(),
                overlay_ip: &peer.overlay_ip,
                approved_routes: &routes,
            },
        )
        .visible
    };
    let (ab, ba) = (sees(a_src, b), sees(b_src, a));
    if bidir { ab || ba } else { ab && ba }
}

// The recipient's personal ceiling needs the peer's authenticated owner even
// when the organization ACL is off. Keep this predicate shared by full maps,
// join/reattach deltas, and forward/reverse peer fan-out.
fn peer_identity_required(acl: &AclCtx, recipient: &OverlayNode, peer: &OverlayNode) -> bool {
    acl.gating()
        || recipient.personal_access_owner_id.is_some()
        || recipient.temporary.is_some()
        || peer.temporary.is_some()
}

/// One authority snapshot per full map, join or delta batch. Device identity
/// comes from the authenticated node reference, independent of owner and roles.
#[derive(Default)]
struct TenantContainment {
    facts: HashMap<ObjectId, ContainmentFact>,
    management_devices: BTreeSet<ObjectId>,
}

pub(crate) fn is_management_device(devices: &BTreeSet<ObjectId>, node: &NodeRef) -> bool {
    matches!(node, NodeRef::Agent { agent_id } if devices.contains(agent_id))
}

async fn load_tenant_containment(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Result<TenantContainment, meshharbor_core::ApiError> {
    let facts = meshharbor_core::containment::contained_agents_in_tenant(
        &state.core,
        tenant_id,
        now_ms_truncated(),
    )
    .await?;
    let management_devices = meshharbor_core::grants::management_devices(&state.core, tenant_id)
        .await?
        .unwrap_or_default();
    Ok(TenantContainment {
        facts,
        management_devices,
    })
}

fn containment_fact_for(node: &OverlayNode, containment: &TenantContainment) -> ContainmentFact {
    let mut fact = match &node.node_ref {
        NodeRef::Agent { agent_id } => containment.facts.get(agent_id).copied().unwrap_or_default(),
        NodeRef::TunnelClient { .. } => ContainmentFact::default(),
    };
    if node.temporary.is_some() {
        fact.contained = true;
        fact.exposure_epoch = fact.exposure_epoch.max(1);
    }
    fact
}

async fn node_is_contained_fail_closed(state: &NetworkState, node: &OverlayNode) -> bool {
    if node.temporary.is_some() {
        return true;
    }
    match &node.node_ref {
        NodeRef::Agent { agent_id } => !matches!(
            meshharbor_core::containment::is_agent_contained(
                &state.core,
                *agent_id,
                now_ms_truncated(),
            )
            .await,
            Ok(false)
        ),
        NodeRef::TunnelClient { .. } => false,
    }
}

async fn pair_both_contained(state: &NetworkState, a: &OverlayNode, b: &OverlayNode) -> bool {
    node_is_contained_fail_closed(state, a).await && node_is_contained_fail_closed(state, b).await
}

#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
fn shape_peer(
    acl: &AclCtx,
    recipient: &OverlayNode,
    src: &OverlaySource,
    peer: &OverlayNode,
    peer_src: Option<&OverlaySource>,
    reachable: bool,
    zones: Zones,
) -> Option<NetmapPeer> {
    shape_peer_with_containment(
        acl,
        recipient,
        src,
        peer,
        peer_src,
        reachable,
        zones,
        ContainmentFact::default(),
        ContainmentFact::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn shape_peer_with_containment(
    acl: &AclCtx,
    recipient: &OverlayNode,
    src: &OverlaySource,
    peer: &OverlayNode,
    peer_src: Option<&OverlaySource>,
    reachable: bool,
    zones: Zones,
    recipient_fact: ContainmentFact,
    peer_fact: ContainmentFact,
) -> Option<NetmapPeer> {
    shape_peer_with_containment_and_bidir(
        acl,
        recipient,
        src,
        peer,
        peer_src,
        reachable,
        zones,
        recipient_fact,
        peer_fact,
        bidir_peer_visibility_enabled(),
    )
}

#[allow(clippy::too_many_arguments)]
fn shape_peer_with_containment_and_bidir(
    acl: &AclCtx,
    recipient: &OverlayNode,
    src: &OverlaySource,
    peer: &OverlayNode,
    peer_src: Option<&OverlaySource>,
    reachable: bool,
    zones: Zones,
    recipient_fact: ContainmentFact,
    peer_fact: ContainmentFact,
    bidir_visibility: bool,
) -> Option<NetmapPeer> {
    let recipient_contained = recipient_fact.contained || recipient.temporary.is_some();
    let peer_contained = peer_fact.contained || peer.temporary.is_some();
    if recipient_contained && peer_contained {
        return None;
    }
    let central_relay_denied = zones.central_relay_denied;
    let mut p = shape_peer_unprofiled_with_containment(
        acl,
        recipient,
        src,
        peer,
        peer_src,
        reachable,
        zones,
        recipient_contained,
        peer_contained,
        bidir_visibility,
    )?;
    if central_relay_denied {
        p = without_central_relay(p);
    }
    // Keep reply paths and explicitly authorized outbound connections usable.
    // The personal target rejects new inbound flows from every other owner.
    if recipient.personal_access_owner_id.is_some_and(|owner| {
        owner == ObjectId::from_bytes([0; 12])
            || peer_src.and_then(|s| s.owner_user_id) != Some(owner)
    }) {
        p.ingress_rules = Some(Vec::new());
        p.ingress_rules_preview = None;
    }
    if peer
        .personal_access_owner_id
        .is_some_and(|owner| src.owner_user_id != Some(owner))
    {
        p.routes = Vec::new();
    }
    apply_containment_shaping(recipient, recipient_fact, peer, peer_fact, p)
}

/// Apply External-Access Zero-Trust Containment (`DeviceTrust::ReceiveOnly`)
/// shaping invariants onto a compiled `NetmapPeer`:
/// - Two contained/temporary nodes NEVER see each other (`None`).
/// - A trusted peer X viewing a contained peer B ALWAYS receives
///   `reply_only_peer = true`, `ingress_rules = Some(vec![])` (even when
///   `OverlayAclMode::Off` or `Warn`), `routes = vec![]`, `origin_exposure_epoch`,
///   and stripped KWG fast-lane metadata.
/// - A contained peer B viewing a trusted peer X has X's fleet identity
///   (`name`, `agent_id`, `supports_p2pctl`, `routes`, KWG metadata) stripped
///   while preserving inbound transport reachability from X -> B.
/// - Any non-zero `exposure_epoch` is stamped on `origin_exposure_epoch` even
///   after trust restoration so pre-exposure offline caps remain invalidated.
fn apply_containment_shaping(
    recipient: &OverlayNode,
    recipient_fact: ContainmentFact,
    peer: &OverlayNode,
    peer_fact: ContainmentFact,
    mut p: NetmapPeer,
) -> Option<NetmapPeer> {
    let recipient_contained = recipient_fact.contained || recipient.temporary.is_some();
    let peer_contained = peer_fact.contained || peer.temporary.is_some();
    if recipient_contained && peer_contained {
        return None;
    }
    if peer_contained {
        p.reply_only_peer = true;
        p.ingress_rules = Some(Vec::new());
        p.ingress_rules_preview = None;
        p.routes = Vec::new();
        p.origin_exposure_epoch = Some(peer_fact.exposure_epoch);
        p.kwg_pubkey = None;
        p.kwg_port = None;
        p.kwg_ip = None;
    } else if recipient_contained {
        p.name = String::new();
        p.agent_id = None;
        p.supports_p2pctl = false;
        p.routes = Vec::new();
        p.kwg_pubkey = None;
        p.kwg_port = None;
        p.kwg_ip = None;
        p.reply_only_peer = false;
        p.origin_exposure_epoch = (peer_fact.exposure_epoch > 0).then_some(peer_fact.exposure_epoch);
    } else {
        p.reply_only_peer = false;
        p.origin_exposure_epoch = (peer_fact.exposure_epoch > 0).then_some(peer_fact.exposure_epoch);
    }
    Some(p)
}

#[allow(clippy::too_many_arguments)]
fn shape_peer_unprofiled_with_containment(
    acl: &AclCtx,
    recipient: &OverlayNode,
    src: &OverlaySource,
    peer: &OverlayNode,
    peer_src: Option<&OverlaySource>,
    reachable: bool,
    zones: Zones,
    recipient_contained: bool,
    peer_contained: bool,
    bidir_visibility: bool,
) -> Option<NetmapPeer> {
    if !peer.is_key_authorized_at(now_ms_truncated()) {
        return None;
    }
    let unbound_peer;
    let peer = match routes_outside_their_zone_for(peer, zones.mode, zones.peer) {
        Some(p) => {
            unbound_peer = p;
            &unbound_peer
        }
        None => peer,
    };
    let unbound_recipient;
    let recipient = match routes_outside_their_zone_for(recipient, zones.mode, zones.recipient) {
        Some(r) => {
            unbound_recipient = r;
            &unbound_recipient
        }
        None => recipient,
    };
    // MeshHarbor #21 exception — a cross-zone peer an approved line connects
    // is shaped like any other (the ACL still decides), then stripped to the
    // line: no address to dial, no DERP or TURN to try.
    if zones.line_only() {
        if zones.unknown_role_denies() && unknown_role_shaping_log_due(src.node_id, &peer.name) {
            debug!(
                source = %src.node_id,
                peer = %peer.name,
                ?zones,
                "business isolation [warn]: would refuse: unknown_role"
            );
        }
        debug!(source = %src.node_id, peer = %peer.name, ?zones,
            "business isolation: peer shown backbone-only (an approved cross-border line)");
        return shape_peer_zoned_with_containment(
            acl,
            recipient,
            src,
            peer,
            peer_src,
            reachable,
            Zones::OFF,
            recipient_contained,
            peer_contained,
            bidir_visibility,
        )
        .map(line_only);
    }
    shape_peer_zoned_with_containment(
        acl,
        recipient,
        src,
        peer,
        peer_src,
        reachable,
        zones,
        recipient_contained,
        peer_contained,
        bidir_visibility,
    )
}

/// v039 GEO-06 — `node` without its routes, when its route approval is bound
/// to a zone it is not observed in under `enforce`: a router that roamed (or
/// whose zone evidence is gone) keeps its peer entry but offers nothing, so
/// it never claims a private CIDR another zone's router serves.
fn routes_outside_their_zone_for(
    node: &OverlayNode,
    mode: business_isolation::Mode,
    observed: Option<meshharbor_core::business_authority::BusinessZone>,
) -> Option<OverlayNode> {
    let bound = node.routes_zone.as_deref()?;
    (mode == business_isolation::Mode::Enforce
        && !node.approved_routes.is_empty()
        && observed.map(business_isolation::zone_tag) != Some(bound))
    .then(|| OverlayNode {
        approved_routes: Vec::new(),
        ..node.clone()
    })
}

/// Stamp the server's relay verdict (U2) onto a shaped row. A line peer
/// rides its line alone, so it is never told a tier (field, 2026-10-26: a
/// D0 re-stamp told a member DERP toward its line peer; `/derp` dropped the
/// frames, but the member wasted its first carrier on it).
fn stamp_verdict(p: &mut NetmapPeer, verdict: Option<RelayStrategyWire>) {
    if p.backbone_only {
        return;
    }
    // FR-124 — a row with no DERP tier is never told to use one.
    p.relay_strategy = verdict.filter(|v| *v != RelayStrategyWire::Derp || p.supports_derp);
}

/// FR-124 — a pair one of whose ends may not relay through the centre (a
/// strict zone whose countries do not hold it): the row offers no DERP tier,
/// so neither end builds a floor, an early standby or a forced pin toward the
/// other over `/derp`. The `/derp` ACL refuses the same pairs as the second
/// line (`derp_acl`), for a client that ignores the row.
fn without_central_relay(mut p: NetmapPeer) -> NetmapPeer {
    p.supports_derp = false;
    p.supports_forced_derp = false;
    p.supports_derp_floor = false;
    if p.relay_strategy == Some(RelayStrategyWire::Derp) {
        p.relay_strategy = None;
    }
    p
}

/// Stamp everything the server decides per edge `recipient → peer` onto a
/// shaped row: the relay-tier verdict (U2) and, while one stands, the
/// prefer-relay verdict's remaining lifetime (`path_quality`). Every row a
/// member receives goes through here, so a row built for any other reason
/// (an endpoint trickle, an ACL change) carries the standing verdict too and
/// re-anchors the member's hold instead of leaving it to run out.
fn stamp_row_with_containment(
    state: &NetworkState,
    p: &mut NetmapPeer,
    recipient: &OverlayNode,
    peer: &OverlayNode,
    verdict: Option<RelayStrategyWire>,
    containment: &TenantContainment,
) {
    stamp_verdict(p, verdict);
    stamp_prefer_relay(
        p,
        match (recipient.id, peer.id) {
            (Some(a), Some(b)) => state.path_quality.standing_ms(a, b),
            _ => None,
        },
    );
    let adv = peer
        .id
        .and_then(|peer_id| state.org_relay.kwg_advert(peer.network_id, peer_id));
    finish_peer_access(p, recipient, peer, adv, containment);
}

/// Restrict only rows that survived the existing ACL, zone and invite checks.
/// Both ends retain the WireGuard transport for manager-initiated flows.
/// A kernel fast lane would bypass the userspace stateful ingress check.
fn finish_peer_access(
    p: &mut NetmapPeer,
    recipient: &OverlayNode,
    peer: &OverlayNode,
    adv: Option<meshharbor_remote_control::signaling::KwgFastlaneAdvert>,
    containment: &TenantContainment,
) {
    let recipient_manager =
        is_management_device(&containment.management_devices, &recipient.node_ref);
    let peer_manager = is_management_device(&containment.management_devices, &peer.node_ref);
    let recipient_contained = containment_fact_for(recipient, containment).contained;
    let peer_contained = containment_fact_for(peer, containment).contained;
    if recipient_manager && !peer_manager {
        p.reply_only_peer = true;
        p.allow_routed_replies = !recipient_contained && !peer_contained;
        p.ingress_rules = Some(Vec::new());
        p.ingress_rules_preview = None;
    } else if peer_manager && !recipient_manager {
        p.routes.clear();
        p.supports_p2pctl = false;
    }
    stamp_kwg_advert_with_containment(
        p,
        recipient,
        peer,
        adv.filter(|_| recipient_manager == peer_manager),
        recipient_contained,
        peer_contained,
    );
}

/// Stamp `(kwg_pubkey, kwg_port, kwg_ip)` onto a shaped peer row, including
/// `backbone_only` cross-zone peers (their `lan_endpoints`/`srflx_endpoints`
/// remain strictly stripped; only the Curve25519 WG public key, port, and
/// `100.126.x.y` fast-lane overlay IP are advertised so Carrier-authorized
/// `PrivateIntranet` CCN neighbors and multi-hop Carrier FIB L3 peers can pair).
///
/// External-Access Zero-Trust Containment: NEVER attaches KWG fast-lane metadata
/// to OR from any `temporary` or `external_contained` node.
#[allow(dead_code)]
fn stamp_kwg_advert(
    p: &mut NetmapPeer,
    recipient: &OverlayNode,
    peer: &OverlayNode,
    adv: Option<meshharbor_remote_control::signaling::KwgFastlaneAdvert>,
) {
    stamp_kwg_advert_with_containment(p, recipient, peer, adv, false, false);
}

fn stamp_kwg_advert_with_containment(
    p: &mut NetmapPeer,
    recipient: &OverlayNode,
    peer: &OverlayNode,
    adv: Option<meshharbor_remote_control::signaling::KwgFastlaneAdvert>,
    recipient_contained: bool,
    peer_contained: bool,
) {
    let recipient_overlay_ip = recipient.overlay_ip.trim();
    let recipient_kwg_ip = recipient_overlay_ip
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .and_then(meshharbor_remote_control::signaling::derive_kwg_ipv4)
        .map(|ip| ip.to_string());
    if p.reachable
        && !p.reply_only_peer
        && !recipient_contained
        && !peer_contained
        && recipient.temporary.is_none()
        && peer.temporary.is_none()
        && let Some(adv) = adv
        && recipient_overlay_ip != adv.ip.as_str()
        && recipient_kwg_ip.as_deref() != Some(adv.ip.as_str())
    {
        p.kwg_pubkey = Some(adv.pubkey);
        p.kwg_port = Some(adv.port);
        p.kwg_ip = Some(adv.ip);
    } else {
        p.kwg_pubkey = None;
        p.kwg_port = None;
        p.kwg_ip = None;
    }
}

/// Belt-and-suspenders full-netmap uniqueness guard: ensures no peer row ever
/// carries a `kwg_ip` matching the recipient's own overlay or derived
/// `100.126.x.y`, any pre-existing peer's regular `overlay_ip` in `100.126.0.0/16`,
/// or duplicating another peer row's `kwg_ip` in the same netmap.
fn dedup_netmap_kwg_ips(self_overlay_ip: &str, peers: &mut [NetmapPeer]) {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let trimmed_self = self_overlay_ip.trim();
    if !trimmed_self.is_empty() {
        seen.insert(trimmed_self.to_owned());
    }
    if let Ok(ov) = trimmed_self.parse::<std::net::Ipv4Addr>()
        && let Some(self_kwg) = meshharbor_remote_control::signaling::derive_kwg_ipv4(ov)
    {
        seen.insert(self_kwg.to_string());
    }
    for peer in peers.iter() {
        let ov = peer.overlay_ip.trim();
        if !ov.is_empty() {
            seen.insert(ov.to_owned());
        }
    }
    for peer in peers.iter_mut() {
        let Some(ref ip) = peer.kwg_ip else {
            continue;
        };
        if !seen.insert(ip.clone()) {
            peer.kwg_pubkey = None;
            peer.kwg_port = None;
            peer.kwg_ip = None;
        }
    }
}

/// A line peer rides its line alone: it is never told to prefer a relay.
fn stamp_prefer_relay(p: &mut NetmapPeer, standing_ms: Option<u32>) {
    p.prefer_relay_ms = standing_ms.filter(|_| !p.backbone_only);
}

/// A withdrawal is said out loud (`Some(0)`): an absent field says nothing,
/// and the member would hold on until its own lifetime ran out.
fn withdraw_prefer_relay(p: &mut NetmapPeer, prefer: Option<bool>) {
    if prefer == Some(true) && !p.backbone_only {
        p.prefer_relay_ms = Some(0);
    }
}

/// A peer as a recipient may reach it only over a cross-border line.
/// Strips all direct public/LAN/STUN/relay endpoints (zero public IP disclosure),
/// while preserving `(kwg_pubkey, kwg_port, kwg_ip)` (WG public key + `100.126.x.y`
/// fast-lane overlay IP) for Carrier-authorized PrivateIntranet CCN and multi-hop
/// Carrier FIB L3 pairing.
fn line_only(mut p: NetmapPeer) -> NetmapPeer {
    p.backbone_only = true;
    p.endpoints.clear();
    p.lan_endpoints.clear();
    p.srflx_endpoints.clear();
    p.srflx_nat = Default::default();
    p.relay_home = Default::default();
    p.warm_relay_endpoint = Default::default();
    p.supports_relay_single = false;
    p.supports_derp = false;
    p.supports_forced_derp = false;
    p.supports_derp_floor = false;
    p.relay_strategy = None;
    p
}

#[allow(clippy::too_many_arguments)]
fn shape_peer_zoned_with_containment(
    acl: &AclCtx,
    recipient: &OverlayNode,
    src: &OverlaySource,
    peer: &OverlayNode,
    peer_src: Option<&OverlaySource>,
    reachable: bool,
    zones: Zones,
    recipient_contained: bool,
    peer_contained: bool,
    bidir_visibility: bool,
) -> Option<NetmapPeer> {
    // MeshHarbor #21 — the hard mainland/non-mainland rule comes BEFORE the
    // ACL: no grant, share or relay can make a peer across it visible.
    if zones.denies() {
        if zones.withholds() {
            if zones.unknown_role_withholds() {
                debug!(source = %src.node_id, peer = %peer.name, ?zones,
                    "business isolation: WITHHOLD peer (refusing: unknown_role)");
            } else {
                debug!(source = %src.node_id, peer = %peer.name, ?zones,
                    "business isolation: WITHHOLD peer (zones differ or unknown, or servers without a link)");
            }
            return None;
        }
        if zones.unknown_role_denies() {
            if unknown_role_shaping_log_due(src.node_id, &peer.name) {
                debug!(
                    source = %src.node_id,
                    peer = %peer.name,
                    ?zones,
                    "business isolation [warn]: would refuse: unknown_role"
                );
            }
        } else {
            debug!(source = %src.node_id, peer = %peer.name, ?zones,
                "business isolation [warn]: would WITHHOLD peer (zones differ or unknown, or servers without a link)");
        }
    }
    // Temporary devices (an invitation's): a pair with one is visible only
    // between the device and its inviter's devices (plus members of the
    // invitation's roles), and one-way — the device answers, never opens.
    // Decided BEFORE the org ACL, whatever its posture: the invitation is the
    // policy for this pair.
    if peer.temporary.is_some() || recipient.temporary.is_some() {
        return shape_temporary_pair(recipient, src, peer, peer_src, reachable);
    }
    // Two linked servers: the link IS the decision, both ways, every port —
    // the topology view shows exactly what connects. Only under `enforce`;
    // `warn` changes nothing but the log.
    if zones.mode == business_isolation::Mode::Enforce && zones.servers == Some(true) {
        return Some(to_netmap_peer(peer, reachable));
    }
    if matches!(acl.mode, OverlayAclMode::Off) {
        return Some(to_netmap_peer(peer, reachable));
    }
    // FR-97 P0b — the ACL grants from what the peer OFFERS, the same set
    // `to_netmap_peer` fans; a route visible only through an approval the
    // device withdrew must not make the peer visible either.
    let routes = peer.effective_routes();
    let access = evaluate_overlay(
        &acl.policies,
        src,
        OverlayPeerRef {
            node_id: peer.id.unwrap_or_default(),
            overlay_ip: &peer.overlay_ip,
            approved_routes: &routes,
        },
    );
    // External-Access Zero-Trust Containment: a contained node NEVER originates
    // overlay connections, so its outbound ACL rules must NEVER create visibility
    // in either direction (only trusted -> contained establishes the pair).
    let forward_visible = !recipient_contained && access.visible;
    // T9-1 — compose reverse visibility (`peer -> recipient`) at the caller so
    // a one-way grant installs the WG peer on BOTH ends while keeping routes
    // and new-flow ingress unidirectional.
    //
    // External-Access Zero-Trust Containment: when `recipient` is contained,
    // its own outbound ACL is suppressed (`forward_visible == false`), so
    // authorized trusted initiators (`peer -> recipient`) MUST ALWAYS retain
    // an anonymized return-transport row on `recipient` even when
    // `MESHHARBOR__OVERLAY__BIDIR_PEER_VISIBILITY=false`. The trusted peer
    // unconditionally enforces `reply_only_peer = true` (`ingress_rules = Some([])`).
    let reverse_visible = !forward_visible
        && !peer_contained
        && (recipient_contained || bidir_visibility)
        && peer_src.is_some_and(|ps| {
            let recipient_routes = recipient.effective_routes();
            evaluate_overlay(
                &acl.policies,
                ps,
                OverlayPeerRef {
                    node_id: src.node_id,
                    overlay_ip: &recipient.overlay_ip,
                    approved_routes: &recipient_routes,
                },
            )
            .visible
        });
    if !acl.enforcing() {
        if !forward_visible && !reverse_visible {
            debug!(source = %src.node_id, peer = %peer.name,
                "overlay acl [warn]: would WITHHOLD peer");
        } else if forward_visible && access.routes.len() != routes.len() {
            debug!(source = %src.node_id, peer = %peer.name,
                granted = access.routes.len(), approved = routes.len(),
                "overlay acl [warn]: would narrow routes");
        }
        let mut shaped = to_netmap_peer(peer, reachable);
        if matches!(acl.mode, OverlayAclMode::Warn)
            && warn_preview_enabled()
            && let Some(ps) = peer_src
        {
            shaped.ingress_rules_preview =
                Some(evaluate_overlay_ingress(&acl.policies, ps, src.node_id));
        }
        return Some(shaped);
    }
    if !forward_visible && !reverse_visible {
        return None;
    }
    let mut shaped = to_netmap_peer(peer, reachable);
    shaped.routes = if forward_visible {
        access.routes
    } else {
        Vec::new()
    };
    // P4 — per-source ingress rules: what THIS peer may address through the
    // recipient, including the port/proto dimensions `routes` cannot carry.
    // Always `Some` when compiled, even when empty — an empty grant is a DENY
    // and must not be confused with "no ACL".
    if let Some(ps) = peer_src {
        shaped.ingress_rules = Some(evaluate_overlay_ingress(&acl.policies, ps, src.node_id));
    }
    Some(shaped)
}

/// Temporary invited and externally contained nodes never receive the
/// organization's MagicDNS domain or upstream nameservers.
#[allow(dead_code)]
fn magic_dns_for_node(
    node: &OverlayNode,
    magic_domain: Option<String>,
    nameservers: Vec<String>,
) -> (Option<String>, Vec<String>) {
    magic_dns_for_node_with_containment(node, false, magic_domain, nameservers)
}

fn magic_dns_for_node_with_containment(
    node: &OverlayNode,
    self_contained: bool,
    magic_domain: Option<String>,
    nameservers: Vec<String>,
) -> (Option<String>, Vec<String>) {
    if node.temporary.is_some() || self_contained {
        (None, Vec::new())
    } else {
        (magic_domain, nameservers)
    }
}

/// One row of a pair that involves a temporary device.
///
/// - Two temporary devices never see each other.
/// - An allowed member's device sees the temporary device with an EMPTY
///   ingress grant: it admits none of the device's new flows, while replies
///   to the flows it opened itself still pass (the node's reply tracking).
/// - The temporary device sees an allowed member's device as an anonymous
///   transport peer (no peer `name`, `agent_id`, `supports_p2pctl`, or routes)
///   so inbound connections from the inviter continue working without exposing
///   the inviter's device inventory. A peer whose owner is unknown is withheld.
fn shape_temporary_pair(
    recipient: &OverlayNode,
    src: &OverlaySource,
    peer: &OverlayNode,
    peer_src: Option<&OverlaySource>,
    reachable: bool,
) -> Option<NetmapPeer> {
    // Both directions must understand timed admission/replies. Old runtimes
    // cannot silently ignore a deadline carried on an otherwise valid rule.
    if !recipient.supports_invite_deadlines || !peer.supports_invite_deadlines {
        return None;
    }
    match (&recipient.temporary, &peer.temporary) {
        (None, Some(mark)) => {
            if !mark.allows(src.owner_user_id, &src.role_ids) {
                return None;
            }
            let mut p = to_netmap_peer(peer, reachable);
            p.routes = Vec::new();
            p.ingress_rules = Some(Vec::new());
            p.ingress_rules_preview = None;
            Some(p)
        }
        (Some(mark), None) => {
            let ps = peer_src?;
            if !mark.allows(ps.owner_user_id, &ps.role_ids) {
                return None;
            }
            let mut p = to_netmap_peer(peer, reachable);
            p.name = String::new();
            p.agent_id = None;
            p.supports_p2pctl = false;
            p.routes = Vec::new();
            use meshharbor_remote_control::models::{OverlayRule, PortRange, ProtocolKind};
            let mut rules = Vec::new();
            for grant in &mark.feature_grants {
                if ps.owner_user_id != Some(grant.inviter_user_id)
                    && !ps.role_ids.iter().any(|r| grant.allow_role_ids.contains(r))
                {
                    continue;
                }
                // Missing deadline metadata never grants unbounded legacy access.
                let Some(deadline) = grant.access_until_ms else {
                    continue;
                };
                if deadline <= now_ms_truncated().timestamp_millis().max(0) as u64 {
                    continue;
                }
                let f = grant
                    .features
                    .unwrap_or_else(meshharbor_remote_control::models::DeviceAccessFeatures::all);
                let mut add = |low, high, proto| {
                    rules.push(OverlayRule {
                        expires_at_ms: Some(deadline),
                        cidr: format!("{}/32", recipient.overlay_ip),
                        port_range: PortRange { low, high },
                        proto,
                    })
                };
                if f.network {
                    add(1, u16::MAX, ProtocolKind::Any);
                } else {
                    for port in [
                        if f.ssh { mark.ssh_port } else { None },
                        if f.ssh {
                            Some(meshharbor_remote_control::models::ssh_limits::SERVICE_PORT)
                        } else {
                            None
                        },
                    ]
                    .into_iter()
                    .flatten()
                    {
                        if port != 0 {
                            add(port, port, ProtocolKind::Tcp);
                        }
                    }
                }
            }
            p.ingress_rules = Some(rules);
            p.ingress_rules_preview = None;
            Some(p)
        }
        _ => None,
    }
}

/// Structural fields come from the row; `reachable` is the caller's presence
/// verdict ([`reachability`] for peer lists; `true` for a node's OWN upsert —
/// the sender of a live WS message is reachable by construction).
///
/// This is the PERMISSIVE shape. Access control is applied by [`shape_peer`],
/// which decides whether a given recipient sees this peer at all and narrows
/// `routes` to the subset that recipient may install — `reachable` deliberately
/// stays a presence signal, because shipping `reachable: false` does not tear
/// down an already-installed peer (only a `removes` does).
fn to_netmap_peer(node: &OverlayNode, reachable: bool) -> NetmapPeer {
    NetmapPeer {
        node_id: node.id.unwrap_or_default(),
        overlay_ip: node.overlay_ip.clone(),
        name: node.name.clone(),
        wg_public_key: node.wg_public_key.clone(),
        // rc.135 — union the DIRECT LAN bucket with the trickled (srflx/relay)
        // bucket, LAN first, deduped. The relay trickle REPLACES `endpoints`,
        // so a node that allocated a relay would otherwise advertise no LAN
        // address and every peer would fall back to the relay path. Keeping
        // `lan_endpoints` separate and unioning here lets a same-subnet peer
        // always find the LAN candidate (field fix 2026-06-27).
        endpoints: union_endpoints(&node.lan_endpoints, &node.endpoints),
        // NAT-traversal Phase A — surface the join-time NIC bucket VERBATIM
        // (NOT unioned with the relay trickle). A globally-routable address in
        // here tells a peer this node's NIC holds a public IP, so it can be
        // dialed directly without STUN (the direct-to-public tier). It must stay
        // separate from `endpoints` because that union also carries coturn
        // relayed addresses, and on this fleet the coturn worker IPs are the
        // host public IPs — indistinguishable from a real public-on-NIC endpoint
        // in the union. Empty for a client that advertised no public endpoint.
        lan_endpoints: node.lan_endpoints.clone(),
        // NAT-traversal Phase B — surface the srflx bucket VERBATIM (its own
        // provenance, like `lan_endpoints`): a peer behind a different NAT dials
        // these to reach a 1:1/cone-NAT'd node directly. Empty until the node
        // gathers + trickles srflx (`rc:overlay.srflx`).
        srflx_endpoints: node.srflx_endpoints.clone(),
        // Phase C — surface the node's probed NAT type so a dialer can skip a
        // futile both-symmetric punch (VERBATIM, like srflx_endpoints).
        srflx_nat: node.srflx_nat.clone(),
        // Phase B — the measured capability vector behind the freshness
        // gate (stale ⇒ absent ⇒ consumers fall back to presence rules).
        caps: fresh_caps(node),
        // Dialer honesty — surface the node's raw-dial verdict VERBATIM
        // (`None` = pre-honesty agent; peers then keep legacy role inputs).
        udp_dialer_ok: node.udp_dialer_ok,
        relay_home: node.relay_home.clone(),
        // C4 stage 2 (PR-B) — surface the node's standing warm-leg address
        // (heartbeat-mirrored) so a single-relay dialer can dial this anchor
        // the moment its pair dies, without waiting for the per-pair relay
        // advert to crawl through a possibly-captured control WS.
        warm_relay_endpoint: node.warm_relay_endpoint.clone(),
        reachable,
        supports_quic: node.supports_quic,
        // Phase D — surface the node's single-relay capability so a peer only
        // picks single-relay when both ends advertise it (else both-allocate).
        supports_relay_single: node.supports_relay_single,
        // Phase D (DERP) — surface the node's DERP capability so a both-UDP-blocked
        // pair only picks DERP when both ends advertise it.
        supports_derp: node.supports_derp,
        // U2 — echo forced-DERP support (not surfaced pre-U2) + the
        // per-edge relay verdict. `relay_strategy` is the PERMISSIVE default
        // (`None` = client computes locally); the call sites that hold BOTH
        // the recipient and this peer's full node stamp it via
        // `server_relay_verdict`.
        supports_forced_derp: node.supports_forced_derp,
        // Phase A (overlay v3) — echo the floor capability so a pair is only
        // floored on DERP at birth when BOTH ends run the permanent mux.
        supports_derp_floor: node.supports_derp_floor,
        relay_strategy: None,
        prefer_relay_ms: None,
        backbone_only: false,
        // Data-probe — echo the peer's overlay-native-echo capability so
        // probers pick the engine echo over ICMP for capable peers.
        supports_overlay_echo: node.supports_overlay_echo,
        supports_p2pctl: node.supports_p2pctl,
        supports_org_relay: node.supports_org_relay,
        // Only routes the admin APPROVED and the device still ADVERTISES reach
        // peers (FR-97 P0b, `OverlayNode::effective_routes`): an approval
        // outlives a rejoin, so on its own it is not an offer. Once the
        // tenant's overlay ACL is enforcing, only the subset THIS recipient
        // may install (see `shape_peer`). `to_netmap_peer` keeps the permissive
        // default so every legacy call site is unchanged.
        routes: node.effective_routes(),
        // P3b-3 — expose the backing agent id (bridging overlay-node-id →
        // agents._id) so a controlling node can join this peer to a
        // daemon-originated tunnel flow and label it `ConnectionType::Tunnel`.
        // `None` for a tunnel-client node.
        agent_id: match &node.node_ref {
            NodeRef::Agent { agent_id } => Some(*agent_id),
            NodeRef::TunnelClient { .. } => None,
        },
        // P4 — the PERMISSIVE shape carries no ACL. `shape_peer` fills this in
        // (with `Some`, possibly empty) only when the tenant is enforcing;
        // leaving it `None` here is what makes an `off`/`warn` tenant's netmap
        // byte-identical to a pre-P4 server's.
        ingress_rules: None,
        ingress_rules_preview: None,
        kwg_pubkey: None,
        kwg_port: None,
        kwg_ip: None,
        reply_only_peer: false,
        allow_routed_replies: false,
        origin_exposure_epoch: None,
    }
}

/// Keep only well-formed IPv4 CIDR strings (`a.b.c.d/nn`, prefix ≤ 32) so a
/// malformed or malicious advertisement can't poison the stored/distributed
/// route set. (Phase 1.)
fn sanitize_cidrs(routes: Vec<String>) -> Vec<String> {
    routes
        .into_iter()
        .filter(|r| {
            let Some((ip, pfx)) = r.split_once('/') else {
                return false;
            };
            ip.parse::<std::net::Ipv4Addr>().is_ok() && pfx.parse::<u8>().is_ok_and(|p| p <= 32)
        })
        .collect()
}

/// `lan ∪ rest`, LAN first, order-preserving dedup.
fn union_endpoints(lan: &[String], rest: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lan.len() + rest.len());
    for ep in lan.iter().chain(rest.iter()) {
        if !out.contains(ep) {
            out.push(ep.clone());
        }
    }
    out
}

/// Symmetric per-pair key so both ends mint identical coturn creds.
/// The per-peer `unknown_role` line of netmap shaping fires for every peer
/// of every netmap build; one line per (source, peer) per
/// [`crate::business_isolation::UNKNOWN_ROLE_LOG_GAP`] says the same.
fn unknown_role_shaping_log_due(source: ObjectId, peer: &str) -> bool {
    // Both lines are `debug!`: with debug off, skip the hash and the lock.
    tracing::enabled!(tracing::Level::DEBUG)
        && crate::business_isolation::unknown_role_log_due(
            source,
            "netmap_peer",
            &[peer.to_owned()],
            std::time::Instant::now(),
        )
        .is_some()
}

pub fn pair_key(a: ObjectId, b: ObjectId) -> String {
    let (x, y) = (a.to_hex(), b.to_hex());
    if x <= y {
        format!("{x}:{y}")
    } else {
        format!("{y}:{x}")
    }
}

/// Strictly monotonic netmap epoch allocator. Seeds from wall-clock
/// milliseconds and advances by at least `+1` on every call so rapid
/// publications within the same millisecond never collide.
static LAST_NETMAP_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_epoch() -> u64 {
    let now_ms = now_ms_truncated().timestamp_millis().max(0) as u64;
    let mut cur = LAST_NETMAP_EPOCH.load(std::sync::atomic::Ordering::Acquire);
    loop {
        let next = now_ms.max(cur.saturating_add(1));
        match LAST_NETMAP_EPOCH.compare_exchange_weak(
            cur,
            next,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        ) {
            Ok(_) => return next,
            Err(observed) => cur = observed,
        }
    }
}

/// Overlay relay creds, pinned to ONE coturn worker for this pair.
///
/// The relay-to-relay leg must hairpin on a single worker — cross-worker
/// traffic drops under buildhost's dual-public-IP SNAT (the flakiness the QUIC
/// tunnel pinned around in rc.112). The agent's own deterministic pick
/// (`relay_link::pick_worker`) can't co-locate the two nodes because they
/// resolve `coturn.meshharbor.itachi.fans` to *different* IP sets per host. The broker
/// resolves it ONCE and picks one worker by `pair_key`, so its choice is
/// authoritative for both peers → guaranteed intra-worker hairpin. Falls back
/// to the hostname-based servers (pre-fix behaviour) with no TURN config or on
/// DNS failure.
async fn overlay_ice_servers(
    state: &NetworkState,
    pair_key: &str,
    charge_to: Option<ObjectId>,
    home_a: Option<&str>,
    home_b: Option<&str>,
    needs_tls: bool,
) -> Vec<IceServer> {
    overlay_ice_servers_with_ttl(state, pair_key, charge_to, home_a, home_b, None, needs_tls).await
}

/// C4 stage 1.5 — [`overlay_ice_servers`] with an optional credential-TTL
/// override. The WARM grant passes a long TTL (the cred timestamp bounds
/// the allocation's total life; the 600 s pair TTL killed every warm
/// allocation at the 10-minute mark); pair grants keep the config TTL.
///
/// `charge_to` — FR-115 P4b: the org that pays for this pair's relay, put
/// into the TURN username (`turn_creds::charged`) so coturn's statistics name
/// it. The region pick stays keyed by the bare `pair_key`.
async fn overlay_ice_servers_with_ttl(
    state: &NetworkState,
    pair_key: &str,
    charge_to: Option<ObjectId>,
    home_a: Option<&str>,
    home_b: Option<&str>,
    ttl_override: Option<u32>,
    needs_tls: bool,
) -> Vec<IceServer> {
    let principal = match charge_to {
        Some(org) => turn_creds::charged(pair_key, &org.to_hex()),
        None => pair_key.to_string(),
    };
    let region = sticky_pair_region(
        &state.turn_map,
        &state.relay_load,
        pair_key,
        home_a,
        home_b,
        needs_tls,
    );
    if region.is_some() {
        meshharbor_core::cluster::metrics::bump(
            &meshharbor_core::cluster::metrics::RELAY_REGION_PICK_TOTAL,
        );
    }
    let Some(turn_cfg) = state.turn_map.cfg_for(region.as_deref()) else {
        return turn_creds::ice_servers_for_with_ttl(&principal, None, ttl_override);
    };
    let servers = turn_creds::ice_servers_for_with_ttl(&principal, Some(turn_cfg), ttl_override);
    let Some((host, port)) = turn_cfg
        .urls
        .first()
        .and_then(|u| meshharbor_remote_control::turn_url::host_port(u))
    else {
        return servers;
    };
    let Some(ip) = resolve_pick_worker(&host, port, pair_key).await else {
        warn!(%host, "overlay relay: coturn DNS resolve failed; not pinning a worker");
        return servers;
    };
    let ip_s = ip.to_string();
    rewrite_ice_hosts(servers, &host, &ip_s)
}

/// Rewrite the coturn hostname to the pinned worker `ip` in every ICE URL —
/// EXCEPT `turns:` (TLS) URLs, which keep the hostname so the agent's TLS SNI +
/// certificate verification match coturn's DNS-only cert. Pinning the worker IP
/// is correct for the UDP tier (no TLS); on the TURNS/TCP tier an IP host makes
/// rustls verify a DNS cert against an IP literal → `NotValidForName` → the
/// handshake fails on the UDP-blocked corp VPNs that are the ONLY nets to reach
/// Tier 3. The same-worker hairpin for TURNS is restored separately via a
/// `&pin=` dial hint (rc.140); here we simply leave `turns:` hostnames intact.
fn rewrite_ice_hosts(servers: Vec<IceServer>, host: &str, ip: &str) -> Vec<IceServer> {
    servers
        .into_iter()
        .map(|mut s| {
            for u in s.urls.iter_mut() {
                if u.starts_with("turns:") {
                    // Keep the hostname for TLS SNI + cert verification, and
                    // append `&pin=<ip>` so the agent DIALS the pinned worker
                    // while still presenting the hostname coturn's cert matches
                    // (rc.140) — restores the same-worker hairpin over TURNS.
                    if !u.contains("pin=") {
                        let sep = if u.contains('?') { '&' } else { '?' };
                        u.push_str(&format!("{sep}pin={ip}"));
                    }
                    continue;
                }
                *u = u.replace(host, ip);
            }
            s
        })
        .collect()
}

/// `host:port` of a `turn:`/`turns:` url (strips scheme + `?query`), e.g.
/// `turn:coturn.meshharbor.itachi.fans:3478?transport=udp` → `coturn.meshharbor.itachi.fans:3478`.
/// `None` if there's no `host:port` pair.
fn turn_url_host_port(u: &str) -> Option<String> {
    let rest = u
        .strip_prefix("turns:")
        .or_else(|| u.strip_prefix("turn:"))?;
    let hp = rest.split('?').next()?;
    (!hp.is_empty() && hp.contains(':')).then(|| hp.to_string())
}

/// NAT-traversal Phase B — the STUN endpoints a joining node queries to gather
/// its server-reflexive candidates, derived from the configured coturn workers.
/// A coturn `turn:host:port` UDP listener also answers STUN Binding requests, so
/// each UDP `turn:` URL maps to a `stun:host:port`. `turns:` (TLS) and
/// `?transport=tcp` variants are skipped — plain STUN is UDP. Deduped.
/// If no UDP worker is available (including TLS-only/no authenticated TURN),
/// reuse the canonical public STUN list. Discovery does not require TURN auth.
fn stun_urls_from_turn(state: &NetworkState) -> Vec<String> {
    let urls = build_turn_config(&state.settings.turn)
        .map(|cfg| {
            let mut all = cfg.urls;
            for worker in cfg.workers {
                all.extend(worker);
            }
            all
        })
        .unwrap_or_default();
    stun_urls_from_turn_urls(&urls)
}

/// FR-124 — STUN/TURN for a session between two parties (each in its own
/// tenant): an end in a strict zone keeps only servers inside its zone's
/// countries, the same filter the overlay's relay grant applies. An unreadable
/// zone table keeps nothing (host candidates still connect a direct path).
///
/// FR-121 parity with `hub.rs::with_zone_stun`: when BOTH parties belong to
/// the SAME tenant AND resolve to the SAME logical zone (e.g. both `"cn"`),
/// prepend the operator-pinned STUN servers for that zone
/// (`MESHHARBOR__TURN__STUN_URLS`, e.g. `cn=stun:...`) AFTER strict country
/// filtering so same-zone `mh forward` tunnels behind NAT can still gather
/// server-reflexive candidates when out-of-zone TURN is withheld. Cross-tenant,
/// cross-zone, or unresolved sessions never receive pinned STUN.
pub(crate) async fn zone_filtered_ice(
    state: &NetworkState,
    parties: [(ObjectId, &meshharbor_remote_control::models::NodeRef); 2],
    servers: Vec<IceServer>,
) -> Vec<IceServer> {
    let same_tenant = parties[0].0 == parties[1].0;
    let mut party_policies: [Option<(bool, std::collections::HashSet<String>, Option<String>)>; 2] =
        [None, None];
    for (idx, (tenant_id, node_ref)) in parties.into_iter().enumerate() {
        let snap = crate::network_zones::TenantZoneSnapshot::load(state, tenant_id).await;
        if snap.read_failed {
            return Vec::new();
        }
        if !snap.has_zones() {
            continue;
        }
        let policy = snap.ice_policy_for(snap.resolve_ref(state, tenant_id, node_ref).await);
        party_policies[idx] = Some((policy.strict, policy.allowed_countries, policy.zone));
    }
    let configured = configured_stun_urls(state);
    apply_zone_ice_policies(same_tenant, &party_policies, &configured, servers, |u, allowed| {
        crate::network_zones::url_matches_countries(state, u, allowed)
    })
}

/// Target-only zone ICE filtering for platform superadmin cross-tenant SSH/SFTP
/// bridges (mirroring Remote Control `viewer_zone_ice`): enforces the target
/// device's own tenant zone residency strictly (fail-closed on DB read failure)
/// without letting the superadmin management device's home-tenant strict zone
/// strip out the STUN/TURN servers required to reach an overseas cross-tenant
/// target.
pub(crate) async fn zone_filtered_ice_for_target(
    state: &NetworkState,
    target_tenant_id: ObjectId,
    target_agent_id: ObjectId,
    servers: Vec<IceServer>,
) -> Vec<IceServer> {
    let snap = crate::network_zones::TenantZoneSnapshot::load(state, target_tenant_id).await;
    if snap.read_failed {
        return Vec::new();
    }
    if !snap.has_zones() {
        return servers;
    }
    let node_ref = meshharbor_remote_control::models::NodeRef::Agent {
        agent_id: target_agent_id,
    };
    let policy = snap.ice_policy_for(snap.resolve_ref(state, target_tenant_id, &node_ref).await);
    let configured = configured_stun_urls(state);
    apply_zone_ice_policies(
        false,
        &[None, Some((policy.strict, policy.allowed_countries, policy.zone))],
        &configured,
        servers,
        |u, allowed| crate::network_zones::url_matches_countries(state, u, allowed),
    )
}

fn apply_zone_ice_policies<F>(
    same_tenant: bool,
    party_policies: &[Option<(bool, std::collections::HashSet<String>, Option<String>)>; 2],
    configured_stun: &[(Option<String>, String)],
    mut servers: Vec<IceServer>,
    mut url_matches: F,
) -> Vec<IceServer>
where
    F: FnMut(&str, &std::collections::HashSet<String>) -> bool,
{
    let mut party_zones: [Option<String>; 2] = [None, None];
    for (idx, entry) in party_policies.iter().enumerate() {
        if let Some((strict, allowed_countries, zone)) = entry {
            if *strict {
                let mut filtered = Vec::with_capacity(servers.len());
                for mut srv in servers {
                    srv.urls.retain(|u| url_matches(u, allowed_countries));
                    if !srv.urls.is_empty() {
                        filtered.push(srv);
                    }
                }
                servers = filtered;
            }
            party_zones[idx] = zone.clone();
        }
    }
    if let Some(zone) = shared_tenant_zone_for_pinned_stun(same_tenant, &party_zones) {
        servers = prepend_zone_pinned_stun(configured_stun, zone, servers);
    }
    servers
}

/// Only same-tenant parties resolving to the identical zone label share a zone
/// namespace for operator-pinned STUN insertion; equal zone IDs across distinct
/// tenants can carry different country policies and must never be conflated.
fn shared_tenant_zone_for_pinned_stun(
    same_tenant: bool,
    party_zones: &[Option<String>; 2],
) -> Option<&str> {
    if !same_tenant {
        return None;
    }
    match party_zones {
        [Some(z0), Some(z1)] if z0 == z1 => Some(z0.as_str()),
        _ => None,
    }
}

fn prepend_zone_pinned_stun(
    configured: &[(Option<String>, String)],
    zone: &str,
    mut servers: Vec<IceServer>,
) -> Vec<IceServer> {
    let have: std::collections::HashSet<String> = servers
        .iter()
        .flat_map(|s| s.urls.iter().cloned())
        .collect();
    let urls: Vec<String> = configured_stun_for_zone(configured, Some(zone), true)
        .into_iter()
        .filter(|u| !have.contains(u))
        .collect();
    if !urls.is_empty() {
        servers.insert(
            0,
            IceServer {
                urls,
                username: None,
                credential: None,
            },
        );
    }
    servers
}

fn filter_ice_for_allowed_countries(
    state: &NetworkState,
    servers: Vec<IceServer>,
    allowed_countries: &std::collections::HashSet<String>,
) -> Vec<IceServer> {
    let mut out = Vec::with_capacity(servers.len());
    for mut srv in servers {
        srv.urls
            .retain(|u| crate::network_zones::url_matches_countries(state, u, allowed_countries));
        if !srv.urls.is_empty() {
            out.push(srv);
        }
    }
    out
}

/// `turn.stun_urls` parsed: `(zone id, url)`, zone `None` for a global entry.
/// Only `stun:` URLs are kept (a `turn:` here would be a TURN server nobody
/// holds credentials for); an entry with an empty zone tag is dropped rather
/// than read as global, since that is a typo, not an intent. Order kept,
/// duplicates dropped.
fn parse_configured_stun_urls(raw: &str) -> Vec<(Option<String>, String)> {
    meshharbor_remote_control::turn_creds::parse_zone_stun_urls(raw)
}

fn configured_stun_urls(state: &NetworkState) -> Vec<(Option<String>, String)> {
    state
        .settings
        .turn
        .stun_urls
        .as_deref()
        .map(parse_configured_stun_urls)
        .unwrap_or_default()
}

/// The configured entries a node in `zone` may use: global ones (unless
/// `pinned_only`) and those pinned to its zone.
fn configured_stun_for_zone(
    cfg: &[(Option<String>, String)],
    zone: Option<&str>,
    pinned_only: bool,
) -> Vec<String> {
    cfg.iter()
        .filter(|(z, _)| match z {
            None => !pinned_only,
            Some(z) => Some(z.as_str()) == zone,
        })
        .map(|(_, u)| u.clone())
        .collect()
}

fn prepend_unique(mut first: Vec<String>, rest: Vec<String>) -> Vec<String> {
    for u in rest {
        if !first.contains(&u) {
            first.push(u);
        }
    }
    first
}

/// FR-124 — the recipient's own `/derp` posture for its netmap: a node in a
/// strict zone that does not hold the centre opens no `/derp` socket. An
/// unreadable zone table changes nothing here (the rows and the relay's ACL
/// already fail closed; withdrawing the floor fleet-wide on a read blip would
/// not).
fn central_relay_denied_for(node: &OverlayNode, lines: &business_isolation::Lines) -> bool {
    !lines.restricted_read_failed
        && lines.has_network_zones()
        && !lines.network_zones.node_central_relay_allowed_sync(node)
}

fn stun_policy_for_node(
    state: &NetworkState,
    node: &OverlayNode,
    lines: &business_isolation::Lines,
) -> (Vec<String>, bool) {
    if lines.restricted_read_failed {
        return (Vec::new(), true);
    }
    let configured = configured_stun_urls(state);
    if !lines.has_network_zones() {
        return (
            prepend_unique(
                configured_stun_for_zone(&configured, None, false),
                stun_urls_from_turn(state),
            ),
            false,
        );
    }
    let resolution = lines.network_zones.resolve_node_sync(node);
    let zone_id = match resolution {
        meshharbor_remote_control::models::DeviceZoneResolution::Resolved(z) => Some(z.id.clone()),
        _ => None,
    };
    let policy = lines.network_zones.ice_policy_for(resolution);
    if !policy.strict {
        return (
            prepend_unique(
                configured_stun_for_zone(&configured, zone_id.as_deref(), false),
                stun_urls_from_turn(state),
            ),
            false,
        );
    }
    let mut turn_urls: Vec<String> = build_turn_config(&state.settings.turn)
        .map(|cfg| cfg.urls)
        .unwrap_or_default();
    for cfg in state.turn_map.regions.values() {
        turn_urls.extend(cfg.urls.iter().cloned());
    }
    let mut candidates = Vec::new();
    for u in &turn_urls {
        if u.starts_with("turns:") || u.contains("transport=tcp") {
            continue;
        }
        if let Some(hp) = turn_url_host_port(u) {
            let stun = format!("stun:{hp}");
            if !candidates.contains(&stun) {
                candidates.push(stun);
            }
        }
    }
    for u in configured_stun_for_zone(&configured, None, false) {
        if !candidates.contains(&u) {
            candidates.push(u);
        }
    }
    candidates.retain(|u| {
        crate::network_zones::url_matches_countries(state, u, &policy.allowed_countries)
    });
    // A zone-pinned entry is the operator's explicit assignment, so it skips
    // the country filter. That filter cannot express "this zone only": it
    // judges a host by its country, and a zone that declares none borrows its
    // gateways' (field: the CN gateway reads HK; before
    // `zone_infra_countries`, that made every HK host "inside" the CN zone).
    (
        prepend_unique(
            candidates,
            configured_stun_for_zone(&configured, zone_id.as_deref(), true),
        ),
        true,
    )
}

pub async fn on_agent_policy_changed(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    reason: &str,
) {
    // Callers (`set_zone_assignment`, `agent_self`, `fleet::socket` IP roam)
    // already committed `bump_zone_revision` when effective authorization
    // changed; pass `bump_revision = false` to avoid double-bumping `auth_revision`.
    publish_and_refan_tenant_authority_for_agent(state, tenant_id, false, reason, Some(agent_id))
        .await;
    repush_full_netmap_for_agent(state, tenant_id, agent_id).await;
}

/// Zoned agent `hello` policy synchronization: coalesces tenant-wide authority
/// refans on `(tenant_id, committed_auth_revision)` when `force_refan == false`
/// (e.g. concurrent cold reconnects on the same unchanged revision), while
/// still executing an immediate full refan when `force_refan == true` (the
/// agent's effective zone/policy actually flipped).
///
/// Returns `true` iff both the tenant authority refan (or clean coalescing) AND
/// targeted netmap refresh succeeded so callers only record completion after
/// verified delivery.
pub async fn on_agent_zoned_hello_policy_sync(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    force_refan: bool,
) -> bool {
    let (_, refan_ok) = publish_and_refan_tenant_authority_inner(
        state,
        tenant_id,
        false,
        "zone_policy",
        Some(agent_id),
        !force_refan,
    )
    .await;
    let repush_ok = repush_full_netmap_for_agent_checked(state, tenant_id, agent_id).await;
    refan_ok && repush_ok
}

pub async fn on_tenant_zones_changed(state: &NetworkState, tenant_id: ObjectId) {
    // `set_network_zones` already committed both `zone_revision` and `auth_revision`.
    publish_and_refan_tenant_authority(state, tenant_id, false, "network_zones_updated").await;
    repush_full_netmap_for_tenant(state, tenant_id).await;
}

/// Cohort-wide data hoisted once per tenant-wide full-netmap repush (`P2-12`).
struct PreloadedTenantRepush {
    peer_sources: HashMap<ObjectId, OverlaySource>,
    join_blocks: meshharbor_remote_control::models::BlockList,
    offline_caps: (Vec<String>, Option<u64>, Option<u64>),
    name_projections: HashMap<ObjectId, (String, Option<i64>)>,
    containment: TenantContainment,
}

async fn load_name_projections_for_network(
    state: &NetworkState,
    tenant_id: ObjectId,
    network_id: ObjectId,
) -> HashMap<ObjectId, (String, Option<i64>)> {
    let Ok(rows) = sqlx::query(
        "SELECT id, name, name_sync_revision \
         FROM overlay_nodes \
         WHERE tenant_id = $1 AND network_id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(network_id)
    .fetch_all(state.core.db.pool())
    .await
    else {
        return HashMap::new();
    };
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        if let (Ok(id), Ok(name)) = (row.try_get::<ObjectId, _>("id"), row.try_get::<String, _>("name")) {
            let rev: Option<i64> = row.try_get("name_sync_revision").ok().flatten();
            map.insert(id, (name, rev));
        }
    }
    map
}

#[allow(clippy::too_many_arguments)]
async fn repush_node_full_netmap_checked(
    state: &NetworkState,
    network: &meshharbor_remote_control::models::OverlayNetwork,
    all: &[OverlayNode],
    reach: &HashMap<ObjectId, bool>,
    lines: &business_isolation::Lines,
    magic_domain: Option<String>,
    nameservers: Vec<String>,
    self_node: &OverlayNode,
    preloaded: Option<&PreloadedTenantRepush>,
) -> bool {
    let owned_peer_sources;
    let peer_sources = match preloaded {
        Some(p) => &p.peer_sources,
        None => match try_resolve_peer_sources_batch(state, self_node.tenant_id, all).await {
            Ok(map) => {
                owned_peer_sources = map;
                &owned_peer_sources
            }
            Err(e) => {
                warn!(
                    tenant_id = %self_node.tenant_id,
                    node = %self_node.name,
                    %e,
                    "overlay: batched peer source/role lookup failed during full-netmap repush; preserving existing client netmap"
                );
                return false;
            }
        },
    };
    let owned_containment;
    let containment = match preloaded {
        Some(p) => &p.containment,
        None => match load_tenant_containment(state, self_node.tenant_id).await {
            Ok(map) => {
                owned_containment = map;
                &owned_containment
            }
            Err(e) => {
                warn!(
                    tenant_id = %self_node.tenant_id,
                    node = %self_node.name,
                    %e,
                    "overlay: containment lookup failed during full-netmap repush; preserving existing client netmap"
                );
                return false;
            }
        },
    };
    let self_fact = containment_fact_for(self_node, containment);
    let ShapedNetmap { peers, .. } = shape_full_netmap_with_preloaded(
        state,
        self_node,
        all,
        reach,
        Some(lines),
        Some(peer_sources),
        None,
        Some(containment),
    )
    .await;
    let (magic_domain, nameservers) =
        magic_dns_for_node_with_containment(self_node, self_fact.contained, magic_domain, nameservers);
    let owned_blocks;
    let join_blocks = match preloaded {
        Some(p) => &p.join_blocks,
        None => {
            owned_blocks = state.overlay_networks.block_list(network).await;
            &owned_blocks
        }
    };
    let self_name_projection = match preloaded {
        Some(p) => self_node
            .id
            .and_then(|id| p.name_projections.get(&id).cloned()),
        None => state
            .overlay_nodes
            .name_projection(self_node)
            .await
            .ok()
            .flatten(),
    };
    let relay_probe_targets = crate::org_relay::probe_targets(state, self_node, Some(lines)).await;
    let backbone_probe_targets = if self_fact.contained {
        Vec::new()
    } else {
        match crate::org_relay::try_backbone_probe_targets(state, self_node, Some(lines)).await {
            Ok(targets) => targets,
            Err(_) => return false,
        }
    };
    let (stun_urls, strict_stun) = stun_policy_for_node(state, self_node, lines);
    let (offline_cap_keys, offline_caps_not_before_ms, offline_max_age_s) = match preloaded {
        Some(p) => p.offline_caps.clone(),
        None => offline_cap_netmap_fields(state, self_node.tenant_id).await,
    };
    let epoch = next_epoch();
    let sent = send_to_node_checked(
        state,
        self_node,
        ServerMsg::OverlayNetmap {
            org_relay_discovery: true,
            path_trial_v1: true,
            self_ip: self_node.overlay_ip.clone(),
            network: OverlayNetworkInfo {
                cidr: join_blocks
                    .cidr_for_ip(&self_node.overlay_ip)
                    .unwrap_or(&network.cidr)
                    .to_string(),
                cidrs: join_blocks.cidrs().to_vec(),
                org_relay_fallback_v1: true,
                org_relay_loss_v1: true,
                path_quality_v1: state.path_quality.mode() != crate::path_quality::Mode::Off,
                mtu: network.mtu,
                magic_domain,
                nameservers,
                self_name: self_name_projection
                    .as_ref()
                    .map(|(name, _)| name.clone())
                    .filter(|name| !name.is_empty()),
                self_node_id: self_node.id,
                self_name_revision: self_name_projection
                    .as_ref()
                    .and_then(|(_, revision)| *revision)
                    .map(|revision| revision.to_string()),
                stun_urls,
                strict_stun,
                central_relay_denied: central_relay_denied_for(self_node, lines),
                relay_probe_targets,
                backbone_probe_targets,
                auth_revision: network.auth_revision.max(1),
                network_id: network.id,
                offline_cap_keys,
                offline_caps_not_before_ms,
                offline_max_age_s,
                self_receive_only: self_fact.contained,
            },
            peers,
            epoch,
        },
        true,
    )
    .await;
    if sent {
        crate::service_registry::push_service_map_for_node(state, self_node).await;
    }
    sent
}

fn schedule_backbone_probe_refresh_retry(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) {
    static RETRY_INFLIGHT: std::sync::LazyLock<
        dashmap::DashSet<(String, ObjectId, ObjectId)>,
    > = std::sync::LazyLock::new(dashmap::DashSet::new);
    let key = (state.pod.origin(), tenant_id, agent_id);
    if !RETRY_INFLIGHT.insert(key.clone()) {
        return;
    }
    let retry_state = state.clone();
    tokio::spawn(async move {
        let mut delay_ms: u64 = 500;
        for _ in 0..6 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            if retry_state.fleet.rc_hub.agent_org(agent_id) != Some(tenant_id) {
                break;
            }
            if repush_full_netmap_for_agent_checked(&retry_state, tenant_id, agent_id).await {
                break;
            }
            delay_ms = (delay_ms * 2).min(8000);
        }
        RETRY_INFLIGHT.remove(&key);
    });
}

/// Checked variant of [`repush_full_netmap_for_agent`]: refreshes authoritative
/// `backbone_offers` and pushes a full `OverlayNetmap` when `agent_id` is
/// connected on THIS pod, returning `false` on transient DB/policy read or
/// enqueue failures so callers can retain dirty state and retry.
pub async fn repush_full_netmap_for_agent_checked(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) -> bool {
    if state.fleet.rc_hub.agent_org(agent_id) != Some(tenant_id) {
        return true;
    }
    let network = match find_overlay_network_cached(state, tenant_id).await {
        Ok(Some(n)) => n,
        Ok(None) => return true,
        Err(_) => return false,
    };
    let Some(network_id) = network.id else {
        return true;
    };
    let self_node = match state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await
    {
        Ok(Some(n)) => n,
        Ok(None) => return true,
        Err(_) => return false,
    };
    let Ok(all) = state
        .overlay_nodes
        .list_active_in_network(tenant_id, network_id)
        .await
    else {
        return false;
    };
    let iso = business_isolation::mode(state);
    let lines = business_isolation::lines(state, iso, tenant_id).await;
    if lines.restricted_read_failed
        || (lines.roles_read_failed && iso == business_isolation::Mode::Enforce)
    {
        warn!(
            %tenant_id,
            %agent_id,
            restricted_read_failed = lines.restricted_read_failed,
            roles_read_failed = lines.roles_read_failed,
            "overlay: policy read failed during full-netmap repush; preserving existing client netmap"
        );
        return false;
    }
    let reach = reachability(state, &all).await;
    let (magic_domain, nameservers) = if self_node.temporary.is_some() {
        magic_dns_for_node(&self_node, None, Vec::new())
    } else {
        match state
            .core
            .control_cache
            .tenants
            .get_or_load(&tenant_id, || async {
                state.tenants.find_by_id(tenant_id).await.map(Arc::new)
            })
            .await
        {
            Ok(t) => magic_dns_for_node(
                &self_node,
                t.settings.magic_dns_domain.clone(),
                t.settings.magic_dns_nameservers.clone(),
            ),
            Err(_) => return false,
        }
    };
    repush_node_full_netmap_checked(
        state,
        &network,
        &all,
        &reach,
        &lines,
        magic_domain,
        nameservers,
        &self_node,
        None,
    )
    .await
}

/// Push an updated full `OverlayNetmap` to a live agent node when its own
/// zone assignment / IP policy flips, so its `stun_urls`, `strict_stun`,
/// `relay_probe_targets`, and `peers` reconcile immediately without restart.
pub async fn repush_full_netmap_for_agent(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) {
    let _ = repush_full_netmap_for_agent_checked(state, tenant_id, agent_id).await;
}

/// Push an updated full `OverlayNetmap` to all live overlay nodes in `tenant_id`
/// when `OverlayNetwork.zones` changes. Hoists cohort-wide reads (`peer_sources`,
/// `block_list`, `name_projections`, `offline_caps`) once outside the per-node
/// loop (`P2-12`).
pub async fn repush_full_netmap_for_tenant(state: &NetworkState, tenant_id: ObjectId) {
    if !repush_full_netmap_for_tenant_checked(state, tenant_id).await {
        warn!(%tenant_id, "overlay: incomplete tenant full-netmap refresh");
    }
}

async fn repush_full_netmap_for_tenant_checked(state: &NetworkState, tenant_id: ObjectId) -> bool {
    let network = match find_overlay_network_cached(state, tenant_id).await {
        Ok(Some(network)) => network,
        Ok(None) => return true,
        Err(_) => return false,
    };
    let Some(network_id) = network.id else {
        return false;
    };
    let now = now_ms_truncated();
    let Ok(all) = state
        .overlay_nodes
        .list_active_in_network(tenant_id, network_id)
        .await
    else {
        return false;
    };
    let all: Vec<_> = all
        .into_iter()
        .filter(|n| n.is_key_authorized_at(now))
        .collect();
    if all.is_empty() {
        return true;
    }
    let iso = business_isolation::mode(state);
    let lines = business_isolation::lines(state, iso, tenant_id).await;
    if lines.restricted_read_failed
        || (lines.roles_read_failed && iso == business_isolation::Mode::Enforce)
    {
        return false;
    }
    let reach = reachability(state, &all).await;
    let peer_sources = match try_resolve_peer_sources_batch(state, tenant_id, &all).await {
        Ok(map) => map,
        Err(e) => {
            warn!(
                %tenant_id,
                %e,
                "overlay: batched peer source/role lookup failed during tenant full-netmap repush; preserving existing client netmaps"
            );
            return false;
        }
    };
    let containment = match load_tenant_containment(state, tenant_id).await {
        Ok(map) => map,
        Err(e) => {
            warn!(
                %tenant_id,
                %e,
                "overlay: containment lookup failed during tenant full-netmap repush; preserving existing client netmaps"
            );
            return false;
        }
    };
    let preloaded = PreloadedTenantRepush {
        peer_sources,
        join_blocks: state.overlay_networks.block_list(&network).await,
        offline_caps: offline_cap_netmap_fields(state, tenant_id).await,
        name_projections: load_name_projections_for_network(state, tenant_id, network_id).await,
        containment,
    };
    let (magic_domain, nameservers) = match state
        .core
        .control_cache
        .tenants
        .get_or_load(&tenant_id, || async {
            state.tenants.find_by_id(tenant_id).await.map(Arc::new)
        })
        .await
    {
        Ok(t) => (
            t.settings.magic_dns_domain.clone(),
            t.settings.magic_dns_nameservers.clone(),
        ),
        Err(_) => return false,
    };
    let mut delivered = true;
    for node in &all {
        // Heartbeat freshness shapes the peer list. A connected local socket
        // must still receive the new authority even if its heartbeat is late.
        let connected = match node.node_ref {
            NodeRef::Agent { agent_id } => {
                state.fleet.rc_hub.agent_org(agent_id) == Some(tenant_id)
            }
            NodeRef::TunnelClient { tunnel_client_id } => {
                state.overlay_nodes_by_id.contains_key(&tunnel_client_id)
            }
        };
        if connected
            && matches!(node.status, AgentStatus::Online)
            && !repush_node_full_netmap_checked(
                state,
                &network,
                &all,
                &reach,
                &lines,
                magic_domain.clone(),
                nameservers.clone(),
                node,
                Some(&preloaded),
            )
            .await
        {
            warn!(%tenant_id, node_id = ?node.id, "overlay: full-netmap delivery failed");
            delivered = false;
        }
    }
    delivered
}

/// Pure core of [`stun_urls_from_turn`] — testable without an `AppState`.
fn stun_urls_from_turn_urls(turn_urls: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for u in turn_urls {
        if u.starts_with("turns:") || u.contains("transport=tcp") {
            continue;
        }
        let Some(hp) = turn_url_host_port(u) else {
            continue;
        };
        let stun = format!("stun:{hp}");
        if !out.contains(&stun) {
            out.push(stun);
        }
    }
    if out.is_empty() {
        turn_creds::default_stun_servers()
            .into_iter()
            .flat_map(|server| server.urls)
            .collect()
    } else {
        out
    }
}

/// Short-TTL process cache of resolved coturn worker IP sets, keyed by host
/// (one entry per region's coturn hostname).
///
/// The relay pin MUST be identical for BOTH ends of a pair — they co-locate on
/// one coturn worker so the relay-to-relay leg is an intra-worker hairpin
/// (cross-worker traffic drops under buildhost's dual-public-IP SNAT). But
/// `lookup_host` can return a rotating subset/order per call, so two grants for
/// the same pair seconds apart could resolve **different-sized** IP sets and
/// `pick_worker_fnv1a` (FNV `% len`) would then pick DIFFERENT workers — exactly
/// the field split (DEVBOX on one worker, the VPN'd peer on another → 100% loss).
/// Resolving ONCE and caching for a short TTL makes every grant in the window
/// share one stable set → one pin. On a transient resolve failure we reuse the
/// last-good set rather than emit an unpinned grant that would round-robin the
/// pair apart. (Both peers of a pair land on the SAME pod — the front LB
/// hashes on tenant — so this process cache is authoritative per pair.)
/// host → (resolved-at, worker IPs) — one entry per region's coturn hostname.
type WorkerSets = std::collections::HashMap<String, (Instant, Vec<IpAddr>)>;
static WORKER_SET_CACHE: Mutex<Option<WorkerSets>> = Mutex::new(None);
const WORKER_SET_TTL: Duration = Duration::from_secs(300);

/// Resolve a coturn host's worker IPs through [`WORKER_SET_CACHE`] so the pin
/// is stable across grants. Returns the cached set while fresh; otherwise
/// resolves, caches, and returns; on resolve failure reuses the host's
/// last-good set (empty only before its first successful resolve).
async fn resolve_workers_cached(host: &str, port: u16) -> Vec<IpAddr> {
    {
        let mut guard = WORKER_SET_CACHE.lock().unwrap();
        let cache = guard.get_or_insert_with(Default::default);
        if let Some((at, ips)) = cache.get(host)
            && at.elapsed() < WORKER_SET_TTL
            && !ips.is_empty()
        {
            return ips.clone();
        }
    }
    let mut ips: Vec<IpAddr> = match lookup_host((host, port)).await {
        Ok(addrs) => addrs.map(|s| s.ip()).collect(),
        Err(_) => Vec::new(),
    };
    ips.sort();
    ips.dedup();
    let mut guard = WORKER_SET_CACHE.lock().unwrap();
    let cache = guard.get_or_insert_with(Default::default);
    if !ips.is_empty() {
        cache.insert(host.to_string(), (Instant::now(), ips.clone()));
        return ips;
    }
    // Transient resolve failure: reuse the last-good set (even if past TTL) so a
    // DNS blip doesn't unpin grants and split pairs across workers.
    cache
        .get(host)
        .map(|(_, ips)| ips.clone())
        .unwrap_or_default()
}

/// Sticky per-pair relay region. A re-grant inside the TTL reuses the prior
/// choice even if a probe report moved a home meanwhile — the worker pin and
/// the region must stay stable for a LIVE pair, or its two ends land on
/// different PoPs and the relay carries nothing. TTL-expired entries recompute
/// (a dead pair's next establishment cycle may then move regions).
const PAIR_REGION_TTL: Duration = Duration::from_secs(600);
/// pair_key → (chosen region, decided-at). `None` region = the default.
type PairRegions = std::collections::HashMap<String, (Option<String>, Instant)>;
static PAIR_REGION_CACHE: Mutex<Option<PairRegions>> = Mutex::new(None);

fn sticky_pair_region(
    map: &meshharbor_remote_control::turn_creds::TurnMap,
    load: &meshharbor_remote_control::turn_creds::RelayLoadMap,
    pair_key: &str,
    home_a: Option<&str>,
    home_b: Option<&str>,
    needs_tls: bool,
) -> Option<String> {
    if !map.enabled {
        return None;
    }
    let mut guard = PAIR_REGION_CACHE.lock().unwrap();
    let cache = guard.get_or_insert_with(Default::default);
    if let Some((region, at)) = cache.get(pair_key)
        && at.elapsed() < PAIR_REGION_TTL
    {
        return region.clone();
    }
    // Opportunistic sweep so dead pairs don't accrete on a long-lived pod.
    if cache.len() > 2048 {
        cache.retain(|_, (_, at)| at.elapsed() < PAIR_REGION_TTL);
    }
    let region = turn_creds::select_pair_region(map, load, home_a, home_b, pair_key, needs_tls);
    cache.insert(pair_key.to_string(), (region.clone(), Instant::now()));
    region
}

/// Resolve `host` (cached, stable) and pick one IPv4 worker, indexed by
/// `pair_key`. Both ends of a pair get the identical result → intra-worker
/// hairpin.
async fn resolve_pick_worker(host: &str, port: u16, pair_key: &str) -> Option<IpAddr> {
    let ips = resolve_workers_cached(host, port).await;
    // Both peers of a pair share the `pair_key`, and the broker hands them
    // the SAME single result, so they co-locate. The pick is the ONE shared
    // `remote_control::worker_pick` implementation (invariant I6) — the
    // overlay client computes its own fallback pick with the same fn.
    pick_worker_fnv1a(pair_key, ips)
}

#[cfg(test)]
mod tests {
    use super::*;

    // `overlay_ip` and its inverse `overlay_host` now live in
    // `meshharbor_remote_control::models` (the free pool needs the inverse, and
    // the model crate is shared with `services` and the agent). Their tests —
    // including the round-trip that pins the two together — moved with them.

    /// A node row with just enough shape for `to_netmap_peer`.
    fn node(name: &str, ip: &str) -> OverlayNode {
        let now = now_ms_truncated();
        OverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            temporary: None,
            id: Some(ObjectId::parse_str("507f1f77bcf86cd799439011").unwrap()),
            tenant_id: ObjectId::new(),
            node_ref: NodeRef::Agent {
                agent_id: ObjectId::new(),
            },
            network_id: ObjectId::new(),
            machine_id: "machine".into(),
            name: name.into(),
            overlay_ip: ip.into(),
            wg_public_key: "cHVia2V5".into(),
            key_epoch: 0,
            retired_wg_keys: vec![],
            key_issued_at: Some(now),
            key_ttl_secs: None,
            key_expires_at: None,
            key_revoked_at: None,
            reauth_required: false,
            endpoints: vec!["1.2.3.4:1234".into()],
            lan_endpoints: vec!["192.168.1.5:41641".into()],
            srflx_endpoints: vec!["5.6.7.8:5678".into()],
            srflx_nat: Some("cone".into()),
            caps: None,
            caps_measured_at: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: true,
            supports_relay_single: true,
            supports_derp: true,
            supports_forced_derp: true,
            supports_server_relay_strategy: false,
            supports_derp_floor: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            advertised_routes: vec![],
            approved_routes: vec![],
            is_exit_node: false,
            routes_zone: None,
            route_offer_withheld: None,
            status: AgentStatus::Online,
            last_seen_at: now,
            applied_auth_revision: 0,
            applied_netmap_epoch: 0,
            applied_auth_at: None,
            vpn_role: Default::default(),
            vpn_region: None,
            vpn_region_label: None,
            vpn_public_host: None,
            vpn_flow_port: None,
            vpn_endpoints: vec![],
            vpn_node_secret_config: None,
            vpn_traffic_multiplier: 1.0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    /// The leave path fans THIS shape. `reachable = false` is what makes a
    /// receiving peer render the row `offline` (`online: np.reachable`) and
    /// stop dialing it (`peer_config_from_netmap` drops unreachable peers) —
    /// instead of the row vanishing, which is what a `removes` delta did.
    #[test]
    fn leave_upsert_is_the_same_row_marked_unreachable() {
        let n = node("corplap-3-wsl", "100.64.0.7");
        let peer = to_netmap_peer(&n, false);

        assert!(
            !peer.reachable,
            "a node that just left must not be dialable"
        );
        // Identity must survive, or the receiver can't match it to the row it
        // already holds and the delta silently creates a duplicate/no-op.
        assert_eq!(peer.node_id, n.id.unwrap());
        assert_eq!(peer.overlay_ip, "100.64.0.7");
        assert_eq!(peer.name, "corplap-3-wsl");
        assert_eq!(peer.wg_public_key, "cHVia2V5");
    }

    /// FR-97 P0b — an approval outlives a rejoin, so on its own it is not an
    /// offer. A node that stopped advertising its `/0` (the operator turned
    /// the exit off, or the device found it cannot NAT) stops being an exit in
    /// its peers' netmaps at the next fan, while its other approved routes keep
    /// flowing; the exit returns by itself when the offer does.
    #[test]
    fn only_approved_routes_the_node_still_advertises_reach_peers() {
        let mut n = node("exit", "100.64.0.9");
        n.is_exit_node = true;
        n.approved_routes = vec!["10.1.0.0/24".into(), "0.0.0.0/0".into()];
        n.advertised_routes = vec!["10.1.0.0/24".into()];
        assert_eq!(
            to_netmap_peer(&n, true).routes,
            vec!["10.1.0.0/24".to_string()],
            "a /0 the device no longer offers must not reach a single peer"
        );

        n.advertised_routes.push("0.0.0.0/0".into());
        assert_eq!(
            to_netmap_peer(&n, true).routes,
            vec!["10.1.0.0/24".to_string(), "0.0.0.0/0".to_string()],
            "the offer is back, and the stored approval with it"
        );

        n.approved_routes.clear();
        assert!(
            to_netmap_peer(&n, true).routes.is_empty(),
            "an offer the admin never approved reaches no one either"
        );
    }

    /// FR-97 P0b — under an enforcing ACL, a peer visible ONLY through a
    /// subnet grant is withheld once the device stops offering that subnet. The
    /// ACL grants from the same offered set the netmap fans; an approval the
    /// device withdrew must not keep the gateway visible.
    #[test]
    fn an_enforcing_acl_grants_only_what_the_peer_still_offers() {
        use meshharbor_remote_control::models::{
            OverlayRule, OverlaySelector, OverlayTarget, PortRange, ProtocolKind,
        };
        let now = now_ms_truncated();
        let acl = AclCtx {
            mode: OverlayAclMode::Enforce,
            policies: vec![OverlayPolicy {
                id: None,
                tenant_id: ObjectId::new(),
                name: "the lab subnet".into(),
                enabled: true,
                sources: vec![OverlaySelector::AllNodes],
                via: vec![OverlayTarget::AllNodes],
                // Covers the subnet, NOT the router's own overlay address: the
                // router is visible only through the route it carries.
                destinations: vec![OverlayRule {
                    expires_at_ms: None,
                    cidr: "10.1.0.0/24".into(),
                    port_range: PortRange {
                        low: 1,
                        high: u16::MAX,
                    },
                    proto: ProtocolKind::Any,
                }],
                created_at: now,
                updated_at: now,
                deleted_at: None,
            }],
        };
        let recipient = node("member", "100.64.0.2");
        let src = OverlaySource {
            node_id: recipient.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };
        let mut router = node("router", "100.64.0.9");
        router.approved_routes = vec!["10.1.0.0/24".into()];
        router.advertised_routes = vec!["10.1.0.0/24".into()];
        let shaped = shape_peer(&acl, &recipient, &src, &router, None, true, Zones::OFF)
            .expect("visible through the subnet it offers");
        assert_eq!(shaped.routes, vec!["10.1.0.0/24".to_string()]);

        router.advertised_routes.clear();
        assert!(
            shape_peer(&acl, &recipient, &src, &router, None, true, Zones::OFF).is_none(),
            "an approval the device no longer offers grants nothing"
        );
    }

    /// A line peer is never told a relay tier: every stamping site goes
    /// through `stamp_verdict`, which leaves the line's cleared verdict alone.
    #[test]
    fn a_line_peer_is_never_stamped_a_relay_tier() {
        let n = node("member", "100.64.0.15");
        let mut plain = to_netmap_peer(&n, true);
        stamp_verdict(&mut plain, Some(RelayStrategyWire::Derp));
        assert_eq!(plain.relay_strategy, Some(RelayStrategyWire::Derp));
        let mut line = line_only(to_netmap_peer(&n, true));
        stamp_verdict(&mut line, Some(RelayStrategyWire::Derp));
        assert_eq!(line.relay_strategy, None);
    }

    /// The prefer-relay verdict rides the row as a remaining lifetime while
    /// it stands, says nothing when none does, and is withdrawn out loud. A
    /// line peer is told none of it: nothing but its line may carry it.
    #[test]
    fn a_row_carries_the_standing_prefer_relay_verdict_and_its_withdrawal() {
        let n = node("member", "100.64.0.15");
        let mut row = to_netmap_peer(&n, true);
        assert_eq!(row.prefer_relay_ms, None, "the plain shape says nothing");
        stamp_prefer_relay(&mut row, Some(42_000));
        assert_eq!(row.prefer_relay_ms, Some(42_000));
        // A later row with no verdict standing clears the stamp on THAT row;
        // the member then lets its hold run out.
        stamp_prefer_relay(&mut row, None);
        assert_eq!(row.prefer_relay_ms, None);
        // A relay-tier re-stamp (`None`) and a renewal (`Some(false)`) leave
        // the lifetime alone; a withdrawal overrides it with zero.
        stamp_prefer_relay(&mut row, Some(42_000));
        withdraw_prefer_relay(&mut row, None);
        withdraw_prefer_relay(&mut row, Some(false));
        assert_eq!(row.prefer_relay_ms, Some(42_000));
        withdraw_prefer_relay(&mut row, Some(true));
        assert_eq!(row.prefer_relay_ms, Some(0));

        let mut line = line_only(to_netmap_peer(&n, true));
        stamp_prefer_relay(&mut line, Some(42_000));
        withdraw_prefer_relay(&mut line, Some(true));
        assert_eq!(line.prefer_relay_ms, None);
    }

    /// FR-124 — a row without the centre's relay offers no DERP tier, and no
    /// DERP verdict is ever stamped onto a row that offers none.
    #[test]
    fn a_row_without_the_centres_relay_offers_no_derp_and_is_never_told_to_use_it() {
        let mut n = node("fr124-peer", "100.64.0.77");
        n.supports_derp = true;
        n.supports_derp_floor = true;
        n.supports_forced_derp = true;
        let mut row = to_netmap_peer(&n, true);
        row.relay_strategy = Some(RelayStrategyWire::Derp);
        let mut row = without_central_relay(row);
        assert!(!row.supports_derp && !row.supports_derp_floor && !row.supports_forced_derp);
        assert_eq!(row.relay_strategy, None);
        stamp_verdict(&mut row, Some(RelayStrategyWire::Derp));
        assert_eq!(
            row.relay_strategy, None,
            "a DERP verdict on a row with no DERP tier"
        );
        stamp_verdict(&mut row, Some(RelayStrategyWire::BothAllocate));
        assert_eq!(row.relay_strategy, Some(RelayStrategyWire::BothAllocate));

        let mut open = to_netmap_peer(&n, true);
        stamp_verdict(&mut open, Some(RelayStrategyWire::Derp));
        assert_eq!(
            open.relay_strategy,
            Some(RelayStrategyWire::Derp),
            "unchanged with a DERP tier"
        );
    }

    #[test]
    fn b4_shape_peer_withholds_expired_and_revoked_node_keys() {
        let acl = AclCtx {
            mode: OverlayAclMode::Off,
            policies: vec![],
        };
        let recipient = node("self-b4", "100.64.0.41");
        let src = OverlaySource {
            node_id: recipient.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };
        let mut peer = node("peer-b4", "100.64.0.42");
        assert!(
            shape_peer(&acl, &recipient, &src, &peer, None, true, Zones::OFF).is_some(),
            "authorized peer key must be shaped"
        );

        // Expired key must be withheld from netmap shaping.
        peer.key_expires_at = Some(DateTime::from_millis(
            now_ms_truncated().timestamp_millis() - 1_000,
        ));
        assert!(
            shape_peer(&acl, &recipient, &src, &peer, None, true, Zones::OFF).is_none(),
            "expired peer key must be withheld from netmap"
        );

        // Future expiry restores shaping.
        peer.key_expires_at = Some(DateTime::from_millis(
            now_ms_truncated().timestamp_millis() + 60_000,
        ));
        assert!(shape_peer(&acl, &recipient, &src, &peer, None, true, Zones::OFF).is_some());

        // Explicit revocation (`reauth_required` / `key_revoked_at`) withholds peer.
        peer.reauth_required = true;
        assert!(shape_peer(&acl, &recipient, &src, &peer, None, true, Zones::OFF).is_none());
        peer.reauth_required = false;
        peer.key_revoked_at = Some(now_ms_truncated());
        assert!(shape_peer(&acl, &recipient, &src, &peer, None, true, Zones::OFF).is_none());
    }

    /// T9-1 review — the path-trial gate: a one-way grant qualifies the pair
    /// with bidirectional visibility on, and NOT with it off (the pre-T9 rule
    /// required both directions); a two-way grant qualifies either way, and an
    /// unrelated pair never does.
    #[test]
    fn t9_1_path_trial_gate_switch_off_restores_the_both_directions_rule() {
        use meshharbor_remote_control::models::{
            OverlayPolicy, OverlayRule, OverlaySelector, OverlayTarget, PortRange, ProtocolKind,
        };
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let mk = |name: &str, ip: &str| {
            let mut n = node(name, ip);
            n.id = Some(ObjectId::new());
            n.tenant_id = tid;
            n
        };
        let (a, b, c) = (
            mk("a", "100.64.0.20"),
            mk("b", "100.64.0.21"),
            mk("c", "100.64.0.22"),
        );
        let src = |n: &OverlayNode| OverlaySource {
            node_id: n.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };
        let grant = |from: &OverlayNode, to: &OverlayNode| OverlayPolicy {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            name: format!("{}-to-{}", from.name, to.name),
            enabled: true,
            sources: vec![OverlaySelector::NodeId {
                node_id: from.id.unwrap(),
            }],
            via: vec![OverlayTarget::NodeId {
                node_id: to.id.unwrap(),
            }],
            destinations: vec![OverlayRule {
                expires_at_ms: None,
                cidr: format!("{}/32", to.overlay_ip),
                port_range: PortRange { low: 22, high: 22 },
                proto: ProtocolKind::Tcp,
            }],
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        let one_way = vec![grant(&a, &b)];
        let two_way = vec![grant(&a, &b), grant(&b, &a)];
        let (sa, sb, sc) = (src(&a), src(&b), src(&c));
        assert!(pair_trial_visible_with(&one_way, &a, &sa, &b, &sb, true));
        assert!(
            pair_trial_visible_with(&one_way, &b, &sb, &a, &sa, true),
            "order-independent"
        );
        assert!(
            !pair_trial_visible_with(&one_way, &a, &sa, &b, &sb, false),
            "pre-T9 rule when off"
        );
        assert!(pair_trial_visible_with(&two_way, &a, &sa, &b, &sb, false));
        assert!(pair_trial_visible_with(&two_way, &a, &sa, &b, &sb, true));
        assert!(
            !pair_trial_visible_with(&one_way, &a, &sa, &c, &sc, true),
            "unrelated pair"
        );
    }

    /// T9-1 — a one-way grant `A -> B:22/tcp` makes BOTH nodes mutually visible
    /// in netmaps so their WireGuard handshake completes, while keeping routes
    /// and new-flow ingress unidirectional:
    /// * `B` receives `A` with `routes = []` and `ingress_rules = Some([B:22/tcp, 10.9.0.0/24])`;
    /// * `A` receives `B` with `routes = ["10.9.0.0/24"]` and `ingress_rules = Some([])`
    ///   (new `B -> A` connections denied, `admitted_reply` lets `A -> B` replies back);
    /// * an unrelated peer `C` remains withheld (`None`) in both directions.
    #[test]
    fn t9_1_shape_peer_one_way_grant_is_mutually_visible_with_asymmetric_ingress_rules() {
        use meshharbor_remote_control::models::{
            OverlayPolicy, OverlayRule, OverlaySelector, OverlayTarget, PortRange, ProtocolKind,
        };
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let mut node_a = node("node-a", "100.64.0.10");
        node_a.id = Some(ObjectId::new());
        node_a.tenant_id = tid;
        node_a.approved_routes = vec!["10.8.0.0/24".into()];
        node_a.advertised_routes = vec!["10.8.0.0/24".into()];
        let mut node_b = node("node-b", "100.64.0.11");
        node_b.id = Some(ObjectId::new());
        node_b.tenant_id = tid;
        node_b.approved_routes = vec!["10.9.0.0/24".into()];
        node_b.advertised_routes = vec!["10.9.0.0/24".into()];
        let mut node_c = node("node-c", "100.64.0.12");
        node_c.id = Some(ObjectId::new());
        node_c.tenant_id = tid;

        let src_a = OverlaySource {
            node_id: node_a.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };
        let src_b = OverlaySource {
            node_id: node_b.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };
        let src_c = OverlaySource {
            node_id: node_c.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };

        let granted_rules = vec![
            OverlayRule {
                expires_at_ms: None,
                cidr: "100.64.0.11/32".into(),
                port_range: PortRange { low: 22, high: 22 },
                proto: ProtocolKind::Tcp,
            },
            OverlayRule {
                expires_at_ms: None,
                cidr: "10.9.0.0/24".into(),
                port_range: PortRange {
                    low: 443,
                    high: 443,
                },
                proto: ProtocolKind::Tcp,
            },
        ];
        let acl = AclCtx {
            mode: OverlayAclMode::Enforce,
            policies: vec![OverlayPolicy {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                name: "one-way-a-to-b".into(),
                enabled: true,
                sources: vec![OverlaySelector::NodeId {
                    node_id: node_a.id.unwrap(),
                }],
                via: vec![OverlayTarget::NodeId {
                    node_id: node_b.id.unwrap(),
                }],
                destinations: granted_rules.clone(),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            }],
        };

        // Forward: A sees B with granted routes and empty ingress_rules (`Some([])`).
        let b_for_a = shape_peer(
            &acl,
            &node_a,
            &src_a,
            &node_b,
            Some(&src_b),
            true,
            Zones::OFF,
        )
        .expect("A must see B on forward grant");
        assert_eq!(b_for_a.routes, vec!["10.9.0.0/24".to_string()]);
        assert_eq!(b_for_a.ingress_rules, Some(Vec::new()));

        // Reverse: B MUST ALSO see A so their WG session can establish, with empty
        // routes (`A`'s 10.8.0.0/24 is NOT granted to B) and `ingress_rules`
        // compiled from `A -> B`.
        let a_for_b = shape_peer(
            &acl,
            &node_b,
            &src_b,
            &node_a,
            Some(&src_a),
            true,
            Zones::OFF,
        )
        .expect("B must see A when reverse direction A -> B is granted");
        assert!(
            a_for_b.routes.is_empty(),
            "reverse-only visibility must grant B none of A's routes"
        );
        assert_eq!(a_for_b.ingress_rules, Some(granted_rules));

        // Unrelated peer C remains completely invisible to both A and B.
        assert!(
            shape_peer(
                &acl,
                &node_a,
                &src_a,
                &node_c,
                Some(&src_c),
                true,
                Zones::OFF
            )
            .is_none()
        );
        assert!(
            shape_peer(
                &acl,
                &node_c,
                &src_c,
                &node_b,
                Some(&src_b),
                true,
                Zones::OFF
            )
            .is_none()
        );
    }

    /// #18 — an unreadable policy never shapes as "ACL off": the last one read
    /// stands in, and with none read yet the netmap fails closed.
    #[test]
    fn an_unreadable_acl_is_never_allow_all() {
        let tenant = ObjectId::new();
        let last_good = DashMap::new();
        let closed = settle_acl(&last_good, tenant, Err::<AclCtx, _>("db down"));
        assert!(
            closed.enforcing() && closed.policies.is_empty(),
            "none read yet: closed"
        );
        settle_acl::<&str>(&last_good, tenant, Ok(AclCtx::off()));
        assert!(
            !settle_acl(&last_good, tenant, Err::<AclCtx, _>("blip")).gating(),
            "the last read stands"
        );
    }

    /// Guards the join path against regressing to a blanket `true`: presence
    /// is the caller's verdict, and both verdicts must be expressible.
    #[test]
    fn to_netmap_peer_carries_presence_verbatim() {
        let n = node("buildhost", "100.64.0.14");
        assert!(to_netmap_peer(&n, true).reachable);
        assert!(!to_netmap_peer(&n, false).reachable);
    }

    #[test]
    fn pair_key_is_symmetric() {
        let a = ObjectId::parse_str("507f1f77bcf86cd799439011").unwrap();
        let b = ObjectId::parse_str("507f1f77bcf86cd799439012").unwrap();
        assert_eq!(pair_key(a, b), pair_key(b, a));
        assert!(pair_key(a, b).contains(&a.to_hex()));
    }

    /// Dialer honesty — the effective-UDP input rule must mirror the client's
    /// (`tunnel_core::overlay::relay_link::relay_strategy`) exactly: a
    /// `Some(false)` verdict counts only when the OTHER end carries the field
    /// (`None` = pre-honesty agent ⇒ legacy srflx-only inputs on both ends).
    #[test]
    fn effective_udp_ok_mirrors_the_client_honesty_rule() {
        // Legacy everywhere: no flags ⇒ srflx alone decides.
        assert!(effective_udp_ok(true, None, None));
        assert!(!effective_udp_ok(false, None, None));
        // Latched host vs honesty-capable other ⇒ NOT udp-capable (anchors).
        assert!(!effective_udp_ok(true, Some(false), Some(true)));
        assert!(!effective_udp_ok(true, Some(false), Some(false)));
        // Latched host vs PRE-honesty other ⇒ legacy (a mixed pair must not
        // split roles).
        assert!(effective_udp_ok(true, Some(false), None));
        // A healthy new host is unaffected in every mix.
        assert!(effective_udp_ok(true, Some(true), Some(false)));
        assert!(effective_udp_ok(true, Some(true), None));
        // srflx gates everything, flags or not.
        assert!(!effective_udp_ok(false, Some(true), Some(true)));
    }

    /// U2 — the PARITY LOCK: the server's pure verdict core must reproduce the
    /// client's `relay_strategy()` rules exactly (the client's own doc-comment
    /// truth table, transcribed). U3 deletes the client copy only while this
    /// holds; any divergence between the two implementations breaks here.
    #[test]
    fn server_verdict_matches_client_rules() {
        use RelayStrategyWire::*;
        let lo = [1u8; 32]; // smaller raw pubkey
        let hi = [9u8; 32];
        // Legacy rows (no honesty latch): effective == raw srflx.
        let core =
            |pinned, both_derp, both_single, my_udp, peer_udp, a: &[u8; 32], b: &[u8; 32]| {
                relay_verdict_core(
                    pinned,
                    both_derp,
                    both_single,
                    my_udp,
                    peer_udp,
                    my_udp,
                    peer_udp,
                    a,
                    b,
                )
            };
        // Pin wins over everything.
        assert_eq!(core(true, false, true, true, true, &lo, &hi), Derp);
        assert_eq!(core(true, false, false, false, false, &lo, &hi), Derp);
        // single-relay by UDP capability (both advertise single):
        //   we-ok / peer-blocked → WE dial (peer anchors)
        assert_eq!(
            core(false, false, true, true, false, &lo, &hi),
            SingleRelayDialer
        );
        //   we-blocked / peer-ok → WE anchor
        assert_eq!(
            core(false, false, true, false, true, &lo, &hi),
            SingleRelayAnchor
        );
        //   both-ok → smaller raw pubkey anchors (and its mirror dials)
        assert_eq!(
            core(false, false, true, true, true, &lo, &hi),
            SingleRelayAnchor
        );
        assert_eq!(
            core(false, false, true, true, true, &hi, &lo),
            SingleRelayDialer
        );
        // both-blocked + both support DERP → DERP (the only both-blocked tier)
        assert_eq!(core(false, true, true, false, false, &lo, &hi), Derp);
        // both-blocked but NO shared DERP → both-allocate
        assert_eq!(
            core(false, false, true, false, false, &lo, &hi),
            BothAllocate
        );
        // single-relay NOT mutually advertised → both-allocate even if UDP-ok
        assert_eq!(
            core(false, false, false, true, false, &lo, &hi),
            BothAllocate
        );

        // Honesty rows (rc.393 storm lock): a LATCHED host has effective
        // udp=false but raw srflx=true — it must anchor in single-relay,
        // and a both-latched pair must land BothAllocate, NEVER Derp (the
        // lazy /derp mux only exists on srflx-EMPTY nodes; stamping Derp
        // deadlocked exactly the pairs the storm blocked).
        assert_eq!(
            relay_verdict_core(false, true, true, false, true, true, true, &hi, &lo),
            SingleRelayAnchor,
            "latched (srflx-present) host anchors regardless of pubkey"
        );
        assert_eq!(
            relay_verdict_core(false, true, true, false, false, true, true, &lo, &hi),
            BothAllocate,
            "both-latched srflx-present pair must NOT be stamped Derp"
        );
        assert_eq!(
            relay_verdict_core(false, true, true, false, false, true, false, &lo, &hi),
            BothAllocate,
            "latched host vs genuinely udp-blocked peer: mixed srflx ⇒ both-allocate"
        );
    }

    /// U2 — the both-ends capability gate + the anchor/dialer SYMMETRY (the
    /// whole reason it's server-computed): the reverse edge swaps my/peer, so
    /// exactly one end is stamped anchor and the other dialer.
    #[test]
    fn server_verdict_gated_and_symmetric() {
        let mut a = node("a", "100.64.0.2");
        let mut b = node("b", "100.64.0.4");
        a.wg_public_key = BASE64.encode([1u8; 32]);
        b.wg_public_key = BASE64.encode([9u8; 32]);
        a.supports_server_relay_strategy = true;
        b.supports_server_relay_strategy = true;
        // Both UDP-capable, both advertise single-relay → smaller pubkey (a)
        // anchors; the reverse edge sees a dialer. `node()` sets both
        // supports_relay_single = true. No pin (pinned = false).
        a.srflx_endpoints = vec!["1.2.3.4:5".into()];
        b.srflx_endpoints = vec!["6.7.8.9:0".into()];
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor)
        );
        assert_eq!(
            verdict_from_nodes(&b, &a, false),
            Some(RelayStrategyWire::SingleRelayDialer)
        );
        // One end unflagged → the server withholds the verdict entirely (both
        // ends then compute locally, staying symmetric on their own).
        b.supports_server_relay_strategy = false;
        assert_eq!(verdict_from_nodes(&a, &b, false), None);
        assert_eq!(verdict_from_nodes(&b, &a, false), None);
    }

    /// D0 — after a ONE-SIDED input change, re-computing BOTH directions
    /// from the same row generation must land a coherent anchor/dialer
    /// pair. The reverse fan (`fan_upsert_shaped`) delivers the
    /// `changed-node → peer` half to the changed node itself; this locks
    /// that the two halves can never disagree when both are stamped from
    /// the same rows — the both-dialer wedge requires a GENERATION split,
    /// never a rule split.
    #[test]
    fn one_sided_change_restamps_a_coherent_pair() {
        let mut a = node("a", "100.64.0.2");
        let mut b = node("b", "100.64.0.4");
        a.wg_public_key = BASE64.encode([1u8; 32]);
        b.wg_public_key = BASE64.encode([9u8; 32]);
        a.supports_server_relay_strategy = true;
        b.supports_server_relay_strategy = true;
        a.srflx_endpoints = vec!["1.2.3.4:5".into()];
        b.srflx_endpoints = vec!["6.7.8.9:0".into()];
        // Baseline: both udp-ok ⇒ smaller pubkey (a) anchors.
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor)
        );
        // One-sided flip: a loses its srflx. Both directions re-stamped
        // from the SAME new generation stay complementary.
        a.srflx_endpoints.clear();
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor),
            "blocked side anchors"
        );
        assert_eq!(
            verdict_from_nodes(&b, &a, false),
            Some(RelayStrategyWire::SingleRelayDialer),
            "capable side dials — coherent with the reverse half"
        );
        // One-sided MEASURED flip: a's fresh vector says the band is
        // dropped while b's says it works — still exactly one dialer.
        use meshharbor_remote_control::signaling::CapVectorWire;
        a.srflx_endpoints = vec!["1.2.3.4:5".into()];
        a.caps = Some(CapVectorWire {
            stun_udp: true,
            relay_band_udp: Some(false),
            derp_ws_ok: true,
        });
        a.caps_measured_at = Some(now_ms_truncated());
        b.caps = Some(CapVectorWire {
            stun_udp: true,
            relay_band_udp: Some(true),
            derp_ws_ok: true,
        });
        b.caps_measured_at = Some(now_ms_truncated());
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor)
        );
        assert_eq!(
            verdict_from_nodes(&b, &a, false),
            Some(RelayStrategyWire::SingleRelayDialer)
        );
    }

    /// B3 — the MEASURED relay-band pair supersedes the srflx/latch inputs
    /// when BOTH ends hold a fresh vector (mirrors the client's
    /// `relay_strategy` measured branch); one-sided or STALE measurement
    /// keeps the legacy rules verbatim.
    #[test]
    fn server_verdict_measured_branch_and_freshness() {
        use meshharbor_remote_control::signaling::CapVectorWire;
        let caps = |band: Option<bool>| {
            Some(CapVectorWire {
                stun_udp: true,
                relay_band_udp: band,
                derp_ws_ok: true,
            })
        };
        let mut a = node("a", "100.64.0.2");
        let mut b = node("b", "100.64.0.4");
        a.wg_public_key = BASE64.encode([1u8; 32]);
        b.wg_public_key = BASE64.encode([9u8; 32]);
        a.supports_server_relay_strategy = true;
        b.supports_server_relay_strategy = true;
        // The corplap case, measured: srflx PRESENT + no latch, but the probe
        // proved a's relay band is dropped ⇒ a anchors, b dials — despite
        // the srflx/pubkey inputs saying otherwise.
        a.srflx_endpoints = vec!["1.2.3.4:5".into()];
        b.srflx_endpoints = vec!["6.7.8.9:0".into()];
        a.caps = caps(Some(false));
        a.caps_measured_at = Some(now_ms_truncated());
        b.caps = caps(Some(true));
        b.caps_measured_at = Some(now_ms_truncated());
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor),
            "measured relay-band-blocked host anchors despite srflx presence"
        );
        assert_eq!(
            verdict_from_nodes(&b, &a, false),
            Some(RelayStrategyWire::SingleRelayDialer),
            "reverse edge stays symmetric on the measured inputs"
        );
        // Measurement outranks the latch: a's latch says blocked, but a
        // fresh probe proved the band works ⇒ legacy latch inputs ignored.
        a.udp_dialer_ok = Some(false);
        a.caps = caps(Some(true));
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor),
            "both measured-capable ⇒ pubkey tie-break (smaller anchors), latch ignored"
        );
        // One-sided measurement (peer's vector carries no band bit) ⇒ the
        // legacy rules apply — and the latch now counts again (b carries
        // the honesty field, so a's Some(false) is honoured).
        b.caps = caps(None);
        b.udp_dialer_ok = Some(true);
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor),
            "one-sided measurement ⇒ legacy inputs (latched a anchors)"
        );
        // STALE measurement = absent: an hour-old vector on a must not
        // engage the measured branch either.
        a.udp_dialer_ok = None;
        a.caps = caps(Some(false));
        a.caps_measured_at = Some(DateTime::from_millis(
            now_ms_truncated().timestamp_millis() - 61 * 60 * 1000,
        ));
        b.caps = caps(Some(true));
        assert_eq!(
            verdict_from_nodes(&a, &b, false),
            Some(RelayStrategyWire::SingleRelayAnchor),
            "stale vector ⇒ legacy srflx inputs (both udp-ok ⇒ smaller pubkey anchors)"
        );
    }

    #[test]
    fn turn_url_host_port_keeps_the_port() {
        assert_eq!(
            turn_url_host_port("turn:coturn.meshharbor.itachi.fans:3478?transport=udp").as_deref(),
            Some("coturn.meshharbor.itachi.fans:3478")
        );
        assert_eq!(
            turn_url_host_port("turn:coturn.meshharbor.itachi.fans:443").as_deref(),
            Some("coturn.meshharbor.itachi.fans:443")
        );
        // No port → None (STUN needs an explicit endpoint).
        assert_eq!(
            turn_url_host_port("turn:coturn.meshharbor.itachi.fans"),
            None
        );
    }

    #[test]
    fn stun_urls_derives_udp_turn_only() {
        // The full expansion `build_turn_config` produces from a plain base URL:
        // UDP `turn:` on 3478 + 443, plus TCP + TLS variants. STUN wants only the
        // UDP `turn:` listeners → two `stun:` URLs, deduped, TLS/TCP skipped.
        let turn_urls = vec![
            "turn:coturn.meshharbor.itachi.fans:3478".to_string(),
            "turn:coturn.meshharbor.itachi.fans:443?transport=udp".to_string(),
            "turn:coturn.meshharbor.itachi.fans:3478?transport=tcp".to_string(),
            "turns:coturn.meshharbor.itachi.fans:5349?transport=tcp".to_string(),
            "turns:coturn.meshharbor.itachi.fans:443?transport=udp".to_string(),
            "turns:coturn.meshharbor.itachi.fans:443?transport=tcp".to_string(),
        ];
        assert_eq!(
            stun_urls_from_turn_urls(&turn_urls),
            vec![
                "stun:coturn.meshharbor.itachi.fans:3478".to_string(),
                "stun:coturn.meshharbor.itachi.fans:443".to_string(),
            ]
        );
        // No usable UDP TURN worker still permits unauthenticated discovery.
        assert_eq!(
            stun_urls_from_turn_urls(&[]),
            turn_creds::default_stun_servers()
                .into_iter()
                .flat_map(|server| server.urls)
                .collect::<Vec<_>>()
        );
        // A same host:port on both UDP transports dedupes.
        assert_eq!(
            stun_urls_from_turn_urls(&[
                "turn:1.2.3.4:3478".to_string(),
                "turn:1.2.3.4:3478?transport=udp".to_string(),
            ]),
            vec!["stun:1.2.3.4:3478".to_string()]
        );
    }

    /// Pure settings/builder coverage: no state, network, secret read or mint.
    fn overlay_stun_test_settings(
        url: Option<&str>,
        secret: bool,
    ) -> meshharbor_config::TurnSettings {
        meshharbor_config::TurnSettings {
            url: url.map(str::to_owned),
            worker_urls: None,
            username: None,
            password: None,
            shared_secret: secret.then(|| "fixture-only-secret".to_string()),
            force_relay: Some(false),
            ttl_secs: Some(600),
            stun_urls: None,
        }
    }

    #[test]
    fn configured_stun_urls_parse_global_and_zone_pinned_entries() {
        let got = parse_configured_stun_urls(
            " stun:198.51.100.7:3478 , CN=stun:203.0.113.9:3478,non-cn = stun:192.0.2.1:3478,\
             turn:192.0.2.2:3478,=stun:192.0.2.3:3478,,stun:198.51.100.7:3478",
        );
        assert_eq!(
            got,
            vec![
                (None, "stun:198.51.100.7:3478".to_string()),
                (Some("cn".to_string()), "stun:203.0.113.9:3478".to_string()),
                (
                    Some("non-cn".to_string()),
                    "stun:192.0.2.1:3478".to_string()
                ),
            ],
            "trimmed, zone ids lowercased, non-STUN and empty-zone entries and duplicates dropped"
        );
    }

    #[test]
    fn a_zone_sees_global_and_its_own_pinned_stun_urls_only() {
        let cfg = parse_configured_stun_urls(
            "stun:198.51.100.7:3478,cn=stun:203.0.113.9:3478,non-cn=stun:192.0.2.1:3478",
        );
        assert_eq!(
            configured_stun_for_zone(&cfg, Some("cn"), false),
            vec!["stun:198.51.100.7:3478", "stun:203.0.113.9:3478"]
        );
        assert_eq!(
            configured_stun_for_zone(&cfg, Some("cn"), true),
            vec!["stun:203.0.113.9:3478"],
            "pinned only"
        );
        assert_eq!(
            configured_stun_for_zone(&cfg, None, false),
            vec!["stun:198.51.100.7:3478"],
            "a node in no zone gets no pinned entry"
        );
        assert!(configured_stun_for_zone(&cfg, None, true).is_empty());
    }

    #[test]
    fn same_zone_tunnel_prepends_zone_pinned_stun_and_dedups() {
        let cfg = parse_configured_stun_urls(
            "stun:198.51.100.7:3478,cn=stun:106.12.251.193:3478,cn=stun:175.6.157.101:3478,non-cn=stun:38.76.210.186:3478",
        );
        // After strict CN filtering strips HK TURN, empty list still gets CN pinned STUN.
        let cn_only = prepend_zone_pinned_stun(&cfg, "cn", vec![]);
        assert_eq!(cn_only.len(), 1);
        assert_eq!(
            cn_only[0].urls,
            vec!["stun:106.12.251.193:3478", "stun:175.6.157.101:3478"]
        );
        assert!(cn_only[0].username.is_none());
        // Already-present STUN URL is deduplicated, and non-cn STUN never leaks into cn.
        let existing = vec![IceServer {
            urls: vec!["stun:106.12.251.193:3478".into()],
            username: None,
            credential: None,
        }];
        let deduped = prepend_zone_pinned_stun(&cfg, "cn", existing);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].urls, vec!["stun:175.6.157.101:3478"]);
        assert_eq!(deduped[1].urls, vec!["stun:106.12.251.193:3478"]);
        // Unknown zone yields no pinned entries.
        let unknown = prepend_zone_pinned_stun(&cfg, "eu", vec![]);
        assert!(unknown.is_empty());

        // Cross-tenant equal zone labels MUST NOT be conflated as the same zone.
        assert_eq!(
            shared_tenant_zone_for_pinned_stun(true, &[Some("cn".into()), Some("cn".into())]),
            Some("cn")
        );
        assert_eq!(
            shared_tenant_zone_for_pinned_stun(false, &[Some("cn".into()), Some("cn".into())]),
            None,
            "cross-tenant equal labels must never trigger pinned STUN"
        );
        assert_eq!(
            shared_tenant_zone_for_pinned_stun(true, &[Some("cn".into()), Some("non-cn".into())]),
            None
        );
        assert_eq!(
            shared_tenant_zone_for_pinned_stun(true, &[Some("cn".into()), None]),
            None
        );

        // FR-124 regression (shared SSH / cross-tenant strict-zone target):
        // when the target is in a strict CN zone and default ICE servers are
        // out-of-zone (HK), cross-tenant filtering MUST return empty — never
        // keeping out-of-zone defaults and never injecting same-zone pinned STUN.
        let cn_allowed: std::collections::HashSet<String> = ["CN".to_string()].into_iter().collect();
        let hk_default = vec![IceServer {
            urls: vec!["turns:hk-turn.example:5349?transport=tcp".into()],
            username: Some("u".into()),
            credential: Some("p".into()),
        }];
        let shared_strict_out = apply_zone_ice_policies(
            false,
            &[
                None,
                Some((true, cn_allowed.clone(), Some("cn".to_string()))),
            ],
            &cfg,
            hk_default.clone(),
            |u, allowed| {
                // Only CN-tagged URLs match CN; HK default does not.
                allowed.contains("CN") && u.contains("106.12.251.193")
            },
        );
        assert!(
            shared_strict_out.is_empty(),
            "strict-zone shared target must drop out-of-zone default ICE without restoring defaults or pinned STUN"
        );

        // Same-tenant both-CN strict session drops HK TURN and prepends CN pinned STUN.
        let same_tenant_cn_out = apply_zone_ice_policies(
            true,
            &[
                Some((true, cn_allowed.clone(), Some("cn".to_string()))),
                Some((true, cn_allowed, Some("cn".to_string()))),
            ],
            &cfg,
            hk_default,
            |u, allowed| allowed.contains("CN") && u.contains("106.12.251.193"),
        );
        assert_eq!(same_tenant_cn_out.len(), 1);
        assert_eq!(
            same_tenant_cn_out[0].urls,
            vec!["stun:106.12.251.193:3478", "stun:175.6.157.101:3478"]
        );

        // Superadmin cross-tenant target-only policy: an unrestricted overseas
        // target (`None`) keeps default ICE servers instead of inheriting the
        // superadmin's home-tenant strict CN filter (`ice_servers=0`).
        let superadmin_unrestricted_target = apply_zone_ice_policies(
            false,
            &[None, None],
            &cfg,
            vec![IceServer {
                urls: vec!["turns:hk-turn.example:5349?transport=tcp".into()],
                username: Some("u".into()),
                credential: Some("p".into()),
            }],
            |_, _| false,
        );
        assert_eq!(superadmin_unrestricted_target.len(), 1);
        assert_eq!(
            superadmin_unrestricted_target[0].urls,
            vec!["turns:hk-turn.example:5349?transport=tcp"]
        );
    }

    fn overlay_stun_urls_for_settings(turn: &meshharbor_config::TurnSettings) -> Vec<String> {
        let urls = build_turn_config(turn)
            .map(|cfg| cfg.urls)
            .unwrap_or_default();
        stun_urls_from_turn_urls(&urls)
    }

    fn overlay_stun_canonical_urls() -> Vec<String> {
        turn_creds::default_stun_servers()
            .into_iter()
            .flat_map(|server| {
                assert!(server.username.is_none() && server.credential.is_none());
                server.urls
            })
            .collect()
    }

    #[test]
    fn overlay_stun_empty_and_blank_turn_reuse_credential_free_canonical_list() {
        let expected = overlay_stun_canonical_urls();
        assert_eq!(
            expected,
            vec![
                "stun:stun.cloudflare.com:3478",
                "stun:stun.l.google.com:19302"
            ]
        );
        assert_eq!(stun_urls_from_turn_urls(&[]), expected);
        for url in [None, Some(""), Some("   ")] {
            assert_eq!(
                overlay_stun_urls_for_settings(&overlay_stun_test_settings(url, true)),
                expected
            );
        }
    }

    #[test]
    fn overlay_stun_explicit_udp_turn_retains_priority_order_and_deduplication() {
        let urls = vec![
            "turn:worker-b.example:3479?transport=udp".to_string(),
            "turns:worker-a.example:5349?transport=tcp".to_string(),
            "turn:worker-a.example:3478?transport=udp".to_string(),
            "turn:worker-b.example:3479".to_string(),
            "turn:worker-a.example:3478?transport=tcp".to_string(),
        ];
        assert_eq!(
            stun_urls_from_turn_urls(&urls),
            vec!["stun:worker-b.example:3479", "stun:worker-a.example:3478"]
        );
        assert_eq!(
            overlay_stun_urls_for_settings(&overlay_stun_test_settings(
                Some("turn:worker-b.example:3479?transport=udp"),
                true
            )),
            vec!["stun:worker-b.example:3479"]
        );
    }

    #[test]
    fn overlay_stun_tls_or_tcp_only_never_reinterprets_listener_as_udp() {
        let expected = overlay_stun_canonical_urls();
        for url in [
            "turns:tls.example:5349?transport=tcp",
            "turns:tls.example:443?transport=udp",
            "turn:tcp.example:3478?transport=tcp",
        ] {
            let actual =
                overlay_stun_urls_for_settings(&overlay_stun_test_settings(Some(url), true));
            assert_eq!(actual, expected);
            assert!(actual.iter().all(|u| u.starts_with("stun:")
                && !u.contains("tls.example")
                && !u.contains("tcp.example")));
        }
    }

    #[test]
    fn overlay_stun_missing_turn_secret_still_discovers_without_minting_turn() {
        for url in [
            None,
            Some("turn:worker.example:3478?transport=udp"),
            Some("turns:tls.example:5349?transport=tcp"),
        ] {
            let settings = overlay_stun_test_settings(url, false);
            assert!(
                build_turn_config(&settings).is_none(),
                "TURN auth remains unavailable without a secret"
            );
            assert_eq!(
                overlay_stun_urls_for_settings(&settings),
                overlay_stun_canonical_urls()
            );
            assert_eq!(settings.force_relay, Some(false));
        }
    }

    #[test]
    fn overlay_stun_fallback_does_not_modify_configured_turn_or_credentials() {
        let settings =
            overlay_stun_test_settings(Some("turns:tls.example:5349?transport=tcp"), true);
        let before = build_turn_config(&settings).unwrap();
        assert_eq!(
            overlay_stun_urls_for_settings(&settings),
            overlay_stun_canonical_urls()
        );
        let after = build_turn_config(&settings).unwrap();
        assert_eq!(before.urls, after.urls);
        assert_eq!(before.workers, after.workers);
        assert_eq!(before.ttl_secs, after.ttl_secs);
        assert_eq!(before.shared_secret, after.shared_secret);
        assert_eq!(settings.force_relay, Some(false));
    }

    #[test]
    fn rewrite_ice_hosts_pins_udp_ip_but_turns_keeps_hostname_plus_pin() {
        // The pinned worker IP replaces the hostname on UDP/STUN URLs (no TLS),
        // but `turns:` (TLS) URLs keep the hostname for SNI/cert verification and
        // instead get a `&pin=<ip>` dial hint — an IP host would fail cert
        // verification (NotValidForName), yet we still need the same-worker pin.
        let servers = vec![IceServer {
            urls: vec![
                "stun:coturn.meshharbor.itachi.fans:3478".to_string(),
                "turn:coturn.meshharbor.itachi.fans:3478?transport=udp".to_string(),
                "turn:coturn.meshharbor.itachi.fans:443?transport=udp".to_string(),
                "turns:coturn.meshharbor.itachi.fans:443?transport=tcp".to_string(),
                "turns:coturn.meshharbor.itachi.fans:5349?transport=tcp".to_string(),
            ],
            username: Some("u".to_string()),
            credential: Some("c".to_string()),
        }];
        let out = rewrite_ice_hosts(servers, "coturn.meshharbor.itachi.fans", "94.130.141.74");
        assert_eq!(
            out[0].urls,
            vec![
                "stun:94.130.141.74:3478".to_string(),
                "turn:94.130.141.74:3478?transport=udp".to_string(),
                "turn:94.130.141.74:443?transport=udp".to_string(),
                "turns:coturn.meshharbor.itachi.fans:443?transport=tcp&pin=94.130.141.74"
                    .to_string(),
                "turns:coturn.meshharbor.itachi.fans:5349?transport=tcp&pin=94.130.141.74"
                    .to_string(),
            ]
        );
    }

    /// worker-pick golden vector (invariant I6): the broker's pick is
    /// byte-pinned to the exact value the shared `remote_control::worker_pick`
    /// suite pins — the overlay client's fallback pick asserts the same
    /// literals, so broker↔client agreement can't silently drift.
    #[test]
    fn worker_pick_agrees_with_golden_vector() {
        let a: IpAddr = "5.9.157.221".parse().unwrap();
        let b: IpAddr = "5.9.157.226".parse().unwrap();
        let c: IpAddr = "94.130.141.74".parse().unwrap();
        let key = "507f1f77bcf86cd799439011:507f1f77bcf86cd799439012";
        // FNV-1a(key) = 0xad37_bde0_cdd9_5470; % 3 = 2 → third sorted IPv4.
        assert_eq!(pick_worker_fnv1a(key, vec![a, b, c]), Some(c));
        assert_eq!(pick_worker_fnv1a(key, vec![c, a, b, b]), Some(c)); // shuffled + dup
        // ipv6 filtered; empty → None
        let v6: IpAddr = "::1".parse().unwrap();
        assert_eq!(pick_worker_fnv1a(key, vec![v6, a]), Some(a));
        assert!(pick_worker_fnv1a(key, vec![]).is_none());
    }

    /// P7 — the churn detector's arithmetic: only grant→re-request cycles
    /// count, retry bursts and restart-storms don't, the threshold escalates,
    /// and a mid-TTL request re-escalates without re-counting.
    #[test]
    fn churn_cycles_escalate_and_restarts_do_not() {
        let t0 = Instant::now();
        let mut pc = PairChurn::default();

        // A request with NO prior grant (fresh pair / agent restart) never
        // counts — a crash-looping agent can re-request forever harmlessly.
        assert!(!churn_note_request(&mut pc, t0));
        assert_eq!(pc.cycles, 0);

        // grant → quick retry inside the dedup gap: not a cycle.
        pc.last_grant_at = Some(t0);
        assert!(!churn_note_request(&mut pc, t0 + Duration::from_secs(2)));
        assert_eq!(pc.cycles, 0);

        // Three real grant→re-request cycles ⇒ escalate on the third. (The
        // reassignments below model `note_grant_sent` arming the detector.)
        pc.last_grant_at = Some(t0);
        assert!(!churn_note_request(&mut pc, t0 + Duration::from_secs(30)));
        assert_eq!(pc.cycles, 1);
        // One cycle per grant: a second re-request without a new grant is inert.
        assert!(!churn_note_request(&mut pc, t0 + Duration::from_secs(40)));
        assert_eq!(pc.cycles, 1);
        pc.last_grant_at = Some(t0 + Duration::from_secs(45));
        assert!(!churn_note_request(&mut pc, t0 + Duration::from_secs(75)));
        assert_eq!(pc.cycles, 2);
        pc.last_grant_at = Some(t0 + Duration::from_secs(80));
        assert!(
            churn_note_request(&mut pc, t0 + Duration::from_secs(110)),
            "third cycle inside the window must escalate"
        );
        assert!(pc.forced_until.is_some(), "TTL stamped");

        // Mid-TTL request (a restarted end re-requesting): re-escalate.
        assert!(churn_note_request(&mut pc, t0 + Duration::from_secs(120)));

        // Past the TTL: back to normal counting (first request post-expiry
        // has no grant on record ⇒ not churn).
        let after = t0 + Duration::from_secs(110) + FORCED_DERP_TTL + Duration::from_secs(1);
        assert!(!churn_note_request(&mut pc, after));
        assert_eq!(pc.cycles, 0);
    }

    /// Field 2026-10-27 (rf-84f661a5a7e3): a request that replaces an ORG
    /// carrier is no TURN churn. The pair's three ORG sessions ended (a relay
    /// stopped, a lossy relay revoked, the relay stopped again) and each
    /// re-request counted a cycle, so the pair was pinned to DERP for 30 min
    /// with no TURN carrier ever dying, and stayed there after a relay came
    /// back. Such a request counts nothing and consumes no grant; a standing
    /// pin still answers it.
    #[test]
    fn an_org_replacement_is_not_turn_churn() {
        let t0 = Instant::now();
        let mut pc = PairChurn::default();
        for n in 1..=5u64 {
            pc.last_grant_at = Some(t0 + Duration::from_secs(60 * (n - 1)));
            assert!(
                !churn_note_replacement(
                    &mut pc,
                    t0 + Duration::from_secs(60 * n - 30),
                    Some("org")
                ),
                "ORG replacement #{n} must not escalate"
            );
            assert_eq!(pc.cycles, 0);
            assert!(
                pc.last_grant_at.is_some(),
                "the grant stays armed for a TURN death"
            );
        }
        assert!(pc.forced_until.is_none());

        // A TURN (or DERP) replacement still counts, through the same entry.
        let mut pc = PairChurn::default();
        for (n, kind) in [(1u64, Some("turn")), (2, Some("derp")), (3, None)] {
            pc.last_grant_at = Some(t0 + Duration::from_secs(30 * (n - 1)));
            let escalated =
                churn_note_replacement(&mut pc, t0 + Duration::from_secs(30 * n - 10), kind);
            assert_eq!(escalated, n == 3, "{kind:?}");
        }

        // A standing pin answers an ORG replacement (a restarted end).
        assert!(churn_note_replacement(
            &mut pc,
            t0 + Duration::from_secs(100),
            Some("org")
        ));
    }

    /// ORG loss — a window fails the carrier at 5% of at least 1000
    /// packets; a lost count above the span (a malformed report) is capped.
    #[test]
    fn org_loss_fails_at_five_percent_of_a_judgeable_window() {
        assert!(org_loss_fails(31_000, 2_294), "7.4%, the field's relay");
        assert!(org_loss_fails(1_000, 50), "exactly 5%");
        assert!(!org_loss_fails(1_000, 49));
        assert!(
            !org_loss_fails(999, 60),
            "6% of 999: too few, not clearly over"
        );
        assert!(
            org_loss_fails(200, 20),
            "10% of a light stream's 200: clearly over"
        );
        assert!(!org_loss_fails(99, 99), "under the early floor");
        assert!(!org_loss_fails(0, 0));
        assert!(org_loss_fails(2_000, u64::MAX), "capped at the span");
        assert!(!org_loss_fails(u64::MAX, 0), "no overflow");
    }

    /// ORG loss — the verdict pins the pair for 10 minutes, after which the
    /// churn arithmetic counts afresh, and never shortens a longer pin.
    #[test]
    fn org_loss_pins_the_pair_and_keeps_a_longer_pin() {
        let t0 = Instant::now();
        let mut pc = PairChurn::default();
        org_loss_pin(&mut pc, t0);
        assert_eq!(pc.forced_until, Some(t0 + ORG_LOSS_PIN_TTL));
        assert!(forced_active(
            &pc,
            t0 + ORG_LOSS_PIN_TTL - Duration::from_secs(1)
        ));
        assert!(
            churn_note_request(&mut pc, t0 + Duration::from_secs(60)),
            "a TURN request inside the pin is re-escalated, not granted"
        );
        assert!(!forced_active(&pc, t0 + ORG_LOSS_PIN_TTL));
        assert!(!churn_note_request(&mut pc, t0 + ORG_LOSS_PIN_TTL));
        assert_eq!(pc.forced_until, None, "the lapsed pin is cleared");

        let mut churned = PairChurn {
            forced_until: Some(t0 + FORCED_DERP_TTL),
            ..Default::default()
        };
        org_loss_pin(&mut churned, t0);
        assert_eq!(churned.forced_until, Some(t0 + FORCED_DERP_TTL));
        org_loss_pin(&mut churned, t0 + FORCED_DERP_TTL);
        assert_eq!(
            churned.forced_until,
            Some(t0 + FORCED_DERP_TTL + ORG_LOSS_PIN_TTL),
            "a later verdict extends it"
        );
    }

    /// U1 — the burst-starvation lock: two ends alternating request→grant
    /// FASTER than [`CYCLE_MIN_GAP`] must still escalate. The old
    /// unconditional re-stamp in `note_grant_sent` pushed the gap anchor
    /// forward on every uncounted grant, so such a pair churned forever
    /// without a single counted cycle; [`arm_grant`] anchors on the FIRST
    /// grant of a burst instead.
    #[test]
    fn alternating_fast_requests_cannot_starve_the_counter() {
        let t0 = Instant::now();
        let mut pc = PairChurn::default();
        arm_grant(&mut pc, t0);
        let mut now = t0;
        let mut escalated_at = None;
        for i in 0..40 {
            now += Duration::from_secs(2);
            if churn_note_request(&mut pc, now) {
                escalated_at = Some(i);
                break;
            }
            arm_grant(&mut pc, now);
        }
        assert!(
            escalated_at.is_some(),
            "sub-gap alternation must eventually count cycles and escalate"
        );
        // And the anchor rule itself: arming while armed is a no-op.
        let mut pc = PairChurn::default();
        arm_grant(&mut pc, t0);
        arm_grant(&mut pc, t0 + Duration::from_secs(3));
        assert_eq!(pc.last_grant_at, Some(t0), "first grant of a burst anchors");
    }

    /// P7 — cycles outside the sliding window don't accumulate.
    #[test]
    fn churn_window_resets_stale_counts() {
        let t0 = Instant::now();
        let mut pc = PairChurn {
            last_grant_at: Some(t0),
            ..Default::default()
        };
        assert!(!churn_note_request(&mut pc, t0 + Duration::from_secs(30)));
        assert_eq!(pc.cycles, 1);
        // Next cycle lands AFTER the window: the count restarts at 1.
        let late = t0 + CHURN_WINDOW + Duration::from_secs(60);
        pc.last_grant_at = Some(late - Duration::from_secs(30));
        assert!(!churn_note_request(&mut pc, late));
        assert_eq!(pc.cycles, 1, "stale window must reset, not accumulate");
    }

    /// T9-3 — in `warn` mode, `shape_peer` keeps the permissive netmap (`ingress_rules: None`,
    /// all peer routes intact, unrelated peers still visible) while populating
    /// `ingress_rules_preview` with the exact per-source rules `enforce` would compile;
    /// in `off` mode, BOTH `ingress_rules` and `ingress_rules_preview` remain `None`.
    #[test]
    fn t9_3_warn_mode_ships_ingress_rules_preview_without_enforcing_ingress_rules() {
        use meshharbor_remote_control::models::{
            OverlayRule, OverlaySelector, OverlayTarget, PortRange, ProtocolKind,
        };
        let now = now_ms_truncated();
        let mut node_a = node("node-a-t93", "100.64.0.61");
        node_a.id = Some(ObjectId::new());
        let mut node_b = node("node-b-t93", "100.64.0.62");
        node_b.id = Some(ObjectId::new());
        node_b.advertised_routes = vec!["10.77.0.0/24".to_string()];
        node_b.approved_routes = vec!["10.77.0.0/24".to_string()];
        let mut node_c = node("node-c-t93", "100.64.0.63");
        node_c.id = Some(ObjectId::new());

        let src_a = OverlaySource {
            node_id: node_a.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };
        let src_b = OverlaySource {
            node_id: node_b.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };
        let src_c = OverlaySource {
            node_id: node_c.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };

        let granted_rules = vec![OverlayRule {
            expires_at_ms: None,
            cidr: "100.64.0.62/32".to_string(),
            port_range: PortRange {
                low: 2222,
                high: 2222,
            },
            proto: ProtocolKind::Tcp,
        }];
        let warn_acl = AclCtx {
            mode: OverlayAclMode::Warn,
            policies: vec![OverlayPolicy {
                id: None,
                tenant_id: node_a.tenant_id,
                name: "a-to-b-2222-only".to_string(),
                enabled: true,
                sources: vec![OverlaySelector::NodeId {
                    node_id: node_a.id.unwrap(),
                }],
                via: vec![OverlayTarget::NodeId {
                    node_id: node_b.id.unwrap(),
                }],
                destinations: granted_rules.clone(),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            }],
        };

        // Recipient B seeing peer A in `warn`: `ingress_rules` MUST stay `None`
        // (old nodes never drop), while `ingress_rules_preview` carries `[B:2222/tcp]`.
        let a_for_b = shape_peer(
            &warn_acl,
            &node_b,
            &src_b,
            &node_a,
            Some(&src_a),
            true,
            Zones::OFF,
        )
        .expect("warn mode never withholds a peer");
        assert!(
            a_for_b.ingress_rules.is_none(),
            "warn mode must NEVER populate enforcing ingress_rules"
        );
        assert_eq!(
            a_for_b.ingress_rules_preview,
            Some(granted_rules),
            "warn mode MUST populate ingress_rules_preview with compiled per-source rules"
        );

        // Recipient A seeing peer B in `warn`: permissive routes stay intact,
        // `ingress_rules` is `None`, and `ingress_rules_preview` is `Some([])`
        // (since B has no grant toward A).
        let b_for_a = shape_peer(
            &warn_acl,
            &node_a,
            &src_a,
            &node_b,
            Some(&src_b),
            true,
            Zones::OFF,
        )
        .expect("warn mode never withholds B");
        assert_eq!(
            b_for_a.routes,
            vec!["10.77.0.0/24".to_string()],
            "warn mode preserves permissive routes"
        );
        assert!(b_for_a.ingress_rules.is_none());
        assert_eq!(b_for_a.ingress_rules_preview, Some(Vec::new()));

        // Unrelated peer C is still visible in `warn` with `ingress_rules_preview = Some([])`.
        let c_for_b = shape_peer(
            &warn_acl,
            &node_b,
            &src_b,
            &node_c,
            Some(&src_c),
            true,
            Zones::OFF,
        )
        .expect("warn mode keeps C visible");
        assert!(c_for_b.ingress_rules.is_none());
        assert_eq!(c_for_b.ingress_rules_preview, Some(Vec::new()));

        // In `off` mode, both fields stay `None`.
        let off_acl = AclCtx {
            mode: OverlayAclMode::Off,
            policies: warn_acl.policies,
        };
        let a_for_b_off = shape_peer(
            &off_acl,
            &node_b,
            &src_b,
            &node_a,
            Some(&src_a),
            true,
            Zones::OFF,
        )
        .unwrap();
        assert!(a_for_b_off.ingress_rules.is_none());
        assert!(a_for_b_off.ingress_rules_preview.is_none());
    }

    // ─── temporary devices (an invitation's) ────────────────────────────────

    fn temp_src(owner: Option<ObjectId>, roles: Vec<ObjectId>) -> OverlaySource {
        OverlaySource {
            node_id: ObjectId::new(),
            owner_user_id: owner,
            role_ids: roles,
        }
    }

    fn temporary_node(inviter: ObjectId, roles: Vec<ObjectId>) -> OverlayNode {
        let mut n = node("helper-pc", "100.64.0.77");
        n.temporary = Some(meshharbor_remote_control::models::TemporaryMark {
            feature_grants: Vec::new(),
            ssh_port: None,
            invite_id: ObjectId::new(),
            inviter_user_id: inviter,
            allow_role_ids: roles,
            also_user_ids: Vec::new(),
        });
        // A temporary device that somehow offers routes must still offer none.
        n.approved_routes = vec!["10.9.0.0/24".into()];
        n.advertised_routes = vec!["10.9.0.0/24".into()];
        n
    }

    fn acl_modes() -> Vec<AclCtx> {
        vec![
            AclCtx::off(),
            AclCtx {
                mode: OverlayAclMode::Warn,
                policies: Vec::new(),
            },
            // Enforcing, with a policy that would open everything to everyone:
            // the invitation must still win.
            AclCtx {
                mode: OverlayAclMode::Enforce,
                policies: vec![OverlayPolicy {
                    id: None,
                    tenant_id: ObjectId::new(),
                    name: "everything".into(),
                    enabled: true,
                    sources: vec![meshharbor_remote_control::models::OverlaySelector::AllNodes],
                    via: vec![meshharbor_remote_control::models::OverlayTarget::AllNodes],
                    destinations: vec![meshharbor_remote_control::models::OverlayRule {
                        expires_at_ms: None,
                        cidr: "0.0.0.0/0".into(),
                        port_range: meshharbor_remote_control::models::PortRange {
                            low: 1,
                            high: u16::MAX,
                        },
                        proto: meshharbor_remote_control::models::ProtocolKind::Any,
                    }],
                    created_at: now_ms_truncated(),
                    updated_at: now_ms_truncated(),
                    deleted_at: None,
                }],
            },
        ]
    }

    #[test]
    fn selected_ports_stay_paired_with_their_inviter() {
        use meshharbor_remote_control::models::{DeviceAccessFeatures as F, DeviceFeatureGrant};
        let alice = ObjectId::new();
        let bob = ObjectId::new();
        let mut target = temporary_node(alice, vec![]);
        let mark = target.temporary.as_mut().unwrap();
        mark.also_user_ids.push(bob);
        mark.ssh_port = Some(2222);
        mark.feature_grants = vec![
            DeviceFeatureGrant {
                access_until_ms: Some(u64::MAX),
                inviter_user_id: alice,
                allow_role_ids: vec![],
                features: Some(F {
                    ssh: true,
                    ..F::none()
                }),
            },
            DeviceFeatureGrant {
                access_until_ms: Some(u64::MAX),
                inviter_user_id: bob,
                allow_role_ids: vec![],
                features: Some(F::none()),
            },
        ];
        let peer = node("caller", "100.64.0.8");
        for acl in acl_modes() {
            let src_alice = temp_src(Some(alice), vec![]);
            let row_alice = shape_peer(
                &acl,
                &target,
                &temp_src(Some(alice), vec![]),
                &peer,
                Some(&src_alice),
                true,
                Zones::OFF,
            )
            .unwrap();
            let rules_alice = row_alice.ingress_rules.unwrap();
            assert_eq!(rules_alice.len(), 2);
            assert_eq!(rules_alice[0].port_range.low, 2222);
            assert_eq!(rules_alice[0].port_range.high, 2222);
            assert_eq!(
                rules_alice[0].proto,
                meshharbor_remote_control::models::ProtocolKind::Tcp
            );
            assert_eq!(rules_alice[0].cidr, format!("{}/32", target.overlay_ip));
            assert!(row_alice.routes.is_empty());

            let src_bob = temp_src(Some(bob), vec![]);
            let row_bob = shape_peer(
                &acl,
                &target,
                &temp_src(Some(alice), vec![]),
                &peer,
                Some(&src_bob),
                true,
                Zones::OFF,
            )
            .unwrap();
            assert!(row_bob.ingress_rules.unwrap().is_empty());
            assert!(row_bob.routes.is_empty());
        }
    }

    #[test]
    fn personal_acl_off_lazy_identity_preserves_owner_and_denies_unknown() {
        let owner = ObjectId::new();
        let mut target = node("personal", "100.64.0.9");
        target.personal_access_owner_id = Some(owner);
        let peer = node("peer", "100.64.0.8");
        let acl = AclCtx::off();
        let own = temp_src(Some(owner), vec![]);
        for peer_owner in [Some(owner), Some(ObjectId::new()), None] {
            let source = temp_src(peer_owner, vec![]);
            // This is the same lazy gate used by full-map, join/reattach and
            // forward/reverse delta fan-out; formerly Off omitted this source.
            let resolved = peer_identity_required(&acl, &target, &peer).then_some(&source);
            assert!(resolved.is_some());
            let row = shape_peer(&acl, &target, &own, &peer, resolved, true, Zones::OFF).unwrap();
            if peer_owner == Some(owner) {
                assert!(row.ingress_rules.is_none());
            } else {
                assert!(row.ingress_rules.unwrap().is_empty());
            }
        }
        assert!(!peer_identity_required(&acl, &peer, &target));
        let temporary = temporary_node(owner, vec![]);
        assert!(peer_identity_required(&acl, &peer, &temporary));
        assert!(peer_identity_required(&acl, &temporary, &peer));
        assert!(target.temporary.is_none());
    }

    #[test]
    fn managed_direction_preserves_approved_routes_and_containment_across_acl_modes() {
        let owner = ObjectId::new();
        let source = temp_src(Some(owner), vec![]);
        let manager_id = ObjectId::new();
        let mut manager = node("manager", "100.64.0.1");
        manager.node_ref = NodeRef::Agent {
            agent_id: manager_id,
        };
        manager.supports_p2pctl = true;
        manager.approved_routes = vec!["10.90.0.0/16".into()];
        manager.advertised_routes = manager.approved_routes.clone();
        let mut router = node("router", "100.64.0.2");
        router.id = Some(ObjectId::new());
        router.approved_routes = vec!["10.20.0.0/16".into()];
        router.advertised_routes = router.approved_routes.clone();
        let ordinary = node("ordinary", "100.64.0.3");
        let mut dedicated = ordinary.clone();
        dedicated.node_ref = NodeRef::TunnelClient {
            tunnel_client_id: manager_id,
        };
        let guest = temporary_node(owner, vec![]);
        let policy = TenantContainment {
            management_devices: BTreeSet::from([manager_id]),
            ..Default::default()
        };
        for acl in acl_modes() {
            let shape = |to: &OverlayNode, from: &OverlayNode, policy: &TenantContainment| {
                let mut row = shape_peer_with_containment(
                    &acl,
                    to,
                    &source,
                    from,
                    Some(&source),
                    true,
                    Zones::OFF,
                    containment_fact_for(to, policy),
                    containment_fact_for(from, policy),
                )
                .unwrap();
                let adv = meshharbor_remote_control::signaling::KwgFastlaneAdvert {
                    pubkey: "test".into(),
                    port: 51822,
                    ip: "100.126.0.9".into(),
                };
                finish_peer_access(&mut row, to, from, Some(adv), policy);
                row
            };
            let prior = shape(&manager, &router, &TenantContainment::default());
            let inbound = shape(&manager, &router, &policy);
            assert!(inbound.reply_only_peer && inbound.allow_routed_replies);
            assert_eq!(inbound.ingress_rules, Some(Vec::new()));
            assert_eq!(inbound.ingress_rules_preview, None);
            assert!(inbound.kwg_ip.is_none());
            assert_eq!(inbound.routes, router.approved_routes);
            assert_eq!(inbound.endpoints, prior.endpoints);
            assert_eq!(inbound.supports_derp, prior.supports_derp);
            assert!(!prior.reply_only_peer);
            let outbound = shape(&router, &manager, &policy);
            let prior = shape(&router, &manager, &TenantContainment::default());
            assert_eq!(outbound.ingress_rules, prior.ingress_rules);
            assert!(!outbound.reply_only_peer && !outbound.supports_p2pctl);
            assert!(outbound.routes.is_empty() && outbound.kwg_ip.is_none());
            assert!(shape(&manager, &dedicated, &policy).reply_only_peer);
            assert_eq!(
                shape(&ordinary, &router, &policy),
                shape(&ordinary, &router, &TenantContainment::default())
            );
            let received = shape(&manager, &guest, &policy);
            assert!(received.reply_only_peer && !received.allow_routed_replies);
            let anonymous = shape(&guest, &manager, &policy);
            assert!(anonymous.name.is_empty() && anonymous.agent_id.is_none());
        }
    }

    #[test]
    fn personal_profile_denies_other_owners_inbound_without_temporary_origin_rules() {
        let owner = ObjectId::new();
        let mut target = node("personal", "100.64.0.9");
        target.personal_access_owner_id = Some(owner);
        let peer = node("peer", "100.64.0.8");
        let acl = acl_modes().into_iter().next().unwrap();
        let other = temp_src(Some(ObjectId::new()), vec![]);
        let own = temp_src(Some(owner), vec![]);
        let denied =
            shape_peer(&acl, &target, &own, &peer, Some(&other), true, Zones::OFF).unwrap();
        assert!(denied.ingress_rules.unwrap().is_empty());
        let allowed = shape_peer(&acl, &target, &own, &peer, Some(&own), true, Zones::OFF).unwrap();
        assert!(allowed.ingress_rules.is_none());
        assert!(target.temporary.is_none());
        target.personal_access_owner_id = Some(ObjectId::from_bytes([0; 12]));
        for peer_owner in [None, Some(ObjectId::from_bytes([0; 12])), Some(owner)] {
            let source = temp_src(peer_owner, vec![]);
            let row =
                shape_peer(&acl, &target, &own, &peer, Some(&source), true, Zones::OFF).unwrap();
            assert!(
                row.ingress_rules.unwrap().is_empty(),
                "pending sentinel always denies {peer_owner:?}"
            );
        }
    }

    #[test]
    fn invitation_rules_keep_each_deadline_and_withhold_old_runtimes() {
        use meshharbor_remote_control::models::{DeviceAccessFeatures as F, DeviceFeatureGrant};
        let caller = ObjectId::new();
        let mut target = temporary_node(caller, vec![]);
        let later = now_ms_truncated().timestamp_millis() as u64 + 60000;
        target.temporary.as_mut().unwrap().feature_grants = vec![
            DeviceFeatureGrant {
                inviter_user_id: caller,
                allow_role_ids: vec![],
                features: Some(F::all()),
                access_until_ms: Some(later),
            },
            DeviceFeatureGrant {
                inviter_user_id: caller,
                allow_role_ids: vec![],
                features: Some(F::all()),
                access_until_ms: Some(later + 60000),
            },
        ];
        let mut peer = node("caller", "100.64.0.8");
        let src = temp_src(Some(caller), vec![]);
        for acl in acl_modes() {
            let rules = shape_peer(&acl, &target, &src, &peer, Some(&src), true, Zones::OFF)
                .unwrap()
                .ingress_rules
                .unwrap();
            assert_eq!(rules.len(), 2);
            assert_eq!(rules[0].expires_at_ms, Some(later));
            assert_eq!(rules[1].expires_at_ms, Some(later + 60000));
            assert_eq!(
                rules[0].proto,
                meshharbor_remote_control::models::ProtocolKind::Any
            );
        }
        peer.supports_invite_deadlines = false;
        assert!(
            shape_peer(
                &AclCtx::off(),
                &target,
                &src,
                &peer,
                Some(&src),
                true,
                Zones::OFF
            )
            .is_none()
        );
        peer.supports_invite_deadlines = true;
        target.supports_invite_deadlines = false;
        assert!(
            shape_peer(
                &AclCtx::off(),
                &target,
                &src,
                &peer,
                Some(&src),
                true,
                Zones::OFF
            )
            .is_none()
        );
    }

    /// The inviter's own device sees the temporary device, one-way: an EMPTY
    /// ingress grant (its new flows are refused, replies to the inviter's own
    /// flows pass) and none of its routes.
    #[test]
    fn the_inviters_device_sees_the_temporary_device_one_way() {
        let inviter = ObjectId::new();
        let temp = temporary_node(inviter, vec![]);
        let mine = node("my-laptop", "100.64.0.5");
        for acl in acl_modes() {
            let row = shape_peer(
                &acl,
                &mine,
                &temp_src(Some(inviter), vec![]),
                &temp,
                None,
                true,
                Zones::OFF,
            )
            .unwrap_or_else(|| panic!("visible to the inviter under {:?}", acl.mode));
            assert_eq!(
                row.ingress_rules,
                Some(Vec::new()),
                "deny new flows ({:?})",
                acl.mode
            );
            assert!(row.ingress_rules_preview.is_none());
            assert!(
                row.routes.is_empty(),
                "no routes through it ({:?})",
                acl.mode
            );
        }
    }

    /// Anybody else's device — an administrator's included — never sees it.
    #[test]
    fn another_members_device_never_sees_the_temporary_device() {
        let temp = temporary_node(ObjectId::new(), vec![]);
        let theirs = node("admin-desktop", "100.64.0.6");
        for acl in acl_modes() {
            assert!(
                shape_peer(
                    &acl,
                    &theirs,
                    &temp_src(Some(ObjectId::new()), vec![ObjectId::new()]),
                    &temp,
                    None,
                    true,
                    Zones::OFF,
                )
                .is_none(),
                "withheld under {:?}",
                acl.mode
            );
            assert!(
                shape_peer(
                    &acl,
                    &theirs,
                    &temp_src(None, vec![]),
                    &temp,
                    None,
                    true,
                    Zones::OFF
                )
                .is_none(),
                "an unknown owner is not the inviter ({:?})",
                acl.mode
            );
        }
    }

    /// The temporary device sees the inviter's devices (their own address
    /// only), nobody else's, and nothing whose owner it cannot tell.
    #[test]
    fn the_temporary_device_sees_only_the_inviters_devices() {
        let inviter = ObjectId::new();
        let temp = temporary_node(inviter, vec![]);
        let mut mine = node("my-router", "100.64.0.5");
        mine.approved_routes = vec!["192.168.1.0/24".into(), "0.0.0.0/0".into()];
        mine.advertised_routes = mine.approved_routes.clone();
        mine.is_exit_node = true;
        let temp_self = temp_src(Some(inviter), vec![]);
        for acl in acl_modes() {
            let row = shape_peer(
                &acl,
                &temp,
                &temp_self,
                &mine,
                Some(&temp_src(Some(inviter), vec![])),
                true,
                Zones::OFF,
            )
            .unwrap_or_else(|| panic!("the inviter's device is visible ({:?})", acl.mode));
            assert!(
                row.routes.is_empty(),
                "never the inviter's subnets or exit ({:?})",
                acl.mode
            );
            assert!(
                shape_peer(
                    &acl,
                    &temp,
                    &temp_self,
                    &mine,
                    Some(&temp_src(Some(ObjectId::new()), vec![])),
                    true,
                    Zones::OFF,
                )
                .is_none(),
                "someone else's device is withheld ({:?})",
                acl.mode
            );
            assert!(
                shape_peer(&acl, &temp, &temp_self, &mine, None, true, Zones::OFF).is_none(),
                "an owner it cannot tell is withheld ({:?})",
                acl.mode
            );
        }
    }

    /// The invitation's extra roles pair too; two temporary devices never do.
    #[test]
    fn extra_roles_pair_and_two_temporary_devices_never_do() {
        let role = ObjectId::new();
        let temp = temporary_node(ObjectId::new(), vec![role]);
        let colleague = node("colleague", "100.64.0.8");
        let acl = AclCtx::off();
        assert!(
            shape_peer(
                &acl,
                &colleague,
                &temp_src(Some(ObjectId::new()), vec![role]),
                &temp,
                None,
                true,
                Zones::OFF,
            )
            .is_some()
        );
        let other_temp = temporary_node(ObjectId::new(), vec![role]);
        let src = temp_src(Some(ObjectId::new()), vec![role]);
        assert!(shape_peer(&acl, &other_temp, &src, &temp, Some(&src), true, Zones::OFF).is_none());
        assert!(!pair_any_direction_visible(
            &[],
            &other_temp,
            &src,
            &temp,
            &src
        ));
    }

    /// Relay / DERP pair gates follow the same invitation.
    #[test]
    fn pair_gates_follow_the_invitation() {
        let inviter = ObjectId::new();
        let temp = temporary_node(inviter, vec![]);
        let mine = node("my-laptop", "100.64.0.5");
        let theirs = node("their-laptop", "100.64.0.6");
        let t_src = temp_src(Some(inviter), vec![]);
        assert!(pair_any_direction_visible(
            &[],
            &mine,
            &temp_src(Some(inviter), vec![]),
            &temp,
            &t_src
        ));
        assert!(pair_any_direction_visible(
            &[],
            &temp,
            &t_src,
            &mine,
            &temp_src(Some(inviter), vec![])
        ));
        assert!(!pair_any_direction_visible(
            &[],
            &theirs,
            &temp_src(Some(ObjectId::new()), vec![]),
            &temp,
            &t_src
        ));
    }

    #[test]
    fn shape_temporary_pair_strips_peer_identity_for_temporary_viewer_while_preserving_transport() {
        use meshharbor_remote_control::models::{DeviceAccessFeatures as F, DeviceFeatureGrant};

        let inviter = ObjectId::new();
        let inviter_agent = ObjectId::new();
        let temp_agent = ObjectId::new();
        let mut temp = temporary_node(inviter, vec![]);
        temp.node_ref = NodeRef::Agent {
            agent_id: temp_agent,
        };
        temp.supports_p2pctl = true;
        temp.temporary.as_mut().unwrap().ssh_port = Some(2222);
        temp.temporary.as_mut().unwrap().feature_grants = vec![DeviceFeatureGrant {
            access_until_ms: Some(u64::MAX),
            inviter_user_id: inviter,
            allow_role_ids: vec![],
            features: Some(F {
                ssh: true,
                ..F::none()
            }),
        }];

        let mut inviter_peer = node("inviter-gpu-server", "100.64.0.5");
        inviter_peer.node_ref = NodeRef::Agent {
            agent_id: inviter_agent,
        };
        inviter_peer.wg_public_key = "wg-inviter-pubkey".into();
        inviter_peer.lan_endpoints = vec!["192.168.1.5:41641".into()];
        inviter_peer.endpoints = vec!["203.0.113.5:41641".into()];
        inviter_peer.srflx_endpoints = vec!["198.51.100.5:41641".into()];
        inviter_peer.supports_derp = true;
        inviter_peer.supports_relay_single = true;
        inviter_peer.supports_org_relay = true;
        inviter_peer.supports_p2pctl = true;
        inviter_peer.relay_home = Some("derp-iad".into());
        inviter_peer.approved_routes = vec!["10.42.0.0/16".into()];
        inviter_peer.advertised_routes = vec!["10.42.0.0/16".into()];

        let inviter_src = temp_src(Some(inviter), vec![]);
        let temp_self = temp_src(Some(inviter), vec![]);

        for acl in acl_modes() {
            // Temporary viewer receives anonymous transport peer with rules intact.
            let seen_by_temp = shape_peer(
                &acl,
                &temp,
                &temp_self,
                &inviter_peer,
                Some(&inviter_src),
                true,
                Zones::OFF,
            )
            .expect("inviter peer stays present for inbound WG");
            assert!(
                seen_by_temp.name.is_empty(),
                "peer name must be stripped for temporary viewer ({:?})",
                acl.mode
            );
            assert!(
                seen_by_temp.agent_id.is_none(),
                "peer agent_id must be stripped for temporary viewer ({:?})",
                acl.mode
            );
            assert!(
                !seen_by_temp.supports_p2pctl,
                "supports_p2pctl must be false for temporary viewer ({:?})",
                acl.mode
            );
            assert!(seen_by_temp.routes.is_empty());
            assert_eq!(seen_by_temp.node_id, inviter_peer.id.unwrap());
            assert_eq!(seen_by_temp.overlay_ip, "100.64.0.5");
            assert_eq!(seen_by_temp.wg_public_key, "wg-inviter-pubkey");
            assert_eq!(seen_by_temp.lan_endpoints, vec!["192.168.1.5:41641"]);
            assert_eq!(
                seen_by_temp.endpoints,
                vec!["192.168.1.5:41641", "203.0.113.5:41641"]
            );
            assert_eq!(seen_by_temp.srflx_endpoints, vec!["198.51.100.5:41641"]);
            assert!(seen_by_temp.supports_derp);
            assert!(seen_by_temp.supports_relay_single);
            assert!(seen_by_temp.supports_org_relay);
            assert_eq!(seen_by_temp.relay_home.as_deref(), Some("derp-iad"));
            let rules = seen_by_temp
                .ingress_rules
                .expect("temporary viewer keeps inviter ingress rules");
            assert_eq!(rules.len(), 2);
            assert_eq!(rules[0].port_range.low, 2222);

            // Inviter still sees the invited device's identity intact.
            let seen_by_inviter = shape_peer(
                &acl,
                &inviter_peer,
                &inviter_src,
                &temp,
                None,
                true,
                Zones::OFF,
            )
            .expect("inviter sees temporary device");
            assert_eq!(seen_by_inviter.name, "helper-pc");
            assert_eq!(seen_by_inviter.agent_id, Some(temp_agent));
            assert!(seen_by_inviter.supports_p2pctl);
            assert_eq!(seen_by_inviter.ingress_rules, Some(Vec::new()));
        }
    }

    #[test]
    fn magic_dns_for_node_withholds_org_dns_from_temporary_nodes() {
        let inviter = ObjectId::new();
        let temp = temporary_node(inviter, vec![]);
        let perm = node("my-laptop", "100.64.0.5");
        let domain = Some("corp.meshharbor.internal".to_string());
        let ns = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];

        assert_eq!(
            magic_dns_for_node(&temp, domain.clone(), ns.clone()),
            (None, Vec::new()),
            "temporary invited node must never receive inviter MagicDNS"
        );
        assert_eq!(
            magic_dns_for_node(&perm, domain.clone(), ns.clone()),
            (domain, ns),
            "permanent node keeps tenant MagicDNS"
        );
    }

    #[test]
    fn overlay_hot_cache_invalidations_are_scoped_and_block_stale_fills() {
        let t1 = ObjectId::new();
        let t2 = ObjectId::new();
        let u1 = ObjectId::new();
        let a1 = ObjectId::new();
        let a2 = ObjectId::new();

        let mut n1 = node("box-1", "100.64.0.10");
        let n1_id = ObjectId::new();
        n1.id = Some(n1_id);
        n1.tenant_id = t1;
        n1.machine_id = "m1".to_string();
        n1.node_ref = NodeRef::Agent { agent_id: a1 };
        n1.warm_relay_endpoint = Some("1.2.3.4:3478".to_string());

        let mut n2 = node("box-2", "100.64.0.11");
        n2.id = Some(ObjectId::new());
        n2.tenant_id = t2;
        n2.machine_id = "m2".to_string();
        n2.node_ref = NodeRef::Agent { agent_id: a2 };

        let ttl = std::time::Duration::from_secs(60);
        let caches = OverlayCaches::with_ttl(ttl);
        caches
            .current_node
            .put_direct((t1, "m1".to_string()), n1.clone());
        caches
            .current_node
            .put_direct((t2, "m2".to_string()), n2.clone());
        caches.node_by_id.put_direct(n1_id, n1.clone());
        caches.node_by_id.put_direct(n2.id.unwrap(), n2.clone());
        let src1 = OverlaySource {
            node_id: n1_id,
            owner_user_id: Some(u1),
            role_ids: vec![],
        };
        caches
            .overlay_source
            .put_direct((t1, true, a1), src1.clone());
        caches.agent_fresh.put_direct(a1, true);

        // WS-1 per-key isolation: invalidating node 1 NEVER wipes node 2's cache!
        caches
            .current_node
            .invalidate_if_value(|n| matches!(n.node_ref, NodeRef::Agent { agent_id } if agent_id == a1));
        caches
            .node_by_id
            .invalidate_if_value(|n| matches!(n.node_ref, NodeRef::Agent { agent_id } if agent_id == a1));
        assert!(caches.current_node.get_cached(&(t1, "m1".to_string())).is_none());
        assert!(caches.current_node.get_cached(&(t2, "m2".to_string())).is_some());
        assert!(caches.node_by_id.get_cached(&n1_id).is_none());
        assert!(caches.node_by_id.get_cached(&n2.id.unwrap()).is_some());

        // Tenant-scoped invalidation removes t1 entries while preserving t2.
        caches
            .current_node
            .put_direct((t1, "m1".to_string()), n1.clone());
        caches.acl.invalidate_where(|(t, _)| *t == t1);
        caches.overlay_source.invalidate_where(|(t, _, _)| *t == t1);
        caches.current_node.invalidate_where(|(t, _)| *t == t1);
        caches.node_by_id.invalidate_if_value(|n| n.tenant_id == t1);
        assert!(caches.overlay_source.get_cached(&(t1, true, a1)).is_none());
        assert!(caches.current_node.get_cached(&(t1, "m1".to_string())).is_none());
        assert!(caches.current_node.get_cached(&(t2, "m2".to_string())).is_some());

        caches.agent_fresh.invalidate(&a1);
        assert!(caches.agent_fresh.get_cached(&a1).is_none());

        // Production TTL check (120s for authoritatively-invalidated node/identity caches,
        // 0ms in non-production tests) and epoch-fenced batch warming from active-node lists.
        if std::env::var("MESHHARBOR_HOT_CACHE_MS").is_err() {
            let prod = OverlayCaches::new("production");
            assert_eq!(prod.node_identity.ttl(), Duration::from_secs(120));
            assert_eq!(prod.current_node.ttl(), Duration::from_secs(120));
            assert_eq!(prod.node_by_id.ttl(), Duration::from_secs(120));
            let dev = OverlayCaches::new("test");
            assert!(dev.node_identity.ttl().is_zero());
            assert!(dev.current_node.ttl().is_zero());
            assert!(dev.node_by_id.ttl().is_zero());
        }
        let cc = meshharbor_core::ControlCache::new();
        let warm_caches = OverlayCaches::with_ttl(Duration::from_secs(120));
        let net_id = n1.network_id;
        let ep = cc.overlay_nodes_by_net.capture_epoch(&net_id);
        warm_node_caches_if_epoch_inner(&cc, &warm_caches, net_id, ep, &[n1.clone(), n2.clone()]);
        assert!(warm_caches.node_by_id.get_cached(&n1_id).is_some());
        assert!(warm_caches.current_node.get_cached(&(t1, "m1".to_string())).is_some());
        assert_eq!(
            warm_caches.node_identity.get_cached(&NodeIdentity::Agent(a1)),
            Some((t1, "m1".to_string()))
        );
        // Stale epoch after an invalidation MUST NOT repopulate evicted slots.
        cc.overlay_nodes_by_net.invalidate(&net_id);
        warm_caches.node_by_id.invalidate(&n1_id);
        warm_node_caches_if_epoch_inner(&cc, &warm_caches, net_id, ep, std::slice::from_ref(&n1));
        assert!(warm_caches.node_by_id.get_cached(&n1_id).is_none());

        // WS-3: Per-agent token bucket (burst 20, refill 10/s), per-denied-pair cooldown,
        // and narrow carrier-policy negative memo fenced by (zone_rev, auth_rev, elig_gen, derp_mux_failed).
        let t0 = Instant::now();
        for _ in 0..20 {
            assert!(caches.check_relay_request_agent_bucket(a1, t0));
        }
        assert!(!caches.check_relay_request_agent_bucket(a1, t0));
        // Unrelated agent a2 keeps its full independent burst.
        assert!(caches.check_relay_request_agent_bucket(a2, t0));
        // After 200ms at 10/s, 2 tokens refilled.
        assert!(caches.check_relay_request_agent_bucket(a1, t0 + Duration::from_millis(200)));

        assert!(!caches.is_relay_pair_denied_cooldown(n1_id, n2.id.unwrap(), t0));
        caches.note_relay_pair_denied(n1_id, n2.id.unwrap(), t0);
        assert!(caches.is_relay_pair_denied_cooldown(
            n1_id,
            n2.id.unwrap(),
            t0 + Duration::from_secs(2)
        ));
        assert!(!caches.is_relay_pair_denied_cooldown(
            n1_id,
            n2.id.unwrap(),
            t0 + Duration::from_secs(6)
        ));

        let k1 = (n1_id, n2.id.unwrap(), 1u64, 10u64, 5u64, false);
        caches.note_carrier_negative_memo(k1, t0);
        assert!(caches.has_carrier_negative_memo(&k1, t0 + Duration::from_secs(5)));
        // Changing eligibility_gen (org relay comes online) or derp_mux_failed misses immediately!
        assert!(!caches.has_carrier_negative_memo(
            &(n1_id, n2.id.unwrap(), 1, 10, 6, false),
            t0 + Duration::from_secs(5)
        ));
        assert!(!caches.has_carrier_negative_memo(
            &(n1_id, n2.id.unwrap(), 1, 10, 5, true),
            t0 + Duration::from_secs(5)
        ));

        // WS-5: Lexicographic watermark coalescing keeps max (auth_revision, epoch).
        caches.enqueue_watermark(n1_id, 100, 5);
        caches.enqueue_watermark(n1_id, 50, 6);
        caches.enqueue_watermark(n1_id, 999, 4); // stale rev must not regress
        let drained = caches.drain_watermarks();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].node_id, n1_id);
        assert_eq!(drained[0].auth_revision, 6);
        assert_eq!(drained[0].netmap_epoch, 50);
        assert!(caches.drain_watermarks().is_empty());
    }

    #[test]
    fn unchanged_trickle_fanout_suppression_respects_status_freshness_and_changes() {
        let now_ms = now_ms_truncated().timestamp_millis();
        let mut prev = node("box-1", "100.64.0.10");
        prev.status = AgentStatus::Online;
        prev.last_seen_at = DateTime::from_millis(now_ms - 5_000);
        prev.endpoints = vec!["198.51.100.1:41641".to_string()];
        prev.srflx_endpoints = vec!["203.0.113.2:41641".to_string()];
        prev.srflx_nat = Some("cone".to_string());
        prev.udp_dialer_ok = Some(true);
        let caps = meshharbor_remote_control::signaling::CapVectorWire {
            stun_udp: true,
            relay_band_udp: Some(true),
            derp_ws_ok: true,
        };
        prev.caps = Some(caps);
        prev.caps_measured_at = Some(DateTime::from_millis(now_ms - 60_000));

        assert!(endpoints_fanout_unchanged(
            Some(&prev),
            &prev.endpoints,
            now_ms
        ));
        assert!(!endpoints_fanout_unchanged(
            Some(&prev),
            &["198.51.100.9:41641".to_string()],
            now_ms
        ));
        assert!(srflx_fanout_unchanged(
            Some(&prev),
            &prev.srflx_endpoints,
            Some("cone"),
            Some(true),
            now_ms
        ));
        assert!(!srflx_fanout_unchanged(
            Some(&prev),
            &prev.srflx_endpoints,
            Some("symmetric"),
            Some(true),
            now_ms
        ));
        assert!(!srflx_fanout_unchanged(
            Some(&prev),
            &prev.srflx_endpoints,
            Some("cone"),
            Some(false),
            now_ms
        ));
        assert!(netcheck_fanout_unchanged(Some(&prev), caps));
        let changed_caps = meshharbor_remote_control::signaling::CapVectorWire {
            stun_udp: false,
            ..caps
        };
        assert!(!netcheck_fanout_unchanged(Some(&prev), changed_caps));

        // Offline or stale last_seen_at must NOT suppress fan-out.
        let mut offline = prev.clone();
        offline.status = AgentStatus::Offline;
        assert!(!endpoints_fanout_unchanged(
            Some(&offline),
            &offline.endpoints,
            now_ms
        ));
        assert!(!srflx_fanout_unchanged(
            Some(&offline),
            &offline.srflx_endpoints,
            Some("cone"),
            Some(true),
            now_ms
        ));
        assert!(!netcheck_fanout_unchanged(Some(&offline), caps));

        let mut stale_seen = prev.clone();
        stale_seen.last_seen_at = DateTime::from_millis(now_ms - NODE_STALE_AFTER_MS);
        assert!(!endpoints_fanout_unchanged(
            Some(&stale_seen),
            &stale_seen.endpoints,
            now_ms
        ));
        assert!(!srflx_fanout_unchanged(
            Some(&stale_seen),
            &stale_seen.srflx_endpoints,
            Some("cone"),
            Some(true),
            now_ms
        ));

        // Unchanged caps measured 25 min ago MUST persist to refresh `caps_measured_at`
        // (preventing 60-min `fresh_caps` expiry, P1-26) while still suppressing peer fan-out.
        let mut aging_caps = prev.clone();
        aging_caps.caps_measured_at = Some(DateTime::from_millis(now_ms - 25 * 60 * 1000));
        assert!(netcheck_fanout_unchanged(Some(&aging_caps), caps));
        assert!(netcheck_needs_persist(Some(&aging_caps), caps, now_ms));

        // Fresh unchanged caps (< 20 min old) skip both DB write and fan-out.
        assert!(!netcheck_needs_persist(Some(&prev), caps, now_ms));

        // Expired caps_measured_at must NOT suppress netcheck fan-out.
        let mut stale_caps = prev;
        stale_caps.caps_measured_at = Some(DateTime::from_millis(now_ms - 90 * 60 * 1000));
        assert!(!netcheck_fanout_unchanged(Some(&stale_caps), caps));
        assert!(netcheck_needs_persist(Some(&stale_caps), caps, now_ms));
    }

    #[test]
    fn p1_25_duplicate_key_classifier_separates_name_machine_and_ip() {
        assert_eq!(
            classify_node_create_duplicate(Some("uq_overlay_nodes_live_name"), ""),
            CreateDuplicateKind::Name
        );
        assert_eq!(
            classify_node_create_duplicate(Some("uq_overlay_nodes_live_machine"), ""),
            CreateDuplicateKind::Machine
        );
        assert_eq!(
            classify_node_create_duplicate(Some("uq_overlay_nodes_live_ip"), ""),
            CreateDuplicateKind::Ip
        );
        assert_eq!(
            classify_node_create_duplicate(
                None,
                "Key (tenant_id, network_id, name)=(a, b, laptop) already exists."
            ),
            CreateDuplicateKind::Name
        );
        assert_eq!(
            classify_node_create_duplicate(
                None,
                "Key (tenant_id, machine_id)=(a, m1) already exists."
            ),
            CreateDuplicateKind::Machine
        );
    }

    #[test]
    fn fan_batch_context_requires_exact_auth_revision_match() {
        let ctx = FanBatchContext {
            auth_revision: 7,
            peer_sources: HashMap::new(),
            batch_zones: HashMap::new(),
            reach: HashMap::new(),
            containment: TenantContainment::default(),
        };
        assert!(ctx.matches_revision(7));
        assert!(!ctx.matches_revision(8));
        assert!(!ctx.matches_revision(6));
    }

    #[test]
    fn relay_addresses_moved_canonicalizes_reordered_candidates_while_observing_real_moves() {
        let make = |srflx: &[&str], lan: &[&str], eps: &[&str]| {
            let mut n = node("r1", "100.64.0.1");
            n.srflx_endpoints = srflx.iter().map(|s| (*s).to_string()).collect();
            n.lan_endpoints = lan.iter().map(|s| (*s).to_string()).collect();
            n.endpoints = eps.iter().map(|s| (*s).to_string()).collect();
            n
        };
        let a = make(
            &["8.8.8.8:40001", "1.1.1.1:40002"],
            &["202.181.7.6:41641", "192.168.1.2:41641"],
            &["9.9.9.9:50001"],
        );
        let b_reordered_same_ips = make(
            &["1.1.1.1:59001", "8.8.8.8:59002"],
            &["202.181.7.6:49999"],
            &["9.9.9.9:60001"],
        );
        assert!(
            !relay_addresses_moved(&a, &b_reordered_same_ips),
            "reordered identical IPs with different ports must not trigger backbone sync"
        );
        let c_moved_ip = make(
            &["8.8.4.4:40001", "1.1.1.1:40002"],
            &["202.181.7.6:41641"],
            &["9.9.9.9:50001"],
        );
        assert!(
            relay_addresses_moved(&a, &c_moved_ip),
            "a genuinely changed public srflx IP must trigger backbone sync"
        );
    }

    #[test]
    fn next_epoch_is_strictly_monotonic_and_join_retry_backoff_is_bounded_with_jitter() {
        let mut prev = next_epoch();
        for _ in 0..256 {
            let next = next_epoch();
            assert!(
                next > prev,
                "rapid next_epoch() calls must strictly increase: {next} <= {prev}"
            );
            prev = next;
        }
        let expected_caps = [200u64, 500, 1000, 2000, 4000, 8000, 8000];
        for (attempt, cap) in expected_caps.into_iter().enumerate() {
            assert_eq!(join_retry_backoff_ms(attempt, 0.0), 50);
            assert_eq!(join_retry_backoff_ms(attempt, 1.0), cap);
            let mid = join_retry_backoff_ms(attempt, 0.5);
            assert!((50..=cap).contains(&mid));
        }
    }

    #[test]
    fn tenant_refan_coalescing_dedups_same_revision_and_runs_on_new_or_forced_change() {
        // First pass on rev 5 -> must NOT coalesce.
        assert!(!should_coalesce_tenant_refan(None, 5, false));
        // Repeated hellos on same committed rev 5 -> MUST coalesce.
        assert!(should_coalesce_tenant_refan(Some(5), 5, false));
        assert!(should_coalesce_tenant_refan(Some(6), 5, false));
        // Revision advanced 5 -> 6 -> must NOT coalesce.
        assert!(!should_coalesce_tenant_refan(Some(5), 6, false));
        // Forced real zone policy change -> must NOT coalesce even at same revision.
        assert!(!should_coalesce_tenant_refan(Some(5), 5, true));
        // Uncommitted rev 0 -> never coalesces.
        assert!(!should_coalesce_tenant_refan(Some(0), 0, false));
    }

    #[tokio::test]
    async fn nonblocking_tunnel_client_dispatch_never_blocks_on_stalled_peers_and_preserves_fifo() {
        let cancels: crate::TunnelClientCancels = std::sync::Arc::new(dashmap::DashMap::new());

        // 1. 20 completely stalled tunnel clients (capacity-1 channels already full):
        //    non-blocking dispatch must complete in far under 200 ms (previously 20 × 100 ms = 2 s!).
        let mut stalled_rxs = Vec::new();
        let mut stalled_flags = Vec::new();
        let mut stalled_ids = Vec::new();
        for _ in 0..20 {
            let cid = ObjectId::new();
            let (tx, rx) = tokio::sync::mpsc::channel::<ServerMsg>(1);
            let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let notify = std::sync::Arc::new(tokio::sync::Notify::new());
            cancels.insert(cid, (tx.downgrade(), flag.clone(), notify));
            // Fill the 1-slot channel so the next send hits backpressure.
            tx.try_send(ServerMsg::OverlayNetmapDelta {
                epoch: 1,
                auth_revision: 1,
                upserts: vec![],
                removes: vec![],
            })
            .unwrap();
            stalled_rxs.push((tx, rx));
            stalled_flags.push(flag);
            stalled_ids.push(cid);
        }

        let start = Instant::now();
        for (i, cid) in stalled_ids.iter().enumerate() {
            assert!(dispatch_to_tunnel_client_nonblocking_with_cancels(
                &cancels,
                *cid,
                stalled_rxs[i].0.clone(),
                ServerMsg::OverlayNetmapDelta {
                    epoch: 2,
                    auth_revision: 1,
                    upserts: vec![],
                    removes: vec![],
                },
            ));
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(80),
            "non-blocking dispatch across 20 stalled tunnel clients must not sleep sequentially; took {elapsed:?}"
        );

        // Background drainers eventually disconnect permanently stalled sockets after ~100 ms.
        tokio::time::sleep(std::time::Duration::from_millis(220)).await;
        assert!(
            stalled_flags
                .iter()
                .all(|f| f.load(std::sync::atomic::Ordering::Acquire)),
            "permanently stalled tunnel clients must still be disconnected for full resync"
        );
        drop(stalled_rxs);

        // 2. Transiently backpressured client that drains shortly after receives strict FIFO order.
        let fifo_cid = ObjectId::new();
        let (fifo_tx, mut fifo_rx) = tokio::sync::mpsc::channel::<ServerMsg>(1);
        let fifo_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        cancels.insert(
            fifo_cid,
            (
                fifo_tx.downgrade(),
                fifo_flag.clone(),
                std::sync::Arc::new(tokio::sync::Notify::new()),
            ),
        );
        for ep in 1..=6u64 {
            assert!(dispatch_to_tunnel_client_nonblocking_with_cancels(
                &cancels,
                fifo_cid,
                fifo_tx.clone(),
                ServerMsg::OverlayNetmapDelta {
                    epoch: ep,
                    auth_revision: 1,
                    upserts: vec![],
                    removes: vec![],
                },
            ));
        }
        let mut received_epochs = Vec::new();
        for _ in 0..6 {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(1), fifo_rx.recv())
                .await
                .expect("drainer delivers queued message")
                .expect("channel open");
            if let ServerMsg::OverlayNetmapDelta { epoch, .. } = msg {
                received_epochs.push(epoch);
            }
        }
        assert_eq!(received_epochs, vec![1, 2, 3, 4, 5, 6]);
        assert!(!fifo_flag.load(std::sync::atomic::Ordering::Acquire));

        // 3. P1-4: Replacement socket evicting a backpressured dispatcher must
        //    NOT leak the evicted worker task (the old `target_tx` strong count
        //    must drop back to 1 once the old worker finishes draining & exits!).
        let repl_cid = ObjectId::new();
        let (old_tx, mut old_rx) = tokio::sync::mpsc::channel::<ServerMsg>(1);
        let (new_tx, mut new_rx) = tokio::sync::mpsc::channel::<ServerMsg>(1);
        // Fill old_tx so dispatch spawns a background dispatcher holding a clone of old_tx.
        old_tx
            .try_send(ServerMsg::OverlayNetmapDelta {
                epoch: 10,
                auth_revision: 1,
                upserts: vec![],
                removes: vec![],
            })
            .unwrap();
        assert!(dispatch_to_tunnel_client_nonblocking_with_cancels(
            &cancels,
            repl_cid,
            old_tx.clone(),
            ServerMsg::OverlayNetmapDelta {
                epoch: 11,
                auth_revision: 1,
                upserts: vec![],
                removes: vec![],
            },
        ));
        // Evict old dispatcher by dispatching on the replacement socket `new_tx`.
        assert!(dispatch_to_tunnel_client_nonblocking_with_cancels(
            &cancels,
            repl_cid,
            new_tx.clone(),
            ServerMsg::OverlayNetmapDelta {
                epoch: 20,
                auth_revision: 1,
                upserts: vec![],
                removes: vec![],
            },
        ));
        assert!(new_rx.try_recv().is_ok());
        // Drain old_rx so the evicted worker finishes draining its 1 queued message
        // and must then exit IMMEDIATELY (dropping its `old_tx` clone so `old_rx` closes!).
        let _ = old_rx.recv().await;
        let _ = old_rx.recv().await;
        drop(old_tx);
        let closed = tokio::time::timeout(std::time::Duration::from_millis(250), old_rx.recv())
            .await
            .expect("evicted dispatcher worker must exit promptly without leaking");
        assert!(closed.is_none(), "old channel must close once evicted worker exits");
    }

    #[test]
    fn dedup_netmap_kwg_ips_withholds_recipient_and_cross_peer_collisions() {
        let mk_peer = |overlay_ip: &str, kwg_ip: &str, seed: u8| -> NetmapPeer {
            use base64::Engine as _;
            let pk = base64::engine::general_purpose::STANDARD.encode([seed; 32]);
            serde_json::from_value(serde_json::json!({
                "node_id": ObjectId::new().to_hex(),
                "overlay_ip": overlay_ip,
                "name": format!("p-{seed}"),
                "wg_public_key": pk,
                "endpoints": [],
                "reachable": true,
                "kwg_pubkey": pk,
                "kwg_port": 51822,
                "kwg_ip": kwg_ip,
            }))
            .unwrap()
        };

        let mut peers = vec![
            // Collides with recipient's own derived 100.126.0.7 (recipient is 100.65.0.7).
            mk_peer("100.66.0.7", "100.126.0.7", 1),
            // First peer claiming 100.126.0.8 wins.
            mk_peer("100.65.0.8", "100.126.0.8", 2),
            // Second peer from another /16 deriving duplicate 100.126.0.8 must be stripped.
            mk_peer("100.66.0.8", "100.126.0.8", 3),
            // Unique peer 100.126.0.9 stays intact.
            mk_peer("100.65.0.9", "100.126.0.9", 4),
        ];

        dedup_netmap_kwg_ips("100.65.0.7", &mut peers);

        // Peer 0 collided with recipient -> all kwg_* fields stripped.
        assert!(peers[0].kwg_ip.is_none());
        assert!(peers[0].kwg_pubkey.is_none());
        assert!(peers[0].kwg_port.is_none());

        // Peer 1 kept 100.126.0.8.
        assert_eq!(peers[1].kwg_ip.as_deref(), Some("100.126.0.8"));
        assert!(peers[1].kwg_pubkey.is_some());
        assert_eq!(peers[1].kwg_port, Some(51822));

        // Peer 2 collided with Peer 1 -> all kwg_* fields stripped.
        assert!(peers[2].kwg_ip.is_none());
        assert!(peers[2].kwg_pubkey.is_none());
        assert!(peers[2].kwg_port.is_none());

        // Peer 3 unaffected.
        assert_eq!(peers[3].kwg_ip.as_deref(), Some("100.126.0.9"));
        assert_eq!(peers[3].kwg_port, Some(51822));

        // Pre-existing v7.5.0 overlay nodes sitting directly in `100.126.0.0/16` must ALSO
        // withhold colliding KWG adverts (both recipient match and peer overlay_ip match).
        let mut mixed = vec![
            // Legacy peer holding regular overlay_ip 100.126.0.2 (no kwg_* advert).
            serde_json::from_value::<NetmapPeer>(serde_json::json!({
                "node_id": ObjectId::new().to_hex(),
                "overlay_ip": "100.126.0.2",
                "name": "legacy-126",
                "wg_public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "endpoints": [],
                "reachable": true,
            }))
            .unwrap(),
            // Newer peer 100.65.0.2 advertising kwg_ip 100.126.0.2 -> MUST be withheld!
            mk_peer("100.65.0.2", "100.126.0.2", 5),
            // Peer advertising recipient's own legacy overlay_ip 100.126.0.10 -> MUST be withheld!
            mk_peer("100.65.0.10", "100.126.0.10", 6),
        ];
        dedup_netmap_kwg_ips("100.126.0.10", &mut mixed);
        assert!(mixed[1].kwg_ip.is_none());
        assert!(mixed[1].kwg_pubkey.is_none());
        assert!(mixed[2].kwg_ip.is_none());
        assert!(mixed[2].kwg_pubkey.is_none());
    }

    #[test]
    fn backbone_only_peer_retains_kwg_advert_while_stripping_endpoints_and_deduping_collisions() {
        use base64::Engine as _;
        let recipient = node("po0-hk", "100.65.0.10");
        let mut peer_node = node("po0-gz", "100.65.0.11");
        peer_node.endpoints = vec!["198.51.100.9:3478".into()];
        peer_node.lan_endpoints = vec!["172.31.8.41:41641".into()];
        peer_node.srflx_endpoints = vec!["81.71.126.162:41641".into()];

        let pubkey = base64::engine::general_purpose::STANDARD.encode([11u8; 32]);
        let adv = meshharbor_remote_control::signaling::KwgFastlaneAdvert {
            pubkey: pubkey.clone(),
            port: 51822,
            ip: "100.126.0.11".into(),
        };

        // 1. `line_only` strips all direct/LAN/srflx/relay endpoints while preserving KWG metadata.
        let mut row = to_netmap_peer(&peer_node, true);
        row.kwg_pubkey = Some(pubkey.clone());
        row.kwg_port = Some(51822);
        row.kwg_ip = Some("100.126.0.11".into());
        let lined = line_only(row);
        assert!(lined.backbone_only);
        assert!(lined.endpoints.is_empty());
        assert!(lined.lan_endpoints.is_empty());
        assert!(lined.srflx_endpoints.is_empty());
        assert!(lined.relay_strategy.is_none());
        assert_eq!(lined.kwg_pubkey.as_deref(), Some(pubkey.as_str()));
        assert_eq!(lined.kwg_port, Some(51822));
        assert_eq!(lined.kwg_ip.as_deref(), Some("100.126.0.11"));

        // 2. `stamp_kwg_advert` also stamps KWG metadata on a `backbone_only` peer
        //    (e.g. `to_netmap_peer` -> `line_only` -> `stamp_row`), while still enforcing
        //    collision guards against the recipient's own `100.126.x.y` and `dedup_netmap_kwg_ips`.
        let mut fresh_lined = line_only(to_netmap_peer(&peer_node, true));
        assert!(fresh_lined.kwg_ip.is_none());
        stamp_kwg_advert(&mut fresh_lined, &recipient, &peer_node, Some(adv.clone()));
        assert!(fresh_lined.backbone_only);
        assert!(fresh_lined.lan_endpoints.is_empty());
        assert!(fresh_lined.srflx_endpoints.is_empty());
        assert_eq!(fresh_lined.kwg_pubkey.as_deref(), Some(pubkey.as_str()));
        assert_eq!(fresh_lined.kwg_port, Some(51822));
        assert_eq!(fresh_lined.kwg_ip.as_deref(), Some("100.126.0.11"));

        // 3. `dedup_netmap_kwg_ips` still strips colliding `kwg_ip` on `backbone_only` peers.
        let mut colliding_peer = node("po0-gz-dup", "100.66.0.11");
        colliding_peer.srflx_endpoints = vec!["81.71.126.163:41641".into()];
        let mut dup_lined = line_only(to_netmap_peer(&colliding_peer, true));
        stamp_kwg_advert(&mut dup_lined, &recipient, &colliding_peer, Some(adv));
        let mut peers = vec![fresh_lined, dup_lined];
        dedup_netmap_kwg_ips(&recipient.overlay_ip, &mut peers);
        assert_eq!(peers[0].kwg_ip.as_deref(), Some("100.126.0.11"));
        assert!(peers[1].kwg_ip.is_none());
        assert!(peers[1].kwg_pubkey.is_none());
        assert!(peers[1].kwg_port.is_none());
    }

    #[test]
    fn external_containment_netmap_shaping_reply_only_acl_and_kwg_exclusion() {
        use base64::Engine as _;
        use meshharbor_remote_control::models::{
            OverlayAclMode, OverlayPolicy, OverlayRule, OverlaySelector, OverlayTarget, PortRange,
            ProtocolKind, TemporaryMark,
        };

        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let owner = ObjectId::new();

        let mut trusted = node("trusted-laptop", "100.65.0.10");
        trusted.id = Some(ObjectId::new());
        trusted.tenant_id = tid;
        trusted.supports_p2pctl = true;
        trusted.approved_routes = vec!["10.20.0.0/16".into()];

        let mut contained = node("shared-gpu-box", "100.65.0.11");
        contained.id = Some(ObjectId::new());
        contained.tenant_id = tid;
        contained.supports_p2pctl = true;
        contained.approved_routes = vec!["10.30.0.0/16".into()];

        let mut contained2 = node("shared-gpu-box-2", "100.65.0.12");
        contained2.id = Some(ObjectId::new());
        contained2.tenant_id = tid;

        let mut guest = node("guest-host", "100.65.0.13");
        guest.id = Some(ObjectId::new());
        guest.tenant_id = tid;
        guest.temporary = Some(TemporaryMark {
            feature_grants: vec![],
            ssh_port: Some(2222),
            invite_id: ObjectId::new(),
            inviter_user_id: owner,
            allow_role_ids: vec![],
            also_user_ids: vec![],
        });

        let src_trusted = OverlaySource {
            node_id: trusted.id.unwrap(),
            owner_user_id: Some(owner),
            role_ids: vec![],
        };
        let src_contained = OverlaySource {
            node_id: contained.id.unwrap(),
            owner_user_id: Some(owner),
            role_ids: vec![],
        };
        let src_contained2 = OverlaySource {
            node_id: contained2.id.unwrap(),
            owner_user_id: Some(owner),
            role_ids: vec![],
        };
        let src_guest = OverlaySource {
            node_id: guest.id.unwrap(),
            owner_user_id: None,
            role_ids: vec![],
        };

        let trusted_fact = ContainmentFact {
            contained: false,
            exposure_epoch: 0,
        };
        let contained_fact = ContainmentFact {
            contained: true,
            exposure_epoch: 3,
        };
        let restored_fact = ContainmentFact {
            contained: false,
            exposure_epoch: 4,
        };

        // 1. Under OverlayAclMode::Off, Warn, AND Enforce (with trusted -> contained allowed):
        //    Trusted X's view of contained B MUST have reply_only_peer = true,
        //    ingress_rules = Some([]), ingress_rules_preview = None, routes = [],
        //    origin_exposure_epoch = Some(3), and KWG stripped.
        let trusted_to_contained = vec![OverlayPolicy {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            name: "trusted-to-contained".into(),
            enabled: true,
            sources: vec![OverlaySelector::NodeId {
                node_id: trusted.id.unwrap(),
            }],
            via: vec![OverlayTarget::NodeId {
                node_id: contained.id.unwrap(),
            }],
            destinations: vec![OverlayRule {
                expires_at_ms: None,
                cidr: "100.65.0.11/32".into(),
                port_range: PortRange { low: 22, high: 22 },
                proto: ProtocolKind::Tcp,
            }],
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }];
        let pubkey = base64::engine::general_purpose::STANDARD.encode([0x55u8; 32]);
        let adv_contained = meshharbor_remote_control::signaling::KwgFastlaneAdvert {
            pubkey: pubkey.clone(),
            port: 51822,
            ip: "100.126.0.11".into(),
        };
        let adv_trusted = meshharbor_remote_control::signaling::KwgFastlaneAdvert {
            pubkey: pubkey.clone(),
            port: 51822,
            ip: "100.126.0.10".into(),
        };

        for (mode, policies) in [
            (OverlayAclMode::Off, vec![]),
            (OverlayAclMode::Warn, vec![]),
            (OverlayAclMode::Enforce, trusted_to_contained.clone()),
        ] {
            let acl = AclCtx { mode, policies };
            let mut x_sees_b = shape_peer_with_containment(
                &acl,
                &trusted,
                &src_trusted,
                &contained,
                Some(&src_contained),
                true,
                Zones::OFF,
                trusted_fact,
                contained_fact,
            )
            .expect("trusted X must still see contained B for inbound access");
            assert!(x_sees_b.reply_only_peer, "mode={mode:?}");
            assert_eq!(x_sees_b.ingress_rules, Some(Vec::new()), "mode={mode:?}");
            assert_eq!(x_sees_b.ingress_rules_preview, None, "mode={mode:?}");
            assert!(x_sees_b.routes.is_empty(), "mode={mode:?}");
            assert_eq!(x_sees_b.origin_exposure_epoch, Some(3), "mode={mode:?}");

            // KWG advert MUST be withheld when peer is contained.
            stamp_kwg_advert_with_containment(
                &mut x_sees_b,
                &trusted,
                &contained,
                Some(adv_contained.clone()),
                false,
                true,
            );
            assert!(x_sees_b.kwg_pubkey.is_none());
            assert!(x_sees_b.kwg_port.is_none());
            assert!(x_sees_b.kwg_ip.is_none());

            // Contained B's view of trusted X MUST anonymize fleet identity & strip KWG/routes.
            let mut b_sees_x = shape_peer_with_containment(
                &acl,
                &contained,
                &src_contained,
                &trusted,
                Some(&src_trusted),
                true,
                Zones::OFF,
                contained_fact,
                trusted_fact,
            )
            .expect("contained B keeps anonymized transport row for X->B replies");
            assert_eq!(b_sees_x.name, "", "mode={mode:?}");
            assert_eq!(b_sees_x.agent_id, None, "mode={mode:?}");
            assert!(!b_sees_x.supports_p2pctl, "mode={mode:?}");
            assert!(b_sees_x.routes.is_empty(), "mode={mode:?}");
            assert!(!b_sees_x.reply_only_peer, "mode={mode:?}");

            stamp_kwg_advert_with_containment(
                &mut b_sees_x,
                &contained,
                &trusted,
                Some(adv_trusted.clone()),
                true,
                false,
            );
            assert!(b_sees_x.kwg_pubkey.is_none());
            assert!(b_sees_x.kwg_port.is_none());
            assert!(b_sees_x.kwg_ip.is_none());
        }

        // 2. Contained <-> Contained and Contained <-> Temporary MUST be withheld completely.
        let acl_off = AclCtx::off();
        assert!(
            shape_peer_with_containment(
                &acl_off,
                &contained,
                &src_contained,
                &contained2,
                Some(&src_contained2),
                true,
                Zones::OFF,
                contained_fact,
                contained_fact,
            )
            .is_none(),
            "contained <-> contained must be withheld even when ACL=Off"
        );
        assert!(
            shape_peer_with_containment(
                &acl_off,
                &contained,
                &src_contained,
                &guest,
                Some(&src_guest),
                true,
                Zones::OFF,
                contained_fact,
                trusted_fact,
            )
            .is_none(),
            "contained -> temporary must be withheld even when ACL=Off"
        );
        assert!(
            shape_peer_with_containment(
                &acl_off,
                &guest,
                &src_guest,
                &contained,
                Some(&src_contained),
                true,
                Zones::OFF,
                trusted_fact,
                contained_fact,
            )
            .is_none(),
            "temporary -> contained must be withheld even when ACL=Off"
        );

        // 3. Under Enforce, a policy allowing ONLY contained -> trusted yields None in BOTH directions.
        let contained_to_trusted_only = AclCtx {
            mode: OverlayAclMode::Enforce,
            policies: vec![OverlayPolicy {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                name: "contained-to-trusted".into(),
                enabled: true,
                sources: vec![OverlaySelector::NodeId {
                    node_id: contained.id.unwrap(),
                }],
                via: vec![OverlayTarget::NodeId {
                    node_id: trusted.id.unwrap(),
                }],
                destinations: vec![OverlayRule {
                    expires_at_ms: None,
                    cidr: "100.65.0.10/32".into(),
                    port_range: PortRange { low: 22, high: 22 },
                    proto: ProtocolKind::Tcp,
                }],
                created_at: now,
                updated_at: now,
                deleted_at: None,
            }],
        };
        assert!(
            shape_peer_with_containment(
                &contained_to_trusted_only,
                &trusted,
                &src_trusted,
                &contained,
                Some(&src_contained),
                true,
                Zones::OFF,
                trusted_fact,
                contained_fact,
            )
            .is_none()
        );
        assert!(
            shape_peer_with_containment(
                &contained_to_trusted_only,
                &contained,
                &src_contained,
                &trusted,
                Some(&src_trusted),
                true,
                Zones::OFF,
                contained_fact,
                trusted_fact,
            )
            .is_none()
        );

        // 4. MagicDNS is stripped for contained nodes and retained for trusted nodes.
        assert_eq!(
            magic_dns_for_node_with_containment(
                &contained,
                true,
                Some("mesh.internal".into()),
                vec!["1.1.1.1".into()],
            ),
            (None, Vec::new())
        );
        assert_eq!(
            magic_dns_for_node_with_containment(
                &trusted,
                false,
                Some("mesh.internal".into()),
                vec!["1.1.1.1".into()],
            ),
            (Some("mesh.internal".into()), vec!["1.1.1.1".into()])
        );

        // 5. Restored node keeps non-zero origin_exposure_epoch (revoking old offline caps)
        //    while clearing reply_only_peer and allowing KWG again.
        let mut x_sees_restored = shape_peer_with_containment(
            &acl_off,
            &trusted,
            &src_trusted,
            &contained,
            Some(&src_contained),
            true,
            Zones::OFF,
            trusted_fact,
            restored_fact,
        )
        .expect("restored peer visible");
        assert!(!x_sees_restored.reply_only_peer);
        assert_eq!(x_sees_restored.origin_exposure_epoch, Some(4));
        assert_eq!(x_sees_restored.ingress_rules, None);
        stamp_kwg_advert_with_containment(
            &mut x_sees_restored,
            &trusted,
            &contained,
            Some(adv_contained),
            false,
            false,
        );
        assert_eq!(x_sees_restored.kwg_pubkey.as_deref(), Some(pubkey.as_str()));
        assert_eq!(x_sees_restored.kwg_port, Some(51822));
        assert_eq!(x_sees_restored.kwg_ip.as_deref(), Some("100.126.0.11"));

        // 6. Enforce + BIDIR_PEER_VISIBILITY=false: authorized trusted A -> contained B
        //    MUST preserve B's anonymized return-transport row for A so WireGuard
        //    handshakes and A -> B replies complete, while A remains reply_only_peer=true
        //    and ordinary non-contained pairs keep strict bidir=false behavior.
        let enforce_trusted_to_contained = AclCtx {
            mode: OverlayAclMode::Enforce,
            policies: trusted_to_contained.clone(),
        };
        let x_sees_b_no_bidir = shape_peer_with_containment_and_bidir(
            &enforce_trusted_to_contained,
            &trusted,
            &src_trusted,
            &contained,
            Some(&src_contained),
            true,
            Zones::OFF,
            trusted_fact,
            contained_fact,
            false,
        )
        .expect("trusted A must still see contained B under Enforce with bidir=false");
        assert!(x_sees_b_no_bidir.reply_only_peer);
        assert_eq!(x_sees_b_no_bidir.ingress_rules, Some(Vec::new()));

        let b_sees_x_no_bidir = shape_peer_with_containment_and_bidir(
            &enforce_trusted_to_contained,
            &contained,
            &src_contained,
            &trusted,
            Some(&src_trusted),
            true,
            Zones::OFF,
            contained_fact,
            trusted_fact,
            false,
        )
        .expect("contained B MUST retain anonymized return-transport row for trusted A even when BIDIR_PEER_VISIBILITY=false");
        assert_eq!(b_sees_x_no_bidir.name, "");
        assert_eq!(b_sees_x_no_bidir.agent_id, None);
        assert!(!b_sees_x_no_bidir.supports_p2pctl);
        assert!(b_sees_x_no_bidir.routes.is_empty());
        assert!(b_sees_x_no_bidir.kwg_ip.is_none());
        assert!(
            b_sees_x_no_bidir
                .ingress_rules
                .as_ref()
                .is_some_and(|r| !r.is_empty()),
            "contained B must still admit A's authorized inbound rule"
        );

        // Unauthorized contained -> trusted only MUST STILL be withheld under bidir=false.
        assert!(
            shape_peer_with_containment_and_bidir(
                &contained_to_trusted_only,
                &contained,
                &src_contained,
                &trusted,
                Some(&src_trusted),
                true,
                Zones::OFF,
                contained_fact,
                trusted_fact,
                false,
            )
            .is_none()
        );

        // Ordinary non-contained one-way pair keeps strict bidir=false behavior.
        assert!(
            shape_peer_with_containment_and_bidir(
                &enforce_trusted_to_contained,
                &contained,
                &src_contained,
                &trusted,
                Some(&src_trusted),
                true,
                Zones::OFF,
                trusted_fact,
                trusted_fact,
                false,
            )
            .is_none(),
            "non-contained recipient must preserve BIDIR_PEER_VISIBILITY=false behavior"
        );
    }

    #[test]
    fn finish_peer_access_enforces_one_way_reply_only_for_db_management_devices() {
        use base64::Engine as _;
        use meshharbor_remote_control::models::OverlayAclMode;

        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let m1_agent = ObjectId::new();
        let m2_agent = ObjectId::new();
        let s1_agent = ObjectId::new();
        let s2_agent = ObjectId::new();

        let make_node = |agent_id: ObjectId, ip: &str, name: &str| {
            let mut n = node(name, ip);
            n.id = Some(ObjectId::new());
            n.tenant_id = tid;
            n.node_ref = NodeRef::Agent { agent_id };
            n.supports_p2pctl = true;
            n.approved_routes = vec!["10.99.0.0/24".into()];
            n
        };
        let m1 = make_node(m1_agent, "100.64.0.10", "mgmt-1");
        let m2 = make_node(m2_agent, "100.64.0.11", "mgmt-2");
        let s1 = make_node(s1_agent, "100.64.0.20", "std-1");
        let s2 = make_node(s2_agent, "100.64.0.21", "std-2");

        let src_of = |n: &OverlayNode| OverlaySource {
            node_id: n.id.unwrap(),
            owner_user_id: Some(owner),
            role_ids: vec![],
        };
        let acl_off = AclCtx {
            mode: OverlayAclMode::Off,
            policies: vec![],
        };
        let clean = ContainmentFact {
            contained: false,
            exposure_epoch: 0,
        };
        let containment = TenantContainment {
            facts: HashMap::new(),
            management_devices: BTreeSet::from([m1_agent, m2_agent]),
        };
        let pubkey = base64::engine::general_purpose::STANDARD.encode([0x55u8; 32]);
        let adv = |ip: &str| meshharbor_remote_control::signaling::KwgFastlaneAdvert {
            pubkey: pubkey.clone(),
            port: 51822,
            ip: ip.into(),
        };

        let shape = |recip: &OverlayNode, peer: &OverlayNode, kwg_ip: &str| {
            let mut p = shape_peer_with_containment(
                &acl_off,
                recip,
                &src_of(recip),
                peer,
                Some(&src_of(peer)),
                true,
                Zones::OFF,
                clean,
                clean,
            )
            .expect("peer visible");
            finish_peer_access(&mut p, recip, peer, Some(adv(kwg_ip)), &containment);
            p
        };

        // 1. Management (m1) receives Standard (s1): strict L3 reply-only protection!
        let m1_sees_s1 = shape(&m1, &s1, "100.126.0.20");
        assert!(
            m1_sees_s1.reply_only_peer,
            "management node must enforce reply_only_peer against standard peer"
        );
        assert!(m1_sees_s1.allow_routed_replies);
        assert_eq!(m1_sees_s1.ingress_rules, Some(Vec::new()));
        assert!(m1_sees_s1.ingress_rules_preview.is_none());
        assert!(
            m1_sees_s1.kwg_ip.is_none(),
            "kernel fast-lane must be stripped across management/standard boundary"
        );

        // 2. Standard (s1) receives Management (m1): routes & p2pctl stripped, KWG withheld.
        let s1_sees_m1 = shape(&s1, &m1, "100.126.0.10");
        assert!(!s1_sees_m1.reply_only_peer);
        assert!(s1_sees_m1.routes.is_empty());
        assert!(!s1_sees_m1.supports_p2pctl);
        assert!(s1_sees_m1.kwg_ip.is_none());

        // 3. Management (m1) <-> Management (m2): symmetric peer allowed (not reply_only).
        let m1_sees_m2 = shape(&m1, &m2, "100.126.0.11");
        assert!(!m1_sees_m2.reply_only_peer);
        assert_eq!(m1_sees_m2.kwg_ip.as_deref(), Some("100.126.0.11"));

        // 4. Standard (s1) <-> Standard (s2): symmetric peer allowed (not reply_only).
        let s1_sees_s2 = shape(&s1, &s2, "100.126.0.21");
        assert!(!s1_sees_s2.reply_only_peer);
        assert_eq!(s1_sees_s2.kwg_ip.as_deref(), Some("100.126.0.21"));
    }
}
