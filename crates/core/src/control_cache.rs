// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Instance-owned, per-key epoch-fenced control-plane caches and revocation
//! broadcast channel.
//!
//! Every cache lives inside [`ControlCache`] (held as `Arc<ControlCache>` on
//! [`crate::Core`]) — NEVER in a process-global `LazyLock`. Parallel test
//! servers and multi-instance hosts therefore remain strictly isolated.
//!
//! Each key owns a [`CacheSlot`] carrying an atomic invalidation `epoch`, a
//! short-held `RwLock<Option<(V, Instant)>>`, and a per-key `tokio::sync::Mutex`
//! for single-flight deduplication:
//!
//! - Fast path checks `(val, expires_at)` without touching the `inflight` mutex.
//! - Miss path clones the `Arc<CacheSlot>` (dropping the `DashMap` shard guard
//!   before any `.await`), acquires `inflight`, re-checks freshness, captures
//!   `epoch`, invokes `load().await?`, and **while holding `slot.value.write()`**
//!   verifies `slot.epoch == epoch` before storing.
//! - If an invalidation raced with the in-flight DB read (`slot.epoch != epoch`),
//!   the stale result is **discarded** (never cached and never returned) and
//!   retried up to `MAX_EPOCH_RETRIES` (2) times.

use std::future::Future;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use meshharbor_db::models::{Tenant, TenantMember};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{Agent, OverlayNetwork, OverlayNode, TunnelClient};
use meshharbor_services::dao::{
    agent::{AgentAdmissionFacts, AgentZoneProjection},
    native_session::NativeUserSession,
    user::UserAdmissionFacts,
};
use tokio::sync::{Mutex, Semaphore, broadcast};

/// Default TTL for control-plane caches (60 s), backed by explicit write-site
/// invalidation and cross-pod revocation broadcast.
pub const DEFAULT_CONTROL_CACHE_TTL: Duration = Duration::from_secs(60);

/// Default production safety TTL for full-row agent & tunnel-client caches
/// (30 s), backed by authoritative write-site and cross-pod invalidations.
pub const DEFAULT_AGENT_CACHE_TTL: Duration = Duration::from_secs(30);

/// Default production safety TTL for active overlay node lists (120 s), backed
/// by authoritative invalidation on join/leave/delete/key-rotation/rename.
pub const DEFAULT_OVERLAY_NODES_CACHE_TTL: Duration = Duration::from_secs(120);

/// Maximum number of retries when an in-flight load races with an invalidation.
const MAX_EPOCH_RETRIES: usize = 2;

/// Soft entry watermark above which idle expired/empty slots are swept.
const SWEEP_WATERMARK: usize = 8192;

/// Minimum interval between full-map eviction sweeps when live entries exceed
/// [`SWEEP_WATERMARK`], preventing O(N^2) maintenance on hot `put_direct` loops.
const SWEEP_MIN_INTERVAL_MS: u64 = 5_000;

/// Per-key slot holding the epoch fence, cached value + expiry, and
/// single-flight mutex.
pub struct CacheSlot<V> {
    epoch: AtomicU64,
    value: RwLock<Option<(V, Instant)>>,
    inflight: Mutex<()>,
}

impl<V> Default for CacheSlot<V> {
    fn default() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            value: RwLock::new(None),
            inflight: Mutex::new(()),
        }
    }
}

/// Instance-owned, single-flight, per-key epoch-fenced cache.
pub struct SingleFlightCache<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    slots: DashMap<K, Arc<CacheSlot<V>>>,
    ttl: Duration,
    created_at: Instant,
    /// Monotonic millisecond offset from `created_at` (plus 1; 0 = never swept)
    /// of the last `maybe_sweep()` execution.
    last_sweep_ms: AtomicU64,
}

impl<K, V> SingleFlightCache<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    pub fn new(ttl: Duration) -> Self {
        Self {
            slots: DashMap::new(),
            ttl,
            created_at: Instant::now(),
            last_sweep_ms: AtomicU64::new(0),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Return the cached value if present and unexpired without triggering a load.
    pub fn get_cached(&self, key: &K) -> Option<V> {
        if self.ttl.is_zero() {
            return None;
        }
        let slot = self.slots.get(key).map(|e| Arc::clone(e.value()))?;
        let now = Instant::now();
        let guard = slot.value.read().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|(_, expires_at)| now < *expires_at)
            .map(|(val, _)| val.clone())
    }

    /// Read a fresh cached value, or deduplicate concurrent misses per key
    /// while fencing out stale loads that raced with [`Self::invalidate`] or
    /// [`Self::put_direct`].
    ///
    /// Never holds a `DashMap` guard across `.await`. Never caches errors.
    pub async fn get_or_load<E, F, Fut>(&self, key: &K, mut load: F) -> Result<V, E>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        // Fast path: check fresh entry without touching the single-flight lock.
        if let Some(hit) = self.get_cached(key) {
            return Ok(hit);
        }

        // Obtain or allocate the per-key slot and release the DashMap guard
        // BEFORE acquiring the async single-flight mutex.
        let slot = self.get_or_create_slot(key);
        let _inflight = slot.inflight.lock().await;

        // Re-check after acquiring the single-flight lock: a preceding waiter
        // may have already populated a fresh value.
        if !self.ttl.is_zero() {
            let now = Instant::now();
            let guard = slot.value.read().unwrap_or_else(|e| e.into_inner());
            if let Some((val, expires_at)) = guard.as_ref()
                && now < *expires_at
            {
                return Ok(val.clone());
            }
        }

        let mut last_val: Option<V> = None;
        for _attempt in 0..=MAX_EPOCH_RETRIES {
            let captured_epoch = slot.epoch.load(Ordering::Acquire);
            let val = load().await?;

            // Re-check epoch while holding `value.write()` so a concurrent
            // `invalidate` / `put_direct` strictly serializes before or after
            // this store and can never be overwritten by a stale fill.
            let mut guard = slot.value.write().unwrap_or_else(|e| e.into_inner());
            if slot.epoch.load(Ordering::Acquire) == captured_epoch {
                if !self.ttl.is_zero() {
                    *guard = Some((val.clone(), Instant::now() + self.ttl));
                }
                drop(guard);
                self.maybe_sweep();
                return Ok(val);
            }
            // Epoch changed during `.await`: discard stale value and retry.
            drop(guard);
            last_val = Some(val);
        }

        // Exhausted retries under continuous invalidation churn: return the
        // most recent load without caching it.
        Ok(last_val.expect("retry loop runs at least once"))
    }

    /// Bump the key's epoch and clear its cached value so any concurrent
    /// in-flight load started before this call discards its stale result.
    pub fn invalidate(&self, key: &K) {
        let Some(slot) = self.slots.get(key).map(|e| Arc::clone(e.value())) else {
            return;
        };
        let mut guard = slot.value.write().unwrap_or_else(|e| e.into_inner());
        slot.epoch.fetch_add(1, Ordering::AcqRel);
        *guard = None;
    }

    /// Bump every slot's epoch and clear all cached values.
    pub fn invalidate_all(&self) {
        let slots: Vec<Arc<CacheSlot<V>>> =
            self.slots.iter().map(|e| Arc::clone(e.value())).collect();
        for slot in slots {
            let mut guard = slot.value.write().unwrap_or_else(|e| e.into_inner());
            slot.epoch.fetch_add(1, Ordering::AcqRel);
            *guard = None;
        }
    }

    /// Invalidate every slot whose key matches `pred`.
    pub fn invalidate_where(&self, mut pred: impl FnMut(&K) -> bool) {
        let slots: Vec<Arc<CacheSlot<V>>> = self
            .slots
            .iter()
            .filter(|e| pred(e.key()))
            .map(|e| Arc::clone(e.value()))
            .collect();
        for slot in slots {
            let mut guard = slot.value.write().unwrap_or_else(|e| e.into_inner());
            slot.epoch.fetch_add(1, Ordering::AcqRel);
            *guard = None;
        }
    }

    /// Invalidate every slot whose currently stored value matches `pred`.
    /// Note: bumps epoch and clears value atomically under `slot.value.write()`.
    pub fn invalidate_if_value(&self, mut pred: impl FnMut(&V) -> bool) {
        let slots: Vec<Arc<CacheSlot<V>>> =
            self.slots.iter().map(|e| Arc::clone(e.value())).collect();
        for slot in slots {
            let mut guard = slot.value.write().unwrap_or_else(|e| e.into_inner());
            let matched = guard.as_ref().is_some_and(|(v, _)| pred(v));
            if matched {
                slot.epoch.fetch_add(1, Ordering::AcqRel);
                *guard = None;
            }
        }
    }

    /// Capture the current per-key invalidation epoch BEFORE starting an
    /// external load, ensuring a slot exists so any concurrent invalidation or
    /// write-through bumps the observed epoch.
    pub fn capture_epoch(&self, key: &K) -> u64 {
        let slot = self.get_or_create_slot(key);
        slot.epoch.load(Ordering::Acquire)
    }

    /// Conditionally publish `value` only if `key`'s epoch still equals
    /// `expected_epoch` AND `allow_replace` approves replacing any currently
    /// cached unexpired value. Returns `true` when published.
    pub fn put_if_epoch_and<F>(
        &self,
        key: K,
        expected_epoch: u64,
        value: V,
        allow_replace: F,
    ) -> bool
    where
        F: FnOnce(&V) -> bool,
    {
        let slot = self.get_or_create_slot(&key);
        let mut guard = slot.value.write().unwrap_or_else(|e| e.into_inner());
        if slot.epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        let now = Instant::now();
        if let Some((existing, expires_at)) = guard.as_ref()
            && now < *expires_at
            && !allow_replace(existing)
        {
            return false;
        }
        slot.epoch.fetch_add(1, Ordering::AcqRel);
        if self.ttl.is_zero() {
            *guard = None;
        } else {
            *guard = Some((value, now + self.ttl));
        }
        drop(guard);
        self.maybe_sweep();
        true
    }

    /// Conditionally publish `value` only if `key`'s epoch still equals
    /// `expected_epoch`. Returns `true` when published.
    pub fn put_if_epoch(&self, key: K, expected_epoch: u64, value: V) -> bool {
        self.put_if_epoch_and(key, expected_epoch, value, |_| true)
    }

    /// Write-through / batched reconciler update: bumps epoch (fencing out any
    /// older in-flight load) and stores a fresh value directly.
    pub fn put_direct(&self, key: K, value: V) {
        let slot = self.get_or_create_slot(&key);
        let mut guard = slot.value.write().unwrap_or_else(|e| e.into_inner());
        slot.epoch.fetch_add(1, Ordering::AcqRel);
        if self.ttl.is_zero() {
            *guard = None;
        } else {
            *guard = Some((value, Instant::now() + self.ttl));
        }
        drop(guard);
        self.maybe_sweep();
    }

    /// Number of allocated key slots (for diagnostics and tests).
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    fn get_or_create_slot(&self, key: &K) -> Arc<CacheSlot<V>> {
        if let Some(existing) = self.slots.get(key) {
            return Arc::clone(existing.value());
        }
        Arc::clone(
            self.slots
                .entry(key.clone())
                .or_insert_with(|| Arc::new(CacheSlot::default()))
                .value(),
        )
    }

    /// Reclaim idle empty/expired slots when the table grows past the soft
    /// watermark, rate-limited to at most once per [`SWEEP_MIN_INTERVAL_MS`]
    /// so steady-state fleets >8,192 entries never degenerate to O(N^2) scans.
    /// Because `DashMap::retain` holds each shard write lock,
    /// `Arc::strong_count(slot) == 1` guarantees no task holds a reference to
    /// the slot (so an active in-flight load can never be orphaned from
    /// invalidations).
    fn maybe_sweep(&self) {
        if self.slots.len() <= SWEEP_WATERMARK {
            return;
        }
        let now = Instant::now();
        let now_ms = now
            .saturating_duration_since(self.created_at)
            .as_millis()
            .min(u128::from(u64::MAX - 1)) as u64
            + 1;
        let prev = self.last_sweep_ms.load(Ordering::Relaxed);
        if prev != 0 && now_ms.saturating_sub(prev) < SWEEP_MIN_INTERVAL_MS {
            return;
        }
        if self
            .last_sweep_ms
            .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        self.slots.retain(|_, slot| {
            if Arc::strong_count(slot) > 1 {
                return true;
            }
            let guard = slot.value.read().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .is_some_and(|(_, expires_at)| now < *expires_at)
        });
    }
}

/// High-priority control-plane revocation events broadcast to live sockets and
/// background reconcilers on this server instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationEvent {
    AgentRevoked {
        tenant_id: ObjectId,
        agent_id: ObjectId,
    },
    UserRevoked {
        user_id: ObjectId,
    },
    NativeSessionRevoked {
        session_id: ObjectId,
        user_id: ObjectId,
    },
    TenantSecurityBumped {
        tenant_id: ObjectId,
    },
    OverlayKeyRevoked {
        tenant_id: ObjectId,
        node_id: ObjectId,
    },
}

/// Shared instance-owned control-plane cache and revocation bus held on [`crate::Core`].
pub struct ControlCache {
    pub user_admission: SingleFlightCache<ObjectId, UserAdmissionFacts>,
    pub native_session: SingleFlightCache<ObjectId, Option<NativeUserSession>>,
    pub agent_admission: SingleFlightCache<ObjectId, Option<AgentAdmissionFacts>>,
    pub agent_by_id: SingleFlightCache<(ObjectId, ObjectId), Arc<Agent>>,
    pub tenants: SingleFlightCache<ObjectId, Arc<Tenant>>,
    pub tenant_members: SingleFlightCache<(ObjectId, ObjectId), Option<TenantMember>>,
    pub tenant_active_agents: SingleFlightCache<ObjectId, Arc<Vec<Agent>>>,
    pub tenant_zone_agents: SingleFlightCache<ObjectId, Arc<Vec<AgentZoneProjection>>>,
    pub tenant_tunnel_clients: SingleFlightCache<ObjectId, Arc<Vec<TunnelClient>>>,
    pub overlay_network: SingleFlightCache<ObjectId, Arc<OverlayNetwork>>,
    pub overlay_nodes_by_net: SingleFlightCache<ObjectId, Arc<Vec<OverlayNode>>>,
    /// Bounds concurrent background telemetry writes to protect 1-CPU / 512 MiB
    /// PostgreSQL 17 deployments from write saturation.
    pub telemetry_write_sem: Arc<Semaphore>,
    /// Broadcast channel for immediate local revocation fan-out (capacity 4096).
    pub revocation_tx: broadcast::Sender<RevocationEvent>,
    /// Monotonic generation bumped on Redis pub/sub reconnect or broadcast
    /// overflow so watchers force a full resync.
    pub dirty_resync_gen: Arc<AtomicU64>,
}

impl Default for ControlCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlCache {
    /// Construct a fresh instance-owned [`ControlCache`] with production TTLs
    /// (60 s general, 30 s full-row agent/tunnel-client lists, 120 s active
    /// overlay nodes), 2 telemetry write permits, and a 4096-slot revocation
    /// broadcast channel.
    pub fn new() -> Self {
        let (revocation_tx, _) = broadcast::channel(4096);
        Self {
            user_admission: SingleFlightCache::new(DEFAULT_CONTROL_CACHE_TTL),
            native_session: SingleFlightCache::new(DEFAULT_CONTROL_CACHE_TTL),
            agent_admission: SingleFlightCache::new(DEFAULT_CONTROL_CACHE_TTL),
            agent_by_id: SingleFlightCache::new(DEFAULT_AGENT_CACHE_TTL),
            tenants: SingleFlightCache::new(DEFAULT_CONTROL_CACHE_TTL),
            tenant_members: SingleFlightCache::new(DEFAULT_CONTROL_CACHE_TTL),
            tenant_active_agents: SingleFlightCache::new(DEFAULT_AGENT_CACHE_TTL),
            tenant_zone_agents: SingleFlightCache::new(DEFAULT_CONTROL_CACHE_TTL),
            tenant_tunnel_clients: SingleFlightCache::new(DEFAULT_AGENT_CACHE_TTL),
            overlay_network: SingleFlightCache::new(DEFAULT_CONTROL_CACHE_TTL),
            overlay_nodes_by_net: SingleFlightCache::new(DEFAULT_OVERLAY_NODES_CACHE_TTL),
            telemetry_write_sem: Arc::new(Semaphore::new(2)),
            revocation_tx,
            dirty_resync_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Construct a [`ControlCache`] with a uniform custom TTL (useful for
    /// dev/test where `Duration::ZERO` disables caching across every slot).
    pub fn with_ttl(ttl: Duration) -> Self {
        let (revocation_tx, _) = broadcast::channel(4096);
        Self {
            user_admission: SingleFlightCache::new(ttl),
            native_session: SingleFlightCache::new(ttl),
            agent_admission: SingleFlightCache::new(ttl),
            agent_by_id: SingleFlightCache::new(ttl),
            tenants: SingleFlightCache::new(ttl),
            tenant_members: SingleFlightCache::new(ttl),
            tenant_active_agents: SingleFlightCache::new(ttl),
            tenant_zone_agents: SingleFlightCache::new(ttl),
            tenant_tunnel_clients: SingleFlightCache::new(ttl),
            overlay_network: SingleFlightCache::new(ttl),
            overlay_nodes_by_net: SingleFlightCache::new(ttl),
            telemetry_write_sem: Arc::new(Semaphore::new(2)),
            revocation_tx,
            dirty_resync_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Evict cached admission facts and any cached native sessions for
    /// `user_id`, then broadcast [`RevocationEvent::UserRevoked`].
    pub fn invalidate_user(&self, user_id: ObjectId) {
        self.user_admission.invalidate(&user_id);
        self.native_session
            .invalidate_if_value(|opt| opt.as_ref().is_some_and(|s| s.user_id == user_id));
        let _ = self
            .revocation_tx
            .send(RevocationEvent::UserRevoked { user_id });
    }

    /// Evict a specific native session and broadcast
    /// [`RevocationEvent::NativeSessionRevoked`].
    pub fn invalidate_native_session(&self, session_id: ObjectId, user_id: ObjectId) {
        self.native_session.invalidate(&session_id);
        let _ = self
            .revocation_tx
            .send(RevocationEvent::NativeSessionRevoked {
                session_id,
                user_id,
            });
    }

    /// Evict cached admission facts and full-row projections for `agent_id` and
    /// active/zone projections for `tenant_id`, then broadcast
    /// [`RevocationEvent::AgentRevoked`].
    pub fn invalidate_agent(&self, tenant_id: ObjectId, agent_id: ObjectId) {
        self.agent_admission.invalidate(&agent_id);
        self.agent_by_id.invalidate(&(tenant_id, agent_id));
        self.tenant_active_agents.invalidate(&tenant_id);
        self.tenant_zone_agents.invalidate(&tenant_id);
        let _ = self.revocation_tx.send(RevocationEvent::AgentRevoked {
            tenant_id,
            agent_id,
        });
    }

    /// Evict cached full-row agent projections for `(tenant_id, agent_id)` and
    /// the tenant's active/zone agent lists without broadcasting a revocation
    /// event. Use [`Self::invalidate_agent`] for deletions or quarantines.
    pub fn invalidate_agent_row(&self, tenant_id: ObjectId, agent_id: ObjectId) {
        self.agent_by_id.invalidate(&(tenant_id, agent_id));
        self.tenant_active_agents.invalidate(&tenant_id);
        self.tenant_zone_agents.invalidate(&tenant_id);
    }

    /// Evict cached full-row agent projections for `agent_id` when `tenant_id`
    /// is not in scope.
    pub fn invalidate_agent_row_by_id(&self, agent_id: ObjectId) {
        self.agent_by_id.invalidate_where(|(_, aid)| *aid == agent_id);
        self.tenant_active_agents
            .invalidate_if_value(|list| list.iter().any(|a| a.id == Some(agent_id)));
        self.tenant_zone_agents
            .invalidate_if_value(|list| list.iter().any(|a| a.id == agent_id));
    }

    /// Evict all cached agent rows and lists for `tenant_id`.
    pub fn invalidate_tenant_agents(&self, tenant_id: ObjectId) {
        self.tenant_active_agents.invalidate(&tenant_id);
        self.tenant_zone_agents.invalidate(&tenant_id);
        self.agent_by_id
            .invalidate_where(|(tid, _)| *tid == tenant_id);
    }

    /// Evict cached active tunnel-client list for `tenant_id`.
    pub fn invalidate_tunnel_clients(&self, tenant_id: ObjectId) {
        self.tenant_tunnel_clients.invalidate(&tenant_id);
    }

    /// Evict cached membership for `(tenant_id, user_id)`.
    pub fn invalidate_tenant_member(&self, tenant_id: ObjectId, user_id: ObjectId) {
        self.tenant_members.invalidate(&(tenant_id, user_id));
    }

    /// Evict cached tenant metadata row and tenant-scoped device lists for `tenant_id`.
    pub fn invalidate_tenant(&self, tenant_id: ObjectId) {
        self.tenants.invalidate(&tenant_id);
        self.tenant_active_agents.invalidate(&tenant_id);
        self.tenant_tunnel_clients.invalidate(&tenant_id);
        self.agent_by_id
            .invalidate_where(|(tid, _)| *tid == tenant_id);
    }

    /// Evict cached overlay network, agent/tunnel-client lists, zone projections,
    /// and overlay node list for `tenant_id` (and `network_id` when known; when
    /// `None`, infers the cached network id if present or evicts all
    /// `overlay_nodes_by_net` slots to guarantee zero staleness).
    pub fn invalidate_tenant_overlay(&self, tenant_id: ObjectId, network_id: Option<ObjectId>) {
        let inferred_net_id = network_id.or_else(|| {
            self.overlay_network
                .get_cached(&tenant_id)
                .and_then(|net| net.id)
        });
        self.overlay_network.invalidate(&tenant_id);
        self.tenant_active_agents.invalidate(&tenant_id);
        self.tenant_zone_agents.invalidate(&tenant_id);
        self.tenant_tunnel_clients.invalidate(&tenant_id);
        self.agent_by_id
            .invalidate_where(|(tid, _)| *tid == tenant_id);
        if let Some(net_id) = inferred_net_id {
            self.overlay_network.invalidate(&net_id);
            self.overlay_nodes_by_net.invalidate(&net_id);
        } else {
            self.overlay_nodes_by_net.invalidate_all();
        }
    }

    /// Evict tenant-scoped caches on tenant security bump and broadcast
    /// [`RevocationEvent::TenantSecurityBumped`].
    pub fn invalidate_tenant_security(&self, tenant_id: ObjectId) {
        self.tenants.invalidate(&tenant_id);
        self.tenant_members
            .invalidate_where(|(tid, _)| *tid == tenant_id);
        self.tenant_active_agents.invalidate(&tenant_id);
        self.tenant_zone_agents.invalidate(&tenant_id);
        self.tenant_tunnel_clients.invalidate(&tenant_id);
        self.agent_by_id
            .invalidate_where(|(tid, _)| *tid == tenant_id);
        self.overlay_network.invalidate(&tenant_id);
        let _ = self
            .revocation_tx
            .send(RevocationEvent::TenantSecurityBumped { tenant_id });
    }

    /// Evict overlay caches on key revocation and broadcast
    /// [`RevocationEvent::OverlayKeyRevoked`].
    pub fn invalidate_overlay_key(
        &self,
        tenant_id: ObjectId,
        node_id: ObjectId,
        network_id: Option<ObjectId>,
    ) {
        self.invalidate_tenant_overlay(tenant_id, network_id);
        let _ = self
            .revocation_tx
            .send(RevocationEvent::OverlayKeyRevoked { tenant_id, node_id });
    }

    /// Evict every cache and advance `dirty_resync_gen` monotonically (called
    /// on Redis pub/sub reconnect or broadcast lag/overflow). Returns the new
    /// generation.
    pub fn bump_resync_gen(&self) -> u64 {
        self.user_admission.invalidate_all();
        self.native_session.invalidate_all();
        self.agent_admission.invalidate_all();
        self.agent_by_id.invalidate_all();
        self.tenants.invalidate_all();
        self.tenant_members.invalidate_all();
        self.tenant_active_agents.invalidate_all();
        self.tenant_zone_agents.invalidate_all();
        self.tenant_tunnel_clients.invalidate_all();
        self.overlay_network.invalidate_all();
        self.overlay_nodes_by_net.invalidate_all();
        self.dirty_resync_gen.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Current monotonic resync generation.
    pub fn resync_gen(&self) -> u64 {
        self.dirty_resync_gen.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    /// Deterministic stale-fill fence proof (CodexDesign-1 P0.11):
    /// 1. Loader starts attempt #1 and pauses mid-flight with a stale value ("v1").
    /// 2. `invalidate(&key)` runs while attempt #1 is paused.
    /// 3. Attempt #1 resumes and returns "v1".
    /// 4. `SingleFlightCache` MUST detect the epoch mismatch, discard "v1"
    ///    (never caching it and never returning it), retry the loader, and
    ///    cache + return the fresh value ("v2").
    #[tokio::test]
    async fn stale_fill_fence_discards_raced_load_and_retries() {
        let cache = Arc::new(SingleFlightCache::<ObjectId, String>::new(
            Duration::from_secs(60),
        ));
        let key = ObjectId::new();

        let entered_first_load = Arc::new(Notify::new());
        let release_first_load = Arc::new(Notify::new());
        let attempts = Arc::new(AtomicUsize::new(0));

        let cache_for_task = Arc::clone(&cache);
        let entered = Arc::clone(&entered_first_load);
        let release = Arc::clone(&release_first_load);
        let attempts_for_task = Arc::clone(&attempts);

        let loader = tokio::spawn(async move {
            cache_for_task
                .get_or_load(&key, || {
                    let entered = Arc::clone(&entered);
                    let release = Arc::clone(&release);
                    let attempt = attempts_for_task.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if attempt == 0 {
                            entered.notify_one();
                            release.notified().await;
                            Ok::<_, ()>("stale-v1".to_string())
                        } else {
                            Ok::<_, ()>("fresh-v2".to_string())
                        }
                    }
                })
                .await
        });

        // Wait until attempt #1 is deterministically paused inside `load().await`.
        entered_first_load.notified().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // Invalidate while attempt #1 is in flight!
        cache.invalidate(&key);

        // Release attempt #1; it returns "stale-v1", which MUST be discarded.
        release_first_load.notify_one();

        let result = loader.await.expect("loader task panicked").unwrap();
        assert_eq!(
            result, "fresh-v2",
            "stale value from pre-invalidation load must NEVER be returned"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "loader must have retried after epoch mismatch"
        );
        assert_eq!(
            cache.get_cached(&key).as_deref(),
            Some("fresh-v2"),
            "cache must hold only the post-invalidation value"
        );
    }

    #[tokio::test]
    async fn single_flight_coalesces_concurrent_misses() {
        let cache = Arc::new(SingleFlightCache::<ObjectId, u32>::new(
            Duration::from_secs(60),
        ));
        let key = ObjectId::new();

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let loads = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            let loads = Arc::clone(&loads);
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_load(&key, || {
                        let entered = Arc::clone(&entered);
                        let release = Arc::clone(&release);
                        let n = loads.fetch_add(1, Ordering::SeqCst);
                        async move {
                            if n == 0 {
                                entered.notify_one();
                                release.notified().await;
                            }
                            Ok::<_, ()>(42_u32)
                        }
                    })
                    .await
                    .unwrap()
            }));
        }

        entered.notified().await;
        // Let the other 7 tasks queue on the per-key inflight lock.
        tokio::task::yield_now().await;
        release.notify_waiters();

        for handle in handles {
            assert_eq!(handle.await.unwrap(), 42);
        }
        assert_eq!(
            loads.load(Ordering::SeqCst),
            1,
            "all concurrent misses for one key must coalesce into a single DB load"
        );
    }

    #[tokio::test]
    async fn put_direct_fences_older_inflight_load_and_populates_fresh_value() {
        let cache = Arc::new(SingleFlightCache::<ObjectId, String>::new(
            Duration::from_secs(60),
        ));
        let key = ObjectId::new();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let attempts = Arc::new(AtomicUsize::new(0));

        let c = Arc::clone(&cache);
        let e = Arc::clone(&entered);
        let r = Arc::clone(&release);
        let a = Arc::clone(&attempts);
        let task = tokio::spawn(async move {
            c.get_or_load(&key, || {
                let e = Arc::clone(&e);
                let r = Arc::clone(&r);
                let n = a.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        e.notify_one();
                        r.notified().await;
                        Ok::<_, ()>("old".to_string())
                    } else {
                        Ok::<_, ()>("reloaded-after-put".to_string())
                    }
                }
            })
            .await
            .unwrap()
        });

        entered.notified().await;
        cache.put_direct(key, "written-through".to_string());
        assert_eq!(cache.get_cached(&key).as_deref(), Some("written-through"));

        release.notify_one();
        let res = task.await.unwrap();
        assert_eq!(res, "reloaded-after-put");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn control_cache_invalidation_broadcasts_events_and_bumps_resync_gen() {
        let cc = ControlCache::new();
        assert_eq!(cc.telemetry_write_sem.available_permits(), 2);
        assert_eq!(cc.resync_gen(), 0);

        let mut rx = cc.revocation_tx.subscribe();
        let tenant_id = ObjectId::new();
        let agent_id = ObjectId::new();
        let user_id = ObjectId::new();
        let session_id = ObjectId::new();

        cc.invalidate_user(user_id);
        assert_eq!(rx.recv().await.unwrap(), RevocationEvent::UserRevoked { user_id });

        cc.invalidate_native_session(session_id, user_id);
        assert_eq!(
            rx.recv().await.unwrap(),
            RevocationEvent::NativeSessionRevoked {
                session_id,
                user_id
            }
        );

        cc.invalidate_agent(tenant_id, agent_id);
        assert_eq!(
            rx.recv().await.unwrap(),
            RevocationEvent::AgentRevoked {
                tenant_id,
                agent_id
            }
        );

        assert_eq!(cc.bump_resync_gen(), 1);
        assert_eq!(cc.resync_gen(), 1);
        assert_eq!(cc.bump_resync_gen(), 2);
    }

    #[test]
    fn maybe_sweep_rate_limits_above_watermark_and_put_if_epoch_fences_stale_writes() {
        let cache = SingleFlightCache::<u64, u64>::new(Duration::from_secs(60));
        // Insert past SWEEP_WATERMARK; sweep runs once then is rate-limited for 5s.
        for i in 0..(SWEEP_WATERMARK as u64 + 32) {
            cache.put_direct(i, i);
        }
        let first_sweep = cache.last_sweep_ms.load(Ordering::Acquire);
        assert_ne!(first_sweep, 0, "first sweep must execute past watermark");
        for i in (SWEEP_WATERMARK as u64 + 32)..(SWEEP_WATERMARK as u64 + 64) {
            cache.put_direct(i, i);
        }
        assert_eq!(
            cache.last_sweep_ms.load(Ordering::Acquire),
            first_sweep,
            "subsequent puts within 5s must not re-run full-map retain"
        );

        // Epoch-fenced direct publish refuses stale writes after invalidation or newer revision.
        let key = 999_999;
        let epoch_before = cache.capture_epoch(&key);
        cache.put_direct(key, 2);
        assert!(
            !cache.put_if_epoch_and(key, epoch_before, 1, |cur| 1 >= *cur),
            "stale epoch publish must be rejected"
        );
        assert_eq!(cache.get_cached(&key), Some(2));

        let epoch_now = cache.capture_epoch(&key);
        assert!(
            !cache.put_if_epoch_and(key, epoch_now, 1, |cur| 1 >= *cur),
            "backwards revision publish must be rejected"
        );
        assert!(cache.put_if_epoch_and(key, epoch_now, 3, |cur| 3 >= *cur));
        assert_eq!(cache.get_cached(&key), Some(3));
    }

    #[test]
    fn control_cache_agent_and_tunnel_client_ttls_and_non_revoking_invalidation() {
        let prod = ControlCache::new();
        assert_eq!(prod.agent_by_id.ttl(), Duration::from_secs(30));
        assert_eq!(prod.tenant_active_agents.ttl(), Duration::from_secs(30));
        assert_eq!(prod.tenant_tunnel_clients.ttl(), Duration::from_secs(30));
        assert_eq!(prod.overlay_nodes_by_net.ttl(), Duration::from_secs(120));

        let dev = ControlCache::with_ttl(Duration::ZERO);
        assert!(dev.agent_by_id.ttl().is_zero());
        assert!(dev.tenant_active_agents.ttl().is_zero());
        assert!(dev.tenant_tunnel_clients.ttl().is_zero());
        assert!(dev.overlay_nodes_by_net.ttl().is_zero());

        let mut rx = prod.revocation_tx.subscribe();
        let tid = ObjectId::new();
        let aid = ObjectId::new();
        prod.tenant_active_agents.put_direct(tid, Arc::new(Vec::new()));
        prod.tenant_tunnel_clients.put_direct(tid, Arc::new(Vec::new()));
        assert!(prod.tenant_active_agents.get_cached(&tid).is_some());
        assert!(prod.tenant_tunnel_clients.get_cached(&tid).is_some());

        // `invalidate_agent_row` evicts active-agent list without broadcasting AgentRevoked.
        prod.invalidate_agent_row(tid, aid);
        assert!(prod.tenant_active_agents.get_cached(&tid).is_none());
        assert!(rx.try_recv().is_err());

        prod.invalidate_tunnel_clients(tid);
        assert!(prod.tenant_tunnel_clients.get_cached(&tid).is_none());

        prod.tenant_active_agents.put_direct(tid, Arc::new(Vec::new()));
        prod.tenant_tunnel_clients.put_direct(tid, Arc::new(Vec::new()));
        prod.invalidate_tenant_overlay(tid, None);
        assert!(prod.tenant_active_agents.get_cached(&tid).is_none());
        assert!(prod.tenant_tunnel_clients.get_cached(&tid).is_none());
    }
}
