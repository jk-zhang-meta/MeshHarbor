// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-139 — Agent-side signed local netmap cache persistence, debounce,
//! synchronous authority-narrowing flush, and auth-suspension/revocation rules.
//!
//! Files live at `<config_dir>/overlay/netmap-<tenant_id>.json`, written via
//! owner-only atomic temp-file + `sync_all` + rename (`0o600` in a `0o700`
//! directory on Unix).
//!
//! Lifecycle rules:
//! * **Ordinary netmap / learned-endpoint updates**: debounced by 30 s to
//!   avoid flash wear during endpoint trickle bursts.
//! * **Authority-reducing updates** (`NetmapSnapshot::urgent_flush == true`,
//!   e.g. removed peer, tighter `ingress_rules`, newly `backbone_only`, lost
//!   route, tighter network flag): cancel any pending debounced write and flush
//!   SYNCHRONOUSLY so a crash cannot resurrect a revoked peer.
//! * **Non-authoritative learned-endpoint updates**: update `learned_endpoints`
//!   and advance `monotonic_clock_floor_ms`, NEVER extending
//!   `last_authoritative_at_ms` or `last_authoritative_revision`.
//! * **HTTP 401 `AuthRejected`**: suspend cold-boot seeding in memory without
//!   deleting the on-disk file (preserves recovery from transient token/server
//!   blips while refusing cold cache replay while auth is rejected).
//! * **`ServerMsg::Goodbye` (`AgentDeleted` / `PolicyRejected`) and terminal
//!   `OverlayJoinRefused`**: cancel any pending flush and DELETE the cache file.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::{debug, info, warn};
use tunnel_core::overlay::WgKeypair;
use tunnel_core::overlay::netmap_cache::{
    CACHE_SCHEMA_VERSION, CacheIdentity, DEFAULT_MAX_CACHE_AGE_DAYS, NetmapCachePayload,
    SignedNetmapCache, open_and_verify, seal,
};
use tunnel_core::overlay::runtime::{NetmapSnapshot, NetmapSnapshotSink};

use crate::config::AgentConfig;

/// Default debounce delay for non-urgent netmap / learned-endpoint cache writes.
const WRITE_DEBOUNCE: Duration = Duration::from_secs(30);
/// Upper bound on total debounce delay under continuous non-urgent updates so
/// learned endpoints and clock floors still flush periodically.
const MAX_DEBOUNCE_WAIT: Duration = Duration::from_secs(120);

static NEXT_WRITER_ID: AtomicU64 = AtomicU64::new(1);

fn alloc_writer_id() -> u64 {
    NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone)]
struct PendingWrite {
    path: PathBuf,
    bytes: Arc<[u8]>,
    writer_id: u64,
    generation: u64,
}

struct TenantWriteState {
    /// Monotonic non-reusable ID assigned when this entry is created.
    /// Combined with `generation` inside the per-key `io_lock` so a delayed
    /// `spawn_blocking` write from a deleted writer can NEVER match a newly
    /// re-created writer that happens to share the same `generation`.
    writer_id: u64,
    last_authoritative_at_ms: u64,
    last_authoritative_revision: u64,
    monotonic_clock_floor_ms: u64,
    generation: u64,
    first_dirty_at: Option<std::time::Instant>,
    /// Latest sealed debounced write stored in the registry (NOT inside an
    /// abortable timer closure) so [`flush_pending`] can drain it cleanly on
    /// daemon shutdown.
    pending: Option<PendingWrite>,
    pending_timer: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Default)]
struct CacheRegistry {
    writers: HashMap<String, TenantWriteState>,
    /// Per-tenant I/O mutex serializing final generation checks, atomic
    /// renames, suspension marker updates, and deletions so a delayed debounced
    /// writer can never resurrect a revoked/deleted cache.
    io_locks: HashMap<String, Arc<Mutex<()>>>,
    /// Tenants whose control-WS auth was rejected (HTTP 401). Cold cache
    /// seeding is skipped while present (also persisted as `.suspended`),
    /// without deleting the cache file on disk.
    suspended: HashSet<String>,
    /// Number of active `flush_pending()` calls (P1-1-01). While non-zero or
    /// while `shutting_down` is set, `handle_snapshot` writes synchronously
    /// instead of spawning new 30 s debounce timers.
    flushing_depth: usize,
    /// Terminal daemon-shutdown latch set by [`flush_pending_for_shutdown`] so
    /// even post-flush offline snapshots write through synchronously (P1-1-01).
    shutting_down: bool,
    /// Count of `handle_snapshot` invocations currently between advancing
    /// `generation` and persisting/recording their sealed bytes.
    in_flight_snapshots: usize,
}

fn registry() -> &'static Mutex<CacheRegistry> {
    static REG: OnceLock<Mutex<CacheRegistry>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(CacheRegistry::default()))
}

fn tenant_io_lock(tenant_id: &str) -> Arc<Mutex<()>> {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.io_locks
        .entry(tenant_id.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Sanitize `tenant_id` for a safe single filename component.
fn sanitize_tenant_id(tenant_id: &str) -> String {
    let clean: String = tenant_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    }
}

/// Canonical cache file path: `<config_dir>/overlay/netmap-<tenant>.json`.
pub fn cache_path(config_path: &Path, tenant_id: &str) -> Option<PathBuf> {
    let dir = config_path.parent()?.join("overlay");
    Some(dir.join(format!("netmap-{}.json", sanitize_tenant_id(tenant_id))))
}

/// Persisted auth-suspension marker path alongside the cache file:
/// `<config_dir>/overlay/netmap-<tenant>.suspended`.
fn suspend_marker_path_for_cache(cache_file: &Path) -> PathBuf {
    cache_file.with_extension("suspended")
}

fn suspend_marker_path(config_path: &Path, tenant_id: &str) -> Option<PathBuf> {
    cache_path(config_path, tenant_id).map(|p| suspend_marker_path_for_cache(&p))
}

/// Whether the signed local netmap cache is enabled by config + env.
pub fn cache_enabled(cfg: &AgentConfig) -> bool {
    if cfg.overlay_netmap_cache == Some(false) {
        return false;
    }
    tunnel_core::env::flag("OVERLAY_NETMAP_CACHE", true)
}

/// Maximum cache age in milliseconds (config / env, clamped to `1..=90` days,
/// default 14 days).
pub fn max_cache_age_ms(cfg: &AgentConfig) -> u64 {
    let days = tunnel_core::env::node_env("OVERLAY_NETMAP_CACHE_MAX_DAYS")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .or(cfg.overlay_netmap_cache_max_days)
        .unwrap_or(DEFAULT_MAX_CACHE_AGE_DAYS)
        .clamp(1, 90);
    u64::from(days) * 86_400 * 1_000
}

/// Suspend offline cache seeding for `tenant_id` (HTTP 401 `AuthRejected`)
/// both in memory and via a persisted owner-only marker file without deleting
/// the cache file on disk.
pub fn suspend_cache(config_path: &Path, tenant_id: &str) {
    let io_lock = tenant_io_lock(tenant_id);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let inserted = {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.suspended.insert(tenant_id.to_string())
    };
    if let Some(marker) = suspend_marker_path(config_path, tenant_id)
        && let Err(e) = write_private_atomic(&marker, b"auth_rejected\n")
    {
        warn!(tenant = %tenant_id, path = %marker.display(), %e, "overlay cache: failed to persist auth-suspension marker");
    }
    if inserted {
        warn!(tenant = %tenant_id, "overlay cache: suspended cold-boot seeding after auth refusal");
    }
}

/// Lift auth suspension for `tenant_id` after successful authentication or live
/// authoritative netmap receipt.
pub fn unsuspend_cache(config_path: &Path, tenant_id: &str) {
    let io_lock = tenant_io_lock(tenant_id);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.suspended.remove(tenant_id);
    }
    if let Some(marker) = suspend_marker_path(config_path, tenant_id) {
        let _ = std::fs::remove_file(marker);
    }
}

/// Whether `tenant_id` is currently auth-suspended from cold-boot cache seeding.
pub fn is_suspended(config_path: &Path, tenant_id: &str) -> bool {
    let mem = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.suspended.contains(tenant_id)
    };
    mem || suspend_marker_path(config_path, tenant_id).is_some_and(|p| p.exists())
}

/// Cancel any pending debounced write and delete the on-disk cache file (and
/// any suspension marker) for `tenant_id` (called on `Goodbye` and terminal
/// `OverlayJoinRefused`).
pub fn delete_cache(config_path: &Path, tenant_id: &str) {
    crate::p2pctl::clear_tenant_directory(tenant_id);
    let io_lock = tenant_io_lock(tenant_id);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut st) = reg.writers.remove(tenant_id) {
            st.pending = None;
            if let Some(h) = st.pending_timer.take() {
                h.abort();
            }
        }
        reg.suspended.remove(tenant_id);
    }
    if let Some(marker) = suspend_marker_path(config_path, tenant_id) {
        let _ = std::fs::remove_file(marker);
    }
    let Some(path) = cache_path(config_path, tenant_id) else {
        return;
    };
    match std::fs::remove_file(&path) {
        Ok(()) => {
            info!(tenant = %tenant_id, path = %path.display(), "overlay cache: deleted on revocation/goodbye")
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            warn!(tenant = %tenant_id, path = %path.display(), %e, "overlay cache: failed to delete cache file")
        }
    }
}

/// Load and cryptographically verify `<config_dir>/overlay/netmap-<tenant>.json`.
///
/// Returns `None` if caching is disabled, the tenant is auth-suspended, the
/// file is missing, or any integrity/identity/rollback/age check fails.
pub fn load_verified(
    config_path: &Path,
    cfg: &AgentConfig,
    keypair: &WgKeypair,
) -> Option<NetmapCachePayload> {
    load_verified_at(config_path, cfg, keypair, now_epoch_ms())
}

fn load_verified_at(
    config_path: &Path,
    cfg: &AgentConfig,
    keypair: &WgKeypair,
    now_ms: u64,
) -> Option<NetmapCachePayload> {
    if !cache_enabled(cfg) {
        return None;
    }
    let org_key = cfg.org_runtime_key();
    if is_suspended(config_path, &org_key) {
        warn!(org = %org_key, tenant = %cfg.tenant_id, "overlay cache: skipping cold seed while enrollment auth is suspended");
        return None;
    }
    let primary_path = cache_path(config_path, &org_key)?;
    let path = if primary_path.exists() || org_key == cfg.tenant_id {
        primary_path
    } else {
        // Read-only upgrade fallback from legacy `netmap-<tenant_id>.json`;
        // `open_and_verify` binds `node_id` + WG key cryptographically.
        let legacy = cache_path(config_path, &cfg.tenant_id).unwrap_or(primary_path);
        if suspend_marker_path_for_cache(&legacy).exists() {
            warn!(
                org = %org_key,
                tenant = %cfg.tenant_id,
                path = %legacy.display(),
                "overlay cache: skipping legacy cold seed while auth-suspension marker is present"
            );
            return None;
        }
        legacy
    };
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            warn!(org = %org_key, tenant = %cfg.tenant_id, path = %path.display(), %e, "overlay cache: read failed");
            return None;
        }
    };
    let envelope: SignedNetmapCache = match serde_json::from_str(&raw) {
        Ok(env) => env,
        Err(e) => {
            warn!(org = %org_key, tenant = %cfg.tenant_id, path = %path.display(), %e, "overlay cache: invalid envelope JSON");
            return None;
        }
    };
    let pubkey_b64 = keypair.public_base64();
    let id = CacheIdentity {
        tenant_id: &cfg.tenant_id,
        node_id: &cfg.agent_id,
        self_wg_pubkey: &pubkey_b64,
    };
    let secret = keypair.secret.to_bytes();
    let max_age = max_cache_age_ms(cfg);
    match open_and_verify(&secret, &id, &envelope, now_ms, max_age, None) {
        Ok(payload) => {
            // Seed writer metadata from the verified cache so any offline
            // learned-endpoint updates preserve the exact original authoritative
            // timestamp and revision without ever extending them.
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            let entry = reg
                .writers
                .entry(org_key.clone())
                .or_insert_with(|| TenantWriteState {
                    writer_id: alloc_writer_id(),
                    last_authoritative_at_ms: payload.last_authoritative_at_ms,
                    last_authoritative_revision: payload.last_authoritative_revision,
                    monotonic_clock_floor_ms: payload.monotonic_clock_floor_ms.max(now_ms),
                    generation: 0,
                    first_dirty_at: None,
                    pending: None,
                    pending_timer: None,
                });
            entry.last_authoritative_at_ms = payload.last_authoritative_at_ms;
            entry.last_authoritative_revision = payload.last_authoritative_revision;
            entry.monotonic_clock_floor_ms = entry
                .monotonic_clock_floor_ms
                .max(payload.monotonic_clock_floor_ms)
                .max(now_ms);
            info!(
                org = %org_key,
                tenant = %cfg.tenant_id,
                peers = payload.peers.len(),
                revision = payload.last_authoritative_revision,
                "overlay cache: verified local netmap cache for cold offline boot"
            );
            Some(payload)
        }
        Err(e) => {
            warn!(org = %org_key, tenant = %cfg.tenant_id, path = %path.display(), %e, "overlay cache: verification refused cached netmap");
            None
        }
    }
}

/// Build the [`NetmapSnapshotSink`] wired into [`OverlayRuntime`].
pub fn snapshot_sink(
    config_path: &Path,
    cfg: &AgentConfig,
    keypair: &WgKeypair,
) -> Option<NetmapSnapshotSink> {
    if !cache_enabled(cfg) {
        return None;
    }
    let org_key = cfg.org_runtime_key();
    let path = cache_path(config_path, &org_key)?;
    let tenant_id = cfg.tenant_id.clone();
    let node_id = cfg.agent_id.clone();
    let wg_secret = keypair.secret.to_bytes();
    let self_wg_pubkey = keypair.public_base64();
    Some(Arc::new(move |snap: NetmapSnapshot| {
        handle_snapshot(
            &path,
            &org_key,
            &tenant_id,
            &node_id,
            &wg_secret,
            &self_wg_pubkey,
            snap,
            now_epoch_ms(),
            WRITE_DEBOUNCE,
        );
    }))
}

#[allow(clippy::too_many_arguments)]
fn handle_snapshot(
    path: &Path,
    org_key: &str,
    tenant_id: &str,
    node_id: &str,
    wg_secret: &[u8; 32],
    self_wg_pubkey: &str,
    snap: NetmapSnapshot,
    now_ms: u64,
    debounce: Duration,
) {
    struct InFlightSnapshotGuard;
    impl Drop for InFlightSnapshotGuard {
        fn drop(&mut self) {
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.in_flight_snapshots = reg.in_flight_snapshots.saturating_sub(1);
        }
    }

    let (
        payload,
        urgent_flush,
        effective_debounce,
        writer_id,
        gen_now,
        authoritative,
        _in_flight_guard,
    ) = {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        let force_sync = reg.shutting_down || reg.flushing_depth > 0;
        if snap.authoritative {
            reg.suspended.remove(org_key);
        }
        let st = reg
            .writers
            .entry(org_key.to_string())
            .or_insert_with(|| TenantWriteState {
                writer_id: alloc_writer_id(),
                last_authoritative_at_ms: 0,
                last_authoritative_revision: 0,
                monotonic_clock_floor_ms: now_ms,
                generation: 0,
                first_dirty_at: None,
                pending: None,
                pending_timer: None,
            });
        if snap.authoritative {
            st.last_authoritative_at_ms = now_ms;
            st.last_authoritative_revision = snap.auth_revision;
        } else if st.last_authoritative_at_ms == 0 {
            // Never persist a non-authoritative learned-endpoint snapshot
            // without an authoritative baseline.
            return;
        }
        st.monotonic_clock_floor_ms = st.monotonic_clock_floor_ms.max(now_ms);
        st.generation = st.generation.wrapping_add(1);
        let writer_id = st.writer_id;
        let gen_now = st.generation;
        st.pending = None;
        if let Some(prev) = st.pending_timer.take() {
            prev.abort();
        }
        let effective_debounce = if snap.urgent_flush || debounce.is_zero() || force_sync {
            st.first_dirty_at = None;
            Duration::ZERO
        } else {
            let first = *st
                .first_dirty_at
                .get_or_insert_with(std::time::Instant::now);
            let max_wait = MAX_DEBOUNCE_WAIT.max(debounce);
            let remaining = max_wait.saturating_sub(first.elapsed());
            debounce.min(remaining)
        };
        let payload = NetmapCachePayload {
            schema_version: CACHE_SCHEMA_VERSION,
            tenant_id: tenant_id.to_string(),
            node_id: node_id.to_string(),
            self_wg_pubkey: self_wg_pubkey.to_string(),
            self_ip: snap.self_ip,
            network: snap.network,
            peers: snap.peers,
            last_authoritative_revision: st.last_authoritative_revision,
            last_authoritative_at_ms: st.last_authoritative_at_ms,
            monotonic_clock_floor_ms: st.monotonic_clock_floor_ms,
            learned_endpoints: snap.learned_endpoints,
        };
        reg.in_flight_snapshots += 1;
        (
            payload,
            snap.urgent_flush,
            effective_debounce,
            writer_id,
            gen_now,
            snap.authoritative,
            InFlightSnapshotGuard,
        )
    };

    if authoritative {
        let marker = suspend_marker_path_for_cache(path);
        let io_lock = tenant_io_lock(org_key);
        let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = std::fs::remove_file(marker);
    }

    let id = CacheIdentity {
        tenant_id,
        node_id,
        self_wg_pubkey,
    };
    let sealed = match seal(wg_secret, &id, &payload) {
        Ok(s) => s,
        Err(e) => {
            warn!(org = %org_key, tenant = %tenant_id, %e, "overlay cache: failed to seal snapshot");
            return;
        }
    };
    let bytes = match serde_json::to_vec(&sealed) {
        Ok(b) => b,
        Err(e) => {
            warn!(org = %org_key, tenant = %tenant_id, %e, "overlay cache: failed to serialize envelope");
            return;
        }
    };

    let write_sync_now = |bytes: &[u8]| {
        let io_lock = tenant_io_lock(org_key);
        let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let still_current = {
            let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.writers
                .get(org_key)
                .is_some_and(|st| st.writer_id == writer_id && st.generation == gen_now)
        };
        if !still_current {
            return;
        }
        if let Err(e) = write_private_atomic(path, bytes) {
            warn!(org = %org_key, tenant = %tenant_id, path = %path.display(), %e, "overlay cache: synchronous flush failed");
            // Fail closed on authority-reducing writes: never leave a stale
            // broader-permission cache file on disk if we cannot replace it.
            if urgent_flush {
                let _ = std::fs::remove_file(path);
            }
        } else {
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(st) = reg.writers.get_mut(org_key)
                && st.writer_id == writer_id
                && st.generation == gen_now
            {
                st.first_dirty_at = None;
                st.pending = None;
            }
            debug!(
                org = %org_key,
                tenant = %tenant_id,
                urgent_flush,
                revision = payload.last_authoritative_revision,
                "overlay cache: flushed synchronously"
            );
        }
    };

    if urgent_flush
        || effective_debounce.is_zero()
        || tokio::runtime::Handle::try_current().is_err()
    {
        write_sync_now(&bytes);
        return;
    }

    // Re-check shutdown/flushing mode under the registry lock BEFORE recording
    // a deferred write so a `flush_pending()` that started while we were
    // sealing cannot miss this generation (P1-1-01).
    let must_write_sync = {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if reg.shutting_down || reg.flushing_depth > 0 {
            true
        } else {
            let pending = PendingWrite {
                path: path.to_path_buf(),
                bytes: Arc::from(bytes.clone()),
                writer_id,
                generation: gen_now,
            };
            match reg.writers.get_mut(org_key) {
                Some(st) if st.writer_id == writer_id && st.generation == gen_now => {
                    st.pending = Some(pending);
                    false
                }
                _ => return,
            }
        }
    };
    if must_write_sync {
        write_sync_now(&bytes);
        return;
    }

    let org_owned = org_key.to_string();
    let timer = tokio::spawn(async move {
        tokio::time::sleep(effective_debounce).await;
        persist_pending_for_key(org_owned, writer_id, gen_now).await;
    });
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    let flushing_now = reg.shutting_down || reg.flushing_depth > 0;
    if !flushing_now
        && let Some(st) = reg.writers.get_mut(org_key)
        && st.writer_id == writer_id
        && st.generation == gen_now
    {
        st.pending_timer = Some(timer);
    } else {
        timer.abort();
    }
}

/// Persist the pending debounced snapshot for `org_key` on a blocking thread,
/// verifying `(writer_id, generation)` INSIDE the per-key I/O lock so a
/// revocation/deletion or newer snapshot always wins.
async fn persist_pending_for_key(org_key: String, writer_id: u64, gen_now: u64) {
    let pending = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        match reg.writers.get(&org_key) {
            Some(st) if st.writer_id == writer_id && st.generation == gen_now => st.pending.clone(),
            _ => return,
        }
    };
    let Some(pending) = pending else {
        return;
    };
    if pending.writer_id != writer_id || pending.generation != gen_now {
        return;
    }
    let org_for_io = org_key.clone();
    let _ = tokio::task::spawn_blocking(move || {
        persist_pending_blocking(&org_for_io, &pending);
    })
    .await;
}

fn persist_pending_blocking(org_key: &str, pending: &PendingWrite) {
    let io_lock = tenant_io_lock(org_key);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let still_current = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.writers.get(org_key).is_some_and(|st| {
            st.writer_id == pending.writer_id
                && st.generation == pending.generation
                && st.pending.as_ref().is_some_and(|p| {
                    p.writer_id == pending.writer_id && p.generation == pending.generation
                })
        })
    };
    if !still_current {
        return;
    }
    if let Err(e) = write_private_atomic(&pending.path, &pending.bytes) {
        warn!(
            org = %org_key,
            path = %pending.path.display(),
            %e,
            "overlay cache: debounced write failed"
        );
    } else {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = reg.writers.get_mut(org_key)
            && st.writer_id == pending.writer_id
            && st.generation == pending.generation
        {
            st.first_dirty_at = None;
            st.pending = None;
        }
        debug!(org = %org_key, "overlay cache: debounced snapshot persisted");
    }
}

/// Enter terminal shutdown write-through mode and drain all pending netmap
/// cache snapshots before daemon exit (P1-1-01).
pub async fn flush_pending_for_shutdown() {
    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.shutting_down = true;
    }
    flush_pending().await;
}

/// Flush all pending debounced netmap cache snapshots before daemon exit.
///
/// Sealed bytes are stored in the registry rather than inside abortable timer
/// closures, so aborting sleeping debounce timers and draining here preserves
/// recent snapshots while still verifying `(writer_id, generation)` under each
/// tenant's I/O lock so a concurrent `delete_cache` always wins.
///
/// P1-1-01: while draining, sets `flushing_depth > 0` so any concurrent
/// `handle_snapshot` switches to synchronous write-through (never spawning a
/// new 30 s debounce timer) and loops boundedly (up to 4 passes) until no
/// dirty generation or in-flight snapshot remains.
pub async fn flush_pending() {
    struct FlushGuard;
    impl Drop for FlushGuard {
        fn drop(&mut self) {
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.flushing_depth = reg.flushing_depth.saturating_sub(1);
        }
    }
    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.flushing_depth += 1;
    }
    let _flush_guard = FlushGuard;

    const MAX_DRAIN_PASSES: usize = 4;
    for _pass in 0..MAX_DRAIN_PASSES {
        let (work, in_flight): (Vec<(String, u64, u64)>, usize) = {
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            let mut items = Vec::new();
            for (org_key, st) in reg.writers.iter_mut() {
                if let Some(timer) = st.pending_timer.take() {
                    timer.abort();
                }
                if let Some(pending) = st.pending.as_ref() {
                    items.push((org_key.clone(), pending.writer_id, pending.generation));
                }
            }
            (items, reg.in_flight_snapshots)
        };
        if work.is_empty() {
            if in_flight == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            continue;
        }
        for (org_key, writer_id, gen_now) in work {
            persist_pending_for_key(org_key, writer_id, gen_now).await;
        }
    }
}

/// Owner-only atomic write: `0o700` directory, sibling `.tmp.<pid>` created
/// `0o600` (`create_new`), `write_all`, `sync_all`, atomic `rename`, directory
/// fsync.
fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;

    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension(format!(
        "json.tmp.{}.{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("opening {}: {e}", tmp.display()))?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("writing {}: {e}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "renaming {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::ObjectId;
    use meshharbor_remote_control::signaling::{NetmapPeer, OverlayNetworkInfo};
    use std::collections::BTreeMap;
    use tunnel_core::overlay::netmap_cache::LearnedPeerEndpoint;

    fn test_cfg(tenant: &str, keypair: &WgKeypair) -> AgentConfig {
        let mut cfg = crate::config::test_fixture();
        cfg.tenant_id = tenant.to_string();
        cfg.agent_id = format!("aid-{}", ObjectId::new().to_hex());
        cfg.overlay_enabled = true;
        cfg.overlay_wg_secret_key = Some(keypair.secret_base64());
        cfg
    }

    fn sample_net(rev: u64) -> OverlayNetworkInfo {
        OverlayNetworkInfo {
            org_relay_fallback_v1: false,
            org_relay_loss_v1: false,
            path_quality_v1: false,
            cidr: "100.64.0.0/10".into(),
            cidrs: vec!["100.64.0.0/10".into()],
            mtu: 1280,
            magic_domain: Some("offline.mesh.test".into()),
            nameservers: vec![],
            self_name: Some("node-a".into()),
            self_node_id: None,
            self_name_revision: None,
            stun_urls: vec![],
            strict_stun: false,
            central_relay_denied: false,
            relay_probe_targets: vec![],
            backbone_probe_targets: vec![],
            auth_revision: rev,
            network_id: None,
            offline_cap_keys: Vec::new(),
            offline_caps_not_before_ms: None,
            offline_max_age_s: None,
        }
    }

    fn sample_peer(ip: &str, name: &str) -> NetmapPeer {
        NetmapPeer {
            node_id: ObjectId::new(),
            overlay_ip: ip.into(),
            name: name.into(),
            wg_public_key: WgKeypair::generate().public_base64(),
            endpoints: vec![],
            lan_endpoints: vec!["192.168.50.10:43648".into()],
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
        }
    }

    #[tokio::test]
    async fn fr139_urgent_removal_flushes_synchronously_and_cancels_debounced_stale_write() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let kp = WgKeypair::generate();
        let tenant = format!("tenant-urgent-{}", ObjectId::new().to_hex());
        let cfg = test_cfg(&tenant, &kp);
        let org_key = cfg.org_runtime_key();
        let path = cache_path(&cfg_path, &org_key).unwrap();

        let p1 = sample_peer("100.64.0.2", "peer-one");
        let p2 = sample_peer("100.64.0.3", "peer-revoked");

        // 1. Schedule a debounced write with 2 peers (simulates pending write).
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(10),
                peers: vec![p1.clone(), p2.clone()],
                auth_revision: 10,
                authoritative: true,
                urgent_flush: false,
                learned_endpoints: BTreeMap::new(),
            },
            1_700_000_000_000,
            Duration::from_millis(80),
        );

        // 2. Immediately revoke `p2` with `urgent_flush = true`.
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(11),
                peers: vec![p1.clone()],
                auth_revision: 11,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            1_700_000_001_000,
            Duration::from_millis(80),
        );

        // Disk MUST already hold only `p1` immediately (before any debounce wait).
        let loaded = load_verified_at(&cfg_path, &cfg, &kp, 1_700_000_002_000)
            .expect("urgent flush must already be on disk");
        assert_eq!(loaded.peers.len(), 1);
        assert_eq!(loaded.peers[0].node_id, p1.node_id);
        assert_eq!(loaded.last_authoritative_revision, 11);

        // Even after the old debounce window elapses, the revoked peer is NEVER resurrected.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let after =
            load_verified_at(&cfg_path, &cfg, &kp, 1_700_000_003_000).expect("cache still valid");
        assert_eq!(after.peers.len(), 1);
        assert_eq!(after.peers[0].node_id, p1.node_id);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        delete_cache(&cfg_path, &org_key);
    }

    #[test]
    fn fr139_non_authoritative_learned_flush_preserves_original_age_and_revision() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let kp = WgKeypair::generate();
        let tenant = format!("tenant-learned-{}", ObjectId::new().to_hex());
        let cfg = test_cfg(&tenant, &kp);
        let org_key = cfg.org_runtime_key();
        let path = cache_path(&cfg_path, &org_key).unwrap();
        let p1 = sample_peer("100.64.0.2", "peer-one");

        let auth_t = 1_700_000_000_000u64;
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(5),
                peers: vec![p1.clone()],
                auth_revision: 5,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            auth_t,
            Duration::ZERO,
        );

        // 5 days later, an offline learned-endpoint flush happens (authoritative=false).
        let later_t = auth_t + 5 * 86_400 * 1_000;
        let mut learned = BTreeMap::new();
        learned.insert(
            p1.node_id.to_hex(),
            vec![LearnedPeerEndpoint {
                addr: "192.168.50.10:43649".into(),
                last_verified_at_ms: later_t,
            }],
        );
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(99), // must be ignored because authoritative == false
                peers: vec![p1.clone()],
                auth_revision: 99,
                authoritative: false,
                urgent_flush: true,
                learned_endpoints: learned,
            },
            later_t,
            Duration::ZERO,
        );

        let loaded = load_verified_at(&cfg_path, &cfg, &kp, later_t + 1_000).unwrap();
        assert_eq!(loaded.last_authoritative_at_ms, auth_t);
        assert_eq!(loaded.last_authoritative_revision, 5);
        assert_eq!(loaded.monotonic_clock_floor_ms, later_t);
        assert_eq!(
            loaded.learned_endpoints[&p1.node_id.to_hex()][0].addr,
            "192.168.50.10:43649"
        );
        delete_cache(&cfg_path, &org_key);
    }

    #[test]
    fn fr139_401_suspends_without_deleting_and_goodbye_deletes_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let kp = WgKeypair::generate();
        let tenant = format!("tenant-suspend-{}", ObjectId::new().to_hex());
        let cfg = test_cfg(&tenant, &kp);
        let org_key = cfg.org_runtime_key();
        let path = cache_path(&cfg_path, &org_key).unwrap();
        let p1 = sample_peer("100.64.0.2", "peer-one");
        let t0 = 1_700_000_000_000u64;

        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(3),
                peers: vec![p1],
                auth_revision: 3,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            t0,
            Duration::ZERO,
        );
        assert!(path.exists());

        // HTTP 401 suspends seeding both in memory and across restarts without deleting file.
        suspend_cache(&cfg_path, &org_key);
        assert!(load_verified_at(&cfg_path, &cfg, &kp, t0 + 1_000).is_none());
        assert!(path.exists(), "401 must NOT delete the cache file");

        // Simulate daemon restart (in-memory suspended set cleared): persisted marker still blocks seeding.
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .suspended
            .remove(&org_key);
        assert!(
            load_verified_at(&cfg_path, &cfg, &kp, t0 + 1_500).is_none(),
            "persisted .suspended marker must survive restart"
        );

        // Auth recovery re-enables seeding.
        unsuspend_cache(&cfg_path, &org_key);
        assert!(load_verified_at(&cfg_path, &cfg, &kp, t0 + 2_000).is_some());

        // Goodbye / terminal refusal deletes the cache file.
        delete_cache(&cfg_path, &org_key);
        assert!(!path.exists());
    }

    #[test]
    fn fr139_legacy_fallback_honors_legacy_suspended_marker() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let kp = WgKeypair::generate();
        let tenant = format!("tenant-legacy-susp-{}", ObjectId::new().to_hex());
        let cfg = test_cfg(&tenant, &kp);
        assert_ne!(cfg.org_runtime_key(), cfg.tenant_id);

        // Write cache under the legacy `netmap-<tenant_id>.json` path (no new
        // `netmap-<agent_id>.json` exists yet).
        let legacy_path = cache_path(&cfg_path, &cfg.tenant_id).unwrap();
        let t0 = 1_700_000_000_000u64;
        handle_snapshot(
            &legacy_path,
            &cfg.tenant_id,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(1),
                peers: vec![sample_peer("100.64.0.2", "peer-one")],
                auth_revision: 1,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            t0,
            Duration::ZERO,
        );
        assert!(load_verified_at(&cfg_path, &cfg, &kp, t0 + 1_000).is_some());

        // Creating the legacy `.suspended` marker must block the fallback load.
        let legacy_marker = suspend_marker_path_for_cache(&legacy_path);
        std::fs::write(&legacy_marker, b"auth_rejected\n").unwrap();
        assert!(
            load_verified_at(&cfg_path, &cfg, &kp, t0 + 1_500).is_none(),
            "legacy .suspended marker must block legacy cache fallback"
        );
        delete_cache(&cfg_path, &cfg.tenant_id);
    }

    #[tokio::test]
    async fn flush_pending_persists_debounced_snapshot_and_writer_id_fences_recreated_tenant() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let kp = WgKeypair::generate();
        let tenant = format!("tenant-flush-{}", ObjectId::new().to_hex());
        let cfg = test_cfg(&tenant, &kp);
        let org_key = cfg.org_runtime_key();
        let path = cache_path(&cfg_path, &org_key).unwrap();
        let p1 = sample_peer("100.64.0.2", "peer-one");
        let t0 = 1_700_000_000_000u64;

        // 1. Schedule a long-debounced write (30 s); file is not on disk yet.
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(7),
                peers: vec![p1.clone()],
                auth_revision: 7,
                authoritative: true,
                urgent_flush: false,
                learned_endpoints: BTreeMap::new(),
            },
            t0,
            Duration::from_secs(30),
        );
        assert!(!path.exists(), "debounced write must not have flushed yet");

        // Grab a stale clone of the old PendingWrite (writer_id = W1, gen = 1).
        let stale_pending = {
            let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.writers
                .get(&org_key)
                .and_then(|st| st.pending.clone())
                .expect("pending write stored in registry")
        };

        // 2. Shutdown `flush_pending()` persists the registry-backed snapshot immediately.
        flush_pending().await;
        let loaded = load_verified_at(&cfg_path, &cfg, &kp, t0 + 1_000)
            .expect("flush_pending must persist debounced snapshot");
        assert_eq!(loaded.last_authoritative_revision, 7);

        // 3. Delete cache and re-create the SAME org_key at generation = 1 (new writer_id = W2).
        delete_cache(&cfg_path, &org_key);
        assert!(!path.exists());
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(8),
                peers: vec![],
                auth_revision: 8,
                authoritative: true,
                urgent_flush: false,
                learned_endpoints: BTreeMap::new(),
            },
            t0 + 2_000,
            Duration::from_secs(30),
        );

        // Even though the new writer also has `generation == 1`, its `writer_id`
        // differs, so attempting to persist `stale_pending` MUST be rejected.
        persist_pending_blocking(&org_key, &stale_pending);
        assert!(
            !path.exists(),
            "stale writer_id must never overwrite or resurrect across delete + re-create"
        );

        flush_pending().await;
        let loaded2 = load_verified_at(&cfg_path, &cfg, &kp, t0 + 3_000).unwrap();
        assert_eq!(loaded2.last_authoritative_revision, 8);
        assert!(loaded2.peers.is_empty());
        delete_cache(&cfg_path, &org_key);
    }

    /// P1-1-01 — A replacement non-urgent snapshot arriving concurrently while
    /// `flush_pending()` is active must write through synchronously instead of
    /// spawning a doomed 30 s debounce timer and losing the newer revision.
    #[tokio::test]
    async fn p1_1_01_replacement_generation_during_flush_pending_is_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let kp = WgKeypair::generate();
        let tenant = format!("tenant-flush-race-{}", ObjectId::new().to_hex());
        let cfg = test_cfg(&tenant, &kp);
        let org_key = cfg.org_runtime_key();
        let path = cache_path(&cfg_path, &org_key).unwrap();
        let p1 = sample_peer("100.64.0.2", "peer-one");
        let p2 = sample_peer("100.64.0.3", "peer-two");
        let t0 = 1_700_000_000_000u64;

        // 1. Seed a debounced gen-1 snapshot.
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(10),
                peers: vec![p1.clone()],
                auth_revision: 10,
                authoritative: true,
                urgent_flush: false,
                learned_endpoints: BTreeMap::new(),
            },
            t0,
            Duration::from_secs(30),
        );
        assert!(!path.exists());

        // 2. Hold the tenant I/O lock so `flush_pending()` pauses mid-flush
        //    while `flushing_depth > 0`, then arrive with a replacement gen-2
        //    non-urgent snapshot (30 s debounce) on a background thread.
        let io_lock = tenant_io_lock(&org_key);
        let io_guard = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let flush_task = tokio::spawn(async {
            flush_pending().await;
        });

        // Wait until `flush_pending()` has entered flushing mode.
        let entered = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if registry()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .flushing_depth
                    > 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        assert!(entered.is_ok(), "flush_pending must enter flushing_depth > 0");

        let path_c = path.clone();
        let org_c = org_key.clone();
        let tenant_c = tenant.clone();
        let agent_id_c = cfg.agent_id.clone();
        let secret_c = kp.secret.to_bytes();
        let pub_c = kp.public_base64();
        let replacement = tokio::task::spawn_blocking(move || {
            handle_snapshot(
                &path_c,
                &org_c,
                &tenant_c,
                &agent_id_c,
                &secret_c,
                &pub_c,
                NetmapSnapshot {
                    self_ip: "100.64.0.1".into(),
                    network: sample_net(11),
                    peers: vec![p1, p2],
                    auth_revision: 11,
                    authoritative: true,
                    urgent_flush: false,
                    learned_endpoints: BTreeMap::new(),
                },
                t0 + 1_000,
                Duration::from_secs(30),
            );
        });

        // Release I/O lock so both gen-1 (now stale) and gen-2 complete.
        drop(io_guard);
        replacement.await.unwrap();
        flush_task.await.unwrap();

        let loaded = load_verified_at(&cfg_path, &cfg, &kp, t0 + 2_000)
            .expect("replacement generation written during flush_pending must be on disk");
        assert_eq!(
            loaded.last_authoritative_revision, 11,
            "newest replacement generation must win over stale gen-1 and must not be deferred 30s"
        );
        assert_eq!(loaded.peers.len(), 2);
        delete_cache(&cfg_path, &org_key);
    }
}
