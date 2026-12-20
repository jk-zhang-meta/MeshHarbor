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
    /// Host/dir-wide containment epoch captured when this snapshot was
    /// accepted; verified under `dir_io_lock` before final atomic rename so
    /// cross-enrollment containment always aborts queued sibling writes (R3-#9).
    dir_containment_epoch: u64,
}

/// Latest authoritative restored (`self_receive_only == false`) snapshot for
/// an enrollment that was itself restored while a sibling enrollment in the
/// same overlay directory was still marked `.receive_only` (R3-#10).
///
/// NEVER stores snapshots with `self_receive_only == true` or snapshots for an
/// org that is itself still marked `.receive_only`, and is immediately cleared
/// across the entire directory if any enrollment engages containment.
#[derive(Clone)]
struct DeferredRestoredWrite {
    path: PathBuf,
    bytes: Arc<[u8]>,
    last_authoritative_at_ms: u64,
    last_authoritative_revision: u64,
    monotonic_clock_floor_ms: u64,
}

struct TenantWriteState {
    /// Monotonic non-reusable ID assigned when this entry is created.
    /// Combined with `generation` inside the per-directory `dir_io_lock` so a
    /// delayed `spawn_blocking` write from a deleted writer can NEVER match a
    /// newly re-created writer that happens to share the same `generation`.
    writer_id: u64,
    /// Overlay directory containing this enrollment's cache/marker files so
    /// host-wide containment and deferred-restored replay can locate all
    /// sibling writers in the same directory.
    overlay_dir: Option<PathBuf>,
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
    /// Restored authoritative snapshot held while a sibling enrollment still
    /// holds a `.receive_only` marker in `overlay_dir`, replayed automatically
    /// once the final marker in `overlay_dir` clears (R3-#10).
    deferred_restored: Option<DeferredRestoredWrite>,
}

#[derive(Default)]
struct CacheRegistry {
    writers: HashMap<String, TenantWriteState>,
    /// Per-overlay-directory I/O mutex serializing final generation +
    /// containment checks, atomic renames, suspension/containment marker
    /// updates, survivor transfers, and deletions across ALL enrollments on
    /// the host so a delayed debounced writer from a sibling enrollment can
    /// never race host-wide containment (R3-#8, R3-#9, R3-#10).
    /// Lock order is strictly `dir_io_lock -> registry()` everywhere.
    dir_io_locks: HashMap<PathBuf, Arc<Mutex<()>>>,
    fallback_io_lock: Option<Arc<Mutex<()>>>,
    /// Per-overlay-directory monotonic containment epoch bumped whenever ANY
    /// enrollment in that directory engages receive-only containment (R3-#9).
    containment_epoch_by_dir: HashMap<PathBuf, u64>,
    /// Highest authoritative `auth_revision` observed per `org_key` for
    /// containment transitions so stale full netmaps (`incoming < last`) cannot
    /// erase active containment (R3-#7).
    containment_revision_by_org: HashMap<String, u64>,
    /// Tenants whose control-WS auth was rejected (HTTP 401) or that are
    /// externally contained (`self_receive_only`). Cold cache seeding is
    /// skipped while present (also persisted as `.suspended`).
    suspended: HashSet<String>,
    /// Per-config overlay directory set of org keys currently latched in
    /// external containment (`self_receive_only == true`), retained across
    /// transient WebSocket reconnects and paired with on-disk `.receive_only`
    /// markers so containment never flickers off on reconnect or offline reboot.
    receive_only_by_dir: HashMap<PathBuf, HashSet<String>>,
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

fn dir_io_lock_for_dir(overlay_dir: Option<&Path>) -> Arc<Mutex<()>> {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dir) = overlay_dir {
        reg.dir_io_locks
            .entry(dir.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    } else {
        reg.fallback_io_lock
            .get_or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

fn dir_io_lock_for_config(config_path: &Path) -> Arc<Mutex<()>> {
    let dir = overlay_dir_for_config(config_path);
    dir_io_lock_for_dir(dir.as_deref())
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

/// Persisted external-containment marker path alongside the cache file:
/// `<config_dir>/overlay/netmap-<tenant>.receive_only`.
fn receive_only_marker_path_for_cache(cache_file: &Path) -> PathBuf {
    cache_file.with_extension("receive_only")
}

fn receive_only_marker_path(config_path: &Path, tenant_id: &str) -> Option<PathBuf> {
    cache_path(config_path, tenant_id).map(|p| receive_only_marker_path_for_cache(&p))
}

fn overlay_dir_for_config(config_path: &Path) -> Option<PathBuf> {
    Some(config_path.parent()?.join("overlay"))
}

/// Validate whether an `OverlayNetmap` carrying `incoming_auth_revision` is
/// authoritative enough to update containment state for `org_key` (R3-#7).
///
/// - Engaging containment (`self_receive_only == true`): accepted unless a
///   strictly newer non-zero revision has already been accepted
///   (`incoming > 0 && incoming < last`).
/// - Lifting containment (`self_receive_only == false`): rejected whenever a
///   non-zero revision was already accepted and `incoming < last` (including a
///   downgraded `incoming == 0`).
pub fn accept_containment_revision(
    org_key: &str,
    incoming_auth_revision: u64,
    self_receive_only: bool,
) -> bool {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    let last = reg
        .containment_revision_by_org
        .get(org_key)
        .copied()
        .unwrap_or(0);
    if self_receive_only {
        if incoming_auth_revision > 0 && incoming_auth_revision < last {
            return false;
        }
        if incoming_auth_revision > last {
            reg.containment_revision_by_org
                .insert(org_key.to_string(), incoming_auth_revision);
        }
        true
    } else {
        if last > 0 && incoming_auth_revision < last {
            return false;
        }
        if incoming_auth_revision > last {
            reg.containment_revision_by_org
                .insert(org_key.to_string(), incoming_auth_revision);
        }
        true
    }
}

/// Caller MUST already hold `dir_io_lock` for `overlay_dir`.
///
/// Engages host-wide containment in `overlay_dir`: bumps the dir-wide
/// containment epoch, cancels ALL pending/debounced/deferred writes across
/// EVERY enrollment in `overlay_dir` (R3-#9), purges cached `netmap-*.json`
/// files in `overlay_dir`, and persists `.suspended` + `.receive_only` markers
/// for `org_key`.
fn engage_receive_only_locked(
    overlay_dir: Option<&Path>,
    cache_file: Option<&Path>,
    org_key: &str,
    tenant_id: &str,
) {
    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dir) = overlay_dir {
            let epoch = reg
                .containment_epoch_by_dir
                .entry(dir.to_path_buf())
                .or_insert(0);
            *epoch = epoch.wrapping_add(1);
            reg.receive_only_by_dir
                .entry(dir.to_path_buf())
                .or_default()
                .insert(org_key.to_string());
            for st in reg.writers.values_mut() {
                if st.overlay_dir.as_deref() == Some(dir) {
                    st.pending = None;
                    st.deferred_restored = None;
                    st.generation = st.generation.wrapping_add(1);
                    if let Some(h) = st.pending_timer.take() {
                        h.abort();
                    }
                }
            }
        }
        if let Some(mut st) = reg.writers.remove(org_key) {
            st.pending = None;
            st.deferred_restored = None;
            if let Some(h) = st.pending_timer.take() {
                h.abort();
            }
        }
        reg.suspended.insert(org_key.to_string());
    }
    if let Some(dir) = overlay_dir
        && let Ok(entries) = std::fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s.starts_with("netmap-")
                && s.ends_with(".json")
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    if let Some(path) = cache_file {
        let _ = std::fs::remove_file(path);
        let suspend_marker = suspend_marker_path_for_cache(path);
        if let Err(e) = write_private_atomic(&suspend_marker, b"receive_only\n") {
            warn!(org = %org_key, path = %suspend_marker.display(), %e, "overlay cache: failed to persist receive-only suspension marker");
        }
        let ro_marker = receive_only_marker_path_for_cache(path);
        if let Err(e) = write_private_atomic(&ro_marker, b"receive_only\n") {
            warn!(org = %org_key, path = %ro_marker.display(), %e, "overlay cache: failed to persist receive-only containment marker");
        }
    }
    if org_key != tenant_id
        && let Some(dir) = overlay_dir
    {
        let legacy = dir.join(format!("netmap-{}.json", sanitize_tenant_id(tenant_id)));
        let _ = std::fs::remove_file(legacy);
    }
}

/// Caller MUST already hold `dir_io_lock` for `overlay_dir`.
///
/// Replays every held restored authoritative snapshot in `overlay_dir` once
/// the final `.receive_only` marker in `overlay_dir` has cleared (R3-#10).
fn replay_deferred_restored_in_dir_locked(overlay_dir: &Path) {
    if is_any_receive_only_in_dir(Some(overlay_dir)) {
        return;
    }
    let items: Vec<(String, DeferredRestoredWrite)> = {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        let suspended = reg.suspended.clone();
        let mut out = Vec::new();
        for (org_key, st) in reg.writers.iter_mut() {
            if st.overlay_dir.as_deref() == Some(overlay_dir)
                && !suspended.contains(org_key)
                && let Some(deferred) = st.deferred_restored.take()
            {
                out.push((org_key.clone(), deferred));
            }
        }
        out
    };
    for (org_key, deferred) in items {
        if is_any_receive_only_in_dir(Some(overlay_dir)) {
            break;
        }
        if let Err(e) = write_private_atomic(&deferred.path, &deferred.bytes) {
            warn!(
                org = %org_key,
                path = %deferred.path.display(),
                %e,
                "overlay cache: failed to replay deferred restored netmap snapshot"
            );
        } else {
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(st) = reg.writers.get_mut(&org_key) {
                st.last_authoritative_at_ms = deferred.last_authoritative_at_ms;
                st.last_authoritative_revision = deferred.last_authoritative_revision;
                st.monotonic_clock_floor_ms = st
                    .monotonic_clock_floor_ms
                    .max(deferred.monotonic_clock_floor_ms);
            }
            info!(
                org = %org_key,
                revision = deferred.last_authoritative_revision,
                "overlay cache: replayed deferred restored netmap snapshot after final containment marker cleared"
            );
        }
    }
}

/// Immediately purge any persisted on-disk netmap cache for `org_key` (and
/// sibling enrollments in the same overlay directory), cancel any pending
/// debounced or deferred writes across the directory, and persist both
/// `.suspended` and `.receive_only` markers so an offline reboot or WS
/// reconnect cannot reload stale peer directories or lift receive-only
/// containment.
pub fn purge_and_suspend_receive_only(config_path: &Path, org_key: &str, tenant_id: &str) {
    let io_lock = dir_io_lock_for_config(config_path);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let overlay_dir = overlay_dir_for_config(config_path);
    let path = cache_path(config_path, org_key);
    engage_receive_only_locked(overlay_dir.as_deref(), path.as_deref(), org_key, tenant_id);
    warn!(org = %org_key, tenant = %tenant_id, "overlay cache: purged and suspended disk netmap cache for receive-only containment");
}

/// Clear receive-only containment state for `org_key` ONLY when a live
/// authoritative netmap reports `self_receive_only == false`.
///
/// If clearing `org_key`'s marker transitions the host directory out of
/// containment (`!is_any_receive_only_in_dir`), immediately replays any
/// sibling restored authoritative snapshots held during sequential multi-org
/// restoration (R3-#10).
pub fn clear_receive_only_for_org(config_path: &Path, org_key: &str) {
    let io_lock = dir_io_lock_for_config(config_path);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let overlay_dir = overlay_dir_for_config(config_path);
    let clear_receive_only_suspension = suspend_marker_path(config_path, org_key)
        .and_then(|p| std::fs::read_to_string(&p).ok())
        .is_some_and(|s| s.trim() == "receive_only");
    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref dir) = overlay_dir
            && let Some(set) = reg.receive_only_by_dir.get_mut(dir)
        {
            set.remove(org_key);
            if set.is_empty() {
                reg.receive_only_by_dir.remove(dir);
            }
        }
        if clear_receive_only_suspension {
            reg.suspended.remove(org_key);
        }
    }
    if let Some(ro_marker) = receive_only_marker_path(config_path, org_key) {
        let _ = std::fs::remove_file(ro_marker);
    }
    if clear_receive_only_suspension
        && let Some(suspend_marker) = suspend_marker_path(config_path, org_key)
    {
        let _ = std::fs::remove_file(suspend_marker);
    }
    if let Some(ref dir) = overlay_dir {
        replay_deferred_restored_in_dir_locked(dir);
    }
}

/// Collect runtime org keys for all active enrollments currently configured in `cfg`
/// (primary when signed in + every secondary org with a non-empty token).
pub fn active_org_keys_for_config(cfg: &AgentConfig) -> Vec<String> {
    let mut keys = Vec::with_capacity(1 + cfg.orgs.len());
    if !cfg.agent_token.trim().is_empty() {
        let primary = cfg.org_runtime_key();
        if !primary.is_empty() {
            keys.push(primary);
        }
    }
    for org in &cfg.orgs {
        if org.agent_token.trim().is_empty() {
            continue;
        }
        let k = AgentConfig::runtime_org_key(&org.tenant_id, &org.agent_id);
        if !k.is_empty() && !keys.contains(&k) {
            keys.push(k);
        }
    }
    keys
}

/// Collect `(org_runtime_key, tenant_id)` pairs for every active enrollment
/// currently configured in `cfg`.
fn active_enrollments_for_config(cfg: &AgentConfig) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(1 + cfg.orgs.len());
    if !cfg.agent_token.trim().is_empty() {
        let primary = cfg.org_runtime_key();
        if !primary.is_empty() {
            out.push((primary, cfg.tenant_id.clone()));
        }
    }
    for org in &cfg.orgs {
        if org.agent_token.trim().is_empty() {
            continue;
        }
        let k = AgentConfig::runtime_org_key(&org.tenant_id, &org.agent_id);
        if !k.is_empty() && !out.iter().any(|(existing, _)| existing == &k) {
            out.push((k, org.tenant_id.clone()));
        }
    }
    out
}

/// Prune orphaned `.receive_only` markers (on disk and in memory) belonging to
/// retired enrollments no longer present in `active_org_keys`, while strictly
/// preserving markers for every currently configured enrollment.
pub fn reconcile_receive_only_markers(config_path: &Path, active_org_keys: &[String]) {
    crate::p2pctl::retain_receive_only_orgs(active_org_keys);
    let Some(overlay_dir) = overlay_dir_for_config(config_path) else {
        return;
    };
    let io_lock = dir_io_lock_for_dir(Some(&overlay_dir));
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let active_keys: HashSet<&str> = active_org_keys.iter().map(String::as_str).collect();
    let active_marker_names: HashSet<String> = active_org_keys
        .iter()
        .map(|k| format!("netmap-{}.receive_only", sanitize_tenant_id(k)))
        .collect();
    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(set) = reg.receive_only_by_dir.get_mut(&overlay_dir) {
            set.retain(|k| active_keys.contains(k.as_str()));
            if set.is_empty() {
                reg.receive_only_by_dir.remove(&overlay_dir);
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(&overlay_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.starts_with("netmap-") || !name_str.ends_with(".receive_only") {
                continue;
            }
            if active_marker_names.contains(name_str) {
                continue;
            }
            let ro_path = entry.path();
            let _ = std::fs::remove_file(&ro_path);
            let suspend_path = ro_path.with_extension("suspended");
            if std::fs::read_to_string(&suspend_path)
                .ok()
                .is_some_and(|s| s.trim() == "receive_only")
            {
                let _ = std::fs::remove_file(&suspend_path);
            }
            info!(
                path = %ro_path.display(),
                "overlay cache: pruned orphaned receive-only containment marker for retired enrollment"
            );
        }
    }
    replay_deferred_restored_in_dir_locked(&overlay_dir);
}

/// Load the current `AgentConfig` at `config_path` and prune any orphaned
/// `.receive_only` markers for retired enrollments no longer in config.
/// Fails closed (no-op) if `config_path` cannot be loaded.
pub fn reconcile_receive_only_markers_from_config(config_path: &Path) {
    let Ok(cfg) = crate::config::load(&config_path.to_path_buf()) else {
        return;
    };
    let active_keys = active_org_keys_for_config(&cfg);
    reconcile_receive_only_markers(config_path, &active_keys);
}

fn is_org_receive_only_in_dir_locked(
    reg: &CacheRegistry,
    overlay_dir: Option<&Path>,
    org_key: &str,
) -> bool {
    let Some(overlay_dir) = overlay_dir else {
        return false;
    };
    if reg
        .receive_only_by_dir
        .get(overlay_dir)
        .is_some_and(|s| s.contains(org_key))
    {
        return true;
    }
    let ro_path = overlay_dir.join(format!(
        "netmap-{}.receive_only",
        sanitize_tenant_id(org_key)
    ));
    ro_path.exists()
}

fn is_org_receive_only_in_dir(overlay_dir: Option<&Path>, org_key: &str) -> bool {
    let Some(overlay_dir) = overlay_dir else {
        return false;
    };
    let in_mem = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.receive_only_by_dir
            .get(overlay_dir)
            .is_some_and(|s| s.contains(org_key))
    };
    if in_mem {
        return true;
    }
    let ro_path = overlay_dir.join(format!(
        "netmap-{}.receive_only",
        sanitize_tenant_id(org_key)
    ));
    ro_path.exists()
}

fn is_any_receive_only_in_dir(overlay_dir: Option<&Path>) -> bool {
    let Some(overlay_dir) = overlay_dir else {
        return false;
    };
    let in_mem = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.receive_only_by_dir
            .get(overlay_dir)
            .is_some_and(|s| !s.is_empty())
    };
    if in_mem {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(overlay_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with("netmap-") && name_str.ends_with(".receive_only") {
            return true;
        }
    }
    false
}

/// Whether ANY org under `config_path`'s overlay directory is currently latched
/// in external receive-only containment (in memory or persisted on disk).
pub fn is_any_receive_only(config_path: &Path) -> bool {
    let overlay_dir = overlay_dir_for_config(config_path);
    is_any_receive_only_in_dir(overlay_dir.as_deref())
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
///
/// Preserves `"receive_only"` suspension markers intact if `tenant_id` is
/// already externally contained so a transient 401 + recovery cycle can never
/// downgrade containment into ordinary auth suspension (R3-#7).
pub fn suspend_cache(config_path: &Path, tenant_id: &str) {
    let io_lock = dir_io_lock_for_config(config_path);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let overlay_dir = overlay_dir_for_config(config_path);
    let already_receive_only = is_org_receive_only_in_dir(overlay_dir.as_deref(), tenant_id)
        || suspend_marker_path(config_path, tenant_id)
            .and_then(|p| std::fs::read_to_string(&p).ok())
            .is_some_and(|s| s.trim() == "receive_only");
    let inserted = {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.suspended.insert(tenant_id.to_string())
    };
    if !already_receive_only
        && let Some(marker) = suspend_marker_path(config_path, tenant_id)
        && let Err(e) = write_private_atomic(&marker, b"auth_rejected\n")
    {
        warn!(tenant = %tenant_id, path = %marker.display(), %e, "overlay cache: failed to persist auth-suspension marker");
    }
    if inserted {
        warn!(tenant = %tenant_id, "overlay cache: suspended cold-boot seeding after auth refusal");
    }
}

/// Lift auth suspension for `tenant_id` after successful authentication.
///
/// Strictly separated from external receive-only containment (R3-#7): auth
/// recovery MUST NEVER remove `.receive_only` markers, `receive_only_by_dir`
/// entries, or `"receive_only"` suspension markers — only an authoritative
/// trust-restoring `OverlayNetmap` (`clear_receive_only_for_org`) may lift
/// containment.
pub fn unsuspend_cache(config_path: &Path, tenant_id: &str) {
    let io_lock = dir_io_lock_for_config(config_path);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let overlay_dir = overlay_dir_for_config(config_path);
    let ro_active = is_org_receive_only_in_dir(overlay_dir.as_deref(), tenant_id)
        || suspend_marker_path(config_path, tenant_id)
            .and_then(|p| std::fs::read_to_string(&p).ok())
            .is_some_and(|s| s.trim() == "receive_only");
    if ro_active {
        debug!(
            tenant = %tenant_id,
            "overlay cache: auth recovered while receive-only containment is active; preserving containment markers"
        );
        return;
    }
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
        || receive_only_marker_path(config_path, tenant_id).is_some_and(|p| p.exists())
}

/// Cancel any pending debounced write and delete the on-disk cache file (and
/// any suspension/containment marker) for `tenant_id` (called on `Goodbye` and
/// terminal `OverlayJoinRefused`).
///
/// R3-#8: If the host is currently contained (`is_any_receive_only_in_dir`)
/// and surviving enrollments remain configured at `config_path`, atomically
/// transfer/stamp `.receive_only` containment onto EVERY surviving enrollment
/// BEFORE removing `tenant_id`'s marker so a live `Goodbye` racing
/// `leave_invite` can NEVER lift host containment!
pub fn delete_cache(config_path: &Path, tenant_id: &str) {
    crate::p2pctl::clear_tenant_directory(tenant_id);
    let io_lock = dir_io_lock_for_config(config_path);
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let overlay_dir = overlay_dir_for_config(config_path);

    if is_any_receive_only_in_dir(overlay_dir.as_deref())
        && let Ok(cfg) = crate::config::load(&config_path.to_path_buf())
    {
        let survivors: Vec<(String, String)> = active_enrollments_for_config(&cfg)
            .into_iter()
            .filter(|(ok, tid)| ok != tenant_id && tid != tenant_id)
            .collect();
        if !survivors.is_empty() {
            for (surv_ok, surv_tid) in &survivors {
                let surv_cache = cache_path(config_path, surv_ok);
                engage_receive_only_locked(
                    overlay_dir.as_deref(),
                    surv_cache.as_deref(),
                    surv_ok,
                    surv_tid,
                );
                crate::p2pctl::set_org_receive_only(surv_ok, true);
            }
            info!(
                departing = %tenant_id,
                survivors = survivors.len(),
                "overlay cache: transferred receive-only containment to surviving enrollments before deleting departing cache"
            );
        }
    }

    {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut st) = reg.writers.remove(tenant_id) {
            st.pending = None;
            st.deferred_restored = None;
            if let Some(h) = st.pending_timer.take() {
                h.abort();
            }
        }
        reg.suspended.remove(tenant_id);
        reg.containment_revision_by_org.remove(tenant_id);
        if let Some(ref dir) = overlay_dir
            && let Some(set) = reg.receive_only_by_dir.get_mut(dir)
        {
            set.remove(tenant_id);
            if set.is_empty() {
                reg.receive_only_by_dir.remove(dir);
            }
        }
    }
    if let Some(marker) = suspend_marker_path(config_path, tenant_id) {
        let _ = std::fs::remove_file(marker);
    }
    if let Some(ro_marker) = receive_only_marker_path(config_path, tenant_id) {
        let _ = std::fs::remove_file(ro_marker);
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
    if is_any_receive_only(config_path) {
        warn!(tenant = %cfg.tenant_id, "overlay cache: refusing cold seed while host is externally contained (receive-only)");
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
                    overlay_dir: path.parent().map(Path::to_path_buf),
                    last_authoritative_at_ms: payload.last_authoritative_at_ms,
                    last_authoritative_revision: payload.last_authoritative_revision,
                    monotonic_clock_floor_ms: payload.monotonic_clock_floor_ms.max(now_ms),
                    generation: 0,
                    first_dirty_at: None,
                    pending: None,
                    pending_timer: None,
                    deferred_restored: None,
                });
            entry.overlay_dir = path.parent().map(Path::to_path_buf);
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
///
/// Always installs the sink whenever `cache_enabled(cfg)` is true — even if
/// the host is currently latched in receive-only containment — and gates disk
/// writes inside [`handle_snapshot`] at snapshot time so containment never
/// persists a netmap while authoritative restoration can immediately rebuild
/// the offline LAN cache during the same runtime without a restart.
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

    // External-Access Zero-Trust Containment: NEVER persist a netmap directory
    // while `self_receive_only == true`; immediately purge any prior cache files
    // in the overlay directory, cancel all sibling queued writes, and latch
    // both `.suspended` and `.receive_only` markers (R3-#9).
    if snap.network.self_receive_only {
        let io_lock = dir_io_lock_for_dir(path.parent());
        let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        engage_receive_only_locked(path.parent(), Some(path), org_key, tenant_id);
        warn!(org = %org_key, tenant = %tenant_id, "overlay cache: refused persisting netmap and purged disk cache (self_receive_only=true)");
        return;
    }
    // Host-wide containment gate checked at snapshot write time: refuse
    // persisting ANY netmap to disk while ANY enrollment on this host remains
    // latched in receive-only containment (disk or in-memory marker).
    //
    // R3-#10: When THIS enrollment itself is already restored (`authoritative`,
    // `!self_receive_only`, `!is_org_receive_only_in_dir`) and is blocked
    // SOLELY because a sibling enrollment still holds a `.receive_only` marker,
    // seal and retain the latest restored snapshot in memory so it is replayed
    // automatically to disk the moment the final sibling marker clears.
    if is_any_receive_only_in_dir(path.parent()) {
        if snap.authoritative && !is_org_receive_only_in_dir(path.parent(), org_key) {
            let io_lock = dir_io_lock_for_dir(path.parent());
            let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
            if is_any_receive_only_in_dir(path.parent())
                && !is_org_receive_only_in_dir(path.parent(), org_key)
            {
                let floor_ms = {
                    let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
                    reg.writers
                        .get(org_key)
                        .map_or(now_ms, |st| st.monotonic_clock_floor_ms.max(now_ms))
                };
                let payload = NetmapCachePayload {
                    schema_version: CACHE_SCHEMA_VERSION,
                    tenant_id: tenant_id.to_string(),
                    node_id: node_id.to_string(),
                    self_wg_pubkey: self_wg_pubkey.to_string(),
                    self_ip: snap.self_ip,
                    network: snap.network,
                    peers: snap.peers,
                    last_authoritative_revision: snap.auth_revision,
                    last_authoritative_at_ms: now_ms,
                    monotonic_clock_floor_ms: floor_ms,
                    learned_endpoints: snap.learned_endpoints,
                };
                let id = CacheIdentity {
                    tenant_id,
                    node_id,
                    self_wg_pubkey,
                };
                if let Ok(sealed) = seal(wg_secret, &id, &payload)
                    && let Ok(bytes) = serde_json::to_vec(&sealed)
                {
                    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
                    let st = reg
                        .writers
                        .entry(org_key.to_string())
                        .or_insert_with(|| TenantWriteState {
                            writer_id: alloc_writer_id(),
                            overlay_dir: path.parent().map(Path::to_path_buf),
                            last_authoritative_at_ms: 0,
                            last_authoritative_revision: 0,
                            monotonic_clock_floor_ms: floor_ms,
                            generation: 0,
                            first_dirty_at: None,
                            pending: None,
                            pending_timer: None,
                            deferred_restored: None,
                        });
                    st.overlay_dir = path.parent().map(Path::to_path_buf);
                    st.deferred_restored = Some(DeferredRestoredWrite {
                        path: path.to_path_buf(),
                        bytes: Arc::from(bytes),
                        last_authoritative_at_ms: now_ms,
                        last_authoritative_revision: snap.auth_revision,
                        monotonic_clock_floor_ms: floor_ms,
                    });
                    debug!(
                        org = %org_key,
                        tenant = %tenant_id,
                        revision = snap.auth_revision,
                        "overlay cache: deferred restored authoritative snapshot until final sibling containment marker clears"
                    );
                }
                return;
            }
            if is_any_receive_only_in_dir(path.parent()) {
                return;
            }
            // Final sibling marker cleared while we awaited `dir_io_lock`:
            // fall through to normal write path below.
        } else {
            debug!(
                org = %org_key,
                tenant = %tenant_id,
                "overlay cache: skipping disk netmap write while host remains in receive-only containment"
            );
            return;
        }
    }

    let (
        payload,
        urgent_flush,
        effective_debounce,
        writer_id,
        gen_now,
        dir_containment_epoch,
        authoritative,
        _in_flight_guard,
    ) = {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        let force_sync = reg.shutting_down || reg.flushing_depth > 0;
        let dir_epoch = path
            .parent()
            .and_then(|d| reg.containment_epoch_by_dir.get(d).copied())
            .unwrap_or(0);
        if snap.authoritative && !is_org_receive_only_in_dir_locked(&reg, path.parent(), org_key) {
            reg.suspended.remove(org_key);
        }
        let st = reg
            .writers
            .entry(org_key.to_string())
            .or_insert_with(|| TenantWriteState {
                writer_id: alloc_writer_id(),
                overlay_dir: path.parent().map(Path::to_path_buf),
                last_authoritative_at_ms: 0,
                last_authoritative_revision: 0,
                monotonic_clock_floor_ms: now_ms,
                generation: 0,
                first_dirty_at: None,
                pending: None,
                pending_timer: None,
                deferred_restored: None,
            });
        st.overlay_dir = path.parent().map(Path::to_path_buf);
        st.deferred_restored = None;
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
            dir_epoch,
            snap.authoritative,
            InFlightSnapshotGuard,
        )
    };

    if authoritative {
        let marker = suspend_marker_path_for_cache(path);
        let io_lock = dir_io_lock_for_dir(path.parent());
        let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        // Only clear ordinary auth-suspension markers here; `.receive_only`
        // and `"receive_only"` markers are managed solely via
        // `clear_receive_only_for_org` / `reconcile_receive_only_markers`.
        if !is_org_receive_only_in_dir(path.parent(), org_key)
            && std::fs::read_to_string(&marker)
                .ok()
                .is_none_or(|s| s.trim() != "receive_only")
        {
            let _ = std::fs::remove_file(marker);
        }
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
        let io_lock = dir_io_lock_for_dir(path.parent());
        let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let still_current = {
            let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            let cur_dir_epoch = path
                .parent()
                .and_then(|d| reg.containment_epoch_by_dir.get(d).copied())
                .unwrap_or(0);
            cur_dir_epoch == dir_containment_epoch
                && reg
                    .writers
                    .get(org_key)
                    .is_some_and(|st| st.writer_id == writer_id && st.generation == gen_now)
        };
        if !still_current || is_any_receive_only_in_dir(path.parent()) {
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
        let cur_dir_epoch = path
            .parent()
            .and_then(|d| reg.containment_epoch_by_dir.get(d).copied())
            .unwrap_or(0);
        if cur_dir_epoch != dir_containment_epoch {
            return;
        }
        if reg.shutting_down || reg.flushing_depth > 0 {
            true
        } else {
            let pending = PendingWrite {
                path: path.to_path_buf(),
                bytes: Arc::from(bytes.clone()),
                writer_id,
                generation: gen_now,
                dir_containment_epoch,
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
    let io_lock = dir_io_lock_for_dir(pending.path.parent());
    let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
    let still_current = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        let cur_dir_epoch = pending
            .path
            .parent()
            .and_then(|d| reg.containment_epoch_by_dir.get(d).copied())
            .unwrap_or(0);
        cur_dir_epoch == pending.dir_containment_epoch
            && reg.writers.get(org_key).is_some_and(|st| {
                st.writer_id == pending.writer_id
                    && st.generation == pending.generation
                    && st.pending.as_ref().is_some_and(|p| {
                        p.writer_id == pending.writer_id
                            && p.generation == pending.generation
                            && p.dir_containment_epoch == pending.dir_containment_epoch
                    })
            })
    };
    if !still_current || is_any_receive_only_in_dir(pending.path.parent()) {
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = reg.writers.get_mut(org_key)
            && st.writer_id == pending.writer_id
            && st.generation == pending.generation
        {
            st.pending = None;
        }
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
            self_receive_only: false,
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
            reply_only_peer: false,
            allow_routed_replies: false,
            origin_exposure_epoch: None,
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
        let io_lock = dir_io_lock_for_config(&cfg_path);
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

    #[tokio::test]
    async fn receive_only_purges_and_suspends_disk_netmap_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let kp = WgKeypair::generate();
        let tenant = format!("tenant-receive-only-{}", ObjectId::new().to_hex());
        let cfg = test_cfg(&tenant, &kp);
        let org_key = cfg.org_runtime_key();
        let path = cache_path(&cfg_path, &org_key).unwrap();
        let peer = sample_peer("100.64.0.2", "peer-trusted");
        let t0 = 1_700_000_000_000u64;

        // 1. Persist a normal authoritative netmap cache to disk.
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(1),
                peers: vec![peer.clone()],
                auth_revision: 1,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            t0,
            Duration::ZERO,
        );
        assert!(path.exists(), "baseline netmap cache must exist on disk");
        assert!(!is_any_receive_only(&cfg_path));
        assert!(load_verified_at(&cfg_path, &cfg, &kp, t0 + 1_000).is_some());

        // 2. Activate external containment via snapshot (`self_receive_only = true`):
        //    MUST delete the disk cache immediately, latch suspension + receive_only
        //    markers, and refuse cold-boot loading.
        let mut contained_net = sample_net(2);
        contained_net.self_receive_only = true;
        handle_snapshot(
            &path,
            &org_key,
            &tenant,
            &cfg.agent_id,
            &kp.secret.to_bytes(),
            &kp.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: contained_net.clone(),
                peers: vec![peer.clone()],
                auth_revision: 2,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            t0 + 2_000,
            Duration::ZERO,
        );
        assert!(
            !path.exists(),
            "self_receive_only=true MUST immediately delete disk netmap cache"
        );
        assert!(is_suspended(&cfg_path, &org_key));
        assert!(is_any_receive_only(&cfg_path));
        assert!(
            load_verified_at(&cfg_path, &cfg, &kp, t0 + 3_000).is_none(),
            "contained host must refuse offline cold-boot cache load"
        );

        // 3. Direct purge_and_suspend_receive_only also survives simulated restart
        //    (clearing in-memory registry leaves on-disk `.receive_only` marker active).
        purge_and_suspend_receive_only(&cfg_path, &org_key, &tenant);
        {
            let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.receive_only_by_dir.clear();
            reg.suspended.remove(&org_key);
        }
        assert!(
            is_any_receive_only(&cfg_path),
            "on-disk .receive_only marker must keep containment active across offline restart"
        );
        assert!(load_verified_at(&cfg_path, &cfg, &kp, t0 + 4_000).is_none());

        // 4. Explicit trust restoration (`clear_receive_only_for_org` + authoritative
        //    `self_receive_only = false` snapshot) cleanly restores normal caching.
        clear_receive_only_for_org(&cfg_path, &org_key);
        assert!(!is_any_receive_only(&cfg_path));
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
                peers: vec![peer],
                auth_revision: 3,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            t0 + 5_000,
            Duration::ZERO,
        );
        assert!(path.exists());
        assert_eq!(
            load_verified_at(&cfg_path, &cfg, &kp, t0 + 6_000)
                .unwrap()
                .last_authoritative_revision,
            3
        );
        delete_cache(&cfg_path, &org_key);
    }

    /// Regression test for Codex R2 P1-6 & P1-8:
    /// 1. Leaving a secondary invited enrollment offline leaves an orphaned
    ///    `.receive_only` marker on disk; `reconcile_receive_only_markers`
    ///    prunes retired markers while strictly preserving markers for active
    ///    enrollments so surviving restored enrollments are never permanently
    ///    blocked.
    /// 2. `snapshot_sink()` stays installed even when constructed while the
    ///    host is contained, refuses disk writes while containment holds, and
    ///    immediately rebuilds the offline LAN cache during the SAME runtime
    ///    once containment is lifted.
    #[test]
    fn orphaned_receive_only_markers_reconcile_and_snapshot_sink_rebuilds_after_restore() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let primary_tid = format!("t-prim-{}", ObjectId::new().to_hex());
        let primary_aid = "507f1f77bcf86cd799439051".to_string();
        let retired_tid = format!("t-ret-{}", ObjectId::new().to_hex());
        let retired_aid = "507f1f77bcf86cd799439052".to_string();

        let kp = WgKeypair::generate();
        let mut cfg = test_cfg(&primary_tid, &kp);
        cfg.agent_id = primary_aid.clone();
        cfg.agent_token = "tok-primary".into();
        let primary_key = cfg.org_runtime_key();
        let retired_key = AgentConfig::runtime_org_key(&retired_tid, &retired_aid);
        crate::config::save_without_prev(&cfg_path, &cfg).unwrap();

        let peer = sample_peer("100.64.0.99", "peer-restored");

        // Both primary and retired secondary were previously contained on disk.
        purge_and_suspend_receive_only(&cfg_path, &primary_key, &primary_tid);
        purge_and_suspend_receive_only(&cfg_path, &retired_key, &retired_tid);
        assert!(is_any_receive_only(&cfg_path));

        // P1-8: Construct `snapshot_sink` WHILE contained (simulating startup
        // before receiving the restored netmap). It MUST return `Some(sink)`!
        let sink = snapshot_sink(&cfg_path, &cfg, &kp)
            .expect("snapshot_sink must stay installed while contained");
        let primary_cache_path = cache_path(&cfg_path, &primary_key).unwrap();

        // While contained, sending a snapshot through the sink MUST NOT write to disk.
        sink(NetmapSnapshot {
            self_ip: "100.64.0.1".into(),
            network: sample_net(10),
            peers: vec![peer.clone()],
            auth_revision: 10,
            authoritative: true,
            urgent_flush: true,
            learned_endpoints: BTreeMap::new(),
        });
        assert!(
            !primary_cache_path.exists(),
            "snapshot_sink must refuse disk writes while host is contained"
        );

        // P1-6: Reconcile markers against current config (retired secondary was
        // removed offline, primary is still configured):
        // - Retired secondary marker is pruned.
        // - Primary's active marker is STRICTLY preserved until server restores primary!
        reconcile_receive_only_markers_from_config(&cfg_path);
        assert!(
            !receive_only_marker_path(&cfg_path, &retired_key)
                .unwrap()
                .exists(),
            "orphaned retired marker must be pruned"
        );
        assert!(
            receive_only_marker_path(&cfg_path, &primary_key)
                .unwrap()
                .exists(),
            "active enrollment marker must be preserved until authoritative restore"
        );
        assert!(is_any_receive_only(&cfg_path));

        // Authoritative restore on primary clears primary's marker -> host is now
        // completely unblocked (no orphaned retired marker keeping it stuck!).
        clear_receive_only_for_org(&cfg_path, &primary_key);
        reconcile_receive_only_markers_from_config(&cfg_path);
        assert!(
            !is_any_receive_only(&cfg_path),
            "surviving restored enrollment must NOT stay blocked by retired marker"
        );

        // P1-8: The SAME already-installed `snapshot_sink` immediately rebuilds
        // the signed offline LAN cache on disk during the current runtime!
        sink(NetmapSnapshot {
            self_ip: "100.64.0.1".into(),
            network: sample_net(11),
            peers: vec![peer],
            auth_revision: 11,
            authoritative: true,
            urgent_flush: true,
            learned_endpoints: BTreeMap::new(),
        });
        assert!(
            primary_cache_path.exists(),
            "existing snapshot_sink must rebuild disk cache immediately after trust restoration"
        );
        assert_eq!(
            load_verified(&cfg_path, &cfg, &kp)
                .expect("rebuilt cache must verify cleanly")
                .last_authoritative_revision,
            11
        );
        delete_cache(&cfg_path, &primary_key);
    }

    /// Regression test for Codex R3-#7:
    /// 1. Stale (`auth_revision < last`) and downgraded (`auth_revision == 0`)
    ///    full netmaps MUST NOT clear active receive-only containment.
    /// 2. Transient HTTP 401 auth suspension + recovery (`unsuspend_cache`)
    ///    MUST NEVER erase `.receive_only` or `"receive_only"` suspension
    ///    markers — only an authoritative trust-restoring revision may clear
    ///    containment.
    #[test]
    fn stale_revision_and_auth_recovery_cannot_erase_active_containment() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let tenant = format!("t-r3-7-{}", ObjectId::new().to_hex());
        let kp = WgKeypair::generate();
        let cfg = test_cfg(&tenant, &kp);
        let org_key = cfg.org_runtime_key();

        // Authoritative containment at rev 10.
        assert!(accept_containment_revision(&org_key, 10, true));
        purge_and_suspend_receive_only(&cfg_path, &org_key, &tenant);
        assert!(is_any_receive_only(&cfg_path));
        assert!(is_suspended(&cfg_path, &org_key));

        // Stale (rev 9) and downgraded (rev 0) netmaps attempting to clear
        // containment MUST be rejected!
        assert!(
            !accept_containment_revision(&org_key, 9, false),
            "stale auth_revision < 10 must NOT be allowed to lift containment"
        );
        assert!(
            !accept_containment_revision(&org_key, 0, false),
            "downgraded auth_revision == 0 after rev 10 must NOT lift containment"
        );

        // Transient 401 followed by auth recovery (`unsuspend_cache`) MUST NOT
        // erase `.receive_only` or `"receive_only"` suspension!
        suspend_cache(&cfg_path, &org_key);
        unsuspend_cache(&cfg_path, &org_key);
        assert!(
            is_any_receive_only(&cfg_path),
            "auth recovery (unsuspend_cache) MUST NOT erase active receive-only containment"
        );
        assert!(
            receive_only_marker_path(&cfg_path, &org_key)
                .unwrap()
                .exists(),
            ".receive_only marker must survive auth recovery"
        );
        assert!(
            is_suspended(&cfg_path, &org_key),
            "receive-only suspension must survive auth recovery"
        );

        // Authoritative trust restoration at rev 11 IS accepted and clears containment.
        assert!(accept_containment_revision(&org_key, 11, false));
        clear_receive_only_for_org(&cfg_path, &org_key);
        assert!(!is_any_receive_only(&cfg_path));
        assert!(!is_suspended(&cfg_path, &org_key));

        // Stale containment frame from old lagging pod (rev 10 < 11) is rejected.
        assert!(
            !accept_containment_revision(&org_key, 10, true),
            "stale pre-restore containment frame (rev 10 < 11) must be ignored"
        );
        delete_cache(&cfg_path, &org_key);
    }

    /// Regression test for Codex R3-#8:
    /// When a host has a personal primary enrollment + an invited secondary
    /// enrollment where ONLY the invited secondary holds the `.receive_only`
    /// marker, a live `Goodbye` calling `delete_cache` on the departing invite
    /// MUST atomically transfer/stamp `.receive_only` onto the surviving
    /// personal enrollment BEFORE deleting the departing invite's marker!
    #[test]
    fn goodbye_deleting_sole_marked_invite_transfers_containment_to_surviving_enrollment() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let personal_tid = format!("t-pers-{}", ObjectId::new().to_hex());
        let personal_aid = "507f1f77bcf86cd799439061".to_string();
        let invite_tid = format!("t-inv-{}", ObjectId::new().to_hex());
        let invite_aid = "507f1f77bcf86cd799439062".to_string();

        let kp_personal = WgKeypair::generate();
        let mut cfg = test_cfg(&personal_tid, &kp_personal);
        cfg.agent_id = personal_aid.clone();
        cfg.agent_token = "tok-personal".into();
        cfg.orgs.push(crate::config::OrgEntry {
            label: "external-org".into(),
            server_url: cfg.server_url.clone(),
            ws_url: None,
            agent_token: "tok-invite".into(),
            agent_id: invite_aid.clone(),
            tenant_id: invite_tid.clone(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: vec![],
            overlay_exit_node_enabled: false,
            advertise_routes: vec![],
            netstack_socks_port: None,
            machine_id: None,
        });
        crate::config::save_without_prev(&cfg_path, &cfg).unwrap();

        let personal_key = cfg.org_runtime_key();
        let invite_key = AgentConfig::runtime_org_key(&invite_tid, &invite_aid);

        // Seed a baseline cache file for personal enrollment first.
        let personal_cache = cache_path(&cfg_path, &personal_key).unwrap();
        let peer = sample_peer("100.64.0.7", "personal-peer");
        handle_snapshot(
            &personal_cache,
            &personal_key,
            &personal_tid,
            &personal_aid,
            &kp_personal.secret.to_bytes(),
            &kp_personal.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.1".into(),
                network: sample_net(1),
                peers: vec![peer],
                auth_revision: 1,
                authoritative: true,
                urgent_flush: true,
                learned_endpoints: BTreeMap::new(),
            },
            now_epoch_ms(),
            Duration::ZERO,
        );
        assert!(personal_cache.exists());

        // ONLY the invited enrollment receives the `.receive_only` marker.
        purge_and_suspend_receive_only(&cfg_path, &invite_key, &invite_tid);
        assert!(
            !receive_only_marker_path(&cfg_path, &personal_key)
                .unwrap()
                .exists(),
            "setup: personal enrollment is not individually marked yet"
        );
        assert!(is_any_receive_only(&cfg_path));

        // Live `Goodbye` deletes the invited enrollment's cache BEFORE
        // `leave_invite` finishes: surviving personal enrollment MUST inherit
        // `.receive_only` before the departing invite marker is removed!
        delete_cache(&cfg_path, &invite_key);
        assert!(
            !receive_only_marker_path(&cfg_path, &invite_key)
                .unwrap()
                .exists(),
            "departing invite marker is cleaned up"
        );
        assert!(
            receive_only_marker_path(&cfg_path, &personal_key)
                .unwrap()
                .exists(),
            "surviving personal enrollment MUST inherit .receive_only marker before departing marker deletion"
        );
        assert!(
            is_any_receive_only(&cfg_path),
            "host containment MUST NOT drop when Goodbye removes sole marked invite"
        );
        assert!(
            !personal_cache.exists(),
            "surviving personal enrollment's pre-containment disk cache must stay purged"
        );

        // Cleanup global state so sibling tests see a clean slate.
        crate::p2pctl::set_org_receive_only(&personal_key, false);
        clear_receive_only_for_org(&cfg_path, &personal_key);
        let _ = std::fs::remove_file(&cfg_path);
        delete_cache(&cfg_path, &personal_key);
    }

    /// Regression test for Codex R3-#9:
    /// Engaging containment on enrollment A MUST bump the directory-wide
    /// containment epoch and cancel/discard an already-queued debounced
    /// snapshot from sibling enrollment B in the same overlay directory so B's
    /// snapshot can NEVER persist to disk during host-wide containment.
    #[tokio::test]
    async fn cross_enrollment_containment_cancels_queued_sibling_debounced_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let tid_a = format!("t-r3-9a-{}", ObjectId::new().to_hex());
        let tid_b = format!("t-r3-9b-{}", ObjectId::new().to_hex());
        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let cfg_a = test_cfg(&tid_a, &kp_a);
        let cfg_b = test_cfg(&tid_b, &kp_b);
        let key_a = cfg_a.org_runtime_key();
        let key_b = cfg_b.org_runtime_key();
        let path_b = cache_path(&cfg_path, &key_b).unwrap();

        // Queue a debounced (200 ms) snapshot for sibling enrollment B.
        handle_snapshot(
            &path_b,
            &key_b,
            &tid_b,
            &cfg_b.agent_id,
            &kp_b.secret.to_bytes(),
            &kp_b.public_base64(),
            NetmapSnapshot {
                self_ip: "100.64.0.2".into(),
                network: sample_net(1),
                peers: vec![sample_peer("100.64.0.22", "sibling-peer")],
                auth_revision: 1,
                authoritative: true,
                urgent_flush: false,
                learned_endpoints: BTreeMap::new(),
            },
            now_epoch_ms(),
            Duration::from_millis(200),
        );
        assert!(!path_b.exists(), "snapshot B should still be debounced");

        // Enrollment A engages host-wide containment BEFORE B's debounce timer fires.
        purge_and_suspend_receive_only(&cfg_path, &key_a, &tid_a);

        // Wait past B's debounce window AND explicitly drain `flush_pending()`.
        tokio::time::sleep(Duration::from_millis(300)).await;
        flush_pending().await;

        assert!(
            !path_b.exists(),
            "queued debounced snapshot from sibling enrollment B MUST NOT persist once enrollment A engages containment"
        );
        clear_receive_only_for_org(&cfg_path, &key_a);
        delete_cache(&cfg_path, &key_a);
        delete_cache(&cfg_path, &key_b);
    }

    /// Regression test for Codex R3-#10:
    /// In a multi-org sequential restoration where Org A restores while Org B
    /// still holds a `.receive_only` marker:
    /// 1. Org A's restored authoritative snapshot MUST NOT write to disk while
    ///    Org B is still marked, but MUST be retained in memory.
    /// 2. The moment Org B clears the final `.receive_only` marker, Org A's
    ///    held restored snapshot MUST automatically replay to disk so Org A's
    ///    offline LAN cache rebuilds without waiting for another netmap!
    #[test]
    fn sequential_multi_org_restoration_replays_first_restored_orgs_snapshot_when_final_marker_clears()
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let tid_a = format!("t-r3-10a-{}", ObjectId::new().to_hex());
        let tid_b = format!("t-r3-10b-{}", ObjectId::new().to_hex());
        let kp_a = WgKeypair::generate();
        let kp_b = WgKeypair::generate();
        let cfg_a = test_cfg(&tid_a, &kp_a);
        let cfg_b = test_cfg(&tid_b, &kp_b);
        let key_a = cfg_a.org_runtime_key();
        let key_b = cfg_b.org_runtime_key();
        let path_a = cache_path(&cfg_path, &key_a).unwrap();
        let path_b = cache_path(&cfg_path, &key_b).unwrap();

        // Both Org A and Org B start contained.
        purge_and_suspend_receive_only(&cfg_path, &key_a, &tid_a);
        purge_and_suspend_receive_only(&cfg_path, &key_b, &tid_b);
        let sink_a = snapshot_sink(&cfg_path, &cfg_a, &kp_a).unwrap();
        let sink_b = snapshot_sink(&cfg_path, &cfg_b, &kp_b).unwrap();

        // Step 1: Org A restores first while Org B is STILL marked `.receive_only`.
        clear_receive_only_for_org(&cfg_path, &key_a);
        assert!(is_any_receive_only(&cfg_path), "Org B still keeps host contained");
        sink_a(NetmapSnapshot {
            self_ip: "100.64.0.10".into(),
            network: sample_net(20),
            peers: vec![sample_peer("100.64.0.50", "org-a-peer")],
            auth_revision: 20,
            authoritative: true,
            urgent_flush: true,
            learned_endpoints: BTreeMap::new(),
        });
        assert!(
            !path_a.exists(),
            "Org A must NOT write to disk while sibling Org B is still marked .receive_only"
        );

        // Step 2: Org B later clears the final `.receive_only` marker -> Org A's
        // deferred restored snapshot MUST immediately replay to disk!
        clear_receive_only_for_org(&cfg_path, &key_b);
        assert!(!is_any_receive_only(&cfg_path));
        assert!(
            path_a.exists(),
            "Org A's deferred restored snapshot MUST automatically replay to disk when Org B clears the final marker"
        );
        let loaded_a = load_verified(&cfg_path, &cfg_a, &kp_a)
            .expect("replayed Org A cache must cryptographically verify");
        assert_eq!(loaded_a.last_authoritative_revision, 20);
        assert_eq!(loaded_a.peers.len(), 1);

        // Step 3: Org B's own restored snapshot persists normally as well.
        sink_b(NetmapSnapshot {
            self_ip: "100.64.0.11".into(),
            network: sample_net(21),
            peers: vec![sample_peer("100.64.0.51", "org-b-peer")],
            auth_revision: 21,
            authoritative: true,
            urgent_flush: true,
            learned_endpoints: BTreeMap::new(),
        });
        assert!(path_b.exists());
        assert_eq!(
            load_verified(&cfg_path, &cfg_b, &kp_b)
                .unwrap()
                .last_authoritative_revision,
            21
        );

        delete_cache(&cfg_path, &key_a);
        delete_cache(&cfg_path, &key_b);
    }
}
