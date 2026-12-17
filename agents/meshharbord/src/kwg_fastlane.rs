// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Linux Kernel WireGuard Fast-Lane (`mh-kwg0`) orchestrated via HarborFabric (`fabricd`).
//!
//! # Architecture & Safety Invariants
//! - **Zero Conflict With `meshharbor0`**: The existing userspace `boringtun` overlay
//!   (`meshharbor0`, `100.65.x.y`, `MTU 1280`, `SplitTun` TCP `:2222` & P2P `:41642`,
//!   Service VIPs `100.127.x.y`, `route_guard.rs`, DERP/TURN, Windows/macOS/WSL,
//!   unprivileged `siat63`) stays **100% untouched**.
//! - **Deterministic Non-Overlapping Fast-Lane Subnet (`100.126.<c>.<d>/32`)**:
//!   Each eligible Linux root node deterministically maps its primary overlay IPv4
//!   `100.<64..=125>.<c>.<d>` to `100.126.<c>.<d>/32` exclusively on `mh-kwg0`, with
//!   `fabricd`'s `rtnetlink` `install_routes = true` and `route_src = 100.126.<c>.<d>`.
//!   Because `100.126.0.0/16` never overlaps `100.65.0.0/16`, there is zero `SplitTun`
//!   conflict, zero `route_guard` conflict, zero `rp_filter=1` asymmetric drop, and
//!   zero `SO_MARK` / root requirement for `mh cp` CLI callers.
//! - **Dedicated Keypair (`0600`, root-owned, non-symlink, zeroized)**: Stored at
//!   `<data_dir>/kwg.key`, strictly separate from the `boringtun` identity key.
//! - **Carrier-Aware Peer Sync & Fail-Closed Pruning**: Respects `fabricd`'s Carrier
//!   FIB (`GET /v1/routing/table`) — preferring authorized direct neighbor IPs (including
//!   private CCN links), tunneling multi-hop carrier peers through `fabricd` UDP routes
//!   (`mh-kwg-bb-*` -> `127.0.0.1:<port>`), and immediately deleting forbidden, revoked,
//!   disconnected, or quota-exhausted peers.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(all(target_os = "linux", feature = "overlay-l3")),
    allow(dead_code, unused_imports)
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshharbor_remote_control::signaling::{
    KwgFastlaneAdvert, NetmapPeer, derive_kwg_ipv4, is_valid_kwg_ipv4, validate_kwg_advert,
};
use tokio::sync::{Notify, watch};
use tracing::{debug, info, warn};

use crate::vpn::fabric_client::{
    self, EligibleLink, FabricBusinessPolicy, FabricCarrierRoutingTable, FabricClientConfig,
    FabricClientError, FabricClientHandle, L4Protocol, LinkDirection, NetworkScope,
    RegisterRouteRequest, RouteDataplaneMode, RoutingEnforcementMode, RoutingMode, TrafficClass,
    UpsertWgInterfaceRequest, UpsertWgPeerRequest, WgInterfaceStatusResponse, WgPeerStatsView,
};

/// Default Linux kernel WireGuard fast-lane interface name (<= 15 ASCII bytes).
pub const DEFAULT_KWG_IFNAME: &str = "mh-kwg0";
/// Default UDP listen port for `mh-kwg0`.
pub const DEFAULT_KWG_PORT: u16 = 51822;
/// Default MTU for direct VPS peers over `mh-kwg0` (outer IPv4+UDP+WG = 60 B -> 1420 B,
/// safely below common 1460/1452/1440 cloud VPC & PPPoE PMTU limits).
pub const DEFAULT_KWG_MTU_DIRECT: u32 = 1360;
/// Clamped MTU when the host only uses multi-hop carrier backbone relay paths.
pub const DEFAULT_KWG_MTU_BACKBONE: u32 = 1360;
/// Maximum allowed operator MTU override via [`ENV_KWG_MTU`] (standard PMTU-1500 ceiling).
pub const MAX_KWG_MTU: u32 = 1420;
/// WireGuard persistent keepalive interval in seconds for fast-lane peers.
pub const KWG_KEEPALIVE_SECS: u16 = 25;
/// Maximum age (seconds) for a WireGuard handshake to be considered fresh.
pub const KWG_HANDSHAKE_FRESH_SECS: u64 = 180;
/// HarborFabric business identifier for the kernel WireGuard fast-lane controller.
pub const KWG_BUSINESS_ID: &str = "meshharbor-kwg";
/// Display name registered with `fabricd`.
pub const KWG_BUSINESS_DISPLAY_NAME: &str = "MeshHarbor Kernel WG Fast-Lane";
/// Managed `fabricd` UDP route prefix for multi-hop carrier backbone WG peers.
pub const KWG_BB_ROUTE_PREFIX: &str = "mh-kwg-bb-";

pub const ENV_KWG_DISABLED: &str = "MESHHARBORD_KWG_DISABLED";
pub const ENV_KWG_IFNAME: &str = "MESHHARBORD_KWG_IFNAME";
pub const ENV_KWG_PORT: &str = "MESHHARBORD_KWG_PORT";
pub const ENV_KWG_MTU: &str = "MESHHARBORD_KWG_MTU";

const RECONCILE_INTERVAL: Duration = Duration::from_secs(15);
const CONNECT_RETRY_BASE: Duration = Duration::from_secs(2);
const CONNECT_RETRY_MAX: Duration = Duration::from_secs(30);
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(6);
const SHUTDOWN_DELETE_TIMEOUT: Duration = Duration::from_secs(3);
const SHUTDOWN_CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

// ============================================================================
// Process-wide readiness, netmap inbox, and fast-path peer lookup state
// ============================================================================

#[derive(Debug, Clone)]
struct SyncedPeerEntry {
    peer_kwg_ip: Ipv4Addr,
    last_handshake_unix: Option<u64>,
    has_keepalive: bool,
}

#[derive(Debug, Default)]
struct ActiveFastlaneState {
    ready: bool,
    hard_stopped: bool,
    /// Primary org key (`cfg.org_runtime_key()`) that owns the active fast-lane table.
    primary_org_id: Option<String>,
    /// Live `fabricd`-managed Linux kernel WG interface name (e.g. `"mh-kwg0"`).
    ifname: Option<String>,
    local_kwg_ip: Option<Ipv4Addr>,
    /// Keyed by peer's canonical `meshharbor0` overlay IPv4 (`100.<64..=125>.<c>.<d>`).
    peers_by_overlay_ip: HashMap<Ipv4Addr, SyncedPeerEntry>,
}

#[derive(Debug, Clone, Default)]
struct NetmapSnapshotInput {
    generation: u64,
    primary_runtime_gen: u64,
    org_id: Option<String>,
    self_overlay_ip: Option<Ipv4Addr>,
    peers: Vec<NetmapPeer>,
}

static NEXT_PRIMARY_RUNTIME_GEN: AtomicU64 = AtomicU64::new(1);

/// RAII exit guard held by a spawned primary `OverlayRuntime` task so ANY exit
/// (normal return, TUN reader failure, cancellation, or panic) clears the
/// fast-lane snapshot unless a newer primary runtime generation has replaced it.
pub struct KwgPrimaryRuntimeGuard {
    org_id: String,
    runtime_gen: u64,
}

impl KwgPrimaryRuntimeGuard {
    pub fn runtime_gen(&self) -> u64 {
        self.runtime_gen
    }
}

impl Drop for KwgPrimaryRuntimeGuard {
    fn drop(&mut self) {
        clear_netmap_if_org_gen(&self.org_id, self.runtime_gen);
    }
}

/// Register a newly spawned primary `OverlayRuntime` generation for `org_id`,
/// immediately clearing any stale netmap & active fast-lane state from the
/// prior generation so the replacement never inherits stale peers before its
/// own first netmap arrives, and return its RAII exit guard.
pub fn register_primary_runtime(org_id: &str) -> KwgPrimaryRuntimeGuard {
    let runtime_gen = NEXT_PRIMARY_RUNTIME_GEN.fetch_add(1, AtomicOrdering::SeqCst);
    let trimmed = org_id.trim().to_owned();
    if !trimmed.is_empty() {
        let reg = global_registry();
        {
            let mut guard = reg.netmap.write().unwrap_or_else(|e| e.into_inner());
            guard.primary_runtime_gen = runtime_gen;
            guard.generation = guard.generation.saturating_add(1);
            guard.org_id = None;
            guard.self_overlay_ip = None;
            guard.peers.clear();
        }
        publish_inactive_state(false);
        reg.wake.notify_waiters();
    }
    KwgPrimaryRuntimeGuard {
        org_id: trimmed,
        runtime_gen,
    }
}

struct GlobalKwgRegistry {
    advert_tx: watch::Sender<Option<KwgFastlaneAdvert>>,
    active: RwLock<ActiveFastlaneState>,
    netmap: RwLock<NetmapSnapshotInput>,
    active_supervisor: RwLock<Option<Arc<KwgFastlaneSupervisor>>>,
    wake: Notify,
}

impl GlobalKwgRegistry {
    fn new() -> Self {
        let (advert_tx, _rx) = watch::channel(None);
        Self {
            advert_tx,
            active: RwLock::new(ActiveFastlaneState::default()),
            netmap: RwLock::new(NetmapSnapshotInput::default()),
            active_supervisor: RwLock::new(None),
            wake: Notify::new(),
        }
    }
}

fn global_registry() -> &'static GlobalKwgRegistry {
    static REGISTRY: OnceLock<GlobalKwgRegistry> = OnceLock::new();
    REGISTRY.get_or_init(GlobalKwgRegistry::new)
}

/// Subscribe to this daemon's live kernel WireGuard fast-lane advertisement.
///
/// Emits `Some(KwgFastlaneAdvert)` ONLY once `fabricd` reports `mh-kwg0`
/// `condition == "ready"` and `!hard_stopped`, and reverts to `None` immediately
/// on teardown, degradation, or quota circuit-break.
pub fn advert_readiness() -> watch::Receiver<Option<KwgFastlaneAdvert>> {
    global_registry().advert_tx.subscribe()
}

/// Deliver the primary org's latest authoritative netmap snapshot (`org_id`,
/// `self_ip`, and shaped `peers`) to the kernel WG fast-lane supervisor and wake
/// reconciliation.
pub fn update_netmap(org_id: &str, self_ip: &str, peers: &[NetmapPeer]) {
    let trimmed_org = org_id.trim();
    if trimmed_org.is_empty() {
        clear_netmap();
        return;
    }
    let parsed_self = self_ip.trim().parse::<Ipv4Addr>().ok();
    let reg = global_registry();
    {
        let mut guard = reg.netmap.write().unwrap_or_else(|e| e.into_inner());
        guard.generation = guard.generation.saturating_add(1);
        guard.org_id = Some(trimmed_org.to_owned());
        guard.self_overlay_ip = parsed_self;
        guard.peers = peers.to_vec();
    }
    reg.wake.notify_one();
}

/// Generation-guarded variant of [`update_netmap`] used by primary overlay
/// runtimes so an older exiting runtime cannot overwrite a newer replacement.
pub fn update_netmap_for_gen(org_id: &str, runtime_gen: u64, self_ip: &str, peers: &[NetmapPeer]) {
    let trimmed_org = org_id.trim();
    if trimmed_org.is_empty() {
        clear_netmap_if_org_gen(org_id, runtime_gen);
        return;
    }
    let parsed_self = self_ip.trim().parse::<Ipv4Addr>().ok();
    let reg = global_registry();
    {
        let mut guard = reg.netmap.write().unwrap_or_else(|e| e.into_inner());
        if runtime_gen < guard.primary_runtime_gen {
            return;
        }
        guard.primary_runtime_gen = runtime_gen;
        guard.generation = guard.generation.saturating_add(1);
        guard.org_id = Some(trimmed_org.to_owned());
        guard.self_overlay_ip = parsed_self;
        guard.peers = peers.to_vec();
    }
    reg.wake.notify_one();
}

/// Clear the primary org's netmap snapshot (e.g. when the primary org retires,
/// detaches permanently, or shuts down), immediately invalidate the active
/// lookup snapshot fail-closed, and wake reconciliation to prune all WG peers.
pub fn clear_netmap() {
    let reg = global_registry();
    {
        let mut guard = reg.netmap.write().unwrap_or_else(|e| e.into_inner());
        guard.generation = guard.generation.saturating_add(1);
        guard.org_id = None;
        guard.self_overlay_ip = None;
        guard.peers.clear();
    }
    publish_inactive_state(false);
    reg.wake.notify_waiters();
}

/// Clear the fast-lane netmap and invalidate the active lookup snapshot ONLY if
/// `org_id` matches the primary org currently owning the fast-lane state.
/// Secondary-org teardowns are safely ignored.
pub fn clear_netmap_if_org(org_id: &str) {
    let trimmed = org_id.trim();
    if trimmed.is_empty() {
        return;
    }
    let reg = global_registry();
    let mut should_clear = false;
    {
        let mut guard = reg.netmap.write().unwrap_or_else(|e| e.into_inner());
        if guard.org_id.as_deref() == Some(trimmed) {
            guard.generation = guard.generation.saturating_add(1);
            guard.org_id = None;
            guard.self_overlay_ip = None;
            guard.peers.clear();
            should_clear = true;
        }
    }
    if !should_clear {
        let active_matches = reg
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .primary_org_id
            .as_deref()
            == Some(trimmed);
        should_clear = active_matches;
    }
    if should_clear {
        publish_inactive_state(false);
        reg.wake.notify_waiters();
    }
}

/// Generation-guarded variant of [`clear_netmap_if_org`] invoked by
/// [`KwgPrimaryRuntimeGuard`] on runtime exit or lease expiry. Clears fast-lane
/// state ONLY if no newer primary runtime generation has replaced `runtime_gen`.
pub fn clear_netmap_if_org_gen(org_id: &str, runtime_gen: u64) {
    let trimmed = org_id.trim();
    if trimmed.is_empty() {
        return;
    }
    let reg = global_registry();
    let mut should_clear = false;
    {
        let mut guard = reg.netmap.write().unwrap_or_else(|e| e.into_inner());
        if guard.primary_runtime_gen != runtime_gen {
            return;
        }
        if guard.org_id.as_deref() == Some(trimmed) || guard.org_id.is_none() {
            guard.generation = guard.generation.saturating_add(1);
            guard.org_id = None;
            guard.self_overlay_ip = None;
            guard.peers.clear();
            should_clear = true;
        }
    }
    if !should_clear {
        let active_matches = reg
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .primary_org_id
            .as_deref()
            == Some(trimmed);
        should_clear = active_matches;
    }
    if should_clear {
        publish_inactive_state(false);
        reg.wake.notify_waiters();
    }
}

/// Fast in-memory lookup returning `(ifname, local_kwg_ip, peer_kwg_ip)` for an
/// authenticated peer whose regular overlay address is `peer_overlay_ip` in `org_id`.
///
/// Returns `Some` ONLY when:
/// - `mh-kwg0` is `ready` (`condition == "ready"`), `!hard_stopped`, and has
///   installed kernel `/32` routes (`routes_installed > 0`)
/// - `org_id` matches the primary org that owns `mh-kwg0`
/// - `peer_overlay_ip` maps to a live-confirmed synced fast-lane peer
/// - `last_handshake_unix` is fresh (within [`KWG_HANDSHAKE_FRESH_SECS`]) OR the
///   peer is actively upserted with keepalive so first connect works cleanly.
pub fn active_peer_endpoint(
    org_id: &str,
    peer_overlay_ip: IpAddr,
) -> Option<(String, IpAddr, IpAddr)> {
    let now_unix = now_unix_secs();
    let reg = global_registry();
    let guard = reg.active.read().unwrap_or_else(|e| e.into_inner());
    lookup_active_peer_endpoint(&guard, org_id, peer_overlay_ip, now_unix)
}

/// Fast in-memory lookup returning `(local_kwg_ip, peer_kwg_ip)` inside
/// `100.126.0.0/16` for an authenticated SSH peer whose regular overlay address
/// is `peer_overlay_ip` in `org_id`.
pub fn active_peer_pair(org_id: &str, peer_overlay_ip: IpAddr) -> Option<(IpAddr, IpAddr)> {
    active_peer_endpoint(org_id, peer_overlay_ip).map(|(_, local, peer)| (local, peer))
}

fn lookup_active_peer_endpoint(
    state: &ActiveFastlaneState,
    org_id: &str,
    peer_overlay_ip: IpAddr,
    now_unix: u64,
) -> Option<(String, IpAddr, IpAddr)> {
    if !state.ready || state.hard_stopped {
        return None;
    }
    let trimmed_org = org_id.trim();
    if trimmed_org.is_empty() || state.primary_org_id.as_deref() != Some(trimmed_org) {
        return None;
    }
    let ifname = state
        .ifname
        .as_deref()
        .filter(|n| is_valid_kwg_ifname(n))?
        .to_owned();
    let local_kwg = state.local_kwg_ip.filter(|ip| is_valid_kwg_ipv4(*ip))?;
    let peer_v4 = extract_overlay_v4(peer_overlay_ip)?;
    let entry = state.peers_by_overlay_ip.get(&peer_v4)?;
    if !is_valid_kwg_ipv4(entry.peer_kwg_ip) || entry.peer_kwg_ip == local_kwg {
        return None;
    }
    let handshake_usable = match entry.last_handshake_unix {
        Some(ts) if ts > 0 => now_unix.saturating_sub(ts) <= KWG_HANDSHAKE_FRESH_SECS,
        _ => entry.has_keepalive,
    };
    if !handshake_usable {
        return None;
    }
    Some((ifname, IpAddr::V4(local_kwg), IpAddr::V4(entry.peer_kwg_ip)))
}

#[cfg(test)]
fn lookup_active_peer_pair(
    state: &ActiveFastlaneState,
    org_id: &str,
    peer_overlay_ip: IpAddr,
    now_unix: u64,
) -> Option<(IpAddr, IpAddr)> {
    lookup_active_peer_endpoint(state, org_id, peer_overlay_ip, now_unix)
        .map(|(_, local, peer)| (local, peer))
}

fn extract_overlay_v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Some(v4);
            }
            // MeshHarbor's derived overlay ULA embeds the IPv4 in the bottom 32 bits:
            // `fd72:6f6f:6d6c::aabb:ccdd`.
            let seg = v6.segments();
            if seg[0] == 0xfd72
                && seg[1] == 0x6f6f
                && seg[2] == 0x6d6c
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let hi = seg[6].to_be_bytes();
                let lo = seg[7].to_be_bytes();
                let v4 = Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]);
                if derive_kwg_ipv4(v4).is_some() {
                    return Some(v4);
                }
            }
            None
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// Pure configuration, validation, and carrier-aware peer planning
// ============================================================================

/// Validates a Linux network interface name for `mh-kwg0` (<= 15 ASCII bytes,
/// safe resource ID characters, never colliding with `meshharbor0`).
pub fn is_valid_kwg_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.eq_ignore_ascii_case("meshharbor0")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
}

fn parse_env_truthy(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Detect constrained/router hosts where `mh-kwg0` must stay inert.
pub fn is_constrained_host() -> bool {
    for var in [
        "MESHHARBOR_CONSTRAINED",
        "MESHHARBORD_CONSTRAINED",
        "MESHHARBORD_CONSTRAINED_LOGS",
    ] {
        if std::env::var(var)
            .ok()
            .is_some_and(|v| parse_env_truthy(&v))
        {
            return true;
        }
    }
    if cfg!(feature = "router") || cfg!(all(target_os = "linux", target_env = "musl")) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo")
            && let Some(kb) = meminfo.lines().find_map(|line| {
                let rest = line.strip_prefix("MemTotal:")?;
                rest.split_whitespace().next()?.parse::<u64>().ok()
            })
            && kb <= 512 * 1024
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn current_euid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn current_euid() -> Option<u32> {
    None
}

/// Runtime configuration for the kernel WireGuard fast-lane supervisor.
#[derive(Debug, Clone)]
pub struct KwgSupervisorConfig {
    pub data_dir: PathBuf,
    pub ifname: String,
    pub listen_port: u16,
    pub mtu_override: Option<u32>,
    pub fabric_config: FabricClientConfig,
    pub reconcile_interval: Duration,
    /// When `true` (production), enforces `uid == 0` ownership on `<data_dir>/kwg.key`.
    pub require_root_owner: bool,
    /// When `true` (production), mirrors live readiness & peer state into the global registry.
    pub publish_global: bool,
}

impl KwgSupervisorConfig {
    pub fn from_env(data_dir: PathBuf) -> Option<Self> {
        if std::env::var(ENV_KWG_DISABLED)
            .ok()
            .is_some_and(|v| parse_env_truthy(&v))
        {
            return None;
        }
        let ifname = std::env::var(ENV_KWG_IFNAME)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| is_valid_kwg_ifname(s))
            .unwrap_or_else(|| DEFAULT_KWG_IFNAME.to_owned());
        let listen_port = std::env::var(ENV_KWG_PORT)
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_KWG_PORT);
        let mtu_override = std::env::var(ENV_KWG_MTU)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .map(|m| m.clamp(1280, MAX_KWG_MTU));

        let mut fabric_config = FabricClientConfig::from_env();
        if fabric_config.disabled {
            return None;
        }
        fabric_config.business_id = KWG_BUSINESS_ID.to_owned();
        fabric_config.display_name = KWG_BUSINESS_DISPLAY_NAME.to_owned();

        Some(Self {
            data_dir,
            ifname,
            listen_port,
            mtu_override,
            fabric_config,
            reconcile_interval: RECONCILE_INTERVAL,
            require_root_owner: true,
            publish_global: true,
        })
    }
}

/// Deterministic `fabricd` peer identifier for a `NetmapPeer`.
pub fn kwg_peer_id(node_id_hex: &str) -> String {
    let clean: String = node_id_hex
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(48)
        .collect();
    if clean.is_empty() {
        "peer-unknown".to_owned()
    } else {
        format!("peer-{clean}")
    }
}

/// Deterministic `fabricd` UDP backbone route identifier for a multi-hop peer.
pub fn kwg_backbone_route_id(peer_id: &str) -> String {
    fabric_client::deterministic_route_id("mh-kwg-bb", peer_id, "udp")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum CandidateOrigin {
    Lan,
    Srflx,
    Other,
}

/// Fail-closed cache for `fabricd`'s Carrier FIB (`GET /v1/routing/table`).
#[derive(Debug, Clone, Default)]
enum FibCacheState {
    /// No successful `GET /v1/routing/table` response has arrived on the current
    /// `fabricd` connection yet. Peer planning stays suppressed until one does.
    #[default]
    NeverFetched,
    /// Last successful response (`Some(table)` when carrier routing is configured,
    /// or `None` when `fabricd` explicitly returned `404` / no routing table).
    Fetched(Option<FabricCarrierRoutingTable>),
}

/// Resolve the carrier FIB table for this reconcile cycle without ever
/// downgrading a previously loaded carrier table to `None` on a transient fetch
/// error. Returns `None` (suppress peer planning) only when `fetch` failed and
/// no successful routing table response has ever been observed yet.
fn resolve_fib_for_reconcile<'a>(
    cache: &'a mut FibCacheState,
    fetch: Result<Option<FabricCarrierRoutingTable>, &str>,
) -> Option<Option<&'a FabricCarrierRoutingTable>> {
    match fetch {
        Ok(tbl) => {
            *cache = FibCacheState::Fetched(tbl);
            match cache {
                FibCacheState::Fetched(opt) => Some(opt.as_ref()),
                FibCacheState::NeverFetched => unreachable!(),
            }
        }
        Err(_) => match cache {
            FibCacheState::Fetched(opt) => Some(opt.as_ref()),
            FibCacheState::NeverFetched => None,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlannedPeerTransport {
    Direct {
        endpoint: SocketAddr,
        target_node_id: Option<String>,
        operator_override: bool,
    },
    MultihopBackbone {
        route_id: String,
        target_node_id: String,
        target_addr: String,
        egress_if: Option<String>,
        scope: NetworkScope,
        direction: LinkDirection,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedKwgPeer {
    pub peer_id: String,
    pub overlay_ip: Ipv4Addr,
    pub kwg_ip: Ipv4Addr,
    pub public_key: String,
    pub transport: PlannedPeerTransport,
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_disallowed_endpoint_ip(ip: IpAddr) -> bool {
    let ip = canonical_ip(ip);
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Reject link-local (169.254.0.0/16) and CGNAT overlay space (100.64.0.0/10).
            (o[0] == 169 && o[1] == 254) || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // Reject link-local fe80::/10 and MeshHarbor overlay ULA fd72:6f6f:6d6c::/48.
            (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] == 0xfd72 && seg[1] == 0x6f6f && seg[2] == 0x6d6c)
        }
    }
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn parse_endpoint_host_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(canonical_ip(sa.ip()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    None
}

fn parse_ip_net(raw: &str) -> Option<ipnet::IpNet> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(net) = trimmed.parse::<ipnet::IpNet>() {
        return Some(net.trunc());
    }
    trimmed
        .parse::<IpAddr>()
        .ok()
        .map(canonical_ip)
        .map(ipnet::IpNet::from)
}

fn collect_peer_candidate_ips(peer: &NetmapPeer) -> Vec<(IpAddr, CandidateOrigin)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    // Deliberately exclude `peer.endpoints` (`CandidateOrigin::Other`), which
    // contains TURN relay allocations that must NEVER be matched against
    // authorized carrier neighbors or Carrier FIB rules as WG peer endpoints.
    for (list, origin) in [
        (&peer.lan_endpoints, CandidateOrigin::Lan),
        (&peer.srflx_endpoints, CandidateOrigin::Srflx),
    ] {
        for raw in list {
            let Some(ip) = parse_endpoint_host_ip(raw) else {
                continue;
            };
            if is_disallowed_endpoint_ip(ip) || !seen.insert(ip) {
                continue;
            }
            out.push((ip, origin));
        }
    }
    out
}

/// Returns `true` if any peer in the netmap already owns `local_kwg_ip` as its
/// legacy regular overlay IP (e.g. a pre-existing v7.5.0 node inside `100.126.0.0/16`).
/// Installing `local_kwg_ip/32` on `mh-kwg0` would add it to Linux's `local`
/// route table and blackhole traffic to that legacy peer, so KWG must be disabled.
pub(crate) fn local_kwg_ip_collides_with_peer(
    local_kwg_ip: Ipv4Addr,
    peers: &[NetmapPeer],
) -> bool {
    peers.iter().any(|peer| {
        peer.overlay_ip
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
            == Some(local_kwg_ip)
    })
}

/// Plan the carrier-aware kernel WireGuard peer set from the active netmap and
/// optional `fabricd` Carrier FIB routing table.
///
/// Pure function so every carrier authorization, private-CCN preference,
/// multi-hop UDP backbone tunnel, forbidden-IP pruning, and collision guard
/// invariant is exhaustively unit-testable.
pub(crate) fn plan_kwg_peers(
    local_overlay_ip: Ipv4Addr,
    peers: &[NetmapPeer],
    carrier_table: Option<&FabricCarrierRoutingTable>,
    business_id: &str,
) -> (Vec<PlannedKwgPeer>, u32) {
    let Some(local_kwg_ip) = derive_kwg_ipv4(local_overlay_ip) else {
        return (Vec::new(), DEFAULT_KWG_MTU_DIRECT);
    };
    if local_kwg_ip_collides_with_peer(local_kwg_ip, peers) {
        warn!(
            local_kwg_ip = %local_kwg_ip,
            "kwg_fastlane: disabling local fast-lane because a legacy peer already owns this 100.126.x.y overlay IP"
        );
        return (Vec::new(), DEFAULT_KWG_MTU_DIRECT);
    }

    let active_table = carrier_table.filter(|t| {
        t.enforcement_mode != RoutingEnforcementMode::Disabled
            && !t.exempt_businesses.iter().any(|b| b.trim() == business_id)
    });

    let mut forbidden_nets: Vec<ipnet::IpNet> = Vec::new();
    let mut authorized_rules: Vec<(
        ipnet::IpNet,
        bool,
        u32,
        bool,
        String,
        Option<NetworkScope>,
        Option<LinkDirection>,
    )> = Vec::new();
    let mut known_carrier_nets: Vec<ipnet::IpNet> = Vec::new();

    if let Some(table) = active_table {
        for n in &table.authorized_neighbors {
            for raw in &n.forbidden_ips {
                if let Some(net) = parse_ip_net(raw)
                    && !forbidden_nets.contains(&net)
                {
                    forbidden_nets.push(net);
                }
            }
            for raw in &n.allowed_ips {
                if let Some(net) = parse_ip_net(raw) {
                    let is_public = !is_private_lan_ip(net.addr());
                    authorized_rules.push((
                        net,
                        n.backup_only,
                        n.priority,
                        is_public,
                        n.peer_node_id.trim().to_owned(),
                        n.scope,
                        n.direction,
                    ));
                }
            }
        }
        // Prefer: non-backup -> private intranet/CCN IP -> lower priority -> deterministic node_id
        authorized_rules.sort_by(|a, b| {
            (a.1, a.3, a.2, a.4.as_str()).cmp(&(b.1, b.3, b.2, b.4.as_str()))
        });
        for raw in table
            .fib
            .values()
            .chain(table.default_route.iter())
            .flat_map(|e| e.dst_ips.iter())
            .chain(table.known_backbone_ips.iter())
        {
            if let Some(net) = parse_ip_net(raw)
                && !known_carrier_nets.contains(&net)
            {
                known_carrier_nets.push(net);
            }
        }
    }

    let mut planned_with_rewrite: Vec<(PlannedKwgPeer, bool)> = Vec::new();
    let mut used_kwg_ips: HashSet<Ipv4Addr> = HashSet::new();
    used_kwg_ips.insert(local_kwg_ip);
    // Reserve any pre-existing v7.5.0 peer whose regular overlay IP already sits
    // inside `100.126.0.0/16` so no fast-lane peer route can ever overlap it.
    for peer in peers {
        if let Ok(ov) = peer.overlay_ip.trim().parse::<Ipv4Addr>()
            && is_valid_kwg_ipv4(ov)
        {
            used_kwg_ips.insert(ov);
        }
    }

    let mut sorted_peers: Vec<&NetmapPeer> = peers.iter().collect();
    sorted_peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));

    for peer in sorted_peers {
        if !peer.reachable || peer.backbone_only {
            continue;
        }
        let Ok(peer_overlay_ip) = peer.overlay_ip.trim().parse::<Ipv4Addr>() else {
            continue;
        };
        if peer_overlay_ip == local_overlay_ip {
            continue;
        }
        let Some(adv) = validate_kwg_advert(
            &peer.overlay_ip,
            peer.kwg_pubkey.as_deref(),
            peer.kwg_port,
            peer.kwg_ip.as_deref(),
        ) else {
            continue;
        };
        let Ok(peer_kwg_ip) = adv.ip.parse::<Ipv4Addr>() else {
            continue;
        };
        if !used_kwg_ips.insert(peer_kwg_ip) {
            warn!(
                peer = %peer.name,
                kwg_ip = %peer_kwg_ip,
                "kwg_fastlane: skipping peer with colliding 100.126.x.y fast-lane IP"
            );
            continue;
        }

        let candidates = collect_peer_candidate_ips(peer);
        if candidates.is_empty() {
            continue;
        }
        let peer_id = kwg_peer_id(&peer.node_id.to_hex());

        let transport_res = if let Some(table) = active_table {
            select_carrier_aware_transport_inner(
                &peer_id,
                &peer.name,
                adv.port,
                &candidates,
                table,
                &forbidden_nets,
                &authorized_rules,
                &known_carrier_nets,
            )
        } else {
            select_direct_transport(adv.port, &candidates).map(|t| (t, false))
        };

        let Some((transport, rewritten_from_forbidden)) = transport_res else {
            continue;
        };

        planned_with_rewrite.push((
            PlannedKwgPeer {
                peer_id,
                overlay_ip: peer_overlay_ip,
                kwg_ip: peer_kwg_ip,
                public_key: adv.pubkey,
                transport,
            },
            rewritten_from_forbidden,
        ));
    }

    // Fail closed if a private-CCN `forbidden_ips` rewrite targets a private
    // endpoint already claimed by another direct or rewritten peer in the same
    // netmap, so an unrelated peer can never steal a CCN neighbor's endpoint.
    let mut direct_endpoint_counts: HashMap<IpAddr, usize> = HashMap::new();
    for (p, _) in &planned_with_rewrite {
        if let PlannedPeerTransport::Direct { endpoint, .. } = p.transport {
            *direct_endpoint_counts.entry(canonical_ip(endpoint.ip())).or_insert(0) += 1;
        }
    }
    let planned: Vec<PlannedKwgPeer> = planned_with_rewrite
        .into_iter()
        .filter(|(p, rewritten)| {
            if !*rewritten {
                return true;
            }
            match p.transport {
                PlannedPeerTransport::Direct { endpoint, .. } => {
                    direct_endpoint_counts
                        .get(&canonical_ip(endpoint.ip()))
                        .copied()
                        .unwrap_or(0)
                        == 1
                }
                _ => true,
            }
        })
        .map(|(p, _)| p)
        .collect();

    let any_direct = planned
        .iter()
        .any(|p| matches!(p.transport, PlannedPeerTransport::Direct { .. }));
    let any_multihop = planned
        .iter()
        .any(|p| matches!(p.transport, PlannedPeerTransport::MultihopBackbone { .. }));
    let recommended_mtu = if any_multihop && !any_direct {
        DEFAULT_KWG_MTU_BACKBONE
    } else {
        DEFAULT_KWG_MTU_DIRECT
    };

    (planned, recommended_mtu)
}

fn is_host_ip_net(net: ipnet::IpNet) -> bool {
    match net {
        ipnet::IpNet::V4(v4) => v4.prefix_len() == 32,
        ipnet::IpNet::V6(v6) => v6.prefix_len() == 128,
    }
}

/// If `neighbor` is a `PrivateIntranet` (CCN) neighbor whose `allowed_ips`
/// resolves to a single concrete private host IP (not disallowed and not
/// forbidden), return that host IP.
fn single_private_ccn_host_ip(
    neighbor: &fabric_client::AuthorizedNeighbor,
    forbidden_nets: &[ipnet::IpNet],
) -> Option<IpAddr> {
    if neighbor.scope != Some(NetworkScope::PrivateIntranet) {
        return None;
    }
    let mut host_ip: Option<IpAddr> = None;
    for raw in &neighbor.allowed_ips {
        let net = parse_ip_net(raw)?;
        if !is_host_ip_net(net) {
            return None;
        }
        let ip = canonical_ip(net.addr());
        if !is_private_lan_ip(ip)
            || is_disallowed_endpoint_ip(ip)
            || forbidden_nets.iter().any(|f| f.contains(&ip))
        {
            return None;
        }
        match host_ip {
            None => host_ip = Some(ip),
            Some(prev) if prev == ip => {}
            Some(_) => return None,
        }
    }
    host_ip
}

/// Recover private CCN pairing when the netmap stripped RFC1918 LAN endpoints
/// across different public IPs (e.g., `po0-hk <-> po0-gz` where `po0-hk` only
/// observes `po0-gz`'s public `srflx` IP `81.71.126.162`, which appears in
/// `po0-gz`'s `forbidden_ips` alongside `allowed_ips: ["172.31.8.41"]` and
/// `scope: PrivateIntranet`).
///
/// Rewrites ONLY when:
/// 1. The peer's server-authenticated MeshHarbor name matches the neighbor's
///    `peer_node_id` (case-insensitive exact match) — preventing an unrelated
///    peer sharing the local host's public NAT IP from ever being misidentified
///    as the CCN neighbor or having its valid LAN route clobbered.
/// 2. A public `Lan`/`Srflx` candidate uniquely identifies that single
///    `authorized_neighbor` via a concrete host entry (`/32` or `/128`) in its
///    `forbidden_ips`.
/// 3. That neighbor exposes a single concrete private host IP in `allowed_ips`
///    with `scope == Some(NetworkScope::PrivateIntranet)`.
fn rewrite_private_ccn_from_forbidden_ip(
    peer_name: &str,
    kwg_port: u16,
    candidates: &[(IpAddr, CandidateOrigin)],
    table: &FabricCarrierRoutingTable,
    forbidden_nets: &[ipnet::IpNet],
) -> Option<PlannedPeerTransport> {
    let trimmed_peer_name = peer_name.trim();
    if trimmed_peer_name.is_empty() {
        return None;
    }
    let mut matched: Option<(IpAddr, String)> = None;
    for &(ip, origin) in candidates {
        if origin == CandidateOrigin::Other || is_private_lan_ip(ip) {
            continue;
        }
        let mut matching_neighbors = table.authorized_neighbors.iter().filter(|n| {
            n.forbidden_ips
                .iter()
                .filter_map(|raw| parse_ip_net(raw))
                .any(|net| net.contains(&ip))
        });
        let Some(neighbor) = matching_neighbors.next() else {
            continue;
        };
        if matching_neighbors.next().is_some() {
            continue;
        }
        let node_id = neighbor.peer_node_id.trim();
        if node_id.is_empty() || !trimmed_peer_name.eq_ignore_ascii_case(node_id) {
            continue;
        }
        let exact_host_forbidden = neighbor.forbidden_ips.iter().any(|raw| {
            parse_ip_net(raw).is_some_and(|net| is_host_ip_net(net) && net.contains(&ip))
        });
        if !exact_host_forbidden {
            continue;
        }
        let Some(private_ip) = single_private_ccn_host_ip(neighbor, forbidden_nets) else {
            continue;
        };
        let node_id = node_id.to_owned();
        match &matched {
            None => matched = Some((private_ip, node_id)),
            Some((prev_ip, prev_id)) if *prev_ip == private_ip && *prev_id == node_id => {}
            Some(_) => return None,
        }
    }
    matched.map(|(private_ip, node_id)| PlannedPeerTransport::Direct {
        endpoint: SocketAddr::new(private_ip, kwg_port),
        target_node_id: (!node_id.is_empty()).then_some(node_id),
        operator_override: false,
    })
}

#[allow(clippy::type_complexity, dead_code)]
fn select_carrier_aware_transport(
    peer_id: &str,
    kwg_port: u16,
    candidates: &[(IpAddr, CandidateOrigin)],
    table: &FabricCarrierRoutingTable,
    forbidden_nets: &[ipnet::IpNet],
    authorized_rules: &[(
        ipnet::IpNet,
        bool,
        u32,
        bool,
        String,
        Option<NetworkScope>,
        Option<LinkDirection>,
    )],
    known_carrier_nets: &[ipnet::IpNet],
) -> Option<PlannedPeerTransport> {
    select_carrier_aware_transport_inner(
        peer_id,
        "",
        kwg_port,
        candidates,
        table,
        forbidden_nets,
        authorized_rules,
        known_carrier_nets,
    )
    .map(|(transport, _)| transport)
}

#[allow(clippy::type_complexity)]
fn select_carrier_aware_transport_inner(
    peer_id: &str,
    peer_name: &str,
    kwg_port: u16,
    candidates: &[(IpAddr, CandidateOrigin)],
    table: &FabricCarrierRoutingTable,
    forbidden_nets: &[ipnet::IpNet],
    authorized_rules: &[(
        ipnet::IpNet,
        bool,
        u32,
        bool,
        String,
        Option<NetworkScope>,
        Option<LinkDirection>,
    )],
    known_carrier_nets: &[ipnet::IpNet],
) -> Option<(PlannedPeerTransport, bool)> {
    // Defense-in-depth: exclude `CandidateOrigin::Other` (TURN relays) BEFORE
    // both authorized neighbor matching and Carrier FIB lookup so a TURN relay
    // IP can never be mistaken for a peer WG endpoint.
    let non_forbidden: Vec<(IpAddr, CandidateOrigin)> = candidates
        .iter()
        .copied()
        .filter(|(ip, origin)| {
            *origin != CandidateOrigin::Other && !forbidden_nets.iter().any(|n| n.contains(ip))
        })
        .collect();

    // 1a. Authorized direct neighbor (private CCN IP prioritized ahead of public IP by sort order).
    for (net, _, _, _, node_id, _, _) in authorized_rules {
        if let Some((ip, _)) = non_forbidden.iter().find(|(ip, _)| net.contains(ip)) {
            return Some((
                PlannedPeerTransport::Direct {
                    endpoint: SocketAddr::new(*ip, kwg_port),
                    target_node_id: (!node_id.is_empty()).then(|| node_id.clone()),
                    operator_override: false,
                },
                false,
            ));
        }
    }

    // 1b. Private CCN fallback rewrite: if the peer's private LAN IP was stripped by
    //     the netmap across different public IPs, its public `Lan`/`Srflx` IP may appear
    //     uniquely in a `PrivateIntranet` neighbor's `forbidden_ips`. Require the peer's
    //     authenticated MeshHarbor name to match `neighbor.peer_node_id` so an unrelated
    //     peer sharing the local host's NAT IP can never be rewritten or clobbered.
    if let Some(rewritten) = rewrite_private_ccn_from_forbidden_ip(
        peer_name,
        kwg_port,
        candidates,
        table,
        forbidden_nets,
    ) {
        return Some((rewritten, true));
    }

    if non_forbidden.is_empty() {
        return None;
    }

    // 2. Carrier FIB lookup:
    //    - Prefer any 1-hop direct FIB match (`full_chain.len() <= 2 && next_hop_ip == ip`).
    //    - For multi-hop non-neighbor FIB destinations under `RoutingEnforcementMode::Enforce`,
    //      local `fabricd` rejects direct 1-hop L4 routes (`mh-kwg-bb-*`) with HTTP 403
    //      `carrier_policy_rejected`, so return `None` cleanly (leaving the peer on
    //      `meshharbor0` without 5 s retry spam).
    //    - Under `RoutingEnforcementMode::Advisory`, register `mh-kwg-bb-<peer>` through
    //      `fabricd` and point WG at `127.0.0.1:<local_port>`.
    let mut multihop_candidate: Option<PlannedPeerTransport> = None;
    for (ip, _) in &non_forbidden {
        if let Some((dst_node_id, path)) = lookup_healthy_fib_path(table, *ip) {
            let next_hop_matches_ip = path
                .next_hop_ip
                .trim()
                .parse::<IpAddr>()
                .ok()
                .map(canonical_ip)
                == Some(*ip);
            if path.full_chain.len() <= 2 && next_hop_matches_ip {
                return Some((
                    PlannedPeerTransport::Direct {
                        endpoint: SocketAddr::new(*ip, kwg_port),
                        target_node_id: Some(dst_node_id),
                        operator_override: false,
                    },
                    false,
                ));
            }
            if multihop_candidate.is_none() {
                let route_id = kwg_backbone_route_id(peer_id);
                multihop_candidate = Some(PlannedPeerTransport::MultihopBackbone {
                    route_id,
                    target_node_id: dst_node_id,
                    target_addr: SocketAddr::new(*ip, kwg_port).to_string(),
                    egress_if: path
                        .egress_if
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    scope: path.scope,
                    direction: LinkDirection::Bidirectional,
                });
            }
        }
    }
    if let Some(multihop) = multihop_candidate {
        if table.enforcement_mode == RoutingEnforcementMode::Enforce {
            return None;
        }
        return Some((multihop, false));
    }

    // 3. Reject non-neighbor carrier backbone IPs that have no authorized direct or FIB path.
    let external_candidates: Vec<(IpAddr, CandidateOrigin)> = non_forbidden
        .into_iter()
        .filter(|(ip, origin)| {
            *origin != CandidateOrigin::Other
                && !known_carrier_nets.iter().any(|net| net.contains(ip))
        })
        .collect();
    if external_candidates.is_empty() {
        return None;
    }

    // 4. Non-carrier external peer (outside carrier backbone graph): direct endpoint.
    let direct = select_direct_transport(kwg_port, &external_candidates)?;
    let resolved = match direct {
        PlannedPeerTransport::Direct { endpoint, .. } => PlannedPeerTransport::Direct {
            endpoint,
            target_node_id: None,
            operator_override: table.enforcement_mode == RoutingEnforcementMode::Enforce,
        },
        other => other,
    };
    Some((resolved, false))
}

fn lookup_healthy_fib_path(
    table: &FabricCarrierRoutingTable,
    target_ip: IpAddr,
) -> Option<(String, fabric_client::FibPath)> {
    for (dst_key, entry) in &table.fib {
        let matches_dst = entry
            .dst_ips
            .iter()
            .filter_map(|raw| parse_ip_net(raw))
            .any(|net| net.contains(&target_ip));
        if !matches_dst {
            continue;
        }
        let dst_node_id = if entry.dst_node_id.trim().is_empty() {
            dst_key.clone()
        } else {
            entry.dst_node_id.trim().to_owned()
        };
        if let Some(ref primary) = entry.primary
            && primary.healthy
            && !primary.next_hop_ip.trim().is_empty()
        {
            return Some((dst_node_id, primary.clone()));
        }
        if let Some(backup) = entry
            .backups
            .iter()
            .find(|p| p.healthy && !p.next_hop_ip.trim().is_empty())
        {
            return Some((dst_node_id, backup.clone()));
        }
    }
    None
}

fn select_direct_transport(
    kwg_port: u16,
    candidates: &[(IpAddr, CandidateOrigin)],
) -> Option<PlannedPeerTransport> {
    // Prefer globally routable direct NIC IPs (`lan_endpoints`), then STUN `srflx_endpoints`,
    // then private LAN NIC IPs (never blindly dialing coturn relay IPs in `endpoints`).
    if let Some((ip, _)) = candidates
        .iter()
        .find(|(ip, origin)| *origin == CandidateOrigin::Lan && !is_private_lan_ip(*ip))
    {
        return Some(PlannedPeerTransport::Direct {
            endpoint: SocketAddr::new(*ip, kwg_port),
            target_node_id: None,
            operator_override: false,
        });
    }
    if let Some((ip, _)) = candidates
        .iter()
        .find(|(ip, origin)| *origin == CandidateOrigin::Srflx && !is_private_lan_ip(*ip))
    {
        return Some(PlannedPeerTransport::Direct {
            endpoint: SocketAddr::new(*ip, kwg_port),
            target_node_id: None,
            operator_override: false,
        });
    }
    if let Some((ip, _)) = candidates
        .iter()
        .find(|(_, origin)| *origin == CandidateOrigin::Lan)
    {
        return Some(PlannedPeerTransport::Direct {
            endpoint: SocketAddr::new(*ip, kwg_port),
            target_node_id: None,
            operator_override: false,
        });
    }
    None
}

// ============================================================================
// Secure `0600` non-symlink keypair persistence (`<data_dir>/kwg.key`)
// ============================================================================

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
pub(crate) fn load_or_create_kwg_keypair(
    data_dir: &Path,
    require_root_owner: bool,
) -> std::io::Result<(PathBuf, String)> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    use zeroize::Zeroizing;

    if !data_dir.exists() {
        let mut db = std::fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(data_dir)?;
    }
    let key_path = data_dir.join("kwg.key");
    let expected_uid = if require_root_owner {
        0u32
    } else {
        #[cfg(target_os = "linux")]
        {
            current_euid().unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::fs::metadata(data_dir).map(|m| m.uid()).unwrap_or(0)
        }
    };

    if let Ok(lmeta) = std::fs::symlink_metadata(&key_path) {
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "kwg.key must be a regular non-symlink file",
            ));
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&key_path)?;
        let fmeta = file.metadata()?;
        if !fmeta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "kwg.key is not a regular file",
            ));
        }
        if fmeta.uid() != expected_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "kwg.key owned by uid {} (expected {})",
                    fmeta.uid(),
                    expected_uid
                ),
            ));
        }
        if (fmeta.mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("kwg.key permissions {:o} are too broad (must be 0600)", fmeta.mode() & 0o777),
            ));
        }
        let mut raw = Zeroizing::new(String::new());
        file.read_to_string(&mut raw)?;
        let kp = tunnel_core::overlay::WgKeypair::from_secret_base64(&raw).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "kwg.key does not contain a valid base64 Curve25519 private key",
            )
        })?;
        return Ok((key_path, kp.public_base64()));
    }

    let kp = tunnel_core::overlay::WgKeypair::generate();
    let pubkey_b64 = kp.public_base64();
    let mut secret_line = Zeroizing::new(kp.secret_base64());
    secret_line.push('\n');

    let tmp_path = data_dir.join(format!(
        ".kwg.key.tmp.{}.{}",
        std::process::id(),
        now_unix_secs()
    ));
    let _ = std::fs::remove_file(&tmp_path);
    let mut tmp_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)?;
    tmp_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    tmp_file.write_all(secret_line.as_bytes())?;
    tmp_file.sync_all()?;
    drop(tmp_file);
    std::fs::rename(&tmp_path, &key_path)?;

    let post_meta = std::fs::symlink_metadata(&key_path)?;
    if post_meta.file_type().is_symlink() || (post_meta.mode() & 0o077) != 0 {
        let _ = std::fs::remove_file(&key_path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "kwg.key failed post-create 0600 verification",
        ));
    }

    Ok((key_path, pubkey_b64))
}

// ============================================================================
// Supervisor lifecycle (Linux + overlay features)
// ============================================================================

/// Handle to the running kernel WireGuard fast-lane supervisor.
pub struct KwgFastlaneSupervisor {
    stop_tx: watch::Sender<bool>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<bool>>>,
    clean_teardown: AtomicBool,
}

impl KwgFastlaneSupervisor {
    /// Cleanly stop the supervisor, withdraw fast-lane advertisement, delete
    /// `mh-kwg0` from `fabricd`, and unregister any `mh-kwg-bb-*` UDP routes.
    ///
    /// Returns `true` when teardown confirmed `mh-kwg0` deletion (or no interface
    /// was active), or `false` if deletion failed or timed out.
    pub async fn shutdown(&self) -> bool {
        let _ = self.stop_tx.send(true);
        global_registry().wake.notify_waiters();
        let handle = self.task.lock().await.take();
        if let Some(mut h) = handle {
            let ok = match tokio::time::timeout(SHUTDOWN_WAIT_TIMEOUT, &mut h).await {
                Ok(Ok(clean)) => clean,
                Ok(Err(e)) => {
                    warn!(error = %e, "kwg_fastlane: supervisor task panicked during shutdown");
                    false
                }
                Err(_) => {
                    warn!(
                        timeout_ms = SHUTDOWN_WAIT_TIMEOUT.as_millis() as u64,
                        "kwg_fastlane: supervisor did not exit within shutdown deadline; aborting"
                    );
                    h.abort();
                    let _ = h.await;
                    false
                }
            };
            self.clean_teardown.store(ok, AtomicOrdering::SeqCst);
            ok
        } else {
            self.clean_teardown.load(AtomicOrdering::SeqCst)
        }
    }
}

/// Start the kernel WireGuard fast-lane supervisor when eligible on this host:
/// Linux + root (`euid == 0`) + `!is_constrained_host()` + not disabled.
///
/// Returns `None` cleanly on Windows, macOS, unprivileged Linux (e.g. `siat63`),
/// constrained/router hosts, or builds without overlay features.
pub async fn start(
    data_dir: PathBuf,
    daemon_shutdown: watch::Receiver<bool>,
) -> Option<Arc<KwgFastlaneSupervisor>> {
    #[cfg(all(
        target_os = "linux",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    {
        if is_constrained_host() {
            debug!("kwg_fastlane: constrained/router host; keeping mh-kwg0 inert");
            return None;
        }
        if current_euid() != Some(0) {
            debug!("kwg_fastlane: non-root process; keeping mh-kwg0 inert");
            return None;
        }
        let cfg = KwgSupervisorConfig::from_env(data_dir)?;
        let sup = Arc::new(start_with_config(cfg, daemon_shutdown));
        *global_registry()
            .active_supervisor
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(sup.clone());
        Some(sup)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    )))]
    {
        let _ = (data_dir, daemon_shutdown);
        None
    }
}

/// Immediately clear the primary fast-lane snapshot and cleanly shut down the
/// active production KWG supervisor (`DELETE /v1/wg/interfaces/mh-kwg0`), if any.
/// Used on permanent primary signaling exit paths (`AgentDeleted` / `PolicyRejected`)
/// before `std::process::exit`.
pub async fn shutdown_active_supervisor() -> bool {
    clear_netmap();
    let sup = global_registry()
        .active_supervisor
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(sup) = sup {
        sup.shutdown().await
    } else {
        true
    }
}

/// Start a supervisor with explicit [`KwgSupervisorConfig`] (used in production
/// and in real-UDS mock-`fabricd` integration tests).
#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
pub fn start_with_config(
    cfg: KwgSupervisorConfig,
    mut daemon_shutdown: watch::Receiver<bool>,
) -> KwgFastlaneSupervisor {
    let (stop_tx, stop_rx) = watch::channel(false);
    let stop_tx_bridge = stop_tx.clone();
    tokio::spawn(async move {
        if *daemon_shutdown.borrow() || daemon_shutdown.changed().await.is_ok() {
            if *daemon_shutdown.borrow() {
                let _ = stop_tx_bridge.send(true);
                global_registry().wake.notify_waiters();
            }
        }
    });
    let handle = tokio::spawn(run_kwg_supervisor(cfg, stop_rx));
    KwgFastlaneSupervisor {
        stop_tx,
        task: tokio::sync::Mutex::new(Some(handle)),
        clean_teardown: AtomicBool::new(true),
    }
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SyncedPeerSpec {
    public_key: String,
    endpoint: String,
    allowed_ip: String,
    target_node_id: Option<String>,
    operator_override: bool,
    overlay_ip: Ipv4Addr,
    kwg_ip: Ipv4Addr,
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn live_peer_matches_spec(live: &WgPeerStatsView, spec: &SyncedPeerSpec) -> bool {
    live.public_key == spec.public_key
        && live.endpoint.as_deref() == Some(spec.endpoint.as_str())
        && live.allowed_ips.len() == 1
        && live.allowed_ips[0] == spec.allowed_ip
        && live.keepalive_secs == Some(KWG_KEEPALIVE_SECS)
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
async fn wait_for_stop(stop_rx: &mut watch::Receiver<bool>) {
    loop {
        if *stop_rx.borrow() {
            return;
        }
        if stop_rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
async fn cancellable<F, T>(stop_rx: &mut watch::Receiver<bool>, fut: F) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    if *stop_rx.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        _ = wait_for_stop(stop_rx) => None,
        res = fut => Some(res),
    }
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
async fn run_kwg_supervisor(cfg: KwgSupervisorConfig, mut stop_rx: watch::Receiver<bool>) -> bool {
    let (key_path, local_pubkey) =
        match load_or_create_kwg_keypair(&cfg.data_dir, cfg.require_root_owner) {
            Ok(pair) => pair,
            Err(e) => {
                warn!(
                    dir = %cfg.data_dir.display(),
                    error = %e,
                    "kwg_fastlane: failed to load/create 0600 kwg.key; fast-lane disabled"
                );
                return true;
            }
        };
    let key_path_str = key_path.to_string_lossy().into_owned();

    let mut active_client: Option<FabricClientHandle> = None;
    let mut backoff = CONNECT_RETRY_BASE;
    let mut iface_generation: u64 = 0;
    let mut installed_iface_signature: Option<(Ipv4Addr, u32)> = None;
    let mut interface_possibly_installed = false;
    let mut synced_peers: BTreeMap<String, SyncedPeerSpec> = BTreeMap::new();
    let mut pending_peer_deletes: BTreeSet<String> = BTreeSet::new();
    let mut fib_cache = FibCacheState::NeverFetched;
    let mut last_fib_gen: Option<u64> = None;

    loop {
        if *stop_rx.borrow() {
            break;
        }
        let mut force_rapid_reconcile = false;

        // 1. Connect to local `fabricd` and verify `kernel_wireguard == true`.
        if active_client.is_none() {
            let Some(connect_res) = cancellable(
                &mut stop_rx,
                FabricClientHandle::detect_and_connect_with_config(cfg.fabric_config.clone()),
            )
            .await
            else {
                break;
            };
            match connect_res {
                Some(client) if client.health().capabilities.kernel_wireguard => {
                    client.spawn_heartbeat_loop();
                    info!(
                        ifname = %cfg.ifname,
                        listen_port = cfg.listen_port,
                        node_id = %client.health().node_id,
                        "kwg_fastlane: connected to fabricd with kernel_wireguard=true"
                    );
                    active_client = Some(client);
                    installed_iface_signature = None;
                    synced_peers.clear();
                    pending_peer_deletes.clear();
                    fib_cache = FibCacheState::NeverFetched;
                    last_fib_gen = None;
                    backoff = CONNECT_RETRY_BASE;
                }
                Some(client) => {
                    debug!(
                        detail = ?client.health().capabilities.kernel_wireguard_detail,
                        "kwg_fastlane: fabricd reports kernel_wireguard=false; waiting before re-probe"
                    );
                    let _ = tokio::time::timeout(SHUTDOWN_CLIENT_TIMEOUT, client.shutdown()).await;
                    if cancellable(&mut stop_rx, tokio::time::sleep(CONNECT_RETRY_MAX))
                        .await
                        .is_none()
                    {
                        break;
                    }
                    continue;
                }
                None => {
                    if cancellable(&mut stop_rx, tokio::time::sleep(backoff))
                        .await
                        .is_none()
                    {
                        break;
                    }
                    backoff = (backoff * 2).min(CONNECT_RETRY_MAX);
                    continue;
                }
            }
        }

        let Some(client) = active_client.as_ref() else {
            continue;
        };

        // 2. Refresh quota status (`hard_exhausted`) and Carrier FIB table
        //    (fail-closed on fetch errors: retain last successful FIB or
        //    suppress planning if never fetched yet).
        if cancellable(&mut stop_rx, client.fetch_node_quota_status())
            .await
            .is_none()
        {
            break;
        }
        let hard_exhausted = client.is_hard_exhausted();
        let Some(fib_fetch) = cancellable(&mut stop_rx, client.get_routing_table()).await else {
            break;
        };
        let fib_err_msg = fib_fetch.as_ref().err().map(|e| e.to_string());
        if let Some(ref err_str) = fib_err_msg {
            warn!(
                error = %err_str,
                has_cached_fib = matches!(fib_cache, FibCacheState::Fetched(_)),
                "kwg_fastlane: GET /v1/routing/table failed; retaining last successful FIB fail-closed"
            );
        }
        let fib_for_reconcile = match fib_fetch {
            Ok(tbl) => resolve_fib_for_reconcile(&mut fib_cache, Ok(tbl)),
            Err(_) => resolve_fib_for_reconcile(
                &mut fib_cache,
                Err(fib_err_msg.as_deref().unwrap_or("fetch failed")),
            ),
        };

        // 3. Read latest primary-org netmap snapshot.
        let snapshot = {
            let reg = global_registry();
            reg.netmap
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        };

        let local_overlay_ip = snapshot.self_overlay_ip;
        let local_kwg_ip = local_overlay_ip.and_then(derive_kwg_ipv4);
        let local_kwg_collides =
            local_kwg_ip.is_some_and(|ip| local_kwg_ip_collides_with_peer(ip, &snapshot.peers));

        if hard_exhausted
            || local_kwg_ip.is_none()
            || local_kwg_collides
            || snapshot.org_id.is_none()
        {
            // Withdraw active lookup & advertisement BEFORE starting peer pruning or teardown.
            if cfg.publish_global {
                publish_inactive_state(hard_exhausted);
            }
            if local_kwg_collides {
                warn!(
                    local_kwg_ip = ?local_kwg_ip,
                    "kwg_fastlane: legacy peer owns derived local 100.126.x.y IP; tearing down mh-kwg0 fail-closed"
                );
                if interface_possibly_installed {
                    let Some(del_res) =
                        cancellable(&mut stop_rx, client.delete_wg_interface(&cfg.ifname)).await
                    else {
                        break;
                    };
                    match del_res {
                        Ok(_) | Err(FabricClientError::Api { status: 404, .. }) => {
                            interface_possibly_installed = false;
                            installed_iface_signature = None;
                            synced_peers.clear();
                            pending_peer_deletes.clear();
                        }
                        Err(e) => {
                            warn!(
                                ifname = %cfg.ifname,
                                error = %e,
                                "kwg_fastlane: failed deleting colliding mh-kwg0; scheduling rapid retry"
                            );
                            force_rapid_reconcile = true;
                        }
                    }
                }
            } else {
                if hard_exhausted {
                    warn!("kwg_fastlane: fabricd hard_exhausted=true; pruning all mh-kwg0 peers");
                }
                if !prune_all_peers(client, &cfg.ifname, &mut synced_peers, &mut stop_rx).await {
                    break;
                }
            }
            if cancellable(
                &mut stop_rx,
                client.reconcile_managed_routes(&[KWG_BB_ROUTE_PREFIX], Vec::new()),
            )
            .await
            .is_none()
            {
                break;
            }
        } else if let Some(carrier_table) = fib_for_reconcile {
            let cur_fib_gen = carrier_table.map(|t| t.generation);
            if cur_fib_gen != last_fib_gen {
                last_fib_gen = cur_fib_gen;
            }
            let primary_org_id = snapshot.org_id.as_deref().expect("checked is_some above");
            let local_ov = local_overlay_ip.expect("checked is_some above");
            let local_kwg = local_kwg_ip.expect("checked is_some above");
            let snap_gen = snapshot.generation;

            let (planned_peers, auto_mtu) = plan_kwg_peers(
                local_ov,
                &snapshot.peers,
                carrier_table,
                client.business_id(),
            );
            let effective_mtu = cfg.mtu_override.unwrap_or(auto_mtu);

            // 4. Reconcile business policy + multi-hop carrier UDP routes first so
            //    `127.0.0.1:<port>` listeners exist before WG peer upserts.
            let source_node = {
                let n = client.health().node_id.trim();
                if !n.is_empty() {
                    n.to_owned()
                } else {
                    "kwg-local".to_owned()
                }
            };
            let (biz_policy, desired_udp_routes) = build_kwg_fabric_policy_and_routes(
                client.business_id(),
                &source_node,
                &planned_peers,
            );
            if cancellable(&mut stop_rx, client.set_policy(biz_policy))
                .await
                .is_none()
            {
                break;
            }
            if cancellable(&mut stop_rx, client.ensure_registered())
                .await
                .is_none()
            {
                break;
            }
            let mut routes_reconciled_ok = true;
            if !desired_udp_routes.is_empty() || !client.active_routes().is_empty() {
                let Some(route_res) = cancellable(
                    &mut stop_rx,
                    client.reconcile_managed_routes(&[KWG_BB_ROUTE_PREFIX], desired_udp_routes),
                )
                .await
                else {
                    break;
                };
                if let Err(e) = route_res {
                    routes_reconciled_ok = false;
                    warn!(error = %e, "kwg_fastlane: failed reconciling mh-kwg-bb UDP routes; withholding multihop peers");
                }
            }

            // 5. Probe live interface status to detect `fabricd` restarts or drift.
            let expected_addr = format!("{local_kwg}/32");
            let mut needs_iface_upsert = installed_iface_signature != Some((local_kwg, effective_mtu));
            let mut latest_stats: Option<WgInterfaceStatusResponse> = None;
            if !needs_iface_upsert {
                let Some(stats_res) =
                    cancellable(&mut stop_rx, client.get_wg_interface_stats(&cfg.ifname)).await
                else {
                    break;
                };
                match stats_res {
                    Ok(stats) => {
                        if stats.condition != "ready"
                            || stats.observed_generation == 0
                            || stats.mtu != Some(effective_mtu)
                            || !stats.addresses.iter().any(|a| a == &expected_addr)
                        {
                            needs_iface_upsert = true;
                        }
                        latest_stats = Some(stats);
                    }
                    Err(FabricClientError::Api { status: 404, .. }) => {
                        needs_iface_upsert = true;
                        synced_peers.clear();
                    }
                    Err(FabricClientError::Io(_))
                    | Err(FabricClientError::Timeout(_))
                    | Err(FabricClientError::Http(_)) => {
                        warn!("kwg_fastlane: lost connection to fabricd; resetting client");
                        if cfg.publish_global {
                            publish_inactive_state(false);
                        }
                        if let Some(old) = active_client.take() {
                            let _ = tokio::time::timeout(SHUTDOWN_CLIENT_TIMEOUT, old.shutdown())
                                .await;
                        }
                        installed_iface_signature = None;
                        synced_peers.clear();
                        pending_peer_deletes.clear();
                        fib_cache = FibCacheState::NeverFetched;
                        last_fib_gen = None;
                        continue;
                    }
                    Err(e) => {
                        debug!(error = %e, "kwg_fastlane: stats probe error");
                    }
                }
            }

            if needs_iface_upsert {
                interface_possibly_installed = true;
                iface_generation = iface_generation.saturating_add(1);
                let iface_req = UpsertWgInterfaceRequest {
                    business_id: client.business_id().to_owned(),
                    ifname: cfg.ifname.clone(),
                    private_key_file: Some(key_path_str.clone()),
                    addresses: vec![expected_addr],
                    mtu: Some(effective_mtu),
                    listen_port: Some(cfg.listen_port),
                    fwmark: None,
                    generation: iface_generation,
                    install_routes: true,
                    route_src: Some(local_kwg.to_string()),
                };
                let Some(upsert_res) = cancellable(
                    &mut stop_rx,
                    client.upsert_wg_interface(&cfg.ifname, iface_req),
                )
                .await
                else {
                    break;
                };
                match upsert_res {
                    Ok(resp) => {
                        installed_iface_signature = Some((local_kwg, effective_mtu));
                        if resp.peers.is_empty() {
                            synced_peers.clear();
                        }
                        latest_stats = Some(resp);
                    }
                    Err(e) => {
                        warn!(
                            ifname = %cfg.ifname,
                            error = %e,
                            "kwg_fastlane: PUT /v1/wg/interfaces failed"
                        );
                        if cfg.publish_global {
                            publish_inactive_state(false);
                        }
                        latest_stats = None;
                    }
                }
            }

            let iface_ready = latest_stats
                .as_ref()
                .is_some_and(|s| s.condition == "ready" && !s.hard_stopped);
            let iface_hard_stopped = latest_stats.as_ref().is_some_and(|s| s.hard_stopped);

            if iface_ready {
                // 6. Build desired peer map resolving multi-hop routes to live `127.0.0.1:<port>`
                //    ONLY when route reconciliation succeeded AND the live route matches
                //    exact `(UDP, target_node_id, target_addr)`.
                let mut desired_peers: BTreeMap<String, SyncedPeerSpec> = BTreeMap::new();
                for p in planned_peers {
                    let resolved = match p.transport {
                        PlannedPeerTransport::Direct {
                            endpoint,
                            target_node_id,
                            operator_override,
                        } => Some((endpoint.to_string(), target_node_id, operator_override)),
                        PlannedPeerTransport::MultihopBackbone {
                            route_id,
                            target_node_id,
                            target_addr,
                            ..
                        } => {
                            if routes_reconciled_ok {
                                client.lookup_active_route(&route_id).and_then(|r| {
                                    (r.protocol == L4Protocol::Udp
                                        && r.target_node_id == target_node_id
                                        && r.target_addr == target_addr)
                                        .then(|| {
                                            (
                                                r.local_listen_addr.to_string(),
                                                Some(target_node_id),
                                                false,
                                            )
                                        })
                                })
                            } else {
                                None
                            }
                        }
                    };
                    let Some((endpoint, target_node_id, operator_override)) = resolved else {
                        continue;
                    };
                    desired_peers.insert(
                        p.peer_id,
                        SyncedPeerSpec {
                            public_key: p.public_key,
                            endpoint,
                            allowed_ip: format!("{}/32", p.kwg_ip),
                            target_node_id,
                            operator_override,
                            overlay_ip: p.overlay_ip,
                            kwg_ip: p.kwg_ip,
                        },
                    );
                }

                // Live kernel peers reported by `fabricd` for true state-based reconciliation.
                let mut live_peers_by_id: HashMap<String, WgPeerStatsView> = latest_stats
                    .as_ref()
                    .map(|s| {
                        s.peers
                            .iter()
                            .cloned()
                            .map(|p| (p.peer_id.clone(), p))
                            .collect()
                    })
                    .unwrap_or_default();

                // 7. Withdraw any stale, removed, or drifted peers from the active
                //    lookup snapshot BEFORE issuing delete/update RPCs so callers
                //    fail closed immediately.
                if cfg.publish_global {
                    let keep_overlay_ips: HashSet<Ipv4Addr> = desired_peers
                        .iter()
                        .filter(|(peer_id, spec)| {
                            !pending_peer_deletes.contains(*peer_id)
                                && synced_peers.get(*peer_id) == Some(*spec)
                                && live_peers_by_id
                                    .get(*peer_id)
                                    .is_some_and(|live| live_peer_matches_spec(live, spec))
                        })
                        .map(|(_, spec)| spec.overlay_ip)
                        .collect();
                    withdraw_active_peers_except(primary_org_id, &keep_overlay_ips);
                }

                // Delete-before-replace + stale-peer cleanup:
                // 1. Any peer removed from `desired_peers` (union of cache & live kernel).
                // 2. Any peer in `desired_peers` whose currently installed live/cached spec
                //    mismatches the new desired spec (e.g., carrier FIB switched endpoint A -> B),
                //    so a failed replacement `PUT` can NEVER leave forbidden endpoint A installed!
                // 3. Any previously failed delete still tracked in `pending_peer_deletes`.
                let mut delete_ids: BTreeSet<String> = synced_peers
                    .keys()
                    .chain(live_peers_by_id.keys())
                    .filter(|id| !desired_peers.contains_key(*id))
                    .cloned()
                    .collect();
                let mut pre_replace_delete_ids: BTreeSet<String> = BTreeSet::new();
                for (peer_id, spec) in &desired_peers {
                    let live_mismatches = live_peers_by_id
                        .get(peer_id)
                        .is_some_and(|live| !live_peer_matches_spec(live, spec));
                    let cached_mismatches = synced_peers
                        .get(peer_id)
                        .is_some_and(|prev| prev != spec);
                    if live_mismatches || cached_mismatches {
                        delete_ids.insert(peer_id.clone());
                        pre_replace_delete_ids.insert(peer_id.clone());
                    }
                }
                delete_ids.extend(pending_peer_deletes.iter().cloned());

                let mut mutated_peers = false;
                let mut escalated_iface_teardown = false;
                for del_id in delete_ids {
                    let Some(del_res) = cancellable(
                        &mut stop_rx,
                        client.delete_wg_peer(&cfg.ifname, &del_id),
                    )
                    .await
                    else {
                        break;
                    };
                    match del_res {
                        Ok(_) | Err(FabricClientError::Api { status: 404, .. }) => {
                            synced_peers.remove(&del_id);
                            live_peers_by_id.remove(&del_id);
                            pending_peer_deletes.remove(&del_id);
                            mutated_peers = true;
                        }
                        Err(e) if pre_replace_delete_ids.contains(&del_id) => {
                            // Fail-closed escalation: when removing a forbidden old endpoint
                            // before replacement fails, tear down `mh-kwg0` immediately rather
                            // than leaving a forbidden kernel endpoint active!
                            warn!(
                                peer_id = %del_id,
                                ifname = %cfg.ifname,
                                error = %e,
                                "kwg_fastlane: pre-replacement peer DELETE failed; escalating to fail-closed interface teardown"
                            );
                            if cfg.publish_global {
                                publish_inactive_state(false);
                            }
                            escalated_iface_teardown = true;
                            force_rapid_reconcile = true;
                            let Some(iface_del_res) =
                                cancellable(&mut stop_rx, client.delete_wg_interface(&cfg.ifname))
                                    .await
                            else {
                                break;
                            };
                            match iface_del_res {
                                Ok(_) | Err(FabricClientError::Api { status: 404, .. }) => {
                                    interface_possibly_installed = false;
                                    installed_iface_signature = None;
                                    synced_peers.clear();
                                    live_peers_by_id.clear();
                                    pending_peer_deletes.clear();
                                }
                                Err(iface_err) => {
                                    interface_possibly_installed = true;
                                    pending_peer_deletes.insert(del_id);
                                    warn!(
                                        ifname = %cfg.ifname,
                                        error = %iface_err,
                                        "kwg_fastlane: fail-closed DELETE /v1/wg/interfaces also failed; retrying rapidly"
                                    );
                                }
                            }
                            break;
                        }
                        Err(e) => {
                            warn!(
                                peer_id = %del_id,
                                error = %e,
                                "kwg_fastlane: failed deleting stale WG peer; holding in pending_peer_deletes"
                            );
                            pending_peer_deletes.insert(del_id);
                        }
                    }
                }
                if *stop_rx.borrow() {
                    break;
                }
                if escalated_iface_teardown {
                    if cfg.publish_global {
                        publish_inactive_state(false);
                    }
                } else {

                // 8. Upsert new, replaced (whose pre-replacement DELETE succeeded),
                //    or missing-from-kernel peers.
                for (peer_id, spec) in &desired_peers {
                    if pending_peer_deletes.contains(peer_id) {
                        // Never attempt replacement PUT or publish while old endpoint removal is unconfirmed.
                        continue;
                    }
                    let live_matches = live_peers_by_id
                        .get(peer_id)
                        .is_some_and(|live| live_peer_matches_spec(live, spec));
                    if synced_peers.get(peer_id) == Some(spec) && live_matches {
                        continue;
                    }
                    let req = UpsertWgPeerRequest {
                        business_id: client.business_id().to_owned(),
                        public_key: spec.public_key.clone(),
                        preshared_key_file: None,
                        endpoint: Some(spec.endpoint.clone()),
                        allowed_ips: vec![spec.allowed_ip.clone()],
                        keepalive_secs: Some(KWG_KEEPALIVE_SECS),
                        eligible_link: None,
                        target_node_id: spec.target_node_id.clone(),
                        operator_override: spec.operator_override,
                    };
                    let Some(upsert_res) = cancellable(
                        &mut stop_rx,
                        client.upsert_wg_peer(&cfg.ifname, peer_id, req),
                    )
                    .await
                    else {
                        break;
                    };
                    match upsert_res {
                        Ok(resp) => {
                            synced_peers.insert(peer_id.clone(), spec.clone());
                            latest_stats = Some(resp);
                            mutated_peers = true;
                        }
                        Err(e) => {
                            warn!(
                                peer_id = %peer_id,
                                error = %e,
                                "kwg_fastlane: failed upserting WG peer"
                            );
                            if !live_matches {
                                synced_peers.remove(peer_id);
                            }
                        }
                    }
                }
                if *stop_rx.borrow() {
                    break;
                }

                if mutated_peers {
                    let Some(fresh_res) =
                        cancellable(&mut stop_rx, client.get_wg_interface_stats(&cfg.ifname)).await
                    else {
                        break;
                    };
                    match fresh_res {
                        Ok(fresh) => {
                            latest_stats = Some(fresh);
                        }
                        Err(FabricClientError::Io(_))
                    | Err(FabricClientError::Timeout(_))
                    | Err(FabricClientError::Http(_)) => {
                            warn!("kwg_fastlane: post-mutation stats probe lost fabricd; failing closed");
                            latest_stats = None;
                        }
                        Err(e) => {
                            debug!(error = %e, "kwg_fastlane: post-mutation stats probe error");
                        }
                    }
                }

                // 9. Publish verified readiness advertisement + live-confirmed peer lookup table.
                if cfg.publish_global {
                    let final_ready = latest_stats
                        .as_ref()
                        .is_some_and(|s| s.condition == "ready" && !s.hard_stopped);
                    let final_stopped = latest_stats.as_ref().is_some_and(|s| s.hard_stopped);
                    if final_ready {
                        if let Some(stats) = latest_stats.as_ref() {
                            publish_active_state(
                                snap_gen,
                                primary_org_id,
                                local_kwg,
                                &local_pubkey,
                                cfg.listen_port,
                                &desired_peers,
                                &synced_peers,
                                stats,
                            );
                        }
                    } else {
                        publish_inactive_state(final_stopped);
                    }
                }
                }
            } else {
                // Fail-closed BEFORE pruning when interface is degraded or hard-stopped.
                if cfg.publish_global {
                    publish_inactive_state(iface_hard_stopped);
                }
                if iface_hard_stopped
                    && !prune_all_peers(client, &cfg.ifname, &mut synced_peers, &mut stop_rx).await
                {
                    break;
                }
            }
        } else {
            // `fib_for_reconcile == None`: first `GET /v1/routing/table` failed and we
            // have no cached carrier table yet — stay fail-closed and suppress planning.
            if cfg.publish_global {
                publish_inactive_state(false);
            }
        }

        // Wait for next netmap wake, periodic reconcile interval, or shutdown.
        let sleep_dur = if force_rapid_reconcile {
            cfg.reconcile_interval.min(Duration::from_secs(1))
        } else {
            cfg.reconcile_interval
        };
        let reg = global_registry();
        tokio::select! {
            biased;
            _ = wait_for_stop(&mut stop_rx) => {
                break;
            }
            _ = reg.wake.notified() => {}
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }

    // Clean shutdown: withdraw advert, clear lookup map, stop background heartbeat
    // FIRST so it releases `op_lock`, then delete `mh-kwg0` within its dedicated
    // teardown deadline (including a best-effort one-shot reconnect when shutdown
    // arrives during reconnect backoff while `interface_possibly_installed == true`),
    // and shut down the fabric client.
    if cfg.publish_global {
        publish_inactive_state(false);
    }
    let mut clean_teardown = true;
    if let Some(client) = active_client {
        client.stop_heartbeat().await;
        match tokio::time::timeout(
            SHUTDOWN_DELETE_TIMEOUT,
            client.delete_wg_interface(&cfg.ifname),
        )
        .await
        {
            Ok(Ok(_)) | Ok(Err(FabricClientError::Api { status: 404, .. })) => {
                interface_possibly_installed = false;
                info!(ifname = %cfg.ifname, "kwg_fastlane: deleted mh-kwg0 cleanly");
            }
            Ok(Err(e)) => {
                clean_teardown = false;
                warn!(
                    ifname = %cfg.ifname,
                    error = %e,
                    "kwg_fastlane: DELETE /v1/wg/interfaces failed during shutdown"
                );
            }
            Err(_) => {
                clean_teardown = false;
                warn!(
                    ifname = %cfg.ifname,
                    timeout_ms = SHUTDOWN_DELETE_TIMEOUT.as_millis() as u64,
                    "kwg_fastlane: timed out deleting mh-kwg0 during shutdown"
                );
            }
        }
        if tokio::time::timeout(SHUTDOWN_CLIENT_TIMEOUT, client.shutdown())
            .await
            .is_err()
        {
            warn!(
                ifname = %cfg.ifname,
                timeout_ms = SHUTDOWN_CLIENT_TIMEOUT.as_millis() as u64,
                "kwg_fastlane: timed out shutting down fabric client"
            );
        }
    } else if interface_possibly_installed {
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DELETE_TIMEOUT;
        match tokio::time::timeout_at(
            deadline,
            FabricClientHandle::detect_and_connect_with_config(cfg.fabric_config.clone()),
        )
        .await
        {
            Ok(Some(oneshot)) => {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(rem, oneshot.delete_wg_interface(&cfg.ifname)).await {
                    Ok(Ok(_)) | Ok(Err(FabricClientError::Api { status: 404, .. })) => {
                        interface_possibly_installed = false;
                        info!(
                            ifname = %cfg.ifname,
                            "kwg_fastlane: one-shot shutdown reconnect deleted mh-kwg0 cleanly"
                        );
                    }
                    Ok(Err(e)) => {
                        clean_teardown = false;
                        warn!(
                            ifname = %cfg.ifname,
                            error = %e,
                            "kwg_fastlane: one-shot shutdown DELETE /v1/wg/interfaces failed"
                        );
                    }
                    Err(_) => {
                        clean_teardown = false;
                        warn!(
                            ifname = %cfg.ifname,
                            "kwg_fastlane: one-shot shutdown DELETE /v1/wg/interfaces timed out"
                        );
                    }
                }
                let _ = tokio::time::timeout(SHUTDOWN_CLIENT_TIMEOUT, oneshot.shutdown()).await;
            }
            _ => {
                clean_teardown = false;
                warn!(
                    ifname = %cfg.ifname,
                    "kwg_fastlane: shutdown during reconnect backoff could not reach fabricd to confirm mh-kwg0 deletion"
                );
            }
        }
    }
    let _ = interface_possibly_installed;
    clean_teardown
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
async fn prune_all_peers(
    client: &FabricClientHandle,
    ifname: &str,
    synced_peers: &mut BTreeMap<String, SyncedPeerSpec>,
    stop_rx: &mut watch::Receiver<bool>,
) -> bool {
    let mut ids: BTreeSet<String> = synced_peers.keys().cloned().collect();
    let Some(stats_res) = cancellable(stop_rx, client.get_wg_interface_stats(ifname)).await else {
        return false;
    };
    if let Ok(stats) = stats_res {
        for peer in stats.peers {
            ids.insert(peer.peer_id);
        }
    }
    for peer_id in ids {
        let Some(del_res) = cancellable(stop_rx, client.delete_wg_peer(ifname, &peer_id)).await
        else {
            return false;
        };
        match del_res {
            Ok(_) | Err(FabricClientError::Api { status: 404, .. }) => {
                synced_peers.remove(&peer_id);
            }
            Err(e) => {
                warn!(
                    peer_id = %peer_id,
                    error = %e,
                    "kwg_fastlane: failed pruning WG peer; retaining for retry"
                );
            }
        }
    }
    true
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn build_kwg_fabric_policy_and_routes(
    business_id: &str,
    source_node: &str,
    planned_peers: &[PlannedKwgPeer],
) -> (FabricBusinessPolicy, Vec<RegisterRouteRequest>) {
    let mut allowed_targets: BTreeSet<String> = BTreeSet::new();
    let mut allowed_peers: BTreeSet<String> = BTreeSet::new();
    let mut eligible_links: Vec<EligibleLink> = Vec::new();
    let mut routes: Vec<RegisterRouteRequest> = Vec::new();

    for peer in planned_peers {
        match &peer.transport {
            PlannedPeerTransport::Direct {
                endpoint,
                target_node_id,
                ..
            } => {
                let target_str = endpoint.to_string();
                let to_node = target_node_id
                    .clone()
                    .unwrap_or_else(|| peer.peer_id.clone());
                allowed_targets.insert(target_str.clone());
                allowed_peers.insert(to_node.clone());
                eligible_links.push(EligibleLink {
                    from_node: source_node.to_owned(),
                    to_node,
                    direction: LinkDirection::Bidirectional,
                    scope: if is_private_lan_ip(endpoint.ip()) {
                        NetworkScope::PrivateIntranet
                    } else {
                        NetworkScope::PublicInternet
                    },
                    endpoint: target_str,
                    pinned_hops: Vec::new(),
                });
            }
            PlannedPeerTransport::MultihopBackbone {
                route_id,
                target_node_id,
                target_addr,
                egress_if,
                scope,
                direction,
            } => {
                allowed_targets.insert(target_addr.clone());
                allowed_peers.insert(target_node_id.clone());
                eligible_links.push(EligibleLink {
                    from_node: source_node.to_owned(),
                    to_node: target_node_id.clone(),
                    direction: *direction,
                    scope: *scope,
                    endpoint: target_addr.clone(),
                    pinned_hops: Vec::new(),
                });
                let mut req = RegisterRouteRequest::udp(
                    business_id,
                    route_id.clone(),
                    target_node_id.clone(),
                    target_addr.clone(),
                );
                if let Some(iface) = egress_if {
                    req = req.with_egress_if(iface.clone());
                }
                req.source_node_id = Some(source_node.to_owned());
                req.link_direction = *direction;
                req.network_scope = *scope;
                req.bind_local = None;
                req.source_allowlist = vec!["127.0.0.1/32".to_owned()];
                req.dataplane_mode = RouteDataplaneMode::UdpBatch;
                req.operator_override = false;
                req.routing_mode = RoutingMode::AutoCarrier;
                routes.push(req);
            }
        }
    }

    let policy = FabricBusinessPolicy {
        allowed_targets: allowed_targets.into_iter().collect(),
        allowed_peers: allowed_peers.into_iter().collect(),
        eligible_links,
        default_traffic_class: TrafficClass::Bulk,
        quota_share_pct: 100,
    };
    (policy, routes)
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn withdraw_active_peers_except(org_id: &str, keep_overlay_ips: &HashSet<Ipv4Addr>) {
    let reg = global_registry();
    let mut guard = reg.active.write().unwrap_or_else(|e| e.into_inner());
    if guard.primary_org_id.as_deref() != Some(org_id) {
        guard.peers_by_overlay_ip.clear();
        return;
    }
    guard
        .peers_by_overlay_ip
        .retain(|ip, _| keep_overlay_ips.contains(ip));
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
#[allow(clippy::too_many_arguments)]
fn publish_active_state(
    expected_netmap_gen: u64,
    org_id: &str,
    local_kwg: Ipv4Addr,
    local_pubkey: &str,
    listen_port: u16,
    desired_peers: &BTreeMap<String, SyncedPeerSpec>,
    synced_peers: &BTreeMap<String, SyncedPeerSpec>,
    stats: &WgInterfaceStatusResponse,
) {
    if stats.condition != "ready" || stats.hard_stopped {
        publish_inactive_state(stats.hard_stopped);
        return;
    }

    let reg = global_registry();
    // Guard against publishing stale state if `clear_netmap` / `update_netmap`
    // ran concurrently while `fabricd` RPCs were in flight.
    {
        let nm = reg.netmap.read().unwrap_or_else(|e| e.into_inner());
        if nm.generation != expected_netmap_gen || nm.org_id.as_deref() != Some(org_id) {
            reg.wake.notify_one();
            return;
        }
    }

    let advert = KwgFastlaneAdvert {
        pubkey: local_pubkey.to_owned(),
        port: listen_port,
        ip: local_kwg.to_string(),
    };
    if *reg.advert_tx.borrow() != Some(advert.clone()) {
        reg.advert_tx.send_replace(Some(advert));
    }

    let live_by_peer_id: HashMap<&str, &WgPeerStatsView> = stats
        .peers
        .iter()
        .map(|p| (p.peer_id.as_str(), p))
        .collect();

    // Publish ONLY peers confirmed in desired_peers, synced_peers, AND live `fabricd` stats,
    // and ONLY when `fabricd` confirms kernel `/32` peer routes are installed (`routes_installed > 0`).
    let mut active_peers = HashMap::with_capacity(desired_peers.len());
    if stats.routes_installed > 0 {
        for (peer_id, spec) in desired_peers {
            if synced_peers.get(peer_id) != Some(spec) {
                continue;
            }
            let Some(live) = live_by_peer_id.get(peer_id.as_str()).copied() else {
                continue;
            };
            if !live_peer_matches_spec(live, spec) {
                continue;
            }
            active_peers.insert(
                spec.overlay_ip,
                SyncedPeerEntry {
                    peer_kwg_ip: spec.kwg_ip,
                    last_handshake_unix: live.last_handshake_unix,
                    has_keepalive: live.keepalive_secs.is_some_and(|k| k > 0),
                },
            );
        }
    }

    let mut guard = reg.active.write().unwrap_or_else(|e| e.into_inner());
    guard.ready = true;
    guard.hard_stopped = false;
    guard.primary_org_id = Some(org_id.to_owned());
    guard.ifname = Some(stats.ifname.clone());
    guard.local_kwg_ip = Some(local_kwg);
    guard.peers_by_overlay_ip = active_peers;
}

fn publish_inactive_state(hard_stopped: bool) {
    let reg = global_registry();
    if reg.advert_tx.borrow().is_some() {
        reg.advert_tx.send_replace(None);
    }
    let mut guard = reg.active.write().unwrap_or_else(|e| e.into_inner());
    guard.ready = false;
    guard.hard_stopped = hard_stopped;
    guard.primary_org_id = None;
    guard.ifname = None;
    guard.local_kwg_ip = None;
    guard.peers_by_overlay_ip.clear();
}

// ============================================================================
// Unit & mock-`fabricd` Unix-socket integration tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::ObjectId;

    fn sample_peer(
        overlay_ip: &str,
        kwg_pubkey: Option<&str>,
        kwg_port: Option<u16>,
        kwg_ip: Option<&str>,
        lan_endpoints: Vec<&str>,
        srflx_endpoints: Vec<&str>,
    ) -> NetmapPeer {
        serde_json::from_value(serde_json::json!({
            "node_id": ObjectId::new().to_hex(),
            "overlay_ip": overlay_ip,
            "name": "peer",
            "wg_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "endpoints": [],
            "lan_endpoints": lan_endpoints,
            "srflx_endpoints": srflx_endpoints,
            "reachable": true,
            "kwg_pubkey": kwg_pubkey,
            "kwg_port": kwg_port,
            "kwg_ip": kwg_ip,
        }))
        .unwrap()
    }

    fn valid_pubkey(seed: u8) -> String {
        use base64::Engine as _;
        let mut raw = [seed; 32];
        raw[0] = seed.max(1);
        base64::engine::general_purpose::STANDARD.encode(raw)
    }

    #[test]
    fn derive_kwg_ipv4_is_deterministic_and_non_overlapping() {
        assert_eq!(
            derive_kwg_ipv4(Ipv4Addr::new(100, 65, 0, 7)),
            Some(Ipv4Addr::new(100, 126, 0, 7))
        );
        assert_eq!(
            derive_kwg_ipv4(Ipv4Addr::new(100, 64, 12, 34)),
            Some(Ipv4Addr::new(100, 126, 12, 34))
        );
        assert_eq!(
            derive_kwg_ipv4(Ipv4Addr::new(100, 125, 255, 254)),
            Some(Ipv4Addr::new(100, 126, 255, 254))
        );
        // Never overlaps 100.126.0.0/16 itself or 100.127.0.0/16 Service VIPs!
        assert_eq!(derive_kwg_ipv4(Ipv4Addr::new(100, 126, 0, 7)), None);
        assert_eq!(derive_kwg_ipv4(Ipv4Addr::new(100, 127, 0, 7)), None);
        assert_eq!(derive_kwg_ipv4(Ipv4Addr::new(10, 0, 0, 1)), None);
        assert_eq!(derive_kwg_ipv4(Ipv4Addr::new(100, 65, 0, 0)), None);
        assert_eq!(derive_kwg_ipv4(Ipv4Addr::new(100, 65, 255, 255)), None);
    }

    #[test]
    fn ifname_validation_blocks_meshharbor0_and_oversized_names() {
        assert!(is_valid_kwg_ifname("mh-kwg0"));
        assert!(is_valid_kwg_ifname("mh_kwg_1"));
        assert!(!is_valid_kwg_ifname("meshharbor0"));
        assert!(!is_valid_kwg_ifname("MESHHARBOR0"));
        assert!(!is_valid_kwg_ifname(""));
        assert!(!is_valid_kwg_ifname("mh-kwg-too-long-16"));
        assert!(!is_valid_kwg_ifname("mh/kwg0"));
        assert!(!is_valid_kwg_ifname("0kwg"));
    }

    #[test]
    fn planner_prefers_authorized_private_ccn_and_blocks_forbidden_and_routes_multihop() {
        let local_ov = Ipv4Addr::new(100, 65, 0, 10);
        let p_ccn = sample_peer(
            "100.65.0.11",
            Some(&valid_pubkey(11)),
            Some(51822),
            Some("100.126.0.11"),
            vec!["10.42.2.114:41641", "203.0.113.11:41641"],
            vec![],
        );
        let p_multihop = sample_peer(
            "100.65.0.12",
            Some(&valid_pubkey(12)),
            Some(51822),
            Some("100.126.0.12"),
            vec!["198.51.100.20:41641"],
            vec![],
        );
        let p_forbidden = sample_peer(
            "100.65.0.13",
            Some(&valid_pubkey(13)),
            Some(51822),
            Some("100.126.0.13"),
            vec!["198.51.100.99:41641"],
            vec![],
        );
        let p_spoofed = sample_peer(
            "100.65.0.14",
            Some(&valid_pubkey(14)),
            Some(51822),
            Some("100.126.0.99"), // spoofed kwg_ip mismatch!
            vec!["203.0.113.14:41641"],
            vec![],
        );

        let mut table = FabricCarrierRoutingTable {
            version: 1,
            generation: 5,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            no_transit: false,
            backup_only: false,
            exempt_businesses: vec![],
            authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                peer_node_id: "po0-gz".into(),
                display_name: "PO0 GZ".into(),
                allowed_ips: vec!["10.42.2.114/32".into(), "203.0.113.11/32".into()],
                forbidden_ips: vec!["198.51.100.99/32".into()],
                direction: Some(LinkDirection::Bidirectional),
                scope: Some(NetworkScope::PrivateIntranet),
                carrier_tier: fabric_client::CarrierTier::Tier1Cable,
                carrier_name: "CCN".into(),
                egress_if: Some("eth1".into()),
                base_rtt_ms: Some(4.0),
                priority: 10,
                backup_only: false,
                probe_addr: None,
            }],
            fib: BTreeMap::new(),
            default_route: None,
            known_backbone_ips: vec!["198.51.100.20/32".into()],
        };
        table.fib.insert(
            "ruvds-fra".into(),
            fabric_client::FibEntry {
                dst_node_id: "ruvds-fra".into(),
                dst_ips: vec!["198.51.100.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "203.0.113.50".into(),
                    egress_if: Some("eth0".into()),
                    scope: NetworkScope::PublicInternet,
                    carrier_tier: fabric_client::CarrierTier::Tier1Cable,
                    carrier_name: "Datawave".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "ruvds-fra".into()],
                    est_rtt_ms: Some(165.0),
                    priority: 10,
                    backup_only: false,
                    healthy: true,
                }),
                backups: vec![],
            },
        );

        // Under `Enforce` mode, multi-hop non-neighbor FIB destinations (`p_multihop`)
        // are cleanly skipped instead of spamming `fabricd` with rejected 1-hop L4 routes.
        let (planned_enforce, mtu_enforce) = plan_kwg_peers(
            local_ov,
            &[
                p_ccn.clone(),
                p_multihop.clone(),
                p_forbidden.clone(),
                p_spoofed.clone(),
            ],
            Some(&table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(mtu_enforce, DEFAULT_KWG_MTU_DIRECT);
        assert_eq!(DEFAULT_KWG_MTU_DIRECT, 1360);
        assert_eq!(planned_enforce.len(), 1);
        assert_eq!(
            planned_enforce[0].transport,
            PlannedPeerTransport::Direct {
                endpoint: "10.42.2.114:51822".parse().unwrap(),
                target_node_id: Some("po0-gz".into()),
                operator_override: false,
            }
        );

        // Under `Advisory` mode, `p_multihop` is planned via `MultihopBackbone` while
        // `p_forbidden` and `p_spoofed` remain excluded.
        table.enforcement_mode = RoutingEnforcementMode::Advisory;
        let (planned, mtu) = plan_kwg_peers(
            local_ov,
            &[p_ccn, p_multihop, p_forbidden, p_spoofed],
            Some(&table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(mtu, DEFAULT_KWG_MTU_DIRECT);
        assert_eq!(planned.len(), 2);

        let ccn = planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 11))
            .expect("CCN peer planned");
        assert_eq!(
            ccn.transport,
            PlannedPeerTransport::Direct {
                endpoint: "10.42.2.114:51822".parse().unwrap(),
                target_node_id: Some("po0-gz".into()),
                operator_override: false,
            }
        );

        let fra = planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 12))
            .expect("multi-hop peer planned");
        assert!(matches!(
            &fra.transport,
            PlannedPeerTransport::MultihopBackbone {
                target_node_id,
                target_addr,
                ..
            } if target_node_id == "ruvds-fra" && target_addr == "198.51.100.20:51822"
        ));
    }

    #[test]
    fn planner_clamps_mtu_to_1360_when_only_multihop_peers_exist() {
        let local_ov = Ipv4Addr::new(100, 65, 0, 10);
        let p_multihop = sample_peer(
            "100.65.0.12",
            Some(&valid_pubkey(12)),
            Some(51822),
            Some("100.126.0.12"),
            vec!["198.51.100.20:41641"],
            vec![],
        );
        let mut table = FabricCarrierRoutingTable {
            version: 1,
            generation: 1,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Advisory,
            ..Default::default()
        };
        table.fib.insert(
            "ruvds-fra".into(),
            fabric_client::FibEntry {
                dst_node_id: "ruvds-fra".into(),
                dst_ips: vec!["198.51.100.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "203.0.113.50".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "ruvds-fra".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );
        let (planned, mtu) = plan_kwg_peers(local_ov, &[p_multihop], Some(&table), KWG_BUSINESS_ID);
        assert_eq!(planned.len(), 1);
        assert_eq!(mtu, DEFAULT_KWG_MTU_BACKBONE);
        assert_eq!(mtu, 1360);
    }

    #[test]
    fn planner_rewrites_po0_hk_to_po0_gz_private_ccn_from_forbidden_srflx_ip() {
        // Exact production fixture: `po0-hk` only sees `po0-gz`'s public srflx IP
        // (`81.71.126.162`) because the netmap strips RFC1918 LAN IPs across different
        // public IPs, while `po0-gz`'s `authorized_neighbors` entry lists BOTH public IPs
        // in `forbidden_ips` and its private CCN host IP `172.31.8.41` in `allowed_ips`.
        let local_ov = Ipv4Addr::new(100, 65, 0, 10);
        let mut po0_gz = sample_peer(
            "100.65.0.11",
            Some(&valid_pubkey(11)),
            Some(51822),
            Some("100.126.0.11"),
            vec![],
            vec!["81.71.126.162:41641"],
        );
        po0_gz.name = "po0-gz".into();
        let po0_hk_table = FabricCarrierRoutingTable {
            version: 1,
            generation: 9,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                peer_node_id: "po0-gz".into(),
                display_name: "PO0 GZ".into(),
                allowed_ips: vec!["172.31.8.41".into()],
                forbidden_ips: vec!["81.71.126.162".into(), "101.32.177.214".into()],
                direction: Some(LinkDirection::Bidirectional),
                scope: Some(NetworkScope::PrivateIntranet),
                carrier_tier: fabric_client::CarrierTier::Tier1Cable,
                carrier_name: "CCN".into(),
                egress_if: Some("eth0".into()),
                base_rtt_ms: Some(4.0),
                priority: 10,
                backup_only: false,
                probe_addr: None,
            }],
            ..Default::default()
        };

        let (planned, mtu) = plan_kwg_peers(
            local_ov,
            std::slice::from_ref(&po0_gz),
            Some(&po0_hk_table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(mtu, 1360);
        assert_eq!(planned.len(), 1);
        assert_eq!(
            planned[0].transport,
            PlannedPeerTransport::Direct {
                endpoint: "172.31.8.41:51822".parse().unwrap(),
                target_node_id: Some("po0-gz".into()),
                operator_override: false,
            }
        );

        // Reverse direction (`po0-gz` seeing `po0-hk`'s srflx `101.32.177.214`) also rewrites.
        let mut po0_hk = sample_peer(
            "100.65.0.10",
            Some(&valid_pubkey(10)),
            Some(51822),
            Some("100.126.0.10"),
            vec![],
            vec!["101.32.177.214:41641"],
        );
        po0_hk.name = "po0-hk".into();
        let po0_gz_table = FabricCarrierRoutingTable {
            version: 1,
            generation: 9,
            local_node_id: "po0-gz".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                peer_node_id: "po0-hk".into(),
                display_name: "PO0 HK".into(),
                allowed_ips: vec!["172.16.0.10".into()],
                forbidden_ips: vec!["101.32.177.214".into(), "81.71.126.162".into()],
                direction: Some(LinkDirection::Bidirectional),
                scope: Some(NetworkScope::PrivateIntranet),
                carrier_tier: fabric_client::CarrierTier::Tier1Cable,
                carrier_name: "CCN".into(),
                egress_if: Some("eth0".into()),
                base_rtt_ms: Some(4.0),
                priority: 10,
                backup_only: false,
                probe_addr: None,
            }],
            ..Default::default()
        };
        let (rev_planned, _) = plan_kwg_peers(
            Ipv4Addr::new(100, 65, 0, 11),
            std::slice::from_ref(&po0_hk),
            Some(&po0_gz_table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(rev_planned.len(), 1);
        assert_eq!(
            rev_planned[0].transport,
            PlannedPeerTransport::Direct {
                endpoint: "172.16.0.10:51822".parse().unwrap(),
                target_node_id: Some("po0-hk".into()),
                operator_override: false,
            }
        );

        // Guard 1: If the same forbidden IP appears in TWO neighbors (ambiguous), refuse rewrite.
        let mut ambiguous_table = po0_hk_table.clone();
        ambiguous_table
            .authorized_neighbors
            .push(fabric_client::AuthorizedNeighbor {
                peer_node_id: "po0-sz".into(),
                allowed_ips: vec!["172.31.9.41".into()],
                forbidden_ips: vec!["81.71.126.162".into()],
                scope: Some(NetworkScope::PrivateIntranet),
                ..Default::default()
            });
        let (amb_planned, _) = plan_kwg_peers(
            local_ov,
            std::slice::from_ref(&po0_gz),
            Some(&ambiguous_table),
            KWG_BUSINESS_ID,
        );
        assert!(amb_planned.is_empty(), "ambiguous forbidden_ips must not rewrite");

        // Guard 2: Non-PrivateIntranet scope or non-host CIDR forbidden_ips must NOT rewrite.
        let mut public_scope_table = po0_hk_table.clone();
        public_scope_table.authorized_neighbors[0].scope = Some(NetworkScope::PublicInternet);
        assert!(
            plan_kwg_peers(
                local_ov,
                std::slice::from_ref(&po0_gz),
                Some(&public_scope_table),
                KWG_BUSINESS_ID,
            )
            .0
            .is_empty()
        );

        let mut wide_cidr_table = po0_hk_table.clone();
        wide_cidr_table.authorized_neighbors[0].forbidden_ips = vec!["81.71.126.0/24".into()];
        assert!(
            plan_kwg_peers(
                local_ov,
                std::slice::from_ref(&po0_gz),
                Some(&wide_cidr_table),
                KWG_BUSINESS_ID,
            )
            .0
            .is_empty()
        );

        // Guard 3: If another peer already matches `172.31.8.41` directly via `allowed_ips`,
        // a second peer with only a forbidden IP MUST NOT also rewrite to `172.31.8.41`.
        let direct_gz = sample_peer(
            "100.65.0.12",
            Some(&valid_pubkey(12)),
            Some(51822),
            Some("100.126.0.12"),
            vec!["172.31.8.41:41641"],
            vec![],
        );
        let (dedup_planned, _) = plan_kwg_peers(
            local_ov,
            &[po0_gz.clone(), direct_gz],
            Some(&po0_hk_table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(dedup_planned.len(), 1);
        assert_eq!(dedup_planned[0].kwg_ip, Ipv4Addr::new(100, 126, 0, 12));

        // Guard 4 (shared NAT identity protection): An unrelated peer sharing HK's
        // public NAT IP (`101.32.177.214`) with a valid LAN endpoint (`172.16.0.20`)
        // MUST NOT be misidentified as `po0-gz` — neither when `po0-gz` is offline
        // nor when `po0-gz` is online (preserving both routes cleanly).
        let mut nat_sibling = sample_peer(
            "100.65.0.20",
            Some(&valid_pubkey(20)),
            Some(51822),
            Some("100.126.0.20"),
            vec!["172.16.0.20:41641"],
            vec!["101.32.177.214:41641"],
        );
        nat_sibling.name = "workstation-hk".into();

        // 4a. With `po0-gz` offline: `workstation-hk` keeps its LAN route and is NEVER rewritten to `172.31.8.41`.
        let (nat_only, _) = plan_kwg_peers(
            local_ov,
            std::slice::from_ref(&nat_sibling),
            Some(&po0_hk_table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(nat_only.len(), 1);
        assert_eq!(
            nat_only[0].transport,
            PlannedPeerTransport::Direct {
                endpoint: "172.16.0.20:51822".parse().unwrap(),
                target_node_id: None,
                operator_override: true,
            }
        );

        // 4b. With `po0-gz` online alongside `workstation-hk`: BOTH peers keep their exact valid endpoints.
        let (both_planned, _) = plan_kwg_peers(
            local_ov,
            &[po0_gz, nat_sibling],
            Some(&po0_hk_table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(both_planned.len(), 2);
        let gz_plan = both_planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 11))
            .expect("po0-gz rewritten to CCN");
        assert_eq!(
            gz_plan.transport,
            PlannedPeerTransport::Direct {
                endpoint: "172.31.8.41:51822".parse().unwrap(),
                target_node_id: Some("po0-gz".into()),
                operator_override: false,
            }
        );
        let ws_plan = both_planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 20))
            .expect("workstation-hk preserved on LAN");
        assert_eq!(
            ws_plan.transport,
            PlannedPeerTransport::Direct {
                endpoint: "172.16.0.20:51822".parse().unwrap(),
                target_node_id: None,
                operator_override: true,
            }
        );
    }

    #[test]
    fn planner_skips_multihop_fib_under_enforce_mode_and_keeps_1hop_direct() {
        let local_ov = Ipv4Addr::new(100, 65, 0, 10);
        // Peer has a multi-hop carrier FIB IP AND a non-carrier LAN IP (e.g. docker0);
        // under `Enforce`, it MUST return None (never spam 403 and never fall through to docker0).
        let p_multihop = sample_peer(
            "100.65.0.12",
            Some(&valid_pubkey(12)),
            Some(51822),
            Some("100.126.0.12"),
            vec!["198.51.100.20:41641", "172.17.0.1:41641"],
            vec![],
        );
        // Peer reachable in 1 direct hop in FIB (`full_chain.len() == 2 && next_hop_ip == ip`).
        let p_direct_fib = sample_peer(
            "100.65.0.13",
            Some(&valid_pubkey(13)),
            Some(51822),
            Some("100.126.0.13"),
            vec!["203.0.113.50:41641"],
            vec![],
        );
        let mut table = FabricCarrierRoutingTable {
            version: 1,
            generation: 3,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            known_backbone_ips: vec!["198.51.100.20/32".into(), "203.0.113.50/32".into()],
            ..Default::default()
        };
        table.fib.insert(
            "ruvds-fra".into(),
            fabric_client::FibEntry {
                dst_node_id: "ruvds-fra".into(),
                dst_ips: vec!["198.51.100.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "203.0.113.50".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "ruvds-fra".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );
        table.fib.insert(
            "datawave-hk".into(),
            fabric_client::FibEntry {
                dst_node_id: "datawave-hk".into(),
                dst_ips: vec!["203.0.113.50/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "203.0.113.50".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );

        let (planned, mtu) = plan_kwg_peers(
            local_ov,
            &[p_multihop, p_direct_fib],
            Some(&table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(mtu, 1360);
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].kwg_ip, Ipv4Addr::new(100, 126, 0, 13));
        assert_eq!(
            planned[0].transport,
            PlannedPeerTransport::Direct {
                endpoint: "203.0.113.50:51822".parse().unwrap(),
                target_node_id: Some("datawave-hk".into()),
                operator_override: false,
            }
        );
    }

    #[test]
    fn active_peer_pair_enforces_ready_org_scope_not_stopped_and_handshake_freshness() {
        let mut state = ActiveFastlaneState {
            ready: true,
            hard_stopped: false,
            primary_org_id: Some("org-primary".into()),
            ifname: Some(DEFAULT_KWG_IFNAME.into()),
            local_kwg_ip: Some(Ipv4Addr::new(100, 126, 0, 7)),
            peers_by_overlay_ip: HashMap::new(),
        };
        state.peers_by_overlay_ip.insert(
            Ipv4Addr::new(100, 65, 0, 8),
            SyncedPeerEntry {
                peer_kwg_ip: Ipv4Addr::new(100, 126, 0, 8),
                last_handshake_unix: Some(1_000),
                has_keepalive: true,
            },
        );
        state.peers_by_overlay_ip.insert(
            Ipv4Addr::new(100, 65, 0, 9),
            SyncedPeerEntry {
                peer_kwg_ip: Ipv4Addr::new(100, 126, 0, 9),
                last_handshake_unix: None,
                has_keepalive: true,
            },
        );

        // Fresh handshake works for the primary org.
        assert_eq!(
            lookup_active_peer_pair(
                &state,
                "org-primary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8)),
                1_100
            ),
            Some((
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 7)),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 8)),
            ))
        );
        // Secondary org sharing the exact same peer overlay IP MUST NOT resolve primary fast-lane!
        assert_eq!(
            lookup_active_peer_pair(
                &state,
                "org-secondary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8)),
                1_100
            ),
            None
        );
        assert_eq!(
            lookup_active_peer_pair(
                &state,
                "",
                IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8)),
                1_100
            ),
            None
        );
        // Stale handshake (> 180s) returns None so caller falls back cleanly.
        assert_eq!(
            lookup_active_peer_pair(
                &state,
                "org-primary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8)),
                1_300
            ),
            None
        );
        // Newly upserted peer with keepalive works before first handshake.
        assert_eq!(
            lookup_active_peer_pair(
                &state,
                "org-primary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 0, 9)),
                1_300
            ),
            Some((
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 7)),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 9)),
            ))
        );
        // Hard-stopped or not-ready immediately disables fast-lane lookup.
        state.hard_stopped = true;
        assert_eq!(
            lookup_active_peer_pair(
                &state,
                "org-primary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8)),
                1_050
            ),
            None
        );
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[test]
    fn keypair_storage_creates_strict_0600_and_rejects_symlinks_and_broad_perms() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let (path, pub1) = load_or_create_kwg_keypair(tmp.path(), false).unwrap();
        assert_eq!(path, tmp.path().join("kwg.key"));
        assert!(meshharbor_remote_control::signaling::is_valid_kwg_pubkey(&pub1));
        let mode = std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Reloading returns the exact same public key.
        let (_, pub2) = load_or_create_kwg_keypair(tmp.path(), false).unwrap();
        assert_eq!(pub1, pub2);

        // Broad permissions (0644) are refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_kwg_keypair(tmp.path(), false).is_err());

        // Symlinks are refused.
        let target = tmp.path().join("real.key");
        std::fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(load_or_create_kwg_keypair(tmp.path(), false).is_err());
    }

    #[test]
    fn planner_excludes_turn_relay_endpoints_from_neighbor_and_fib_matching() {
        let local_ov = Ipv4Addr::new(100, 65, 0, 10);
        // Peer has carrier-matching IPs ONLY in `endpoints` (TURN relay), NOT in `lan_endpoints` or `srflx_endpoints`.
        let mut p_turn_only = sample_peer(
            "100.65.0.15",
            Some(&valid_pubkey(15)),
            Some(51822),
            Some("100.126.0.15"),
            vec![],
            vec![],
        );
        p_turn_only.endpoints = vec![
            "10.42.2.114:41641".into(),
            "198.51.100.20:41641".into(),
        ];

        let mut table = FabricCarrierRoutingTable {
            version: 1,
            generation: 7,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                peer_node_id: "po0-gz".into(),
                display_name: "PO0 GZ".into(),
                allowed_ips: vec!["10.42.2.114/32".into()],
                forbidden_ips: vec![],
                direction: Some(LinkDirection::Bidirectional),
                scope: Some(NetworkScope::PrivateIntranet),
                carrier_tier: fabric_client::CarrierTier::Tier1Cable,
                carrier_name: "CCN".into(),
                egress_if: Some("eth1".into()),
                base_rtt_ms: Some(4.0),
                priority: 10,
                backup_only: false,
                probe_addr: None,
            }],
            ..Default::default()
        };
        table.fib.insert(
            "ruvds-fra".into(),
            fabric_client::FibEntry {
                dst_node_id: "ruvds-fra".into(),
                dst_ips: vec!["198.51.100.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "203.0.113.50".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "ruvds-fra".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );

        let (planned, _) = plan_kwg_peers(local_ov, &[p_turn_only], Some(&table), KWG_BUSINESS_ID);
        assert!(
            planned.is_empty(),
            "TURN relay addresses in peer.endpoints must never match WG neighbor or FIB rules: {planned:?}"
        );

        // Defense-in-depth: direct call to `select_carrier_aware_transport` with `CandidateOrigin::Other` also returns None.
        let auth_rules = vec![(
            parse_ip_net("10.42.2.114/32").unwrap(),
            false,
            10u32,
            false,
            "po0-gz".to_owned(),
            Some(NetworkScope::PrivateIntranet),
            Some(LinkDirection::Bidirectional),
        )];
        let candidates = vec![
            (IpAddr::V4(Ipv4Addr::new(10, 42, 2, 114)), CandidateOrigin::Other),
            (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), CandidateOrigin::Other),
        ];
        assert_eq!(
            select_carrier_aware_transport(
                "peer-turn",
                51822,
                &candidates,
                &table,
                &[],
                &auth_rules,
                &[],
            ),
            None
        );
    }

    #[test]
    fn resolve_fib_for_reconcile_retains_last_fib_on_error_and_fails_closed_when_never_fetched() {
        let mut cache = FibCacheState::NeverFetched;

        // First fetch fails before any table has been observed -> fail closed (`None` suppresses planning).
        assert!(resolve_fib_for_reconcile(&mut cache, Err("503 unavailable")).is_none());

        // Successful fetch populates cache with carrier table (gen 3).
        let tbl = FabricCarrierRoutingTable {
            version: 1,
            generation: 3,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            ..Default::default()
        };
        let res1 = resolve_fib_for_reconcile(&mut cache, Ok(Some(tbl.clone())));
        assert_eq!(res1.flatten().map(|t| t.generation), Some(3));

        // Subsequent transient fetch error MUST retain gen-3 table (never downgrade to None!).
        let res2 = resolve_fib_for_reconcile(&mut cache, Err("transient timeout"));
        assert_eq!(res2.flatten().map(|t| t.generation), Some(3));

        // Explicit `Ok(None)` (e.g. 404 no carrier table configured) clears cached table legitimately.
        let res3 = resolve_fib_for_reconcile(&mut cache, Ok(None));
        assert!(matches!(res3, Some(None)));
        // Transient error after explicit `Ok(None)` retains `Some(None)`.
        let res4 = resolve_fib_for_reconcile(&mut cache, Err("transient"));
        assert!(matches!(res4, Some(None)));
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    fn global_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn supervisor_reconciles_live_drift_retries_failed_delete_fails_closed_and_cancels_on_shutdown()
    {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let _guard = global_test_lock().lock().await;
        clear_netmap();

        #[derive(Default)]
        struct MockState {
            iface_present: bool,
            iface_mtu: Option<u32>,
            iface_addrs: Vec<String>,
            iface_gen: u64,
            peers: BTreeMap<String, WgPeerStatsView>,
            upsert_peer_calls: HashMap<String, usize>,
            delete_peer_calls: HashMap<String, usize>,
            fail_next_delete_for: HashSet<String>,
            fail_upsert_for: HashSet<String>,
            fail_fib_500: bool,
            stall_peer_upsert_ms: u64,
            deleted_iface: bool,
        }

        let state = Arc::new(tokio::sync::Mutex::new(MockState::default()));
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server_stop = Arc::new(AtomicBool::new(false));
        let server_stop_c = server_stop.clone();
        let state_c = state.clone();
        let upsert_entered = Arc::new(AtomicUsize::new(0));
        let upsert_entered_c = upsert_entered.clone();

        let server_task = tokio::spawn(async move {
            while !server_stop_c.load(Ordering::Relaxed) {
                let accept =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                let Ok(Ok((mut stream, _))) = accept else {
                    continue;
                };
                let state = state_c.clone();
                let upsert_entered = upsert_entered_c.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap();
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap().to_owned();
                    let path = parts.next().unwrap().to_owned();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_len {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(content_len);

                    let make_status = |st: &MockState| -> WgInterfaceStatusResponse {
                        WgInterfaceStatusResponse {
                            interface_id: "mh-kwg0".into(),
                            business_id: KWG_BUSINESS_ID.into(),
                            ifname: "mh-kwg0".into(),
                            listen_port: Some(51822),
                            mtu: st.iface_mtu,
                            addresses: st.iface_addrs.clone(),
                            desired_generation: st.iface_gen,
                            observed_generation: st.iface_gen,
                            condition: "ready".into(),
                            last_error: None,
                            routes_installed: st.peers.len(),
                            hard_stopped: false,
                            peers: st.peers.values().cloned().collect(),
                        }
                    };

                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/v1/health") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::HealthResponse {
                                status: "ok".into(),
                                node_id: "test-node".into(),
                                version: "0.9.0".into(),
                                protocol: fabric_client::PROTOCOL_VERSION.into(),
                                kernel_fastpath: true,
                                dataplane_name: "linux-kernel-wg".into(),
                                capabilities: fabric_client::DataplaneCapabilityStatus {
                                    kernel_wireguard: true,
                                    ..Default::default()
                                },
                                active_businesses: 1,
                                active_routes: 0,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                lease_id: "lease-1".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/heartbeat") => {
                            ("200 OK", br#"{"ok":true}"#.to_vec())
                        }
                        ("POST", "/v1/businesses/unregister") => {
                            ("200 OK", br#"{"ok":true}"#.to_vec())
                        }
                        ("GET", "/v1/quota/status") => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"no quota"}"#.to_vec(),
                        ),
                        ("GET", "/v1/routing/table") => {
                            let st = state.lock().await;
                            if st.fail_fib_500 {
                                (
                                    "500 Internal Server Error",
                                    br#"{"code":"internal","error":"transient fib failure"}"#.to_vec(),
                                )
                            } else {
                                (
                                    "404 Not Found",
                                    br#"{"code":"not_found","error":"no fib"}"#.to_vec(),
                                )
                            }
                        }
                        ("PUT", "/v1/wg/interfaces/mh-kwg0") => {
                            let req: UpsertWgInterfaceRequest =
                                serde_json::from_slice(&body).unwrap();
                            let mut st = state.lock().await;
                            st.iface_present = true;
                            st.iface_mtu = req.mtu;
                            st.iface_addrs = req.addresses;
                            st.iface_gen = req.generation;
                            ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                        }
                        ("GET", "/v1/wg/interfaces/mh-kwg0/stats") => {
                            let st = state.lock().await;
                            if !st.iface_present {
                                (
                                    "404 Not Found",
                                    br#"{"code":"not_found","error":"missing iface"}"#.to_vec(),
                                )
                            } else {
                                ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                            }
                        }
                        ("DELETE", "/v1/wg/interfaces/mh-kwg0") => {
                            let mut st = state.lock().await;
                            st.iface_present = false;
                            st.peers.clear();
                            st.deleted_iface = true;
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                    resource_id: "mh-kwg0".into(),
                                    removed: true,
                                })
                                .unwrap(),
                            )
                        }
                        ("PUT", p) if p.starts_with("/v1/wg/interfaces/mh-kwg0/peers/") => {
                            let peer_id =
                                p.trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/").to_owned();
                            let stall_ms = {
                                let st = state.lock().await;
                                st.stall_peer_upsert_ms
                            };
                            if stall_ms > 0 {
                                upsert_entered.fetch_add(1, Ordering::SeqCst);
                                tokio::time::sleep(Duration::from_millis(stall_ms)).await;
                            }
                            let req: UpsertWgPeerRequest = serde_json::from_slice(&body).unwrap();
                            let mut st = state.lock().await;
                            *st.upsert_peer_calls.entry(peer_id.clone()).or_insert(0) += 1;
                            if st.fail_upsert_for.contains(&peer_id) {
                                (
                                    "500 Internal Server Error",
                                    br#"{"code":"internal","error":"injected upsert fail"}"#.to_vec(),
                                )
                            } else {
                                st.peers.insert(
                                    peer_id.clone(),
                                    WgPeerStatsView {
                                        peer_id,
                                        public_key: req.public_key,
                                        endpoint: req.endpoint,
                                        allowed_ips: req.allowed_ips,
                                        last_handshake_unix: Some(now_unix_secs()),
                                        rx_bytes: 0,
                                        tx_bytes: 0,
                                        keepalive_secs: req.keepalive_secs,
                                    },
                                );
                                ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                            }
                        }
                        ("DELETE", p) if p.starts_with("/v1/wg/interfaces/mh-kwg0/peers/") => {
                            let peer_id =
                                p.trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/").to_owned();
                            let mut st = state.lock().await;
                            *st.delete_peer_calls.entry(peer_id.clone()).or_insert(0) += 1;
                            if st.fail_next_delete_for.remove(&peer_id) {
                                (
                                    "500 Internal Server Error",
                                    br#"{"code":"internal","error":"injected delete fail"}"#.to_vec(),
                                )
                            } else {
                                st.peers.remove(&peer_id);
                                (
                                    "200 OK",
                                    serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                        resource_id: peer_id,
                                        removed: true,
                                    })
                                    .unwrap(),
                                )
                            }
                        }
                        _ => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"unhandled"}"#.to_vec(),
                        ),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let p_a = sample_peer(
            "100.65.0.8",
            Some(&valid_pubkey(8)),
            Some(51822),
            Some("100.126.0.8"),
            vec!["203.0.113.8:41641"],
            vec![],
        );
        let p_a_id = kwg_peer_id(&p_a.node_id.to_hex());
        let p_b = sample_peer(
            "100.65.0.9",
            Some(&valid_pubkey(9)),
            Some(51822),
            Some("100.126.0.9"),
            vec!["203.0.113.9:41641"],
            vec![],
        );
        let p_b_id = kwg_peer_id(&p_b.node_id.to_hex());

        // Inject upsert failure for peer B so we verify fail-closed publishing.
        state.lock().await.fail_upsert_for.insert(p_b_id.clone());

        update_netmap("org-primary", "100.65.0.7", &[p_a.clone(), p_b.clone()]);

        let mut fabric_cfg = FabricClientConfig::for_socket(&sock_path);
        fabric_cfg.business_id = KWG_BUSINESS_ID.into();
        fabric_cfg.display_name = KWG_BUSINESS_DISPLAY_NAME.into();
        fabric_cfg.io_timeout = Duration::from_secs(12);
        let sup_cfg = KwgSupervisorConfig {
            data_dir: tmp.path().to_path_buf(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: DEFAULT_KWG_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(80),
            require_root_owner: false,
            publish_global: true,
        };
        let (_daemon_tx, daemon_rx) = watch::channel(false);
        let sup = start_with_config(sup_cfg, daemon_rx);

        // Wait until peer A is live-confirmed and published.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            Some((
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 7)),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 8)),
            ))
        );
        // Org scoping (Fix 8): secondary org NEVER resolves primary fast-lane peer.
        assert_eq!(
            active_peer_pair("org-secondary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            None
        );
        // Fail-closed publishing (Fix 4): peer B failed upsert -> MUST NOT be published!
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 9))),
            None
        );

        // Transient 500 on GET /v1/routing/table (Fix 3): retains last successful FIB, peer A stays active!
        state.lock().await.fail_fib_500 = true;
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_some(),
            "transient FIB fetch error must retain previous FIB state and keep active peer intact"
        );
        state.lock().await.fail_fib_500 = false;

        // Live-state drift reconciliation (Fix 4): drop peer A silently from mock `fabricd` stats
        // without changing netmap -> supervisor must detect missing kernel peer and re-upsert it!
        let upserts_before_drift = *state
            .lock()
            .await
            .upsert_peer_calls
            .get(&p_a_id)
            .unwrap_or(&0);
        state.lock().await.peers.remove(&p_a_id);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while *state
            .lock()
            .await
            .upsert_peer_calls
            .get(&p_a_id)
            .unwrap_or(&0)
            <= upserts_before_drift
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            *state
                .lock()
                .await
                .upsert_peer_calls
                .get(&p_a_id)
                .unwrap_or(&0)
                > upserts_before_drift,
            "missing peer in live fabricd stats must trigger automatic re-upsert"
        );

        // Failed deletion retry + withdraw-before-delete (Fix 4): fail 1st DELETE for peer A,
        // remove peer A from netmap -> active lookup withdraws immediately AND 2nd DELETE succeeds!
        state.lock().await.fail_next_delete_for.insert(p_a_id.clone());
        update_netmap("org-primary", "100.65.0.7", &[]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while (*state
            .lock()
            .await
            .delete_peer_calls
            .get(&p_a_id)
            .unwrap_or(&0)
            < 2
            || state.lock().await.peers.contains_key(&p_a_id))
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            None
        );
        assert!(
            *state
                .lock()
                .await
                .delete_peer_calls
                .get(&p_a_id)
                .unwrap_or(&0)
                >= 2,
            "failed peer deletion must be retried until confirmed removed"
        );
        assert!(!state.lock().await.peers.contains_key(&p_a_id));

        // Fix 5: clear_netmap_if_org ignores secondary org and clears primary immediately.
        update_netmap("org-primary", "100.65.0.7", &[p_a.clone()]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        clear_netmap_if_org("org-secondary");
        assert!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_some(),
            "secondary org teardown must not clear primary fast-lane state"
        );
        clear_netmap_if_org("org-primary");
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            None,
            "primary org teardown must invalidate active_peer_pair immediately"
        );
        assert!(advert_readiness().borrow().is_none());

        // Fix 7: interruptible reconcile + reserved shutdown teardown budget!
        // Stall peer upsert for 10s, trigger a peer upsert, wait until it enters the RPC,
        // then call `sup.shutdown().await` -> must cancel reconcile immediately, execute
        // `DELETE /v1/wg/interfaces/mh-kwg0`, and finish well under 2s!
        state.lock().await.fail_upsert_for.clear();
        state.lock().await.stall_peer_upsert_ms = 10_000;
        let before_entered = upsert_entered.load(Ordering::SeqCst);
        update_netmap("org-primary", "100.65.0.7", &[p_b]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while upsert_entered.load(Ordering::SeqCst) == before_entered
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            upsert_entered.load(Ordering::SeqCst) > before_entered,
            "reconcile must have entered the stalled peer upsert RPC"
        );

        let t_shut = tokio::time::Instant::now();
        sup.shutdown().await;
        let shut_elapsed = t_shut.elapsed();
        assert!(
            shut_elapsed < Duration::from_secs(2),
            "shutdown must cancel stalled peer RPC immediately instead of waiting 10s; took {shut_elapsed:?}"
        );
        assert!(
            state.lock().await.deleted_iface,
            "shutdown must still execute DELETE /v1/wg/interfaces/mh-kwg0 within teardown budget"
        );

        clear_netmap();
        server_stop.store(true, Ordering::Relaxed);
        let _ = server_task.await;
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn primary_runtime_guard_clears_matching_generation_and_preserves_newer_replacement() {
        let _guard = global_test_lock().lock().await;
        clear_netmap();

        let p = sample_peer(
            "100.65.0.8",
            Some(&valid_pubkey(8)),
            Some(51822),
            Some("100.126.0.8"),
            vec!["203.0.113.8:41641"],
            vec![],
        );

        let g1 = register_primary_runtime("org-primary");
        let rgen1 = g1.runtime_gen();
        update_netmap_for_gen("org-primary", rgen1, "100.65.0.7", std::slice::from_ref(&p));

        // Simulate active published state for org-primary.
        {
            let reg = global_registry();
            let mut active = reg.active.write().unwrap();
            active.ready = true;
            active.hard_stopped = false;
            active.primary_org_id = Some("org-primary".into());
            active.ifname = Some(DEFAULT_KWG_IFNAME.into());
            active.local_kwg_ip = Some(Ipv4Addr::new(100, 126, 0, 7));
            active.peers_by_overlay_ip.insert(
                Ipv4Addr::new(100, 65, 0, 8),
                SyncedPeerEntry {
                    peer_kwg_ip: Ipv4Addr::new(100, 126, 0, 8),
                    last_handshake_unix: Some(now_unix_secs()),
                    has_keepalive: true,
                },
            );
            reg.advert_tx.send_replace(Some(KwgFastlaneAdvert {
                pubkey: valid_pubkey(7),
                port: 51822,
                ip: "100.126.0.7".into(),
            }));
        }

        // Spawn replacement primary runtime generation 2 BEFORE gen 1 finishes exiting.
        // Advancing `primary_runtime_gen` MUST immediately clear gen 1's stale netmap
        // and active fast-lane state so gen 2 never inherits stale peers.
        let g2 = register_primary_runtime("org-primary");
        let rgen2 = g2.runtime_gen();
        assert!(rgen2 > rgen1);
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            None,
            "register_primary_runtime must immediately clear prior generation's active peers"
        );
        assert!(advert_readiness().borrow().is_none());
        assert!(global_registry().netmap.read().unwrap().peers.is_empty());

        // Gen 2 delivers its own netmap and becomes active.
        update_netmap_for_gen("org-primary", rgen2, "100.65.0.7", std::slice::from_ref(&p));
        {
            let reg = global_registry();
            let mut active = reg.active.write().unwrap();
            active.ready = true;
            active.hard_stopped = false;
            active.primary_org_id = Some("org-primary".into());
            active.ifname = Some(DEFAULT_KWG_IFNAME.into());
            active.local_kwg_ip = Some(Ipv4Addr::new(100, 126, 0, 7));
            active.peers_by_overlay_ip.insert(
                Ipv4Addr::new(100, 65, 0, 8),
                SyncedPeerEntry {
                    peer_kwg_ip: Ipv4Addr::new(100, 126, 0, 8),
                    last_handshake_unix: Some(now_unix_secs()),
                    has_keepalive: true,
                },
            );
            reg.advert_tx.send_replace(Some(KwgFastlaneAdvert {
                pubkey: valid_pubkey(7),
                port: 51822,
                ip: "100.126.0.7".into(),
            }));
        }

        // Dropping superseded guard g1 MUST NOT clear gen 2's netmap or active state!
        drop(g1);
        assert!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_some(),
            "dropping superseded primary runtime guard must not clobber newer replacement"
        );
        assert!(advert_readiness().borrow().is_some());

        // Stale update from rgen1 must also be ignored once rgen2 is active.
        update_netmap_for_gen("org-primary", rgen1, "100.65.0.99", &[]);
        {
            let nm = global_registry().netmap.read().unwrap();
            assert_eq!(nm.self_overlay_ip, Some(Ipv4Addr::new(100, 65, 0, 7)));
        }

        // Dropping active guard g2 (simulating independent TUN-reader exit) IMMEDIATELY clears state!
        drop(g2);
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            None
        );
        assert!(advert_readiness().borrow().is_none());
        assert!(global_registry().netmap.read().unwrap().org_id.is_none());

        clear_netmap();
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn failed_peer_replacement_deletes_old_endpoint_before_put_and_never_leaves_forbidden_endpoint()
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let _guard = global_test_lock().lock().await;
        clear_netmap();

        #[derive(Default)]
        struct ReplaceMock {
            peers: BTreeMap<String, WgPeerStatsView>,
            ops: Vec<String>,
            fib: Option<FabricCarrierRoutingTable>,
            fail_put_endpoint: Option<String>,
            fail_delete_once: bool,
        }

        let state = Arc::new(tokio::sync::Mutex::new(ReplaceMock::default()));
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd-replace.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_c = stop_srv.clone();
        let state_c = state.clone();

        let srv = tokio::spawn(async move {
            while !stop_srv_c.load(Ordering::Relaxed) {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
                else {
                    continue;
                };
                let state = state_c.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                    let mut lines = head.split("\r\n");
                    let mut parts = lines.next().unwrap().split_whitespace();
                    let method = parts.next().unwrap().to_owned();
                    let path = parts.next().unwrap().to_owned();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_len {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(content_len);

                    let make_status = |st: &ReplaceMock| WgInterfaceStatusResponse {
                        interface_id: "mh-kwg0".into(),
                        business_id: KWG_BUSINESS_ID.into(),
                        ifname: "mh-kwg0".into(),
                        listen_port: Some(51822),
                        mtu: Some(DEFAULT_KWG_MTU_DIRECT),
                        addresses: vec!["100.126.0.7/32".into()],
                        desired_generation: 1,
                        observed_generation: 1,
                        condition: "ready".into(),
                        last_error: None,
                        routes_installed: st.peers.len(),
                        hard_stopped: false,
                        peers: st.peers.values().cloned().collect(),
                    };

                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/v1/health") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::HealthResponse {
                                status: "ok".into(),
                                node_id: "po0-hk".into(),
                                version: "0.9.0".into(),
                                protocol: fabric_client::PROTOCOL_VERSION.into(),
                                kernel_fastpath: true,
                                dataplane_name: "linux-kernel-wg".into(),
                                capabilities: fabric_client::DataplaneCapabilityStatus {
                                    kernel_wireguard: true,
                                    ..Default::default()
                                },
                                active_businesses: 1,
                                active_routes: 0,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                lease_id: "lease-r".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/heartbeat")
                        | ("POST", "/v1/businesses/unregister") => {
                            ("200 OK", br#"{"ok":true}"#.to_vec())
                        }
                        ("GET", "/v1/quota/status") => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"none"}"#.to_vec(),
                        ),
                        ("GET", "/v1/routing/table") => {
                            let st = state.lock().await;
                            match &st.fib {
                                Some(tbl) => ("200 OK", serde_json::to_vec(tbl).unwrap()),
                                None => (
                                    "404 Not Found",
                                    br#"{"code":"not_found","error":"no fib"}"#.to_vec(),
                                ),
                            }
                        }
                        ("PUT", "/v1/wg/interfaces/mh-kwg0")
                        | ("GET", "/v1/wg/interfaces/mh-kwg0/stats") => {
                            let st = state.lock().await;
                            ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                        }
                        ("DELETE", "/v1/wg/interfaces/mh-kwg0") => {
                            let mut st = state.lock().await;
                            st.ops.push("DELETE_IFACE:mh-kwg0".into());
                            st.peers.clear();
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                    resource_id: "mh-kwg0".into(),
                                    removed: true,
                                })
                                .unwrap(),
                            )
                        }
                        ("DELETE", p) if p.starts_with("/v1/wg/interfaces/mh-kwg0/peers/") => {
                            let peer_id =
                                p.trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/").to_owned();
                            let mut st = state.lock().await;
                            if st.fail_delete_once {
                                st.fail_delete_once = false;
                                st.ops.push(format!("DELETE_FAIL:{peer_id}"));
                                (
                                    "500 Internal Server Error",
                                    br#"{"code":"internal","error":"delete fail"}"#.to_vec(),
                                )
                            } else {
                                st.ops.push(format!("DELETE_OK:{peer_id}"));
                                st.peers.remove(&peer_id);
                                (
                                    "200 OK",
                                    serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                        resource_id: peer_id,
                                        removed: true,
                                    })
                                    .unwrap(),
                                )
                            }
                        }
                        ("PUT", p) if p.starts_with("/v1/wg/interfaces/mh-kwg0/peers/") => {
                            let peer_id =
                                p.trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/").to_owned();
                            let req: UpsertWgPeerRequest = serde_json::from_slice(&body).unwrap();
                            let ep = req.endpoint.clone().unwrap_or_default();
                            let mut st = state.lock().await;
                            if st.fail_put_endpoint.as_deref() == Some(ep.as_str()) {
                                st.ops.push(format!("PUT_FAIL:{peer_id}:{ep}"));
                                (
                                    "500 Internal Server Error",
                                    br#"{"code":"internal","error":"put fail"}"#.to_vec(),
                                )
                            } else {
                                st.ops.push(format!("PUT_OK:{peer_id}:{ep}"));
                                st.peers.insert(
                                    peer_id.clone(),
                                    WgPeerStatsView {
                                        peer_id,
                                        public_key: req.public_key,
                                        endpoint: req.endpoint,
                                        allowed_ips: req.allowed_ips,
                                        last_handshake_unix: Some(now_unix_secs()),
                                        rx_bytes: 0,
                                        tx_bytes: 0,
                                        keepalive_secs: req.keepalive_secs,
                                    },
                                );
                                ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                            }
                        }
                        _ => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"unhandled"}"#.to_vec(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mk_fib = |allowed_ip: &str, forbidden_ip: Option<&str>, fib_gen: u64| {
            FabricCarrierRoutingTable {
                version: 1,
                generation: fib_gen,
                local_node_id: "po0-hk".into(),
                enforcement_mode: RoutingEnforcementMode::Enforce,
                authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                    peer_node_id: "po0-gz".into(),
                    display_name: "PO0 GZ".into(),
                    allowed_ips: vec![format!("{allowed_ip}/32")],
                    forbidden_ips: forbidden_ip
                        .map(|f| vec![format!("{f}/32")])
                        .unwrap_or_default(),
                    direction: Some(LinkDirection::Bidirectional),
                    scope: Some(NetworkScope::PrivateIntranet),
                    carrier_tier: fabric_client::CarrierTier::Tier1Cable,
                    carrier_name: "CCN".into(),
                    egress_if: Some("eth1".into()),
                    base_rtt_ms: Some(4.0),
                    priority: 10,
                    backup_only: false,
                    probe_addr: None,
                }],
                ..Default::default()
            }
        };

        // Initially authorize endpoint A (`10.42.2.114`).
        state.lock().await.fib = Some(mk_fib("10.42.2.114", None, 1));

        let peer = sample_peer(
            "100.65.0.8",
            Some(&valid_pubkey(8)),
            Some(51822),
            Some("100.126.0.8"),
            vec!["10.42.2.114:41641", "10.42.2.200:41641"],
            vec![],
        );
        let peer_id = kwg_peer_id(&peer.node_id.to_hex());
        update_netmap("org-primary", "100.65.0.7", std::slice::from_ref(&peer));

        let mut fabric_cfg = FabricClientConfig::for_socket(&sock_path);
        fabric_cfg.business_id = KWG_BUSINESS_ID.into();
        let sup_cfg = KwgSupervisorConfig {
            data_dir: tmp.path().to_path_buf(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: DEFAULT_KWG_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(60),
            require_root_owner: false,
            publish_global: true,
        };
        let (_tx, rx) = watch::channel(false);
        let sup = start_with_config(sup_cfg, rx);

        // Wait until endpoint A is installed and active.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            state
                .lock()
                .await
                .peers
                .get(&peer_id)
                .and_then(|p| p.endpoint.as_deref()),
            Some("10.42.2.114:51822")
        );

        // Switch FIB: endpoint A is now FORBIDDEN and endpoint B (`10.42.2.200`) is authorized.
        // Fail 1st DELETE AND fail PUT(B) to verify:
        //  1) PUT(B) is NOT attempted while DELETE fails;
        //  2) Once DELETE succeeds, PUT(B) runs and fails, leaving ZERO forbidden endpoint A in kernel!
        {
            let mut st = state.lock().await;
            st.fib = Some(mk_fib("10.42.2.200", Some("10.42.2.114"), 2));
            st.fail_delete_once = true;
            st.fail_put_endpoint = Some("10.42.2.200:51822".into());
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !state
            .lock()
            .await
            .ops
            .iter()
            .any(|o| o.starts_with("PUT_FAIL:"))
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let (ops, live_has_peer) = {
            let st = state.lock().await;
            (st.ops.clone(), st.peers.contains_key(&peer_id))
        };
        let idx_del_fail = ops
            .iter()
            .position(|o| o == &format!("DELETE_FAIL:{peer_id}"))
            .expect("saw first pre-replacement peer DELETE fail");
        let idx_iface_del = ops
            .iter()
            .position(|o| o == "DELETE_IFACE:mh-kwg0")
            .expect("failed pre-replacement peer DELETE must immediately escalate to DELETE /v1/wg/interfaces/mh-kwg0");
        let idx_put_fail = ops
            .iter()
            .position(|o| o == &format!("PUT_FAIL:{peer_id}:10.42.2.200:51822"))
            .expect("saw replacement PUT attempt after fail-closed teardown & recreate");
        assert!(
            idx_del_fail < idx_iface_del && idx_iface_del < idx_put_fail,
            "failed pre-replacement peer DELETE must immediately tear down mh-kwg0 before any replacement PUT: {ops:?}"
        );
        assert!(
            !live_has_peer,
            "forbidden endpoint A must NOT remain installed when replacement PUT(B) fails"
        );
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            None,
            "failed replacement peer must stay withdrawn from active_peer_pair"
        );

        assert!(sup.shutdown().await);
        clear_netmap();
        stop_srv.store(true, Ordering::Relaxed);
        let _ = srv.await;
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn multihop_route_target_change_failure_never_reuses_obsolete_loopback_listener() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let _guard = global_test_lock().lock().await;
        clear_netmap();

        #[derive(Default)]
        struct MultihopMock {
            peers: BTreeMap<String, WgPeerStatsView>,
            routes: Vec<fabric_client::ListedFabricRoute>,
            fib: Option<FabricCarrierRoutingTable>,
            fail_register_target: Option<String>,
            saw_failed_register: bool,
        }

        let state = Arc::new(tokio::sync::Mutex::new(MultihopMock::default()));
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd-multihop.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_c = stop_srv.clone();
        let state_c = state.clone();

        let srv = tokio::spawn(async move {
            while !stop_srv_c.load(Ordering::Relaxed) {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
                else {
                    continue;
                };
                let state = state_c.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                    let mut lines = head.split("\r\n");
                    let mut parts = lines.next().unwrap().split_whitespace();
                    let method = parts.next().unwrap().to_owned();
                    let path = parts.next().unwrap().to_owned();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_len {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(content_len);

                    let make_status = |st: &MultihopMock| WgInterfaceStatusResponse {
                        interface_id: "mh-kwg0".into(),
                        business_id: KWG_BUSINESS_ID.into(),
                        ifname: "mh-kwg0".into(),
                        listen_port: Some(51822),
                        mtu: Some(1360),
                        addresses: vec!["100.126.0.7/32".into()],
                        desired_generation: 1,
                        observed_generation: 1,
                        condition: "ready".into(),
                        last_error: None,
                        routes_installed: st.peers.len(),
                        hard_stopped: false,
                        peers: st.peers.values().cloned().collect(),
                    };

                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/v1/health") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::HealthResponse {
                                status: "ok".into(),
                                node_id: "po0-hk".into(),
                                version: "0.9.0".into(),
                                protocol: fabric_client::PROTOCOL_VERSION.into(),
                                kernel_fastpath: true,
                                dataplane_name: "linux-kernel-wg".into(),
                                capabilities: fabric_client::DataplaneCapabilityStatus {
                                    kernel_wireguard: true,
                                    ..Default::default()
                                },
                                active_businesses: 1,
                                active_routes: 0,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                lease_id: "lease-mh".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/heartbeat")
                        | ("POST", "/v1/businesses/unregister") => {
                            ("200 OK", br#"{"ok":true}"#.to_vec())
                        }
                        ("GET", "/v1/quota/status") => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"none"}"#.to_vec(),
                        ),
                        ("GET", "/v1/routing/table") => {
                            let st = state.lock().await;
                            match &st.fib {
                                Some(tbl) => ("200 OK", serde_json::to_vec(tbl).unwrap()),
                                None => (
                                    "404 Not Found",
                                    br#"{"code":"not_found","error":"no fib"}"#.to_vec(),
                                ),
                            }
                        }
                        ("GET", "/v1/routes") => {
                            let st = state.lock().await;
                            ("200 OK", serde_json::to_vec(&st.routes).unwrap())
                        }
                        ("POST", "/v1/routes/register") => {
                            let req: RegisterRouteRequest = serde_json::from_slice(&body).unwrap();
                            let mut st = state.lock().await;
                            if st.fail_register_target.as_deref() == Some(req.target_addr.as_str())
                            {
                                st.saw_failed_register = true;
                                (
                                    "500 Internal Server Error",
                                    br#"{"code":"internal","error":"route register failed"}"#.to_vec(),
                                )
                            } else {
                                st.routes.retain(|r| r.route_id != req.route_id);
                                st.routes.push(fabric_client::ListedFabricRoute {
                                    route_id: req.route_id.clone(),
                                    business_id: req.business_id.clone(),
                                    protocol: req.protocol,
                                    target_node_id: req.target_node_id.clone(),
                                    target_addr: req.target_addr.clone(),
                                    persistent: false,
                                });
                                (
                                    "200 OK",
                                    serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                        route_id: req.route_id,
                                        local_listen_addr: SocketAddr::new(
                                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                                            42123,
                                        ),
                                        next_hop_addr: "203.0.113.50:443".into(),
                                        effective_chain: vec![
                                            "po0-hk".into(),
                                            "datawave-hk".into(),
                                            "ruvds-fra".into(),
                                        ],
                                        kernel_fastpath: true,
                                        direction: req.link_direction,
                                        scope: req.network_scope,
                                    })
                                    .unwrap(),
                                )
                            }
                        }
                        ("DELETE", p) if p.starts_with("/v1/routes/") => {
                            let rid = p.trim_start_matches("/v1/routes/").to_owned();
                            state.lock().await.routes.retain(|r| r.route_id != rid);
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::UnregisterRouteResponse {
                                    route_id: rid,
                                    removed: true,
                                })
                                .unwrap(),
                            )
                        }
                        ("PUT", "/v1/wg/interfaces/mh-kwg0")
                        | ("GET", "/v1/wg/interfaces/mh-kwg0/stats") => {
                            let st = state.lock().await;
                            ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                        }
                        ("DELETE", "/v1/wg/interfaces/mh-kwg0") => {
                            state.lock().await.peers.clear();
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                    resource_id: "mh-kwg0".into(),
                                    removed: true,
                                })
                                .unwrap(),
                            )
                        }
                        ("PUT", p) if p.starts_with("/v1/wg/interfaces/mh-kwg0/peers/") => {
                            let peer_id =
                                p.trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/").to_owned();
                            let req: UpsertWgPeerRequest = serde_json::from_slice(&body).unwrap();
                            let mut st = state.lock().await;
                            st.peers.insert(
                                peer_id.clone(),
                                WgPeerStatsView {
                                    peer_id,
                                    public_key: req.public_key,
                                    endpoint: req.endpoint,
                                    allowed_ips: req.allowed_ips,
                                    last_handshake_unix: Some(now_unix_secs()),
                                    rx_bytes: 0,
                                    tx_bytes: 0,
                                    keepalive_secs: req.keepalive_secs,
                                },
                            );
                            ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                        }
                        ("DELETE", p) if p.starts_with("/v1/wg/interfaces/mh-kwg0/peers/") => {
                            let peer_id =
                                p.trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/").to_owned();
                            state.lock().await.peers.remove(&peer_id);
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                    resource_id: peer_id,
                                    removed: true,
                                })
                                .unwrap(),
                            )
                        }
                        _ => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"unhandled"}"#.to_vec(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mk_multihop_fib = |dst_ip: &str, fib_gen: u64| {
            let mut tbl = FabricCarrierRoutingTable {
                version: 1,
                generation: fib_gen,
                local_node_id: "po0-hk".into(),
                enforcement_mode: RoutingEnforcementMode::Advisory,
                known_backbone_ips: vec![format!("{dst_ip}/32")],
                ..Default::default()
            };
            tbl.fib.insert(
                "ruvds-fra".into(),
                fabric_client::FibEntry {
                    dst_node_id: "ruvds-fra".into(),
                    dst_ips: vec![format!("{dst_ip}/32")],
                    primary: Some(fabric_client::FibPath {
                        next_hop_node_id: "datawave-hk".into(),
                        next_hop_ip: "203.0.113.50".into(),
                        full_chain: vec![
                            "po0-hk".into(),
                            "datawave-hk".into(),
                            "ruvds-fra".into(),
                        ],
                        healthy: true,
                        ..Default::default()
                    }),
                    backups: vec![],
                },
            );
            tbl
        };

        state.lock().await.fib = Some(mk_multihop_fib("198.51.100.20", 1));
        let mut peer = sample_peer(
            "100.65.0.12",
            Some(&valid_pubkey(12)),
            Some(51822),
            Some("100.126.0.12"),
            vec!["198.51.100.20:41641"],
            vec![],
        );
        let peer_id = kwg_peer_id(&peer.node_id.to_hex());
        update_netmap("org-primary", "100.65.0.7", std::slice::from_ref(&peer));

        let mut fabric_cfg = FabricClientConfig::for_socket(&sock_path);
        fabric_cfg.business_id = KWG_BUSINESS_ID.into();
        let sup_cfg = KwgSupervisorConfig {
            data_dir: tmp.path().to_path_buf(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: DEFAULT_KWG_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(60),
            require_root_owner: false,
            publish_global: true,
        };
        let (_tx, rx) = watch::channel(false);
        let sup = start_with_config(sup_cfg, rx);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 12))).is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            state
                .lock()
                .await
                .peers
                .get(&peer_id)
                .and_then(|p| p.endpoint.as_deref()),
            Some("127.0.0.1:42123")
        );

        // Change peer target IP from .20 to .21 AND fail route registration for .21.
        // Supervisor MUST NOT keep pointing WG peer at obsolete `127.0.0.1:42123`!
        {
            let mut st = state.lock().await;
            st.fib = Some(mk_multihop_fib("198.51.100.21", 2));
            st.fail_register_target = Some("198.51.100.21:51822".into());
        }
        peer.lan_endpoints = vec!["198.51.100.21:41641".into()];
        update_netmap("org-primary", "100.65.0.7", std::slice::from_ref(&peer));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while (!state.lock().await.saw_failed_register
            || state.lock().await.peers.contains_key(&peer_id))
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(state.lock().await.saw_failed_register);
        assert!(
            !state.lock().await.peers.contains_key(&peer_id),
            "obsolete multihop loopback listener must NOT be retained when target route update fails"
        );
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 12))),
            None
        );

        assert!(sup.shutdown().await);
        clear_netmap();
        stop_srv.store(true, Ordering::Relaxed);
        let _ = srv.await;
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn shutdown_cancels_stalled_heartbeat_recovery_holding_op_lock_and_deletes_mh_kwg0() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let _guard = global_test_lock().lock().await;
        clear_netmap();

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd-hb-stall.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_c = stop_srv.clone();
        let register_count = Arc::new(AtomicUsize::new(0));
        let register_count_c = register_count.clone();
        let recovery_entered = Arc::new(AtomicBool::new(false));
        let recovery_entered_c = recovery_entered.clone();
        let deleted_iface = Arc::new(AtomicBool::new(false));
        let deleted_iface_c = deleted_iface.clone();
        let trigger_lease_loss = Arc::new(AtomicBool::new(false));
        let trigger_lease_loss_c = trigger_lease_loss.clone();

        let srv = tokio::spawn(async move {
            while !stop_srv_c.load(Ordering::Relaxed) {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
                else {
                    continue;
                };
                let register_count = register_count_c.clone();
                let recovery_entered = recovery_entered_c.clone();
                let deleted_iface = deleted_iface_c.clone();
                let trigger_lease_loss = trigger_lease_loss_c.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                    let mut lines = head.split("\r\n");
                    let mut parts = lines.next().unwrap().split_whitespace();
                    let method = parts.next().unwrap().to_owned();
                    let path = parts.next().unwrap().to_owned();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_len {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }

                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/v1/health") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::HealthResponse {
                                status: "ok".into(),
                                node_id: "hb-test".into(),
                                version: "0.9.0".into(),
                                protocol: fabric_client::PROTOCOL_VERSION.into(),
                                kernel_fastpath: true,
                                dataplane_name: "linux-kernel-wg".into(),
                                capabilities: fabric_client::DataplaneCapabilityStatus {
                                    kernel_wireguard: true,
                                    ..Default::default()
                                },
                                active_businesses: 1,
                                active_routes: 0,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => {
                            let n = register_count.fetch_add(1, Ordering::SeqCst);
                            if n >= 1 && trigger_lease_loss.load(Ordering::SeqCst) {
                                // Heartbeat recovery now holds `op_lock` and stalls for 10s!
                                recovery_entered.store(true, Ordering::SeqCst);
                                tokio::time::sleep(Duration::from_secs(10)).await;
                            }
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                    lease_id: format!("lease-{n}"),
                                    ttl_secs: 60,
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/businesses/heartbeat") => {
                            if trigger_lease_loss.load(Ordering::SeqCst) {
                                // 404 business_not_found forces `heartbeat_once_inner` into lease-loss recovery under `op_lock`!
                                (
                                    "404 Not Found",
                                    br#"{"code":"business_not_found","error":"lease expired"}"#.to_vec(),
                                )
                            } else {
                                (
                                    "200 OK",
                                    serde_json::to_vec(&fabric_client::HeartbeatResponse {
                                        lease_id: "lease-0".into(),
                                        ttl_secs: 60,
                                        active_routes: 0,
                                    })
                                    .unwrap(),
                                )
                            }
                        }
                        ("POST", "/v1/businesses/unregister") => {
                            ("200 OK", br#"{"ok":true}"#.to_vec())
                        }
                        ("GET", "/v1/quota/status") | ("GET", "/v1/routing/table") => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"none"}"#.to_vec(),
                        ),
                        ("PUT", "/v1/wg/interfaces/mh-kwg0")
                        | ("GET", "/v1/wg/interfaces/mh-kwg0/stats") => (
                            "200 OK",
                            serde_json::to_vec(&WgInterfaceStatusResponse {
                                interface_id: "mh-kwg0".into(),
                                business_id: KWG_BUSINESS_ID.into(),
                                ifname: "mh-kwg0".into(),
                                listen_port: Some(51822),
                                mtu: Some(DEFAULT_KWG_MTU_DIRECT),
                                addresses: vec!["100.126.0.7/32".into()],
                                desired_generation: 1,
                                observed_generation: 1,
                                condition: "ready".into(),
                                last_error: None,
                                routes_installed: 0,
                                hard_stopped: false,
                                peers: vec![],
                            })
                            .unwrap(),
                        ),
                        ("DELETE", "/v1/wg/interfaces/mh-kwg0") => {
                            deleted_iface.store(true, Ordering::SeqCst);
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                    resource_id: "mh-kwg0".into(),
                                    removed: true,
                                })
                                .unwrap(),
                            )
                        }
                        _ => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"unhandled"}"#.to_vec(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        update_netmap("org-primary", "100.65.0.7", &[]);

        let mut fabric_cfg = FabricClientConfig::for_socket(&sock_path);
        fabric_cfg.business_id = KWG_BUSINESS_ID.into();
        fabric_cfg.io_timeout = Duration::from_secs(12);
        fabric_cfg.heartbeat_interval_override = Some(Duration::from_millis(50));
        let sup_cfg = KwgSupervisorConfig {
            data_dir: tmp.path().to_path_buf(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: DEFAULT_KWG_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_secs(30),
            require_root_owner: false,
            publish_global: true,
        };
        let (_tx, rx) = watch::channel(false);
        let sup = start_with_config(sup_cfg, rx);

        // Wait for initial `mh-kwg0` readiness, then trigger heartbeat lease-loss recovery holding `op_lock`.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while advert_readiness().borrow().is_none() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(advert_readiness().borrow().is_some());

        trigger_lease_loss.store(true, Ordering::SeqCst);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !recovery_entered.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            recovery_entered.load(Ordering::SeqCst),
            "heartbeat recovery must be actively stalled inside op_lock"
        );

        let started = tokio::time::Instant::now();
        let clean = sup.shutdown().await;
        let elapsed = started.elapsed();
        assert!(
            clean,
            "shutdown must return true after cancelling stalled heartbeat recovery and deleting mh-kwg0"
        );
        assert!(
            deleted_iface.load(Ordering::SeqCst),
            "DELETE /v1/wg/interfaces/mh-kwg0 must be delivered without op_lock starvation"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "shutdown must not wait 10s on stalled heartbeat recovery; took {elapsed:?}"
        );

        clear_netmap();
        stop_srv.store(true, Ordering::Relaxed);
        let _ = srv.await;
    }

    #[test]
    fn planner_disables_kwg_when_legacy_peer_owns_derived_local_kwg_ip() {
        let local_ov = Ipv4Addr::new(100, 65, 0, 7);
        let local_kwg = derive_kwg_ipv4(local_ov).unwrap();
        assert_eq!(local_kwg, Ipv4Addr::new(100, 126, 0, 7));

        let normal_peer = sample_peer(
            "100.65.0.8",
            Some(&valid_pubkey(8)),
            Some(51822),
            Some("100.126.0.8"),
            vec!["198.51.100.8:41641"],
            vec![],
        );
        let legacy_colliding_peer = sample_peer(
            "100.126.0.7",
            None,
            None,
            None,
            vec!["198.51.100.77:41641"],
            vec![],
        );

        assert!(!local_kwg_ip_collides_with_peer(
            local_kwg,
            std::slice::from_ref(&normal_peer)
        ));
        assert!(local_kwg_ip_collides_with_peer(
            local_kwg,
            &[normal_peer.clone(), legacy_colliding_peer.clone()]
        ));

        let (planned, _) = plan_kwg_peers(
            local_ov,
            &[normal_peer, legacy_colliding_peer],
            None,
            KWG_BUSINESS_ID,
        );
        assert!(
            planned.is_empty(),
            "KWG must be disabled locally whenever a legacy peer owns derived local 100.126.x.y"
        );
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn shutdown_during_reconnect_backoff_performs_oneshot_delete_when_iface_installed() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let _guard = global_test_lock().lock().await;
        clear_netmap();

        let drop_stats_once = Arc::new(AtomicBool::new(false));
        let reject_health_while_backoff = Arc::new(AtomicBool::new(false));
        let entered_backoff = Arc::new(AtomicBool::new(false));
        let deleted_iface = Arc::new(AtomicBool::new(false));

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd-backoff-shutdown.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));

        let stop_srv_c = stop_srv.clone();
        let drop_stats_c = drop_stats_once.clone();
        let reject_health_c = reject_health_while_backoff.clone();
        let entered_backoff_c = entered_backoff.clone();
        let deleted_iface_c = deleted_iface.clone();

        let srv = tokio::spawn(async move {
            while !stop_srv_c.load(Ordering::Relaxed) {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(40), listener.accept()).await
                else {
                    continue;
                };
                let drop_stats = drop_stats_c.clone();
                let reject_health = reject_health_c.clone();
                let entered_backoff = entered_backoff_c.clone();
                let deleted_iface = deleted_iface_c.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                    let mut parts = head.split("\r\n").next().unwrap().split_whitespace();
                    let method = parts.next().unwrap().to_owned();
                    let path = parts.next().unwrap().to_owned();

                    let ready_resp = serde_json::to_vec(&WgInterfaceStatusResponse {
                        interface_id: "mh-kwg0".into(),
                        business_id: KWG_BUSINESS_ID.into(),
                        ifname: "mh-kwg0".into(),
                        listen_port: Some(51822),
                        mtu: Some(DEFAULT_KWG_MTU_DIRECT),
                        addresses: vec!["100.126.0.7/32".into()],
                        desired_generation: 1,
                        observed_generation: 1,
                        condition: "ready".into(),
                        last_error: None,
                        routes_installed: 0,
                        hard_stopped: false,
                        peers: vec![],
                    })
                    .unwrap();

                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/v1/health") => {
                            if reject_health.load(Ordering::SeqCst) {
                                entered_backoff.store(true, Ordering::SeqCst);
                                // Drop abruptly so `detect_and_connect` fails and enters backoff sleep.
                                drop(stream);
                                return;
                            }
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::HealthResponse {
                                    status: "ok".into(),
                                    node_id: "po0-hk".into(),
                                    version: "0.9.0".into(),
                                    protocol: fabric_client::PROTOCOL_VERSION.into(),
                                    kernel_fastpath: true,
                                    dataplane_name: "linux-kernel-wg".into(),
                                    capabilities: fabric_client::DataplaneCapabilityStatus {
                                        kernel_wireguard: true,
                                        ..Default::default()
                                    },
                                    active_businesses: 1,
                                    active_routes: 0,
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/businesses/register") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                lease_id: "lease-bo".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/heartbeat") => (
                            "200 OK",
                            serde_json::to_vec(&fabric_client::HeartbeatResponse {
                                lease_id: "lease-bo".into(),
                                ttl_secs: 60,
                                active_routes: 0,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/unregister") => {
                            ("200 OK", br#"{"ok":true}"#.to_vec())
                        }
                        ("GET", "/v1/quota/status") | ("GET", "/v1/routing/table") => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"none"}"#.to_vec(),
                        ),
                        ("GET", "/v1/routes") => ("200 OK", b"[]".to_vec()),
                        ("PUT", "/v1/wg/interfaces/mh-kwg0") => ("200 OK", ready_resp),
                        ("GET", "/v1/wg/interfaces/mh-kwg0/stats") => {
                            if drop_stats.swap(false, Ordering::SeqCst) {
                                // Simulate fabricd UDS drop -> supervisor resets `active_client = None`.
                                drop(stream);
                                return;
                            }
                            ("200 OK", ready_resp)
                        }
                        ("DELETE", "/v1/wg/interfaces/mh-kwg0") => {
                            deleted_iface.store(true, Ordering::SeqCst);
                            (
                                "200 OK",
                                serde_json::to_vec(&fabric_client::DeleteResourceResponse {
                                    resource_id: "mh-kwg0".into(),
                                    removed: true,
                                })
                                .unwrap(),
                            )
                        }
                        _ => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"unhandled"}"#.to_vec(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        update_netmap("org-primary", "100.65.0.7", &[]);

        let mut fabric_cfg = FabricClientConfig::for_socket(&sock_path);
        fabric_cfg.business_id = KWG_BUSINESS_ID.into();
        let sup_cfg = KwgSupervisorConfig {
            data_dir: tmp.path().to_path_buf(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: DEFAULT_KWG_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(60),
            require_root_owner: false,
            publish_global: true,
        };
        let (_tx, rx) = watch::channel(false);
        let sup = start_with_config(sup_cfg, rx);

        // Wait until `mh-kwg0` is installed and ready.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while advert_readiness().borrow().is_none() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(advert_readiness().borrow().is_some());

        // Trigger stats IO drop + health rejection so supervisor resets `active_client = None`
        // and parks in reconnect backoff (`CONNECT_RETRY_BASE = 2s`).
        reject_health_while_backoff.store(true, Ordering::SeqCst);
        drop_stats_once.store(true, Ordering::SeqCst);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !entered_backoff.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(entered_backoff.load(Ordering::SeqCst));
        assert!(advert_readiness().borrow().is_none());

        // Allow fabricd `/v1/health` again and shut down while supervisor is in backoff (`active_client.is_none()`):
        // one-shot reconnect MUST still issue `DELETE /v1/wg/interfaces/mh-kwg0` cleanly!
        reject_health_while_backoff.store(false, Ordering::SeqCst);
        assert!(
            sup.shutdown().await,
            "shutdown during reconnect backoff must perform one-shot DELETE and return true"
        );
        assert!(
            deleted_iface.load(Ordering::SeqCst),
            "one-shot shutdown reconnect must send DELETE /v1/wg/interfaces/mh-kwg0"
        );

        clear_netmap();
        stop_srv.store(true, Ordering::Relaxed);
        let _ = srv.await;
    }
}
