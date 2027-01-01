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
/// Maximum number of `/32` `allowed_ips` attached to a single kernel WireGuard peer
/// (1 for the direct peer itself plus up to 255 multi-hop Carrier FIB L3 destinations).
pub const MAX_KWG_PEER_ALLOWED_IPS: usize = 256;
/// Fixed UDP port bound strictly to `local_kwg_ip` (`100.126.x.y`, NEVER `0.0.0.0`)
/// for bidirectional end-to-end reachability probes of multi-hop KWG L3 peers.
pub const KWG_MULTIHOP_PROBE_PORT: u16 = 51823;
/// Per-peer timeout for one bidirectional multi-hop KWG UDP probe.
pub const KWG_MULTIHOP_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Freshness TTL (seconds) for a verified bidirectional multi-hop KWG probe.
pub const KWG_MULTIHOP_PROBE_TTL_SECS: u64 = 45;
/// Consecutive probe failures that immediately demote a multi-hop KWG peer.
pub const KWG_MULTIHOP_PROBE_MAX_FAILURES: u32 = 2;
/// Fixed 28-byte wire magic for multi-hop probe request:
/// `b"MHKWGPP1" (8B) || sender_kwg_ip (4B) || nonce (16B)`.
pub const KWG_MULTIHOP_PROBE_REQ_MAGIC: &[u8; 8] = b"MHKWGPP1";
/// Fixed 28-byte wire magic for multi-hop probe reply:
/// `b"MHKWGPR1" (8B) || responder_kwg_ip (4B) || nonce (16B)`.
pub const KWG_MULTIHOP_PROBE_REP_MAGIC: &[u8; 8] = b"MHKWGPR1";
/// Exact length in bytes of a multi-hop KWG UDP probe request/reply packet.
pub const KWG_MULTIHOP_PROBE_LEN: usize = 28;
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
    /// `true` when reached via multi-hop L3 kernel forwarding through a direct
    /// next-hop peer `N`; requires BOTH a live fresh WireGuard handshake on `N`
    /// AND a fresh bidirectional end-to-end UDP probe confirmation.
    is_multihop: bool,
    /// Last Unix timestamp when an end-to-end bidirectional UDP probe succeeded
    /// for `(D.peer_id, D.kwg_ip, N.node_id)` (`None` for direct 1-hop peers).
    multihop_confirmed_unix: Option<u64>,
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
    /// External-Access Zero-Trust Containment (`DeviceTrust::ReceiveOnly`):
    /// when `true`, completely exclude this host from `mh-kwg0` fast-lane.
    self_receive_only: bool,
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
            guard.self_receive_only = false;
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
    /// Monotonic generation bumped whenever usable active fast-lane peer availability
    /// changes (ready/inactive, local KWG IP, org key, or any peer's usable `100.126.x.y`
    /// mapping), even when the local `KwgFastlaneAdvert` itself did not change (`P1-R2-5`).
    peers_gen_tx: watch::Sender<u64>,
    active: RwLock<ActiveFastlaneState>,
    netmap: RwLock<NetmapSnapshotInput>,
    active_supervisor: RwLock<Option<Arc<KwgFastlaneSupervisor>>>,
    wake: Notify,
}

impl GlobalKwgRegistry {
    fn new() -> Self {
        let (advert_tx, _rx) = watch::channel(None);
        let (peers_gen_tx, _prx) = watch::channel(0u64);
        Self {
            advert_tx,
            peers_gen_tx,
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

/// Subscribe to live changes in verified `mh-kwg0` fast-lane peer availability (`P1-R2-5`).
/// Fires whenever `mh-kwg0` transitions ready/inactive OR any peer's active `100.126.x.y`
/// availability changes.
pub fn active_peers_readiness() -> watch::Receiver<u64> {
    global_registry().peers_gen_tx.subscribe()
}

fn active_peer_mapping_snapshot(
    state: &ActiveFastlaneState,
    now_unix: u64,
) -> (
    bool,
    bool,
    Option<String>,
    Option<Ipv4Addr>,
    BTreeMap<Ipv4Addr, Ipv4Addr>,
) {
    let mut usable = BTreeMap::new();
    if state.ready
        && !state.hard_stopped
        && let Some(local_kwg) = state.local_kwg_ip.filter(|ip| is_valid_kwg_ipv4(*ip))
    {
        for (&overlay_ip, entry) in &state.peers_by_overlay_ip {
            if !is_valid_kwg_ipv4(entry.peer_kwg_ip) || entry.peer_kwg_ip == local_kwg {
                continue;
            }
            let handshake_usable = match entry.last_handshake_unix {
                Some(ts) if ts > 0 => now_unix.saturating_sub(ts) <= KWG_HANDSHAKE_FRESH_SECS,
                _ => !entry.is_multihop && entry.has_keepalive,
            };
            if !handshake_usable {
                continue;
            }
            if entry.is_multihop
                && !entry.multihop_confirmed_unix.is_some_and(|ts| {
                    ts > 0 && now_unix.saturating_sub(ts) <= KWG_MULTIHOP_PROBE_TTL_SECS
                })
            {
                continue;
            }
            usable.insert(overlay_ip, entry.peer_kwg_ip);
        }
    }
    (
        state.ready,
        state.hard_stopped,
        state.primary_org_id.clone(),
        state.local_kwg_ip,
        usable,
    )
}

/// Deliver the primary org's latest authoritative netmap snapshot (`org_id`,
/// `self_ip`, and shaped `peers`) to the kernel WG fast-lane supervisor and wake
/// reconciliation.
pub fn update_netmap(org_id: &str, self_ip: &str, peers: &[NetmapPeer]) {
    update_netmap_with_containment(org_id, self_ip, false, peers);
}

/// Containment-aware variant of [`update_netmap`] propagating
/// `OverlayNetworkInfo::self_receive_only`.
pub fn update_netmap_with_containment(
    org_id: &str,
    self_ip: &str,
    self_receive_only: bool,
    peers: &[NetmapPeer],
) {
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
        guard.self_receive_only = self_receive_only;
        if self_receive_only {
            guard.peers.clear();
        } else {
            guard.peers = peers.to_vec();
        }
    }
    if self_receive_only {
        publish_inactive_state(false);
        reg.wake.notify_waiters();
    } else {
        withdraw_reply_only_active_peers(trimmed_org, peers);
        reg.wake.notify_one();
    }
}

/// Generation-guarded variant of [`update_netmap_with_containment`] used by
/// primary overlay runtimes so an older exiting runtime cannot overwrite a
/// newer replacement.
pub fn update_netmap_for_gen(
    org_id: &str,
    runtime_gen: u64,
    self_ip: &str,
    self_receive_only: bool,
    peers: &[NetmapPeer],
) {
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
        guard.self_receive_only = self_receive_only;
        if self_receive_only {
            guard.peers.clear();
        } else {
            guard.peers = peers.to_vec();
        }
    }
    if self_receive_only {
        publish_inactive_state(false);
        reg.wake.notify_waiters();
    } else {
        withdraw_reply_only_active_peers(trimmed_org, peers);
        reg.wake.notify_one();
    }
}

/// Immediately withdraw any peer marked `reply_only_peer == true` from the
/// active fast-lane lookup table before async `fabricd` peer deletion completes.
fn withdraw_reply_only_active_peers(org_id: &str, peers: &[NetmapPeer]) {
    let reply_only_ips: HashSet<Ipv4Addr> = peers
        .iter()
        .filter(|p| p.reply_only_peer)
        .filter_map(|p| p.overlay_ip.trim().parse::<Ipv4Addr>().ok())
        .collect();
    if reply_only_ips.is_empty() {
        return;
    }
    let reg = global_registry();
    let now_unix = now_unix_secs();
    let changed = {
        let mut guard = reg.active.write().unwrap_or_else(|e| e.into_inner());
        let before = active_peer_mapping_snapshot(&guard, now_unix);
        if guard.primary_org_id.as_deref() == Some(org_id) {
            guard
                .peers_by_overlay_ip
                .retain(|ip, _| !reply_only_ips.contains(ip));
        }
        before != active_peer_mapping_snapshot(&guard, now_unix)
    };
    if changed {
        reg.peers_gen_tx.send_modify(|g| *g = g.wrapping_add(1));
    }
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
        guard.self_receive_only = false;
        guard.peers.clear();
    }
    publish_inactive_state(false);
    reg.wake.notify_waiters();
}

/// Immediately engage host-wide receive-only containment on the KWG fast-lane
/// supervisor, clearing active peers/advertisement and waking reconciliation to
/// tear down `mh-kwg0` fail-closed.
pub fn engage_receive_only_containment() {
    let reg = global_registry();
    {
        let mut guard = reg.netmap.write().unwrap_or_else(|e| e.into_inner());
        guard.generation = guard.generation.saturating_add(1);
        guard.self_receive_only = true;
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
            guard.self_receive_only = false;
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
            guard.self_receive_only = false;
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
        _ => !entry.is_multihop && entry.has_keepalive,
    };
    if !handshake_usable {
        return None;
    }
    if entry.is_multihop {
        let probe_fresh = entry
            .multihop_confirmed_unix
            .is_some_and(|ts| ts > 0 && now_unix.saturating_sub(ts) <= KWG_MULTIHOP_PROBE_TTL_SECS);
        if !probe_fresh {
            return None;
        }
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

#[cfg(test)]
#[derive(Clone)]
pub struct TestMultihopProbeFn(
    pub Arc<dyn Fn(Ipv4Addr, &str, Ipv4Addr, &str) -> bool + Send + Sync>,
);

#[cfg(test)]
impl std::fmt::Debug for TestMultihopProbeFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestMultihopProbeFn(..)")
    }
}

/// Runtime configuration for the kernel WireGuard fast-lane supervisor.
#[derive(Debug, Clone)]
pub struct KwgSupervisorConfig {
    pub data_dir: PathBuf,
    pub ifname: String,
    pub listen_port: u16,
    /// UDP port bound strictly to `local_kwg_ip` (`100.126.x.y`) for bidirectional
    /// multi-hop KWG reachability probes (default [`KWG_MULTIHOP_PROBE_PORT`]).
    pub multihop_probe_port: u16,
    pub mtu_override: Option<u32>,
    pub fabric_config: FabricClientConfig,
    pub reconcile_interval: Duration,
    /// When `true` (production), enforces `uid == 0` ownership on `<data_dir>/kwg.key`.
    pub require_root_owner: bool,
    /// When `true` (production), mirrors live readiness & peer state into the global registry.
    pub publish_global: bool,
    /// Test-only deterministic hook replacing live UDP multi-hop probes in mock-UDS tests.
    #[cfg(test)]
    pub test_multihop_probe: Option<TestMultihopProbeFn>,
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
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override,
            fabric_config,
            reconcile_interval: RECONCILE_INTERVAL,
            require_root_owner: true,
            publish_global: true,
            #[cfg(test)]
            test_multihop_probe: None,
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
pub(crate) struct PlannedRoutedPeer {
    /// Deterministic peer identifier of multi-hop destination `D` (derived from `D.node_id`).
    pub peer_id: String,
    pub overlay_ip: Ipv4Addr,
    pub kwg_ip: Ipv4Addr,
    /// Lowercase Carrier FIB next-hop node ID (`full_chain[1]`) carrying `D`.
    pub next_hop_node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedKwgPeer {
    pub peer_id: String,
    pub overlay_ip: Ipv4Addr,
    pub kwg_ip: Ipv4Addr,
    pub public_key: String,
    pub transport: PlannedPeerTransport,
    /// Deterministic sorted deduped list of `/32` CIDRs installed on this WG peer
    /// (its own `kwg_ip/32` plus any multi-hop Carrier FIB destinations routed via it).
    pub allowed_ips: Vec<String>,
    /// Multi-hop Carrier FIB peers carried via this direct next-hop peer.
    pub routed_peers: Vec<PlannedRoutedPeer>,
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

    let mut reserved_kwg_ips: HashSet<Ipv4Addr> = HashSet::new();
    reserved_kwg_ips.insert(local_kwg_ip);
    // Reserve any pre-existing v7.5.0 peer whose regular overlay IP already sits
    // inside `100.126.0.0/16` so no fast-lane peer route can ever overlap it.
    for peer in peers {
        if let Ok(ov) = peer.overlay_ip.trim().parse::<Ipv4Addr>()
            && is_valid_kwg_ipv4(ov)
        {
            reserved_kwg_ips.insert(ov);
        }
    }

    let mut sorted_peers: Vec<&NetmapPeer> = peers.iter().collect();
    sorted_peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));

    struct ValidatedPeer<'a> {
        peer: &'a NetmapPeer,
        peer_id: String,
        overlay_ip: Ipv4Addr,
        kwg_ip: Ipv4Addr,
        pubkey: String,
        port: u16,
        candidates: Vec<(IpAddr, CandidateOrigin)>,
    }

    let mut validated_peers: Vec<ValidatedPeer<'_>> = Vec::new();
    for peer in sorted_peers {
        if !peer.reachable || peer.reply_only_peer {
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
        if reserved_kwg_ips.contains(&peer_kwg_ip) {
            warn!(
                peer = %peer.name,
                kwg_ip = %peer_kwg_ip,
                "kwg_fastlane: skipping peer with colliding 100.126.x.y fast-lane IP"
            );
            continue;
        }
        let peer_id = kwg_peer_id(&peer.node_id.to_hex());
        // Never use arbitrary candidates on `backbone_only` peers across zone boundaries.
        let candidates = if peer.backbone_only {
            Vec::new()
        } else {
            collect_peer_candidate_ips(peer)
        };
        validated_peers.push(ValidatedPeer {
            peer,
            peer_id,
            overlay_ip: peer_overlay_ip,
            kwg_ip: peer_kwg_ip,
            pubkey: adv.pubkey,
            port: adv.port,
            candidates,
        });
    }

    // Pass 1: Plan all direct 1-hop KWG peers (authorized neighbors, cross-zone
    // `backbone_only` PrivateIntranet CCN neighbors, 1-hop direct FIB peers, and
    // non-carrier external peers). Defer Advisory-mode `MultihopBackbone` candidates
    // until after Pass 2 so in-kernel multi-hop L3 forwarding via a direct 1-hop
    // KWG neighbor always wins over userspace `mh-kwg-bb-*` UDP relays.
    let mut planned_with_guard: Vec<(PlannedKwgPeer, bool)> = Vec::new();
    let mut deferred_advisory_multihop: Vec<PlannedKwgPeer> = Vec::new();
    let mut pass1_used_kwg_ips: HashSet<Ipv4Addr> = reserved_kwg_ips.clone();

    for vp in &validated_peers {
        if pass1_used_kwg_ips.contains(&vp.kwg_ip) {
            continue;
        }
        let transport_res = if vp.peer.backbone_only {
            // Strictly Carrier-authorized Path (a) for `backbone_only` peers:
            // direct `PrivateIntranet` authorized neighbor matched by peer name,
            // guarded by the netmap-wide unique-endpoint collision check.
            active_table
                .and_then(|table| {
                    match_backbone_only_private_ccn_neighbor(
                        &vp.peer.name,
                        vp.port,
                        table,
                        &forbidden_nets,
                    )
                })
                .map(|t| (t, true))
        } else if vp.candidates.is_empty() {
            None
        } else if let Some(table) = active_table {
            select_carrier_aware_transport_inner(
                &vp.peer_id,
                &vp.peer.name,
                vp.port,
                &vp.candidates,
                table,
                &forbidden_nets,
                &authorized_rules,
                &known_carrier_nets,
            )
        } else {
            select_direct_transport(vp.port, &vp.candidates).map(|t| (t, false))
        };

        let Some((transport, needs_unique_endpoint_guard)) = transport_res else {
            continue;
        };

        let planned_peer = PlannedKwgPeer {
            peer_id: vp.peer_id.clone(),
            overlay_ip: vp.overlay_ip,
            kwg_ip: vp.kwg_ip,
            public_key: vp.pubkey.clone(),
            transport,
            allowed_ips: vec![format!("{}/32", vp.kwg_ip)],
            routed_peers: Vec::new(),
        };

        match planned_peer.transport {
            PlannedPeerTransport::Direct { .. } => {
                if !pass1_used_kwg_ips.insert(vp.kwg_ip) {
                    warn!(
                        peer = %vp.peer.name,
                        kwg_ip = %vp.kwg_ip,
                        "kwg_fastlane: skipping peer with colliding 100.126.x.y fast-lane IP"
                    );
                    continue;
                }
                planned_with_guard.push((planned_peer, needs_unique_endpoint_guard));
            }
            PlannedPeerTransport::MultihopBackbone { .. } => {
                deferred_advisory_multihop.push(planned_peer);
            }
        }
    }

    // Fail closed if a private-CCN `forbidden_ips` rewrite or cross-zone
    // `backbone_only` CCN pairing targets a private endpoint already claimed
    // by another direct or rewritten peer in the same netmap, so an unrelated
    // peer can never steal a CCN neighbor's endpoint.
    let mut direct_endpoint_counts: HashMap<IpAddr, usize> = HashMap::new();
    for (p, _) in &planned_with_guard {
        if let PlannedPeerTransport::Direct { endpoint, .. } = p.transport {
            *direct_endpoint_counts
                .entry(canonical_ip(endpoint.ip()))
                .or_insert(0) += 1;
        }
    }
    let mut planned: Vec<PlannedKwgPeer> = planned_with_guard
        .into_iter()
        .filter(|(p, guarded)| {
            if !*guarded {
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

    // Rebuild claimed fast-lane IPs, planned peer IDs, and unambiguous direct
    // 1-hop carrier neighbor index (`node_id.to_ascii_lowercase() -> index`).
    let mut used_kwg_ips: HashSet<Ipv4Addr> = reserved_kwg_ips;
    let mut planned_peer_ids: HashSet<String> = HashSet::with_capacity(planned.len());
    let mut direct_peers_by_node_id: HashMap<String, Option<usize>> = HashMap::new();
    for (idx, p) in planned.iter().enumerate() {
        used_kwg_ips.insert(p.kwg_ip);
        planned_peer_ids.insert(p.peer_id.clone());
        if let PlannedPeerTransport::Direct {
            target_node_id: Some(ref node_id),
            ..
        } = p.transport
        {
            let key = node_id.trim().to_ascii_lowercase();
            if !key.is_empty() {
                direct_peers_by_node_id
                    .entry(key)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(idx));
            }
        }
    }

    // Preserve working Advisory-mode `MultihopBackbone` UDP relays untouched in Pass 3:
    // Pass 2 must NOT suppress an Advisory relay candidate (since WireGuard cannot hold
    // the same `/32` on both an L3 next-hop peer and an Advisory relay peer simultaneously,
    // and keeping the Advisory relay avoids blackholing if the multi-hop path is asymmetric).
    let advisory_multihop_peer_ids: HashSet<String> = deferred_advisory_multihop
        .iter()
        .map(|p| p.peer_id.clone())
        .collect();

    // Pass 2: Carrier-FIB Multi-Hop Kernel WireGuard L3 Backbone Planning.
    // For every remaining KWG-capable peer `D` (including `backbone_only` cross-zone
    // peers!), attach `D.kwg_ip/32` into the `allowed_ips` of the already-planned
    // direct 1-hop KWG peer `N` matching `full_chain[1]` of `D`'s active healthy
    // Carrier FIB path (`primary` if healthy, else first healthy `backup`).
    if let Some(table) = active_table {
        let local_node_id = table.local_node_id.trim();
        if !local_node_id.is_empty() && !direct_peers_by_node_id.is_empty() {
            for vp in &validated_peers {
                if planned_peer_ids.contains(&vp.peer_id)
                    || advisory_multihop_peer_ids.contains(&vp.peer_id)
                    || used_kwg_ips.contains(&vp.kwg_ip)
                {
                    continue;
                }
                let non_forbidden: Vec<(IpAddr, CandidateOrigin)> = if vp.peer.backbone_only {
                    Vec::new()
                } else {
                    vp.candidates
                        .iter()
                        .copied()
                        .filter(|(ip, origin)| {
                            *origin != CandidateOrigin::Other
                                && !forbidden_nets.iter().any(|n| n.contains(ip))
                        })
                        .collect()
                };
                let Some((dst_node_id, path)) = lookup_active_fib_path_for_peer(
                    table,
                    &vp.peer.name,
                    vp.peer.backbone_only,
                    &non_forbidden,
                ) else {
                    continue;
                };
                if dst_node_id.eq_ignore_ascii_case(local_node_id) {
                    continue;
                }
                if path.full_chain.len() < 3 {
                    continue;
                }
                if !path.full_chain[0]
                    .trim()
                    .eq_ignore_ascii_case(local_node_id)
                {
                    continue;
                }
                let next_hop = path.full_chain[1].trim();
                if next_hop.is_empty() || next_hop.eq_ignore_ascii_case(local_node_id) {
                    continue;
                }
                let declared_next_hop = path.next_hop_node_id.trim();
                if !declared_next_hop.is_empty()
                    && !declared_next_hop.eq_ignore_ascii_case(next_hop)
                {
                    continue;
                }
                let Some(Some(next_hop_idx)) =
                    direct_peers_by_node_id.get(&next_hop.to_ascii_lowercase()).copied()
                else {
                    continue;
                };
                if planned[next_hop_idx].allowed_ips.len() >= MAX_KWG_PEER_ALLOWED_IPS {
                    warn!(
                        peer = %vp.peer.name,
                        next_hop = %next_hop,
                        cap = MAX_KWG_PEER_ALLOWED_IPS,
                        "kwg_fastlane: next-hop peer reached max allowed_ips cap; skipping multi-hop L3 attachment"
                    );
                    continue;
                }
                if !used_kwg_ips.insert(vp.kwg_ip) {
                    continue;
                }
                planned_peer_ids.insert(vp.peer_id.clone());
                planned[next_hop_idx]
                    .allowed_ips
                    .push(format!("{}/32", vp.kwg_ip));
                planned[next_hop_idx].routed_peers.push(PlannedRoutedPeer {
                    peer_id: vp.peer_id.clone(),
                    overlay_ip: vp.overlay_ip,
                    kwg_ip: vp.kwg_ip,
                    next_hop_node_id: next_hop.to_ascii_lowercase(),
                });
            }
        }
    }

    // Pass 3: Advisory-mode `MultihopBackbone` UDP relay fallback (preserved untouched
    // for every Advisory multi-hop peer so Advisory deployments never regress or blackhole).
    for p in deferred_advisory_multihop {
        if planned_peer_ids.contains(&p.peer_id) || !used_kwg_ips.insert(p.kwg_ip) {
            continue;
        }
        planned_peer_ids.insert(p.peer_id.clone());
        planned.push(p);
    }

    for p in &mut planned {
        p.allowed_ips.sort();
        p.allowed_ips.dedup();
        p.routed_peers
            .sort_by(|a, b| (a.overlay_ip, a.kwg_ip, a.peer_id.as_str()).cmp(&(b.overlay_ip, b.kwg_ip, b.peer_id.as_str())));
        p.routed_peers.dedup();
    }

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

/// Match a cross-zone `backbone_only` peer (whose public/LAN candidates were
/// stripped by CN/non-CN zone isolation) strictly against a local `PrivateIntranet`
/// authorized CCN neighbor whose `peer_node_id` matches `peer_name` (case-insensitive
/// exact match) and whose `allowed_ips` resolves to a single private host IP.
///
/// Ambiguous matches across multiple neighbors fail closed (`None`).
fn match_backbone_only_private_ccn_neighbor(
    peer_name: &str,
    kwg_port: u16,
    table: &FabricCarrierRoutingTable,
    forbidden_nets: &[ipnet::IpNet],
) -> Option<PlannedPeerTransport> {
    let trimmed_peer_name = peer_name.trim();
    if trimmed_peer_name.is_empty() {
        return None;
    }
    let mut matched: Option<(IpAddr, String)> = None;
    for neighbor in &table.authorized_neighbors {
        if neighbor.scope != Some(NetworkScope::PrivateIntranet) {
            continue;
        }
        let node_id = neighbor.peer_node_id.trim();
        if node_id.is_empty() || !trimmed_peer_name.eq_ignore_ascii_case(node_id) {
            continue;
        }
        let Some(private_ip) = single_private_ccn_host_ip(neighbor, forbidden_nets) else {
            continue;
        };
        let node_id_owned = node_id.to_owned();
        match &matched {
            None => matched = Some((private_ip, node_id_owned)),
            Some((prev_ip, prev_id))
                if *prev_ip == private_ip && prev_id.eq_ignore_ascii_case(&node_id_owned) => {}
            Some(_) => return None,
        }
    }
    matched.map(|(private_ip, node_id)| PlannedPeerTransport::Direct {
        endpoint: SocketAddr::new(private_ip, kwg_port),
        target_node_id: Some(node_id),
        operator_override: false,
    })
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

    // 3. Reject non-neighbor carrier backbone nodes (either known by `dst_node_id` in
    //    `table.fib` or by IP in `known_carrier_nets`) that have no authorized direct path,
    //    so Carrier FIB nodes never bypass Carrier Policy as external peers (Pass 2 handles
    //    their multi-hop L3 attachment).
    if fib_entry_by_node_name(table, peer_name).is_some() {
        return None;
    }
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

fn fib_entry_dst_node_id<'a>(dst_key: &'a str, entry: &'a fabric_client::FibEntry) -> &'a str {
    let trimmed = entry.dst_node_id.trim();
    if trimmed.is_empty() {
        dst_key.trim()
    } else {
        trimmed
    }
}

fn fib_entry_by_node_name<'a>(
    table: &'a FabricCarrierRoutingTable,
    peer_name: &str,
) -> Option<(String, &'a fabric_client::FibEntry)> {
    let trimmed_name = peer_name.trim();
    if trimmed_name.is_empty() {
        return None;
    }
    for (dst_key, entry) in &table.fib {
        let dst_id = fib_entry_dst_node_id(dst_key, entry);
        if !dst_id.is_empty() && dst_id.eq_ignore_ascii_case(trimmed_name) {
            return Some((dst_id.to_owned(), entry));
        }
    }
    None
}

fn select_active_healthy_fib_path(
    entry: &fabric_client::FibEntry,
) -> Option<fabric_client::FibPath> {
    if let Some(ref primary) = entry.primary
        && primary.healthy
    {
        return Some(primary.clone());
    }
    entry.backups.iter().find(|p| p.healthy).cloned()
}

/// Look up the active healthy Carrier FIB path (`primary` if healthy, else first
/// healthy `backup`) for peer `D`, matching by `dst_node_id == peer_name`
/// (case-insensitive exact match) OR (when `!backbone_only`) by `D`'s non-forbidden
/// candidate IP in `entry.dst_ips`.
fn lookup_active_fib_path_for_peer(
    table: &FabricCarrierRoutingTable,
    peer_name: &str,
    backbone_only: bool,
    non_forbidden_candidates: &[(IpAddr, CandidateOrigin)],
) -> Option<(String, fabric_client::FibPath)> {
    if let Some((dst_node_id, entry)) = fib_entry_by_node_name(table, peer_name) {
        return select_active_healthy_fib_path(entry).map(|p| (dst_node_id, p));
    }
    if backbone_only {
        return None;
    }
    for (ip, _) in non_forbidden_candidates {
        for (dst_key, entry) in &table.fib {
            let matches_dst = entry
                .dst_ips
                .iter()
                .filter_map(|raw| parse_ip_net(raw))
                .any(|net| net.contains(ip));
            if !matches_dst {
                continue;
            }
            let dst_node_id = fib_entry_dst_node_id(dst_key, entry).to_owned();
            if let Some(path) = select_active_healthy_fib_path(entry) {
                return Some((dst_node_id, path));
            }
        }
    }
    None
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
    /// Deterministic sorted deduped list of `/32` `allowed_ips`.
    allowed_ips: Vec<String>,
    target_node_id: Option<String>,
    operator_override: bool,
    overlay_ip: Ipv4Addr,
    kwg_ip: Ipv4Addr,
    routed_peers: Vec<PlannedRoutedPeer>,
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn allowed_ips_equal(live: &[String], desired_sorted: &[String]) -> bool {
    if live.len() != desired_sorted.len() {
        return false;
    }
    let mut live_sorted: Vec<&str> = live.iter().map(|s| s.as_str()).collect();
    live_sorted.sort_unstable();
    live_sorted.dedup();
    live_sorted.len() == desired_sorted.len()
        && live_sorted
            .iter()
            .zip(desired_sorted.iter())
            .all(|(a, b)| *a == b.as_str())
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn live_peer_identity_matches_spec(live: &WgPeerStatsView, spec: &SyncedPeerSpec) -> bool {
    live.public_key == spec.public_key
        && live.endpoint.as_deref() == Some(spec.endpoint.as_str())
        && live.keepalive_secs == Some(KWG_KEEPALIVE_SECS)
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn cached_peer_identity_matches_spec(prev: &SyncedPeerSpec, spec: &SyncedPeerSpec) -> bool {
    prev.public_key == spec.public_key
        && prev.endpoint == spec.endpoint
        && prev.target_node_id == spec.target_node_id
        && prev.operator_override == spec.operator_override
        && prev.overlay_ip == spec.overlay_ip
        && prev.kwg_ip == spec.kwg_ip
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn live_peer_matches_spec(live: &WgPeerStatsView, spec: &SyncedPeerSpec) -> bool {
    live_peer_identity_matches_spec(live, spec)
        && allowed_ips_equal(&live.allowed_ips, &spec.allowed_ips)
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerUpsertStep {
    peer_id: String,
    allowed_ips: Vec<String>,
    /// `true` when this PUT commits the peer's full final `spec.allowed_ips`;
    /// `false` for an intermediate shrink-only PUT releasing old CIDRs before a
    /// simultaneous cross-peer swap.
    is_final: bool,
}

/// Plan Shrink-Before-Grow `PUT` waves for peer upserts so migrating a `/32`
/// `allowed_ip` from Peer A to Peer B (e.g. Carrier FIB failover
/// `hyonix-hk -> datawave-hk`) ALWAYS releases the old `/32` from Peer A BEFORE
/// adding it to Peer B, preventing `409 allowed_ip_conflict`.
#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn plan_peer_upsert_waves(
    desired_peers: &BTreeMap<String, SyncedPeerSpec>,
    synced_peers: &BTreeMap<String, SyncedPeerSpec>,
    live_peers_by_id: &HashMap<String, WgPeerStatsView>,
    pending_peer_deletes: &BTreeSet<String>,
) -> (Vec<PeerUpsertStep>, Vec<PeerUpsertStep>) {
    let mut live_owner_of_cidr: HashMap<&str, &str> = HashMap::new();
    for (pid, live) in live_peers_by_id {
        for cidr in &live.allowed_ips {
            live_owner_of_cidr.insert(cidr.as_str(), pid.as_str());
        }
    }

    let mut shrink_wave: Vec<PeerUpsertStep> = Vec::new();
    let mut grow_wave: Vec<PeerUpsertStep> = Vec::new();

    for (peer_id, spec) in desired_peers {
        if pending_peer_deletes.contains(peer_id) {
            continue;
        }
        let live_matches = live_peers_by_id
            .get(peer_id)
            .is_some_and(|live| live_peer_matches_spec(live, spec));
        if synced_peers.get(peer_id) == Some(spec) && live_matches {
            continue;
        }

        let current_cidrs: BTreeSet<&str> = if let Some(live) = live_peers_by_id.get(peer_id) {
            live.allowed_ips.iter().map(|s| s.as_str()).collect()
        } else if let Some(prev) = synced_peers.get(peer_id) {
            prev.allowed_ips.iter().map(|s| s.as_str()).collect()
        } else {
            BTreeSet::new()
        };
        let desired_cidrs: BTreeSet<&str> = spec.allowed_ips.iter().map(|s| s.as_str()).collect();

        let has_removed = current_cidrs.iter().any(|c| !desired_cidrs.contains(c));
        let has_conflicting_added = desired_cidrs.iter().any(|c| {
            !current_cidrs.contains(c)
                && live_owner_of_cidr
                    .get(c)
                    .is_some_and(|owner| *owner != peer_id.as_str())
        });

        if has_removed && !has_conflicting_added {
            shrink_wave.push(PeerUpsertStep {
                peer_id: peer_id.clone(),
                allowed_ips: spec.allowed_ips.clone(),
                is_final: true,
            });
        } else if has_removed && has_conflicting_added {
            let own_cidr = format!("{}/32", spec.kwg_ip);
            let mut intermediate: Vec<String> = current_cidrs
                .intersection(&desired_cidrs)
                .map(|s| (*s).to_owned())
                .collect();
            if !intermediate.iter().any(|c| c == &own_cidr) {
                intermediate.push(own_cidr);
            }
            intermediate.sort();
            intermediate.dedup();
            shrink_wave.push(PeerUpsertStep {
                peer_id: peer_id.clone(),
                allowed_ips: intermediate,
                is_final: false,
            });
            grow_wave.push(PeerUpsertStep {
                peer_id: peer_id.clone(),
                allowed_ips: spec.allowed_ips.clone(),
                is_final: true,
            });
        } else {
            grow_wave.push(PeerUpsertStep {
                peer_id: peer_id.clone(),
                allowed_ips: spec.allowed_ips.clone(),
                is_final: true,
            });
        }
    }

    (shrink_wave, grow_wave)
}

// ============================================================================
// Bidirectional end-to-end UDP probe for multi-hop kernel WireGuard L3 peers
// ============================================================================

/// Cache key identifying a specific multi-hop KWG route
/// `(local_kwg_ip, D.peer_id, D.kwg_ip, N.node_id)`.
/// Including BOTH `local_kwg_ip` and `next_hop_node_id` guarantees that any
/// local KWG IP change or Carrier FIB next-hop switch (`N1 -> N2`) immediately
/// invalidates the prior path's confirmation until an end-to-end bidirectional
/// probe succeeds over the new local IP / next-hop.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct MultihopProbeKey {
    local_kwg_ip: Ipv4Addr,
    peer_id: String,
    kwg_ip: Ipv4Addr,
    next_hop_node_id: String,
}

#[derive(Debug, Clone, Default)]
struct MultihopProbeRecord {
    last_confirmed_unix: Option<u64>,
    consecutive_failures: u32,
}

/// Tracks bidirectional end-to-end UDP probe confirmations for multi-hop KWG peers.
#[derive(Debug, Default)]
struct MultihopProbeTracker {
    records: HashMap<MultihopProbeKey, MultihopProbeRecord>,
}

impl MultihopProbeTracker {
    fn record_success(&mut self, key: MultihopProbeKey, now_unix: u64) {
        self.records.insert(
            key,
            MultihopProbeRecord {
                last_confirmed_unix: Some(now_unix),
                consecutive_failures: 0,
            },
        );
    }

    /// Record a probe timeout/failure. Immediately demotes a previously confirmed
    /// peer once `consecutive_failures >= KWG_MULTIHOP_PROBE_MAX_FAILURES` (`2`),
    /// returning `true` when this call caused a demotion.
    fn record_failure(&mut self, key: MultihopProbeKey) -> bool {
        let rec = self.records.entry(key).or_default();
        rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
        if rec.consecutive_failures >= KWG_MULTIHOP_PROBE_MAX_FAILURES
            && rec.last_confirmed_unix.is_some()
        {
            rec.last_confirmed_unix = None;
            true
        } else {
            false
        }
    }

    fn confirmed_unix(&self, key: &MultihopProbeKey, now_unix: u64) -> Option<u64> {
        let ts = self.records.get(key)?.last_confirmed_unix?;
        (ts > 0 && now_unix.saturating_sub(ts) <= KWG_MULTIHOP_PROBE_TTL_SECS).then_some(ts)
    }

    fn is_confirmed(&self, key: &MultihopProbeKey, now_unix: u64) -> bool {
        self.confirmed_unix(key, now_unix).is_some()
    }

    fn prune_except(&mut self, active_keys: &BTreeSet<MultihopProbeKey>) {
        self.records.retain(|k, _| active_keys.contains(k));
    }

    fn clear(&mut self) {
        self.records.clear();
    }
}

fn encode_multihop_probe_req(
    sender_kwg_ip: Ipv4Addr,
    nonce: &[u8; 16],
) -> [u8; KWG_MULTIHOP_PROBE_LEN] {
    let mut pkt = [0u8; KWG_MULTIHOP_PROBE_LEN];
    pkt[0..8].copy_from_slice(KWG_MULTIHOP_PROBE_REQ_MAGIC);
    pkt[8..12].copy_from_slice(&sender_kwg_ip.octets());
    pkt[12..28].copy_from_slice(nonce);
    pkt
}

fn decode_multihop_probe_req(buf: &[u8]) -> Option<(Ipv4Addr, [u8; 16])> {
    if buf.len() != KWG_MULTIHOP_PROBE_LEN || &buf[0..8] != KWG_MULTIHOP_PROBE_REQ_MAGIC {
        return None;
    }
    let sender_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&buf[12..28]);
    Some((sender_ip, nonce))
}

fn encode_multihop_probe_reply(
    responder_kwg_ip: Ipv4Addr,
    nonce: &[u8; 16],
) -> [u8; KWG_MULTIHOP_PROBE_LEN] {
    let mut pkt = [0u8; KWG_MULTIHOP_PROBE_LEN];
    pkt[0..8].copy_from_slice(KWG_MULTIHOP_PROBE_REP_MAGIC);
    pkt[8..12].copy_from_slice(&responder_kwg_ip.octets());
    pkt[12..28].copy_from_slice(nonce);
    pkt
}

fn decode_multihop_probe_reply(buf: &[u8]) -> Option<(Ipv4Addr, [u8; 16])> {
    if buf.len() != KWG_MULTIHOP_PROBE_LEN || &buf[0..8] != KWG_MULTIHOP_PROBE_REP_MAGIC {
        return None;
    }
    let responder_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&buf[12..28]);
    Some((responder_ip, nonce))
}

/// Tiny UDP probe responder bound strictly to `(local_kwg_ip, port)` (`100.126.x.y`,
/// NEVER `0.0.0.0`) so remote multi-hop peers can verify end-to-end bidirectional
/// L3 kernel forwarding with zero public/LAN port exposure.
#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
struct KwgMultihopProbeResponder {
    bound_ip: Ipv4Addr,
    bound_port: u16,
    local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
impl KwgMultihopProbeResponder {
    async fn spawn(local_kwg_ip: Ipv4Addr, port: u16) -> std::io::Result<Self> {
        if !is_valid_kwg_ipv4(local_kwg_ip) || port == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "kwg multihop probe responder requires a valid 100.126.x.y local IP and non-zero port",
            ));
        }
        Self::spawn_inner(local_kwg_ip, port, false).await
    }

    async fn spawn_inner(
        bind_ip: Ipv4Addr,
        port: u16,
        allow_loopback_for_test: bool,
    ) -> std::io::Result<Self> {
        if bind_ip.is_unspecified() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "kwg multihop probe responder must never bind 0.0.0.0",
            ));
        }
        let socket = tokio::net::UdpSocket::bind(SocketAddr::from((bind_ip, port))).await?;
        let local_addr = socket.local_addr()?;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let recv_res = tokio::select! {
                    biased;
                    _ = wait_for_stop(&mut stop_rx) => break,
                    res = socket.recv_from(&mut buf) => res,
                };
                let Ok((n, src)) = recv_res else {
                    continue;
                };
                let SocketAddr::V4(src_v4) = src else {
                    continue;
                };
                let src_ip = *src_v4.ip();
                let src_allowed = is_valid_kwg_ipv4(src_ip)
                    || (allow_loopback_for_test && src_ip.is_loopback());
                if !src_allowed {
                    continue;
                }
                let Some((declared_sender, nonce)) = decode_multihop_probe_req(&buf[..n]) else {
                    continue;
                };
                if declared_sender != src_ip {
                    continue;
                }
                let reply = encode_multihop_probe_reply(bind_ip, &nonce);
                let _ = socket.send_to(&reply, src).await;
            }
        });
        Ok(Self {
            bound_ip: bind_ip,
            bound_port: port,
            local_addr,
            stop_tx,
            task: Some(task),
        })
    }

    #[cfg(test)]
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn matches(&self, local_kwg_ip: Ipv4Addr, port: u16) -> bool {
        self.bound_ip == local_kwg_ip && self.bound_port == port
    }

    async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
    }
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
impl Drop for KwgMultihopProbeResponder {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// Send a 28-byte bidirectional UDP probe strictly from `(local_kwg_ip, 0)` to
/// `(target_kwg_ip, probe_port)` and verify the exact matching 28-byte reply
/// within `timeout`. Returns `false` fail-closed on any bind/send/mismatch/timeout error.
#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
async fn probe_multihop_peer_udp(
    local_kwg_ip: Ipv4Addr,
    target_kwg_ip: Ipv4Addr,
    probe_port: u16,
    timeout: Duration,
) -> bool {
    if !is_valid_kwg_ipv4(local_kwg_ip)
        || !is_valid_kwg_ipv4(target_kwg_ip)
        || local_kwg_ip == target_kwg_ip
        || probe_port == 0
    {
        return false;
    }
    let target_addr = SocketAddr::from((target_kwg_ip, probe_port));
    probe_multihop_peer_udp_inner(local_kwg_ip, target_addr, target_kwg_ip, timeout).await
}

#[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
async fn probe_multihop_peer_udp_inner(
    local_bind_ip: Ipv4Addr,
    target_addr: SocketAddr,
    expected_responder_ip: Ipv4Addr,
    timeout: Duration,
) -> bool {
    if local_bind_ip.is_unspecified() {
        return false;
    }
    let Ok(socket) = tokio::net::UdpSocket::bind(SocketAddr::from((local_bind_ip, 0))).await else {
        return false;
    };
    let nonce: [u8; 16] = rand::random();
    let req = encode_multihop_probe_req(local_bind_ip, &nonce);
    if socket.send_to(&req, target_addr).await.is_err() {
        return false;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let resend_at = tokio::time::Instant::now() + (timeout / 2);
    let mut resent = false;
    let mut buf = [0u8; 64];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let step_deadline = if !resent && resend_at < deadline {
            resend_at
        } else {
            deadline
        };
        match tokio::time::timeout_at(step_deadline, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if src != target_addr {
                    continue;
                }
                if let Some((responder_ip, reply_nonce)) = decode_multihop_probe_reply(&buf[..n])
                    && responder_ip == expected_responder_ip
                    && reply_nonce == nonce
                {
                    return true;
                }
            }
            Ok(Err(_)) => return false,
            Err(_) => {
                if !resent && tokio::time::Instant::now() < deadline {
                    resent = true;
                    let _ = socket.send_to(&req, target_addr).await;
                } else {
                    return false;
                }
            }
        }
    }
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
    let mut installed_iface_signature: Option<(Ipv4Addr, u32, bool)> = None;
    let mut interface_possibly_installed = false;
    let mut synced_peers: BTreeMap<String, SyncedPeerSpec> = BTreeMap::new();
    let mut pending_peer_deletes: BTreeSet<String> = BTreeSet::new();
    let mut fib_cache = FibCacheState::NeverFetched;
    let mut last_fib_gen: Option<u64> = None;
    let mut multihop_probes = MultihopProbeTracker::default();
    let mut probe_responder: Option<KwgMultihopProbeResponder> = None;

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
                    multihop_probes.clear();
                    if let Some(r) = probe_responder.take() {
                        r.shutdown().await;
                    }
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

        if snapshot.self_receive_only
            || hard_exhausted
            || local_kwg_ip.is_none()
            || local_kwg_collides
            || snapshot.org_id.is_none()
        {
            // Withdraw active lookup & advertisement BEFORE starting peer pruning or teardown.
            if cfg.publish_global {
                publish_inactive_state(hard_exhausted);
            }
            multihop_probes.clear();
            if let Some(r) = probe_responder.take() {
                r.shutdown().await;
            }
            if snapshot.self_receive_only || local_kwg_collides {
                if snapshot.self_receive_only {
                    warn!(
                        ifname = %cfg.ifname,
                        "kwg_fastlane: host is externally contained (self_receive_only=true); tearing down mh-kwg0 fail-closed"
                    );
                } else {
                    warn!(
                        local_kwg_ip = ?local_kwg_ip,
                        "kwg_fastlane: legacy peer owns derived local 100.126.x.y IP; tearing down mh-kwg0 fail-closed"
                    );
                }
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
                                "kwg_fastlane: failed deleting mh-kwg0 during fail-closed teardown; scheduling rapid retry"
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
            let desired_l3_forward = carrier_table.is_none_or(|t| !t.no_transit);
            if installed_iface_signature
                .is_some_and(|(prev_ip, _, _)| prev_ip != local_kwg)
            {
                multihop_probes.clear();
            }
            let expected_addr = format!("{local_kwg}/32");
            let mut needs_iface_upsert = installed_iface_signature
                != Some((local_kwg, effective_mtu, desired_l3_forward));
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
                        multihop_probes.clear();
                        if let Some(r) = probe_responder.take() {
                            r.shutdown().await;
                        }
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
                    l3_forward: desired_l3_forward,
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
                        installed_iface_signature =
                            Some((local_kwg, effective_mtu, desired_l3_forward));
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
                // Ensure the local UDP multi-hop probe responder is bound strictly to
                // `(local_kwg, cfg.multihop_probe_port)` (NEVER `0.0.0.0`).
                if probe_responder
                    .as_ref()
                    .is_none_or(|r| !r.matches(local_kwg, cfg.multihop_probe_port))
                {
                    if let Some(old) = probe_responder.take() {
                        multihop_probes.clear();
                        old.shutdown().await;
                    }
                    match KwgMultihopProbeResponder::spawn(local_kwg, cfg.multihop_probe_port).await
                    {
                        Ok(resp) => {
                            debug!(
                                bind = %resp.local_addr,
                                "kwg_fastlane: multi-hop KWG UDP probe responder listening on mh-kwg0 IP"
                            );
                            probe_responder = Some(resp);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                            debug!(
                                local_kwg = %local_kwg,
                                port = cfg.multihop_probe_port,
                                error = %e,
                                "kwg_fastlane: local_kwg_ip not yet bindable for multi-hop probe responder"
                            );
                        }
                        Err(e) => {
                            warn!(
                                local_kwg = %local_kwg,
                                port = cfg.multihop_probe_port,
                                error = %e,
                                "kwg_fastlane: failed binding multi-hop KWG UDP probe responder"
                            );
                        }
                    }
                }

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
                    let mut allowed_ips = p.allowed_ips;
                    if allowed_ips.is_empty() {
                        allowed_ips.push(format!("{}/32", p.kwg_ip));
                    }
                    allowed_ips.sort();
                    allowed_ips.dedup();
                    desired_peers.insert(
                        p.peer_id,
                        SyncedPeerSpec {
                            public_key: p.public_key,
                            endpoint,
                            allowed_ips,
                            target_node_id,
                            operator_override,
                            overlay_ip: p.overlay_ip,
                            kwg_ip: p.kwg_ip,
                            routed_peers: p.routed_peers,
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

                // Delete-before-replace + stale-peer cleanup:
                // 1. Any peer removed from `desired_peers` (union of cache & live kernel).
                // 2. Any peer in `desired_peers` whose transport identity (`endpoint`,
                //    `public_key`, `target_node_id`, `operator_override`, or `keepalive`)
                //    mismatches the new desired spec (e.g., carrier FIB switched endpoint A -> B),
                //    so a failed replacement `PUT` can NEVER leave forbidden endpoint A installed!
                //    Pure `allowed_ips` changes on an unchanged endpoint are handled in-place in
                //    Step 8 using Shrink-Before-Grow ordering (preserving the active WG handshake
                //    and preventing `409 allowed_ip_conflict` on FIB failover).
                // 3. Any previously failed delete still tracked in `pending_peer_deletes`.
                let mut delete_ids: BTreeSet<String> = synced_peers
                    .keys()
                    .chain(live_peers_by_id.keys())
                    .filter(|id| !desired_peers.contains_key(*id))
                    .cloned()
                    .collect();
                let mut pre_replace_delete_ids: BTreeSet<String> = BTreeSet::new();
                for (peer_id, spec) in &desired_peers {
                    let live_identity_mismatches = live_peers_by_id
                        .get(peer_id)
                        .is_some_and(|live| !live_peer_identity_matches_spec(live, spec));
                    let cached_identity_mismatches = synced_peers
                        .get(peer_id)
                        .is_some_and(|prev| !cached_peer_identity_matches_spec(prev, spec));
                    if live_identity_mismatches || cached_identity_mismatches {
                        delete_ids.insert(peer_id.clone());
                        pre_replace_delete_ids.insert(peer_id.clone());
                    }
                }
                delete_ids.extend(pending_peer_deletes.iter().cloned());

                // 7. Withdraw any stale, removed, or drifted peers (including migrated
                //    or unconfirmed multi-hop destinations) from the active lookup snapshot
                //    BEFORE issuing delete/update RPCs so callers fail closed immediately.
                if cfg.publish_global {
                    let now_step7 = now_unix_secs();
                    let mut keep_overlay_ips: HashSet<Ipv4Addr> = HashSet::new();
                    for (peer_id, spec) in &desired_peers {
                        if delete_ids.contains(peer_id) || pending_peer_deletes.contains(peer_id) {
                            continue;
                        }
                        if synced_peers
                            .get(peer_id)
                            .is_none_or(|prev| !cached_peer_identity_matches_spec(prev, spec))
                        {
                            continue;
                        }
                        let Some(live) = live_peers_by_id.get(peer_id) else {
                            continue;
                        };
                        if !live_peer_identity_matches_spec(live, spec) {
                            continue;
                        }
                        let own_cidr = format!("{}/32", spec.kwg_ip);
                        if live.allowed_ips.iter().any(|c| c == &own_cidr) {
                            keep_overlay_ips.insert(spec.overlay_ip);
                        }
                        let handshake_fresh = live.last_handshake_unix.is_some_and(|ts| {
                            ts > 0 && now_step7.saturating_sub(ts) <= KWG_HANDSHAKE_FRESH_SECS
                        });
                        if handshake_fresh {
                            for routed in &spec.routed_peers {
                                let dst_cidr = format!("{}/32", routed.kwg_ip);
                                let probe_key = MultihopProbeKey {
                                    local_kwg_ip: local_kwg,
                                    peer_id: routed.peer_id.clone(),
                                    kwg_ip: routed.kwg_ip,
                                    next_hop_node_id: routed.next_hop_node_id.clone(),
                                };
                                if live.allowed_ips.iter().any(|c| c == &dst_cidr)
                                    && multihop_probes.is_confirmed(&probe_key, now_step7)
                                {
                                    keep_overlay_ips.insert(routed.overlay_ip);
                                }
                            }
                        }
                    }
                    withdraw_active_peers_except(primary_org_id, &keep_overlay_ips);
                }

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
                    multihop_probes.clear();
                    if let Some(r) = probe_responder.take() {
                        r.shutdown().await;
                    }
                    if cfg.publish_global {
                        publish_inactive_state(false);
                    }
                } else {

                // 8. Upsert new, replaced (whose pre-replacement DELETE succeeded),
                //    or `allowed_ips`-updated peers in strict Shrink-Before-Grow order
                //    so migrated `/32`s are released from the old peer BEFORE being
                //    added to the new peer (zero `409 allowed_ip_conflict` on failover).
                let (shrink_wave, grow_wave) = plan_peer_upsert_waves(
                    &desired_peers,
                    &synced_peers,
                    &live_peers_by_id,
                    &pending_peer_deletes,
                );
                for step in shrink_wave.into_iter().chain(grow_wave) {
                    let Some(spec) = desired_peers.get(&step.peer_id) else {
                        continue;
                    };
                    let req = UpsertWgPeerRequest {
                        business_id: client.business_id().to_owned(),
                        public_key: spec.public_key.clone(),
                        preshared_key_file: None,
                        endpoint: Some(spec.endpoint.clone()),
                        allowed_ips: step.allowed_ips.clone(),
                        keepalive_secs: Some(KWG_KEEPALIVE_SECS),
                        eligible_link: None,
                        target_node_id: spec.target_node_id.clone(),
                        operator_override: spec.operator_override,
                    };
                    let Some(upsert_res) = cancellable(
                        &mut stop_rx,
                        client.upsert_wg_peer(&cfg.ifname, &step.peer_id, req),
                    )
                    .await
                    else {
                        break;
                    };
                    match upsert_res {
                        Ok(resp) => {
                            if step.is_final {
                                synced_peers.insert(step.peer_id.clone(), spec.clone());
                            } else {
                                synced_peers.remove(&step.peer_id);
                            }
                            live_peers_by_id = resp
                                .peers
                                .iter()
                                .cloned()
                                .map(|p| (p.peer_id.clone(), p))
                                .collect();
                            latest_stats = Some(resp);
                            mutated_peers = true;
                        }
                        Err(e) => {
                            warn!(
                                peer_id = %step.peer_id,
                                error = %e,
                                "kwg_fastlane: failed upserting WG peer"
                            );
                            let live_matches = live_peers_by_id
                                .get(&step.peer_id)
                                .is_some_and(|live| live_peer_matches_spec(live, spec));
                            if !live_matches {
                                synced_peers.remove(&step.peer_id);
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

                // 8b. Bidirectional end-to-end UDP reachability probes for all eligible
                //     multi-hop L3 KWG peers (prevents silent WireGuard Cryptokey Routing
                //     RPF blackholes under asymmetric Carrier FIB failover).
                let final_ready = latest_stats
                    .as_ref()
                    .is_some_and(|s| s.condition == "ready" && !s.hard_stopped);
                let final_stopped = latest_stats.as_ref().is_some_and(|s| s.hard_stopped);
                if final_ready {
                    let mut eligible_keys: BTreeSet<MultihopProbeKey> = BTreeSet::new();
                    if let Some(stats) = latest_stats.as_ref()
                        && stats.routes_installed > 0
                    {
                        let now_probe_start = now_unix_secs();
                        let live_by_id: HashMap<&str, &WgPeerStatsView> = stats
                            .peers
                            .iter()
                            .map(|p| (p.peer_id.as_str(), p))
                            .collect();
                        for (peer_id, spec) in &desired_peers {
                            if synced_peers.get(peer_id) != Some(spec) {
                                continue;
                            }
                            let Some(live) = live_by_id.get(peer_id.as_str()).copied() else {
                                continue;
                            };
                            if !live_peer_matches_spec(live, spec) {
                                continue;
                            }
                            let handshake_fresh = live.last_handshake_unix.is_some_and(|ts| {
                                ts > 0
                                    && now_probe_start.saturating_sub(ts)
                                        <= KWG_HANDSHAKE_FRESH_SECS
                            });
                            if !handshake_fresh {
                                continue;
                            }
                            let live_allowed_set: HashSet<&str> =
                                live.allowed_ips.iter().map(|s| s.as_str()).collect();
                            for routed in &spec.routed_peers {
                                let dst_cidr = format!("{}/32", routed.kwg_ip);
                                if routed.kwg_ip != local_kwg
                                    && is_valid_kwg_ipv4(routed.kwg_ip)
                                    && live_allowed_set.contains(dst_cidr.as_str())
                                {
                                    eligible_keys.insert(MultihopProbeKey {
                                        local_kwg_ip: local_kwg,
                                        peer_id: routed.peer_id.clone(),
                                        kwg_ip: routed.kwg_ip,
                                        next_hop_node_id: routed.next_hop_node_id.clone(),
                                    });
                                }
                            }
                        }
                    }
                    // Immediately drop stale confirmations (e.g. old next-hop N1 after failover to N2).
                    multihop_probes.prune_except(&eligible_keys);

                    if !eligible_keys.is_empty() {
                        let probe_port = cfg.multihop_probe_port;
                        #[cfg(test)]
                        let test_hook = cfg.test_multihop_probe.clone();
                        let probe_all = async {
                            let mut join_set: tokio::task::JoinSet<(MultihopProbeKey, bool)> =
                                tokio::task::JoinSet::new();
                            for key in eligible_keys {
                                #[cfg(test)]
                                let hook = test_hook.clone();
                                join_set.spawn(async move {
                                    #[cfg(test)]
                                    if let Some(ref f) = hook {
                                        let ok = (f.0)(
                                            key.local_kwg_ip,
                                            &key.peer_id,
                                            key.kwg_ip,
                                            &key.next_hop_node_id,
                                        );
                                        return (key, ok);
                                    }
                                    let ok = probe_multihop_peer_udp(
                                        local_kwg,
                                        key.kwg_ip,
                                        probe_port,
                                        KWG_MULTIHOP_PROBE_TIMEOUT,
                                    )
                                    .await;
                                    (key, ok)
                                });
                            }
                            let mut results = Vec::new();
                            while let Some(res) = join_set.join_next().await {
                                if let Ok(pair) = res {
                                    results.push(pair);
                                }
                            }
                            results
                        };
                        let Some(probe_results) = cancellable(&mut stop_rx, probe_all).await else {
                            break;
                        };
                        let now_after_probe = now_unix_secs();
                        for (key, ok) in probe_results {
                            if ok {
                                multihop_probes.record_success(key, now_after_probe);
                            } else {
                                let was_confirmed =
                                    multihop_probes.is_confirmed(&key, now_after_probe);
                                let demoted = multihop_probes.record_failure(key);
                                if was_confirmed && !demoted {
                                    force_rapid_reconcile = true;
                                }
                            }
                        }
                    }
                } else {
                    multihop_probes.clear();
                    if let Some(r) = probe_responder.take() {
                        r.shutdown().await;
                    }
                }

                // 9. Publish verified readiness advertisement + live-confirmed peer lookup table.
                if cfg.publish_global {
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
                                &multihop_probes,
                                now_unix_secs(),
                            );
                        }
                    } else {
                        publish_inactive_state(final_stopped);
                    }
                }
                }
            } else {
                // Fail-closed BEFORE pruning when interface is degraded or hard-stopped.
                multihop_probes.clear();
                if let Some(r) = probe_responder.take() {
                    r.shutdown().await;
                }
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
            multihop_probes.clear();
            if let Some(r) = probe_responder.take() {
                r.shutdown().await;
            }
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
    multihop_probes.clear();
    if let Some(r) = probe_responder.take() {
        r.shutdown().await;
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
    let now_unix = now_unix_secs();
    let changed = {
        let mut guard = reg.active.write().unwrap_or_else(|e| e.into_inner());
        let before = active_peer_mapping_snapshot(&guard, now_unix);
        if guard.primary_org_id.as_deref() != Some(org_id) {
            guard.peers_by_overlay_ip.clear();
        } else {
            guard
                .peers_by_overlay_ip
                .retain(|ip, _| keep_overlay_ips.contains(ip));
        }
        before != active_peer_mapping_snapshot(&guard, now_unix)
    };
    if changed {
        reg.peers_gen_tx.send_modify(|g| *g = g.wrapping_add(1));
    }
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
    multihop_probes: &MultihopProbeTracker,
    now_unix: u64,
) {
    if stats.condition != "ready" || stats.hard_stopped {
        publish_inactive_state(stats.hard_stopped);
        return;
    }

    let reg = global_registry();
    // Guard against publishing stale or contained state if `clear_netmap` /
    // `update_netmap` ran concurrently while `fabricd` RPCs were in flight.
    let reply_only_ips: HashSet<Ipv4Addr> = {
        let nm = reg.netmap.read().unwrap_or_else(|e| e.into_inner());
        if nm.self_receive_only {
            drop(nm);
            publish_inactive_state(false);
            reg.wake.notify_one();
            return;
        }
        if nm.generation != expected_netmap_gen || nm.org_id.as_deref() != Some(org_id) {
            reg.wake.notify_one();
            return;
        }
        nm.peers
            .iter()
            .filter(|p| p.reply_only_peer)
            .filter_map(|p| p.overlay_ip.trim().parse::<Ipv4Addr>().ok())
            .collect()
    };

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
            let has_keepalive = live.keepalive_secs.is_some_and(|k| k > 0);
            let live_allowed_set: HashSet<&str> =
                live.allowed_ips.iter().map(|s| s.as_str()).collect();
            let own_cidr = format!("{}/32", spec.kwg_ip);
            if !reply_only_ips.contains(&spec.overlay_ip)
                && live_allowed_set.contains(own_cidr.as_str())
            {
                active_peers.insert(
                    spec.overlay_ip,
                    SyncedPeerEntry {
                        peer_kwg_ip: spec.kwg_ip,
                        last_handshake_unix: live.last_handshake_unix,
                        has_keepalive,
                        is_multihop: false,
                        multihop_confirmed_unix: None,
                    },
                );
            }
            // Publish multi-hop L3 destinations carried by direct next-hop peer `N`
            // ONLY when:
            // 1. `N` has a fresh WireGuard handshake,
            // 2. `D.kwg_ip/32` is confirmed present in live `stats.peers[N].allowed_ips`, AND
            // 3. Bidirectional end-to-end UDP probe is freshly confirmed for `(D, D.kwg_ip, N)`.
            let handshake_fresh = live
                .last_handshake_unix
                .is_some_and(|ts| ts > 0 && now_unix.saturating_sub(ts) <= KWG_HANDSHAKE_FRESH_SECS);
            if handshake_fresh {
                for routed in &spec.routed_peers {
                    if reply_only_ips.contains(&routed.overlay_ip) {
                        continue;
                    }
                    let dst_cidr = format!("{}/32", routed.kwg_ip);
                    let probe_key = MultihopProbeKey {
                        local_kwg_ip: local_kwg,
                        peer_id: routed.peer_id.clone(),
                        kwg_ip: routed.kwg_ip,
                        next_hop_node_id: routed.next_hop_node_id.clone(),
                    };
                    if routed.kwg_ip != local_kwg
                        && is_valid_kwg_ipv4(routed.kwg_ip)
                        && live_allowed_set.contains(dst_cidr.as_str())
                        && let Some(confirmed_ts) =
                            multihop_probes.confirmed_unix(&probe_key, now_unix)
                    {
                        active_peers.entry(routed.overlay_ip).or_insert(SyncedPeerEntry {
                            peer_kwg_ip: routed.kwg_ip,
                            last_handshake_unix: live.last_handshake_unix,
                            has_keepalive,
                            is_multihop: true,
                            multihop_confirmed_unix: Some(confirmed_ts),
                        });
                    }
                }
            }
        }
    }

    let changed = {
        let mut guard = reg.active.write().unwrap_or_else(|e| e.into_inner());
        let before = active_peer_mapping_snapshot(&guard, now_unix);
        guard.ready = true;
        guard.hard_stopped = false;
        guard.primary_org_id = Some(org_id.to_owned());
        guard.ifname = Some(stats.ifname.clone());
        guard.local_kwg_ip = Some(local_kwg);
        guard.peers_by_overlay_ip = active_peers;
        before != active_peer_mapping_snapshot(&guard, now_unix)
    };
    if changed {
        reg.peers_gen_tx.send_modify(|g| *g = g.wrapping_add(1));
    }
}

fn publish_inactive_state(hard_stopped: bool) {
    let reg = global_registry();
    if reg.advert_tx.borrow().is_some() {
        reg.advert_tx.send_replace(None);
    }
    let now_unix = now_unix_secs();
    let changed = {
        let mut guard = reg.active.write().unwrap_or_else(|e| e.into_inner());
        let before = active_peer_mapping_snapshot(&guard, now_unix);
        guard.ready = false;
        guard.hard_stopped = hard_stopped;
        guard.primary_org_id = None;
        guard.ifname = None;
        guard.local_kwg_ip = None;
        guard.peers_by_overlay_ip.clear();
        before != active_peer_mapping_snapshot(&guard, now_unix)
    };
    if changed {
        reg.peers_gen_tx.send_modify(|g| *g = g.wrapping_add(1));
    }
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
            local_self_ips: Vec::new(),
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
                is_multihop: false,
                multihop_confirmed_unix: None,
            },
        );
        state.peers_by_overlay_ip.insert(
            Ipv4Addr::new(100, 65, 0, 9),
            SyncedPeerEntry {
                peer_kwg_ip: Ipv4Addr::new(100, 126, 0, 9),
                last_handshake_unix: None,
                has_keepalive: true,
                is_multihop: false,
                multihop_confirmed_unix: None,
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
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(80),
            require_root_owner: false,
            publish_global: true,
            test_multihop_probe: None,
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
        update_netmap_for_gen("org-primary", rgen1, "100.65.0.7", false, std::slice::from_ref(&p));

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
                    is_multihop: false,
                    multihop_confirmed_unix: None,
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
        update_netmap_for_gen("org-primary", rgen2, "100.65.0.7", false, std::slice::from_ref(&p));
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
                    is_multihop: false,
                    multihop_confirmed_unix: None,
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
        update_netmap_for_gen("org-primary", rgen1, "100.65.0.99", false, &[]);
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
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(60),
            require_root_owner: false,
            publish_global: true,
            test_multihop_probe: None,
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
                                    local_listen_addr: Some(SocketAddr::new(
                                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                                        42123,
                                    )),
                                    kernel_fastpath: true,
                                    persistent: false,
                                    effective_chain: Vec::new(),
                                    dataplane_mode: None,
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
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(60),
            require_root_owner: false,
            publish_global: true,
            test_multihop_probe: None,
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
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_secs(30),
            require_root_owner: false,
            publish_global: true,
            test_multihop_probe: None,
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
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(60),
            require_root_owner: false,
            publish_global: true,
            test_multihop_probe: None,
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

    #[test]
    fn planner_attaches_multihop_carrier_fib_l3_allowed_ips_to_direct_next_hops() {
        let local_ov = Ipv4Addr::new(100, 65, 0, 7); // po0-hk -> 100.126.0.7

        let mut hyonix_hk = sample_peer(
            "100.65.0.10",
            Some(&valid_pubkey(10)),
            Some(51822),
            Some("100.126.0.10"),
            vec!["198.51.100.10:41641"],
            vec![],
        );
        hyonix_hk.name = "hyonix-hk".into();

        let mut datawave_hk = sample_peer(
            "100.65.0.11",
            Some(&valid_pubkey(11)),
            Some(51822),
            Some("100.126.0.11"),
            vec!["198.51.100.11:41641"],
            vec![],
        );
        datawave_hk.name = "datawave-hk".into();

        // Multi-hop peer 1: hyonix-la via hyonix-hk
        let mut hyonix_la = sample_peer(
            "100.65.72.10",
            Some(&valid_pubkey(20)),
            Some(51822),
            Some("100.126.72.10"),
            vec!["203.0.113.20:41641"],
            vec![],
        );
        hyonix_la.name = "hyonix-la".into();

        // Multi-hop peer 2: ruvds-fra via datawave-hk
        let mut ruvds_fra = sample_peer(
            "100.65.72.20",
            Some(&valid_pubkey(21)),
            Some(51822),
            Some("100.126.72.20"),
            vec!["203.0.113.21:41641"],
            vec![],
        );
        ruvds_fra.name = "ruvds-fra".into();

        // Multi-hop peer 3: primary is healthy via a NON-KWG next-hop (`non-kwg-hk`),
        // backup is healthy via `datawave-hk`. Carrier Policy MUST NOT be bypassed!
        let mut policy_guarded = sample_peer(
            "100.65.72.30",
            Some(&valid_pubkey(22)),
            Some(51822),
            Some("100.126.72.30"),
            vec!["203.0.113.22:41641"],
            vec![],
        );
        policy_guarded.name = "tokyo-edge".into();

        let mut table = FabricCarrierRoutingTable {
            version: 1,
            generation: 12,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            authorized_neighbors: vec![
                fabric_client::AuthorizedNeighbor {
                    peer_node_id: "hyonix-hk".into(),
                    allowed_ips: vec!["198.51.100.10/32".into()],
                    scope: Some(NetworkScope::PublicInternet),
                    priority: 10,
                    ..Default::default()
                },
                fabric_client::AuthorizedNeighbor {
                    peer_node_id: "datawave-hk".into(),
                    allowed_ips: vec!["198.51.100.11/32".into()],
                    scope: Some(NetworkScope::PublicInternet),
                    priority: 10,
                    ..Default::default()
                },
            ],
            known_backbone_ips: vec![
                "203.0.113.20/32".into(),
                "203.0.113.21/32".into(),
                "203.0.113.22/32".into(),
            ],
            ..Default::default()
        };
        table.fib.insert(
            "hyonix-la".into(),
            fabric_client::FibEntry {
                dst_node_id: "hyonix-la".into(),
                dst_ips: vec!["203.0.113.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "hyonix-hk".into(),
                    next_hop_ip: "198.51.100.10".into(),
                    full_chain: vec!["po0-hk".into(), "hyonix-hk".into(), "hyonix-la".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "198.51.100.11".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "hyonix-la".into()],
                    healthy: true,
                    ..Default::default()
                }],
            },
        );
        table.fib.insert(
            "ruvds-fra".into(),
            fabric_client::FibEntry {
                dst_node_id: "ruvds-fra".into(),
                dst_ips: vec!["203.0.113.21/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "198.51.100.11".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "ruvds-fra".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );
        table.fib.insert(
            "tokyo-edge".into(),
            fabric_client::FibEntry {
                dst_node_id: "tokyo-edge".into(),
                dst_ips: vec!["203.0.113.22/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "non-kwg-hk".into(),
                    next_hop_ip: "198.51.100.99".into(),
                    full_chain: vec!["po0-hk".into(), "non-kwg-hk".into(), "tokyo-edge".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![fabric_client::FibPath {
                    next_hop_node_id: "datawave-hk".into(),
                    next_hop_ip: "198.51.100.11".into(),
                    full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "tokyo-edge".into()],
                    healthy: true,
                    ..Default::default()
                }],
            },
        );

        let la_peer_id = kwg_peer_id(&hyonix_la.node_id.to_hex());
        let fra_peer_id = kwg_peer_id(&ruvds_fra.node_id.to_hex());
        let all_peers = vec![hyonix_hk, datawave_hk, hyonix_la, ruvds_fra, policy_guarded];
        let (planned, mtu) = plan_kwg_peers(local_ov, &all_peers, Some(&table), KWG_BUSINESS_ID);
        assert_eq!(mtu, 1360);
        assert_eq!(
            planned.len(),
            2,
            "only direct 1-hop peers exist as WG peers; multi-hop destinations attach to allowed_ips"
        );

        let hk = planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 10))
            .expect("hyonix-hk planned");
        assert_eq!(
            hk.allowed_ips,
            vec!["100.126.0.10/32".to_owned(), "100.126.72.10/32".to_owned()]
        );
        assert_eq!(
            hk.routed_peers,
            vec![PlannedRoutedPeer {
                peer_id: la_peer_id.clone(),
                overlay_ip: Ipv4Addr::new(100, 65, 72, 10),
                kwg_ip: Ipv4Addr::new(100, 126, 72, 10),
                next_hop_node_id: "hyonix-hk".into(),
            }]
        );

        let dw = planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 11))
            .expect("datawave-hk planned");
        assert_eq!(
            dw.allowed_ips,
            vec!["100.126.0.11/32".to_owned(), "100.126.72.20/32".to_owned()]
        );
        assert_eq!(
            dw.routed_peers,
            vec![PlannedRoutedPeer {
                peer_id: fra_peer_id,
                overlay_ip: Ipv4Addr::new(100, 65, 72, 20),
                kwg_ip: Ipv4Addr::new(100, 126, 72, 20),
                next_hop_node_id: "datawave-hk".into(),
            }]
        );

        // When primary (`hyonix-hk`) for `hyonix-la` becomes unhealthy, backup (`datawave-hk`)
        // takes over cleanly!
        table
            .fib
            .get_mut("hyonix-la")
            .unwrap()
            .primary
            .as_mut()
            .unwrap()
            .healthy = false;
        let (failed_over, _) = plan_kwg_peers(local_ov, &all_peers, Some(&table), KWG_BUSINESS_ID);
        let hk2 = failed_over
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 10))
            .unwrap();
        let dw2 = failed_over
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 11))
            .unwrap();
        assert_eq!(hk2.allowed_ips, vec!["100.126.0.10/32".to_owned()]);
        assert!(hk2.routed_peers.is_empty());
        assert_eq!(
            dw2.allowed_ips,
            vec![
                "100.126.0.11/32".to_owned(),
                "100.126.72.10/32".to_owned(),
                "100.126.72.20/32".to_owned(),
            ]
        );
    }

    #[test]
    fn planner_pairs_cross_zone_backbone_only_ccn_and_multihop_while_rejecting_unrelated_backbone_only()
    {
        // po0-gz (CN zone) -> po0-hk (non-CN zone, `backbone_only = true`, empty candidates)
        // via PrivateIntranet CCN IP `10.42.2.114:51822`, PLUS multi-hop `hyonix-la`
        // (`backbone_only = true`, empty candidates) via `po0-hk`!
        let local_ov_gz = Ipv4Addr::new(100, 65, 0, 11);

        let mut po0_hk = sample_peer(
            "100.65.0.10",
            Some(&valid_pubkey(10)),
            Some(51822),
            Some("100.126.0.10"),
            vec![],
            vec![],
        );
        po0_hk.name = "po0-hk".into();
        po0_hk.backbone_only = true;

        let mut hyonix_la = sample_peer(
            "100.65.72.10",
            Some(&valid_pubkey(20)),
            Some(51822),
            Some("100.126.72.10"),
            vec![],
            vec![],
        );
        hyonix_la.name = "hyonix-la".into();
        hyonix_la.backbone_only = true;

        // Unrelated `backbone_only` peer NOT in PrivateIntranet neighbors and NOT in Carrier FIB,
        // even if someone injected public/LAN endpoints -> MUST be strictly skipped!
        let mut unrelated_bb = sample_peer(
            "100.65.0.99",
            Some(&valid_pubkey(99)),
            Some(51822),
            Some("100.126.0.99"),
            vec!["203.0.113.99:41641", "10.0.0.99:41641"],
            vec!["198.51.100.99:41641"],
        );
        unrelated_bb.name = "unrelated-cross-zone".into();
        unrelated_bb.backbone_only = true;

        let mut gz_table = FabricCarrierRoutingTable {
            version: 1,
            generation: 4,
            local_node_id: "po0-gz".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                peer_node_id: "po0-hk".into(),
                allowed_ips: vec!["10.42.2.114/32".into()],
                forbidden_ips: vec!["101.32.177.214/32".into()],
                scope: Some(NetworkScope::PrivateIntranet),
                priority: 10,
                ..Default::default()
            }],
            ..Default::default()
        };
        gz_table.fib.insert(
            "hyonix-la".into(),
            fabric_client::FibEntry {
                dst_node_id: "hyonix-la".into(),
                dst_ips: vec!["203.0.113.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "po0-hk".into(),
                    next_hop_ip: "10.42.2.114".into(),
                    full_chain: vec![
                        "po0-gz".into(),
                        "po0-hk".into(),
                        "hyonix-hk".into(),
                        "hyonix-la".into(),
                    ],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );

        let (planned_gz, _) = plan_kwg_peers(
            local_ov_gz,
            &[po0_hk.clone(), hyonix_la.clone(), unrelated_bb.clone()],
            Some(&gz_table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(planned_gz.len(), 1);
        assert_eq!(
            planned_gz[0].transport,
            PlannedPeerTransport::Direct {
                endpoint: "10.42.2.114:51822".parse().unwrap(),
                target_node_id: Some("po0-hk".into()),
                operator_override: false,
            }
        );
        assert_eq!(
            planned_gz[0].allowed_ips,
            vec!["100.126.0.10/32".to_owned(), "100.126.72.10/32".to_owned()]
        );
        assert_eq!(
            planned_gz[0].routed_peers,
            vec![PlannedRoutedPeer {
                peer_id: kwg_peer_id(&hyonix_la.node_id.to_hex()),
                overlay_ip: Ipv4Addr::new(100, 65, 72, 10),
                kwg_ip: Ipv4Addr::new(100, 126, 72, 10),
                next_hop_node_id: "po0-hk".into(),
            }]
        );

        // Reverse direction: `po0-hk` pairing `po0-gz` (`backbone_only = true`, empty candidates)
        // over `172.31.8.41:51822`.
        let mut po0_gz = sample_peer(
            "100.65.0.11",
            Some(&valid_pubkey(11)),
            Some(51822),
            Some("100.126.0.11"),
            vec![],
            vec![],
        );
        po0_gz.name = "po0-gz".into();
        po0_gz.backbone_only = true;

        let hk_table = FabricCarrierRoutingTable {
            version: 1,
            generation: 4,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                peer_node_id: "po0-gz".into(),
                allowed_ips: vec!["172.31.8.41/32".into()],
                forbidden_ips: vec!["81.71.126.162/32".into()],
                scope: Some(NetworkScope::PrivateIntranet),
                priority: 10,
                ..Default::default()
            }],
            ..Default::default()
        };
        let (planned_hk, _) = plan_kwg_peers(
            Ipv4Addr::new(100, 65, 0, 10),
            &[po0_gz, unrelated_bb],
            Some(&hk_table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(planned_hk.len(), 1);
        assert_eq!(
            planned_hk[0].transport,
            PlannedPeerTransport::Direct {
                endpoint: "172.31.8.41:51822".parse().unwrap(),
                target_node_id: Some("po0-gz".into()),
                operator_override: false,
            }
        );

        // Without Carrier FIB table, `backbone_only` peers are strictly skipped.
        let (planned_no_fib, _) =
            plan_kwg_peers(local_ov_gz, &[po0_hk, hyonix_la], None, KWG_BUSINESS_ID);
        assert!(planned_no_fib.is_empty());
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn supervisor_multihop_l3_shrink_before_grow_failover_and_fail_closed_withdrawal() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let _guard = global_test_lock().lock().await;
        clear_netmap();

        #[derive(Default)]
        struct L3Mock {
            seen_l3_forward: Option<bool>,
            iface_upserts: usize,
            addresses: Vec<String>,
            peers: BTreeMap<String, WgPeerStatsView>,
            ops: Vec<String>,
            fib: Option<FabricCarrierRoutingTable>,
            conflict_409_count: usize,
            handshake_override: HashMap<String, Option<u64>>,
            drop_allowed_cidr_in_stats: Option<(String, String)>,
        }

        let state = Arc::new(tokio::sync::Mutex::new(L3Mock::default()));
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd-l3-failover.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_c = stop_srv.clone();
        let state_c = state.clone();

        let srv = tokio::spawn(async move {
            while !stop_srv_c.load(Ordering::Relaxed) {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_millis(40), listener.accept()).await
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

                    let make_status = |st: &L3Mock| {
                        let peers: Vec<WgPeerStatsView> = st
                            .peers
                            .values()
                            .cloned()
                            .map(|mut p| {
                                if let Some(ov) = st.handshake_override.get(&p.peer_id) {
                                    p.last_handshake_unix = *ov;
                                }
                                if let Some((ref target_pid, ref drop_cidr)) =
                                    st.drop_allowed_cidr_in_stats
                                    && &p.peer_id == target_pid
                                {
                                    p.allowed_ips.retain(|c| c != drop_cidr);
                                }
                                p
                            })
                            .collect();
                        let routes_installed: usize =
                            peers.iter().map(|p| p.allowed_ips.len()).sum();
                        WgInterfaceStatusResponse {
                            interface_id: "mh-kwg0".into(),
                            business_id: KWG_BUSINESS_ID.into(),
                            ifname: "mh-kwg0".into(),
                            listen_port: Some(51822),
                            mtu: Some(DEFAULT_KWG_MTU_DIRECT),
                            addresses: if st.addresses.is_empty() {
                                vec!["100.126.0.7/32".into()]
                            } else {
                                st.addresses.clone()
                            },
                            desired_generation: 1,
                            observed_generation: 1,
                            condition: "ready".into(),
                            last_error: None,
                            routes_installed,
                            hard_stopped: false,
                            peers,
                        }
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
                                lease_id: "lease-l3".into(),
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
                        ("PUT", "/v1/wg/interfaces/mh-kwg0") => {
                            let req: UpsertWgInterfaceRequest =
                                serde_json::from_slice(&body).unwrap();
                            let mut st = state.lock().await;
                            st.seen_l3_forward = Some(req.l3_forward);
                            st.iface_upserts += 1;
                            st.addresses = req.addresses;
                            ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                        }
                        ("GET", "/v1/wg/interfaces/mh-kwg0/stats") => {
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
                            // Strictly enforce real `fabricd` `409 allowed_ip_conflict`: reject if
                            // any requested CIDR is currently owned by a DIFFERENT live peer!
                            let conflict = req.allowed_ips.iter().any(|cidr| {
                                st.peers.iter().any(|(other_id, other_peer)| {
                                    other_id != &peer_id
                                        && other_peer.allowed_ips.iter().any(|c| c == cidr)
                                })
                            });
                            if conflict {
                                st.conflict_409_count += 1;
                                st.ops.push(format!("PUT_409:{peer_id}:{:?}", req.allowed_ips));
                                (
                                    "409 Conflict",
                                    br#"{"code":"allowed_ip_conflict","error":"cidr already owned by another peer"}"#.to_vec(),
                                )
                            } else {
                                st.ops.push(format!("PUT_OK:{peer_id}:{}", req.allowed_ips.join(",")));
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
                            st.ops.push(format!("DELETE:{peer_id}"));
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

        let mk_fib = |la_via: &str, fib_gen: u64| {
            let mut tbl = FabricCarrierRoutingTable {
                version: 1,
                generation: fib_gen,
                local_node_id: "po0-hk".into(),
                enforcement_mode: RoutingEnforcementMode::Enforce,
                authorized_neighbors: vec![
                    fabric_client::AuthorizedNeighbor {
                        peer_node_id: "hyonix-hk".into(),
                        allowed_ips: vec!["198.51.100.10/32".into()],
                        scope: Some(NetworkScope::PublicInternet),
                        priority: 10,
                        ..Default::default()
                    },
                    fabric_client::AuthorizedNeighbor {
                        peer_node_id: "datawave-hk".into(),
                        allowed_ips: vec!["198.51.100.11/32".into()],
                        scope: Some(NetworkScope::PublicInternet),
                        priority: 10,
                        ..Default::default()
                    },
                ],
                known_backbone_ips: vec!["203.0.113.20/32".into()],
                ..Default::default()
            };
            let next_ip = if la_via == "hyonix-hk" {
                "198.51.100.10"
            } else {
                "198.51.100.11"
            };
            tbl.fib.insert(
                "hyonix-la".into(),
                fabric_client::FibEntry {
                    dst_node_id: "hyonix-la".into(),
                    dst_ips: vec!["203.0.113.20/32".into()],
                    primary: Some(fabric_client::FibPath {
                        next_hop_node_id: la_via.into(),
                        next_hop_ip: next_ip.into(),
                        full_chain: vec!["po0-hk".into(), la_via.into(), "hyonix-la".into()],
                        healthy: true,
                        ..Default::default()
                    }),
                    backups: vec![],
                },
            );
            tbl
        };

        // Pick deterministic ObjectIds where `datawave-hk` sorts BEFORE `hyonix-hk` so
        // naive lexicographical PUT order would grow `datawave-hk` BEFORE shrinking `hyonix-hk`
        // and trigger `409 allowed_ip_conflict`!
        let mut datawave_hk = sample_peer(
            "100.65.0.11",
            Some(&valid_pubkey(11)),
            Some(51822),
            Some("100.126.0.11"),
            vec!["198.51.100.11:41641"],
            vec![],
        );
        datawave_hk.node_id = ObjectId::parse_str("000000000000000000000001").unwrap();
        datawave_hk.name = "datawave-hk".into();
        let dw_peer_id = kwg_peer_id(&datawave_hk.node_id.to_hex());

        let mut hyonix_hk = sample_peer(
            "100.65.0.10",
            Some(&valid_pubkey(10)),
            Some(51822),
            Some("100.126.0.10"),
            vec!["198.51.100.10:41641"],
            vec![],
        );
        hyonix_hk.node_id = ObjectId::parse_str("000000000000000000000002").unwrap();
        hyonix_hk.name = "hyonix-hk".into();
        let hk_peer_id = kwg_peer_id(&hyonix_hk.node_id.to_hex());

        let mut hyonix_la = sample_peer(
            "100.65.72.10",
            Some(&valid_pubkey(20)),
            Some(51822),
            Some("100.126.72.10"),
            vec!["203.0.113.20:41641"],
            vec![],
        );
        hyonix_la.node_id = ObjectId::parse_str("000000000000000000000003").unwrap();
        hyonix_la.name = "hyonix-la".into();

        let la_peer_id = kwg_peer_id(&hyonix_la.node_id.to_hex());
        let peers_snapshot = vec![datawave_hk, hyonix_hk, hyonix_la];
        // Controllable bidirectional probe oracle: maps allowed
        // `(local_kwg_ip, peer_id, kwg_ip, next_hop)` to `true`.
        // Starts empty so `hyonix-la` MUST remain unadvertised until confirmed!
        let probe_allow: Arc<std::sync::Mutex<Option<(Ipv4Addr, String, Ipv4Addr, String)>>> =
            Arc::new(std::sync::Mutex::new(None));
        let probe_allow_c = probe_allow.clone();
        let probe_hook = TestMultihopProbeFn(Arc::new(move |local_ip, pid, kwg_ip, next_hop| {
            probe_allow_c
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|(lip, p, ip, nh)| {
                    *lip == local_ip && p == pid && *ip == kwg_ip && nh == next_hop
                })
        }));

        state.lock().await.fib = Some(mk_fib("hyonix-hk", 1));
        update_netmap("org-primary", "100.65.0.7", &peers_snapshot);

        let mut fabric_cfg = FabricClientConfig::for_socket(&sock_path);
        fabric_cfg.business_id = KWG_BUSINESS_ID.into();
        let sup_cfg = KwgSupervisorConfig {
            data_dir: tmp.path().to_path_buf(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: DEFAULT_KWG_PORT,
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(50),
            require_root_owner: false,
            publish_global: true,
            test_multihop_probe: Some(probe_hook),
        };
        let (_tx, rx) = watch::channel(false);
        let sup = start_with_config(sup_cfg, rx);

        // 0. Wait until direct 1-hop `hyonix-hk` is active with `100.126.72.10/32` installed,
        //    and verify that UNCONFIRMED multi-hop `hyonix-la` is NOT advertised yet!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 10)))
            .is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(state.lock().await.seen_l3_forward, Some(true));
        assert_eq!(
            state
                .lock()
                .await
                .peers
                .get(&hk_peer_id)
                .map(|p| p.allowed_ips.clone()),
            Some(vec![
                "100.126.0.10/32".to_owned(),
                "100.126.72.10/32".to_owned(),
            ])
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            None,
            "unconfirmed multi-hop peer must NOT be advertised before bidirectional probe succeeds"
        );

        // 1. Confirm bidirectional probe over `hyonix-hk` -> multi-hop `hyonix-la` MUST become active!
        *probe_allow.lock().unwrap() = Some((
            Ipv4Addr::new(100, 126, 0, 7),
            la_peer_id.clone(),
            Ipv4Addr::new(100, 126, 72, 10),
            "hyonix-hk".into(),
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            Some((
                DEFAULT_KWG_IFNAME.to_owned(),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 7)),
                IpAddr::V4(Ipv4Addr::new(100, 126, 72, 10)),
            ))
        );

        // 2. Trigger FIB failover moving `100.126.72.10/32` from `hyonix-hk` (`...002`)
        //    to `datawave-hk` (`...001`, lexicographically earlier!), while leaving
        //    `probe_allow` still on `hyonix-hk` (asymmetric RPF!).
        //    Shrink-Before-Grow MUST PUT `hyonix-hk` first (dropping `100.126.72.10/32`),
        //    THEN PUT `datawave-hk` (adding `100.126.72.10/32`) with ZERO `409` conflicts,
        //    AND `hyonix-la` MUST immediately be demoted because `datawave-hk` has not
        //    passed bidirectional probe yet!
        {
            let mut st = state.lock().await;
            st.ops.clear();
            st.fib = Some(mk_fib("datawave-hk", 2));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while state
            .lock()
            .await
            .peers
            .get(&dw_peer_id)
            .is_none_or(|p| !p.allowed_ips.iter().any(|c| c == "100.126.72.10/32"))
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        {
            let st = state.lock().await;
            assert_eq!(
                st.conflict_409_count, 0,
                "shrink-before-grow failover must never trigger 409 allowed_ip_conflict: {:?}",
                st.ops
            );
            assert!(
                !st.ops.iter().any(|o| o.starts_with("DELETE:")),
                "pure allowed_ips failover must update in-place without deleting WG peers: {:?}",
                st.ops
            );
            let idx_shrink = st
                .ops
                .iter()
                .position(|o| o == &format!("PUT_OK:{hk_peer_id}:100.126.0.10/32"))
                .expect("hyonix-hk shrunk to remove 100.126.72.10/32");
            let idx_grow = st
                .ops
                .iter()
                .position(|o| o == &format!("PUT_OK:{dw_peer_id}:100.126.0.11/32,100.126.72.10/32"))
                .expect("datawave-hk grew to add 100.126.72.10/32");
            assert!(
                idx_shrink < idx_grow,
                "shrink PUT ({idx_shrink}) must execute strictly before grow PUT ({idx_grow}): {:?}",
                st.ops
            );
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            None,
            "switching next-hop hyonix-hk -> datawave-hk must immediately demote until new next-hop passes bidirectional probe"
        );

        // 2b. Once bidirectional probe succeeds over `datawave-hk`, `hyonix-la` re-promotes!
        *probe_allow.lock().unwrap() = Some((
            Ipv4Addr::new(100, 126, 0, 7),
            la_peer_id.clone(),
            Ipv4Addr::new(100, 126, 72, 10),
            "datawave-hk".into(),
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            Some((
                DEFAULT_KWG_IFNAME.to_owned(),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 7)),
                IpAddr::V4(Ipv4Addr::new(100, 126, 72, 10)),
            ))
        );

        // 2c. Simulate asymmetric RPF blackhole (probe fails consecutively while 1st-hop
        //     WG handshake stays fresh) -> MUST demote `hyonix-la` immediately!
        *probe_allow.lock().unwrap() = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_some()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            None,
            "consecutive bidirectional probe failures must demote multi-hop peer even when 1st-hop WG handshake is fresh"
        );

        // Re-enable probe over `datawave-hk` to continue handshake & CIDR withdrawal checks.
        *probe_allow.lock().unwrap() = Some((
            Ipv4Addr::new(100, 126, 0, 7),
            la_peer_id.clone(),
            Ipv4Addr::new(100, 126, 72, 10),
            "datawave-hk".into(),
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 3. Expire next-hop `datawave-hk` handshake -> multi-hop `hyonix-la` MUST withdraw!
        state.lock().await.handshake_override.insert(
            dw_peer_id.clone(),
            Some(now_unix_secs().saturating_sub(KWG_HANDSHAKE_FRESH_SECS + 60)),
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_some()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            None,
            "multi-hop peer must withdraw immediately when next-hop handshake expires"
        );

        // 4. Even with `last_handshake_unix == None` (only keepalive, no handshake yet),
        //    multi-hop `hyonix-la` MUST remain inactive (direct 1-hop `datawave-hk` stays active).
        state
            .lock()
            .await
            .handshake_override
            .insert(dw_peer_id.clone(), None);
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            None,
            "multi-hop peer requires a live handshake on next-hop peer"
        );
        assert!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 11)))
                .is_some(),
            "direct 1-hop next-hop peer remains usable via keepalive"
        );

        // 5. Restore fresh handshake, confirm recovery, then strip `100.126.72.10/32` from
        //    live stats -> multi-hop `hyonix-la` MUST withdraw fail-closed!
        state.lock().await.handshake_override.clear();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
                .is_some()
        );

        state.lock().await.drop_allowed_cidr_in_stats =
            Some((dw_peer_id.clone(), "100.126.72.10/32".into()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_some()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            None,
            "multi-hop peer must withdraw fail-closed when live allowed_ips lacks D.kwg_ip/32"
        );

        // 6. Carrier `no_transit` flip (policy-only change with unchanged IP & MTU) MUST
        //    immediately reconcile `mh-kwg0` with `l3_forward: false`, and flipping back
        //    restores `l3_forward: true`!
        state.lock().await.drop_allowed_cidr_in_stats = None;
        let upserts_before = state.lock().await.iface_upserts;
        state.lock().await.fib.as_mut().unwrap().no_transit = true;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while state.lock().await.seen_l3_forward != Some(false)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(state.lock().await.seen_l3_forward, Some(false));
        assert!(state.lock().await.iface_upserts > upserts_before);

        state.lock().await.fib.as_mut().unwrap().no_transit = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while state.lock().await.seen_l3_forward != Some(true)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(state.lock().await.seen_l3_forward, Some(true));

        // Wait until `hyonix-la` is re-confirmed on `100.126.0.7`, then change local IP
        // (`100.65.0.7 -> 100.65.0.8` -> `100.126.0.8`) while `probe_allow` still ONLY allows
        // `100.126.0.7` -> stale confirmation from `100.126.0.7` MUST be cleared/demoted immediately!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
                .is_some()
        );
        update_netmap("org-primary", "100.65.0.8", &peers_snapshot);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_some()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            None,
            "local KWG IP change must immediately clear/invalidate prior multi-hop probe confirmations"
        );
        // Once probe succeeds from the new local IP `100.126.0.8`, `hyonix-la` re-promotes!
        *probe_allow.lock().unwrap() = Some((
            Ipv4Addr::new(100, 126, 0, 8),
            la_peer_id.clone(),
            Ipv4Addr::new(100, 126, 72, 10),
            "datawave-hk".into(),
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)))
            .is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            active_peer_endpoint("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10))),
            Some((
                DEFAULT_KWG_IFNAME.to_owned(),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 8)),
                IpAddr::V4(Ipv4Addr::new(100, 126, 72, 10)),
            ))
        );

        assert!(sup.shutdown().await);
        clear_netmap();
        stop_srv.store(true, Ordering::Relaxed);
        let _ = srv.await;
    }

    #[test]
    fn multihop_probe_tracker_and_lookup_enforce_confirmation_ttl_failures_and_nexthop_invalidation()
    {
        let key_n1 = MultihopProbeKey {
            local_kwg_ip: Ipv4Addr::new(100, 126, 0, 7),
            peer_id: "peer-la".into(),
            kwg_ip: Ipv4Addr::new(100, 126, 72, 10),
            next_hop_node_id: "hyonix-hk".into(),
        };
        let key_n1_new_local = MultihopProbeKey {
            local_kwg_ip: Ipv4Addr::new(100, 126, 0, 8),
            peer_id: "peer-la".into(),
            kwg_ip: Ipv4Addr::new(100, 126, 72, 10),
            next_hop_node_id: "hyonix-hk".into(),
        };
        let key_n2 = MultihopProbeKey {
            local_kwg_ip: Ipv4Addr::new(100, 126, 0, 7),
            peer_id: "peer-la".into(),
            kwg_ip: Ipv4Addr::new(100, 126, 72, 10),
            next_hop_node_id: "datawave-hk".into(),
        };

        let mut tracker = MultihopProbeTracker::default();
        // (a) Unconfirmed multi-hop peer is NOT confirmed.
        assert!(!tracker.is_confirmed(&key_n1, 1_000));
        assert_eq!(tracker.confirmed_unix(&key_n1, 1_000), None);

        // (b) Confirm over N1 -> active within TTL (45s), demoted past TTL, and NOT valid for a different local KWG IP.
        tracker.record_success(key_n1.clone(), 1_000);
        assert_eq!(tracker.confirmed_unix(&key_n1, 1_045), Some(1_000));
        assert_eq!(tracker.confirmed_unix(&key_n1, 1_046), None);
        assert_eq!(
            tracker.confirmed_unix(&key_n1_new_local, 1_010),
            None,
            "confirmation from old local KWG IP must never match a new local KWG IP"
        );

        // (c) Switching next-hop N1 -> N2 immediately invalidates confirmation until N2 probes OK.
        assert_eq!(tracker.confirmed_unix(&key_n2, 1_010), None);
        let mut active_keys = BTreeSet::new();
        active_keys.insert(key_n2.clone());
        tracker.prune_except(&active_keys);
        assert_eq!(tracker.confirmed_unix(&key_n1, 1_010), None);

        // (d) 1 failure retains confirmation (transient packet loss tolerance),
        //     2 consecutive failures immediately demote!
        tracker.record_success(key_n2.clone(), 2_000);
        assert!(!tracker.record_failure(key_n2.clone()));
        assert_eq!(tracker.confirmed_unix(&key_n2, 2_010), Some(2_000));
        assert!(tracker.record_failure(key_n2.clone()));
        assert_eq!(tracker.confirmed_unix(&key_n2, 2_010), None);

        // Verify `lookup_active_peer_endpoint` enforces `multihop_confirmed_unix` freshness too.
        let mut state = ActiveFastlaneState {
            ready: true,
            hard_stopped: false,
            primary_org_id: Some("org-primary".into()),
            ifname: Some(DEFAULT_KWG_IFNAME.into()),
            local_kwg_ip: Some(Ipv4Addr::new(100, 126, 0, 7)),
            peers_by_overlay_ip: HashMap::new(),
        };
        state.peers_by_overlay_ip.insert(
            Ipv4Addr::new(100, 65, 72, 10),
            SyncedPeerEntry {
                peer_kwg_ip: Ipv4Addr::new(100, 126, 72, 10),
                last_handshake_unix: Some(2_000),
                has_keepalive: true,
                is_multihop: true,
                multihop_confirmed_unix: None,
            },
        );
        assert_eq!(
            lookup_active_peer_endpoint(
                &state,
                "org-primary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)),
                2_010
            ),
            None,
            "multi-hop entry without probe timestamp must fail closed"
        );
        state
            .peers_by_overlay_ip
            .get_mut(&Ipv4Addr::new(100, 65, 72, 10))
            .unwrap()
            .multihop_confirmed_unix = Some(2_000);
        assert!(
            lookup_active_peer_endpoint(
                &state,
                "org-primary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)),
                2_045
            )
            .is_some()
        );
        assert_eq!(
            lookup_active_peer_endpoint(
                &state,
                "org-primary",
                IpAddr::V4(Ipv4Addr::new(100, 65, 72, 10)),
                2_046
            ),
            None,
            "stale bidirectional probe (> 45s TTL) must fail closed even when 1st-hop handshake is fresh"
        );
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn multihop_probe_responder_loopback_roundtrip_rejects_spoofed_and_tears_down() {
        // Never allow binding 0.0.0.0 or non-100.126.x.y in production `spawn`.
        assert!(
            KwgMultihopProbeResponder::spawn(Ipv4Addr::UNSPECIFIED, KWG_MULTIHOP_PROBE_PORT)
                .await
                .is_err()
        );
        assert!(
            KwgMultihopProbeResponder::spawn(Ipv4Addr::LOCALHOST, KWG_MULTIHOP_PROBE_PORT)
                .await
                .is_err()
        );

        let responder = KwgMultihopProbeResponder::spawn_inner(Ipv4Addr::LOCALHOST, 0, true)
            .await
            .expect("bind loopback test responder");
        let responder_addr = responder.local_addr();
        assert_eq!(responder_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        // 1. Valid 28-byte probe round-trip succeeds immediately.
        assert!(
            probe_multihop_peer_udp_inner(
                Ipv4Addr::LOCALHOST,
                responder_addr,
                Ipv4Addr::LOCALHOST,
                Duration::from_millis(400),
            )
            .await
        );

        // 2. Spoofed sender IP in payload (declares 100.126.9.9 while sending from 127.0.0.1)
        //    and malformed packets MUST receive zero reply.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let spoofed = encode_multihop_probe_req(Ipv4Addr::new(100, 126, 9, 9), &[7u8; 16]);
        sock.send_to(&spoofed, responder_addr).await.unwrap();
        sock.send_to(b"short-garbage", responder_addr)
            .await
            .unwrap();
        let mut rx = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(120), sock.recv_from(&mut rx))
                .await
                .is_err(),
            "responder must drop spoofed and malformed packets silently"
        );

        // 3. Clean teardown closes responder so subsequent probes time out cleanly.
        responder.shutdown().await;
        assert!(
            !probe_multihop_peer_udp_inner(
                Ipv4Addr::LOCALHOST,
                responder_addr,
                Ipv4Addr::LOCALHOST,
                Duration::from_millis(120),
            )
            .await
        );
    }

    #[test]
    fn planner_advisory_mode_preserves_multihop_backbone_relay_fallback_untouched() {
        let local_ov = Ipv4Addr::new(100, 65, 0, 7);

        let mut hyonix_hk = sample_peer(
            "100.65.0.10",
            Some(&valid_pubkey(10)),
            Some(51822),
            Some("100.126.0.10"),
            vec!["198.51.100.10:41641"],
            vec![],
        );
        hyonix_hk.name = "hyonix-hk".into();

        let mut hyonix_la = sample_peer(
            "100.65.72.10",
            Some(&valid_pubkey(20)),
            Some(51822),
            Some("100.126.72.10"),
            vec!["203.0.113.20:41641"],
            vec![],
        );
        hyonix_la.name = "hyonix-la".into();

        let mut table = FabricCarrierRoutingTable {
            version: 1,
            generation: 7,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Advisory,
            authorized_neighbors: vec![fabric_client::AuthorizedNeighbor {
                peer_node_id: "hyonix-hk".into(),
                allowed_ips: vec!["198.51.100.10/32".into()],
                scope: Some(NetworkScope::PublicInternet),
                priority: 10,
                ..Default::default()
            }],
            known_backbone_ips: vec!["203.0.113.20/32".into()],
            ..Default::default()
        };
        table.fib.insert(
            "hyonix-la".into(),
            fabric_client::FibEntry {
                dst_node_id: "hyonix-la".into(),
                dst_ips: vec!["203.0.113.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "hyonix-hk".into(),
                    next_hop_ip: "198.51.100.10".into(),
                    full_chain: vec!["po0-hk".into(), "hyonix-hk".into(), "hyonix-la".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );

        let (planned, _) =
            plan_kwg_peers(local_ov, &[hyonix_hk, hyonix_la], Some(&table), KWG_BUSINESS_ID);
        assert_eq!(planned.len(), 2, "Advisory relay peer must be preserved alongside direct peer");

        let hk = planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 0, 10))
            .expect("direct hyonix-hk peer present");
        assert_eq!(
            hk.allowed_ips,
            vec!["100.126.0.10/32".to_owned()],
            "Pass 2 must NOT steal 100.126.72.10/32 away from Advisory relay fallback"
        );
        assert!(hk.routed_peers.is_empty());

        let la = planned
            .iter()
            .find(|p| p.kwg_ip == Ipv4Addr::new(100, 126, 72, 10))
            .expect("Advisory MultihopBackbone relay peer preserved in Pass 3");
        assert!(
            matches!(
                la.transport,
                PlannedPeerTransport::MultihopBackbone { ref target_node_id, .. }
                    if target_node_id == "hyonix-la"
            ),
            "expected preserved MultihopBackbone relay, got {:?}",
            la.transport
        );
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn self_receive_only_tears_down_kwg_and_trusted_peer_withdraws_reply_only_peer() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixListener;

        let _guard = global_test_lock().lock().await;
        clear_netmap();

        // 1. Pure planner proof (Pass 1 direct AND Pass 2 multi-hop L3):
        //    A peer marked `reply_only_peer == true` is NEVER planned directly
        //    and NEVER attached as a multi-hop `/32` AllowedIP on its next-hop.
        let local_ov = Ipv4Addr::new(100, 65, 0, 7);
        let mut hk_direct = sample_peer(
            "100.65.0.10",
            Some(&valid_pubkey(10)),
            Some(51822),
            Some("100.126.0.10"),
            vec!["198.51.100.10:41641"],
            vec![],
        );
        hk_direct.name = "hyonix-hk".into();

        let mut contained_direct = sample_peer(
            "100.65.0.11",
            Some(&valid_pubkey(11)),
            Some(51822),
            Some("100.126.0.11"),
            vec!["198.51.100.11:41641"],
            vec![],
        );
        contained_direct.name = "contained-direct".into();
        contained_direct.reply_only_peer = true;

        let mut contained_multihop = sample_peer(
            "100.65.72.10",
            Some(&valid_pubkey(20)),
            Some(51822),
            Some("100.126.72.10"),
            vec!["203.0.113.20:41641"],
            vec![],
        );
        contained_multihop.name = "hyonix-la".into();
        contained_multihop.reply_only_peer = true;

        let mut table = FabricCarrierRoutingTable {
            version: 1,
            generation: 1,
            local_node_id: "po0-hk".into(),
            enforcement_mode: RoutingEnforcementMode::Enforce,
            authorized_neighbors: vec![
                fabric_client::AuthorizedNeighbor {
                    peer_node_id: "hyonix-hk".into(),
                    allowed_ips: vec!["198.51.100.10/32".into()],
                    scope: Some(NetworkScope::PublicInternet),
                    priority: 10,
                    ..Default::default()
                },
                fabric_client::AuthorizedNeighbor {
                    peer_node_id: "contained-direct".into(),
                    allowed_ips: vec!["198.51.100.11/32".into()],
                    scope: Some(NetworkScope::PublicInternet),
                    priority: 10,
                    ..Default::default()
                },
            ],
            known_backbone_ips: vec!["203.0.113.20/32".into()],
            ..Default::default()
        };
        table.fib.insert(
            "hyonix-la".into(),
            fabric_client::FibEntry {
                dst_node_id: "hyonix-la".into(),
                dst_ips: vec!["203.0.113.20/32".into()],
                primary: Some(fabric_client::FibPath {
                    next_hop_node_id: "hyonix-hk".into(),
                    next_hop_ip: "198.51.100.10".into(),
                    full_chain: vec!["po0-hk".into(), "hyonix-hk".into(), "hyonix-la".into()],
                    healthy: true,
                    ..Default::default()
                }),
                backups: vec![],
            },
        );

        let (planned, _) = plan_kwg_peers(
            local_ov,
            &[hk_direct.clone(), contained_direct, contained_multihop],
            Some(&table),
            KWG_BUSINESS_ID,
        );
        assert_eq!(planned.len(), 1, "only trusted direct peer may be planned");
        assert_eq!(planned[0].kwg_ip, Ipv4Addr::new(100, 126, 0, 10));
        assert_eq!(
            planned[0].allowed_ips,
            vec!["100.126.0.10/32".to_string()],
            "reply_only multi-hop peer /32 MUST NOT be attached to next-hop allowed_ips"
        );
        assert!(planned[0].routed_peers.is_empty());

        // 2. Live mock-fabricd supervisor proof:
        //    (a) trusted peer X withdraws a peer flipping to `reply_only_peer = true`,
        //    (b) contained host B (`self_receive_only = true`) immediately withdraws
        //        advertisement/active peers and tears down `mh-kwg0` without recreating it.
        #[derive(Default)]
        struct MockState {
            iface_present: bool,
            iface_upserts: usize,
            iface_deletes: usize,
            iface_mtu: Option<u32>,
            iface_addrs: Vec<String>,
            iface_gen: u64,
            peers: BTreeMap<String, WgPeerStatsView>,
        }
        let state = Arc::new(tokio::sync::Mutex::new(MockState::default()));
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd-containment.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server_stop = Arc::new(AtomicBool::new(false));
        let server_stop_c = server_stop.clone();
        let state_c = state.clone();

        let server_task = tokio::spawn(async move {
            while !server_stop_c.load(Ordering::Relaxed) {
                let accept =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                let Ok(Ok((mut stream, _))) = accept else {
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
                        ("POST", "/v1/businesses/heartbeat")
                        | ("POST", "/v1/businesses/unregister") => {
                            ("200 OK", br#"{"ok":true}"#.to_vec())
                        }
                        ("GET", "/v1/quota/status") | ("GET", "/v1/routing/table") => (
                            "404 Not Found",
                            br#"{"code":"not_found","error":"none"}"#.to_vec(),
                        ),
                        ("PUT", "/v1/wg/interfaces/mh-kwg0") => {
                            let req: UpsertWgInterfaceRequest =
                                serde_json::from_slice(&body).unwrap();
                            let mut st = state.lock().await;
                            st.iface_present = true;
                            st.iface_upserts += 1;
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
                                    br#"{"code":"not_found","error":"missing"}"#.to_vec(),
                                )
                            } else {
                                ("200 OK", serde_json::to_vec(&make_status(&st)).unwrap())
                            }
                        }
                        ("DELETE", "/v1/wg/interfaces/mh-kwg0") => {
                            let mut st = state.lock().await;
                            st.iface_present = false;
                            st.iface_deletes += 1;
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
                        ("PUT", p) if p.starts_with("/v1/wg/interfaces/mh-kwg0/peers/") => {
                            let peer_id = p
                                .trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/")
                                .to_owned();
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
                            let peer_id = p
                                .trim_start_matches("/v1/wg/interfaces/mh-kwg0/peers/")
                                .to_owned();
                            let mut st = state.lock().await;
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

        let p_target = sample_peer(
            "100.65.0.8",
            Some(&valid_pubkey(8)),
            Some(51822),
            Some("100.126.0.8"),
            vec!["203.0.113.8:41641"],
            vec![],
        );
        let p_target_id = kwg_peer_id(&p_target.node_id.to_hex());

        update_netmap_with_containment(
            "org-primary",
            "100.65.0.7",
            false,
            std::slice::from_ref(&p_target),
        );

        let mut fabric_cfg = FabricClientConfig::for_socket(&sock_path);
        fabric_cfg.business_id = KWG_BUSINESS_ID.into();
        fabric_cfg.display_name = KWG_BUSINESS_DISPLAY_NAME.into();
        fabric_cfg.io_timeout = Duration::from_secs(12);
        let sup_cfg = KwgSupervisorConfig {
            data_dir: tmp.path().to_path_buf(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: DEFAULT_KWG_PORT,
            multihop_probe_port: KWG_MULTIHOP_PROBE_PORT,
            mtu_override: None,
            fabric_config: fabric_cfg,
            reconcile_interval: Duration::from_millis(60),
            require_root_owner: false,
            publish_global: true,
            test_multihop_probe: None,
        };
        let (_daemon_tx, daemon_rx) = watch::channel(false);
        let sup = start_with_config(sup_cfg, daemon_rx);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_none()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))).is_some());
        assert!(state.lock().await.peers.contains_key(&p_target_id));

        // 2a. Peer flips to `reply_only_peer = true` on trusted peer X:
        //     immediately withdrawn from active_peers AND deleted from kernel WG!
        let mut p_ro = p_target.clone();
        p_ro.reply_only_peer = true;
        update_netmap_with_containment("org-primary", "100.65.0.7", false, &[p_ro]);
        assert_eq!(
            active_peer_pair("org-primary", IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8))),
            None,
            "reply_only_peer must be withdrawn immediately from active lookup"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while state.lock().await.peers.contains_key(&p_target_id)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !state.lock().await.peers.contains_key(&p_target_id),
            "supervisor must DELETE reply_only_peer from mh-kwg0"
        );

        // 2b. Host itself becomes contained (`self_receive_only = true`):
        //     immediately clears advert/active state and tears down `mh-kwg0`!
        let upserts_before = state.lock().await.iface_upserts;
        update_netmap_with_containment(
            "org-primary",
            "100.65.0.7",
            true,
            std::slice::from_ref(&p_target),
        );
        assert!(
            advert_readiness().borrow().is_none(),
            "self_receive_only=true must immediately withdraw KWG advert"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while state.lock().await.iface_present && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        {
            let st = state.lock().await;
            assert!(!st.iface_present, "mh-kwg0 must be deleted on self_receive_only=true");
            assert!(st.iface_deletes >= 1);
        }
        // Reconcile cycles while self_receive_only == true must NEVER recreate mh-kwg0.
        tokio::time::sleep(Duration::from_millis(160)).await;
        {
            let st = state.lock().await;
            assert!(!st.iface_present);
            assert_eq!(
                st.iface_upserts, upserts_before,
                "supervisor must never upsert mh-kwg0 while self_receive_only=true"
            );
        }

        assert!(sup.shutdown().await);
        server_stop.store(true, Ordering::Relaxed);
        let _ = server_task.await;
        clear_netmap();
    }

    #[cfg(all(unix, any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn p1_r2_5_active_peers_readiness_notifies_on_late_peer_activation_without_advert_change() {
        let _guard = global_test_lock().lock().await;
        clear_netmap();

        let org_id = "org-p1-r2-5-watch";
        let local_kwg = Ipv4Addr::new(100, 126, 0, 20);
        let entry_overlay = Ipv4Addr::new(100, 65, 0, 10);
        let entry_kwg = Ipv4Addr::new(100, 126, 0, 10);
        let now_unix = now_unix_secs();

        // Populate netmap so `publish_active_state` generation check passes.
        update_netmap(org_id, "100.65.0.20", &[]);
        let netmap_gen = global_registry().netmap.read().unwrap().generation;

        let mut advert_rx = advert_readiness();
        let _ = advert_rx.borrow_and_update();
        let mut peers_rx = active_peers_readiness();
        let _ = peers_rx.borrow_and_update();

        // 1. Bring `mh-kwg0` ready with 0 peers first -> both advert and peers notify.
        let empty_stats = WgInterfaceStatusResponse {
            interface_id: DEFAULT_KWG_IFNAME.into(),
            business_id: KWG_BUSINESS_ID.into(),
            ifname: DEFAULT_KWG_IFNAME.into(),
            listen_port: Some(DEFAULT_KWG_PORT),
            mtu: Some(DEFAULT_KWG_MTU_DIRECT),
            addresses: vec![format!("{local_kwg}/32")],
            desired_generation: 1,
            observed_generation: 1,
            condition: "ready".into(),
            last_error: None,
            routes_installed: 1,
            hard_stopped: false,
            peers: vec![],
        };
        let probes = MultihopProbeTracker::default();
        publish_active_state(
            netmap_gen,
            org_id,
            local_kwg,
            "local-pubkey-test",
            DEFAULT_KWG_PORT,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &empty_stats,
            &probes,
            now_unix,
        );
        assert!(advert_rx.has_changed().unwrap());
        let _ = advert_rx.borrow_and_update();
        assert!(peers_rx.has_changed().unwrap());
        let _ = peers_rx.borrow_and_update();

        // 2. Late peer activation while local advert stays IDENTICAL -> `advert_rx` does NOT
        //    change, yet `active_peers_readiness()` MUST fire immediately (`P1-R2-5`)!
        let peer_id = "peer-entry-10".to_string();
        let peer_spec = SyncedPeerSpec {
            public_key: "entry-pubkey-10".into(),
            endpoint: "198.51.100.10:51822".into(),
            allowed_ips: vec![format!("{entry_kwg}/32")],
            target_node_id: None,
            operator_override: false,
            overlay_ip: entry_overlay,
            kwg_ip: entry_kwg,
            routed_peers: vec![],
        };
        let mut peer_map = BTreeMap::new();
        peer_map.insert(peer_id.clone(), peer_spec.clone());
        let active_stats = WgInterfaceStatusResponse {
            peers: vec![WgPeerStatsView {
                peer_id,
                public_key: peer_spec.public_key.clone(),
                endpoint: Some(peer_spec.endpoint.clone()),
                allowed_ips: vec![format!("{entry_kwg}/32")],
                keepalive_secs: Some(KWG_KEEPALIVE_SECS),
                last_handshake_unix: Some(now_unix),
                tx_bytes: 0,
                rx_bytes: 0,
            }],
            ..empty_stats
        };
        publish_active_state(
            netmap_gen,
            org_id,
            local_kwg,
            "local-pubkey-test",
            DEFAULT_KWG_PORT,
            &peer_map,
            &peer_map,
            &active_stats,
            &probes,
            now_unix,
        );
        assert!(
            !advert_rx.has_changed().unwrap(),
            "local KWG advert did not change on peer activation"
        );
        assert!(
            peers_rx.has_changed().unwrap(),
            "P1-R2-5: active_peers_readiness MUST notify immediately when a peer becomes active"
        );
        let _ = peers_rx.borrow_and_update();

        // 3. Steady-state fresh handshake tick with same usable peer set MUST NOT spuriously fire!
        let mut tick_stats = active_stats.clone();
        tick_stats.peers[0].last_handshake_unix = Some(now_unix + 5);
        publish_active_state(
            netmap_gen,
            org_id,
            local_kwg,
            "local-pubkey-test",
            DEFAULT_KWG_PORT,
            &peer_map,
            &peer_map,
            &tick_stats,
            &probes,
            now_unix + 5,
        );
        assert!(
            !peers_rx.has_changed().unwrap(),
            "steady-state handshake refresh with unchanged usable peers must not churn"
        );

        clear_netmap();
    }
}
