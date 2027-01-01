// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-19 — start the org-relay server, if this device opted in.
//!
//! Process-wide and started once: the relay owns a single UDP socket, so it is
//! deliberately **not** per-org like [`crate::overlay::maybe_start`].
//!
//! # The default path costs nothing
//!
//! `relay_server_enabled` is FR-19's gate 4 — the refusal that survives a
//! compromised server — and it is opt-in, so a device that has not explicitly
//! turned this on binds no socket, spawns no task and logs nothing.
//!
//! # A failed bind is loud, and a successful one is not a promise
//!
//! If the port cannot be bound the daemon says so at `error!` with the reason,
//! rather than starting a relay that silently never answers. And the success
//! line states plainly that **binding is not reachability**: on a host with a
//! coturn DNAT the port is consumed in `PREROUTING` while `ss -ulnp` shows it
//! free and the socket receives nothing. That is not hypothetical — it is what
//! mars does, and it is why FR-19's E2E-3 nearly reached the opposite
//! conclusion about which port corporate egresses permit.
//!
//! # P2c: it forwards now
//!
//! Since P2c the socket is served by [`RelayServer`], which answers probes,
//! runs the authenticated bind, and forwards ciphertext between bound
//! members. Sessions still enter only through [`handle`] — P3 wires that to
//! the control-WS mint. Until then a relay serves probes and holds no sessions,
//! which is exactly P1's behaviour.

use meshharbor_id::ObjectId;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tunnel_core::overlay::orgrelay::backbone::{self, AuthorizedBridgeGrant, BridgeLeg};

use tunnel_core::overlay::orgrelay;
use tunnel_core::overlay::orgrelay::bind::CookieKey;
use tunnel_core::overlay::orgrelay::responder::ResponderCounts;
use tunnel_core::overlay::orgrelay::server::{
    RelayCounts, RelayHandle, RelayServer, RelayStats, UdpSocketTelemetrySnapshot,
};

use crate::vpn::fabric_client::{
    self, EligibleLink, FabricBusinessPolicy, FabricCarrierRoutingTable, FabricClientConfig,
    FabricClientHandle, LinkDirection, NetworkScope, RegisterRouteRequest, RouteDataplaneMode,
    RoutingEnforcementMode, RoutingMode, TrafficClass,
};

/// Business identifier registered with local `fabricd` for org-relay backbone UDP + outbound `/derp`.
const RELAY_FABRIC_BUSINESS_ID: &str = "meshharbor-relay";
/// Human-readable display name registered with local `fabricd`.
const RELAY_FABRIC_DISPLAY_NAME: &str = "MeshHarbor Relay";
/// Managed route ID prefix for backbone UDP routes (`mh-bb-<hash12>`).
const RELAY_FABRIC_BACKBONE_PREFIX: &str = "mh-bb-";
/// Controller-compiled HarborFabric business-edge route ID prefix (`hf-b-*`).
const RELAY_FABRIC_CONTROLLER_ROUTE_PREFIX: &str = "hf-b-";
/// Managed route ID prefix for outbound `/derp` TCP `splice` routes (`mh-derp-<hash12>`).
const RELAY_FABRIC_DERP_PREFIX: &str = "mh-derp-";
/// Logical peer identifier for backbone remote relays in `fabricd` reachability policy.
const RELAY_FABRIC_BACKBONE_TARGET_NODE: &str = "meshharbor-backbone";
/// Logical peer identifier for outbound `/derp` relays in `fabricd` reachability policy.
const RELAY_FABRIC_DERP_TARGET_NODE: &str = "meshharbor-derp";
/// Initial backoff when retrying `fabricd` discovery/registration after an unavailable startup.
const FABRIC_RETRY_BASE: Duration = Duration::from_secs(2);
/// Maximum backoff when retrying `fabricd` discovery/registration.
const FABRIC_RETRY_MAX: Duration = Duration::from_secs(30);
/// Periodic interval for reconciling `ctl_dns` / backbone endpoints against `fabricd`.
const FABRIC_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
/// Bounded wait for a retiring `fabricd` supervisor to finish an in-flight
/// reconcile + `client.shutdown()` route teardown before aborting it.
/// Exceeds `fabric_client`'s `RECONCILE_OVERALL_DEADLINE` (10s) +
/// `SHUTDOWN_TEARDOWN_DEADLINE` (5s).
const FABRIC_SUPERVISOR_JOIN_TIMEOUT: Duration = Duration::from_secs(18);

/// Initial backoff before re-admitting an evicted controller `hf-b-*` route when
/// `fabricd` still reports the identical `(route_id, local_listen_addr)` without
/// ever observing it absent (prevents tight-looping on a genuinely dead socket).
const CONTROLLER_ROUTE_EVICT_BACKOFF_BASE: Duration = Duration::from_secs(2);
/// Maximum exponential backoff ceiling for repeatedly-failing identical controller routes.
const CONTROLLER_ROUTE_EVICT_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Healthy window after which a controller route's consecutive-eviction streak resets.
const CONTROLLER_ROUTE_HEALTHY_RESET_WINDOW: Duration = Duration::from_secs(60);

type RelayFabricSlot = Arc<RwLock<Option<FabricClientHandle>>>;
type RelayCarrierPolicySlot = Arc<RwLock<Option<CarrierRoutingPolicy>>>;
/// Active controller-compiled (`hf-b-*`) loopback UDP routes for `"meshharbor-relay"`,
/// keyed by destination HarborFabric node ID (`effective_chain.last()`).
type RelayControllerRoutesSlot = Arc<RwLock<HashMap<String, fabric_client::ActiveFabricRoute>>>;
type RelayControllerRouteTrackerSlot = Arc<Mutex<ControllerRouteTracker>>;
type RelayBridgesSlot = Arc<Mutex<HashMap<ObjectId, NativeBridge>>>;
type RelayDesiredSnapshotFn =
    Arc<dyn Fn() -> (Option<backbone::LocalBackbonePolicy>, Vec<String>, Vec<String>) + Send + Sync>;

#[derive(Debug, Clone)]
struct ControllerRouteEviction {
    evicted_at: std::time::Instant,
    readmit_after: std::time::Instant,
    consecutive_evictions: u32,
    /// Set `true` once a post-eviction `GET /v1/routes` fails or omits this
    /// `(route_id, local_listen_addr)`, proving `fabricd` genuinely dropped it so
    /// reappearance can be re-admitted immediately.
    observed_absent: bool,
    /// `true` while held out of `controller_routes_slot`. Cleared upon re-admission,
    /// while retaining the streak record inside `CONTROLLER_ROUTE_HEALTHY_RESET_WINDOW`
    /// so repeated failures of a dead socket still back off exponentially.
    active_quarantine: bool,
}

#[derive(Debug)]
struct ControllerRouteTracker {
    evict_backoff_base: Duration,
    evict_backoff_max: Duration,
    evictions: HashMap<(String, SocketAddr), ControllerRouteEviction>,
    admission_seq: u64,
    admission_gen_by_dst: HashMap<String, u64>,
    wake: Arc<tokio::sync::Notify>,
}

impl ControllerRouteTracker {
    fn new() -> Self {
        Self::with_backoff(
            CONTROLLER_ROUTE_EVICT_BACKOFF_BASE,
            CONTROLLER_ROUTE_EVICT_BACKOFF_MAX,
        )
    }

    fn with_backoff(base: Duration, max: Duration) -> Self {
        Self {
            evict_backoff_base: base,
            evict_backoff_max: max.max(base),
            evictions: HashMap::new(),
            admission_seq: 0,
            admission_gen_by_dst: HashMap::new(),
            wake: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn compute_backoff(&self, consecutive_evictions: u32) -> Duration {
        let shift = consecutive_evictions.saturating_sub(1).min(10);
        let mult = 1u32 << shift;
        self.evict_backoff_base
            .saturating_mul(mult)
            .min(self.evict_backoff_max)
    }
}

struct ControllerRoutesReconcileResult {
    live_routes: HashMap<String, fabric_client::ActiveFabricRoute>,
    changed: bool,
    next_retry_after: Option<Duration>,
}

/// Controller-compiled `hf-b-*` UDP route selected atomically alongside its
/// `admission_gen` from `controller_route_tracker`, fencing subsequent eviction and
/// `CarrierPolicyRefused` reporting against newer replacements (`P1-R2-6`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectedControllerUdpRoute {
    route: fabric_client::ActiveFabricRoute,
    dst_node_id: String,
    admission_gen: u64,
}

/// Evict a failed controller `hf-b-*` route from the shared `controller_routes_slot`
/// ONLY if its live `admission_gen` matches `expected_admission_gen` (preventing stale
/// eviction even across identical-address `gen -> gen+1` replacement), invoke
/// `on_evicted_locked` WHILE STILL HOLDING `tracker` (serializing failure publication
/// against replacement admission & recovery publication, `P1-R3-4`), record exponential
/// cooldown / quarantine state under `tracker`, and wake the owning supervisor ONLY AFTER
/// releasing `tracker`.
///
/// Lock order: ALWAYS `tracker` -> `controller_routes_slot` -> `outcome_delivery()`.
fn evict_controller_route_with_hook<F>(
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
    stale_id: &str,
    stale_listen: SocketAddr,
    expected_admission_gen: u64,
    now: std::time::Instant,
    on_evicted_locked: F,
) -> bool
where
    F: FnOnce(),
{
    if expected_admission_gen == 0 {
        return false;
    }
    let stale_listen = canonical_sock_addr(stale_listen);
    let wake = {
        let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
        let mut guard = controller_routes_slot
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut evicted_dsts = Vec::new();
        guard.retain(|dst, r| {
            let matches = r.route_id == stale_id
                && canonical_sock_addr(r.local_listen_addr) == stale_listen
                && tr.admission_gen_by_dst.get(dst).copied() == Some(expected_admission_gen);
            if matches {
                evicted_dsts.push(dst.clone());
            }
            !matches
        });
        drop(guard);
        if evicted_dsts.is_empty() {
            return false;
        }
        for dst in evicted_dsts {
            tr.admission_gen_by_dst.remove(&dst);
        }
        let key = (stale_id.to_owned(), stale_listen);
        let prev_streak = tr
            .evictions
            .get(&key)
            .filter(|ev| {
                now.saturating_duration_since(ev.evicted_at) < CONTROLLER_ROUTE_HEALTHY_RESET_WINDOW
            })
            .map(|ev| ev.consecutive_evictions)
            .unwrap_or(0);
        let consecutive_evictions = prev_streak.saturating_add(1);
        let backoff = tr.compute_backoff(consecutive_evictions);
        tr.evictions.insert(
            key,
            ControllerRouteEviction {
                evicted_at: now,
                readmit_after: now + backoff,
                consecutive_evictions,
                observed_absent: false,
                active_quarantine: true,
            },
        );
        // P1-R3-4: Enqueue failure outcome while holding `tracker` BEFORE releasing
        // `tracker` and waking reconciliation so replacement B's `CarrierRouteRecovered`
        // can NEVER precede this generation's `CarrierPolicyRefused`!
        on_evicted_locked();
        Arc::clone(&tr.wake)
    };
    wake.notify_one();
    notify_fabric_reconcile();
    true
}

#[cfg(test)]
fn evict_controller_route(
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
    stale_id: &str,
    stale_listen: SocketAddr,
    expected_admission_gen: u64,
    now: std::time::Instant,
) -> bool {
    evict_controller_route_with_hook(
        controller_routes_slot,
        tracker,
        stale_id,
        stale_listen,
        expected_admission_gen,
        now,
        || {},
    )
}

type ControllerRouteRecoveryKey = (String, SocketAddr, u64);
type ControllerRouteRecoveryMap = HashMap<SocketAddr, ControllerRouteRecoveryKey>;
type ControllerRouteRecoveryCtx<'a> = (
    &'a CarrierRoutingPolicy,
    &'a [String],
    &'a mut ControllerRouteRecoveryMap,
);

/// Publish `CarrierRouteRecovered` events for newly-admitted or changed controller-route
/// targets WHILE HOLDING `tracker`, strictly serializing recovery publication against
/// generation transitions and `CarrierPolicyRefused` publication (`P1-R3-4`).
fn publish_controller_route_recoveries_locked(
    cp: &CarrierRoutingPolicy,
    live_routes: &HashMap<String, fabric_client::ActiveFabricRoute>,
    admission_gens: &HashMap<String, u64>,
    bb_endpoints: &[String],
    last_seen_ctrl_targets: &mut ControllerRouteRecoveryMap,
) {
    let mut next_ctrl_targets: ControllerRouteRecoveryMap = HashMap::new();
    for raw in bb_endpoints {
        let Ok(ep) = raw.trim().parse::<SocketAddr>() else {
            continue;
        };
        let ep = canonical_sock_addr(ep);
        if let Some(dst_node_id) = cp.resolve_fib_dst_node_id(ep.ip())
            && let Some(ctrl_route) =
                resolve_controller_multihop_udp_route_from(cp, live_routes, ep.ip())
        {
            let admission_gen = admission_gens.get(dst_node_id).copied().unwrap_or(0);
            let key = (
                ctrl_route.route_id,
                ctrl_route.local_listen_addr,
                admission_gen,
            );
            if last_seen_ctrl_targets.get(&ep) != Some(&key) {
                emit_carrier_route_recovered(ep);
            }
            next_ctrl_targets.insert(ep, key);
        }
    }
    *last_seen_ctrl_targets = next_ctrl_targets;
}

/// Reconcile freshly-listed controller `hf-b-*` UDP routes against the ACTUAL
/// shared `controller_routes_slot` and quarantine tracker so an evicted route is
/// cleanly re-admitted (with a fresh monotonic `admission_gen`) as soon as `fabricd`
/// reports it usable again — even when `fabricd` recovers with the identical
/// `(route_id, local_listen_addr)` — while preventing tight-looping on a dead socket.
///
/// When `recovery_ctx` is provided, emits `CarrierRouteRecovered` into the ordered
/// outcome queue WHILE STILL HOLDING `tracker` so admission and recovery publication
/// are strictly serialized against failure eviction + `CarrierPolicyRefused` (`P1-R3-4`).
///
/// Lock order: ALWAYS `tracker` -> `controller_routes_slot` -> `outcome_delivery()`.
fn reconcile_controller_routes(
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
    listed_ctrl: HashMap<String, fabric_client::ActiveFabricRoute>,
    list_started_at: std::time::Instant,
    now: std::time::Instant,
    recovery_ctx: Option<ControllerRouteRecoveryCtx<'_>>,
) -> ControllerRoutesReconcileResult {
    let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());

    // Prune expired historical streak entries that are no longer quarantined.
    tr.evictions.retain(|_, ev| {
        ev.active_quarantine
            || now.saturating_duration_since(ev.evicted_at) < CONTROLLER_ROUTE_HEALTHY_RESET_WINDOW
    });

    // Any actively quarantined route NOT present in a post-eviction `GET /v1/routes`
    // listing has been genuinely withdrawn by `fabricd`, so its future reappearance
    // can be re-admitted immediately without waiting out cooldown.
    let listed_keys: std::collections::HashSet<(String, SocketAddr)> = listed_ctrl
        .values()
        .map(|r| (r.route_id.clone(), canonical_sock_addr(r.local_listen_addr)))
        .collect();
    let mut earliest_retry: Option<Duration> = None;
    for (key, ev) in tr.evictions.iter_mut() {
        if !ev.active_quarantine {
            continue;
        }
        if list_started_at >= ev.evicted_at && !listed_keys.contains(key) {
            ev.observed_absent = true;
        }
    }

    let mut effective: HashMap<String, fabric_client::ActiveFabricRoute> =
        HashMap::with_capacity(listed_ctrl.len());
    for (dst, route) in listed_ctrl {
        let key = (
            route.route_id.clone(),
            canonical_sock_addr(route.local_listen_addr),
        );
        if let Some(ev) = tr.evictions.get_mut(&key)
            && ev.active_quarantine
        {
            // Reject stale `GET /v1/routes` snapshots started BEFORE the eviction, and
            // hold identical still-listed routes out until cooldown expires unless
            // `fabricd` was observed to withdraw and re-publish the route.
            let stale_snapshot = list_started_at < ev.evicted_at;
            let cooldown_ready = now >= ev.readmit_after;
            if stale_snapshot || (!ev.observed_absent && !cooldown_ready) {
                let wait = if stale_snapshot {
                    Duration::from_millis(1)
                } else {
                    ev.readmit_after.saturating_duration_since(now)
                };
                earliest_retry = Some(match earliest_retry {
                    Some(cur) => cur.min(wait),
                    None => wait,
                });
                continue;
            }
            ev.active_quarantine = false;
            ev.observed_absent = false;
        }
        effective.insert(dst, route);
    }

    // If any quarantined route was observed absent and has not reappeared yet,
    // ask the supervisor to poll promptly using retry backoff rather than 30s idle.
    let awaiting_reappearance = tr
        .evictions
        .values()
        .any(|ev| ev.active_quarantine && ev.observed_absent);
    if awaiting_reappearance {
        let poll = tr.evict_backoff_base;
        earliest_retry = Some(match earliest_retry {
            Some(cur) => cur.min(poll),
            None => poll,
        });
    }

    let mut guard = controller_routes_slot
        .write()
        .unwrap_or_else(|e| e.into_inner());
    let changed = *guard != effective;
    if changed {
        for (dst, next_route) in &effective {
            let prev_same = guard.get(dst).is_some_and(|prev| {
                prev.route_id == next_route.route_id
                    && canonical_sock_addr(prev.local_listen_addr)
                        == canonical_sock_addr(next_route.local_listen_addr)
            });
            if !prev_same || !tr.admission_gen_by_dst.contains_key(dst) {
                tr.admission_seq = tr.admission_seq.saturating_add(1).max(1);
                let seq = tr.admission_seq;
                tr.admission_gen_by_dst.insert(dst.clone(), seq);
            }
        }
        tr.admission_gen_by_dst
            .retain(|dst, _| effective.contains_key(dst));
        *guard = effective.clone();
    } else {
        tr.admission_gen_by_dst
            .retain(|dst, _| guard.contains_key(dst));
    }
    let live_routes = guard.clone();
    let admission_gens = tr.admission_gen_by_dst.clone();
    drop(guard);
    if let Some((cp, bb_endpoints, last_seen_ctrl_targets)) = recovery_ctx {
        publish_controller_route_recoveries_locked(
            cp,
            &live_routes,
            &admission_gens,
            bb_endpoints,
            last_seen_ctrl_targets,
        );
    }
    drop(tr);

    ControllerRoutesReconcileResult {
        live_routes,
        changed,
        next_retry_after: earliest_retry,
    }
}

/// Record a failed post-eviction `GET /v1/routes` probe (e.g. during `fabricd`
/// restart) so quarantined routes are marked `observed_absent = true`, publish any
/// recovery notifications while still holding `tracker` (`P1-R3-4`), and return the
/// actual current live controller routes snapshot.
fn snapshot_controller_routes_after_probe_error(
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
    list_started_at: std::time::Instant,
    recovery_ctx: Option<ControllerRouteRecoveryCtx<'_>>,
) -> (
    HashMap<String, fabric_client::ActiveFabricRoute>,
    Option<Duration>,
) {
    let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
    let mut has_quarantined = false;
    for ev in tr.evictions.values_mut() {
        if ev.active_quarantine {
            has_quarantined = true;
            if list_started_at >= ev.evicted_at {
                ev.observed_absent = true;
            }
        }
    }
    let guard = controller_routes_slot
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let live_routes = guard.clone();
    drop(guard);
    tr.admission_gen_by_dst
        .retain(|dst, _| live_routes.contains_key(dst));
    let admission_gens = tr.admission_gen_by_dst.clone();
    if let Some((cp, bb_endpoints, last_seen_ctrl_targets)) = recovery_ctx {
        publish_controller_route_recoveries_locked(
            cp,
            &live_routes,
            &admission_gens,
            bb_endpoints,
            last_seen_ctrl_targets,
        );
    }
    let retry_after = has_quarantined.then_some(tr.evict_backoff_base);
    (live_routes, retry_after)
}

fn clear_controller_routes(
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
) {
    let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
    let mut guard = controller_routes_slot
        .write()
        .unwrap_or_else(|e| e.into_inner());
    guard.clear();
    tr.admission_gen_by_dst.clear();
    tr.evictions.clear();
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CarrierNeighborRule {
    peer_node_id: String,
    egress_if: Option<String>,
    scope: Option<NetworkScope>,
    direction: Option<LinkDirection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CarrierEndpointVerdict<'a> {
    /// Exempt non-carrier IP (loopback, overlay CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`).
    ExemptNonCarrier,
    /// Explicitly listed in `authorized_neighbors[*].forbidden_ips`.
    Forbidden,
    /// Explicitly listed in `authorized_neighbors[*].allowed_ips` (primary or backup).
    AuthorizedNeighbor(&'a CarrierNeighborRule),
    /// Known carrier backbone node (`fib[*].dst_ips`, `default_route.dst_ips`, or
    /// `known_backbone_ips`) that is NOT an authorized neighbor.
    NonNeighborCarrier,
    /// Custom non-carrier IP not present in the carrier routing table (operator freedom).
    CustomExternal,
}

/// Precompiled per-tick Carrier Backbone filtering and enforcement policy derived from
/// `fabricd`'s `GET /v1/routing/table`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CarrierRoutingPolicy {
    local_node_id: String,
    enforcement_mode: RoutingEnforcementMode,
    no_transit: bool,
    /// Explicitly forbidden peer IPs/CIDRs (always takes precedence over `authorized`).
    forbidden: Vec<ipnet::IpNet>,
    /// Authorized direct neighbor IPs/CIDRs (primary + backup, sorted deterministically).
    authorized: Vec<(ipnet::IpNet, CarrierNeighborRule)>,
    /// All known carrier backbone node IPs/CIDRs from `fib[*].dst_ips`, `default_route.dst_ips`,
    /// and `known_backbone_ips`.
    known_carrier_nodes: Vec<ipnet::IpNet>,
    /// Local host's own known IPs/CIDRs from `table.local_self_ips` and any `fib` entry
    /// matching `local_node_id`, so self-endpoints never register `manual_override` loopback-to-self routes.
    local_self_ips: Vec<ipnet::IpNet>,
    /// Remote carrier destination node IDs mapped from `table.fib[*].dst_ips` (sorted by
    /// descending prefix length then node ID for deterministic longest-prefix match), used to
    /// resolve `NonNeighborCarrier` backbone peers to controller-compiled `hf-b-*` UDP routes.
    fib_dst_nodes: Vec<(ipnet::IpNet, String)>,
}

fn parse_carrier_ip_net(raw: &str) -> Option<ipnet::IpNet> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ipnet::IpNet::from(canonical_ip(ip)));
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(ipnet::IpNet::from(canonical_ip(sa.ip())));
    }
    if let Ok(net) = trimmed.parse::<ipnet::IpNet>() {
        return Some(match net {
            ipnet::IpNet::V6(v6) => {
                if v6.prefix_len() == 128
                    && let Some(v4) = v6.addr().to_ipv4_mapped()
                {
                    ipnet::IpNet::from(IpAddr::V4(v4))
                } else {
                    ipnet::IpNet::V6(v6)
                }
            }
            v4 => v4,
        });
    }
    None
}

impl CarrierRoutingPolicy {
    fn from_table(table: &FabricCarrierRoutingTable, business_id: &str) -> Option<Self> {
        if table.enforcement_mode == RoutingEnforcementMode::Disabled {
            return None;
        }
        if table
            .exempt_businesses
            .iter()
            .any(|b| b.trim() == business_id)
        {
            return None;
        }

        let mut forbidden: Vec<ipnet::IpNet> = Vec::new();
        for neighbor in &table.authorized_neighbors {
            for raw_ip in &neighbor.forbidden_ips {
                if let Some(net) = parse_carrier_ip_net(raw_ip)
                    && !forbidden.contains(&net)
                {
                    forbidden.push(net);
                }
            }
        }

        let mut sorted_neighbors: Vec<&fabric_client::AuthorizedNeighbor> =
            table.authorized_neighbors.iter().collect();
        sorted_neighbors.sort_by(|a, b| {
            (a.backup_only, a.priority, a.peer_node_id.as_str()).cmp(&(
                b.backup_only,
                b.priority,
                b.peer_node_id.as_str(),
            ))
        });

        let mut authorized: Vec<(ipnet::IpNet, CarrierNeighborRule)> = Vec::new();
        for neighbor in sorted_neighbors {
            let rule = CarrierNeighborRule {
                peer_node_id: neighbor.peer_node_id.trim().to_owned(),
                egress_if: neighbor
                    .egress_if
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                scope: neighbor.scope,
                direction: neighbor.direction,
            };
            for raw_ip in &neighbor.allowed_ips {
                if let Some(net) = parse_carrier_ip_net(raw_ip)
                    && !authorized.iter().any(|(existing, _)| *existing == net)
                {
                    authorized.push((net, rule.clone()));
                }
            }
        }

        let local_node_id = table.local_node_id.trim().to_owned();

        let mut local_self_ips: Vec<ipnet::IpNet> = Vec::new();
        for raw_ip in &table.local_self_ips {
            if let Some(net) = parse_carrier_ip_net(raw_ip)
                && !local_self_ips.contains(&net)
            {
                local_self_ips.push(net);
            }
        }

        let mut fib_dst_nodes: Vec<(ipnet::IpNet, String)> = Vec::new();
        for (fib_key, entry) in &table.fib {
            let dst_node_id = {
                let id = entry.dst_node_id.trim();
                if !id.is_empty() { id } else { fib_key.trim() }
            };
            if dst_node_id.is_empty() {
                continue;
            }
            if !local_node_id.is_empty() && dst_node_id == local_node_id {
                for raw_ip in &entry.dst_ips {
                    if let Some(net) = parse_carrier_ip_net(raw_ip)
                        && !local_self_ips.contains(&net)
                    {
                        local_self_ips.push(net);
                    }
                }
                continue;
            }
            for raw_ip in &entry.dst_ips {
                if let Some(net) = parse_carrier_ip_net(raw_ip)
                    && !fib_dst_nodes.iter().any(|(existing, _)| *existing == net)
                {
                    fib_dst_nodes.push((net, dst_node_id.to_owned()));
                }
            }
        }
        fib_dst_nodes.sort_by(|a, b| {
            b.0.prefix_len()
                .cmp(&a.0.prefix_len())
                .then_with(|| a.1.cmp(&b.1))
        });

        let mut known_carrier_nodes: Vec<ipnet::IpNet> = Vec::new();
        for raw_ip in table
            .fib
            .values()
            .chain(table.default_route.iter())
            .flat_map(|entry| entry.dst_ips.iter())
            .chain(table.known_backbone_ips.iter())
        {
            if let Some(net) = parse_carrier_ip_net(raw_ip)
                && !known_carrier_nodes.contains(&net)
            {
                known_carrier_nodes.push(net);
            }
        }

        Some(Self {
            local_node_id,
            enforcement_mode: table.enforcement_mode,
            no_transit: table.no_transit,
            forbidden,
            authorized,
            known_carrier_nodes,
            local_self_ips,
            fib_dst_nodes,
        })
    }

    fn is_self_ip(&self, raw_ip: IpAddr) -> bool {
        let ip = canonical_ip(raw_ip);
        self.local_self_ips.iter().any(|net| net.contains(&ip))
    }

    fn resolve_fib_dst_node_id(&self, raw_ip: IpAddr) -> Option<&str> {
        let ip = canonical_ip(raw_ip);
        self.fib_dst_nodes
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, node_id)| node_id.as_str())
    }

    fn classify(&self, raw_ip: IpAddr) -> CarrierEndpointVerdict<'_> {
        let ip = canonical_ip(raw_ip);
        if backbone::is_exempt_non_carrier_ip(ip) {
            return CarrierEndpointVerdict::ExemptNonCarrier;
        }
        if self.forbidden.iter().any(|net| net.contains(&ip)) {
            return CarrierEndpointVerdict::Forbidden;
        }
        if let Some((_, rule)) = self.authorized.iter().find(|(net, _)| net.contains(&ip)) {
            return CarrierEndpointVerdict::AuthorizedNeighbor(rule);
        }
        if self.known_carrier_nodes.iter().any(|net| net.contains(&ip)) {
            return CarrierEndpointVerdict::NonNeighborCarrier;
        }
        CarrierEndpointVerdict::CustomExternal
    }

    fn blocks_direct(&self, raw_ip: IpAddr) -> bool {
        !backbone::is_exempt_non_carrier_ip(raw_ip)
            && self.enforcement_mode == RoutingEnforcementMode::Enforce
            && matches!(
                self.classify(raw_ip),
                CarrierEndpointVerdict::Forbidden | CarrierEndpointVerdict::NonNeighborCarrier
            )
    }

    fn enforced_backbone_filter(&self) -> Option<backbone::CarrierBackboneFilter> {
        if self.enforcement_mode != RoutingEnforcementMode::Enforce {
            return None;
        }
        Some(backbone::CarrierBackboneFilter {
            forbidden: self.forbidden.clone(),
            authorized: self.authorized.iter().map(|(net, _)| *net).collect(),
            known_carrier: self.known_carrier_nodes.clone(),
        })
    }
}

fn carrier_blocks_direct(slot: &RelayCarrierPolicySlot, ip: IpAddr) -> bool {
    if backbone::is_exempt_non_carrier_ip(ip) || backbone::has_manual_backbone_env_override() {
        return false;
    }
    slot.read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|cp| cp.blocks_direct(ip))
}

fn prepare_bridge_attempt_via_fabric(
    carrier_slot: &RelayCarrierPolicySlot,
    remote_ip: IpAddr,
    via_is_some: bool,
    via_fabric: &std::sync::atomic::AtomicBool,
) -> std::io::Result<()> {
    if !via_is_some && carrier_blocks_direct(carrier_slot, remote_ip) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            CARRIER_POLICY_DIRECT_FORBIDDEN_ERR,
        ));
    }
    via_fabric.store(via_is_some, std::sync::atomic::Ordering::SeqCst);
    if !via_is_some && carrier_blocks_direct(carrier_slot, remote_ip) {
        via_fabric.store(true, std::sync::atomic::Ordering::SeqCst);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            CARRIER_POLICY_DIRECT_FORBIDDEN_ERR,
        ));
    }
    Ok(())
}

/// Immediately abort and remove any active direct backbone bridge whose target IP
/// is now prohibited by `carrier_policy` (e.g., after `fabricd` starts/recovers
/// with `enforcement_mode == Enforce`). Respects manual operator overrides and
/// leaves authorized neighbors, exempt non-carrier IPs, custom external endpoints,
/// and `fabricd`-routed bridges untouched.
///
/// Outcome publication goes through `report_controller_route_bridge_failure` so
/// `CarrierPolicyRefused` is revalidated against live `controller_routes_slot`
/// and serialized under `controller_route_tracker` (`P1-R3-4`).
fn prune_prohibited_direct_bridges(
    bridges: &RelayBridgesSlot,
    carrier_slot: &RelayCarrierPolicySlot,
    controller_routes_slot: &RelayControllerRoutesSlot,
    controller_route_tracker: &RelayControllerRouteTrackerSlot,
    carrier_policy: Option<&CarrierRoutingPolicy>,
    manual_operator_override: bool,
) -> usize {
    if manual_operator_override {
        return 0;
    }
    let Some(cp) = carrier_policy else {
        return 0;
    };
    if cp.enforcement_mode != RoutingEnforcementMode::Enforce {
        return 0;
    }
    let removed: Vec<(ObjectId, NativeBridge)> = {
        let mut entries = bridges.lock().unwrap_or_else(|e| e.into_inner());
        let to_remove: Vec<ObjectId> = entries
            .iter()
            .filter(|(_, bridge)| {
                !bridge
                    .via_fabric
                    .load(std::sync::atomic::Ordering::SeqCst)
                    && cp.blocks_direct(bridge.remote.ip())
            })
            .map(|(id, _)| *id)
            .collect();
        to_remove
            .into_iter()
            .filter_map(|id| entries.remove(&id).map(|bridge| (id, bridge)))
            .collect()
    };
    let count = removed.len();
    for (trial_id, bridge) in removed {
        tracing::warn!(
            %trial_id,
            remote = %bridge.remote,
            local_node = %cp.local_node_id,
            "org-relay: terminating active direct backbone bridge prohibited by updated HarborFabric carrier policy"
        );
        let generation = bridge.generation;
        let source_agent_id = bridge.source_agent_id;
        let target_agent_id = bridge.target_agent_id;
        let remote = bridge.remote;
        drop(bridge);
        report_controller_route_bridge_failure(
            carrier_slot,
            controller_routes_slot,
            controller_route_tracker,
            None,
            trial_id,
            generation,
            source_agent_id,
            target_agent_id,
            remote,
            meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierPolicyRefused,
            std::time::Instant::now(),
        );
    }
    count
}

struct RelayController {
    server_task: tokio::task::JoinHandle<()>,
    fabric_stop: watch::Sender<bool>,
    fabric_supervisor: Option<tokio::task::JoinHandle<()>>,
}

/// Process-wide listener snapshot populated while bound and cleared on stop.
static RUNNING: OnceLock<RwLock<Option<Running>>> = OnceLock::new();
static CONTROLLER: OnceLock<tokio::sync::Mutex<Option<RelayController>>> = OnceLock::new();
/// Refcounted outbound `/derp` upstream `host:port`s registered by active `derp.rs` owners.
static DERP_FABRIC_UPSTREAMS: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
/// Monotonic revision signal waking the `fabricd` supervisor on endpoint/policy/DERP changes.
static FABRIC_RECONCILE_TX: OnceLock<watch::Sender<u64>> = OnceLock::new();
/// Unified state serializing sink generation, local agent identity, active
/// drain-worker cancellation, and FIFO outcome queue under ONE lock so
/// generation validation, dequeue, and synchronous `permit.send(msg)` can NEVER
/// race with sink replacement or `RelayWsSinkGuard::drop` (`Codex R5 #5 / F12`).
#[derive(Default)]
struct OutcomeDeliveryState {
    sink_gen: u64,
    local_agent_id: Option<ObjectId>,
    active_cancel: Option<tokio_util::sync::CancellationToken>,
    queue: VecDeque<(std::time::Instant, meshharbor_remote_control::signaling::ClientMsg)>,
}

static OUTCOME_DELIVERY: OnceLock<Mutex<OutcomeDeliveryState>> = OnceLock::new();
static OUTCOME_WS_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PENDING_OUTCOME_NOTIFY: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();
static OUTCOME_DELIVERY_DROPPED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
const MAX_PENDING_BRIDGE_OUTCOMES: usize = 64;
const PENDING_BRIDGE_OUTCOME_TTL: Duration = Duration::from_secs(120);

fn outcome_delivery() -> &'static Mutex<OutcomeDeliveryState> {
    OUTCOME_DELIVERY.get_or_init(|| Mutex::new(OutcomeDeliveryState::default()))
}

fn pending_outcome_notify() -> &'static Arc<tokio::sync::Notify> {
    PENDING_OUTCOME_NOTIFY.get_or_init(|| Arc::new(tokio::sync::Notify::new()))
}

pub fn outcome_delivery_dropped_count() -> u64 {
    OUTCOME_DELIVERY_DROPPED.load(std::sync::atomic::Ordering::Relaxed)
}

fn same_bridge_outcome(
    a: &meshharbor_remote_control::signaling::ClientMsg,
    b: &meshharbor_remote_control::signaling::ClientMsg,
) -> bool {
    use meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome;
    match (a, b) {
        (
            OverlayRelayBridgeOutcome {
                trial_id: t1,
                generation: g1,
                source_agent_id: s1,
                target_agent_id: d1,
                remote_endpoint: e1,
                reason: r1,
            },
            OverlayRelayBridgeOutcome {
                trial_id: t2,
                generation: g2,
                source_agent_id: s2,
                target_agent_id: d2,
                remote_endpoint: e2,
                reason: r2,
            },
        ) => t1 == t2 && g1 == g2 && s1 == s2 && d1 == d2 && e1 == e2 && r1 == r2,
        _ => false,
    }
}

fn prune_expired_locked(
    q: &mut VecDeque<(std::time::Instant, meshharbor_remote_control::signaling::ClientMsg)>,
    now: std::time::Instant,
) {
    while q
        .front()
        .is_some_and(|(ts, _)| now.saturating_duration_since(*ts) >= PENDING_BRIDGE_OUTCOME_TTL)
    {
        q.pop_front();
    }
}

fn enqueue_pending_bridge_outcome(msg: meshharbor_remote_control::signaling::ClientMsg) {
    let now = std::time::Instant::now();
    let mut st = outcome_delivery().lock().unwrap_or_else(|e| e.into_inner());
    prune_expired_locked(&mut st.queue, now);
    if st
        .queue
        .iter()
        .any(|(_, existing)| same_bridge_outcome(existing, &msg))
    {
        return;
    }
    if st.queue.len() >= MAX_PENDING_BRIDGE_OUTCOMES {
        st.queue.pop_front();
        OUTCOME_DELIVERY_DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    st.queue.push_back((now, msg));
    drop(st);
    pending_outcome_notify().notify_one();
}

fn peek_has_fresh_pending_bridge_outcome() -> bool {
    let now = std::time::Instant::now();
    let mut st = outcome_delivery().lock().unwrap_or_else(|e| e.into_inner());
    prune_expired_locked(&mut st.queue, now);
    !st.queue.is_empty()
}

/// Atomically validate `sink_gen`, pop the oldest fresh queued report, AND
/// deliver it through the already-reserved `permit` while holding the single
/// `OUTCOME_DELIVERY` lock (`Codex R5 #5 / F12`). `permit.send(msg)` is O(1)
/// non-blocking, so a retired worker can NEVER dequeue or deliver on an old
/// channel once `attach_ws_sink` or `RelayWsSinkGuard::drop` rotates `sink_gen`.
fn try_pop_and_deliver_for_sink(
    sink_gen: u64,
    cancel: &tokio_util::sync::CancellationToken,
    permit: tokio::sync::mpsc::Permit<'_, meshharbor_remote_control::signaling::ClientMsg>,
) -> bool {
    let now = std::time::Instant::now();
    let mut st = outcome_delivery().lock().unwrap_or_else(|e| e.into_inner());
    if st.sink_gen != sink_gen || cancel.is_cancelled() {
        return false;
    }
    prune_expired_locked(&mut st.queue, now);
    if let Some((_, msg)) = st.queue.pop_front() {
        permit.send(msg);
        true
    } else {
        false
    }
}

/// RAII guard clearing the relay bridge outcome WS sink and stopping its
/// capacity-driven drain worker when the primary WS disconnects (`Codex R3 #10`, `Codex R5 #5`).
pub struct RelayWsSinkGuard {
    sink_gen: u64,
    cancel: tokio_util::sync::CancellationToken,
}

impl Drop for RelayWsSinkGuard {
    fn drop(&mut self) {
        // Rotate/clear sink ownership under the SAME lock that gates dequeue+send!
        let mut st = outcome_delivery().lock().unwrap_or_else(|e| e.into_inner());
        self.cancel.cancel();
        if st.sink_gen == self.sink_gen {
            st.sink_gen = 0;
            st.local_agent_id = None;
            st.active_cancel = None;
        }
    }
}

/// Bind the primary agent WS outbound channel so backbone bridge refusals and
/// managed-route recoveries are delivered in strict FIFO order by a single
/// connection-owned reserve-before-pop drain worker atomically serialized
/// against sink replacement (`BUG-03`, `P2-7`, `P2-10`, `Codex R4 F12`, `Codex R5 #5`).
pub fn attach_ws_sink(
    local_agent_id: Option<ObjectId>,
    tx: tokio::sync::mpsc::Sender<meshharbor_remote_control::signaling::ClientMsg>,
) -> RelayWsSinkGuard {
    let sink_gen = OUTCOME_WS_GEN
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .wrapping_add(1)
        .max(1);
    let cancel = tokio_util::sync::CancellationToken::new();
    // Atomically supersede any previous sink and flush immediately-available
    // capacity under the SAME lock before spawning the sole drain worker.
    {
        let mut st = outcome_delivery().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_cancel) = st.active_cancel.take() {
            prev_cancel.cancel();
        }
        st.sink_gen = sink_gen;
        st.local_agent_id = local_agent_id;
        st.active_cancel = Some(cancel.clone());
        let now = std::time::Instant::now();
        prune_expired_locked(&mut st.queue, now);
        while !st.queue.is_empty() {
            match tx.try_reserve() {
                Ok(permit) => {
                    if let Some((_, msg)) = st.queue.pop_front() {
                        permit.send(msg);
                    }
                }
                Err(_) => break,
            }
        }
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        let cancel_task = cancel.clone();
        let notify = Arc::clone(pending_outcome_notify());
        rt.spawn(async move {
            loop {
                if cancel_task.is_cancelled() {
                    return;
                }
                if peek_has_fresh_pending_bridge_outcome() {
                    tokio::select! {
                        biased;
                        _ = cancel_task.cancelled() => return,
                        permit = tx.reserve() => {
                            match permit {
                                Ok(p) => {
                                    if !try_pop_and_deliver_for_sink(sink_gen, &cancel_task, p)
                                        && cancel_task.is_cancelled()
                                    {
                                        return;
                                    }
                                }
                                Err(_) => return,
                            }
                        }
                    }
                    continue;
                }
                tokio::select! {
                    biased;
                    _ = cancel_task.cancelled() => break,
                    _ = notify.notified() => {}
                }
            }
        });
    }
    RelayWsSinkGuard { sink_gen, cancel }
}

fn emit_bridge_outcome(
    trial_id: ObjectId,
    generation: u64,
    source_agent_id: ObjectId,
    target_agent_id: ObjectId,
    remote: SocketAddr,
    reason: meshharbor_remote_control::signaling::RelayBridgeOutcomeReason,
) {
    let canonical = canonical_sock_addr(remote);
    if canonical.ip().is_loopback() || canonical.ip().is_unspecified() {
        return;
    }
    let msg = meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome {
        trial_id,
        generation,
        source_agent_id,
        target_agent_id,
        remote_endpoint: canonical.to_string(),
        reason,
    };
    enqueue_pending_bridge_outcome(msg);
}

fn emit_carrier_route_recovered(remote: SocketAddr) {
    let local_agent_id = outcome_delivery()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .local_agent_id;
    let Some(aid) = local_agent_id else {
        return;
    };
    emit_bridge_outcome(
        ObjectId::new(),
        0,
        aid,
        aid,
        remote,
        meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierRouteRecovered,
    );
}

fn running_slot() -> &'static RwLock<Option<Running>> {
    RUNNING.get_or_init(|| RwLock::new(None))
}

fn controller_lock() -> &'static tokio::sync::Mutex<Option<RelayController>> {
    CONTROLLER.get_or_init(|| tokio::sync::Mutex::new(None))
}

fn derp_fabric_upstreams_slot() -> &'static Mutex<HashMap<String, usize>> {
    DERP_FABRIC_UPSTREAMS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn fabric_reconcile_sender() -> &'static watch::Sender<u64> {
    FABRIC_RECONCILE_TX.get_or_init(|| watch::channel(0).0)
}

fn notify_fabric_reconcile() {
    fabric_reconcile_sender().send_modify(|n| *n = n.wrapping_add(1));
}

fn registered_derp_upstreams() -> Vec<String> {
    let mut out: Vec<String> = derp_fabric_upstreams_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect();
    out.sort();
    out
}

/// RAII registration of an outbound `/derp` upstream `host:port` so the active
/// Linux `relay_server` `fabricd` supervisor maintains a `mh-derp-<hash12>` TCP
/// `splice` route while the `/derp` owner is alive and tears it down on drop.
pub struct DerpFabricUpstreamGuard {
    upstream: Option<String>,
}

impl Drop for DerpFabricUpstreamGuard {
    fn drop(&mut self) {
        if let Some(upstream) = self.upstream.take() {
            let mut map = derp_fabric_upstreams_slot()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut changed = false;
            if let Some(count) = map.get_mut(&upstream) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&upstream);
                    changed = true;
                }
            }
            drop(map);
            if changed {
                notify_fabric_reconcile();
            }
        }
    }
}

/// Register an outbound `/derp` URL's `host:port` for optional local `fabricd`
/// TCP `splice` routing on Linux forwarding nodes. Inert (zero-cost) off Linux.
pub fn register_derp_fabric_upstream(url: &str) -> DerpFabricUpstreamGuard {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = url;
        DerpFabricUpstreamGuard { upstream: None }
    }
    #[cfg(target_os = "linux")]
    {
        let Some((host, port)) = crate::ws_connect::host_port(url) else {
            return DerpFabricUpstreamGuard { upstream: None };
        };
        let hostport = tunnel_core::ctl_dns::hostport(&host, port);
        let inserted_new = {
            let mut map = derp_fabric_upstreams_slot()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(hostport.clone()).or_insert(0);
            let was_zero = *entry == 0;
            *entry += 1;
            was_zero
        };
        if inserted_new {
            notify_fabric_reconcile();
        }
        DerpFabricUpstreamGuard {
            upstream: Some(hostport),
        }
    }
}

/// Fast lock-free-style check whether local `fabricd` is currently attached to
/// the running org-relay server. Always `false` off Linux, when not serving, or
/// when `fabricd` is absent.
pub fn has_active_fabric() -> bool {
    active_running().is_some_and(|r| {
        r.fabric
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    })
}

/// Look up an active managed `mh-derp-<hash12>` TCP `splice` route in local
/// `fabricd` for `target`, returning `(route_id, local_listen_addr)`.
pub fn lookup_derp_fabric_route(target: SocketAddr) -> Option<(String, SocketAddr)> {
    let running = active_running()?;
    let client = running
        .fabric
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()?;
    let route =
        client.lookup_managed_tcp_route_by_target(&[RELAY_FABRIC_DERP_PREFIX], target)?;
    Some((route.route_id, route.local_listen_addr))
}

/// Invalidate a stale `mh-derp-*` loopback listener entry after a dial failure
/// and wake background lease/route recovery.
pub fn invalidate_derp_fabric_route(route_id: &str, failed_addr: SocketAddr) {
    let Some(running) = active_running() else {
        return;
    };
    let Some(client) = running
        .fabric
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    else {
        return;
    };
    client.invalidate_live_route_addr(route_id, failed_addr);
    client.trigger_background_recovery();
}

#[derive(Clone)]
struct Running {
    listening: String,
    stats: Arc<RelayStats>,
    handle: RelayHandle,
    readiness: watch::Receiver<Option<u16>>,
    bridges: RelayBridgesSlot,
    fabric: RelayFabricSlot,
    carrier_policy: RelayCarrierPolicySlot,
    controller_relay_routes: RelayControllerRoutesSlot,
    controller_route_tracker: RelayControllerRouteTrackerSlot,
}
struct NativeBridge {
    generation: u64,
    source_agent_id: ObjectId,
    target_agent_id: ObjectId,
    remote: SocketAddr,
    via_fabric: Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
    // Observability only: no authorization or forwarding behavior differs.
    // Linux-only because every reader (the backbone tests and
    // `backbone_test_support`) is Linux-only.
    #[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
    sockets: watch::Receiver<Option<[std::net::SocketAddr; 2]>>,
}
#[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
struct BridgeSocketEvidence(watch::Sender<Option<[std::net::SocketAddr; 2]>>);
#[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
impl Drop for BridgeSocketEvidence {
    fn drop(&mut self) {
        self.0.send_replace(None);
    }
}
impl Drop for NativeBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// A listener's lifetime, not config intent. Overlay joins subscribe to this
// process-wide channel; no tunnel-core dependency on the daemon is needed.
static READINESS: OnceLock<watch::Sender<Option<u16>>> = OnceLock::new();

fn readiness_sender() -> &'static watch::Sender<Option<u16>> {
    READINESS.get_or_init(|| watch::channel(None).0)
}

/// Subscribe to actual listener lifetime for overlay join/rejoin advertisement.
pub fn readiness() -> watch::Receiver<Option<u16>> {
    readiness_sender().subscribe()
}

/// Actual bound port; None before bind, after failure, or after task teardown.
pub fn listening_port() -> Option<u16> {
    *readiness_sender().borrow()
}

fn active_running() -> Option<Running> {
    running_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .filter(|r| r.readiness.borrow().is_some())
}

struct ServingGuard {
    bridges: RelayBridgesSlot,
    readiness: watch::Sender<Option<u16>>,
    reporter: tokio::task::JoinHandle<()>,
    /// FR-142 — the `/derp` side channel, when this relay serves one.
    derp_bridge: Option<tokio::task::JoinHandle<()>>,
    /// Signals the background `fabricd` supervisor to unregister routes and exit.
    fabric_stop: watch::Sender<bool>,
}

impl Drop for ServingGuard {
    fn drop(&mut self) {
        self.fabric_stop.send_replace(true);
        self.readiness.send_replace(None);
        self.bridges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.reporter.abort();
        if let Some(t) = self.derp_bridge.take() {
            t.abort();
        }
    }
}

/// FR-142 — does this relay take members over `/derp` right now? Listening,
/// the bridge is on, and the primary org's `/derp` socket is up with the
/// bridge's sink on it. Feeds the `org-relay-derp` capability word, which is
/// what makes a server offer the bridge to this relay's members at all.
pub fn derp_bridge_ready() -> bool {
    listening_port().is_some()
        && tunnel_core::overlay::direct::org_relay_derp_enabled()
        && crate::overlay::primary_derp_tunnel_handle()
            .is_some_and(|h| h.mux.is_alive() && h.mux.has_org_relay_sink())
}

/// FR-142 — how often the bridge re-finds the primary org's `/derp` mux (it is
/// replaced when the overlay restarts) and ages out quiet members.
const DERP_BRIDGE_TICK: std::time::Duration = std::time::Duration::from_secs(2);
/// FR-142 — a side member not heard from this long is forgotten; its next
/// frame re-learns it. Longer than any session's bind-to-first-data gap.
const DERP_MEMBER_IDLE: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// FR-142 — the most side members a relay remembers at once.
const DERP_MEMBERS_MAX: usize = 8192;
/// FR-142 — the most sessions one `/derp` identity may hold side addresses
/// for (one per peer it relays through us), so a single node claiming VNIs
/// cannot fill the table for everyone else.
const DERP_MEMBERS_PER_KEY: usize = 256;
/// FR-142 — the bridge's queues, each way.
const DERP_BRIDGE_QUEUE: usize = 1024;

/// FR-142 — carry frames between the primary org's `/derp` socket and the
/// relay server's side channel. A member's frame becomes a side datagram from
/// [`orgrelay::server::side_addr`] (its pubkey + the frame's VNI); the
/// server's frame to a side address goes back to that pubkey over `/derp`.
///
/// Holds the mux only weakly: the overlay owns it, and a restart replaces it.
/// Every queue is bounded and every send is `try_`: a slow `/derp` costs
/// frames, never the relay loop.
async fn derp_bridge_loop(
    side_in: tokio::sync::mpsc::Sender<orgrelay::server::SideFrame>,
    mut side_out: tokio::sync::mpsc::Receiver<orgrelay::server::SideFrame>,
) {
    use std::time::Instant;
    use tunnel_core::transport::derp::{DerpMux, ORG_TO_MEMBER_MAGIC, org_frame_vni};

    /// The mux this task armed. Clears ONLY this task's own sink, however the
    /// task ends: a replacement bridge (a listener restart) arms the same mux
    /// with its own channel, and an aborted task's late drop must not undo it.
    struct Armed {
        mux: std::sync::Weak<DerpMux>,
        tx: tunnel_core::transport::derp::OrgRelaySink,
    }
    impl Armed {
        fn disarm(&mut self) {
            if let Some(m) = std::mem::take(&mut self.mux).upgrade() {
                m.clear_org_relay_sink_if(&self.tx);
            }
        }
    }
    impl Drop for Armed {
        fn drop(&mut self) {
            self.disarm();
        }
    }

    let (org_tx, mut org_rx) = tokio::sync::mpsc::channel(DERP_BRIDGE_QUEUE);
    let mut armed = Armed {
        mux: std::sync::Weak::new(),
        tx: org_tx.clone(),
    };
    let mut members: HashMap<std::net::SocketAddr, ([u8; 32], Instant)> = HashMap::new();
    let mut per_key: HashMap<[u8; 32], usize> = HashMap::new();
    let mut tick = tokio::time::interval(DERP_BRIDGE_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let mux = crate::overlay::primary_derp_tunnel_handle().map(|h| h.mux);
                match mux {
                    Some(m) => {
                        let same = armed.mux.upgrade().is_some_and(|a| Arc::ptr_eq(&a, &m));
                        if !same || !m.has_org_relay_sink() {
                            // Retire the old arming first, then install: the
                            // other order would clear what was just set.
                            armed.disarm();
                            m.set_org_relay_sink(Some(org_tx.clone()));
                            armed.mux = Arc::downgrade(&m);
                            tracing::info!("org-relay: taking members over /derp on the primary org's socket (FR-142)");
                        }
                    }
                    None => armed.disarm(),
                }
                let now = Instant::now();
                members.retain(|_, (_, seen)| now.duration_since(*seen) < DERP_MEMBER_IDLE);
                per_key.clear();
                for (key, _) in members.values() {
                    *per_key.entry(*key).or_default() += 1;
                }
            }
            Some((key, frame)) = org_rx.recv() => {
                // The mux only sinks a well-formed frame; a VNI it could not
                // read never gets here.
                let Some(vni) = org_frame_vni(&frame) else { continue };
                let addr = orgrelay::server::side_addr(&key, vni);
                if let Some(entry) = members.get_mut(&addr) {
                    entry.1 = Instant::now();
                } else {
                    let held = per_key.entry(key).or_default();
                    if members.len() >= DERP_MEMBERS_MAX || *held >= DERP_MEMBERS_PER_KEY {
                        continue; // full: a new member waits for an idle one to age out
                    }
                    *held += 1;
                    members.insert(addr, (key, Instant::now()));
                }
                let _ = side_in.try_send((addr, frame));
            }
            out = side_out.recv() => {
                let Some((addr, bytes)) = out else { break };
                let Some((key, _)) = members.get(&addr) else { continue };
                if let Some(m) = armed.mux.upgrade() {
                    let _ = m.send_org(key, ORG_TO_MEMBER_MAGIC, &bytes);
                }
            }
        }
    }
}

/// Probe counters, or `None` when this node is not serving. Feeds the P1
/// `NodeStatus::org_relay` field.
pub fn stats() -> Option<ResponderCounts> {
    active_running().map(|r| r.stats.snapshot().probe)
}

/// The full relay counters, or `None` when not serving.
pub fn relay_stats() -> Option<RelayCounts> {
    active_running().map(|r| r.stats.snapshot())
}

/// The bound address and probe counters, or `None` when not serving. Feeds
/// `NodeStatus::org_relay`, so `mh status` answers "is it working?"
/// immediately instead of waiting out the report loop's 300 s window.
pub fn status() -> Option<(String, ResponderCounts)> {
    active_running().map(|r| (r.listening.clone(), r.stats.snapshot().probe))
}

/// The session-install handle, or `None` when not serving. P3 uses this to
/// install and revoke sessions from the control-WS mint messages.
pub fn handle() -> Option<RelayHandle> {
    active_running().map(|r| r.handle.clone())
}

/// How often the counters are summarised into the log. `mh status` is
/// the immediate reader; this is the historical one.
const REPORT_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// Bind before the daemon constructs its first hello or overlay join. A
/// configured but occupied listener remains a normal client. Still opt-in.
pub async fn maybe_start() {
    if !orgrelay::relay_server_enabled() {
        return;
    }
    set_serving(true).await;
}

/// Dynamically start or stop the process-wide UDP org-relay listener.
/// Starting publishes `Some(port)` on [`READINESS`], waking `signaling` to
/// re-advertise `RpcCap::RelayServer` and `OverlayRuntime` to rejoin with
/// `relay_port` & backbone readiness. Stopping aborts the listener & bridges
/// and publishes `None` on [`READINESS`].
pub async fn set_serving(serve: bool) -> bool {
    set_serving_on_port(serve, orgrelay::relay_server_port()).await
}

async fn stop_controller(ctrl: RelayController) {
    ctrl.fabric_stop.send_replace(true);
    ctrl.server_task.abort();
    let _ = ctrl.server_task.await;
    if let Some(mut sup) = ctrl.fabric_supervisor
        && tokio::time::timeout(FABRIC_SUPERVISOR_JOIN_TIMEOUT, &mut sup)
            .await
            .is_err()
    {
        tracing::warn!(
            timeout = ?FABRIC_SUPERVISOR_JOIN_TIMEOUT,
            "org-relay: previous fabric supervisor did not finish teardown in time; aborting"
        );
        sup.abort();
        let _ = sup.await;
    }
}

async fn set_serving_on_port(serve: bool, port: u16) -> bool {
    // FR-127 — the one place a listener is bound: a protected device refuses here, whoever
    // asked (startup config, env, or the control plane's serve push).
    let serve = if serve && orgrelay::device_protected() {
        tracing::warn!("org-relay: refused to serve as a relay: this device is protected");
        false
    } else {
        serve
    };
    let mut task_guard = controller_lock().lock().await;
    if serve {
        if listening_port().is_some() {
            return true;
        }
        // If a previous listener exited unexpectedly, explicitly cancel and join
        // its controller (including any in-flight `fabricd` supervisor teardown)
        // BEFORE spawning a replacement supervisor with identically named routes.
        if let Some(prev) = task_guard.take() {
            *running_slot().write().unwrap_or_else(|e| e.into_inner()) = None;
            stop_controller(prev).await;
        }
        match start_listener_with_fabric(
            port,
            readiness_sender().clone(),
            default_relay_fabric_config(),
            true,
            fabric_reconcile_sender().subscribe(),
            default_relay_desired_provider(),
        )
        .await
        {
            Ok((running, ctrl)) => {
                tracing::info!(
                    listening = %running.listening,
                    "org-relay server dynamically started (binding is local; reachability still depends on firewall/NAT)"
                );
                *running_slot().write().unwrap_or_else(|e| e.into_inner()) = Some(running);
                *task_guard = Some(ctrl);
                true
            }
            Err(e) => {
                tracing::error!(
                    port, error = %e,
                    "org-relay server NOT started: could not bind UDP listener; remaining a client"
                );
                false
            }
        }
    } else {
        *running_slot().write().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(ctrl) = task_guard.take() {
            stop_controller(ctrl).await;
            tracing::info!("org-relay server dynamically stopped");
        }
        readiness_sender().send_replace(None);
        false
    }
}

static LAST_APPLIED_REVISION: OnceLock<tokio::sync::Mutex<Option<u64>>> = OnceLock::new();
static RUNTIME_SERVE: OnceLock<RwLock<Option<bool>>> = OnceLock::new();
static SERVER_BACKBONE_ENDPOINTS: OnceLock<RwLock<Vec<String>>> = OnceLock::new();

fn last_applied_revision() -> &'static tokio::sync::Mutex<Option<u64>> {
    LAST_APPLIED_REVISION.get_or_init(|| tokio::sync::Mutex::new(None))
}

fn runtime_serve_slot() -> &'static RwLock<Option<bool>> {
    RUNTIME_SERVE.get_or_init(|| RwLock::new(None))
}

fn server_backbone_endpoints_slot() -> &'static RwLock<Vec<String>> {
    SERVER_BACKBONE_ENDPOINTS.get_or_init(|| RwLock::new(Vec::new()))
}

pub fn runtime_server_backbone_endpoints() -> Vec<String> {
    server_backbone_endpoints_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyRevisionDecision {
    RejectStale,
    IdempotentReconnect(bool),
    ApplyNew,
}

/// Detailed result of reconciling a server `PeerRelayServe` directive so
/// callers only log `info!` on actual state transitions and `debug!` on
/// identical/stale directives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyApplyOutcome {
    /// A strictly newer directive materially changed serving mode, backbone
    /// endpoints, or listener state.
    AppliedChanged,
    /// A strictly newer directive carried no effective local state change.
    AppliedUnchanged,
    /// Duplicate-equal revision (e.g. reconnect). `recovered == true` iff a
    /// previously failed/stopped listener was started or stopped.
    IdempotentReconnect { recovered: bool },
    /// Out-of-order stale or unversioned directive rejected.
    RejectedStale,
}

fn classify_policy_revision(
    last_applied: &mut Option<u64>,
    runtime_serve: Option<bool>,
    revision: Option<u64>,
) -> PolicyRevisionDecision {
    match (revision, *last_applied, runtime_serve) {
        (Some(rev), Some(last), _) if rev < last => PolicyRevisionDecision::RejectStale,
        (None, Some(_), _) => PolicyRevisionDecision::RejectStale,
        (Some(rev), Some(last), Some(applied_serve)) if rev == last => {
            PolicyRevisionDecision::IdempotentReconnect(applied_serve)
        }
        (Some(rev), _, _) => {
            *last_applied = Some(rev);
            PolicyRevisionDecision::ApplyNew
        }
        (None, None, _) => PolicyRevisionDecision::ApplyNew,
    }
}

#[cfg(test)]
fn accept_policy_revision(last_applied: &mut Option<u64>, revision: Option<u64>) -> bool {
    !matches!(
        classify_policy_revision(last_applied, None, revision),
        PolicyRevisionDecision::RejectStale
    )
}

/// Reconcile against an authoritative `rc:overlay.peer_relay_serve` directive
/// from the primary organization's server: ignore stale revisions
/// (`revision < last_applied`), treat duplicate-equal revisions
/// (`Some(rev) == *last_applied` once `RUNTIME_SERVE` is initialized) as
/// idempotent reconnect deliveries without overwriting `RUNTIME_SERVE` or
/// `SERVER_BACKBONE_ENDPOINTS`, and on strictly newer revisions update the
/// runtime flag and server-authorized backbone endpoints, persist
/// `relay_server_enabled = Some(serve)` to `config.toml`, and start/stop
/// the UDP relay listener.
///
/// To avoid a readiness -> full-`OverlayJoin` feedback loop, the listener
/// readiness watch only fires when the bound port, `serve` mode, or
/// `relay_backbone_ready` boolean actually changes — NOT when only
/// `backbone_endpoints` refreshes on an already-ready listener.
pub async fn apply_server_policy(
    serve: bool,
    revision: Option<u64>,
    backbone_endpoints: &[String],
    remote_cfg: &crate::remote_config::RemoteConfigServices,
) -> bool {
    !matches!(
        apply_server_policy_detailed(serve, revision, backbone_endpoints, remote_cfg).await,
        PolicyApplyOutcome::RejectedStale
    )
}

pub async fn apply_server_policy_detailed(
    serve: bool,
    revision: Option<u64>,
    backbone_endpoints: &[String],
    remote_cfg: &crate::remote_config::RemoteConfigServices,
) -> PolicyApplyOutcome {
    apply_server_policy_on_port(
        serve,
        revision,
        backbone_endpoints,
        remote_cfg,
        orgrelay::relay_server_port(),
    )
    .await
}

async fn apply_server_policy_on_port(
    serve: bool,
    revision: Option<u64>,
    backbone_endpoints: &[String],
    remote_cfg: &crate::remote_config::RemoteConfigServices,
    port: u16,
) -> PolicyApplyOutcome {
    let mut last_applied = last_applied_revision().lock().await;
    let current_serve = *runtime_serve_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    match classify_policy_revision(&mut last_applied, current_serve, revision) {
        PolicyRevisionDecision::RejectStale => {
            tracing::debug!(
                serve,
                ?revision,
                last_applied = ?*last_applied,
                "org-relay: ignoring stale peer-relay policy directive"
            );
            return PolicyApplyOutcome::RejectedStale;
        }
        PolicyRevisionDecision::IdempotentReconnect(applied_serve) => {
            let was_listening = listening_port();
            if applied_serve {
                if was_listening.is_none() {
                    set_serving_on_port(true, port).await;
                }
            } else if was_listening.is_some() {
                set_serving_on_port(false, port).await;
            }
            let recovered = listening_port() != was_listening;
            return PolicyApplyOutcome::IdempotentReconnect { recovered };
        }
        PolicyRevisionDecision::ApplyNew => {}
    }

    let serve_changed = current_serve != Some(serve);
    let was_backbone_ready = backbone::configured_destination_policy().is_some();
    let next_endpoints = if serve {
        backbone_endpoints.to_vec()
    } else {
        Vec::new()
    };
    let endpoints_changed = {
        let mut slot = server_backbone_endpoints_slot()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let changed = *slot != next_endpoints;
        *slot = next_endpoints;
        changed
    };
    *runtime_serve_slot()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(serve);
    let backbone_changed =
        backbone::set_runtime_server_backbone_endpoints(serve, backbone_endpoints);
    tunnel_core::overlay::runtime::set_runtime_backbone_probe_endpoints(serve, backbone_endpoints);
    if endpoints_changed || backbone_changed || serve_changed {
        notify_fabric_reconcile();
    }
    let is_backbone_ready = backbone::configured_destination_policy().is_some();
    let backbone_readiness_changed = was_backbone_ready != is_backbone_ready;
    orgrelay::set_runtime_relay_server_enabled(Some(serve));
    if let Err(e) = remote_cfg.persist_relay_server_enabled(serve).await {
        tracing::debug!(serve, error = %e, "org-relay: config persistence skipped");
    }
    let was_listening = listening_port();
    set_serving_on_port(serve, port).await;
    let now_listening = listening_port();
    let listener_changed = now_listening != was_listening;
    if !listener_changed
        && serve
        && now_listening.is_some()
        && (serve_changed || backbone_readiness_changed)
    {
        // Only re-fire the readiness watch when `serve` or `relay_backbone_ready`
        // actually flipped on an already-bound listener — NOT when only
        // `backbone_endpoints` refreshed (which would otherwise trigger a full
        // OverlayJoin feedback loop).
        readiness_sender().send_replace(now_listening);
    }
    if serve_changed || endpoints_changed || backbone_changed || listener_changed {
        PolicyApplyOutcome::AppliedChanged
    } else {
        PolicyApplyOutcome::AppliedUnchanged
    }
}

/// Deterministic, path-safe `fabricd` route identifier (`mh-bb-<sha256_hex_12>`)
/// strictly satisfying [`fabric_client::is_valid_route_id`].
fn relay_backbone_route_id(target_addr: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mh-bb\0");
    hasher.update(target_addr.as_bytes());
    let digest = hasher.finalize();
    let id = format!("{RELAY_FABRIC_BACKBONE_PREFIX}{}", hex::encode(&digest[..6]));
    debug_assert!(fabric_client::is_valid_route_id(&id));
    id
}

/// Deterministic, path-safe `fabricd` route identifier (`mh-derp-<sha256_hex_12>`)
/// strictly satisfying [`fabric_client::is_valid_route_id`].
fn relay_derp_route_id(upstream: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mh-derp\0");
    hasher.update(upstream.as_bytes());
    let digest = hasher.finalize();
    let id = format!("{RELAY_FABRIC_DERP_PREFIX}{}", hex::encode(&digest[..6]));
    debug_assert!(fabric_client::is_valid_route_id(&id));
    id
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn canonical_sock_addr(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(sa.ip()), sa.port())
}

fn infer_sock_network_scope(sa: SocketAddr) -> NetworkScope {
    let is_private = match canonical_ip(sa.ip()) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unique_local()
                || (s[0] == 0xfd72 && s[1] == 0x6f6f && s[2] == 0x6d6c)
        }
    };
    if is_private {
        NetworkScope::PrivateIntranet
    } else {
        NetworkScope::PublicInternet
    }
}

fn default_relay_fabric_config() -> Option<FabricClientConfig> {
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
    #[cfg(target_os = "linux")]
    {
        let mut cfg = FabricClientConfig::from_env();
        cfg.business_id = RELAY_FABRIC_BUSINESS_ID.to_owned();
        cfg.display_name = RELAY_FABRIC_DISPLAY_NAME.to_owned();
        Some(cfg)
    }
}

fn default_relay_desired_provider() -> RelayDesiredSnapshotFn {
    Arc::new(|| {
        (
            backbone::configured_destination_policy(),
            runtime_server_backbone_endpoints(),
            registered_derp_upstreams(),
        )
    })
}

/// Resolve an outbound `/derp` `host:port` via `ctl_dns` and return a canonical
/// `SocketAddr` ONLY when it yields a unique single IP (preserving multi-IP
/// direct failover when multiple addresses resolve).
async fn resolve_single_derp_addr(upstream: &str) -> Option<SocketAddr> {
    if let Ok(sa) = upstream.trim().parse::<SocketAddr>() {
        return Some(canonical_sock_addr(sa));
    }
    let mut addrs: Vec<SocketAddr> = tunnel_core::ctl_dns::resolve(upstream)
        .await
        .into_iter()
        .map(canonical_sock_addr)
        .collect();
    addrs.dedup();
    if addrs.len() == 1 {
        addrs.into_iter().next()
    } else {
        None
    }
}

fn collect_local_host_ips() -> std::collections::HashSet<IpAddr> {
    match if_addrs::get_if_addrs() {
        Ok(addrs) => addrs
            .into_iter()
            .map(|iface| canonical_ip(iface.ip()))
            .collect(),
        Err(_) => std::collections::HashSet::new(),
    }
}

/// Returns `true` when `ep` points to this local host (via `GET /v1/routing/table`'s
/// `local_self_ips` / `fib[local_node_id]`, or local NIC addresses when carrier routing is
/// active or when `ep.port()` matches this relay's own bound UDP port).
fn is_local_self_endpoint(
    ep: SocketAddr,
    carrier_policy: Option<&CarrierRoutingPolicy>,
    local_host_ips: &std::collections::HashSet<IpAddr>,
    local_relay_port: Option<u16>,
) -> bool {
    let ip = canonical_ip(ep.ip());
    if carrier_policy.is_some_and(|cp| cp.is_self_ip(ip)) {
        return true;
    }
    local_host_ips.contains(&ip)
        && (carrier_policy.is_some() || local_relay_port == Some(ep.port()))
}

/// Rank a `GET /v1/routes` `dataplane_mode` value for native UDP relay forwarding
/// (lower = higher preference; `None` = rejected fail-closed so UDP NEVER routes
/// over HFT1 TCP trunks, `splice`, `prewarmed_splice`, or unknown non-UDP modes).
///
/// Backward-compatible with older `fabricd` versions that omit `dataplane_mode`
/// (`None` -> rank 2), while strictly preferring explicit `"udp_batch"` (rank 0)
/// and `"nft_offload"` (rank 1).
fn controller_relay_udp_dataplane_rank(dataplane_mode: Option<&str>) -> Option<u8> {
    let Some(raw) = dataplane_mode.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(2);
    };
    match raw.to_ascii_lowercase().as_str() {
        "udp_batch" => Some(0),
        "nft_offload" => Some(1),
        "auto" => Some(2),
        "userspace" => Some(3),
        // Explicitly reject TCP / HFT1 trunk / splice modes and any unknown mode fail-closed!
        _ => None,
    }
}

/// Index controller-compiled HarborFabric `business_edges["meshharbor-relay"]` loopback UDP
/// routes from `GET /v1/routes` by terminal destination node ID (`effective_chain.last()`).
///
/// Strictly requires:
/// - `business_id == "meshharbor-relay"`
/// - `protocol == L4Protocol::Udp`
/// - `route_id.starts_with("hf-b-")` (never picks stale locally-registered `mh-bb-*` routes)
/// - `dataplane_mode` is native UDP (`"udp_batch"` preferred > `"nft_offload"` > `"auto"` /
///   legacy `None` > `"userspace"`), strictly rejecting TCP/splice/HFT1 trunk modes fail-closed
/// - `local_listen_addr` is a non-zero loopback address
/// - non-empty `effective_chain.last()`
fn index_controller_relay_udp_routes(
    routes: &[fabric_client::ListedFabricRoute],
) -> HashMap<String, fabric_client::ActiveFabricRoute> {
    let mut candidates: Vec<(&str, u8, &fabric_client::ListedFabricRoute, SocketAddr)> = routes
        .iter()
        .filter_map(|r| {
            if r.business_id != RELAY_FABRIC_BUSINESS_ID
                || r.protocol != fabric_client::L4Protocol::Udp
                || !r.route_id.starts_with(RELAY_FABRIC_CONTROLLER_ROUTE_PREFIX)
            {
                return None;
            }
            let dp_rank = controller_relay_udp_dataplane_rank(r.dataplane_mode.as_deref())?;
            let listen = canonical_sock_addr(r.local_listen_addr?);
            if !listen.ip().is_loopback() || listen.port() == 0 {
                return None;
            }
            let dst_node = r
                .effective_chain
                .last()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())?;
            Some((dst_node, dp_rank, r, listen))
        })
        .collect();
    candidates.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.route_id.cmp(&b.2.route_id))
    });

    let mut indexed = HashMap::new();
    for (dst_node, _rank, r, listen) in candidates {
        indexed
            .entry(dst_node.to_owned())
            .or_insert_with(|| fabric_client::ActiveFabricRoute {
                route_id: r.route_id.clone(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: if r.target_node_id.trim().is_empty() {
                    dst_node.to_owned()
                } else {
                    r.target_node_id.clone()
                },
                target_addr: r.target_addr.clone(),
                local_listen_addr: listen,
                kernel_fastpath: r.kernel_fastpath,
            });
    }
    indexed
}

/// Resolve an active controller-compiled `hf-b-*` `meshharbor-relay` loopback UDP route for a
/// `NonNeighborCarrier` backbone IP via `table.fib[*].dst_ips` -> `dst_node_id`.
fn resolve_controller_multihop_udp_route_from(
    cp: &CarrierRoutingPolicy,
    controller_routes: &HashMap<String, fabric_client::ActiveFabricRoute>,
    remote_ip: IpAddr,
) -> Option<fabric_client::ActiveFabricRoute> {
    if cp.is_self_ip(remote_ip) {
        return None;
    }
    if !matches!(cp.classify(remote_ip), CarrierEndpointVerdict::NonNeighborCarrier) {
        return None;
    }
    let dst_node_id = cp.resolve_fib_dst_node_id(remote_ip)?;
    controller_routes.get(dst_node_id).cloned()
}

fn resolve_controller_multihop_udp_route(
    carrier_slot: &RelayCarrierPolicySlot,
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
    remote_ip: IpAddr,
) -> Option<SelectedControllerUdpRoute> {
    let dst_node_id = {
        let cp_guard = carrier_slot.read().unwrap_or_else(|e| e.into_inner());
        let cp = cp_guard.as_ref()?;
        if cp.is_self_ip(remote_ip) {
            return None;
        }
        if !matches!(cp.classify(remote_ip), CarrierEndpointVerdict::NonNeighborCarrier) {
            return None;
        }
        cp.resolve_fib_dst_node_id(remote_ip)?.to_owned()
    };
    // Lock order: ALWAYS `tracker` -> `controller_routes_slot`.
    let tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
    let routes_guard = controller_routes_slot
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let route = routes_guard.get(&dst_node_id)?.clone();
    let admission_gen = tr.admission_gen_by_dst.get(&dst_node_id).copied().unwrap_or(0);
    Some(SelectedControllerUdpRoute {
        route,
        dst_node_id,
        admission_gen,
    })
}

fn resolve_non_neighbor_carrier_dst_node_id_from(
    carrier_policy: Option<&CarrierRoutingPolicy>,
    remote_ip: IpAddr,
) -> Option<String> {
    if backbone::has_manual_backbone_env_override() {
        return None;
    }
    let cp = carrier_policy?;
    if cp.is_self_ip(remote_ip) {
        return None;
    }
    if !matches!(
        cp.classify(remote_ip),
        CarrierEndpointVerdict::NonNeighborCarrier
    ) {
        return None;
    }
    cp.resolve_fib_dst_node_id(remote_ip).map(str::to_owned)
}

fn resolve_non_neighbor_carrier_dst_node_id(
    carrier_slot: &RelayCarrierPolicySlot,
    remote_ip: IpAddr,
) -> Option<String> {
    let cp_guard = carrier_slot.read().unwrap_or_else(|e| e.into_inner());
    resolve_non_neighbor_carrier_dst_node_id_from(cp_guard.as_ref(), remote_ip)
}

/// Fence controller-route bridge failures against the live `admission_gen` AND
/// serialize failure publication (`CarrierPolicyRefused` / `StaleManagedRoute`) under
/// `tracker` alongside eviction BEFORE waking reconciliation (`P1-R2-6`, `P1-R3-4`):
/// - When `ctrl_route_meta` is `Some(meta)` and the failed attempt's
///   `(route_id, local_listen_addr, admission_gen)` matches the live route, atomically
///   evicts it AND enqueues the failure outcome while still holding `tracker`,
///   guaranteeing an older refusal can NEVER follow a replacement's `CarrierRouteRecovered`.
/// - When `ctrl_route_meta` is `Some(meta)` and a newer generation has already superseded
///   it, logs and suppresses the stale failure without evicting or emitting any refusal.
/// - When `ctrl_route_meta` is `None` and `failure_reason == CarrierPolicyRefused` (e.g.
///   an older `mh-bb-*` managed bridge hitting a policy-refused direct fallback), acquires
///   `tracker` and revalidates live `controller_routes_slot` availability for `dst_node_id`:
///   suppresses the stale endpoint-wide refusal if a usable controller route is live, and
///   otherwise enqueues the refusal while still holding `tracker` so ordering with any
///   subsequent `CarrierRouteRecovered` remains strictly serialized (`P1-R3-4`).
///
/// Lock order: `carrier_slot` -> `tracker` -> `controller_routes_slot` -> `outcome_delivery()`.
///
/// Returns `true` iff a failure outcome was published to the controller outcome queue.
#[allow(clippy::too_many_arguments)]
fn report_controller_route_bridge_failure(
    carrier_slot: &RelayCarrierPolicySlot,
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
    ctrl_route_meta: Option<&SelectedControllerUdpRoute>,
    trial_id: ObjectId,
    generation: u64,
    source_agent_id: ObjectId,
    target_agent_id: ObjectId,
    remote: SocketAddr,
    failure_reason: meshharbor_remote_control::signaling::RelayBridgeOutcomeReason,
    now: std::time::Instant,
) -> bool {
    report_controller_route_bridge_failure_with_hook(
        carrier_slot,
        controller_routes_slot,
        tracker,
        ctrl_route_meta,
        trial_id,
        generation,
        source_agent_id,
        target_agent_id,
        remote,
        failure_reason,
        now,
        || {},
    )
}

#[allow(clippy::too_many_arguments)]
fn report_controller_route_bridge_failure_with_hook<F>(
    carrier_slot: &RelayCarrierPolicySlot,
    controller_routes_slot: &RelayControllerRoutesSlot,
    tracker: &RelayControllerRouteTrackerSlot,
    ctrl_route_meta: Option<&SelectedControllerUdpRoute>,
    trial_id: ObjectId,
    generation: u64,
    source_agent_id: ObjectId,
    target_agent_id: ObjectId,
    remote: SocketAddr,
    failure_reason: meshharbor_remote_control::signaling::RelayBridgeOutcomeReason,
    now: std::time::Instant,
    on_before_metadata_free_refusal_locked: F,
) -> bool
where
    F: FnOnce(),
{
    use meshharbor_remote_control::signaling::RelayBridgeOutcomeReason;
    if matches!(
        failure_reason,
        RelayBridgeOutcomeReason::StaleManagedRoute
            | RelayBridgeOutcomeReason::CarrierPolicyRefused
    ) && let Some(meta) = ctrl_route_meta
    {
        let evicted = evict_controller_route_with_hook(
            controller_routes_slot,
            tracker,
            &meta.route.route_id,
            meta.route.local_listen_addr,
            meta.admission_gen,
            now,
            || {
                emit_bridge_outcome(
                    trial_id,
                    generation,
                    source_agent_id,
                    target_agent_id,
                    remote,
                    failure_reason,
                );
            },
        );
        if !evicted {
            tracing::info!(
                %remote,
                dst_node = %meta.dst_node_id,
                route_id = %meta.route.route_id,
                stale_listen = %meta.route.local_listen_addr,
                expected_admission_gen = meta.admission_gen,
                ?failure_reason,
                "org-relay: ignoring stale controller-route bridge failure after newer route admission superseded it"
            );
            return false;
        }
        return true;
    }
    if failure_reason == RelayBridgeOutcomeReason::CarrierPolicyRefused {
        // Hold `carrier_slot.read()` across `tracker.lock()` (preserving lock order
        // `carrier_slot` -> `tracker` -> `controller_routes_slot` -> `outcome_delivery()`)
        // so a concurrent policy transition installing a new FIB mapping + admitting a
        // controller route + publishing `CarrierRouteRecovered` can NEVER slip between
        // resolving `dst_node_id` and acquiring `tracker` (`P1-R3-4`).
        let cp_guard = carrier_slot.read().unwrap_or_else(|e| e.into_inner());
        let tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
        let dst_node_id =
            resolve_non_neighbor_carrier_dst_node_id_from(cp_guard.as_ref(), remote.ip());
        drop(cp_guard);
        if let Some(ref dst) = dst_node_id {
            let live_route = {
                let routes_guard = controller_routes_slot
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                routes_guard.get(dst).cloned()
            };
            if let Some(live) = live_route {
                let live_admission_gen = tr.admission_gen_by_dst.get(dst).copied().unwrap_or(0);
                tracing::info!(
                    %remote,
                    dst_node = %dst,
                    route_id = %live.route_id,
                    live_listen = %live.local_listen_addr,
                    live_admission_gen,
                    "org-relay: suppressing stale metadata-free CarrierPolicyRefused because a live controller route is active"
                );
                return false;
            }
        }
        on_before_metadata_free_refusal_locked();
        emit_bridge_outcome(
            trial_id,
            generation,
            source_agent_id,
            target_agent_id,
            remote,
            failure_reason,
        );
        return true;
    }
    emit_bridge_outcome(
        trial_id,
        generation,
        source_agent_id,
        target_agent_id,
        remote,
        failure_reason,
    );
    true
}

/// Build the unified `FabricBusinessPolicy` and desired managed L4 routes
/// (`mh-bb-<hash12>` UDP backbone routes + `mh-derp-<hash12>` TCP `splice`
/// outbound DERP routes) for the `"meshharbor-relay"` `fabricd` client.
#[cfg(test)]
async fn build_relay_fabric_desired(
    client: &FabricClientHandle,
    policy: Option<&backbone::LocalBackbonePolicy>,
    backbone_endpoints: &[String],
    derp_upstreams: &[String],
    carrier_policy: Option<&CarrierRoutingPolicy>,
    manual_operator_override: bool,
) -> (FabricBusinessPolicy, Vec<RegisterRouteRequest>) {
    let empty_host_ips = std::collections::HashSet::new();
    build_relay_fabric_desired_with_context(
        client,
        policy,
        backbone_endpoints,
        derp_upstreams,
        carrier_policy,
        manual_operator_override,
        &empty_host_ips,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn build_relay_fabric_desired_with_context(
    client: &FabricClientHandle,
    policy: Option<&backbone::LocalBackbonePolicy>,
    backbone_endpoints: &[String],
    derp_upstreams: &[String],
    carrier_policy: Option<&CarrierRoutingPolicy>,
    manual_operator_override: bool,
    local_host_ips: &std::collections::HashSet<IpAddr>,
    local_relay_port: Option<u16>,
    controller_routes: Option<&HashMap<String, fabric_client::ActiveFabricRoute>>,
) -> (FabricBusinessPolicy, Vec<RegisterRouteRequest>) {
    let source_node = {
        let node = client.health().node_id.trim();
        if !node.is_empty() {
            node.to_owned()
        } else if let Some(cp) = carrier_policy
            && !cp.local_node_id.is_empty()
        {
            cp.local_node_id.clone()
        } else {
            "relay-local".to_owned()
        }
    };

    let mut allowed_targets: BTreeSet<String> = BTreeSet::new();
    let mut allowed_peers: BTreeSet<String> = BTreeSet::new();
    let mut eligible_links: Vec<EligibleLink> = Vec::new();
    let mut desired: Vec<RegisterRouteRequest> = Vec::new();
    let mut seen_bb: BTreeSet<SocketAddr> = BTreeSet::new();

    if let Some(bb_policy) = policy {
        for raw in backbone_endpoints {
            let Ok(ep) = raw.trim().parse::<SocketAddr>() else {
                continue;
            };
            let ep = canonical_sock_addr(ep);
            if !bb_policy.permits(ep) || !seen_bb.insert(ep) {
                continue;
            }
            if is_local_self_endpoint(ep, carrier_policy, local_host_ips, local_relay_port) {
                tracing::debug!(
                    target = %ep,
                    source_node = %source_node,
                    "org-relay: skipping mh-bb route for local host self IP"
                );
                continue;
            }

            let (target_node_id, egress_if, scope, direction, operator_override, routing_mode) =
                if manual_operator_override {
                    let has_carrier = carrier_policy.is_some();
                    (
                        RELAY_FABRIC_BACKBONE_TARGET_NODE.to_owned(),
                        bb_policy.interface.clone(),
                        infer_sock_network_scope(ep),
                        LinkDirection::Bidirectional,
                        has_carrier,
                        if has_carrier {
                            RoutingMode::ManualOverride
                        } else {
                            RoutingMode::AutoCarrier
                        },
                    )
                } else if let Some(cp) = carrier_policy {
                    match cp.classify(ep.ip()) {
                        CarrierEndpointVerdict::Forbidden => {
                            tracing::warn!(
                                target = %ep,
                                local_node = %cp.local_node_id,
                                mode = ?cp.enforcement_mode,
                                "org-relay: skipping mh-bb route for carrier-forbidden peer IP"
                            );
                            continue;
                        }
                        CarrierEndpointVerdict::NonNeighborCarrier => {
                            if let Some(ctrl_routes) = controller_routes
                                && let Some(dst_node_id) = cp.resolve_fib_dst_node_id(ep.ip())
                                && let Some(ctrl_route) = ctrl_routes.get(dst_node_id)
                            {
                                tracing::debug!(
                                    target = %ep,
                                    local_node = %cp.local_node_id,
                                    dst_node = %dst_node_id,
                                    route_id = %ctrl_route.route_id,
                                    local_listen = %ctrl_route.local_listen_addr,
                                    "org-relay: non-neighbor carrier peer served by controller-compiled hf-b-* udp_batch route"
                                );
                            } else if cp.enforcement_mode == RoutingEnforcementMode::Advisory {
                                tracing::warn!(
                                    target = %ep,
                                    local_node = %cp.local_node_id,
                                    "org-relay: advisory carrier table skipping non-neighbor mh-bb route (direct fallback remains available)"
                                );
                            } else {
                                tracing::debug!(
                                    target = %ep,
                                    local_node = %cp.local_node_id,
                                    "org-relay: skipping non-neighbor carrier backbone mh-bb route (no controller hf-b-* route)"
                                );
                            }
                            continue;
                        }
                        CarrierEndpointVerdict::AuthorizedNeighbor(rule) => (
                            if rule.peer_node_id.is_empty() {
                                RELAY_FABRIC_BACKBONE_TARGET_NODE.to_owned()
                            } else {
                                rule.peer_node_id.clone()
                            },
                            rule.egress_if
                                .clone()
                                .unwrap_or_else(|| bb_policy.interface.clone()),
                            rule.scope.unwrap_or_else(|| infer_sock_network_scope(ep)),
                            rule.direction.unwrap_or(LinkDirection::Bidirectional),
                            false,
                            RoutingMode::AutoCarrier,
                        ),
                        CarrierEndpointVerdict::ExemptNonCarrier
                        | CarrierEndpointVerdict::CustomExternal => (
                            RELAY_FABRIC_BACKBONE_TARGET_NODE.to_owned(),
                            bb_policy.interface.clone(),
                            infer_sock_network_scope(ep),
                            LinkDirection::Bidirectional,
                            true,
                            RoutingMode::ManualOverride,
                        ),
                    }
                } else {
                    (
                        RELAY_FABRIC_BACKBONE_TARGET_NODE.to_owned(),
                        bb_policy.interface.clone(),
                        infer_sock_network_scope(ep),
                        LinkDirection::Bidirectional,
                        false,
                        RoutingMode::AutoCarrier,
                    )
                };

            let target_str = ep.to_string();
            let route_id = relay_backbone_route_id(&target_str);

            allowed_targets.insert(target_str.clone());
            allowed_peers.insert(target_node_id.clone());
            eligible_links.push(EligibleLink {
                from_node: source_node.clone(),
                to_node: target_node_id.clone(),
                direction,
                scope,
                endpoint: target_str.clone(),
                pinned_hops: Vec::new(),
            });

            let mut req = RegisterRouteRequest::udp(
                client.business_id(),
                route_id,
                target_node_id,
                target_str,
            )
            .with_egress_if(egress_if);
            req.source_node_id = Some(source_node.clone());
            req.link_direction = direction;
            req.network_scope = scope;
            req.bind_local = None;
            req.source_allowlist = vec!["127.0.0.1/32".to_owned()];
            req.dataplane_mode = RouteDataplaneMode::UdpBatch;
            req.operator_override = operator_override;
            req.routing_mode = routing_mode;
            desired.push(req);
        }
    }

    let mut seen_derp_ids: BTreeSet<String> = BTreeSet::new();
    for upstream in derp_upstreams {
        let Some(derp_addr) = resolve_single_derp_addr(upstream).await else {
            continue;
        };
        if !manual_operator_override
            && carrier_policy.is_some_and(|cp| cp.blocks_direct(derp_addr.ip()))
        {
            tracing::debug!(
                target = %derp_addr,
                upstream = %upstream,
                "org-relay: skipping mh-derp route blocked by carrier routing policy"
            );
            continue;
        }
        let route_id = relay_derp_route_id(upstream);
        if !seen_derp_ids.insert(route_id.clone()) {
            continue;
        }
        let target_str = derp_addr.to_string();
        let scope = infer_sock_network_scope(derp_addr);

        allowed_targets.insert(target_str.clone());
        allowed_peers.insert(RELAY_FABRIC_DERP_TARGET_NODE.to_owned());
        eligible_links.push(EligibleLink {
            from_node: source_node.clone(),
            to_node: RELAY_FABRIC_DERP_TARGET_NODE.to_owned(),
            direction: LinkDirection::Unidirectional,
            scope,
            endpoint: target_str.clone(),
            pinned_hops: Vec::new(),
        });

        let mut req = RegisterRouteRequest::tcp(
            client.business_id(),
            route_id,
            RELAY_FABRIC_DERP_TARGET_NODE,
            target_str,
        );
        req.source_node_id = Some(source_node.clone());
        req.link_direction = LinkDirection::Unidirectional;
        req.network_scope = scope;
        req.bind_local = None;
        req.source_allowlist = vec!["127.0.0.1/32".to_owned()];
        req.dataplane_mode = RouteDataplaneMode::Splice;
        if manual_operator_override && carrier_policy.is_some() {
            req.operator_override = true;
            req.routing_mode = RoutingMode::ManualOverride;
        }
        desired.push(req);
    }

    let business_policy = FabricBusinessPolicy {
        allowed_targets: allowed_targets.into_iter().collect(),
        allowed_peers: allowed_peers.into_iter().collect(),
        eligible_links,
        default_traffic_class: TrafficClass::RealtimeUdp,
        quota_share_pct: 100,
    };
    (business_policy, desired)
}

/// Cancellable background supervisor for `relay_server`'s optional local
/// `fabricd` integration (`business_id = "meshharbor-relay"`):
/// - Runs concurrently with the UDP relay listener so startup has ZERO latency
///   when `fabricd` is absent, unprivileged, or non-Linux.
/// - Discovers `fabricd` with bounded exponential backoff (`2s -> 30s`).
/// - Reconciles `mh-bb-<hash12>` UDP backbone routes (with `egress_if`) and
///   optional `mh-derp-<hash12>` TCP `splice` outbound `/derp` routes whenever
///   policy, endpoints, or DERP upstreams change (and periodically every 30s).
/// - Cleanly shuts down and unregisters all managed routes on `stop_rx`.
#[allow(clippy::too_many_arguments)]
async fn run_relay_fabric_supervisor(
    fabric_cfg: Option<FabricClientConfig>,
    slot: RelayFabricSlot,
    carrier_slot: RelayCarrierPolicySlot,
    controller_routes_slot: RelayControllerRoutesSlot,
    controller_route_tracker: RelayControllerRouteTrackerSlot,
    bridges: RelayBridgesSlot,
    local_relay_port: Option<u16>,
    publish_global_carrier_filter: bool,
    mut stop_rx: watch::Receiver<bool>,
    mut reconcile_rx: watch::Receiver<u64>,
    desired_provider: RelayDesiredSnapshotFn,
) {
    let Some(mut cfg) = fabric_cfg else {
        return;
    };
    if cfg.business_id.trim().is_empty() || cfg.business_id == fabric_client::DEFAULT_BUSINESS_ID {
        cfg.business_id = RELAY_FABRIC_BUSINESS_ID.to_owned();
    }
    if cfg.display_name.trim().is_empty() || cfg.display_name == fabric_client::DEFAULT_DISPLAY_NAME
    {
        cfg.display_name = RELAY_FABRIC_DISPLAY_NAME.to_owned();
    }

    let managed_prefixes = [RELAY_FABRIC_BACKBONE_PREFIX, RELAY_FABRIC_DERP_PREFIX];
    let mut backoff = FABRIC_RETRY_BASE;
    let mut active_client: Option<FabricClientHandle> = None;
    let mut route_events_rx: Option<watch::Receiver<u64>> = None;
    let mut cached_carrier_table: Option<FabricCarrierRoutingTable> = None;
    let mut active_carrier_policy: Option<CarrierRoutingPolicy> = None;
    let mut last_seen_bb_target_gen: std::collections::HashMap<SocketAddr, u64> =
        std::collections::HashMap::new();
    let mut last_seen_ctrl_targets: std::collections::HashMap<SocketAddr, (String, SocketAddr, u64)> =
        std::collections::HashMap::new();
    let ctrl_wake = Arc::clone(
        &controller_route_tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wake,
    );

    loop {
        if *stop_rx.borrow() {
            break;
        }
        // Mark any pending reconcile or route-event notification seen before computing this pass.
        let _ = *reconcile_rx.borrow_and_update();
        if let Some(rx) = route_events_rx.as_mut() {
            let _ = *rx.borrow_and_update();
        }

        // 1. Connect to `fabricd` if not yet connected (cancellable immediately on stop).
        if active_client.is_none() {
            let connect_res = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = FabricClientHandle::detect_and_connect_with_config(cfg.clone()) => res,
            };
            match connect_res {
                Some(client) => {
                    *slot.write().unwrap_or_else(|e| e.into_inner()) = Some(client.clone());
                    route_events_rx = client.subscribe_route_events();
                    last_seen_bb_target_gen.clear();
                    active_client = Some(client);
                    cached_carrier_table = None;
                    backoff = FABRIC_RETRY_BASE;
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(FABRIC_RETRY_MAX);
                        }
                    }
                    continue;
                }
            }
        }

        let Some(client) = active_client.as_ref() else {
            continue;
        };

        // 2. Refresh local `fabricd` Carrier Backbone routing table once per reconcile tick
        //    BEFORE snapshotting `LocalBackbonePolicy` so enforce-mode changes apply immediately.
        let routing_table_res = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            res = client.get_routing_table() => res,
        };
        if *stop_rx.borrow() {
            break;
        }
        match routing_table_res {
            Ok(maybe_table) => {
                cached_carrier_table = maybe_table;
            }
            Err(e) => {
                tracing::debug!(
                    %e,
                    "org-relay: fabricd GET /v1/routing/table failed; retaining previous carrier routing policy"
                );
            }
        }
        let manual_operator_override =
            publish_global_carrier_filter && backbone::has_manual_backbone_env_override();
        let next_carrier_policy = cached_carrier_table
            .as_ref()
            .and_then(|table| CarrierRoutingPolicy::from_table(table, client.business_id()));
        if next_carrier_policy != active_carrier_policy {
            if let Some(ref cp) = next_carrier_policy {
                tracing::info!(
                    local_node = %cp.local_node_id,
                    enforcement_mode = ?cp.enforcement_mode,
                    no_transit = cp.no_transit,
                    authorized_neighbors = cp.authorized.len(),
                    forbidden_ips = cp.forbidden.len(),
                    known_carrier_nodes = cp.known_carrier_nodes.len(),
                    "org-relay: applied HarborFabric carrier routing policy"
                );
            } else if active_carrier_policy.is_some() {
                tracing::info!("org-relay: cleared HarborFabric carrier routing policy");
            }
            active_carrier_policy = next_carrier_policy.clone();
            *carrier_slot.write().unwrap_or_else(|e| e.into_inner()) = next_carrier_policy.clone();
            if publish_global_carrier_filter {
                let filter = next_carrier_policy
                    .as_ref()
                    .and_then(CarrierRoutingPolicy::enforced_backbone_filter);
                backbone::set_runtime_carrier_backbone_filter(filter);
            }
            prune_prohibited_direct_bridges(
                &bridges,
                &carrier_slot,
                &controller_routes_slot,
                &controller_route_tracker,
                active_carrier_policy.as_ref(),
                manual_operator_override,
            );
        }

        // 2b. Refresh controller-compiled (`hf-b-*`) `meshharbor-relay` loopback UDP routes
        //     from `GET /v1/routes` whenever carrier routing is active, reconciling against
        //     the ACTUAL shared `controller_routes_slot` (not a stale local snapshot) AND
        //     publishing `CarrierRouteRecovered` while still holding `controller_route_tracker`
        //     so admission + recovery publication are strictly serialized against bridge
        //     eviction + `CarrierPolicyRefused` publication (`P1-R3-4`).
        let (bb_policy, bb_endpoints, derp_upstreams, live_controller_routes, ctrl_retry_after) =
            if let Some(ref cp) = active_carrier_policy {
                let list_started_at = std::time::Instant::now();
                let routes_res = tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = client.list_routes() => res,
                };
                if *stop_rx.borrow() {
                    break;
                }
                let (bb_policy, bb_endpoints, derp_upstreams) = desired_provider();
                let (live_routes, retry_after) = match routes_res {
                    Ok(listed) => {
                        let next_ctrl = index_controller_relay_udp_routes(&listed);
                        let res = reconcile_controller_routes(
                            &controller_routes_slot,
                            &controller_route_tracker,
                            next_ctrl,
                            list_started_at,
                            std::time::Instant::now(),
                            Some((cp, &bb_endpoints, &mut last_seen_ctrl_targets)),
                        );
                        if res.changed {
                            tracing::info!(
                                controller_relay_udp_routes = res.live_routes.len(),
                                "org-relay: reconciled controller-compiled hf-b-* meshharbor-relay UDP routes"
                            );
                        }
                        (res.live_routes, res.next_retry_after)
                    }
                    Err(fabric_client::FabricClientError::Api {
                        status: 404 | 405 | 501,
                        ..
                    }) => {
                        clear_controller_routes(&controller_routes_slot, &controller_route_tracker);
                        last_seen_ctrl_targets.clear();
                        (HashMap::new(), None)
                    }
                    Err(e) => {
                        tracing::debug!(
                            %e,
                            "org-relay: fabricd GET /v1/routes failed; retaining live controller relay UDP routes"
                        );
                        snapshot_controller_routes_after_probe_error(
                            &controller_routes_slot,
                            &controller_route_tracker,
                            list_started_at,
                            Some((cp, &bb_endpoints, &mut last_seen_ctrl_targets)),
                        )
                    }
                };
                (
                    bb_policy,
                    bb_endpoints,
                    derp_upstreams,
                    live_routes,
                    retry_after,
                )
            } else {
                clear_controller_routes(&controller_routes_slot, &controller_route_tracker);
                last_seen_ctrl_targets.clear();
                let (bb_policy, bb_endpoints, derp_upstreams) = desired_provider();
                (
                    bb_policy,
                    bb_endpoints,
                    derp_upstreams,
                    HashMap::new(),
                    None,
                )
            };

        // 3. Build desired policy + routes and reconcile against `fabricd`.
        let local_host_ips = collect_local_host_ips();
        let (business_policy, desired) = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            res = build_relay_fabric_desired_with_context(
                client,
                bb_policy.as_ref(),
                &bb_endpoints,
                &derp_upstreams,
                active_carrier_policy.as_ref(),
                manual_operator_override,
                &local_host_ips,
                local_relay_port,
                Some(&live_controller_routes),
            ) => res,
        };
        if *stop_rx.borrow() {
            break;
        }

        let next_wait = {
            client.set_policy(business_policy).await;
            let desired_bb_targets: Vec<SocketAddr> = desired
                .iter()
                .filter(|r| r.route_id.starts_with(RELAY_FABRIC_BACKBONE_PREFIX))
                .filter_map(|r| r.target_addr.parse::<SocketAddr>().ok())
                .collect();
            let has_tracked = !client.tracked_route_ids().await.is_empty();
            let sync_res = if desired.is_empty() && !has_tracked {
                Ok::<Option<fabric_client::ReconcileReport>, fabric_client::FabricClientError>(None)
            } else {
                // Do NOT `select!`-cancel mid-way through bounded `reconcile_managed_routes`:
                // aborting between `POST /v1/routes/register` and `tracked_routes.insert`
                // leaves newly registered routes outside `client.shutdown()` cleanup.
                match client.ensure_registered().await {
                    Ok(_) => {
                        if *stop_rx.borrow() {
                            break;
                        }
                        client.spawn_heartbeat_loop();
                        client
                            .reconcile_managed_routes(&managed_prefixes, desired)
                            .await
                            .map(Some)
                    }
                    Err(e) => Err(e),
                }
            };
            if *stop_rx.borrow() {
                break;
            }
            match sync_res {
                Ok(Some(report)) => {
                    if report.registered > 0 || report.updated > 0 || report.unregistered > 0 {
                        tracing::info!(
                            kept = report.kept,
                            registered = report.registered,
                            updated = report.updated,
                            unregistered = report.unregistered,
                            failed = report.failed,
                            "org-relay: reconciled local fabricd routes"
                        );
                    }
                    // Compare per-target monotonic availability generations from
                    // `FabricClientHandle` so invalidation + background recovery
                    // occurring between periodic supervisor ticks (even when the
                    // next reconcile reports `kept`) ALWAYS emits
                    // `CarrierRouteRecovered` (`Codex R3 #11`, `Codex R4 F7`).
                    let mut next_seen_gen = std::collections::HashMap::new();
                    for ep in &desired_bb_targets {
                        if let Some(avail_gen) = client.managed_udp_route_availability_gen(
                            &[RELAY_FABRIC_BACKBONE_PREFIX],
                            &ep.to_string(),
                        ) {
                            next_seen_gen.insert(*ep, avail_gen);
                            if last_seen_bb_target_gen.get(ep).copied() != Some(avail_gen) {
                                emit_carrier_route_recovered(*ep);
                            }
                        }
                    }
                    last_seen_bb_target_gen = next_seen_gen;
                    if report.failed == 0 {
                        backoff = FABRIC_RETRY_BASE;
                        FABRIC_RECONCILE_INTERVAL
                    } else {
                        let wait = backoff;
                        backoff = (backoff * 2).min(FABRIC_RETRY_MAX);
                        wait
                    }
                }
                Ok(None) => {
                    last_seen_bb_target_gen.clear();
                    backoff = FABRIC_RETRY_BASE;
                    FABRIC_RECONCILE_INTERVAL
                }
                Err(e) => {
                    // Reconcile errors still reflect live availability transitions
                    // (both invalidations and background recoveries) (`Codex R4 F7`).
                    let mut next_seen_gen = std::collections::HashMap::new();
                    for ep in &desired_bb_targets {
                        if let Some(avail_gen) = client.managed_udp_route_availability_gen(
                            &[RELAY_FABRIC_BACKBONE_PREFIX],
                            &ep.to_string(),
                        ) {
                            next_seen_gen.insert(*ep, avail_gen);
                            if last_seen_bb_target_gen.get(ep).copied() != Some(avail_gen) {
                                emit_carrier_route_recovered(*ep);
                            }
                        }
                    }
                    last_seen_bb_target_gen = next_seen_gen;
                    tracing::debug!(
                        %e,
                        "org-relay: fabricd route sync failed; retaining direct fallback and retrying"
                    );
                    let wait = backoff;
                    backoff = (backoff * 2).min(FABRIC_RETRY_MAX);
                    wait
                }
            }
        };

        let next_wait = match ctrl_retry_after {
            Some(ctrl_wait) => next_wait.min(ctrl_wait),
            None => next_wait,
        };

        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            _ = reconcile_rx.changed() => {}
            _ = ctrl_wake.notified() => {}
            _ = async {
                match route_events_rx.as_mut() {
                    Some(rx) => {
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = tokio::time::sleep(next_wait) => {}
        }
    }

    *slot.write().unwrap_or_else(|e| e.into_inner()) = None;
    *carrier_slot.write().unwrap_or_else(|e| e.into_inner()) = None;
    clear_controller_routes(&controller_routes_slot, &controller_route_tracker);
    if publish_global_carrier_filter {
        backbone::set_runtime_carrier_backbone_filter(None);
    }
    if let Some(client) = active_client {
        client.shutdown().await;
    }
}

/// Separate per-instance seam so real bind/failure/teardown tests never change
/// process globals or environment and can run concurrently (does not touch any
/// host `/run/harbor-fabric/fabricd.sock`).
#[cfg(any(test, all(feature = "backbone-test-support", target_os = "linux")))]
async fn start_listener(
    port: u16,
    readiness: watch::Sender<Option<u16>>,
) -> std::io::Result<(Running, tokio::task::JoinHandle<()>)> {
    let (_reconcile_tx, reconcile_rx) = watch::channel(0u64);
    let (running, ctrl) = start_listener_with_fabric(
        port,
        readiness,
        None,
        false,
        reconcile_rx,
        default_relay_desired_provider(),
    )
    .await?;
    Ok((running, ctrl.server_task))
}

async fn start_listener_with_fabric(
    port: u16,
    readiness: watch::Sender<Option<u16>>,
    fabric_cfg: Option<FabricClientConfig>,
    publish_global_carrier_filter: bool,
    reconcile_rx: watch::Receiver<u64>,
    desired_provider: RelayDesiredSnapshotFn,
) -> std::io::Result<(Running, RelayController)> {
    let sock = Arc::new(tokio::net::UdpSocket::bind(("0.0.0.0", port)).await?);
    let addr = sock.local_addr()?;
    let sockbuf = orgrelay::server::tune_relay_socket(&sock);
    tracing::info!(
        listening = %addr,
        requested = sockbuf.requested,
        effective_recv = sockbuf.effective_recv,
        effective_send = sockbuf.effective_send,
        recv_how = ?sockbuf.recv_how,
        send_how = ?sockbuf.send_how,
        rxq_ovfl = sockbuf.rxq_ovfl_enabled,
        "org-relay listener UDP buffers tuned"
    );
    let mut key = [0u8; 32];
    {
        use rand::RngCore;
        rand::rng().fill_bytes(&mut key);
    }
    let stats = Arc::new(RelayStats::default());
    let (server, handle) = RelayServer::new(CookieKey::from_bytes(key), stats.clone());
    let server = server.with_pre_tuned_socket();
    // FR-142 — members whose network cuts their UDP to us reach the same
    // server over the primary org's `/derp`, through a bounded side channel.
    let (server, derp_bridge) = if tunnel_core::overlay::direct::org_relay_derp_enabled() {
        let (in_tx, in_rx) = tokio::sync::mpsc::channel(DERP_BRIDGE_QUEUE);
        let (out_tx, out_rx) = tokio::sync::mpsc::channel(DERP_BRIDGE_QUEUE);
        (
            server.with_side_channel(in_rx, out_tx),
            Some(tokio::spawn(derp_bridge_loop(in_tx, out_rx))),
        )
    } else {
        (server, None)
    };
    let bridges: RelayBridgesSlot = Arc::new(Mutex::new(HashMap::new()));
    let fabric: RelayFabricSlot = Arc::new(RwLock::new(None));
    let carrier_policy: RelayCarrierPolicySlot = Arc::new(RwLock::new(None));
    let controller_relay_routes: RelayControllerRoutesSlot = Arc::new(RwLock::new(HashMap::new()));
    let controller_route_tracker: RelayControllerRouteTrackerSlot =
        Arc::new(Mutex::new(ControllerRouteTracker::new()));
    let (fabric_stop, fabric_stop_rx) = watch::channel(false);
    let fabric_supervisor = fabric_cfg.map(|cfg| {
        tokio::spawn(run_relay_fabric_supervisor(
            Some(cfg),
            Arc::clone(&fabric),
            Arc::clone(&carrier_policy),
            Arc::clone(&controller_relay_routes),
            Arc::clone(&controller_route_tracker),
            Arc::clone(&bridges),
            Some(addr.port()),
            publish_global_carrier_filter,
            fabric_stop_rx,
            reconcile_rx,
            desired_provider,
        ))
    });
    let running = Running {
        listening: addr.to_string(),
        stats: stats.clone(),
        handle,
        readiness: readiness.subscribe(),
        bridges: bridges.clone(),
        fabric,
        carrier_policy,
        controller_relay_routes,
        controller_route_tracker,
    };
    let guard = ServingGuard {
        bridges,
        reporter: tokio::spawn(report_loop(stats)),
        readiness: readiness.clone(),
        derp_bridge,
        fabric_stop: fabric_stop.clone(),
    };
    // Published only once the socket and server exist. The captured guard
    // clears it even if the task is cancelled before its first poll.
    readiness.send_replace(Some(addr.port()));
    let server_task = tokio::spawn(async move {
        let _guard = guard;
        server.serve(sock).await;
    });
    Ok((
        running,
        RelayController {
            server_task,
            fabric_stop,
            fabric_supervisor,
        },
    ))
}

#[inline]
fn report_counters_changed(
    prev_relay: &RelayCounts,
    cur_relay: &RelayCounts,
    prev_udp: &UdpSocketTelemetrySnapshot,
    cur_udp: &UdpSocketTelemetrySnapshot,
) -> bool {
    cur_relay != prev_relay || cur_udp != prev_udp
}

/// Summarise the counters whenever EITHER legacy relay counters OR batched UDP
/// telemetry counters change. Silent while nothing happens, so an idle relay
/// does not fill the log.
async fn report_loop(stats: Arc<RelayStats>) {
    let mut last = RelayCounts::default();
    let mut last_udp = UdpSocketTelemetrySnapshot::default();
    loop {
        tokio::time::sleep(REPORT_EVERY).await;
        let now = stats.snapshot();
        let udp = stats.udp_telemetry();
        if !report_counters_changed(&last, &now, &last_udp, &udp) {
            continue;
        }
        tracing::info!(
            probes_answered = now.probe.answered,
            forwarded = now.forwarded,
            bound = now.bound,
            sessions_installed = now.sessions_installed,
            sessions_revoked = now.sessions_revoked,
            sessions_reaped = now.sessions_reaped,
            drop_unbound_source = now.drop_unbound_source,
            drop_unknown_vni = now.drop_unknown_vni,
            drop_bad_tag1 = now.drop_bad_tag1,
            drop_bad_cookie = now.drop_bad_cookie,
            drop_bad_tag2 = now.drop_bad_tag2,
            refused_rate_limited = now.refused_rate_limited,
            panics_caught = now.panics_caught,
            udp_rx_datagrams = udp.rx_datagrams,
            udp_tx_datagrams = udp.tx_datagrams,
            udp_gso_runs = udp.gso_runs,
            udp_gro_segments = udp.gro_segments,
            udp_partial_sends = udp.partial_sends,
            udp_rxq_overflows = udp.rxq_overflows,
            udp_errors = udp.errors,
            "org-relay server counters"
        );
        last = now;
        last_udp = udp;
    }
}

/// FR-19 P4b — install a server-minted session into the running relay
/// (`rc:overlay.relay_serve`). Every lifetime is RE-CLAMPED against this
/// node's own ceilings and its own clock — server values only ever shorten
/// (the MeshHarbor SSH rule). A malformed member (bad base64, wrong length)
/// drops the whole frame: a session with one unverifiable member is a
/// session nobody can bind to safely. A node that is not serving ignores it
/// with a warning: the server mints only onto nodes advertising
/// `relay-server`, so reaching here without a listener means a stale
/// capability, not a fault worth more than a log line.
pub fn install_from_wire(
    vni: u32,
    generation: u64,
    members: &[meshharbor_remote_control::signaling::RelayMemberWire],
    bind_secs: u32,
    idle_secs: u32,
    max_lifetime_secs: u32,
) {
    let Some(h) = handle() else {
        tracing::warn!(
            vni,
            "org-relay: relay_serve received but this node is not serving; ignored"
        );
        return;
    };
    install_session_for(
        &h,
        vni,
        generation,
        members,
        bind_secs,
        idle_secs,
        max_lifetime_secs,
    );
}

fn install_session_for(
    h: &RelayHandle,
    vni: u32,
    generation: u64,
    members: &[meshharbor_remote_control::signaling::RelayMemberWire],
    bind_secs: u32,
    idle_secs: u32,
    max_lifetime_secs: u32,
) {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use tunnel_core::overlay::orgrelay::{
        bind::BindSecret,
        member::{MAX_BIND_BUDGET, MAX_LIFETIME},
        session::{IDLE_REFRESH, Member, Session},
    };
    if members.len() != 2 {
        tracing::warn!(
            vni,
            n = members.len(),
            "org-relay: relay_serve must name exactly two members; ignored"
        );
        return;
    }
    let parse = |m: &meshharbor_remote_control::signaling::RelayMemberWire| -> Option<Member> {
        let pk = BASE64.decode(&m.wg_public_key).ok()?;
        let sk = BASE64.decode(&m.bind_secret).ok()?;
        Some(Member {
            wg_public: <[u8; 32]>::try_from(pk.as_slice()).ok()?,
            secret: BindSecret::from_bytes(<[u8; 32]>::try_from(sk.as_slice()).ok()?),
        })
    };
    let (Some(a), Some(b)) = (parse(&members[0]), parse(&members[1])) else {
        tracing::warn!(
            vni,
            "org-relay: relay_serve carried a malformed member; ignored"
        );
        return;
    };
    let now = std::time::Instant::now();
    let secs = |s: u32| std::time::Duration::from_secs(u64::from(s));
    let session = Session {
        vni,
        generation,
        members: [a, b],
        bound: [None, None],
        max_lifetime: now + secs(max_lifetime_secs).min(MAX_LIFETIME),
        idle_deadline: now + secs(idle_secs).min(IDLE_REFRESH),
        bind_deadline: now + secs(bind_secs).min(MAX_BIND_BUDGET),
    };
    if h.install(session) {
        tracing::info!(vni, generation, "org-relay: session installed");
    } else {
        tracing::warn!(
            vni,
            "org-relay: session refused (table at capacity, or the relay stopped)"
        );
    }
}

/// The center authenticates/authorizes this grant; the native process still
/// refuses without its own opt-in, exact actual listener and CIDR exclusions.
/// Only the primary org dispatcher may call this function.
pub fn install_bridge_from_wire(grant: meshharbor_remote_control::signaling::RelayBridgeWire) {
    let Some(running) = active_running() else {
        return;
    };
    let Some(policy) = backbone::configured_destination_policy() else {
        if let Ok(remote) = grant.remote_endpoint.parse::<SocketAddr>() {
            emit_bridge_outcome(
                grant.trial_id,
                grant.generation,
                grant.source_agent_id,
                grant.target_agent_id,
                remote,
                meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::GrantRefused,
            );
        }
        return;
    };
    install_bridge_for(&running, grant, policy);
}

// Same production manager path, with per-instance dependencies so tests never
// modify the process-wide OnceLock or configuration/environment of other tests.
fn install_bridge_for(
    running: &Running,
    grant: meshharbor_remote_control::signaling::RelayBridgeWire,
    policy: backbone::LocalBackbonePolicy,
) {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use meshharbor_remote_control::signaling::RelayBridgeOutcomeReason;
    let Some(port) = *running.readiness.borrow() else {
        return;
    };
    let Ok(raw_remote) = grant.remote_endpoint.parse::<SocketAddr>() else {
        return;
    };
    let remote = canonical_sock_addr(raw_remote);
    // 1. Destination authorization (separate from direct-transport eligibility, Codex R1 #4).
    if !policy.permits(remote) {
        emit_bridge_outcome(
            grant.trial_id,
            grant.generation,
            grant.source_agent_id,
            grant.target_agent_id,
            remote,
            RelayBridgeOutcomeReason::GrantRefused,
        );
        return;
    }
    let secret_bytes = |s: &str| -> Option<[u8; 32]> {
        BASE64
            .decode(s)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    };
    let (Some(local_secret_bytes), Some(remote_secret_bytes)) = (
        secret_bytes(&grant.local_bind_secret),
        secret_bytes(&grant.remote_bind_secret),
    ) else {
        emit_bridge_outcome(
            grant.trial_id,
            grant.generation,
            grant.source_agent_id,
            grant.target_agent_id,
            remote,
            RelayBridgeOutcomeReason::GrantRefused,
        );
        return;
    };
    // 2. Resolve any authorized managed `fabricd` route (direct `mh-bb-*` OR controller-compiled
    //    multi-hop `hf-b-*` `meshharbor-relay` `udp_batch` route for `NonNeighborCarrier` peers)
    //    BEFORE evaluating direct-transport carrier prohibition and BEFORE inserting into
    //    `running.bridges` (`BUG-03` / Codex R1 #4, #12).
    let fabric_client = running
        .fabric
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let remote_key = remote.to_string();
    let mut initial_via_route = fabric_client.as_ref().and_then(|c| {
        c.lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &remote_key)
    });
    let mut initial_ctrl_route_meta: Option<SelectedControllerUdpRoute> = None;
    if initial_via_route.is_none()
        && !backbone::has_manual_backbone_env_override()
        && let Some(selected) = resolve_controller_multihop_udp_route(
            &running.carrier_policy,
            &running.controller_relay_routes,
            &running.controller_route_tracker,
            remote.ip(),
        )
    {
        tracing::debug!(
            %remote,
            route_id = %selected.route.route_id,
            local_listen = %selected.route.local_listen_addr,
            dst_node = %selected.dst_node_id,
            admission_gen = selected.admission_gen,
            "org-relay: wiring NonNeighborCarrier bridge via controller-compiled hf-b-* udp_batch listener"
        );
        initial_via_route = Some(selected.route.clone());
        initial_ctrl_route_meta = Some(selected);
    }
    let mut entries = running.bridges.lock().unwrap_or_else(|e| e.into_inner());
    // 2a. Resolve existing same/stale-generation ownership FIRST so duplicate
    //     redeliveries of a live managed bridge never emit false carrier refusals
    //     even if a sibling transiently invalidated the shared route cache (`Codex R3 #12`).
    match bridge_slot_decision(&entries, grant.trial_id, grant.generation) {
        BridgeSlotDecision::Allow => {}
        BridgeSlotDecision::AlreadyInstalled | BridgeSlotDecision::Stale => {
            return;
        }
        BridgeSlotDecision::CapacityFull => {
            emit_bridge_outcome(
                grant.trial_id,
                grant.generation,
                grant.source_agent_id,
                grant.target_agent_id,
                remote,
                RelayBridgeOutcomeReason::LocalResourceFailed,
            );
            return;
        }
    }
    if initial_via_route.is_none() && carrier_blocks_direct(&running.carrier_policy, remote.ip()) {
        // P1-R3-4: Serialize immediate refusal publication against concurrent controller-route
        // admission + `CarrierRouteRecovered` under `controller_route_tracker` (adopting a
        // concurrently admitted controller route if one just arrived; otherwise enqueueing
        // `CarrierPolicyRefused` while holding `tracker`!).
        let dst_node_id =
            resolve_non_neighbor_carrier_dst_node_id(&running.carrier_policy, remote.ip());
        let mut refused = false;
        {
            let tr = running
                .controller_route_tracker
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let adopted = dst_node_id.and_then(|dst| {
                let routes_guard = running
                    .controller_relay_routes
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                let route = routes_guard.get(&dst)?.clone();
                let admission_gen = tr.admission_gen_by_dst.get(&dst).copied().unwrap_or(0);
                Some(SelectedControllerUdpRoute {
                    route,
                    dst_node_id: dst,
                    admission_gen,
                })
            });
            if let Some(selected) = adopted {
                initial_via_route = Some(selected.route.clone());
                initial_ctrl_route_meta = Some(selected);
            } else {
                tracing::warn!(
                    %remote,
                    "org-relay: refusing direct backbone bridge to carrier-forbidden target in enforce mode (no managed fabricd route); notifying control plane"
                );
                emit_bridge_outcome(
                    grant.trial_id,
                    grant.generation,
                    grant.source_agent_id,
                    grant.target_agent_id,
                    remote,
                    RelayBridgeOutcomeReason::CarrierPolicyRefused,
                );
                refused = true;
            }
        }
        if refused {
            return;
        }
    }
    let registry = Arc::downgrade(&running.bridges);
    let carrier_slot = Arc::clone(&running.carrier_policy);
    let controller_routes_slot = Arc::clone(&running.controller_relay_routes);
    let controller_route_tracker = Arc::clone(&running.controller_route_tracker);
    // Atomically initialize `via_fabric` from the resolved managed route so
    // `prune_prohibited_direct_bridges` can never misclassify a pending managed bridge (Codex R1 #12).
    let via_fabric = Arc::new(std::sync::atomic::AtomicBool::new(
        initial_via_route.is_some(),
    ));
    let via_fabric_task = Arc::clone(&via_fabric);
    let id = grant.trial_id;
    let generation = grant.generation;
    let source_agent_id = grant.source_agent_id;
    let target_agent_id = grant.target_agent_id;
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let received = std::time::Instant::now();
    #[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
    let (socket_tx, socket_rx) = watch::channel(None);
    let task = tokio::spawn(async move {
        #[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
        let _evidence = BridgeSocketEvidence(socket_tx.clone());
        let build_grant = || {
            let lifetime = std::time::Duration::from_secs(u64::from(grant.max_lifetime_secs))
                .saturating_sub(received.elapsed());
            AuthorizedBridgeGrant {
                source_relay_id: source_agent_id.to_hex(),
                target_relay_id: target_agent_id.to_hex(),
                local: BridgeLeg {
                    relay: local,
                    vni: grant.local_vni,
                    generation: grant.local_generation,
                    secret: orgrelay::bind::BindSecret::from_bytes(local_secret_bytes),
                },
                remote: BridgeLeg {
                    relay: remote,
                    vni: grant.remote_vni,
                    generation: grant.remote_generation,
                    secret: orgrelay::bind::BindSecret::from_bytes(remote_secret_bytes),
                },
                lifetime,
            }
        };
        if let Some(failure_reason) = run_bridge_with_fabric_fallback(
            build_grant,
            remote,
            fabric_client,
            initial_via_route,
            |grant, via| {
                let policy = policy.clone();
                let carrier_slot = Arc::clone(&carrier_slot);
                let via_fabric = Arc::clone(&via_fabric_task);
                async move {
                    prepare_bridge_attempt_via_fabric(
                        &carrier_slot,
                        grant.remote.relay.ip(),
                        via.is_some(),
                        &via_fabric,
                    )?;
                    backbone::start_authorized_bridge_via(grant, local, &policy, via).await
                }
            },
            |mut bridge| async move { bridge.wait().await },
            |_bridge| {
                #[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
                socket_tx.send_replace(Some(_bridge.local_addrs()));
            },
        )
        .await
        {
            report_controller_route_bridge_failure(
                &carrier_slot,
                &controller_routes_slot,
                &controller_route_tracker,
                initial_ctrl_route_meta.as_ref(),
                id,
                generation,
                source_agent_id,
                target_agent_id,
                remote,
                failure_reason,
                std::time::Instant::now(),
            );
        }
        if let Some(registry) = registry.upgrade() {
            let mut entries = registry.lock().unwrap_or_else(|e| e.into_inner());
            if entries.get(&id).is_some_and(|e| e.generation == generation) {
                entries.remove(&id);
            }
        }
    });
    entries.insert(
        id,
        NativeBridge {
            generation,
            source_agent_id,
            target_agent_id,
            remote,
            via_fabric,
            task,
            #[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
            sockets: socket_rx,
        },
    );
}

/// Bounded UDS probe timeout when verifying whether a shared `mh-bb-*` route is
/// still live on `fabricd` after an individual bridge fails.
const FABRIC_ROUTE_HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Short cache TTL for coalesced `GET /v1/routes` probe results per
/// `(client, route_id, local_listen_addr)` so a burst of simultaneous bridge
/// drops never stamps `fabricd` with redundant probes.
const FABRIC_ROUTE_PROBE_CACHE_TTL: Duration = Duration::from_secs(2);

enum RouteProbeSlot {
    InFlight(watch::Receiver<Option<FabricBridgeFailureAction>>),
    Cached {
        action: FabricBridgeFailureAction,
        at: std::time::Instant,
    },
}

type RouteProbeKey = (usize, String, SocketAddr);

static SHARED_ROUTE_PROBES: OnceLock<Mutex<HashMap<RouteProbeKey, RouteProbeSlot>>> =
    OnceLock::new();

fn shared_route_probes() -> &'static Mutex<HashMap<RouteProbeKey, RouteProbeSlot>> {
    SHARED_ROUTE_PROBES.get_or_init(|| Mutex::new(HashMap::new()))
}

struct RouteProbeLeaderGuard {
    key: RouteProbeKey,
    tx: Option<watch::Sender<Option<FabricBridgeFailureAction>>>,
}

impl RouteProbeLeaderGuard {
    fn finish(mut self, action: FabricBridgeFailureAction) {
        let now = std::time::Instant::now();
        {
            let mut map = shared_route_probes()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Keep the cache bounded so long-running relays never accumulate old entries.
            if map.len() > 256 {
                map.retain(|_, v| match v {
                    RouteProbeSlot::InFlight(_) => true,
                    RouteProbeSlot::Cached { at, .. } => {
                        now.saturating_duration_since(*at) < FABRIC_ROUTE_PROBE_CACHE_TTL
                    }
                });
            }
            map.insert(self.key.clone(), RouteProbeSlot::Cached { action, at: now });
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(action));
        }
    }
}

impl Drop for RouteProbeLeaderGuard {
    fn drop(&mut self) {
        // Cancelled before completion: remove the in-flight slot and release
        // waiters with the fail-safe `KeepRouteNoRetry` verdict so nobody hangs.
        if let Some(tx) = self.tx.take() {
            {
                let mut map = shared_route_probes()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if matches!(map.get(&self.key), Some(RouteProbeSlot::InFlight(_))) {
                    map.remove(&self.key);
                }
            }
            let _ = tx.send(Some(FabricBridgeFailureAction::KeepRouteNoRetry));
        }
    }
}

async fn probe_shared_fabric_route_coalesced(
    client: &FabricClientHandle,
    route: &fabric_client::ActiveFabricRoute,
    probe_timeout: Duration,
) -> FabricBridgeFailureAction {
    enum ProbeStep {
        Cached(FabricBridgeFailureAction),
        Wait(watch::Receiver<Option<FabricBridgeFailureAction>>),
        Lead(RouteProbeLeaderGuard),
    }
    let key: RouteProbeKey = (
        client.identity_key(),
        route.route_id.clone(),
        route.local_listen_addr,
    );
    let step = {
        let mut map = shared_route_probes()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        match map.get(&key) {
            Some(RouteProbeSlot::Cached { action, at })
                if now.saturating_duration_since(*at) < FABRIC_ROUTE_PROBE_CACHE_TTL =>
            {
                ProbeStep::Cached(*action)
            }
            Some(RouteProbeSlot::InFlight(rx)) => ProbeStep::Wait(rx.clone()),
            _ => {
                let (tx, rx) = watch::channel(None);
                map.insert(key.clone(), RouteProbeSlot::InFlight(rx));
                ProbeStep::Lead(RouteProbeLeaderGuard { key, tx: Some(tx) })
            }
        }
    };
    match step {
        ProbeStep::Cached(action) => action,
        ProbeStep::Lead(guard) => {
            let action = probe_shared_fabric_route_once(client, route, probe_timeout).await;
            guard.finish(action);
            action
        }
        ProbeStep::Wait(mut rx) => loop {
            if let Some(action) = *rx.borrow_and_update() {
                return action;
            }
            if rx.changed().await.is_err() {
                return FabricBridgeFailureAction::KeepRouteNoRetry;
            }
        },
    }
}

async fn probe_shared_fabric_route_once(
    client: &FabricClientHandle,
    route: &fabric_client::ActiveFabricRoute,
    probe_timeout: Duration,
) -> FabricBridgeFailureAction {
    // Single-bridge timeouts (`backbone remote leg unanswered`,
    // `backbone bind budget elapsed`) routinely occur when ONE far-side VNI is
    // revoked or expires while dozens of sibling bridges share the exact same
    // `mh-bb-*` loopback listener. Only invalidate when `fabricd` explicitly
    // proves the route is absent, explicitly lost our lease, or its UDS socket
    // is hard-dead; inconclusive probe timeouts MUST preserve the shared route!
    match tokio::time::timeout(probe_timeout, client.list_routes()).await {
        Ok(Ok(routes)) => {
            let is_controller_route = route
                .route_id
                .starts_with(RELAY_FABRIC_CONTROLLER_ROUTE_PREFIX);
            let still_live = routes.iter().any(|r| {
                if r.route_id != route.route_id {
                    return false;
                }
                if is_controller_route {
                    r.business_id == RELAY_FABRIC_BUSINESS_ID
                        && r.protocol == fabric_client::L4Protocol::Udp
                        && controller_relay_udp_dataplane_rank(r.dataplane_mode.as_deref()).is_some()
                        && r.local_listen_addr.map(canonical_sock_addr)
                            == Some(canonical_sock_addr(route.local_listen_addr))
                } else {
                    true
                }
            });
            if still_live {
                FabricBridgeFailureAction::KeepRouteNoRetry
            } else {
                FabricBridgeFailureAction::InvalidateAndFallback
            }
        }
        Ok(Err(ref e @ fabric_client::FabricClientError::Api { .. })) => {
            if e.needs_re_register() {
                FabricBridgeFailureAction::InvalidateAndFallback
            } else {
                FabricBridgeFailureAction::KeepRouteNoRetry
            }
        }
        // Hard UDS socket errors prove local `fabricd` is dead/gone; transient
        // timeouts/would-block on the control socket stay fail-safe (`KeepRouteNoRetry`).
        Ok(Err(fabric_client::FabricClientError::Io(ref io_err))) => match io_err.kind() {
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted => {
                FabricBridgeFailureAction::InvalidateAndFallback
            }
            _ => FabricBridgeFailureAction::KeepRouteNoRetry,
        },
        // Inconclusive probe timeout or transient control-plane stall: preserve
        // the shared `mh-bb-*` route so slow UDS responses never rotate ports
        // underneath healthy sibling bridges!
        Ok(Err(
            fabric_client::FabricClientError::Timeout(_)
            | fabric_client::FabricClientError::Http(_)
            | fabric_client::FabricClientError::Json(_)
            | fabric_client::FabricClientError::UnsupportedPlatform
            | fabric_client::FabricClientError::InvalidRouteId(_)
            | fabric_client::FabricClientError::InvalidRequest(_),
        ))
        | Err(_) => FabricBridgeFailureAction::KeepRouteNoRetry,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FabricBridgeFailureAction {
    /// The shared `mh-bb-*` route on `fabricd` is still live (or the failure is
    /// policy/session-level or an inconclusive control-plane probe timeout).
    /// Keep the shared route untouched for sibling bridges and do not bypass
    /// `fabricd` with a doomed direct retry.
    KeepRouteNoRetry,
    /// Genuine local `fabricd` transport failure (local loopback socket I/O
    /// error, dead `fabricd` UDS socket, lost business lease, or `mh-bb-*`
    /// confirmed missing from `fabricd`). Invalidate the stale loopback
    /// address, wake background recovery, and allow direct fallback (subject to
    /// `carrier_blocks_direct`).
    InvalidateAndFallback,
}

fn is_policy_or_grant_bridge_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidInput
    ) || err.to_string().contains("backbone grant expired during bind")
}

fn is_local_fabric_loopback_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::AddrNotAvailable
    )
}

async fn classify_fabric_bridge_failure(
    fabric_client: Option<&FabricClientHandle>,
    via_route: Option<&fabric_client::ActiveFabricRoute>,
    err: &std::io::Error,
) -> FabricBridgeFailureAction {
    classify_fabric_bridge_failure_with_timeout(
        fabric_client,
        via_route,
        err,
        FABRIC_ROUTE_HEALTH_PROBE_TIMEOUT,
    )
    .await
}

async fn classify_fabric_bridge_failure_with_timeout(
    fabric_client: Option<&FabricClientHandle>,
    via_route: Option<&fabric_client::ActiveFabricRoute>,
    err: &std::io::Error,
    probe_timeout: Duration,
) -> FabricBridgeFailureAction {
    if is_policy_or_grant_bridge_error(err) {
        return FabricBridgeFailureAction::KeepRouteNoRetry;
    }
    if is_local_fabric_loopback_io_error(err) {
        return FabricBridgeFailureAction::InvalidateAndFallback;
    }
    let (Some(client), Some(route)) = (fabric_client, via_route) else {
        return FabricBridgeFailureAction::KeepRouteNoRetry;
    };
    if !route
        .route_id
        .starts_with(RELAY_FABRIC_CONTROLLER_ROUTE_PREFIX)
    {
        match client.lookup_active_route(&route.route_id) {
            None => return FabricBridgeFailureAction::InvalidateAndFallback,
            Some(active) if active.local_listen_addr != route.local_listen_addr => {
                return FabricBridgeFailureAction::InvalidateAndFallback;
            }
            Some(_) => {}
        }
    }
    probe_shared_fabric_route_coalesced(client, route, probe_timeout).await
}

const CARRIER_POLICY_DIRECT_FORBIDDEN_ERR: &str =
    "direct backbone bridge forbidden by HarborFabric carrier routing table";

fn classify_terminal_bridge_io_error(
    err: &std::io::Error,
    was_stale_managed_route: bool,
) -> meshharbor_remote_control::signaling::RelayBridgeOutcomeReason {
    use meshharbor_remote_control::signaling::RelayBridgeOutcomeReason;
    if err.to_string().contains(CARRIER_POLICY_DIRECT_FORBIDDEN_ERR) {
        return RelayBridgeOutcomeReason::CarrierPolicyRefused;
    }
    if was_stale_managed_route {
        return RelayBridgeOutcomeReason::StaleManagedRoute;
    }
    if is_policy_or_grant_bridge_error(err) {
        return RelayBridgeOutcomeReason::GrantRefused;
    }
    RelayBridgeOutcomeReason::LocalResourceFailed
}

async fn run_bridge_with_fabric_fallback<FStart, FutStart, FWait, FutWait, FOnStart, B>(
    build_grant: impl Fn() -> AuthorizedBridgeGrant,
    remote: SocketAddr,
    fabric_client: Option<FabricClientHandle>,
    via_route: Option<fabric_client::ActiveFabricRoute>,
    mut start_bridge: FStart,
    mut wait_bridge: FWait,
    mut on_started: FOnStart,
) -> Option<meshharbor_remote_control::signaling::RelayBridgeOutcomeReason>
where
    FStart: FnMut(AuthorizedBridgeGrant, Option<SocketAddr>) -> FutStart,
    FutStart: std::future::Future<Output = std::io::Result<B>>,
    FWait: FnMut(B) -> FutWait,
    FutWait: std::future::Future<Output = std::io::Result<()>>,
    FOnStart: FnMut(&B),
{
    let invalidate_route = || {
        if let (Some(client), Some(route)) = (fabric_client.as_ref(), via_route.as_ref())
            && client.invalidate_live_route_addr(&route.route_id, route.local_listen_addr)
        {
            client.trigger_background_recovery();
        }
    };

    let remote_via_local = via_route.as_ref().map(|r| r.local_listen_addr);
    let mut used_fabric = remote_via_local.is_some();
    let mut stale_managed_route = false;
    let bridge_res = match start_bridge(build_grant(), remote_via_local).await {
        Ok(bridge) => Ok(bridge),
        Err(err) if used_fabric => {
            match classify_fabric_bridge_failure(fabric_client.as_ref(), via_route.as_ref(), &err)
                .await
            {
                FabricBridgeFailureAction::KeepRouteNoRetry => {
                    tracing::debug!(
                        %err,
                        %remote,
                        "backbone bridge via local fabricd failed while shared mh-bb-* route remains healthy; keeping route for sibling bridges"
                    );
                    Err(err)
                }
                FabricBridgeFailureAction::InvalidateAndFallback => {
                    invalidate_route();
                    used_fabric = false;
                    let retry_grant = build_grant();
                    if retry_grant.lifetime.is_zero() {
                        stale_managed_route = true;
                        Err(err)
                    } else {
                        tracing::debug!(
                            %err,
                            %remote,
                            "backbone bridge via local fabricd failed on local transport error; falling back to direct SO_BINDTODEVICE"
                        );
                        match start_bridge(retry_grant, None).await {
                            Ok(direct) => Ok(direct),
                            Err(direct_err) => {
                                if !direct_err
                                    .to_string()
                                    .contains(CARRIER_POLICY_DIRECT_FORBIDDEN_ERR)
                                {
                                    stale_managed_route = true;
                                }
                                Err(direct_err)
                            }
                        }
                    }
                }
            }
        }
        Err(err) => Err(err),
    };

    match bridge_res {
        Ok(bridge) => {
            on_started(&bridge);
            if let Err(err) = wait_bridge(bridge).await {
                if used_fabric {
                    match classify_fabric_bridge_failure(
                        fabric_client.as_ref(),
                        via_route.as_ref(),
                        &err,
                    )
                    .await
                    {
                        FabricBridgeFailureAction::KeepRouteNoRetry => {
                            tracing::debug!(
                                %err,
                                %remote,
                                "established backbone bridge via local fabricd ended while shared mh-bb-* route remains healthy; keeping route for sibling bridges"
                            );
                            return Some(classify_terminal_bridge_io_error(&err, false));
                        }
                        FabricBridgeFailureAction::InvalidateAndFallback => {
                            invalidate_route();
                            let retry_grant = build_grant();
                            if !retry_grant.lifetime.is_zero() {
                                tracing::warn!(
                                    %err,
                                    %remote,
                                    remaining_secs = retry_grant.lifetime.as_secs(),
                                    "established backbone bridge via local fabricd failed on local transport error; retrying direct SO_BINDTODEVICE"
                                );
                                match start_bridge(retry_grant, None).await {
                                    Ok(direct_bridge) => {
                                        on_started(&direct_bridge);
                                        if let Err(direct_err) = wait_bridge(direct_bridge).await {
                                            tracing::warn!(
                                                error = %direct_err,
                                                %remote,
                                                "direct fallback backbone bridge ended with error"
                                            );
                                            return Some(classify_terminal_bridge_io_error(
                                                &direct_err,
                                                false,
                                            ));
                                        }
                                        return None;
                                    }
                                    Err(direct_err) => {
                                        tracing::warn!(
                                            error = %direct_err,
                                            %remote,
                                            "direct fallback backbone bridge failed; active direct remains unchanged"
                                        );
                                        return Some(classify_terminal_bridge_io_error(
                                            &direct_err,
                                            !direct_err
                                                .to_string()
                                                .contains(CARRIER_POLICY_DIRECT_FORBIDDEN_ERR),
                                        ));
                                    }
                                }
                            } else {
                                tracing::debug!(
                                    %err,
                                    %remote,
                                    "established backbone bridge via local fabricd failed with no grant lifetime remaining"
                                );
                                return Some(classify_terminal_bridge_io_error(&err, true));
                            }
                        }
                    }
                } else {
                    tracing::debug!(%err, %remote, "backbone bridge ended with error");
                    return Some(classify_terminal_bridge_io_error(&err, false));
                }
            }
            None
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "backbone bridge refused/failed; active direct remains unchanged"
            );
            Some(classify_terminal_bridge_io_error(
                &error,
                stale_managed_route,
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeSlotDecision {
    Allow,
    AlreadyInstalled,
    Stale,
    CapacityFull,
}

fn bridge_slot_decision(
    entries: &HashMap<ObjectId, NativeBridge>,
    id: ObjectId,
    generation: u64,
) -> BridgeSlotDecision {
    if let Some(existing) = entries.get(&id) {
        if generation > existing.generation {
            return BridgeSlotDecision::Allow;
        }
        if generation == existing.generation {
            return BridgeSlotDecision::AlreadyInstalled;
        }
        return BridgeSlotDecision::Stale;
    }
    if entries.len() < meshharbor_remote_control::models::peer_relay_limits::MAX_SESSIONS_PER_RELAY
    {
        BridgeSlotDecision::Allow
    } else {
        BridgeSlotDecision::CapacityFull
    }
}

#[cfg(test)]
fn bridge_slot_allows(
    entries: &HashMap<ObjectId, NativeBridge>,
    id: ObjectId,
    generation: u64,
) -> bool {
    matches!(bridge_slot_decision(entries, id, generation), BridgeSlotDecision::Allow)
}

pub fn revoke_bridge_from_wire(id: ObjectId, generation: u64) {
    let Some(running) = active_running() else {
        return;
    };
    revoke_bridge_for(&running, id, generation);
}

fn revoke_bridge_for(running: &Running, id: ObjectId, generation: u64) {
    let mut entries = running.bridges.lock().unwrap_or_else(|e| e.into_inner());
    if entries.get(&id).is_some_and(|e| e.generation == generation) {
        entries.remove(&id);
    }
}

/// FR-19 P4b — drop a session on `rc:overlay.relay_revoke`, if this node
/// holds it. Silent when it does not: the same frame reaches members too.
pub fn revoke_from_wire(vni: u32, generation: u64) {
    if let Some(h) = handle()
        && h.revoke(vni, generation)
    {
        tracing::info!(vni, "org-relay: session revoked by the server");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global_state_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    /// FR-127 — a protected device binds no relay listener, even when the control plane
    /// pushes `serve` and the runtime override says yes.
    #[tokio::test]
    async fn a_protected_device_never_serves_as_a_relay() {
        let _guard = global_state_test_lock().lock().await;
        orgrelay::set_device_protected(true);
        orgrelay::set_runtime_relay_server_enabled(Some(true));
        assert!(
            !orgrelay::relay_server_enabled(),
            "protected beats the serve push"
        );
        set_serving_on_port(true, 0).await;
        assert_eq!(listening_port(), None, "no listener bound");
        assert!(stats().is_none() && handle().is_none());
        orgrelay::set_device_protected(false);
        orgrelay::set_runtime_relay_server_enabled(None);
    }

    /// The default is off, and "off" must mean nothing was created — not a
    /// relay sitting on a socket with zeroed counters. `stats()` returning
    /// `None` is how a reader tells those apart.
    #[tokio::test]
    async fn a_device_that_did_not_opt_in_reports_no_relay() {
        let _guard = global_state_test_lock().lock().await;
        orgrelay::set_runtime_relay_server_enabled(None);
        // No env set in this test process, so the gate is closed.
        assert!(!orgrelay::relay_server_enabled());
        maybe_start().await;
        assert!(
            stats().is_none() && handle().is_none(),
            "opting out must leave no relay, not an idle one"
        );
    }

    #[tokio::test]
    async fn dynamic_server_policy_starts_stops_persists_and_toggles_relay_cap() {
        use meshharbor_remote_control::models::RpcCap;
        use tunnel_core::overlay::orgrelay::{PROBE_TOKEN_LEN, build_probe};

        let _guard = global_state_test_lock().lock().await;
        set_serving(false).await;
        orgrelay::set_runtime_relay_server_enabled(None);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"server_url = "http://127.0.0.1:1"
agent_token = "tok"
agent_id = "000000000000000000000001"
tenant_id = "000000000000000000000002"
machine_id = "m1"
machine_name = "box"
"#,
        )
        .unwrap();
        let remote_cfg = crate::remote_config::RemoteConfigServices::new(
            cfg_path.clone(),
            std::sync::Arc::new(tokio::sync::Mutex::new(())),
            false,
            false,
        );

        let mut readiness_rx = readiness();
        assert_eq!(*readiness_rx.borrow_and_update(), None);

        // 1. Server pushes serve = true: runtime flag flips, config persists
        //    `relay_server_enabled = Some(true)`, listener binds & answers probe,
        //    READINESS publishes `Some(port)`, and `detect()` advertises
        //    `RelayServer` + `RelayControl`.
        orgrelay::set_runtime_relay_server_enabled(Some(true));
        remote_cfg.persist_relay_server_enabled(true).await.unwrap();
        assert!(orgrelay::relay_server_enabled());
        assert_eq!(
            crate::config::load(&cfg_path).unwrap().relay_server_enabled,
            Some(true)
        );
        assert!(set_serving_on_port(true, 0).await);
        let port = readiness_rx.borrow_and_update().expect("ready port");
        assert_eq!(listening_port(), Some(port));
        assert!(stats().is_some() && handle().is_some());

        let caps_on = crate::encode::caps::detect();
        assert!(caps_on.rpc.iter().any(|c| c == RpcCap::RelayControl.wire()));
        assert!(caps_on.rpc.iter().any(|c| c == RpcCap::RelayServer.wire()));

        let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let probe = build_probe(42, &[9; PROBE_TOKEN_LEN]);
        client.send_to(&probe, ("127.0.0.1", port)).await.unwrap();
        let mut reply = [0u8; 256];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&reply[..n], &probe);

        // 2. Server pushes serve = false: listener shuts down, socket releases,
        //    READINESS publishes `None`, config persists `Some(false)`, and
        //    `detect()` drops `RelayServer` while keeping `RelayControl`.
        orgrelay::set_runtime_relay_server_enabled(Some(false));
        remote_cfg
            .persist_relay_server_enabled(false)
            .await
            .unwrap();
        assert!(!set_serving(false).await);
        assert_eq!(*readiness_rx.borrow_and_update(), None);
        assert_eq!(listening_port(), None);
        assert!(stats().is_none() && handle().is_none());
        assert_eq!(
            crate::config::load(&cfg_path).unwrap().relay_server_enabled,
            Some(false)
        );
        let caps_off = crate::encode::caps::detect();
        assert!(
            caps_off
                .rpc
                .iter()
                .any(|c| c == RpcCap::RelayControl.wire())
        );
        assert!(!caps_off.rpc.iter().any(|c| c == RpcCap::RelayServer.wire()));

        // 3. Re-enabling starts cleanly again without restarting the daemon.
        assert!(set_serving_on_port(true, 0).await);
        assert!(listening_port().is_some());
        set_serving(false).await;
        orgrelay::set_runtime_relay_server_enabled(None);
    }

    #[tokio::test]
    async fn readiness_occupied_port_does_not_publish_a_relay() {
        let occupied = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await.unwrap();
        let (tx, rx) = watch::channel(None);
        let result = start_listener(occupied.local_addr().unwrap().port(), tx).await;
        assert!(result.is_err());
        assert_eq!(*rx.borrow(), None);
    }

    #[tokio::test]
    async fn readiness_bound_listener_answers_real_probe_and_clears_on_shutdown() {
        use tunnel_core::overlay::orgrelay::{PROBE_TOKEN_LEN, build_probe};
        let (tx, mut rx) = watch::channel(None);
        let (running, task) = start_listener(0, tx).await.unwrap();
        let port = rx.borrow_and_update().unwrap();
        assert_ne!(port, 0);
        assert_eq!(
            running
                .listening
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .port(),
            port
        );
        let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let probe = build_probe(1, &[7; PROBE_TOKEN_LEN]);
        client.send_to(&probe, ("127.0.0.1", port)).await.unwrap();
        let mut reply = [0u8; 256];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&reply[..n], &probe);
        assert_eq!(from.port(), port);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(1), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*rx.borrow_and_update(), None);
        assert_eq!(*running.readiness.borrow(), None);
        // The real socket was released, not just hidden by a status boolean.
        let rebound = tokio::net::UdpSocket::bind(("0.0.0.0", port))
            .await
            .unwrap();
        assert_eq!(rebound.local_addr().unwrap().port(), port);
    }
    #[tokio::test]
    async fn backbone_native_registry_is_bounded_and_duplicate_generation_does_not_spawn() {
        let cap = meshharbor_remote_control::models::peer_relay_limits::MAX_SESSIONS_PER_RELAY;
        let mut entries = HashMap::new();
        for _ in 0..cap {
            entries.insert(
                ObjectId::new(),
                NativeBridge {
                    generation: 5,
                    source_agent_id: ObjectId::new(),
                    target_agent_id: ObjectId::new(),
                    remote: SocketAddr::from(([203, 0, 113, 1], 3478)),
                    via_fabric: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    task: tokio::spawn(std::future::pending()),
                    #[cfg(target_os = "linux")]
                    sockets: watch::channel(None).1,
                },
            );
        }
        let id = *entries.keys().next().unwrap();
        assert_eq!(
            bridge_slot_decision(&entries, ObjectId::new(), 1),
            BridgeSlotDecision::CapacityFull
        );
        assert_eq!(
            bridge_slot_decision(&entries, id, 5),
            BridgeSlotDecision::AlreadyInstalled
        );
        assert_eq!(bridge_slot_decision(&entries, id, 4), BridgeSlotDecision::Stale);
        assert_eq!(bridge_slot_decision(&entries, id, 6), BridgeSlotDecision::Allow);
        assert!(!bridge_slot_allows(&entries, ObjectId::new(), 1));
        assert!(!bridge_slot_allows(&entries, id, 5));
        assert!(!bridge_slot_allows(&entries, id, 4));
        assert!(bridge_slot_allows(&entries, id, 6));
        assert_eq!(entries.len(), cap);
        entries.clear(); // Drop aborts every pending task.
    }
    // Only the Linux-only backbone tests below observe bridge sockets.
    #[cfg(target_os = "linux")]
    async fn manager_evidence(
        mut rx: watch::Receiver<Option<[std::net::SocketAddr; 2]>>,
        live: bool,
    ) -> Option<[std::net::SocketAddr; 2]> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let current = *rx.borrow_and_update();
                if current.is_some() == live {
                    return current;
                }
                rx.changed()
                    .await
                    .expect("manager evidence channel remains live until observed teardown");
            }
        })
        .await
        .expect("manager must reach requested actual socket state")
    }
    // Only the Linux-only backbone tests below observe bridge sockets.
    #[cfg(target_os = "linux")]
    async fn manager_ports_released(addrs: [std::net::SocketAddr; 2]) {
        for addr in addrs {
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    if let Ok(sock) = tokio::net::UdpSocket::bind(addr).await {
                        assert_eq!(sock.local_addr().unwrap(), addr);
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("manager cancellation must release its actual UDP sockets");
        }
    }
    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn backbone_manager_real_dual_relay_data_revoke_and_listener_withdrawal_cleanup() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use orgrelay::{
            bind::BindSecret,
            build_data, client, parse_data,
            session::{Member, Session},
        };
        use std::{
            net::{IpAddr, SocketAddr},
            time::{Duration, Instant},
        };
        let overlay: ipnet::IpNet = "100.64.0.0/10".parse().unwrap();
        let (interface, host) = if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .map(|i| {
                let ip = i.ip();
                (i.name, ip)
            })
            .find(|(name,ip)| {
                let IpAddr::V4(_)=ip else{return false};
                // Some hosts put non-127 addresses on `lo`; address-only
                // filtering is not a valid underlay NIC check. Reuse the
                // EXACT production interface + unicast + overlay refusal.
                backbone::LocalBackbonePolicy {
                    enabled:true,interface:name.clone(),
                    allowed_cidrs:vec![format!("{ip}/32").parse().unwrap()],
                    overlay_cidrs:vec![overlay],
                }.permits(SocketAddr::new(*ip,1))
            })
            .expect(
                "local manager integration fixture requires a production-permitted underlay IPv4 NIC",
            );
        let (one, mut one_ready) = watch::channel(None);
        let (source, source_task) = start_listener(0, one).await.unwrap();
        let source_port = one_ready.borrow_and_update().unwrap();
        let (two, _two_ready) = watch::channel(None);
        let (target, target_task) = start_listener(0, two).await.unwrap();
        let target_port = target.readiness.borrow().unwrap();
        let source_addr = SocketAddr::from(([127, 0, 0, 1], source_port));
        let target_addr = SocketAddr::from(([127, 0, 0, 1], target_port));
        let target_underlay = SocketAddr::new(host, target_port);
        let policy = || backbone::LocalBackbonePolicy {
            enabled: true,
            interface: interface.clone(),
            allowed_cidrs: vec![format!("{host}/32").parse().unwrap()],
            overlay_cidrs: vec![overlay],
        };
        assert!(policy().permits(target_underlay));
        for (running, vni, secrets) in [
            (&source, 41, [[11; 32], [12; 32]]),
            (&target, 83, [[21; 32], [22; 32]]),
        ] {
            let now = Instant::now();
            assert!(running.handle.install(Session {
                vni,
                generation: 1,
                members: [
                    Member {
                        wg_public: [1; 32],
                        secret: BindSecret::from_bytes(secrets[0])
                    },
                    Member {
                        wg_public: [2; 32],
                        secret: BindSecret::from_bytes(secrets[1])
                    }
                ],
                bound: [None, None],
                max_lifetime: now + Duration::from_secs(30),
                idle_deadline: now + Duration::from_secs(30),
                bind_deadline: now + Duration::from_secs(10)
            }));
        }
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client::bind(
            &a,
            source_addr,
            41,
            1,
            &BindSecret::from_bytes([11; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        client::bind(
            &b,
            target_addr,
            83,
            1,
            &BindSecret::from_bytes([22; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let id = ObjectId::new();
        let source_id = ObjectId::new();
        let target_id = ObjectId::new();
        let grant = |generation| meshharbor_remote_control::signaling::RelayBridgeWire {
            trial_id: id,
            generation,
            source_agent_id: source_id,
            target_agent_id: target_id,
            local_vni: 41,
            local_generation: 1,
            local_bind_secret: BASE64.encode([12; 32]),
            remote_endpoint: target_underlay.to_string(),
            remote_vni: 83,
            remote_generation: 1,
            remote_bind_secret: BASE64.encode([21; 32]),
            max_lifetime_secs: 30,
        };
        install_bridge_for(&source, grant(7), policy());
        let evidence = source
            .bridges
            .lock()
            .unwrap()
            .get(&id)
            .unwrap()
            .sockets
            .clone();
        let sockets = manager_evidence(evidence.clone(), true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while source.stats.snapshot().bound < 2 || target.stats.snapshot().bound < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // Duplicate/older grants must not replace active production tasks AND
        // must NOT emit any failure outcome (`P2-6`).
        let (outcome_tx, mut outcome_rx) = tokio::sync::mpsc::channel(16);
        let _sink_guard = attach_ws_sink(Some(ObjectId::new()), outcome_tx);
        while outcome_rx.try_recv().is_ok() {}
        install_bridge_for(&source, grant(7), policy());
        install_bridge_for(&source, grant(6), policy());
        assert!(
            outcome_rx.try_recv().is_err(),
            "idempotent/stale bridge redelivery must NOT emit any failure outcome (P2-6)"
        );
        assert_eq!(source.bridges.lock().unwrap().len(), 1);
        assert_eq!(
            *source
                .bridges
                .lock()
                .unwrap()
                .get(&id)
                .unwrap()
                .sockets
                .borrow(),
            Some(sockets)
        );
        let payload = vec![0xa7; 1312];
        let mut buffer = [0u8; 2048];
        for (send, recv, relay, vni, expected) in
            [(&a, &b, source_addr, 41, 83), (&b, &a, target_addr, 83, 41)]
        {
            send.send_to(&build_data(vni, &payload), relay)
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), recv.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            let (received, bytes) = parse_data(&buffer[..n]).unwrap();
            assert_eq!(received, expected);
            assert_eq!(bytes, payload);
        }
        revoke_bridge_for(&source, id, 6);
        assert_eq!(
            source.bridges.lock().unwrap().len(),
            1,
            "stale revoke cannot close current bridge"
        );
        revoke_bridge_for(&source, id, 7);
        assert!(source.bridges.lock().unwrap().is_empty());
        manager_evidence(evidence, false).await;
        manager_ports_released(sockets).await;
        // Reinstall through the same manager, then REAL listener task teardown
        // must clear its native task table and release both bridge sockets.
        install_bridge_for(&source, grant(8), policy());
        let evidence = source
            .bridges
            .lock()
            .unwrap()
            .get(&id)
            .unwrap()
            .sockets
            .clone();
        let sockets = manager_evidence(evidence.clone(), true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while source.stats.snapshot().bound < 3 || target.stats.snapshot().bound < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        for (send, recv, relay, vni, expected) in
            [(&a, &b, source_addr, 41, 83), (&b, &a, target_addr, 83, 41)]
        {
            send.send_to(&build_data(vni, &payload), relay)
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), recv.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            let (received, bytes) = parse_data(&buffer[..n]).unwrap();
            assert_eq!(received, expected);
            assert_eq!(bytes, payload);
        }
        source_task.abort();
        assert!(source_task.await.unwrap_err().is_cancelled());
        assert_eq!(*source.readiness.borrow(), None);
        assert!(source.bridges.lock().unwrap().is_empty());
        manager_evidence(evidence, false).await;
        manager_ports_released(sockets).await;
        let source_rebound = tokio::net::UdpSocket::bind(("0.0.0.0", source_port))
            .await
            .unwrap();
        assert_eq!(source_rebound.local_addr().unwrap().port(), source_port);
        install_bridge_for(&source, grant(9), policy());
        assert!(
            source.bridges.lock().unwrap().is_empty(),
            "withdrawn listener cannot accept another bridge"
        );
        // The other relay is unrelated to source lifecycle and stays healthy.
        let probe = orgrelay::build_probe(1, &[5; orgrelay::PROBE_TOKEN_LEN]);
        b.send_to(&probe, target_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), b.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], &probe);
        target_task.abort();
        let _ = target_task.await;
    }

    #[tokio::test]
    async fn apply_server_policy_ignores_out_of_order_stale_revision() {
        let _guard = global_state_test_lock().lock().await;
        set_serving(false).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut init_cfg = crate::config::test_fixture();
        init_cfg.relay_server_port = Some(0);
        crate::config::save(&cfg_path, &init_cfg).unwrap();
        let remote_cfg = crate::remote_config::RemoteConfigServices::new(
            cfg_path.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            false,
            true,
        );

        // Reset process-level revision state for deterministic test isolation.
        *last_applied_revision().lock().await = None;
        *runtime_serve_slot().write().unwrap() = None;
        server_backbone_endpoints_slot().write().unwrap().clear();

        // Live admin PUT (false, rev=2) arrives first.
        assert!(apply_server_policy(false, Some(2), &[], &remote_cfg).await);
        assert!(!orgrelay::relay_server_enabled());
        assert_eq!(
            crate::config::load(&cfg_path).unwrap().relay_server_enabled,
            Some(false)
        );
        assert!(listening_port().is_none());

        // Stale connect snapshot (true, rev=1) arrives out-of-order AFTER rev=2 -> ignored!
        assert!(!apply_server_policy(true, Some(1), &[], &remote_cfg).await);
        assert!(!orgrelay::relay_server_enabled());
        assert_eq!(
            crate::config::load(&cfg_path).unwrap().relay_server_enabled,
            Some(false)
        );
        assert!(listening_port().is_none());

        // Unversioned directive after versioned state is also ignored.
        assert!(!apply_server_policy(true, None, &[], &remote_cfg).await);
        assert!(!orgrelay::relay_server_enabled());

        // Same revision (reconnect with unchanged policy) and strictly higher revision apply.
        assert!(apply_server_policy(false, Some(2), &[], &remote_cfg).await);
        let mut next = None;
        assert!(accept_policy_revision(&mut next, Some(2)));
        assert!(!accept_policy_revision(&mut next, Some(1)));
        assert!(accept_policy_revision(&mut next, Some(3)));
        assert_eq!(next, Some(3));

        *last_applied_revision().lock().await = None;
        *runtime_serve_slot().write().unwrap() = None;
        server_backbone_endpoints_slot().write().unwrap().clear();
        orgrelay::set_runtime_relay_server_enabled(None);
    }

    #[tokio::test]
    async fn apply_server_policy_protects_backbone_endpoints_against_stale_and_duplicate_equal_revisions()
     {
        let _guard = global_state_test_lock().lock().await;
        set_serving(false).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut init_cfg = crate::config::test_fixture();
        init_cfg.relay_server_port = Some(0);
        crate::config::save(&cfg_path, &init_cfg).unwrap();
        let remote_cfg = crate::remote_config::RemoteConfigServices::new(
            cfg_path.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            false,
            true,
        );

        *last_applied_revision().lock().await = None;
        *runtime_serve_slot().write().unwrap() = None;
        server_backbone_endpoints_slot().write().unwrap().clear();

        let rev_v1 = (2_u64 << 24) | 1;
        let rev_stale = (1_u64 << 24) | 99;
        let rev_v2 = (3_u64 << 24) | 1;
        let ep_initial = vec!["202.181.7.6:3478".to_string()];
        let ep_obsolete = vec!["198.51.100.99:3478".to_string()];
        let ep_updated = vec!["202.181.7.6:3478".to_string(), "8.8.4.4:3478".to_string()];

        // 1. Initial composite revision applies `serve = true` and `ep_initial`.
        assert_eq!(
            apply_server_policy_on_port(true, Some(rev_v1), &ep_initial, &remote_cfg, 0).await,
            PolicyApplyOutcome::AppliedChanged
        );
        let bound_port = listening_port().expect("ephemeral relay listener bound");
        assert!(orgrelay::relay_server_enabled());
        assert_eq!(*runtime_serve_slot().read().unwrap(), Some(true));
        assert_eq!(runtime_server_backbone_endpoints(), ep_initial);

        // 2. Stale composite revision (`rev_stale < rev_v1`) is rejected and preserves endpoints.
        assert_eq!(
            apply_server_policy_on_port(true, Some(rev_stale), &ep_obsolete, &remote_cfg, 0).await,
            PolicyApplyOutcome::RejectedStale
        );
        assert!(orgrelay::relay_server_enabled());
        assert_eq!(runtime_server_backbone_endpoints(), ep_initial);

        // 3. Duplicate-equal revision (`rev_v1 == last_applied`) on an already-bound listener
        //    is an idempotent reconnect: preserves `RUNTIME_SERVE` and `SERVER_BACKBONE_ENDPOINTS`
        //    without triggering a spurious full-OverlayJoin readiness watch notification.
        let mut readiness_rx = readiness();
        let _ = readiness_rx.borrow_and_update();
        assert_eq!(
            apply_server_policy_on_port(false, Some(rev_v1), &ep_obsolete, &remote_cfg, 0).await,
            PolicyApplyOutcome::IdempotentReconnect { recovered: false }
        );
        assert!(
            !readiness_rx.has_changed().unwrap(),
            "already-bound idempotent reconnect must not re-fire OverlayJoin readiness watch"
        );
        assert_eq!(listening_port(), Some(bound_port));
        assert!(orgrelay::relay_server_enabled());
        assert_eq!(*runtime_serve_slot().read().unwrap(), Some(true));
        assert_eq!(runtime_server_backbone_endpoints(), ep_initial);
        assert_eq!(
            crate::config::load(&cfg_path).unwrap().relay_server_enabled,
            Some(true)
        );

        // 4. Strictly newer composite revision (`rev_v2 > rev_v1`) refreshing ONLY
        //    `backbone_endpoints` while `serve`, bound port, and readiness stay unchanged
        //    updates endpoints WITHOUT re-firing the listener readiness watch.
        let _ = readiness_rx.borrow_and_update();
        assert_eq!(
            apply_server_policy_on_port(true, Some(rev_v2), &ep_updated, &remote_cfg, 0).await,
            PolicyApplyOutcome::AppliedChanged
        );
        assert!(
            !readiness_rx.has_changed().unwrap(),
            "backbone-endpoint-only refresh must not re-trigger OverlayJoin readiness watch"
        );
        assert_eq!(runtime_server_backbone_endpoints(), ep_updated);

        // 5. Failed initial bind followed by unchanged-revision reconnect recovers the listener
        //    once the port frees, while preserving the accepted policy & endpoints.
        set_serving(false).await;
        let occupied = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await.unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let rev_v3 = (4_u64 << 24) | 1;
        let ep_v3 = vec!["10.42.2.114:3478".to_string()];
        assert_eq!(
            apply_server_policy_on_port(true, Some(rev_v3), &ep_v3, &remote_cfg, occupied_port)
                .await,
            PolicyApplyOutcome::AppliedChanged
        );
        assert_eq!(
            listening_port(),
            None,
            "port conflict prevented initial bind"
        );
        assert_eq!(runtime_server_backbone_endpoints(), ep_v3);

        drop(occupied);
        let _ = readiness_rx.borrow_and_update();
        assert_eq!(
            apply_server_policy_on_port(
                false,
                Some(rev_v3),
                &ep_obsolete,
                &remote_cfg,
                occupied_port
            )
            .await,
            PolicyApplyOutcome::IdempotentReconnect { recovered: true }
        );
        assert_eq!(
            listening_port(),
            Some(occupied_port),
            "unchanged-revision reconnect must retry and recover the failed listener bind"
        );
        assert!(readiness_rx.has_changed().unwrap());
        assert_eq!(*readiness_rx.borrow_and_update(), Some(occupied_port));
        assert_eq!(*runtime_serve_slot().read().unwrap(), Some(true));
        assert_eq!(runtime_server_backbone_endpoints(), ep_v3);

        // Cleanup globals.
        set_serving(false).await;
        *last_applied_revision().lock().await = None;
        *runtime_serve_slot().write().unwrap() = None;
        server_backbone_endpoints_slot().write().unwrap().clear();
        backbone::set_runtime_server_backbone_endpoints(false, &[]);
        orgrelay::set_runtime_relay_server_enabled(None);
    }

    #[tokio::test]
    async fn backbone_endpoint_only_refresh_does_not_retrigger_readiness_watch() {
        let _guard = global_state_test_lock().lock().await;
        set_serving(false).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut init_cfg = crate::config::test_fixture();
        init_cfg.relay_server_port = Some(0);
        crate::config::save(&cfg_path, &init_cfg).unwrap();
        let remote_cfg = crate::remote_config::RemoteConfigServices::new(
            cfg_path.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            false,
            true,
        );
        *last_applied_revision().lock().await = None;
        *runtime_serve_slot().write().unwrap() = None;
        server_backbone_endpoints_slot().write().unwrap().clear();
        backbone::set_runtime_server_backbone_endpoints(false, &[]);
        tunnel_core::overlay::runtime::set_runtime_backbone_probe_endpoints(false, &[]);

        let mut readiness_rx = readiness();
        let _ = readiness_rx.borrow_and_update();

        // 1. First serve=true with ep1 binds listener and fires readiness once.
        let ep1 = vec!["202.181.7.6:3478".to_string()];
        assert_eq!(
            apply_server_policy_on_port(true, Some((1 << 24) | 1), &ep1, &remote_cfg, 0).await,
            PolicyApplyOutcome::AppliedChanged
        );
        assert!(readiness_rx.has_changed().unwrap());
        let bound_port = (*readiness_rx.borrow_and_update()).expect("listener bound");

        // 2. Refreshing ONLY backbone_endpoints (`ep1 -> ep2`) while serve=true,
        //    bound port, and readiness stay unchanged MUST NOT re-fire readiness watch.
        let ep2 = vec!["202.181.7.6:3478".to_string(), "8.8.8.8:3478".to_string()];
        assert_eq!(
            apply_server_policy_on_port(true, Some((2 << 24) | 1), &ep2, &remote_cfg, 0).await,
            PolicyApplyOutcome::AppliedChanged
        );
        assert_eq!(runtime_server_backbone_endpoints(), ep2);
        assert_eq!(
            tunnel_core::overlay::runtime::runtime_backbone_probe_endpoints(),
            ep2,
            "endpoint-only refresh must publish replacement endpoints to overlay runtime prober"
        );
        assert_eq!(listening_port(), Some(bound_port));
        assert!(
            !readiness_rx.has_changed().unwrap(),
            "backbone-endpoint-only refresh must not trigger OverlayJoin readiness watch"
        );

        // 3. Strictly newer revision carrying identical endpoints is AppliedUnchanged + silent.
        assert_eq!(
            apply_server_policy_on_port(true, Some((3 << 24) | 1), &ep2, &remote_cfg, 0).await,
            PolicyApplyOutcome::AppliedUnchanged
        );
        assert!(!readiness_rx.has_changed().unwrap());

        // 4. Stopping serve=false DOES fire readiness watch (`None`).
        assert_eq!(
            apply_server_policy_on_port(false, Some((4 << 24) | 1), &[], &remote_cfg, 0).await,
            PolicyApplyOutcome::AppliedChanged
        );
        assert!(readiness_rx.has_changed().unwrap());
        assert_eq!(*readiness_rx.borrow_and_update(), None);

        // Cleanup globals.
        set_serving(false).await;
        *last_applied_revision().lock().await = None;
        *runtime_serve_slot().write().unwrap() = None;
        server_backbone_endpoints_slot().write().unwrap().clear();
        backbone::set_runtime_server_backbone_endpoints(false, &[]);
        tunnel_core::overlay::runtime::set_runtime_backbone_probe_endpoints(false, &[]);
        orgrelay::set_runtime_relay_server_enabled(None);
    }

    #[test]
    fn report_counters_changed_detects_udp_only_deltas_including_errors() {
        let base_relay = RelayCounts::default();
        let base_udp = UdpSocketTelemetrySnapshot::default();
        assert!(!report_counters_changed(
            &base_relay,
            &base_relay,
            &base_udp,
            &base_udp
        ));

        let mut udp_err = base_udp;
        udp_err.errors = 1;
        assert!(
            report_counters_changed(&base_relay, &base_relay, &base_udp, &udp_err),
            "UDP-only error increments must trigger periodic report_loop logging"
        );

        let mut udp_ovfl = base_udp;
        udp_ovfl.rxq_overflows = 3;
        assert!(
            report_counters_changed(&base_relay, &base_relay, &base_udp, &udp_ovfl),
            "UDP-only RXQ overflow increments must trigger periodic report_loop logging"
        );
    }

    /// End-to-end Grand Unification test on Linux:
    /// - Spins up a mock `fabricd` Unix Domain Socket server with a real local UDP
    ///   proxy for `mh-bb-<hash12>` routes and a real local TCP proxy for
    ///   `mh-derp-<hash12>` routes.
    /// - Verifies the background supervisor attaches under `business_id = "meshharbor-relay"`,
    ///   reconciles UDP backbone routes (`egress_if`, `UdpBatch`, `127.0.0.1/32`) and
    ///   single-IP `/derp` TCP `Splice` routes (skipping multi-IP DERP hosts),
    ///   routes an authorized backbone bridge THROUGH the local `fabricd` UDP proxy,
    ///   and definitively unregisters all routes on stop.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn relay_fabric_supervisor_reconciles_udp_backbone_and_tcp_derp_and_bridges_via_fabric() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use orgrelay::{
            bind::BindSecret,
            build_data, client, parse_data,
            session::{Member, Session},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream, UnixListener};

        let overlay: ipnet::IpNet = "100.64.0.0/10".parse().unwrap();
        let (interface, host) = if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .map(|i| {
                let ip = i.ip();
                (i.name, ip)
            })
            .find(|(name, ip)| {
                let IpAddr::V4(_) = ip else { return false };
                backbone::LocalBackbonePolicy {
                    enabled: true,
                    interface: name.clone(),
                    allowed_cidrs: vec![format!("{ip}/32").parse().unwrap()],
                    overlay_cidrs: vec![overlay],
                }
                .permits(SocketAddr::new(*ip, 1))
            })
            .expect("requires a production-permitted underlay IPv4 NIC");

        // Start real target relay and register single-IP & multi-IP DERP entries in ctl_dns.
        let (two, _two_ready) = watch::channel(None);
        let (target, target_task) = start_listener(0, two).await.unwrap();
        let target_port = target.readiness.borrow().unwrap();
        let target_addr = SocketAddr::from(([127, 0, 0, 1], target_port));
        let target_underlay = SocketAddr::new(host, target_port);

        let derp_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let derp_backend_addr = derp_backend.local_addr().unwrap();
        let single_derp_host = format!("single-derp-fabric.invalid:{}", derp_backend_addr.port());
        let multi_derp_host = "multi-derp-fabric.invalid:443".to_string();
        tunnel_core::ctl_dns::remember(&single_derp_host, &[derp_backend_addr]);
        tunnel_core::ctl_dns::remember(
            &multi_derp_host,
            &[
                "198.51.100.11:443".parse().unwrap(),
                "198.51.100.12:443".parse().unwrap(),
            ],
        );

        // Spin up isolated mock `fabricd` UDS server.
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd.sock");
        let uds = UnixListener::bind(&sock_path).unwrap();
        let (uds_stop_tx, mut uds_stop_rx) = watch::channel(false);

        let registered_reqs: Arc<tokio::sync::Mutex<HashMap<String, RegisterRouteRequest>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let route_stops: Arc<tokio::sync::Mutex<HashMap<String, watch::Sender<bool>>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let deleted_ids: Arc<tokio::sync::Mutex<Vec<String>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let udp_proxied_packets = Arc::new(AtomicUsize::new(0));

        let srv_reqs = Arc::clone(&registered_reqs);
        let srv_stops = Arc::clone(&route_stops);
        let srv_deleted = Arc::clone(&deleted_ids);
        let srv_udp_cnt = Arc::clone(&udp_proxied_packets);
        let expected_iface = interface.clone();
        let uds_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = uds_stop_rx.changed() => {
                        if *uds_stop_rx.borrow() {
                            break;
                        }
                    }
                    acc = uds.accept() => {
                        let Ok((mut stream, _)) = acc else { break; };
                        let srv_reqs = Arc::clone(&srv_reqs);
                        let srv_stops = Arc::clone(&srv_stops);
                        let srv_deleted = Arc::clone(&srv_deleted);
                        let srv_udp_cnt = Arc::clone(&srv_udp_cnt);
                        let expected_iface = expected_iface.clone();
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut chunk = [0u8; 2048];
                            let end = loop {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p;
                                }
                                let Ok(n) = stream.read(&mut chunk).await else { return; };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                            };
                            let head = std::str::from_utf8(&buf[..end]).unwrap();
                            let mut lines = head.split("\r\n");
                            let mut parts = lines.next().unwrap().split_whitespace();
                            let method = parts.next().unwrap().to_owned();
                            let path = parts.next().unwrap().to_owned();
                            let content_len: usize = lines
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse().ok())
                                .unwrap_or(0);
                            let mut body = buf[end + 4..].to_vec();
                            if body.len() < content_len {
                                let start = body.len();
                                body.resize(content_len, 0);
                                if stream.read_exact(&mut body[start..]).await.is_err() {
                                    return;
                                }
                            } else {
                                body.truncate(content_len);
                            }

                            let (status, resp_bytes) = match (method.as_str(), path.as_str()) {
                                ("GET", "/v1/health") => (
                                    200u16,
                                    serde_json::to_vec(&fabric_client::HealthResponse {
                                        status: "ok".into(),
                                        node_id: "relay-hk-1".into(),
                                        version: "0.3.0-test".into(),
                                        protocol: fabric_client::PROTOCOL_VERSION.into(),
                                        kernel_fastpath: true,
                                        dataplane_name: "linux-udp-batch".into(),
                                        capabilities: Default::default(),
                                        active_businesses: 1,
                                        active_routes: srv_stops.lock().await.len(),
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/businesses/register") => {
                                    let req: fabric_client::RegisterBusinessRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    assert_eq!(req.business_id, RELAY_FABRIC_BUSINESS_ID);
                                    assert_eq!(req.display_name, RELAY_FABRIC_DISPLAY_NAME);
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                            lease_id: "lease-relay-1".into(),
                                            ttl_secs: 60,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("POST", "/v1/businesses/heartbeat") => {
                                    let req: fabric_client::HeartbeatRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::HeartbeatResponse {
                                            lease_id: req.lease_id,
                                            ttl_secs: 60,
                                            active_routes: srv_stops.lock().await.len(),
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("POST", "/v1/routes/register") => {
                                    let req: RegisterRouteRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    let (r_tx, mut r_rx) = watch::channel(false);
                                    let local_listen = match req.protocol {
                                        fabric_client::L4Protocol::Udp => {
                                            assert!(req.route_id.starts_with(RELAY_FABRIC_BACKBONE_PREFIX));
                                            assert_eq!(req.dataplane_mode, RouteDataplaneMode::UdpBatch);
                                            assert_eq!(req.bind_local, None);
                                            assert_eq!(req.source_allowlist, vec!["127.0.0.1/32"]);
                                            assert_eq!(req.egress_if.as_deref(), Some(expected_iface.as_str()));
                                            let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                            let front_addr = front.local_addr().unwrap();
                                            let back = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
                                            let tgt: SocketAddr = req.target_addr.parse().unwrap();
                                            let cnt = Arc::clone(&srv_udp_cnt);
                                            tokio::spawn(async move {
                                                let mut peer: Option<SocketAddr> = None;
                                                let mut b1 = [0u8; 2048];
                                                let mut b2 = [0u8; 2048];
                                                loop {
                                                    tokio::select! {
                                                        biased;
                                                        _ = r_rx.changed() => {
                                                            if *r_rx.borrow() { break; }
                                                        }
                                                        r = front.recv_from(&mut b1) => {
                                                            let Ok((n, from)) = r else { break; };
                                                            peer = Some(from);
                                                            cnt.fetch_add(1, Ordering::SeqCst);
                                                            let _ = back.send_to(&b1[..n], tgt).await;
                                                        }
                                                        r = back.recv_from(&mut b2) => {
                                                            let Ok((n, _)) = r else { break; };
                                                            if let Some(p) = peer {
                                                                cnt.fetch_add(1, Ordering::SeqCst);
                                                                let _ = front.send_to(&b2[..n], p).await;
                                                            }
                                                        }
                                                    }
                                                }
                                            });
                                            front_addr
                                        }
                                        fabric_client::L4Protocol::Tcp => {
                                            assert!(req.route_id.starts_with(RELAY_FABRIC_DERP_PREFIX));
                                            assert_eq!(req.dataplane_mode, RouteDataplaneMode::Splice);
                                            assert_eq!(req.source_allowlist, vec!["127.0.0.1/32"]);
                                            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                                            let l_addr = l.local_addr().unwrap();
                                            let tgt = req.target_addr.clone();
                                            tokio::spawn(async move {
                                                loop {
                                                    tokio::select! {
                                                        biased;
                                                        _ = r_rx.changed() => {
                                                            if *r_rx.borrow() { break; }
                                                        }
                                                        acc = l.accept() => {
                                                            let Ok((mut inbound, _)) = acc else { break; };
                                                            let tgt = tgt.clone();
                                                            tokio::spawn(async move {
                                                                if let Ok(mut out) = TcpStream::connect(&tgt).await {
                                                                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                                                                }
                                                            });
                                                        }
                                                    }
                                                }
                                            });
                                            l_addr
                                        }
                                    };
                                    srv_reqs.lock().await.insert(req.route_id.clone(), req.clone());
                                    srv_stops.lock().await.insert(req.route_id.clone(), r_tx);
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                            route_id: req.route_id,
                                            local_listen_addr: local_listen,
                                            next_hop_addr: req.target_addr,
                                            effective_chain: vec!["relay-hk-1".into(), req.target_node_id],
                                            kernel_fastpath: true,
                                            direction: req.link_direction,
                                            scope: req.network_scope,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                    let id = &p["/v1/routes/".len()..];
                                    if let Some(tx) = srv_stops.lock().await.remove(id) {
                                        tx.send_replace(true);
                                    }
                                    srv_deleted.lock().await.push(id.to_owned());
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::UnregisterRouteResponse {
                                            route_id: id.to_owned(),
                                            removed: true,
                                        })
                                        .unwrap(),
                                    )
                                }
                                _ => (404, b"{}".to_vec()),
                            };
                            let header = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_bytes.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(&resp_bytes).await;
                        });
                    }
                }
            }
        });

        let policy = backbone::LocalBackbonePolicy {
            enabled: true,
            interface: interface.clone(),
            allowed_cidrs: vec![format!("{host}/32").parse().unwrap()],
            overlay_cidrs: vec![overlay],
        };
        let policy_for_provider = policy.clone();
        let target_ep_str = target_underlay.to_string();
        let single_derp_for_provider = single_derp_host.clone();
        let multi_derp_for_provider = multi_derp_host.clone();
        let desired_provider: RelayDesiredSnapshotFn = Arc::new(move || {
            (
                Some(policy_for_provider.clone()),
                vec![target_ep_str.clone()],
                vec![
                    single_derp_for_provider.clone(),
                    multi_derp_for_provider.clone(),
                ],
            )
        });

        let mut fcfg = FabricClientConfig::for_socket(&sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();

        let (one, mut one_ready) = watch::channel(None);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let (source, ctrl) = start_listener_with_fabric(
            0,
            one,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();
        let source_port = one_ready.borrow_and_update().unwrap();
        let source_addr = SocketAddr::from(([127, 0, 0, 1], source_port));

        // Wait for the background supervisor to reconcile BOTH `mh-bb-*` and `mh-derp-*`.
        let expected_bb_id = relay_backbone_route_id(&target_underlay.to_string());
        let expected_derp_id = relay_derp_route_id(&single_derp_host);
        let multi_derp_id = relay_derp_route_id(&multi_derp_host);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ready = {
                    let guard = source.fabric.read().unwrap();
                    guard.as_ref().is_some_and(|c| {
                        c.lookup_managed_udp_route_by_target(
                            &[RELAY_FABRIC_BACKBONE_PREFIX],
                            &target_underlay.to_string(),
                        )
                        .is_some()
                            && c.lookup_managed_tcp_route_by_target(
                                &[RELAY_FABRIC_DERP_PREFIX],
                                derp_backend_addr,
                            )
                            .is_some()
                    })
                };
                if ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("supervisor must register mh-bb-* UDP and single-IP mh-derp-* TCP routes");

        {
            let reqs = registered_reqs.lock().await;
            assert!(reqs.contains_key(&expected_bb_id));
            assert!(reqs.contains_key(&expected_derp_id));
            assert!(
                !reqs.contains_key(&multi_derp_id),
                "multi-IP DERP host must be skipped to preserve direct failover"
            );
        }

        // Install sessions on both relays and start a bridge on `source`: must flow via `fabricd`!
        for (running, vni, secrets) in [
            (&source, 41, [[11; 32], [12; 32]]),
            (&target, 83, [[21; 32], [22; 32]]),
        ] {
            let now = Instant::now();
            assert!(running.handle.install(Session {
                vni,
                generation: 1,
                members: [
                    Member {
                        wg_public: [1; 32],
                        secret: BindSecret::from_bytes(secrets[0]),
                    },
                    Member {
                        wg_public: [2; 32],
                        secret: BindSecret::from_bytes(secrets[1]),
                    },
                ],
                bound: [None, None],
                max_lifetime: now + Duration::from_secs(30),
                idle_deadline: now + Duration::from_secs(30),
                bind_deadline: now + Duration::from_secs(10),
            }));
        }

        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client::bind(
            &a,
            source_addr,
            41,
            1,
            &BindSecret::from_bytes([11; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        client::bind(
            &b,
            target_addr,
            83,
            1,
            &BindSecret::from_bytes([22; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let trial_id = ObjectId::new();
        install_bridge_for(
            &source,
            meshharbor_remote_control::signaling::RelayBridgeWire {
                trial_id,
                generation: 1,
                source_agent_id: ObjectId::new(),
                target_agent_id: ObjectId::new(),
                local_vni: 41,
                local_generation: 1,
                local_bind_secret: BASE64.encode([12; 32]),
                remote_endpoint: target_underlay.to_string(),
                remote_vni: 83,
                remote_generation: 1,
                remote_bind_secret: BASE64.encode([21; 32]),
                max_lifetime_secs: 30,
            },
            policy,
        );

        tokio::time::timeout(Duration::from_secs(3), async {
            while source.stats.snapshot().bound < 2 || target.stats.snapshot().bound < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let payload = vec![0x5Du8; 512];
        let mut recv_buf = [0u8; 2048];
        a.send_to(&build_data(41, &payload), source_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), b.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_data(&recv_buf[..n]), Some((83, payload.as_slice())));

        b.send_to(&build_data(83, &payload), target_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), a.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_data(&recv_buf[..n]), Some((41, payload.as_slice())));
        assert!(
            udp_proxied_packets.load(Ordering::SeqCst) >= 4,
            "backbone bridge traffic must have traversed the local fabricd UDP proxy"
        );

        // Definitive teardown: stop supervisor and verify both managed routes were deleted.
        ctrl.fabric_stop.send_replace(true);
        ctrl.server_task.abort();
        let _ = ctrl.server_task.await;
        if let Some(sup) = ctrl.fabric_supervisor {
            tokio::time::timeout(Duration::from_secs(5), sup)
                .await
                .expect("fabric supervisor exits cleanly")
                .unwrap();
        }
        assert!(source.fabric.read().unwrap().is_none());
        let deleted = deleted_ids.lock().await;
        assert!(deleted.contains(&expected_bb_id));
        assert!(deleted.contains(&expected_derp_id));

        uds_stop_tx.send_replace(true);
        let _ = uds_task.await;
        target_task.abort();
        let _ = target_task.await;
    }

    /// Stopping the relay fabric supervisor while `POST /v1/routes/register` is
    /// in flight must NOT cancel reconciliation mid-way; it must finish tracking
    /// the newly registered route and deterministically delete it on shutdown.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn relay_fabric_supervisor_stop_during_inflight_reconcile_cleans_up_registered_routes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd.sock");
        let uds = UnixListener::bind(&sock_path).unwrap();
        let (uds_stop_tx, mut uds_stop_rx) = watch::channel(false);

        let (in_register_tx, in_register_rx) = tokio::sync::oneshot::channel::<String>();
        let (release_register_tx, release_register_rx) = tokio::sync::oneshot::channel::<()>();
        let in_register_tx = Arc::new(tokio::sync::Mutex::new(Some(in_register_tx)));
        let release_register_rx = Arc::new(tokio::sync::Mutex::new(Some(release_register_rx)));
        let deleted_ids: Arc<tokio::sync::Mutex<Vec<String>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let srv_in_reg = Arc::clone(&in_register_tx);
        let srv_rel_reg = Arc::clone(&release_register_rx);
        let srv_deleted = Arc::clone(&deleted_ids);
        let uds_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = uds_stop_rx.changed() => {
                        if *uds_stop_rx.borrow() {
                            break;
                        }
                    }
                    acc = uds.accept() => {
                        let Ok((mut stream, _)) = acc else { break; };
                        let srv_in_reg = Arc::clone(&srv_in_reg);
                        let srv_rel_reg = Arc::clone(&srv_rel_reg);
                        let srv_deleted = Arc::clone(&srv_deleted);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut chunk = [0u8; 2048];
                            let end = loop {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p;
                                }
                                let Ok(n) = stream.read(&mut chunk).await else { return; };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                            };
                            let head = std::str::from_utf8(&buf[..end]).unwrap();
                            let mut lines = head.split("\r\n");
                            let mut parts = lines.next().unwrap().split_whitespace();
                            let method = parts.next().unwrap().to_owned();
                            let path = parts.next().unwrap().to_owned();
                            let content_len: usize = lines
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse().ok())
                                .unwrap_or(0);
                            let mut body = buf[end + 4..].to_vec();
                            if body.len() < content_len {
                                let start = body.len();
                                body.resize(content_len, 0);
                                if stream.read_exact(&mut body[start..]).await.is_err() {
                                    return;
                                }
                            } else {
                                body.truncate(content_len);
                            }

                            let (status, resp_bytes) = match (method.as_str(), path.as_str()) {
                                ("GET", "/v1/health") => (
                                    200u16,
                                    serde_json::to_vec(&fabric_client::HealthResponse {
                                        status: "ok".into(),
                                        node_id: "relay-hk-1".into(),
                                        version: "0.3.0-test".into(),
                                        protocol: fabric_client::PROTOCOL_VERSION.into(),
                                        kernel_fastpath: true,
                                        dataplane_name: "linux-udp-batch".into(),
                                        capabilities: Default::default(),
                                        active_businesses: 1,
                                        active_routes: 0,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/businesses/register") => (
                                    200,
                                    serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                        lease_id: "lease-inflight-1".into(),
                                        ttl_secs: 60,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/businesses/heartbeat") => {
                                    let req: fabric_client::HeartbeatRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::HeartbeatResponse {
                                            lease_id: req.lease_id,
                                            ttl_secs: 60,
                                            active_routes: 1,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("POST", "/v1/routes/register") => {
                                    let req: RegisterRouteRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    if let Some(tx) = srv_in_reg.lock().await.take() {
                                        let _ = tx.send(req.route_id.clone());
                                    }
                                    if let Some(rx) = srv_rel_reg.lock().await.take() {
                                        let _ = rx.await;
                                    }
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                            route_id: req.route_id,
                                            local_listen_addr: "127.0.0.1:45555".parse().unwrap(),
                                            next_hop_addr: req.target_addr,
                                            effective_chain: vec![
                                                "relay-hk-1".into(),
                                                req.target_node_id,
                                            ],
                                            kernel_fastpath: true,
                                            direction: req.link_direction,
                                            scope: req.network_scope,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                    let id = &p["/v1/routes/".len()..];
                                    srv_deleted.lock().await.push(id.to_owned());
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::UnregisterRouteResponse {
                                            route_id: id.to_owned(),
                                            removed: true,
                                        })
                                        .unwrap(),
                                    )
                                }
                                _ => (404, b"{}".to_vec()),
                            };
                            let header = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_bytes.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(&resp_bytes).await;
                        });
                    }
                }
            }
        });

        let mut fcfg = FabricClientConfig::for_socket(&sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let slot: RelayFabricSlot = Arc::new(RwLock::new(None));
        let carrier_slot: RelayCarrierPolicySlot = Arc::new(RwLock::new(None));
        let controller_routes_slot: RelayControllerRoutesSlot = Arc::new(RwLock::new(HashMap::new()));
        let controller_route_tracker: RelayControllerRouteTrackerSlot =
            Arc::new(Mutex::new(ControllerRouteTracker::new()));
        let bridges: RelayBridgesSlot = Arc::new(Mutex::new(HashMap::new()));
        let (stop_tx, stop_rx) = watch::channel(false);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let desired_provider: RelayDesiredSnapshotFn =
            Arc::new(|| (None, Vec::new(), vec!["198.51.100.77:443".to_owned()]));

        let sup = tokio::spawn(run_relay_fabric_supervisor(
            Some(fcfg),
            Arc::clone(&slot),
            Arc::clone(&carrier_slot),
            Arc::clone(&controller_routes_slot),
            Arc::clone(&controller_route_tracker),
            bridges,
            None,
            false,
            stop_rx,
            rec_rx,
            desired_provider,
        ));

        let registered_id = tokio::time::timeout(Duration::from_secs(5), in_register_rx)
            .await
            .expect("supervisor must enter POST /v1/routes/register")
            .unwrap();

        // Trigger stop while `POST /v1/routes/register` is still in flight.
        stop_tx.send_replace(true);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !sup.is_finished(),
            "supervisor must NOT cancel in-flight reconcile before tracking the route"
        );

        // Release the mock server's registration response and await clean shutdown.
        let _ = release_register_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), sup)
            .await
            .expect("supervisor finishes in-flight reconcile and tears down")
            .unwrap();

        assert!(slot.read().unwrap().is_none());
        let deleted = deleted_ids.lock().await;
        assert!(
            deleted.contains(&registered_id),
            "route registered in flight during stop must be tracked and deleted on shutdown (deleted={deleted:?})"
        );

        uds_stop_tx.send_replace(true);
        let _ = uds_task.await;
    }

    /// Restarting after an unexpected listener termination must explicitly stop
    /// and join the previous `fabricd` supervisor before spawning a replacement
    /// listener/supervisor whose routes share identical deterministic IDs.
    #[tokio::test]
    async fn restart_after_unexpected_listener_exit_joins_previous_fabric_supervisor_first() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let _guard = global_state_test_lock().lock().await;
        orgrelay::set_device_protected(false);
        set_serving(false).await;

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (stop_seen_tx, stop_seen_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let prev_cleanup_done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&prev_cleanup_done);

        let prev_sup = tokio::spawn(async move {
            while !*stop_rx.borrow() {
                if stop_rx.changed().await.is_err() {
                    break;
                }
            }
            let _ = stop_seen_tx.send(());
            let _ = release_rx.await;
            done_flag.store(true, Ordering::SeqCst);
        });
        let dead_server = tokio::spawn(async {});
        while !dead_server.is_finished() {
            tokio::task::yield_now().await;
        }

        *controller_lock().lock().await = Some(RelayController {
            server_task: dead_server,
            fabric_stop: stop_tx,
            fabric_supervisor: Some(prev_sup),
        });
        assert_eq!(listening_port(), None);

        let restart_task = tokio::spawn(async move { set_serving_on_port(true, 0).await });

        tokio::time::timeout(Duration::from_secs(2), stop_seen_rx)
            .await
            .expect("restart must signal previous fabric supervisor to stop")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !prev_cleanup_done.load(Ordering::SeqCst),
            "previous supervisor is still running teardown"
        );
        assert_eq!(
            listening_port(),
            None,
            "replacement listener/supervisor must wait until previous supervisor exits"
        );
        assert!(!restart_task.is_finished());

        let _ = release_tx.send(());
        let started = tokio::time::timeout(Duration::from_secs(5), restart_task)
            .await
            .expect("restart completes after previous supervisor joins")
            .unwrap();
        assert!(started);
        assert!(prev_cleanup_done.load(Ordering::SeqCst));
        assert!(listening_port().is_some());

        set_serving(false).await;
    }

    /// When an established backbone UDP bridge started via `fabricd` fails in
    /// `bridge.wait()` while grant lifetime remains (e.g. `fabricd` restarted
    /// and changed its loopback proxy port), it must invalidate the stale
    /// `mh-bb-*` route and immediately retry directly (`remote_via_local = None`)
    /// within the remaining grant lifetime.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn established_fabric_bridge_drop_invalidates_route_and_retries_direct() {
        use orgrelay::{
            bind::BindSecret,
            build_data, client, parse_data,
            session::{Member, Session},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let overlay: ipnet::IpNet = "100.64.0.0/10".parse().unwrap();
        let (interface, host) = if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .map(|i| {
                let ip = i.ip();
                (i.name, ip)
            })
            .find(|(name, ip)| {
                let IpAddr::V4(_) = ip else { return false };
                backbone::LocalBackbonePolicy {
                    enabled: true,
                    interface: name.clone(),
                    allowed_cidrs: vec![format!("{ip}/32").parse().unwrap()],
                    overlay_cidrs: vec![overlay],
                }
                .permits(SocketAddr::new(*ip, 1))
            })
            .expect("requires a production-permitted underlay IPv4 NIC");

        let (one, mut one_ready) = watch::channel(None);
        let (source, source_task) = start_listener(0, one).await.unwrap();
        let source_port = one_ready.borrow_and_update().unwrap();
        let source_addr = SocketAddr::from(([127, 0, 0, 1], source_port));

        let (two, mut two_ready) = watch::channel(None);
        let (target, target_task) = start_listener(0, two).await.unwrap();
        let target_port = two_ready.borrow_and_update().unwrap();
        let target_addr = SocketAddr::from(([127, 0, 0, 1], target_port));
        let target_underlay = SocketAddr::new(host, target_port);
        let target_underlay_str = target_underlay.to_string();

        // Isolated mock `fabricd` UDS server with a real UDP proxy we can kill mid-session.
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd.sock");
        let uds = UnixListener::bind(&sock_path).unwrap();
        let (uds_stop_tx, mut uds_stop_rx) = watch::channel(false);
        let (proxy_stop_tx, proxy_stop_rx) = watch::channel(false);
        let udp_proxied_packets = Arc::new(AtomicUsize::new(0));
        let proxy_stop_slot = Arc::new(tokio::sync::Mutex::new(Some(proxy_stop_rx.clone())));
        let srv_udp_cnt = Arc::clone(&udp_proxied_packets);
        let uds_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = uds_stop_rx.changed() => {
                        if *uds_stop_rx.borrow() {
                            break;
                        }
                    }
                    acc = uds.accept() => {
                        let Ok((mut stream, _)) = acc else { break; };
                        let srv_udp_cnt = Arc::clone(&srv_udp_cnt);
                        let proxy_stop_slot = Arc::clone(&proxy_stop_slot);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut chunk = [0u8; 2048];
                            let end = loop {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p;
                                }
                                let Ok(n) = stream.read(&mut chunk).await else { return; };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                            };
                            let head = std::str::from_utf8(&buf[..end]).unwrap();
                            let mut lines = head.split("\r\n");
                            let mut parts = lines.next().unwrap().split_whitespace();
                            let method = parts.next().unwrap().to_owned();
                            let path = parts.next().unwrap().to_owned();
                            let content_len: usize = lines
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse().ok())
                                .unwrap_or(0);
                            let mut body = buf[end + 4..].to_vec();
                            if body.len() < content_len {
                                let start = body.len();
                                body.resize(content_len, 0);
                                if stream.read_exact(&mut body[start..]).await.is_err() {
                                    return;
                                }
                            } else {
                                body.truncate(content_len);
                            }

                            let (status, resp_bytes) = match (method.as_str(), path.as_str()) {
                                ("GET", "/v1/health") => (
                                    200u16,
                                    serde_json::to_vec(&fabric_client::HealthResponse {
                                        status: "ok".into(),
                                        node_id: "relay-hk-1".into(),
                                        version: "0.3.0-test".into(),
                                        protocol: fabric_client::PROTOCOL_VERSION.into(),
                                        kernel_fastpath: true,
                                        dataplane_name: "linux-udp-batch".into(),
                                        capabilities: Default::default(),
                                        active_businesses: 1,
                                        active_routes: 0,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/businesses/register") => (
                                    200,
                                    serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                        lease_id: "lease-drop-1".into(),
                                        ttl_secs: 60,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/routes/register") => {
                                    let req: RegisterRouteRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                    let front_addr = front.local_addr().unwrap();
                                    let back = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
                                    let tgt: SocketAddr = req.target_addr.parse().unwrap();
                                    let cnt = Arc::clone(&srv_udp_cnt);
                                    let mut r_rx = proxy_stop_slot
                                        .lock()
                                        .await
                                        .clone()
                                        .unwrap();
                                    tokio::spawn(async move {
                                        let mut peer: Option<SocketAddr> = None;
                                        let mut b1 = [0u8; 2048];
                                        let mut b2 = [0u8; 2048];
                                        loop {
                                            tokio::select! {
                                                biased;
                                                _ = r_rx.changed() => {
                                                    if *r_rx.borrow() { break; }
                                                }
                                                r = front.recv_from(&mut b1) => {
                                                    let Ok((n, from)) = r else { break; };
                                                    peer = Some(from);
                                                    cnt.fetch_add(1, Ordering::SeqCst);
                                                    let _ = back.send_to(&b1[..n], tgt).await;
                                                }
                                                r = back.recv_from(&mut b2) => {
                                                    let Ok((n, _)) = r else { break; };
                                                    if let Some(p) = peer {
                                                        cnt.fetch_add(1, Ordering::SeqCst);
                                                        let _ = front.send_to(&b2[..n], p).await;
                                                    }
                                                }
                                            }
                                        }
                                    });
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                            route_id: req.route_id,
                                            local_listen_addr: front_addr,
                                            next_hop_addr: req.target_addr,
                                            effective_chain: vec![
                                                "relay-hk-1".into(),
                                                req.target_node_id,
                                            ],
                                            kernel_fastpath: true,
                                            direction: req.link_direction,
                                            scope: req.network_scope,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                    let id = &p["/v1/routes/".len()..];
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::UnregisterRouteResponse {
                                            route_id: id.to_owned(),
                                            removed: true,
                                        })
                                        .unwrap(),
                                    )
                                }
                                _ => (404, b"{}".to_vec()),
                            };
                            let header = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_bytes.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(&resp_bytes).await;
                        });
                    }
                }
            }
        });

        let policy = backbone::LocalBackbonePolicy {
            enabled: true,
            interface: interface.clone(),
            allowed_cidrs: vec![format!("{host}/32").parse().unwrap()],
            overlay_cidrs: vec![overlay],
        };
        let mut fcfg = FabricClientConfig::for_socket(&sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let fabric_client = FabricClientHandle::detect_and_connect_with_config(fcfg)
            .await
            .expect("connect to mock fabricd");
        let (business_policy, desired) = build_relay_fabric_desired(
            &fabric_client,
            Some(&policy),
            std::slice::from_ref(&target_underlay_str),
            &[],
            None,
            false,
        )
        .await;
        fabric_client.set_policy(business_policy).await;
        fabric_client.ensure_registered().await.unwrap();
        fabric_client
            .reconcile_managed_routes(&[RELAY_FABRIC_BACKBONE_PREFIX], desired)
            .await
            .unwrap();

        let via_route = fabric_client
            .lookup_managed_udp_route_by_target(
                &[RELAY_FABRIC_BACKBONE_PREFIX],
                &target_underlay_str,
            )
            .expect("active mh-bb-* route");
        let proxy_addr = via_route.local_listen_addr;

        // Install sessions on both relays and bind members `a` and `b`.
        for (running, vni, secrets) in [
            (&source, 41, [[11; 32], [12; 32]]),
            (&target, 83, [[21; 32], [22; 32]]),
        ] {
            let now = Instant::now();
            assert!(running.handle.install(Session {
                vni,
                generation: 1,
                members: [
                    Member {
                        wg_public: [1; 32],
                        secret: BindSecret::from_bytes(secrets[0]),
                    },
                    Member {
                        wg_public: [2; 32],
                        secret: BindSecret::from_bytes(secrets[1]),
                    },
                ],
                bound: [None, None],
                max_lifetime: now + Duration::from_secs(30),
                idle_deadline: now + Duration::from_secs(30),
                bind_deadline: now + Duration::from_secs(10),
            }));
        }
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client::bind(
            &a,
            source_addr,
            41,
            1,
            &BindSecret::from_bytes([11; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        client::bind(
            &b,
            target_addr,
            83,
            1,
            &BindSecret::from_bytes([22; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let received = Instant::now();
        let src_hex = ObjectId::new().to_hex();
        let dst_hex = ObjectId::new().to_hex();
        let build_grant = move || AuthorizedBridgeGrant {
            source_relay_id: src_hex.clone(),
            target_relay_id: dst_hex.clone(),
            local: BridgeLeg {
                relay: source_addr,
                vni: 41,
                generation: 1,
                secret: BindSecret::from_bytes([12; 32]),
            },
            remote: BridgeLeg {
                relay: target_underlay,
                vni: 83,
                generation: 1,
                secret: BindSecret::from_bytes([21; 32]),
            },
            lifetime: Duration::from_secs(30).saturating_sub(received.elapsed()),
        };

        let (fault_tx, fault_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let fault_rx = Arc::new(tokio::sync::Mutex::new(Some(fault_rx)));
        let done_rx = Arc::new(tokio::sync::Mutex::new(Some(done_rx)));
        let (sockets_tx, mut sockets_rx) = watch::channel::<Option<[SocketAddr; 2]>>(None);
        let started_vias: Arc<Mutex<Vec<Option<SocketAddr>>>> = Arc::new(Mutex::new(Vec::new()));

        let vias_for_task = Arc::clone(&started_vias);
        let client_for_check = fabric_client.clone();
        let target_key_check = target_underlay_str.clone();
        let policy_for_task = policy.clone();
        let bridge_task = tokio::spawn(run_bridge_with_fabric_fallback(
            build_grant,
            target_underlay,
            Some(fabric_client.clone()),
            Some(via_route.clone()),
            move |grant, via| {
                vias_for_task.lock().unwrap().push(via);
                if via.is_none() {
                    assert!(
                        client_for_check
                            .lookup_managed_udp_route_by_target(
                                &[RELAY_FABRIC_BACKBONE_PREFIX],
                                &target_key_check,
                            )
                            .is_none(),
                        "stale mh-bb-* route must be invalidated BEFORE direct retry"
                    );
                }
                let policy = policy_for_task.clone();
                async move {
                    backbone::start_authorized_bridge_via(grant, source_addr, &policy, via).await
                }
            },
            move |mut bridge| {
                let fault_rx = Arc::clone(&fault_rx);
                let done_rx = Arc::clone(&done_rx);
                async move {
                    if let Some(rx) = fault_rx.lock().await.take() {
                        tokio::select! {
                            res = bridge.wait() => res,
                            _ = rx => {
                                let _ = bridge.shutdown().await;
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "simulated fabricd loopback proxy drop",
                                ))
                            }
                        }
                    } else if let Some(rx) = done_rx.lock().await.take() {
                        tokio::select! {
                            res = bridge.wait() => res,
                            _ = rx => {
                                let _ = bridge.shutdown().await;
                                Ok(())
                            }
                        }
                    } else {
                        bridge.wait().await
                    }
                }
            },
            move |bridge| {
                sockets_tx.send_replace(Some(bridge.local_addrs()));
            },
        ));

        // 1. Wait for initial fabricd-proxied bridge and verify traffic traverses the proxy.
        let first_addrs = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(addrs) = *sockets_rx.borrow_and_update() {
                    return addrs;
                }
                sockets_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("initial fabricd bridge starts");

        let payload1 = vec![0x5Du8; 256];
        let mut recv_buf = [0u8; 2048];
        a.send_to(&build_data(41, &payload1), source_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), b.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_data(&recv_buf[..n]), Some((83, payload1.as_slice())));

        b.send_to(&build_data(83, &payload1), target_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), a.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_data(&recv_buf[..n]), Some((41, payload1.as_slice())));
        let proxied_before_drop = udp_proxied_packets.load(Ordering::SeqCst);
        assert!(proxied_before_drop >= 4);

        // 2. Kill the mock `fabricd` UDS server & UDP proxy and fail the established bridge.
        uds_stop_tx.send_replace(true);
        proxy_stop_tx.send_replace(true);
        let _ = uds_task.await;
        drop(proxy_stop_rx);
        let _ = fault_tx.send(());

        // 3. Wait for direct fallback bridge to take over within remaining grant lifetime.
        let second_addrs = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                sockets_rx.changed().await.unwrap();
                if let Some(addrs) = *sockets_rx.borrow_and_update()
                    && addrs != first_addrs
                {
                    return addrs;
                }
            }
        })
        .await
        .expect("bridge drop must trigger direct fallback retry");
        assert_ne!(second_addrs, first_addrs);
        assert_eq!(
            *started_vias.lock().unwrap(),
            vec![Some(proxy_addr), None],
            "must try fabricd proxy first and then retry direct (None) after wait() failure"
        );
        assert!(
            fabric_client
                .lookup_managed_udp_route_by_target(
                    &[RELAY_FABRIC_BACKBONE_PREFIX],
                    &target_underlay_str,
                )
                .is_none(),
            "failed mh-bb-* route must remain invalidated"
        );

        // 4. Verify bidirectional traffic flows directly without touching the dead proxy.
        let payload2 = vec![0x9Eu8; 256];
        a.send_to(&build_data(41, &payload2), source_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), b.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_data(&recv_buf[..n]), Some((83, payload2.as_slice())));

        b.send_to(&build_data(83, &payload2), target_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), a.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_data(&recv_buf[..n]), Some((41, payload2.as_slice())));
        assert_eq!(
            udp_proxied_packets.load(Ordering::SeqCst),
            proxied_before_drop,
            "direct retry must bypass the dead fabricd UDP proxy"
        );

        let _ = done_tx.send(());
        tokio::time::timeout(Duration::from_secs(3), bridge_task)
            .await
            .expect("direct bridge exits cleanly")
            .unwrap();

        // 5. Verify zero remaining grant lifetime skips direct retry after proxy drop.
        let grant_calls = Arc::new(AtomicUsize::new(0));
        let grant_calls_c = Arc::clone(&grant_calls);
        let expired_vias: Arc<Mutex<Vec<Option<SocketAddr>>>> = Arc::new(Mutex::new(Vec::new()));
        let expired_vias_c = Arc::clone(&expired_vias);
        run_bridge_with_fabric_fallback(
            move || {
                let n = grant_calls_c.fetch_add(1, Ordering::SeqCst);
                AuthorizedBridgeGrant {
                    source_relay_id: "src".into(),
                    target_relay_id: "dst".into(),
                    local: BridgeLeg {
                        relay: source_addr,
                        vni: 41,
                        generation: 1,
                        secret: BindSecret::from_bytes([12; 32]),
                    },
                    remote: BridgeLeg {
                        relay: target_underlay,
                        vni: 83,
                        generation: 1,
                        secret: BindSecret::from_bytes([21; 32]),
                    },
                    lifetime: if n == 0 {
                        Duration::from_secs(5)
                    } else {
                        Duration::ZERO
                    },
                }
            },
            target_underlay,
            Some(fabric_client.clone()),
            Some(via_route),
            move |_grant, via| {
                expired_vias_c.lock().unwrap().push(via);
                async { Ok(()) }
            },
            |()| async { Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "dropped")) },
            |()| {},
        )
        .await;
        assert_eq!(
            *expired_vias.lock().unwrap(),
            vec![Some(proxy_addr)],
            "must NOT retry direct when grant lifetime is already exhausted"
        );

        fabric_client.shutdown().await;
        source_task.abort();
        let _ = source_task.await;
        target_task.abort();
        let _ = target_task.await;
    }

    #[cfg(target_os = "linux")]
    struct MockCarrierFabricd {
        _tmp: Option<tempfile::TempDir>,
        sock_path: std::path::PathBuf,
        stop_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
        routing_table_resp: Arc<tokio::sync::Mutex<Option<(u16, serde_json::Value)>>>,
        registered_routes: Arc<tokio::sync::Mutex<HashMap<String, RegisterRouteRequest>>>,
        deleted_routes: Arc<tokio::sync::Mutex<Vec<String>>>,
        foreign_routes: Arc<tokio::sync::Mutex<Vec<fabric_client::ListedFabricRoute>>>,
        list_routes_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[cfg(target_os = "linux")]
    impl MockCarrierFabricd {
        async fn start(
            node_id: &str,
            initial_routing_resp: Option<(u16, serde_json::Value)>,
        ) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let sock_path = tmp.path().join("fabricd.sock");
            let mut mock = Self::start_at(sock_path, node_id, initial_routing_resp).await;
            mock._tmp = Some(tmp);
            mock
        }

        async fn start_at(
            sock_path: std::path::PathBuf,
            node_id: &str,
            initial_routing_resp: Option<(u16, serde_json::Value)>,
        ) -> Self {
            use std::sync::atomic::{AtomicU16, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixListener;

            let uds = UnixListener::bind(&sock_path).unwrap();
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let routing_table_resp = Arc::new(tokio::sync::Mutex::new(initial_routing_resp));
            let registered_routes: Arc<tokio::sync::Mutex<HashMap<String, RegisterRouteRequest>>> =
                Arc::new(tokio::sync::Mutex::new(HashMap::new()));
            let deleted_routes: Arc<tokio::sync::Mutex<Vec<String>>> =
                Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let foreign_routes: Arc<tokio::sync::Mutex<Vec<fabric_client::ListedFabricRoute>>> =
                Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let list_routes_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let next_port = Arc::new(AtomicU16::new(43000));

            let srv_node = node_id.to_owned();
            let srv_rt = Arc::clone(&routing_table_resp);
            let srv_reqs = Arc::clone(&registered_routes);
            let srv_del = Arc::clone(&deleted_routes);
            let srv_foreign = Arc::clone(&foreign_routes);
            let srv_list_calls = Arc::clone(&list_routes_calls);
            let srv_port = Arc::clone(&next_port);
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                        }
                        acc = uds.accept() => {
                            let Ok((mut stream, _)) = acc else { break; };
                            let srv_node = srv_node.clone();
                            let srv_rt = Arc::clone(&srv_rt);
                            let srv_reqs = Arc::clone(&srv_reqs);
                            let srv_del = Arc::clone(&srv_del);
                            let srv_foreign = Arc::clone(&srv_foreign);
                            let srv_list_calls = Arc::clone(&srv_list_calls);
                            let srv_port = Arc::clone(&srv_port);
                            tokio::spawn(async move {
                                let mut buf = Vec::with_capacity(1024);
                                let mut chunk = [0u8; 2048];
                                let end = loop {
                                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                        break p;
                                    }
                                    let Ok(n) = stream.read(&mut chunk).await else { return; };
                                    if n == 0 {
                                        return;
                                    }
                                    buf.extend_from_slice(&chunk[..n]);
                                };
                                let head = std::str::from_utf8(&buf[..end]).unwrap();
                                let mut lines = head.split("\r\n");
                                let mut parts = lines.next().unwrap().split_whitespace();
                                let method = parts.next().unwrap().to_owned();
                                let path = parts.next().unwrap().to_owned();
                                let content_len: usize = lines
                                    .filter_map(|l| l.split_once(':'))
                                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                                    .and_then(|(_, v)| v.trim().parse().ok())
                                    .unwrap_or(0);
                                let mut body = buf[end + 4..].to_vec();
                                if body.len() < content_len {
                                    let start = body.len();
                                    body.resize(content_len, 0);
                                    if stream.read_exact(&mut body[start..]).await.is_err() {
                                        return;
                                    }
                                } else {
                                    body.truncate(content_len);
                                }

                                let (status, resp_bytes) = match (method.as_str(), path.as_str()) {
                                    ("GET", "/v1/health") => (
                                        200u16,
                                        serde_json::to_vec(&fabric_client::HealthResponse {
                                            status: "ok".into(),
                                            node_id: srv_node.clone(),
                                            version: "0.4.0-carrier-test".into(),
                                            protocol: fabric_client::PROTOCOL_VERSION.into(),
                                            kernel_fastpath: true,
                                            dataplane_name: "linux-udp-batch".into(),
                                            capabilities: Default::default(),
                                            active_businesses: 1,
                                            active_routes: srv_reqs.lock().await.len(),
                                        })
                                        .unwrap(),
                                    ),
                                    ("GET", "/v1/routing/table") => {
                                        if let Some((code, val)) = srv_rt.lock().await.clone() {
                                            (code, serde_json::to_vec(&val).unwrap())
                                        } else {
                                            (
                                                404,
                                                serde_json::to_vec(&fabric_client::ApiErrorResponse {
                                                    code: "not_found".into(),
                                                    error: "routing table unsupported".into(),
                                                })
                                                .unwrap(),
                                            )
                                        }
                                    }
                                    ("GET", "/v1/routes") => {
                                        srv_list_calls.fetch_add(1, Ordering::SeqCst);
                                        let mut routes = srv_foreign.lock().await.clone();
                                        for (id, req) in srv_reqs.lock().await.iter() {
                                            routes.push(fabric_client::ListedFabricRoute {
                                                route_id: id.clone(),
                                                business_id: req.business_id.clone(),
                                                protocol: req.protocol,
                                                target_node_id: req.target_node_id.clone(),
                                                target_addr: req.target_addr.clone(),
                                                local_listen_addr: Some(SocketAddr::from((
                                                    [127, 0, 0, 1],
                                                    43999,
                                                ))),
                                                kernel_fastpath: true,
                                                persistent: false,
                                                effective_chain: Vec::new(),
                                                dataplane_mode: Some(match req.dataplane_mode {
                                                    RouteDataplaneMode::Auto => "auto",
                                                    RouteDataplaneMode::Splice => "splice",
                                                    RouteDataplaneMode::Userspace => "userspace",
                                                    RouteDataplaneMode::NftOffload => "nft_offload",
                                                    RouteDataplaneMode::UdpBatch => "udp_batch",
                                                }
                                                .to_owned()),
                                            });
                                        }
                                        (
                                            200,
                                            serde_json::to_vec(&serde_json::json!({
                                                "routes": routes
                                            }))
                                            .unwrap(),
                                        )
                                    }
                                    ("POST", "/v1/businesses/register") => (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                            lease_id: "lease-carrier-1".into(),
                                            ttl_secs: 60,
                                        })
                                        .unwrap(),
                                    ),
                                    ("POST", "/v1/businesses/heartbeat") => {
                                        let req: fabric_client::HeartbeatRequest =
                                            serde_json::from_slice(&body).unwrap();
                                        (
                                            200,
                                            serde_json::to_vec(&fabric_client::HeartbeatResponse {
                                                lease_id: req.lease_id,
                                                ttl_secs: 60,
                                                active_routes: srv_reqs.lock().await.len(),
                                            })
                                            .unwrap(),
                                        )
                                    }
                                    ("POST", "/v1/routes/register") => {
                                        let req: RegisterRouteRequest =
                                            serde_json::from_slice(&body).unwrap();
                                        let port = srv_port.fetch_add(1, Ordering::SeqCst);
                                        srv_reqs.lock().await.insert(req.route_id.clone(), req.clone());
                                        (
                                            200,
                                            serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                                route_id: req.route_id,
                                                local_listen_addr: SocketAddr::from((
                                                    [127, 0, 0, 1],
                                                    port,
                                                )),
                                                next_hop_addr: req.target_addr,
                                                effective_chain: vec![
                                                    srv_node.clone(),
                                                    req.target_node_id,
                                                ],
                                                kernel_fastpath: true,
                                                direction: req.link_direction,
                                                scope: req.network_scope,
                                            })
                                            .unwrap(),
                                        )
                                    }
                                    ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                        let id = &p["/v1/routes/".len()..];
                                        srv_reqs.lock().await.remove(id);
                                        srv_del.lock().await.push(id.to_owned());
                                        (
                                            200,
                                            serde_json::to_vec(&fabric_client::UnregisterRouteResponse {
                                                route_id: id.to_owned(),
                                                removed: true,
                                            })
                                            .unwrap(),
                                        )
                                    }
                                    _ => (404, b"{}".to_vec()),
                                };
                                let header = format!(
                                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    resp_bytes.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&resp_bytes).await;
                            });
                        }
                    }
                }
            });

            Self {
                _tmp: None,
                sock_path,
                stop_tx,
                task,
                routing_table_resp,
                registered_routes,
                deleted_routes,
                foreign_routes,
                list_routes_calls,
            }
        }

        async fn stop(self) {
            self.stop_tx.send_replace(true);
            let _ = self.task.await;
        }
    }

    #[cfg(target_os = "linux")]
    fn sample_po0_hk_routing_table_json(enforcement_mode: &str) -> serde_json::Value {
        serde_json::json!({
            "table_configured": true,
            "table": {
                "version": 1,
                "generation": 12,
                "local_node_id": "po0-hk",
                "enforcement_mode": enforcement_mode,
                "no_transit": false,
                "backup_only": false,
                "exempt_businesses": [],
                "authorized_neighbors": [
                    {
                        "peer_node_id": "po0-gz",
                        "display_name": "PO0(GZ)",
                        "allowed_ips": ["172.31.8.41"],
                        "forbidden_ips": ["81.71.126.162"],
                        "direction": "bidirectional",
                        "scope": "private_intranet",
                        "carrier_tier": "tier1_cable",
                        "carrier_name": "CCN",
                        "egress_if": "eth-ccn",
                        "base_rtt_ms": 7.1,
                        "priority": 10,
                        "backup_only": false,
                        "probe_addr": "172.31.8.41:3478"
                    },
                    {
                        "peer_node_id": "hyonix-hk",
                        "display_name": "Hyonix(HK)",
                        "allowed_ips": ["103.131.130.148"],
                        "forbidden_ips": [],
                        "direction": "bidirectional",
                        "scope": "public_internet",
                        "carrier_tier": "tier1_cable",
                        "carrier_name": "GSL",
                        "egress_if": null,
                        "base_rtt_ms": 1.9,
                        "priority": 10,
                        "backup_only": false,
                        "probe_addr": "103.131.130.148:3478"
                    },
                    {
                        "peer_node_id": "datawave-hk",
                        "display_name": "DataWave(HK)",
                        "allowed_ips": ["82.22.31.180"],
                        "forbidden_ips": [],
                        "direction": "bidirectional",
                        "scope": "public_internet",
                        "carrier_tier": "tier1_cable",
                        "carrier_name": "RETN",
                        "egress_if": null,
                        "base_rtt_ms": 2.2,
                        "priority": 20,
                        "backup_only": false,
                        "probe_addr": "82.22.31.180:3478"
                    },
                    {
                        "peer_node_id": "yuntu-hk",
                        "display_name": "Yuntu(HK)",
                        "allowed_ips": ["149.104.6.127"],
                        "forbidden_ips": [],
                        "direction": "bidirectional",
                        "scope": "public_internet",
                        "carrier_tier": "tier3_backup",
                        "carrier_name": "EmergencyBackup",
                        "egress_if": null,
                        "base_rtt_ms": 3.2,
                        "priority": 90,
                        "backup_only": true,
                        "probe_addr": "149.104.6.127:3478"
                    }
                ],
                "fib": {
                    "po0-gz": {
                        "dst_node_id": "po0-gz",
                        "dst_ips": ["172.31.8.41", "81.71.126.162"],
                        "primary": null,
                        "backups": []
                    },
                    "hyonix-hk": {
                        "dst_node_id": "hyonix-hk",
                        "dst_ips": ["103.131.130.148"],
                        "primary": null,
                        "backups": []
                    },
                    "datawave-hk": {
                        "dst_node_id": "datawave-hk",
                        "dst_ips": ["82.22.31.180"],
                        "primary": null,
                        "backups": []
                    },
                    "yuntu-hk": {
                        "dst_node_id": "yuntu-hk",
                        "dst_ips": ["149.104.6.127"],
                        "primary": null,
                        "backups": []
                    },
                    "ruvds-fra": {
                        "dst_node_id": "ruvds-fra",
                        "dst_ips": ["80.64.27.15"],
                        "primary": null,
                        "backups": []
                    },
                    "sh-jp-iplc": {
                        "dst_node_id": "sh-jp-iplc",
                        "dst_ips": ["148.135.253.118", "163.53.55.118", "172.30.5.118"],
                        "primary": null,
                        "backups": []
                    },
                    "hyonix-la": {
                        "dst_node_id": "hyonix-la",
                        "dst_ips": ["38.240.55.68"],
                        "primary": null,
                        "backups": []
                    },
                    "vps-tokyo-gen2": {
                        "dst_node_id": "vps-tokyo-gen2",
                        "dst_ips": ["212.23.196.113"],
                        "primary": null,
                        "backups": []
                    },
                    "isvoro-hk": {
                        "dst_node_id": "isvoro-hk",
                        "dst_ips": ["38.76.210.186"],
                        "primary": null,
                        "backups": []
                    }
                },
                "default_route": null
            },
            "neighbor_health": {}
        })
    }

    #[cfg(target_os = "linux")]
    fn permissive_backbone_policy_for(endpoints: &[&str], iface: &str) -> backbone::LocalBackbonePolicy {
        backbone::LocalBackbonePolicy {
            enabled: true,
            interface: iface.to_owned(),
            allowed_cidrs: endpoints
                .iter()
                .map(|ep| {
                    let sa: SocketAddr = ep.parse().unwrap();
                    format!("{}/32", sa.ip()).parse().unwrap()
                })
                .collect(),
            overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
        }
    }

    /// Carrier FIB `enforce` mode on `po0-hk`:
    /// - Registers `mh-bb-*` ONLY for authorized neighbors (`172.31.8.41` CCN private `po0-gz`
    ///   with neighbor `egress_if`, `103.131.130.148` `hyonix-hk`, `82.22.31.180` `datawave-hk`,
    ///   `149.104.6.127` `yuntu-hk` backup) plus custom non-carrier static IP (`198.51.100.77`),
    /// - Strictly EXCLUDES `80.64.27.15` (`ruvds-fra`), `163.53.55.118` (`sh-jp-iplc`),
    ///   `81.71.126.162` (`po0-gz` public), `38.240.55.68` (`hyonix-la`), `212.23.196.113`,
    ///   and `38.76.210.186`,
    /// - Leaves `mh-derp-*` untouched,
    /// - Refuses direct `install_bridge_for` fallback to forbidden/non-neighbor carrier peers!
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_enforce_po0_hk_registers_only_authorized_neighbors_and_blocks_forbidden_direct() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

        let mock = MockCarrierFabricd::start(
            "po0-hk",
            Some((200, sample_po0_hk_routing_table_json("enforce"))),
        )
        .await;

        let all_endpoints = [
            "172.31.8.41:3478",     // po0-gz private CCN (AUTHORIZED, egress_if=eth-ccn)
            "81.71.126.162:3478",   // po0-gz public (FORBIDDEN!)
            "103.131.130.148:3478", // hyonix-hk (AUTHORIZED)
            "82.22.31.180:3478",    // datawave-hk (AUTHORIZED)
            "149.104.6.127:3478",   // yuntu-hk backup (AUTHORIZED)
            "80.64.27.15:3478",     // ruvds-fra (NON-NEIGHBOR!)
            "163.53.55.118:3478",   // sh-jp-iplc entry (NON-NEIGHBOR!)
            "38.240.55.68:3478",    // hyonix-la (NON-NEIGHBOR!)
            "212.23.196.113:3478",  // vps-tokyo-gen2 (NON-NEIGHBOR!)
            "38.76.210.186:3478",   // isvoro-hk (NON-NEIGHBOR!)
            "198.51.100.77:3478",   // custom non-carrier IP (OPERATOR FREEDOM!)
        ];
        let derp_upstream = "198.51.100.200:443";
        let policy = permissive_backbone_policy_for(&all_endpoints, "eth0");
        let policy_c = policy.clone();
        let eps_vec: Vec<String> = all_endpoints.iter().map(|s| (*s).to_owned()).collect();
        let desired_provider: RelayDesiredSnapshotFn = Arc::new(move || {
            (
                Some(policy_c.clone()),
                eps_vec.clone(),
                vec![derp_upstream.to_owned()],
            )
        });

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();

        let (ready_tx, _ready_rx) = watch::channel(None);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let (running, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();

        let expected_derp_id = relay_derp_route_id(derp_upstream);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if mock.registered_routes.lock().await.contains_key(&expected_derp_id) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("supervisor must complete carrier-filtered reconcile");

        {
            let reqs = mock.registered_routes.lock().await;
            let bb_targets: BTreeSet<String> = reqs
                .values()
                .filter(|r| r.route_id.starts_with(RELAY_FABRIC_BACKBONE_PREFIX))
                .map(|r| r.target_addr.clone())
                .collect();
            let expected_bb: BTreeSet<String> = [
                "172.31.8.41:3478",
                "103.131.130.148:3478",
                "82.22.31.180:3478",
                "149.104.6.127:3478",
                "198.51.100.77:3478",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            assert_eq!(
                bb_targets, expected_bb,
                "po0-hk enforce mode must register ONLY authorized neighbors + custom non-carrier IP"
            );

            // Verify forbidden & non-neighbor backbone targets are strictly excluded.
            for excluded in [
                "80.64.27.15:3478",
                "163.53.55.118:3478",
                "81.71.126.162:3478",
                "38.240.55.68:3478",
                "212.23.196.113:3478",
                "38.76.210.186:3478",
            ] {
                assert!(
                    !reqs.contains_key(&relay_backbone_route_id(excluded)),
                    "carrier-forbidden target {excluded} must NOT be registered"
                );
            }

            // Verify neighbor metadata (`egress_if`, `scope`, `target_node_id`) on po0-gz CCN.
            let po0_gz_req = reqs
                .get(&relay_backbone_route_id("172.31.8.41:3478"))
                .expect("po0-gz private CCN route registered");
            assert_eq!(po0_gz_req.target_node_id, "po0-gz");
            assert_eq!(po0_gz_req.egress_if.as_deref(), Some("eth-ccn"));
            assert_eq!(po0_gz_req.network_scope, NetworkScope::PrivateIntranet);
            assert!(!po0_gz_req.operator_override);
            assert_eq!(po0_gz_req.routing_mode, RoutingMode::AutoCarrier);

            // Neighbor with `egress_if = None` falls back to `LocalBackbonePolicy.interface`.
            let hyonix_req = reqs
                .get(&relay_backbone_route_id("103.131.130.148:3478"))
                .expect("hyonix-hk route registered");
            assert_eq!(hyonix_req.target_node_id, "hyonix-hk");
            assert_eq!(hyonix_req.egress_if.as_deref(), Some("eth0"));

            // Custom external non-carrier IP preserves 100% Operator Freedom.
            let custom_req = reqs
                .get(&relay_backbone_route_id("198.51.100.77:3478"))
                .expect("custom external IP must stay untouched");
            assert!(custom_req.operator_override);
            assert_eq!(custom_req.routing_mode, RoutingMode::ManualOverride);

            // `mh-derp-*` remains 100% untouched.
            assert!(reqs.contains_key(&expected_derp_id));
        }

        // Verify `enforced_backbone_filter()` narrows LocalBackbonePolicy identically.
        let cp = running
            .carrier_policy
            .read()
            .unwrap()
            .clone()
            .expect("carrier policy installed");
        let filter = cp
            .enforced_backbone_filter()
            .expect("enforce mode must yield backbone filter");
        assert!(filter.blocks("80.64.27.15".parse().unwrap()));
        assert!(filter.blocks("163.53.55.118".parse().unwrap()));
        assert!(filter.blocks("81.71.126.162".parse().unwrap()));
        assert!(filter.blocks("38.240.55.68".parse().unwrap()));
        assert!(!filter.blocks("172.31.8.41".parse().unwrap()));
        assert!(!filter.blocks("103.131.130.148".parse().unwrap()));
        assert!(!filter.blocks("82.22.31.180".parse().unwrap()));
        assert!(!filter.blocks("149.104.6.127".parse().unwrap()));
        assert!(!filter.blocks("198.51.100.77".parse().unwrap()));

        // Verify `install_bridge_for` refuses direct fallback for carrier-forbidden targets!
        for forbidden_ep in [
            "80.64.27.15:3478",
            "81.71.126.162:3478",
            "163.53.55.118:3478",
            "38.240.55.68:3478",
        ] {
            install_bridge_for(
                &running,
                meshharbor_remote_control::signaling::RelayBridgeWire {
                    trial_id: ObjectId::new(),
                    generation: 1,
                    source_agent_id: ObjectId::new(),
                    target_agent_id: ObjectId::new(),
                    local_vni: 41,
                    local_generation: 1,
                    local_bind_secret: BASE64.encode([12; 32]),
                    remote_endpoint: forbidden_ep.to_owned(),
                    remote_vni: 83,
                    remote_generation: 1,
                    remote_bind_secret: BASE64.encode([21; 32]),
                    max_lifetime_secs: 30,
                },
                policy.clone(),
            );
        }
        assert!(
            running.bridges.lock().unwrap().is_empty(),
            "enforce mode must refuse direct backbone bridges to forbidden/non-neighbor carrier peers"
        );

        // Verify explicit manual operator override bypasses carrier filtering completely.
        let fabric_handle = running.fabric.read().unwrap().clone().unwrap();
        let (_biz, manual_routes) = build_relay_fabric_desired(
            &fabric_handle,
            Some(&policy),
            &["80.64.27.15:3478".to_owned(), "81.71.126.162:3478".to_owned()],
            &[],
            Some(&cp),
            true,
        )
        .await;
        assert_eq!(manual_routes.len(), 2);
        assert!(manual_routes.iter().all(|r| r.operator_override && r.routing_mode == RoutingMode::ManualOverride));

        stop_controller(ctrl).await;
        assert!(running.carrier_policy.read().unwrap().is_none());
        assert!(!mock.deleted_routes.lock().await.is_empty());
        mock.stop().await;
    }

    /// `no_transit == true` (`isvoro-hk`): still allows `mh-bb-*` ONLY to its own authorized
    /// HK neighbors (`hyonix-hk`, `datawave-hk`, `po0-hk`) and keeps `mh-derp-*` untouched,
    /// while strictly excluding cross-ocean non-neighbor relays and refusing direct bridges to them.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_no_transit_isvoro_hk_keeps_only_own_hk_neighbors_and_derp() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

        let isvoro_table = serde_json::json!({
            "table_configured": true,
            "table": {
                "version": 1,
                "generation": 4,
                "local_node_id": "isvoro-hk",
                "enforcement_mode": "enforce",
                "no_transit": true,
                "backup_only": false,
                "exempt_businesses": [],
                "authorized_neighbors": [
                    {
                        "peer_node_id": "hyonix-hk",
                        "allowed_ips": ["103.131.130.148"],
                        "forbidden_ips": [],
                        "scope": "public_internet"
                    },
                    {
                        "peer_node_id": "datawave-hk",
                        "allowed_ips": ["82.22.31.180"],
                        "forbidden_ips": [],
                        "scope": "public_internet"
                    },
                    {
                        "peer_node_id": "po0-hk",
                        "allowed_ips": ["101.32.177.214"],
                        "forbidden_ips": [],
                        "scope": "public_internet"
                    }
                ],
                "fib": {
                    "hyonix-hk": { "dst_node_id": "hyonix-hk", "dst_ips": ["103.131.130.148"] },
                    "datawave-hk": { "dst_node_id": "datawave-hk", "dst_ips": ["82.22.31.180"] },
                    "po0-hk": { "dst_node_id": "po0-hk", "dst_ips": ["101.32.177.214"] },
                    "ruvds-fra": { "dst_node_id": "ruvds-fra", "dst_ips": ["80.64.27.15"] },
                    "hyonix-la": { "dst_node_id": "hyonix-la", "dst_ips": ["38.240.55.68"] },
                    "hyonix-sydney": { "dst_node_id": "hyonix-sydney", "dst_ips": ["38.240.42.182"] },
                    "sh-jp-iplc": { "dst_node_id": "sh-jp-iplc", "dst_ips": ["163.53.55.118"] }
                }
            }
        });
        let mock = MockCarrierFabricd::start("isvoro-hk", Some((200, isvoro_table))).await;

        let endpoints = [
            "103.131.130.148:3478", // hyonix-hk
            "82.22.31.180:3478",    // datawave-hk
            "101.32.177.214:3478",  // po0-hk
            "80.64.27.15:3478",     // ruvds-fra
            "38.240.55.68:3478",    // hyonix-la
            "38.240.42.182:3478",   // hyonix-sydney
            "163.53.55.118:3478",   // sh-jp-iplc
        ];
        let derp_upstream = "38.76.210.186:443";
        let policy = permissive_backbone_policy_for(&endpoints, "eth0");
        let policy_c = policy.clone();
        let eps_vec: Vec<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
        let desired_provider: RelayDesiredSnapshotFn = Arc::new(move || {
            (
                Some(policy_c.clone()),
                eps_vec.clone(),
                vec![derp_upstream.to_owned()],
            )
        });

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (ready_tx, _ready_rx) = watch::channel(None);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let (running, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();

        let expected_derp_id = relay_derp_route_id(derp_upstream);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if mock.registered_routes.lock().await.contains_key(&expected_derp_id) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("isvoro-hk supervisor completes reconcile");

        let bb_targets: BTreeSet<String> = mock
            .registered_routes
            .lock()
            .await
            .values()
            .filter(|r| r.route_id.starts_with(RELAY_FABRIC_BACKBONE_PREFIX))
            .map(|r| r.target_addr.clone())
            .collect();
        let expected_bb: BTreeSet<String> = [
            "103.131.130.148:3478",
            "82.22.31.180:3478",
            "101.32.177.214:3478",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(bb_targets, expected_bb);
        assert!(
            mock.registered_routes
                .lock()
                .await
                .contains_key(&expected_derp_id)
        );
        assert!(running.carrier_policy.read().unwrap().as_ref().unwrap().no_transit);

        install_bridge_for(
            &running,
            meshharbor_remote_control::signaling::RelayBridgeWire {
                trial_id: ObjectId::new(),
                generation: 1,
                source_agent_id: ObjectId::new(),
                target_agent_id: ObjectId::new(),
                local_vni: 41,
                local_generation: 1,
                local_bind_secret: BASE64.encode([12; 32]),
                remote_endpoint: "80.64.27.15:3478".into(),
                remote_vni: 83,
                remote_generation: 1,
                remote_bind_secret: BASE64.encode([21; 32]),
                max_lifetime_secs: 30,
            },
            policy,
        );
        assert!(
            running.bridges.lock().unwrap().is_empty(),
            "no_transit isvoro-hk must not dial cross-ocean non-neighbor relays directly"
        );

        stop_controller(ctrl).await;
        mock.stop().await;
    }

    /// Regression for 510 Hz relay storm:
    /// 1. `build_relay_fabric_desired` MUST skip `mh-derp-*` routes whose resolved IP
    ///    is blocked by `carrier_policy` (`Forbidden` or `NonNeighborCarrier` in `Enforce`),
    ///    while preserving authorized-neighbor and custom-external DERP upstreams and
    ///    respecting `manual_operator_override = true`.
    /// 2. With 46 persistent foreign routes in `GET /v1/routes` (matching `po0-hk`),
    ///    `run_relay_fabric_supervisor` MUST NOT spin in a tight reconcile loop.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_enforce_skips_blocked_mh_derp_and_supervisor_does_not_spin() {
        let mock = MockCarrierFabricd::start(
            "po0-hk",
            Some((200, sample_po0_hk_routing_table_json("enforce"))),
        )
        .await;
        {
            let mut foreign = mock.foreign_routes.lock().await;
            for i in 0..46 {
                foreign.push(fabric_client::ListedFabricRoute {
                    route_id: format!("persistent-vpn-{i}"),
                    business_id: "xboard-vpn".into(),
                    protocol: fabric_client::L4Protocol::Tcp,
                    target_node_id: "hyonix-hk".into(),
                    target_addr: format!("103.131.130.148:{}", 21000 + i),
                    local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 32000 + i as u16))),
                    kernel_fastpath: true,
                    persistent: true,
                    effective_chain: Vec::new(),
                    dataplane_mode: Some("splice".into()),
                });
            }
        }

        let blocked_non_neighbor_derp = "38.76.210.186:443"; // isvoro-hk (NonNeighborCarrier on po0-hk)
        let blocked_forbidden_derp = "81.71.126.162:443"; // po0-gz public (Forbidden on po0-hk)
        let allowed_neighbor_derp = "103.131.130.148:443"; // hyonix-hk (AuthorizedNeighbor)
        let allowed_external_derp = "198.51.100.200:443"; // CustomExternal

        let endpoints = ["103.131.130.148:3478"];
        let policy = permissive_backbone_policy_for(&endpoints, "eth0");
        let policy_c = policy.clone();
        let eps_vec: Vec<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
        let derps_vec = vec![
            blocked_non_neighbor_derp.to_owned(),
            blocked_forbidden_derp.to_owned(),
            allowed_neighbor_derp.to_owned(),
            allowed_external_derp.to_owned(),
        ];
        let desired_provider: RelayDesiredSnapshotFn = Arc::new(move || {
            (Some(policy_c.clone()), eps_vec.clone(), derps_vec.clone())
        });

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (ready_tx, _ready_rx) = watch::channel(None);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let (running, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();

        let allowed_ext_id = relay_derp_route_id(allowed_external_derp);
        let allowed_nbr_id = relay_derp_route_id(allowed_neighbor_derp);
        let blocked_nn_id = relay_derp_route_id(blocked_non_neighbor_derp);
        let blocked_forb_id = relay_derp_route_id(blocked_forbidden_derp);

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let reg = mock.registered_routes.lock().await;
                if reg.contains_key(&allowed_ext_id) && reg.contains_key(&allowed_nbr_id) {
                    break;
                }
                drop(reg);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("supervisor completes initial reconcile");

        // Let the supervisor sit idle for 350 ms; without the remove_live_route fix this
        // spins >50 times against GET /v1/routes.
        tokio::time::sleep(Duration::from_millis(350)).await;
        let list_calls = mock
            .list_routes_calls
            .load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            list_calls <= 4,
            "supervisor must sleep on backoff/interval instead of spinning (saw {list_calls} GET /v1/routes calls in 350ms)"
        );

        let reg = mock.registered_routes.lock().await;
        assert!(
            !reg.contains_key(&blocked_nn_id),
            "carrier enforce must skip non-neighbor mh-derp route {blocked_non_neighbor_derp}"
        );
        assert!(
            !reg.contains_key(&blocked_forb_id),
            "carrier enforce must skip forbidden mh-derp route {blocked_forbidden_derp}"
        );
        assert!(reg.contains_key(&allowed_nbr_id));
        assert!(reg.contains_key(&allowed_ext_id));
        drop(reg);

        // Manual operator override must still allow registering blocked DERP with explicit override flags.
        let fabric_handle = running.fabric.read().unwrap().clone().unwrap();
        let cp = running.carrier_policy.read().unwrap().clone().unwrap();
        let (_biz, override_routes) = build_relay_fabric_desired(
            &fabric_handle,
            None,
            &[],
            &[blocked_non_neighbor_derp.to_owned()],
            Some(&cp),
            true,
        )
        .await;
        assert_eq!(override_routes.len(), 1);
        assert_eq!(override_routes[0].route_id, blocked_nn_id);
        assert!(override_routes[0].operator_override);
        assert_eq!(override_routes[0].routing_mode, RoutingMode::ManualOverride);

        stop_controller(ctrl).await;
        mock.stop().await;
    }

    /// Older `fabricd` returning HTTP `404` on `GET /v1/routing/table` (or `table_configured == false`)
    /// preserves 100% backwards-compatible route registration with zero regressions.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_routing_table_404_and_unconfigured_preserve_backwards_compatibility() {
        let mock = MockCarrierFabricd::start("po0-hk", None).await;

        let endpoints = [
            "172.31.8.41:3478",
            "81.71.126.162:3478",
            "80.64.27.15:3478",
            "163.53.55.118:3478",
        ];
        let policy = permissive_backbone_policy_for(&endpoints, "eth0");
        let policy_c = policy.clone();
        let eps_vec: Vec<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
        let desired_provider: RelayDesiredSnapshotFn =
            Arc::new(move || (Some(policy_c.clone()), eps_vec.clone(), Vec::new()));

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (ready_tx, _ready_rx) = watch::channel(None);
        let (rec_tx, rec_rx) = watch::channel(0u64);
        let (running, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if mock.registered_routes.lock().await.len() == endpoints.len() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("404 on /v1/routing/table must register all permitted backbone endpoints");

        assert!(running.carrier_policy.read().unwrap().is_none());
        {
            let reqs = mock.registered_routes.lock().await;
            assert_eq!(reqs.len(), endpoints.len());
            assert!(reqs.values().all(|r| !r.operator_override && r.routing_mode == RoutingMode::AutoCarrier));
        }

        // Flipping to `200 { table_configured: false }` keeps all endpoints untouched.
        *mock.routing_table_resp.lock().await = Some((
            200,
            serde_json::json!({
                "table_configured": false,
                "table": null,
                "neighbor_health": {}
            }),
        ));
        rec_tx.send_modify(|n| *n += 1);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(running.carrier_policy.read().unwrap().is_none());
        assert_eq!(mock.registered_routes.lock().await.len(), endpoints.len());

        stop_controller(ctrl).await;
        mock.stop().await;
    }

    /// `advisory` mode skips non-neighbor/forbidden `mh-bb-*` routes without blocking direct
    /// backbone fallback or narrowing `LocalBackbonePolicy` (non-breaking), and transitioning to
    /// `disabled` restores full unfiltered `mh-bb-*` registration on the next reconcile tick.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_advisory_and_disabled_modes_are_non_breaking() {
        let mock = MockCarrierFabricd::start(
            "po0-hk",
            Some((200, sample_po0_hk_routing_table_json("advisory"))),
        )
        .await;

        let endpoints = [
            "172.31.8.41:3478",     // po0-gz private CCN
            "81.71.126.162:3478",   // po0-gz public (forbidden)
            "103.131.130.148:3478", // hyonix-hk
            "80.64.27.15:3478",     // ruvds-fra (non-neighbor)
            "163.53.55.118:3478",   // sh-jp-iplc (non-neighbor)
            "198.51.100.77:3478",   // custom non-carrier IP
        ];
        let policy = permissive_backbone_policy_for(&endpoints, "eth0");
        let policy_c = policy.clone();
        let eps_vec: Vec<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
        let desired_provider: RelayDesiredSnapshotFn =
            Arc::new(move || (Some(policy_c.clone()), eps_vec.clone(), Vec::new()));

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (ready_tx, _ready_rx) = watch::channel(None);
        let (rec_tx, rec_rx) = watch::channel(0u64);
        let (running, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if mock.registered_routes.lock().await.len() == 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("advisory mode registers authorized neighbors + custom non-carrier IP");

        {
            let bb_targets: BTreeSet<String> = mock
                .registered_routes
                .lock()
                .await
                .values()
                .map(|r| r.target_addr.clone())
                .collect();
            let expected: BTreeSet<String> = [
                "172.31.8.41:3478",
                "103.131.130.148:3478",
                "198.51.100.77:3478",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            assert_eq!(bb_targets, expected);
        }

        // Advisory mode MUST be non-breaking: does NOT narrow LocalBackbonePolicy or block direct.
        {
            let cp = running
                .carrier_policy
                .read()
                .unwrap()
                .clone()
                .expect("advisory carrier policy loaded");
            assert_eq!(cp.enforcement_mode, RoutingEnforcementMode::Advisory);
            assert!(
                cp.enforced_backbone_filter().is_none(),
                "advisory mode must not narrow LocalBackbonePolicy"
            );
            assert!(
                !cp.blocks_direct("80.64.27.15".parse().unwrap()),
                "advisory mode must not block direct fallback to non-neighbor peers"
            );
            assert!(
                !cp.blocks_direct("81.71.126.162".parse().unwrap()),
                "advisory mode must not block direct fallback"
            );
        }

        // Switch to `disabled`: clears carrier policy and registers ALL permitted endpoints.
        *mock.routing_table_resp.lock().await =
            Some((200, sample_po0_hk_routing_table_json("disabled")));
        rec_tx.send_modify(|n| *n += 1);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if mock.registered_routes.lock().await.len() == endpoints.len() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("disabled mode must restore full unfiltered mh-bb-* registration");
        assert!(running.carrier_policy.read().unwrap().is_none());

        stop_controller(ctrl).await;
        mock.stop().await;
    }

    /// Overlay CGNAT (`100.64.0.0/10`), loopback (`127.0.0.0/8`, `::1`), and IPv6 ULA
    /// (`fc00::/7`) endpoints must NEVER be falsely blocked by `CarrierRoutingPolicy` or
    /// `CarrierBackboneFilter` even if they appear in a non-neighbor FIB entry, while
    /// `known_backbone_ips` must accurately block unidirectional non-neighbor backbone IPs
    /// absent from reachable `fib` entries in `enforce` mode.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_exemption_parity_and_known_backbone_ips_block_unidirectional_peers() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

        let table_json = serde_json::json!({
            "table_configured": true,
            "table": {
                "version": 1,
                "generation": 21,
                "local_node_id": "po0-hk",
                "enforcement_mode": "enforce",
                "no_transit": false,
                "backup_only": false,
                "exempt_businesses": [],
                "authorized_neighbors": [
                    {
                        "peer_node_id": "po0-gz",
                        "allowed_ips": ["172.31.8.41"],
                        "forbidden_ips": ["127.0.0.1", "100.65.72.10", "fd00::42"],
                        "scope": "private_intranet",
                        "egress_if": "eth-ccn"
                    }
                ],
                "fib": {
                    "stale-non-neighbor": {
                        "dst_node_id": "stale-non-neighbor",
                        "dst_ips": [
                            "fd00::42",
                            "100.65.72.10",
                            "127.0.0.1",
                            "::1",
                            "::ffff:127.0.0.1",
                            "::ffff:100.65.72.10"
                        ]
                    }
                },
                "default_route": null,
                "known_backbone_ips": [
                    "172.31.8.41",
                    "203.0.113.55",
                    "198.18.44.9",
                    "fd00::42",
                    "100.65.72.10",
                    "127.0.0.1"
                ]
            }
        });

        let table: FabricCarrierRoutingTable =
            serde_json::from_value(table_json["table"].clone()).unwrap();
        let cp = CarrierRoutingPolicy::from_table(&table, RELAY_FABRIC_BUSINESS_ID)
            .expect("enforce table yields carrier policy");
        let filter = cp
            .enforced_backbone_filter()
            .expect("enforce policy yields backbone filter");

        // Exempt ULA, overlay CGNAT, and loopback endpoints (including IPv4-mapped) are never blocked.
        for exempt_ep in [
            "[fd00::42]:443",
            "100.65.72.10:3478",
            "127.0.0.1:3478",
            "[::1]:3478",
            "[::ffff:127.0.0.1]:3478",
            "[::ffff:100.65.72.10]:3478",
        ] {
            let sa: SocketAddr = exempt_ep.parse().unwrap();
            assert!(backbone::is_exempt_non_carrier_ip(sa.ip()));
            assert_eq!(
                cp.classify(sa.ip()),
                CarrierEndpointVerdict::ExemptNonCarrier,
                "{exempt_ep} must classify as ExemptNonCarrier before FIB/forbidden rules"
            );
            assert!(
                !cp.blocks_direct(sa.ip()),
                "{exempt_ep} must never be blocked from direct dialing"
            );
            assert!(
                !filter.blocks(sa.ip()),
                "{exempt_ep} must never be blocked by CarrierBackboneFilter"
            );
        }

        // Unidirectional non-neighbor backbone IPs absent from `fib` ARE blocked via `known_backbone_ips`.
        for unidir_ep in [
            "203.0.113.55:3478",
            "[::ffff:203.0.113.55]:3478",
            "198.18.44.9:3478",
        ] {
            let sa: SocketAddr = unidir_ep.parse().unwrap();
            assert_eq!(
                cp.classify(sa.ip()),
                CarrierEndpointVerdict::NonNeighborCarrier,
                "known_backbone_ips peer {unidir_ep} absent from fib must classify as NonNeighborCarrier"
            );
            assert!(
                cp.blocks_direct(sa.ip()),
                "known_backbone_ips peer {unidir_ep} must be blocked from direct dialing in enforce mode"
            );
            assert!(
                filter.blocks(sa.ip()),
                "known_backbone_ips peer {unidir_ep} must be blocked by CarrierBackboneFilter"
            );
        }

        // Authorized neighbor present in `known_backbone_ips` stays allowed.
        let auth_ip: IpAddr = "172.31.8.41".parse().unwrap();
        assert!(matches!(
            cp.classify(auth_ip),
            CarrierEndpointVerdict::AuthorizedNeighbor(_)
        ));
        assert!(!cp.blocks_direct(auth_ip));
        assert!(!filter.blocks(auth_ip));

        // End-to-end check through `start_listener_with_fabric` + `build_relay_fabric_desired`
        // + `install_bridge_for`: permitted ULA `[fd00::42]:443` and CGNAT `100.65.72.10:3478`
        // are NOT filtered out, while unidirectional `203.0.113.55:3478` IS excluded and refused.
        let mock = MockCarrierFabricd::start("po0-hk", Some((200, table_json))).await;
        let policy = backbone::LocalBackbonePolicy {
            enabled: true,
            interface: "eth0".to_owned(),
            allowed_cidrs: vec![
                "fd00::42/128".parse().unwrap(),
                "100.65.72.10/32".parse().unwrap(),
                "172.31.8.41/32".parse().unwrap(),
                "203.0.113.55/32".parse().unwrap(),
            ],
            // Deliberately exclude only MeshHarbor's IPv6 overlay prefix so both ULA `[fd00::42]:443`
            // and CGNAT `100.65.72.10:3478` pass `LocalBackbonePolicy::permits` and reach carrier filtering.
            overlay_cidrs: vec!["fd72:6f6f:6d6c::/48".parse().unwrap()],
        };
        assert!(policy.permits("[fd00::42]:443".parse().unwrap()));
        assert!(policy.permits("100.65.72.10:3478".parse().unwrap()));

        let endpoints = vec![
            "[fd00::42]:443".to_owned(),
            "100.65.72.10:3478".to_owned(),
            "172.31.8.41:3478".to_owned(),
            "203.0.113.55:3478".to_owned(),
        ];
        let policy_c = policy.clone();
        let eps_c = endpoints.clone();
        let desired_provider: RelayDesiredSnapshotFn =
            Arc::new(move || (Some(policy_c.clone()), eps_c.clone(), Vec::new()));

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (ready_tx, _ready_rx) = watch::channel(None);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let (running, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if mock.registered_routes.lock().await.len() == 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("supervisor must register authorized neighbor + exempt ULA/CGNAT endpoints");

        let bb_targets: BTreeSet<String> = mock
            .registered_routes
            .lock()
            .await
            .values()
            .map(|r| r.target_addr.clone())
            .collect();
        let expected: BTreeSet<String> = [
            "[fd00::42]:443",
            "100.65.72.10:3478",
            "172.31.8.41:3478",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(bb_targets, expected);
        assert!(
            !mock
                .registered_routes
                .lock()
                .await
                .contains_key(&relay_backbone_route_id("203.0.113.55:3478")),
            "unidirectional known_backbone_ips peer must be excluded from mh-bb routes"
        );

        // Direct bridge to unidirectional `known_backbone_ips` peer is refused in enforce mode.
        install_bridge_for(
            &running,
            meshharbor_remote_control::signaling::RelayBridgeWire {
                trial_id: ObjectId::new(),
                generation: 1,
                source_agent_id: ObjectId::new(),
                target_agent_id: ObjectId::new(),
                local_vni: 41,
                local_generation: 1,
                local_bind_secret: BASE64.encode([12; 32]),
                remote_endpoint: "203.0.113.55:3478".into(),
                remote_vni: 83,
                remote_generation: 1,
                remote_bind_secret: BASE64.encode([21; 32]),
                max_lifetime_secs: 30,
            },
            policy,
        );
        assert!(
            running.bridges.lock().unwrap().is_empty(),
            "enforce mode must refuse direct bridge to unidirectional known_backbone_ips peer"
        );

        stop_controller(ctrl).await;
        mock.stop().await;
    }

    /// Establishing a direct bridge while `fabricd` is absent/unconfigured, then recovering
    /// `fabricd` with an enforcing `CarrierRoutingTable` forbidding that peer IP, must
    /// immediately abort and remove the stale prohibited direct bridges while leaving
    /// authorized neighbor, exempt non-carrier, `fabricd`-routed, and manual-override bridges
    /// untouched.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_fabric_recovery_terminates_prohibited_direct_bridges_and_preserves_authorized() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use orgrelay::{
            bind::BindSecret,
            client,
            session::{Member, Session},
        };
        use std::sync::atomic::AtomicBool;
        use std::time::Instant;

        // Pick a real non-overlay underlay IPv4 NIC to exercise a real `install_bridge_for`
        // direct UDP bridge alongside additional synthetic active bridge entries.
        let overlay: ipnet::IpNet = "100.64.0.0/10".parse().unwrap();
        let (interface, host) = if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .map(|i| {
                let ip = i.ip();
                (i.name, ip)
            })
            .find(|(name, ip)| {
                ip.is_ipv4()
                    && backbone::LocalBackbonePolicy {
                        enabled: true,
                        interface: name.clone(),
                        allowed_cidrs: vec![format!("{ip}/32").parse().unwrap()],
                        overlay_cidrs: vec![overlay],
                    }
                    .permits(SocketAddr::new(*ip, 1))
            })
            .expect("recovery test requires a production-permitted underlay IPv4 NIC");

        let authorized_ip: IpAddr = if host != "103.131.130.148".parse::<IpAddr>().unwrap() {
            "103.131.130.148".parse().unwrap()
        } else {
            "82.22.31.180".parse().unwrap()
        };
        let unidir_backbone_ip: IpAddr = if host != "203.0.113.55".parse::<IpAddr>().unwrap() {
            "203.0.113.55".parse().unwrap()
        } else {
            "198.51.100.55".parse().unwrap()
        };

        // 1. Start relay listener while `fabricd` socket is ABSENT (unconfigured/unavailable).
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd.sock");
        let mut fcfg = FabricClientConfig::for_socket(&sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();

        let (ready_tx, mut ready_rx) = watch::channel(None);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let (source, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            Arc::new(|| (None, Vec::new(), Vec::new())),
        )
        .await
        .unwrap();
        let source_port = ready_rx.borrow_and_update().unwrap();
        let (target_ready_tx, _target_ready_rx) = watch::channel(None);
        let (target, target_task) = start_listener(0, target_ready_tx).await.unwrap();
        let target_port = target.readiness.borrow().unwrap();
        let source_addr = SocketAddr::from(([127, 0, 0, 1], source_port));
        let target_addr = SocketAddr::from(([127, 0, 0, 1], target_port));
        let target_underlay = SocketAddr::new(host, target_port);

        assert!(source.fabric.read().unwrap().is_none());
        assert!(source.carrier_policy.read().unwrap().is_none());

        // 2. Establish a REAL active direct bridge via `install_bridge_for` while `fabricd` is absent.
        for (running, vni, secrets) in [
            (&source, 41, [[11; 32], [12; 32]]),
            (&target, 83, [[21; 32], [22; 32]]),
        ] {
            let now = Instant::now();
            assert!(running.handle.install(Session {
                vni,
                generation: 1,
                members: [
                    Member {
                        wg_public: [1; 32],
                        secret: BindSecret::from_bytes(secrets[0]),
                    },
                    Member {
                        wg_public: [2; 32],
                        secret: BindSecret::from_bytes(secrets[1]),
                    },
                ],
                bound: [None, None],
                max_lifetime: now + Duration::from_secs(30),
                idle_deadline: now + Duration::from_secs(30),
                bind_deadline: now + Duration::from_secs(10),
            }));
        }
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client::bind(
            &a,
            source_addr,
            41,
            1,
            &BindSecret::from_bytes([11; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        client::bind(
            &b,
            target_addr,
            83,
            1,
            &BindSecret::from_bytes([22; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let real_forbidden_id = ObjectId::new();
        install_bridge_for(
            &source,
            meshharbor_remote_control::signaling::RelayBridgeWire {
                trial_id: real_forbidden_id,
                generation: 1,
                source_agent_id: ObjectId::new(),
                target_agent_id: ObjectId::new(),
                local_vni: 41,
                local_generation: 1,
                local_bind_secret: BASE64.encode([12; 32]),
                remote_endpoint: target_underlay.to_string(),
                remote_vni: 83,
                remote_generation: 1,
                remote_bind_secret: BASE64.encode([21; 32]),
                max_lifetime_secs: 60,
            },
            backbone::LocalBackbonePolicy {
                enabled: true,
                interface,
                allowed_cidrs: vec![format!("{host}/32").parse().unwrap()],
                overlay_cidrs: vec![overlay],
            },
        );
        let real_evidence = source
            .bridges
            .lock()
            .unwrap()
            .get(&real_forbidden_id)
            .unwrap()
            .sockets
            .clone();
        let real_sockets = manager_evidence(real_evidence.clone(), true)
            .await
            .expect("real direct bridge must establish while fabricd is absent");

        // Also register active direct bridges for:
        // - a unidirectional `known_backbone_ips` peer (must be terminated),
        // - an authorized neighbor (must stay alive),
        // - an exempt ULA peer listed in non-neighbor FIB (must stay alive),
        // - a `fabricd`-routed bridge (`via_fabric = true`, must stay untouched by direct-pruner).
        let spawn_tracked_bridge =
            |remote: SocketAddr, via_fabric_init: bool| -> (NativeBridge, watch::Receiver<bool>) {
                let (dropped_tx, dropped_rx) = watch::channel(false);
                struct DropFlag(watch::Sender<bool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.send_replace(true);
                    }
                }
                let (_sock_tx, sock_rx) = watch::channel(None);
                let flag = DropFlag(dropped_tx);
                let task = tokio::spawn(async move {
                    let _flag = flag;
                    std::future::pending::<()>().await;
                });
                (
                    NativeBridge {
                        generation: 1,
                        source_agent_id: ObjectId::new(),
                        target_agent_id: ObjectId::new(),
                        remote,
                        via_fabric: Arc::new(AtomicBool::new(via_fabric_init)),
                        task,
                        sockets: sock_rx,
                    },
                    dropped_rx,
                )
            };

        let unidir_id = ObjectId::new();
        let authorized_id = ObjectId::new();
        let exempt_ula_id = ObjectId::new();
        let fabric_routed_id = ObjectId::new();
        let (unidir_bridge, mut unidir_dropped) =
            spawn_tracked_bridge(SocketAddr::new(unidir_backbone_ip, 3478), false);
        let (authorized_bridge, authorized_dropped) =
            spawn_tracked_bridge(SocketAddr::new(authorized_ip, 3478), false);
        let (exempt_bridge, exempt_dropped) =
            spawn_tracked_bridge("[fd00::42]:443".parse().unwrap(), false);
        let (fabric_bridge, fabric_dropped) =
            spawn_tracked_bridge(SocketAddr::new(unidir_backbone_ip, 3479), true);
        {
            let mut entries = source.bridges.lock().unwrap();
            entries.insert(unidir_id, unidir_bridge);
            entries.insert(authorized_id, authorized_bridge);
            entries.insert(exempt_ula_id, exempt_bridge);
            entries.insert(fabric_routed_id, fabric_bridge);
        }

        // 3. Recover `fabricd` at `sock_path` with an enforcing `CarrierRoutingTable`
        //    forbidding `host` and listing `unidir_backbone_ip` in `known_backbone_ips`,
        //    while authorizing `authorized_ip`.
        let enforce_table = serde_json::json!({
            "table_configured": true,
            "table": {
                "version": 1,
                "generation": 5,
                "local_node_id": "po0-hk",
                "enforcement_mode": "enforce",
                "no_transit": false,
                "backup_only": false,
                "exempt_businesses": [],
                "authorized_neighbors": [
                    {
                        "peer_node_id": "hyonix-hk",
                        "allowed_ips": [authorized_ip.to_string()],
                        "forbidden_ips": [host.to_string()],
                        "scope": "public_internet"
                    }
                ],
                "fib": {
                    "non-neighbor-ula": {
                        "dst_node_id": "non-neighbor-ula",
                        "dst_ips": ["fd00::42"]
                    }
                },
                "default_route": null,
                "known_backbone_ips": [unidir_backbone_ip.to_string()]
            }
        });
        let mock =
            MockCarrierFabricd::start_at(sock_path, "po0-hk", Some((200, enforce_table))).await;

        // Supervisor reconnects within FABRIC_RETRY_BASE (2s) and immediately terminates
        // both prohibited direct bridges (`real_forbidden_id` and `unidir_id`).
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let entries = source.bridges.lock().unwrap();
                if !entries.contains_key(&real_forbidden_id) && !entries.contains_key(&unidir_id) {
                    break;
                }
                drop(entries);
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("enforcing fabricd recovery must promptly terminate prohibited direct bridges");

        // Confirm the REAL direct bridge closed and released its UDP sockets.
        manager_evidence(real_evidence, false).await;
        manager_ports_released(real_sockets).await;

        // Confirm the unidirectional `known_backbone_ips` direct bridge task was aborted.
        tokio::time::timeout(Duration::from_secs(2), async {
            while !*unidir_dropped.borrow_and_update() {
                if unidir_dropped.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("terminated direct bridge task must be aborted promptly");
        assert!(*unidir_dropped.borrow());

        // Confirm authorized neighbor, exempt ULA, and `fabricd`-routed bridges stayed intact!
        {
            let entries = source.bridges.lock().unwrap();
            assert!(
                entries.contains_key(&authorized_id),
                "authorized neighbor direct bridge must remain untouched"
            );
            assert!(
                !entries[&authorized_id].task.is_finished() && !*authorized_dropped.borrow(),
                "authorized neighbor direct bridge task must stay alive"
            );
            assert!(
                entries.contains_key(&exempt_ula_id),
                "exempt ULA direct bridge must remain untouched"
            );
            assert!(
                !entries[&exempt_ula_id].task.is_finished() && !*exempt_dropped.borrow(),
                "exempt ULA direct bridge task must stay alive"
            );
            assert!(
                entries.contains_key(&fabric_routed_id),
                "fabricd-routed bridge must not be treated as a direct bridge"
            );
            assert!(
                !entries[&fabric_routed_id].task.is_finished() && !*fabric_dropped.borrow(),
                "fabricd-routed bridge task must stay alive"
            );
        }

        // 4. Verify manual operator override suppresses direct-bridge pruning.
        let cp = source
            .carrier_policy
            .read()
            .unwrap()
            .clone()
            .expect("enforcing carrier policy installed");
        let override_id = ObjectId::new();
        let (override_bridge, mut override_dropped) =
            spawn_tracked_bridge(SocketAddr::new(unidir_backbone_ip, 3480), false);
        source
            .bridges
            .lock()
            .unwrap()
            .insert(override_id, override_bridge);
        assert_eq!(
            prune_prohibited_direct_bridges(
                &source.bridges,
                &source.carrier_policy,
                &source.controller_relay_routes,
                &source.controller_route_tracker,
                Some(&cp),
                true,
            ),
            0,
            "manual operator override must protect active direct bridges from carrier pruning"
        );
        assert!(source.bridges.lock().unwrap().contains_key(&override_id));
        assert!(!*override_dropped.borrow());
        // Without manual override, it IS pruned immediately.
        assert_eq!(
            prune_prohibited_direct_bridges(
                &source.bridges,
                &source.carrier_policy,
                &source.controller_relay_routes,
                &source.controller_route_tracker,
                Some(&cp),
                false,
            ),
            1
        );
        assert!(!source.bridges.lock().unwrap().contains_key(&override_id));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !*override_dropped.borrow_and_update() {
                if override_dropped.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("pruned direct bridge task must abort");
        assert!(*override_dropped.borrow());

        stop_controller(ctrl).await;
        target_task.abort();
        let _ = target_task.await;
        mock.stop().await;
    }

    /// Regression test for the live `po0-gz -> po0-hk` shared `mh-bb-*` route
    /// self-destruct storm:
    /// - A single bridge's `"backbone remote leg unanswered"` (wait) or
    ///   `"backbone bind budget elapsed"` (start) while `fabricd` still holds
    ///   the shared `mh-bb-*` route MUST NOT invalidate the shared route for
    ///   sibling bridges and MUST NOT attempt a doomed direct retry.
    /// - Genuine local loopback socket errors (`ConnectionRefused`) OR verified
    ///   disappearance of the route from `fabricd` (`GET /v1/routes` empty)
    ///   MUST STILL invalidate the stale route and fall back cleanly.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn shared_fabric_route_survives_single_bridge_remote_leg_unanswered() {
        use orgrelay::bind::BindSecret;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd.sock");
        let uds = UnixListener::bind(&sock_path).unwrap();
        let (uds_stop_tx, mut uds_stop_rx) = watch::channel(false);
        let list_contains_route = Arc::new(AtomicBool::new(true));
        let register_count = Arc::new(AtomicUsize::new(0));
        let delete_count = Arc::new(AtomicUsize::new(0));
        let stored_route_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let srv_list_present = Arc::clone(&list_contains_route);
        let srv_reg_cnt = Arc::clone(&register_count);
        let srv_del_cnt = Arc::clone(&delete_count);
        let srv_rid = Arc::clone(&stored_route_id);
        let uds_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = uds_stop_rx.changed() => {
                        if *uds_stop_rx.borrow() {
                            break;
                        }
                    }
                    acc = uds.accept() => {
                        let Ok((mut stream, _)) = acc else { break; };
                        let list_present = Arc::clone(&srv_list_present);
                        let reg_cnt = Arc::clone(&srv_reg_cnt);
                        let del_cnt = Arc::clone(&srv_del_cnt);
                        let rid_slot = Arc::clone(&srv_rid);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut chunk = [0u8; 2048];
                            let end = loop {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p;
                                }
                                let Ok(n) = stream.read(&mut chunk).await else { return; };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                            };
                            let head = std::str::from_utf8(&buf[..end]).unwrap();
                            let mut lines = head.split("\r\n");
                            let mut parts = lines.next().unwrap().split_whitespace();
                            let method = parts.next().unwrap().to_owned();
                            let path = parts.next().unwrap().to_owned();
                            let content_len: usize = lines
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse().ok())
                                .unwrap_or(0);
                            let mut body = buf[end + 4..].to_vec();
                            if body.len() < content_len {
                                let start = body.len();
                                body.resize(content_len, 0);
                                if stream.read_exact(&mut body[start..]).await.is_err() {
                                    return;
                                }
                            } else {
                                body.truncate(content_len);
                            }

                            let (status, resp_bytes) = match (method.as_str(), path.as_str()) {
                                ("GET", "/v1/health") => (
                                    200u16,
                                    serde_json::to_vec(&fabric_client::HealthResponse {
                                        status: "ok".into(),
                                        node_id: "relay-gz-1".into(),
                                        version: "0.3.0-test".into(),
                                        protocol: fabric_client::PROTOCOL_VERSION.into(),
                                        kernel_fastpath: true,
                                        dataplane_name: "linux-udp-batch".into(),
                                        capabilities: Default::default(),
                                        active_businesses: 1,
                                        active_routes: 1,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/businesses/register") => (
                                    200,
                                    serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                        lease_id: "lease-shared-1".into(),
                                        ttl_secs: 60,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/routes/register") => {
                                    reg_cnt.fetch_add(1, Ordering::SeqCst);
                                    let req: RegisterRouteRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    *rid_slot.lock().unwrap() = Some(req.route_id.clone());
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                            route_id: req.route_id,
                                            local_listen_addr: "127.0.0.1:44123".parse().unwrap(),
                                            next_hop_addr: req.target_addr,
                                            effective_chain: vec![
                                                "relay-gz-1".into(),
                                                req.target_node_id,
                                            ],
                                            kernel_fastpath: true,
                                            direction: req.link_direction,
                                            scope: req.network_scope,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("GET", "/v1/routes") => {
                                    let routes = if list_present.load(Ordering::SeqCst) {
                                        rid_slot
                                            .lock()
                                            .unwrap()
                                            .clone()
                                            .into_iter()
                                            .map(|route_id| serde_json::json!({
                                                "route_id": route_id,
                                                "business_id": RELAY_FABRIC_BUSINESS_ID,
                                                "protocol": "udp",
                                                "target_node_id": RELAY_FABRIC_BACKBONE_TARGET_NODE,
                                                "target_addr": "10.99.0.2:3478",
                                                "persistent": false,
                                            }))
                                            .collect::<Vec<_>>()
                                    } else {
                                        Vec::new()
                                    };
                                    (
                                        200,
                                        serde_json::to_vec(&serde_json::json!({ "routes": routes }))
                                            .unwrap(),
                                    )
                                }
                                ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                    del_cnt.fetch_add(1, Ordering::SeqCst);
                                    let id = &p["/v1/routes/".len()..];
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::UnregisterRouteResponse {
                                            route_id: id.to_owned(),
                                            removed: true,
                                        })
                                        .unwrap(),
                                    )
                                }
                                _ => (404, b"{}".to_vec()),
                            };
                            let header = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_bytes.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(&resp_bytes).await;
                        });
                    }
                }
            }
        });

        let target_remote: SocketAddr = "10.99.0.2:3478".parse().unwrap();
        let target_key = target_remote.to_string();
        let policy = backbone::LocalBackbonePolicy {
            enabled: true,
            interface: "eth0".into(),
            allowed_cidrs: vec!["10.99.0.0/24".parse().unwrap()],
            overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
        };
        let mut fcfg = FabricClientConfig::for_socket(&sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let fabric_client = FabricClientHandle::detect_and_connect_with_config(fcfg)
            .await
            .expect("connect mock fabricd");
        let (business_policy, desired) = build_relay_fabric_desired(
            &fabric_client,
            Some(&policy),
            std::slice::from_ref(&target_key),
            &[],
            None,
            false,
        )
        .await;
        fabric_client.set_policy(business_policy).await;
        fabric_client.ensure_registered().await.unwrap();
        fabric_client
            .reconcile_managed_routes(&[RELAY_FABRIC_BACKBONE_PREFIX], desired.clone())
            .await
            .unwrap();
        let via_route = fabric_client
            .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
            .expect("shared mh-bb-* route registered");
        let proxy_addr = via_route.local_listen_addr;
        assert_eq!(register_count.load(Ordering::SeqCst), 1);

        let mk_grant = move || AuthorizedBridgeGrant {
            source_relay_id: "src".into(),
            target_relay_id: "dst".into(),
            local: BridgeLeg {
                relay: "127.0.0.1:3478".parse().unwrap(),
                vni: 101,
                generation: 1,
                secret: BindSecret::from_bytes([1; 32]),
            },
            remote: BridgeLeg {
                relay: target_remote,
                vni: 202,
                generation: 1,
                secret: BindSecret::from_bytes([2; 32]),
            },
            lifetime: Duration::from_secs(60),
        };

        // 1. Far-side session drop (`backbone remote leg unanswered`) while `fabricd`
        //    is healthy MUST NOT invalidate the shared `mh-bb-*` route or retry direct!
        let vias_wait = Arc::new(Mutex::new(Vec::new()));
        let vias_wait_c = Arc::clone(&vias_wait);
        run_bridge_with_fabric_fallback(
            mk_grant,
            target_remote,
            Some(fabric_client.clone()),
            Some(via_route.clone()),
            move |_g, via| {
                vias_wait_c.lock().unwrap().push(via);
                async { Ok(()) }
            },
            |()| async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backbone remote leg unanswered",
                ))
            },
            |()| {},
        )
        .await;
        assert_eq!(
            *vias_wait.lock().unwrap(),
            vec![Some(proxy_addr)],
            "remote-leg timeout on healthy mh-bb-* route must NOT trigger direct fallback"
        );
        let still_live = fabric_client
            .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
            .expect("shared mh-bb-* route MUST remain intact for sibling bridges");
        assert_eq!(still_live.local_listen_addr, proxy_addr);
        assert_eq!(register_count.load(Ordering::SeqCst), 1);
        assert_eq!(delete_count.load(Ordering::SeqCst), 0);

        // 2. Bind timeout (`backbone bind budget elapsed`) while `fabricd` is healthy
        //    MUST also leave the shared `mh-bb-*` route intact and NOT retry direct!
        let vias_start = Arc::new(Mutex::new(Vec::new()));
        let vias_start_c = Arc::clone(&vias_start);
        run_bridge_with_fabric_fallback(
            mk_grant,
            target_remote,
            Some(fabric_client.clone()),
            Some(via_route.clone()),
            move |_g, via| {
                vias_start_c.lock().unwrap().push(via);
                async {
                    Err::<(), _>(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "backbone bind budget elapsed",
                    ))
                }
            },
            |()| async { Ok(()) },
            |()| {},
        )
        .await;
        assert_eq!(*vias_start.lock().unwrap(), vec![Some(proxy_addr)]);
        assert_eq!(
            fabric_client
                .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
                .map(|r| r.local_listen_addr),
            Some(proxy_addr),
            "bind budget timeout on healthy mh-bb-* route must NOT invalidate shared route"
        );

        // 3. When `fabricd` drops the route (`GET /v1/routes` no longer lists it),
        //    wait for the short probe cache window or use a distinct route address so
        //    the fresh probe observes the missing route, invalidates, and falls back.
        {
            let mut map = shared_route_probes().lock().unwrap();
            map.clear();
        }
        list_contains_route.store(false, Ordering::SeqCst);
        let vias_missing = Arc::new(Mutex::new(Vec::new()));
        let vias_missing_c = Arc::clone(&vias_missing);
        run_bridge_with_fabric_fallback(
            mk_grant,
            target_remote,
            Some(fabric_client.clone()),
            Some(via_route.clone()),
            move |_g, via| {
                vias_missing_c.lock().unwrap().push(via);
                async { Ok(()) }
            },
            {
                let first = Arc::new(AtomicBool::new(true));
                move |()| {
                    let is_first = first.swap(false, Ordering::SeqCst);
                    async move {
                        if is_first {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "backbone remote leg unanswered",
                            ))
                        } else {
                            Ok(())
                        }
                    }
                }
            },
            |()| {},
        )
        .await;
        assert_eq!(
            *vias_missing.lock().unwrap(),
            vec![Some(proxy_addr), None],
            "verified missing route on fabricd must invalidate and retry direct"
        );
        assert!(
            fabric_client
                .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
                .is_none()
        );

        // 4. Genuine local loopback I/O error (`ConnectionRefused`) MUST invalidate
        //    immediately even when `GET /v1/routes` would still report the route.
        list_contains_route.store(true, Ordering::SeqCst);
        fabric_client
            .reconcile_managed_routes(&[RELAY_FABRIC_BACKBONE_PREFIX], desired)
            .await
            .unwrap();
        let via_route2 = fabric_client
            .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
            .expect("re-registered mh-bb-* route");
        let vias_io = Arc::new(Mutex::new(Vec::new()));
        let vias_io_c = Arc::clone(&vias_io);
        run_bridge_with_fabric_fallback(
            mk_grant,
            target_remote,
            Some(fabric_client.clone()),
            Some(via_route2.clone()),
            move |_g, via| {
                vias_io_c.lock().unwrap().push(via);
                async { Ok(()) }
            },
            {
                let first = Arc::new(AtomicBool::new(true));
                move |()| {
                    let is_first = first.swap(false, Ordering::SeqCst);
                    async move {
                        if is_first {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionRefused,
                                "local loopback proxy reset",
                            ))
                        } else {
                            Ok(())
                        }
                    }
                }
            },
            |()| {},
        )
        .await;
        assert_eq!(
            *vias_io.lock().unwrap(),
            vec![Some(via_route2.local_listen_addr), None],
            "local loopback ConnectionRefused must invalidate and retry direct"
        );
        assert!(
            fabric_client
                .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
                .is_none()
        );

        fabric_client.shutdown().await;
        uds_stop_tx.send_replace(true);
        let _ = uds_task.await;
    }

    /// Regression test for Codex R2 P1-1:
    /// 1. An inconclusive `GET /v1/routes` probe timeout (slow `fabricd` control
    ///    plane) MUST preserve the shared `mh-bb-*` route (`KeepRouteNoRetry`)
    ///    instead of rotating ports underneath sibling bridges.
    /// 2. Concurrent bridge timeouts against the same shared `mh-bb-*` route
    ///    MUST coalesce into a single `GET /v1/routes` UDS probe.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn shared_fabric_route_probe_timeout_preserves_route_and_coalesces_concurrent_probes() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("fabricd-coalesce.sock");
        let uds = UnixListener::bind(&sock_path).unwrap();
        let (uds_stop_tx, mut uds_stop_rx) = watch::channel(false);
        let list_delay_ms = Arc::new(AtomicU64::new(0));
        let list_calls = Arc::new(AtomicUsize::new(0));
        let stored_route_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let srv_delay = Arc::clone(&list_delay_ms);
        let srv_list_calls = Arc::clone(&list_calls);
        let srv_rid = Arc::clone(&stored_route_id);
        let uds_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = uds_stop_rx.changed() => {
                        if *uds_stop_rx.borrow() {
                            break;
                        }
                    }
                    acc = uds.accept() => {
                        let Ok((mut stream, _)) = acc else { break; };
                        let delay_ms = Arc::clone(&srv_delay);
                        let list_calls = Arc::clone(&srv_list_calls);
                        let rid_slot = Arc::clone(&srv_rid);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut chunk = [0u8; 2048];
                            let end = loop {
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p;
                                }
                                let Ok(n) = stream.read(&mut chunk).await else { return; };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                            };
                            let head = std::str::from_utf8(&buf[..end]).unwrap();
                            let mut lines = head.split("\r\n");
                            let mut parts = lines.next().unwrap().split_whitespace();
                            let method = parts.next().unwrap().to_owned();
                            let path = parts.next().unwrap().to_owned();
                            let content_len: usize = lines
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse().ok())
                                .unwrap_or(0);
                            let mut body = buf[end + 4..].to_vec();
                            if body.len() < content_len {
                                let start = body.len();
                                body.resize(content_len, 0);
                                if stream.read_exact(&mut body[start..]).await.is_err() {
                                    return;
                                }
                            } else {
                                body.truncate(content_len);
                            }
                            let (status, resp_bytes) = match (method.as_str(), path.as_str()) {
                                ("GET", "/v1/health") => (
                                    200u16,
                                    serde_json::to_vec(&fabric_client::HealthResponse {
                                        status: "ok".into(),
                                        node_id: "relay-gz-1".into(),
                                        version: "0.3.0-test".into(),
                                        protocol: fabric_client::PROTOCOL_VERSION.into(),
                                        kernel_fastpath: true,
                                        dataplane_name: "linux-udp-batch".into(),
                                        capabilities: Default::default(),
                                        active_businesses: 1,
                                        active_routes: 1,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/businesses/register") => (
                                    200,
                                    serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                        lease_id: "lease-coalesce-1".into(),
                                        ttl_secs: 60,
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/routes/register") => {
                                    let req: RegisterRouteRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    *rid_slot.lock().unwrap() = Some(req.route_id.clone());
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                            route_id: req.route_id,
                                            local_listen_addr: "127.0.0.1:44234".parse().unwrap(),
                                            next_hop_addr: req.target_addr,
                                            effective_chain: vec!["relay-gz-1".into(), req.target_node_id],
                                            kernel_fastpath: true,
                                            direction: req.link_direction,
                                            scope: req.network_scope,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("GET", "/v1/routes") => {
                                    list_calls.fetch_add(1, Ordering::SeqCst);
                                    let d = delay_ms.load(Ordering::SeqCst);
                                    if d > 0 {
                                        tokio::time::sleep(Duration::from_millis(d)).await;
                                    }
                                    let routes = rid_slot
                                        .lock()
                                        .unwrap()
                                        .clone()
                                        .into_iter()
                                        .map(|route_id| serde_json::json!({
                                            "route_id": route_id,
                                            "business_id": RELAY_FABRIC_BUSINESS_ID,
                                            "protocol": "udp",
                                            "target_node_id": RELAY_FABRIC_BACKBONE_TARGET_NODE,
                                            "target_addr": "10.99.0.9:3478",
                                            "local_listen_addr": "127.0.0.1:44234",
                                            "kernel_fastpath": true,
                                            "persistent": false,
                                        }))
                                        .collect::<Vec<_>>();
                                    (
                                        200,
                                        serde_json::to_vec(&serde_json::json!({ "routes": routes }))
                                            .unwrap(),
                                    )
                                }
                                ("DELETE", _) => (200, br#"{"route_id":"x","removed":true}"#.to_vec()),
                                _ => (404, b"{}".to_vec()),
                            };
                            let header = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_bytes.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(&resp_bytes).await;
                        });
                    }
                }
            }
        });

        let target_key = "10.99.0.9:3478".to_string();
        let policy = backbone::LocalBackbonePolicy {
            enabled: true,
            interface: "eth0".into(),
            allowed_cidrs: vec!["10.99.0.0/24".parse().unwrap()],
            overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
        };
        let mut fcfg = FabricClientConfig::for_socket(&sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let fabric_client = FabricClientHandle::detect_and_connect_with_config(fcfg)
            .await
            .expect("connect mock fabricd");
        let (business_policy, desired) = build_relay_fabric_desired(
            &fabric_client,
            Some(&policy),
            std::slice::from_ref(&target_key),
            &[],
            None,
            false,
        )
        .await;
        fabric_client.set_policy(business_policy).await;
        fabric_client.ensure_registered().await.unwrap();
        fabric_client
            .reconcile_managed_routes(&[RELAY_FABRIC_BACKBONE_PREFIX], desired)
            .await
            .unwrap();
        let via_route = fabric_client
            .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
            .expect("shared route registered");

        // 1. Coalesce 8 simultaneous bridge probes into 1 `GET /v1/routes` RPC.
        list_calls.store(0, Ordering::SeqCst);
        list_delay_ms.store(120, Ordering::SeqCst);
        let mut futs = Vec::new();
        for _ in 0..8 {
            let c = fabric_client.clone();
            let r = via_route.clone();
            futs.push(tokio::spawn(async move {
                let err = std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backbone remote leg unanswered",
                );
                classify_fabric_bridge_failure_with_timeout(
                    Some(&c),
                    Some(&r),
                    &err,
                    Duration::from_secs(2),
                )
                .await
            }));
        }
        for f in futs {
            assert_eq!(f.await.unwrap(), FabricBridgeFailureAction::KeepRouteNoRetry);
        }
        assert_eq!(
            list_calls.load(Ordering::SeqCst),
            1,
            "8 simultaneous bridge failures must coalesce into 1 GET /v1/routes probe"
        );

        // 2. Probe timeout (`fabricd` slow > probe_timeout) MUST preserve shared route
        //    (`KeepRouteNoRetry`) instead of invalidating and rotating the UDP port!
        {
            let mut map = shared_route_probes().lock().unwrap();
            map.clear();
        }
        list_delay_ms.store(400, Ordering::SeqCst);
        let err = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "backbone remote leg unanswered",
        );
        let action = classify_fabric_bridge_failure_with_timeout(
            Some(&fabric_client),
            Some(&via_route),
            &err,
            Duration::from_millis(80),
        )
        .await;
        assert_eq!(
            action,
            FabricBridgeFailureAction::KeepRouteNoRetry,
            "inconclusive probe timeout MUST preserve shared mh-bb-* route"
        );
        assert!(
            fabric_client
                .lookup_managed_udp_route_by_target(&[RELAY_FABRIC_BACKBONE_PREFIX], &target_key)
                .is_some(),
            "shared route must stay cached after inconclusive probe timeout"
        );

        fabric_client.shutdown().await;
        uds_stop_tx.send_replace(true);
        let _ = uds_task.await;
    }

    #[tokio::test]
    async fn disconnected_bridge_outcomes_queue_dedup_and_flush_on_attach_ws_sink() {
        let _guard = global_state_test_lock().lock().await;
        {
            let mut st = outcome_delivery().lock().unwrap();
            st.queue.clear();
            if let Some(c) = st.active_cancel.take() {
                c.cancel();
            }
            st.sink_gen = 0;
            st.local_agent_id = None;
        }

        let trial = ObjectId::new();
        let src = ObjectId::new();
        let dst = ObjectId::new();
        let ep: SocketAddr = "198.51.100.77:3478".parse().unwrap();

        // Emit twice while disconnected -> deduplicated to 1 queued entry (`P2-10`).
        emit_bridge_outcome(
            trial,
            42,
            src,
            dst,
            ep,
            meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierPolicyRefused,
        );
        emit_bridge_outcome(
            trial,
            42,
            src,
            dst,
            ep,
            meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierPolicyRefused,
        );
        assert_eq!(outcome_delivery().lock().unwrap().queue.len(), 1);

        // Attach WS sink -> flushed immediately!
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let _sink = attach_ws_sink(Some(src), tx);
        match rx
            .try_recv()
            .expect("queued bridge outcome must flush on attach_ws_sink")
        {
            meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome {
                trial_id,
                generation,
                source_agent_id,
                target_agent_id,
                remote_endpoint,
                reason,
            } => {
                assert_eq!(trial_id, trial);
                assert_eq!(generation, 42);
                assert_eq!(source_agent_id, src);
                assert_eq!(target_agent_id, dst);
                assert_eq!(remote_endpoint, "198.51.100.77:3478");
                assert_eq!(
                    reason,
                    meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierPolicyRefused
                );
            }
            other => panic!("unexpected msg: {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "duplicate outcome must be deduplicated");
        assert!(outcome_delivery().lock().unwrap().queue.is_empty());
    }

    #[tokio::test]
    async fn backpressured_outcomes_preserve_strict_refusal_before_recovery_order() {
        let _guard = global_state_test_lock().lock().await;
        {
            let mut st = outcome_delivery().lock().unwrap();
            st.queue.clear();
            if let Some(c) = st.active_cancel.take() {
                c.cancel();
            }
            st.sink_gen = 0;
            st.local_agent_id = None;
        }

        let src = ObjectId::new();
        let dst = ObjectId::new();
        let ep: SocketAddr = "198.51.100.88:3478".parse().unwrap();

        // Capacity-1 channel saturated by a dummy message so the single drain
        // worker blocks inside `tx.reserve().await` BEFORE popping the refusal.
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome {
            trial_id: ObjectId::new(),
            generation: 1,
            source_agent_id: src,
            target_agent_id: dst,
            remote_endpoint: "198.51.100.1:3478".into(),
            reason: meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::LocalResourceFailed,
        })
        .unwrap();
        let _sink = attach_ws_sink(Some(src), tx);

        // Enqueue older refusal FIRST, yield so worker parks on `tx.reserve()`,
        // then enqueue newer recovery. Recovery MUST NEVER overtake refusal (`Codex R4 F12`).
        emit_bridge_outcome(
            ObjectId::new(),
            2,
            src,
            dst,
            ep,
            meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierPolicyRefused,
        );
        tokio::task::yield_now().await;
        emit_carrier_route_recovered(ep);
        tokio::task::yield_now().await;

        // Drain dummy filler, then verify strict FIFO: refusal -> recovery!
        let _filler = rx.recv().await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("first queued outcome timed out")
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("second queued outcome timed out")
            .unwrap();

        match first {
            meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome {
                reason,
                remote_endpoint,
                ..
            } => {
                assert_eq!(remote_endpoint, "198.51.100.88:3478");
                assert_eq!(
                    reason,
                    meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierPolicyRefused
                );
            }
            other => panic!("expected refusal first, got {other:?}"),
        }
        match second {
            meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome {
                reason,
                remote_endpoint,
                ..
            } => {
                assert_eq!(remote_endpoint, "198.51.100.88:3478");
                assert_eq!(
                    reason,
                    meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierRouteRecovered
                );
            }
            other => panic!("expected recovery second, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn retired_sink_cannot_dequeue_or_deliver_after_sink_replacement() {
        let _guard = global_state_test_lock().lock().await;
        {
            let mut st = outcome_delivery().lock().unwrap();
            st.queue.clear();
            if let Some(c) = st.active_cancel.take() {
                c.cancel();
            }
            st.sink_gen = 0;
            st.local_agent_id = None;
        }

        let src = ObjectId::new();
        let ep: SocketAddr = "198.51.100.99:3478".parse().unwrap();

        // Simulate old worker holding an already-reserved permit on `tx_old`
        // right before sink replacement (`Codex R5 #5 / F12`).
        let (tx_old, mut rx_old) = tokio::sync::mpsc::channel(4);
        let old_guard = attach_ws_sink(Some(src), tx_old.clone());
        let old_gen = old_guard.sink_gen;
        let old_cancel = old_guard.cancel.clone();
        let reserved_old_permit = tx_old.reserve().await.unwrap();

        // Replace sink with new channel BEFORE the retired worker attempts delivery,
        // then enqueue recovery.
        let (tx_new, mut rx_new) = tokio::sync::mpsc::channel(4);
        let _new_guard = attach_ws_sink(Some(src), tx_new);
        emit_carrier_route_recovered(ep);

        // Resumed retired worker MUST refuse delivery under the unified mutex!
        assert!(
            !try_pop_and_deliver_for_sink(old_gen, &old_cancel, reserved_old_permit),
            "retired sink must never pop or deliver after replacement"
        );
        assert!(
            rx_old.try_recv().is_err(),
            "old channel must receive zero messages after replacement"
        );

        // Replacement channel receives the recovery cleanly!
        let delivered = tokio::time::timeout(Duration::from_secs(2), rx_new.recv())
            .await
            .expect("replacement sink timed out delivering recovery")
            .unwrap();
        match delivered {
            meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome {
                reason,
                remote_endpoint,
                ..
            } => {
                assert_eq!(remote_endpoint, "198.51.100.99:3478");
                assert_eq!(
                    reason,
                    meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierRouteRecovered
                );
            }
            other => panic!("unexpected msg on replacement sink: {other:?}"),
        }
    }

    /// HarborFabric 7.4.0 alignment:
    /// 1. Self-IP guard: skips any `backbone_endpoints` IP belonging to the local host /
    ///    `table.local_node_id` (`local_self_ips`, self `fib` entry, or local NIC address) so a
    ///    node like `isvoro-hk` NEVER registers a `manual_override` loopback-to-self `mh-bb-*` route.
    /// 2. Multi-hop `NonNeighborCarrier` resolution: resolves `dst_node_id` from `table.fib[*].dst_ips`
    ///    (normalized IP comparison), binds ONLY to a controller-compiled `hf-b-*` `meshharbor-relay`
    ///    loopback UDP route whose `effective_chain.last() == Some(dst_node_id)` (never picking
    ///    stale `mh-bb-*`, wrong business, TCP, or non-loopback routes), and wires `NativeBridge`
    ///    with `via_fabric = true` over real loopback UDP (zero TCP-over-TCP).
    /// 3. Fail-closed when no controller `hf-b-*` route exists for a `NonNeighborCarrier` peer.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn carrier_non_neighbor_resolves_controller_hf_b_udp_route_and_skips_self_ip() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use orgrelay::{
            bind::BindSecret,
            build_data, client, parse_data,
            session::{Member, Session},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        // 1. Start a real target relay server and a real loopback UDP forwarder emulating
        //    HarborFabric's controller-compiled `hf-b-*` multi-hop `udp_batch` listener.
        let (target_ready_tx, mut target_ready_rx) = watch::channel(None);
        let (target_relay, target_task) = start_listener(0, target_ready_tx).await.unwrap();
        let target_port = target_ready_rx.borrow_and_update().unwrap();
        let target_loopback = SocketAddr::from(([127, 0, 0, 1], target_port));

        let ctrl_front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctrl_listen_addr = ctrl_front.local_addr().unwrap();
        let ctrl_back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctrl_packets = Arc::new(AtomicUsize::new(0));
        let ctrl_packets_srv = Arc::clone(&ctrl_packets);
        let ctrl_proxy_task = tokio::spawn(async move {
            let mut client_peer: Option<SocketAddr> = None;
            let mut b1 = [0u8; 2048];
            let mut b2 = [0u8; 2048];
            loop {
                tokio::select! {
                    r = ctrl_front.recv_from(&mut b1) => {
                        let Ok((n, from)) = r else { break; };
                        client_peer = Some(from);
                        ctrl_packets_srv.fetch_add(1, Ordering::SeqCst);
                        let _ = ctrl_back.send_to(&b1[..n], target_loopback).await;
                    }
                    r = ctrl_back.recv_from(&mut b2) => {
                        let Ok((n, _)) = r else { break; };
                        if let Some(p) = client_peer {
                            ctrl_packets_srv.fetch_add(1, Ordering::SeqCst);
                            let _ = ctrl_front.send_to(&b2[..n], p).await;
                        }
                    }
                }
            }
        });

        let isvoro_table = serde_json::json!({
            "table_configured": true,
            "table": {
                "version": 1,
                "generation": 12,
                "local_node_id": "isvoro-hk",
                "enforcement_mode": "enforce",
                "no_transit": true,
                "backup_only": false,
                "exempt_businesses": [],
                "local_self_ips": ["38.76.210.186"],
                "authorized_neighbors": [
                    {
                        "peer_node_id": "hyonix-hk",
                        "allowed_ips": ["103.131.130.148"],
                        "forbidden_ips": [],
                        "scope": "public_internet"
                    }
                ],
                "fib": {
                    "isvoro-hk": {
                        "dst_node_id": "isvoro-hk",
                        "dst_ips": ["38.76.210.186", "10.200.0.1"]
                    },
                    "hyonix-hk": {
                        "dst_node_id": "hyonix-hk",
                        "dst_ips": ["103.131.130.148"]
                    },
                    "hyonix-la": {
                        "dst_node_id": "hyonix-la",
                        "dst_ips": ["38.240.55.68/32"]
                    },
                    "ruvds-fra": {
                        "dst_node_id": "ruvds-fra",
                        "dst_ips": ["80.64.27.15"]
                    }
                },
                "known_backbone_ips": ["38.240.55.68", "80.64.27.15"]
            }
        });

        let mock = MockCarrierFabricd::start("isvoro-hk", Some((200, isvoro_table))).await;
        {
            let mut foreign = mock.foreign_routes.lock().await;
            // Valid controller-compiled multi-hop UDP route for `hyonix-la`!
            foreign.push(fabric_client::ListedFabricRoute {
                route_id: "hf-b-relay-isvoro-la".into(),
                business_id: RELAY_FABRIC_BUSINESS_ID.into(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: "hyonix-la".into(),
                target_addr: "38.240.55.68:3478".into(),
                local_listen_addr: Some(ctrl_listen_addr),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec![
                    "isvoro-hk".into(),
                    "hyonix-hk".into(),
                    "hyonix-la".into(),
                ],
                dataplane_mode: Some("udp_batch".into()),
            });
            // Decoys for `ruvds-fra` that MUST ALL BE REJECTED:
            // (a) stale locally-registered `mh-bb-*` prefix
            foreign.push(fabric_client::ListedFabricRoute {
                route_id: "mh-bb-stale-fra".into(),
                business_id: RELAY_FABRIC_BUSINESS_ID.into(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: "ruvds-fra".into(),
                target_addr: "80.64.27.15:3478".into(),
                local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 44501))),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec!["isvoro-hk".into(), "hyonix-hk".into(), "ruvds-fra".into()],
                dataplane_mode: Some("udp_batch".into()),
            });
            // (b) wrong business_id
            foreign.push(fabric_client::ListedFabricRoute {
                route_id: "hf-b-vpn-fra".into(),
                business_id: "meshharbor-vpn".into(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: "ruvds-fra".into(),
                target_addr: "80.64.27.15:3478".into(),
                local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 44502))),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec!["isvoro-hk".into(), "ruvds-fra".into()],
                dataplane_mode: Some("udp_batch".into()),
            });
            // (c) wrong protocol (TCP instead of UDP)
            foreign.push(fabric_client::ListedFabricRoute {
                route_id: "hf-b-tcp-fra".into(),
                business_id: RELAY_FABRIC_BUSINESS_ID.into(),
                protocol: fabric_client::L4Protocol::Tcp,
                target_node_id: "ruvds-fra".into(),
                target_addr: "80.64.27.15:3478".into(),
                local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 44503))),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec!["isvoro-hk".into(), "ruvds-fra".into()],
                dataplane_mode: Some("splice".into()),
            });
            // (d) non-loopback listener address
            foreign.push(fabric_client::ListedFabricRoute {
                route_id: "hf-b-nonloop-fra".into(),
                business_id: RELAY_FABRIC_BUSINESS_ID.into(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: "ruvds-fra".into(),
                target_addr: "80.64.27.15:3478".into(),
                local_listen_addr: Some(SocketAddr::from(([10, 0, 0, 5], 44504))),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec!["isvoro-hk".into(), "ruvds-fra".into()],
                dataplane_mode: Some("udp_batch".into()),
            });
            // (e) HFT1 / TCP-trunk / splice dataplane_mode on a UDP route -> MUST BE REJECTED!
            foreign.push(fabric_client::ListedFabricRoute {
                route_id: "hf-b-hft1-fra".into(),
                business_id: RELAY_FABRIC_BUSINESS_ID.into(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: "ruvds-fra".into(),
                target_addr: "80.64.27.15:3478".into(),
                local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 44505))),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec!["isvoro-hk".into(), "ruvds-fra".into()],
                dataplane_mode: Some("multiplexed_trunk".into()),
            });
            foreign.push(fabric_client::ListedFabricRoute {
                route_id: "hf-b-splice-fra".into(),
                business_id: RELAY_FABRIC_BUSINESS_ID.into(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: "ruvds-fra".into(),
                target_addr: "80.64.27.15:3478".into(),
                local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 44506))),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec!["isvoro-hk".into(), "ruvds-fra".into()],
                dataplane_mode: Some("prewarmed_splice".into()),
            });
        }

        let endpoints = [
            "38.76.210.186:3478",   // SELF IP (via local_self_ips + fib[isvoro-hk]) -> MUST SKIP!
            "10.200.0.1:3478",      // SELF IP (via fib[isvoro-hk]) -> MUST SKIP!
            "103.131.130.148:3478", // Authorized neighbor (hyonix-hk) -> register mh-bb-*
            "38.240.55.68:3478",    // NonNeighborCarrier (hyonix-la) -> controller hf-b-* route!
            "80.64.27.15:3478",     // NonNeighborCarrier (ruvds-fra) -> NO valid hf-b-* route -> fail closed!
            "198.51.100.77:3478",   // CustomExternal -> untouched operator freedom
        ];
        let policy = permissive_backbone_policy_for(&endpoints, "eth0");
        let policy_c = policy.clone();
        let eps_vec: Vec<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
        let desired_provider: RelayDesiredSnapshotFn =
            Arc::new(move || (Some(policy_c.clone()), eps_vec.clone(), Vec::new()));

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (source_ready_tx, mut source_ready_rx) = watch::channel(None);
        let (_rec_tx, rec_rx) = watch::channel(0u64);
        let (source_relay, ctrl) = start_listener_with_fabric(
            0,
            source_ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();
        let source_port = source_ready_rx.borrow_and_update().unwrap();
        let source_loopback = SocketAddr::from(([127, 0, 0, 1], source_port));

        // Wait for supervisor to fetch routing table, index `hf-b-relay-isvoro-la`, and reconcile.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ctrl_ready = source_relay
                    .controller_relay_routes
                    .read()
                    .unwrap()
                    .contains_key("hyonix-la");
                let reg_ready = mock
                    .registered_routes
                    .lock()
                    .await
                    .contains_key(&relay_backbone_route_id("103.131.130.148:3478"));
                if ctrl_ready && reg_ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("supervisor must index controller hf-b-* route and reconcile neighbors");

        // Verify self-IPs (`38.76.210.186`, `10.200.0.1`) and non-neighbor peers (`38.240.55.68`,
        // `80.64.27.15`) NEVER registered `mh-bb-*` routes (zero loopback-to-self or manual_override leak).
        {
            let reqs = mock.registered_routes.lock().await;
            let bb_targets: BTreeSet<String> = reqs
                .values()
                .filter(|r| r.route_id.starts_with(RELAY_FABRIC_BACKBONE_PREFIX))
                .map(|r| r.target_addr.clone())
                .collect();
            let expected_bb: BTreeSet<String> =
                ["103.131.130.148:3478", "198.51.100.77:3478"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
            assert_eq!(
                bb_targets, expected_bb,
                "self-IPs and NonNeighborCarrier peers must never emit local mh-bb-* routes"
            );
        }

        // Verify local host interface IP is also rejected by `is_local_self_endpoint` in carrier mode.
        {
            let cp = source_relay.carrier_policy.read().unwrap().clone().unwrap();
            let mut fake_host_ips = std::collections::HashSet::new();
            fake_host_ips.insert("203.0.113.186".parse::<IpAddr>().unwrap());
            assert!(is_local_self_endpoint(
                "203.0.113.186:3478".parse().unwrap(),
                Some(&cp),
                &fake_host_ips,
                Some(3478),
            ));
            assert!(is_local_self_endpoint(
                "[::ffff:38.76.210.186]:3478".parse().unwrap(),
                Some(&cp),
                &std::collections::HashSet::new(),
                Some(3478),
            ));
            // Normalized IPv4-mapped IPv6 lookup resolves `hyonix-la` controller route too!
            let mapped = resolve_controller_multihop_udp_route(
                &source_relay.carrier_policy,
                &source_relay.controller_relay_routes,
                &source_relay.controller_route_tracker,
                "::ffff:38.240.55.68".parse().unwrap(),
            )
            .expect("IPv4-mapped NonNeighborCarrier IP must resolve hf-b-* route");
            assert_eq!(mapped.route.route_id, "hf-b-relay-isvoro-la");
            assert_eq!(mapped.route.local_listen_addr, ctrl_listen_addr);
            assert!(mapped.admission_gen >= 1);

            // `ruvds-fra` decoys must all be ignored (fail closed).
            assert!(
                resolve_controller_multihop_udp_route(
                    &source_relay.carrier_policy,
                    &source_relay.controller_relay_routes,
                    &source_relay.controller_route_tracker,
                    "80.64.27.15".parse().unwrap(),
                )
                .is_none(),
                "stale mh-bb-*, wrong business, TCP, and non-loopback routes must never be picked"
            );
        }

        // 2. Fail-closed check: `install_bridge_for` refuses `ruvds-fra` (`80.64.27.15:3478`)
        //    since no valid controller `hf-b-*` route exists for it.
        install_bridge_for(
            &source_relay,
            meshharbor_remote_control::signaling::RelayBridgeWire {
                trial_id: ObjectId::new(),
                generation: 1,
                source_agent_id: ObjectId::new(),
                target_agent_id: ObjectId::new(),
                local_vni: 99,
                local_generation: 1,
                local_bind_secret: BASE64.encode([1; 32]),
                remote_endpoint: "80.64.27.15:3478".into(),
                remote_vni: 100,
                remote_generation: 1,
                remote_bind_secret: BASE64.encode([2; 32]),
                max_lifetime_secs: 30,
            },
            policy.clone(),
        );
        assert!(
            source_relay.bridges.lock().unwrap().is_empty(),
            "NonNeighborCarrier without a valid controller hf-b-* route must fail closed"
        );

        // 3. End-to-end real UDP bridge for `NonNeighborCarrier` `hyonix-la` (`38.240.55.68:3478`)
        //    wired through controller-compiled `hf-b-relay-isvoro-la` (`via_fabric == true`)!
        for (running, vni, secrets) in [
            (&source_relay, 41, [[11; 32], [12; 32]]),
            (&target_relay, 83, [[21; 32], [22; 32]]),
        ] {
            let now = Instant::now();
            assert!(running.handle.install(Session {
                vni,
                generation: 1,
                members: [
                    Member {
                        wg_public: [1; 32],
                        secret: BindSecret::from_bytes(secrets[0]),
                    },
                    Member {
                        wg_public: [2; 32],
                        secret: BindSecret::from_bytes(secrets[1]),
                    },
                ],
                bound: [None, None],
                max_lifetime: now + Duration::from_secs(30),
                idle_deadline: now + Duration::from_secs(30),
                bind_deadline: now + Duration::from_secs(10),
            }));
        }
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client::bind(
            &a,
            source_loopback,
            41,
            1,
            &BindSecret::from_bytes([11; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        client::bind(
            &b,
            target_loopback,
            83,
            1,
            &BindSecret::from_bytes([22; 32]),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let trial_id = ObjectId::new();
        install_bridge_for(
            &source_relay,
            meshharbor_remote_control::signaling::RelayBridgeWire {
                trial_id,
                generation: 1,
                source_agent_id: ObjectId::new(),
                target_agent_id: ObjectId::new(),
                local_vni: 41,
                local_generation: 1,
                local_bind_secret: BASE64.encode([12; 32]),
                remote_endpoint: "38.240.55.68:3478".into(),
                remote_vni: 83,
                remote_generation: 1,
                remote_bind_secret: BASE64.encode([21; 32]),
                max_lifetime_secs: 30,
            },
            policy,
        );
        {
            let bridges = source_relay.bridges.lock().unwrap();
            let installed = bridges
                .get(&trial_id)
                .expect("NonNeighborCarrier with controller hf-b-* route must install NativeBridge");
            assert!(
                installed.via_fabric.load(Ordering::SeqCst),
                "controller-routed NativeBridge must report via_fabric = true"
            );
        }

        // Send a real datagram from member `a` -> `source_relay` -> `hf-b-relay-isvoro-la` UDP
        // loopback proxy -> `target_relay` -> member `b`!
        let payload = b"multihop-udp-batch-ok";
        let frame = build_data(41, payload);
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut rx_buf = [0u8; 2048];
            loop {
                a.send_to(&frame, source_loopback).await.unwrap();
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_millis(80), b.recv_from(&mut rx_buf)).await
                    && let Some((vni, got)) = parse_data(&rx_buf[..n])
                    && vni == 83
                    && got == payload
                {
                    break;
                }
            }
        })
        .await
        .expect("UDP datagram must traverse controller-compiled hf-b-* loopback listener end-to-end");
        assert!(
            ctrl_packets.load(Ordering::SeqCst) > 0,
            "packets must traverse the controller-compiled hf-b-* loopback UDP socket"
        );

        stop_controller(ctrl).await;
        ctrl_proxy_task.abort();
        target_task.abort();
        let _ = target_task.await;
        mock.stop().await;
    }

    #[test]
    fn index_controller_relay_udp_routes_prefers_udp_batch_and_rejects_tcp_trunks() {
        let mk = |route_id: &str, dst: &str, port: u16, mode: Option<&str>| {
            fabric_client::ListedFabricRoute {
                route_id: route_id.into(),
                business_id: RELAY_FABRIC_BUSINESS_ID.into(),
                protocol: fabric_client::L4Protocol::Udp,
                target_node_id: dst.into(),
                target_addr: "38.240.55.68:3478".into(),
                local_listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], port))),
                kernel_fastpath: true,
                persistent: true,
                effective_chain: vec!["isvoro-hk".into(), dst.into()],
                dataplane_mode: mode.map(str::to_owned),
            }
        };

        // 1. Strict preference: `udp_batch` beats `nft_offload` > `auto`/`None` > `userspace`,
        //    even when the non-preferred route has a lexicographically smaller route_id!
        let routes = vec![
            mk("hf-b-0-userspace", "dst-a", 41001, Some("userspace")),
            mk("hf-b-1-legacy", "dst-a", 41002, None),
            mk("hf-b-2-nft", "dst-a", 41003, Some("nft_offload")),
            mk("hf-b-9-batch", "dst-a", 41004, Some("udp_batch")),
            // `nft_offload` preferred over legacy `None` / `auto` / `userspace`
            mk("hf-b-0-auto", "dst-b", 41005, Some("auto")),
            mk("hf-b-9-nft", "dst-b", 41006, Some("nft_offload")),
            // Legacy fabricd omitting `dataplane_mode` (`None`) stays backward compatible
            mk("hf-b-legacy-only", "dst-legacy", 41007, None),
            // HFT1 TCP trunks, splice, prewarmed_splice, and unknown modes MUST ALL BE REJECTED!
            mk("hf-b-bad-splice", "dst-bad", 41008, Some("splice")),
            mk("hf-b-bad-prewarm", "dst-bad", 41009, Some("prewarmed_splice")),
            mk("hf-b-bad-trunk", "dst-bad", 41010, Some("multiplexed_trunk")),
            mk("hf-b-bad-hft1", "dst-bad", 41011, Some("hft1")),
            mk("hf-b-bad-tcp", "dst-bad", 41012, Some("tcp_trunk")),
        ];

        let indexed = index_controller_relay_udp_routes(&routes);
        assert_eq!(indexed.get("dst-a").unwrap().route_id, "hf-b-9-batch");
        assert_eq!(indexed.get("dst-b").unwrap().route_id, "hf-b-9-nft");
        assert_eq!(
            indexed.get("dst-legacy").unwrap().route_id,
            "hf-b-legacy-only"
        );
        assert!(
            !indexed.contains_key("dst-bad"),
            "TCP/HFT1/splice/trunk dataplane modes must NEVER be admitted for UDP relay bridges"
        );
    }

    /// Regression test for `P1-2`:
    /// When a transient failure evicts a controller-compiled `hf-b-*` route from
    /// `controller_routes_slot`, the supervisor MUST reconcile against the actual
    /// shared slot (not a stale local snapshot) so recovery with the **identical**
    /// `(route_id, local_listen_addr)` re-admits the route AND emits
    /// `CarrierRouteRecovered` — BOTH when `fabricd` momentarily withdraws & restores
    /// the identical listing AND when `fabricd` keeps listing the identical route
    /// (with bounded exponential backoff preventing tight-looping on a dead socket).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn controller_route_eviction_recovers_with_identical_listing_and_emits_recovery() {
        let _guard = global_state_test_lock().lock().await;
        {
            let mut st = outcome_delivery().lock().unwrap();
            st.queue.clear();
            if let Some(c) = st.active_cancel.take() {
                c.cancel();
            }
            st.sink_gen = 0;
            st.local_agent_id = None;
        }
        let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(32);
        let _ws_guard = attach_ws_sink(Some(ObjectId::new()), ws_tx);

        let isvoro_table = serde_json::json!({
            "table_configured": true,
            "table": {
                "version": 1,
                "generation": 15,
                "local_node_id": "isvoro-hk",
                "enforcement_mode": "enforce",
                "no_transit": true,
                "backup_only": false,
                "exempt_businesses": [],
                "local_self_ips": ["38.76.210.186"],
                "authorized_neighbors": [],
                "fib": {
                    "isvoro-hk": {
                        "dst_node_id": "isvoro-hk",
                        "dst_ips": ["38.76.210.186"]
                    },
                    "hyonix-la": {
                        "dst_node_id": "hyonix-la",
                        "dst_ips": ["38.240.55.68/32"]
                    }
                },
                "known_backbone_ips": ["38.240.55.68"]
            }
        });
        let identical_listen = SocketAddr::from(([127, 0, 0, 1], 44777));
        let identical_route = fabric_client::ListedFabricRoute {
            route_id: "hf-b-relay-isvoro-la-identical".into(),
            business_id: RELAY_FABRIC_BUSINESS_ID.into(),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: "hyonix-la".into(),
            target_addr: "38.240.55.68:3478".into(),
            local_listen_addr: Some(identical_listen),
            kernel_fastpath: true,
            persistent: true,
            effective_chain: vec!["isvoro-hk".into(), "hyonix-hk".into(), "hyonix-la".into()],
            dataplane_mode: Some("udp_batch".into()),
        };

        let mock = MockCarrierFabricd::start("isvoro-hk", Some((200, isvoro_table))).await;
        mock.foreign_routes.lock().await.push(identical_route.clone());

        let endpoints = ["38.240.55.68:3478"];
        let policy = permissive_backbone_policy_for(&endpoints, "eth0");
        let policy_c = policy.clone();
        let eps_vec: Vec<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
        let desired_provider: RelayDesiredSnapshotFn =
            Arc::new(move || (Some(policy_c.clone()), eps_vec.clone(), Vec::new()));

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (ready_tx, mut ready_rx) = watch::channel(None);
        let (rec_tx, rec_rx) = watch::channel(0u64);
        let (relay, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();
        // Wait until the local relay listener publishes its bound port before installing bridges.
        tokio::time::timeout(Duration::from_secs(3), async {
            while ready_rx.borrow_and_update().is_none() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("relay listener must publish bound port");
        // Use fast bounded backoff in test so cooldown + exponential backoff are verified quickly.
        {
            let mut tr = relay.controller_route_tracker.lock().unwrap();
            tr.evict_backoff_base = Duration::from_millis(120);
            tr.evict_backoff_max = Duration::from_millis(480);
        }

        let expect_recovery_msg = |msg: meshharbor_remote_control::signaling::ClientMsg| match msg {
            meshharbor_remote_control::signaling::ClientMsg::OverlayRelayBridgeOutcome {
                reason,
                remote_endpoint,
                ..
            } => {
                assert_eq!(remote_endpoint, "38.240.55.68:3478");
                assert_eq!(
                    reason,
                    meshharbor_remote_control::signaling::RelayBridgeOutcomeReason::CarrierRouteRecovered
                );
            }
            other => panic!("expected CarrierRouteRecovered, got {other:?}"),
        };

        // 1. Initial discovery admits `hf-b-relay-isvoro-la-identical` and emits initial recovery.
        let initial_msg = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
            .await
            .expect("initial controller route discovery must emit CarrierRouteRecovered")
            .unwrap();
        expect_recovery_msg(initial_msg);
        assert_eq!(
            relay
                .controller_relay_routes
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| (r.route_id.as_str(), r.local_listen_addr)),
            Some(("hf-b-relay-isvoro-la-identical", identical_listen))
        );

        // 2. Evict route while `fabricd` STILL lists the exact identical `(route_id, listen_addr)`:
        //    - Immediately after eviction, quarantine holds it out (no tight-loop re-admission!).
        //    - After the bounded cooldown (`120ms`), supervisor re-admits the IDENTICAL route
        //      and emits a fresh `CarrierRouteRecovered` notification!
        let gen1 = relay
            .controller_route_tracker
            .lock()
            .unwrap()
            .admission_gen_by_dst
            .get("hyonix-la")
            .copied()
            .expect("initial admission must assign admission_gen");
        let evicted = evict_controller_route(
            &relay.controller_relay_routes,
            &relay.controller_route_tracker,
            "hf-b-relay-isvoro-la-identical",
            identical_listen,
            gen1,
            std::time::Instant::now(),
        );
        assert!(evicted);
        assert!(
            relay.controller_relay_routes.read().unwrap().is_empty(),
            "eviction must clear controller_routes_slot immediately"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            relay.controller_relay_routes.read().unwrap().is_empty(),
            "quarantine backoff must prevent immediate tight-loop re-admission while identical listing never disappeared"
        );

        let recovered_same_listing = tokio::time::timeout(Duration::from_secs(3), ws_rx.recv())
            .await
            .expect("evicted controller route with identical listing must recover after cooldown and emit CarrierRouteRecovered")
            .unwrap();
        expect_recovery_msg(recovered_same_listing);
        assert_eq!(
            relay
                .controller_relay_routes
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| (r.route_id.as_str(), r.local_listen_addr)),
            Some(("hf-b-relay-isvoro-la-identical", identical_listen))
        );

        // 3. Evict a second time AND simulate `fabricd` temporarily withdrawing the route
        //    before re-publishing the IDENTICAL `(route_id, local_listen_addr)`:
        //    - Backoff streak increments (`240ms`) if it had stayed listed,
        //    - Because `fabricd` drops it (`observed_absent = true`) and then restores the
        //      identical listing, supervisor re-admits immediately on reappearance and emits
        //      a fresh `CarrierRouteRecovered`!
        mock.foreign_routes.lock().await.clear();
        let gen2 = relay
            .controller_route_tracker
            .lock()
            .unwrap()
            .admission_gen_by_dst
            .get("hyonix-la")
            .copied()
            .expect("re-admission must assign fresh admission_gen");
        assert!(gen2 > gen1);
        let evicted2 = evict_controller_route(
            &relay.controller_relay_routes,
            &relay.controller_route_tracker,
            "hf-b-relay-isvoro-la-identical",
            identical_listen,
            gen2,
            std::time::Instant::now(),
        );
        assert!(evicted2);
        // Wait for supervisor to observe the route absent from `GET /v1/routes`.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let absent_seen = relay
                    .controller_route_tracker
                    .lock()
                    .unwrap()
                    .evictions
                    .get(&("hf-b-relay-isvoro-la-identical".to_owned(), identical_listen))
                    .is_some_and(|ev| ev.observed_absent && ev.consecutive_evictions == 2);
                if absent_seen {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("supervisor must mark quarantined route observed_absent and preserve backoff streak");

        // Restore the exact identical route and wake reconcile -> immediate re-admission!
        mock.foreign_routes.lock().await.push(identical_route);
        rec_tx.send_modify(|n| *n += 1);
        let recovered_after_absent = tokio::time::timeout(Duration::from_secs(3), ws_rx.recv())
            .await
            .expect("identical controller route reappearing after absence must re-admit and emit CarrierRouteRecovered")
            .unwrap();
        expect_recovery_msg(recovered_after_absent);
        assert_eq!(
            relay
                .controller_relay_routes
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| (r.route_id.as_str(), r.local_listen_addr)),
            Some(("hf-b-relay-isvoro-la-identical", identical_listen))
        );

        stop_controller(ctrl).await;
        mock.stop().await;
    }

    /// Regression test for `P1-R2-6`:
    /// Capture `admission_gen` with the selected controller `hf-b-*` route and fence BOTH
    /// `evict_controller_route` AND `CarrierPolicyRefused` reporting against that generation:
    /// 1. Listener A (`gen=1`) replaced by Listener B (`gen=2`, emitting `CarrierRouteRecovered`):
    ///    stale A failure arrives (both direct failure handler and real in-flight `install_bridge_for`!)
    ///    -> B stays live in `controller_relay_routes` AND `CarrierPolicyRefused` is NOT emitted!
    /// 2. Identical-address replacement (`gen=2` evicted -> re-admitted with identical `(route_id, addr)`
    ///    at `gen=3`): stale `gen=2` failure arrives -> `gen=3` stays live AND `CarrierPolicyRefused`
    ///    is NOT emitted!
    /// 3. Live `gen=3` failure arrives -> DOES evict AND DOES emit `CarrierPolicyRefused`!
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn p1_r2_6_stale_controller_route_failure_fenced_by_admission_gen_never_evicts_or_revokes_replacement() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use meshharbor_remote_control::signaling::{
            ClientMsg, RelayBridgeOutcomeReason, RelayBridgeWire,
        };

        let _guard = global_state_test_lock().lock().await;
        {
            let mut st = outcome_delivery().lock().unwrap();
            st.queue.clear();
            if let Some(c) = st.active_cancel.take() {
                c.cancel();
            }
            st.sink_gen = 0;
            st.local_agent_id = None;
        }

        let local_agent_id = ObjectId::new();
        let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(32);
        let _sink = attach_ws_sink(Some(local_agent_id), ws_tx);

        // Bind a dead/blackholed UDP socket A (never responds to bridge bind) and a
        // replacement listener B on a distinct loopback port.
        let blackhole_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_a = blackhole_a.local_addr().unwrap();
        let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_b = sock_b.local_addr().unwrap();
        assert_ne!(listen_a, listen_b);

        let route_a = fabric_client::ListedFabricRoute {
            route_id: "hf-b-relay-isvoro-la-fenced".into(),
            business_id: RELAY_FABRIC_BUSINESS_ID.into(),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: "hyonix-la".into(),
            target_addr: "38.240.55.68:3478".into(),
            local_listen_addr: Some(listen_a),
            kernel_fastpath: true,
            persistent: true,
            effective_chain: vec!["isvoro-hk".into(), "hyonix-la".into()],
            dataplane_mode: Some("udp_batch".into()),
        };
        let route_b = fabric_client::ListedFabricRoute {
            local_listen_addr: Some(listen_b),
            ..route_a.clone()
        };

        let isvoro_table = serde_json::json!({
            "table_configured": true,
            "table": {
                "version": 1,
                "generation": 21,
                "local_node_id": "isvoro-hk",
                "enforcement_mode": "enforce",
                "no_transit": true,
                "backup_only": false,
                "exempt_businesses": [],
                "local_self_ips": ["38.76.210.186"],
                "authorized_neighbors": [],
                "fib": {
                    "isvoro-hk": {
                        "dst_node_id": "isvoro-hk",
                        "dst_ips": ["38.76.210.186"]
                    },
                    "hyonix-la": {
                        "dst_node_id": "hyonix-la",
                        "dst_ips": ["38.240.55.68/32"]
                    }
                },
                "known_backbone_ips": ["38.240.55.68"]
            }
        });
        let mock = MockCarrierFabricd::start("isvoro-hk", Some((200, isvoro_table))).await;
        mock.foreign_routes.lock().await.push(route_a);

        let endpoints = ["38.240.55.68:3478"];
        let policy = permissive_backbone_policy_for(&endpoints, "eth0");
        let policy_provider = policy.clone();
        let eps_vec: Vec<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
        let desired_provider: RelayDesiredSnapshotFn =
            Arc::new(move || (Some(policy_provider.clone()), eps_vec.clone(), Vec::new()));

        let mut fcfg = FabricClientConfig::for_socket(&mock.sock_path);
        fcfg.business_id = RELAY_FABRIC_BUSINESS_ID.into();
        fcfg.display_name = RELAY_FABRIC_DISPLAY_NAME.into();
        let (ready_tx, mut ready_rx) = watch::channel(None);
        let (rec_tx, rec_rx) = watch::channel(0u64);
        let (relay, ctrl) = start_listener_with_fabric(
            0,
            ready_tx,
            Some(fcfg),
            false,
            rec_rx,
            desired_provider,
        )
        .await
        .unwrap();
        // Wait until the local relay listener publishes its bound port before installing bridges.
        tokio::time::timeout(Duration::from_secs(3), async {
            while ready_rx.borrow_and_update().is_none() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("relay listener must publish bound port");
        {
            let mut tr = relay.controller_route_tracker.lock().unwrap();
            tr.evict_backoff_base = Duration::from_millis(80);
            tr.evict_backoff_max = Duration::from_millis(320);
        }

        async fn recv_for_target(
            rx: &mut tokio::sync::mpsc::Receiver<ClientMsg>,
            wait: Duration,
        ) -> Option<ClientMsg> {
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return None;
                }
                match tokio::time::timeout(rem, rx.recv()).await {
                    Ok(Some(msg)) => {
                        let is_ours = matches!(
                            &msg,
                            ClientMsg::OverlayRelayBridgeOutcome {
                                remote_endpoint,
                                ..
                            } if remote_endpoint == "38.240.55.68:3478"
                        );
                        if is_ours {
                            return Some(msg);
                        }
                    }
                    _ => return None,
                }
            }
        }

        // 1. Wait for initial admission of listener A (`gen=1`) + `CarrierRouteRecovered`.
        let init_msg = recv_for_target(&mut ws_rx, Duration::from_secs(5))
            .await
            .expect("initial admission of A must emit CarrierRouteRecovered");
        assert!(matches!(
            init_msg,
            ClientMsg::OverlayRelayBridgeOutcome {
                reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                ..
            }
        ));
        let selected_a = resolve_controller_multihop_udp_route(
            &relay.carrier_policy,
            &relay.controller_relay_routes,
            &relay.controller_route_tracker,
            "38.240.55.68".parse().unwrap(),
        )
        .expect("listener A must be selected");
        assert_eq!(selected_a.route.local_listen_addr, listen_a);
        assert_eq!(selected_a.admission_gen, 1);

        // Install local session `vni = 11` on `relay` so the LOCAL leg binds cleanly and
        // bridge A's bind stalls ONLY on the remote leg against blackholed listener A!
        {
            use tunnel_core::overlay::orgrelay::{
                bind::BindSecret,
                session::{Member, Session},
            };
            let now = std::time::Instant::now();
            assert!(relay.handle.install(Session {
                vni: 11,
                generation: 1,
                members: [
                    Member {
                        wg_public: [1; 32],
                        secret: BindSecret::from_bytes([3; 32]),
                    },
                    Member {
                        wg_public: [2; 32],
                        secret: BindSecret::from_bytes([5; 32]),
                    },
                ],
                bound: [None, None],
                max_lifetime: now + Duration::from_secs(30),
                idle_deadline: now + Duration::from_secs(30),
                bind_deadline: now + Duration::from_secs(10),
            }));
        }

        // Start a REAL bridge against listener A whose remote leg targets blackholed A;
        // once B replaces A and emits recovery, we close `blackhole_a` so A fails with
        // `ConnectionRefused` -> `InvalidateAndFallback` -> `CarrierPolicyRefused`!
        let trial_a = ObjectId::new();
        install_bridge_for(
            &relay,
            RelayBridgeWire {
                trial_id: trial_a,
                generation: 1,
                source_agent_id: local_agent_id,
                target_agent_id: ObjectId::new(),
                local_vni: 11,
                local_generation: 1,
                local_bind_secret: BASE64.encode([3; 32]),
                remote_endpoint: "38.240.55.68:3478".into(),
                remote_vni: 22,
                remote_generation: 1,
                remote_bind_secret: BASE64.encode([4; 32]),
                max_lifetime_secs: 1,
            },
            policy.clone(),
        );
        assert!(
            relay.bridges.lock().unwrap().contains_key(&trial_a),
            "bridge A must be installed in flight against listener A"
        );

        // Replace listener A with listener B (`gen=2`) BEFORE bridge A's bind fails!
        *mock.foreign_routes.lock().await = vec![route_b.clone()];
        rec_tx.send_modify(|n| *n += 1);
        let rec_b = recv_for_target(&mut ws_rx, Duration::from_secs(5))
            .await
            .expect("replacement listener B must emit CarrierRouteRecovered");
        assert!(matches!(
            rec_b,
            ClientMsg::OverlayRelayBridgeOutcome {
                reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                ..
            }
        ));
        let selected_b_gen2 = resolve_controller_multihop_udp_route(
            &relay.carrier_policy,
            &relay.controller_relay_routes,
            &relay.controller_route_tracker,
            "38.240.55.68".parse().unwrap(),
        )
        .expect("listener B must be live");
        assert_eq!(selected_b_gen2.route.local_listen_addr, listen_b);
        assert!(selected_b_gen2.admission_gen > selected_a.admission_gen);

        // Close blackhole listener A now that B is live and recovered, forcing bridge A's
        // outstanding bind to fail with `ConnectionRefused` -> `CarrierPolicyRefused`.
        drop(blackhole_a);

        // Wait for stale in-flight bridge A to finish failing against closed listener A.
        tokio::time::timeout(Duration::from_secs(8), async {
            while relay.bridges.lock().unwrap().contains_key(&trial_a) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("in-flight bridge A must complete and exit registry");

        // Stale A failure MUST leave B live in `controller_relay_routes` AND MUST NOT emit
        // `CarrierPolicyRefused` (or any revocation) to the controller!
        assert_eq!(
            relay
                .controller_relay_routes
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| r.local_listen_addr),
            Some(listen_b),
            "P1-R2-6: stale listener A failure must leave replacement listener B live"
        );
        if let Some(unexpected) = recv_for_target(&mut ws_rx, Duration::from_millis(150)).await {
            panic!(
                "P1-R2-6: stale listener A failure MUST NOT emit CarrierPolicyRefused after B replaced A, got: {unexpected:?}"
            );
        }

        // Also directly test `report_controller_route_bridge_failure` with stale `selected_a`
        // carrying `CarrierPolicyRefused` -> returns `false`, emits nothing, and leaves B untouched!
        assert!(!report_controller_route_bridge_failure(
            &relay.carrier_policy,
            &relay.controller_relay_routes,
            &relay.controller_route_tracker,
            Some(&selected_a),
            ObjectId::new(),
            1,
            local_agent_id,
            ObjectId::new(),
            "38.240.55.68:3478".parse().unwrap(),
            RelayBridgeOutcomeReason::CarrierPolicyRefused,
            std::time::Instant::now(),
        ));
        assert_eq!(
            relay
                .controller_relay_routes
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| r.local_listen_addr),
            Some(listen_b)
        );
        if let Some(unexpected) = recv_for_target(&mut ws_rx, Duration::from_millis(80)).await {
            panic!("stale selected_a report must not enqueue any outcome, got: {unexpected:?}");
        }

        // 2. Identical-address replacement (`gen=2` -> evicted -> re-admitted at `gen=3`
        //    with the EXACT SAME `(route_id, listen_b)`):
        //    A stale failure from `gen=2` MUST NOT evict `gen=3` and MUST NOT emit `CarrierPolicyRefused`!
        let evicted_gen2 = evict_controller_route(
            &relay.controller_relay_routes,
            &relay.controller_route_tracker,
            &selected_b_gen2.route.route_id,
            listen_b,
            selected_b_gen2.admission_gen,
            std::time::Instant::now(),
        );
        assert!(evicted_gen2);
        let rec_b_gen3 = recv_for_target(&mut ws_rx, Duration::from_secs(3))
            .await
            .expect("identical-address replacement must re-admit and emit CarrierRouteRecovered");
        assert!(matches!(
            rec_b_gen3,
            ClientMsg::OverlayRelayBridgeOutcome {
                reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                ..
            }
        ));
        let selected_b_gen3 = resolve_controller_multihop_udp_route(
            &relay.carrier_policy,
            &relay.controller_relay_routes,
            &relay.controller_route_tracker,
            "38.240.55.68".parse().unwrap(),
        )
        .expect("identical-address gen+1 replacement must be live");
        assert_eq!(selected_b_gen3.route.route_id, selected_b_gen2.route.route_id);
        assert_eq!(selected_b_gen3.route.local_listen_addr, listen_b);
        assert!(selected_b_gen3.admission_gen > selected_b_gen2.admission_gen);

        // Stale `gen=2` failure arrives for the IDENTICAL `(route_id, listen_b)`:
        // MUST be fenced out by `admission_gen`!
        assert!(
            !report_controller_route_bridge_failure(
                &relay.carrier_policy,
                &relay.controller_relay_routes,
                &relay.controller_route_tracker,
                Some(&selected_b_gen2),
                ObjectId::new(),
                2,
                local_agent_id,
                ObjectId::new(),
                "38.240.55.68:3478".parse().unwrap(),
                RelayBridgeOutcomeReason::CarrierPolicyRefused,
                std::time::Instant::now(),
            ),
            "P1-R2-6: stale identical-address gen failure MUST NOT emit CarrierPolicyRefused"
        );
        assert_eq!(
            relay
                .controller_relay_routes
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| r.local_listen_addr),
            Some(listen_b),
            "P1-R2-6: stale identical-address gen failure MUST NOT evict gen+1 replacement"
        );

        // 3. Genuine live `gen=3` failure DOES evict AND DOES publish `CarrierPolicyRefused`!
        let live_trial = ObjectId::new();
        assert!(
            report_controller_route_bridge_failure(
                &relay.carrier_policy,
                &relay.controller_relay_routes,
                &relay.controller_route_tracker,
                Some(&selected_b_gen3),
                live_trial,
                3,
                local_agent_id,
                ObjectId::new(),
                "38.240.55.68:3478".parse().unwrap(),
                RelayBridgeOutcomeReason::CarrierPolicyRefused,
                std::time::Instant::now(),
            ),
            "live admission_gen failure must evict and report CarrierPolicyRefused"
        );
        assert!(
            relay.controller_relay_routes.read().unwrap().is_empty(),
            "live admission_gen failure must clear controller_relay_routes"
        );
        let first_ev = recv_for_target(&mut ws_rx, Duration::from_secs(2))
            .await
            .expect("live gen=3 failure must emit CarrierPolicyRefused");
        assert!(
            matches!(
                first_ev,
                ClientMsg::OverlayRelayBridgeOutcome {
                    trial_id,
                    reason: RelayBridgeOutcomeReason::CarrierPolicyRefused,
                    ..
                } if trial_id == live_trial
            ),
            "live gen=3 failure must enqueue CarrierPolicyRefused BEFORE any subsequent recovery, got: {first_ev:?}"
        );

        drop(sock_b);
        stop_controller(ctrl).await;
        mock.stop().await;
    }

    /// P1-R3-4 regression test:
    /// Prove that eviction + `CarrierPolicyRefused(A)` publication and replacement B
    /// admission + `CarrierRouteRecovered(B)` publication are strictly serialized under
    /// the SAME `controller_route_tracker` lock so:
    /// 1. Even when replacement B attempts admission immediately after A is evicted,
    ///    `CarrierPolicyRefused(A)` is ALWAYS enqueued strictly BEFORE `CarrierRouteRecovered(B)`!
    /// 2. Any delayed post-B failure for A is suppressed and NEVER emits `CarrierPolicyRefused(A)`
    ///    after `CarrierRouteRecovered(B)`!
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn p1_r3_4_controller_failure_publication_is_serialized_with_admission_and_recovery() {
        use meshharbor_remote_control::signaling::{ClientMsg, RelayBridgeOutcomeReason};

        let _guard = global_state_test_lock().lock().await;
        {
            let mut st = outcome_delivery().lock().unwrap();
            st.queue.clear();
            if let Some(c) = st.active_cancel.take() {
                c.cancel();
            }
            st.sink_gen = 0;
            st.local_agent_id = None;
        }

        let local_agent_id = ObjectId::new();
        let target_agent_id = ObjectId::new();
        let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(32);
        let _sink = attach_ws_sink(Some(local_agent_id), ws_tx);

        let remote: SocketAddr = "38.240.55.68:3478".parse().unwrap();
        let listen_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let listen_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();

        let table: FabricCarrierRoutingTable = serde_json::from_value(serde_json::json!({
            "version": 1,
            "generation": 1,
            "local_node_id": "isvoro-hk",
            "enforcement_mode": "enforce",
            "no_transit": true,
            "backup_only": false,
            "exempt_businesses": [],
            "local_self_ips": ["198.51.100.1"],
            "authorized_neighbors": [],
            "fib": {
                "hyonix-la": {
                    "dst_node_id": "hyonix-la",
                    "dst_ips": ["38.240.55.68/32"]
                }
            },
            "known_backbone_ips": ["38.240.55.68"]
        }))
        .expect("carrier routing table fixture must parse");
        let cp = CarrierRoutingPolicy::from_table(&table, RELAY_FABRIC_BUSINESS_ID)
            .expect("carrier policy must parse");
        let carrier_slot: RelayCarrierPolicySlot = Arc::new(RwLock::new(Some(cp.clone())));
        let controller_routes_slot: RelayControllerRoutesSlot =
            Arc::new(RwLock::new(HashMap::new()));
        let tracker: RelayControllerRouteTrackerSlot = Arc::new(Mutex::new(
            ControllerRouteTracker::with_backoff(
                Duration::from_millis(20),
                Duration::from_millis(100),
            ),
        ));
        let bb_endpoints = vec![remote.to_string()];
        let mut last_seen_ctrl_targets = HashMap::new();

        let route_a = fabric_client::ActiveFabricRoute {
            route_id: "hf-b-relay-p1-r3-4-a".into(),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: "hyonix-la".into(),
            target_addr: remote.to_string(),
            local_listen_addr: listen_a,
            kernel_fastpath: true,
        };
        let route_b = fabric_client::ActiveFabricRoute {
            route_id: "hf-b-relay-p1-r3-4-b".into(),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: "hyonix-la".into(),
            target_addr: remote.to_string(),
            local_listen_addr: listen_b,
            kernel_fastpath: true,
        };

        // 1. Admit generation A (`gen=1`) and drain its initial `CarrierRouteRecovered`.
        let t0 = std::time::Instant::now();
        let mut listed_a = HashMap::new();
        listed_a.insert("hyonix-la".to_string(), route_a.clone());
        let res_a = reconcile_controller_routes(
            &controller_routes_slot,
            &tracker,
            listed_a,
            t0,
            t0,
            Some((&cp, &bb_endpoints, &mut last_seen_ctrl_targets)),
        );
        assert!(res_a.changed);
        let init_rec = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("initial admission A must emit recovery")
            .unwrap();
        assert!(matches!(
            init_rec,
            ClientMsg::OverlayRelayBridgeOutcome {
                reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                ..
            }
        ));
        let selected_a = resolve_controller_multihop_udp_route(
            &carrier_slot,
            &controller_routes_slot,
            &tracker,
            remote.ip(),
        )
        .expect("route A must be live");
        assert_eq!(selected_a.route.local_listen_addr, listen_a);

        // 2. Simulate the EXACT Codex R3 counterexample window:
        //    Thread 1 evicts A (`gen=1`) under `tracker` and pauses right before enqueueing
        //    `CarrierPolicyRefused(A)` (still holding `tracker`!). Thread 2 immediately
        //    tries to admit replacement B and publish `CarrierRouteRecovered(B)`.
        //    Because BOTH hold `tracker`, Thread 2 MUST block until `CarrierPolicyRefused(A)`
        //    is enqueued, guaranteeing strict FIFO order: `[Refused(A), Recovered(B)]`!
        let (evicted_tx, evicted_rx) = std::sync::mpsc::channel::<()>();
        let (publish_tx, publish_rx) = std::sync::mpsc::channel::<()>();
        let trial_a = ObjectId::new();
        let routes_t1 = Arc::clone(&controller_routes_slot);
        let tracker_t1 = Arc::clone(&tracker);
        let route_a_id = selected_a.route.route_id.clone();
        let gen_a = selected_a.admission_gen;
        let t1 = std::thread::spawn(move || {
            let now = std::time::Instant::now();
            evict_controller_route_with_hook(
                &routes_t1,
                &tracker_t1,
                &route_a_id,
                listen_a,
                gen_a,
                now,
                move || {
                    let _ = evicted_tx.send(());
                    let _ = publish_rx.recv();
                    emit_bridge_outcome(
                        trial_a,
                        1,
                        local_agent_id,
                        target_agent_id,
                        remote,
                        RelayBridgeOutcomeReason::CarrierPolicyRefused,
                    );
                },
            )
        });
        evicted_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Thread 1 must evict A under tracker lock");

        // A is already evicted from `controller_routes_slot`, yet Thread 1 still holds `tracker`!
        assert!(controller_routes_slot.read().unwrap().is_empty());

        let (admit_b_done_tx, admit_b_done_rx) = std::sync::mpsc::channel::<()>();
        let routes_t2 = Arc::clone(&controller_routes_slot);
        let tracker_t2 = Arc::clone(&tracker);
        let cp_t2 = cp.clone();
        let bb_t2 = bb_endpoints.clone();
        let route_b_t2 = route_b.clone();
        let mut last_seen_t2 = last_seen_ctrl_targets.clone();
        let t2 = std::thread::spawn(move || {
            let now = std::time::Instant::now();
            let mut listed_b = HashMap::new();
            listed_b.insert("hyonix-la".to_string(), route_b_t2);
            let res_b = reconcile_controller_routes(
                &routes_t2,
                &tracker_t2,
                listed_b,
                now,
                now,
                Some((&cp_t2, &bb_t2, &mut last_seen_t2)),
            );
            assert!(res_b.changed);
            let _ = admit_b_done_tx.send(());
        });

        // Replacement B admission + recovery MUST NOT sneak ahead of A's refusal publication!
        assert!(
            admit_b_done_rx
                .recv_timeout(Duration::from_millis(40))
                .is_err(),
            "P1-R3-4: replacement B admission/recovery must serialize behind A's refusal publication"
        );
        assert!(
            ws_rx.try_recv().is_err(),
            "P1-R3-4: CarrierRouteRecovered(B) must NEVER be enqueued before CarrierPolicyRefused(A)"
        );

        // Release Thread 1 -> enqueues `CarrierPolicyRefused(A)`, drops `tracker` ->
        // Thread 2 immediately acquires `tracker`, admits B, enqueues `CarrierRouteRecovered(B)`!
        publish_tx.send(()).unwrap();
        assert!(t1.join().unwrap());
        admit_b_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Thread 2 must admit B once Thread 1 finishes refusal publication");
        t2.join().unwrap();

        let ev1 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("first queued outcome must arrive")
            .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("second queued outcome must arrive")
            .unwrap();
        assert!(
            matches!(
                ev1,
                ClientMsg::OverlayRelayBridgeOutcome {
                    trial_id,
                    reason: RelayBridgeOutcomeReason::CarrierPolicyRefused,
                    ..
                } if trial_id == trial_a
            ),
            "P1-R3-4: Refused(A) MUST strictly precede Recovered(B), got first: {ev1:?}"
        );
        assert!(
            matches!(
                ev2,
                ClientMsg::OverlayRelayBridgeOutcome {
                    reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                    ..
                }
            ),
            "P1-R3-4: Recovered(B) MUST strictly follow Refused(A), got second: {ev2:?}"
        );

        // 3. Any delayed post-B failure for A (e.g. sibling bridge still holding `selected_a`)
        //    is strictly suppressed: B stays live and NO `Refused(A)` is emitted after `Recovered(B)`!
        assert!(
            !report_controller_route_bridge_failure(
                &carrier_slot,
                &controller_routes_slot,
                &tracker,
                Some(&selected_a),
                ObjectId::new(),
                1,
                local_agent_id,
                target_agent_id,
                remote,
                RelayBridgeOutcomeReason::CarrierPolicyRefused,
                std::time::Instant::now(),
            ),
            "P1-R3-4: delayed post-B failure for A must be suppressed"
        );
        assert_eq!(
            controller_routes_slot
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| r.local_listen_addr),
            Some(listen_b),
            "replacement B must remain live after suppressed delayed A failure"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ws_rx.recv())
                .await
                .is_err(),
            "P1-R3-4: NO CarrierPolicyRefused(A) may ever appear after CarrierRouteRecovered(B)"
        );
    }

    /// P1-R3-4 regression test (metadata-free `mh-bb-*` bridge fallback):
    /// 1. Simulate an older managed `mh-bb-*` bridge (`initial_ctrl_route_meta = None`)
    ///    hitting a local transport failure (`ConnectionRefused`) -> direct fallback blocked
    ///    by enforce carrier policy (`CarrierPolicyRefused`) AFTER a controller-compiled
    ///    `hf-b-*` route for `dst_node_id` was admitted and published `CarrierRouteRecovered`:
    ///    assert the stale endpoint-wide `CarrierPolicyRefused` is suppressed, the live
    ///    controller route remains untouched, and ZERO refusal follows `CarrierRouteRecovered`!
    /// 2. When NO controller route is live for `dst_node_id`, assert metadata-free
    ///    `CarrierPolicyRefused` IS published AND strictly serialized under `tracker` ahead
    ///    of any concurrent controller-route admission + `CarrierRouteRecovered`!
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn p1_r3_4_metadata_free_mh_bb_carrier_refusal_suppressed_when_controller_route_live_and_serialized_when_absent()
    {
        use meshharbor_remote_control::signaling::{ClientMsg, RelayBridgeOutcomeReason};

        let _guard = global_state_test_lock().lock().await;
        {
            let mut st = outcome_delivery().lock().unwrap();
            st.queue.clear();
            if let Some(c) = st.active_cancel.take() {
                c.cancel();
            }
            st.sink_gen = 0;
            st.local_agent_id = None;
        }

        let local_agent_id = ObjectId::new();
        let target_agent_id = ObjectId::new();
        let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(32);
        let _sink = attach_ws_sink(Some(local_agent_id), ws_tx);

        let remote: SocketAddr = "38.240.55.68:3478".parse().unwrap();
        let mh_bb_listen: SocketAddr = "127.0.0.1:41010".parse().unwrap();
        let ctrl_listen_a: SocketAddr = "127.0.0.1:41011".parse().unwrap();
        let ctrl_listen_b: SocketAddr = "127.0.0.1:41012".parse().unwrap();

        let table: FabricCarrierRoutingTable = serde_json::from_value(serde_json::json!({
            "version": 1,
            "generation": 1,
            "local_node_id": "isvoro-hk",
            "enforcement_mode": "enforce",
            "no_transit": true,
            "backup_only": false,
            "exempt_businesses": [],
            "local_self_ips": ["198.51.100.1"],
            "authorized_neighbors": [],
            "fib": {
                "hyonix-la": {
                    "dst_node_id": "hyonix-la",
                    "dst_ips": ["38.240.55.68/32"]
                }
            },
            "known_backbone_ips": ["38.240.55.68"]
        }))
        .expect("carrier routing table fixture must parse");
        let cp = CarrierRoutingPolicy::from_table(&table, RELAY_FABRIC_BUSINESS_ID)
            .expect("carrier policy must parse");
        let carrier_slot: RelayCarrierPolicySlot = Arc::new(RwLock::new(Some(cp.clone())));
        let controller_routes_slot: RelayControllerRoutesSlot =
            Arc::new(RwLock::new(HashMap::new()));
        let tracker: RelayControllerRouteTrackerSlot = Arc::new(Mutex::new(
            ControllerRouteTracker::with_backoff(
                Duration::from_millis(20),
                Duration::from_millis(100),
            ),
        ));
        let bb_endpoints = vec![remote.to_string()];
        let mut last_seen_ctrl_targets = HashMap::new();

        // 1. Admit live controller route `hf-b-*` for `hyonix-la` -> publishes `CarrierRouteRecovered`.
        let ctrl_route_a = fabric_client::ActiveFabricRoute {
            route_id: "hf-b-relay-p1-r3-4-live".into(),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: "hyonix-la".into(),
            target_addr: remote.to_string(),
            local_listen_addr: ctrl_listen_a,
            kernel_fastpath: true,
        };
        let t0 = std::time::Instant::now();
        let mut listed_a = HashMap::new();
        listed_a.insert("hyonix-la".to_string(), ctrl_route_a.clone());
        let res_a = reconcile_controller_routes(
            &controller_routes_slot,
            &tracker,
            listed_a,
            t0,
            t0,
            Some((&cp, &bb_endpoints, &mut last_seen_ctrl_targets)),
        );
        assert!(res_a.changed);
        let rec_a = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("controller route admission must publish CarrierRouteRecovered")
            .unwrap();
        assert!(matches!(
            rec_a,
            ClientMsg::OverlayRelayBridgeOutcome {
                reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                ..
            }
        ));

        // 2. Older managed `mh-bb-*` bridge (`initial_ctrl_route_meta = None`) fails on
        //    its stale loopback listener and falls back to direct, hitting carrier policy
        //    enforcement (`CARRIER_POLICY_DIRECT_FORBIDDEN_ERR` -> `CarrierPolicyRefused`).
        let old_mh_bb_route = fabric_client::ActiveFabricRoute {
            route_id: relay_backbone_route_id(&remote.to_string()),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: RELAY_FABRIC_BACKBONE_TARGET_NODE.into(),
            target_addr: remote.to_string(),
            local_listen_addr: mh_bb_listen,
            kernel_fastpath: false,
        };
        let carrier_slot_bridge = Arc::clone(&carrier_slot);
        let failure_reason = run_bridge_with_fabric_fallback(
            || AuthorizedBridgeGrant {
                source_relay_id: local_agent_id.to_hex(),
                target_relay_id: target_agent_id.to_hex(),
                local: BridgeLeg {
                    relay: "127.0.0.1:3478".parse().unwrap(),
                    vni: 1,
                    generation: 1,
                    secret: orgrelay::bind::BindSecret::from_bytes([1u8; 32]),
                },
                remote: BridgeLeg {
                    relay: remote,
                    vni: 2,
                    generation: 1,
                    secret: orgrelay::bind::BindSecret::from_bytes([2u8; 32]),
                },
                lifetime: Duration::from_secs(30),
            },
            remote,
            None,
            Some(old_mh_bb_route),
            move |grant, via| {
                let carrier_slot = Arc::clone(&carrier_slot_bridge);
                async move {
                    if via.is_some() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionRefused,
                            "stale mh-bb-* loopback listener gone",
                        ));
                    }
                    if carrier_blocks_direct(&carrier_slot, grant.remote.relay.ip()) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            CARRIER_POLICY_DIRECT_FORBIDDEN_ERR,
                        ));
                    }
                    Ok::<(), std::io::Error>(())
                }
            },
            |()| async { Ok(()) },
            |()| {},
        )
        .await
        .expect("older mh-bb-* bridge hitting policy-refused direct fallback must fail");
        assert_eq!(
            failure_reason,
            RelayBridgeOutcomeReason::CarrierPolicyRefused
        );

        // Reporting with `initial_ctrl_route_meta = None` MUST revalidate under `tracker`,
        // observe live `ctrl_route_a`, and suppress the stale endpoint-wide refusal!
        let published = report_controller_route_bridge_failure(
            &carrier_slot,
            &controller_routes_slot,
            &tracker,
            None,
            ObjectId::new(),
            1,
            local_agent_id,
            target_agent_id,
            remote,
            failure_reason,
            std::time::Instant::now(),
        );
        assert!(
            !published,
            "P1-R3-4: stale metadata-free CarrierPolicyRefused MUST be suppressed while a live controller route exists"
        );
        assert_eq!(
            controller_routes_slot
                .read()
                .unwrap()
                .get("hyonix-la")
                .map(|r| r.local_listen_addr),
            Some(ctrl_listen_a),
            "live controller route must remain intact after suppressing stale mh-bb-* refusal"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ws_rx.recv())
                .await
                .is_err(),
            "P1-R3-4: stale mh-bb-* CarrierPolicyRefused MUST NEVER follow CarrierRouteRecovered"
        );

        // 2b. Exercise the exact production `prepare_bridge_attempt_via_fabric` guard +
        //     concurrent `prune_prohibited_direct_bridges` while `ctrl_route_a` is live (`P1-R3-4`):
        //     (a) A managed bridge attempting policy-forbidden direct fallback MUST keep
        //         `via_fabric == true` so concurrent carrier pruning never misclassifies it.
        //     (b) Even if a genuine direct bridge (`via_fabric == false`) IS pruned while
        //         `ctrl_route_a` is live, the bridge is terminated immediately while the stale
        //         `CarrierPolicyRefused` outcome is suppressed under `tracker`.
        let managed_via_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fallback_err = prepare_bridge_attempt_via_fabric(
            &carrier_slot,
            remote.ip(),
            false,
            &managed_via_flag,
        )
        .expect_err("forbidden direct fallback must return PermissionDenied");
        assert_eq!(fallback_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            managed_via_flag.load(std::sync::atomic::Ordering::SeqCst),
            "P1-R3-4: forbidden direct fallback must NOT flip via_fabric to false before policy check"
        );

        let bridges_slot: RelayBridgesSlot =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let managed_trial_id = ObjectId::new();
        let direct_trial_id = ObjectId::new();
        bridges_slot.lock().unwrap().insert(
            managed_trial_id,
            NativeBridge {
                generation: 1,
                source_agent_id: local_agent_id,
                target_agent_id,
                remote,
                via_fabric: Arc::clone(&managed_via_flag),
                task: tokio::spawn(std::future::pending::<()>()),
                #[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
                sockets: watch::channel(None).1,
            },
        );
        bridges_slot.lock().unwrap().insert(
            direct_trial_id,
            NativeBridge {
                generation: 1,
                source_agent_id: local_agent_id,
                target_agent_id,
                remote,
                via_fabric: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                task: tokio::spawn(std::future::pending::<()>()),
                #[cfg(all(any(test, feature = "backbone-test-support"), target_os = "linux"))]
                sockets: watch::channel(None).1,
            },
        );
        let pruned_count = prune_prohibited_direct_bridges(
            &bridges_slot,
            &carrier_slot,
            &controller_routes_slot,
            &tracker,
            Some(&cp),
            false,
        );
        assert_eq!(
            pruned_count, 1,
            "P1-R3-4: only the genuine direct bridge is pruned; managed bridge stays untouched"
        );
        assert!(
            bridges_slot.lock().unwrap().contains_key(&managed_trial_id),
            "managed bridge with via_fabric=true must survive concurrent carrier pruning"
        );
        assert!(
            !bridges_slot.lock().unwrap().contains_key(&direct_trial_id),
            "prohibited direct bridge must be terminated immediately"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ws_rx.recv())
                .await
                .is_err(),
            "P1-R3-4: pruning a prohibited direct bridge while a live controller route exists MUST suppress stale CarrierPolicyRefused"
        );
        // Clean up synthetic managed task.
        bridges_slot.lock().unwrap().clear();

        // 3. When NO controller route is live for `hyonix-la`, metadata-free
        //    `CarrierPolicyRefused` IS published AND strictly serialized under `tracker`
        //    ahead of any concurrent controller-route admission + `CarrierRouteRecovered`!
        clear_controller_routes(&controller_routes_slot, &tracker);
        last_seen_ctrl_targets.clear();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let absent_trial = ObjectId::new();
        let carrier_t1 = Arc::clone(&carrier_slot);
        let routes_t1 = Arc::clone(&controller_routes_slot);
        let tracker_t1 = Arc::clone(&tracker);
        let t1 = std::thread::spawn(move || {
            report_controller_route_bridge_failure_with_hook(
                &carrier_t1,
                &routes_t1,
                &tracker_t1,
                None,
                absent_trial,
                2,
                local_agent_id,
                target_agent_id,
                remote,
                RelayBridgeOutcomeReason::CarrierPolicyRefused,
                std::time::Instant::now(),
                move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                },
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Thread 1 must acquire tracker and confirm no live controller route");

        let (admit_done_tx, admit_done_rx) = std::sync::mpsc::channel::<()>();
        let routes_t2 = Arc::clone(&controller_routes_slot);
        let tracker_t2 = Arc::clone(&tracker);
        let cp_t2 = cp.clone();
        let bb_t2 = bb_endpoints.clone();
        let mut last_seen_t2 = last_seen_ctrl_targets.clone();
        let ctrl_route_b = fabric_client::ActiveFabricRoute {
            route_id: "hf-b-relay-p1-r3-4-next".into(),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: "hyonix-la".into(),
            target_addr: remote.to_string(),
            local_listen_addr: ctrl_listen_b,
            kernel_fastpath: true,
        };
        let t2 = std::thread::spawn(move || {
            let now = std::time::Instant::now();
            let mut listed_b = HashMap::new();
            listed_b.insert("hyonix-la".to_string(), ctrl_route_b);
            let res_b = reconcile_controller_routes(
                &routes_t2,
                &tracker_t2,
                listed_b,
                now,
                now,
                Some((&cp_t2, &bb_t2, &mut last_seen_t2)),
            );
            assert!(res_b.changed);
            let _ = admit_done_tx.send(());
        });

        assert!(
            admit_done_rx
                .recv_timeout(Duration::from_millis(40))
                .is_err(),
            "P1-R3-4: concurrent controller route admission must serialize behind metadata-free refusal under tracker"
        );
        assert!(
            ws_rx.try_recv().is_err(),
            "P1-R3-4: CarrierRouteRecovered must NOT sneak ahead of metadata-free CarrierPolicyRefused"
        );

        release_tx.send(()).unwrap();
        assert!(
            t1.join().unwrap(),
            "metadata-free CarrierPolicyRefused must publish when no controller route is live"
        );
        admit_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Thread 2 must admit route B once Thread 1 finishes refusal publication");
        t2.join().unwrap();

        let ev1 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("first outcome must arrive")
            .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("second outcome must arrive")
            .unwrap();
        assert!(
            matches!(
                ev1,
                ClientMsg::OverlayRelayBridgeOutcome {
                    trial_id,
                    reason: RelayBridgeOutcomeReason::CarrierPolicyRefused,
                    ..
                } if trial_id == absent_trial
            ),
            "P1-R3-4: metadata-free CarrierPolicyRefused MUST strictly precede CarrierRouteRecovered, got first: {ev1:?}"
        );
        assert!(
            matches!(
                ev2,
                ClientMsg::OverlayRelayBridgeOutcome {
                    reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                    ..
                }
            ),
            "P1-R3-4: CarrierRouteRecovered MUST strictly follow metadata-free CarrierPolicyRefused, got second: {ev2:?}"
        );

        // 4. Policy-transition serialization (`P1-R3-4` R6): start with an old carrier policy
        //    that has NO FIB mapping for `hyonix-la` (`dst_node_id == None`). A metadata-free
        //    failure acquires `carrier_slot.read()` and holds it through `tracker.lock()`, so a
        //    concurrent supervisor installing the new FIB mapping + admitting a controller route
        //    + emitting `CarrierRouteRecovered` MUST serialize AFTER the refusal rather than
        //    slipping in between policy lookup and tracker acquisition!
        clear_controller_routes(&controller_routes_slot, &tracker);
        last_seen_ctrl_targets.clear();
        let table_without_fib: FabricCarrierRoutingTable = serde_json::from_value(serde_json::json!({
            "local_node_id": "po0-hk",
            "enforcement_mode": "enforce",
            "no_transit": false,
            "neighbors": [],
            "fib": {},
            "default_route": null,
            "known_backbone_ips": [remote.ip().to_string()]
        }))
        .unwrap();
        let old_cp = CarrierRoutingPolicy::from_table(&table_without_fib, RELAY_FABRIC_BUSINESS_ID)
            .expect("old policy without FIB mapping");
        assert_eq!(
            resolve_non_neighbor_carrier_dst_node_id_from(Some(&old_cp), remote.ip()),
            None,
            "precondition: old policy has no FIB mapping for remote"
        );
        *carrier_slot.write().unwrap() = Some(old_cp);

        let (p_entered_tx, p_entered_rx) = std::sync::mpsc::channel::<()>();
        let (p_release_tx, p_release_rx) = std::sync::mpsc::channel::<()>();
        let policy_race_trial = ObjectId::new();
        let carrier_p1 = Arc::clone(&carrier_slot);
        let routes_p1 = Arc::clone(&controller_routes_slot);
        let tracker_p1 = Arc::clone(&tracker);
        let p1 = std::thread::spawn(move || {
            report_controller_route_bridge_failure_with_hook(
                &carrier_p1,
                &routes_p1,
                &tracker_p1,
                None,
                policy_race_trial,
                3,
                local_agent_id,
                target_agent_id,
                remote,
                RelayBridgeOutcomeReason::CarrierPolicyRefused,
                std::time::Instant::now(),
                move || {
                    let _ = p_entered_tx.send(());
                    let _ = p_release_rx.recv();
                },
            )
        });
        p_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Thread 1 must acquire carrier_slot.read() + tracker.lock() under old policy");

        let (p_admit_done_tx, p_admit_done_rx) = std::sync::mpsc::channel::<()>();
        let carrier_p2 = Arc::clone(&carrier_slot);
        let routes_p2 = Arc::clone(&controller_routes_slot);
        let tracker_p2 = Arc::clone(&tracker);
        let cp_p2 = cp.clone();
        let bb_p2 = bb_endpoints.clone();
        let mut last_seen_p2 = last_seen_ctrl_targets.clone();
        let ctrl_route_c = fabric_client::ActiveFabricRoute {
            route_id: "hf-b-relay-p1-r3-4-policy-trans".into(),
            protocol: fabric_client::L4Protocol::Udp,
            target_node_id: "hyonix-la".into(),
            target_addr: remote.to_string(),
            local_listen_addr: ctrl_listen_b,
            kernel_fastpath: true,
        };
        let p2 = std::thread::spawn(move || {
            // Supervisor installs new FIB-mapped policy, then reconciles controller routes.
            *carrier_p2.write().unwrap() = Some(cp_p2.clone());
            let now = std::time::Instant::now();
            let mut listed_c = HashMap::new();
            listed_c.insert("hyonix-la".to_string(), ctrl_route_c);
            let res_c = reconcile_controller_routes(
                &routes_p2,
                &tracker_p2,
                listed_c,
                now,
                now,
                Some((&cp_p2, &bb_p2, &mut last_seen_p2)),
            );
            assert!(res_c.changed);
            let _ = p_admit_done_tx.send(());
        });

        assert!(
            p_admit_done_rx
                .recv_timeout(Duration::from_millis(40))
                .is_err(),
            "P1-R3-4 R6: policy transition + route recovery must serialize behind metadata-free refusal under tracker"
        );
        assert!(
            ws_rx.try_recv().is_err(),
            "P1-R3-4 R6: CarrierRouteRecovered must not overtake metadata-free CarrierPolicyRefused during policy transition"
        );

        p_release_tx.send(()).unwrap();
        assert!(p1.join().unwrap());
        p_admit_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Thread 2 must finish policy transition + recovery after Thread 1 releases tracker");
        p2.join().unwrap();

        let pev1 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("first policy-transition outcome must arrive")
            .unwrap();
        let pev2 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
            .await
            .expect("second policy-transition outcome must arrive")
            .unwrap();
        assert!(
            matches!(
                pev1,
                ClientMsg::OverlayRelayBridgeOutcome {
                    trial_id,
                    reason: RelayBridgeOutcomeReason::CarrierPolicyRefused,
                    ..
                } if trial_id == policy_race_trial
            ),
            "P1-R3-4 R6: CarrierPolicyRefused MUST strictly precede CarrierRouteRecovered on policy transition, got first: {pev1:?}"
        );
        assert!(
            matches!(
                pev2,
                ClientMsg::OverlayRelayBridgeOutcome {
                    reason: RelayBridgeOutcomeReason::CarrierRouteRecovered,
                    ..
                }
            ),
            "P1-R3-4 R6: CarrierRouteRecovered MUST strictly follow CarrierPolicyRefused on policy transition, got second: {pev2:?}"
        );
    }
}

#[cfg(all(feature = "backbone-test-support", target_os = "linux"))]
#[doc(hidden)]
pub mod backbone_test_support {
    use super::*;
    use std::{
        io,
        net::{IpAddr, SocketAddr},
        time::Duration,
    };
    pub use tunnel_core::localapi::{
        ConnectionType, OverlayView, PathTrialEvent, PathTrialPhase, PathTrialStatus,
    };
    pub use tunnel_core::overlay::netstack::{Netstack, NetstackHandle};
    pub use tunnel_core::overlay::orgrelay::{
        bind::BindSecret,
        build_data,
        client::{OrgRelayConn, bind as bind_member},
        parse_data, prober,
    };
    pub use tunnel_core::overlay::runtime::{
        OverlayEvent, OverlayRuntime, RelayProbeUpdates, TunFactory,
    };
    pub use tunnel_core::overlay::tun::TunIo;
    pub use tunnel_core::overlay::wg::{Carrier, WgDevice};
    pub use tunnel_core::overlay::{
        WgKeypair,
        runtime::{PathTrialTestHarness, PathTrialTestSnapshot},
    };
    pub struct NativeRelay {
        running: Running,
        task: tokio::task::JoinHandle<()>,
        interface: String,
        ip: IpAddr,
    }
    impl Drop for NativeRelay {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    impl NativeRelay {
        pub async fn start() -> io::Result<Self> {
            let overlay: ipnet::IpNet = "100.64.0.0/10".parse().unwrap();
            let (interface, ip) = if_addrs::get_if_addrs()?
                .into_iter()
                .map(|i| {
                    let ip = i.ip();
                    (i.name, ip)
                })
                .find(|(name, ip)| {
                    ip.is_ipv4()
                        && backbone::LocalBackbonePolicy {
                            enabled: true,
                            interface: name.clone(),
                            allowed_cidrs: vec![format!("{ip}/32").parse().unwrap()],
                            overlay_cidrs: vec![overlay],
                        }
                        .permits(SocketAddr::new(*ip, 1))
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "no production-permitted native fixture NIC",
                    )
                })?;
            let (tx, _) = watch::channel(None);
            let (running, task) = start_listener(0, tx).await?;
            Ok(Self {
                running,
                task,
                interface,
                ip,
            })
        }
        pub fn endpoint(&self) -> SocketAddr {
            SocketAddr::from(([127, 0, 0, 1], self.port()))
        }
        pub fn underlay_endpoint(&self) -> SocketAddr {
            SocketAddr::new(self.ip, self.port())
        }
        /// Kill the actual listener and prove it released its bound UDP port.
        pub async fn stop_listener(&mut self) -> io::Result<u16> {
            let port = self.port();
            self.task.abort();
            if let Err(error) = (&mut self.task).await
                && !error.is_cancelled()
            {
                return Err(io::Error::other(error));
            }
            if self.running.readiness.borrow().is_some() {
                return Err(io::Error::other("stopped listener still ready"));
            }
            let released = tokio::net::UdpSocket::bind(("0.0.0.0", port)).await?;
            drop(released);
            Ok(port)
        }
        /// Rejoin on the same endpoint with fresh session and bridge state.
        pub async fn restart_listener(&mut self, port: u16) -> io::Result<()> {
            let original = self
                .running
                .listening
                .parse::<SocketAddr>()
                .map_err(io::Error::other)?
                .port();
            if !self.task.is_finished()
                || self.running.readiness.borrow().is_some()
                || port != original
            {
                return Err(io::Error::other(
                    "restart requires the stopped original listener",
                ));
            }
            let (tx, _) = watch::channel(None);
            let (running, task) = start_listener(port, tx).await?;
            self.running = running;
            self.task = task;
            Ok(())
        }
        pub fn port(&self) -> u16 {
            self.running
                .readiness
                .borrow()
                .expect("listener remains ready")
        }
        pub fn policy_to(&self, target: &Self) -> backbone::LocalBackbonePolicy {
            backbone::LocalBackbonePolicy {
                enabled: true,
                interface: self.interface.clone(),
                allowed_cidrs: vec![format!("{}/32", target.ip).parse().unwrap()],
                overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
            }
        }
        pub fn session_counts(&self) -> RelayCounts {
            self.running.stats.snapshot()
        }
        pub fn watch_rejected_wg_data(&self, source: SocketAddr, vni: u32, wg_len: usize) {
            self.running
                .stats
                .fixture_watch_rejected_data(source, vni, wg_len);
        }
        pub fn rejected_wg_data_count(&self) -> u64 {
            self.running.stats.fixture_rejected_data_count()
        }
        // One fixture snapshot couples the lifetime watch with its current sockets.
        #[allow(clippy::type_complexity)]
        pub fn bridge_evidence(
            &self,
            id: ObjectId,
            generation: u64,
        ) -> io::Result<(watch::Receiver<Option<[SocketAddr; 2]>>, [SocketAddr; 2])> {
            let entries = self.running.bridges.lock().unwrap();
            let entry = entries
                .get(&id)
                .ok_or_else(|| io::Error::other("bridge missing"))?;
            if entry.generation != generation {
                return Err(io::Error::other("bridge generation mismatch"));
            }
            let evidence = entry.sockets.clone();
            let sockets = (*evidence.borrow())
                .ok_or_else(|| io::Error::other("bridge sockets not active"))?;
            Ok((evidence, sockets))
        }
        pub async fn assert_bridge_retired(
            &self,
            id: ObjectId,
            mut evidence: watch::Receiver<Option<[SocketAddr; 2]>>,
            sockets: [SocketAddr; 2],
        ) -> io::Result<()> {
            if self.running.bridges.lock().unwrap().contains_key(&id) {
                return Err(io::Error::other("bridge remains registered"));
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while evidence.borrow_and_update().is_some() {
                    if evidence.changed().await.is_err() {
                        break;
                    }
                }
                for addr in sockets {
                    loop {
                        if tokio::net::UdpSocket::bind(addr).await.is_ok() {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                }
            })
            .await
            .map_err(|_| io::Error::other("bridge sockets did not close"))?;
            Ok(())
        }
        pub fn serve(
            &self,
            msg: meshharbor_remote_control::signaling::ServerMsg,
            policy: Option<backbone::LocalBackbonePolicy>,
        ) {
            use meshharbor_remote_control::signaling::ServerMsg;
            match msg {
                ServerMsg::OverlayRelayServe {
                    vni,
                    generation,
                    members,
                    bind_secs,
                    idle_secs,
                    max_lifetime_secs,
                } => install_session_for(
                    &self.running.handle,
                    vni,
                    generation,
                    &members,
                    bind_secs,
                    idle_secs,
                    max_lifetime_secs,
                ),
                ServerMsg::OverlayRelayBridgeServe { bridge } => {
                    install_bridge_for(&self.running, bridge, policy.expect("local native policy"))
                }
                ServerMsg::OverlayRelayBridgeRevoke {
                    trial_id,
                    generation,
                } => revoke_bridge_for(&self.running, trial_id, generation),
                ServerMsg::OverlayRelayRevoke { vni, scope } => {
                    assert!(scope.peer_node_id.is_none());
                    self.running.handle.revoke(vni, scope.generation);
                }
                _ => panic!("unexpected native fixture control frame"),
            }
        }
        pub async fn fail_owned_bridge(&self, id: ObjectId, generation: u64) -> io::Result<()> {
            let mut evidence = {
                let entries = self.running.bridges.lock().unwrap();
                let entry = entries.get(&id).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "expected live task-owned bridge")
                })?;
                if entry.generation != generation {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "wrong generation",
                    ));
                }
                entry.sockets.clone()
            };
            let sockets = (*evidence.borrow())
                .ok_or_else(|| io::Error::other("bridge must actually be running before fault"))?;
            revoke_bridge_for(&self.running, id, generation);
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if evidence.borrow_and_update().is_none() {
                        break;
                    }
                    let _ = evidence.changed().await;
                }
            })
            .await
            .map_err(|_| io::Error::other("bridge fault did not retire actual sockets"))?;
            for addr in sockets {
                tokio::time::timeout(Duration::from_secs(2), async {
                    loop {
                        if let Ok(sock) = tokio::net::UdpSocket::bind(addr).await {
                            drop(sock);
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .map_err(|_| io::Error::other("bridge socket still in use"))?;
            }
            Ok(())
        }
        pub async fn probe_healthy(&self) -> io::Result<()> {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            let frame = orgrelay::build_probe(1, &[0x55; orgrelay::PROBE_TOKEN_LEN]);
            sock.send_to(&frame, self.endpoint()).await?;
            let mut bytes = [0u8; 256];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut bytes))
                .await
                .map_err(|_| io::Error::other("listener probe timed out"))??;
            if bytes[..n] != frame {
                return Err(io::Error::other("listener echo mismatch"));
            }
            Ok(())
        }
    }
}
