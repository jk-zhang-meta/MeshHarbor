// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! FR-128 / FR-134 — this device as its zone's management entry, and the device side of asking one.
//!
//! An entry is a TCP listener on the gateway's entry port (default `18443`, configurable via
//! `management_entry_port`, or `0` to opt out). A non-gateway never binds the port: the listener
//! starts live when the centre sends a non-empty `rc:agent.management_entry` key and stops live
//! when the centre sends an empty key or the daemon shuts down. A connection that starts with
//! `MHE1 ` asks for an attestation: one line in, one line out (a token naming the address the
//! request came from, signed with the key the centre gave this gateway), then closed. Any other
//! connection is forwarded, unread, to this device's own centre (the host and port of its
//! `server_url`): the device inside runs TLS with the centre, so the entry sees ciphertext only,
//! and the destination never comes from a message.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use meshharbor_remote_control::management_entry as me;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tracing::{debug, info, warn};

use crate::vpn::fabric_client::{
    self, EligibleLink, FabricBusinessPolicy, FabricClientConfig, FabricClientHandle,
    LinkDirection, NetworkScope, RegisterRouteRequest, RouteDataplaneMode, TrafficClass,
};

/// Connections forwarded at once.
const MAX_CONNS: usize = 1024;
/// Connections at once from one source address.
const MAX_PER_SOURCE: usize = 32;
/// The upstream connect to the centre.
const UPSTREAM_CONNECT: Duration = Duration::from_secs(10);
/// A forwarded connection with no byte either way for this long is closed (the control
/// socket pings every 25 s).
const IDLE: Duration = Duration::from_secs(180);
/// A client must send its first byte within this.
const FIRST_BYTE: Duration = Duration::from_secs(10);

static PORT: AtomicU16 = AtomicU16::new(0);
/// `(this entry's agent id, key)`, from `rc:agent.management_entry`.
static KEY: RwLock<Option<(String, Vec<u8>)>> = RwLock::new(None);
/// Live listener stop signal (`Some(tx)` while a listener task is bound and accepting).
static STOP_TX: Mutex<Option<watch::Sender<bool>>> = Mutex::new(None);
/// Active `serve` task handle so restarts await definitive `fabricd` route teardown before re-registering.
static SERVE_TASK: Mutex<Option<tokio::task::JoinHandle<()>>> = Mutex::new(None);
/// Serializes `ensure_started_with_key` listener lifecycle transitions so concurrent starts/restarts
/// never overlap `DELETE` and `POST` for the same deterministic management route ID.
static LIFECYCLE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Business identifier registered with local `fabricd` for management-entry centre TLS forwarding.
const MGMT_ENTRY_FABRIC_BUSINESS_ID: &str = "meshharbor-mgmt-entry";
/// Human-readable display name registered with local `fabricd`.
const MGMT_ENTRY_FABRIC_DISPLAY_NAME: &str = "MeshHarbor Management Entry";
/// Logical peer identifier for this device's centre upstream in `fabricd` reachability policy.
const MGMT_ENTRY_FABRIC_TARGET_NODE: &str = "meshharbor-centre";
/// Initial backoff when retrying `fabricd` discovery/registration after an unavailable startup.
const FABRIC_RETRY_BASE: Duration = Duration::from_secs(2);
/// Maximum backoff when retrying `fabricd` discovery/registration.
const FABRIC_RETRY_MAX: Duration = Duration::from_secs(30);
/// Periodic interval for refreshing `ctl_dns::resolve(upstream)` against the registered `fabricd` target.
const FABRIC_DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Broadcasts `listening_port()` changes so the signaling heartbeat re-announces caps immediately.
static PORT_WATCH: OnceLock<watch::Sender<Option<u16>>> = OnceLock::new();
/// Wakes a primary control socket currently on last-resort direct when a fresh push brings a
/// reachable zone entry online.
static ENTRY_BACK_WAKE: OnceLock<tokio::sync::Notify> = OnceLock::new();

fn port_watch() -> &'static watch::Sender<Option<u16>> {
    PORT_WATCH.get_or_init(|| watch::channel(None).0)
}

/// Shared wake handle notified when an immediate background probe finds a reachable zone entry.
pub fn entry_back_notify() -> &'static tokio::sync::Notify {
    ENTRY_BACK_WAKE.get_or_init(tokio::sync::Notify::new)
}

/// Subscribe to live changes of [`listening_port`].
pub fn subscribe_port_changes() -> watch::Receiver<Option<u16>> {
    port_watch().subscribe()
}

/// The port the entry listens on, once bound.
pub fn listening_port() -> Option<u16> {
    match PORT.load(Ordering::Relaxed) {
        0 => None,
        p => Some(p),
    }
}

/// The TCP port this device would bind if the centre designates it a zone gateway.
/// `None` if `MESHHARBORD_MANAGEMENT_ENTRIES=0`, `protected = true`, or `management_entry_port = 0`.
pub fn allowed_port(cfg: &meshharbor_node_core::config::AgentConfig) -> Option<u16> {
    if meshharbor_node_core::management_path::disabled() {
        return None;
    }
    cfg.management_entry_port_allowed()
}

/// The centre made this device an entry: the key it signs attestations with.
pub fn set_key(entry_id_hex: &str, key: Vec<u8>) {
    *KEY.write().unwrap_or_else(|e| e.into_inner()) = Some((entry_id_hex.to_string(), key));
}

fn key() -> Option<(String, Vec<u8>)> {
    KEY.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// FR-134 — called once at daemon startup. Does NOT bind a TCP listener: a non-gateway never
/// listens, and a zone gateway binds live when the centre delivers its entry key. Logs only when
/// the owner opted out or `protected` is active so operators can see why an entry will not bind.
pub fn maybe_note_startup(cfg: &meshharbor_node_core::config::AgentConfig) {
    if meshharbor_node_core::management_path::disabled() {
        info!("management entry: disabled by MESHHARBORD_MANAGEMENT_ENTRIES=0");
    } else if cfg.protected {
        info!("management entry: will not serve while this device is protected");
    } else if cfg.management_entry_port == Some(0) {
        info!("management entry: switched off by owner (management_entry_port = 0)");
    }
}

/// FR-134 — start (or refresh the key of) the live management entry listener when the centre
/// designates this device a zone gateway. Idempotent while already listening on the allowed port.
/// Returns the bound port, or `None` if refused or bind failed.
pub async fn ensure_started_with_key(
    cfg: &meshharbor_node_core::config::AgentConfig,
    new_key: Vec<u8>,
) -> Option<u16> {
    let _lifecycle = LIFECYCLE_LOCK.lock().await;
    let Some(port) = allowed_port(cfg) else {
        stop();
        if cfg.protected {
            warn!("management entry: refused, this device is protected");
        } else if cfg.management_entry_port == Some(0) {
            info!("management entry: refused, switched off by owner (management_entry_port = 0)");
        }
        return None;
    };
    set_key(&cfg.agent_id, new_key);
    if listening_port() == Some(port) {
        return Some(port);
    }
    stop_listener_only();
    // Await definitive completion of the prior listener task (including its bounded `fabricd`
    // route teardown) BEFORE spawning the replacement so an old `DELETE` can NEVER delete the
    // replacement listener's deterministic route!
    let prev_task = SERVE_TASK.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(handle) = prev_task {
        let _ = handle.await;
    }
    let Some((host, centre_port)) = centre_of(&cfg.server_url) else {
        warn!(server_url = %cfg.server_url, "management entry: no centre host in server_url, not started");
        return None;
    };
    let listener = match bind(port).await {
        Ok(l) => l,
        Err(e) => {
            warn!(port, %e, "management entry: bind failed, not started");
            return None;
        }
    };
    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let (stop_tx, stop_rx) = watch::channel(false);
    *STOP_TX.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop_tx);
    PORT.store(bound_port, Ordering::Relaxed);
    let _ = port_watch().send(Some(bound_port));
    info!(
        port = bound_port,
        centre = %host,
        "management entry: listening; forwards only to this device's centre"
    );
    let upstream = tunnel_core::ctl_dns::hostport(&host, centre_port);
    let handle = tokio::spawn(serve(listener, upstream, stop_rx));
    *SERVE_TASK.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    Some(bound_port)
}

fn stop_listener_only() {
    if let Some(tx) = STOP_TX.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = tx.send(true);
    }
    if PORT.swap(0, Ordering::Relaxed) != 0 {
        let _ = port_watch().send(None);
    }
}

/// FR-134 — stop the management entry listener and drop its attestation key (e.g. when the
/// centre demotes this device from zone gateway or the daemon shuts down).
pub fn stop() {
    *KEY.write().unwrap_or_else(|e| e.into_inner()) = None;
    let was_listening = PORT.load(Ordering::Relaxed) != 0;
    stop_listener_only();
    if was_listening {
        info!("management entry: listener stopped");
    }
}

/// `[::]` (both families where the host allows), else `0.0.0.0`.
async fn bind(port: u16) -> std::io::Result<TcpListener> {
    match TcpListener::bind(("::", port)).await {
        Ok(l) => Ok(l),
        Err(_) => TcpListener::bind(("0.0.0.0", port)).await,
    }
}

/// Host and port of the centre named by `server_url`.
fn centre_of(server_url: &str) -> Option<(String, u16)> {
    let u = reqwest::Url::parse(server_url).ok()?;
    let host = u.host_str()?.trim_matches(['[', ']']).to_string();
    let port = u.port_or_known_default()?;
    Some((host, port))
}

/// An IPv4 client on a dual-stack socket arrives as `::ffff:a.b.c.d`; the centre compares
/// addresses in their plain form.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

struct SourceSlot {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = c.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                c.remove(&self.ip);
            }
        }
    }
}

#[derive(Clone)]
struct MgmtEntryFabric {
    client: FabricClientHandle,
    route_id: String,
    target_addr: String,
}

type MgmtEntryFabricSlot = Arc<RwLock<Option<MgmtEntryFabric>>>;

/// Deterministic, path-safe `fabricd` route identifier (`mgmt-entry-<sha256_hex_12>`)
/// strictly satisfying [`fabric_client::is_valid_route_id`].
fn mgmt_entry_route_id(upstream: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mgmt-entry\0");
    hasher.update(upstream.as_bytes());
    let digest = hasher.finalize();
    let id = format!("mgmt-entry-{}", hex::encode(&digest[..6]));
    debug_assert!(fabric_client::is_valid_route_id(&id));
    id
}

fn canonical_sock_addr(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical(sa.ip()), sa.port())
}

/// Returns `true` when the resolved centre endpoint is already a local loopback
/// listener (e.g. `127.0.0.2:443` / `127.0.0.3:443` owned directly by HarborFabric
/// `meshharbor-control` or a local socket proxy), so registering an extra
/// `mgmt-entry-*` loopback-to-loopback splice route in `fabricd` is redundant.
fn centre_uses_direct_loopback(centre_addr: SocketAddr) -> bool {
    canonical(centre_addr.ip()).is_loopback()
}

fn infer_sock_network_scope(sa: SocketAddr) -> NetworkScope {
    let is_private = match canonical(sa.ip()) {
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

fn default_mgmt_entry_fabric_config() -> Option<FabricClientConfig> {
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
    #[cfg(target_os = "linux")]
    {
        let mut cfg = FabricClientConfig::from_env();
        cfg.business_id = MGMT_ENTRY_FABRIC_BUSINESS_ID.to_owned();
        cfg.display_name = MGMT_ENTRY_FABRIC_DISPLAY_NAME.to_owned();
        Some(cfg)
    }
}

/// Resolve `upstream` strictly through MeshHarbor's `ctl_dns` cache (honouring `ctl_dns::remember`
/// and bootstrap overrides!) so `fabricd` dials the exact canonical `SocketAddr` rather than
/// falling back to potentially poisoned OS DNS.
///
/// Returns `None` when `upstream` resolves to multiple distinct candidate addresses so
/// [`forward`] preserves full multi-address failover instead of pinning to a single unreachable IP.
async fn resolve_canonical_centre_addr(upstream: &str) -> Option<SocketAddr> {
    if let Ok(sa) = upstream.trim().parse::<SocketAddr>() {
        return Some(canonical_sock_addr(sa));
    }
    let mut addrs: Vec<SocketAddr> = tunnel_core::ctl_dns::resolve(upstream)
        .await
        .into_iter()
        .map(canonical_sock_addr)
        .collect();
    addrs.dedup();
    if addrs.len() != 1 {
        if addrs.len() > 1 {
            debug!(
                %upstream,
                candidate_count = addrs.len(),
                "management entry: multi-address centre resolved; preserving direct failover path instead of single-target fabricd route"
            );
        }
        return None;
    }
    addrs.into_iter().next()
}

async fn apply_mgmt_entry_fabric_target(
    client: &FabricClientHandle,
    route_id: &str,
    centre_addr: SocketAddr,
) -> Result<fabric_client::RegisterRouteResponse, fabric_client::FabricClientError> {
    let source_node = {
        let node = client.health().node_id.trim();
        if node.is_empty() {
            "mgmt-entry-local".to_owned()
        } else {
            node.to_owned()
        }
    };
    let target_str = centre_addr.to_string();
    let scope = infer_sock_network_scope(centre_addr);

    client
        .set_policy(FabricBusinessPolicy {
            allowed_targets: vec![target_str.clone()],
            allowed_peers: vec![MGMT_ENTRY_FABRIC_TARGET_NODE.to_owned()],
            eligible_links: vec![EligibleLink {
                from_node: source_node.clone(),
                to_node: MGMT_ENTRY_FABRIC_TARGET_NODE.to_owned(),
                direction: LinkDirection::Unidirectional,
                scope,
                endpoint: target_str.clone(),
                pinned_hops: Vec::new(),
            }],
            default_traffic_class: TrafficClass::Interactive,
            quota_share_pct: 100,
        })
        .await;

    client.ensure_registered().await?;

    let mut req = RegisterRouteRequest::tcp(
        client.business_id(),
        route_id.to_owned(),
        MGMT_ENTRY_FABRIC_TARGET_NODE,
        target_str,
    );
    req.source_node_id = Some(source_node);
    req.link_direction = LinkDirection::Unidirectional;
    req.network_scope = scope;
    req.dataplane_mode = RouteDataplaneMode::Splice;
    client.register_route(req).await
}

/// Cancellable background supervisor for `mgmt_entry`'s optional local `fabricd` route:
/// - Runs concurrently with the TCP accept loop so `MHE1` attestation and direct forwarding
///   start with ZERO latency even if `fabricd` is slow or unavailable.
/// - Discovers `fabricd` if started later with bounded exponential backoff (`2s -> 30s`).
/// - Resolves `upstream` via `ctl_dns` and periodically reconciles if the centre IP rotates.
/// - Cleanly shuts down and unregisters `mgmt-entry-<hash>` when `stop_rx` signals exit.
async fn run_mgmt_entry_fabric_supervisor(
    upstream: String,
    fabric_cfg: Option<FabricClientConfig>,
    slot: MgmtEntryFabricSlot,
    mut stop_rx: watch::Receiver<bool>,
) {
    let Some(mut cfg) = fabric_cfg else {
        return;
    };
    if cfg.business_id.trim().is_empty() || cfg.business_id == fabric_client::DEFAULT_BUSINESS_ID {
        cfg.business_id = MGMT_ENTRY_FABRIC_BUSINESS_ID.to_owned();
    }
    if cfg.display_name.trim().is_empty() || cfg.display_name == fabric_client::DEFAULT_DISPLAY_NAME
    {
        cfg.display_name = MGMT_ENTRY_FABRIC_DISPLAY_NAME.to_owned();
    }

    let route_id = mgmt_entry_route_id(&upstream);
    let mut backoff = FABRIC_RETRY_BASE;
    let mut active_client: Option<FabricClientHandle> = None;
    let mut active_target: Option<SocketAddr> = None;

    loop {
        if *stop_rx.borrow() {
            break;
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
                    active_client = Some(client);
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

        // 2. Resolve canonical centre IP via `ctl_dns` and ensure `fabricd` route matches.
        let resolved_opt = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            res = resolve_canonical_centre_addr(&upstream) => res,
        };

        let Some(client) = active_client.as_ref() else {
            continue;
        };

        let next_wait = if let Some(resolved_addr) = resolved_opt {
            if centre_uses_direct_loopback(resolved_addr) {
                if active_target.take().is_some() {
                    *slot.write().unwrap_or_else(|e| e.into_inner()) = None;
                    let _ = client.unregister_route(&route_id).await;
                }
                backoff = FABRIC_RETRY_BASE;
                debug!(
                    %upstream,
                    centre = %resolved_addr,
                    "management entry: centre resolves to loopback; skipping redundant double-loopback fabricd route"
                );
                FABRIC_DNS_REFRESH_INTERVAL
            } else {
                let needs_apply = active_target != Some(resolved_addr)
                    || client.lookup_active_route(&route_id).is_none();
                if needs_apply {
                    let apply_res = tokio::select! {
                        biased;
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = apply_mgmt_entry_fabric_target(client, &route_id, resolved_addr) => res,
                    };
                    match apply_res {
                        Ok(resp) => {
                            client.spawn_heartbeat_loop();
                            active_target = Some(resolved_addr);
                            backoff = FABRIC_RETRY_BASE;
                            let published = MgmtEntryFabric {
                                client: client.clone(),
                                route_id: route_id.clone(),
                                target_addr: resolved_addr.to_string(),
                            };
                            *slot.write().unwrap_or_else(|e| e.into_inner()) = Some(published);
                            info!(
                                route_id = %resp.route_id,
                                local_listen = %resp.local_listen_addr,
                                centre = %resolved_addr,
                                upstream = %upstream,
                                kernel_fastpath = resp.kernel_fastpath,
                                "management entry: centre TLS forwarding attached to local fabricd"
                            );
                            FABRIC_DNS_REFRESH_INTERVAL
                        }
                        Err(e) => {
                            debug!(
                                %e,
                                %upstream,
                                centre = %resolved_addr,
                                "management entry: fabricd route sync failed; retaining direct fallback and retrying"
                            );
                            let wait = backoff;
                            backoff = (backoff * 2).min(FABRIC_RETRY_MAX);
                            wait
                        }
                    }
                } else {
                    FABRIC_DNS_REFRESH_INTERVAL
                }
            }
        } else {
            if active_target.take().is_some() {
                *slot.write().unwrap_or_else(|e| e.into_inner()) = None;
                let _ = client.unregister_route(&route_id).await;
            }
            debug!(
                %upstream,
                "management entry: ctl_dns did not yield a unique single centre IP; deferring fabricd route registration"
            );
            let wait = backoff;
            backoff = (backoff * 2).min(FABRIC_RETRY_MAX);
            wait
        };

        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(next_wait) => {}
        }
    }

    *slot.write().unwrap_or_else(|e| e.into_inner()) = None;
    if let Some(client) = active_client {
        client.shutdown().await;
    }
}

async fn serve(listener: TcpListener, upstream: String, stop_rx: watch::Receiver<bool>) {
    serve_with_fabric_config(listener, upstream, stop_rx, default_mgmt_entry_fabric_config()).await;
}

async fn serve_with_fabric_config(
    listener: TcpListener,
    upstream: String,
    mut stop_rx: watch::Receiver<bool>,
    fabric_cfg: Option<FabricClientConfig>,
) {
    let fabric_slot: MgmtEntryFabricSlot = Arc::new(RwLock::new(None));
    let supervisor_task = tokio::spawn(run_mgmt_entry_fabric_supervisor(
        upstream.clone(),
        fabric_cfg,
        Arc::clone(&fabric_slot),
        stop_rx.clone(),
    ));

    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let counts: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::default();
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let (stream, peer) = tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => match res {
                Ok(x) => x,
                Err(e) => {
                    debug!(%e, "management entry: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            debug!(%peer, "management entry: at capacity, connection dropped");
            continue;
        };
        let ip = canonical(peer.ip());
        {
            let mut c = counts.lock().unwrap_or_else(|e| e.into_inner());
            let n = c.entry(ip).or_insert(0);
            if *n >= MAX_PER_SOURCE {
                debug!(%ip, "management entry: per-source limit, connection dropped");
                continue;
            }
            *n += 1;
        }
        let slot = SourceSlot {
            ip,
            counts: counts.clone(),
        };
        let upstream = upstream.clone();
        let fabric_conn = fabric_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = slot;
            handle(stream, ip, &upstream, fabric_conn.as_ref()).await;
        });
    }

    // Await definitive supervisor exit & `fabricd` route teardown before returning so restarts
    // never overlap an old `DELETE` with a replacement `POST`.
    let _ = supervisor_task.await;
}

async fn handle(
    stream: TcpStream,
    ip: IpAddr,
    upstream: &str,
    fabric: Option<&MgmtEntryFabric>,
) {
    let _ = stream.set_nodelay(true);
    let mut first = [0u8; 1];
    match tokio::time::timeout(FIRST_BYTE, stream.peek(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return,
    }
    if first[0] == me::PREFIX[0] {
        attest(stream, ip).await;
        return;
    }
    forward(stream, upstream, fabric).await;
}

/// Answer one attestation request.
async fn attest(stream: TcpStream, ip: IpAddr) {
    let (r, mut w) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(r.take(me::MAX_LINE as u64));
    if tokio::time::timeout(FIRST_BYTE, reader.read_line(&mut line))
        .await
        .is_err()
    {
        return;
    }
    let answer = match (me::parse_request(&line), key()) {
        (None, _) => me::no_line("bad_request"),
        (Some(_), None) => me::no_line("not_an_entry_yet"),
        (Some(nonce), Some((entry_id, key))) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match me::sign(&key, &entry_id, ip, nonce, now) {
                Ok(token) => {
                    debug!(%ip, "management entry: attested");
                    me::ok_line(&token)
                }
                Err(_) => me::no_line("bad_request"),
            }
        }
    };
    let _ = w.write_all(answer.as_bytes()).await;
    let _ = w.shutdown().await;
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Copy the client's bytes to the centre and back, unread, until both sides finish or
/// nothing moves for [`IDLE`].
///
/// When local `fabricd` holds an active `splice(2)` route for `upstream`, dials `fabricd`'s
/// loopback listener first and falls back cleanly to direct `ctl_dns::resolve` TCP dial if
/// `fabricd` is absent or momentarily restarting.
async fn forward(client: TcpStream, upstream: &str, fabric: Option<&MgmtEntryFabric>) {
    if let Some(f) = fabric
        && let Some(active) = f.client.lookup_active_route(&f.route_id)
        && active.target_addr == f.target_addr
    {
        match tokio::time::timeout(UPSTREAM_CONNECT, TcpStream::connect(active.local_listen_addr))
            .await
        {
            Ok(Ok(centre)) => {
                let _ = centre.set_nodelay(true);
                splice(client, centre, IDLE).await;
                return;
            }
            Ok(Err(e)) => {
                debug!(
                    route_id = %f.route_id,
                    local_listen = %active.local_listen_addr,
                    %upstream,
                    error = %e,
                    "management entry: fabricd loopback dial failed; falling back to direct centre connect"
                );
                f.client
                    .invalidate_live_route_addr(&f.route_id, active.local_listen_addr);
                f.client.trigger_background_recovery();
            }
            Err(_) => {
                debug!(
                    route_id = %f.route_id,
                    local_listen = %active.local_listen_addr,
                    %upstream,
                    "management entry: fabricd loopback dial timed out; falling back to direct centre connect"
                );
                f.client
                    .invalidate_live_route_addr(&f.route_id, active.local_listen_addr);
                f.client.trigger_background_recovery();
            }
        }
    }

    let mut centre = None;
    for addr in tunnel_core::ctl_dns::resolve(upstream).await {
        if let Ok(Ok(s)) = tokio::time::timeout(UPSTREAM_CONNECT, TcpStream::connect(addr)).await {
            centre = Some(s);
            break;
        }
    }
    let Some(centre) = centre else {
        tunnel_core::ctl_dns::distrust(upstream);
        debug!(%upstream, "management entry: centre unreachable, connection dropped");
        return;
    };
    let _ = centre.set_nodelay(true);
    splice(client, centre, IDLE).await;
}

async fn splice(a: TcpStream, b: TcpStream, idle: Duration) {
    let activity = AtomicU64::new(now_secs());
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    let both = async {
        let _ = tokio::join!(pump(ar, bw, &activity), pump(br, aw, &activity));
    };
    let watchdog = async {
        loop {
            tokio::time::sleep(Duration::from_secs(5).min(idle)).await;
            if now_secs().saturating_sub(activity.load(Ordering::Relaxed)) >= idle.as_secs() {
                break;
            }
        }
    };
    tokio::select! {
        _ = both => {}
        _ = watchdog => debug!("management entry: idle connection closed"),
    }
}

async fn pump<R, W>(mut r: R, mut w: W, activity: &AtomicU64) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        activity.store(now_secs(), Ordering::Relaxed);
    }
}

/// Why an attestation was not had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestFailure {
    /// The entry answered, and could not attest (no key yet, a bad request).
    Refused(String),
    /// The entry did not answer: it cannot carry the connection either.
    Unreachable(String),
}

impl std::fmt::Display for AttestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "refused: {r}"),
            Self::Unreachable(r) => write!(f, "unreachable: {r}"),
        }
    }
}

/// Device side: the first of this device's entries (the kept pushed path and the owner's own,
/// in dial order) that answers an attestation request. A refusal still answers: the entry can
/// carry the connection, as the dial itself would use it.
pub async fn first_reachable_entry(local: &[String], centre: &str) -> Option<SocketAddr> {
    use meshharbor_node_core::management_path as mp;
    let pushed = mp::state_path()
        .map(|p| mp::load(&p, centre))
        .unwrap_or_default();
    for c in mp::plan(&pushed, local, None).0 {
        if let mp::Candidate::Entry(entry) = c
            && !matches!(
                request_attestation(entry, Duration::from_secs(5)).await,
                Err(AttestFailure::Unreachable(_))
            )
        {
            return Some(entry);
        }
    }
    None
}

/// Device side: non-disruptive live direct reachability probe to the centre (`server_url`).
///
/// Explicitly bypasses the active management entry route (`Candidate::Direct` + `ctl_dns`) and
/// any system HTTP proxy opt-in (`http_client::builder_with(false)`, matching `ws_connect`'s
/// direct TCP dial), and verifies TCP, TLS (with real SNI and certificate validation), and a
/// direct non-redirected `2xx` HTTP response from `{server_url}/health` before callers ever
/// consider leaving a healthy entry.
pub async fn direct_centre_reachable(server_url: &str, timeout: Duration) -> bool {
    let Ok(mut parsed) = reqwest::Url::parse(server_url) else {
        return false;
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string())
    else {
        return false;
    };
    let Some(port) = parsed.port_or_known_default() else {
        return false;
    };
    let base_path = parsed.path().trim_end_matches('/').to_string();
    parsed.set_path(&format!("{base_path}/health"));
    parsed.set_query(None);
    parsed.set_fragment(None);

    let builder = meshharbor_node_core::management_path::route_http_candidate(
        meshharbor_node_core::http_client::builder_with(false)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none()),
        &host,
        meshharbor_node_core::management_path::Candidate::Direct,
    );
    let builder = if host.parse::<IpAddr>().is_err() {
        let hostport = tunnel_core::ctl_dns::hostport(&host, port);
        let addrs = tokio::time::timeout(timeout, tunnel_core::ctl_dns::resolve(&hostport))
            .await
            .unwrap_or_default();
        if addrs.is_empty() {
            builder
        } else {
            builder.resolve_to_addrs(&host, &addrs)
        }
    } else {
        builder
    };
    let Ok(client) = builder.build() else {
        return false;
    };
    match client.get(parsed).send().await {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    }
}

/// Device side: ask `entry` for an attestation of this device's address over an already-connected
/// TCP stream (used by FR-138 physical-path egress probes so the attestation travels over the
/// same physical-bound uplink).
pub async fn request_attestation_over(
    mut s: TcpStream,
    timeout: Duration,
) -> Result<String, AttestFailure> {
    use AttestFailure::{Refused, Unreachable};
    let work = async {
        let nonce: String = {
            use rand::Rng;
            let mut rng = rand::rng();
            (0..32)
                .map(|_| char::from_digit(rng.random_range(0..16), 16).unwrap_or('0'))
                .collect()
        };
        s.write_all(me::request_line(&nonce).as_bytes())
            .await
            .map_err(|e| Unreachable(e.to_string()))?;
        let mut line = String::new();
        BufReader::new(s.take(me::MAX_LINE as u64))
            .read_line(&mut line)
            .await
            .map_err(|e| Unreachable(e.to_string()))?;
        me::parse_answer(&line).map(str::to_string).map_err(Refused)
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| Unreachable("timed out".to_string()))?
}

/// Device side: ask `entry` for an attestation of this device's address.
pub async fn request_attestation(
    entry: SocketAddr,
    timeout: Duration,
) -> Result<String, AttestFailure> {
    use AttestFailure::Unreachable;
    let s = tokio::time::timeout(timeout, TcpStream::connect(entry))
        .await
        .map_err(|_| Unreachable("timed out".to_string()))?
        .map_err(|e| Unreachable(e.to_string()))?;
    request_attestation_over(s, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_centre_is_the_server_urls_host_and_port() {
        assert_eq!(
            centre_of("https://centre.example/prefix"),
            Some(("centre.example".into(), 443))
        );
        assert_eq!(
            centre_of("http://127.0.0.1:5001"),
            Some(("127.0.0.1".into(), 5001))
        );
        assert_eq!(centre_of("not a url"), None);
    }

    /// An entry on loopback forwards a plain TCP exchange to its "centre" and answers an
    /// attestation request with a token the centre's key verifies, naming the caller.
    #[tokio::test]
    async fn a_dead_entry_is_passed_over_for_one_that_answers_even_with_a_refusal() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let alive = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alive_addr = alive.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = alive.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut line = String::new();
            BufReader::new(r).read_line(&mut line).await.unwrap();
            w.write_all(me::no_line("no_key").as_bytes()).await.unwrap();
        });
        let local = [dead_addr.to_string(), alive_addr.to_string()];
        assert_eq!(
            first_reachable_entry(&local, "127.0.0.1").await,
            Some(alive_addr)
        );
    }

    static GLOBAL_ENTRY_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn an_entry_forwards_unread_and_attests_the_caller() {
        let _guard = GLOBAL_ENTRY_TEST_LOCK.lock().await;
        stop();
        // The "centre": echoes one line.
        let centre = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let centre_addr = centre.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = centre.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut line = String::new();
            BufReader::new(r).read_line(&mut line).await.unwrap();
            w.write_all(format!("echo {line}").as_bytes())
                .await
                .unwrap();
        });
        let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let (_stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(serve(entry, centre_addr.to_string(), stop_rx));

        // Forwarded unread.
        let mut c = TcpStream::connect(entry_addr).await.unwrap();
        c.write_all(b"\x16hello\n").await.unwrap();
        let mut got = String::new();
        BufReader::new(&mut c).read_line(&mut got).await.unwrap();
        assert_eq!(got, "echo \x16hello\n");

        // No key yet: refused with a reason.
        assert_eq!(
            request_attestation(entry_addr, Duration::from_secs(5)).await,
            Err(AttestFailure::Refused("not_an_entry_yet".to_string()))
        );
        let k = me::derive_key(b"secret", "aa", 1);
        set_key("aa", k.clone());
        let token = request_attestation(entry_addr, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(me::entry_id(&token).unwrap(), "aa");
        let now = now_secs() as i64;
        let a = me::verify(&k, &token, now).unwrap();
        assert_eq!(a.ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        stop();
    }

    #[tokio::test]
    async fn a_silent_forwarded_connection_is_closed_when_idle() {
        let centre = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_side = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = a_side.local_addr().unwrap();
        let c_addr = centre.local_addr().unwrap();
        let client = tokio::spawn(async move { TcpStream::connect(a_addr).await.unwrap() });
        let (a, _) = a_side.accept().await.unwrap();
        let held = client.await.unwrap();
        let up = TcpStream::connect(c_addr).await.unwrap();
        let (_centre_side, _) = centre.accept().await.unwrap();
        let t0 = std::time::Instant::now();
        splice(a, up, Duration::from_secs(1)).await;
        assert!(t0.elapsed() < Duration::from_secs(10));
        drop(held);
    }

    #[tokio::test]
    async fn fr134_entry_starts_live_on_key_stops_without_restart_and_honours_opt_out() {
        let _guard = GLOBAL_ENTRY_TEST_LOCK.lock().await;
        stop();
        // Reserve a free port then release it so we can bind a predictable custom port.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = meshharbor_node_core::config::test_fixture();
        cfg.agent_id = "66f0000000000000000000aa".into();
        cfg.server_url = "https://centre.example.test".into();
        let key = me::derive_key(b"test-secret", &cfg.agent_id, 1);

        // Owner opt-out (`Some(0)`) refuses to start.
        cfg.management_entry_port = Some(0);
        assert_eq!(ensure_started_with_key(&cfg, key.clone()).await, None);
        assert_eq!(listening_port(), None);

        // Protected device refuses to start.
        cfg.management_entry_port = Some(port);
        cfg.protected = true;
        assert_eq!(ensure_started_with_key(&cfg, key.clone()).await, None);
        assert_eq!(listening_port(), None);

        // Allowed gateway starts live on receipt of key, attests callers, and stops cleanly.
        cfg.protected = false;
        let bound = ensure_started_with_key(&cfg, key.clone())
            .await
            .expect("live entry start");
        assert_eq!(bound, port);
        assert_eq!(listening_port(), Some(port));

        let addr: SocketAddr = format!("127.0.0.1:{bound}").parse().unwrap();
        let token = request_attestation(addr, Duration::from_secs(5))
            .await
            .expect("live entry attests");
        assert_eq!(me::entry_id(&token).unwrap(), cfg.agent_id);

        stop();
        assert_eq!(listening_port(), None);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            matches!(
                request_attestation(addr, Duration::from_secs(2)).await,
                Err(AttestFailure::Unreachable(_))
            ),
            "stopped management entry must release its TCP listener"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mgmt_entry_routes_centre_tls_via_fabricd_preserves_attestation_and_falls_back_when_absent()
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UnixListener;

        let _guard = GLOBAL_ENTRY_TEST_LOCK.lock().await;
        stop();

        // 1. Mock "centre": echoes every line prefixed with "centre:".
        let centre = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let centre_addr = centre.local_addr().unwrap();
        let centre_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = centre.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let mut line = String::new();
                    if BufReader::new(r).read_line(&mut line).await.is_ok() && !line.is_empty() {
                        let _ = w.write_all(format!("centre:{line}").as_bytes()).await;
                    }
                });
            }
        });

        // 2. Mock `fabricd` Unix control plane with a REAL loopback TCP forwarder!
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mgmt-fabricd.sock");
        let uds = UnixListener::bind(&sock_path).unwrap();

        let registered_routes: Arc<tokio::sync::Mutex<HashMap<String, watch::Sender<bool>>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let deleted_routes: Arc<tokio::sync::Mutex<Vec<String>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let fabric_forwarded_conns = Arc::new(AtomicUsize::new(0));
        let (uds_stop_tx, mut uds_stop_rx) = watch::channel(false);

        let srv_routes = Arc::clone(&registered_routes);
        let srv_deleted = Arc::clone(&deleted_routes);
        let srv_conns = Arc::clone(&fabric_forwarded_conns);
        let uds_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = uds_stop_rx.changed() => {
                        if *uds_stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = uds.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let srv_routes = Arc::clone(&srv_routes);
                        let srv_deleted = Arc::clone(&srv_deleted);
                        let srv_conns = Arc::clone(&srv_conns);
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
                                        node_id: "gw-hk-1".into(),
                                        version: "0.2.0-test".into(),
                                        protocol: fabric_client::PROTOCOL_VERSION.into(),
                                        kernel_fastpath: true,
                                        dataplane_name: "linux-kernel-splice".into(),
                                        capabilities: Default::default(),
                                        active_businesses: 1,
                                        active_routes: srv_routes.lock().await.len(),
                                    })
                                    .unwrap(),
                                ),
                                ("POST", "/v1/businesses/register") => {
                                    let req: fabric_client::RegisterBusinessRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    assert_eq!(req.business_id, MGMT_ENTRY_FABRIC_BUSINESS_ID);
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterBusinessResponse {
                                            lease_id: "lease-mgmt-1".into(),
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
                                            active_routes: srv_routes.lock().await.len(),
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("POST", "/v1/routes/register") => {
                                    let req: fabric_client::RegisterRouteRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    assert!(req.route_id.starts_with("mgmt-entry-"));
                                    assert!(fabric_client::is_valid_route_id(&req.route_id));
                                    let tcp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                                    let local_listen = tcp_l.local_addr().unwrap();
                                    let real_backend = centre_addr;
                                    let (r_tx, mut r_rx) = watch::channel(false);
                                    let c_cnt = Arc::clone(&srv_conns);
                                    tokio::spawn(async move {
                                        loop {
                                            tokio::select! {
                                                biased;
                                                _ = r_rx.changed() => {
                                                    if *r_rx.borrow() {
                                                        break;
                                                    }
                                                }
                                                acc = tcp_l.accept() => {
                                                    let Ok((mut inbound, _)) = acc else { break; };
                                                    c_cnt.fetch_add(1, Ordering::SeqCst);
                                                    tokio::spawn(async move {
                                                        if let Ok(mut out) = TcpStream::connect(real_backend).await {
                                                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                    });
                                    srv_routes.lock().await.insert(req.route_id.clone(), r_tx);
                                    (
                                        200,
                                        serde_json::to_vec(&fabric_client::RegisterRouteResponse {
                                            route_id: req.route_id,
                                            local_listen_addr: local_listen,
                                            next_hop_addr: req.target_addr,
                                            effective_chain: vec!["gw-hk-1".into(), req.target_node_id],
                                            kernel_fastpath: true,
                                            direction: req.link_direction,
                                            scope: req.network_scope,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                    let id = &p["/v1/routes/".len()..];
                                    let removed = srv_routes.lock().await.remove(id);
                                    if let Some(tx) = removed {
                                        tx.send_replace(true);
                                        srv_deleted.lock().await.push(id.to_owned());
                                        (
                                            200,
                                            serde_json::to_vec(&fabric_client::UnregisterRouteResponse {
                                                route_id: id.to_owned(),
                                                removed: true,
                                            })
                                            .unwrap(),
                                        )
                                    } else {
                                        (
                                            404,
                                            serde_json::to_vec(&fabric_client::ApiErrorResponse {
                                                code: "route_not_found".into(),
                                                error: "not found".into(),
                                            })
                                            .unwrap(),
                                        )
                                    }
                                }
                                _ => (
                                    404,
                                    serde_json::to_vec(&fabric_client::ApiErrorResponse {
                                        code: "not_found".into(),
                                        error: "not found".into(),
                                    })
                                    .unwrap(),
                                ),
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_bytes.len()
                            );
                            let _ = stream.write_all(resp_head.as_bytes()).await;
                            let _ = stream.write_all(&resp_bytes).await;
                            let _ = stream.flush().await;
                        });
                    }
                }
            }
        });

        // 3. Start management entry wired to mock `fabricd` with a non-loopback remote centre IP
        //    (mock `fabricd` forwards the remote target to our local echo `centre_addr`).
        let entry_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry_addr = entry_listener.local_addr().unwrap();
        let (entry_stop_tx, entry_stop_rx) = watch::channel(false);
        let remote_centre: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let upstream = remote_centre.to_string();
        let expected_rid = mgmt_entry_route_id(&upstream);
        let serve_task = tokio::spawn(serve_with_fabric_config(
            entry_listener,
            upstream.clone(),
            entry_stop_rx,
            Some(FabricClientConfig::for_socket(&sock_path)),
        ));

        // Wait for route registration to complete on mock fabricd
        tokio::time::timeout(Duration::from_secs(2), async {
            while !registered_routes.lock().await.contains_key(&expected_rid) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("mgmt_entry must register deterministic route on fabricd");

        // A. TLS-like client payload routes THROUGH mock `fabricd` to centre!
        let mut c = TcpStream::connect(entry_addr).await.unwrap();
        c.write_all(b"\x16tls-via-fabric\n").await.unwrap();
        let mut got = String::new();
        BufReader::new(&mut c).read_line(&mut got).await.unwrap();
        assert_eq!(got, "centre:\x16tls-via-fabric\n");
        assert_eq!(
            fabric_forwarded_conns.load(Ordering::SeqCst),
            1,
            "centre-bound TLS connection must traverse fabricd loopback listener"
        );

        // B. MHE1 attestation stays strictly local (never touches fabricd or centre!)
        let k = me::derive_key(b"mgmt-secret", "gw1", 1);
        set_key("gw1", k.clone());
        let token = request_attestation(entry_addr, Duration::from_secs(5))
            .await
            .expect("MHE1 attestation must remain local and valid");
        assert_eq!(me::entry_id(&token).unwrap(), "gw1");
        assert_eq!(fabric_forwarded_conns.load(Ordering::SeqCst), 1);

        // C. Stopping management entry tears down `mgmt-entry-<hash>` route on fabricd cleanly!
        entry_stop_tx.send_replace(true);
        serve_task.await.unwrap();
        assert!(registered_routes.lock().await.is_empty());
        assert_eq!(
            deleted_routes.lock().await.as_slice(),
            &[expected_rid]
        );

        // D. Clean direct fallback when `fabricd` socket is absent!
        let absent_sock = dir.path().join("absent-fabricd.sock");
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let (fb_stop_tx, fb_stop_rx) = watch::channel(false);
        let fb_task = tokio::spawn(serve_with_fabric_config(
            fb_listener,
            centre_addr.to_string(),
            fb_stop_rx,
            Some(FabricClientConfig::for_socket(&absent_sock)),
        ));
        let mut c2 = TcpStream::connect(fb_addr).await.unwrap();
        c2.write_all(b"\x16tls-direct-fallback\n").await.unwrap();
        let mut got2 = String::new();
        BufReader::new(&mut c2).read_line(&mut got2).await.unwrap();
        assert_eq!(got2, "centre:\x16tls-direct-fallback\n");
        assert_eq!(fabric_forwarded_conns.load(Ordering::SeqCst), 1);

        // E. Finding #1 regression: hostname resolved via `ctl_dns::remember()` registers the
        //    canonical resolved non-loopback `SocketAddr` with `fabricd` (never an unresolvable raw hostname).
        let synthetic_host = format!("centre-ctl-dns-{}.invalid:443", centre_addr.port());
        tunnel_core::ctl_dns::remember(&synthetic_host, &[remote_centre]);
        let dns_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_listener.local_addr().unwrap();
        let (dns_stop_tx, dns_stop_rx) = watch::channel(false);
        let dns_rid = mgmt_entry_route_id(&synthetic_host);
        let dns_task = tokio::spawn(serve_with_fabric_config(
            dns_listener,
            synthetic_host,
            dns_stop_rx,
            Some(FabricClientConfig::for_socket(&sock_path)),
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !registered_routes.lock().await.contains_key(&dns_rid) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("mgmt_entry must resolve ctl_dns override and register canonical SocketAddr");
        let mut c3 = TcpStream::connect(dns_addr).await.unwrap();
        c3.write_all(b"\x16tls-via-ctldns-fabric\n").await.unwrap();
        let mut got3 = String::new();
        BufReader::new(&mut c3).read_line(&mut got3).await.unwrap();
        assert_eq!(got3, "centre:\x16tls-via-ctldns-fabric\n");
        assert_eq!(fabric_forwarded_conns.load(Ordering::SeqCst), 2);
        dns_stop_tx.send_replace(true);
        dns_task.await.unwrap();

        fb_stop_tx.send_replace(true);
        fb_task.await.unwrap();
        uds_stop_tx.send_replace(true);
        let _ = uds_task.await;
        centre_task.abort();
        stop();
    }

    #[tokio::test]
    async fn direct_centre_reachable_bypasses_active_entry_route() {
        use meshharbor_node_core::management_path as mp;
        let _guard = GLOBAL_ENTRY_TEST_LOCK.lock().await;

        async fn spawn_health_ok() -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf).await;
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                    });
                }
            });
            (addr, handle)
        }

        // Dead direct port paired with a live active entry route: direct probe MUST return false
        // (proving it does not ride the active management entry).
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let (live_entry_addr, live_entry_task) = spawn_health_ok().await;

        let dead_host = format!("direct-probe-dead-{}.invalid", dead_addr.port());
        tunnel_core::ctl_dns::remember(
            &tunnel_core::ctl_dns::hostport(&dead_host, dead_addr.port()),
            &[dead_addr],
        );
        mp::note_connected(&dead_host, mp::Candidate::Entry(live_entry_addr), false);
        assert!(
            !direct_centre_reachable(
                &format!("http://{dead_host}:{}/meshharbor", dead_addr.port()),
                Duration::from_secs(2),
            )
            .await,
            "direct probe must fail when direct centre is unreachable even if active entry is live"
        );

        // Live direct centre paired with a dead active entry route: direct probe MUST return true.
        let (live_direct_addr, live_direct_task) = spawn_health_ok().await;
        let live_host = format!("direct-probe-live-{}.invalid", live_direct_addr.port());
        tunnel_core::ctl_dns::remember(
            &tunnel_core::ctl_dns::hostport(&live_host, live_direct_addr.port()),
            &[live_direct_addr],
        );
        mp::note_connected(&live_host, mp::Candidate::Entry(dead_addr), false);
        assert!(
            direct_centre_reachable(
                &format!("http://{live_host}:{}/meshharbor", live_direct_addr.port()),
                Duration::from_secs(2),
            )
            .await,
            "direct probe must succeed when direct centre /health answers 200 OK"
        );

        mp::set_route(&live_host, None);
        live_entry_task.abort();
        live_direct_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mgmt_entry_loopback_centre_skips_double_loopback_fabricd_route() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UnixListener;

        let _guard = GLOBAL_ENTRY_TEST_LOCK.lock().await;
        stop();

        // Pure predicate checks covering IPv4 loopback (`127.0.0.1`, `127.0.0.2`, `127.0.0.3`),
        // IPv6 loopback (`::1`), IPv4-mapped loopback, and non-loopback targets.
        for loopback in [
            "127.0.0.1:443",
            "127.0.0.2:443",
            "127.0.0.3:443",
            "[::1]:443",
            "[::ffff:127.0.0.2]:443",
        ] {
            assert!(
                centre_uses_direct_loopback(loopback.parse().unwrap()),
                "{loopback} must skip double-loopback fabricd registration"
            );
        }
        for remote in ["198.51.100.10:443", "38.76.210.186:443", "[2001:db8::1]:443"] {
            assert!(
                !centre_uses_direct_loopback(remote.parse().unwrap()),
                "{remote} must remain eligible for fabricd splice route registration"
            );
        }

        // Mock local loopback centre (e.g. HarborFabric `meshharbor-control` local socket proxy).
        let centre = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let centre_addr = centre.local_addr().unwrap();
        let centre_task = tokio::spawn(async move {
            while let Ok((s, _)) = centre.accept().await {
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let mut line = String::new();
                    if BufReader::new(r).read_line(&mut line).await.is_ok() && !line.is_empty() {
                        let _ = w.write_all(format!("direct-loopback:{line}").as_bytes()).await;
                    }
                });
            }
        });

        // Live mock `fabricd` UDS server counting health probes and route registrations.
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mgmt-loopback-fabricd.sock");
        let uds = UnixListener::bind(&sock_path).unwrap();
        let health_calls = Arc::new(AtomicUsize::new(0));
        let register_calls = Arc::new(AtomicUsize::new(0));
        let (uds_stop_tx, mut uds_stop_rx) = watch::channel(false);
        let srv_health = Arc::clone(&health_calls);
        let srv_reg = Arc::clone(&register_calls);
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
                        let srv_health = Arc::clone(&srv_health);
                        let srv_reg = Arc::clone(&srv_reg);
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
                            let mut parts = head.lines().next().unwrap().split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            let (status, resp_bytes) = match (method, path) {
                                ("GET", "/v1/health") => {
                                    srv_health.fetch_add(1, Ordering::SeqCst);
                                    (
                                        200u16,
                                        serde_json::to_vec(&fabric_client::HealthResponse {
                                            status: "ok".into(),
                                            node_id: "gw-hk-1".into(),
                                            version: "7.4.0-test".into(),
                                            protocol: fabric_client::PROTOCOL_VERSION.into(),
                                            kernel_fastpath: true,
                                            dataplane_name: "linux-kernel-splice".into(),
                                            capabilities: Default::default(),
                                            active_businesses: 0,
                                            active_routes: 0,
                                        })
                                        .unwrap(),
                                    )
                                }
                                ("POST", "/v1/routes/register") => {
                                    srv_reg.fetch_add(1, Ordering::SeqCst);
                                    (500u16, b"{}".to_vec())
                                }
                                _ => (404u16, b"{}".to_vec()),
                            };
                            let resp_head = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_bytes.len()
                            );
                            let _ = stream.write_all(resp_head.as_bytes()).await;
                            let _ = stream.write_all(&resp_bytes).await;
                        });
                    }
                }
            }
        });

        let entry_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry_addr = entry_listener.local_addr().unwrap();
        let (entry_stop_tx, entry_stop_rx) = watch::channel(false);
        let serve_task = tokio::spawn(serve_with_fabric_config(
            entry_listener,
            centre_addr.to_string(),
            entry_stop_rx,
            Some(FabricClientConfig::for_socket(&sock_path)),
        ));

        // Wait until supervisor connects to `fabricd` and completes its first loop iteration.
        tokio::time::timeout(Duration::from_secs(2), async {
            while health_calls.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("supervisor must connect to mock fabricd");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            register_calls.load(Ordering::SeqCst),
            0,
            "loopback centre_addr must NEVER register a redundant mgmt-entry-* double-loopback route"
        );

        // Forwarding still connects directly to the loopback centre cleanly.
        let mut c = TcpStream::connect(entry_addr).await.unwrap();
        c.write_all(b"\x16hello-loopback\n").await.unwrap();
        let mut got = String::new();
        BufReader::new(&mut c).read_line(&mut got).await.unwrap();
        assert_eq!(got, "direct-loopback:\x16hello-loopback\n");
        assert_eq!(register_calls.load(Ordering::SeqCst), 0);

        entry_stop_tx.send_replace(true);
        serve_task.await.unwrap();
        uds_stop_tx.send_replace(true);
        let _ = uds_task.await;
        centre_task.abort();
        stop();
    }
}
