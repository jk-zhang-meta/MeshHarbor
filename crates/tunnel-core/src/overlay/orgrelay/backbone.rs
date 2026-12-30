// SPDX-License-Identifier: MPL-2.0
//! Bounded two-leg org-relay bridge. This is NOT an automatic path planner.
//! Only an authorized control-plane caller may supply a grant; a second,
//! device-local opt-in and CIDR policy must permit the remote backbone leg.
//! WireGuard bytes stay opaque; each hop replaces only the Geneve VNI.
//!
//! FR-125 P1 — the REMOTE leg keeps itself alive. A backbone edge may be any
//! UDP path the operator vouches for, including a one-way private line whose
//! NAT or stateful forwarder drops a quiet flow; a dormant pair can be silent
//! for minutes. So when nothing has come back on the remote leg for
//! [`KEEPALIVE_IDLE`], the bridge re-binds in band (a fresh nonce, the same
//! VNI and secret, exactly what a member carrier does, `client.rs`
//! § Re-binding). The outbound Bind refreshes the path's mapping; the relay's
//! Challenge proves the far relay still serves the session and re-learns a
//! remapped source; and a far relay that leaves [`KEEPALIVE_DEAD_ROUNDS`]
//! rounds unanswered ends the bridge, so the line is not a silent black hole.
//! Only this side ever sends first, which is all a one-way line allows.
//! Kill switch: `MESHHARBORD_RELAY_BACKBONE_KEEPALIVE=0` (the pre-FR-125
//! bind-once bridge).
//!
//! FR-125 P4 — a remote leg that fails (its bind, or its keeper) is news
//! about the LINK, not about this bridge: it goes out on [`link_failures`],
//! and the overlay runtime re-measures that relay at once, so the center
//! learns the link is down in seconds rather than at the next probe round.
//! Kill switch: `MESHHARBORD_RELAY_LINK_HEALTH=0`.
use super::{
    bind::{BindSecret, Nonce, tag1, tag2},
    client,
    wire::{ControlFrame, HEADER_LEN, OrgRelayHeader, parse_data, vni_is_mintable},
};
use crate::overlay::udp_batch::{
    self, BatchRecv, COMPACT_SLOTS_CONSTRAINED, COMPACT_SLOTS_DEFAULT, GSO_MAX_CAP, GSO_MIN_CAP,
    SEND_BATCH_MAX, UdpSocketTelemetry,
};
use ipnet::IpNet;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{broadcast, watch},
    task::JoinHandle,
};

/// Conservative experimental ceiling; callers must not select this path for
/// a WG datagram MTU above it. No TUN, system-route, or existing MTU changes.
pub const MAX_CIPHERTEXT: usize =
    meshharbor_remote_control::models::peer_relay_limits::BACKBONE_MAX_CIPHERTEXT;
pub const MAX_BRIDGE_LIFETIME: Duration = Duration::from_secs(3600);
const MAX_LOCAL_CIDRS: usize = meshharbor_remote_control::models::MAX_PEER_RELAY_BACKBONE_EDGES;
const BIND_BUDGET: Duration = Duration::from_secs(5);
/// FR-125 P1 — silence on the remote leg after which the bridge re-binds in
/// band. Well under the shortest UDP mapping timeout seen on NATs and Linux
/// conntrack (30 s for an unreplied flow).
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
/// An unanswered keepalive Bind is re-sent this often, [`KEEPALIVE_SENDS`]
/// times per round.
const KEEPALIVE_RETRY: Duration = Duration::from_secs(2);
const KEEPALIVE_SENDS: u32 = 3;
/// Whole rounds left unanswered before the far relay is declared gone and the
/// bridge ends: about `KEEPALIVE_IDLE + 3 × 3 × 2 s` ≈ 28 s after it stopped.
pub const KEEPALIVE_DEAD_ROUNDS: u32 = 3;

/// FR-125 P4 — the remote `ip:port` of every bridge whose remote leg failed
/// (bind or keeper). Process-wide: the bridge and the runtime that measures
/// relays are different components of one daemon.
static LINK_FAILURES: std::sync::OnceLock<broadcast::Sender<SocketAddr>> =
    std::sync::OnceLock::new();

fn link_failure_sender() -> &'static broadcast::Sender<SocketAddr> {
    LINK_FAILURES.get_or_init(|| broadcast::channel(256).0)
}

/// FR-125 P4 — subscribe to remote endpoints whose backbone leg just failed.
pub fn link_failures() -> broadcast::Receiver<SocketAddr> {
    link_failure_sender().subscribe()
}

fn report_link_failure(remote: SocketAddr) {
    if crate::env::flag("RELAY_LINK_HEALTH", true) {
        // No subscriber (no runtime yet) is not an error: nothing to tell.
        let _ = link_failure_sender().send(remote);
    }
}

/// The remote leg's keeper timings (FR-125 P1); tests shorten them.
#[derive(Clone, Copy, Debug)]
struct Keeper {
    idle: Duration,
    retry: Duration,
    sends: u32,
    dead_rounds: u32,
    tick: Duration,
}
impl Keeper {
    const PRODUCTION: Keeper = Keeper {
        idle: KEEPALIVE_IDLE,
        retry: KEEPALIVE_RETRY,
        sends: KEEPALIVE_SENDS,
        dead_rounds: KEEPALIVE_DEAD_ROUNDS,
        tick: Duration::from_secs(1),
    };
    fn from_env() -> Option<Keeper> {
        crate::env::flag("RELAY_BACKBONE_KEEPALIVE", true).then_some(Keeper::PRODUCTION)
    }
}

/// A local refusal independent of the center's approval. Empty/default is off.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct LocalBackbonePolicy {
    pub enabled: bool,
    /// Explicit physical/private-underlay NIC, never selected from routing.
    pub interface: String,
    pub allowed_cidrs: Vec<IpNet>,
    /// Must include all overlay ranges to prevent recursive underlay routing.
    pub overlay_cidrs: Vec<IpNet>,
}
impl LocalBackbonePolicy {
    pub fn permits(&self, remote: SocketAddr) -> bool {
        cfg!(target_os = "linux")
            && self.enabled
            && valid_interface(&self.interface)
            && remote.port() != 0
            && unicast(remote.ip())
            && self.allowed_cidrs.len() <= MAX_LOCAL_CIDRS
            && self.overlay_cidrs.len() <= MAX_LOCAL_CIDRS
            && !self.overlay_cidrs.is_empty()
            && !self.overlay_cidrs.iter().any(|n| n.contains(&remote.ip()))
            && self.allowed_cidrs.iter().any(|n| {
                // A default route is not an explicit backbone allowlist.
                n.prefix_len() >= if n.addr().is_ipv4() { 8 } else { 32 }
                    && n.contains(&remote.ip())
            })
    }
}

static SERVER_AUTHORIZED_BACKBONE: std::sync::OnceLock<
    std::sync::RwLock<Option<LocalBackbonePolicy>>,
> = std::sync::OnceLock::new();

fn server_authorized_slot() -> &'static std::sync::RwLock<Option<LocalBackbonePolicy>> {
    SERVER_AUTHORIZED_BACKBONE.get_or_init(|| std::sync::RwLock::new(None))
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so
/// carrier filtering and exemption checks behave consistently on dual-stack IPs.
#[inline]
fn normalize_carrier_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Returns `true` for loopback (`127.0.0.0/8`, `::1`), overlay CGNAT
/// (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`) endpoints after normalizing
/// IPv4-mapped IPv6 (`::ffff:a.b.c.d` -> `a.b.c.d`).
///
/// These local/overlay/ULA endpoints are never physical carrier underlay peers
/// and must remain exempt even if listed in a carrier FIB or backbone list.
pub fn is_exempt_non_carrier_ip(ip: IpAddr) -> bool {
    match normalize_carrier_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback() || (a == 100 && (b & 0xC0) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

/// Optional HarborFabric Carrier FIB restriction applied to server-pushed automatic
/// backbone policies when `fabricd` is in `enforce` mode. Explicit operator env
/// overrides (`RELAY_BACKBONE_*` / `BACKBONE_*`) always take precedence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CarrierBackboneFilter {
    /// Explicitly forbidden peer IPs/CIDRs (`authorized_neighbors[*].forbidden_ips`).
    pub forbidden: Vec<IpNet>,
    /// Authorized direct neighbor IPs/CIDRs (`authorized_neighbors[*].allowed_ips`).
    pub authorized: Vec<IpNet>,
    /// All known carrier backbone node IPs/CIDRs (`fib[*].dst_ips`, `default_route.dst_ips`,
    /// and `known_backbone_ips`).
    pub known_carrier: Vec<IpNet>,
}

impl CarrierBackboneFilter {
    /// Returns `true` iff `ip` is carrier-forbidden or belongs to a known non-neighbor
    /// carrier backbone node. Exempt non-carrier IPs (loopback, overlay CGNAT, IPv6 ULA)
    /// and custom external IPs outside the carrier table remain allowed.
    pub fn blocks(&self, ip: IpAddr) -> bool {
        let ip = normalize_carrier_ip(ip);
        if is_exempt_non_carrier_ip(ip) {
            return false;
        }
        if self.forbidden.iter().any(|n| n.contains(&ip)) {
            return true;
        }
        if self.authorized.iter().any(|n| n.contains(&ip)) {
            return false;
        }
        self.known_carrier.iter().any(|n| n.contains(&ip))
    }
}

static CARRIER_BACKBONE_FILTER: std::sync::OnceLock<
    std::sync::RwLock<Option<CarrierBackboneFilter>>,
> = std::sync::OnceLock::new();

fn carrier_filter_slot() -> &'static std::sync::RwLock<Option<CarrierBackboneFilter>> {
    CARRIER_BACKBONE_FILTER.get_or_init(|| std::sync::RwLock::new(None))
}

/// Install or clear the runtime HarborFabric Carrier FIB filter applied to
/// server-pushed automatic backbone policies. Returns `true` when the effective
/// [`configured_local_policy`] changed.
pub fn set_runtime_carrier_backbone_filter(filter: Option<CarrierBackboneFilter>) -> bool {
    let before_local = configured_local_policy();
    let before_dest = configured_destination_policy();
    *carrier_filter_slot()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = filter;
    configured_local_policy() != before_local || configured_destination_policy() != before_dest
}

/// Returns `true` when the operator explicitly configured any manual backbone env
/// override (`RELAY_BACKBONE_ENABLED` / `BACKBONE_*`), preserving operator freedom.
#[cfg(target_os = "linux")]
pub fn has_manual_backbone_env_override() -> bool {
    [
        "RELAY_BACKBONE_ENABLED",
        "BACKBONE_INTERFACE",
        "BACKBONE_ALLOWED_CIDRS",
        "BACKBONE_OVERLAY_CIDRS",
    ]
    .into_iter()
    .any(|k| crate::env::node_env(k).is_some())
}

#[cfg(not(target_os = "linux"))]
pub fn has_manual_backbone_env_override() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn default_overlay_exclusion_cidrs() -> Vec<IpNet> {
    vec![
        "100.64.0.0/10".parse().expect("valid IPv4 overlay CIDR"),
        "fd72:6f6f:6d6c::/48"
            .parse()
            .expect("valid IPv6 overlay CIDR"),
    ]
}

#[cfg(target_os = "linux")]
fn detect_egress_physical_interface(target: SocketAddr, overlay_cidrs: &[IpNet]) -> Option<String> {
    let bind_addr: SocketAddr = if target.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
    sock.connect(target).ok()?;
    let local_ip = sock.local_addr().ok()?.ip();
    if overlay_cidrs.iter().any(|n| n.contains(&local_ip)) {
        return None;
    }
    let ifaces = if_addrs::get_if_addrs().ok()?;
    // Collect any interface that carries an overlay address so we never pick an
    // overlay TUN interface even on a multi-address virtual adapter.
    let overlay_ifaces: std::collections::HashSet<String> = ifaces
        .iter()
        .filter(|i| overlay_cidrs.iter().any(|n| n.contains(&i.ip())))
        .map(|i| i.name.clone())
        .collect();
    for iface in ifaces {
        if iface.is_loopback()
            || !valid_interface(&iface.name)
            || iface.name.starts_with("mh")
            || iface.name.starts_with("tun")
            || iface.name.starts_with("utun")
            || overlay_ifaces.contains(&iface.name)
            || std::path::Path::new(&format!("/sys/class/net/{}/tun_flags", iface.name)).exists()
        {
            continue;
        }
        if iface.ip() == local_ip {
            let probe = std::net::UdpSocket::bind(bind_addr).ok()?;
            if pin_interface(&socket2::SockRef::from(&probe), &iface.name).is_ok() {
                return Some(iface.name);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn build_auto_local_policy_from_endpoints(endpoints: &[String]) -> Option<LocalBackbonePolicy> {
    if endpoints.is_empty() {
        return None;
    }
    let overlay_cidrs = default_overlay_exclusion_cidrs();
    let mut allowed_cidrs: Vec<IpNet> = Vec::new();
    let mut detected_iface: Option<String> = None;
    for raw in endpoints.iter().take(MAX_LOCAL_CIDRS) {
        let Ok(ep) = raw.parse::<SocketAddr>() else {
            continue;
        };
        if ep.port() == 0 || !unicast(ep.ip()) || overlay_cidrs.iter().any(|n| n.contains(&ep.ip()))
        {
            continue;
        }
        if detected_iface.is_none() {
            detected_iface = detect_egress_physical_interface(ep, &overlay_cidrs);
        }
        let host_net = match ep.ip() {
            IpAddr::V4(v4) => IpNet::from(ipnet::Ipv4Net::new(v4, 32).ok()?),
            IpAddr::V6(v6) => IpNet::from(ipnet::Ipv6Net::new(v6, 128).ok()?),
        };
        if !allowed_cidrs.contains(&host_net) {
            allowed_cidrs.push(host_net);
        }
    }
    let interface = detected_iface?;
    if allowed_cidrs.is_empty() {
        return None;
    }
    Some(LocalBackbonePolicy {
        enabled: true,
        interface,
        allowed_cidrs,
        overlay_cidrs,
    })
}

/// Update the server-authorized runtime backbone policy from `PeerRelayServe`.
/// Returns `true` when the effective [`configured_local_policy`] changed.
pub fn set_runtime_server_backbone_endpoints(serve: bool, endpoints: &[String]) -> bool {
    let before_local = configured_local_policy();
    let before_dest = configured_destination_policy();
    #[cfg(target_os = "linux")]
    let next = if serve {
        build_auto_local_policy_from_endpoints(endpoints)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let next: Option<LocalBackbonePolicy> = {
        let _ = (serve, endpoints);
        None
    };
    *server_authorized_slot()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = next;
    configured_local_policy() != before_local || configured_destination_policy() != before_dest
}

/// Read explicit native configuration when any `RELAY_BACKBONE_*` / `BACKBONE_*`
/// override is set; otherwise fall back on Linux to the server-authorized
/// `PeerRelayServe` backbone endpoint policy. Missing or malformed manual
/// CIDRs still fail closed.
#[cfg(not(target_os = "linux"))]
pub fn configured_local_policy() -> Option<LocalBackbonePolicy> {
    None
}

/// Destination-authorized backbone policy BEFORE applying the local carrier
/// direct-transport filter (`BUG-03` / Codex R1 #4). Used by `relay_server`
/// route reconciliation and managed-route bridge admission so authorized
/// `fabricd` managed routes (`mh-bb-*`) are never blocked just because direct
/// UDP transport is prohibited for that carrier peer.
#[cfg(not(target_os = "linux"))]
pub fn configured_destination_policy() -> Option<LocalBackbonePolicy> {
    None
}

#[cfg(target_os = "linux")]
pub fn configured_destination_policy() -> Option<LocalBackbonePolicy> {
    if !has_manual_backbone_env_override() {
        return server_authorized_slot()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
    }
    configured_manual_policy()
}

#[cfg(target_os = "linux")]
pub fn configured_local_policy() -> Option<LocalBackbonePolicy> {
    if !has_manual_backbone_env_override() {
        let mut policy = server_authorized_slot()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        let filter = carrier_filter_slot()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(filter) = filter {
            policy
                .allowed_cidrs
                .retain(|allowed| !filter.blocks(allowed.addr()));
            if policy.allowed_cidrs.is_empty() {
                return None;
            }
        }
        return Some(policy);
    }
    configured_manual_policy()
}

#[cfg(target_os = "linux")]
fn configured_manual_policy() -> Option<LocalBackbonePolicy> {
    if !crate::env::flag("RELAY_BACKBONE_ENABLED", false) {
        return None;
    }
    let parse = |key: &str| -> Option<Vec<IpNet>> {
        let raw = crate::env::node_env(key)?;
        let parts = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        if parts.is_empty() || parts.len() > MAX_LOCAL_CIDRS {
            return None;
        }
        parts.into_iter().map(|s| s.parse::<IpNet>().ok()).collect()
    };
    let interface = crate::env::node_env("BACKBONE_INTERFACE")?;
    if !valid_interface(&interface) {
        return None;
    }
    // Probe only a local ephemeral socket: no datagram or route mutation.
    // Missing NIC or missing setsockopt privilege must not advertise readiness.
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    pin_interface(&socket2::SockRef::from(&probe), &interface).ok()?;
    let allowed_cidrs = parse("BACKBONE_ALLOWED_CIDRS")?;
    let overlay_cidrs = parse("BACKBONE_OVERLAY_CIDRS")?;
    if allowed_cidrs
        .iter()
        .any(|n| n.prefix_len() < if n.addr().is_ipv4() { 8 } else { 32 })
    {
        return None;
    }
    Some(LocalBackbonePolicy {
        enabled: true,
        interface,
        allowed_cidrs,
        overlay_cidrs,
    })
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "lo"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

#[cfg(target_os = "linux")]
pub(crate) fn pin_interface(socket: &socket2::SockRef<'_>, name: &str) -> io::Result<()> {
    if !valid_interface(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "explicit backbone interface required",
        ));
    }
    socket.bind_device(Some(name.as_bytes()))?;
    if socket.device()?.as_deref() != Some(name.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "backbone interface readback mismatch",
        ));
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn pin_interface(_socket: &socket2::SockRef<'_>, _name: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native backbone bridging currently requires Linux interface pinning",
    ))
}

pub fn path_enabled() -> bool {
    crate::env::flag("OVERLAY_BACKBONE_ENABLED", false)
}

fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 240
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

/// One server-issued, independently authorized relay session leg. The secret
/// is an existing org-relay bind capability, not an SSH or WG private key.
pub struct BridgeLeg {
    pub relay: SocketAddr,
    pub vni: u32,
    pub generation: u64,
    pub secret: BindSecret,
}
/// A trusted caller must derive this from an approved same-tenant graph. This
/// type itself does NOT authenticate a request or authorize a remote client.
pub struct AuthorizedBridgeGrant {
    pub source_relay_id: String,
    pub target_relay_id: String,
    pub local: BridgeLeg,
    pub remote: BridgeLeg,
    pub lifetime: Duration,
}

pub struct BridgeHandle {
    task: Option<JoinHandle<io::Result<()>>>,
    cancel: watch::Sender<bool>,
    local_addrs: [SocketAddr; 2],
}
impl BridgeHandle {
    pub fn local_addrs(&self) -> [SocketAddr; 2] {
        self.local_addrs
    }
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }
    /// Wait without detaching the task if the owning future is cancelled.
    pub async fn wait(&mut self) -> io::Result<()> {
        let result = match self.task.as_mut().unwrap().await {
            Ok(result) => result,
            Err(e) => Err(io::Error::other(e)),
        };
        self.task.take();
        result
    }
    pub async fn shutdown(mut self) -> io::Result<()> {
        self.cancel.send_replace(true);
        match self.task.take().unwrap().await {
            Ok(result) => result,
            Err(e) => Err(io::Error::other(e)),
        }
    }
}
impl Drop for BridgeHandle {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Bind exactly two authenticated sessions, then start the bridge. The local
/// leg MUST equal the daemon's actual listener (provided independently of the
/// grant); the remote leg additionally needs device-local CIDR approval.
/// No listener, registration, or permissive policy is created implicitly.
pub async fn start_authorized_bridge(
    grant: AuthorizedBridgeGrant,
    actual_local_listener: SocketAddr,
    policy: &LocalBackbonePolicy,
) -> io::Result<BridgeHandle> {
    start_authorized_bridge_via(grant, actual_local_listener, policy, None).await
}

/// Like [`start_authorized_bridge`], optionally routing the remote leg's UDP
/// datagrams through a local `fabricd` loopback listener (`remote_via_local`).
///
/// Security and health invariants stay keyed to the REAL remote endpoint:
/// - `policy.permits(grant.remote.relay)` is ALWAYS validated against the real
///   remote IP (never `remote_via_local`).
/// - [`link_failures`] ALWAYS reports `grant.remote.relay` (never the loopback
///   proxy port).
/// - When `remote_via_local` is `Some(local_fabric_addr)`, `SO_BINDTODEVICE` is
///   skipped on the `right` socket because `fabricd` pins its own upstream
///   socket to `egress_if`. When `None`, `right` pins directly to
///   `policy.interface` verbatim as today.
pub async fn start_authorized_bridge_via(
    grant: AuthorizedBridgeGrant,
    actual_local_listener: SocketAddr,
    policy: &LocalBackbonePolicy,
    remote_via_local: Option<SocketAddr>,
) -> io::Result<BridgeHandle> {
    if grant.source_relay_id.is_empty()
        || grant.target_relay_id.is_empty()
        || grant.source_relay_id == grant.target_relay_id
        || grant.local.relay != actual_local_listener
        || !actual_local_listener.ip().is_loopback()
        || !policy.permits(grant.remote.relay)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "backbone grant/local policy refused",
        ));
    }
    if let Some(via) = remote_via_local
        && (!via.ip().is_loopback() || via.port() == 0 || via == actual_local_listener)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "remote_via_local must be a non-zero loopback address distinct from local relay",
        ));
    }
    let interface = if remote_via_local.is_some() {
        None
    } else {
        Some(policy.interface.as_str())
    };
    bind_and_start_via(grant, interface, remote_via_local, Keeper::from_env()).await
}

#[cfg(test)]
async fn bind_and_start(
    grant: AuthorizedBridgeGrant,
    interface: Option<&str>,
) -> io::Result<BridgeHandle> {
    bind_and_start_via(grant, interface, None, Keeper::from_env()).await
}

#[cfg(test)]
async fn bind_and_start_with(
    grant: AuthorizedBridgeGrant,
    interface: Option<&str>,
    keeper: Option<Keeper>,
) -> io::Result<BridgeHandle> {
    bind_and_start_via(grant, interface, None, keeper).await
}

async fn bind_and_start_via(
    grant: AuthorizedBridgeGrant,
    interface: Option<&str>,
    remote_via_local: Option<SocketAddr>,
    keeper: Option<Keeper>,
) -> io::Result<BridgeHandle> {
    let started = std::time::Instant::now();
    let lifetime = grant.lifetime.min(MAX_BRIDGE_LIFETIME);
    if grant.lifetime.is_zero()
        || grant.local.relay == grant.remote.relay
        || !vni_is_mintable(grant.local.vni)
        || !vni_is_mintable(grant.remote.vni)
        || grant.local.generation == 0
        || grant.remote.generation == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid two-leg backbone grant",
        ));
    }
    let remote_wire = remote_via_local.unwrap_or(grant.remote.relay);
    let constrained = crate::env::is_constrained_memory_host();
    let bind_sock = |ip: IpAddr| async move {
        let sock = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
        let _ = crate::overlay::sockbuf::tune_relay_socket(&sock, constrained);
        Ok::<_, io::Error>(Arc::new(sock))
    };
    let left = bind_sock(grant.local.relay.ip()).await?;
    let right = bind_sock(remote_wire.ip()).await?;
    // Only the direct private REMOTE leg is pinned to a physical NIC. Pinning a
    // loopback hop (our own 127.0.0.1 listener or local `fabricd` proxy) to an
    // underlay NIC would make loopback unreachable; `fabricd` pins its own
    // upstream socket to `egress_if`.
    if let Some(interface) = interface {
        pin_interface(&socket2::SockRef::from(right.as_ref()), interface)?;
    }
    tokio::try_join!(bind_leg(&left, &grant.local, grant.local.relay), async {
        bind_leg(&right, &grant.remote, remote_wire)
            .await
            .inspect_err(|e| {
                // Only "nobody answered" is news about the link; a local socket
                // error is about this host. Always report the REAL remote endpoint.
                if e.kind() == io::ErrorKind::TimedOut {
                    report_link_failure(grant.remote.relay);
                }
            })
    })?;
    let local_addrs = [left.local_addr()?, right.local_addr()?];
    let (cancel, mut cancelled) = watch::channel(false);
    let lifetime = lifetime.saturating_sub(started.elapsed());
    if lifetime.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "backbone grant expired during bind",
        ));
    }
    let task = tokio::spawn(async move {
        // No application queue: one bounded datagram per direction; awaiting
        // send propagates backpressure instead of retaining unbounded packets.
        tokio::select! {
            r = forward(&left, &grant.local, grant.local.relay, &right, &grant.remote, remote_wire) => r,
            r = forward_remote(&right, &grant.remote, remote_wire, &left, &grant.local, grant.local.relay, keeper) => r,
            _ = tokio::time::sleep(lifetime) => Ok(()),
            _ = cancelled.changed() => Ok(()),
        }
    });
    Ok(BridgeHandle {
        task: Some(task),
        cancel,
        local_addrs,
    })
}

async fn bind_leg(sock: &UdpSocket, leg: &BridgeLeg, wire_addr: SocketAddr) -> io::Result<()> {
    // Control-WS delivery to the two relays is independent. Retry a fresh
    // nonce inside one bounded budget when Serve has not arrived remotely.
    let started = std::time::Instant::now();
    loop {
        let left = BIND_BUDGET.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "backbone bind budget elapsed",
            ));
        }
        match client::bind(
            sock,
            wire_addr,
            leg.vni,
            leg.generation,
            &leg.secret,
            left.min(Duration::from_millis(1500)),
        )
        .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.is_no_answer() => continue,
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    e.to_string(),
                ));
            }
        }
    }
}

/// Per-bridge receive ring uses the compact profile (`16 × 2048 B = 32 KiB`
/// normal, `8 × 2048 B = 16 KiB` constrained) rather than `new_gro` (`2 MiB`),
/// matching `orgrelay/client`. Each relay can hold up to `MAX_SESSIONS_PER_RELAY`
/// (256) concurrent two-leg bridges (512 sockets); `HEADER_LEN + MAX_CIPHERTEXT`
/// is `1408 B <= 2048 B`, and under jemalloc + THP a `2 MiB` GRO arena faults a
/// full `2 MiB` `AnonHugePage` per leg (`4 MiB`/bridge, >650 MiB on busy hubs),
/// triggering cgroup `MemoryHigh` throttling and OOM kills.
fn new_backbone_batch_recv(input: &UdpSocket, constrained: bool) -> io::Result<BatchRecv> {
    let slots = if constrained {
        COMPACT_SLOTS_CONSTRAINED
    } else {
        COMPACT_SLOTS_DEFAULT
    };
    BatchRecv::new_compact(input, slots)
}

async fn forward(
    input: &UdpSocket,
    from: &BridgeLeg,
    from_wire: SocketAddr,
    output: &UdpSocket,
    to: &BridgeLeg,
    to_wire: SocketAddr,
) -> io::Result<()> {
    let constrained = crate::env::is_constrained_memory_host();
    let mut batch = new_backbone_batch_recv(input, constrained)?;
    let out_hdr = OrgRelayHeader {
        control: false,
        vni: to.vni,
    }
    .encode();
    let gso_cap = if constrained { GSO_MIN_CAP } else { GSO_MAX_CAP };
    let telemetry = UdpSocketTelemetry::default();
    let mut scratch = Vec::<u8>::with_capacity(if constrained { 16 * 1024 } else { 64 * 1024 });
    let mut slices = Vec::<(usize, usize)>::with_capacity(SEND_BATCH_MAX);
    let mut dropped = 0u8;

    loop {
        let msgs = batch.recv_with_telemetry(input, Some(&telemetry)).await?;
        scratch.clear();
        slices.clear();

        for slot in 0..msgs {
            let (source, dgs) = batch.datagrams_ref(slot);
            if source != from_wire {
                for _ in dgs {
                    dropped = dropped.saturating_add(1);
                }
                continue;
            }
            for pkt in dgs {
                if pkt.len() <= HEADER_LEN + MAX_CIPHERTEXT
                    && let Some((vni, payload)) = parse_data(pkt)
                    && vni == from.vni
                {
                    let off = scratch.len();
                    scratch.extend_from_slice(&out_hdr);
                    scratch.extend_from_slice(payload);
                    slices.push((off, HEADER_LEN + payload.len()));
                    dropped = 0;
                    if slices.len() == SEND_BATCH_MAX {
                        udp_batch::send_same_dst_packed(
                            output,
                            to_wire,
                            &scratch,
                            &slices,
                            gso_cap,
                            Some(&telemetry),
                        )
                        .await?;
                        scratch.clear();
                        slices.clear();
                    }
                } else {
                    dropped = dropped.saturating_add(1);
                }
            }
        }

        if !slices.is_empty() {
            udp_batch::send_same_dst_packed(
                output,
                to_wire,
                &scratch,
                &slices,
                gso_cap,
                Some(&telemetry),
            )
            .await?;
            scratch.clear();
            slices.clear();
        }

        if dropped >= 64 {
            tokio::task::yield_now().await;
            dropped = 0;
        }
    }
}

/// The remote leg's direction (far relay → local relay), plus its keeper
/// (module docs, FR-125 P1). Without a keeper it is exactly [`forward`].
async fn forward_remote(
    input: &UdpSocket,
    from: &BridgeLeg,
    from_wire: SocketAddr,
    output: &UdpSocket,
    to: &BridgeLeg,
    to_wire: SocketAddr,
    keeper: Option<Keeper>,
) -> io::Result<()> {
    let Some(k) = keeper else {
        return forward(input, from, from_wire, output, to, to_wire).await;
    };
    let constrained = crate::env::is_constrained_memory_host();
    let mut batch = new_backbone_batch_recv(input, constrained)?;
    let out_hdr = OrgRelayHeader {
        control: false,
        vni: to.vni,
    }
    .encode();
    let gso_cap = if constrained { GSO_MIN_CAP } else { GSO_MAX_CAP };
    let telemetry = UdpSocketTelemetry::default();
    let mut scratch = Vec::<u8>::with_capacity(if constrained { 16 * 1024 } else { 64 * 1024 });
    let mut slices = Vec::<(usize, usize)>::with_capacity(SEND_BATCH_MAX);
    let mut answers = Vec::<[u8; super::wire::CONTROL_FRAME_LEN]>::new();

    let bind_frame = |nonce: &Nonce| {
        ControlFrame::Bind {
            nonce: *nonce,
            tag1: tag1(&from.secret, from.vni, from.generation, nonce),
        }
        .encode(from.vni)
    };
    let mut dropped = 0u8;
    // The bind that started the bridge was just answered.
    let mut last_heard = Instant::now();
    // The outstanding keepalive Bind: its nonce, when it last left, how often.
    let mut pending: Option<(Nonce, Instant, u32)> = None;
    let mut unanswered = 0u32;
    let mut tick = tokio::time::interval(k.tick);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            r = batch.recv_with_telemetry(input, Some(&telemetry)) => {
                let msgs = r?;
                scratch.clear();
                slices.clear();
                answers.clear();

                for slot in 0..msgs {
                    let (source, dgs) = batch.datagrams_ref(slot);
                    if source != from_wire {
                        for _ in dgs {
                            dropped = dropped.saturating_add(1);
                        }
                        continue;
                    }
                    for pkt in dgs {
                        if pkt.len() <= HEADER_LEN + MAX_CIPHERTEXT {
                            if let Some((vni, payload)) = parse_data(pkt) {
                                if vni == from.vni {
                                    let off = scratch.len();
                                    scratch.extend_from_slice(&out_hdr);
                                    scratch.extend_from_slice(payload);
                                    slices.push((off, HEADER_LEN + payload.len()));
                                    last_heard = Instant::now();
                                    unanswered = 0;
                                    dropped = 0;
                                    if slices.len() == SEND_BATCH_MAX {
                                        udp_batch::send_same_dst_packed(
                                            output,
                                            to_wire,
                                            &scratch,
                                            &slices,
                                            gso_cap,
                                            Some(&telemetry),
                                        )
                                        .await?;
                                        scratch.clear();
                                        slices.clear();
                                    }
                                    continue;
                                }
                            } else if let Some((
                                vni,
                                ControlFrame::Challenge { nonce, cookie },
                            )) = ControlFrame::decode(pkt)
                            {
                                // Only the Challenge echoing OUR outstanding Bind.
                                if vni == from.vni && pending.is_some_and(|(p, _, _)| p == nonce) {
                                    let answer = ControlFrame::Answer {
                                        nonce,
                                        cookie,
                                        tag2: tag2(&from.secret, &cookie, &nonce),
                                    }
                                    .encode(from.vni);
                                    answers.push(answer);
                                    pending = None;
                                    last_heard = Instant::now();
                                    unanswered = 0;
                                    continue;
                                }
                            }
                        }
                        dropped = dropped.saturating_add(1);
                    }
                }

                for answer in &answers {
                    input.send_to(answer, from_wire).await?;
                }
                answers.clear();

                if !slices.is_empty() {
                    udp_batch::send_same_dst_packed(
                        output,
                        to_wire,
                        &scratch,
                        &slices,
                        gso_cap,
                        Some(&telemetry),
                    )
                    .await?;
                    scratch.clear();
                    slices.clear();
                }

                if dropped >= 64 {
                    tokio::task::yield_now().await;
                    dropped = 0;
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                match pending {
                    None if now.duration_since(last_heard) >= k.idle => {
                        let nonce = client::fresh_nonce();
                        input.send_to(&bind_frame(&nonce), from_wire).await?;
                        pending = Some((nonce, now, 1));
                    }
                    Some((nonce, sent, n)) if now.duration_since(sent) >= k.retry => {
                        if n < k.sends {
                            input.send_to(&bind_frame(&nonce), from_wire).await?;
                            pending = Some((nonce, now, n + 1));
                        } else {
                            pending = None;
                            unanswered += 1;
                            if unanswered >= k.dead_rounds {
                                tracing::warn!(
                                    relay = %from.relay,
                                    rounds = unanswered,
                                    "org-relay backbone: the far relay stopped answering on the remote leg — ending the bridge"
                                );
                                report_link_failure(from.relay);
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "backbone remote leg unanswered",
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::orgrelay::{
        bind::CookieKey,
        server::{RelayHandle, RelayServer, RelayStats},
        session::{Member, Session},
        wire::build_data,
    };
    use std::time::Instant;
    #[test]
    #[cfg(target_os = "linux")]
    fn local_default_and_overlay_or_metadata_destinations_are_refused() {
        let remote: SocketAddr = "10.10.1.2:3478".parse().unwrap();
        assert!(!LocalBackbonePolicy::default().permits(remote));
        let mut p = LocalBackbonePolicy {
            enabled: true,
            interface: "eth-test".into(),
            allowed_cidrs: vec!["10.10.1.0/24".parse().unwrap()],
            overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
        };
        assert!(p.permits(remote));
        for addr in [
            "10.10.2.2:3478",
            "169.254.169.254:80",
            "127.0.0.1:3478",
            "100.64.0.2:3478",
            "10.10.1.2:0",
        ] {
            assert!(!p.permits(addr.parse().unwrap()));
        }
        p.overlay_cidrs = vec!["10.10.1.0/24".parse().unwrap()];
        assert!(!p.permits(remote));
        p.overlay_cidrs.clear();
        assert!(!p.permits(remote));
    }
    struct TestRelay {
        addr: SocketAddr,
        stats: Arc<RelayStats>,
        _handle: RelayHandle,
        task: JoinHandle<()>,
    }
    impl Drop for TestRelay {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    async fn relay(vni: u32, secrets: [[u8; 32]; 2]) -> TestRelay {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let stats = Arc::new(RelayStats::default());
        let (server, handle) = RelayServer::new(CookieKey::from_bytes([7; 32]), stats.clone());
        let now = Instant::now();
        assert!(handle.install(Session {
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
                },
            ],
            bound: [None, None],
            max_lifetime: now + Duration::from_secs(30),
            idle_deadline: now + Duration::from_secs(30),
            bind_deadline: now + Duration::from_secs(10)
        }));
        let task = tokio::spawn(server.serve(sock));
        TestRelay {
            addr,
            stats,
            _handle: handle,
            task,
        }
    }
    async fn end(relay: &TestRelay, vni: u32, secret: [u8; 32]) -> UdpSocket {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client::bind(
            &sock,
            relay.addr,
            vni,
            1,
            &BindSecret::from_bytes(secret),
            BIND_BUDGET,
        )
        .await
        .unwrap();
        sock
    }
    #[tokio::test]
    async fn two_real_relays_bridge_both_directions_preserving_opaque_datagrams_and_shutdown() {
        let a = relay(41, [[11; 32], [12; 32]]).await;
        let b = relay(83, [[21; 32], [22; 32]]).await;
        let left = end(&a, 41, [11; 32]).await;
        let right = end(&b, 83, [22; 32]).await;
        // Engine fixture binds real authenticated legs directly; production
        // wrapper's separate CIDR gate is tested above and never bypassed there.
        let h = bind_and_start(
            AuthorizedBridgeGrant {
                source_relay_id: "left".into(),
                target_relay_id: "right".into(),
                local: BridgeLeg {
                    relay: a.addr,
                    vni: 41,
                    generation: 1,
                    secret: BindSecret::from_bytes([12; 32]),
                },
                remote: BridgeLeg {
                    relay: b.addr,
                    vni: 83,
                    generation: 1,
                    secret: BindSecret::from_bytes([21; 32]),
                },
                lifetime: Duration::from_secs(30),
            },
            None,
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while a.stats.snapshot().bound < 2 || b.stats.snapshot().bound < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut recv = [0u8; 2048];
        // Invalid peer and oversize data may not become truncated ciphertext.
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let input = SocketAddr::new("127.0.0.1".parse().unwrap(), h.local_addrs()[0].port());
        stranger
            .send_to(&build_data(41, b"forged"), input)
            .await
            .unwrap();
        left.send_to(&build_data(41, &vec![9; MAX_CIPHERTEXT + 1]), a.addr)
            .await
            .unwrap();
        for len in [1, 85, 1312, MAX_CIPHERTEXT] {
            let payload: Vec<_> = (0..len).map(|n| (n % 251) as u8).collect();
            left.send_to(&build_data(41, &payload), a.addr)
                .await
                .unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), right.recv_from(&mut recv))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(from, b.addr);
            let (vni, bytes) = parse_data(&recv[..n]).unwrap();
            assert_eq!(vni, 83);
            assert_eq!(bytes, payload);
            right
                .send_to(&build_data(83, &payload), b.addr)
                .await
                .unwrap();
            let (n, from) = tokio::time::timeout(Duration::from_secs(2), left.recv_from(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, a.addr);
            let (vni, bytes) = parse_data(&recv[..n]).unwrap();
            assert_eq!(vni, 41);
            assert_eq!(bytes, payload);
        }
        let addrs = h.local_addrs();
        h.shutdown().await.unwrap();
        for addr in addrs {
            let rebound = UdpSocket::bind(addr).await.unwrap();
            assert_eq!(rebound.local_addr().unwrap(), addr);
        }
    }
    /// A UDP NAT as a line's stateful forwarder behaves (FR-125): packets from
    /// the inside leave through an outside socket; once the flow has been idle
    /// for `expire` the mapping is gone and the next packet leaves from a fresh
    /// port. Replies return to the newest inside source only.
    async fn line_nat(target: SocketAddr, expire: Duration) -> (SocketAddr, JoinHandle<()>) {
        let inside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let entry = inside.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut outside: Option<UdpSocket> = None;
            let mut peer: Option<SocketAddr> = None;
            let mut last = Instant::now();
            let mut a = [0u8; 2048];
            let mut b = [0u8; 2048];
            loop {
                if outside.is_some() && last.elapsed() >= expire {
                    outside = None;
                }
                let out_recv = async {
                    match &outside {
                        Some(o) => o.recv_from(&mut b).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    r = inside.recv_from(&mut a) => {
                        let Ok((n, from)) = r else { return };
                        if outside.is_none() {
                            outside = Some(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        }
                        peer = Some(from);
                        last = Instant::now();
                        let _ = outside.as_ref().unwrap().send_to(&a[..n], target).await;
                    }
                    r = out_recv => {
                        let Ok((n, from)) = r else { return };
                        if from == target && let Some(p) = peer {
                            last = Instant::now();
                            let _ = inside.send_to(&b[..n], p).await;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        });
        (entry, task)
    }
    fn fast_keeper() -> Keeper {
        Keeper {
            idle: Duration::from_millis(150),
            retry: Duration::from_millis(100),
            sends: 2,
            dead_rounds: 2,
            tick: Duration::from_millis(25),
        }
    }
    fn grant_through(a: &TestRelay, remote: SocketAddr) -> AuthorizedBridgeGrant {
        AuthorizedBridgeGrant {
            source_relay_id: "left".into(),
            target_relay_id: "right".into(),
            local: BridgeLeg {
                relay: a.addr,
                vni: 41,
                generation: 1,
                secret: BindSecret::from_bytes([12; 32]),
            },
            remote: BridgeLeg {
                relay: remote,
                vni: 83,
                generation: 1,
                secret: BindSecret::from_bytes([21; 32]),
            },
            lifetime: Duration::from_secs(30),
        }
    }
    async fn round_trip(
        left: &UdpSocket,
        a: &TestRelay,
        right: &UdpSocket,
        b: &TestRelay,
        tag: u8,
    ) -> bool {
        let mut recv = [0u8; 2048];
        left.send_to(&build_data(41, &[tag; 64]), a.addr)
            .await
            .unwrap();
        let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(1), right.recv_from(&mut recv)).await
        else {
            return false;
        };
        if parse_data(&recv[..n]) != Some((83, &[tag; 64][..])) {
            return false;
        }
        right
            .send_to(&build_data(83, &[tag; 64]), b.addr)
            .await
            .unwrap();
        matches!(
            tokio::time::timeout(Duration::from_secs(1), left.recv_from(&mut recv)).await,
            Ok(Ok((n, _))) if parse_data(&recv[..n]) == Some((41, &[tag; 64][..]))
        )
    }
    /// FR-125 P1 — a backbone edge over a line whose NAT drops a quiet flow
    /// (any stateful forwarder, one-way lines included) still carries the
    /// pair after a silence longer than the mapping lives: the bridge's
    /// keeper re-binds before it lapses. Without the keeper the next packet
    /// leaves from a fresh port, the far relay drops it as unbound, and the
    /// pair is a black hole.
    #[tokio::test]
    async fn a_quiet_bridge_over_an_expiring_nat_still_carries_the_pair() {
        let a = relay(41, [[11; 32], [12; 32]]).await;
        let b = relay(83, [[21; 32], [22; 32]]).await;
        let (entry, nat) = line_nat(b.addr, Duration::from_millis(400)).await;
        let left = end(&a, 41, [11; 32]).await;
        let right = end(&b, 83, [22; 32]).await;
        let h = bind_and_start_with(grant_through(&a, entry), None, Some(fast_keeper()))
            .await
            .unwrap();
        assert!(round_trip(&left, &a, &right, &b, 1).await, "fresh bridge");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(
            round_trip(&left, &a, &right, &b, 2).await,
            "after a silence longer than the line's NAT mapping"
        );
        h.shutdown().await.unwrap();
        nat.abort();
    }
    /// FR-125 P1 — a far relay that stops answering ends the bridge instead
    /// of leaving it a silent black hole.
    #[tokio::test]
    async fn a_bridge_whose_far_relay_stops_answering_ends() {
        let a = relay(41, [[11; 32], [12; 32]]).await;
        let b = relay(83, [[21; 32], [22; 32]]).await;
        let far = b.addr;
        let _left = end(&a, 41, [11; 32]).await;
        let _right = end(&b, 83, [22; 32]).await;
        let mut failures = link_failures();
        let mut h = bind_and_start_with(grant_through(&a, far), None, Some(fast_keeper()))
            .await
            .unwrap();
        drop(b);
        let r = tokio::time::timeout(Duration::from_secs(3), h.wait())
            .await
            .expect("the bridge ends on its own");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // FR-125 P4 — the dead leg is reported as the LINK to `far`.
        assert!(reported(&mut failures, far).await);
    }

    /// Drain `rx` (other tests share the process-wide channel) for `ep`.
    async fn reported(rx: &mut broadcast::Receiver<SocketAddr>, ep: SocketAddr) -> bool {
        let until = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            match tokio::time::timeout_at(until, rx.recv()).await {
                Ok(Ok(got)) if got == ep => return true,
                Ok(Ok(_)) | Ok(Err(broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => return false,
            }
        }
    }

    /// FR-125 P4 — a remote leg whose bind is never answered (a line that
    /// lets nothing through) reports the link; a bridge that ends because it
    /// was told to reports nothing.
    #[tokio::test]
    async fn a_remote_bind_nobody_answers_reports_the_link_and_a_shutdown_does_not() {
        let a = relay(41, [[11; 32], [12; 32]]).await;
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead = silent.local_addr().unwrap();
        let mut failures = link_failures();
        let _left = end(&a, 41, [11; 32]).await;
        let err = bind_and_start_with(grant_through(&a, dead), None, Some(fast_keeper()))
            .await
            .err()
            .expect("nothing answers the remote bind");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(reported(&mut failures, dead).await);

        let b = relay(83, [[21; 32], [22; 32]]).await;
        let _right = end(&b, 83, [22; 32]).await;
        let h = bind_and_start_with(grant_through(&a, b.addr), None, Some(fast_keeper()))
            .await
            .unwrap();
        h.shutdown().await.unwrap();
        assert!(!reported(&mut failures, b.addr).await);
    }
    #[tokio::test]
    async fn unauthorized_bridge_refused_before_any_bind_or_task() {
        let grant = AuthorizedBridgeGrant {
            source_relay_id: "a".into(),
            target_relay_id: "b".into(),
            local: BridgeLeg {
                relay: "127.0.0.1:3478".parse().unwrap(),
                vni: 41,
                generation: 1,
                secret: BindSecret::from_bytes([1; 32]),
            },
            remote: BridgeLeg {
                relay: "10.0.0.1:3478".parse().unwrap(),
                vni: 83,
                generation: 1,
                secret: BindSecret::from_bytes([2; 32]),
            },
            lifetime: Duration::from_secs(30),
        };
        let err = start_authorized_bridge(
            grant,
            "127.0.0.1:3478".parse().unwrap(),
            &LocalBackbonePolicy::default(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
    #[test]
    fn interface_name_is_explicit_and_never_loopback_or_an_empty_unbind() {
        for name in ["", "lo", "bad/name", "x\0y", "0123456789012345"] {
            assert!(!valid_interface(name));
        }
        for name in ["eth0", "enp2s0", "private.42"] {
            assert!(valid_interface(name));
        }
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn invalid_nic_fails_before_sending_any_bind_datagram() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let policy = LocalBackbonePolicy {
            enabled: true,
            interface: "mh-nonexistent".into(),
            allowed_cidrs: vec!["10.20.0.2/32".parse().unwrap()],
            overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
        };
        let grant = AuthorizedBridgeGrant {
            source_relay_id: "a".into(),
            target_relay_id: "b".into(),
            local: BridgeLeg {
                relay: local,
                vni: 41,
                generation: 1,
                secret: BindSecret::from_bytes([1; 32]),
            },
            remote: BridgeLeg {
                relay: "10.20.0.2:3478".parse().unwrap(),
                vni: 83,
                generation: 1,
                secret: BindSecret::from_bytes([2; 32]),
            },
            lifetime: Duration::from_secs(30),
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            start_authorized_bridge(grant, local, &policy),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        let mut bytes = [0u8; 256];
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.recv_from(&mut bytes))
                .await
                .is_err(),
            "no local or private-leg bind may be sent after interface pin failure"
        );
    }

    /// Batched GSO/`sendmmsg` bursts crossing the two-leg backbone bridge in
    /// both directions rewrite every single datagram's Geneve VNI cleanly while
    /// dropping forged sources and oversized frames.
    #[tokio::test]
    async fn batched_burst_rewrites_vni_both_ways_and_drops_oversize_or_forged() {
        let a = relay(41, [[11; 32], [12; 32]]).await;
        let b = relay(83, [[21; 32], [22; 32]]).await;
        let left = end(&a, 41, [11; 32]).await;
        let right = end(&b, 83, [22; 32]).await;
        let h = bind_and_start_with(grant_through(&a, b.addr), None, Some(fast_keeper()))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while a.stats.snapshot().bound < 2 || b.stats.snapshot().bound < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // Inject an oversized frame (MAX_CIPHERTEXT + 1) followed by a 24-packet burst.
        left.send_to(&build_data(41, &vec![0xFF; MAX_CIPHERTEXT + 1]), a.addr)
            .await
            .unwrap();

        let hdr_a = OrgRelayHeader {
            control: false,
            vni: 41,
        }
        .encode();
        let mut wire = Vec::new();
        let mut slices = Vec::new();
        for i in 0..24usize {
            let off = wire.len();
            let plen = if i == 23 { 512 } else { 1280 };
            wire.extend_from_slice(&hdr_a);
            wire.extend(std::iter::repeat_n(i as u8, plen));
            slices.push((off, HEADER_LEN + plen));
        }
        udp_batch::send_same_dst_packed(&left, a.addr, &wire, &slices, GSO_MAX_CAP, None)
            .await
            .unwrap();

        let mut recv = [0u8; 2048];
        for i in 0..24usize {
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(5), right.recv_from(&mut recv))
                    .await
                    .expect("right burst frame")
                    .unwrap();
            assert_eq!(from, b.addr);
            let (vni, payload) = parse_data(&recv[..n]).expect("valid rewritten data frame");
            assert_eq!(vni, 83, "VNI must be rewritten to remote leg");
            let expected_len = if i == 23 { 512 } else { 1280 };
            assert_eq!(payload.len(), expected_len);
            assert!(payload.iter().all(|&byte| byte == i as u8));
        }

        // Reverse burst (right -> left) through forward_remote + keeper.
        let hdr_b = OrgRelayHeader {
            control: false,
            vni: 83,
        }
        .encode();
        wire.clear();
        slices.clear();
        for i in 0..16usize {
            let off = wire.len();
            let plen = if i % 2 == 0 { 1200 } else { 300 };
            wire.extend_from_slice(&hdr_b);
            wire.extend(std::iter::repeat_n(0xA0 + i as u8, plen));
            slices.push((off, HEADER_LEN + plen));
        }
        udp_batch::send_same_dst_packed(&right, b.addr, &wire, &slices, GSO_MAX_CAP, None)
            .await
            .unwrap();

        for i in 0..16usize {
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(5), left.recv_from(&mut recv))
                    .await
                    .expect("left reverse burst frame")
                    .unwrap();
            assert_eq!(from, a.addr);
            let (vni, payload) = parse_data(&recv[..n]).expect("valid rewritten reverse frame");
            assert_eq!(vni, 41, "VNI must be rewritten to local leg");
            let expected_len = if i % 2 == 0 { 1200 } else { 300 };
            assert_eq!(payload.len(), expected_len);
            assert!(payload.iter().all(|&byte| byte == 0xA0 + i as u8));
        }

        h.shutdown().await.unwrap();
    }

    /// `start_authorized_bridge_via` validates `policy.permits` against the REAL
    /// remote IP (never the loopback proxy), bridges traffic bidirectionally
    /// through the local proxy without pinning `right` to an interface, and keys
    /// `link_failures()` on the REAL remote endpoint when the far relay dies.
    #[tokio::test]
    async fn bridge_via_local_proxy_validates_real_remote_and_reports_real_link_failure() {
        // 1. Policy gate refuses disallowed real remote even when `remote_via_local` is loopback.
        let disallowed_grant = AuthorizedBridgeGrant {
            source_relay_id: "a".into(),
            target_relay_id: "b".into(),
            local: BridgeLeg {
                relay: "127.0.0.1:3478".parse().unwrap(),
                vni: 41,
                generation: 1,
                secret: BindSecret::from_bytes([1; 32]),
            },
            remote: BridgeLeg {
                relay: "100.64.0.2:3478".parse().unwrap(),
                vni: 83,
                generation: 1,
                secret: BindSecret::from_bytes([2; 32]),
            },
            lifetime: Duration::from_secs(30),
        };
        let policy = LocalBackbonePolicy {
            enabled: true,
            interface: "eth-test".into(),
            allowed_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            overlay_cidrs: vec!["100.64.0.0/10".parse().unwrap()],
        };
        let err = start_authorized_bridge_via(
            disallowed_grant,
            "127.0.0.1:3478".parse().unwrap(),
            &policy,
            Some("127.0.0.1:45000".parse().unwrap()),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 2. Real two-leg bridge routed through a local UDP forwarder mimicking `fabricd`.
        let a = relay(41, [[11; 32], [12; 32]]).await;
        let b = relay(83, [[21; 32], [22; 32]]).await;
        let (proxy_addr, proxy_task) = line_nat(b.addr, Duration::from_secs(60)).await;
        let left = end(&a, 41, [11; 32]).await;
        let right = end(&b, 83, [22; 32]).await;

        let logical_remote: SocketAddr = "203.0.113.7:3478".parse().unwrap();
        let mut failures = link_failures();
        let mut h = bind_and_start_via(
            grant_through(&a, logical_remote),
            None,
            Some(proxy_addr),
            Some(fast_keeper()),
        )
        .await
        .unwrap();

        assert!(
            round_trip(&left, &a, &right, &b, 0x5A).await,
            "bridge must carry bidirectional frames via local fabricd proxy"
        );

        // Kill far relay `b` -> keeper must report the REAL `logical_remote`, NOT `proxy_addr`.
        drop(b);
        let r = tokio::time::timeout(Duration::from_secs(3), h.wait())
            .await
            .expect("bridge ends after far relay dies");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            reported(&mut failures, logical_remote).await,
            "link_failures must key on the real remote endpoint, not the loopback proxy"
        );
        proxy_task.abort();
    }

    #[test]
    fn carrier_backbone_filter_precedence_and_external_freedom() {
        let filter = CarrierBackboneFilter {
            forbidden: vec!["81.71.126.162/32".parse().unwrap()],
            authorized: vec![
                "172.31.8.41/32".parse().unwrap(),
                "103.131.130.148/32".parse().unwrap(),
                "81.71.126.162/32".parse().unwrap(), // forbidden must still win!
            ],
            known_carrier: vec![
                "172.31.8.41/32".parse().unwrap(),
                "81.71.126.162/32".parse().unwrap(),
                "80.64.27.15/32".parse().unwrap(),
                "163.53.55.118/32".parse().unwrap(),
            ],
        };
        assert!(filter.blocks("81.71.126.162".parse().unwrap()));
        assert!(filter.blocks("80.64.27.15".parse().unwrap()));
        assert!(filter.blocks("163.53.55.118".parse().unwrap()));
        assert!(!filter.blocks("172.31.8.41".parse().unwrap()));
        assert!(!filter.blocks("103.131.130.148".parse().unwrap()));
        assert!(
            !filter.blocks("198.51.100.77".parse().unwrap()),
            "custom non-carrier IPs outside the table remain allowed"
        );
    }

    #[test]
    fn exempt_non_carrier_ips_are_normalized_and_never_blocked_by_carrier_filter() {
        for exempt in [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "100.64.0.1",
            "100.65.72.10",
            "100.127.255.254",
            "::ffff:100.65.72.10",
            "fc00::1",
            "fd00::42",
            "fd72:6f6f:6d6c::1",
        ] {
            let ip: IpAddr = exempt.parse().unwrap();
            assert!(
                is_exempt_non_carrier_ip(ip),
                "{exempt} must be exempt from carrier filtering"
            );
        }

        for non_exempt in [
            "100.63.255.255",
            "100.128.0.0",
            "80.64.27.15",
            "::ffff:80.64.27.15",
            "172.31.8.41",
            "2001:db8::1",
            "fe80::1",
        ] {
            let ip: IpAddr = non_exempt.parse().unwrap();
            assert!(
                !is_exempt_non_carrier_ip(ip),
                "{non_exempt} must NOT be classified as exempt non-carrier IP"
            );
        }

        // Even if exempt endpoints appear in forbidden or known_carrier entries,
        // `CarrierBackboneFilter::blocks` must never falsely block them.
        let filter = CarrierBackboneFilter {
            forbidden: vec![
                "127.0.0.1/32".parse().unwrap(),
                "100.65.72.10/32".parse().unwrap(),
                "fd00::42/128".parse().unwrap(),
            ],
            authorized: vec![],
            known_carrier: vec![
                "127.0.0.0/8".parse().unwrap(),
                "::1/128".parse().unwrap(),
                "100.64.0.0/10".parse().unwrap(),
                "fc00::/7".parse().unwrap(),
                "203.0.113.55/32".parse().unwrap(),
            ],
        };
        assert!(!filter.blocks("fd00::42".parse().unwrap()));
        assert!(!filter.blocks("100.65.72.10".parse().unwrap()));
        assert!(!filter.blocks("127.0.0.1".parse().unwrap()));
        assert!(!filter.blocks("::1".parse().unwrap()));
        assert!(!filter.blocks("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!filter.blocks("::ffff:100.65.72.10".parse().unwrap()));
        assert!(filter.blocks("203.0.113.55".parse().unwrap()));
        assert!(filter.blocks("::ffff:203.0.113.55".parse().unwrap()));
    }

    #[tokio::test]
    async fn backbone_batch_recv_uses_compact_buffers_to_bound_per_bridge_rss() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let normal = new_backbone_batch_recv(&sock, false).unwrap();
        let constrained = new_backbone_batch_recv(&sock, true).unwrap();

        assert!(
            !normal.is_gro(),
            "per-bridge backbone sockets must not allocate 2 MiB GRO/THP arenas"
        );
        assert!(!constrained.is_gro());
        assert!(
            normal.slot_buf_len() >= HEADER_LEN + MAX_CIPHERTEXT,
            "compact slot must hold full backbone frame ({} >= {})",
            normal.slot_buf_len(),
            HEADER_LEN + MAX_CIPHERTEXT
        );
        let normal_bytes = normal.slot_count() * normal.slot_buf_len();
        let constrained_bytes = constrained.slot_count() * constrained.slot_buf_len();
        assert!(
            normal_bytes <= 32 * 1024,
            "per-leg normal backbone ring must stay <= 32 KiB, got {normal_bytes}"
        );
        assert!(
            constrained_bytes <= 16 * 1024,
            "per-leg constrained backbone ring must stay <= 16 KiB, got {constrained_bytes}"
        );
    }
}
