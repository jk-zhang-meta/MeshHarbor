//! Multi-protocol Entry/Exit ingress servers (`MHVF1`, `VLESS+XTLS-REALITY`,
//! `Hysteria2`, and `Shadowsocks-2022` multi-user EIH) sharing a single
//! rev-fenced [`NodeAuthTable`] and [`IngressRouter`].

pub mod flow_server;
pub mod game_relay;
pub mod hysteria2;
pub mod reality;
pub mod ss2022;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Bounded pre-auth / initial handshake deadline across all ingress listeners.
pub(crate) const INGRESS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Global per-listener concurrency cap across accepted ingress connections.
pub(crate) const INGRESS_MAX_CONCURRENT_CONNS: usize = 2048;
/// Bounded UDP session cap for connectionless/multiplexed ingress UDP relays.
pub(crate) const INGRESS_MAX_UDP_SESSIONS: usize = 1024;
/// Bounded per-QUIC-connection Hysteria2 TCP streams & UDP sessions.
pub(crate) const INGRESS_MAX_HY2_STREAMS_PER_CONN: usize = 512;
pub(crate) const INGRESS_MAX_HY2_UDP_SESSIONS_PER_CONN: usize = 256;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use parking_lot::RwLock;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::flow_proto::{
    AuthenticatedUser, FlowRevokeWatch, MhvfCmd, MhvfRequest, NodeAuthTable,
    mhvf_client_handshake_tcp, mhvf_client_handshake_tcp_stream, mhvf_client_handshake_udp,
};
use crate::outbounds::{OutboundStream, OutboundUdpSocket};
use crate::quota::ActiveFlowPermit;
pub use crate::quota::{NodeCarrierMeter, NodeCarrierQuotaConfig};
use crate::socket_protect::{
    DEFAULT_DIAL_TIMEOUT, bind_udp_protected, connect_tcp_protected, resolve_host_protected,
    unspecified_for,
};
use crate::topology::VpnCompiledTransitRoute;
use crate::types::{
    CancelToken, FabricHardExhaustedError, FabricTransitDialer, OverlayTcpDialer,
    SharedSocketBinder, TargetAddr, is_mesh_overlay_ip,
};

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

/// Typed error indicating that HarborFabric (`fabricd`) authoritatively denied a
/// managed transit dial due to policy, redline, revocation, or mandatory enforcement.
/// Callers MUST fail closed and NEVER fall back to direct outbound internet TCP dial.
#[derive(Debug, Clone, thiserror::Error)]
#[error("fabric policy denied transit: {0}")]
pub struct FabricPolicyDeniedError(pub String);

fn is_authoritative_fabric_denial(err: &anyhow::Error) -> bool {
    if err.downcast_ref::<FabricHardExhaustedError>().is_some()
        || err.downcast_ref::<FabricPolicyDeniedError>().is_some()
    {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    [
        "redline",
        "policy",
        "denied",
        "forbidden",
        "unauthorized",
        "quota",
        "exhausted",
        "revoked",
        "no authorized",
        "not allowed",
        "prohibited",
    ]
    .iter()
    .any(|needle| msg.contains(needle))
}

/// Operating role of an ingress node.
#[derive(Clone)]
pub enum IngressNodeRole {
    /// Exit node: resolves domains locally and dials outbound Internet TCP/UDP.
    Exit { node_id: String },
    /// Entry relay node: enforces per-user `allowed_exit_ids` and forwards via `MHVF1`
    /// over the MeshHarbor WireGuard overlay to the selected next hop / Exit node.
    Entry {
        node_id: String,
        exit_endpoints: Arc<RwLock<HashMap<String, SocketAddr>>>,
    },
    /// Hybrid node: serves BOTH local Exit egress AND Entry -> Exit `MHVF1` transit.
    Hybrid {
        node_id: String,
        exit_endpoints: Arc<RwLock<HashMap<String, SocketAddr>>>,
    },
}

/// Shared egress & Entry->Exit `MHVF1` transit router used by all 4 ingress servers.
pub struct IngressRouter {
    role: IngressNodeRole,
    binder: SharedSocketBinder,
    dns_servers: Vec<String>,
    /// Optional domain -> IP override map (used for Split-DNS or deterministic loopback tests).
    dns_overrides: RwLock<HashMap<String, IpAddr>>,
    /// Guard against SSRF to Exit localhost (set `true` ONLY in loopback unit tests).
    allow_loopback_egress: bool,
    /// Optional async overlay TCP dialer (used when running on userspace netstack without kernel TUN).
    overlay_dialer: RwLock<Option<Arc<dyn OverlayTcpDialer>>>,
    /// Optional local HarborFabric (`fabricd`) L4 TCP transit dialer (used for kernel-routable
    /// Entry -> Exit and multi-hop chain transit via `fabricd` `splice(2)`).
    fabric_transit_dialer: RwLock<Option<Arc<dyn FabricTransitDialer>>>,
    /// When `true`, managed forwarding routes MUST traverse HarborFabric (`fabricd`) and
    /// fail closed on any missing route or fabric error — NEVER silently falling back to
    /// direct outbound TCP dial.
    enforce_fabric_policy: AtomicBool,
    /// Known authorized Entry node overlay IPs (used by `MeshFlowServer` on Exit nodes
    /// to distinguish Entry-relayed flows from direct client connections when per-user
    /// entry IP metadata is not configured on `NodeAuthTable`).
    authorized_entry_ips: RwLock<HashSet<IpAddr>>,
    /// Optional compiled multi-hop transit routes (used alongside `NodeAuthTable::set_transit_routes`).
    transit_routes: RwLock<Vec<VpnCompiledTransitRoute>>,
    /// Hop-0 local `MHVF1` overlay target `(self_overlay_addr, auth_table)` so public Entry
    /// protocols (`Hysteria2` / `VLESS-REALITY` / `SS2022`) can open an in-memory duplex
    /// hop-0 `ChainTcp`/`ChainUdp` handler bound to the authenticated outer user without
    /// requiring a kernel loopback socket!
    local_chain_mhvf: RwLock<Option<(SocketAddr, Arc<NodeAuthTable>)>>,
}

impl IngressRouter {
    pub fn new(role: IngressNodeRole, binder: SharedSocketBinder, dns_servers: Vec<String>) -> Arc<Self> {
        Arc::new(Self {
            role,
            binder,
            dns_servers,
            dns_overrides: RwLock::new(HashMap::new()),
            allow_loopback_egress: false,
            overlay_dialer: RwLock::new(None),
            fabric_transit_dialer: RwLock::new(None),
            enforce_fabric_policy: AtomicBool::new(false),
            authorized_entry_ips: RwLock::new(HashSet::new()),
            transit_routes: RwLock::new(Vec::new()),
            local_chain_mhvf: RwLock::new(None),
        })
    }

    pub fn with_loopback_egress(
        role: IngressNodeRole,
        binder: SharedSocketBinder,
        dns_servers: Vec<String>,
        allow_loopback_egress: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            role,
            binder,
            dns_servers,
            dns_overrides: RwLock::new(HashMap::new()),
            allow_loopback_egress,
            overlay_dialer: RwLock::new(None),
            fabric_transit_dialer: RwLock::new(None),
            enforce_fabric_policy: AtomicBool::new(false),
            authorized_entry_ips: RwLock::new(HashSet::new()),
            transit_routes: RwLock::new(Vec::new()),
            local_chain_mhvf: RwLock::new(None),
        })
    }

    pub fn set_overlay_dialer(&self, dialer: Option<Arc<dyn OverlayTcpDialer>>) {
        *self.overlay_dialer.write() = dialer;
    }

    pub fn set_fabric_transit_dialer(&self, dialer: Option<Arc<dyn FabricTransitDialer>>) {
        *self.fabric_transit_dialer.write() = dialer;
    }

    /// Enable or disable mandatory fail-closed HarborFabric enforcement for transit dials.
    /// When enabled, `IngressRouter` NEVER falls back to direct outbound TCP dial if `fabricd`
    /// is missing, returns no route, or fails/denies the dial.
    pub fn set_enforce_fabric_policy(&self, enforce: bool) {
        self.enforce_fabric_policy.store(enforce, Ordering::Release);
    }

    /// Returns `true` when managed transit dials fail closed on any HarborFabric refusal/absence.
    pub fn is_fabric_policy_enforced(&self) -> bool {
        self.enforce_fabric_policy.load(Ordering::Acquire)
    }

    pub fn set_transit_routes(&self, routes: Vec<VpnCompiledTransitRoute>) {
        *self.transit_routes.write() = routes;
    }

    pub fn lookup_transit_route(
        &self,
        route_id: &str,
        policy_rev: u64,
        hop_index: u8,
        hop_node_id: &str,
        exit_node_id: &str,
    ) -> Option<VpnCompiledTransitRoute> {
        self.transit_routes
            .read()
            .iter()
            .find(|r| {
                r.route_id == route_id
                    && r.policy_rev == policy_rev
                    && r.hop_index == hop_index
                    && r.hop_node_id == hop_node_id
                    && r.exit_node_id == exit_node_id
            })
            .cloned()
    }

    pub fn has_hop0_chain_routes(&self) -> bool {
        let my_id = self.self_node_id();
        self.transit_routes
            .read()
            .iter()
            .any(|r| r.hop_index == 0 && !r.is_final_exit && r.hop_node_id == my_id)
    }

    /// Register this node's own overlay `MHVF1` endpoint (`overlay_ip:flow_port`) and
    /// `NodeAuthTable` so public Entry protocols (`Hysteria2`, `VLESS-REALITY`, `SS2022`)
    /// can hand off `ChainTcp`/`ChainUdp` streams directly to the hop-0 chain handler
    /// bound to the authenticated outer user.
    pub fn set_local_chain_mhvf(
        &self,
        self_overlay_addr: SocketAddr,
        auth_table: Arc<NodeAuthTable>,
    ) {
        *self.local_chain_mhvf.write() = Some((self_overlay_addr, auth_table));
    }

    pub fn is_local_chain_mhvf_target(&self, target: &TargetAddr) -> bool {
        if !self.is_entry() {
            return false;
        }
        let TargetAddr::Socket(sa) = *target else {
            return false;
        };
        let guard = self.local_chain_mhvf.read();
        let Some((self_addr, ref auth)) = *guard else {
            return false;
        };
        if sa != self_addr {
            return false;
        }
        let my_id = self.self_node_id();
        if auth.has_transit_routes_table() {
            auth.has_hop0_chain_routes(my_id)
        } else {
            self.has_hop0_chain_routes()
        }
    }

    pub fn set_authorized_entry_ips(&self, ips: impl IntoIterator<Item = IpAddr>) {
        *self.authorized_entry_ips.write() = ips.into_iter().map(canonical_ip).collect();
    }

    pub fn is_authorized_entry_ip(&self, ip: IpAddr) -> bool {
        self.authorized_entry_ips.read().contains(&canonical_ip(ip))
    }

    pub fn set_dns_override(&self, domain: impl Into<String>, ip: IpAddr) {
        let key = domain.into().trim().trim_end_matches('.').to_ascii_lowercase();
        self.dns_overrides.write().insert(key, ip);
    }

    /// Return this node's own node ID regardless of role (`Exit`, `Entry`, or `Hybrid`).
    pub fn self_node_id(&self) -> &str {
        match &self.role {
            IngressNodeRole::Exit { node_id }
            | IngressNodeRole::Entry { node_id, .. }
            | IngressNodeRole::Hybrid { node_id, .. } => node_id.as_str(),
        }
    }

    /// Return this node's Exit ID ONLY when it is capable of local Internet Exit egress
    /// (`Exit` or `Hybrid`). Always `None` on `Entry`-only nodes.
    pub fn exit_node_id(&self) -> Option<&str> {
        match &self.role {
            IngressNodeRole::Exit { node_id } | IngressNodeRole::Hybrid { node_id, .. } => {
                Some(node_id.as_str())
            }
            IngressNodeRole::Entry { .. } => None,
        }
    }

    /// Backward-compatible alias for [`Self::exit_node_id`].
    pub fn node_id(&self) -> Option<&str> {
        self.exit_node_id()
    }

    pub fn is_entry(&self) -> bool {
        matches!(
            self.role,
            IngressNodeRole::Entry { .. } | IngressNodeRole::Hybrid { .. }
        )
    }

    pub fn is_exit(&self) -> bool {
        matches!(
            self.role,
            IngressNodeRole::Exit { .. } | IngressNodeRole::Hybrid { .. }
        )
    }

    pub fn is_exit_only(&self) -> bool {
        matches!(self.role, IngressNodeRole::Exit { .. })
    }

    pub(crate) fn binder(&self) -> &SharedSocketBinder {
        &self.binder
    }

    pub fn lookup_exit_endpoint(&self, exit_id: &str) -> Option<SocketAddr> {
        match &self.role {
            IngressNodeRole::Entry { exit_endpoints, .. }
            | IngressNodeRole::Hybrid { exit_endpoints, .. } => {
                exit_endpoints.read().get(exit_id).copied()
            }
            IngressNodeRole::Exit { .. } => None,
        }
    }

    /// Match `target` against known Entry -> Exit `MHVF1` overlay endpoints for `ViaEntryOutbound`
    /// flows (where a client dials an Exit's `overlay_ip:flow_port` through an Entry's
    /// VLESS-REALITY / Hysteria2 / SS2022 listener).
    ///
    /// Returns:
    /// - `Ok(Some(exit_id))` if `target` matches an Exit endpoint granted to `user`
    /// - `Err(_)` if `target` matches a known Exit endpoint NOT granted to `user`
    /// - `Ok(None)` if `target` is not a configured remote Exit endpoint
    pub fn match_transit_exit_addr(
        &self,
        user: &AuthenticatedUser,
        target: &TargetAddr,
    ) -> Result<Option<String>> {
        let TargetAddr::Socket(sa) = target else {
            return Ok(None);
        };
        let exit_endpoints = match &self.role {
            IngressNodeRole::Entry { exit_endpoints, .. }
            | IngressNodeRole::Hybrid { exit_endpoints, .. } => exit_endpoints,
            IngressNodeRole::Exit { .. } => return Ok(None),
        };
        let my_id = self.self_node_id();
        let map = exit_endpoints.read();
        let mut denied_match: Option<String> = None;
        for (exit_id, &exit_sa) in map.iter() {
            if my_id == exit_id.as_str() {
                continue;
            }
            if exit_sa == *sa {
                if user.allowed_exit_ids.contains(exit_id) {
                    return Ok(Some(exit_id.clone()));
                }
                denied_match = Some(exit_id.clone());
            }
        }
        if let Some(exit_id) = denied_match {
            bail!("user '{}' is not granted exit '{exit_id}'", user.user_id);
        }
        Ok(None)
    }

    /// Returns `true` if a public ingress flow (`VLESS-REALITY`, `Hysteria2`, `SS2022`)
    /// is acting as a transit/chain relay rather than local Exit egress (used to disable
    /// duplicate intermediate-hop byte billing on `Both`/`Entry` nodes).
    pub fn is_public_flow_transit(
        &self,
        user: &AuthenticatedUser,
        explicit_exit_id: Option<&str>,
        target: &TargetAddr,
    ) -> bool {
        if let Some(exit_id) = explicit_exit_id {
            return self.exit_node_id() != Some(exit_id);
        }
        if self.is_local_chain_mhvf_target(target) {
            return true;
        }
        if self.is_entry() {
            if matches!(self.match_transit_exit_addr(user, target), Ok(Some(_))) {
                return true;
            }
        }
        !self.is_exit()
    }

    /// Resolve effective `(exit_id, require_direct_exit)` for an authenticated flow on a
    /// public ingress listener (`VLESS-REALITY`, `Hysteria2`, `Shadowsocks-2022`),
    /// enforcing dual-dimension RBAC and `allow_direct_exit` before dialing.
    pub fn resolve_public_flow_policy(
        &self,
        user: &AuthenticatedUser,
        explicit_exit_id: Option<&str>,
        target: &TargetAddr,
    ) -> Result<(Option<String>, bool)> {
        self.resolve_public_flow_policy_for_peer(user, explicit_exit_id, target, false)
    }

    /// Resolve effective `(exit_id, require_direct_exit)` for an authenticated flow on a
    /// public ingress listener, allowing `allow_direct_exit == false` users when
    /// `peer_is_authorized_transit` confirms arrival via an authorized Entry/HarborFabric hop.
    pub fn resolve_public_flow_policy_for_peer(
        &self,
        user: &AuthenticatedUser,
        explicit_exit_id: Option<&str>,
        target: &TargetAddr,
        peer_is_authorized_transit: bool,
    ) -> Result<(Option<String>, bool)> {
        if let Some(exit_id) = explicit_exit_id {
            if !user.allowed_exit_ids.contains(exit_id) {
                bail!("user '{}' is not granted exit '{exit_id}'", user.user_id);
            }
            if self.exit_node_id() == Some(exit_id) {
                let require_direct = !peer_is_authorized_transit;
                if require_direct && !user.allow_direct_exit {
                    bail!("direct exit access disabled; connect via an authorized entry node");
                }
                return Ok((Some(exit_id.to_string()), require_direct));
            }
            return Ok((Some(exit_id.to_string()), false));
        }

        if self.is_local_chain_mhvf_target(target) {
            if let Some((_, ref auth)) = *self.local_chain_mhvf.read() {
                if !auth.user_can_forward(&user.user_id) {
                    bail!(
                        "user '{}' is not authorized to forward transit chains on this node",
                        user.user_id
                    );
                }
            }
            return Ok((None, false));
        }

        if self.is_entry() {
            if let Some(matched_exit_id) = self.match_transit_exit_addr(user, target)? {
                return Ok((Some(matched_exit_id), false));
            }
        }

        if let Some(my_id) = self.exit_node_id() {
            if !user.allowed_exit_ids.contains(my_id) {
                bail!("user '{}' is not granted exit '{my_id}'", user.user_id);
            }
            let require_direct = !peer_is_authorized_transit;
            if require_direct && !user.allow_direct_exit {
                bail!("direct exit access disabled; connect via an authorized entry node");
            }
            return Ok((Some(my_id.to_string()), require_direct));
        }

        bail!("Entry-only node only permits transit to authorized exit endpoints")
    }

    async fn dial_overlay_or_protected_tcp(&self, addr: SocketAddr) -> Result<OutboundStream> {
        Ok(self
            .dial_overlay_or_protected_tcp_dispatched(addr)
            .await?
            .into_outbound_stream())
    }

    async fn try_dial_fabric_transit_tcp(
        &self,
        addr: SocketAddr,
        allow_fastlane: bool,
    ) -> Result<Option<tokio::net::TcpStream>> {
        let enforced = self.enforce_fabric_policy.load(Ordering::Acquire);
        let fabric_dialer = self.fabric_transit_dialer.read().clone();
        let Some(fd) = fabric_dialer else {
            if enforced {
                return Err(anyhow::Error::new(FabricPolicyDeniedError(format!(
                    "fabric policy enforced for {addr} but no fabricd transit dialer is attached (direct fallback prohibited)"
                ))));
            }
            return Ok(None);
        };
        let dial_res = if allow_fastlane {
            fd.dial_fabric_tcp(addr, DEFAULT_DIAL_TIMEOUT).await
        } else {
            fd.dial_fabric_chain_tcp(addr, DEFAULT_DIAL_TIMEOUT).await
        };
        match dial_res {
            Ok(Some(tcp)) => {
                let _ = tcp.set_nodelay(true);
                Ok(Some(tcp))
            }
            Ok(None) => {
                if enforced {
                    return Err(anyhow::Error::new(FabricPolicyDeniedError(format!(
                        "fabric policy enforced: no authorized fabricd route for {addr} (direct fallback prohibited)"
                    ))));
                }
                Ok(None)
            }
            Err(e) if is_authoritative_fabric_denial(&e) => {
                tracing::warn!(
                    target = %addr,
                    error = %e,
                    "vpn-ingress: fabricd authoritatively denied transit; failing closed (direct fallback prohibited)"
                );
                Err(e)
            }
            Err(e) if enforced => {
                tracing::warn!(
                    target = %addr,
                    error = %e,
                    "vpn-ingress: fabric-enforced transit dial failed; failing closed (direct fallback prohibited)"
                );
                Err(anyhow::Error::new(FabricPolicyDeniedError(format!(
                    "fabric-enforced transit dial to {addr} failed: {e}"
                ))))
            }
            Err(e) => {
                tracing::debug!(
                    target = %addr,
                    error = %e,
                    "vpn-ingress: fabricd transit dial unavailable (non-enforced); falling back to direct protected TCP"
                );
                Ok(None)
            }
        }
    }

    pub(crate) async fn dial_overlay_or_protected_tcp_dispatched(
        &self,
        addr: SocketAddr,
    ) -> Result<DispatchedTcpStream> {
        let dialer = self.overlay_dialer.read().clone();
        if let Some(d) = dialer
            && d.handles_addr(addr)
        {
            return Ok(DispatchedTcpStream::Generic(
                d.dial_overlay_tcp(addr, DEFAULT_DIAL_TIMEOUT).await?,
            ));
        }
        if let Some(tcp) = self.try_dial_fabric_transit_tcp(addr, true).await? {
            return Ok(DispatchedTcpStream::Tcp(tcp));
        }
        let tcp = connect_tcp_protected(addr, &self.binder, DEFAULT_DIAL_TIMEOUT).await?;
        Ok(DispatchedTcpStream::Tcp(tcp))
    }

    /// Dial a next-hop `MHVF1` chain endpoint STRICTLY over verified MeshHarbor overlay
    /// transport (`overlay_dialer` or canonical mesh overlay `100.64.0.0/10`, optionally
    /// accelerated via local `fabricd` L4 splice route without fast-lane source-IP
    /// substitution so `expected_prev_overlay_ip` stays exact). NEVER falls back to
    /// arbitrary public TCP addresses!
    pub(crate) async fn dial_verified_overlay_tcp_dispatched(
        &self,
        addr: SocketAddr,
    ) -> Result<DispatchedTcpStream> {
        let dialer = self.overlay_dialer.read().clone();
        if let Some(d) = dialer
            && d.handles_addr(addr)
        {
            return Ok(DispatchedTcpStream::Generic(
                d.dial_overlay_tcp(addr, DEFAULT_DIAL_TIMEOUT).await?,
            ));
        }
        if is_mesh_overlay_ip(addr.ip()) {
            if let Some(tcp) = self.try_dial_fabric_transit_tcp(addr, false).await? {
                return Ok(DispatchedTcpStream::Tcp(tcp));
            }
            let tcp = connect_tcp_protected(addr, &self.binder, DEFAULT_DIAL_TIMEOUT).await?;
            return Ok(DispatchedTcpStream::Tcp(tcp));
        }
        bail!(
            "chain transit refuses non-overlay next hop {addr} (requires verified overlay transport or 100.64.0.0/10)"
        )
    }

/// Fail-closed public-egress destination filter blocking loopback, RFC1918,
/// CGNAT/overlay (`100.64.0.0/10`), link-local & cloud metadata (`169.254.0.0/16`,
/// `fe80::/10`), IPv6 ULA (`fc00::/7`), unspecified, multicast, documentation, and
/// IPv4-mapped IPv6 equivalents (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`, etc.).
pub(crate) fn is_disallowed_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return Self::is_disallowed_egress_ip(IpAddr::V4(mapped));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

    pub async fn resolve_egress_target(&self, target: &TargetAddr) -> Result<SocketAddr> {
        let sa = match target {
            TargetAddr::Socket(sa) => *sa,
            TargetAddr::Domain(host, port) => {
                let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
                if let Some(&ip) = self.dns_overrides.read().get(&norm) {
                    SocketAddr::new(ip, *port)
                } else {
                    let addrs = resolve_host_protected(
                        host,
                        *port,
                        &self.dns_servers,
                        &self.binder,
                        true,
                    )
                    .await?;
                    *addrs
                        .first()
                        .ok_or_else(|| anyhow!("DNS resolution returned no IPs for {host}:{port}"))?
                }
            }
        };
        if !self.allow_loopback_egress && Self::is_disallowed_egress_ip(sa.ip()) {
            bail!("egress to non-public/private address {sa} blocked by SSRF policy");
        }
        Ok(sa)
    }

    /// Dispatch an authenticated TCP flow either to local Exit egress or via `MHVF1`
    /// to a granted Exit Node (enforcing `allowed_exit_ids` on Entry).
    pub async fn dispatch_tcp(
        self: &Arc<Self>,
        user: &AuthenticatedUser,
        target_exit_id: Option<&str>,
        target: &TargetAddr,
    ) -> Result<OutboundStream> {
        self.dispatch_tcp_checked_with_peer(user, target_exit_id, target, false, None)
            .await
    }

    /// Dispatch an authenticated TCP flow with explicit direct-exit policy enforcement.
    pub async fn dispatch_tcp_checked(
        self: &Arc<Self>,
        user: &AuthenticatedUser,
        target_exit_id: Option<&str>,
        target: &TargetAddr,
        require_direct_exit: bool,
    ) -> Result<OutboundStream> {
        self.dispatch_tcp_checked_with_peer(
            user,
            target_exit_id,
            target,
            require_direct_exit,
            None,
        )
        .await
    }

    /// Dispatch an authenticated TCP flow with explicit direct-exit policy enforcement
    /// and optional client peer IP (used for user-bound hop-0 public-entry chain handoff).
    pub async fn dispatch_tcp_checked_with_peer(
        self: &Arc<Self>,
        user: &AuthenticatedUser,
        target_exit_id: Option<&str>,
        target: &TargetAddr,
        require_direct_exit: bool,
        client_ip: Option<IpAddr>,
    ) -> Result<OutboundStream> {
        self.dispatch_tcp_checked_with_peer_and_permit(
            user,
            target_exit_id,
            target,
            require_direct_exit,
            client_ip,
            None,
        )
        .await
    }

    /// Dispatch an authenticated TCP flow with explicit direct-exit policy enforcement,
    /// optional client peer IP, and an optional outer `ActiveFlowPermit` already acquired
    /// by a public Entry listener (`VLESS-REALITY`, `Hysteria2`, `SS2022`) so hop-0 local
    /// chain handoff shares the single admission permit instead of double-counting flows.
    pub async fn dispatch_tcp_checked_with_peer_and_permit(
        self: &Arc<Self>,
        user: &AuthenticatedUser,
        target_exit_id: Option<&str>,
        target: &TargetAddr,
        require_direct_exit: bool,
        client_ip: Option<IpAddr>,
        pre_admitted_permit: Option<Arc<crate::quota::ActiveFlowPermit>>,
    ) -> Result<OutboundStream> {
        if let Some(exit_id) = target_exit_id {
            if !user.allowed_exit_ids.contains(exit_id) {
                bail!("user '{}' is not granted exit '{exit_id}'", user.user_id);
            }
            // If this node IS the target Exit, egress locally!
            if self.exit_node_id() == Some(exit_id) {
                if require_direct_exit && !user.allow_direct_exit {
                    bail!("direct exit access disabled; connect via an authorized entry node");
                }
                return self.dial_local_egress_tcp(target).await;
            }
            let exit_addr = self
                .lookup_exit_endpoint(exit_id)
                .ok_or_else(|| anyhow!("unknown transit exit endpoint '{exit_id}'"))?;
            let raw_token = user.raw_user_token.ok_or_else(|| {
                anyhow!("Entry transit requires user raw token for Exit MHVF1 forwarding")
            })?;
            let stream = self.dial_overlay_or_protected_tcp(exit_addr).await?;
            let req = MhvfRequest {
                cmd: MhvfCmd::TcpDial,
                cred_rev: user.credential_rev,
                user_token: raw_token,
                target_exit_id: None,
                chain: None,
                target: target.clone(),
            };
            return mhvf_client_handshake_tcp(stream, &req).await;
        }

        // Hop-0 multi-hop chain handoff from public Entry protocol (Hysteria2 / VLESS-REALITY / SS2022)
        // dialing this Entry node's own overlay MHVF1 listener carrying `ChainTcp`/`ChainUdp`!
        // Bound strictly to `user.user_id` + `hop_index == 0` over an in-memory duplex stream.
        if self.is_local_chain_mhvf_target(target) {
            let auth_table = self
                .local_chain_mhvf
                .read()
                .as_ref()
                .map(|(_, a)| Arc::clone(a))
                .ok_or_else(|| anyhow!("local chain MHVF handler unavailable"))?;
            if !auth_table.user_can_forward(&user.user_id) {
                bail!(
                    "user '{}' is not authorized to forward transit chains on this node",
                    user.user_id
                );
            }
            let (client_half, server_half) = tokio::io::duplex(64 * 1024);
            let router_clone = Arc::clone(self);
            let peer_ip = client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let outer_uid = user.user_id.clone();
            tokio::spawn(async move {
                if let Err(e) = flow_server::serve_mhvf_stream_chain_only_with_permit(
                    server_half,
                    peer_ip,
                    auth_table,
                    router_clone,
                    outer_uid,
                    pre_admitted_permit,
                )
                .await
                {
                    tracing::debug!(error = %e, "hop-0 public-entry chain MHVF duplex ended with error");
                }
            });
            return Ok(Box::new(client_half));
        }

        // Entry -> Exit raw TCP transit for ViaEntryOutbound (VLESS-REALITY / Hysteria2 / SS2022)
        // dialing an authorized Exit's overlay MHVF1 listener directly!
        if self.is_entry() {
            if let Some(_matched_exit_id) = self.match_transit_exit_addr(user, target)? {
                let TargetAddr::Socket(exit_sa) = *target else {
                    unreachable!("match_transit_exit_addr only matches Socket targets");
                };
                return self.dial_overlay_or_protected_tcp(exit_sa).await;
            }
        }

        // Direct Exit egress
        if let Some(my_id) = self.exit_node_id() {
            if !user.allowed_exit_ids.contains(my_id) {
                bail!("user '{}' is not granted exit '{my_id}'", user.user_id);
            }
            if require_direct_exit && !user.allow_direct_exit {
                bail!("direct exit access disabled; connect via an authorized entry node");
            }
            return self.dial_local_egress_tcp(target).await;
        }

        bail!("Entry-only node only permits transit to authorized exit endpoints")
    }

    /// Dispatch an authenticated UDP association either locally at Exit or via `MHVF1` to Exit.
    pub async fn dispatch_udp(
        self: &Arc<Self>,
        user: &AuthenticatedUser,
        target_exit_id: Option<&str>,
        target: &TargetAddr,
    ) -> Result<Box<dyn OutboundUdpSocket>> {
        self.dispatch_udp_checked(user, target_exit_id, target, false)
            .await
    }

    /// Dispatch an authenticated UDP association with explicit direct-exit policy enforcement.
    pub async fn dispatch_udp_checked(
        self: &Arc<Self>,
        user: &AuthenticatedUser,
        target_exit_id: Option<&str>,
        target: &TargetAddr,
        require_direct_exit: bool,
    ) -> Result<Box<dyn OutboundUdpSocket>> {
        if let Some(exit_id) = target_exit_id {
            if !user.allowed_exit_ids.contains(exit_id) {
                bail!("user '{}' is not granted exit '{exit_id}'", user.user_id);
            }
            if self.exit_node_id() == Some(exit_id) {
                if require_direct_exit && !user.allow_direct_exit {
                    bail!("direct exit access disabled; connect via an authorized entry node");
                }
                return self.open_local_egress_udp(target).await;
            }
            let exit_addr = self
                .lookup_exit_endpoint(exit_id)
                .ok_or_else(|| anyhow!("unknown transit exit endpoint '{exit_id}'"))?;
            let raw_token = user.raw_user_token.ok_or_else(|| {
                anyhow!("Entry transit requires user raw token for Exit MHVF1 UDP forwarding")
            })?;
            let stream = self.dial_overlay_or_protected_tcp(exit_addr).await?;
            let req = MhvfRequest {
                cmd: MhvfCmd::UdpAssoc,
                cred_rev: user.credential_rev,
                user_token: raw_token,
                target_exit_id: None,
                chain: None,
                target: target.clone(),
            };
            return mhvf_client_handshake_udp(stream, &req).await;
        }

        if let Some(my_id) = self.exit_node_id() {
            if !user.allowed_exit_ids.contains(my_id) {
                bail!("user '{}' is not granted exit '{my_id}'", user.user_id);
            }
            if require_direct_exit && !user.allow_direct_exit {
                bail!("direct exit access disabled; connect via an authorized entry node");
            }
            return self.open_local_egress_udp(target).await;
        }

        bail!("Entry-only node only permits transit to authorized exit endpoints")
    }

    /// Dispatch an authenticated TCP flow preserving concrete `tokio::net::TcpStream` when
    /// available so Linux `MeshFlowServer` can engage zero-copy `splice(2)` forwarding.
    pub(crate) async fn dispatch_tcp_checked_dispatched(
        self: &Arc<Self>,
        user: &AuthenticatedUser,
        target_exit_id: Option<&str>,
        target: &TargetAddr,
        require_direct_exit: bool,
    ) -> Result<DispatchedTcpStream> {
        if let Some(exit_id) = target_exit_id {
            if !user.allowed_exit_ids.contains(exit_id) {
                bail!("user '{}' is not granted exit '{exit_id}'", user.user_id);
            }
            if self.exit_node_id() == Some(exit_id) {
                if require_direct_exit && !user.allow_direct_exit {
                    bail!("direct exit access disabled; connect via an authorized entry node");
                }
                return Ok(DispatchedTcpStream::Tcp(
                    self.dial_local_egress_tcp_raw(target).await?,
                ));
            }
            let exit_addr = self
                .lookup_exit_endpoint(exit_id)
                .ok_or_else(|| anyhow!("unknown transit exit endpoint '{exit_id}'"))?;
            let raw_token = user.raw_user_token.ok_or_else(|| {
                anyhow!("Entry transit requires user raw token for Exit MHVF1 forwarding")
            })?;
            let stream = self.dial_overlay_or_protected_tcp_dispatched(exit_addr).await?;
            let req = MhvfRequest {
                cmd: MhvfCmd::TcpDial,
                cred_rev: user.credential_rev,
                user_token: raw_token,
                target_exit_id: None,
                chain: None,
                target: target.clone(),
            };
            return mhvf_client_handshake_tcp_dispatched(stream, &req).await;
        }

        if let Some(my_id) = self.exit_node_id() {
            if !user.allowed_exit_ids.contains(my_id) {
                bail!("user '{}' is not granted exit '{my_id}'", user.user_id);
            }
            if require_direct_exit && !user.allow_direct_exit {
                bail!("direct exit access disabled; connect via an authorized entry node");
            }
            return Ok(DispatchedTcpStream::Tcp(
                self.dial_local_egress_tcp_raw(target).await?,
            ));
        }

        bail!("Entry-only node only permits transit to authorized exit endpoints")
    }

    pub(crate) async fn dial_local_egress_tcp_raw(
        &self,
        target: &TargetAddr,
    ) -> Result<tokio::net::TcpStream> {
        let sa = self.resolve_egress_target(target).await?;
        connect_tcp_protected(sa, &self.binder, DEFAULT_DIAL_TIMEOUT).await
    }

    pub(crate) async fn dial_local_egress_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        Ok(Box::new(self.dial_local_egress_tcp_raw(target).await?))
    }

    pub(crate) async fn open_local_egress_udp(
        self: &Arc<Self>,
        target: &TargetAddr,
    ) -> Result<Box<dyn OutboundUdpSocket>> {
        let bind_addr = match target {
            TargetAddr::Socket(sa) => unspecified_for(*sa),
            TargetAddr::Domain(_, _) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        let sock = Arc::new(bind_udp_protected(bind_addr, &self.binder)?);
        Ok(Box::new(EgressUdpSocket {
            sock,
            router: Arc::clone(self),
        }))
    }
}

struct EgressUdpSocket {
    sock: Arc<UdpSocket>,
    router: Arc<IngressRouter>,
}

#[async_trait]
impl OutboundUdpSocket for EgressUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        let dst = self.router.resolve_egress_target(target).await?;
        let n = self.sock.send_to(payload, dst).await?;
        Ok(n)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (n, src) = self.sock.recv_from(buf).await?;
        Ok((n, TargetAddr::Socket(src)))
    }
}

/// Outbound TCP stream preserving concrete OS `TcpStream` when dialed directly over
/// kernel TCP so Linux `MeshFlowServer` can engage zero-copy `splice(2)`.
pub(crate) enum DispatchedTcpStream {
    Tcp(tokio::net::TcpStream),
    Generic(OutboundStream),
}

impl DispatchedTcpStream {
    pub(crate) fn into_outbound_stream(self) -> OutboundStream {
        match self {
            Self::Tcp(t) => Box::new(t),
            Self::Generic(g) => g,
        }
    }
}

pub(crate) async fn mhvf_client_handshake_tcp_dispatched(
    stream: DispatchedTcpStream,
    req: &MhvfRequest,
) -> Result<DispatchedTcpStream> {
    match stream {
        DispatchedTcpStream::Tcp(tcp) => Ok(DispatchedTcpStream::Tcp(
            mhvf_client_handshake_tcp_stream(tcp, req).await?,
        )),
        DispatchedTcpStream::Generic(gen_stream) => Ok(DispatchedTcpStream::Generic(
            mhvf_client_handshake_tcp(gen_stream, req).await?,
        )),
    }
}

/// Userspace copy buffer size for ingress TCP relays (upgraded from 16 KiB to 64 KiB).
pub(crate) const RELAY_TCP_BUF_SIZE: usize = 64 * 1024;

/// Relay two TCP streams bidirectionally and cancel immediately if `revoke` fires.
pub async fn relay_tcp_with_revocation<A, B>(
    a: &mut A,
    b: &mut B,
    revoke: &mut FlowRevokeWatch,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        _ = revoke.cancelled() => {
            tracing::debug!("terminating active ingress TCP flow due to live revocation");
        }
        _ = tokio::io::copy_bidirectional_with_sizes(a, b, RELAY_TCP_BUF_SIZE, RELAY_TCP_BUF_SIZE) => {}
    }
}

pub(crate) async fn relay_dispatched_tcp_with_revocation<S>(
    client: &mut S,
    outbound: &mut DispatchedTcpStream,
    revoke: &mut FlowRevokeWatch,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match outbound {
        DispatchedTcpStream::Tcp(o_tcp) => {
            relay_tcp_with_revocation(client, o_tcp, revoke).await;
        }
        DispatchedTcpStream::Generic(o_gen) => {
            relay_tcp_with_revocation(client, o_gen, revoke).await;
        }
    }
}

/// Relay client (`client`) and outbound (`outbound`) TCP streams bidirectionally while
/// enforcing live revocation, atomic TX/RX byte accounting, local remaining-quota cutoff,
/// and lock-free token-bucket speed limiting via [`ActiveFlowPermit`].
pub async fn relay_tcp_with_quota<A, B>(
    client: &mut A,
    outbound: &mut B,
    revoke: &mut FlowRevokeWatch,
    permit: &ActiveFlowPermit,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_tcp_with_quota_and_carrier(client, outbound, revoke, permit, None).await;
}

/// Relay client and outbound TCP streams with 64 KiB buffers, coalesced flushing,
/// user quota + token-bucket speed limiting, AND independent Entry/Exit physical
/// [`NodeCarrierMeter`] accounting with immediate VPS-local 95% hard circuit breaker.
pub async fn relay_tcp_with_quota_and_carrier<A, B>(
    client: &mut A,
    outbound: &mut B,
    revoke: &mut FlowRevokeWatch,
    permit: &ActiveFlowPermit,
    carrier: Option<&NodeCarrierMeter>,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut o_rd, mut o_wr) = tokio::io::split(outbound);

    let uplink = async {
        let mut buf = vec![0u8; RELAY_TCP_BUF_SIZE];
        let mut need_flush = false;
        loop {
            if let Some(cm) = carrier {
                if cm.is_carrier_hard_exhausted() {
                    return Err(());
                }
            }
            let n = if need_flush {
                match futures::future::poll_fn(|cx| {
                    let mut rb = tokio::io::ReadBuf::new(&mut buf);
                    match std::pin::Pin::new(&mut c_rd).poll_read(cx, &mut rb) {
                        std::task::Poll::Ready(Ok(())) => {
                            std::task::Poll::Ready(Ok(Some(rb.filled().len())))
                        }
                        std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
                        std::task::Poll::Pending => std::task::Poll::Ready(Ok(None)),
                    }
                })
                .await
                .map_err(|_| ())?
                {
                    Some(n) => n,
                    None => {
                        o_wr.flush().await.map_err(|_| ())?;
                        need_flush = false;
                        c_rd.read(&mut buf).await.map_err(|_| ())?
                    }
                }
            } else {
                c_rd.read(&mut buf).await.map_err(|_| ())?
            };
            if n == 0 {
                let _ = o_wr.shutdown().await;
                return Ok::<(), ()>(());
            }
            let mut guard = permit.reserve_tx_guard(n).await;
            let allowed = guard.permitted();
            let exhausted = guard.exhausted();
            if allowed > 0 {
                let mut written = 0usize;
                while written < allowed {
                    let w = o_wr.write(&buf[written..allowed]).await.map_err(|_| ())?;
                    if w == 0 {
                        return Err(());
                    }
                    written += w;
                    guard.commit(w);
                    need_flush = true;
                    if let Some(cm) = carrier {
                        if !cm.record_carrier_bytes(w as u64, 0) {
                            let _ = o_wr.flush().await;
                            return Err(());
                        }
                    }
                }
            }
            if exhausted {
                if need_flush {
                    let _ = o_wr.flush().await;
                }
                permit.notify_quota_exhausted();
                return Err(());
            }
            if allowed < n {
                if need_flush {
                    let _ = o_wr.flush().await;
                }
                return Err(());
            }
        }
    };

    let downlink = async {
        let mut buf = vec![0u8; RELAY_TCP_BUF_SIZE];
        let mut need_flush = false;
        loop {
            if let Some(cm) = carrier {
                if cm.is_carrier_hard_exhausted() {
                    return Err(());
                }
            }
            let n = if need_flush {
                match futures::future::poll_fn(|cx| {
                    let mut rb = tokio::io::ReadBuf::new(&mut buf);
                    match std::pin::Pin::new(&mut o_rd).poll_read(cx, &mut rb) {
                        std::task::Poll::Ready(Ok(())) => {
                            std::task::Poll::Ready(Ok(Some(rb.filled().len())))
                        }
                        std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
                        std::task::Poll::Pending => std::task::Poll::Ready(Ok(None)),
                    }
                })
                .await
                .map_err(|_| ())?
                {
                    Some(n) => n,
                    None => {
                        c_wr.flush().await.map_err(|_| ())?;
                        need_flush = false;
                        o_rd.read(&mut buf).await.map_err(|_| ())?
                    }
                }
            } else {
                o_rd.read(&mut buf).await.map_err(|_| ())?
            };
            if n == 0 {
                let _ = c_wr.shutdown().await;
                return Ok::<(), ()>(());
            }
            let mut guard = permit.reserve_rx_guard(n).await;
            let allowed = guard.permitted();
            let exhausted = guard.exhausted();
            if allowed > 0 {
                let mut written = 0usize;
                while written < allowed {
                    let w = c_wr.write(&buf[written..allowed]).await.map_err(|_| ())?;
                    if w == 0 {
                        return Err(());
                    }
                    written += w;
                    guard.commit(w);
                    need_flush = true;
                    if let Some(cm) = carrier {
                        if !cm.record_carrier_bytes(0, w as u64) {
                            let _ = c_wr.flush().await;
                            return Err(());
                        }
                    }
                }
            }
            if exhausted {
                if need_flush {
                    let _ = c_wr.flush().await;
                }
                permit.notify_quota_exhausted();
                return Err(());
            }
            if allowed < n {
                if need_flush {
                    let _ = c_wr.flush().await;
                }
                return Err(());
            }
        }
    };

    tokio::select! {
        _ = revoke.cancelled() => {
            tracing::debug!(user_id = permit.user_id(), "terminating active ingress TCP flow due to live revocation/quota");
        }
        _ = async {
            let _ = tokio::try_join!(uplink, downlink);
        } => {}
    }
}

#[cfg(target_os = "linux")]
mod linux_splice {
    use std::io;
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::Interest;
    use tokio::net::TcpStream;

    use crate::flow_proto::FlowRevokeWatch;
    use crate::quota::{ActiveFlowPermit, NodeCarrierMeter, QuotaReservationGuard};

    /// Safe default Linux kernel pipe size (64 KiB) per direction so low-RAM VPS hosts
    /// (e.g. 951 MiB RAM `tencent-sh`) avoid OOM / `fs.pipe-user-pages-soft` cliffs under
    /// 1,000+ concurrent flows.
    pub(super) const SPLICE_PIPE_DEFAULT_SIZE: libc::c_int = 64 * 1024;
    /// Promoted kernel pipe size (256 KiB) for bulk flows (`>= 2 MiB`) on hosts with `>= 2 GiB` RAM.
    pub(super) const SPLICE_PIPE_PROMOTED_SIZE: libc::c_int = 256 * 1024;
    /// Per-direction byte threshold before promoting a flow's splice pipe from 64 KiB to 256 KiB.
    pub(super) const SPLICE_PROMOTE_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024;
    /// Minimum host total RAM (2 GiB) required before promoting splice pipes beyond 64 KiB.
    pub(super) const SPLICE_PROMOTE_MIN_HOST_RAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const SPLICE_CHUNK_SIZE: usize = 64 * 1024;

    /// Pure threshold predicate deciding whether a host with `total_ram_bytes` may promote
    /// bulk splice pipes from 64 KiB to 256 KiB. Fails closed (`false`) on unknown or `< 2 GiB` RAM.
    #[inline]
    pub(super) fn host_allows_pipe_promotion(total_ram_bytes: Option<u64>) -> bool {
        total_ram_bytes.is_some_and(|ram| ram >= SPLICE_PROMOTE_MIN_HOST_RAM_BYTES)
    }

    fn detect_host_total_ram_bytes() -> Option<u64> {
        let mut ram = unsafe {
            let pages = libc::sysconf(libc::_SC_PHYS_PAGES);
            let page_size = libc::sysconf(libc::_SC_PAGESIZE);
            if pages > 0 && page_size > 0 {
                (pages as u64).checked_mul(page_size as u64)
            } else {
                None
            }
        };
        if ram.is_none() {
            if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
                for line in meminfo.lines() {
                    if let Some(rest) = line.strip_prefix("MemTotal:") {
                        if let Some(kb) = rest
                            .split_whitespace()
                            .next()
                            .and_then(|v| v.parse::<u64>().ok())
                        {
                            ram = kb.checked_mul(1024);
                            break;
                        }
                    }
                }
            }
        }
        // Also respect Linux cgroup v2 hard memory ceiling when running inside a constrained container.
        if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
            let trimmed = raw.trim();
            if trimmed != "max" {
                if let Ok(limit) = trimmed.parse::<u64>() {
                    if limit > 0 {
                        ram = Some(ram.map_or(limit, |r| r.min(limit)));
                    }
                }
            }
        }
        ram
    }

    #[inline]
    fn cached_host_allows_pipe_promotion() -> bool {
        static ALLOW_PROMOTE: OnceLock<bool> = OnceLock::new();
        *ALLOW_PROMOTE.get_or_init(|| host_allows_pipe_promotion(detect_host_total_ram_bytes()))
    }

    /// RAII kernel pipe descriptor pair (`O_CLOEXEC | O_NONBLOCK`, 64 KiB default with
    /// adaptive promotion to 256 KiB after 2 MiB on hosts with `>= 2 GiB` RAM).
    /// Always closes both ends on `Drop` to guarantee zero FD leaks.
    pub(super) struct PipeFd {
        read_fd: RawFd,
        write_fd: RawFd,
        chunk_size: usize,
        promotion_attempted: bool,
    }

    impl PipeFd {
        pub(super) fn new(size_bytes: libc::c_int) -> io::Result<Self> {
            let mut fds = [-1 as libc::c_int; 2];
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            // Best-effort pipe target sizing (64 KiB default); ignore kernel cap errors.
            let _ = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, size_bytes) };
            let cap = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
            let max_chunk = (size_bytes.max(4096) as usize).max(SPLICE_CHUNK_SIZE);
            let chunk_size = if cap > 0 {
                (cap as usize).min(max_chunk).max(4096)
            } else {
                SPLICE_CHUNK_SIZE
            };
            Ok(Self {
                read_fd: fds[0],
                write_fd: fds[1],
                chunk_size,
                promotion_attempted: !cached_host_allows_pipe_promotion(),
            })
        }

        /// Adaptively promote an empty bulk-flow pipe from 64 KiB to 256 KiB once the
        /// direction has transferred `>= 2 MiB` on a host with `>= 2 GiB` total RAM.
        #[inline]
        fn maybe_promote(&mut self, moved_bytes: u64) {
            if self.promotion_attempted || moved_bytes < SPLICE_PROMOTE_THRESHOLD_BYTES {
                return;
            }
            self.promotion_attempted = true;
            let _ = unsafe {
                libc::fcntl(self.write_fd, libc::F_SETPIPE_SZ, SPLICE_PIPE_PROMOTED_SIZE)
            };
            let cap = unsafe { libc::fcntl(self.write_fd, libc::F_GETPIPE_SZ) };
            if cap > 0 {
                self.chunk_size = (cap as usize)
                    .min(SPLICE_PIPE_PROMOTED_SIZE as usize)
                    .max(4096);
            }
        }

        #[cfg(test)]
        pub(super) fn current_pipe_capacity(&self) -> usize {
            let cap = unsafe { libc::fcntl(self.write_fd, libc::F_GETPIPE_SZ) };
            cap.max(0) as usize
        }

        #[inline]
        fn close_now(&mut self) {
            unsafe {
                if self.read_fd >= 0 {
                    libc::close(self.read_fd);
                    self.read_fd = -1;
                }
                if self.write_fd >= 0 {
                    libc::close(self.write_fd);
                    self.write_fd = -1;
                }
            }
        }
    }

    impl Drop for PipeFd {
        fn drop(&mut self) {
            self.close_now();
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum SpliceStop {
        Unsupported,
        Terminate,
    }

    #[inline]
    fn is_splice_unsupported(err: &io::Error) -> bool {
        matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS))
    }

    #[inline]
    pub(super) fn splice_once(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
        loop {
            let n = unsafe {
                libc::splice(
                    fd_in,
                    std::ptr::null_mut(),
                    fd_out,
                    std::ptr::null_mut(),
                    len,
                    libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn drain_pipe_bytes(read_fd: RawFd, mut remaining: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(remaining);
        let mut scratch = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            let n = unsafe {
                libc::read(
                    read_fd,
                    scratch.as_mut_ptr().cast::<libc::c_void>(),
                    want,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                break;
            }
            let got = n as usize;
            out.extend_from_slice(&scratch[..got]);
            remaining -= got;
        }
        Ok(out)
    }

    async fn write_all_raw_tcp_accounted(
        dst: &TcpStream,
        data: &[u8],
        guard: &mut QuotaReservationGuard,
        carrier: Option<&NodeCarrierMeter>,
        is_uplink: bool,
    ) -> Result<(), SpliceStop> {
        let mut pos = 0usize;
        while pos < data.len() {
            if dst.writable().await.is_err() {
                return Err(SpliceStop::Terminate);
            }
            match dst.try_write(&data[pos..]) {
                Ok(0) => return Err(SpliceStop::Terminate),
                Ok(w) => {
                    pos += w;
                    guard.commit(w);
                    if let Some(cm) = carrier {
                        let ok = if is_uplink {
                            cm.record_carrier_bytes(w as u64, 0)
                        } else {
                            cm.record_carrier_bytes(0, w as u64)
                        };
                        if !ok {
                            return Err(SpliceStop::Terminate);
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(_) => return Err(SpliceStop::Terminate),
            }
        }
        Ok(())
    }

    /// Continue relaying a single TCP direction (`src -> dst`) via a 64 KiB userspace buffer
    /// once pipe-to-TCP `splice` returns `EINVAL`/`ENOSYS` after bytes were already moved.
    async fn buffered_tcp_direction(
        src: &TcpStream,
        dst: &TcpStream,
        permit: &ActiveFlowPermit,
        carrier: Option<&NodeCarrierMeter>,
        is_uplink: bool,
    ) -> Result<(), SpliceStop> {
        let mut buf = vec![0u8; super::RELAY_TCP_BUF_SIZE];
        loop {
            if let Some(cm) = carrier {
                if cm.is_carrier_hard_exhausted() {
                    return Err(SpliceStop::Terminate);
                }
            }
            let n = loop {
                if src.readable().await.is_err() {
                    return Err(SpliceStop::Terminate);
                }
                match src.try_read(&mut buf) {
                    Ok(n) => break n,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => return Err(SpliceStop::Terminate),
                }
            };
            if n == 0 {
                let _ = unsafe { libc::shutdown(dst.as_raw_fd(), libc::SHUT_WR) };
                return Ok(());
            }
            let mut guard = if is_uplink {
                permit.reserve_tx_guard(n).await
            } else {
                permit.reserve_rx_guard(n).await
            };
            let allowed = guard.permitted();
            let exhausted = guard.exhausted();
            if allowed > 0 {
                write_all_raw_tcp_accounted(dst, &buf[..allowed], &mut guard, carrier, is_uplink)
                    .await?;
            }
            if exhausted {
                permit.notify_quota_exhausted();
                return Err(SpliceStop::Terminate);
            }
            if allowed < n {
                return Err(SpliceStop::Terminate);
            }
        }
    }

    pub(super) async fn splice_direction_with_ops<FIn, FOut>(
        src: &TcpStream,
        dst: &TcpStream,
        pipe: &mut PipeFd,
        permit: &ActiveFlowPermit,
        carrier: Option<&NodeCarrierMeter>,
        is_uplink: bool,
        any_moved: &AtomicBool,
        mut splice_in: FIn,
        mut splice_out: FOut,
    ) -> Result<(), SpliceStop>
    where
        FIn: FnMut(RawFd, RawFd, usize) -> io::Result<usize>,
        FOut: FnMut(RawFd, RawFd, usize) -> io::Result<usize>,
    {
        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        let mut moved_bytes: u64 = 0;
        loop {
            if let Some(cm) = carrier {
                if cm.is_carrier_hard_exhausted() {
                    return Err(SpliceStop::Terminate);
                }
            }

            // Pipe is guaranteed empty here, so EAGAIN from splice(src -> pipe) strictly reflects
            // `src` socket readability and integrates cleanly with Tokio's `try_io` readiness!
            let n = loop {
                if src.readable().await.is_err() {
                    return Err(SpliceStop::Terminate);
                }
                match src.try_io(Interest::READABLE, || {
                    splice_in(src_fd, pipe.write_fd, pipe.chunk_size)
                }) {
                    Ok(n) => break n,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(ref e) if is_splice_unsupported(e) => {
                        if !any_moved.load(Ordering::Acquire) {
                            return Err(SpliceStop::Unsupported);
                        }
                        pipe.close_now();
                        return buffered_tcp_direction(src, dst, permit, carrier, is_uplink).await;
                    }
                    Err(_) => return Err(SpliceStop::Terminate),
                }
            };

            if n == 0 {
                let _ = unsafe { libc::shutdown(dst_fd, libc::SHUT_WR) };
                return Ok(());
            }
            any_moved.store(true, Ordering::Release);

            // Enforce per-account remaining quota + lock-free token-bucket speed limit inside a
            // cancellation-safe RAII guard that automatically refunds uncommitted bytes on Drop.
            let mut guard = if is_uplink {
                permit.reserve_tx_guard(n).await
            } else {
                permit.reserve_rx_guard(n).await
            };
            let allowed = guard.permitted();
            let exhausted = guard.exhausted();

            // Splice ONLY the permitted `allowed` bytes from the kernel pipe to `dst`.
            // Any unpermitted tail (`n - allowed`) is dropped cleanly when `PipeFd` closes.
            let mut to_send = allowed;
            let mut sent_total = 0usize;
            let mut switch_to_buffered = false;
            while to_send > 0 {
                if dst.writable().await.is_err() {
                    return Err(SpliceStop::Terminate);
                }
                match dst.try_io(Interest::WRITABLE, || {
                    splice_out(pipe.read_fd, dst_fd, to_send)
                }) {
                    Ok(0) => {
                        return Err(SpliceStop::Terminate);
                    }
                    Ok(w) => {
                        to_send -= w;
                        sent_total += w;
                        // Commit written quota bytes & record carrier bytes IMMEDIATELY on every
                        // partial write so revocation during a later blocked write never drops
                        // accounting for bytes already transferred.
                        guard.commit(w);
                        if let Some(cm) = carrier {
                            let ok = if is_uplink {
                                cm.record_carrier_bytes(w as u64, 0)
                            } else {
                                cm.record_carrier_bytes(0, w as u64)
                            };
                            if !ok {
                                return Err(SpliceStop::Terminate);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(ref e) if is_splice_unsupported(e) => {
                        // Pipe-to-TCP splice failed with EINVAL/ENOSYS after reading bytes into
                        // the pipe: drain remaining permitted bytes into userspace, write them out
                        // with immediate accounting, and continue seamlessly via buffered relay!
                        let rem = drain_pipe_bytes(pipe.read_fd, to_send)
                            .map_err(|_| SpliceStop::Terminate)?;
                        if !rem.is_empty() {
                            write_all_raw_tcp_accounted(
                                dst,
                                &rem,
                                &mut guard,
                                carrier,
                                is_uplink,
                            )
                            .await?;
                            sent_total += rem.len();
                        }
                        if rem.len() != to_send {
                            return Err(SpliceStop::Terminate);
                        }
                        switch_to_buffered = true;
                        break;
                    }
                    Err(_) => {
                        return Err(SpliceStop::Terminate);
                    }
                }
            }

            if exhausted {
                permit.notify_quota_exhausted();
                return Err(SpliceStop::Terminate);
            }
            if allowed < n {
                return Err(SpliceStop::Terminate);
            }

            if switch_to_buffered {
                pipe.close_now();
                return buffered_tcp_direction(src, dst, permit, carrier, is_uplink).await;
            }

            // Pipe is guaranteed empty again here; promote bulk flows (`>= 2 MiB`) to 256 KiB
            // only on hosts with `>= 2 GiB` total RAM (stays safely at 64 KiB on <2 GiB VPSes).
            moved_bytes = moved_bytes.saturating_add(sent_total as u64);
            pipe.maybe_promote(moved_bytes);
        }
    }

    async fn splice_direction(
        src: &TcpStream,
        dst: &TcpStream,
        pipe: &mut PipeFd,
        permit: &ActiveFlowPermit,
        carrier: Option<&NodeCarrierMeter>,
        is_uplink: bool,
        any_moved: &AtomicBool,
    ) -> Result<(), SpliceStop> {
        splice_direction_with_ops(
            src,
            dst,
            pipe,
            permit,
            carrier,
            is_uplink,
            any_moved,
            splice_once,
            splice_once,
        )
        .await
    }

    /// Linux Tier-1 zero-copy bidirectional TCP relay via `splice(2)` with 64 KiB default kernel
    /// pipes (adaptively promoted to 256 KiB after 2 MiB on hosts with `>= 2 GiB` total RAM),
    /// full async readiness (`readable`/`writable` + `try_io`), per-account quota/speed limits,
    /// physical [`NodeCarrierMeter`] enforcement, instant revocation, and seamless 64 KiB
    /// userspace fallback if `pipe2`/`splice` returns `EINVAL`/`ENOSYS`.
    pub async fn relay_tcp_streams_with_quota_fast(
        client: &mut TcpStream,
        outbound: &mut TcpStream,
        revoke: &mut FlowRevokeWatch,
        permit: &ActiveFlowPermit,
        carrier: Option<&NodeCarrierMeter>,
    ) {
        let (mut up_pipe, mut down_pipe) = match (
            PipeFd::new(SPLICE_PIPE_DEFAULT_SIZE),
            PipeFd::new(SPLICE_PIPE_DEFAULT_SIZE),
        ) {
            (Ok(up), Ok(down)) => (up, down),
            _ => {
                super::relay_tcp_with_quota_and_carrier(client, outbound, revoke, permit, carrier)
                    .await;
                return;
            }
        };

        let any_moved = AtomicBool::new(false);
        let c_ref: &TcpStream = client;
        let o_ref: &TcpStream = outbound;

        let fallback = tokio::select! {
            _ = revoke.cancelled() => {
                tracing::debug!(
                    user_id = permit.user_id(),
                    "terminating active spliced TCP flow due to live revocation/quota"
                );
                false
            }
            res = async {
                let up = splice_direction(c_ref, o_ref, &mut up_pipe, permit, carrier, true, &any_moved);
                let down = splice_direction(o_ref, c_ref, &mut down_pipe, permit, carrier, false, &any_moved);
                tokio::try_join!(up, down)
            } => {
                matches!(res, Err(SpliceStop::Unsupported)) && !any_moved.load(Ordering::Acquire)
            }
        };

        drop(up_pipe);
        drop(down_pipe);

        if fallback {
            super::relay_tcp_with_quota_and_carrier(client, outbound, revoke, permit, carrier)
                .await;
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_splice::relay_tcp_streams_with_quota_fast;

pub(crate) async fn relay_dispatched_tcp_with_quota<S>(
    client: &mut S,
    outbound: &mut DispatchedTcpStream,
    revoke: &mut FlowRevokeWatch,
    permit: &ActiveFlowPermit,
    carrier: Option<&NodeCarrierMeter>,
) where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
{
    #[cfg(target_os = "linux")]
    if let (Some(c_tcp), DispatchedTcpStream::Tcp(o_tcp)) = (
        (client as &mut dyn std::any::Any).downcast_mut::<tokio::net::TcpStream>(),
        &mut *outbound,
    ) {
        relay_tcp_streams_with_quota_fast(c_tcp, o_tcp, revoke, permit, carrier).await;
        return;
    }

    match outbound {
        DispatchedTcpStream::Tcp(o_tcp) => {
            relay_tcp_with_quota_and_carrier(client, o_tcp, revoke, permit, carrier).await;
        }
        DispatchedTcpStream::Generic(o_gen) => {
            relay_tcp_with_quota_and_carrier(client, o_gen, revoke, permit, carrier).await;
        }
    }
}

/// Handle to a running ingress server with bound `local_addr` and clean generation-scoped shutdown.
///
/// Signals the per-listener `CancelToken`, runs any protocol cleanup hook (e.g. QUIC `endpoint.close`),
/// and stops/aborts all child connection tasks before completing replacement (P1-5).
pub struct IngressServerHandle {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    cancel: CancelToken,
    on_stop: Option<Box<dyn FnOnce() + Send>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl IngressServerHandle {
    pub(crate) fn new(
        local_addr: SocketAddr,
        stop_flag: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
        cancel: CancelToken,
        on_stop: Option<Box<dyn FnOnce() + Send>>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    ) -> Self {
        Self {
            local_addr,
            stop_flag,
            stop_notify,
            cancel,
            on_stop,
            tasks,
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.cancel.cancel();
        self.stop_notify.notify_waiters();
        if let Some(cb) = self.on_stop.take() {
            cb();
        }
        for mut t in std::mem::take(&mut self.tasks) {
            // Give accept loops a short grace window to exit on `cancel.cancelled()`,
            // abort/join their owned `JoinSet` children cleanly, then force-abort if stuck.
            if tokio::time::timeout(Duration::from_millis(300), &mut t)
                .await
                .is_err()
            {
                t.abort();
                let _ = t.await;
            }
        }
    }
}

impl Drop for IngressServerHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.cancel.cancel();
        self.stop_notify.notify_waiters();
        if let Some(cb) = self.on_stop.take() {
            cb();
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_splice_tests {
    use super::*;
    use crate::flow_proto::{NodeAuthTable, UserVpnGrant};
    use crate::quota::UserQuotaLimits;
    use crate::topology::CarrierBillingMode;
    use std::collections::HashSet;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn connected_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (a.unwrap(), b.unwrap().0)
    }

    fn make_auth_with_limits(user_id: &str, token: [u8; 32], limits: UserQuotaLimits) -> Arc<NodeAuthTable> {
        let auth = NodeAuthTable::new();
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: user_id.to_string(),
                credential_rev: 1,
                allowed_exit_ids: HashSet::from(["exit-1".to_string()]),
                allow_direct_exit: true,
                expires_at_ms: crate::flow_proto::now_unix_ms() + 120_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );
        auth.set_user_limits(user_id, limits);
        auth
    }

    #[tokio::test]
    async fn linux_splice_bidirectional_integrity_half_close_and_carrier_accounting() {
        let token = [0x42u8; 32];
        let auth = make_auth_with_limits("u-splice", token, UserQuotaLimits::default());
        auth.update_carrier_quota(CarrierBillingMode::Bidirectional2x, None, false);

        let (mut cli_app, mut relay_cli) = connected_tcp_pair().await;
        let (mut relay_out, mut out_app) = connected_tcp_pair().await;

        let (_, mut revoke) = auth
            .authenticate_mhvf(&token, 1, None, true)
            .expect("auth should succeed");
        let permit = auth
            .check_and_acquire_flow("u-splice", None)
            .expect("permit should succeed");
        let auth_relay = Arc::clone(&auth);
        let relay_task = tokio::spawn(async move {
            relay_tcp_streams_with_quota_fast(
                &mut relay_cli,
                &mut relay_out,
                &mut revoke,
                &permit,
                Some(auth_relay.carrier_meter()),
            )
            .await;
        });

        // 512 KiB uplink (> 256 KiB kernel pipe) + 384 KiB downlink after uplink half-close!
        let up_payload: Vec<u8> = (0..(512 * 1024usize)).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        let down_payload: Vec<u8> = (0..(384 * 1024usize)).map(|i| (i.wrapping_mul(17).wrapping_add(7) & 0xff) as u8).collect();

        let up_expected = up_payload.clone();
        let down_send = down_payload.clone();
        let out_task = tokio::spawn(async move {
            let mut got = Vec::new();
            out_app.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), up_expected.len());
            assert_eq!(got, up_expected);
            out_app.write_all(&down_send).await.unwrap();
            out_app.shutdown().await.unwrap();
        });

        cli_app.write_all(&up_payload).await.unwrap();
        cli_app.shutdown().await.unwrap();

        let mut down_got = Vec::new();
        cli_app.read_to_end(&mut down_got).await.unwrap();
        assert_eq!(down_got.len(), down_payload.len());
        assert_eq!(down_got, down_payload);

        out_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), relay_task)
            .await
            .expect("splice relay should terminate cleanly on bidirectional EOF")
            .unwrap();

        let deltas = auth.drain_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].tx_bytes, up_payload.len() as u64);
        assert_eq!(deltas[0].rx_bytes, down_payload.len() as u64);
        assert_eq!(
            auth.drain_carrier_delta(),
            Some((up_payload.len() as u64, down_payload.len() as u64))
        );
    }

    #[tokio::test]
    async fn linux_splice_enforces_exact_quota_cutoff_speed_limit_and_instant_revocation() {
        // 1. Exact quota cutoff (100_000 bytes)
        let token_q = [0x51u8; 32];
        let auth_q = make_auth_with_limits(
            "u-quota",
            token_q,
            UserQuotaLimits {
                remaining_quota_bytes: Some(100_000),
                ..Default::default()
            },
        );
        let (mut cli_q, mut relay_cli_q) = connected_tcp_pair().await;
        let (mut relay_out_q, mut out_q) = connected_tcp_pair().await;
        let (_, mut revoke_q) = auth_q
            .authenticate_mhvf(&token_q, 1, None, true)
            .expect("auth should succeed");
        let permit_q = auth_q
            .check_and_acquire_flow("u-quota", None)
            .expect("permit should succeed");
        let auth_q_clone = Arc::clone(&auth_q);
        let relay_q = tokio::spawn(async move {
            relay_tcp_streams_with_quota_fast(
                &mut relay_cli_q,
                &mut relay_out_q,
                &mut revoke_q,
                &permit_q,
                Some(auth_q_clone.carrier_meter()),
            )
            .await;
        });

        let big_payload: Vec<u8> = (0..(256 * 1024usize)).map(|i| (i & 0xff) as u8).collect();
        let expected_prefix = big_payload[..100_000].to_vec();
        let writer_q = tokio::spawn(async move {
            let _ = cli_q.write_all(&big_payload).await;
            let _ = cli_q.shutdown().await;
        });
        let mut received_q = Vec::new();
        out_q.read_to_end(&mut received_q).await.unwrap();
        let _ = writer_q.await;
        tokio::time::timeout(Duration::from_secs(3), relay_q)
            .await
            .expect("quota-exhausted splice relay must terminate promptly")
            .unwrap();
        assert_eq!(received_q.len(), 100_000);
        assert_eq!(received_q, expected_prefix);
        assert_eq!(
            auth_q.check_and_acquire_flow("u-quota", None).err(),
            Some(crate::quota::FlowRejectReason::QuotaExceeded)
        );
        let deltas_q = auth_q.drain_usage_deltas();
        assert_eq!(deltas_q.len(), 1);
        assert_eq!(deltas_q[0].tx_bytes + deltas_q[0].rx_bytes, 100_000);
        assert_eq!(auth_q.drain_carrier_delta(), Some((100_000, 0)));

        // 2. Speed-limit pacing (1 Mbps = 125_000 B/s, 16 KiB burst -> 48 KiB takes ~260 ms)
        let token_s = [0x52u8; 32];
        let auth_s = make_auth_with_limits(
            "u-speed",
            token_s,
            UserQuotaLimits {
                speed_limit_mbps: Some(1),
                ..Default::default()
            },
        );
        let (mut cli_s, mut relay_cli_s) = connected_tcp_pair().await;
        let (mut relay_out_s, mut out_s) = connected_tcp_pair().await;
        let (_, mut revoke_s) = auth_s
            .authenticate_mhvf(&token_s, 1, None, true)
            .expect("auth should succeed");
        let permit_s = auth_s
            .check_and_acquire_flow("u-speed", None)
            .expect("permit should succeed");
        let relay_s = tokio::spawn(async move {
            relay_tcp_streams_with_quota_fast(
                &mut relay_cli_s,
                &mut relay_out_s,
                &mut revoke_s,
                &permit_s,
                None,
            )
            .await;
        });
        let started = Instant::now();
        let paced_buf = vec![0xABu8; 48 * 1024];
        let sink_s = tokio::spawn(async move {
            let mut got = Vec::new();
            out_s.read_to_end(&mut got).await.unwrap();
            got.len()
        });
        cli_s.write_all(&paced_buf).await.unwrap();
        cli_s.shutdown().await.unwrap();
        let got_len = sink_s.await.unwrap();
        let elapsed = started.elapsed();
        relay_s.await.unwrap();
        assert_eq!(got_len, paced_buf.len());
        assert!(
            elapsed >= Duration::from_millis(120),
            "1 Mbps token bucket must pace spliced 48 KiB transfer, took {:?}",
            elapsed
        );

        // 3. Instant mid-stream revocation cancels idle spliced connection immediately
        let token_r = [0x53u8; 32];
        let auth_r = make_auth_with_limits("u-revoke", token_r, UserQuotaLimits::default());
        let (_cli_r, mut relay_cli_r) = connected_tcp_pair().await;
        let (mut relay_out_r, _out_r) = connected_tcp_pair().await;
        let (_, mut revoke_r) = auth_r
            .authenticate_mhvf(&token_r, 1, None, true)
            .expect("auth should succeed");
        let permit_r = auth_r
            .check_and_acquire_flow("u-revoke", None)
            .expect("permit should succeed");
        let relay_r = tokio::spawn(async move {
            relay_tcp_streams_with_quota_fast(
                &mut relay_cli_r,
                &mut relay_out_r,
                &mut revoke_r,
                &permit_r,
                None,
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        auth_r.revoke_user("u-revoke");
        tokio::time::timeout(Duration::from_millis(500), relay_r)
            .await
            .expect("live user revocation must terminate spliced TCP relay immediately")
            .unwrap();
    }

    #[tokio::test]
    async fn linux_splice_defaults_to_64k_pipe_caps_low_ram_hosts_and_promotes_bulk_flows() {
        // Low-RAM VPS safety cap: 951 MiB RAM (`tencent-sh`) and unknown RAM MUST stay at 64 KiB.
        assert!(!linux_splice::host_allows_pipe_promotion(Some(951 * 1024 * 1024)));
        assert!(!linux_splice::host_allows_pipe_promotion(Some(
            linux_splice::SPLICE_PROMOTE_MIN_HOST_RAM_BYTES - 1
        )));
        assert!(!linux_splice::host_allows_pipe_promotion(None));
        assert!(linux_splice::host_allows_pipe_promotion(Some(
            linux_splice::SPLICE_PROMOTE_MIN_HOST_RAM_BYTES
        )));

        // Default pipe starts at 64 KiB (never immediately 256 KiB).
        let pipe = linux_splice::PipeFd::new(linux_splice::SPLICE_PIPE_DEFAULT_SIZE)
            .expect("default 64 KiB splice pipe must allocate");
        let cap = pipe.current_pipe_capacity();
        assert!(cap >= 4096 && cap <= linux_splice::SPLICE_PIPE_DEFAULT_SIZE as usize);
        drop(pipe);

        // Bulk transfer > 2 MiB exercises adaptive promotion cleanly with exact integrity & accounting.
        let token = [0x77u8; 32];
        let auth = make_auth_with_limits("u-bulk", token, UserQuotaLimits::default());
        let (mut cli_app, mut relay_cli) = connected_tcp_pair().await;
        let (mut relay_out, mut out_app) = connected_tcp_pair().await;
        let (_, mut revoke) = auth.authenticate_mhvf(&token, 1, None, true).unwrap();
        let permit = auth.check_and_acquire_flow("u-bulk", None).unwrap();
        let auth_relay = Arc::clone(&auth);
        let relay_task = tokio::spawn(async move {
            relay_tcp_streams_with_quota_fast(
                &mut relay_cli,
                &mut relay_out,
                &mut revoke,
                &permit,
                Some(auth_relay.carrier_meter()),
            )
            .await;
        });

        let bulk_len = (linux_splice::SPLICE_PROMOTE_THRESHOLD_BYTES as usize) + 512 * 1024;
        let bulk_payload: Vec<u8> = (0..bulk_len).map(|i| ((i * 13 + 5) & 0xff) as u8).collect();
        let expected = bulk_payload.clone();
        let reader = tokio::spawn(async move {
            let mut got = Vec::with_capacity(expected.len());
            out_app.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), expected.len());
            assert_eq!(got, expected);
        });
        cli_app.write_all(&bulk_payload).await.unwrap();
        cli_app.shutdown().await.unwrap();
        reader.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), relay_task)
            .await
            .expect("bulk splice relay must finish cleanly")
            .unwrap();

        assert_eq!(auth.drain_carrier_delta(), Some((bulk_len as u64, 0)));
    }

    #[tokio::test]
    async fn linux_splice_pipe_to_tcp_einval_drains_and_continues_via_userspace_relay() {
        let token = [0x81u8; 32];
        let auth = make_auth_with_limits("u-einval", token, UserQuotaLimits::default());
        auth.update_carrier_quota(CarrierBillingMode::Bidirectional2x, None, false);

        let (mut cli_app, relay_cli) = connected_tcp_pair().await;
        let (relay_out, mut out_app) = connected_tcp_pair().await;
        let permit = auth.check_and_acquire_flow("u-einval", None).unwrap();

        let auth_relay = Arc::clone(&auth);
        let relay_task = tokio::spawn(async move {
            let mut pipe = linux_splice::PipeFd::new(linux_splice::SPLICE_PIPE_DEFAULT_SIZE).unwrap();
            let any_moved = AtomicBool::new(false);
            let res = linux_splice::splice_direction_with_ops(
                &relay_cli,
                &relay_out,
                &mut pipe,
                &permit,
                Some(auth_relay.carrier_meter()),
                true,
                &any_moved,
                linux_splice::splice_once,
                |_fd_in, _fd_out, _len| Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            )
            .await;
            assert_eq!(res, Ok(()), "pipe-to-TCP EINVAL must seamlessly continue to clean EOF");
        });

        let chunk1: Vec<u8> = (0..12_000usize).map(|i| (i & 0xff) as u8).collect();
        let chunk2: Vec<u8> = (0..34_567usize).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
        let mut expected = chunk1.clone();
        expected.extend_from_slice(&chunk2);

        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            out_app.read_to_end(&mut got).await.unwrap();
            got
        });

        // First chunk enters the kernel pipe via real `splice`, then triggers pipe->TCP EINVAL,
        // drains to userspace, and switches the direction to buffered relay; second chunk arrives
        // afterwards and MUST continue seamlessly without dropping the connection!
        cli_app.write_all(&chunk1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        cli_app.write_all(&chunk2).await.unwrap();
        cli_app.shutdown().await.unwrap();

        let got = tokio::time::timeout(Duration::from_secs(3), reader)
            .await
            .expect("reader must receive all bytes through fallback relay")
            .unwrap();
        relay_task.await.unwrap();

        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        let deltas = auth.drain_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].tx_bytes, expected.len() as u64);
        assert_eq!(auth.drain_carrier_delta(), Some((expected.len() as u64, 0)));
    }

    #[tokio::test]
    async fn linux_splice_records_partial_write_immediately_before_revocation_and_refunds_tail() {
        let token = [0x82u8; 32];
        let auth = make_auth_with_limits(
            "u-partial",
            token,
            UserQuotaLimits {
                remaining_quota_bytes: Some(20_000),
                ..Default::default()
            },
        );
        auth.update_carrier_quota(CarrierBillingMode::EgressOnly, Some(100_000), false);

        let (mut cli_app, relay_cli) = connected_tcp_pair().await;
        let (relay_out, mut out_app) = connected_tcp_pair().await;
        let (_, mut revoke) = auth.authenticate_mhvf(&token, 1, None, true).unwrap();
        let permit = auth.check_and_acquire_flow("u-partial", None).unwrap();

        let first_partial_done = Arc::new(tokio::sync::Notify::new());
        let first_partial_done_c = Arc::clone(&first_partial_done);
        let auth_relay = Arc::clone(&auth);
        let relay_task = tokio::spawn(async move {
            let mut pipe = linux_splice::PipeFd::new(linux_splice::SPLICE_PIPE_DEFAULT_SIZE).unwrap();
            let any_moved = AtomicBool::new(false);
            let mut calls = 0usize;
            let splice_fut = linux_splice::splice_direction_with_ops(
                &relay_cli,
                &relay_out,
                &mut pipe,
                &permit,
                Some(auth_relay.carrier_meter()),
                true,
                &any_moved,
                linux_splice::splice_once,
                move |fd_in, fd_out, len| {
                    calls += 1;
                    if calls == 1 {
                        // First partial write succeeds for exactly 4_096 bytes.
                        let w = linux_splice::splice_once(fd_in, fd_out, len.min(4_096))?;
                        first_partial_done_c.notify_one();
                        Ok(w)
                    } else {
                        // Second write stalls with WouldBlock until revocation cancels the flow!
                        Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                    }
                },
            );
            tokio::select! {
                _ = revoke.cancelled() => {}
                _ = splice_fut => {}
            }
        });

        let payload = vec![0x5Au8; 10_000];
        cli_app.write_all(&payload).await.unwrap();

        // Wait until first 4_096-byte partial write completes, then revoke immediately while
        // the second write is blocked!
        tokio::time::timeout(Duration::from_secs(2), first_partial_done.notified())
            .await
            .expect("first partial write should complete");
        tokio::time::sleep(Duration::from_millis(15)).await;
        auth.revoke_user("u-partial");
        tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("revoked relay must exit immediately")
            .unwrap();

        // Verify peer received the 4_096 bytes from the first partial write.
        let mut recv_buf = vec![0u8; 4_096];
        out_app.read_exact(&mut recv_buf).await.unwrap();

        // CarrierMeter MUST have recorded the 4_096 bytes immediately despite revocation during the
        // second write, AND user quota MUST have billed ONLY 4_096 bytes (refunding the 5_904 tail)!
        assert_eq!(auth.drain_carrier_delta(), Some((4_096, 0)));
        let deltas = auth.drain_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].tx_bytes, 4_096);
        assert_eq!(
            auth.quota().remaining_quota_bytes("u-partial"),
            Some(20_000 - 4_096)
        );
    }

    #[tokio::test]
    async fn relay_try_join_cancellation_during_pacing_refunds_pending_quota_reservation() {
        let token = [0x83u8; 32];
        // 1 Mbps speed limit (125_000 B/s, burst 16 KiB) with 4_096 B remaining quota.
        const FINAL_CHUNK: usize = 4_096;
        let auth = make_auth_with_limits(
            "u-cancel-pace",
            token,
            UserQuotaLimits {
                speed_limit_mbps: Some(1),
                remaining_quota_bytes: Some(FINAL_CHUNK as u64),
                ..Default::default()
            },
        );
        // Pre-load a ~2 s token-bucket deficit using a non-billable permit so the upcoming
        // 4_096 B upload deterministically sleeps ~2 s inside `consume_or_wait` (leaving >1.9 s
        // of headroom against parallel test CPU scheduling without touching remaining quota!).
        {
            let mut deficit_permit = auth.check_and_acquire_flow("u-cancel-pace", None).unwrap();
            deficit_permit.set_billable(false);
            let deficit_task = tokio::spawn(async move {
                let _ = deficit_permit.reserve_tx_guard(250_000).await;
            });
            tokio::time::sleep(Duration::from_millis(5)).await;
            deficit_task.abort();
            let _ = deficit_task.await;
        }
        assert_eq!(
            auth.quota().remaining_quota_bytes("u-cancel-pace"),
            Some(FINAL_CHUNK as u64)
        );

        let permit = auth.check_and_acquire_flow("u-cancel-pace", None).unwrap();
        let (mut cli_app, mut relay_cli) = connected_tcp_pair().await;
        let (mut relay_out, mut out_app) = connected_tcp_pair().await;
        let (_, mut revoke) = auth.authenticate_mhvf(&token, 1, None, true).unwrap();

        let auth_check = Arc::clone(&auth);
        let relay_task = tokio::spawn(async move {
            relay_tcp_streams_with_quota_fast(
                &mut relay_cli,
                &mut relay_out,
                &mut revoke,
                &permit,
                Some(auth.carrier_meter()),
            )
            .await;
            auth
        });

        // Client sends 4_096 B uplink in a single write -> upload splices all 4_096 B,
        // reserves the last quota bytes (`remaining` drops to 0), and sleeps ~2 s pacing.
        cli_app.write_all(&vec![0x11u8; FINAL_CHUNK]).await.unwrap();

        // Deterministically wait until upload has reserved the last quota bytes and is sleeping
        // inside token-bucket pacing (remaining == 0)!
        tokio::time::timeout(Duration::from_secs(1), async {
            while auth_check.quota().remaining_quota_bytes("u-cancel-pace") != Some(0) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("upload should reserve the last quota bytes and enter pacing sleep");

        // Now outbound sends 256 bytes downlink -> downlink sees 0 remaining quota and
        // immediately terminates `try_join!`, dropping the sleeping upload future!
        out_app.write_all(&vec![0x22u8; 256]).await.unwrap();

        let auth = tokio::time::timeout(Duration::from_secs(1), relay_task)
            .await
            .expect("relay must terminate promptly when downlink hits 0 remaining quota")
            .unwrap();

        let mut received_out = Vec::new();
        out_app.read_to_end(&mut received_out).await.unwrap();
        assert_eq!(
            received_out.len(),
            0,
            "cancelled mid-pacing upload must not forward any bytes"
        );

        let deltas = auth.drain_usage_deltas();
        let billed: u64 = deltas.iter().map(|d| d.tx_bytes + d.rx_bytes).sum();
        assert_eq!(
            billed, 0,
            "dropped mid-pacing upload reservation must NOT remain billed, got {deltas:?}"
        );
        assert_eq!(
            auth.quota().remaining_quota_bytes("u-cancel-pace"),
            Some(FINAL_CHUNK as u64),
            "remaining quota must be refunded cleanly on try_join! cancellation"
        );
    }
}

#[cfg(test)]
mod fabric_enforcement_tests {
    use super::*;
    use crate::types::NoopSocketBinder;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    enum MockFabricBehavior {
        NoRoute,
        PolicyDenied,
        RedlineDenied,
        HardQuotaExhausted,
        TransientIoError,
    }

    struct MockFabricDialer {
        behavior: MockFabricBehavior,
    }

    #[async_trait]
    impl FabricTransitDialer for MockFabricDialer {
        async fn dial_fabric_tcp(
            &self,
            target_addr: SocketAddr,
            _timeout: Duration,
        ) -> Result<Option<tokio::net::TcpStream>> {
            match self.behavior {
                MockFabricBehavior::NoRoute => Ok(None),
                MockFabricBehavior::PolicyDenied => Err(anyhow::Error::new(
                    FabricPolicyDeniedError(format!("route to {target_addr} denied by policy")),
                )),
                MockFabricBehavior::RedlineDenied => {
                    Err(anyhow!("carrier redline violation: po0-gz -> sh-jp-iplc forbidden"))
                }
                MockFabricBehavior::HardQuotaExhausted => Err(anyhow::Error::new(
                    FabricHardExhaustedError("95% carrier hard cutoff".into()),
                )),
                MockFabricBehavior::TransientIoError => {
                    Err(anyhow!("loopback connect ECONNREFUSED"))
                }
            }
        }
    }

    async fn spawn_direct_canary_listener() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {
                accepts_c.fetch_add(1, Ordering::SeqCst);
            }
        });
        (addr, accepts, task)
    }

    #[tokio::test]
    async fn fabric_policy_and_redline_denials_never_fall_back_to_direct_tcp() {
        let (canary_addr, direct_accepts, canary_task) = spawn_direct_canary_listener().await;
        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "entry-gz".into(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );

        // Even when global `enforce_fabric_policy` is false, authoritative denials
        // (FabricPolicyDeniedError, redline rejection, hard quota exhaustion) MUST fail closed!
        for behavior in [
            MockFabricBehavior::PolicyDenied,
            MockFabricBehavior::RedlineDenied,
            MockFabricBehavior::HardQuotaExhausted,
        ] {
            router.set_fabric_transit_dialer(Some(Arc::new(MockFabricDialer { behavior })));
            let res = router
                .dial_overlay_or_protected_tcp_dispatched(canary_addr)
                .await;
            assert!(
                res.is_err(),
                "authoritative fabric denial must fail closed and never dial direct TCP"
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            direct_accepts.load(Ordering::SeqCst),
            0,
            "direct TCP listener must receive ZERO fallback connections on fabric denials"
        );

        // When `enforce_fabric_policy` is enabled, even NoRoute, TransientIoError, or missing dialer
        // MUST fail closed and NEVER fall back to direct outbound TCP!
        router.set_enforce_fabric_policy(true);
        assert!(router.is_fabric_policy_enforced());

        for behavior in [
            MockFabricBehavior::NoRoute,
            MockFabricBehavior::TransientIoError,
        ] {
            router.set_fabric_transit_dialer(Some(Arc::new(MockFabricDialer { behavior })));
            let err = router
                .dial_overlay_or_protected_tcp_dispatched(canary_addr)
                .await
                .err()
                .expect("enforced fabric mode must fail closed on missing route or transient dial error");
            assert!(
                err.downcast_ref::<FabricPolicyDeniedError>().is_some(),
                "expected FabricPolicyDeniedError, got {err:#}"
            );
        }

        router.set_fabric_transit_dialer(None);
        let err = router
            .dial_overlay_or_protected_tcp_dispatched(canary_addr)
            .await
            .err()
            .expect("enforced fabric mode must fail closed when no fabric dialer is attached");
        assert!(err.downcast_ref::<FabricPolicyDeniedError>().is_some());

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            direct_accepts.load(Ordering::SeqCst),
            0,
            "direct TCP listener must receive ZERO fallback connections under enforced fabric policy"
        );

        canary_task.abort();
    }
}
