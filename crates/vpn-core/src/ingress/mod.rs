//! Multi-protocol Entry/Exit ingress servers (`MHVF1`, `VLESS+XTLS-REALITY`,
//! `Hysteria2`, and `Shadowsocks-2022` multi-user EIH) sharing a single
//! rev-fenced [`NodeAuthTable`] and [`IngressRouter`].

pub mod flow_server;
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
    mhvf_client_handshake_tcp, mhvf_client_handshake_udp,
};
use crate::outbounds::{OutboundStream, OutboundUdpSocket};
use crate::quota::ActiveFlowPermit;
use crate::socket_protect::{
    DEFAULT_DIAL_TIMEOUT, bind_udp_protected, connect_tcp_protected, resolve_host_protected,
    unspecified_for,
};
use crate::topology::VpnCompiledTransitRoute;
use crate::types::{
    CancelToken, OverlayTcpDialer, SharedSocketBinder, TargetAddr, is_mesh_overlay_ip,
};

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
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
            authorized_entry_ips: RwLock::new(HashSet::new()),
            transit_routes: RwLock::new(Vec::new()),
            local_chain_mhvf: RwLock::new(None),
        })
    }

    pub fn set_overlay_dialer(&self, dialer: Option<Arc<dyn OverlayTcpDialer>>) {
        *self.overlay_dialer.write() = dialer;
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
        if let Some(exit_id) = explicit_exit_id {
            if !user.allowed_exit_ids.contains(exit_id) {
                bail!("user '{}' is not granted exit '{exit_id}'", user.user_id);
            }
            if self.exit_node_id() == Some(exit_id) {
                if !user.allow_direct_exit {
                    bail!("direct exit access disabled; connect via an authorized entry node");
                }
                return Ok((Some(exit_id.to_string()), true));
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
            if !user.allow_direct_exit {
                bail!("direct exit access disabled; connect via an authorized entry node");
            }
            return Ok((Some(my_id.to_string()), true));
        }

        bail!("Entry-only node only permits transit to authorized exit endpoints")
    }

    async fn dial_overlay_or_protected_tcp(&self, addr: SocketAddr) -> Result<OutboundStream> {
        let dialer = self.overlay_dialer.read().clone();
        if let Some(d) = dialer {
            if d.handles_addr(addr) {
                return d.dial_overlay_tcp(addr, DEFAULT_DIAL_TIMEOUT).await;
            }
        }
        let tcp = connect_tcp_protected(addr, &self.binder, DEFAULT_DIAL_TIMEOUT).await?;
        Ok(Box::new(tcp))
    }

    /// Dial a next-hop `MHVF1` chain endpoint STRICTLY over verified MeshHarbor overlay
    /// transport (`overlay_dialer` or mesh overlay `100.64.0.0/10`). NEVER falls back to
    /// arbitrary public TCP addresses!
    pub(crate) async fn dial_verified_overlay_tcp(
        &self,
        addr: SocketAddr,
    ) -> Result<OutboundStream> {
        let dialer = self.overlay_dialer.read().clone();
        if let Some(d) = dialer {
            if d.handles_addr(addr) {
                return d.dial_overlay_tcp(addr, DEFAULT_DIAL_TIMEOUT).await;
            }
        }
        if is_mesh_overlay_ip(addr.ip()) {
            let tcp = connect_tcp_protected(addr, &self.binder, DEFAULT_DIAL_TIMEOUT).await?;
            return Ok(Box::new(tcp));
        }
        bail!(
            "chain transit refuses non-overlay next hop {addr} (requires verified overlay transport or 100.64.0.0/10)"
        )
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
        if !self.allow_loopback_egress && sa.ip().is_loopback() {
            bail!("egress to loopback address {sa} blocked by SSRF policy");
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

    pub(crate) async fn dial_local_egress_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let sa = self.resolve_egress_target(target).await?;
        let stream = connect_tcp_protected(sa, &self.binder, DEFAULT_DIAL_TIMEOUT).await?;
        Ok(Box::new(stream))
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
        _ = tokio::io::copy_bidirectional(a, b) => {}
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
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut o_rd, mut o_wr) = tokio::io::split(outbound);

    let uplink = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = c_rd.read(&mut buf).await.map_err(|_| ())?;
            if n == 0 {
                let _ = o_wr.shutdown().await;
                return Ok::<(), ()>(());
            }
            let (allowed, exhausted) = permit.reserve_tx(n).await;
            if allowed > 0 {
                o_wr.write_all(&buf[..allowed]).await.map_err(|_| ())?;
                o_wr.flush().await.map_err(|_| ())?;
            }
            if exhausted {
                permit.notify_quota_exhausted();
                return Err(());
            }
        }
    };

    let downlink = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = o_rd.read(&mut buf).await.map_err(|_| ())?;
            if n == 0 {
                let _ = c_wr.shutdown().await;
                return Ok::<(), ()>(());
            }
            let (allowed, exhausted) = permit.reserve_rx(n).await;
            if allowed > 0 {
                c_wr.write_all(&buf[..allowed]).await.map_err(|_| ())?;
                c_wr.flush().await.map_err(|_| ())?;
            }
            if exhausted {
                permit.notify_quota_exhausted();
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
