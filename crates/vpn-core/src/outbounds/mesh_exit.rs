//! Flow-Native + L3 MeshHarbor Exit Node outbound (**Codex P0 #1 & #2**).
//!
//! Supports BOTH:
//! 1. **Flow-native `MHVF1` over MeshHarbor overlay** (`100.64.x.x:<flow_port>`) AND
//!    **2-hop Entry -> Mesh WG -> Exit** transit, preserving logical domain targets
//!    (`TargetAddr::Domain`) for Fake-IP TCP & UDP flows end-to-end!
//! 2. **Native L3 WireGuard packet forwarding** (`forward_l3_packet`) for non-Fake-IP
//!    packets when direct L3 fast-path is enabled.
//!
//! **Codex P1 Invariant (Fail-Closed)**:
//! Before routing ANY flow or L3 packet through an Exit Node, verifies that the
//! selected node is STILL present in `overlay.list_approved_exit_nodes()` and
//! `online == true` (unless explicitly configured as a standalone `MHVF1` endpoint).
//! Never silently downgrades to `DIRECT`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use parking_lot::RwLock;

use crate::flow_proto::{
    MHVF_MAX_UDP_PAYLOAD, MhvfChainHeader, MhvfCmd, MhvfRequest, mhvf_client_handshake_tcp,
    mhvf_client_handshake_udp,
};
use crate::outbounds::{Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps};
use crate::socket_protect::{DEFAULT_DIAL_TIMEOUT, connect_tcp_protected};
use crate::types::{
    ExitNodeCandidate, OverlayBridge, SharedOverlayBridge, SharedSocketBinder, is_mesh_overlay_ip,
};

/// Bounded TCP dial timeout for overlay `MHVF1` connections so dead overlay endpoints
/// trigger fast failover to reachable public protocols without a 10 s hang.
pub const OVERLAY_MHVF_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// How [`MeshExitOutbound`] reaches the `MHVF1` flow server for TCP/UDP dials.
#[derive(Clone)]
pub enum MeshFlowRouteMode {
    /// Direct to the Exit Node's `MHVF1` server (`overlay_ip:flow_port`).
    DirectExit { exit_addr: SocketAddr },
    /// 2-hop via an Entry Node's `MHVF1` relay (`TransitTcp` / `TransitUdp` carrying `target_exit_id`).
    TransitEntry {
        entry_addr: SocketAddr,
        target_exit_id: String,
    },
    /// 2-hop via an Entry Node's multi-protocol transport (VLESS-REALITY / Hysteria2 / SS2022)
    /// dialing the Exit's overlay `MHVF1` address or Entry relay.
    ViaEntryOutbound {
        entry_outbound: Arc<dyn Outbound>,
        exit_overlay_addr: SocketAddr,
    },
    /// Explicit multi-hop chain (`1..=4` ordered intermediate hops -> final Exit) carrying
    /// `MHVF1` `ChainTcp` / `ChainUdp`.
    /// - `entry_outbound == None`: dials `hop0_overlay_addr` directly over MeshHarbor overlay TCP.
    /// - `entry_outbound == Some(ob)`: dials `hop0_overlay_addr` through hop-0's public
    ///   Entry protocol (`Hysteria2` / `VLESS-REALITY` / `SS2022`), which spawns a user-bound
    ///   hop-0 chain MHVF handler.
    ChainTransit {
        entry_outbound: Option<Arc<dyn Outbound>>,
        hop0_overlay_addr: SocketAddr,
        route_id: String,
        policy_rev: u64,
        target_exit_id: String,
    },
}

/// Optional flow-native `MHVF1` configuration attached to a [`MeshExitOutbound`].
#[derive(Clone)]
pub struct MeshFlowDialConfig {
    pub mode: MeshFlowRouteMode,
    pub user_token: Option<[u8; 32]>,
    pub cred_rev: u64,
    pub supports_ipv6: bool,
    /// When `true`, prefer `MHVF1` flow mode even for non-Fake-IP packets (e.g., 2-hop Entry transit).
    pub prefer_flow_mode: bool,
}

/// Null overlay bridge used when a `MeshFlowExit` outbound is constructed standalone
/// (e.g., from a compiled template profile without an `OverlayBridge` instance).
pub struct NullOverlayBridge;
impl OverlayBridge for NullOverlayBridge {
    fn send_overlay_packet(&self, _packet: &[u8], _exit_node_selector: Option<&str>) -> bool {
        false
    }
    fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
        None
    }
    fn is_overlay_or_service_ip(&self, _ip: IpAddr) -> bool {
        false
    }
    fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
        vec![]
    }
}

pub struct MeshExitOutbound {
    name: String,
    /// Specific `node_id` or `None` to auto-select the best online approved Exit Node.
    node_id: Option<String>,
    overlay: SharedOverlayBridge,
    binder: SharedSocketBinder,
    _remote_dns: Vec<String>,
    flow_cfg: RwLock<Option<MeshFlowDialConfig>>,
}

impl MeshExitOutbound {
    pub fn new(
        name: String,
        node_id: Option<String>,
        overlay: SharedOverlayBridge,
        binder: SharedSocketBinder,
        remote_dns: Vec<String>,
    ) -> Self {
        Self::with_flow_config(name, node_id, overlay, binder, remote_dns, None)
    }

    pub fn with_flow_config(
        name: String,
        node_id: Option<String>,
        overlay: SharedOverlayBridge,
        binder: SharedSocketBinder,
        remote_dns: Vec<String>,
        flow_cfg: Option<MeshFlowDialConfig>,
    ) -> Self {
        Self {
            name,
            node_id,
            overlay,
            binder,
            _remote_dns: remote_dns,
            flow_cfg: RwLock::new(flow_cfg),
        }
    }

    pub fn set_flow_config(&self, cfg: Option<MeshFlowDialConfig>) {
        *self.flow_cfg.write() = cfg;
    }

    /// Whether this Exit outbound prefers `MHVF1` flow mode over raw L3 WireGuard forwarding.
    pub fn prefers_flow_mode(&self) -> bool {
        self.flow_cfg
            .read()
            .as_ref()
            .map(|c| {
                c.prefer_flow_mode
                    || !matches!(c.mode, MeshFlowRouteMode::DirectExit { .. })
            })
            .unwrap_or(false)
    }

    /// Resolve and strictly verify that the target Exit Node is currently approved and online.
    /// Uses O(1) `lookup_approved_exit` when `node_id` is set (P0-7).
    /// Returns a hard error if revoked or offline (fail-closed, NEVER downgrades to DIRECT!).
    pub fn verify_approved_exit(&self) -> Result<ExitNodeCandidate> {
        if let Some(ref target_id) = self.node_id {
            match self.overlay.lookup_approved_exit(target_id) {
                Some(candidate) if candidate.online => Ok(candidate),
                Some(candidate) => bail!(
                    "MeshHarbor exit node '{}' ({}) is offline; failing closed without DIRECT fallback",
                    candidate.name,
                    candidate.node_id
                ),
                None => bail!(
                    "MeshHarbor exit node '{}' is no longer approved or was revoked; failing closed without DIRECT fallback",
                    target_id
                ),
            }
        } else {
            self.overlay
                .list_approved_exit_nodes()
                .into_iter()
                .filter(|c| c.online)
                .min_by_key(|c| c.rtt_ms.unwrap_or(u32::MAX))
                .ok_or_else(|| {
                    anyhow!(
                        "no online approved MeshHarbor exit nodes available; failing closed without DIRECT fallback"
                    )
                })
        }
    }

    /// Forward an L3 IPv4/IPv6 packet directly into the MeshHarbor WireGuard
    /// overlay toward the verified approved Exit Node.
    pub fn forward_l3_packet(&self, packet: &[u8]) -> Result<()> {
        let candidate = self.verify_approved_exit()?;
        self.forward_l3_packet_resolved(packet, &candidate.node_id)
    }

    /// Fast-path L3 forward using an already-verified `exit_node_id` (avoids duplicate
    /// exit-node lookup per packet — Codex P0-7).
    pub fn forward_l3_packet_resolved(&self, packet: &[u8], exit_node_id: &str) -> Result<()> {
        if !self
            .overlay
            .send_overlay_packet(packet, Some(exit_node_id))
        {
            bail!(
                "MeshHarbor overlay rejected packet for exit node '{}'",
                exit_node_id
            );
        }
        Ok(())
    }

    /// Resolve `(route_mode, user_token, cred_rev)` for an `MHVF1` dial.
    /// Re-verifies approved exit status whenever overlay candidates are present (fail-closed!).
    fn resolve_mhvf_dial_params(&self) -> Result<(MeshFlowRouteMode, [u8; 32], u64)> {
        let explicit = self.flow_cfg.read().clone();
        let overlay_auth = self.overlay.mesh_flow_auth();

        // If overlay reports approved exit nodes OR no explicit flow_cfg exists, verify approval!
        let approved_candidate = match self.verify_approved_exit() {
            Ok(cand) => Some(cand),
            Err(e) => {
                // Only allow bypassing overlay list when explicit config is present AND overlay is empty/null.
                if explicit.is_some() && self.overlay.list_approved_exit_nodes().is_empty() {
                    None
                } else {
                    return Err(e);
                }
            }
        };

        if let Some(cfg) = explicit {
            let token = cfg
                .user_token
                .or_else(|| overlay_auth.as_ref().map(|a| a.user_token))
                .ok_or_else(|| {
                    anyhow!(
                        "MeshExit '{}' missing MHVF1 user_token (failing closed)",
                        self.name
                    )
                })?;
            let cred_rev = if cfg.cred_rev > 0 {
                cfg.cred_rev
            } else {
                overlay_auth.as_ref().map(|a| a.cred_rev).unwrap_or(1)
            };
            return Ok((cfg.mode, token, cred_rev));
        }

        let cand = approved_candidate.ok_or_else(|| {
            anyhow!(
                "MeshExit '{}' has no approved online Exit Node for MHVF1 dial",
                self.name
            )
        })?;
        let exit_addr = self
            .overlay
            .exit_flow_endpoint(&cand.node_id)
            .ok_or_else(|| {
                anyhow!(
                    "MeshExit '{}' ({}) has no MHVF1 flow endpoint",
                    cand.name,
                    cand.node_id
                )
            })?;
        let auth = overlay_auth.ok_or_else(|| {
            anyhow!(
                "MeshExit '{}' ({}) missing mesh_flow_auth credentials for MHVF1 flow dial",
                cand.name,
                cand.node_id
            )
        })?;
        Ok((
            MeshFlowRouteMode::DirectExit { exit_addr },
            auth.user_token,
            auth.cred_rev,
        ))
    }

    async fn dial_mhvf_endpoint(&self, addr: SocketAddr, is_probe: bool) -> Result<OutboundStream> {
        if let Some(dialer) = self.overlay.overlay_tcp_dialer() {
            if dialer.handles_addr(addr) {
                return if is_probe {
                    dialer
                        .dial_overlay_tcp_probe(addr, OVERLAY_MHVF_DIAL_TIMEOUT)
                        .await
                } else {
                    dialer
                        .dial_overlay_tcp(addr, OVERLAY_MHVF_DIAL_TIMEOUT)
                        .await
                };
            }
        }
        if is_mesh_overlay_ip(addr.ip()) && !self.overlay.overlay_tcp_reachable() {
            bail!(
                "MeshHarbor overlay endpoint {addr} is unreachable (no OS TUN route and no userspace netstack dialer)"
            );
        }
        let timeout = if is_mesh_overlay_ip(addr.ip()) {
            OVERLAY_MHVF_DIAL_TIMEOUT
        } else {
            DEFAULT_DIAL_TIMEOUT
        };
        let tcp = connect_tcp_protected(addr, &self.binder, timeout).await?;
        Ok(Box::new(tcp))
    }

    async fn open_mhvf_transport(
        &self,
        mode: &MeshFlowRouteMode,
        is_udp: bool,
        is_probe: bool,
        user_token: [u8; 32],
        cred_rev: u64,
        target: &TargetAddr,
    ) -> Result<(OutboundStream, MhvfRequest)> {
        match mode {
            MeshFlowRouteMode::DirectExit { exit_addr } => {
                let stream = self.dial_mhvf_endpoint(*exit_addr, is_probe).await?;
                let req = MhvfRequest {
                    cmd: if is_udp {
                        MhvfCmd::UdpAssoc
                    } else {
                        MhvfCmd::TcpDial
                    },
                    cred_rev,
                    user_token,
                    target_exit_id: None,
                    chain: None,
                    target: target.clone(),
                };
                Ok((stream, req))
            }
            MeshFlowRouteMode::TransitEntry {
                entry_addr,
                target_exit_id,
            } => {
                let stream = self.dial_mhvf_endpoint(*entry_addr, is_probe).await?;
                let req = MhvfRequest {
                    cmd: if is_udp {
                        MhvfCmd::TransitUdp
                    } else {
                        MhvfCmd::TransitTcp
                    },
                    cred_rev,
                    user_token,
                    target_exit_id: Some(target_exit_id.clone()),
                    chain: None,
                    target: target.clone(),
                };
                Ok((stream, req))
            }
            MeshFlowRouteMode::ViaEntryOutbound {
                entry_outbound,
                exit_overlay_addr,
            } => {
                // Dial the Exit's MHVF1 server THROUGH the Entry outbound (VLESS-REALITY / Hy2 / SS2022)
                // so Exit performs the second layer of RBAC on user_token + cred_rev!
                let exit_target = TargetAddr::Socket(*exit_overlay_addr);
                let stream = if is_probe {
                    entry_outbound.dial_tcp_probe(&exit_target).await?
                } else {
                    entry_outbound.dial_tcp(&exit_target).await?
                };
                let req = MhvfRequest {
                    cmd: if is_udp {
                        MhvfCmd::UdpAssoc
                    } else {
                        MhvfCmd::TcpDial
                    },
                    cred_rev,
                    user_token,
                    target_exit_id: None,
                    chain: None,
                    target: target.clone(),
                };
                Ok((stream, req))
            }
            MeshFlowRouteMode::ChainTransit {
                entry_outbound,
                hop0_overlay_addr,
                route_id,
                policy_rev,
                target_exit_id,
            } => {
                let stream = match entry_outbound {
                    Some(ob) if is_probe => {
                        ob.dial_tcp_probe(&TargetAddr::Socket(*hop0_overlay_addr))
                            .await?
                    }
                    Some(ob) => ob.dial_tcp(&TargetAddr::Socket(*hop0_overlay_addr)).await?,
                    None => self.dial_mhvf_endpoint(*hop0_overlay_addr, is_probe).await?,
                };
                let req = MhvfRequest {
                    cmd: if is_udp {
                        MhvfCmd::ChainUdp
                    } else {
                        MhvfCmd::ChainTcp
                    },
                    cred_rev,
                    user_token,
                    target_exit_id: Some(target_exit_id.clone()),
                    chain: Some(MhvfChainHeader {
                        route_id: route_id.clone(),
                        policy_rev: *policy_rev,
                        hop_index: 0,
                    }),
                    target: target.clone(),
                };
                Ok((stream, req))
            }
        }
    }
}

#[async_trait]
impl Outbound for MeshExitOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "mesh-exit"
    }

    fn capabilities(&self) -> TransportCaps {
        let ipv6 = self
            .flow_cfg
            .read()
            .as_ref()
            .map(|c| c.supports_ipv6)
            .unwrap_or(false);
        let native_l3 = !self.prefers_flow_mode();
        TransportCaps {
            tcp: true,
            udp: true,
            domain_dst: true,
            ipv4: true,
            ipv6,
            max_udp_payload: MHVF_MAX_UDP_PAYLOAD as u16,
            half_close: true,
            native_l3,
        }
    }

    fn mesh_exit_selector(&self) -> Option<&str> {
        self.node_id.as_deref().or(Some("auto"))
    }

    fn cached_rtt_ms(&self) -> Option<u32> {
        self.verify_approved_exit().ok().and_then(|c| c.rtt_ms)
    }

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let (mode, user_token, cred_rev) = self.resolve_mhvf_dial_params()?;
        let (stream, req) = self
            .open_mhvf_transport(&mode, false, false, user_token, cred_rev, target)
            .await?;
        mhvf_client_handshake_tcp(stream, &req).await
    }

    async fn dial_tcp_probe(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let (mode, user_token, cred_rev) = self.resolve_mhvf_dial_params()?;
        let (stream, req) = self
            .open_mhvf_transport(&mode, false, true, user_token, cred_rev, target)
            .await?;
        mhvf_client_handshake_tcp(stream, &req).await
    }

    async fn dial_udp(&self, target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        let (mode, user_token, cred_rev) = self.resolve_mhvf_dial_params()?;
        let (stream, req) = self
            .open_mhvf_transport(&mode, true, false, user_token, cred_rev, target)
            .await?;
        mhvf_client_handshake_udp(stream, &req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{NoopSocketBinder, OverlayBridge};
    use parking_lot::Mutex;

    struct MockOverlay {
        exits: Mutex<Vec<ExitNodeCandidate>>,
        sent: Mutex<Vec<(Vec<u8>, Option<String>)>>,
    }

    impl OverlayBridge for MockOverlay {
        fn send_overlay_packet(&self, packet: &[u8], exit_node_selector: Option<&str>) -> bool {
            self.sent
                .lock()
                .push((packet.to_vec(), exit_node_selector.map(str::to_string)));
            true
        }
        fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
            None
        }
        fn is_overlay_or_service_ip(&self, _ip: IpAddr) -> bool {
            false
        }
        fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
            self.exits.lock().clone()
        }
    }

    #[test]
    fn revoked_or_offline_exit_node_fails_closed() {
        let overlay = Arc::new(MockOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-hk".to_string(),
                name: "HK Exit".to_string(),
                overlay_ip: "100.64.0.10".to_string(),
                online: true,
                rtt_ms: Some(32),
            }]),
            sent: Mutex::new(vec![]),
        });

        let ob = MeshExitOutbound::new(
            "HK Exit".to_string(),
            Some("exit-hk".to_string()),
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            vec![],
        );

        let caps = ob.capabilities();
        assert!(caps.tcp && caps.udp && caps.domain_dst && caps.native_l3);
        assert_eq!(caps.max_udp_payload, MHVF_MAX_UDP_PAYLOAD as u16);

        ob.forward_l3_packet(&[0x45, 0x00, 0x00, 0x14]).unwrap();
        assert_eq!(overlay.sent.lock().len(), 1);
        assert_eq!(overlay.sent.lock()[0].1.as_deref(), Some("exit-hk"));

        overlay.exits.lock()[0].online = false;
        assert!(ob.forward_l3_packet(&[0x45, 0x00, 0x00, 0x14]).is_err());

        overlay.exits.lock().clear();
        assert!(ob.forward_l3_packet(&[0x45, 0x00, 0x00, 0x14]).is_err());
    }

    #[tokio::test]
    async fn dial_tcp_probe_uses_overlay_probe_dialer_instead_of_full_dial() {
        use crate::types::OverlayTcpDialer;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingOverlayDialer {
            full_calls: AtomicUsize,
            probe_calls: AtomicUsize,
        }

        #[async_trait]
        impl OverlayTcpDialer for CountingOverlayDialer {
            async fn dial_overlay_tcp(
                &self,
                _addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<OutboundStream> {
                self.full_calls.fetch_add(1, Ordering::SeqCst);
                bail!("mock full dial")
            }

            async fn dial_overlay_tcp_probe(
                &self,
                _addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<OutboundStream> {
                self.probe_calls.fetch_add(1, Ordering::SeqCst);
                bail!("mock probe dial")
            }
        }

        struct OverlayWithDialer {
            dialer: Arc<CountingOverlayDialer>,
            exit: ExitNodeCandidate,
        }

        impl OverlayBridge for OverlayWithDialer {
            fn send_overlay_packet(&self, _packet: &[u8], _exit_node_selector: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![self.exit.clone()]
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                Some(self.dialer.clone())
            }
        }

        let dialer = Arc::new(CountingOverlayDialer {
            full_calls: AtomicUsize::new(0),
            probe_calls: AtomicUsize::new(0),
        });
        let overlay = Arc::new(OverlayWithDialer {
            dialer: Arc::clone(&dialer),
            exit: ExitNodeCandidate {
                node_id: "exit-probe".to_string(),
                name: "Probe Exit".to_string(),
                overlay_ip: "100.64.0.99".to_string(),
                online: true,
                rtt_ms: None,
            },
        });
        let ob = MeshExitOutbound::with_flow_config(
            "Probe Exit".to_string(),
            Some("exit-probe".to_string()),
            overlay,
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::DirectExit {
                    exit_addr: "100.64.0.99:18443".parse().unwrap(),
                },
                user_token: Some([0x11u8; 32]),
                cred_rev: 1,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );

        let dst = TargetAddr::Domain("cp.cloudflare.com".into(), 443);
        let _ = ob.dial_tcp_probe(&dst).await;
        assert_eq!(dialer.probe_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dialer.full_calls.load(Ordering::SeqCst), 0);

        let _ = ob.dial_tcp(&dst).await;
        assert_eq!(dialer.probe_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dialer.full_calls.load(Ordering::SeqCst), 1);
    }
}
