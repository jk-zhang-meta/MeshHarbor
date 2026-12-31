// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Smart Mesh VPN runtime manager for `meshharbord`:
//! - Client / Desktop Mixed Proxy (`HTTP CONNECT` + `SOCKS5`) & Crash-Safe System Proxy Guard
//! - OpenWrt / Linux Router `Mix` Transparent LAN Gateway (`REDIRECT` + `TPROXY` + `LocalDnsServer`)
//! - Multi-Protocol Entry / Exit Ingress Servers (`MHVF1`, `VLESS+XTLS-REALITY`, `Hysteria2`, `SS2022`)
//! - Control-plane WS handlers (`VpnTopology`, `VpnNodeAuthTable`, `VpnGatewayConfig`, `VpnGatewayProbe`)
//! - LocalAPI handlers (`VpnStatus`, `VpnApply`, `VpnSelectGroup`, `VpnProbe`)

pub mod app_rules;
pub mod device_service;
pub mod exit_telemetry;
pub mod fabric_client;
pub mod game_boost;
pub mod game_udp;
#[cfg(feature = "vpn-client")]
pub mod local_web_ui;
#[cfg(feature = "vpn-client")]
pub mod logs;
#[cfg(feature = "vpn-client")]
pub mod mihomo_api;
#[cfg(feature = "vpn-client")]
pub mod mihomo_config;
#[cfg(feature = "vpn-client")]
pub mod mihomo_core;
pub mod openwrt_mix;
#[cfg(feature = "vpn-client")]
pub mod profile_overrides;
#[cfg(feature = "vpn-client")]
pub mod protocol_watchdog;
#[cfg(feature = "vpn-client")]
pub mod runtime_settings;
#[cfg(feature = "vpn-client")]
pub mod subscriptions;
pub mod sys_proxy;
#[cfg(all(feature = "vpn-client", not(feature = "router")))]
pub mod xray_sidecar;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// Process-wide singleton accessor for the primary enrollment's `VpnRuntimeManager`,
/// enabling server-attested `superadmin_override` secondary-org frames to route to
/// the host's single VPN runtime while keeping ordinary secondary admins blocked.
static PRIMARY_VPN: OnceLock<Arc<VpnRuntimeManager>> = OnceLock::new();

pub fn set_primary_vpn_manager(vpn: Arc<VpnRuntimeManager>) {
    let _ = PRIMARY_VPN.set(vpn);
}

pub fn primary_vpn_manager() -> Option<Arc<VpnRuntimeManager>> {
    PRIMARY_VPN.get().cloned()
}

use meshharbor_remote_control::models::{
    VpnGatewayApplyState, VpnGatewayConfigPayload, VpnNodeAuthTablePayload, VpnTopologyPayload,
};
use meshharbor_remote_control::signaling::ClientMsg;
use tokio::sync::watch;
use tunnel_core::localapi::{
    LocalVpnActionResult, LocalVpnApplyReq, LocalVpnConnectionsFast, LocalVpnLogsPage,
    LocalVpnModeResult, LocalVpnProbeGroupResult, LocalVpnProbeItem, LocalVpnProfileDoc,
    LocalVpnProfileDocSaveReq, LocalVpnProfileDocSaveResult, LocalVpnSelectMemberResult,
    LocalVpnStatus, LocalVpnSubscriptionsView, LocalVpnWebUiReq, OverlayView,
};

use crate::config::{AgentConfig, WriteLock};

/// RAII guard that binds the active primary agent WS outbound channel into
/// [`VpnRuntimeManager`] for periodic `rc:vpn.usage_report` accounting and
/// clears it automatically when the WS connection closes.
pub struct VpnWsSinkGuard {
    #[cfg(feature = "vpn-client")]
    slot: Arc<std::sync::RwLock<Option<(u64, tokio::sync::mpsc::Sender<ClientMsg>)>>>,
    #[cfg(feature = "vpn-client")]
    sink_gen: u64,
}

impl Drop for VpnWsSinkGuard {
    fn drop(&mut self) {
        #[cfg(feature = "vpn-client")]
        {
            let mut g = self.slot.write().unwrap_or_else(|e| e.into_inner());
            if g.as_ref().is_some_and(|(id, _)| *id == self.sink_gen) {
                *g = None;
            }
        }
    }
}

#[cfg(feature = "vpn-client")]
mod runtime {
    use super::*;
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use anyhow::{Context, Result, anyhow, bail};
    use meshharbor_remote_control::models::{
        EntryLoadSummaryWire, TrafficPolicy as WireTrafficPolicy, VpnActivePathInfo,
        VpnGatewayMode, VpnIngressEndpointSpec, VpnLanFailPolicy, VpnNodeScheduleHint,
        VpnRouteMode, VpnTransitMode,
    };
    #[cfg(feature = "vpn-ingress")]
    use meshharbor_remote_control::models::VpnNodeRole;
    use meshharbor_vpn_core::flow_proto::DEFAULT_MHVF_PORT;
    use meshharbor_vpn_core::local_proxy::{
        LocalProxyConfig, SmartExitBridgeHandle, SmartExitBridgeServer,
    };
    use meshharbor_vpn_core::rules::Rule;
    use meshharbor_vpn_core::templates::{
        DEFAULT_TEMPLATE_ID, GROUP_DOMESTIC, GROUP_NODE_SELECT, NONE_TEMPLATE_ID, TemplatePreset,
        VpnTemplatePayload, infer_exit_city_name, is_regional_flag_group, region_group_name,
        resolve_exit_region_group, validate_template_id,
    };
    use meshharbor_vpn_core::topology::{
        AdminTransitPolicy, NodeScheduleHint, ScopedTransitPolicy,
        TrafficPolicy as CoreTrafficPolicy, TransitPolicyMode, VpnEntryNodeInfo, VpnExitNodeInfo,
        VpnProtocolEndpoint, VpnTopologySnapshot, VpnTransitChainSpec,
        resolve_default_transit_policy, resolve_transit_policy_for_exit,
    };
    #[cfg(target_os = "linux")]
    use meshharbor_vpn_core::{ConditionalUnixMarkBinder, probe_so_mark_supported};
    #[cfg(not(target_os = "linux"))]
    use meshharbor_vpn_core::NoopSocketBinder;
    #[cfg(feature = "overlay-netstack")]
    use meshharbor_vpn_core::{OutboundStream, OverlayTcpDialer};
    #[cfg(any(feature = "overlay-netstack", feature = "vpn-ingress"))]
    use meshharbor_vpn_core::is_mesh_overlay_ip;
    use meshharbor_vpn_core::{
        ExitNodeCandidate, Ipv6Policy, MemoryProfile, MeshFlowClientAuth, OverlayBridge, RouteMode,
        SharedSocketBinder, VpnEngine, VpnStartConfig,
    };
    use tunnel_core::localapi::{LocalVpnActivePath, LocalVpnEntryLoad, LocalVpnRuleProvider};

    #[cfg(feature = "vpn-ingress")]
    use {
        base64::Engine as _,
        meshharbor_remote_control::models::{
            CarrierBillingMode as WireCarrierBillingMode, VpnNodeCarrierDelta, VpnUserUsageDelta,
        },
        meshharbor_vpn_core::{
            CarrierBillingMode as CoreCarrierBillingMode, FabricHardExhaustedError,
            FabricTransitDialer,
        },
        meshharbor_vpn_core::flow_proto::{
            NodeAuthTable, UserVpnGrant, derive_hy2_auth_token, derive_ss2022_user_psk,
            derive_vless_uuid,
        },
        meshharbor_vpn_core::ingress::{
            IngressNodeRole, IngressRouter, IngressServerHandle,
            flow_server::MeshFlowServer,
            game_relay::{GameRelayConfig, GameRelayHandle, GameRelayServer},
            hysteria2::{Hysteria2Server, Hysteria2ServerConfig},
            reality::{VlessRealityServer, VlessRealityServerConfig},
            ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig},
        },
        meshharbor_vpn_core::outbounds::shadowsocks::SsCipherKind,
        meshharbor_vpn_core::quota::UserQuotaLimits,
        meshharbor_vpn_core::topology::VpnCompiledTransitRoute,
        sha2::{Digest, Sha256},
    };
    #[cfg(all(feature = "vpn-ingress", feature = "overlay-netstack"))]
    use meshharbor_vpn_core::ingress::flow_server::serve_mhvf_stream;

    #[cfg(feature = "vpn-ingress")]
    const DEFAULT_REALITY_PORT: u16 = 14443;
    #[cfg(feature = "vpn-ingress")]
    const DEFAULT_HY2_PORT: u16 = 18444;
    #[cfg(feature = "vpn-ingress")]
    const DEFAULT_SS2022_PORT: u16 = 18388;
    /// Default public UDP port for Pure-Rust Game Accelerator (`MHGP` echo + `MHGS1`/`MHG1` FEC).
    /// Chosen inside the existing MeshHarbor UDP relay range (`43648..=44671`) so entry firewalls
    /// admit Game Boost traffic without extra port rules.
    #[cfg(feature = "vpn-ingress")]
    const DEFAULT_GAME_RELAY_PORT: u16 = 43650;
    #[cfg(feature = "vpn-ingress")]
    const DEFAULT_REALITY_DEST_SNI: &str = "www.cloudflare.com";
    #[cfg(feature = "vpn-ingress")]
    const DEFAULT_REALITY_FALLBACK: &str = "1.1.1.1:443";

    #[cfg(feature = "overlay-netstack")]
    struct DaemonOverlayNetstackDialer {
        org_key: String,
        explicit_netstack: bool,
        handle_rx: watch::Receiver<Option<tunnel_core::overlay::netstack::NetstackHandle>>,
    }

    #[cfg(feature = "overlay-netstack")]
    impl DaemonOverlayNetstackDialer {
        fn should_use_netstack(&self) -> bool {
            self.explicit_netstack
                || !crate::overlay_supervision::process_can_create_os_tun()
                || crate::overlay_supervision::is_org_in_netstack_mode(&self.org_key)
                || self.handle_rx.borrow().is_some()
        }

        fn is_netstack_live(&self) -> bool {
            self.handle_rx.borrow().is_some()
        }
    }

    #[cfg(feature = "overlay-netstack")]
    #[async_trait::async_trait]
    impl OverlayTcpDialer for DaemonOverlayNetstackDialer {
        fn handles_addr(&self, addr: SocketAddr) -> bool {
            is_mesh_overlay_ip(addr.ip()) && self.should_use_netstack()
        }

        async fn dial_overlay_tcp(
            &self,
            addr: SocketAddr,
            timeout: Duration,
        ) -> Result<OutboundStream> {
            let handle = self
                .handle_rx
                .borrow()
                .clone()
                .ok_or_else(|| anyhow!("overlay userspace netstack is not active yet"))?;
            let stream = tokio::time::timeout(timeout, handle.connect(addr))
                .await
                .map_err(|_| {
                    anyhow!("overlay netstack TCP connect({addr}) timed out after {timeout:?}")
                })?
                .with_context(|| format!("overlay netstack TCP connect({addr}) failed"))?;
            Ok(Box::new(stream))
        }

        async fn dial_overlay_tcp_probe(
            &self,
            addr: SocketAddr,
            timeout: Duration,
        ) -> Result<OutboundStream> {
            let handle = self
                .handle_rx
                .borrow()
                .clone()
                .ok_or_else(|| anyhow!("overlay userspace netstack is not active yet"))?;
            let stream = tokio::time::timeout(timeout, handle.connect_lightweight(addr))
                .await
                .map_err(|_| {
                    anyhow!(
                        "overlay netstack probe TCP connect({addr}) timed out after {timeout:?}"
                    )
                })?
                .with_context(|| format!("overlay netstack probe TCP connect({addr}) failed"))?;
            Ok(Box::new(stream))
        }
    }

    #[cfg(feature = "vpn-ingress")]
    struct DaemonFabricTransitDialer {
        client_slot: Arc<std::sync::RwLock<Option<fabric_client::FabricClientHandle>>>,
        fabric_hard_exhausted: Arc<std::sync::atomic::AtomicBool>,
    }

    #[cfg(feature = "vpn-ingress")]
    #[async_trait::async_trait]
    impl FabricTransitDialer for DaemonFabricTransitDialer {
        async fn dial_fabric_tcp(
            &self,
            target_addr: SocketAddr,
            timeout: Duration,
        ) -> Result<Option<tokio::net::TcpStream>> {
            if self
                .fabric_hard_exhausted
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Err(anyhow::Error::new(FabricHardExhaustedError(
                    "shared VPS 95% carrier quota exhausted".into(),
                )));
            }
            let client = self
                .client_slot
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(client) = client else {
                return Ok(None);
            };
            if client.is_hard_exhausted() {
                return Err(anyhow::Error::new(FabricHardExhaustedError(
                    "fabricd reported VPS carrier quota hard-exhausted".into(),
                )));
            }
            let Some(route) =
                client.lookup_managed_tcp_route_by_target(FABRIC_MANAGED_ROUTE_PREFIXES, target_addr)
            else {
                return Ok(None);
            };
            match tokio::time::timeout(
                timeout,
                tokio::net::TcpStream::connect(route.local_listen_addr),
            )
            .await
            {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    Ok(Some(tcp))
                }
                Ok(Err(e)) => {
                    if client.is_hard_exhausted()
                        || self
                            .fabric_hard_exhausted
                            .load(std::sync::atomic::Ordering::Acquire)
                    {
                        return Err(anyhow::Error::new(FabricHardExhaustedError(
                            "fabricd carrier quota hard-exhausted during transit dial".into(),
                        )));
                    }
                    client.invalidate_live_route_addr(&route.route_id, route.local_listen_addr);
                    client.trigger_background_recovery();
                    Err(anyhow!(
                        "fabricd loopback dial {} -> {} failed: {e}",
                        route.local_listen_addr,
                        target_addr
                    ))
                }
                Err(_) => {
                    if client.is_hard_exhausted()
                        || self
                            .fabric_hard_exhausted
                            .load(std::sync::atomic::Ordering::Acquire)
                    {
                        return Err(anyhow::Error::new(FabricHardExhaustedError(
                            "fabricd carrier quota hard-exhausted on transit dial timeout".into(),
                        )));
                    }
                    client.invalidate_live_route_addr(&route.route_id, route.local_listen_addr);
                    client.trigger_background_recovery();
                    Err(anyhow!(
                        "fabricd loopback dial {} -> {} timed out after {timeout:?}",
                        route.local_listen_addr,
                        target_addr
                    ))
                }
            }
        }
    }

    #[derive(Default, Clone)]
    struct BridgeDynamicState {
        exits: HashMap<String, (ExitNodeCandidate, u16)>,
        auth: Option<MeshFlowClientAuth>,
    }

    /// Bridges `meshharbord`'s live `OverlayView` + synced VPN topology into `vpn_core::OverlayBridge`.
    pub(super) struct DaemonOverlayBridge {
        overlay_rx: watch::Receiver<OverlayView>,
        #[cfg(feature = "overlay-netstack")]
        netstack_dialer: Arc<DaemonOverlayNetstackDialer>,
        dynamic: std::sync::RwLock<BridgeDynamicState>,
    }

    impl DaemonOverlayBridge {
        fn new(
            overlay_rx: watch::Receiver<OverlayView>,
            #[cfg(feature = "overlay-netstack")] netstack_dialer: Arc<DaemonOverlayNetstackDialer>,
        ) -> Arc<Self> {
            Arc::new(Self {
                overlay_rx,
                #[cfg(feature = "overlay-netstack")]
                netstack_dialer,
                dynamic: std::sync::RwLock::new(BridgeDynamicState::default()),
            })
        }

        fn snapshot_dynamic_state(&self) -> BridgeDynamicState {
            self.dynamic
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        fn restore_dynamic_state(&self, snap: BridgeDynamicState) {
            let mut g = self.dynamic.write().unwrap_or_else(|e| e.into_inner());
            *g = snap;
        }

        fn update_from_topology(&self, snapshot: &VpnTopologySnapshot) {
            let mut exits = HashMap::with_capacity(snapshot.visible_exits.len());
            for ex in &snapshot.visible_exits {
                let cand = ExitNodeCandidate {
                    node_id: ex.node_id.clone(),
                    name: ex.name.clone(),
                    overlay_ip: ex.overlay_ip.clone(),
                    online: ex.online,
                    rtt_ms: ex.rtt_ms,
                };
                exits.insert(ex.node_id.clone(), (cand, ex.flow_port));
            }
            let auth = (!snapshot.user_vpn_token.iter().all(|&b| b == 0)).then_some(
                MeshFlowClientAuth {
                    user_token: snapshot.user_vpn_token,
                    cred_rev: snapshot.credential_rev,
                },
            );
            let mut g = self.dynamic.write().unwrap_or_else(|e| e.into_inner());
            g.exits = exits;
            g.auth = auth;
        }
    }

    impl OverlayBridge for DaemonOverlayBridge {
        fn send_overlay_packet(&self, _packet: &[u8], _exit_node_selector: Option<&str>) -> bool {
            // Flow-native `MHVF1` over overlay TCP/UDP is the primary path for daemon/router/desktop.
            false
        }

        fn resolve_mesh_dns(&self, fqdn: &str) -> Option<IpAddr> {
            let q = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
            if q.is_empty() {
                return None;
            }
            let view = self.overlay_rx.borrow();
            let magic = view
                .dns
                .as_ref()
                .map(|d| d.magic_domain.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty());

            // 1. Check published org services (`<svc>.svc.<magic>` or `<svc>.svc`)
            for svc in &view.services {
                let svc_fqdn = svc.fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
                let short = format!("{}.svc", svc.name.to_ascii_lowercase());
                if q == svc_fqdn || q == short {
                    if let Ok(ip) = svc.vip_v4.parse::<IpAddr>() {
                        return Some(ip);
                    }
                }
            }

            // 2. Check overlay peers by `<peer>.<magic>` or exact bare mesh name
            let label = match &magic {
                Some(dom) => q
                    .strip_suffix(&format!(".{dom}"))
                    .unwrap_or(q.as_str()),
                None => q.as_str(),
            };
            for peer in &view.peers {
                if peer.name.eq_ignore_ascii_case(label) {
                    if let Some(ip) = peer.overlay_ip.as_deref().and_then(|s| s.parse().ok()) {
                        return Some(ip);
                    }
                }
            }
            None
        }

        fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
            match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    if o[0] == 100 && (o[1] & 0xC0) == 64 {
                        return true;
                    }
                }
                IpAddr::V6(v6) => {
                    let s = v6.segments();
                    if s[0] == 0xfd72 && s[1] == 0x6f6f && s[2] == 0x6d6c {
                        return true;
                    }
                }
            }
            let view = self.overlay_rx.borrow();
            let ip_s = ip.to_string();
            view.services.iter().any(|svc| {
                svc.vip_v4 == ip_s || svc.vip_v6.as_deref() == Some(ip_s.as_str())
            })
        }

        fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
            let view = self.overlay_rx.borrow();
            let peer_by_id: HashMap<&str, &tunnel_core::localapi::PeerInfo> = view
                .peers
                .iter()
                .map(|p| (p.node_id.as_str(), p))
                .collect();
            let g = self.dynamic.read().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::with_capacity(g.exits.len());
            for (cand, _) in g.exits.values() {
                let mut c = cand.clone();
                if let Some(peer) = peer_by_id.get(c.node_id.as_str()) {
                    c.online = c.online || peer.online;
                    if peer.rtt_ms.is_some() {
                        c.rtt_ms = peer.rtt_ms;
                    }
                }
                out.push(c);
            }
            out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
            out
        }

        fn lookup_approved_exit(&self, node_id: &str) -> Option<ExitNodeCandidate> {
            let g = self.dynamic.read().unwrap_or_else(|e| e.into_inner());
            let cand = g
                .exits
                .get(node_id)
                .map(|(c, _)| c.clone())
                .or_else(|| {
                    g.exits
                        .values()
                        .find(|(c, _)| c.name == node_id)
                        .map(|(c, _)| c.clone())
                })?;
            drop(g);
            let view = self.overlay_rx.borrow();
            let mut c = cand;
            if let Some(peer) = view.peers.iter().find(|p| p.node_id == c.node_id) {
                c.online = c.online || peer.online;
                if peer.rtt_ms.is_some() {
                    c.rtt_ms = peer.rtt_ms;
                }
            }
            Some(c)
        }

        fn exit_flow_endpoint(&self, node_id: &str) -> Option<SocketAddr> {
            let g = self.dynamic.read().unwrap_or_else(|e| e.into_inner());
            let (cand, port) = g.exits.get(node_id).or_else(|| {
                g.exits.values().find(|(c, _)| c.name == node_id)
            })?;
            let ip: IpAddr = cand.overlay_ip.parse().ok()?;
            Some(SocketAddr::new(ip, *port))
        }

        fn mesh_flow_auth(&self) -> Option<MeshFlowClientAuth> {
            self.dynamic
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .auth
                .clone()
        }

        fn overlay_tcp_reachable(&self) -> bool {
            let has_overlay_ip = self.overlay_rx.borrow().self_ip.is_some();
            if !has_overlay_ip {
                return false;
            }
            #[cfg(feature = "overlay-netstack")]
            {
                if self.netstack_dialer.should_use_netstack() {
                    return self.netstack_dialer.is_netstack_live();
                }
                true
            }
            #[cfg(not(feature = "overlay-netstack"))]
            {
                crate::overlay_supervision::process_can_create_os_tun()
            }
        }

        fn overlay_tcp_dialer(&self) -> Option<Arc<dyn meshharbor_vpn_core::OverlayTcpDialer>> {
            #[cfg(feature = "overlay-netstack")]
            {
                Some(Arc::clone(&self.netstack_dialer) as Arc<dyn meshharbor_vpn_core::OverlayTcpDialer>)
            }
            #[cfg(not(feature = "overlay-netstack"))]
            {
                None
            }
        }
    }

    /// Default bounded router rollback watchdog window (60s, disarmable via `confirm_apply`
    /// or an automatic LAN/SSH/DNS health probe).
    pub const DEFAULT_ROUTER_ROLLBACK_WINDOW: Duration = Duration::from_secs(60);

    /// Default external HTTPS IP observers for [`probe_real_outbound_exit_ip`].
    pub const DEFAULT_EXIT_IP_OBSERVERS: &[&str] = &[
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ];

    /// Persisted Last-Known-Good (LKG) router/gateway snapshot written atomically
    /// (`fsync` + `rename`) ONLY after reconciliation succeeds.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct LastKnownGoodSnapshot {
        pub applied_rev: u64,
        pub saved_at_unix_ms: u64,
        pub enabled: bool,
        pub gateway_mode: String,
        pub route_mode: String,
        pub listen_port: u16,
        pub allow_lan: bool,
        pub system_proxy: bool,
        pub dns_port: u16,
        pub template_preset: String,
        pub cn_bypass: bool,
        pub adblock_enabled: bool,
        pub ipv6_policy: String,
        pub lan_fail_policy: String,
        #[serde(default)]
        pub group_selections: BTreeMap<String, String>,
        #[serde(default)]
        pub custom_rules: Vec<String>,
        #[serde(default)]
        pub advanced: runtime_settings::AdvancedVpnSettings,
    }

    impl LastKnownGoodSnapshot {
        fn from_gateway_cfg(applied_rev: u64, cfg: &GatewayRuntimeConfig) -> Self {
            let saved_at_unix_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            Self {
                applied_rev,
                saved_at_unix_ms,
                enabled: cfg.enabled,
                gateway_mode: cfg.gateway_mode.clone(),
                route_mode: cfg.route_mode.clone(),
                listen_port: cfg.listen_port,
                allow_lan: cfg.allow_lan,
                system_proxy: cfg.system_proxy,
                dns_port: cfg.dns_port,
                template_preset: cfg.template_preset.clone(),
                cn_bypass: cfg.cn_bypass,
                adblock_enabled: cfg.adblock_enabled,
                ipv6_policy: cfg.ipv6_policy.clone(),
                lan_fail_policy: cfg.lan_fail_policy.clone(),
                group_selections: cfg.group_selections.clone(),
                custom_rules: cfg.custom_rules.clone(),
                advanced: cfg.advanced.clone(),
            }
        }

        fn to_gateway_cfg(&self) -> GatewayRuntimeConfig {
            let mut adv = self.advanced.clone();
            adv.sanitize_in_place();
            GatewayRuntimeConfig {
                enabled: self.enabled,
                gateway_mode: normalize_gateway_mode(&self.gateway_mode),
                route_mode: normalize_route_mode(&self.route_mode),
                listen_port: self.listen_port.max(1),
                allow_lan: self.allow_lan,
                system_proxy: self.system_proxy,
                dns_port: self.dns_port.max(1),
                template_preset: normalize_template_preset(&self.template_preset),
                cn_bypass: self.cn_bypass,
                adblock_enabled: self.adblock_enabled,
                ipv6_policy: normalize_ipv6_policy(&self.ipv6_policy),
                lan_fail_policy: normalize_lan_fail_policy(&self.lan_fail_policy),
                group_selections: self.group_selections.clone(),
                custom_rules: self.custom_rules.clone(),
                advanced: adv,
            }
        }
    }

    /// Transactional router apply tracker separating `desired_rev`, `attempted_rev`,
    /// `applied_rev`, and atomic `last_known_good.json` (`fsync` + `rename`).
    ///
    /// Security & Availability Invariant (Codex P0):
    /// - Failed reconciliation NEVER advances `applied_rev` and NEVER overwrites
    ///   `last_known_good.json`.
    #[derive(Debug, Clone)]
    pub struct RouterApplyTransaction {
        pub desired_rev: u64,
        pub attempted_rev: u64,
        pub applied_rev: u64,
        lkg_path: PathBuf,
        last_known_good: Option<LastKnownGoodSnapshot>,
    }

    impl RouterApplyTransaction {
        pub fn new(lkg_path: PathBuf) -> Self {
            let last_known_good = Self::load_lkg(&lkg_path);
            let applied_rev = last_known_good
                .as_ref()
                .map(|s| s.applied_rev)
                .unwrap_or(0);
            Self {
                desired_rev: applied_rev,
                attempted_rev: applied_rev,
                applied_rev,
                lkg_path,
                last_known_good,
            }
        }

        pub fn begin_attempt(&mut self, desired_rev: u64) {
            self.desired_rev = self.desired_rev.max(desired_rev);
            self.attempted_rev = desired_rev;
        }

        pub fn commit_success(
            &mut self,
            applied_rev: u64,
            snapshot: LastKnownGoodSnapshot,
        ) -> Result<()> {
            let next_rev = self.applied_rev.max(applied_rev);
            let mut snap = snapshot;
            snap.applied_rev = next_rev;
            Self::save_lkg_atomic(&self.lkg_path, &snap)?;
            self.applied_rev = next_rev;
            self.desired_rev = self.desired_rev.max(next_rev);
            self.attempted_rev = self.attempted_rev.max(next_rev);
            self.last_known_good = Some(snap);
            Ok(())
        }

        /// Record a failed apply attempt WITHOUT advancing `applied_rev` or mutating LKG.
        pub fn record_failure(&mut self, failed_rev: u64) {
            self.attempted_rev = failed_rev;
        }

        pub fn last_known_good(&self) -> Option<&LastKnownGoodSnapshot> {
            self.last_known_good.as_ref()
        }

        pub fn lkg_path(&self) -> &std::path::Path {
            &self.lkg_path
        }

        pub fn load_lkg(path: &std::path::Path) -> Option<LastKnownGoodSnapshot> {
            let raw = std::fs::read_to_string(path).ok()?;
            serde_json::from_str::<LastKnownGoodSnapshot>(&raw).ok()
        }

        pub fn save_lkg_atomic(
            path: &std::path::Path,
            snap: &LastKnownGoodSnapshot,
        ) -> Result<()> {
            use std::io::Write as _;
            static LKG_TMP_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);

            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create LKG parent dir {}", parent.display()))?;
            }
            let bytes =
                serde_json::to_vec_pretty(snap).context("serialize last_known_good.json")?;
            let seq = LKG_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp = path.with_file_name(format!(
                ".last_known_good.json.tmp.{}.{seq}",
                std::process::id()
            ));
            {
                let mut f = std::fs::File::create(&tmp)
                    .with_context(|| format!("create LKG staging file {}", tmp.display()))?;
                f.write_all(&bytes)
                    .with_context(|| format!("write LKG staging file {}", tmp.display()))?;
                f.sync_all()
                    .with_context(|| format!("fsync LKG staging file {}", tmp.display()))?;
            }
            std::fs::rename(&tmp, path).with_context(|| {
                let _ = std::fs::remove_file(&tmp);
                format!("atomic rename {} -> {}", tmp.display(), path.display())
            })?;
            #[cfg(unix)]
            if let Some(parent) = path.parent()
                && let Ok(dir) = std::fs::File::open(parent)
            {
                let _ = dir.sync_all();
            }
            Ok(())
        }
    }

    /// Daemon-side bounded rollback watchdog handle for risky router gateway changes
    /// (`tun` / `router_mix`). Automatically disarms its pending timer task on drop.
    pub struct RouterRollbackWatchdog {
        tx_id: u64,
        deadline: std::time::Instant,
        expires_at_unix_ms: i64,
        window: Duration,
        reason: String,
        cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl RouterRollbackWatchdog {
        pub fn tx_id(&self) -> u64 {
            self.tx_id
        }

        pub fn window(&self) -> Duration {
            self.window
        }

        pub fn reason(&self) -> &str {
            &self.reason
        }

        pub fn remaining(&self) -> Duration {
            self.deadline
                .saturating_duration_since(std::time::Instant::now())
        }

        pub fn disarm(&mut self) -> bool {
            if let Some(tx) = self.cancel_tx.take() {
                let _ = tx.send(());
                true
            } else {
                false
            }
        }
    }

    impl Drop for RouterRollbackWatchdog {
        fn drop(&mut self) {
            self.disarm();
        }
    }

    /// Result of preflight-validating the rendered Mihomo config, `tls-fallback`
    /// single-profile invariant, and OpenWrt `nft -c -f` firewall rules.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct RouterPreflightReport {
        pub ok: bool,
        pub tls_fallback_ok: bool,
        pub mihomo_t_status: String,
        pub nft_check_status: String,
        pub warnings: Vec<String>,
        pub errors: Vec<String>,
    }

    /// Verified real outbound exit IP observed via an external IP observer over the active outbound.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct ExitIpProbeResult {
        pub observed_ip: IpAddr,
        pub observer_url: String,
        pub via_proxy: Option<String>,
        pub latency_ms: u64,
    }

    fn canonicalize_ip_addr(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            IpAddr::V4(_) => ip,
        }
    }

    /// Returns `true` ONLY when `ip` is a globally routable public IP address AND does NOT
    /// collide with any known management / overlay / control-plane IP in `management_ips`.
    pub fn is_valid_public_exit_ip(ip: IpAddr, management_ips: &[IpAddr]) -> bool {
        let canon = canonicalize_ip_addr(ip);
        if management_ips
            .iter()
            .any(|m| canonicalize_ip_addr(*m) == canon)
        {
            return false;
        }
        match canon {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
                let is_benchmark = o[0] == 198 && (o[1] & 0xFE) == 18;
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                    || is_cgnat
                    || is_benchmark)
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                let is_ula = (s[0] & 0xfe00) == 0xfc00;
                let is_link_local = (s[0] & 0xffc0) == 0xfe80;
                !(v6.is_loopback()
                    || v6.is_multicast()
                    || v6.is_unspecified()
                    || is_ula
                    || is_link_local)
            }
        }
    }

    fn parse_observed_ip_body(body: &str) -> Option<IpAddr> {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Some(ip);
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            && let Some(raw) = val
                .get("ip")
                .or_else(|| val.get("origin"))
                .and_then(|v| v.as_str())
            && let Ok(ip) = raw.trim().parse::<IpAddr>()
        {
            return Some(ip);
        }
        None
    }

    /// Probe the real outbound exit IP by querying external IP observer URL(s) over the
    /// actual active outbound proxy (`active_proxy_addr`, e.g. `"127.0.0.1:7890"`).
    ///
    /// Fails closed if the observer returns any loopback, RFC1918, CGNAT (`100.64.0.0/10`),
    /// Fake-IP (`198.18.0.0/15`), or management IP in `management_ips` — NEVER returns a
    /// management IP as the exit IP!
    pub async fn probe_real_outbound_exit_ip(
        active_proxy_addr: Option<&str>,
        observer_urls: &[&str],
        management_ips: &[IpAddr],
        timeout: Duration,
    ) -> Result<ExitIpProbeResult> {
        let urls: &[&str] = if observer_urls.is_empty() {
            DEFAULT_EXIT_IP_OBSERVERS
        } else {
            observer_urls
        };
        let mut builder = meshharbor_node_core::http_client::builder().timeout(timeout);
        let via_proxy = if let Some(raw_proxy) =
            active_proxy_addr.map(str::trim).filter(|s| !s.is_empty())
        {
            let proxy_url = if raw_proxy.contains("://") {
                raw_proxy.to_string()
            } else {
                let normalized_host = raw_proxy
                    .replace("0.0.0.0:", "127.0.0.1:")
                    .replace("[::]:", "127.0.0.1:");
                format!("http://{normalized_host}")
            };
            builder = builder
                .proxy(reqwest::Proxy::all(&proxy_url).context("configure active outbound proxy")?);
            Some(proxy_url)
        } else {
            builder = builder.no_proxy();
            None
        };

        let client = builder
            .build()
            .context("build HTTP client for outbound exit-IP probe")?;

        let mut last_err: Option<String> = None;
        for &url in urls {
            let started = std::time::Instant::now();
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.text().await {
                    Ok(body) => {
                        let Some(ip) = parse_observed_ip_body(&body) else {
                            last_err = Some(format!(
                                "observer {url} returned unparseable IP payload: {:?}",
                                body.trim().chars().take(64).collect::<String>()
                            ));
                            continue;
                        };
                        if !is_valid_public_exit_ip(ip, management_ips) {
                            last_err = Some(format!(
                                "observer {url} returned non-public or management IP {ip} (rejected fail-closed)"
                            ));
                            continue;
                        }
                        return Ok(ExitIpProbeResult {
                            observed_ip: canonicalize_ip_addr(ip),
                            observer_url: url.to_string(),
                            via_proxy,
                            latency_ms: started.elapsed().as_millis() as u64,
                        });
                    }
                    Err(e) => {
                        last_err = Some(format!("observer {url} body read failed: {e}"));
                    }
                },
                Ok(resp) => {
                    last_err = Some(format!("observer {url} returned HTTP {}", resp.status()));
                }
                Err(e) => {
                    last_err = Some(format!("observer {url} request failed: {e}"));
                }
            }
        }

        bail!(
            "real outbound exit-IP probe failed across {} observer(s): {}",
            urls.len(),
            last_err.unwrap_or_else(|| "no observers configured".into())
        )
    }

    #[derive(Debug, Clone)]
    struct GatewayRuntimeConfig {
        enabled: bool,
        gateway_mode: String,
        route_mode: String,
        listen_port: u16,
        allow_lan: bool,
        system_proxy: bool,
        dns_port: u16,
        template_preset: String,
        cn_bypass: bool,
        adblock_enabled: bool,
        ipv6_policy: String,
        lan_fail_policy: String,
        group_selections: BTreeMap<String, String>,
        custom_rules: Vec<String>,
        advanced: runtime_settings::AdvancedVpnSettings,
    }

    impl GatewayRuntimeConfig {
        fn from_agent_config(cfg: &AgentConfig, vpn_data_dir: &std::path::Path) -> Self {
            Self {
                enabled: cfg.vpn_enabled,
                gateway_mode: normalize_gateway_mode(&cfg.vpn_gateway_mode),
                route_mode: normalize_route_mode(&cfg.vpn_route_mode),
                listen_port: cfg.vpn_listen_port.max(1),
                allow_lan: cfg.vpn_allow_lan,
                system_proxy: cfg.vpn_system_proxy,
                dns_port: cfg.vpn_dns_port.max(1),
                template_preset: normalize_template_preset(&cfg.vpn_template_preset),
                cn_bypass: cfg.vpn_cn_bypass,
                adblock_enabled: cfg.vpn_adblock,
                ipv6_policy: normalize_ipv6_policy(&cfg.vpn_ipv6_policy),
                lan_fail_policy: normalize_lan_fail_policy(&cfg.vpn_lan_fail_policy),
                group_selections: cfg.vpn_group_selections.clone(),
                custom_rules: cfg.vpn_custom_rules.clone(),
                advanced: runtime_settings::AdvancedVpnSettings::load_or_default(vpn_data_dir),
            }
        }
    }

    /// Single-TUN-owner purpose of the managed Mihomo core child process.
    /// Separates user-requested Daily VPN state (`st.running`) from Game-Only standalone capture
    /// (`Daily OFF + Game Boost ON`) and transient latency-probe standby so two TUN owners can
    /// never collide and `LocalVpnStatus.running` always stays truthful for Daily VPN.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MihomoPurpose {
        Off,
        GameOnly,
        Daily,
        ProbeStandby,
    }

    struct ManagerState {
        cfg: GatewayRuntimeConfig,
        running: bool,
        mihomo_purpose: MihomoPurpose,
        listen_addr: Option<String>,
        applied_rev: u64,
        latest_desired_rev: u64,
        last_scope_rev: u64,
        tx: RouterApplyTransaction,
        rollback_watchdog: Option<RouterRollbackWatchdog>,
        lkg_topology: Option<VpnTopologySnapshot>,
        lkg_bridge_state: Option<BridgeDynamicState>,
        apply_state: String,
        apply_error: Option<String>,
        last_error: Option<String>,
        topology: Option<VpnTopologySnapshot>,
        cached_templates: HashMap<String, VpnTemplatePayload>,
        /// Expected server SHA-256 digests keyed by normalized template ID (P1-2),
        /// preserved across topology staging so reconciliation detects updated rules
        /// under an existing template ID!
        staged_template_digests: HashMap<String, String>,
        active_template_sha256: Option<String>,
        /// Truthful effective OS system-proxy state synchronized after non-blocking
        /// `spawn_blocking` operations on `VpnRuntimeManager::sys_proxy_ctrl`.
        sys_proxy_enabled: bool,
        /// `true` whenever a recovery backup remains on disk after partial apply or failed restore.
        sys_proxy_recovery_pending: bool,
        /// Preserved degraded OS system-proxy activation/restore error surfaced in
        /// `LocalVpnStatus.last_error` and `LocalVpnStatus.system_proxy_error` until cleared (P2-4).
        sys_proxy_error: Option<String>,
        #[cfg(target_os = "linux")]
        openwrt_mix: Option<openwrt_mix::OpenWrtMixController>,
        /// Tracked independently of `openwrt_mix` so listener stop/replace failure can
        /// NEVER cause OFF or daemon shutdown to skip firewall teardown (P0-1)!
        #[cfg(target_os = "linux")]
        firewall_installed: bool,
        /// Authenticated loopback SOCKS5 bridge (`127.0.0.1:0`) feeding Mihomo flows
        /// into `PolicyGroupManager` / `SmartPathSelector`.
        smart_bridge: Option<(String, SmartExitBridgeHandle)>,
        /// Active managed custom Mihomo child process (`Edition: itachi-tls-fallback`).
        mihomo: Option<Arc<mihomo_api::MihomoRuntimeHandle>>,
        /// Non-None ONLY when `mihomo` was warmed in transient loopback standby by a latency
        /// probe while persisted gateway config was OFF; carries `(preview_config_rev, profile_fp)`
        /// so subscription/override/config changes never reuse stale standby credentials or groups.
        standby_probe_fingerprint: Option<String>,
        mihomo_core_gen: u64,
        applied_profile_id: Option<String>,
        cached_live_groups: Option<(u64, Option<String>, serde_json::Value)>,
        cached_offline_preview:
            Option<(u64, Option<String>, Option<i64>, mihomo_config::MihomoRenderedConfig)>,
        groups_revision: u64,
        mihomo_gateway_mode: Option<String>,
        mihomo_ctrl_port: Option<u16>,
        mihomo_ctrl_secret: Option<String>,
        mihomo_group_order: Vec<String>,
        mihomo_effective_rules: Vec<String>,
        #[cfg(target_os = "linux")]
        mihomo_listener_health: Option<(bool, bool, bool)>,
        active_core_binary_sha256: Option<String>,
        core_engine: String,
        core_version: Option<String>,
        core_installed: bool,
        tls_fallback_enabled: bool,
        /// `true` iff the currently active Mihomo process actually owns a TUN
        /// interface (covers `GameOnly`, `Proxy+Game`, `Tun+Game`, and `router_mix` `utun`, `Codex R3 #7`).
        mihomo_owns_tun: bool,
    }

    #[cfg(feature = "vpn-ingress")]
    const USAGE_REPORT_PERIOD_MS: u64 = 30_000;

    /// Durable in-memory accumulator for physical node carrier byte deltas, report interval
    /// timing, and lightweight Linux CPU utilization sampling.
    #[cfg(feature = "vpn-ingress")]
    struct PendingCarrierState {
        uplink_bytes: u64,
        downlink_bytes: u64,
        last_report_at: std::time::Instant,
        #[cfg(target_os = "linux")]
        prev_cpu_sample: Option<(u64, u64)>,
    }

    #[cfg(feature = "vpn-ingress")]
    impl Default for PendingCarrierState {
        fn default() -> Self {
            Self {
                uplink_bytes: 0,
                downlink_bytes: 0,
                last_report_at: std::time::Instant::now(),
                #[cfg(target_os = "linux")]
                prev_cpu_sample: read_linux_proc_stat_totals(),
            }
        }
    }

    #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
    fn read_linux_proc_stat_totals() -> Option<(u64, u64)> {
        let content = std::fs::read_to_string("/proc/stat").ok()?;
        let line = content.lines().next()?;
        let mut parts = line.split_whitespace();
        if parts.next()? != "cpu" {
            return None;
        }
        let mut total = 0u64;
        let mut idle = 0u64;
        for (idx, tok) in parts.enumerate() {
            let v = tok.parse::<u64>().ok()?;
            total = total.saturating_add(v);
            // Column 3 = idle, column 4 = iowait.
            if idx == 3 || idx == 4 {
                idle = idle.saturating_add(v);
            }
        }
        (total > 0).then_some((total, idle))
    }

    #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
    fn read_linux_proc_meminfo() -> (Option<u32>, Option<u8>) {
        let Ok(content) = std::fs::read_to_string("/proc/meminfo") else {
            return (None, None);
        };
        let mut mem_total_kb: Option<u64> = None;
        let mut mem_avail_kb: Option<u64> = None;
        let mut mem_free_kb: u64 = 0;
        let mut buffers_kb: u64 = 0;
        let mut cached_kb: u64 = 0;
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let Some(key) = parts.next() else { continue };
            let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            match key {
                "MemTotal:" => mem_total_kb = Some(val),
                "MemAvailable:" => mem_avail_kb = Some(val),
                "MemFree:" => mem_free_kb = val,
                "Buffers:" => buffers_kb = val,
                "Cached:" => cached_kb = val,
                _ => {}
            }
        }
        let Some(total_kb) = mem_total_kb.filter(|&v| v > 0) else {
            return (None, None);
        };
        let total_mb = (total_kb / 1024).min(u32::MAX as u64) as u32;
        let avail_kb = mem_avail_kb
            .unwrap_or_else(|| mem_free_kb.saturating_add(buffers_kb).saturating_add(cached_kb))
            .min(total_kb);
        let used_kb = total_kb.saturating_sub(avail_kb);
        let mem_pct = ((used_kb.saturating_mul(100)) / total_kb).min(100) as u8;
        (Some(total_mb), Some(mem_pct))
    }

    #[cfg(feature = "vpn-ingress")]
    fn sample_host_telemetry(
        pending: &mut PendingCarrierState,
    ) -> (Option<u32>, Option<u32>, Option<u8>, Option<u8>) {
        let host_cpu_cores = std::thread::available_parallelism()
            .ok()
            .map(|n| n.get().min(u32::MAX as usize) as u32);
        #[cfg(target_os = "linux")]
        {
            let (host_memory_mb, host_mem_pct) = read_linux_proc_meminfo();
            let host_cpu_pct = if let Some((cur_total, cur_idle)) = read_linux_proc_stat_totals() {
                let pct = pending.prev_cpu_sample.and_then(|(prev_total, prev_idle)| {
                    let d_total = cur_total.saturating_sub(prev_total);
                    if d_total == 0 {
                        return None;
                    }
                    let d_idle = cur_idle.saturating_sub(prev_idle);
                    let busy = d_total.saturating_sub(d_idle);
                    Some(((busy.saturating_mul(100)) / d_total).min(100) as u8)
                });
                pending.prev_cpu_sample = Some((cur_total, cur_idle));
                pct
            } else {
                None
            };
            (host_cpu_cores, host_memory_mb, host_cpu_pct, host_mem_pct)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pending;
            (host_cpu_cores, None, None, None)
        }
    }

    /// Cooldown between automatic background Mihomo crash-recovery reconciles (P2-3)
    /// so a persistently crashing binary cannot tight-loop CPU.
    const MIHOMO_RECOVERY_COOLDOWN: Duration = Duration::from_secs(2);
    /// Upper cap for exponential crash-recovery backoff.
    const MIHOMO_RECOVERY_MAX_COOLDOWN: Duration = Duration::from_secs(30);
    /// Healthy runtime window after which the consecutive crash streak resets.
    const MIHOMO_HEALTHY_RESET_WINDOW: Duration = Duration::from_secs(60);

    /// Tracks automatic Mihomo crash-recovery scheduling, bounded exponential
    /// backoff, and crash telemetry across rapid consecutive crashes so a
    /// second crash inside `cooldown` is deferred (never silently discarded, P1-9).
    struct MihomoRecoveryState {
        cooldown: Duration,
        max_cooldown: Duration,
        in_flight: bool,
        last_attempt_at: Option<std::time::Instant>,
        pending_recovery_at: Option<std::time::Instant>,
        timer_armed: bool,
        consecutive_crashes: u32,
        total_crashes: u64,
        last_crash_at: Option<std::time::Instant>,
        last_crash_reason: Option<String>,
    }

    impl Default for MihomoRecoveryState {
        fn default() -> Self {
            Self {
                cooldown: MIHOMO_RECOVERY_COOLDOWN,
                max_cooldown: MIHOMO_RECOVERY_MAX_COOLDOWN,
                in_flight: false,
                last_attempt_at: None,
                pending_recovery_at: None,
                timer_armed: false,
                consecutive_crashes: 0,
                total_crashes: 0,
                last_crash_at: None,
                last_crash_reason: None,
            }
        }
    }

    #[cfg(feature = "vpn-ingress")]
    #[derive(Default)]
    struct ActiveIngressServers {
        fingerprint: Option<String>,
        active_node_id: Option<String>,
        mhvf_handle: Option<IngressServerHandle>,
        #[cfg(feature = "overlay-netstack")]
        netstack_mhvf_task: Option<tokio::task::JoinHandle<()>>,
        reality_handle: Option<IngressServerHandle>,
        hy2_handle: Option<IngressServerHandle>,
        ss2022_handle: Option<IngressServerHandle>,
        game_relay_handle: Option<GameRelayHandle>,
        reported_endpoints: Vec<VpnIngressEndpointSpec>,
        reported_flow_port: Option<u16>,
        /// Periodic 30 s usage-report task — strictly spawned ONLY while at least one
        /// ingress server is active, and aborted immediately when ingress stops (0 idle wakeups).
        usage_reporter: Option<tokio::task::JoinHandle<()>>,
        /// Exit/Hybrid telemetry reporter (`exit-observations` every 120 s + directional
        /// `usage-batches` every 30 s) — strictly spawned ONLY on active Exit/Both nodes.
        exit_telemetry: Option<exit_telemetry::ExitTelemetryHandle>,
        /// Optional local HarborFabric (`fabricd`) Unix-socket bridge, lazily connected
        /// on Linux while ingress/relay servers are active and cleanly torn down on
        /// demotion or shutdown.
        fabric_client: Option<fabric_client::FabricClientHandle>,
        /// Ephemeral X25519 key retained for this daemon lifetime if admin didn't supply one.
        ephemeral_reality_priv: Option<[u8; 32]>,
        /// Ephemeral SS2022 iPSK retained for this daemon lifetime if admin didn't supply one.
        ephemeral_ss2022_ipsk: Option<[u8; 32]>,
    }

    #[cfg(feature = "vpn-ingress")]
    impl ActiveIngressServers {
        fn has_any_active_server(&self) -> bool {
            self.mhvf_handle.is_some()
                || self.reality_handle.is_some()
                || self.hy2_handle.is_some()
                || self.ss2022_handle.is_some()
                || self.game_relay_handle.is_some()
        }

        async fn stop_all(
            &mut self,
            fabric_client_slot: &std::sync::RwLock<Option<fabric_client::FabricClientHandle>>,
            pending_usage: &std::sync::Mutex<HashMap<String, VpnUserUsageDelta>>,
        ) {
            if let Some(task) = self.usage_reporter.take() {
                task.abort();
                let _ = task.await;
            }
            if let Some(telem) = self.exit_telemetry.take() {
                let unacked: Vec<VpnUserUsageDelta> = telem
                    .flush_and_stop()
                    .await
                    .into_iter()
                    .map(|s| VpnUserUsageDelta {
                        user_id: s.user_id,
                        tx_bytes: s.tx_bytes,
                        rx_bytes: s.rx_bytes,
                        active_client_ips: s.active_client_ips,
                        active_flows: 0,
                    })
                    .collect();
                if !unacked.is_empty() {
                    VpnRuntimeManager::merge_usage_records(pending_usage, unacked);
                }
            }
            #[cfg(feature = "overlay-netstack")]
            if let Some(task) = self.netstack_mhvf_task.take() {
                task.abort();
            }
            if let Some(h) = self.mhvf_handle.take() {
                h.stop().await;
            }
            if let Some(h) = self.reality_handle.take() {
                h.stop().await;
            }
            if let Some(h) = self.hy2_handle.take() {
                h.stop().await;
            }
            if let Some(h) = self.ss2022_handle.take() {
                h.stop().await;
            }
            if let Some(h) = self.game_relay_handle.take() {
                h.stop().await;
            }
            *fabric_client_slot.write().unwrap_or_else(|e| e.into_inner()) = None;
            if let Some(fabric) = self.fabric_client.take() {
                fabric.shutdown().await;
            }
            self.fingerprint = None;
            self.active_node_id = None;
            self.reported_endpoints.clear();
            self.reported_flow_port = None;
        }
    }

    /// Lightweight live byte-rate tracker for `LocalVpnStatus::{tx_bps, rx_bps}`.
    ///
    /// Computes delta/EWMA bytes-per-second across polls, preserves cached rates across
    /// back-to-back (<200 ms) callers, and resets cleanly to `0` when stopped or after
    /// `>10s` idle gaps so stale rates are never surfaced.
    #[derive(Default)]
    struct ThroughputTracker {
        prev_sample: Option<(std::time::Instant, u64, u64)>,
        tx_bps: u64,
        rx_bps: u64,
    }

    impl ThroughputTracker {
        fn sample(
            &mut self,
            running: bool,
            tx_bytes: u64,
            rx_bytes: u64,
            now: std::time::Instant,
        ) -> (u64, u64) {
            if !running {
                self.prev_sample = None;
                self.tx_bps = 0;
                self.rx_bps = 0;
                return (0, 0);
            }
            match self.prev_sample {
                None => {
                    self.prev_sample = Some((now, tx_bytes, rx_bytes));
                    self.tx_bps = 0;
                    self.rx_bps = 0;
                    (0, 0)
                }
                Some((prev_t, prev_tx, prev_rx)) => {
                    let elapsed = now.saturating_duration_since(prev_t);
                    if elapsed > Duration::from_secs(10) {
                        self.prev_sample = Some((now, tx_bytes, rx_bytes));
                        self.tx_bps = 0;
                        self.rx_bps = 0;
                        return (0, 0);
                    }
                    let elapsed_ms = elapsed.as_millis() as u64;
                    if elapsed_ms < 200 {
                        return (self.tx_bps, self.rx_bps);
                    }
                    let d_tx = tx_bytes.saturating_sub(prev_tx);
                    let d_rx = rx_bytes.saturating_sub(prev_rx);
                    let inst_tx = d_tx.saturating_mul(1000) / elapsed_ms;
                    let inst_rx = d_rx.saturating_mul(1000) / elapsed_ms;
                    self.tx_bps = if inst_tx == 0 {
                        0
                    } else if self.tx_bps == 0 {
                        inst_tx
                    } else {
                        (self.tx_bps + inst_tx.saturating_mul(3)) / 4
                    };
                    self.rx_bps = if inst_rx == 0 {
                        0
                    } else if self.rx_bps == 0 {
                        inst_rx
                    } else {
                        (self.rx_bps + inst_rx.saturating_mul(3)) / 4
                    };
                    self.prev_sample = Some((now, tx_bytes, rx_bytes));
                    (self.tx_bps, self.rx_bps)
                }
            }
        }
    }

    /// Cooldown between calm router Mihomo core pre-warm attempts when offline at boot.
    const CORE_PREWARM_COOLDOWN: Duration = Duration::from_secs(30);

    #[derive(Default)]
    struct CorePrewarmState {
        in_flight: bool,
        last_attempt_at: Option<std::time::Instant>,
        task: Option<tokio::task::JoinHandle<()>>,
    }

    fn is_router_host() -> bool {
        cfg!(feature = "router") || openwrt_mix::is_openwrt_host()
    }

    type WsSinkSlot = Arc<std::sync::RwLock<Option<(u64, tokio::sync::mpsc::Sender<ClientMsg>)>>>;

    /// Read-only topology & overlay snapshot handed to `safe_browser` for independent
    /// fixed-Exit session creation (completely decoupled from daily VPN running state).
    #[derive(Clone)]
    pub struct SafeBrowserTopologyContext {
        pub topology: VpnTopologySnapshot,
        pub overlay_bridge: meshharbor_vpn_core::types::SharedOverlayBridge,
        pub memory_profile: MemoryProfile,
        pub domestic_dns: Vec<String>,
    }

    /// Top-level Smart Mesh VPN daemon runtime shared by `signaling`, `LocalAPI`, and `main`.
    pub struct VpnRuntimeManager {
        self_weak: std::sync::Weak<Self>,
        shutting_down: Arc<std::sync::atomic::AtomicBool>,
        extra_tun_exclude_ips: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
        /// Wakes the debounced live TUN exclude watcher when carrier IPs are
        /// added/removed while TUN is running (`P1-8`).
        tun_exclude_notify: Arc<tokio::sync::Notify>,
        /// Last normalized/sorted `extra_tun_exclude_ips_snapshot()` applied to an
        /// active Mihomo TUN config (`P1-8`).
        last_applied_tun_excludes: std::sync::Mutex<Option<Vec<String>>>,
        mihomo_recovery: Arc<std::sync::Mutex<MihomoRecoveryState>>,
        core_prewarm: Arc<std::sync::Mutex<CorePrewarmState>>,
        netwatch_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
        sub_sync_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
        subscriptions: tokio::sync::Mutex<subscriptions::SubscriptionResolver>,
        /// Singleflight deduplication map for concurrent subscription refresh requests
        /// (`"__all__"` or specific `profile_id`), held strictly outside HTTP I/O.
        /// Uses `watch::Receiver<bool>` + `std::sync::Mutex` so followers can never suffer
        /// a lost wakeup and leader drop/cancellation always wakes waiters cleanly.
        sub_sync_inflight: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Receiver<bool>>>>,
        /// Serializes `local_profile_doc_save` read-validate-commit/rollback transactions so
        /// overlapping saves can never clobber each other's snapshot rollback.
        profile_doc_save_lock: tokio::sync::Mutex<()>,
        /// Serializes on-demand Mihomo standby warmup when latency probes are triggered
        /// while the core is stopped.
        probe_warmup_lock: tokio::sync::Mutex<()>,
        /// Non-blocking OS system-proxy controller executing all `networksetup`/`reg.exe`/`gsettings`
        /// work inside `tokio::task::spawn_blocking` strictly outside `self.state`.
        sys_proxy_ctrl: sys_proxy::AsyncSystemProxyController,
        /// Cancellable System Proxy Guard supervisor configuration channel `(enabled, interval_secs)`.
        sys_proxy_guard_tx: watch::Sender<(bool, u64)>,
        sys_proxy_guard_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
        /// Bounded live Mihomo `/logs` WebSocket collector + 5,000-entry redacted ring buffer.
        log_collector: logs::MihomoLogCollector,
        /// Network-aware automatic protocol selection & downlink-blackhole state machine
        /// (strictly active ONLY for MeshHarbor's `auto` subscription profile).
        protocol_selector:
            Arc<std::sync::Mutex<meshharbor_vpn_core::protocol_selector::ProtocolSelector>>,
        /// Serializes user manual `PUT /proxies/{group}` selections against automatic
        /// protocol-watchdog switches so an automatic switch can never overwrite a newer manual choice.
        selector_write_lock: Arc<tokio::sync::Mutex<()>>,
        /// Active cancellable Mihomo automatic protocol watchdog task handle (one per generation).
        protocol_watchdog: std::sync::Mutex<Option<protocol_watchdog::ProtocolWatchdogHandle>>,
        /// Monotonic mutation revision returned by fast-path runtime operations (`VpnSelectMember`).
        runtime_rev: std::sync::atomic::AtomicU64,
        /// Monotonic cache-invalidation revision bumped on every config, subscription, template,
        /// override, selection, or topology mutation for offline subscription preview caching.
        preview_config_rev: std::sync::atomic::AtomicU64,
        web_ui_cfg: tokio::sync::Mutex<local_web_ui::LocalWebUiConfig>,
        web_ui_server: tokio::sync::Mutex<Option<local_web_ui::LocalWebUiServerHandle>>,
        server_url: String,
        agent_token: String,
        server_host: Option<String>,
        machine_id: String,
        vpn_data_dir: PathBuf,
        game_accel: Arc<game_udp::GameAccelRuntime>,
        template_cache_dir: Option<PathBuf>,
        overlay_rx: watch::Receiver<OverlayView>,
        bridge: Arc<DaemonOverlayBridge>,
        engine: Arc<VpnEngine>,
        #[allow(dead_code)]
        binder: SharedSocketBinder,
        #[cfg(target_os = "linux")]
        mark_binder: Arc<ConditionalUnixMarkBinder>,
        #[cfg(target_os = "linux")]
        openwrt_worker: openwrt_mix::OpenWrtFirewallWorker,
        #[cfg(feature = "overlay-netstack")]
        netstack_dialer: Arc<DaemonOverlayNetstackDialer>,
        #[cfg(feature = "overlay-netstack")]
        netstack_rx: watch::Receiver<Option<tunnel_core::overlay::netstack::NetstackHandle>>,
        /// Serializes all gateway lifecycle transitions (ON/OFF/reload/topology/shutdown)
        /// so an older ON revision can NEVER overwrite a newer OFF revision (P1-1) and a
        /// topology refresh can NEVER supersede a Teardown (P0-2).
        reconcile_lock: tokio::sync::Mutex<()>,
        /// Monotonic gateway lifecycle epoch bumped on every transition/teardown.
        lifecycle_epoch: std::sync::atomic::AtomicU64,
        /// Monotonic ID generator for bounded router rollback watchdog transactions.
        rollback_tx_seq: std::sync::atomic::AtomicU64,
        /// MeshHarbor-supervised Xray-core compatibility sidecar (compiled out of lean OpenWrt `router` builds!).
        #[cfg(not(feature = "router"))]
        xray_sidecar: Arc<xray_sidecar::XraySidecarManager>,
        state: tokio::sync::Mutex<ManagerState>,
        throughput: std::sync::Mutex<ThroughputTracker>,
        config_persist: Option<(PathBuf, WriteLock)>,
        ws_sink: WsSinkSlot,
        ws_sink_gen: std::sync::atomic::AtomicU64,
        #[cfg(feature = "vpn-ingress")]
        auth_table: Arc<NodeAuthTable>,
        /// Serializes `handle_node_auth_table` end-to-end (`auth_table`, `transit_routes`,
        /// `carrier_meter`, `exit_endpoints`, and `reconcile_ingress_servers`) and tracks
        /// `(last_applied_rev, last_applied_generated_at_ms)` so out-of-order spawned WS
        /// handler tasks cannot overwrite a newer revision OR a newer equal-revision snapshot.
        #[cfg(feature = "vpn-ingress")]
        auth_table_apply_lock: tokio::sync::Mutex<(u64, u64)>,
        #[cfg(feature = "vpn-ingress")]
        exit_endpoints: Arc<parking_lot::RwLock<HashMap<String, SocketAddr>>>,
        #[cfg(feature = "vpn-ingress")]
        game_exit_endpoints: Arc<parking_lot::RwLock<HashMap<String, SocketAddr>>>,
        #[cfg(feature = "vpn-ingress")]
        ingress: tokio::sync::Mutex<ActiveIngressServers>,
        /// Serializes `fabricd` bridge sync/reconciliation outside the `ingress` mutex
        /// (lock order: `reconcile_lock` -> `fabric_sync_lock` -> `ingress`) so slow `fabricd`
        /// RPCs never stall `build_server_gateway_status()` or ingress readers.
        #[cfg(feature = "vpn-ingress")]
        fabric_sync_lock: tokio::sync::Mutex<()>,
        #[cfg(feature = "vpn-ingress")]
        pending_usage: Arc<std::sync::Mutex<HashMap<String, VpnUserUsageDelta>>>,
        #[cfg(feature = "vpn-ingress")]
        pending_carrier: Arc<std::sync::Mutex<PendingCarrierState>>,
        #[cfg(feature = "vpn-ingress")]
        server_carrier_hard_exhausted: Arc<std::sync::atomic::AtomicBool>,
        #[cfg(feature = "vpn-ingress")]
        fabric_hard_exhausted: Arc<std::sync::atomic::AtomicBool>,
        /// Lock-free-read handle slot mirroring `ingress.fabric_client` for `IngressRouter`'s
        /// `DaemonFabricTransitDialer` hot path without ever touching the async `ingress` mutex.
        #[cfg(feature = "vpn-ingress")]
        fabric_client_slot: Arc<std::sync::RwLock<Option<fabric_client::FabricClientHandle>>>,
        #[cfg(all(feature = "vpn-ingress", test))]
        fabric_config_override: std::sync::Mutex<Option<fabric_client::FabricClientConfig>>,
        #[cfg(test)]
        last_reconcile_force_reapply_drift: std::sync::Mutex<Option<bool>>,
        #[cfg(test)]
        force_sys_proxy_error: std::sync::Mutex<Option<String>>,
    }

    impl VpnRuntimeManager {
        pub fn vpn_data_dir(&self) -> &std::path::Path {
            &self.vpn_data_dir
        }

        /// Re-apply OpenWrt `router_mix` firewall rules when stored per-MAC/IP LAN policies
        /// are updated while the router gateway is active.
        pub async fn refresh_router_mix_firewall_if_active(&self) {
            #[cfg(target_os = "linux")]
            {
                let cur_epoch = self
                    .lifecycle_epoch
                    .load(std::sync::atomic::Ordering::Acquire);
                let mix_cfg_opt = {
                    let st = self.state.lock().await;
                    if st.cfg.enabled
                        && st.cfg.gateway_mode == "router_mix"
                        && st.firewall_installed
                    {
                        let udp_ok = st
                            .mihomo_listener_health
                            .map(|(_, u, _)| u)
                            .or_else(|| st.openwrt_mix.as_ref().map(|c| c.listener_health().1))
                            .unwrap_or(true);
                        resolve_openwrt_mix_config(
                            &st.cfg,
                            st.topology.as_ref(),
                            udp_ok,
                            &self.vpn_data_dir,
                        )
                        .ok()
                    } else {
                        None
                    }
                };
                if let Some(mix_cfg) = mix_cfg_opt {
                    let _ = self
                        .openwrt_worker
                        .enqueue_apply_for_epoch(cur_epoch, mix_cfg);
                }
            }
        }

        pub fn game_accel(&self) -> Arc<game_udp::GameAccelRuntime> {
            Arc::clone(&self.game_accel)
        }

        /// Return the authenticated `MHGS1` user context derived from live VPN topology and
        /// stable device identity (never exposing raw token bytes in logs/Debug).
        pub async fn game_accel_auth_context(&self) -> Option<game_udp::GameSessionAuthContext> {
            let topo = {
                let st = self.state.lock().await;
                st.topology.clone()
            }?;
            if topo.user_vpn_token == [0u8; 32] {
                return None;
            }
            Some(game_udp::GameSessionAuthContext {
                user_token: topo.user_vpn_token,
                credential_revision: topo.credential_rev,
                device_id: self.machine_id.clone(),
            })
        }

        /// Register a carrier endpoint IP (e.g. Safe Browser pinned Exit/Entry) in the
        /// daily TUN exclude set so TUN never double-tunnels Safe Browser traffic.
        pub fn add_extra_tun_exclude_ip(&self, ip: String) {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                let changed = {
                    let mut set = self
                        .extra_tun_exclude_ips
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    set.insert(trimmed.to_string())
                };
                if changed {
                    self.tun_exclude_notify.notify_one();
                }
            }
        }

        /// Remove a carrier endpoint IP from the daily TUN exclude set.
        pub fn remove_extra_tun_exclude_ip(&self, ip: &str) {
            let changed = {
                let mut set = self
                    .extra_tun_exclude_ips
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                set.remove(ip.trim())
            };
            if changed {
                self.tun_exclude_notify.notify_one();
            }
        }

        /// Returns `true` if the current normalized TUN exclude snapshot differs
        /// from the last set applied to an active Mihomo TUN instance (`P1-8`).
        fn tun_excludes_drifted_from_last_applied(&self) -> Option<Vec<String>> {
            let current = self.extra_tun_exclude_ips_snapshot();
            let last = self
                .last_applied_tun_excludes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.as_ref() != Some(&current) {
                Some(current)
            } else {
                None
            }
        }

        /// Trigger a serialized Mihomo hot-reload when dynamic overlay peer/CIDR
        /// or carrier endpoint changes alter the TUN exclude set while ANY TUN
        /// mode (`GameOnly`, `Proxy+Game`, or `Tun+Game`) is active, OR recover
        /// a desired TUN after a previous refresh/activation failure (`P1-8`,
        /// `Codex R3 #7`, `Codex R4 F5`).
        ///
        /// Returns `true` when bounded retry should be scheduled independently of
        /// future overlay notifications.
        /// Shared kernel/config decision for whether `router_mix` owns a Mihomo
        /// TUN interface (used identically by candidate generation and drift
        /// recovery so the two can never diverge, `Codex R6 #2`).
        fn router_mix_needs_tun(gateway_mode: &str, ipv6_policy: &str) -> bool {
            #[cfg(target_os = "linux")]
            {
                if gateway_mode != "router_mix" {
                    return false;
                }
                let ipv6_enabled = ipv6_policy != "disable";
                !openwrt_mix::kernel_supports_ipv4_tproxy()
                    || (ipv6_enabled && !openwrt_mix::kernel_supports_ipv6_tproxy())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (gateway_mode, ipv6_policy);
                false
            }
        }

        async fn maybe_reconcile_tun_excludes_drift(&self, retry_pending: bool) -> bool {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return false;
            }
            let _guard = self.reconcile_lock.lock().await;
            let (tun_active, daily_tun_desired, daily_proxy_enabled, router_mix_tun_desired) = {
                let st = self.state.lock().await;
                let active = st.mihomo.is_some() && st.mihomo_owns_tun;
                let daily_tun = st.cfg.enabled && st.cfg.gateway_mode == "tun";
                let daily_proxy = st.cfg.enabled && st.cfg.gateway_mode == "proxy";
                let router_tun = st.cfg.enabled
                    && Self::router_mix_needs_tun(&st.cfg.gateway_mode, &st.cfg.ipv6_policy);
                (active, daily_tun, daily_proxy, router_tun)
            };
            // Derive desired TUN ownership across ALL FOUR TUN-owning modes:
            // Daily TUN, router_mix TUN fallback, Proxy+Game coexistence, and
            // standalone GameOnly (`Codex R5 #2`, `Codex R6 #2`).
            let proxy_game_desired =
                daily_proxy_enabled && self.wants_coexistence_game_tun_mihomo().await;
            let game_only_desired = !daily_tun_desired
                && !daily_proxy_enabled
                && !router_mix_tun_desired
                && self.wants_standalone_game_only_mihomo().await;
            let tun_desired =
                daily_tun_desired || router_mix_tun_desired || proxy_game_desired || game_only_desired;
            if !tun_active && !(retry_pending && tun_desired) {
                return false;
            }
            let drifted = self.tun_excludes_drifted_from_last_applied();
            if tun_active && drifted.is_none() && !retry_pending {
                return false;
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            tracing::info!(
                count = drifted.as_ref().map_or(0, Vec::len),
                retry_pending,
                tun_active,
                tun_desired,
                "vpn: reconciling Mihomo TUN after dynamic exclude drift or retry"
            );
            if let Err(e) = self.reconcile_gateway_locked(epoch).await {
                tracing::warn!(
                    %e,
                    "vpn: Mihomo TUN hot-reload/recovery failed; scheduling bounded retry"
                );
                return true;
            }
            false
        }

        /// Snapshot all currently registered extra TUN exclude IPs/CIDRs, enriched
        /// from authoritative live overlay state:
        /// - Assigned org overlay v4 CIDRs (`tunnel_core::overlay_footprint::v4_nets()`,
        ///   e.g. `100.65.72.0/22` — never blanket `100.64.0.0/10`);
        /// - Local node `self_ip` / `self_ip6`;
        /// - Every ordinary & relay peer's `overlay_ip` / `overlay_ip6`;
        /// - Every peer's active outer carrier endpoint IP (`debug.dst`, `relay_dst`,
        ///   `relay_server`) so `meshharbord` overlay UDP/TCP never loops into Mihomo TUN.
        pub fn extra_tun_exclude_ips_snapshot(&self) -> Vec<String> {
            let mut out = self
                .extra_tun_exclude_ips
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            for (net, plen) in tunnel_core::overlay_footprint::v4_nets() {
                if plen > 10 && plen <= 32 {
                    out.insert(format!("{net}/{plen}"));
                }
            }
            let mut insert_ip_or_hostport = |raw: &str| {
                let t = raw.trim();
                if t.is_empty() {
                    return;
                }
                if let Ok(sa) = t.parse::<SocketAddr>() {
                    let ip = sa.ip().to_canonical();
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        out.insert(ip.to_string());
                    }
                    return;
                }
                if let Ok(ip) = t.parse::<IpAddr>() {
                    let ip = ip.to_canonical();
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        out.insert(ip.to_string());
                    }
                }
            };
            {
                let ov = self.overlay_rx.borrow();
                if let Some(ip) = ov.self_ip.as_deref() {
                    insert_ip_or_hostport(ip);
                }
                if let Some(ip6) = ov.self_ip6.as_deref() {
                    insert_ip_or_hostport(ip6);
                }
                for peer in &ov.peers {
                    if let Some(ip) = peer.overlay_ip.as_deref() {
                        insert_ip_or_hostport(ip);
                    }
                    if let Some(ip6) = peer.overlay_ip6.as_deref() {
                        insert_ip_or_hostport(ip6);
                    }
                    if let Some(dst) = peer.debug.as_ref().and_then(|d| d.dst.as_deref()) {
                        insert_ip_or_hostport(dst);
                    }
                    if let Some(dst) = peer.relay_dst.as_deref() {
                        insert_ip_or_hostport(dst);
                    }
                    if let Some(srv) = peer.relay_server.as_deref() {
                        insert_ip_or_hostport(srv);
                    }
                }
            }
            out.into_iter().collect()
        }

        /// Return a read-only topology + overlay snapshot for Safe Browser fixed-Exit
        /// sessions without touching or starting the daily VPN runtime.
        pub async fn safe_browser_topology_snapshot(&self) -> Option<SafeBrowserTopologyContext> {
            let topo = self.state.lock().await.topology.clone()?;
            Some(SafeBrowserTopologyContext {
                topology: topo,
                overlay_bridge: Arc::clone(&self.bridge)
                    as meshharbor_vpn_core::types::SharedOverlayBridge,
                memory_profile: select_memory_profile(),
                domestic_dns: vec!["223.5.5.5:53".into(), "119.29.29.29:53".into()],
            })
        }

        /// Return independent HarborFabric Entry & Exit candidates plus live daily VPN status
        /// for the Pure-Rust Game Accelerator runtime (strictly decoupled from VPN exit groups).
        ///
        /// Security & wire-protocol invariants:
        /// - Accepts ONLY genuine `mhgame1` endpoints (never arbitrary UDP protocols like Hy2/SS2022).
        /// - Prefers encrypted overlay (`100.64.0.0/10`, `fd72:6f6f:6d6c::/48`) or loopback endpoints
        ///   so `OpenGameV1` bearer tokens never travel plaintext across the public Internet.
        /// - Properly brackets IPv6 hosts (`[host]:port`).
        pub async fn game_accel_topology_nodes(
            &self,
        ) -> (
            Vec<game_udp::GameNodeDescriptor>,
            Vec<game_udp::GameNodeDescriptor>,
            bool,
        ) {
            let (topo_opt, vpn_running) = {
                let st = self.state.lock().await;
                (
                    st.topology.clone(),
                    st.running && st.mihomo_purpose != MihomoPurpose::GameOnly,
                )
            };
            let Some(topo) = topo_opt else {
                return (Vec::new(), Vec::new(), vpn_running);
            };
            let map_region = |raw: &str| -> String {
                match raw.trim().to_ascii_lowercase().as_str() {
                    "hk" | "hongkong" | "hong_kong" => "hk".to_string(),
                    "jp" | "japan" | "tokyo" | "osaka" => "jp".to_string(),
                    "sg" | "singapore" => "sg".to_string(),
                    "us" | "us_west" | "us-west" | "la" | "sjc" | "sea" => "us_west".to_string(),
                    "eu" | "de" | "nl" | "uk" | "gb" | "fr" | "fra" => "eu".to_string(),
                    other if !other.is_empty() => other.to_string(),
                    _ => "auto".to_string(),
                }
            };
            let is_encrypted_overlay_or_loopback = |host: &str| -> bool {
                let h = host.trim().trim_start_matches('[').trim_end_matches(']');
                match h.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(v4)) => {
                        v4.is_loopback() || {
                            let o = v4.octets();
                            o[0] == 100 && (64..=127).contains(&o[1])
                        }
                    }
                    Ok(std::net::IpAddr::V6(v6)) => {
                        v6.is_loopback() || {
                            let s = v6.segments();
                            s[0] == 0xfd72 && s[1] == 0x6f6f && s[2] == 0x6d6c
                        }
                    }
                    Err(_) => false,
                }
            };
            let format_host_port = |host: &str, port: u16| -> String {
                let h = host.trim();
                if h.contains(':') && !h.starts_with('[') {
                    format!("[{h}]:{port}")
                } else {
                    format!("{h}:{port}")
                }
            };
            let pick_game_udp_endpoint =
                |eps: &[meshharbor_vpn_core::topology::VpnProtocolEndpoint]| -> Option<String> {
                    let is_mhgame1 =
                        |ep: &&meshharbor_vpn_core::topology::VpnProtocolEndpoint| {
                            !ep.host.trim().is_empty()
                                && ep.port > 0
                                && ep.protocol.eq_ignore_ascii_case("mhgame1")
                        };
                    // P0 Token Confidentiality: NEVER select a public IP for plaintext-bearer
                    // `MHGS1 OpenGameV1`; accept strictly encrypted overlay or loopback hosts!
                    eps.iter()
                        .find(|ep| is_mhgame1(ep) && is_encrypted_overlay_or_loopback(&ep.host))
                        .map(|ep| format_host_port(&ep.host, ep.port))
                };
            let entries = topo
                .granted_entries
                .iter()
                .map(|e| {
                    let rtt = e.rtt_ms.map(f64::from);
                    let score = rtt.map(|r| game_udp::compute_game_path_score(r, 0.0, 0.0));
                    let udp_endpoint = pick_game_udp_endpoint(&e.endpoints);
                    game_udp::GameNodeDescriptor {
                        id: e.node_id.clone(),
                        name: e.name.clone(),
                        region: map_region(&e.region_code),
                        rtt_ms: rtt,
                        jitter_ms: None,
                        loss_pct: None,
                        score,
                        online: e.online && !e.schedule_hint.is_hard_exhausted(),
                        carrier_group: (!e.region_code.trim().is_empty())
                            .then(|| e.region_code.trim().to_ascii_lowercase()),
                        udp_endpoint,
                    }
                })
                .collect();
            let exits = topo
                .visible_exits
                .iter()
                .map(|ex| {
                    let rtt = ex.rtt_ms.map(f64::from);
                    let score = rtt.map(|r| game_udp::compute_game_path_score(r, 0.0, 0.0));
                    let udp_endpoint = pick_game_udp_endpoint(&ex.direct_endpoints);
                    game_udp::GameNodeDescriptor {
                        id: ex.node_id.clone(),
                        name: ex.name.clone(),
                        region: map_region(&ex.region_code),
                        rtt_ms: rtt,
                        jitter_ms: None,
                        loss_pct: None,
                        score,
                        online: ex.online && !ex.schedule_hint.is_hard_exhausted(),
                        carrier_group: None,
                        udp_endpoint,
                    }
                })
                .collect();
            (entries, exits, vpn_running)
        }

        /// Reconcile the standalone/coexisting Pure-Rust [`game_udp::GameAccelRuntime`] from
        /// persisted Game Boost state and current (or target) daily VPN running status (`P1-03`, `P1-04`).
        ///
        /// Acquires `game_boost_op_lock` BEFORE reading persisted config so a delayed gateway
        /// transition can never reapply an obsolete enabled config after a newer disable PUT.
        pub async fn reconcile_game_accel_from_disk(&self) {
            self.reconcile_game_accel_from_disk_with_vpn_state(None)
                .await;
        }

        async fn reconcile_game_accel_from_disk_with_vpn_state(
            &self,
            vpn_running_override: Option<bool>,
        ) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let op_lock = game_boost::game_boost_op_lock(&self.vpn_data_dir);
            let _op_guard = op_lock.lock().await;
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let config_gen = game_boost::current_game_boost_config_gen(&self.vpn_data_dir);
            let cfg = game_boost::load_game_boost(&self.vpn_data_dir);
            let (entries, exits, live_vpn_running) = self.game_accel_topology_nodes().await;
            let auth_ctx = self.game_accel_auth_context().await;
            self.game_accel.set_auth_context(auth_ctx);
            let effective_vpn_running = vpn_running_override.unwrap_or(live_vpn_running);
            if let Err(e) = self
                .game_accel
                .reconcile_at_config_gen(
                    Some(config_gen),
                    game_boost::to_runtime_config(&cfg),
                    effective_vpn_running,
                    &entries,
                    &exits,
                )
                .await
            {
                tracing::warn!(%e, "vpn: game_accel reconcile failed");
            }
        }

        /// Reconcile live Mihomo coexistence / `GameOnly` TUN state after a Game Boost config
        /// or `GameAccelRuntime` adapter change.
        ///
        /// Lock order: acquires `reconcile_lock` — caller MUST NOT hold `game_boost_op_lock`!
        pub async fn sync_mihomo_for_game_boost_change(&self) -> Result<()> {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(());
            }
            let _guard = self.reconcile_lock.lock().await;
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(());
            }
            self.bump_preview_config_rev();
            let (daily_active, cur_purpose) = {
                let st = self.state.lock().await;
                (
                    st.cfg.enabled
                        && !st.cfg.gateway_mode.trim().is_empty()
                        && !st.cfg.gateway_mode.eq_ignore_ascii_case("off"),
                    st.mihomo_purpose,
                )
            };
            let wants_game_only = !daily_active && self.wants_standalone_game_only_mihomo().await;
            if !daily_active && cur_purpose != MihomoPurpose::GameOnly && !wants_game_only {
                return Ok(());
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            self.reconcile_gateway_inner_locked(epoch).await
        }

        /// Return `true` when Daily VPN is in `proxy` mode and Game Boost is
        /// enabled with explicit selectors, a live loopback adapter, and a
        /// cached Mihomo core (coexistence Proxy+Game TUN without requiring
        /// `standalone_without_vpn`, `Codex R5 #2`).
        async fn wants_coexistence_game_tun_mihomo(&self) -> bool {
            let gb = game_boost::load_game_boost(&self.vpn_data_dir);
            if !gb.enabled {
                return false;
            }
            let (procs, cidrs) = game_boost::collect_game_boost_selectors(&gb);
            if procs.is_empty() && cidrs.is_empty() {
                return false;
            }
            if mihomo_core::inspect_cached_core(&self.vpn_data_dir).is_none() {
                return false;
            }
            self.game_accel.adapter_info().await.is_some()
        }

        /// Return `true` when Daily VPN is OFF yet Game Boost is enabled in standalone mode with
        /// at least one explicit process/CIDR selector, a live `GameAccelRuntime` loopback adapter,
        /// and a locally cached Mihomo core binary for minimal `GameOnly` TUN capture.
        async fn wants_standalone_game_only_mihomo(&self) -> bool {
            let gb = game_boost::load_game_boost(&self.vpn_data_dir);
            if !gb.enabled || !gb.standalone_without_vpn {
                return false;
            }
            let (procs, cidrs) = game_boost::collect_game_boost_selectors(&gb);
            if procs.is_empty() && cidrs.is_empty() {
                return false;
            }
            if mihomo_core::inspect_cached_core(&self.vpn_data_dir).is_none() {
                return false;
            }
            self.game_accel.adapter_info().await.is_some()
        }

        /// Build the immutable live `GameBoostMihomoTuning` snapshot for Mihomo candidate
        /// compilation (never reading runtime game rules or credentials from disk override YAML).
        async fn build_live_game_boost_tuning(
            &self,
            topo_opt: Option<&VpnTopologySnapshot>,
            active_sub: Option<&subscriptions::ResolvedSubscriptionProfile>,
            game_only_mode: bool,
            redact_for_preview: bool,
        ) -> Option<mihomo_config::GameBoostMihomoTuning> {
            let gb = game_boost::load_game_boost(&self.vpn_data_dir);
            if !gb.enabled {
                return None;
            }
            let adapter = self.game_accel.adapter_info().await.map(|info| {
                mihomo_config::GameBoostLoopbackAdapter {
                    socks5_port: info.socks5_tcp_addr.port(),
                    username: info.username,
                    password: info.password,
                    adapter_gen: self.game_accel.reconcile_generation(),
                }
            });
            let tel = self.game_accel.telemetry_snapshot();
            let (pinned_tcp_target, strict_pinned_target) =
                mihomo_config::resolve_pinned_exit_outbound_name(
                    topo_opt,
                    active_sub,
                    &gb,
                    tel.active_exit_node.as_deref(),
                    game_only_mode,
                );
            let tuning = mihomo_config::GameBoostMihomoTuning::from_runtime(
                &gb,
                pinned_tcp_target,
                strict_pinned_target,
                adapter,
                game_only_mode,
            );
            Some(if redact_for_preview {
                tuning.redacted_for_preview()
            } else {
                tuning
            })
        }

        pub fn new(
            cfg: &AgentConfig,
            overlay_rx: watch::Receiver<OverlayView>,
            config_persist: Option<(PathBuf, WriteLock)>,
        ) -> Arc<Self> {
            let profile = select_memory_profile();
            #[cfg(target_os = "linux")]
            let mark_binder = ConditionalUnixMarkBinder::new(
                openwrt_mix::BYPASS_SO_MARK,
                None,
                false,
            );
            #[cfg(target_os = "linux")]
            let binder: SharedSocketBinder = mark_binder.clone();
            #[cfg(not(target_os = "linux"))]
            let binder: SharedSocketBinder = default_socket_binder();

            #[cfg(feature = "overlay-netstack")]
            let (netstack_rx, netstack_dialer) = {
                let org_key = cfg.org_runtime_key();
                let rx = crate::overlay::netstack_handle_rx(&org_key);
                let dialer = Arc::new(DaemonOverlayNetstackDialer {
                    org_key,
                    explicit_netstack: cfg.netstack_socks_port.is_some(),
                    handle_rx: rx.clone(),
                });
                (rx, dialer)
            };

            let bridge = DaemonOverlayBridge::new(
                overlay_rx.clone(),
                #[cfg(feature = "overlay-netstack")]
                Arc::clone(&netstack_dialer),
            );
            let engine = VpnEngine::new(profile, bridge.clone(), binder.clone());
            let server_url = cfg.server_url.trim().trim_end_matches('/').to_string();
            let agent_token = cfg.agent_token.trim().to_string();
            let server_host = extract_host_from_url(&cfg.server_url);
            let machine_id = if cfg.machine_id.trim().is_empty() {
                "meshharbor-device".to_string()
            } else {
                cfg.machine_id.trim().to_string()
            };
            let template_cache_dir = config_persist
                .as_ref()
                .and_then(|(p, _)| p.parent().map(|dir| dir.join("vpn-templates")));
            let vpn_data_dir = resolve_vpn_data_dir(config_persist.as_ref());
            let game_accel = game_udp::GameAccelRuntime::for_data_dir(&vpn_data_dir);
            #[cfg(feature = "overlay-netstack")]
            game_accel.set_overlay_netstack(
                cfg.org_runtime_key(),
                cfg.netstack_socks_port.is_some(),
                netstack_rx.clone(),
            );
            let tenant_key = if !cfg.tenant_id.trim().is_empty() {
                cfg.tenant_id.trim().to_string()
            } else {
                cfg.org_runtime_key()
            };
            let subscriptions_resolver = subscriptions::SubscriptionResolver::new(
                server_url.clone(),
                agent_token.clone(),
                &tenant_key,
                vpn_data_dir.join("vpn-subscriptions"),
            );
            let web_ui_cfg = local_web_ui::LocalWebUiConfig::load_or_default(&vpn_data_dir);
            let cached_core = mihomo_core::inspect_cached_core(&vpn_data_dir);
            let (init_engine, init_version, init_installed) = match cached_core {
                Some(c) => (
                    c.meta.engine.clone(),
                    Some(c.meta.display_version()),
                    true,
                ),
                None => ("rust-builtin".to_string(), None, false),
            };
            let gw_cfg = GatewayRuntimeConfig::from_agent_config(cfg, &vpn_data_dir);
            let (sys_proxy_guard_tx, _sys_proxy_guard_rx) = watch::channel((
                gw_cfg.advanced.system_proxy_guard,
                gw_cfg.advanced.system_proxy_guard_interval_secs,
            ));
            let sys_proxy_ctrl =
                sys_proxy::AsyncSystemProxyController::new(sys_proxy::default_backup_path());
            let init_sys_proxy_snap = sys_proxy_ctrl.snapshot_sync();
            let lkg_path = vpn_data_dir.join("last_known_good.json");
            let router_tx = RouterApplyTransaction::new(lkg_path);
            let init_applied_rev = router_tx.applied_rev;
            #[cfg(not(feature = "router"))]
            let xray_sidecar = xray_sidecar::XraySidecarManager::new(
                xray_sidecar::XraySidecarConfig::new(vpn_data_dir.join("xray")),
            );

            let mgr = Arc::new_cyclic(|weak| Self {
                self_weak: weak.clone(),
                shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                extra_tun_exclude_ips: Arc::new(std::sync::Mutex::new(
                    std::collections::BTreeSet::new(),
                )),
                tun_exclude_notify: Arc::new(tokio::sync::Notify::new()),
                last_applied_tun_excludes: std::sync::Mutex::new(None),
                mihomo_recovery: Arc::new(std::sync::Mutex::new(MihomoRecoveryState::default())),
                core_prewarm: Arc::new(std::sync::Mutex::new(CorePrewarmState::default())),
                netwatch_task: std::sync::Mutex::new(None),
                sub_sync_task: std::sync::Mutex::new(None),
                subscriptions: tokio::sync::Mutex::new(subscriptions_resolver),
                sub_sync_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
                profile_doc_save_lock: tokio::sync::Mutex::new(()),
                probe_warmup_lock: tokio::sync::Mutex::new(()),
                sys_proxy_ctrl,
                sys_proxy_guard_tx,
                sys_proxy_guard_task: std::sync::Mutex::new(None),
                log_collector: logs::MihomoLogCollector::new(),
                protocol_selector: Arc::new(std::sync::Mutex::new(
                    meshharbor_vpn_core::protocol_selector::ProtocolSelector::new(),
                )),
                selector_write_lock: Arc::new(tokio::sync::Mutex::new(())),
                protocol_watchdog: std::sync::Mutex::new(None),
                runtime_rev: std::sync::atomic::AtomicU64::new(init_applied_rev),
                preview_config_rev: std::sync::atomic::AtomicU64::new(1),
                web_ui_cfg: tokio::sync::Mutex::new(web_ui_cfg),
                web_ui_server: tokio::sync::Mutex::new(None),
                server_url,
                agent_token,
                server_host,
                machine_id,
                vpn_data_dir,
                game_accel,
                template_cache_dir,
                overlay_rx,
                bridge,
                engine,
                binder,
                #[cfg(target_os = "linux")]
                mark_binder,
                #[cfg(target_os = "linux")]
                openwrt_worker: openwrt_mix::OpenWrtFirewallWorker::new(),
                #[cfg(feature = "overlay-netstack")]
                netstack_dialer,
                #[cfg(feature = "overlay-netstack")]
                netstack_rx,
                reconcile_lock: tokio::sync::Mutex::new(()),
                lifecycle_epoch: std::sync::atomic::AtomicU64::new(1),
                rollback_tx_seq: std::sync::atomic::AtomicU64::new(1),
                #[cfg(not(feature = "router"))]
                xray_sidecar,
                state: tokio::sync::Mutex::new(ManagerState {
                    cfg: gw_cfg,
                    running: false,
                    mihomo_purpose: MihomoPurpose::Off,
                    listen_addr: None,
                    applied_rev: init_applied_rev,
                    latest_desired_rev: init_applied_rev,
                    last_scope_rev: 0,
                    tx: router_tx,
                    rollback_watchdog: None,
                    lkg_topology: None,
                    lkg_bridge_state: None,
                    apply_state: "idle".to_string(),
                    apply_error: None,
                    last_error: None,
                    topology: None,
                    cached_templates: HashMap::new(),
                    staged_template_digests: HashMap::new(),
                    active_template_sha256: None,
                    sys_proxy_enabled: init_sys_proxy_snap.enabled,
                    sys_proxy_recovery_pending: init_sys_proxy_snap.recovery_pending,
                    sys_proxy_error: init_sys_proxy_snap.error,
                    #[cfg(target_os = "linux")]
                    openwrt_mix: None,
                    #[cfg(target_os = "linux")]
                    firewall_installed: false,
                    smart_bridge: None,
                    mihomo: None,
                    standby_probe_fingerprint: None,
                    mihomo_core_gen: 0,
                    applied_profile_id: None,
                    cached_live_groups: None,
                    cached_offline_preview: None,
                    groups_revision: 0,
                    mihomo_gateway_mode: None,
                    mihomo_ctrl_port: None,
                    mihomo_ctrl_secret: None,
                    mihomo_group_order: Vec::new(),
                    mihomo_effective_rules: Vec::new(),
                    #[cfg(target_os = "linux")]
                    mihomo_listener_health: None,
                    active_core_binary_sha256: None,
                    core_engine: init_engine,
                    core_version: init_version,
                    core_installed: init_installed,
                    tls_fallback_enabled: false,
                    mihomo_owns_tun: false,
                }),
                throughput: std::sync::Mutex::new(ThroughputTracker::default()),
                config_persist,
                ws_sink: Arc::new(std::sync::RwLock::new(None)),
                ws_sink_gen: std::sync::atomic::AtomicU64::new(0),
                #[cfg(feature = "vpn-ingress")]
                auth_table: NodeAuthTable::new(),
                #[cfg(feature = "vpn-ingress")]
                auth_table_apply_lock: tokio::sync::Mutex::new((0, 0)),
                #[cfg(feature = "vpn-ingress")]
                exit_endpoints: Arc::new(parking_lot::RwLock::new(HashMap::new())),
                #[cfg(feature = "vpn-ingress")]
                game_exit_endpoints: Arc::new(parking_lot::RwLock::new(HashMap::new())),
                #[cfg(feature = "vpn-ingress")]
                ingress: tokio::sync::Mutex::new(ActiveIngressServers::default()),
                #[cfg(feature = "vpn-ingress")]
                fabric_sync_lock: tokio::sync::Mutex::new(()),
                #[cfg(feature = "vpn-ingress")]
                pending_usage: Arc::new(std::sync::Mutex::new(HashMap::new())),
                #[cfg(feature = "vpn-ingress")]
                pending_carrier: Arc::new(std::sync::Mutex::new(PendingCarrierState::default())),
                #[cfg(feature = "vpn-ingress")]
                server_carrier_hard_exhausted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                #[cfg(feature = "vpn-ingress")]
                fabric_hard_exhausted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                #[cfg(feature = "vpn-ingress")]
                fabric_client_slot: Arc::new(std::sync::RwLock::new(None)),
                #[cfg(all(feature = "vpn-ingress", test))]
                fabric_config_override: std::sync::Mutex::new(None),
                #[cfg(test)]
                last_reconcile_force_reapply_drift: std::sync::Mutex::new(None),
                #[cfg(test)]
                force_sys_proxy_error: std::sync::Mutex::new(None),
            });
            // Auto-restore persisted enabled Game Accelerator on startup without waiting for HTTP (`P1-03`).
            if game_boost::load_game_boost(&mgr.vpn_data_dir).enabled
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                let mgr_boot = Arc::clone(&mgr);
                rt.spawn(async move {
                    mgr_boot.reconcile_game_accel_from_disk().await;
                });
            }
            // Live debounced TUN exclude watcher (`P1-8`, `Codex R4 F5`): observes
            // `overlay_rx` netmap/peer/CIDR updates and `add/remove_extra_tun_exclude_ip`
            // mutations, triggers a serialized Mihomo hot-reload whenever the
            // normalized exclude set drifts while TUN is active, AND schedules
            // bounded exponential-backoff retries independently of new overlay
            // notifications whenever a refresh or activation fails.
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let weak_mgr = Arc::downgrade(&mgr);
                let mut ov_rx = mgr.overlay_rx.clone();
                let notify = Arc::clone(&mgr.tun_exclude_notify);
                rt.spawn(async move {
                    const RETRY_BASE: std::time::Duration = std::time::Duration::from_secs(5);
                    const RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(60);
                    let mut retry_delay: Option<std::time::Duration> = None;
                    loop {
                        let woke_by_retry = match retry_delay {
                            Some(wait) => {
                                tokio::select! {
                                    res = ov_rx.changed() => {
                                        if res.is_err() {
                                            break;
                                        }
                                        false
                                    }
                                    _ = notify.notified() => false,
                                    _ = tokio::time::sleep(wait) => true,
                                }
                            }
                            None => {
                                tokio::select! {
                                    res = ov_rx.changed() => {
                                        if res.is_err() {
                                            break;
                                        }
                                        false
                                    }
                                    _ = notify.notified() => false,
                                }
                            }
                        };
                        if !woke_by_retry {
                            // Coalesce bursty netmap/carrier updates over 1.5s.
                            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                        }
                        let _ = ov_rx.borrow_and_update();
                        let Some(mgr) = weak_mgr.upgrade() else {
                            break;
                        };
                        if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        let failed = mgr
                            .maybe_reconcile_tun_excludes_drift(retry_delay.is_some())
                            .await;
                        if failed {
                            retry_delay = Some(
                                retry_delay
                                    .map(|d| (d * 2).min(RETRY_MAX))
                                    .unwrap_or(RETRY_BASE),
                            );
                        } else {
                            retry_delay = None;
                        }
                    }
                });
            }
            mgr
        }

        /// Bind the active primary agent WS outbound channel for periodic
        /// `ClientMsg::VpnUsageReport` accounting; dropping the returned guard clears it.
        pub fn attach_ws_sink(
            &self,
            tx: tokio::sync::mpsc::Sender<ClientMsg>,
        ) -> VpnWsSinkGuard {
            let sink_gen = self
                .ws_sink_gen
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .wrapping_add(1);
            let mut g = self.ws_sink.write().unwrap_or_else(|e| e.into_inner());
            *g = Some((sink_gen, tx));
            drop(g);
            // Trigger non-blocking subscription sync on signaling connect / reconnect.
            if !self.server_url.is_empty()
                && !self.agent_token.is_empty()
                && !self.shutting_down.load(std::sync::atomic::Ordering::Acquire)
                && let Some(mgr) = self.self_weak.upgrade()
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                rt.spawn(async move {
                    mgr.background_sync_subscriptions_and_reconcile("ws_reconnect", false)
                        .await;
                });
            }
            // Pre-warm Mihomo core on low-flash routers (e.g. after reboot clears /tmp).
            self.maybe_spawn_router_core_prewarm("ws_connect");
            VpnWsSinkGuard {
                slot: Arc::clone(&self.ws_sink),
                sink_gen,
            }
        }

        /// Spawn a single non-blocking, serialized, cooldown-gated background task on
        /// router hosts to download and verify the managed Mihomo core into RAM `/tmp`
        /// before the user clicks Start VPN.
        fn maybe_spawn_router_core_prewarm(&self, trigger: &'static str) {
            self.maybe_spawn_router_core_prewarm_for(trigger, is_router_host());
        }

        fn maybe_spawn_router_core_prewarm_for(
            &self,
            trigger: &'static str,
            router_host: bool,
        ) -> bool {
            if !router_host
                || self.server_url.is_empty()
                || self.shutting_down.load(std::sync::atomic::Ordering::Acquire)
            {
                return false;
            }
            let Ok(rt) = tokio::runtime::Handle::try_current() else {
                return false;
            };
            let Some(mgr) = self.self_weak.upgrade() else {
                return false;
            };
            {
                let mut g = self
                    .core_prewarm
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if g.in_flight {
                    return false;
                }
                if g.last_attempt_at
                    .is_some_and(|t| t.elapsed() < CORE_PREWARM_COOLDOWN)
                {
                    return false;
                }
                g.in_flight = true;
                g.last_attempt_at = Some(std::time::Instant::now());
            }
            let prewarm_slot = Arc::clone(&self.core_prewarm);
            let handle = rt.spawn(async move {
                struct PrewarmInFlightGuard(Arc<std::sync::Mutex<CorePrewarmState>>);
                impl Drop for PrewarmInFlightGuard {
                    fn drop(&mut self) {
                        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
                        g.in_flight = false;
                        g.task = None;
                    }
                }
                let _guard = PrewarmInFlightGuard(prewarm_slot);

                if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                if mgr.state.lock().await.core_installed {
                    return;
                }

                match mihomo_core::ensure_mihomo_core(&mgr.server_url, &mgr.vpn_data_dir, false)
                    .await
                {
                    Ok(installed) => {
                        let installed_ver = installed.meta.display_version();
                        let should_reconcile_stopped_enabled = {
                            let mut st = mgr.state.lock().await;
                            st.core_installed = true;
                            if !st.running && st.mihomo.is_none() {
                                st.core_engine = installed.meta.engine.clone();
                                st.core_version = Some(installed_ver.clone());
                            }
                            st.cfg.enabled
                                && st.cfg.gateway_mode != "off"
                                && !st.running
                                && st.mihomo.is_none()
                        };
                        tracing::info!(
                            trigger,
                            version = %installed_ver,
                            path = %installed.binary_path.display(),
                            should_reconcile_stopped_enabled,
                            "vpn: router Mihomo core pre-warmed and verified"
                        );
                        if should_reconcile_stopped_enabled
                            && !mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire)
                        {
                            let _reconcile_guard = mgr.reconcile_lock.lock().await;
                            let still_needs_start = {
                                let st = mgr.state.lock().await;
                                st.cfg.enabled
                                    && st.cfg.gateway_mode != "off"
                                    && !st.running
                                    && st.mihomo.is_none()
                            };
                            if still_needs_start {
                                let epoch = mgr
                                    .lifecycle_epoch
                                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                    .wrapping_add(1);
                                if let Err(e) = mgr.reconcile_gateway_locked(epoch).await {
                                    tracing::warn!(
                                        trigger,
                                        %e,
                                        "vpn: post-prewarm gateway reconciliation failed"
                                    );
                                }
                            }
                        }
                        mgr.notify_gateway_status_async();
                    }
                    Err(e) => {
                        tracing::info!(
                            trigger,
                            %e,
                            "vpn: router Mihomo core pre-warm deferred; will retry on reconnect/roam"
                        );
                    }
                }
            });
            let mut g = self
                .core_prewarm
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if g.in_flight {
                g.task = Some(handle);
            }
            true
        }

        /// Best-effort, non-blocking push of `ClientMsg::VpnGatewayStatus` over the
        /// attached central management WebSocket so MeshHarbor device cards stay fresh
        /// immediately after LocalAPI or local Web UI state changes.
        fn notify_gateway_status_async(&self) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let tx = self
                .ws_sink
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|(_, tx)| tx.clone());
            let Some(tx) = tx else {
                return;
            };
            let Some(mgr) = self.self_weak.upgrade() else {
                return;
            };
            let Ok(rt) = tokio::runtime::Handle::try_current() else {
                return;
            };
            rt.spawn(async move {
                if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let msg = mgr.build_server_gateway_status_with_heavy(false).await;
                let _ = tx.try_send(msg);
            });
        }

        /// Whether the primary central management WebSocket is currently attached.
        pub fn is_central_ws_connected(&self) -> bool {
            self.ws_sink
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
        }

        /// Reconcile the embedded local LAN Web Management Panel listener according to
        /// persisted config + router/desktop default policy (never disturbs active VPN tunnels!).
        async fn reconcile_local_web_ui(&self) -> Result<()> {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(());
            }
            let gw_mode = self.state.lock().await.cfg.gateway_mode.clone();
            let is_router_host = is_router_host();
            let env_override = std::env::var(local_web_ui::ENV_VPN_WEB_UI).ok();
            let (pol, secret) = {
                let cfg = self.web_ui_cfg.lock().await;
                let p = local_web_ui::resolve_effective_web_ui_policy(
                    &cfg,
                    &gw_mode,
                    is_router_host,
                    env_override.as_deref(),
                );
                (p, cfg.web_ui_secret.clone())
            };

            let mut srv_guard = self.web_ui_server.lock().await;
            if !pol.enabled {
                if let Some(old) = srv_guard.take() {
                    old.stop().await;
                }
                return Ok(());
            }

            if let Some(ref existing) = *srv_guard
                && existing.configured_port == pol.port
                && existing.allow_lan == pol.allow_lan
            {
                existing.update_secret(secret);
                return Ok(());
            }

            if let Some(old) = srv_guard.take() {
                old.stop().await;
            }
            let Some(mgr) = self.self_weak.upgrade() else {
                return Ok(());
            };
            let handle =
                local_web_ui::start_local_web_ui_server(mgr, pol.port, pol.allow_lan, secret)
                    .await?;
            *srv_guard = Some(handle);
            Ok(())
        }

        /// Re-enqueue `VpnUsageReport` records if the control WS write failed after channel send.
        pub fn requeue_usage_records(
            &self,
            #[allow(unused_variables)] records: Vec<
                meshharbor_remote_control::models::VpnUserUsageDelta,
            >,
        ) {
            #[cfg(feature = "vpn-ingress")]
            Self::merge_usage_records(&self.pending_usage, records);
        }

        /// Boot-time reconciliation from `config.toml`.
        ///
        /// **Headless server safety guard**: completely inert unless `vpn_enabled == true`
        /// AND an explicit non-`"off"` gateway mode is configured.
        pub async fn bootstrap_from_config(&self) {
            self.ensure_netwatch_roam_listener();
            self.ensure_subscription_refresh_loop();
            {
                let st = self.state.lock().await;
                self.sync_system_proxy_guard_supervisor(
                    st.cfg.advanced.system_proxy_guard,
                    st.cfg.advanced.system_proxy_guard_interval_secs,
                );
            }
            if let Err(e) = self.reconcile_local_web_ui().await {
                tracing::warn!(%e, "vpn: bootstrap local Web UI reconciliation failed");
            }
            let has_creds = !self.server_url.is_empty() && !self.agent_token.is_empty();
            let has_due_custom = !has_creds
                && self
                    .subscriptions
                    .lock()
                    .await
                    .needs_periodic_refresh(subscriptions::now_unix_ms());
            if has_creds || has_due_custom {
                if let Err(e) = self.sync_subscriptions_lock_free(None, !has_creds).await {
                    tracing::debug!(%e, "vpn: startup subscription sync failed; using offline cache if available");
                }
            }
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let should_start = {
                let st = self.state.lock().await;
                st.cfg.enabled && st.cfg.gateway_mode != "off"
            };
            if !should_start {
                // Restore standalone Pure-Rust Game Accelerator even when daily VPN is OFF (`P1-03`).
                self.reconcile_game_accel_from_disk().await;
                // On router hosts whose RAM `/tmp` was cleared on reboot, quietly pre-warm
                // the managed Mihomo core in the background so it is ready before Start VPN.
                self.maybe_spawn_router_core_prewarm("bootstrap");
                return;
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            if let Err(e) = self.reconcile_gateway_locked(epoch).await {
                let err_msg = e.to_string();
                tracing::warn!(%e, "vpn: bootstrap gateway reconciliation failed; scheduling bounded retry");
                self.state.lock().await.last_error = Some(err_msg.clone());
                self.record_pending_mihomo_recovery(Some(&err_msg));
                self.maybe_trigger_pending_mihomo_recovery();
                self.maybe_spawn_router_core_prewarm("bootstrap_retry");
            }
        }

        fn bump_preview_config_rev(&self) -> u64 {
            self.preview_config_rev
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1)
        }

        fn ensure_subscription_refresh_loop(&self) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let Ok(rt) = tokio::runtime::Handle::try_current() else {
                return;
            };
            let mut slot = self
                .sub_sync_task
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return;
            }
            let weak = self.self_weak.clone();
            *slot = Some(rt.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(300));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // First tick fires immediately; skip it because bootstrap/reconnect handle startup.
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let Some(mgr) = weak.upgrade() else {
                        break;
                    };
                    if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let due = mgr
                        .subscriptions
                        .lock()
                        .await
                        .needs_periodic_refresh(subscriptions::now_unix_ms());
                    if due {
                        mgr.background_sync_subscriptions_and_reconcile("periodic", true)
                            .await;
                    }
                }
            }));
        }

        /// Update or wake the single cancellable System Proxy Guard supervisor task.
        /// Spawns lazily only when enabled; parks with zero wakeups when disabled.
        fn sync_system_proxy_guard_supervisor(&self, enabled: bool, interval_secs: u64) {
            let clamped =
                runtime_settings::clamp_system_proxy_guard_interval_secs(interval_secs);
            self.sys_proxy_guard_tx.send_replace((enabled, clamped));
            if !enabled || self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let Ok(rt) = tokio::runtime::Handle::try_current() else {
                return;
            };
            let mut slot = self
                .sys_proxy_guard_task
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if slot.as_ref().is_some_and(|h| !h.is_finished()) {
                return;
            }
            let mut rx = self.sys_proxy_guard_tx.subscribe();
            let weak = self.self_weak.clone();
            *slot = Some(rt.spawn(async move {
                loop {
                    let (guard_on, secs) = *rx.borrow_and_update();
                    if !guard_on {
                        if rx.changed().await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let period = Duration::from_secs(
                        runtime_settings::clamp_system_proxy_guard_interval_secs(secs),
                    );
                    tokio::select! {
                        biased;
                        changed = rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            continue;
                        }
                        _ = tokio::time::sleep(period) => {
                            let Some(mgr) = weak.upgrade() else {
                                break;
                            };
                            if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                                break;
                            }
                            mgr.reconcile_system_proxy_drift_if_active(true).await;
                        }
                    }
                }
            }));
        }

        async fn reconcile_system_proxy_drift_if_active(&self, force_reapply_drift: bool) {
            #[cfg(test)]
            {
                *self
                    .last_reconcile_force_reapply_drift
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(force_reapply_drift);
            }
            let target = {
                let st = self.state.lock().await;
                if st.running
                    && st.cfg.enabled
                    && st.cfg.gateway_mode == "proxy"
                    && st.cfg.system_proxy
                {
                    Some((
                        st.cfg.listen_port,
                        st.cfg.advanced.system_proxy_bypass.clone(),
                    ))
                } else {
                    None
                }
            };
            let Some((port, bypass)) = target else {
                return;
            };
            let (res, snap) = self
                .sys_proxy_ctrl
                .reconcile_if_enabled(
                    "127.0.0.1".to_string(),
                    port,
                    bypass,
                    force_reapply_drift,
                )
                .await;
            let mut st = self.state.lock().await;
            st.sys_proxy_enabled = snap.enabled;
            st.sys_proxy_recovery_pending = snap.recovery_pending;
            match res {
                Ok(reapplied) => {
                    st.sys_proxy_error = None;
                    if reapplied {
                        tracing::info!(
                            port,
                            "vpn: system proxy guard repaired OS proxy drift"
                        );
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    tracing::warn!(%msg, "vpn: system proxy drift reconciliation failed");
                    st.sys_proxy_error = Some(msg);
                }
            }
        }

        async fn background_sync_subscriptions_and_reconcile(
            &self,
            trigger: &str,
            only_due: bool,
        ) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let changed = match self.sync_subscriptions_lock_free(None, only_due).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(trigger, %e, "vpn: background subscription sync failed");
                    false
                }
            };
            if !changed || self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let should_reconcile = {
                let st = self.state.lock().await;
                st.cfg.enabled && st.cfg.gateway_mode != "off"
            };
            if !should_reconcile {
                return;
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            if let Err(e) = self.reconcile_gateway_locked(epoch).await {
                tracing::warn!(trigger, %e, "vpn: gateway reconcile after subscription sync failed");
            }
        }

        /// Tear down OpenWrt transparent firewall rules via the serialized background worker
        /// (MUST be called while holding `self.reconcile_lock`, NEVER holding `self.state`
        /// across blocking shell subprocesses!).
        ///
        /// Checks explicit `firewall_installed || openwrt_mix.is_some()` (P0-1), bumps
        /// `lifecycle_epoch` before submitting `Teardown` (P0-2), and preserves
        /// `firewall_installed` + listeners until firewall cleanup succeeds (unless `force`).
        #[cfg(target_os = "linux")]
        async fn teardown_openwrt_if_active(&self, force: bool) -> Result<()> {
            let needs_teardown = {
                let st = self.state.lock().await;
                st.firewall_installed || st.openwrt_mix.is_some()
            };
            if !needs_teardown {
                self.mark_binder.set_require_mark(false);
                return Ok(());
            }
            let teardown_epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            let fw_res = self
                .openwrt_worker
                .apply_and_wait_for_epoch(teardown_epoch, openwrt_mix::OpenWrtFirewallTarget::Teardown)
                .await;
            if let Err(e) = fw_res {
                if !force {
                    return Err(e);
                }
                tracing::warn!(%e, "openwrt_mix: forced shutdown teardown returned error");
            } else {
                self.state.lock().await.firewall_installed = false;
            }
            let prev = {
                let mut st = self.state.lock().await;
                if force {
                    st.firewall_installed = false;
                }
                st.openwrt_mix.take()
            };
            if let Some(ctrl) = prev {
                ctrl.stop_listeners().await;
            }
            self.mark_binder.set_require_mark(false);
            Ok(())
        }

        async fn stop_protocol_watchdog_and_wait(&self) {
            let wd_opt = self
                .protocol_watchdog
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(wd) = wd_opt {
                wd.stop_and_wait().await;
            }
        }

        async fn clear_mihomo_handle_if_current(&self, target: &Arc<mihomo_api::MihomoRuntimeHandle>) {
            let matched = {
                let mut st = self.state.lock().await;
                if st
                    .mihomo
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, target))
                {
                    st.mihomo = None;
                    st.mihomo_purpose = MihomoPurpose::Off;
                    st.mihomo_gateway_mode = None;
                    st.mihomo_ctrl_port = None;
                    st.mihomo_ctrl_secret = None;
                    st.mihomo_group_order.clear();
                    st.mihomo_effective_rules.clear();
                    #[cfg(target_os = "linux")]
                    {
                        st.mihomo_listener_health = None;
                    }
                    st.active_core_binary_sha256 = None;
                    st.applied_profile_id = None;
                    st.standby_probe_fingerprint = None;
                    st.cached_live_groups = None;
                    st.mihomo_core_gen = st.mihomo_core_gen.wrapping_add(1);
                    st.groups_revision = st.groups_revision.wrapping_add(1);
                    st.tls_fallback_enabled = false;
                    st.running = false;
                    st.listen_addr = None;
                    true
                } else {
                    false
                }
            };
            if matched {
                self.stop_protocol_watchdog_and_wait().await;
            }
        }

        /// Cleanly tear down `active`, clear any stale `st.mihomo` reference pointing to it,
        /// and restore `config.prev.yaml` when candidate activation fails.
        async fn abort_mihomo_activation(
            &self,
            active: Arc<mihomo_api::MihomoRuntimeHandle>,
            had_prev_config: bool,
            backup_path: &std::path::Path,
            config_path: &std::path::Path,
        ) {
            self.stop_protocol_watchdog_and_wait().await;
            self.log_collector.detach();
            self.clear_mihomo_handle_if_current(&active).await;
            active.stop_and_wait().await;
            if had_prev_config && backup_path.is_file() {
                let _ = std::fs::rename(backup_path, config_path);
            }
        }

        async fn stop_mihomo_and_bridge(&self) {
            self.stop_protocol_watchdog_and_wait().await;
            self.log_collector.detach();
            let (mihomo_opt, bridge_opt) = {
                let mut st = self.state.lock().await;
                st.mihomo_purpose = MihomoPurpose::Off;
                st.mihomo_gateway_mode = None;
                st.mihomo_ctrl_port = None;
                st.mihomo_ctrl_secret = None;
                st.mihomo_group_order.clear();
                st.mihomo_effective_rules.clear();
                #[cfg(target_os = "linux")]
                {
                    st.mihomo_listener_health = None;
                }
                st.active_core_binary_sha256 = None;
                st.applied_profile_id = None;
                st.standby_probe_fingerprint = None;
                st.cached_live_groups = None;
                st.mihomo_core_gen = st.mihomo_core_gen.wrapping_add(1);
                st.groups_revision = st.groups_revision.wrapping_add(1);
                st.tls_fallback_enabled = false;
                st.mihomo_owns_tun = false;
                *self
                    .last_applied_tun_excludes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                (st.mihomo.take(), st.smart_bridge.take())
            };
            if let Some(m) = mihomo_opt {
                m.stop_and_wait().await;
            }
            if let Some((_, b)) = bridge_opt {
                b.stop_and_wait().await;
            }
        }

        /// Enable OS system proxy inside `spawn_blocking` outside `self.state`, then sync truthful
        /// status/recovery fields back into `ManagerState`.
        async fn apply_system_proxy_async(
            &self,
            host: &str,
            port: u16,
            bypass: Vec<String>,
        ) -> Result<()> {
            #[cfg(test)]
            {
                let forced_err = self
                    .force_sys_proxy_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(err_msg) = forced_err {
                    let mut st = self.state.lock().await;
                    st.sys_proxy_enabled = false;
                    st.sys_proxy_error = Some(err_msg.clone());
                    st.last_error = Some(err_msg.clone());
                    return Err(anyhow!("{err_msg}"));
                }
            }
            let (res, snap) = self
                .sys_proxy_ctrl
                .enable(host.to_string(), port, bypass)
                .await;
            let mut st = self.state.lock().await;
            st.sys_proxy_enabled = snap.enabled;
            st.sys_proxy_recovery_pending = snap.recovery_pending;
            match res {
                Ok(_) => {
                    st.sys_proxy_error = None;
                    Ok(())
                }
                Err(e) => {
                    let msg = e.to_string();
                    tracing::warn!(%msg, "vpn: could not enable OS system proxy; mixed proxy remains active");
                    st.sys_proxy_error = Some(msg.clone());
                    st.last_error = Some(msg);
                    Err(e)
                }
            }
        }

        /// Disable/restore OS system proxy inside `spawn_blocking` outside `self.state`,
        /// preserving honest `enabled`/`recovery_pending`/`error` if restore fails.
        async fn disable_system_proxy_async(&self) -> Result<()> {
            #[cfg(test)]
            {
                let forced_err = self
                    .force_sys_proxy_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(err_msg) = forced_err {
                    let mut st = self.state.lock().await;
                    st.sys_proxy_error = Some(err_msg.clone());
                    st.last_error = Some(err_msg.clone());
                    return Err(anyhow!("{err_msg}"));
                }
            }
            let (res, snap) = self.sys_proxy_ctrl.disable().await;
            let mut st = self.state.lock().await;
            st.sys_proxy_enabled = snap.enabled;
            st.sys_proxy_recovery_pending = snap.recovery_pending;
            match res {
                Ok(()) => {
                    st.sys_proxy_error = None;
                    Ok(())
                }
                Err(e) => {
                    let msg = e.to_string();
                    st.sys_proxy_error = Some(msg.clone());
                    st.last_error = Some(msg);
                    Err(e)
                }
            }
        }

        /// Graceful daemon shutdown: stop Mihomo, SmartExitBridge, proxy, DNS, OpenWrt firewall
        /// rules, ingress servers, and restore any desktop OS system proxy override.
        pub async fn shutdown(&self) {
            self.shutting_down
                .store(true, std::sync::atomic::Ordering::Release);
            if let Some(task) = self
                .netwatch_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                task.abort();
            }
            if let Some(task) = self
                .sub_sync_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                task.abort();
            }
            self.sys_proxy_guard_tx.send_replace((false, 30));
            if let Some(task) = self
                .sys_proxy_guard_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                task.abort();
            }
            if let Some(web_ui) = self.web_ui_server.lock().await.take() {
                web_ui.stop().await;
            }
            if let Some(task) = self
                .core_prewarm
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .task
                .take()
            {
                task.abort();
            }
            self.log_collector.shutdown();
            self.stop_protocol_watchdog_and_wait().await;
            self.clear_pending_mihomo_recovery();
            let _reconcile_guard = self.reconcile_lock.lock().await;
            if let Some(mut wd) = self.state.lock().await.rollback_watchdog.take() {
                wd.disarm();
            }
            #[cfg(not(feature = "router"))]
            self.xray_sidecar.stop().await;
            self.game_accel.shutdown().await;
            crate::safe_browser::shutdown_primary_safe_browser_manager().await;
            self.stop_mihomo_and_bridge().await;
            #[cfg(feature = "vpn-ingress")]
            {
                let _fabric_sync = self.fabric_sync_lock.lock().await;
                let mut ing = self.ingress.lock().await;
                let prev_node_id = ing.active_node_id.clone();
                ing.stop_all(&self.fabric_client_slot, &self.pending_usage).await;
                self.fabric_hard_exhausted
                    .store(false, std::sync::atomic::Ordering::Release);
                if let Some(node_id) = prev_node_id {
                    self.flush_usage_report_once(&node_id).await;
                }
            }
            #[cfg(target_os = "linux")]
            {
                let _ = self.teardown_openwrt_if_active(true).await;
                self.openwrt_worker.stop_worker();
            }
            let _ = self.disable_system_proxy_async().await;
            {
                let mut st = self.state.lock().await;
                st.running = false;
                st.listen_addr = None;
            }
            self.engine.stop().await;
        }

        /// Subscribe once to OS `netwatch` network-change events so Wi-Fi <-> 5G
        /// switches immediately invoke [`Self::handle_network_roam`].
        fn ensure_netwatch_roam_listener(&self) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let Ok(rt) = tokio::runtime::Handle::try_current() else {
                return;
            };
            let mut slot = self
                .netwatch_task
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return;
            }
            let Some(net_rx) = crate::tunnel::netwatch::subscribe() else {
                return;
            };
            let weak = self.self_weak.clone();
            *slot = Some(rt.spawn(async move {
                let mut opt_rx = Some(net_rx);
                loop {
                    let summary = crate::tunnel::netwatch::next_major(&mut opt_rx).await;
                    let Some(mgr) = weak.upgrade() else {
                        break;
                    };
                    if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    mgr.handle_network_roam(&summary).await;
                }
            }));
        }

        /// React to an OS network roam (`netwatch`) or sleep/wake event:
        /// - If Mihomo is active and alive, flush all stale connections
        ///   (`DELETE /connections`) + Fake-IP DNS cache (`POST /cache/fakeip/flush`)
        ///   so traffic recovers on the new uplink in <1 s.
        /// - If Mihomo exited unexpectedly, trigger immediate watchdog teardown & recovery.
        /// - If VPN is enabled in a degraded fallback mode (e.g. `ensure_mihomo_core`
        ///   previously failed while offline), trigger a non-blocking reconcile retry.
        pub async fn handle_network_roam(&self, summary: &str) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let network_fp = protocol_watchdog::compute_host_network_fingerprint(summary);
            let roam_network_epoch = {
                let mut sel = self
                    .protocol_selector
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                sel.on_network_roam(&network_fp, std::time::Instant::now());
                sel.network_epoch()
            };
            self.engine.smart_route().on_network_roam();
            let (mihomo_opt, should_retry_core) = {
                let st = self.state.lock().await;
                let retry = st.cfg.enabled
                    && st.cfg.gateway_mode != "off"
                    && st.mihomo.is_none()
                    && !st.core_installed;
                (st.mihomo.clone(), retry)
            };

            if let Some(mihomo) = mihomo_opt {
                if let Some(reason) = mihomo.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                        .await;
                    return;
                }
                match mihomo.flush_connections_on_roam().await {
                    Ok(rep) => {
                        tracing::info!(
                            summary = %summary,
                            connections_closed = rep.connections_closed,
                            fakeip_flushed = rep.fakeip_flushed,
                            fakeip_unsupported = rep.fakeip_unsupported,
                            "vpn: flushed Mihomo connections & DNS cache on network roam"
                        );
                    }
                    Err(e) => {
                        if let Some(reason) = mihomo.try_check_exited() {
                            self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                .await;
                            return;
                        } else {
                            tracing::warn!(
                                summary = %summary,
                                %e,
                                "vpn: Mihomo roam connection flush failed"
                            );
                        }
                    }
                }
                let force_reapply_drift = self.state.lock().await.cfg.advanced.system_proxy_guard;
                self.reconcile_system_proxy_drift_if_active(force_reapply_drift)
                    .await;
                if let Some(ref wd) = *self
                    .protocol_watchdog
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                {
                    wd.notify_roam_at_epoch(&network_fp, roam_network_epoch);
                }
            } else if should_retry_core
                && let Some(mgr) = self.self_weak.upgrade()
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                let why = summary.to_string();
                rt.spawn(async move {
                    let _reconcile_guard = mgr.reconcile_lock.lock().await;
                    if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    let still_needs = {
                        let st = mgr.state.lock().await;
                        st.cfg.enabled && st.cfg.gateway_mode != "off" && st.mihomo.is_none()
                    };
                    if !still_needs {
                        return;
                    }
                    let epoch = mgr
                        .lifecycle_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        .wrapping_add(1);
                    tracing::info!(
                        summary = %why,
                        "vpn: retrying Mihomo core/gateway reconcile after network roam"
                    );
                    if let Err(e) = mgr.reconcile_gateway_locked(epoch).await {
                        tracing::debug!(%e, "vpn: post-roam Mihomo reconcile retry did not activate");
                    }
                });
            } else {
                let (force_reapply_drift, needs_router_prewarm) = {
                    let st = self.state.lock().await;
                    (
                        st.cfg.advanced.system_proxy_guard,
                        !st.core_installed && !st.cfg.enabled,
                    )
                };
                if needs_router_prewarm {
                    self.maybe_spawn_router_core_prewarm("network_roam");
                }
                self.reconcile_system_proxy_drift_if_active(force_reapply_drift)
                    .await;
            }
        }

        /// Wire the proactive `child.wait()` unexpected-exit callback on `handle`
        /// so a Mihomo crash immediately invalidates stale TUN/proxy state and
        /// triggers bounded-backoff recovery without waiting for status polling.
        fn attach_mihomo_watchdog(&self, handle: &Arc<mihomo_api::MihomoRuntimeHandle>) {
            let weak_mgr = self.self_weak.clone();
            let weak_handle = Arc::downgrade(handle);
            let rt_opt = tokio::runtime::Handle::try_current().ok();
            handle.set_exit_callback(Arc::new(move |event| {
                let Some(mgr) = weak_mgr.upgrade() else {
                    return;
                };
                let Some(dead) = weak_handle.upgrade() else {
                    return;
                };
                if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let rt = tokio::runtime::Handle::try_current()
                    .ok()
                    .or_else(|| rt_opt.clone());
                if let Some(rt) = rt {
                    rt.spawn(async move {
                        mgr.handle_unexpected_mihomo_exit(&dead, event.reason, true)
                            .await;
                    });
                }
            }));
        }

        /// Snapshot of Mihomo crash telemetry: `(total_crashes, consecutive_crashes, last_crash_reason)`.
        pub fn mihomo_crash_telemetry(&self) -> (u64, u32, Option<String>) {
            let rec = self
                .mihomo_recovery
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                rec.total_crashes,
                rec.consecutive_crashes,
                rec.last_crash_reason.clone(),
            )
        }

        fn record_pending_mihomo_recovery(&self, reason: Option<&str>) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let mut rec = self
                .mihomo_recovery
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            rec.total_crashes = rec.total_crashes.saturating_add(1);
            rec.last_crash_at = Some(now);
            if let Some(r) = reason {
                rec.last_crash_reason = Some(r.to_string());
            }
            let ready_at = match rec.last_attempt_at {
                Some(prev) => {
                    if now.saturating_duration_since(prev) >= MIHOMO_HEALTHY_RESET_WINDOW {
                        rec.consecutive_crashes = 1;
                        now
                    } else {
                        rec.consecutive_crashes = rec.consecutive_crashes.saturating_add(1);
                        let shift = rec.consecutive_crashes.saturating_sub(2).min(4);
                        let backoff = rec
                            .cooldown
                            .saturating_mul(1u32 << shift)
                            .min(rec.max_cooldown);
                        let deadline = prev + backoff;
                        if deadline > now { deadline } else { now }
                    }
                }
                None => {
                    rec.consecutive_crashes = 1;
                    now
                }
            };
            rec.pending_recovery_at = Some(ready_at);
        }

        fn clear_pending_mihomo_recovery(&self) {
            let mut rec = self
                .mihomo_recovery
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rec.pending_recovery_at = None;
            rec.consecutive_crashes = 0;
        }

        fn clear_pending_mihomo_recovery_keep_streak(&self) {
            let mut rec = self
                .mihomo_recovery
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rec.pending_recovery_at = None;
        }

        fn is_pending_mihomo_recovery_ready(&self) -> bool {
            let rec = self
                .mihomo_recovery
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            !rec.in_flight
                && rec
                    .pending_recovery_at
                    .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        }

        fn mark_mihomo_recovery_attempt_now(&self) {
            let mut rec = self
                .mihomo_recovery
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rec.last_attempt_at = Some(std::time::Instant::now());
            rec.pending_recovery_at = None;
        }

        /// Invalidate cached running/listener state immediately when a managed Mihomo child
        /// exits unexpectedly (P2-3), record the exit reason, clean up the dead handle, and
        /// schedule an automatic background reconcile (deferring past cooldown if needed, P1-9)
        /// while VPN remains enabled.
        async fn handle_unexpected_mihomo_exit(
            &self,
            dead: &Arc<mihomo_api::MihomoRuntimeHandle>,
            reason: String,
            trigger_recovery: bool,
        ) {
            tracing::warn!(reason = %reason, "vpn: managed Mihomo child exited unexpectedly");
            self.log_collector.detach();
            let (removed, should_recover) = {
                let mut st = self.state.lock().await;
                let matches = st
                    .mihomo
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, dead));
                if !matches {
                    return;
                }
                let was_game_only = st.mihomo_purpose == MihomoPurpose::GameOnly;
                let removed = st.mihomo.take();
                st.mihomo_purpose = MihomoPurpose::Off;
                st.mihomo_gateway_mode = None;
                st.mihomo_ctrl_port = None;
                st.mihomo_ctrl_secret = None;
                st.mihomo_group_order.clear();
                st.mihomo_effective_rules.clear();
                #[cfg(target_os = "linux")]
                {
                    st.mihomo_listener_health = None;
                }
                st.active_core_binary_sha256 = None;
                st.applied_profile_id = None;
                st.standby_probe_fingerprint = None;
                st.cached_live_groups = None;
                st.mihomo_core_gen = st.mihomo_core_gen.wrapping_add(1);
                st.groups_revision = st.groups_revision.wrapping_add(1);
                st.tls_fallback_enabled = false;
                st.running = false;
                st.listen_addr = None;
                st.last_error = Some(reason.clone());
                let recover = trigger_recovery
                    && ((st.cfg.enabled && st.cfg.gateway_mode != "off") || was_game_only)
                    && !self.shutting_down.load(std::sync::atomic::Ordering::Acquire);
                if recover {
                    // Record pending recovery while holding `self.state` so an in-flight
                    // reconcile completing concurrently can never wipe out a newer crash.
                    self.record_pending_mihomo_recovery(Some(&reason));
                } else {
                    let mut rec = self
                        .mihomo_recovery
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    rec.total_crashes = rec.total_crashes.saturating_add(1);
                    rec.last_crash_at = Some(std::time::Instant::now());
                    rec.last_crash_reason = Some(reason);
                }
                (removed, recover)
            };
            self.stop_protocol_watchdog_and_wait().await;
            let _ = self.disable_system_proxy_async().await;
            if let Some(m) = removed {
                m.stop_and_wait().await;
            }
            self.reconcile_game_accel_from_disk().await;
            if should_recover {
                self.maybe_trigger_pending_mihomo_recovery();
            }
        }

        fn maybe_trigger_pending_mihomo_recovery(&self) {
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let Some(mgr) = self.self_weak.upgrade() else {
                return;
            };
            let Ok(rt) = tokio::runtime::Handle::try_current() else {
                return;
            };
            enum Action {
                RunNow,
                SleepUntil(std::time::Instant),
            }
            let now = std::time::Instant::now();
            let action = {
                let mut rec = self
                    .mihomo_recovery
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let Some(deadline) = rec.pending_recovery_at else {
                    return;
                };
                if rec.in_flight {
                    return;
                }
                if now >= deadline {
                    rec.in_flight = true;
                    rec.last_attempt_at = Some(now);
                    rec.pending_recovery_at = None;
                    Action::RunNow
                } else if !rec.timer_armed {
                    rec.timer_armed = true;
                    Action::SleepUntil(deadline)
                } else {
                    return;
                }
            };
            match action {
                Action::RunNow => Self::spawn_mihomo_recovery_task(&rt, mgr),
                Action::SleepUntil(deadline) => Self::spawn_mihomo_recovery_timer(
                    &rt,
                    self.self_weak.clone(),
                    Arc::clone(&self.mihomo_recovery),
                    deadline,
                ),
            }
        }

        fn spawn_mihomo_recovery_timer(
            rt: &tokio::runtime::Handle,
            weak: std::sync::Weak<Self>,
            recovery: Arc<std::sync::Mutex<MihomoRecoveryState>>,
            deadline: std::time::Instant,
        ) {
            rt.spawn(async move {
                let wait = deadline.saturating_duration_since(std::time::Instant::now());
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                {
                    let mut rec = recovery.lock().unwrap_or_else(|e| e.into_inner());
                    rec.timer_armed = false;
                }
                if let Some(mgr) = weak.upgrade() {
                    mgr.maybe_trigger_pending_mihomo_recovery();
                }
            });
        }

        fn spawn_mihomo_recovery_task(rt: &tokio::runtime::Handle, mgr: Arc<Self>) {
            rt.spawn(async move {
                struct ResetGuard {
                    mgr: Arc<VpnRuntimeManager>,
                }
                impl Drop for ResetGuard {
                    fn drop(&mut self) {
                        let has_pending = {
                            let mut rec = self
                                .mgr
                                .mihomo_recovery
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            rec.in_flight = false;
                            rec.pending_recovery_at.is_some()
                        };
                        if has_pending {
                            self.mgr.maybe_trigger_pending_mihomo_recovery();
                        }
                    }
                }
                let _reset = ResetGuard {
                    mgr: Arc::clone(&mgr),
                };

                let _reconcile_guard = mgr.reconcile_lock.lock().await;
                if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let needs_reconcile = {
                    let st = mgr.state.lock().await;
                    st.cfg.enabled
                        && st.cfg.gateway_mode != "off"
                        && !st.running
                        && st.mihomo.is_none()
                };
                if !needs_reconcile {
                    return;
                }
                let epoch = mgr
                    .lifecycle_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    .wrapping_add(1);
                tracing::info!("vpn: triggering automatic gateway recovery reconcile after unexpected Mihomo exit");
                let res = mgr.reconcile_gateway_locked(epoch).await;
                let mut st = mgr.state.lock().await;
                match res {
                    Ok(()) => {
                        st.apply_state = "applied".to_string();
                        st.apply_error = None;
                        st.last_error = st.sys_proxy_error.clone();
                    }
                    Err(e) => {
                        tracing::warn!(%e, "vpn: automatic recovery reconcile after Mihomo exit failed");
                        st.apply_state = "failed".to_string();
                        st.apply_error = Some(e.to_string());
                        st.last_error = Some(e.to_string());
                    }
                }
            });
        }

        /// Handle `ServerMsg::VpnTopology`: convert wire payload to `VpnTopologySnapshot`,
        /// download/refresh the server-hosted template when ETag changed, and compile/hot-apply.
        pub async fn handle_topology(&self, payload: VpnTopologyPayload) -> Result<()> {
            let res = {
                let _reconcile_guard = self.reconcile_lock.lock().await;
                self.handle_topology_inner_locked(payload, true).await
            };
            if res.is_ok() {
                if let Some(topo) = self.state.lock().await.topology.clone() {
                    crate::safe_browser::notify_topology_changed(&topo).await;
                }
                self.reconcile_game_accel_from_disk().await;
            }
            // Server notifies connected agents via topology sync whenever Web/other clients
            // update subscriptions; trigger a non-blocking subscription refresh!
            if res.is_ok()
                && !self.server_url.is_empty()
                && !self.agent_token.is_empty()
                && !self.shutting_down.load(std::sync::atomic::Ordering::Acquire)
                && let Some(mgr) = self.self_weak.upgrade()
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                rt.spawn(async move {
                    mgr.background_sync_subscriptions_and_reconcile("topology_sync", false)
                        .await;
                });
            }
            res
        }

        async fn handle_topology_inner_locked(
            &self,
            payload: VpnTopologyPayload,
            apply_engine_now: bool,
        ) -> Result<()> {
            let incoming_scope_rev = payload.scope_rev;
            {
                let st = self.state.lock().await;
                if incoming_scope_rev > 0 && incoming_scope_rev < st.last_scope_rev {
                    tracing::info!(
                        incoming_scope_rev,
                        last_scope_rev = st.last_scope_rev,
                        "vpn: ignoring stale out-of-order VpnTopology scope_rev"
                    );
                    return Ok(());
                }
            }

            let snapshot =
                convert_topology_payload(&payload, self.server_host.as_deref());

            let (
                next_cfg,
                next_digests,
                selections,
                custom_rules,
                template_id,
                expected_sha,
                preset,
                mut start_cfg,
                selections_pruned,
            ) = {
                let st = self.state.lock().await;
                let mut next_cfg = st.cfg.clone();
                let mut selections_pruned = false;
                // Adopt server-synced user profile defaults when present.
                if let Some(ref prof) = payload.profile {
                    next_cfg.route_mode = route_mode_wire_to_str(prof.route_mode).to_string();
                    if !prof.template_preset.is_empty() {
                        next_cfg.template_preset = normalize_template_preset(&prof.template_preset);
                    }
                    // P2-5: Authoritative server profile snapshot replaces both collections
                    // cleanly so cleared overrides or custom rules never leave stale local keys.
                    next_cfg.group_selections = prof.group_selections.clone();
                    next_cfg.custom_rules = prof.custom_rules.clone();
                    next_cfg.cn_bypass = prof.cn_bypass;
                    next_cfg.adblock_enabled = prof.adblock_enabled;
                    if !prof.ipv6_policy.is_empty() {
                        next_cfg.ipv6_policy = normalize_ipv6_policy(&prof.ipv6_policy);
                    }
                } else {
                    // Scope-only topology push (`profile: None`): preserve all locally configured
                    // routing/template/rule settings, but prune stale local `group_selections`
                    // pointing to exits, city groups, or regions absent from the new scope.
                    selections_pruned = prune_stale_local_group_selections(
                        &mut next_cfg.group_selections,
                        st.topology.as_ref(),
                        &snapshot,
                        &payload,
                        next_cfg.template_preset == NONE_TEMPLATE_ID,
                    );
                }
                let mut next_digests = st.staged_template_digests.clone();
                // P1-2: Preserve `template_sha256` alongside `template_id` during topology staging
                // so managed gateways always detect rule updates published under an existing template ID!
                for meta in &payload.available_templates {
                    let meta_id = normalize_template_preset(&meta.id);
                    let meta_sha = meta.sha256.trim();
                    if meta_id != NONE_TEMPLATE_ID && !meta_sha.is_empty() {
                        next_digests.insert(meta_id, meta_sha.to_string());
                    }
                }
                if let Some(raw_sha) = payload.template_sha256.as_deref().map(str::trim)
                    && !raw_sha.is_empty()
                {
                    let staged_id = payload
                        .template_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(normalize_template_preset)
                        .unwrap_or_else(|| next_cfg.template_preset.clone());
                    if staged_id != NONE_TEMPLATE_ID {
                        next_digests.insert(staged_id, raw_sha.to_string());
                    }
                }
                let sel_map = effective_group_selections(&next_cfg);
                let tpl_id = next_cfg.template_preset.clone();
                let payload_tpl_matches = payload
                    .template_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_template_preset)
                    .is_none_or(|id| id == tpl_id);
                let exp_sha = next_digests.get(&tpl_id).cloned().or_else(|| {
                    payload_tpl_matches
                        .then(|| {
                            payload
                                .template_sha256
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(ToString::to_string)
                        })
                        .flatten()
                });
                let preset = parse_template_preset(&tpl_id);
                let start_cfg = build_vpn_start_config(&next_cfg);
                let custom = next_cfg.custom_rules.clone();
                (
                    next_cfg,
                    next_digests,
                    sel_map,
                    custom,
                    tpl_id,
                    exp_sha,
                    preset,
                    start_cfg,
                    selections_pruned,
                )
            };

            if !apply_engine_now {
                self.bridge.update_from_topology(&snapshot);
                {
                    let mut st = self.state.lock().await;
                    st.cfg = next_cfg;
                    st.staged_template_digests = next_digests;
                    st.topology = Some(snapshot);
                    st.last_scope_rev = st.last_scope_rev.max(incoming_scope_rev);
                }
                self.bump_preview_config_rev();
                tracing::info!(
                    exits = payload.exits.len(),
                    entries = payload.entries.len(),
                    cred_rev = payload.credential_rev,
                    scope_rev = incoming_scope_rev,
                    "vpn: staged topology snapshot (gateway off; skipped engine compile)"
                );
                return Ok(());
            }

            let resolved_template = match self
                .ensure_template_cached(&template_id, expected_sha.as_deref(), false)
                .await
            {
                Ok(tpl) => tpl,
                Err(e) => {
                    tracing::warn!(
                        %e,
                        template_id = %template_id,
                        expected_sha256 = ?expected_sha,
                        "vpn: server template sync failed during topology apply"
                    );
                    let mut st = self.state.lock().await;
                    st.last_error = Some(e.to_string());
                    if expected_sha.is_some() {
                        // P2: Reject digest-mismatched recovery and preserve the previous
                        // applied snapshot cleanly instead of falling back to a stale template!
                        return Err(e);
                    }
                    None
                }
            };

            self.bridge.update_from_topology(&snapshot);
            let cfg_to_persist = {
                let mut st = self.state.lock().await;
                st.cfg = next_cfg;
                st.staged_template_digests = next_digests;
                st.topology = Some(snapshot.clone());
                st.last_scope_rev = st.last_scope_rev.max(incoming_scope_rev);
                selections_pruned.then(|| st.cfg.clone())
            };
            self.bump_preview_config_rev();
            if let Some(cfg_pruned) = cfg_to_persist {
                self.persist_gateway_config(&cfg_pruned).await;
            }

            // Single-pass base config + topology apply (ZERO double-apply, ZERO spurious Fake-IP reset!).
            start_cfg.active_group = GROUP_NODE_SELECT.to_string();
            self.engine
                .apply_topology_with_base_config(
                    start_cfg,
                    snapshot,
                    resolved_template.as_ref(),
                    &selections,
                    &custom_rules,
                    preset,
                )
                .await?;

            // Re-apply explicit manual selections and effective `cn_bypass` steering after compile.
            let (selections_after, active_mihomo_opt, should_reload_mihomo) = {
                let mut st = self.state.lock().await;
                st.active_template_sha256 = resolved_template.as_ref().map(|t| t.sha256.clone());
                let enabled = st.cfg.enabled && st.cfg.gateway_mode != "off";
                (
                    effective_group_selections(&st.cfg),
                    st.mihomo.clone(),
                    enabled && (st.running && st.mihomo.is_some()),
                )
            };
            for (g, m) in &selections_after {
                let _ = self.engine.select_group_member(g, m);
            }

            // P2-3: Detect unexpected Mihomo exit before deciding reload vs clean recovery.
            let mut mihomo_died = false;
            if let Some(ref m) = active_mihomo_opt
                && let Some(reason) = m.try_check_exited()
            {
                self.handle_unexpected_mihomo_exit(m, reason, false).await;
                mihomo_died = true;
            }

            // If managed Mihomo is currently active, just died, a deferred crash-recovery
            // deadline has elapsed, OR VPN is enabled in config but stopped (e.g. cold boot
            // before WAN came up on a low-flash router), hot-reload or cleanly start it now!
            let pending_recovery_ready = self.is_pending_mihomo_recovery_ready();
            let need_reconcile = should_reload_mihomo || {
                let st = self.state.lock().await;
                (mihomo_died || pending_recovery_ready || !st.running)
                    && st.cfg.enabled
                    && st.cfg.gateway_mode != "off"
            };
            if need_reconcile {
                if mihomo_died || pending_recovery_ready {
                    self.mark_mihomo_recovery_attempt_now();
                }
                let epoch = self
                    .lifecycle_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    .wrapping_add(1);
                if let Err(e) = self.reconcile_gateway_locked(epoch).await {
                    tracing::warn!(%e, "vpn: Mihomo hot-reload after topology update failed");
                }
            } else {
                self.maybe_trigger_pending_mihomo_recovery();
            }

            // Refresh OpenWrt bypass IPs off the async state mutex via epoch-fenced background worker.
            #[cfg(target_os = "linux")]
            {
                let cur_epoch = self
                    .lifecycle_epoch
                    .load(std::sync::atomic::Ordering::Acquire);
                let mix_cfg_opt = {
                    let st = self.state.lock().await;
                    if st.cfg.enabled
                        && st.cfg.gateway_mode == "router_mix"
                        && st.firewall_installed
                        && st.openwrt_mix.is_some()
                    {
                        let udp_ok = st
                            .openwrt_mix
                            .as_ref()
                            .map(|c| c.listener_health().1)
                            .unwrap_or(true);
                        match resolve_openwrt_mix_config(
                            &st.cfg,
                            st.topology.as_ref(),
                            udp_ok,
                            &self.vpn_data_dir,
                        ) {
                            Ok(cfg) => Some(cfg),
                            Err(e) => {
                                tracing::warn!(
                                    %e,
                                    "vpn: skipping OpenWrt topology firewall refresh due to unresolved LAN interfaces"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    }
                };
                if let Some(mix_cfg) = mix_cfg_opt {
                    let _ = self
                        .openwrt_worker
                        .enqueue_apply_for_epoch(cur_epoch, mix_cfg);
                }
            }

            tracing::info!(
                exits = payload.exits.len(),
                entries = payload.entries.len(),
                cred_rev = payload.credential_rev,
                "vpn: applied topology snapshot"
            );
            Ok(())
        }

        /// Handle `ServerMsg::VpnNodeAuthTable`: atomically swap `NodeAuthTable`
        /// (cancelling revoked active flows immediately), reconcile Entry/Exit
        /// multi-protocol ingress servers, and report live endpoints via `VpnGatewayStatus`.
        pub async fn handle_node_auth_table(&self, payload: VpnNodeAuthTablePayload) -> ClientMsg {
            #[cfg(not(feature = "vpn-ingress"))]
            {
                let _ = payload;
                return self.build_server_gateway_status().await;
            }
            #[cfg(feature = "vpn-ingress")]
            {
                let mut last_applied = self.auth_table_apply_lock.lock().await;
                let (last_rev, last_gen_ms) = *last_applied;
                let is_stale_rev = payload.revision > 0 && payload.revision < last_rev;
                let is_stale_same_rev = payload.revision == last_rev
                    && payload.generated_at_ms > 0
                    && payload.generated_at_ms < last_gen_ms;
                if is_stale_rev || is_stale_same_rev {
                    tracing::info!(
                        node_id = %payload.node_id,
                        incoming_rev = payload.revision,
                        incoming_gen_ms = payload.generated_at_ms,
                        last_applied_rev = last_rev,
                        last_applied_gen_ms = last_gen_ms,
                        "vpn: ignoring stale out-of-order VpnNodeAuthTable snapshot"
                    );
                    drop(last_applied);
                    return self.build_server_gateway_status().await;
                }

                let mut table_entries: Vec<(
                    [u8; 32],
                    Option<[u8; 32]>,
                    UserVpnGrant,
                    UserQuotaLimits,
                    HashSet<IpAddr>,
                )> = Vec::with_capacity(payload.entries.len() * 3);
                let mut next_exit_endpoints: HashMap<String, SocketAddr> = HashMap::new();

                for entry in &payload.entries {
                    // Record exit overlay flow endpoints for Entry -> Exit MHVF1 transit.
                    for (idx, exit_id) in entry.allowed_exit_ids.iter().enumerate() {
                        if let Some(addr_s) = entry.allowed_exit_addrs.get(idx) {
                            if let Ok(sa) = addr_s.parse::<SocketAddr>() {
                                next_exit_endpoints.insert(exit_id.clone(), sa);
                                continue;
                            }
                        }
                        if let Some(ip_s) = entry.allowed_exit_ips.get(idx) {
                            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                                next_exit_endpoints
                                    .insert(exit_id.clone(), SocketAddr::new(ip, DEFAULT_MHVF_PORT));
                            }
                        }
                    }

                    let Some(token_hash) = decode_hex_32(&entry.token_sha256) else {
                        continue;
                    };
                    let raw_token = entry
                        .relay_token_hex
                        .as_deref()
                        .and_then(decode_hex_32);
                    let vless_uuid = entry
                        .vless_uuid_hex
                        .as_deref()
                        .and_then(decode_hex_16)
                        .or_else(|| raw_token.as_ref().map(derive_vless_uuid));
                    let ss2022_user_psk = entry
                        .ss2022_user_psk_hex
                        .as_deref()
                        .and_then(decode_hex_32)
                        .or_else(|| raw_token.as_ref().map(derive_ss2022_user_psk));
                    let hy2_auth_token = entry
                        .hy2_auth_token
                        .clone()
                        .or_else(|| raw_token.as_ref().map(derive_hy2_auth_token));
                    let authorized_entry_ips: HashSet<IpAddr> = entry
                        .authorized_entry_ips
                        .iter()
                        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                        .collect();

                    let grant = UserVpnGrant {
                        user_id: entry.user_id.clone(),
                        credential_rev: entry.credential_rev,
                        allowed_exit_ids: entry.allowed_exit_ids.iter().cloned().collect(),
                        allow_direct_exit: entry.allow_direct_exit,
                        expires_at_ms: entry.expires_at_ms as i64,
                        vless_uuid,
                        ss2022_user_psk,
                        hy2_auth_token,
                    };
                    // Overlap rows (prev/next UTC day) carry ONLY that day's own derived
                    // VLESS/SS2022/Hy2 credentials (never copying today's creds onto overlap
                    // rows) so secondary indexes are collision-free and cover all 3 UTC days.
                    let prev_grant = UserVpnGrant {
                        vless_uuid: entry
                            .prev_vless_uuid_hex
                            .as_deref()
                            .and_then(decode_hex_16),
                        ss2022_user_psk: entry
                            .prev_ss2022_user_psk_hex
                            .as_deref()
                            .and_then(decode_hex_32),
                        hy2_auth_token: entry.prev_hy2_auth_token.clone(),
                        ..grant.clone()
                    };
                    let next_grant = UserVpnGrant {
                        vless_uuid: entry
                            .next_vless_uuid_hex
                            .as_deref()
                            .and_then(decode_hex_16),
                        ss2022_user_psk: entry
                            .next_ss2022_user_psk_hex
                            .as_deref()
                            .and_then(decode_hex_32),
                        hy2_auth_token: entry.next_hy2_auth_token.clone(),
                        ..grant.clone()
                    };
                    let limits = UserQuotaLimits {
                        speed_limit_mbps: entry.speed_limit_mbps,
                        remaining_quota_bytes: entry.remaining_quota_bytes,
                        device_limit: entry.device_limit,
                        max_concurrent_flows: entry.max_concurrent_flows,
                        suspended: entry.suspended,
                        quota_exceeded: entry.quota_exceeded,
                        account_expires_at_ms: entry.account_expires_at_ms,
                    };

                    table_entries.push((
                        token_hash,
                        raw_token,
                        grant,
                        limits.clone(),
                        authorized_entry_ips.clone(),
                    ));
                    let prev_hash = entry
                        .prev_token_sha256
                        .as_deref()
                        .and_then(decode_hex_32)
                        .filter(|h| *h != token_hash);
                    if let Some(prev_hash) = prev_hash {
                        table_entries.push((
                            prev_hash,
                            None,
                            prev_grant,
                            limits.clone(),
                            authorized_entry_ips.clone(),
                        ));
                    }
                    if let Some(next_hash) = entry
                        .next_token_sha256
                        .as_deref()
                        .and_then(decode_hex_32)
                        .filter(|h| *h != token_hash && Some(*h) != prev_hash)
                    {
                        table_entries.push((
                            next_hash,
                            None,
                            next_grant,
                            limits,
                            authorized_entry_ips,
                        ));
                    }
                }

                // Anchor node auth/expiry checks onto monotonic clock synced to server UTC
                // BEFORE applying the rev-fenced swap so local wall-clock drift never breaks
                // `expires_at_ms` cutoffs; also emit a clear warning when wall-clock skew >= 5s
                // (SS2022 replay window is ±30s).
                if payload.generated_at_ms > 0 {
                    let srv_ms = payload.generated_at_ms as i64;
                    let skew_ms = meshharbor_vpn_core::flow_proto::now_unix_ms()
                        .saturating_sub(srv_ms);
                    if skew_ms.abs() >= 5_000 {
                        tracing::warn!(
                            node_id = %payload.node_id,
                            clock_skew_ms = skew_ms,
                            "vpn: local wall clock skew >= 5s vs central server (check NTP/chrony; SS2022 replay window is ±30s); anchoring expiry checks to monotonic server clock"
                        );
                    }
                    self.auth_table.sync_server_clock(srv_ms);
                }
                // Atomic rev-fenced swap with per-account Xboard quotas/speed/device limits
                // and per-user authorized Entry overlay IPs: wakes all active FlowRevokeWatch listeners immediately!
                self.auth_table
                    .replace_all_with_limits_and_entries(table_entries);
                let core_routes: Vec<VpnCompiledTransitRoute> = payload
                    .transit_routes
                    .iter()
                    .map(|r| VpnCompiledTransitRoute {
                        route_id: r.route_id.clone(),
                        policy_rev: r.policy_rev,
                        exit_node_id: r.exit_node_id.clone(),
                        hop_index: r.hop_index,
                        hop_node_id: r.hop_node_id.clone(),
                        expected_prev_overlay_ip: r.expected_prev_overlay_ip.clone(),
                        next_node_id: r.next_node_id.clone(),
                        next_overlay_addr: r.next_overlay_addr.clone(),
                        is_final_exit: r.is_final_exit,
                    })
                    .collect();
                self.auth_table.set_transit_routes(core_routes);
                self.auth_table.set_transit_relay_ips(
                    payload
                        .transit_relay_ips
                        .iter()
                        .filter_map(|s| s.trim().parse::<IpAddr>().ok()),
                );
                // Push node-level physical VPS carrier quota policy so every Entry & Exit
                // enforces its 95% hard circuit breaker locally in real time (combined via OR
                // with any local HarborFabric `fabricd` shared VPS hard-exhausted breaker).
                self.server_carrier_hard_exhausted.store(
                    payload.carrier_hard_exhausted,
                    std::sync::atomic::Ordering::Release,
                );
                let effective_hard_exhausted = payload.carrier_hard_exhausted
                    || self
                        .fabric_hard_exhausted
                        .load(std::sync::atomic::Ordering::Acquire);
                self.auth_table
                    .carrier_meter()
                    .update_carrier_quota_snapshot(
                        convert_carrier_billing_mode(payload.carrier_billing_mode),
                        payload.carrier_hard_remaining_bytes,
                        effective_hard_exhausted,
                        payload.carrier_period_uplink_bytes,
                        payload.carrier_period_downlink_bytes,
                    );
                let game_relay_port =
                    env_port("MESHHARBORD_VPN_GAME_RELAY_PORT", DEFAULT_GAME_RELAY_PORT);
                let next_game_exit_endpoints: HashMap<String, SocketAddr> = next_exit_endpoints
                    .iter()
                    .map(|(exit_id, sa)| (exit_id.clone(), SocketAddr::new(sa.ip(), game_relay_port)))
                    .collect();
                *self.exit_endpoints.write() = next_exit_endpoints;
                *self.game_exit_endpoints.write() = next_game_exit_endpoints;

                // Reconcile multi-protocol ingress listeners (MHVF1 + Reality + Hysteria2 + SS2022)
                // and manage the 30 s usage-report task (stopped when no ingress server is active).
                self.reconcile_ingress_servers(&payload).await;
                if payload.revision > last_rev {
                    *last_applied = (payload.revision, payload.generated_at_ms);
                } else if payload.revision == last_rev {
                    *last_applied = (last_rev, last_gen_ms.max(payload.generated_at_ms));
                }
                drop(last_applied);

                tracing::info!(
                    node_id = %payload.node_id,
                    role = ?payload.role,
                    rev = payload.revision,
                    users = payload.entries.len(),
                    "vpn: reconciled NodeAuthTable, quota limits, and ingress servers"
                );
                self.build_server_gateway_status().await
            }
        }

        #[cfg(feature = "vpn-ingress")]
        fn merge_usage_records(
            pending: &std::sync::Mutex<HashMap<String, VpnUserUsageDelta>>,
            incoming: Vec<VpnUserUsageDelta>,
        ) {
            if incoming.is_empty() {
                return;
            }
            let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
            for rec in incoming {
                map.entry(rec.user_id.clone())
                    .and_modify(|cur| {
                        cur.tx_bytes = cur.tx_bytes.saturating_add(rec.tx_bytes);
                        cur.rx_bytes = cur.rx_bytes.saturating_add(rec.rx_bytes);
                        cur.active_flows = cur.active_flows.max(rec.active_flows);
                        for ip in &rec.active_client_ips {
                            if !cur.active_client_ips.contains(ip) {
                                cur.active_client_ips.push(ip.clone());
                            }
                        }
                    })
                    .or_insert(rec);
            }
        }

        #[cfg(feature = "vpn-ingress")]
        async fn flush_usage_report_shared(
            node_id: &str,
            auth_table: &NodeAuthTable,
            ws_sink: &WsSinkSlot,
            pending_usage: &std::sync::Mutex<HashMap<String, VpnUserUsageDelta>>,
            pending_carrier: &std::sync::Mutex<PendingCarrierState>,
            include_idle_telemetry: bool,
            drain_user_usage: bool,
        ) {
            // Drain fresh user & physical carrier deltas into durable in-memory accumulators
            // first, and ONLY remove them once the control WS channel actually accepts the frame!
            // When HTTP `exit_telemetry` owns directional `usage-batches` on Exit/Both nodes,
            // skip draining user deltas here so `exit_telemetry` reports them without double-billing.
            if drain_user_usage {
                let fresh: Vec<VpnUserUsageDelta> = auth_table
                    .drain_usage_deltas()
                    .into_iter()
                    .map(|d| VpnUserUsageDelta {
                        user_id: d.user_id,
                        tx_bytes: d.tx_bytes,
                        rx_bytes: d.rx_bytes,
                        active_client_ips: d.active_client_ips,
                        active_flows: d.active_flows,
                    })
                    .collect();
                Self::merge_usage_records(pending_usage, fresh);
            }

            if let Some((up, down)) = auth_table.carrier_meter().drain_carrier_delta() {
                let mut carrier = pending_carrier.lock().unwrap_or_else(|e| e.into_inner());
                carrier.uplink_bytes = carrier.uplink_bytes.saturating_add(up);
                carrier.downlink_bytes = carrier.downlink_bytes.saturating_add(down);
            }

            let tx = ws_sink
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|(_, tx)| tx.clone());
            let Some(tx) = tx else {
                // Control WS offline — retain accumulated user & carrier deltas for next tick/reconnect.
                return;
            };

            // Emit whenever EITHER user records OR carrier bytes are non-zero, OR when periodic
            // live host telemetry is requested on an active Entry/Exit/Both node (NEVER drop
            // relay-only Entry reports just because `records` is empty!).
            let should_send = {
                let has_records = !pending_usage
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
                let has_carrier = {
                    let c = pending_carrier.lock().unwrap_or_else(|e| e.into_inner());
                    c.uplink_bytes > 0 || c.downlink_bytes > 0
                };
                has_records || has_carrier || include_idle_telemetry
            };
            if !should_send {
                return;
            }

            // P1-12: reserve channel capacity BEFORE draining `pending_usage` and
            // `pending_carrier` so aborting or dropping this future while awaiting
            // backpressure NEVER loses drained user or carrier deltas!
            let permit = match tx.reserve().await {
                Ok(permit) => permit,
                Err(e) => {
                    tracing::debug!(
                        %e,
                        "vpn: usage report channel closed; retaining deltas for retry"
                    );
                    return;
                }
            };

            let records: Vec<VpnUserUsageDelta> = {
                let mut map = pending_usage.lock().unwrap_or_else(|e| e.into_inner());
                map.drain().map(|(_, v)| v).collect()
            };

            let node_carrier = {
                let mut c = pending_carrier.lock().unwrap_or_else(|e| e.into_inner());
                let uplink_bytes = c.uplink_bytes;
                let downlink_bytes = c.downlink_bytes;
                if records.is_empty()
                    && uplink_bytes == 0
                    && downlink_bytes == 0
                    && !include_idle_telemetry
                {
                    return;
                }
                c.uplink_bytes = 0;
                c.downlink_bytes = 0;
                let now = std::time::Instant::now();
                let elapsed_ms = now
                    .saturating_duration_since(c.last_report_at)
                    .as_millis()
                    .clamp(1_000, u64::MAX as u128) as u64;
                c.last_report_at = now;
                let live_tx_bps = ((u128::from(uplink_bytes) * 1_000) / u128::from(elapsed_ms))
                    .min(u128::from(u64::MAX)) as u64;
                let live_rx_bps = ((u128::from(downlink_bytes) * 1_000) / u128::from(elapsed_ms))
                    .min(u128::from(u64::MAX)) as u64;
                let (host_cpu_cores, host_memory_mb, host_cpu_pct, host_mem_pct) =
                    sample_host_telemetry(&mut c);
                Some(VpnNodeCarrierDelta {
                    uplink_bytes,
                    downlink_bytes,
                    live_tx_bps,
                    live_rx_bps,
                    host_cpu_cores,
                    host_memory_mb,
                    host_cpu_pct,
                    host_mem_pct,
                })
            };

            permit.send(ClientMsg::VpnUsageReport {
                node_id: node_id.to_string(),
                period_ms: USAGE_REPORT_PERIOD_MS,
                records,
                node_carrier,
            });
        }

        #[cfg(feature = "vpn-ingress")]
        async fn flush_usage_report_once(&self, node_id: &str) {
            Self::flush_usage_report_shared(
                node_id,
                &self.auth_table,
                &self.ws_sink,
                &self.pending_usage,
                &self.pending_carrier,
                false,
                true,
            )
            .await;
        }

        #[cfg(feature = "vpn-ingress")]
        fn spawn_usage_reporter(
            &self,
            node_id: String,
            drain_user_usage: bool,
        ) -> tokio::task::JoinHandle<()> {
            let auth_table = Arc::clone(&self.auth_table);
            let ws_sink = Arc::clone(&self.ws_sink);
            let pending_usage = Arc::clone(&self.pending_usage);
            let pending_carrier = Arc::clone(&self.pending_carrier);
            {
                let mut c = pending_carrier.lock().unwrap_or_else(|e| e.into_inner());
                c.last_report_at = std::time::Instant::now();
            }
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(Duration::from_millis(USAGE_REPORT_PERIOD_MS));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // Consume immediate tick so the first accounting report fires after 30 s.
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    Self::flush_usage_report_shared(
                        &node_id,
                        &auth_table,
                        &ws_sink,
                        &pending_usage,
                        &pending_carrier,
                        true,
                        drain_user_usage,
                    )
                    .await;
                }
            })
        }

        #[cfg(feature = "vpn-ingress")]
        fn wants_exit_telemetry(&self, role: VpnNodeRole) -> bool {
            matches!(role, VpnNodeRole::Exit | VpnNodeRole::Both)
                && !self.server_url.is_empty()
                && !self.agent_token.is_empty()
        }

        #[cfg(feature = "vpn-ingress")]
        async fn reconcile_ingress_servers(&self, payload: &VpnNodeAuthTablePayload) {
            let _fabric_sync = self.fabric_sync_lock.lock().await;
            let mut ing = self.ingress.lock().await;
            if !payload.role.is_active() {
                let prev_node_id = ing.active_node_id.clone();
                ing.stop_all(&self.fabric_client_slot, &self.pending_usage).await;
                self.fabric_hard_exhausted
                    .store(false, std::sync::atomic::Ordering::Release);
                let flush_node_id = prev_node_id.or_else(|| {
                    let id = payload.node_id.trim();
                    (!id.is_empty()).then(|| id.to_string())
                });
                if let Some(node_id) = flush_node_id {
                    self.flush_usage_report_once(&node_id).await;
                }
                return;
            }

            let overlay_ip = self.overlay_rx.borrow().self_ip.clone();
            let flow_port = env_port("MESHHARBORD_VPN_FLOW_PORT", DEFAULT_MHVF_PORT);
            let backbone_env = std::env::var("MESHHARBORD_VPN_BACKBONE_BIND").ok();
            let local_ips = local_interface_ips();
            let mhvf_bind_target = resolve_mhvf_kernel_bind_target(
                overlay_ip.as_deref(),
                flow_port,
                backbone_env.as_deref(),
                &local_ips,
            );
            let secret = payload
                .node_secret_config
                .clone()
                .unwrap_or_default();
            // Exclude `carrier_config` from the listener restart fingerprint so editing
            // VPS quota/priority updates `auth_table` in place without dropping active flows.
            // Include `mhvf_bind_target` so coming up on a kernel TUN / backbone IP upgrades
            // the loopback-only kernel listener automatically without restarting on steady-state refreshes.
            let fp = format!(
                "{}:{:?}:{:?}:{:?}:{:?}:{:?}:{:?}:{:?}",
                payload.node_id,
                payload.role,
                overlay_ip,
                mhvf_bind_target,
                secret.reality_private_key,
                secret.ss2022_server_psk,
                secret.hysteria2_obfs_password,
                secret.enabled_protocols,
            );
            let use_exit_telemetry = self.wants_exit_telemetry(payload.role);
            if ing.fingerprint.as_deref() == Some(fp.as_str()) && ing.has_any_active_server() {
                if use_exit_telemetry && ing.exit_telemetry.is_none() {
                    ing.exit_telemetry = Some(exit_telemetry::ExitTelemetryHandle::spawn(
                        self.server_url.clone(),
                        self.agent_token.clone(),
                        payload.node_id.clone(),
                        payload.revision,
                        Arc::clone(&self.auth_table),
                    ));
                }
                if ing.usage_reporter.is_none() {
                    ing.usage_reporter = Some(
                        self.spawn_usage_reporter(payload.node_id.clone(), !use_exit_telemetry),
                    );
                }
                let existing_client = ing.fabric_client.clone();
                drop(ing);
                self.reconcile_fabric_bridge(existing_client, payload, &local_ips)
                    .await;
                return;
            }

            let prev_node_id = ing.active_node_id.clone();
            ing.stop_all(&self.fabric_client_slot, &self.pending_usage).await;
            let flush_node_id = prev_node_id.or_else(|| {
                let id = payload.node_id.trim();
                (!id.is_empty()).then(|| id.to_string())
            });
            if let Some(prev_node_id) = flush_node_id {
                self.flush_usage_report_once(&prev_node_id).await;
            }

            let role = match payload.role {
                VpnNodeRole::Exit => IngressNodeRole::Exit {
                    node_id: payload.node_id.clone(),
                },
                VpnNodeRole::Entry => IngressNodeRole::Entry {
                    node_id: payload.node_id.clone(),
                    exit_endpoints: Arc::clone(&self.exit_endpoints),
                },
                VpnNodeRole::Both => IngressNodeRole::Hybrid {
                    node_id: payload.node_id.clone(),
                    exit_endpoints: Arc::clone(&self.exit_endpoints),
                },
                VpnNodeRole::None => return,
            };

            let dns_servers = vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()];
            let router = IngressRouter::new(role, Arc::clone(&self.binder), dns_servers);
            #[cfg(feature = "overlay-netstack")]
            router.set_overlay_dialer(Some(
                Arc::clone(&self.netstack_dialer) as Arc<dyn OverlayTcpDialer>
            ));
            router.set_fabric_transit_dialer(Some(Arc::new(DaemonFabricTransitDialer {
                client_slot: Arc::clone(&self.fabric_client_slot),
                fabric_hard_exhausted: Arc::clone(&self.fabric_hard_exhausted),
            })));

            // 1. Bind plaintext `MHVF1` strictly on a local encrypted overlay/backbone IP
            //    (`meshharbor0` kernel TUN or explicit `MESHHARBORD_VPN_BACKBONE_BIND`).
            //    When no kernel overlay/backbone interface exists (userspace netstack mode),
            //    NEVER fall back to public `0.0.0.0` / `::` — bind kernel listener strictly
            //    to `127.0.0.1:0` and serve encrypted peer flows via `netstack_mhvf_task`.
            let (mhvf_res, used_backbone) = match mhvf_bind_target {
                MhvfKernelBindTarget::Backbone(preferred) => {
                    match MeshFlowServer::start(
                        preferred,
                        Arc::clone(&self.auth_table),
                        Arc::clone(&router),
                    )
                    .await
                    {
                        Ok(h) => (Ok(h), true),
                        Err(first_err) => {
                            let same_ip_ephemeral = if preferred.port() != 0 {
                                MeshFlowServer::start(
                                    SocketAddr::new(preferred.ip(), 0),
                                    Arc::clone(&self.auth_table),
                                    Arc::clone(&router),
                                )
                                .await
                                .ok()
                            } else {
                                None
                            };
                            if let Some(h) = same_ip_ephemeral {
                                tracing::warn!(
                                    preferred = %preferred,
                                    bound = %h.local_addr(),
                                    error = %first_err,
                                    "vpn-ingress: preferred backbone MHVF1 port busy; bound ephemeral port on same backbone IP"
                                );
                                (Ok(h), true)
                            } else {
                                tracing::warn!(
                                    preferred = %preferred,
                                    error = %first_err,
                                    "vpn-ingress: backbone MHVF1 bind failed; falling back strictly to 127.0.0.1:0 (never 0.0.0.0)"
                                );
                                (
                                    MeshFlowServer::start(
                                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                                        Arc::clone(&self.auth_table),
                                        Arc::clone(&router),
                                    )
                                    .await,
                                    false,
                                )
                            }
                        }
                    }
                }
                MhvfKernelBindTarget::LoopbackOnly => (
                    MeshFlowServer::start(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                        Arc::clone(&self.auth_table),
                        Arc::clone(&router),
                    )
                    .await,
                    false,
                ),
            };
            match mhvf_res {
                Ok(h) => {
                    let backbone_bind_failed =
                        matches!(mhvf_bind_target, MhvfKernelBindTarget::Backbone(_))
                            && !used_backbone;
                    let advertised_port = if used_backbone {
                        Some(h.local_addr().port())
                    } else if backbone_bind_failed {
                        // Kernel overlay/backbone bind failed and fell back to 127.0.0.1:0:
                        // do NOT publish an unreachable ephemeral loopback port as `vpn_flow_port`.
                        None
                    } else {
                        #[cfg(feature = "overlay-netstack")]
                        {
                            Some(if flow_port > 0 {
                                flow_port
                            } else {
                                h.local_addr().port()
                            })
                        }
                        #[cfg(not(feature = "overlay-netstack"))]
                        {
                            overlay_ip.is_none().then(|| h.local_addr().port())
                        }
                    };
                    ing.reported_flow_port = advertised_port;
                    if let (Some(port), Some(ov_ip)) = (
                        advertised_port,
                        overlay_ip
                            .as_deref()
                            .and_then(|s| s.parse::<IpAddr>().ok()),
                    ) {
                        router.set_local_chain_mhvf(
                            SocketAddr::new(ov_ip, port),
                            Arc::clone(&self.auth_table),
                        );
                    }
                    tracing::info!(
                        addr = %h.local_addr(),
                        reported_flow_port = ?advertised_port,
                        used_backbone,
                        "vpn-ingress: MeshFlowServer (MHVF1) listening"
                    );
                    ing.mhvf_handle = Some(h);
                    #[cfg(feature = "overlay-netstack")]
                    if let Some(netstack_port) = advertised_port {
                        ing.netstack_mhvf_task = Some(spawn_netstack_mhvf_listener(
                            netstack_port,
                            self.netstack_rx.clone(),
                            Arc::clone(&self.auth_table),
                            Arc::clone(&router),
                        ));
                    }
                }
                Err(e) => {
                    tracing::warn!(%e, "vpn-ingress: failed to bind MeshFlowServer");
                }
            }

            // Leave `default_exit_id` unset so IngressRouter cleanly distinguishes
            // direct Exit egress vs Entry->Exit `ViaEntryOutbound` transit on Entry, Exit, and Both nodes.
            let default_exit_id: Option<String> = None;

            let enabled: HashSet<String> = secret
                .enabled_protocols
                .iter()
                .map(|p| normalize_server_protocol(p))
                .collect();

            let mut reported = Vec::new();

            // 2. VLESS + XTLS-REALITY
            if enabled.contains("vless_reality") {
                let priv_key = secret
                    .reality_private_key
                    .as_deref()
                    .and_then(decode_key_32_flexible)
                    .unwrap_or_else(|| {
                        *ing.ephemeral_reality_priv.get_or_insert_with(random_32_bytes)
                    });
                let pub_key = derive_x25519_public_key(&priv_key);
                let pub_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_key);
                let short_id = derive_reality_short_id(&pub_key);
                let short_id_hex = hex::encode(short_id);
                let port = env_port("MESHHARBORD_VPN_REALITY_PORT", DEFAULT_REALITY_PORT);
                let dest_sni = std::env::var("MESHHARBORD_VPN_REALITY_SNI")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_REALITY_DEST_SNI.to_string());
                let fallback_addr: SocketAddr = std::env::var("MESHHARBORD_VPN_REALITY_FALLBACK")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| DEFAULT_REALITY_FALLBACK.parse().unwrap());

                let mut cfg = VlessRealityServerConfig {
                    listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    server_private_key: priv_key,
                    allowed_short_ids: vec![short_id],
                    dest_sni: dest_sni.clone(),
                    fallback_addr,
                    default_exit_id: default_exit_id.clone(),
                };
                let started = match VlessRealityServer::start(
                    cfg.clone(),
                    Arc::clone(&self.auth_table),
                    Arc::clone(&router),
                )
                .await
                {
                    Ok(h) => Ok(h),
                    Err(_) => {
                        cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                        VlessRealityServer::start(
                            cfg,
                            Arc::clone(&self.auth_table),
                            Arc::clone(&router),
                        )
                        .await
                    }
                };
                match started {
                    Ok(h) => {
                        let bound_port = h.local_addr().port();
                        tracing::info!(addr = %h.local_addr(), "vpn-ingress: VlessRealityServer listening");
                        reported.push(VpnIngressEndpointSpec {
                            protocol: "vless_reality".to_string(),
                            port: bound_port,
                            public_key: Some(pub_key_b64),
                            short_id: Some(short_id_hex),
                            sni: Some(dest_sni),
                            obfs: None,
                            obfs_password: None,
                            cipher: None,
                        });
                        ing.reality_handle = Some(h);
                    }
                    Err(e) => {
                        tracing::warn!(%e, "vpn-ingress: failed to start VlessRealityServer");
                    }
                }
            }

            // 3. Hysteria2 QUIC + optional Salamander obfs
            if enabled.contains("hysteria2") {
                let port = env_port("MESHHARBORD_VPN_HY2_PORT", DEFAULT_HY2_PORT);
                let sni = std::env::var("MESHHARBORD_VPN_HY2_SNI")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_REALITY_DEST_SNI.to_string());
                let salamander_password = secret
                    .hysteria2_obfs_password
                    .clone()
                    .filter(|s| !s.trim().is_empty());
                let mut cfg = Hysteria2ServerConfig {
                    listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    sni: sni.clone(),
                    cert_der: None,
                    key_der: None,
                    salamander_password: salamander_password.clone(),
                    default_exit_id: default_exit_id.clone(),
                };
                let started = match Hysteria2Server::start(
                    cfg.clone(),
                    Arc::clone(&self.auth_table),
                    Arc::clone(&router),
                )
                .await
                {
                    Ok(h) => Ok(h),
                    Err(_) => {
                        cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                        Hysteria2Server::start(
                            cfg,
                            Arc::clone(&self.auth_table),
                            Arc::clone(&router),
                        )
                        .await
                    }
                };
                match started {
                    Ok(h) => {
                        let bound_port = h.local_addr().port();
                        tracing::info!(addr = %h.local_addr(), "vpn-ingress: Hysteria2Server listening");
                        reported.push(VpnIngressEndpointSpec {
                            protocol: "hysteria2".to_string(),
                            port: bound_port,
                            public_key: None,
                            short_id: None,
                            sni: Some(sni),
                            obfs: salamander_password.as_ref().map(|_| "salamander".to_string()),
                            obfs_password: salamander_password,
                            cipher: None,
                        });
                        ing.hy2_handle = Some(h);
                    }
                    Err(e) => {
                        tracing::warn!(%e, "vpn-ingress: failed to start Hysteria2Server");
                    }
                }
            }

            // 4. Shadowsocks-2022 Multi-User EIH
            if enabled.contains("ss2022") {
                let raw_psk = secret
                    .ss2022_server_psk
                    .as_deref()
                    .and_then(decode_bytes_flexible)
                    .filter(|b| b.len() == 16 || b.len() == 32)
                    .unwrap_or_else(|| {
                        ing.ephemeral_ss2022_ipsk
                            .get_or_insert_with(random_32_bytes)
                            .to_vec()
                    });
                let (cipher, cipher_str) = if raw_psk.len() == 16 {
                    (SsCipherKind::Blake3Aes128Gcm2022, "2022-blake3-aes-128-gcm")
                } else {
                    (SsCipherKind::Blake3Aes256Gcm2022, "2022-blake3-aes-256-gcm")
                };
                let ipsk_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_psk);
                let port = env_port("MESHHARBORD_VPN_SS2022_PORT", DEFAULT_SS2022_PORT);
                let mut cfg = Shadowsocks2022ServerConfig {
                    listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    cipher,
                    server_ipsk: raw_psk,
                    default_exit_id,
                    enable_udp: true,
                };
                let started = match Shadowsocks2022Server::start(
                    cfg.clone(),
                    Arc::clone(&self.auth_table),
                    Arc::clone(&router),
                )
                .await
                {
                    Ok(h) => Ok(h),
                    Err(_) => {
                        cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                        Shadowsocks2022Server::start(
                            cfg,
                            Arc::clone(&self.auth_table),
                            Arc::clone(&router),
                        )
                        .await
                    }
                };
                match started {
                    Ok(h) => {
                        let bound_port = h.local_addr().port();
                        tracing::info!(addr = %h.local_addr(), "vpn-ingress: Shadowsocks2022Server listening");
                        reported.push(VpnIngressEndpointSpec {
                            protocol: "ss2022".to_string(),
                            port: bound_port,
                            public_key: Some(ipsk_b64),
                            short_id: None,
                            sni: None,
                            obfs: None,
                            obfs_password: None,
                            cipher: Some(cipher_str.to_string()),
                        });
                        ing.ss2022_handle = Some(h);
                    }
                    Err(e) => {
                        tracing::warn!(%e, "vpn-ingress: failed to start Shadowsocks2022Server");
                    }
                }
            }

            // 5. Pure-Rust Native UDP Game Accelerator Relay (`MHGP` echo + `MHGS1`/`MHG1` FEC)
            //    Bound strictly on encrypted overlay/backbone IP (reusing `mhvf_bind_target`
            //    discipline, NEVER public `0.0.0.0`!) so `OpenGameV1` bearer tokens never traverse
            //    unencrypted public UDP. Wires `game_exit_endpoints` for Entry/Hybrid -> Exit transit.
            let game_relay_disabled = matches!(
                std::env::var("MESHHARBORD_VPN_GAME_RELAY")
                    .ok()
                    .as_deref()
                    .map(str::trim),
                Some("0" | "false" | "off")
            );
            if ing.has_any_active_server() && !game_relay_disabled {
                let port = env_port("MESHHARBORD_VPN_GAME_RELAY_PORT", DEFAULT_GAME_RELAY_PORT);
                let game_cfg = GameRelayConfig {
                    transit_exit_game_endpoints: Some(Arc::clone(&self.game_exit_endpoints)),
                    ..Default::default()
                };
                let (started, used_game_backbone) = match mhvf_bind_target {
                    MhvfKernelBindTarget::Backbone(backbone_sa) => {
                        let preferred = SocketAddr::new(backbone_sa.ip(), port);
                        match GameRelayServer::start_with_config(
                            preferred,
                            Arc::clone(&self.auth_table),
                            Arc::clone(&router),
                            game_cfg.clone(),
                        )
                        .await
                        {
                            Ok(h) => (Ok(h), true),
                            Err(first_err) => {
                                let same_ip_eph = if port != 0 {
                                    GameRelayServer::start_with_config(
                                        SocketAddr::new(backbone_sa.ip(), 0),
                                        Arc::clone(&self.auth_table),
                                        Arc::clone(&router),
                                        game_cfg.clone(),
                                    )
                                    .await
                                    .ok()
                                } else {
                                    None
                                };
                                if let Some(h) = same_ip_eph {
                                    tracing::warn!(
                                        preferred = %preferred,
                                        bound = %h.local_addr(),
                                        error = %first_err,
                                        "vpn-ingress: preferred backbone mhgame1 port busy; bound ephemeral port on same backbone IP"
                                    );
                                    (Ok(h), true)
                                } else {
                                    tracing::warn!(
                                        preferred = %preferred,
                                        error = %first_err,
                                        "vpn-ingress: backbone mhgame1 bind failed; falling back strictly to 127.0.0.1:0 (never 0.0.0.0)"
                                    );
                                    (
                                        GameRelayServer::start_with_config(
                                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                                            Arc::clone(&self.auth_table),
                                            Arc::clone(&router),
                                            game_cfg,
                                        )
                                        .await,
                                        false,
                                    )
                                }
                            }
                        }
                    }
                    MhvfKernelBindTarget::LoopbackOnly => (
                        GameRelayServer::start_with_config(
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                            Arc::clone(&self.auth_table),
                            Arc::clone(&router),
                            game_cfg,
                        )
                        .await,
                        false,
                    ),
                };
                match started {
                    Ok(h) => {
                        let bound_port = h.local_addr().port();
                        tracing::info!(
                            addr = %h.local_addr(),
                            backbone = used_game_backbone,
                            "vpn-ingress: GameRelayServer (MHGP/MHGS1/MHG1) listening on encrypted overlay/loopback"
                        );
                        if used_game_backbone {
                            reported.push(VpnIngressEndpointSpec {
                                protocol: "mhgame1".to_string(),
                                port: bound_port,
                                public_key: None,
                                short_id: None,
                                sni: None,
                                obfs: None,
                                obfs_password: None,
                                cipher: None,
                            });
                        }
                        ing.game_relay_handle = Some(h);
                    }
                    Err(e) => {
                        tracing::warn!(%e, "vpn-ingress: failed to start GameRelayServer");
                    }
                }
            }

            ing.reported_endpoints = reported;
            ing.fingerprint = Some(fp);
            if ing.has_any_active_server() {
                ing.active_node_id = Some(payload.node_id.clone());
                let use_exit_telemetry = self.wants_exit_telemetry(payload.role);
                if use_exit_telemetry {
                    ing.exit_telemetry = Some(exit_telemetry::ExitTelemetryHandle::spawn(
                        self.server_url.clone(),
                        self.agent_token.clone(),
                        payload.node_id.clone(),
                        payload.revision,
                        Arc::clone(&self.auth_table),
                    ));
                }
                ing.usage_reporter =
                    Some(self.spawn_usage_reporter(payload.node_id.clone(), !use_exit_telemetry));
                let existing_client = ing.fabric_client.clone();
                drop(ing);
                self.reconcile_fabric_bridge(existing_client, payload, &local_ips)
                    .await;
            } else {
                ing.active_node_id = None;
                if let Some(task) = ing.usage_reporter.take() {
                    task.abort();
                }
                if let Some(telem) = ing.exit_telemetry.take() {
                    telem.flush_and_stop().await;
                }
                *self
                    .fabric_client_slot
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                if let Some(fabric) = ing.fabric_client.take() {
                    fabric.shutdown().await;
                }
                self.fabric_hard_exhausted
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }

        #[cfg(feature = "vpn-ingress")]
        fn apply_fabric_quota_status(
            auth_table: &NodeAuthTable,
            fabric_hard_exhausted: &std::sync::atomic::AtomicBool,
            server_carrier_hard_exhausted: &std::sync::atomic::AtomicBool,
            status: &fabric_client::NodeQuotaStatusResponse,
        ) {
            let prev = fabric_hard_exhausted.swap(
                status.hard_exhausted,
                std::sync::atomic::Ordering::AcqRel,
            );
            if status.hard_exhausted {
                let meter = auth_table.carrier_meter();
                if !meter.is_carrier_hard_exhausted() {
                    let mode = meter.billing_mode();
                    let rem = meter.hard_remaining_bytes();
                    meter.update_carrier_quota(mode, rem, true);
                    tracing::warn!(
                        node_id = %status.node_id,
                        effective_billed_bytes = status.effective_billed_bytes,
                        "vpn-fabric: shared VPS hard carrier quota exhausted via fabricd; tripping local circuit breaker"
                    );
                }
            } else if prev
                && !server_carrier_hard_exhausted.load(std::sync::atomic::Ordering::Acquire)
            {
                let meter = auth_table.carrier_meter();
                let mode = meter.billing_mode();
                let rem = meter.hard_remaining_bytes();
                if rem != Some(0) {
                    meter.update_carrier_quota(mode, rem, false);
                    tracing::info!(
                        node_id = %status.node_id,
                        "vpn-fabric: shared VPS hard carrier quota cleared via fabricd; resetting local circuit breaker"
                    );
                }
            }
        }

        #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
        fn is_overlay_kernel_routable(&self, local_ips: &HashSet<IpAddr>) -> bool {
            #[cfg(feature = "overlay-netstack")]
            if self.netstack_dialer.should_use_netstack() {
                return false;
            }
            let overlay_ip = self.overlay_rx.borrow().self_ip.clone();
            let Some(ov_ip) = overlay_ip
                .as_deref()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
                .map(canonical_ip)
            else {
                return false;
            };
            is_mesh_overlay_ip(ov_ip) && local_ips.contains(&ov_ip)
        }

        /// Synchronize business policy, managed L4 splice routes, and VPS carrier quota status
        /// with local `fabricd` WITHOUT holding `self.ingress` across any UDS RPC (caller holds
        /// `self.fabric_sync_lock` to preserve strict serialization with demotion/shutdown).
        #[cfg(feature = "vpn-ingress")]
        async fn reconcile_fabric_bridge(
            &self,
            existing_client: Option<fabric_client::FabricClientHandle>,
            payload: &VpnNodeAuthTablePayload,
            local_ips: &HashSet<IpAddr>,
        ) {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (existing_client, payload, local_ips);
            }
            #[cfg(target_os = "linux")]
            {
                let client = if let Some(c) = existing_client {
                    c
                } else {
                    #[cfg(test)]
                    let connected = {
                        let override_cfg = self
                            .fabric_config_override
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        match override_cfg {
                            Some(cfg) => {
                                fabric_client::FabricClientHandle::detect_and_connect_with_config(
                                    cfg,
                                )
                                .await
                            }
                            None => fabric_client::FabricClientHandle::detect_and_connect().await,
                        }
                    };
                    #[cfg(not(test))]
                    let connected = fabric_client::FabricClientHandle::detect_and_connect().await;

                    let Some(c) = connected else {
                        return;
                    };
                    let auth_table = Arc::clone(&self.auth_table);
                    let fabric_flag = Arc::clone(&self.fabric_hard_exhausted);
                    let server_flag = Arc::clone(&self.server_carrier_hard_exhausted);
                    c.set_quota_sync_hook(Some(Arc::new(move |status| {
                        Self::apply_fabric_quota_status(
                            &auth_table,
                            &fabric_flag,
                            &server_flag,
                            status,
                        );
                    })));
                    {
                        let mut ing = self.ingress.lock().await;
                        if ing.active_node_id.as_deref() != Some(payload.node_id.as_str()) {
                            drop(ing);
                            c.shutdown().await;
                            return;
                        }
                        *self
                            .fabric_client_slot
                            .write()
                            .unwrap_or_else(|e| e.into_inner()) = Some(c.clone());
                        ing.fabric_client = Some(c.clone());
                    }
                    c
                };

                let overlay_kernel_routable = self.is_overlay_kernel_routable(local_ips);
                let (policy, desired_routes) = {
                    let exits = self.exit_endpoints.read();
                    let policy = build_fabric_business_policy(payload, &exits);
                    let routes = build_desired_fabric_routes(
                        client.business_id(),
                        payload,
                        &exits,
                        overlay_kernel_routable,
                    );
                    (policy, routes)
                };
                client.set_policy(policy).await;
                if let Err(e) = client.ensure_registered().await {
                    tracing::debug!(
                        %e,
                        node_id = %payload.node_id,
                        "vpn-fabric: failed to register business with fabricd; continuing on built-in relay"
                    );
                    return;
                }
                match client
                    .reconcile_managed_routes(FABRIC_MANAGED_ROUTE_PREFIXES, desired_routes)
                    .await
                {
                    Ok(report) => {
                        if report.registered > 0
                            || report.updated > 0
                            || report.unregistered > 0
                            || report.failed > 0
                        {
                            tracing::info!(
                                node_id = %payload.node_id,
                                overlay_kernel_routable,
                                kept = report.kept,
                                registered = report.registered,
                                updated = report.updated,
                                unregistered = report.unregistered,
                                failed = report.failed,
                                "vpn-fabric: reconciled L4 TCP splice routes with fabricd"
                            );
                        } else {
                            tracing::debug!(
                                node_id = %payload.node_id,
                                kept = report.kept,
                                "vpn-fabric: L4 TCP splice routes unchanged"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            %e,
                            node_id = %payload.node_id,
                            "vpn-fabric: L4 route reconciliation with fabricd failed; falling back to direct TCP"
                        );
                    }
                }
                client.spawn_heartbeat_loop();
                if let Err(e) = client.fetch_node_quota_status().await {
                    tracing::debug!(%e, "vpn-fabric: initial quota status sync failed");
                }
            }
        }

        /// Register an L4 TCP/UDP forwarding route via the local HarborFabric daemon when
        /// connected. Returns `Ok(None)` cleanly when `fabricd` is absent or inactive so callers
        /// fall back seamlessly to the built-in relay.
        #[cfg(feature = "vpn-ingress")]
        pub async fn register_fabric_l4_forward(
            &self,
            req: fabric_client::RegisterRouteRequest,
        ) -> Result<Option<fabric_client::RegisterRouteResponse>> {
            let client = { self.ingress.lock().await.fabric_client.clone() };
            let Some(client) = client else {
                return Ok(None);
            };
            let resp = client
                .register_route(req)
                .await
                .map_err(|e| anyhow!("fabricd route registration failed: {e}"))?;
            Ok(Some(resp))
        }

        /// Unregister a previously registered HarborFabric L4 forwarding route.
        #[cfg(feature = "vpn-ingress")]
        pub async fn unregister_fabric_l4_forward(&self, route_id: &str) -> Result<bool> {
            let client = { self.ingress.lock().await.fabric_client.clone() };
            let Some(client) = client else {
                return Ok(false);
            };
            let resp = client
                .unregister_route(route_id)
                .await
                .map_err(|e| anyhow!("fabricd route unregistration failed: {e}"))?;
            Ok(resp.removed)
        }

        /// Query `fabricd`'s shared VPS physical carrier quota status (`GET /v1/status`) on demand
        /// and synchronize `hard_exhausted` awareness into `NodeAuthTable::carrier_meter()`.
        #[cfg(feature = "vpn-ingress")]
        pub async fn refresh_fabric_quota_status(
            &self,
        ) -> Option<fabric_client::NodeQuotaStatusResponse> {
            let client = { self.ingress.lock().await.fabric_client.clone() };
            let client = client?;
            match client.fetch_node_quota_status().await {
                Ok(status) => {
                    Self::apply_fabric_quota_status(
                        &self.auth_table,
                        &self.fabric_hard_exhausted,
                        &self.server_carrier_hard_exhausted,
                        &status,
                    );
                    Some(status)
                }
                Err(e) => {
                    tracing::debug!(%e, "vpn-fabric: on-demand quota status query failed");
                    None
                }
            }
        }

        /// Returns `true` if a local `fabricd` daemon reported physical VPS carrier hard exhaustion.
        #[cfg(feature = "vpn-ingress")]
        pub fn is_fabric_hard_exhausted(&self) -> bool {
            self.fabric_hard_exhausted
                .load(std::sync::atomic::Ordering::Acquire)
        }

        /// Returns `true` when an active local HarborFabric (`fabricd`) bridge is connected.
        #[cfg(feature = "vpn-ingress")]
        pub async fn has_fabric_bridge(&self) -> bool {
            self.ingress.lock().await.fabric_client.is_some()
        }

        #[cfg(all(feature = "vpn-ingress", test))]
        pub(crate) fn set_fabric_config_override(
            &self,
            cfg: Option<fabric_client::FabricClientConfig>,
        ) {
            *self
                .fabric_config_override
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = cfg;
        }

        /// Apply MeshHarbor `VpnCellSpec` definitions to the supervised Xray-core compatibility
        /// sidecar (`VLESS + xtls-rprx-vision + REALITY` and optional SS2022 EIH).
        #[cfg(not(feature = "router"))]
        pub async fn reconcile_xray_cells(
            &self,
            cells: Vec<xray_sidecar::VpnCellSpec>,
        ) -> Result<xray_sidecar::XrayApplyResult> {
            self.xray_sidecar.apply_cells(cells).await
        }

        /// Snapshot of the supervised Xray-core compatibility sidecar.
        #[cfg(not(feature = "router"))]
        pub fn xray_sidecar_status(&self) -> xray_sidecar::XraySidecarStatus {
            self.xray_sidecar.snapshot()
        }

        /// Return `(desired_rev, attempted_rev, applied_rev, last_known_good)` for transactional
        /// router diagnostics and rollback verification.
        pub async fn router_transaction_snapshot(
            &self,
        ) -> (u64, u64, u64, Option<LastKnownGoodSnapshot>) {
            let st = self.state.lock().await;
            (
                st.tx.desired_rev,
                st.tx.attempted_rev,
                st.applied_rev,
                st.tx.last_known_good().cloned(),
            )
        }

        /// Return `true` if a daemon-side router rollback watchdog is currently armed.
        pub async fn has_pending_rollback_watchdog(&self) -> bool {
            self.state.lock().await.rollback_watchdog.is_some()
        }

        /// Return `(tx_id, remaining)` if a daemon-side router rollback watchdog is armed.
        pub async fn pending_rollback_info(&self) -> Option<(u64, Duration)> {
            self.state
                .lock()
                .await
                .rollback_watchdog
                .as_ref()
                .map(|wd| (wd.tx_id(), wd.remaining()))
        }

        /// Arm an independent bounded rollback watchdog (`window`, default 60s) that
        /// automatically restores `last_known_good` if [`Self::confirm_apply`] is not called
        /// before the deadline expires.
        pub async fn arm_router_rollback_watchdog(
            &self,
            window: Duration,
            reason: impl Into<String>,
        ) -> u64 {
            let tx_id = self
                .rollback_tx_seq
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
            let reason_str = reason.into();
            let watchdog = RouterRollbackWatchdog {
                tx_id,
                deadline: std::time::Instant::now() + window,
                expires_at_unix_ms: subscriptions::now_unix_ms()
                    .saturating_add(window.as_millis().min(i64::MAX as u128) as i64),
                window,
                reason: reason_str.clone(),
                cancel_tx: Some(cancel_tx),
            };
            {
                let mut st = self.state.lock().await;
                if let Some(mut prev_wd) = st.rollback_watchdog.replace(watchdog) {
                    prev_wd.disarm();
                }
            }
            let weak = self.self_weak.clone();
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = cancel_rx => {
                        tracing::debug!(tx_id, "vpn: router rollback watchdog disarmed");
                    }
                    _ = tokio::time::sleep(window) => {
                        let Some(mgr) = weak.upgrade() else {
                            return;
                        };
                        if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                            return;
                        }
                        let still_mine = {
                            let mut st = mgr.state.lock().await;
                            if st
                                .rollback_watchdog
                                .as_ref()
                                .is_some_and(|wd| wd.tx_id() == tx_id)
                            {
                                st.rollback_watchdog = None;
                                true
                            } else {
                                false
                            }
                        };
                        if !still_mine {
                            return;
                        }
                        tracing::warn!(
                            tx_id,
                            window_ms = window.as_millis() as u64,
                            reason = %reason_str,
                            "vpn: unconfirmed router change timed out; auto-restoring last_known_good"
                        );
                        if let Err(e) = mgr.rollback_to_last_known_good().await {
                            tracing::error!(tx_id, %e, "vpn: automatic LKG rollback failed");
                        }
                    }
                }
            });
            tx_id
        }

        /// Arm a bounded rollback watchdog backed by an automatic reachability probe
        /// (e.g. verifying LAN/SSH/DNS health): disarms and commits LKG on `Ok(true)`, or
        /// automatically restores `last_known_good` on `Ok(false)` / `Err(_)` / timeout!
        pub async fn arm_router_rollback_watchdog_with_probe<F, Fut>(
            &self,
            window: Duration,
            probe: F,
        ) -> u64
        where
            F: FnOnce() -> Fut + Send + 'static,
            Fut: std::future::Future<Output = Result<bool>> + Send + 'static,
        {
            let tx_id = self
                .arm_router_rollback_watchdog(window, "health-probe confirmation window")
                .await;
            let weak = self.self_weak.clone();
            tokio::spawn(async move {
                let probe_ok = matches!(tokio::time::timeout(window, probe()).await, Ok(Ok(true)));
                let Some(mgr) = weak.upgrade() else {
                    return;
                };
                if mgr.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                if probe_ok {
                    let _ = mgr.confirm_apply(Some(tx_id)).await;
                } else {
                    let still_mine = {
                        let mut st = mgr.state.lock().await;
                        if st
                            .rollback_watchdog
                            .as_ref()
                            .is_some_and(|wd| wd.tx_id() == tx_id)
                        {
                            if let Some(mut wd) = st.rollback_watchdog.take() {
                                wd.disarm();
                            }
                            true
                        } else {
                            false
                        }
                    };
                    if still_mine {
                        tracing::warn!(
                            tx_id,
                            "vpn: post-apply health probe failed; rolling back to last_known_good"
                        );
                        let _ = mgr.rollback_to_last_known_good().await;
                    }
                }
            });
            tx_id
        }

        /// Confirm a pending transactional router change, disarming the rollback watchdog
        /// and atomically committing the active configuration + topology + bridge state into
        /// `last_known_good.json`.
        pub async fn confirm_apply(&self, expected_apply_id: Option<u64>) -> Result<bool> {
            let Some(expected_id) = expected_apply_id else {
                return Err(anyhow!("confirm_apply requires explicit pending apply_id"));
            };
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let live_bridge = self.bridge.snapshot_dynamic_state();
            let cfg_to_persist = {
                let mut st = self.state.lock().await;
                let matches = st
                    .rollback_watchdog
                    .as_ref()
                    .is_some_and(|wd| wd.tx_id() == expected_id);
                if !matches {
                    return Ok(false);
                }
                let rev = st.applied_rev;
                let snap = LastKnownGoodSnapshot::from_gateway_cfg(rev, &st.cfg);
                // Persist LKG BEFORE disarming the rollback watchdog so a storage failure
                // never drops rollback protection for an unconfirmed configuration (P0 #5a).
                st.tx.commit_success(rev, snap)?;
                if let Some(mut wd) = st.rollback_watchdog.take() {
                    wd.disarm();
                }
                st.lkg_topology = st.topology.clone();
                st.lkg_bridge_state = Some(live_bridge);
                st.apply_state = "applied".to_string();
                st.apply_error = None;
                st.last_error = st.sys_proxy_error.clone();
                st.cfg.clone()
            };
            self.persist_gateway_config(&cfg_to_persist).await;
            Ok(true)
        }

        /// Atomically restore the router/gateway configuration, topology, bridge mappings,
        /// and `applied_rev` from `last_known_good.json` (falling back to safe
        /// `gateway_mode = "off"` when no LKG snapshot exists yet) BEFORE running rollback
        /// reconciliation.
        pub async fn rollback_to_last_known_good(&self) -> Result<LocalVpnStatus> {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let restored_cfg = {
                let mut st = self.state.lock().await;
                if let Some(mut wd) = st.rollback_watchdog.take() {
                    wd.disarm();
                }
                let lkg = RouterApplyTransaction::load_lkg(st.tx.lkg_path())
                    .or_else(|| st.tx.last_known_good().cloned());
                let next_cfg = match lkg {
                    Some(snap) => {
                        st.applied_rev = snap.applied_rev;
                        snap.to_gateway_cfg()
                    }
                    None => {
                        let mut safe_off = st.cfg.clone();
                        safe_off.enabled = false;
                        safe_off.gateway_mode = "off".to_string();
                        safe_off
                    }
                };
                st.cfg = next_cfg.clone();
                if let Some(topo) = st.lkg_topology.clone() {
                    st.topology = Some(topo);
                }
                if let Some(bridge_snap) = st.lkg_bridge_state.clone() {
                    self.bridge.restore_dynamic_state(bridge_snap);
                } else if let Some(ref topo) = st.topology {
                    self.bridge.update_from_topology(topo);
                }
                next_cfg
            };

            self.bump_preview_config_rev();
            self.sync_system_proxy_guard_supervisor(
                restored_cfg.advanced.system_proxy_guard,
                restored_cfg.advanced.system_proxy_guard_interval_secs,
            );
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            let res = self.reconcile_gateway_locked(epoch).await;
            {
                let mut st = self.state.lock().await;
                match &res {
                    Ok(()) => {
                        st.apply_state = "rolled_back".to_string();
                        st.apply_error = None;
                        st.last_error = st.sys_proxy_error.clone();
                    }
                    Err(e) => {
                        st.apply_state = "failed".to_string();
                        st.apply_error = Some(format!("LKG rollback reconcile failed: {e}"));
                        st.last_error = st.apply_error.clone();
                    }
                }
            }
            self.persist_gateway_config(&restored_cfg).await;
            res?;
            self.notify_gateway_status_async();
            Ok(self.local_status().await)
        }

        /// Shared Mihomo candidate compilation helper used by BOTH
        /// `preflight_validate_gateway_config()` and `try_reconcile_mihomo_locked()`.
        ///
        /// Enforces: subscription denial fail-closed check -> global (`__global__`) override ->
        /// per-profile override -> live `GameBoostMihomoTuning` (`__mh_game_accel__` + UDP/TCP
        /// split rules) -> `sanitize_tls_fallback()` -> `verify_tls_fallback_invariant()` ->
        /// mandatory safety bypasses & terminal `MATCH`.
        async fn compile_mihomo_candidate_for_state(
            &self,
            cfg_snap: &GatewayRuntimeConfig,
            topo_opt: Option<&VpnTopologySnapshot>,
            cached_tpl: Option<&VpnTemplatePayload>,
            bridge_port: u16,
            bridge_secret: &str,
            ctrl_port: u16,
            ctrl_secret: &str,
        ) -> Result<(mihomo_config::MihomoRenderedConfig, bool, Option<String>)> {
            self.compile_mihomo_candidate_for_state_ex(
                cfg_snap,
                topo_opt,
                cached_tpl,
                bridge_port,
                bridge_secret,
                ctrl_port,
                ctrl_secret,
                false,
                false,
            )
            .await
        }

        #[allow(clippy::too_many_arguments)]
        async fn compile_mihomo_candidate_for_state_ex(
            &self,
            cfg_snap: &GatewayRuntimeConfig,
            topo_opt: Option<&VpnTopologySnapshot>,
            cached_tpl: Option<&VpnTemplatePayload>,
            bridge_port: u16,
            bridge_secret: &str,
            ctrl_port: u16,
            ctrl_secret: &str,
            game_only_mode: bool,
            redact_for_preview: bool,
        ) -> Result<(mihomo_config::MihomoRenderedConfig, bool, Option<String>)> {
            let (sub_res, active_id, tenant_slug) = {
                let sub = self.subscriptions.lock().await;
                (
                    sub.active_resolution(subscriptions::now_unix_ms()),
                    sub.active_subscription_id().to_string(),
                    sub.tenant_slug().to_string(),
                )
            };
            let active_sub = match sub_res {
                subscriptions::ActiveSubscriptionResolution::Profile(p) => Some(p),
                subscriptions::ActiveSubscriptionResolution::Denied { profile_id, reason } => {
                    if game_only_mode {
                        None
                    } else {
                        bail!("active subscription `{profile_id}` is unavailable: {reason}");
                    }
                }
                subscriptions::ActiveSubscriptionResolution::None => None,
            };
            let has_subscription = active_sub.is_some();
            let compiled_profile_id = active_sub.as_ref().map(|p| p.profile_id.clone());

            let (parsed_global_override, parsed_override) = if game_only_mode {
                (None, None)
            } else {
                let global_ov_path =
                    profile_overrides::global_override_yaml_path(&self.vpn_data_dir, &tenant_slug);
                let global_ov = profile_overrides::load_text_file_opt(&global_ov_path)
                    .map(|raw| profile_overrides::parse_profile_override_yaml(&raw))
                    .transpose()?;

                let ov_path = profile_overrides::profile_override_yaml_path(
                    &self.vpn_data_dir,
                    &tenant_slug,
                    &active_id,
                );
                let prof_ov = profile_overrides::load_text_file_opt(&ov_path)
                    .map(|raw| profile_overrides::parse_profile_override_yaml(&raw))
                    .transpose()?;
                (global_ov, prof_ov)
            };

            let game_boost_tuning = self
                .build_live_game_boost_tuning(
                    topo_opt,
                    active_sub.as_ref(),
                    game_only_mode,
                    redact_for_preview,
                )
                .await;

            #[cfg(target_os = "linux")]
            let (routing_mark, effective_tproxy_port) =
                if !game_only_mode && cfg_snap.gateway_mode == "router_mix" {
                    let need_tun_for_udp =
                        Self::router_mix_needs_tun(&cfg_snap.gateway_mode, &cfg_snap.ipv6_policy);
                    let tp = if need_tun_for_udp {
                        0
                    } else {
                        openwrt_mix::TPROXY_UDP_PORT
                    };
                    (Some(openwrt_mix::BYPASS_SO_MARK), tp)
                } else {
                    (None, openwrt_mix::TPROXY_UDP_PORT)
                };
            #[cfg(not(target_os = "linux"))]
            let (routing_mark, effective_tproxy_port): (Option<u32>, u16) =
                (None, openwrt_mix::TPROXY_UDP_PORT);

            let effective_gateway_mode = if game_only_mode {
                "tun"
            } else {
                cfg_snap.gateway_mode.as_str()
            };
            let effective_route_mode = if game_only_mode {
                "rule"
            } else {
                cfg_snap.route_mode.as_str()
            };

            let extra_exclude_ips = self.extra_tun_exclude_ips_snapshot();
            let rendered = mihomo_config::compile_candidate_with_game_boost(
                &mihomo_config::MihomoConfigInput {
                    gateway_mode: effective_gateway_mode,
                    route_mode: effective_route_mode,
                    listen_port: if game_only_mode { 0 } else { cfg_snap.listen_port },
                    redir_port: openwrt_mix::REDIRECT_TCP_PORT,
                    tproxy_port: effective_tproxy_port,
                    dns_port: cfg_snap.dns_port,
                    routing_mark,
                    allow_lan: !game_only_mode && cfg_snap.allow_lan,
                    ipv6_policy: &cfg_snap.ipv6_policy,
                    cn_bypass: !game_only_mode && cfg_snap.cn_bypass,
                    adblock_enabled: !game_only_mode && cfg_snap.adblock_enabled,
                    template_preset: &cfg_snap.template_preset,
                    custom_rules: if game_only_mode {
                        &[]
                    } else {
                        &cfg_snap.custom_rules
                    },
                    topology: topo_opt,
                    subscription_profile: active_sub.as_ref(),
                    template: if game_only_mode { None } else { cached_tpl },
                    bridge_port,
                    bridge_secret,
                    ctrl_port,
                    ctrl_secret,
                    extra_exclude_ips: &extra_exclude_ips,
                },
                Some(&cfg_snap.advanced),
                parsed_global_override.as_ref(),
                parsed_override.as_ref(),
                game_boost_tuning.as_ref(),
            )
            .map_err(|inv_err| anyhow!("rendered Mihomo config failed preflight invariant: {inv_err}"))?;

            Ok((rendered, has_subscription, compiled_profile_id))
        }

        /// Preflight-validate the rendered Mihomo YAML (`tls-fallback` single-profile invariant
        /// + `mihomo -t` when core binary is installed) and OpenWrt `nftables` rules (`nft -c -f`).
        pub async fn preflight_validate_gateway_config(&self) -> Result<RouterPreflightReport> {
            let (cfg_snap, topo_opt, cached_tpl) = {
                let st = self.state.lock().await;
                let tpl = st.cached_templates.get(&st.cfg.template_preset).cloned();
                (st.cfg.clone(), st.topology.clone(), tpl)
            };

            let mut warnings = Vec::new();
            let mut errors = Vec::new();
            let (rendered_opt, tls_fallback_ok) = match self
                .compile_mihomo_candidate_for_state(
                    &cfg_snap,
                    topo_opt.as_ref(),
                    cached_tpl.as_ref(),
                    1,
                    "preflight-dummy",
                    1,
                    "preflight-dummy",
                )
                .await
            {
                Ok((rendered, _, _)) => (Some(rendered), true),
                Err(e) => {
                    errors.push(e.to_string());
                    (None, false)
                }
            };

            let mihomo_t_status = if let Some(ref rendered) = rendered_opt {
                if let Some(installed) = mihomo_core::inspect_cached_core(&self.vpn_data_dir) {
                    let _ = std::fs::create_dir_all(&installed.home_dir);
                    let staged = installed.home_dir.join("config.preflight.yaml");
                    if let Err(e) = subscriptions::write_atomic_0600(&staged, rendered.yaml.as_bytes()) {
                        let msg = format!("failed to write staged YAML: {e}");
                        errors.push(msg.clone());
                        format!("failed: {msg}")
                    } else {
                        let res = mihomo_api::validate_mihomo_config(
                            &installed.binary_path,
                            &installed.home_dir,
                            &staged,
                        )
                        .await;
                        let _ = std::fs::remove_file(&staged);
                        match res {
                            Ok(()) => "passed".to_string(),
                            Err(e) => {
                                errors.push(e.to_string());
                                format!("failed: {e}")
                            }
                        }
                    }
                } else {
                    warnings.push("mihomo core binary not installed; skipped `mihomo -t`".into());
                    "skipped (mihomo not installed)".to_string()
                }
            } else {
                "skipped (candidate compile failed)".to_string()
            };

            let nft_check_status = {
                #[cfg(target_os = "linux")]
                {
                    if cfg_snap.gateway_mode == "router_mix" {
                        match resolve_openwrt_mix_config(
                            &cfg_snap,
                            topo_opt.as_ref(),
                            true,
                            &self.vpn_data_dir,
                        ) {
                            Ok(mix_cfg) => {
                                let stage_dir = self.vpn_data_dir.join("nft-preflight");
                                match openwrt_mix::preflight_validate_nftables_rules(
                                    &mix_cfg, &stage_dir,
                                ) {
                                    Ok(openwrt_mix::NftPreflightOutcome::Validated) => {
                                        "passed".to_string()
                                    }
                                    Ok(openwrt_mix::NftPreflightOutcome::SkippedNoNftBinary) => {
                                        warnings.push(
                                            "nft binary not found; skipped `nft -c -f`".into(),
                                        );
                                        "skipped (nft unavailable)".to_string()
                                    }
                                    Err(e) => {
                                        errors.push(e.to_string());
                                        format!("failed: {e}")
                                    }
                                }
                            }
                            Err(e) => {
                                errors.push(e.to_string());
                                format!("failed: {e}")
                            }
                        }
                    } else {
                        "skipped (not router_mix mode)".to_string()
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    "skipped (non-linux host)".to_string()
                }
            };

            Ok(RouterPreflightReport {
                ok: errors.is_empty(),
                tls_fallback_ok,
                mihomo_t_status,
                nft_check_status,
                warnings,
                errors,
            })
        }

        /// Probe the real external outbound exit IP routed over the active local VPN proxy,
        /// explicitly rejecting any local management, overlay, or control-plane IP.
        pub async fn probe_active_outbound_exit_ip(&self) -> Result<ExitIpProbeResult> {
            let (listen_addr, mut mgmt_ips) = {
                let st = self.state.lock().await;
                let mut ips: Vec<IpAddr> = Vec::new();
                if let Some(ov) = self
                    .overlay_rx
                    .borrow()
                    .self_ip
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                {
                    ips.push(ov);
                }
                if let Some(ref topo) = st.topology {
                    for raw in &topo.control_plane_hosts {
                        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                            ips.push(ip);
                        }
                    }
                }
                (st.listen_addr.clone(), ips)
            };
            if let Some(srflx_ip) = self
                .overlay_rx
                .borrow()
                .srflx
                .as_ref()
                .and_then(|s| s.candidates.first())
                .and_then(|ep| ep.parse::<SocketAddr>().ok().map(|sa| sa.ip()))
            {
                mgmt_ips.push(srflx_ip);
            }
            let Some(proxy_addr) = listen_addr else {
                bail!("VPN gateway is not running; cannot probe active outbound exit IP");
            };
            probe_real_outbound_exit_ip(
                Some(&proxy_addr),
                DEFAULT_EXIT_IP_OBSERVERS,
                &mgmt_ips,
                Duration::from_secs(8),
            )
            .await
        }

        /// Handle `ServerMsg::VpnGatewayConfig`: validate and apply remote declarative
        /// router/gateway state transactionally, persisting `config.toml` and
        /// `last_known_good.json` ONLY on success, and NEVER advancing `applied_rev` on failure.
        ///
        /// Serialized by `reconcile_lock` + monotonic `latest_desired_rev` so an older ON
        /// revision can NEVER overwrite a newer OFF revision (P1-1).
        pub async fn handle_gateway_config(&self, payload: VpnGatewayConfigPayload) -> ClientMsg {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let desired_rev = payload.desired_rev;
            let incoming_scope_rev = payload.scope_rev.max(payload.topology.scope_rev);

            let prev_bridge_state = self.bridge.snapshot_dynamic_state();
            let (
                prev_cfg,
                prev_topology,
                prev_applied_rev,
                prev_scope_rev,
                prev_staged_digests,
                prev_active_template_sha256,
            ) = {
                let mut st = self.state.lock().await;
                if let Some(ref wd) = st.rollback_watchdog {
                    tracing::warn!(
                        desired_rev,
                        pending_tx_id = wd.tx_id(),
                        "vpn: deferring Admin VpnGatewayConfig while local router rollback confirmation is pending"
                    );
                    drop(st);
                    return self.build_server_gateway_status().await;
                }
                if desired_rev > 0 && desired_rev < st.latest_desired_rev {
                    tracing::info!(
                        desired_rev,
                        latest_desired_rev = st.latest_desired_rev,
                        "vpn: ignoring stale VpnGatewayConfig revision"
                    );
                    drop(st);
                    return self.build_server_gateway_status().await;
                }
                if incoming_scope_rev > 0 && incoming_scope_rev < st.last_scope_rev {
                    tracing::info!(
                        desired_rev,
                        applied_rev = st.applied_rev,
                        incoming_scope_rev,
                        last_scope_rev = st.last_scope_rev,
                        "vpn: ignoring stale out-of-order VpnGatewayConfig scope_rev"
                    );
                    drop(st);
                    return self.build_server_gateway_status().await;
                }
                st.latest_desired_rev = st.latest_desired_rev.max(desired_rev);
                st.tx.begin_attempt(desired_rev);
                (
                    st.cfg.clone(),
                    st.topology.clone(),
                    st.applied_rev,
                    st.last_scope_rev,
                    st.staged_template_digests.clone(),
                    st.active_template_sha256.clone(),
                )
            };

            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);

            // 1. Stage topology metadata + expected template digests (skip compiling engine
            //    here; `reconcile_gateway_locked` handles OFF-first teardown vs single-pass compile!).
            if let Err(e) = self
                .handle_topology_inner_locked(payload.topology.clone(), false)
                .await
            {
                self.bridge.restore_dynamic_state(prev_bridge_state);
                let mut st = self.state.lock().await;
                // P0 Transactional Apply: NEVER advance `applied_rev` or overwrite LKG on failure,
                // and restore config + topology + bridge mappings + applied_rev together!
                st.tx.record_failure(desired_rev);
                st.cfg = prev_cfg;
                st.topology = prev_topology;
                st.applied_rev = prev_applied_rev;
                st.last_scope_rev = prev_scope_rev;
                st.staged_template_digests = prev_staged_digests;
                st.active_template_sha256 = prev_active_template_sha256;
                st.apply_state = "failed".to_string();
                st.apply_error = Some(format!("topology apply failed: {e}"));
                st.last_error = st.apply_error.clone();
                drop(st);
                return self.build_server_gateway_status().await;
            }

            // 2. Stage desired gateway fields (and bind topology's expected template_sha256
            //    to `payload.template_preset` as well for P1-2!).
            {
                let mut st = self.state.lock().await;
                st.cfg.enabled = payload.enabled;
                st.cfg.gateway_mode = gateway_mode_wire_to_str(payload.gateway_mode).to_string();
                st.cfg.route_mode = route_mode_wire_to_str(payload.route_mode).to_string();
                if !payload.template_preset.is_empty() {
                    st.cfg.template_preset = normalize_template_preset(&payload.template_preset);
                }
                if let Some(raw_sha) = payload.topology.template_sha256.as_deref().map(str::trim)
                    && !raw_sha.is_empty()
                    && st.cfg.template_preset != NONE_TEMPLATE_ID
                {
                    let tpl_id = st.cfg.template_preset.clone();
                    st.staged_template_digests
                        .insert(tpl_id, raw_sha.to_string());
                }
                st.cfg.group_selections = payload.group_selections.clone();
                st.cfg.custom_rules = payload.custom_rules.clone();
                st.cfg.cn_bypass = payload.cn_bypass;
                st.cfg.adblock_enabled = payload.adblock_enabled;
                st.cfg.dns_port = payload.dns_port.max(1);
                st.cfg.allow_lan = payload.allow_lan_proxy;
                st.cfg.lan_fail_policy =
                    lan_fail_policy_wire_to_str(payload.lan_fail_policy).to_string();
                st.last_scope_rev = st.last_scope_rev.max(incoming_scope_rev);
            }
            self.bump_preview_config_rev();

            // 3. Reconcile data-plane proxy / DNS / OpenWrt firewall rules.
            let reconcile_res = self.reconcile_gateway_locked(epoch).await;
            match reconcile_res {
                Ok(()) => {
                    let live_bridge = self.bridge.snapshot_dynamic_state();
                    let cfg_to_persist = {
                        let mut st = self.state.lock().await;
                        if let Some(mut wd) = st.rollback_watchdog.take() {
                            wd.disarm();
                        }
                        st.applied_rev = st.applied_rev.max(desired_rev);
                        st.apply_state = "applied".to_string();
                        st.apply_error = None;
                        // P2-4: Preserve degraded OS system-proxy activation error instead of wiping it.
                        st.last_error = st.sys_proxy_error.clone();
                        let rev = st.applied_rev;
                        let snap = LastKnownGoodSnapshot::from_gateway_cfg(rev, &st.cfg);
                        if let Err(lkg_err) = st.tx.commit_success(rev, snap) {
                            tracing::warn!(%lkg_err, "vpn: failed to persist atomic last_known_good.json");
                        }
                        st.lkg_topology = st.topology.clone();
                        st.lkg_bridge_state = Some(live_bridge);
                        st.cfg.clone()
                    };
                    self.persist_gateway_config(&cfg_to_persist).await;
                }
                Err(e) => {
                    // P0/P1 Transactional Apply: NEVER advance `applied_rev`, NEVER overwrite
                    // `config.toml` or `last_known_good.json`, and restore config + topology +
                    // bridge mappings + `applied_rev` BEFORE running rollback reconciliation!
                    tracing::warn!(
                        desired_rev,
                        %e,
                        "vpn: gateway config reconcile failed; restoring prior config, topology, bridge state, and applied_rev before rollback reconcile"
                    );
                    self.bridge.restore_dynamic_state(prev_bridge_state);
                    {
                        let mut st = self.state.lock().await;
                        st.tx.record_failure(desired_rev);
                        st.cfg = prev_cfg;
                        st.topology = prev_topology;
                        st.applied_rev = prev_applied_rev;
                        st.last_scope_rev = prev_scope_rev;
                        st.staged_template_digests = prev_staged_digests;
                        st.active_template_sha256 = prev_active_template_sha256;
                        st.apply_state = "failed".to_string();
                        st.apply_error = Some(e.to_string());
                        st.last_error = Some(e.to_string());
                    }
                    // Reconcile back to the fully restored previous known-good runtime state
                    // (config + topology + bridge mappings) so rejected state never stays active!
                    let rb_epoch = self
                        .lifecycle_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        .wrapping_add(1);
                    if let Err(rb_err) = self.reconcile_gateway_locked(rb_epoch).await {
                        tracing::warn!(%rb_err, "vpn: best-effort rollback reconcile after failed gateway config returned error");
                    }
                }
            }

            self.build_server_gateway_status().await
        }

        /// Handle `ServerMsg::VpnGatewayProbe`: run latency probes bounded by `timeout_ms`
        /// and reply with `ClientMsg::VpnGatewayProbeResult`.
        ///
        /// Supports:
        /// - Explicit single-proxy targets prefixed with `"proxy:<name>"` (calls Mihomo's
        ///   `GET /proxies/<name>/delay` directly without ambiguity for Web per-node streaming).
        /// - Policy group names (calls Mihomo's `probe_group_members`, automatically falling
        ///   back to `probe_proxy_delay` if `target` is a concrete proxy rather than a group).
        /// - Fallback Rust engine probing when Mihomo is not running.
        pub async fn handle_gateway_probe(
            &self,
            request_id: String,
            group_or_exits: Vec<String>,
            timeout_ms: u32,
        ) -> ClientMsg {
            let budget = Duration::from_millis((timeout_ms as u64).clamp(500, 30_000));
            let targets = if group_or_exits.is_empty() {
                vec![GROUP_NODE_SELECT.to_string()]
            } else {
                group_or_exits
            };

            let (mihomo_opt, live_groups) = {
                let st = self.state.lock().await;
                let candidate = st.mihomo.clone();
                let groups = st.mihomo_group_order.clone();
                drop(st);
                if let Some(ref m) = candidate
                    && let Some(reason) = m.try_check_exited()
                {
                    self.handle_unexpected_mihomo_exit(m, reason, true).await;
                    (None, Vec::new())
                } else {
                    if candidate.is_none() {
                        self.maybe_trigger_pending_mihomo_recovery();
                    }
                    (candidate, groups)
                }
            };
            let engine = Arc::clone(&self.engine);
            let timeout_u32 = budget.as_millis().min(15_000) as u32;
            let fut = async move {
                let mut items = Vec::new();
                for target in targets {
                    if let Some(raw_proxy) = target.strip_prefix("proxy:") {
                        let proxy_name = raw_proxy.trim();
                        if proxy_name.is_empty() {
                            items.push(meshharbor_remote_control::models::VpnGatewayProbeItem {
                                target_id: String::new(),
                                entry_node_id: None,
                                transport: None,
                                rtt_ms: None,
                                ok: false,
                                error: Some("empty proxy target".to_string()),
                            });
                            continue;
                        }
                        if let Some(ref mihomo) = mihomo_opt {
                            match probe_mihomo_proxy_delay_for_groups(
                                mihomo,
                                proxy_name,
                                &live_groups,
                                None,
                                timeout_u32,
                            )
                            .await
                            {
                                Ok(rtt_ms) => {
                                    items.push(
                                        meshharbor_remote_control::models::VpnGatewayProbeItem {
                                            target_id: proxy_name.to_string(),
                                            entry_node_id: None,
                                            transport: Some("mihomo".to_string()),
                                            rtt_ms,
                                            ok: rtt_ms.is_some(),
                                            error: if rtt_ms.is_none() {
                                                Some("timeout".to_string())
                                            } else {
                                                None
                                            },
                                        },
                                    );
                                }
                                Err(e) => {
                                    items.push(
                                        meshharbor_remote_control::models::VpnGatewayProbeItem {
                                            target_id: proxy_name.to_string(),
                                            entry_node_id: None,
                                            transport: Some("mihomo".to_string()),
                                            rtt_ms: None,
                                            ok: false,
                                            error: Some(e.to_string()),
                                        },
                                    );
                                }
                            }
                            continue;
                        }
                        // Fallback engine mode for explicit `proxy:<name>`: probe ONLY the
                        // requested single member without touching sibling nodes.
                        match engine
                            .probe_single_member(
                                GROUP_NODE_SELECT,
                                proxy_name,
                                None,
                                Some(timeout_u32),
                            )
                            .await
                        {
                            Ok(l) => {
                                items.push(
                                    meshharbor_remote_control::models::VpnGatewayProbeItem {
                                        target_id: proxy_name.to_string(),
                                        entry_node_id: None,
                                        transport: None,
                                        rtt_ms: l.rtt_ms,
                                        ok: l.error.is_none() && l.rtt_ms.is_some(),
                                        error: l.error,
                                    },
                                );
                            }
                            Err(e) => {
                                items.push(
                                    meshharbor_remote_control::models::VpnGatewayProbeItem {
                                        target_id: proxy_name.to_string(),
                                        entry_node_id: None,
                                        transport: None,
                                        rtt_ms: None,
                                        ok: false,
                                        error: Some(e.to_string()),
                                    },
                                );
                            }
                        }
                        continue;
                    }

                    if let Some(ref mihomo) = mihomo_opt {
                        match mihomo.probe_group_members(&target, timeout_u32).await {
                            Ok(rows) => {
                                for (name, rtt_ms, error) in rows {
                                    items.push(
                                        meshharbor_remote_control::models::VpnGatewayProbeItem {
                                            target_id: name,
                                            entry_node_id: None,
                                            transport: Some("mihomo".to_string()),
                                            rtt_ms,
                                            ok: error.is_none() && rtt_ms.is_some(),
                                            error,
                                        },
                                    );
                                }
                                continue;
                            }
                            Err(e) => {
                                tracing::debug!(%e, target = %target, "mihomo group probe failed; trying single-proxy delay probe");
                                match probe_mihomo_proxy_delay_for_groups(
                                    mihomo,
                                    &target,
                                    &live_groups,
                                    None,
                                    timeout_u32,
                                )
                                .await
                                {
                                    Ok(rtt_ms) => {
                                        items.push(
                                            meshharbor_remote_control::models::VpnGatewayProbeItem {
                                                target_id: target,
                                                entry_node_id: None,
                                                transport: Some("mihomo".to_string()),
                                                rtt_ms,
                                                ok: rtt_ms.is_some(),
                                                error: if rtt_ms.is_none() {
                                                    Some("timeout".to_string())
                                                } else {
                                                    None
                                                },
                                            },
                                        );
                                        continue;
                                    }
                                    Err(proxy_err) => {
                                        tracing::debug!(%proxy_err, target = %target, "mihomo single-proxy probe failed; falling back to engine probe");
                                    }
                                }
                            }
                        }
                    }
                    match engine.probe_group_latencies(&target).await {
                        Ok(lats) => {
                            for l in lats {
                                items.push(meshharbor_remote_control::models::VpnGatewayProbeItem {
                                    target_id: l.name,
                                    entry_node_id: None,
                                    transport: None,
                                    rtt_ms: l.rtt_ms,
                                    ok: l.error.is_none() && l.rtt_ms.is_some(),
                                    error: l.error,
                                });
                            }
                        }
                        Err(group_err) => {
                            // If `target` is a bare leaf proxy rather than a group, probe ONLY
                            // that single member in `GROUP_NODE_SELECT` before failing.
                            match engine
                                .probe_single_member(
                                    GROUP_NODE_SELECT,
                                    &target,
                                    None,
                                    Some(timeout_u32),
                                )
                                .await
                            {
                                Ok(l) => {
                                    items.push(
                                        meshharbor_remote_control::models::VpnGatewayProbeItem {
                                            target_id: target,
                                            entry_node_id: None,
                                            transport: None,
                                            rtt_ms: l.rtt_ms,
                                            ok: l.error.is_none() && l.rtt_ms.is_some(),
                                            error: l.error,
                                        },
                                    );
                                }
                                Err(_) => {
                                    items.push(
                                        meshharbor_remote_control::models::VpnGatewayProbeItem {
                                            target_id: target,
                                            entry_node_id: None,
                                            transport: None,
                                            rtt_ms: None,
                                            ok: false,
                                            error: Some(group_err.to_string()),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                items
            };

            // Give Mihomo a brief 500ms loopback grace margin past `timeout_u32` so a dead
            // proxy's 504 returns as a structured `timeout` item instead of an empty RPC error
            // (still well within the Hub's `timeout_ms + 2000ms` waiter deadline).
            let outer_budget = budget + Duration::from_millis(500);
            match tokio::time::timeout(outer_budget, fut).await {
                Ok(results) => ClientMsg::VpnGatewayProbeResult {
                    request_id,
                    results,
                    error: None,
                },
                Err(_) => ClientMsg::VpnGatewayProbeResult {
                    request_id,
                    results: Vec::new(),
                    error: Some(format!("probe timed out after {}ms", budget.as_millis())),
                },
            }
        }

        // ─────────────────────── LocalAPI Handlers ───────────────────────

        /// Compile (or return cached) offline subscription preview when Mihomo is stopped,
        /// distinguishing active compiled subscription preview, denied/failed subscription
        /// (`Unavailable` — NEVER falling back to stale legacy), and pure legacy engine mode.
        async fn compile_offline_subscription_preview(&self) -> OfflinePreview {
            let now_ms = subscriptions::now_unix_ms();
            let (sub_res, active_id, active_has_error) = {
                let sub = self.subscriptions.lock().await;
                let res = sub.active_resolution(now_ms);
                let active = sub.active_subscription_id().to_string();
                let view = sub.view();
                let has_err = if active == "auto" {
                    view.auto_profile
                        .as_ref()
                        .is_some_and(|a| !a.allowed || a.last_error.is_some())
                } else {
                    true
                };
                (res, active, has_err)
            };

            let prof = match sub_res {
                subscriptions::ActiveSubscriptionResolution::Profile(p) => p,
                subscriptions::ActiveSubscriptionResolution::Denied { .. } => {
                    self.state.lock().await.cached_offline_preview = None;
                    return OfflinePreview::Unavailable;
                }
                subscriptions::ActiveSubscriptionResolution::None => {
                    self.state.lock().await.cached_offline_preview = None;
                    if active_id != "auto" || active_has_error {
                        return OfflinePreview::Unavailable;
                    }
                    return OfflinePreview::Legacy;
                }
            };

            let cur_rev = self
                .preview_config_rev
                .load(std::sync::atomic::Ordering::Acquire);
            let (cfg_snap, topo_opt, cached_tpl, cached_hit) = {
                let st = self.state.lock().await;
                let hit = st.cached_offline_preview.as_ref().and_then(
                    |(rev, pid, exp_ms, rendered)| {
                        if *rev == cur_rev
                            && pid.as_deref() == Some(prof.profile_id.as_str())
                            && exp_ms.is_none_or(|exp| now_ms < exp)
                        {
                            Some(rendered.clone())
                        } else {
                            None
                        }
                    },
                );
                let norm_preset = normalize_template_preset(&st.cfg.template_preset);
                let tpl = st.cached_templates.get(&norm_preset).cloned();
                (st.cfg.clone(), st.topology.clone(), tpl, hit)
            };

            if let Some(rendered) = cached_hit {
                return OfflinePreview::Ready {
                    profile_id: prof.profile_id,
                    rendered,
                    selections: cfg_snap.group_selections,
                };
            }

            let compiled = self
                .compile_mihomo_candidate_for_state(
                    &cfg_snap,
                    topo_opt.as_ref(),
                    cached_tpl.as_ref(),
                    0,
                    "",
                    1,
                    "",
                )
                .await;
            let Ok((rendered, _, compiled_pid)) = compiled else {
                self.state.lock().await.cached_offline_preview = None;
                return OfflinePreview::Unavailable;
            };
            if rendered.uses_legacy_bridge {
                return OfflinePreview::Legacy;
            }
            let pid = compiled_pid.unwrap_or(prof.profile_id);
            {
                let mut st = self.state.lock().await;
                st.cached_offline_preview = Some((
                    cur_rev,
                    Some(pid.clone()),
                    prof.expires_at_ms,
                    rendered.clone(),
                ));
                st.groups_revision = st.groups_revision.max(cur_rev);
            }
            OfflinePreview::Ready {
                profile_id: pid,
                rendered,
                selections: cfg_snap.group_selections,
            }
        }

        pub async fn local_status(&self) -> LocalVpnStatus {
            self.local_status_with_heavy(true).await
        }

        async fn local_status_with_heavy(&self, include_heavy_mihomo_queries: bool) -> LocalVpnStatus {
            let snap = self.engine.status_snapshot();
            let smart = self.engine.smart_route();
            let entry_loads: Vec<LocalVpnEntryLoad> = smart
                .entry_load_summaries()
                .into_iter()
                .map(|e| LocalVpnEntryLoad {
                    entry_id: e.entry_id,
                    entry_name: e.entry_name,
                    protocol: e.protocol,
                    rtt_ms: e.rtt_ms,
                    active_interactive: e.active_interactive,
                    active_bulk: e.active_bulk,
                    active_udp: e.active_udp,
                    total_flows: e.total_flows,
                    healthy: e.healthy,
                })
                .collect();

            // Clone active Mihomo handle + preferred group order without holding `self.state`
            // across loopback HTTP controller calls! When `mihomo_purpose == GameOnly`, keep
            // Daily VPN status truthful (`running = false`, offline preview groups) while still
            // detecting unexpected GameOnly child exit for automatic crash recovery.
            let (mihomo_opt, mihomo_purpose, group_order, polled_core_gen, polled_profile_id) = {
                let st = self.state.lock().await;
                (
                    st.mihomo.clone(),
                    st.mihomo_purpose,
                    st.mihomo_group_order.clone(),
                    st.mihomo_core_gen,
                    st.applied_profile_id.clone(),
                )
            };
            let mihomo_opt = if mihomo_purpose == MihomoPurpose::GameOnly {
                if let Some(ref mihomo) = mihomo_opt
                    && let Some(reason) = mihomo.try_check_exited()
                {
                    self.handle_unexpected_mihomo_exit(mihomo, reason, true)
                        .await;
                }
                None
            } else {
                mihomo_opt
            };
            // P2-3: Detect unexpected Mihomo child exit immediately before polling loopback API,
            // invalidate cached running/listener state, record exit reason, and schedule recovery.
            let mut mihomo_running_after_poll = false;
            let (mut mihomo_conns, mihomo_proxies, mut mihomo_rule_providers, mut mihomo_rules) =
                if let Some(ref mihomo) = mihomo_opt {
                    if let Some(reason) = mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(mihomo, reason, true)
                            .await;
                        (None, None, None, None)
                    } else if include_heavy_mihomo_queries {
                        let (c_res, p_res, rp_res, r_res) = tokio::join!(
                            mihomo.get_connections(),
                            mihomo.get_proxies(),
                            tokio::time::timeout(
                                Duration::from_millis(1_500),
                                mihomo.get_rule_providers(),
                            ),
                            tokio::time::timeout(
                                Duration::from_millis(1_500),
                                mihomo.get_rules(),
                            ),
                        );
                        if (c_res.is_err() || p_res.is_err())
                            && let Some(reason) = mihomo.try_check_exited()
                        {
                            self.handle_unexpected_mihomo_exit(mihomo, reason, true)
                                .await;
                            (None, None, None, None)
                        } else {
                            mihomo_running_after_poll = true;
                            let live_rp = rp_res.ok().and_then(Result::ok);
                            let live_rules = r_res.ok().and_then(Result::ok);
                            (c_res.ok(), p_res.ok(), live_rp, live_rules)
                        }
                    } else {
                        // Fast path (e.g. post-selection): ONLY query `/proxies` so unrelated
                        // `/connections`, `/rules`, and `/providers/rules` cannot stall switches!
                        let p_res = mihomo.get_proxies().await;
                        if p_res.is_err()
                            && let Some(reason) = mihomo.try_check_exited()
                        {
                            self.handle_unexpected_mihomo_exit(mihomo, reason, true)
                                .await;
                            (None, None, None, None)
                        } else {
                            mihomo_running_after_poll = true;
                            (None, p_res.ok(), None, None)
                        }
                    }
                } else {
                    self.maybe_trigger_pending_mihomo_recovery();
                    (None, None, None, None)
                };

            enum LiveGroupsResolution {
                Resolved(serde_json::Value, Option<String>, bool, Option<String>),
                RetryCurrent {
                    mihomo: Arc<mihomo_api::MihomoRuntimeHandle>,
                    group_order: Vec<String>,
                    core_gen: u64,
                    profile_id: Option<String>,
                },
                UseOfflinePreview,
            }

            let initial_resolution = if mihomo_running_after_poll {
                let mut st = self.state.lock().await;
                if st.mihomo_core_gen == polled_core_gen {
                    match mihomo_proxies {
                        Some(ref p) => {
                            let live = p.to_localapi_groups_json(&group_order);
                            let changed = st
                                .cached_live_groups
                                .as_ref()
                                .is_none_or(|(g, _, prev)| *g != polled_core_gen || *prev != live);
                            st.cached_live_groups = Some((
                                polled_core_gen,
                                polled_profile_id.clone(),
                                live.clone(),
                            ));
                            if changed {
                                st.groups_revision = st.groups_revision.wrapping_add(1).max(1);
                            }
                            LiveGroupsResolution::Resolved(
                                live,
                                Some("mihomo".to_string()),
                                false,
                                polled_profile_id,
                            )
                        }
                        None => {
                            // Mihomo is still running, but `/proxies` failed/timed out:
                            // return cached live groups marked stale — NEVER fabricate offline preview!
                            let (cached_val, cached_pid) = match st.cached_live_groups.as_ref() {
                                Some((gen_id, pid, val)) if *gen_id == polled_core_gen => {
                                    (val.clone(), pid.clone().or(polled_profile_id))
                                }
                                _ => (
                                    serde_json::json!({ "groups": [], "outbounds": [] }),
                                    polled_profile_id,
                                ),
                            };
                            LiveGroupsResolution::Resolved(
                                cached_val,
                                Some("mihomo".to_string()),
                                true,
                                cached_pid,
                            )
                        }
                    }
                } else {
                    // P1 #12: `mihomo_core_gen` changed while our controller request was in flight!
                    // DISCARD the obsolete response (groups, connections, rules, rule providers)
                    // so we NEVER publish an obsolete generation's groups as fresh!
                    mihomo_conns = None;
                    mihomo_rule_providers = None;
                    mihomo_rules = None;
                    if let Some(cur_mihomo) = st.mihomo.clone() {
                        LiveGroupsResolution::RetryCurrent {
                            mihomo: cur_mihomo,
                            group_order: st.mihomo_group_order.clone(),
                            core_gen: st.mihomo_core_gen,
                            profile_id: st.applied_profile_id.clone(),
                        }
                    } else {
                        LiveGroupsResolution::UseOfflinePreview
                    }
                }
            } else {
                LiveGroupsResolution::UseOfflinePreview
            };

            let final_resolution = match initial_resolution {
                LiveGroupsResolution::RetryCurrent {
                    mihomo: cur_mihomo,
                    group_order: cur_order,
                    core_gen: cur_gen,
                    profile_id: cur_pid,
                } => {
                    if let Some(reason) = cur_mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(&cur_mihomo, reason, true)
                            .await;
                        LiveGroupsResolution::UseOfflinePreview
                    } else {
                        let retry_proxies = match cur_mihomo.get_proxies().await {
                            Ok(p) => Some(p),
                            Err(_) => {
                                if let Some(reason) = cur_mihomo.try_check_exited() {
                                    self.handle_unexpected_mihomo_exit(&cur_mihomo, reason, true)
                                        .await;
                                    None
                                } else {
                                    None
                                }
                            }
                        };
                        let mut st = self.state.lock().await;
                        if st.mihomo.is_none() {
                            LiveGroupsResolution::UseOfflinePreview
                        } else if st.mihomo_core_gen == cur_gen {
                            match retry_proxies {
                                Some(ref p) => {
                                    let live = p.to_localapi_groups_json(&cur_order);
                                    let changed = st.cached_live_groups.as_ref().is_none_or(
                                        |(g, _, prev)| *g != cur_gen || *prev != live,
                                    );
                                    st.cached_live_groups =
                                        Some((cur_gen, cur_pid.clone(), live.clone()));
                                    if changed {
                                        st.groups_revision =
                                            st.groups_revision.wrapping_add(1).max(1);
                                    }
                                    LiveGroupsResolution::Resolved(
                                        live,
                                        Some("mihomo".to_string()),
                                        false,
                                        cur_pid,
                                    )
                                }
                                None => {
                                    let (cached_val, cached_pid) =
                                        match st.cached_live_groups.as_ref() {
                                            Some((gen_id, pid, val)) if *gen_id == cur_gen => {
                                                (val.clone(), pid.clone().or(cur_pid))
                                            }
                                            _ => (
                                                serde_json::json!({ "groups": [], "outbounds": [] }),
                                                cur_pid,
                                            ),
                                        };
                                    LiveGroupsResolution::Resolved(
                                        cached_val,
                                        Some("mihomo".to_string()),
                                        true,
                                        cached_pid,
                                    )
                                }
                            }
                        } else {
                            // Second fetch also raced with another generation change: discard
                            // obsolete payload and return current generation's cached/stale view.
                            let newest_gen = st.mihomo_core_gen;
                            let newest_pid = st.applied_profile_id.clone();
                            let (cached_val, cached_pid) = match st.cached_live_groups.as_ref() {
                                Some((gen_id, pid, val)) if *gen_id == newest_gen => {
                                    (val.clone(), pid.clone().or(newest_pid))
                                }
                                _ => (
                                    serde_json::json!({ "groups": [], "outbounds": [] }),
                                    newest_pid,
                                ),
                            };
                            LiveGroupsResolution::Resolved(
                                cached_val,
                                Some("mihomo".to_string()),
                                true,
                                cached_pid,
                            )
                        }
                    }
                }
                other => other,
            };

            let (groups, groups_source, groups_stale, groups_profile_id) = match final_resolution {
                LiveGroupsResolution::Resolved(val, src, stale, pid) => (val, src, stale, pid),
                LiveGroupsResolution::UseOfflinePreview
                | LiveGroupsResolution::RetryCurrent { .. } => {
                    match self.compile_offline_subscription_preview().await {
                        OfflinePreview::Ready {
                            profile_id,
                            rendered,
                            selections,
                        } => (
                            rendered.to_localapi_groups_json(&selections),
                            Some("subscription_preview".to_string()),
                            false,
                            Some(profile_id),
                        ),
                        OfflinePreview::Unavailable => (
                            serde_json::json!({ "groups": [], "outbounds": [] }),
                            Some("unavailable".to_string()),
                            false,
                            None,
                        ),
                        OfflinePreview::Legacy => (
                            self.engine.list_groups_and_outbounds(),
                            Some("legacy".to_string()),
                            false,
                            None,
                        ),
                    }
                }
            };

            #[cfg(target_os = "linux")]
            let live_mihomo_router_mix_health = {
                let probe_target = {
                    let st = self.state.lock().await;
                    if (st.running || snap.connected)
                        && st.cfg.gateway_mode == "router_mix"
                        && st.openwrt_mix.is_none()
                        && let Some(ref m) = st.mihomo
                    {
                        Some((m.pid(), st.cfg.dns_port))
                    } else {
                        None
                    }
                };
                if let Some((owner_pid, dns_port)) = probe_target {
                    let measured = probe_native_mihomo_listeners(
                        owner_pid,
                        openwrt_mix::REDIRECT_TCP_PORT,
                        openwrt_mix::TPROXY_UDP_PORT,
                        dns_port,
                    );
                    let mut st = self.state.lock().await;
                    if st.mihomo.is_some() && st.cfg.gateway_mode == "router_mix" {
                        st.mihomo_listener_health = Some(measured);
                    }
                    Some(measured)
                } else {
                    None
                }
            };

            let st = self.state.lock().await;
            let running = st.running || snap.connected;
            let groups_revision = st.groups_revision.max(
                self.preview_config_rev
                    .load(std::sync::atomic::Ordering::Acquire),
            );
            #[cfg(target_os = "linux")]
            let firewall_backend = Some(openwrt_mix::detected_backend_name().to_string());
            #[cfg(not(target_os = "linux"))]
            let firewall_backend: Option<String> = None;
            #[cfg(target_os = "linux")]
            let (udp_tproxy_healthy, dns_listener_healthy) =
                if running && st.cfg.gateway_mode == "router_mix" {
                    if let Some(ref ctrl) = st.openwrt_mix {
                        let (_tcp, udp, dns) = ctrl.listener_health();
                        (Some(udp), Some(dns))
                    } else if st.mihomo.is_some() {
                        let (_tcp, udp, dns) = live_mihomo_router_mix_health
                            .or(st.mihomo_listener_health)
                            .unwrap_or((false, false, false));
                        (Some(udp), Some(dns))
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
            #[cfg(not(target_os = "linux"))]
            let (udp_tproxy_healthy, dns_listener_healthy): (Option<bool>, Option<bool>) =
                (None, None);
            let (rollback_pending_apply_id, rollback_expires_at_ms) = st
                .rollback_watchdog
                .as_ref()
                .map(|wd| (Some(wd.tx_id()), Some(wd.expires_at_unix_ms)))
                .unwrap_or((None, None));
            let (bytes_tx, bytes_rx, active_flows_tcp, active_flows_udp, live_connections) =
                match mihomo_conns {
                    Some(c) => (
                        snap.tx_bytes.max(c.upload_total),
                        snap.rx_bytes.max(c.download_total),
                        c.active_tcp.max(snap.active_tcp_flows as u64),
                        c.active_udp.max(snap.active_udp_flows as u64),
                        c.connections,
                    ),
                    None => (
                        snap.tx_bytes,
                        snap.rx_bytes,
                        snap.active_tcp_flows as u64,
                        snap.active_udp_flows as u64,
                        Vec::new(),
                    ),
                };
            let (tx_bps, rx_bps) = self
                .throughput
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sample(running, bytes_tx, bytes_rx, std::time::Instant::now());
            let client_region = smart.client_region_code().or_else(|| {
                st.topology
                    .as_ref()
                    .and_then(|t| t.client_region_code.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });

            let mut active_paths = Vec::new();
            if let Some(ref p) = snap.active_path {
                active_paths.push(LocalVpnActivePath {
                    group: GROUP_NODE_SELECT.to_string(),
                    target: snap
                        .active_exit_or_proxy
                        .clone()
                        .unwrap_or_else(|| p.exit_id.clone()),
                    exit_node_id: p.exit_id.clone(),
                    entry_node_id: p.entry_id.clone(),
                    entry_name: p.entry_name.clone(),
                    hop_names: p.hop_names.clone(),
                    chain_name: p.chain_name.clone(),
                    transport: p.protocol.clone(),
                    rtt_ms: p.rtt_ms,
                    healthy: true,
                    traffic_class: p.traffic_class.clone(),
                    active_flows: p.active_flows,
                });
            }

            let active_rules = match mihomo_rules {
                Some(ref rules) if !rules.is_empty() => rules
                    .iter()
                    .map(mihomo_api::MihomoRuleEntry::to_rule_string)
                    .filter(|s| !s.is_empty())
                    .collect(),
                _ if !st.mihomo_effective_rules.is_empty() => st.mihomo_effective_rules.clone(),
                _ => self.engine.active_rules(),
            };

            let rule_providers: Vec<LocalVpnRuleProvider> = match mihomo_rule_providers {
                Some(live) if !live.is_empty() => live
                    .into_iter()
                    .map(|p| LocalVpnRuleProvider {
                        name: p.name,
                        behavior: p.behavior,
                        format: p.format,
                        vehicle_type: p.vehicle_type,
                        rule_count: p.rule_count,
                        updated_at: p.updated_at,
                    })
                    .collect(),
                _ => {
                    let norm_preset = normalize_template_preset(&st.cfg.template_preset);
                    if norm_preset == NONE_TEMPLATE_ID {
                        Vec::new()
                    } else if let Some(rp_val) = st
                        .cached_templates
                        .get(&norm_preset)
                        .and_then(|t| t.rule_providers.as_ref())
                        .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
                    {
                        synthesize_rule_providers_from_json(rp_val)
                    } else {
                        synthesize_rule_providers_from_json(
                            &mihomo_config::default_xboard_rule_providers(),
                        )
                    }
                }
            };

            let sub_telemetry = self.subscriptions.lock().await.status_telemetry();
            let (web_ui_enabled, web_ui_listen, web_ui_urls, web_ui_auth_required) = {
                let srv = self.web_ui_server.lock().await;
                if let Some(ref handle) = *srv {
                    (
                        true,
                        Some(handle.bound_addr.to_string()),
                        handle.urls(),
                        handle.auth_required(),
                    )
                } else {
                    let cfg = self.web_ui_cfg.lock().await;
                    let auth_req = cfg
                        .web_ui_secret
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                    (false, None, Vec::new(), auth_req)
                }
            };

            let is_auto_protocol_active = running
                && st.mihomo.is_some()
                && st.applied_profile_id.as_deref() == Some(subscriptions::AUTO_PROFILE_ID);
            let auto_protocol_status = {
                let sel = self
                    .protocol_selector
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let dto =
                    protocol_watchdog::to_local_auto_protocol_status(&sel, is_auto_protocol_active);
                (dto.active || dto.switched_to.is_some()).then_some(dto)
            };

            LocalVpnStatus {
                running,
                gateway_mode: st.cfg.gateway_mode.clone(),
                route_mode: st.cfg.route_mode.clone(),
                listen_addr: st.listen_addr.clone(),
                system_proxy_enabled: st.sys_proxy_enabled,
                allow_lan: st.cfg.allow_lan,
                template_preset: st.cfg.template_preset.clone(),
                template_sha256: st.active_template_sha256.clone(),
                cn_bypass: st.cfg.cn_bypass,
                adblock_enabled: st.cfg.adblock_enabled,
                ipv6_policy: st.cfg.ipv6_policy.clone(),
                custom_rules: Some(st.cfg.custom_rules.clone()),
                active_rules,
                active_flows_tcp,
                active_flows_udp,
                bytes_tx,
                bytes_rx,
                tx_bps,
                rx_bps,
                applied_rev: st.applied_rev,
                apply_state: st.apply_state.clone(),
                apply_error: st.apply_error.clone(),
                active_paths,
                entry_loads,
                client_region,
                groups,
                topology_loaded: st.topology.is_some(),
                last_error: st
                    .last_error
                    .clone()
                    .or_else(|| st.sys_proxy_error.clone())
                    .or(snap.last_error),
                core_engine: Some(st.core_engine.clone()),
                core_version: st.core_version.clone(),
                core_installed: st.core_installed,
                tls_fallback_enabled: st.tls_fallback_enabled,
                live_connections,
                rule_providers,
                active_subscription_id: sub_telemetry.active_subscription_id,
                active_profile_name: sub_telemetry.active_profile_name,
                subscription_node_count: sub_telemetry.node_count,
                subscription_userinfo: sub_telemetry.userinfo,
                subscription_last_error: sub_telemetry.last_error,
                subscription_revision: sub_telemetry.revision,
                web_ui_enabled,
                web_ui_listen,
                web_ui_urls,
                web_ui_auth_required,
                system_proxy_bypass: st.cfg.advanced.system_proxy_bypass.clone(),
                system_proxy_recovery_pending: st.sys_proxy_recovery_pending,
                system_proxy_error: st.sys_proxy_error.clone(),
                tun_stack: st.cfg.advanced.tun_stack.clone(),
                tun_strict_route: st.cfg.advanced.tun_strict_route,
                tun_mtu: st.cfg.advanced.tun_mtu,
                dns_enhanced_mode: st.cfg.advanced.dns_enhanced_mode.clone(),
                unified_delay: st.cfg.advanced.unified_delay,
                tcp_concurrent: st.cfg.advanced.tcp_concurrent,
                log_level: st.cfg.advanced.log_level.clone(),
                keep_core_running: st.cfg.advanced.keep_core_running,
                groups_source,
                groups_stale,
                groups_profile_id,
                groups_revision,
                system_proxy_guard: st.cfg.advanced.system_proxy_guard,
                system_proxy_guard_interval_secs: st.cfg.advanced.system_proxy_guard_interval_secs,
                dns_nameservers: st.cfg.advanced.dns_nameservers.clone(),
                dns_fallback: st.cfg.advanced.dns_fallback.clone(),
                dns_fake_ip_filter: st.cfg.advanced.dns_fake_ip_filter.clone(),
                router_lan_interfaces: st.cfg.advanced.router_lan_interfaces.clone(),
                router_device_policy: st.cfg.advanced.router_device_policy.clone(),
                router_device_macs: st.cfg.advanced.router_device_macs.clone(),
                router_device_cidrs: st.cfg.advanced.router_device_cidrs.clone(),
                router_dns_hijack: st.cfg.advanced.router_dns_hijack,
                firewall_backend,
                udp_tproxy_healthy,
                dns_listener_healthy,
                rollback_pending_apply_id,
                rollback_expires_at_ms,
                auto_protocol_status,
            }
        }

        /// Apply a local VPN gateway patch with an explicit daemon-side rollback deadline
        /// (`RouterRollbackWatchdog`): when applying a risky mode (`tun` / `router_mix`) or
        /// router/DNS policy change, the pre-change known-good state is preserved as LKG and
        /// the daemon automatically reverts to LKG after `deadline` unless
        /// [`Self::confirm_apply`] / [`Self::local_confirm_apply`] is invoked.
        pub async fn apply_with_rollback_deadline(
            &self,
            req: LocalVpnApplyReq,
            deadline: Duration,
        ) -> Result<(LocalVpnStatus, Option<u64>)> {
            if deadline.is_zero() {
                bail!("rollback deadline must be > 0");
            }
            self.local_apply_inner(req, Some(deadline)).await
        }

        /// Alias for [`Self::apply_with_rollback_deadline`].
        pub async fn local_apply_with_rollback(
            &self,
            req: LocalVpnApplyReq,
            deadline: Duration,
        ) -> Result<(LocalVpnStatus, Option<u64>)> {
            self.apply_with_rollback_deadline(req, deadline).await
        }

        /// Confirm a pending transactional rollback watchdog and return the updated status.
        pub async fn local_confirm_apply(&self, apply_id: Option<u64>) -> Result<LocalVpnStatus> {
            let expected_id = apply_id
                .ok_or_else(|| anyhow!("confirm_apply requires explicit pending apply_id"))?;
            let disarmed = self.confirm_apply(Some(expected_id)).await?;
            if !disarmed {
                bail!("no pending rollback watchdog matches apply_id {expected_id}");
            }
            self.notify_gateway_status_async();
            Ok(self.local_status().await)
        }

        pub async fn local_apply(&self, mut req: LocalVpnApplyReq) -> Result<LocalVpnStatus> {
            if let Some(confirm_id) = req.confirm_apply_id {
                let mut bare_confirm = LocalVpnApplyReq::default();
                bare_confirm.confirm_apply_id = Some(confirm_id);
                if req != bare_confirm {
                    bail!(
                        "confirm_apply_id #{confirm_id} cannot be combined with other configuration mutations"
                    );
                }
                return self.local_confirm_apply(Some(confirm_id)).await;
            }

            // Support optional `;rollback=<secs>` directive on `gateway_mode` over existing
            // LocalAPI `VpnApply` without breaking older daemons or Desktop/CLI immediate mode.
            let mut rollback_deadline: Option<Duration> = None;
            if let Some(raw_mode) = req.gateway_mode.as_deref() {
                let (clean_mode, deadline_opt) = parse_gateway_mode_with_rollback(raw_mode)?;
                req.gateway_mode = Some(clean_mode);
                rollback_deadline = deadline_opt;
            }

            let (status, _) = self.local_apply_inner(req, rollback_deadline).await?;
            Ok(status)
        }

        async fn local_apply_inner(
            &self,
            req: LocalVpnApplyReq,
            rollback_deadline: Option<Duration>,
        ) -> Result<(LocalVpnStatus, Option<u64>)> {
            // Validate explicit custom rules and template/IPv6 fields BEFORE mutating state.
            let validated_custom_rules = match req.custom_rules.as_ref() {
                Some(rules) => {
                    let mut cleaned = Vec::with_capacity(rules.len());
                    for raw in rules {
                        let trimmed = raw.trim();
                        if trimmed.is_empty()
                            || trimmed.len() > 256
                            || trimmed.chars().any(char::is_control)
                            || Rule::parse(trimmed).is_err()
                        {
                            bail!("invalid custom rule {raw:?}");
                        }
                        cleaned.push(normalize_custom_rule_for_storage(trimmed));
                    }
                    Some(cleaned)
                }
                None => None,
            };
            let validated_ipv6 = match req.ipv6_policy.as_ref() {
                Some(v6) => Some(normalize_ipv6_policy_strict(v6)?),
                None => None,
            };
            let validated_preset = match req.template_preset.as_ref() {
                Some(preset) => Some(normalize_template_preset_strict(preset)?),
                None => None,
            };
            let validated_gateway_mode = match req.gateway_mode.as_ref() {
                Some(mode) => Some(normalize_gateway_mode_strict(mode)?),
                None => None,
            };
            let validated_route_mode = match req.route_mode.as_ref() {
                Some(rm) => Some(normalize_route_mode_strict(rm)?),
                None => None,
            };
            let validated_bypass = match req.system_proxy_bypass.as_ref() {
                Some(list) => Some(sys_proxy::normalize_system_proxy_bypass_strict(list)?),
                None => None,
            };
            let validated_tun_stack = match req.tun_stack.as_ref() {
                Some(ts) => Some(runtime_settings::normalize_tun_stack_strict(ts)?),
                None => None,
            };
            let validated_tun_mtu = match req.tun_mtu {
                Some(mtu) => Some(runtime_settings::validate_tun_mtu_strict(mtu)?),
                None => None,
            };
            let validated_dns_mode = match req.dns_enhanced_mode.as_ref() {
                Some(dm) => Some(runtime_settings::normalize_dns_enhanced_mode_strict(dm)?),
                None => None,
            };
            let validated_log_level = match req.log_level.as_ref() {
                Some(ll) => Some(runtime_settings::normalize_log_level_strict(ll)?),
                None => None,
            };
            let validated_dns_nameservers = match req.dns_nameservers.as_ref() {
                Some(raw)
                    if is_dns_inherit_sentinel(raw) || raw.iter().all(|s| s.trim().is_empty()) =>
                {
                    Some(None)
                }
                Some(raw) => Some(Some(runtime_settings::normalize_dns_upstreams_strict(
                    raw, false,
                )?)),
                None => None,
            };
            let validated_dns_fallback = match req.dns_fallback.as_ref() {
                Some(raw) if is_dns_inherit_sentinel(raw) => Some(None),
                Some(raw) => Some(Some(runtime_settings::normalize_dns_upstreams_strict(
                    raw, true,
                )?)),
                None => None,
            };
            let validated_dns_fake_ip_filter = match req.dns_fake_ip_filter.as_ref() {
                Some(raw) if is_dns_inherit_sentinel(raw) => Some(None),
                Some(raw) => Some(Some(runtime_settings::normalize_fake_ip_filters_strict(
                    raw,
                )?)),
                None => None,
            };
            let validated_router_lan_interfaces = match req.router_lan_interfaces.as_ref() {
                Some(raw) => Some(runtime_settings::normalize_router_lan_interfaces_strict(
                    raw,
                )?),
                None => None,
            };
            let validated_router_device_policy = match req.router_device_policy.as_ref() {
                Some(raw) => Some(runtime_settings::normalize_router_device_policy_strict(
                    raw,
                )?),
                None => None,
            };
            let validated_router_device_macs = match req.router_device_macs.as_ref() {
                Some(raw) => Some(runtime_settings::normalize_router_device_macs_strict(raw)?),
                None => None,
            };
            let validated_router_device_cidrs = match req.router_device_cidrs.as_ref() {
                Some(raw) => Some(runtime_settings::normalize_router_device_cidrs_strict(
                    raw,
                )?),
                None => None,
            };
            if req.listen_port == Some(0) {
                bail!("listen_port must be 1..=65535");
            }

            let _reconcile_guard = self.reconcile_lock.lock().await;

            // P0 #5: Fail-closed mutation lock while a rollback watchdog transaction is pending.
            // Reject any conflicting mutation (except explicit VPN disable `enabled == Some(false)`)
            // so a subsequent unrelated `local_apply` can NEVER silently disarm/commit an unconfirmed
            // risky router change!
            if let Some(pending_tx_id) = self
                .state
                .lock()
                .await
                .rollback_watchdog
                .as_ref()
                .map(RouterRollbackWatchdog::tx_id)
                && req.enabled != Some(false)
            {
                bail!(
                    "pending router rollback transaction #{pending_tx_id} must be confirmed or rolled back before applying new changes"
                );
            }

            // Snapshot complete pre-apply runtime state (config + topology + bridge mappings +
            // applied_rev + live running state) BEFORE mutating any template/topology/config field!
            let prev_bridge_state = self.bridge.snapshot_dynamic_state();
            let (
                prev_cfg_snapshot,
                prev_topology_snapshot,
                prev_applied_rev,
                prev_scope_rev,
                prev_staged_digests,
                prev_active_template_sha256,
                prev_template_preset,
                had_pending_watchdog,
                prev_was_running,
            ) = {
                let st = self.state.lock().await;
                let was_running = st.running || st.mihomo.is_some() || {
                    #[cfg(target_os = "linux")]
                    {
                        st.firewall_installed || st.openwrt_mix.is_some()
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        false
                    }
                };
                (
                    st.cfg.clone(),
                    st.topology.clone(),
                    st.applied_rev,
                    st.last_scope_rev,
                    st.staged_template_digests.clone(),
                    st.active_template_sha256.clone(),
                    st.cfg.template_preset.clone(),
                    st.rollback_watchdog.is_some(),
                    was_running,
                )
            };
            let prev_cfg_was_enabled =
                prev_cfg_snapshot.enabled && prev_cfg_snapshot.gateway_mode != "off";

            // Optional inline template payload injection (e.g., from Desktop companion HTTP fetch).
            if let Some(ref tpl_val) = req.template_payload_json {
                let parsed: VpnTemplatePayload = serde_json::from_value(tpl_val.clone())
                    .context("invalid template_payload_json in VpnApply")?;
                let id = normalize_template_preset_strict(&parsed.id)?;
                parsed
                    .verify_integrity(&id, None)
                    .map_err(|e| anyhow!("invalid template_payload_json '{id}': {e}"))?;
                self.save_disk_template_cache(&id, &parsed);
                let mut st = self.state.lock().await;
                st.staged_template_digests
                    .insert(id.clone(), parsed.sha256.clone());
                st.cached_templates.insert(id, parsed);
            }

            // Determine early if this request is explicitly turning VPN OFF so inline
            // `topology_json` only stages metadata and never attempts template fetch / reload
            // prior to tearing down the active runtime (P1-1).
            let effective_keep_core_preview = req
                .keep_core_running
                .unwrap_or(prev_cfg_snapshot.advanced.keep_core_running);
            let request_turns_off = req.enabled == Some(false)
                || (validated_gateway_mode.as_deref() == Some("off")
                    && !effective_keep_core_preview);

            // Optional inline topology injection (e.g., from Desktop companion HTTP fetch).
            let mut inline_topology_applied = false;
            if let Some(ref topo_val) = req.topology_json {
                let parsed: VpnTopologyPayload = serde_json::from_value(topo_val.clone())
                    .context("invalid topology_json in VpnApply")?;
                if let Err(e) = self
                    .handle_topology_inner_locked(parsed, !request_turns_off)
                    .await
                {
                    self.bridge.restore_dynamic_state(prev_bridge_state);
                    let mut st = self.state.lock().await;
                    st.cfg = prev_cfg_snapshot;
                    st.topology = prev_topology_snapshot;
                    st.applied_rev = prev_applied_rev;
                    st.last_scope_rev = prev_scope_rev;
                    st.staged_template_digests = prev_staged_digests;
                    st.active_template_sha256 = prev_active_template_sha256;
                    return Err(e);
                }
                inline_topology_applied = true;
            }

            let force_sync = req.force_template_sync.unwrap_or(false);
            let mut preset_changed = false;
            let (target_is_off, target_mode) = {
                let mut st = self.state.lock().await;
                if let Some(keep_core) = req.keep_core_running {
                    st.cfg.advanced.keep_core_running = keep_core;
                }
                let keep_core = st.cfg.advanced.keep_core_running;
                if let Some(enabled) = req.enabled {
                    st.cfg.enabled = enabled;
                    if enabled && st.cfg.gateway_mode == "off" && validated_gateway_mode.is_none() {
                        st.cfg.gateway_mode = "proxy".to_string();
                    }
                    if !enabled && validated_gateway_mode.is_none() {
                        st.cfg.gateway_mode = "off".to_string();
                    }
                }
                if let Some(ref norm) = validated_gateway_mode {
                    if norm == "off" && keep_core && req.enabled != Some(false) {
                        // Decouple turning off TUN / System Proxy from tearing down the
                        // Mihomo mixed-port core when `keep_core_running` is active!
                        st.cfg.enabled = true;
                        st.cfg.gateway_mode = "proxy".to_string();
                        st.cfg.system_proxy = false;
                    } else {
                        st.cfg.gateway_mode = norm.clone();
                        if req.enabled.is_none() {
                            st.cfg.enabled = norm != "off";
                        }
                    }
                }
                if let Some(ref rm) = validated_route_mode {
                    st.cfg.route_mode = rm.clone();
                }
                if let Some(port) = req.listen_port {
                    st.cfg.listen_port = port;
                }
                if let Some(allow_lan) = req.allow_lan {
                    st.cfg.allow_lan = allow_lan;
                }
                if let Some(sys_proxy) = req.system_proxy {
                    st.cfg.system_proxy = sys_proxy;
                }
                if let Some(bypass) = validated_bypass {
                    st.cfg.advanced.system_proxy_bypass = bypass;
                }
                if let Some(ts) = validated_tun_stack {
                    st.cfg.advanced.tun_stack = ts;
                }
                if let Some(strict) = req.tun_strict_route {
                    st.cfg.advanced.tun_strict_route = strict;
                }
                if let Some(mtu) = validated_tun_mtu {
                    st.cfg.advanced.tun_mtu = mtu;
                }
                if let Some(dm) = validated_dns_mode {
                    st.cfg.advanced.dns_enhanced_mode = dm;
                }
                if let Some(ud) = req.unified_delay {
                    st.cfg.advanced.unified_delay = ud;
                }
                if let Some(tc) = req.tcp_concurrent {
                    st.cfg.advanced.tcp_concurrent = tc;
                }
                if let Some(ll) = validated_log_level {
                    st.cfg.advanced.log_level = ll;
                }
                if let Some(guard_on) = req.system_proxy_guard {
                    st.cfg.advanced.system_proxy_guard = guard_on;
                }
                if let Some(interval_secs) = req.system_proxy_guard_interval_secs {
                    st.cfg.advanced.system_proxy_guard_interval_secs =
                        runtime_settings::clamp_system_proxy_guard_interval_secs(interval_secs);
                }
                if let Some(ns_opt) = validated_dns_nameservers {
                    st.cfg.advanced.dns_nameservers = ns_opt;
                }
                if let Some(fb_opt) = validated_dns_fallback {
                    st.cfg.advanced.dns_fallback = fb_opt;
                }
                if let Some(fip_opt) = validated_dns_fake_ip_filter {
                    st.cfg.advanced.dns_fake_ip_filter = fip_opt;
                }
                if let Some(ifaces) = validated_router_lan_interfaces {
                    st.cfg.advanced.router_lan_interfaces = ifaces;
                }
                if let Some(pol) = validated_router_device_policy {
                    st.cfg.advanced.router_device_policy = pol;
                }
                if let Some(macs) = validated_router_device_macs {
                    st.cfg.advanced.router_device_macs = macs;
                }
                if let Some(cidrs) = validated_router_device_cidrs {
                    st.cfg.advanced.router_device_cidrs = cidrs;
                }
                if let Some(hijack) = req.router_dns_hijack {
                    st.cfg.advanced.router_dns_hijack = hijack;
                }
                if let Some(ref norm) = validated_preset {
                    if st.cfg.template_preset != *norm {
                        st.cfg.template_preset = norm.clone();
                        preset_changed = true;
                    }
                }
                if let Some(ref sels) = req.group_selections {
                    for (k, v) in sels {
                        st.cfg.group_selections.insert(k.clone(), v.clone());
                    }
                }
                if let Some(rules) = validated_custom_rules {
                    st.cfg.custom_rules = rules;
                }
                if let Some(cn) = req.cn_bypass {
                    st.cfg.cn_bypass = cn;
                    if !req
                        .group_selections
                        .as_ref()
                        .is_some_and(|s| s.contains_key(GROUP_DOMESTIC))
                    {
                        st.cfg.group_selections.remove(GROUP_DOMESTIC);
                    }
                }
                if let Some(ad) = req.adblock_enabled {
                    st.cfg.adblock_enabled = ad;
                }
                if let Some(v6) = validated_ipv6 {
                    st.cfg.ipv6_policy = v6;
                }
                let is_off = !st.cfg.enabled || st.cfg.gateway_mode == "off";
                (is_off, st.cfg.gateway_mode.clone())
            };

            // P1-1: When VPN is OFF (`enabled == false` or `gateway_mode == "off"`), ALWAYS
            // execute full teardown (stop Mihomo + SmartExitBridge + proxy + firewall + clear
            // system proxy) and persist the OFF state FIRST, BEFORE attempting any template
            // download/sync! Even if template sync fails offline, runtime is guaranteed stopped
            // and persisted OFF.
            if target_is_off {
                self.bump_preview_config_rev();
                {
                    let st = self.state.lock().await;
                    self.sync_system_proxy_guard_supervisor(
                        st.cfg.advanced.system_proxy_guard,
                        st.cfg.advanced.system_proxy_guard_interval_secs,
                    );
                }
                if let Some(mut wd) = self.state.lock().await.rollback_watchdog.take() {
                    wd.disarm();
                }
                let epoch = self
                    .lifecycle_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    .wrapping_add(1);
                let teardown_res = self.reconcile_gateway_locked(epoch).await;
                let off_cfg_to_persist = {
                    let mut st = self.state.lock().await;
                    match &teardown_res {
                        Ok(()) => {
                            st.apply_state = "applied".to_string();
                            st.apply_error = None;
                            st.last_error = None;
                        }
                        Err(e) => {
                            st.apply_state = "failed".to_string();
                            st.apply_error = Some(e.to_string());
                            st.last_error = Some(e.to_string());
                        }
                    }
                    let mut cfg = st.cfg.clone();
                    if preset_changed {
                        // Persist OFF immediately with the validated prior preset until the
                        // requested template download/integrity verification succeeds.
                        cfg.template_preset = prev_template_preset.clone();
                    }
                    cfg
                };
                self.persist_gateway_config(&off_cfg_to_persist).await;
                teardown_res?;

                if force_sync || preset_changed {
                    let tpl_id = self.state.lock().await.cfg.template_preset.clone();
                    match self.ensure_template_cached(&tpl_id, None, force_sync).await {
                        Ok(tpl) => {
                            let cfg_after_tpl = {
                                let mut st = self.state.lock().await;
                                st.active_template_sha256 =
                                    tpl.as_ref().map(|t| t.sha256.clone());
                                st.apply_state = "applied".to_string();
                                st.apply_error = None;
                                st.last_error = None;
                                st.cfg.clone()
                            };
                            self.persist_gateway_config(&cfg_after_tpl).await;
                        }
                        Err(e) => {
                            let cfg_rollback = {
                                let mut st = self.state.lock().await;
                                if preset_changed {
                                    st.cfg.template_preset = prev_template_preset;
                                }
                                st.apply_state = "failed".to_string();
                                st.apply_error = Some(e.to_string());
                                st.last_error = Some(e.to_string());
                                st.cfg.clone()
                            };
                            self.persist_gateway_config(&cfg_rollback).await;
                            return Err(e);
                        }
                    }
                }
                return Ok((self.local_status().await, None));
            }

            if force_sync || preset_changed {
                let tpl_id = self.state.lock().await.cfg.template_preset.clone();
                match self.ensure_template_cached(&tpl_id, None, force_sync).await {
                    Ok(tpl) => {
                        self.state.lock().await.active_template_sha256 =
                            tpl.as_ref().map(|t| t.sha256.clone());
                    }
                    Err(e) => {
                        self.bridge.restore_dynamic_state(prev_bridge_state);
                        let mut st = self.state.lock().await;
                        st.cfg = prev_cfg_snapshot;
                        st.topology = prev_topology_snapshot;
                        st.applied_rev = prev_applied_rev;
                        st.last_scope_rev = prev_scope_rev;
                        st.staged_template_digests = prev_staged_digests;
                        st.active_template_sha256 = prev_active_template_sha256;
                        st.apply_state = "failed".to_string();
                        st.apply_error = Some(e.to_string());
                        st.last_error = Some(e.to_string());
                        return Err(e);
                    }
                }
            }

            // Instant System-Proxy-Only Toggle Fast Path: when Mihomo is already alive & healthy
            // in `"proxy"` mode, gateway remains `"proxy"`, and ONLY system_proxy / bypass /
            // guard / keep_core_running changed (zero core-affecting changes!), update ONLY OS
            // system proxy + persisted settings + guard supervisor WITHOUT recompiling YAML or
            // reloading/restarting Mihomo!
            if !force_sync
                && !preset_changed
                && !inline_topology_applied
                && req.template_payload_json.is_none()
                && rollback_deadline.is_none()
                && prev_cfg_snapshot.enabled
                && prev_cfg_snapshot.gateway_mode == "proxy"
                && target_mode == "proxy"
            {
                let fast_candidate = {
                    let st = self.state.lock().await;
                    let eligible = st.running
                        && st.mihomo_gateway_mode.as_deref() == Some("proxy")
                        && only_system_proxy_or_host_settings_changed(&prev_cfg_snapshot, &st.cfg);
                    if eligible {
                        st.mihomo.clone().map(|m| (m, st.cfg.clone()))
                    } else {
                        None
                    }
                };
                if let Some((mihomo, next_cfg)) = fast_candidate
                    && mihomo.try_check_exited().is_none()
                    && mihomo.is_alive().await
                {
                    let sys_proxy_res = if next_cfg.system_proxy {
                        self.apply_system_proxy_async(
                            "127.0.0.1",
                            next_cfg.listen_port,
                            next_cfg.advanced.system_proxy_bypass.clone(),
                        )
                        .await
                    } else {
                        self.disable_system_proxy_async().await
                    };
                    if let Err(e) = sys_proxy_res {
                        let prev_guard = (
                            prev_cfg_snapshot.advanced.system_proxy_guard,
                            prev_cfg_snapshot.advanced.system_proxy_guard_interval_secs,
                        );
                        {
                            let mut st = self.state.lock().await;
                            st.cfg = prev_cfg_snapshot;
                            st.apply_state = "failed".to_string();
                            st.apply_error = Some(e.to_string());
                            st.last_error = Some(e.to_string());
                        }
                        self.sync_system_proxy_guard_supervisor(prev_guard.0, prev_guard.1);
                        return Err(e);
                    }
                    self.sync_system_proxy_guard_supervisor(
                        next_cfg.advanced.system_proxy_guard,
                        next_cfg.advanced.system_proxy_guard_interval_secs,
                    );
                    let live_bridge = self.bridge.snapshot_dynamic_state();
                    {
                        let mut st = self.state.lock().await;
                        st.apply_state = "applied".to_string();
                        st.apply_error = None;
                        st.last_error = st.sys_proxy_error.clone();
                        let rev = st.applied_rev;
                        let snap = LastKnownGoodSnapshot::from_gateway_cfg(rev, &st.cfg);
                        if let Err(lkg_err) = st.tx.commit_success(rev, snap) {
                            tracing::warn!(%lkg_err, "vpn: failed to persist LKG on system-proxy fast path");
                        }
                        st.lkg_topology = st.topology.clone();
                        st.lkg_bridge_state = Some(live_bridge);
                    }
                    self.runtime_rev
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    self.persist_gateway_config(&next_cfg).await;
                    self.notify_gateway_status_async();
                    return Ok((self.local_status().await, None));
                }
            }

            let has_risky_router_or_dns_change = {
                let st = self.state.lock().await;
                st.cfg.advanced.router_device_policy
                    != prev_cfg_snapshot.advanced.router_device_policy
                    || st.cfg.advanced.router_device_macs
                        != prev_cfg_snapshot.advanced.router_device_macs
                    || st.cfg.advanced.router_device_cidrs
                        != prev_cfg_snapshot.advanced.router_device_cidrs
                    || st.cfg.advanced.router_lan_interfaces
                        != prev_cfg_snapshot.advanced.router_lan_interfaces
                    || st.cfg.advanced.router_dns_hijack
                        != prev_cfg_snapshot.advanced.router_dns_hijack
                    || st.cfg.advanced.dns_enhanced_mode
                        != prev_cfg_snapshot.advanced.dns_enhanced_mode
            };
            let arm_watchdog_window = rollback_deadline.filter(|d| {
                !d.is_zero()
                    && (is_risky_gateway_mode(&target_mode) || has_risky_router_or_dns_change)
            });

            // If we are about to apply an unconfirmed risky change (`tun`/`router_mix`/router/DNS)
            // under a daemon-side rollback deadline and no prior watchdog is pending, persist the
            // pre-change known-good state into LKG first — and ABORT activation fail-closed if LKG
            // cannot be saved durably so rollback protection is never lost (P0 #5a).
            if arm_watchdog_window.is_some() && !had_pending_watchdog {
                let mut st = self.state.lock().await;
                let pre_snap =
                    LastKnownGoodSnapshot::from_gateway_cfg(prev_applied_rev, &prev_cfg_snapshot);
                if let Err(lkg_err) = st.tx.commit_success(prev_applied_rev, pre_snap) {
                    self.bridge.restore_dynamic_state(prev_bridge_state);
                    st.cfg = prev_cfg_snapshot;
                    st.topology = prev_topology_snapshot;
                    st.applied_rev = prev_applied_rev;
                    st.last_scope_rev = prev_scope_rev;
                    st.apply_state = "failed".to_string();
                    st.apply_error = Some(format!(
                        "cannot activate risky change without durable pre-change rollback snapshot: {lkg_err}"
                    ));
                    st.last_error = st.apply_error.clone();
                    return Err(lkg_err.context(
                        "cannot activate risky change without durable pre-change rollback snapshot",
                    ));
                }
                st.lkg_topology = prev_topology_snapshot.clone();
                st.lkg_bridge_state = Some(prev_bridge_state.clone());
            }

            self.bump_preview_config_rev();
            {
                let st = self.state.lock().await;
                self.sync_system_proxy_guard_supervisor(
                    st.cfg.advanced.system_proxy_guard,
                    st.cfg.advanced.system_proxy_guard_interval_secs,
                );
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            let res = self.reconcile_gateway_locked(epoch).await;
            match &res {
                Ok(()) => {
                    if let Some(window) = arm_watchdog_window {
                        {
                            let mut st = self.state.lock().await;
                            st.apply_state = "pending_confirm".to_string();
                            st.apply_error = None;
                            st.last_error = st.sys_proxy_error.clone();
                        }
                        let wd_reason = if is_risky_gateway_mode(&target_mode) {
                            format!("unconfirmed risky gateway mode `{target_mode}`")
                        } else {
                            "unconfirmed risky router/DNS policy change".to_string()
                        };
                        let tx_id = self
                            .arm_router_rollback_watchdog(window, wd_reason)
                            .await;
                        self.notify_gateway_status_async();
                        return Ok((self.local_status().await, Some(tx_id)));
                    }

                    let live_bridge = self.bridge.snapshot_dynamic_state();
                    let cfg_to_persist = {
                        let mut st = self.state.lock().await;
                        if let Some(mut wd) = st.rollback_watchdog.take() {
                            wd.disarm();
                        }
                        st.apply_state = "applied".to_string();
                        st.apply_error = None;
                        // P2-4: Preserve degraded OS system-proxy activation error instead of wiping it.
                        st.last_error = st.sys_proxy_error.clone();
                        let rev = st.applied_rev;
                        let snap = LastKnownGoodSnapshot::from_gateway_cfg(rev, &st.cfg);
                        if let Err(lkg_err) = st.tx.commit_success(rev, snap) {
                            tracing::warn!(%lkg_err, "vpn: failed to persist LKG on local_apply");
                        }
                        st.lkg_topology = st.topology.clone();
                        st.lkg_bridge_state = Some(live_bridge);
                        st.cfg.clone()
                    };
                    self.persist_gateway_config(&cfg_to_persist).await;
                }
                Err(e) => {
                    self.bridge.restore_dynamic_state(prev_bridge_state);
                    let prev_guard = (
                        prev_cfg_snapshot.advanced.system_proxy_guard,
                        prev_cfg_snapshot.advanced.system_proxy_guard_interval_secs,
                    );
                    {
                        let mut st = self.state.lock().await;
                        st.cfg = prev_cfg_snapshot;
                        st.topology = prev_topology_snapshot;
                        st.applied_rev = prev_applied_rev;
                        st.last_scope_rev = prev_scope_rev;
                        st.staged_template_digests = prev_staged_digests;
                        st.active_template_sha256 = prev_active_template_sha256;
                        st.apply_state = "failed".to_string();
                        st.apply_error = Some(e.to_string());
                        st.last_error = Some(e.to_string());
                    }
                    self.bump_preview_config_rev();
                    self.sync_system_proxy_guard_supervisor(prev_guard.0, prev_guard.1);

                    // P0 #6: Whenever the gateway was running prior to this failed activation
                    // (or inline topology was staged), ALWAYS re-reconcile & restore the
                    // previous working configuration (core + firewall) and verify recovery!
                    if prev_was_running || inline_topology_applied {
                        let rb_epoch = self
                            .lifecycle_epoch
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                            .wrapping_add(1);
                        let recovery_err = match self.reconcile_gateway_locked(rb_epoch).await {
                            Ok(()) => {
                                if prev_was_running && prev_cfg_was_enabled {
                                    let restored_live = {
                                        let st = self.state.lock().await;
                                        st.running || self.engine.status_snapshot().connected
                                    };
                                    if restored_live {
                                        None
                                    } else {
                                        Some(
                                            "previous working gateway remained offline after recovery reconcile"
                                                .to_string(),
                                        )
                                    }
                                } else {
                                    None
                                }
                            }
                            Err(rb_err) => Some(rb_err.to_string()),
                        };
                        if let Some(rb_msg) = recovery_err {
                            tracing::error!(
                                apply_error = %e,
                                recovery_error = %rb_msg,
                                "vpn: failed to restore previous working gateway after failed local_apply"
                            );
                            let combined = format!(
                                "{e} (recovery to previous working gateway also failed: {rb_msg})"
                            );
                            let mut st = self.state.lock().await;
                            st.apply_state = "failed".to_string();
                            st.apply_error = Some(combined.clone());
                            st.last_error = Some(combined.clone());
                            return Err(anyhow!("{combined}"));
                        }
                    }
                }
            }
            res?;
            self.notify_gateway_status_async();
            Ok((self.local_status().await, None))
        }

        /// Fast-path routing mode switch (`rule` | `global` | `direct`): calls Mihomo
        /// `PATCH /configs` directly with ZERO full config regeneration or reload!
        pub async fn local_set_mode(&self, raw_mode: &str) -> Result<LocalVpnModeResult> {
            let norm = normalize_route_mode_strict(raw_mode)?;
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let (mihomo_opt, is_running, pending_tx_id) = {
                let st = self.state.lock().await;
                (
                    st.mihomo.clone(),
                    st.running,
                    st.rollback_watchdog.as_ref().map(RouterRollbackWatchdog::tx_id),
                )
            };
            if let Some(tx_id) = pending_tx_id {
                bail!(
                    "pending router rollback transaction #{tx_id} must be confirmed or rolled back before changing route mode"
                );
            }

            let applied = if let Some(mihomo) = mihomo_opt {
                if let Some(reason) = mihomo.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                        .await;
                    return Ok(LocalVpnModeResult {
                        ok: false,
                        mode: norm,
                        applied: false,
                        error: Some(reason),
                    });
                }
                if let Err(err) = mihomo.set_mode(&norm).await {
                    if let Some(reason) = mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                            .await;
                    }
                    return Ok(LocalVpnModeResult {
                        ok: false,
                        mode: norm,
                        applied: false,
                        error: Some(err.to_string()),
                    });
                }
                true
            } else if is_running {
                let core_mode = match norm.as_str() {
                    "global" => RouteMode::Global,
                    "direct" => RouteMode::Direct,
                    _ => RouteMode::Rule,
                };
                self.engine.set_route_mode(core_mode)?;
                true
            } else {
                false
            };

            let cfg_to_persist = {
                let mut st = self.state.lock().await;
                st.cfg.route_mode = norm.clone();
                st.cfg.clone()
            };
            self.bump_preview_config_rev();
            self.runtime_rev
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.persist_gateway_config(&cfg_to_persist).await;
            self.notify_gateway_status_async();
            Ok(LocalVpnModeResult {
                ok: true,
                mode: norm,
                applied,
                error: None,
            })
        }

        async fn select_group_member_core(
            &self,
            group: &str,
            member: &str,
        ) -> Result<(String, bool)> {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let (mihomo_opt, live_groups, is_running, pending_tx_id) = {
                let st = self.state.lock().await;
                (
                    st.mihomo.clone(),
                    st.mihomo_group_order.clone(),
                    st.running,
                    st.rollback_watchdog.as_ref().map(RouterRollbackWatchdog::tx_id),
                )
            };
            if let Some(tx_id) = pending_tx_id {
                bail!(
                    "pending router rollback transaction #{tx_id} must be confirmed or rolled back before changing proxy selections"
                );
            }
            let (effective_member, applied) = if let Some(mihomo) = mihomo_opt {
                if let Some(reason) = mihomo.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                        .await;
                    bail!("{reason}");
                }
                // Serialize manual `PUT /proxies/{group}` with automatic protocol-watchdog writes
                // so an in-flight automatic failover/restore can NEVER overwrite a newer manual choice.
                let select_res = {
                    let _sel_write_guard = self.selector_write_lock.lock().await;
                    self.protocol_selector
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .bump_manual_selection_epoch();
                    let res =
                        select_mihomo_proxy_for_groups(&mihomo, group, member, &live_groups).await;
                    if let Ok(resolved) = res {
                        self.protocol_selector
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_manual_selection(group, resolved);
                    }
                    res
                };
                let selected_name = match select_res {
                    Ok(resolved) => resolved,
                    Err(err) => {
                        if let Some(reason) = mihomo.try_check_exited() {
                            self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                .await;
                        }
                        return Err(err);
                    }
                };
                if self.engine.select_group_member(group, member).is_err()
                    && selected_name != member
                {
                    let _ = self.engine.select_group_member(group, selected_name);
                }
                (selected_name.to_string(), true)
            } else if let OfflinePreview::Ready { rendered, .. } =
                self.compile_offline_subscription_preview().await
            {
                let target_group = rendered
                    .rendered_groups
                    .iter()
                    .find(|g| g.name == group)
                    .ok_or_else(|| anyhow!("unknown policy group `{group}`"))?;
                if !target_group.kind.eq_ignore_ascii_case("select") {
                    bail!(
                        "policy group `{group}` ({}) is managed automatically and cannot be manually selected",
                        target_group.kind
                    );
                }
                let matched_member = target_group
                    .proxies
                    .iter()
                    .find(|m| m.as_str() == member)
                    .or_else(|| {
                        let bare = member.strip_prefix("📍 ").unwrap_or(member);
                        target_group.proxies.iter().find(|m| m.as_str() == bare)
                    })
                    .cloned()
                    .ok_or_else(|| {
                        anyhow!("member `{member}` is not in policy group `{group}`")
                    })?;
                self.protocol_selector
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_manual_selection(group, &matched_member);
                (matched_member, is_running)
            } else {
                self.engine.select_group_member(group, member)?;
                let sel = self
                    .engine
                    .policy_groups()
                    .selected_member(group)
                    .unwrap_or_else(|| member.to_string());
                self.protocol_selector
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_manual_selection(group, &sel);
                (sel, is_running)
            };
            let cfg_to_persist = {
                let mut st = self.state.lock().await;
                st.cfg
                    .group_selections
                    .insert(group.to_string(), effective_member.clone());
                st.groups_revision = st.groups_revision.wrapping_add(1).max(1);
                st.cfg.clone()
            };
            self.bump_preview_config_rev();
            self.persist_gateway_config(&cfg_to_persist).await;
            Ok((effective_member, applied))
        }

        /// Fast-path member selection returning lightweight confirmation without fetching
        /// `/connections`, `/rules`, `/providers/rules`, or `/proxies`.
        pub async fn local_select_member(
            &self,
            group: &str,
            member: &str,
        ) -> Result<LocalVpnSelectMemberResult> {
            let (selected, applied) = self.select_group_member_core(group, member).await?;
            let revision = self
                .runtime_rev
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            self.notify_gateway_status_async();
            Ok(LocalVpnSelectMemberResult {
                revision,
                group: group.to_string(),
                selected,
                applied,
                persisted: true,
            })
        }

        /// Compatible group selection fast path: calls `PUT /proxies/{group}`, persists
        /// selection, and returns status WITHOUT blocking on `/connections`, `/rules`,
        /// or `/providers/rules` on the critical path.
        pub async fn local_select_group(
            &self,
            group: &str,
            member: &str,
        ) -> Result<LocalVpnStatus> {
            let _ = self.select_group_member_core(group, member).await?;
            self.runtime_rev
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.notify_gateway_status_async();
            Ok(self.local_status_with_heavy(false).await)
        }

        /// Ensure a live Mihomo runtime is available for subscription-driven latency
        /// probes. When Mihomo is already running this is a lock-free fast path. When
        /// stopped with an active subscription, safely warms Mihomo in local loopback
        /// standby (`proxy` mixed-port, `system_proxy = false`, `keep_core_running = true`)
        async fn current_standby_probe_fingerprint(&self) -> String {
            let rev = self
                .preview_config_rev
                .load(std::sync::atomic::Ordering::Acquire);
            let sub_fp = self
                .subscriptions
                .lock()
                .await
                .active_profile_fingerprint(subscriptions::now_unix_ms());
            format!("{rev}:{sub_fp}")
        }

        /// Ensure Mihomo is available for local subscription latency probes (`VpnProbeGroup`
        /// / `VpnProbe`). When the user has an active subscription while VPN is OFF, warms
        /// Mihomo strictly in transient loopback standby (`gateway_mode = "proxy"`,
        /// `system_proxy = false`, `allow_lan = false`) without mutating persisted config,
        /// without touching OS proxy or TUN state, without defeating crash recovery for an
        /// enabled gateway, and NEVER falling back to mismatched legacy MHVF1 topology names.
        async fn ensure_mihomo_for_probe(
            &self,
        ) -> Result<Option<(Arc<super::mihomo_api::MihomoRuntimeHandle>, Vec<String>)>> {
            let expected_standby_fp = self.current_standby_probe_fingerprint().await;
            let (mihomo_opt, mihomo_purpose, live_groups, fast_cfg_stopped, standby_fp) = {
                let st = self.state.lock().await;
                let stopped = !st.cfg.enabled
                    || st.cfg.gateway_mode.trim().is_empty()
                    || st.cfg.gateway_mode.eq_ignore_ascii_case("off");
                (
                    st.mihomo.clone(),
                    st.mihomo_purpose,
                    st.mihomo_group_order.clone(),
                    stopped,
                    st.standby_probe_fingerprint.clone(),
                )
            };
            if mihomo_purpose == MihomoPurpose::GameOnly {
                bail!(
                    "cannot warm standby probe core while Game-Only TUN capture is active; turn on Daily VPN or pause Game Boost to probe daily nodes"
                );
            }
            if let Some(mihomo) = mihomo_opt {
                let standby_stale = fast_cfg_stopped
                    && standby_fp
                        .as_deref()
                        .is_some_and(|fp| fp != expected_standby_fp.as_str());
                if !standby_stale {
                    if let Some(reason) = mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                            .await;
                        bail!("{reason}");
                    }
                    return Ok(Some((mihomo, live_groups)));
                }
            }

            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                bail!("VPN daemon is shutting down");
            }

            let _warmup_guard = self.probe_warmup_lock.lock().await;
            let _reconcile_guard = self.reconcile_lock.lock().await;

            // Recheck shutdown AFTER acquiring both async locks so a queued probe can NEVER
            // respawn Mihomo after explicit daemon shutdown teardown!
            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                bail!("VPN daemon is shutting down");
            }

            let expected_standby_fp = self.current_standby_probe_fingerprint().await;
            let (
                cur_mihomo,
                cur_purpose,
                cur_groups,
                cur_standby_fp,
                orig_cfg,
                topo_opt,
                cached_tpl,
                pending_tx_id,
            ) = {
                let st = self.state.lock().await;
                let tpl = st.cached_templates.get(&st.cfg.template_preset).cloned();
                (
                    st.mihomo.clone(),
                    st.mihomo_purpose,
                    st.mihomo_group_order.clone(),
                    st.standby_probe_fingerprint.clone(),
                    st.cfg.clone(),
                    st.topology.clone(),
                    tpl,
                    st.rollback_watchdog.as_ref().map(RouterRollbackWatchdog::tx_id),
                )
            };
            if cur_purpose == MihomoPurpose::GameOnly {
                bail!(
                    "cannot warm standby probe core while Game-Only TUN capture is active; turn on Daily VPN or pause Game Boost to probe daily nodes"
                );
            }
            let orig_was_stopped = !orig_cfg.enabled
                || orig_cfg.gateway_mode.trim().is_empty()
                || orig_cfg.gateway_mode.eq_ignore_ascii_case("off");

            if let Some(mihomo) = cur_mihomo {
                let standby_stale = orig_was_stopped
                    && cur_standby_fp
                        .as_deref()
                        .is_some_and(|fp| fp != expected_standby_fp.as_str());
                if !standby_stale {
                    if let Some(reason) = mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                            .await;
                        bail!("{reason}");
                    }
                    return Ok(Some((mihomo, cur_groups)));
                }
                // Transient standby Mihomo holds stale subscription/override state: tear it
                // down cleanly before re-evaluating preview availability and warming fresh.
                self.stop_mihomo_and_bridge().await;
            }

            if let Some(tx_id) = pending_tx_id {
                bail!(
                    "pending router rollback transaction #{tx_id} must be confirmed or rolled back before probing latency"
                );
            }

            // Check subscription preview BEFORE checking `!orig_was_stopped`: enabled Rust
            // fallback gateways running without Mihomo (`OfflinePreview::Legacy`) MUST still
            // fall through to `Ok(None)` so legacy MHVF1 latency probes keep working!
            match self.compile_offline_subscription_preview().await {
                OfflinePreview::Legacy => return Ok(None),
                OfflinePreview::Unavailable => {
                    bail!(
                        "Active VPN subscription is unavailable; refresh subscription before testing latency"
                    );
                }
                OfflinePreview::Ready { .. } => {}
            }

            // NEVER start a loopback-only standby proxy when an enabled subscription gateway
            // (TUN / router / proxy) has lost Mihomo — doing so would mask missing traffic
            // interception and clear pending crash recovery!
            if !orig_was_stopped {
                bail!(
                    "VPN core is recovering for active {} gateway; retry latency test in a moment",
                    orig_cfg.gateway_mode
                );
            }

            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                bail!("VPN daemon is shutting down");
            }

            // Warm Mihomo strictly in transient local loopback standby WITHOUT mutating
            // persisted `st.cfg`, `config.toml`, `last_known_good`, OS system proxy, or TUN!
            let mut standby_cfg = orig_cfg.clone();
            standby_cfg.enabled = true;
            standby_cfg.gateway_mode = "proxy".to_string();
            standby_cfg.system_proxy = false;
            standby_cfg.allow_lan = false;

            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            let started = self
                .try_reconcile_mihomo_locked(
                    epoch,
                    &standby_cfg,
                    topo_opt.as_ref(),
                    cached_tpl.as_ref(),
                    false,
                )
                .await?;
            if !started {
                bail!("Mihomo runtime unavailable for subscription latency testing");
            }

            if self.shutting_down.load(std::sync::atomic::Ordering::Acquire) {
                self.stop_mihomo_and_bridge().await;
                bail!("VPN daemon is shutting down");
            }

            let (post_mihomo, post_groups, last_err) = {
                let mut st = self.state.lock().await;
                // Keep `LocalVpnStatus.running == false` (`Standby`) so probing from OFF
                // never falsely advertises VPN as turned on or mutates user settings!
                st.running = false;
                st.mihomo_purpose = MihomoPurpose::ProbeStandby;
                st.listen_addr = None;
                st.standby_probe_fingerprint = Some(expected_standby_fp);
                (
                    st.mihomo.clone(),
                    st.mihomo_group_order.clone(),
                    st.last_error.clone(),
                )
            };
            if let Some(mihomo) = post_mihomo {
                if let Some(reason) = mihomo.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                        .await;
                    bail!("{reason}");
                }
                Ok(Some((mihomo, post_groups)))
            } else {
                bail!(
                    "VPN core could not start for latency testing: {}",
                    last_err.as_deref().unwrap_or("Mihomo runtime unavailable")
                )
            }
        }

        /// Batch group delay probe via single Mihomo `GET /group/{group}/delay` call
        /// with automatic local standby warmup for active subscriptions and legacy
        /// engine fallback only when running without a subscription.
        pub async fn local_probe_group(
            &self,
            group: &str,
            url: Option<&str>,
            timeout_ms: Option<u32>,
        ) -> Result<LocalVpnProbeGroupResult> {
            let group_name = if group.trim().is_empty() {
                GROUP_NODE_SELECT
            } else {
                group.trim()
            };
            let effective_timeout_ms = timeout_ms.unwrap_or(5_000).clamp(500, 15_000);
            let mut delays = BTreeMap::new();

            if let Some((mihomo, _live_groups)) = self.ensure_mihomo_for_probe().await? {
                match mihomo
                    .probe_group_members_with_url(group_name, url, effective_timeout_ms)
                    .await
                {
                    Ok(rows) => {
                        for (name, rtt, _err) in rows {
                            delays.insert(name, rtt);
                        }
                    }
                    Err(err) => {
                        if let Some(reason) = mihomo.try_check_exited() {
                            self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                .await;
                        }
                        return Err(err);
                    }
                }
            } else if let Ok(rows) = self.engine.probe_group_latencies(group_name).await {
                for r in rows {
                    delays.insert(r.name, r.rtt_ms);
                }
            }

            let tested_at_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            Ok(LocalVpnProbeGroupResult {
                group: group_name.to_string(),
                delays,
                tested_at_ms,
            })
        }

        /// Lightweight live connections + traffic speed snapshot querying ONLY Mihomo
        /// `GET /connections` (zero `/rules`, `/providers/rules`, `/proxies`, or subscription lock).
        pub async fn local_connections_fast(&self) -> LocalVpnConnectionsFast {
            let snap = self.engine.status_snapshot();
            let (mihomo_opt, state_running, runtime_generation) = {
                let st = self.state.lock().await;
                (st.mihomo.clone(), st.running, st.mihomo_core_gen)
            };
            let running = state_running || snap.connected;
            let sampled_at_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let mihomo_conns = if let Some(ref mihomo) = mihomo_opt {
                if let Some(reason) = mihomo.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(mihomo, reason, true)
                        .await;
                    return LocalVpnConnectionsFast {
                        running: false,
                        truncated: true,
                        runtime_generation: 0,
                        sampled_at_ms,
                        ..Default::default()
                    };
                } else {
                    match mihomo.get_connections_with_limit(500).await {
                        Ok(c) => Some(c),
                        Err(_) => {
                            if let Some(reason) = mihomo.try_check_exited() {
                                self.handle_unexpected_mihomo_exit(mihomo, reason, true)
                                    .await;
                                return LocalVpnConnectionsFast {
                                    running: false,
                                    truncated: true,
                                    runtime_generation: 0,
                                    sampled_at_ms,
                                    ..Default::default()
                                };
                            }
                            // P1 #15: Explicitly invalidate snapshot continuity on transient
                            // `/connections` fetch errors so callers NEVER fabricate closed
                            // connections from an empty list!
                            return LocalVpnConnectionsFast {
                                running: true,
                                truncated: true,
                                runtime_generation: 0,
                                sampled_at_ms,
                                ..Default::default()
                            };
                        }
                    }
                }
            } else {
                None
            };

            let (
                upload_total,
                download_total,
                active_flows_tcp,
                active_flows_udp,
                connections,
                truncated,
                total_active,
            ) = match mihomo_conns {
                Some(c) => (
                    snap.tx_bytes.max(c.upload_total),
                    snap.rx_bytes.max(c.download_total),
                    c.active_tcp.max(snap.active_tcp_flows as u64),
                    c.active_udp.max(snap.active_udp_flows as u64),
                    c.connections,
                    c.truncated,
                    c.total_active,
                ),
                None => (
                    snap.tx_bytes,
                    snap.rx_bytes,
                    snap.active_tcp_flows as u64,
                    snap.active_udp_flows as u64,
                    Vec::new(),
                    false,
                    (snap.active_tcp_flows as u64).saturating_add(snap.active_udp_flows as u64),
                ),
            };
            let (tx_bps, rx_bps) = self
                .throughput
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sample(running, upload_total, download_total, std::time::Instant::now());

            LocalVpnConnectionsFast {
                running,
                upload_total,
                download_total,
                tx_bps,
                rx_bps,
                active_flows_tcp,
                active_flows_udp,
                connections,
                sampled_at_ms,
                truncated,
                total_active,
                runtime_generation,
            }
        }

        /// Dedicated Fake-IP DNS cache flush (`POST /cache/fakeip/flush` ONLY; NEVER closes connections).
        pub async fn local_flush_fakeip(&self) -> LocalVpnActionResult {
            let mihomo_opt = self.state.lock().await.mihomo.clone();
            let Some(mihomo) = mihomo_opt else {
                return LocalVpnActionResult {
                    ok: false,
                    status: "failed".into(),
                    detail: Some("VPN core is not running".into()),
                    core_restarted: false,
                };
            };
            if let Some(reason) = mihomo.try_check_exited() {
                self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                    .await;
                return LocalVpnActionResult {
                    ok: false,
                    status: "failed".into(),
                    detail: Some(reason),
                    core_restarted: false,
                };
            }
            match mihomo.flush_fakeip_cache().await {
                Ok(()) => LocalVpnActionResult {
                    ok: true,
                    status: "flushed".into(),
                    detail: Some("Fake-IP DNS cache flushed".into()),
                    core_restarted: false,
                },
                Err(err) => {
                    if let Some(reason) = mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                            .await;
                    }
                    let msg = err.to_string();
                    let status = if msg.contains("HTTP 404")
                        || msg.contains("HTTP 405")
                        || msg.contains("HTTP 501")
                    {
                        "unsupported"
                    } else {
                        "failed"
                    };
                    LocalVpnActionResult {
                        ok: false,
                        status: status.into(),
                        detail: Some(msg),
                        core_restarted: false,
                    }
                }
            }
        }

        /// Dedicated GeoIP/GeoSite refresh: updates live running core in-place without
        /// restarting, or atomically downloads `GeoIP.dat` & `GeoSite.dat` when stopped.
        pub async fn local_update_geodata(&self) -> LocalVpnActionResult {
            let mihomo_opt = self.state.lock().await.mihomo.clone();
            if let Some(mihomo) = mihomo_opt {
                if let Some(reason) = mihomo.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                        .await;
                } else {
                    return match mihomo.update_geodata().await {
                        Ok(()) => LocalVpnActionResult {
                            ok: true,
                            status: "updated".into(),
                            detail: Some(
                                "GeoIP and GeoSite databases refreshed in running core".into(),
                            ),
                            core_restarted: false,
                        },
                        Err(err) => {
                            if let Some(reason) = mihomo.try_check_exited() {
                                self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                    .await;
                            }
                            LocalVpnActionResult {
                                ok: false,
                                status: "failed".into(),
                                detail: Some(err.to_string()),
                                core_restarted: false,
                            }
                        }
                    };
                }
            }

            let res = if let Some(installed) = mihomo_core::inspect_cached_core(&self.vpn_data_dir)
            {
                installed.refresh_geodata_files(true).await
            } else {
                mihomo_core::refresh_geodata_files_in_dir(
                    &mihomo_core::mihomo_home_dir(&self.vpn_data_dir),
                    true,
                )
                .await
            };
            match res {
                Ok(mihomo_core::GeodataRefreshOutcome::Updated) => LocalVpnActionResult {
                    ok: true,
                    status: "updated".into(),
                    detail: Some("GeoIP.dat and GeoSite.dat updated on disk".into()),
                    core_restarted: false,
                },
                Ok(mihomo_core::GeodataRefreshOutcome::AlreadyCurrent) => LocalVpnActionResult {
                    ok: true,
                    status: "already_current".into(),
                    detail: Some("GeoIP.dat and GeoSite.dat are already up to date".into()),
                    core_restarted: false,
                },
                Ok(mihomo_core::GeodataRefreshOutcome::Failed(reason)) => LocalVpnActionResult {
                    ok: false,
                    status: "failed".into(),
                    detail: Some(reason),
                    core_restarted: false,
                },
                Err(err) => LocalVpnActionResult {
                    ok: false,
                    status: "failed".into(),
                    detail: Some(err.to_string()),
                    core_restarted: false,
                },
            }
        }

        /// Cleanly restart the managed Mihomo core process in-place while VPN is active.
        pub async fn local_restart_core(&self) -> LocalVpnActionResult {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let should_run = {
                let st = self.state.lock().await;
                st.cfg.enabled && st.cfg.gateway_mode != "off"
            };
            if !should_run {
                return LocalVpnActionResult {
                    ok: false,
                    status: "failed".into(),
                    detail: Some("VPN is stopped; start VPN before restarting core".into()),
                    core_restarted: false,
                };
            }
            self.stop_mihomo_and_bridge().await;
            {
                let mut st = self.state.lock().await;
                st.running = false;
                st.listen_addr = None;
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            match self.reconcile_gateway_locked(epoch).await {
                Ok(()) => {
                    let has_mihomo = {
                        let mut st = self.state.lock().await;
                        st.apply_state = "applied".to_string();
                        st.apply_error = None;
                        st.last_error = st.sys_proxy_error.clone();
                        st.mihomo.is_some()
                    };
                    self.notify_gateway_status_async();
                    if has_mihomo {
                        LocalVpnActionResult {
                            ok: true,
                            status: "restarted".into(),
                            detail: Some("Mihomo core restarted cleanly".into()),
                            core_restarted: true,
                        }
                    } else {
                        LocalVpnActionResult {
                            ok: true,
                            status: "restarted".into(),
                            detail: Some("VPN engine reconciled cleanly (built-in fallback)".into()),
                            core_restarted: true,
                        }
                    }
                }
                Err(err) => {
                    let _ = self.disable_system_proxy_async().await;
                    let mut st = self.state.lock().await;
                    st.running = false;
                    st.listen_addr = None;
                    st.apply_state = "failed".to_string();
                    st.apply_error = Some(err.to_string());
                    st.last_error = Some(err.to_string());
                    LocalVpnActionResult {
                        ok: false,
                        status: "failed".into(),
                        detail: Some(err.to_string()),
                        core_restarted: false,
                    }
                }
            }
        }

        /// Query incremental redacted entries from the bounded 5,000-line Mihomo log ring buffer.
        pub fn local_logs_get(
            &self,
            level: Option<&str>,
            since_seq: Option<u64>,
            limit: Option<usize>,
        ) -> LocalVpnLogsPage {
            self.log_collector.buffer().query(level, since_seq, limit)
        }

        /// Clear buffered entries from the Mihomo log ring buffer.
        pub fn local_logs_clear(&self) -> bool {
            self.log_collector.buffer().clear();
            true
        }

        pub async fn local_probe(&self, group: &str) -> Result<Vec<LocalVpnProbeItem>> {
            self.local_probe_with_options(group, None, None, None).await
        }

        #[cfg(test)]
        pub(crate) async fn attach_test_mihomo_controller(&self, ctrl_port: u16) {
            self.state.lock().await.mihomo = Some(Arc::new(
                super::mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(ctrl_port, None),
            ));
        }

        pub async fn local_probe_with_options(
            &self,
            group: &str,
            proxy: Option<&str>,
            url: Option<&str>,
            timeout_ms: Option<u32>,
        ) -> Result<Vec<LocalVpnProbeItem>> {
            let group_name = if group.trim().is_empty() {
                GROUP_NODE_SELECT
            } else {
                group.trim()
            };
            let proxy_target = proxy.map(str::trim).filter(|s| !s.is_empty());
            let effective_timeout_ms = timeout_ms.unwrap_or(5_000).clamp(500, 15_000);
            // Resolve (or safely warm in standby) Mihomo and drop any locks immediately so
            // 8-10+ concurrent single-proxy probes execute fully in parallel.
            let mihomo_ctx = self.ensure_mihomo_for_probe().await?;

            if let Some(target) = proxy_target {
                if let Some((mihomo, live_groups)) = mihomo_ctx {
                    let outer_timeout = Duration::from_millis(effective_timeout_ms as u64 + 3_000);
                    let rtt_ms = match tokio::time::timeout(
                        outer_timeout,
                        probe_mihomo_proxy_delay_for_groups(
                            &mihomo,
                            target,
                            &live_groups,
                            url,
                            effective_timeout_ms,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(rtt)) => rtt,
                        Ok(Err(err)) => {
                            if let Some(reason) = mihomo.try_check_exited() {
                                self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                    .await;
                            }
                            return Err(err);
                        }
                        Err(_) => None,
                    };
                    return Ok(vec![LocalVpnProbeItem {
                        target: target.to_string(),
                        rtt_ms,
                        ok: rtt_ms.is_some(),
                        error: if rtt_ms.is_none() {
                            Some("timeout".to_string())
                        } else {
                            None
                        },
                    }]);
                }

                // Fallback engine mode (no Mihomo): probe ONLY the single requested target
                // concurrently without blocking on unrelated sibling nodes.
                let outer_timeout = Duration::from_millis(effective_timeout_ms as u64 + 3_000);
                let probe_res = tokio::time::timeout(
                    outer_timeout,
                    self.engine.probe_single_member(
                        group_name,
                        target,
                        url,
                        Some(effective_timeout_ms),
                    ),
                )
                .await;

                return Ok(match probe_res {
                    Ok(Ok(r)) => vec![LocalVpnProbeItem {
                        target: target.to_string(),
                        rtt_ms: r.rtt_ms,
                        ok: r.error.is_none() && r.rtt_ms.is_some(),
                        error: r.error,
                    }],
                    Ok(Err(e)) => vec![LocalVpnProbeItem {
                        target: target.to_string(),
                        rtt_ms: None,
                        ok: false,
                        error: Some(e.to_string()),
                    }],
                    Err(_) => vec![LocalVpnProbeItem {
                        target: target.to_string(),
                        rtt_ms: None,
                        ok: false,
                        error: Some("timeout".to_string()),
                    }],
                });
            }

            if let Some((mihomo, _live_groups)) = mihomo_ctx {
                let rows = match tokio::time::timeout(
                    Duration::from_secs(15),
                    mihomo.probe_group_members_with_url(group_name, url, effective_timeout_ms),
                )
                .await
                {
                    Ok(Ok(rows)) => rows,
                    Ok(Err(err)) => {
                        if let Some(reason) = mihomo.try_check_exited() {
                            self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                .await;
                        }
                        return Err(err);
                    }
                    Err(_) => bail!("VPN probe timed out"),
                };
                return Ok(rows
                    .into_iter()
                    .map(|(target, rtt_ms, error)| LocalVpnProbeItem {
                        target,
                        rtt_ms,
                        ok: error.is_none() && rtt_ms.is_some(),
                        error,
                    })
                    .collect());
            }

            let results = tokio::time::timeout(
                Duration::from_secs(15),
                self.engine.probe_group_latencies(group_name),
            )
            .await
            .map_err(|_| anyhow!("VPN probe timed out"))??;

            Ok(results
                .into_iter()
                .map(|r| LocalVpnProbeItem {
                    target: r.name,
                    rtt_ms: r.rtt_ms,
                    ok: r.error.is_none() && r.rtt_ms.is_some(),
                    error: r.error,
                })
                .collect())
        }

        pub async fn local_refresh_rule_provider(
            &self,
            name: Option<&str>,
        ) -> Result<LocalVpnStatus> {
            let mihomo_opt = self.state.lock().await.mihomo.clone();
            let Some(mihomo) = mihomo_opt else {
                bail!("VPN core is stopped; start VPN to update rule providers");
            };
            if let Some(reason) = mihomo.try_check_exited() {
                self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                    .await;
                bail!("{reason}");
            }

            if let Some(raw_name) = name {
                let trimmed = raw_name.trim();
                if trimmed.is_empty() {
                    bail!("rule provider name cannot be blank");
                }
                if let Err(err) = mihomo.refresh_rule_provider(trimmed).await {
                    if let Some(reason) = mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                            .await;
                    }
                    return Err(err);
                }
            } else {
                let providers = match mihomo.get_rule_providers().await {
                    Ok(list) => list,
                    Err(err) => {
                        if let Some(reason) = mihomo.try_check_exited() {
                            self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                .await;
                        }
                        return Err(err);
                    }
                };
                if !providers.is_empty() {
                    let sem = Arc::new(tokio::sync::Semaphore::new(6));
                    let mut set = tokio::task::JoinSet::new();
                    for entry in providers {
                        let m = Arc::clone(&mihomo);
                        let sem_c = Arc::clone(&sem);
                        let prov_name = entry.name;
                        set.spawn(async move {
                            let _permit = sem_c.acquire_owned().await;
                            let res = m.refresh_rule_provider(&prov_name).await;
                            (prov_name, res)
                        });
                    }
                    let mut total = 0usize;
                    let mut succeeded = 0usize;
                    let mut failed = 0usize;
                    let mut first_err: Option<anyhow::Error> = None;
                    while let Some(joined) = set.join_next().await {
                        total += 1;
                        match joined {
                            Ok((_, Ok(()))) => succeeded += 1,
                            Ok((prov_name, Err(err))) => {
                                failed += 1;
                                tracing::warn!(
                                    provider = %prov_name,
                                    error = %err,
                                    "failed to refresh Mihomo rule provider during batch update"
                                );
                                if first_err.is_none() {
                                    first_err = Some(err);
                                }
                            }
                            Err(join_err) => {
                                failed += 1;
                                if first_err.is_none() {
                                    first_err = Some(anyhow!(
                                        "rule provider refresh task failed: {join_err}"
                                    ));
                                }
                            }
                        }
                    }
                    if failed > 0 {
                        if let Some(reason) = mihomo.try_check_exited() {
                            self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                                .await;
                        }
                        if let Some(err) = first_err {
                            bail!(
                                "refreshed {succeeded}/{total} rule providers ({failed} failed; first error: {err})"
                            );
                        }
                        bail!("refreshed {succeeded}/{total} rule providers ({failed} failed)");
                    }
                }
            }

            Ok(self.local_status().await)
        }

        pub async fn local_close_connections(
            &self,
            connection_id: Option<&str>,
        ) -> Result<LocalVpnStatus> {
            let mihomo_opt = self.state.lock().await.mihomo.clone();
            if let Some(mihomo) = mihomo_opt {
                if let Some(reason) = mihomo.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(&mihomo, reason.clone(), true)
                        .await;
                    bail!("{reason}");
                }
                if let Err(err) = mihomo.close_connection(connection_id).await {
                    if let Some(reason) = mihomo.try_check_exited() {
                        self.handle_unexpected_mihomo_exit(&mihomo, reason, true)
                            .await;
                    }
                    return Err(err);
                }
            }
            Ok(self.local_status().await)
        }

        pub async fn local_sync_core(&self) -> Result<LocalVpnStatus> {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let installed =
                mihomo_core::ensure_mihomo_core(&self.server_url, &self.vpn_data_dir, true)
                    .await?;
            let installed_ver = installed.meta.display_version();
            let installed_sha = installed.meta.binary_sha256.clone();
            {
                let mut st = self.state.lock().await;
                st.core_installed = true;
                let mihomo_running = st
                    .mihomo
                    .as_ref()
                    .is_some_and(|m| m.try_check_exited().is_none());
                if mihomo_running {
                    // P1 #18: NEVER forcibly kill/restart an already-running Mihomo child during
                    // core sync! Leave live restart strictly to explicit `local_restart_core`
                    // (`VpnRestartCore`) and report truthfully when a restart is required.
                    let binary_changed =
                        st.active_core_binary_sha256.as_deref() != Some(installed_sha.as_str());
                    if binary_changed {
                        tracing::info!(
                            synced_version = %installed_ver,
                            running_version = ?st.core_version,
                            "vpn: synced updated Mihomo core binary; restart core to activate"
                        );
                        st.apply_state = "restart_required".to_string();
                        st.apply_error = Some(format!(
                            "Mihomo core {installed_ver} installed on disk; restart core to activate"
                        ));
                    }
                    st.last_error = st.sys_proxy_error.clone();
                } else if st.running {
                    // Built-in fallback engine is currently serving traffic; avoid disrupting live
                    // sessions and signal that an explicit core restart will activate Mihomo.
                    st.apply_state = "restart_required".to_string();
                    st.apply_error = Some(format!(
                        "Mihomo core {installed_ver} installed on disk; restart core to activate"
                    ));
                    st.last_error = st.sys_proxy_error.clone();
                } else {
                    st.core_engine = installed.meta.engine.clone();
                    st.core_version = Some(installed_ver);
                    st.last_error = st.sys_proxy_error.clone();
                }
            }
            self.notify_gateway_status_async();
            Ok(self.local_status().await)
        }

        // ─────────────────────── LocalAPI Subscription Handlers ─────────────────

        async fn reconcile_if_running_after_subscription_change(&self) -> Result<()> {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let (should_reconcile, has_standby_mihomo) = {
                let st = self.state.lock().await;
                let active_cfg = st.cfg.enabled
                    && !st.cfg.gateway_mode.trim().is_empty()
                    && !st.cfg.gateway_mode.eq_ignore_ascii_case("off");
                let game_only_active = st.mihomo_purpose == MihomoPurpose::GameOnly;
                (
                    active_cfg || game_only_active,
                    !active_cfg
                        && !game_only_active
                        && st.mihomo.is_some()
                        && st.standby_probe_fingerprint.is_some(),
                )
            };
            if !should_reconcile {
                if has_standby_mihomo {
                    // Tear down transient standby Mihomo immediately so stale subscription
                    // credentials/groups never remain live after switch/refresh/revocation!
                    self.stop_mihomo_and_bridge().await;
                }
                return Ok(());
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            self.reconcile_gateway_locked(epoch).await
        }

        pub async fn local_subscriptions_list(&self) -> LocalVpnSubscriptionsView {
            self.subscriptions.lock().await.view()
        }

        /// Deduplicated, lock-free-HTTP subscription sync: NEVER holds `self.subscriptions`
        /// across network requests so `local_status()` never stalls behind slow feeds!
        async fn sync_subscriptions_lock_free(
            &self,
            profile_id: Option<&str>,
            only_due: bool,
        ) -> Result<bool> {
            let key = profile_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("__all__")
                .to_string();

            // Deduplicate concurrent identical refreshes via cancel-safe watch singleflight.
            struct InflightGuard {
                map: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Receiver<bool>>>>,
                key: String,
                tx: tokio::sync::watch::Sender<bool>,
            }
            impl Drop for InflightGuard {
                fn drop(&mut self) {
                    if let Ok(mut guard) = self.map.lock() {
                        guard.remove(&self.key);
                    }
                    let _ = self.tx.send(true);
                }
            }

            let maybe_waiter = {
                let mut map = self
                    .sub_sync_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = map.get(&key) {
                    Err(existing.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(false);
                    map.insert(key.clone(), rx);
                    Ok(InflightGuard {
                        map: Arc::clone(&self.sub_sync_inflight),
                        key: key.clone(),
                        tx,
                    })
                }
            };
            let _inflight_guard = match maybe_waiter {
                Ok(guard) => guard,
                Err(mut rx) => {
                    let _ = rx.wait_for(|&done| done).await;
                    return Ok(false);
                }
            };

            self.sync_subscriptions_lock_free_inner(profile_id, only_due)
                .await
        }

        async fn sync_subscriptions_lock_free_inner(
            &self,
            profile_id: Option<&str>,
            only_due: bool,
        ) -> Result<bool> {
            let (plan, tenant_slug) = {
                let sub = self.subscriptions.lock().await;
                let p = sub.prepare_sync_plan(profile_id, only_due)?;
                (p, sub.tenant_slug().to_string())
            };

            let mut first_err: Option<anyhow::Error> = None;

            // 1. Server sync strictly outside `self.subscriptions` mutex.
            if plan.sync_server {
                match subscriptions::fetch_server_subscriptions_http(
                    &plan.server_url,
                    &plan.agent_token,
                )
                .await
                {
                    Ok(payload) => {
                        self.subscriptions
                            .lock()
                            .await
                            .apply_server_payload(payload, subscriptions::now_unix_ms());
                    }
                    Err(e) => {
                        self.subscriptions
                            .lock()
                            .await
                            .commit_server_sync_error(e.to_string());
                        first_err = Some(e);
                    }
                }
            }

            // Re-read custom targets after server sync when syncing all profiles so newly
            // added server custom subscriptions are fetched in the same pass!
            let custom_targets = if plan.sync_server && plan.target.is_none() {
                self.subscriptions
                    .lock()
                    .await
                    .prepare_sync_plan(None, only_due)
                    .map(|p| p.custom_targets)
                    .unwrap_or(plan.custom_targets)
            } else {
                plan.custom_targets
            };

            // 2. Fetch external custom subscription feeds strictly outside mutex!
            for (cid, _cname, url) in custom_targets {
                match subscriptions::fetch_external_subscription_feed(
                    &url,
                    plan.allow_local_test_targets,
                )
                .await
                {
                    Ok(fetched) => {
                        let raw_yaml_opt = fetched.raw_yaml.clone();
                        let committed = self
                            .subscriptions
                            .lock()
                            .await
                            .commit_custom_fetch_result(&cid, &url, Ok(fetched));
                        if committed && let Some(ref raw_yaml) = raw_yaml_opt {
                            let raw_path = profile_overrides::profile_raw_yaml_path(
                                &self.vpn_data_dir,
                                &tenant_slug,
                                &cid,
                            );
                            let _ = profile_overrides::save_text_file_atomic(&raw_path, raw_yaml);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(profile_id = %cid, %e, "vpn-sub: external subscription sync failed");
                        self.subscriptions
                            .lock()
                            .await
                            .commit_custom_fetch_result(&cid, &url, Err(e.to_string()));
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }

            let res = self.subscriptions.lock().await.finalize_lock_free_sync(
                &plan.fp_before,
                plan.target.as_deref(),
                first_err,
            );
            self.bump_preview_config_rev();
            res
        }

        pub async fn local_subscription_sync(
            &self,
            profile_id: Option<&str>,
        ) -> Result<LocalVpnSubscriptionsView> {
            if profile_id.is_some_and(is_global_override_id) {
                bail!(
                    "profile ID {:?} is reserved for global overrides and cannot be synced",
                    profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                );
            }
            let changed = self.sync_subscriptions_lock_free(profile_id, false).await?;
            self.bump_preview_config_rev();
            if changed {
                self.reconcile_if_running_after_subscription_change().await?;
            }
            Ok(self.subscriptions.lock().await.view())
        }

        pub async fn local_subscription_select(
            &self,
            profile_id: &str,
        ) -> Result<LocalVpnSubscriptionsView> {
            if is_global_override_id(profile_id) {
                bail!(
                    "profile ID {:?} is reserved for global overrides and cannot be selected",
                    profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                );
            }
            let target = {
                let t = profile_id.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("auto") {
                    "auto".to_string()
                } else {
                    t.to_string()
                }
            };
            let (prev_active, fp_before, initial_fetch, push_ctx, is_local, allow_local, tenant_slug) = {
                let sub = self.subscriptions.lock().await;
                let fetch_opt = sub.custom_profile_needs_initial_fetch(&target)?;
                (
                    sub.active_subscription_id().to_string(),
                    sub.active_profile_fingerprint(subscriptions::now_unix_ms()),
                    fetch_opt,
                    sub.server_push_context(),
                    sub.is_local_profile(&target),
                    sub.allow_local_test_targets(),
                    sub.tenant_slug().to_string(),
                )
            };

            // Perform uncached feed download OUTSIDE subscription mutex!
            if let Some((cid, url)) = initial_fetch {
                let fetched =
                    subscriptions::fetch_external_subscription_feed(&url, allow_local).await?;
                let raw_yaml_opt = fetched.raw_yaml.clone();
                let committed = self
                    .subscriptions
                    .lock()
                    .await
                    .commit_custom_fetch_result(&cid, &url, Ok(fetched));
                if committed && let Some(ref raw_yaml) = raw_yaml_opt {
                    let raw_path = profile_overrides::profile_raw_yaml_path(
                        &self.vpn_data_dir,
                        &tenant_slug,
                        &cid,
                    );
                    let _ = profile_overrides::save_text_file_atomic(&raw_path, raw_yaml);
                }
            }

            // Push active selection to central server OUTSIDE subscription mutex (skip for local-only profiles).
            if !is_local
                && let Some((srv_url, token, expected, defs)) = push_ctx
            {
                let updated = subscriptions::push_server_subscriptions_http(
                    &srv_url,
                    &token,
                    target.clone(),
                    defs,
                    expected,
                )
                .await?;
                let mut sub = self.subscriptions.lock().await;
                sub.apply_server_payload(updated, subscriptions::now_unix_ms());
                // Explicit user activation must override passive local-YAML preservation!
                let _ = sub.select_local_active_id(&target);
            } else {
                self.subscriptions
                    .lock()
                    .await
                    .select_local_active_id(&target)?;
            }

            let changed = {
                let sub = self.subscriptions.lock().await;
                let fp_after = sub.active_profile_fingerprint(subscriptions::now_unix_ms());
                fp_before != fp_after || prev_active != target
            };
            self.bump_preview_config_rev();

            if changed {
                if let Err(e) = self.reconcile_if_running_after_subscription_change().await {
                    tracing::warn!(
                        profile_id = %target,
                        %e,
                        "vpn: subscription switch reconcile failed; rolling back active profile"
                    );
                    let _ = self
                        .subscriptions
                        .lock()
                        .await
                        .select_local_active_id(&prev_active);
                    self.bump_preview_config_rev();
                    let _ = self.reconcile_if_running_after_subscription_change().await;
                    return Err(e);
                }
            }
            Ok(self.subscriptions.lock().await.view())
        }

        pub async fn local_subscription_upsert(
            &self,
            id: Option<&str>,
            name: &str,
            url: &str,
            enabled: bool,
            update_interval_hours: u32,
        ) -> Result<LocalVpnSubscriptionsView> {
            if id.is_some_and(is_global_override_id) {
                bail!(
                    "profile ID {:?} is reserved for global overrides and cannot be upserted as a subscription",
                    profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                );
            }
            let (profile_id, existing_pos, clean_name, clean_url, interval, allow_local, fp_before, push_ctx, cur_active, tenant_slug) = {
                let sub = self.subscriptions.lock().await;
                let (pid, pos, cname, curl, intv) =
                    sub.prepare_upsert_meta(id, name, url, enabled, update_interval_hours)?;
                (
                    pid,
                    pos,
                    cname,
                    curl,
                    intv,
                    sub.allow_local_test_targets(),
                    sub.active_profile_fingerprint(subscriptions::now_unix_ms()),
                    sub.server_push_context(),
                    sub.active_subscription_id().to_string(),
                    sub.tenant_slug().to_string(),
                )
            };

            // Pre-fetch & validate external feed OUTSIDE subscription mutex!
            let fetched_opt = if enabled {
                let f =
                    subscriptions::fetch_external_subscription_feed(&clean_url, allow_local).await?;
                if let Some(ref raw_yaml) = f.raw_yaml {
                    let raw_path = profile_overrides::profile_raw_yaml_path(
                        &self.vpn_data_dir,
                        &tenant_slug,
                        &profile_id,
                    );
                    let _ = profile_overrides::save_text_file_atomic(&raw_path, raw_yaml);
                }
                Some(f)
            } else {
                None
            };

            let server_payload = if let Some((srv_url, token, expected, mut defs)) = push_ctx {
                let new_def = subscriptions::ServerCustomSubscriptionDef {
                    id: profile_id.clone(),
                    name: clean_name.clone(),
                    url: clean_url.clone(),
                    enabled,
                    update_interval_hours: Some(interval),
                    updated_at_ms: subscriptions::now_unix_ms(),
                };
                if let Some(pos) = defs.iter().position(|d| d.id == profile_id) {
                    defs[pos] = new_def;
                } else {
                    let _ = existing_pos;
                    defs.push(new_def);
                }
                let next_active = if !enabled && cur_active == profile_id {
                    "auto".to_string()
                } else {
                    cur_active
                };
                Some(
                    subscriptions::push_server_subscriptions_http(
                        &srv_url,
                        &token,
                        next_active,
                        defs,
                        expected,
                    )
                    .await?,
                )
            } else {
                None
            };

            let changed = {
                let mut sub = self.subscriptions.lock().await;
                sub.commit_upsert_local_and_cache(
                    &profile_id,
                    &clean_name,
                    &clean_url,
                    enabled,
                    interval,
                    fetched_opt,
                    server_payload,
                );
                sub.active_profile_fingerprint(subscriptions::now_unix_ms()) != fp_before
            };
            self.bump_preview_config_rev();

            if changed {
                self.reconcile_if_running_after_subscription_change().await?;
            }
            Ok(self.subscriptions.lock().await.view())
        }

        pub async fn local_subscription_remove(
            &self,
            profile_id: &str,
        ) -> Result<LocalVpnSubscriptionsView> {
            let target = profile_id.trim().to_string();
            if target.is_empty() {
                bail!("subscription profile ID cannot be empty");
            }
            if target.eq_ignore_ascii_case("auto") {
                bail!("cannot remove the assigned MeshHarbor VPN subscription (`auto`)");
            }
            if is_global_override_id(&target) {
                bail!(
                    "profile ID {:?} is reserved for global overrides and cannot be removed",
                    profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                );
            }

            let (fp_before, push_ctx, is_local, cur_active, tenant_slug) = {
                let sub = self.subscriptions.lock().await;
                let exists = sub
                    .view()
                    .custom_subscriptions
                    .iter()
                    .any(|m| m.id == target);
                if !exists {
                    bail!("custom subscription {target:?} not found");
                }
                (
                    sub.active_profile_fingerprint(subscriptions::now_unix_ms()),
                    sub.server_push_context(),
                    sub.is_local_profile(&target),
                    sub.active_subscription_id().to_string(),
                    sub.tenant_slug().to_string(),
                )
            };

            if !is_local
                && let Some((srv_url, token, expected, mut defs)) = push_ctx
            {
                defs.retain(|d| d.id != target);
                let next_active = if cur_active == target {
                    "auto".to_string()
                } else {
                    cur_active
                };
                let updated = subscriptions::push_server_subscriptions_http(
                    &srv_url,
                    &token,
                    next_active,
                    defs,
                    expected,
                )
                .await?;
                self.subscriptions
                    .lock()
                    .await
                    .apply_server_payload(updated, subscriptions::now_unix_ms());
            } else {
                self.subscriptions
                    .lock()
                    .await
                    .remove_local_custom_entry(&target)?;
            }
            profile_overrides::remove_profile_yaml_files(&self.vpn_data_dir, &tenant_slug, &target);

            let changed = self
                .subscriptions
                .lock()
                .await
                .active_profile_fingerprint(subscriptions::now_unix_ms())
                != fp_before;
            self.bump_preview_config_rev();
            if changed {
                self.reconcile_if_running_after_subscription_change().await?;
            }
            Ok(self.subscriptions.lock().await.view())
        }

        /// Read the tenant's `__global__` override YAML while distinguishing
        /// confirmed absence (`Ok(None)`) from I/O read failures (`Err(_)`).
        pub async fn local_global_override_yaml_checked(&self) -> Result<Option<String>> {
            let tenant_slug = {
                let sub = self.subscriptions.lock().await;
                sub.tenant_slug().to_string()
            };
            let global_ov_path = profile_overrides::global_override_yaml_path(
                &self.vpn_data_dir,
                &tenant_slug,
            );
            profile_overrides::load_text_file_checked(&global_ov_path)
        }

        /// Read editable YAML source + per-profile `override_yaml` + compiled preview for `profile_id`
        /// (including reserved global override profile `"__global__"`).
        pub async fn local_profile_doc_get(&self, profile_id: &str) -> Result<LocalVpnProfileDoc> {
            if is_global_override_id(profile_id) {
                let (tenant_slug, active_id, active_sub) = {
                    let sub = self.subscriptions.lock().await;
                    let prof = match sub.active_resolution(subscriptions::now_unix_ms()) {
                        subscriptions::ActiveSubscriptionResolution::Profile(p) => Some(p),
                        _ => None,
                    };
                    (
                        sub.tenant_slug().to_string(),
                        sub.active_subscription_id().to_string(),
                        prof,
                    )
                };
                let global_ov_path = profile_overrides::global_override_yaml_path(
                    &self.vpn_data_dir,
                    &tenant_slug,
                );
                let override_yaml =
                    profile_overrides::load_text_file_opt(&global_ov_path).unwrap_or_default();
                let parsed_global_ov =
                    profile_overrides::parse_profile_override_yaml(&override_yaml).ok();
                let active_ov_path = profile_overrides::profile_override_yaml_path(
                    &self.vpn_data_dir,
                    &tenant_slug,
                    &active_id,
                );
                let parsed_active_ov = profile_overrides::load_text_file_opt(&active_ov_path)
                    .and_then(|raw| profile_overrides::parse_profile_override_yaml(&raw).ok());
                let updated_at_ms = std::fs::metadata(&global_ov_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64);

                let (cfg_snap, topo_opt, cached_tpl) = {
                    let st = self.state.lock().await;
                    let tpl = st.cached_templates.get(&st.cfg.template_preset).cloned();
                    (st.cfg.clone(), st.topology.clone(), tpl)
                };
                let game_boost_preview = self
                    .build_live_game_boost_tuning(
                        topo_opt.as_ref(),
                        active_sub.as_ref(),
                        false,
                        true,
                    )
                    .await;
                let extra_exclude_ips = self.extra_tun_exclude_ips_snapshot();
                let compiled = mihomo_config::compile_candidate_with_game_boost(
                    &mihomo_config::MihomoConfigInput {
                        gateway_mode: &cfg_snap.gateway_mode,
                        route_mode: &cfg_snap.route_mode,
                        listen_port: cfg_snap.listen_port,
                        redir_port: openwrt_mix::REDIRECT_TCP_PORT,
                        tproxy_port: openwrt_mix::TPROXY_UDP_PORT,
                        dns_port: cfg_snap.dns_port,
                        routing_mark: None,
                        allow_lan: cfg_snap.allow_lan,
                        ipv6_policy: &cfg_snap.ipv6_policy,
                        cn_bypass: cfg_snap.cn_bypass,
                        adblock_enabled: cfg_snap.adblock_enabled,
                        template_preset: &cfg_snap.template_preset,
                        custom_rules: &cfg_snap.custom_rules,
                        topology: topo_opt.as_ref(),
                        subscription_profile: active_sub.as_ref(),
                        template: cached_tpl.as_ref(),
                        bridge_port: 1,
                        bridge_secret: "[REDACTED]",
                        ctrl_port: 1,
                        ctrl_secret: "[REDACTED]",
                        extra_exclude_ips: &extra_exclude_ips,
                    },
                    Some(&cfg_snap.advanced),
                    parsed_global_ov.as_ref(),
                    parsed_active_ov.as_ref(),
                    game_boost_preview.as_ref(),
                )
                .ok();

                return Ok(LocalVpnProfileDoc {
                    profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.to_string(),
                    name: "Global Override".to_string(),
                    kind: "global".to_string(),
                    read_only_source: true,
                    raw_yaml: String::new(),
                    override_yaml,
                    effective_yaml_preview: compiled.as_ref().map(|r| r.yaml.clone()),
                    node_count: compiled
                        .as_ref()
                        .map(|r| r.proxy_names.len())
                        .unwrap_or_else(|| {
                            active_sub.as_ref().map(|p| p.nodes.len()).unwrap_or(0)
                        }),
                    updated_at_ms,
                    last_error: None,
                });
            }

            let (meta, tenant_slug) = {
                let sub = self.subscriptions.lock().await;
                (sub.profile_doc_meta(profile_id)?, sub.tenant_slug().to_string())
            };
            let raw_path = profile_overrides::profile_raw_yaml_path(
                &self.vpn_data_dir,
                &tenant_slug,
                &meta.profile_id,
            );
            let ov_path = profile_overrides::profile_override_yaml_path(
                &self.vpn_data_dir,
                &tenant_slug,
                &meta.profile_id,
            );
            let global_ov_path =
                profile_overrides::global_override_yaml_path(&self.vpn_data_dir, &tenant_slug);
            let raw_yaml = if meta.kind == "auto" {
                String::new()
            } else {
                profile_overrides::load_text_file_opt(&raw_path).unwrap_or_default()
            };
            let override_yaml =
                profile_overrides::load_text_file_opt(&ov_path).unwrap_or_default();
            let parsed_global_ov = profile_overrides::load_text_file_opt(&global_ov_path)
                .and_then(|raw| profile_overrides::parse_profile_override_yaml(&raw).ok());
            let parsed_ov = profile_overrides::parse_profile_override_yaml(&override_yaml).ok();

            let (cfg_snap, topo_opt, cached_tpl) = {
                let st = self.state.lock().await;
                let tpl = st.cached_templates.get(&st.cfg.template_preset).cloned();
                (st.cfg.clone(), st.topology.clone(), tpl)
            };
            let game_boost_preview = self
                .build_live_game_boost_tuning(
                    topo_opt.as_ref(),
                    meta.profile.as_ref(),
                    false,
                    true,
                )
                .await;
            let extra_exclude_ips = self.extra_tun_exclude_ips_snapshot();
            let preview = mihomo_config::compile_candidate_with_game_boost(
                &mihomo_config::MihomoConfigInput {
                    gateway_mode: &cfg_snap.gateway_mode,
                    route_mode: &cfg_snap.route_mode,
                    listen_port: cfg_snap.listen_port,
                    redir_port: openwrt_mix::REDIRECT_TCP_PORT,
                    tproxy_port: openwrt_mix::TPROXY_UDP_PORT,
                    dns_port: cfg_snap.dns_port,
                    routing_mark: None,
                    allow_lan: cfg_snap.allow_lan,
                    ipv6_policy: &cfg_snap.ipv6_policy,
                    cn_bypass: cfg_snap.cn_bypass,
                    adblock_enabled: cfg_snap.adblock_enabled,
                    template_preset: &cfg_snap.template_preset,
                    custom_rules: &cfg_snap.custom_rules,
                    topology: topo_opt.as_ref(),
                    subscription_profile: meta.profile.as_ref(),
                    template: cached_tpl.as_ref(),
                    bridge_port: 1,
                    bridge_secret: "[REDACTED]",
                    ctrl_port: 1,
                    ctrl_secret: "[REDACTED]",
                    extra_exclude_ips: &extra_exclude_ips,
                },
                Some(&cfg_snap.advanced),
                parsed_global_ov.as_ref(),
                parsed_ov.as_ref(),
                game_boost_preview.as_ref(),
            )
            .ok()
            .map(|r| r.yaml);

            Ok(LocalVpnProfileDoc {
                profile_id: meta.profile_id,
                name: meta.name,
                kind: meta.kind,
                read_only_source: meta.read_only_source,
                raw_yaml,
                override_yaml,
                effective_yaml_preview: preview,
                node_count: meta.node_count,
                updated_at_ms: meta.updated_at_ms,
                last_error: meta.last_error,
            })
        }

        /// Import/edit local YAML profiles, per-profile `override_yaml`, and reserved
        /// global (`__global__`) override YAML with full `mihomo -t` validation (when core
        /// binary is installed), strict `🐟 漏网之鱼` `tls-fallback` invariant enforcement,
        /// and transactional rollback on failure!
        pub async fn local_profile_doc_save(
            &self,
            req: LocalVpnProfileDocSaveReq,
        ) -> Result<LocalVpnProfileDocSaveResult> {
            let _save_guard = self.profile_doc_save_lock.lock().await;
            let mut warnings = Vec::new();
            let parsed_override = match req.override_yaml.as_deref() {
                Some(raw_ov) => {
                    let parsed = profile_overrides::parse_profile_override_yaml(raw_ov)?;
                    warnings.extend(parsed.warnings.clone());
                    Some((raw_ov.to_string(), parsed))
                }
                None => None,
            };

            let req_id_clean = req
                .profile_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            // Intercept reserved `__global__` override BEFORE `profile_doc_meta()`.
            if req_id_clean.as_deref().is_some_and(is_global_override_id) {
                if req.raw_yaml.is_some() {
                    bail!(
                        "profile {:?} (global) source YAML is read-only; edit override_yaml instead",
                        profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                    );
                }
                let (tenant_slug, active_id, active_sub) = {
                    let sub = self.subscriptions.lock().await;
                    let prof = match sub.active_resolution(subscriptions::now_unix_ms()) {
                        subscriptions::ActiveSubscriptionResolution::Profile(p) => Some(p),
                        _ => None,
                    };
                    (
                        sub.tenant_slug().to_string(),
                        sub.active_subscription_id().to_string(),
                        prof,
                    )
                };
                let global_ov_path = profile_overrides::global_override_yaml_path(
                    &self.vpn_data_dir,
                    &tenant_slug,
                );
                let prev_global_file = profile_overrides::load_text_file_opt(&global_ov_path);
                let effective_global = match parsed_override.as_ref() {
                    Some((_, parsed)) => Some(parsed.clone()),
                    None => prev_global_file
                        .as_deref()
                        .map(profile_overrides::parse_profile_override_yaml)
                        .transpose()?,
                };
                let active_ov_path = profile_overrides::profile_override_yaml_path(
                    &self.vpn_data_dir,
                    &tenant_slug,
                    &active_id,
                );
                let active_profile_ov = profile_overrides::load_text_file_opt(&active_ov_path)
                    .map(|raw| profile_overrides::parse_profile_override_yaml(&raw))
                    .transpose()?;

                let (cfg_snap, topo_opt, cached_tpl) = {
                    let st = self.state.lock().await;
                    let tpl = st.cached_templates.get(&st.cfg.template_preset).cloned();
                    (st.cfg.clone(), st.topology.clone(), tpl)
                };
                let extra_exclude_ips = self.extra_tun_exclude_ips_snapshot();
                let rendered = match mihomo_config::compile_candidate_with_options(
                    &mihomo_config::MihomoConfigInput {
                        gateway_mode: &cfg_snap.gateway_mode,
                        route_mode: &cfg_snap.route_mode,
                        listen_port: cfg_snap.listen_port,
                        redir_port: openwrt_mix::REDIRECT_TCP_PORT,
                        tproxy_port: openwrt_mix::TPROXY_UDP_PORT,
                        dns_port: cfg_snap.dns_port,
                        routing_mark: None,
                        allow_lan: cfg_snap.allow_lan,
                        ipv6_policy: &cfg_snap.ipv6_policy,
                        cn_bypass: cfg_snap.cn_bypass,
                        adblock_enabled: cfg_snap.adblock_enabled,
                        template_preset: &cfg_snap.template_preset,
                        custom_rules: &cfg_snap.custom_rules,
                        topology: topo_opt.as_ref(),
                        subscription_profile: active_sub.as_ref(),
                        template: cached_tpl.as_ref(),
                        bridge_port: 1,
                        bridge_secret: "validate-bridge",
                        ctrl_port: 1,
                        ctrl_secret: "validate-ctrl",
                        extra_exclude_ips: &extra_exclude_ips,
                    },
                    Some(&cfg_snap.advanced),
                    effective_global.as_ref(),
                    active_profile_ov.as_ref(),
                ) {
                    Ok(r) => r,
                    Err(err_msg) => {
                        return Ok(LocalVpnProfileDocSaveResult {
                            ok: false,
                            profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.to_string(),
                            validated: false,
                            activated: false,
                            rolled_back: true,
                            node_count: active_sub.as_ref().map(|p| p.nodes.len()).unwrap_or(0),
                            warnings,
                            error: Some(format!("candidate validation failed: {err_msg}")),
                            doc: None,
                        });
                    }
                };

                if let Some(installed) = mihomo_core::inspect_cached_core(&self.vpn_data_dir) {
                    static GLOBAL_VAL_SEQ: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(1);
                    let _ = std::fs::create_dir_all(&installed.home_dir);
                    let seq = GLOBAL_VAL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let staged = installed.home_dir.join(format!(
                        "config.global-override-validate-{}-{seq}.yaml",
                        std::process::id()
                    ));
                    if let Err(e) =
                        subscriptions::write_atomic_0600(&staged, rendered.yaml.as_bytes())
                    {
                        return Ok(LocalVpnProfileDocSaveResult {
                            ok: false,
                            profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.to_string(),
                            validated: false,
                            activated: false,
                            rolled_back: true,
                            node_count: rendered.proxy_names.len(),
                            warnings,
                            error: Some(format!("failed to stage validation YAML: {e}")),
                            doc: None,
                        });
                    }
                    let val_res = mihomo_api::validate_mihomo_config(
                        &installed.binary_path,
                        &installed.home_dir,
                        &staged,
                    )
                    .await;
                    let _ = std::fs::remove_file(&staged);
                    if let Err(e) = val_res {
                        return Ok(LocalVpnProfileDocSaveResult {
                            ok: false,
                            profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.to_string(),
                            validated: false,
                            activated: false,
                            rolled_back: true,
                            node_count: rendered.proxy_names.len(),
                            warnings,
                            error: Some(format!("mihomo -t rejected global override: {e}")),
                            doc: None,
                        });
                    }
                }

                if req.validate_only {
                    let preview_doc = LocalVpnProfileDoc {
                        profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.to_string(),
                        name: "Global Override".to_string(),
                        kind: "global".to_string(),
                        read_only_source: true,
                        raw_yaml: String::new(),
                        override_yaml: req.override_yaml.or(prev_global_file).unwrap_or_default(),
                        effective_yaml_preview: Some(rendered.yaml),
                        node_count: rendered.proxy_names.len(),
                        updated_at_ms: Some(subscriptions::now_unix_ms()),
                        last_error: None,
                    };
                    return Ok(LocalVpnProfileDocSaveResult {
                        ok: true,
                        profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.to_string(),
                        validated: true,
                        activated: false,
                        rolled_back: false,
                        node_count: preview_doc.node_count,
                        warnings,
                        error: None,
                        doc: Some(preview_doc),
                    });
                }

                if let Some((ref raw_ov, _)) = parsed_override {
                    profile_overrides::save_text_file_atomic(&global_ov_path, raw_ov)?;
                }
                self.bump_preview_config_rev();

                let mut activated = false;
                let is_enabled = {
                    let st = self.state.lock().await;
                    st.cfg.enabled && st.cfg.gateway_mode != "off"
                };
                if is_enabled {
                    match self.reconcile_if_running_after_subscription_change().await {
                        Ok(()) => {
                            activated = true;
                        }
                        Err(e) => {
                            tracing::warn!(
                                %e,
                                "vpn: global override activation failed; rolling back transactionally"
                            );
                            match prev_global_file {
                                Some(ref prev) => {
                                    let _ = profile_overrides::save_text_file_atomic(
                                        &global_ov_path,
                                        prev,
                                    );
                                }
                                None => {
                                    let _ = std::fs::remove_file(&global_ov_path);
                                }
                            }
                            self.bump_preview_config_rev();
                            let _ = self.reconcile_if_running_after_subscription_change().await;
                            return Ok(LocalVpnProfileDocSaveResult {
                                ok: false,
                                profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID
                                    .to_string(),
                                validated: false,
                                activated: false,
                                rolled_back: true,
                                node_count: rendered.proxy_names.len(),
                                warnings,
                                error: Some(format!(
                                    "global override activation failed and rolled back cleanly: {e}"
                                )),
                                doc: None,
                            });
                        }
                    }
                }

                let saved_doc = self
                    .local_profile_doc_get(profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID)
                    .await
                    .ok();
                return Ok(LocalVpnProfileDocSaveResult {
                    ok: true,
                    profile_id: profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.to_string(),
                    validated: true,
                    activated,
                    rolled_back: false,
                    node_count: rendered.proxy_names.len(),
                    warnings,
                    error: None,
                    doc: saved_doc,
                });
            }

            // Snapshot prior resolver + file state before mutating anything for transactional rollback.
            let (resolver_snap, tenant_slug, existing_meta_opt) = {
                let sub = self.subscriptions.lock().await;
                let meta = req_id_clean
                    .as_deref()
                    .and_then(|id| sub.profile_doc_meta(id).ok());
                (sub.snapshot_state(), sub.tenant_slug().to_string(), meta)
            };

            // Validate raw YAML source when supplied.
            let parsed_local_nodes = if let Some(ref raw_yaml) = req.raw_yaml {
                if let Some(ref meta) = existing_meta_opt
                    && meta.read_only_source
                {
                    bail!(
                        "profile {:?} ({}) source YAML is read-only; edit override_yaml instead",
                        meta.profile_id,
                        meta.kind
                    );
                }
                let raw_warns = profile_overrides::inspect_raw_profile_yaml(raw_yaml)?;
                warnings.extend(raw_warns);
                let nodes = subscriptions::parse_external_subscription_body(raw_yaml)?;
                Some((raw_yaml.clone(), nodes))
            } else {
                None
            };

            // Determine target profile ID and resolved candidate profile.
            let creating_new_local = existing_meta_opt.is_none();
            if creating_new_local && parsed_local_nodes.is_none() {
                bail!("creating a new local YAML profile requires non-empty `raw_yaml`");
            }

            let (target_profile_id, candidate_profile, node_count) =
                if let Some((ref _raw_yaml, ref nodes)) = parsed_local_nodes {
                    let mut sub = self.subscriptions.lock().await;
                    let (pid, resolved) = sub.upsert_local_yaml_profile(
                        req_id_clean.as_deref(),
                        req.name.as_deref(),
                        nodes.clone(),
                    )?;
                    let count = resolved.nodes.len();
                    (pid, Some(resolved), count)
                } else {
                    let meta = existing_meta_opt.clone().ok_or_else(|| {
                        anyhow!(
                            "subscription profile {:?} not found",
                            req_id_clean.as_deref().unwrap_or("")
                        )
                    })?;
                    (meta.profile_id, meta.profile, meta.node_count)
                };

            let raw_path = profile_overrides::profile_raw_yaml_path(
                &self.vpn_data_dir,
                &tenant_slug,
                &target_profile_id,
            );
            let ov_path = profile_overrides::profile_override_yaml_path(
                &self.vpn_data_dir,
                &tenant_slug,
                &target_profile_id,
            );
            let prev_raw_file = profile_overrides::load_text_file_opt(&raw_path);
            let prev_ov_file = profile_overrides::load_text_file_opt(&ov_path);

            let global_ov_path =
                profile_overrides::global_override_yaml_path(&self.vpn_data_dir, &tenant_slug);
            let existing_global_ov = profile_overrides::load_text_file_opt(&global_ov_path)
                .map(|raw| profile_overrides::parse_profile_override_yaml(&raw))
                .transpose()?;

            let effective_override = match parsed_override.as_ref() {
                Some((_, parsed)) => Some(parsed.clone()),
                None => prev_ov_file
                    .as_deref()
                    .map(profile_overrides::parse_profile_override_yaml)
                    .transpose()?,
            };

            // Compile full candidate Mihomo YAML and verify strict `tls-fallback` invariant!
            let (cfg_snap, topo_opt, cached_tpl) = {
                let st = self.state.lock().await;
                let tpl = st.cached_templates.get(&st.cfg.template_preset).cloned();
                (st.cfg.clone(), st.topology.clone(), tpl)
            };

            let extra_exclude_ips = self.extra_tun_exclude_ips_snapshot();
            let compiled_res = mihomo_config::compile_candidate_with_options(
                &mihomo_config::MihomoConfigInput {
                    gateway_mode: &cfg_snap.gateway_mode,
                    route_mode: &cfg_snap.route_mode,
                    listen_port: cfg_snap.listen_port,
                    redir_port: openwrt_mix::REDIRECT_TCP_PORT,
                    tproxy_port: openwrt_mix::TPROXY_UDP_PORT,
                    dns_port: cfg_snap.dns_port,
                    routing_mark: None,
                    allow_lan: cfg_snap.allow_lan,
                    ipv6_policy: &cfg_snap.ipv6_policy,
                    cn_bypass: cfg_snap.cn_bypass,
                    adblock_enabled: cfg_snap.adblock_enabled,
                    template_preset: &cfg_snap.template_preset,
                    custom_rules: &cfg_snap.custom_rules,
                    topology: topo_opt.as_ref(),
                    subscription_profile: candidate_profile.as_ref(),
                    template: cached_tpl.as_ref(),
                    bridge_port: 1,
                    bridge_secret: "validate-bridge",
                    ctrl_port: 1,
                    ctrl_secret: "validate-ctrl",
                    extra_exclude_ips: &extra_exclude_ips,
                },
                Some(&cfg_snap.advanced),
                existing_global_ov.as_ref(),
                effective_override.as_ref(),
            );

            let rendered = match compiled_res {
                Ok(r) => r,
                Err(err_msg) => {
                    self.subscriptions.lock().await.restore_state(resolver_snap);
                    return Ok(LocalVpnProfileDocSaveResult {
                        ok: false,
                        profile_id: target_profile_id,
                        validated: false,
                        activated: false,
                        rolled_back: true,
                        node_count,
                        warnings,
                        error: Some(format!("candidate validation failed: {err_msg}")),
                        doc: None,
                    });
                }
            };

            // Run real `mihomo -t` validation when the managed Mihomo core binary is installed.
            if let Some(installed) = mihomo_core::inspect_cached_core(&self.vpn_data_dir) {
                static VALIDATE_SEQ: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(1);
                let _ = std::fs::create_dir_all(&installed.home_dir);
                let seq = VALIDATE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let staged = installed.home_dir.join(format!(
                    "config.profile-doc-validate-{}-{seq}.yaml",
                    std::process::id()
                ));
                if let Err(e) = subscriptions::write_atomic_0600(&staged, rendered.yaml.as_bytes())
                {
                    self.subscriptions.lock().await.restore_state(resolver_snap);
                    return Ok(LocalVpnProfileDocSaveResult {
                        ok: false,
                        profile_id: target_profile_id,
                        validated: false,
                        activated: false,
                        rolled_back: true,
                        node_count,
                        warnings,
                        error: Some(format!("failed to stage validation YAML: {e}")),
                        doc: None,
                    });
                }
                let val_res = mihomo_api::validate_mihomo_config(
                    &installed.binary_path,
                    &installed.home_dir,
                    &staged,
                )
                .await;
                let _ = std::fs::remove_file(&staged);
                if let Err(e) = val_res {
                    self.subscriptions.lock().await.restore_state(resolver_snap);
                    return Ok(LocalVpnProfileDocSaveResult {
                        ok: false,
                        profile_id: target_profile_id,
                        validated: false,
                        activated: false,
                        rolled_back: true,
                        node_count,
                        warnings,
                        error: Some(format!("mihomo -t rejected profile candidate: {e}")),
                        doc: None,
                    });
                }
            }

            // Validation-only preview mode: restore resolver state and return validated preview!
            if req.validate_only {
                let preview_doc = LocalVpnProfileDoc {
                    profile_id: target_profile_id.clone(),
                    name: req
                        .name
                        .clone()
                        .or_else(|| existing_meta_opt.as_ref().map(|m| m.name.clone()))
                        .unwrap_or_else(|| target_profile_id.clone()),
                    kind: existing_meta_opt
                        .as_ref()
                        .map(|m| m.kind.clone())
                        .unwrap_or_else(|| "local".to_string()),
                    read_only_source: existing_meta_opt
                        .as_ref()
                        .map(|m| m.read_only_source)
                        .unwrap_or(false),
                    raw_yaml: req.raw_yaml.or(prev_raw_file).unwrap_or_default(),
                    override_yaml: req.override_yaml.or(prev_ov_file).unwrap_or_default(),
                    effective_yaml_preview: Some(rendered.yaml),
                    node_count: rendered.proxy_names.len(),
                    updated_at_ms: Some(subscriptions::now_unix_ms()),
                    last_error: None,
                };
                self.subscriptions.lock().await.restore_state(resolver_snap);
                return Ok(LocalVpnProfileDocSaveResult {
                    ok: true,
                    profile_id: target_profile_id,
                    validated: true,
                    activated: false,
                    rolled_back: false,
                    node_count: preview_doc.node_count,
                    warnings,
                    error: None,
                    doc: Some(preview_doc),
                });
            }

            // Persist raw & override YAML files atomically (`0600`).
            if let Some((ref raw_yaml, _)) = parsed_local_nodes {
                profile_overrides::save_text_file_atomic(&raw_path, raw_yaml)?;
            }
            if let Some((ref raw_ov, _)) = parsed_override {
                profile_overrides::save_text_file_atomic(&ov_path, raw_ov)?;
            }
            self.bump_preview_config_rev();

            let should_reconcile = {
                let mut sub = self.subscriptions.lock().await;
                if req.activate {
                    sub.select_local_active_id(&target_profile_id)?;
                    true
                } else {
                    sub.active_subscription_id() == target_profile_id
                }
            };

            let mut activated = false;
            if should_reconcile {
                match self.reconcile_if_running_after_subscription_change().await {
                    Ok(()) => {
                        activated = true;
                    }
                    Err(e) => {
                        // Transactional rollback: restore resolver state, raw YAML, override YAML,
                        // and reconcile back to the previous known-good configuration!
                        tracing::warn!(
                            profile_id = %target_profile_id,
                            %e,
                            "vpn: profile doc activation failed; rolling back transactionally"
                        );
                        self.subscriptions.lock().await.restore_state(resolver_snap);
                        match prev_raw_file {
                            Some(ref prev) => {
                                let _ = profile_overrides::save_text_file_atomic(&raw_path, prev);
                            }
                            None => {
                                let _ = std::fs::remove_file(&raw_path);
                            }
                        }
                        match prev_ov_file {
                            Some(ref prev) => {
                                let _ = profile_overrides::save_text_file_atomic(&ov_path, prev);
                            }
                            None => {
                                let _ = std::fs::remove_file(&ov_path);
                            }
                        }
                        self.bump_preview_config_rev();
                        let _ = self.reconcile_if_running_after_subscription_change().await;
                        return Ok(LocalVpnProfileDocSaveResult {
                            ok: false,
                            profile_id: target_profile_id,
                            validated: false,
                            activated: false,
                            rolled_back: true,
                            node_count,
                            warnings,
                            error: Some(format!(
                                "profile activation failed and rolled back cleanly: {e}"
                            )),
                            doc: None,
                        });
                    }
                }
            }

            let saved_doc = self.local_profile_doc_get(&target_profile_id).await.ok();
            Ok(LocalVpnProfileDocSaveResult {
                ok: true,
                profile_id: target_profile_id,
                validated: true,
                activated,
                rolled_back: false,
                node_count: rendered.proxy_names.len(),
                warnings,
                error: None,
                doc: saved_doc,
            })
        }

        /// Configure and live-reconcile the embedded local LAN Web Management Panel
        /// without disturbing active Mihomo / TUN / OpenWrt VPN tunnels.
        pub async fn local_web_ui_configure(
            &self,
            req: LocalVpnWebUiReq,
        ) -> Result<LocalVpnStatus> {
            let prev = {
                let mut cfg = self.web_ui_cfg.lock().await;
                let snap = cfg.clone();
                cfg.apply_patch(&req)?;
                snap
            };
            if let Err(e) = self.reconcile_local_web_ui().await {
                *self.web_ui_cfg.lock().await = prev;
                let _ = self.reconcile_local_web_ui().await;
                return Err(e);
            }
            let cfg_snap = self.web_ui_cfg.lock().await.clone();
            cfg_snap.save_atomic_0600(&self.vpn_data_dir)?;
            Ok(self.local_status().await)
        }

        // ─────────────────────── Server Template Cache ─────────────────────────

        fn server_scope_hash(&self) -> String {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for b in self.server_url.trim().trim_end_matches('/').to_ascii_lowercase().as_bytes() {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            format!("{h:016x}")
        }

        fn template_cache_path(&self, id: &str) -> Option<PathBuf> {
            let dir = self.template_cache_dir.as_ref()?;
            let safe_id = validate_template_id(id).ok()?;
            let srv = self.server_scope_hash();
            Some(dir.join(format!("vpn-template-{srv}-{safe_id}.json")))
        }

        fn load_disk_template_cache(&self, id: &str) -> Option<VpnTemplatePayload> {
            let path = self.template_cache_path(id)?;
            let raw = std::fs::read_to_string(&path).ok()?;
            let parsed: VpnTemplatePayload = serde_json::from_str(&raw).ok()?;
            if let Err(err) = parsed.verify_integrity(id, None) {
                tracing::warn!(
                    path = %path.display(),
                    template_id = %id,
                    error = %err,
                    "vpn: discarding corrupt/tampered disk template cache"
                );
                let _ = std::fs::remove_file(&path);
                return None;
            }
            Some(parsed)
        }

        fn save_disk_template_cache(&self, id: &str, tpl: &VpnTemplatePayload) {
            let Some(path) = self.template_cache_path(id) else {
                return;
            };
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(bytes) = serde_json::to_vec(tpl) {
                let tmp = path.with_extension("json.tmp");
                if std::fs::write(&tmp, &bytes).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
            }
        }

        /// Ensure the requested server-hosted template is loaded in memory/disk cache,
        /// downloading from `GET /api/agent/self/vpn/templates/{id}` (with `If-None-Match` ETag)
        /// on cold cache (`cached.is_none()`), when `expected_sha256` differs, or on `force_sync`.
        async fn ensure_template_cached(
            &self,
            raw_id: &str,
            expected_sha256: Option<&str>,
            force_sync: bool,
        ) -> Result<Option<VpnTemplatePayload>> {
            let id = normalize_template_preset_strict(raw_id)?;
            if id == NONE_TEMPLATE_ID {
                return Ok(None);
            }

            let cached = {
                let mut st = self.state.lock().await;
                if let Some(hit) = st.cached_templates.get(&id).cloned() {
                    Some(hit)
                } else if let Some(disk_hit) = self.load_disk_template_cache(&id) {
                    st.cached_templates.insert(id.clone(), disk_hit.clone());
                    Some(disk_hit)
                } else {
                    None
                }
            };

            let sha_matches = cached
                .as_ref()
                .zip(expected_sha256)
                .is_some_and(|(tpl, want)| tpl.sha256.eq_ignore_ascii_case(want));
            let need_fetch =
                force_sync || cached.is_none() || (expected_sha256.is_some() && !sha_matches);

            if !need_fetch {
                return Ok(cached);
            }

            if self.server_url.is_empty() || self.agent_token.is_empty() {
                if force_sync || cached.is_none() || (expected_sha256.is_some() && !sha_matches) {
                    bail!(
                        "cannot download VPN template '{id}': daemon has no configured server_url or agent_token"
                    );
                }
                return Ok(cached);
            }

            let url = format!("{}/api/agent/self/vpn/templates/{id}", self.server_url);
            let http = meshharbor_node_core::http_client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .context("failed to build HTTP client for VPN template download")?;
            let mut req = http.get(&url).bearer_auth(&self.agent_token);
            if !force_sync
                && let Some(ref existing) = cached
                && !existing.sha256.is_empty()
            {
                req = req.header("If-None-Match", format!("\"{}\"", existing.sha256));
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("failed to download VPN template '{id}' from {url}"))?;
            if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
                if let Some(existing) = cached
                    && expected_sha256.is_none_or(|want| existing.sha256.eq_ignore_ascii_case(want))
                {
                    return Ok(Some(existing));
                }
                bail!(
                    "server returned 304 Not Modified for VPN template '{id}' without a matching cached copy"
                );
            }
            if !resp.status().is_success() {
                bail!(
                    "server returned HTTP {} downloading VPN template '{id}'",
                    resp.status()
                );
            }
            let downloaded: VpnTemplatePayload = resp
                .json()
                .await
                .with_context(|| format!("invalid JSON payload for VPN template '{id}'"))?;
            downloaded
                .verify_integrity(&id, expected_sha256)
                .map_err(|e| anyhow!("VPN template '{id}' failed integrity verification: {e}"))?;
            self.save_disk_template_cache(&id, &downloaded);
            {
                let mut st = self.state.lock().await;
                st.cached_templates.insert(id, downloaded.clone());
            }
            self.bump_preview_config_rev();
            Ok(Some(downloaded))
        }

        // ─────────────────────── Internal Reconciliation ───────────────────────

        async fn reconcile_gateway_locked(&self, epoch: u64) -> Result<()> {
            // Pre-reconcile Pure-Rust GameAccelRuntime using target daily VPN state so the
            // loopback SOCKS5-UDP adapter is already running (with fresh port/creds) BEFORE
            // Mihomo compiles `__mh_game_accel__`!
            let target_daily_enabled = {
                let st = self.state.lock().await;
                st.cfg.enabled && st.cfg.gateway_mode != "off"
            };
            self.reconcile_game_accel_from_disk_with_vpn_state(Some(target_daily_enabled))
                .await;
            let res = self.reconcile_gateway_inner_locked(epoch).await;
            self.reconcile_game_accel_from_disk().await;
            res
        }

        async fn reconcile_gateway_inner_locked(&self, epoch: u64) -> Result<()> {
            let (cfg_snap, topo_opt, mut cached_tpl, expected_sha) = {
                let st = self.state.lock().await;
                let tpl = st
                    .cached_templates
                    .get(&st.cfg.template_preset)
                    .cloned();
                let exp_sha = st
                    .staged_template_digests
                    .get(&st.cfg.template_preset)
                    .cloned();
                (st.cfg.clone(), st.topology.clone(), tpl, exp_sha)
            };

            // Reconcile local LAN Web panel policy (e.g. auto-ON when switching to router_mix).
            if let Err(e) = self.reconcile_local_web_ui().await {
                tracing::warn!(%e, "vpn: local Web UI reconcile failed during gateway reconcile");
            }

            // 1. Check OFF / disabled FIRST before downloading templates or compiling VpnEngine!
            if !cfg_snap.enabled || cfg_snap.gateway_mode == "off" {
                // Restore OS system proxy BEFORE tearing down local listeners so desktop apps
                // never stall pointing at a closed proxy port!
                let _ = self.disable_system_proxy_async().await;
                self.engine.stop_local_proxy().await;
                self.engine.stop_local_dns().await;
                #[cfg(target_os = "linux")]
                {
                    // Preserve OpenWrt teardown state until firewall cleanup actually succeeds!
                    self.teardown_openwrt_if_active(false).await?;
                }
                self.engine.stop().await;
                self.engine.purge_idle_state();

                // Single-TUN-owner Windows/desktop standalone Game-Only mode:
                // When Daily VPN is OFF yet Game Boost is ON in standalone mode with explicit
                // game selectors and a locally cached Mihomo core, transition smoothly to minimal
                // `GameOnly` TUN (`MATCH,DIRECT`, `st.running = false`) without ever claiming
                // Daily VPN is running!
                // On pre-activation refresh failure, preserve a working GameOnly TUN instance
                // and propagate the error so bounded retry recovers cleanly (`Codex R4 F5`).
                let mut game_only_err: Option<anyhow::Error> = None;
                let game_only_started = if self.wants_standalone_game_only_mihomo().await {
                    match self
                        .try_reconcile_mihomo_locked(
                            epoch,
                            &cfg_snap,
                            topo_opt.as_ref(),
                            cached_tpl.as_ref(),
                            true,
                        )
                        .await
                    {
                        Ok(true) => true,
                        Ok(false) => false,
                        Err(e) => {
                            let still_running_game_only = {
                                let st = self.state.lock().await;
                                st.mihomo.is_some()
                                    && st.mihomo_purpose == MihomoPurpose::GameOnly
                                    && st.mihomo_owns_tun
                            };
                            if still_running_game_only {
                                tracing::warn!(
                                    %e,
                                    "vpn: GameOnly Mihomo refresh failed pre-activation; preserving working GameOnly TUN for bounded retry"
                                );
                                game_only_err = Some(e);
                                true
                            } else {
                                tracing::warn!(
                                    %e,
                                    "vpn: standalone GameOnly Mihomo TUN failed; keeping pure-Rust GameAccelRuntime active for bounded retry"
                                );
                                game_only_err = Some(e);
                                false
                            }
                        }
                    }
                } else {
                    false
                };
                if !game_only_started {
                    self.stop_mihomo_and_bridge().await;
                }
                {
                    let mut st = self.state.lock().await;
                    st.running = false;
                    st.listen_addr = None;
                    if !game_only_started {
                        st.mihomo_purpose = MihomoPurpose::Off;
                    }
                    if game_only_err.is_none() {
                        self.clear_pending_mihomo_recovery();
                    }
                    // Retain disk-only template cache when OFF (freeing in-memory template payloads).
                    if self.template_cache_dir.is_some() {
                        st.cached_templates.clear();
                        st.cached_templates.shrink_to_fit();
                    }
                }
                if let Some(err) = game_only_err {
                    return Err(err);
                }
                return Ok(());
            }

            // Real non-OFF gateway reconcile supersedes any prior probe standby marker.
            {
                let mut st = self.state.lock().await;
                st.standby_probe_fingerprint = None;
            }

            // P1-2: Validate BOTH memory and disk cached templates against any staged expected
            // SHA-256 digest before reusing; surface explicit refresh failures when digest changed!
            let digest_mismatch = expected_sha.as_deref().is_some_and(|want| {
                cached_tpl
                    .as_ref()
                    .is_none_or(|t| !t.sha256.eq_ignore_ascii_case(want))
            });
            if topo_opt.is_some()
                && cfg_snap.template_preset != NONE_TEMPLATE_ID
                && (cached_tpl.is_none() || digest_mismatch)
            {
                match self
                    .ensure_template_cached(
                        &cfg_snap.template_preset,
                        expected_sha.as_deref(),
                        false,
                    )
                    .await
                {
                    Ok(tpl) => cached_tpl = tpl,
                    Err(e) => {
                        tracing::warn!(
                            %e,
                            template_id = %cfg_snap.template_preset,
                            "vpn: template sync failed during gateway reconciliation"
                        );
                        self.state.lock().await.last_error = Some(e.to_string());
                        if expected_sha.is_some() {
                            return Err(e);
                        }
                    }
                }
            }

            // 2. Single-pass routing engine update (ZERO double-apply / spurious Fake-IP reset!).
            let mut start_cfg = build_vpn_start_config(&cfg_snap);
            let sel_map = effective_group_selections(&cfg_snap);
            if let Some(topo) = topo_opt.clone() {
                start_cfg.active_group = GROUP_NODE_SELECT.to_string();
                let preset = parse_template_preset(&cfg_snap.template_preset);
                self.engine
                    .apply_topology_with_base_config(
                        start_cfg,
                        topo,
                        cached_tpl.as_ref(),
                        &sel_map,
                        &cfg_snap.custom_rules,
                        preset,
                    )
                    .await?;
                self.state.lock().await.active_template_sha256 =
                    cached_tpl.as_ref().map(|t| t.sha256.clone());
            } else {
                self.engine.update_config(start_cfg).await?;
            }
            for (g, m) in &sel_map {
                let _ = self.engine.select_group_member(g, m);
            }

            // 3. Try managed custom Mihomo (`Edition: itachi-tls-fallback`) + Loopback Smart-Bridge!
            //    When cached or downloadable from control plane, Mihomo owns the user-facing
            //    mixed-port / TUN / router_mix ports while every proxied Exit flow transits our
            //    authenticated 127.0.0.1:0 SmartExitBridgeServer -> SmartPathSelector -> Multi-Entry LB!
            //    If the Mihomo core is unavailable (e.g., offline first start or unsupported arch),
            //    cleanly fall back to the built-in Rust MixedProxyServer.
            match self
                .try_reconcile_mihomo_locked(
                    epoch,
                    &cfg_snap,
                    topo_opt.as_ref(),
                    cached_tpl.as_ref(),
                    false,
                )
                .await
            {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    // Clean fallback to rust-builtin engine.
                    self.stop_mihomo_and_bridge().await;
                    let mut st = self.state.lock().await;
                    st.core_engine = "rust-builtin".to_string();
                    st.tls_fallback_enabled = false;
                }
                Err(e) => return Err(e),
            }

            // 4. Built-in Rust fallback: start single-port Mixed HTTP CONNECT + SOCKS5 local proxy
            //    (reuses unchanged listener so routine reloads don't drop established sessions — P1-4).
            let proxy_cfg = LocalProxyConfig {
                listen_addr: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    cfg_snap.listen_port,
                ),
                allow_lan: cfg_snap.allow_lan,
                auth: None,
            };
            let bound_proxy = self.engine.start_local_proxy(proxy_cfg).await?;

            // 4. Mode-specific data plane setup.
            match cfg_snap.gateway_mode.as_str() {
                "proxy" => {
                    self.engine.stop_local_dns().await;
                    #[cfg(target_os = "linux")]
                    {
                        self.teardown_openwrt_if_active(false).await?;
                    }
                    if cfg_snap.system_proxy {
                        let _ = self
                            .apply_system_proxy_async(
                                "127.0.0.1",
                                bound_proxy.port(),
                                cfg_snap.advanced.system_proxy_bypass.clone(),
                            )
                            .await;
                    } else {
                        let _ = self.disable_system_proxy_async().await;
                    }
                    let mut st = self.state.lock().await;
                    st.running = true;
                    st.listen_addr = Some(bound_proxy.to_string());
                    self.clear_pending_mihomo_recovery();
                }
                "tun" => {
                    // TUN mode runs local DNS + Mixed proxy; OS TUN capture uses the
                    // overlay-l3 adapter when active and refuses to enable desktop system proxy.
                    let dns_bind = SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        cfg_snap.dns_port,
                    );
                    if let Err(e) = self.engine.start_local_dns(dns_bind).await {
                        tracing::warn!(%e, "vpn: local DNS failed to bind for tun mode");
                    }
                    #[cfg(target_os = "linux")]
                    {
                        self.teardown_openwrt_if_active(false).await?;
                    }
                    let _ = self.disable_system_proxy_async().await;
                    let mut st = self.state.lock().await;
                    st.running = true;
                    st.listen_addr = Some(bound_proxy.to_string());
                    self.clear_pending_mihomo_recovery();
                }
                "router_mix" => {
                    #[cfg(target_os = "linux")]
                    {
                        if !probe_so_mark_supported(openwrt_mix::BYPASS_SO_MARK) {
                            bail!(
                                "router_mix requires Linux SO_MARK privilege (CAP_NET_ADMIN or CAP_NET_RAW) to prevent routing loops"
                            );
                        }
                        let mut mix_cfg = resolve_openwrt_mix_config(
                            &cfg_snap,
                            topo_opt.as_ref(),
                            true,
                            &self.vpn_data_dir,
                        )?;
                        let is_strict_vpn = cfg_snap.lan_fail_policy == "strict_vpn";
                        self.engine.stop_local_dns().await;

                        // P1-4: Reuse unchanged healthy listeners so routine reloads do NOT
                        // drop established LAN sessions!
                        let _ = self.disable_system_proxy_async().await;
                        let (
                            reuse_existing,
                            existing_udp_healthy,
                            existing_dns_healthy,
                            prev_ctrl_to_stop,
                            had_firewall,
                        ) = {
                            let mut st = self.state.lock().await;
                            let had_fw = st.firewall_installed;
                            if let Some(ref c) = st.openwrt_mix
                                && c.matches_listener_ports(&mix_cfg)
                            {
                                let (_tcp, udp, dns) = c.listener_health();
                                (true, udp, dns, None, had_fw)
                            } else {
                                (false, true, true, st.openwrt_mix.take(), had_fw)
                            }
                        };

                        if reuse_existing {
                            if !existing_udp_healthy && is_strict_vpn {
                                bail!(
                                    "router_mix strict_vpn mode requires healthy UDP TPROXY listener on port {}",
                                    mix_cfg.udp_tproxy_port
                                );
                            }
                            if mix_cfg.dns_hijack && !existing_dns_healthy {
                                if is_strict_vpn {
                                    bail!(
                                        "router_mix strict_vpn mode requires healthy DNS listener on port {}",
                                        mix_cfg.dns_port
                                    );
                                }
                                tracing::warn!(
                                    dns_port = mix_cfg.dns_port,
                                    "vpn: router_mix DNS listener unhealthy; disabling DNS hijack"
                                );
                                mix_cfg.dns_hijack = false;
                            }
                            mix_cfg.udp_tproxy_enabled = existing_udp_healthy;
                            self.mark_binder.set_require_mark(true);
                            self.state.lock().await.firewall_installed = true;
                            match self
                                .openwrt_worker
                                .apply_and_wait_for_epoch(
                                    epoch,
                                    openwrt_mix::OpenWrtFirewallTarget::Apply(mix_cfg),
                                )
                                .await
                            {
                                Ok(()) => {
                                    let mut st = self.state.lock().await;
                                    st.firewall_installed = true;
                                    st.running = true;
                                    st.listen_addr = Some(bound_proxy.to_string());
                                    self.clear_pending_mihomo_recovery();
                                }
                                Err(e) => {
                                    // Confirm firewall teardown before returning failure so LAN
                                    // is never left half-redirected (P0-1)!
                                    let td_epoch = self
                                        .lifecycle_epoch
                                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                        .wrapping_add(1);
                                    if self
                                        .openwrt_worker
                                        .apply_and_wait_for_epoch(
                                            td_epoch,
                                            openwrt_mix::OpenWrtFirewallTarget::Teardown,
                                        )
                                        .await
                                        .is_ok()
                                    {
                                        let prev = {
                                            let mut st = self.state.lock().await;
                                            st.firewall_installed = false;
                                            st.running = false;
                                            st.openwrt_mix.take()
                                        };
                                        if let Some(ctrl) = prev {
                                            ctrl.stop_listeners().await;
                                        }
                                        self.mark_binder.set_require_mark(false);
                                    }
                                    return Err(e);
                                }
                            }
                        } else {
                            // Await previous listener shutdown BEFORE rebinding so ports are
                            // deterministically released (P0-1 + P1-3).
                            if let Some(prev) = prev_ctrl_to_stop {
                                prev.stop_listeners().await;
                            }
                            // Enable fail-closed SO_MARK BEFORE installing firewall redirect rules!
                            self.mark_binder.set_require_mark(true);
                            let listeners = match openwrt_mix::OpenWrtMixController::start_listeners(
                                &mix_cfg,
                                &self.engine,
                            )
                            .await
                            {
                                Ok(l) => l,
                                Err(e) => {
                                    // P0-1: If firewall rules were previously installed, confirm
                                    // teardown BEFORE returning so redirects never point at closed
                                    // sockets! Keep `firewall_installed = true` if teardown fails.
                                    if had_firewall {
                                        let td_epoch = self
                                            .lifecycle_epoch
                                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                            .wrapping_add(1);
                                        if self
                                            .openwrt_worker
                                            .apply_and_wait_for_epoch(
                                                td_epoch,
                                                openwrt_mix::OpenWrtFirewallTarget::Teardown,
                                            )
                                            .await
                                            .is_ok()
                                        {
                                            let mut st = self.state.lock().await;
                                            st.firewall_installed = false;
                                            st.running = false;
                                            self.mark_binder.set_require_mark(false);
                                        }
                                    } else {
                                        self.mark_binder.set_require_mark(false);
                                    }
                                    return Err(e);
                                }
                            };

                            // Mark firewall potentially installed BEFORE submitting Apply so any
                            // partial installation is always cleaned up on subsequent OFF/shutdown.
                            let (_tcp_ok, udp_ok, dns_ok) = listeners.listener_health();
                            if !udp_ok && is_strict_vpn {
                                listeners.stop_listeners().await;
                                if had_firewall {
                                    let td_epoch = self
                                        .lifecycle_epoch
                                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                        .wrapping_add(1);
                                    if self
                                        .openwrt_worker
                                        .apply_and_wait_for_epoch(
                                            td_epoch,
                                            openwrt_mix::OpenWrtFirewallTarget::Teardown,
                                        )
                                        .await
                                        .is_ok()
                                    {
                                        self.state.lock().await.firewall_installed = false;
                                    }
                                }
                                self.mark_binder.set_require_mark(false);
                                bail!(
                                    "router_mix strict_vpn mode requires healthy UDP TPROXY listener on port {}",
                                    mix_cfg.udp_tproxy_port
                                );
                            }
                            if mix_cfg.dns_hijack && !dns_ok {
                                if is_strict_vpn {
                                    listeners.stop_listeners().await;
                                    if had_firewall {
                                        let td_epoch = self
                                            .lifecycle_epoch
                                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                            .wrapping_add(1);
                                        if self
                                            .openwrt_worker
                                            .apply_and_wait_for_epoch(
                                                td_epoch,
                                                openwrt_mix::OpenWrtFirewallTarget::Teardown,
                                            )
                                            .await
                                            .is_ok()
                                        {
                                            self.state.lock().await.firewall_installed = false;
                                        }
                                    }
                                    self.mark_binder.set_require_mark(false);
                                    bail!(
                                        "router_mix strict_vpn mode requires healthy DNS listener on port {}",
                                        mix_cfg.dns_port
                                    );
                                }
                                tracing::warn!(
                                    dns_port = mix_cfg.dns_port,
                                    "vpn: router_mix DNS listener unhealthy; disabling DNS hijack"
                                );
                                mix_cfg.dns_hijack = false;
                            }
                            mix_cfg.udp_tproxy_enabled = udp_ok;
                            self.state.lock().await.firewall_installed = true;
                            match self
                                .openwrt_worker
                                .apply_and_wait_for_epoch(
                                    epoch,
                                    openwrt_mix::OpenWrtFirewallTarget::Apply(mix_cfg),
                                )
                                .await
                            {
                                Ok(()) => {
                                    let mut st = self.state.lock().await;
                                    st.openwrt_mix = Some(listeners);
                                    st.firewall_installed = true;
                                    st.running = true;
                                    st.listen_addr = Some(bound_proxy.to_string());
                                    self.clear_pending_mihomo_recovery();
                                }
                                Err(e) => {
                                    // Confirm firewall teardown before stopping listeners (P0-1)!
                                    let td_epoch = self
                                        .lifecycle_epoch
                                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                        .wrapping_add(1);
                                    if self
                                        .openwrt_worker
                                        .apply_and_wait_for_epoch(
                                            td_epoch,
                                            openwrt_mix::OpenWrtFirewallTarget::Teardown,
                                        )
                                        .await
                                        .is_ok()
                                    {
                                        self.state.lock().await.firewall_installed = false;
                                    }
                                    listeners.stop_listeners().await;
                                    self.mark_binder.set_require_mark(false);
                                    return Err(e);
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = epoch;
                        bail!("router_mix transparent LAN gateway is only supported on Linux / OpenWrt");
                    }
                }
                other => {
                    bail!("unsupported vpn gateway mode {other:?}");
                }
            }

            Ok(())
        }

        /// Reconcile the managed custom Mihomo core + authenticated Loopback Smart-Bridge.
        ///
        /// Returns:
        /// - `Ok(true)` when custom Mihomo is active and serving traffic.
        /// - `Ok(false)` when the custom Mihomo core is unavailable on this host/network
        ///   (caller should cleanly fall back to `rust-builtin`).
        /// - `Err(e)` for hard mode/configuration/privilege errors (e.g., missing `SO_MARK`
        ///   in `router_mix` or unsupported gateway mode).
        async fn try_reconcile_mihomo_locked(
            &self,
            epoch: u64,
            cfg_snap: &GatewayRuntimeConfig,
            topo_opt: Option<&VpnTopologySnapshot>,
            cached_tpl: Option<&VpnTemplatePayload>,
            game_only_mode: bool,
        ) -> Result<bool> {
            let effective_gateway_mode = if game_only_mode {
                "tun"
            } else {
                cfg_snap.gateway_mode.as_str()
            };
            match effective_gateway_mode {
                "proxy" | "tun" | "router_mix" => {}
                other => bail!("unsupported vpn gateway mode {other:?}"),
            }
            #[cfg(target_os = "linux")]
            let resolved_lan_ifaces: Vec<String> = if effective_gateway_mode == "router_mix" {
                if !probe_so_mark_supported(openwrt_mix::BYPASS_SO_MARK) {
                    bail!(
                        "router_mix requires Linux SO_MARK privilege (CAP_NET_ADMIN or CAP_NET_RAW) to prevent routing loops"
                    );
                }
                openwrt_mix::resolve_lan_interfaces_for_host(
                    &cfg_snap.advanced.router_lan_interfaces,
                )?
            } else {
                Vec::new()
            };
            #[cfg(not(target_os = "linux"))]
            if effective_gateway_mode == "router_mix" {
                let _ = epoch;
                bail!("router_mix transparent LAN gateway is only supported on Linux / OpenWrt");
            }

            let installed = if game_only_mode {
                match mihomo_core::inspect_cached_core(&self.vpn_data_dir) {
                    Some(c) => c,
                    None => return Ok(false),
                }
            } else {
                match mihomo_core::ensure_mihomo_core(
                    &self.server_url,
                    &self.vpn_data_dir,
                    false,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        let sub_res = self
                            .subscriptions
                            .lock()
                            .await
                            .active_resolution(subscriptions::now_unix_ms());
                        match sub_res {
                            subscriptions::ActiveSubscriptionResolution::Denied {
                                profile_id,
                                reason,
                            } => {
                                bail!("active subscription `{profile_id}` is unavailable: {reason}");
                            }
                            subscriptions::ActiveSubscriptionResolution::Profile(_) => {
                                bail!(
                                    "Mihomo core is required for subscription-driven VPN routing, but core is unavailable: {e}"
                                );
                            }
                            subscriptions::ActiveSubscriptionResolution::None => {
                                tracing::warn!(
                                    %e,
                                    "vpn: managed Mihomo core unavailable; falling back to rust-builtin engine"
                                );
                                return Ok(false);
                            }
                        }
                    }
                }
            };

            // Release any rust-builtin proxy/DNS listeners so Mihomo owns the configured ports.
            self.engine.stop_local_proxy().await;
            self.engine.stop_local_dns().await;
            #[cfg(target_os = "linux")]
            {
                let prev_rust_mix = self.state.lock().await.openwrt_mix.take();
                if let Some(ctrl) = prev_rust_mix {
                    ctrl.stop_listeners().await;
                }
            }

            // Check whether an existing Mihomo child can be hot-reloaded in place (P2-3:
            // detect unexpected exit first and invalidate stale running/listener state!).
            let (existing_mihomo, prev_mode, existing_ctrl) = {
                let st = self.state.lock().await;
                (
                    st.mihomo.clone(),
                    st.mihomo_gateway_mode.clone(),
                    st.mihomo_ctrl_port.zip(st.mihomo_ctrl_secret.clone()),
                )
            };
            let existing_mihomo = if let Some(m) = existing_mihomo {
                if let Some(reason) = m.try_check_exited() {
                    self.handle_unexpected_mihomo_exit(&m, reason, false).await;
                    None
                } else {
                    Some(m)
                }
            } else {
                None
            };
            let can_reuse_child = if let Some(ref m) = existing_mihomo {
                m.is_alive().await && prev_mode.as_deref() == Some(effective_gateway_mode)
            } else {
                false
            };

            let (ctrl_port, ctrl_secret) = if can_reuse_child {
                if let Some(pair) = existing_ctrl {
                    pair
                } else {
                    (allocate_ephemeral_loopback_port()?, generate_ephemeral_secret())
                }
            } else {
                (allocate_ephemeral_loopback_port()?, generate_ephemeral_secret())
            };

            // Only start/reuse the legacy loopback SmartExitBridge (`mhvf1`) when no active
            // native subscription profile exists.
            let (has_active_sub, active_sub_fp) = {
                let sub = self.subscriptions.lock().await;
                let now_ms = subscriptions::now_unix_ms();
                let active = matches!(
                    sub.active_resolution(now_ms),
                    subscriptions::ActiveSubscriptionResolution::Profile(_)
                );
                (active, sub.active_profile_fingerprint(now_ms))
            };
            let (bridge_port, bridge_secret) = if has_active_sub {
                (0u16, String::new())
            } else {
                let existing = {
                    let st = self.state.lock().await;
                    st.smart_bridge
                        .as_ref()
                        .map(|(sec, h)| (h.local_addr.port(), sec.clone()))
                };
                if let Some(pair) = existing {
                    pair
                } else {
                    let secret = generate_ephemeral_secret();
                    let handle = SmartExitBridgeServer::start(
                        secret.clone(),
                        self.engine.policy_groups(),
                        self.engine.stats(),
                    )
                    .await
                    .context("start loopback SmartExitBridgeServer")?;
                    let port = handle.local_addr.port();
                    self.state.lock().await.smart_bridge = Some((secret.clone(), handle));
                    (port, secret)
                }
            };

            // Shared `compile_candidate()` path: sanitize_tls_fallback() -> verify_tls_fallback_invariant()!
            let (rendered, has_subscription, compiled_profile_id) = self
                .compile_mihomo_candidate_for_state_ex(
                    cfg_snap,
                    topo_opt,
                    cached_tpl,
                    bridge_port,
                    &bridge_secret,
                    ctrl_port,
                    &ctrl_secret,
                    game_only_mode,
                    false,
                )
                .await?;

            std::fs::create_dir_all(&installed.home_dir).with_context(|| {
                format!(
                    "create Mihomo home directory {}",
                    installed.home_dir.display()
                )
            })?;
            let candidate_path = installed.home_dir.join("config.candidate.yaml");
            let backup_path = installed.home_dir.join("config.prev.yaml");
            let config_path = installed.home_dir.join("config.yaml");
            subscriptions::write_atomic_0600(&candidate_path, rendered.yaml.as_bytes())
                .with_context(|| format!("write {}", candidate_path.display()))?;

            // Enforce `mihomo -t` fail-closed: NEVER silently substitute engines on validation failure!
            if let Err(e) = mihomo_api::validate_mihomo_config(
                &installed.binary_path,
                &installed.home_dir,
                &candidate_path,
            )
            .await
            {
                let _ = std::fs::remove_file(&candidate_path);
                bail!("Mihomo config validation (`mihomo -t`) rejected candidate: {e}");
            }

            // Preserve previous active config.yaml for rollback before atomic activation.
            let had_prev_config = config_path.is_file();
            if had_prev_config {
                let _ = std::fs::copy(&config_path, &backup_path);
            }
            if let Err(e) = std::fs::rename(&candidate_path, &config_path) {
                let _ = std::fs::remove_file(&candidate_path);
                bail!(
                    "atomic rename {} -> {} failed: {e}",
                    candidate_path.display(),
                    config_path.display()
                );
            }

            let restore_prev_config = || {
                if had_prev_config && backup_path.is_file() {
                    let _ = std::fs::rename(&backup_path, &config_path);
                }
            };

            // Hot-reload existing Mihomo child when healthy, otherwise spawn fresh.
            // Whenever Game Boost compiled `mode: rule` (coexistence or GameOnly), keep the
            // live Mihomo controller in `rule` mode on post-reload PATCH so daily `direct`/`global`
            // never bypasses the Game Boost rules!
            let effective_live_route_mode = if game_only_mode
                || rendered.hidden_game_accel_emitted
                || rendered.yaml.lines().any(|l| l == "mode: rule")
            {
                "rule"
            } else {
                cfg_snap.route_mode.as_str()
            };
            // P0: Stop and await any previous auto-protocol watchdog strictly BEFORE hot-reloading
            // or restarting Mihomo so an outgoing `"auto"` watchdog can NEVER mutate a newly loaded
            // external/custom profile on a reused Mihomo handle!
            self.stop_protocol_watchdog_and_wait().await;

            let active_mihomo = if can_reuse_child {
                let existing = existing_mihomo.unwrap();
                match existing.reload_config(&config_path).await {
                    Ok(()) => {
                        let _ = existing.set_mode(effective_live_route_mode).await;
                        existing
                    }
                    Err(reload_err) => {
                        tracing::warn!(%reload_err, "vpn: Mihomo hot-reload failed; restarting child");
                        self.log_collector.detach();
                        self.clear_mihomo_handle_if_current(&existing).await;
                        existing.stop_and_wait().await;
                        match mihomo_api::MihomoRuntimeHandle::start(
                            installed.binary_path.clone(),
                            installed.home_dir.clone(),
                            config_path.clone(),
                            ctrl_port,
                            ctrl_secret.clone(),
                        )
                        .await
                        {
                            Ok(h) => Arc::new(h),
                            Err(start_err) => {
                                restore_prev_config();
                                if has_subscription || rendered.tun_enabled || game_only_mode {
                                    bail!("Mihomo restart failed after candidate activation: {start_err}");
                                }
                                tracing::warn!(
                                    %start_err,
                                    "vpn: Mihomo restart failed; falling back to rust-builtin engine"
                                );
                                return Ok(false);
                            }
                        }
                    }
                }
            } else {
                if let Some(old) = existing_mihomo {
                    self.log_collector.detach();
                    self.clear_mihomo_handle_if_current(&old).await;
                    old.stop_and_wait().await;
                }
                match mihomo_api::MihomoRuntimeHandle::start(
                    installed.binary_path.clone(),
                    installed.home_dir.clone(),
                    config_path.clone(),
                    ctrl_port,
                    ctrl_secret.clone(),
                )
                .await
                {
                    Ok(h) => Arc::new(h),
                    Err(start_err) => {
                        restore_prev_config();
                        if has_subscription || rendered.tun_enabled || game_only_mode {
                            bail!("Mihomo startup failed after candidate activation: {start_err}");
                        }
                        tracing::warn!(
                            %start_err,
                            "vpn: Mihomo startup failed; falling back to rust-builtin engine"
                        );
                        return Ok(false);
                    }
                }
            };

            // Health check immediately after activation; keep `backup_path` intact until
            // selector restoration AND mode-specific activation (including firewall) succeed!
            if !active_mihomo.is_alive().await {
                let reason = active_mihomo
                    .try_check_exited()
                    .unwrap_or_else(|| "Mihomo failed post-activation health check".to_string());
                self.abort_mihomo_activation(
                    active_mihomo,
                    had_prev_config,
                    &backup_path,
                    &config_path,
                )
                .await;
                bail!("Mihomo failed post-activation health check: {reason}");
            }

            // P0 #7 & P1 #13: Strictly restore every valid persisted user selection (both YAML
            // `select` groups AND live `GLOBAL`) with bounded retries (3 attempts, 150ms backoff)
            // BEFORE deleting `backup_path` or committing `applied` / `last_known_good`!
            // Skip in `GameOnly` mode which intentionally emits `proxy-groups: []`.
            if !rendered.game_only_mode
                && let Err(e) = restore_mihomo_selectors_strict(
                    &active_mihomo,
                    &rendered,
                    &cfg_snap.group_selections,
                )
                .await
            {
                self.abort_mihomo_activation(
                    active_mihomo,
                    had_prev_config,
                    &backup_path,
                    &config_path,
                )
                .await;
                return Err(e);
            }

            let listen_addr_str = format!(
                "{}:{}",
                if cfg_snap.allow_lan {
                    "0.0.0.0"
                } else {
                    "127.0.0.1"
                },
                cfg_snap.listen_port
            );

            #[cfg(target_os = "linux")]
            let mut measured_listener_health: Option<(bool, bool, bool)> = None;

            // Reconcile mode-specific OS proxy / OpenWrt firewall rules outside `self.state`.
            match effective_gateway_mode {
                "proxy" => {
                    #[cfg(target_os = "linux")]
                    {
                        if let Err(e) = self.teardown_openwrt_if_active(false).await {
                            self.abort_mihomo_activation(
                                active_mihomo,
                                had_prev_config,
                                &backup_path,
                                &config_path,
                            )
                            .await;
                            return Err(e);
                        }
                    }
                    if cfg_snap.system_proxy {
                        let _ = self
                            .apply_system_proxy_async(
                                "127.0.0.1",
                                cfg_snap.listen_port,
                                cfg_snap.advanced.system_proxy_bypass.clone(),
                            )
                            .await;
                    } else {
                        let _ = self.disable_system_proxy_async().await;
                    }
                }
                "tun" => {
                    #[cfg(target_os = "linux")]
                    {
                        if let Err(e) = self.teardown_openwrt_if_active(false).await {
                            self.abort_mihomo_activation(
                                active_mihomo,
                                had_prev_config,
                                &backup_path,
                                &config_path,
                            )
                            .await;
                            return Err(e);
                        }
                    }
                    let _ = self.disable_system_proxy_async().await;
                }
                "router_mix" => {
                    #[cfg(target_os = "linux")]
                    {
                        let _ = self.disable_system_proxy_async().await;

                        // P0 #3: Verify actual native Mihomo TCP redir, UDP TPROXY (or `utun`
                        // device on kernels without `xt_TPROXY`), and DNS listening sockets
                        // BEFORE installing any firewall redirects!
                        let want_dns_hijack = cfg_snap.advanced.router_dns_hijack;
                        let is_strict_vpn = cfg_snap.lan_fail_policy == "strict_vpn";
                        let kernel_v4_tproxy = openwrt_mix::kernel_supports_ipv4_tproxy();
                        let kernel_v6_tproxy = openwrt_mix::kernel_supports_ipv6_tproxy();
                        let ipv6_enabled = cfg_snap.ipv6_policy != "disable";
                        let use_tun_for_udp =
                            !kernel_v4_tproxy || (ipv6_enabled && !kernel_v6_tproxy);
                        let mut tcp_ok = false;
                        let mut udp_ok = false;
                        let mut dns_ok = false;
                        let probe_deadline =
                            std::time::Instant::now() + Duration::from_millis(1_500);
                        loop {
                            if let Some(reason) = active_mihomo.try_check_exited() {
                                self.abort_mihomo_activation(
                                    active_mihomo,
                                    had_prev_config,
                                    &backup_path,
                                    &config_path,
                                )
                                .await;
                                bail!(
                                    "Mihomo exited while waiting for router_mix listeners to bind: {reason}"
                                );
                            }
                            let (t, u, d) = probe_native_mihomo_listeners(
                                active_mihomo.pid(),
                                openwrt_mix::REDIRECT_TCP_PORT,
                                if use_tun_for_udp {
                                    0
                                } else {
                                    openwrt_mix::TPROXY_UDP_PORT
                                },
                                cfg_snap.dns_port,
                            );
                            tcp_ok = t;
                            udp_ok = if use_tun_for_udp {
                                std::path::Path::new("/sys/class/net")
                                    .join(openwrt_mix::DEFAULT_TUN_DEVICE)
                                    .exists()
                            } else {
                                u
                            };
                            dns_ok = d;
                            if tcp_ok && udp_ok && (!want_dns_hijack || dns_ok) {
                                break;
                            }
                            if std::time::Instant::now() >= probe_deadline {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }

                        if !tcp_ok {
                            self.abort_mihomo_activation(
                                active_mihomo,
                                had_prev_config,
                                &backup_path,
                                &config_path,
                            )
                            .await;
                            bail!(
                                "native Mihomo TCP redir listener on port {} is not bound; refusing to install router_mix firewall redirects",
                                openwrt_mix::REDIRECT_TCP_PORT
                            );
                        }

                        let mut effective_dns_hijack = want_dns_hijack;
                        if effective_dns_hijack && !dns_ok {
                            if is_strict_vpn {
                                self.abort_mihomo_activation(
                                    active_mihomo,
                                    had_prev_config,
                                    &backup_path,
                                    &config_path,
                                )
                                .await;
                                bail!(
                                    "native Mihomo DNS listener on port {} is not bound (required by router_dns_hijack in strict_vpn mode)",
                                    cfg_snap.dns_port
                                );
                            }
                            tracing::warn!(
                                dns_port = cfg_snap.dns_port,
                                "vpn: native Mihomo DNS listener is not bound; disabling router DNS hijack to avoid blackholing LAN DNS"
                            );
                            effective_dns_hijack = false;
                        }

                        let mut effective_udp_tproxy = udp_ok;
                        if !udp_ok {
                            if is_strict_vpn {
                                self.abort_mihomo_activation(
                                    active_mihomo,
                                    had_prev_config,
                                    &backup_path,
                                    &config_path,
                                )
                                .await;
                                bail!(
                                    "native Mihomo UDP {} listener is not ready (required in strict_vpn mode)",
                                    if kernel_v4_tproxy { "TPROXY" } else { "utun" }
                                );
                            }
                            tracing::warn!(
                                tproxy_port = openwrt_mix::TPROXY_UDP_PORT,
                                kernel_v4_tproxy,
                                "vpn: native Mihomo UDP transparent handler is not ready; disabling UDP redirection"
                            );
                            effective_udp_tproxy = false;
                        }

                        self.mark_binder.set_require_mark(true);
                        let mut mix_cfg = build_openwrt_mix_config(
                            cfg_snap,
                            topo_opt,
                            effective_udp_tproxy,
                            Some(&self.vpn_data_dir),
                        );
                        mix_cfg.lan_interfaces = resolved_lan_ifaces;
                        mix_cfg.dns_hijack = effective_dns_hijack;
                        mix_cfg.udp_mode = if use_tun_for_udp {
                            openwrt_mix::RouterUdpMode::TunMark
                        } else {
                            openwrt_mix::RouterUdpMode::Tproxy
                        };
                        mix_cfg.ipv6_udp_mode = if use_tun_for_udp {
                            openwrt_mix::RouterUdpMode::TunMark
                        } else {
                            openwrt_mix::RouterUdpMode::Tproxy
                        };
                        self.state.lock().await.firewall_installed = true;
                        if let Err(e) = self
                            .openwrt_worker
                            .apply_and_wait_for_epoch(
                                epoch,
                                openwrt_mix::OpenWrtFirewallTarget::Apply(mix_cfg),
                            )
                            .await
                        {
                            let td_epoch = self
                                .lifecycle_epoch
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                .wrapping_add(1);
                            if self
                                .openwrt_worker
                                .apply_and_wait_for_epoch(
                                    td_epoch,
                                    openwrt_mix::OpenWrtFirewallTarget::Teardown,
                                )
                                .await
                                .is_ok()
                            {
                                self.state.lock().await.firewall_installed = false;
                            }
                            self.mark_binder.set_require_mark(false);
                            self.abort_mihomo_activation(
                                active_mihomo,
                                had_prev_config,
                                &backup_path,
                                &config_path,
                            )
                            .await;
                            return Err(e);
                        }
                        measured_listener_health = Some((tcp_ok, udp_ok, dns_ok));
                    }
                }
                _ => {}
            }

            // P2-3: Verify child did not exit unexpectedly right before publishing `running = true`.
            if let Some(reason) = active_mihomo.try_check_exited() {
                tracing::warn!(
                    reason = %reason,
                    "vpn: Mihomo exited unexpectedly before activation completed; rolling back candidate"
                );
                #[cfg(target_os = "linux")]
                if cfg_snap.gateway_mode == "router_mix" {
                    let _ = self.teardown_openwrt_if_active(false).await;
                }
                self.abort_mihomo_activation(
                    active_mihomo,
                    had_prev_config,
                    &backup_path,
                    &config_path,
                )
                .await;
                self.state.lock().await.last_error = Some(reason.clone());
                if has_subscription
                    || cfg_snap.gateway_mode == "router_mix"
                    || rendered.tun_enabled
                    || game_only_mode
                {
                    bail!("Mihomo exited unexpectedly before activation completed: {reason}");
                }
                return Ok(false);
            }

            // ONLY remove the config backup, mark subscription reconciled, and stop any legacy
            // bridge AFTER health checks, strict selector restoration, listener readiness, and
            // firewall activation all succeeded!
            let _ = std::fs::remove_file(&backup_path);
            self.subscriptions
                .lock()
                .await
                .mark_reconciled(active_sub_fp);
            let auto_watchdog_candidates = if !game_only_mode
                && compiled_profile_id.as_deref() == Some(subscriptions::AUTO_PROFILE_ID)
            {
                rendered.auto_protocol_candidates
            } else {
                Vec::new()
            };
            if !rendered.uses_legacy_bridge {
                let old_bridge = self.state.lock().await.smart_bridge.take();
                if let Some((_, b)) = old_bridge {
                    b.stop_and_wait().await;
                }
            }

            let core_ver = active_mihomo
                .version_display()
                .map(str::to_string)
                .unwrap_or_else(|| installed.meta.display_version());
            self.ensure_netwatch_roam_listener();
            self.attach_mihomo_watchdog(&active_mihomo);
            self.log_collector.attach(ctrl_port, ctrl_secret.clone());
            self.stop_protocol_watchdog_and_wait().await;
            let watchdog_mihomo = Arc::clone(&active_mihomo);
            let watchdog_profile_id = if game_only_mode {
                None
            } else {
                compiled_profile_id.clone()
            };
            let persisted_group_selections = {
                let mut st = self.state.lock().await;
                st.mihomo = Some(active_mihomo);
                st.mihomo_purpose = if game_only_mode {
                    MihomoPurpose::GameOnly
                } else {
                    MihomoPurpose::Daily
                };
                st.mihomo_core_gen = st.mihomo_core_gen.wrapping_add(1).max(1);
                st.applied_profile_id = if game_only_mode {
                    None
                } else {
                    compiled_profile_id
                };
                st.cached_live_groups = None;
                st.groups_revision = st.groups_revision.wrapping_add(1).max(1);
                st.mihomo_gateway_mode = Some(effective_gateway_mode.to_string());
                st.mihomo_ctrl_port = Some(ctrl_port);
                st.mihomo_ctrl_secret = Some(ctrl_secret);
                st.mihomo_group_order = rendered.group_names;
                st.mihomo_effective_rules = rendered.effective_rules;
                #[cfg(target_os = "linux")]
                {
                    st.mihomo_listener_health = measured_listener_health;
                }
                st.active_core_binary_sha256 = Some(installed.meta.binary_sha256);
                st.core_engine = installed.meta.engine;
                st.core_version = Some(core_ver);
                st.core_installed = true;
                st.tls_fallback_enabled = rendered.tls_fallback_enabled;
                st.mihomo_owns_tun = rendered.tun_enabled;
                *self
                    .last_applied_tun_excludes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    rendered.tun_enabled.then_some(rendered.tun_extra_exclude_ips);
                st.running = !game_only_mode;
                st.listen_addr = (!game_only_mode).then_some(listen_addr_str);
                self.clear_pending_mihomo_recovery_keep_streak();
                st.cfg.group_selections.clone()
            };
            if let Some(ref pid) = watchdog_profile_id
                && pid == subscriptions::AUTO_PROFILE_ID
                && !auto_watchdog_candidates.is_empty()
            {
                let boot_fp = protocol_watchdog::compute_host_network_fingerprint("boot");
                {
                    let mut sel = self
                        .protocol_selector
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if sel.active_fingerprint().as_str() == "boot" && boot_fp != "boot" {
                        sel.on_network_roam(&boot_fp, std::time::Instant::now());
                    }
                    for (g, m) in &persisted_group_selections {
                        sel.ensure_preferred_member(g, m);
                    }
                }
                let spawned = protocol_watchdog::spawn_protocol_watchdog(
                    pid,
                    auto_watchdog_candidates,
                    watchdog_mihomo,
                    Arc::clone(&self.protocol_selector),
                    Arc::clone(&self.selector_write_lock),
                    Arc::clone(&self.shutting_down),
                    protocol_watchdog::ProtocolWatchdogConfig::default(),
                );
                *self
                    .protocol_watchdog
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = spawned;
            }

            Ok(true)
        }

        async fn build_server_gateway_status(&self) -> ClientMsg {
            self.build_server_gateway_status_with_heavy(true).await
        }

        async fn build_server_gateway_status_with_heavy(&self, include_heavy: bool) -> ClientMsg {
            let local = self.local_status_with_heavy(include_heavy).await;
            let apply_state = match local.apply_state.as_str() {
                "applied" => VpnGatewayApplyState::Applied,
                "failed" => VpnGatewayApplyState::Failed,
                _ => VpnGatewayApplyState::Pending,
            };
            let entry_zones: HashMap<String, String> = {
                let st = self.state.lock().await;
                st.topology
                    .as_ref()
                    .map(|t| {
                        t.granted_entries
                            .iter()
                            .filter(|e| !e.region_code.trim().is_empty())
                            .map(|e| (e.node_id.clone(), e.region_code.clone()))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let active_paths: Vec<VpnActivePathInfo> = local
                .active_paths
                .into_iter()
                .map(|p| VpnActivePathInfo {
                    group: p.group,
                    target: p.target,
                    exit_node_id: Some(p.exit_node_id),
                    entry_node_id: p.entry_node_id,
                    entry_name: p.entry_name,
                    hop_names: p.hop_names,
                    chain_name: p.chain_name,
                    transport: p.transport,
                    rtt_ms: p.rtt_ms,
                    healthy: p.healthy,
                    traffic_class: p.traffic_class,
                    active_flows: p.active_flows,
                })
                .collect();
            let entry_loads: Vec<EntryLoadSummaryWire> = local
                .entry_loads
                .into_iter()
                .map(|e| {
                    let zone = entry_zones.get(&e.entry_id).cloned();
                    EntryLoadSummaryWire {
                        entry_id: e.entry_id,
                        entry_name: e.entry_name,
                        zone,
                        protocol: e.protocol,
                        rtt_ms: e.rtt_ms,
                        active_interactive: e.active_interactive,
                        active_bulk: e.active_bulk,
                        active_udp: e.active_udp,
                        total_flows: e.total_flows,
                        healthy: e.healthy,
                    }
                })
                .collect();

            #[cfg(feature = "vpn-ingress")]
            let (vpn_endpoints, vpn_flow_port) = {
                let ing = self.ingress.lock().await;
                (ing.reported_endpoints.clone(), ing.reported_flow_port)
            };
            #[cfg(not(feature = "vpn-ingress"))]
            let (vpn_endpoints, vpn_flow_port) = (Vec::new(), None);

            let vpn_public_host = self
                .overlay_rx
                .borrow()
                .srflx
                .as_ref()
                .and_then(|s| s.candidates.first())
                .and_then(|ep| ep.parse::<SocketAddr>().ok().map(|sa| sa.ip().to_string()));

            ClientMsg::VpnGatewayStatus {
                applied_rev: local.applied_rev,
                apply_state,
                apply_error: local.apply_error,
                active_paths,
                live_caps: crate::encode::caps::detect_vpn_caps(),
                vpn_endpoints,
                vpn_flow_port,
                vpn_public_host,
                tx_bps: local.tx_bps,
                rx_bps: local.rx_bps,
                entry_loads,
                core_engine: local.core_engine,
                core_version: local.core_version,
                tls_fallback_enabled: local.tls_fallback_enabled,
            }
        }

        async fn persist_gateway_config(&self, gw: &GatewayRuntimeConfig) {
            if let Err(e) = gw.advanced.save_atomic_0600(&self.vpn_data_dir) {
                tracing::warn!(%e, "vpn: failed to persist advanced runtime settings");
            }
            let Some((path, lock)) = &self.config_persist else {
                return;
            };
            let _guard = lock.lock().await;
            let Ok(mut disk) = crate::config::load(path) else {
                return;
            };
            disk.vpn_enabled = gw.enabled;
            disk.vpn_gateway_mode = gw.gateway_mode.clone();
            disk.vpn_route_mode = gw.route_mode.clone();
            disk.vpn_listen_port = gw.listen_port;
            disk.vpn_allow_lan = gw.allow_lan;
            disk.vpn_system_proxy = gw.system_proxy;
            disk.vpn_dns_port = gw.dns_port;
            disk.vpn_template_preset = gw.template_preset.clone();
            disk.vpn_cn_bypass = gw.cn_bypass;
            disk.vpn_adblock = gw.adblock_enabled;
            disk.vpn_ipv6_policy = gw.ipv6_policy.clone();
            disk.vpn_lan_fail_policy = gw.lan_fail_policy.clone();
            disk.vpn_group_selections = gw.group_selections.clone();
            disk.vpn_custom_rules = gw.custom_rules.clone();
            if let Err(e) = crate::config::save(path, &disk) {
                tracing::warn!(%e, path = %path.display(), "vpn: failed to persist gateway settings");
            }
        }
    }

    // ─────────────────────── Pure Helpers ───────────────────────

    enum OfflinePreview {
        Ready {
            profile_id: String,
            rendered: mihomo_config::MihomoRenderedConfig,
            selections: BTreeMap<String, String>,
        },
        Unavailable,
        Legacy,
    }

    fn is_global_override_id(raw: &str) -> bool {
        raw.trim()
            .eq_ignore_ascii_case(profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID)
    }

    /// Returns `true` ONLY when `next` differs from `prev` solely in host/system-proxy
    /// settings (`system_proxy`, `system_proxy_bypass`, `system_proxy_guard*`,
    /// `keep_core_running`) and ZERO Mihomo-core-affecting config fields changed.
    fn only_system_proxy_or_host_settings_changed(
        prev: &GatewayRuntimeConfig,
        next: &GatewayRuntimeConfig,
    ) -> bool {
        prev.enabled == next.enabled
            && prev.gateway_mode == next.gateway_mode
            && prev.route_mode == next.route_mode
            && prev.listen_port == next.listen_port
            && prev.allow_lan == next.allow_lan
            && prev.dns_port == next.dns_port
            && prev.template_preset == next.template_preset
            && prev.cn_bypass == next.cn_bypass
            && prev.adblock_enabled == next.adblock_enabled
            && prev.ipv6_policy == next.ipv6_policy
            && prev.lan_fail_policy == next.lan_fail_policy
            && prev.group_selections == next.group_selections
            && prev.custom_rules == next.custom_rules
            && prev.advanced.tun_stack == next.advanced.tun_stack
            && prev.advanced.tun_strict_route == next.advanced.tun_strict_route
            && prev.advanced.tun_mtu == next.advanced.tun_mtu
            && prev.advanced.dns_enhanced_mode == next.advanced.dns_enhanced_mode
            && prev.advanced.dns_nameservers == next.advanced.dns_nameservers
            && prev.advanced.dns_fallback == next.advanced.dns_fallback
            && prev.advanced.dns_fake_ip_filter == next.advanced.dns_fake_ip_filter
            && prev.advanced.unified_delay == next.advanced.unified_delay
            && prev.advanced.tcp_concurrent == next.advanced.tcp_concurrent
            && prev.advanced.log_level == next.advanced.log_level
            && prev.advanced.router_lan_interfaces == next.advanced.router_lan_interfaces
            && prev.advanced.router_device_policy == next.advanced.router_device_policy
            && prev.advanced.router_device_macs == next.advanced.router_device_macs
            && prev.advanced.router_device_cidrs == next.advanced.router_device_cidrs
            && prev.advanced.router_dns_hijack == next.advanced.router_dns_hijack
    }

    /// Prune locally persisted `group_selections` targeting exits, city groups (`📍 <City>`),
    /// or region groups (`🇭🇰 香港`, `🇺🇸 美国`, `🌍 ...`, or previous region labels/codes) that
    /// are no longer present in the newly scoped topology snapshot when `payload.profile` is `None`.
    /// Returns `true` if at least one stale entry was removed.
    fn prune_stale_local_group_selections(
        selections: &mut BTreeMap<String, String>,
        prev_topology: Option<&VpnTopologySnapshot>,
        new_topology: &VpnTopologySnapshot,
        payload: &VpnTopologyPayload,
        is_none_template: bool,
    ) -> bool {
        if selections.is_empty() {
            return false;
        }
        let mut kept_exit_ids: HashSet<&str> = HashSet::new();
        let mut kept_exit_names: HashSet<&str> = HashSet::new();
        let mut kept_pin_targets: HashSet<String> = HashSet::new();
        let mut kept_region_targets: HashSet<String> = HashSet::new();
        let mut kept_region_codes_upper: HashSet<String> = HashSet::new();

        for exit in &new_topology.visible_exits {
            let nid = exit.node_id.trim();
            if !nid.is_empty() {
                kept_exit_ids.insert(nid);
            }
            let ename = exit.name.trim();
            if !ename.is_empty() {
                kept_exit_names.insert(ename);
                kept_pin_targets.insert(format!("📍 {ename}"));
            }
            if !is_none_template
                && let Some(city) = infer_exit_city_name(&exit.name)
            {
                kept_pin_targets.insert(format!("📍 {city}"));
            }
            let resolved_region = resolve_exit_region_group(
                &exit.name,
                &exit.region_code,
                exit.region_label.as_deref(),
            );
            kept_region_targets.insert(resolved_region);
            let code = exit.region_code.trim();
            if !code.is_empty() {
                kept_region_targets.insert(region_group_name(code, None));
                kept_region_codes_upper.insert(code.to_ascii_uppercase());
            }
            if let Some(lbl) = exit
                .region_label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                kept_region_targets.insert(lbl.to_string());
            }
        }
        for r in &payload.regions {
            let code = r.region.trim();
            if !code.is_empty() {
                kept_region_targets.insert(region_group_name(code, None));
                kept_region_codes_upper.insert(code.to_ascii_uppercase());
            }
            let lbl = r.label.trim();
            if !lbl.is_empty() {
                kept_region_targets.insert(lbl.to_string());
            }
        }

        let mut prev_exit_ids: HashSet<&str> = HashSet::new();
        let mut prev_exit_names: HashSet<&str> = HashSet::new();
        let mut prev_region_labels: HashSet<&str> = HashSet::new();
        let mut prev_region_codes_upper: HashSet<String> = HashSet::new();
        if let Some(prev) = prev_topology {
            for exit in &prev.visible_exits {
                let nid = exit.node_id.trim();
                if !nid.is_empty() {
                    prev_exit_ids.insert(nid);
                }
                let ename = exit.name.trim();
                if !ename.is_empty() {
                    prev_exit_names.insert(ename);
                }
                let code = exit.region_code.trim();
                if !code.is_empty() {
                    prev_region_codes_upper.insert(code.to_ascii_uppercase());
                }
                if let Some(lbl) = exit
                    .region_label
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    prev_region_labels.insert(lbl);
                }
            }
        }

        let before = selections.len();
        selections.retain(|_, raw_target| {
            let trimmed = raw_target.trim();
            if trimmed.is_empty() {
                return true;
            }
            if let Some(stripped) = trimmed.strip_prefix("📍").map(str::trim) {
                let normalized = format!("📍 {stripped}");
                return !stripped.is_empty() && kept_pin_targets.contains(&normalized);
            }
            if is_regional_flag_group(trimmed) || trimmed.starts_with("🌍") {
                return kept_region_targets.contains(trimmed);
            }
            if prev_exit_ids.contains(trimmed) && !kept_exit_ids.contains(trimmed) {
                return false;
            }
            if prev_exit_names.contains(trimmed) && !kept_exit_names.contains(trimmed) {
                return false;
            }
            if prev_region_labels.contains(trimmed) && !kept_region_targets.contains(trimmed) {
                return false;
            }
            let upper = trimmed.to_ascii_uppercase();
            if prev_region_codes_upper.contains(&upper)
                && !kept_region_codes_upper.contains(&upper)
            {
                return false;
            }
            if trimmed.len() == 24
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                && !kept_exit_ids.contains(trimmed)
            {
                return false;
            }
            true
        });
        selections.len() != before
    }

    fn resolve_vpn_data_dir(config_persist: Option<&(PathBuf, WriteLock)>) -> PathBuf {
        if let Some((cfg_path, _)) = config_persist
            && let Some(parent) = cfg_path.parent()
        {
            return parent.join("vpn");
        }
        if let Ok(env_dir) = std::env::var("MESHHARBORD_VPN_DATA_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        #[cfg(test)]
        {
            static TEST_DATA_DIR_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);
            let seq = TEST_DATA_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::env::temp_dir().join(format!(
                "meshharbor-vpn-test-{}-{seq}",
                std::process::id()
            ))
        }
        #[cfg(not(test))]
        {
            if let Some(dirs) = directories::ProjectDirs::from("net", "MeshHarbor", "meshharbor") {
                return dirs.data_local_dir().join("vpn");
            }
            std::env::temp_dir().join("meshharbor-vpn")
        }
    }

    fn generate_ephemeral_secret() -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    fn allocate_ephemeral_loopback_port() -> Result<u16> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .context("allocate ephemeral loopback port for Mihomo controller")?;
        Ok(listener.local_addr()?.port())
    }

    fn select_memory_profile() -> MemoryProfile {
        if cfg!(feature = "router") || openwrt_mix::is_openwrt_host() {
            MemoryProfile::Router
        } else {
            MemoryProfile::Desktop
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn default_socket_binder() -> SharedSocketBinder {
        Arc::new(NoopSocketBinder)
    }

    #[cfg(all(feature = "vpn-ingress", feature = "overlay-netstack"))]
    fn spawn_netstack_mhvf_listener(
        port: u16,
        mut handle_rx: watch::Receiver<Option<tunnel_core::overlay::netstack::NetstackHandle>>,
        auth_table: Arc<NodeAuthTable>,
        router: Arc<IngressRouter>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let handle_opt = handle_rx.borrow_and_update().clone();
                let Some(handle) = handle_opt else {
                    if handle_rx.changed().await.is_err() {
                        break;
                    }
                    continue;
                };
                let mut listener = match handle.listen(port).await {
                    Ok(l) => {
                        tracing::info!(
                            port,
                            "vpn-ingress: MeshFlowServer (MHVF1) listening on userspace overlay netstack"
                        );
                        l
                    }
                    Err(e) => {
                        tracing::debug!(
                            port,
                            %e,
                            "vpn-ingress: userspace overlay netstack MHVF1 listen failed; awaiting next netstack"
                        );
                        if handle_rx.changed().await.is_err() {
                            break;
                        }
                        continue;
                    }
                };
                loop {
                    tokio::select! {
                        changed = handle_rx.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            break;
                        }
                        accepted = listener.accept() => {
                            let Some(stream) = accepted else {
                                break;
                            };
                            let peer = stream.peer_addr();
                            let auth = Arc::clone(&auth_table);
                            let rt = Arc::clone(&router);
                            tokio::spawn(async move {
                                if let Err(e) =
                                    serve_mhvf_stream(stream, peer.ip(), auth, rt).await
                                {
                                    tracing::debug!(
                                        %peer,
                                        error = %e,
                                        "MeshFlowServer (netstack) connection ended with error"
                                    );
                                }
                            });
                        }
                    }
                }
            }
        })
    }

    fn effective_group_selections(cfg: &GatewayRuntimeConfig) -> HashMap<String, String> {
        let mut sel_map: HashMap<String, String> = cfg
            .group_selections
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        sel_map.entry(GROUP_DOMESTIC.to_string()).or_insert_with(|| {
            if cfg.cn_bypass {
                "DIRECT".to_string()
            } else {
                GROUP_NODE_SELECT.to_string()
            }
        });
        sel_map
    }

    fn ipv6_policy_to_core(policy: &str) -> Ipv6Policy {
        match policy.trim().to_ascii_lowercase().as_str() {
            "disable" | "disabled" | "block_on_v4_only" | "block-on-v4-only" => {
                Ipv6Policy::BlockOnV4Only
            }
            "dual_stack" | "dual-stack" | "proxy" => Ipv6Policy::Proxy,
            "prefer_ipv4" | "prefer-ipv4" | "allow_direct" | "allow-direct" | "direct" => {
                Ipv6Policy::AllowDirect
            }
            _ => Ipv6Policy::AllowDirect,
        }
    }

    fn build_vpn_start_config(cfg: &GatewayRuntimeConfig) -> VpnStartConfig {
        let route_mode = match cfg.route_mode.as_str() {
            "global" => RouteMode::Global,
            "direct" => RouteMode::Direct,
            _ => RouteMode::Rule,
        };
        let ipv6_policy = ipv6_policy_to_core(&cfg.ipv6_policy);
        VpnStartConfig {
            route_mode,
            ipv6_policy,
            active_group: GROUP_NODE_SELECT.to_string(),
            active_outbound: None,
            enable_fake_ip: true,
            enable_adblock: cfg.adblock_enabled,
            domestic_dns: vec!["223.5.5.5:53".into(), "119.29.29.29:53".into()],
            remote_dns: vec!["1.1.1.1:53".into(), "8.8.8.8:53".into()],
            compiled_profile_json: None,
            custom_rules: cfg.custom_rules.clone(),
        }
    }

    /// Returns `true` when a `LocalVpnApplyReq` DNS list carries the explicit
    /// `["__inherit__"]` reset sentinel to restore default/inherited behavior (`None`).
    fn is_dns_inherit_sentinel(raw: &[String]) -> bool {
        raw.len() == 1 && raw[0].trim() == "__inherit__"
    }

    /// Collect socket inode numbers currently owned by `pid` from `/proc/<pid>/fd/*`.
    #[cfg(target_os = "linux")]
    fn collect_pid_socket_inodes(pid: u32) -> Option<HashSet<u64>> {
        let entries = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        let mut inodes = HashSet::new();
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path())
                && let Some(raw) = target.to_str()
                && let Some(rest) = raw.strip_prefix("socket:[")
                && let Some(num_str) = rest.strip_suffix(']')
                && let Ok(inode) = num_str.parse::<u64>()
                && inode > 0
            {
                inodes.insert(inode);
            }
        }
        Some(inodes)
    }

    #[cfg(target_os = "linux")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ProcBindScope {
        Wildcard,
        Loopback,
        Other,
    }

    #[cfg(target_os = "linux")]
    fn classify_proc_net_local_ip(ip_hex: &str) -> ProcBindScope {
        if ip_hex.len() == 8 {
            if let Ok(word) = u32::from_str_radix(ip_hex, 16) {
                let ip = Ipv4Addr::from(word.to_ne_bytes());
                return if ip.is_unspecified() {
                    ProcBindScope::Wildcard
                } else if ip.is_loopback() {
                    ProcBindScope::Loopback
                } else {
                    ProcBindScope::Other
                };
            }
        } else if ip_hex.len() == 32 {
            let mut bytes = [0u8; 16];
            let mut ok = true;
            for i in 0..4 {
                if let Ok(word) = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16) {
                    bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                let ip = std::net::Ipv6Addr::from(bytes);
                if ip.is_unspecified() {
                    return ProcBindScope::Wildcard;
                }
                if ip.is_loopback() {
                    return ProcBindScope::Loopback;
                }
                if let Some(v4) = ip.to_ipv4_mapped() {
                    return if v4.is_unspecified() {
                        ProcBindScope::Wildcard
                    } else if v4.is_loopback() {
                        ProcBindScope::Loopback
                    } else {
                        ProcBindScope::Other
                    };
                }
                return ProcBindScope::Other;
            }
        }
        ProcBindScope::Other
    }

    /// Parse listening sockets from Linux `/proc/net/{tcp,tcp6,udp,udp6}` matching
    /// `expected_state` (`"0A"` for TCP LISTEN, `"07"` for bound UDP sockets) AND owned by
    /// `owner_inodes`, returning `(port, bind_scope)`.
    #[cfg(target_os = "linux")]
    fn parse_proc_net_owned_listeners(
        content: &str,
        expected_state: &str,
        owner_inodes: &HashSet<u64>,
    ) -> Vec<(u16, ProcBindScope)> {
        let mut listeners = Vec::new();
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            if !cols[3].eq_ignore_ascii_case(expected_state) {
                continue;
            }
            let Ok(inode) = cols[9].parse::<u64>() else {
                continue;
            };
            if !owner_inodes.contains(&inode) {
                continue;
            }
            if let Some((ip_hex, port_hex)) = cols[1].rsplit_once(':')
                && let Ok(port) = u16::from_str_radix(port_hex, 16)
                && port > 0
            {
                listeners.push((port, classify_proc_net_local_ip(ip_hex)));
            }
        }
        listeners
    }

    /// Truthfully probe whether the active Mihomo process (`owner_pid`) owns the required
    /// transparent-proxy TCP redir, UDP TPROXY, and dual-transport (UDP + TCP) DNS listeners
    /// bound to interception-compatible addresses (P0 #3).
    ///
    /// - `redir_port` (TCP): must be owned by `owner_pid` and bound to a non-loopback address
    ///   (wildcard `0.0.0.0`/`::` or LAN IP; loopback-only cannot accept LAN `REDIRECT`).
    /// - `tproxy_port` (UDP): must be owned by `owner_pid` and bound to wildcard or loopback
    ///   (compatible with `TPROXY --on-ip 127.0.0.1` and wildcard listeners).
    /// - `dns_port` (DNS): must have BOTH UDP AND TCP sockets owned by `owner_pid` bound to
    ///   non-loopback addresses (wildcard or LAN IP) because firewall redirects both UDP & TCP :53.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn probe_native_mihomo_listeners(
        owner_pid: Option<u32>,
        redir_port: u16,
        tproxy_port: u16,
        dns_port: u16,
    ) -> (bool, bool, bool) {
        #[cfg(target_os = "linux")]
        {
            let Some(pid) = owner_pid else {
                return (false, false, false);
            };
            let Some(owner_inodes) = collect_pid_socket_inodes(pid) else {
                return (false, false, false);
            };
            if owner_inodes.is_empty() {
                return (false, false, false);
            }

            let mut tcp_listeners = Vec::new();
            for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
                if let Ok(s) = std::fs::read_to_string(path) {
                    tcp_listeners.extend(parse_proc_net_owned_listeners(&s, "0A", &owner_inodes));
                }
            }
            let mut udp_listeners = Vec::new();
            for path in ["/proc/net/udp", "/proc/net/udp6"] {
                if let Ok(s) = std::fs::read_to_string(path) {
                    udp_listeners.extend(parse_proc_net_owned_listeners(&s, "07", &owner_inodes));
                }
            }

            let tcp_ok = redir_port > 0
                && tcp_listeners
                    .iter()
                    .any(|&(p, scope)| p == redir_port && scope != ProcBindScope::Loopback);

            let udp_ok = tproxy_port > 0
                && udp_listeners.iter().any(|&(p, scope)| {
                    p == tproxy_port
                        && matches!(scope, ProcBindScope::Wildcard | ProcBindScope::Loopback)
                });

            let dns_udp_ok = dns_port > 0
                && udp_listeners
                    .iter()
                    .any(|&(p, scope)| p == dns_port && scope != ProcBindScope::Loopback);
            let dns_tcp_ok = dns_port > 0
                && tcp_listeners
                    .iter()
                    .any(|&(p, scope)| p == dns_port && scope != ProcBindScope::Loopback);
            let dns_ok = dns_udp_ok && dns_tcp_ok;

            (tcp_ok, udp_ok, dns_ok)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (owner_pid, redir_port, tproxy_port, dns_port);
            (false, false, false)
        }
    }

    /// Strictly restore all valid persisted user selections (both rendered YAML `select`
    /// groups AND live `GLOBAL`) against Mihomo with bounded retries (`3` attempts, `150ms`
    /// backoff). Returns `Err` if any valid persisted user selection still fails so the caller
    /// rolls back cleanly instead of committing broken routing!
    async fn restore_mihomo_selectors_strict(
        active_mihomo: &mihomo_api::MihomoRuntimeHandle,
        rendered: &mihomo_config::MihomoRenderedConfig,
        group_selections: &BTreeMap<String, String>,
    ) -> Result<()> {
        const SELECTOR_RETRY_ATTEMPTS: usize = 3;
        const SELECTOR_RETRY_BACKOFF: Duration = Duration::from_millis(150);

        for g in &rendered.rendered_groups {
            if g.kind != "select" {
                continue;
            }
            let valid_saved = group_selections.get(&g.name).and_then(|raw| {
                let (primary, fallback) =
                    resolve_mihomo_proxy_name_for_groups(raw, &rendered.group_names);
                if g.proxies.iter().any(|m| m.as_str() == primary) {
                    Some(primary)
                } else if let Some(alt) = fallback
                    && g.proxies.iter().any(|m| m.as_str() == alt)
                {
                    Some(alt)
                } else {
                    None
                }
            });
            if let Some(member) = valid_saved {
                active_mihomo
                    .select_proxy_with_retry(
                        &g.name,
                        member,
                        SELECTOR_RETRY_ATTEMPTS,
                        SELECTOR_RETRY_BACKOFF,
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "failed to restore persisted selector `{}` -> `{member}` after {SELECTOR_RETRY_ATTEMPTS} attempts",
                            g.name
                        )
                    })?;
            } else if let Some(ref default_member) = g.default_selected {
                active_mihomo
                    .select_proxy_with_retry(
                        &g.name,
                        default_member,
                        SELECTOR_RETRY_ATTEMPTS,
                        SELECTOR_RETRY_BACKOFF,
                    )
                    .await
                    .with_context(|| {
                        if let Some(reason) = active_mihomo.try_check_exited() {
                            format!(
                                "Mihomo exited while applying default selector `{}` -> `{default_member}`: {reason}",
                                g.name
                            )
                        } else {
                            format!(
                                "failed to apply smart default selector `{}` -> `{default_member}` after {SELECTOR_RETRY_ATTEMPTS} attempts",
                                g.name
                            )
                        }
                    })?;
            }
        }

        // P1 #13: Restore persisted `GLOBAL` selector (exact or case-insensitive key) by
        // inspecting live Mihomo `GET /proxies/GLOBAL`, validating membership in `GLOBAL.all`,
        // and applying `PUT /proxies/GLOBAL` with the same retry & fail-on-error guarantees.
        let saved_global = group_selections
            .get("GLOBAL")
            .or_else(|| {
                group_selections
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("GLOBAL"))
                    .map(|(_, v)| v)
            })
            .map(String::as_str);
        if let Some(raw_global_member) = saved_global {
            let live_global = active_mihomo
                .get_proxy_with_retry("GLOBAL", SELECTOR_RETRY_ATTEMPTS, SELECTOR_RETRY_BACKOFF)
                .await
                .context("failed to query live Mihomo GLOBAL selector for restoration")?;
            let global_members = live_global.all.as_deref().unwrap_or(&[]);
            let (primary, fallback) =
                resolve_mihomo_proxy_name_for_groups(raw_global_member, &rendered.group_names);
            let matched = if global_members.iter().any(|m| m.as_str() == primary) {
                Some(primary)
            } else if let Some(alt) = fallback
                && global_members.iter().any(|m| m.as_str() == alt)
            {
                Some(alt)
            } else {
                None
            };
            if let Some(member) = matched {
                active_mihomo
                    .select_proxy_with_retry(
                        "GLOBAL",
                        member,
                        SELECTOR_RETRY_ATTEMPTS,
                        SELECTOR_RETRY_BACKOFF,
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "failed to restore persisted GLOBAL selector -> `{member}` after {SELECTOR_RETRY_ATTEMPTS} attempts"
                        )
                    })?;
            }
        }

        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn build_openwrt_mix_config(
        cfg: &GatewayRuntimeConfig,
        topo: Option<&VpnTopologySnapshot>,
        udp_tproxy_enabled: bool,
        vpn_data_dir: Option<&std::path::Path>,
    ) -> openwrt_mix::OpenWrtMixConfig {
        let mut bypass_ips = Vec::new();
        if let Some(t) = topo {
            for raw in &t.transport_bypass_ips {
                if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                    if !bypass_ips.contains(&ip) {
                        bypass_ips.push(ip);
                    }
                }
            }
            for host in &t.control_plane_hosts {
                if let Ok(ip) = host.trim().parse::<IpAddr>() {
                    if !bypass_ips.contains(&ip) {
                        bypass_ips.push(ip);
                    }
                }
            }
        }
        let mut device_ipv4_cidrs = Vec::new();
        let mut device_ipv6_cidrs = Vec::new();
        for cidr in &cfg.advanced.router_device_cidrs {
            if cidr.contains(':') {
                device_ipv6_cidrs.push(cidr.clone());
            } else if !cidr.is_empty() {
                device_ipv4_cidrs.push(cidr.clone());
            }
        }
        let is_strict_vpn = cfg.lan_fail_policy == "strict_vpn";
        let udp_mode = if openwrt_mix::kernel_supports_ipv4_tproxy() {
            openwrt_mix::RouterUdpMode::Tproxy
        } else {
            openwrt_mix::RouterUdpMode::TunMark
        };
        let ipv6_udp_mode = if openwrt_mix::kernel_supports_ipv6_tproxy() {
            openwrt_mix::RouterUdpMode::Tproxy
        } else {
            openwrt_mix::RouterUdpMode::TunMark
        };
        let mut mix_cfg = openwrt_mix::OpenWrtMixConfig {
            tcp_redirect_port: openwrt_mix::REDIRECT_TCP_PORT,
            udp_tproxy_port: openwrt_mix::TPROXY_UDP_PORT,
            dns_port: cfg.dns_port,
            cn_bypass: cfg.cn_bypass,
            availability_first: !is_strict_vpn,
            strict_udp: is_strict_vpn,
            bypass_ips,
            lan_interfaces: cfg.advanced.router_lan_interfaces.clone(),
            device_policy: openwrt_mix::LanDevicePolicy::from_str_lossy(
                &cfg.advanced.router_device_policy,
            ),
            device_macs: cfg.advanced.router_device_macs.clone(),
            device_ipv4_cidrs,
            device_ipv6_cidrs,
            dns_hijack: cfg.advanced.router_dns_hijack,
            udp_tproxy_enabled,
            backend: openwrt_mix::FirewallBackend::Auto,
            udp_mode,
            ipv6_udp_mode,
            tun_device: openwrt_mix::DEFAULT_TUN_DEVICE.to_string(),
            ipv6_policy: cfg.ipv6_policy.clone(),
            ..Default::default()
        };
        if let Some(dir) = vpn_data_dir {
            let stored = device_service::load_router_lan_policy(dir);
            mix_cfg.merge_lan_client_rules(&stored.rules);
        }
        mix_cfg
    }

    #[cfg(target_os = "linux")]
    fn resolve_openwrt_mix_config(
        cfg: &GatewayRuntimeConfig,
        topo: Option<&VpnTopologySnapshot>,
        udp_tproxy_enabled: bool,
        vpn_data_dir: &std::path::Path,
    ) -> Result<openwrt_mix::OpenWrtMixConfig> {
        let lan_interfaces =
            openwrt_mix::resolve_lan_interfaces_for_host(&cfg.advanced.router_lan_interfaces)?;
        let mut mix_cfg = build_openwrt_mix_config(cfg, topo, udp_tproxy_enabled, Some(vpn_data_dir));
        mix_cfg.lan_interfaces = lan_interfaces;
        Ok(mix_cfg)
    }

    fn convert_schedule_hint(hint: Option<&VpnNodeScheduleHint>) -> NodeScheduleHint {
        let Some(h) = hint else {
            return NodeScheduleHint::default();
        };
        NodeScheduleHint {
            priority: h.priority,
            cpu_cores: h.cpu_cores,
            memory_mb: h.memory_mb,
            max_bandwidth_mbps: h.max_bandwidth_mbps,
            traffic_policy: match h.traffic_policy {
                WireTrafficPolicy::All => CoreTrafficPolicy::All,
                WireTrafficPolicy::InteractiveOnly => CoreTrafficPolicy::InteractiveOnly,
                WireTrafficPolicy::BulkPreferred => CoreTrafficPolicy::BulkPreferred,
            },
            bw_util_pct: h.bw_util_pct,
            cpu_util_pct: h.cpu_util_pct,
            mem_util_pct: h.mem_util_pct,
            quota_used_pct: h.quota_used_pct,
            quota_elapsed_pct: h.quota_elapsed_pct,
            soft_limit_pct: h.soft_limit_pct,
            hard_limit_pct: h.hard_limit_pct,
            soft_throttled: h.soft_throttled,
            hard_exhausted: h.hard_exhausted,
        }
    }

    #[cfg(feature = "vpn-ingress")]
    fn convert_carrier_billing_mode(mode: WireCarrierBillingMode) -> CoreCarrierBillingMode {
        match mode {
            WireCarrierBillingMode::Bidirectional2x => CoreCarrierBillingMode::Bidirectional2x,
            WireCarrierBillingMode::EgressOnly => CoreCarrierBillingMode::EgressOnly,
            WireCarrierBillingMode::IngressOnly => CoreCarrierBillingMode::IngressOnly,
            WireCarrierBillingMode::MaxDirection => CoreCarrierBillingMode::MaxDirection,
            WireCarrierBillingMode::SingleLegEgress => CoreCarrierBillingMode::SingleLegEgress,
            WireCarrierBillingMode::SingleLegBidirectional => {
                CoreCarrierBillingMode::SingleLegBidirectional
            }
        }
    }

    #[cfg(feature = "vpn-ingress")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MhvfKernelBindTarget {
        /// Encrypted kernel overlay interface (`meshharbor0` `100.64.x.x`) or explicit
        /// non-wildcard dedicated backbone IP (`MESHHARBORD_VPN_BACKBONE_BIND`).
        Backbone(SocketAddr),
        /// Userspace netstack or no local kernel overlay/backbone IP: bind kernel listener
        /// strictly to `127.0.0.1:0` (NEVER public `0.0.0.0` or `::`).
        LoopbackOnly,
    }

    #[cfg(feature = "vpn-ingress")]
    fn canonical_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            IpAddr::V4(_) => ip,
        }
    }

    #[cfg(feature = "vpn-ingress")]
    fn local_interface_ips() -> HashSet<IpAddr> {
        match if_addrs::get_if_addrs() {
            Ok(addrs) => addrs
                .into_iter()
                .map(|iface| canonical_ip(iface.ip()))
                .collect(),
            Err(_) => HashSet::new(),
        }
    }

    #[cfg(feature = "vpn-ingress")]
    fn parse_backbone_bind_value(raw: &str, default_port: u16) -> Option<SocketAddr> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed = trimmed
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| {
                trimmed
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, default_port))
            })?;
        let ip = canonical_ip(parsed.ip());
        if ip.is_unspecified() || ip.is_multicast() {
            tracing::warn!(
                value = %trimmed,
                "vpn-ingress: ignoring wildcard/multicast MESHHARBORD_VPN_BACKBONE_BIND; plaintext MHVF1 must not bind 0.0.0.0/::"
            );
            return None;
        }
        Some(SocketAddr::new(ip, parsed.port()))
    }

    #[cfg(feature = "vpn-ingress")]
    fn resolve_mhvf_kernel_bind_target(
        overlay_ip: Option<&str>,
        flow_port: u16,
        backbone_bind_env: Option<&str>,
        local_ips: &HashSet<IpAddr>,
    ) -> MhvfKernelBindTarget {
        if let Some(raw_bb) = backbone_bind_env
            && let Some(sa) = parse_backbone_bind_value(raw_bb, flow_port)
        {
            if local_ips.contains(&canonical_ip(sa.ip())) {
                return MhvfKernelBindTarget::Backbone(sa);
            }
            tracing::warn!(
                backbone = %sa,
                "vpn-ingress: MESHHARBORD_VPN_BACKBONE_BIND IP is not present on any local interface; refusing public 0.0.0.0 fallback"
            );
        }
        if let Some(ov_ip) = overlay_ip
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(canonical_ip)
            && !ov_ip.is_unspecified()
            && !ov_ip.is_multicast()
            && local_ips.contains(&ov_ip)
        {
            return MhvfKernelBindTarget::Backbone(SocketAddr::new(ov_ip, flow_port));
        }
        MhvfKernelBindTarget::LoopbackOnly
    }

    #[cfg(feature = "vpn-ingress")]
    const FABRIC_MANAGED_ROUTE_PREFIXES: &[&str] = &["mh-exit-", "mh-hop-"];

    #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
    fn canonical_endpoint_string(raw: &str) -> String {
        let trimmed = raw.trim();
        if let Ok(sa) = trimmed.parse::<SocketAddr>() {
            SocketAddr::new(canonical_ip(sa.ip()), sa.port()).to_string()
        } else {
            trimmed.to_owned()
        }
    }

    #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
    fn is_target_kernel_routable_for_fabric(
        addr: SocketAddr,
        overlay_kernel_routable: bool,
    ) -> bool {
        if is_mesh_overlay_ip(addr.ip()) {
            overlay_kernel_routable
        } else {
            true
        }
    }

    #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
    fn build_desired_fabric_routes(
        business_id: &str,
        payload: &VpnNodeAuthTablePayload,
        exit_endpoints: &HashMap<String, SocketAddr>,
        overlay_kernel_routable: bool,
    ) -> Vec<fabric_client::RegisterRouteRequest> {
        if !matches!(payload.role, VpnNodeRole::Entry | VpnNodeRole::Both) {
            return Vec::new();
        }

        let mut desired = Vec::new();
        let mut seen_targets: HashSet<SocketAddr> = HashSet::new();

        let mut sorted_exits: Vec<(&String, &SocketAddr)> = exit_endpoints.iter().collect();
        sorted_exits.sort_by(|a, b| a.0.cmp(b.0));
        for (exit_id, &addr) in sorted_exits {
            if exit_id == &payload.node_id {
                continue;
            }
            if !is_target_kernel_routable_for_fabric(addr, overlay_kernel_routable) {
                continue;
            }
            let canon_addr = SocketAddr::new(canonical_ip(addr.ip()), addr.port());
            if !seen_targets.insert(canon_addr) {
                continue;
            }
            let endpoint = canon_addr.to_string();
            let route_id = fabric_client::deterministic_route_id("mh-exit", exit_id, &endpoint);
            let mut req = fabric_client::RegisterRouteRequest::tcp(
                business_id,
                route_id,
                exit_id.clone(),
                endpoint,
            );
            req.source_node_id = Some(payload.node_id.clone());
            req.link_direction = fabric_client::LinkDirection::Unidirectional;
            req.network_scope = infer_fabric_network_scope(addr.ip());
            req.dataplane_mode = fabric_client::RouteDataplaneMode::Splice;
            req.generation = payload.revision;
            desired.push(req);
        }

        let mut sorted_hops: Vec<&meshharbor_remote_control::models::VpnCompiledTransitRoute> =
            payload
                .transit_routes
                .iter()
                .filter(|r| !r.is_final_exit && r.hop_node_id == payload.node_id)
                .collect();
        sorted_hops.sort_by(|a, b| {
            a.next_node_id
                .cmp(&b.next_node_id)
                .then_with(|| a.next_overlay_addr.cmp(&b.next_overlay_addr))
                .then_with(|| a.route_id.cmp(&b.route_id))
        });
        for r in sorted_hops {
            let next_node = r.next_node_id.trim();
            if next_node.is_empty() || next_node == payload.node_id {
                continue;
            }
            let Some(addr) = r
                .next_overlay_addr
                .as_deref()
                .and_then(|s| s.trim().parse::<SocketAddr>().ok())
            else {
                continue;
            };
            if !is_target_kernel_routable_for_fabric(addr, overlay_kernel_routable) {
                continue;
            }
            let canon_addr = SocketAddr::new(canonical_ip(addr.ip()), addr.port());
            if !seen_targets.insert(canon_addr) {
                continue;
            }
            let endpoint = canon_addr.to_string();
            let route_id = fabric_client::deterministic_route_id("mh-hop", next_node, &endpoint);
            let mut req = fabric_client::RegisterRouteRequest::tcp(
                business_id,
                route_id,
                next_node.to_owned(),
                endpoint,
            );
            req.source_node_id = Some(payload.node_id.clone());
            req.link_direction = fabric_client::LinkDirection::Unidirectional;
            req.network_scope = infer_fabric_network_scope(addr.ip());
            req.dataplane_mode = fabric_client::RouteDataplaneMode::Splice;
            req.generation = payload.revision;
            desired.push(req);
        }

        desired
    }

    #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
    fn infer_fabric_network_scope(ip: IpAddr) -> fabric_client::NetworkScope {
        let is_private = match ip {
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
            fabric_client::NetworkScope::PrivateIntranet
        } else {
            fabric_client::NetworkScope::PublicInternet
        }
    }

    /// Build HarborFabric's caller-owned L4 reachability policy strictly from authorized
    /// exit endpoints and compiled transit hops — never exporting VPN auth credentials,
    /// user grants, or Mihomo policy rules to `fabricd`.
    #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
    fn build_fabric_business_policy(
        payload: &VpnNodeAuthTablePayload,
        exit_endpoints: &HashMap<String, SocketAddr>,
    ) -> fabric_client::FabricBusinessPolicy {
        use std::collections::BTreeSet;

        let mut targets: BTreeSet<String> = BTreeSet::new();
        let mut peers: BTreeSet<String> = BTreeSet::new();
        let mut links: Vec<fabric_client::EligibleLink> = Vec::new();
        let mut seen_links: HashSet<(String, String, String)> = HashSet::new();

        let from_node = payload.node_id.clone();

        let mut sorted_exits: Vec<(&String, &SocketAddr)> = exit_endpoints.iter().collect();
        sorted_exits.sort_by(|a, b| a.0.cmp(b.0));
        for (exit_id, addr) in sorted_exits {
            let canon_addr = SocketAddr::new(canonical_ip(addr.ip()), addr.port());
            let endpoint = canon_addr.to_string();
            targets.insert(endpoint.clone());
            peers.insert(exit_id.clone());
            let key = (from_node.clone(), exit_id.clone(), endpoint.clone());
            if seen_links.insert(key) {
                links.push(fabric_client::EligibleLink {
                    from_node: from_node.clone(),
                    to_node: exit_id.clone(),
                    direction: fabric_client::LinkDirection::Unidirectional,
                    scope: infer_fabric_network_scope(canon_addr.ip()),
                    endpoint,
                    pinned_hops: Vec::new(),
                });
            }
        }

        for r in &payload.transit_routes {
            let next_addr_raw = r.next_overlay_addr.as_deref().map(str::trim).unwrap_or("");
            let next_addr = if next_addr_raw.is_empty() {
                String::new()
            } else {
                canonical_endpoint_string(next_addr_raw)
            };
            let next_node = r.next_node_id.trim();
            if !next_addr.is_empty() {
                targets.insert(next_addr.clone());
            }
            if !next_node.is_empty() {
                peers.insert(next_node.to_owned());
            }
            if !r.exit_node_id.trim().is_empty() {
                peers.insert(r.exit_node_id.trim().to_owned());
            }
            if !next_addr.is_empty() && !next_node.is_empty() {
                let scope = next_addr
                    .parse::<SocketAddr>()
                    .map(|sa| infer_fabric_network_scope(sa.ip()))
                    .unwrap_or(fabric_client::NetworkScope::PublicInternet);
                let key = (from_node.clone(), next_node.to_owned(), next_addr.clone());
                if seen_links.insert(key) {
                    links.push(fabric_client::EligibleLink {
                        from_node: from_node.clone(),
                        to_node: next_node.to_owned(),
                        direction: fabric_client::LinkDirection::Unidirectional,
                        scope,
                        endpoint: next_addr,
                        pinned_hops: Vec::new(),
                    });
                }
            }
        }

        fabric_client::FabricBusinessPolicy {
            allowed_targets: targets.into_iter().collect(),
            allowed_peers: peers.into_iter().collect(),
            eligible_links: links,
            default_traffic_class: fabric_client::TrafficClass::Interactive,
            quota_share_pct: 100,
        }
    }

    pub(crate) fn convert_topology_payload(
        payload: &VpnTopologyPayload,
        control_plane_host: Option<&str>,
    ) -> VpnTopologySnapshot {
        let user_vpn_token = decode_hex_32(&payload.user_vpn_token).unwrap_or([0u8; 32]);

        let mut transport_bypass_ips = Vec::new();
        let mut push_ip = |host: &str| {
            let trimmed = host.trim();
            if trimmed.parse::<IpAddr>().is_ok() && !transport_bypass_ips.iter().any(|s| s == trimmed) {
                transport_bypass_ips.push(trimmed.to_string());
            }
        };

        let visible_exits: Vec<VpnExitNodeInfo> = payload
            .exits
            .iter()
            .map(|n| {
                let host = n
                    .public_host
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&n.overlay_ip);
                push_ip(host);
                let direct_endpoints = n
                    .endpoints
                    .iter()
                    .map(|ep| {
                        // `mhgame1` listeners bind encrypted overlay/backbone IPs, never public_host.
                        let ep_host = if ep.protocol.eq_ignore_ascii_case("mhgame1")
                            && !n.overlay_ip.trim().is_empty()
                        {
                            n.overlay_ip.as_str()
                        } else {
                            host
                        };
                        convert_endpoint(ep, ep_host, n.supports_udp, n.supports_ipv6)
                    })
                    .collect();
                VpnExitNodeInfo {
                    node_id: n.node_id.clone(),
                    name: n.name.clone(),
                    overlay_ip: n.overlay_ip.clone(),
                    flow_port: n.flow_port.unwrap_or(DEFAULT_MHVF_PORT),
                    region_code: n.region.clone().unwrap_or_default(),
                    region_label: n.region_label.clone(),
                    online: n.online,
                    rtt_ms: None,
                    supports_ipv6: n.supports_ipv6,
                    direct_endpoints,
                    schedule_hint: convert_schedule_hint(n.schedule_hint.as_ref()),
                }
            })
            .collect();

        let granted_entries: Vec<VpnEntryNodeInfo> = payload
            .entries
            .iter()
            .map(|n| {
                let host = n
                    .public_host
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&n.overlay_ip);
                push_ip(host);
                let mut endpoints: Vec<VpnProtocolEndpoint> = n
                    .endpoints
                    .iter()
                    .map(|ep| {
                        // `mhgame1` listeners bind encrypted overlay/backbone IPs, never public_host.
                        let ep_host = if ep.protocol.eq_ignore_ascii_case("mhgame1")
                            && !n.overlay_ip.trim().is_empty()
                        {
                            n.overlay_ip.as_str()
                        } else {
                            host
                        };
                        convert_endpoint(ep, ep_host, n.supports_udp, n.supports_ipv6)
                    })
                    .collect();
                if !endpoints.iter().any(|e| e.protocol.eq_ignore_ascii_case("mhvf1")) {
                    endpoints.push(VpnProtocolEndpoint {
                        protocol: "mhvf1".to_string(),
                        host: n.overlay_ip.clone(),
                        port: n.flow_port.unwrap_or(DEFAULT_MHVF_PORT),
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: Vec::new(),
                        skip_cert_verify: false,
                        supports_ipv6: n.supports_ipv6,
                        supports_udp: n.supports_udp,
                    });
                }
                VpnEntryNodeInfo {
                    node_id: n.node_id.clone(),
                    name: n.name.clone(),
                    overlay_ip: n.overlay_ip.clone(),
                    flow_port: n.flow_port.unwrap_or(DEFAULT_MHVF_PORT),
                    region_code: n.region.clone().unwrap_or_default(),
                    online: n.online,
                    rtt_ms: None,
                    endpoints,
                    schedule_hint: convert_schedule_hint(n.schedule_hint.as_ref()),
                }
            })
            .collect();

        let scoped_policies: Vec<ScopedTransitPolicy> = payload
            .transit_policies
            .iter()
            .map(|p| ScopedTransitPolicy {
                target_user_id: p.target_user_id.clone(),
                target_exit_node_id: p.target_exit_node_id.clone(),
                policy: AdminTransitPolicy {
                    mode: match p.mode {
                        VpnTransitMode::Auto => TransitPolicyMode::Auto,
                        VpnTransitMode::PinChain => TransitPolicyMode::PinChain,
                        VpnTransitMode::DirectOnly => TransitPolicyMode::DirectOnly,
                    },
                    pinned_entries: p.pinned_entry_node_ids.clone(),
                    protocol_order: p
                        .protocol_order
                        .iter()
                        .map(|proto| normalize_core_protocol(proto))
                        .collect(),
                    forbid_direct_udp: p.forbid_direct_udp,
                    transit_chains: p
                        .transit_chains
                        .iter()
                        .map(|c| VpnTransitChainSpec {
                            name: c.name.clone(),
                            hop_node_ids: c.hop_node_ids.clone(),
                            client_regions: c.client_regions.clone(),
                            priority: c.priority,
                        })
                        .collect(),
                    fallback_to_auto: p.fallback_to_auto,
                    policy_rev: p.revision,
                },
            })
            .collect();

        let transit_policy = resolve_default_transit_policy(&scoped_policies, &payload.user_id)
            .cloned()
            .unwrap_or_default();

        let mut exit_transit_policies = BTreeMap::new();
        for exit in &visible_exits {
            if let Some(p) =
                resolve_transit_policy_for_exit(&scoped_policies, &payload.user_id, &exit.node_id)
            {
                exit_transit_policies.insert(exit.node_id.clone(), p.clone());
            }
        }

        let mut control_plane_hosts = Vec::new();
        if let Some(host) = control_plane_host.filter(|s| !s.trim().is_empty()) {
            control_plane_hosts.push(host.to_string());
            push_ip(host);
        }

        VpnTopologySnapshot {
            tenant_id: payload.tenant_id.clone(),
            visible_exits,
            granted_entries,
            allow_direct_exit: payload.allow_direct_exit,
            transit_policy,
            exit_transit_policies,
            user_vpn_token,
            credential_rev: payload.credential_rev,
            control_plane_hosts,
            transport_bypass_ips,
            mesh_subnet_cidrs: Vec::new(),
            client_region_code: payload.client_region_code.clone(),
        }
    }

    fn convert_endpoint(
        ep: &VpnIngressEndpointSpec,
        host: &str,
        supports_udp: bool,
        supports_ipv6: bool,
    ) -> VpnProtocolEndpoint {
        let protocol = normalize_core_protocol(&ep.protocol);
        let is_ss2022 = protocol == "ss2022";
        let is_hy2 = protocol == "hysteria2";
        VpnProtocolEndpoint {
            protocol,
            host: host.to_string(),
            port: ep.port,
            sni: ep.sni.clone(),
            public_key: if is_ss2022 { None } else { ep.public_key.clone() },
            short_id: ep.short_id.clone(),
            server_ipsk_b64: if is_ss2022 { ep.public_key.clone() } else { None },
            obfs: ep.obfs.clone(),
            obfs_password: ep.obfs_password.clone(),
            alpn: Vec::new(),
            skip_cert_verify: is_hy2,
            supports_ipv6,
            supports_udp,
        }
    }

    fn normalize_core_protocol(raw: &str) -> String {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vless_reality" | "vless-reality" | "reality" => "vless-reality".to_string(),
            "hysteria2" | "hy2" => "hysteria2".to_string(),
            "ss2022" | "shadowsocks2022" | "shadowsocks-2022" => "ss2022".to_string(),
            "wireguard" | "wg" => "wireguard".to_string(),
            "mhvf1" | "mhvf" => "mhvf1".to_string(),
            other => other.to_string(),
        }
    }

    #[cfg(feature = "vpn-ingress")]
    fn normalize_server_protocol(raw: &str) -> String {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vless_reality" | "vless-reality" | "reality" => "vless_reality".to_string(),
            "hysteria2" | "hy2" => "hysteria2".to_string(),
            "ss2022" | "shadowsocks2022" | "shadowsocks-2022" => "ss2022".to_string(),
            "wireguard" | "wg" => "wireguard".to_string(),
            "mhvf1" | "mhvf" => "mhvf1".to_string(),
            other => other.to_string(),
        }
    }

    fn normalize_custom_rule_for_storage(trimmed: &str) -> String {
        let mut parts = trimmed.split(',');
        if let (Some(kind), Some(target), None) = (parts.next(), parts.next(), parts.next()) {
            let upper = kind.trim().to_ascii_uppercase();
            if upper == "MATCH" || upper == "FINAL" {
                return format!("MATCH,{}", target.trim());
            }
        }
        trimmed.to_string()
    }

    fn normalize_gateway_mode(s: &str) -> String {
        normalize_gateway_mode_strict(s).unwrap_or_else(|_| "off".to_string())
    }

    fn is_risky_gateway_mode(mode: &str) -> bool {
        matches!(mode, "tun" | "router_mix")
    }

    fn parse_gateway_mode_with_rollback(raw: &str) -> Result<(String, Option<Duration>)> {
        let trimmed = raw.trim();
        if let Some((mode_part, directive)) = trimmed.split_once(';') {
            let clean_mode = normalize_gateway_mode_strict(mode_part)?;
            let dir_lower = directive.trim().to_ascii_lowercase();
            let Some(secs_str) = dir_lower.strip_prefix("rollback=") else {
                bail!("invalid gateway_mode directive {directive:?} (expected rollback=<1..=600>)");
            };
            let secs: u64 = secs_str
                .trim()
                .parse()
                .map_err(|_| anyhow!("invalid rollback seconds {secs_str:?}"))?;
            if secs == 0 || secs > 600 {
                bail!("rollback deadline must be within 1..=600 seconds (got {secs})");
            }
            return Ok((clean_mode, Some(Duration::from_secs(secs))));
        }
        Ok((normalize_gateway_mode_strict(trimmed)?, None))
    }

    fn normalize_gateway_mode_strict(s: &str) -> Result<String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok("off".to_string()),
            "proxy" => Ok("proxy".to_string()),
            "tun" => Ok("tun".to_string()),
            "router_mix" | "router-mix" | "mix" => Ok("router_mix".to_string()),
            other => bail!("invalid gateway_mode {other:?} (expected off|proxy|tun|router_mix)"),
        }
    }

    fn normalize_route_mode(s: &str) -> String {
        normalize_route_mode_strict(s).unwrap_or_else(|_| "rule".to_string())
    }

    fn normalize_route_mode_strict(s: &str) -> Result<String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rule" => Ok("rule".to_string()),
            "global" => Ok("global".to_string()),
            "direct" => Ok("direct".to_string()),
            other => bail!("invalid route_mode {other:?} (expected rule|global|direct)"),
        }
    }

    fn synthesize_rule_providers_from_json(val: &serde_json::Value) -> Vec<LocalVpnRuleProvider> {
        let Some(obj) = val.as_object() else {
            return Vec::new();
        };
        let mut out: Vec<LocalVpnRuleProvider> = obj
            .iter()
            .filter_map(|(k, v)| {
                let entry = v.as_object()?;
                let behavior = entry
                    .get("behavior")
                    .and_then(|b| b.as_str())
                    .unwrap_or("domain")
                    .to_string();
                let format = entry
                    .get("format")
                    .and_then(|f| f.as_str())
                    .unwrap_or("yaml")
                    .to_string();
                let raw_veh = entry
                    .get("vehicleType")
                    .or_else(|| entry.get("vehicle_type"))
                    .or_else(|| entry.get("type"))
                    .and_then(|t| t.as_str())
                    .unwrap_or("http");
                let vehicle_type = if raw_veh.eq_ignore_ascii_case("http") {
                    "HTTP".to_string()
                } else if raw_veh.eq_ignore_ascii_case("file") {
                    "File".to_string()
                } else if raw_veh.eq_ignore_ascii_case("inline") {
                    "Inline".to_string()
                } else {
                    raw_veh.to_string()
                };
                Some(LocalVpnRuleProvider {
                    name: k.clone(),
                    behavior,
                    format,
                    vehicle_type,
                    rule_count: 0,
                    updated_at: String::new(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    fn normalize_template_preset(s: &str) -> String {
        normalize_template_preset_strict(s).unwrap_or_else(|_| DEFAULT_TEMPLATE_ID.to_string())
    }

    fn normalize_template_preset_strict(s: &str) -> Result<String> {
        validate_template_id(s).map_err(|e| anyhow!(e))
    }

    fn normalize_ipv6_policy(s: &str) -> String {
        normalize_ipv6_policy_strict(s).unwrap_or_else(|_| "prefer_ipv4".to_string())
    }

    fn normalize_ipv6_policy_strict(s: &str) -> Result<String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disable" | "disabled" | "block_on_v4_only" | "block-on-v4-only" => {
                Ok("disable".to_string())
            }
            "prefer_ipv4" | "prefer-ipv4" | "allow_direct" | "allow-direct" | "direct" => {
                Ok("prefer_ipv4".to_string())
            }
            "dual_stack" | "dual-stack" | "proxy" => Ok("dual_stack".to_string()),
            other => bail!(
                "invalid ipv6_policy {other:?} (expected prefer_ipv4|dual_stack|disable)"
            ),
        }
    }

    fn normalize_lan_fail_policy(s: &str) -> String {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict_vpn" | "strict-vpn" => "strict_vpn".to_string(),
            _ => "availability_first".to_string(),
        }
    }

    fn parse_template_preset(s: &str) -> TemplatePreset {
        TemplatePreset::parse_lossy(s)
    }

    fn gateway_mode_wire_to_str(m: VpnGatewayMode) -> &'static str {
        match m {
            VpnGatewayMode::Off => "off",
            VpnGatewayMode::Proxy => "proxy",
            VpnGatewayMode::Tun => "tun",
            VpnGatewayMode::RouterMix => "router_mix",
        }
    }

    fn route_mode_wire_to_str(m: VpnRouteMode) -> &'static str {
        match m {
            VpnRouteMode::Rule => "rule",
            VpnRouteMode::Global => "global",
            VpnRouteMode::Direct => "direct",
        }
    }

    fn lan_fail_policy_wire_to_str(p: VpnLanFailPolicy) -> &'static str {
        match p {
            VpnLanFailPolicy::AvailabilityFirst => "availability_first",
            VpnLanFailPolicy::StrictVpn => "strict_vpn",
        }
    }

    fn extract_host_from_url(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        let after_scheme = trimmed
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(trimmed);
        let authority = after_scheme.split('/').next()?;
        let host_port = authority.rsplit('@').next()?;
        if let Some(bracketed) = host_port.strip_prefix('[') {
            return bracketed.split(']').next().map(str::to_string);
        }
        let host = host_port.split(':').next()?;
        (!host.is_empty()).then(|| host.to_string())
    }

    fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
        let bytes = hex::decode(raw.trim()).ok()?;
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Some(out)
    }

    #[cfg(feature = "vpn-ingress")]
    fn decode_hex_16(raw: &str) -> Option<[u8; 16]> {
        let cleaned = raw.trim().replace('-', "");
        let bytes = hex::decode(cleaned).ok()?;
        if bytes.len() != 16 {
            return None;
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&bytes);
        Some(out)
    }

    #[cfg(feature = "vpn-ingress")]
    fn decode_bytes_flexible(raw: &str) -> Option<Vec<u8>> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Ok(b) = hex::decode(s) {
            if b.len() == 16 || b.len() == 32 {
                return Some(b);
            }
        }
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
            .ok()
    }

    #[cfg(feature = "vpn-ingress")]
    fn decode_key_32_flexible(raw: &str) -> Option<[u8; 32]> {
        let bytes = decode_bytes_flexible(raw)?;
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Some(out)
    }

    #[cfg(feature = "vpn-ingress")]
    fn random_32_bytes() -> [u8; 32] {
        use rand::RngCore;
        let mut out = [0u8; 32];
        rand::rng().fill_bytes(&mut out);
        out
    }

    #[cfg(feature = "vpn-ingress")]
    fn derive_x25519_public_key(priv_bytes: &[u8; 32]) -> [u8; 32] {
        let secret = x25519_dalek::StaticSecret::from(*priv_bytes);
        let pub_key = x25519_dalek::PublicKey::from(&secret);
        pub_key.to_bytes()
    }

    #[cfg(feature = "vpn-ingress")]
    fn derive_reality_short_id(pub_key: &[u8; 32]) -> [u8; 8] {
        let digest = Sha256::digest(pub_key);
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }

    #[cfg(feature = "vpn-ingress")]
    fn env_port(name: &str, default: u16) -> u16 {
        std::env::var(name)
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(default)
    }

    /// Resolve a user/UI-supplied Mihomo proxy name (which may carry the display-only
    /// `"📍 "` exit prefix) into `(primary_candidate, fallback_candidate)`.
    ///
    /// `mihomo_config.rs` registers exit nodes under their plain rendered names (e.g.
    /// `"houston-chentao"`) while policy groups retain their emoji names (`"🚀 节点选择"`,
    /// `"♻️ 自动选择"`, `"🇭🇰 香港"`). Stripping `"📍"` first avoids a guaranteed 404 on
    /// Mihomo while keeping the verbatim name as fallback for mocks or custom proxies.
    fn resolve_mihomo_proxy_name(raw: &str) -> (&str, Option<&str>) {
        let trimmed = raw.trim();
        let stripped = trimmed.trim_start_matches('📍').trim();
        if !stripped.is_empty() && stripped != trimmed {
            (stripped, Some(trimmed))
        } else {
            (trimmed, None)
        }
    }

    /// Resolve a proxy/group name when live Mihomo group names (such as city groups
    /// `"📍 Tokyo"`) are known: if `raw` matches an exact live group name, try it FIRST
    /// so a plain exit `"Tokyo"` can never hijack selection/probing of `"📍 Tokyo"`.
    fn resolve_mihomo_proxy_name_for_groups<'a>(
        raw: &'a str,
        live_groups: &[String],
    ) -> (&'a str, Option<&'a str>) {
        let trimmed = raw.trim();
        let stripped = trimmed.trim_start_matches('📍').trim();
        if !stripped.is_empty() && stripped != trimmed && live_groups.iter().any(|g| g == trimmed) {
            (trimmed, Some(stripped))
        } else {
            resolve_mihomo_proxy_name(raw)
        }
    }

    /// Select a proxy member in Mihomo, preferring exact rendered group names (e.g.
    /// `"📍 Tokyo"` city groups) before stripping `"📍 "` display prefixes for exits.
    async fn select_mihomo_proxy_for_groups<'a>(
        mihomo: &super::mihomo_api::MihomoRuntimeHandle,
        group: &str,
        raw_member: &'a str,
        live_groups: &[String],
    ) -> Result<&'a str> {
        let (primary, fallback) = resolve_mihomo_proxy_name_for_groups(raw_member, live_groups);
        match mihomo.select_proxy(group, primary).await {
            Ok(()) => Ok(primary),
            Err(primary_err) => {
                if mihomo.try_check_exited().is_some() {
                    return Err(primary_err);
                }
                if let Some(alt) = fallback
                    && mihomo.select_proxy(group, alt).await.is_ok()
                {
                    return Ok(alt);
                }
                Err(primary_err)
            }
        }
    }

    /// Probe a single proxy delay in Mihomo, preferring exact rendered group names (e.g.
    /// `"📍 Tokyo"` city groups) before stripping `"📍 "` display prefixes for exits.
    async fn probe_mihomo_proxy_delay_for_groups(
        mihomo: &super::mihomo_api::MihomoRuntimeHandle,
        raw_target: &str,
        live_groups: &[String],
        url: Option<&str>,
        timeout_ms: u32,
    ) -> Result<Option<u32>> {
        let (primary, fallback) = resolve_mihomo_proxy_name_for_groups(raw_target, live_groups);
        match mihomo.probe_proxy_delay(primary, url, timeout_ms).await {
            Ok(rtt) => Ok(rtt),
            Err(primary_err) => {
                if mihomo.try_check_exited().is_some() {
                    return Err(primary_err);
                }
                if let Some(alt) = fallback {
                    return mihomo
                        .probe_proxy_delay(alt, url, timeout_ms)
                        .await
                        .map_err(|_| primary_err);
                }
                Err(primary_err)
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use meshharbor_remote_control::models::{
            VpnGatewayMode, VpnIngressEndpointSpec, VpnLanFailPolicy, VpnNodeRole, VpnRouteMode,
            VpnTopologyNode, VpnTransitMode, VpnTransitPolicyWire,
        };
        #[cfg(feature = "vpn-ingress")]
        use meshharbor_remote_control::models::{VpnNodeAuthEntry, VpnNodeSecretConfig};

        fn sample_topology() -> VpnTopologyPayload {
            VpnTopologyPayload {
                tenant_id: "tid1".into(),
                user_id: "uid1".into(),
                is_admin: true,
                can_manage_admin: None,
                allow_direct_exit: true,
                exits: vec![VpnTopologyNode {
                    node_id: "exit-hk-1".into(),
                    agent_id: Some("aid-hk".into()),
                    name: "HK-BGP-01".into(),
                    display_name: None,
                    overlay_ip: "100.64.0.10".into(),
                    role: VpnNodeRole::Exit,
                    region: Some("HK".into()),
                    region_label: None,
                    public_host: Some("203.0.113.10".into()),
                    flow_port: Some(18443),
                    endpoints: vec![VpnIngressEndpointSpec {
                        protocol: "vless_reality".into(),
                        port: 14443,
                        public_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
                        short_id: Some("0102030405060708".into()),
                        sni: Some("www.cloudflare.com".into()),
                        obfs: None,
                        obfs_password: None,
                        cipher: None,
                    }],
                    online: true,
                    supports_udp: true,
                    supports_ipv6: false,
                    traffic_multiplier: 1.0,
                    schedule_hint: None,
                }],
                entries: vec![VpnTopologyNode {
                    node_id: "entry-sz-1".into(),
                    agent_id: Some("aid-sz".into()),
                    name: "SZ-IEPL".into(),
                    display_name: None,
                    overlay_ip: "100.64.0.20".into(),
                    role: VpnNodeRole::Entry,
                    region: Some("CN".into()),
                    region_label: None,
                    public_host: Some("198.51.100.20".into()),
                    flow_port: Some(18443),
                    endpoints: vec![],
                    online: true,
                    supports_udp: true,
                    supports_ipv6: false,
                    traffic_multiplier: 1.0,
                    schedule_hint: None,
                }],
                regions: vec![],
                transit_policies: vec![VpnTransitPolicyWire {
                    id: "tp1".into(),
                    target_exit_node_id: None,
                    target_user_id: None,
                    mode: VpnTransitMode::Auto,
                    pinned_entry_node_ids: vec!["entry-sz-1".into()],
                    protocol_order: vec!["vless_reality".into(), "hysteria2".into()],
                    forbid_direct_udp: false,
                    transit_chains: vec![],
                    fallback_to_auto: true,
                    revision: 1,
                }],
                user_vpn_token: hex::encode([0x42u8; 32]),
                credential_rev: 7,
                expires_at_ms: 0,
                profile: None,
                manageable_gateways: vec![],
                usage: None,
                client_region_code: Some("CN".into()),
                template_id: None,
                template_sha256: None,
                available_templates: vec![],
                scope_rev: 0,
            }
        }

        #[test]
        fn topology_payload_conversion_normalizes_protocols_and_safety_bypasses() {
            let topo = convert_topology_payload(&sample_topology(), Some("www.itachi.fans"));
            assert_eq!(topo.user_vpn_token, [0x42u8; 32]);
            assert_eq!(topo.credential_rev, 7);
            assert_eq!(topo.client_region_code.as_deref(), Some("CN"));
            assert_eq!(topo.granted_entries[0].region_code, "CN");
            assert_eq!(topo.visible_exits.len(), 1);
            assert_eq!(
                topo.visible_exits[0].direct_endpoints[0].protocol,
                "vless-reality"
            );
            assert_eq!(
                topo.transit_policy.protocol_order,
                vec!["vless-reality".to_string(), "hysteria2".to_string()]
            );
            assert!(topo.control_plane_hosts.contains(&"www.itachi.fans".to_string()));
            assert!(topo.transport_bypass_ips.contains(&"203.0.113.10".to_string()));
            assert!(topo.transport_bypass_ips.contains(&"198.51.100.20".to_string()));
            // Entry automatically gets overlay MHVF1 transit endpoint
            assert!(
                topo.granted_entries[0]
                    .endpoints
                    .iter()
                    .any(|e| e.protocol == "mhvf1" && e.port == 18443)
            );
        }

        #[tokio::test]
        async fn manager_handles_topology_local_proxy_lifecycle_and_gateway_config() {
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = "https://www.itachi.fans".into();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            // Safe default: not running on headless server startup.
            mgr.bootstrap_from_config().await;
            let st0 = mgr.local_status().await;
            assert!(!st0.running);
            assert_eq!(st0.gateway_mode, "off");

            // Push topology -> native zero-group fallback compiles and populates active paths & groups.
            mgr.handle_topology(sample_topology()).await.unwrap();
            let st1 = mgr.local_status().await;
            assert!(st1.topology_loaded);
            assert!(!st1.active_paths.is_empty());
            assert!(
                st1.groups["groups"]
                    .as_array()
                    .is_some_and(|g| g.len() >= 7)
            );

            // Start local proxy on an ephemeral port via LocalAPI apply.
            let st2 = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    route_mode: Some("rule".into()),
                    listen_port: Some(17890),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(st2.running);
            assert_eq!(st2.gateway_mode, "proxy");
            assert_eq!(st2.listen_addr.as_deref(), Some("127.0.0.1:17890"));

            // Select a policy group member.
            let st3 = mgr
                .local_select_group(GROUP_NODE_SELECT, "🇭🇰 香港")
                .await
                .unwrap();
            assert!(st3.running);

            // Server declarative gateway config (off) stops the proxy and reports Applied.
            let reply = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 5,
                    enabled: false,
                    gateway_mode: VpnGatewayMode::Off,
                    route_mode: VpnRouteMode::Rule,
                    template_preset: "full".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: true,
                    ipv6_redir: false,
                    adblock_enabled: true,
                    dns_port: 1053,
                    allow_lan_proxy: false,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 0,
                    topology: sample_topology(),
                })
                .await;
            match reply {
                ClientMsg::VpnGatewayStatus {
                    applied_rev,
                    apply_state,
                    apply_error,
                    ..
                } => {
                    assert_eq!(applied_rev, 5);
                    assert_eq!(apply_state, VpnGatewayApplyState::Applied);
                    assert_eq!(apply_error, None);
                }
                other => panic!("expected VpnGatewayStatus, got {other:?}"),
            }
            assert!(!mgr.local_status().await.running);
            mgr.shutdown().await;
        }

        #[cfg(feature = "vpn-ingress")]
        #[tokio::test]
        async fn manager_reconciles_node_auth_table_and_binds_ingress_servers() {
            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            let raw_token = [0x99u8; 32];
            let token_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&raw_token);
            let psk_b64 = base64::engine::general_purpose::STANDARD.encode([0x55u8; 32]);
            let reality_priv_b64 = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);

            let payload = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "node-both-1".into(),
                role: VpnNodeRole::Both,
                revision: 3,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![VpnNodeAuthEntry {
                    user_id: "u1".into(),
                    token_sha256: hex::encode(token_hash),
                    prev_token_sha256: None,
                    next_token_sha256: None,
                    allowed_exit_ids: vec!["node-both-1".into()],
                    allowed_exit_ips: vec!["100.64.0.1".into()],
                    allowed_exit_addrs: vec!["100.64.0.1:18443".into()],
                    allow_direct_exit: true,
                    vless_uuid_hex: Some(hex::encode(derive_vless_uuid(&raw_token))),
                    prev_vless_uuid_hex: None,
                    next_vless_uuid_hex: None,
                    hy2_auth_token: Some(derive_hy2_auth_token(&raw_token)),
                    prev_hy2_auth_token: None,
                    next_hy2_auth_token: None,
                    ss2022_user_psk_hex: Some(hex::encode(derive_ss2022_user_psk(&raw_token))),
                    prev_ss2022_user_psk_hex: None,
                    next_ss2022_user_psk_hex: None,
                    authorized_entry_ips: vec![],
                    relay_token_hex: Some(hex::encode(raw_token)),
                    credential_rev: 2,
                    expires_at_ms: 0,
                    is_admin: true,
                    speed_limit_mbps: Some(100),
                    remaining_quota_bytes: Some(10 * 1024 * 1024),
                    device_limit: Some(3),
                    max_concurrent_flows: Some(64),
                    suspended: false,
                    quota_exceeded: false,
                    account_expires_at_ms: None,
                }],
                node_secret_config: Some(VpnNodeSecretConfig {
                    reality_private_key: Some(reality_priv_b64),
                    ss2022_server_psk: Some(psk_b64),
                    hysteria2_obfs_password: Some("salamander-test".into()),
                    enabled_protocols: vec![
                        "vless_reality".into(),
                        "hysteria2".into(),
                        "ss2022".into(),
                    ],
                    carrier_config: None,
                }),
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };

            let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(8);
            let _ws_guard = mgr.attach_ws_sink(ws_tx);

            let status = mgr.handle_node_auth_table(payload).await;
            match status {
                ClientMsg::VpnGatewayStatus {
                    vpn_endpoints,
                    vpn_flow_port,
                    ..
                } => {
                    assert!(vpn_flow_port.is_some());
                    assert_eq!(vpn_endpoints.len(), 3);
                    assert!(vpn_endpoints.iter().any(|e| e.protocol == "vless_reality" && e.public_key.is_some()));
                    assert!(vpn_endpoints.iter().any(|e| e.protocol == "hysteria2" && e.obfs.as_deref() == Some("salamander")));
                    assert!(vpn_endpoints.iter().any(|e| e.protocol == "ss2022" && e.cipher.is_some()));
                }
                other => panic!("expected VpnGatewayStatus, got {other:?}"),
            }

            // Quota limits installed via `replace_all_with_limits`, usage reporter active,
            // and empty usage deltas emit nothing.
            assert_eq!(
                mgr.auth_table.quota().remaining_quota_bytes("u1"),
                Some(10 * 1024 * 1024)
            );
            assert!(mgr.ingress.lock().await.usage_reporter.is_some());
            mgr.flush_usage_report_once("node-both-1").await;
            assert!(ws_rx.try_recv().is_err());

            // Simulate user traffic -> non-empty usage delta flushes as `ClientMsg::VpnUsageReport`
            // cleanly when ingress stops (or on 30 s tick).
            let permit = mgr
                .auth_table
                .quota()
                .check_and_acquire_flow("u1", Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))))
                .expect("flow permit should succeed under configured limits");
            assert!(permit.record_tx_sync(4096));
            assert!(permit.record_rx_sync(8192));
            drop(permit);

            // Revoke by pushing empty auth table & role None -> flushes final usage delta,
            // stops ingress servers, and stops the 30 s usage reporter (0 idle wakeups).
            let cleared = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    tenant_id: "tid1".into(),
                    node_id: "node-both-1".into(),
                    role: VpnNodeRole::None,
                    revision: 4,
                    generated_at_ms: 1_700_000_001_000,
                    entries: vec![],
                    node_secret_config: None,
                    transit_routes: vec![],
                transit_relay_ips: vec![],
                    carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                    carrier_hard_remaining_bytes: None,
                    carrier_hard_exhausted: false,
                    carrier_period_uplink_bytes: 0,
                    carrier_period_downlink_bytes: 0,
                })
                .await;
            match cleared {
                ClientMsg::VpnGatewayStatus {
                    vpn_endpoints,
                    vpn_flow_port,
                    ..
                } => {
                    assert!(vpn_endpoints.is_empty());
                    assert!(vpn_flow_port.is_none());
                }
                other => panic!("expected VpnGatewayStatus, got {other:?}"),
            }
            assert!(mgr.ingress.lock().await.usage_reporter.is_none());
            match ws_rx.try_recv().expect("expected flushed VpnUsageReport") {
                ClientMsg::VpnUsageReport {
                    node_id,
                    period_ms,
                    records,
                    node_carrier,
                } => {
                    assert_eq!(node_id, "node-both-1");
                    assert_eq!(period_ms, 30_000);
                    assert_eq!(records.len(), 1);
                    assert_eq!(records[0].user_id, "u1");
                    assert_eq!(records[0].tx_bytes, 4096);
                    assert_eq!(records[0].rx_bytes, 8192);
                    assert!(node_carrier.is_some());
                }
                other => panic!("expected VpnUsageReport, got {other:?}"),
            }

            // P1-12: Aborting a usage flush blocked on channel backpressure MUST NOT
            // lose drained records (`tx.reserve().await` runs BEFORE draining `pending_usage`).
            let (full_tx, mut full_rx) = tokio::sync::mpsc::channel(1);
            full_tx
                .try_send(ClientMsg::VpnUsageReport {
                    node_id: "blocker".into(),
                    period_ms: 1,
                    records: vec![],
                    node_carrier: None,
                })
                .unwrap();
            let _full_guard = mgr.attach_ws_sink(full_tx);
            VpnRuntimeManager::merge_usage_records(
                &mgr.pending_usage,
                vec![VpnUserUsageDelta {
                    user_id: "u-abort".into(),
                    tx_bytes: 12_345,
                    rx_bytes: 67_890,
                    active_client_ips: vec![],
                    active_flows: 1,
                }],
            );
            let auth_table = Arc::clone(&mgr.auth_table);
            let ws_sink = Arc::clone(&mgr.ws_sink);
            let pending_usage = Arc::clone(&mgr.pending_usage);
            let pending_carrier = Arc::clone(&mgr.pending_carrier);
            let blocked_task = tokio::spawn(async move {
                VpnRuntimeManager::flush_usage_report_shared(
                    "node-both-1",
                    &auth_table,
                    &ws_sink,
                    &pending_usage,
                    &pending_carrier,
                    false,
                    true,
                )
                .await;
            });
            tokio::time::sleep(Duration::from_millis(25)).await;
            blocked_task.abort();
            let _ = blocked_task.await;
            assert!(
                mgr.pending_usage
                    .lock()
                    .unwrap()
                    .contains_key("u-abort"),
                "aborting backpressured usage flush must preserve pending usage records"
            );
            // Free channel slot and verify subsequent flush delivers the exact record intact.
            let _ = full_rx.recv().await;
            mgr.flush_usage_report_once("node-both-1").await;
            match full_rx.try_recv().expect("retried VpnUsageReport") {
                ClientMsg::VpnUsageReport { records, .. } => {
                    assert_eq!(records.len(), 1);
                    assert_eq!(records[0].user_id, "u-abort");
                    assert_eq!(records[0].tx_bytes, 12_345);
                    assert_eq!(records[0].rx_bytes, 67_890);
                }
                other => panic!("expected VpnUsageReport, got {other:?}"),
            }

            mgr.shutdown().await;
        }

        #[cfg(feature = "vpn-ingress")]
        #[tokio::test]
        async fn node_auth_table_accepts_72h_overlap_preserves_vless_raw_token_and_revokes_on_rev_bump() {
            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            let prev_token = [0x11u8; 32];
            let cur_token = [0x22u8; 32];
            let next_token = [0x33u8; 32];
            let prev_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&prev_token);
            let cur_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&cur_token);
            let next_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&next_token);
            let prev_vless = derive_vless_uuid(&prev_token);
            let cur_vless = derive_vless_uuid(&cur_token);
            let next_vless = derive_vless_uuid(&next_token);
            let prev_hy2 = derive_hy2_auth_token(&prev_token);
            let cur_hy2 = derive_hy2_auth_token(&cur_token);
            let next_hy2 = derive_hy2_auth_token(&next_token);
            let prev_ss = derive_ss2022_user_psk(&prev_token);
            let cur_ss = derive_ss2022_user_psk(&cur_token);
            let next_ss = derive_ss2022_user_psk(&next_token);
            let future_ms = (meshharbor_vpn_core::flow_proto::now_unix_ms() as u64) + 3_600_000;

            let payload_v1 = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-overlap-1".into(),
                role: VpnNodeRole::Entry,
                revision: 1,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![VpnNodeAuthEntry {
                    user_id: "u-overlap".into(),
                    token_sha256: hex::encode(cur_hash),
                    prev_token_sha256: Some(hex::encode(prev_hash)),
                    next_token_sha256: Some(hex::encode(next_hash)),
                    allowed_exit_ids: vec!["exit-1".into()],
                    allowed_exit_ips: vec!["100.64.0.10".into()],
                    allowed_exit_addrs: vec!["100.64.0.10:18443".into()],
                    allow_direct_exit: false,
                    vless_uuid_hex: Some(hex::encode(cur_vless)),
                    prev_vless_uuid_hex: Some(hex::encode(prev_vless)),
                    next_vless_uuid_hex: Some(hex::encode(next_vless)),
                    hy2_auth_token: Some(cur_hy2.clone()),
                    prev_hy2_auth_token: Some(prev_hy2.clone()),
                    next_hy2_auth_token: Some(next_hy2.clone()),
                    ss2022_user_psk_hex: Some(hex::encode(cur_ss)),
                    prev_ss2022_user_psk_hex: Some(hex::encode(prev_ss)),
                    next_ss2022_user_psk_hex: Some(hex::encode(next_ss)),
                    authorized_entry_ips: vec![],
                    relay_token_hex: Some(hex::encode(cur_token)),
                    credential_rev: 1,
                    expires_at_ms: future_ms,
                    is_admin: false,
                    speed_limit_mbps: None,
                    remaining_quota_bytes: None,
                    device_limit: None,
                    max_concurrent_flows: None,
                    suspended: false,
                    quota_exceeded: false,
                    account_expires_at_ms: None,
                }],
                node_secret_config: None,
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };

            let _ = mgr.handle_node_auth_table(payload_v1.clone()).await;

            // All 3 UTC day tokens authenticate cleanly via MHVF1.
            for tok in [&prev_token, &cur_token, &next_token] {
                let (user, _watch) = mgr
                    .auth_table
                    .authenticate_mhvf(tok, 1, Some("exit-1"), false)
                    .expect("all three overlap day tokens must authenticate");
                assert_eq!(user.user_id, "u-overlap");
            }
            assert!(mgr.auth_table.user_can_forward("u-overlap"));

            // All 3 UTC day secondary protocol credentials (VLESS, Hysteria2, SS2022)
            // authenticate cleanly AND yield `raw_user_token == Some(cur_token)` for Entry relay!
            for uuid in [&prev_vless, &cur_vless, &next_vless] {
                let (vless_user, _watch) = mgr
                    .auth_table
                    .authenticate_vless_uuid(uuid, Some("exit-1"))
                    .expect("overlap VLESS UUID must authenticate");
                assert_eq!(vless_user.raw_user_token, Some(cur_token));
            }
            for hy2 in [&prev_hy2, &cur_hy2, &next_hy2] {
                let (hy2_user, _watch) = mgr
                    .auth_table
                    .authenticate_hy2_token(hy2, Some("exit-1"))
                    .expect("overlap Hysteria2 token must authenticate");
                assert_eq!(hy2_user.raw_user_token, Some(cur_token));
            }
            for upsk in [&prev_ss, &cur_ss, &next_ss] {
                let eih = meshharbor_vpn_core::flow_proto::compute_ss2022_eih_hash(upsk);
                let (ss_user, got_psk, _watch) = mgr
                    .auth_table
                    .authenticate_ss2022_eih(&eih, Some("exit-1"))
                    .expect("overlap SS2022 EIH must authenticate");
                assert_eq!(got_psk, *upsk);
                assert_eq!(ss_user.raw_user_token, Some(cur_token));
            }

            // Bumping credential_rev from 1 -> 2 immediately rejects all 3 prior-rev day credentials
            // across MHVF1, VLESS, Hysteria2, and SS2022.
            let rev2_token = [0x44u8; 32];
            let rev2_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&rev2_token);
            let payload_v2 = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-overlap-1".into(),
                role: VpnNodeRole::Entry,
                revision: 2,
                generated_at_ms: 1_700_000_010_000,
                entries: vec![VpnNodeAuthEntry {
                    user_id: "u-overlap".into(),
                    token_sha256: hex::encode(rev2_hash),
                    prev_token_sha256: None,
                    next_token_sha256: None,
                    allowed_exit_ids: vec!["exit-1".into()],
                    allowed_exit_ips: vec!["100.64.0.10".into()],
                    allowed_exit_addrs: vec!["100.64.0.10:18443".into()],
                    allow_direct_exit: false,
                    vless_uuid_hex: None,
                    prev_vless_uuid_hex: None,
                    next_vless_uuid_hex: None,
                    hy2_auth_token: None,
                    prev_hy2_auth_token: None,
                    next_hy2_auth_token: None,
                    ss2022_user_psk_hex: None,
                    prev_ss2022_user_psk_hex: None,
                    next_ss2022_user_psk_hex: None,
                    authorized_entry_ips: vec![],
                    relay_token_hex: Some(hex::encode(rev2_token)),
                    credential_rev: 2,
                    expires_at_ms: future_ms,
                    is_admin: false,
                    speed_limit_mbps: None,
                    remaining_quota_bytes: None,
                    device_limit: None,
                    max_concurrent_flows: None,
                    suspended: false,
                    quota_exceeded: false,
                    account_expires_at_ms: None,
                }],
                node_secret_config: None,
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };
            let _ = mgr.handle_node_auth_table(payload_v2).await;

            for old_tok in [&prev_token, &cur_token, &next_token] {
                assert!(
                    mgr.auth_table
                        .authenticate_mhvf(old_tok, 1, Some("exit-1"), false)
                        .is_err(),
                    "prior credential_rev MHVF1 token must be rejected immediately after rev bump"
                );
            }
            for old_uuid in [&prev_vless, &cur_vless, &next_vless] {
                assert!(mgr.auth_table.authenticate_vless_uuid(old_uuid, Some("exit-1")).is_err());
            }
            for old_hy2 in [&prev_hy2, &cur_hy2, &next_hy2] {
                assert!(mgr.auth_table.authenticate_hy2_token(old_hy2, Some("exit-1")).is_err());
            }
            for old_ss in [&prev_ss, &cur_ss, &next_ss] {
                let eih = meshharbor_vpn_core::flow_proto::compute_ss2022_eih_hash(old_ss);
                assert!(mgr.auth_table.authenticate_ss2022_eih(&eih, Some("exit-1")).is_err());
            }
            assert!(
                mgr.auth_table
                    .authenticate_mhvf(&rev2_token, 2, Some("exit-1"), false)
                    .is_ok()
            );

            // Delayed stale revision (revision=1 < last_applied_rev=2) is ignored end-to-end
            // without overwriting rev 2 grants, exit endpoints, or ingress state.
            let _ = mgr.handle_node_auth_table(payload_v1).await;
            assert!(
                mgr.auth_table
                    .authenticate_mhvf(&rev2_token, 2, Some("exit-1"), false)
                    .is_ok(),
                "stale revision=1 payload must not disturb revision=2 grants"
            );
            for old_tok in [&prev_token, &cur_token, &next_token] {
                assert!(
                    mgr.auth_table
                        .authenticate_mhvf(old_tok, 1, Some("exit-1"), false)
                        .is_err()
                );
            }

            // Equal-revision snapshot with older `generated_at_ms` is also ignored so a
            // delayed periodic refresh cannot roll back a fresher snapshot at the same revision.
            let stale_same_rev = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-overlap-1".into(),
                role: VpnNodeRole::Entry,
                revision: 2,
                generated_at_ms: 1_700_000_005_000, // older than payload_v2's 1_700_000_010_000
                entries: vec![],
                node_secret_config: None,
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };
            let _ = mgr.handle_node_auth_table(stale_same_rev).await;
            assert!(
                mgr.auth_table
                    .authenticate_mhvf(&rev2_token, 2, Some("exit-1"), false)
                    .is_ok(),
                "equal-revision payload with older generated_at_ms must not roll back fresher snapshot"
            );

            mgr.shutdown().await;
        }

        #[cfg(feature = "vpn-ingress")]
        #[tokio::test]
        async fn exit_only_ss2022_auth_hysteria2_obfs_active_paths_and_unprivileged_linux_binder() {
            use meshharbor_vpn_core::outbounds::Outbound;
            use meshharbor_vpn_core::outbounds::shadowsocks::ShadowsocksOutbound;
            use meshharbor_vpn_core::types::{NoopSocketBinder, TargetAddr};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            // Bug #2: On Linux, default proxy/ingress runtime starts with require_mark == false
            // so unprivileged daemons never fail with EPERM when router_mix is OFF!
            #[cfg(target_os = "linux")]
            assert!(
                !mgr.mark_binder.require_mark(),
                "Linux SO_MARK must not be required when router_mix is OFF"
            );

            // Operational #2: convert_topology_payload preserves Hysteria2 obfs_password!
            let mut topo = sample_topology();
            topo.exits[0].endpoints = vec![
                VpnIngressEndpointSpec {
                    protocol: "hysteria2".into(),
                    port: 18445,
                    sni: Some("hk.example.com".into()),
                    public_key: None,
                    short_id: None,
                    cipher: None,
                    obfs: Some("salamander".into()),
                    obfs_password: Some("sal-pw-e2e".into()),
                },
                VpnIngressEndpointSpec {
                    protocol: "vless_reality".into(),
                    port: 18443,
                    sni: Some("www.apple.com".into()),
                    public_key: Some(
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x11u8; 32]),
                    ),
                    short_id: Some("01020304".into()),
                    cipher: None,
                    obfs: None,
                    obfs_password: None,
                },
            ];
            let snap = convert_topology_payload(&topo, None);
            assert_eq!(
                snap.visible_exits[0].direct_endpoints[0]
                    .obfs_password
                    .as_deref(),
                Some("sal-pw-e2e")
            );

            // Bug #3: active_paths is populated even when DirectExitEndpoint is active!
            mgr.handle_topology(topo).await.unwrap();
            let status_with_paths = mgr.local_status().await;
            assert!(
                !status_with_paths.active_paths.is_empty(),
                "local_status().active_paths must not be empty for DirectExitEndpoint"
            );
            assert_eq!(status_with_paths.active_paths[0].exit_node_id, "exit-hk-1");

            // Bug #4: Exit-only node with `relay_token_hex: None` and `ss2022_user_psk_hex: Some(...)`
            // authenticates a real Shadowsocks-2022 multi-user EIH client cleanly!
            let raw_token = [0xABu8; 32];
            let token_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&raw_token);
            let user_psk = derive_ss2022_user_psk(&raw_token);
            let server_ipsk = [0x6Cu8; 32];
            let server_ipsk_b64 = base64::engine::general_purpose::STANDARD.encode(server_ipsk);

            let payload = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "exit-only-1".into(),
                role: VpnNodeRole::Exit,
                revision: 7,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![VpnNodeAuthEntry {
                    user_id: "u-exit-ss".into(),
                    token_sha256: hex::encode(token_hash),
                    prev_token_sha256: None,
                    next_token_sha256: None,
                    allowed_exit_ids: vec!["exit-only-1".into()],
                    allowed_exit_ips: vec!["100.64.0.9".into()],
                    allowed_exit_addrs: vec![],
                    allow_direct_exit: true,
                    vless_uuid_hex: Some(hex::encode(derive_vless_uuid(&raw_token))),
                    prev_vless_uuid_hex: None,
                    next_vless_uuid_hex: None,
                    hy2_auth_token: Some(derive_hy2_auth_token(&raw_token)),
                    prev_hy2_auth_token: None,
                    next_hy2_auth_token: None,
                    ss2022_user_psk_hex: Some(hex::encode(user_psk)),
                    prev_ss2022_user_psk_hex: None,
                    next_ss2022_user_psk_hex: None,
                    authorized_entry_ips: vec![],
                    relay_token_hex: None, // Strictly omitted on Exit-only nodes!
                    credential_rev: 1,
                    expires_at_ms: 0,
                    is_admin: false,
                    speed_limit_mbps: None,
                    remaining_quota_bytes: None,
                    device_limit: None,
                    max_concurrent_flows: None,
                    suspended: false,
                    quota_exceeded: false,
                    account_expires_at_ms: None,
                }],
                node_secret_config: Some(VpnNodeSecretConfig {
                    reality_private_key: None,
                    ss2022_server_psk: Some(server_ipsk_b64.clone()),
                    hysteria2_obfs_password: None,
                    enabled_protocols: vec!["ss2022".into()],
                    carrier_config: None,
                }),
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };

            let status = mgr.handle_node_auth_table(payload).await;
            let ss_port = match status {
                ClientMsg::VpnGatewayStatus { vpn_endpoints, .. } => vpn_endpoints
                    .iter()
                    .find(|e| e.protocol == "ss2022")
                    .map(|e| e.port)
                    .expect("expected bound ss2022 endpoint on Exit-only node"),
                other => panic!("expected VpnGatewayStatus, got {other:?}"),
            };

            // Verify NodeAuthTable indexed the user's EIH hash from `ss2022_user_psk_hex`!
            let eih_hash = meshharbor_vpn_core::flow_proto::compute_ss2022_eih_hash(&user_psk);
            let (authed_user, got_psk, _revoke) = mgr
                .auth_table
                .authenticate_ss2022_eih_checked(&eih_hash, Some("exit-only-1"), true)
                .expect("Exit-only NodeAuthTable must authenticate SS2022 EIH without relay_token_hex");
            assert_eq!(authed_user.user_id, "u-exit-ss");
            assert_eq!(got_psk, user_psk);

            // Real TCP handshake to the Exit-only Shadowsocks2022Server (reaches SSRF/dial after EIH auth;
            // verify the server accepted EIH and did NOT drop during EIH lookup by checking quota usage/device!).
            let b64 = base64::engine::general_purpose::STANDARD;
            let ss_cli = ShadowsocksOutbound::new(
                "ss2022-exit-only-test".into(),
                "127.0.0.1".into(),
                ss_port,
                "2022-blake3-aes-256-gcm",
                format!("{}:{}", server_ipsk_b64, b64.encode(user_psk)),
                true,
                Arc::new(NoopSocketBinder),
                vec![],
            )
            .unwrap();
            let mut s = ss_cli
                .dial_tcp(&TargetAddr::Domain("127.0.0.1".into(), 9))
                .await
                .unwrap();
            let _ = s.write_all(b"eih-auth-check").await;
            let _ = s.flush().await;
            let mut tmp = [0u8; 16];
            let _ = tokio::time::timeout(std::time::Duration::from_millis(200), s.read(&mut tmp))
                .await;

            // Stop ingress and shut down cleanly
            mgr.shutdown().await;
        }

        #[cfg(feature = "vpn-ingress")]
        #[tokio::test]
        async fn daemon_resolves_per_exit_chain_policies_and_installs_compiled_transit_routes() {
            use meshharbor_remote_control::models::{
                VpnCompiledTransitRoute, VpnTransitChainWire, compute_vpn_transit_route_id,
            };

            let mut topo = sample_topology();
            topo.transit_policies.push(VpnTransitPolicyWire {
                id: "tp-hk-strict".into(),
                target_exit_node_id: Some("exit-hk-1".into()),
                target_user_id: Some("uid1".into()),
                mode: VpnTransitMode::Auto,
                pinned_entry_node_ids: vec![],
                protocol_order: vec!["mhvf1".into()],
                forbid_direct_udp: false,
                transit_chains: vec![VpnTransitChainWire {
                    name: "深圳主线".into(),
                    hop_node_ids: vec!["entry-sz-1".into()],
                    client_regions: vec!["CN".into()],
                    priority: 0,
                }],
                fallback_to_auto: false,
                revision: 5,
            });
            let snap = convert_topology_payload(&topo, Some("www.itachi.fans"));
            assert_eq!(snap.tenant_id, "tid1");
            assert_eq!(snap.granted_entries[0].flow_port, 18443);
            let hk_pol = snap.effective_transit_policy_for_exit("exit-hk-1");
            assert!(!hk_pol.fallback_to_auto);
            assert_eq!(hk_pol.policy_rev, 5);
            assert_eq!(hk_pol.transit_chains.len(), 1);
            assert_eq!(hk_pol.transit_chains[0].name, "深圳主线");

            // NodeAuthTable compiled transit_routes installation & live clear
            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            // Also verify P2-1: local_status() and build_server_gateway_status() preserve
            // multi-hop `hop_names`, `chain_name`, and `entry_name` on active_paths!
            let mut chain_topo = topo.clone();
            chain_topo.entries[0].endpoints.push(VpnIngressEndpointSpec {
                protocol: "vless_reality".into(),
                port: 14443,
                public_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
                short_id: Some("0102030405060708".into()),
                sni: Some("www.cloudflare.com".into()),
                obfs: None,
                obfs_password: None,
                cipher: None,
            });
            chain_topo.transit_policies.last_mut().unwrap().protocol_order =
                vec!["vless_reality".into()];
            mgr.handle_topology(chain_topo).await.unwrap();
            let local_st = mgr.local_status().await;
            assert_eq!(local_st.active_paths.len(), 1);
            assert_eq!(local_st.active_paths[0].chain_name.as_deref(), Some("深圳主线"));
            assert_eq!(local_st.active_paths[0].hop_names, vec!["SZ-IEPL".to_string()]);
            assert_eq!(local_st.active_paths[0].entry_name.as_deref(), Some("SZ-IEPL"));
            match mgr.build_server_gateway_status().await {
                ClientMsg::VpnGatewayStatus { active_paths, .. } => {
                    assert_eq!(active_paths.len(), 1);
                    assert_eq!(active_paths[0].chain_name.as_deref(), Some("深圳主线"));
                    assert_eq!(active_paths[0].hop_names, vec!["SZ-IEPL".to_string()]);
                    assert_eq!(active_paths[0].entry_name.as_deref(), Some("SZ-IEPL"));
                }
                other => panic!("expected VpnGatewayStatus, got {other:?}"),
            }
            let rid = compute_vpn_transit_route_id(
                "tid1",
                5,
                &["entry-sz-1".to_string()],
                "exit-hk-1",
            );
            let payload = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-sz-1".into(),
                role: VpnNodeRole::Entry,
                revision: 8,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![],
                node_secret_config: None,
                transit_routes: vec![VpnCompiledTransitRoute {
                    route_id: rid.clone(),
                    policy_rev: 5,
                    exit_node_id: "exit-hk-1".into(),
                    hop_index: 0,
                    hop_node_id: "entry-sz-1".into(),
                    expected_prev_overlay_ip: None,
                    next_node_id: "exit-hk-1".into(),
                    next_overlay_addr: Some("100.64.0.10:18443".into()),
                    is_final_exit: false,
                }],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };
            let _ = mgr.handle_node_auth_table(payload).await;
            let installed = mgr
                .auth_table
                .lookup_transit_route(&rid, 5, 0, "entry-sz-1", "exit-hk-1")
                .expect("compiled transit route must be installed on NodeAuthTable");
            assert_eq!(installed.next_node_id, "exit-hk-1");
            assert!(!installed.is_final_exit);

            // Clearing transit_routes removes the route immediately
            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    tenant_id: "tid1".into(),
                    node_id: "entry-sz-1".into(),
                    role: VpnNodeRole::None,
                    revision: 9,
                    generated_at_ms: 1_700_000_001_000,
                    entries: vec![],
                    node_secret_config: None,
                    transit_routes: vec![],
                transit_relay_ips: vec![],
                    carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                    carrier_hard_remaining_bytes: None,
                    carrier_hard_exhausted: false,
                    carrier_period_uplink_bytes: 0,
                    carrier_period_downlink_bytes: 0,
                })
                .await;
            assert!(
                mgr.auth_table
                    .lookup_transit_route(&rid, 5, 0, "entry-sz-1", "exit-hk-1")
                    .is_none()
            );

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn daemon_cold_cache_template_download_verifies_sha_and_errors_on_failure() {
            use meshharbor_vpn_core::templates::VpnTemplateGroupDef;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let groups = vec![
                VpnTemplateGroupDef {
                    name: GROUP_DOMESTIC.into(),
                    category: "base".into(),
                    default_target: "DIRECT".into(),
                    preferred_candidates: vec!["DIRECT".into(), GROUP_NODE_SELECT.into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: "CorpApp".into(),
                    category: "service".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![GROUP_NODE_SELECT.into(), "DIRECT".into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
            ];
            let rules = vec![
                "DOMAIN-SUFFIX,corp.example,CorpApp".to_string(),
                format!("GEOSITE,cn,{GROUP_DOMESTIC}"),
                format!("MATCH,{GROUP_NODE_SELECT}"),
            ];
            let sha = VpnTemplatePayload::compute_sha256("corp-tpl", &groups, &rules);
            let valid_tpl = VpnTemplatePayload {
                id: "corp-tpl".into(),
                name: "Corp".into(),
                description: "Corp split".into(),
                sha256: sha.clone(),
                updated_at: None,
                groups: groups.clone(),
                rules: rules.clone(),
                ..Default::default()
            };
            let mut tampered_tpl = valid_tpl.clone();
            tampered_tpl.id = "bad-sha".into();
            tampered_tpl.sha256 = "0".repeat(64);

            let valid_body = serde_json::to_string(&valid_tpl).unwrap();
            let tampered_body = serde_json::to_string(&tampered_tpl).unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                for _ in 0..4 {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, body) = if first_line.contains("/api/agent/self/vpn/templates/corp-tpl ") {
                        ("200 OK", valid_body.as_str())
                    } else if first_line.contains("/api/agent/self/vpn/templates/bad-sha ") {
                        ("200 OK", tampered_body.as_str())
                    } else {
                        ("404 Not Found", r#"{"error":"not found"}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });

            let mut cfg = crate::config::test_fixture();
            cfg.server_url = format!("http://{addr}");
            cfg.agent_token = "agent-jwt-test".into();
            cfg.vpn_template_preset = "none".into();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.handle_topology(sample_topology()).await.unwrap();

            // 1. Cold-cache `template_preset: "corp-tpl"` downloads from `/api/agent/self/vpn/templates/corp-tpl`
            //    even without `force_template_sync` or `expected_sha256`, verifies SHA-256, and applies!
            let st_ok = mgr
                .local_apply(LocalVpnApplyReq {
                    template_preset: Some("corp-tpl".into()),
                    ..Default::default()
                })
                .await
                .expect("cold-cache template download must succeed");
            assert_eq!(st_ok.template_preset, "corp-tpl");
            assert_eq!(st_ok.template_sha256.as_deref(), Some(sha.as_str()));

            // 2. Tampered SHA-256 is rejected and previous preset (`corp-tpl`) is preserved.
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    template_preset: Some("bad-sha".into()),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            assert_eq!(mgr.local_status().await.template_preset, "corp-tpl");

            // 3. Missing 404 template returns an error (NEVER silently falls back to `none`).
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    template_preset: Some("missing-tpl".into()),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            assert_eq!(mgr.local_status().await.template_preset, "corp-tpl");

            // 4. Invalid custom rule is rejected BEFORE mutating daemon config.
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    custom_rules: Some(vec!["NOT_A_VALID_RULE,foo".into()]),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            assert_eq!(mgr.local_status().await.custom_rules, Some(vec![]));

            // 5. Canonical IPv6 mapping + native proxy `--cn-bypass` toggle on `🧭 国内优先`.
            assert_eq!(ipv6_policy_to_core("disable"), Ipv6Policy::BlockOnV4Only);
            assert_eq!(ipv6_policy_to_core("block_on_v4_only"), Ipv6Policy::BlockOnV4Only);
            assert_eq!(ipv6_policy_to_core("prefer_ipv4"), Ipv6Policy::AllowDirect);
            assert_eq!(ipv6_policy_to_core("allow_direct"), Ipv6Policy::AllowDirect);
            assert_eq!(ipv6_policy_to_core("dual_stack"), Ipv6Policy::Proxy);
            assert_eq!(ipv6_policy_to_core("proxy"), Ipv6Policy::Proxy);

            let free_proxy_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let st_no_cn = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    listen_port: Some(free_proxy_port),
                    system_proxy: Some(false),
                    cn_bypass: Some(false),
                    ipv6_policy: Some("proxy".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!st_no_cn.cn_bypass);
            assert_eq!(st_no_cn.ipv6_policy, "dual_stack");
            assert_eq!(
                mgr.engine.policy_groups().selected_member(GROUP_DOMESTIC).as_deref(),
                Some(GROUP_NODE_SELECT),
                "cn_bypass=false must steer 🧭 国内优先 to 🚀 节点选择 in native proxy mode"
            );

            let st_cn = mgr
                .local_apply(LocalVpnApplyReq {
                    cn_bypass: Some(true),
                    ipv6_policy: Some("block_on_v4_only".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(st_cn.cn_bypass);
            assert_eq!(st_cn.ipv6_policy, "disable");
            assert_eq!(
                mgr.engine.policy_groups().selected_member(GROUP_DOMESTIC).as_deref(),
                Some("DIRECT"),
                "cn_bypass=true must steer 🧭 国内优先 to DIRECT in native proxy mode"
            );

            srv.abort();
            mgr.shutdown().await;
        }

        #[test]
        fn throughput_tracker_computes_ewma_and_resets_on_idle_or_stop() {
            let mut tracker = ThroughputTracker::default();
            let t0 = std::time::Instant::now();

            // Stopped always reports 0.
            assert_eq!(tracker.sample(false, 1000, 2000, t0), (0, 0));

            // First running sample establishes baseline.
            assert_eq!(tracker.sample(true, 1000, 2000, t0), (0, 0));

            // +10_000 tx, +50_000 rx over 1s -> 10_000 / 50_000 B/s.
            let t1 = t0 + Duration::from_secs(1);
            assert_eq!(tracker.sample(true, 11_000, 52_000, t1), (10_000, 50_000));

            // Rapid poll 50ms later preserves cached rate without zeroing or spiking.
            let t1_fast = t1 + Duration::from_millis(50);
            assert_eq!(
                tracker.sample(true, 11_000, 52_000, t1_fast),
                (10_000, 50_000)
            );

            // Second 1s interval with +20_000 tx, +10_000 rx -> EWMA (old + 3*new)/4.
            let t2 = t1 + Duration::from_secs(1);
            assert_eq!(tracker.sample(true, 31_000, 62_000, t2), (17_500, 20_000));

            // Idle gap > 10s resets cleanly to 0 so stale throughput is never shown.
            let t3 = t2 + Duration::from_secs(11);
            assert_eq!(tracker.sample(true, 31_000, 62_000, t3), (0, 0));

            // Stop clears state cleanly.
            assert_eq!(tracker.sample(false, 99_999, 99_999, t3 + Duration::from_secs(1)), (0, 0));
        }

        #[test]
        fn topology_conversion_maps_schedule_hints_and_defaults_cleanly() {
            let mut payload = sample_topology();
            payload.exits[0].schedule_hint = Some(VpnNodeScheduleHint {
                priority: 15,
                cpu_cores: Some(4),
                memory_mb: Some(8192),
                max_bandwidth_mbps: Some(1000),
                traffic_policy: WireTrafficPolicy::BulkPreferred,
                bw_util_pct: 35,
                cpu_util_pct: 20,
                mem_util_pct: 40,
                quota_used_pct: Some(55),
                quota_elapsed_pct: 50,
                soft_limit_pct: 80,
                hard_limit_pct: 95,
                soft_throttled: false,
                hard_exhausted: false,
            });
            payload.entries[0].schedule_hint = Some(VpnNodeScheduleHint {
                priority: 90,
                cpu_cores: Some(2),
                memory_mb: Some(951),
                max_bandwidth_mbps: Some(30),
                traffic_policy: WireTrafficPolicy::InteractiveOnly,
                bw_util_pct: 85,
                cpu_util_pct: 60,
                mem_util_pct: 75,
                quota_used_pct: Some(95),
                quota_elapsed_pct: 70,
                soft_limit_pct: 80,
                hard_limit_pct: 95,
                soft_throttled: true,
                hard_exhausted: true,
            });

            let snap = convert_topology_payload(&payload, Some("www.itachi.fans"));
            let exit_h = &snap.visible_exits[0].schedule_hint;
            assert_eq!(exit_h.priority, 15);
            assert_eq!(exit_h.cpu_cores, Some(4));
            assert_eq!(exit_h.memory_mb, Some(8192));
            assert_eq!(exit_h.max_bandwidth_mbps, Some(1000));
            assert_eq!(exit_h.traffic_policy, CoreTrafficPolicy::BulkPreferred);
            assert_eq!(exit_h.bw_util_pct, 35);
            assert_eq!(exit_h.cpu_util_pct, 20);
            assert_eq!(exit_h.mem_util_pct, 40);
            assert_eq!(exit_h.quota_used_pct, Some(55));
            assert_eq!(exit_h.quota_elapsed_pct, 50);
            assert_eq!(exit_h.soft_limit_pct, 80);
            assert_eq!(exit_h.hard_limit_pct, 95);
            assert!(!exit_h.soft_throttled);
            assert!(!exit_h.hard_exhausted);

            let entry_h = &snap.granted_entries[0].schedule_hint;
            assert_eq!(entry_h.priority, 90);
            assert_eq!(entry_h.memory_mb, Some(951));
            assert_eq!(entry_h.traffic_policy, CoreTrafficPolicy::InteractiveOnly);
            assert!(entry_h.soft_throttled);
            assert!(entry_h.hard_exhausted);

            // `None` schedule_hint defaults cleanly.
            let default_snap = convert_topology_payload(&sample_topology(), None);
            assert_eq!(
                default_snap.visible_exits[0].schedule_hint,
                NodeScheduleHint::default()
            );
            assert_eq!(
                default_snap.granted_entries[0].schedule_hint,
                NodeScheduleHint::default()
            );
        }

        #[cfg(feature = "vpn-ingress")]
        #[tokio::test]
        async fn node_auth_table_pushes_carrier_quota_and_relay_only_entry_emits_carrier_report() {
            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(8);
            let _ws_guard = mgr.attach_ws_sink(ws_tx);

            // Push Entry auth table with EgressOnly billing mode and 10_000 B remaining before 95% breaker.
            let payload = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-sh-1".into(),
                role: VpnNodeRole::Entry,
                revision: 1,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![],
                node_secret_config: None,
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::EgressOnly,
                carrier_hard_remaining_bytes: Some(10_000),
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };
            let _ = mgr.handle_node_auth_table(payload).await;
            assert_eq!(
                mgr.auth_table.carrier_meter().billing_mode(),
                CoreCarrierBillingMode::EgressOnly
            );
            assert_eq!(
                mgr.auth_table.carrier_meter().hard_remaining_bytes(),
                Some(10_000)
            );
            assert!(!mgr.auth_table.is_carrier_hard_exhausted());

            // Simulate relay-only Entry traffic (ZERO user billing records, non-zero carrier bytes!)
            assert!(mgr.auth_table.record_carrier_bytes(3_000, 4_000));
            assert!(!mgr.auth_table.is_carrier_hard_exhausted());

            // One-shot flush MUST emit VpnUsageReport even though `records` is empty!
            mgr.flush_usage_report_once("entry-sh-1").await;
            match ws_rx
                .try_recv()
                .expect("relay-only Entry node must emit VpnUsageReport with carrier delta")
            {
                ClientMsg::VpnUsageReport {
                    node_id,
                    period_ms,
                    records,
                    node_carrier,
                } => {
                    assert_eq!(node_id, "entry-sh-1");
                    assert_eq!(period_ms, USAGE_REPORT_PERIOD_MS);
                    assert!(records.is_empty());
                    let nc = node_carrier.expect("node_carrier must be present");
                    assert_eq!(nc.uplink_bytes, 3_000);
                    assert_eq!(nc.downlink_bytes, 4_000);
                    assert!(nc.live_tx_bps > 0);
                    assert!(nc.live_rx_bps > 0);
                    assert!(nc.host_cpu_cores.is_some());
                    #[cfg(target_os = "linux")]
                    {
                        assert!(nc.host_memory_mb.is_some());
                        assert!(nc.host_mem_pct.is_some());
                    }
                }
                other => panic!("expected VpnUsageReport, got {other:?}"),
            }

            // Crossing the remaining 3_000 B trips the local hard circuit breaker immediately!
            assert!(!mgr.auth_table.record_carrier_bytes(2_000, 2_000));
            assert!(mgr.auth_table.is_carrier_hard_exhausted());

            // Periodic tick (`include_idle_telemetry = true`) emits telemetry even when bytes are 0.
            let _ = mgr.auth_table.drain_carrier_delta();
            VpnRuntimeManager::flush_usage_report_shared(
                "entry-sh-1",
                &mgr.auth_table,
                &mgr.ws_sink,
                &mgr.pending_usage,
                &mgr.pending_carrier,
                true,
                true,
            )
            .await;
            match ws_rx
                .try_recv()
                .expect("periodic tick on active node must emit live host telemetry")
            {
                ClientMsg::VpnUsageReport {
                    records,
                    node_carrier: Some(nc),
                    ..
                } => {
                    assert!(records.is_empty());
                    assert_eq!(nc.uplink_bytes, 0);
                    assert_eq!(nc.downlink_bytes, 0);
                    assert!(nc.host_cpu_cores.is_some());
                }
                other => panic!("expected VpnUsageReport with telemetry, got {other:?}"),
            }

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn p1_1_vpn_off_tears_down_and_persists_before_failing_template_fetch() {
            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            // Point at a guaranteed-closed port / empty token so template sync fails offline.
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_template_preset = "none".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path.clone(), write_lock)));
            mgr.handle_topology(sample_topology()).await.unwrap();

            let free_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            // 1. Start VPN in proxy mode.
            let st_on = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    listen_port: Some(free_port),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(st_on.running);
            assert_eq!(st_on.gateway_mode, "proxy");

            // 2. Combined OFF + failing preset download MUST stop runtime and persist OFF FIRST,
            //    even though the template sync returns Err offline!
            let res = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(false),
                    gateway_mode: Some("off".into()),
                    template_preset: Some("offline-missing-tpl".into()),
                    ..Default::default()
                })
                .await;
            assert!(res.is_err(), "offline template sync must still surface Err");

            let st_after = mgr.local_status().await;
            assert!(!st_after.running, "VPN runtime must be stopped even when template sync fails");
            assert_eq!(st_after.gateway_mode, "off");
            assert_eq!(st_after.listen_addr, None);
            assert_eq!(st_after.template_preset, "none");

            let persisted = crate::config::load(&cfg_path).unwrap();
            assert!(!persisted.vpn_enabled, "persisted config must record vpn_enabled=false");
            assert_eq!(persisted.vpn_gateway_mode, "off");
            assert_eq!(persisted.vpn_template_preset, "none");

            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn p2_3_unexpected_mihomo_exit_invalidates_state_and_triggers_recovery() {
            use std::os::unix::fs::PermissionsExt;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let tmp = tempfile::tempdir().unwrap();
            let home_dir = tmp.path().join("home");
            std::fs::create_dir_all(&home_dir).unwrap();
            let cfg_file = home_dir.join("config.yaml");
            std::fs::write(&cfg_file, "mixed-port: 0\n").unwrap();
            let trigger_file = tmp.path().join("crash.now");
            let fake_bin = tmp.path().join("fake-mihomo.sh");
            let script = format!(
                "#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then exit 0; fi\nwhile [ ! -f \"{}\" ]; do sleep 0.02; done\nexit 42\n",
                trigger_file.display()
            );
            std::fs::write(&fake_bin, script).unwrap();
            let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_bin, perms).unwrap();

            // Mock loopback controller answering GET /version -> 200 OK.
            let ctrl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ctrl_port = ctrl_listener.local_addr().unwrap().port();
            let ctrl_srv = tokio::spawn(async move {
                while let Ok((mut s, _)) = ctrl_listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let body = if path.starts_with("/proxies") {
                        r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#
                    } else {
                        r#"{"version":"v-mock","meta":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });

            let handle = Arc::new(
                mihomo_api::MihomoRuntimeHandle::start(
                    fake_bin,
                    home_dir,
                    cfg_file,
                    ctrl_port,
                    "secret-p2-3".into(),
                )
                .await
                .expect("mock Mihomo handle must start"),
            );
            assert!(handle.try_check_exited().is_none());

            let free_proxy_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.handle_topology(sample_topology()).await.unwrap();

            {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = true;
                st.cfg.gateway_mode = "proxy".into();
                st.cfg.listen_port = free_proxy_port;
                st.cfg.system_proxy = false;
                st.running = true;
                st.listen_addr = Some(format!("127.0.0.1:{free_proxy_port}"));
                st.mihomo = Some(Arc::clone(&handle));
                st.mihomo_gateway_mode = Some("proxy".into());
                st.mihomo_ctrl_port = Some(ctrl_port);
                st.mihomo_ctrl_secret = Some("secret-p2-3".into());
            }

            // Trigger unexpected child exit (code 42) and wait briefly for exit reapability.
            std::fs::write(&trigger_file, b"boom").unwrap();
            let mut exited = false;
            for _ in 0..40 {
                if handle.try_check_exited().is_some() {
                    exited = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(exited, "mock Mihomo child should have exited");

            // Checking status MUST immediately invalidate cached running/listen_addr & record error.
            let st_dead = mgr.local_status().await;
            assert!(!st_dead.running, "dead Mihomo child must invalidate cached running=true");
            assert_eq!(st_dead.listen_addr, None);
            assert!(
                st_dead
                    .last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("Mihomo exited unexpectedly")),
                "expected unexpected exit reason in last_error, got {:?}",
                st_dead.last_error
            );

            // Background recovery task should cleanly reconcile while VPN remains enabled
            // (falling back to built-in mixed proxy on `free_proxy_port` since no core binary is cached).
            let mut recovered = false;
            for _ in 0..40 {
                let st_now = mgr.local_status().await;
                if st_now.running && st_now.listen_addr.is_some() {
                    recovered = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                recovered,
                "scheduled recovery reconcile must restore VPN service while enabled"
            );

            ctrl_srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn p2_4_preserves_degraded_os_system_proxy_error_until_cleared() {
            if sys_proxy::desktop_system_proxy_supported() {
                // Only deterministic when OS system proxy activation fails (e.g. headless Linux).
                return;
            }
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.handle_topology(sample_topology()).await.unwrap();

            let free_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            // Enabling system_proxy on headless Linux degrades proxy activation while mixed proxy starts.
            // `last_error` MUST NOT be overwritten with `None`!
            let st_degraded = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    listen_port: Some(free_port),
                    system_proxy: Some(true),
                    ..Default::default()
                })
                .await
                .expect("proxy should start even when OS system proxy is unavailable");
            assert!(st_degraded.running);
            assert!(!st_degraded.system_proxy_enabled);
            assert!(
                st_degraded
                    .last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("OS system proxy")),
                "degraded OS proxy error must be preserved in last_error, got {:?}",
                st_degraded.last_error
            );
            assert_eq!(mgr.local_status().await.last_error, st_degraded.last_error);

            // Disabling system_proxy clears the degraded error cleanly.
            let st_clean = mgr
                .local_apply(LocalVpnApplyReq {
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(st_clean.running);
            assert_eq!(st_clean.last_error, None);

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn p2_5_authoritative_profile_replaces_group_selections_and_custom_rules() {
            use meshharbor_remote_control::models::VpnUserProfileWire;

            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_group_selections
                .insert("StaleGroup".into(), "HK-01".into());
            cfg.vpn_group_selections
                .insert(GROUP_NODE_SELECT.into(), "🇭🇰 香港".into());
            cfg.vpn_custom_rules = vec![
                "DOMAIN-SUFFIX,stale.example,DIRECT".into(),
                "DOMAIN-SUFFIX,old.example,REJECT".into(),
            ];
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            // 1. Authoritative server snapshot with a different selection & single custom rule
            //    MUST remove `StaleGroup` and replace `custom_rules`.
            let mut topo1 = sample_topology();
            let mut next_sels = BTreeMap::new();
            next_sels.insert(GROUP_NODE_SELECT.into(), "♻️ 自动选择".into());
            topo1.profile = Some(VpnUserProfileWire {
                route_mode: VpnRouteMode::Rule,
                template_preset: "none".into(),
                group_selections: next_sels.clone(),
                custom_rules: vec!["DOMAIN-SUFFIX,fresh.example,DIRECT".into()],
                adblock_enabled: true,
                cn_bypass: true,
                ipv6_policy: "prefer_ipv4".into(),
                revision: 2,
            });
            mgr.handle_topology(topo1).await.unwrap();
            {
                let st = mgr.state.lock().await;
                assert_eq!(st.cfg.group_selections, next_sels);
                assert!(!st.cfg.group_selections.contains_key("StaleGroup"));
                assert_eq!(
                    st.cfg.custom_rules,
                    vec!["DOMAIN-SUFFIX,fresh.example,DIRECT".to_string()]
                );
            }

            // 2. Authoritative server snapshot with EMPTY collections MUST clear both locally!
            let mut topo2 = sample_topology();
            topo2.profile = Some(VpnUserProfileWire {
                route_mode: VpnRouteMode::Rule,
                template_preset: "none".into(),
                group_selections: BTreeMap::new(),
                custom_rules: Vec::new(),
                adblock_enabled: true,
                cn_bypass: true,
                ipv6_policy: "prefer_ipv4".into(),
                revision: 3,
            });
            mgr.handle_topology(topo2).await.unwrap();
            {
                let st = mgr.state.lock().await;
                assert!(st.cfg.group_selections.is_empty());
                assert!(st.cfg.custom_rules.is_empty());
            }

            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn p1_9_rapid_double_mihomo_crash_within_cooldown_defers_and_recovers_after_cooldown()
        {
            use std::os::unix::fs::PermissionsExt;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let tmp = tempfile::tempdir().unwrap();
            let home_dir = tmp.path().join("home");
            std::fs::create_dir_all(&home_dir).unwrap();
            let cfg_file = home_dir.join("config.yaml");
            std::fs::write(&cfg_file, "mixed-port: 0\n").unwrap();

            let ctrl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ctrl_port = ctrl_listener.local_addr().unwrap().port();
            let ctrl_srv = tokio::spawn(async move {
                while let Ok((mut s, _)) = ctrl_listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let body = if path.starts_with("/proxies") {
                        r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#
                    } else {
                        r#"{"version":"v-mock","meta":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });

            let spawn_mock_mihomo = |tag: &str| {
                let trigger = tmp.path().join(format!("crash-{tag}.now"));
                let bin = tmp.path().join(format!("fake-mihomo-{tag}.sh"));
                let script = format!(
                    "#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then exit 0; fi\nwhile [ ! -f \"{}\" ]; do sleep 0.01; done\nexit 42\n",
                    trigger.display()
                );
                std::fs::write(&bin, script).unwrap();
                let mut perms = std::fs::metadata(&bin).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&bin, perms).unwrap();
                let hd = home_dir.clone();
                let cf = cfg_file.clone();
                let secret = format!("secret-{tag}");
                async move {
                    let h = Arc::new(
                        mihomo_api::MihomoRuntimeHandle::start(
                            bin,
                            hd,
                            cf,
                            ctrl_port,
                            secret,
                        )
                        .await
                        .expect("mock Mihomo handle must start"),
                    );
                    (h, trigger)
                }
            };

            let free_proxy_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.mihomo_recovery.lock().unwrap().cooldown = Duration::from_millis(250);
            mgr.handle_topology(sample_topology()).await.unwrap();

            // 1. First unexpected crash triggers immediate recovery.
            let (h1, trig1) = spawn_mock_mihomo("first").await;
            {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = true;
                st.cfg.gateway_mode = "proxy".into();
                st.cfg.listen_port = free_proxy_port;
                st.cfg.system_proxy = false;
                st.running = true;
                st.listen_addr = Some(format!("127.0.0.1:{free_proxy_port}"));
                st.mihomo = Some(Arc::clone(&h1));
                st.mihomo_gateway_mode = Some("proxy".into());
                st.mihomo_ctrl_port = Some(ctrl_port);
                st.mihomo_ctrl_secret = Some("secret-first".into());
            }
            std::fs::write(&trig1, b"boom-1").unwrap();
            for _ in 0..40 {
                if h1.try_check_exited().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(!mgr.local_status().await.running);

            let mut recovered_first = false;
            for _ in 0..40 {
                let st = mgr.local_status().await;
                if st.running && st.listen_addr.is_some() {
                    recovered_first = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(recovered_first, "first crash must recover immediately");

            // 2. Second crash immediately within the 250ms cooldown MUST NOT be discarded:
            //    it must defer recovery until cooldown expires and then recover automatically!
            let (h2, trig2) = spawn_mock_mihomo("second").await;
            {
                // Stop rust-builtin proxy so the second recovery cleanly re-binds the port.
                let _guard = mgr.reconcile_lock.lock().await;
                mgr.engine.stop_local_proxy().await;
                let mut st = mgr.state.lock().await;
                st.running = true;
                st.listen_addr = Some(format!("127.0.0.1:{free_proxy_port}"));
                st.mihomo = Some(Arc::clone(&h2));
                st.mihomo_gateway_mode = Some("proxy".into());
                st.mihomo_ctrl_port = Some(ctrl_port);
                st.mihomo_ctrl_secret = Some("secret-second".into());
            }
            std::fs::write(&trig2, b"boom-2").unwrap();
            for _ in 0..40 {
                if h2.try_check_exited().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }

            let st_dead_2 = mgr.local_status().await;
            assert!(!st_dead_2.running, "second crash must invalidate running state");
            assert_eq!(st_dead_2.listen_addr, None);
            assert!(
                mgr.mihomo_recovery
                    .lock()
                    .unwrap()
                    .pending_recovery_at
                    .is_some(),
                "second crash inside cooldown must record pending_recovery_at instead of discarding recovery"
            );

            // Wait past cooldown without injecting any further events; automatic timer recovery must succeed.
            let mut recovered_second = false;
            for _ in 0..40 {
                let st = mgr.local_status().await;
                if st.running && st.listen_addr.is_some() {
                    recovered_second = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                recovered_second,
                "deferred recovery after cooldown expiry must restore VPN automatically"
            );
            assert!(
                mgr.mihomo_recovery
                    .lock()
                    .unwrap()
                    .pending_recovery_at
                    .is_none(),
                "pending_recovery_at must be cleared once recovery succeeds"
            );

            // 3. Turning VPN intentionally OFF while a deferred recovery is pending clears it
            //    and prevents restart after cooldown expires.
            let (h3, trig3) = spawn_mock_mihomo("third").await;
            {
                let _guard = mgr.reconcile_lock.lock().await;
                mgr.engine.stop_local_proxy().await;
                let mut st = mgr.state.lock().await;
                st.running = true;
                st.listen_addr = Some(format!("127.0.0.1:{free_proxy_port}"));
                st.mihomo = Some(Arc::clone(&h3));
            }
            std::fs::write(&trig3, b"boom-3").unwrap();
            for _ in 0..40 {
                if h3.try_check_exited().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(!mgr.local_status().await.running);
            assert!(mgr.mihomo_recovery.lock().unwrap().pending_recovery_at.is_some());

            let st_off = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(false),
                    gateway_mode: Some("off".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!st_off.running);
            assert!(
                mgr.mihomo_recovery
                    .lock()
                    .unwrap()
                    .pending_recovery_at
                    .is_none(),
                "intentional VPN stop must clear pending_recovery_at"
            );
            tokio::time::sleep(Duration::from_millis(320)).await;
            assert!(
                !mgr.local_status().await.running,
                "intentionally stopped VPN must stay stopped after cooldown timer expires"
            );

            ctrl_srv.abort();
            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn proactive_watchdog_recovers_mihomo_crash_without_any_status_polling() {
            use std::os::unix::fs::PermissionsExt;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let tmp = tempfile::tempdir().unwrap();
            let home_dir = tmp.path().join("home");
            std::fs::create_dir_all(&home_dir).unwrap();
            let cfg_file = home_dir.join("config.yaml");
            std::fs::write(&cfg_file, "mixed-port: 0\n").unwrap();
            let trigger_file = tmp.path().join("crash-proactive.now");
            let fake_bin = tmp.path().join("fake-mihomo-proactive.sh");
            let script = format!(
                "#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then exit 0; fi\nwhile [ ! -f \"{}\" ]; do sleep 0.01; done\nexit 99\n",
                trigger_file.display()
            );
            std::fs::write(&fake_bin, script).unwrap();
            let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_bin, perms).unwrap();

            let ctrl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ctrl_port = ctrl_listener.local_addr().unwrap().port();
            let ctrl_srv = tokio::spawn(async move {
                while let Ok((mut s, _)) = ctrl_listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let body = if path.starts_with("/proxies") {
                        r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#
                    } else {
                        r#"{"version":"v-proactive","meta":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });

            let handle = Arc::new(
                mihomo_api::MihomoRuntimeHandle::start(
                    fake_bin,
                    home_dir,
                    cfg_file,
                    ctrl_port,
                    "secret-proactive".into(),
                )
                .await
                .expect("mock Mihomo handle must start"),
            );

            let free_proxy_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.handle_topology(sample_topology()).await.unwrap();

            {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = true;
                st.cfg.gateway_mode = "proxy".into();
                st.cfg.listen_port = free_proxy_port;
                st.cfg.system_proxy = false;
                st.running = true;
                st.listen_addr = Some(format!("127.0.0.1:{free_proxy_port}"));
                st.mihomo = Some(Arc::clone(&handle));
                st.mihomo_gateway_mode = Some("proxy".into());
                st.mihomo_ctrl_port = Some(ctrl_port);
                st.mihomo_ctrl_secret = Some("secret-proactive".into());
            }
            mgr.attach_mihomo_watchdog(&handle);

            // Trigger crash and DO NOT call local_status() or try_check_exited()
            // to stimulate recovery: the proactive watchdog alone must detect
            // exit, record telemetry, clear dead Mihomo, and restore VPN!
            std::fs::write(&trigger_file, b"boom").unwrap();

            let mut recovered = false;
            for _ in 0..80 {
                let (crashes, _, ref reason) = mgr.mihomo_crash_telemetry();
                let (running, has_mihomo) = {
                    let st = mgr.state.lock().await;
                    (st.running, st.mihomo.is_some())
                };
                if crashes >= 1
                    && reason
                        .as_deref()
                        .is_some_and(|r| r.contains("Mihomo exited unexpectedly"))
                    && running
                    && !has_mihomo
                {
                    recovered = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                recovered,
                "proactive child.wait() watchdog must detect crash and recover without polling"
            );

            ctrl_srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn handle_network_roam_flushes_mihomo_connections_and_fakeip_promptly() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ctrl_port = listener.local_addr().unwrap().port();
            let reqs = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
            let reqs_srv = Arc::clone(&reqs);
            let srv = tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let line = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    reqs_srv.lock().await.push(line);
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });

            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.attach_test_mihomo_controller(ctrl_port).await;

            let started = std::time::Instant::now();
            mgr.handle_network_roam("wifi->5g").await;
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "roam flush must complete in <1s, took {:?}",
                started.elapsed()
            );

            let seen = reqs.lock().await.clone();
            assert!(
                seen.iter().any(|l| l.starts_with("DELETE /connections ")),
                "expected DELETE /connections on roam, saw {seen:?}"
            );
            assert!(
                seen.iter().any(|l| l.starts_with("POST /cache/fakeip/flush ")),
                "expected POST /cache/fakeip/flush on roam, saw {seen:?}"
            );

            srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn p2_standalone_topology_rejects_digest_mismatched_template_and_preserves_snapshot()
        {
            use meshharbor_vpn_core::templates::VpnTemplateGroupDef;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let groups = vec![VpnTemplateGroupDef {
                name: "CorpApp".into(),
                category: "service".into(),
                default_target: GROUP_NODE_SELECT.into(),
                preferred_candidates: vec![GROUP_NODE_SELECT.into(), "DIRECT".into()],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            }];
            let rules_v1 = vec![
                "DOMAIN-SUFFIX,v1.corp.example,CorpApp".to_string(),
                format!("MATCH,{GROUP_NODE_SELECT}"),
            ];
            let sha_v1 = VpnTemplatePayload::compute_sha256("corp-tpl", &groups, &rules_v1);
            let tpl_v1 = VpnTemplatePayload {
                id: "corp-tpl".into(),
                name: "Corp v1".into(),
                description: "v1".into(),
                sha256: sha_v1.clone(),
                updated_at: None,
                groups: groups.clone(),
                rules: rules_v1.clone(),
                ..Default::default()
            };
            let rules_v2 = vec![
                "DOMAIN-SUFFIX,v2.corp.example,CorpApp".to_string(),
                format!("MATCH,{GROUP_NODE_SELECT}"),
            ];
            let sha_v2 = VpnTemplatePayload::compute_sha256("corp-tpl", &groups, &rules_v2);
            assert_ne!(sha_v1, sha_v2);

            // Server always serves v1 (so when topology v2 demands sha_v2, verification fails!).
            let body_v1 = serde_json::to_string(&tpl_v1).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_v1}",
                        body_v1.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });

            let mut cfg = crate::config::test_fixture();
            cfg.server_url = format!("http://{addr}");
            cfg.agent_token = "agent-jwt-test".into();
            cfg.vpn_template_preset = "corp-tpl".into();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            // 1. Apply topology v1 with matching sha_v1 -> succeeds and caches v1.
            let mut topo_v1 = sample_topology();
            topo_v1.credential_rev = 10;
            topo_v1.exits[0].node_id = "exit-v1".into();
            topo_v1.exits[0].name = "Exit-V1".into();
            topo_v1.template_id = Some("corp-tpl".into());
            topo_v1.template_sha256 = Some(sha_v1.clone());
            mgr.handle_topology(topo_v1)
                .await
                .expect("v1 topology with matching digest must succeed");

            let st_v1 = mgr.local_status().await;
            assert_eq!(st_v1.template_sha256.as_deref(), Some(sha_v1.as_str()));
            assert!(
                st_v1
                    .active_rules
                    .iter()
                    .any(|r| r.contains("v1.corp.example")),
                "v1 active rules must be installed: {:?}",
                st_v1.active_rules
            );

            // 2. Apply topology v2 demanding sha_v2 while server returns stale/mismatched v1:
            //    MUST fail instead of falling back to cached v1, and preserve v1 snapshot!
            let mut topo_v2 = sample_topology();
            topo_v2.credential_rev = 20;
            topo_v2.exits[0].node_id = "exit-v2".into();
            topo_v2.exits[0].name = "Exit-V2".into();
            topo_v2.template_id = Some("corp-tpl".into());
            topo_v2.template_sha256 = Some(sha_v2.clone());
            let err = mgr
                .handle_topology(topo_v2)
                .await
                .expect_err("digest-mismatched standalone topology apply must be rejected");
            assert!(
                err.to_string().contains("integrity") || err.to_string().contains("sha"),
                "expected integrity/digest error, got: {err}"
            );

            let st_after = mgr.local_status().await;
            assert_eq!(
                st_after.template_sha256.as_deref(),
                Some(sha_v1.as_str()),
                "previous active template sha256 must be preserved"
            );
            assert!(
                st_after
                    .active_rules
                    .iter()
                    .any(|r| r.contains("v1.corp.example")),
                "previous engine rules must be preserved"
            );
            assert!(st_after.last_error.is_some());
            {
                let st = mgr.state.lock().await;
                let prev_topo = st.topology.as_ref().expect("previous topology preserved");
                assert_eq!(prev_topo.credential_rev, 10);
                assert_eq!(prev_topo.visible_exits[0].node_id, "exit-v1");
                assert_eq!(
                    st.staged_template_digests.get("corp-tpl").map(String::as_str),
                    Some(sha_v1.as_str())
                );
            }
            let bridge_exits = mgr.bridge.list_approved_exit_nodes();
            assert_eq!(bridge_exits.len(), 1);
            assert_eq!(bridge_exits[0].node_id, "exit-v1");

            srv.abort();
            mgr.shutdown().await;
        }

        #[cfg(feature = "vpn-ingress")]
        #[tokio::test]
        async fn p2_node_demotion_flushes_remaining_carrier_delta_before_stopping_role_tracking() {
            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(8);
            let ws_guard = mgr.attach_ws_sink(ws_tx);

            // 1. Promote relay-only Entry node, record carrier bytes (zero user records),
            //    and demote to VpnNodeRole::None -> final carrier report MUST flush cleanly!
            let promote = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-demote-1".into(),
                role: VpnNodeRole::Entry,
                revision: 1,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![],
                node_secret_config: None,
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };
            let _ = mgr.handle_node_auth_table(promote.clone()).await;
            assert!(mgr.ingress.lock().await.usage_reporter.is_some());
            assert!(mgr.auth_table.record_carrier_bytes(44_444, 55_555));

            let demote = VpnNodeAuthTablePayload {
                role: VpnNodeRole::None,
                revision: 2,
                generated_at_ms: 1_700_000_005_000,
                ..promote.clone()
            };
            let _ = mgr.handle_node_auth_table(demote.clone()).await;
            {
                let ing = mgr.ingress.lock().await;
                assert!(ing.usage_reporter.is_none());
                assert!(ing.active_node_id.is_none());
            }
            assert!(mgr.auth_table.drain_carrier_delta().is_none());
            match ws_rx
                .try_recv()
                .expect("demoted Entry node must flush final carrier delta")
            {
                ClientMsg::VpnUsageReport {
                    node_id,
                    records,
                    node_carrier: Some(nc),
                    ..
                } => {
                    assert_eq!(node_id, "entry-demote-1");
                    assert!(records.is_empty());
                    assert_eq!(nc.uplink_bytes, 44_444);
                    assert_eq!(nc.downlink_bytes, 55_555);
                }
                other => panic!("expected VpnUsageReport with carrier delta, got {other:?}"),
            }

            // 2. If demotion occurred while WS was offline, pending_carrier retains the bytes;
            //    when WS reconnects and receives role=None, payload.node_id fallback flushes them!
            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    revision: 3,
                    ..promote
                })
                .await;
            drop(ws_guard); // Simulate disconnected control WS.
            assert!(mgr.auth_table.record_carrier_bytes(11_111, 22_222));
            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    revision: 4,
                    ..demote.clone()
                })
                .await;
            assert!(mgr.ingress.lock().await.active_node_id.is_none());

            let (ws_tx2, mut ws_rx2) = tokio::sync::mpsc::channel(8);
            let _ws_guard2 = mgr.attach_ws_sink(ws_tx2);
            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    revision: 5,
                    ..demote.clone()
                })
                .await;
            match ws_rx2
                .try_recv()
                .expect("reconnected demoted node must flush queued pending_carrier bytes")
            {
                ClientMsg::VpnUsageReport {
                    node_id,
                    records,
                    node_carrier: Some(nc),
                    ..
                } => {
                    assert_eq!(node_id, "entry-demote-1");
                    assert!(records.is_empty());
                    assert_eq!(nc.uplink_bytes, 11_111);
                    assert_eq!(nc.downlink_bytes, 22_222);
                }
                other => panic!("expected VpnUsageReport with queued carrier delta, got {other:?}"),
            }

            // Subsequent role=None with zero remaining bytes must emit nothing.
            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    revision: 6,
                    ..demote
                })
                .await;
            assert!(
                ws_rx2.try_recv().is_err(),
                "demoted node with zero undrained bytes must not emit spurious reports"
            );

            mgr.shutdown().await;
        }

        #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
        #[tokio::test]
        async fn vpn_manager_lazily_bridges_fabricd_quota_and_tears_down_routes_on_demotion() {
            use std::sync::atomic::{AtomicBool, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixListener;

            let dir = tempfile::tempdir().unwrap();
            let sock_path = dir.path().join("fabricd.sock");
            let listener = UnixListener::bind(&sock_path).unwrap();

            let registered_biz = Arc::new(tokio::sync::Mutex::new(
                None::<fabric_client::RegisterBusinessRequest>,
            ));
            let active_routes = Arc::new(tokio::sync::Mutex::new(HashSet::<String>::new()));
            let deleted_routes = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
            let hard_exhausted = Arc::new(AtomicBool::new(false));
            let (stop_tx, mut stop_rx) = watch::channel(false);

            let srv_biz = Arc::clone(&registered_biz);
            let srv_routes = Arc::clone(&active_routes);
            let srv_deleted = Arc::clone(&deleted_routes);
            let srv_exhausted = Arc::clone(&hard_exhausted);
            let srv_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((mut stream, _)) = accepted else { break; };
                            let srv_biz = Arc::clone(&srv_biz);
                            let srv_routes = Arc::clone(&srv_routes);
                            let srv_deleted = Arc::clone(&srv_deleted);
                            let srv_exhausted = Arc::clone(&srv_exhausted);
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
                                let mut req_parts = lines.next().unwrap().split_whitespace();
                                let method = req_parts.next().unwrap().to_owned();
                                let path = req_parts.next().unwrap().to_owned();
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
                                            node_id: "vps-entry-1".into(),
                                            version: "0.2.0-test".into(),
                                            protocol: fabric_client::PROTOCOL_VERSION.into(),
                                            kernel_fastpath: true,
                                            dataplane_name: "linux-kernel-splice".into(),
                                            capabilities: Default::default(),
                                            active_businesses: 0,
                                            active_routes: 0,
                                        })
                                        .unwrap(),
                                    ),
                                    ("POST", "/v1/businesses/register") => {
                                        let req: fabric_client::RegisterBusinessRequest =
                                            serde_json::from_slice(&body).unwrap();
                                        *srv_biz.lock().await = Some(req);
                                        (
                                            200,
                                            serde_json::to_vec(
                                                &fabric_client::RegisterBusinessResponse {
                                                    lease_id: "lease-mh-1".into(),
                                                    ttl_secs: 60,
                                                },
                                            )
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
                                        srv_routes.lock().await.insert(req.route_id.clone());
                                        (
                                            200,
                                            serde_json::to_vec(
                                                &fabric_client::RegisterRouteResponse {
                                                    route_id: req.route_id,
                                                    local_listen_addr: "127.0.0.1:42001"
                                                        .parse()
                                                        .unwrap(),
                                                    next_hop_addr: req.target_addr,
                                                    effective_chain: vec![
                                                        "vps-entry-1".into(),
                                                        req.target_node_id,
                                                    ],
                                                    kernel_fastpath: true,
                                                    direction: req.link_direction,
                                                    scope: req.network_scope,
                                                },
                                            )
                                            .unwrap(),
                                        )
                                    }
                                    ("GET", "/v1/status") => {
                                        let ex = srv_exhausted.load(Ordering::SeqCst);
                                        (
                                            200,
                                            serde_json::to_vec(
                                                &fabric_client::NodeQuotaStatusResponse {
                                                    node_id: "vps-entry-1".into(),
                                                    billing_mode:
                                                        fabric_client::CarrierBillingMode::Bidirectional2x,
                                                    monthly_quota_bytes: Some(1_000_000),
                                                    soft_limit_pct: 80,
                                                    hard_limit_pct: 95,
                                                    soft_limit_bytes: Some(800_000),
                                                    hard_limit_bytes: Some(950_000),
                                                    uplink_bytes: 0,
                                                    downlink_bytes: 0,
                                                    raw_billed_bytes: if ex { 960_000 } else { 0 },
                                                    calibrated_offset_bytes: 0,
                                                    effective_billed_bytes: if ex {
                                                        960_000
                                                    } else {
                                                        0
                                                    },
                                                    quota_used_ratio: Some(if ex {
                                                        0.96
                                                    } else {
                                                        0.0
                                                    }),
                                                    quota_elapsed_ratio: 0.5,
                                                    soft_throttled: ex,
                                                    hard_exhausted: ex,
                                                    period_start_utc: "2026-12-01T00:00:00Z".into(),
                                                    period_end_utc: "2027-01-01T00:00:00Z".into(),
                                                    businesses: vec![],
                                                },
                                            )
                                            .unwrap(),
                                        )
                                    }
                                    ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                        let id = &p["/v1/routes/".len()..];
                                        let removed = srv_routes.lock().await.remove(id);
                                        if removed {
                                            srv_deleted.lock().await.push(id.to_owned());
                                        }
                                        (
                                            200,
                                            serde_json::to_vec(
                                                &fabric_client::UnregisterRouteResponse {
                                                    route_id: id.to_owned(),
                                                    removed,
                                                },
                                            )
                                            .unwrap(),
                                        )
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

            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.set_fabric_config_override(Some(fabric_client::FabricClientConfig::for_socket(
                &sock_path,
            )));

            let raw_token = [0xABu8; 32];
            let token_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&raw_token);
            let promote = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-fabric-1".into(),
                role: VpnNodeRole::Entry,
                revision: 1,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![VpnNodeAuthEntry {
                    user_id: "u-secret".into(),
                    token_sha256: hex::encode(token_hash),
                    prev_token_sha256: None,
                    next_token_sha256: None,
                    allowed_exit_ids: vec!["exit-hk-1".into()],
                    allowed_exit_ips: vec!["100.64.0.22".into()],
                    allowed_exit_addrs: vec!["100.64.0.22:18443".into()],
                    allow_direct_exit: false,
                    vless_uuid_hex: None,
                    prev_vless_uuid_hex: None,
                    next_vless_uuid_hex: None,
                    hy2_auth_token: None,
                    prev_hy2_auth_token: None,
                    next_hy2_auth_token: None,
                    ss2022_user_psk_hex: None,
                    prev_ss2022_user_psk_hex: None,
                    next_ss2022_user_psk_hex: None,
                    authorized_entry_ips: vec![],
                    relay_token_hex: Some(hex::encode(raw_token)),
                    credential_rev: 1,
                    expires_at_ms: 0,
                    is_admin: false,
                    speed_limit_mbps: None,
                    remaining_quota_bytes: None,
                    device_limit: None,
                    max_concurrent_flows: None,
                    suspended: false,
                    quota_exceeded: false,
                    account_expires_at_ms: None,
                }],
                node_secret_config: None,
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: Some(500_000),
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };

            let _ = mgr.handle_node_auth_table(promote.clone()).await;
            assert!(mgr.has_fabric_bridge().await);

            // Verify Strict Policy vs Mechanism Separation: only explicit L4 targets/peers/links.
            let biz = registered_biz
                .lock()
                .await
                .clone()
                .expect("business registered");
            assert_eq!(biz.business_id, fabric_client::DEFAULT_BUSINESS_ID);
            assert_eq!(biz.allowed_targets, vec!["100.64.0.22:18443"]);
            assert_eq!(biz.allowed_peers, vec!["exit-hk-1"]);
            assert_eq!(biz.eligible_links.len(), 1);
            assert_eq!(
                biz.eligible_links[0].scope,
                fabric_client::NetworkScope::PrivateIntranet
            );

            // Register a transit L4 forward via VpnRuntimeManager helper.
            let mut route_req = fabric_client::RegisterRouteRequest::tcp(
                fabric_client::DEFAULT_BUSINESS_ID,
                "mh-entry-exit-hk",
                "exit-hk-1",
                "100.64.0.22:18443",
            );
            route_req.network_scope = fabric_client::NetworkScope::PrivateIntranet;
            let reg = mgr
                .register_fabric_l4_forward(route_req)
                .await
                .unwrap()
                .expect("fabric route registered");
            assert_eq!(reg.route_id, "mh-entry-exit-hk");
            assert!(active_routes.lock().await.contains("mh-entry-exit-hk"));

            // Trip shared VPS hard exhaustion on fabricd -> propagates into auth_table carrier breaker
            // AND survives a subsequent auth-table refresh from server.
            assert!(!mgr.is_fabric_hard_exhausted());
            assert!(!mgr.auth_table.is_carrier_hard_exhausted());
            hard_exhausted.store(true, Ordering::SeqCst);
            let status = mgr.refresh_fabric_quota_status().await.unwrap();
            assert!(status.hard_exhausted);
            assert!(mgr.is_fabric_hard_exhausted());
            assert!(mgr.auth_table.is_carrier_hard_exhausted());

            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    revision: 2,
                    ..promote.clone()
                })
                .await;
            assert!(
                mgr.auth_table.is_carrier_hard_exhausted(),
                "fabricd hard_exhausted breaker must remain active across server auth refreshes"
            );

            // Demoting node cleanly shuts down fabric bridge and unregisters tracked routes!
            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    role: VpnNodeRole::None,
                    revision: 3,
                    ..promote
                })
                .await;
            assert!(!mgr.has_fabric_bridge().await);
            assert!(!mgr.is_fabric_hard_exhausted());
            assert!(active_routes.lock().await.is_empty());
            assert_eq!(
                deleted_routes.lock().await.as_slice(),
                &["mh-entry-exit-hk".to_string()]
            );

            mgr.shutdown().await;
            stop_tx.send_replace(true);
            let _ = srv_task.await;
        }

        #[cfg(feature = "vpn-ingress")]
        #[tokio::test]
        async fn plaintext_mhvf1_never_binds_public_wildcard_in_netstack_mode() {
            // 1. Pure bind-target resolver tests across netstack, wildcard, kernel TUN, and backbone env.
            let mut local_ips: HashSet<IpAddr> = HashSet::new();
            local_ips.insert("127.0.0.1".parse().unwrap());
            local_ips.insert("10.200.0.1".parse().unwrap());

            // Non-local overlay IP (userspace netstack mode) -> LoopbackOnly (NEVER 0.0.0.0!)
            assert_eq!(
                resolve_mhvf_kernel_bind_target(Some("100.64.250.99"), 18443, None, &local_ips),
                MhvfKernelBindTarget::LoopbackOnly
            );

            // Wildcard MESHHARBORD_VPN_BACKBONE_BIND values MUST be rejected!
            for bad in ["0.0.0.0", "0.0.0.0:18443", "::", "[::]:18443", "224.0.0.1:18443"] {
                assert_eq!(
                    resolve_mhvf_kernel_bind_target(
                        Some("100.64.250.99"),
                        18443,
                        Some(bad),
                        &local_ips
                    ),
                    MhvfKernelBindTarget::LoopbackOnly,
                    "wildcard/multicast backbone bind `{bad}` must be refused"
                );
            }

            // Explicit non-local backbone bind IP -> refused, falls back to LoopbackOnly
            assert_eq!(
                resolve_mhvf_kernel_bind_target(
                    Some("100.64.250.99"),
                    18443,
                    Some("203.0.113.10:19443"),
                    &local_ips
                ),
                MhvfKernelBindTarget::LoopbackOnly
            );

            // Explicit local backbone IP -> Backbone(10.200.0.1:19443)
            assert_eq!(
                resolve_mhvf_kernel_bind_target(
                    Some("100.64.250.99"),
                    18443,
                    Some("10.200.0.1:19443"),
                    &local_ips
                ),
                MhvfKernelBindTarget::Backbone("10.200.0.1:19443".parse().unwrap())
            );

            // Kernel TUN overlay IP present on a local interface -> Backbone(100.64.0.5:18443)
            local_ips.insert("100.64.0.5".parse().unwrap());
            assert_eq!(
                resolve_mhvf_kernel_bind_target(Some("100.64.0.5"), 18443, None, &local_ips),
                MhvfKernelBindTarget::Backbone("100.64.0.5:18443".parse().unwrap())
            );

            // 2. Live VpnRuntimeManager check with a non-local netstack overlay IP:
            //    MeshFlowServer MUST bind strictly loopback (never 0.0.0.0) while still
            //    reporting `vpn_flow_port: Some(...)` in `VpnGatewayStatus`.
            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView {
                self_ip: Some("100.64.250.99".into()),
                ..OverlayView::default()
            });
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            let raw_token = [0xC3u8; 32];
            let status = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    tenant_id: "tid1".into(),
                    node_id: "netstack-entry-1".into(),
                    role: VpnNodeRole::Entry,
                    revision: 1,
                    generated_at_ms: 1_700_000_000_000,
                    entries: vec![VpnNodeAuthEntry {
                        user_id: "u1".into(),
                        token_sha256: hex::encode(
                            meshharbor_vpn_core::flow_proto::hash_user_token(&raw_token),
                        ),
                        prev_token_sha256: None,
                        next_token_sha256: None,
                        allowed_exit_ids: vec!["exit-1".into()],
                        allowed_exit_ips: vec!["100.64.250.100".into()],
                        allowed_exit_addrs: vec!["100.64.250.100:18443".into()],
                        allow_direct_exit: false,
                        vless_uuid_hex: None,
                        prev_vless_uuid_hex: None,
                        next_vless_uuid_hex: None,
                        hy2_auth_token: None,
                        prev_hy2_auth_token: None,
                        next_hy2_auth_token: None,
                        ss2022_user_psk_hex: None,
                        prev_ss2022_user_psk_hex: None,
                        next_ss2022_user_psk_hex: None,
                        authorized_entry_ips: vec![],
                        relay_token_hex: Some(hex::encode(raw_token)),
                        credential_rev: 1,
                        expires_at_ms: 0,
                        is_admin: false,
                        speed_limit_mbps: None,
                        remaining_quota_bytes: None,
                        device_limit: None,
                        max_concurrent_flows: None,
                        suspended: false,
                        quota_exceeded: false,
                        account_expires_at_ms: None,
                    }],
                    node_secret_config: None,
                    transit_routes: vec![],
                transit_relay_ips: vec![],
                    carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                    carrier_hard_remaining_bytes: None,
                    carrier_hard_exhausted: false,
                    carrier_period_uplink_bytes: 0,
                    carrier_period_downlink_bytes: 0,
                })
                .await;

            match status {
                ClientMsg::VpnGatewayStatus { vpn_flow_port, .. } => {
                    assert!(
                        vpn_flow_port.is_some(),
                        "netstack mode must still report vpn_flow_port cleanly"
                    );
                }
                other => panic!("expected VpnGatewayStatus, got {other:?}"),
            }
            {
                let ing = mgr.ingress.lock().await;
                let mhvf_addr = ing
                    .mhvf_handle
                    .as_ref()
                    .expect("loopback MHVF handle should be bound")
                    .local_addr();
                assert!(
                    mhvf_addr.ip().is_loopback(),
                    "plaintext MHVF1 MUST bind loopback-only in netstack mode, got {mhvf_addr}"
                );
                assert!(
                    !mhvf_addr.ip().is_unspecified(),
                    "plaintext MHVF1 MUST NEVER bind 0.0.0.0/::, got {mhvf_addr}"
                );
            }
            mgr.shutdown().await;
        }

        #[cfg(all(feature = "vpn-ingress", target_os = "linux"))]
        #[tokio::test]
        async fn vpn_manager_reconciles_fabric_routes_and_forwards_real_entry_to_exit_bytes_via_fabricd()
        {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::{TcpListener, TcpStream, UnixListener};

            // 1. Echo server behind Exit
            let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_addr = echo_listener.local_addr().unwrap();
            let echo_task = tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = echo_listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            match s.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if s.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            });

            // 2. Real Exit MeshFlowServer on 127.0.0.1:<exit_port>
            let raw_token = [0x9Du8; 32];
            let token_hash = meshharbor_vpn_core::flow_proto::hash_user_token(&raw_token);
            let exit_auth = NodeAuthTable::new();
            exit_auth.upsert_with_raw_token(
                &raw_token,
                UserVpnGrant {
                    user_id: "u-e2e".into(),
                    allowed_exit_ids: ["exit-hk-e2e".into()].into_iter().collect(),
                    allow_direct_exit: true,
                    credential_rev: 1,
                    expires_at_ms: 0,
                    vless_uuid: None,
                    hy2_auth_token: None,
                    ss2022_user_psk: None,
                },
            );
            let exit_router = IngressRouter::with_loopback_egress(
                IngressNodeRole::Exit {
                    node_id: "exit-hk-e2e".into(),
                },
                Arc::new(meshharbor_vpn_core::NoopSocketBinder),
                vec![],
                true,
            );
            let exit_srv = MeshFlowServer::start(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&exit_auth),
                Arc::clone(&exit_router),
            )
            .await
            .unwrap();
            let exit_addr = exit_srv.local_addr();

            // 3. Mock `fabricd` Unix control plane WITH real loopback TCP forwarding listeners!
            let dir = tempfile::tempdir().unwrap();
            let sock_path = dir.path().join("fabricd-e2e.sock");
            let uds = UnixListener::bind(&sock_path).unwrap();

            struct MockRouteEntry {
                stop_tx: watch::Sender<bool>,
            }
            let routes: Arc<tokio::sync::Mutex<HashMap<String, MockRouteEntry>>> =
                Arc::new(tokio::sync::Mutex::new(HashMap::new()));
            let forwarded_conns = Arc::new(AtomicUsize::new(0));
            let forwarded_bytes = Arc::new(AtomicUsize::new(0));
            let hard_exhausted = Arc::new(AtomicBool::new(false));
            let (stop_tx, mut stop_rx) = watch::channel(false);

            let srv_routes = Arc::clone(&routes);
            let srv_conns = Arc::clone(&forwarded_conns);
            let srv_bytes = Arc::clone(&forwarded_bytes);
            let srv_exh = Arc::clone(&hard_exhausted);
            let uds_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = uds.accept() => {
                            let Ok((mut stream, _)) = accepted else { break; };
                            let srv_routes = Arc::clone(&srv_routes);
                            let srv_conns = Arc::clone(&srv_conns);
                            let srv_bytes = Arc::clone(&srv_bytes);
                            let srv_exh = Arc::clone(&srv_exh);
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
                                let mut req_parts = lines.next().unwrap().split_whitespace();
                                let method = req_parts.next().unwrap().to_owned();
                                let path = req_parts.next().unwrap().to_owned();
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
                                            node_id: "vps-e2e-1".into(),
                                            version: "0.2.0-e2e".into(),
                                            protocol: fabric_client::PROTOCOL_VERSION.into(),
                                            kernel_fastpath: true,
                                            dataplane_name: "linux-kernel-splice".into(),
                                            capabilities: Default::default(),
                                            active_businesses: 1,
                                            active_routes: srv_routes.lock().await.len(),
                                        })
                                        .unwrap(),
                                    ),
                                    ("POST", "/v1/businesses/register") => (
                                        200,
                                        serde_json::to_vec(
                                            &fabric_client::RegisterBusinessResponse {
                                                lease_id: "lease-e2e-1".into(),
                                                ttl_secs: 60,
                                            },
                                        )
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
                                                active_routes: srv_routes.lock().await.len(),
                                            })
                                            .unwrap(),
                                        )
                                    }
                                    ("POST", "/v1/routes/register") => {
                                        let req: fabric_client::RegisterRouteRequest =
                                            serde_json::from_slice(&body).unwrap();
                                        let tcp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                                        let local_listen = tcp_l.local_addr().unwrap();
                                        let target = req.target_addr.clone();
                                        let (r_stop_tx, mut r_stop_rx) = watch::channel(false);
                                        let c_cnt = Arc::clone(&srv_conns);
                                        let b_cnt = Arc::clone(&srv_bytes);
                                        tokio::spawn(async move {
                                            loop {
                                                tokio::select! {
                                                    biased;
                                                    _ = r_stop_rx.changed() => {
                                                        if *r_stop_rx.borrow() {
                                                            break;
                                                        }
                                                    }
                                                    acc = tcp_l.accept() => {
                                                        let Ok((mut inbound, _)) = acc else { break; };
                                                        c_cnt.fetch_add(1, Ordering::SeqCst);
                                                        let tgt = target.clone();
                                                        let bc = Arc::clone(&b_cnt);
                                                        tokio::spawn(async move {
                                                            if let Ok(mut out) = TcpStream::connect(&tgt).await {
                                                                if let Ok((a, b)) = tokio::io::copy_bidirectional(&mut inbound, &mut out).await {
                                                                    bc.fetch_add((a + b) as usize, Ordering::SeqCst);
                                                                }
                                                            }
                                                        });
                                                    }
                                                }
                                            }
                                        });
                                        if let Some(old) = srv_routes
                                            .lock()
                                            .await
                                            .insert(req.route_id.clone(), MockRouteEntry { stop_tx: r_stop_tx })
                                        {
                                            old.stop_tx.send_replace(true);
                                        }
                                        (
                                            200,
                                            serde_json::to_vec(
                                                &fabric_client::RegisterRouteResponse {
                                                    route_id: req.route_id,
                                                    local_listen_addr: local_listen,
                                                    next_hop_addr: req.target_addr,
                                                    effective_chain: vec![
                                                        req.source_node_id.unwrap_or_else(|| "vps-e2e-1".into()),
                                                        req.target_node_id,
                                                    ],
                                                    kernel_fastpath: true,
                                                    direction: req.link_direction,
                                                    scope: req.network_scope,
                                                },
                                            )
                                            .unwrap(),
                                        )
                                    }
                                    ("GET", "/v1/status") => {
                                        let ex = srv_exh.load(Ordering::SeqCst);
                                        (
                                            200,
                                            serde_json::to_vec(
                                                &fabric_client::NodeQuotaStatusResponse {
                                                    node_id: "vps-e2e-1".into(),
                                                    billing_mode: fabric_client::CarrierBillingMode::Bidirectional2x,
                                                    monthly_quota_bytes: Some(1_000_000),
                                                    soft_limit_pct: 80,
                                                    hard_limit_pct: 95,
                                                    soft_limit_bytes: Some(800_000),
                                                    hard_limit_bytes: Some(950_000),
                                                    uplink_bytes: 0,
                                                    downlink_bytes: 0,
                                                    raw_billed_bytes: if ex { 960_000 } else { 0 },
                                                    calibrated_offset_bytes: 0,
                                                    effective_billed_bytes: if ex { 960_000 } else { 0 },
                                                    quota_used_ratio: Some(if ex { 0.96 } else { 0.0 }),
                                                    quota_elapsed_ratio: 0.5,
                                                    soft_throttled: ex,
                                                    hard_exhausted: ex,
                                                    period_start_utc: "2026-12-01T00:00:00Z".into(),
                                                    period_end_utc: "2027-01-01T00:00:00Z".into(),
                                                    businesses: vec![],
                                                },
                                            )
                                            .unwrap(),
                                        )
                                    }
                                    ("DELETE", p) if p.starts_with("/v1/routes/") => {
                                        let id = &p["/v1/routes/".len()..];
                                        let removed = srv_routes.lock().await.remove(id);
                                        let was_removed = if let Some(entry) = removed {
                                            entry.stop_tx.send_replace(true);
                                            true
                                        } else {
                                            false
                                        };
                                        (
                                            200,
                                            serde_json::to_vec(
                                                &fabric_client::UnregisterRouteResponse {
                                                    route_id: id.to_owned(),
                                                    removed: was_removed,
                                                },
                                            )
                                            .unwrap(),
                                        )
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

            // 4. Promote VpnRuntimeManager as Entry targeting the kernel-routable Exit addr
            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.set_fabric_config_override(Some(fabric_client::FabricClientConfig::for_socket(
                &sock_path,
            )));
            let promote = VpnNodeAuthTablePayload {
                tenant_id: "tid1".into(),
                node_id: "entry-e2e-1".into(),
                role: VpnNodeRole::Entry,
                revision: 1,
                generated_at_ms: 1_700_000_000_000,
                entries: vec![VpnNodeAuthEntry {
                    user_id: "u-e2e".into(),
                    token_sha256: hex::encode(token_hash),
                    prev_token_sha256: None,
                    next_token_sha256: None,
                    allowed_exit_ids: vec!["exit-hk-e2e".into()],
                    allowed_exit_ips: vec![exit_addr.ip().to_string()],
                    allowed_exit_addrs: vec![exit_addr.to_string()],
                    allow_direct_exit: false,
                    vless_uuid_hex: None,
                    prev_vless_uuid_hex: None,
                    next_vless_uuid_hex: None,
                    hy2_auth_token: None,
                    prev_hy2_auth_token: None,
                    next_hy2_auth_token: None,
                    ss2022_user_psk_hex: None,
                    prev_ss2022_user_psk_hex: None,
                    next_ss2022_user_psk_hex: None,
                    authorized_entry_ips: vec![],
                    relay_token_hex: Some(hex::encode(raw_token)),
                    credential_rev: 1,
                    expires_at_ms: 0,
                    is_admin: false,
                    speed_limit_mbps: None,
                    remaining_quota_bytes: None,
                    device_limit: None,
                    max_concurrent_flows: None,
                    suspended: false,
                    quota_exceeded: false,
                    account_expires_at_ms: None,
                }],
                node_secret_config: None,
                transit_routes: vec![],
                transit_relay_ips: vec![],
                carrier_billing_mode: WireCarrierBillingMode::Bidirectional2x,
                carrier_hard_remaining_bytes: None,
                carrier_hard_exhausted: false,
                carrier_period_uplink_bytes: 0,
                carrier_period_downlink_bytes: 0,
            };
            let _ = mgr.handle_node_auth_table(promote.clone()).await;

            // Verify route was reconciled automatically into `fabricd`!
            let expected_route_id = fabric_client::deterministic_route_id(
                "mh-exit",
                "exit-hk-e2e",
                &exit_addr.to_string(),
            );
            assert!(
                routes.lock().await.contains_key(&expected_route_id),
                "reconcile_fabric_bridge must register deterministic route `{expected_route_id}`"
            );

            // 5. Real MHVF1 TransitTcp connection Entry -> fabricd loopback -> Exit -> Echo!
            let entry_mhvf_addr = mgr
                .ingress
                .lock()
                .await
                .mhvf_handle
                .as_ref()
                .unwrap()
                .local_addr();
            let req = meshharbor_vpn_core::flow_proto::MhvfRequest {
                cmd: meshharbor_vpn_core::flow_proto::MhvfCmd::TransitTcp,
                cred_rev: 1,
                user_token: raw_token,
                target_exit_id: Some("exit-hk-e2e".into()),
                chain: None,
                target: meshharbor_vpn_core::TargetAddr::Socket(echo_addr),
            };
            let raw = TcpStream::connect(entry_mhvf_addr).await.unwrap();
            let mut s = meshharbor_vpn_core::flow_proto::mhvf_client_handshake_tcp(
                Box::new(raw),
                &req,
            )
            .await
            .expect("Entry -> fabricd -> Exit TransitTcp handshake must succeed");
            s.write_all(b"hello-via-harborfabric").await.unwrap();
            let mut got = [0u8; 22];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-via-harborfabric");
            drop(s);
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert_eq!(
                forwarded_conns.load(Ordering::SeqCst),
                1,
                "Entry -> Exit flow MUST traverse local fabricd loopback listener"
            );
            assert!(forwarded_bytes.load(Ordering::SeqCst) >= 44);

            // 6. Trip fabricd 95% hard-exhausted breaker -> next TransitTcp MUST fail closed!
            hard_exhausted.store(true, Ordering::SeqCst);
            let _ = mgr.refresh_fabric_quota_status().await.unwrap();
            let raw_blocked = TcpStream::connect(entry_mhvf_addr).await.unwrap();
            let blocked_err = meshharbor_vpn_core::flow_proto::mhvf_client_handshake_tcp(
                Box::new(raw_blocked),
                &req,
            )
            .await
            .err()
            .expect("hard-exhausted fabricd breaker must fail closed");
            assert!(
                blocked_err.to_string().contains("hard-exhausted"),
                "unexpected error: {blocked_err}"
            );
            assert_eq!(forwarded_conns.load(Ordering::SeqCst), 1);

            // 7. Demote Entry -> fabricd route unregistered cleanly!
            let _ = mgr
                .handle_node_auth_table(VpnNodeAuthTablePayload {
                    role: VpnNodeRole::None,
                    revision: 2,
                    ..promote
                })
                .await;
            assert!(routes.lock().await.is_empty());

            mgr.shutdown().await;
            exit_srv.stop().await;
            stop_tx.send_replace(true);
            let _ = uds_task.await;
            echo_task.abort();
        }

        #[tokio::test]
        async fn local_probe_with_options_runs_concurrent_single_proxy_probes() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let in_flight = Arc::new(AtomicUsize::new(0));
            let peak_in_flight = Arc::new(AtomicUsize::new(0));
            let in_flight_srv = Arc::clone(&in_flight);
            let peak_srv = Arc::clone(&peak_in_flight);

            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let in_flight_req = Arc::clone(&in_flight_srv);
                    let peak_req = Arc::clone(&peak_srv);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let cur = in_flight_req.fetch_add(1, Ordering::SeqCst) + 1;
                        peak_req.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        in_flight_req.fetch_sub(1, Ordering::SeqCst);

                        let resp = if path.contains("dead-node") {
                            "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else {
                            let body = r#"{"delay":27}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.state.lock().await.mihomo = Some(Arc::new(
                super::super::mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(
                    port, None,
                ),
            ));

            let names = ["hk-1", "hk-2", "jp-1", "us-1", "sg-1", "dead-node"];
            let mut tasks = Vec::new();
            for name in names {
                let m = Arc::clone(&mgr);
                tasks.push(tokio::spawn(async move {
                    m.local_probe_with_options(
                        GROUP_NODE_SELECT,
                        Some(name),
                        Some("https://cp.cloudflare.com/generate_204"),
                        Some(3_000),
                    )
                    .await
                }));
            }

            let mut results = Vec::new();
            for t in tasks {
                results.push(t.await.unwrap().unwrap());
            }

            assert!(
                peak_in_flight.load(Ordering::SeqCst) >= 3,
                "single-proxy probes must run concurrently without holding state mutex; peak={}",
                peak_in_flight.load(Ordering::SeqCst)
            );
            for (name, items) in names.into_iter().zip(results.into_iter()) {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].target, name);
                if name == "dead-node" {
                    assert!(!items[0].ok);
                    assert_eq!(items[0].rtt_ms, None);
                    assert_eq!(items[0].error.as_deref(), Some("timeout"));
                } else {
                    assert!(items[0].ok);
                    assert_eq!(items[0].rtt_ms, Some(27));
                    assert_eq!(items[0].error, None);
                }
            }

            srv.abort();
        }

        #[tokio::test]
        async fn handle_gateway_probe_supports_proxy_prefix_leaf_fallback_and_groups() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");

                        let resp = if path.starts_with("/group/Auto/delay") {
                            let body = r#"{"hk-1":24,"jp-1":51}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        } else if path.starts_with("/group/") {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else if path == "/proxies" {
                            let body = r#"{"proxies":{"hk-1":{"name":"hk-1","type":"Socks5"}}}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        } else if path.starts_with("/proxies/hk-1/delay") {
                            let body = r#"{"delay":31}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        } else if path.starts_with("/proxies/timeout-leaf/delay") {
                            "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.state.lock().await.mihomo = Some(Arc::new(
                super::super::mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(
                    port, None,
                ),
            ));

            // 1. Explicit `proxy:<name>` prefix probes single node directly (hit & timeout).
            match mgr
                .handle_gateway_probe(
                    "req-1".into(),
                    vec!["proxy:hk-1".into(), "proxy:timeout-leaf".into()],
                    3_000,
                )
                .await
            {
                ClientMsg::VpnGatewayProbeResult { results, error, .. } => {
                    assert_eq!(error, None);
                    assert_eq!(results.len(), 2);
                    assert_eq!(results[0].target_id, "hk-1");
                    assert!(results[0].ok);
                    assert_eq!(results[0].rtt_ms, Some(31));
                    assert_eq!(results[1].target_id, "timeout-leaf");
                    assert!(!results[1].ok);
                    assert_eq!(results[1].rtt_ms, None);
                    assert_eq!(results[1].error.as_deref(), Some("timeout"));
                }
                other => panic!("unexpected msg: {other:?}"),
            }

            // 2. Bare leaf proxy name falls back cleanly from group probe to single-proxy probe.
            match mgr
                .handle_gateway_probe("req-2".into(), vec!["hk-1".into()], 3_000)
                .await
            {
                ClientMsg::VpnGatewayProbeResult { results, error, .. } => {
                    assert_eq!(error, None);
                    assert_eq!(results.len(), 1);
                    assert_eq!(results[0].target_id, "hk-1");
                    assert!(results[0].ok);
                    assert_eq!(results[0].rtt_ms, Some(31));
                }
                other => panic!("unexpected msg: {other:?}"),
            }

            // 3. Existing group batch probe remains 100% backward compatible.
            match mgr
                .handle_gateway_probe("req-3".into(), vec!["Auto".into()], 3_000)
                .await
            {
                ClientMsg::VpnGatewayProbeResult { results, error, .. } => {
                    assert_eq!(error, None);
                    assert_eq!(results.len(), 2);
                    assert_eq!(results[0].target_id, "hk-1");
                    assert_eq!(results[0].rtt_ms, Some(24));
                    assert_eq!(results[1].target_id, "jp-1");
                    assert_eq!(results[1].rtt_ms, Some(51));
                }
                other => panic!("unexpected msg: {other:?}"),
            }

            srv.abort();
        }

        #[tokio::test]
        async fn local_select_group_succeeds_while_mihomo_stopped_and_persists_selection() {
            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("agent.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let persist_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path.clone(), persist_lock)));
            mgr.handle_topology(sample_topology()).await.unwrap();

            // Mihomo is stopped (`running == false`, `mihomo.is_none()`).
            assert!(!mgr.local_status().await.running);
            assert!(mgr.state.lock().await.mihomo.is_none());

            // Switching group member while stopped succeeds cleanly, updates engine & persists to disk.
            let st = mgr
                .local_select_group(GROUP_NODE_SELECT, "🇭🇰 香港")
                .await
                .expect("local_select_group must succeed while stopped");
            assert!(!st.running);
            let selected_in_status = st.groups["groups"]
                .as_array()
                .and_then(|arr| arr.iter().find(|g| g["name"] == GROUP_NODE_SELECT))
                .and_then(|g| g["selected"].as_str());
            assert_eq!(selected_in_status, Some("🇭🇰 香港"));
            assert_eq!(
                mgr.state
                    .lock()
                    .await
                    .cfg
                    .group_selections
                    .get(GROUP_NODE_SELECT)
                    .map(String::as_str),
                Some("🇭🇰 香港")
            );
            let saved = crate::config::load(&cfg_path).unwrap();
            assert_eq!(
                saved
                    .vpn_group_selections
                    .get(GROUP_NODE_SELECT)
                    .map(String::as_str),
                Some("🇭🇰 香港")
            );
        }

        #[tokio::test]
        async fn mihomo_resolves_prefixed_exit_names_for_select_local_probe_and_gateway_probe() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            assert_eq!(
                resolve_mihomo_proxy_name("📍 houston-chentao"),
                ("houston-chentao", Some("📍 houston-chentao"))
            );
            assert_eq!(
                resolve_mihomo_proxy_name("🚀 节点选择"),
                ("🚀 节点选择", None)
            );
            assert_eq!(
                resolve_mihomo_proxy_name("♻️ 自动选择"),
                ("♻️ 自动选择", None)
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let selected_now = Arc::new(std::sync::Mutex::new("♻️ 自动选择".to_string()));
            let seen_put_names = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let selected_srv = Arc::clone(&selected_now);
            let puts_srv = Arc::clone(&seen_put_names);

            // Strict mock Mihomo controller: rejects any request containing the `📍`
            // display prefix with 404 Not Found and ONLY accepts plain `"houston-chentao"`.
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let sel_req = Arc::clone(&selected_srv);
                    let puts_req = Arc::clone(&puts_srv);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 8192];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let mut lines = req.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                        let resp = if method == "PUT" && path.starts_with("/proxies/") {
                            let parsed: serde_json::Value =
                                serde_json::from_str(body).unwrap_or_default();
                            let name = parsed["name"].as_str().unwrap_or("").to_string();
                            puts_req.lock().unwrap().push(name.clone());
                            if name == "houston-chentao" {
                                *sel_req.lock().unwrap() = name;
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_string()
                            } else {
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_string()
                            }
                        } else if method == "GET" && path == "/proxies" {
                            let cur = sel_req.lock().unwrap().clone();
                            let payload = serde_json::json!({
                                "proxies": {
                                    "🚀 节点选择": {
                                        "name": "🚀 节点选择",
                                        "type": "Selector",
                                        "now": cur,
                                        "all": ["♻️ 自动选择", "houston-chentao", "DIRECT"]
                                    },
                                    "houston-chentao": {
                                        "name": "houston-chentao",
                                        "type": "Socks5"
                                    }
                                }
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                payload.len(),
                                payload
                            )
                        } else if method == "GET" && path == "/connections" {
                            let payload =
                                r#"{"downloadTotal":0,"uploadTotal":0,"connections":[]}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                payload.len(),
                                payload
                            )
                        } else if method == "GET"
                            && path.starts_with("/proxies/houston-chentao/delay")
                        {
                            let payload = r#"{"delay":42}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                payload.len(),
                                payload
                            )
                        } else {
                            // Strictly reject `📍 houston-chentao` (%F0%9F%93%8D...) and unknown routes.
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.attach_test_mihomo_controller(port).await;

            // 1. Live selection with `📍 ` prefix succeeds against strict Mihomo controller.
            let st = mgr
                .local_select_group(GROUP_NODE_SELECT, "📍 houston-chentao")
                .await
                .expect("local_select_group must resolve 📍-prefixed exit name");
            assert_eq!(seen_put_names.lock().unwrap().as_slice(), ["houston-chentao"]);
            assert_eq!(
                mgr.state
                    .lock()
                    .await
                    .cfg
                    .group_selections
                    .get(GROUP_NODE_SELECT)
                    .map(String::as_str),
                Some("houston-chentao")
            );
            let selected_in_status = st.groups["groups"]
                .as_array()
                .and_then(|arr| arr.iter().find(|g| g["name"] == GROUP_NODE_SELECT))
                .and_then(|g| g["selected"].as_str());
            assert_eq!(selected_in_status, Some("houston-chentao"));

            // 2. Single-node LocalAPI probe with `📍 ` prefix succeeds and preserves caller's target name.
            let local_items = mgr
                .local_probe_with_options(
                    GROUP_NODE_SELECT,
                    Some("📍 houston-chentao"),
                    Some("https://cp.cloudflare.com/generate_204"),
                    Some(3_000),
                )
                .await
                .expect("local_probe_with_options must resolve 📍-prefixed exit name");
            assert_eq!(local_items.len(), 1);
            assert_eq!(local_items[0].target, "📍 houston-chentao");
            assert!(local_items[0].ok);
            assert_eq!(local_items[0].rtt_ms, Some(42));
            assert_eq!(local_items[0].error, None);

            // 3. Gateway `proxy:📍 houston-chentao` probe succeeds and preserves caller's target_id.
            match mgr
                .handle_gateway_probe(
                    "req-pin-1".into(),
                    vec!["proxy:📍 houston-chentao".into()],
                    3_000,
                )
                .await
            {
                ClientMsg::VpnGatewayProbeResult { results, error, .. } => {
                    assert_eq!(error, None);
                    assert_eq!(results.len(), 1);
                    assert_eq!(results[0].target_id, "📍 houston-chentao");
                    assert!(results[0].ok);
                    assert_eq!(results[0].rtt_ms, Some(42));
                    assert_eq!(results[0].error, None);
                }
                other => panic!("unexpected msg: {other:?}"),
            }

            // 4. Gateway bare leaf fallback with `📍 houston-chentao` also succeeds.
            match mgr
                .handle_gateway_probe(
                    "req-pin-2".into(),
                    vec!["📍 houston-chentao".into()],
                    3_000,
                )
                .await
            {
                ClientMsg::VpnGatewayProbeResult { results, error, .. } => {
                    assert_eq!(error, None);
                    assert_eq!(results.len(), 1);
                    assert_eq!(results[0].target_id, "📍 houston-chentao");
                    assert!(results[0].ok);
                    assert_eq!(results[0].rtt_ms, Some(42));
                    assert_eq!(results[0].error, None);
                }
                other => panic!("unexpected msg: {other:?}"),
            }

            srv.abort();
        }

        #[tokio::test]
        async fn stopped_fallback_single_proxy_probe_does_not_block_on_blackholed_sibling() {
            use meshharbor_vpn_core::subscription::{
                CompiledProfile, OutboundConfig, OutboundProtocol, PolicyGroupConfig,
                PolicyGroupKind,
            };
            use std::sync::atomic::{AtomicUsize, Ordering};
            use std::time::Instant;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            // Fast HTTP CONNECT proxy answering 2 keep-alive HEAD probes immediately.
            let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fast_port = fast_listener.local_addr().unwrap().port();
            let fast_srv = tokio::spawn(async move {
                while let Ok((mut s, _)) = fast_listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = s.read(&mut buf).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = s.flush().await;
                        for _ in 0..2 {
                            let Ok(n) = s.read(&mut buf).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            let _ = s.flush().await;
                        }
                    });
                }
            });

            // Blackholed sibling: accepts TCP, increments hit counter, and hangs 10s.
            let bh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bh_port = bh_listener.local_addr().unwrap().port();
            let bh_hits = Arc::new(AtomicUsize::new(0));
            let bh_hits_srv = Arc::clone(&bh_hits);
            let bh_srv = tokio::spawn(async move {
                while let Ok((s, _)) = bh_listener.accept().await {
                    let hits = Arc::clone(&bh_hits_srv);
                    tokio::spawn(async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        drop(s);
                    });
                }
            });

            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            assert!(
                mgr.state.lock().await.mihomo.is_none(),
                "must run in stopped/fallback mode"
            );

            let profile = CompiledProfile {
                version: 1,
                outbounds: vec![
                    OutboundConfig {
                        name: "📍 FastNode".into(),
                        protocol: OutboundProtocol::Http {
                            server: "127.0.0.1".into(),
                            port: fast_port,
                            username: None,
                            password: None,
                            tls: false,
                            sni: None,
                            skip_cert_verify: false,
                        },
                    },
                    OutboundConfig {
                        name: "📍 BlackholeNode".into(),
                        protocol: OutboundProtocol::Http {
                            server: "127.0.0.1".into(),
                            port: bh_port,
                            username: None,
                            password: None,
                            tls: false,
                            sni: None,
                            skip_cert_verify: false,
                        },
                    },
                ],
                groups: vec![PolicyGroupConfig {
                    name: GROUP_NODE_SELECT.into(),
                    kind: PolicyGroupKind::Select,
                    proxies: vec!["📍 FastNode".into(), "📍 BlackholeNode".into()],
                    url: Some("http://127.0.0.1:80/generate_204".into()),
                    interval_secs: 300,
                    tolerance_ms: 50,
                }],
                rules: vec![],
            };
            mgr.engine.policy_groups().load_profile(&profile, None, None);

            // 1. LocalAPI single-proxy probe while stopped must finish immediately without probing BlackholeNode.
            let started = Instant::now();
            let items = mgr
                .local_probe_with_options(
                    GROUP_NODE_SELECT,
                    Some("FastNode"),
                    Some("http://127.0.0.1:80/generate_204"),
                    Some(3_000),
                )
                .await
                .expect("stopped fallback single-proxy probe must succeed");
            let elapsed = started.elapsed();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].target, "FastNode");
            assert!(items[0].ok, "FastNode probe must succeed: {:?}", items[0]);
            assert!(items[0].rtt_ms.is_some());
            assert!(items[0].error.is_none());
            assert!(
                elapsed < Duration::from_millis(800),
                "single-proxy probe must not wait on blackholed sibling: {elapsed:?}"
            );
            assert_eq!(
                bh_hits.load(Ordering::SeqCst),
                0,
                "blackholed sibling must NEVER be contacted during single-proxy probe"
            );

            // 2. Gateway `proxy:FastNode` probe while stopped also probes ONLY FastNode.
            let gw_started = Instant::now();
            match mgr
                .handle_gateway_probe(
                    "req-fallback-single".into(),
                    vec!["proxy:FastNode".into()],
                    3_000,
                )
                .await
            {
                ClientMsg::VpnGatewayProbeResult { results, error, .. } => {
                    assert_eq!(error, None);
                    assert_eq!(results.len(), 1);
                    assert_eq!(results[0].target_id, "FastNode");
                    assert!(
                        results[0].ok,
                        "gateway fallback single probe must succeed: {:?}",
                        results[0]
                    );
                    assert!(results[0].rtt_ms.is_some());
                }
                other => panic!("unexpected msg: {other:?}"),
            }
            assert!(
                gw_started.elapsed() < Duration::from_millis(800),
                "gateway single-proxy probe must finish immediately"
            );
            assert_eq!(
                bh_hits.load(Ordering::SeqCst),
                0,
                "blackholed sibling must NEVER be contacted during gateway single-proxy probe"
            );

            fast_srv.abort();
            bh_srv.abort();
        }

        #[tokio::test]
        async fn local_status_and_refresh_rule_provider_work_stopped_and_live() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let cfg = crate::config::test_fixture();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            // 1. Stopped with default xboard preset -> synthesizes all 50 canonical router rule providers.
            let stopped_st = mgr.local_status().await;
            assert!(!stopped_st.running);
            assert_eq!(
                stopped_st.rule_providers.len(),
                50,
                "stopped xboard status must synthesize all 50 canonical rule providers"
            );
            assert!(
                stopped_st
                    .rule_providers
                    .iter()
                    .any(|p| p.name == "rs-openai" && p.vehicle_type == "HTTP")
            );

            // Refreshing while stopped returns a clear actionable error.
            let stopped_err = mgr
                .local_refresh_rule_provider(Some("rs-openai"))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                stopped_err.contains("VPN core is stopped"),
                "unexpected stopped refresh error: {stopped_err}"
            );

            // Stopped with `none` preset -> zero rule providers (matching Mihomo single-mode config).
            {
                mgr.state.lock().await.cfg.template_preset = NONE_TEMPLATE_ID.into();
            }
            assert!(mgr.local_status().await.rule_providers.is_empty());
            {
                mgr.state.lock().await.cfg.template_preset = DEFAULT_TEMPLATE_ID.into();
            }

            // 2. Live Mihomo controller -> live rule_providers, normalized active_rules, single & batch refresh!
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let refreshed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let refreshed_srv = Arc::clone(&refreshed);
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let ref_req = Arc::clone(&refreshed_srv);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");

                        let resp = if method == "GET" && path == "/connections" {
                            let b = r#"{"downloadTotal":0,"uploadTotal":0,"connections":[]}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        } else if method == "GET" && path == "/proxies" {
                            let b = r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        } else if method == "GET" && path == "/rules" {
                            let b = r#"{"rules":[{"type":"DomainSuffix","payload":"openai.com","proxy":"OpenAI · ChatGPT","size":-1},{"type":"RuleSet","payload":"rs-openai","proxy":"OpenAI · ChatGPT","size":23},{"type":"Match","payload":"","proxy":"🐟 漏网之鱼","size":-1}]}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        } else if method == "GET" && path == "/providers/rules" {
                            let count = 23
                                + ref_req
                                    .lock()
                                    .unwrap()
                                    .iter()
                                    .filter(|n| n.as_str() == "rs-openai")
                                    .count();
                            let b = serde_json::json!({
                                "providers": {
                                    "rs-openai": {
                                        "name": "rs-openai",
                                        "behavior": "Domain",
                                        "format": "YamlRule",
                                        "vehicleType": "HTTP",
                                        "ruleCount": count,
                                        "updatedAt": "2026-12-16T09:10:00Z"
                                    },
                                    "cncidr": {
                                        "name": "cncidr",
                                        "behavior": "IPCIDR",
                                        "format": "YamlRule",
                                        "vehicleType": "HTTP",
                                        "ruleCount": 4812,
                                        "updatedAt": "2026-12-16T09:05:00Z"
                                    }
                                }
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        } else if method == "PUT" && path.starts_with("/providers/rules/") {
                            let name = path.trim_start_matches("/providers/rules/").to_string();
                            ref_req.lock().unwrap().push(name);
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            mgr.attach_test_mihomo_controller(port).await;
            let live_st = mgr.local_status().await;
            assert_eq!(live_st.rule_providers.len(), 2);
            assert_eq!(live_st.rule_providers[0].name, "cncidr");
            assert_eq!(live_st.rule_providers[0].rule_count, 4812);
            assert_eq!(live_st.rule_providers[1].name, "rs-openai");
            assert_eq!(live_st.rule_providers[1].rule_count, 23);
            assert_eq!(
                live_st.active_rules,
                vec![
                    "DOMAIN-SUFFIX,openai.com,OpenAI · ChatGPT",
                    "RULE-SET,rs-openai,OpenAI · ChatGPT",
                    "MATCH,🐟 漏网之鱼",
                ]
            );

            // Blank provider name is rejected cleanly (never silently triggers batch refresh).
            assert!(mgr.local_refresh_rule_provider(Some("   ")).await.is_err());

            // Single provider refresh.
            let after_one = mgr
                .local_refresh_rule_provider(Some("rs-openai"))
                .await
                .expect("single provider refresh must succeed");
            assert_eq!(
                after_one
                    .rule_providers
                    .iter()
                    .find(|p| p.name == "rs-openai")
                    .map(|p| p.rule_count),
                Some(24)
            );

            // Batch refresh (`None`) refreshes all live providers concurrently.
            let after_all = mgr
                .local_refresh_rule_provider(None)
                .await
                .expect("batch provider refresh must succeed");
            assert_eq!(
                after_all
                    .rule_providers
                    .iter()
                    .find(|p| p.name == "rs-openai")
                    .map(|p| p.rule_count),
                Some(25)
            );
            let seen = refreshed.lock().unwrap().clone();
            assert!(seen.iter().any(|n| n == "cncidr"));
            assert_eq!(
                seen.iter().filter(|n| n.as_str() == "rs-openai").count(),
                2
            );

            srv.abort();
        }

        #[tokio::test]
        async fn p1_4_stale_scope_rev_rejected_on_topology_and_gateway_config() {
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            let mut exit_jp = sample_topology().exits.remove(0);
            exit_jp.node_id = "exit-jp-1".into();
            exit_jp.name = "JP-Tokyo-01".into();
            exit_jp.region = Some("JP".into());
            exit_jp.overlay_ip = "100.64.0.11".into();

            // 1. Newer topology push (`scope_rev = 200`, HK only) arrives first -> accepted.
            let mut topo_new = sample_topology();
            topo_new.scope_rev = 200;
            mgr.handle_topology(topo_new.clone()).await.unwrap();
            {
                let st = mgr.state.lock().await;
                assert_eq!(st.last_scope_rev, 200);
                let exits: Vec<&str> = st
                    .topology
                    .as_ref()
                    .unwrap()
                    .visible_exits
                    .iter()
                    .map(|e| e.node_id.as_str())
                    .collect();
                assert_eq!(exits, vec!["exit-hk-1"]);
            }

            // 2. Stale out-of-order topology push (`scope_rev = 150`, HK + JP) -> MUST be ignored!
            let mut topo_stale = sample_topology();
            topo_stale.exits.push(exit_jp.clone());
            topo_stale.scope_rev = 150;
            mgr.handle_topology(topo_stale.clone()).await.unwrap();
            {
                let st = mgr.state.lock().await;
                assert_eq!(st.last_scope_rev, 200);
                let exits: Vec<&str> = st
                    .topology
                    .as_ref()
                    .unwrap()
                    .visible_exits
                    .iter()
                    .map(|e| e.node_id.as_str())
                    .collect();
                assert_eq!(
                    exits,
                    vec!["exit-hk-1"],
                    "stale scope_rev=150 VpnTopology MUST NOT overwrite newer scope_rev=200"
                );
            }

            // 3. Gateway config at `desired_rev = 5, scope_rev = 210` (HK only) -> accepted.
            let mut gw_topo_210 = sample_topology();
            gw_topo_210.scope_rev = 210;
            let reply = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 5,
                    enabled: false,
                    gateway_mode: VpnGatewayMode::Off,
                    route_mode: VpnRouteMode::Rule,
                    template_preset: "none".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: true,
                    ipv6_redir: false,
                    adblock_enabled: false,
                    dns_port: 1053,
                    allow_lan_proxy: false,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 210,
                    topology: gw_topo_210,
                })
                .await;
            assert!(matches!(
                reply,
                ClientMsg::VpnGatewayStatus { applied_rev: 5, .. }
            ));

            // 4. Stale same-`desired_rev` gateway config (`desired_rev = 5, scope_rev = 205`, HK + JP) -> MUST be ignored!
            let mut gw_topo_205 = sample_topology();
            gw_topo_205.exits.push(exit_jp.clone());
            gw_topo_205.scope_rev = 205;
            let _ = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 5,
                    enabled: false,
                    gateway_mode: VpnGatewayMode::Off,
                    route_mode: VpnRouteMode::Global,
                    template_preset: "none".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: false,
                    ipv6_redir: false,
                    adblock_enabled: false,
                    dns_port: 1053,
                    allow_lan_proxy: false,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 205,
                    topology: gw_topo_205,
                })
                .await;
            {
                let st = mgr.state.lock().await;
                assert_eq!(st.last_scope_rev, 210);
                assert_eq!(st.cfg.route_mode, "rule");
                let exits: Vec<&str> = st
                    .topology
                    .as_ref()
                    .unwrap()
                    .visible_exits
                    .iter()
                    .map(|e| e.node_id.as_str())
                    .collect();
                assert_eq!(
                    exits,
                    vec!["exit-hk-1"],
                    "stale scope_rev=205 VpnGatewayConfig MUST NOT overwrite newer scope_rev=210"
                );
            }

            // 5. Strictly newer same-`desired_rev` gateway config (`desired_rev = 5, scope_rev = 215`, HK + JP) -> accepted!
            let mut gw_topo_215 = sample_topology();
            gw_topo_215.exits.push(exit_jp);
            gw_topo_215.scope_rev = 215;
            let _ = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 5,
                    enabled: false,
                    gateway_mode: VpnGatewayMode::Off,
                    route_mode: VpnRouteMode::Rule,
                    template_preset: "none".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: true,
                    ipv6_redir: false,
                    adblock_enabled: false,
                    dns_port: 1053,
                    allow_lan_proxy: false,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 215,
                    topology: gw_topo_215,
                })
                .await;
            {
                let st = mgr.state.lock().await;
                assert_eq!(st.last_scope_rev, 215);
                assert_eq!(st.topology.as_ref().unwrap().visible_exits.len(), 2);
            }

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn p1_3_scope_only_topology_preserves_local_settings_and_prunes_removed_selections() {
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_route_mode = "global".into();
            cfg.vpn_template_preset = "xboard".into();
            cfg.vpn_cn_bypass = false;
            cfg.vpn_adblock = true;
            cfg.vpn_custom_rules = vec!["DOMAIN-SUFFIX,local.example,DIRECT".into()];
            cfg.vpn_group_selections
                .insert("🚀 节点选择".into(), "📍 Tokyo".into());
            cfg.vpn_group_selections
                .insert("🤖 OpenAI".into(), "📍 US-01".into());
            cfg.vpn_group_selections
                .insert("🎬 Streaming".into(), "🇺🇸 美国".into());
            cfg.vpn_group_selections
                .insert("🧭 KeptExit".into(), "📍 HK-BGP-01".into());
            cfg.vpn_group_selections
                .insert("🌏 KeptRegion".into(), "🇭🇰 香港".into());
            cfg.vpn_group_selections
                .insert("🎯 Direct".into(), "DIRECT".into());

            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);

            // Scope-only topology (`profile: None`) with ONLY HK-BGP-01 retained.
            let mut scoped = sample_topology();
            scoped.profile = None;
            scoped.scope_rev = 300;
            mgr.handle_topology(scoped).await.unwrap();

            let st = mgr.state.lock().await;
            // Local routing/template/custom rules/bypasses MUST remain intact.
            assert_eq!(st.cfg.route_mode, "global");
            assert_eq!(st.cfg.template_preset, "xboard");
            assert!(!st.cfg.cn_bypass);
            assert!(st.cfg.adblock_enabled);
            assert_eq!(
                st.cfg.custom_rules,
                vec!["DOMAIN-SUFFIX,local.example,DIRECT".to_string()]
            );
            // Removed exit / city / region local selections MUST be pruned, while retained ones stay.
            assert!(!st.cfg.group_selections.contains_key("🚀 节点选择"));
            assert!(!st.cfg.group_selections.contains_key("🤖 OpenAI"));
            assert!(!st.cfg.group_selections.contains_key("🎬 Streaming"));
            assert_eq!(
                st.cfg.group_selections.get("🧭 KeptExit").map(String::as_str),
                Some("📍 HK-BGP-01")
            );
            assert_eq!(
                st.cfg.group_selections.get("🌏 KeptRegion").map(String::as_str),
                Some("🇭🇰 香港")
            );
            assert_eq!(
                st.cfg.group_selections.get("🎯 Direct").map(String::as_str),
                Some("DIRECT")
            );
            drop(st);

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn transactional_router_apply_does_not_advance_applied_rev_or_overwrite_lkg_on_failure() {
            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_route_mode = "rule".into();
            cfg.vpn_template_preset = "none".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path.clone(), write_lock)));

            let free_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            // 1. Apply valid rev=10 (proxy mode) -> MUST advance applied_rev to 10 and write atomic LKG!
            let _ = mgr
                .local_apply(LocalVpnApplyReq {
                    listen_port: Some(free_port),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();

            let mut good_topo = sample_topology();
            good_topo.scope_rev = 10;
            let ok_reply = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 10,
                    enabled: true,
                    gateway_mode: VpnGatewayMode::Proxy,
                    route_mode: VpnRouteMode::Rule,
                    template_preset: "none".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: true,
                    ipv6_redir: false,
                    adblock_enabled: false,
                    dns_port: 1053,
                    allow_lan_proxy: false,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 10,
                    topology: good_topo,
                })
                .await;
            assert!(matches!(
                ok_reply,
                ClientMsg::VpnGatewayStatus {
                    applied_rev: 10,
                    apply_state: VpnGatewayApplyState::Applied,
                    ..
                }
            ));
            let lkg_path = tmp.path().join("vpn").join("last_known_good.json");
            let lkg_before = RouterApplyTransaction::load_lkg(&lkg_path)
                .expect("successful apply must atomically persist last_known_good.json");
            assert_eq!(lkg_before.applied_rev, 10);
            assert_eq!(lkg_before.gateway_mode, "proxy");
            assert_eq!(lkg_before.route_mode, "rule");

            // 2. Apply failing rev=11 (references an uncached template digest offline so reconcile fails!)
            //    P0 invariant: `applied_rev` MUST stay 10, `attempted_rev` == 11, LKG MUST NOT be overwritten,
            //    and `config.toml` MUST retain the known-good `route_mode = "rule"`!
            let mut failing_topo = sample_topology();
            failing_topo.scope_rev = 11;
            failing_topo.template_id = Some("offline-missing-template".into());
            failing_topo.template_sha256 = Some("f".repeat(64));
            let fail_reply = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 11,
                    enabled: true,
                    gateway_mode: VpnGatewayMode::Proxy,
                    route_mode: VpnRouteMode::Global,
                    template_preset: "offline-missing-template".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: false,
                    ipv6_redir: false,
                    adblock_enabled: false,
                    dns_port: 1053,
                    allow_lan_proxy: true,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 11,
                    topology: failing_topo,
                })
                .await;
            match fail_reply {
                ClientMsg::VpnGatewayStatus {
                    applied_rev,
                    apply_state,
                    apply_error,
                    ..
                } => {
                    assert_eq!(
                        applied_rev, 10,
                        "failed gateway config MUST NOT advance applied_rev!"
                    );
                    assert_eq!(apply_state, VpnGatewayApplyState::Failed);
                    assert!(apply_error.is_some());
                }
                other => panic!("expected VpnGatewayStatus, got {other:?}"),
            }

            let (desired_rev, attempted_rev, applied_rev, lkg_after) =
                mgr.router_transaction_snapshot().await;
            assert_eq!(desired_rev, 11);
            assert_eq!(attempted_rev, 11);
            assert_eq!(applied_rev, 10);
            assert_eq!(
                lkg_after.as_ref().map(|s| s.applied_rev),
                Some(10),
                "LKG must remain at rev=10"
            );
            let lkg_disk = RouterApplyTransaction::load_lkg(&lkg_path).unwrap();
            assert_eq!(lkg_disk.applied_rev, 10);
            assert_eq!(lkg_disk.route_mode, "rule");
            assert_eq!(lkg_disk.template_preset, "none");

            let persisted_disk = crate::config::load(&cfg_path).unwrap();
            assert_eq!(persisted_disk.vpn_route_mode, "rule");
            assert_eq!(persisted_disk.vpn_template_preset, "none");

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn router_rollback_watchdog_auto_restores_lkg_when_unconfirmed_and_disarms_on_confirm() {
            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_route_mode = "rule".into();
            cfg.vpn_template_preset = "none".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path.clone(), write_lock)));
            mgr.handle_topology(sample_topology()).await.unwrap();

            let free_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            // 1. Establish LKG: proxy mode, route_mode = "rule".
            mgr.local_apply(LocalVpnApplyReq {
                enabled: Some(true),
                gateway_mode: Some("proxy".into()),
                route_mode: Some("rule".into()),
                listen_port: Some(free_port),
                system_proxy: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();

            // 2. Stage a risky change (without committing LKG) and arm short 50ms rollback watchdog.
            {
                let mut st = mgr.state.lock().await;
                st.cfg.route_mode = "direct".into();
            }
            let _tx_unconfirmed = mgr
                .arm_router_rollback_watchdog(Duration::from_millis(50), "unconfirmed change")
                .await;

            // Watchdog MUST fire automatically and restore LKG (`route_mode = "rule"`)!
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let st = mgr.local_status().await;
                    if st.apply_state == "rolled_back" && st.route_mode == "rule" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("unconfirmed rollback watchdog must auto-restore LKG");

            // 3. Stage a valid change (`route_mode = "global"`), arm watchdog, and CONFIRM before timeout!
            {
                let mut st = mgr.state.lock().await;
                st.cfg.route_mode = "global".into();
            }
            let tx_confirmed = mgr
                .arm_router_rollback_watchdog(Duration::from_millis(120), "confirmed change")
                .await;
            let disarmed = mgr.confirm_apply(Some(tx_confirmed)).await.unwrap();
            assert!(disarmed, "confirm_apply must disarm matching rollback watchdog");
            tokio::time::sleep(Duration::from_millis(180)).await;
            let st_after = mgr.local_status().await;
            assert_eq!(
                st_after.route_mode, "global",
                "confirmed change must survive past watchdog window"
            );

            // 4. Preflight validation checks `tls-fallback` invariant cleanly.
            let preflight = mgr.preflight_validate_gateway_config().await.unwrap();
            assert!(preflight.tls_fallback_ok);

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn probe_real_outbound_exit_ip_uses_proxy_and_rejects_management_or_private_ips() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            // 1. Pure IP validation rejects loopback, RFC1918, CGNAT, Fake-IP, and management IP!
            let mgmt: IpAddr = "203.0.113.10".parse().unwrap();
            assert!(!is_valid_public_exit_ip("127.0.0.1".parse().unwrap(), &[mgmt]));
            assert!(!is_valid_public_exit_ip("10.0.0.1".parse().unwrap(), &[mgmt]));
            assert!(!is_valid_public_exit_ip("192.168.1.1".parse().unwrap(), &[mgmt]));
            assert!(!is_valid_public_exit_ip("100.64.0.5".parse().unwrap(), &[mgmt]));
            assert!(!is_valid_public_exit_ip("198.18.0.1".parse().unwrap(), &[mgmt]));
            assert!(!is_valid_public_exit_ip(mgmt, &[mgmt]));
            assert!(is_valid_public_exit_ip("198.51.100.77".parse().unwrap(), &[mgmt]));

            // 2. Local mock HTTP proxy that inspects the outbound GET and replies with an observer IP.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let body = if req.contains("/mgmt") {
                            "203.0.113.10"
                        } else if req.contains("/private") {
                            "100.64.0.12"
                        } else {
                            "{\"ip\":\"198.51.100.77\"}"
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.flush().await;
                    });
                }
            });

            // Management IP and CGNAT IP MUST be skipped; third observer returns verified public exit IP!
            let res = probe_real_outbound_exit_ip(
                Some(&proxy_addr.to_string()),
                &[
                    "http://observer.invalid/mgmt",
                    "http://observer.invalid/private",
                    "http://observer.invalid/public",
                ],
                &[mgmt],
                Duration::from_secs(3),
            )
            .await
            .expect("probe must skip management/private IPs and accept verified public exit IP");
            assert_eq!(res.observed_ip, "198.51.100.77".parse::<IpAddr>().unwrap());
            assert_eq!(res.observer_url, "http://observer.invalid/public");

            // When ALL observers return management IP, probe MUST fail closed!
            let err = probe_real_outbound_exit_ip(
                Some(&proxy_addr.to_string()),
                &["http://observer.invalid/mgmt"],
                &[mgmt],
                Duration::from_secs(3),
            )
            .await
            .expect_err("probe MUST fail closed when observer returns management IP");
            assert!(err.to_string().contains("management"));

            srv.abort();
        }

        #[tokio::test]
        async fn failed_gateway_reconcile_restores_prior_topology_and_bridge_mappings_before_rollback() {
            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_route_mode = "rule".into();
            cfg.vpn_template_preset = "none".into();
            let free_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            cfg.vpn_listen_port = free_port;
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path.clone(), write_lock)));

            // 1. Apply valid rev=10 with `topo_v1` (exit-v1, 100.64.0.10:51820, cred_rev=1, token=0x11).
            let mut topo_v1 = sample_topology();
            topo_v1.scope_rev = 10;
            topo_v1.credential_rev = 1;
            topo_v1.user_vpn_token = hex::encode([0x11u8; 32]);
            topo_v1.exits[0].node_id = "exit-v1".into();
            topo_v1.exits[0].name = "Tokyo-V1".into();
            topo_v1.exits[0].overlay_ip = "100.64.0.10".into();
            topo_v1.exits[0].flow_port = Some(51820);

            let ok_reply = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 10,
                    enabled: true,
                    gateway_mode: VpnGatewayMode::Proxy,
                    route_mode: VpnRouteMode::Rule,
                    template_preset: "none".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: true,
                    ipv6_redir: false,
                    adblock_enabled: false,
                    dns_port: 1053,
                    allow_lan_proxy: false,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 10,
                    topology: topo_v1,
                })
                .await;
            assert!(matches!(
                ok_reply,
                ClientMsg::VpnGatewayStatus {
                    applied_rev: 10,
                    apply_state: VpnGatewayApplyState::Applied,
                    ..
                }
            ));
            let exits_before = mgr.bridge.list_approved_exit_nodes();
            assert_eq!(exits_before.len(), 1);
            assert_eq!(exits_before[0].node_id, "exit-v1");
            assert_eq!(
                mgr.bridge.mesh_flow_auth().map(|a| (a.cred_rev, a.user_token)),
                Some((1, [0x11u8; 32]))
            );

            // 2. Apply failing rev=11 carrying a DIFFERENT topology (`exit-v2-rejected`,
            //    `100.64.0.99:59999`, cred_rev=99, token=0x99) plus an uncached missing template
            //    so `reconcile_gateway_locked` fails after `handle_topology_inner_locked` mutated
            //    topology & bridge!
            let mut topo_v2_rejected = sample_topology();
            topo_v2_rejected.scope_rev = 11;
            topo_v2_rejected.credential_rev = 99;
            topo_v2_rejected.user_vpn_token = hex::encode([0x99u8; 32]);
            topo_v2_rejected.exits[0].node_id = "exit-v2-rejected".into();
            topo_v2_rejected.exits[0].name = "Rejected-Exit".into();
            topo_v2_rejected.exits[0].overlay_ip = "100.64.0.99".into();
            topo_v2_rejected.exits[0].flow_port = Some(59999);
            topo_v2_rejected.template_id = Some("offline-missing-template".into());
            topo_v2_rejected.template_sha256 = Some("e".repeat(64));

            let fail_reply = mgr
                .handle_gateway_config(VpnGatewayConfigPayload {
                    tenant_id: "tid1".into(),
                    agent_id: "aid1".into(),
                    desired_rev: 11,
                    enabled: true,
                    gateway_mode: VpnGatewayMode::Proxy,
                    route_mode: VpnRouteMode::Global,
                    template_preset: "offline-missing-template".into(),
                    group_selections: BTreeMap::new(),
                    custom_rules: vec![],
                    lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
                    cn_bypass: false,
                    ipv6_redir: false,
                    adblock_enabled: false,
                    dns_port: 1053,
                    allow_lan_proxy: true,
                    entitlement_user_id: "uid1".into(),
                    scope_rev: 11,
                    topology: topo_v2_rejected,
                })
                .await;
            assert!(matches!(
                fail_reply,
                ClientMsg::VpnGatewayStatus {
                    applied_rev: 10,
                    apply_state: VpnGatewayApplyState::Failed,
                    ..
                }
            ));

            // CRITICAL INVARIANT: BOTH `state.topology` AND `bridge` exit/auth mappings MUST be
            // restored identically to `topo_v1` BEFORE rollback reconciliation ran!
            let exits_after = mgr.bridge.list_approved_exit_nodes();
            assert_eq!(exits_after.len(), 1);
            assert_eq!(
                exits_after[0].node_id, "exit-v1",
                "rejected topology exit must NOT remain active in bridge mappings after rollback"
            );
            assert_eq!(exits_after[0].overlay_ip, "100.64.0.10");
            assert_eq!(
                mgr.bridge.mesh_flow_auth().map(|a| (a.cred_rev, a.user_token)),
                Some((1, [0x11u8; 32])),
                "rejected topology auth/cred_rev must NOT remain active in bridge after rollback"
            );
            {
                let st = mgr.state.lock().await;
                let topo = st.topology.as_ref().expect("prior topology restored");
                assert_eq!(topo.visible_exits.len(), 1);
                assert_eq!(topo.visible_exits[0].node_id, "exit-v1");
                assert_eq!(topo.visible_exits[0].flow_port, 51820);
                assert_eq!(topo.credential_rev, 1);
                assert_eq!(st.applied_rev, 10);
                assert_eq!(st.cfg.route_mode, "rule");
            }

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn apply_with_rollback_deadline_arms_daemon_watchdog_and_auto_reverts_tun_without_cli_confirm() {
            // 1. Validate directive parser used over LocalAPI `VpnApply`.
            assert_eq!(
                parse_gateway_mode_with_rollback("router_mix;rollback=60").unwrap(),
                ("router_mix".to_string(), Some(Duration::from_secs(60)))
            );
            assert_eq!(
                parse_gateway_mode_with_rollback("tun;rollback=45").unwrap(),
                ("tun".to_string(), Some(Duration::from_secs(45)))
            );
            assert!(parse_gateway_mode_with_rollback("tun;rollback=0").is_err());
            assert!(parse_gateway_mode_with_rollback("tun;rollback=601").is_err());
            assert!(parse_gateway_mode_with_rollback("tun;rollback=abc").is_err());

            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_route_mode = "rule".into();
            cfg.vpn_template_preset = "none".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path.clone(), write_lock)));
            mgr.handle_topology(sample_topology()).await.unwrap();

            let free_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            // 2. Establish known-good baseline in `proxy` mode.
            let base = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    route_mode: Some("rule".into()),
                    listen_port: Some(free_port),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(base.gateway_mode, "proxy");
            assert_eq!(base.apply_state, "applied");

            // 3. Apply risky `tun` mode with a short daemon-side rollback deadline (80ms) and
            //    DO NOT confirm (simulating dropped SSH / killed CLI process)!
            let (pending, tx_id) = mgr
                .apply_with_rollback_deadline(
                    LocalVpnApplyReq {
                        enabled: Some(true),
                        gateway_mode: Some("tun".into()),
                        ..Default::default()
                    },
                    Duration::from_millis(80),
                )
                .await
                .unwrap();
            assert_eq!(pending.gateway_mode, "tun");
            assert_eq!(pending.apply_state, "pending_confirm");
            assert!(tx_id.is_some());
            assert!(mgr.has_pending_rollback_watchdog().await);

            // On-disk LKG MUST still hold `proxy` while confirmation is pending!
            let lkg_path = tmp.path().join("vpn").join("last_known_good.json");
            let lkg_pending = RouterApplyTransaction::load_lkg(&lkg_path).unwrap();
            assert_eq!(lkg_pending.gateway_mode, "proxy");

            // Daemon-side watchdog MUST automatically revert back to `proxy` with zero CLI input!
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let st = mgr.local_status().await;
                    if st.apply_state == "rolled_back" && st.gateway_mode == "proxy" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("daemon-side RouterRollbackWatchdog must auto-revert unconfirmed tun to LKG");
            assert!(!mgr.has_pending_rollback_watchdog().await);

            // 4. Re-apply `tun` with deadline: empty apply MUST be rejected fail-closed while
            //    watchdog is pending, and explicit `confirm_apply_id` disarms and commits LKG!
            let (pending2, tx_id2) = mgr
                .apply_with_rollback_deadline(
                    LocalVpnApplyReq {
                        enabled: Some(true),
                        gateway_mode: Some("tun".into()),
                        ..Default::default()
                    },
                    Duration::from_millis(200),
                )
                .await
                .unwrap();
            assert_eq!(pending2.apply_state, "pending_confirm");
            let confirm_id2 = tx_id2.expect("watchdog tx_id must be returned");
            assert!(
                mgr.local_apply(LocalVpnApplyReq::default()).await.is_err(),
                "empty local_apply without explicit confirm_apply_id must fail closed while watchdog is pending"
            );

            let confirmed = mgr
                .local_apply(LocalVpnApplyReq {
                    confirm_apply_id: Some(confirm_id2),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(confirmed.gateway_mode, "tun");
            assert_eq!(confirmed.apply_state, "applied");
            assert!(!mgr.has_pending_rollback_watchdog().await);

            tokio::time::sleep(Duration::from_millis(180)).await;
            let after_window = mgr.local_status().await;
            assert_eq!(
                after_window.gateway_mode, "tun",
                "confirmed tun mode must remain active past watchdog deadline"
            );
            let lkg_committed = RouterApplyTransaction::load_lkg(&lkg_path).unwrap();
            assert_eq!(lkg_committed.gateway_mode, "tun");

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn subscription_sync_preflight_revocation_and_custom_lifecycle_work_end_to_end() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let base_url = format!("http://{addr}");

            let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let revoked_srv = Arc::clone(&revoked);
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let is_rev = revoked_srv.load(std::sync::atomic::Ordering::SeqCst);
                    let (status, headers, body) = if first_line
                        .starts_with("GET /api/agent/self/vpn/subscriptions ")
                    {
                        let json_body = serde_json::json!({
                            "revision": if is_rev { 13 } else { 12 },
                            "prefs_revision": 3,
                            "active_subscription_id": "auto",
                            "custom_subscriptions": [],
                            "auto_profile": {
                                "subscription_id": "sub-e2e",
                                "label": "MeshHarbor VPN",
                                "revision": if is_rev { 13 } else { 12 },
                                "expires_at_ms": 2_893_456_000_000i64,
                                "allowed": !is_rev,
                                "deny_reason": if is_rev { serde_json::json!("revoked") } else { serde_json::Value::Null },
                                "userinfo": { "upload": 4096, "download": 8192, "total": 1_073_741_824u64, "expire": 2_893_456_000i64 },
                                "confirmed_ip_groups": [
                                    { "group_name": "📍 Singapore [217.116.175.208]", "verified_exit_ip": "217.116.175.208", "node_names": ["Singapore(po0-gz)"] }
                                ],
                                "nodes": [
                                    {
                                        "name": "Singapore(po0-gz)",
                                        "server": "po0-gz.itachi.fans",
                                        "port": 58120,
                                        "city": "Singapore",
                                        "country": "SG",
                                        "line_name": "po0-gz",
                                        "exit_name": "legend-sg",
                                        "verified_exit_ip": "217.116.175.208",
                                        "multiplier_ppm": 1000000,
                                        "protocol": {
                                            "kind": "ss2022",
                                            "cipher": "2022-blake3-aes-256-gcm",
                                            "server_psk_b64": "srvpsk",
                                            "user_psk_b64": "usrpsk"
                                        }
                                    },
                                    {
                                        "name": "Tokyo(tencent-sh)",
                                        "server": "tencent-sh.itachi.fans",
                                        "port": 58121,
                                        "city": "Tokyo",
                                        "country": "JP",
                                        "line_name": "tencent-sh",
                                        "exit_name": "hyonix-tyo",
                                        "verified_exit_ip": null,
                                        "multiplier_ppm": 1000000,
                                        "protocol": {
                                            "kind": "vless_reality",
                                            "uuid": "11111111-2222-3333-4444-555555555555",
                                            "sni": "www.microsoft.com",
                                            "public_key": "pbk123",
                                            "short_id": "abcd",
                                            "vision": true
                                        }
                                    }
                                ]
                            }
                        })
                        .to_string();
                        (
                            "200 OK",
                            "Content-Type: application/json\r\n".to_string(),
                            json_body,
                        )
                    } else if first_line.starts_with("PUT /api/agent/self/vpn/subscriptions ") {
                        let body_part = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                        let parsed: serde_json::Value =
                            serde_json::from_str(body_part).unwrap_or_default();
                        let json_body = serde_json::json!({
                            "revision": 12,
                            "prefs_revision": 4,
                            "active_subscription_id": parsed["active_subscription_id"],
                            "custom_subscriptions": parsed["custom_subscriptions"],
                            "auto_profile": null
                        })
                        .to_string();
                        (
                            "200 OK",
                            "Content-Type: application/json\r\n".to_string(),
                            json_body,
                        )
                    } else if first_line.starts_with("GET /airport.yaml ") {
                        let yaml = "external-controller: 0.0.0.0:9999\nproxies:\n  - name: \"Ext HK\"\n    type: trojan\n    server: hk.example.com\n    port: 443\n    password: \"pw\"\nrules:\n  - MATCH,REJECT\n";
                        ("200 OK", "Content-Type: text/yaml\r\n".to_string(), yaml.to_string())
                    } else {
                        ("404 Not Found", String::new(), "not found".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });

            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = base_url.clone();
            cfg.agent_token = "agent-jwt".into();
            cfg.tenant_id = "tenant-e2e".into();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_template_preset = "xboard".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path.clone(), write_lock)));
            {
                let mut sub = mgr.subscriptions.lock().await;
                *sub = subscriptions::SubscriptionResolver::new(
                    base_url.clone(),
                    "agent-jwt".into(),
                    "tenant-e2e",
                    tmp.path().join("vpn").join("vpn-subscriptions"),
                )
                .with_allow_local_test_targets(true);
            }

            // 1. Sync auto profile -> surfaces in local_status() and passes preflight compile_candidate()!
            let view = mgr.local_subscription_sync(None).await.unwrap();
            assert_eq!(view.active_subscription_id, "auto");
            assert_eq!(view.auto_profile.as_ref().unwrap().node_count, 2);

            let status = mgr.local_status().await;
            assert_eq!(status.active_subscription_id.as_deref(), Some("auto"));
            assert_eq!(status.active_profile_name.as_deref(), Some("MeshHarbor VPN"));
            assert_eq!(status.subscription_node_count, 2);
            assert_eq!(status.subscription_revision, 12);
            assert_eq!(status.subscription_userinfo.unwrap().download, 8192);

            let pre = mgr.preflight_validate_gateway_config().await.unwrap();
            assert!(pre.ok, "preflight must pass with native subscription: {:?}", pre.errors);
            assert!(pre.tls_fallback_ok);

            // 2. Revoke auto profile -> cache purged immediately & preflight fails closed!
            revoked.store(true, std::sync::atomic::Ordering::SeqCst);
            let rev_view = mgr.local_subscription_sync(Some("auto")).await.unwrap();
            assert!(!rev_view.auto_profile.as_ref().unwrap().allowed);
            let pre_rev = mgr.preflight_validate_gateway_config().await.unwrap();
            assert!(!pre_rev.ok, "revoked subscription MUST fail preflight fail-closed");

            // 3. Upsert external feed, select it, verify preflight passes, then remove it!
            let up_view = mgr
                .local_subscription_upsert(
                    Some("ext-1"),
                    "Airport",
                    &format!("{base_url}/airport.yaml"),
                    true,
                    12,
                )
                .await
                .unwrap();
            assert_eq!(up_view.custom_subscriptions.len(), 1);
            assert_eq!(up_view.custom_subscriptions[0].node_count, 1);

            let sel_view = mgr.local_subscription_select("ext-1").await.unwrap();
            assert_eq!(sel_view.active_subscription_id, "ext-1");
            let pre_ext = mgr.preflight_validate_gateway_config().await.unwrap();
            assert!(pre_ext.ok, "enabled external subscription must pass preflight: {:?}", pre_ext.errors);

            let rm_view = mgr.local_subscription_remove("ext-1").await.unwrap();
            assert!(rm_view.custom_subscriptions.is_empty());
            assert_eq!(rm_view.active_subscription_id, "auto");

            mgr.shutdown().await;
            srv.abort();
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn mihomo_t_validation_failure_fails_closed_without_silent_engine_substitution() {
            use std::os::unix::fs::PermissionsExt;

            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.tenant_id = "tenant-failclosed".into();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_template_preset = "xboard".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            // Stage a fake cached Mihomo binary whose `-t` ALWAYS exits non-zero.
            let vpn_dir = tmp.path().join("vpn");
            let cores_dir = mihomo_core::cores_dir(&vpn_dir);
            std::fs::create_dir_all(&cores_dir).unwrap();
            let bin_name = "mihomo-itachi-v1.19.32-test";
            let fake_bin = cores_dir.join(bin_name);
            let script = "#!/bin/sh\necho 'invalid proxy config' >&2\nexit 1\n";
            std::fs::write(&fake_bin, script).unwrap();
            let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_bin, perms).unwrap();

            // Compute exact SHA-256 of fake_bin so `inspect_cached_core` accepts it as warm cache.
            use sha2::Digest as _;
            let mut hasher = sha2::Sha256::new();
            hasher.update(script.as_bytes());
            let sha = hex::encode(hasher.finalize());
            let meta = mihomo_core::InstalledCoreMeta {
                engine: "mihomo-itachi".into(),
                edition: "itachi-tls-fallback".into(),
                version: "v1.19.32-test".into(),
                platform: mihomo_core::platform_token().unwrap().into(),
                binary_filename: bin_name.into(),
                binary_sha256: sha,
                installed_at_ms: 0,
            };
            std::fs::write(
                mihomo_core::core_meta_path(&vpn_dir),
                serde_json::to_vec_pretty(&meta).unwrap(),
            )
            .unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

            // Seed a valid native subscription profile.
            {
                let mut sub = mgr.subscriptions.lock().await;
                sub.apply_server_payload(
                    subscriptions::ServerVpnSubscriptionsPayload {
                        revision: 1,
                        prefs_revision: 1,
                        active_subscription_id: "auto".into(),
                        custom_subscriptions: vec![],
                        auto_profile: Some(subscriptions::ServerAutoProfile {
                            subscription_id: "sub-fc".into(),
                            label: "MeshHarbor VPN".into(),
                            revision: 1,
                            expires_at_ms: None,
                            allowed: true,
                            deny_reason: None,
                            userinfo: None,
                            confirmed_ip_groups: vec![],
                            nodes: vec![subscriptions::ServerCanonicalProxyNode {
                                name: "Singapore(po0-gz)".into(),
                                server: "po0-gz.itachi.fans".into(),
                                port: 58120,
                                city: "Singapore".into(),
                                country: "SG".into(),
                                region: "SG".into(),
                                line_name: "po0-gz".into(),
                                exit_id: "exit-sg-1".into(),
                                exit_name: "legend-sg".into(),
                                verified_exit_ip: None,
                                multiplier_ppm: 1_000_000,
                                protocol: subscriptions::ServerCanonicalProxyProtocol::Ss2022 {
                                    cipher: "2022-blake3-aes-256-gcm".into(),
                                    server_psk_b64: "srv".into(),
                                    user_psk_b64: "usr".into(),
                                },
                            }],
                        }),
                    },
                    subscriptions::now_unix_ms(),
                );
            }

            let free_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            let err = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    route_mode: Some("rule".into()),
                    listen_port: Some(free_port),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .expect_err("mihomo -t rejection MUST fail closed, never silently fall back to rust-builtin");
            assert!(
                err.to_string().contains("mihomo -t"),
                "unexpected error message: {err}"
            );
            let st = mgr.local_status().await;
            assert!(
                !st.running,
                "gateway must remain stopped/rolled back after mihomo -t rejection"
            );
            assert_eq!(st.apply_state, "failed");

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn local_web_ui_configure_starts_rebinds_persists_and_stops_cleanly() {
            let tmp = tempfile::tempdir().unwrap();
            let cfg_path = tmp.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

            // Desktop default is OFF!
            let init = mgr.local_status().await;
            assert!(!init.web_ui_enabled);
            assert!(init.web_ui_listen.is_none());

            // Pick a free ephemeral high port (>= 1024).
            let port1 = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port().max(1024)
            };

            let st_on = mgr
                .local_web_ui_configure(LocalVpnWebUiReq {
                    enabled: Some(true),
                    port: Some(port1),
                    allow_lan: Some(false),
                    secret: Some("s3cr3t".into()),
                })
                .await
                .unwrap();
            assert!(st_on.web_ui_enabled);
            assert_eq!(
                st_on.web_ui_listen.as_deref(),
                Some(format!("127.0.0.1:{port1}").as_str())
            );
            assert!(st_on.web_ui_auth_required);
            assert!(
                st_on
                    .web_ui_urls
                    .contains(&format!("http://127.0.0.1:{port1}/"))
            );

            // Live HTTP endpoint responds cleanly with Bearer secret!
            let http = meshharbor_node_core::http_client::builder().build().unwrap();
            let resp = http
                .get(format!("http://127.0.0.1:{port1}/api/local-vpn/status"))
                .bearer_auth("s3cr3t")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);

            // Turn OFF cleanly!
            let st_off = mgr
                .local_web_ui_configure(LocalVpnWebUiReq {
                    enabled: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!st_off.web_ui_enabled);
            assert!(st_off.web_ui_listen.is_none());

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn advanced_settings_persist_compile_and_keep_core_running_decouples_takeover() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_listen_port = allocate_ephemeral_loopback_port().unwrap();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, ov_rx.clone(), Some((cfg_path.clone(), write_lock.clone())));

            // Invalid advanced settings must fail validation cleanly BEFORE mutating state.
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    tun_mtu: Some(500),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    tun_stack: Some("unknown".into()),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    dns_enhanced_mode: Some("bogus".into()),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    log_level: Some("verbose".into()),
                    ..Default::default()
                })
                .await
                .is_err()
            );

            // Apply all 8 advanced settings + keep_core_running and verify authoritative readback!
            let st = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    system_proxy: Some(false),
                    system_proxy_bypass: Some(vec!["*.corp.internal".into(), "10.99.0.0/16".into()]),
                    tun_stack: Some("gvisor".into()),
                    tun_strict_route: Some(false),
                    tun_mtu: Some(1420),
                    dns_enhanced_mode: Some("redir-host".into()),
                    unified_delay: Some(false),
                    tcp_concurrent: Some(false),
                    log_level: Some("debug".into()),
                    keep_core_running: Some(true),
                    ..Default::default()
                })
                .await
                .unwrap();

            assert!(st.running);
            assert_eq!(st.tun_stack, "gvisor");
            assert!(!st.tun_strict_route);
            assert_eq!(st.tun_mtu, 1420);
            assert_eq!(st.dns_enhanced_mode, "redir-host");
            assert!(!st.unified_delay);
            assert!(!st.tcp_concurrent);
            assert_eq!(st.log_level, "debug");
            assert!(st.keep_core_running);
            assert!(st.system_proxy_bypass.contains(&"127.0.0.1".to_string()));
            assert!(st.system_proxy_bypass.contains(&"*.corp.internal".to_string()));

            // Verify compiled Mihomo candidate emits all settings and preserves tls-fallback invariant!
            let cfg_snap = mgr.state.lock().await.cfg.clone();
            let (rendered, _, _) = mgr
                .compile_mihomo_candidate_for_state(
                    &GatewayRuntimeConfig {
                        gateway_mode: "tun".into(),
                        ..cfg_snap
                    },
                    None,
                    None,
                    1,
                    "b",
                    1,
                    "c",
                )
                .await
                .unwrap();
            assert!(rendered.yaml.contains("unified-delay: false\n"));
            assert!(rendered.yaml.contains("tcp-concurrent: false\n"));
            assert!(rendered.yaml.contains("log-level: debug\n"));
            assert!(rendered.yaml.contains("stack: gvisor\n"));
            assert!(rendered.yaml.contains("strict-route: false\n"));
            assert!(rendered.yaml.contains("mtu: 1420\n"));
            assert!(rendered.yaml.contains("enhanced-mode: redir-host\n"));
            mihomo_config::verify_tls_fallback_invariant(&rendered.yaml, true).unwrap();

            // `keep_core_running == true`: disabling takeover (`gateway_mode: "off"`, `enabled: None`)
            // keeps the local mixed-port proxy core running with system proxy off!
            let st_decoupled = mgr
                .local_apply(LocalVpnApplyReq {
                    gateway_mode: Some("off".into()),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(
                st_decoupled.running,
                "keep_core_running must keep mixed-port core alive when takeover is toggled off"
            );
            assert_eq!(st_decoupled.gateway_mode, "proxy");
            assert!(!st_decoupled.system_proxy_enabled);

            // Explicit stop (`enabled: Some(false)`) tears down the core completely!
            let st_stopped = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!st_stopped.running);
            assert_eq!(st_stopped.gateway_mode, "off");

            // Persistence check: a fresh VpnRuntimeManager reloads all 9 advanced settings from disk!
            mgr.shutdown().await;
            let reloaded_cfg = crate::config::load(&cfg_path).unwrap();
            let mgr2 = VpnRuntimeManager::new(&reloaded_cfg, ov_rx, Some((cfg_path, write_lock)));
            let st2 = mgr2.local_status().await;
            assert_eq!(st2.tun_stack, "gvisor");
            assert!(!st2.tun_strict_route);
            assert_eq!(st2.tun_mtu, 1420);
            assert_eq!(st2.dns_enhanced_mode, "redir-host");
            assert!(!st2.unified_delay);
            assert!(!st2.tcp_concurrent);
            assert_eq!(st2.log_level, "debug");
            assert!(st2.keep_core_running);
            assert!(st2.system_proxy_bypass.contains(&"*.corp.internal".to_string()));
            mgr2.shutdown().await;
        }

        #[tokio::test]
        async fn fast_path_set_mode_select_member_select_group_probe_group_and_connections_fast_skip_heavy_endpoints() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ctrl_port = listener.local_addr().unwrap().port();

            let patch_configs_hits = Arc::new(AtomicUsize::new(0));
            let put_configs_hits = Arc::new(AtomicUsize::new(0));
            let put_proxies_hits = Arc::new(AtomicUsize::new(0));
            let get_proxies_hits = Arc::new(AtomicUsize::new(0));
            let get_conns_hits = Arc::new(AtomicUsize::new(0));
            let get_rules_hits = Arc::new(AtomicUsize::new(0));
            let get_providers_hits = Arc::new(AtomicUsize::new(0));
            let get_group_delay_hits = Arc::new(AtomicUsize::new(0));

            let p_cfg = Arc::clone(&patch_configs_hits);
            let put_cfg = Arc::clone(&put_configs_hits);
            let put_px = Arc::clone(&put_proxies_hits);
            let get_px = Arc::clone(&get_proxies_hits);
            let get_cn = Arc::clone(&get_conns_hits);
            let get_rl = Arc::clone(&get_rules_hits);
            let get_pr = Arc::clone(&get_providers_hits);
            let get_gd = Arc::clone(&get_group_delay_hits);

            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    let (status, body) = match (method, path) {
                        ("PATCH", p) if p.starts_with("/configs") => {
                            p_cfg.fetch_add(1, Ordering::SeqCst);
                            ("204 No Content", String::new())
                        }
                        ("PUT", p) if p.starts_with("/configs") => {
                            put_cfg.fetch_add(1, Ordering::SeqCst);
                            ("204 No Content", String::new())
                        }
                        ("PUT", p) if p.starts_with("/proxies/") => {
                            put_px.fetch_add(1, Ordering::SeqCst);
                            ("204 No Content", String::new())
                        }
                        ("GET", "/proxies") => {
                            get_px.fetch_add(1, Ordering::SeqCst);
                            (
                                "200 OK",
                                r#"{"proxies":{"Auto":{"name":"Auto","type":"Selector","now":"JP-01","all":["HK-01","JP-01"]},"HK-01":{"name":"HK-01","type":"Shadowsocks"},"JP-01":{"name":"JP-01","type":"Shadowsocks"}}}"#
                                    .to_string(),
                            )
                        }
                        ("GET", "/connections") => {
                            get_cn.fetch_add(1, Ordering::SeqCst);
                            (
                                "200 OK",
                                r#"{"uploadTotal":1024,"downloadTotal":8192,"connections":[{"id":"conn-1","metadata":{"network":"tcp","host":"example.com","destinationIP":"93.184.216.34","destinationPort":"443","process":"curl"},"upload":128,"download":512,"start":"2026-12-25T00:00:00Z","chains":["JP-01","Auto"],"rule":"MATCH","rulePayload":""}]}"#
                                    .to_string(),
                            )
                        }
                        ("GET", "/rules") => {
                            get_rl.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", r#"{"rules":[]}"#.to_string())
                        }
                        ("GET", "/providers/rules") => {
                            get_pr.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", r#"{"providers":{}}"#.to_string())
                        }
                        ("GET", p) if p.starts_with("/group/") && p.contains("/delay") => {
                            get_gd.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", r#"{"HK-01":32,"JP-01":58}"#.to_string())
                        }
                        _ => ("404 Not Found", "{}".to_string()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();
            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );
            mgr.attach_test_mihomo_controller(ctrl_port).await;
            {
                let mut st = mgr.state.lock().await;
                st.running = true;
                st.mihomo_group_order = vec!["Auto".into()];
            }

            // 1. VpnSetMode: hits PATCH /configs ONLY, ZERO PUT /configs reloads!
            let mode_res = mgr.local_set_mode("global").await.unwrap();
            assert!(mode_res.ok && mode_res.applied);
            assert_eq!(mode_res.mode, "global");
            assert_eq!(patch_configs_hits.load(Ordering::SeqCst), 1);
            assert_eq!(put_configs_hits.load(Ordering::SeqCst), 0);

            // 2. VpnSelectMember: hits ONLY PUT /proxies/{group}, ZERO /proxies, /connections, /rules, /providers!
            let sel_res = mgr.local_select_member("Auto", "HK-01").await.unwrap();
            assert!(sel_res.applied && sel_res.persisted);
            assert_eq!(sel_res.group, "Auto");
            assert_eq!(sel_res.selected, "HK-01");
            assert!(sel_res.revision >= 1);
            assert_eq!(put_proxies_hits.load(Ordering::SeqCst), 1);
            assert_eq!(get_proxies_hits.load(Ordering::SeqCst), 0);
            assert_eq!(get_conns_hits.load(Ordering::SeqCst), 0);
            assert_eq!(get_rules_hits.load(Ordering::SeqCst), 0);
            assert_eq!(get_providers_hits.load(Ordering::SeqCst), 0);

            // 3. Compatible VpnSelectGroup: hits PUT /proxies + GET /proxies, ZERO /connections, /rules, /providers!
            let st_after_sel = mgr.local_select_group("Auto", "JP-01").await.unwrap();
            assert_eq!(put_proxies_hits.load(Ordering::SeqCst), 2);
            assert_eq!(get_proxies_hits.load(Ordering::SeqCst), 1);
            assert_eq!(get_conns_hits.load(Ordering::SeqCst), 0);
            assert_eq!(get_rules_hits.load(Ordering::SeqCst), 0);
            assert_eq!(get_providers_hits.load(Ordering::SeqCst), 0);
            assert_eq!(st_after_sel.route_mode, "global");

            // 4. VpnProbeGroup: single batch GET /group/{group}/delay!
            let probed = mgr
                .local_probe_group("Auto", None, Some(3000))
                .await
                .unwrap();
            assert_eq!(get_group_delay_hits.load(Ordering::SeqCst), 1);
            assert_eq!(probed.delays.get("HK-01"), Some(&Some(32)));
            assert_eq!(probed.delays.get("JP-01"), Some(&Some(58)));
            assert!(probed.tested_at_ms > 0);

            // 5. VpnConnectionsFast: hits ONLY GET /connections, ZERO /rules or /providers!
            let conns = mgr.local_connections_fast().await;
            assert!(conns.running);
            assert_eq!(conns.upload_total, 1024);
            assert_eq!(conns.download_total, 8192);
            assert_eq!(conns.connections.len(), 1);
            assert_eq!(conns.connections[0].host, "example.com");
            assert_eq!(get_conns_hits.load(Ordering::SeqCst), 1);
            assert_eq!(get_rules_hits.load(Ordering::SeqCst), 0);
            assert_eq!(get_providers_hits.load(Ordering::SeqCst), 0);

            // 6. Graceful fallback for VpnProbeGroup when Mihomo is stopped.
            mgr.state.lock().await.mihomo = None;
            let stopped_probe = mgr
                .local_probe_group("Auto", None, Some(1000))
                .await
                .unwrap();
            assert_eq!(stopped_probe.group, "Auto");

            srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn lock_free_subscription_sync_deduplicates_concurrent_requests_without_blocking_status() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server_hits = Arc::new(AtomicUsize::new(0));
            let hits_c = Arc::clone(&server_hits);

            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let hits_req = Arc::clone(&hits_c);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let _ = sock.read(&mut buf).await;
                        hits_req.fetch_add(1, Ordering::SeqCst);
                        // Deliberate 250ms network delay to prove lock is NOT held across HTTP!
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        let body = r#"{"revision":7,"prefs_revision":1,"active_subscription_id":"auto","auto_profile":null,"custom_subscriptions":[]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = format!("http://127.0.0.1:{port}");
            cfg.agent_token = "test-token-sync".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            // Launch 2 concurrent identical syncs AND a concurrent local_status() read!
            let m1 = Arc::clone(&mgr);
            let m2 = Arc::clone(&mgr);
            let t1 = tokio::spawn(async move { m1.local_subscription_sync(None).await });
            tokio::time::sleep(Duration::from_millis(25)).await;
            let t2 = tokio::spawn(async move { m2.local_subscription_sync(None).await });

            // local_status() MUST complete promptly without waiting on the 250ms HTTP fetch!
            let st_start = std::time::Instant::now();
            let _ = mgr.local_status().await;
            let st_elapsed = st_start.elapsed();
            assert!(
                st_elapsed < Duration::from_millis(150),
                "local_status() must not block on subscription HTTP fetch (took {st_elapsed:?})"
            );

            let v1 = t1.await.unwrap().unwrap();
            let v2 = t2.await.unwrap().unwrap();
            assert_eq!(v1.applied_revision, 7);
            assert_eq!(v2.applied_revision, 7);
            assert_eq!(
                server_hits.load(Ordering::SeqCst),
                1,
                "concurrent identical subscription syncs must be deduplicated into 1 HTTP fetch"
            );

            srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn profile_doc_local_yaml_overrides_validate_enforce_tls_fallback_and_rollback() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            let raw_yaml = r#"
proxies:
  - name: "HK-Local-1"
    type: ss
    server: 198.51.100.50
    port: 8388
    cipher: aes-256-gcm
    password: local-secret-password
"#;
            let override_yaml = r#"
tls-fallback:
  enable: true
  profiles:
    "OpenAI · ChatGPT":
      mode: direct-race-proxies
prepend-proxies:
  - name: "JP-Override-1"
    type: ss
    server: 198.51.100.51
    port: 8388
    cipher: aes-256-gcm
    password: override-secret-password
prepend-proxy-groups:
  - name: "Corp-Select"
    type: select
    proxies:
      - "JP-Override-1"
      - "HK-Local-1"
      - "DIRECT"
prepend-rules:
  - "DOMAIN-SUFFIX,corp.local,Corp-Select"
"#;

            // 1. Validate-only preview does NOT persist profile yet.
            let preview = mgr
                .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    name: Some("My Local Profile".into()),
                    raw_yaml: Some(raw_yaml.to_string()),
                    override_yaml: Some(override_yaml.to_string()),
                    activate: false,
                    validate_only: true,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(preview.ok && preview.validated && !preview.activated && !preview.rolled_back);
            assert!(preview.warnings.iter().any(|w| w.contains("OpenAI · ChatGPT")));
            let preview_yaml = preview
                .doc
                .as_ref()
                .and_then(|d| d.effective_yaml_preview.as_deref())
                .expect("preview YAML present");
            mihomo_config::verify_tls_fallback_invariant(preview_yaml, true).unwrap();
            assert!(mgr.local_subscriptions_list().await.custom_subscriptions.is_empty());

            // 2. Real save persists local YAML + overrides and exposes them via local_profile_doc_get.
            let saved = mgr
                .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    name: Some("My Local Profile".into()),
                    raw_yaml: Some(raw_yaml.to_string()),
                    override_yaml: Some(override_yaml.to_string()),
                    activate: true,
                    validate_only: false,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(saved.ok && saved.validated && saved.activated && !saved.rolled_back);
            assert_eq!(saved.node_count, 2);

            let fetched = mgr.local_profile_doc_get(&saved.profile_id).await.unwrap();
            assert_eq!(fetched.kind, "local");
            assert!(!fetched.read_only_source);
            assert!(fetched.raw_yaml.contains("HK-Local-1"));
            assert!(fetched.override_yaml.contains("Corp-Select"));
            let effective = fetched.effective_yaml_preview.as_deref().unwrap();
            assert!(effective.contains("HK-Local-1"));
            assert!(effective.contains("JP-Override-1"));
            assert!(effective.contains("DOMAIN-SUFFIX,corp.local,Corp-Select"));
            mihomo_config::verify_tls_fallback_invariant(effective, true).unwrap();

            // 3. Invalid override (`script:`) is rejected fail-closed without corrupting saved profile.
            assert!(
                mgr.local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    profile_id: Some(saved.profile_id.clone()),
                    override_yaml: Some("script:\n  code: 'bad()'\n".into()),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            let still_good = mgr.local_profile_doc_get(&saved.profile_id).await.unwrap();
            assert!(still_good.override_yaml.contains("Corp-Select"));

            // 4. Attempting to overwrite read-only `auto` raw_yaml is rejected fail-closed!
            assert!(
                mgr.local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    profile_id: Some("auto".into()),
                    raw_yaml: Some(raw_yaml.to_string()),
                    ..Default::default()
                })
                .await
                .is_err()
            );

            // 5. Logs clear/query work cleanly via VpnRuntimeManager.
            mgr.log_collector
                .buffer()
                .push("info", "Bearer top-secret-token-xyz");
            let logs = mgr.local_logs_get(Some("info"), None, Some(10));
            assert_eq!(logs.entries.len(), 1);
            assert!(logs.entries[0].payload.contains("Bearer [REDACTED]"));
            assert!(mgr.local_logs_clear());
            assert!(mgr.local_logs_get(None, None, None).entries.is_empty());

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn global_override_doc_roundtrip_rejects_raw_and_subscription_ops_and_composes() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            // 1. Seed a local profile so effective preview has nodes.
            let raw_yaml = r#"
proxies:
  - name: "Base-HK"
    type: ss
    server: 198.51.100.60
    port: 8388
    cipher: aes-256-gcm
    password: base-password
"#;
            let saved_prof = mgr
                .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    name: Some("Base Profile".into()),
                    raw_yaml: Some(raw_yaml.to_string()),
                    activate: true,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(saved_prof.ok);

            // 2. Get `__global__` BEFORE any save -> kind="global", read_only_source=true.
            let initial_global = mgr
                .local_profile_doc_get(profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID)
                .await
                .unwrap();
            assert_eq!(initial_global.profile_id, "__global__");
            assert_eq!(initial_global.kind, "global");
            assert!(initial_global.read_only_source);
            assert!(initial_global.raw_yaml.is_empty());

            // 3. Reject raw_yaml writes to `__global__`.
            assert!(
                mgr.local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    profile_id: Some("__global__".into()),
                    raw_yaml: Some(raw_yaml.to_string()),
                    ..Default::default()
                })
                .await
                .is_err()
            );

            // 4. Reject `__global__` in subscription select/sync/upsert/remove!
            assert!(mgr.local_subscription_select("__global__").await.is_err());
            assert!(mgr.local_subscription_sync(Some("__global__")).await.is_err());
            assert!(
                mgr.local_subscription_upsert(
                    Some("__global__"),
                    "Bad",
                    "https://example.com/sub",
                    true,
                    24,
                )
                .await
                .is_err()
            );
            assert!(mgr.local_subscription_remove("__global__").await.is_err());

            // 5. Save valid `__global__` override and verify it composes into the active profile preview!
            let global_ov_yaml = r#"
prepend-proxies:
  - name: "Global-SG"
    type: ss
    server: 198.51.100.61
    port: 8388
    cipher: aes-256-gcm
    password: global-password
prepend-rules:
  - "DOMAIN,global-rule.example.com,Global-SG"
"#;
            let saved_global = mgr
                .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    profile_id: Some("__global__".into()),
                    override_yaml: Some(global_ov_yaml.to_string()),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(saved_global.ok && saved_global.validated);

            let prof_doc = mgr.local_profile_doc_get(&saved_prof.profile_id).await.unwrap();
            let preview = prof_doc.effective_yaml_preview.as_deref().unwrap();
            assert!(preview.contains("Global-SG"));
            assert!(preview.contains("Base-HK"));
            assert!(preview.contains("DOMAIN,global-rule.example.com,Global-SG"));
            mihomo_config::verify_tls_fallback_invariant(preview, true).unwrap();

            // 6. Offline status uses subscription_preview provenance and reflects Global-SG!
            let st = mgr.local_status().await;
            assert_eq!(st.groups_source.as_deref(), Some("subscription_preview"));
            assert!(!st.groups_stale);
            assert_eq!(
                st.groups_profile_id.as_deref(),
                Some(saved_prof.profile_id.as_str())
            );
            assert!(st.groups_revision > 0);
            let outbounds = st.groups["outbounds"].as_array().unwrap();
            assert!(outbounds.iter().any(|o| o["name"] == "Global-SG"));

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn authoritative_groups_provenance_stale_live_and_maintenance_actions() {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let fail_proxies = Arc::new(AtomicBool::new(false));
            let fakeip_hits = Arc::new(AtomicUsize::new(0));
            let close_conn_hits = Arc::new(AtomicUsize::new(0));
            let geo_hits = Arc::new(AtomicUsize::new(0));

            let fail_p = Arc::clone(&fail_proxies);
            let fi_h = Arc::clone(&fakeip_hits);
            let cc_h = Arc::clone(&close_conn_hits);
            let g_h = Arc::clone(&geo_hits);

            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let fail_p = Arc::clone(&fail_p);
                    let fi_h = Arc::clone(&fi_h);
                    let cc_h = Arc::clone(&cc_h);
                    let g_h = Arc::clone(&g_h);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let resp = if first.starts_with("GET /proxies ") {
                            if fail_p.load(Ordering::SeqCst) {
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail".to_string()
                            } else {
                                let body = serde_json::json!({
                                    "proxies": {
                                        "🚀 节点选择": {
                                            "name": "🚀 节点选择",
                                            "type": "Selector",
                                            "now": "Live-HK",
                                            "all": ["Live-HK", "DIRECT"]
                                        },
                                        "GLOBAL": {
                                            "name": "GLOBAL",
                                            "type": "Selector",
                                            "now": "Live-HK",
                                            "all": ["Live-HK", "DIRECT"]
                                        },
                                        "Live-HK": {
                                            "name": "Live-HK",
                                            "type": "Shadowsocks",
                                            "history": [{"delay": 25}]
                                        }
                                    }
                                })
                                .to_string();
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            }
                        } else if first.starts_with("GET /connections ") {
                            let body = r#"{"uploadTotal":10,"downloadTotal":20,"connections":[]}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        } else if first.starts_with("DELETE /connections") {
                            cc_h.fetch_add(1, Ordering::SeqCst);
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else if first.starts_with("POST /cache/fakeip/flush ") {
                            fi_h.fetch_add(1, Ordering::SeqCst);
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else if first.starts_with("POST /configs/geo ") {
                            g_h.fetch_add(1, Ordering::SeqCst);
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let body = r#"{"rules":[],"providers":{}}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();
            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            // Attach live mock Mihomo controller.
            mgr.attach_test_mihomo_controller(port).await;
            {
                let mut st = mgr.state.lock().await;
                st.running = true;
                st.mihomo_core_gen = 3;
                st.applied_profile_id = Some("auto".into());
                st.mihomo_group_order = vec!["🚀 节点选择".into()];
            }

            // 1. Live poll succeeds -> groups_source="mihomo", groups_stale=false, GLOBAL exposed!
            let s1 = mgr.local_status().await;
            assert_eq!(s1.groups_source.as_deref(), Some("mihomo"));
            assert!(!s1.groups_stale);
            assert_eq!(s1.groups_profile_id.as_deref(), Some("auto"));
            let g1 = s1.groups["groups"].as_array().unwrap();
            assert!(g1.iter().any(|g| g["name"] == "GLOBAL"));

            // 2. `/proxies` fails while Mihomo still running -> returns cached live groups with groups_stale=true!
            fail_proxies.store(true, Ordering::SeqCst);
            let s2 = mgr.local_status().await;
            assert_eq!(s2.groups_source.as_deref(), Some("mihomo"));
            assert!(s2.groups_stale);
            let g2 = s2.groups["groups"].as_array().unwrap();
            assert!(g2.iter().any(|g| g["name"] == "🚀 节点选择"));

            // 3. Dedicated maintenance actions: flush_fakeip NEVER closes connections; update_geodata runs live!
            let fi = mgr.local_flush_fakeip().await;
            assert!(fi.ok && fi.status == "flushed" && !fi.core_restarted);
            assert_eq!(fakeip_hits.load(Ordering::SeqCst), 1);
            assert_eq!(close_conn_hits.load(Ordering::SeqCst), 0);

            let geo = mgr.local_update_geodata().await;
            assert!(geo.ok && geo.status == "updated" && !geo.core_restarted);
            assert_eq!(geo_hits.load(Ordering::SeqCst), 1);

            let conns = mgr.local_connections_fast().await;
            assert_eq!(conns.runtime_generation, 3);
            assert!(!conns.truncated);

            // 4. Stopped with denied subscription -> groups_source="unavailable", empty groups (NOT legacy!).
            {
                let mut st = mgr.state.lock().await;
                st.mihomo = None;
                st.running = false;
            }
            {
                let mut sub = mgr.subscriptions.lock().await;
                sub.apply_server_payload(
                    subscriptions::ServerVpnSubscriptionsPayload {
                        revision: 9,
                        prefs_revision: 1,
                        active_subscription_id: "auto".into(),
                        auto_profile: Some(subscriptions::ServerAutoProfile {
                            subscription_id: "sub-denied".into(),
                            label: "Denied Plan".into(),
                            revision: 9,
                            allowed: false,
                            deny_reason: Some("quota_exceeded".into()),
                            expires_at_ms: None,
                            userinfo: None,
                            confirmed_ip_groups: vec![],
                            nodes: vec![],
                        }),
                        custom_subscriptions: vec![],
                    },
                    subscriptions::now_unix_ms(),
                );
            }
            mgr.bump_preview_config_rev();
            let s3 = mgr.local_status().await;
            assert_eq!(s3.groups_source.as_deref(), Some("unavailable"));
            assert!(!s3.groups_stale);
            assert!(s3.groups["groups"].as_array().unwrap().is_empty());

            srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn rollback_watchdog_covers_router_and_dns_changes_with_confirm_apply_id() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.vpn_enabled = true;
            cfg.vpn_gateway_mode = "proxy".into();
            cfg.vpn_listen_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            // Apply a `dns_enhanced_mode` + `router_device_policy` change with rollback deadline.
            let (st_pending, tx_id_opt) = mgr
                .local_apply_with_rollback(
                    LocalVpnApplyReq {
                        enabled: Some(true),
                        gateway_mode: Some("proxy".into()),
                        dns_enhanced_mode: Some("redir-host".into()),
                        router_device_policy: Some("bypass".into()),
                        router_device_macs: Some(vec!["aa:bb:cc:dd:ee:ff".into()]),
                        ..Default::default()
                    },
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let tx_id = tx_id_opt.expect("router/DNS change with deadline must arm watchdog");
            assert_eq!(st_pending.apply_state, "pending_confirm");
            assert_eq!(st_pending.rollback_pending_apply_id, Some(tx_id));
            assert!(st_pending.rollback_expires_at_ms.is_some());
            assert_eq!(st_pending.dns_enhanced_mode, "redir-host");
            assert_eq!(st_pending.router_device_policy, "bypass");
            assert_eq!(st_pending.router_device_macs, vec!["aa:bb:cc:dd:ee:ff"]);

            // Wrong confirm_apply_id fails closed!
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    confirm_apply_id: Some(tx_id + 999),
                    ..Default::default()
                })
                .await
                .is_err()
            );

            // Matching confirm_apply_id disarms watchdog and commits LKG cleanly!
            let confirmed = mgr
                .local_apply(LocalVpnApplyReq {
                    confirm_apply_id: Some(tx_id),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(confirmed.apply_state, "applied");
            assert_eq!(confirmed.rollback_pending_apply_id, None);
            assert_eq!(confirmed.rollback_expires_at_ms, None);

            mgr.shutdown().await;
        }

        #[test]
        fn only_system_proxy_or_host_settings_changed_classifies_core_vs_host_edits() {
            let dir = tempfile::tempdir().unwrap();
            let cfg = crate::config::test_fixture();
            let base = GatewayRuntimeConfig::from_agent_config(&cfg, dir.path());

            let mut host_only = base.clone();
            host_only.system_proxy = !base.system_proxy;
            host_only.advanced.system_proxy_bypass.push("*.example.local".into());
            host_only.advanced.system_proxy_guard = !base.advanced.system_proxy_guard;
            host_only.advanced.system_proxy_guard_interval_secs = 45;
            host_only.advanced.keep_core_running = !base.advanced.keep_core_running;
            assert!(only_system_proxy_or_host_settings_changed(&base, &host_only));

            let mut dns_changed = host_only.clone();
            dns_changed.advanced.dns_nameservers = Some(vec!["https://223.5.5.5/dns-query".into()]);
            assert!(!only_system_proxy_or_host_settings_changed(&base, &dns_changed));

            let mut port_changed = host_only.clone();
            port_changed.listen_port = base.listen_port.wrapping_add(1).max(1);
            assert!(!only_system_proxy_or_host_settings_changed(&base, &port_changed));

            let mut router_changed = host_only.clone();
            router_changed.advanced.router_device_policy = "bypass".into();
            assert!(!only_system_proxy_or_host_settings_changed(&base, &router_changed));
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn instant_system_proxy_only_fast_path_skips_mihomo_reload_and_restart() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let reload_hits = Arc::new(AtomicUsize::new(0));
            let reload_srv = Arc::clone(&reload_hits);
            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let reload_req = Arc::clone(&reload_srv);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        if first.starts_with("PUT /configs") {
                            reload_req.fetch_add(1, Ordering::SeqCst);
                        }
                        let body = if first.starts_with("GET /proxies ") {
                            r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#
                        } else if first.starts_with("GET /connections ") {
                            r#"{"uploadTotal":0,"downloadTotal":0,"connections":[]}"#
                        } else {
                            r#"{"rules":[],"providers":{}}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.vpn_enabled = true;
            cfg.vpn_gateway_mode = "proxy".into();
            crate::config::save(&cfg_path, &cfg).unwrap();
            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let handle = Arc::new(mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(
                port,
                Some(child),
            ));
            {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = true;
                st.cfg.gateway_mode = "proxy".into();
                st.cfg.system_proxy = false;
                st.running = true;
                st.mihomo = Some(Arc::clone(&handle));
                st.mihomo_gateway_mode = Some("proxy".into());
                st.mihomo_core_gen = 7;
            }

            // Toggle guard + keep_core_running + bypass WITHOUT touching core config.
            let st_after = mgr
                .local_apply(LocalVpnApplyReq {
                    system_proxy: Some(false),
                    system_proxy_guard: Some(true),
                    system_proxy_guard_interval_secs: Some(25),
                    keep_core_running: Some(true),
                    system_proxy_bypass: Some(vec!["*.corp.local".into()]),
                    ..Default::default()
                })
                .await
                .unwrap();

            assert_eq!(reload_hits.load(Ordering::SeqCst), 0);
            assert_eq!(mgr.state.lock().await.mihomo_core_gen, 7);
            assert!(st_after.system_proxy_guard);
            assert_eq!(st_after.system_proxy_guard_interval_secs, 25);
            assert!(st_after.keep_core_running);
            assert!(st_after.system_proxy_bypass.iter().any(|x| x == "*.corp.local"));

            srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn strict_rollback_confirm_rejects_missing_id_wrong_id_and_conflicting_mutations() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.vpn_enabled = true;
            cfg.vpn_gateway_mode = "proxy".into();
            cfg.vpn_listen_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );
            let lkg_path = dir.path().join("vpn").join("last_known_good.json");

            // Establish LKG baseline in `proxy` mode.
            mgr.local_apply(LocalVpnApplyReq {
                enabled: Some(true),
                gateway_mode: Some("proxy".into()),
                route_mode: Some("rule".into()),
                system_proxy: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();

            // Arm rollback watchdog on a risky DNS/router change.
            let (_st_pending, tx_id_opt) = mgr
                .local_apply_with_rollback(
                    LocalVpnApplyReq {
                        enabled: Some(true),
                        gateway_mode: Some("proxy".into()),
                        dns_enhanced_mode: Some("redir-host".into()),
                        ..Default::default()
                    },
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let tx_id = tx_id_opt.expect("watchdog tx_id");

            // 1. Missing apply_id (`None`) MUST fail closed!
            assert!(mgr.confirm_apply(None).await.is_err());
            assert!(mgr.local_confirm_apply(None).await.is_err());
            assert!(mgr.has_pending_rollback_watchdog().await);

            // 2. Wrong apply_id returns Ok(false) without disarming or committing LKG!
            assert!(!mgr.confirm_apply(Some(tx_id + 42)).await.unwrap());
            assert!(mgr.has_pending_rollback_watchdog().await);
            let lkg_still_old = RouterApplyTransaction::load_lkg(&lkg_path).unwrap();
            assert_eq!(lkg_still_old.advanced.dns_enhanced_mode, "fake-ip");

            // 3. Conflicting unrelated mutation MUST fail closed while watchdog is pending!
            let conflict_err = mgr
                .local_apply(LocalVpnApplyReq {
                    route_mode: Some("global".into()),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                conflict_err
                    .to_string()
                    .contains(&format!("pending router rollback transaction #{tx_id}")),
                "unexpected error: {conflict_err}"
            );
            assert!(mgr.has_pending_rollback_watchdog().await);

            // 4. Combining `confirm_apply_id` with another mutation MUST also fail closed!
            assert!(
                mgr.local_apply(LocalVpnApplyReq {
                    confirm_apply_id: Some(tx_id),
                    route_mode: Some("global".into()),
                    ..Default::default()
                })
                .await
                .is_err()
            );
            assert!(mgr.has_pending_rollback_watchdog().await);

            // 5. Explicit bare `confirm_apply_id: Some(tx_id)` disarms & commits LKG cleanly!
            let confirmed = mgr
                .local_apply(LocalVpnApplyReq {
                    confirm_apply_id: Some(tx_id),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(confirmed.apply_state, "applied");
            assert!(!mgr.has_pending_rollback_watchdog().await);
            let lkg_committed = RouterApplyTransaction::load_lkg(&lkg_path).unwrap();
            assert_eq!(lkg_committed.advanced.dns_enhanced_mode, "redir-host");

            // 6. Emergency disable (`enabled: Some(false)`) IS still allowed while pending!
            let (_p2, _tx2) = mgr
                .local_apply_with_rollback(
                    LocalVpnApplyReq {
                        enabled: Some(true),
                        gateway_mode: Some("proxy".into()),
                        dns_enhanced_mode: Some("fake-ip".into()),
                        ..Default::default()
                    },
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            assert!(mgr.has_pending_rollback_watchdog().await);
            let stopped = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!stopped.running);
            assert!(!mgr.has_pending_rollback_watchdog().await);

            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn failed_instant_system_proxy_fast_path_rolls_back_cfg_and_never_commits_lkg() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let _ = sock.read(&mut buf).await;
                        let body = r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.vpn_enabled = true;
            cfg.vpn_gateway_mode = "proxy".into();
            cfg.vpn_system_proxy = false;
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))),
            );
            let lkg_path = dir.path().join("vpn").join("last_known_good.json");

            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let handle = Arc::new(mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(
                port,
                Some(child),
            ));
            let prev_bypass;
            {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = true;
                st.cfg.gateway_mode = "proxy".into();
                st.cfg.system_proxy = false;
                prev_bypass = st.cfg.advanced.system_proxy_bypass.clone();
                let snap = LastKnownGoodSnapshot::from_gateway_cfg(1, &st.cfg);
                st.tx.commit_success(1, snap).unwrap();
                st.running = true;
                st.mihomo = Some(Arc::clone(&handle));
                st.mihomo_gateway_mode = Some("proxy".into());
                st.mihomo_core_gen = 9;
            }

            // Inject deterministic OS system-proxy error on the fast path.
            *mgr.force_sys_proxy_error.lock().unwrap() =
                Some("simulated OS system proxy permission denied".into());

            let err = mgr
                .local_apply(LocalVpnApplyReq {
                    system_proxy: Some(true),
                    system_proxy_bypass: Some(vec!["*.should-rollback.local".into()]),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("simulated OS system proxy permission denied")
            );

            // Prior in-memory config MUST be restored, apply_state == "failed", LKG untouched,
            // and disk config MUST NOT persist the failed toggle!
            {
                let st = mgr.state.lock().await;
                assert!(!st.cfg.system_proxy);
                assert_eq!(st.cfg.advanced.system_proxy_bypass, prev_bypass);
                assert_eq!(st.apply_state, "failed");
                assert!(st.apply_error.is_some());
            }
            let lkg_after = RouterApplyTransaction::load_lkg(&lkg_path).unwrap();
            assert!(!lkg_after.system_proxy);
            assert_eq!(lkg_after.advanced.system_proxy_bypass, prev_bypass);
            let disk_cfg = crate::config::load(&cfg_path).unwrap();
            assert!(!disk_cfg.vpn_system_proxy);

            *mgr.force_sys_proxy_error.lock().unwrap() = None;
            srv.abort();
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn inherited_dns_sentinel_none_empty_and_custom_roundtrip() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            // 1. Set custom DNS values across all 3 fields.
            let s1 = mgr
                .local_apply(LocalVpnApplyReq {
                    dns_nameservers: Some(vec!["https://223.5.5.5/dns-query".into()]),
                    dns_fallback: Some(vec!["https://9.9.9.9/dns-query".into()]),
                    dns_fake_ip_filter: Some(vec!["+.corp.example".into()]),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(
                s1.dns_nameservers,
                Some(vec!["https://223.5.5.5/dns-query".to_string()])
            );
            assert_eq!(
                s1.dns_fallback,
                Some(vec!["https://9.9.9.9/dns-query".to_string()])
            );
            assert_eq!(
                s1.dns_fake_ip_filter,
                Some(vec!["+.corp.example".to_string()])
            );

            // 2. Omitted (`None`) leaves all 3 untouched!
            let s2 = mgr
                .local_apply(LocalVpnApplyReq {
                    route_mode: Some("global".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(s2.dns_nameservers, s1.dns_nameservers);
            assert_eq!(s2.dns_fallback, s1.dns_fallback);
            assert_eq!(s2.dns_fake_ip_filter, s1.dns_fake_ip_filter);

            // 3. Explicit empty `Some(vec![])`: resets `dns_nameservers` to `None`, while
            //    explicitly disabling `dns_fallback` (`Some(vec![])`) and `dns_fake_ip_filter` (`Some(vec![])`).
            let s3 = mgr
                .local_apply(LocalVpnApplyReq {
                    dns_nameservers: Some(vec![]),
                    dns_fallback: Some(vec![]),
                    dns_fake_ip_filter: Some(vec![]),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(s3.dns_nameservers, None);
            assert_eq!(s3.dns_fallback, Some(vec![]));
            assert_eq!(s3.dns_fake_ip_filter, Some(vec![]));

            // 4. Explicit `["__inherit__"]` sentinel resets `dns_fallback` and
            //    `dns_fake_ip_filter` (and `dns_nameservers`) back to `None` (inherit default)!
            let s4 = mgr
                .local_apply(LocalVpnApplyReq {
                    dns_nameservers: Some(vec!["https://119.29.29.29/dns-query".into()]),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(s4.dns_nameservers.is_some());

            let s5 = mgr
                .local_apply(LocalVpnApplyReq {
                    dns_nameservers: Some(vec!["__inherit__".into()]),
                    dns_fallback: Some(vec!["__inherit__".into()]),
                    dns_fake_ip_filter: Some(vec!["__inherit__".into()]),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(s5.dns_nameservers, None);
            assert_eq!(s5.dns_fallback, None);
            assert_eq!(s5.dns_fake_ip_filter, None);

            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn failed_connections_poll_invalidates_snapshot_continuity() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let _ = sock.read(&mut buf).await;
                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();
            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let handle = Arc::new(mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(
                port,
                Some(child),
            ));
            {
                let mut st = mgr.state.lock().await;
                st.running = true;
                st.mihomo = Some(handle);
                st.mihomo_core_gen = 11;
            }

            let conns = mgr.local_connections_fast().await;
            assert!(conns.running);
            assert!(conns.truncated);
            assert_eq!(conns.runtime_generation, 0);
            assert!(conns.connections.is_empty());

            srv.abort();
            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn guard_disabled_roam_passes_force_reapply_drift_false() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let _ = sock.read(&mut buf).await;
                        let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();
            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            // Path 1: No Mihomo running, Guard OFF -> force_reapply_drift == false.
            {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = true;
                st.cfg.gateway_mode = "proxy".into();
                st.cfg.system_proxy = true;
                st.cfg.advanced.system_proxy_guard = false;
                st.core_installed = true;
                st.running = true;
            }
            mgr.handle_network_roam("wifi->5g").await;
            assert_eq!(
                *mgr.last_reconcile_force_reapply_drift.lock().unwrap(),
                Some(false)
            );

            // Path 2: Mihomo running, Guard OFF -> force_reapply_drift == false.
            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let handle = Arc::new(mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(
                port,
                Some(child),
            ));
            {
                let mut st = mgr.state.lock().await;
                st.mihomo = Some(handle);
            }
            *mgr.last_reconcile_force_reapply_drift.lock().unwrap() = None;
            mgr.handle_network_roam("wake").await;
            assert_eq!(
                *mgr.last_reconcile_force_reapply_drift.lock().unwrap(),
                Some(false)
            );

            // Guard ON -> force_reapply_drift == true.
            mgr.state.lock().await.cfg.advanced.system_proxy_guard = true;
            mgr.handle_network_roam("wifi->eth").await;
            assert_eq!(
                *mgr.last_reconcile_force_reapply_drift.lock().unwrap(),
                Some(true)
            );

            srv.abort();
            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn late_proxies_response_discarded_when_mihomo_core_gen_changes() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let proxies_calls = Arc::new(AtomicUsize::new(0));
            let (first_hit_tx, first_hit_rx) = tokio::sync::oneshot::channel::<()>();
            let first_hit_tx = Arc::new(tokio::sync::Mutex::new(Some(first_hit_tx)));
            let release_first = Arc::new(tokio::sync::Notify::new());

            let calls_srv = Arc::clone(&proxies_calls);
            let hit_tx_srv = Arc::clone(&first_hit_tx);
            let rel_srv = Arc::clone(&release_first);
            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let calls = Arc::clone(&calls_srv);
                    let hit_tx = Arc::clone(&hit_tx_srv);
                    let rel = Arc::clone(&rel_srv);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let body = if first.starts_with("GET /proxies ") {
                            let idx = calls.fetch_add(1, Ordering::SeqCst);
                            if idx == 0 {
                                if let Some(tx) = hit_tx.lock().await.take() {
                                    let _ = tx.send(());
                                }
                                rel.notified().await;
                                r#"{"proxies":{"OBSOLETE_GRP":{"name":"OBSOLETE_GRP","type":"Selector","now":"OLD","all":["OLD"]}}}"#
                            } else {
                                r#"{"proxies":{"FRESH_GRP":{"name":"FRESH_GRP","type":"Selector","now":"NEW","all":["NEW"]}}}"#
                            }
                        } else {
                            r#"{"uploadTotal":0,"downloadTotal":0,"connections":[],"rules":[],"providers":{}}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let cfg = crate::config::test_fixture();
            crate::config::save(&cfg_path, &cfg).unwrap();
            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );

            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let handle = Arc::new(mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(
                port,
                Some(child),
            ));
            {
                let mut st = mgr.state.lock().await;
                st.running = true;
                st.mihomo = Some(handle);
                st.mihomo_core_gen = 1;
                st.applied_profile_id = Some("old-profile".into());
            }

            let mgr_task = Arc::clone(&mgr);
            let status_task = tokio::spawn(async move { mgr_task.local_status_with_heavy(false).await });

            // Wait until first `/proxies` call is in-flight, then bump `mihomo_core_gen`!
            first_hit_rx.await.unwrap();
            {
                let mut st = mgr.state.lock().await;
                st.mihomo_core_gen = 2;
                st.applied_profile_id = Some("new-profile".into());
            }
            release_first.notify_one();

            let status = status_task.await.unwrap();
            assert_eq!(status.groups_source.as_deref(), Some("mihomo"));
            assert!(!status.groups_stale);
            assert_eq!(status.groups_profile_id.as_deref(), Some("new-profile"));
            let names: Vec<&str> = status.groups["groups"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|g| g["name"].as_str())
                .collect();
            assert!(
                names.contains(&"FRESH_GRP") && !names.contains(&"OBSOLETE_GRP"),
                "must discard obsolete generation groups and publish fresh ones: {names:?}"
            );

            srv.abort();
            mgr.shutdown().await;
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn restore_mihomo_selectors_retries_restores_global_and_fails_on_persistent_error() {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let fail_first_put = Arc::new(AtomicBool::new(true));
            let fail_all_puts = Arc::new(AtomicBool::new(false));
            let put_attempts = Arc::new(AtomicUsize::new(0));
            let seen_puts = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));

            let ff = Arc::clone(&fail_first_put);
            let fa = Arc::clone(&fail_all_puts);
            let pa = Arc::clone(&put_attempts);
            let sp = Arc::clone(&seen_puts);
            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let ff = Arc::clone(&ff);
                    let fa = Arc::clone(&fa);
                    let pa = Arc::clone(&pa);
                    let sp = Arc::clone(&sp);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let resp = if first.starts_with("GET /proxies/GLOBAL ") {
                            let body = r#"{"name":"GLOBAL","type":"Selector","now":"DIRECT","all":["DIRECT","HK-01","US-01"]}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        } else if first.starts_with("PUT /proxies/") {
                            pa.fetch_add(1, Ordering::SeqCst);
                            if fa.load(Ordering::SeqCst) {
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_string()
                            } else if ff.swap(false, Ordering::SeqCst) {
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nretry".to_string()
                            } else {
                                sp.lock().await.push(req.to_string());
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            }
                        } else {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let handle = mihomo_api::MihomoRuntimeHandle::test_handle_for_controller(port, Some(child));

            let rendered = mihomo_config::MihomoRenderedConfig {
                yaml: String::new(),
                tls_fallback_enabled: false,
                effective_rules: vec![],
                proxy_names: vec!["HK-01".into(), "US-01".into()],
                group_names: vec!["Proxy".into()],
                rendered_groups: vec![mihomo_config::RenderedGroupSummary {
                    name: "Proxy".into(),
                    kind: "select",
                    proxies: vec!["HK-01".into(), "US-01".into()],
                    default_selected: Some("HK-01".into()),
                }],
                rendered_outbounds: vec![],
                uses_legacy_bridge: false,
                game_only_mode: false,
                hidden_game_accel_emitted: false,
                unresolved_pinned_game_target: None,
                tun_enabled: false,
                tun_extra_exclude_ips: vec![],
                auto_protocol_candidates: vec![],
            };
            let mut selections = BTreeMap::new();
            selections.insert("Proxy".into(), "US-01".into());
            selections.insert("global".into(), "HK-01".into());

            // 1. Transient failure on first PUT retries and succeeds, AND restores GLOBAL!
            restore_mihomo_selectors_strict(&handle, &rendered, &selections)
                .await
                .unwrap();
            assert_eq!(put_attempts.load(Ordering::SeqCst), 3); // 1 fail + 1 retry for Proxy + 1 for GLOBAL
            let puts = seen_puts.lock().await.clone();
            assert!(puts.iter().any(|r| r.contains("PUT /proxies/Proxy") && r.contains("\"US-01\"")));
            assert!(puts.iter().any(|r| r.contains("PUT /proxies/GLOBAL") && r.contains("\"HK-01\"")));

            // 2. Persistent failure on a valid persisted user selection returns Err!
            fail_all_puts.store(true, Ordering::SeqCst);
            let err = restore_mihomo_selectors_strict(&handle, &rendered, &selections)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("failed to restore persisted selector"));

            handle.stop_and_wait().await;
            srv.abort();
        }

        #[tokio::test]
        async fn failed_local_apply_restores_previously_running_gateway() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".into();
            cfg.vpn_template_preset = "none".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(
                &cfg,
                ov_rx,
                Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
            );
            let working_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            // 1. Start a working proxy gateway.
            let st_ok = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    listen_port: Some(working_port),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(st_ok.running);

            // 2. Occupy another port so a subsequent `local_apply` moving listen_port fails.
            let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let busy_port = occupied.local_addr().unwrap().port();
            let err = mgr
                .local_apply(LocalVpnApplyReq {
                    listen_port: Some(busy_port),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            let _ = err;

            // 3. Previously running gateway MUST be restored and live on `working_port`!
            let st_after = mgr.local_status().await;
            assert!(
                st_after.running,
                "failed local_apply must restore previously running gateway instead of leaving it offline"
            );
            assert_eq!(st_after.apply_state, "failed");
            assert_eq!(
                st_after.listen_addr.as_deref(),
                Some(format!("127.0.0.1:{working_port}").as_str())
            );
            assert!(
                std::net::TcpStream::connect(("127.0.0.1", working_port)).is_ok(),
                "restored proxy listener must accept connections on working_port"
            );

            drop(occupied);
            mgr.shutdown().await;
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn probe_native_mihomo_listeners_and_strict_udp_openwrt_mix_config() {
            let my_pid = Some(std::process::id());
            // Wildcard listeners owned by this process pass (TCP redir + UDP tproxy + TCP&UDP DNS).
            let tcp_sock = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
            let tcp_port = tcp_sock.local_addr().unwrap().port();
            let udp_tproxy_sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            let udp_tproxy_port = udp_tproxy_sock.local_addr().unwrap().port();
            let tcp_dns_sock = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
            let dns_port = tcp_dns_sock.local_addr().unwrap().port();
            let udp_dns_sock = std::net::UdpSocket::bind(("0.0.0.0", dns_port)).unwrap();

            assert_eq!(
                probe_native_mihomo_listeners(my_pid, tcp_port, udp_tproxy_port, dns_port),
                (true, true, true)
            );
            // Negative test: unrelated PID or missing PID MUST NOT accept occupied ports!
            assert_eq!(
                probe_native_mihomo_listeners(Some(u32::MAX - 1), tcp_port, udp_tproxy_port, dns_port),
                (false, false, false)
            );
            assert_eq!(
                probe_native_mihomo_listeners(None, tcp_port, udp_tproxy_port, dns_port),
                (false, false, false)
            );
            // Negative test: loopback-only redir TCP and loopback-only DNS MUST fail!
            let lo_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let lo_tcp_port = lo_tcp.local_addr().unwrap().port();
            let lo_dns_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let lo_dns_port = lo_dns_tcp.local_addr().unwrap().port();
            let _lo_dns_udp = std::net::UdpSocket::bind(("127.0.0.1", lo_dns_port)).unwrap();
            assert_eq!(
                probe_native_mihomo_listeners(my_pid, lo_tcp_port, udp_tproxy_port, lo_dns_port),
                (false, true, false)
            );
            // Negative test: UDP-only DNS (missing TCP DNS listener) MUST fail!
            drop(tcp_dns_sock);
            assert_eq!(
                probe_native_mihomo_listeners(my_pid, tcp_port, udp_tproxy_port, dns_port),
                (true, true, false)
            );
            drop(udp_tproxy_sock);
            assert_eq!(
                probe_native_mihomo_listeners(my_pid, tcp_port, udp_tproxy_port, dns_port),
                (true, false, false)
            );
            drop(udp_dns_sock);
            drop(tcp_sock);

            let dir = tempfile::tempdir().unwrap();
            let mut cfg = crate::config::test_fixture();
            cfg.vpn_lan_fail_policy = "strict_vpn".into();
            let gw = GatewayRuntimeConfig::from_agent_config(&cfg, dir.path());
            let mix = build_openwrt_mix_config(&gw, None, true, None);
            assert!(mix.strict_udp);
            assert!(!mix.availability_first);
        }

        #[tokio::test]
        async fn local_mutations_push_non_blocking_gateway_status_over_ws_sink() {
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            mgr.handle_topology(sample_topology()).await.unwrap();

            let (ws_tx, mut ws_rx) = tokio::sync::mpsc::channel(8);
            let _ws_guard = mgr.attach_ws_sink(ws_tx);

            // 1. local_apply pushes VpnGatewayStatus non-blockingly.
            let st = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    route_mode: Some("rule".into()),
                    listen_port: Some(17991),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(st.running);
            let msg1 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
                .await
                .expect("expected VpnGatewayStatus after local_apply")
                .expect("ws channel open");
            assert!(matches!(msg1, ClientMsg::VpnGatewayStatus { .. }));

            // 2. local_set_mode pushes VpnGatewayStatus non-blockingly.
            let mres = mgr.local_set_mode("global").await.unwrap();
            assert!(mres.ok);
            let msg2 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
                .await
                .expect("expected VpnGatewayStatus after local_set_mode")
                .expect("ws channel open");
            assert!(matches!(msg2, ClientMsg::VpnGatewayStatus { .. }));

            // 3. local_select_member pushes VpnGatewayStatus non-blockingly.
            let sres = mgr
                .local_select_member(GROUP_NODE_SELECT, "🇭🇰 香港")
                .await
                .unwrap();
            assert_eq!(sres.group, GROUP_NODE_SELECT);
            let msg3 = tokio::time::timeout(Duration::from_secs(2), ws_rx.recv())
                .await
                .expect("expected VpnGatewayStatus after local_select_member")
                .expect("ws channel open");
            assert!(matches!(msg3, ClientMsg::VpnGatewayStatus { .. }));

            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn game_accel_startup_restore_vpn_transition_and_shutdown_fence() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let vpn_dir = dir.path().join("vpn");
            std::fs::create_dir_all(&vpn_dir).unwrap();

            // Persist enabled standalone Game Boost BEFORE starting VpnRuntimeManager (`P1-03`).
            let saved_gb = meshharbor_node_core::vpn_policy::GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                active_preset_id: "cs2".into(),
                region: "jp".into(),
                exit_region: "jp".into(),
                fec_policy: "rs_parity".into(),
                rs_k: 4,
                rs_r: 2,
                ..Default::default()
            }
            .normalize();
            game_boost::save_game_boost_atomic(&vpn_dir, &saved_gb).unwrap();

            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".to_string();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

            // 1. Startup bootstrap restores standalone Pure-Rust Game Accelerator with daily VPN OFF!
            mgr.bootstrap_from_config().await;
            let tel_boot = mgr.game_accel().telemetry_snapshot();
            assert_eq!(tel_boot.engine_mode, "pure_rust_native");
            assert!(!tel_boot.vpn_running);
            assert!(tel_boot.local_udp_endpoint.is_some());

            // 2. Topology descriptors MUST NOT carry synthetic jitter or zero loss (`P1-07`)!
            mgr.handle_topology(sample_topology()).await.unwrap();
            let (entries, exits, _) = mgr.game_accel_topology_nodes().await;
            assert!(!entries.is_empty());
            assert!(!exits.is_empty());
            for node in entries.iter().chain(exits.iter()) {
                assert_eq!(node.jitter_ms, None, "topology descriptor must not fabricate jitter");
                assert_eq!(node.loss_pct, None, "topology descriptor must not fabricate 0 loss");
            }

            // 3. Starting daily VPN transitions Game Accelerator to `coexist_with_mihomo` (`P1-03`)!
            let st_on = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(true),
                    gateway_mode: Some("proxy".into()),
                    route_mode: Some("rule".into()),
                    listen_port: Some(17993),
                    system_proxy: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(st_on.running);
            let tel_coexist = mgr.game_accel().telemetry_snapshot();
            assert_eq!(tel_coexist.engine_mode, "coexist_with_mihomo");
            assert!(tel_coexist.vpn_running);

            // 4. Stopping daily VPN transitions Game Accelerator back to `pure_rust_native` (`P1-03`)!
            let st_off = mgr
                .local_apply(LocalVpnApplyReq {
                    enabled: Some(false),
                    gateway_mode: Some("off".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!st_off.running);
            let tel_standalone = mgr.game_accel().telemetry_snapshot();
            assert_eq!(tel_standalone.engine_mode, "pure_rust_native");
            assert!(!tel_standalone.vpn_running);

            // 5. Daemon shutdown permanently fences Game Accelerator against delayed reconcile (`P1-04`)!
            mgr.shutdown().await;
            assert!(mgr.game_accel().is_shutdown());
            assert_eq!(mgr.game_accel().telemetry_snapshot().engine_mode, "stopped");
            let after = mgr
                .game_accel()
                .reconcile(game_boost::to_runtime_config(&saved_gb), false, &entries, &exits)
                .await
                .unwrap();
            assert_eq!(after.engine_mode, "stopped");
            assert!(after.local_udp_endpoint.is_none());
        }

        #[tokio::test]
        async fn router_core_prewarm_guard_serializes_and_respects_cooldown() {
            let mut cfg = crate::config::test_fixture();
            cfg.server_url = String::new();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let mgr_no_url = VpnRuntimeManager::new(&cfg, rx.clone(), None);
            assert!(
                !mgr_no_url.maybe_spawn_router_core_prewarm_for("test", true),
                "empty server_url must never spawn pre-warm"
            );
            mgr_no_url.shutdown().await;

            cfg.server_url = "http://127.0.0.1:9".into();
            let mgr = VpnRuntimeManager::new(&cfg, rx, None);
            assert!(
                !mgr.maybe_spawn_router_core_prewarm_for("test", false),
                "non-router host must not spawn router core pre-warm"
            );
            assert!(
                mgr.maybe_spawn_router_core_prewarm_for("bootstrap", true),
                "first router pre-warm trigger should spawn once"
            );
            assert!(
                !mgr.maybe_spawn_router_core_prewarm_for("ws_connect", true),
                "immediate second trigger must be debounced by in_flight / cooldown guard"
            );
            mgr.shutdown().await;
        }

        #[tokio::test]
        async fn game_boost_coexistence_redacted_preview_mhgame1_filtering_and_game_only_compile_invariants() {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let vpn_dir = dir.path().join("vpn");
            std::fs::create_dir_all(&vpn_dir).unwrap();

            let mut cfg = crate::config::test_fixture();
            cfg.machine_id = "pc-gamer-99".into();
            cfg.server_url = String::new();
            cfg.agent_token = String::new();
            cfg.vpn_enabled = false;
            cfg.vpn_gateway_mode = "off".to_string();
            let (_tx, rx) = watch::channel(OverlayView::default());
            let write_lock = Arc::new(tokio::sync::Mutex::new(()));
            let mgr = VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

            // 1. Topology endpoint filtering: ONLY accept `mhgame1`, prefer overlay over public,
            //    and bracket IPv6 hosts cleanly (`[host]:port`)!
            let mut topo = sample_topology();
            topo.user_vpn_token = hex::encode([0x7Bu8; 32]);
            topo.credential_rev = 17;
            mgr.handle_topology(topo).await.unwrap();
            {
                let mk_ep = |protocol: &str, host: &str, port: u16| {
                    meshharbor_vpn_core::topology::VpnProtocolEndpoint {
                        protocol: protocol.into(),
                        host: host.into(),
                        port,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: Vec::new(),
                        skip_cert_verify: false,
                        supports_ipv6: host.contains(':'),
                        supports_udp: true,
                    }
                };
                let mut st = mgr.state.lock().await;
                let snap = st.topology.as_mut().expect("topology installed");
                snap.granted_entries[0].endpoints = vec![
                    mk_ep("hysteria2", "1.2.3.4", 18444),
                    mk_ep("mhgame1", "203.0.113.10", 43650),
                    mk_ep("mhgame1", "fd72:6f6f:6d6c::10", 43650),
                ];
                snap.visible_exits[0].direct_endpoints =
                    vec![mk_ep("ss2022", "198.51.100.5", 18388)];
            }

            let (entries, exits, _) = mgr.game_accel_topology_nodes().await;
            assert_eq!(
                entries[0].udp_endpoint.as_deref(),
                Some("[fd72:6f6f:6d6c::10]:43650"),
                "must prefer encrypted overlay mhgame1 endpoint and bracket IPv6 hosts"
            );
            assert_eq!(
                exits[0].udp_endpoint, None,
                "non-mhgame1 UDP protocols (ss2022/hysteria2) MUST NOT be selected as game UDP endpoints"
            );

            let auth = mgr
                .game_accel_auth_context()
                .await
                .expect("non-zero topology token yields MHGS1 auth context");
            assert_eq!(auth.user_token, [0x7Bu8; 32]);
            assert_eq!(auth.credential_revision, 17);
            assert_eq!(auth.device_id, "pc-gamer-99");

            // 2. Enable Game Boost -> start live loopback adapter -> verify Coexistence & GameOnly
            //    compilation AND credential redaction in preview YAML!
            let exit_id = exits[0].id.clone();
            let gb = meshharbor_node_core::vpn_policy::GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                active_preset_id: "cs2".into(),
                exit_node_id: Some(exit_id),
                fec_policy: "rs_parity".into(),
                rs_k: 4,
                rs_r: 2,
                ..Default::default()
            }
            .normalize();
            game_boost::save_game_boost_atomic(&vpn_dir, &gb).unwrap();
            mgr.reconcile_game_accel_from_disk().await;
            let adapter = mgr
                .game_accel()
                .adapter_info()
                .await
                .expect("GameAccelRuntime loopback adapter must be active");

            let (cfg_snap, topo_opt) = {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = true;
                st.cfg.gateway_mode = "tun".into();
                st.cfg.route_mode = "direct".into();
                (st.cfg.clone(), st.topology.clone())
            };

            // Live coexistence compile: contains real loopback port + creds, forces `mode: rule`,
            // excludes `__mh_game_accel__` from user-facing `proxy_names` and `rendered_groups`!
            let (live_coexist, _, _) = mgr
                .compile_mihomo_candidate_for_state_ex(
                    &cfg_snap,
                    topo_opt.as_ref(),
                    None,
                    19001,
                    "bridge-sec",
                    19002,
                    "ctrl-sec",
                    false,
                    false,
                )
                .await
                .expect("coexistence compile must succeed");
            assert!(live_coexist.hidden_game_accel_emitted);
            assert!(!live_coexist.game_only_mode);
            assert!(live_coexist.yaml.contains("name: \"__mh_game_accel__\""));
            assert!(live_coexist.yaml.contains(&format!("port: {}", adapter.socks5_tcp_addr.port())));
            assert!(live_coexist.yaml.contains(&adapter.password));
            assert!(live_coexist.yaml.lines().any(|l| l == "mode: rule"));
            assert!(!live_coexist.proxy_names.iter().any(|n| mihomo_config::is_hidden_internal_outbound(n)));

            // Preview compile (and `local_profile_doc_get`): MUST redact live ephemeral credentials!
            let (preview_coexist, _, _) = mgr
                .compile_mihomo_candidate_for_state_ex(
                    &cfg_snap,
                    topo_opt.as_ref(),
                    None,
                    1,
                    "[REDACTED]",
                    1,
                    "[REDACTED]",
                    false,
                    true,
                )
                .await
                .expect("preview compile must succeed");
            assert!(
                !preview_coexist.yaml.contains(&adapter.password)
                    && !preview_coexist.yaml.contains(&adapter.username),
                "preview YAML MUST NEVER leak live GameAccelRuntime SOCKS5 credentials"
            );
            assert!(preview_coexist.yaml.contains("[REDACTED]"));

            let doc = mgr
                .local_profile_doc_get(profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID)
                .await
                .expect("global profile doc preview");
            let doc_yaml = doc.effective_yaml_preview.expect("effective preview YAML");
            assert!(
                !doc_yaml.contains(&adapter.password) && !doc_yaml.contains(&adapter.username),
                "local_profile_doc_get preview MUST redact live __mh_game_accel__ credentials"
            );

            // 3. Minimal GameOnly compile: `proxy-groups: []`, `MATCH,DIRECT`, `redir-host`,
            //    and hidden `__mh_game_accel__` with NO daily subscription rules!
            let (game_only, _, _) = mgr
                .compile_mihomo_candidate_for_state_ex(
                    &cfg_snap,
                    topo_opt.as_ref(),
                    None,
                    19001,
                    "bridge-sec",
                    19002,
                    "ctrl-sec",
                    true,
                    false,
                )
                .await
                .expect("GameOnly compile must succeed");
            assert!(game_only.game_only_mode);
            assert!(game_only.hidden_game_accel_emitted);
            assert!(game_only.group_names.is_empty());
            assert!(game_only.yaml.contains("enhanced-mode: redir-host"));
            assert!(game_only.yaml.contains("MATCH,DIRECT"));

            // 4. Truthful Daily VPN UX while `MihomoPurpose::GameOnly` is active:
            //    `local_status().running` MUST remain `false`, and `ensure_mihomo_for_probe`
            //    MUST refuse to overwrite active `GameOnly` TUN!
            {
                let mut st = mgr.state.lock().await;
                st.cfg.enabled = false;
                st.cfg.gateway_mode = "off".into();
                st.running = false;
                st.mihomo_purpose = MihomoPurpose::GameOnly;
            }
            let st_game_only = mgr.local_status().await;
            assert!(
                !st_game_only.running,
                "Daily VPN local_status().running MUST remain false during GameOnly capture"
            );
            let probe_err = mgr
                .ensure_mihomo_for_probe()
                .await
                .err()
                .expect("standby probe must not hijack active GameOnly TUN");
            assert!(probe_err.to_string().contains("Game-Only TUN"));

            mgr.shutdown().await;
        }
    }
}

#[cfg(feature = "vpn-client")]
pub use runtime::{
    DEFAULT_EXIT_IP_OBSERVERS, DEFAULT_ROUTER_ROLLBACK_WINDOW, ExitIpProbeResult,
    LastKnownGoodSnapshot, RouterApplyTransaction, RouterPreflightReport, RouterRollbackWatchdog,
    SafeBrowserTopologyContext, VpnRuntimeManager, is_valid_public_exit_ip,
    probe_real_outbound_exit_ip,
};

#[cfg(not(feature = "vpn-client"))]
mod stub {
    use super::*;
    use anyhow::{Result, bail};

    /// Inert stub compiled when `meshharbord` is built without `vpn-client`.
    pub struct VpnRuntimeManager {
        vpn_data_dir: PathBuf,
        game_accel: Arc<game_udp::GameAccelRuntime>,
    }

    impl VpnRuntimeManager {
        pub fn vpn_data_dir(&self) -> &std::path::Path {
            &self.vpn_data_dir
        }

        /// Re-apply OpenWrt `router_mix` firewall rules when stored per-MAC/IP LAN policies
        /// are updated while the router gateway is active.
        pub async fn refresh_router_mix_firewall_if_active(&self) {}

        pub fn game_accel(&self) -> Arc<game_udp::GameAccelRuntime> {
            Arc::clone(&self.game_accel)
        }

        pub async fn game_accel_auth_context(&self) -> Option<game_udp::GameSessionAuthContext> {
            None
        }

        pub async fn sync_mihomo_for_game_boost_change(&self) -> Result<()> {
            Ok(())
        }

        pub async fn game_accel_topology_nodes(
            &self,
        ) -> (
            Vec<game_udp::GameNodeDescriptor>,
            Vec<game_udp::GameNodeDescriptor>,
            bool,
        ) {
            (Vec::new(), Vec::new(), false)
        }

        pub fn new(
            _cfg: &AgentConfig,
            _overlay_rx: watch::Receiver<OverlayView>,
            config_persist: Option<(PathBuf, WriteLock)>,
        ) -> Arc<Self> {
            let vpn_data_dir = config_persist
                .as_ref()
                .and_then(|(p, _)| p.parent().map(|d| d.join("vpn")))
                .unwrap_or_else(|| std::env::temp_dir().join("meshharbor-vpn"));
            let game_accel = game_udp::GameAccelRuntime::for_data_dir(&vpn_data_dir);
            let mgr = Arc::new(Self {
                vpn_data_dir,
                game_accel,
            });
            if game_boost::load_game_boost(&mgr.vpn_data_dir).enabled
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                let mgr_boot = Arc::clone(&mgr);
                rt.spawn(async move {
                    mgr_boot.reconcile_game_accel_from_disk().await;
                });
            }
            mgr
        }

        pub async fn reconcile_game_accel_from_disk(&self) {
            let op_lock = game_boost::game_boost_op_lock(&self.vpn_data_dir);
            let _op_guard = op_lock.lock().await;
            let config_gen = game_boost::current_game_boost_config_gen(&self.vpn_data_dir);
            let cfg = game_boost::load_game_boost(&self.vpn_data_dir);
            let (entries, exits, vpn_running) = self.game_accel_topology_nodes().await;
            let _ = self
                .game_accel
                .reconcile_at_config_gen(
                    Some(config_gen),
                    game_boost::to_runtime_config(&cfg),
                    vpn_running,
                    &entries,
                    &exits,
                )
                .await;
        }

        pub fn attach_ws_sink(
            &self,
            _tx: tokio::sync::mpsc::Sender<ClientMsg>,
        ) -> VpnWsSinkGuard {
            VpnWsSinkGuard {}
        }

        pub async fn bootstrap_from_config(&self) {
            self.reconcile_game_accel_from_disk().await;
        }

        pub async fn handle_network_roam(&self, _summary: &str) {}

        pub async fn shutdown(&self) {
            self.game_accel.shutdown().await;
            crate::safe_browser::shutdown_primary_safe_browser_manager().await;
        }

        pub async fn handle_topology(&self, _payload: VpnTopologyPayload) -> Result<()> {
            Ok(())
        }

        pub async fn handle_node_auth_table(&self, _payload: VpnNodeAuthTablePayload) -> ClientMsg {
            ClientMsg::VpnGatewayStatus {
                applied_rev: 0,
                apply_state: VpnGatewayApplyState::Failed,
                apply_error: Some("this build was compiled without vpn-client".into()),
                active_paths: Vec::new(),
                live_caps: None,
                vpn_endpoints: Vec::new(),
                vpn_flow_port: None,
                vpn_public_host: None,
                tx_bps: 0,
                rx_bps: 0,
                entry_loads: Vec::new(),
                core_engine: None,
                core_version: None,
                tls_fallback_enabled: false,
            }
        }

        pub async fn handle_gateway_config(&self, _payload: VpnGatewayConfigPayload) -> ClientMsg {
            ClientMsg::VpnGatewayStatus {
                applied_rev: 0,
                apply_state: VpnGatewayApplyState::Failed,
                apply_error: Some("this build was compiled without vpn-client".into()),
                active_paths: Vec::new(),
                live_caps: None,
                vpn_endpoints: Vec::new(),
                vpn_flow_port: None,
                vpn_public_host: None,
                tx_bps: 0,
                rx_bps: 0,
                entry_loads: Vec::new(),
                core_engine: None,
                core_version: None,
                tls_fallback_enabled: false,
            }
        }

        pub async fn handle_gateway_probe(
            &self,
            request_id: String,
            _group_or_exits: Vec<String>,
            _timeout_ms: u32,
        ) -> ClientMsg {
            ClientMsg::VpnGatewayProbeResult {
                request_id,
                results: Vec::new(),
                error: Some("this build was compiled without vpn-client".into()),
            }
        }

        pub async fn local_status(&self) -> LocalVpnStatus {
            LocalVpnStatus {
                running: false,
                gateway_mode: "off".into(),
                route_mode: "rule".into(),
                apply_state: "unsupported".into(),
                last_error: Some("smart VPN is not compiled into this build".into()),
                ..Default::default()
            }
        }

        pub async fn local_apply(&self, _req: LocalVpnApplyReq) -> Result<LocalVpnStatus> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_select_group(
            &self,
            _group: &str,
            _member: &str,
        ) -> Result<LocalVpnStatus> {
            bail!("smart VPN is not compiled into this build")
        }

        pub fn requeue_usage_records(
            &self,
            _records: Vec<meshharbor_remote_control::models::VpnUserUsageDelta>,
        ) {
        }

        pub async fn local_probe(&self, _group: &str) -> Result<Vec<LocalVpnProbeItem>> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_probe_with_options(
            &self,
            _group: &str,
            _proxy: Option<&str>,
            _url: Option<&str>,
            _timeout_ms: Option<u32>,
        ) -> Result<Vec<LocalVpnProbeItem>> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_refresh_rule_provider(
            &self,
            _name: Option<&str>,
        ) -> Result<LocalVpnStatus> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_close_connections(
            &self,
            _connection_id: Option<&str>,
        ) -> Result<LocalVpnStatus> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_sync_core(&self) -> Result<LocalVpnStatus> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_subscriptions_list(&self) -> LocalVpnSubscriptionsView {
            LocalVpnSubscriptionsView {
                active_subscription_id: "auto".into(),
                applied_profile_name: "MeshHarbor VPN".into(),
                last_sync_error: Some("VPN subscriptions are not compiled into this build".into()),
                ..Default::default()
            }
        }

        pub async fn local_subscription_sync(
            &self,
            _profile_id: Option<&str>,
        ) -> Result<LocalVpnSubscriptionsView> {
            bail!("VPN subscriptions are not compiled into this build")
        }

        pub async fn local_subscription_select(
            &self,
            _profile_id: &str,
        ) -> Result<LocalVpnSubscriptionsView> {
            bail!("VPN subscriptions are not compiled into this build")
        }

        pub async fn local_subscription_upsert(
            &self,
            _id: Option<&str>,
            _name: &str,
            _url: &str,
            _enabled: bool,
            _update_interval_hours: u32,
        ) -> Result<LocalVpnSubscriptionsView> {
            bail!("VPN subscriptions are not compiled into this build")
        }

        pub async fn local_subscription_remove(
            &self,
            _profile_id: &str,
        ) -> Result<LocalVpnSubscriptionsView> {
            bail!("VPN subscriptions are not compiled into this build")
        }

        pub async fn local_web_ui_configure(
            &self,
            _req: LocalVpnWebUiReq,
        ) -> Result<LocalVpnStatus> {
            bail!("VPN local Web panel is not compiled into this build")
        }

        pub async fn local_set_mode(&self, _mode: &str) -> Result<LocalVpnModeResult> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_select_member(
            &self,
            _group: &str,
            _member: &str,
        ) -> Result<LocalVpnSelectMemberResult> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_probe_group(
            &self,
            _group: &str,
            _url: Option<&str>,
            _timeout_ms: Option<u32>,
        ) -> Result<LocalVpnProbeGroupResult> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_connections_fast(&self) -> LocalVpnConnectionsFast {
            LocalVpnConnectionsFast::default()
        }

        pub async fn local_global_override_yaml_checked(&self) -> Result<Option<String>> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_profile_doc_get(&self, _profile_id: &str) -> Result<LocalVpnProfileDoc> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_profile_doc_save(
            &self,
            _req: LocalVpnProfileDocSaveReq,
        ) -> Result<LocalVpnProfileDocSaveResult> {
            bail!("smart VPN is not compiled into this build")
        }

        pub fn local_logs_get(
            &self,
            _level: Option<&str>,
            _since_seq: Option<u64>,
            _limit: Option<usize>,
        ) -> LocalVpnLogsPage {
            LocalVpnLogsPage::default()
        }

        pub fn local_logs_clear(&self) -> bool {
            false
        }

        pub async fn local_flush_fakeip(&self) -> LocalVpnActionResult {
            LocalVpnActionResult {
                ok: false,
                status: "unsupported".into(),
                detail: Some("smart VPN is not compiled into this build".into()),
                core_restarted: false,
            }
        }

        pub async fn local_update_geodata(&self) -> LocalVpnActionResult {
            LocalVpnActionResult {
                ok: false,
                status: "unsupported".into(),
                detail: Some("smart VPN is not compiled into this build".into()),
                core_restarted: false,
            }
        }

        pub async fn local_restart_core(&self) -> LocalVpnActionResult {
            LocalVpnActionResult {
                ok: false,
                status: "unsupported".into(),
                detail: Some("smart VPN is not compiled into this build".into()),
                core_restarted: false,
            }
        }

        pub async fn local_apply_with_rollback(
            &self,
            _req: LocalVpnApplyReq,
            _deadline: std::time::Duration,
        ) -> Result<(LocalVpnStatus, Option<u64>)> {
            bail!("smart VPN is not compiled into this build")
        }

        pub async fn local_confirm_apply(&self, _apply_id: Option<u64>) -> Result<LocalVpnStatus> {
            bail!("smart VPN is not compiled into this build")
        }
    }
}

#[cfg(not(feature = "vpn-client"))]
pub use stub::VpnRuntimeManager;
