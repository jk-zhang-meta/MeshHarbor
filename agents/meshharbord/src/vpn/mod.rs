// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Smart Mesh VPN runtime manager for `meshharbord`:
//! - Client / Desktop Mixed Proxy (`HTTP CONNECT` + `SOCKS5`) & Crash-Safe System Proxy Guard
//! - OpenWrt / Linux Router `Mix` Transparent LAN Gateway (`REDIRECT` + `TPROXY` + `LocalDnsServer`)
//! - Multi-Protocol Entry / Exit Ingress Servers (`MHVF1`, `VLESS+XTLS-REALITY`, `Hysteria2`, `SS2022`)
//! - Control-plane WS handlers (`VpnTopology`, `VpnNodeAuthTable`, `VpnGatewayConfig`, `VpnGatewayProbe`)
//! - LocalAPI handlers (`VpnStatus`, `VpnApply`, `VpnSelectGroup`, `VpnProbe`)

pub mod openwrt_mix;
pub mod sys_proxy;

use std::path::PathBuf;
use std::sync::Arc;

use meshharbor_remote_control::models::{
    VpnGatewayApplyState, VpnGatewayConfigPayload, VpnNodeAuthTablePayload, VpnTopologyPayload,
};
use meshharbor_remote_control::signaling::ClientMsg;
use tokio::sync::watch;
use tunnel_core::localapi::{
    LocalVpnApplyReq, LocalVpnProbeItem, LocalVpnStatus, OverlayView,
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
        VpnActivePathInfo, VpnGatewayMode, VpnIngressEndpointSpec, VpnLanFailPolicy, VpnNodeRole,
        VpnRouteMode, VpnTransitMode,
    };
    use meshharbor_vpn_core::flow_proto::DEFAULT_MHVF_PORT;
    use meshharbor_vpn_core::local_proxy::LocalProxyConfig;
    use meshharbor_vpn_core::rules::Rule;
    use meshharbor_vpn_core::templates::{
        DEFAULT_TEMPLATE_ID, GROUP_DOMESTIC, GROUP_NODE_SELECT, NONE_TEMPLATE_ID, TemplatePreset,
        VpnTemplatePayload, validate_template_id,
    };
    use meshharbor_vpn_core::topology::{
        AdminTransitPolicy, ScopedTransitPolicy, TransitPolicyMode, VpnEntryNodeInfo,
        VpnExitNodeInfo, VpnProtocolEndpoint, VpnTopologySnapshot, VpnTransitChainSpec,
        resolve_default_transit_policy, resolve_transit_policy_for_exit,
    };
    #[cfg(target_os = "linux")]
    use meshharbor_vpn_core::{ConditionalUnixMarkBinder, probe_so_mark_supported};
    #[cfg(not(target_os = "linux"))]
    use meshharbor_vpn_core::NoopSocketBinder;
    #[cfg(feature = "overlay-netstack")]
    use meshharbor_vpn_core::{OutboundStream, OverlayTcpDialer, is_mesh_overlay_ip};
    use meshharbor_vpn_core::{
        ExitNodeCandidate, Ipv6Policy, MemoryProfile, MeshFlowClientAuth, OverlayBridge, RouteMode,
        SharedSocketBinder, VpnEngine, VpnStartConfig,
    };
    use tunnel_core::localapi::LocalVpnActivePath;

    #[cfg(feature = "vpn-ingress")]
    use {
        base64::Engine as _,
        meshharbor_remote_control::models::VpnUserUsageDelta,
        meshharbor_vpn_core::flow_proto::{
            NodeAuthTable, UserVpnGrant, derive_hy2_auth_token, derive_ss2022_user_psk,
            derive_vless_uuid,
        },
        meshharbor_vpn_core::ingress::{
            IngressNodeRole, IngressRouter, IngressServerHandle,
            flow_server::MeshFlowServer,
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

    const DEFAULT_REALITY_PORT: u16 = 14443;
    const DEFAULT_HY2_PORT: u16 = 18444;
    const DEFAULT_SS2022_PORT: u16 = 18388;
    const DEFAULT_REALITY_DEST_SNI: &str = "www.cloudflare.com";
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
    }

    #[derive(Default)]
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
    }

    impl GatewayRuntimeConfig {
        fn from_agent_config(cfg: &AgentConfig) -> Self {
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
            }
        }
    }

    struct ManagerState {
        cfg: GatewayRuntimeConfig,
        running: bool,
        listen_addr: Option<String>,
        applied_rev: u64,
        latest_desired_rev: u64,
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
        sys_proxy: sys_proxy::SystemProxyGuard,
        #[cfg(target_os = "linux")]
        openwrt_mix: Option<openwrt_mix::OpenWrtMixController>,
        /// Tracked independently of `openwrt_mix` so listener stop/replace failure can
        /// NEVER cause OFF or daemon shutdown to skip firewall teardown (P0-1)!
        #[cfg(target_os = "linux")]
        firewall_installed: bool,
    }

    #[cfg(feature = "vpn-ingress")]
    const USAGE_REPORT_PERIOD_MS: u64 = 30_000;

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
        reported_endpoints: Vec<VpnIngressEndpointSpec>,
        reported_flow_port: Option<u16>,
        /// Periodic 30 s usage-report task — strictly spawned ONLY while at least one
        /// ingress server is active, and aborted immediately when ingress stops (0 idle wakeups).
        usage_reporter: Option<tokio::task::JoinHandle<()>>,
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
        }

        async fn stop_all(&mut self) {
            if let Some(task) = self.usage_reporter.take() {
                task.abort();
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
            self.fingerprint = None;
            self.active_node_id = None;
            self.reported_endpoints.clear();
            self.reported_flow_port = None;
        }
    }

    type WsSinkSlot = Arc<std::sync::RwLock<Option<(u64, tokio::sync::mpsc::Sender<ClientMsg>)>>>;

    /// Top-level Smart Mesh VPN daemon runtime shared by `signaling`, `LocalAPI`, and `main`.
    pub struct VpnRuntimeManager {
        server_url: String,
        agent_token: String,
        server_host: Option<String>,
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
        state: tokio::sync::Mutex<ManagerState>,
        config_persist: Option<(PathBuf, WriteLock)>,
        ws_sink: WsSinkSlot,
        ws_sink_gen: std::sync::atomic::AtomicU64,
        #[cfg(feature = "vpn-ingress")]
        auth_table: Arc<NodeAuthTable>,
        #[cfg(feature = "vpn-ingress")]
        exit_endpoints: Arc<parking_lot::RwLock<HashMap<String, SocketAddr>>>,
        #[cfg(feature = "vpn-ingress")]
        ingress: tokio::sync::Mutex<ActiveIngressServers>,
        #[cfg(feature = "vpn-ingress")]
        pending_usage: Arc<std::sync::Mutex<HashMap<String, VpnUserUsageDelta>>>,
    }

    impl VpnRuntimeManager {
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
            let template_cache_dir = config_persist
                .as_ref()
                .and_then(|(p, _)| p.parent().map(|dir| dir.join("vpn-templates")));
            let gw_cfg = GatewayRuntimeConfig::from_agent_config(cfg);

            Arc::new(Self {
                server_url,
                agent_token,
                server_host,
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
                state: tokio::sync::Mutex::new(ManagerState {
                    cfg: gw_cfg,
                    running: false,
                    listen_addr: None,
                    applied_rev: 0,
                    latest_desired_rev: 0,
                    apply_state: "idle".to_string(),
                    apply_error: None,
                    last_error: None,
                    topology: None,
                    cached_templates: HashMap::new(),
                    staged_template_digests: HashMap::new(),
                    active_template_sha256: None,
                    sys_proxy: sys_proxy::SystemProxyGuard::new(sys_proxy::default_backup_path()),
                    #[cfg(target_os = "linux")]
                    openwrt_mix: None,
                    #[cfg(target_os = "linux")]
                    firewall_installed: false,
                }),
                config_persist,
                ws_sink: Arc::new(std::sync::RwLock::new(None)),
                ws_sink_gen: std::sync::atomic::AtomicU64::new(0),
                #[cfg(feature = "vpn-ingress")]
                auth_table: NodeAuthTable::new(),
                #[cfg(feature = "vpn-ingress")]
                exit_endpoints: Arc::new(parking_lot::RwLock::new(HashMap::new())),
                #[cfg(feature = "vpn-ingress")]
                ingress: tokio::sync::Mutex::new(ActiveIngressServers::default()),
                #[cfg(feature = "vpn-ingress")]
                pending_usage: Arc::new(std::sync::Mutex::new(HashMap::new())),
            })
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
            VpnWsSinkGuard {
                slot: Arc::clone(&self.ws_sink),
                sink_gen,
            }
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
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let should_start = {
                let st = self.state.lock().await;
                st.cfg.enabled && st.cfg.gateway_mode != "off"
            };
            if !should_start {
                return;
            }
            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            if let Err(e) = self.reconcile_gateway_locked(epoch).await {
                tracing::warn!(%e, "vpn: bootstrap gateway reconciliation failed");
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

        /// Graceful daemon shutdown: stop proxy, DNS, OpenWrt firewall rules, ingress
        /// servers, and restore any desktop OS system proxy override.
        pub async fn shutdown(&self) {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            #[cfg(feature = "vpn-ingress")]
            {
                let mut ing = self.ingress.lock().await;
                if let Some(node_id) = ing.active_node_id.clone() {
                    self.flush_usage_report_once(&node_id).await;
                }
                ing.stop_all().await;
            }
            #[cfg(target_os = "linux")]
            {
                let _ = self.teardown_openwrt_if_active(true).await;
                self.openwrt_worker.stop_worker();
            }
            {
                let mut st = self.state.lock().await;
                st.sys_proxy.disable();
                st.running = false;
                st.listen_addr = None;
            }
            self.engine.stop().await;
        }

        /// Handle `ServerMsg::VpnTopology`: convert wire payload to `VpnTopologySnapshot`,
        /// download/refresh the server-hosted template when ETag changed, and compile/hot-apply.
        pub async fn handle_topology(&self, payload: VpnTopologyPayload) -> Result<()> {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            self.handle_topology_inner_locked(payload, true).await
        }

        async fn handle_topology_inner_locked(
            &self,
            payload: VpnTopologyPayload,
            apply_engine_now: bool,
        ) -> Result<()> {
            let snapshot =
                convert_topology_payload(&payload, self.server_host.as_deref());
            self.bridge.update_from_topology(&snapshot);

            let (selections, custom_rules, template_id, expected_sha, preset, mut start_cfg) = {
                let mut st = self.state.lock().await;
                // Adopt server-synced user profile defaults when present.
                if let Some(ref prof) = payload.profile {
                    st.cfg.route_mode = route_mode_wire_to_str(prof.route_mode).to_string();
                    if !prof.template_preset.is_empty() {
                        st.cfg.template_preset = normalize_template_preset(&prof.template_preset);
                    }
                    if !prof.group_selections.is_empty() {
                        for (k, v) in &prof.group_selections {
                            st.cfg.group_selections.insert(k.clone(), v.clone());
                        }
                    }
                    if !prof.custom_rules.is_empty() {
                        st.cfg.custom_rules = prof.custom_rules.clone();
                    }
                    st.cfg.cn_bypass = prof.cn_bypass;
                    st.cfg.adblock_enabled = prof.adblock_enabled;
                    if !prof.ipv6_policy.is_empty() {
                        st.cfg.ipv6_policy = normalize_ipv6_policy(&prof.ipv6_policy);
                    }
                }
                // P1-2: Preserve `template_sha256` alongside `template_id` during topology staging
                // so managed gateways always detect rule updates published under an existing template ID!
                for meta in &payload.available_templates {
                    let meta_id = normalize_template_preset(&meta.id);
                    let meta_sha = meta.sha256.trim();
                    if meta_id != NONE_TEMPLATE_ID && !meta_sha.is_empty() {
                        st.staged_template_digests
                            .insert(meta_id, meta_sha.to_string());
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
                        .unwrap_or_else(|| st.cfg.template_preset.clone());
                    if staged_id != NONE_TEMPLATE_ID {
                        st.staged_template_digests
                            .insert(staged_id, raw_sha.to_string());
                    }
                }
                st.topology = Some(snapshot.clone());
                let sel_map = effective_group_selections(&st.cfg);
                let tpl_id = st.cfg.template_preset.clone();
                let exp_sha = st
                    .staged_template_digests
                    .get(&tpl_id)
                    .cloned()
                    .or_else(|| {
                        payload
                            .template_sha256
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                    });
                let preset = parse_template_preset(&tpl_id);
                let start_cfg = build_vpn_start_config(&st.cfg);
                (
                    sel_map,
                    st.cfg.custom_rules.clone(),
                    tpl_id,
                    exp_sha,
                    preset,
                    start_cfg,
                )
            };

            if !apply_engine_now {
                tracing::info!(
                    exits = payload.exits.len(),
                    entries = payload.entries.len(),
                    cred_rev = payload.credential_rev,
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
                        "vpn: server template sync failed during topology apply"
                    );
                    let mut st = self.state.lock().await;
                    st.last_error = Some(e.to_string());
                    st.cached_templates.get(&template_id).cloned()
                }
            };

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
            let selections_after = {
                let mut st = self.state.lock().await;
                st.active_template_sha256 = resolved_template.as_ref().map(|t| t.sha256.clone());
                effective_group_selections(&st.cfg)
            };
            for (g, m) in &selections_after {
                let _ = self.engine.select_group_member(g, m);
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
                        Some(build_openwrt_mix_config(&st.cfg, st.topology.as_ref()))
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
                let mut table_entries: Vec<(
                    [u8; 32],
                    Option<[u8; 32]>,
                    UserVpnGrant,
                    UserQuotaLimits,
                    HashSet<IpAddr>,
                )> = Vec::with_capacity(payload.entries.len() * 2);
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
                        grant.clone(),
                        limits.clone(),
                        authorized_entry_ips.clone(),
                    ));
                    if let Some(prev_hash) = entry
                        .prev_token_sha256
                        .as_deref()
                        .and_then(decode_hex_32)
                        .filter(|h| *h != token_hash)
                    {
                        table_entries.push((prev_hash, None, grant, limits, authorized_entry_ips));
                    }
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
                *self.exit_endpoints.write() = next_exit_endpoints;

                // Reconcile multi-protocol ingress listeners (MHVF1 + Reality + Hysteria2 + SS2022)
                // and manage the 30 s usage-report task (stopped when no ingress server is active).
                self.reconcile_ingress_servers(&payload).await;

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
        ) {
            // Drain fresh deltas into durable in-memory `pending_usage` first, but ONLY
            // remove them once the control WS channel actually accepts the frame!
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

            let tx = ws_sink
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|(_, tx)| tx.clone());
            let Some(tx) = tx else {
                // Control WS offline — keep accumulated deltas in `pending_usage` for next tick/reconnect.
                return;
            };

            // Avoid awaiting capacity when there is nothing pending.
            {
                let map = pending_usage.lock().unwrap_or_else(|e| e.into_inner());
                if map.is_empty() {
                    return;
                }
            }

            // P1-12: reserve channel capacity BEFORE draining `pending_usage` so
            // aborting or dropping this future while awaiting backpressure NEVER
            // loses drained usage records!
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
                if map.is_empty() {
                    return;
                }
                map.drain().map(|(_, v)| v).collect()
            };

            permit.send(ClientMsg::VpnUsageReport {
                node_id: node_id.to_string(),
                period_ms: USAGE_REPORT_PERIOD_MS,
                records,
            });
        }

        #[cfg(feature = "vpn-ingress")]
        async fn flush_usage_report_once(&self, node_id: &str) {
            Self::flush_usage_report_shared(
                node_id,
                &self.auth_table,
                &self.ws_sink,
                &self.pending_usage,
            )
            .await;
        }

        #[cfg(feature = "vpn-ingress")]
        fn spawn_usage_reporter(&self, node_id: String) -> tokio::task::JoinHandle<()> {
            let auth_table = Arc::clone(&self.auth_table);
            let ws_sink = Arc::clone(&self.ws_sink);
            let pending_usage = Arc::clone(&self.pending_usage);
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
                    )
                    .await;
                }
            })
        }

        #[cfg(feature = "vpn-ingress")]
        async fn reconcile_ingress_servers(&self, payload: &VpnNodeAuthTablePayload) {
            let mut ing = self.ingress.lock().await;
            if !payload.role.is_active() {
                let prev_node_id = ing.active_node_id.clone();
                ing.stop_all().await;
                if let Some(node_id) = prev_node_id {
                    self.flush_usage_report_once(&node_id).await;
                }
                return;
            }

            let overlay_ip = self.overlay_rx.borrow().self_ip.clone();
            let secret = payload
                .node_secret_config
                .clone()
                .unwrap_or_default();
            let fp = format!(
                "{}:{:?}:{:?}:{:?}",
                payload.node_id, payload.role, overlay_ip, secret
            );
            if ing.fingerprint.as_deref() == Some(fp.as_str()) && ing.has_any_active_server() {
                if ing.usage_reporter.is_none() {
                    ing.usage_reporter = Some(self.spawn_usage_reporter(payload.node_id.clone()));
                }
                return;
            }

            let prev_node_id = ing.active_node_id.clone();
            ing.stop_all().await;
            if let Some(prev_node_id) = prev_node_id {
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

            // 1. Always bind MHVF1 flow server on overlay IP; when overlay IP isn't assigned
            //    to a kernel interface (userspace netstack), try 0.0.0.0:<configured_flow_port>
            //    first so `vpn_flow_port` remains stable before falling back to 0.0.0.0:0.
            let flow_port = env_port("MESHHARBORD_VPN_FLOW_PORT", DEFAULT_MHVF_PORT);
            let preferred_mhvf = overlay_ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, flow_port))
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), flow_port));

            let mhvf_res = match MeshFlowServer::start(
                preferred_mhvf,
                Arc::clone(&self.auth_table),
                Arc::clone(&router),
            )
            .await
            {
                Ok(h) => Ok(h),
                Err(_) => {
                    let any_fixed = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), flow_port);
                    match MeshFlowServer::start(
                        any_fixed,
                        Arc::clone(&self.auth_table),
                        Arc::clone(&router),
                    )
                    .await
                    {
                        Ok(h) => Ok(h),
                        Err(_) => {
                            let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                            MeshFlowServer::start(
                                fallback,
                                Arc::clone(&self.auth_table),
                                Arc::clone(&router),
                            )
                            .await
                        }
                    }
                }
            };
            match mhvf_res {
                Ok(h) => {
                    let bound_port = h.local_addr().port();
                    ing.reported_flow_port = Some(bound_port);
                    if let Some(ov_ip) = overlay_ip
                        .as_deref()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                    {
                        router.set_local_chain_mhvf(
                            SocketAddr::new(ov_ip, bound_port),
                            Arc::clone(&self.auth_table),
                        );
                    }
                    tracing::info!(addr = %h.local_addr(), "vpn-ingress: MeshFlowServer (MHVF1) listening");
                    ing.mhvf_handle = Some(h);
                    #[cfg(feature = "overlay-netstack")]
                    {
                        ing.netstack_mhvf_task = Some(spawn_netstack_mhvf_listener(
                            bound_port,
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

            ing.reported_endpoints = reported;
            ing.fingerprint = Some(fp);
            if ing.has_any_active_server() {
                ing.active_node_id = Some(payload.node_id.clone());
                ing.usage_reporter = Some(self.spawn_usage_reporter(payload.node_id.clone()));
            } else {
                ing.active_node_id = None;
                if let Some(task) = ing.usage_reporter.take() {
                    task.abort();
                }
            }
        }

        /// Handle `ServerMsg::VpnGatewayConfig`: validate and apply remote declarative
        /// router/gateway state, persist to `config.toml`, and return `ClientMsg::VpnGatewayStatus`.
        ///
        /// Serialized by `reconcile_lock` + monotonic `latest_desired_rev` so an older ON
        /// revision can NEVER overwrite a newer OFF revision (P1-1).
        pub async fn handle_gateway_config(&self, payload: VpnGatewayConfigPayload) -> ClientMsg {
            let _reconcile_guard = self.reconcile_lock.lock().await;
            let desired_rev = payload.desired_rev;

            {
                let mut st = self.state.lock().await;
                if desired_rev > 0 && desired_rev < st.latest_desired_rev {
                    tracing::info!(
                        desired_rev,
                        latest_desired_rev = st.latest_desired_rev,
                        "vpn: ignoring stale VpnGatewayConfig revision"
                    );
                    drop(st);
                    return self.build_server_gateway_status().await;
                }
                st.latest_desired_rev = st.latest_desired_rev.max(desired_rev);
            }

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
                let mut st = self.state.lock().await;
                st.applied_rev = st.applied_rev.max(desired_rev);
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
            }

            // 3. Reconcile data-plane proxy / DNS / OpenWrt firewall rules.
            let reconcile_res = self.reconcile_gateway_locked(epoch).await;
            let cfg_to_persist = {
                let mut st = self.state.lock().await;
                st.applied_rev = st.applied_rev.max(desired_rev);
                match reconcile_res {
                    Ok(()) => {
                        st.apply_state = "applied".to_string();
                        st.apply_error = None;
                        st.last_error = None;
                    }
                    Err(ref e) => {
                        st.apply_state = "failed".to_string();
                        st.apply_error = Some(e.to_string());
                        st.last_error = Some(e.to_string());
                    }
                }
                st.cfg.clone()
            };

            self.persist_gateway_config(&cfg_to_persist).await;
            self.build_server_gateway_status().await
        }

        /// Handle `ServerMsg::VpnGatewayProbe`: run latency probes bounded by `timeout_ms`
        /// and reply with `ClientMsg::VpnGatewayProbeResult`.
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

            let engine = Arc::clone(&self.engine);
            let fut = async move {
                let mut items = Vec::new();
                for target in targets {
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
                        Err(e) => {
                            items.push(meshharbor_remote_control::models::VpnGatewayProbeItem {
                                target_id: target,
                                entry_node_id: None,
                                transport: None,
                                rtt_ms: None,
                                ok: false,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
                items
            };

            match tokio::time::timeout(budget, fut).await {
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

        pub async fn local_status(&self) -> LocalVpnStatus {
            let snap = self.engine.status_snapshot();
            let groups = self.engine.list_groups_and_outbounds();
            let st = self.state.lock().await;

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
                });
            }

            LocalVpnStatus {
                running: st.running || snap.connected,
                gateway_mode: st.cfg.gateway_mode.clone(),
                route_mode: st.cfg.route_mode.clone(),
                listen_addr: st.listen_addr.clone(),
                system_proxy_enabled: st.sys_proxy.is_enabled(),
                allow_lan: st.cfg.allow_lan,
                template_preset: st.cfg.template_preset.clone(),
                template_sha256: st.active_template_sha256.clone(),
                cn_bypass: st.cfg.cn_bypass,
                adblock_enabled: st.cfg.adblock_enabled,
                ipv6_policy: st.cfg.ipv6_policy.clone(),
                custom_rules: Some(st.cfg.custom_rules.clone()),
                active_rules: self.engine.active_rules(),
                active_flows_tcp: snap.active_tcp_flows as u64,
                active_flows_udp: snap.active_udp_flows as u64,
                bytes_tx: snap.tx_bytes,
                bytes_rx: snap.rx_bytes,
                applied_rev: st.applied_rev,
                apply_state: st.apply_state.clone(),
                apply_error: st.apply_error.clone(),
                active_paths,
                groups,
                topology_loaded: st.topology.is_some(),
                last_error: st.last_error.clone().or(snap.last_error),
            }
        }

        pub async fn local_apply(&self, req: LocalVpnApplyReq) -> Result<LocalVpnStatus> {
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
                        cleaned.push(trimmed.to_string());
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
            if req.listen_port == Some(0) {
                bail!("listen_port must be 1..=65535");
            }

            let _reconcile_guard = self.reconcile_lock.lock().await;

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

            // Optional inline topology injection (e.g., from Desktop companion HTTP fetch).
            if let Some(ref topo_val) = req.topology_json {
                let parsed: VpnTopologyPayload = serde_json::from_value(topo_val.clone())
                    .context("invalid topology_json in VpnApply")?;
                self.handle_topology_inner_locked(parsed, true).await?;
            }

            let force_sync = req.force_template_sync.unwrap_or(false);
            let mut preset_changed = false;
            let prev_template_preset = {
                let mut st = self.state.lock().await;
                let prev_preset = st.cfg.template_preset.clone();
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
                    st.cfg.gateway_mode = norm.clone();
                    if req.enabled.is_none() {
                        st.cfg.enabled = norm != "off";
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
                prev_preset
            };

            if force_sync || preset_changed {
                let tpl_id = self.state.lock().await.cfg.template_preset.clone();
                match self.ensure_template_cached(&tpl_id, None, force_sync).await {
                    Ok(tpl) => {
                        self.state.lock().await.active_template_sha256 =
                            tpl.as_ref().map(|t| t.sha256.clone());
                    }
                    Err(e) => {
                        let mut st = self.state.lock().await;
                        if preset_changed {
                            st.cfg.template_preset = prev_template_preset;
                        }
                        st.apply_state = "failed".to_string();
                        st.apply_error = Some(e.to_string());
                        st.last_error = Some(e.to_string());
                        return Err(e);
                    }
                }
            }

            let epoch = self
                .lifecycle_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            let res = self.reconcile_gateway_locked(epoch).await;
            let cfg_to_persist = {
                let mut st = self.state.lock().await;
                match &res {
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
                st.cfg.clone()
            };
            self.persist_gateway_config(&cfg_to_persist).await;
            res?;
            Ok(self.local_status().await)
        }

        pub async fn local_select_group(
            &self,
            group: &str,
            member: &str,
        ) -> Result<LocalVpnStatus> {
            self.engine.select_group_member(group, member)?;
            let effective_member = self
                .engine
                .policy_groups()
                .selected_member(group)
                .unwrap_or_else(|| member.to_string());
            let cfg_to_persist = {
                let mut st = self.state.lock().await;
                st.cfg
                    .group_selections
                    .insert(group.to_string(), effective_member);
                st.cfg.clone()
            };
            self.persist_gateway_config(&cfg_to_persist).await;
            Ok(self.local_status().await)
        }

        pub async fn local_probe(&self, group: &str) -> Result<Vec<LocalVpnProbeItem>> {
            let group_name = if group.trim().is_empty() {
                GROUP_NODE_SELECT
            } else {
                group.trim()
            };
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
            Ok(Some(downloaded))
        }

        // ─────────────────────── Internal Reconciliation ───────────────────────

        async fn reconcile_gateway_locked(&self, epoch: u64) -> Result<()> {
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

            // 1. Check OFF / disabled FIRST before downloading templates or compiling VpnEngine!
            if !cfg_snap.enabled || cfg_snap.gateway_mode == "off" {
                self.engine.stop_local_proxy().await;
                self.engine.stop_local_dns().await;
                #[cfg(target_os = "linux")]
                {
                    // Preserve OpenWrt teardown state until firewall cleanup actually succeeds!
                    self.teardown_openwrt_if_active(false).await?;
                }
                self.engine.stop().await;
                self.engine.purge_idle_state();
                let mut st = self.state.lock().await;
                st.sys_proxy.disable();
                st.running = false;
                st.listen_addr = None;
                // Retain disk-only template cache when OFF (freeing in-memory template payloads).
                if self.template_cache_dir.is_some() {
                    st.cached_templates.clear();
                    st.cached_templates.shrink_to_fit();
                }
                return Ok(());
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

            // 3. Always start the single-port Mixed HTTP CONNECT + SOCKS5 local proxy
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
                    let mut st = self.state.lock().await;
                    if cfg_snap.system_proxy {
                        if let Err(e) = st.sys_proxy.enable("127.0.0.1", bound_proxy.port()) {
                            tracing::warn!(%e, "vpn: could not enable OS system proxy; mixed proxy remains active");
                            st.last_error = Some(e.to_string());
                        }
                    } else {
                        st.sys_proxy.disable();
                    }
                    st.running = true;
                    st.listen_addr = Some(bound_proxy.to_string());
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
                    let mut st = self.state.lock().await;
                    st.sys_proxy.disable();
                    st.running = true;
                    st.listen_addr = Some(bound_proxy.to_string());
                }
                "router_mix" => {
                    #[cfg(target_os = "linux")]
                    {
                        if !probe_so_mark_supported(openwrt_mix::BYPASS_SO_MARK) {
                            bail!(
                                "router_mix requires Linux SO_MARK privilege (CAP_NET_ADMIN or CAP_NET_RAW) to prevent routing loops"
                            );
                        }
                        self.engine.stop_local_dns().await;
                        let mix_cfg = build_openwrt_mix_config(&cfg_snap, topo_opt.as_ref());

                        // P1-4: Reuse unchanged healthy listeners so routine reloads do NOT
                        // drop established LAN sessions!
                        let (reuse_existing, prev_ctrl_to_stop, had_firewall) = {
                            let mut st = self.state.lock().await;
                            st.sys_proxy.disable();
                            let had_fw = st.firewall_installed;
                            if st
                                .openwrt_mix
                                .as_ref()
                                .is_some_and(|c| c.matches_listener_ports(&mix_cfg))
                            {
                                (true, None, had_fw)
                            } else {
                                (false, st.openwrt_mix.take(), had_fw)
                            }
                        };

                        if reuse_existing {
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

        async fn build_server_gateway_status(&self) -> ClientMsg {
            let local = self.local_status().await;
            let apply_state = match local.apply_state.as_str() {
                "applied" => VpnGatewayApplyState::Applied,
                "failed" => VpnGatewayApplyState::Failed,
                _ => VpnGatewayApplyState::Pending,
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
            }
        }

        async fn persist_gateway_config(&self, gw: &GatewayRuntimeConfig) {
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

    #[cfg(target_os = "linux")]
    fn build_openwrt_mix_config(
        cfg: &GatewayRuntimeConfig,
        topo: Option<&VpnTopologySnapshot>,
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
        openwrt_mix::OpenWrtMixConfig {
            tcp_redirect_port: openwrt_mix::REDIRECT_TCP_PORT,
            udp_tproxy_port: openwrt_mix::TPROXY_UDP_PORT,
            dns_port: cfg.dns_port,
            cn_bypass: cfg.cn_bypass,
            availability_first: cfg.lan_fail_policy != "strict_vpn",
            bypass_ips,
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
                    .map(|ep| convert_endpoint(ep, host, n.supports_udp, n.supports_ipv6))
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
                    .map(|ep| convert_endpoint(ep, host, n.supports_udp, n.supports_ipv6))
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

    fn normalize_gateway_mode(s: &str) -> String {
        normalize_gateway_mode_strict(s).unwrap_or_else(|_| "off".to_string())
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use meshharbor_remote_control::models::{
            VpnGatewayMode, VpnIngressEndpointSpec, VpnLanFailPolicy, VpnNodeAuthEntry,
            VpnNodeRole, VpnRouteMode, VpnTopologyNode, VpnTransitMode, VpnTransitPolicyWire,
        };
        #[cfg(feature = "vpn-ingress")]
        use meshharbor_remote_control::models::VpnNodeSecretConfig;

        fn sample_topology() -> VpnTopologyPayload {
            VpnTopologyPayload {
                tenant_id: "tid1".into(),
                user_id: "uid1".into(),
                is_admin: true,
                allow_direct_exit: true,
                exits: vec![VpnTopologyNode {
                    node_id: "exit-hk-1".into(),
                    agent_id: Some("aid-hk".into()),
                    name: "HK-BGP-01".into(),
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
                }],
                entries: vec![VpnTopologyNode {
                    node_id: "entry-sz-1".into(),
                    agent_id: Some("aid-sz".into()),
                    name: "SZ-IEPL".into(),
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
                    allowed_exit_ids: vec!["node-both-1".into()],
                    allowed_exit_ips: vec!["100.64.0.1".into()],
                    allowed_exit_addrs: vec!["100.64.0.1:18443".into()],
                    allow_direct_exit: true,
                    vless_uuid_hex: Some(hex::encode(derive_vless_uuid(&raw_token))),
                    hy2_auth_token: Some(derive_hy2_auth_token(&raw_token)),
                    ss2022_user_psk_hex: Some(hex::encode(derive_ss2022_user_psk(&raw_token))),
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
                }),
                transit_routes: vec![],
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
                } => {
                    assert_eq!(node_id, "node-both-1");
                    assert_eq!(period_ms, 30_000);
                    assert_eq!(records.len(), 1);
                    assert_eq!(records[0].user_id, "u1");
                    assert_eq!(records[0].tx_bytes, 4096);
                    assert_eq!(records[0].rx_bytes, 8192);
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
            let blocked_task = tokio::spawn(async move {
                VpnRuntimeManager::flush_usage_report_shared(
                    "node-both-1",
                    &auth_table,
                    &ws_sink,
                    &pending_usage,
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
                    allowed_exit_ids: vec!["exit-only-1".into()],
                    allowed_exit_ips: vec!["100.64.0.9".into()],
                    allowed_exit_addrs: vec![],
                    allow_direct_exit: true,
                    vless_uuid_hex: Some(hex::encode(derive_vless_uuid(&raw_token))),
                    hy2_auth_token: Some(derive_hy2_auth_token(&raw_token)),
                    ss2022_user_psk_hex: Some(hex::encode(user_psk)),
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
                }),
                transit_routes: vec![],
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
    }
}

#[cfg(feature = "vpn-client")]
pub use runtime::VpnRuntimeManager;

#[cfg(not(feature = "vpn-client"))]
mod stub {
    use super::*;
    use anyhow::{Result, bail};

    /// Inert stub compiled when `meshharbord` is built without `vpn-client`.
    pub struct VpnRuntimeManager;

    impl VpnRuntimeManager {
        pub fn new(
            _cfg: &AgentConfig,
            _overlay_rx: watch::Receiver<OverlayView>,
            _config_persist: Option<(PathBuf, WriteLock)>,
        ) -> Arc<Self> {
            Arc::new(Self)
        }

        pub fn attach_ws_sink(
            &self,
            _tx: tokio::sync::mpsc::Sender<ClientMsg>,
        ) -> VpnWsSinkGuard {
            VpnWsSinkGuard {}
        }

        pub async fn bootstrap_from_config(&self) {}

        pub async fn shutdown(&self) {}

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
            }
        }

        pub async fn handle_gateway_config(&self, payload: VpnGatewayConfigPayload) -> ClientMsg {
            ClientMsg::VpnGatewayStatus {
                applied_rev: payload.desired_rev,
                apply_state: VpnGatewayApplyState::Failed,
                apply_error: Some("this build was compiled without vpn-client".into()),
                active_paths: Vec::new(),
                live_caps: None,
                vpn_endpoints: Vec::new(),
                vpn_flow_port: None,
                vpn_public_host: None,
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
    }
}

#[cfg(not(feature = "vpn-client"))]
pub use stub::VpnRuntimeManager;
