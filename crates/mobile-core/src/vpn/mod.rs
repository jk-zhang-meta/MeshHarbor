//! Unified Clash/Shadowrocket-Replacement & Smart Mesh VPN Engine (`crate::vpn`).
//!
//! Delegates 100% of data-plane, protocol, rule, Fake-IP, template, and smart-route
//! logic to the shared strictly WebRTC-free [`meshharbor_vpn_core`] workspace crate
//! while preserving full FFI/JNI/Swift/Kotlin backward compatibility.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;

pub use meshharbor_vpn_core::{
    OutboundLatency, dns, fake_ip, flow_proto, geoip_cn, geosite, local_proxy, outbounds,
    policy_group, rules, smart_route, sniffer, socket_protect, subscription, templates, topology,
    tun_loop,
};

use crate::error::Result;
use crate::types::{
    EngineStatusSnapshot, MemoryProfile, SharedOverlayBridge, SharedSocketProtector,
    VpnStartConfig,
};

/// Top-level MeshHarbor Mobile VPN & Split-Routing Engine delegating to [`meshharbor_vpn_core::VpnEngine`].
pub struct VpnEngine {
    inner: Arc<meshharbor_vpn_core::VpnEngine>,
}

impl VpnEngine {
    pub fn new(
        memory_profile: MemoryProfile,
        overlay: SharedOverlayBridge,
        protector: SharedSocketProtector,
    ) -> Arc<Self> {
        let inner = meshharbor_vpn_core::VpnEngine::new_with_protector(
            memory_profile.into(),
            overlay,
            protector,
        );
        Arc::new(Self { inner })
    }

    /// Access the underlying shared `meshharbor_vpn_core::VpnEngine`.
    pub fn inner(&self) -> &Arc<meshharbor_vpn_core::VpnEngine> {
        &self.inner
    }

    /// Start the VPN engine on a raw Unix TUN fd (Android `VpnService.establish().detachFd()`).
    pub async fn start_tun_fd(
        self: &Arc<Self>,
        tun_fd: i32,
        mtu: u16,
        cfg: VpnStartConfig,
    ) -> Result<()> {
        self.inner
            .start_tun_fd(tun_fd, mtu, cfg)
            .await
            .map_err(Into::into)
    }

    /// Start the VPN engine on a callback packet bridge (iOS `NEPacketTunnelFlow`).
    pub async fn start_packet_bridge(
        self: &Arc<Self>,
        mtu: u16,
        cfg: VpnStartConfig,
        write_cb: Arc<dyn Fn(&[u8], u8) + Send + Sync>,
    ) -> Result<()> {
        self.inner
            .start_packet_bridge(mtu, cfg, write_cb)
            .await
            .map_err(Into::into)
    }

    /// Non-blocking ingress path for iOS `NEPacketTunnelFlow.readPackets`.
    /// Returns `true` if accepted into the bounded TUN queue.
    pub fn push_tun_packet(&self, packet: &[u8]) -> bool {
        self.inner.push_tun_packet(packet)
    }

    /// Stop the running TUN loop, tear down flows & cached actors, and reset Fake-IP namespace.
    pub async fn stop(&self) {
        self.inner.stop().await;
    }

    /// Rebind outbound sockets cleanly across Wi-Fi <-> cellular transitions and
    /// adjust power state for `low_power` mode.
    pub async fn rebind_network(&self, low_power: bool) {
        self.inner.rebind_network(low_power).await;
    }

    /// Hot-reload routing rules, DNS, Fake-IP settings, and compiled subscription profile.
    pub async fn update_config(&self, cfg: VpnStartConfig) -> Result<()> {
        self.inner.update_config(cfg).await.map_err(Into::into)
    }

    /// Narrow in-place route-mode switch (`rule` / `global` / `direct`) preserving loaded
    /// external subscriptions, policy groups, and Fake-IP mappings.
    pub fn set_route_mode(&self, route_mode: crate::types::RouteMode) -> Result<bool> {
        self.inner
            .set_route_mode(route_mode)
            .map_err(Into::into)
    }

    /// Compile and apply a zero-subscription native template profile from a topology snapshot.
    pub async fn apply_topology_snapshot(
        &self,
        snapshot: topology::VpnTopologySnapshot,
        selections: &HashMap<String, String>,
        custom_rules: &[String],
        preset: templates::TemplatePreset,
    ) -> Result<()> {
        self.inner
            .apply_topology_snapshot(snapshot, selections, custom_rules, preset)
            .await
            .map_err(Into::into)
    }

    /// Compile and apply a server-downloaded [`templates::VpnTemplatePayload`]
    /// (falling back to the zero-service-group `none` template when `None`).
    pub async fn apply_topology_with_template(
        &self,
        snapshot: topology::VpnTopologySnapshot,
        template: Option<&templates::VpnTemplatePayload>,
        selections: &HashMap<String, String>,
        custom_rules: &[String],
        preset: templates::TemplatePreset,
    ) -> Result<()> {
        self.inner
            .apply_topology_with_template(snapshot, template, selections, custom_rules, preset)
            .await
            .map_err(Into::into)
    }

    /// Manually select a member inside a `Select` policy group.
    pub fn select_group_member(&self, group_name: &str, member: &str) -> Result<()> {
        self.inner
            .select_group_member(group_name, member)
            .map_err(Into::into)
    }

    /// Return the current canonical selected member of `group_name`, if any.
    pub fn selected_group_member(&self, group_name: &str) -> Option<String> {
        self.inner.policy_groups().selected_member(group_name)
    }

    /// Current monotonic routing generation counter (incremented on instant group switches).
    pub fn route_generation(&self) -> u64 {
        self.inner.route_generation()
    }

    /// Parse Clash/Mihomo YAML (plain or base64) or Shadowrocket/V2RayN URI lists
    /// into a compact, versioned `CompiledProfile` JSON snapshot.
    pub fn parse_and_compile_subscription(input: &str) -> Result<String> {
        meshharbor_vpn_core::VpnEngine::parse_and_compile_subscription(input).map_err(Into::into)
    }

    /// Probe latency (`GET /generate_204`) with bounded concurrency for every member of `group_name`.
    pub async fn probe_group_latencies(&self, group_name: &str) -> Result<Vec<OutboundLatency>> {
        self.inner
            .probe_group_latencies(group_name)
            .await
            .map_err(Into::into)
    }

    /// Return live traffic & routing status snapshot for Kotlin/Swift UI.
    pub fn status_snapshot(&self) -> EngineStatusSnapshot {
        self.inner.status_snapshot()
    }

    /// Return structured JSON listing all policy groups, outbounds, and approved MeshHarbor Exit Nodes.
    pub fn list_groups_and_outbounds(&self) -> Value {
        self.inner.list_groups_and_outbounds()
    }

    /// Lightweight side-effect-free lookup of the active selection leaf and smart paths
    /// for 1s mobile `vpn.status` telemetry (zero write lock, zero JSON tree allocation).
    pub fn active_leaf_and_paths_readonly(
        &self,
        root_group: &str,
    ) -> (Option<String>, Vec<crate::types::SelectedPathSummary>) {
        self.inner
            .policy_groups()
            .active_leaf_and_paths_readonly(root_group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        ExitNodeCandidate, Ipv6Policy, NoopProtector, OverlayBridge, RouteMode, SocketProtector,
        binder_from_protector,
    };
    use crate::vpn::dns::{QTYPE_A, SplitDnsConfig, SplitDnsEngine, build_dns_query, parse_dns_response_ips};
    use crate::vpn::fake_ip::{FakeIpPool, VIRTUAL_DNS_IPV4, is_fake_ip_v4};
    use crate::vpn::flow_proto::{MhvfCmd, MhvfRequest, NodeAuthTable, UserVpnGrant};
    use crate::vpn::outbounds::{Outbound, TargetAddr, mesh_exit::MeshExitOutbound};
    use crate::vpn::policy_group::{PolicyGroupManager, ResolvedRoute};
    use crate::vpn::rules::{RuleAction, RuleEngine};
    use crate::vpn::smart_route::{HysteresisConfig, SmartPathSelector};
    use crate::vpn::subscription::{MESHHARBOR_EXIT_GROUP, OutboundConfig, OutboundProtocol};
    use crate::vpn::templates::{
        GROUP_DOMESTIC, GROUP_FINAL, GROUP_NODE_SELECT, TemplatePreset, VpnTemplateGroupDef,
        VpnTemplatePayload, compile_dynamic_template, compile_native_profile,
    };
    use crate::vpn::tun_loop::build_udp_ip_packet;
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    struct DummyOverlay;
    impl OverlayBridge for DummyOverlay {
        fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
            true
        }
        fn resolve_mesh_dns(&self, fqdn: &str) -> Option<IpAddr> {
            if fqdn == "nas.mesh.local" {
                Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99)))
            } else {
                None
            }
        }
        fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
            matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && v4.octets()[1] == 64)
        }
        fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
            vec![ExitNodeCandidate {
                node_id: "exit-sg".into(),
                name: "SG Exit".into(),
                overlay_ip: "100.64.0.2".into(),
                online: true,
                rtt_ms: Some(25),
            }]
        }
    }

    struct RejectingProtector;
    impl SocketProtector for RejectingProtector {
        fn protect_fd(&self, _fd: i32) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn vpn_engine_end_to_end_packet_bridge_and_lifecycle() {
        let engine = VpnEngine::new(
            MemoryProfile::IosExtension,
            Arc::new(DummyOverlay),
            Arc::new(NoopProtector),
        );

        let compiled = VpnEngine::parse_and_compile_subscription(
            "trojan://pass@127.0.0.1:443?sni=localhost#TestTrojan",
        )
        .unwrap();

        let cfg = VpnStartConfig {
            route_mode: RouteMode::Rule,
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".into(),
            active_outbound: Some("TestTrojan".into()),
            enable_fake_ip: true,
            enable_adblock: true,
            domestic_dns: vec![],
            remote_dns: vec![],
            compiled_profile_json: Some(compiled),
            custom_rules: vec![],
        };

        let (eg_tx, mut eg_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
        engine
            .start_packet_bridge(
                1400,
                cfg.clone(),
                Arc::new(move |pkt, ver| {
                    let _ = eg_tx.send((pkt.to_vec(), ver));
                }),
            )
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(25)).await;
        let snap = engine.status_snapshot();
        assert!(snap.connected);
        assert_eq!(snap.route_mode, "rule");
        assert_eq!(snap.active_exit_or_proxy.as_deref(), Some("TestTrojan"));
        assert_eq!(snap.mesh_peers_online, 1);

        let list = engine.list_groups_and_outbounds();
        assert!(list["groups"].as_array().unwrap().len() >= 2);
        assert_eq!(list["mesh_exit_nodes"].as_array().unwrap().len(), 1);

        // Push a DNS query for an overseas domain -> Fake-IP reply arrives via write_cb!
        let q = build_dns_query(0x1234, "chatgpt.com", QTYPE_A).unwrap();
        let pkt = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            44444,
            IpAddr::V4(VIRTUAL_DNS_IPV4),
            53,
            &q,
        )
        .unwrap();
        assert!(engine.push_tun_packet(&pkt));
        let (reply, ver) = tokio::time::timeout(Duration::from_secs(2), eg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ver, 4);
        let ips = parse_dns_response_ips(&reply[28..]).unwrap();
        assert_eq!(ips.len(), 1);
        assert!(matches!(ips[0], IpAddr::V4(v4) if is_fake_ip_v4(v4)));

        engine.rebind_network(true).await;
        engine.update_config(cfg).await.unwrap();
        engine.stop().await;
        assert!(!engine.status_snapshot().connected);
    }

    #[test]
    fn memory_profile_conversion_preserves_ios_and_android_caps() {
        assert_eq!(MemoryProfile::IosExtension.max_tcp_flows(), 128);
        assert_eq!(MemoryProfile::IosExtension.max_udp_flows(), 64);
        assert_eq!(MemoryProfile::IosExtension.tcp_socket_buf_bytes(), 8192);
        assert_eq!(MemoryProfile::IosExtension.fake_ip_capacity(), 2048);
        assert_eq!(MemoryProfile::Android.max_tcp_flows(), 512);
        assert_eq!(MemoryProfile::Android.max_udp_flows(), 256);
        assert_eq!(MemoryProfile::Android.tcp_socket_buf_bytes(), 32768);
        assert_eq!(MemoryProfile::Android.fake_ip_capacity(), 4096);
    }

    #[test]
    fn fake_ip_allocation_pinning_and_bounded_lru_delegate() {
        let pool = FakeIpPool::new(16);
        let ip = pool.allocate("claude.ai").unwrap();
        assert!(is_fake_ip_v4(ip));
        let (dom, guard) = pool.pin_guard(ip).unwrap();
        assert_eq!(dom, "claude.ai");
        for _ in 0..200 {
            let _ = pool.pin_guard(ip).unwrap();
        }
        assert!(pool.lru_len() <= 64);
        drop(guard);
    }

    #[test]
    fn fake_ip_namespace_reset_invalidates_stale_entries() {
        let pool = FakeIpPool::new(8);
        let ip = pool.allocate("openai.com").unwrap();
        pool.reset();
        assert!(pool.lookup(ip).is_none());
    }

    #[test]
    fn geoip_cn_and_private_ip_classification() {
        assert!(geoip_cn::is_cn_ipv4(Ipv4Addr::new(223, 5, 5, 5)));
        assert!(!geoip_cn::is_cn_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(geoip_cn::is_private_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!geoip_cn::is_private_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10))));
    }

    #[test]
    fn geosite_lookup_covers_cn_ads_and_ai() {
        assert!(geosite::match_geosite("cn", "www.baidu.com"));
        assert!(geosite::match_geosite("category-ads-all", "ads.doubleclick.net"));
        assert!(geosite::match_geosite("apple", "www.apple.com"));
        assert!(geosite::match_geosite("microsoft", "www.microsoft.com"));
    }

    #[test]
    fn rule_engine_splits_cn_ads_overseas_and_safety_bypass() {
        let engine = RuleEngine::build(RouteMode::Rule, "Proxy".into(), true, &[], &[]);
        assert_eq!(engine.evaluate(Some("www.baidu.com"), None), RuleAction::Direct);
        assert_eq!(engine.evaluate(Some("ads.doubleclick.net"), None), RuleAction::Reject);
        assert_eq!(
            engine.evaluate(Some("chatgpt.com"), None),
            RuleAction::Target("Proxy".into())
        );
        assert_eq!(
            engine.evaluate(None, Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5)))),
            RuleAction::Direct
        );
    }

    #[test]
    fn sniffer_extracts_http_host_cleanly() {
        let req = b"GET / HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n";
        let sniffed = sniffer::sniff_domain(req).unwrap();
        assert_eq!(sniffed.domain, "api.openai.com");
    }

    #[tokio::test]
    async fn socket_protect_fails_closed_when_protector_returns_false() {
        let binder = binder_from_protector(Arc::new(RejectingProtector));
        let res = socket_protect::connect_tcp_protected(
            "127.0.0.1:80".parse().unwrap(),
            &binder,
            Duration::from_secs(1),
        )
        .await;
        assert!(res.is_err());
    }

    #[test]
    fn subscription_parses_clash_yaml_and_shadowrocket_uris() {
        let yaml = "proxies:\n  - name: HK\n    type: socks5\n    server: 1.2.3.4\n    port: 1080\n";
        let p1 = subscription::parse_and_compile(yaml).unwrap();
        assert_eq!(p1.outbounds.len(), 1);

        let uri = "trojan://secret@example.com:443?sni=example.com#Tr1";
        let p2 = subscription::parse_and_compile(uri).unwrap();
        assert_eq!(p2.outbounds.len(), 1);
    }

    #[tokio::test]
    async fn split_dns_resolves_mesh_adblock_and_fake_ip() {
        let overlay = Arc::new(DummyOverlay);
        let binder = binder_from_protector(Arc::new(NoopProtector));
        let fake_ip = FakeIpPool::new(32);
        let rules = Arc::new(RuleEngine::build(RouteMode::Rule, "Proxy".into(), true, &[], &[]));
        let dns = SplitDnsEngine::new(
            overlay,
            binder,
            fake_ip,
            SplitDnsConfig {
                enable_fake_ip: true,
                ipv6_policy: Ipv6Policy::BlockOnV4Only,
                outbound_supports_ipv6: false,
                domestic_dns: vec![],
                remote_dns: vec![],
                rules,
                direct_target_names: vec![],
                reject_target_names: vec![],
            },
        );

        let q_mesh = build_dns_query(1, "nas.mesh.local", QTYPE_A).unwrap();
        let r_mesh = dns.handle_query(&q_mesh).await;
        assert_eq!(
            parse_dns_response_ips(&r_mesh).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99))]
        );

        let q_fake = build_dns_query(2, "api.anthropic.com", QTYPE_A).unwrap();
        let r_fake = dns.handle_query(&q_fake).await;
        let ips = parse_dns_response_ips(&r_fake).unwrap();
        assert!(matches!(ips.first(), Some(IpAddr::V4(v4)) if is_fake_ip_v4(*v4)));
    }

    #[test]
    fn policy_group_auto_populates_mesh_exit_and_fails_closed() {
        let overlay = Arc::new(DummyOverlay);
        let binder = binder_from_protector(Arc::new(NoopProtector));
        let mgr = PolicyGroupManager::new(
            overlay,
            binder,
            MemoryProfile::IosExtension.into(),
            vec![],
            vec![],
        );
        match mgr.resolve(MESHHARBOR_EXIT_GROUP).unwrap() {
            ResolvedRoute::MeshExit { candidate, .. } => assert_eq!(candidate.node_id, "exit-sg"),
            _ => panic!("expected MeshExit route"),
        }
        assert!(mgr.resolve("NonExistentOutbound").is_err());
    }

    #[test]
    fn mesh_exit_outbound_exposes_mhvf1_capabilities() {
        let ob = MeshExitOutbound::new(
            "SG Exit".into(),
            Some("exit-sg".into()),
            Arc::new(DummyOverlay),
            binder_from_protector(Arc::new(NoopProtector)),
            vec![],
        );
        let caps = ob.capabilities();
        assert!(caps.tcp && caps.udp && caps.domain_dst && caps.native_l3);
    }

    #[test]
    fn mhvf1_codec_and_auth_table_work_via_mobile_core() {
        let req = MhvfRequest {
            cmd: MhvfCmd::TcpDial,
            cred_rev: 3,
            user_token: [0x55; 32],
            target_exit_id: None,
            chain: None,
            target: TargetAddr::Domain("example.com".into(), 443),
        };
        assert!(req.encode().unwrap().len() > 40);

        let table = NodeAuthTable::new();
        let mut allowed = HashSet::new();
        allowed.insert("exit-sg".into());
        table.upsert_with_raw_token(
            &[0x55; 32],
            UserVpnGrant {
                user_id: "u1".into(),
                credential_rev: 3,
                allowed_exit_ids: allowed,
                allow_direct_exit: true,
                expires_at_ms: i64::MAX,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );
        assert!(table.authenticate_mhvf(&[0x55; 32], 3, Some("exit-sg"), true).is_ok());
        table.revoke_user("u1");
        assert!(table.authenticate_mhvf(&[0x55; 32], 3, Some("exit-sg"), true).is_err());
    }

    #[test]
    fn built_in_templates_compile_zero_subscription_profile() {
        let topo = topology::VpnTopologySnapshot {
            tenant_id: String::new(),
            visible_exits: vec![topology::VpnExitNodeInfo {
                node_id: "exit-sg".into(),
                name: "SG Exit".into(),
                overlay_ip: "100.64.0.2".into(),
                flow_port: 18443,
                region_code: "SG".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(25),
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: topology::AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x44; 32],
            credential_rev: 1,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        let compiled = compile_native_profile(&topo, &HashMap::new(), &[], TemplatePreset::None);
        // 4 meta + 1 visible region (SG) + 2 base (Domestic, Final) = 7 groups
        assert_eq!(compiled.groups.len(), 7);
        assert_eq!(compiled.outbounds.len(), 1);
    }

    #[test]
    fn smart_path_selector_reports_summary_for_visible_exit() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let topo = topology::VpnTopologySnapshot {
            tenant_id: String::new(),
            visible_exits: vec![topology::VpnExitNodeInfo {
                node_id: "exit-sg".into(),
                name: "SG Exit".into(),
                overlay_ip: "100.64.0.2".into(),
                flow_port: 18443,
                region_code: "SG".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(25),
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: topology::AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x44; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        sel.update_topology(topo);
        let path = sel.evaluate_and_select("exit-sg", false, false, Instant::now()).unwrap();
        assert_eq!(path.protocol, "mhvf1");
        let summary = sel.selected_path_summary("exit-sg").unwrap();
        assert_eq!(summary.exit_id, "exit-sg");
    }

    #[tokio::test]
    async fn vpn_engine_apply_topology_and_select_group_member() {
        let engine = VpnEngine::new(
            MemoryProfile::Android,
            Arc::new(DummyOverlay),
            Arc::new(NoopProtector),
        );
        let topo = topology::VpnTopologySnapshot {
            tenant_id: String::new(),
            visible_exits: vec![topology::VpnExitNodeInfo {
                node_id: "exit-sg".into(),
                name: "SG Exit".into(),
                overlay_ip: "100.64.0.2".into(),
                flow_port: 18443,
                region_code: "SG".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(25),
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: topology::AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x44; 32],
            credential_rev: 1,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        engine
            .apply_topology_snapshot(topo, &HashMap::new(), &[], TemplatePreset::None)
            .await
            .unwrap();
        engine.select_group_member(GROUP_DOMESTIC, "DIRECT").unwrap();
        let snap = engine.status_snapshot();
        assert!(snap.active_path.is_some());
    }

    #[test]
    fn outbound_builder_constructs_all_mobile_client_protocols() {
        let binder = binder_from_protector(Arc::new(NoopProtector));
        let socks = outbounds::build_outbound(
            &OutboundConfig {
                name: "S5".into(),
                protocol: OutboundProtocol::Socks5 {
                    server: "127.0.0.1".into(),
                    port: 1080,
                    username: None,
                    password: None,
                    tls: false,
                    sni: None,
                    skip_cert_verify: false,
                    udp: true,
                },
            },
            None,
            binder.clone(),
            vec![],
            MemoryProfile::IosExtension.into(),
        )
        .unwrap();
        assert!(socks.capabilities().udp);

        let http = outbounds::build_outbound(
            &OutboundConfig {
                name: "H1".into(),
                protocol: OutboundProtocol::Http {
                    server: "127.0.0.1".into(),
                    port: 8080,
                    username: None,
                    password: None,
                    tls: false,
                    sni: None,
                    skip_cert_verify: false,
                },
            },
            None,
            binder,
            vec![],
            MemoryProfile::IosExtension.into(),
        )
        .unwrap();
        assert!(!http.capabilities().udp);
    }

    #[test]
    fn target_addr_socks5_codec_roundtrip() {
        let orig = TargetAddr::Domain("api.github.com".into(), 443);
        let mut buf = Vec::new();
        orig.encode_socks5(&mut buf).unwrap();
        let (decoded, used) = TargetAddr::decode_socks5(&buf).unwrap();
        assert_eq!(decoded, orig);
        assert_eq!(used, buf.len());
    }

    #[test]
    fn target_addr_parse_host_port_ipv4_ipv6_domain() {
        assert_eq!(
            TargetAddr::parse_host_port("example.com:443").unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );
        assert!(TargetAddr::parse_host_port("[2001:db8::1]:8443")
            .unwrap()
            .is_ipv6_literal());
        assert_eq!(
            TargetAddr::parse_host_port("1.1.1.1:53").unwrap().port(),
            53
        );
    }

    #[test]
    fn udp_ip_packet_builder_v4_and_v6() {
        let p4 = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            1234,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            5678,
            b"hi",
        )
        .unwrap();
        assert_eq!(p4[0] >> 4, 4);
        assert_eq!(p4[9], 17);

        let p6 = build_udp_ip_packet(
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            1234,
            IpAddr::V6("2001:db8::2".parse().unwrap()),
            5678,
            b"hi",
        )
        .unwrap();
        assert_eq!(p6[0] >> 4, 6);
        assert_eq!(p6[6], 17);
    }

    #[test]
    fn subscription_json_roundtrip_and_invalid_input_error() {
        let json = VpnEngine::parse_and_compile_subscription(
            "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#SS1",
        )
        .unwrap();
        let compiled = subscription::parse_and_compile(&json).unwrap();
        assert_eq!(compiled.outbounds.len(), 1);
        assert!(VpnEngine::parse_and_compile_subscription("").is_err());
    }

    #[test]
    fn shadowsocks_2022_eih_header_roundtrip_via_mobile_core() {
        let ipsk = [0x11u8; 32];
        let upsk = [0x22u8; 32];
        let salt = [0x33u8; 16];
        let eih = outbounds::shadowsocks::encode_sip022_eih(&ipsk, &upsk, &salt).unwrap();
        let decoded = outbounds::shadowsocks::decode_sip022_eih(&ipsk, &eih, &salt).unwrap();
        assert_eq!(decoded, flow_proto::compute_ss2022_eih_hash(&upsk));
    }

    #[test]
    fn vless_header_roundtrip_via_mobile_core() {
        let uuid = [0xAAu8; 16];
        let target = TargetAddr::Domain("github.com".into(), 443);
        let wire = outbounds::vless::encode_vless_request_header(&uuid, None, 1, &target).unwrap();
        assert_eq!(wire[0], 0);
        assert_eq!(&wire[1..17], &uuid);
    }

    #[test]
    fn hysteria2_salamander_obfs_roundtrip_via_mobile_core() {
        let obfs = outbounds::hysteria2::SalamanderObfuscator::new("pw");
        let enc = obfs.obfuscate(b"hello-hy2");
        let dec = obfs.deobfuscate(&enc).unwrap();
        assert_eq!(dec, b"hello-hy2");
    }

    #[test]
    fn rule_mode_global_and_direct_delegate_cleanly() {
        let g = RuleEngine::build(RouteMode::Global, "Proxy".into(), false, &[], &[]);
        assert_eq!(
            g.evaluate(Some("www.baidu.com"), None),
            RuleAction::Target("Proxy".into())
        );
        let d = RuleEngine::build(RouteMode::Direct, "Proxy".into(), false, &[], &[]);
        assert_eq!(d.evaluate(Some("chatgpt.com"), None), RuleAction::Direct);
    }

    #[test]
    fn dns_query_encode_and_parse_roundtrip() {
        let q = build_dns_query(0xBEEF, "openai.com", QTYPE_A).unwrap();
        let parsed = dns::parse_dns_query(&q).unwrap();
        assert_eq!(parsed.id, 0xBEEF);
        assert_eq!(parsed.qname, "openai.com");
        assert_eq!(parsed.qtype, QTYPE_A);
    }

    #[test]
    fn dynamic_server_template_adds_service_groups_over_none_preset() {
        let topo = topology::VpnTopologySnapshot::default();
        let none_profile = compile_native_profile(&topo, &HashMap::new(), &[], TemplatePreset::None);
        let tpl = VpnTemplatePayload {
            id: "xboard".into(),
            name: "XBoard".into(),
            description: String::new(),
            sha256: "abc".into(),
            updated_at: None,
            groups: vec![
                VpnTemplateGroupDef {
                    name: "OpenAI · ChatGPT".into(),
                    category: "ai".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![GROUP_NODE_SELECT.into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: GROUP_DOMESTIC.into(),
                    category: "base".into(),
                    default_target: "DIRECT".into(),
                    preferred_candidates: vec!["DIRECT".into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
                VpnTemplateGroupDef {
                    name: GROUP_FINAL.into(),
                    category: "base".into(),
                    default_target: GROUP_NODE_SELECT.into(),
                    preferred_candidates: vec![GROUP_NODE_SELECT.into()],
                    offer_direct: true,
                    offer_reject: false,
                    manual_only: false,
                },
            ],
            rules: vec![format!("MATCH,{GROUP_FINAL}")],
            ..Default::default()
        };
        let xboard_profile = compile_dynamic_template(&topo, &tpl, &HashMap::new(), &[]);
        assert!(xboard_profile.groups.len() > none_profile.groups.len());
    }

    #[test]
    fn safety_bypasses_protect_loopback_link_local_and_cgnat() {
        assert!(geoip_cn::is_safety_bypass_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(geoip_cn::is_safety_bypass_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2))));
        assert!(geoip_cn::is_safety_bypass_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    }

    #[test]
    fn buffer_pool_reuses_buffers_bounded() {
        let pool = meshharbor_vpn_core::BufferPool::new(4, 1500);
        let b = pool.acquire_from_slice(b"abc");
        assert_eq!(b, b"abc");
        pool.release(b);
        assert_eq!(pool.pooled_len(), 1);
    }

    #[test]
    fn transport_caps_can_handle_checks_matrix() {
        let tcp_only = crate::types::TransportCaps::default();
        assert!(tcp_only.can_handle(false, true, false));
        assert!(!tcp_only.can_handle(true, true, false));
        assert!(!tcp_only.can_handle(false, false, true));
    }

    #[test]
    fn parse_dns_addr_supports_bare_ip_and_port() {
        assert_eq!(
            socket_protect::parse_dns_server_addr("223.5.5.5").unwrap().port(),
            53
        );
        assert_eq!(
            socket_protect::parse_dns_server_addr("1.1.1.1:5353").unwrap().port(),
            5353
        );
    }

    #[test]
    fn local_proxy_config_respects_allow_lan_flag() {
        let local_only = local_proxy::LocalProxyConfig {
            listen_addr: "127.0.0.1:7890".parse().unwrap(),
            allow_lan: false,
            auth: None,
        };
        assert_eq!(
            local_only.effective_bind_addr(),
            "127.0.0.1:7890".parse().unwrap()
        );
        let lan = local_proxy::LocalProxyConfig {
            allow_lan: true,
            ..local_only
        };
        assert_eq!(lan.effective_bind_addr(), "0.0.0.0:7890".parse().unwrap());
    }

    #[test]
    fn smart_route_forbid_direct_udp_enforced() {
        let sel = SmartPathSelector::new(HysteresisConfig::default());
        let mut policy = topology::AdminTransitPolicy::default();
        policy.forbid_direct_udp = true;
        let topo = topology::VpnTopologySnapshot {
            tenant_id: String::new(),
            visible_exits: vec![topology::VpnExitNodeInfo {
                node_id: "exit-1".into(),
                name: "Exit 1".into(),
                overlay_ip: "100.64.0.2".into(),
                flow_port: 18443,
                region_code: "US".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(30),
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: policy,
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x11; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        sel.update_topology(topo);
        assert!(sel.evaluate_and_select("exit-1", false, false, Instant::now()).is_some());
        assert!(sel.evaluate_and_select("exit-1", true, false, Instant::now()).is_none());
    }

    #[test]
    fn region_group_names_cover_common_exit_regions() {
        assert_eq!(topology::region_group_name("HK", None), "🇭🇰 香港");
        assert_eq!(topology::region_group_name("JP", None), "🇯🇵 日本");
        assert_eq!(topology::region_group_name("SG", None), "🇸🇬 新加坡");
        assert_eq!(topology::region_group_name("US", None), "🇺🇸 美国");
    }
}
