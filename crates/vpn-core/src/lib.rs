//! `meshharbor-vpn-core` — Shared Pure-Rust Smart Mesh VPN, Rule Engine,
//! Fake-IP, `MHVF1` Flow Protocol, Smart Multi-Hop Router, Local Proxy, and
//! Multi-Protocol Ingress Server Engine.
//!
//! **Strictly WebRTC-free** across all feature combinations so iOS NetworkExtension
//! (`<50 MiB` Jetsam ceiling) and OpenWrt routers stay tiny, fast, and predictable.

pub mod dns;
pub mod fake_ip;
pub mod flow_proto;
pub mod game_fec;
pub mod game_session;
pub mod geoip_cn;
pub mod geosite;
#[cfg(feature = "ingress-servers")]
pub mod ingress;
#[cfg(feature = "local-proxy")]
pub mod local_proxy;
pub mod outbounds;
pub mod policy_group;
pub mod protocol_selector;
pub mod quota;
pub mod router_lan_policy;
pub mod rules;
#[cfg(feature = "smart-route")]
pub mod smart_route;
pub mod sniffer;
pub mod socket_protect;
pub mod subscription;
#[cfg(feature = "templates")]
pub mod templates;
pub mod topology;
pub mod tun_loop;
pub mod types;
pub mod wol;

#[cfg(feature = "templates")]
use std::collections::HashMap;
#[cfg(feature = "local-proxy")]
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use policy_group::OutboundLatency;
pub use quota::{NodeCarrierMeter, NodeCarrierQuotaConfig};
#[cfg(feature = "smart-route")]
pub use smart_route::{FlowLoadLease, TrafficClass};
pub use topology::{CarrierBillingMode, NodeScheduleHint, TrafficPolicy};
pub use types::{
    AsyncStream, BufferPool, ConditionalUnixMarkBinder, EngineStatusSnapshot, EntryLoadSummary,
    ExitNodeCandidate, FabricHardExhaustedError, FabricTransitDialer, Ipv6Policy, MemoryProfile,
    MeshFlowClientAuth, NoopProtector, NoopSocketBinder, OutboundStream, OverlayBridge,
    OverlayTcpDialer, RouteMode, SelectedPathSummary, SharedOverlayBridge, SharedSocketBinder,
    SharedSocketProtector, SocketBinder, SocketProtector, TargetAddr, TransportCaps,
    UnixMarkBinder, VpnStartConfig, WindowsInterfaceBinder, binder_from_protector,
    is_mesh_overlay_ip, probe_so_mark_supported,
};

use crate::dns::{RoutingSnapshot, SplitDnsEngine};
use crate::fake_ip::FakeIpPool;
use crate::policy_group::PolicyGroupManager;
use crate::rules::{RuleEngine, SafetyBypassSet};
use crate::subscription::CompiledProfile;
use crate::tun_loop::{
    PacketWriteCallback, TunLoopDeps, TunLoopHandle, TunStats, start_packet_bridge_loop,
    start_raw_fd_loop,
};

struct VpnRuntimeState {
    cfg: VpnStartConfig,
    low_power: bool,
    safety_bypasses: SafetyBypassSet,
    profile_rules: Vec<String>,
    profile_outbounds_fp: [u8; 32],
    effective_routing_fp: Option<[u8; 32]>,
    current_rules: Arc<RuleEngine>,
    purged: bool,
}

/// Top-level shared Smart Mesh VPN & Split-Routing Engine used across
/// iOS, Android, Desktop, Daemon, and OpenWrt Router targets.
pub struct VpnEngine {
    memory_profile: MemoryProfile,
    overlay: SharedOverlayBridge,
    fake_ip: Arc<FakeIpPool>,
    policy_groups: Arc<PolicyGroupManager>,
    dns: Arc<SplitDnsEngine>,
    runtime_cfg: Arc<RwLock<Arc<RoutingSnapshot>>>,
    route_generation: Arc<AtomicU64>,
    stats: Arc<TunStats>,
    /// Short writer lock serializing all config mutations + `RoutingSnapshot` publications
    /// so concurrent `rebind_network` / probes can NEVER overwrite a newer `set_route_mode` (P1-10).
    publish_lock: SyncMutex<()>,
    state: RwLock<VpnRuntimeState>,
    active_tun: tokio::sync::Mutex<Option<TunLoopHandle>>,
    #[cfg(feature = "local-proxy")]
    active_local_proxy:
        tokio::sync::Mutex<Option<(local_proxy::LocalProxyConfig, local_proxy::LocalServerHandle)>>,
    #[cfg(feature = "local-proxy")]
    active_local_dns: tokio::sync::Mutex<Option<(SocketAddr, local_proxy::LocalDnsHandle)>>,
    /// Lock-free mirror of the active TUN ingress sender for non-blocking `push_tun_packet`.
    ingress_mirror: RwLock<Option<tokio::sync::mpsc::Sender<Vec<u8>>>>,
    wake_mirror: RwLock<Option<Arc<tokio::sync::Notify>>>,
    pool_mirror: RwLock<Option<Arc<BufferPool>>>,
}

impl VpnEngine {
    /// Construct a new [`VpnEngine`] using a platform-neutral [`SharedSocketBinder`].
    pub fn new(
        memory_profile: MemoryProfile,
        overlay: SharedOverlayBridge,
        binder: SharedSocketBinder,
    ) -> Arc<Self> {
        let default_cfg = VpnStartConfig::default();
        let fake_ip = FakeIpPool::new(memory_profile.fake_ip_capacity());
        let policy_groups = PolicyGroupManager::new(
            Arc::clone(&overlay),
            Arc::clone(&binder),
            memory_profile,
            default_cfg.domestic_dns.clone(),
            default_cfg.remote_dns.clone(),
        );
        let rules = Arc::new(RuleEngine::build(
            default_cfg.route_mode,
            default_cfg.active_group.clone(),
            default_cfg.enable_adblock,
            &default_cfg.custom_rules,
            &[],
        ));
        let (direct_target_names, reject_target_names) =
            policy_groups.direct_and_reject_group_names();
        let initial_rules = Arc::clone(&rules);
        let initial_snapshot = Arc::new(RoutingSnapshot {
            generation: 1,
            enable_fake_ip: default_cfg.enable_fake_ip,
            ipv6_policy: default_cfg.ipv6_policy,
            outbound_supports_ipv6: false,
            active_group: Arc::from(default_cfg.active_group.as_str()),
            active_outbound: default_cfg.active_outbound.as_deref().map(Arc::<str>::from),
            domestic_dns: SplitDnsEngine::parse_dns_list(&default_cfg.domestic_dns).into(),
            remote_dns: SplitDnsEngine::parse_dns_list(&default_cfg.remote_dns).into(),
            rules,
            direct_target_names: direct_target_names
                .into_iter()
                .map(Arc::<str>::from)
                .collect::<Vec<_>>()
                .into(),
            reject_target_names: reject_target_names
                .into_iter()
                .map(Arc::<str>::from)
                .collect::<Vec<_>>()
                .into(),
            low_power: false,
        });
        let runtime_cfg = Arc::new(RwLock::new(initial_snapshot));
        let dns_cache_cap = match memory_profile {
            MemoryProfile::IosExtension => 128,
            MemoryProfile::Router => 256,
            MemoryProfile::Android | MemoryProfile::Desktop => 512,
        };
        let dns = SplitDnsEngine::new_with_snapshot(
            Arc::clone(&overlay),
            Arc::clone(&binder),
            Arc::clone(&fake_ip),
            Arc::clone(&runtime_cfg),
            dns_cache_cap,
        );
        let stats = Arc::new(TunStats::default());
        stats.set_phase("idle");
        let route_generation = Arc::new(AtomicU64::new(1));

        Arc::new(Self {
            memory_profile,
            overlay,
            fake_ip,
            policy_groups,
            dns,
            runtime_cfg,
            route_generation,
            stats,
            publish_lock: SyncMutex::new(()),
            state: RwLock::new(VpnRuntimeState {
                cfg: default_cfg,
                low_power: false,
                safety_bypasses: SafetyBypassSet::default(),
                profile_rules: Vec::new(),
                profile_outbounds_fp: [0u8; 32],
                effective_routing_fp: None,
                current_rules: initial_rules,
                purged: false,
            }),
            active_tun: tokio::sync::Mutex::new(None),
            #[cfg(feature = "local-proxy")]
            active_local_proxy: tokio::sync::Mutex::new(None),
            #[cfg(feature = "local-proxy")]
            active_local_dns: tokio::sync::Mutex::new(None),
            ingress_mirror: RwLock::new(None),
            wake_mirror: RwLock::new(None),
            pool_mirror: RwLock::new(None),
        })
    }

    /// Convenience constructor for Mobile FFI/JNI callers implementing [`SocketProtector`].
    pub fn new_with_protector(
        memory_profile: MemoryProfile,
        overlay: SharedOverlayBridge,
        protector: SharedSocketProtector,
    ) -> Arc<Self> {
        Self::new(memory_profile, overlay, binder_from_protector(protector))
    }

    pub fn fake_ip(&self) -> Arc<FakeIpPool> {
        Arc::clone(&self.fake_ip)
    }

    pub fn dns(&self) -> Arc<SplitDnsEngine> {
        Arc::clone(&self.dns)
    }

    pub fn policy_groups(&self) -> Arc<PolicyGroupManager> {
        Arc::clone(&self.policy_groups)
    }

    pub fn stats(&self) -> Arc<TunStats> {
        Arc::clone(&self.stats)
    }

    /// Return the currently compiled routing rules (including safety bypasses, custom rules,
    /// and downloaded server template rules).
    pub fn active_rules(&self) -> Vec<String> {
        self.state.read().profile_rules.clone()
    }

    /// Monotonic effective route generation incremented on hot-switches (`select_group_member`)
    /// and profile/topology switches so the TUN loop resets stale proxy-bound flows cleanly
    /// without wiping `FakeIpPool`.
    pub fn route_generation(&self) -> u64 {
        self.route_generation.load(Ordering::Acquire)
    }

    #[cfg(feature = "smart-route")]
    pub fn smart_route(&self) -> Arc<smart_route::SmartPathSelector> {
        self.policy_groups.smart_route()
    }

    /// Start the VPN engine on a raw Unix TUN fd (Android `VpnService`, Linux/macOS/OpenWrt TUN).
    pub async fn start_tun_fd(
        self: &Arc<Self>,
        tun_fd: i32,
        mtu: u16,
        cfg: VpnStartConfig,
    ) -> Result<()> {
        self.apply_config_inner(cfg, true)?;
        self.stop_active_tun().await;

        let handle = start_raw_fd_loop(tun_fd, mtu, self.make_deps())?;
        self.install_tun_handle(handle).await;
        Ok(())
    }

    /// Start the VPN engine on a callback packet bridge (iOS `NEPacketTunnelFlow`).
    pub async fn start_packet_bridge(
        self: &Arc<Self>,
        mtu: u16,
        cfg: VpnStartConfig,
        write_cb: PacketWriteCallback,
    ) -> Result<()> {
        self.apply_config_inner(cfg, true)?;
        self.stop_active_tun().await;

        let handle = start_packet_bridge_loop(mtu, write_cb, self.make_deps())?;
        self.install_tun_handle(handle).await;
        Ok(())
    }

    /// Non-blocking ingress path for iOS `NEPacketTunnelFlow.readPackets`.
    /// Returns `true` if accepted into the bounded TUN queue.
    pub fn push_tun_packet(&self, packet: &[u8]) -> bool {
        if packet.is_empty() {
            return false;
        }
        let sender = self.ingress_mirror.read().clone();
        let Some(tx) = sender else {
            return false;
        };
        let pool_opt = self.pool_mirror.read().clone();
        let buf = match pool_opt.as_ref() {
            Some(pool) => pool.acquire_from_slice(packet),
            None => packet.to_vec(),
        };
        match tx.try_send(buf) {
            Ok(()) => {
                if let Some(wake) = self.wake_mirror.read().as_ref() {
                    wake.notify_one();
                }
                true
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(buf))
            | Err(tokio::sync::mpsc::error::TrySendError::Closed(buf)) => {
                if let Some(pool) = pool_opt {
                    pool.release(buf);
                }
                false
            }
        }
    }

    /// Stop the running TUN loop, local proxies, tear down cached outbound actors (P0-5),
    /// and purge idle runtime state (preserving the rotating Fake-IP cursor).
    pub async fn stop(&self) {
        self.stop_active_tun().await;
        #[cfg(feature = "local-proxy")]
        {
            self.stop_local_proxy().await;
            self.stop_local_dns().await;
        }
        self.policy_groups.shutdown_all().await;
        self.purge_idle_state();
        self.stats.connected.store(false, Ordering::SeqCst);
        self.stats.set_phase("stopped");
    }

    /// Release compiled rules, policy outbounds/groups, smart-route state, DNS state, and
    /// Fake-IP mappings (preserving the rotating Fake-IP cursor so recently issued IPs are
    /// never immediately recycled to a different domain after VPN stop/restart).
    pub fn purge_idle_state(&self) {
        let _pub_guard = self.publish_lock.lock();
        self.policy_groups.purge_idle_state();
        self.fake_ip.purge_mappings_preserving_cursor();
        self.dns.purge_idle_state();

        let empty_rules = Arc::new(RuleEngine::build(
            RouteMode::Direct,
            String::new(),
            false,
            &[],
            &[],
        ));
        {
            let mut st = self.state.write();
            st.profile_rules.clear();
            st.profile_rules.shrink_to_fit();
            st.safety_bypasses = SafetyBypassSet::default();
            st.profile_outbounds_fp = [0u8; 32];
            st.effective_routing_fp = None;
            st.current_rules = Arc::clone(&empty_rules);
            st.purged = true;
        }
        let next_gen = self.route_generation.load(Ordering::Acquire);
        *self.runtime_cfg.write() = Arc::new(RoutingSnapshot {
            generation: next_gen,
            enable_fake_ip: false,
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            outbound_supports_ipv6: false,
            active_group: Arc::from(""),
            active_outbound: None,
            domestic_dns: Arc::from([]),
            remote_dns: Arc::from([]),
            rules: empty_rules,
            direct_target_names: Arc::from([]),
            reject_target_names: Arc::from([]),
            low_power: false,
        });
    }

    /// Narrow in-place route-mode switch (`rule` / `global` / `direct`) that preserves
    /// loaded external subscriptions, policy groups, selections, and `FakeIpPool` mappings.
    ///
    /// Bumps `route_generation` and wakes the TUN loop only when the mode actually changes.
    pub fn set_route_mode(&self, route_mode: RouteMode) -> Result<bool> {
        let changed = {
            let _pub_guard = self.publish_lock.lock();
            let mut st = self.state.write();
            if st.cfg.route_mode == route_mode {
                false
            } else {
                st.cfg.route_mode = route_mode;
                let new_rules = Arc::new(RuleEngine::build_with_safety(
                    st.cfg.route_mode,
                    st.cfg.active_group.clone(),
                    st.cfg.enable_adblock,
                    st.safety_bypasses.clone(),
                    &st.cfg.custom_rules,
                    &st.profile_rules,
                ));
                let new_fp = self.compute_effective_routing_fingerprint(
                    &st.cfg,
                    &st.profile_rules,
                    st.profile_outbounds_fp,
                    &st.safety_bypasses,
                );
                st.effective_routing_fp = Some(new_fp);
                st.current_rules = new_rules;
                let was_purged = st.purged;
                drop(st);
                if !was_purged {
                    self.publish_routing_snapshot_locked(&_pub_guard, true);
                }
                self.route_generation.fetch_add(1, Ordering::SeqCst);
                true
            }
        };
        if changed {
            if let Some(wake) = self.wake_mirror.read().as_ref() {
                wake.notify_one();
            }
        }
        Ok(changed)
    }

    /// Rebind outbound sockets cleanly across Wi-Fi <-> cellular transitions and
    /// update `low_power` mode.
    pub async fn rebind_network(&self, low_power: bool) {
        self.policy_groups.rebind_all(low_power).await;
        self.policy_groups.sync_mesh_exit_nodes();
        self.dns.bump_network_generation();
        {
            let _pub_guard = self.publish_lock.lock();
            let purged = {
                let mut st = self.state.write();
                st.low_power = low_power;
                st.purged
            };
            if !purged {
                self.publish_routing_snapshot_locked(&_pub_guard, false);
            }
        }
        if let Some(wake) = self.wake_mirror.read().as_ref() {
            wake.notify_one();
        }
    }

    /// Hot-reload routing rules, DNS, Fake-IP settings, and compiled subscription profile.
    pub async fn update_config(&self, cfg: VpnStartConfig) -> Result<()> {
        let invalidate_fake_ip = !cfg.enable_fake_ip;
        self.apply_config_inner(cfg, invalidate_fake_ip)?;
        if let Some(wake) = self.wake_mirror.read().as_ref() {
            wake.notify_one();
        }
        Ok(())
    }

    /// Compile and hot-apply a zero-subscription native template profile directly from
    /// a [`topology::VpnTopologySnapshot`] (without intermediate JSON serialization — P0-5),
    /// simultaneously updating `SmartPathSelector`, `PolicyGroupManager`, `RuleEngine`
    /// (with non-overridable safety bypasses), and `SplitDnsEngine`!
    #[cfg(feature = "templates")]
    pub async fn apply_topology_snapshot(
        &self,
        topology: topology::VpnTopologySnapshot,
        selections: &HashMap<String, String>,
        custom_rules: &[String],
        preset: templates::TemplatePreset,
    ) -> Result<()> {
        self.apply_topology_with_template(topology, None, selections, custom_rules, preset)
            .await
    }

    /// Compile and hot-apply a server-downloaded [`templates::VpnTemplatePayload`]
    /// (falling back cleanly to the built-in zero-service-group `none` template when
    /// `preset == TemplatePreset::None` or `template.is_none()`).
    #[cfg(feature = "templates")]
    pub async fn apply_topology_with_template(
        &self,
        topology: topology::VpnTopologySnapshot,
        template: Option<&templates::VpnTemplatePayload>,
        selections: &HashMap<String, String>,
        custom_rules: &[String],
        preset: templates::TemplatePreset,
    ) -> Result<()> {
        let base_cfg = self.state.read().cfg.clone();
        self.apply_topology_with_base_config(
            base_cfg,
            topology,
            template,
            selections,
            custom_rules,
            preset,
        )
        .await
    }

    /// Single-pass atomic apply of base routing settings (`route_mode`, `ipv6_policy`,
    /// `enable_adblock`, DNS servers, etc.) together with a native [`topology::VpnTopologySnapshot`]
    /// and optional server template — eliminating redundant double-compiles and spurious
    /// `FakeIpPool` resets!
    #[cfg(feature = "templates")]
    pub async fn apply_topology_with_base_config(
        &self,
        mut base_cfg: VpnStartConfig,
        topology: topology::VpnTopologySnapshot,
        template: Option<&templates::VpnTemplatePayload>,
        selections: &HashMap<String, String>,
        custom_rules: &[String],
        preset: templates::TemplatePreset,
    ) -> Result<()> {
        let profile = match (preset, template) {
            (templates::TemplatePreset::None, _) | (_, None) => {
                templates::compile_native_profile(&topology, selections, custom_rules, preset)
            }
            (_, Some(tpl)) => {
                templates::compile_dynamic_template(&topology, tpl, selections, custom_rules)
            }
        };

        let mut transport_ips = Vec::new();
        for raw in &topology.transport_bypass_ips {
            if let Ok(ip) = raw.trim().parse() {
                transport_ips.push(ip);
            }
        }
        for entry in &topology.granted_entries {
            for ep in &entry.endpoints {
                if let Ok(ip) = ep.host.trim().parse() {
                    transport_ips.push(ip);
                }
            }
        }
        for exit in &topology.visible_exits {
            for ep in &exit.direct_endpoints {
                if let Ok(ip) = ep.host.trim().parse() {
                    transport_ips.push(ip);
                }
            }
        }
        let safety = SafetyBypassSet {
            domains: topology.control_plane_hosts.clone(),
            ips: transport_ips,
            cidrs: Vec::new(),
        };

        #[cfg(feature = "smart-route")]
        self.policy_groups.update_topology(topology);

        // P1-19: Preserve an explicitly activated, still-valid top-level group
        // (including `MeshHarbor Exit` while it has approved exits and its
        // selected member remains valid, or any group present in the compiled
        // profile); otherwise default to `GROUP_NODE_SELECT`.
        let approved_exits = self.overlay.list_approved_exit_nodes();
        let explicit_mesh_sel = selections
            .get(crate::subscription::MESHHARBOR_EXIT_GROUP)
            .map(String::as_str);
        let prev_mesh_sel = self
            .policy_groups
            .selected_member(crate::subscription::MESHHARBOR_EXIT_GROUP);
        let mesh_exit_valid = base_cfg.active_group == crate::subscription::MESHHARBOR_EXIT_GROUP
            && !approved_exits.is_empty()
            && explicit_mesh_sel
                .or(prev_mesh_sel.as_deref())
                .is_none_or(|sel| {
                    approved_exits
                        .iter()
                        .any(|e| e.name == sel || e.node_id == sel)
                });
        let keep_existing_group = !base_cfg.active_group.is_empty()
            && (mesh_exit_valid || profile.groups.iter().any(|g| g.name == base_cfg.active_group));
        if !keep_existing_group {
            base_cfg.active_group = templates::GROUP_NODE_SELECT.to_string();
        }
        base_cfg.active_outbound = None;
        base_cfg.custom_rules = custom_rules.to_vec();
        base_cfg.compiled_profile_json = None;

        let changed = self.apply_compiled_profile_with_mesh_exit_selection(
            base_cfg,
            &profile,
            safety,
            false,
            explicit_mesh_sel,
        )?;
        if changed {
            if let Some(wake) = self.wake_mirror.read().as_ref() {
                wake.notify_one();
            }
        }
        Ok(())
    }

    /// Manually switch a member inside a `Select` policy group, optionally activating
    /// `group_name` as the top-level active routing group (used when switching between
    /// top-level groups in Global mode).
    ///
    /// Returns `Ok(true)` iff the effective selected member, active group, or resolved
    /// routing target actually changed. Clearing a redundant `active_outbound` override
    /// that already resolves to the same effective target does NOT bump `route_generation`
    /// or reset live flows.
    pub fn select_group_member_with_activation(
        &self,
        group_name: &str,
        member: &str,
        activate_group: bool,
    ) -> Result<bool> {
        let changed = {
            let _pub_guard = self.publish_lock.lock();
            let (prev_group, prev_outbound) = {
                let st = self.state.read();
                (st.cfg.active_group.clone(), st.cfg.active_outbound.clone())
            };
            let prev_effective_target = self
                .policy_groups
                .resolved_effective_target(&prev_group, prev_outbound.as_deref());

            let member_changed = self
                .policy_groups
                .select_member_changed(group_name, member)?;

            let mut group_changed = false;
            let mut had_outbound_override = false;
            if activate_group {
                let mut st = self.state.write();
                if st.cfg.active_group != group_name || st.cfg.active_outbound.is_some() {
                    group_changed = st.cfg.active_group != group_name;
                    had_outbound_override = st.cfg.active_outbound.is_some();
                    st.cfg.active_group = group_name.to_string();
                    st.cfg.active_outbound = None;
                    if group_changed {
                        st.current_rules = Arc::new(RuleEngine::build_with_safety(
                            st.cfg.route_mode,
                            st.cfg.active_group.clone(),
                            st.cfg.enable_adblock,
                            st.safety_bypasses.clone(),
                            &st.cfg.custom_rules,
                            &st.profile_rules,
                        ));
                    }
                }
            }

            let effective_outbound_changed = if had_outbound_override && !group_changed {
                let after_effective_target = self
                    .policy_groups
                    .resolved_effective_target(group_name, None);
                prev_effective_target.is_none() || prev_effective_target != after_effective_target
            } else {
                false
            };

            let changed = member_changed || group_changed || effective_outbound_changed;
            if changed || had_outbound_override {
                let mut st = self.state.write();
                let new_fp = self.compute_effective_routing_fingerprint(
                    &st.cfg,
                    &st.profile_rules,
                    st.profile_outbounds_fp,
                    &st.safety_bypasses,
                );
                st.effective_routing_fp = Some(new_fp);
                let purged = st.purged;
                drop(st);
                if !purged {
                    self.publish_routing_snapshot_locked(&_pub_guard, changed);
                }
            }
            if changed {
                // SeqCst forms the Dekker fence paired with `tun_loop` flow classification.
                self.route_generation.fetch_add(1, Ordering::SeqCst);
            }
            changed
        };
        if changed {
            if let Some(wake) = self.wake_mirror.read().as_ref() {
                wake.notify_one();
            }
        }
        Ok(changed)
    }

    /// Manually switch a member inside a `Select` policy group, bumping `route_generation`,
    /// refreshing Split-DNS dynamic state, and waking TUN ONLY when the selection actually changes
    /// (preserving `FakeIpPool`, direct flows, and control-plane flows).
    pub fn select_group_member(&self, group_name: &str, member: &str) -> Result<()> {
        self.select_group_member_with_activation(group_name, member, false)
            .map(|_| ())
    }

    /// Start the single-port Mixed HTTP CONNECT + SOCKS5 local proxy sharing this engine's
    /// live RuleEngine, Fake-IP pool, and PolicyGroupManager.
    ///
    /// Reuses an unchanged running listener so routine config refreshes do NOT disconnect
    /// established proxy sessions (P1-4).
    #[cfg(feature = "local-proxy")]
    pub async fn start_local_proxy(&self, cfg: local_proxy::LocalProxyConfig) -> Result<SocketAddr> {
        let mut active = self.active_local_proxy.lock().await;
        if let Some((existing_cfg, handle)) = active.as_ref() {
            if existing_cfg.effective_bind_addr() == cfg.effective_bind_addr()
                && existing_cfg.auth == cfg.auth
                && !handle.is_finished()
            {
                return Ok(handle.local_addr);
            }
        }
        if let Some((_, prev)) = active.take() {
            prev.stop_and_wait().await;
        }
        let handle = local_proxy::MixedProxyServer::start(cfg.clone(), self.local_proxy_deps()).await?;
        let addr = handle.local_addr;
        *active = Some((cfg, handle));
        Ok(addr)
    }

    #[cfg(feature = "local-proxy")]
    pub async fn stop_local_proxy(&self) {
        if let Some((_, h)) = self.active_local_proxy.lock().await.take() {
            h.stop_and_wait().await;
        }
    }

    /// Start the local UDP + RFC 1035 TCP Fake-IP DNS server (e.g. `127.0.0.1:1053`
    /// for OpenWrt `dnsmasq` coexistence). Returns `(udp_addr, tcp_addr)`.
    ///
    /// Reuses an unchanged running listener so routine reloads do NOT drop in-flight DNS.
    #[cfg(feature = "local-proxy")]
    pub async fn start_local_dns(&self, bind_addr: SocketAddr) -> Result<(SocketAddr, SocketAddr)> {
        let mut active = self.active_local_dns.lock().await;
        if let Some((existing_bind, handle)) = active.as_ref() {
            if *existing_bind == bind_addr && !handle.is_finished() {
                return Ok((handle.udp_addr, handle.tcp_addr));
            }
        }
        if let Some((_, prev)) = active.take() {
            prev.stop_and_wait().await;
        }
        let handle = local_proxy::LocalDnsServer::start(bind_addr, Arc::clone(&self.dns)).await?;
        let addrs = (handle.udp_addr, handle.tcp_addr);
        *active = Some((bind_addr, handle));
        Ok(addrs)
    }

    #[cfg(feature = "local-proxy")]
    pub async fn stop_local_dns(&self) {
        if let Some((_, h)) = self.active_local_dns.lock().await.take() {
            h.stop_and_wait().await;
        }
    }

    #[cfg(feature = "local-proxy")]
    pub fn local_proxy_deps(&self) -> local_proxy::LocalProxyDeps {
        local_proxy::LocalProxyDeps {
            fake_ip: Arc::clone(&self.fake_ip),
            policy_groups: Arc::clone(&self.policy_groups),
            runtime_cfg: Arc::clone(&self.runtime_cfg),
            stats: Arc::clone(&self.stats),
        }
    }

    /// Parse Clash/Mihomo YAML (when `subscriptions` feature is enabled), Shadowrocket/V2RayN
    /// URI lists, or pre-compiled JSON into a compact, versioned `CompiledProfile` JSON snapshot.
    pub fn parse_and_compile_subscription(input: &str) -> Result<String> {
        subscription::parse_and_compile_to_json(input)
    }

    /// Probe latency (`HEAD /generate_204` with `unified-delay: true`) with bounded concurrency
    /// for every member of `group_name`.
    pub async fn probe_group_latencies(&self, group_name: &str) -> Result<Vec<OutboundLatency>> {
        let epoch_before = self.policy_groups.profile_epoch();
        let res = self.policy_groups.probe_group_latencies(group_name).await;
        if res.is_ok() {
            let _pub_guard = self.publish_lock.lock();
            // Refresh cached IPv6 capability & group target lists ONLY if profile did not change
            // or purge while the probe was in flight (P1-10 + P1-11).
            if !self.state.read().purged && self.policy_groups.profile_epoch() == epoch_before {
                self.publish_routing_snapshot_locked(&_pub_guard, false);
            }
        }
        res
    }

    /// Probe latency (`HEAD /generate_204` with `unified-delay: true`) for ONLY a single
    /// requested member inside `group_name` (matching exact name or stripped `📍 ` prefix)
    /// without calling monolithic `probe_group_latencies` or holding a group-wide single-flight lock.
    pub async fn probe_single_member(
        &self,
        group_name: &str,
        member_name: &str,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Result<OutboundLatency> {
        let epoch_before = self.policy_groups.profile_epoch();
        let res = self
            .policy_groups
            .probe_single_member(group_name, member_name, url, timeout_ms)
            .await;
        if res.is_ok() {
            let _pub_guard = self.publish_lock.lock();
            if !self.state.read().purged && self.policy_groups.profile_epoch() == epoch_before {
                self.publish_routing_snapshot_locked(&_pub_guard, false);
            }
        }
        res
    }

    /// Return live traffic, routing, and Smart Multi-Hop path status snapshot for UI/CLI.
    pub fn status_snapshot(&self) -> EngineStatusSnapshot {
        let st = self.state.read();
        let route_mode = match st.cfg.route_mode {
            RouteMode::Rule => "rule",
            RouteMode::Global => "global",
            RouteMode::Direct => "direct",
        };
        let active_exit_or_proxy = self
            .policy_groups
            .active_display_name(&st.cfg.active_group, st.cfg.active_outbound.as_deref());
        let active_path = self
            .policy_groups
            .active_path_summary(&st.cfg.active_group, st.cfg.active_outbound.as_deref());
        let exits = self.overlay.list_approved_exit_nodes();
        let online_exits = exits.iter().filter(|e| e.online).count();

        EngineStatusSnapshot {
            connected: self.stats.connected.load(Ordering::Relaxed),
            phase: self.stats.phase.read().clone(),
            self_overlay_ip: None,
            route_mode: route_mode.to_string(),
            active_exit_or_proxy,
            tx_bytes: self.stats.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.stats.rx_bytes.load(Ordering::Relaxed),
            tx_bps: self.stats.tx_bps.load(Ordering::Relaxed),
            rx_bps: self.stats.rx_bps.load(Ordering::Relaxed),
            active_tcp_flows: self
                .stats
                .active_tcp_flows
                .load(Ordering::Relaxed)
                .saturating_add(self.stats.proxy_tcp_flows.load(Ordering::Relaxed)),
            active_udp_flows: self
                .stats
                .active_udp_flows
                .load(Ordering::Relaxed)
                .saturating_add(self.stats.proxy_udp_flows.load(Ordering::Relaxed)),
            mesh_peers_online: online_exits,
            derp_connected: false,
            last_error: self.stats.last_error.read().clone(),
            active_path,
        }
    }

    /// Return structured JSON listing all policy groups, outbounds (`TransportCaps`),
    /// approved MeshHarbor Exit Nodes, and Smart Multi-Hop selected paths.
    pub fn list_groups_and_outbounds(&self) -> Value {
        self.policy_groups.list_groups_and_outbounds()
    }

    fn make_deps(&self) -> TunLoopDeps {
        TunLoopDeps {
            memory_profile: self.memory_profile,
            overlay: Arc::clone(&self.overlay),
            fake_ip: Arc::clone(&self.fake_ip),
            dns: Arc::clone(&self.dns),
            policy_groups: Arc::clone(&self.policy_groups),
            runtime_cfg: Arc::clone(&self.runtime_cfg),
            route_generation: Arc::clone(&self.route_generation),
            stats: Arc::clone(&self.stats),
        }
    }

    fn apply_config_inner(&self, mut cfg: VpnStartConfig, reset_fake_ip: bool) -> Result<()> {
        let profile = match cfg.compiled_profile_json.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => subscription::parse_and_compile(raw)?,
            _ => CompiledProfile::default(),
        };
        // P0-5: Release raw profile JSON string after compiling so iOS Jetsam doesn't retain it!
        cfg.compiled_profile_json = None;
        let _ = self.apply_compiled_profile(cfg, &profile, SafetyBypassSet::default(), reset_fake_ip)?;
        Ok(())
    }

    fn compute_profile_outbounds_fingerprint(profile: &CompiledProfile) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"mh-profile-outbounds-v1\0");
        if let Ok(bytes) = serde_json::to_vec(&profile.outbounds) {
            h.update(&bytes);
        }
        h.finalize().into()
    }

    fn compute_effective_routing_fingerprint(
        &self,
        cfg: &VpnStartConfig,
        profile_rules: &[String],
        profile_outbounds_fp: [u8; 32],
        safety: &SafetyBypassSet,
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"mh-effective-routing-v1\0");
        h.update([match cfg.route_mode {
            RouteMode::Rule => 1,
            RouteMode::Global => 2,
            RouteMode::Direct => 3,
        }]);
        h.update([match cfg.ipv6_policy {
            Ipv6Policy::BlockOnV4Only => 1,
            Ipv6Policy::AllowDirect => 2,
            Ipv6Policy::Proxy => 3,
        }]);
        h.update([u8::from(cfg.enable_fake_ip), u8::from(cfg.enable_adblock)]);
        h.update(cfg.active_group.as_bytes());
        h.update(b"\0");
        if let Some(ref ob) = cfg.active_outbound {
            h.update(ob.as_bytes());
        }
        h.update(b"\0");
        for r in &cfg.custom_rules {
            h.update(r.as_bytes());
            h.update(b"\0");
        }
        for d in &cfg.domestic_dns {
            h.update(d.as_bytes());
            h.update(b"\0");
        }
        for d in &cfg.remote_dns {
            h.update(d.as_bytes());
            h.update(b"\0");
        }
        for r in profile_rules {
            h.update(r.as_bytes());
            h.update(b"\0");
        }
        h.update(profile_outbounds_fp);
        for d in &safety.domains {
            h.update(d.as_bytes());
            h.update(b"\0");
        }
        for ip in &safety.ips {
            h.update(ip.to_string().as_bytes());
            h.update(b"\0");
        }
        for cidr in &safety.cidrs {
            h.update(cidr.to_string().as_bytes());
            h.update(b"\0");
        }
        for (gname, sel, proxies) in self.policy_groups.routing_selections_snapshot() {
            h.update(gname.as_bytes());
            h.update(b"\0");
            if let Some(s) = sel {
                h.update(s.as_bytes());
            }
            h.update(b"\0");
            for p in proxies.iter() {
                h.update(p.as_bytes());
                h.update(b"\0");
            }
        }
        #[cfg(feature = "smart-route")]
        {
            h.update(self.policy_groups.smart_route().effective_routing_fingerprint());
        }
        h.finalize().into()
    }

    fn apply_compiled_profile(
        &self,
        cfg: VpnStartConfig,
        profile: &CompiledProfile,
        safety: SafetyBypassSet,
        reset_fake_ip: bool,
    ) -> Result<bool> {
        self.apply_compiled_profile_with_mesh_exit_selection(cfg, profile, safety, reset_fake_ip, None)
    }

    fn apply_compiled_profile_with_mesh_exit_selection(
        &self,
        cfg: VpnStartConfig,
        profile: &CompiledProfile,
        safety: SafetyBypassSet,
        reset_fake_ip: bool,
        mesh_exit_selection: Option<&str>,
    ) -> Result<bool> {
        let _pub_guard = self.publish_lock.lock();
        let prev_fp = self.state.read().effective_routing_fp;
        self.policy_groups
            .update_dns(cfg.domestic_dns.clone(), cfg.remote_dns.clone());
        self.policy_groups.load_profile(
            profile,
            Some(&cfg.active_group),
            cfg.active_outbound.as_deref(),
        );
        if let Some(sel) = mesh_exit_selection {
            let _ = self
                .policy_groups
                .select_member(crate::subscription::MESHHARBOR_EXIT_GROUP, sel);
        }

        let rules = Arc::new(RuleEngine::build_with_safety(
            cfg.route_mode,
            cfg.active_group.clone(),
            cfg.enable_adblock,
            safety.clone(),
            &cfg.custom_rules,
            &profile.rules,
        ));

        if reset_fake_ip {
            // P1-8: Preserve the rotating Fake-IP cursor on start/restart/reload so
            // `next_cursor` NEVER rewinds to `FAKE_IP_START` across OFF -> ON toggles!
            self.fake_ip.purge_mappings_preserving_cursor();
        }

        let outbounds_fp = Self::compute_profile_outbounds_fingerprint(profile);
        let new_fp = self.compute_effective_routing_fingerprint(
            &cfg,
            &profile.rules,
            outbounds_fp,
            &safety,
        );
        let changed = reset_fake_ip || prev_fp != Some(new_fp);

        {
            let mut st = self.state.write();
            st.cfg = cfg;
            st.safety_bypasses = safety;
            st.profile_rules = profile.rules.clone();
            st.profile_outbounds_fp = outbounds_fp;
            st.effective_routing_fp = Some(new_fp);
            st.current_rules = rules;
            st.purged = false;
        }
        self.publish_routing_snapshot_locked(&_pub_guard, changed || reset_fake_ip);
        if changed {
            self.route_generation.fetch_add(1, Ordering::SeqCst);
        }
        self.stats.set_error(None);
        Ok(changed)
    }

    /// Atomically build and publish a coherent `Arc<RoutingSnapshot>` shared across
    /// `tun_loop`, `local_proxy`, and `SplitDnsEngine` while holding `self.publish_lock`
    /// so concurrent writers (`set_route_mode`, `rebind_network`, probes, profile reloads)
    /// can NEVER overwrite a newer snapshot with stale state (P1-10).
    fn publish_routing_snapshot_locked(
        &self,
        _pub_guard: &parking_lot::MutexGuard<'_, ()>,
        flush_dns_cache: bool,
    ) {
        let (cfg, low_power, rules) = {
            let st = self.state.read();
            (st.cfg.clone(), st.low_power, Arc::clone(&st.current_rules))
        };
        let outbound_supports_ipv6 = self
            .policy_groups
            .active_supports_ipv6(&cfg.active_group, cfg.active_outbound.as_deref());
        let (direct_target_names, reject_target_names) =
            self.policy_groups.direct_and_reject_group_names();
        let next_gen = self.runtime_cfg.read().generation.wrapping_add(1).max(1);

        let snap = Arc::new(RoutingSnapshot {
            generation: next_gen,
            enable_fake_ip: cfg.enable_fake_ip,
            ipv6_policy: cfg.ipv6_policy,
            outbound_supports_ipv6,
            active_group: Arc::from(cfg.active_group.as_str()),
            active_outbound: cfg.active_outbound.as_deref().map(Arc::<str>::from),
            domestic_dns: SplitDnsEngine::parse_dns_list(&cfg.domestic_dns).into(),
            remote_dns: SplitDnsEngine::parse_dns_list(&cfg.remote_dns).into(),
            rules,
            direct_target_names: direct_target_names
                .into_iter()
                .map(Arc::<str>::from)
                .collect::<Vec<_>>()
                .into(),
            reject_target_names: reject_target_names
                .into_iter()
                .map(Arc::<str>::from)
                .collect::<Vec<_>>()
                .into(),
            low_power,
        });
        *self.runtime_cfg.write() = snap;
        if flush_dns_cache {
            self.dns.flush_cache();
        }
    }

    async fn install_tun_handle(&self, handle: TunLoopHandle) {
        let mut active = self.active_tun.lock().await;
        *self.ingress_mirror.write() = Some(handle.ingress_sender());
        *self.wake_mirror.write() = Some(handle.wake_notify());
        *self.pool_mirror.write() = Some(handle.buffer_pool());
        *active = Some(handle);
    }

    async fn stop_active_tun(&self) {
        *self.ingress_mirror.write() = None;
        *self.wake_mirror.write() = None;
        *self.pool_mirror.write() = None;
        let prev = self.active_tun.lock().await.take();
        if let Some(h) = prev {
            h.stop().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "client-outbounds", feature = "subscriptions"))]
    use crate::dns::{QTYPE_A, build_dns_query, parse_dns_response_ips};
    #[cfg(all(feature = "client-outbounds", feature = "subscriptions"))]
    use crate::fake_ip::{VIRTUAL_DNS_IPV4, is_fake_ip_v4};
    #[cfg(not(all(feature = "client-outbounds", feature = "subscriptions")))]
    use crate::fake_ip::is_fake_ip_v4;
    #[cfg(all(feature = "client-outbounds", feature = "subscriptions"))]
    use crate::tun_loop::build_udp_ip_packet;
    use std::net::{IpAddr, Ipv4Addr};
    #[cfg(all(feature = "client-outbounds", feature = "subscriptions"))]
    use std::time::Duration;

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

    #[cfg(all(feature = "client-outbounds", feature = "subscriptions"))]
    #[tokio::test]
    async fn vpn_engine_end_to_end_packet_bridge_and_lifecycle() {
        let engine = VpnEngine::new_with_protector(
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

    #[cfg(all(feature = "templates", feature = "smart-route"))]
    #[tokio::test]
    async fn vpn_engine_apply_topology_snapshot_exposes_active_path_summary() {
        let engine = VpnEngine::new(
            MemoryProfile::Router,
            Arc::new(DummyOverlay),
            Arc::new(NoopSocketBinder),
        );

        let topo = topology::VpnTopologySnapshot {
            tenant_id: "t-lib".into(),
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
            user_vpn_token: [0x11u8; 32],
            credential_rev: 3,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };

        engine
            .apply_topology_snapshot(topo, &HashMap::new(), &[], templates::TemplatePreset::Xboard)
            .await
            .unwrap();

        let snap = engine.status_snapshot();
        let active_path = snap
            .active_path
            .expect("active_path summary should be populated from SmartPathSelector");
        assert_eq!(active_path.exit_id, "exit-sg");
        assert_eq!(active_path.protocol, "mhvf1");
        assert_eq!(active_path.mode, "direct");
    }

    #[cfg(all(feature = "templates", feature = "smart-route"))]
    #[tokio::test]
    async fn select_group_member_bumps_route_generation_validates_strictly_and_preserves_fake_ip() {
        let engine = VpnEngine::new(
            MemoryProfile::Android,
            Arc::new(DummyOverlay),
            Arc::new(NoopSocketBinder),
        );

        let topo = topology::VpnTopologySnapshot {
            tenant_id: "t-hotswitch".into(),
            visible_exits: vec![
                topology::VpnExitNodeInfo {
                    node_id: "exit-hk".into(),
                    name: "HK Exit".into(),
                    overlay_ip: "100.64.0.2".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: None,
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                topology::VpnExitNodeInfo {
                    node_id: "exit-jp".into(),
                    name: "JP Exit".into(),
                    overlay_ip: "100.64.0.3".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: None,
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: topology::AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x11u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };

        engine
            .apply_topology_snapshot(topo, &HashMap::new(), &[], templates::TemplatePreset::Xboard)
            .await
            .unwrap();

        // Populate FakeIpPool before switching exits.
        let fake_ip = engine.fake_ip().allocate("hot-switch-preserved.example").unwrap();
        assert_eq!(
            engine.fake_ip().lookup(fake_ip).as_deref(),
            Some("hot-switch-preserved.example")
        );

        let gen_before = engine.route_generation();

        // Reject non-offered member in group (strict validation!)
        assert!(
            engine
                .select_group_member(templates::GROUP_NODE_SELECT, "non-existent-outbound")
                .is_err()
        );
        assert_eq!(engine.route_generation(), gen_before);

        // Accept canonical exit alias (`exit-jp` -> `📍 JP Exit`) inside group!
        engine
            .select_group_member(templates::GROUP_NODE_SELECT, "exit-jp")
            .expect("canonical exit alias should be accepted");
        assert_eq!(engine.route_generation(), gen_before + 1);
        assert_eq!(
            engine
                .policy_groups()
                .selected_member(templates::GROUP_NODE_SELECT)
                .as_deref(),
            Some("📍 JP Exit")
        );

        // FakeIpPool MUST remain completely intact (no wipe on hot-switch!).
        assert_eq!(
            engine.fake_ip().lookup(fake_ip).as_deref(),
            Some("hot-switch-preserved.example")
        );

        // Repeated selection of the SAME already-selected member is a no-op (no spurious bump!).
        let gen_after_jp = engine.route_generation();
        assert!(
            !engine
                .select_group_member_with_activation(templates::GROUP_NODE_SELECT, "exit-jp", false)
                .unwrap(),
            "re-selecting already active member must report changed=false"
        );
        assert_eq!(
            engine.route_generation(),
            gen_after_jp,
            "re-selecting the same member must NOT bump route_generation"
        );
    }

    #[cfg(all(feature = "templates", feature = "smart-route"))]
    #[tokio::test]
    async fn identical_topology_sync_skips_route_gen_bump_and_group_activation_updates_global_mode_preserving_safety() {
        let engine = VpnEngine::new(
            MemoryProfile::IosExtension,
            Arc::new(DummyOverlay),
            Arc::new(NoopSocketBinder),
        );

        // Start in Global mode so RuleEngine::evaluate targets `active_group`.
        let mut cfg = VpnStartConfig::default();
        cfg.route_mode = RouteMode::Global;
        engine.update_config(cfg).await.unwrap();

        let mut topo = topology::VpnTopologySnapshot {
            tenant_id: "t-act".into(),
            visible_exits: vec![
                topology::VpnExitNodeInfo {
                    node_id: "exit-hk".into(),
                    name: "HK Exit".into(),
                    overlay_ip: "100.64.0.2".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(25),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                topology::VpnExitNodeInfo {
                    node_id: "exit-jp".into(),
                    name: "JP Exit".into(),
                    overlay_ip: "100.64.0.3".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(45),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: topology::AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x22u8; 32],
            credential_rev: 2,
            control_plane_hosts: vec!["www.itachi.fans".into()],
            transport_bypass_ips: vec!["203.0.113.55".into()],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };

        engine
            .apply_topology_snapshot(
                topo.clone(),
                &HashMap::new(),
                &[],
                templates::TemplatePreset::Xboard,
            )
            .await
            .unwrap();
        let gen1 = engine.route_generation();

        // Identical periodic topology sync (even with different volatile rtt_ms) MUST NOT bump route_generation!
        topo.visible_exits[0].rtt_ms = Some(39);
        engine
            .apply_topology_snapshot(
                topo.clone(),
                &HashMap::new(),
                &[],
                templates::TemplatePreset::Xboard,
            )
            .await
            .unwrap();
        assert_eq!(
            engine.route_generation(),
            gen1,
            "identical periodic topology sync must not bump route_generation"
        );

        // Explicit top-level group activation in Global mode switches RuleEngine target AND preserves SafetyBypassSet!
        let changed = engine
            .select_group_member_with_activation(
                crate::subscription::MESHHARBOR_EXIT_GROUP,
                "exit-sg",
                true,
            )
            .expect("activating MeshHarbor Exit group must succeed");
        assert!(changed);
        assert_eq!(engine.route_generation(), gen1 + 1);
        {
            let rcfg = Arc::clone(&*engine.runtime_cfg.read());
            assert_eq!(
                rcfg.active_group.as_ref(),
                crate::subscription::MESHHARBOR_EXIT_GROUP
            );
            assert_eq!(
                rcfg.rules.evaluate(Some("openai.com"), None),
                crate::rules::RuleAction::Target(crate::subscription::MESHHARBOR_EXIT_GROUP.to_string()),
                "Global mode must now target the newly activated top-level group"
            );
            assert_eq!(
                rcfg.rules.evaluate(Some("www.itachi.fans"), None),
                crate::rules::RuleAction::Direct,
                "SafetyBypassSet control-plane host must remain DIRECT after group activation"
            );
            assert_eq!(
                rcfg.rules.evaluate(None, Some("203.0.113.55".parse().unwrap())),
                crate::rules::RuleAction::Direct,
                "SafetyBypassSet transport IP must remain DIRECT after group activation"
            );
        }

        // Repeating the exact same group activation + member selection is a no-op (no route_generation bump!).
        assert!(
            !engine
                .select_group_member_with_activation(
                    crate::subscription::MESHHARBOR_EXIT_GROUP,
                    "exit-sg",
                    true,
                )
                .unwrap()
        );
        assert_eq!(engine.route_generation(), gen1 + 1);

        // Subsequent identical topology sync preserves the activated top-level group without bumping!
        engine
            .apply_topology_snapshot(
                topo.clone(),
                &HashMap::new(),
                &[],
                templates::TemplatePreset::Xboard,
            )
            .await
            .unwrap();
        assert_eq!(engine.route_generation(), gen1 + 1);
        assert_eq!(
            engine.runtime_cfg.read().active_group.as_ref(),
            crate::subscription::MESHHARBOR_EXIT_GROUP
        );

        // A real topology change (credential_rev bump) MUST bump route_generation!
        topo.credential_rev = 3;
        engine
            .apply_topology_snapshot(
                topo,
                &HashMap::new(),
                &[],
                templates::TemplatePreset::Xboard,
            )
            .await
            .unwrap();
        assert_eq!(engine.route_generation(), gen1 + 2);
    }

    #[cfg(all(feature = "client-outbounds", feature = "subscriptions"))]
    #[tokio::test]
    async fn reselecting_persisted_active_outbound_does_not_bump_route_generation() {
        // P1-17: Starting with a persisted `active_outbound` that already resolves to
        // the same member selected in `active_group` MUST clear the redundant override
        // WITHOUT bumping `route_generation` or resetting live flows!
        let engine = VpnEngine::new(
            MemoryProfile::IosExtension,
            Arc::new(DummyOverlay),
            Arc::new(NoopSocketBinder),
        );
        let compiled = VpnEngine::parse_and_compile_subscription(
            "trojan://pass@127.0.0.1:443?sni=localhost#NodeA\ntrojan://pass@127.0.0.2:443?sni=localhost#NodeB",
        )
        .unwrap();
        let cfg = VpnStartConfig {
            route_mode: RouteMode::Global,
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".into(),
            active_outbound: Some("NodeA".into()),
            enable_fake_ip: true,
            enable_adblock: false,
            domestic_dns: vec![],
            remote_dns: vec![],
            compiled_profile_json: Some(compiled),
            custom_rules: vec![],
        };
        engine.update_config(cfg).await.unwrap();
        let gen0 = engine.route_generation();
        assert_eq!(
            engine.runtime_cfg.read().active_outbound.as_deref(),
            Some("NodeA")
        );

        // Selecting the exact same member "NodeA" with activate_group=true clears
        // the redundant `active_outbound`, returns false, and keeps `route_generation` intact!
        let changed = engine
            .select_group_member_with_activation("Proxy", "NodeA", true)
            .unwrap();
        assert!(
            !changed,
            "clearing a redundant active_outbound pointing to the same member must return false"
        );
        assert_eq!(
            engine.route_generation(),
            gen0,
            "re-selecting persisted active_outbound must NOT bump route_generation"
        );
        assert_eq!(engine.runtime_cfg.read().active_outbound, None);

        // Switching to a genuinely different member ("NodeB") DOES bump route_generation.
        assert!(
            engine
                .select_group_member_with_activation("Proxy", "NodeB", true)
                .unwrap()
        );
        assert_eq!(engine.route_generation(), gen0 + 1);
    }

    #[cfg(all(feature = "templates", feature = "smart-route"))]
    #[tokio::test]
    async fn topology_sync_preserves_explicit_meshharbor_exit_member_across_multiple_exits() {
        // P1-19: With 2 approved exits (fast JP 15ms and slower SG 45ms), explicitly
        // activating `MeshHarbor Exit` with the slower `SG Exit` MUST survive subsequent
        // `apply_topology_snapshot` calls without resetting the group or reverting to JP!
        struct TwoExitOverlay;
        impl OverlayBridge for TwoExitOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                true
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && v4.octets()[1] == 64)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![
                    ExitNodeCandidate {
                        node_id: "exit-jp".into(),
                        name: "JP Exit".into(),
                        overlay_ip: "100.64.0.2".into(),
                        online: true,
                        rtt_ms: Some(15),
                    },
                    ExitNodeCandidate {
                        node_id: "exit-sg".into(),
                        name: "SG Exit".into(),
                        overlay_ip: "100.64.0.3".into(),
                        online: true,
                        rtt_ms: Some(45),
                    },
                ]
            }
        }

        let engine = VpnEngine::new(
            MemoryProfile::IosExtension,
            Arc::new(TwoExitOverlay),
            Arc::new(NoopSocketBinder),
        );
        let mut cfg = VpnStartConfig::default();
        cfg.route_mode = RouteMode::Global;
        engine.update_config(cfg).await.unwrap();

        let topo = topology::VpnTopologySnapshot {
            tenant_id: "t-p19".into(),
            visible_exits: vec![
                topology::VpnExitNodeInfo {
                    node_id: "exit-jp".into(),
                    name: "JP Exit".into(),
                    overlay_ip: "100.64.0.2".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(15),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                topology::VpnExitNodeInfo {
                    node_id: "exit-sg".into(),
                    name: "SG Exit".into(),
                    overlay_ip: "100.64.0.3".into(),
                    flow_port: 18443,
                    region_code: "SG".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(45),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
            ],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: topology::AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x33u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };

        engine
            .apply_topology_snapshot(
                topo.clone(),
                &HashMap::new(),
                &[],
                templates::TemplatePreset::Xboard,
            )
            .await
            .unwrap();

        // Explicitly select slower "SG Exit" inside generic `MeshHarbor Exit` group.
        assert!(
            engine
                .select_group_member_with_activation(
                    crate::subscription::MESHHARBOR_EXIT_GROUP,
                    "exit-sg",
                    true,
                )
                .unwrap()
        );
        let gen_after_select = engine.route_generation();
        assert_eq!(
            engine
                .policy_groups()
                .selected_member(crate::subscription::MESHHARBOR_EXIT_GROUP)
                .as_deref(),
            Some("SG Exit")
        );

        // Subsequent topology sync MUST preserve both `MeshHarbor Exit` AND `"SG Exit"`
        // without bumping `route_generation` or reverting to lower-RTT `"JP Exit"`!
        engine
            .apply_topology_snapshot(
                topo,
                &HashMap::new(),
                &[],
                templates::TemplatePreset::Xboard,
            )
            .await
            .unwrap();
        assert_eq!(
            engine.runtime_cfg.read().active_group.as_ref(),
            crate::subscription::MESHHARBOR_EXIT_GROUP
        );
        assert_eq!(
            engine
                .policy_groups()
                .selected_member(crate::subscription::MESHHARBOR_EXIT_GROUP)
                .as_deref(),
            Some("SG Exit"),
            "topology sync must preserve previously selected MeshHarbor Exit member"
        );
        assert_eq!(engine.route_generation(), gen_after_select);
    }

    #[tokio::test]
    async fn fake_ip_cursor_strictly_advances_across_engine_stop_and_restart() {
        // P1-8 regression test: OFF -> ON toggle via `stop()` + `start_packet_bridge()` MUST
        // preserve `next_cursor` so recently allocated Fake-IPs cached by apps NEVER collide
        // with newly resolved domains after restart!
        let engine = VpnEngine::new_with_protector(
            MemoryProfile::IosExtension,
            Arc::new(DummyOverlay),
            Arc::new(NoopProtector),
        );
        let cfg = VpnStartConfig {
            route_mode: RouteMode::Rule,
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".into(),
            active_outbound: None,
            enable_fake_ip: true,
            enable_adblock: false,
            domestic_dns: vec![],
            remote_dns: vec![],
            compiled_profile_json: None,
            custom_rules: vec![],
        };

        engine
            .start_packet_bridge(1400, cfg.clone(), Arc::new(|_, _| {}))
            .await
            .unwrap();
        let ip_before_stop = engine.fake_ip().allocate("alpha.example").unwrap();
        assert!(is_fake_ip_v4(ip_before_stop));

        // OFF -> ON cycle
        engine.stop().await;
        assert_eq!(engine.fake_ip().len(), 0);
        engine
            .start_packet_bridge(1400, cfg, Arc::new(|_, _| {}))
            .await
            .unwrap();

        let ip_after_restart = engine.fake_ip().allocate("beta.example").unwrap();
        assert!(is_fake_ip_v4(ip_after_restart));
        assert!(
            u32::from(ip_after_restart) > u32::from(ip_before_stop),
            "Fake-IP cursor must strictly advance across stop/start ({ip_before_stop} -> {ip_after_restart})"
        );
        assert_eq!(
            engine.fake_ip().lookup(ip_before_stop),
            None,
            "previous domain's Fake-IP must NOT be recycled to beta.example immediately after restart"
        );
        engine.stop().await;
    }

    #[cfg(feature = "client-outbounds")]
    #[tokio::test]
    async fn vpn_engine_probe_single_member_delegates_cleanly() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_port = srv_listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = srv_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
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

        let engine = VpnEngine::new(
            MemoryProfile::Desktop,
            Arc::new(DummyOverlay),
            Arc::new(NoopSocketBinder),
        );
        let profile = CompiledProfile {
            version: 1,
            outbounds: vec![],
            groups: vec![subscription::PolicyGroupConfig {
                name: "Select".into(),
                kind: subscription::PolicyGroupKind::Select,
                proxies: vec!["DIRECT".into()],
                url: None,
                interval_secs: 300,
                tolerance_ms: 50,
            }],
            rules: vec![],
        };
        let cfg = VpnStartConfig {
            route_mode: RouteMode::Rule,
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Select".into(),
            active_outbound: None,
            enable_fake_ip: false,
            enable_adblock: false,
            domestic_dns: vec![],
            remote_dns: vec![],
            compiled_profile_json: Some(serde_json::to_string(&profile).unwrap()),
            custom_rules: vec![],
        };
        engine.update_config(cfg).await.unwrap();

        let url = format!("http://127.0.0.1:{srv_port}/generate_204");
        let lat = engine
            .probe_single_member("Select", "DIRECT", Some(&url), Some(2_000))
            .await
            .expect("VpnEngine::probe_single_member must succeed");
        assert_eq!(lat.name, "DIRECT");
        assert!(lat.rtt_ms.is_some());
        assert!(lat.error.is_none());
        srv.abort();
    }
}
