//! Policy Group Manager (`select`, `url-test`, `fallback`, `load-balance`),
//! auto-populated **`MeshHarbor Exit`** group, and Smart Multi-Hop Path integration.
//!
//! **Codex P1 Invariant (Fail-Closed)**:
//! Resolving a policy group or named outbound NEVER silently downgrades to
//! `DIRECT` if the selected proxy or Exit Node is missing, revoked, or offline.
//!
//! **Performance & Resource Invariants (P0-5, P0-7)**:
//! - Bounded concurrent HTTP latency probing via `buffer_unordered(max_concurrent_probes)`.
//! - Explicit `shutdown_all()` tears down cached background actors (e.g., WireGuard/Hysteria2)
//!   when `VpnEngine::stop()` runs.
//! - Honors explicit [`TransportCaps`] on every resolved route.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use futures::stream::{self, StreamExt};
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};

use crate::flow_proto::MhvfRejectionError;
use crate::outbounds::direct::DirectOutbound;
use crate::outbounds::mesh_exit::MeshExitOutbound;
#[cfg(feature = "smart-route")]
use crate::outbounds::mesh_exit::{MeshFlowDialConfig, MeshFlowRouteMode};
use crate::outbounds::{
    Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps, build_outbound,
};
use crate::socket_protect::connect_tcp_protected;
#[cfg(test)]
use crate::subscription::PolicyGroupConfig;
use crate::subscription::{
    CompiledProfile, MESHHARBOR_EXIT_GROUP, PolicyGroupKind,
};
use crate::types::{
    ExitNodeCandidate, MemoryProfile, SelectedPathSummary, SharedOverlayBridge, SharedSocketBinder,
    is_mesh_overlay_ip,
};

#[cfg(feature = "smart-route")]
use crate::smart_route::{
    CandidatePath, CandidatePathKind, FlowLoadLease, HysteresisConfig, SmartFailoverHint,
    SmartPathSelector, SmartRouteDecision, StickyFlowBinding, TrafficClass, VpnProtocolEndpoint,
    VpnTopologySnapshot, is_overlay_mhvf_candidate,
};

pub const DEFAULT_PROBE_URL: &str = "https://cp.cloudflare.com/generate_204";
const DIRECT_PROBE_FALLBACK_URLS: &[&str] = &[
    "http://connect.rom.miui.com/generate_204",
    "https://www.apple.com/library/test/success.html",
];
const DIRECT_FALLBACK_PER_URL_CAP: Duration = Duration::from_millis(2_500);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const CANDIDATE_PROBE_TIMEOUT: Duration = Duration::from_millis(4500);
const MIN_PROBE_TIMEOUT_MS: u32 = 500;
const MAX_PROBE_TIMEOUT_MS: u32 = 15_000;
const DEFAULT_SINGLE_PROBE_TIMEOUT_MS: u32 = 5_000;
const MAX_SMART_FAILOVER_ATTEMPTS: usize = 4;
/// P1-6 / P1-3: Per-candidate UDP dial upper bound (4s), paired with a tighter initial
/// primary attempt budget (<= 2.5s) and shared absolute deadline so up to 3 stalled primary
/// candidates still fail over to a healthy backup chain well inside the 10s outer deadline!
const SMART_CANDIDATE_UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(4);
const SMART_PRIMARY_UDP_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(2400);
const DEFAULT_UDP_DIAL_DEADLINE: Duration = Duration::from_secs(10);
/// Default first-byte downlink blackhole timeout for smart-routed TCP paths
/// (`SS2022` / non-443 high-port paths).
#[cfg(feature = "smart-route")]
pub const DEFAULT_FIRST_BYTE_BLACKHOLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded application-layer HTTP 204 confirmation probe timeout run before a guarded TCP
/// stream applies a path-wide blackhole penalty, preventing solitary slow endpoints from
/// triggering false-positive failover.
#[cfg(feature = "smart-route")]
pub const DEFAULT_FIRST_BYTE_CONFIRM_PROBE_TIMEOUT: Duration = Duration::from_millis(3_500);
const MAX_GROUP_DEPTH: usize = 8;

/// Latency probe result for a single member inside a policy group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundLatency {
    pub name: String,
    pub rtt_ms: Option<u32>,
    pub error: Option<String>,
}

struct GroupRuntime {
    name: Arc<str>,
    kind: PolicyGroupKind,
    /// Shared interned member list (`Arc<[Arc<str>]>`) deduplicated across groups
    /// that share common region/exit candidate lists (saves heap RAM on iOS/OpenWrt).
    proxies: Arc<[Arc<str>]>,
    url: Option<Arc<str>>,
    tolerance_ms: u32,
    selected: Option<String>,
    latencies: HashMap<String, OutboundLatency>,
    lb_cursor: AtomicUsize,
}

impl GroupRuntime {
    fn new(
        name: Arc<str>,
        kind: PolicyGroupKind,
        proxies: Arc<[Arc<str>]>,
        url: Option<Arc<str>>,
        tolerance_ms: u32,
        selected: Option<String>,
    ) -> Self {
        Self {
            name,
            kind,
            proxies,
            url,
            tolerance_ms,
            selected,
            latencies: HashMap::new(),
            lb_cursor: AtomicUsize::new(0),
        }
    }
}

type ProbeFlightResult = std::result::Result<Vec<OutboundLatency>, String>;
type ProbeFlightTx = watch::Sender<Option<ProbeFlightResult>>;

pub struct PolicyGroupManager {
    overlay: SharedOverlayBridge,
    binder: SharedSocketBinder,
    memory_profile: MemoryProfile,
    direct: Arc<DirectOutbound>,
    #[cfg(test)]
    direct_override: RwLock<Option<Arc<dyn Outbound>>>,
    #[cfg(feature = "smart-route")]
    smart_route: Arc<SmartPathSelector>,
    /// Shared concurrency cap across all concurrent group latency probes.
    probe_sem: Arc<Semaphore>,
    /// Global concurrency cap across all inner smart-route candidate probes so N concurrent
    /// `probe_single_member` / `probe_group_latencies` calls never multiply into N × K
    /// simultaneous overlay connections.
    #[cfg(feature = "smart-route")]
    candidate_probe_sem: Arc<Semaphore>,
    /// Shared cross-listener proxy flow semaphore for constrained routers (P0-4) so combined
    /// MixedProxy + REDIRECT TCP + TPROXY UDP flows stay below a 1,024-FD ceiling with headroom.
    router_flow_sem: Option<Arc<Semaphore>>,
    /// Single-flight deduplication keyed by `(profile_epoch, group_name)` so overlapping
    /// UI/timer probe requests share one in-flight probe without crossing profile reloads (P1-11).
    inflight_group_probes: SyncMutex<HashMap<(u64, String), ProbeFlightTx>>,
    /// Single-flight deduplication for active candidate-specific first-byte blackhole
    /// confirmation probes keyed by `(topology_epoch, candidate_id)`.
    #[cfg(feature = "smart-route")]
    blackhole_confirm_coord: Arc<BlackholeConfirmCoordinator>,
    inner: RwLock<PolicyGroupState>,
}

struct PolicyGroupState {
    profile_epoch: u64,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    exit_outbounds: HashMap<String, Arc<MeshExitOutbound>>,
    /// Maps profile outbound name (e.g. `"📍 HK-BGP-01"`) -> `exit_node_id` for smart-route lookup.
    exit_name_to_id: HashMap<String, String>,
    /// Cached Entry/Direct protocol outbounds built from `VpnTopologySnapshot` keyed by candidate path id.
    smart_endpoint_outbounds: HashMap<String, Arc<dyn Outbound>>,
    /// Maps smart candidate path id (e.g. `"direct:<node_id>:vless-reality:18445"`) -> `exit_node_id`.
    smart_candidate_exit_id: HashMap<String, String>,
    /// Maps smart candidate path id -> human-readable Exit node name.
    smart_candidate_display_name: HashMap<String, String>,
    exit_candidates: Vec<ExitNodeCandidate>,
    groups: HashMap<String, GroupRuntime>,
    group_order: Vec<String>,
    domestic_dns: Vec<String>,
    remote_dns: Vec<String>,
    default_probe_url: String,
}

impl PolicyGroupManager {
    pub fn new(
        overlay: SharedOverlayBridge,
        binder: SharedSocketBinder,
        memory_profile: MemoryProfile,
        domestic_dns: Vec<String>,
        remote_dns: Vec<String>,
    ) -> Arc<Self> {
        let direct = Arc::new(DirectOutbound::new(
            Arc::clone(&binder),
            domestic_dns.clone(),
        ));
        let probe_concurrency = memory_profile.max_concurrent_probes().max(1);
        #[cfg(feature = "smart-route")]
        let candidate_probe_concurrency = match memory_profile {
            // Probe dials use 64 KiB lightweight netstack sockets (`connect_lightweight`),
            // so 64 concurrent desktop candidate probes consume only ~4 MiB out of the
            // 128 MiB desktop budget while letting 8 exits × 8 entries run without
            // semaphore starvation.
            MemoryProfile::Desktop => 64,
            MemoryProfile::Android => 24,
            MemoryProfile::Router | MemoryProfile::IosExtension => 4,
        };
        let router_flow_sem = memory_profile
            .shared_router_flow_limit()
            .map(|cap| Arc::new(Semaphore::new(cap)));
        let mgr = Arc::new(Self {
            overlay,
            binder,
            memory_profile,
            direct,
            #[cfg(test)]
            direct_override: RwLock::new(None),
            #[cfg(feature = "smart-route")]
            smart_route: SmartPathSelector::new(HysteresisConfig::default()),
            probe_sem: Arc::new(Semaphore::new(probe_concurrency)),
            #[cfg(feature = "smart-route")]
            candidate_probe_sem: Arc::new(Semaphore::new(candidate_probe_concurrency)),
            router_flow_sem,
            inflight_group_probes: SyncMutex::new(HashMap::new()),
            #[cfg(feature = "smart-route")]
            blackhole_confirm_coord: Arc::new(BlackholeConfirmCoordinator::default()),
            inner: RwLock::new(PolicyGroupState {
                profile_epoch: 1,
                outbounds: HashMap::new(),
                exit_outbounds: HashMap::new(),
                exit_name_to_id: HashMap::new(),
                smart_endpoint_outbounds: HashMap::new(),
                smart_candidate_exit_id: HashMap::new(),
                smart_candidate_display_name: HashMap::new(),
                exit_candidates: Vec::new(),
                groups: HashMap::new(),
                group_order: Vec::new(),
                domestic_dns,
                remote_dns,
                default_probe_url: DEFAULT_PROBE_URL.to_string(),
            }),
        });
        mgr.load_profile(&CompiledProfile::default(), None, None);
        mgr
    }

    /// Override the default HTTP probe URL used when a policy group does not specify `url`.
    pub fn set_default_probe_url(&self, url: impl Into<String>) {
        self.inner.write().default_probe_url = url.into();
    }

    pub fn direct_outbound(&self) -> Arc<dyn Outbound> {
        #[cfg(test)]
        if let Some(ob) = self.direct_override.read().as_ref() {
            return Arc::clone(ob);
        }
        self.direct.clone()
    }

    #[cfg(test)]
    fn set_direct_outbound_override(&self, ob: Arc<dyn Outbound>) {
        *self.direct_override.write() = Some(ob);
    }

    pub fn memory_profile(&self) -> MemoryProfile {
        self.memory_profile
    }

    pub fn router_flow_semaphore(&self) -> Option<Arc<Semaphore>> {
        self.router_flow_sem.as_ref().map(Arc::clone)
    }

    pub fn profile_epoch(&self) -> u64 {
        self.inner.read().profile_epoch
    }

    #[cfg(feature = "smart-route")]
    pub fn smart_route(&self) -> Arc<SmartPathSelector> {
        Arc::clone(&self.smart_route)
    }

    /// Load a compiled subscription or native template profile and sync live MeshHarbor Exit Nodes.
    pub fn load_profile(
        &self,
        profile: &CompiledProfile,
        active_group: Option<&str>,
        active_outbound: Option<&str>,
    ) {
        let (domestic_dns, remote_dns) = {
            let g = self.inner.read();
            (g.domestic_dns.clone(), g.remote_dns.clone())
        };

        let mut outbounds: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        let mut exit_name_to_id: HashMap<String, String> = HashMap::new();

        for cfg in &profile.outbounds {
            if let crate::subscription::OutboundProtocol::MeshFlowExit {
                ref exit_node_id, ..
            } = cfg.protocol
            {
                exit_name_to_id.insert(cfg.name.clone(), exit_node_id.clone());
            }
            match build_outbound(
                cfg,
                Some(Arc::clone(&self.overlay)),
                Arc::clone(&self.binder),
                domestic_dns.clone(),
                self.memory_profile,
            ) {
                Ok(ob) => {
                    outbounds.insert(cfg.name.clone(), ob);
                }
                Err(e) => {
                    tracing::warn!(name = %cfg.name, %e, "failed to construct outbound from profile");
                }
            }
        }

        let mut groups = HashMap::with_capacity(profile.groups.len());
        let mut group_order = Vec::with_capacity(profile.groups.len());
        // Intern individual member names and deduplicate identical candidate lists via `Arc<[Arc<str>]>`.
        let mut str_intern: HashSet<Arc<str>> = HashSet::new();
        let mut list_intern: HashMap<Vec<Arc<str>>, Arc<[Arc<str>]>> = HashMap::new();
        let mut intern_str = |s: &str| -> Arc<str> {
            if let Some(existing) = str_intern.get(s) {
                Arc::clone(existing)
            } else {
                let arc: Arc<str> = Arc::from(s);
                str_intern.insert(Arc::clone(&arc));
                arc
            }
        };
        for gc in &profile.groups {
            let default_sel = gc.proxies.first().cloned();
            let interned_members: Vec<Arc<str>> =
                gc.proxies.iter().map(|m| intern_str(m.as_str())).collect();
            let shared_proxies: Arc<[Arc<str>]> = if let Some(existing) =
                list_intern.get(&interned_members)
            {
                Arc::clone(existing)
            } else {
                let slice: Arc<[Arc<str>]> = Arc::from(interned_members.clone().into_boxed_slice());
                list_intern.insert(interned_members, Arc::clone(&slice));
                slice
            };
            let gname_arc = intern_str(gc.name.as_str());
            let url_arc = gc.url.as_deref().map(&mut intern_str);
            group_order.push(gc.name.clone());
            groups.insert(
                gc.name.clone(),
                GroupRuntime::new(
                    gname_arc,
                    gc.kind,
                    shared_proxies,
                    url_arc,
                    gc.tolerance_ms,
                    default_sel,
                ),
            );
        }

        if let (Some(gname), Some(ob_name)) = (active_group, active_outbound) {
            if let Some(grp) = groups.get_mut(gname) {
                grp.selected = Some(ob_name.to_string());
            }
        }

        let (prev_mesh_exit_sel, new_epoch) = {
            let mut st = self.inner.write();
            st.profile_epoch = st.profile_epoch.wrapping_add(1).max(1);
            let new_ep = st.profile_epoch;
            let prev = st
                .groups
                .get(MESHHARBOR_EXIT_GROUP)
                .and_then(|g| g.selected.clone());
            st.outbounds = outbounds;
            st.exit_name_to_id = exit_name_to_id;
            st.groups = groups;
            st.group_order = group_order;
            st.remote_dns = remote_dns;
            (prev, new_ep)
        };
        self.inflight_group_probes
            .lock()
            .retain(|(ep, _), _| *ep >= new_epoch);

        self.sync_mesh_exit_nodes_with_prev(prev_mesh_exit_sel);

        if let (Some(gname), Some(ob_name)) = (active_group, active_outbound) {
            let _ = self.select_member(gname, ob_name);
        }
    }

    /// Update the live Smart Multi-Hop topology snapshot (visible Exits, granted Entries,
    /// Admin `TransitPolicy`, `user_vpn_token`, `credential_rev`) and pre-build Entry/Direct
    /// protocol outbounds for zero-latency 2-hop relay dialing.
    #[cfg(feature = "smart-route")]
    pub fn update_topology(&self, topology: VpnTopologySnapshot) {
        let domestic_dns = self.inner.read().domestic_dns.clone();
        let token = topology.user_vpn_token;
        let cred_rev = topology.credential_rev;

        self.smart_route
            .set_overlay_reachable(self.overlay.overlay_tcp_reachable());
        self.smart_route.update_topology(topology.clone());

        let mut smart_obs: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        let mut smart_exit_ids: HashMap<String, String> = HashMap::new();
        let mut smart_display_names: HashMap<String, String> = HashMap::new();
        for exit in &topology.visible_exits {
            for cand in self.smart_route.list_candidates(&exit.node_id) {
                smart_exit_ids.insert(cand.id.clone(), exit.node_id.clone());
                smart_display_names.insert(cand.id.clone(), exit.name.clone());
                match &cand.kind {
                    CandidatePathKind::DirectExitEndpoint { endpoint, .. } => {
                        if let Ok(ob) = build_protocol_endpoint_outbound(
                            &cand.id,
                            endpoint,
                            token,
                            cred_rev,
                            Arc::clone(&self.binder),
                            domestic_dns.clone(),
                            self.memory_profile,
                        ) {
                            smart_obs.insert(cand.id.clone(), ob);
                        }
                    }
                    CandidatePathKind::EntryTransit {
                        entry_endpoint, ..
                    } => {
                        if !entry_endpoint.protocol.eq_ignore_ascii_case("mhvf1") {
                            if let Ok(ob) = build_protocol_endpoint_outbound(
                                &cand.id,
                                entry_endpoint,
                                token,
                                cred_rev,
                                Arc::clone(&self.binder),
                                domestic_dns.clone(),
                                self.memory_profile,
                            ) {
                                smart_obs.insert(cand.id.clone(), ob);
                            }
                        }
                    }
                    CandidatePathKind::ChainTransit {
                        hop0_endpoint, ..
                    } => {
                        if !hop0_endpoint.protocol.eq_ignore_ascii_case("mhvf1") {
                            if let Ok(ob) = build_protocol_endpoint_outbound(
                                &cand.id,
                                hop0_endpoint,
                                token,
                                cred_rev,
                                Arc::clone(&self.binder),
                                domestic_dns.clone(),
                                self.memory_profile,
                            ) {
                                smart_obs.insert(cand.id.clone(), ob);
                            }
                        }
                    }
                    CandidatePathKind::DirectOverlayMhvf { .. } => {}
                }
            }
        }

        let new_epoch = {
            let mut st = self.inner.write();
            st.profile_epoch = st.profile_epoch.wrapping_add(1).max(1);
            st.smart_endpoint_outbounds = smart_obs;
            st.smart_candidate_exit_id = smart_exit_ids;
            st.smart_candidate_display_name = smart_display_names;
            // Re-evaluate UrlTest / Fallback selections immediately if the currently selected
            // exit became hard-exhausted and a non-exhausted member is available.
            let group_names: Vec<String> = st.groups.keys().cloned().collect();
            for gname in group_names {
                let Some(grp) = st.groups.get(&gname) else {
                    continue;
                };
                if !matches!(grp.kind, PolicyGroupKind::UrlTest | PolicyGroupKind::Fallback) {
                    continue;
                }
                let cur_exhausted = grp
                    .selected
                    .as_deref()
                    .is_some_and(|sel| self.is_member_hard_exhausted(&st, sel, false, false));
                if !cur_exhausted {
                    continue;
                }
                let replacement = self.pick_non_exhausted_group_member(&st, grp, false, false);
                if let (Some(rep), Some(grp_mut)) = (replacement, st.groups.get_mut(&gname)) {
                    grp_mut.selected = Some(rep);
                }
            }
            st.profile_epoch
        };
        self.inflight_group_probes
            .lock()
            .retain(|(ep, _), _| *ep >= new_epoch);
        self.sync_mesh_exit_nodes();
    }

    pub fn update_dns(&self, domestic_dns: Vec<String>, remote_dns: Vec<String>) {
        self.direct.set_domestic_dns(domestic_dns.clone());
        let mut st = self.inner.write();
        st.domestic_dns = domestic_dns;
        st.remote_dns = remote_dns;
    }

    /// Synchronize the auto-populated **`MeshHarbor Exit`** policy group from
    /// `overlay.list_approved_exit_nodes()`.
    pub fn sync_mesh_exit_nodes(&self) {
        self.sync_mesh_exit_nodes_with_prev(None);
    }

    fn sync_mesh_exit_nodes_with_prev(&self, prev_override: Option<String>) {
        let candidates = self.overlay.list_approved_exit_nodes();
        let mut st = self.inner.write();
        let remote_dns = st.remote_dns.clone();

        let mut exit_outbounds = HashMap::new();
        let mut exit_member_names = Vec::with_capacity(candidates.len());

        for cand in &candidates {
            let ob = Arc::new(MeshExitOutbound::new(
                cand.name.clone(),
                Some(cand.node_id.clone()),
                Arc::clone(&self.overlay),
                Arc::clone(&self.binder),
                remote_dns.clone(),
            ));
            exit_outbounds.insert(cand.name.clone(), Arc::clone(&ob));
            exit_outbounds.insert(cand.node_id.clone(), ob);
            exit_member_names.push(cand.name.clone());
        }

        let prev_sel = st
            .groups
            .get(MESHHARBOR_EXIT_GROUP)
            .and_then(|g| g.selected.clone())
            .or(prev_override);

        // Preserve explicit selection even if currently offline so we FAIL CLOSED
        // rather than silently switching away or downgrading to DIRECT!
        let selected = prev_sel.or_else(|| {
            candidates
                .iter()
                .filter(|c| c.online)
                .min_by_key(|c| c.rtt_ms.unwrap_or(u32::MAX))
                .map(|c| c.name.clone())
                .or_else(|| exit_member_names.first().cloned())
        });

        let mut latencies = HashMap::new();
        for cand in &candidates {
            latencies.insert(
                cand.name.clone(),
                OutboundLatency {
                    name: cand.name.clone(),
                    rtt_ms: if cand.online { cand.rtt_ms } else { None },
                    error: if cand.online {
                        None
                    } else {
                        Some("exit node offline".to_string())
                    },
                },
            );
        }

        if !st.group_order.iter().any(|n| n == MESHHARBOR_EXIT_GROUP) {
            st.group_order.push(MESHHARBOR_EXIT_GROUP.to_string());
        }

        let exit_proxies: Arc<[Arc<str>]> = exit_member_names
            .into_iter()
            .map(Arc::<str>::from)
            .collect::<Vec<_>>()
            .into();
        let mut rt = GroupRuntime::new(
            Arc::from(MESHHARBOR_EXIT_GROUP),
            PolicyGroupKind::Select,
            exit_proxies,
            None,
            50,
            selected,
        );
        rt.latencies = latencies;
        st.groups.insert(MESHHARBOR_EXIT_GROUP.to_string(), rt);
        st.exit_outbounds = exit_outbounds;
        st.exit_candidates = candidates;
    }

    /// Manually select a member inside a `Select` policy group.
    ///
    /// Strictly validates `member` against the group's offered `proxies` list (including
    /// canonical exit aliases such as `node_id`, plain exit name, or `"📍 <name>"`) rather
    /// than accepting arbitrary outbounds from other groups.
    pub fn select_member(&self, group_name: &str, member: &str) -> Result<()> {
        self.select_member_changed(group_name, member).map(|_| ())
    }

    /// Manually select a member inside a `Select` policy group, returning `Ok(true)` iff
    /// the group's effective selected member actually changed (or `Ok(false)` on a no-op
    /// re-selection of the already-active member).
    pub fn select_member_changed(&self, group_name: &str, member: &str) -> Result<bool> {
        let mut st = self.inner.write();
        let req = member.trim();
        if req.is_empty() {
            bail!("member name cannot be empty for policy group '{group_name}'");
        }
        let offered: Arc<[Arc<str>]> = Arc::clone(
            &st.groups
                .get(group_name)
                .ok_or_else(|| anyhow!("unknown policy group '{group_name}'"))?
                .proxies,
        );

        // 1. Exact offered member match
        let matched = offered
            .iter()
            .find(|p| p.as_ref() == req)
            .map(|p| p.to_string())
            // 2. Case-insensitive DIRECT / REJECT when explicitly offered in this group
            .or_else(|| {
                if req.eq_ignore_ascii_case("DIRECT") || req.eq_ignore_ascii_case("REJECT") {
                    offered
                        .iter()
                        .find(|p| p.eq_ignore_ascii_case(req))
                        .map(|p| p.to_string())
                } else {
                    None
                }
            })
            // 3. Canonical exit alias match (node_id, exit name, or "📍 <name>") within this group's offered members
            .or_else(|| {
                let req_exit_id = resolve_canonical_exit_alias(&st, req);
                let req_stripped = req.trim_start_matches("📍").trim();
                offered
                    .iter()
                    .find(|cand| {
                        let cand_stripped = cand.trim_start_matches("📍").trim();
                        if !req_stripped.is_empty()
                            && cand_stripped.eq_ignore_ascii_case(req_stripped)
                        {
                            return true;
                        }
                        if let (Some(rid), Some(cid)) =
                            (&req_exit_id, resolve_canonical_exit_alias(&st, cand))
                        {
                            return rid == &cid;
                        }
                        false
                    })
                    .map(|p| p.to_string())
            });

        let Some(canonical_member) = matched else {
            bail!("member '{member}' is not an offered member of policy group '{group_name}'");
        };

        let mut changed = false;
        if let Some(grp) = st.groups.get_mut(group_name) {
            if grp.selected.as_deref() != Some(canonical_member.as_str()) {
                grp.selected = Some(canonical_member);
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Return a deterministic sorted snapshot of `(group_name, selected_member, proxies)`
    /// across all loaded policy groups (used for change detection on topology syncs).
    pub fn routing_selections_snapshot(&self) -> Vec<(String, Option<String>, Arc<[Arc<str>]>)> {
        let st = self.inner.read();
        let mut snap: Vec<(String, Option<String>, Arc<[Arc<str>]>)> = st
            .groups
            .iter()
            .map(|(name, grp)| (name.clone(), grp.selected.clone(), Arc::clone(&grp.proxies)))
            .collect();
        snap.sort_by(|a, b| a.0.cmp(&b.0));
        snap
    }

    /// Return the currently selected canonical member name for `group_name`, if any.
    pub fn selected_member(&self, group_name: &str) -> Option<String> {
        self.inner
            .read()
            .groups
            .get(group_name)
            .and_then(|g| g.selected.clone())
    }

    /// Resolve a target (outbound name or policy group name) to a concrete
    /// [`ResolvedRoute`] (default TCP IPv4 capabilities).
    ///
    /// **Fail-closed**: never silently falls back to `DIRECT` if the selected
    /// proxy or MeshHarbor Exit Node is missing, offline, or revoked!
    pub fn resolve(&self, target: &str) -> Result<ResolvedRoute> {
        self.resolve_for_transport(target, false, false)
    }

    /// Resolve a target honoring [`TransportCaps`] (`is_udp`, `is_ipv6`) and
    /// Smart Multi-Hop Path selection when topology candidates exist.
    pub fn resolve_for_transport(
        &self,
        target: &str,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<ResolvedRoute> {
        self.resolve_for_transport_inner(target, is_udp, is_ipv6, true)
    }

    /// Non-mutating transport inspection variant of [`Self::resolve_for_transport`].
    ///
    /// Inspects the resolved route WITHOUT advancing `LoadBalance` round-robin cursors or
    /// acquiring smart-route load leases (used by TUN native-L3 fast-path checks so flow-mode
    /// connections advance the LB cursor only once on actual dispatch).
    pub fn peek_for_transport(
        &self,
        target: &str,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<ResolvedRoute> {
        self.resolve_for_transport_inner(target, is_udp, is_ipv6, false)
    }

    fn resolve_for_transport_inner(
        &self,
        target: &str,
        is_udp: bool,
        is_ipv6: bool,
        advance_lb_cursor: bool,
    ) -> Result<ResolvedRoute> {
        #[cfg(feature = "smart-route")]
        self.smart_route
            .set_overlay_reachable(self.overlay.overlay_tcp_reachable());
        let st = self.inner.read();
        let route = self.resolve_locked(&st, target, is_udp, is_ipv6, advance_lb_cursor, 0)?;

        // Enforce explicit TransportCaps on the resolved outbound
        match &route {
            ResolvedRoute::Proxy(ob) => {
                let caps = ob.capabilities();
                if is_udp && !caps.udp {
                    bail!(
                        "outbound '{}' does not support UDP (TransportCaps.udp == false; failing closed)",
                        ob.name()
                    );
                }
                if !is_udp && !caps.tcp {
                    bail!(
                        "outbound '{}' does not support TCP (TransportCaps.tcp == false)",
                        ob.name()
                    );
                }
            }
            ResolvedRoute::MeshExit { outbound, .. } => {
                let caps = outbound.capabilities();
                if is_udp && !caps.udp {
                    bail!(
                        "mesh exit '{}' does not support UDP (TransportCaps.udp == false)",
                        outbound.name()
                    );
                }
            }
            ResolvedRoute::Direct(_) | ResolvedRoute::Reject => {}
        }

        Ok(route)
    }

    /// Resolve a target into a failover-capable [`ResolvedDialPlan`] preserving smart
    /// candidate metadata so `dial_tcp_plan` / `dial_udp_plan` can mark failed paths
    /// unhealthy and immediately retry the next healthy candidate on the same dial.
    pub fn resolve_dial_plan(
        &self,
        target: &str,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<ResolvedDialPlan> {
        self.resolve_dial_plan_for_target(target, None, 0, is_udp, is_ipv6)
    }

    /// Destination-aware variant of [`Self::resolve_dial_plan`] passing `(dst_host, dst_port)`
    /// into [`SmartPathSelector::bind_sticky_flow_decision_classified`] so flows are
    /// classified (`Interactive` / `Bulk` / `RealtimeUdp`), load-balanced across near-optimal
    /// same-zone entries, and attached to an RAII [`FlowLoadLease`] held for the full stream lifetime.
    pub fn resolve_dial_plan_for_target(
        &self,
        target: &str,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<ResolvedDialPlan> {
        self.resolve_dial_plan_for_target_inner(target, dst_host, dst_port, is_udp, is_ipv6, true)
    }

    /// Resolve a dial plan WITHOUT acquiring a smart-route [`FlowLoadLease`] yet so callers
    /// (such as TUN numeric-IP UDP handling) can check the native L3 fast-path before
    /// committing a flow lease via [`Self::acquire_plan_load_lease`] (P2-1, P2-2).
    pub fn resolve_dial_plan_for_target_unleased(
        &self,
        target: &str,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<ResolvedDialPlan> {
        self.resolve_dial_plan_for_target_inner(target, dst_host, dst_port, is_udp, is_ipv6, false)
    }

    /// Commit a deferred [`FlowLoadLease`] on a [`ResolvedDialPlan`] obtained from
    /// [`Self::resolve_dial_plan_for_target_unleased`] once flow-mode forwarding is confirmed (P2-2).
    pub fn acquire_plan_load_lease(&self, plan: &ResolvedDialPlan) {
        #[cfg(feature = "smart-route")]
        if let ResolvedDialPlan::SmartExit {
            traffic_class,
            primary_path_id: Some(pid),
            primary_lease,
            ..
        } = plan
        {
            let mut slot = primary_lease.lock();
            if slot.is_none() {
                *slot = self.smart_route.acquire_lease_for_path(pid, *traffic_class);
            }
        }
        #[cfg(not(feature = "smart-route"))]
        let _ = plan;
    }

    fn resolve_dial_plan_for_target_inner(
        &self,
        target: &str,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
        acquire_lease: bool,
    ) -> Result<ResolvedDialPlan> {
        #[cfg(feature = "smart-route")]
        self.smart_route
            .set_overlay_reachable(self.overlay.overlay_tcp_reachable());
        let st = self.inner.read();
        let plan = self.resolve_dial_plan_locked(
            &st,
            target,
            dst_host,
            dst_port,
            is_udp,
            is_ipv6,
            acquire_lease,
            0,
        )?;

        match &plan {
            ResolvedDialPlan::Single(ob) => {
                let caps = ob.capabilities();
                if is_udp && !caps.udp {
                    bail!(
                        "outbound '{}' does not support UDP (TransportCaps.udp == false; failing closed)",
                        ob.name()
                    );
                }
                if !is_udp && !caps.tcp {
                    bail!(
                        "outbound '{}' does not support TCP (TransportCaps.tcp == false)",
                        ob.name()
                    );
                }
            }
            ResolvedDialPlan::SmartExit { primary, .. } => {
                let caps = primary.capabilities();
                if is_udp && !caps.udp {
                    bail!(
                        "mesh exit '{}' does not support UDP (TransportCaps.udp == false)",
                        primary.name()
                    );
                }
                if !is_udp && !caps.tcp {
                    bail!(
                        "mesh exit '{}' does not support TCP (TransportCaps.tcp == false)",
                        primary.name()
                    );
                }
            }
            ResolvedDialPlan::Direct(_) | ResolvedDialPlan::Reject => {}
        }

        Ok(plan)
    }

    /// Resolve a specific authorized Exit node by `exit_id` directly into a failover-capable
    /// [`ResolvedDialPlan`] (used by [`crate::local_proxy::SmartExitBridgeServer`] so every
    /// Mihomo-routed flow runs through `SmartPathSelector`, Admin `TransitPolicy` / `PinChain`,
    /// same-zone multi-entry load balancing, and RAII [`FlowLoadLease`] tracking).
    #[cfg_attr(not(feature = "smart-route"), allow(unused_variables))]
    pub fn resolve_dial_plan_for_smart_exit_id(
        &self,
        exit_id: &str,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<ResolvedDialPlan> {
        let eid = exit_id.trim();
        if eid.is_empty() {
            bail!("smart exit node_id cannot be empty");
        }
        #[cfg(feature = "smart-route")]
        self.smart_route
            .set_overlay_reachable(self.overlay.overlay_tcp_reachable());
        #[cfg(feature = "smart-route")]
        let traffic_class = TrafficClass::classify(dst_host, dst_port, is_udp);

        let st = self.inner.read();
        let plan = if let Some(cand) = self.overlay.lookup_approved_exit(eid) {
            if !cand.online {
                bail!(
                    "MeshHarbor exit node '{}' ({}) is offline; failing closed",
                    cand.name,
                    cand.node_id
                );
            }
            #[cfg(feature = "smart-route")]
            if let Some((route, path_id, lease, topo_epoch)) = self
                .resolve_smart_exit_classified_locked(
                    &st,
                    &cand,
                    traffic_class,
                    dst_host,
                    dst_port,
                    is_udp,
                    is_ipv6,
                    true,
                )?
            {
                let (primary, mesh_exit) = match route {
                    ResolvedRoute::MeshExit { outbound, .. } => {
                        (outbound.clone() as Arc<dyn Outbound>, Some(outbound))
                    }
                    ResolvedRoute::Proxy(ob) | ResolvedRoute::Direct(ob) => (ob, None),
                    ResolvedRoute::Reject => return Ok(ResolvedDialPlan::Reject),
                };
                ResolvedDialPlan::SmartExit {
                    exit_id: cand.node_id,
                    display_name: cand.name,
                    is_udp,
                    is_ipv6,
                    dst_host: dst_host.map(str::to_string),
                    dst_port,
                    traffic_class,
                    primary,
                    primary_path_id: Some(path_id),
                    primary_lease: SyncMutex::new(lease),
                    primary_topology_epoch: topo_epoch,
                    mesh_exit,
                }
            } else {
                let exit_ob = st
                    .exit_outbounds
                    .get(&cand.node_id)
                    .or_else(|| st.exit_outbounds.get(&cand.name))
                    .cloned()
                    .unwrap_or_else(|| {
                        Arc::new(MeshExitOutbound::new(
                            cand.name.clone(),
                            Some(cand.node_id.clone()),
                            Arc::clone(&self.overlay),
                            Arc::clone(&self.binder),
                            st.remote_dns.clone(),
                        ))
                    });
                ResolvedDialPlan::SmartExit {
                    exit_id: cand.node_id,
                    display_name: cand.name,
                    is_udp,
                    is_ipv6,
                    dst_host: dst_host.map(str::to_string),
                    dst_port,
                    traffic_class,
                    primary: Arc::clone(&exit_ob) as Arc<dyn Outbound>,
                    primary_path_id: None,
                    primary_lease: SyncMutex::new(None),
                    primary_topology_epoch: self.smart_route.topology_epoch(),
                    mesh_exit: Some(exit_ob),
                }
            }
            #[cfg(not(feature = "smart-route"))]
            {
                let exit_ob = st
                    .exit_outbounds
                    .get(&cand.node_id)
                    .or_else(|| st.exit_outbounds.get(&cand.name))
                    .cloned()
                    .unwrap_or_else(|| {
                        Arc::new(MeshExitOutbound::new(
                            cand.name.clone(),
                            Some(cand.node_id.clone()),
                            Arc::clone(&self.overlay),
                            Arc::clone(&self.binder),
                            st.remote_dns.clone(),
                        ))
                    });
                ResolvedDialPlan::SmartExit {
                    exit_id: cand.node_id,
                    display_name: cand.name,
                    is_udp,
                    is_ipv6,
                    dst_host: dst_host.map(str::to_string),
                    dst_port,
                    primary: Arc::clone(&exit_ob) as Arc<dyn Outbound>,
                    primary_path_id: None,
                    mesh_exit: Some(exit_ob),
                }
            }
        } else {
            #[cfg(feature = "smart-route")]
            let topo_exit = self
                .smart_route
                .topology()
                .visible_exits
                .into_iter()
                .find(|e| e.node_id == eid || e.name == eid);
            #[cfg(feature = "smart-route")]
            if let Some(exit) = topo_exit {
                if !exit.online {
                    bail!(
                        "MeshHarbor exit node '{}' ({}) is offline; failing closed",
                        exit.name,
                        exit.node_id
                    );
                }
                if let Some((route, path_id, lease, topo_epoch)) = self
                    .resolve_smart_exit_by_id_classified_locked(
                        &st,
                        &exit.node_id,
                        &exit.name,
                        traffic_class,
                        dst_host,
                        dst_port,
                        is_udp,
                        is_ipv6,
                        true,
                    )?
                {
                    let (primary, mesh_exit) = match route {
                        ResolvedRoute::MeshExit { outbound, .. } => {
                            (outbound.clone() as Arc<dyn Outbound>, Some(outbound))
                        }
                        ResolvedRoute::Proxy(ob) | ResolvedRoute::Direct(ob) => (ob, None),
                        ResolvedRoute::Reject => return Ok(ResolvedDialPlan::Reject),
                    };
                    ResolvedDialPlan::SmartExit {
                        exit_id: exit.node_id,
                        display_name: exit.name,
                        is_udp,
                        is_ipv6,
                        dst_host: dst_host.map(str::to_string),
                        dst_port,
                        traffic_class,
                        primary,
                        primary_path_id: Some(path_id),
                        primary_lease: SyncMutex::new(lease),
                        primary_topology_epoch: topo_epoch,
                        mesh_exit,
                    }
                } else {
                    bail!(
                        "MeshHarbor exit node '{}' ({}) has no authorized smart-route path; failing closed",
                        exit.name,
                        exit.node_id
                    );
                }
            } else {
                bail!(
                    "smart exit node '{}' is unauthorized or unavailable (failing closed)",
                    eid
                );
            }
            #[cfg(not(feature = "smart-route"))]
            bail!(
                "smart exit node '{}' is unauthorized or unavailable (failing closed)",
                eid
            );
        };

        if let ResolvedDialPlan::SmartExit { ref primary, .. } = plan {
            let caps = primary.capabilities();
            if is_udp && !caps.udp {
                bail!(
                    "mesh exit '{}' does not support UDP (TransportCaps.udp == false)",
                    primary.name()
                );
            }
            if !is_udp && !caps.tcp {
                bail!(
                    "mesh exit '{}' does not support TCP (TransportCaps.tcp == false)",
                    primary.name()
                );
            }
        }

        Ok(plan)
    }

    /// Dial TCP directly to an authorized Exit node by `exit_id`, running full
    /// `SmartPathSelector` traffic classification, multi-entry load balancing,
    /// Admin `PinChain`, immediate failover, and RAII `FlowLoadLease` tracking.
    pub async fn dial_tcp_smart_exit_by_id(
        &self,
        exit_id: &str,
        dst: &TargetAddr,
    ) -> Result<OutboundStream> {
        let dst_host = match dst {
            TargetAddr::Domain(d, _) => Some(d.as_str()),
            TargetAddr::Socket(_) => None,
        };
        let plan = self.resolve_dial_plan_for_smart_exit_id(
            exit_id,
            dst_host,
            dst.port(),
            false,
            dst.is_ipv6_literal(),
        )?;
        self.dial_tcp_plan(&plan, dst).await
    }

    /// Dial UDP directly to an authorized Exit node by `exit_id`, running full
    /// `SmartPathSelector` traffic classification, multi-entry load balancing,
    /// Admin `PinChain`, immediate failover, and RAII `FlowLoadLease` tracking.
    pub async fn dial_udp_smart_exit_by_id(
        &self,
        exit_id: &str,
        dst: &TargetAddr,
    ) -> Result<Box<dyn OutboundUdpSocket>> {
        self.dial_udp_smart_exit_by_id_with_deadline(
            exit_id,
            dst,
            Instant::now() + DEFAULT_UDP_DIAL_DEADLINE,
        )
        .await
    }

    /// Deadline-aware variant of [`Self::dial_udp_smart_exit_by_id`] bounding all
    /// candidate attempts inside a single shared absolute [`Instant`] deadline (P1-3).
    pub async fn dial_udp_smart_exit_by_id_with_deadline(
        &self,
        exit_id: &str,
        dst: &TargetAddr,
        deadline: Instant,
    ) -> Result<Box<dyn OutboundUdpSocket>> {
        let dst_host = match dst {
            TargetAddr::Domain(d, _) => Some(d.as_str()),
            TargetAddr::Socket(_) => None,
        };
        let plan = self.resolve_dial_plan_for_smart_exit_id(
            exit_id,
            dst_host,
            dst.port(),
            true,
            dst.is_ipv6_literal(),
        )?;
        self.dial_udp_plan_with_deadline(&plan, dst, deadline).await
    }

    /// Dial TCP using a [`ResolvedDialPlan`]. For [`ResolvedDialPlan::SmartExit`],
    /// records failure in `SmartPathSelector`, immediately drops the failed candidate's
    /// load lease, fails over to the next healthy candidate, and attaches the winning
    /// candidate's RAII [`FlowLoadLease`] to the returned [`OutboundStream`] for the
    /// entire lifetime of the relay stream.
    #[cfg_attr(not(feature = "smart-route"), allow(unused_mut, unused_variables))]
    pub async fn dial_tcp_plan(
        &self,
        plan: &ResolvedDialPlan,
        dst: &TargetAddr,
    ) -> Result<OutboundStream> {
        match plan {
            ResolvedDialPlan::Direct(ob) | ResolvedDialPlan::Single(ob) => ob.dial_tcp(dst).await,
            ResolvedDialPlan::Reject => bail!("blocked by policy group (REJECT)"),
            ResolvedDialPlan::SmartExit {
                exit_id,
                display_name,
                is_udp,
                is_ipv6,
                dst_host,
                dst_port,
                #[cfg(feature = "smart-route")]
                traffic_class,
                primary,
                primary_path_id,
                #[cfg(feature = "smart-route")]
                primary_lease,
                #[cfg(feature = "smart-route")]
                primary_topology_epoch,
                ..
            } => {
                let mut tried: HashSet<String> = HashSet::new();
                #[cfg(feature = "smart-route")]
                let mut tried_route_ids: HashSet<String> = HashSet::new();
                let mut cur_ob = Arc::clone(primary);
                let mut cur_pid = primary_path_id.clone();
                #[cfg(feature = "smart-route")]
                let mut cur_lease: Option<Arc<FlowLoadLease>> = primary_lease.lock().take();
                #[cfg(feature = "smart-route")]
                let mut cur_epoch: u64 = *primary_topology_epoch;
                #[cfg(feature = "smart-route")]
                let eff_host: Option<&str> = dst_host.as_deref().or_else(|| match dst {
                    TargetAddr::Domain(d, _) => Some(d.as_str()),
                    TargetAddr::Socket(_) => None,
                });
                #[cfg(feature = "smart-route")]
                let eff_port: u16 = if *dst_port != 0 { *dst_port } else { dst.port() };
                #[cfg(not(feature = "smart-route"))]
                let _ = (dst_host, dst_port);
                let mut tried_direct = cur_pid
                    .as_deref()
                    .is_some_and(|id| id.starts_with("direct:"));
                let mut last_err: Option<anyhow::Error> = None;

                const SMART_CANDIDATE_DIAL_TIMEOUT: Duration = Duration::from_secs(12);
                for attempt in 0..MAX_SMART_FAILOVER_ATTEMPTS {
                    let started = Instant::now();
                    let dial_res = match tokio::time::timeout(
                        SMART_CANDIDATE_DIAL_TIMEOUT,
                        cur_ob.dial_tcp(dst),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(anyhow!(
                            "smart-route TCP dial to {} timed out after {}s",
                            dst.host_port_string(),
                            SMART_CANDIDATE_DIAL_TIMEOUT.as_secs()
                        )),
                    };
                    match dial_res {
                        Ok(stream) => {
                            #[cfg(feature = "smart-route")]
                            if let Some(ref pid) = cur_pid {
                                let rtt = started.elapsed().as_millis().max(1) as u32;
                                if self
                                    .smart_route
                                    .should_guard_first_byte_blackhole(exit_id, pid)
                                {
                                    // TCP connect alone is NOT downlink proof on blackholed links:
                                    // record dial RTT without clearing any active blackhole cooldown.
                                    let _ = self.smart_route.record_dial_rtt_for_epoch(
                                        cur_epoch,
                                        pid,
                                        rtt,
                                        Instant::now(),
                                    );
                                    let probe_url = self.inner.read().default_probe_url.clone();
                                    let confirm_probe = self.blackhole_confirm_coord.make_probe(
                                        cur_epoch,
                                        pid.clone(),
                                        Arc::clone(&cur_ob),
                                        probe_url,
                                        DEFAULT_FIRST_BYTE_CONFIRM_PROBE_TIMEOUT,
                                    );
                                    return Ok(Box::new(FirstByteBlackholeStream::new(
                                        stream,
                                        Arc::clone(&self.smart_route),
                                        pid.clone(),
                                        cur_epoch,
                                        DEFAULT_FIRST_BYTE_BLACKHOLE_TIMEOUT,
                                        cur_lease.take(),
                                        confirm_probe,
                                    )));
                                }
                                let _ = self.smart_route.record_probe_for_epoch(
                                    cur_epoch,
                                    pid,
                                    Some(rtt),
                                    0,
                                    Instant::now(),
                                );
                            }
                            #[cfg(feature = "smart-route")]
                            if let Some(lease) = cur_lease.take() {
                                return Ok(Box::new(LeasedOutboundStream {
                                    inner: stream,
                                    _lease: lease,
                                }));
                            }
                            return Ok(stream);
                        }
                        Err(e) => {
                            // Release failed attempt's load lease immediately before failover or return.
                            #[cfg(feature = "smart-route")]
                            {
                                drop(cur_lease.take());
                            }
                            // Never retry an authorization or quota denial as a transport failure!
                            if e.downcast_ref::<MhvfRejectionError>()
                                .is_some_and(|r| r.status.is_auth_or_quota_denial())
                            {
                                return Err(e);
                            }
                            tracing::debug!(
                                exit_id = %exit_id,
                                path_id = ?cur_pid,
                                target = %dst.host_port_string(),
                                error = %e,
                                "smart-route TCP dial failed; evaluating failover candidate"
                            );
                            last_err = Some(e);

                            #[cfg(feature = "smart-route")]
                            {
                                let now = Instant::now();
                                if let Some(pid) = cur_pid.take() {
                                    if let Some(rid) =
                                        self.smart_route.candidate_route_id(exit_id, &pid)
                                    {
                                        tried_route_ids.insert(rid);
                                    }
                                    let _ = self
                                        .smart_route
                                        .mark_unhealthy_for_epoch(cur_epoch, &pid, now);
                                    tried.insert(pid);
                                }
                                if attempt + 1 >= MAX_SMART_FAILOVER_ATTEMPTS {
                                    break;
                                }
                                let is_final_attempt = attempt + 2 >= MAX_SMART_FAILOVER_ATTEMPTS;
                                let hint = SmartFailoverHint {
                                    prefer_direct_fallback: is_final_attempt && !tried_direct,
                                    avoid_route_ids: if is_final_attempt {
                                        tried_route_ids.clone()
                                    } else {
                                        HashSet::new()
                                    },
                                };
                                if let Some((next_ob, next_pid, next_lease, next_epoch)) = self
                                    .bind_next_smart_candidate(
                                        exit_id,
                                        display_name,
                                        *traffic_class,
                                        eff_host,
                                        eff_port,
                                        *is_udp,
                                        *is_ipv6,
                                        &tried,
                                        &hint,
                                    )
                                {
                                    if next_pid.starts_with("direct:") {
                                        tried_direct = true;
                                    }
                                    cur_ob = next_ob;
                                    cur_pid = Some(next_pid);
                                    cur_lease = next_lease;
                                    cur_epoch = next_epoch;
                                    continue;
                                }
                            }
                            #[cfg(not(feature = "smart-route"))]
                            {
                                let _ = (display_name, is_udp, is_ipv6, &mut tried);
                            }
                            break;
                        }
                    }
                }

                Err(last_err.unwrap_or_else(|| {
                    anyhow!("no healthy candidate available for exit '{exit_id}'")
                }))
            }
        }
    }

    /// Dial UDP using a [`ResolvedDialPlan`] with immediate smart-route failover and
    /// stream-lifetime RAII [`FlowLoadLease`] tracking.
    pub async fn dial_udp_plan(
        &self,
        plan: &ResolvedDialPlan,
        dst: &TargetAddr,
    ) -> Result<Box<dyn OutboundUdpSocket>> {
        self.dial_udp_plan_with_deadline(plan, dst, Instant::now() + DEFAULT_UDP_DIAL_DEADLINE)
            .await
    }

    /// Dial UDP using a [`ResolvedDialPlan`] with a shared absolute [`Instant`] deadline across
    /// all failover attempts (P1-3) and epoch-fenced metric recording (P2-6).
    #[cfg_attr(not(feature = "smart-route"), allow(unused_mut, unused_variables))]
    pub async fn dial_udp_plan_with_deadline(
        &self,
        plan: &ResolvedDialPlan,
        dst: &TargetAddr,
        deadline: Instant,
    ) -> Result<Box<dyn OutboundUdpSocket>> {
        match plan {
            ResolvedDialPlan::Direct(ob) | ResolvedDialPlan::Single(ob) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    bail!("UDP outbound '{}' dial deadline expired", ob.name());
                }
                tokio::time::timeout(remaining, ob.dial_udp(dst))
                    .await
                    .map_err(|_| anyhow!("UDP outbound '{}' dial timed out", ob.name()))?
            }
            ResolvedDialPlan::Reject => bail!("blocked by policy group (REJECT)"),
            ResolvedDialPlan::SmartExit {
                exit_id,
                display_name,
                is_udp,
                is_ipv6,
                dst_host,
                dst_port,
                #[cfg(feature = "smart-route")]
                traffic_class,
                primary,
                primary_path_id,
                #[cfg(feature = "smart-route")]
                primary_lease,
                #[cfg(feature = "smart-route")]
                primary_topology_epoch,
                ..
            } => {
                let mut tried: HashSet<String> = HashSet::new();
                #[cfg(feature = "smart-route")]
                let mut tried_route_ids: HashSet<String> = HashSet::new();
                let mut cur_ob = Arc::clone(primary);
                let mut cur_pid = primary_path_id.clone();
                #[cfg(feature = "smart-route")]
                let mut cur_lease: Option<Arc<FlowLoadLease>> = primary_lease.lock().take();
                #[cfg(feature = "smart-route")]
                let mut cur_epoch: u64 = *primary_topology_epoch;
                #[cfg(feature = "smart-route")]
                let mut on_distinct_backup = false;
                #[cfg(feature = "smart-route")]
                let eff_host: Option<&str> = dst_host.as_deref().or_else(|| match dst {
                    TargetAddr::Domain(d, _) => Some(d.as_str()),
                    TargetAddr::Socket(_) => None,
                });
                #[cfg(feature = "smart-route")]
                let eff_port: u16 = if *dst_port != 0 { *dst_port } else { dst.port() };
                #[cfg(not(feature = "smart-route"))]
                let _ = (dst_host, dst_port);
                let mut tried_direct = cur_pid
                    .as_deref()
                    .is_some_and(|id| id.starts_with("direct:"));
                let mut last_err: Option<anyhow::Error> = None;

                for attempt in 0..MAX_SMART_FAILOVER_ATTEMPTS {
                    let started = Instant::now();
                    let remaining = deadline.saturating_duration_since(started);
                    if remaining.is_zero() {
                        #[cfg(feature = "smart-route")]
                        {
                            drop(cur_lease.take());
                        }
                        last_err = Some(anyhow!(
                            "smart-route UDP dial to {} exceeded shared deadline",
                            dst.host_port_string()
                        ));
                        break;
                    }
                    // P1-3: Initial primary attempts are capped <= 2.5s (2.4s) so up to 3 stalled
                    // primaries leave ample budget inside the 10s shared deadline for the backup!
                    #[cfg(feature = "smart-route")]
                    let allow_full_cap =
                        on_distinct_backup || attempt + 1 >= MAX_SMART_FAILOVER_ATTEMPTS;
                    #[cfg(not(feature = "smart-route"))]
                    let allow_full_cap = attempt + 1 >= MAX_SMART_FAILOVER_ATTEMPTS;
                    let per_attempt_cap = if allow_full_cap {
                        SMART_CANDIDATE_UDP_DIAL_TIMEOUT
                    } else {
                        SMART_CANDIDATE_UDP_DIAL_TIMEOUT.min(SMART_PRIMARY_UDP_ATTEMPT_TIMEOUT)
                    };
                    let attempt_timeout = per_attempt_cap.min(remaining);

                    let dial_res =
                        match tokio::time::timeout(attempt_timeout, cur_ob.dial_udp(dst)).await {
                            Ok(res) => res,
                            Err(_) => Err(anyhow!(
                                "smart-route UDP dial to {} timed out after {}ms",
                                dst.host_port_string(),
                                attempt_timeout.as_millis()
                            )),
                        };
                    match dial_res {
                        Ok(sock) => {
                            #[cfg(feature = "smart-route")]
                            if let Some(ref pid) = cur_pid {
                                let rtt = started.elapsed().as_millis().max(1) as u32;
                                if self
                                    .smart_route
                                    .should_guard_first_byte_blackhole(exit_id, pid)
                                {
                                    // Local UDP socket creation carries zero downlink data-plane
                                    // proof; never clear an active TCP blackhole cooldown!
                                    let _ = self.smart_route.record_dial_rtt_for_epoch(
                                        cur_epoch,
                                        pid,
                                        rtt,
                                        Instant::now(),
                                    );
                                } else {
                                    let _ = self.smart_route.record_probe_for_epoch(
                                        cur_epoch,
                                        pid,
                                        Some(rtt),
                                        0,
                                        Instant::now(),
                                    );
                                }
                            }
                            #[cfg(feature = "smart-route")]
                            if let Some(lease) = cur_lease.take() {
                                return Ok(Box::new(LeasedUdpSocket {
                                    inner: sock,
                                    _lease: lease,
                                }));
                            }
                            return Ok(sock);
                        }
                        Err(e) => {
                            #[cfg(feature = "smart-route")]
                            {
                                drop(cur_lease.take());
                            }
                            // Never retry an authorization or quota denial as a transport failure!
                            if e.downcast_ref::<MhvfRejectionError>()
                                .is_some_and(|r| r.status.is_auth_or_quota_denial())
                            {
                                return Err(e);
                            }
                            tracing::debug!(
                                exit_id = %exit_id,
                                path_id = ?cur_pid,
                                target = %dst.host_port_string(),
                                error = %e,
                                "smart-route UDP dial failed; evaluating failover candidate"
                            );
                            last_err = Some(e);

                            #[cfg(feature = "smart-route")]
                            {
                                let now = Instant::now();
                                if let Some(pid) = cur_pid.take() {
                                    if let Some(rid) =
                                        self.smart_route.candidate_route_id(exit_id, &pid)
                                    {
                                        tried_route_ids.insert(rid);
                                    }
                                    let _ = self
                                        .smart_route
                                        .mark_unhealthy_for_epoch(cur_epoch, &pid, now);
                                    tried.insert(pid);
                                }
                                if attempt + 1 >= MAX_SMART_FAILOVER_ATTEMPTS
                                    || deadline.saturating_duration_since(now).is_zero()
                                {
                                    break;
                                }
                                // P1-3: Activate distinct backup-chain preference after attempt 2
                                // (i.e. after attempts 0 & 1 have failed) so a broken multi-proto
                                // primary chain switches to the healthy backup chain immediately!
                                let prefer_distinct_backup = attempt >= 1;
                                let hint = SmartFailoverHint {
                                    prefer_direct_fallback: prefer_distinct_backup && !tried_direct,
                                    avoid_route_ids: if prefer_distinct_backup {
                                        tried_route_ids.clone()
                                    } else {
                                        HashSet::new()
                                    },
                                };
                                if let Some((next_ob, next_pid, next_lease, next_epoch)) = self
                                    .bind_next_smart_candidate(
                                        exit_id,
                                        display_name,
                                        *traffic_class,
                                        eff_host,
                                        eff_port,
                                        *is_udp,
                                        *is_ipv6,
                                        &tried,
                                        &hint,
                                    )
                                {
                                    if next_pid.starts_with("direct:") {
                                        tried_direct = true;
                                    }
                                    on_distinct_backup = prefer_distinct_backup
                                        && !self
                                            .smart_route
                                            .candidate_route_id(exit_id, &next_pid)
                                            .is_some_and(|rid| tried_route_ids.contains(&rid));
                                    cur_ob = next_ob;
                                    cur_pid = Some(next_pid);
                                    cur_lease = next_lease;
                                    cur_epoch = next_epoch;
                                    continue;
                                }
                            }
                            #[cfg(not(feature = "smart-route"))]
                            {
                                let _ = (display_name, is_udp, is_ipv6, &mut tried);
                            }
                            break;
                        }
                    }
                }

                Err(last_err.unwrap_or_else(|| {
                    anyhow!("no healthy UDP candidate available for exit '{exit_id}'")
                }))
            }
        }
    }

    #[cfg(feature = "smart-route")]
    #[allow(clippy::too_many_arguments)]
    fn bind_next_smart_candidate(
        &self,
        exit_id: &str,
        display_name: &str,
        traffic_class: TrafficClass,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
        excluded: &HashSet<String>,
        hint: &SmartFailoverHint,
    ) -> Option<(Arc<dyn Outbound>, String, Option<Arc<FlowLoadLease>>, u64)> {
        let binding = self.smart_route.bind_sticky_flow_classified(
            exit_id,
            traffic_class,
            dst_host,
            dst_port,
            is_udp,
            is_ipv6,
            excluded,
            hint,
            Instant::now(),
        )?;
        let path_id = binding.path.id.clone();
        let lease = binding.load_lease.clone();
        let topo_epoch = binding.topology_epoch;
        let cand = self
            .overlay
            .lookup_approved_exit(exit_id)
            .unwrap_or_else(|| ExitNodeCandidate {
                node_id: exit_id.to_string(),
                name: display_name.to_string(),
                overlay_ip: match &binding.path.kind {
                    CandidatePathKind::DirectOverlayMhvf { overlay_addr, .. }
                    | CandidatePathKind::EntryTransit {
                        exit_overlay_addr: overlay_addr,
                        ..
                    } => overlay_addr.ip().to_string(),
                    CandidatePathKind::ChainTransit {
                        hop0_overlay_addr, ..
                    } => hop0_overlay_addr.ip().to_string(),
                    CandidatePathKind::DirectExitEndpoint { endpoint, .. } => endpoint.host.clone(),
                },
                online: true,
                rtt_ms: None,
            });
        let st = self.inner.read();
        let route = self.materialize_smart_binding(&st, cand, binding)?;
        let ob: Arc<dyn Outbound> = match route {
            ResolvedRoute::Direct(ob) | ResolvedRoute::Proxy(ob) => ob,
            ResolvedRoute::MeshExit { outbound, .. } => outbound,
            ResolvedRoute::Reject => return None,
        };
        Some((ob, path_id, lease, topo_epoch))
    }

    fn is_member_hard_exhausted(
        &self,
        st: &PolicyGroupState,
        member: &str,
        is_udp: bool,
        is_ipv6: bool,
    ) -> bool {
        #[cfg(feature = "smart-route")]
        {
            if let Some(eid) = resolve_canonical_exit_alias(st, member) {
                return self
                    .smart_route
                    .is_exit_hard_exhausted_for_transport(&eid, is_udp, is_ipv6);
            }
            self.smart_route
                .is_exit_hard_exhausted_for_transport(member, is_udp, is_ipv6)
        }
        #[cfg(not(feature = "smart-route"))]
        {
            let _ = (st, member, is_udp, is_ipv6);
            false
        }
    }

    fn pick_non_exhausted_group_member(
        &self,
        st: &PolicyGroupState,
        grp: &GroupRuntime,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Option<String> {
        let is_healthy = |name: &str| {
            grp.latencies
                .get(name)
                .map(|l| l.rtt_ms.is_some())
                .unwrap_or(true)
        };
        match grp.kind {
            PolicyGroupKind::UrlTest => grp
                .proxies
                .iter()
                .filter(|m| {
                    is_healthy(m.as_ref())
                        && !self.is_member_hard_exhausted(st, m.as_ref(), is_udp, is_ipv6)
                })
                .min_by_key(|m| {
                    grp.latencies
                        .get(m.as_ref())
                        .and_then(|l| l.rtt_ms)
                        .unwrap_or(u32::MAX)
                })
                .map(|m| m.to_string()),
            PolicyGroupKind::Fallback => grp
                .proxies
                .iter()
                .find(|m| {
                    is_healthy(m.as_ref())
                        && !self.is_member_hard_exhausted(st, m.as_ref(), is_udp, is_ipv6)
                })
                .map(|m| m.to_string()),
            PolicyGroupKind::Select | PolicyGroupKind::LoadBalance => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_dial_plan_locked(
        &self,
        st: &PolicyGroupState,
        target: &str,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
        acquire_lease: bool,
        depth: usize,
    ) -> Result<ResolvedDialPlan> {
        if depth >= MAX_GROUP_DEPTH {
            bail!("policy group cycle detected resolving '{target}'");
        }
        if target.eq_ignore_ascii_case("DIRECT") {
            return Ok(ResolvedDialPlan::Direct(self.direct.clone()));
        }
        if target.eq_ignore_ascii_case("REJECT") {
            return Ok(ResolvedDialPlan::Reject);
        }

        if let Some(grp) = st.groups.get(target) {
            if grp.kind == PolicyGroupKind::LoadBalance {
                let healthy: Vec<&str> = if grp.latencies.is_empty() {
                    grp.proxies.iter().map(Arc::as_ref).collect()
                } else {
                    grp.proxies
                        .iter()
                        .filter(|m| {
                            grp.latencies
                                .get(m.as_ref())
                                .map(|l| l.rtt_ms.is_some())
                                .unwrap_or(true)
                        })
                        .map(Arc::as_ref)
                        .collect()
                };
                if healthy.is_empty() {
                    bail!(
                        "load-balance group '{}' has no healthy members (failing closed)",
                        target
                    );
                }
                let non_exhausted: Vec<&str> = healthy
                    .iter()
                    .copied()
                    .filter(|m| !self.is_member_hard_exhausted(st, m, is_udp, is_ipv6))
                    .collect();
                let pool = if !non_exhausted.is_empty() {
                    non_exhausted
                } else {
                    healthy
                };
                let idx = grp.lb_cursor.fetch_add(1, Ordering::Relaxed) % pool.len();
                let chosen = pool[idx];
                return self.resolve_dial_plan_locked(
                    st,
                    chosen,
                    dst_host,
                    dst_port,
                    is_udp,
                    is_ipv6,
                    acquire_lease,
                    depth + 1,
                );
            }

            let selected_owned: Option<String> =
                if matches!(grp.kind, PolicyGroupKind::UrlTest | PolicyGroupKind::Fallback)
                    && grp
                        .selected
                        .as_deref()
                        .is_some_and(|sel| self.is_member_hard_exhausted(st, sel, is_udp, is_ipv6))
                {
                    self.pick_non_exhausted_group_member(st, grp, is_udp, is_ipv6)
                } else {
                    None
                };
            let chosen = selected_owned
                .as_deref()
                .or(grp.selected.as_deref())
                .ok_or_else(|| {
                    anyhow!(
                        "policy group '{}' has no available healthy member (failing closed; refusing DIRECT fallback)",
                        target
                    )
                })?;
            return self.resolve_dial_plan_locked(
                st,
                chosen,
                dst_host,
                dst_port,
                is_udp,
                is_ipv6,
                acquire_lease,
                depth + 1,
            );
        }

        #[cfg(feature = "smart-route")]
        let traffic_class = TrafficClass::classify(dst_host, dst_port, is_udp);

        if let Some(exit_ob) = st.exit_outbounds.get(target) {
            let cand = exit_ob.verify_approved_exit()?;
            #[cfg(feature = "smart-route")]
            if let Some((route, path_id, lease, topo_epoch)) = self
                .resolve_smart_exit_classified_locked(
                    st,
                    &cand,
                    traffic_class,
                    dst_host,
                    dst_port,
                    is_udp,
                    is_ipv6,
                    acquire_lease,
                )?
            {
                let (primary, mesh_exit) = match route {
                    ResolvedRoute::MeshExit { outbound, .. } => {
                        (outbound.clone() as Arc<dyn Outbound>, Some(outbound))
                    }
                    ResolvedRoute::Proxy(ob) | ResolvedRoute::Direct(ob) => (ob, None),
                    ResolvedRoute::Reject => return Ok(ResolvedDialPlan::Reject),
                };
                return Ok(ResolvedDialPlan::SmartExit {
                    exit_id: cand.node_id,
                    display_name: cand.name,
                    is_udp,
                    is_ipv6,
                    dst_host: dst_host.map(str::to_string),
                    dst_port,
                    traffic_class,
                    primary,
                    primary_path_id: Some(path_id),
                    primary_lease: SyncMutex::new(lease),
                    primary_topology_epoch: topo_epoch,
                    mesh_exit,
                });
            }
            return Ok(ResolvedDialPlan::SmartExit {
                exit_id: cand.node_id,
                display_name: cand.name,
                is_udp,
                is_ipv6,
                dst_host: dst_host.map(str::to_string),
                dst_port,
                #[cfg(feature = "smart-route")]
                traffic_class,
                primary: Arc::clone(exit_ob) as Arc<dyn Outbound>,
                primary_path_id: None,
                #[cfg(feature = "smart-route")]
                primary_lease: SyncMutex::new(None),
                #[cfg(feature = "smart-route")]
                primary_topology_epoch: self.smart_route.topology_epoch(),
                mesh_exit: Some(Arc::clone(exit_ob)),
            });
        }

        if let Some(ob) = st.outbounds.get(target) {
            #[cfg(feature = "smart-route")]
            if let Some(exit_id) = st.exit_name_to_id.get(target) {
                if let Some(cand) = self.overlay.lookup_approved_exit(exit_id) {
                    if !cand.online {
                        bail!(
                            "MeshHarbor exit node '{}' ({}) is offline; failing closed",
                            cand.name,
                            cand.node_id
                        );
                    }
                    if let Some((route, path_id, lease, topo_epoch)) = self
                        .resolve_smart_exit_classified_locked(
                            st,
                            &cand,
                            traffic_class,
                            dst_host,
                            dst_port,
                            is_udp,
                            is_ipv6,
                            acquire_lease,
                        )?
                    {
                        let (primary, mesh_exit) = match route {
                            ResolvedRoute::MeshExit { outbound, .. } => {
                                (outbound.clone() as Arc<dyn Outbound>, Some(outbound))
                            }
                            ResolvedRoute::Proxy(p) | ResolvedRoute::Direct(p) => (p, None),
                            ResolvedRoute::Reject => return Ok(ResolvedDialPlan::Reject),
                        };
                        return Ok(ResolvedDialPlan::SmartExit {
                            exit_id: cand.node_id,
                            display_name: cand.name,
                            is_udp,
                            is_ipv6,
                            dst_host: dst_host.map(str::to_string),
                            dst_port,
                            traffic_class,
                            primary,
                            primary_path_id: Some(path_id),
                            primary_lease: SyncMutex::new(lease),
                            primary_topology_epoch: topo_epoch,
                            mesh_exit,
                        });
                    }
                    return Ok(ResolvedDialPlan::SmartExit {
                        exit_id: cand.node_id,
                        display_name: cand.name,
                        is_udp,
                        is_ipv6,
                        dst_host: dst_host.map(str::to_string),
                        dst_port,
                        traffic_class,
                        primary: Arc::clone(ob),
                        primary_path_id: None,
                        primary_lease: SyncMutex::new(None),
                        primary_topology_epoch: self.smart_route.topology_epoch(),
                        mesh_exit: None,
                    });
                } else if let Some((route, path_id, lease, topo_epoch)) = self
                    .resolve_smart_exit_by_id_classified_locked(
                        st,
                        exit_id,
                        target,
                        traffic_class,
                        dst_host,
                        dst_port,
                        is_udp,
                        is_ipv6,
                        acquire_lease,
                    )?
                {
                    let (primary, mesh_exit) = match route {
                        ResolvedRoute::MeshExit { outbound, .. } => {
                            (outbound.clone() as Arc<dyn Outbound>, Some(outbound))
                        }
                        ResolvedRoute::Proxy(p) | ResolvedRoute::Direct(p) => (p, None),
                        ResolvedRoute::Reject => return Ok(ResolvedDialPlan::Reject),
                    };
                    return Ok(ResolvedDialPlan::SmartExit {
                        exit_id: exit_id.clone(),
                        display_name: target.to_string(),
                        is_udp,
                        is_ipv6,
                        dst_host: dst_host.map(str::to_string),
                        dst_port,
                        traffic_class,
                        primary,
                        primary_path_id: Some(path_id),
                        primary_lease: SyncMutex::new(lease),
                        primary_topology_epoch: topo_epoch,
                        mesh_exit,
                    });
                }
            }
            return Ok(ResolvedDialPlan::Single(Arc::clone(ob)));
        }

        bail!(
            "selected outbound or exit node '{}' is unavailable or revoked (failing closed; refusing DIRECT fallback)",
            target
        )
    }

    fn resolve_locked(
        &self,
        st: &PolicyGroupState,
        target: &str,
        is_udp: bool,
        is_ipv6: bool,
        advance_lb_cursor: bool,
        depth: usize,
    ) -> Result<ResolvedRoute> {
        if depth >= MAX_GROUP_DEPTH {
            bail!("policy group cycle detected resolving '{target}'");
        }
        if target.eq_ignore_ascii_case("DIRECT") {
            return Ok(ResolvedRoute::Direct(self.direct_outbound()));
        }
        if target.eq_ignore_ascii_case("REJECT") {
            return Ok(ResolvedRoute::Reject);
        }

        if let Some(grp) = st.groups.get(target) {
            if grp.kind == PolicyGroupKind::LoadBalance {
                let healthy: Vec<&str> = if grp.latencies.is_empty() {
                    grp.proxies.iter().map(Arc::as_ref).collect()
                } else {
                    grp.proxies
                        .iter()
                        .filter(|m| {
                            grp.latencies
                                .get(m.as_ref())
                                .map(|l| l.rtt_ms.is_some())
                                .unwrap_or(true)
                        })
                        .map(Arc::as_ref)
                        .collect()
                };
                if healthy.is_empty() {
                    bail!(
                        "load-balance group '{}' has no healthy members (failing closed)",
                        target
                    );
                }
                let non_exhausted: Vec<&str> = healthy
                    .iter()
                    .copied()
                    .filter(|m| !self.is_member_hard_exhausted(st, m, is_udp, is_ipv6))
                    .collect();
                let pool = if !non_exhausted.is_empty() {
                    non_exhausted
                } else {
                    healthy
                };
                let idx = if advance_lb_cursor {
                    grp.lb_cursor.fetch_add(1, Ordering::Relaxed) % pool.len()
                } else {
                    grp.lb_cursor.load(Ordering::Relaxed) % pool.len()
                };
                let chosen = pool[idx];
                return self.resolve_locked(
                    st,
                    chosen,
                    is_udp,
                    is_ipv6,
                    advance_lb_cursor,
                    depth + 1,
                );
            }

            let selected_owned: Option<String> =
                if matches!(grp.kind, PolicyGroupKind::UrlTest | PolicyGroupKind::Fallback)
                    && grp
                        .selected
                        .as_deref()
                        .is_some_and(|sel| self.is_member_hard_exhausted(st, sel, is_udp, is_ipv6))
                {
                    self.pick_non_exhausted_group_member(st, grp, is_udp, is_ipv6)
                } else {
                    None
                };
            let chosen = selected_owned
                .as_deref()
                .or(grp.selected.as_deref())
                .ok_or_else(|| {
                    anyhow!(
                        "policy group '{}' has no available healthy member (failing closed; refusing DIRECT fallback)",
                        target
                    )
                })?;
            return self.resolve_locked(
                st,
                chosen,
                is_udp,
                is_ipv6,
                advance_lb_cursor,
                depth + 1,
            );
        }

        // Check if target is a MeshHarbor Exit Node (either from live sync or template MeshFlowExit)
        if let Some(exit_ob) = st.exit_outbounds.get(target) {
            // Re-verify live approval & online status on every resolve (Codex P1)!
            let cand = exit_ob.verify_approved_exit()?;
            #[cfg(feature = "smart-route")]
            if let Some(smart_route) =
                self.resolve_smart_exit_locked(st, &cand, is_udp, is_ipv6)?
            {
                return Ok(smart_route);
            }
            return Ok(ResolvedRoute::MeshExit {
                outbound: Arc::clone(exit_ob),
                candidate: cand,
            });
        }

        if let Some(ob) = st.outbounds.get(target) {
            #[cfg(feature = "smart-route")]
            if let Some(exit_id) = st.exit_name_to_id.get(target) {
                if let Some(cand) = self.overlay.lookup_approved_exit(exit_id) {
                    if !cand.online {
                        bail!(
                            "MeshHarbor exit node '{}' ({}) is offline; failing closed",
                            cand.name,
                            cand.node_id
                        );
                    }
                    if let Some(smart_route) =
                        self.resolve_smart_exit_locked(st, &cand, is_udp, is_ipv6)?
                    {
                        return Ok(smart_route);
                    }
                } else if let Some(smart_route) =
                    self.resolve_smart_exit_by_id_locked(st, exit_id, target, is_udp, is_ipv6)?
                {
                    return Ok(smart_route);
                }
            }
            return Ok(ResolvedRoute::Proxy(Arc::clone(ob)));
        }

        bail!(
            "selected outbound or exit node '{}' is unavailable or revoked (failing closed; refusing DIRECT fallback)",
            target
        )
    }

    #[cfg(feature = "smart-route")]
    fn resolve_smart_exit_locked(
        &self,
        st: &PolicyGroupState,
        cand: &ExitNodeCandidate,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<Option<ResolvedRoute>> {
        match self.smart_route.evaluate_decision_unleased(
            &cand.node_id,
            is_udp,
            is_ipv6,
            Instant::now(),
        ) {
            SmartRouteDecision::NoPolicy => Ok(None),
            SmartRouteDecision::Denied(reason) => bail!("{reason}"),
            SmartRouteDecision::Selected(binding) => {
                let path_id = binding.path.id.clone();
                let route = self
                    .materialize_smart_binding(st, cand.clone(), binding)
                    .ok_or_else(|| {
                        anyhow!(
                            "failed to materialize authorized smart-route candidate '{path_id}' for exit '{}'",
                            cand.node_id
                        )
                    })?;
                Ok(Some(route))
            }
        }
    }

    #[cfg(feature = "smart-route")]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn resolve_smart_exit_classified_locked(
        &self,
        st: &PolicyGroupState,
        cand: &ExitNodeCandidate,
        traffic_class: TrafficClass,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
        acquire_lease: bool,
    ) -> Result<Option<(ResolvedRoute, String, Option<Arc<FlowLoadLease>>, u64)>> {
        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        match self.smart_route.bind_sticky_flow_decision_classified_ex(
            &cand.node_id,
            traffic_class,
            dst_host,
            dst_port,
            is_udp,
            is_ipv6,
            &empty,
            &hint,
            acquire_lease,
            Instant::now(),
        ) {
            SmartRouteDecision::NoPolicy => Ok(None),
            SmartRouteDecision::Denied(reason) => bail!("{reason}"),
            SmartRouteDecision::Selected(binding) => {
                let path_id = binding.path.id.clone();
                let lease = binding.load_lease.clone();
                let topo_epoch = binding.topology_epoch;
                let route = self
                    .materialize_smart_binding(st, cand.clone(), binding)
                    .ok_or_else(|| {
                        anyhow!(
                            "failed to materialize authorized smart-route candidate '{path_id}' for exit '{}'",
                            cand.node_id
                        )
                    })?;
                Ok(Some((route, path_id, lease, topo_epoch)))
            }
        }
    }

    #[cfg(feature = "smart-route")]
    fn resolve_smart_exit_by_id_locked(
        &self,
        st: &PolicyGroupState,
        exit_id: &str,
        display_name: &str,
        is_udp: bool,
        is_ipv6: bool,
    ) -> Result<Option<ResolvedRoute>> {
        match self
            .smart_route
            .evaluate_decision_unleased(exit_id, is_udp, is_ipv6, Instant::now())
        {
            SmartRouteDecision::NoPolicy => Ok(None),
            SmartRouteDecision::Denied(reason) => bail!("{reason}"),
            SmartRouteDecision::Selected(binding) => {
                let path_id = binding.path.id.clone();
                let cand = ExitNodeCandidate {
                    node_id: exit_id.to_string(),
                    name: display_name.to_string(),
                    overlay_ip: match &binding.path.kind {
                        CandidatePathKind::DirectOverlayMhvf { overlay_addr, .. }
                        | CandidatePathKind::EntryTransit {
                            exit_overlay_addr: overlay_addr,
                            ..
                        } => overlay_addr.ip().to_string(),
                        CandidatePathKind::ChainTransit {
                            hop0_overlay_addr, ..
                        } => hop0_overlay_addr.ip().to_string(),
                        CandidatePathKind::DirectExitEndpoint { endpoint, .. } => {
                            endpoint.host.clone()
                        }
                    },
                    online: true,
                    rtt_ms: None,
                };
                let route = self
                    .materialize_smart_binding(st, cand, binding)
                    .ok_or_else(|| {
                        anyhow!(
                            "failed to materialize authorized smart-route candidate '{path_id}' for exit '{exit_id}'"
                        )
                    })?;
                Ok(Some(route))
            }
        }
    }

    #[cfg(feature = "smart-route")]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn resolve_smart_exit_by_id_classified_locked(
        &self,
        st: &PolicyGroupState,
        exit_id: &str,
        display_name: &str,
        traffic_class: TrafficClass,
        dst_host: Option<&str>,
        dst_port: u16,
        is_udp: bool,
        is_ipv6: bool,
        acquire_lease: bool,
    ) -> Result<Option<(ResolvedRoute, String, Option<Arc<FlowLoadLease>>, u64)>> {
        let empty = HashSet::new();
        let hint = SmartFailoverHint::default();
        match self.smart_route.bind_sticky_flow_decision_classified_ex(
            exit_id,
            traffic_class,
            dst_host,
            dst_port,
            is_udp,
            is_ipv6,
            &empty,
            &hint,
            acquire_lease,
            Instant::now(),
        ) {
            SmartRouteDecision::NoPolicy => Ok(None),
            SmartRouteDecision::Denied(reason) => bail!("{reason}"),
            SmartRouteDecision::Selected(binding) => {
                let path_id = binding.path.id.clone();
                let lease = binding.load_lease.clone();
                let topo_epoch = binding.topology_epoch;
                let cand = ExitNodeCandidate {
                    node_id: exit_id.to_string(),
                    name: display_name.to_string(),
                    overlay_ip: match &binding.path.kind {
                        CandidatePathKind::DirectOverlayMhvf { overlay_addr, .. }
                        | CandidatePathKind::EntryTransit {
                            exit_overlay_addr: overlay_addr,
                            ..
                        } => overlay_addr.ip().to_string(),
                        CandidatePathKind::ChainTransit {
                            hop0_overlay_addr, ..
                        } => hop0_overlay_addr.ip().to_string(),
                        CandidatePathKind::DirectExitEndpoint { endpoint, .. } => {
                            endpoint.host.clone()
                        }
                    },
                    online: true,
                    rtt_ms: None,
                };
                let route = self
                    .materialize_smart_binding(st, cand, binding)
                    .ok_or_else(|| {
                        anyhow!(
                            "failed to materialize authorized smart-route candidate '{path_id}' for exit '{exit_id}'"
                        )
                    })?;
                Ok(Some((route, path_id, lease, topo_epoch)))
            }
        }
    }

    #[cfg(feature = "smart-route")]
    fn materialize_smart_binding(
        &self,
        st: &PolicyGroupState,
        cand: ExitNodeCandidate,
        binding: StickyFlowBinding,
    ) -> Option<ResolvedRoute> {
        match binding.path.kind {
            CandidatePathKind::DirectOverlayMhvf { overlay_addr, .. } => {
                let flow_cfg = MeshFlowDialConfig {
                    mode: MeshFlowRouteMode::DirectExit {
                        exit_addr: overlay_addr,
                    },
                    user_token: Some(binding.user_token),
                    cred_rev: binding.credential_rev,
                    supports_ipv6: binding.path.caps.ipv6,
                    prefer_flow_mode: false,
                };
                let ob = Arc::new(MeshExitOutbound::with_flow_config(
                    cand.name.clone(),
                    Some(cand.node_id.clone()),
                    Arc::clone(&self.overlay),
                    Arc::clone(&self.binder),
                    st.remote_dns.clone(),
                    Some(flow_cfg),
                ));
                Some(ResolvedRoute::MeshExit {
                    outbound: ob,
                    candidate: cand,
                })
            }
            CandidatePathKind::DirectExitEndpoint { .. } => {
                let ob = st.smart_endpoint_outbounds.get(&binding.path.id)?;
                Some(ResolvedRoute::Proxy(Arc::clone(ob)))
            }
            CandidatePathKind::EntryTransit {
                exit_id,
                entry_endpoint,
                exit_overlay_addr,
                ..
            } => {
                let mode = if entry_endpoint.protocol.eq_ignore_ascii_case("mhvf1") {
                    let ip: std::net::IpAddr = entry_endpoint.host.parse().ok()?;
                    MeshFlowRouteMode::TransitEntry {
                        entry_addr: SocketAddr::new(ip, entry_endpoint.port),
                        target_exit_id: exit_id,
                    }
                } else {
                    let entry_ob = st.smart_endpoint_outbounds.get(&binding.path.id)?;
                    MeshFlowRouteMode::ViaEntryOutbound {
                        entry_outbound: Arc::clone(entry_ob),
                        exit_overlay_addr,
                    }
                };
                let flow_cfg = MeshFlowDialConfig {
                    mode,
                    user_token: Some(binding.user_token),
                    cred_rev: binding.credential_rev,
                    supports_ipv6: binding.path.caps.ipv6,
                    prefer_flow_mode: true,
                };
                let ob = Arc::new(MeshExitOutbound::with_flow_config(
                    cand.name.clone(),
                    Some(cand.node_id.clone()),
                    Arc::clone(&self.overlay),
                    Arc::clone(&self.binder),
                    st.remote_dns.clone(),
                    Some(flow_cfg),
                ));
                Some(ResolvedRoute::MeshExit {
                    outbound: ob,
                    candidate: cand,
                })
            }
            CandidatePathKind::ChainTransit {
                exit_id,
                route_id,
                policy_rev,
                hop0_endpoint,
                hop0_overlay_addr,
                ..
            } => {
                let (entry_outbound, hop0_addr) =
                    if hop0_endpoint.protocol.eq_ignore_ascii_case("mhvf1") {
                        let ip: std::net::IpAddr = hop0_endpoint.host.parse().ok()?;
                        (None, SocketAddr::new(ip, hop0_endpoint.port))
                    } else {
                        let entry_ob = st.smart_endpoint_outbounds.get(&binding.path.id)?;
                        (Some(Arc::clone(entry_ob)), hop0_overlay_addr)
                    };
                let flow_cfg = MeshFlowDialConfig {
                    mode: MeshFlowRouteMode::ChainTransit {
                        entry_outbound,
                        hop0_overlay_addr: hop0_addr,
                        route_id,
                        policy_rev,
                        target_exit_id: exit_id,
                    },
                    user_token: Some(binding.user_token),
                    cred_rev: binding.credential_rev,
                    supports_ipv6: binding.path.caps.ipv6,
                    prefer_flow_mode: true,
                };
                let ob = Arc::new(MeshExitOutbound::with_flow_config(
                    cand.name.clone(),
                    Some(cand.node_id.clone()),
                    Arc::clone(&self.overlay),
                    Arc::clone(&self.binder),
                    st.remote_dns.clone(),
                    Some(flow_cfg),
                ));
                Some(ResolvedRoute::MeshExit {
                    outbound: ob,
                    candidate: cand,
                })
            }
        }
    }

    /// Return lists of policy-group names that currently resolve to `DIRECT` or `REJECT`
    /// so `SplitDnsEngine` handles template base groups (`🧭 国内优先`, `🛡 广告拦截`) accurately.
    pub fn direct_and_reject_group_names(&self) -> (Vec<String>, Vec<String>) {
        let st = self.inner.read();
        let mut directs = Vec::new();
        let mut rejects = Vec::new();
        for name in st.groups.keys() {
            match self.resolve_locked(&st, name, false, false, false, 0) {
                Ok(ResolvedRoute::Direct(_)) => directs.push(name.clone()),
                Ok(ResolvedRoute::Reject) => rejects.push(name.clone()),
                _ => {}
            }
        }
        (directs, rejects)
    }

    /// Return the clean [`SelectedPathSummary`] for the currently active Exit Node (if any).
    pub fn active_path_summary(
        &self,
        active_group: &str,
        active_outbound: Option<&str>,
    ) -> Option<SelectedPathSummary> {
        #[cfg(feature = "smart-route")]
        {
            self.smart_route
                .set_overlay_reachable(self.overlay.overlay_tcp_reachable());
            let target = active_outbound.unwrap_or(active_group);
            let exit_id = match self.peek_for_transport(target, false, false) {
                Ok(ResolvedRoute::MeshExit { candidate, .. }) => Some(candidate.node_id),
                Ok(ResolvedRoute::Proxy(ob)) => {
                    ob.mesh_exit_selector().map(str::to_string).or_else(|| {
                        let st = self.inner.read();
                        st.smart_candidate_exit_id
                            .get(ob.name())
                            .or_else(|| st.exit_name_to_id.get(ob.name()))
                            .cloned()
                    })
                }
                Ok(ResolvedRoute::Direct(_)) | Ok(ResolvedRoute::Reject) => None,
                Err(_) => {
                    // If transport materialization failed (e.g. an endpoint key couldn't be built),
                    // still surface the selected exit's SmartPathSummary when the leaf target maps
                    // to an online exit; strict `fallback_to_auto=false` denials still return `None`
                    // from `selected_path_summary(&exit_id)` below.
                    let st = self.inner.read();
                    let mut cur = target;
                    for _ in 0..MAX_GROUP_DEPTH {
                        if let Some(grp) = st.groups.get(cur) {
                            cur = grp.selected.as_deref()?;
                        } else {
                            break;
                        }
                    }
                    let eid = st
                        .exit_name_to_id
                        .get(cur)
                        .or_else(|| st.smart_candidate_exit_id.get(cur))
                        .cloned()
                        .or_else(|| {
                            st.exit_outbounds
                                .get(cur)
                                .and_then(|ob| ob.mesh_exit_selector().map(str::to_string))
                        })?;
                    if let Some(cand) = self.overlay.lookup_approved_exit(&eid)
                        && !cand.online
                    {
                        return None;
                    }
                    Some(eid)
                }
            }?;
            self.smart_route.selected_path_summary(&exit_id)
        }
        #[cfg(not(feature = "smart-route"))]
        {
            let _ = (active_group, active_outbound);
            None
        }
    }

    /// Resolve `(active_group, active_outbound)` to a canonical leaf target identifier
    /// so callers (e.g. `VpnEngine::select_group_member_with_activation`) can compare
    /// whether clearing a redundant `active_outbound` override actually changes the
    /// effective route.
    pub fn resolved_effective_target(
        &self,
        active_group: &str,
        active_outbound: Option<&str>,
    ) -> Option<String> {
        let target = active_outbound.unwrap_or(active_group);
        match self.resolve(target) {
            Ok(ResolvedRoute::Direct(_)) => Some("DIRECT".to_string()),
            Ok(ResolvedRoute::Reject) => Some("REJECT".to_string()),
            Ok(ResolvedRoute::Proxy(ob)) => Some(format!("proxy:{}", ob.name())),
            Ok(ResolvedRoute::MeshExit { candidate, .. }) => {
                Some(format!("exit:{}", candidate.node_id))
            }
            Err(_) => {
                let st = self.inner.read();
                let mut cur = target;
                for _ in 0..MAX_GROUP_DEPTH {
                    if let Some(grp) = st.groups.get(cur) {
                        cur = grp.selected.as_deref()?;
                    } else {
                        break;
                    }
                }
                if let Some(eid) = resolve_canonical_exit_alias(&st, cur) {
                    Some(format!("exit:{eid}"))
                } else {
                    Some(format!("leaf:{cur}"))
                }
            }
        }
    }

    /// Return the resolved active display name for `status_snapshot()`.
    pub fn active_display_name(
        &self,
        active_group: &str,
        active_outbound: Option<&str>,
    ) -> Option<String> {
        let target = active_outbound.unwrap_or(active_group);
        match self.resolve(target) {
            Ok(ResolvedRoute::Direct(_)) => Some("DIRECT".to_string()),
            Ok(ResolvedRoute::Reject) => Some("REJECT".to_string()),
            Ok(ResolvedRoute::Proxy(ob)) => {
                let st = self.inner.read();
                Some(
                    st.smart_candidate_display_name
                        .get(ob.name())
                        .cloned()
                        .unwrap_or_else(|| ob.name().to_string()),
                )
            }
            Ok(ResolvedRoute::MeshExit { candidate, .. }) => Some(candidate.name),
            Err(_) => Some(target.to_string()),
        }
    }

    /// Check whether the currently resolved active outbound supports IPv6.
    pub fn active_supports_ipv6(&self, active_group: &str, active_outbound: Option<&str>) -> bool {
        let target = active_outbound.unwrap_or(active_group);
        match self.resolve(target) {
            Ok(ResolvedRoute::Direct(ob)) => ob.supports_ipv6(),
            Ok(ResolvedRoute::Proxy(ob)) => ob.supports_ipv6(),
            Ok(ResolvedRoute::MeshExit { outbound, .. }) => outbound.supports_ipv6(),
            Ok(ResolvedRoute::Reject) | Err(_) => false,
        }
    }

    /// Notify all active outbounds of a network interface change (`rebind_network`).
    pub async fn rebind_all(&self, low_power: bool) {
        #[cfg(feature = "smart-route")]
        {
            self.smart_route
                .set_overlay_reachable(self.overlay.overlay_tcp_reachable());
            self.smart_route.on_network_roam();
        }
        let obs: Vec<Arc<dyn Outbound>> = {
            let st = self.inner.read();
            let mut v: Vec<Arc<dyn Outbound>> = st.outbounds.values().cloned().collect();
            v.extend(st.smart_endpoint_outbounds.values().cloned());
            v
        };
        for ob in obs {
            ob.rebind(low_power).await;
        }
    }

    /// Tear down cached background actors/sessions across all outbounds cleanly (P0-5).
    pub async fn shutdown_all(&self) {
        let obs: Vec<Arc<dyn Outbound>> = {
            let st = self.inner.read();
            let mut v: Vec<Arc<dyn Outbound>> = st.outbounds.values().cloned().collect();
            v.extend(st.smart_endpoint_outbounds.values().cloned());
            v
        };
        for ob in obs {
            ob.shutdown().await;
        }
    }

    /// Release compiled policy groups, outbounds, exit candidates, and smart-route state
    /// (shrinking backing maps) when VPN is stopped/OFF so idle memory stays minimal.
    pub fn purge_idle_state(&self) {
        #[cfg(feature = "smart-route")]
        self.smart_route.purge_idle_state();
        let new_epoch = {
            let mut st = self.inner.write();
            st.profile_epoch = st.profile_epoch.wrapping_add(1).max(1);
            st.outbounds.clear();
            st.outbounds.shrink_to_fit();
            st.exit_outbounds.clear();
            st.exit_outbounds.shrink_to_fit();
            st.exit_name_to_id.clear();
            st.exit_name_to_id.shrink_to_fit();
            st.smart_endpoint_outbounds.clear();
            st.smart_endpoint_outbounds.shrink_to_fit();
            st.smart_candidate_exit_id.clear();
            st.smart_candidate_exit_id.shrink_to_fit();
            st.smart_candidate_display_name.clear();
            st.smart_candidate_display_name.shrink_to_fit();
            st.exit_candidates.clear();
            st.exit_candidates.shrink_to_fit();
            st.groups.clear();
            st.groups.shrink_to_fit();
            st.group_order.clear();
            st.group_order.shrink_to_fit();
            st.profile_epoch
        };
        self.inflight_group_probes
            .lock()
            .retain(|(ep, _), _| *ep >= new_epoch);
    }

    /// Lightweight, side-effect-free read-only helper for 1s mobile `vpn.status` telemetry:
    /// follows the group selection chain starting at `root_group` and collects selected smart
    /// paths WITHOUT acquiring a write lock, syncing mesh exits, or building JSON trees.
    pub fn active_leaf_and_paths_readonly(
        &self,
        root_group: &str,
    ) -> (Option<String>, Vec<SelectedPathSummary>) {
        let leaf = {
            let st = self.inner.read();
            let mut cur = root_group;
            let mut visited: HashSet<&str> = HashSet::new();
            let mut found: Option<String> = None;
            for _ in 0..MAX_GROUP_DEPTH {
                if !visited.insert(cur) {
                    break;
                }
                if let Some(grp) = st.groups.get(cur) {
                    if let Some(sel) = grp.selected.as_deref() {
                        found = Some(sel.to_string());
                        cur = sel;
                        continue;
                    }
                }
                break;
            }
            found
        };
        #[cfg(feature = "smart-route")]
        let selected_paths = self.smart_route.all_selected_summaries();
        #[cfg(not(feature = "smart-route"))]
        let selected_paths: Vec<SelectedPathSummary> = Vec::new();
        (leaf, selected_paths)
    }

    /// Probe members in `group_name` via `GET /generate_204` (or live netmap RTT for
    /// MeshHarbor Exit Nodes) with **single-flight deduplication** and **shared bounded
    /// concurrency** (`MemoryProfile::max_concurrent_probes`, Codex P0-5) and update
    /// selection for `url-test` / `fallback` / `load-balance` groups.
    pub async fn probe_group_latencies(&self, group_name: &str) -> Result<Vec<OutboundLatency>> {
        // Key single-flight probes by `(profile_epoch, group_name)` so probes NEVER cross
        // profile reloads or select removed outbounds (P1-11), and publish via `send_replace`
        // under the map lock to eliminate the zero-receiver late-subscriber race (P2-8).
        let profile_epoch = self.inner.read().profile_epoch;
        let flight_key = (profile_epoch, group_name.to_string());
        let (flight_tx, maybe_rx) = {
            let mut map = self.inflight_group_probes.lock();
            if let Some(existing) = map.get(&flight_key) {
                (None, Some(existing.subscribe()))
            } else {
                let (tx, _rx) = watch::channel(None);
                map.insert(flight_key.clone(), tx.clone());
                (Some(tx), None)
            }
        };

        if let Some(mut rx) = maybe_rx {
            let waited = rx.wait_for(|v| v.is_some()).await;
            return match waited {
                Ok(guard) => match guard.as_ref() {
                    Some(Ok(results)) => Ok(results.clone()),
                    Some(Err(msg)) => Err(anyhow!("{msg}")),
                    None => Err(anyhow!("group latency probe did not produce a result")),
                },
                Err(_) => Err(anyhow!("in-flight group latency probe was cancelled")),
            };
        }

        // RAII cleanup guard guarantees waiters are released and map entry removed atomically
        // even if the leader future is dropped/cancelled mid-probe.
        struct FlightGuard<'a> {
            mgr: &'a PolicyGroupManager,
            key: (u64, String),
            tx: Option<ProbeFlightTx>,
        }
        impl Drop for FlightGuard<'_> {
            fn drop(&mut self) {
                let mut map = self.mgr.inflight_group_probes.lock();
                if let Some(tx) = self.tx.take() {
                    tx.send_replace(Some(Err("group latency probe cancelled".to_string())));
                }
                map.remove(&self.key);
            }
        }
        let mut guard = FlightGuard {
            mgr: self,
            key: flight_key,
            tx: flight_tx,
        };

        let result = self
            .probe_group_latencies_inner(group_name, profile_epoch)
            .await;
        {
            let mut map = self.inflight_group_probes.lock();
            if let Some(tx) = guard.tx.take() {
                let broadcast = match &result {
                    Ok(v) => Ok(v.clone()),
                    Err(e) => Err(e.to_string()),
                };
                tx.send_replace(Some(broadcast));
            }
            map.remove(&guard.key);
        }
        result
    }

    async fn probe_group_latencies_inner(
        &self,
        group_name: &str,
        expected_epoch: u64,
    ) -> Result<Vec<OutboundLatency>> {
        self.sync_mesh_exit_nodes();

        let (kind, members, probe_url, tolerance_ms) = {
            let st = self.inner.read();
            if st.profile_epoch != expected_epoch {
                bail!("policy profile changed while preparing latency probe for '{group_name}'");
            }
            let grp = st
                .groups
                .get(group_name)
                .ok_or_else(|| anyhow!("policy group '{group_name}' not found"))?;
            (
                grp.kind,
                Arc::clone(&grp.proxies),
                grp.url
                    .as_deref()
                    .map(str::to_string)
                    .unwrap_or_else(|| st.default_probe_url.clone()),
                grp.tolerance_ms,
            )
        };

        enum ProbeWork {
            Immediate(OutboundLatency),
            SingleOutbound {
                member: String,
                ob: Arc<dyn Outbound>,
                is_direct: bool,
            },
            MeshExit {
                exit_id: String,
                primary_member: String,
                members: Vec<String>,
            },
        }

        // Deduplicate members resolving to the same smart exit node so nested policy groups
        // (e.g. `♻️ 自动选择`, `Hong Kong`, `📍 hyonix-hk-e2e`) probe each physical exit ONCE
        // instead of launching redundant concurrent handshakes that race on `record_probe`.
        let mut work: Vec<ProbeWork> = Vec::with_capacity(members.len());
        let mut mesh_exit_slot: HashMap<String, usize> = HashMap::new();
        for member_arc in members.iter() {
            let member = member_arc.to_string();
            let resolved = self.resolve(&member);
            match resolved {
                Ok(ResolvedRoute::Reject) => work.push(ProbeWork::Immediate(OutboundLatency {
                    name: member,
                    rtt_ms: None,
                    error: Some("REJECT outbound".to_string()),
                })),
                Ok(ResolvedRoute::MeshExit { candidate, .. }) => {
                    if let Some(&slot) = mesh_exit_slot.get(&candidate.node_id) {
                        if let ProbeWork::MeshExit { members, .. } = &mut work[slot] {
                            members.push(member);
                        }
                    } else {
                        let slot = work.len();
                        mesh_exit_slot.insert(candidate.node_id.clone(), slot);
                        work.push(ProbeWork::MeshExit {
                            exit_id: candidate.node_id,
                            primary_member: member.clone(),
                            members: vec![member],
                        });
                    }
                }
                Ok(ResolvedRoute::Direct(ob)) => {
                    work.push(ProbeWork::SingleOutbound {
                        member,
                        ob,
                        is_direct: true,
                    });
                }
                Ok(ResolvedRoute::Proxy(ob)) => {
                    let smart_exit_id = {
                        let st = self.inner.read();
                        st.smart_candidate_exit_id
                            .get(ob.name())
                            .or_else(|| st.exit_name_to_id.get(ob.name()))
                            .cloned()
                    };
                    if let Some(exit_id) = smart_exit_id {
                        if let Some(&slot) = mesh_exit_slot.get(&exit_id) {
                            if let ProbeWork::MeshExit { members, .. } = &mut work[slot] {
                                members.push(member);
                            }
                        } else {
                            let slot = work.len();
                            mesh_exit_slot.insert(exit_id.clone(), slot);
                            work.push(ProbeWork::MeshExit {
                                exit_id,
                                primary_member: member.clone(),
                                members: vec![member],
                            });
                        }
                    } else {
                        work.push(ProbeWork::SingleOutbound {
                            member,
                            ob,
                            is_direct: false,
                        });
                    }
                }
                Err(e) => work.push(ProbeWork::Immediate(OutboundLatency {
                    name: member,
                    rtt_ms: None,
                    error: Some(e.to_string()),
                })),
            }
        }

        let concurrency = self.memory_profile.max_concurrent_probes().max(1);
        let probe_sem = Arc::clone(&self.probe_sem);
        let allow_direct_cn_fallback = matches!(kind, PolicyGroupKind::Select);
        let batches: Vec<Vec<OutboundLatency>> = stream::iter(work)
            .map(|item| {
                let probe_url = probe_url.clone();
                let sem = Arc::clone(&probe_sem);
                async move {
                    match item {
                        ProbeWork::Immediate(lat) => vec![lat],
                        ProbeWork::SingleOutbound {
                            member,
                            ob,
                            is_direct,
                        } => {
                            let _permit = sem.acquire_owned().await;
                            let lat = if is_direct {
                                probe_direct_outbound_with_fallback(
                                    member,
                                    ob,
                                    &probe_url,
                                    PROBE_TIMEOUT,
                                    true,
                                    allow_direct_cn_fallback,
                                )
                                .await
                            } else {
                                probe_single_outbound(member, ob, &probe_url).await
                            };
                            vec![lat]
                        }
                        ProbeWork::MeshExit {
                            exit_id,
                            primary_member,
                            members,
                        } => {
                            let _permit = sem.acquire_owned().await;
                            let base = self
                                .probe_mesh_exit_member(primary_member, &exit_id, &probe_url)
                                .await;
                            members
                                .into_iter()
                                .map(|name| OutboundLatency {
                                    name,
                                    rtt_ms: base.rtt_ms,
                                    error: base.error.clone(),
                                })
                                .collect()
                        }
                    }
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;
        let results: Vec<OutboundLatency> = batches.into_iter().flatten().collect();

        {
            let mut st = self.inner.write();
            // Reject stale probe commits if the profile/topology changed or was purged mid-probe (P1-11).
            if st.profile_epoch != expected_epoch {
                return Ok(results);
            }
            // Pre-compute hard-exhaustion status per member before mutating `st.groups`.
            let exhausted_members: HashSet<String> = st
                .groups
                .get(group_name)
                .map(|grp| {
                    grp.proxies
                        .iter()
                        .filter(|m| self.is_member_hard_exhausted(&st, m.as_ref(), false, false))
                        .map(|m| m.to_string())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(grp) = st.groups.get_mut(group_name) {
                for r in &results {
                    if grp.proxies.iter().any(|m| m.as_ref() == r.name) {
                        grp.latencies.insert(r.name.clone(), r.clone());
                    }
                }
                match kind {
                    PolicyGroupKind::UrlTest => {
                        let best_non_exhausted = results
                            .iter()
                            .filter(|r| {
                                grp.proxies.iter().any(|m| m.as_ref() == r.name)
                                    && !exhausted_members.contains(&r.name)
                            })
                            .filter_map(|r| r.rtt_ms.map(|ms| (r.name.clone(), ms)))
                            .min_by_key(|&(_, ms)| ms);
                        let (best, restrict_to_non_exhausted) = match best_non_exhausted {
                            Some(pair) => (Some(pair), true),
                            None => (
                                results
                                    .iter()
                                    .filter(|r| grp.proxies.iter().any(|m| m.as_ref() == r.name))
                                    .filter_map(|r| r.rtt_ms.map(|ms| (r.name.clone(), ms)))
                                    .min_by_key(|&(_, ms)| ms),
                                false,
                            ),
                        };
                        if let Some((best_name, best_ms)) = best {
                            let keep_current = grp.selected.as_deref().and_then(|cur| {
                                if restrict_to_non_exhausted && exhausted_members.contains(cur) {
                                    return Some(false);
                                }
                                results
                                    .iter()
                                    .find(|r| r.name == cur)
                                    .and_then(|r| r.rtt_ms)
                                    .map(|cur_ms| cur_ms <= best_ms.saturating_add(tolerance_ms))
                            });
                            if keep_current != Some(true) {
                                grp.selected = Some(best_name);
                            }
                        } else {
                            grp.selected = None;
                        }
                    }
                    PolicyGroupKind::Fallback => {
                        let first_non_exhausted = grp
                            .proxies
                            .iter()
                            .find(|m| {
                                !exhausted_members.contains(m.as_ref())
                                    && results
                                        .iter()
                                        .any(|r| r.name == m.as_ref() && r.rtt_ms.is_some())
                            })
                            .map(|m| m.to_string());
                        let first_ok = first_non_exhausted.or_else(|| {
                            grp.proxies
                                .iter()
                                .find(|m| {
                                    results
                                        .iter()
                                        .any(|r| r.name == m.as_ref() && r.rtt_ms.is_some())
                                })
                                .map(|m| m.to_string())
                        });
                        grp.selected = first_ok;
                    }
                    PolicyGroupKind::Select | PolicyGroupKind::LoadBalance => {}
                }
            }
        }

        Ok(results)
    }

    /// Probe ONLY a single member inside `group_name` (matching exact name,
    /// case-insensitive `DIRECT`/`REJECT`, stripped `📍 ` prefix, or canonical exit
    /// alias) using Mihomo `unified-delay` warm-RTT probing, WITHOUT calling
    /// monolithic `probe_group_latencies` or holding any group-wide single-flight lock.
    pub async fn probe_single_member(
        &self,
        group_name: &str,
        member_name: &str,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Result<OutboundLatency> {
        let req = member_name.trim();
        if req.is_empty() {
            bail!("member name cannot be empty for policy group '{group_name}'");
        }
        let clamped_ms = timeout_ms
            .unwrap_or(DEFAULT_SINGLE_PROBE_TIMEOUT_MS)
            .clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS);
        let timeout = Duration::from_millis(clamped_ms as u64);

        let (profile_epoch, canonical_member, probe_url) = {
            let resolve_target = || -> Result<(u64, String, String)> {
                let st = self.inner.read();
                let grp = st
                    .groups
                    .get(group_name)
                    .ok_or_else(|| anyhow!("policy group '{group_name}' not found"))?;
                let matched = match_group_member_name(&st, &grp.proxies, req).ok_or_else(|| {
                    anyhow!("member '{member_name}' not found in policy group '{group_name}'")
                })?;
                let effective_url = sanitize_probe_url(url)
                    .map(str::to_string)
                    .or_else(|| grp.url.as_deref().map(str::to_string))
                    .unwrap_or_else(|| st.default_probe_url.clone());
                Ok((st.profile_epoch, matched, effective_url))
            };
            match resolve_target() {
                Ok(found) => found,
                Err(_) if group_name == MESHHARBOR_EXIT_GROUP => {
                    self.sync_mesh_exit_nodes();
                    resolve_target()?
                }
                Err(e) => return Err(e),
            }
        };

        let result = match self.resolve(&canonical_member) {
            Ok(ResolvedRoute::Reject) => OutboundLatency {
                name: canonical_member,
                rtt_ms: None,
                error: Some("REJECT outbound".to_string()),
            },
            Ok(ResolvedRoute::MeshExit { candidate, .. }) => {
                let _permit = Arc::clone(&self.probe_sem).acquire_owned().await;
                self.probe_mesh_exit_member_with_timeout(
                    canonical_member,
                    &candidate.node_id,
                    &probe_url,
                    timeout,
                )
                .await
            }
            Ok(ResolvedRoute::Direct(ob)) => {
                let _permit = Arc::clone(&self.probe_sem).acquire_owned().await;
                probe_direct_outbound_with_fallback(
                    canonical_member,
                    ob,
                    &probe_url,
                    timeout,
                    true,
                    true,
                )
                .await
            }
            Ok(ResolvedRoute::Proxy(ob)) => {
                let smart_exit_id = {
                    let st = self.inner.read();
                    st.smart_candidate_exit_id
                        .get(ob.name())
                        .or_else(|| st.exit_name_to_id.get(ob.name()))
                        .cloned()
                };
                let _permit = Arc::clone(&self.probe_sem).acquire_owned().await;
                if let Some(exit_id) = smart_exit_id {
                    self.probe_mesh_exit_member_with_timeout(
                        canonical_member,
                        &exit_id,
                        &probe_url,
                        timeout,
                    )
                    .await
                } else {
                    probe_single_outbound_timeout(canonical_member, ob, &probe_url, timeout, true)
                        .await
                }
            }
            Err(e) => OutboundLatency {
                name: canonical_member,
                rtt_ms: None,
                error: Some(e.to_string()),
            },
        };

        {
            let mut st = self.inner.write();
            if st.profile_epoch == profile_epoch {
                if let Some(grp) = st.groups.get_mut(group_name) {
                    if grp.proxies.iter().any(|m| m.as_ref() == result.name) {
                        grp.latencies.insert(result.name.clone(), result.clone());
                    }
                }
            }
        }

        Ok(result)
    }

    async fn probe_tcp_addr_reachability_timeout(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<u32> {
        let started = Instant::now();
        if let Some(dialer) = self.overlay.overlay_tcp_dialer() {
            if dialer.handles_addr(addr) {
                let _s = dialer.dial_overlay_tcp_probe(addr, timeout).await?;
                return Ok(started.elapsed().as_millis().max(1) as u32);
            }
        }
        if is_mesh_overlay_ip(addr.ip()) && !self.overlay.overlay_tcp_reachable() {
            bail!("overlay endpoint {addr} unreachable (no OS TUN or userspace netstack dialer)");
        }
        let _tcp = connect_tcp_protected(addr, &self.binder, timeout).await?;
        Ok(started.elapsed().as_millis().max(1) as u32)
    }

    #[cfg(feature = "smart-route")]
    fn materialize_candidate_outbound_for_probe(
        &self,
        exit_id: &str,
        member_name: &str,
        cand: &CandidatePath,
    ) -> Option<Arc<dyn Outbound>> {
        let topo = self.smart_route.topology();
        let exit_cand = self
            .overlay
            .lookup_approved_exit(exit_id)
            .unwrap_or_else(|| ExitNodeCandidate {
                node_id: exit_id.to_string(),
                name: member_name.to_string(),
                overlay_ip: match &cand.kind {
                    CandidatePathKind::DirectOverlayMhvf { overlay_addr, .. }
                    | CandidatePathKind::EntryTransit {
                        exit_overlay_addr: overlay_addr,
                        ..
                    } => overlay_addr.ip().to_string(),
                    CandidatePathKind::ChainTransit {
                        hop0_overlay_addr, ..
                    } => hop0_overlay_addr.ip().to_string(),
                    CandidatePathKind::DirectExitEndpoint { endpoint, .. } => endpoint.host.clone(),
                },
                online: true,
                rtt_ms: None,
            });
        let binding = StickyFlowBinding {
            flow_id: 0,
            path: cand.clone(),
            credential_rev: topo.credential_rev,
            user_token: topo.user_vpn_token,
            bound_at: Instant::now(),
            traffic_class: TrafficClass::Interactive,
            load_lease: None,
            topology_epoch: self.smart_route.topology_epoch(),
        };
        let st = self.inner.read();
        let route = self.materialize_smart_binding(&st, exit_cand, binding)?;
        match route {
            ResolvedRoute::Direct(ob) | ResolvedRoute::Proxy(ob) => Some(ob),
            ResolvedRoute::MeshExit { outbound, .. } => Some(outbound as Arc<dyn Outbound>),
            ResolvedRoute::Reject => None,
        }
    }

    async fn probe_mesh_exit_member(
        &self,
        member_name: String,
        exit_id: &str,
        probe_url: &str,
    ) -> OutboundLatency {
        self.probe_mesh_exit_member_with_timeout(
            member_name,
            exit_id,
            probe_url,
            CANDIDATE_PROBE_TIMEOUT,
        )
        .await
    }

    async fn probe_mesh_exit_member_with_timeout(
        &self,
        member_name: String,
        exit_id: &str,
        probe_url: &str,
        timeout: Duration,
    ) -> OutboundLatency {
        #[cfg(feature = "smart-route")]
        {
            let smart_epoch = self.smart_route.topology_epoch();
            let overlay_reachable = self.overlay.overlay_tcp_reachable();
            self.smart_route.set_overlay_reachable(overlay_reachable);
            let mut candidates: Vec<CandidatePath> = self
                .smart_route
                .list_candidates(exit_id)
                .into_iter()
                .filter(|c| overlay_reachable || !is_overlay_mhvf_candidate(c))
                .collect();
            candidates.sort_by_key(|c| (c.chain_tier, c.policy_rank));
            if !candidates.is_empty() {
                // Pre-materialize all eligible single-path outbounds (failover DISABLED so
                // shared-entry exits report distinct real end-to-end RTTs) and probe them
                // CONCURRENTLY with bounded concurrency so multi-candidate nodes finish in
                // 1 RTT instead of N × timeout!
                // Note: own `probe_url` inside `materialized` so the `.map` closure captures
                // ZERO references (preserving HRTB `Send` for `tokio::spawn` callers).
                let materialized: Vec<(String, Option<Arc<dyn Outbound>>, String)> = candidates
                    .iter()
                    .map(|cand| {
                        let ob = self.materialize_candidate_outbound_for_probe(
                            exit_id,
                            &member_name,
                            cand,
                        );
                        (cand.id.clone(), ob, probe_url.to_string())
                    })
                    .collect();

                const MULTI_ENTRY_TAIL_GRACE: Duration = Duration::from_millis(800);
                let cand_count = materialized.len();
                let cand_concurrency = self.memory_profile.max_concurrent_probes().clamp(2, 8);
                let cand_sem = Arc::clone(&self.candidate_probe_sem);
                let exit_deadline = Instant::now() + timeout;
                let boxed_futs: Vec<
                    std::pin::Pin<
                        Box<
                            dyn std::future::Future<Output = (String, CandidateProbeOutcome)>
                                + Send,
                        >,
                    >,
                > = materialized
                    .into_iter()
                    .map(|(cand_id, ob_opt, url_owned)| {
                        let sem = Arc::clone(&cand_sem);
                        Box::pin(probe_single_candidate_owned(
                            cand_id,
                            ob_opt,
                            url_owned,
                            exit_deadline,
                            sem,
                        ))
                            as std::pin::Pin<
                                Box<
                                    dyn std::future::Future<
                                            Output = (String, CandidateProbeOutcome),
                                        > + Send,
                                >,
                            >
                    })
                    .collect();

                let mut pending = stream::iter(boxed_futs).buffer_unordered(cand_concurrency);
                let mut best_succeeded_rtt: Option<u32> = None;
                let mut succeeded_count: usize = 0;
                let mut tail_deadline: Option<Instant> = None;
                let mut stale_epoch_discarded = false;
                let mut last_err: Option<String> = None;
                loop {
                    let next_item = if let Some(td) = tail_deadline {
                        match tokio::time::timeout_at(
                            tokio::time::Instant::from_std(td),
                            pending.next(),
                        )
                        .await
                        {
                            Ok(item) => item,
                            Err(_) => break,
                        }
                    } else {
                        pending.next().await
                    };
                    let Some((cand_id, outcome)) = next_item else {
                        break;
                    };
                    let now = Instant::now();
                    match outcome {
                        CandidateProbeOutcome::Measured(ms) => {
                            if self.smart_route.record_probe_for_epoch(
                                smart_epoch,
                                &cand_id,
                                Some(ms),
                                0,
                                now,
                            ) {
                                best_succeeded_rtt = Some(match best_succeeded_rtt {
                                    Some(cur) => cur.min(ms),
                                    None => ms,
                                });
                                succeeded_count += 1;
                                // Once >=3 distinct healthy entries have responded on a wide
                                // multi-entry exit (>4 candidates), give remaining slow/degraded
                                // entries a short tail grace so one dead entry never stalls UI
                                // probes for the full 4.5s budget or starves sibling exits.
                                if cand_count > 4
                                    && succeeded_count >= 3
                                    && tail_deadline.is_none()
                                {
                                    tail_deadline = Some(
                                        (Instant::now() + MULTI_ENTRY_TAIL_GRACE)
                                            .min(exit_deadline),
                                    );
                                }
                            } else {
                                stale_epoch_discarded = true;
                            }
                        }
                        CandidateProbeOutcome::RemoteFailed(msg) => {
                            let _ = self.smart_route.record_probe_for_epoch(
                                smart_epoch,
                                &cand_id,
                                None,
                                1_000_000,
                                now,
                            );
                            last_err = Some(msg);
                        }
                        CandidateProbeOutcome::LocalSkipped(msg) => {
                            // Never poison healthy `smart_route` candidates on local
                            // semaphore contention or pre-dial deadline expiry!
                            last_err.get_or_insert(msg);
                        }
                    }
                }
                drop(pending);

                // Prefer the SELECTED active path's measured latency; only fall back to
                // `best_succeeded_rtt` (strictly epoch-accepted in this batch) when
                // `selected_path_summary` has no RTT.
                let selected_rtt = self
                    .smart_route
                    .selected_path_summary(exit_id)
                    .and_then(|s| s.rtt_ms)
                    .or(best_succeeded_rtt);
                return match selected_rtt {
                    Some(ms) => OutboundLatency {
                        name: member_name,
                        rtt_ms: Some(ms),
                        error: None,
                    },
                    None => OutboundLatency {
                        name: member_name,
                        rtt_ms: None,
                        error: if stale_epoch_discarded {
                            Some("topology changed during exit probe".into())
                        } else {
                            last_err.or_else(|| Some("all exit candidates unreachable".into()))
                        },
                    },
                };
            }
        }

        let _ = probe_url;
        match self.overlay.exit_flow_endpoint(exit_id) {
            Some(ep) => match self.probe_tcp_addr_reachability_timeout(ep, timeout).await {
                Ok(ms) => OutboundLatency {
                    name: member_name,
                    rtt_ms: Some(ms),
                    error: None,
                },
                Err(e) => OutboundLatency {
                    name: member_name,
                    rtt_ms: None,
                    error: Some(e.to_string()),
                },
            },
            None => OutboundLatency {
                name: member_name,
                rtt_ms: None,
                error: Some(format!("exit '{exit_id}' has no reachable flow endpoint")),
            },
        }
    }

    /// Serialize groups, outbounds, TransportCaps, and approved MeshHarbor Exit Nodes for UI.
    ///
    /// Strictly read-only (CodexDesign-4 P1.8): does NOT invoke `sync_mesh_exit_nodes()` or
    /// rebuild `MeshExitOutbound`s on status polls; exit synchronization happens exclusively
    /// on topology/profile/overlay updates and probes.
    pub fn list_groups_and_outbounds(&self) -> Value {
        let st = self.inner.read();

        let groups_json: Vec<Value> = st
            .group_order
            .iter()
            .filter_map(|name| st.groups.get(name))
            .map(|g| {
                let kind_str = match g.kind {
                    PolicyGroupKind::Select => "select",
                    PolicyGroupKind::UrlTest => "url-test",
                    PolicyGroupKind::Fallback => "fallback",
                    PolicyGroupKind::LoadBalance => "load-balance",
                };
                let members: Vec<Value> = g
                    .proxies
                    .iter()
                    .map(|m| {
                        let lat = g.latencies.get(m.as_ref());
                        json!({
                            "name": m.as_ref(),
                            "rtt_ms": lat.and_then(|l| l.rtt_ms),
                            "error": lat.and_then(|l| l.error.as_ref()),
                        })
                    })
                    .collect();
                json!({
                    "name": g.name.as_ref(),
                    "type": kind_str,
                    "selected": g.selected,
                    "members": members,
                })
            })
            .collect();

        let mut outbounds_json: Vec<Value> = st
            .outbounds
            .values()
            .map(|ob| {
                let caps: TransportCaps = ob.capabilities();
                json!({
                    "name": ob.name(),
                    "type": ob.kind(),
                    "supports_ipv6": caps.ipv6,
                    "supports_udp": caps.udp,
                    "capabilities": caps,
                })
            })
            .collect();
        outbounds_json.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

        let exits_json: Vec<Value> = st
            .exit_candidates
            .iter()
            .map(|c| {
                json!({
                    "node_id": c.node_id,
                    "name": c.name,
                    "overlay_ip": c.overlay_ip,
                    "online": c.online,
                    "rtt_ms": c.rtt_ms,
                })
            })
            .collect();

        #[cfg(feature = "smart-route")]
        let selected_paths = self.smart_route.all_selected_summaries();
        #[cfg(not(feature = "smart-route"))]
        let selected_paths: Vec<SelectedPathSummary> = Vec::new();

        json!({
            "groups": groups_json,
            "outbounds": outbounds_json,
            "mesh_exit_nodes": exits_json,
            "selected_paths": selected_paths,
        })
    }
}

pub enum ResolvedRoute {
    Direct(Arc<dyn Outbound>),
    Reject,
    Proxy(Arc<dyn Outbound>),
    MeshExit {
        outbound: Arc<MeshExitOutbound>,
        candidate: ExitNodeCandidate,
    },
}

/// Match a requested member name against a policy group's offered `proxies` list
/// (exact name, case-insensitive `DIRECT`/`REJECT`, stripped `📍 ` prefix, or canonical exit alias).
fn match_group_member_name(
    st: &PolicyGroupState,
    offered: &[Arc<str>],
    req: &str,
) -> Option<String> {
    offered
        .iter()
        .find(|p| p.as_ref() == req)
        .map(|p| p.to_string())
        .or_else(|| {
            if req.eq_ignore_ascii_case("DIRECT") || req.eq_ignore_ascii_case("REJECT") {
                offered
                    .iter()
                    .find(|p| p.eq_ignore_ascii_case(req))
                    .map(|p| p.to_string())
            } else {
                None
            }
        })
        .or_else(|| {
            let req_exit_id = resolve_canonical_exit_alias(st, req);
            let req_stripped = req.trim_start_matches("📍").trim();
            offered
                .iter()
                .find(|cand| {
                    let cand_stripped = cand.trim_start_matches("📍").trim();
                    if !req_stripped.is_empty() && cand_stripped.eq_ignore_ascii_case(req_stripped)
                    {
                        return true;
                    }
                    if let (Some(rid), Some(cid)) =
                        (&req_exit_id, resolve_canonical_exit_alias(st, cand))
                    {
                        return rid == &cid;
                    }
                    false
                })
                .map(|p| p.to_string())
        })
}

fn sanitize_probe_url(url: Option<&str>) -> Option<&str> {
    let raw = url?.trim();
    if raw.is_empty()
        || raw.len() > 512
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.host_str().filter(|h| !h.is_empty())?;
    Some(raw)
}

/// Resolve a member name, `node_id`, or `"📍 <name>"` alias to its canonical Exit `node_id`.
fn resolve_canonical_exit_alias(st: &PolicyGroupState, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(id) = st.exit_name_to_id.get(trimmed) {
        return Some(id.clone());
    }
    let stripped = trimmed.trim_start_matches("📍").trim();
    if stripped.is_empty() {
        return None;
    }
    for (name, id) in &st.exit_name_to_id {
        if id.eq_ignore_ascii_case(stripped)
            || name.trim_start_matches("📍").trim().eq_ignore_ascii_case(stripped)
        {
            return Some(id.clone());
        }
    }
    for c in &st.exit_candidates {
        if c.node_id.eq_ignore_ascii_case(stripped) || c.name.eq_ignore_ascii_case(stripped) {
            return Some(c.node_id.clone());
        }
    }
    None
}

/// Failover-capable route plan produced by [`PolicyGroupManager::resolve_dial_plan`]
/// and [`PolicyGroupManager::resolve_dial_plan_for_target`].
pub enum ResolvedDialPlan {
    Direct(Arc<dyn Outbound>),
    Reject,
    Single(Arc<dyn Outbound>),
    SmartExit {
        exit_id: String,
        display_name: String,
        is_udp: bool,
        is_ipv6: bool,
        dst_host: Option<String>,
        dst_port: u16,
        #[cfg(feature = "smart-route")]
        traffic_class: TrafficClass,
        primary: Arc<dyn Outbound>,
        primary_path_id: Option<String>,
        #[cfg(feature = "smart-route")]
        primary_lease: SyncMutex<Option<Arc<FlowLoadLease>>>,
        #[cfg(feature = "smart-route")]
        primary_topology_epoch: u64,
        mesh_exit: Option<Arc<MeshExitOutbound>>,
    },
}

#[cfg(feature = "smart-route")]
struct LeasedOutboundStream {
    inner: OutboundStream,
    _lease: Arc<FlowLoadLease>,
}

/// Candidate-specific active confirmation probe invoked when a guarded TCP stream hits its
/// first-byte deadline with zero recent downlink proof on the path.
///
/// Must perform a real application-layer round-trip through the candidate outbound and resolve
/// to `true` iff real downlink bytes were received (keeping solitary slow flows and the path
/// alive) or `false` if the candidate itself failed to deliver downlink data (confirmed
/// blackhole).
#[cfg(feature = "smart-route")]
pub type BlackholeConfirmProbe = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> + Send + Sync,
>;

#[cfg(feature = "smart-route")]
type BlackholeConfirmInflightMap =
    HashMap<(u64, String), tokio::sync::watch::Receiver<Option<bool>>>;

/// Coalesces concurrent first-byte blackhole confirmation probes per `(topology_epoch, candidate_id)`
/// so a burst of stalled streams on the same candidate triggers at most ONE HTTP 204 probe.
#[cfg(feature = "smart-route")]
#[derive(Default)]
struct BlackholeConfirmCoordinator {
    inflight: SyncMutex<BlackholeConfirmInflightMap>,
}

#[cfg(feature = "smart-route")]
struct BlackholeConfirmFlightGuard {
    coord: Arc<BlackholeConfirmCoordinator>,
    key: (u64, String),
}

#[cfg(feature = "smart-route")]
impl Drop for BlackholeConfirmFlightGuard {
    fn drop(&mut self) {
        self.coord.inflight.lock().remove(&self.key);
    }
}

#[cfg(feature = "smart-route")]
impl BlackholeConfirmCoordinator {
    fn make_probe(
        self: &Arc<Self>,
        epoch: u64,
        candidate_id: String,
        outbound: Arc<dyn Outbound>,
        probe_url: String,
        timeout: Duration,
    ) -> BlackholeConfirmProbe {
        let coord = Arc::clone(self);
        Arc::new(move || {
            let coord = Arc::clone(&coord);
            let candidate_id = candidate_id.clone();
            let outbound = Arc::clone(&outbound);
            let probe_url = probe_url.clone();
            Box::pin(async move {
                let mut rx = {
                    let mut map = coord.inflight.lock();
                    let key = (epoch, candidate_id.clone());
                    if let Some(existing) = map.get(&key) {
                        existing.clone()
                    } else {
                        let (tx, rx) = tokio::sync::watch::channel(None);
                        map.insert(key.clone(), rx.clone());
                        let guard = BlackholeConfirmFlightGuard {
                            coord: Arc::clone(&coord),
                            key,
                        };
                        let probe_name = candidate_id;
                        tokio::spawn(async move {
                            let lat = probe_single_outbound_timeout(
                                probe_name,
                                outbound,
                                &probe_url,
                                timeout,
                                false,
                            )
                            .await;
                            let alive = lat.rtt_ms.is_some();
                            drop(guard);
                            let _ = tx.send(Some(alive));
                        });
                        rx
                    }
                };
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(val) => val.unwrap_or(true),
                    // Fail-safe against spurious penalties if the runtime is shutting down.
                    Err(_) => true,
                }
            })
        })
    }
}

/// Lightweight TCP stream wrapper that detects DPI downlink blackholes where TCP connect
/// and uplink payload writes succeed, but 0 downlink bytes ever arrive.
///
/// - Arms a bounded `timeout` (default `5s`) strictly after the first `poll_write(n > 0)`
///   while `got_first_read == false`.
/// - If `timeout` expires before the first downlink byte arrives:
///   1. Checks lock-free sibling downlink activity (`has_downlink_activity_since`) — if any
///      sibling flow received bytes on this path since `first_write_at`, disarms immediately.
///   2. Otherwise runs a candidate-specific active application-layer confirmation probe
///      (`confirm_probe`, single-flight coalesced per `(topology_epoch, candidate_id)`),
///      continuing to service `self.inner.poll_read` while the probe runs.
///   3. Only if the active confirmation probe ALSO fails (and no sibling delivered bytes in
///      the meantime) does it fail `poll_read` with `io::ErrorKind::TimedOut` and invoke
///      `smart_route.record_first_byte_blackhole_for_epoch(...)` at most once per stream.
/// - Once the first downlink byte arrives (`got_first_read = true`), drops its timer and
///   becomes a zero-allocation pass-through that records ongoing receive timestamps via a
///   lock-free atomic handle so established sibling downloads keep proving path liveness.
#[cfg(feature = "smart-route")]
pub struct FirstByteBlackholeStream {
    inner: OutboundStream,
    smart_route: Arc<SmartPathSelector>,
    candidate_id: String,
    topology_epoch: u64,
    timeout: Duration,
    first_write_at: Option<Instant>,
    got_first_read: bool,
    blackhole_reported: bool,
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    confirm_probe: BlackholeConfirmProbe,
    confirm_fut: Option<std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>>,
    read_waker: Option<std::task::Waker>,
    downlink_activity: Option<crate::smart_route::DownlinkActivityHandle>,
    _lease: Option<Arc<FlowLoadLease>>,
}

#[cfg(feature = "smart-route")]
impl FirstByteBlackholeStream {
    pub fn new(
        inner: OutboundStream,
        smart_route: Arc<SmartPathSelector>,
        candidate_id: String,
        topology_epoch: u64,
        timeout: Duration,
        lease: Option<Arc<FlowLoadLease>>,
        confirm_probe: BlackholeConfirmProbe,
    ) -> Self {
        let downlink_activity =
            smart_route.downlink_activity_handle_for_epoch(topology_epoch, &candidate_id);
        Self {
            inner,
            smart_route,
            candidate_id,
            topology_epoch,
            timeout,
            first_write_at: None,
            got_first_read: false,
            blackhole_reported: false,
            timer: None,
            confirm_probe,
            confirm_fut: None,
            read_waker: None,
            downlink_activity,
            _lease: lease,
        }
    }

    fn on_write_progress(&mut self, written: usize) {
        if written > 0 && !self.got_first_read && self.first_write_at.is_none() {
            self.first_write_at = Some(Instant::now());
            self.timer = Some(Box::pin(tokio::time::sleep(self.timeout)));
            if let Some(waker) = self.read_waker.take() {
                waker.wake();
            }
        }
    }

    fn report_blackhole_once(&mut self) {
        if !self.blackhole_reported {
            self.blackhole_reported = true;
            let _ = self.smart_route.record_first_byte_blackhole_for_epoch(
                self.topology_epoch,
                &self.candidate_id,
                Instant::now(),
            );
        }
    }

    fn resolve_confirm_outcome(
        &mut self,
        probe_alive: bool,
        first_write_at: Instant,
    ) -> std::task::Poll<std::io::Result<()>> {
        if probe_alive {
            let _ = self.smart_route.confirm_downlink_for_epoch(
                self.topology_epoch,
                &self.candidate_id,
                Instant::now(),
            );
            self.got_first_read = true;
            return std::task::Poll::Pending;
        }
        if self.smart_route.has_downlink_activity_since(
            self.topology_epoch,
            &self.candidate_id,
            first_write_at,
        ) {
            self.got_first_read = true;
            return std::task::Poll::Pending;
        }
        self.report_blackhole_once();
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "first-byte downlink blackhole timeout ({:?}) confirmed on candidate '{}'",
                self.timeout, self.candidate_id
            ),
        )))
    }
}

#[cfg(feature = "smart-route")]
impl tokio::io::AsyncRead for FirstByteBlackholeStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.got_first_read {
            let before = buf.filled().len();
            let res = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
            if matches!(res, std::task::Poll::Ready(Ok(())))
                && buf.filled().len() > before
                && let Some(ref handle) = self.downlink_activity
            {
                handle.record_rx(Instant::now());
            }
            return res;
        }
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    let now = Instant::now();
                    self.got_first_read = true;
                    self.timer = None;
                    self.confirm_fut = None;
                    self.read_waker = None;
                    if let Some(ref handle) = self.downlink_activity {
                        handle.record_rx(now);
                    }
                    let _ = self.smart_route.confirm_downlink_for_epoch(
                        self.topology_epoch,
                        &self.candidate_id,
                        now,
                    );
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => {
                if self.blackhole_reported {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "first-byte downlink blackhole timeout ({:?}) confirmed on candidate '{}'",
                            self.timeout, self.candidate_id
                        ),
                    )));
                }
                if let Some(first_write_at) = self.first_write_at {
                    self.read_waker = None;
                    if let Some(confirm_fut) = self.confirm_fut.as_mut() {
                        if let std::task::Poll::Ready(probe_alive) =
                            std::future::Future::poll(confirm_fut.as_mut(), cx)
                        {
                            self.confirm_fut = None;
                            return self.resolve_confirm_outcome(probe_alive, first_write_at);
                        }
                        return std::task::Poll::Pending;
                    }
                    if let Some(timer) = self.timer.as_mut()
                        && std::future::Future::poll(timer.as_mut(), cx).is_ready()
                    {
                        self.timer = None;
                        // Fast path 1: sibling downlink activity already proves the path alive.
                        if self.smart_route.has_downlink_activity_since(
                            self.topology_epoch,
                            &self.candidate_id,
                            first_write_at,
                        ) {
                            self.got_first_read = true;
                            return std::task::Poll::Pending;
                        }
                        // Fast path 2: candidate is ALREADY under an active confirmed blackhole
                        // cooldown in this epoch -> fail fast without re-probing.
                        if self.smart_route.is_actively_blackholed_for_epoch(
                            self.topology_epoch,
                            &self.candidate_id,
                            Instant::now(),
                        ) {
                            self.blackhole_reported = true;
                            return std::task::Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!(
                                    "first-byte downlink blackhole timeout ({:?}) on already-blackholed candidate '{}'",
                                    self.timeout, self.candidate_id
                                ),
                            )));
                        }
                        // Mandatory active confirmation probe before any path-wide penalty.
                        let mut fut = (self.confirm_probe)();
                        match std::future::Future::poll(fut.as_mut(), cx) {
                            std::task::Poll::Ready(probe_alive) => {
                                return self.resolve_confirm_outcome(probe_alive, first_write_at);
                            }
                            std::task::Poll::Pending => {
                                self.confirm_fut = Some(fut);
                            }
                        }
                    }
                } else {
                    self.read_waker = Some(cx.waker().clone());
                }
                std::task::Poll::Pending
            }
        }
    }
}

#[cfg(feature = "smart-route")]
impl tokio::io::AsyncWrite for FirstByteBlackholeStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = res {
            self.on_write_progress(n);
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = res {
            self.on_write_progress(n);
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(feature = "smart-route")]
impl tokio::io::AsyncRead for LeasedOutboundStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

#[cfg(feature = "smart-route")]
impl tokio::io::AsyncWrite for LeasedOutboundStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(feature = "smart-route")]
struct LeasedUdpSocket {
    inner: Box<dyn OutboundUdpSocket>,
    _lease: Arc<FlowLoadLease>,
}

#[cfg(feature = "smart-route")]
#[async_trait::async_trait]
impl OutboundUdpSocket for LeasedUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        self.inner.send_to(payload, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        self.inner.recv_from(buf).await
    }
}

#[cfg(feature = "smart-route")]
fn build_protocol_endpoint_outbound(
    name: &str,
    ep: &VpnProtocolEndpoint,
    user_token: [u8; 32],
    cred_rev: u64,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    memory_profile: MemoryProfile,
) -> Result<Arc<dyn Outbound>> {
    use base64::Engine as _;
    use crate::flow_proto::{derive_hy2_auth_token, derive_ss2022_user_psk, derive_vless_uuid};
    use crate::subscription::{OutboundConfig, OutboundProtocol, RealityConfig};
    let _ = cred_rev;

    let proto = ep.protocol.to_ascii_lowercase();
    let cfg = match proto.as_str() {
        "vless-reality" | "vless" => {
            let uuid = uuid::Uuid::from_bytes(derive_vless_uuid(&user_token)).to_string();
            let reality = match (&ep.public_key, &ep.short_id) {
                (Some(pk), sid) => Some(RealityConfig {
                    public_key: pk.clone(),
                    short_id: sid.clone().unwrap_or_default(),
                    server_name: ep.sni.clone().unwrap_or_else(|| ep.host.clone()),
                    fingerprint: Some("chrome".to_string()),
                }),
                _ => None,
            };
            OutboundConfig {
                name: name.to_string(),
                protocol: OutboundProtocol::Vless {
                    server: ep.host.clone(),
                    port: ep.port,
                    uuid,
                    flow: None,
                    tls: true,
                    sni: ep.sni.clone(),
                    skip_cert_verify: ep.skip_cert_verify,
                    alpn: ep.alpn.clone(),
                    network: "tcp".to_string(),
                    ws_path: None,
                    ws_host: None,
                    reality,
                    udp: ep.supports_udp,
                },
            }
        }
        "hysteria2" => OutboundConfig {
            name: name.to_string(),
            protocol: OutboundProtocol::Hysteria2 {
                server: ep.host.clone(),
                port: ep.port,
                password: derive_hy2_auth_token(&user_token),
                sni: ep.sni.clone(),
                skip_cert_verify: ep.skip_cert_verify,
                obfs: ep.obfs.clone(),
                obfs_password: ep.obfs_password.clone(),
                up_mbps: None,
                down_mbps: None,
                alpn: ep.alpn.clone(),
            },
        },
        "ss2022" | "2022-blake3-aes-256-gcm" => {
            let user_psk = derive_ss2022_user_psk(&user_token);
            let upsk_b64 = base64::engine::general_purpose::STANDARD.encode(user_psk);
            let password = match ep.server_ipsk_b64.as_deref() {
                Some(ipsk) if !ipsk.is_empty() => format!("{ipsk}:{upsk_b64}"),
                _ => upsk_b64,
            };
            OutboundConfig {
                name: name.to_string(),
                protocol: OutboundProtocol::Shadowsocks {
                    server: ep.host.clone(),
                    port: ep.port,
                    cipher: "2022-blake3-aes-256-gcm".to_string(),
                    password,
                    udp: ep.supports_udp,
                },
            }
        }
        "trojan" => OutboundConfig {
            name: name.to_string(),
            protocol: OutboundProtocol::Trojan {
                server: ep.host.clone(),
                port: ep.port,
                password: hex::encode(user_token),
                sni: ep.sni.clone(),
                skip_cert_verify: ep.skip_cert_verify,
                alpn: ep.alpn.clone(),
                network: "tcp".to_string(),
                ws_path: None,
                ws_host: None,
                udp: ep.supports_udp,
            },
        },
        "socks5" => OutboundConfig {
            name: name.to_string(),
            protocol: OutboundProtocol::Socks5 {
                server: ep.host.clone(),
                port: ep.port,
                username: None,
                password: None,
                tls: false,
                sni: ep.sni.clone(),
                skip_cert_verify: ep.skip_cert_verify,
                udp: ep.supports_udp,
            },
        },
        "http" => OutboundConfig {
            name: name.to_string(),
            protocol: OutboundProtocol::Http {
                server: ep.host.clone(),
                port: ep.port,
                username: None,
                password: None,
                tls: false,
                sni: ep.sni.clone(),
                skip_cert_verify: ep.skip_cert_verify,
            },
        },
        other => bail!("unsupported smart-route endpoint protocol '{other}'"),
    };

    build_outbound(&cfg, None, binder, domestic_dns, memory_profile)
}

#[cfg(feature = "smart-route")]
enum CandidateProbeOutcome {
    Measured(u32),
    RemoteFailed(String),
    LocalSkipped(String),
}

#[cfg(feature = "smart-route")]
async fn probe_single_candidate_owned(
    cand_id: String,
    ob_opt: Option<Arc<dyn Outbound>>,
    url_owned: String,
    exit_deadline: Instant,
    candidate_probe_sem: Arc<Semaphore>,
) -> (String, CandidateProbeOutcome) {
    let outcome = match ob_opt {
        Some(ob) => {
            if exit_deadline.saturating_duration_since(Instant::now()).is_zero() {
                return (
                    cand_id,
                    CandidateProbeOutcome::LocalSkipped(
                        "candidate probe deadline expired before semaphore".into(),
                    ),
                );
            }
            let _permit = match tokio::time::timeout_at(
                tokio::time::Instant::from_std(exit_deadline),
                candidate_probe_sem.acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    return (
                        cand_id,
                        CandidateProbeOutcome::LocalSkipped(
                            "candidate probe semaphore closed".into(),
                        ),
                    );
                }
                Err(_) => {
                    return (
                        cand_id,
                        CandidateProbeOutcome::LocalSkipped(
                            "candidate probe timed out waiting for semaphore".into(),
                        ),
                    );
                }
            };
            let remaining = exit_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return (
                    cand_id,
                    CandidateProbeOutcome::LocalSkipped("candidate probe deadline expired".into()),
                );
            }
            let lat =
                probe_single_outbound_timeout(cand_id.clone(), ob, &url_owned, remaining, true)
                    .await;
            match lat.rtt_ms {
                Some(ms) => CandidateProbeOutcome::Measured(ms),
                None => CandidateProbeOutcome::RemoteFailed(
                    lat.error.unwrap_or_else(|| "probe failed".into()),
                ),
            }
        }
        None => CandidateProbeOutcome::LocalSkipped(format!(
            "candidate '{cand_id}' outbound not initialized"
        )),
    };
    (cand_id, outcome)
}

fn is_local_or_test_probe_host(host: &str) -> bool {
    let bare = host
        .trim()
        .trim_matches(&['[', ']'][..])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if bare.is_empty()
        || bare == "localhost"
        || bare.ends_with(".localhost")
        || bare.ends_with(".test")
        || bare.ends_with(".local")
        || bare.ends_with(".invalid")
    {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn should_use_direct_probe_fallback(probe_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(probe_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    !is_local_or_test_probe_host(host)
}

async fn probe_direct_outbound_with_fallbacks(
    name: String,
    outbound: Arc<dyn Outbound>,
    probe_url: &str,
    fallback_urls: &[&str],
    timeout: Duration,
    unified_delay: bool,
) -> OutboundLatency {
    let deadline = Instant::now() + timeout;
    let trimmed_primary = probe_url.trim();
    let eligible_fallbacks: Vec<&str> = fallback_urls
        .iter()
        .copied()
        .filter(|fb| !fb.eq_ignore_ascii_case(trimmed_primary))
        .collect();

    let remaining = deadline.saturating_duration_since(Instant::now());
    let primary_timeout = if eligible_fallbacks.is_empty() {
        remaining
    } else {
        remaining
            .min(timeout / 2)
            .max(Duration::from_millis(1_200))
            .min(remaining)
    };
    let primary = probe_single_outbound_timeout(
        name.clone(),
        Arc::clone(&outbound),
        probe_url,
        primary_timeout,
        unified_delay,
    )
    .await;
    if primary.rtt_ms.is_some() || eligible_fallbacks.is_empty() {
        return primary;
    }

    let mut last = primary;
    for (idx, &fallback_url) in eligible_fallbacks.iter().enumerate() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let urls_left = (eligible_fallbacks.len() - idx) as u32;
        let share = rem / urls_left;
        let fb_timeout = (if share.is_zero() { rem } else { share })
            .min(DIRECT_FALLBACK_PER_URL_CAP)
            .min(rem);
        let attempt = probe_single_outbound_timeout(
            name.clone(),
            Arc::clone(&outbound),
            fallback_url,
            fb_timeout,
            unified_delay,
        )
        .await;
        if attempt.rtt_ms.is_some() {
            return attempt;
        }
        last = attempt;
    }
    last
}

async fn probe_direct_outbound_with_fallback(
    name: String,
    outbound: Arc<dyn Outbound>,
    probe_url: &str,
    timeout: Duration,
    unified_delay: bool,
    allow_direct_cn_fallback: bool,
) -> OutboundLatency {
    let fallbacks: &[&str] =
        if allow_direct_cn_fallback && should_use_direct_probe_fallback(probe_url) {
            DIRECT_PROBE_FALLBACK_URLS
        } else {
            &[]
        };
    probe_direct_outbound_with_fallbacks(
        name,
        outbound,
        probe_url,
        fallbacks,
        timeout,
        unified_delay,
    )
    .await
}

fn shared_probe_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static CFG: OnceLock<std::result::Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    match CFG.get_or_init(|| {
        crate::outbounds::build_rustls_client_config(&[b"http/1.1".to_vec()], false, false)
            .map(Arc::new)
            .map_err(|e| e.to_string())
    }) {
        Ok(cfg) => Ok(Arc::clone(cfg)),
        Err(msg) => bail!("failed to initialize probe TLS config: {msg}"),
    }
}

/// Read an HTTP/1.x `HEAD` response header block until `\r\n\r\n` (or EOF),
/// validating status code (`204`/`200`/`301`/`302`) and reporting whether the
/// remote side indicated `Connection: close` (or HTTP/1.0 without keep-alive).
async fn read_http_head_response<S: AsyncRead + Unpin + Send>(stream: &mut S) -> Result<(u16, bool)> {
    const MAX_HEADER_BYTES: usize = 8192;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let mut saw_eof = false;
    let mut header_end: Option<usize> = None;

    while buf.len() < MAX_HEADER_BYTES {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            saw_eof = true;
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }

    if buf.is_empty() {
        bail!("empty HTTP probe response");
    }

    let head_slice = &buf[..header_end.unwrap_or(buf.len())];
    let head_str = std::str::from_utf8(head_slice)
        .unwrap_or_else(|_| std::str::from_utf8(&buf[..buf.len().min(256)]).unwrap_or(""));
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or("").trim();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !version.starts_with("HTTP/") || !matches!(status_code, 200 | 204 | 301 | 302) {
        bail!("unexpected probe HTTP status: '{status_line}'");
    }

    let is_http_10 = version.eq_ignore_ascii_case("HTTP/1.0");
    let mut has_conn_close = false;
    let mut has_conn_keep_alive = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("connection")
        {
            for tok in v.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    has_conn_close = true;
                } else if t.eq_ignore_ascii_case("keep-alive") {
                    has_conn_keep_alive = true;
                }
            }
        }
    }

    let server_closed = saw_eof || has_conn_close || (is_http_10 && !has_conn_keep_alive);
    Ok((status_code, server_closed))
}

async fn write_head_and_read_response<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
    req_bytes: &[u8],
) -> Result<(u16, bool)> {
    stream.write_all(req_bytes).await?;
    stream.flush().await?;
    read_http_head_response(stream).await
}

async fn run_http_head_probe_on_stream<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    started: Instant,
    deadline: Instant,
    unified_delay: bool,
) -> Result<u32> {
    let first_conn = if unified_delay { "keep-alive" } else { "close" };
    let first_req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: MeshHarbor/1.0\r\nConnection: {first_conn}\r\n\r\n"
    );
    let first_remaining = deadline.saturating_duration_since(Instant::now());
    if first_remaining.is_zero() {
        bail!("probe timed out before 1st HEAD");
    }
    let (_status1, server_closed) = tokio::time::timeout(
        first_remaining,
        write_head_and_read_response(stream, first_req.as_bytes()),
    )
    .await
    .map_err(|_| anyhow!("probe timed out waiting for 1st HEAD response"))??;

    let first_rtt = started.elapsed().as_millis().max(1) as u32;
    if !unified_delay || server_closed {
        return Ok(first_rtt);
    }

    // Exact Mihomo `unified-delay: true` warm-stream 2nd HEAD measurement (adapter.go:259-274):
    // reuse the ALREADY-ESTABLISHED warm TCP/TLS/proxy stream so cold handshake inflation is removed;
    // if the 2nd HEAD fails cleanly (e.g. server silently closed socket), fall back to `first_rtt`.
    let second_remaining = deadline.saturating_duration_since(Instant::now());
    if second_remaining.is_zero() {
        return Ok(first_rtt);
    }
    let second_started = Instant::now();
    let second_req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: MeshHarbor/1.0\r\nConnection: close\r\n\r\n"
    );
    let second_res = tokio::time::timeout(
        second_remaining,
        write_head_and_read_response(stream, second_req.as_bytes()),
    )
    .await;

    match second_res {
        Ok(Ok(_)) => Ok(second_started.elapsed().as_millis().max(1) as u32),
        Ok(Err(_)) | Err(_) => Ok(first_rtt),
    }
}

/// Real HTTP `HEAD /generate_204` latency probe over an outbound TCP dial using
/// Mihomo / Clash Verge Rev `unified-delay: true` warm 2nd-HEAD RTT measurement.
pub async fn probe_single_outbound(
    name: String,
    outbound: Arc<dyn Outbound>,
    probe_url: &str,
) -> OutboundLatency {
    probe_single_outbound_timeout(name, outbound, probe_url, PROBE_TIMEOUT, true).await
}

async fn probe_single_outbound_timeout_inner(
    outbound: Arc<dyn Outbound>,
    is_https: bool,
    bare_host: String,
    host_header: String,
    path: String,
    target: TargetAddr,
    timeout: Duration,
    unified_delay: bool,
) -> Result<u32> {
    let started = Instant::now();
    let deadline = started + timeout;
    let dial_rem = deadline.saturating_duration_since(Instant::now());
    if dial_rem.is_zero() {
        bail!("probe timed out after {timeout:?}");
    }
    let mut stream = tokio::time::timeout(dial_rem, outbound.dial_tcp_probe(&target))
        .await
        .map_err(|_| anyhow!("probe timed out after {timeout:?}"))??;

    if is_https {
        let tls_cfg = shared_probe_tls_config()?;
        let server_name = rustls::pki_types::ServerName::try_from(bare_host.clone())
            .map_err(|_| anyhow!("invalid TLS probe server name '{bare_host}'"))?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let tls_rem = deadline.saturating_duration_since(Instant::now());
        if tls_rem.is_zero() {
            bail!("probe timed out after {timeout:?}");
        }
        let mut tls_stream = tokio::time::timeout(tls_rem, connector.connect(server_name, stream))
            .await
            .map_err(|_| anyhow!("probe timed out after {timeout:?}"))??;
        run_http_head_probe_on_stream(
            &mut tls_stream,
            &host_header,
            &path,
            started,
            deadline,
            unified_delay,
        )
        .await
    } else {
        run_http_head_probe_on_stream(
            &mut stream,
            &host_header,
            &path,
            started,
            deadline,
            unified_delay,
        )
        .await
    }
}

async fn probe_single_outbound_timeout(
    name: String,
    outbound: Arc<dyn Outbound>,
    probe_url: &str,
    timeout: Duration,
    unified_delay: bool,
) -> OutboundLatency {
    let parsed = match url::Url::parse(probe_url) {
        Ok(u) => u,
        Err(e) => {
            return OutboundLatency {
                name,
                rtt_ms: None,
                error: Some(format!("invalid probe url: {e}")),
            };
        }
    };
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    if !is_https && !parsed.scheme().eq_ignore_ascii_case("http") {
        return OutboundLatency {
            name,
            rtt_ms: None,
            error: Some(format!("unsupported probe url scheme '{}'", parsed.scheme())),
        };
    }
    let host = match parsed.host_str() {
        Some(h) => h.to_string(),
        None => {
            return OutboundLatency {
                name,
                rtt_ms: None,
                error: Some("probe url missing host".to_string()),
            };
        }
    };
    let default_port = if is_https { 443 } else { 80 };
    let port = parsed.port_or_known_default().unwrap_or(default_port);
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let path = if let Some(q) = parsed.query() {
        let p = if parsed.path().is_empty() {
            "/generate_204"
        } else {
            parsed.path()
        };
        format!("{p}?{q}")
    } else if parsed.path().is_empty() {
        "/generate_204".to_string()
    } else {
        parsed.path().to_string()
    };

    let bare_host = host.trim_matches(&['[', ']'][..]).to_string();
    let target = if let Ok(ip) = bare_host.parse::<std::net::IpAddr>() {
        TargetAddr::Socket(SocketAddr::new(ip, port))
    } else {
        TargetAddr::Domain(bare_host.clone(), port)
    };

    let fut: std::pin::Pin<Box<dyn std::future::Future<Output = Result<u32>> + Send>> =
        Box::pin(probe_single_outbound_timeout_inner(
            outbound,
            is_https,
            bare_host,
            host_header,
            path,
            target,
            timeout,
            unified_delay,
        ));
    let res = fut.await;

    match res {
        Ok(rtt_ms) => OutboundLatency {
            name,
            rtt_ms: Some(rtt_ms),
            error: None,
        },
        Err(e) => OutboundLatency {
            name,
            rtt_ms: None,
            error: Some(e.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscription::{OutboundConfig, OutboundProtocol};
    use crate::types::{NoopSocketBinder, OverlayBridge};
    use parking_lot::Mutex;
    use std::net::IpAddr;
    use tokio::net::TcpListener;

    struct TestOverlay {
        exits: Mutex<Vec<ExitNodeCandidate>>,
    }
    impl OverlayBridge for TestOverlay {
        fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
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

    struct DirectEndpointsOnlyOverlay {
        exits: Mutex<Vec<ExitNodeCandidate>>,
    }
    impl OverlayBridge for DirectEndpointsOnlyOverlay {
        fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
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
        fn overlay_tcp_reachable(&self) -> bool {
            false
        }
    }

    #[cfg(feature = "client-outbounds")]
    #[tokio::test]
    async fn url_test_picks_fastest_and_revoked_exit_never_downgrades_to_direct() {
        async fn spawn_http_proxy(delay_ms: u64) -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = s.read(&mut buf).await;
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = s.read(&mut buf).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    });
                }
            });
            port
        }

        let slow_port = spawn_http_proxy(120).await;
        let fast_port = spawn_http_proxy(0).await;

        let overlay = Arc::new(TestOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-1".into(),
                name: "Tokyo Exit".into(),
                overlay_ip: "100.64.0.9".into(),
                online: true,
                rtt_ms: Some(28),
            }]),
        });

        let mgr = PolicyGroupManager::new(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::IosExtension,
            vec![],
            vec![],
        );

        let profile = CompiledProfile {
            version: 1,
            outbounds: vec![
                OutboundConfig {
                    name: "SlowNode".into(),
                    protocol: OutboundProtocol::Http {
                        server: "127.0.0.1".into(),
                        port: slow_port,
                        username: None,
                        password: None,
                        tls: false,
                        sni: None,
                        skip_cert_verify: false,
                    },
                },
                OutboundConfig {
                    name: "FastNode".into(),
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
            ],
            groups: vec![
                PolicyGroupConfig {
                    name: "Auto".into(),
                    kind: PolicyGroupKind::UrlTest,
                    proxies: vec!["SlowNode".into(), "FastNode".into()],
                    url: Some("http://127.0.0.1:80/generate_204".into()),
                    interval_secs: 60,
                    tolerance_ms: 10,
                },
                PolicyGroupConfig {
                    name: "LB".into(),
                    kind: PolicyGroupKind::LoadBalance,
                    proxies: vec!["SlowNode".into(), "FastNode".into()],
                    url: None,
                    interval_secs: 60,
                    tolerance_ms: 50,
                },
            ],
            rules: vec![],
        };

        mgr.load_profile(&profile, None, None);

        // Probe Auto -> FastNode MUST win over SlowNode
        let res = mgr.probe_group_latencies("Auto").await.unwrap();
        assert_eq!(res.len(), 2);
        assert!(res.iter().all(|r| r.rtt_ms.is_some()));
        match mgr.resolve("Auto").unwrap() {
            ResolvedRoute::Proxy(ob) => assert_eq!(ob.name(), "FastNode"),
            _ => panic!("expected FastNode proxy"),
        }

        // HTTP outbound does not support UDP -> TransportCaps enforcement fails closed on UDP!
        assert!(mgr.resolve_for_transport("Auto", true, false).is_err());

        // LoadBalance alternates across members
        let first = match mgr.resolve("LB").unwrap() {
            ResolvedRoute::Proxy(ob) => ob.name().to_string(),
            _ => panic!(),
        };
        let second = match mgr.resolve("LB").unwrap() {
            ResolvedRoute::Proxy(ob) => ob.name().to_string(),
            _ => panic!(),
        };
        assert_ne!(first, second);

        // MeshHarbor Exit group auto-populated with Tokyo Exit
        match mgr.resolve(MESHHARBOR_EXIT_GROUP).unwrap() {
            ResolvedRoute::MeshExit { candidate, .. } => assert_eq!(candidate.node_id, "exit-1"),
            _ => panic!("expected MeshHarbor Exit"),
        }

        // Revoke Tokyo Exit -> resolve MUST fail closed (NOT downgrade to DIRECT!)
        overlay.exits.lock().clear();
        assert!(mgr.resolve(MESHHARBOR_EXIT_GROUP).is_err());

        mgr.shutdown_all().await;
    }

    #[cfg(all(
        feature = "client-outbounds",
        feature = "smart-route",
        feature = "ingress-servers"
    ))]
    #[tokio::test]
    async fn userspace_overlay_active_path_summary_real_probing_and_runtime_failover() {
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant, derive_ss2022_user_psk, now_unix_ms};
        use crate::ingress::ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig};
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use crate::outbounds::shadowsocks::SsCipherKind;
        use crate::smart_route::{
            AdminTransitPolicy, TransitPolicyMode, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };
        use crate::types::OverlayTcpDialer;
        use base64::Engine as _;
        use std::collections::HashSet;
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use tokio::net::UdpSocket;

        struct UserspaceOverlay {
            exits: Mutex<Vec<ExitNodeCandidate>>,
            reachable: AtomicBool,
            dialer: Mutex<Option<Arc<dyn OverlayTcpDialer>>>,
        }
        impl OverlayBridge for UserspaceOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                self.exits.lock().clone()
            }
            fn overlay_tcp_reachable(&self) -> bool {
                self.reachable.load(Ordering::Relaxed)
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                self.dialer.lock().clone()
            }
        }

        // 1. Start local TCP + UDP echo servers AND HTTP 204 probe server behind Exit
        let probe_204_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_204_port = probe_204_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = probe_204_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = s.flush().await;
                });
            }
        });
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        // 2. Allocate a guaranteed-closed port for a dead primary VLESS-REALITY endpoint
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        // 3. Start a LIVE Shadowsocks-2022 Exit server as secondary candidate
        let token = [0x44u8; 32];
        let server_ipsk = vec![0xB2u8; 32];
        let ipsk_b64 = base64::engine::general_purpose::STANDARD.encode(&server_ipsk);
        let auth = NodeAuthTable::new();
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert("exit-hk".to_string());
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u-failover".into(),
                credential_rev: 1,
                allowed_exit_ids: allowed_exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: Some(derive_ss2022_user_psk(&token)),
                hy2_auth_token: None,
            },
        );
        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-hk".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        exit_router.set_dns_override("echo.failover.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let ss_srv = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk,
                default_exit_id: None,
                enable_udp: true,
            },
            Arc::clone(&auth),
            exit_router,
        )
        .await
        .unwrap();

        let overlay = Arc::new(UserspaceOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-hk".into(),
                name: "HK Exit".into(),
                overlay_ip: "100.65.0.3".into(),
                online: true,
                rtt_ms: None,
            }]),
            reachable: AtomicBool::new(false),
            dialer: Mutex::new(None),
        });
        let mgr = PolicyGroupManager::new(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        mgr.set_default_probe_url(format!("http://127.0.0.1:{probe_204_port}/generate_204"));

        // First test real probing with ONLY a dead endpoint (no fake 1ms!)
        let dead_only_topo = VpnTopologySnapshot {
            tenant_id: "t-pg".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-hk".into(),
                name: "HK Exit".into(),
                overlay_ip: "100.65.0.3".into(),
                flow_port: 18448,
                region_code: "HK".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![VpnProtocolEndpoint {
                    protocol: "vless-reality".into(),
                    host: "127.0.0.1".into(),
                    port: dead_port,
                    sni: Some("www.apple.com".into()),
                    public_key: Some(
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x22u8; 32]),
                    ),
                    short_id: Some("01020304".into()),
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["vless-reality".into(), "ss2022".into()],
                forbid_direct_udp: false,
                ..AdminTransitPolicy::default()
            },
            exit_transit_policies: Default::default(),
            user_vpn_token: token,
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        mgr.update_topology(dead_only_topo.clone());

        let dead_probe = mgr
            .probe_group_latencies(MESHHARBOR_EXIT_GROUP)
            .await
            .unwrap();
        assert_eq!(dead_probe.len(), 1);
        assert_eq!(
            dead_probe[0].rtt_ms, None,
            "dead endpoint MUST NOT report fake 1ms RTT!"
        );

        // Now clear unhealthy state via rebind_all and add live SS2022 secondary while
        // keeping unprobed dead VLESS-REALITY ranked #1 to exercise immediate runtime failover!
        mgr.rebind_all(false).await;
        let mut mixed_topo = dead_only_topo;
        mixed_topo.visible_exits[0]
            .direct_endpoints
            .push(VpnProtocolEndpoint {
                protocol: "ss2022".into(),
                host: "127.0.0.1".into(),
                port: ss_srv.local_addr().port(),
                sni: None,
                public_key: None,
                short_id: None,
                server_ipsk_b64: Some(ipsk_b64),
                obfs: None,
                obfs_password: None,
                alpn: vec![],
                skip_cert_verify: false,
                supports_ipv6: false,
                supports_udp: true,
            });
        mgr.update_topology(mixed_topo);

        // Bug #3 check: active_path_summary & active_display_name MUST be populated for DirectExitEndpoint!
        let summary_before = mgr
            .active_path_summary(MESHHARBOR_EXIT_GROUP, None)
            .expect("active_path_summary must NOT be empty for DirectExitEndpoint");
        assert_eq!(summary_before.exit_id, "exit-hk");
        assert_eq!(summary_before.protocol, "vless-reality");
        assert_eq!(summary_before.entry_id, None);
        assert_eq!(
            mgr.active_display_name(MESHHARBOR_EXIT_GROUP, None)
                .as_deref(),
            Some("HK Exit")
        );

        // Bug #1 runtime failover: VERY FIRST dial_tcp_plan starts on dead VLESS-REALITY (#1),
        // marks it unhealthy, and IMMEDIATELY fails over to live SS2022 on the SAME attempt!
        let plan = mgr
            .resolve_dial_plan(MESHHARBOR_EXIT_GROUP, false, false)
            .unwrap();
        let mut s = mgr
            .dial_tcp_plan(
                &plan,
                &TargetAddr::Domain("echo.failover.test".into(), tcp_port),
            )
            .await
            .expect("runtime failover must succeed on first dial attempt");
        s.write_all(b"failover-tcp-ok").await.unwrap();
        s.flush().await.unwrap();
        let mut rbuf = [0u8; 15];
        s.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"failover-tcp-ok");

        // Active path summary now reflects the failed-over live SS2022 path with measured RTT!
        let summary_after = mgr
            .active_path_summary(MESHHARBOR_EXIT_GROUP, None)
            .expect("active_path_summary after failover");
        assert_eq!(summary_after.exit_id, "exit-hk");
        assert_eq!(summary_after.protocol, "ss2022");
        assert!(summary_after.rtt_ms.is_some());

        // UDP failover / healthy slot selection also works!
        let udp_plan = mgr
            .resolve_dial_plan(MESHHARBOR_EXIT_GROUP, true, false)
            .unwrap();
        let udp_target = TargetAddr::Domain("echo.failover.test".into(), udp_port);
        let udp_sock = mgr.dial_udp_plan(&udp_plan, &udp_target).await.unwrap();
        udp_sock.send_to(b"failover-udp-ok", &udp_target).await.unwrap();
        let mut ubuf = [0u8; 64];
        let (un, _) = udp_sock.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..un], b"failover-udp-ok");

        // Real probe now returns measured RTT for live candidate and marks dead candidate unhealthy
        let live_probe = mgr
            .probe_group_latencies(MESHHARBOR_EXIT_GROUP)
            .await
            .unwrap();
        assert!(live_probe[0].rtt_ms.is_some());

        // Also verify userspace OverlayTcpDialer completes MHVF1 echo without kernel TUN!
        let mhvf_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-hk".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        mhvf_router.set_dns_override("echo.failover.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mhvf_srv = crate::ingress::flow_server::MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            mhvf_router,
        )
        .await
        .unwrap();

        struct MockOverlayDialer {
            expected: SocketAddr,
            actual: SocketAddr,
            dials: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for MockOverlayDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                addr == self.expected
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                timeout: Duration,
            ) -> Result<crate::types::OutboundStream> {
                assert_eq!(addr, self.expected);
                self.dials.fetch_add(1, Ordering::SeqCst);
                let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(self.actual))
                    .await??;
                Ok(Box::new(tcp))
            }
        }

        let dialer = Arc::new(MockOverlayDialer {
            expected: "100.65.0.3:18448".parse().unwrap(),
            actual: mhvf_srv.local_addr(),
            dials: AtomicUsize::new(0),
        });
        *overlay.dialer.lock() = Some(dialer.clone());
        overlay.reachable.store(true, Ordering::Relaxed);

        let mhvf_ob = MeshExitOutbound::with_flow_config(
            "HK Exit".into(),
            Some("exit-hk".into()),
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::DirectExit {
                    exit_addr: "100.65.0.3:18448".parse().unwrap(),
                },
                user_token: Some(token),
                cred_rev: 1,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );
        let mut ms = mhvf_ob
            .dial_tcp(&TargetAddr::Domain("echo.failover.test".into(), tcp_port))
            .await
            .expect("MHVF1 must dial overlay IP through OverlayTcpDialer");
        ms.write_all(b"netstack-mhvf").await.unwrap();
        ms.flush().await.unwrap();
        let mut mbuf = [0u8; 13];
        ms.read_exact(&mut mbuf).await.unwrap();
        assert_eq!(&mbuf, b"netstack-mhvf");
        assert_eq!(dialer.dials.load(Ordering::SeqCst), 1);

        mhvf_srv.stop().await;
        ss_srv.stop().await;
        mgr.shutdown_all().await;
    }

    #[cfg(all(feature = "smart-route", feature = "ingress-servers"))]
    #[tokio::test]
    async fn strict_fallback_to_auto_false_denies_fail_closed_and_shared_entry_probes_distinct_exit_rtts()
    {
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant, derive_ss2022_user_psk, now_unix_ms};
        use crate::ingress::flow_server::MeshFlowServer;
        use crate::ingress::ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig};
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use crate::outbounds::shadowsocks::SsCipherKind;
        use crate::topology::{
            AdminTransitPolicy, TransitPolicyMode, VpnEntryNodeInfo, VpnExitNodeInfo,
            VpnProtocolEndpoint, VpnTopologySnapshot, VpnTransitChainSpec,
        };
        use crate::types::OverlayTcpDialer;
        use base64::Engine as _;
        use std::collections::{BTreeMap, HashSet};
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct SharedProbeOverlay {
            exits: Mutex<Vec<ExitNodeCandidate>>,
            reachable: AtomicBool,
            dialer: Mutex<Option<Arc<dyn OverlayTcpDialer>>>,
        }
        impl OverlayBridge for SharedProbeOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                self.exits.lock().clone()
            }
            fn overlay_tcp_reachable(&self) -> bool {
                self.reachable.load(Ordering::Relaxed)
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                self.dialer.lock().clone()
            }
        }

        // 1. Two local HTTP 204 endpoints representing HK (fast, 0ms) vs Tokyo (delayed, 90ms)
        let fast_204 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_port = fast_204.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = fast_204.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = s.flush().await;
                });
            }
        });
        let slow_204 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_port = slow_204.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = slow_204.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = s.flush().await;
                });
            }
        });

        let token = [0x61u8; 32];
        let server_ipsk = vec![0x72u8; 32];
        let ipsk_b64 = base64::engine::general_purpose::STANDARD.encode(&server_ipsk);
        let auth = NodeAuthTable::new();
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert("exit-hk".to_string());
        allowed_exits.insert("exit-jp".to_string());
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u-probe".into(),
                credential_rev: 1,
                allowed_exit_ids: allowed_exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 120_000,
                vless_uuid: None,
                ss2022_user_psk: Some(derive_ss2022_user_psk(&token)),
                hy2_auth_token: None,
            },
        );

        // Two distinct Exit MHVF1 servers: exit-hk resolves probe host to fast_port,
        // exit-jp resolves probe host to slow_port (by proxying different ports via two listeners
        // OR using separate probe ports mapped per exit). Since probe URL has one fixed port,
        // we bind a shared probe host on fast_port vs a delayed wrapper on exit-jp by giving
        // exit-jp's MeshFlowServer a 90ms artificial delay via MockOverlayDialer!
        let hk_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-hk".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        hk_router.set_dns_override("probe.mesh.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let hk_mhvf = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            hk_router,
        )
        .await
        .unwrap();

        let jp_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-jp".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        jp_router.set_dns_override("probe.mesh.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let jp_mhvf = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            jp_router,
        )
        .await
        .unwrap();

        // Shared Entry node (`entry-shared`) with overlay dialer adding 90ms to exit-jp only!
        struct DelayedOverlayDialer {
            hk_overlay: SocketAddr,
            hk_actual: SocketAddr,
            jp_overlay: SocketAddr,
            jp_actual: SocketAddr,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for DelayedOverlayDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                addr == self.hk_overlay || addr == self.jp_overlay
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                timeout: Duration,
            ) -> Result<crate::types::OutboundStream> {
                let target = if addr == self.hk_overlay {
                    self.hk_actual
                } else if addr == self.jp_overlay {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    self.jp_actual
                } else {
                    anyhow::bail!("unexpected overlay addr {addr}");
                };
                let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(target))
                    .await??;
                Ok(Box::new(tcp))
            }
        }

        let mut exit_map = HashMap::new();
        exit_map.insert("exit-hk".to_string(), "100.64.0.31:18443".parse().unwrap());
        exit_map.insert("exit-jp".to_string(), "100.64.0.32:18443".parse().unwrap());
        let entry_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "entry-shared".into(),
                exit_endpoints: Arc::new(RwLock::new(exit_map)),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        entry_router.set_overlay_dialer(Some(Arc::new(DelayedOverlayDialer {
            hk_overlay: "100.64.0.31:18443".parse().unwrap(),
            hk_actual: hk_mhvf.local_addr(),
            jp_overlay: "100.64.0.32:18443".parse().unwrap(),
            jp_actual: jp_mhvf.local_addr(),
        })));
        let ss_entry = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk,
                default_exit_id: None,
                enable_udp: true,
            },
            Arc::clone(&auth),
            entry_router,
        )
        .await
        .unwrap();

        let _ = slow_port; // kept alive above

        let overlay = Arc::new(SharedProbeOverlay {
            exits: Mutex::new(vec![
                ExitNodeCandidate {
                    node_id: "exit-hk".into(),
                    name: "HK Exit".into(),
                    overlay_ip: "100.64.0.31".into(),
                    online: true,
                    rtt_ms: None,
                },
                ExitNodeCandidate {
                    node_id: "exit-jp".into(),
                    name: "JP Exit".into(),
                    overlay_ip: "100.64.0.32".into(),
                    online: true,
                    rtt_ms: None,
                },
            ]),
            reachable: AtomicBool::new(false),
            dialer: Mutex::new(None),
        });

        let mgr = PolicyGroupManager::new(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        mgr.set_default_probe_url(format!("http://probe.mesh.test:{fast_port}/generate_204"));

        // A. Strict `fallback_to_auto = false` with an offline/ungranted chain MUST deny
        //    fail-closed in PolicyGroupManager::resolve & resolve_dial_plan (NEVER raw MeshExitOutbound!).
        let mut strict_exit_policies = BTreeMap::new();
        strict_exit_policies.insert(
            "exit-hk".to_string(),
            AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["ss2022".into()],
                forbid_direct_udp: false,
                transit_chains: vec![VpnTransitChainSpec {
                    name: "Dead Strict Chain".into(),
                    hop_node_ids: vec!["entry-missing".into()],
                    client_regions: vec![],
                    priority: 0,
                }],
                fallback_to_auto: false,
                policy_rev: 5,
            },
        );
        let strict_topo = VpnTopologySnapshot {
            tenant_id: "tid-strict".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-hk".into(),
                name: "HK Exit".into(),
                overlay_ip: "100.64.0.31".into(),
                flow_port: 18443,
                region_code: "HK".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: strict_exit_policies,
            user_vpn_token: token,
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        mgr.update_topology(strict_topo);
        assert!(
            mgr.resolve(MESHHARBOR_EXIT_GROUP).is_err(),
            "strict fallback_to_auto=false with no valid chain must fail closed in resolve()"
        );
        assert!(
            mgr.resolve_dial_plan(MESHHARBOR_EXIT_GROUP, false, false)
                .is_err(),
            "strict fallback_to_auto=false must fail closed in resolve_dial_plan()"
        );

        // B. Shared Entry fronting HK (fast) and JP (90ms slower) exits: end-to-end probe MUST
        //    measure distinct real RTTs for HK vs JP through the exact Entry+Exit path!
        let shared_topo = VpnTopologySnapshot {
            tenant_id: "tid-shared".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-hk".into(),
                    name: "HK Exit".into(),
                    overlay_ip: "100.64.0.31".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: None,
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-jp".into(),
                    name: "JP Exit".into(),
                    overlay_ip: "100.64.0.32".into(),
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
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-shared".into(),
                name: "Shared Entry".into(),
                overlay_ip: "100.64.0.10".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: None,
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "ss2022".into(),
                    host: "127.0.0.1".into(),
                    port: ss_entry.local_addr().port(),
                    sni: None,
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: Some(ipsk_b64),
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
                schedule_hint: Default::default(),
            }],
            allow_direct_exit: false,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::PinChain,
                pinned_entries: vec!["entry-shared".into()],
                protocol_order: vec!["ss2022".into()],
                forbid_direct_udp: false,
                ..AdminTransitPolicy::default()
            },
            exit_transit_policies: BTreeMap::new(),
            user_vpn_token: token,
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        };
        mgr.update_topology(shared_topo);

        let latencies = mgr
            .probe_group_latencies(MESHHARBOR_EXIT_GROUP)
            .await
            .unwrap();
        let hk_rtt = latencies
            .iter()
            .find(|l| l.name == "HK Exit")
            .and_then(|l| l.rtt_ms)
            .expect("HK Exit end-to-end probe must succeed");
        let jp_rtt = latencies
            .iter()
            .find(|l| l.name == "JP Exit")
            .and_then(|l| l.rtt_ms)
            .expect("JP Exit end-to-end probe must succeed");
        assert!(
            jp_rtt >= hk_rtt.saturating_add(50),
            "shared-entry Tokyo exit ({jp_rtt}ms) must measure significantly higher real RTT than HK exit ({hk_rtt}ms)"
        );

        ss_entry.stop().await;
        hk_mhvf.stop().await;
        jp_mhvf.stop().await;
        mgr.shutdown_all().await;
    }

    #[cfg(all(feature = "smart-route", feature = "ingress-servers"))]
    #[tokio::test]
    async fn failover_reserves_final_attempt_for_distinct_backup_chain_when_four_proto_primary_intermediate_is_dead() {
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant, hash_user_token, now_unix_ms};
        use crate::ingress::flow_server::serve_mhvf_stream;
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use crate::smart_route::{AdminTransitPolicy, TransitPolicyMode, VpnEntryNodeInfo, VpnExitNodeInfo};
        use crate::topology::{VpnCompiledTransitRoute, VpnTransitChainSpec, compute_transit_route_id};
        use crate::types::{NoopSocketBinder, OverlayBridge, OverlayTcpDialer};
        use std::collections::BTreeMap;
        use std::net::{IpAddr, Ipv4Addr};
        use tokio::net::{TcpListener, UdpSocket};

        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        let token = [0x88u8; 32];
        let token_hash = hash_user_token(&token);
        let exit_id = "exit-backup-test";
        let policy_rev = 5u64;
        let backup_route_id = compute_transit_route_id(
            "t-backup",
            policy_rev,
            &["hop0-backup".to_string()],
            exit_id,
        );

        let grant = UserVpnGrant {
            user_id: "u-backup".into(),
            credential_rev: 1,
            allowed_exit_ids: HashSet::from([exit_id.to_string()]),
            allow_direct_exit: false,
            expires_at_ms: now_unix_ms() + 60_000,
            vless_uuid: None,
            ss2022_user_psk: None,
            hy2_auth_token: None,
        };

        let backup_hop0_auth = NodeAuthTable::new();
        backup_hop0_auth.replace_all(vec![(token_hash, Some(token), grant.clone())]);
        backup_hop0_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: backup_route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 0,
            hop_node_id: "hop0-backup".into(),
            expected_prev_overlay_ip: None,
            next_node_id: exit_id.into(),
            next_overlay_addr: Some("100.64.50.20:18443".into()),
            is_final_exit: false,
        }]);

        let exit_auth = NodeAuthTable::new();
        exit_auth.replace_all(vec![(token_hash, None, grant)]);
        exit_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: backup_route_id,
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 1,
            hop_node_id: exit_id.into(),
            expected_prev_overlay_ip: Some("100.64.50.11".into()),
            next_node_id: String::new(),
            next_overlay_addr: None,
            is_final_exit: true,
        }]);

        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: exit_id.into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );

        struct FabricDialer {
            src_ip: IpAddr,
            nodes: Arc<RwLock<HashMap<SocketAddr, (Arc<NodeAuthTable>, Arc<IngressRouter>)>>>,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for FabricDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                crate::types::is_mesh_overlay_ip(addr.ip())
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<OutboundStream> {
                let Some((auth, router)) = self.nodes.read().get(&addr).cloned() else {
                    bail!("simulated dead intermediate/hop at {addr}");
                };
                let (cli, srv) = tokio::io::duplex(32 * 1024);
                let src_ip = self.src_ip;
                tokio::spawn(async move {
                    let _ = serve_mhvf_stream(srv, src_ip, auth, router).await;
                });
                Ok(Box::new(cli))
            }
        }

        let fabric_nodes = Arc::new(RwLock::new(HashMap::new()));
        let backup_hop0_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "hop0-backup".into(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        backup_hop0_router.set_overlay_dialer(Some(Arc::new(FabricDialer {
            src_ip: "100.64.50.11".parse().unwrap(),
            nodes: Arc::clone(&fabric_nodes),
        })));
        {
            let mut g = fabric_nodes.write();
            g.insert(
                "100.64.50.11:18443".parse().unwrap(),
                (Arc::clone(&backup_hop0_auth), Arc::clone(&backup_hop0_router)),
            );
            g.insert(
                "100.64.50.20:18443".parse().unwrap(),
                (Arc::clone(&exit_auth), Arc::clone(&exit_router)),
            );
        }

        // Bind a closed local TCP port so public-transport primary attempts fail fast with ECONNREFUSED.
        let closed_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_l.local_addr().unwrap().port();
        drop(closed_l);

        struct TestOverlay {
            dialer: Arc<dyn OverlayTcpDialer>,
            exit_id: String,
        }
        impl OverlayBridge for TestOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![ExitNodeCandidate {
                    node_id: self.exit_id.clone(),
                    name: "Backup Test Exit".into(),
                    overlay_ip: "100.64.50.20".into(),
                    online: true,
                    rtt_ms: None,
                }]
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                Some(Arc::clone(&self.dialer))
            }
        }

        let overlay: SharedOverlayBridge = Arc::new(TestOverlay {
            dialer: Arc::new(FabricDialer {
                src_ip: "100.64.50.200".parse().unwrap(),
                nodes: Arc::clone(&fabric_nodes),
            }),
            exit_id: exit_id.into(),
        });

        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );

        let ipsk_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x11u8; 32]);
        let dead_pk_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x22u8; 32],
        );

        let mut exit_policies = BTreeMap::new();
        exit_policies.insert(
            exit_id.to_string(),
            AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec![
                    "mhvf1".into(),
                    "vless-reality".into(),
                    "ss2022".into(),
                    "hysteria2".into(),
                ],
                forbid_direct_udp: false,
                transit_chains: vec![
                    VpnTransitChainSpec {
                        name: "Dead 4-Proto Primary".into(),
                        hop_node_ids: vec!["hop0-primary-dead".into(), "hop1-dead".into()],
                        client_regions: vec![],
                        priority: 0,
                    },
                    VpnTransitChainSpec {
                        name: "Healthy Backup".into(),
                        hop_node_ids: vec!["hop0-backup".into()],
                        client_regions: vec![],
                        priority: 1,
                    },
                ],
                fallback_to_auto: false,
                policy_rev,
            },
        );

        let topo = VpnTopologySnapshot {
            tenant_id: "t-backup".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: exit_id.into(),
                name: "Backup Test Exit".into(),
                overlay_ip: "100.64.50.20".into(),
                flow_port: 18443,
                region_code: "JP".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![
                VpnEntryNodeInfo {
                    node_id: "hop0-primary-dead".into(),
                    name: "Primary Hop0".into(),
                    overlay_ip: "100.64.50.10".into(),
                    flow_port: 18443,
                    region_code: "CN".into(),
                    online: true,
                    rtt_ms: None,
                    // 4 transports on the same broken primary chain!
                    endpoints: vec![
                        VpnProtocolEndpoint {
                            protocol: "mhvf1".into(),
                            host: "100.64.50.10".into(),
                            port: 18443,
                            sni: None,
                            public_key: None,
                            short_id: None,
                            server_ipsk_b64: None,
                            obfs: None,
                            obfs_password: None,
                            alpn: vec![],
                            skip_cert_verify: false,
                            supports_ipv6: false,
                            supports_udp: true,
                        },
                        VpnProtocolEndpoint {
                            protocol: "vless-reality".into(),
                            host: "127.0.0.1".into(),
                            port: closed_port,
                            sni: Some("www.apple.com".into()),
                            public_key: Some(dead_pk_b64.clone()),
                            short_id: Some("01020304".into()),
                            server_ipsk_b64: None,
                            obfs: None,
                            obfs_password: None,
                            alpn: vec![],
                            skip_cert_verify: false,
                            supports_ipv6: false,
                            supports_udp: true,
                        },
                        VpnProtocolEndpoint {
                            protocol: "ss2022".into(),
                            host: "127.0.0.1".into(),
                            port: closed_port,
                            sni: None,
                            public_key: None,
                            short_id: None,
                            server_ipsk_b64: Some(ipsk_b64.clone()),
                            obfs: None,
                            obfs_password: None,
                            alpn: vec![],
                            skip_cert_verify: false,
                            supports_ipv6: false,
                            supports_udp: true,
                        },
                        VpnProtocolEndpoint {
                            protocol: "vless-reality".into(),
                            host: "127.0.0.1".into(),
                            port: closed_port.saturating_add(1).max(1),
                            sni: Some("www.cloudflare.com".into()),
                            public_key: Some(dead_pk_b64),
                            short_id: Some("01020304".into()),
                            server_ipsk_b64: None,
                            obfs: None,
                            obfs_password: None,
                            alpn: vec![],
                            skip_cert_verify: false,
                            supports_ipv6: false,
                            supports_udp: true,
                        },
                    ],
                    schedule_hint: Default::default(),
                },
                VpnEntryNodeInfo {
                    node_id: "hop1-dead".into(),
                    name: "Dead Hop1".into(),
                    overlay_ip: "100.64.50.12".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    online: true,
                    rtt_ms: None,
                    endpoints: vec![],
                    schedule_hint: Default::default(),
                },
                VpnEntryNodeInfo {
                    node_id: "hop0-backup".into(),
                    name: "Backup Hop0".into(),
                    overlay_ip: "100.64.50.11".into(),
                    flow_port: 18443,
                    region_code: "CN".into(),
                    online: true,
                    rtt_ms: None,
                    endpoints: vec![VpnProtocolEndpoint {
                        protocol: "mhvf1".into(),
                        host: "100.64.50.11".into(),
                        port: 18443,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: true,
                    }],
                    schedule_hint: Default::default(),
                },
            ],
            allow_direct_exit: false,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: exit_policies,
            user_vpn_token: token,
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        };

        mgr.update_topology(topo);

        // Single TCP dial MUST fail over past the 4-protocol broken primary onto the healthy Backup chain!
        let tcp_plan = mgr
            .resolve_dial_plan(MESHHARBOR_EXIT_GROUP, false, false)
            .expect("tcp dial plan");
        let tcp_dst = TargetAddr::Socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            tcp_echo_port,
        ));
        let mut s = mgr
            .dial_tcp_plan(&tcp_plan, &tcp_dst)
            .await
            .expect("single TCP dial must reserve final failover attempt for healthy Backup chain");
        // Drop the dial plan while stream `s` stays open: failed primary lease must be 0,
        // and winning backup lease MUST stay alive for the entire stream lifetime!
        drop(tcp_plan);
        assert_eq!(mgr.smart_route().entry_load_counts("hop0-primary-dead").0, 0);
        assert_eq!(mgr.smart_route().entry_load_counts("hop0-backup").0, 1);
        s.write_all(b"backup-tcp-ok").await.unwrap();
        s.flush().await.unwrap();
        let mut tbuf = [0u8; 13];
        s.read_exact(&mut tbuf).await.unwrap();
        assert_eq!(&tbuf, b"backup-tcp-ok");
        drop(s);
        assert_eq!(mgr.smart_route().entry_load_counts("hop0-backup").0, 0);

        // Also verify UDP single-dial failover onto the Backup chain and stream-lifetime UDP lease!
        let udp_plan = mgr
            .resolve_dial_plan(MESHHARBOR_EXIT_GROUP, true, false)
            .expect("udp dial plan");
        let udp_dst = TargetAddr::Socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            udp_echo_port,
        ));
        let u = mgr
            .dial_udp_plan(&udp_plan, &udp_dst)
            .await
            .expect("single UDP dial must fail over to healthy Backup chain");
        drop(udp_plan);
        assert_eq!(mgr.smart_route().entry_load_counts("hop0-backup").2, 1);
        u.send_to(b"backup-udp-ok", &udp_dst).await.unwrap();
        let mut ubuf = [0u8; 64];
        let (un, _) = u.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..un], b"backup-udp-ok");
        drop(u);
        assert_eq!(mgr.smart_route().entry_load_counts("hop0-backup").2, 0);

        mgr.shutdown_all().await;
    }

    #[test]
    fn smart_candidate_udp_dial_timeout_fits_multiple_failovers_inside_outer_10s_budget_p1_6() {
        assert_eq!(SMART_CANDIDATE_UDP_DIAL_TIMEOUT, Duration::from_secs(4));
        assert!(
            SMART_PRIMARY_UDP_ATTEMPT_TIMEOUT <= Duration::from_millis(2500),
            "initial primary UDP attempts must be capped <= 2.5s"
        );
        assert!(
            SMART_PRIMARY_UDP_ATTEMPT_TIMEOUT * 3 < Duration::from_secs(10),
            "3 stalled primary attempts must leave budget inside the 10s shared deadline"
        );
    }

    #[test]
    fn policy_groups_skip_hard_exhausted_exits_in_url_test_fallback_and_load_balance() {
        use crate::subscription::{OutboundConfig, PolicyGroupConfig, PolicyGroupKind};
        use crate::topology::{AdminTransitPolicy, NodeScheduleHint, VpnExitNodeInfo};

        struct TwoExitOverlay;
        impl OverlayBridge for TwoExitOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![
                    ExitNodeCandidate {
                        node_id: "exit-a".into(),
                        name: "Exit A".into(),
                        overlay_ip: "100.64.9.1".into(),
                        online: true,
                        rtt_ms: Some(15),
                    },
                    ExitNodeCandidate {
                        node_id: "exit-b".into(),
                        name: "Exit B".into(),
                        overlay_ip: "100.64.9.2".into(),
                        online: true,
                        rtt_ms: Some(40),
                    },
                ]
            }
        }

        let mgr = PolicyGroupManager::new(
            Arc::new(TwoExitOverlay),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        mgr.load_profile(
            &crate::subscription::CompiledProfile {
                version: crate::subscription::COMPILED_PROFILE_VERSION,
                outbounds: Vec::<OutboundConfig>::new(),
                groups: vec![
                    PolicyGroupConfig {
                        name: "AUTO-UT".into(),
                        kind: PolicyGroupKind::UrlTest,
                        proxies: vec!["Exit A".into(), "Exit B".into()],
                        url: None,
                        interval_secs: 300,
                        tolerance_ms: 50,
                    },
                    PolicyGroupConfig {
                        name: "AUTO-FB".into(),
                        kind: PolicyGroupKind::Fallback,
                        proxies: vec!["Exit A".into(), "Exit B".into()],
                        url: None,
                        interval_secs: 300,
                        tolerance_ms: 50,
                    },
                    PolicyGroupConfig {
                        name: "AUTO-LB".into(),
                        kind: PolicyGroupKind::LoadBalance,
                        proxies: vec!["Exit A".into(), "Exit B".into()],
                        url: None,
                        interval_secs: 300,
                        tolerance_ms: 50,
                    },
                ],
                rules: vec![],
            },
            None,
            None,
        );

        let make_topo = |a_ex: bool, b_ex: bool| VpnTopologySnapshot {
            tenant_id: "t-pg-ex".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-a".into(),
                    name: "Exit A".into(),
                    overlay_ip: "100.64.9.1".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(15),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: NodeScheduleHint {
                        hard_exhausted: a_ex,
                        ..Default::default()
                    },
                },
                VpnExitNodeInfo {
                    node_id: "exit-b".into(),
                    name: "Exit B".into(),
                    overlay_ip: "100.64.9.2".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(40),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: NodeScheduleHint {
                        hard_exhausted: b_ex,
                        ..Default::default()
                    },
                },
            ],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x21u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };

        // Mark Exit A hard-exhausted -> UrlTest, Fallback, and LoadBalance MUST all skip Exit A and choose Exit B!
        mgr.update_topology(make_topo(true, false));

        let check_exit_id = |group: &str| -> String {
            match mgr.resolve_dial_plan(group, false, false).unwrap() {
                ResolvedDialPlan::SmartExit { exit_id, .. } => exit_id,
                _ => panic!("expected SmartExit for {group}"),
            }
        };
        assert_eq!(check_exit_id("AUTO-UT"), "exit-b");
        assert_eq!(check_exit_id("AUTO-FB"), "exit-b");
        for _ in 0..8 {
            assert_eq!(check_exit_id("AUTO-LB"), "exit-b");
        }

        // When EVERY exit is hard-exhausted, PolicyGroup falls back cleanly (SmartPathSelector denies fail-closed without panicking)
        mgr.update_topology(make_topo(true, true));
        assert!(mgr.resolve_dial_plan("AUTO-UT", false, false).is_err());
        assert!(mgr.resolve_dial_plan("AUTO-FB", false, false).is_err());
        assert!(mgr.resolve_dial_plan("AUTO-LB", false, false).is_err());
    }

    #[cfg(feature = "ingress-servers")]
    #[tokio::test]
    async fn udp_dial_shared_deadline_reaches_healthy_backup_past_three_stalled_primaries_p1_3() {
        use crate::OverlayTcpDialer;
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant, now_unix_ms};
        use crate::ingress::flow_server::serve_mhvf_stream;
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use crate::topology::{
            AdminTransitPolicy, TransitPolicyMode, VpnCompiledTransitRoute, VpnEntryNodeInfo,
            VpnExitNodeInfo, VpnTransitChainSpec, compute_transit_route_id,
        };
        use std::collections::{BTreeMap, HashMap, HashSet};
        use std::net::Ipv4Addr;
        use tokio::net::{TcpListener, UdpSocket};

        // 1. Local UDP echo server
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_port = udp_echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        // 2. Three stalled TCP listeners (accept TCP & hold open forever -> simulate 3 blackholed primary candidates!)
        let mut stalled_ports = Vec::new();
        let mut stalled_tasks = Vec::new();
        for _ in 0..3 {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            stalled_ports.push(l.local_addr().unwrap().port());
            stalled_tasks.push(tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((s, _)) = l.accept().await {
                    held.push(s);
                }
            }));
        }

        // 3. Healthy backup chain: hop0-backup -> exit-p13 over overlay fabric
        let token = [0x91u8; 32];
        let policy_rev = 1u64;
        let exit_id = "exit-p13";
        let backup_route_id = compute_transit_route_id(
            "t-p13",
            policy_rev,
            &["hop0-backup".to_string()],
            exit_id,
        );

        let fabric_nodes: Arc<
            parking_lot::RwLock<HashMap<SocketAddr, (Arc<NodeAuthTable>, Arc<IngressRouter>)>>,
        > = Arc::new(parking_lot::RwLock::new(HashMap::new()));

        struct FabricDialer {
            src_ip: IpAddr,
            nodes: Arc<
                parking_lot::RwLock<HashMap<SocketAddr, (Arc<NodeAuthTable>, Arc<IngressRouter>)>>,
            >,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for FabricDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                crate::types::is_mesh_overlay_ip(addr.ip())
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<OutboundStream> {
                let target = self.nodes.read().get(&addr).cloned();
                let Some((auth, router)) = target else {
                    // Simulate stalled/blackholed primary overlay hop that never answers!
                    futures::future::pending::<()>().await;
                    unreachable!()
                };
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let src_ip = self.src_ip;
                tokio::spawn(async move {
                    let _ = serve_mhvf_stream(server_io, src_ip, auth, router).await;
                });
                Ok(Box::new(client_io))
            }
        }

        let grant = UserVpnGrant {
            user_id: "u-p13".into(),
            credential_rev: 1,
            allowed_exit_ids: HashSet::from([exit_id.to_string()]),
            allow_direct_exit: true,
            expires_at_ms: now_unix_ms() + 120_000,
            vless_uuid: None,
            ss2022_user_psk: None,
            hy2_auth_token: None,
        };
        let exit_addr: SocketAddr = "100.64.60.20:18443".parse().unwrap();
        let backup_hop_addr: SocketAddr = "100.64.60.11:18443".parse().unwrap();

        let exit_auth = NodeAuthTable::new();
        exit_auth.upsert_with_raw_token(&token, grant.clone());
        exit_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: backup_route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 1,
            hop_node_id: exit_id.into(),
            expected_prev_overlay_ip: Some("100.64.60.11".into()),
            next_node_id: exit_id.into(),
            next_overlay_addr: None,
            is_final_exit: true,
        }]);
        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: exit_id.into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        fabric_nodes.write().insert(exit_addr, (exit_auth, exit_router));

        let backup_auth = NodeAuthTable::new();
        backup_auth.upsert_with_raw_token(&token, grant);
        backup_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: backup_route_id,
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 0,
            hop_node_id: "hop0-backup".into(),
            expected_prev_overlay_ip: None,
            next_node_id: exit_id.into(),
            next_overlay_addr: Some(exit_addr.to_string()),
            is_final_exit: false,
        }]);
        let backup_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "hop0-backup".into(),
                exit_endpoints: Arc::new(parking_lot::RwLock::new(HashMap::from([(
                    exit_id.to_string(),
                    exit_addr,
                )]))),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        backup_router.set_overlay_dialer(Some(Arc::new(FabricDialer {
            src_ip: "100.64.60.11".parse().unwrap(),
            nodes: Arc::clone(&fabric_nodes),
        })));
        fabric_nodes
            .write()
            .insert(backup_hop_addr, (backup_auth, backup_router));

        struct P13Overlay {
            dialer: Arc<dyn OverlayTcpDialer>,
            exit_id: String,
        }
        impl OverlayBridge for P13Overlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![ExitNodeCandidate {
                    node_id: self.exit_id.clone(),
                    name: "P13 Exit".into(),
                    overlay_ip: "100.64.60.20".into(),
                    online: true,
                    rtt_ms: None,
                }]
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                Some(Arc::clone(&self.dialer))
            }
        }

        let mgr = PolicyGroupManager::new(
            Arc::new(P13Overlay {
                dialer: Arc::new(FabricDialer {
                    src_ip: "100.64.60.200".parse().unwrap(),
                    nodes: Arc::clone(&fabric_nodes),
                }),
                exit_id: exit_id.into(),
            }),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );

        let ipsk_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [0x31u8; 32],
        );
        let pk_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x32u8; 32],
        );

        let mut exit_policies = BTreeMap::new();
        exit_policies.insert(
            exit_id.to_string(),
            AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["mhvf1".into(), "vless-reality".into(), "ss2022".into()],
                forbid_direct_udp: false,
                transit_chains: vec![
                    VpnTransitChainSpec {
                        name: "Stalled 3-Candidate Primary".into(),
                        hop_node_ids: vec!["hop0-stalled".into()],
                        client_regions: vec![],
                        priority: 0,
                    },
                    VpnTransitChainSpec {
                        name: "Healthy Backup".into(),
                        hop_node_ids: vec!["hop0-backup".into()],
                        client_regions: vec![],
                        priority: 1,
                    },
                ],
                fallback_to_auto: false,
                policy_rev,
            },
        );

        mgr.update_topology(VpnTopologySnapshot {
            tenant_id: "t-p13".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: exit_id.into(),
                name: "P13 Exit".into(),
                overlay_ip: "100.64.60.20".into(),
                flow_port: 18443,
                region_code: "JP".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![
                VpnEntryNodeInfo {
                    node_id: "hop0-stalled".into(),
                    name: "Stalled Primary".into(),
                    overlay_ip: "100.64.60.10".into(),
                    flow_port: 18443,
                    region_code: "CN".into(),
                    online: true,
                    rtt_ms: None,
                    // 3 stalled primary candidates (overlay hang + 2 stalled TCP blackhole ports)
                    endpoints: vec![
                        VpnProtocolEndpoint {
                            protocol: "mhvf1".into(),
                            host: "100.64.60.10".into(),
                            port: 18443,
                            sni: None,
                            public_key: None,
                            short_id: None,
                            server_ipsk_b64: None,
                            obfs: None,
                            obfs_password: None,
                            alpn: vec![],
                            skip_cert_verify: false,
                            supports_ipv6: false,
                            supports_udp: true,
                        },
                        VpnProtocolEndpoint {
                            protocol: "vless-reality".into(),
                            host: "127.0.0.1".into(),
                            port: stalled_ports[0],
                            sni: Some("www.apple.com".into()),
                            public_key: Some(pk_b64),
                            short_id: Some("01020304".into()),
                            server_ipsk_b64: None,
                            obfs: None,
                            obfs_password: None,
                            alpn: vec![],
                            skip_cert_verify: false,
                            supports_ipv6: false,
                            supports_udp: true,
                        },
                        VpnProtocolEndpoint {
                            protocol: "ss2022".into(),
                            host: "127.0.0.1".into(),
                            port: stalled_ports[1],
                            sni: None,
                            public_key: None,
                            short_id: None,
                            server_ipsk_b64: Some(ipsk_b64),
                            obfs: None,
                            obfs_password: None,
                            alpn: vec![],
                            skip_cert_verify: false,
                            supports_ipv6: false,
                            supports_udp: true,
                        },
                    ],
                    schedule_hint: Default::default(),
                },
                VpnEntryNodeInfo {
                    node_id: "hop0-backup".into(),
                    name: "Healthy Backup".into(),
                    overlay_ip: "100.64.60.11".into(),
                    flow_port: 18443,
                    region_code: "CN".into(),
                    online: true,
                    rtt_ms: None,
                    endpoints: vec![VpnProtocolEndpoint {
                        protocol: "mhvf1".into(),
                        host: "100.64.60.11".into(),
                        port: 18443,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: true,
                    }],
                    schedule_hint: Default::default(),
                },
            ],
            allow_direct_exit: false,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: exit_policies,
            user_vpn_token: token,
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        });

        let udp_plan = mgr
            .resolve_dial_plan(MESHHARBOR_EXIT_GROUP, true, false)
            .expect("udp dial plan");
        let udp_dst = TargetAddr::Socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            udp_echo_port,
        ));
        let started = Instant::now();
        let deadline = started + Duration::from_secs(10);
        let sock = mgr
            .dial_udp_plan_with_deadline(&udp_plan, &udp_dst, deadline)
            .await
            .expect("healthy backup chain MUST succeed before 10s shared deadline despite 3 stalled primary candidates");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(9),
            "failover past stalled primaries to healthy backup must complete well before 10s, took {:?}",
            elapsed
        );

        sock.send_to(b"p1-3-ok", &udp_dst).await.unwrap();
        let mut rbuf = [0u8; 32];
        let (n, _) = sock.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"p1-3-ok");
        drop(sock);

        for t in stalled_tasks {
            t.abort();
        }
        echo_task.abort();
        mgr.shutdown_all().await;
    }

    #[test]
    fn policy_groups_evaluate_udp_exhaustion_independently_of_direct_tcp_candidate() {
        use crate::subscription::{OutboundConfig, PolicyGroupConfig, PolicyGroupKind};
        use crate::topology::{
            AdminTransitPolicy, NodeScheduleHint, TransitPolicyMode, VpnEntryNodeInfo,
            VpnExitNodeInfo, VpnProtocolEndpoint,
        };

        struct TwoExitOverlay;
        impl OverlayBridge for TwoExitOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![
                    ExitNodeCandidate {
                        node_id: "exit-a".into(),
                        name: "Exit A".into(),
                        overlay_ip: "100.64.11.1".into(),
                        online: true,
                        rtt_ms: Some(15),
                    },
                    ExitNodeCandidate {
                        node_id: "exit-b".into(),
                        name: "Exit B".into(),
                        overlay_ip: "100.64.11.2".into(),
                        online: true,
                        rtt_ms: Some(30),
                    },
                ]
            }
        }

        let mgr = PolicyGroupManager::new(
            Arc::new(TwoExitOverlay),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        mgr.load_profile(
            &crate::subscription::CompiledProfile {
                version: crate::subscription::COMPILED_PROFILE_VERSION,
                outbounds: Vec::<OutboundConfig>::new(),
                groups: vec![
                    PolicyGroupConfig {
                        name: "AUTO-UT".into(),
                        kind: PolicyGroupKind::UrlTest,
                        proxies: vec!["Exit A".into(), "Exit B".into()],
                        url: None,
                        interval_secs: 300,
                        tolerance_ms: 50,
                    },
                    PolicyGroupConfig {
                        name: "AUTO-FB".into(),
                        kind: PolicyGroupKind::Fallback,
                        proxies: vec!["Exit A".into(), "Exit B".into()],
                        url: None,
                        interval_secs: 300,
                        tolerance_ms: 50,
                    },
                    PolicyGroupConfig {
                        name: "AUTO-LB".into(),
                        kind: PolicyGroupKind::LoadBalance,
                        proxies: vec!["Exit A".into(), "Exit B".into()],
                        url: None,
                        interval_secs: 300,
                        tolerance_ms: 50,
                    },
                ],
                rules: vec![],
            },
            None,
            None,
        );

        let mut exit_policies = std::collections::BTreeMap::new();
        // Exit A forbids direct UDP and has ONLY the single granted entry `entry-dead`
        // (which is hard_exhausted) as a UDP relay, while Exit A's direct overlay TCP path
        // remains healthy!
        exit_policies.insert(
            "exit-a".to_string(),
            AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec![],
                forbid_direct_udp: true,
                transit_chains: vec![],
                fallback_to_auto: true,
                policy_rev: 1,
            },
        );
        // Exit B permits direct UDP (healthy direct overlay UDP path).
        exit_policies.insert(
            "exit-b".to_string(),
            AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec![],
                forbid_direct_udp: false,
                transit_chains: vec![],
                fallback_to_auto: true,
                policy_rev: 1,
            },
        );

        mgr.update_topology(VpnTopologySnapshot {
            tenant_id: "t-pg-udp".into(),
            visible_exits: vec![
                VpnExitNodeInfo {
                    node_id: "exit-a".into(),
                    name: "Exit A".into(),
                    overlay_ip: "100.64.11.1".into(),
                    flow_port: 18443,
                    region_code: "HK".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(15),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: NodeScheduleHint::default(),
                },
                VpnExitNodeInfo {
                    node_id: "exit-b".into(),
                    name: "Exit B".into(),
                    overlay_ip: "100.64.11.2".into(),
                    flow_port: 18443,
                    region_code: "JP".into(),
                    region_label: None,
                    online: true,
                    rtt_ms: Some(30),
                    supports_ipv6: false,
                    direct_endpoints: vec![],
                    schedule_hint: NodeScheduleHint::default(),
                },
            ],
            granted_entries: vec![VpnEntryNodeInfo {
                node_id: "entry-dead".into(),
                name: "Entry Dead".into(),
                overlay_ip: "100.64.11.10".into(),
                flow_port: 18443,
                region_code: "CN".into(),
                online: true,
                rtt_ms: Some(10),
                endpoints: vec![VpnProtocolEndpoint {
                    protocol: "mhvf1".into(),
                    host: "100.64.11.10".into(),
                    port: 18443,
                    sni: None,
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: true,
                }],
                schedule_hint: NodeScheduleHint {
                    hard_exhausted: true,
                    ..Default::default()
                },
            }],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy::default(),
            exit_transit_policies: exit_policies,
            user_vpn_token: [0x22u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        });

        let resolve_exit_id = |group: &str, is_udp: bool| -> String {
            match mgr.resolve_dial_plan(group, is_udp, false).unwrap() {
                ResolvedDialPlan::SmartExit { exit_id, .. } => exit_id,
                _ => panic!("expected SmartExit for {group} (udp={is_udp})"),
            }
        };

        // TCP still uses Exit A via its healthy direct TCP path!
        assert_eq!(resolve_exit_id("AUTO-UT", false), "exit-a");
        assert_eq!(resolve_exit_id("AUTO-FB", false), "exit-a");

        // UDP MUST see that Exit A's only permitted UDP relay (`entry-dead`) is exhausted
        // and immediately skip to Exit B in UrlTest, Fallback, and LoadBalance!
        assert_eq!(resolve_exit_id("AUTO-UT", true), "exit-b");
        assert_eq!(resolve_exit_id("AUTO-FB", true), "exit-b");
        for _ in 0..4 {
            assert_eq!(resolve_exit_id("AUTO-LB", true), "exit-b");
        }
    }

    #[test]
    fn peek_for_transport_does_not_advance_load_balance_cursor() {
        use crate::subscription::{OutboundConfig, PolicyGroupConfig, PolicyGroupKind};

        struct TwoExitOverlay;
        impl OverlayBridge for TwoExitOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                vec![
                    ExitNodeCandidate {
                        node_id: "exit-a".into(),
                        name: "Exit A".into(),
                        overlay_ip: "100.64.12.1".into(),
                        online: true,
                        rtt_ms: Some(10),
                    },
                    ExitNodeCandidate {
                        node_id: "exit-b".into(),
                        name: "Exit B".into(),
                        overlay_ip: "100.64.12.2".into(),
                        online: true,
                        rtt_ms: Some(10),
                    },
                ]
            }
        }

        let mgr = PolicyGroupManager::new(
            Arc::new(TwoExitOverlay),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        mgr.load_profile(
            &crate::subscription::CompiledProfile {
                version: crate::subscription::COMPILED_PROFILE_VERSION,
                outbounds: Vec::<OutboundConfig>::new(),
                groups: vec![PolicyGroupConfig {
                    name: "LB".into(),
                    kind: PolicyGroupKind::LoadBalance,
                    proxies: vec!["Exit A".into(), "Exit B".into()],
                    url: None,
                    interval_secs: 300,
                    tolerance_ms: 50,
                }],
                rules: vec![],
            },
            None,
            None,
        );

        let peek_exit_id = || match mgr.peek_for_transport("LB", false, false).unwrap() {
            ResolvedRoute::MeshExit { candidate, .. } => candidate.node_id,
            _ => panic!("expected MeshExit"),
        };
        let dispatch_exit_id = || match mgr.resolve_dial_plan("LB", false, false).unwrap() {
            ResolvedDialPlan::SmartExit { exit_id, .. } => exit_id,
            _ => panic!("expected SmartExit"),
        };

        // Repeated peeks MUST keep returning exit-a without advancing lb_cursor!
        assert_eq!(peek_exit_id(), "exit-a");
        assert_eq!(peek_exit_id(), "exit-a");
        assert_eq!(peek_exit_id(), "exit-a");

        // Actual dispatch advances cursor once -> exit-a, then next peek sees exit-b,
        // and next dispatch advances cursor once -> exit-b!
        assert_eq!(dispatch_exit_id(), "exit-a");
        assert_eq!(peek_exit_id(), "exit-b");
        assert_eq!(peek_exit_id(), "exit-b");
        assert_eq!(dispatch_exit_id(), "exit-b");
        assert_eq!(peek_exit_id(), "exit-a");
        assert_eq!(dispatch_exit_id(), "exit-a");
    }

    #[tokio::test]
    async fn unified_delay_reports_warm_second_head_rtt_and_falls_back_on_connection_close() {
        assert_eq!(DEFAULT_PROBE_URL, "https://cp.cloudflare.com/generate_204");

        async fn read_one_http_request(sock: &mut tokio::net::TcpStream) -> Option<String> {
            let mut req = Vec::with_capacity(256);
            let mut chunk = [0u8; 256];
            loop {
                match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => {
                        req.extend_from_slice(&chunk[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            return Some(String::from_utf8_lossy(&req).to_string());
                        }
                    }
                }
            }
        }

        // Case 1: Keep-alive server — 180ms slow 1st HEAD, ~1ms fast 2nd HEAD on SAME stream.
        let keepalive_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let keepalive_port = keepalive_listener.local_addr().unwrap().port();
        let ka_conns = Arc::new(AtomicUsize::new(0));
        let ka_heads = Arc::new(AtomicUsize::new(0));
        let ka_conns_srv = Arc::clone(&ka_conns);
        let ka_heads_srv = Arc::clone(&ka_heads);
        let ka_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = keepalive_listener.accept().await {
                let conns = Arc::clone(&ka_conns_srv);
                let heads = Arc::clone(&ka_heads_srv);
                tokio::spawn(async move {
                    conns.fetch_add(1, Ordering::SeqCst);
                    let Some(req1) = read_one_http_request(&mut s).await else {
                        return;
                    };
                    assert!(req1.starts_with("HEAD /generate_204 HTTP/1.1"));
                    heads.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    let _ = s.flush().await;
                    if let Some(req2) = read_one_http_request(&mut s).await {
                        assert!(req2.starts_with("HEAD /generate_204 HTTP/1.1"));
                        heads.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                        let _ = s.flush().await;
                    }
                });
            }
        });

        let direct: Arc<dyn Outbound> =
            Arc::new(DirectOutbound::new(Arc::new(NoopSocketBinder), vec![]));
        let ka_url = format!("http://127.0.0.1:{keepalive_port}/generate_204");

        let unified = probe_single_outbound_timeout(
            "KA".into(),
            Arc::clone(&direct),
            &ka_url,
            Duration::from_secs(3),
            true,
        )
        .await;
        assert!(unified.error.is_none(), "unexpected error: {:?}", unified.error);
        let warm_rtt = unified.rtt_ms.expect("warm RTT must be measured");
        assert!(
            warm_rtt < 90,
            "unified-delay=true must report fast 2nd HEAD warm RTT (<90ms), got {warm_rtt}ms"
        );
        assert_eq!(ka_conns.load(Ordering::SeqCst), 1);
        assert_eq!(ka_heads.load(Ordering::SeqCst), 2);

        // With unified_delay=false, 1st cold HEAD RTT (>=150ms) is reported using only 1 HEAD.
        ka_conns.store(0, Ordering::SeqCst);
        ka_heads.store(0, Ordering::SeqCst);
        let cold = probe_single_outbound_timeout(
            "KA".into(),
            Arc::clone(&direct),
            &ka_url,
            Duration::from_secs(3),
            false,
        )
        .await;
        let cold_rtt = cold.rtt_ms.expect("cold RTT must be measured");
        assert!(
            cold_rtt >= 150,
            "unified-delay=false must report cold 1st HEAD RTT (>=150ms), got {cold_rtt}ms"
        );
        assert_eq!(ka_heads.load(Ordering::SeqCst), 1);
        ka_srv.abort();

        // Case 2: Server explicitly replies `Connection: close` -> falls back cleanly to 1st HEAD.
        let close_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let close_port = close_listener.local_addr().unwrap().port();
        let close_heads = Arc::new(AtomicUsize::new(0));
        let close_heads_srv = Arc::clone(&close_heads);
        let close_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = close_listener.accept().await {
                let heads = Arc::clone(&close_heads_srv);
                tokio::spawn(async move {
                    if read_one_http_request(&mut s).await.is_some() {
                        heads.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(130)).await;
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                        let _ = s.flush().await;
                    }
                });
            }
        });
        let close_url = format!("http://127.0.0.1:{close_port}/generate_204");
        let close_lat = probe_single_outbound_timeout(
            "Close".into(),
            Arc::clone(&direct),
            &close_url,
            Duration::from_secs(3),
            true,
        )
        .await;
        assert!(close_lat.error.is_none());
        assert!(
            close_lat.rtt_ms.unwrap() >= 110,
            "Connection: close must fall back to 1st HEAD RTT, got {:?}",
            close_lat.rtt_ms
        );
        assert_eq!(close_heads.load(Ordering::SeqCst), 1);
        close_srv.abort();

        // Case 3: Server omits `Connection: close` but drops socket after 1st response -> falls back cleanly.
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent_listener.local_addr().unwrap().port();
        let silent_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = silent_listener.accept().await {
                tokio::spawn(async move {
                    if read_one_http_request(&mut s).await.is_some() {
                        tokio::time::sleep(Duration::from_millis(130)).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let _ = s.flush().await;
                    }
                });
            }
        });
        let silent_url = format!("http://127.0.0.1:{silent_port}/generate_204");
        let silent_lat = probe_single_outbound_timeout(
            "SilentClose".into(),
            direct,
            &silent_url,
            Duration::from_secs(3),
            true,
        )
        .await;
        assert!(silent_lat.error.is_none(), "silent close must fall back cleanly: {:?}", silent_lat.error);
        assert!(silent_lat.rtt_ms.unwrap() >= 110);
        silent_srv.abort();
    }

    #[cfg(feature = "client-outbounds")]
    #[tokio::test]
    async fn probe_single_member_probes_one_target_independently_of_blackholed_sibling() {
        // Fast HTTP CONNECT proxy that answers two keep-alive HEADs immediately.
        let fast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

        // Blackholed sibling proxy: accepts TCP and stalls 10s, recording any connection hits.
        let blackhole_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blackhole_port = blackhole_listener.local_addr().unwrap().port();
        let blackhole_hits = Arc::new(AtomicUsize::new(0));
        let blackhole_hits_srv = Arc::clone(&blackhole_hits);
        let blackhole_srv = tokio::spawn(async move {
            while let Ok((s, _)) = blackhole_listener.accept().await {
                let hits = Arc::clone(&blackhole_hits_srv);
                tokio::spawn(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    drop(s);
                });
            }
        });

        let overlay = Arc::new(TestOverlay {
            exits: Mutex::new(vec![]),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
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
                        port: blackhole_port,
                        username: None,
                        password: None,
                        tls: false,
                        sni: None,
                        skip_cert_verify: false,
                    },
                },
            ],
            groups: vec![PolicyGroupConfig {
                name: "🚀 节点选择".into(),
                kind: PolicyGroupKind::Select,
                proxies: vec!["📍 FastNode".into(), "📍 BlackholeNode".into()],
                url: None,
                interval_secs: 300,
                tolerance_ms: 50,
            }],
            rules: vec![],
        };
        mgr.load_profile(&profile, None, None);

        // Probe ONLY "FastNode" (matching stripped `📍 ` prefix) — must finish immediately
        // without touching "📍 BlackholeNode"!
        let started = Instant::now();
        let res = mgr
            .probe_single_member(
                "🚀 节点选择",
                "FastNode",
                Some("http://127.0.0.1:80/generate_204"),
                Some(3_000),
            )
            .await
            .expect("single-member probe must succeed");
        let elapsed = started.elapsed();
        assert_eq!(res.name, "📍 FastNode");
        assert!(res.rtt_ms.is_some());
        assert!(res.error.is_none());
        assert!(
            elapsed < Duration::from_millis(600),
            "fast single-member probe must not block on blackholed sibling: {elapsed:?}"
        );
        assert_eq!(
            blackhole_hits.load(Ordering::SeqCst),
            0,
            "blackholed sibling must NEVER be contacted during single-member probe"
        );

        // Clamped timeout (100ms -> 500ms) on BlackholeNode times out cleanly in ~500ms.
        let bh_start = Instant::now();
        let bh_res = mgr
            .probe_single_member(
                "🚀 节点选择",
                "📍 BlackholeNode",
                Some("http://127.0.0.1:80/generate_204"),
                Some(100),
            )
            .await
            .expect("timed-out single-member probe returns Ok with error field");
        let bh_elapsed = bh_start.elapsed();
        assert_eq!(bh_res.rtt_ms, None);
        assert!(bh_res.error.is_some());
        assert!(
            bh_elapsed >= Duration::from_millis(450) && bh_elapsed < Duration::from_millis(1500),
            "timeout_ms clamping (100 -> 500ms) violated: {bh_elapsed:?}"
        );

        // Unknown member returns Err.
        assert!(
            mgr.probe_single_member("🚀 节点选择", "NoSuchNode", None, None)
                .await
                .is_err()
        );

        fast_srv.abort();
        blackhole_srv.abort();
    }

    #[cfg(all(feature = "client-outbounds", feature = "smart-route"))]
    #[tokio::test]
    async fn probe_mesh_exit_member_probes_multiple_candidates_concurrently() {
        use crate::smart_route::{
            AdminTransitPolicy, TransitPolicyMode, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };

        // 2 blackholed HTTP proxy endpoints + 1 fast HTTP proxy endpoint for the SAME exit.
        let spawn_stalling = || async {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = l.local_addr().unwrap().port();
            let h = tokio::spawn(async move {
                while let Ok((s, _)) = l.accept().await {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        drop(s);
                    });
                }
            });
            (p, h)
        };
        let (stall_port1, stall_h1) = spawn_stalling().await;
        let (stall_port2, stall_h2) = spawn_stalling().await;

        let fast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_port = fast_listener.local_addr().unwrap().port();
        let fast_h = tokio::spawn(async move {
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

        let overlay = Arc::new(TestOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-multi".into(),
                name: "Multi Exit".into(),
                overlay_ip: "100.64.0.88".into(),
                online: true,
                rtt_ms: None,
            }]),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        let topo = VpnTopologySnapshot {
            tenant_id: "t-conc".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-multi".into(),
                name: "Multi Exit".into(),
                overlay_ip: "100.64.0.88".into(),
                flow_port: 18443,
                region_code: "HK".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![
                    VpnProtocolEndpoint {
                        protocol: "http".into(),
                        host: "127.0.0.1".into(),
                        port: stall_port1,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: false,
                    },
                    VpnProtocolEndpoint {
                        protocol: "http".into(),
                        host: "127.0.0.1".into(),
                        port: stall_port2,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: false,
                    },
                    VpnProtocolEndpoint {
                        protocol: "http".into(),
                        host: "127.0.0.1".into(),
                        port: fast_port,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: false,
                    },
                ],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["http".into()],
                forbid_direct_udp: false,
                ..AdminTransitPolicy::default()
            },
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x33u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        mgr.update_topology(topo);

        let started = Instant::now();
        let res = mgr
            .probe_single_member(
                MESHHARBOR_EXIT_GROUP,
                "Multi Exit",
                Some("http://127.0.0.1:80/generate_204"),
                Some(500),
            )
            .await
            .expect("concurrent multi-candidate probe must succeed");
        let elapsed = started.elapsed();

        // Serial probing of 2 stalling candidates would take >= 1000ms (2 × 500ms);
        // concurrent probing finishes in ~1 single 500ms timeout window!
        assert!(
            res.rtt_ms.is_some(),
            "healthy candidate must be selected and reported: {res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(950),
            "multi-candidate probe must execute concurrently (~500ms), not serially ({elapsed:?})"
        );

        stall_h1.abort();
        stall_h2.abort();
        fast_h.abort();
    }

    #[test]
    fn probe_futures_are_hrtb_send_safe_for_tokio_spawn_callers() {
        fn assert_send<F: std::future::Future + Send>(_: F) {}

        async fn caller(mgr: &PolicyGroupManager, group: &str, member: &str, url: Option<&str>) {
            let _ = mgr.probe_group_latencies(group).await;
            let _ = mgr.probe_single_member(group, member, url, Some(1_000)).await;
        }

        let overlay = Arc::new(TestOverlay {
            exits: Mutex::new(vec![]),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        assert_send(caller(&mgr, MESHHARBOR_EXIT_GROUP, "DIRECT", None));
    }

    #[cfg(all(feature = "client-outbounds", feature = "smart-route"))]
    #[tokio::test]
    async fn candidate_probe_sem_bounds_concurrent_inner_candidate_probes() {
        use crate::smart_route::{
            AdminTransitPolicy, TransitPolicyMode, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };

        // Router profile caps global inner candidate probes at 4 (`candidate_probe_sem`).
        // Create 4 exits × 4 candidates = 16 candidate probes triggered simultaneously;
        // without the global semaphore they would fan out up to 4 × 4 = 16 concurrent dials.
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let mut srv_handles = Vec::new();
        let mut exit_infos = Vec::new();
        let mut exit_cands = Vec::new();

        for exit_idx in 0..4usize {
            let mut endpoints = Vec::new();
            for _cand_idx in 0..4usize {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let cur_in_flight = Arc::clone(&in_flight);
                let cur_peak = Arc::clone(&peak_in_flight);
                srv_handles.push(tokio::spawn(async move {
                    while let Ok((mut s, _)) = listener.accept().await {
                        let cur_in_flight = Arc::clone(&cur_in_flight);
                        let cur_peak = Arc::clone(&cur_peak);
                        tokio::spawn(async move {
                            let now_active = cur_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            cur_peak.fetch_max(now_active, Ordering::SeqCst);
                            let mut buf = [0u8; 512];
                            let _ = s.read(&mut buf).await;
                            tokio::time::sleep(Duration::from_millis(90)).await;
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
                                    .write_all(
                                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                                    )
                                    .await;
                                let _ = s.flush().await;
                            }
                            cur_in_flight.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                }));
                endpoints.push(VpnProtocolEndpoint {
                    protocol: "http".into(),
                    host: "127.0.0.1".into(),
                    port,
                    sni: None,
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: vec![],
                    skip_cert_verify: false,
                    supports_ipv6: false,
                    supports_udp: false,
                });
            }
            let node_id = format!("exit-sem-{exit_idx}");
            let name = format!("Sem Exit {exit_idx}");
            exit_cands.push(ExitNodeCandidate {
                node_id: node_id.clone(),
                name: name.clone(),
                overlay_ip: format!("100.64.2.{}", exit_idx + 1),
                online: true,
                rtt_ms: None,
            });
            exit_infos.push(VpnExitNodeInfo {
                node_id,
                name,
                overlay_ip: format!("100.64.2.{}", exit_idx + 1),
                flow_port: 18443,
                region_code: "HK".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: endpoints,
                schedule_hint: Default::default(),
            });
        }

        let overlay = Arc::new(DirectEndpointsOnlyOverlay {
            exits: Mutex::new(exit_cands),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Router,
            vec![],
            vec![],
        );
        mgr.update_topology(VpnTopologySnapshot {
            tenant_id: "t-sem".into(),
            visible_exits: exit_infos,
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["http".into()],
                forbid_direct_udp: false,
                ..AdminTransitPolicy::default()
            },
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x44u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        });

        let mut tasks = Vec::new();
        for exit_idx in 0..4usize {
            let mgr = Arc::clone(&mgr);
            let name = format!("Sem Exit {exit_idx}");
            tasks.push(tokio::spawn(async move {
                mgr.probe_single_member(
                    MESHHARBOR_EXIT_GROUP,
                    &name,
                    Some("http://127.0.0.1:80/generate_204"),
                    Some(4_000),
                )
                .await
            }));
        }
        for task in tasks {
            let res = task.await.unwrap().expect("probe must succeed");
            assert!(res.rtt_ms.is_some(), "expected measured RTT: {res:?}");
            assert!(res.error.is_none());
        }

        let peak = peak_in_flight.load(Ordering::SeqCst);
        assert!(
            peak >= 2 && peak <= 4,
            "Router candidate_probe_sem must cap concurrent inner probes to 2..=4, saw peak={peak}"
        );

        for h in srv_handles {
            h.abort();
        }
    }

    #[cfg(all(feature = "client-outbounds", feature = "smart-route"))]
    #[tokio::test]
    async fn probe_mesh_exit_member_rejects_stale_epoch_best_succeeded_rtt() {
        use crate::smart_route::{
            AdminTransitPolicy, TransitPolicyMode, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };

        // 1 failing endpoint + 1 healthy endpoint (with a brief 80ms delay so a mid-probe
        // topology reload advances `topology_epoch` before probe observations commit).
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        let ok_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ok_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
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

        let overlay = Arc::new(DirectEndpointsOnlyOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-fallback-rtt".into(),
                name: "Fallback RTT Exit".into(),
                overlay_ip: "100.64.2.99".into(),
                online: true,
                rtt_ms: None,
            }]),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );

        let make_topo = move || VpnTopologySnapshot {
            tenant_id: "t-fb-rtt".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-fallback-rtt".into(),
                name: "Fallback RTT Exit".into(),
                overlay_ip: "100.64.2.99".into(),
                flow_port: 18443,
                region_code: "DE".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![
                    VpnProtocolEndpoint {
                        protocol: "http".into(),
                        host: "127.0.0.1".into(),
                        port: dead_port,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: false,
                    },
                    VpnProtocolEndpoint {
                        protocol: "http".into(),
                        host: "127.0.0.1".into(),
                        port: ok_port,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: false,
                    },
                ],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["http".into()],
                forbid_direct_udp: false,
                ..AdminTransitPolicy::default()
            },
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x55u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        };
        mgr.update_topology(make_topo());

        // Bump topology epoch mid-probe so `record_probe_for_epoch` returns `false`:
        // obsolete candidate RTTs from the replaced topology MUST NEVER leak into
        // `best_succeeded_rtt` or the returned `OutboundLatency`.
        let mgr_reload = Arc::clone(&mgr);
        let reload_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            mgr_reload.update_topology(make_topo());
        });

        let stale_res = mgr
            .probe_mesh_exit_member_with_timeout(
                "Fallback RTT Exit".into(),
                "exit-fallback-rtt",
                "http://127.0.0.1:80/generate_204",
                Duration::from_secs(3),
            )
            .await;
        reload_task.await.unwrap();

        assert_eq!(
            mgr.smart_route()
                .selected_path_summary("exit-fallback-rtt")
                .and_then(|s| s.rtt_ms),
            None,
            "selected_path_summary must have rtt_ms == None after mid-probe epoch bump"
        );
        assert_eq!(
            stale_res.rtt_ms, None,
            "stale-epoch candidate must NOT leak into best_succeeded_rtt: {stale_res:?}"
        );
        assert!(stale_res.error.is_some());

        // When the topology epoch stays unchanged, the succeeding candidate is accepted
        // and reports a valid RTT cleanly.
        let fresh_res = mgr
            .probe_mesh_exit_member_with_timeout(
                "Fallback RTT Exit".into(),
                "exit-fallback-rtt",
                "http://127.0.0.1:80/generate_204",
                Duration::from_secs(3),
            )
            .await;
        assert!(
            fresh_res.rtt_ms.is_some() && fresh_res.error.is_none(),
            "same-epoch probe must accept and report measured RTT: {fresh_res:?}"
        );
        ok_srv.abort();
    }

    #[cfg(all(feature = "client-outbounds", feature = "smart-route"))]
    #[tokio::test]
    async fn probe_mesh_exit_member_enforces_shared_deadline_across_semaphore_wait() {
        use crate::smart_route::{
            AdminTransitPolicy, TransitPolicyMode, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };

        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        let ok_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ok_listener.accept().await {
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

        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let stall_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall_listener.accept().await {
                held.push(s);
            }
        });

        let overlay = Arc::new(DirectEndpointsOnlyOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-sem-deadline".into(),
                name: "Sem Deadline Exit".into(),
                overlay_ip: "100.64.2.101".into(),
                online: true,
                rtt_ms: None,
            }]),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Router,
            vec![],
            vec![],
        );
        mgr.update_topology(VpnTopologySnapshot {
            tenant_id: "t-sem-dl".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-sem-deadline".into(),
                name: "Sem Deadline Exit".into(),
                overlay_ip: "100.64.2.101".into(),
                flow_port: 18443,
                region_code: "SG".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![
                    VpnProtocolEndpoint {
                        protocol: "http".into(),
                        host: "127.0.0.1".into(),
                        port: stall_port,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: false,
                    },
                    VpnProtocolEndpoint {
                        protocol: "http".into(),
                        host: "127.0.0.1".into(),
                        port: ok_port,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: false,
                    },
                ],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["http".into()],
                forbid_direct_udp: false,
                ..AdminTransitPolicy::default()
            },
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x66u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        });

        // 1. All 4 Router `candidate_probe_sem` permits held past `timeout` -> must fail
        //    at `exit_deadline` instead of waiting indefinitely on semaphore acquisition.
        let held_permits = Arc::clone(&mgr.candidate_probe_sem)
            .acquire_many_owned(4)
            .await
            .unwrap();
        let started_blocked = Instant::now();
        let blocked_res = mgr
            .probe_mesh_exit_member_with_timeout(
                "Sem Deadline Exit".into(),
                "exit-sem-deadline",
                "http://127.0.0.1:80/generate_204",
                Duration::from_millis(250),
            )
            .await;
        let blocked_elapsed = started_blocked.elapsed();
        drop(held_permits);
        assert_eq!(blocked_res.rtt_ms, None);
        assert!(
            blocked_elapsed < Duration::from_millis(650),
            "semaphore-blocked probe exceeded shared exit_deadline: elapsed={blocked_elapsed:?}"
        );
        // Semaphore starvation (`LocalSkipped`) MUST NEVER poison `smart_route` into
        // circuit-breaking healthy paths!
        assert!(
            mgr.smart_route
                .selected_path_summary("exit-sem-deadline")
                .is_some(),
            "local semaphore timeout must not poison healthy candidates into circuit-break"
        );
        // Desktop profile provides 64 candidate permits (~4 MiB @ 64 KiB lightweight sockets)
        // so 8 exits × 8 entries never starve on semaphore contention.
        let desktop_mgr = PolicyGroupManager::new(
            Arc::new(DirectEndpointsOnlyOverlay {
                exits: Mutex::new(Vec::new()),
            }),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        assert_eq!(desktop_mgr.candidate_probe_sem.available_permits(), 64);

        // 2. Permits held for 180ms then released; 1 stalled + 1 healthy candidate under a
        //    500ms budget -> semaphore wait comes out of the SAME 500ms deadline (stalled
        //    candidate only gets ~320ms remaining, NOT a fresh 500ms) and fast candidate
        //    RTT is preserved!
        let sem_holder = Arc::clone(&mgr.candidate_probe_sem)
            .acquire_many_owned(4)
            .await
            .unwrap();
        let release_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(180)).await;
            drop(sem_holder);
        });
        let started_partial = Instant::now();
        let partial_res = mgr
            .probe_mesh_exit_member_with_timeout(
                "Sem Deadline Exit".into(),
                "exit-sem-deadline",
                "http://127.0.0.1:80/generate_204",
                Duration::from_millis(500),
            )
            .await;
        let partial_elapsed = started_partial.elapsed();
        release_task.await.unwrap();
        assert!(
            partial_res.rtt_ms.is_some() && partial_res.error.is_none(),
            "healthy candidate must succeed and preserve RTT under shared deadline: {partial_res:?}"
        );
        assert!(
            partial_elapsed < Duration::from_millis(800),
            "total probe wall time must stay bounded by shared exit_deadline (not wait+timeout): elapsed={partial_elapsed:?}"
        );

        ok_srv.abort();
        stall_srv.abort();
    }

    #[tokio::test]
    async fn auto_selection_groups_never_apply_direct_cn_fallback() {
        struct MockProbeOutbound {
            name: &'static str,
            succeed_hosts: &'static [&'static str],
            dialed_hosts: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl Outbound for MockProbeOutbound {
            fn name(&self) -> &str {
                self.name
            }
            fn kind(&self) -> &'static str {
                if self.name == "DIRECT" {
                    "direct"
                } else {
                    "mock-proxy"
                }
            }
            fn capabilities(&self) -> TransportCaps {
                TransportCaps::default()
            }
            async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
                let host = match target {
                    TargetAddr::Domain(h, _) => h.clone(),
                    TargetAddr::Socket(sa) => sa.ip().to_string(),
                };
                self.dialed_hosts.lock().push(host.clone());
                if !self
                    .succeed_hosts
                    .iter()
                    .any(|ok| ok.eq_ignore_ascii_case(&host))
                {
                    bail!("simulated ISP block for {host}");
                }
                let (client, mut server) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    for _ in 0..2 {
                        let Ok(n) = server.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let _ = server
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let _ = server.flush().await;
                    }
                });
                Ok(Box::new(client))
            }
            async fn dial_udp(&self, _target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
                bail!("unused in test")
            }
        }

        let direct_hosts = Arc::new(Mutex::new(Vec::<String>::new()));
        let proxy_hosts = Arc::new(Mutex::new(Vec::<String>::new()));

        let mock_direct: Arc<dyn Outbound> = Arc::new(MockProbeOutbound {
            name: "DIRECT",
            // Fails on configured probe host `cp.cloudflare.com`, succeeds on CN fallback host!
            succeed_hosts: &["connect.rom.miui.com", "www.apple.com"],
            dialed_hosts: Arc::clone(&direct_hosts),
        });
        let mock_proxy: Arc<dyn Outbound> = Arc::new(MockProbeOutbound {
            name: "ProxyNode",
            // Succeeds on configured probe host `cp.cloudflare.com`.
            succeed_hosts: &["cp.cloudflare.com"],
            dialed_hosts: Arc::clone(&proxy_hosts),
        });

        let overlay = Arc::new(TestOverlay {
            exits: Mutex::new(vec![]),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        mgr.set_direct_outbound_override(mock_direct);

        let probe_url = "http://cp.cloudflare.com/generate_204";
        let profile = CompiledProfile {
            version: 1,
            outbounds: vec![],
            groups: vec![
                PolicyGroupConfig {
                    name: "AutoFallback".into(),
                    kind: PolicyGroupKind::Fallback,
                    proxies: vec!["DIRECT".into(), "ProxyNode".into()],
                    url: Some(probe_url.into()),
                    interval_secs: 300,
                    tolerance_ms: 50,
                },
                PolicyGroupConfig {
                    name: "AutoUrlTest".into(),
                    kind: PolicyGroupKind::UrlTest,
                    proxies: vec!["DIRECT".into(), "ProxyNode".into()],
                    url: Some(probe_url.into()),
                    interval_secs: 300,
                    tolerance_ms: 50,
                },
                PolicyGroupConfig {
                    name: "ManualSelect".into(),
                    kind: PolicyGroupKind::Select,
                    proxies: vec!["DIRECT".into(), "ProxyNode".into()],
                    url: Some(probe_url.into()),
                    interval_secs: 300,
                    tolerance_ms: 50,
                },
            ],
            rules: vec![],
        };
        mgr.load_profile(&profile, None, None);
        mgr.inner
            .write()
            .outbounds
            .insert("ProxyNode".into(), mock_proxy);

        // 1. Fallback auto-selection: DIRECT must NOT retry CN fallback endpoints and must select ProxyNode.
        let fb_res = mgr.probe_group_latencies("AutoFallback").await.unwrap();
        let fb_direct = fb_res.iter().find(|r| r.name == "DIRECT").unwrap();
        assert_eq!(
            fb_direct.rtt_ms, None,
            "Fallback group must not apply CN fallback for DIRECT: {fb_direct:?}"
        );
        assert_eq!(
            *direct_hosts.lock(),
            vec!["cp.cloudflare.com".to_string()],
            "Fallback DIRECT probe must only contact configured probe URL"
        );
        match mgr.resolve("AutoFallback").unwrap() {
            ResolvedRoute::Proxy(ob) => assert_eq!(ob.name(), "ProxyNode"),
            _ => panic!("Fallback group must pick ProxyNode rather than DIRECT"),
        }

        // 2. UrlTest auto-selection: DIRECT must NOT retry CN fallback endpoints and must select ProxyNode.
        direct_hosts.lock().clear();
        let ut_res = mgr.probe_group_latencies("AutoUrlTest").await.unwrap();
        let ut_direct = ut_res.iter().find(|r| r.name == "DIRECT").unwrap();
        assert_eq!(
            ut_direct.rtt_ms, None,
            "UrlTest group must not apply CN fallback for DIRECT: {ut_direct:?}"
        );
        assert_eq!(
            *direct_hosts.lock(),
            vec!["cp.cloudflare.com".to_string()],
            "UrlTest DIRECT probe must only contact configured probe URL"
        );
        match mgr.resolve("AutoUrlTest").unwrap() {
            ResolvedRoute::Proxy(ob) => assert_eq!(ob.name(), "ProxyNode"),
            _ => panic!("UrlTest group must pick ProxyNode rather than DIRECT"),
        }

        // 3. Select display probe and manual `probe_single_member` MUST still allow CN fallback.
        direct_hosts.lock().clear();
        let sel_res = mgr.probe_group_latencies("ManualSelect").await.unwrap();
        let sel_direct = sel_res.iter().find(|r| r.name == "DIRECT").unwrap();
        assert!(
            sel_direct.rtt_ms.is_some(),
            "Select group display probe should still apply DIRECT CN fallback: {sel_direct:?}"
        );
        assert!(
            direct_hosts
                .lock()
                .iter()
                .any(|h| h.eq_ignore_ascii_case("connect.rom.miui.com")),
            "Select group DIRECT probe should retry CN fallback host: {:?}",
            *direct_hosts.lock()
        );

        direct_hosts.lock().clear();
        let single_direct = mgr
            .probe_single_member("AutoFallback", "DIRECT", Some(probe_url), Some(2_000))
            .await
            .unwrap();
        assert!(
            single_direct.rtt_ms.is_some(),
            "manual probe_single_member on DIRECT should still apply CN fallback: {single_direct:?}"
        );
        assert!(
            direct_hosts
                .lock()
                .iter()
                .any(|h| h.eq_ignore_ascii_case("connect.rom.miui.com"))
        );
    }

    #[tokio::test]
    async fn direct_probe_fallback_shares_single_deadline_and_caps_stalled_primary() {
        // Primary and 1st fallback accept TCP and stall silently; 2nd fallback replies 204 immediately.
        let stall_primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_primary_port = stall_primary.local_addr().unwrap().port();
        let primary_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall_primary.accept().await {
                held.push(s);
            }
        });

        let stall_fb1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_fb1_port = stall_fb1.local_addr().unwrap().port();
        let fb1_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall_fb1.accept().await {
                held.push(s);
            }
        });

        let ok_fb2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_fb2_port = ok_fb2.local_addr().unwrap().port();
        let fb2_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ok_fb2.accept().await {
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

        let direct_ob: Arc<dyn Outbound> =
            Arc::new(DirectOutbound::new(Arc::new(NoopSocketBinder), vec![]));
        let primary_url = format!("http://127.0.0.1:{stall_primary_port}/generate_204");
        let fb1_url = format!("http://127.0.0.1:{stall_fb1_port}/generate_204");
        let fb2_url = format!("http://127.0.0.1:{ok_fb2_port}/generate_204");

        let started = Instant::now();
        let res = probe_direct_outbound_with_fallbacks(
            "DIRECT".into(),
            direct_ob,
            &primary_url,
            &[fb1_url.as_str(), fb2_url.as_str()],
            Duration::from_millis(2_400),
            true,
        )
        .await;
        let elapsed = started.elapsed();

        assert!(
            res.rtt_ms.is_some() && res.error.is_none(),
            "2nd fallback must succeed within shared 2.4s deadline after primary + 1st fallback stall: {res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(2_400),
            "total DIRECT fallback chain elapsed {elapsed:?} must stay strictly within shared 2.4s timeout"
        );

        primary_srv.abort();
        fb1_srv.abort();
        fb2_srv.abort();
    }

    #[tokio::test]
    async fn direct_probe_loopback_skips_external_fallback_and_eligibility_helper() {
        // 1. Verify fallback eligibility helper blocks loopback (including IPv4-mapped IPv6) and local/test hosts.
        for local in [
            "http://127.0.0.1/generate_204",
            "http://127.0.0.1:8080/generate_204",
            "http://127.0.1.1/generate_204",
            "http://[::1]:8080/generate_204",
            "http://[::ffff:127.0.0.1]/generate_204",
            "http://[::ffff:127.0.0.1]:8080/generate_204",
            "http://[::ffff:7f00:1]/generate_204",
            "https://localhost/generate_204",
            "http://LOCALHOST./generate_204",
            "http://sub.localhost/generate_204",
            "http://probe.mesh.test/generate_204",
            "https://router.local/generate_204",
            "http://bad.invalid/generate_204",
            "not-a-valid-url",
        ] {
            assert!(
                !should_use_direct_probe_fallback(local),
                "expected fallback disabled for local/test/invalid URL: {local}"
            );
        }
        for public in [
            "https://cp.cloudflare.com/generate_204",
            "http://cp.cloudflare.com/generate_204",
            "http://1.1.1.1/generate_204",
            "https://www.apple.com/library/test/success.html",
        ] {
            assert!(
                should_use_direct_probe_fallback(public),
                "expected fallback enabled for public URL: {public}"
            );
        }

        // 2. Probing DIRECT against an unreachable loopback URL MUST fail fast without
        //    calling external CN fallback URLs!
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let overlay = Arc::new(TestOverlay {
            exits: Mutex::new(vec![]),
        });
        let mgr = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        let profile = CompiledProfile {
            version: 1,
            outbounds: vec![],
            groups: vec![PolicyGroupConfig {
                name: "🚀 节点选择".into(),
                kind: PolicyGroupKind::Select,
                proxies: vec!["DIRECT".into()],
                url: None,
                interval_secs: 300,
                tolerance_ms: 50,
            }],
            rules: vec![],
        };
        mgr.load_profile(&profile, None, None);

        let loopback_url = format!("http://127.0.0.1:{closed_port}/generate_204");
        let direct_res = mgr
            .probe_single_member("🚀 节点选择", "DIRECT", Some(&loopback_url), Some(1_000))
            .await
            .expect("probe_single_member on DIRECT must return Ok(OutboundLatency)");
        assert_eq!(
            direct_res.rtt_ms, None,
            "unreachable loopback DIRECT probe must NOT fall back to external URLs: {direct_res:?}"
        );
        assert!(direct_res.error.is_some());

        // 3. Verify fallback retry chain returns the first succeeding fallback RTT.
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        let ok_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ok_listener.accept().await {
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

        let direct_ob: Arc<dyn Outbound> =
            Arc::new(DirectOutbound::new(Arc::new(NoopSocketBinder), vec![]));
        let ok_url = format!("http://127.0.0.1:{ok_port}/generate_204");
        let fb_res = probe_direct_outbound_with_fallbacks(
            "DIRECT".into(),
            direct_ob,
            &loopback_url,
            &[loopback_url.as_str(), ok_url.as_str()],
            Duration::from_secs(2),
            true,
        )
        .await;
        assert!(
            fb_res.rtt_ms.is_some() && fb_res.error.is_none(),
            "DIRECT fallback chain must return first successful RTT: {fb_res:?}"
        );
        ok_srv.abort();
    }

    #[cfg(feature = "smart-route")]
    #[tokio::test]
    async fn first_byte_blackhole_stream_times_out_marks_selector_and_roam_restores_tier1() {
        use crate::topology::{
            AdminTransitPolicy, NodeScheduleHint, TransitPolicyMode, VpnExitNodeInfo,
            VpnProtocolEndpoint, VpnTopologySnapshot,
        };

        // 1. Set up SmartPathSelector with Tier-1 SS2022 + Tier-3 VLESS-REALITY :443 on same exit.
        let topo = VpnTopologySnapshot {
            tenant_id: "t-bh".into(),
            credential_rev: 1,
            user_vpn_token: [9u8; 32],
            allow_direct_exit: true,
            client_region_code: Some("CN".into()),
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::DirectOnly,
                pinned_entries: vec![],
                protocol_order: vec!["ss2022".into(), "vless-reality".into()],
                forbid_direct_udp: false,
                transit_chains: vec![],
                fallback_to_auto: true,
                policy_rev: 1,
            },
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-houston".into(),
                name: "Houston".into(),
                overlay_ip: "100.64.0.22".into(),
                flow_port: 18443,
                online: true,
                rtt_ms: Some(150),
                region_code: "US".into(),
                region_label: None,
                supports_ipv6: false,
                direct_endpoints: vec![
                    VpnProtocolEndpoint {
                        protocol: "ss2022".into(),
                        host: "203.0.113.22".into(),
                        port: 58120,
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_udp: true,
                        supports_ipv6: false,
                    },
                    VpnProtocolEndpoint {
                        protocol: "vless-reality".into(),
                        host: "203.0.113.22".into(),
                        port: 443,
                        sni: Some("www.cloudflare.com".into()),
                        public_key: Some("pubkey".into()),
                        short_id: Some("01234567".into()),
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_udp: true,
                        supports_ipv6: false,
                    },
                ],
                schedule_hint: NodeScheduleHint::default(),
            }],
            ..Default::default()
        };

        let sel = SmartPathSelector::new(HysteresisConfig::default());
        sel.set_overlay_reachable(false);
        sel.update_topology(topo);
        let ss_id = "direct:exit-houston:ss2022:58120";
        let reality443_id = "direct:exit-houston:vless-reality:443";
        let epoch = sel.topology_epoch();
        let now = Instant::now();
        sel.set_metrics(ss_id, Some(30), 0, true, now);
        sel.set_metrics(reality443_id, Some(45), 0, true, now);

        assert_eq!(
            sel.evaluate_and_select("exit-houston", false, false, now)
                .unwrap()
                .id,
            ss_id
        );

        let confirm_coord = Arc::new(BlackholeConfirmCoordinator::default());
        let direct_ob: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(
            Arc::new(NoopSocketBinder),
            vec![],
        ));
        let always_fail_probe: BlackholeConfirmProbe = Arc::new(|| Box::pin(async { false }));

        // Spawn two real loopback HTTP probe servers for end-to-end BlackholeConfirmCoordinator tests:
        // (a) Healthy 204 responder
        let ok_probe_hits = Arc::new(AtomicUsize::new(0));
        let ok_probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_probe_addr = ok_probe_listener.local_addr().unwrap();
        let ok_probe_hits_srv = Arc::clone(&ok_probe_hits);
        let ok_probe_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = ok_probe_listener.accept().await {
                ok_probe_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req = [0u8; 512];
                    let _ = sock.read(&mut req).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        let ok_probe_url = format!("http://127.0.0.1:{}/generate_204", ok_probe_addr.port());

        // (b) Blackholed probe listener (accepts TCP + reads request, NEVER writes downlink bytes)
        let bh_probe_hits = Arc::new(AtomicUsize::new(0));
        let bh_probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bh_probe_addr = bh_probe_listener.local_addr().unwrap();
        let bh_probe_hits_srv = Arc::clone(&bh_probe_hits);
        let bh_probe_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = bh_probe_listener.accept().await {
                bh_probe_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req = [0u8; 512];
                    let _ = sock.read(&mut req).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        let bh_probe_url = format!("http://127.0.0.1:{}/generate_204", bh_probe_addr.port());

        // 2a. SOLITARY slow flow with ZERO sibling traffic: server waits 120ms (> 60ms deadline),
        //     but real HTTP 204 confirmation probe over the candidate outbound SUCCEEDS ->
        //     stream MUST NOT time out, receives "SOLITARY_OK", and SS2022 stays 100% healthy!
        let (sol_client, mut sol_server) = tokio::io::duplex(4096);
        let sol_task = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let _ = sol_server.read(&mut b).await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            sol_server.write_all(b"SOLITARY_OK").await.unwrap();
        });
        let ok_confirm = confirm_coord.make_probe(
            epoch,
            ss_id.to_string(),
            Arc::clone(&direct_ob),
            ok_probe_url.clone(),
            Duration::from_millis(500),
        );
        let mut sol_stream = FirstByteBlackholeStream::new(
            Box::new(sol_client),
            Arc::clone(&sel),
            ss_id.to_string(),
            epoch,
            Duration::from_millis(60),
            None,
            ok_confirm,
        );
        sol_stream.write_all(b"GET /solitary-slow HTTP/1.1\r\n\r\n").await.unwrap();
        let mut sol_resp = [0u8; 11];
        sol_stream
            .read_exact(&mut sol_resp)
            .await
            .expect("solitary slow flow MUST survive when active 204 confirmation probe succeeds");
        assert_eq!(&sol_resp, b"SOLITARY_OK");
        assert!(
            ok_probe_hits.load(Ordering::SeqCst) >= 1,
            "active 204 confirmation probe must have executed for solitary slow flow"
        );
        assert!(
            sel.metrics_for(ss_id)
                .unwrap()
                .is_effectively_healthy(Instant::now()),
            "passing 204 confirmation probe must keep SS2022 healthy without failover"
        );
        assert_eq!(
            sel.evaluate_and_select("exit-houston", false, false, Instant::now())
                .unwrap()
                .id,
            ss_id
        );
        sol_task.abort();

        // 2b. Confirmed blackhole via real failing loopback probe + single-flight coalescing:
        //     3 concurrent stalled flows share ONE probe connection, all time out, and
        //     blackhole_count increments once (base 120s cooldown) -> failover to vless-reality :443!
        sel.on_network_roam();
        let bh_epoch = sel.topology_epoch();
        let mut stalled_handles = Vec::new();
        let mut sink_tasks = Vec::new();
        for _ in 0..3 {
            let (client_io, mut server_sink) = tokio::io::duplex(4096);
            sink_tasks.push(tokio::spawn(async move {
                let mut sink_buf = [0u8; 512];
                let _ = server_sink.read(&mut sink_buf).await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }));
            let bh_confirm = confirm_coord.make_probe(
                bh_epoch,
                ss_id.to_string(),
                Arc::clone(&direct_ob),
                bh_probe_url.clone(),
                Duration::from_millis(80),
            );
            let mut guarded = FirstByteBlackholeStream::new(
                Box::new(client_io),
                Arc::clone(&sel),
                ss_id.to_string(),
                bh_epoch,
                Duration::from_millis(60),
                None,
                bh_confirm,
            );
            stalled_handles.push(tokio::spawn(async move {
                guarded.write_all(&[0xABu8; 256]).await.unwrap();
                guarded.flush().await.unwrap();
                let mut read_buf = [0u8; 64];
                guarded.read(&mut read_buf).await
            }));
        }
        for h in stalled_handles {
            let err = h
                .await
                .unwrap()
                .expect_err("blackholed stream must time out once active probe confirms blackhole");
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        }
        for t in sink_tasks {
            t.abort();
        }
        assert_eq!(
            bh_probe_hits.load(Ordering::SeqCst),
            1,
            "single-flight coordinator must coalesce 3 concurrent stalled streams into 1 probe"
        );
        assert_eq!(
            sel.metrics_for(ss_id).unwrap().blackhole_count,
            1,
            "concurrent burst must record base blackhole tier (1) rather than escalating to max"
        );

        // 3. SmartPathSelector MUST now skip blackholed SS2022 and choose vless-reality :443!
        let next = sel
            .evaluate_and_select("exit-houston", false, false, Instant::now())
            .expect("must fail over to vless-reality :443");
        assert_eq!(next.id, reality443_id);

        // 4. on_network_roam() clears blackhole cooldown and restores Tier-1 SS2022!
        sel.on_network_roam();
        let after_roam_now = Instant::now();
        sel.set_metrics(ss_id, Some(30), 0, true, after_roam_now);
        sel.set_metrics(reality443_id, Some(45), 0, true, after_roam_now);
        let restored = sel
            .evaluate_and_select("exit-houston", false, false, after_roam_now)
            .expect("must recover Tier-1 after roam");
        assert_eq!(restored.id, ss_id);

        // 5. Verify pass-through mode once first downlink byte arrives (never times out later)
        //    and verify pre-roam stream timing out AFTER on_network_roam() does NOT re-blacklist!
        let pre_roam_epoch = sel.topology_epoch();
        let (pre_client, mut pre_sink) = tokio::io::duplex(4096);
        let pre_sink_task = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let _ = pre_sink.read(&mut b).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut pre_guarded = FirstByteBlackholeStream::new(
            Box::new(pre_client),
            Arc::clone(&sel),
            ss_id.to_string(),
            pre_roam_epoch,
            Duration::from_millis(60),
            None,
            Arc::clone(&always_fail_probe),
        );
        pre_guarded.write_all(b"PRE-ROAM").await.unwrap();
        // Roam happens BEFORE the pre-roam stream times out!
        sel.on_network_roam();
        let mut rb = [0u8; 16];
        let pre_err = pre_guarded
            .read(&mut rb)
            .await
            .expect_err("stream itself still times out");
        assert_eq!(pre_err.kind(), std::io::ErrorKind::TimedOut);
        pre_sink_task.abort();
        assert!(
            sel.metrics_for(ss_id)
                .unwrap()
                .is_effectively_healthy(Instant::now()),
            "pre-roam stream timeout MUST NOT re-blacklist candidate after on_network_roam()"
        );

        let cur_epoch = sel.topology_epoch();
        let (client_ok, mut server_ok) = tokio::io::duplex(4096);
        let ok_task = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let _ = server_ok.read(&mut b).await;
            server_ok.write_all(b"OK").await.unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            server_ok.write_all(b"LATER").await.unwrap();
        });
        let mut ok_stream = FirstByteBlackholeStream::new(
            Box::new(client_ok),
            Arc::clone(&sel),
            ss_id.to_string(),
            cur_epoch,
            Duration::from_millis(60),
            None,
            Arc::clone(&always_fail_probe),
        );
        ok_stream.write_all(b"HELLO").await.unwrap();
        let mut r1 = [0u8; 2];
        ok_stream.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"OK");
        // Second chunk arrives after 120ms (> 60ms first-byte deadline) -> succeeds cleanly!
        let mut r2 = [0u8; 5];
        ok_stream.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"LATER");
        ok_task.abort();

        // 6. Verify slow-site fast-path suppression with an ALREADY-ESTABLISHED sibling stream B:
        //    B received its 1st byte BEFORE slow stream A wrote; B's subsequent download
        //    chunk AFTER A's first_write_at refreshes downlink activity lock-free so
        //    slow stream A (> timeout) disarms with ZERO confirmation probes fired!
        let slow_epoch = sel.topology_epoch();
        let sib_probe_calls = Arc::new(AtomicUsize::new(0));
        let sib_probe_calls_fn = Arc::clone(&sib_probe_calls);
        let counting_fail_probe: BlackholeConfirmProbe = Arc::new(move || {
            sib_probe_calls_fn.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { false })
        });
        let (sib_client, mut sib_server) = tokio::io::duplex(4096);
        let mut sib_stream = FirstByteBlackholeStream::new(
            Box::new(sib_client),
            Arc::clone(&sel),
            ss_id.to_string(),
            slow_epoch,
            Duration::from_millis(60),
            None,
            Arc::clone(&counting_fail_probe),
        );
        sib_stream.write_all(b"GET /download").await.unwrap();
        sib_server.write_all(b"CHUNK1").await.unwrap();
        let mut c1 = [0u8; 6];
        sib_stream.read_exact(&mut c1).await.unwrap();
        assert_eq!(&c1, b"CHUNK1");

        // Now open slow stream A AFTER B already got its 1st byte.
        let (slow_client, mut slow_server) = tokio::io::duplex(4096);
        let slow_task = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let _ = slow_server.read(&mut b).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            slow_server.write_all(b"SLOW_OK").await.unwrap();
        });
        let mut slow_stream = FirstByteBlackholeStream::new(
            Box::new(slow_client),
            Arc::clone(&sel),
            ss_id.to_string(),
            slow_epoch,
            Duration::from_millis(60),
            None,
            Arc::clone(&counting_fail_probe),
        );
        slow_stream.write_all(b"GET /slow HTTP/1.1\r\n\r\n").await.unwrap();
        // Spawn sibling B's second chunk strictly AFTER slow_stream's first_write_at!
        let sib_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            sib_server.write_all(b"CHUNK2").await.unwrap();
            let mut c2 = [0u8; 6];
            sib_stream.read_exact(&mut c2).await.unwrap();
            assert_eq!(&c2, b"CHUNK2");
            (sib_stream, sib_server)
        });
        let mut slow_resp = [0u8; 7];
        slow_stream
            .read_exact(&mut slow_resp)
            .await
            .expect("slow stream on a path with established sibling downloads must NOT time out");
        assert_eq!(&slow_resp, b"SLOW_OK");
        assert_eq!(
            sib_probe_calls.load(Ordering::SeqCst),
            0,
            "lock-free sibling downlink activity must disarm slow stream without firing probes"
        );
        assert!(
            sel.metrics_for(ss_id)
                .unwrap()
                .is_effectively_healthy(Instant::now()),
            "established sibling download progress must prevent penalizing healthy path"
        );
        let (mut sib_stream, mut sib_server) = sib_task.await.unwrap();
        slow_task.abort();

        // 7. Verify pre-roam established sibling B receiving late buffered bytes AFTER
        //    on_network_roam() does NOT suppress a post-roam blackhole stream!
        sel.on_network_roam();
        let post_roam_epoch = sel.topology_epoch();
        let (post_client, mut post_server) = tokio::io::duplex(4096);
        let post_sink_task = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let _ = post_server.read(&mut b).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut post_stream = FirstByteBlackholeStream::new(
            Box::new(post_client),
            Arc::clone(&sel),
            ss_id.to_string(),
            post_roam_epoch,
            Duration::from_millis(60),
            None,
            Arc::clone(&always_fail_probe),
        );
        post_stream.write_all(b"POST-ROAM").await.unwrap();
        let old_sib_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            sib_server.write_all(b"LATE").await.unwrap();
            let mut c3 = [0u8; 4];
            sib_stream.read_exact(&mut c3).await.unwrap();
            assert_eq!(&c3, b"LATE");
        });
        let mut post_buf = [0u8; 16];
        let post_err = post_stream
            .read(&mut post_buf)
            .await
            .expect_err("detached pre-roam sibling must NOT suppress post-roam blackhole");
        assert_eq!(post_err.kind(), std::io::ErrorKind::TimedOut);
        old_sib_task.await.unwrap();
        post_sink_task.abort();
        assert!(
            !sel.metrics_for(ss_id)
                .unwrap()
                .is_effectively_healthy(Instant::now()),
            "post-roam blackhole must still penalize ss2022"
        );
        sel.on_network_roam();

        // 8. Verify concurrent TCP dial / UDP socket creation (`record_dial_rtt_for_epoch`)
        //    during a stalled stream's wait window NEVER suppresses a true downlink blackhole!
        let dial_epoch = sel.topology_epoch();
        let (bh_client, mut bh_server) = tokio::io::duplex(4096);
        let sel_dial = Arc::clone(&sel);
        let bh_task = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let _ = bh_server.read(&mut b).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            // Another TCP connect / UDP bind succeeds while downlink is 100% blackholed:
            assert!(sel_dial.record_dial_rtt_for_epoch(dial_epoch, ss_id, 18, Instant::now()));
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut bh_stream = FirstByteBlackholeStream::new(
            Box::new(bh_client),
            Arc::clone(&sel),
            ss_id.to_string(),
            dial_epoch,
            Duration::from_millis(60),
            None,
            Arc::clone(&always_fail_probe),
        );
        bh_stream.write_all(b"GET /stalled").await.unwrap();
        let mut bh_buf = [0u8; 16];
        let bh_err = bh_stream
            .read(&mut bh_buf)
            .await
            .expect_err("dial RTT without downlink bytes MUST NOT suppress blackhole timeout");
        assert_eq!(bh_err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            !sel.metrics_for(ss_id)
                .unwrap()
                .is_effectively_healthy(Instant::now()),
            "blackhole must penalize ss2022 even when concurrent TCP dials succeed"
        );
        bh_task.abort();
        ok_probe_srv.abort();
        bh_probe_srv.abort();
    }
}
