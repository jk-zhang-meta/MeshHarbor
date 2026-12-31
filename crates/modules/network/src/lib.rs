// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! `network` — pillar 2's server side as a module (FR-69 P7a): the overlay
//! mesh (IPAM, netmaps, leases, the L3 ACL, relay grants, the DERP ACL
//! cache), tunnels (clients, policies, audit), peer relays (FR-19), MeshHarbor
//! SSH (the grant decision, its audit and the device-reported activity) and
//! overlay-key rotation.
//!
//! Built on `fleet` (the P6 `Module::Deps` seam): the Hub, the agent rows and
//! the nudge machinery are one live object each. `network → fleet` is the
//! graph edge; nothing here names the host.
//!
//! # What P7a moves, and what waits for P7b
//!
//! P7a is the ENGINE, the ROUTES and the HOOKS: everything a request or a
//! socket arm calls into. The sockets themselves — the tunnel-client loop,
//! the `/derp` upgrade with its cluster convergence and census, the
//! ephemeral-node reaper, the network half of the agent socket — are still
//! the host's and reach the engine through `AppState::network()`; that is
//! why the host links this crate unconditionally until P7b, when they move
//! and `network` becomes a feature.

use std::sync::Arc;

use axum::{
    Router,
    extract::FromRef,
    routing::{any, delete, get, patch, post, put},
};
use meshharbor_config::Settings;
use meshharbor_core::{
    Capabilities, Core, Hooks, Module, TenantCtx, WsRegistration, rate_limit::RateLimiter,
    ws::UpgradeSpec,
};
use meshharbor_db::indexes::{
    IndexOp, IndexSet, RetentionRule, btree_index, partial_index, unique_index,
    unique_nulls_not_distinct, unique_partial_index,
};
use meshharbor_id::ObjectId;
use meshharbor_mod_fleet::FleetState;
use meshharbor_remote_control::signaling::ServerMsg;
use meshharbor_services::dao::{
    key_rotation_audit::KeyRotationAuditDao, overlay_network::OverlayNetworkDao,
    overlay_node::OverlayNodeDao, overlay_policy::OverlayPolicyDao,
    overlay_service::OverlayServiceDao, peer_relay_audit::PeerRelayAuditDao,
    public_ingress::PublicIngressDao, ssh_activity::SshActivityDao, ssh_audit::SshAuditDao,
    ssh_directory::SshDirectoryDao, ssh_pending::SshPendingDao, tunnel_audit::TunnelAuditDao,
    tunnel_client::TunnelClientDao, tunnel_policy::TunnelPolicyDao, vpn::VpnDao,
};
use dashmap::DashMap;
use std::collections::HashSet;
use tokio::sync::mpsc;

pub mod agent_arms;
pub mod agent_socket;
pub mod business_isolation;
pub mod derp;
pub mod derp_acl;
pub mod derp_cluster;
pub mod derp_types;
pub mod ephemeral;
pub mod hooks;
pub mod managed_forward;
pub mod net_inventory;
pub mod network_zones;
pub mod org_relay;
pub mod overlay;
pub mod path_quality;
pub mod public_ingress;
pub mod public_ingress_bridge;
pub mod relay_allowance;
pub mod service_registry;
pub mod shared_ssh;
pub mod ssh_directory;
pub mod ssh_grant_acks;
pub mod tunnel;
pub mod turn_usage;
pub mod vpn;
pub mod vpn_cores;
pub mod vpn_matrix;
pub mod vpn_subscribe;
pub mod vpn_templates;
pub mod routes {
    pub mod agent_ssh;
    pub mod business_authority;
    pub mod managed_forward;
    pub mod net_inventory;
    pub mod network_zones;
    pub mod overlay_block;
    pub mod overlay_key;
    pub mod overlay_policy;
    pub mod overlay_route;
    pub mod peer_relay;
    pub mod public_ingress;
    pub mod public_ingress_proxy;
    pub mod server_link;
    pub mod service;
    pub mod temporary;
    pub mod tunnel;
    pub mod vpn;
}

/// Per-connection backpressure disconnect triggers for tunnel-client WS sockets,
/// fenced by `mpsc::WeakSender::same_channel` so an old stall cannot close a
/// newly rebound connection.
pub(crate) type TunnelClientCancels = Arc<
    DashMap<
        ObjectId,
        (
            mpsc::WeakSender<ServerMsg>,
            Arc<std::sync::atomic::AtomicBool>,
            Arc<tokio::sync::Notify>,
        ),
    >,
>;
pub type TunnelClientOutbound = Arc<DashMap<ObjectId, mpsc::Sender<ServerMsg>>>;

/// The module's state: the core, the fleet module it is built on, and what
/// network owns.
#[derive(Clone)]
pub struct NetworkState {
    pub core: Core,
    /// `network → fleet`: the Hub (agent nodes are reached through it), the
    /// agent rows, presence, the nudge machinery.
    pub fleet: FleetState,

    // tunnel subsystem
    pub tunnel_clients: Arc<TunnelClientDao>,
    pub tunnel_policies: Arc<TunnelPolicyDao>,
    pub tunnel_audit: Arc<TunnelAuditDao>,

    // Overlay-network subsystem (Tailscale-style L3 mesh)
    pub overlay_networks: Arc<OverlayNetworkDao>,
    pub overlay_nodes: Arc<OverlayNodeDao>,
    /// Overlay L3 ACL. Read on every netmap event (join / leave / admin edit),
    /// not per flow — the overlay data plane never touches the server.
    pub overlay_policies: Arc<OverlayPolicyDao>,
    pub overlay_services: Arc<OverlayServiceDao>,
    /// Public Ingress route table (`public_ingress_routes`).
    pub public_ingress: Arc<PublicIngressDao>,
    /// Per-edge serialization locks for `ServerMsg::PublicIngressMap` compilation
    /// and WS push so concurrent mutations cannot deliver an older snapshot after
    /// a newer one.
    pub public_ingress_edge_locks: Arc<DashMap<ObjectId, Arc<tokio::sync::Mutex<()>>>>,
    /// Per-edge strictly monotonic, wall-clock-ms seeded revision watermarks
    /// updated strictly while holding `public_ingress_edge_locks[edge_agent_id]`.
    pub public_ingress_edge_revisions: Arc<DashMap<ObjectId, u64>>,
    /// Cross-tenant single-service reverse-tunnel fallback relay broker (v7.21).
    pub public_ingress_bridge: Arc<public_ingress_bridge::PublicIngressBridgeHub>,
    /// Short-TTL cache (5 s) for the resolved platform default forwarding edge
    /// (`default_edge_name` owned by a `platform_admins` user), avoiding full
    /// `agents` table scans on every dial or telemetry batch.
    pub public_ingress_default_edge_cache: Arc<
        std::sync::RwLock<
            Option<(
                std::time::Instant,
                Option<meshharbor_remote_control::models::Agent>,
            )>,
        >,
    >,
    /// Per-`(route_id, edge_agent_id)` active connection gauges reported by
    /// forwarding edges (120 s TTL), summed per `route_id` before writing to DB
    /// so an idle regional edge never clobbers another active edge's count.
    pub public_ingress_edge_active_conns:
        Arc<DashMap<(ObjectId, ObjectId), (u32, std::time::Instant)>>,
    /// Unified Smart Mesh VPN DAO (grants, transit policies, user profiles, router gateways).
    pub vpn: Arc<VpnDao>,
    /// Connection-lifetime WS outbound channels for **tunnel-client**
    /// overlay nodes, keyed by `tunnel_client_id` (agent nodes are reached
    /// via the Hub's `send_to_agent`). Used by the overlay broker to fan
    /// netmaps/deltas to client nodes.
    pub overlay_nodes_by_id: TunnelClientOutbound,
    pub(crate) tunnel_client_cancels: TunnelClientCancels,
    /// Serializes lifecycle and overlay dispatch for one tunnel-client id.
    /// Weak entries do not keep a connection or its mutex alive.
    pub(crate) tunnel_overlay_locks:
        Arc<DashMap<ObjectId, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    /// Live join snapshots, for fail-closed security removal without Mongo IO.
    pub admission_nodes: Arc<DashMap<ObjectId, meshharbor_remote_control::models::OverlayNode>>,
    /// DERP relay registry: `(network_id, wg_pubkey)` → the outbound frame
    /// sender for that node's live `/derp` WS. The pubkey-addressed
    /// forwarding map for the both-UDP-blocked carrier tier. The relay that
    /// fills it is the host's until P7b.
    pub derp_registry: derp_types::DerpRegistry,
    /// Overlay ACL — per-network relay allow tables consulted by the DERP
    /// forward path. Precomputed because forwarding is a synchronous
    /// per-datagram path; a missing entry fails OPEN. See [`derp_acl`].
    pub derp_acl: derp_acl::DerpAclCache,
    /// C-5 — per-connection rehome-close signals (cluster convergence).
    pub derp_cancels: derp_types::DerpCancelRegistry,
    /// Live `/derp` session metadata swept every 5s by the single process-wide
    /// batched reconciler ([`derp::spawn_derp_reconciler`]).
    pub derp_sessions: Arc<DashMap<derp_types::DerpKey, derp::DerpSessionMeta>>,
    /// WS-1..WS-5 — Instance-owned, per-key epoch-fenced overlay caches,
    /// access-barrier waiters, watermark coalescer, and relay-request guards.
    pub overlay_caches: Arc<overlay::OverlayCaches>,
    /// P7 — per-pair TURN-relay churn state for the forced-DERP escalation,
    /// keyed by the symmetric `pair_key`. Manual TTL (checked on access) +
    /// a size-capped retain sweep — see [`overlay::PairChurn`].
    pub relay_pair_churn: Arc<DashMap<String, overlay::PairChurn>>,
    /// P7 — each node's last joined process instance, so a restart (a new
    /// one) is told from a reconnect. Pod-local like `relay_pair_churn`.
    pub node_instances: Arc<DashMap<ObjectId, String>>,
    /// FR-19 — the org-relay mint's pod-local state: minted sessions (keyed
    /// by pair), per-relay VNI cursors, the server-wide generation clock,
    /// join extras (primary-org flag, relay port) and reachability reports.
    /// Pod-local is correct here for the same reason `relay_pair_churn` is:
    /// tenant affinity puts a tenant's nodes on ONE pod, and the relay's own
    /// table is the truth a restart falls back on (sessions then run out
    /// their `max_lifetime`).
    pub org_relay: Arc<org_relay::OrgRelayState>,
    /// The prefer-relay verdict per pair, judged from the members' path
    /// quality reports. Pod-local for the reason `relay_pair_churn` is.
    pub path_quality: Arc<path_quality::PathQualityState>,
    /// #1186 — the sender the host's Redis ctrl subscriber feeds cross-pod
    /// `overlay_removes` envelopes into; the applier draining it is spawned
    /// by [`Module::init`]. Bounded + `try_send` on the feeding side: losing
    /// one under pressure costs a push the peer's rejoin heals.
    pub overlay_ctrl_tx: mpsc::Sender<serde_json::Value>,

    // Decision logs
    /// MeshHarbor-SSH grant log — every session request, granted or refused.
    pub ssh_audit: Arc<SshAuditDao>,
    /// P8 — device-reported session activity. Separate from `ssh_audit`
    /// because one is the server's decision and the other is a claim by the
    /// device; see `SshActivityEvent`.
    pub ssh_activity: Arc<SshActivityDao>,
    /// Reconciled SSH session directory & atomic 5-table PG quota DAO.
    pub ssh_directory: Arc<SshDirectoryDao>,
    /// Coalesced per-agent `RequestInventoryResync` backfill scheduler.
    pub ssh_directory_resync: Arc<ssh_directory::ResyncScheduler>,
    /// Bounded zero-disk WebSocket stream bridge (`<= 512 KiB/stream`, `<= 16 MiB` global).
    pub ssh_stream_bridge: Arc<ssh_directory::ws_bridge::WebSessionStreamBridge>,
    /// FR-40 — overlay-key rotation orders, dispatched or refused.
    pub key_rotation_audit: Arc<KeyRotationAuditDao>,
    /// FR-19 peer-relay decisions: approvals (who made a device a relay) and
    /// mints (what the server routed through it), granted or refused.
    pub peer_relay_audit: Arc<PeerRelayAuditDao>,

    // Ceilings
    /// Per-(caller, device) ceiling for the SSH control plane. Shared by the
    /// HTTP route and the device-originated WS leg — both funnel through the
    /// same `dispatch`, so neither transport is unlimited.
    pub ssh_rate_limiter: Arc<RateLimiter>,
    pub(crate) shared_ssh_sessions: Arc<DashMap<ObjectId, shared_ssh::SharedSshSession>>,
    pub(crate) shared_ssh_slots: Arc<tokio::sync::Semaphore>,
    pub(crate) ssh_shared_lease_limiter: Arc<RateLimiter>,
    /// FR-83 — grants whose caller is held until the target acknowledges
    /// them. Pod-local like the Hub's exec waiters: the push only succeeds
    /// when the target's socket is here, and its ack arrives on that socket.
    pub ssh_grant_acks: Arc<ssh_grant_acks::SshGrantAcks>,
    /// FR-105 — grants routed to a Windows device's SYSTEM service, waiting
    /// for its claim. Shared (Mongo), unlike the acks: the claim can land on
    /// any pod, and the caller waiting on another one reads it here.
    pub ssh_pending: Arc<SshPendingDao>,
    /// FR-19 — per-(requesting node, relay node) mint ceiling
    /// (`peer_relay_limits::MINT_RATE_LIMIT_PER_MINUTE`), checked by the mint
    /// in [`overlay`] AFTER the identity gates so a refusal is attributable.
    pub relay_rate_limiter: Arc<RateLimiter>,
    /// FR-40 — one rotation order per device per minute. Keyed on the DEVICE
    /// (the limiter's `caller` slot carries the device id too): a second
    /// admin clicking inside the window is the same storm, not a new budget.
    pub key_rotation_rate_limiter: Arc<RateLimiter>,

    // The sockets' live state (P7b, from the host)
    /// Multi-region DERP ticket signer (`relay.derp_ticket_private_key`).
    /// `None` = no key configured — ticket requests go unanswered and agents
    /// keep using the central `/derp`.
    pub derp_ticket: Option<Arc<meshharbor_remote_control::derp_ticket::DerpTicketSigner>>,
    /// C-3 — directory owner-tokens for LOCAL tunnel sessions
    /// (`meshharbor:own:tunnel:<session>`). Written on open; refreshed by the
    /// directory heartbeat while the session map still holds the session;
    /// never explicitly released — the 90 s TTL reaps ≤90 s after any of
    /// the four teardown paths drops the map entry.
    pub tunnel_presence_tokens: Arc<DashMap<ObjectId, String>>,
    /// Per-tunnel-session WS outbound channels, keyed by the
    /// `tunnel_session_id` issued on `rc:tunnel.open`. The tunnel WS handler
    /// registers its sender on TunnelOpen success and unregisters on
    /// disconnect / TunnelTerminate; the agent socket's tunnel relay reads
    /// this map to relay `TcpForwardAccept` / `TcpForwardReject` /
    /// `TcpHalfClose` / `TcpClosed` / `TunnelTerminate` from agent → client.
    pub tunnel_clients_by_session: TunnelClientOutbound,
    /// P7 flap resilience: which tunnel sessions TARGET a given agent —
    /// `agent_id → {tunnel_session_id}`. Maintained by `tunnel`'s open +
    /// teardown paths and drained by
    /// [`tunnel::terminate_sessions_targeting_agent`] when the agent's WS
    /// drops: the agent's per-connection tunnel peers died with its socket,
    /// so every session targeting it is unrecoverable and its client must
    /// re-open rather than forward into a corpse forever.
    pub tunnel_sessions_by_target_agent: Arc<DashMap<ObjectId, HashSet<ObjectId>>>,
    /// PR-1 rehome — which tunnel sessions a given agent ORIGINATED
    /// (P3b-2 agent-as-tunnel-client, i.e. declared routes) —
    /// `origin_agent_id → {tunnel_session_id}`. Twin of the by-target index
    /// above, consulted by fleet's `rc.agent_nudge` busy check through
    /// [`meshharbor_core::hooks::FleetLifecycle::agent_busy`]: the
    /// per-connection session map is invisible there, so without this a
    /// routes-only agent read as IDLE and got its WS cycled (tearing every
    /// declared route plus its overlay carriers).
    pub tunnel_sessions_by_origin_agent: Arc<DashMap<ObjectId, HashSet<ObjectId>>>,
    pub(crate) tunnel_session_parties: Arc<
        DashMap<
            ObjectId,
            (
                ObjectId,
                meshharbor_remote_control::models::NodeRef,
                ObjectId,
                u64,
            ),
        >,
    >,
    /// C-5 — directory owner-tokens for LOCAL derp registrations
    /// (`meshharbor:own:derp:<net>:<pubkey>`); refreshed by the directory
    /// heartbeat while the registry holds the key.
    pub derp_presence_tokens: Arc<DashMap<derp_types::DerpKey, String>>,
    /// C-5 — per-(network, pubkey) rehome pacing (60 s cooldown, 3
    /// attempts / 10 min, then the split-evidence counter).
    pub derp_rehome_cooldowns: Arc<derp_cluster::RehomeCooldowns>,
}

impl NetworkState {
    /// Non-blocking enqueue into `overlay_ctrl_tx`. On `TrySendError::Full`,
    /// logs a warning and bumps `core.control_cache.bump_resync_gen()` instead
    /// of silently dropping control-plane invalidations.
    pub fn try_send_overlay_ctrl(&self, msg: serde_json::Value) -> bool {
        match self.overlay_ctrl_tx.try_send(msg) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                let resync_gen = self.core.control_cache.bump_resync_gen();
                tracing::warn!(
                    resync_gen,
                    "overlay_ctrl_tx full (cap 2048); bumped control_cache resync_gen"
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Root-mounted Public Ingress reverse proxy router (`/s/{slug}`,
    /// `/s/{slug}/`, and `/s/{slug}/{*rest}`), mounted outside
    /// `http_concurrency_limit` and MeshHarbor's `CorsLayer` so streaming SSE,
    /// WebSockets, and upstream `OPTIONS` requests pass through cleanly.
    pub fn public_ingress_proxy_router(&self) -> Router {
        Router::new()
            .route("/s/{slug}", any(routes::public_ingress_proxy::proxy_root))
            .route("/s/{slug}/", any(routes::public_ingress_proxy::proxy_root))
            .route(
                "/s/{slug}/{*rest}",
                any(routes::public_ingress_proxy::proxy_path),
            )
            .with_state(self.clone())
    }
}

impl std::ops::Deref for NetworkState {
    type Target = Core;

    fn deref(&self) -> &Core {
        &self.core
    }
}

/// `State<Core>` in this module's handlers, and the core extractors.
impl FromRef<NetworkState> for Core {
    fn from_ref(state: &NetworkState) -> Self {
        state.core.clone()
    }
}

impl Module for NetworkState {
    const ID: &'static str = "network";

    type Deps = FleetState;

    async fn init(core: Core, settings: &Settings, fleet: FleetState) -> anyhow::Result<Self> {
        let db = &core.db;
        // #1186 — raised capacity 256 -> 2048 so policy/remove bursts never drop.
        let (overlay_ctrl_tx, overlay_ctrl_rx) = mpsc::channel::<serde_json::Value>(2048);
        // Multi-region DERP tickets: load the signer when a key is configured;
        // log the derived public key so the operator can copy it to PoPs.
        // Regions carrying derp_urls without a key = loud warn, never fatal.
        let derp_ticket = match settings.relay.derp_ticket_private_key.as_deref() {
            Some(key) => {
                match meshharbor_remote_control::derp_ticket::DerpTicketSigner::from_pkcs8_b64(key)
                {
                    Ok(s) => {
                        tracing::info!(
                            public_key = %s.public_key_b64(),
                            "derp ticket signer loaded — set DERP_TICKET_PUBLIC_KEY to this on every PoP relay"
                        );
                        Some(Arc::new(s))
                    }
                    Err(e) => {
                        tracing::error!(%e, "MESHHARBOR__RELAY__DERP_TICKET_PRIVATE_KEY is unusable; regional DERP disabled");
                        None
                    }
                }
            }
            None => {
                if core.turn_map.enabled && core.turn_map.specs.iter().any(|s| s.derp_url.is_some())
                {
                    tracing::warn!(
                        "relay regions carry derp_urls but no MESHHARBOR__RELAY__DERP_TICKET_PRIVATE_KEY is set — regional DERP disabled"
                    );
                }
                None
            }
        };
        let state = Self {
            derp_ticket,
            tunnel_presence_tokens: Arc::new(DashMap::new()),
            tunnel_clients_by_session: Arc::new(DashMap::new()),
            tunnel_sessions_by_target_agent: Arc::new(DashMap::new()),
            tunnel_sessions_by_origin_agent: Arc::new(DashMap::new()),
            tunnel_session_parties: Arc::new(DashMap::new()),
            derp_presence_tokens: Arc::new(DashMap::new()),
            derp_rehome_cooldowns: Arc::new(DashMap::new()),
            tunnel_clients: Arc::new(TunnelClientDao::new(db)),
            tunnel_policies: Arc::new(TunnelPolicyDao::new(db)),
            tunnel_audit: Arc::new(TunnelAuditDao::new(db)),
            // P2b — carving is opt-in per deployment. With the flag off the
            // DAO behaves exactly as it did pre-P2b (no registry reads at all).
            overlay_networks: Arc::new(
                OverlayNetworkDao::new(db).with_block_prefix(
                    settings
                        .overlay
                        .blocks_enabled
                        .then_some(settings.overlay.block_prefix),
                ),
            ),
            overlay_nodes: Arc::new(OverlayNodeDao::new(db)),
            overlay_policies: Arc::new(OverlayPolicyDao::new(db)),
            overlay_services: Arc::new(OverlayServiceDao::new(db)),
            public_ingress: Arc::new(PublicIngressDao::new(db)),
            public_ingress_edge_locks: Arc::new(DashMap::new()),
            public_ingress_edge_revisions: Arc::new(DashMap::new()),
            public_ingress_bridge: Arc::new(public_ingress_bridge::PublicIngressBridgeHub::new()),
            public_ingress_default_edge_cache: Arc::new(std::sync::RwLock::new(None)),
            public_ingress_edge_active_conns: Arc::new(DashMap::new()),
            vpn: Arc::new(VpnDao::new(db)),
            overlay_nodes_by_id: Arc::new(DashMap::new()),
            tunnel_client_cancels: Arc::new(DashMap::new()),
            tunnel_overlay_locks: Arc::new(DashMap::new()),
            admission_nodes: Arc::new(DashMap::new()),
            derp_registry: Arc::new(DashMap::new()),
            derp_acl: Arc::new(DashMap::new()),
            derp_cancels: Arc::new(DashMap::new()),
            derp_sessions: Arc::new(DashMap::new()),
            overlay_caches: Arc::new(overlay::OverlayCaches::new(&settings.app.environment)),
            relay_pair_churn: Arc::new(DashMap::new()),
            node_instances: Arc::new(DashMap::new()),
            org_relay: Arc::new(org_relay::OrgRelayState::new()),
            path_quality: Arc::new(path_quality::PathQualityState::default()),
            overlay_ctrl_tx,
            ssh_audit: Arc::new(SshAuditDao::new(db)),
            ssh_activity: Arc::new(SshActivityDao::new(db)),
            ssh_directory: Arc::new(SshDirectoryDao::new(db)),
            ssh_directory_resync: Arc::new(ssh_directory::ResyncScheduler::new()),
            ssh_stream_bridge: ssh_directory::ws_bridge::WebSessionStreamBridge::production_default(),
            key_rotation_audit: Arc::new(KeyRotationAuditDao::new(db)),
            peer_relay_audit: Arc::new(PeerRelayAuditDao::new(db)),
            ssh_rate_limiter: Arc::new(RateLimiter::new()),
            shared_ssh_sessions: Arc::new(DashMap::new()),
            shared_ssh_slots: Arc::new(tokio::sync::Semaphore::new(64)),
            ssh_shared_lease_limiter: Arc::new(RateLimiter::new()),
            ssh_grant_acks: Arc::new(ssh_grant_acks::SshGrantAcks::new()),
            ssh_pending: Arc::new(SshPendingDao::new(db)),
            relay_rate_limiter: Arc::new(RateLimiter::new()),
            key_rotation_rate_limiter: Arc::new(RateLimiter::new()),
            fleet,
            core,
        };
        // FR-134 — legacy stored zones with no gateway keep running and warn at startup rather
        // than breaking a server upgrade.
        match state.overlay_networks.list_with_zones().await {
            Ok(nets) => {
                for net in nets {
                    for z in net.zones.iter().filter(|z| z.gateway_relay_ids.is_empty()) {
                        tracing::warn!(
                            tenant_id = %net.tenant_id,
                            zone_id = %z.id,
                            zone_name = %z.name,
                            "network zones: stored zone has no gateway_relay_ids — designate an \
                             approved relay gateway before the next zone save (FR-134)"
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!(%e, "network zones: startup gateway audit failed (non-fatal)");
            }
        }
        // #1186 — apply cross-pod `overlay_removes` envelopes (the channel is
        // fed by the host's redis ctrl subscriber; with no Redis the sender
        // side never fires and this task just parks).
        overlay::spawn_removes_applier(state.clone(), overlay_ctrl_rx);
        overlay::spawn_key_expiry_reaper(state.clone());
        // WS-5 — single 15s background pure-watermark flusher (0.067 QPS).
        overlay::spawn_watermark_flusher(state.clone());
        // 15s background flusher for best-effort `peer_relay_audit` denial rows.
        org_relay::spawn_denial_audit_flusher(state.clone());
        // Single process-wide 5s batched DERP reconciler (replaces per-socket watchdogs).
        derp::spawn_derp_reconciler(state.clone());
        // Restore persisted SSH active/revoking leases across server restarts (`P1-5`).
        routes::agent_ssh::spawn_ssh_lease_recovery(state.clone());
        // Schedule pending SSH directory projection backfills persisted across restarts.
        ssh_directory::spawn_backfill_recovery(state.clone());

        // Unified Smart Mesh VPN — wire cross-pod Redis `vpn_sync` applier into Hub.
        let (vpn_sync_tx, vpn_sync_rx) = mpsc::channel::<serde_json::Value>(256);
        state.fleet.rc_hub.register_vpn_sync_sender(vpn_sync_tx);
        vpn::spawn_sync_applier(state.clone(), vpn_sync_rx);

        // P7b — the sockets' machinery, from the host's `AppState::new`.
        // The agent socket is fleet's; this module's half (the tunnel and
        // overlay relays with their per-connection state, SSH, key rotation,
        // DERP tickets, probe reports) is dispatched to it by
        // `ClientMsg::namespace()` (P5c).
        let arms = Arc::new(agent_socket::NetworkAgentSocket::new(state.clone()));
        state.core.agent_socket.register(
            Self::ID,
            meshharbor_core::AgentSocketHooks {
                handler: Some(arms.clone()),
                lifecycle: Some(arms),
            },
        );
        // C-5 — derp rehome: the owner-side close handler.
        derp_cluster::wire_derp_cluster(&state);
        // Split-brain observability: the per-pod DERP registry census.
        derp::spawn_registry_census(&state);
        // FR-51 — the ephemeral-node reaper (cluster-singleton per cycle via
        // the DB-name-scoped claim pattern). Spawns NOTHING unless
        // `rc.ephemeral_reaper_enabled` — the P1 kill switch, default off.
        ephemeral::spawn_reaper(state.clone());
        // FR-20 P1 — drain the per-network DERP byte counters into the
        // `stats_usage` cost ledger every 60 s. Runs on BOTH pods on purpose:
        // each writes only the bytes it relayed, into the same deterministic
        // `_id`, and `$inc` sums them.
        derp::spawn_derp_usage_flush(state.clone());
        // FR-115 P4a — the relay allowance: the over-allowance job (one pod
        // per tick) and every pod's refresh. Throttles nothing unless
        // `relay_allowance.enabled`, and never on a server that sells no plans.
        relay_allowance::spawn(state.clone());
        // FR-115 P4b — coturn's statistics DB into `turn_bytes` per org.
        // Subscribes to nothing unless `relay_allowance.turn_attribution`.
        turn_usage::spawn(state.clone());
        // C-3/C-5 — the directory heartbeat for this module's classes
        // (tunnel sessions, derp registrations). The agent-presence half is
        // fleet's, spawned by its init.
        if let Some(dir) = &state.cluster_directory {
            let dir = dir.clone();
            let tunnel_tokens = state.tunnel_presence_tokens.clone();
            let tunnel_sessions = state.tunnel_clients_by_session.clone();
            let derp_tokens = state.derp_presence_tokens.clone();
            let derp_reg = state.derp_registry.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    // C-3 — tunnel session records: refresh while the session
                    // map holds the session (its four teardown paths all drop
                    // the map entry, which stops the refresh here; the 90 s
                    // TTL then reaps the record — no explicit release).
                    let dead: Vec<ObjectId> = tunnel_tokens
                        .iter()
                        .filter(|e| !tunnel_sessions.contains_key(e.key()))
                        .map(|e| *e.key())
                        .collect();
                    for sid in dead {
                        tunnel_tokens.remove(&sid);
                    }
                    refresh_presence_tokens(&tunnel_tokens, |sid, token| {
                        let dir = dir.clone();
                        async move {
                            let key =
                                meshharbor_core::cluster::directory::tunnel_key(&sid.to_hex());
                            if let Err(e) = dir.refresh_if_mine(&key, &token, 90).await {
                                tracing::debug!(session = %sid, %e, "tunnel directory refresh failed");
                            }
                        }
                    })
                    .await;
                    // C-5 — derp registration records: prune tokens whose
                    // registry entry is gone (socket closed / displaced),
                    // refresh the rest. A CONFLICT here just means the
                    // node re-registered on another pod (LWW) while our
                    // stale socket lingers — nothing to fold.
                    let dead: Vec<derp_types::DerpKey> = derp_tokens
                        .iter()
                        .filter(|e| !derp_reg.contains_key(e.key()))
                        .map(|e| *e.key())
                        .collect();
                    for k in dead {
                        derp_tokens.remove(&k);
                    }
                    refresh_presence_tokens(&derp_tokens, |(net, pk), token| {
                        let dir = dir.clone();
                        async move {
                            let key = meshharbor_core::cluster::directory::derp_key(
                                &net.to_hex(),
                                &derp_cluster::pk_hex(&pk),
                            );
                            if let Err(e) = dir.refresh_if_mine(&key, &token, 90).await {
                                tracing::debug!(network = %net, %e, "derp directory refresh failed");
                            }
                        }
                    })
                    .await;
                }
            });
        }
        Ok(state)
    }

    fn enabled(settings: &Settings) -> bool {
        settings.modules.network
    }

    fn capabilities(&self, _tenant: &TenantCtx) -> Capabilities {
        Capabilities::enabled(Self::ID)
    }

    /// Exactly the paths the host mounted before P7a.
    fn routes(&self) -> Router {
        // The per-device sub-routes under the fleet module's `/agent` prefix
        // (the rest of `/tenant/{tenant_id}/agent` is fleet's).
        let agent = Router::new()
            // Temporary devices — make an enrolled device temporary.
            .route(
                "/{agent_id}/temporary",
                post(routes::temporary::make_temporary)
                    .delete(routes::temporary::make_permanent)
                    .layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            // FR-40 — order the device to retire its overlay key
            // (MANAGE_AGENTS; cap-gated, audited, queued for an offline device).
            .route(
                "/{agent_id}/overlay-key/rotate",
                post(routes::overlay_key::rotate_overlay_key),
            )
            .route(
                "/{agent_id}/overlay-key/revoke",
                post(routes::overlay_key::revoke_overlay_key),
            )
            .route(
                "/{agent_id}/overlay-key/ttl",
                put(routes::overlay_key::set_overlay_key_ttl),
            )
            // MeshHarbor SSH — ask for a session on one device. Answers 200 with
            // either where to dial or which gate refused; a denial is a policy
            // outcome the caller must read, not a transport failure.
            .route("/{agent_id}/ssh", post(routes::agent_ssh::request_session))
            // Gate 3's twin, and the same MANAGE_AGENTS-not-SSH_DEVICE split.
            .route("/{agent_id}/ssh-policy", put(routes::agent_ssh::set_policy))
            // FR-19 gate 3 — approve a device as an org relay. MANAGE_AGENTS +
            // EXEC_DEVICE (there is no free permission bit; routes/peer_relay.rs
            // says why), audited on both arms.
            .route(
                "/{agent_id}/peer-relay-policy",
                put(routes::peer_relay::set_policy),
            )
            .route(
                "/{agent_id}/zone-assignment",
                put(routes::network_zones::set_zone_assignment),
            );

        // meshharbor-cli routes — same enrollment two-step shape as the agent,
        // but a distinct audience (`TunnelClient` JWT) so a leaked agent token
        // can't impersonate a client and vice-versa.
        let tunnel_client = Router::new()
            .route("/", get(routes::tunnel::list_tunnel_clients))
            .route(
                "/enroll-token",
                post(routes::tunnel::issue_tunnel_enrollment_token),
            )
            // matchit gives the static `/enroll-token` above precedence over
            // this parameterised segment, so there is no shadowing.
            .route(
                "/{client_id}",
                put(routes::tunnel::update_tunnel_client)
                    .delete(routes::tunnel::delete_tunnel_client),
            );
        let tunnel_policy = Router::new()
            .route(
                "/",
                get(routes::tunnel::list_tunnel_policies)
                    .post(routes::tunnel::create_tunnel_policy),
            )
            .route(
                "/{policy_id}",
                get(routes::tunnel::get_tunnel_policy)
                    .put(routes::tunnel::update_tunnel_policy)
                    .delete(routes::tunnel::delete_tunnel_policy),
            );
        // Phase 1 subnet router — admin approves which advertised routes a
        // node may actually route for peers.
        let overlay_node = Router::new()
            .route("/", get(routes::overlay_route::list_overlay_nodes))
            .route(
                "/{node_id}/approved-routes",
                put(routes::overlay_route::set_approved_routes),
            )
            .route(
                "/{node_id}/exit-node",
                put(routes::overlay_route::set_exit_node),
            )
            // Evict a node from the mesh + release its address back to the pool.
            .route(
                "/{node_id}",
                delete(routes::overlay_route::evict_overlay_node),
            );
        // Overlay L3 ACL — shapes the netmap each node receives. `/mode`
        // carries the tenant-wide posture (off | warn | enforce); it is `off`
        // by default so deploying the feature can never black-hole a live mesh.
        // MeshHarbor #19 — the nodes' reported network inventory, read-only.
        let net_inventory = Router::new()
            .route("/", get(routes::net_inventory::list))
            .route("/{agent_id}", get(routes::net_inventory::get));
        // MeshHarbor #20 slice 1 — managed forward intents and their dry run.
        let managed_forward = Router::new()
            .route(
                "/",
                get(routes::managed_forward::list).post(routes::managed_forward::create),
            )
            .route("/plan", post(routes::managed_forward::plan))
            .route(
                "/{id}",
                get(routes::managed_forward::get)
                    .put(routes::managed_forward::update)
                    .delete(routes::managed_forward::delete),
            );
        // MeshHarbor — the server topology (which servers connect).
        let server_link = Router::new()
            .route(
                "/",
                get(routes::server_link::list).put(routes::server_link::set),
            )
            .route("/{a}/{b}", delete(routes::server_link::delete));
        let overlay_policy = Router::new()
            .route(
                "/",
                get(routes::overlay_policy::list).post(routes::overlay_policy::create),
            )
            .route(
                "/mode",
                get(routes::overlay_policy::get_mode).put(routes::overlay_policy::set_mode),
            )
            .route(
                "/{policy_id}",
                get(routes::overlay_policy::get)
                    .put(routes::overlay_policy::update)
                    .delete(routes::overlay_policy::delete),
            );
        // FR-19 — peer relays: the org switch + approved-relay listing, and
        // the decision log. Approval itself is on the agent router (gate 3 is
        // per device).
        let peer_relay = Router::new().route(
            "/",
            get(routes::peer_relay::get_settings).put(routes::peer_relay::set_mode),
        );
        let network_zones = Router::new()
            .route(
                "/",
                get(routes::network_zones::get_zones).put(routes::network_zones::set_zones),
            )
            .route("/backbone", get(routes::network_zones::get_backbone));
        let peer_relay_audit = Router::new().route("/", get(routes::peer_relay::audit));
        let ssh_audit = Router::new().route("/", get(routes::agent_ssh::audit));
        let ssh_activity = Router::new().route("/", get(routes::agent_ssh::activity));
        // MeshHarbor SSH — its own org kill-switch (gate 1). A separate switch
        // from the exec one on purpose: allowing bounded diagnostic commands
        // is not the same decision as allowing interactive sessions.
        let ssh_settings = Router::new().route(
            "/",
            get(routes::agent_ssh::get_org_settings).put(routes::agent_ssh::set_org_settings),
        );
        // Phase 2 MagicDNS — the tenant's overlay DNS domain + upstreams.
        let magic_dns = Router::new().route(
            "/",
            get(routes::overlay_route::get_magic_dns).put(routes::overlay_route::set_magic_dns),
        );
        // Multi-org P2b — the tenant's overlay address block + the renumber
        // migration onto it. `renumber` defaults to a DRY RUN.
        let overlay_block = Router::new()
            .route("/", get(routes::overlay_block::get_block))
            .route("/renumber", post(routes::overlay_block::renumber))
            // FR-47 P3 — return leaked host ordinals to the recycle pool.
            // Platform-operator only (checked in-handler, like the block
            // reclaim route) and dry-run by default.
            .route(
                "/reconcile-hosts",
                post(routes::overlay_block::reconcile_hosts),
            );
        // Public: enrollment (no user JWT; auth is in-handler — the
        // TunnelClient bearer token — so it rides the no-middleware router).
        // FR-105 — a Windows device's SYSTEM service, with its OWN credential
        // (auth in-handler, the service token): it publishes its SSH endpoint
        // and claims the grants routed to it. Beside fleet's
        // `/agent/service/rpc/*`, which it mirrors.
        let agent_service_ssh = Router::new()
            .route(
                "/service/ssh-host-key",
                put(routes::agent_ssh::publish_service_endpoint),
            )
            .route(
                "/service/ssh/{grant_id}/claim",
                post(routes::agent_ssh::claim_service_grant),
            );
        let public_tunnel = Router::new()
            .route("/enroll", post(routes::tunnel::enroll_tunnel_client))
            .route("/agents", get(routes::tunnel::list_tenant_agents))
            // FR-103 — a client renews its own token (a bounded grace past
            // `exp`, the row checked).
            .route("/renew", post(routes::tunnel::renew_tunnel_client));

        // Unified Smart Mesh VPN — dual-dimension RBAC topology, user routing
        // profile, admin provisioning/grants/transit-policies, and remote router
        // gateway declarative management + probe RPC.
        let vpn_routes = Router::new()
            .route("/topology", get(routes::vpn::get_topology))
            .route(
                "/profile",
                get(routes::vpn::get_profile).put(routes::vpn::put_profile),
            )
            .route("/templates", get(routes::vpn::list_templates))
            .route("/templates/{template_id}", get(routes::vpn::get_template))
            .route(
                "/admin/templates/{template_id}",
                put(routes::vpn::put_admin_template)
                    .layer(axum::extract::DefaultBodyLimit::max(640 * 1024)),
            )
            .route("/admin/nodes", get(routes::vpn::list_admin_nodes))
            .route(
                "/admin/nodes/{node_id}",
                put(routes::vpn::update_admin_node),
            )
            .route(
                "/admin/nodes/{node_id}/calibrate-quota",
                post(routes::vpn::calibrate_admin_node_quota),
            )
            .route("/admin/grants", get(routes::vpn::list_admin_grants))
            .route(
                "/admin/grants/{user_id}",
                put(routes::vpn::update_admin_grant),
            )
            .route(
                "/admin/grants/{user_id}/reset-traffic",
                post(routes::vpn::reset_admin_grant_traffic),
            )
            .route(
                "/admin/transit-policies",
                get(routes::vpn::list_transit_policies).put(routes::vpn::upsert_transit_policy),
            )
            .route("/devices", get(routes::vpn::list_vpn_devices))
            .route(
                "/device/{agent_id}/panel-meta",
                get(routes::vpn::get_device_vpn_panel_meta),
            )
            .route(
                "/device/{agent_id}/panel",
                get(routes::vpn::get_device_vpn_panel),
            )
            .route(
                "/device/{agent_id}/panel/api/local-vpn/{*rest}",
                any(routes::vpn::proxy_device_vpn_local_api)
                    .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024 + 4096)),
            )
            .route("/gateway/{agent_id}", get(routes::vpn::get_gateway))
            .route(
                "/gateway/{agent_id}/config",
                put(routes::vpn::put_gateway_config),
            )
            .route(
                "/gateway/{agent_id}/exit-scope",
                put(routes::vpn::put_gateway_exit_scope),
            )
            .route(
                "/gateway/{agent_id}/command",
                post(routes::vpn::post_gateway_command),
            )
            .route(
                "/gateway/{agent_id}/probe",
                post(routes::vpn::probe_gateway),
            )
            .merge(vpn::matrix_tenant_routes());

        // The unified device listing is NOT here. It joins fleet's agents
        // with this module's tunnel clients and overlay nodes, and P7b put
        // it in this crate on the strength of the graph edge — which left a
        // `remote` profile (fleet + remote, no network) with a devices page
        // whose listing 404s. It is the HOST's composition view
        // (`crates/api/src/routes/device.rs`): fleet rows always, this
        // module's rows only when it is mounted.

        Router::new()
            .route(
                "/admin/business-authority/{kind}/{tenant_id}/{device_id}",
                get(routes::business_authority::get).put(routes::business_authority::approve),
            )
            .route("/device-shares/{id}/ssh", get(shared_ssh::metadata))
            .route("/device-shares/{id}/ssh/ws", get(shared_ssh::connect))
            .route(
                "/superadmin/devices/{device_id}/ssh/ws",
                get(shared_ssh::connect_superadmin),
            )
            .nest("/tenant/{tenant_id}/agent", agent)
            .nest("/tenant/{tenant_id}/tunnel-client", tunnel_client)
            .nest("/tenant/{tenant_id}/tunnel-policy", tunnel_policy)
            .nest("/tenant/{tenant_id}/overlay-node", overlay_node)
            .nest("/tenant/{tenant_id}/overlay-acl", overlay_policy)
            .nest("/tenant/{tenant_id}/server-link", server_link)
            .nest("/tenant/{tenant_id}/net-inventory", net_inventory)
            .nest("/tenant/{tenant_id}/network-zones", network_zones)
            .nest("/tenant/{tenant_id}/managed-forward", managed_forward)
            .nest("/tenant/{tenant_id}/magic-dns", magic_dns)
            .nest("/tenant/{tenant_id}/overlay-block", overlay_block)
            .nest("/tenant/{tenant_id}/peer-relay", peer_relay)
            .route(
                "/tenant/{tenant_id}/peer-relays/{agent_id}",
                put(routes::peer_relay::set_policy),
            )
            .nest("/tenant/{tenant_id}/peer-relay-audit", peer_relay_audit)
            .nest("/tenant/{tenant_id}/ssh-audit", ssh_audit)
            .nest("/tenant/{tenant_id}/ssh-activity", ssh_activity)
            .nest("/tenant/{tenant_id}/ssh-directory", ssh_directory::routes())
            .nest("/tenant/{tenant_id}/ssh-settings", ssh_settings)
            .nest("/tenant/{tenant_id}/vpn", vpn_routes)
            .nest("/tunnel-client", public_tunnel)
            .nest("/agent", agent_service_ssh)
            .route(
                "/agent/self/vpn/topology",
                get(routes::vpn::get_agent_self_topology),
            )
            .route(
                "/agent/self/vpn/templates/{template_id}",
                get(routes::vpn::get_agent_self_template),
            )
            // Public read-only distribution for GPG-signed custom Mihomo VPN
            // cores (`manifest.json` + `.gz` + `.asc`). Matches fleet's
            // `/api/agent/latest-release` & `/api/agent/artifacts/{tag}/{name}`:
            // no user JWT required because `meshharbord` cryptographically
            // verifies the detached GPG signature against its pinned release
            // subkey before extraction.
            .route("/vpn/core/manifest", get(vpn_cores::get_manifest))
            .route(
                "/vpn/core/artifacts/{filename}",
                get(vpn_cores::get_artifact),
            )
            .merge(vpn::matrix_top_level_routes())
            .merge(routes::agent_ssh::web_ssh_session_routes())
            .route(
                "/agent/self/services",
                get(routes::service::list_self).post(routes::service::expose_self),
            )
            .route(
                "/agent/self/services/{name}",
                get(routes::service::get_self).delete(routes::service::delete_self),
            )
            .route(
                "/agent/self/public-ingress",
                post(routes::public_ingress::expose_self_public_ingress),
            )
            .route(
                "/agent/self/public-ingress/relay/{stream_id}",
                get(public_ingress_bridge::target_relay_ws),
            )
            .route(
                "/internal/public-ingress/relay/{stream_id}",
                get(public_ingress_bridge::edge_relay_ws),
            )
            .route(
                "/public-ingress/account-handoff",
                get(routes::public_ingress_proxy::account_handoff),
            )
            .route(
                "/public-ingress/edges",
                get(routes::public_ingress::list_edges),
            )
            .route(
                "/public-ingress/routes",
                get(routes::public_ingress::list_routes)
                    .post(routes::public_ingress::create_route),
            )
            .route(
                "/public-ingress/routes/{id}",
                patch(routes::public_ingress::update_route)
                    .delete(routes::public_ingress::delete_route),
            )
            .route(
                "/overlay/services",
                get(routes::service::list_admin).post(routes::service::expose_admin),
            )
            .route(
                "/overlay/services/{name}",
                get(routes::service::get_admin).delete(routes::service::delete_admin),
            )
            // The block registry is GLOBAL, so reclaiming from it is a
            // platform operation, not a tenant one. Dry-run by default.
            .route(
                "/admin/overlay-block/reclaim",
                post(routes::overlay_block::reclaim),
            )
            // FR-54 — overlay networks whose organization no longer exists.
            // Platform-operator only (checked in-handler), dry-run by default.
            .route(
                "/admin/overlay-network/orphans",
                post(routes::overlay_block::orphans),
            )
            .with_state(self.clone())
    }

    /// The sets for the running deployment's schema switch.
    fn indexes(&self) -> Vec<IndexSet> {
        self.indexes_for(self.settings.overlay.multi_block_enabled)
    }

    /// The PostgreSQL 17 tables, indexes, and retention rules this module owns,
    /// matching `crates/db/migrations/0001_initial.sql` (including the
    /// `multi_block` toggle on `uq_overlay_blocks_single_assigned`).
    fn indexes_for(&self, multi_block: bool) -> Vec<IndexSet> {
        let mut overlay_block_indexes = vec![
            unique_index("uq_overlay_blocks_slot", &["slot"]),
            btree_index("idx_overlay_blocks_end_slot", &["end_slot DESC"]),
            btree_index("idx_overlay_blocks_tenant_id", &["tenant_id"]),
            unique_partial_index(
                "uq_overlay_blocks_network_seq_assigned",
                &["network_id", "seq"],
                "state = 'assigned'",
            ),
            btree_index("idx_overlay_blocks_network_seq", &["network_id", "seq"]),
        ];
        let mut overlay_block_ops = Vec::new();
        if multi_block {
            overlay_block_ops.push(IndexOp::DropIndexIfPresent {
                index: "uq_overlay_blocks_single_assigned",
                why: "multi-block schema — one-block-per-network guard removed",
            });
        } else {
            overlay_block_ops.push(IndexOp::EnsureUniquePartialIndex {
                name: "uq_overlay_blocks_single_assigned",
                table: "overlay_blocks",
                columns: "network_id",
                predicate: "state = 'assigned'",
                why: "single-block schema — one assigned block per network guard",
            });
            overlay_block_indexes.push(unique_partial_index(
                "uq_overlay_blocks_single_assigned",
                &["network_id"],
                "state = 'assigned'",
            ));
        }

        const RETENTION_90D_SECS: u64 = 90 * 24 * 60 * 60;
        const RETENTION_14D_SECS: u64 = 14 * 24 * 60 * 60;

        vec![
            IndexSet {
                collection: meshharbor_db::models::NativeSshAuthorization::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_native_ssh_auth_authorization_id", &["authorization_id"]),
                    unique_index("uq_native_ssh_auth_device_code_hash", &["device_code_hash"]),
                    unique_index(
                        "uq_native_ssh_auth_client_slot",
                        &["client_hash", "client_slot"],
                    ),
                    unique_partial_index(
                        "uq_native_ssh_auth_share_slot",
                        &["share_hash", "share_slot"],
                        "share_hash IS NOT NULL",
                    ),
                    unique_partial_index(
                        "uq_native_ssh_auth_grant_hash",
                        &["grant_hash"],
                        "grant_hash IS NOT NULL",
                    ),
                    btree_index("idx_native_ssh_auth_expires_at", &["expires_at"]),
                ],
                retention: Some(RetentionRule {
                    table: meshharbor_db::models::NativeSshAuthorization::COLLECTION,
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            IndexSet {
                collection: meshharbor_db::models::NativeSshAuditEvent::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_native_ssh_audit_auth_at", &["authorization_id", "at DESC"]),
                    btree_index("idx_native_ssh_audit_share_at", &["share_grant_id", "at DESC"]),
                    btree_index("idx_native_ssh_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_native_ssh_audit_device_at", &["device_id", "at DESC"]),
                    btree_index(
                        "idx_native_ssh_audit_recipient_at",
                        &["recipient_user_id", "at DESC"],
                    ),
                    btree_index("idx_native_ssh_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: meshharbor_db::models::NativeSshAuditEvent::COLLECTION,
                    timestamp_column: "at",
                    ttl_secs: RETENTION_90D_SECS,
                }),
            },
            IndexSet {
                collection: meshharbor_core::business_authority::OBSERVATIONS_COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_business_conn_obs_expires_at", &["expires_at"]),
                    btree_index(
                        "idx_business_conn_obs_tenant_device",
                        &["tenant_id", "device_id", "closed_at"],
                    ),
                ],
                retention: Some(RetentionRule {
                    table: meshharbor_core::business_authority::OBSERVATIONS_COLLECTION,
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            IndexSet {
                collection: crate::managed_forward::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![btree_index(
                    "idx_managed_forwards_tenant_deleted",
                    &["tenant_id", "deleted_at"],
                )],
                retention: None,
            },
            IndexSet {
                collection: crate::managed_forward::AUDIT_COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![btree_index(
                    "idx_managed_forward_audit_tenant_fwd_at",
                    &["tenant_id", "forward_id", "at DESC"],
                )],
                retention: None,
            },
            IndexSet {
                collection: crate::net_inventory::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index(
                        "idx_node_net_inventory_tenant_received",
                        &["tenant_id", "received_at DESC"],
                    ),
                    btree_index("idx_node_net_inventory_expires_at", &["expires_at"]),
                ],
                retention: Some(RetentionRule {
                    table: crate::net_inventory::COLLECTION,
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            IndexSet {
                collection: "tunnel_clients",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index(
                        "uq_tunnel_clients_tenant_machine",
                        &["tenant_id", "machine_id"],
                    ),
                    btree_index("idx_tunnel_clients_tenant_status", &["tenant_id", "status"]),
                    btree_index("idx_tunnel_clients_owner_user_id", &["owner_user_id"]),
                ],
                retention: None,
            },
            IndexSet {
                collection: "overlay_networks",
                pre_ops: Vec::new(),
                indexes: vec![unique_index("uq_overlay_networks_tenant_id", &["tenant_id"])],
                retention: None,
            },
            IndexSet {
                collection: "overlay_blocks",
                pre_ops: overlay_block_ops,
                indexes: overlay_block_indexes,
                retention: None,
            },
            IndexSet {
                collection: "overlay_nodes",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_partial_index(
                        "uq_overlay_nodes_live_machine",
                        &["tenant_id", "machine_id"],
                        "deleted_at IS NULL",
                    ),
                    unique_partial_index(
                        "uq_overlay_nodes_live_ip",
                        &["tenant_id", "network_id", "overlay_ip"],
                        "deleted_at IS NULL",
                    ),
                    unique_partial_index(
                        "uq_overlay_nodes_live_name",
                        &["tenant_id", "network_id", "name"],
                        "deleted_at IS NULL AND name <> ''",
                    ),
                    partial_index(
                        "idx_overlay_nodes_tenant_net_live",
                        &["tenant_id", "network_id"],
                        "deleted_at IS NULL",
                    ),
                    btree_index("idx_overlay_nodes_tenant_noderef", &["tenant_id", "node_ref_id"]),
                    partial_index(
                        "idx_overlay_nodes_noderef_live",
                        &["node_ref_id", "node_ref_kind"],
                        "deleted_at IS NULL",
                    ),
                    btree_index("idx_overlay_nodes_net_wg_key", &["network_id", "wg_public_key"]),
                    partial_index(
                        "idx_overlay_nodes_net_key_exp_live",
                        &["network_id", "key_expires_at"],
                        "deleted_at IS NULL AND key_expires_at IS NOT NULL",
                    ),
                ],
                retention: None,
            },
            IndexSet {
                collection: "overlay_node_retired_keys",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index(
                        "idx_overlay_node_retired_keys_net_pk",
                        &["network_id", "public_key"],
                    ),
                    btree_index(
                        "idx_overlay_node_retired_keys_node_epoch",
                        &["node_id", "key_epoch DESC"],
                    ),
                ],
                retention: None,
            },
            IndexSet {
                collection: "overlay_policies",
                pre_ops: Vec::new(),
                indexes: vec![btree_index(
                    "idx_overlay_policies_tenant_deleted",
                    &["tenant_id", "deleted_at"],
                )],
                retention: None,
            },
            IndexSet {
                collection: "tunnel_policies",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_tunnel_policies_tenant_deleted", &["tenant_id", "deleted_at"]),
                    btree_index("idx_tunnel_policies_tenant_name", &["tenant_id", "name"]),
                ],
                retention: None,
            },
            IndexSet {
                collection: "tunnel_audit",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_tunnel_audit_session_at", &["tunnel_session_id", "at ASC"]),
                    btree_index(
                        "idx_tunnel_audit_tenant_dst_at",
                        &["tenant_id", "dst_host", "at DESC"],
                    ),
                    btree_index("idx_tunnel_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_tunnel_audit_user_at", &["user_id", "at DESC"]),
                    btree_index("idx_tunnel_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "tunnel_audit",
                    timestamp_column: "at",
                    ttl_secs: RETENTION_90D_SECS,
                }),
            },
            IndexSet {
                collection: "key_rotation_audit",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_key_rotation_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_key_rotation_audit_agent_at", &["agent_id", "at DESC"]),
                    btree_index("idx_key_rotation_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "key_rotation_audit",
                    timestamp_column: "at",
                    ttl_secs: RETENTION_90D_SECS,
                }),
            },
            IndexSet {
                collection: "peer_relay_audit",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_peer_relay_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index(
                        "idx_peer_relay_audit_tenant_agent_at",
                        &["tenant_id", "agent_id", "at DESC"],
                    ),
                    btree_index(
                        "idx_peer_relay_audit_tenant_requester_at",
                        &["tenant_id", "requester_node_id", "at DESC"],
                    ),
                    btree_index("idx_peer_relay_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "peer_relay_audit",
                    timestamp_column: "at",
                    ttl_secs: RETENTION_14D_SECS,
                }),
            },
            IndexSet {
                collection: "ssh_audit",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_ssh_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_ssh_audit_agent_at", &["agent_id", "at DESC"]),
                    btree_index(
                        "idx_ssh_audit_tenant_user_at",
                        &["tenant_id", "user_id", "at DESC"],
                    ),
                    btree_index("idx_ssh_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "ssh_audit",
                    timestamp_column: "at",
                    ttl_secs: RETENTION_90D_SECS,
                }),
            },
            IndexSet {
                collection: "ssh_activity",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_ssh_activity_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_ssh_activity_agent_at", &["agent_id", "at DESC"]),
                    btree_index(
                        "idx_ssh_activity_tenant_grant_at",
                        &["tenant_id", "grant_id", "at DESC"],
                    ),
                    btree_index("idx_ssh_activity_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "ssh_activity",
                    timestamp_column: "at",
                    ttl_secs: RETENTION_90D_SECS,
                }),
            },
            IndexSet {
                collection: "ssh_pending",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_ssh_pending_grant_id", &["grant_id"]),
                    btree_index("idx_ssh_pending_expires_at", &["expires_at"]),
                ],
                retention: Some(RetentionRule {
                    table: "ssh_pending",
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            IndexSet {
                collection: "overlay_services",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_overlay_services_tenant_name", &["tenant_id", "name"]),
                    btree_index("idx_overlay_services_tenant_vip", &["tenant_id", "vip_v4"]),
                ],
                retention: None,
            },
            IndexSet {
                collection: meshharbor_db::models::PublicIngressRoute::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_public_ingress_slug", &["slug"]),
                    unique_partial_index(
                        "uq_public_ingress_domain",
                        &["custom_domain"],
                        "custom_domain IS NOT NULL",
                    ),
                    btree_index("idx_public_ingress_tenant", &["tenant_id"]),
                    btree_index("idx_public_ingress_edge", &["edge_agent_id"]),
                    btree_index("idx_public_ingress_service", &["service_id"]),
                ],
                retention: None,
            },
            IndexSet {
                collection: "vpn_user_grants",
                pre_ops: Vec::new(),
                indexes: vec![unique_index(
                    "uq_vpn_user_grants_tenant_user",
                    &["tenant_id", "user_id"],
                )],
                retention: None,
            },
            IndexSet {
                collection: "vpn_transit_policies",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_nulls_not_distinct(
                        "uq_vpn_transit_policies_target",
                        &["tenant_id", "target_exit_node_id", "target_user_id"],
                    ),
                    btree_index("idx_vpn_transit_policies_tenant_id", &["tenant_id"]),
                ],
                retention: None,
            },
            IndexSet {
                collection: "vpn_user_profiles",
                pre_ops: Vec::new(),
                indexes: vec![unique_index(
                    "uq_vpn_user_profiles_tenant_user",
                    &["tenant_id", "user_id"],
                )],
                retention: None,
            },
            IndexSet {
                collection: "vpn_gateway_configs",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index(
                        "uq_vpn_gateway_configs_tenant_agent",
                        &["tenant_id", "agent_id"],
                    ),
                    btree_index(
                        "idx_vpn_gateway_configs_tenant_entitlement",
                        &["tenant_id", "entitlement_user_id"],
                    ),
                ],
                retention: None,
            },
            IndexSet {
                collection: meshharbor_db::models::vpn::VpnTemplateDoc::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![unique_index(
                    "uq_vpn_templates_tenant_template",
                    &["tenant_id", "template_id"],
                )],
                retention: None,
            },
        ]
    }

    /// The inverse edges: the agent cascade (the overlay lease release BEFORE
    /// the row delete and the kick, the MagicDNS rename propagation, the
    /// tunnel-busy answer to fleet's nudge) and the tenant cascade (release
    /// every mesh node, quarantine the block) — registered under this
    /// module's id, run in `HOOK_ORDER`.
    fn hooks(&self) -> Hooks {
        Hooks {
            fleet: Some(Arc::new(hooks::NetworkHooks {
                state: self.clone(),
            })),
            tenant: Some(Arc::new(hooks::NetworkTenantHooks {
                state: self.clone(),
            })),
        }
    }

    /// `/derp` — the pubkey-addressed relay for the both-UDP-blocked carrier
    /// tier — is this module's upgrade endpoint (P7b). The host mounts it at
    /// the root next to `/ws`; the path never moves (agents dial it across
    /// every release).
    fn ws(&self) -> WsRegistration {
        WsRegistration {
            handlers: Vec::new(),
            upgrades: vec![UpgradeSpec {
                path: "/derp",
                router: Router::new()
                    .route("/derp", get(derp::derp_upgrade))
                    .with_state(self.clone()),
            }],
        }
    }

    /// C-6 — release the directory records for the tunnel sessions and derp
    /// registrations this pod owns, so a graceful deploy hands each entity
    /// off with a ZERO-length ownerless window instead of waiting out the
    /// 90 s TTLs. Runs before fleet's agent sweep (reverse composition order),
    /// exactly where the host's `shutdown_cleanup` ran it.
    fn shutdown(&self) -> impl std::future::Future<Output = ()> + Send {
        let state = self.clone();
        async move {
            if let Some(dir) = &state.cluster_directory {
                // Tunnel session records (their sessions die with this pod; the
                // CLI redials and re-opens on the survivor).
                let held: Vec<(ObjectId, String)> = state
                    .tunnel_presence_tokens
                    .iter()
                    .map(|e| (*e.key(), e.value().clone()))
                    .collect();
                for (sid, token) in held {
                    state.tunnel_presence_tokens.remove(&sid);
                    let _ = dir
                        .release(
                            &meshharbor_core::cluster::directory::tunnel_key(&sid.to_hex()),
                            &token,
                        )
                        .await;
                }
                // Derp registrations (+ the per-network member index, so the
                // survivor's convergence sweep sees a clean roster).
                let held: Vec<(derp_types::DerpKey, String)> = state
                    .derp_presence_tokens
                    .iter()
                    .map(|e| (*e.key(), e.value().clone()))
                    .collect();
                for ((net, pk), token) in held {
                    state.derp_presence_tokens.remove(&(net, pk));
                    let net_hex = net.to_hex();
                    let member = derp_cluster::pk_hex(&pk);
                    if let Ok(true) = dir
                        .release(
                            &meshharbor_core::cluster::directory::derp_key(&net_hex, &member),
                            &token,
                        )
                        .await
                    {
                        let _ = dir
                            .set_remove(
                                &meshharbor_core::cluster::directory::derpnet_key(&net_hex),
                                &member,
                            )
                            .await;
                    }
                }
            }
            // Final coordinated drain of network telemetry/watermark/audit buffers (`P1-11`).
            overlay::flush_pending_watermarks(&state).await;
            let _ = org_relay::flush_pending_denial_audits(&state).await;
            derp::flush_derp_usage_once(&state).await;
            vpn::flush_pending_carrier_usage(&state).await;
        }
    }
}

/// Short-TTL cache duration for hot read-only overlay/zone/ACL/relay lookups.
///
/// Defaults to 3 s in `production` (preventing thousands of redundant per-frame
/// Mongo reads on 25+ node fleets with logical network zones), and 0 ms in
/// non-production/test environments so direct-DB integration tests observe
/// mutations immediately. Override with `MESHHARBOR_HOT_CACHE_MS` (`0` disables).
pub(crate) fn hot_cache_ttl(state: &NetworkState) -> std::time::Duration {
    static OVERRIDE_MS: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    let override_ms = *OVERRIDE_MS.get_or_init(|| {
        std::env::var("MESHHARBOR_HOT_CACHE_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    let ms = override_ms.unwrap_or_else(|| {
        if state
            .settings
            .app
            .environment
            .eq_ignore_ascii_case("production")
        {
            3_000
        } else {
            0
        }
    });
    std::time::Duration::from_millis(ms)
}

/// Snapshot `(key, token)` entries out of a `DashMap` BEFORE running an async
/// pipelined refresh pass (up to 32 concurrent Redis directory refreshes).
/// Dropping DashMap shard read guards before any `.await` avoids deadlocking
/// concurrent `.remove()` calls on small worker pools.
async fn refresh_presence_tokens<K, F, Fut>(tokens: &DashMap<K, String>, mut refresh: F)
where
    K: Copy + Eq + std::hash::Hash,
    F: FnMut(K, String) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use futures::StreamExt;
    let snapshot: Vec<(K, String)> = tokens
        .iter()
        .map(|entry| (*entry.key(), entry.value().clone()))
        .collect();
    futures::stream::iter(snapshot.into_iter().map(|(key, token)| refresh(key, token)))
        .buffer_unordered(32)
        .collect::<Vec<()>>()
        .await;
}

#[cfg(test)]
mod presence_refresh_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    /// Regression test for the production 2-worker `meshharbor-api` deadlock:
    /// holding a `DashMap::iter()` read guard across a Redis `.await` while
    /// concurrent DERP teardowns call `DashMap::remove()` on the same shard
    /// wedges every Tokio worker thread inside `lock_exclusive_slow`.
    #[test]
    fn refresh_presence_tokens_drops_shard_locks_before_await() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("2-worker runtime");

        let done = Arc::new(AtomicBool::new(false));
        let done_flag = done.clone();
        let worker = std::thread::spawn(move || {
            rt.block_on(async move {
                let map: Arc<DashMap<derp_types::DerpKey, String>> = Arc::new(DashMap::new());
                let net = ObjectId::new();
                let pk = [0x42u8; 32];
                let key = (net, pk);
                map.insert(key, "tok-1".to_string());

                let entered = Arc::new(tokio::sync::Notify::new());
                let release = Arc::new(tokio::sync::Notify::new());

                let map_r = map.clone();
                let entered_r = entered.clone();
                let release_r = release.clone();
                let refresh_task = tokio::spawn(async move {
                    refresh_presence_tokens(&map_r, |_k, _tok| {
                        let entered = entered_r.clone();
                        let release = release_r.clone();
                        async move {
                            entered.notify_one();
                            release.notified().await;
                        }
                    })
                    .await;
                });

                // Wait until the refresh callback is suspended at `.await`.
                entered.notified().await;

                // Two concurrent removals on the exact same key/shard must
                // complete immediately without blocking the 2 Tokio workers.
                let m1 = map.clone();
                let m2 = map.clone();
                let r1 = tokio::spawn(async move { m1.remove(&key) });
                let r2 = tokio::spawn(async move { m2.remove(&key) });
                let (o1, o2) = tokio::join!(r1, r2);
                assert!(o1.unwrap().is_some() || o2.unwrap().is_some());

                release.notify_one();
                refresh_task.await.unwrap();
                done_flag.store(true, Ordering::Release);
            });
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !done.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            done.load(Ordering::Acquire),
            "refresh_presence_tokens deadlocked concurrent DashMap::remove on a 2-worker runtime"
        );
        worker.join().unwrap();
    }
}
