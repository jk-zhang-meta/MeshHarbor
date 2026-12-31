// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! The agent socket (`/ws?role=agent`): the hello, the Hub registration,
//! presence, the read loop, the teardown order — fleet's since FR-69 P5c.
//!
//! Moved from the host's `ws/remote_control.rs` with one structural change:
//! the pipeline of relays and explicit arms that served `remote`- and
//! `network`-owned messages is ONE dispatch by `ClientMsg::namespace()`
//! through `Core::agent_socket` — the handlers those modules registered (the
//! host's transitional ones until P6/P7) — and the per-connection state
//! those arms kept in this loop's locals (the tunnel originator, its
//! sessions, the probe-persist throttle) lives behind their lifecycles,
//! keyed by the connection id minted here. The teardown order is unchanged
//! and written once (see `meshharbor_core::agent_socket`).
//!
//! The host keeps the `/ws` upgrade and the role gate (D7) and calls
//! [`handle_agent_socket`] from its agent branch: the URL, the wire and the
//! LB pinning are untouched.

use axum::extract::ws::{Message, WebSocket};
use futures::{SinkExt, StreamExt, stream::SplitSink};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::{
    models::{Agent, AgentStatus, ConsentMode, RpcCap},
    signaling::{AgentSysStats, ClientMsg, Owner, RelayRegionRtt, Role, ServerMsg},
    turn_creds::relay_regions_wire,
};
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, info, warn};

use crate::FleetState;
use crate::hub::DispatchCtx;
use axum::{extract::WebSocketUpgrade, response::Response};
use meshharbor_core::ws::upgrade::{
    MAX_WS_MESSAGE_BYTES, send_goodbye_and_close, tid_matches_claim,
};
use meshharbor_core::{business_authority::AuthenticatedDevice, client_ip::ConnectionOrigin};

/// 3-state before-connect snapshot for roam zone diffing so a transient DB
/// read failure is never mistaken for "zones changed".
#[derive(Clone, Debug, PartialEq, Eq)]
enum BeforeZoneSnapshot {
    NoZones,
    Resolved(EffectiveAgentZonePolicy),
    Unknown,
}

/// 3-state outcome for comparing effective zone/ICE policy across an IP roam
/// or VPN flag transition. [`Self::Unknown`] NEVER triggers a revision bump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZonePolicyDiff {
    ConfirmedUnchanged,
    ConfirmedChanged,
    Unknown,
}

fn classify_roam_policy_diff(
    before: &BeforeZoneSnapshot,
    after_has_zones: bool,
    after: Option<&EffectiveAgentZonePolicy>,
) -> ZonePolicyDiff {
    match (before, after_has_zones, after) {
        (BeforeZoneSnapshot::NoZones, false, _) => ZonePolicyDiff::ConfirmedUnchanged,
        (BeforeZoneSnapshot::NoZones, true, Some(_)) => ZonePolicyDiff::ConfirmedChanged,
        (BeforeZoneSnapshot::Resolved(_), false, _) => ZonePolicyDiff::ConfirmedChanged,
        (BeforeZoneSnapshot::Resolved(b), true, Some(a)) => {
            if b == a {
                ZonePolicyDiff::ConfirmedUnchanged
            } else {
                ZonePolicyDiff::ConfirmedChanged
            }
        }
        (BeforeZoneSnapshot::Unknown, _, _) | (_, true, None) => ZonePolicyDiff::Unknown,
    }
}

fn classify_vpn_policy_diff(
    before: Option<&EffectiveAgentZonePolicy>,
    after: Option<&EffectiveAgentZonePolicy>,
) -> ZonePolicyDiff {
    match (before, after) {
        (Some(b), Some(a)) if b == a => ZonePolicyDiff::ConfirmedUnchanged,
        (Some(_), Some(_)) => ZonePolicyDiff::ConfirmedChanged,
        _ => ZonePolicyDiff::Unknown,
    }
}

/// Inline O(1) monotonic token bucket used per agent WebSocket connection.
#[derive(Clone, Debug)]
struct InlineTokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: std::time::Instant,
}

impl InlineTokenBucket {
    fn new(capacity: f64, refill_per_sec: f64, now: std::time::Instant) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: now,
        }
    }

    fn take(&mut self, now: std::time::Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-agent WS frame token buckets (O(1), stack-resident, zero allocation)
/// protecting high-fanout/write frames against noisy or buggy clients.
#[derive(Clone, Debug)]
struct AgentWsFrameRateLimiter {
    heartbeat: InlineTokenBucket,
    gpu_report: InlineTokenBucket,
    overlay_relay_request: InlineTokenBucket,
    overlay_join: InlineTokenBucket,
    overlay_endpoints: InlineTokenBucket,
    dropped_total: u64,
}

impl AgentWsFrameRateLimiter {
    fn new(now: std::time::Instant) -> Self {
        Self {
            heartbeat: InlineTokenBucket::new(12.0, 2.0, now),
            gpu_report: InlineTokenBucket::new(10.0, 2.0, now),
            overlay_relay_request: InlineTokenBucket::new(20.0, 4.0, now),
            overlay_join: InlineTokenBucket::new(10.0, 1.0, now),
            overlay_endpoints: InlineTokenBucket::new(30.0, 5.0, now),
            dropped_total: 0,
        }
    }

    /// Returns `Ok(())` if allowed, or `Err((msg_kind, total_drops))` if rate-limited.
    fn check(&mut self, msg: &ClientMsg, now: std::time::Instant) -> Result<(), (&'static str, u64)> {
        let (kind, allowed) = match msg {
            ClientMsg::AgentHeartbeat { .. } => ("AgentHeartbeat", self.heartbeat.take(now)),
            ClientMsg::AgentGpuReport { .. } => ("AgentGpuReport", self.gpu_report.take(now)),
            ClientMsg::OverlayRelayRequest { .. } => (
                "OverlayRelayRequest",
                self.overlay_relay_request.take(now),
            ),
            ClientMsg::OverlayJoin { .. } => ("OverlayJoin", self.overlay_join.take(now)),
            ClientMsg::OverlayEndpoints { .. } => {
                ("OverlayEndpoints", self.overlay_endpoints.take(now))
            }
            _ => return Ok(()),
        };
        if allowed {
            Ok(())
        } else {
            self.dropped_total = self.dropped_total.saturating_add(1);
            Err((kind, self.dropped_total))
        }
    }
}

/// Per-connection coalescing slot offloading GPU inventory/report ingestion
/// off the WS read loop so slow DB or alert evaluation never stalls heartbeats,
/// SDP signaling, or exec RPCs.
struct GpuOffloadSlot {
    pending_inventory:
        std::sync::Mutex<Option<meshharbor_remote_control::gpu::GpuInventory>>,
    pending_report: std::sync::Mutex<Option<meshharbor_remote_control::gpu::GpuReport>>,
    notify: tokio::sync::Notify,
    closed: std::sync::atomic::AtomicBool,
}

impl GpuOffloadSlot {
    fn new() -> Self {
        Self {
            pending_inventory: std::sync::Mutex::new(None),
            pending_report: std::sync::Mutex::new(None),
            notify: tokio::sync::Notify::new(),
            closed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn stage_inventory(&self, inventory: meshharbor_remote_control::gpu::GpuInventory) {
        *self
            .pending_inventory
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(inventory);
        self.notify.notify_one();
    }

    fn stage_report(&self, report: meshharbor_remote_control::gpu::GpuReport) {
        *self.pending_report.lock().unwrap_or_else(|e| e.into_inner()) = Some(report);
        self.notify.notify_one();
    }

    fn take_inventory(&self) -> Option<meshharbor_remote_control::gpu::GpuInventory> {
        self.pending_inventory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn take_report(&self) -> Option<meshharbor_remote_control::gpu::GpuReport> {
        self.pending_report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn close(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_one();
    }
}

struct GpuOffloadHandle {
    slot: Arc<GpuOffloadSlot>,
    worker_spawned: bool,
}

impl GpuOffloadHandle {
    fn new() -> Self {
        Self {
            slot: Arc::new(GpuOffloadSlot::new()),
            worker_spawned: false,
        }
    }

    fn ensure_worker(&mut self, state: &FleetState, tenant_id: ObjectId, agent_id: ObjectId) {
        if self.worker_spawned {
            return;
        }
        self.worker_spawned = true;
        let slot = Arc::clone(&self.slot);
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                if let Some(inv) = slot.take_inventory() {
                    st.gpu.handle_inventory(&st, agent_id, inv).await;
                }
                if let Some(rep) = slot.take_report() {
                    st.gpu.handle_report(&st, tenant_id, agent_id, rep).await;
                }
                let has_more = slot
                    .pending_inventory
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                    || slot
                        .pending_report
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_some();
                if has_more {
                    continue;
                }
                if slot.closed.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                slot.notify.notified().await;
            }
        });
    }

    fn enqueue_inventory(
        &mut self,
        state: &FleetState,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        inventory: meshharbor_remote_control::gpu::GpuInventory,
    ) {
        self.slot.stage_inventory(inventory);
        self.ensure_worker(state, tenant_id, agent_id);
    }

    fn enqueue_report(
        &mut self,
        state: &FleetState,
        tenant_id: ObjectId,
        agent_id: ObjectId,
        report: meshharbor_remote_control::gpu::GpuReport,
    ) {
        self.slot.stage_report(report);
        self.ensure_worker(state, tenant_id, agent_id);
    }

    fn close(&self) {
        self.slot.close();
    }
}

/// Snapshot of the non-timestamp fields persisted by `touch_heartbeat`.
/// When unchanged across consecutive heartbeats with settled `name_sync`, the
/// heartbeat is a pure monotonic `last_seen_at` tick and is coalesced into the
/// 15 s `batch_touch_last_seen` `UNNEST` buffer.
#[derive(Clone, PartialEq, Eq)]
struct LastPersistedHeartbeatFields {
    warm_relay: Option<String>,
    companion_version: Option<String>,
    keep_busy: Option<meshharbor_remote_control::models::KeepBusyBrief>,
}

/// Validate an already-loaded `Agent` row against the same revocation,
/// generation, and owner-admission rules as `auth_agent::accepted_agent`
/// without issuing a redundant DB read.
async fn validate_loaded_agent_admission(
    state: &FleetState,
    row: &Agent,
    presented_generation: u32,
) -> Result<(), meshharbor_core::ApiError> {
    if let Some(reason) = crate::auth_agent::refusal_reason(row) {
        return Err(meshharbor_core::ApiError::Unauthorized(reason.to_string()));
    }
    if let Some(reason) = crate::auth_agent::generation_refusal(
        presented_generation,
        row.token_gen,
        state.settings.rc.token_generation_check,
    ) {
        return Err(meshharbor_core::ApiError::Unauthorized(reason.to_string()));
    }
    meshharbor_core::admission::authorize_user_id(&state.core, row.owner_user_id, None).await
}

/// Probe authoritative admission on an instant `revocation_tx` event.
/// Returns `true` ONLY on an authoritative revocation (`Unauthorized`,
/// `Forbidden`, `NotFound`, or invalid approval policy); transient DB errors
/// or timeouts fail open and return `false`.
async fn probe_agent_revocation_on_event(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    conn_id: &str,
    presented_generation: u32,
) -> bool {
    let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let facts = state
            .agents
            .find_admission_facts_in_tenant(tenant_id, agent_id)
            .await
            .map_err(|e| match e {
                meshharbor_services::dao::base::DaoError::NotFound => {
                    meshharbor_core::ApiError::Unauthorized("no such device".into())
                }
                other => meshharbor_core::ApiError::Internal(format!("agent lookup: {other}")),
            })?;
        if let Some(reason) =
            crate::auth_agent::refusal_reason_parts(facts.deleted_at.is_some(), facts.status)
        {
            return Err(meshharbor_core::ApiError::Unauthorized(reason.to_string()));
        }
        if let Some(reason) = crate::auth_agent::generation_refusal(
            presented_generation,
            facts.token_gen,
            state.settings.rc.token_generation_check,
        ) {
            return Err(meshharbor_core::ApiError::Unauthorized(reason.to_string()));
        }
        // Keep tracked owner current if reassigned.
        if let Some(mut slot) = state.live_agent_admissions.get_mut(&agent_id)
            && slot.conn_id == conn_id
        {
            slot.owner_user_id = facts.owner_user_id;
        }
        if state.settings.auth.account_approval.enabled {
            meshharbor_core::admission::authorize_user_id_watchdog(
                &state.core,
                facts.owner_user_id,
                None,
            )
            .await?;
        }
        Ok::<(), meshharbor_core::ApiError>(())
    })
    .await;

    if meshharbor_core::admission::is_authoritative_revocation(
        &state.settings.auth.account_approval,
        &result,
    ) {
        return true;
    }
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            warn!(%agent_id, %e, "agent revocation event probe hit transient error; retaining active socket");
        }
        Err(_) => {
            warn!(%agent_id, "agent revocation event probe timed out; retaining active socket");
        }
    }
    false
}

/// Authority is stricter than the legacy management token-generation switch:
/// a signed old credential must never be stamped as the current generation.
fn authority_identity_current(
    presented_generation: u32,
    row_generation: u32,
    expected_owner: ObjectId,
    current_owner: ObjectId,
) -> bool {
    presented_generation == row_generation && expected_owner == current_owner
}

#[allow(clippy::too_many_arguments)]
async fn observe_business_connection(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    owner_user_id: ObjectId,
    presented_generation: u32,
    loaded_agent: Option<Agent>,
    origin: &ConnectionOrigin,
    connection_id: &str,
) -> Option<AuthenticatedDevice> {
    // Reuse the connect handshake's already-loaded `Agent` row when available
    // (0 redundant `agents` SELECTs), falling back to `accepted_agent` only
    // when invoked without a pre-loaded row.
    let current = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let row = match loaded_agent {
            Some(row) => {
                validate_loaded_agent_admission(state, &row, presented_generation).await?;
                row
            }
            None => {
                let (_, _, row) = crate::auth_agent::accepted_agent(
                    state,
                    &agent_id.to_hex(),
                    &tenant_id.to_hex(),
                    Some(presented_generation),
                )
                .await?;
                row
            }
        };
        if !authority_identity_current(
            presented_generation,
            row.token_gen,
            owner_user_id,
            row.owner_user_id,
        ) {
            return Err(meshharbor_core::ApiError::Unauthorized(
                "Current device identity required for business evidence".into(),
            ));
        }
        AuthenticatedDevice::from_agent(&row)
    })
    .await;
    let device = match current {
        Ok(Ok(device)) => device,
        _ => {
            warn!(%agent_id, "business identity unavailable; retaining management socket without authority");
            return None;
        }
    };
    if !matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            meshharbor_core::business_authority::record_connection_observation(
                &state.core,
                &device,
                origin,
                connection_id,
            ),
        )
        .await,
        Ok(Ok(_))
    ) {
        // Never log source addresses, headers or private record contents.
        warn!(%agent_id, "business observation unavailable; no business authority inferred");
    }
    Some(device)
}

/// Handle a socket that authenticated as an agent.
///
/// Lifecycle: verify + look up agent, expect `rc:agent.hello`, register with
/// the Hub, then relay `rc:*` traffic in both directions until the socket closes.
// These independently authenticated claims and connection observations are
// supplied by the existing WS route; retain that interface for this lint fix.
#[allow(clippy::too_many_arguments)]
pub async fn handle_agent_socket(
    state: FleetState,
    socket: WebSocket,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
    // PR-1 rehome — the affinity key this agent dialed with (None =
    // pre-S6 agent build); direction input when THIS agent originates
    // tunnel opens toward a foreign-homed target.
    dialed_tid: Option<String>,
    connection_origin: ConnectionOrigin,
    via_management_entry: Option<ObjectId>,
    presented_generation: u32,
) {
    handle_agent_socket_with_agent(
        state,
        socket,
        agent_id,
        tenant_id,
        owner_user_id,
        dialed_tid,
        connection_origin,
        via_management_entry,
        presented_generation,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_agent_socket_with_agent(
    state: FleetState,
    socket: WebSocket,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    owner_user_id: ObjectId,
    dialed_tid: Option<String>,
    connection_origin: ConnectionOrigin,
    via_management_entry: Option<ObjectId>,
    presented_generation: u32,
    initial_agent: Option<Agent>,
) {
    info!(%agent_id, %tenant_id, "remote-control agent WS connected");
    // Subscribe to the control-plane revocation bus BEFORE reading hello so
    // any revocation racing with handshake is never missed.
    let mut rev_rx = state.core.control_cache.revocation_tx.subscribe();
    let conn_established_ms = meshharbor_id::now_ms_truncated().timestamp_millis();

    let mut split_socket = GuardedSplitSocket::new(socket);

    // Wait for the agent's hello message — it announces OS + capabilities.
    let hello = match read_next_rc(split_socket.rx_mut()).await {
        Some(ClientMsg::AgentHello {
            machine_name,
            os,
            arch,
            arch_emulated,
            agent_version,
            displays,
            caps,
            advertised_routes,
            supports_relay_regions,
            ssh_host_pubkey,
            peer_auth_key,
            // FR-130 — the sessions the device kept through the loss of its
            // last control socket, which this hello claims back.
            kept_sessions,
        }) => (
            machine_name,
            os,
            (arch, arch_emulated),
            agent_version,
            displays,
            caps,
            advertised_routes,
            supports_relay_regions,
            (ssh_host_pubkey, peer_auth_key, kept_sessions),
        ),
        other => {
            warn!(?other, "agent opened WS without rc:agent.hello — closing");
            return;
        }
    };
    let (
        machine_name,
        os,
        (arch, arch_emulated),
        agent_version,
        displays,
        caps,
        advertised_routes,
        supports_relay_regions,
        (ssh_host_pubkey, peer_auth_key, kept_sessions),
    ) = hello;
    // FR-100 P1a — likewise a device key: stored only in its one canonical
    // shape, so a browser's first pin never starts from a key no browser can
    // import. A hint either way (the browser pins what signed), so this
    // checks a device's bug, not an attacker.
    let peer_auth_key = if peer_auth_key.is_empty()
        || meshharbor_remote_control::signaling::peer_auth_key_is_well_formed(&peer_auth_key)
    {
        peer_auth_key
    } else {
        warn!(
            %agent_id,
            len = peer_auth_key.len(),
            "agent hello carried a malformed device key — storing none"
        );
        String::new()
    };

    // This connection's id: the key every module's per-connection state is
    // held under (`AgentCtx::conn_id`, below), and (#2552) what the row names
    // as the connection that wrote its hello, so this connection's teardown
    // writes `Offline` only while no newer hello has replaced it.
    let conn_id = uuid::Uuid::new_v4().to_string();
    // Load the live agent row ONCE per connect (reusing the pre-upgrade row
    // passed from `ws_upgrade_agent`) and pass `&Agent` through every connect
    // helper instead of issuing 9+ redundant SELECTs.
    let prev_agent = match initial_agent {
        Some(row) if row.deleted_at.is_none() => Some(row),
        Some(_) => None,
        None => state
            .agents
            .find_live_in_tenant(tenant_id, agent_id)
            .await
            .ok(),
    };
    let business_observation = meshharbor_core::business_authority::ObservationTask::spawn({
        let (state, origin, conn_id, obs_agent) = (
            state.clone(),
            connection_origin.clone(),
            conn_id.clone(),
            prev_agent.clone(),
        );
        async move {
            let device = observe_business_connection(
                &state,
                tenant_id,
                agent_id,
                owner_user_id,
                presented_generation,
                obs_agent,
                &origin,
                &conn_id,
            )
            .await;
            // MeshHarbor #21 relay locality: the hub hands this agent (and its
            // controllers) only ICE servers in the zone this connection was
            // observed in. No evidence, no zone: the hub then hands out none.
            let zone = device.as_ref().and_then(|d| {
                meshharbor_core::business_authority::connection_zone(&state.core, d, &conn_id)
            });
            state
                .rc_hub
                .set_agent_business_zone(agent_id, &conn_id, zone);
            device
        }
    });

    let net_dao = meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db);
    let prev_persisted_ip = prev_agent.as_ref().and_then(|r| r.public_ip.clone());
    let prev_default_route_vpn = prev_agent
        .as_ref()
        .is_some_and(|r| r.capabilities.default_route_vpn);
    // Capture effective zone + ICE authorization BEFORE mutating hello, live IP,
    // persisted public IP, or clean-zone history so IP/VPN churn that leaves
    // effective zone & ICE policy unchanged does not bump `zone_revision`.
    let before_zone_snapshot = match net_dao.find_for_tenant(tenant_id).await {
        Ok(Some(net)) if !net.zones.is_empty() => {
            match (
                prev_agent.as_ref(),
                state.agents.list_relay_approved(tenant_id).await.ok(),
            ) {
                (Some(agent), Some(relays)) => BeforeZoneSnapshot::Resolved(
                    effective_agent_zone_policy(&state, &net, agent, &relays),
                ),
                _ => BeforeZoneSnapshot::Unknown,
            }
        }
        Ok(_) => BeforeZoneSnapshot::NoZones,
        Err(_) => BeforeZoneSnapshot::Unknown,
    };

    // Persist: mark online, update hello fields on the PostgreSQL row. Best-effort —
    // signaling still works if the database lags.
    if let Err(e) = state
        .agents
        .update_hello(
            agent_id,
            &agent_version,
            &displays,
            &caps,
            &advertised_routes,
            &ssh_host_pubkey,
            &peer_auth_key,
            &arch,
            arch_emulated,
            &conn_id,
        )
        .await
    {
        warn!(%agent_id, %e, "agent update_hello failed");
    }
    state.rc_hub.set_agent_live_public_ip(
        agent_id,
        &conn_id,
        connection_origin.observed_public_ip(),
    );
    let mut current_agent = prev_agent;
    if let Some(ref mut a) = current_agent {
        a.agent_version = agent_version.clone();
        a.displays = displays.clone();
        a.capabilities = (*caps).clone();
        a.advertised_routes = advertised_routes.clone();
        a.ssh_host_pubkey = ssh_host_pubkey.clone();
        a.peer_auth_key = peer_auth_key.clone();
        a.status = AgentStatus::Online;
        if !arch.is_empty() {
            a.arch = Some(arch.clone());
            a.arch_emulated = arch_emulated;
        }
    }
    let mut roamed_public_ip = prev_default_route_vpn != caps.default_route_vpn;
    if let Some(pub_ip) = connection_origin.observed_public_ip() {
        let next_ip_str = pub_ip.to_string();
        if let Err(e) = state.agents.update_public_ip(agent_id, &next_ip_str).await {
            warn!(%agent_id, %e, "agent update_public_ip failed");
        }
        if let Some(ref mut a) = current_agent {
            a.public_ip = Some(next_ip_str.clone());
        }
        if prev_persisted_ip.as_deref() != Some(next_ip_str.as_str()) {
            roamed_public_ip = true;
        }
    }
    state
        .core
        .control_cache
        .invalidate_agent_row(tenant_id, agent_id);
    // FR-138 — record clean non-VPN zone history before evaluating connect policies so a
    // subsequent VPN toggle (step d) immediately has the verified zone to hold.
    maybe_record_clean_zone_for_tenant(&state, tenant_id, agent_id, current_agent.as_mut()).await;
    if roamed_public_ip {
        let mut diff = ZonePolicyDiff::ConfirmedUnchanged;
        for _ in 0..5 {
            let Ok(net1) = net_dao.find_for_tenant(tenant_id).await else {
                diff = ZonePolicyDiff::Unknown;
                break;
            };
            let has_zones = net1.as_ref().is_some_and(|n| !n.zones.is_empty());
            let relays = if has_zones {
                state.agents.list_relay_approved(tenant_id).await.ok()
            } else {
                Some(Vec::new())
            };
            let Ok(net2) = net_dao.find_for_tenant(tenant_id).await else {
                diff = ZonePolicyDiff::Unknown;
                break;
            };
            let consistent = net1.as_ref().map(|n| n.zone_revision)
                == net2.as_ref().map(|n| n.zone_revision)
                && net1.is_some() == net2.is_some();
            if !consistent {
                continue;
            }
            let after_policy = match (net1.as_ref().filter(|n| !n.zones.is_empty()), current_agent.as_ref(), relays.as_ref()) {
                (Some(net), Some(agent), Some(relays)) => {
                    Some(effective_agent_zone_policy(&state, net, agent, relays))
                }
                _ => None,
            };
            diff = classify_roam_policy_diff(
                &before_zone_snapshot,
                has_zones,
                after_policy.as_ref(),
            );
            break;
        }
        match diff {
            ZonePolicyDiff::ConfirmedChanged => {
                let _ = net_dao.bump_zone_revision(tenant_id).await;
            }
            ZonePolicyDiff::ConfirmedUnchanged => {}
            ZonePolicyDiff::Unknown => {
                warn!(
                    %tenant_id, %agent_id,
                    "roamed_public_ip: transient DB error reading zone policy; skipping zone_revision bump"
                );
            }
        }
    }

    // Register with the Hub and start pumping server → socket.
    //
    // rc.53: register_agent now returns `(tx, cancel, rx)`:
    //   * `tx` is captured for the eventual `unregister_agent` call so
    //     a displaced-handler late unregister doesn't evict a newer
    //     connection's entry (critique #4 race fix).
    //   * `cancel` is an `Arc<Notify>` the read-loop `select!`s on,
    //     so a displacement triggers an immediate read-loop exit
    //     instead of waiting up to one 25 s keepalive interval.
    //   * `rx` feeds the pump task as before.
    let max_sessions = caps.max_simultaneous_sessions.max(1);
    // P6 — an arbiter-capable agent serializes + fences concurrent input
    // itself; the hub then skips the P3 single-INPUT-holder downgrade.
    let input_arbiter = caps.input.iter().any(|c| c == "arbiter");
    let supports_silent_monitor = caps.input.iter().any(|c| c == "silent-monitor");
    // Fleet RPC — distilled here so the Hub can refuse a pre-feature agent
    // with 412 instead of pushing a frame it drops in its unknown-tag branch,
    // which would leave the caller waiting out its whole deadline.
    let supports_exec = caps.has_rpc(RpcCap::Exec);
    // MeshHarbor SSH — same distillation, same reason: a grant pushed to a build
    // without the `ssh-server` feature is recorded by nobody, and the caller
    // then dials a port that authenticates them against an empty table.
    let supports_ssh = caps.has_rpc(RpcCap::Ssh);
    // FR-83 — this connection answers grants, so the server may hold the
    // caller for the answer. Equality-matched through `has_rpc`: `ssh` is a
    // prefix of it, and every pre-FR-83 agent advertises `ssh`.
    let acks_ssh_grants = caps.has_rpc(RpcCap::SshGrantAck);
    // FR-85 P3 — whether the agent serves remote recording (it advertises
    // `remote` only while its owner's gate is on), and P3c-2, whether it has
    // a recorder at all (`available`). Equality-matched: `remote` is a
    // prefix of `remote-audio`.
    let records = crate::hub::RecordSupport::from_caps(&caps);
    // FR-92 — it parses the org's keep-busy policy. Equality, never a prefix.
    let supports_keep_busy = advertises_keep_busy(&caps);
    // FR-130 — the window this connection is announced, if any: read before
    // the registration, which holds a place for each session the hello claims
    // back only under one. With the window at 0, or no `rc-resume`, nothing
    // is read.
    let resume =
        crate::resume_scope::resume_hello(&state, tenant_id, agent_id, &caps, kept_sessions).await;
    let resume_window = resume.window;
    let crate::hub::Registration {
        tx: registered_tx,
        cancel,
        rx,
        claims: resume_claims,
        refused: refused_claims,
        reaped: reaped_at_registration,
        registered_at,
    } = state.rc_hub.register_agent_resuming(
        agent_id,
        tenant_id,
        owner_user_id,
        os,
        max_sessions,
        input_arbiter,
        supports_exec,
        resume,
    );
    // FR-130 — the window goes out before anything answers a claim, and a
    // claim refused at once (no window, or past the device's capacity) is
    // answered now.
    if let Some(secs) = resume_window {
        let _ = registered_tx.try_send(ServerMsg::AgentResumeWindow { secs });
        info!(%agent_id, secs, claims = resume_claims.len(), "rc resume window announced");
    }
    for session_id in &refused_claims {
        let _ = registered_tx.try_send(ServerMsg::Terminate {
            session_id: *session_id,
            reason: meshharbor_remote_control::models::EndReason::AgentDisconnect,
            limit: None,
        });
    }
    if !refused_claims.is_empty() {
        info!(%agent_id, refused = refused_claims.len(), "rc session claims refused at the hello");
    }
    state.rc_hub.set_agent_ssh_support(agent_id, supports_ssh);
    state.local_agent_conns.insert(agent_id, conn_id.clone());
    let revoke_notify = Arc::new(tokio::sync::Notify::new());
    state.live_agent_admissions.insert(
        agent_id,
        crate::LiveAgentAdmission {
            invite_cleanup_retry: caps.has_rpc(RpcCap::InviteCleanupRetry),
            conn_id: conn_id.clone(),
            tenant_id,
            owner_user_id,
            presented_generation,
            revoke: Arc::clone(&revoke_notify),
        },
    );
    // FR-94 — equality-matched: `exec` is its prefix (see the word's doc).
    state
        .rc_hub
        .set_agent_exec_system_support(agent_id, caps.has_rpc(RpcCap::ExecSystem));
    // FR-105 — equality-matched too: `ssh` is its prefix.
    state
        .rc_hub
        .set_agent_ssh_system_support(agent_id, caps.has_rpc(RpcCap::SshSystem));
    // FR-97 P5a — whether a command may name `run_as: console_user` to this
    // connection. Per connection: an older agent would ignore the field.
    state
        .rc_hub
        .set_agent_console_user_support(agent_id, caps.has_rpc(RpcCap::ConsoleUser));
    state
        .rc_hub
        .set_agent_ssh_grant_ack(agent_id, acks_ssh_grants);
    state.rc_hub.set_agent_record_support(agent_id, records);
    // FR-99 — whether the agent serves privacy mode (`privacy-mode`, only
    // while its owner allows it) or could (`privacy-available`).
    // Equality-matched through `has_rpc`.
    state
        .rc_hub
        .set_agent_privacy_support(agent_id, crate::hub::PrivacySupport::from_caps(&caps));
    // FR-101 P2 — whether its prompt names the features a policy says to ask
    // about. Equality-matched through `has_rpc`.
    state
        .rc_hub
        .set_agent_asks_features(agent_id, caps.has_rpc(RpcCap::SessionPolicy));
    // FR-101 P2b — and the device owner's own floor, so the hub can name it.
    state
        .rc_hub
        .set_agent_device_session_policy(agent_id, caps.session_policy);
    // FR-101 P4b-2 — whether it keeps an idle limit, so the viewer is told
    // one only where the device enforces it. Equality-matched.
    state
        .rc_hub
        .set_agent_enforces_idle(agent_id, caps.has_rpc(RpcCap::IdleTimeout));
    // FR-99 P3b — whether it honours a lock ask, so the ask is sent only
    // where the device can take it. Equality-matched.
    state
        .rc_hub
        .set_agent_honours_lock_on_end(agent_id, caps.has_rpc(RpcCap::LockOnEnd));
    state
        .rc_hub
        .set_agent_keep_busy_support(agent_id, supports_keep_busy);
    let supports_ssh_resume = caps.has_rpc(RpcCap::SshResume);
    let supports_rc_continue = caps.has_rpc(RpcCap::RcContinue);
    state
        .rc_hub
        .set_agent_fr141_support(agent_id, supports_ssh_resume, supports_rc_continue);
    state
        .rc_hub
        .set_agent_silent_monitor(agent_id, supports_silent_monitor);
    state
        .rc_hub
        .set_agent_relay_control_support(agent_id, caps.has_rpc(RpcCap::RelayControl));
    state
        .rc_hub
        .set_agent_relay_regions_support(agent_id, supports_relay_regions);
    state
        .rc_hub
        .set_agent_relay_server_support(agent_id, caps.has_rpc(RpcCap::RelayServer));
    state
        .rc_hub
        .set_agent_org_relay_derp_support(agent_id, caps.has_rpc(RpcCap::OrgRelayDerp));
    state
        .rc_hub
        .set_agent_management_path_support(agent_id, crate::management_path::advertises(&caps));
    state
        .rc_hub
        .set_agent_via_management_entry(agent_id, via_management_entry);
    state.rc_hub.set_agent_management_entry_support(
        agent_id,
        crate::management_path::advertises_entry(&caps),
    );
    state
        .rc_hub
        .set_agent_management_entry_port(agent_id, caps.management_entry_port);
    state
        .rc_hub
        .set_agent_default_route_vpn(agent_id, caps.default_route_vpn);
    let terminal_lane = state
        .rc_hub
        .agent_terminal_relay_lane(agent_id, Some(&registered_tx));
    let mut pump = AbortPumpOnDrop::new(tokio::spawn(pump_agent_server_messages(
        rx,
        terminal_lane,
        split_socket.tx_clone(),
    )));

    debug!(%agent_id, %machine_name, "agent registered in Hub");

    // Multi-region relay PoPs: seed the Hub's live relay_home from the row
    // (probing refreshes it within seconds when enabled), and push the probe
    // targets — ONLY to an agent that advertised the capability (its ServerMsg
    // deserializer would error on the unknown variant otherwise) and only
    // when regions are actually configured+enabled.
    let mut device_name = machine_name.clone();
    // Remote config — read off the row we are already fetching, pushed below.
    let mut desired_config = None;
    // FR-40 — a standing rotation order with no answer yet is re-ordered on
    // connect (the offline case, through the same path as the online one).
    // ⚠️ NOT an order delivered seconds ago: the device that just rotated
    // reconnects before its `rotated` report is written, and re-pushing the
    // same order there made it refuse a duplicate and overwrite its own
    // success (P1b, first field run) — see `overlay_key::should_redeliver`.
    // ⚠️ And never an order the device has ALREADY executed: its join under
    // another key is the proof (P1d, third cycle — a lost report plus two
    // reconnects turned one click into three rotations).
    let mut pending_key_rotation: Option<String> = None;
    // Reuse the connect handshake's already-loaded `Agent` row (`current_agent`)
    // instead of re-reading from PostgreSQL.
    if let Some(row) = current_agent.as_ref() {
        if let Some(req) = row.key_rotation.as_ref()
            && !meshharbor_remote_control::models::order_is_satisfied(
                req,
                row.overlay_identity.as_ref(),
            )
            && meshharbor_remote_control::models::should_redeliver(
                req,
                row.key_rotation_report.as_ref(),
                meshharbor_id::now_ms_truncated(),
            )
        {
            pending_key_rotation = Some(req.request_id.clone());
        }
        // Prefs = the persisted probe table ordered by RTT (nearest first) —
        // the load-aware fallback ladder until a fresh report replaces it.
        let prefs = prefs_from_rtt(row.relay_rtt.as_deref().unwrap_or(&[]));
        state
            .rc_hub
            .set_agent_relay_home(agent_id, row.relay_home.clone(), prefs);
        // The row name wins over the hello machine_name — admins rename devices.
        device_name = row.name.clone();
        if !row.desired_config.is_empty() {
            desired_config = Some(row.desired_config.clone());
        }
    }
    // Durable name reconciliation is independent of remote feature config.
    // A missing ACK is never inferred from the hello's display text.
    if let Ok(Some(row)) = state
        .agents
        .name_connected(tenant_id, agent_id, &conn_id)
        .await
    {
        crate::name_sync::reconcile(&state, tenant_id, agent_id).await;
        crate::name_sync::broadcast(&state, &row).await;
        current_agent = Some(row);
    }
    // P4 — announce the online transition (`agents.last_presence` ledger
    // CAS: a reconnect that was already broadcast as online stays silent).
    crate::presence::note_transition(
        &state,
        tenant_id,
        agent_id,
        &device_name,
        crate::presence::ONLINE,
    )
    .await;
    // Linearizable double-checked `(net1 -> fresh_agent + approved_relays -> net2)`
    // snapshot AFTER Hub registration and the name/presence awaits, fenced before
    // publishing so stale agent facts can never acquire a newer `zone_revision`
    // and cold-starting routers receive composite-revisioned `backbone_endpoints`.
    let peer_relay_serve = match load_consistent_connect_zone_and_relay_state(
        &state,
        tenant_id,
        agent_id,
        current_agent.as_ref(),
    )
    .await
    {
        ConnectZoneSnapshot::Consistent {
            zone_revision,
            has_net,
            ice_policy,
            peer_relay_serve,
            management_path,
            entry_key,
        } => {
            let net_dao =
                meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db);
            let still_current = match net_dao.find_for_tenant(tenant_id).await {
                Ok(None) => !has_net,
                Ok(Some(cur)) => {
                    cur.zone_revision <= zone_revision && (has_net || cur.zones.is_empty())
                }
                Err(_) => false,
            };
            if still_current {
                state
                    .rc_hub
                    .set_agent_zone_ice_policy(agent_id, ice_policy.clone());
                // FR-128 — how this device may reach the centre, on every connect (so a switch
                // turned off, or a zone that stopped being strict, reaches a device that
                // persisted the old path), and a gateway's attestation key. Cap-gated.
                if crate::management_path::advertises(&caps) {
                    let (direct, entries) = management_path;
                    info!(%agent_id, direct, entries = entries.len(), "management path pushed");
                    let _ = registered_tx.try_send(ServerMsg::ManagementPath { direct, entries });
                }
                if let Some(key) = entry_key
                    && (caps.management_entry_port.is_some()
                        || crate::management_path::advertises_entry(&caps))
                {
                    info!(%agent_id, "management entry: attestation key delivered");
                    let _ = registered_tx.try_send(ServerMsg::ManagementEntryKey { key });
                } else if caps.management_entry_port.is_some()
                    && crate::management_path::advertises_entry(&caps)
                {
                    info!(%agent_id, "management entry: no longer a gateway; revoking listener");
                    let _ = registered_tx.try_send(ServerMsg::ManagementEntryKey {
                        key: meshharbor_remote_control::management_entry::EntryKey(String::new()),
                    });
                }
                if roamed_public_ip && has_net {
                    let countries_vec: Vec<String> =
                        ice_policy.allowed_countries.iter().cloned().collect();
                    crate::ctrl::publish_rc_ctrl(
                        &state,
                        "zone_policy",
                        serde_json::json!({
                            "tenant_id": tenant_id.to_hex(),
                            "agent_id": agent_id.to_hex(),
                            "policy_revision": ice_policy.policy_revision,
                            "strict": ice_policy.strict,
                            "allowed_countries": countries_vec,
                            "zone": ice_policy.zone_json().0,
                            "zones": ice_policy.zone_json().1,
                        }),
                    )
                    .await;
                }
                Some(peer_relay_serve)
            } else {
                state.rc_hub.set_agent_zone_ice_policy(
                    agent_id,
                    crate::hub::AgentZoneIcePolicy {
                        policy_revision: 0,
                        strict: true,
                        ..Default::default()
                    },
                );
                None
            }
        }
        ConnectZoneSnapshot::Superseded | ConnectZoneSnapshot::Failed => {
            state.rc_hub.set_agent_zone_ice_policy(
                agent_id,
                crate::hub::AgentZoneIcePolicy {
                    policy_revision: 0,
                    strict: true,
                    ..Default::default()
                },
            );
            None
        }
    };
    if supports_relay_regions && let Some((mut regions, rev)) = relay_regions_wire(&state.turn_map)
    {
        let eff = state.rc_hub.agent_zone_ice_policy(agent_id);
        let strict = eff.as_ref().is_some_and(|p| p.strict);
        if let Some(ref p) = eff
            && p.strict
        {
            regions.retain(|r| {
                let stun_url = format!("stun:{}", r.stun);
                state
                    .rc_hub
                    .url_matches_allowed_countries(&stun_url, &p.allowed_countries)
            });
        }
        if !regions.is_empty() || strict {
            let _ = registered_tx.try_send(ServerMsg::RelayRegions {
                regions,
                rev,
                policy_revision: eff.map(|p| p.policy_revision),
            });
        }
    }
    if caps.has_rpc(RpcCap::RelayControl)
        && let Some((serve, rev, backbone_endpoints)) = peer_relay_serve
    {
        let _ = registered_tx.try_send(ServerMsg::PeerRelayServe {
            serve,
            revision: Some(rev),
            backbone_endpoints,
        });
    }

    // Remote config (docs/remote-config.md) — RECONCILE-ON-CONNECT is the only
    // delivery path, deliberately: a device that was offline for a week and one
    // that was online when an admin hit save converge through the same code,
    // so the offline case is exercised on every connect rather than only when
    // nobody is watching.
    if let Some(desired) = desired_config {
        if caps.has_rpc(RpcCap::Config) {
            let _ = registered_tx.try_send(ServerMsg::ConfigPush {
                revision: desired.revision,
                desired,
            });
        } else {
            // Unlike `Goodbye`/`UpdateNow`, this one must not be sent blind.
            // A pre-feature agent drops the unknown tag in its `debug!` branch
            // and the admin is left looking at a pending change that quietly
            // evaporated — so say so here instead.
            info!(
                %agent_id, %device_name, revision = desired.revision,
                "desired config not pushed — this device's agent predates \
                 rc:agent.config; update it or apply the config locally"
            );
        }
    }

    // Load tenant settings ONCE when either keep-busy or FR-141 SSH revoke
    // needs them on connect.
    let connect_tenant = if supports_keep_busy || supports_ssh_resume {
        match state.tenants.find_by_id(tenant_id).await {
            Ok(t) => Some(t),
            Err(e) => {
                warn!(%agent_id, %e, "connect policy: tenant read failed");
                None
            }
        }
    } else {
        None
    };

    // FR-92 — the org's keep-busy policy, on EVERY connect and BOTH ways: a
    // re-allow made while the device was offline must clear the deny it
    // persisted. Cap-gated (equality) — a pre-FR-92 agent cannot parse it.
    if supports_keep_busy {
        push_keep_busy_policy_on_connect(
            &state,
            tenant_id,
            agent_id,
            connect_tenant.as_ref(),
            &registered_tx,
        )
        .await;
    }

    // FR-141 — reconcile-on-connect for persistent SSH PTY revocation: if the
    // org kill-switch or this device's SSH policy was turned off while the
    // agent was offline, revoke any surviving persistent SSH sessions now.
    if supports_ssh_resume {
        push_ssh_revoke_on_connect_if_disabled(
            &state,
            tenant_id,
            agent_id,
            connect_tenant.as_ref(),
            current_agent.as_ref(),
            &registered_tx,
        )
        .await;
    }

    // FR-139 — grant a standing 30 s GPU telemetry lease on connect when this
    // agent is marked as a GPU server and advertises `RpcCap::Gpu`.
    if caps.has_rpc(RpcCap::Gpu) {
        let is_gpu_server = current_agent.as_ref().is_some_and(|a| a.gpu_server);
        state
            .gpu
            .on_agent_connected(&state.rc_hub, agent_id, is_gpu_server, true);
    }

    // FR-40 — reconcile-on-connect for a rotation order the device has not
    // answered. Cap-gated for the same reason as the config push: a
    // pre-feature agent would drop the frame silently while the dashboard
    // showed a rotation in flight — and this one is a security action.
    if let Some(request_id) = pending_key_rotation {
        if caps.has_rpc(RpcCap::KeyRotate) {
            if registered_tx
                .try_send(ServerMsg::KeyRotate {
                    request_id: request_id.clone(),
                })
                .is_ok()
            {
                info!(%agent_id, %device_name, %request_id, "overlay-key rotation order delivered on connect");
                if let Err(e) = state
                    .agents
                    .mark_key_rotation_delivered(tenant_id, agent_id, &request_id)
                    .await
                {
                    warn!(%agent_id, %e, "key_rotation delivered_at write failed");
                }
            }
        } else {
            info!(
                %agent_id, %device_name, %request_id,
                "overlay-key rotation not ordered — this device's agent predates \
                 rc:agent.key_rotate; update it first"
            );
        }
    }

    // Phase A-1 — mirror the registration into the cross-pod presence
    // directory. The owner token is per-REGISTRATION (fresh conn_id), so a
    // same-pod reconnect's late teardown can't release the new socket's
    // claim. Best-effort: Redis down ⇒ pod-local behavior only.
    let agent_hex = agent_id.to_hex();
    let presence_token = state.redis_pubsub.as_ref().map(|r| {
        r.agent_owner_token(&conn_id, meshharbor_id::now_ms_truncated().timestamp_millis())
    });
    if let (Some(redis), Some(token)) = (&state.redis_pubsub, &presence_token) {
        if let Err(e) = redis.agent_presence_set(&agent_hex, token).await {
            warn!(%agent_id, %e, "agent presence SET failed (register)");
        }
        // Registered-token registry for the SIGTERM sweep (newest wins —
        // a displacing registration overwrites the displaced one's entry).
        state.agent_presence_tokens.insert(agent_id, token.clone());
    }

    // FR-69 P5c — what the other modules' arms need about this connection,
    // built once. `conn_id` is per CONNECTION (a displacing connection for
    // the same agent gets its own), which is the key a module uses for the
    // state it creates on `hello` and releases on `closing`: the tunnel
    // originator with its sessions and transports, the probe-persist
    // throttle. The lifecycles run in HOOK_ORDER.
    let actx = meshharbor_core::AgentCtx {
        conn_id: conn_id.clone(),
        agent_id,
        tenant_id,
        owner_user_id,
        agent_version: agent_version.clone(),
        os,
        dialed_tid,
        conn_established_ms,
        tx: registered_tx.clone(),
        resume: meshharbor_core::AgentResume {
            window_secs: resume_window.unwrap_or(0),
            claims: resume_claims,
            registered_at: resume_window.map(|_| registered_at),
            reaped: reaped_at_registration,
        },
    };
    let lifecycles = state.agent_socket.lifecycles();
    for (_, lc) in &lifecycles {
        lc.hello(&actx).await;
    }
    // FR-130 — every claim is answered before the read loop starts, so the
    // device's next frames meet its sessions decided. The module that owns
    // remote sessions answers them in its `hello`; what is left (it is not
    // mounted, or failed part way) is refused here.
    let unanswered = state
        .rc_hub
        .refuse_unanswered_claims(agent_id, &registered_tx);
    if !unanswered.is_empty() {
        warn!(%agent_id, unanswered = unanswered.len(), "rc session claims no module answered — refused");
    }

    // Build a ctx once — it's Copy-able across messages for this connection.
    let ctx = DispatchCtx {
        role: Role::Agent,
        user_id: None,
        agent_id: Some(agent_id),
        controller_name: None,
        controller_tx: None,
        // Unused for agent-role dispatch (only a controller's SessionRequest
        // consumes these); harmless defaults.
        consent_mode: ConsentMode::Prompt,
        override_reason: None,
        input_mode: None,
        tenant_name: None,
        may_record: false,
        rc_overlay: false,
        session_policy: crate::hub::OrgPolicy::Unavailable,
        max_duration: None,
        idle_secs: None,
        lock_on_end: None,
        org_session_cap: None,
        slot: None,
        share_files_account: None,
        continues: None,
        silent_monitor: false,
        superadmin_override: false,
    };

    // Phase A-1 — server-side receive-liveness, symmetric to the agent's
    // rc.293 deadline: reconnect/reap must key on frames RECEIVED, because
    // a TLS-inspecting middlebox keeps the TCP leg alive (ACKing) long
    // after the peer is gone, and the server never pings (deliberately:
    // a ping arm would need the pump's shared sink mutex, which can be
    // held while blocked on that same half-open peer — wedging the read
    // loop in exactly the failure mode being detected). The agent's own
    // 25 s pings + 30 s heartbeats mean a healthy inbound leg is never
    // silent for 90 s. Breaking the loop runs the normal teardown below —
    // the read loop IS the reaper; no registry, no sweeper task.
    let rx_deadline = std::time::Duration::from_secs(state.settings.rc.ws_rx_deadline_secs.max(2));
    let mut liveness = tokio::time::interval(std::time::Duration::from_secs(
        state.settings.rc.ws_liveness_tick_secs.max(1),
    ));
    liveness.tick().await; // arm; first tick fires immediately
    let mut last_rx = std::time::Instant::now();

    // Instant (<10 ms) revocation listener over `core.control_cache.revocation_tx`
    // backed by the single process-wide 5 s batched reconciler (`revoke_notify`).
    // Zero per-socket periodic DB polling; fail-open on transient DB errors
    // while authoritative revocations disconnect immediately.
    let admission_watchdog = async {
        use meshharbor_core::control_cache::RevocationEvent;
        loop {
            tokio::select! {
                _ = revoke_notify.notified() => {
                    break;
                }
                rev = rev_rx.recv() => {
                    let relevant = match rev {
                        Ok(RevocationEvent::AgentRevoked { agent_id: aid, .. }) => aid == agent_id,
                        Ok(RevocationEvent::UserRevoked { user_id: uid }) => {
                            if !state.settings.auth.account_approval.enabled {
                                false
                            } else {
                                let tracked_owner = state
                                    .live_agent_admissions
                                    .get(&agent_id)
                                    .map(|e| e.owner_user_id)
                                    .unwrap_or(owner_user_id);
                                uid == tracked_owner
                            }
                        }
                        Ok(RevocationEvent::TenantSecurityBumped { tenant_id: tid }) => {
                            tid == tenant_id
                        }
                        Ok(
                            RevocationEvent::NativeSessionRevoked { .. }
                            | RevocationEvent::OverlayKeyRevoked { .. },
                        ) => false,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => true,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            // Fall back to waiting solely on the 5 s reconciler notifier.
                            revoke_notify.notified().await;
                            break;
                        }
                    };
                    if relevant
                        && probe_agent_revocation_on_event(
                            &state,
                            tenant_id,
                            agent_id,
                            &conn_id,
                            presented_generation,
                        )
                        .await
                    {
                        break;
                    }
                }
            }
        }
    };
    let gpu_offload = Arc::new(std::sync::Mutex::new(GpuOffloadHandle::new()));
    let gpu_offload_loop = Arc::clone(&gpu_offload);
    let (socket_rx, socket_tx) = split_socket.parts_mut();
    let dispatch_loop = async {
        let mut frame_limiter = AgentWsFrameRateLimiter::new(std::time::Instant::now());
        let mut last_hb_fields: Option<LastPersistedHeartbeatFields> = None;
        // Memoize the last `(name, revision)` for which DNS propagation
        // succeeded and `name_sync` is settled, so steady-state heartbeats do
        // not re-run 5-6 redundant reads when nothing changed.
        // Stored behind `Arc<std::sync::Mutex<_>>` with a generation fence so
        // an in-flight reconciliation can survive a receive-loop wait timeout
        // and finish peer DNS propagation cleanly without memoizing stale caps.
        let reconciled_name_sync: std::sync::Arc<std::sync::Mutex<(u64, Option<(String, i64)>)>> =
            std::sync::Arc::new(std::sync::Mutex::new((0, None)));
        let mut observed_name_sync_gen: u64 = state.rc_hub.name_sync_generation(agent_id);
        let reconcile_in_flight = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Read loop. rc.53: wrapped in `tokio::select!` so the Hub's
        // displacement-cancel notify exits this loop within milliseconds
        // — without the cancel arm, a displaced socket would linger up
        // to one 25 s keepalive interval (auto-fail #3 in v2 plan).
        loop {
            tokio::select! {
                // `biased` so cancel fires deterministically when ready, and
                // inbound buffered frames are consumed BEFORE liveness reaping
                // (so a transient handler stall never reaps a live socket that
                // already has a Ping/Heartbeat buffered in TCP).
                biased;
                _ = cancel.notified() => {
                    info!(%agent_id, "agent connection cancelled by Hub (replaced by newer); exiting read-loop");
                    break;
                }
                maybe_msg = socket_rx.next() => {
                    let Some(msg) = maybe_msg else { break };
                    // EVERY inbound frame proves the leg alive — including
                    // Pings/Pongs/Binary (the catch-all below).
                    last_rx = std::time::Instant::now();
                    match msg {
                        Ok(Message::Text(text)) => match serde_json::from_str::<ClientMsg>(&text) {
                            Ok(parsed) => {
                                // Inline O(1) per-agent WS frame token bucket:
                                // drop abusive bursts before any module handler
                                // or DB write runs.
                                if let Err((kind, drops)) = frame_limiter.check(&parsed, last_rx) {
                                    if drops == 1 || drops % 100 == 0 {
                                        warn!(
                                            %agent_id,
                                            frame = kind,
                                            dropped = drops,
                                            "agent WS frame rate-limited (dropping excess frame)"
                                        );
                                    }
                                    continue;
                                }
                                // FR-69 P5c — every message has ONE owner
                                // (`ClientMsg::namespace()`). Fleet's own arms run
                                // below; `remote`'s and `network`'s run through the
                                // handlers their modules registered on the core —
                                // the tunnel relays, the overlay relay, the probe
                                // report, the DERP ticket, SSH, key rotation, the
                                // session stats. A handler hands back what it did
                                // not consume, and that reaches the Hub's own
                                // dispatch below exactly as before.
                                let parsed = match parsed.namespace() {
                                    Owner::Fleet => parsed,
                                    owner => match state.agent_socket.handler(owner.id()) {
                                        Some(handler) => match handler.handle(&actx, parsed).await {
                                            Some(rest) => rest,
                                            None => continue,
                                        },
                                        None => {
                                            debug!(
                                                %agent_id, owner = owner.id(),
                                                "no agent-socket handler registered for this owner — the message reaches the Hub dispatch"
                                            );
                                            parsed
                                        }
                                    },
                                };
                                // Fleet RPC. Rebinding through a `match` rather
                                // than two `if let`s keeps `parsed` un-moved on
                                // the fall-through path that still reaches the
                                // Hub dispatch below.
                                let parsed = match parsed {
                                    // A command's answer — resolve whoever is
                                    // parked on it. An unknown id is normal: that
                                    // caller already hit its deadline and gave up.
                                    ClientMsg::RpcResult {
                                        request_id,
                                        exit_code,
                                        stdout,
                                        stderr,
                                        truncated,
                                        duration_ms,
                                        error,
                                        process_outcome,
                                        containment_status,
                                        output_drain_status,
                                        truncated_stdout_bytes,
                                        truncated_stderr_bytes,
                                    } => {
                                        let delivered = state.rc_hub.deliver_exec_result(
                                            &request_id,
                                            meshharbor_remote_control::models::ExecOutcome {
                                                exit_code,
                                                stdout,
                                                stderr,
                                                truncated,
                                                duration_ms,
                                                error,
                                                // FR-94 — a worker's result says
                                                // nothing about its identity; the
                                                // audit's `ran_as` is the server's
                                                // own routing decision.
                                                ran_as: None,
                                                process_outcome,
                                                containment_status,
                                                output_drain_status,
                                                truncated_stdout_bytes,
                                                truncated_stderr_bytes,
                                            },
                                        );
                                        if !delivered {
                                            debug!(
                                                %agent_id, %request_id,
                                                "rc:rpc.result for an unknown request — caller gave up"
                                            );
                                        }
                                        continue;
                                    }
                                    // MeshHarbor — a device's answer about its
                                    // accounts, to the owner parked on it.
                                    ClientMsg::LocalAccountsResult {
                                        request_id,
                                        accounts,
                                        error,
                                    } => {
                                        let answer = match error {
                                            Some(e) => Err(e),
                                            None => Ok(accounts),
                                        };
                                        if !state.rc_hub.deliver_local_accounts(&request_id, answer) {
                                            debug!(%agent_id, %request_id, "rc:accounts.result nobody awaits");
                                        }
                                        continue;
                                    }
                                    // FR-129 — a device's answer to a two-factor
                                    // step, to the admin's request parked on it.
                                    ClientMsg::TwoFactorResult {
                                        request_id,
                                        refused,
                                        retry_after_secs,
                                        enabled,
                                        secret,
                                        otpauth_uri,
                                        setup_id,
                                        recovery_codes,
                                    } => {
                                        let answer = crate::two_factor::DeviceAnswer {
                                            refused,
                                            retry_after_secs,
                                            enabled,
                                            secret,
                                            otpauth_uri,
                                            setup_id,
                                            recovery_codes,
                                        };
                                        if !crate::two_factor::deliver(&request_id, agent_id, answer) {
                                            debug!(%agent_id, %request_id, "rc:agent.two_factor_result nobody awaits");
                                        }
                                        continue;
                                    }
                                    // FR-139 — static GPU hardware inventory & periodic telemetry reports.
                                    // Offloaded via per-agent coalescing slot so slow DB/alert work
                                    // never stalls heartbeats, SDP signaling, or exec RPCs.
                                    ClientMsg::AgentGpuInventory { inventory } => {
                                        gpu_offload_loop
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .enqueue_inventory(
                                                &state,
                                                tenant_id,
                                                agent_id,
                                                *inventory,
                                            );
                                        continue;
                                    }
                                    ClientMsg::AgentGpuReport { report } => {
                                        gpu_offload_loop
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .enqueue_report(
                                                &state,
                                                tenant_id,
                                                agent_id,
                                                *report,
                                            );
                                        continue;
                                    }
                                    // A device asking to run something on ANOTHER
                                    // device (`mh exec`). Spawned: the
                                    // target's command can take minutes and this
                                    // is the REQUESTING agent's read loop.
                                    ClientMsg::RpcExecRequest {
                                        request_id,
                                        target,
                                        shell,
                                        command,
                                        timeout_ms,
                                        two_factor_code,
                                    } => {
                                        let state = state.clone();
                                        let reply_tx = registered_tx.clone();
                                        tokio::spawn(async move {
                                            handle_agent_exec_request(
                                                &state, tenant_id, agent_id, request_id, target, shell,
                                                command, timeout_ms, two_factor_code, reply_tx,
                                            )
                                            .await;
                                        });
                                        continue;
                                    }
                                    ClientMsg::RpcCancel {
                                        request_id,
                                        target,
                                        force,
                                    } => {
                                        let state = state.clone();
                                        tokio::spawn(async move {
                                            handle_agent_exec_cancel(
                                                &state, tenant_id, agent_id, request_id, target, force,
                                            )
                                            .await;
                                        });
                                        continue;
                                    }
                                    // Remote config — the device's own account of
                                    // what it did with a pushed desired-config
                                    // (`docs/remote-config.md`). Recorded on the
                                    // agent row rather than in `config_audit`:
                                    // that collection holds the SERVER's decisions
                                    // and is authoritative, while this is a claim
                                    // by a host that may be compromised. Folding
                                    // them together would leave a reader unable to
                                    // tell which is which.
                                    //
                                    // ⚠️ `tenant_id` / `agent_id` come from the
                                    // authenticated WS, never the frame, so a
                                    // device can only report about itself.
                                    ClientMsg::DeviceNameAck { agent_id: claimed_agent, tenant_id: claimed_tenant, revision, name, outcome, detail } => {
                                        if claimed_agent == agent_id.to_hex() && claimed_tenant == tenant_id.to_hex()
                                            && caps.has_rpc(RpcCap::DeviceNameSync)
                                            && !caps.has_rpc(RpcCap::OrganizationNameAlias)
                                            && matches!(outcome.as_str(), "applied" | "failed") {
                                            invalidate_reconcile_memo(&reconciled_name_sync);
                                            crate::name_sync::acknowledge(&state,tenant_id,agent_id,&conn_id,&revision,&name,
                                                outcome == "applied",detail).await;
                                        }
                                        continue;
                                    }
                                    ClientMsg::ConfigStatus {
                                        revision,
                                        outcome,
                                        live,
                                        needs_restart,
                                        detail,
                                    } => {
                                        let state = state.clone();
                                        tokio::spawn(async move {
                                            record_config_report(
                                                &state,
                                                tenant_id,
                                                agent_id,
                                                revision,
                                                outcome,
                                                live,
                                                needs_restart,
                                                detail,
                                            )
                                            .await;
                                        });
                                        continue;
                                    }
                                    other => other,
                                };
                                // Phase 7: refresh last_seen_at on every heartbeat. Hub
                                // dispatch is a no-op for AgentHeartbeat (handled here);
                                // we still call dispatch so any future routing logic
                                // (e.g. metrics fan-out) only needs one entry point.
                                // Stats PR-1: destructure the fields BEFORE `parsed`
                                // moves into dispatch — the sample ingest below needs
                                // them. The legacy rss/cpu scalars are hardcoded 0 on
                                // every shipped agent, so they are deliberately NOT
                                // persisted (a real zero must stay distinguishable
                                // from "not measured"; the v2 `sys` block covers it).
                                let heartbeat_sessions = if let ClientMsg::AgentHeartbeat {
                                    active_sessions,
                                    sys,
                                    srflx_count,
                                    warm_relay,
                                    companion_version,
                                    caps,
                                    keep_busy,
                                    ..
                                } = &parsed
                                {
                                    Some((
                                        *active_sessions,
                                        sys.clone(),
                                        *srflx_count,
                                        warm_relay.clone(),
                                        companion_version.clone(),
                                        caps.clone(),
                                        keep_busy.clone(),
                                    ))
                                } else {
                                    None
                                };
                                if let Err(e) = state.rc_hub.dispatch(&ctx, parsed) {
                                    warn!(%agent_id, %e, "rc:* dispatch failed (agent)");
                                }
                                if let Some((
                                    active_sessions,
                                    sys,
                                    srflx_count,
                                    warm_relay,
                                    companion_version,
                                    caps,
                                    keep_busy,
                                )) = heartbeat_sessions
                                {
                                    // FR-43 P2c — an agent announces changed
                                    // capabilities here because caps otherwise
                                    // travel only in `rc:agent.hello`, and a macOS
                                    // daemon's GUI worker attaches after that.
                                    //
                                    // ⚠️ `None` means "no news", NOT "no
                                    // capabilities": the stored blob must be left
                                    // alone, the same rule as `permissions`' own
                                    // `None` vs `Some([])`.
                                    if let Some(caps) = caps.as_ref() {
                                        invalidate_reconcile_memo(&reconciled_name_sync);
                                        match tokio::time::timeout(
                                            std::time::Duration::from_secs(5),
                                            state.agents.update_capabilities(agent_id, caps),
                                        )
                                        .await
                                        {
                                            Ok(Ok(_)) => {
                                                state
                                                    .core
                                                    .control_cache
                                                    .invalidate_agent_row(tenant_id, agent_id);
                                            }
                                            Ok(Err(e)) => {
                                                warn!(%agent_id, %e, "agent update_capabilities failed");
                                            }
                                            Err(_) => {
                                                warn!(%agent_id, "agent update_capabilities timed out");
                                            }
                                        }
                                    }
                                    // FR-85 P3 — the device's owner switches remote
                                    // recording on or off while connected, and the
                                    // agent re-announces its caps here. Without this
                                    // the hub would keep the hello's answer until the
                                    // next reconnect: an owner's OFF would still let
                                    // controllers ask for RECORD (the device refuses
                                    // them, but the grant should not say yes), and an
                                    // ON would do nothing. Same `None` rule as above.
                                    if let Some(caps) = caps.as_ref() {
                                        state.rc_hub.set_agent_record_support(
                                            agent_id,
                                            crate::hub::RecordSupport::from_caps(caps),
                                        );
                                        // FR-99 — the owner switches privacy mode
                                        // on or off while connected: the same
                                        // reasoning, and an OFF must stop the
                                        // next grant at once.
                                        state.rc_hub.set_agent_privacy_support(
                                            agent_id,
                                            crate::hub::PrivacySupport::from_caps(caps),
                                        );
                                        // FR-101 P2 — and whether its prompt names
                                        // `ask` features, for an agent that updated
                                        // its words without reconnecting.
                                        state.rc_hub.set_agent_asks_features(
                                            agent_id,
                                            caps.has_rpc(RpcCap::SessionPolicy),
                                        );
                                        // FR-101 P2b — and its floor: a new
                                        // `off` reaches the next grant at once.
                                        state.rc_hub.set_agent_device_session_policy(
                                            agent_id,
                                            caps.session_policy,
                                        );
                                        // FR-101 P4b-2 — and its idle word.
                                        state.rc_hub.set_agent_enforces_idle(
                                            agent_id,
                                            caps.has_rpc(RpcCap::IdleTimeout),
                                        );
                                        // FR-99 P3b — and its lock word.
                                        state.rc_hub.set_agent_honours_lock_on_end(
                                            agent_id,
                                            caps.has_rpc(RpcCap::LockOnEnd),
                                        );
                                        // FR-94 — the SYSTEM service came up, was
                                        // anchored, or went away while this worker
                                        // stayed connected: route the next command
                                        // by what the device says now.
                                        state.rc_hub.set_agent_exec_system_support(
                                            agent_id,
                                            caps.has_rpc(RpcCap::ExecSystem),
                                        );
                                        // FR-105 — and its SSH word, for the
                                        // same reason.
                                        state.rc_hub.set_agent_ssh_system_support(
                                            agent_id,
                                            caps.has_rpc(RpcCap::SshSystem),
                                        );
                                        state.rc_hub.set_agent_relay_control_support(
                                            agent_id,
                                            caps.has_rpc(RpcCap::RelayControl),
                                        );
                                        state.rc_hub.set_agent_management_path_support(
                                            agent_id,
                                            crate::management_path::advertises(caps),
                                        );
                                        state.rc_hub.set_agent_management_entry_support(
                                            agent_id,
                                            crate::management_path::advertises_entry(caps),
                                        );
                                        if state.rc_hub.set_agent_management_entry_port(
                                            agent_id,
                                            caps.management_entry_port,
                                        ) {
                                            crate::management_path::sync_tenant_management_paths(
                                                &state,
                                                tenant_id,
                                            )
                                            .await;
                                        }
                                        if state.rc_hub.set_agent_default_route_vpn(
                                            agent_id,
                                            caps.default_route_vpn,
                                        ) {
                                            on_agent_vpn_flag_changed(
                                                &state,
                                                tenant_id,
                                                agent_id,
                                                !caps.default_route_vpn,
                                            )
                                            .await;
                                        }
                                        state.rc_hub.set_agent_org_relay_derp_support(
                                            agent_id,
                                            caps.has_rpc(RpcCap::OrgRelayDerp),
                                        );
                                        if state.rc_hub.set_agent_relay_server_support(
                                            agent_id,
                                            caps.has_rpc(RpcCap::RelayServer),
                                        ) {
                                            let net_dao =
                                                meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(
                                                    &state.core.db,
                                                );
                                            let auth_revision = net_dao
                                                .find_for_tenant(tenant_id)
                                                .await
                                                .ok()
                                                .flatten()
                                                .map(|n| n.auth_revision.max(1))
                                                .unwrap_or(1);
                                            let payload = serde_json::json!({
                                                "db": state.core.db.name(),
                                                "tenant_id": tenant_id.to_hex(),
                                                "auth_revision": auth_revision,
                                                "reason": "peer_relay_policy",
                                                "agent_id": agent_id.to_hex(),
                                            });
                                            crate::ctrl::dispatch_local_overlay_ctrl(
                                                state.core.db.name(),
                                                "overlay_policy_sync",
                                                payload.clone(),
                                            );
                                            crate::ctrl::publish_rc_ctrl(
                                                &state,
                                                "overlay_policy_sync",
                                                payload,
                                            )
                                            .await;
                                        }
                                        // FR-92 — the owner re-allowed keep busy on
                                        // the device, so its word reappeared: hand it
                                        // the org's policy NOW, or a deny made while
                                        // the word was absent would never reach it.
                                        // Only on the reappearance — caps are also
                                        // re-announced for the record word and the
                                        // worker's permissions.
                                        let keep_busy = advertises_keep_busy(caps);
                                        let had_keep_busy = state
                                            .rc_hub
                                            .set_agent_keep_busy_support(agent_id, keep_busy);
                                        if keep_busy && !had_keep_busy {
                                            push_keep_busy_policy_on_connect(
                                                &state,
                                                tenant_id,
                                                agent_id,
                                                None,
                                                &registered_tx,
                                            )
                                            .await;
                                        }
                                        let ssh_resume = caps.has_rpc(RpcCap::SshResume);
                                        let rc_continue = caps.has_rpc(RpcCap::RcContinue);
                                        let had_ssh_resume = state.rc_hub.set_agent_fr141_support(
                                            agent_id,
                                            ssh_resume,
                                            rc_continue,
                                        );
                                        if ssh_resume && !had_ssh_resume {
                                            push_ssh_revoke_on_connect_if_disabled(
                                                &state,
                                                tenant_id,
                                                agent_id,
                                                None,
                                                None,
                                                &registered_tx,
                                            )
                                            .await;
                                        }
                                    }
                                    // Keep state edges (first heartbeat on connect, warm-relay
                                    // attach/withdrawal, companion_version change, keep-busy edge,
                                    // capability update, or unsettled name_sync) immediate & FIFO.
                                    // Coalesce pure monotonic `last_seen_at` ticks into the 15 s
                                    // `batch_touch_last_seen` `UNNEST` buffer (`CodexDesign-1` P0.18).
                                    let current_hb_fields = LastPersistedHeartbeatFields {
                                        warm_relay: warm_relay.clone(),
                                        companion_version: companion_version.clone(),
                                        keep_busy: keep_busy.clone(),
                                    };
                                    let current_name_sync_gen =
                                        state.rc_hub.name_sync_generation(agent_id);
                                    if current_name_sync_gen != observed_name_sync_gen {
                                        invalidate_reconcile_memo(&reconciled_name_sync);
                                        observed_name_sync_gen = current_name_sync_gen;
                                    }
                                    let name_sync_settled = reconciled_name_sync
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .1
                                        .is_some();
                                    let is_pure_monotonic_tick = caps.is_none()
                                        && name_sync_settled
                                        && last_hb_fields.as_ref() == Some(&current_hb_fields);

                                    let observed_at = meshharbor_id::now_ms_truncated();
                                    if is_pure_monotonic_tick {
                                        state
                                            .heartbeat_buffer
                                            .insert(agent_id, (conn_id.clone(), observed_at));
                                    } else {
                                        // Enqueue conditional `touch_heartbeat` + `record_device_edge`
                                        // onto a per-agent FIFO worker carrying `(conn_id, observed_at)`
                                        // so delayed writes can never resurrect an offline agent or
                                        // overwrite a newer connection's state (`P1-12`).
                                        let heartbeat_done = enqueue_agent_heartbeat_write(
                                            state.clone(),
                                            tenant_id,
                                            agent_id,
                                            conn_id.clone(),
                                            observed_at,
                                            warm_relay.clone(),
                                            companion_version.clone(),
                                            keep_busy.clone(),
                                        );
                                        match tokio::time::timeout(
                                            std::time::Duration::from_secs(5),
                                            heartbeat_done,
                                        )
                                        .await
                                        {
                                            Ok(Ok(Ok(Some(before)))) => {
                                                last_hb_fields = Some(current_hb_fields);
                                                let (skip_reconcile, start_gen) = {
                                                    let state_guard = reconciled_name_sync
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner());
                                                    let skip = crate::name_sync::can_skip_heartbeat_reconcile(
                                                        state_guard.1.as_ref(),
                                                        &before.name,
                                                        before.name_sync.as_ref(),
                                                        &before.rpc_caps,
                                                    );
                                                    (skip, state_guard.0)
                                                };
                                                if !skip_reconcile
                                                    && reconcile_in_flight
                                                        .compare_exchange(
                                                            false,
                                                            true,
                                                            std::sync::atomic::Ordering::AcqRel,
                                                            std::sync::atomic::Ordering::Acquire,
                                                        )
                                                        .is_ok()
                                                {
                                                    // Detach the actual reconcile task so a 5 s
                                                    // receive-loop wait never cancels rename
                                                    // propagation mid-refan; hold the memo mutex
                                                    // across generation check + store so an
                                                    // intervening invalidation can never race it.
                                                    let st = state.clone();
                                                    let memo_slot = reconciled_name_sync.clone();
                                                    let in_flight = reconcile_in_flight.clone();
                                                    let (done_tx, done_rx) =
                                                        tokio::sync::oneshot::channel();
                                                    tokio::spawn(async move {
                                                        let memo =
                                                            crate::name_sync::reconcile_for_heartbeat(
                                                                &st, tenant_id, agent_id,
                                                            )
                                                            .await;
                                                        store_reconcile_memo_if_current(
                                                            &memo_slot,
                                                            start_gen,
                                                            memo,
                                                        );
                                                        in_flight.store(
                                                            false,
                                                            std::sync::atomic::Ordering::Release,
                                                        );
                                                        let _ = done_tx.send(());
                                                    });
                                                    if tokio::time::timeout(
                                                        std::time::Duration::from_secs(5),
                                                        done_rx,
                                                    )
                                                    .await
                                                    .is_err()
                                                    {
                                                        warn!(%agent_id, "heartbeat name_sync reconcile slow; continuing propagation in background");
                                                    }
                                                }
                                            }
                                            Ok(Ok(Ok(None))) => {
                                                debug!(%agent_id, "heartbeat for a device row that is gone");
                                            }
                                            Ok(Ok(Err(e))) => {
                                                invalidate_reconcile_memo(&reconciled_name_sync);
                                                warn!(%agent_id, %e, "agent touch_heartbeat failed");
                                            }
                                            Ok(Err(_)) => {
                                                invalidate_reconcile_memo(&reconciled_name_sync);
                                                warn!(%agent_id, "agent heartbeat worker dropped result");
                                            }
                                            Err(_) => {
                                                invalidate_reconcile_memo(&reconciled_name_sync);
                                                warn!(%agent_id, "agent touch_heartbeat slow; continuing in ordered background worker");
                                            }
                                        }
                                    }
                                    // C4 stage 2 (PR-B) — the warm leg mirrored onto
                                    // the overlay-node row is `network`'s write
                                    // (FR-69 P5c): its lifecycle does it.
                                    for (_, lc) in &lifecycles {
                                        if tokio::time::timeout(
                                            std::time::Duration::from_secs(3),
                                            lc.heartbeat(&actx, warm_relay.as_deref()),
                                        )
                                        .await
                                        .is_err()
                                        {
                                            warn!(%agent_id, "agent lifecycle heartbeat timed out");
                                        }
                                    }
                                    if state.settings.stats.enabled {
                                        let unix = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_secs()
                                            as i64;
                                        // Wave 2 — the per-peer edges ride the
                                        // same block; pulled out before `sys`
                                        // is consumed below.
                                        let mesh_links: Vec<serde_json::Value> = sys
                                            .as_ref()
                                            .map(|s| s.links.iter().map(mesh_link_doc).collect())
                                            .unwrap_or_default();
                                        let sys_doc = sys.map(|s| machine_sys_doc(&s, srflx_count));
                                        enqueue_agent_stats_sample(
                                            &state,
                                            PendingStatsSample {
                                                tenant_id,
                                                agent_id,
                                                unix,
                                                active_sessions,
                                                sys_doc,
                                                mesh_links,
                                            },
                                        );
                                    }
                                    // Phase A-1 — refresh the presence claim, gated
                                    // on STILL holding the hub slot (an admin-kicked
                                    // agent whose socket lingers must not re-assert
                                    // a record the hub no longer serves).
                                    if state.rc_hub.is_agent_online(agent_id)
                                        && let (Some(redis), Some(token)) =
                                            (&state.redis_pubsub, &presence_token)
                                    {
                                        match tokio::time::timeout(
                                            std::time::Duration::from_secs(2),
                                            redis.agent_presence_set(&agent_hex, token),
                                        )
                                        .await
                                        {
                                            Ok(Ok(())) => {}
                                            Ok(Err(e)) => {
                                                debug!(%agent_id, %e, "agent presence refresh failed");
                                            }
                                            Err(_) => {
                                                debug!(%agent_id, "agent presence refresh timed out");
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                debug!(%agent_id, %e, "ignoring non-rc:* message on agent socket");
                            }
                        },
                        Ok(Message::Ping(data)) => {
                            let mut guard = socket_tx.lock().await;
                            let _ = guard.send_frame(Message::Pong(data)).await;
                        }
                        Ok(Message::Close(_)) | Err(_) => break,
                        _ => {}
                    }
                }
                _ = liveness.tick() => {
                    if last_rx.elapsed() > rx_deadline {
                        warn!(%agent_id, elapsed_s = last_rx.elapsed().as_secs(),
                            "agent WS receive-liveness deadline exceeded — reaping half-open socket");
                        break;
                    }
                    continue;
                }
            }
        }
    };
    let mut admission_removal = None;
    tokio::select! {
        _ = admission_watchdog => {
            warn!(%agent_id, "device account admission revoked; closing active sessions");
            // Fence delivery synchronously before any cleanup IO can block.
            admission_removal = Some(state.rc_hub.unregister_agent(agent_id, Some(&registered_tx)));
            if admission_removal == Some(true) {
                pump.abort();
                for (_, lc) in &lifecycles { lc.revoked(&actx); }
                let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                    socket_tx.lock().await.send_frame(Message::Close(None)).await
                }).await;
            } else {
                // Already removed (e.g. by `removal::kick(..., goodbye=true)`):
                // give `pump` a brief beat to flush any queued `ServerMsg::Goodbye`
                // frame to TCP before teardown aborts `pump`.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        _ = dispatch_loop => {}
    }

    gpu_offload
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .close();
    state
        .live_agent_admissions
        .remove_if(&agent_id, |_, v| v.conn_id == conn_id);
    state
        .heartbeat_buffer
        .remove_if(&agent_id, |_, (c, _)| c == &conn_id);

    // Teardown: unregister + mark offline. rc.53: thread `registered_tx`
    // into unregister_agent so a displaced-handler late unregister
    // doesn't evict the newer connection's registry entry
    // (critique #4 race fix). Pump task exits when the Hub drops its
    // sender (during unregister_agent), so we don't need to abort it
    // explicitly — but the `pump.abort()` is kept as a belt-and-
    // suspenders for the case where the tx-identity check skipped
    // the removal and the pump is still wired to the live channel.
    // FR-69 P5c — the holders release first, BEFORE the Hub unregistration
    // and regardless of who owns the slot: `network` tears down the tunnel
    // sessions this connection originated (P3b-2 — they live on its peers)
    // and terminates every session targeting the agent (P7 flap resilience:
    // a reconnected instance rejects every forward on them forever).
    for (_, lc) in &lifecycles {
        lc.closing(&actx).await;
    }

    // Phase A-1 — the Mongo Offline write + presence release are GATED on
    // the hub removal being OURS: a displaced handler's late teardown must
    // not clobber the displacing connection's Online status or its fresh
    // presence claim (the status-race twin of the rc.53 registry fix).
    let removal_was_ours = admission_removal.unwrap_or_else(|| {
        state
            .rc_hub
            .unregister_agent(agent_id, Some(&registered_tx))
    });
    state
        .local_agent_conns
        .remove_if(&agent_id, |_, v| v == &conn_id);
    pump.abort_and_join().await;
    // Board B #1: Dispose the receive half strictly before the shared
    // `GuardedSocketSink` via `GuardedSplitSocket` immediately after pump
    // termination so underlying WebSocket buffers (shared through `BiLock`)
    // are freed before any retained transport accounting is released and
    // before downstream DB/Redis teardown.
    drop(split_socket);
    // FR-69 P5c — the holders learn whether this removal was ours: `network`
    // runs the overlay leave only then (rc.307 B — a displaced connection's
    // late teardown must not mark the overlay row Offline AFTER the replacing
    // connection's re-join set it Online; the fleet gate right below is the
    // same pattern for the Mongo status and the presence claim).
    for (_, lc) in &lifecycles {
        lc.closed(&actx, removal_was_ours).await;
    }
    if removal_was_ours {
        state.gpu.invalidate_agent(agent_id);
        // #2552 — and only while the row still names THIS connection. The
        // hub hears of a displacing connection only after its hello's
        // `Online` write, so the gate above can answer "ours" between that
        // write and the new registration; a newer hello's `conn_id` makes
        // this write match nothing, in whichever order the two land.
        match state.agents.mark_offline_if_conn(agent_id, &conn_id).await {
            Ok(true) => {
                state
                    .core
                    .control_cache
                    .invalidate_agent_row(tenant_id, agent_id);
            }
            Ok(false) => {
                debug!(%agent_id, "agent offline write skipped: a newer hello holds the row")
            }
            Err(e) => warn!(%agent_id, %e, "agent mark_offline_if_conn failed"),
        }
        // P4 — offline event, SUPPRESSED when a newer registration owns the
        // directory record (a re-homed agent's late teardown on the old pod:
        // the device is alive on another pod, and its ledger stays "online").
        let mut foreign_claim = false;
        if let (Some(redis), Some(token)) = (&state.redis_pubsub, &presence_token) {
            match redis.agent_presence_del_if_owned(&agent_hex, token).await {
                Ok(true) => {}
                Ok(false) => {
                    foreign_claim = redis
                        .agent_presence_exists(&agent_hex)
                        .await
                        .unwrap_or(false);
                }
                Err(e) => {
                    debug!(%agent_id, %e, "agent presence release failed");
                }
            }
            // Drop OUR token from the sweep registry (identity-gated: a
            // displacing registration's newer token must survive).
            state
                .agent_presence_tokens
                .remove_if(&agent_id, |_, stored| stored == token);
        }
        if !foreign_claim {
            crate::presence::note_transition(
                &state,
                tenant_id,
                agent_id,
                &machine_name,
                crate::presence::OFFLINE,
            )
            .await;
        }
    } else {
        debug!(%agent_id, "teardown skipped Offline+presence (newer connection owns the slot)");
    }
    state.rc_hub.clear_agent_business_zone(agent_id, &conn_id);
    state.rc_hub.clear_agent_live_public_ip(agent_id, &conn_id);
    state.rc_hub.clear_zone_hysteresis(agent_id, &conn_id);
    business_observation.finish(&state.core, &conn_id).await;
    info!(%agent_id, "remote-control agent WS disconnected");
}

/// Fleet RPC — a device asked to run a command on another device
/// (`mh exec`, whose CLI has no user credentials of its own and so goes
/// through the daemon's already-authenticated agent WS).
///
/// Two things make this leg safe beyond the four normal gates:
///
/// * The acting principal is the ORIGINATING device's `owner_user_id`, never
///   anything taken off the wire — so `EXEC_DEVICE` is still evaluated against
///   a real person.
/// * `ExecPolicy::can_originate` must be set on the origin device (checked in
///   [`crate::agent_exec::authorize`]). Without it, one compromised laptop
///   would inherit its owner's exec rights across the whole fleet.
///
/// Only an authenticated, pinned operator can qualify a target with the
/// destination tenant. A plain name always resolves inside this enrollment.
#[allow(clippy::too_many_arguments)]
async fn handle_agent_exec_request(
    state: &FleetState,
    tenant_id: ObjectId,
    origin_agent_id: ObjectId,
    request_id: String,
    target: String,
    shell: String,
    command: String,
    timeout_ms: u64,
    two_factor_code: Option<meshharbor_remote_control::models::Confidential>,
    reply_tx: meshharbor_remote_control::session::ClientTx,
) {
    use meshharbor_remote_control::models::ExecOutcome;

    let reply = |outcome: ExecOutcome, offline_cap: Option<String>| ServerMsg::RpcExecResponse {
        request_id: request_id.clone(),
        exit_code: outcome.exit_code,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        truncated: outcome.truncated,
        duration_ms: outcome.duration_ms,
        error: outcome.error,
        offline_cap,
    };
    let fail = |msg: String| {
        reply(
            ExecOutcome {
                error: Some(msg),
                ..Default::default()
            },
            None,
        )
    };

    // Resolve the origin's owner — the person whose permissions this runs
    // under. A device whose row vanished mid-flight has no principal, so it
    // gets nothing — and LIVE means a removed device counts as vanished.
    let origin = match state
        .agents
        .find_live_in_tenant(tenant_id, origin_agent_id)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            let _ = reply_tx.try_send(fail(format!("origin device unknown: {e}")));
            return;
        }
    };

    // Resolve target authoritatively: `<tid>/<aid>` -> complete own-tenant
    // resolution (terminal on DB error or local ambiguity) -> cross-tenant
    // fallback ONLY for verified superadmin management devices.
    let agent = match resolve_operator_agent_target(
        state,
        &origin,
        &target,
        meshharbor_core::grants::Capability::Exec,
    )
    .await
    {
        Ok(TargetLookup::Found(a)) => a,
        Ok(TargetLookup::Ambiguous(matches)) => {
            let _ = reply_tx.try_send(fail(format_ambiguous_target(&target, &matches)));
            return;
        }
        Ok(TargetLookup::NotFound) => {
            let _ = reply_tx.try_send(fail(format!("no device named {target:?} in this org")));
            return;
        }
        Err(e) => {
            let _ = reply_tx.try_send(fail(format!("could not resolve target {target:?}: {e}")));
            return;
        }
    };
    let Some(resolved_target_id) = agent.id else {
        let _ = reply_tx.try_send(fail("target device is missing an id".into()));
        return;
    };
    let Some(_inflight_guard) = InFlightOriginExecGuard::try_register(
        origin_agent_id,
        request_id.clone(),
        agent.tenant_id,
        resolved_target_id,
    ) else {
        let _ = reply_tx.try_send(fail(format!(
            "request_id {request_id:?} is already in flight for this origin device"
        )));
        return;
    };

    // "<person> (via <device>)" — the consent prompt on the target names both
    // the human accountable for the command and the box it came from.
    let who = state
        .users
        .find_by_id(origin.owner_user_id)
        .await
        .map(|u| u.display_name)
        .unwrap_or_else(|_| origin.owner_user_id.to_hex());
    let caller = crate::agent_exec::Caller {
        user_id: origin.owner_user_id,
        display: format!("{who} (via {})", origin.name),
        origin_agent_id: Some(origin_agent_id),
        source: "cli",
    };
    let body = crate::agent_exec::ExecRequestBody {
        shell,
        command,
        timeout_ms,
        max_output_bytes: 0,
        cwd: None,
        two_factor_code,
    };
    // Attribute the request, target-side checks and audit to the target
    // organization. A cross-organization session is online-only.
    // Preserve the CLI's `request_id` end-to-end for idempotency & `RpcCancel`.
    let res = crate::agent_exec::dispatch_with_request_id(
        state,
        agent.tenant_id,
        &agent,
        &caller,
        &body,
        Some(request_id.clone()),
    )
    .await;
    let offline_cap = if agent.tenant_id == tenant_id && res.outcome.error.is_none()
        && !meshharbor_core::grants::configured(&state.core, tenant_id).await
    {
        maybe_mint_exec_offline_cap(state, tenant_id, origin_agent_id, &agent, &caller.display)
            .await
    } else {
        None
    };
    if reply_tx.try_send(reply(res.outcome, offline_cap)).is_err() {
        warn!(%origin_agent_id, %request_id, "rc:rpc.response undeliverable — origin WS gone");
    }
}

async fn handle_agent_exec_cancel(
    state: &FleetState,
    tenant_id: ObjectId,
    origin_agent_id: ObjectId,
    request_id: String,
    target: String,
    force: bool,
) {
    let origin = match state
        .agents
        .find_live_in_tenant(tenant_id, origin_agent_id)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            warn!(%origin_agent_id, %request_id, %e, "rc:rpc.cancel rejected: origin device unknown");
            return;
        }
    };
    let agent = if let Some((target_tid, target_aid)) =
        lookup_inflight_origin_exec(origin_agent_id, &request_id)
    {
        match state.agents.find_live_in_tenant(target_tid, target_aid).await {
            Ok(a) if a.status != AgentStatus::Quarantined => a,
            _ => {
                warn!(%origin_agent_id, %request_id, %target, "rc:rpc.cancel rejected: bound target no longer live");
                return;
            }
        }
    } else {
        match resolve_operator_agent_target(
            state,
            &origin,
            &target,
            meshharbor_core::grants::Capability::Exec,
        )
        .await
        {
            Ok(TargetLookup::Found(a)) => a,
            Ok(TargetLookup::NotFound) => {
                warn!(%origin_agent_id, %request_id, %target, "rc:rpc.cancel rejected: unknown target");
                return;
            }
            Ok(TargetLookup::Ambiguous(_)) => {
                warn!(%origin_agent_id, %request_id, %target, "rc:rpc.cancel rejected: ambiguous target");
                return;
            }
            Err(e) => {
                warn!(%origin_agent_id, %request_id, %target, %e, "rc:rpc.cancel rejected: target lookup failed");
                return;
            }
        }
    };
    if let Err(err) = crate::agent_exec::authorize_and_cancel_from_origin(
        state,
        &origin,
        &agent,
        &request_id,
    )
    .await
    {
        warn!(
            %origin_agent_id,
            %request_id,
            %target,
            force,
            %err,
            "rc:rpc.cancel rejected or undeliverable"
        );
    }
}

async fn maybe_mint_exec_offline_cap(
    state: &FleetState,
    tenant_id: ObjectId,
    origin_agent_id: ObjectId,
    target_agent: &meshharbor_remote_control::models::Agent,
    caller_display: &str,
) -> Option<String> {
    use meshharbor_remote_control::models::{ConsentMode, OsKind, exec_limits};
    use meshharbor_remote_control::offline_cap::{
        DEFAULT_OFFLINE_CAP_TTL_SECS, OFFLINE_CAP_AUDIENCE, OfflineCapClaims, VERB_EXEC,
    };
    let target_id = target_agent.id?;
    // External-Access Zero-Trust Containment: NEVER mint offline capabilities
    // for an externally contained (receive-only) origin agent (fail closed!).
    let now_dt = meshharbor_id::now_ms_truncated();
    match meshharbor_core::containment::is_agent_contained(&state.core, origin_agent_id, now_dt)
        .await
    {
        Ok(false) => {}
        _ => return None,
    }
    let origin_agent = state
        .agents
        .find_live_in_tenant(tenant_id, origin_agent_id)
        .await
        .ok()?;
    if origin_agent.external_contained {
        return None;
    }
    let tenant = state.core.tenants.find_by_id(tenant_id).await.ok()?;
    if !tenant.settings.offline_access {
        return None;
    }
    // Offline exec never routes through the Windows SYSTEM service claim path.
    if tenant.settings.exec_require_system && matches!(target_agent.os, OsKind::Windows) {
        return None;
    }
    let overlay_nodes = meshharbor_services::dao::overlay_node::OverlayNodeDao::new(&state.core.db);
    let origin_node = overlay_nodes
        .find_live_by_agent(tenant_id, origin_agent_id)
        .await
        .ok()??;
    let target_node = overlay_nodes
        .find_live_by_agent(tenant_id, target_id)
        .await
        .ok()??;
    if origin_node.network_id != target_node.network_id {
        return None;
    }
    let policy = target_agent.exec_policy.clone();
    let consent = match policy.effective_consent_mode() {
        ConsentMode::Auto => "auto",
        _ => "prompt",
    };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut cap_exp = now_secs.saturating_add(DEFAULT_OFFLINE_CAP_TTL_SECS);
    let mut max_timeout_ms = exec_limits::MAX_TIMEOUT_MS;
    for check_aid in [origin_agent_id, target_id] {
        match crate::device_invite::grant_for_agent(state, check_aid).await {
            Ok(None) => {}
            Ok(Some(grant)) => {
                let until_secs = (grant.access_until.timestamp_millis().max(0) / 1000) as u64;
                if until_secs <= now_secs {
                    return None;
                }
                cap_exp = cap_exp.min(until_secs);
                let rem_ms = until_secs.saturating_sub(now_secs).saturating_mul(1000);
                max_timeout_ms = max_timeout_ms.min(rem_ms);
            }
            Err(_) => {
                // Fail closed when temporary-invitation status cannot be confirmed.
                return None;
            }
        }
    }
    if max_timeout_ms == 0 {
        return None;
    }
    let claims = OfflineCapClaims {
        aud: OFFLINE_CAP_AUDIENCE.to_string(),
        verb: VERB_EXEC.to_string(),
        net: origin_node.network_id.to_hex(),
        tid: tenant_id.to_hex(),
        tgt: target_id.to_hex(),
        org: origin_agent_id.to_hex(),
        opk: origin_node.wg_public_key,
        caller: caller_display.to_string(),
        jti: ObjectId::new().to_hex(),
        iat: now_secs,
        exp: cap_exp,
        ssh_account_mode: None,
        ssh_account: None,
        ssh_max_session_secs: None,
        exec_shells: Some(policy.shells),
        exec_run_as: Some(policy.run_as.wire().to_string()),
        exec_max_timeout_ms: Some(max_timeout_ms),
        consent_mode: Some(consent.to_string()),
        origin_exposure_epoch: Some(origin_agent.external_exposure_epoch),
    };
    match state.core.offline_cap.mint(&claims) {
        Ok(tok) => Some(tok),
        Err(e) => {
            warn!(%tenant_id, %target_id, error = %e, "failed to mint exec offline_cap");
            None
        }
    }
}

/// Persist a device's [`ClientMsg::ConfigStatus`] onto its agent row.
///
/// Last-report-wins rather than a collection: unlike `ssh_activity` there is
/// no history worth keeping here — an operator asks "did this land?", which is
/// a question about the CURRENT desired revision. The trail of who asked for
/// what already exists in `config_audit`, on the authoritative side.
///
/// ⚠️ `reported_at` is stamped HERE, not taken off the wire. A device's clock
/// is not a fact the control plane should inherit — a skewed host would
/// otherwise be able to make its report look newer (or older) than it is.
#[allow(clippy::too_many_arguments)]
async fn record_config_report(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    revision: u64,
    outcome: meshharbor_remote_control::models::ConfigOutcome,
    live: Vec<String>,
    needs_restart: Vec<String>,
    detail: Option<String>,
) {
    use meshharbor_remote_control::models::ConfigReport;

    // Re-clamped on receipt: a bound that exists only on the reporting side is
    // not a bound, since the reporting side is the untrusted one.
    let detail = detail.map(|mut d| {
        if d.chars().count() > ConfigReport::MAX_DETAIL {
            d = d.chars().take(ConfigReport::MAX_DETAIL).collect();
            d.push('…');
        }
        d
    });
    let report = ConfigReport {
        revision,
        outcome,
        live,
        needs_restart,
        detail,
        reported_at: meshharbor_id::now_ms_truncated(),
    };
    if let Err(e) = state
        .agents
        .record_config_report(tenant_id, agent_id, &report)
        .await
    {
        warn!(%agent_id, %e, "config report write failed");
    }
}

/// Process-local map binding an in-flight device-originated `RpcExecRequest`
/// `(origin_agent_id, request_id)` to `(seq, target_tenant_id, target_agent_id)`
/// so `RpcCancel` always targets the exact resolved device and overlapping
/// duplicate requests cannot clobber or prematurely evict live bindings.
type InFlightOriginExecMap = dashmap::DashMap<(ObjectId, String), (u64, ObjectId, ObjectId)>;

static IN_FLIGHT_ORIGIN_EXECS: std::sync::OnceLock<InFlightOriginExecMap> =
    std::sync::OnceLock::new();
static IN_FLIGHT_ORIGIN_EXEC_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

fn inflight_origin_execs() -> &'static InFlightOriginExecMap {
    IN_FLIGHT_ORIGIN_EXECS.get_or_init(dashmap::DashMap::new)
}

fn lookup_inflight_origin_exec(
    origin_agent_id: ObjectId,
    request_id: &str,
) -> Option<(ObjectId, ObjectId)> {
    inflight_origin_execs()
        .get(&(origin_agent_id, request_id.to_string()))
        .map(|entry| {
            let (_, tid, aid) = *entry.value();
            (tid, aid)
        })
}

struct InFlightOriginExecGuard {
    key: (ObjectId, String),
    seq: u64,
}

impl InFlightOriginExecGuard {
    fn try_register(
        origin_agent_id: ObjectId,
        request_id: String,
        target_tenant_id: ObjectId,
        target_agent_id: ObjectId,
    ) -> Option<Self> {
        let key = (origin_agent_id, request_id);
        let seq = IN_FLIGHT_ORIGIN_EXEC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match inflight_origin_execs().entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(_) => None,
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert((seq, target_tenant_id, target_agent_id));
                Some(Self { key, seq })
            }
        }
    }
}

impl Drop for InFlightOriginExecGuard {
    fn drop(&mut self) {
        inflight_origin_execs().remove_if(&self.key, |_, v| v.0 == self.seq);
    }
}

/// One candidate device returned when a target selector matches multiple live
/// devices and fails closed with disambiguation hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbiguousTarget {
    pub agent_id: ObjectId,
    pub tenant_id: ObjectId,
    pub name: String,
    pub owner_label: String,
}

/// Result of authoritative operator target resolution (`mh exec`, `mh ssh`,
/// `mh cp`, and `rc:rpc.cancel`).
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum TargetLookup {
    Found(Agent),
    NotFound,
    Ambiguous(Vec<AmbiguousTarget>),
}

/// Format an immutable, copy-pasteable ambiguity error listing each matched
/// candidate as `<owner>/<name> (<tenant_id>/<agent_id>)`.
pub fn format_ambiguous_target(target: &str, matches: &[AmbiguousTarget]) -> String {
    let hints: Vec<String> = matches
        .iter()
        .map(|m| {
            if m.owner_label.trim().is_empty() {
                format!("{} ({}/{})", m.name, m.tenant_id.to_hex(), m.agent_id.to_hex())
            } else {
                format!(
                    "{}/{} ({}/{})",
                    m.owner_label,
                    m.name,
                    m.tenant_id.to_hex(),
                    m.agent_id.to_hex()
                )
            }
        })
        .collect();
    format!(
        "multiple devices match {target:?}: {} — qualify with `<owner>/<name>` or `<tenant_id>/<agent_id>`",
        hints.join(", ")
    )
}

#[derive(Clone)]
struct CrossTenantMeta {
    owner_label: String,
    owner_username: Option<String>,
    owner_email: Option<String>,
    tenant_slug: Option<String>,
    tenant_name: Option<String>,
}

fn to_ambiguous(agents: &[Agent], meta: &std::collections::HashMap<ObjectId, CrossTenantMeta>) -> Vec<AmbiguousTarget> {
    let mut out: Vec<AmbiguousTarget> = agents
        .iter()
        .filter_map(|a| {
            let aid = a.id?;
            let owner_label = meta
                .get(&aid)
                .map(|m| m.owner_label.clone())
                .unwrap_or_default();
            Some(AmbiguousTarget {
                agent_id: aid,
                tenant_id: a.tenant_id,
                name: a.name.clone(),
                owner_label,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        a.owner_label
            .to_ascii_lowercase()
            .cmp(&b.owner_label.to_ascii_lowercase())
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.tenant_id.cmp(&b.tenant_id))
            .then_with(|| a.agent_id.cmp(&b.agent_id))
    });
    out
}

/// Pure complete own-tenant matching ladder (no 500-row cap, ambiguity is terminal).
fn resolve_local_agent_candidates(
    agents: &[Agent],
    target: &str,
    allow_guest: bool,
) -> TargetLookup {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return TargetLookup::NotFound;
    }
    let live: Vec<&Agent> = agents
        .iter()
        .filter(|a| a.deleted_at.is_none() && a.status != AgentStatus::Quarantined)
        .collect();
    if let Ok(oid) = ObjectId::parse_str(trimmed) {
        let mut id_hits: Vec<Agent> = live
            .iter()
            .copied()
            .filter(|a| a.id == Some(oid) && (!a.is_guest || allow_guest))
            .cloned()
            .collect();
        return match id_hits.len() {
            0 => TargetLookup::NotFound,
            1 => TargetLookup::Found(id_hits.remove(0)),
            _ => TargetLookup::Ambiguous(to_ambiguous(&id_hits, &std::collections::HashMap::new())),
        };
    }

    // Bare name/display_name lookup: exclude guests for non-superadmin, and
    // prefer non-guest matches first even for superadmin so noisy guest names
    // never shadow permanent own-tenant devices.
    let pick = |pool: &[&Agent]| -> TargetLookup {
        let exact: Vec<Agent> = pool
            .iter()
            .copied()
            .filter(|a| a.name == trimmed)
            .cloned()
            .collect();
        if exact.len() == 1 {
            return TargetLookup::Found(exact.into_iter().next().unwrap());
        }
        if exact.len() > 1 {
            return TargetLookup::Ambiguous(to_ambiguous(&exact, &std::collections::HashMap::new()));
        }
        let ci_name: Vec<Agent> = pool
            .iter()
            .copied()
            .filter(|a| a.name.eq_ignore_ascii_case(trimmed))
            .cloned()
            .collect();
        if ci_name.len() == 1 {
            return TargetLookup::Found(ci_name.into_iter().next().unwrap());
        }
        if ci_name.len() > 1 {
            return TargetLookup::Ambiguous(to_ambiguous(
                &ci_name,
                &std::collections::HashMap::new(),
            ));
        }
        let exact_display: Vec<Agent> = pool
            .iter()
            .copied()
            .filter(|a| a.display_name.as_deref().map(str::trim) == Some(trimmed))
            .cloned()
            .collect();
        if exact_display.len() == 1 {
            return TargetLookup::Found(exact_display.into_iter().next().unwrap());
        }
        if exact_display.len() > 1 {
            return TargetLookup::Ambiguous(to_ambiguous(
                &exact_display,
                &std::collections::HashMap::new(),
            ));
        }
        let ci_display: Vec<Agent> = pool
            .iter()
            .copied()
            .filter(|a| {
                a.display_name
                    .as_deref()
                    .is_some_and(|d| d.trim().eq_ignore_ascii_case(trimmed))
            })
            .cloned()
            .collect();
        match ci_display.len() {
            0 => TargetLookup::NotFound,
            1 => TargetLookup::Found(ci_display.into_iter().next().unwrap()),
            _ => TargetLookup::Ambiguous(to_ambiguous(
                &ci_display,
                &std::collections::HashMap::new(),
            )),
        }
    };

    let non_guest: Vec<&Agent> = live.iter().copied().filter(|a| !a.is_guest).collect();
    match pick(&non_guest) {
        TargetLookup::NotFound if allow_guest => {
            let guests: Vec<&Agent> = live.iter().copied().filter(|a| a.is_guest).collect();
            pick(&guests)
        }
        other => other,
    }
}

/// Pure cross-tenant matching ladder for verified superadmin management devices.
///
/// Order:
/// - 3a: exact 24-hex `agent_id` (includes guests)
/// - 3b: `<qualifier>/<device>` matching owner username/email/tenant slug/tenant id
/// - 3c: bare exact `name` -> CI `name` -> CI `display_name` (EXCLUDES guests!)
fn resolve_cross_tenant_candidates(
    agents: &[Agent],
    meta: &std::collections::HashMap<ObjectId, CrossTenantMeta>,
    target: &str,
) -> TargetLookup {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return TargetLookup::NotFound;
    }
    let live: Vec<&Agent> = agents
        .iter()
        .filter(|a| a.deleted_at.is_none() && a.status != AgentStatus::Quarantined)
        .collect();

    // 3a: exact 24-hex agent_id (includes guests)
    if let Ok(oid) = ObjectId::parse_str(trimmed) {
        let mut hits: Vec<Agent> = live
            .iter()
            .copied()
            .filter(|a| a.id == Some(oid))
            .cloned()
            .collect();
        return match hits.len() {
            0 => TargetLookup::NotFound,
            1 => TargetLookup::Found(hits.remove(0)),
            _ => TargetLookup::Ambiguous(to_ambiguous(&hits, meta)),
        };
    }

    // 3b: `<qualifier>/<device>`
    if let Some((q_raw, dev_raw)) = trimmed.split_once('/') {
        let q = q_raw.trim();
        let dev = dev_raw.trim();
        if q.is_empty() || dev.is_empty() {
            return TargetLookup::NotFound;
        }
        let dev_oid = ObjectId::parse_str(dev).ok();
        let qualifier_matches = |a: &Agent| -> bool {
            if a.tenant_id.to_hex().eq_ignore_ascii_case(q) {
                return true;
            }
            let Some(aid) = a.id else { return false };
            let Some(m) = meta.get(&aid) else {
                return false;
            };
            m.owner_username
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(q))
                || m.owner_email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(q))
                || m.tenant_slug
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(q))
                || m.tenant_name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(q))
        };
        let scoped: Vec<&Agent> = live
            .iter()
            .copied()
            .filter(|a| qualifier_matches(a))
            .collect();
        if let Some(oid) = dev_oid {
            let mut hits: Vec<Agent> = scoped
                .iter()
                .copied()
                .filter(|a| a.id == Some(oid))
                .cloned()
                .collect();
            return match hits.len() {
                0 => TargetLookup::NotFound,
                1 => TargetLookup::Found(hits.remove(0)),
                _ => TargetLookup::Ambiguous(to_ambiguous(&hits, meta)),
            };
        }
        let match_qualified_pool = |pool: &[&Agent]| -> TargetLookup {
            let exact: Vec<Agent> = pool
                .iter()
                .copied()
                .filter(|a| a.name == dev)
                .cloned()
                .collect();
            if exact.len() == 1 {
                return TargetLookup::Found(exact.into_iter().next().unwrap());
            }
            if exact.len() > 1 {
                return TargetLookup::Ambiguous(to_ambiguous(&exact, meta));
            }
            let ci_name: Vec<Agent> = pool
                .iter()
                .copied()
                .filter(|a| a.name.eq_ignore_ascii_case(dev))
                .cloned()
                .collect();
            if ci_name.len() == 1 {
                return TargetLookup::Found(ci_name.into_iter().next().unwrap());
            }
            if ci_name.len() > 1 {
                return TargetLookup::Ambiguous(to_ambiguous(&ci_name, meta));
            }
            let exact_display: Vec<Agent> = pool
                .iter()
                .copied()
                .filter(|a| a.display_name.as_deref().map(str::trim) == Some(dev))
                .cloned()
                .collect();
            if exact_display.len() == 1 {
                return TargetLookup::Found(exact_display.into_iter().next().unwrap());
            }
            if exact_display.len() > 1 {
                return TargetLookup::Ambiguous(to_ambiguous(&exact_display, meta));
            }
            let ci_display: Vec<Agent> = pool
                .iter()
                .copied()
                .filter(|a| {
                    a.display_name
                        .as_deref()
                        .is_some_and(|d| d.trim().eq_ignore_ascii_case(dev))
                })
                .cloned()
                .collect();
            match ci_display.len() {
                0 => TargetLookup::NotFound,
                1 => TargetLookup::Found(ci_display.into_iter().next().unwrap()),
                _ => TargetLookup::Ambiguous(to_ambiguous(&ci_display, meta)),
            }
        };
        let non_guest: Vec<&Agent> = scoped.iter().copied().filter(|a| !a.is_guest).collect();
        return match match_qualified_pool(&non_guest) {
            TargetLookup::NotFound => {
                // Qualified `<owner>/<device>` may explicitly target a guest
                // discovered via `--access guest` (bare names still exclude guests).
                let guests: Vec<&Agent> = scoped.iter().copied().filter(|a| a.is_guest).collect();
                match_qualified_pool(&guests)
            }
            other => other,
        };
    }

    // 3c: bare `name` (exact -> CI) -> bare `display_name` (CI), EXCLUDING guests!
    let non_guest: Vec<&Agent> = live.iter().copied().filter(|a| !a.is_guest).collect();
    let exact: Vec<Agent> = non_guest
        .iter()
        .copied()
        .filter(|a| a.name == trimmed)
        .cloned()
        .collect();
    if exact.len() == 1 {
        return TargetLookup::Found(exact.into_iter().next().unwrap());
    }
    if exact.len() > 1 {
        return TargetLookup::Ambiguous(to_ambiguous(&exact, meta));
    }
    let ci_name: Vec<Agent> = non_guest
        .iter()
        .copied()
        .filter(|a| a.name.eq_ignore_ascii_case(trimmed))
        .cloned()
        .collect();
    if ci_name.len() == 1 {
        return TargetLookup::Found(ci_name.into_iter().next().unwrap());
    }
    if ci_name.len() > 1 {
        return TargetLookup::Ambiguous(to_ambiguous(&ci_name, meta));
    }
    let exact_display: Vec<Agent> = non_guest
        .iter()
        .copied()
        .filter(|a| a.display_name.as_deref().map(str::trim) == Some(trimmed))
        .cloned()
        .collect();
    if exact_display.len() == 1 {
        return TargetLookup::Found(exact_display.into_iter().next().unwrap());
    }
    if exact_display.len() > 1 {
        return TargetLookup::Ambiguous(to_ambiguous(&exact_display, meta));
    }
    let ci_display: Vec<Agent> = non_guest
        .iter()
        .copied()
        .filter(|a| {
            a.display_name
                .as_deref()
                .is_some_and(|d| d.trim().eq_ignore_ascii_case(trimmed))
        })
        .cloned()
        .collect();
    match ci_display.len() {
        0 => TargetLookup::NotFound,
        1 => TargetLookup::Found(ci_display.into_iter().next().unwrap()),
        _ => TargetLookup::Ambiguous(to_ambiguous(&ci_display, meta)),
    }
}

/// Authoritative, ambiguity-aware target resolver shared by `mh exec`, `mh ssh`,
/// `mh cp`, and `rc:rpc.cancel`.
///
/// Precedence:
/// 1. Explicit `<24-hex-tid>/<24-hex-aid>` (cross-tenant strictly requires
///    verified `superadmin_management_device_checked` + `grants::access(..., cap)`).
/// 2. Complete own-tenant resolution via `list_all_active_for_tenant` (no 500-row
///    cap; DB error or local ambiguity is TERMINAL and never falls through).
/// 3. Cross-tenant fallback ONLY when step 2 returned `NotFound` AND the origin
///    passes `superadmin_management_device_checked` (zero existence oracle for
///    non-superadmin / non-management origins).
pub async fn resolve_operator_agent_target(
    state: &FleetState,
    origin: &Agent,
    target: &str,
    cap: meshharbor_core::grants::Capability,
) -> Result<TargetLookup, meshharbor_core::ApiError> {
    use meshharbor_core::grants;
    use meshharbor_services::dao::base::{DaoError, map_pg_err};
    use sqlx::Row;

    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Ok(TargetLookup::NotFound);
    }
    let user = origin.owner_user_id;
    let Some(source) = origin.id else {
        return Ok(TargetLookup::NotFound);
    };

    // Check superadmin management-device proof lazily and cache within this call.
    let mut cached_superadmin: Option<Option<grants::platform::SuperadminDeviceProof>> = None;
    async fn check_superadmin(
        core: &meshharbor_core::Core,
        user: ObjectId,
        origin_tenant: ObjectId,
        source: ObjectId,
        slot: &mut Option<Option<grants::platform::SuperadminDeviceProof>>,
    ) -> Result<bool, meshharbor_core::ApiError> {
        if let Some(v) = *slot {
            return Ok(v.is_some());
        }
        let proof = grants::platform::superadmin_management_device_checked(
            core,
            user,
            origin_tenant,
            source,
        )
        .await?;
        *slot = Some(proof);
        Ok(proof.is_some())
    }

    // 1. Explicit `<24-hex-tid>/<24-hex-aid>`
    if let Some((org, device)) = trimmed
        .split_once('/')
        .filter(|(org, device)| org.len() == 24 && device.len() == 24)
        && let (Ok(tid), Ok(aid)) = (ObjectId::parse_str(org), ObjectId::parse_str(device))
    {
        if tid == origin.tenant_id {
            match state.agents.find_live_in_tenant(tid, aid).await {
                Ok(a) if a.status != AgentStatus::Quarantined => {
                    if a.is_guest
                        && !check_superadmin(
                            &state.core,
                            user,
                            origin.tenant_id,
                            source,
                            &mut cached_superadmin,
                        )
                        .await?
                    {
                        return Ok(TargetLookup::NotFound);
                    }
                    return Ok(TargetLookup::Found(a));
                }
                Ok(_) | Err(DaoError::NotFound) => return Ok(TargetLookup::NotFound),
                Err(e) => return Err(e.into()),
            }
        }
        if !check_superadmin(
            &state.core,
            user,
            origin.tenant_id,
            source,
            &mut cached_superadmin,
        )
        .await?
        {
            return Ok(TargetLookup::NotFound);
        }
        if !grants::access(&state.core, tid, user, Some(source), aid)
            .await
            .allows(cap)
        {
            return Ok(TargetLookup::NotFound);
        }
        let target_tenant_active = state
            .tenants
            .find_by_id(tid)
            .await
            .is_ok_and(|t| t.deleted_at.is_none() && !t.is_archived);
        if !target_tenant_active {
            return Ok(TargetLookup::NotFound);
        }
        return match state.agents.find_live_in_tenant(tid, aid).await {
            Ok(a) if a.status != AgentStatus::Quarantined => Ok(TargetLookup::Found(a)),
            Ok(_) | Err(DaoError::NotFound) => Ok(TargetLookup::NotFound),
            Err(e) => Err(e.into()),
        };
    }

    // 2. Complete own-tenant resolution FIRST (no 500-row cap; DB error or
    //    local ambiguity is TERMINAL).
    if let Ok(oid) = ObjectId::parse_str(trimmed) {
        match state.agents.find_live_in_tenant(origin.tenant_id, oid).await {
            Ok(a) if a.status != AgentStatus::Quarantined => {
                if a.is_guest
                    && !check_superadmin(
                        &state.core,
                        user,
                        origin.tenant_id,
                        source,
                        &mut cached_superadmin,
                    )
                    .await?
                {
                    return Ok(TargetLookup::NotFound);
                }
                return Ok(TargetLookup::Found(a));
            }
            Ok(_) | Err(DaoError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    } else {
        let local_agents = state
            .agents
            .list_all_active_for_tenant(origin.tenant_id)
            .await?;
        let allow_local_guest = local_agents.iter().any(|a| a.is_guest)
            && check_superadmin(
                &state.core,
                user,
                origin.tenant_id,
                source,
                &mut cached_superadmin,
            )
            .await
            .unwrap_or(false);
        match resolve_local_agent_candidates(&local_agents, trimmed, allow_local_guest) {
            TargetLookup::Found(a) => return Ok(TargetLookup::Found(a)),
            TargetLookup::Ambiguous(m) => return Ok(TargetLookup::Ambiguous(m)),
            TargetLookup::NotFound => {}
        }
        // MagicDNS label lookup in own tenant (also terminal on DB error).
        let node = meshharbor_services::dao::overlay_node::OverlayNodeDao::new(&state.core.db)
            .find_live_agent_by_label(origin.tenant_id, trimmed)
            .await?;
        if let Some(node) = node
            && let meshharbor_remote_control::models::NodeRef::Agent { agent_id } = node.node_ref
        {
            match state
                .agents
                .find_live_in_tenant(origin.tenant_id, agent_id)
                .await
            {
                Ok(a) if a.status != AgentStatus::Quarantined => {
                    if !a.is_guest
                        || check_superadmin(
                            &state.core,
                            user,
                            origin.tenant_id,
                            source,
                            &mut cached_superadmin,
                        )
                        .await?
                    {
                        return Ok(TargetLookup::Found(a));
                    }
                }
                Ok(_) | Err(DaoError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    // 3. Cross-tenant fallback — ONLY for verified superadmin management devices.
    //    Ordinary callers NEVER enter this block (zero existence oracle).
    if !check_superadmin(
        &state.core,
        user,
        origin.tenant_id,
        source,
        &mut cached_superadmin,
    )
    .await?
    {
        return Ok(TargetLookup::NotFound);
    }

    let active_foreign_tids: Vec<ObjectId> = sqlx::query_scalar(
        "SELECT id FROM tenants WHERE deleted_at IS NULL AND NOT is_archived AND id <> $1",
    )
    .bind(origin.tenant_id)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;
    if active_foreign_tids.is_empty() {
        return Ok(TargetLookup::NotFound);
    }
    let foreign_tenants = state.tenants.find_by_ids(&active_foreign_tids).await?;
    let tenant_info: std::collections::HashMap<ObjectId, (String, String)> = foreign_tenants
        .into_iter()
        .filter_map(|t| Some((t.id?, (t.slug, t.name))))
        .collect();

    let foreign_agents: Vec<Agent> = state
        .agents
        .list_all_active()
        .await?
        .into_iter()
        .filter(|a| {
            a.deleted_at.is_none()
                && a.status != AgentStatus::Quarantined
                && tenant_info.contains_key(&a.tenant_id)
        })
        .collect();
    if foreign_agents.is_empty() {
        return Ok(TargetLookup::NotFound);
    }

    let owner_ids: Vec<ObjectId> = foreign_agents
        .iter()
        .map(|a| a.owner_user_id)
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let mut owners: std::collections::HashMap<ObjectId, (Option<String>, Option<String>)> =
        std::collections::HashMap::new();
    let user_rows = sqlx::query(
        "SELECT id, username, email FROM users WHERE id = ANY($1) AND deleted_at IS NULL",
    )
    .bind(&owner_ids)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(map_pg_err)?;
    for ur in user_rows {
        if let Ok(uid) = ur.try_get::<ObjectId, _>("id") {
            let username: String = ur.try_get("username").unwrap_or_default();
            let email: String = ur.try_get("email").unwrap_or_default();
            owners.insert(
                uid,
                (
                    (!username.trim().is_empty()).then_some(username),
                    (!email.trim().is_empty()).then_some(email),
                ),
            );
        }
    }

    let mut meta: std::collections::HashMap<ObjectId, CrossTenantMeta> =
        std::collections::HashMap::with_capacity(foreign_agents.len());
    for a in &foreign_agents {
        let Some(aid) = a.id else { continue };
        let (owner_username, owner_email) = owners
            .get(&a.owner_user_id)
            .cloned()
            .unwrap_or((None, None));
        let (tenant_slug, tenant_name) = tenant_info
            .get(&a.tenant_id)
            .map(|(s, n)| (Some(s.clone()), Some(n.clone())))
            .unwrap_or((None, None));
        let owner_label = owner_username
            .clone()
            .or_else(|| tenant_slug.clone())
            .or_else(|| tenant_name.clone())
            .unwrap_or_else(|| a.owner_user_id.to_hex());
        meta.insert(
            aid,
            CrossTenantMeta {
                owner_label,
                owner_username,
                owner_email,
                tenant_slug,
                tenant_name,
            },
        );
    }

    match resolve_cross_tenant_candidates(&foreign_agents, &meta, trimmed) {
        TargetLookup::Found(agent) => {
            let Some(aid) = agent.id else {
                return Ok(TargetLookup::NotFound);
            };
            if !grants::access(&state.core, agent.tenant_id, user, Some(source), aid)
                .await
                .allows(cap)
            {
                return Ok(TargetLookup::NotFound);
            }
            Ok(TargetLookup::Found(agent))
        }
        other => Ok(other),
    }
}

/// Resolve an exec target within one org: hex agent id first, then an
/// exact-then-case-insensitive device name.
pub async fn resolve_exec_target(
    state: &FleetState,
    tenant_id: ObjectId,
    target: &str,
) -> Option<meshharbor_remote_control::models::Agent> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(oid) = ObjectId::parse_str(trimmed)
        && let Ok(a) = state.agents.find_live_in_tenant(tenant_id, oid).await
        && a.status != AgentStatus::Quarantined
    {
        return Some(a);
    }
    let agents = state.agents.list_all_active_for_tenant(tenant_id).await.ok()?;
    if let TargetLookup::Found(a) = resolve_local_agent_candidates(&agents, trimmed, true) {
        return Some(a);
    }
    let node = meshharbor_services::dao::overlay_node::OverlayNodeDao::new(&state.core.db)
        .find_live_agent_by_label(tenant_id, trimmed)
        .await
        .ok()
        .flatten()?;
    let meshharbor_remote_control::models::NodeRef::Agent { agent_id } = node.node_ref else {
        return None;
    };
    state
        .agents
        .find_live_in_tenant(tenant_id, agent_id)
        .await
        .ok()
        .filter(|a| a.status != AgentStatus::Quarantined)
}

/// The agent's measured regions ordered by RTT (nearest first) — the
/// load-aware fallback ladder handed to the Hub alongside `relay_home`.
pub fn prefs_from_rtt(results: &[RelayRegionRtt]) -> Vec<String> {
    let mut measured: Vec<(u32, &str)> = results
        .iter()
        .filter_map(|r| r.rtt_ms.map(|ms| (ms, r.region.as_str())))
        .collect();
    measured.sort_unstable();
    measured.into_iter().map(|(_, r)| r.to_string()).collect()
}

/// Parse the next inbound WS text frame as [`ClientMsg`]. Skips non-text frames.
async fn read_next_rc(
    socket_rx: &mut futures::stream::SplitStream<WebSocket>,
) -> Option<ClientMsg> {
    while let Some(msg) = socket_rx.next().await {
        match msg {
            Ok(Message::Text(text)) => {
                if let Ok(parsed) = serde_json::from_str::<ClientMsg>(&text) {
                    return Some(parsed);
                }
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            _ => continue,
        }
    }
    None
}

/// Forwards [`ServerMsg`] values from a Hub-owned [`mpsc::Receiver`] to a
/// WebSocket sink. Exits when the channel closes or a send fails.
pub async fn pump_server_messages(
    mut rx: mpsc::Receiver<ServerMsg>,
    socket_tx: Arc<Mutex<SplitSink<WebSocket, Message>>>,
) {
    while let Some(msg) = rx.recv().await {
        let json = match serde_json::to_string(&msg) {
            Ok(s) => s,
            Err(e) => {
                warn!(%e, "serializing ServerMsg failed");
                continue;
            }
        };
        let mut guard = socket_tx.lock().await;
        if guard.send(Message::text(json)).await.is_err() {
            break;
        }
    }
}

/// Wrapper coupling an outbound WebSocket sink with the RAII byte-budget
/// reservations for every frame accepted into or flushing through the sink's
/// buffers (Board B #1).
///
/// Field declaration order is intentional: Rust drops `sink` BEFORE
/// `in_flight_reservations`, ensuring socket buffers are disposed before any
/// retained transport accounting is released.
pub struct GuardedSocketSink<S> {
    sink: S,
    in_flight_reservations: Vec<crate::hub::TerminalRelayReservation>,
}

impl<S> GuardedSocketSink<S> {
    pub fn new(sink: S) -> Self {
        Self {
            sink,
            in_flight_reservations: Vec::new(),
        }
    }

    pub fn in_flight_reservation_count(&self) -> usize {
        self.in_flight_reservations.len()
    }

    /// Send one WebSocket frame while attaching any accompanying
    /// [`crate::hub::TerminalRelayReservation`] to [`GuardedSocketSink`] BEFORE
    /// writing to the underlying sink.
    ///
    /// Retained reservations are cleared ONLY after both `send` and `flush`
    /// return `Ok(())`. If the send future is cancelled/aborted mid-write OR
    /// returns `Err(_)`, reservations remain owned by [`GuardedSocketSink`]
    /// until either a subsequent flush completes cleanly or the sink (and its
    /// internal buffers) is dropped.
    pub async fn send_with_reservation<E>(
        &mut self,
        item: Message,
        reservation: Option<crate::hub::TerminalRelayReservation>,
    ) -> Result<(), E>
    where
        S: futures::Sink<Message, Error = E> + Unpin,
    {
        if let Some(res) = reservation {
            self.in_flight_reservations.push(res);
        }
        self.sink.send(item).await?;
        self.sink.flush().await?;
        self.in_flight_reservations.clear();
        Ok(())
    }

    /// Send a control/protocol frame (`Pong`, `Close`, etc.) without dropping
    /// any previously buffered reservations unless the sink flushes cleanly.
    pub async fn send_frame<E>(&mut self, item: Message) -> Result<(), E>
    where
        S: futures::Sink<Message, Error = E> + Unpin,
    {
        self.send_with_reservation(item, None).await
    }

    /// Flush buffered frames on the underlying sink and release retained
    /// reservations ONLY when flush succeeds.
    pub async fn flush<E>(&mut self) -> Result<(), E>
    where
        S: futures::Sink<Message, Error = E> + Unpin,
    {
        self.sink.flush().await?;
        self.in_flight_reservations.clear();
        Ok(())
    }
}

/// Owns both halves of a [`futures::StreamExt::split`] socket while enforcing
/// strict disposal ordering across normal teardown, early return, future
/// cancellation, and panic/unwind (Board B #1).
///
/// Field declaration order is load-bearing: Rust drops struct fields top to
/// bottom, so `rx` (`SplitStream`) ALWAYS drops BEFORE `tx`
/// (`Arc<Mutex<GuardedSocketSink<SplitSink>>>`). Even when a background pump
/// task holds an `Arc` clone of `tx`, `tx`'s strong count cannot reach zero
/// until after `rx` has released the receive half's `BiLock` reference; when
/// the final `Arc` drops, [`GuardedSocketSink`] drops its `SplitSink` (the
/// final `BiLock` owner, disposing the underlying socket and its buffered
/// output) strictly before dropping `in_flight_reservations`.
pub struct GuardedSplitSocket<S, Item = Message> {
    rx: futures::stream::SplitStream<S>,
    tx: Arc<Mutex<GuardedSocketSink<futures::stream::SplitSink<S, Item>>>>,
}

impl<S, Item> GuardedSplitSocket<S, Item>
where
    S: futures::Stream + futures::Sink<Item>,
{
    pub fn new(socket: S) -> Self {
        let (raw_tx, rx) = socket.split();
        Self {
            rx,
            tx: Arc::new(Mutex::new(GuardedSocketSink::new(raw_tx))),
        }
    }

    pub fn rx_mut(&mut self) -> &mut futures::stream::SplitStream<S> {
        &mut self.rx
    }

    pub fn tx(&self) -> &Arc<Mutex<GuardedSocketSink<futures::stream::SplitSink<S, Item>>>> {
        &self.tx
    }

    pub fn tx_clone(&self) -> Arc<Mutex<GuardedSocketSink<futures::stream::SplitSink<S, Item>>>> {
        Arc::clone(&self.tx)
    }

    pub fn parts_mut(
        &mut self,
    ) -> (
        &mut futures::stream::SplitStream<S>,
        &Arc<Mutex<GuardedSocketSink<futures::stream::SplitSink<S, Item>>>>,
    ) {
        (&mut self.rx, &self.tx)
    }
}

/// RAII guard that aborts the background outbound socket pump task if the
/// owning agent-socket handler future is cancelled or unwinds before reaching
/// explicit teardown (Board B #1).
struct AbortPumpOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortPumpOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn abort(&self) {
        if let Some(handle) = &self.0 {
            handle.abort();
        }
    }

    async fn abort_and_join(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl<T> Drop for AbortPumpOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Outbound agent WebSocket sink abstraction implemented by
/// [`GuardedSocketSink`] (production) and raw `futures::Sink<Message>` test
/// sinks.
pub trait AgentOutboundSink: Unpin + Send {
    type Error: Send;

    fn send_envelope_frame(
        &mut self,
        item: Message,
        reservation: Option<crate::hub::TerminalRelayReservation>,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send;
}

impl<S> AgentOutboundSink for GuardedSocketSink<S>
where
    S: futures::Sink<Message> + Unpin + Send,
    S::Error: Send,
{
    type Error = S::Error;

    fn send_envelope_frame(
        &mut self,
        item: Message,
        reservation: Option<crate::hub::TerminalRelayReservation>,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        self.send_with_reservation(item, reservation)
    }
}

impl<S> AgentOutboundSink for S
where
    S: futures::Sink<Message> + Unpin + Send,
    S::Error: Send,
{
    type Error = S::Error;

    async fn send_envelope_frame(
        &mut self,
        item: Message,
        reservation: Option<crate::hub::TerminalRelayReservation>,
    ) -> Result<(), Self::Error> {
        let res = self.send(item).await;
        let res = match res {
            Ok(()) => self.flush().await,
            Err(e) => Err(e),
        };
        drop(reservation);
        res
    }
}

async fn send_agent_outbound_envelope<S>(
    envelope: crate::hub::AgentOutboundEnvelope,
    socket_tx: &Arc<Mutex<S>>,
) -> bool
where
    S: AgentOutboundSink,
{
    let crate::hub::AgentOutboundEnvelope { msg, reservation } = envelope;
    let json = match serde_json::to_string(&msg) {
        Ok(s) => s,
        Err(e) => {
            warn!(%e, "serializing ServerMsg failed");
            drop(reservation);
            return true;
        }
    };
    let mut guard = socket_tx.lock().await;
    // Board B #1: Transfer `reservation` into `GuardedSocketSink` BEFORE
    // `send`/`flush` so aborting this future or hitting a sink error retains
    // byte-budget accounting until actual flush or socket-buffer disposal.
    guard
        .send_envelope_frame(Message::text(json), reservation)
        .await
        .is_ok()
}

/// Forwards both control [`ServerMsg`] values (prioritized so heartbeats,
/// RPCs, and `Goodbye` are never starved) AND bounded terminal relay
/// [`crate::hub::AgentOutboundEnvelope`] items to an agent WebSocket sink,
/// holding each frame's [`crate::hub::TerminalRelayReservation`] inside
/// [`GuardedSocketSink`] across JSON serialization, write-lock acquisition,
/// awaited `ws.send(...)`, cancellation, and error paths until actual flush or
/// socket-buffer disposal (Board B #1).
pub async fn pump_agent_server_messages<S>(
    mut control_rx: mpsc::Receiver<ServerMsg>,
    terminal_lane: Option<Arc<crate::hub::TerminalRelayOutboundLane>>,
    socket_tx: Arc<Mutex<S>>,
) where
    S: AgentOutboundSink,
{
    let Some(lane) = terminal_lane else {
        while let Some(msg) = control_rx.recv().await {
            let env = crate::hub::AgentOutboundEnvelope {
                msg,
                reservation: None,
            };
            if !send_agent_outbound_envelope(env, &socket_tx).await {
                break;
            }
        }
        return;
    };

    loop {
        let envelope = tokio::select! {
            biased;
            maybe_ctrl = control_rx.recv() => {
                match maybe_ctrl {
                    Some(msg) => crate::hub::AgentOutboundEnvelope {
                        msg,
                        reservation: None,
                    },
                    None => break,
                }
            }
            maybe_term = lane.recv_envelope() => {
                match maybe_term {
                    Some(env) => env,
                    None => {
                        // Terminal lane closed (e.g. displacement / kick): still drain any
                        // queued control messages (such as `ServerMsg::Goodbye`) until `control_rx` closes.
                        while let Some(msg) = control_rx.recv().await {
                            let env = crate::hub::AgentOutboundEnvelope {
                                msg,
                                reservation: None,
                            };
                            if !send_agent_outbound_envelope(env, &socket_tx).await {
                                return;
                            }
                        }
                        break;
                    }
                }
            }
        };
        if !send_agent_outbound_envelope(envelope, &socket_tx).await {
            break;
        }
    }
    lane.close();
}

/// Resolve an agent's uppercase ISO-3166-1 alpha-2 country code from its live
/// observed connection IP first, falling back to persisted `Agent.public_ip`
/// and then any public literal IP in `static_endpoints`.
pub fn agent_effective_country(
    state: &FleetState,
    agent: &meshharbor_remote_control::models::Agent,
) -> Option<String> {
    effective_country_from_sources(
        state,
        agent.id,
        agent.public_ip.as_deref(),
        &agent.peer_relay_policy.static_endpoints,
    )
}

pub fn effective_country_from_sources(
    state: &FleetState,
    agent_id: Option<ObjectId>,
    persisted_public_ip: Option<&str>,
    static_endpoints: &[String],
) -> Option<String> {
    let live_ip = agent_id.and_then(|id| state.rc_hub.agent_live_public_ip(id));
    let persisted_ip = persisted_public_ip
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .and_then(meshharbor_core::user_analytics::canonical_public_ip);
    if let Some(ip) = live_ip.or(persisted_ip)
        && let Some(cc) = state.core.geoip.security_lookup(ip).country_code
    {
        return Some(cc.to_ascii_uppercase());
    }
    for ep in static_endpoints {
        if let Ok(sa) = ep.parse::<std::net::SocketAddr>()
            && let Some(ip) = meshharbor_core::user_analytics::canonical_public_ip(sa.ip())
            && let Some(cc) = state.core.geoip.security_lookup(ip).country_code
        {
            return Some(cc.to_ascii_uppercase());
        }
    }
    None
}

/// FR-138 — resolve GeoIP country code (uppercase ISO-3166 alpha-2) for a physical public IP.
pub fn physical_ip_country(state: &FleetState, physical_public_ip: Option<&str>) -> Option<String> {
    let ip = physical_public_ip
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .and_then(meshharbor_core::user_analytics::canonical_public_ip)?;
    state
        .core
        .geoip
        .security_lookup(ip)
        .country_code
        .map(|c| c.to_ascii_uppercase())
}

/// FR-138 — pick the canonical public IP used to resolve a device's display
/// location (`country_code`/`country`/`region`/`city` + P6 `lat`/`lon`/`accuracy_radius_km`/`geo_level`).
///
/// When `physical_public_ip` is a valid public IP observed within the freshness
/// window (`physical_egress_is_fresh`), display location follows the physical
/// egress so a VPN exit does not misplace the device on the map; otherwise it
/// falls back to `fallback_egress_ip` (the existing live/persisted/node IP).
pub fn display_location_ip(
    physical_public_ip: Option<&str>,
    physical_seen_at_ms: Option<i64>,
    fallback_egress_ip: Option<std::net::IpAddr>,
    now_ms: i64,
) -> Option<std::net::IpAddr> {
    if meshharbor_remote_control::models::physical_egress_is_fresh(physical_seen_at_ms, now_ms)
        && let Some(phys_ip) = physical_public_ip
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .and_then(meshharbor_core::user_analytics::canonical_public_ip)
    {
        return Some(phys_ip);
    }
    fallback_egress_ip
}

/// FR-138 — resolve a device's display [`meshharbor_core::user_analytics::GeoIpLocation`]
/// through [`display_location_ip`]. Used by every device listing that fills
/// display location and P6 coordinates so location follows fresh physical egress
/// instead of a VPN exit.
pub fn lookup_display_location(
    geoip: &meshharbor_core::user_analytics::GeoIp,
    physical_public_ip: Option<&str>,
    physical_seen_at_ms: Option<i64>,
    fallback_egress_ip: Option<std::net::IpAddr>,
    now_ms: i64,
) -> meshharbor_core::user_analytics::GeoIpLocation {
    display_location_ip(
        physical_public_ip,
        physical_seen_at_ms,
        fallback_egress_ip,
        now_ms,
    )
    .map(|ip| geoip.lookup_location(ip))
    .unwrap_or_default()
}

/// FR-138 — unified zone resolution for a full [`Agent`] row.
///
/// Every server surface (connect policy, management path, Hub ICE policy, device listings,
/// zone assignments, relay views) calls through this or [`resolve_zone_from_fields_with_source`].
pub fn resolve_agent_zone_with_source<'a>(
    state: &FleetState,
    zones: &'a [meshharbor_remote_control::models::NetworkZone],
    agent: &meshharbor_remote_control::models::Agent,
    fallback_egress_country: Option<&str>,
) -> (
    meshharbor_remote_control::models::DeviceZoneResolution<'a>,
    Option<meshharbor_remote_control::models::ZoneSource>,
) {
    resolve_zone_from_fields_with_source(
        state,
        zones,
        agent.id,
        agent.pinned_zone_id.as_deref(),
        agent.physical_public_ip.as_deref(),
        agent.physical_seen_at.map(|dt| dt.timestamp_millis()),
        agent.public_ip.as_deref(),
        &agent.peer_relay_policy.static_endpoints,
        fallback_egress_country,
        agent.capabilities.default_route_vpn,
        agent.last_clean_zone_id.as_deref(),
        meshharbor_id::now_ms_truncated().timestamp_millis(),
    )
}

/// FR-138 — unified zone resolution from projected agent fields (e.g. account directory aggregate).
#[allow(clippy::too_many_arguments)]
pub fn resolve_zone_from_fields_with_source<'a>(
    state: &FleetState,
    zones: &'a [meshharbor_remote_control::models::NetworkZone],
    agent_id: Option<ObjectId>,
    pinned_zone_id: Option<&str>,
    physical_public_ip: Option<&str>,
    physical_seen_at_ms: Option<i64>,
    persisted_public_ip: Option<&str>,
    static_endpoints: &[String],
    fallback_egress_country: Option<&str>,
    default_route_vpn: bool,
    last_clean_zone_id: Option<&str>,
    now_ms: i64,
) -> (
    meshharbor_remote_control::models::DeviceZoneResolution<'a>,
    Option<meshharbor_remote_control::models::ZoneSource>,
) {
    let phys_cc = physical_ip_country(state, physical_public_ip);
    let egress_cc =
        effective_country_from_sources(state, agent_id, persisted_public_ip, static_endpoints)
            .or_else(|| fallback_egress_country.map(|c| c.to_ascii_uppercase()));
    meshharbor_remote_control::models::resolve_device_zone_with_source(
        zones,
        &meshharbor_remote_control::models::DeviceZoneInputs {
            pinned_zone_id,
            physical_country: phys_cc.as_deref(),
            physical_seen_at_ms,
            egress_country: egress_cc.as_deref(),
            default_route_vpn,
            last_clean_zone_id,
            now_ms,
        },
    )
}

/// FR-138 — persist `last_clean_zone_id` when an agent has a verified non-VPN Auto zone
/// (`AutoPhysical` or `AutoEgressIp`). Never records a centre zone or a VPN fallback zone.
pub async fn maybe_record_clean_zone(
    state: &FleetState,
    agent_id: ObjectId,
    agent: &meshharbor_remote_control::models::Agent,
    zones: &[meshharbor_remote_control::models::NetworkZone],
) {
    use meshharbor_remote_control::models::{DeviceZoneResolution, ZoneSource};
    if zones.is_empty() {
        return;
    }
    let (res, src) = resolve_zone_from_fields_with_source(
        state,
        zones,
        agent.id,
        None,
        agent.physical_public_ip.as_deref(),
        agent.physical_seen_at.map(|dt| dt.timestamp_millis()),
        agent.public_ip.as_deref(),
        &agent.peer_relay_policy.static_endpoints,
        None,
        agent.capabilities.default_route_vpn,
        agent.last_clean_zone_id.as_deref(),
        meshharbor_id::now_ms_truncated().timestamp_millis(),
    );
    if let (
        DeviceZoneResolution::Resolved(z),
        Some(ZoneSource::AutoPhysical | ZoneSource::AutoEgressIp),
    ) = (res, src)
        && !z.is_centre
        && agent.last_clean_zone_id.as_deref() != Some(z.id.as_str())
        && let Err(e) = state
            .agents
            .update_last_clean_zone(agent_id, &z.id, meshharbor_id::now_ms_truncated())
            .await
    {
        warn!(%agent_id, %e, "agent update_last_clean_zone failed");
    }
}

async fn maybe_record_clean_zone_for_tenant(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    known_agent: Option<&mut Agent>,
) {
    use meshharbor_remote_control::models::{DeviceZoneResolution, ZoneSource};
    let net_dao = meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db);
    let Ok(Some(net)) = net_dao.find_for_tenant(tenant_id).await else {
        return;
    };
    if net.zones.is_empty() {
        return;
    }
    if let Some(agent) = known_agent {
        let now = meshharbor_id::now_ms_truncated();
        let (res, src) = resolve_zone_from_fields_with_source(
            state,
            &net.zones,
            agent.id,
            None,
            agent.physical_public_ip.as_deref(),
            agent.physical_seen_at.map(|dt| dt.timestamp_millis()),
            agent.public_ip.as_deref(),
            &agent.peer_relay_policy.static_endpoints,
            None,
            agent.capabilities.default_route_vpn,
            agent.last_clean_zone_id.as_deref(),
            now.timestamp_millis(),
        );
        if let (
            DeviceZoneResolution::Resolved(z),
            Some(ZoneSource::AutoPhysical | ZoneSource::AutoEgressIp),
        ) = (res, src)
            && !z.is_centre
            && agent.last_clean_zone_id.as_deref() != Some(z.id.as_str())
        {
            match state
                .agents
                .update_last_clean_zone(agent_id, &z.id, now)
                .await
            {
                Ok(_) => {
                    agent.last_clean_zone_id = Some(z.id.clone());
                    agent.last_clean_zone_at = Some(now);
                }
                Err(e) => {
                    warn!(%agent_id, %e, "agent update_last_clean_zone failed");
                }
            }
        }
    } else if let Ok(agent) = state.agents.find_live_in_tenant(tenant_id, agent_id).await {
        maybe_record_clean_zone(state, agent_id, &agent, &net.zones).await;
    }
}

/// Effective zone + ICE authorization tuple used to detect whether an agent's
/// IP roam or VPN flag flip actually changed its zone authorization or ICE policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EffectiveAgentZonePolicy {
    pub resolved_zone_id: Option<String>,
    pub unresolved_strict: bool,
    pub ice_strict: bool,
    pub ice_allowed_countries: std::collections::BTreeSet<String>,
    /// For serving relays, country changes can affect `zone_infra_countries` of
    /// zones referencing this relay as a gateway.
    pub relay_country: Option<String>,
}

pub(crate) fn effective_agent_zone_policy(
    state: &FleetState,
    net: &meshharbor_remote_control::models::OverlayNetwork,
    agent: &meshharbor_remote_control::models::Agent,
    approved_relays: &[meshharbor_remote_control::models::Agent],
) -> EffectiveAgentZonePolicy {
    use meshharbor_remote_control::models::DeviceZoneResolution;
    let res = resolve_agent_zone_with_source(state, &net.zones, agent, None).0;
    let (resolved_zone_id, unresolved_strict) = match res {
        DeviceZoneResolution::Resolved(z) => (Some(z.id.clone()), false),
        DeviceZoneResolution::UnresolvedStrict => (None, true),
        DeviceZoneResolution::Unconfigured => (None, false),
    };
    let ice = compute_ice_policy_from_snapshot(state, Some(net), agent, approved_relays);
    let relay_country = if agent.peer_relay_policy.serve {
        agent_effective_country(state, agent)
    } else {
        None
    };
    EffectiveAgentZonePolicy {
        resolved_zone_id,
        unresolved_strict,
        ice_strict: ice.strict,
        ice_allowed_countries: ice.allowed_countries.into_iter().collect(),
        relay_country,
    }
}

/// Process-local registry of each serving relay node's actual live UDP listener
/// port (synced by `network::org_relay` on join/leave) so `fleet::socket`
/// reconnect replays and `network::network_zones` live pushes derive identical
/// `backbone_endpoints` for the same composite revision.
static RELAY_LISTENER_PORTS: std::sync::LazyLock<dashmap::DashMap<ObjectId, u16>> =
    std::sync::LazyLock::new(dashmap::DashMap::new);

/// Record or clear the actual bound relay UDP port for overlay node `node_id`.
pub fn record_relay_listener_port(node_id: ObjectId, port: Option<u16>) {
    match port.filter(|&p| p != 0) {
        Some(p) => {
            RELAY_LISTENER_PORTS.insert(node_id, p);
        }
        None => {
            RELAY_LISTENER_PORTS.remove(&node_id);
        }
    }
}

/// Look up the actual bound relay UDP port for overlay node `node_id`.
pub fn relay_listener_port(node_id: ObjectId) -> Option<u16> {
    RELAY_LISTENER_PORTS.get(&node_id).map(|e| *e.value())
}

/// Unified effective relay listener port for `node` (falls back to
/// `DEFAULT_RELAY_PORT` when no custom port is live).
pub fn effective_relay_listener_port(
    node: &meshharbor_remote_control::models::OverlayNode,
) -> u16 {
    node.id
        .and_then(relay_listener_port)
        .unwrap_or(meshharbor_remote_control::models::peer_relay_limits::DEFAULT_RELAY_PORT)
}

/// Unified canonical dialable `ip:port` list for a relay node: preserves source
/// tier priority (`srflx > LAN > trickled > static`) while canonicalizing
/// candidate ordering within each dynamic tier via `BTreeSet` so reordered
/// advertisements never produce spurious diffs.
///
/// Returns `Err(())` if any configured static endpoint fails SSRF/global-unicast
/// validation (matching `org_relay::relay_endpoints` fail-closed semantics).
pub fn canonical_relay_node_endpoints(
    node: &meshharbor_remote_control::models::OverlayNode,
    port: u16,
    static_endpoints: &[String],
) -> Result<Vec<String>, ()> {
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    let mut out: Vec<String> = Vec::new();
    let mut push = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    for tier in [&node.srflx_endpoints, &node.lan_endpoints, &node.endpoints] {
        let mut canonical_tier = BTreeSet::new();
        for cand in tier {
            if let Ok(sa) = cand.parse::<SocketAddr>()
                && meshharbor_core::net::is_global_unicast(&sa.ip())
            {
                canonical_tier.insert(SocketAddr::new(sa.ip(), port).to_string());
            }
        }
        for ep in canonical_tier {
            push(ep);
        }
    }
    for s in static_endpoints {
        let sa: SocketAddr = s.parse().map_err(|_| ())?;
        if !meshharbor_core::net::is_global_unicast(&sa.ip()) {
            return Err(());
        }
        push(sa.to_string());
    }
    Ok(out)
}

/// FR-138 — refresh clean history, zone revision, Hub ICE policy, overlay policy, and management
/// paths when an agent's `default_route_vpn` flag flips mid-connection via heartbeat.
async fn on_agent_vpn_flag_changed(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    prev_default_route_vpn: bool,
) {
    let net_dao = meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db);
    let Ok(Some(net)) = net_dao.find_for_tenant(tenant_id).await else {
        return;
    };
    if net.zones.is_empty() {
        return;
    }
    let approved_relays = state.agents.list_relay_approved(tenant_id).await.ok();
    let before_agent = state.agents.find_live_in_tenant(tenant_id, agent_id).await.ok();
    let before_policy = match (before_agent.as_ref(), approved_relays.as_ref()) {
        (Some(agent), Some(relays)) => {
            let mut prev = agent.clone();
            prev.capabilities.default_route_vpn = prev_default_route_vpn;
            Some(effective_agent_zone_policy(state, &net, &prev, relays))
        }
        _ => None,
    };
    if let Some(agent) = before_agent.as_ref() {
        maybe_record_clean_zone(state, agent_id, agent, &net.zones).await;
    }
    let after_agent = state.agents.find_live_in_tenant(tenant_id, agent_id).await.ok();
    let after_policy = match (after_agent.as_ref(), approved_relays.as_ref()) {
        (Some(agent), Some(relays)) => {
            Some(effective_agent_zone_policy(state, &net, agent, relays))
        }
        _ => None,
    };
    // 3-state outcome: NEVER treat a transient DB read error (`Unknown`) as
    // `ConfirmedChanged` and bump `zone_revision`/`auth_revision` in a loop.
    match classify_vpn_policy_diff(before_policy.as_ref(), after_policy.as_ref()) {
        ZonePolicyDiff::ConfirmedUnchanged => {
            crate::management_path::sync_tenant_management_paths(state, tenant_id).await;
            return;
        }
        ZonePolicyDiff::Unknown => {
            warn!(
                %tenant_id, %agent_id,
                "on_agent_vpn_flag_changed: transient DB error reading zone policy; skipping revision bump"
            );
            return;
        }
        ZonePolicyDiff::ConfirmedChanged => {}
    }
    let committed_auth_revision = match net_dao.bump_zone_revision(tenant_id).await {
        Ok(updated) => updated.auth_revision.max(1),
        Err(e) => {
            warn!(%tenant_id, %agent_id, %e, "on_agent_vpn_flag_changed: bump_zone_revision failed");
            net.auth_revision.max(1)
        }
    };
    if let ConnectZoneSnapshot::Consistent { ice_policy, .. } =
        load_consistent_connect_zone_and_relay_state(state, tenant_id, agent_id, after_agent.as_ref())
            .await
    {
        if state
            .rc_hub
            .set_agent_zone_ice_policy(agent_id, ice_policy.clone())
        {
            state
                .rc_hub
                .push_relay_regions_for_agent(tenant_id, agent_id);
        }
        let countries_vec: Vec<String> = ice_policy.allowed_countries.iter().cloned().collect();
        crate::ctrl::publish_rc_ctrl(
            state,
            "zone_policy",
            serde_json::json!({
                "tenant_id": tenant_id.to_hex(),
                "agent_id": agent_id.to_hex(),
                "policy_revision": ice_policy.policy_revision,
                "strict": ice_policy.strict,
                "allowed_countries": countries_vec,
                "zone": ice_policy.zone_json().0,
                "zones": ice_policy.zone_json().1,
            }),
        )
        .await;
    }
    let sync_payload = serde_json::json!({
        "db": state.core.db.name(),
        "tenant_id": tenant_id.to_hex(),
        "auth_revision": committed_auth_revision,
        "reason": "zone_policy",
        "agent_id": agent_id.to_hex(),
    });
    // Redis skips this pod's own envelope (self-echo guard), so reconcile locally too.
    crate::ctrl::dispatch_local_overlay_ctrl(
        state.core.db.name(),
        "overlay_policy_sync",
        sync_payload.clone(),
    );
    crate::ctrl::publish_rc_ctrl(state, "overlay_policy_sync", sync_payload).await;
    crate::management_path::sync_tenant_management_paths(state, tenant_id).await;
}

/// Monotonically increasing composite revision for `ServerMsg::PeerRelayServe`
/// combining the tenant's topology/zone revision (`zone_revision`) and the
/// relay's own policy revision (`peer_relay_revision`).
pub const fn effective_peer_relay_serve_revision(
    zone_revision: u64,
    peer_relay_revision: u64,
) -> u64 {
    (zone_revision << 24) | (peer_relay_revision & 0xFF_FFFF)
}

fn valid_connect_backbone_endpoint(s: &str, tenant_cidr: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    let Ok(endpoint) = s.parse::<SocketAddr>() else {
        return false;
    };
    if endpoint.port() == 0 {
        return false;
    }
    let Ok(network) = tenant_cidr.parse::<ipnet::IpNet>() else {
        return false;
    };
    if network.contains(&endpoint.ip()) {
        return false;
    }
    match endpoint.ip() {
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

// Built once per connect and matched at once: boxing the large variant would buy nothing.
#[allow(clippy::large_enum_variant)]
enum ConnectZoneSnapshot {
    Consistent {
        zone_revision: u64,
        has_net: bool,
        ice_policy: crate::hub::AgentZoneIcePolicy,
        peer_relay_serve: (bool, u64, Vec<String>),
        /// FR-128 — `(direct, entries)` for `rc:agent.management_path`.
        management_path: (bool, Vec<String>),
        /// FR-128 — the gateway's attestation key, when it runs an entry.
        entry_key: Option<meshharbor_remote_control::management_entry::EntryKey>,
    },
    Superseded,
    Failed,
}

pub(crate) fn compute_ice_policy_from_snapshot(
    state: &FleetState,
    net: Option<&meshharbor_remote_control::models::OverlayNetwork>,
    agent: &meshharbor_remote_control::models::Agent,
    approved_relays: &[meshharbor_remote_control::models::Agent],
) -> crate::hub::AgentZoneIcePolicy {
    use meshharbor_remote_control::models::{CrossZoneMode, DeviceZoneResolution};
    let Some(net) = net else {
        return crate::hub::AgentZoneIcePolicy {
            policy_revision: 0,
            strict: false,
            ..Default::default()
        };
    };
    if net.zones.is_empty() {
        return crate::hub::AgentZoneIcePolicy {
            policy_revision: net.zone_revision,
            strict: false,
            ..Default::default()
        };
    }
    // FR-121 — every policy carries the tenant's zones, for the session route.
    let zones = crate::hub::zone_route_infos(&net.zones);
    match resolve_agent_zone_with_source(state, &net.zones, agent, None).0 {
        DeviceZoneResolution::Unconfigured => crate::hub::AgentZoneIcePolicy {
            policy_revision: net.zone_revision,
            strict: false,
            ..Default::default()
        },
        DeviceZoneResolution::UnresolvedStrict => crate::hub::AgentZoneIcePolicy {
            policy_revision: net.zone_revision,
            strict: true,
            zones,
            ..Default::default()
        },
        DeviceZoneResolution::Resolved(zone) => {
            let strict = zone.cross_zone_mode == CrossZoneMode::RouterOnly;
            let gateway_countries = zone.gateway_relay_ids.iter().filter_map(|gw_hex| {
                let gw_id = ObjectId::parse_str(gw_hex).ok()?;
                let gw = approved_relays.iter().find(|r| r.id == Some(gw_id))?;
                agent_effective_country(state, gw)
            });
            let allowed_countries =
                crate::hub::zone_infra_countries(&zone.auto_countries, gateway_countries);
            crate::hub::AgentZoneIcePolicy {
                policy_revision: net.zone_revision,
                strict,
                allowed_countries,
                zone: Some(zone.id.clone()),
                zones,
            }
        }
    }
}

/// Fail closed when an explicit backbone edge's target relay is absent from
/// `relays_by_id` (revoked/unapproved/missing) or disallowed by the symmetric
/// same-zone relay allowlist.
fn explicit_connect_backbone_edge_allowed<'a, 'z, F>(
    own_id: ObjectId,
    own_policy: &meshharbor_remote_control::models::PeerRelayPolicy,
    own_zone_id: Option<&str>,
    tid: ObjectId,
    relays_by_id: &std::collections::HashMap<ObjectId, &'a meshharbor_remote_control::models::Agent>,
    target_zone_of: F,
) -> bool
where
    F: FnOnce(&'a meshharbor_remote_control::models::Agent) -> Option<&'z str>,
{
    let Some(target) = relays_by_id.get(&tid) else {
        return false;
    };
    meshharbor_remote_control::models::same_zone_relay_pair_allowed(
        own_id,
        own_policy,
        own_zone_id,
        tid,
        &target.peer_relay_policy,
        target_zone_of(target),
    )
}

fn compute_connect_backbone_endpoints(
    state: &FleetState,
    net: Option<&meshharbor_remote_control::models::OverlayNetwork>,
    agent: &meshharbor_remote_control::models::Agent,
    approved_relays: &[meshharbor_remote_control::models::Agent],
    relay_nodes: &std::collections::HashMap<
        ObjectId,
        meshharbor_remote_control::models::OverlayNode,
    >,
) -> Vec<String> {
    use meshharbor_core::user_analytics::canonical_public_ip;
    use meshharbor_remote_control::models::{
        DeviceZoneResolution, MAX_PEER_RELAY_BACKBONE_EDGES, peer_relay_limits as limits,
    };
    use std::net::{IpAddr, SocketAddr};

    if !agent.peer_relay_policy.serve {
        return Vec::new();
    }
    let Some(own_id) = agent.id else {
        return Vec::new();
    };
    let overlay_cidr = net
        .map(|n| n.cidr.as_str())
        .unwrap_or(meshharbor_remote_control::models::OverlayNetwork::DEFAULT_CIDR);
    let own_zone_id = net.filter(|n| !n.zones.is_empty()).and_then(|n| {
        resolve_agent_zone_with_source(state, &n.zones, agent, None)
            .0
            .resolved_zone_id()
    });
    let relays_by_id: std::collections::HashMap<ObjectId, &meshharbor_remote_control::models::Agent> =
        approved_relays
            .iter()
            .filter_map(|r| r.id.map(|id| (id, r)))
            .collect();
    let mut out: Vec<String> = Vec::new();
    let mut explicit_targets = std::collections::HashSet::new();
    for edge in agent
        .peer_relay_policy
        .approved_backbone_edges
        .iter()
        .take(MAX_PEER_RELAY_BACKBONE_EDGES)
    {
        let Ok(tid) = ObjectId::parse_str(&edge.relay_agent_id) else {
            continue;
        };
        explicit_targets.insert(tid);
        if !explicit_connect_backbone_edge_allowed(
            own_id,
            &agent.peer_relay_policy,
            own_zone_id,
            tid,
            &relays_by_id,
            |target| {
                net.filter(|n| !n.zones.is_empty()).and_then(|n| {
                    resolve_agent_zone_with_source(state, &n.zones, target, None)
                        .0
                        .resolved_zone_id()
                })
            },
        ) {
            continue;
        }
        if valid_connect_backbone_endpoint(&edge.endpoint, overlay_cidr)
            && !out.contains(&edge.endpoint)
        {
            out.push(edge.endpoint.clone());
        }
    }
    let Some(net) = net else {
        return out;
    };
    if net.zones.is_empty() {
        return out;
    }
    let DeviceZoneResolution::Resolved(own_zone) =
        resolve_agent_zone_with_source(state, &net.zones, agent, None).0
    else {
        return out;
    };
    let auto_links = state.core.settings.app.relay_auto_links_effective();
    // Sort relays deterministically by `agent_id` so Mongo cursor order jitter
    // cannot shuffle synthesized `backbone_endpoints` between reconnects and live pushes.
    let mut ordered_relays: Vec<&meshharbor_remote_control::models::Agent> =
        approved_relays.iter().collect();
    ordered_relays.sort_by_key(|p| p.id);
    // Each other relay's valid endpoints, and whether it shares our zone.
    let mut per_relay: Vec<(bool, Vec<String>)> = Vec::new();
    for peer in ordered_relays {
        let Some(peer_aid) = peer.id else { continue };
        if peer_aid == own_id || explicit_targets.contains(&peer_aid) {
            continue;
        }
        let DeviceZoneResolution::Resolved(peer_zone) =
            resolve_agent_zone_with_source(state, &net.zones, peer, None).0
        else {
            continue;
        };
        if !meshharbor_remote_control::models::same_zone_relay_pair_allowed(
            own_id,
            &agent.peer_relay_policy,
            Some(own_zone.id.as_str()),
            peer_aid,
            &peer.peer_relay_policy,
            Some(peer_zone.id.as_str()),
        ) {
            continue;
        }
        let same_zone = peer_zone.id == own_zone.id;
        // FR-125: with auto links a relay may dial any other relay, in any
        // zone. Mirrors `effective_backbone_endpoints_from_consistent_parts`
        // in the network module: a reconnect must be told exactly what a live
        // push would tell it, or the daemon keeps it (same revision).
        if !same_zone && !auto_links {
            continue;
        }
        let mut candidate_eps: Vec<String> = Vec::new();
        if let Some(node) = relay_nodes.get(&peer_aid) {
            let port = effective_relay_listener_port(node);
            if let Ok(eps) = canonical_relay_node_endpoints(
                node,
                port,
                &peer.peer_relay_policy.static_endpoints,
            ) {
                candidate_eps.extend(eps);
            }
        } else {
            candidate_eps.extend(peer.peer_relay_policy.static_endpoints.iter().cloned());
        }
        if candidate_eps.is_empty()
            && let Some(pub_ip) = peer
                .public_ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .and_then(canonical_public_ip)
        {
            candidate_eps.push(SocketAddr::new(pub_ip, limits::DEFAULT_RELAY_PORT).to_string());
        }
        let valid: Vec<String> = candidate_eps
            .into_iter()
            .filter(|ep| valid_connect_backbone_endpoint(ep, overlay_cidr))
            .collect();
        per_relay.push((same_zone, valid));
    }
    let push = |out: &mut Vec<String>, ep: &String| {
        if out.len() < MAX_PEER_RELAY_BACKBONE_EDGES && !out.contains(ep) {
            out.push(ep.clone());
        }
    };
    // The pre-FR-125 entries first — each same-zone relay's first endpoint.
    for (same_zone, valid) in &per_relay {
        if *same_zone && let Some(ep) = valid.first() {
            push(&mut out, ep);
        }
    }
    // FR-125: then up to four endpoints per relay; a crossing only ever
    // dials a public address.
    if auto_links {
        for (same_zone, valid) in &per_relay {
            for ep in valid
                .iter()
                .filter(|ep| {
                    *same_zone
                        || ep
                            .parse::<SocketAddr>()
                            .is_ok_and(|sa| meshharbor_core::net::is_global_unicast(&sa.ip()))
                })
                .take(4)
            {
                push(&mut out, ep);
            }
        }
    }
    out
}

async fn load_consistent_connect_zone_and_relay_state(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    known_agent: Option<&Agent>,
) -> ConnectZoneSnapshot {
    let net_dao = meshharbor_services::dao::overlay_network::OverlayNetworkDao::new(&state.core.db);
    let node_dao = meshharbor_services::dao::overlay_node::OverlayNodeDao::new(&state.core.db);
    for attempt in 0..5 {
        let net1 = match net_dao.find_for_tenant(tenant_id).await {
            Ok(n) => n,
            Err(_) => return ConnectZoneSnapshot::Failed,
        };
        let fresh_agent = match (attempt, known_agent) {
            (0, Some(a)) => a.clone(),
            _ => match state.agents.find_live_in_tenant(tenant_id, agent_id).await {
                Ok(a) => a,
                Err(_) => return ConnectZoneSnapshot::Failed,
            },
        };
        let has_zones = net1.as_ref().is_some_and(|n| !n.zones.is_empty());
        let need_approved_relays = has_zones
            || (fresh_agent.peer_relay_policy.serve
                && !fresh_agent.peer_relay_policy.approved_backbone_edges.is_empty());
        let approved_relays = if need_approved_relays {
            match state.agents.list_relay_approved(tenant_id).await {
                Ok(rows) => rows,
                Err(_) => return ConnectZoneSnapshot::Failed,
            }
        } else {
            Vec::new()
        };
        let mut relay_nodes = std::collections::HashMap::new();
        if has_zones && fresh_agent.peer_relay_policy.serve {
            let peer_machines: Vec<String> = approved_relays
                .iter()
                .filter(|p| p.id.is_some_and(|id| id != agent_id))
                .map(|p| p.machine_id.clone())
                .collect();
            let Ok(mut by_machine) = node_dao
                .find_live_by_tenant_and_machines(tenant_id, &peer_machines)
                .await
            else {
                return ConnectZoneSnapshot::Failed;
            };
            for peer in &approved_relays {
                let Some(peer_aid) = peer.id else { continue };
                if peer_aid == agent_id {
                    continue;
                }
                if let Some(node) = by_machine.remove(&peer.machine_id) {
                    relay_nodes.insert(peer_aid, node);
                }
            }
        }
        let net2 = match net_dao.find_for_tenant(tenant_id).await {
            Ok(n) => n,
            Err(_) => return ConnectZoneSnapshot::Failed,
        };
        let consistent = match (&net1, &net2) {
            (None, None) => true,
            (Some(a), Some(b)) => a.zone_revision == b.zone_revision,
            _ => false,
        };
        if !consistent {
            continue;
        }
        let zone_revision = net1.as_ref().map(|n| n.zone_revision).unwrap_or(0);
        let ice_policy =
            compute_ice_policy_from_snapshot(state, net1.as_ref(), &fresh_agent, &approved_relays);
        let endpoints = compute_connect_backbone_endpoints(
            state,
            net1.as_ref(),
            &fresh_agent,
            &approved_relays,
            &relay_nodes,
        );
        let composite_rev =
            effective_peer_relay_serve_revision(zone_revision, fresh_agent.peer_relay_revision);
        // FR-128 — the device's zone entries, at their nodes' public addresses.
        let mut gateway_nodes = std::collections::HashMap::new();
        let entry_gateways = crate::management_path::zone_entry_gateways(
            net1.as_ref(),
            &fresh_agent,
            &ice_policy,
            &approved_relays,
        );
        let mut missing_gw_machines: Vec<String> = Vec::new();
        for gw in &entry_gateways {
            let Some(gw_id) = gw.id else { continue };
            if let Some(node) = relay_nodes.get(&gw_id) {
                gateway_nodes.insert(gw_id, node.clone());
            } else {
                missing_gw_machines.push(gw.machine_id.clone());
            }
        }
        if !missing_gw_machines.is_empty() {
            let Ok(mut by_machine) = node_dao
                .find_live_by_tenant_and_machines(tenant_id, &missing_gw_machines)
                .await
            else {
                return ConnectZoneSnapshot::Failed;
            };
            for gw in &entry_gateways {
                let Some(gw_id) = gw.id else { continue };
                if gateway_nodes.contains_key(&gw_id) {
                    continue;
                }
                if let Some(node) = by_machine.remove(&gw.machine_id) {
                    gateway_nodes.insert(gw_id, node);
                }
            }
        }
        let management_path = crate::management_path::path_for(
            state,
            net1.as_ref(),
            &fresh_agent,
            &ice_policy,
            &approved_relays,
            &gateway_nodes,
        );
        let entry_key = crate::management_path::entry_key(state, net1.as_ref(), &fresh_agent);
        return ConnectZoneSnapshot::Consistent {
            zone_revision,
            has_net: net1.is_some(),
            ice_policy,
            peer_relay_serve: (
                fresh_agent.peer_relay_policy.serve,
                composite_rev,
                endpoints,
            ),
            management_path,
            entry_key,
        };
    }
    ConnectZoneSnapshot::Superseded
}

/// FR-92 — does this agent parse the org's keep-busy policy? Equality on
/// `AgentCaps.input`, never a prefix match.
fn advertises_keep_busy(caps: &meshharbor_remote_control::models::AgentCaps) -> bool {
    caps.input.iter().any(|w| w == "keep-busy")
}

/// FR-92 — read the org's keep-busy deny and hand it to this connection.
/// A failed read sends nothing: the device keeps the value it persisted,
/// which is the conservative outcome for a deny and an allow alike.
async fn push_keep_busy_policy_on_connect(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    known_tenant: Option<&meshharbor_db::models::Tenant>,
    tx: &mpsc::Sender<ServerMsg>,
) {
    let owned_tenant;
    let tenant = match known_tenant {
        Some(t) => t,
        None => match state.tenants.find_by_id(tenant_id).await {
            Ok(t) => {
                owned_tenant = t;
                &owned_tenant
            }
            Err(e) => {
                warn!(%agent_id, %e, "keep-busy: tenant read failed — org policy not pushed");
                return;
            }
        },
    };
    let denied = tenant.settings.keep_busy_denied;
    if tx.try_send(ServerMsg::KeepBusyPolicy { denied }).is_err() {
        debug!(%agent_id, "keep-busy: policy not queued (connection closing)");
    }
}

/// FR-141 — reconcile-on-connect for persistent SSH PTY survival: if the org
/// `remote_ssh_enabled` kill-switch is off or the device's `ssh_policy.mode`
/// is `Off`, push `rc:ssh.revoke` (`scope: "org"`) so surviving detached PTY
/// hosts are terminated even when the flip happened while the agent was offline.
async fn push_ssh_revoke_on_connect_if_disabled(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    known_tenant: Option<&meshharbor_db::models::Tenant>,
    known_agent: Option<&Agent>,
    tx: &mpsc::Sender<ServerMsg>,
) {
    let org_disabled = match known_tenant {
        Some(t) => !t.settings.remote_ssh_enabled,
        None => match state.tenants.find_by_id(tenant_id).await {
            Ok(t) => !t.settings.remote_ssh_enabled,
            Err(e) => {
                warn!(%agent_id, %e, "fr141: tenant read failed — skipping ssh revoke check");
                return;
            }
        },
    };
    let reason = if org_disabled {
        Some("org_ssh_disabled")
    } else if let Some(a) = known_agent {
        (a.ssh_policy.mode == meshharbor_remote_control::models::SshMode::Off)
            .then_some("ssh_policy_disabled")
    } else {
        match state.agents.find_live_in_tenant(tenant_id, agent_id).await {
            Ok(a) if a.ssh_policy.mode == meshharbor_remote_control::models::SshMode::Off => {
                Some("ssh_policy_disabled")
            }
            Ok(_) => None,
            Err(e) => {
                warn!(%agent_id, %e, "fr141: agent read failed — skipping ssh revoke check");
                return;
            }
        }
    };
    if let Some(reason) = reason {
        if tx
            .try_send(ServerMsg::SshRevoke {
                scope: "org".into(),
                principal: None,
                sid: None,
                reason: Some(reason.to_string()),
            })
            .is_err()
        {
            debug!(%agent_id, reason, "fr141: ssh revoke not queued (connection closing)");
        } else {
            info!(%agent_id, reason, "fr141: pushed ssh revoke on connect (SSH disabled)");
        }
        return;
    }
    // Replay any pending per-grant withdrawals persisted in `ssh_active_leases`
    // immediately upon agent reconnect so server restarts or offline windows
    // never drop a durable PTY revocation (`P1-4`, `P1-5`).
    if let Ok(rows) = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT grant_id, revoke_reason \
         FROM ssh_active_leases \
         WHERE tenant_id = $1 AND agent_id = $2 AND status = 'revoking' \
         ORDER BY updated_at ASC \
         LIMIT 256",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_all(state.core.db.pool())
    .await
    {
        for (grant_id, revoke_reason) in rows {
            let reason_str = revoke_reason.unwrap_or_else(|| "ssh_source_revoked".to_string());
            if tx
                .try_send(ServerMsg::SshRevoke {
                    scope: "session".into(),
                    principal: None,
                    sid: Some(grant_id.clone()),
                    reason: Some(reason_str),
                })
                .is_err()
            {
                debug!(%agent_id, %grant_id, "ssh-lease: pending revoke not queued on reconnect");
                break;
            }
            info!(%agent_id, %grant_id, "ssh-lease: replayed persisted session revocation on reconnect");
        }
    }
}

/// The persisted `sys` JSONB payload of a machine sample.
///
/// Hand-built rather than direct struct serialization because the shape is NOT
/// the wire shape: the carrier tallies nest under `transports` to match the
/// rollup queries' `sys->'transports'` paths, and `srflx_count` comes from
/// outside the struct.
///
/// The cost of that choice is real and was paid once: a new `AgentSysStats`
/// field is parsed off the wire and then **silently dropped** unless it is
/// also listed here. `sys_doc_carries_every_counter` below is the guard;
/// extend it when you extend the struct.
fn machine_sys_doc(s: &AgentSysStats, srflx_count: Option<u8>) -> serde_json::Value {
    serde_json::json!({
        "rss_mb": s.rss_mb as i32,
        "cpu_pct": f64::from(s.cpu_pct),
        "net_rx_bytes": s.net_rx_bytes as i64,
        "net_tx_bytes": s.net_tx_bytes as i64,
        "transports": {
            "direct": s.direct as i32,
            "relay": s.relay as i32,
            "derp": s.derp as i32,
        },
        "peer_rtt_ms": s.peer_rtt_ms.map(i64::from),
        // Wave 3 — mesh + tunnel volume.
        "overlay_rx_bytes": s.overlay_rx_bytes as i64,
        "overlay_tx_bytes": s.overlay_tx_bytes as i64,
        "tunnel_rx_bytes": s.tunnel_rx_bytes as i64,
        "tunnel_tx_bytes": s.tunnel_tx_bytes as i64,
        // NAT-traversal coverage. `null` = a pre-feature agent, which must stay
        // distinct from a real 0.
        "srflx_count": srflx_count.map(i64::from),
    })
}

/// One mesh edge as persisted into `stats_mesh`. Same hand-built JSON contract
/// as [`machine_sys_doc`] and the same trap: a new `PeerLink` field vanishes
/// silently unless it is listed here. `mesh_link_doc_carries_every_field` below
/// is the guard.
fn mesh_link_doc(l: &meshharbor_remote_control::signaling::PeerLink) -> serde_json::Value {
    serde_json::json!({
        "node": &l.node,
        "carrier": &l.carrier,
        "rtt_ms": l.rtt_ms.map(i64::from),
        "stalled": l.stalled,
        // Wave 3 per-edge volume.
        "tx": l.tx as i64,
        "rx": l.rx as i64,
        // Wave 4 relay flavour ("turn/udp" / "derp/tcp"); Null on a
        // direct edge or a pre-wave-4 agent.
        "relay": l.relay.clone(),
    })
}

/// The `/ws?role=agent` upgrade (FR-69 P7b, from the host): verify the agent
/// JWT, the affinity key and the row, say why on refusal, then run the loop.
/// The host keeps the `/ws` route and the role gate and hands the token here.
pub async fn ws_upgrade_agent(
    state: FleetState,
    token: String,
    tid: Option<String>,
    entry: Option<String>,
    connection_origin: ConnectionOrigin,
    ws: WebSocketUpgrade,
) -> Response {
    let claims = match state.auth.verify_agent_token(&token) {
        Ok(c) => c,
        Err(_) => {
            return Response::builder()
                .status(401)
                .body("Unauthorized (agent)".into())
                .unwrap();
        }
    };

    // S6 — a present affinity key must match the token's tenant.
    if !tid_matches_claim(&tid, &claims.tenant_id) {
        return Response::builder()
            .status(403)
            .body("tid does not match token tenant".into())
            .unwrap();
    }

    let agent_id = match ObjectId::parse_str(&claims.sub) {
        Ok(id) => id,
        Err(_) => {
            return Response::builder()
                .status(400)
                .body("Invalid agent ID".into())
                .unwrap();
        }
    };
    let tenant_id = match ObjectId::parse_str(&claims.tenant_id) {
        Ok(id) => id,
        Err(_) => {
            return Response::builder()
                .status(400)
                .body("Invalid tenant ID".into())
                .unwrap();
        }
    };

    // Verify the agent still exists and isn't quarantined/deleted before we
    // pump any signalling. One Mongo read per connect is cheap and gives us a
    // clean revocation story without needing a token blacklist.
    //
    // FR-103 — read BEFORE the upgrade, so a token minted before the device
    // was removed (`generation_refusal`) is answered with the same plain 401
    // as an expired one, which the daemon already treats as "auth rejected".
    // Only a LIVE row is judged here: a deleted or quarantined one still
    // upgrades and hears its typed goodbye below, and a failed read falls
    // through to the same read inside the upgrade, as before. So this can
    // only ADD a refusal, never lose one.
    //
    // #2463 — and NO row at all is refused here too, with the same plain 401
    // `auth_agent` gives the HTTP routes for it ("no such device"). FR-51
    // hard-deletes a reaped ephemeral row, so `NotFound` is Mongo's
    // authoritative answer, not a wobble. Before this, the read inside the
    // upgrade failed the same way and dropped the socket with no frame: the
    // daemon read a network fault and reconnected every minute, forever,
    // never hearing that its credential is dead. On 401 it recovers its token
    // once, then waits out its auth ladder (up to an hour) and raises the
    // re-enrollment sentinel. ⚠️ `NotFound` ONLY: any other error (a Mongo
    // blip) still falls through, never reads as "gone".
    let pre_lookup = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        state.agents.find_any_in_tenant(tenant_id, agent_id),
    )
    .await;
    let Ok(pre_lookup) = pre_lookup else {
        return Response::builder()
            .status(503)
            .body("Device lookup timed out".into())
            .unwrap();
    };
    let pre_read = match pre_lookup {
        Ok(row) => Some(row),
        Err(meshharbor_services::dao::base::DaoError::NotFound) => {
            info!(%agent_id, %tenant_id, "refusing agent WS: row gone (a reaped ephemeral device?)");
            return Response::builder()
                .status(401)
                .body("Unauthorized (agent)".into())
                .unwrap();
        }
        Err(_) => None,
    };
    if let Some(row) = &pre_read
        && crate::auth_agent::refusal_reason(row).is_none()
        && let Some(reason) = crate::auth_agent::generation_refusal(
            claims.generation,
            row.token_gen,
            state.settings.rc.token_generation_check,
        )
    {
        info!(%agent_id, reason, row_gen = row.token_gen, "refusing agent WS: token predates the device's removal");
        return Response::builder()
            .status(401)
            .body("Unauthorized (agent)".into())
            .unwrap();
    }
    if state.settings.auth.account_approval.enabled {
        // Reuse the already-loaded `pre_read` row (0 redundant `agents` SELECTs)
        // when available, falling back to `accepted_agent` only if `pre_lookup`
        // suffered a transient error.
        let admission = match pre_read.as_ref() {
            Some(row) => tokio::time::timeout(
                std::time::Duration::from_secs(3),
                validate_loaded_agent_admission(&state, row, claims.generation),
            )
            .await
            .map(|r| r.map(|()| ())),
            None => tokio::time::timeout(
                std::time::Duration::from_secs(3),
                crate::auth_agent::accepted_agent(
                    &state,
                    &claims.sub,
                    &claims.tenant_id,
                    Some(claims.generation),
                ),
            )
            .await
            .map(|r| r.map(|_| ())),
        };
        if !matches!(admission, Ok(Ok(()))) {
            return Response::builder()
                .status(403)
                .body("Device owner admission required".into())
                .unwrap();
        }
    }
    let token_exp = claims.exp;
    let presented_generation = claims.generation;

    // FR-128 / FR-137 — a connection through a zone's management entry: the entry's attestation
    // names the device's own address and records which gateway entry attested it; without one,
    // an entry's address names nobody. Before the upgrade, so the zone observation and
    // `public_ip` only ever see the resolved origin. Bounded like the reads above; a timeout on
    // a connection that carried a token does not fall back to the entry's address.
    let (connection_origin, via_management_entry) = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        crate::management_path::resolve_origin(
            &state,
            tenant_id,
            agent_id,
            entry.as_deref(),
            connection_origin.clone(),
        ),
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(_) if entry.is_some() => {
            warn!(%agent_id, "management entry: attestation check timed out — no address");
            (connection_origin.unattested_entry(), None)
        }
        Err(_) => (connection_origin, None),
    };

    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            // ANY, not live (#1821): the tombstone is what this read is FOR.
            // A removed device must reach the `refusal_reason` arm below and
            // get the typed `rc:goodbye AgentDeleted` it exits 7 on; a bare
            // `NotFound` here drops the socket with no frame, and the daemon
            // reads that as a network fault and reconnects forever. (#2463: a
            // row already gone is refused with 401 before the upgrade; this
            // read meets `NotFound` only when the row went in between.)
            let agent = match pre_read {
                Some(a) => a,
                None => match state.agents.find_any_in_tenant(tenant_id, agent_id).await {
                    Ok(a) => a,
                    Err(e) => {
                        warn!(%agent_id, %e, "agent lookup failed on WS connect");
                        return;
                    }
                },
            };
            // One definition of "this agent may still act", shared with the
            // HTTP ingest routes' `AuthAgent` extractor. This path is the
            // original; the extractor exists because two HTTP routes had
            // silently never grown the equivalent.
            if let Some(reason) = crate::auth_agent::refusal_reason(&agent) {
                // rc.53: push a `ServerMsg::Goodbye { reason: AgentDeleted }`
                // text frame + a Close frame BEFORE dropping the socket so
                // the agent can log a useful "your row was deleted, re-enrol"
                // line instead of an opaque `ws read` (the failure mode
                // WINHOST-B wedged on for hours pre-rc.53). The agent's
                // `handle_server_msg::ServerMsg::Goodbye` arm decides this is
                // fatal + exits with `AGENT_DELETED_EXIT_CODE = 7`, which
                // the SCM supervisor's rc.53 code-7 fast-alarm fires on the
                // FIRST exit.
                info!(%agent_id, reason, "refusing WS with rc:goodbye");
                let goodbye = meshharbor_remote_control::signaling::ServerMsg::Goodbye {
                    reason: meshharbor_remote_control::signaling::AgentCloseReason::AgentDeleted,
                    message: "This agent's server-side row was deleted (or quarantined). \
                          Re-enrol with a fresh enrollment token from the admin UI to \
                          revive (soft-deleted rows rehydrate by (tenant_id, machine_id))."
                        .into(),
                };
                send_goodbye_and_close(socket, &goodbye, 4003, "agent_deleted").await;
                return;
            }
            // FR-103 — what the device list shows as "the credential expires".
            // Best-effort, like the hello write: a failure loses a date, never
            // the connection.
            if let Err(e) = state.agents.stamp_token_exp(agent_id, token_exp).await {
                warn!(%agent_id, %e, "agent token_exp stamp failed");
            }
            // Once a Guest device establishes its first authenticated WS
            // connection, permanently wipe any one-shot guest enrollment nonce
            // so it can never be replayed on `/api/agent/guest-enroll`.
            if agent.is_guest
                && let Err(e) = state.agents.clear_guest_enroll_nonce(agent_id).await
            {
                warn!(%agent_id, %e, "failed to clear guest enrollment nonce on connect");
            }
            // FR-69 P5c — the socket is the fleet module's; the host keeps
            // the upgrade and the role gate (D7), the module runs the loop.
            // Pass the already-loaded `agent` down to eliminate redundant reads.
            let owner_user_id = agent.owner_user_id;
            handle_agent_socket_with_agent(
                state.clone(),
                socket,
                agent_id,
                tenant_id,
                owner_user_id,
                tid,
                connection_origin,
                via_management_entry,
                presented_generation,
                Some(agent),
            )
            .await;
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_requires_actual_presented_generation_even_when_legacy_control_accepts() {
        let owner = ObjectId::new();
        assert!(authority_identity_current(7, 7, owner, owner));
        assert!(!authority_identity_current(6, 7, owner, owner));
        assert!(!authority_identity_current(8, 7, owner, owner));
    }

    #[test]
    fn authority_does_not_relabel_an_old_owner_after_reassignment() {
        assert!(!authority_identity_current(
            7,
            7,
            ObjectId::new(),
            ObjectId::new(),
        ));
    }

    /// Every numeric counter the agent reports must survive into the
    /// persisted document. This test exists because they did not: the
    /// hand-built doc dropped four wave-3 fields for several releases while
    /// the agents dutifully sent them, and nothing anywhere failed — the
    /// dashboards just showed an empty series, which reads exactly like a
    /// fleet that hasn't upgraded yet.
    #[test]
    fn sys_doc_carries_every_counter() {
        let s = AgentSysStats {
            rss_mb: 87,
            cpu_pct: 1.5,
            net_rx_bytes: 1_000,
            net_tx_bytes: 2_000,
            direct: 3,
            relay: 1,
            derp: 1,
            peer_rtt_ms: Some(42),
            overlay_rx_bytes: 4_096,
            overlay_tx_bytes: 8_192,
            tunnel_rx_bytes: 65_536,
            tunnel_tx_bytes: 1_024,
            links: Vec::new(),
        };
        let d = machine_sys_doc(&s, Some(0));

        // The four that were silently dropped.
        assert_eq!(d["overlay_rx_bytes"].as_i64().unwrap(), 4_096);
        assert_eq!(d["overlay_tx_bytes"].as_i64().unwrap(), 8_192);
        assert_eq!(d["tunnel_rx_bytes"].as_i64().unwrap(), 65_536);
        assert_eq!(d["tunnel_tx_bytes"].as_i64().unwrap(), 1_024);

        // …and the ones that already worked, so a refactor can't trade one
        // for another.
        assert_eq!(d["net_rx_bytes"].as_i64().unwrap(), 1_000);
        assert_eq!(d["rss_mb"].as_i64().unwrap(), 87);
        assert_eq!(d["transports"]["direct"].as_i64().unwrap(), 3);
        // A measured zero must persist as 0, never as absent — "can't
        // hole-punch" and "didn't report" are different facts.
        assert_eq!(d["srflx_count"].as_i64().unwrap(), 0);
    }

    /// Every `PeerLink` field must survive into the persisted edge — same
    /// silent-drop trap as the sys doc, same guard discipline.
    #[test]
    fn mesh_link_doc_carries_every_field() {
        let l = meshharbor_remote_control::signaling::PeerLink {
            node: "6a1f00000000000000000001".into(),
            carrier: "relay".into(),
            rtt_ms: Some(87),
            stalled: true,
            tx: 512,
            rx: 0,
            relay: Some("turn/udp".into()),
        };
        let d = mesh_link_doc(&l);
        assert_eq!(d["node"].as_str().unwrap(), "6a1f00000000000000000001");
        assert_eq!(d["carrier"].as_str().unwrap(), "relay");
        assert_eq!(d["rtt_ms"].as_i64().unwrap(), 87);
        assert!(d["stalled"].as_bool().unwrap());
        assert_eq!(d["tx"].as_i64().unwrap(), 512);
        assert_eq!(d["rx"].as_i64().unwrap(), 0);
        assert_eq!(d["relay"].as_str().unwrap(), "turn/udp");
    }

    #[test]
    fn composite_peer_relay_serve_revision_advances_monotonically_on_zone_or_policy_bump() {
        let r0 = effective_peer_relay_serve_revision(0, 1);
        let r1 = effective_peer_relay_serve_revision(1, 1);
        let r2 = effective_peer_relay_serve_revision(1, 2);
        let r3 = effective_peer_relay_serve_revision(2, 2);
        assert_eq!(r0, 1);
        assert!(r1 > r0);
        assert!(r2 > r1);
        assert!(r3 > r2);
        // A higher `zone_revision` strictly dominates any lower `zone_revision`
        // regardless of the relay's 24-bit `peer_relay_revision`.
        assert!(
            effective_peer_relay_serve_revision(5, 1)
                > effective_peer_relay_serve_revision(4, 0xFF_FFFF)
        );
    }

    #[test]
    fn display_location_ip_prefers_fresh_physical_egress_and_falls_back_when_stale_or_absent() {
        use std::net::IpAddr;

        let now_ms: i64 = 1_800_000_000_000;
        let fresh_seen_ms = now_ms - 5 * 60 * 1000; // 5 min ago (< 24 h)
        let stale_seen_ms = now_ms - 25 * 60 * 60 * 1000; // 25 h ago (> 24 h)
        let phys_ip: IpAddr = "192.0.2.10".parse().unwrap();
        let vpn_ip: IpAddr = "198.51.100.20".parse().unwrap();

        // 1. Fresh physical IP wins over VPN egress IP.
        assert_eq!(
            display_location_ip(
                Some("192.0.2.10"),
                Some(fresh_seen_ms),
                Some(vpn_ip),
                now_ms
            ),
            Some(phys_ip)
        );

        // 2. Stale physical IP (> 24 h) falls back to current egress IP.
        assert_eq!(
            display_location_ip(
                Some("192.0.2.10"),
                Some(stale_seen_ms),
                Some(vpn_ip),
                now_ms
            ),
            Some(vpn_ip)
        );

        // 3. No physical IP falls back to current egress IP.
        assert_eq!(
            display_location_ip(None, None, Some(vpn_ip), now_ms),
            Some(vpn_ip)
        );

        // 4. Fresh timestamp with missing/private/invalid physical IP falls back to current egress IP.
        assert_eq!(
            display_location_ip(Some("10.0.0.5"), Some(fresh_seen_ms), Some(vpn_ip), now_ms),
            Some(vpn_ip)
        );
        assert_eq!(
            display_location_ip(Some("not-an-ip"), Some(fresh_seen_ms), Some(vpn_ip), now_ms),
            Some(vpn_ip)
        );

        // 5. Neither available returns None, and lookup_display_location returns empty default.
        assert_eq!(display_location_ip(None, None, None, now_ms), None);
        let empty_geo = meshharbor_core::user_analytics::GeoIp::open(None);
        let loc = lookup_display_location(
            &empty_geo,
            Some("192.0.2.10"),
            Some(fresh_seen_ms),
            Some(vpn_ip),
            now_ms,
        );
        assert_eq!(
            loc,
            meshharbor_core::user_analytics::GeoIpLocation::default()
        );
    }

    #[test]
    fn ws_frame_token_bucket_allows_burst_drops_flood_and_refills_in_o1() {
        let start = std::time::Instant::now();
        let mut limiter = AgentWsFrameRateLimiter::new(start);
        let hb = ClientMsg::AgentHeartbeat {
            active_sessions: 0,
            rss_mb: 0,
            cpu_pct: 0.0,
            sys: None,
            srflx_count: None,
            warm_relay: None,
            companion_version: None,
            caps: None,
            keep_busy: None,
        };
        // Burst capacity (12) passes immediately at `start`.
        for _ in 0..12 {
            assert!(limiter.check(&hb, start).is_ok());
        }
        // 13th immediate frame is dropped.
        assert_eq!(limiter.check(&hb, start), Err(("AgentHeartbeat", 1)));
        // After 1 second (refill 2.0/s), 2 more pass and the 3rd drops.
        let t1 = start + std::time::Duration::from_secs(1);
        assert!(limiter.check(&hb, t1).is_ok());
        assert!(limiter.check(&hb, t1).is_ok());
        assert_eq!(limiter.check(&hb, t1), Err(("AgentHeartbeat", 2)));
    }

    #[test]
    fn gpu_offload_slot_coalesces_reports_latest_wins() {
        let slot = GpuOffloadSlot::new();
        let mk = |seq: u64| meshharbor_remote_control::gpu::GpuReport {
            seq,
            interval_ms: 2000,
            status: meshharbor_remote_control::gpu::GpuHostStatus::Ok,
            status_detail: None,
            backend: Some("nvml".into()),
            driver_version: None,
            gpus: Vec::new(),
            host: meshharbor_remote_control::gpu::HostLoad::default(),
        };
        slot.stage_report(mk(100));
        slot.stage_report(mk(200));
        slot.stage_report(mk(300));
        assert_eq!(slot.take_report().map(|r| r.seq), Some(300));
        assert!(slot.take_report().is_none());
    }

    #[test]
    fn zone_policy_diff_never_treats_db_errors_as_changed() {
        let policy = EffectiveAgentZonePolicy {
            resolved_zone_id: Some("cn".into()),
            unresolved_strict: false,
            ice_strict: true,
            ice_allowed_countries: ["CN".to_string()].into_iter().collect(),
            relay_country: None,
        };
        assert_eq!(
            classify_roam_policy_diff(&BeforeZoneSnapshot::Unknown, true, Some(&policy)),
            ZonePolicyDiff::Unknown
        );
        assert_eq!(
            classify_roam_policy_diff(&BeforeZoneSnapshot::Resolved(policy.clone()), true, None),
            ZonePolicyDiff::Unknown
        );
        assert_eq!(
            classify_roam_policy_diff(
                &BeforeZoneSnapshot::Resolved(policy.clone()),
                true,
                Some(&policy)
            ),
            ZonePolicyDiff::ConfirmedUnchanged
        );
        assert_eq!(
            classify_vpn_policy_diff(Some(&policy), None),
            ZonePolicyDiff::Unknown
        );
        assert_eq!(
            classify_vpn_policy_diff(None, Some(&policy)),
            ZonePolicyDiff::Unknown
        );
        assert_eq!(
            classify_vpn_policy_diff(Some(&policy), Some(&policy)),
            ZonePolicyDiff::ConfirmedUnchanged
        );
    }

    #[tokio::test]
    async fn heartbeat_write_slot_preserves_strict_fifo_order() {
        let slots: dashmap::DashMap<ObjectId, std::sync::Weak<AgentHeartbeatSlot>> =
            dashmap::DashMap::new();
        let agent_id = ObjectId::new();
        let slot = heartbeat_slot_for_agent(&slots, agent_id);
        let (tx1, _rx1) = tokio::sync::oneshot::channel();
        let (tx2, _rx2) = tokio::sync::oneshot::channel();
        let now = meshharbor_id::now_ms_truncated();
        slot.push(PendingHeartbeatWrite {
            tenant_id: ObjectId::new(),
            agent_id,
            conn_id: "conn-1".to_string(),
            observed_at: now,
            warm_relay: Some("first".to_string()),
            companion_version: None,
            keep_busy: None,
            done_tx: tx1,
        });
        slot.push(PendingHeartbeatWrite {
            tenant_id: ObjectId::new(),
            agent_id,
            conn_id: "conn-1".to_string(),
            observed_at: now,
            warm_relay: Some("second".to_string()),
            companion_version: None,
            keep_busy: None,
            done_tx: tx2,
        });
        assert_eq!(
            slot.pop().and_then(|e| e.warm_relay),
            Some("first".to_string())
        );
        assert_eq!(
            slot.pop().and_then(|e| e.warm_relay),
            Some("second".to_string())
        );
        assert!(slot.pop().is_none());
    }

    #[test]
    fn reconcile_memo_invalidation_blocks_stale_store_under_mutex() {
        let slot = std::sync::Mutex::new((0_u64, None));
        let start_gen = slot.lock().unwrap().0;
        invalidate_reconcile_memo(&slot);
        store_reconcile_memo_if_current(&slot, start_gen, Some(("box-a".to_string(), 1)));
        assert_eq!(slot.lock().unwrap().1, None);
        let current_gen = slot.lock().unwrap().0;
        store_reconcile_memo_if_current(&slot, current_gen, Some(("box-a".to_string(), 1)));
        assert_eq!(slot.lock().unwrap().1, Some(("box-a".to_string(), 1)));
    }
}

fn invalidate_reconcile_memo(slot: &std::sync::Mutex<(u64, Option<(String, i64)>)>) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    guard.0 = guard.0.wrapping_add(1);
    guard.1 = None;
}

fn store_reconcile_memo_if_current(
    slot: &std::sync::Mutex<(u64, Option<(String, i64)>)>,
    start_gen: u64,
    memo: Option<(String, i64)>,
) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.0 == start_gen {
        guard.1 = memo;
    }
}

const MAX_BUFFERED_STATS_SAMPLES: usize = 10_000;

struct PendingStatsSample {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    unix: i64,
    active_sessions: u8,
    sys_doc: Option<serde_json::Value>,
    mesh_links: Vec<serde_json::Value>,
}

/// Stage a per-agent telemetry sample and optional mesh snapshot into the
/// instance-owned 15 s PostgreSQL `UNNEST` batch buffers (`FleetState::flush_stats_buffers`).
/// Bounded in memory so an extended DB outage never causes unbounded RAM growth.
fn enqueue_agent_stats_sample(state: &FleetState, sample: PendingStatsSample) {
    {
        let mut buf = state
            .machine_stats_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if buf.len() < MAX_BUFFERED_STATS_SAMPLES {
            buf.push(meshharbor_services::dao::stats::MachineSampleInput {
                tenant_id: sample.tenant_id,
                agent_id: sample.agent_id,
                unix: sample.unix,
                active_sessions: sample.active_sessions,
                sys: sample.sys_doc,
            });
        }
    }
    if !sample.mesh_links.is_empty() {
        let mut buf = state
            .mesh_stats_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if buf.len() < MAX_BUFFERED_STATS_SAMPLES {
            buf.push(meshharbor_services::dao::stats::MeshSnapshotInput {
                tenant_id: sample.tenant_id,
                agent_id: sample.agent_id,
                links: sample.mesh_links,
            });
        }
    }
}

type HeartbeatWriteResult =
    Result<Option<meshharbor_services::dao::agent::HeartbeatBefore>, String>;

struct PendingHeartbeatWrite {
    tenant_id: ObjectId,
    agent_id: ObjectId,
    conn_id: String,
    observed_at: meshharbor_id::DbDateTime,
    warm_relay: Option<String>,
    companion_version: Option<String>,
    keep_busy: Option<meshharbor_remote_control::models::KeepBusyBrief>,
    done_tx: tokio::sync::oneshot::Sender<HeartbeatWriteResult>,
}

pub(crate) struct AgentHeartbeatSlot {
    queue: std::sync::Mutex<std::collections::VecDeque<PendingHeartbeatWrite>>,
    run_lock: tokio::sync::Mutex<()>,
}

impl AgentHeartbeatSlot {
    fn push(&self, item: PendingHeartbeatWrite) {
        self.queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(item);
    }

    fn pop(&self) -> Option<PendingHeartbeatWrite> {
        self.queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }
}

fn heartbeat_slot_for_agent(
    slots: &dashmap::DashMap<ObjectId, std::sync::Weak<AgentHeartbeatSlot>>,
    agent_id: ObjectId,
) -> std::sync::Arc<AgentHeartbeatSlot> {
    if slots.len() > 512 {
        slots.retain(|_, w| w.strong_count() > 0);
    }
    let mut entry = slots.entry(agent_id).or_default();
    if let Some(existing) = entry.value().upgrade() {
        return existing;
    }
    let fresh = std::sync::Arc::new(AgentHeartbeatSlot {
        queue: std::sync::Mutex::new(std::collections::VecDeque::new()),
        run_lock: tokio::sync::Mutex::new(()),
    });
    *entry.value_mut() = std::sync::Arc::downgrade(&fresh);
    fresh
}

/// Connection-fenced `touch_heartbeat` (`P1-12`): updates `last_seen_at`
/// monotonically (`GREATEST`) and replaces state-bearing heartbeat fields ONLY
/// while the row is still live, online, and owned by `conn_id`. A delayed
/// background write after disconnect or reconnect on another connection is a
/// safe no-op returning `Ok(None)`.
async fn touch_heartbeat_if_conn(
    pool: &meshharbor_db::sqlx::PgPool,
    agent_id: ObjectId,
    conn_id: &str,
    observed_at: meshharbor_id::DbDateTime,
    warm_relay: Option<&str>,
    companion_version: Option<&str>,
    keep_busy: Option<&meshharbor_remote_control::models::KeepBusyBrief>,
) -> HeartbeatWriteResult {
    use meshharbor_db::sqlx::{self, Row};
    let keep_busy_json = keep_busy
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| e.to_string())?;
    let row = sqlx::query(
        "WITH before AS ( \
             SELECT id, keep_busy, name, display_name, name_sync, \
                    COALESCE(capabilities->'rpc', '[]'::jsonb) AS rpc_caps \
             FROM agents \
             WHERE id = $1 \
               AND deleted_at IS NULL \
               AND status = 'online' \
               AND name_sync->>'conn_id' = $6 \
             FOR UPDATE \
         ), \
         updated AS ( \
             UPDATE agents \
             SET last_seen_at = GREATEST(agents.last_seen_at, $2), \
                 warm_relay_endpoint = $3, \
                 companion_version = $4, \
                 keep_busy = $5, \
                 updated_at = GREATEST(agents.updated_at, $2) \
             FROM before \
             WHERE agents.id = before.id \
             RETURNING agents.id \
         ) \
         SELECT before.keep_busy, before.name, before.display_name, \
                before.name_sync, before.rpc_caps \
         FROM before \
         INNER JOIN updated ON updated.id = before.id",
    )
    .bind(agent_id)
    .bind(observed_at)
    .bind(warm_relay)
    .bind(companion_version)
    .bind(keep_busy_json)
    .bind(conn_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;

    let Some(row) = row else {
        return Ok(None);
    };
    let before_keep_busy: Option<serde_json::Value> =
        row.try_get("keep_busy").map_err(|e| e.to_string())?;
    let before_name: String = row.try_get("name").map_err(|e| e.to_string())?;
    let before_display_name: Option<String> =
        row.try_get("display_name").map_err(|e| e.to_string())?;
    let before_name_sync: Option<serde_json::Value> =
        row.try_get("name_sync").map_err(|e| e.to_string())?;
    let before_rpc_val: serde_json::Value = row.try_get("rpc_caps").map_err(|e| e.to_string())?;

    Ok(Some(meshharbor_services::dao::agent::HeartbeatBefore {
        keep_busy: before_keep_busy.and_then(|v| serde_json::from_value(v).ok()),
        name: before_name,
        display_name: before_display_name,
        name_sync: before_name_sync.and_then(|v| serde_json::from_value(v).ok()),
        rpc_caps: serde_json::from_value::<Vec<String>>(before_rpc_val).unwrap_or_default(),
    }))
}

/// Persist connection-fenced `touch_heartbeat` and any resulting keep-busy
/// transition edge sequentially in strict per-agent FIFO order without
/// cancelling the DB write or dropping committed transitions when the receive
/// loop stops waiting.
#[allow(clippy::too_many_arguments)]
fn enqueue_agent_heartbeat_write(
    state: FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    conn_id: String,
    observed_at: meshharbor_id::DbDateTime,
    warm_relay: Option<String>,
    companion_version: Option<String>,
    keep_busy: Option<meshharbor_remote_control::models::KeepBusyBrief>,
) -> tokio::sync::oneshot::Receiver<HeartbeatWriteResult> {
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let slot = heartbeat_slot_for_agent(&state.heartbeat_slots, agent_id);
    slot.push(PendingHeartbeatWrite {
        tenant_id,
        agent_id,
        conn_id,
        observed_at,
        warm_relay,
        companion_version,
        keep_busy,
        done_tx,
    });
    tokio::spawn(async move {
        let _run_guard = slot.run_lock.lock().await;
        while let Some(item) = slot.pop() {
            let res = touch_heartbeat_if_conn(
                state.core.db.pool(),
                item.agent_id,
                &item.conn_id,
                item.observed_at,
                item.warm_relay.as_deref(),
                item.companion_version.as_deref(),
                item.keep_busy.as_ref(),
            )
            .await;
            if let Ok(Some(ref before)) = res {
                let needs_edge = crate::keep_busy::device_edge(
                    before.keep_busy.as_ref(),
                    item.keep_busy.as_ref(),
                )
                .is_some()
                    || (before.keep_busy.is_none()
                        && item.keep_busy.as_ref().is_some_and(|n| !n.on));
                if needs_edge {
                    crate::keep_busy::record_device_edge(
                        &state,
                        item.tenant_id,
                        item.agent_id,
                        before,
                        item.keep_busy.as_ref(),
                    )
                    .await;
                }
            }
            let _ = item.done_tx.send(res);
        }
    });
    done_rx
}

#[cfg(test)]
mod relay_endpoint_unification_tests {
    use super::*;
    use meshharbor_remote_control::models::{AgentStatus, NodeRef, OverlayNode};

    fn make_node(
        id: ObjectId,
        srflx: &[&str],
        lan: &[&str],
        endpoints: &[&str],
    ) -> OverlayNode {
        let now = meshharbor_id::now_ms_truncated();
        OverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            temporary: None,
            id: Some(id),
            tenant_id: ObjectId::new(),
            node_ref: NodeRef::Agent {
                agent_id: ObjectId::new(),
            },
            network_id: ObjectId::new(),
            machine_id: "m-relay".into(),
            name: "relay".into(),
            overlay_ip: "100.64.0.1".into(),
            wg_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            key_epoch: 1,
            retired_wg_keys: Vec::new(),
            key_issued_at: Some(now),
            key_ttl_secs: None,
            key_expires_at: None,
            key_revoked_at: None,
            reauth_required: false,
            endpoints: endpoints.iter().map(|s| (*s).to_string()).collect(),
            lan_endpoints: lan.iter().map(|s| (*s).to_string()).collect(),
            srflx_endpoints: srflx.iter().map(|s| (*s).to_string()).collect(),
            srflx_nat: None,
            caps: None,
            caps_measured_at: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: true,
            supports_relay_single: true,
            supports_derp: true,
            supports_forced_derp: true,
            supports_server_relay_strategy: true,
            supports_derp_floor: true,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: true,
            advertised_routes: Vec::new(),
            approved_routes: Vec::new(),
            is_exit_node: false,
            routes_zone: None,
            route_offer_withheld: None,
            status: AgentStatus::Online,
            last_seen_at: now,
            applied_auth_revision: 0,
            applied_netmap_epoch: 0,
            applied_auth_at: None,
            vpn_role: Default::default(),
            vpn_region: None,
            vpn_region_label: None,
            vpn_public_host: None,
            vpn_flow_port: None,
            vpn_endpoints: Vec::new(),
            vpn_node_secret_config: None,
            vpn_traffic_multiplier: 1.0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    #[test]
    fn canonical_relay_node_endpoints_unifies_port_and_canonicalizes_within_tier_priority() {
        let node_id = ObjectId::new();
        record_relay_listener_port(node_id, Some(45000));
        let n1 = make_node(
            node_id,
            &["8.8.8.8:12000", "1.1.1.1:13000"],
            &["202.181.7.6:41641", "192.168.1.5:41641"],
            &["9.9.9.9:50000"],
        );
        let n2 = make_node(
            node_id,
            &["1.1.1.1:59999", "8.8.8.8:61111"],
            &["202.181.7.6:51111"],
            &["9.9.9.9:52222"],
        );
        let port = effective_relay_listener_port(&n1);
        assert_eq!(port, 45000, "custom bound relay listener port must be used");

        let e1 = canonical_relay_node_endpoints(&n1, port, &["4.2.2.1:3479".to_string()]).unwrap();
        let e2 = canonical_relay_node_endpoints(&n2, port, &["4.2.2.1:3479".to_string()]).unwrap();
        assert_eq!(
            e1, e2,
            "reordered candidates with different ephemeral ports must canonicalize identically"
        );
        // Priority preserved: srflx (sorted) -> LAN -> trickled -> static
        assert_eq!(
            e1,
            vec![
                "1.1.1.1:45000",
                "8.8.8.8:45000",
                "202.181.7.6:45000",
                "9.9.9.9:45000",
                "4.2.2.1:3479",
            ]
        );
        record_relay_listener_port(node_id, None);
        assert_eq!(
            effective_relay_listener_port(&n1),
            meshharbor_remote_control::models::peer_relay_limits::DEFAULT_RELAY_PORT
        );
    }

    #[test]
    fn explicit_connect_backbone_edge_fails_closed_when_target_missing_from_relays() {
        use meshharbor_remote_control::models::{Agent, PeerRelayPolicy};
        use std::collections::HashMap;

        let tenant_id = ObjectId::new();
        let po0_gz = ObjectId::new();
        let tencent_sh = ObjectId::new();
        let sh_jp_iplc = ObjectId::new();
        let missing_target = ObjectId::new();
        let now = meshharbor_id::now_ms_truncated();

        let make_relay = |id: ObjectId, name: &str, policy: PeerRelayPolicy| -> Agent {
            let mut a: Agent = serde_json::from_value(serde_json::json!({
                "tenant_id": tenant_id,
                "owner_user_id": ObjectId::new(),
                "name": name,
                "machine_id": format!("m-{name}"),
                "os": "linux",
                "agent_version": "7.22.0",
                "agent_token_hash": "hash",
                "status": "online",
                "last_seen_at": now,
                "created_at": now,
                "updated_at": now,
            }))
            .unwrap();
            a.id = Some(id);
            a.peer_relay_policy = policy;
            a
        };

        let unrestricted = PeerRelayPolicy {
            serve: true,
            ..PeerRelayPolicy::default()
        };
        let iplc = make_relay(
            sh_jp_iplc,
            "sh-jp-iplc",
            PeerRelayPolicy {
                serve: true,
                allowed_same_zone_relay_ids: Some(vec![tencent_sh.to_hex()]),
                ..PeerRelayPolicy::default()
            },
        );
        let relays_by_id: HashMap<ObjectId, &Agent> = [(sh_jp_iplc, &iplc)].into_iter().collect();

        // Missing target MUST fail closed even when source policy is unrestricted (`None`).
        assert!(!explicit_connect_backbone_edge_allowed(
            po0_gz,
            &unrestricted,
            Some("cn"),
            missing_target,
            &relays_by_id,
            |_| Some("cn"),
        ));
        // Present same-zone target denying `po0-gz` is rejected.
        assert!(!explicit_connect_backbone_edge_allowed(
            po0_gz,
            &unrestricted,
            Some("cn"),
            sh_jp_iplc,
            &relays_by_id,
            |_| Some("cn"),
        ));
        // Present same-zone target permitting `tencent-sh` is allowed.
        assert!(explicit_connect_backbone_edge_allowed(
            tencent_sh,
            &unrestricted,
            Some("cn"),
            sh_jp_iplc,
            &relays_by_id,
            |_| Some("cn"),
        ));
    }

    /// Board B #1: A blocked/stalled socket writer inside `pump_agent_server_messages`
    /// MUST hold BOTH the `TerminalRelayReservation` AND lane byte accounting
    /// across JSON serialization, socket write-lock acquisition, AND `ws.send().await`,
    /// releasing them ONLY after `ws.send` completes or the pump/socket drops!
    #[tokio::test]
    async fn stalled_socket_writer_holds_terminal_relay_reservation_until_send_completes_or_drops() {
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use meshharbor_remote_control::models::OsKind;

        struct GatedSink {
            started_tx: Option<tokio::sync::oneshot::Sender<()>>,
            release_rx: tokio::sync::oneshot::Receiver<()>,
            sent_texts: Arc<std::sync::Mutex<Vec<String>>>,
            flushing: bool,
        }

        impl futures::Sink<Message> for GatedSink {
            type Error = ();

            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
                if let Message::Text(t) = item {
                    self.sent_texts.lock().unwrap().push(t.to_string());
                }
                self.flushing = true;
                if let Some(tx) = self.started_tx.take() {
                    let _ = tx.send(());
                }
                Ok(())
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                if !self.flushing {
                    return Poll::Ready(Ok(()));
                }
                match Pin::new(&mut self.release_rx).poll(cx) {
                    Poll::Ready(Ok(())) => {
                        self.flushing = false;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(())),
                    Poll::Pending => Poll::Pending,
                }
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        struct CountedReservation {
            held_bytes: Arc<AtomicUsize>,
            released_flag: Arc<AtomicBool>,
            bytes: usize,
        }
        impl Drop for CountedReservation {
            fn drop(&mut self) {
                self.held_bytes.fetch_sub(self.bytes, Ordering::SeqCst);
                self.released_flag.store(true, Ordering::SeqCst);
            }
        }

        let (audit, _audit_rx) = meshharbor_remote_control::audit::AuditSink::channel_for_tests();
        let hub = crate::hub::Hub::new(audit, None);
        let tenant = ObjectId::new();
        let owner = ObjectId::new();
        let agent = ObjectId::new();
        let (tx, _cancel, ctrl_rx) =
            hub.register_agent(agent, tenant, owner, OsKind::Linux, 4, false, true);
        let lane = hub
            .agent_terminal_relay_lane(agent, Some(&tx))
            .expect("terminal lane");

        let held_bytes = Arc::new(AtomicUsize::new(0));
        let released_first = Arc::new(AtomicBool::new(false));
        let sent_texts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();

        let sink = Arc::new(Mutex::new(GuardedSocketSink::new(GatedSink {
            started_tx: Some(started_tx),
            release_rx,
            sent_texts: Arc::clone(&sent_texts),
            flushing: false,
        })));

        let pump = tokio::spawn(pump_agent_server_messages(
            ctrl_rx,
            Some(Arc::clone(&lane)),
            Arc::clone(&sink),
        ));

        // Enqueue one terminal frame with 65_536-byte reservation.
        held_bytes.fetch_add(65_536, Ordering::SeqCst);
        let res: crate::hub::TerminalRelayReservation = Arc::new(CountedReservation {
            held_bytes: Arc::clone(&held_bytes),
            released_flag: Arc::clone(&released_first),
            bytes: 65_536,
        });
        hub.send_terminal_relay_to_agent_in_tenant(
            agent,
            tenant,
            ServerMsg::SshSessionStreamFrame {
                stream_id: "stalled-ws-send".into(),
                payload_b64: "AAAA".into(),
            },
            65_536,
            res,
        )
        .expect("enqueued");

        // Wait until `pump_agent_server_messages` has serialized JSON, acquired `socket_tx`
        // lock, called `start_send`, and is NOW BLOCKED inside `ws.send(...).await`!
        tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
            .await
            .expect("sink started")
            .expect("signal received");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        assert_eq!(sent_texts.lock().unwrap().len(), 1);
        assert!(
            !released_first.load(Ordering::SeqCst),
            "reservation MUST NOT drop while ws.send().await is still blocked"
        );
        assert_eq!(held_bytes.load(Ordering::SeqCst), 65_536);
        assert_eq!(lane.in_flight_bytes(), 65_536);
        assert_eq!(hub.agent_terminal_relay_accounted_bytes(agent), 65_536);

        // Now unblock `ws.send().await` -> reservation & accounting MUST drop cleanly!
        let _ = release_tx.send(());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while !released_first.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(released_first.load(Ordering::SeqCst));
        assert_eq!(held_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(lane.in_flight_bytes(), 0);
        assert_eq!(hub.agent_terminal_relay_accounted_bytes(agent), 0);

        pump.abort();
        let _ = pump.await;
        drop(sink);
    }

    /// Board B #1: Aborting a stalled `send` future mid-flight (or encountering a
    /// sink flush error) while the shared `GuardedSocketSink` remains alive across
    /// teardown MUST retain the `TerminalRelayReservation` and lane accounting
    /// until EITHER a subsequent flush completes OR `GuardedSocketSink` itself
    /// (and the underlying socket buffers) is dropped — with the underlying sink
    /// dropped strictly BEFORE the reservation is released!
    #[tokio::test]
    async fn stalled_socket_cancellation_and_error_retain_reservation_until_flush_or_sink_drop() {
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use meshharbor_remote_control::models::OsKind;

        struct TeardownOrderSink {
            started_tx: Option<tokio::sync::oneshot::Sender<()>>,
            release_rx: Option<tokio::sync::oneshot::Receiver<Result<(), ()>>>,
            flushing: bool,
            sink_dropped: Arc<AtomicBool>,
        }

        impl Drop for TeardownOrderSink {
            fn drop(&mut self) {
                self.sink_dropped.store(true, Ordering::SeqCst);
            }
        }

        impl futures::Sink<Message> for TeardownOrderSink {
            type Error = ();

            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn start_send(mut self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
                self.flushing = true;
                if let Some(tx) = self.started_tx.take() {
                    let _ = tx.send(());
                }
                Ok(())
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                if !self.flushing {
                    return Poll::Ready(Ok(()));
                }
                let Some(rx) = self.release_rx.as_mut() else {
                    return Poll::Pending;
                };
                match Pin::new(rx).poll(cx) {
                    Poll::Ready(Ok(Ok(()))) => {
                        self.flushing = false;
                        self.release_rx = None;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Ok(Err(()))) | Poll::Ready(Err(_)) => {
                        self.release_rx = None;
                        Poll::Ready(Err(()))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        struct OrderedReservation {
            held_bytes: Arc<AtomicUsize>,
            released_flag: Arc<AtomicBool>,
            sink_dropped: Option<Arc<AtomicBool>>,
            saw_sink_dropped_first: Arc<AtomicBool>,
            bytes: usize,
        }

        impl Drop for OrderedReservation {
            fn drop(&mut self) {
                if let Some(ref sd) = self.sink_dropped {
                    self.saw_sink_dropped_first
                        .store(sd.load(Ordering::SeqCst), Ordering::SeqCst);
                }
                self.held_bytes.fetch_sub(self.bytes, Ordering::SeqCst);
                self.released_flag.store(true, Ordering::SeqCst);
            }
        }

        let (audit, _audit_rx) = meshharbor_remote_control::audit::AuditSink::channel_for_tests();
        let hub = crate::hub::Hub::new(audit, None);
        let tenant = ObjectId::new();
        let owner = ObjectId::new();

        // Case 1: Mid-flight `pump.abort()` while `socket_tx` stays alive across teardown,
        // followed by a timed-out `Close` attempt, then finally dropping `GuardedSocketSink`.
        let agent1 = ObjectId::new();
        let (tx1, _cancel1, ctrl_rx1) =
            hub.register_agent(agent1, tenant, owner, OsKind::Linux, 4, false, true);
        let lane1 = hub
            .agent_terminal_relay_lane(agent1, Some(&tx1))
            .expect("terminal lane 1");
        let (started_tx1, started_rx1) = tokio::sync::oneshot::channel();
        let (_hold_forever_tx1, release_rx1) = tokio::sync::oneshot::channel();
        let sink1_dropped = Arc::new(AtomicBool::new(false));
        let socket_tx1 = Arc::new(Mutex::new(GuardedSocketSink::new(TeardownOrderSink {
            started_tx: Some(started_tx1),
            release_rx: Some(release_rx1),
            flushing: false,
            sink_dropped: Arc::clone(&sink1_dropped),
        })));
        let pump1 = tokio::spawn(pump_agent_server_messages(
            ctrl_rx1,
            Some(Arc::clone(&lane1)),
            Arc::clone(&socket_tx1),
        ));

        let held_bytes = Arc::new(AtomicUsize::new(0));
        let released1 = Arc::new(AtomicBool::new(false));
        let saw_sink_dropped_first = Arc::new(AtomicBool::new(false));
        held_bytes.fetch_add(32_768, Ordering::SeqCst);
        let res1: crate::hub::TerminalRelayReservation = Arc::new(OrderedReservation {
            held_bytes: Arc::clone(&held_bytes),
            released_flag: Arc::clone(&released1),
            sink_dropped: Some(Arc::clone(&sink1_dropped)),
            saw_sink_dropped_first: Arc::clone(&saw_sink_dropped_first),
            bytes: 32_768,
        });
        hub.send_terminal_relay_to_agent_in_tenant(
            agent1,
            tenant,
            ServerMsg::SshSessionStreamFrame {
                stream_id: "cancel-retains-until-drop".into(),
                payload_b64: "CCCC".into(),
            },
            32_768,
            res1,
        )
        .expect("enqueued 1");

        tokio::time::timeout(std::time::Duration::from_secs(2), started_rx1)
            .await
            .expect("sink1 started")
            .expect("signal1 received");

        // Abort pump mid-flush while teardown still holds `socket_tx1`!
        pump1.abort();
        let _ = pump1.await;

        assert!(
            !released1.load(Ordering::SeqCst),
            "aborting send future MUST NOT release reservation while GuardedSocketSink stays alive"
        );
        assert_eq!(held_bytes.load(Ordering::SeqCst), 32_768);
        assert_eq!(lane1.in_flight_bytes(), 32_768);
        assert_eq!(hub.agent_terminal_relay_accounted_bytes(agent1), 32_768);
        assert_eq!(socket_tx1.lock().await.in_flight_reservation_count(), 1);

        // Even a timed-out `Message::Close(None)` during teardown MUST NOT release it!
        let close_timed_out = tokio::time::timeout(std::time::Duration::from_millis(25), async {
            socket_tx1.lock().await.send_frame(Message::Close(None)).await
        })
        .await;
        assert!(close_timed_out.is_err());
        assert!(!released1.load(Ordering::SeqCst));
        assert_eq!(lane1.in_flight_bytes(), 32_768);

        // Dropping `GuardedSocketSink` disposes the underlying sink FIRST, then releases accounting!
        drop(socket_tx1);
        assert!(sink1_dropped.load(Ordering::SeqCst));
        assert!(released1.load(Ordering::SeqCst));
        assert!(
            saw_sink_dropped_first.load(Ordering::SeqCst),
            "underlying socket sink buffers MUST be disposed strictly before reservation release"
        );
        assert_eq!(held_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(lane1.in_flight_bytes(), 0);

        // Case 2: Mid-flight cancellation followed by a subsequent successful `flush()`
        // releases the retained reservation immediately upon actual flush!
        let agent2 = ObjectId::new();
        let (tx2, _cancel2, ctrl_rx2) =
            hub.register_agent(agent2, tenant, owner, OsKind::Linux, 4, false, true);
        let lane2 = hub
            .agent_terminal_relay_lane(agent2, Some(&tx2))
            .expect("terminal lane 2");
        let (started_tx2, started_rx2) = tokio::sync::oneshot::channel();
        let (release_tx2, release_rx2) = tokio::sync::oneshot::channel();
        let socket_tx2 = Arc::new(Mutex::new(GuardedSocketSink::new(TeardownOrderSink {
            started_tx: Some(started_tx2),
            release_rx: Some(release_rx2),
            flushing: false,
            sink_dropped: Arc::new(AtomicBool::new(false)),
        })));
        let pump2 = tokio::spawn(pump_agent_server_messages(
            ctrl_rx2,
            Some(Arc::clone(&lane2)),
            Arc::clone(&socket_tx2),
        ));
        let released2 = Arc::new(AtomicBool::new(false));
        held_bytes.fetch_add(16_384, Ordering::SeqCst);
        let res2: crate::hub::TerminalRelayReservation = Arc::new(OrderedReservation {
            held_bytes: Arc::clone(&held_bytes),
            released_flag: Arc::clone(&released2),
            sink_dropped: None,
            saw_sink_dropped_first: Arc::new(AtomicBool::new(false)),
            bytes: 16_384,
        });
        hub.send_terminal_relay_to_agent_in_tenant(
            agent2,
            tenant,
            ServerMsg::SshSessionStreamFrame {
                stream_id: "cancel-then-flush".into(),
                payload_b64: "DDDD".into(),
            },
            16_384,
            res2,
        )
        .expect("enqueued 2");

        tokio::time::timeout(std::time::Duration::from_secs(2), started_rx2)
            .await
            .expect("sink2 started")
            .expect("signal2 received");
        pump2.abort();
        let _ = pump2.await;
        assert!(!released2.load(Ordering::SeqCst));
        assert_eq!(lane2.in_flight_bytes(), 16_384);

        let _ = release_tx2.send(Ok(()));
        socket_tx2.lock().await.flush().await.expect("flush succeeds");
        assert!(released2.load(Ordering::SeqCst));
        assert_eq!(held_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(lane2.in_flight_bytes(), 0);
        assert_eq!(socket_tx2.lock().await.in_flight_reservation_count(), 0);

        // Case 3: Sink flush returning `Err(())` MUST retain reservation until sink drop!
        let agent3 = ObjectId::new();
        let (tx3, _cancel3, ctrl_rx3) =
            hub.register_agent(agent3, tenant, owner, OsKind::Linux, 4, false, true);
        let lane3 = hub
            .agent_terminal_relay_lane(agent3, Some(&tx3))
            .expect("terminal lane 3");
        let (started_tx3, started_rx3) = tokio::sync::oneshot::channel();
        let (release_tx3, release_rx3) = tokio::sync::oneshot::channel();
        let sink3_dropped = Arc::new(AtomicBool::new(false));
        let socket_tx3 = Arc::new(Mutex::new(GuardedSocketSink::new(TeardownOrderSink {
            started_tx: Some(started_tx3),
            release_rx: Some(release_rx3),
            flushing: false,
            sink_dropped: Arc::clone(&sink3_dropped),
        })));
        let pump3 = tokio::spawn(pump_agent_server_messages(
            ctrl_rx3,
            Some(Arc::clone(&lane3)),
            Arc::clone(&socket_tx3),
        ));
        let released3 = Arc::new(AtomicBool::new(false));
        held_bytes.fetch_add(8_192, Ordering::SeqCst);
        let res3: crate::hub::TerminalRelayReservation = Arc::new(OrderedReservation {
            held_bytes: Arc::clone(&held_bytes),
            released_flag: Arc::clone(&released3),
            sink_dropped: Some(Arc::clone(&sink3_dropped)),
            saw_sink_dropped_first: Arc::new(AtomicBool::new(false)),
            bytes: 8_192,
        });
        hub.send_terminal_relay_to_agent_in_tenant(
            agent3,
            tenant,
            ServerMsg::SshSessionStreamFrame {
                stream_id: "flush-error-retains".into(),
                payload_b64: "EEEE".into(),
            },
            8_192,
            res3,
        )
        .expect("enqueued 3");
        tokio::time::timeout(std::time::Duration::from_secs(2), started_rx3)
            .await
            .expect("sink3 started")
            .expect("signal3 received");

        // Trigger flush error -> pump exits on error, yet `socket_tx3` STILL holds reservation!
        let _ = release_tx3.send(Err(()));
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), pump3)
            .await
            .expect("pump3 exited");
        assert!(
            !released3.load(Ordering::SeqCst),
            "sink error path MUST retain reservation until GuardedSocketSink is dropped"
        );
        assert_eq!(lane3.in_flight_bytes(), 8_192);
        drop(socket_tx3);
        assert!(released3.load(Ordering::SeqCst));
        assert_eq!(held_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(lane3.in_flight_bytes(), 0);
    }

    /// Board B #1: Real `futures::StreamExt::split` (`SplitSink` + `SplitStream`
    /// sharing `BiLock`) disposal ordering across normal teardown, delayed pump
    /// drop, multi-threaded future-drop cancellation, and panic/unwind.
    ///
    /// Asserts that `"underlying_socket_dropped"` ALWAYS occurs strictly BEFORE
    /// `"reservation_dropped"` so partially written Tungstenite output buffers
    /// are disposed before any runtime thread can reuse released byte budget.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_socket_disposes_underlying_buffers_before_releasing_reservations_across_teardown_cancel_and_unwind()
    {
        use meshharbor_remote_control::models::OsKind;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};

        struct SharedSplitSocket {
            events: Arc<std::sync::Mutex<Vec<&'static str>>>,
            started_tx: Option<tokio::sync::oneshot::Sender<()>>,
            release_rx: Option<tokio::sync::oneshot::Receiver<Result<(), ()>>>,
            flushing: bool,
            buffered_bytes: Vec<u8>,
        }

        impl Drop for SharedSplitSocket {
            fn drop(&mut self) {
                self.buffered_bytes.clear();
                self.events.lock().unwrap().push("underlying_socket_dropped");
            }
        }

        impl futures::Stream for SharedSplitSocket {
            type Item = Result<Message, ()>;

            fn poll_next(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                Poll::Pending
            }
        }

        impl futures::Sink<Message> for SharedSplitSocket {
            type Error = ();

            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
                if let Message::Text(t) = item {
                    self.buffered_bytes.extend_from_slice(t.as_bytes());
                }
                self.flushing = true;
                if let Some(tx) = self.started_tx.take() {
                    let _ = tx.send(());
                }
                Ok(())
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                if !self.flushing {
                    return Poll::Ready(Ok(()));
                }
                let Some(rx) = self.release_rx.as_mut() else {
                    return Poll::Pending;
                };
                match Pin::new(rx).poll(cx) {
                    Poll::Ready(Ok(Ok(()))) => {
                        self.buffered_bytes.clear();
                        self.flushing = false;
                        self.release_rx = None;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Ok(Err(()))) | Poll::Ready(Err(_)) => {
                        self.release_rx = None;
                        Poll::Ready(Err(()))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        struct EventOrderedReservation {
            events: Arc<std::sync::Mutex<Vec<&'static str>>>,
            held_bytes: Arc<AtomicUsize>,
            bytes: usize,
            dropped_notify: Arc<tokio::sync::Notify>,
        }

        impl Drop for EventOrderedReservation {
            fn drop(&mut self) {
                self.events.lock().unwrap().push("reservation_dropped");
                self.held_bytes.fetch_sub(self.bytes, Ordering::SeqCst);
                self.dropped_notify.notify_one();
            }
        }

        // Baseline proof: `futures::StreamExt::split` genuinely shares `SharedSplitSocket`
        // via `BiLock` — dropping `SplitSink` alone leaves the socket alive until `SplitStream`
        // is also dropped.
        {
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let raw = SharedSplitSocket {
                events: Arc::clone(&events),
                started_tx: None,
                release_rx: None,
                flushing: false,
                buffered_bytes: Vec::new(),
            };
            let (raw_tx, raw_rx) = raw.split();
            drop(raw_tx);
            assert!(
                events.lock().unwrap().is_empty(),
                "SplitStream must keep the BiLock-shared underlying socket alive after SplitSink drops"
            );
            drop(raw_rx);
            assert_eq!(
                *events.lock().unwrap(),
                vec!["underlying_socket_dropped"]
            );
        }

        let (audit, _audit_rx) = meshharbor_remote_control::audit::AuditSink::channel_for_tests();
        let hub = crate::hub::Hub::new(audit, None);
        let tenant = ObjectId::new();
        let owner = ObjectId::new();

        // Case 1: Normal teardown after stalled send cancellation (`pump.abort_and_join()`
        // followed by `drop(split_socket)`).
        {
            let agent = ObjectId::new();
            let (tx, _cancel, ctrl_rx) =
                hub.register_agent(agent, tenant, owner, OsKind::Linux, 4, false, true);
            let lane = hub
                .agent_terminal_relay_lane(agent, Some(&tx))
                .expect("terminal lane");
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let held_bytes = Arc::new(AtomicUsize::new(0));
            let dropped_notify = Arc::new(tokio::sync::Notify::new());
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (_hold_tx, release_rx) = tokio::sync::oneshot::channel();

            let mut split_socket = GuardedSplitSocket::new(SharedSplitSocket {
                events: Arc::clone(&events),
                started_tx: Some(started_tx),
                release_rx: Some(release_rx),
                flushing: false,
                buffered_bytes: Vec::new(),
            });
            let mut pump = AbortPumpOnDrop::new(tokio::spawn(pump_agent_server_messages(
                ctrl_rx,
                Some(Arc::clone(&lane)),
                split_socket.tx_clone(),
            )));

            held_bytes.fetch_add(32_768, Ordering::SeqCst);
            let res: crate::hub::TerminalRelayReservation = Arc::new(EventOrderedReservation {
                events: Arc::clone(&events),
                held_bytes: Arc::clone(&held_bytes),
                bytes: 32_768,
                dropped_notify: Arc::clone(&dropped_notify),
            });
            hub.send_terminal_relay_to_agent_in_tenant(
                agent,
                tenant,
                ServerMsg::SshSessionStreamFrame {
                    stream_id: "split-normal-teardown".into(),
                    payload_b64: "AAAA".into(),
                },
                32_768,
                res,
            )
            .expect("enqueued");

            tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
                .await
                .expect("sink started")
                .expect("signal received");

            // Actively poll the receive half while the send half is stalled on BiLock.
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(10),
                split_socket.rx_mut().next(),
            )
            .await;

            pump.abort_and_join().await;
            assert!(
                events.lock().unwrap().is_empty(),
                "neither underlying socket nor reservation may drop before GuardedSplitSocket drops"
            );
            assert_eq!(held_bytes.load(Ordering::SeqCst), 32_768);
            assert_eq!(lane.in_flight_bytes(), 32_768);
            assert_eq!(split_socket.tx().lock().await.in_flight_reservation_count(), 1);

            drop(split_socket);
            assert_eq!(
                *events.lock().unwrap(),
                vec!["underlying_socket_dropped", "reservation_dropped"]
            );
            assert_eq!(held_bytes.load(Ordering::SeqCst), 0);
            assert_eq!(lane.in_flight_bytes(), 0);
            assert_eq!(hub.agent_terminal_relay_accounted_bytes(agent), 0);
        }

        // Case 2: Delayed pump `Arc` release — `GuardedSplitSocket` drops while another
        // task still holds `tx_clone()`. Because `rx` drops inside `GuardedSplitSocket`
        // before `tx`'s strong count can reach 0, the final `tx_clone` drop STILL drops
        // the underlying socket strictly before the reservation.
        {
            let agent = ObjectId::new();
            let (tx, _cancel, ctrl_rx) =
                hub.register_agent(agent, tenant, owner, OsKind::Linux, 4, false, true);
            let lane = hub
                .agent_terminal_relay_lane(agent, Some(&tx))
                .expect("terminal lane");
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let held_bytes = Arc::new(AtomicUsize::new(0));
            let dropped_notify = Arc::new(tokio::sync::Notify::new());
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (_hold_tx, release_rx) = tokio::sync::oneshot::channel();

            let split_socket = GuardedSplitSocket::new(SharedSplitSocket {
                events: Arc::clone(&events),
                started_tx: Some(started_tx),
                release_rx: Some(release_rx),
                flushing: false,
                buffered_bytes: Vec::new(),
            });
            let delayed_tx_clone = split_socket.tx_clone();
            let mut pump = AbortPumpOnDrop::new(tokio::spawn(pump_agent_server_messages(
                ctrl_rx,
                Some(Arc::clone(&lane)),
                split_socket.tx_clone(),
            )));

            held_bytes.fetch_add(16_384, Ordering::SeqCst);
            let res: crate::hub::TerminalRelayReservation = Arc::new(EventOrderedReservation {
                events: Arc::clone(&events),
                held_bytes: Arc::clone(&held_bytes),
                bytes: 16_384,
                dropped_notify: Arc::clone(&dropped_notify),
            });
            hub.send_terminal_relay_to_agent_in_tenant(
                agent,
                tenant,
                ServerMsg::SshSessionStreamFrame {
                    stream_id: "split-delayed-tx-clone".into(),
                    payload_b64: "BBBB".into(),
                },
                16_384,
                res,
            )
            .expect("enqueued");

            tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
                .await
                .expect("sink started")
                .expect("signal received");

            pump.abort_and_join().await;
            drop(split_socket);
            assert!(
                events.lock().unwrap().is_empty(),
                "underlying socket and reservation stay alive until final tx Arc drops"
            );
            assert_eq!(held_bytes.load(Ordering::SeqCst), 16_384);

            drop(delayed_tx_clone);
            assert_eq!(
                *events.lock().unwrap(),
                vec!["underlying_socket_dropped", "reservation_dropped"]
            );
            assert_eq!(held_bytes.load(Ordering::SeqCst), 0);
            assert_eq!(lane.in_flight_bytes(), 0);
        }

        // Case 3: Multi-threaded future-drop cancellation (repeated across 16 runs to
        // cover both task-drop interleavings while `rx.next()` is actively polled and
        // `pump` is stalled mid-flush).
        for iter in 0..16 {
            let agent = ObjectId::new();
            let (tx, _cancel, ctrl_rx) =
                hub.register_agent(agent, tenant, owner, OsKind::Linux, 4, false, true);
            let lane = hub
                .agent_terminal_relay_lane(agent, Some(&tx))
                .expect("terminal lane");
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let held_bytes = Arc::new(AtomicUsize::new(0));
            let dropped_notify = Arc::new(tokio::sync::Notify::new());
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (_hold_tx, release_rx) = tokio::sync::oneshot::channel();
            let (rx_polling_tx, rx_polling_rx) = tokio::sync::oneshot::channel();

            let events_for_task = Arc::clone(&events);
            let lane_for_task = Arc::clone(&lane);
            let handler = tokio::spawn(async move {
                let mut split_socket = GuardedSplitSocket::new(SharedSplitSocket {
                    events: events_for_task,
                    started_tx: Some(started_tx),
                    release_rx: Some(release_rx),
                    flushing: false,
                    buffered_bytes: Vec::new(),
                });
                let _pump = AbortPumpOnDrop::new(tokio::spawn(pump_agent_server_messages(
                    ctrl_rx,
                    Some(lane_for_task),
                    split_socket.tx_clone(),
                )));
                let (socket_rx, _socket_tx) = split_socket.parts_mut();
                let _ = rx_polling_tx.send(());
                let _ = socket_rx.next().await;
            });

            tokio::time::timeout(std::time::Duration::from_secs(2), rx_polling_rx)
                .await
                .expect("handler polling rx")
                .expect("rx signal");

            held_bytes.fetch_add(8_192, Ordering::SeqCst);
            let res: crate::hub::TerminalRelayReservation = Arc::new(EventOrderedReservation {
                events: Arc::clone(&events),
                held_bytes: Arc::clone(&held_bytes),
                bytes: 8_192,
                dropped_notify: Arc::clone(&dropped_notify),
            });
            hub.send_terminal_relay_to_agent_in_tenant(
                agent,
                tenant,
                ServerMsg::SshSessionStreamFrame {
                    stream_id: format!("split-future-cancel-{iter}"),
                    payload_b64: "CCCC".into(),
                },
                8_192,
                res,
            )
            .expect("enqueued");

            tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
                .await
                .expect("sink started")
                .expect("signal received");

            // Cancel the outer handler future without running explicit teardown.
            handler.abort();
            let _ = handler.await;

            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while held_bytes.load(Ordering::SeqCst) != 0 {
                    dropped_notify.notified().await;
                }
            })
            .await
            .expect("reservation dropped after future cancellation");

            assert_eq!(
                *events.lock().unwrap(),
                vec!["underlying_socket_dropped", "reservation_dropped"],
                "future-drop cancellation iter {iter} must dispose underlying socket before reservation"
            );
            assert_eq!(lane.in_flight_bytes(), 0);
            assert_eq!(hub.agent_terminal_relay_accounted_bytes(agent), 0);
        }

        // Case 4: Multi-threaded panic/unwind inside the handler future while `socket_rx`
        // is borrowed and `pump` is stalled mid-flush.
        {
            let agent = ObjectId::new();
            let (tx, _cancel, ctrl_rx) =
                hub.register_agent(agent, tenant, owner, OsKind::Linux, 4, false, true);
            let lane = hub
                .agent_terminal_relay_lane(agent, Some(&tx))
                .expect("terminal lane");
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let held_bytes = Arc::new(AtomicUsize::new(0));
            let dropped_notify = Arc::new(tokio::sync::Notify::new());
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (_hold_tx, release_rx) = tokio::sync::oneshot::channel();
            let (panic_now_tx, panic_now_rx) = tokio::sync::oneshot::channel();

            let events_for_task = Arc::clone(&events);
            let lane_for_task = Arc::clone(&lane);
            let handler = tokio::spawn(async move {
                let mut split_socket = GuardedSplitSocket::new(SharedSplitSocket {
                    events: events_for_task,
                    started_tx: Some(started_tx),
                    release_rx: Some(release_rx),
                    flushing: false,
                    buffered_bytes: Vec::new(),
                });
                let _pump = AbortPumpOnDrop::new(tokio::spawn(pump_agent_server_messages(
                    ctrl_rx,
                    Some(lane_for_task),
                    split_socket.tx_clone(),
                )));
                let (socket_rx, _socket_tx) = split_socket.parts_mut();
                tokio::select! {
                    _ = socket_rx.next() => {}
                    _ = panic_now_rx => {
                        panic!("simulated handler panic while split socket send is stalled");
                    }
                }
            });

            held_bytes.fetch_add(12_288, Ordering::SeqCst);
            let res: crate::hub::TerminalRelayReservation = Arc::new(EventOrderedReservation {
                events: Arc::clone(&events),
                held_bytes: Arc::clone(&held_bytes),
                bytes: 12_288,
                dropped_notify: Arc::clone(&dropped_notify),
            });
            hub.send_terminal_relay_to_agent_in_tenant(
                agent,
                tenant,
                ServerMsg::SshSessionStreamFrame {
                    stream_id: "split-panic-unwind".into(),
                    payload_b64: "DDDD".into(),
                },
                12_288,
                res,
            )
            .expect("enqueued");

            tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
                .await
                .expect("sink started")
                .expect("signal received");

            let _ = panic_now_tx.send(());
            let join_err = handler
                .await
                .expect_err("handler task must terminate via panic");
            assert!(join_err.is_panic(), "expected panic join error");

            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while held_bytes.load(Ordering::SeqCst) != 0 {
                    dropped_notify.notified().await;
                }
            })
            .await
            .expect("reservation dropped after panic unwind");

            assert_eq!(
                *events.lock().unwrap(),
                vec!["underlying_socket_dropped", "reservation_dropped"],
                "panic/unwind must dispose underlying socket strictly before reservation"
            );
            assert_eq!(lane.in_flight_bytes(), 0);
            assert_eq!(hub.agent_terminal_relay_accounted_bytes(agent), 0);
        }
    }

    fn test_agent(tenant_id: ObjectId, name: &str, display_name: Option<&str>, is_guest: bool) -> Agent {
        let now = meshharbor_id::now_ms_truncated();
        let mut a: Agent = serde_json::from_value(serde_json::json!({
            "tenant_id": tenant_id,
            "owner_user_id": ObjectId::new(),
            "name": name,
            "machine_id": format!("m-{name}-{}", ObjectId::new().to_hex()),
            "os": "linux",
            "agent_version": "9.5.0",
            "agent_token_hash": "hash",
            "status": "online",
            "last_seen_at": now,
            "created_at": now,
            "updated_at": now,
        }))
        .unwrap();
        a.id = Some(ObjectId::new());
        a.display_name = display_name.map(str::to_string);
        a.is_guest = is_guest;
        a
    }

    #[test]
    fn operator_target_resolution_handles_large_own_fleet_ambiguity_and_cross_tenant_rules() {
        let home_tid = ObjectId::new();
        let foreign_tid_a = ObjectId::new();
        let foreign_tid_b = ObjectId::new();

        // >500 local agents: row #550 must still resolve cleanly (no 500-row cap!).
        let mut local_fleet: Vec<Agent> = (0..560)
            .map(|i| test_agent(home_tid, &format!("node-{i:04}"), None, false))
            .collect();
        let local_dup_1 = test_agent(home_tid, "SharedBox", None, false);
        let local_dup_2 = test_agent(home_tid, "sharedbox", None, false);
        let local_guest = test_agent(home_tid, "guest-local", None, true);
        local_fleet.push(local_dup_1);
        local_fleet.push(local_dup_2);
        local_fleet.push(local_guest.clone());

        match resolve_local_agent_candidates(&local_fleet, "node-0550", false) {
            TargetLookup::Found(a) => assert_eq!(a.name, "node-0550"),
            other => panic!("expected row 550 found, got {other:?}"),
        }
        // Local CI ambiguity is terminal (must NOT silently pick first or fall through).
        match resolve_local_agent_candidates(&local_fleet, "SHAREDBOX", false) {
            TargetLookup::Ambiguous(list) => assert_eq!(list.len(), 2),
            other => panic!("expected local Ambiguous, got {other:?}"),
        }
        // Exact-case own-tenant match breaks CI tie cleanly.
        match resolve_local_agent_candidates(&local_fleet, "SharedBox", false) {
            TargetLookup::Found(a) => assert_eq!(a.name, "SharedBox"),
            other => panic!("expected exact match SharedBox, got {other:?}"),
        }
        // Non-superadmin cannot resolve local guest by ID or name.
        assert!(matches!(
            resolve_local_agent_candidates(
                &local_fleet,
                &local_guest.id.unwrap().to_hex(),
                false
            ),
            TargetLookup::NotFound
        ));
        assert!(matches!(
            resolve_local_agent_candidates(
                &local_fleet,
                &local_guest.id.unwrap().to_hex(),
                true
            ),
            TargetLookup::Found(_)
        ));

        // Cross-tenant matching matrix:
        let foreign_a = test_agent(foreign_tid_a, "cs9242a", Some("Lab A"), false);
        let foreign_b1 = test_agent(foreign_tid_a, "workstation", None, false);
        let foreign_b2 = test_agent(foreign_tid_b, "workstation", None, false);
        let foreign_guest = test_agent(foreign_tid_b, "guest-mac", None, true);
        let foreign_all = vec![
            foreign_a.clone(),
            foreign_b1.clone(),
            foreign_b2.clone(),
            foreign_guest.clone(),
        ];
        let mut meta = std::collections::HashMap::new();
        meta.insert(
            foreign_a.id.unwrap(),
            CrossTenantMeta {
                owner_label: "chentaocao".into(),
                owner_username: Some("chentaocao".into()),
                owner_email: Some("ct@example.com".into()),
                tenant_slug: Some("ct-org".into()),
                tenant_name: Some("CT Org".into()),
            },
        );
        meta.insert(
            foreign_b1.id.unwrap(),
            CrossTenantMeta {
                owner_label: "alice".into(),
                owner_username: Some("alice".into()),
                owner_email: Some("alice@example.com".into()),
                tenant_slug: Some("alice-org".into()),
                tenant_name: Some("Alice Org".into()),
            },
        );
        meta.insert(
            foreign_b2.id.unwrap(),
            CrossTenantMeta {
                owner_label: "bob".into(),
                owner_username: Some("bob".into()),
                owner_email: Some("bob@example.com".into()),
                tenant_slug: Some("bob-org".into()),
                tenant_name: Some("Bob Org".into()),
            },
        );
        meta.insert(
            foreign_guest.id.unwrap(),
            CrossTenantMeta {
                owner_label: "bob".into(),
                owner_username: Some("bob".into()),
                owner_email: Some("bob@example.com".into()),
                tenant_slug: Some("bob-org".into()),
                tenant_name: Some("Bob Org".into()),
            },
        );

        // Unique bare name resolves cross-tenant.
        match resolve_cross_tenant_candidates(&foreign_all, &meta, "cs9242a") {
            TargetLookup::Found(a) => assert_eq!(a.id, foreign_a.id),
            other => panic!("expected cs9242a found, got {other:?}"),
        }
        // Ambiguous bare name fails closed with immutable `<owner>/<name> (<tid>/<aid>)` hints.
        match resolve_cross_tenant_candidates(&foreign_all, &meta, "workstation") {
            TargetLookup::Ambiguous(m) => {
                assert_eq!(m.len(), 2);
                let msg = format_ambiguous_target("workstation", &m);
                assert!(msg.contains("alice/workstation"));
                assert!(msg.contains("bob/workstation"));
                assert!(msg.contains(&foreign_b1.id.unwrap().to_hex()));
                assert!(msg.contains(&foreign_b2.id.unwrap().to_hex()));
            }
            other => panic!("expected Ambiguous for workstation, got {other:?}"),
        }
        // `<qualifier>/<device>` resolves cleanly by username, email, or tenant slug.
        for q in ["bob/workstation", "bob@example.com/workstation", "bob-org/workstation"] {
            match resolve_cross_tenant_candidates(&foreign_all, &meta, q) {
                TargetLookup::Found(a) => assert_eq!(a.id, foreign_b2.id),
                other => panic!("expected bob/workstation for {q}, got {other:?}"),
            }
        }
        // Guests are EXCLUDED on bare name cross-tenant, but reachable by
        // explicit `<qualifier>/<device>` or exact 24-hex ID.
        assert!(matches!(
            resolve_cross_tenant_candidates(&foreign_all, &meta, "guest-mac"),
            TargetLookup::NotFound
        ));
        match resolve_cross_tenant_candidates(&foreign_all, &meta, "bob/guest-mac") {
            TargetLookup::Found(a) => assert_eq!(a.id, foreign_guest.id),
            other => panic!("expected guest-mac found by qualified bob/guest-mac, got {other:?}"),
        }
        match resolve_cross_tenant_candidates(
            &foreign_all,
            &meta,
            &foreign_guest.id.unwrap().to_hex(),
        ) {
            TargetLookup::Found(a) => assert_eq!(a.id, foreign_guest.id),
            other => panic!("expected guest-mac found by exact 24-hex id, got {other:?}"),
        }
    }
}
