// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! `network`'s half of the agent socket (FR-69 P5c → P7b): what the module
//! registers through the core's `AgentSocketRegistry` from its init, so the
//! socket — the fleet module's — dispatches every message to its owner
//! without naming this crate. (`remote`'s half registers itself the same way.)
//!
//! The order inside the network handler is the socket's old pipeline
//! verbatim: the tunnel-client relay (this agent as an ORIGINATOR of
//! tunnels), the tunnel relay (this agent as a TARGET), the overlay relay,
//! then the five explicit arms. Each stage consumes what it owns and hands
//! the rest on; what none of them owns goes back to the socket for the Hub's
//! own dispatch, exactly as before.
//!
//! Per-connection state (the tunnel originator with its sessions and
//! transports, the probe-persist throttle) is keyed by the connection id the
//! socket minted — never by agent id: two connections of one agent overlap
//! during a displacement, and the old one's teardown must not find the new
//! one's sessions.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use meshharbor_id::ObjectId;
use dashmap::DashMap;
use meshharbor_core::{AgentCtx, AgentMsgHandler, AgentSocketLifecycle};
use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::debug;

use crate::NetworkState;
use crate::agent_arms::{
    handle_agent_bulk_v3_revalidate, handle_agent_ssh_request, handle_derp_ticket_request,
    handle_relay_probe_report, record_key_rotation_report, record_ssh_activity,
    relay_tunnel_msg_from_agent,
};
use crate::overlay::NodeIdentity;
use crate::tunnel::{
    Originator, TunnelSession, relay_tunnel_client_msg_from_agent,
    teardown_agent_originated_sessions, terminate_sessions_targeting_agent,
};

/// Maximum concurrent `ClientMsg::PublicIngressDial` tasks per agent WebSocket
/// connection so a flooding edge cannot spawn unbounded control-plane tasks.
const MAX_CONCURRENT_PUBLIC_INGRESS_DIALS_PER_CONN: usize = 64;

/// What the network arms keep per connection. The originator is shared
/// (`Arc`) so the teardown can take the sessions out from under a handler
/// call that still holds the lock, without a `Clone` on the originator.
struct NetConn {
    orig: Arc<Originator>,
    sessions: HashMap<ObjectId, TunnelSession>,
    transports: Vec<String>,
    last_probe_persist: Option<std::time::Instant>,
    /// MeshHarbor #19 — the inventory snapshot this connection is sending.
    inventory: crate::net_inventory::Assembly,
    /// Per-connection concurrency guard for `ClientMsg::PublicIngressDial`.
    public_ingress_dial_sem: Arc<Semaphore>,
}

fn try_acquire_public_ingress_dial_permit(
    sem: &Arc<Semaphore>,
    stream_id: &str,
    reply_tx: &mpsc::Sender<ServerMsg>,
) -> Option<OwnedSemaphorePermit> {
    match sem.clone().try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            let _ = reply_tx.try_send(ServerMsg::PublicIngressDialError {
                stream_id: stream_id.to_string(),
                code: "dial_rate_limited".to_string(),
                reason: "too many concurrent public ingress dial requests on this connection"
                    .to_string(),
            });
            None
        }
    }
}

const MAX_TRACKED_AGENT_ZONE_POLICIES: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq)]
struct AgentSyncedZonePolicy {
    tenant_id: ObjectId,
    zone: Option<String>,
    strict: bool,
    allowed_countries: Vec<String>,
}

impl AgentSyncedZonePolicy {
    fn from_hub_policy(
        tenant_id: ObjectId,
        policy: Option<&meshharbor_mod_fleet::hub::AgentZoneIcePolicy>,
    ) -> Self {
        match policy {
            Some(p) => {
                let mut countries: Vec<String> = p.allowed_countries.iter().cloned().collect();
                countries.sort_unstable();
                Self {
                    tenant_id,
                    zone: p.zone.clone(),
                    strict: p.strict,
                    allowed_countries: countries,
                }
            }
            None => Self {
                tenant_id,
                zone: None,
                strict: true,
                allowed_countries: Vec::new(),
            },
        }
    }

    fn effective_policy_eq(&self, other: &Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.zone == other.zone
            && self.strict == other.strict
            && self.allowed_countries == other.allowed_countries
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelloZoneRefanDecision {
    /// Identical effective zone/policy (`tenant_id, zone, strict, allowed_countries`):
    /// skip tenant-wide refan completely regardless of volatile `auth_revision`
    /// bumps from ordinary peer joins.
    SkipUnchanged,
    /// Agent's prior policy was not yet synced on this pod: reconcile,
    /// coalescing concurrent cold hellos per `(tenant_id, rev)`.
    CoalescedSync,
    /// Agent's effective zone/strictness/allowed countries actually flipped:
    /// force session/zone recheck and policy refan immediately.
    PolicyChanged,
}

fn classify_zoned_hello_refan(
    prev: Option<&AgentSyncedZonePolicy>,
    current: &AgentSyncedZonePolicy,
) -> HelloZoneRefanDecision {
    match prev {
        None => HelloZoneRefanDecision::CoalescedSync,
        Some(p) if !p.effective_policy_eq(current) => HelloZoneRefanDecision::PolicyChanged,
        Some(_) => HelloZoneRefanDecision::SkipUnchanged,
    }
}

/// `network`'s half of the agent socket, over the host's tunnel, overlay,
/// relay, DERP-ticket, SSH and key-rotation code.
pub struct NetworkAgentSocket {
    state: NetworkState,
    conns: DashMap<String, Arc<Mutex<NetConn>>>,
    synced_zone_policies: DashMap<ObjectId, AgentSyncedZonePolicy>,
    /// Per-agent serializer ensuring ordered `ClientMsg::SshDirectoryEnvelope` frames
    /// apply in exact arrival order without spurious out-of-order `SequenceGap` resyncs.
    ssh_directory_locks: DashMap<ObjectId, Arc<Mutex<()>>>,
}

impl NetworkAgentSocket {
    pub fn new(state: NetworkState) -> Self {
        Self {
            state,
            conns: DashMap::new(),
            synced_zone_policies: DashMap::new(),
            ssh_directory_locks: DashMap::new(),
        }
    }

    fn ssh_directory_lock(&self, agent_id: ObjectId) -> Arc<Mutex<()>> {
        self.ssh_directory_locks
            .entry(agent_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .value()
            .clone()
    }

    fn conn(&self, ctx: &AgentCtx) -> Option<Arc<Mutex<NetConn>>> {
        self.conns.get(&ctx.conn_id).map(|e| e.value().clone())
    }

    fn record_synced_zone_policy(&self, agent_id: ObjectId, policy: AgentSyncedZonePolicy) {
        if !self.synced_zone_policies.contains_key(&agent_id)
            && self.synced_zone_policies.len() >= MAX_TRACKED_AGENT_ZONE_POLICIES
        {
            self.synced_zone_policies.clear();
        }
        self.synced_zone_policies.insert(agent_id, policy);
    }
}

#[async_trait]
impl AgentMsgHandler for NetworkAgentSocket {
    async fn handle(&self, ctx: &AgentCtx, msg: ClientMsg) -> Option<ClientMsg> {
        let state = &self.state;
        let msg = match msg {
            ClientMsg::ReturnWork { .. } => {
                return None;
            }
            ClientMsg::SharedSshPrepared {
                session_id,
                accepted,
            } => {
                crate::shared_ssh::handle_prepared(state, ctx, session_id, accepted).await;
                return None;
            }
            ClientMsg::SharedSshLeaseChallenge {
                session_id,
                grant_id,
                lease_epoch,
                challenge_id,
            } => {
                crate::shared_ssh::handle_lease_challenge(
                    state,
                    ctx,
                    session_id,
                    grant_id,
                    lease_epoch,
                    challenge_id,
                )
                .await;
                return None;
            }
            other => other,
        };
        if !crate::shared_ssh::agent_frame_allowed(state, ctx, &msg) {
            return None;
        }
        let Some(conn) = self.conn(ctx) else {
            // No hello ran for this connection (cannot happen: the socket
            // calls `hello` before it reads); hand the message back rather
            // than drop it silently.
            debug!(agent = %ctx.agent_id, conn = %ctx.conn_id, "network arm without a connection record");
            return Some(msg);
        };
        let mut conn = conn.lock().await;
        let NetConn {
            orig,
            sessions,
            transports,
            last_probe_persist,
            inventory,
            public_ingress_dial_sem,
        } = &mut *conn;
        // P3b-2 — this agent as a tunnel ORIGINATOR (declared routes).
        let msg =
            relay_tunnel_client_msg_from_agent(state, orig.as_ref(), sessions, transports, msg)
                .await?;
        // This agent as a tunnel TARGET.
        let msg = relay_tunnel_msg_from_agent(state, msg).await?;
        // The overlay node behind this socket.
        let msg = crate::overlay::relay_overlay_msg_from_node(
            state,
            NodeIdentity::Agent(ctx.agent_id),
            &ctx.conn_id,
            msg,
        )
        .await?;
        match msg {
            ClientMsg::RelayProbeReport { results } => {
                handle_relay_probe_report(state, ctx.agent_id, &results, last_probe_persist).await;
                None
            }
            ClientMsg::NetInventory {
                boot_id,
                seq,
                page,
                pages,
                observed_at_ms,
                inventory: body,
            } => {
                let page = crate::net_inventory::Page {
                    boot_id,
                    seq,
                    page,
                    pages,
                    observed_at_ms,
                    inventory: *body,
                };
                crate::net_inventory::receive(state, ctx, inventory, page).await;
                None
            }
            ClientMsg::ManagedForwardStatus { statuses, confirm } => {
                crate::managed_forward::record_status(state, ctx.tenant_id, ctx.agent_id, statuses)
                    .await;
                // The status arrived over this connection after the nft
                // change: the control path survived it. Say so on the same
                // connection, so the agent's watchdog keeps the change.
                if let Some(generation) = confirm {
                    let _ = ctx.tx.try_send(
                        meshharbor_remote_control::signaling::ServerMsg::ManagedForwardConfirm {
                            generation,
                        },
                    );
                }
                None
            }
            ClientMsg::DerpTicketRequest {} => {
                handle_derp_ticket_request(state, ctx.agent_id, &ctx.tx).await;
                None
            }
            ClientMsg::SshRequest {
                request_id,
                target,
                public_key,
                session_secs,
                two_factor_code,
                supports_shared_bridge,
                requested_account,
            } => {
                let state = state.clone();
                let (tenant_id, agent_id, reply_tx) = (ctx.tenant_id, ctx.agent_id, ctx.tx.clone());
                tokio::spawn(async move {
                    handle_agent_ssh_request(
                        &state,
                        tenant_id,
                        agent_id,
                        request_id,
                        target,
                        public_key,
                        session_secs,
                        two_factor_code,
                        supports_shared_bridge,
                        requested_account,
                        reply_tx,
                    )
                    .await;
                });
                None
            }
            // FR-83 — the target's answer to a grant. The agent id is the
            // authenticated socket's, never the frame's: an ack confirms only
            // the grant that was pushed to THIS device.
            ClientMsg::SshGrantAck { grant_id, refused } => {
                if !state
                    .ssh_grant_acks
                    .deliver(&grant_id, ctx.agent_id, refused)
                {
                    // The caller gave up (past the bound) or never waited.
                    // Worth a line: a stream of these from one device says its
                    // control connection is slower than the bound.
                    debug!(
                        agent_id = %ctx.agent_id, %grant_id, ?refused,
                        "ssh: grant ack with no waiter — late, or not this device's grant"
                    );
                }
                None
            }
            // v7.9.0 (§4.6) — active Bulk V3 lease renewal (<= 15s) or resume
            // re-authorization. Caller identity is strictly `ctx.tenant_id` /
            // `ctx.agent_id` from the authenticated WS session.
            ClientMsg::BulkV3Revalidate {
                request_id,
                ssh_grant_id,
                grant_token,
                source_device_id,
                destination_device_id,
                expected_policy_epoch,
                is_resume,
            } => {
                let state = state.clone();
                let (tenant_id, agent_id, reply_tx) = (ctx.tenant_id, ctx.agent_id, ctx.tx.clone());
                tokio::spawn(async move {
                    handle_agent_bulk_v3_revalidate(
                        &state,
                        tenant_id,
                        agent_id,
                        request_id,
                        ssh_grant_id,
                        grant_token,
                        source_device_id,
                        destination_device_id,
                        expected_policy_epoch,
                        is_resume,
                        reply_tx,
                    )
                    .await;
                });
                None
            }
            ClientMsg::SshActivity {
                grant_id,
                caller,
                kind,
                detail,
                exit_code,
                allowed,
            } => {
                let state = state.clone();
                let (tenant_id, agent_id) = (ctx.tenant_id, ctx.agent_id);
                tokio::spawn(async move {
                    record_ssh_activity(
                        &state, tenant_id, agent_id, grant_id, caller, kind, detail, exit_code,
                        allowed,
                    )
                    .await;
                });
                None
            }
            ClientMsg::KeyRotated {
                request_id,
                outcome,
                old_public_key,
                new_public_key,
                key_epoch,
                detail,
            } => {
                let state = state.clone();
                let (tenant_id, agent_id) = (ctx.tenant_id, ctx.agent_id);
                tokio::spawn(async move {
                    record_key_rotation_report(
                        &state,
                        tenant_id,
                        agent_id,
                        request_id,
                        outcome,
                        old_public_key,
                        new_public_key,
                        key_epoch,
                        detail,
                    )
                    .await;
                });
                None
            }
            ClientMsg::VpnGatewayStatus {
                applied_rev,
                apply_state,
                apply_error,
                active_paths,
                live_caps,
                vpn_endpoints,
                vpn_flow_port,
                vpn_public_host,
                tx_bps,
                rx_bps,
                entry_loads,
                core_engine,
                core_version,
                tls_fallback_enabled,
            } => {
                let state = state.clone();
                let (tenant_id, agent_id) = (ctx.tenant_id, ctx.agent_id);
                tokio::spawn(async move {
                    crate::vpn::handle_gateway_status(
                        &state,
                        tenant_id,
                        agent_id,
                        applied_rev,
                        apply_state,
                        apply_error,
                        active_paths,
                        live_caps,
                        vpn_endpoints,
                        vpn_flow_port,
                        vpn_public_host,
                        tx_bps,
                        rx_bps,
                        entry_loads,
                        core_engine,
                        core_version,
                        tls_fallback_enabled,
                    )
                    .await;
                });
                None
            }
            ClientMsg::VpnGatewayProbeResult {
                request_id,
                results,
                error,
            } => {
                let delivered = state.fleet.rc_hub.deliver_vpn_gateway_probe_result(
                    &request_id,
                    meshharbor_remote_control::models::VpnGatewayProbeAnswer {
                        request_id: request_id.clone(),
                        results,
                        error,
                    },
                );
                if !delivered {
                    debug!(
                        agent_id = %ctx.agent_id,
                        %request_id,
                        "vpn: gateway probe result arrived with no awaiting caller"
                    );
                }
                None
            }
            ClientMsg::VpnLocalApiProxyResp {
                request_id,
                status,
                content_type,
                body,
            } => {
                if status == 200
                    && body.trim_start().starts_with('{')
                    && (body.contains("\"revision_epoch\"")
                        || body.contains("\"device_vpn_revision\"")
                        || body.contains("\"command_revision\""))
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(&body)
                {
                    let (rev, epoch) = crate::vpn::extract_device_vpn_revision_from_json(&val);
                    crate::vpn::record_device_vpn_revision(ctx.agent_id, rev, epoch);
                }
                let delivered = state.fleet.rc_hub.deliver_vpn_local_api_proxy_resp(
                    ctx.agent_id,
                    meshharbor_remote_control::models::VpnLocalApiProxyResponse {
                        request_id: request_id.clone(),
                        status,
                        content_type,
                        body,
                    },
                );
                if !delivered {
                    debug!(
                        agent_id = %ctx.agent_id,
                        %request_id,
                        "vpn: local API proxy response arrived with no awaiting caller or agent mismatch"
                    );
                }
                None
            }
            ClientMsg::VpnCommandResult {
                request_id,
                response,
            } => {
                let (rev, epoch) = crate::vpn::extract_device_vpn_revision_from_json(&response);
                crate::vpn::record_device_vpn_revision(ctx.agent_id, rev, epoch);
                let delivered = state.fleet.rc_hub.deliver_vpn_command_result(
                    ctx.agent_id,
                    &request_id,
                    response,
                );
                if !delivered {
                    debug!(
                        agent_id = %ctx.agent_id,
                        %request_id,
                        "vpn: command result arrived with no awaiting caller"
                    );
                }
                None
            }
            ClientMsg::SshMgmtResponse {
                request_id,
                payload,
            } => {
                let delivered = state
                    .fleet
                    .rc_hub
                    .deliver_ssh_mgmt_response(&request_id, payload);
                if !delivered {
                    debug!(
                        agent_id = %ctx.agent_id,
                        %request_id,
                        "ssh: mgmt response arrived with no awaiting caller"
                    );
                }
                None
            }
            ClientMsg::SshDirectoryEnvelope { envelope } => {
                match serde_json::from_value::<meshharbor_node_core::session::DirectoryEnvelope>(
                    envelope,
                ) {
                    Ok(env) if env.agent_id == ctx.agent_id => {
                        let state = state.clone();
                        let tenant_id = ctx.tenant_id;
                        let agent_id = ctx.agent_id;
                        let seq_lock = self.ssh_directory_lock(agent_id);
                        tokio::spawn(async move {
                            let _order_guard = seq_lock.lock().await;
                            let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
                            let policy = crate::ssh_directory::resolve_envelope_notify_policy(
                                &state.ssh_directory,
                                tenant_id,
                                &env,
                            )
                            .await;
                            let device_name = state
                                .fleet
                                .agents
                                .find_live_in_tenant(tenant_id, agent_id)
                                .await
                                .ok()
                                .map(|a| a.name);
                            match crate::ssh_directory::ingest_directory_envelope_and_dispatch(
                                &state.ssh_directory,
                                Some(&state.core.notifications),
                                &state.ssh_directory_resync,
                                tenant_id,
                                &env,
                                &policy,
                                device_name.as_deref(),
                                now_ms,
                                |aid| state.fleet.rc_hub.is_agent_online(aid),
                            )
                            .await
                            {
                                Ok((_res, scheduled)) => {
                                    let _ = crate::ssh_directory::dispatch_resync_requests(
                                        &state,
                                        &scheduled,
                                    );
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        %agent_id,
                                        %e,
                                        "ssh-directory: failed to apply DirectoryEnvelope"
                                    );
                                }
                            }
                        });
                    }
                    Ok(env) => {
                        tracing::warn!(
                            conn_agent = %ctx.agent_id,
                            env_agent = %env.agent_id,
                            "ssh-directory: rejected DirectoryEnvelope with mismatched agent_id"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            agent_id = %ctx.agent_id,
                            %e,
                            "ssh-directory: invalid DirectoryEnvelope JSON"
                        );
                    }
                }
                None
            }
            ClientMsg::SshSessionStreamFrame {
                stream_id,
                payload_b64,
            } => {
                use base64::Engine as _;
                if let Ok(sid) = uuid::Uuid::parse_str(stream_id.trim())
                    && let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&payload_b64)
                {
                    let _ = state.ssh_stream_bridge.deliver_agent_stream_frame(
                        ctx.tenant_id,
                        ctx.agent_id,
                        sid,
                        &raw,
                    );
                }
                None
            }
            ClientMsg::SshSessionStreamClosed { stream_id, .. } => {
                if let Ok(sid) = uuid::Uuid::parse_str(stream_id.trim()) {
                    let _ = state.ssh_stream_bridge.handle_agent_stream_closed(
                        ctx.tenant_id,
                        ctx.agent_id,
                        sid,
                    );
                }
                None
            }
            ClientMsg::SshRecordingSearchResponse {
                request_id,
                hits: _ignored_plaintext_hits,
                scanned_decompressed_bytes,
                elapsed_ms,
                truncated,
                agent_pub_b64,
                agent_nonce_b64,
                peer_auth_sig_b64,
                ciphertext_b64,
                error,
            } => {
                // Board B #5 + Board A F16: Tier-2 recording search is strictly
                // mandatory-E2EE; discard any plaintext hits and fail closed if
                // an agent replied without ciphertext or explicit error.
                let effective_error = error.or_else(|| {
                    ciphertext_b64.is_none().then(|| {
                        "plaintext recording search responses are forbidden; agent must return E2EE ciphertext"
                            .to_string()
                    })
                });
                let delivered = state.fleet.rc_hub.deliver_ssh_recording_search_response(
                    ctx.agent_id,
                    &request_id,
                    meshharbor_mod_fleet::hub::SshRecordingSearchReply {
                        request_id: request_id.clone(),
                        hits: Vec::new(),
                        scanned_decompressed_bytes,
                        elapsed_ms,
                        truncated,
                        agent_pub_b64,
                        agent_nonce_b64,
                        peer_auth_sig_b64,
                        ciphertext_b64,
                        error: effective_error,
                    },
                );
                if !delivered {
                    debug!(
                        agent_id = %ctx.agent_id,
                        %request_id,
                        "ssh: recording search response arrived with no awaiting caller or agent mismatch"
                    );
                }
                None
            }
            ClientMsg::SshRecordingEventsResponse {
                request_id,
                ok,
                agent_pub_b64,
                agent_nonce_b64,
                peer_auth_sig_b64,
                ciphertext_b64,
                error,
            } => {
                let delivered = state.fleet.rc_hub.deliver_ssh_recording_events_response(
                    ctx.agent_id,
                    &request_id,
                    meshharbor_mod_fleet::hub::SshRecordingEventsReply {
                        request_id: request_id.clone(),
                        ok,
                        agent_pub_b64,
                        agent_nonce_b64,
                        peer_auth_sig_b64,
                        ciphertext_b64,
                        error,
                    },
                );
                if !delivered {
                    debug!(
                        agent_id = %ctx.agent_id,
                        %request_id,
                        "ssh: recording events response arrived with no awaiting caller or agent mismatch"
                    );
                }
                None
            }
            ClientMsg::SshSessionControlResponse {
                request_id,
                ok,
                status,
                role,
                writer_gen,
                binding_gen,
                binding_id,
                confirmed_input_offset,
                message,
                conflict,
            } => {
                let delivered = state.fleet.rc_hub.deliver_ssh_session_control_response(
                    ctx.agent_id,
                    &request_id,
                    meshharbor_mod_fleet::hub::SshSessionControlReply {
                        ok,
                        status,
                        role,
                        writer_gen,
                        binding_gen,
                        binding_id,
                        confirmed_input_offset,
                        message,
                        conflict,
                    },
                );
                if !delivered {
                    debug!(
                        agent_id = %ctx.agent_id,
                        %request_id,
                        "ssh: session control response arrived with no awaiting caller or agent mismatch"
                    );
                }
                None
            }
            ClientMsg::VpnUsageReport {
                node_id,
                period_ms,
                records,
                node_carrier,
            } => {
                let state = state.clone();
                let (tenant_id, agent_id) = (ctx.tenant_id, ctx.agent_id);
                tokio::spawn(async move {
                    crate::vpn::handle_usage_report(
                        &state,
                        tenant_id,
                        agent_id,
                        node_id,
                        period_ms,
                        records,
                        node_carrier,
                    )
                    .await;
                });
                None
            }
            ClientMsg::PublicIngressTelemetry { reports } => {
                let state = state.clone();
                let agent_id = ctx.agent_id;
                tokio::spawn(async move {
                    crate::public_ingress::handle_telemetry(&state, agent_id, reports).await;
                });
                None
            }
            ClientMsg::PublicIngressDial {
                stream_id,
                route_id,
            } => {
                if let Some(permit) =
                    try_acquire_public_ingress_dial_permit(public_ingress_dial_sem, &stream_id, &ctx.tx)
                {
                    let state = state.clone();
                    let agent_id = ctx.agent_id;
                    let reply_tx = ctx.tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        crate::public_ingress_bridge::handle_public_ingress_dial(
                            &state,
                            agent_id,
                            &reply_tx,
                            stream_id,
                            route_id,
                        )
                        .await;
                    });
                }
                None
            }
            other => Some(other),
        }
    }
}

#[async_trait]
impl AgentSocketLifecycle for NetworkAgentSocket {
    async fn hello(&self, ctx: &AgentCtx) {
        self.state.fleet.rc_hub.bind_control_connection(ctx);
        // MeshHarbor #20 — the forwards this agent should run, on every
        // (re)connect; its caps land with the hello, so give them a moment.
        {
            let (state, tid, aid) = (self.state.clone(), ctx.tenant_id, ctx.agent_id);
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                crate::managed_forward::push_to(&state, tid, aid).await;
                crate::vpn::reconcile_agent_on_connect(&state, tid, aid).await;
                crate::public_ingress::push_public_ingress_map_on_connect(&state, aid).await;
            });
        }
        let orig = Originator {
            principal: tunnel_core::policy::Principal::Agent(ctx.agent_id),
            tenant_id: ctx.tenant_id,
            owner_user_id: ctx.owner_user_id,
            client_version: ctx.agent_version.clone(),
            client_os: ctx.os,
            outbound_tx: ctx.tx.clone(),
            dialed_tid: ctx.dialed_tid.clone(),
            conn_established_ms: ctx.conn_established_ms,
        };
        self.conns.insert(
            ctx.conn_id.clone(),
            Arc::new(Mutex::new(NetConn {
                orig: Arc::new(orig),
                sessions: HashMap::new(),
                transports: Vec::new(),
                last_probe_persist: None,
                inventory: Default::default(),
                public_ingress_dial_sem: Arc::new(Semaphore::new(
                    MAX_CONCURRENT_PUBLIC_INGRESS_DIALS_PER_CONN,
                )),
            })),
        );
        // MeshHarbor `auto`: this connection's opening observation is the
        // agent's zone evidence from now on; an implicit session vouched for
        // by the connection it displaced does not carry over.
        if self
            .state
            .org_relay
            .bind_live_conn(ctx.agent_id, &ctx.conn_id)
            .is_some()
        {
            crate::org_relay::connection_ended(&self.state, ctx.agent_id, "connection_displaced")
                .await;
        }
        // Dynamic Auto zone recomputation: if this tenant configures Logical
        // Network Zones, ONLY trigger refan when this agent's effective
        // zone/policy actually changed (or was not yet synced on this pod),
        // ignoring volatile `auth_revision` bumps from ordinary peer joins and
        // recording synced policy ONLY after delivery succeeds.
        if let Ok(Some(net)) = self
            .state
            .overlay_networks
            .find_for_tenant(ctx.tenant_id)
            .await
            && !net.zones.is_empty()
        {
            let hub_policy = self.state.fleet.rc_hub.agent_zone_ice_policy(ctx.agent_id);
            let current_policy =
                AgentSyncedZonePolicy::from_hub_policy(ctx.tenant_id, hub_policy.as_ref());
            let prev_policy = self
                .synced_zone_policies
                .get(&ctx.agent_id)
                .map(|e| e.value().clone());
            match classify_zoned_hello_refan(prev_policy.as_ref(), &current_policy) {
                HelloZoneRefanDecision::SkipUnchanged => {
                    debug!(
                        agent = %ctx.agent_id,
                        tenant = %ctx.tenant_id,
                        "network agent hello: effective zone policy unchanged; skipping tenant refan"
                    );
                }
                HelloZoneRefanDecision::CoalescedSync => {
                    crate::org_relay::recheck_zones(
                        &self.state,
                        ctx.agent_id,
                        "auto_zone_recomputed",
                    )
                    .await;
                    if crate::overlay::on_agent_zoned_hello_policy_sync(
                        &self.state,
                        ctx.tenant_id,
                        ctx.agent_id,
                        false,
                    )
                    .await
                    {
                        self.record_synced_zone_policy(ctx.agent_id, current_policy);
                    }
                }
                HelloZoneRefanDecision::PolicyChanged => {
                    crate::org_relay::recheck_zones(
                        &self.state,
                        ctx.agent_id,
                        "auto_zone_recomputed",
                    )
                    .await;
                    if crate::overlay::on_agent_zoned_hello_policy_sync(
                        &self.state,
                        ctx.tenant_id,
                        ctx.agent_id,
                        true,
                    )
                    .await
                    {
                        self.record_synced_zone_policy(ctx.agent_id, current_policy);
                    }
                }
            }
        }
        // Re-check persisted SSH directory projection backfills on agent reconnect.
        crate::ssh_directory::on_agent_connected(&self.state, ctx.tenant_id, ctx.agent_id).await;
    }

    /// The device's warm-relay choice mirrored onto its overlay node.
    async fn heartbeat(&self, ctx: &AgentCtx, warm_relay: Option<&str>) {
        match self
            .state
            .overlay_nodes
            .set_warm_relay_for_agent(ctx.agent_id, warm_relay)
            .await
        {
            Ok(0) => {}
            Ok(_) => {
                crate::overlay::invalidate_current_node_for_agent(&self.state, ctx.agent_id);
            }
            Err(e) => {
                tracing::warn!(agent = %ctx.agent_id, %e, "overlay-node warm-relay mirror failed");
            }
        }
    }

    fn revoked(&self, ctx: &AgentCtx) {
        self.state.fleet.rc_hub.unbind_control_connection(ctx);
        self.synced_zone_policies.remove(&ctx.agent_id);
        crate::overlay::revoke_agent_admission(&self.state, ctx.agent_id);
        let events = crate::org_relay::revoke_agent_sync(
            &self.state,
            ctx.tenant_id,
            ctx.agent_id,
            "account_admission_revoked",
        );
        let audit = self.state.peer_relay_audit.clone();
        if !events.is_empty() {
            tokio::spawn(async move {
                for event in events {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        audit.record(event),
                    )
                    .await;
                }
            });
        }
        crate::tunnel::terminate_agent_sessions_now(&self.state, ctx.agent_id);
        let _ = self.state.ssh_stream_bridge.close_relays_for_agent(ctx.agent_id);
        // Dispatch has been cancelled before this synchronous hook, releasing
        // its per-connection mutex. Leave records for the normal audit cleanup.
        if let Some(conn) = self.conns.get(&ctx.conn_id)
            && let Ok(conn) = conn.try_lock()
        {
            crate::tunnel::fence_originated_sessions(&self.state, &conn.sessions);
        }
    }

    /// Before the Hub unregistration, regardless of who owns the slot: the
    /// tunnel sessions this connection originated die with its peers (P3b-2),
    /// and every session targeting the agent is unrecoverable on a new
    /// connection instance (P7 flap resilience).
    async fn closing(&self, ctx: &AgentCtx) {
        self.state.fleet.rc_hub.unbind_control_connection(ctx);
        // MeshHarbor `auto`: what this connection's zone vouched for ends here.
        if self
            .state
            .org_relay
            .unbind_live_conn(ctx.agent_id, &ctx.conn_id)
        {
            crate::org_relay::connection_ended(&self.state, ctx.agent_id, "connection_closed")
                .await;
        }
        if let Some((_, conn)) = self.conns.remove(&ctx.conn_id) {
            let conn = match Arc::try_unwrap(conn) {
                Ok(m) => m.into_inner(),
                Err(arc) => {
                    // A handler call still holds the lock: wait for it and
                    // take the state out from under it rather than skip the
                    // teardown.
                    let mut guard = arc.lock().await;
                    NetConn {
                        orig: guard.orig.clone(),
                        sessions: std::mem::take(&mut guard.sessions),
                        transports: std::mem::take(&mut guard.transports),
                        last_probe_persist: guard.last_probe_persist.take(),
                        inventory: Default::default(),
                        public_ingress_dial_sem: guard.public_ingress_dial_sem.clone(),
                    }
                }
            };
            teardown_agent_originated_sessions(&self.state, conn.orig.as_ref(), conn.sessions)
                .await;
        }
        terminate_sessions_targeting_agent(&self.state, ctx.agent_id).await;
    }

    /// The overlay leave, ONLY if the Hub removal was this connection's:
    /// unconditional, a displaced connection's late teardown would mark the
    /// node Offline after the replacing connection's re-join set it Online
    /// (rc.307 B).
    async fn closed(&self, ctx: &AgentCtx, removal_was_ours: bool) {
        if removal_was_ours {
            crate::overlay::handle_overlay_disconnect(
                &self.state,
                NodeIdentity::Agent(ctx.agent_id),
            )
            .await;
            // Mark SSH directory rows connectivity_state = offline (NEVER process_state = lost!).
            let _ = self.state.ssh_stream_bridge.close_relays_for_agent(ctx.agent_id);
            self.ssh_directory_locks.remove(&ctx.agent_id);
            crate::ssh_directory::on_agent_disconnected(
                &self.state,
                ctx.tenant_id,
                ctx.agent_id,
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_mod_fleet::hub::AgentZoneIcePolicy;
    use std::collections::HashSet;

    fn mk_hub_policy(zone: Option<&str>, strict: bool, countries: &[&str]) -> AgentZoneIcePolicy {
        AgentZoneIcePolicy {
            policy_revision: 1,
            strict,
            allowed_countries: countries.iter().map(|s| (*s).to_string()).collect::<HashSet<_>>(),
            zone: zone.map(str::to_string),
            zones: Arc::new(Vec::new()),
        }
    }

    #[test]
    fn zoned_hello_refan_skips_unchanged_and_fires_only_on_initial_or_real_policy_change() {
        let tid = ObjectId::new();
        let hub_cn = mk_hub_policy(Some("cn"), true, &["CN", "HK"]);
        let cn_policy = AgentSyncedZonePolicy::from_hub_policy(tid, Some(&hub_cn));

        // 1. First hello on this pod (prior policy unsynced) -> CoalescedSync.
        assert_eq!(
            classify_zoned_hello_refan(None, &cn_policy),
            HelloZoneRefanDecision::CoalescedSync
        );

        // 2. Repeated hello with identical effective zone/policy (regardless of
        //    volatile `auth_revision` bumps from ordinary peer joins!) -> SkipUnchanged!
        let hub_cn_reordered = mk_hub_policy(Some("cn"), true, &["HK", "CN"]);
        let cn_policy_again = AgentSyncedZonePolicy::from_hub_policy(tid, Some(&hub_cn_reordered));
        assert_eq!(
            classify_zoned_hello_refan(Some(&cn_policy), &cn_policy_again),
            HelloZoneRefanDecision::SkipUnchanged
        );

        // 3. Real zone flip (roamed from "cn" -> "hk") -> PolicyChanged!
        let hub_hk = mk_hub_policy(Some("hk"), false, &["HK"]);
        let hk_policy = AgentSyncedZonePolicy::from_hub_policy(tid, Some(&hub_hk));
        assert_eq!(
            classify_zoned_hello_refan(Some(&cn_policy), &hk_policy),
            HelloZoneRefanDecision::PolicyChanged
        );

        // 4. Real strictness or allowed_countries flip in same zone -> PolicyChanged!
        let hub_cn_relaxed = mk_hub_policy(Some("cn"), false, &["CN", "HK"]);
        let cn_relaxed = AgentSyncedZonePolicy::from_hub_policy(tid, Some(&hub_cn_relaxed));
        assert_eq!(
            classify_zoned_hello_refan(Some(&cn_policy), &cn_relaxed),
            HelloZoneRefanDecision::PolicyChanged
        );
    }

    #[test]
    fn public_ingress_dial_semaphore_fails_fast_with_dial_rate_limited() {
        assert_eq!(MAX_CONCURRENT_PUBLIC_INGRESS_DIALS_PER_CONN, 64);
        let sem = Arc::new(Semaphore::new(2));
        let (tx, mut rx) = mpsc::channel::<ServerMsg>(8);

        let p1 = try_acquire_public_ingress_dial_permit(&sem, "stream_0001", &tx)
            .expect("permit 1");
        let p2 = try_acquire_public_ingress_dial_permit(&sem, "stream_0002", &tx)
            .expect("permit 2");
        assert!(
            try_acquire_public_ingress_dial_permit(&sem, "stream_0003", &tx).is_none(),
            "third concurrent dial must fail fast"
        );
        match rx.try_recv().expect("dial error frame") {
            ServerMsg::PublicIngressDialError {
                stream_id, code, ..
            } => {
                assert_eq!(stream_id, "stream_0003");
                assert_eq!(code, "dial_rate_limited");
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        drop(p1);
        drop(p2);
        assert!(try_acquire_public_ingress_dial_permit(&sem, "stream_0004", &tx).is_some());
    }
}
