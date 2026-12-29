// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Production interactive-session QUIC transport, real bidirectional RPC dispatch,
//! live carrier migration execution, and remote target routing (`Board A F6`, `Board C #2`).
//!
//! Wires together:
//! - Production registration of `SESSION_QUIC_UDP_PORT` (`19094`) and client reply port
//!   `SESSION_QUIC_CLIENT_PORT` (`19095`) on `OverlayRuntime`'s `ServiceUdpDemux`.
//! - Real accepted QUIC bidirectional stream handlers (`Open`, `Control`, `Stream`) using
//!   the framed session control/stream protocol, feeding real `InputDispatched` /
//!   OS-confirmed `InputAcked` / `AppBackpressure` telemetry into the sole
//!   `SessionCarrierSupervisor`.
//! - Live execution of `SupervisorAction::Migrate` on the transport owner (recomputing
//!   `CarrierMtuPolicy`, updating applied carrier state, and invalidating/rebinding stale
//!   outbound peer QUIC connections).
//! - Authenticated overlay peer routing for remote `agent_id` targets on Open, Control,
//!   and Stream, failing closed (`remote_target_unreachable`) whenever no authenticated
//!   overlay peer route exists — NEVER silently spawning locally.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tunnel_core::localapi::session_stream::{SessionStreamFrame, SessionStreamHello};
use tunnel_core::localapi::{ConnectionType, OverlayView};
use tunnel_core::session_carrier::{
    CarrierCandidateHealth, CarrierMtuPolicy, CarrierSupervisorConfig, CarrierTransportPlan,
    OperationSafety, SessionCarrierKind, SessionCarrierSupervisor, SupervisorAction,
};

use crate::ssh_persist::local_stream::{
    CarrierSignalHook, CarrierStreamSignal, LocalSessionStreamHub, RemoteSessionGrantProof,
};

/// Sole authoritative migration owner token for the daemon's `SessionCarrierSupervisor`.
pub const SESSION_CARRIER_OWNER_TOKEN: u64 = 1;

/// Dedicated internal overlay UDP reply port used by outbound session QUIC clients.
pub const SESSION_QUIC_CLIENT_PORT: u16 = 19095;

/// Alternating internal overlay UDP reply port used for zero-crosstalk make-before-break
/// QUIC carrier migration (`Board A F6`).
pub const SESSION_QUIC_MIGRATION_CLIENT_PORT: u16 = 19096;

/// Bounded client reply port pool (`19095..=19102`) ensuring overlapping migrations across
/// active and draining peer connections NEVER overwrite a live ingress sink (`R4-A2`).
pub const SESSION_QUIC_CLIENT_PORT_POOL: [u16; 8] = [
    19095, 19096, 19097, 19098, 19099, 19100, 19101, 19102,
];

/// Authenticated remote peer + server-verified account-level `SshGrant` proof context
/// propagated from `ServiceUdpDemux` `PeerBinding` into target-daemon session Open/Control/Stream
/// handlers (`Board A N4`, `Board C #1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteQuicCallerContext {
    pub local_tenant_id: meshharbor_id::ObjectId,
    pub peer_tenant_id: meshharbor_id::ObjectId,
    pub peer_agent_id: meshharbor_id::ObjectId,
    pub action: String,
    pub grant_id: String,
    pub grant_sig_b64: String,
    pub grant_nonce: String,
}

/// Authoritative writer lease coordinates forwarded during make-before-break QUIC
/// stream migration (`Board A F6`, `F13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicResumeLease {
    pub writer_gen: u64,
    pub binding_gen: u64,
    pub binding_id: uuid::Uuid,
}

/// Unconfirmed client input slice preserved across make-before-break QUIC stream migration (`Board A F6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicPendingInputSlice {
    pub start_offset: u64,
    pub bytes: Vec<u8>,
}

/// Wire RPC request header written as the first length-prefixed frame on every accepted
/// session QUIC bidirectional stream (`Board A F6`, `N4`, `R4-A1`, `R5-A1`).
///
/// NOTE: Retained migration input is NEVER serialized as JSON decimal arrays in `Stream`;
/// instead it is streamed as bounded (`<= 32 KiB`) binary `SessionStreamFrameKind::Input`
/// frames tagged with `INPUT_FRAME_FLAG_MIGRATION_REPLAY` (`R5-A1`)!
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionQuicRpcRequest {
    Open {
        body_json: serde_json::Value,
        #[serde(default)]
        grant_id: String,
        #[serde(default)]
        grant_sig_b64: String,
        #[serde(default)]
        grant_nonce: String,
    },
    Control {
        body_json: serde_json::Value,
        #[serde(default)]
        grant_id: String,
        #[serde(default)]
        grant_sig_b64: String,
        #[serde(default)]
        grant_nonce: String,
    },
    Stream {
        hello_wire: Vec<u8>,
        #[serde(default)]
        grant_id: String,
        #[serde(default)]
        grant_sig_b64: String,
        #[serde(default)]
        grant_nonce: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_lease: Option<QuicResumeLease>,
        /// True when opening a make-before-break replacement QUIC stream for an already-established
        /// `(stream_id, session_id)` so target authorization verifies against `ActiveRemoteStreamAuth`
        /// past the 60s initial admission grant TTL (`Board A R7-A3`, `Board C P1-2`).
        /// Omitted on the wire when `false` to preserve exact compatibility with legacy peers.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        is_migration: bool,
        /// Highest `output_generation` observed by the viewer before migration (`R4-A1`).
        #[serde(default)]
        last_output_generation: u64,
        /// Highest `barrier_seq` observed by the viewer before migration (`R4-A1`).
        #[serde(default)]
        last_barrier_seq: u64,
    },
}

/// Wire RPC response returned for `Open` and `Control` QUIC bidirectional streams.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionQuicRpcResponse {
    pub status: u16,
    pub body: serde_json::Value,
}

/// Live carrier state applied by the sole transport owner whenever
/// `SessionCarrierSupervisor` orders a migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedCarrierState {
    pub active_carrier: SessionCarrierKind,
    pub migration_gen: u64,
    pub effective_quic_mtu: u16,
    pub ordered_fallback: bool,
    pub migrations_applied: u64,
    pub last_migration_reason: Option<String>,
}

/// Default conservative outer MTU estimate for each carrier class.
pub const fn default_outer_mtu_for_carrier(carrier: SessionCarrierKind) -> u16 {
    match carrier {
        SessionCarrierKind::DirectUdp => 1440,
        SessionCarrierKind::OrgRelayUdp => 1420,
        SessionCarrierKind::TurnUdp => 1420,
        SessionCarrierKind::DerpWssTcp => 1380,
    }
}

/// Header flag bit set on remote QUIC `SessionStreamFrameKind::Ready` frames by targets
/// that accept domain-separated post-expiry stream migration proofs (`is_migration: true`),
/// allowing safe mixed-revision rolling upgrades (`Board C P1-2`).
pub const READY_FRAME_FLAG_STREAM_MIGRATION_PROOF: u8 = 0x01;

/// Process-wide pointer to the primary overlay tenant's live [`SessionCarrierHub`].
static PRIMARY_CARRIER_HUB: RwLock<Option<Arc<SessionCarrierHub>>> = RwLock::new(None);

pub fn set_primary_carrier_hub(hub: Option<Arc<SessionCarrierHub>>) {
    *PRIMARY_CARRIER_HUB
        .write()
        .unwrap_or_else(|e| e.into_inner()) = hub;
}

pub fn primary_carrier_hub() -> Option<Arc<SessionCarrierHub>> {
    PRIMARY_CARRIER_HUB
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Install a forwarding hook on [`LocalSessionStreamHub`] so live `InputDispatched`,
/// OS-confirmed `InputAck`, and application backpressure signals feed directly into the
/// active primary [`SessionCarrierSupervisor`].
pub fn install_primary_stream_carrier_hook(stream_hub: &LocalSessionStreamHub) {
    let hook: CarrierSignalHook = Arc::new(|sig: CarrierStreamSignal| {
        if let Some(carrier_hub) = primary_carrier_hub() {
            carrier_hub.observe_stream_signal(sig);
        }
    });
    stream_hub.set_carrier_hook(Some(hook));
}

/// Single-owner wrapper around [`SessionCarrierSupervisor`] fed by real stream telemetry
/// and live overlay carrier health observations, broadcasting applied carrier plans to
/// the live transport owner (`Board A F6`).
pub struct SessionCarrierHub {
    supervisor: Mutex<SessionCarrierSupervisor>,
    applied_state: RwLock<AppliedCarrierState>,
    migration_tx: watch::Sender<AppliedCarrierState>,
}

impl std::fmt::Debug for SessionCarrierHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCarrierHub")
            .field("active_carrier", &self.active_carrier())
            .field("migration_gen", &self.migration_gen())
            .field("applied_state", &self.applied_state())
            .finish()
    }
}

impl SessionCarrierHub {
    pub fn new(initial_carrier: SessionCarrierKind) -> Arc<Self> {
        let initial_plan = CarrierMtuPolicy::evaluate(
            initial_carrier,
            default_outer_mtu_for_carrier(initial_carrier),
            OperationSafety::Mutating,
        );
        let initial_applied = AppliedCarrierState {
            active_carrier: initial_carrier,
            migration_gen: 0,
            effective_quic_mtu: initial_plan.effective_quic_mtu,
            ordered_fallback: matches!(
                initial_plan.mode,
                tunnel_core::session_carrier::SessionTransportMode::OrderedStreamFallback
            ),
            migrations_applied: 0,
            last_migration_reason: None,
        };
        let (migration_tx, _) = watch::channel(initial_applied.clone());
        Arc::new(Self {
            supervisor: Mutex::new(SessionCarrierSupervisor::new(
                SESSION_CARRIER_OWNER_TOKEN,
                initial_carrier,
                CarrierSupervisorConfig::default(),
            )),
            applied_state: RwLock::new(initial_applied),
            migration_tx,
        })
    }

    pub fn active_carrier(&self) -> SessionCarrierKind {
        self.supervisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_carrier()
    }

    pub fn migration_gen(&self) -> u64 {
        self.supervisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .migration_gen()
    }

    pub fn applied_state(&self) -> AppliedCarrierState {
        self.applied_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn current_transport_plan(&self) -> CarrierTransportPlan {
        let carrier = self.active_carrier();
        CarrierMtuPolicy::evaluate(
            carrier,
            default_outer_mtu_for_carrier(carrier),
            OperationSafety::Mutating,
        )
    }

    pub fn subscribe_migrations(&self) -> watch::Receiver<AppliedCarrierState> {
        self.migration_tx.subscribe()
    }

    #[cfg(test)]
    pub fn force_test_migration(&self, to: SessionCarrierKind) -> u64 {
        let mut applied = self.applied_state.write().unwrap_or_else(|e| e.into_inner());
        let next_gen = applied.migration_gen.saturating_add(1);
        let plan = CarrierMtuPolicy::evaluate(
            to,
            default_outer_mtu_for_carrier(to),
            OperationSafety::Mutating,
        );
        applied.active_carrier = to;
        applied.migration_gen = next_gen;
        applied.effective_quic_mtu = plan.effective_quic_mtu;
        applied.ordered_fallback = false;
        applied.migrations_applied = applied.migrations_applied.saturating_add(1);
        applied.last_migration_reason = Some("test_migration".into());
        let next = applied.clone();
        drop(applied);
        let _ = self.migration_tx.send_replace(next);
        next_gen
    }

    /// Arm the work-aware input progress clock when a transport input chunk is dispatched.
    pub fn note_input_dispatched(&self, bytes: u64) {
        self.supervisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_input_sent(Instant::now(), bytes);
    }

    /// Feed a live stream telemetry signal (`InputDispatched`, `InputAcked`, or
    /// `AppBackpressure`) into the sole [`SessionCarrierSupervisor`].
    pub fn observe_stream_signal(&self, signal: CarrierStreamSignal) {
        let now = Instant::now();
        let mut sup = self.supervisor.lock().unwrap_or_else(|e| e.into_inner());
        match signal {
            CarrierStreamSignal::InputDispatched { bytes, .. } => {
                sup.on_input_sent(now, bytes.max(1));
            }
            CarrierStreamSignal::InputAcked {
                written_offset,
                rtt_ms,
                ..
            } => {
                sup.on_input_acked(now, written_offset.max(1), rtt_ms);
                sup.on_output_progress(now, rtt_ms, false);
            }
            CarrierStreamSignal::AppBackpressure {
                credits_zero,
                quiescence_pending,
                ..
            } => {
                sup.set_app_backpressure(credits_zero || quiescence_pending, now);
            }
        }
    }

    /// Convert a live [`OverlayView`] into [`CarrierCandidateHealth`] observations,
    /// run one authoritative evaluation pass as [`SESSION_CARRIER_OWNER_TOKEN`], and
    /// immediately apply any ordered [`SupervisorAction::Migrate`] onto the live
    /// transport owner's active carrier plan and watch subscribers.
    pub fn evaluate_overlay_view(&self, view: &OverlayView) -> SupervisorAction {
        let candidates = extract_carrier_candidates(view);
        let action = {
            let mut sup = self.supervisor.lock().unwrap_or_else(|e| e.into_inner());
            sup.evaluate(SESSION_CARRIER_OWNER_TOKEN, Instant::now(), &candidates)
                .unwrap_or(SupervisorAction::StayCurrent)
        };
        if let SupervisorAction::Migrate {
            from,
            to,
            migration_gen,
            reason,
        } = action
        {
            let measured_mtu = candidates
                .iter()
                .find(|c| c.carrier == to)
                .map(|c| c.measured_outer_mtu)
                .unwrap_or_else(|| default_outer_mtu_for_carrier(to));
            let plan = CarrierMtuPolicy::evaluate(to, measured_mtu, OperationSafety::Mutating);
            let next_applied = {
                let mut cur = self
                    .applied_state
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                cur.active_carrier = to;
                cur.migration_gen = migration_gen;
                cur.effective_quic_mtu = plan.effective_quic_mtu;
                cur.ordered_fallback = matches!(
                    plan.mode,
                    tunnel_core::session_carrier::SessionTransportMode::OrderedStreamFallback
                );
                cur.migrations_applied = cur.migrations_applied.saturating_add(1);
                cur.last_migration_reason = Some(format!("{reason:?}"));
                cur.clone()
            };
            let _ = self.migration_tx.send_replace(next_applied);
            tracing::info!(
                ?from,
                ?to,
                migration_gen,
                effective_quic_mtu = plan.effective_quic_mtu,
                ?reason,
                "session-carrier: authoritative migration applied to live transport owner"
            );
        }
        action
    }
}

/// Derive carrier candidate health rows from live overlay peer observations.
pub fn extract_carrier_candidates(view: &OverlayView) -> Vec<CarrierCandidateHealth> {
    let mut best_rtt: std::collections::HashMap<SessionCarrierKind, f64> =
        std::collections::HashMap::new();
    for peer in &view.peers {
        if !peer.online || peer.stalled {
            continue;
        }
        let carrier = match peer.connection {
            ConnectionType::Direct => Some(SessionCarrierKind::DirectUdp),
            ConnectionType::Relay => match peer.relay_kind.as_deref() {
                Some("org") => Some(SessionCarrierKind::OrgRelayUdp),
                Some("turn") => Some(SessionCarrierKind::TurnUdp),
                Some("derp") => Some(SessionCarrierKind::DerpWssTcp),
                _ => Some(SessionCarrierKind::TurnUdp),
            },
            _ => None,
        };
        if let Some(kind) = carrier {
            let rtt = peer.rtt_ms.map(f64::from).unwrap_or(50.0);
            best_rtt
                .entry(kind)
                .and_modify(|cur| *cur = cur.min(rtt))
                .or_insert(rtt);
        }
    }
    best_rtt
        .into_iter()
        .map(|(carrier, rtt_ms)| CarrierCandidateHealth {
            carrier,
            reachable: true,
            rtt_ms,
            loss_pct: 0.0,
            measured_outer_mtu: default_outer_mtu_for_carrier(carrier),
        })
        .collect()
}

/// Returns `true` when an overlay QUIC peer dialer is active on this daemon.
pub fn has_active_primary_dialer() -> bool {
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        overlay_wired::primary_dialer().is_some()
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    {
        false
    }
}

/// Route a remote `POST /api/local/session/open` over the authenticated overlay QUIC peer
/// transport to `target_agent_id`, or fail closed with HTTP `502`
/// (`"code": "remote_target_unreachable"`). NEVER spawns locally (`Board A F6`, `N4`, `Board C #1`).
///
/// Originating-account fencing MUST be verified locally BEFORE calling this helper; the
/// source daemon's machine-local `account_epoch` is stripped from `body_json` so target
/// daemons never compare unrelated daemon epoch counters!
pub async fn remote_session_open(
    target_agent_id: &str,
    mut body_json: serde_json::Value,
    grant_proof: RemoteSessionGrantProof,
) -> (StatusCode, serde_json::Value) {
    if let Some(obj) = body_json.as_object_mut() {
        obj.remove("account_epoch");
        obj.remove("grant_prepare_id");
        obj.remove("grant_expires_at_ms");
        obj.remove("grant_id");
        obj.remove("grant_sig_b64");
        obj.remove("grant_nonce");
    }
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        if let Some(dialer) = overlay_wired::primary_dialer() {
            return dialer
                .rpc_open(target_agent_id, body_json, grant_proof)
                .await;
        }
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let _ = (body_json, grant_proof);
    unreachable_remote_response(
        target_agent_id,
        "overlay QUIC peer transport is not active on this daemon",
    )
}

/// Route a remote `POST /api/local/session/control` over the authenticated overlay QUIC peer
/// transport to `target_agent_id`, or fail closed with HTTP `502`
/// (`"code": "remote_target_unreachable"`). NEVER mutates a local session (`Board A F6`, `N4`, `Board C #1`).
pub async fn remote_session_control(
    target_agent_id: &str,
    mut body_json: serde_json::Value,
    grant_proof: RemoteSessionGrantProof,
) -> (StatusCode, serde_json::Value) {
    if let Some(obj) = body_json.as_object_mut() {
        obj.remove("account_epoch");
        obj.remove("grant_prepare_id");
        obj.remove("grant_expires_at_ms");
        obj.remove("grant_id");
        obj.remove("grant_sig_b64");
        obj.remove("grant_nonce");
    }
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        if let Some(dialer) = overlay_wired::primary_dialer() {
            return dialer
                .rpc_control(target_agent_id, body_json, grant_proof)
                .await;
        }
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let _ = (body_json, grant_proof);
    unreachable_remote_response(
        target_agent_id,
        "overlay QUIC peer transport is not active on this daemon",
    )
}

/// Proxy a local `/api/local/session/stream` WebSocket connection to an authenticated remote
/// overlay peer over QUIC, or fail closed with `"remote_target_unreachable"` (`Board A F6`, `Board C #2`).
pub async fn proxy_local_ws_stream_to_remote_peer<S>(
    ws: &mut WebSocketStream<S>,
    hello_frame: &SessionStreamFrame,
    hello: &SessionStreamHello,
    hub: &LocalSessionStreamHub,
    epoch_rx: &mut watch::Receiver<u64>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        if let Some(dialer) = overlay_wired::primary_dialer() {
            return dialer
                .proxy_ws_stream(ws, hello_frame, hello, hub, epoch_rx)
                .await;
        }
    }
    let _ = (ws, hello_frame, hub, epoch_rx);
    Err(format!(
        "remote_target_unreachable: no authenticated overlay QUIC peer route to agent {}",
        hello.agent_id
    ))
}

fn unreachable_remote_response(
    target_agent_id: &str,
    reason: &str,
) -> (StatusCode, serde_json::Value) {
    (
        StatusCode::BAD_GATEWAY,
        serde_json::json!({
            "ok": false,
            "code": "remote_target_unreachable",
            "agent_id": target_agent_id,
            "error": format!(
                "remote target agent {target_agent_id} is unreachable over authenticated overlay QUIC: {reason}"
            ),
        }),
    )
}

#[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
pub use overlay_wired::{OverlaySessionDialer, SessionTransportRuntime};

#[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
mod overlay_wired {
    use super::*;
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use crate::ssh_persist::local_stream::StreamOwnedOutboundGrant;
    use bytes::Bytes;
    use futures::{SinkExt, StreamExt};
    use meshharbor_id::ObjectId;
    use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_util::sync::CancellationToken;
    use tunnel_core::localapi::session_stream::{
        DEFAULT_INITIAL_CREDIT_BYTES, HostStreamFlowController, MAX_HOST_PENDING_OUTPUT_BYTES,
        SessionStreamControl, SessionStreamError, SessionStreamFrame, SessionStreamFrameKind,
        SessionStreamHello, SessionStreamReady, SessionStreamRole, SnapshotBarrierPayload,
    };
    use tunnel_core::overlay::service_udp_demux::{
        DemuxIngressDatagram, DemuxTxHandle, SESSION_QUIC_UDP_PORT, ServiceUdpDemux,
    };
    use tunnel_core::session_carrier::{
        DemuxQuicSessionEndpoint, OperationSafety, SessionQuicConnection, SessionQuicEndpoint,
        SessionQuicReadExactError, SessionQuicRecvStream, SessionQuicSendStream,
        SessionStreamClass,
    };
    use tunnel_core::stream_v2_transport::DemuxPumpGuard;

    /// Pre-QUIC cert-fingerprint probe magic (MSB=0, bit-6=0 -> disjoint from all RFC 9000 packets).
    pub(super) const MAGIC_CERT_HELLO: &[u8; 6] = b"\x00MHSQ\x01";
    pub(super) const MAGIC_CERT_REPLY: &[u8; 6] = b"\x00MHSQ\x02";
    const MAX_QUIC_RPC_FRAME_BYTES: usize = 4 * 1024 * 1024;
    const MAX_RETAINED_MIGRATION_INPUT_BYTES: usize = 2 * 1024 * 1024;
    /// Maximum raw input payload bytes carried in a single binary migration replay frame
    /// (`R5-A1`: bounded `<= 32 KiB`, zero JSON array bloat, well below 4 MiB QUIC frame cap!).
    const MAX_MIGRATION_REPLAY_CHUNK_BYTES: usize = 32 * 1024;
    /// Binary `SessionStreamFrame.flags` bit identifying a migration input replay frame
    /// carrying `[start_offset: u64 BE | raw_bytes]` inside `SessionStreamFrameKind::Input`.
    const INPUT_FRAME_FLAG_MIGRATION_REPLAY: u8 = 0x01;
    const MIGRATION_PORTS_EXHAUSTED_ERR: &str = "migration_deferred_ports_exhausted";

    /// Select a genuinely unused client UDP port from [`SESSION_QUIC_CLIENT_PORT_POOL`]
    /// (`19095..=19102`), returning `None` if every pool port is currently occupied by an
    /// active or draining connection (`R4-A2`). NEVER returns an occupied port!
    pub(super) fn select_unused_client_port(
        occupied_ports: &HashSet<u16>,
        migration_gen: u64,
    ) -> Option<u16> {
        let len = SESSION_QUIC_CLIENT_PORT_POOL.len();
        let start = (migration_gen as usize) % len;
        for step in 0..len {
            let port = SESSION_QUIC_CLIENT_PORT_POOL[(start + step) % len];
            if !occupied_ports.contains(&port) {
                return Some(port);
            }
        }
        None
    }

    /// Initialize a target-side [`HostStreamFlowController`] that strictly preserves
    /// monotonically increasing `output_generation` and `next_barrier_seq` across stream
    /// migrations (`R4-A1`).
    pub(super) fn build_resumed_flow_controller(
        account_epoch: u64,
        stream_id: uuid::Uuid,
        initial_credits: u32,
        last_output_generation: u64,
        last_barrier_seq: u64,
    ) -> HostStreamFlowController {
        if last_output_generation > 1 || last_barrier_seq > 0 {
            HostStreamFlowController::new_resumed(
                account_epoch,
                stream_id,
                initial_credits,
                last_output_generation.max(1),
                last_barrier_seq.saturating_add(1).max(1),
            )
        } else {
            HostStreamFlowController::new(account_epoch, stream_id, initial_credits)
        }
    }

    /// Client-side unconfirmed input buffer retained across make-before-break QUIC carrier
    /// migration (`Board A F6`, `R5-A1`) so ZERO bytes typed or pasted during slow PTY writes
    /// are lost or silently omitted when the 2 MiB retention cap is reached!
    #[derive(Debug, Default)]
    pub(super) struct UnconfirmedInputBuffer {
        confirmed_offset: u64,
        next_offset: u64,
        slices: VecDeque<QuicPendingInputSlice>,
        total_bytes: usize,
    }

    impl UnconfirmedInputBuffer {
        pub(super) fn new() -> Self {
            Self::default()
        }

        pub(super) fn reset_for_new_writer(&mut self, confirmed_offset: u64) {
            self.confirmed_offset = confirmed_offset;
            self.next_offset = confirmed_offset;
            self.slices.clear();
            self.total_bytes = 0;
        }

        pub(super) fn total_bytes(&self) -> usize {
            self.total_bytes
        }

        #[cfg(test)]
        pub(super) fn next_offset(&self) -> u64 {
            self.next_offset
        }

        /// Admit `bytes` into the bounded 2 MiB migration retention buffer STRICTLY BEFORE
        /// advancing `next_offset` or storing (`Board A F6`).
        ///
        /// Returns `Err(())` without mutating `next_offset` or `slices` when the buffer lacks
        /// headroom, forcing callers to apply ingress backpressure until `InputAck` frees space!
        pub(super) fn record(&mut self, bytes: Vec<u8>) -> Result<u64, ()> {
            if bytes.is_empty() {
                return Ok(self.next_offset);
            }
            let len = bytes.len();
            if self.total_bytes.saturating_add(len) > MAX_RETAINED_MIGRATION_INPUT_BYTES {
                return Err(());
            }
            let start_offset = self.next_offset;
            self.next_offset = self.next_offset.saturating_add(len as u64);
            self.total_bytes = self.total_bytes.saturating_add(len);
            self.slices.push_back(QuicPendingInputSlice {
                start_offset,
                bytes,
            });
            Ok(start_offset)
        }

        pub(super) fn advance_confirmed(&mut self, written_offset: u64) {
            if written_offset <= self.confirmed_offset {
                return;
            }
            self.confirmed_offset = written_offset;
            if self.next_offset < written_offset {
                self.next_offset = written_offset;
            }
            while let Some(mut front) = self.slices.pop_front() {
                let end = front.start_offset.saturating_add(front.bytes.len() as u64);
                if end <= self.confirmed_offset {
                    self.total_bytes = self.total_bytes.saturating_sub(front.bytes.len());
                    continue;
                }
                if front.start_offset < self.confirmed_offset {
                    let trim = (self.confirmed_offset - front.start_offset) as usize;
                    front.bytes.drain(..trim);
                    front.start_offset = self.confirmed_offset;
                    self.total_bytes = self.total_bytes.saturating_sub(trim);
                }
                self.slices.push_front(front);
                break;
            }
        }

        pub(super) fn snapshot_unconfirmed(&self) -> Vec<QuicPendingInputSlice> {
            let mut out = Vec::with_capacity(self.slices.len());
            for s in &self.slices {
                let end = s.start_offset.saturating_add(s.bytes.len() as u64);
                if end <= self.confirmed_offset {
                    continue;
                }
                if s.start_offset < self.confirmed_offset {
                    let trim = (self.confirmed_offset - s.start_offset) as usize;
                    if let Some(tail) = s.bytes.get(trim..)
                        && !tail.is_empty()
                    {
                        out.push(QuicPendingInputSlice {
                            start_offset: self.confirmed_offset,
                            bytes: tail.to_vec(),
                        });
                    }
                } else {
                    out.push(s.clone());
                }
            }
            out
        }
    }

    /// Encode retained unconfirmed slices into bounded (`<= 32 KiB`) binary
    /// `SessionStreamFrameKind::Input` frames tagged with `INPUT_FRAME_FLAG_MIGRATION_REPLAY`
    /// carrying `[start_offset: u64 BE | raw_bytes]` (`Board A F6`, `R5-A1`).
    ///
    /// Adjacent contiguous slices are coalesced up to `MAX_MIGRATION_REPLAY_CHUNK_BYTES` (so
    /// even the full 2 MiB retention window encodes into at most 64 binary frames — zero JSON
    /// bloat and NEVER approaching the 4 MiB QUIC frame cap!). Non-contiguous gaps are preserved
    /// verbatim so target-side strict continuity checks catch them immediately.
    pub(super) fn build_migration_replay_frames(
        slices: &[QuicPendingInputSlice],
        account_epoch: u64,
        stream_id: uuid::Uuid,
        output_generation: u64,
    ) -> Vec<SessionStreamFrame> {
        let mut coalesced: Vec<QuicPendingInputSlice> = Vec::new();
        for s in slices {
            if s.bytes.is_empty() {
                continue;
            }
            if let Some(last) = coalesced.last_mut() {
                let last_end = last.start_offset.saturating_add(last.bytes.len() as u64);
                if last_end == s.start_offset {
                    last.bytes.extend_from_slice(&s.bytes);
                    continue;
                }
            }
            coalesced.push(s.clone());
        }

        let mut frames = Vec::new();
        for slice in coalesced {
            let mut rel = 0usize;
            while rel < slice.bytes.len() {
                let end = (rel + MAX_MIGRATION_REPLAY_CHUNK_BYTES).min(slice.bytes.len());
                let chunk = &slice.bytes[rel..end];
                let chunk_start = slice.start_offset.saturating_add(rel as u64);
                let mut payload = Vec::with_capacity(8 + chunk.len());
                payload.extend_from_slice(&chunk_start.to_be_bytes());
                payload.extend_from_slice(chunk);
                let mut frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Input,
                    account_epoch,
                    stream_id,
                    output_generation,
                    payload,
                );
                frame.flags = INPUT_FRAME_FLAG_MIGRATION_REPLAY;
                frames.push(frame);
                rel = end;
            }
        }
        frames
    }

    /// Decode a binary migration replay `Input` payload (`[start_offset: u64 BE | raw_bytes]`).
    pub(super) fn decode_migration_replay_input_payload(
        payload: &[u8],
    ) -> Result<(u64, &[u8]), String> {
        if payload.len() < 8 {
            return Err("migration_replay_invalid: payload shorter than 8-byte offset".into());
        }
        let raw = &payload[8..];
        if raw.len() > MAX_MIGRATION_REPLAY_CHUNK_BYTES {
            return Err(format!(
                "migration_replay_chunk_too_large: {} > {}",
                raw.len(),
                MAX_MIGRATION_REPLAY_CHUNK_BYTES
            ));
        }
        let start_offset = u64::from_be_bytes(payload[0..8].try_into().unwrap());
        Ok((start_offset, raw))
    }

    /// Validate strict byte-offset continuity for an inbound migration replay slice on the target
    /// daemon (`Board A F6`, `R5-A1`), trimming any already-confirmed prefix and rejecting any
    /// unexpected forward gap (`start_offset > *expected_offset`) with an explicit error!
    pub(super) fn validate_and_trim_migration_replay_slice(
        start_offset: u64,
        raw_bytes: &[u8],
        expected_offset: &mut u64,
    ) -> Result<Vec<u8>, String> {
        if start_offset > *expected_offset {
            return Err(format!(
                "migration_input_offset_gap: slice start_offset {start_offset} exceeds expected_offset {}",
                *expected_offset
            ));
        }
        let end_offset = start_offset.saturating_add(raw_bytes.len() as u64);
        if end_offset <= *expected_offset {
            return Ok(Vec::new());
        }
        let trim = (*expected_offset - start_offset) as usize;
        *expected_offset = end_offset;
        Ok(raw_bytes[trim..].to_vec())
    }

    /// Explicit migration retry scheduler guaranteeing dial, `open_bi`, header write, replay write,
    /// or handshake failures are NEVER silently swallowed (`R5-A1`).
    #[derive(Debug, Default)]
    pub(super) struct MigrationRetryState {
        pub(super) pending_target_gen: Option<u64>,
        pub(super) failed_attempts: u32,
        pub(super) next_retry_at: Option<tokio::time::Instant>,
        pub(super) last_error: Option<String>,
    }

    impl MigrationRetryState {
        pub(super) fn on_attempt_failed(
            &mut self,
            target_gen: u64,
            err: String,
            now: tokio::time::Instant,
        ) {
            self.pending_target_gen = Some(
                self.pending_target_gen
                    .map_or(target_gen, |prev| prev.max(target_gen)),
            );
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            let backoff_ms = if err.contains(MIGRATION_PORTS_EXHAUSTED_ERR) {
                150
            } else {
                let shift = self.failed_attempts.saturating_sub(1).min(4);
                (150u64.saturating_mul(1u64 << shift)).min(2_000)
            };
            self.next_retry_at = Some(now + Duration::from_millis(backoff_ms));
            self.last_error = Some(err);
        }

        pub(super) fn on_attempt_succeeded(&mut self) {
            self.pending_target_gen = None;
            self.failed_attempts = 0;
            self.next_retry_at = None;
            self.last_error = None;
        }

        pub(super) fn clear_if_satisfied(&mut self, current_gen: u64) {
            if self
                .pending_target_gen
                .is_some_and(|target| target <= current_gen)
            {
                self.on_attempt_succeeded();
            }
        }
    }

    /// RAII guard tying a `NodeResourceBroker` viewer admission strictly to one concrete
    /// transport stream instance (`viewer_instance_id`), distinct from logical `stream_id`,
    /// so old-stream teardown NEVER releases a replacement migrated stream's reservation (`R4-A3`)!
    pub(super) struct ViewerBrokerGuard {
        session_id: uuid::Uuid,
        viewer_instance_id: uuid::Uuid,
    }

    impl ViewerBrokerGuard {
        pub(super) fn admit(
            session_id: uuid::Uuid,
            queue_bytes: u64,
        ) -> Result<Self, crate::ssh_persist::resource_broker::ResourceAdmissionError> {
            let viewer_instance_id = uuid::Uuid::new_v4();
            crate::ssh_persist::resource_broker().admit_viewer(
                session_id,
                viewer_instance_id,
                queue_bytes,
            )?;
            Ok(Self {
                session_id,
                viewer_instance_id,
            })
        }

        #[cfg(test)]
        pub(super) fn viewer_instance_id(&self) -> uuid::Uuid {
            self.viewer_instance_id
        }
    }

    impl Drop for ViewerBrokerGuard {
        fn drop(&mut self) {
            crate::ssh_persist::resource_broker()
                .release_viewer(self.session_id, self.viewer_instance_id);
        }
    }

    static PRIMARY_TRANSPORT_DIALER: RwLock<Option<Arc<OverlaySessionDialer>>> = RwLock::new(None);

    pub(super) fn set_primary_dialer(dialer: Option<Arc<OverlaySessionDialer>>) {
        *PRIMARY_TRANSPORT_DIALER
            .write()
            .unwrap_or_else(|e| e.into_inner()) = dialer;
    }

    pub(super) fn primary_dialer() -> Option<Arc<OverlaySessionDialer>> {
        PRIMARY_TRANSPORT_DIALER
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    struct TransportConnBrokerGuard;

    impl Drop for TransportConnBrokerGuard {
        fn drop(&mut self) {
            crate::ssh_persist::resource_broker().release_transport_conn();
        }
    }

    struct ActivePeerEndpoint {
        ingress_tx: mpsc::Sender<DemuxIngressDatagram>,
        endpoint: SessionQuicEndpoint,
        cert_fp: String,
        _pump: DemuxPumpGuard,
        _broker_guard: TransportConnBrokerGuard,
        last_seen: Instant,
    }

    /// Reference-counted outbound peer QUIC connection supporting zero-drop make-before-break
    /// carrier migration (`Board A F6`) and compare-and-remove sink ownership (`Board A N3`).
    struct ManagedPeerConnection {
        conn: SessionQuicConnection,
        endpoint: SessionQuicEndpoint,
        _pump: DemuxPumpGuard,
        _broker_guard: TransportConnBrokerGuard,
        peer_oid: ObjectId,
        peer_epoch: u64,
        client_port: u16,
        dial_token: u64,
        migration_gen: u64,
        active_streams: AtomicUsize,
        retired: AtomicBool,
        closed: AtomicBool,
        router: Arc<Mutex<ClientIngressRouter>>,
    }

    impl ManagedPeerConnection {
        fn mark_retired_and_close_if_idle(&self, reason: &'static [u8]) {
            self.retired.store(true, Ordering::Release);
            self.close_if_retired_and_idle(reason);
        }

        fn close_if_retired_and_idle(&self, reason: &'static [u8]) {
            if self.retired.load(Ordering::Acquire)
                && self.active_streams.load(Ordering::Acquire) == 0
                && !self.closed.swap(true, Ordering::AcqRel)
            {
                self.endpoint.close(0u32.into(), reason);
                remove_sink_if_token_matches(
                    &self.router,
                    (self.peer_oid, self.peer_epoch, self.client_port),
                    self.dial_token,
                );
            }
        }

        fn force_close(&self, reason: &'static [u8]) {
            self.retired.store(true, Ordering::Release);
            if !self.closed.swap(true, Ordering::AcqRel) {
                self.endpoint.close(0u32.into(), reason);
                remove_sink_if_token_matches(
                    &self.router,
                    (self.peer_oid, self.peer_epoch, self.client_port),
                    self.dial_token,
                );
            }
        }
    }

    impl Drop for ManagedPeerConnection {
        fn drop(&mut self) {
            self.force_close(b"managed_conn_dropped");
        }
    }

    /// RAII lease holding one active stream on a [`ManagedPeerConnection`].
    /// While `active_streams > 0`, carrier migration keeps the superseded endpoint alive
    /// so live streams can finish make-before-break handover without disconnection (`Board A F6`).
    pub(super) struct PeerStreamLease {
        managed: Arc<ManagedPeerConnection>,
    }

    impl PeerStreamLease {
        fn acquire(managed: Arc<ManagedPeerConnection>) -> Self {
            managed.active_streams.fetch_add(1, Ordering::AcqRel);
            Self { managed }
        }

        pub(super) fn conn(&self) -> &SessionQuicConnection {
            &self.managed.conn
        }

        fn migration_gen(&self) -> u64 {
            self.managed.migration_gen
        }
    }

    impl Drop for PeerStreamLease {
        fn drop(&mut self) {
            let prev = self.managed.active_streams.fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                self.managed
                    .close_if_retired_and_idle(b"carrier_migrated_drained");
            }
        }
    }

    #[derive(Default)]
    struct ClientIngressRouter {
        cert_waiters: HashMap<(ObjectId, u64, u16), Vec<oneshot::Sender<String>>>,
        quic_sinks: HashMap<(ObjectId, u64, u16), (u64, mpsc::Sender<DemuxIngressDatagram>)>,
    }

    fn remove_sink_if_token_matches(
        router: &Arc<Mutex<ClientIngressRouter>>,
        key: (ObjectId, u64, u16),
        dial_token: u64,
    ) {
        let mut r = router.lock().unwrap_or_else(|e| e.into_inner());
        if r.quic_sinks
            .get(&key)
            .is_some_and(|(tok, _)| *tok == dial_token)
        {
            r.quic_sinks.remove(&key);
        }
    }

    /// Authenticated outbound overlay QUIC peer dialer owned by [`SessionTransportRuntime`].
    pub struct OverlaySessionDialer {
        demux: Arc<ServiceUdpDemux>,
        tenant_id: ObjectId,
        carrier_hub: Arc<SessionCarrierHub>,
        router: Arc<Mutex<ClientIngressRouter>>,
        outbound_peers: Arc<AsyncMutex<HashMap<ObjectId, Arc<ManagedPeerConnection>>>>,
        draining_peers: Arc<AsyncMutex<Vec<Arc<ManagedPeerConnection>>>>,
        /// Per-peer singleflight dial serialization locks (`Board A N3`).
        peer_dial_locks: Mutex<HashMap<ObjectId, Arc<AsyncMutex<()>>>>,
        next_dial_token: AtomicU64,
    }

    impl OverlaySessionDialer {
        fn dial_lock_for(&self, target_oid: ObjectId) -> Arc<AsyncMutex<()>> {
            let mut locks = self
                .peer_dial_locks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                locks
                    .entry(target_oid)
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        }

        pub(super) async fn get_or_dial_peer(
            &self,
            target_agent_id: &str,
        ) -> Result<PeerStreamLease, String> {
            let target_oid = target_agent_id
                .trim()
                .parse::<ObjectId>()
                .map_err(|_| format!("invalid target agent_id ObjectId: {target_agent_id}"))?;

            // Serialize cold/migrating dials per peer using singleflight async mutex (`Board A N3`)
            // so concurrent first requests NEVER race sinks or close each other's connection!
            let peer_lock = self.dial_lock_for(target_oid);
            let _dial_guard = peer_lock.lock().await;

            let active_migration_gen = self.carrier_hub.applied_state().migration_gen;

            // Track ALL currently occupied client ports across active AND draining peer
            // connections plus live router sinks over the bounded pool (`19095..=19102`)
            // so overlapping migrations NEVER overwrite a live ingress sink (`R4-A2`)!
            let mut occupied_ports: HashSet<u16> = HashSet::new();
            {
                let mut pool = self.outbound_peers.lock().await;
                if let Some(existing) = pool.get(&target_oid) {
                    // Verify peer epoch via demux BEFORE reusing!
                    let current_epoch = self
                        .demux
                        .open_outbound_handle(
                            self.tenant_id,
                            target_oid,
                            existing.client_port,
                            SESSION_QUIC_UDP_PORT,
                            false,
                        )
                        .map(|h| h.binding().overlay_peer_epoch)
                        .map_err(|e| format!("overlay peer route unavailable: {e}"))?;
                    if existing.peer_epoch == current_epoch
                        && existing.migration_gen == active_migration_gen
                        && existing.conn.close_reason().is_none()
                    {
                        return Ok(PeerStreamLease::acquire(Arc::clone(existing)));
                    }
                    if existing.active_streams.load(Ordering::Acquire) == 0 {
                        if let Some(old) = pool.remove(&target_oid) {
                            old.mark_retired_and_close_if_idle(b"carrier_or_epoch_migrated");
                        }
                    } else {
                        occupied_ports.insert(existing.client_port);
                    }
                }
            }
            {
                let mut draining = self.draining_peers.lock().await;
                draining.retain(|p| {
                    p.close_if_retired_and_idle(b"carrier_migrated_drained");
                    !p.closed.load(Ordering::Acquire)
                });
                for p in draining.iter() {
                    if p.peer_oid == target_oid && !p.closed.load(Ordering::Acquire) {
                        occupied_ports.insert(p.client_port);
                    }
                }
            }
            {
                let r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                for &(oid, _, port) in r.quic_sinks.keys() {
                    if oid == target_oid {
                        occupied_ports.insert(port);
                    }
                }
            }
            let Some(client_port) = select_unused_client_port(&occupied_ports, active_migration_gen)
            else {
                return Err(format!(
                    "{MIGRATION_PORTS_EXHAUSTED_ERR}: all {} client ports for peer {} are active or draining",
                    SESSION_QUIC_CLIENT_PORT_POOL.len(),
                    target_oid.to_hex()
                ));
            };

            // Authoritative membership & epoch check inside ServiceUdpDemux BEFORE dialing.
            let tx_handle: DemuxTxHandle = self
                .demux
                .open_outbound_handle(
                    self.tenant_id,
                    target_oid,
                    client_port,
                    SESSION_QUIC_UDP_PORT,
                    false,
                )
                .map_err(|e| format!("overlay peer route unavailable: {e}"))?;
            let peer_epoch = tx_handle.binding().overlay_peer_epoch;

            // 1. Exchange authenticated per-peer QUIC certificate fingerprint over WireGuard demux.
            let cert_fp = self
                .probe_peer_cert_fingerprint(target_oid, peer_epoch, client_port, &tx_handle)
                .await?;

            // 2. Reserve transport connection slot in NodeResourceBroker.
            crate::ssh_persist::resource_broker()
                .reserve_transport_conn()
                .map_err(|e| format!("transport_conn admission rejected: {e}"))?;
            let broker_guard = TransportConnBrokerGuard;

            // 3. Install client ingress sink tagged with unique `dial_token` (`Board A N3`)
            //    under an RAII `ProvisionalDialGuard` (`Board A R9-P1 #2`) so cancelling this
            //    future at ANY `.await` point immediately closes the provisional endpoint and
            //    removes the sink — preventing client-port pool exhaustion!
            struct ProvisionalDialGuard {
                router: Arc<Mutex<ClientIngressRouter>>,
                sink_key: (ObjectId, u64, u16),
                dial_token: u64,
                endpoint: Option<SessionQuicEndpoint>,
                armed: bool,
            }
            impl ProvisionalDialGuard {
                fn disarm(&mut self) {
                    self.armed = false;
                    self.endpoint = None;
                }
            }
            impl Drop for ProvisionalDialGuard {
                fn drop(&mut self) {
                    if self.armed {
                        if let Some(ep) = self.endpoint.take() {
                            ep.close(0u32.into(), b"dial_cancelled");
                        }
                        remove_sink_if_token_matches(&self.router, self.sink_key, self.dial_token);
                    }
                }
            }

            let dial_token = self.next_dial_token.fetch_add(1, Ordering::AcqRel).max(1);
            let sink_key = (target_oid, peer_epoch, client_port);
            let (peer_in_tx, peer_in_rx) = mpsc::channel(128);
            let mut dial_guard = {
                let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                if r.quic_sinks.contains_key(&sink_key) {
                    return Err(format!(
                        "{MIGRATION_PORTS_EXHAUSTED_ERR}: client port {client_port} sink is still live"
                    ));
                }
                r.quic_sinks.insert(sink_key, (dial_token, peer_in_tx));
                ProvisionalDialGuard {
                    router: Arc::clone(&self.router),
                    sink_key,
                    dial_token,
                    endpoint: None,
                    armed: true,
                }
            };
            let plan = self.carrier_hub.current_transport_plan();
            let local_pseudo = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, client_port));
            let peer_pseudo = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                SESSION_QUIC_UDP_PORT,
            ));
            let (endpoint, pump) = match DemuxQuicSessionEndpoint::build_client_over_demux(
                local_pseudo,
                peer_pseudo,
                tx_handle,
                peer_in_rx,
                &plan,
                &cert_fp,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err(format!("failed creating outbound QUIC endpoint: {e}"));
                }
            };
            dial_guard.endpoint = Some(endpoint.clone());

            let conn_res = tokio::time::timeout(
                Duration::from_secs(5),
                DemuxQuicSessionEndpoint::connect_enforcing_safety(
                    &endpoint,
                    peer_pseudo,
                    OperationSafety::Mutating,
                ),
            )
            .await;
            let (conn, _used_0rtt) = match conn_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return Err(format!("QUIC peer connect failed: {e}"));
                }
                Err(_) => {
                    return Err("QUIC peer connect timed out".to_string());
                }
            };

            // Lock pool BEFORE transferring sink/endpoint cleanup ownership to `ManagedPeerConnection`
            // so cancellation while awaiting `outbound_peers.lock()` still runs `ProvisionalDialGuard`!
            let mut pool = self.outbound_peers.lock().await;
            dial_guard.disarm();
            let managed = Arc::new(ManagedPeerConnection {
                conn,
                endpoint,
                _pump: pump,
                _broker_guard: broker_guard,
                peer_oid: target_oid,
                peer_epoch,
                client_port,
                dial_token,
                migration_gen: active_migration_gen,
                active_streams: AtomicUsize::new(0),
                retired: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                router: Arc::clone(&self.router),
            });
            let lease = PeerStreamLease::acquire(Arc::clone(&managed));

            if let Some(old) = pool.insert(target_oid, managed) {
                if old.active_streams.load(Ordering::Acquire) == 0 {
                    old.mark_retired_and_close_if_idle(b"replaced");
                } else {
                    // Keep old connection alive until its active streams finish migrating/draining!
                    old.retired.store(true, Ordering::Release);
                    self.draining_peers.lock().await.push(old);
                }
            }
            Ok(lease)
        }

        async fn probe_peer_cert_fingerprint(
            &self,
            target_oid: ObjectId,
            peer_epoch: u64,
            client_port: u16,
            tx_handle: &DemuxTxHandle,
        ) -> Result<String, String> {
            struct CertWaiterCleanupGuard {
                router: Arc<Mutex<ClientIngressRouter>>,
                key: (ObjectId, u64, u16),
            }
            impl Drop for CertWaiterCleanupGuard {
                fn drop(&mut self) {
                    let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(waiters) = r.cert_waiters.get_mut(&self.key) {
                        waiters.retain(|w| !w.is_closed());
                        if waiters.is_empty() {
                            r.cert_waiters.remove(&self.key);
                        }
                    }
                }
            }
            let _cleanup = CertWaiterCleanupGuard {
                router: Arc::clone(&self.router),
                key: (target_oid, peer_epoch, client_port),
            };
            for attempt in 0..4u8 {
                let (tx, rx) = oneshot::channel();
                {
                    let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                    r.cert_waiters
                        .entry((target_oid, peer_epoch, client_port))
                        .or_default()
                        .push(tx);
                }
                if let Err(e) = tx_handle.try_send(Bytes::from_static(MAGIC_CERT_HELLO)) {
                    return Err(format!("failed sending cert hello to peer: {e}"));
                }
                match tokio::time::timeout(Duration::from_millis(450), rx).await {
                    Ok(Ok(fp)) => return Ok(fp),
                    Ok(Err(_)) | Err(_) => {
                        if attempt == 3 {
                            return Err("peer did not reply to session QUIC cert probe".to_string());
                        }
                    }
                }
            }
            Err("peer did not reply to session QUIC cert probe".to_string())
        }

        /// Execute a remote `Open` RPC over an authenticated QUIC `Control` stream carrying a
        /// server-verified signed `SshGrant` proof (`Board A N4`).
        pub async fn rpc_open(
            &self,
            target_agent_id: &str,
            body_json: serde_json::Value,
            grant_proof: RemoteSessionGrantProof,
        ) -> (StatusCode, serde_json::Value) {
            self.execute_unary_rpc(
                target_agent_id,
                SessionQuicRpcRequest::Open {
                    body_json,
                    grant_id: grant_proof.grant_id,
                    grant_sig_b64: grant_proof.grant_sig_b64,
                    grant_nonce: grant_proof.grant_nonce,
                },
            )
            .await
        }

        /// Execute a remote `Control` RPC over an authenticated QUIC `Control` stream carrying a
        /// server-verified signed `SshGrant` proof (`Board A N4`).
        pub async fn rpc_control(
            &self,
            target_agent_id: &str,
            body_json: serde_json::Value,
            grant_proof: RemoteSessionGrantProof,
        ) -> (StatusCode, serde_json::Value) {
            self.execute_unary_rpc(
                target_agent_id,
                SessionQuicRpcRequest::Control {
                    body_json,
                    grant_id: grant_proof.grant_id,
                    grant_sig_b64: grant_proof.grant_sig_b64,
                    grant_nonce: grant_proof.grant_nonce,
                },
            )
            .await
        }

        async fn execute_unary_rpc(
            &self,
            target_agent_id: &str,
            req: SessionQuicRpcRequest,
        ) -> (StatusCode, serde_json::Value) {
            let peer_lease = match self.get_or_dial_peer(target_agent_id).await {
                Ok(c) => c,
                Err(reason) => return unreachable_remote_response(target_agent_id, &reason),
            };
            let stream_io = match SessionStreamClass::Control.open_bi(peer_lease.conn()).await {
                Ok(io) => io,
                Err(e) => {
                    return unreachable_remote_response(
                        target_agent_id,
                        &format!("open_bi failed: {e}"),
                    );
                }
            };
            let (mut send, mut recv) = stream_io.into_parts();
            let req_bytes = match serde_json::to_vec(&req) {
                Ok(b) => b,
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "error": format!("encode rpc: {e}") }),
                    );
                }
            };
            if let Err(e) = write_quic_len_frame(&mut send, &req_bytes).await {
                return unreachable_remote_response(
                    target_agent_id,
                    &format!("write rpc frame failed: {e}"),
                );
            }
            let _ = send.finish();
            let resp_bytes = match tokio::time::timeout(
                Duration::from_secs(15),
                read_quic_len_frame(&mut recv),
            )
            .await
            {
                Ok(Ok(Some(b))) => b,
                Ok(Ok(None)) => {
                    return unreachable_remote_response(
                        target_agent_id,
                        "remote peer closed RPC stream before replying",
                    );
                }
                Ok(Err(e)) => {
                    return unreachable_remote_response(
                        target_agent_id,
                        &format!("read rpc reply failed: {e}"),
                    );
                }
                Err(_) => {
                    return unreachable_remote_response(
                        target_agent_id,
                        "remote session RPC timed out",
                    );
                }
            };
            match serde_json::from_slice::<SessionQuicRpcResponse>(&resp_bytes) {
                Ok(r) => (
                    StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_GATEWAY),
                    r.body,
                ),
                Err(e) => (
                    StatusCode::BAD_GATEWAY,
                    serde_json::json!({
                        "ok": false,
                        "code": "remote_target_unreachable",
                        "error": format!("invalid remote rpc response: {e}"),
                    }),
                ),
            }
        }

        #[cfg(test)]
        pub(super) fn router_counts(&self) -> (usize, usize) {
            let r = self.router.lock().unwrap_or_else(|e| e.into_inner());
            (r.quic_sinks.len(), r.cert_waiters.len())
        }

        /// Proxy a local WebSocket interactive session stream bidirectionally over a
        /// prioritized authenticated QUIC `Stream` RPC to `hello.agent_id`, enforcing
        /// server-verified `SshGrant` authorization (`Board A N4`), dial-time account-epoch
        /// fencing (`Board A F7`), strict 2 MiB retention backpressure (`Board A F6`), and
        /// bounded binary replay make-before-break migration with explicit retry (`R5-A1`).
        pub async fn proxy_ws_stream<S>(
            &self,
            ws: &mut WebSocketStream<S>,
            hello_frame: &SessionStreamFrame,
            hello: &SessionStreamHello,
            hub: &LocalSessionStreamHub,
            epoch_rx: &mut watch::Receiver<u64>,
        ) -> Result<(), String>
        where
            S: AsyncRead + AsyncWrite + Unpin + Send,
        {
            // Capture initiating account epoch + principal STRICTLY BEFORE dialing (`Board A F7`, `N4`)!
            let expected_epoch = hello_frame.account_epoch;
            let caller_principal = hub.active_principal_id();
            if *epoch_rx.borrow() != expected_epoch {
                let _ = tokio::time::timeout(Duration::from_millis(500), ws.close(None)).await;
                return Err(
                    "account_epoch_changed: account transitioned before dialing remote peer".into(),
                );
            }
            // Acquire BOTH the initial admission proof AND a stream-owned outbound grant fenced
            // to `expected_epoch` (`Board A N4`, `R7-A3`) so subsequent carrier migrations survive
            // past the 60s initial admission cache TTL while immediately dropping on stream close
            // or account transition!
            let (initial_grant_proof, stream_outbound_grant) = hub
                .acquire_stream_outbound_grant_and_proof(
                    expected_epoch,
                    &caller_principal,
                    &hello.agent_id,
                )
                .map_err(|(code, detail)| format!("{code}: {detail}"))?;
            let mut stream_outbound_grant = Some(stream_outbound_grant);
            if *epoch_rx.borrow() != expected_epoch {
                stream_outbound_grant.take();
                let _ = tokio::time::timeout(Duration::from_millis(500), ws.close(None)).await;
                return Err(
                    "account_epoch_changed: account transitioned while acquiring stream grant"
                        .into(),
                );
            }

            let hello_wire = hello_frame
                .encode()
                .map_err(|e| format!("encode hello frame: {e}"))?;

            // Race cold/initial QUIC dial against account transitions (`Board A F7`).
            let (mut peer_lease, stream_io) = {
                let dial_fut = async {
                    let peer_lease = self
                        .get_or_dial_peer(&hello.agent_id)
                        .await
                        .map_err(|r| format!("remote_target_unreachable: {r}"))?;
                    let stream_io = SessionStreamClass::Input
                        .open_bi(peer_lease.conn())
                        .await
                        .map_err(|e| format!("remote_target_unreachable: open_bi failed: {e}"))?;
                    Ok::<_, String>((peer_lease, stream_io))
                };
                tokio::pin!(dial_fut);
                loop {
                    tokio::select! {
                        biased;
                        changed = epoch_rx.changed() => {
                            if changed.is_err() || *epoch_rx.borrow() != expected_epoch {
                                stream_outbound_grant.take();
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(500),
                                    ws.close(None),
                                )
                                .await;
                                return Err(
                                    "account_epoch_changed: account transitioned while dialing remote peer"
                                        .into(),
                                );
                            }
                        }
                        res = &mut dial_fut => break res?,
                    }
                }
            };
            if *epoch_rx.borrow() != expected_epoch {
                stream_outbound_grant.take();
                drop(stream_io);
                drop(peer_lease);
                let _ = tokio::time::timeout(Duration::from_millis(500), ws.close(None)).await;
                return Err(
                    "account_epoch_changed: account transitioned before forwarding stream Hello"
                        .into(),
                );
            }

            enum QuicWriteStatus {
                Written,
                AccountChanged,
                WriteFailed(String),
            }

            async fn write_quic_len_frame_cancellable(
                send: &mut SessionQuicSendStream,
                epoch_rx: &mut watch::Receiver<u64>,
                expected_epoch: u64,
                payload: &[u8],
            ) -> QuicWriteStatus {
                if *epoch_rx.borrow() != expected_epoch {
                    let _ = send.reset(0u32.into());
                    return QuicWriteStatus::AccountChanged;
                }
                let outcome = {
                    let write_fut = write_quic_len_frame(send, payload);
                    tokio::pin!(write_fut);
                    loop {
                        tokio::select! {
                            biased;
                            changed = epoch_rx.changed() => {
                                if changed.is_err() || *epoch_rx.borrow() != expected_epoch {
                                    break QuicWriteStatus::AccountChanged;
                                }
                            }
                            res = &mut write_fut => {
                                break match res {
                                    Ok(()) => QuicWriteStatus::Written,
                                    Err(e) => QuicWriteStatus::WriteFailed(e),
                                };
                            }
                        }
                    }
                };
                if matches!(outcome, QuicWriteStatus::AccountChanged) {
                    // `write_fut` is dropped; immediately send `RESET_STREAM` so a cancelled
                    // partial length-prefixed frame can NEVER continue after transition (`Board A R10-P1`)!
                    let _ = send.reset(0u32.into());
                }
                outcome
            }

            let (mut send, recv) = stream_io.into_parts();
            let header = SessionQuicRpcRequest::Stream {
                hello_wire: hello_wire.clone(),
                grant_id: initial_grant_proof.grant_id,
                grant_sig_b64: initial_grant_proof.grant_sig_b64,
                grant_nonce: initial_grant_proof.grant_nonce,
                resume_lease: None,
                is_migration: false,
                last_output_generation: 1,
                last_barrier_seq: 0,
            };
            let header_bytes =
                serde_json::to_vec(&header).map_err(|e| format!("encode stream header: {e}"))?;
            match write_quic_len_frame_cancellable(&mut send, epoch_rx, expected_epoch, &header_bytes)
                .await
            {
                QuicWriteStatus::Written => {}
                QuicWriteStatus::AccountChanged => {
                    stream_outbound_grant.take();
                    drop(send);
                    drop(recv);
                    drop(peer_lease);
                    let _ = tokio::time::timeout(Duration::from_millis(500), ws.close(None)).await;
                    return Err(
                        "account_epoch_changed: account transitioned while writing initial stream header"
                            .into(),
                    );
                }
                QuicWriteStatus::WriteFailed(e) => {
                    return Err(format!("remote_target_unreachable: send stream hello: {e}"));
                }
            }

            let spawn_quic_reader = |mut r: SessionQuicRecvStream| {
                let (tx, rx) = mpsc::channel::<Result<Option<Vec<u8>>, String>>(128);
                let handle = tokio::spawn(async move {
                    loop {
                        match read_quic_len_frame(&mut r).await {
                            Ok(Some(raw)) => {
                                if tx.send(Ok(Some(raw))).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) => {
                                let _ = tx.send(Ok(None)).await;
                                break;
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                break;
                            }
                        }
                    }
                });
                (rx, handle)
            };

            let (mut quic_in_rx, mut reader_handle) = spawn_quic_reader(recv);
            let mut mig_rx = self.carrier_hub.subscribe_migrations();
            let mut tracked_lease: Option<QuicResumeLease> = None;
            let mut unconfirmed_input = UnconfirmedInputBuffer::new();
            let mut last_output_generation: u64 = 1;
            let mut last_barrier_seq: u64 = 0;
            // Target migration proof compatibility mode (`Board A R9-P1 #1`, `Board C P1-2`):
            // - `Unknown`: target has not advertised `READY_FRAME_FLAG_STREAM_MIGRATION_PROOF`
            //   and no migration has completed yet; supports BOTH legacy (`03411d35b`) targets
            //   requiring ordinary `"stream"` admission proofs AND unflagged proof-capable
            //   (`87c82a733`) targets requiring `"stream_migrate"` proofs by trying the primary
            //   mode and automatically probing the alternate mode on handshake rejection, then
            //   caching whichever mode succeeds!
            // - `MigrationProof`: target confirmed domain-separated post-expiry migration proofs.
            // - `LegacyStreamProof`: target confirmed legacy unexpired `"stream"` admission proofs.
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            enum TargetMigrationProofMode {
                Unknown,
                MigrationProof,
                LegacyStreamProof,
            }
            let mut target_migration_proof_mode = TargetMigrationProofMode::Unknown;
            let mut migration_retry = MigrationRetryState::default();
            // Backpressured WS Input frame awaiting 2 MiB retention headroom (`Board A F6`):
            // while `Some`, pauses `ws.next()` until `InputAck` trims `unconfirmed_input`!
            let mut stalled_ws_input: Option<(Vec<u8>, Vec<u8>)> = None;

            let observe_remote_frame_fencing =
                |frame: &SessionStreamFrame, out_gen: &mut u64, barrier_seq: &mut u64| {
                    *out_gen = (*out_gen).max(frame.output_generation);
                    if frame.kind == SessionStreamFrameKind::SnapshotBarrier
                        && let Ok(snap) =
                            serde_json::from_slice::<SnapshotBarrierPayload>(&frame.payload)
                    {
                        *barrier_seq = (*barrier_seq).max(snap.barrier_seq);
                    }
                };

            // Aborts a spawned QUIC reader task immediately if a migration future or
            // `MigratedCutover` is dropped early (e.g. on account transition — `R8-A3`)!
            struct CancelReaderOnDrop(Option<tokio::task::JoinHandle<()>>);
            impl CancelReaderOnDrop {
                fn disarm(&mut self) -> Option<tokio::task::JoinHandle<()>> {
                    self.0.take()
                }
            }
            impl Drop for CancelReaderOnDrop {
                fn drop(&mut self) {
                    if let Some(h) = self.0.take() {
                        h.abort();
                    }
                }
            }

            // Single unified make-before-break migration attempt (`Board A F6`, `R4-A1`, `R4-A2`,
            // `R5-A1`, `R8-A3`, `Board A R9-P1 #1`, `Board C P1-2`):
            // negotiates & probes proof compatibility across all three target cohorts (advertised
            // new targets, unflagged `87c82a733` proof-capable targets, and legacy `03411d35b`
            // targets), awaits `Ready` + `LeaseGrant`, replays all unconfirmed slices as bounded
            // `<= 32 KiB` binary `SessionStreamFrameKind::Input` frames (ZERO JSON bloat!), and
            // re-verifies `hub.account_epoch() == expected_epoch` before every replay write!
            struct MigratedCutover {
                new_peer_lease: PeerStreamLease,
                new_send: SessionQuicSendStream,
                new_rx: mpsc::Receiver<Result<Option<Vec<u8>>, String>>,
                new_reader: CancelReaderOnDrop,
                promoted_frames: Vec<Vec<u8>>,
                resolved_proof_mode: TargetMigrationProofMode,
            }

            enum MigrationAttemptResult {
                AccountChanged,
                Finished(Result<MigratedCutover, String>),
            }

            async fn run_cancellable_migration(
                epoch_rx: &mut watch::Receiver<u64>,
                expected_epoch: u64,
                fut: impl std::future::Future<Output = Result<MigratedCutover, String>>,
            ) -> MigrationAttemptResult {
                if *epoch_rx.borrow() != expected_epoch {
                    return MigrationAttemptResult::AccountChanged;
                }
                tokio::pin!(fut);
                loop {
                    tokio::select! {
                        biased;
                        changed = epoch_rx.changed() => {
                            if changed.is_err() || *epoch_rx.borrow() != expected_epoch {
                                return MigrationAttemptResult::AccountChanged;
                            }
                        }
                        res = &mut fut => {
                            if *epoch_rx.borrow() != expected_epoch {
                                return MigrationAttemptResult::AccountChanged;
                            }
                            return MigrationAttemptResult::Finished(res);
                        }
                    }
                }
            }

            enum WsSendStatus {
                Sent,
                AccountChanged,
                WsFailed,
            }

            async fn send_ws_binary_cancellable<S>(
                ws: &mut WebSocketStream<S>,
                epoch_rx: &mut watch::Receiver<u64>,
                expected_epoch: u64,
                raw: Vec<u8>,
            ) -> WsSendStatus
            where
                S: AsyncRead + AsyncWrite + Unpin + Send,
            {
                if *epoch_rx.borrow() != expected_epoch {
                    return WsSendStatus::AccountChanged;
                }
                let send_fut = ws.send(Message::Binary(raw.into()));
                tokio::pin!(send_fut);
                loop {
                    tokio::select! {
                        biased;
                        changed = epoch_rx.changed() => {
                            if changed.is_err() || *epoch_rx.borrow() != expected_epoch {
                                return WsSendStatus::AccountChanged;
                            }
                        }
                        res = &mut send_fut => {
                            return match res {
                                Ok(()) => WsSendStatus::Sent,
                                Err(_) => WsSendStatus::WsFailed,
                            };
                        }
                    }
                }
            }

            enum SingleModeOutcome {
                Cutover(MigratedCutover),
                HandshakeRejected(String),
                Fatal(String),
            }

            #[allow(clippy::too_many_arguments)]
            async fn attempt_stream_migration_with_mode(
                dialer: &OverlaySessionDialer,
                hub: &LocalSessionStreamHub,
                stream_outbound_grant: &StreamOwnedOutboundGrant,
                expected_epoch: u64,
                caller_principal: &str,
                use_migration_proof_mode: bool,
                hello: &SessionStreamHello,
                hello_frame: &SessionStreamFrame,
                hello_wire: &[u8],
                tracked_lease: &mut Option<QuicResumeLease>,
                unconfirmed_input: &mut UnconfirmedInputBuffer,
                last_output_generation: &mut u64,
                last_barrier_seq: &mut u64,
                spawn_quic_reader: &impl Fn(
                    SessionQuicRecvStream,
                ) -> (
                    mpsc::Receiver<Result<Option<Vec<u8>>, String>>,
                    tokio::task::JoinHandle<()>,
                ),
                observe_remote_frame_fencing: &impl Fn(&SessionStreamFrame, &mut u64, &mut u64),
            ) -> SingleModeOutcome {
                if hub.account_epoch() != expected_epoch {
                    return SingleModeOutcome::Fatal(
                        "account_epoch_changed: migration aborted before signing proof".into(),
                    );
                }
                let mig_proof = if use_migration_proof_mode {
                    match stream_outbound_grant.sign_migration_proof(
                        hub,
                        hello_frame.stream_id,
                        hello.session_id,
                    ) {
                        Ok(p) => p,
                        Err((code, detail)) => {
                            return SingleModeOutcome::Fatal(format!("{code}: {detail}"));
                        }
                    }
                } else {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    match hub
                        .acquire_and_sign_remote_grant_proof(
                            expected_epoch,
                            caller_principal,
                            &hello.agent_id,
                            "stream",
                            None,
                        )
                        .or_else(|_| stream_outbound_grant.sign_unexpired_stream_proof(hub, now_ms))
                    {
                        Ok(p) => p,
                        Err((code, detail)) => {
                            return SingleModeOutcome::HandshakeRejected(format!(
                                "{code}: {detail}"
                            ));
                        }
                    }
                };
                let new_peer_lease = match dialer.get_or_dial_peer(&hello.agent_id).await {
                    Ok(l) => l,
                    Err(e) => return SingleModeOutcome::Fatal(e),
                };
                if hub.account_epoch() != expected_epoch {
                    return SingleModeOutcome::Fatal(
                        "account_epoch_changed: migration aborted after peer dial".into(),
                    );
                }
                let new_io = match SessionStreamClass::Input
                    .open_bi(new_peer_lease.conn())
                    .await
                {
                    Ok(io) => io,
                    Err(e) => {
                        return SingleModeOutcome::Fatal(format!("migration open_bi failed: {e}"));
                    }
                };
                let (mut new_send, new_recv) = new_io.into_parts();
                let request_had_resume_lease = tracked_lease.is_some();
                let mig_hdr = SessionQuicRpcRequest::Stream {
                    hello_wire: hello_wire.to_vec(),
                    grant_id: mig_proof.grant_id,
                    grant_sig_b64: mig_proof.grant_sig_b64,
                    grant_nonce: mig_proof.grant_nonce,
                    resume_lease: *tracked_lease,
                    is_migration: use_migration_proof_mode,
                    last_output_generation: *last_output_generation,
                    last_barrier_seq: *last_barrier_seq,
                };
                let hdr_bytes = match serde_json::to_vec(&mig_hdr) {
                    Ok(b) => b,
                    Err(e) => {
                        return SingleModeOutcome::Fatal(format!(
                            "encode migration stream header failed: {e}"
                        ));
                    }
                };
                if hub.account_epoch() != expected_epoch {
                    let _ = new_send.finish();
                    return SingleModeOutcome::Fatal(
                        "account_epoch_changed: migration aborted before header write".into(),
                    );
                }
                if let Err(e) = write_quic_len_frame(&mut new_send, &hdr_bytes).await {
                    return SingleModeOutcome::Fatal(format!(
                        "write migration stream header failed: {e}"
                    ));
                }

                let (mut new_rx, new_reader_handle) = spawn_quic_reader(new_recv);
                let new_reader = CancelReaderOnDrop(Some(new_reader_handle));
                let mut promoted_frames: Vec<Vec<u8>> = Vec::new();
                let mut ready_ok = false;
                let mut ready_advertised_migration_proof = false;
                let mut got_lease_grant = tracked_lease.is_none();
                let mut next_tracked_lease = *tracked_lease;
                let mut next_output_generation = *last_output_generation;
                let mut next_barrier_seq = *last_barrier_seq;
                let mut confirmed_from_grant: Option<(bool, u64)> = None;
                let mut handshake_err: Option<String> = None;
                let mut rejected_by_peer = false;

                let mig_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                while tokio::time::Instant::now() < mig_deadline {
                    let rem = mig_deadline.saturating_duration_since(tokio::time::Instant::now());
                    match tokio::time::timeout(rem, new_rx.recv()).await {
                        Ok(Some(Ok(Some(raw)))) => {
                            if let Ok(f) = SessionStreamFrame::decode(&raw) {
                                observe_remote_frame_fencing(
                                    &f,
                                    &mut next_output_generation,
                                    &mut next_barrier_seq,
                                );
                                match f.kind {
                                    SessionStreamFrameKind::Ready => {
                                        ready_advertised_migration_proof = (f.flags
                                            & READY_FRAME_FLAG_STREAM_MIGRATION_PROOF)
                                            != 0;
                                        ready_ok = true;
                                        if got_lease_grant {
                                            break;
                                        }
                                    }
                                    SessionStreamFrameKind::Control => {
                                        if let Ok(SessionStreamControl::LeaseGrant {
                                            writer_gen,
                                            binding_gen,
                                            binding_id,
                                            confirmed_input_offset,
                                        }) = serde_json::from_slice::<SessionStreamControl>(
                                            &f.payload,
                                        ) {
                                            let same_writer = tracked_lease
                                                .is_some_and(|prev| prev.writer_gen == writer_gen);
                                            confirmed_from_grant =
                                                Some((same_writer, confirmed_input_offset));
                                            next_tracked_lease = Some(QuicResumeLease {
                                                writer_gen,
                                                binding_gen,
                                                binding_id,
                                            });
                                            got_lease_grant = true;
                                            promoted_frames.push(raw);
                                            if ready_ok {
                                                break;
                                            }
                                            continue;
                                        }
                                        promoted_frames.push(raw);
                                    }
                                    SessionStreamFrameKind::Error
                                    | SessionStreamFrameKind::Close => {
                                        ready_ok = false;
                                        rejected_by_peer = true;
                                        handshake_err = Some(format!(
                                            "replacement stream rejected during migration ({:?}: {})",
                                            f.kind,
                                            String::from_utf8_lossy(&f.payload)
                                        ));
                                        break;
                                    }
                                    _ => {
                                        promoted_frames.push(raw);
                                        if ready_ok && got_lease_grant {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Some(Ok(None))) | Ok(None) => {
                            handshake_err = Some("replacement stream closed before Ready".into());
                            break;
                        }
                        Ok(Some(Err(e))) => {
                            handshake_err = Some(format!("replacement stream read failed: {e}"));
                            break;
                        }
                        Err(_) => {
                            handshake_err =
                                Some("replacement stream timed out awaiting Ready/LeaseGrant".into());
                            break;
                        }
                    }
                }

                if !(ready_ok && got_lease_grant) {
                    let _ = new_send.finish();
                    let detail = handshake_err.unwrap_or_else(|| {
                        "replacement stream did not complete Ready + LeaseGrant".into()
                    });
                    if rejected_by_peer {
                        return SingleModeOutcome::HandshakeRejected(detail);
                    }
                    return SingleModeOutcome::Fatal(detail);
                }

                // Advance/trim retained input against the target's authoritative post-reconnect
                // `confirmed_input_offset`, then transmit EVERY unconfirmed slice as bounded
                // `<= 32 KiB` binary `SessionStreamFrameKind::Input` frames (`R5-A1`) BEFORE
                // retiring the old stream, fencing every write against account transitions (`R8-A3`)!
                if let Some((same_writer, off)) = confirmed_from_grant {
                    if same_writer {
                        unconfirmed_input.advance_confirmed(off);
                    } else {
                        unconfirmed_input.reset_for_new_writer(off);
                    }
                }
                let replay_slices = unconfirmed_input.snapshot_unconfirmed();
                let replay_frames = build_migration_replay_frames(
                    &replay_slices,
                    hello_frame.account_epoch,
                    hello_frame.stream_id,
                    next_output_generation,
                );
                for rf in &replay_frames {
                    if hub.account_epoch() != expected_epoch {
                        let _ = new_send.finish();
                        return SingleModeOutcome::Fatal(
                            "account_epoch_changed: migration aborted before replaying input"
                                .into(),
                        );
                    }
                    if let Err(e) = write_session_frame_quic(&mut new_send, rf).await {
                        let _ = new_send.finish();
                        return SingleModeOutcome::Fatal(format!(
                            "migration replay binary frame write failed: {e}"
                        ));
                    }
                }
                if hub.account_epoch() != expected_epoch {
                    let _ = new_send.finish();
                    return SingleModeOutcome::Fatal(
                        "account_epoch_changed: migration aborted before cutover".into(),
                    );
                }
                *tracked_lease = next_tracked_lease;
                *last_output_generation = next_output_generation;
                *last_barrier_seq = next_barrier_seq;

                let resolved_proof_mode = if ready_advertised_migration_proof
                    || use_migration_proof_mode
                {
                    TargetMigrationProofMode::MigrationProof
                } else if request_had_resume_lease {
                    // Only a lease-bearing (`resume_lease: Some(...)`) ordinary-proof success
                    // distinguishes a legacy `03411d35b` target from an unflagged proof-capable
                    // `87c82a733` target (Observer streams send `resume_lease: None`, which
                    // `87c82a733` also accepts before expiry while supporting `"stream_migrate"`
                    // after expiry — `Board C R10-P1`)!
                    TargetMigrationProofMode::LegacyStreamProof
                } else {
                    TargetMigrationProofMode::Unknown
                };

                SingleModeOutcome::Cutover(MigratedCutover {
                    new_peer_lease,
                    new_send,
                    new_rx,
                    new_reader,
                    promoted_frames,
                    resolved_proof_mode,
                })
            }

            #[allow(clippy::too_many_arguments)]
            async fn attempt_stream_migration(
                dialer: &OverlaySessionDialer,
                hub: &LocalSessionStreamHub,
                stream_outbound_grant: &StreamOwnedOutboundGrant,
                expected_epoch: u64,
                caller_principal: &str,
                proof_mode: TargetMigrationProofMode,
                hello: &SessionStreamHello,
                hello_frame: &SessionStreamFrame,
                hello_wire: &[u8],
                tracked_lease: &mut Option<QuicResumeLease>,
                unconfirmed_input: &mut UnconfirmedInputBuffer,
                last_output_generation: &mut u64,
                last_barrier_seq: &mut u64,
                spawn_quic_reader: &impl Fn(
                    SessionQuicRecvStream,
                ) -> (
                    mpsc::Receiver<Result<Option<Vec<u8>>, String>>,
                    tokio::task::JoinHandle<()>,
                ),
                observe_remote_frame_fencing: &impl Fn(&SessionStreamFrame, &mut u64, &mut u64),
            ) -> Result<MigratedCutover, String> {
                match proof_mode {
                    TargetMigrationProofMode::MigrationProof => {
                        match attempt_stream_migration_with_mode(
                            dialer,
                            hub,
                            stream_outbound_grant,
                            expected_epoch,
                            caller_principal,
                            true,
                            hello,
                            hello_frame,
                            hello_wire,
                            tracked_lease,
                            unconfirmed_input,
                            last_output_generation,
                            last_barrier_seq,
                            spawn_quic_reader,
                            observe_remote_frame_fencing,
                        )
                        .await
                        {
                            SingleModeOutcome::Cutover(c) => Ok(c),
                            SingleModeOutcome::HandshakeRejected(e)
                            | SingleModeOutcome::Fatal(e) => Err(e),
                        }
                    }
                    TargetMigrationProofMode::LegacyStreamProof => {
                        match attempt_stream_migration_with_mode(
                            dialer,
                            hub,
                            stream_outbound_grant,
                            expected_epoch,
                            caller_principal,
                            false,
                            hello,
                            hello_frame,
                            hello_wire,
                            tracked_lease,
                            unconfirmed_input,
                            last_output_generation,
                            last_barrier_seq,
                            spawn_quic_reader,
                            observe_remote_frame_fencing,
                        )
                        .await
                        {
                            SingleModeOutcome::Cutover(c) => Ok(c),
                            SingleModeOutcome::HandshakeRejected(e)
                            | SingleModeOutcome::Fatal(e) => Err(e),
                        }
                    }
                    TargetMigrationProofMode::Unknown => {
                        // Absent Ready flag is ambiguous between `03411d35b` (expects ordinary
                        // unexpired `"stream"` proof) and `87c82a733` (expects `"stream_migrate"`
                        // proof when `resume_lease.is_some()`). Try `"stream"` first when an
                        // unexpired grant is available; if locally unavailable/expired or rejected
                        // by the peer during handshake, immediately probe `"stream_migrate"` and
                        // cache whichever mode succeeds (`Board A R9-P1 #1`)!
                        match attempt_stream_migration_with_mode(
                            dialer,
                            hub,
                            stream_outbound_grant,
                            expected_epoch,
                            caller_principal,
                            false,
                            hello,
                            hello_frame,
                            hello_wire,
                            tracked_lease,
                            unconfirmed_input,
                            last_output_generation,
                            last_barrier_seq,
                            spawn_quic_reader,
                            observe_remote_frame_fencing,
                        )
                        .await
                        {
                            SingleModeOutcome::Cutover(c) => Ok(c),
                            SingleModeOutcome::Fatal(e) => Err(e),
                            SingleModeOutcome::HandshakeRejected(first_err) => {
                                if hub.account_epoch() != expected_epoch {
                                    return Err(
                                        "account_epoch_changed: migration aborted before fallback probe"
                                            .into(),
                                    );
                                }
                                match attempt_stream_migration_with_mode(
                                    dialer,
                                    hub,
                                    stream_outbound_grant,
                                    expected_epoch,
                                    caller_principal,
                                    true,
                                    hello,
                                    hello_frame,
                                    hello_wire,
                                    tracked_lease,
                                    unconfirmed_input,
                                    last_output_generation,
                                    last_barrier_seq,
                                    spawn_quic_reader,
                                    observe_remote_frame_fencing,
                                )
                                .await
                                {
                                    SingleModeOutcome::Cutover(c) => Ok(c),
                                    SingleModeOutcome::HandshakeRejected(second_err)
                                    | SingleModeOutcome::Fatal(second_err) => Err(format!(
                                        "{first_err}; migration-proof fallback failed: {second_err}"
                                    )),
                                }
                            }
                        }
                    }
                }
            }

            enum CutoverStatus {
                Applied,
                AccountChanged,
                WsClosed,
            }

            #[allow(clippy::too_many_arguments)]
            async fn apply_migrated_cutover<S>(
                ws: &mut WebSocketStream<S>,
                hub: &LocalSessionStreamHub,
                epoch_rx: &mut watch::Receiver<u64>,
                expected_epoch: u64,
                mut cutover: MigratedCutover,
                send: &mut SessionQuicSendStream,
                reader_handle: &mut tokio::task::JoinHandle<()>,
                quic_in_rx: &mut mpsc::Receiver<Result<Option<Vec<u8>>, String>>,
                peer_lease: &mut PeerStreamLease,
                proof_mode: &mut TargetMigrationProofMode,
                migration_retry: &mut MigrationRetryState,
                hello_frame: &SessionStreamFrame,
                last_output_generation: u64,
            ) -> CutoverStatus
            where
                S: AsyncRead + AsyncWrite + Unpin + Send,
            {
                if *epoch_rx.borrow() != expected_epoch {
                    let _ = cutover.new_send.finish();
                    return CutoverStatus::AccountChanged;
                }
                migration_retry.on_attempt_succeeded();
                *proof_mode = cutover.resolved_proof_mode;
                for raw in cutover.promoted_frames {
                    match send_ws_binary_cancellable(ws, epoch_rx, expected_epoch, raw).await {
                        WsSendStatus::Sent => {}
                        WsSendStatus::AccountChanged => {
                            let _ = cutover.new_send.finish();
                            return CutoverStatus::AccountChanged;
                        }
                        WsSendStatus::WsFailed => {
                            let _ = cutover.new_send.finish();
                            return CutoverStatus::WsClosed;
                        }
                    }
                }
                if *epoch_rx.borrow() != expected_epoch {
                    let _ = cutover.new_send.finish();
                    return CutoverStatus::AccountChanged;
                }
                let Some(disarmed_reader) = cutover.new_reader.disarm() else {
                    let _ = cutover.new_send.finish();
                    return CutoverStatus::WsClosed;
                };
                let mut old_send = std::mem::replace(send, cutover.new_send);
                let old_reader = std::mem::replace(reader_handle, disarmed_reader);
                *quic_in_rx = cutover.new_rx;
                let old_peer_lease = std::mem::replace(peer_lease, cutover.new_peer_lease);
                old_reader.abort();

                // Bound old-carrier Close shutdown asynchronously and race against account
                // transitions so a blackholed old carrier can NEVER block live cutover or
                // account-change cancellation (`Board A R9-P1 #3`)!
                let mut old_epoch_rx = hub.subscribe_account_epoch();
                let close_epoch = hello_frame.account_epoch;
                let close_stream_id = hello_frame.stream_id;
                tokio::spawn(async move {
                    if *old_epoch_rx.borrow() == expected_epoch {
                        let close = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            close_epoch,
                            close_stream_id,
                            last_output_generation,
                            b"carrier_migrated".to_vec(),
                        );
                        let write_fut = write_session_frame_quic(&mut old_send, &close);
                        tokio::select! {
                            biased;
                            _ = async {
                                while old_epoch_rx.changed().await.is_ok() {
                                    if *old_epoch_rx.borrow() != expected_epoch {
                                        break;
                                    }
                                }
                            } => {}
                            _ = tokio::time::timeout(Duration::from_millis(250), write_fut) => {}
                        }
                    }
                    let _ = old_send.finish();
                    drop(old_peer_lease);
                });
                CutoverStatus::Applied
            }

            // Run the proxy loop and unconditionally release ALL QUIC/reader/grant/lease
            // ownership BEFORE awaiting any bounded WebSocket close (`Board A R9-P1 #3`, `R10-P1`)!
            let mut should_close_ws = false;
            let mut reset_quic_send = false;
            loop {
                // Flush backpressured WS Input frame as soon as `InputAck` opens 2 MiB headroom!
                if let Some((raw, payload)) = stalled_ws_input.take() {
                    if tracked_lease.is_none() || unconfirmed_input.record(payload.clone()).is_ok()
                    {
                        self.carrier_hub
                            .note_input_dispatched(payload.len().max(1) as u64);
                        match write_quic_len_frame_cancellable(
                            &mut send,
                            &mut *epoch_rx,
                            expected_epoch,
                            &raw,
                        )
                        .await
                        {
                            QuicWriteStatus::Written => {}
                            QuicWriteStatus::AccountChanged => {
                                should_close_ws = true;
                                reset_quic_send = true;
                                break;
                            }
                            QuicWriteStatus::WriteFailed(_) => {
                                break;
                            }
                        }
                    } else {
                        stalled_ws_input = Some((raw, payload));
                    }
                }

                let retry_deadline = migration_retry.next_retry_at;

                tokio::select! {
                    biased;
                    changed = epoch_rx.changed() => {
                        if changed.is_err() || *epoch_rx.borrow() != expected_epoch {
                            should_close_ws = true;
                            break;
                        }
                    }
                    _ = async {
                        match retry_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    }, if migration_retry.pending_target_gen.is_some() => {
                        let target_gen = self.carrier_hub.applied_state().migration_gen;
                        migration_retry.clear_if_satisfied(peer_lease.migration_gen());
                        if target_gen > peer_lease.migration_gen()
                            && let Some(ref stream_grant) = stream_outbound_grant
                        {
                            match run_cancellable_migration(
                                &mut *epoch_rx,
                                expected_epoch,
                                attempt_stream_migration(
                                    self,
                                    hub,
                                    stream_grant,
                                    expected_epoch,
                                    &caller_principal,
                                    target_migration_proof_mode,
                                    hello,
                                    hello_frame,
                                    &hello_wire,
                                    &mut tracked_lease,
                                    &mut unconfirmed_input,
                                    &mut last_output_generation,
                                    &mut last_barrier_seq,
                                    &spawn_quic_reader,
                                    &observe_remote_frame_fencing,
                                ),
                            )
                            .await
                            {
                                MigrationAttemptResult::AccountChanged => {
                                    should_close_ws = true;
                                    break;
                                }
                                MigrationAttemptResult::Finished(Ok(cutover)) => {
                                    match apply_migrated_cutover(
                                        ws,
                                        hub,
                                        &mut *epoch_rx,
                                        expected_epoch,
                                        cutover,
                                        &mut send,
                                        &mut reader_handle,
                                        &mut quic_in_rx,
                                        &mut peer_lease,
                                        &mut target_migration_proof_mode,
                                        &mut migration_retry,
                                        hello_frame,
                                        last_output_generation,
                                    )
                                    .await
                                    {
                                        CutoverStatus::Applied => {}
                                        CutoverStatus::AccountChanged => {
                                            should_close_ws = true;
                                            break;
                                        }
                                        CutoverStatus::WsClosed => {
                                            break;
                                        }
                                    }
                                }
                                MigrationAttemptResult::Finished(Err(err)) => {
                                    tracing::warn!(
                                        target_gen,
                                        attempt = migration_retry.failed_attempts + 1,
                                        %err,
                                        "session-transport: stream migration retry failed; rescheduling"
                                    );
                                    migration_retry.on_attempt_failed(
                                        target_gen,
                                        err,
                                        tokio::time::Instant::now(),
                                    );
                                }
                            }
                        }
                    }
                    mig_changed = mig_rx.changed() => {
                        if mig_changed.is_ok() {
                            let target_gen = mig_rx.borrow().migration_gen;
                            if target_gen > peer_lease.migration_gen()
                                && let Some(ref stream_grant) = stream_outbound_grant
                            {
                                match run_cancellable_migration(
                                    &mut *epoch_rx,
                                    expected_epoch,
                                    attempt_stream_migration(
                                        self,
                                        hub,
                                        stream_grant,
                                        expected_epoch,
                                        &caller_principal,
                                        target_migration_proof_mode,
                                        hello,
                                        hello_frame,
                                        &hello_wire,
                                        &mut tracked_lease,
                                        &mut unconfirmed_input,
                                        &mut last_output_generation,
                                        &mut last_barrier_seq,
                                        &spawn_quic_reader,
                                        &observe_remote_frame_fencing,
                                    ),
                                )
                                .await
                                {
                                    MigrationAttemptResult::AccountChanged => {
                                        should_close_ws = true;
                                        break;
                                    }
                                    MigrationAttemptResult::Finished(Ok(cutover)) => {
                                        match apply_migrated_cutover(
                                            ws,
                                            hub,
                                            &mut *epoch_rx,
                                            expected_epoch,
                                            cutover,
                                            &mut send,
                                            &mut reader_handle,
                                            &mut quic_in_rx,
                                            &mut peer_lease,
                                            &mut target_migration_proof_mode,
                                            &mut migration_retry,
                                            hello_frame,
                                            last_output_generation,
                                        )
                                        .await
                                        {
                                            CutoverStatus::Applied => {}
                                            CutoverStatus::AccountChanged => {
                                                should_close_ws = true;
                                                break;
                                            }
                                            CutoverStatus::WsClosed => {
                                                break;
                                            }
                                        }
                                    }
                                    MigrationAttemptResult::Finished(Err(err)) => {
                                        tracing::warn!(
                                            target_gen,
                                            attempt = migration_retry.failed_attempts + 1,
                                            %err,
                                            "session-transport: stream migration failed; rescheduling retry"
                                        );
                                        migration_retry.on_attempt_failed(
                                            target_gen,
                                            err,
                                            tokio::time::Instant::now(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    maybe_remote = quic_in_rx.recv() => {
                        match maybe_remote {
                            Some(Ok(Some(mut raw))) => {
                                if let Ok(frame) = SessionStreamFrame::decode(&raw) {
                                    observe_remote_frame_fencing(
                                        &frame,
                                        &mut last_output_generation,
                                        &mut last_barrier_seq,
                                    );
                                    if frame.kind == SessionStreamFrameKind::Ready {
                                        if (frame.flags & READY_FRAME_FLAG_STREAM_MIGRATION_PROOF)
                                            != 0
                                        {
                                            target_migration_proof_mode =
                                                TargetMigrationProofMode::MigrationProof;
                                        }
                                        if raw.len() >= 6 {
                                            raw[5] &= !READY_FRAME_FLAG_STREAM_MIGRATION_PROOF;
                                        }
                                    } else if frame.kind == SessionStreamFrameKind::InputAck
                                        && let Ok((written_offset, _pty_ms, _sched_ms)) =
                                            frame.decode_input_ack()
                                    {
                                        unconfirmed_input.advance_confirmed(written_offset);
                                        self.carrier_hub.observe_stream_signal(
                                            CarrierStreamSignal::InputAcked {
                                                session_id: hello.session_id,
                                                written_offset,
                                                rtt_ms: peer_lease.conn().rtt().as_secs_f64()
                                                    * 1000.0,
                                            },
                                        );
                                    } else if frame.kind == SessionStreamFrameKind::Control
                                        && let Ok(SessionStreamControl::LeaseGrant {
                                            writer_gen,
                                            binding_gen,
                                            binding_id,
                                            confirmed_input_offset,
                                        }) = serde_json::from_slice::<SessionStreamControl>(
                                            &frame.payload,
                                        )
                                    {
                                        if tracked_lease
                                            .is_some_and(|prev| prev.writer_gen == writer_gen)
                                        {
                                            unconfirmed_input
                                                .advance_confirmed(confirmed_input_offset);
                                        } else {
                                            unconfirmed_input
                                                .reset_for_new_writer(confirmed_input_offset);
                                        }
                                        tracked_lease = Some(QuicResumeLease {
                                            writer_gen,
                                            binding_gen,
                                            binding_id,
                                        });
                                    }
                                }
                                match send_ws_binary_cancellable(ws, &mut *epoch_rx, expected_epoch, raw).await {
                                    WsSendStatus::Sent => {}
                                    WsSendStatus::AccountChanged => {
                                        should_close_ws = true;
                                        break;
                                    }
                                    WsSendStatus::WsFailed => break,
                                }
                            }
                            Some(Ok(None)) | None | Some(Err(_)) => {
                                should_close_ws = true;
                                break;
                            }
                        }
                    }
                    // Gate WS reads whenever 2 MiB retention buffer is full (`Board A F6`):
                    // applies real backpressure until `InputAck` trims the buffer!
                    maybe_ws = ws.next(), if stalled_ws_input.is_none() => {
                        match maybe_ws {
                            Some(Ok(Message::Binary(raw))) => {
                                if let Ok(frame) = SessionStreamFrame::decode(raw.as_ref()) {
                                    if frame.kind == SessionStreamFrameKind::Input {
                                        if tracked_lease.is_some()
                                            && unconfirmed_input.record(frame.payload.clone()).is_err()
                                        {
                                            if unconfirmed_input.total_bytes() == 0 {
                                                let err_payload = serde_json::to_vec(
                                                    &SessionStreamError::InvalidPayload {
                                                        detail: "input_retention_cap_exceeded: single frame exceeds 2 MiB retention cap".into(),
                                                    },
                                                )
                                                .unwrap_or_default();
                                                let ef = SessionStreamFrame::new(
                                                    SessionStreamFrameKind::Error,
                                                    hello_frame.account_epoch,
                                                    hello_frame.stream_id,
                                                    last_output_generation,
                                                    err_payload,
                                                );
                                                if let Ok(wire) = ef.encode() {
                                                    let _ = send_ws_binary_cancellable(
                                                        ws,
                                                        &mut *epoch_rx,
                                                        expected_epoch,
                                                        wire,
                                                    )
                                                    .await;
                                                }
                                                break;
                                            }
                                            // Pause WS reads without advancing `next_offset` or forwarding!
                                            stalled_ws_input = Some((raw.to_vec(), frame.payload));
                                            continue;
                                        }
                                        self.carrier_hub
                                            .note_input_dispatched(frame.payload.len().max(1) as u64);
                                    } else if frame.kind == SessionStreamFrameKind::SnapshotBarrierAck
                                    {
                                        last_output_generation =
                                            last_output_generation.max(frame.output_generation);
                                        if let Ok(seq) = frame.decode_snapshot_barrier_ack() {
                                            last_barrier_seq = last_barrier_seq.max(seq);
                                        }
                                    }
                                }
                                match write_quic_len_frame_cancellable(
                                    &mut send,
                                    &mut *epoch_rx,
                                    expected_epoch,
                                    raw.as_ref(),
                                )
                                .await
                                {
                                    QuicWriteStatus::Written => {}
                                    QuicWriteStatus::AccountChanged => {
                                        should_close_ws = true;
                                        reset_quic_send = true;
                                        break;
                                    }
                                    QuicWriteStatus::WriteFailed(_) => {
                                        break;
                                    }
                                }
                            }
                            Some(Ok(Message::Ping(p))) => {
                                let pong_fut = ws.send(Message::Pong(p));
                                tokio::pin!(pong_fut);
                                let mut epoch_changed = false;
                                loop {
                                    tokio::select! {
                                        biased;
                                        changed = epoch_rx.changed() => {
                                            if changed.is_err()
                                                || *epoch_rx.borrow() != expected_epoch
                                            {
                                                epoch_changed = true;
                                                break;
                                            }
                                        }
                                        _ = tokio::time::timeout(
                                            Duration::from_millis(500),
                                            &mut pong_fut,
                                        ) => break,
                                    }
                                }
                                if epoch_changed {
                                    should_close_ws = true;
                                    break;
                                }
                            }
                            Some(Ok(Message::Pong(_))) => {}
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                                break;
                            }
                            Some(Ok(_)) => {}
                        }
                    }
                }
            }
            // Release ALL stream/reader/grant/connection ownership BEFORE bounded WS close (`Board A R9-P1 #3`, `R10-P1`)!
            stream_outbound_grant.take();
            reader_handle.abort();
            if reset_quic_send {
                let _ = send.reset(0u32.into());
            } else {
                let _ = send.finish();
            }
            drop(send);
            drop(quic_in_rx);
            drop(peer_lease);
            if should_close_ws {
                let _ = tokio::time::timeout(Duration::from_millis(500), ws.close(None)).await;
            }
            Ok(())
        }
    }

    pub(super) async fn write_quic_len_frame(
        send: &mut SessionQuicSendStream,
        payload: &[u8],
    ) -> Result<(), String> {
        if payload.len() > MAX_QUIC_RPC_FRAME_BYTES {
            return Err(format!(
                "QUIC RPC frame too large ({} > {})",
                payload.len(),
                MAX_QUIC_RPC_FRAME_BYTES
            ));
        }
        let len_prefix = (payload.len() as u32).to_be_bytes();
        send.write_all(&len_prefix)
            .await
            .map_err(|e| format!("write len prefix: {e}"))?;
        send.write_all(payload)
            .await
            .map_err(|e| format!("write payload: {e}"))?;
        Ok(())
    }

    pub(super) async fn read_quic_len_frame(
        recv: &mut SessionQuicRecvStream,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut len_buf = [0u8; 4];
        match recv.read_exact(&mut len_buf).await {
            Ok(()) => {}
            Err(SessionQuicReadExactError::FinishedEarly(0)) => return Ok(None),
            Err(e) => return Err(format!("read len prefix: {e}")),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_QUIC_RPC_FRAME_BYTES {
            return Err(format!(
                "QUIC RPC frame length {len} exceeds max {MAX_QUIC_RPC_FRAME_BYTES}"
            ));
        }
        let mut payload = vec![0u8; len];
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| format!("read payload: {e}"))?;
        Ok(Some(payload))
    }

    async fn write_session_frame_quic(
        send: &mut SessionQuicSendStream,
        frame: &SessionStreamFrame,
    ) -> Result<(), String> {
        let wire = frame.encode().map_err(|e| format!("encode frame: {e}"))?;
        write_quic_len_frame(send, &wire).await
    }

    async fn handle_accepted_quic_bidi_stream(
        mut send: SessionQuicSendStream,
        mut recv: SessionQuicRecvStream,
        conn: SessionQuicConnection,
        carrier_hub: Arc<SessionCarrierHub>,
        local_tenant_id: ObjectId,
        peer_tenant_id: ObjectId,
        peer_agent_id: ObjectId,
    ) {
        let Ok(Some(req_bytes)) = read_quic_len_frame(&mut recv).await else {
            return;
        };
        let Ok(req) = serde_json::from_slice::<SessionQuicRpcRequest>(&req_bytes) else {
            let resp = SessionQuicRpcResponse {
                status: StatusCode::BAD_REQUEST.as_u16(),
                body: serde_json::json!({ "error": "invalid session QUIC RPC request header" }),
            };
            if let Ok(raw) = serde_json::to_vec(&resp) {
                let _ = write_quic_len_frame(&mut send, &raw).await;
            }
            let _ = send.finish();
            return;
        };

        match req {
            SessionQuicRpcRequest::Open {
                body_json,
                grant_id,
                grant_sig_b64,
                grant_nonce,
            } => {
                let remote_ctx = RemoteQuicCallerContext {
                    local_tenant_id,
                    peer_tenant_id,
                    peer_agent_id,
                    action: "open".to_string(),
                    grant_id,
                    grant_sig_b64,
                    grant_nonce,
                };
                let (status, body) =
                    crate::local_http_api::execute_remote_session_open_on_primary(
                        body_json,
                        remote_ctx,
                    )
                    .await;
                let resp = SessionQuicRpcResponse {
                    status: status.as_u16(),
                    body,
                };
                if let Ok(raw) = serde_json::to_vec(&resp) {
                    let _ = write_quic_len_frame(&mut send, &raw).await;
                }
                let _ = send.finish();
            }
            SessionQuicRpcRequest::Control {
                body_json,
                grant_id,
                grant_sig_b64,
                grant_nonce,
            } => {
                let remote_ctx = RemoteQuicCallerContext {
                    local_tenant_id,
                    peer_tenant_id,
                    peer_agent_id,
                    action: "control".to_string(),
                    grant_id,
                    grant_sig_b64,
                    grant_nonce,
                };
                let (status, body) =
                    crate::local_http_api::execute_remote_session_control_on_primary(
                        body_json,
                        remote_ctx,
                    )
                    .await;
                let resp = SessionQuicRpcResponse {
                    status: status.as_u16(),
                    body,
                };
                if let Ok(raw) = serde_json::to_vec(&resp) {
                    let _ = write_quic_len_frame(&mut send, &raw).await;
                }
                let _ = send.finish();
            }
            SessionQuicRpcRequest::Stream {
                hello_wire,
                grant_id,
                grant_sig_b64,
                grant_nonce,
                resume_lease,
                is_migration,
                last_output_generation,
                last_barrier_seq,
            } => {
                let remote_ctx = RemoteQuicCallerContext {
                    local_tenant_id,
                    peer_tenant_id,
                    peer_agent_id,
                    action: "stream".to_string(),
                    grant_id,
                    grant_sig_b64,
                    grant_nonce,
                };
                handle_accepted_quic_session_stream(
                    send,
                    recv,
                    conn,
                    hello_wire,
                    remote_ctx,
                    resume_lease,
                    is_migration,
                    last_output_generation,
                    last_barrier_seq,
                    carrier_hub,
                )
                .await;
            }
        }
    }

    #[cfg(not(feature = "ssh-server"))]
    #[allow(clippy::too_many_arguments)]
    async fn handle_accepted_quic_session_stream(
        mut send: SessionQuicSendStream,
        _recv: SessionQuicRecvStream,
        _conn: SessionQuicConnection,
        hello_wire: Vec<u8>,
        _remote_ctx: RemoteQuicCallerContext,
        _resume_lease: Option<QuicResumeLease>,
        _is_migration: bool,
        _last_output_generation: u64,
        _last_barrier_seq: u64,
        _carrier_hub: Arc<SessionCarrierHub>,
    ) {
        if let Ok(frame) = SessionStreamFrame::decode(&hello_wire) {
            let err_payload = serde_json::to_vec(&SessionStreamError::InvalidPayload {
                detail: "ssh-server feature is disabled on target node".into(),
            })
            .unwrap_or_default();
            let err_frame = SessionStreamFrame::new(
                SessionStreamFrameKind::Error,
                frame.account_epoch,
                frame.stream_id,
                0,
                err_payload,
            );
            let _ = write_session_frame_quic(&mut send, &err_frame).await;
        }
        let _ = send.finish();
    }

    #[cfg(feature = "ssh-server")]
    #[allow(clippy::too_many_arguments)]
    async fn handle_accepted_quic_session_stream(
        mut send: SessionQuicSendStream,
        mut recv: SessionQuicRecvStream,
        conn: SessionQuicConnection,
        hello_wire: Vec<u8>,
        remote_ctx: RemoteQuicCallerContext,
        resume_lease: Option<QuicResumeLease>,
        is_migration: bool,
        last_output_generation: u64,
        last_barrier_seq: u64,
        carrier_hub: Arc<SessionCarrierHub>,
    ) {
        use crate::ssh_persist::local_stream::{
            AbortHandleOnDrop, ActiveRemoteStreamAuth, PendingInputEnqueueError,
            PendingInputQueue, build_lease_grant_frame, classify_terminal_exit,
            dispatch_next_pending_input, parse_process_signal, send_ipc_control,
            send_ipc_notify_policy, send_ipc_quiesce_cancel, should_accept_promoted_lease,
            snapshot_frame_to_barrier_payload, spawn_ipc_frame_reader,
            wait_control_response_buffering_events,
        };
        use crate::ssh_pty_host::{
            IPC_SESSION_CONTROL_RESP, IPC_SESSION_EVENT_PUSH, IPC_SESSION_INPUT_ACK,
            IPC_SESSION_SUBSCRIBE_EVENTS, SessionControlIpcResponse, SessionHostEventPush,
            SessionInputIpcResponse, SessionSubscribeEventsRequest,
        };
        use meshharbor_node_core::pty_resume::frame::write_raw_frame;
        use meshharbor_node_core::session::{
            ControlOutcome, DEFAULT_QUIESCE_WAIT_MS, SessionControlIntent, SessionKey, WriterLease,
        };

        const FINAL_EXIT_DRAIN_GRACE: Duration = Duration::from_secs(5);
        const INPUT_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_secs(5);

        let Ok(hello_frame) = SessionStreamFrame::decode(&hello_wire) else {
            let _ = send.finish();
            return;
        };
        if hello_frame.kind != SessionStreamFrameKind::Hello {
            let _ = send.finish();
            return;
        }
        let Ok(hello) = serde_json::from_slice::<SessionStreamHello>(&hello_frame.payload) else {
            let _ = send.finish();
            return;
        };

        let initial_credits = if hello.initial_credit_bytes == 0 {
            DEFAULT_INITIAL_CREDIT_BYTES
        } else {
            hello.initial_credit_bytes
        };
        let mut flow = build_resumed_flow_controller(
            hello_frame.account_epoch,
            hello_frame.stream_id,
            initial_credits,
            last_output_generation,
            last_barrier_seq,
        );

        async fn send_quic_error(
            send: &mut SessionQuicSendStream,
            flow: &HostStreamFlowController,
            detail: String,
        ) {
            let err_payload = serde_json::to_vec(&SessionStreamError::InvalidPayload { detail })
                .unwrap_or_default();
            let f = SessionStreamFrame::new(
                SessionStreamFrameKind::Error,
                flow.account_epoch(),
                flow.stream_id(),
                flow.output_generation(),
                err_payload,
            );
            let _ = write_session_frame_quic(send, &f).await;
        }

        // Enforce strict fail-closed overlay peer + server-delivered account-level `SshGrant`
        // + Ed25519 signature + nonce replay verification BEFORE attaching (`Board A N4`)!
        let Some(hub) = crate::local_http_api::primary_hub() else {
            send_quic_error(
                &mut send,
                &flow,
                "remote_authz_unavailable: primary hub not initialized".into(),
            )
            .await;
            let _ = send.finish();
            return;
        };
        // Subscribe to real-time grant/principal/tenant revocations STRICTLY BEFORE
        // verifying the grant so ZERO TOCTOU window exists (`Board A R6-A2`)!
        let mut revocation_rx = hub.session_stream.subscribe_grant_revocations();
        let stream_tenant_id = remote_ctx.peer_tenant_id;
        let stream_grant_id = remote_ctx.grant_id.clone();

        struct ActiveRemoteStreamAuthGuard {
            hub: Arc<LocalSessionStreamHub>,
            stream_id: uuid::Uuid,
        }
        impl Drop for ActiveRemoteStreamAuthGuard {
            fn drop(&mut self) {
                self.hub.release_active_remote_stream_auth(self.stream_id);
            }
        }

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // Only require the post-expiry domain-separated `"stream_migrate"` proof when the
        // peer explicitly sets `is_migration: true` (`Board C P1-2`); legacy peers sending
        // `resume_lease: Some(...)` with `is_migration: false` continue to authenticate via
        // the standard unexpired `"stream"` admission grant path!
        let is_stream_migration = is_migration;
        let mut _active_stream_auth_guard: Option<ActiveRemoteStreamAuthGuard> = None;
        let mut pending_stream_auth_reg: Option<(String, u64)> = None;
        let caller_principal = if is_stream_migration {
            let mig_proof = RemoteSessionGrantProof {
                grant_id: remote_ctx.grant_id.clone(),
                grant_sig_b64: remote_ctx.grant_sig_b64.clone(),
                grant_nonce: remote_ctx.grant_nonce.clone(),
            };
            match hub
                .session_stream
                .verify_and_authorize_remote_stream_migration(
                    remote_ctx.local_tenant_id,
                    remote_ctx.peer_tenant_id,
                    remote_ctx.peer_agent_id,
                    hello_frame.stream_id,
                    hello.session_id,
                    &mig_proof,
                    now_ms,
                ) {
                Ok(verified_principal) => {
                    _active_stream_auth_guard = Some(ActiveRemoteStreamAuthGuard {
                        hub: Arc::clone(&hub.session_stream),
                        stream_id: hello_frame.stream_id,
                    });
                    verified_principal
                }
                Err((code, detail)) => {
                    send_quic_error(&mut send, &flow, format!("{code}: {detail}")).await;
                    let _ = send.finish();
                    return;
                }
            }
        } else {
            match hub
                .session_stream
                .verify_and_authorize_remote_session_grant_details(
                    remote_ctx.local_tenant_id,
                    remote_ctx.peer_tenant_id,
                    remote_ctx.peer_agent_id,
                    &remote_ctx.action,
                    &remote_ctx.grant_id,
                    &remote_ctx.grant_sig_b64,
                    &remote_ctx.grant_nonce,
                    now_ms,
                ) {
                Ok((verified_principal, grant_public_key, auth_rev_seq)) => {
                    pending_stream_auth_reg = Some((grant_public_key, auth_rev_seq));
                    verified_principal
                }
                Err((code, detail)) => {
                    send_quic_error(&mut send, &flow, format!("{code}: {detail}")).await;
                    let _ = send.finish();
                    return;
                }
            }
        };
        let primary_hub = Some(hub);

        let (entry, ipc_stream) = match crate::ssh_persist::connect_live_session_ipc(
            hello.session_id,
            hello.host_incarnation,
        )
        .await
        {
            Ok(pair) => pair,
            Err(detail) => {
                send_quic_error(&mut send, &flow, detail).await;
                let _ = send.finish();
                return;
            }
        };

        // Verify caller owns/matches the target session principal (`Board A N4`):
        // NEVER inherit the destination's local account or allow cross-principal takeover!
        if entry.descriptor.principal.is_empty() || entry.descriptor.principal != caller_principal {
            send_quic_error(
                &mut send,
                &flow,
                "remote_session_forbidden: caller principal does not match session owner".into(),
            )
            .await;
            let _ = send.finish();
            return;
        }

        // Register `ActiveRemoteStreamAuth` ONLY AFTER full fresh-stream grant + principal verification
        // (`Board A R7-A3`) so subsequent make-before-break migrations survive past the 60s admission TTL!
        if let Some((grant_public_key, auth_rev_seq)) = pending_stream_auth_reg
            && let Some(ref hub) = primary_hub
        {
            if let Err((code, detail)) = hub.session_stream.register_active_remote_stream_auth(
                ActiveRemoteStreamAuth {
                    stream_id: hello_frame.stream_id,
                    session_id: hello.session_id,
                    tenant_id: remote_ctx.peer_tenant_id,
                    peer_agent_id: remote_ctx.peer_agent_id,
                    grant_id: remote_ctx.grant_id.clone(),
                    principal_id: caller_principal.clone(),
                    public_key: grant_public_key,
                },
                entry.descriptor.grant_id.clone(),
                auth_rev_seq,
            ) {
                send_quic_error(&mut send, &flow, format!("{code}: {detail}")).await;
                let _ = send.finish();
                return;
            }
            _active_stream_auth_guard = Some(ActiveRemoteStreamAuthGuard {
                hub: Arc::clone(&hub.session_stream),
                stream_id: hello_frame.stream_id,
            });
        }

        let broker = crate::ssh_persist::resource_broker();
        let viewer_queue_bytes = (MAX_HOST_PENDING_OUTPUT_BYTES as u64)
            .min(broker.envelope().per_viewer_output_queue_bytes as u64);
        // Distinct per-transport-instance broker admission guard (`R4-A3`): old-stream teardown
        // releases ONLY its own `viewer_instance_id` and NEVER drops a replacement stream's slot!
        let _viewer_broker_guard = match ViewerBrokerGuard::admit(hello.session_id, viewer_queue_bytes)
        {
            Ok(guard) => guard,
            Err(e) => {
                send_quic_error(
                    &mut send,
                    &flow,
                    format!("viewer admission limit reached: {e}"),
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let (ipc_rd, mut ipc_wr) = tokio::io::split(ipc_stream);
        let (mut ipc_rx, ipc_reader_handle) = spawn_ipc_frame_reader(ipc_rd);
        let _ipc_reader_guard = AbortHandleOnDrop(ipc_reader_handle);

        let agent_oid = entry
            .descriptor
            .agent_id
            .parse::<ObjectId>()
            .unwrap_or_else(|_| ObjectId::new());
        let session_key = SessionKey {
            agent_id: agent_oid,
            session_id: hello.session_id,
            host_incarnation: entry.host_incarnation,
        };
        let principal_id = caller_principal;
        let session_grant_id = entry.descriptor.grant_id.clone();
        let allow_write = matches!(hello.role, SessionStreamRole::Writer);

        // Subscribe BEFORE capturing initial snapshot (zero output gap).
        let sub_body = serde_json::to_vec(&SessionSubscribeEventsRequest {
            include_output: true,
            include_snapshot: false,
            include_directory_events: false,
            handoff_binding_id: None,
            handoff_id: None,
        })
        .unwrap_or_default();
        if write_raw_frame(&mut ipc_wr, IPC_SESSION_SUBSCRIBE_EVENTS, &sub_body)
            .await
            .is_err()
        {
            let _ = send.finish();
            return;
        }

        let mut early_events: Vec<SessionHostEventPush> = Vec::new();
        let mut active_lease: Option<WriterLease> = None;
        let mut owns_writer_lease = false;
        let mut quiescence_pending = false;
        let mut pending_promotion_binding_id: Option<uuid::Uuid> = None;
        let mut pending_quiescence_target: Option<(u64, u64)> = None;
        let mut confirmed_input_offset: u64 = 0;
        let mut initial_snapshot: Option<meshharbor_node_core::session::SnapshotFrame> = None;

        // Authoritative reconnect helper (`Board A F6`, `F13`): executes `PrepareReconnect` +
        // `CommitReconnect` preserving `writer_gen` and recovering `confirmed_input_offset`!
        async fn try_quic_reconnect_with<W: AsyncWrite + Unpin>(
            existing: QuicResumeLease,
            session_key: SessionKey,
            principal_id: &str,
            ipc_wr: &mut W,
            ipc_rx: &mut mpsc::Receiver<Result<Option<(u8, Vec<u8>)>, String>>,
            early: &mut Vec<SessionHostEventPush>,
        ) -> Option<(
            uuid::Uuid,
            SessionControlIpcResponse,
            Option<meshharbor_node_core::session::SnapshotFrame>,
        )> {
            if send_ipc_control(
                ipc_wr,
                session_key,
                principal_id,
                SessionControlIntent::PrepareReconnect {
                    expected_writer_gen: existing.writer_gen,
                    current_binding_gen: existing.binding_gen,
                    current_binding_id: existing.binding_id,
                },
                true,
            )
            .await
            .is_err()
            {
                return None;
            }
            let prep_resp =
                wait_control_response_buffering_events(ipc_rx, early, Duration::from_secs(3))
                    .await
                    .ok()?;
            let prep_snap = prep_resp.snapshot;
            let ControlOutcome::PreparedReconnect {
                writer_gen: prep_wg,
                prepared_binding_id,
                ..
            } = prep_resp.outcome
            else {
                return None;
            };
            if send_ipc_control(
                ipc_wr,
                session_key,
                principal_id,
                SessionControlIntent::CommitReconnect {
                    expected_writer_gen: prep_wg,
                    prepared_binding_id,
                    quiesce_wait_ms: DEFAULT_QUIESCE_WAIT_MS,
                },
                true,
            )
            .await
            .is_err()
            {
                return None;
            }
            let commit_resp =
                wait_control_response_buffering_events(ipc_rx, early, Duration::from_secs(5))
                    .await
                    .ok()?;
            Some((prepared_binding_id, commit_resp, prep_snap))
        }

        let mut bound_via_resume = false;
        if allow_write && let Some(rl) = resume_lease {
            if let Some((prep_bid, commit_resp, prep_snap)) = try_quic_reconnect_with(
                rl,
                session_key,
                &principal_id,
                &mut ipc_wr,
                &mut ipc_rx,
                &mut early_events,
            )
            .await
            {
                initial_snapshot = commit_resp.snapshot.or(prep_snap);
                confirmed_input_offset = commit_resp.confirmed_input_offset;
                match commit_resp.outcome {
                    ControlOutcome::Granted { lease }
                    | ControlOutcome::HandoffCommitted { lease } => {
                        if let Some(ref hub) = primary_hub {
                            hub.session_stream.record_remote_writer_lease(
                                hello.session_id,
                                entry.host_incarnation,
                                &principal_id,
                                lease.clone(),
                            );
                        }
                        active_lease = Some(lease);
                        owns_writer_lease = true;
                        bound_via_resume = true;
                    }
                    ControlOutcome::QuiescencePending {
                        writer_gen,
                        binding_gen,
                        ..
                    } => {
                        quiescence_pending = true;
                        pending_promotion_binding_id = Some(prep_bid);
                        pending_quiescence_target = Some((writer_gen, binding_gen));
                        bound_via_resume = true;
                    }
                    _ => {}
                }
            }
        }

        if !bound_via_resume {
            let initial_intent = if allow_write {
                SessionControlIntent::Attach {
                    quiesce_wait_ms: DEFAULT_QUIESCE_WAIT_MS,
                }
            } else {
                SessionControlIntent::Watch
            };
            if send_ipc_control(&mut ipc_wr, session_key, &principal_id, initial_intent, true)
                .await
                .is_err()
            {
                let _ = send.finish();
                return;
            }
            let Ok(ctrl_resp) = wait_control_response_buffering_events(
                &mut ipc_rx,
                &mut early_events,
                Duration::from_secs(5),
            )
            .await
            else {
                let _ = send.finish();
                return;
            };

            initial_snapshot = ctrl_resp.snapshot;
            confirmed_input_offset = ctrl_resp.confirmed_input_offset;
            match ctrl_resp.outcome {
                ControlOutcome::Granted { lease }
                | ControlOutcome::HandoffCommitted { lease } => {
                    if allow_write {
                        if let Some(ref hub) = primary_hub {
                            hub.session_stream.record_remote_writer_lease(
                                hello.session_id,
                                entry.host_incarnation,
                                &principal_id,
                                lease.clone(),
                            );
                        }
                        active_lease = Some(lease);
                        owns_writer_lease = true;
                    }
                }
                ControlOutcome::QuiescencePending {
                    writer_gen,
                    binding_gen,
                    ..
                } => {
                    quiescence_pending = true;
                    pending_quiescence_target = Some((writer_gen, binding_gen));
                }
                ControlOutcome::WriterOccupied { writer_gen, .. } => {
                    // Authoritative reconnect for returning remote writer (`Board A F13`)!
                    let cached_opt = primary_hub.as_ref().and_then(|hub| {
                        hub.session_stream.lookup_remote_writer_lease(
                            hello.session_id,
                            entry.host_incarnation,
                            &principal_id,
                            writer_gen,
                        )
                    });
                    let mut reconnected = false;
                    if allow_write && let Some(cached) = cached_opt {
                        let rl = QuicResumeLease {
                            writer_gen: cached.writer_gen,
                            binding_gen: cached.binding_gen,
                            binding_id: cached.binding_id,
                        };
                        if let Some((prep_bid, commit_resp, prep_snap)) = try_quic_reconnect_with(
                            rl,
                            session_key,
                            &principal_id,
                            &mut ipc_wr,
                            &mut ipc_rx,
                            &mut early_events,
                        )
                        .await
                        {
                            if initial_snapshot.is_none() {
                                initial_snapshot = commit_resp.snapshot.or(prep_snap);
                            }
                            confirmed_input_offset = commit_resp.confirmed_input_offset;
                            match commit_resp.outcome {
                                ControlOutcome::Granted { lease }
                                | ControlOutcome::HandoffCommitted { lease } => {
                                    if let Some(ref hub) = primary_hub {
                                        hub.session_stream.record_remote_writer_lease(
                                            hello.session_id,
                                            entry.host_incarnation,
                                            &principal_id,
                                            lease.clone(),
                                        );
                                    }
                                    active_lease = Some(lease);
                                    owns_writer_lease = true;
                                    reconnected = true;
                                }
                                ControlOutcome::QuiescencePending {
                                    writer_gen: q_wg,
                                    binding_gen: q_bg,
                                    ..
                                } => {
                                    quiescence_pending = true;
                                    pending_promotion_binding_id = Some(prep_bid);
                                    pending_quiescence_target = Some((q_wg, q_bg));
                                    reconnected = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    if !reconnected {
                        let _ = send_ipc_control(
                            &mut ipc_wr,
                            session_key,
                            &principal_id,
                            SessionControlIntent::Watch,
                            false,
                        )
                        .await;
                        let _ = wait_control_response_buffering_events(
                            &mut ipc_rx,
                            &mut early_events,
                            Duration::from_secs(3),
                        )
                        .await;
                    }
                }
                ControlOutcome::ObserverAttached { .. } | ControlOutcome::Ok => {}
                ControlOutcome::SessionExited { exit_code } => {
                    send_quic_error(
                        &mut send,
                        &flow,
                        format!("session exited ({exit_code:?})"),
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
                other => {
                    send_quic_error(
                        &mut send,
                        &flow,
                        format!("stream attach rejected: {other:?}"),
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
            }
        }

        let initial_snap_offset = initial_snapshot.as_ref().map(|s| s.at_offset).unwrap_or(0);
        let ready_payload = serde_json::to_vec(&SessionStreamReady {
            initial_offset: initial_snap_offset,
            granted_credit_bytes: flow.remaining_credit_bytes().min(u32::MAX as usize) as u32,
        })
        .unwrap_or_default();
        let mut ready_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Ready,
            flow.account_epoch(),
            flow.stream_id(),
            flow.output_generation(),
            ready_payload,
        );
        ready_frame.flags |= READY_FRAME_FLAG_STREAM_MIGRATION_PROOF;
        if write_session_frame_quic(&mut send, &ready_frame)
            .await
            .is_err()
        {
            if owns_writer_lease && let Some(lease) = active_lease.take() {
                let _ = send_ipc_control(
                    &mut ipc_wr,
                    session_key,
                    &principal_id,
                    SessionControlIntent::Disconnect {
                        writer_gen: lease.writer_gen,
                        binding_gen: lease.binding_gen,
                        binding_id: lease.binding_id,
                    },
                    false,
                )
                .await;
            } else if quiescence_pending
                && let Some((wg, bg)) = pending_quiescence_target.take()
            {
                let _ = send_ipc_quiesce_cancel(
                    &mut ipc_wr,
                    wg,
                    bg,
                    pending_promotion_binding_id,
                    None,
                )
                .await;
            }
            let _ = send.finish();
            return;
        }
        if let Some(ref lease) = active_lease
            && let Some(lg) = build_lease_grant_frame(&flow, lease, confirmed_input_offset)
        {
            let _ = write_session_frame_quic(&mut send, &lg).await;
        }

        let mut min_output_offset: u64 = initial_snap_offset;
        let mut expected_next_output_offset: Option<u64> = Some(initial_snap_offset);
        let mut resync_pending = false;
        let mut resync_requested = false;
        let mut host_exited = false;
        let mut received_authoritative_exit = false;
        let mut host_incomplete_drain = false;
        let mut ipc_eof = false;
        let mut exit_drain_deadline: Option<tokio::time::Instant> = None;

        // Helper enforcing broker snapshot admission (`Board A F4`) on QUIC SnapshotBarrier frames!
        let mut emit_quic_snapshot_ok = true;
        if let Some(snap) = initial_snapshot.take()
            && snap.at_offset > 0
        {
            let payload = snapshot_frame_to_barrier_payload(&snap);
            let snap_bytes =
                (payload.state_b64.len() + payload.parser_carry_b64.len()).max(64) as u64;
            match broker.try_reserve_snapshot_guard(hello.session_id, snap_bytes) {
                Ok(_guard) => {
                    if let Ok(barrier_frame) = flow.begin_snapshot_barrier(payload) {
                        if write_session_frame_quic(&mut send, &barrier_frame)
                            .await
                            .is_err()
                        {
                            emit_quic_snapshot_ok = false;
                        }
                    }
                }
                Err(crate::ssh_persist::resource_broker::ResourceAdmissionError::SessionNotRegistered(_)) => {
                    if let Ok(barrier_frame) = flow.begin_snapshot_barrier(payload) {
                        if write_session_frame_quic(&mut send, &barrier_frame)
                            .await
                            .is_err()
                        {
                            emit_quic_snapshot_ok = false;
                        }
                    }
                }
                Err(err) => {
                    send_quic_error(
                        &mut send,
                        &flow,
                        format!("snapshot_admission_rejected: {err}"),
                    )
                    .await;
                    emit_quic_snapshot_ok = false;
                }
            }
        }

        let mut input_queue = PendingInputQueue::new(hello.session_id, confirmed_input_offset);
        // Authoritative expected input byte offset for strict continuity validation of bounded
        // binary migration replay `Input` frames (`Board A F6`, `R5-A1`).
        let mut expected_replay_offset: u64 = confirmed_input_offset;
        let mut live_input_received = false;

        if emit_quic_snapshot_ok {
            for ev in early_events {
                match ev {
                    SessionHostEventPush::OutputChunk {
                        start_offset,
                        bytes,
                        ..
                    } => {
                        let end_offset = start_offset.saturating_add(bytes.len() as u64);
                        if end_offset > min_output_offset {
                            let skip = min_output_offset.saturating_sub(start_offset) as usize;
                            let slice = bytes.get(skip..).unwrap_or(&[]).to_vec();
                            let adj_start = start_offset.saturating_add(skip as u64);
                            let gap = expected_next_output_offset
                                .is_some_and(|exp| adj_start > exp);
                            if !slice.is_empty() {
                                if gap || !flow.enqueue_live_output(adj_start, slice) {
                                    resync_pending = true;
                                    if !resync_requested {
                                        resync_requested = true;
                                        let _ = send_ipc_control(
                                            &mut ipc_wr,
                                            session_key,
                                            &principal_id,
                                            SessionControlIntent::QueryStatus,
                                            true,
                                        )
                                        .await;
                                    }
                                } else {
                                    expected_next_output_offset = Some(end_offset);
                                }
                            }
                        }
                    }
                    SessionHostEventPush::OutputOverflow { .. } => {
                        resync_pending = true;
                        if !resync_requested {
                            resync_requested = true;
                            let _ = send_ipc_control(
                                &mut ipc_wr,
                                session_key,
                                &principal_id,
                                SessionControlIntent::QueryStatus,
                                true,
                            )
                            .await;
                        }
                    }
                    SessionHostEventPush::QuiescencePromoted {
                        lease,
                        handoff_id,
                        confirmed_input_offset: new_off,
                        ..
                    } => {
                        if should_accept_promoted_lease(
                            allow_write,
                            pending_promotion_binding_id,
                            None,
                            pending_quiescence_target,
                            &lease,
                            handoff_id,
                        ) {
                            quiescence_pending = false;
                            pending_promotion_binding_id = None;
                            pending_quiescence_target = None;
                            if let Some(ref hub) = primary_hub {
                                hub.session_stream.record_remote_writer_lease(
                                    hello.session_id,
                                    entry.host_incarnation,
                                    &principal_id,
                                    lease.clone(),
                                );
                            }
                            expected_replay_offset = new_off;
                            input_queue.reset_for_lease(new_off);
                            if let Some(lg) = build_lease_grant_frame(&flow, &lease, new_off) {
                                let _ = write_session_frame_quic(&mut send, &lg).await;
                            }
                            if !input_queue.has_in_flight() {
                                let _ = dispatch_next_pending_input(
                                    &mut ipc_wr,
                                    &mut input_queue,
                                    &lease,
                                    session_key,
                                    None,
                                )
                                .await;
                            }
                            active_lease = Some(lease);
                            owns_writer_lease = true;
                        }
                    }
                    SessionHostEventPush::Exited {
                        incomplete_drain, ..
                    } => {
                        received_authoritative_exit = true;
                        if incomplete_drain {
                            host_incomplete_drain = true;
                        }
                        host_exited = true;
                        exit_drain_deadline =
                            Some(tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE);
                    }
                    _ => {}
                }
            }
        }

        let (quic_in_tx, mut quic_in_rx) = mpsc::channel::<Result<Option<Vec<u8>>, String>>(128);
        let (quic_term_tx, mut quic_term_rx) = watch::channel(false);
        let quic_reader_handle = tokio::spawn(async move {
            'reader: loop {
                match read_quic_len_frame(&mut recv).await {
                    Ok(Some(raw)) => {
                        let pending = match quic_in_tx.try_send(Ok(Some(raw))) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                let _ = quic_term_tx.send_replace(true);
                                break 'reader;
                            }
                            Err(mpsc::error::TrySendError::Full(item)) => item,
                        };
                        // Channel is saturated (e.g. consumer paused under broker pressure):
                        // race pending channel delivery against `recv.received_reset()` so a
                        // receive-side-only `RESET_STREAM` or peer `finish()` publishes
                        // termination immediately without blocking behind the full channel (`Board C R9-P1`)!
                        let mut watch_reset = true;
                        let send_fut = quic_in_tx.send(pending);
                        tokio::pin!(send_fut);
                        loop {
                            tokio::select! {
                                biased;
                                reset_res = recv.received_reset(), if watch_reset => {
                                    let _ = quic_term_tx.send_replace(true);
                                    match reset_res {
                                        Ok(Some(_)) | Err(_) => {
                                            break 'reader;
                                        }
                                        Ok(None) => {
                                            // Peer finished send side while channel is full:
                                            // `quic_term_tx = true` immediately wakes a stalled
                                            // consumer for teardown, while a non-stalled consumer
                                            // can still drain queued frames without loss.
                                            watch_reset = false;
                                        }
                                    }
                                }
                                send_res = &mut send_fut => {
                                    if send_res.is_err() {
                                        let _ = quic_term_tx.send_replace(true);
                                        break 'reader;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        let _ = quic_term_tx.send_replace(true);
                        let _ = quic_in_tx.send(Ok(None)).await;
                        break 'reader;
                    }
                    Err(e) => {
                        let _ = quic_term_tx.send_replace(true);
                        let _ = quic_in_tx.send(Err(e)).await;
                        break 'reader;
                    }
                }
            }
        });
        let _quic_reader_guard = AbortHandleOnDrop(quic_reader_handle);

        let mut retry_tick = tokio::time::interval(Duration::from_millis(25));
        retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Stalled input payload awaiting retained-input queue or shared broker headroom (`Board A F1`, `R6-A1`):
        // - `stalled_from_broker_pressure == true` (`BrokerMemoryExhausted`): temporary shared-memory
        //   pressure while an old migrated stream or peer releases capacity; NEVER enforces the fatal
        //   5s timeout — keeps bounded chunk parked with `quic_in_rx` paused (genuine transport
        //   backpressure!) and retries on `InputAck` and the 25ms timer until capacity frees, the
        //   peer disconnects, the session exits, or revocation fires!
        // - `stalled_from_broker_pressure == false` (`QueueFull`): enforces `INPUT_BACKPRESSURE_MAX_WAIT`.
        struct StalledInputChunk {
            payload: Vec<u8>,
            recv_at: Instant,
            deadline: Option<tokio::time::Instant>,
            stalled_from_broker_pressure: bool,
        }
        let mut stalled_input: Option<StalledInputChunk> = None;

        // Drain any revocation notice that fired while attaching so no grant revocation slips through!
        let mut revoked_before_loop = false;
        loop {
            match revocation_rx.try_recv() {
                Ok(notice) => {
                    if notice.matches(stream_tenant_id, &principal_id, &stream_grant_id)
                        || session_grant_id.as_deref().is_some_and(|sg| {
                            notice.matches(stream_tenant_id, &principal_id, sg)
                        })
                    {
                        revoked_before_loop = true;
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                    if primary_hub.as_ref().is_some_and(|h| {
                        !h.session_stream.is_active_remote_stream_still_authorized(
                            hello_frame.stream_id,
                            hello.session_id,
                            stream_tenant_id,
                            &principal_id,
                            &stream_grant_id,
                            session_grant_id.as_deref(),
                        )
                    }) {
                        revoked_before_loop = true;
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if revoked_before_loop {
            if let Some(ref hub) = primary_hub {
                hub.session_stream.clear_remote_writer_lease(
                    hello.session_id,
                    entry.host_incarnation,
                    &principal_id,
                );
            }
            send_quic_error(&mut send, &flow, "session_grant_revoked".into()).await;
            let close = SessionStreamFrame::new(
                SessionStreamFrameKind::Close,
                flow.account_epoch(),
                flow.stream_id(),
                flow.output_generation(),
                b"session_grant_revoked".to_vec(),
            );
            let _ = write_session_frame_quic(&mut send, &close).await;
            emit_quic_snapshot_ok = false;
        }

        if emit_quic_snapshot_ok {
            loop {
                if !resync_pending {
                    let mut write_failed = false;
                    while let Some(frame) = flow.pop_outbound_output() {
                        if write_session_frame_quic(&mut send, &frame).await.is_err() {
                            write_failed = true;
                            break;
                        }
                    }
                    if write_failed {
                        break;
                    }
                }

                // Close ONLY once host exited AND all buffered output/barriers have drained (`Board A F9`)!
                // Emit clean `session_exited` ONLY on authoritative `Exited { incomplete_drain: false }`;
                // on host incomplete drain OR unconfirmed IPC EOF, emit explicit Error BEFORE closing!
                if host_exited
                    && !resync_pending
                    && flow.pending_output_bytes() == 0
                    && !flow.is_output_paused()
                {
                    if let Some(ref hub) = primary_hub {
                        hub.session_stream
                            .purge_active_remote_stream_auths_for_session(hello.session_id);
                    }
                    let close_reason: &[u8] = if let Some(err_detail) =
                        classify_terminal_exit(received_authoritative_exit, host_incomplete_drain)
                    {
                        send_quic_error(&mut send, &flow, err_detail.into()).await;
                        b"incomplete_final_output_delivery"
                    } else {
                        b"session_exited"
                    };
                    let close = SessionStreamFrame::new(
                        SessionStreamFrameKind::Close,
                        flow.account_epoch(),
                        flow.stream_id(),
                        flow.output_generation(),
                        close_reason.to_vec(),
                    );
                    let _ = write_session_frame_quic(&mut send, &close).await;
                    break;
                }

                carrier_hub.observe_stream_signal(CarrierStreamSignal::AppBackpressure {
                    session_id: hello.session_id,
                    credits_zero: flow.remaining_credit_bytes() == 0,
                    quiescence_pending,
                });

                // NEVER enforce the 5-second fatal deadline while stalled on temporary shared
                // broker memory pressure (`Board A R6-A1`)!
                let stalled_deadline = stalled_input
                    .as_ref()
                    .filter(|s| !s.stalled_from_broker_pressure)
                    .and_then(|s| s.deadline);

                tokio::select! {
                    biased;
                    rev_res = revocation_rx.recv() => {
                        let revoked = match rev_res {
                            Ok(notice) => {
                                notice.matches(stream_tenant_id, &principal_id, &stream_grant_id)
                                    || session_grant_id.as_deref().is_some_and(|sg| {
                                        notice.matches(stream_tenant_id, &principal_id, sg)
                                    })
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                primary_hub.as_ref().is_some_and(|h| {
                                    !h.session_stream.is_active_remote_stream_still_authorized(
                                        hello_frame.stream_id,
                                        hello.session_id,
                                        stream_tenant_id,
                                        &principal_id,
                                        &stream_grant_id,
                                        session_grant_id.as_deref(),
                                    )
                                })
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => false,
                        };
                        if revoked {
                            if let Some(ref hub) = primary_hub {
                                hub.session_stream.clear_remote_writer_lease(
                                    hello.session_id,
                                    entry.host_incarnation,
                                    &principal_id,
                                );
                            }
                            send_quic_error(&mut send, &flow, "session_grant_revoked".into()).await;
                            let close = SessionStreamFrame::new(
                                SessionStreamFrameKind::Close,
                                flow.account_epoch(),
                                flow.stream_id(),
                                flow.output_generation(),
                                b"session_grant_revoked".to_vec(),
                            );
                            let _ = write_session_frame_quic(&mut send, &close).await;
                            break;
                        }
                    }
                    _ = conn.closed(), if stalled_input.is_some() => {
                        break;
                    }
                    _ = send.stopped(), if stalled_input.is_some() => {
                        break;
                    }
                    _ = async {
                        if *quic_term_rx.borrow() {
                            return;
                        }
                        let _ = quic_term_rx.changed().await;
                    }, if stalled_input.is_some() => {
                        if *quic_term_rx.borrow() {
                            break;
                        }
                    }
                    _ = async {
                        match exit_drain_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    }, if exit_drain_deadline.is_some() => {
                        if let Some(ref hub) = primary_hub {
                            hub.session_stream
                                .purge_active_remote_stream_auths_for_session(hello.session_id);
                        }
                        send_quic_error(
                            &mut send,
                            &flow,
                            "incomplete_final_output_delivery: pending output undrained before exit".into(),
                        )
                        .await;
                        let close = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            flow.account_epoch(),
                            flow.stream_id(),
                            flow.output_generation(),
                            b"incomplete_final_output_delivery".to_vec(),
                        );
                        let _ = write_session_frame_quic(&mut send, &close).await;
                        break;
                    }
                    _ = async {
                        match stalled_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    }, if stalled_deadline.is_some() => {
                        send_quic_error(
                            &mut send,
                            &flow,
                            "input_backpressure_exceeded: retained input queue remained full".into(),
                        )
                        .await;
                        let close = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            flow.account_epoch(),
                            flow.stream_id(),
                            flow.output_generation(),
                            b"input_backpressure_exceeded".to_vec(),
                        );
                        let _ = write_session_frame_quic(&mut send, &close).await;
                        break;
                    }
                    _ = retry_tick.tick() => {
                        if stalled_input.is_some() && *quic_term_rx.borrow() {
                            break;
                        }
                        if let Some(ref lease) = active_lease && !quiescence_pending {
                            if let Some(stalled) = stalled_input.take() {
                                match input_queue.enqueue(stalled.payload.clone(), stalled.recv_at) {
                                    Ok(()) => {}
                                    Err(PendingInputEnqueueError::OversizedPayload { detail, .. }) => {
                                        send_quic_error(&mut send, &flow, detail).await;
                                        let close = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Close,
                                            flow.account_epoch(),
                                            flow.stream_id(),
                                            flow.output_generation(),
                                            b"input_backpressure_exceeded".to_vec(),
                                        );
                                        let _ = write_session_frame_quic(&mut send, &close).await;
                                        break;
                                    }
                                    Err(PendingInputEnqueueError::BrokerMemoryExhausted { .. }) => {
                                        stalled_input = Some(StalledInputChunk {
                                            payload: stalled.payload,
                                            recv_at: stalled.recv_at,
                                            deadline: None,
                                            stalled_from_broker_pressure: true,
                                        });
                                    }
                                    Err(PendingInputEnqueueError::QueueFull { .. }) => {
                                        stalled_input = Some(StalledInputChunk {
                                            payload: stalled.payload,
                                            recv_at: stalled.recv_at,
                                            deadline: Some(stalled.deadline.unwrap_or_else(|| {
                                                tokio::time::Instant::now()
                                                    + INPUT_BACKPRESSURE_MAX_WAIT
                                            })),
                                            stalled_from_broker_pressure: false,
                                        });
                                    }
                                }
                            }
                            if !input_queue.has_in_flight() {
                                let _ = dispatch_next_pending_input(
                                    &mut ipc_wr,
                                    &mut input_queue,
                                    lease,
                                    session_key,
                                    None,
                                )
                                .await;
                            }
                        }
                    }
                    maybe_ipc = ipc_rx.recv(), if !ipc_eof => {
                        let Some(Ok(Some((tag, body)))) = maybe_ipc else {
                            // Never abandon downstream output drain on upstream IPC EOF (`Board A F9`),
                            // AND NEVER treat an unconfirmed IPC EOF without prior authoritative `Exited`
                            // as a clean `session_exited`!
                            ipc_eof = true;
                            host_exited = true;
                            if !received_authoritative_exit {
                                host_incomplete_drain = true;
                            }
                            if resync_pending {
                                send_quic_error(
                                    &mut send,
                                    &flow,
                                    "incomplete_final_output_delivery: host IPC closed before snapshot resync completed".into(),
                                )
                                .await;
                                let close = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Close,
                                    flow.account_epoch(),
                                    flow.stream_id(),
                                    flow.output_generation(),
                                    b"incomplete_final_output_delivery".to_vec(),
                                );
                                let _ = write_session_frame_quic(&mut send, &close).await;
                                break;
                            }
                            while let Some(frame) = flow.pop_outbound_output() {
                                if write_session_frame_quic(&mut send, &frame).await.is_err() {
                                    break;
                                }
                            }
                            if flow.pending_output_bytes() > 0 || flow.is_output_paused() {
                                exit_drain_deadline.get_or_insert_with(|| {
                                    tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE
                                });
                            }
                            continue;
                        };
                        match tag {
                            IPC_SESSION_EVENT_PUSH => {
                                if let Ok(ev) = crate::ssh_pty_host::decode_session_ipc_json::<
                                    SessionHostEventPush,
                                >(&body) {
                                    match ev {
                                        SessionHostEventPush::OutputChunk {
                                            mut start_offset,
                                            mut bytes,
                                            ..
                                        } => {
                                            if bytes.is_empty() || resync_pending {
                                                continue;
                                            }
                                            let end_offset =
                                                start_offset.saturating_add(bytes.len() as u64);
                                            if end_offset <= min_output_offset {
                                                continue;
                                            }
                                            if start_offset < min_output_offset {
                                                let trim =
                                                    (min_output_offset - start_offset) as usize;
                                                bytes.drain(..trim);
                                                start_offset = min_output_offset;
                                            }
                                            let gap = expected_next_output_offset
                                                .is_some_and(|exp| start_offset > exp);
                                            if gap || !flow.enqueue_live_output(start_offset, bytes) {
                                                resync_pending = true;
                                                if !resync_requested {
                                                    resync_requested = true;
                                                    let _ = send_ipc_control(
                                                        &mut ipc_wr,
                                                        session_key,
                                                        &principal_id,
                                                        SessionControlIntent::QueryStatus,
                                                        true,
                                                    )
                                                    .await;
                                                }
                                            } else {
                                                expected_next_output_offset = Some(end_offset);
                                            }
                                        }
                                        SessionHostEventPush::OutputOverflow { .. } => {
                                            resync_pending = true;
                                            if !resync_requested {
                                                resync_requested = true;
                                                let _ = send_ipc_control(
                                                    &mut ipc_wr,
                                                    session_key,
                                                    &principal_id,
                                                    SessionControlIntent::QueryStatus,
                                                    true,
                                                )
                                                .await;
                                            }
                                        }
                                        SessionHostEventPush::QuiescencePromoted {
                                            lease,
                                            handoff_id,
                                            confirmed_input_offset: new_off,
                                            ..
                                        } => {
                                            if should_accept_promoted_lease(
                                                allow_write,
                                                pending_promotion_binding_id,
                                                None,
                                                pending_quiescence_target,
                                                &lease,
                                                handoff_id,
                                            ) {
                                                quiescence_pending = false;
                                                pending_promotion_binding_id = None;
                                                pending_quiescence_target = None;
                                                if let Some(ref hub) = primary_hub {
                                                    hub.session_stream.record_remote_writer_lease(
                                                        hello.session_id,
                                                        entry.host_incarnation,
                                                        &principal_id,
                                                        lease.clone(),
                                                    );
                                                }
                                                expected_replay_offset = new_off;
                                                input_queue.reset_for_lease(new_off);
                                                if let Some(lg) =
                                                    build_lease_grant_frame(&flow, &lease, new_off)
                                                {
                                                    let _ =
                                                        write_session_frame_quic(&mut send, &lg)
                                                            .await;
                                                }
                                                if !input_queue.has_in_flight() {
                                                    let _ = dispatch_next_pending_input(
                                                        &mut ipc_wr,
                                                        &mut input_queue,
                                                        &lease,
                                                        session_key,
                                                        None,
                                                    )
                                                    .await;
                                                }
                                                active_lease = Some(lease);
                                                owns_writer_lease = true;
                                            }
                                        }
                                        SessionHostEventPush::Exited {
                                            incomplete_drain, ..
                                        } => {
                                            received_authoritative_exit = true;
                                            if incomplete_drain {
                                                host_incomplete_drain = true;
                                            }
                                            if !resync_pending {
                                                while let Some(frame) = flow.pop_outbound_output() {
                                                    let _ =
                                                        write_session_frame_quic(&mut send, &frame)
                                                            .await;
                                                }
                                            }
                                            host_exited = true;
                                            exit_drain_deadline.get_or_insert_with(|| {
                                                tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE
                                            });
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            IPC_SESSION_CONTROL_RESP => {
                                if let Ok(resp) = crate::ssh_pty_host::decode_session_ipc_json::<
                                    SessionControlIpcResponse,
                                >(&body) {
                                    if allow_write
                                        && let ControlOutcome::Granted { lease }
                                        | ControlOutcome::HandoffCommitted { lease } = resp.outcome
                                    {
                                        quiescence_pending = false;
                                        if let Some(ref hub) = primary_hub {
                                            hub.session_stream.record_remote_writer_lease(
                                                hello.session_id,
                                                entry.host_incarnation,
                                                &principal_id,
                                                lease.clone(),
                                            );
                                        }
                                        expected_replay_offset = resp.confirmed_input_offset;
                                        input_queue.reset_for_lease(resp.confirmed_input_offset);
                                        if let Some(lg) = build_lease_grant_frame(
                                            &flow,
                                            &lease,
                                            resp.confirmed_input_offset,
                                        ) {
                                            let _ = write_session_frame_quic(&mut send, &lg).await;
                                        }
                                        active_lease = Some(lease);
                                        owns_writer_lease = true;
                                    }
                                    if let Some(snap) = resp.snapshot {
                                        let payload = snapshot_frame_to_barrier_payload(&snap);
                                        let snap_bytes = (payload.state_b64.len()
                                            + payload.parser_carry_b64.len())
                                        .max(64)
                                            as u64;
                                        let snap_admitted = match broker
                                            .try_reserve_snapshot_guard(hello.session_id, snap_bytes)
                                        {
                                            Ok(g) => Ok(Some(g)),
                                            Err(
                                                crate::ssh_persist::resource_broker::ResourceAdmissionError::SessionNotRegistered(_),
                                            ) => Ok(None),
                                            Err(err) => Err(err),
                                        };
                                        match snap_admitted {
                                            Ok(_guard) => {
                                                min_output_offset = snap.at_offset;
                                                expected_next_output_offset = Some(snap.at_offset);
                                                resync_pending = false;
                                                resync_requested = false;
                                                if let Ok(bf) = flow.begin_snapshot_barrier(payload)
                                                {
                                                    let _ =
                                                        write_session_frame_quic(&mut send, &bf)
                                                            .await;
                                                }
                                            }
                                            Err(err) => {
                                                send_quic_error(
                                                    &mut send,
                                                    &flow,
                                                    format!("snapshot_admission_rejected: {err}"),
                                                )
                                                .await;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            IPC_SESSION_INPUT_ACK => {
                                if let Ok(ack_resp) =
                                    serde_json::from_slice::<SessionInputIpcResponse>(&body)
                                {
                                    let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
                                    match ack_resp {
                                        SessionInputIpcResponse::Ack { ack, pty_commit_ms } => {
                                            let written_offset = ack.written_offset;
                                            let sched_ms = input_queue
                                                .on_ack(written_offset)
                                                .map(|t| t.elapsed().as_secs_f64() * 1000.0)
                                                .unwrap_or(0.0);
                                            carrier_hub.observe_stream_signal(
                                                CarrierStreamSignal::InputAcked {
                                                    session_id: hello.session_id,
                                                    written_offset,
                                                    rtt_ms,
                                                },
                                            );
                                            let ack_frame = SessionStreamFrame::input_ack(
                                                flow.account_epoch(),
                                                flow.stream_id(),
                                                flow.output_generation(),
                                                written_offset,
                                                pty_commit_ms,
                                                sched_ms,
                                            );
                                            let _ =
                                                write_session_frame_quic(&mut send, &ack_frame)
                                                    .await;
                                        }
                                        SessionInputIpcResponse::WriteInFlight {
                                            written_offset,
                                        } => {
                                            input_queue.on_retryable_reject(written_offset, false);
                                        }
                                        SessionInputIpcResponse::OutOfOrderGap {
                                            expected_offset,
                                            ..
                                        } => {
                                            input_queue.on_retryable_reject(expected_offset, true);
                                        }
                                        SessionInputIpcResponse::QuiescencePending { .. } => {
                                            quiescence_pending = true;
                                            input_queue.on_retryable_reject(0, false);
                                        }
                                        SessionInputIpcResponse::Fenced => {
                                            active_lease = None;
                                            owns_writer_lease = false;
                                            stalled_input = None;
                                            input_queue.reset_for_lease(0);
                                        }
                                        SessionInputIpcResponse::Failed {
                                            written_offset, ..
                                        } => {
                                            input_queue.on_retryable_reject(written_offset, false);
                                        }
                                    }
                                    if stalled_input.is_some() && *quic_term_rx.borrow() {
                                        break;
                                    }
                                    if let Some(ref lease) = active_lease && !quiescence_pending {
                                        if let Some(stalled) = stalled_input.take() {
                                            match input_queue
                                                .enqueue(stalled.payload.clone(), stalled.recv_at)
                                            {
                                                Ok(()) => {}
                                                Err(
                                                    PendingInputEnqueueError::OversizedPayload {
                                                        detail,
                                                        ..
                                                    },
                                                ) => {
                                                    send_quic_error(&mut send, &flow, detail).await;
                                                    let close = SessionStreamFrame::new(
                                                        SessionStreamFrameKind::Close,
                                                        flow.account_epoch(),
                                                        flow.stream_id(),
                                                        flow.output_generation(),
                                                        b"input_backpressure_exceeded".to_vec(),
                                                    );
                                                    let _ =
                                                        write_session_frame_quic(&mut send, &close)
                                                            .await;
                                                    break;
                                                }
                                                Err(
                                                    PendingInputEnqueueError::BrokerMemoryExhausted {
                                                        ..
                                                    },
                                                ) => {
                                                    stalled_input = Some(StalledInputChunk {
                                                        payload: stalled.payload,
                                                        recv_at: stalled.recv_at,
                                                        deadline: None,
                                                        stalled_from_broker_pressure: true,
                                                    });
                                                }
                                                Err(PendingInputEnqueueError::QueueFull { .. }) => {
                                                    stalled_input = Some(StalledInputChunk {
                                                        payload: stalled.payload,
                                                        recv_at: stalled.recv_at,
                                                        deadline: Some(stalled.deadline.unwrap_or_else(
                                                            || {
                                                                tokio::time::Instant::now()
                                                                    + INPUT_BACKPRESSURE_MAX_WAIT
                                                            },
                                                        )),
                                                        stalled_from_broker_pressure: false,
                                                    });
                                                }
                                            }
                                        }
                                        if !input_queue.has_in_flight() {
                                            let _ = dispatch_next_pending_input(
                                                &mut ipc_wr,
                                                &mut input_queue,
                                                lease,
                                                session_key,
                                                None,
                                            )
                                            .await;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    maybe_client = quic_in_rx.recv(), if stalled_input.is_none() => {
                        let Some(Ok(Some(raw))) = maybe_client else {
                            break;
                        };
                        let Ok(frame) = SessionStreamFrame::decode(&raw) else {
                            continue;
                        };
                        match frame.kind {
                            SessionStreamFrameKind::CreditReplenish => {
                                let _ = flow.apply_credit_replenish(&frame);
                            }
                            SessionStreamFrameKind::SnapshotBarrierAck => {
                                let _ = flow.complete_snapshot_barrier(&frame);
                            }
                            SessionStreamFrameKind::Input => {
                                let Some(ref lease) = active_lease else {
                                    let detail = if quiescence_pending {
                                        "quiescence_pending: input fenced until prior OS write completes"
                                    } else {
                                        "input rejected: QUIC stream does not hold active writer lease"
                                    };
                                    send_quic_error(&mut send, &flow, detail.to_string()).await;
                                    continue;
                                };
                                let now_t = Instant::now();
                                let payload = if frame.flags & INPUT_FRAME_FLAG_MIGRATION_REPLAY != 0
                                {
                                    if live_input_received {
                                        send_quic_error(
                                            &mut send,
                                            &flow,
                                            "migration_replay_after_live_input".into(),
                                        )
                                        .await;
                                        let close = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Close,
                                            flow.account_epoch(),
                                            flow.stream_id(),
                                            flow.output_generation(),
                                            b"migration_input_offset_gap".to_vec(),
                                        );
                                        let _ = write_session_frame_quic(&mut send, &close).await;
                                        break;
                                    }
                                    let (slice_start, slice_bytes) =
                                        match decode_migration_replay_input_payload(&frame.payload)
                                        {
                                            Ok(pair) => pair,
                                            Err(err_detail) => {
                                                send_quic_error(&mut send, &flow, err_detail).await;
                                                let close = SessionStreamFrame::new(
                                                    SessionStreamFrameKind::Close,
                                                    flow.account_epoch(),
                                                    flow.stream_id(),
                                                    flow.output_generation(),
                                                    b"migration_replay_invalid".to_vec(),
                                                );
                                                let _ = write_session_frame_quic(&mut send, &close)
                                                    .await;
                                                break;
                                            }
                                        };
                                    match validate_and_trim_migration_replay_slice(
                                        slice_start,
                                        slice_bytes,
                                        &mut expected_replay_offset,
                                    ) {
                                        Ok(unwritten) => {
                                            if unwritten.is_empty() {
                                                continue;
                                            }
                                            unwritten
                                        }
                                        Err(gap_err) => {
                                            send_quic_error(&mut send, &flow, gap_err).await;
                                            let close = SessionStreamFrame::new(
                                                SessionStreamFrameKind::Close,
                                                flow.account_epoch(),
                                                flow.stream_id(),
                                                flow.output_generation(),
                                                b"migration_input_offset_gap".to_vec(),
                                            );
                                            let _ =
                                                write_session_frame_quic(&mut send, &close).await;
                                            break;
                                        }
                                    }
                                } else {
                                    live_input_received = true;
                                    expected_replay_offset = expected_replay_offset
                                        .saturating_add(frame.payload.len() as u64);
                                    frame.payload
                                };
                                match input_queue.enqueue(payload.clone(), now_t) {
                                    Ok(()) => {
                                        if !quiescence_pending && !input_queue.has_in_flight() {
                                            let _ = dispatch_next_pending_input(
                                                &mut ipc_wr,
                                                &mut input_queue,
                                                lease,
                                                session_key,
                                                None,
                                            )
                                            .await;
                                        }
                                    }
                                    Err(PendingInputEnqueueError::OversizedPayload {
                                        detail,
                                        ..
                                    }) => {
                                        // Fatal: single payload exceeds hard per-session/broker cap.
                                        send_quic_error(&mut send, &flow, detail).await;
                                        let close = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Close,
                                            flow.account_epoch(),
                                            flow.stream_id(),
                                            flow.output_generation(),
                                            b"input_backpressure_exceeded".to_vec(),
                                        );
                                        let _ = write_session_frame_quic(&mut send, &close).await;
                                        break;
                                    }
                                    Err(PendingInputEnqueueError::BrokerMemoryExhausted { .. }) => {
                                        // NEVER discard or fatally close after 5s on temporary
                                        // shared-memory broker exhaustion while an old migrated
                                        // stream or peer holds broker capacity (`Board A F1`, `R6-A1`)!
                                        // Keep the bounded chunk parked with `quic_in_rx` paused
                                        // (genuine transport backpressure) and retry on `InputAck`
                                        // and the 25ms timer until capacity frees!
                                        stalled_input = Some(StalledInputChunk {
                                            payload,
                                            recv_at: now_t,
                                            deadline: None,
                                            stalled_from_broker_pressure: true,
                                        });
                                    }
                                    Err(PendingInputEnqueueError::QueueFull { .. }) => {
                                        // Non-broker local queue fullness parks with bounded backpressure
                                        // wait deadline (`INPUT_BACKPRESSURE_MAX_WAIT`).
                                        stalled_input = Some(StalledInputChunk {
                                            payload,
                                            recv_at: now_t,
                                            deadline: Some(
                                                tokio::time::Instant::now()
                                                    + INPUT_BACKPRESSURE_MAX_WAIT,
                                            ),
                                            stalled_from_broker_pressure: false,
                                        });
                                    }
                                }
                            }
                            SessionStreamFrameKind::Control => {
                                if let Ok(ctrl) =
                                    serde_json::from_slice::<SessionStreamControl>(&frame.payload)
                                {
                                    match ctrl {
                                        SessionStreamControl::Resize {
                                            cols,
                                            rows,
                                            resize_seq,
                                            ..
                                        } => {
                                            if let Some(ref lease) = active_lease {
                                                let _ = send_ipc_control(
                                                    &mut ipc_wr,
                                                    session_key,
                                                    &principal_id,
                                                    SessionControlIntent::Resize {
                                                        writer_gen: lease.writer_gen,
                                                        binding_gen: lease.binding_gen,
                                                        binding_id: lease.binding_id,
                                                        resize_seq,
                                                        cols,
                                                        rows,
                                                    },
                                                    false,
                                                )
                                                .await;
                                            }
                                        }
                                        SessionStreamControl::Signal { sig } => {
                                            if active_lease.is_some()
                                                && let Some(parsed) = parse_process_signal(&sig)
                                            {
                                                let _ = send_ipc_control(
                                                    &mut ipc_wr,
                                                    session_key,
                                                    &principal_id,
                                                    SessionControlIntent::Signal { sig: parsed },
                                                    false,
                                                )
                                                .await;
                                            }
                                        }
                                        SessionStreamControl::NotifyPolicy {
                                            min_duration_secs,
                                            on_nonzero_exit,
                                            disabled,
                                        } => {
                                            if active_lease.is_some() {
                                                let _ = send_ipc_notify_policy(
                                                    &mut ipc_wr,
                                                    min_duration_secs,
                                                    on_nonzero_exit,
                                                    disabled,
                                                )
                                                .await;
                                            }
                                        }
                                        SessionStreamControl::Detach => {
                                            if owns_writer_lease
                                                && let Some(lease) = active_lease.take()
                                            {
                                                if let Some(ref hub) = primary_hub {
                                                    hub.session_stream.clear_remote_writer_lease(
                                                        hello.session_id,
                                                        entry.host_incarnation,
                                                        &principal_id,
                                                    );
                                                }
                                                let _ = send_ipc_control(
                                                    &mut ipc_wr,
                                                    session_key,
                                                    &principal_id,
                                                    SessionControlIntent::Detach {
                                                        writer_gen: lease.writer_gen,
                                                        binding_gen: lease.binding_gen,
                                                        binding_id: lease.binding_id,
                                                    },
                                                    false,
                                                )
                                                .await;
                                                owns_writer_lease = false;
                                            }
                                            break;
                                        }
                                        SessionStreamControl::Ping { seq } => {
                                            if let Ok(pong_payload) = serde_json::to_vec(
                                                &SessionStreamControl::Pong { seq },
                                            ) {
                                                let pong = SessionStreamFrame::new(
                                                    SessionStreamFrameKind::Control,
                                                    flow.account_epoch(),
                                                    flow.stream_id(),
                                                    flow.output_generation(),
                                                    pong_payload,
                                                );
                                                let _ =
                                                    write_session_frame_quic(&mut send, &pong).await;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            SessionStreamFrameKind::Close => break,
                            _ => {}
                        }
                    }
                }
            }
        }

        // Cleanly send writer `Disconnect` on QUIC writer stream teardown, OR cancel any
        // pending `QuiescencePending` promotion owned by this stream so closing during
        // delayed promotion NEVER leaves an orphan writer binding (`Board A F13`)!
        if owns_writer_lease && let Some(lease) = active_lease.take() {
            let _ = send_ipc_control(
                &mut ipc_wr,
                session_key,
                &principal_id,
                SessionControlIntent::Disconnect {
                    writer_gen: lease.writer_gen,
                    binding_gen: lease.binding_gen,
                    binding_id: lease.binding_id,
                },
                false,
            )
            .await;
        } else if quiescence_pending
            && let Some((wg, bg)) = pending_quiescence_target.take()
        {
            let _ = send_ipc_quiesce_cancel(
                &mut ipc_wr,
                wg,
                bg,
                pending_promotion_binding_id,
                None,
            )
            .await;
        }
        let _ = send.finish();
    }

    /// Production owner of `SESSION_QUIC_UDP_PORT` (`19094`) + `SESSION_QUIC_CLIENT_PORT` (`19095`)
    /// on an `OverlayRuntime`'s [`ServiceUdpDemux`], per-peer [`DemuxQuicSessionEndpoint`]
    /// lifecycle, live carrier migration execution, and outbound peer dialing (`Board A F6`).
    pub struct SessionTransportRuntime {
        demux: Arc<ServiceUdpDemux>,
        carrier_hub: Arc<SessionCarrierHub>,
        dialer: Arc<OverlaySessionDialer>,
        cancel: CancellationToken,
        is_primary_org: bool,
    }

    impl SessionTransportRuntime {
        pub fn start_for_overlay(
            peer_view_rx: watch::Receiver<OverlayView>,
            is_primary_org: bool,
        ) -> Result<Self, String> {
            Self::start_for_overlay_with_tenant(
                peer_view_rx,
                ObjectId::from_bytes([0; 12]),
                is_primary_org,
            )
        }

        /// Create a [`ServiceUdpDemux`], register [`SESSION_QUIC_UDP_PORT`] (`19094`) and
        /// [`SESSION_QUIC_CLIENT_PORT`] (`19095`), wire accepted QUIC streams to real
        /// session `Open`/`Control`/`Stream` RPCs, wire live carrier migration execution,
        /// and publish the primary authenticated peer dialer.
        pub fn start_for_overlay_with_tenant(
            mut peer_view_rx: watch::Receiver<OverlayView>,
            tenant_id: ObjectId,
            is_primary_org: bool,
        ) -> Result<Self, String> {
            let max_conns = crate::ssh_persist::resource_broker()
                .envelope()
                .max_transport_conns_node;
            let demux = ServiceUdpDemux::new(max_conns);
            let mut ingress_rx = demux
                .register_service(SESSION_QUIC_UDP_PORT, 256)
                .map_err(|e| format!("register SESSION_QUIC_UDP_PORT failed: {e}"))?;
            let mut registered_pool_rxs = Vec::with_capacity(SESSION_QUIC_CLIENT_PORT_POOL.len());
            for &port in &SESSION_QUIC_CLIENT_PORT_POOL {
                match demux.register_service(port, 256) {
                    Ok(rx) => registered_pool_rxs.push(rx),
                    Err(e) => {
                        demux.unregister_service(SESSION_QUIC_UDP_PORT);
                        for &p in &SESSION_QUIC_CLIENT_PORT_POOL {
                            demux.unregister_service(p);
                        }
                        return Err(format!("register session QUIC client port {port} failed: {e}"));
                    }
                }
            }

            let carrier_hub = SessionCarrierHub::new(SessionCarrierKind::DirectUdp);
            let router = Arc::new(Mutex::new(ClientIngressRouter::default()));
            let outbound_peers: Arc<AsyncMutex<HashMap<ObjectId, Arc<ManagedPeerConnection>>>> =
                Arc::new(AsyncMutex::new(HashMap::new()));
            let draining_peers: Arc<AsyncMutex<Vec<Arc<ManagedPeerConnection>>>> =
                Arc::new(AsyncMutex::new(Vec::new()));
            let dialer = Arc::new(OverlaySessionDialer {
                demux: Arc::clone(&demux),
                tenant_id,
                carrier_hub: Arc::clone(&carrier_hub),
                router: Arc::clone(&router),
                outbound_peers: Arc::clone(&outbound_peers),
                draining_peers: Arc::clone(&draining_peers),
                peer_dial_locks: Mutex::new(HashMap::new()),
                next_dial_token: AtomicU64::new(1),
            });

            if is_primary_org {
                set_primary_carrier_hub(Some(Arc::clone(&carrier_hub)));
                set_primary_dialer(Some(Arc::clone(&dialer)));
            }

            let cancel = CancellationToken::new();

            // Merge ingress across all 8 bounded client reply ports (`19095..=19102`) (`R4-A2`).
            let (merged_client_tx, mut merged_client_rx) =
                mpsc::channel::<DemuxIngressDatagram>(512);
            for mut rx in registered_pool_rxs {
                let fwd_tx = merged_client_tx.clone();
                let fwd_cancel = cancel.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = fwd_cancel.cancelled() => break,
                            maybe_dg = rx.recv() => {
                                let Some(dg) = maybe_dg else { break; };
                                if fwd_tx.send(dg).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            drop(merged_client_tx);

            // 1. Live overlay carrier observation loop feeding the sole migration owner.
            let sup_hub = Arc::clone(&carrier_hub);
            let sup_cancel = cancel.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = sup_cancel.cancelled() => break,
                        changed = peer_view_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            let view = peer_view_rx.borrow().clone();
                            sup_hub.evaluate_overlay_view(&view);
                        }
                        _ = tick.tick() => {
                            let view = peer_view_rx.borrow().clone();
                            sup_hub.evaluate_overlay_view(&view);
                        }
                    }
                }
            });

            // 2. Outbound client reply router (`SESSION_QUIC_CLIENT_PORT` + `SESSION_QUIC_MIGRATION_CLIENT_PORT`)
            //    + make-before-break carrier migration retirement task (`Board A F6`, `N3`).
            let cli_router = Arc::clone(&router);
            let cli_peers = Arc::clone(&outbound_peers);
            let cli_draining = Arc::clone(&draining_peers);
            let mut cli_mig_rx = carrier_hub.subscribe_migrations();
            let cli_cancel = cancel.clone();
            tokio::spawn(async move {
                let route_client_dgram = |cli_router: &Arc<Mutex<ClientIngressRouter>>,
                                          dgram: DemuxIngressDatagram| {
                    let peer_key = (
                        dgram.binding.peer_agent_id,
                        dgram.binding.overlay_peer_epoch,
                        dgram.binding.local_service_port,
                    );
                    if dgram.payload.starts_with(MAGIC_CERT_REPLY)
                        && dgram.payload.len() > MAGIC_CERT_REPLY.len()
                    {
                        if let Ok(fp) =
                            std::str::from_utf8(&dgram.payload[MAGIC_CERT_REPLY.len()..])
                        {
                            let fp_str = fp.trim().to_string();
                            let waiters = {
                                let mut r = cli_router
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                r.cert_waiters.remove(&peer_key).unwrap_or_default()
                            };
                            for w in waiters {
                                let _ = w.send(fp_str.clone());
                            }
                        }
                        return;
                    }
                    let sink = {
                        let r = cli_router.lock().unwrap_or_else(|e| e.into_inner());
                        r.quic_sinks.get(&peer_key).map(|(_, tx)| tx.clone())
                    };
                    if let Some(tx) = sink {
                        let _ = tx.try_send(dgram);
                    }
                };
                loop {
                    tokio::select! {
                        _ = cli_cancel.cancelled() => {
                            let mut pool = cli_peers.lock().await;
                            for (_, old) in pool.drain() {
                                old.force_close(b"overlay_runtime_shutdown");
                            }
                            let mut draining = cli_draining.lock().await;
                            for old in draining.drain(..) {
                                old.force_close(b"overlay_runtime_shutdown");
                            }
                            break;
                        }
                        changed = cli_mig_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            let applied = cli_mig_rx.borrow().clone();
                            // Make-before-break retirement (`Board A F6`): NEVER blindly close
                            // outbound connections that still have live streams! Move active
                            // superseded connections into `draining_peers` so they stay alive
                            // until every live stream migrates/drains (`active_streams == 0`).
                            let mut pool = cli_peers.lock().await;
                            let stale_keys: Vec<ObjectId> = pool
                                .iter()
                                .filter(|(_, p)| p.migration_gen < applied.migration_gen)
                                .map(|(&k, _)| k)
                                .collect();
                            let mut draining = cli_draining.lock().await;
                            for k in stale_keys {
                                if let Some(old) = pool.remove(&k) {
                                    old.mark_retired_and_close_if_idle(b"carrier_migrated");
                                    if !old.closed.load(Ordering::Acquire) {
                                        draining.push(old);
                                    }
                                }
                            }
                            draining.retain(|p| {
                                p.close_if_retired_and_idle(b"carrier_migrated_drained");
                                !p.closed.load(Ordering::Acquire)
                            });
                        }
                        maybe_dgram = merged_client_rx.recv() => {
                            let Some(dgram) = maybe_dgram else {
                                break;
                            };
                            route_client_dgram(&cli_router, dgram);
                        }
                    }
                }
            });

            // 3. Production `SESSION_QUIC_UDP_PORT` server ingress dispatcher, real QUIC
            //    bidirectional RPC server carrying authenticated `PeerBinding` (`Board A N4`),
            //    and live carrier migration observer.
            let ing_hub = Arc::clone(&carrier_hub);
            let mut ing_mig_rx = carrier_hub.subscribe_migrations();
            let ing_cancel = cancel.clone();
            let local_tenant_for_server = tenant_id;
            tokio::spawn(async move {
                let mut peers: HashMap<(ObjectId, ObjectId, u64, u16), ActivePeerEndpoint> =
                    HashMap::new();
                let mut gc_tick = tokio::time::interval(Duration::from_secs(15));
                gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let local_pseudo = SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    SESSION_QUIC_UDP_PORT,
                ));

                loop {
                    tokio::select! {
                        _ = ing_cancel.cancelled() => {
                            for (_, p) in peers.drain() {
                                p.endpoint.close(0u32.into(), b"overlay_runtime_shutdown");
                            }
                            break;
                        }
                        changed = ing_mig_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            let applied = ing_mig_rx.borrow().clone();
                            tracing::debug!(
                                carrier = ?applied.active_carrier,
                                migration_gen = applied.migration_gen,
                                mtu = applied.effective_quic_mtu,
                                "session-transport: server ingress loop synchronized with migrated carrier plan"
                            );
                        }
                        _ = gc_tick.tick() => {
                            let now = Instant::now();
                            peers.retain(|_, p| {
                                let keep = now.saturating_duration_since(p.last_seen)
                                    < Duration::from_secs(120)
                                    && !p.ingress_tx.is_closed();
                                if !keep {
                                    p.endpoint.close(0u32.into(), b"peer_session_idle");
                                }
                                keep
                            });
                        }
                        maybe_dgram = ingress_rx.recv() => {
                            let Some(dgram) = maybe_dgram else {
                                for (_, p) in peers.drain() {
                                    p.endpoint.close(0u32.into(), b"demux_closed");
                                }
                                break;
                            };
                            let key = (
                                dgram.binding.tenant_id,
                                dgram.binding.peer_agent_id,
                                dgram.binding.overlay_peer_epoch,
                                dgram.remote_port,
                            );
                            let now = Instant::now();
                            if !peers.contains_key(&key) {
                                // Enforce `NodeResourceBroker::reserve_transport_conn` BEFORE endpoint creation!
                                if let Err(err) =
                                    crate::ssh_persist::resource_broker().reserve_transport_conn()
                                {
                                    tracing::warn!(
                                        %err,
                                        peer = %dgram.binding.peer_agent_id,
                                        "session-transport: rejected incoming QUIC peer over transport_conn cap"
                                    );
                                    continue;
                                }
                                let broker_guard = TransportConnBrokerGuard;
                                let (peer_in_tx, peer_in_rx) = mpsc::channel(128);
                                let plan = ing_hub.current_transport_plan();
                                let peer_pseudo = SocketAddr::V4(SocketAddrV4::new(
                                    Ipv4Addr::LOCALHOST,
                                    dgram.remote_port.max(1),
                                ));
                                match DemuxQuicSessionEndpoint::build_server_over_demux(
                                    local_pseudo,
                                    peer_pseudo,
                                    dgram.reply_tx.clone(),
                                    peer_in_rx,
                                    &plan,
                                ) {
                                    Ok((endpoint, cert_fp, pump)) => {
                                        let ep_accept = endpoint.clone();
                                        let accept_cancel = ing_cancel.clone();
                                        let accept_hub = Arc::clone(&ing_hub);
                                        let bound_peer_tenant = dgram.binding.tenant_id;
                                        let bound_peer_agent = dgram.binding.peer_agent_id;
                                        let bound_local_tenant = local_tenant_for_server;
                                        tokio::spawn(async move {
                                            loop {
                                                tokio::select! {
                                                    _ = accept_cancel.cancelled() => break,
                                                    incoming = ep_accept.accept() => {
                                                        let Some(inc) = incoming else {
                                                            break;
                                                        };
                                                        let hub_c = Arc::clone(&accept_hub);
                                                        let conn_cancel = accept_cancel.clone();
                                                        tokio::spawn(async move {
                                                            let Ok(conn) = inc.await else {
                                                                return;
                                                            };
                                                            loop {
                                                                tokio::select! {
                                                                    _ = conn_cancel.cancelled() => break,
                                                                    bi = conn.accept_bi() => {
                                                                        match bi {
                                                                            Ok((send, recv)) => {
                                                                                let hub_s = Arc::clone(&hub_c);
                                                                                let conn_s = conn.clone();
                                                                                tokio::spawn(async move {
                                                                                    handle_accepted_quic_bidi_stream(
                                                                                        send,
                                                                                        recv,
                                                                                        conn_s,
                                                                                        hub_s,
                                                                                        bound_local_tenant,
                                                                                        bound_peer_tenant,
                                                                                        bound_peer_agent,
                                                                                    )
                                                                                    .await;
                                                                                });
                                                                            }
                                                                            Err(_) => break,
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        });
                                                    }
                                                }
                                            }
                                        });
                                        peers.insert(
                                            key,
                                            ActivePeerEndpoint {
                                                ingress_tx: peer_in_tx,
                                                endpoint,
                                                cert_fp,
                                                _pump: pump,
                                                _broker_guard: broker_guard,
                                                last_seen: now,
                                            },
                                        );
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            %e,
                                            peer = %dgram.binding.peer_agent_id,
                                            "session-transport: failed creating per-peer DemuxQuicSessionEndpoint"
                                        );
                                        continue;
                                    }
                                }
                            }
                            if let Some(peer_ep) = peers.get_mut(&key) {
                                peer_ep.last_seen = now;
                                if dgram.payload.starts_with(MAGIC_CERT_HELLO) {
                                    let mut reply = Vec::with_capacity(
                                        MAGIC_CERT_REPLY.len() + peer_ep.cert_fp.len(),
                                    );
                                    reply.extend_from_slice(MAGIC_CERT_REPLY);
                                    reply.extend_from_slice(peer_ep.cert_fp.as_bytes());
                                    let _ = dgram.reply_tx.try_send(Bytes::from(reply));
                                } else {
                                    let _ = peer_ep.ingress_tx.try_send(dgram);
                                }
                            }
                        }
                    }
                }
            });

            tracing::info!(
                server_port = SESSION_QUIC_UDP_PORT,
                client_port = SESSION_QUIC_CLIENT_PORT,
                max_conns,
                is_primary_org,
                "session-transport: registered overlay QUIC session RPC transport + live carrier migration"
            );

            Ok(Self {
                demux,
                carrier_hub,
                dialer,
                cancel,
                is_primary_org,
            })
        }

        pub fn demux(&self) -> Arc<ServiceUdpDemux> {
            Arc::clone(&self.demux)
        }

        pub fn carrier_hub(&self) -> Arc<SessionCarrierHub> {
            Arc::clone(&self.carrier_hub)
        }

        pub fn dialer(&self) -> Arc<OverlaySessionDialer> {
            Arc::clone(&self.dialer)
        }
    }

    impl Drop for SessionTransportRuntime {
        fn drop(&mut self) {
            self.cancel.cancel();
            self.demux.unregister_service(SESSION_QUIC_UDP_PORT);
            for &port in &SESSION_QUIC_CLIENT_PORT_POOL {
                self.demux.unregister_service(port);
            }
            if self.is_primary_org {
                set_primary_carrier_hub(None);
                set_primary_dialer(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_core::localapi::PeerInfo;

    #[test]
    fn carrier_hub_observes_real_input_dispatched_acks_and_applies_live_migration() {
        let hub = SessionCarrierHub::new(SessionCarrierKind::TurnUdp);
        assert_eq!(hub.active_carrier(), SessionCarrierKind::TurnUdp);
        let mut mig_rx = hub.subscribe_migrations();
        assert_eq!(mig_rx.borrow().migrations_applied, 0);

        // InputDispatched arms work clock via observe_stream_signal; AppBackpressure pauses stall clock.
        hub.observe_stream_signal(CarrierStreamSignal::InputDispatched {
            session_id: uuid::Uuid::new_v4(),
            bytes: 16,
        });
        hub.observe_stream_signal(CarrierStreamSignal::AppBackpressure {
            session_id: uuid::Uuid::new_v4(),
            credits_zero: true,
            quiescence_pending: false,
        });
        let view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.2".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![serde_json::from_value::<PeerInfo>(serde_json::json!({
                "node_id": "peer-1",
                "name": "peer-1",
                "org": "primary",
                "overlay_ip": "100.64.0.3",
                "online": true,
                "connection": "direct",
                "rtt_ms": 12,
                "last_seen_ms": 1
            }))
            .unwrap()],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        assert_eq!(
            hub.evaluate_overlay_view(&view),
            SupervisorAction::PausedByAppBackpressure
        );

        // Release backpressure + deliver OS-confirmed InputAck -> upgrade to DirectUdp AND apply!
        hub.observe_stream_signal(CarrierStreamSignal::AppBackpressure {
            session_id: uuid::Uuid::new_v4(),
            credits_zero: false,
            quiescence_pending: false,
        });
        hub.observe_stream_signal(CarrierStreamSignal::InputAcked {
            session_id: uuid::Uuid::new_v4(),
            written_offset: 16,
            rtt_ms: 14.0,
        });
        let _ = hub.evaluate_overlay_view(&view);
        let action = hub.evaluate_overlay_view(&view);
        assert!(
            matches!(
                action,
                SupervisorAction::Migrate {
                    from: SessionCarrierKind::TurnUdp,
                    to: SessionCarrierKind::DirectUdp,
                    ..
                }
            ),
            "expected hysteresis upgrade to DirectUdp after 3 healthy observations, got {action:?}"
        );
        assert_eq!(hub.active_carrier(), SessionCarrierKind::DirectUdp);
        assert_eq!(hub.migration_gen(), 1);
        assert!(mig_rx.has_changed().unwrap_or(false));
        let applied = mig_rx.borrow_and_update().clone();
        assert_eq!(applied.active_carrier, SessionCarrierKind::DirectUdp);
        assert_eq!(applied.migration_gen, 1);
        assert_eq!(applied.migrations_applied, 1);
    }

    #[tokio::test]
    async fn unreachable_remote_agent_fails_closed_with_502_remote_target_unreachable() {
        let (status, body) = remote_session_open(
            "65f000000000000000000099",
            serde_json::json!({ "agent_id": "65f000000000000000000099" }),
            RemoteSessionGrantProof::default(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            body.get("code").and_then(|v| v.as_str()),
            Some("remote_target_unreachable")
        );

        let (ctrl_status, ctrl_body) = remote_session_control(
            "65f000000000000000000099",
            serde_json::json!({ "agent_id": "65f000000000000000000099", "action": "query_status" }),
            RemoteSessionGrantProof::default(),
        )
        .await;
        assert_eq!(ctrl_status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            ctrl_body.get("code").and_then(|v| v.as_str()),
            Some("remote_target_unreachable")
        );
    }

    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    #[tokio::test]
    async fn session_transport_runtime_executes_real_quic_rpc_over_service_udp_demux() {
        use std::net::Ipv4Addr;
        use meshharbor_id::ObjectId;
        use tunnel_core::overlay::service_udp_demux::SESSION_QUIC_UDP_PORT;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tenant = ObjectId::new();
        let node_a = ObjectId::new();
        let node_b = ObjectId::new();
        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());

        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start node A SessionTransportRuntime");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start node B SessionTransportRuntime");

        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        assert!(demux_a.registered_ports().contains(&SESSION_QUIC_UDP_PORT));
        assert!(demux_a.registered_ports().contains(&SESSION_QUIC_CLIENT_PORT));

        // Wire authenticated peers in both demuxers.
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));

        // Bidirectional virtual WireGuard datagram pump between demux_a and demux_b.
        let da_pump = Arc::clone(&demux_a);
        let db_pump = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da_pump.next_verified_outbound().await {
                let _ = db_pump.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da_pump2 = Arc::clone(&demux_a);
        let db_pump2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db_pump2.next_verified_outbound().await {
                let _ = da_pump2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        // Execute concurrent cold QUIC bidirectional Control RPCs from Node A -> Node B
        // over ServiceUdpDemux (`Board A N3` singleflight serialization + `Board A N4` authz context)!
        let dialer = rt_a.dialer();
        let b_hex = node_b.to_hex();
        let (r1, r2) = tokio::join!(
            dialer.rpc_control(
                &b_hex,
                serde_json::json!({
                    "agent_id": b_hex,
                    "session_id": uuid::Uuid::new_v4(),
                    "host_incarnation": uuid::Uuid::new_v4(),
                    "action": "query_status",
                }),
                RemoteSessionGrantProof::default(),
            ),
            dialer.rpc_control(
                &b_hex,
                serde_json::json!({
                    "agent_id": b_hex,
                    "session_id": uuid::Uuid::new_v4(),
                    "host_incarnation": uuid::Uuid::new_v4(),
                    "action": "query_status",
                }),
                RemoteSessionGrantProof::default(),
            ),
        );
        assert_ne!(
            r1.0,
            StatusCode::BAD_GATEWAY,
            "first concurrent cold QUIC RPC must reach Node B; got {} {}",
            r1.0,
            r1.1
        );
        assert_ne!(
            r2.0,
            StatusCode::BAD_GATEWAY,
            "second concurrent cold QUIC RPC must share singleflight connection; got {} {}",
            r2.0,
            r2.1
        );

        // Unregistered/unknown peer C must STILL fail closed with 502 remote_target_unreachable!
        let unknown_peer = ObjectId::new();
        let (unreach_status, unreach_body) = rt_a
            .dialer()
            .rpc_control(
                &unknown_peer.to_hex(),
                serde_json::json!({ "action": "query_status" }),
                RemoteSessionGrantProof::default(),
            )
            .await;
        assert_eq!(unreach_status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            unreach_body.get("code").and_then(|v| v.as_str()),
            Some("remote_target_unreachable")
        );

        pump_ab.abort();
        pump_ba.abort();
        drop(rt_a);
        drop(rt_b);
        assert!(!demux_a.registered_ports().contains(&SESSION_QUIC_UDP_PORT));
        for &port in &SESSION_QUIC_CLIENT_PORT_POOL {
            assert!(!demux_a.registered_ports().contains(&port));
        }
    }

    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    #[test]
    fn migration_preserves_unconfirmed_input_monotonic_generation_ports_and_viewer_reservations() {
        use std::collections::HashSet;
        use tunnel_core::localapi::session_stream::{
            ClientFenceAction, ClientStreamFence, SessionStreamFrameKind, SnapshotBarrierPayload,
        };

        // 1. Board A F6 + R5-A1: Unconfirmed queued input admission enforces 2 MiB cap BEFORE
        //    advancing `next_offset`, encodes bounded `<= 32 KiB` binary replay frames, and
        //    validates strict offset continuity on target!
        let mut buf = overlay_wired::UnconfirmedInputBuffer::new();
        buf.reset_for_new_writer(100);
        assert_eq!(buf.record(b"echo hello ".to_vec()), Ok(100)); // [100..111)
        assert_eq!(buf.record(b"world\n".to_vec()), Ok(111)); // [111..117)
        // Host OS-wrote only first 5 bytes ("echo ") before slow PTY write paused!
        buf.advance_confirmed(105);
        let carried = buf.snapshot_unconfirmed();
        assert_eq!(carried.len(), 2);
        assert_eq!(carried[0].start_offset, 105);
        assert_eq!(carried[0].bytes, b"hello ");
        assert_eq!(carried[1].start_offset, 111);
        assert_eq!(carried[1].bytes, b"world\n");

        // During quiescence barrier on replacement stream, 3 more bytes ("hel") commit (offset 108).
        let replay_frames =
            overlay_wired::build_migration_replay_frames(&carried, 7, uuid::Uuid::new_v4(), 1);
        assert!(!replay_frames.is_empty());
        let mut expected_off = 108u64;
        let mut replayed_bytes = Vec::new();
        for rf in &replay_frames {
            assert_eq!(rf.kind, SessionStreamFrameKind::Input);
            let (so, raw) =
                overlay_wired::decode_migration_replay_input_payload(&rf.payload).unwrap();
            let part = overlay_wired::validate_and_trim_migration_replay_slice(
                so,
                raw,
                &mut expected_off,
            )
            .unwrap();
            replayed_bytes.extend_from_slice(&part);
        }
        assert_eq!(
            replayed_bytes, b"lo world\n",
            "every unconfirmed byte >= confirmed_input_offset must replay intact with zero loss or duplicate prefix"
        );
        assert_eq!(expected_off, 117);

        // 2. R4-A1: Replacement flow controller preserves monotonic output_generation (> 3) & barrier_seq!
        let sid = uuid::Uuid::new_v4();
        let mut client_fence = ClientStreamFence::new(7, sid);
        let mut pre_mig_flow = overlay_wired::build_resumed_flow_controller(7, sid, 65_536, 1, 0);
        // Advance pre-migration stream through two snapshot barriers -> output_generation == 3, barrier_seq == 2!
        let mk_snap = |off: u64| SnapshotBarrierPayload {
            barrier_seq: 0,
            at_offset: off,
            resize_seq: 1,
            cols: 80,
            rows: 24,
            degraded: false,
            state_b64: String::new(),
            parser_carry_b64: String::new(),
        };
        let b1 = pre_mig_flow.begin_snapshot_barrier(mk_snap(10)).unwrap();
        let ack1 = match client_fence.accept_frame(b1).unwrap() {
            ClientFenceAction::InstallSnapshotBarrier { ack_frame, .. } => ack_frame,
            other => panic!("unexpected {other:?}"),
        };
        assert!(pre_mig_flow.complete_snapshot_barrier(&ack1).unwrap());
        let b2 = pre_mig_flow.begin_snapshot_barrier(mk_snap(20)).unwrap();
        assert_eq!(b2.output_generation, 3);
        let ack2 = match client_fence.accept_frame(b2).unwrap() {
            ClientFenceAction::InstallSnapshotBarrier { ack_frame, .. } => ack_frame,
            other => panic!("unexpected {other:?}"),
        };
        assert!(pre_mig_flow.complete_snapshot_barrier(&ack2).unwrap());
        assert_eq!(client_fence.min_output_generation(), 3);

        // Replacement stream resumes from `(last_output_generation = 3, last_barrier_seq = 2)`:
        let mut post_mig_flow = overlay_wired::build_resumed_flow_controller(
            7,
            sid,
            65_536,
            pre_mig_flow.output_generation(),
            pre_mig_flow.next_barrier_seq() - 1,
        );
        let b3 = post_mig_flow.begin_snapshot_barrier(mk_snap(30)).unwrap();
        assert_eq!(
            b3.output_generation, 4,
            "replacement snapshot MUST strictly exceed pre-migration output_generation 3"
        );
        match client_fence.accept_frame(b3).unwrap() {
            ClientFenceAction::InstallSnapshotBarrier {
                output_generation,
                snapshot,
                ack_frame,
            } => {
                assert_eq!(output_generation, 4);
                assert_eq!(snapshot.barrier_seq, 3);
                assert!(post_mig_flow.complete_snapshot_barrier(&ack_frame).unwrap());
            }
            other => panic!("viewer must accept replacement snapshot, got {other:?}"),
        }

        // 3. R4-A2: Occupied port pool (`19095..=19102`) NEVER overwrites any live/draining port!
        let mut occupied = HashSet::new();
        for mig_gen in 0..SESSION_QUIC_CLIENT_PORT_POOL.len() as u64 {
            let p = overlay_wired::select_unused_client_port(&occupied, mig_gen)
                .expect("unused pool port must be selected while pool has capacity");
            assert!(
                occupied.insert(p),
                "selected port {p} must not collide with any active/draining port"
            );
        }
        assert_eq!(
            overlay_wired::select_unused_client_port(&occupied, 99),
            None,
            "when all 8 pool ports are active/draining, migration MUST defer instead of overwriting a live sink"
        );

        // 4. R4-A3: Old-stream cleanup leaves replacement viewer reservation intact!
        let broker = crate::ssh_persist::resource_broker();
        let sess_id = uuid::Uuid::new_v4();
        broker.admit_session(sess_id, 64 * 1024, 64 * 1024).unwrap();
        let old_guard = overlay_wired::ViewerBrokerGuard::admit(sess_id, 4_096).unwrap();
        let new_guard = overlay_wired::ViewerBrokerGuard::admit(sess_id, 4_096).unwrap();
        assert_ne!(
            old_guard.viewer_instance_id(),
            new_guard.viewer_instance_id(),
            "replacement stream must allocate a distinct viewer_instance_id"
        );
        let before_drop = broker.usage_snapshot();
        assert!(before_drop.total_viewers >= 2);
        drop(old_guard);
        let after_old_drop = broker.usage_snapshot();
        assert_eq!(
            after_old_drop.total_viewers,
            before_drop.total_viewers - 1,
            "old-stream teardown must release ONLY its own reservation, leaving replacement intact"
        );
        assert!(after_old_drop.transport_buf_bytes >= 4_096);
        drop(new_guard);
        broker.release_session(sess_id);
    }

    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    #[test]
    fn migration_input_retention_backpressure_1500k_binary_replay_continuity_and_retry_scheduling()
    {
        use tunnel_core::localapi::session_stream::SessionStreamFrameKind;

        // 1. Retention full applies backpressure WITHOUT advancing `next_offset` (`Board A F6`)!
        let mut buf = overlay_wired::UnconfirmedInputBuffer::new();
        buf.reset_for_new_writer(1_000);
        let two_mib = 2 * 1024 * 1024;
        assert_eq!(buf.record(vec![b'A'; two_mib]), Ok(1_000));
        assert_eq!(buf.total_bytes(), two_mib);
        assert_eq!(buf.next_offset(), 1_000 + two_mib as u64);

        // Attempting to admit 1 more byte when at 2 MiB cap MUST return Err(()) and leave
        // `next_offset` and `total_bytes` completely unchanged!
        assert_eq!(buf.record(b"X".to_vec()), Err(()));
        assert_eq!(
            buf.next_offset(),
            1_000 + two_mib as u64,
            "rejected admission MUST NOT advance next_offset"
        );
        assert_eq!(buf.total_bytes(), two_mib);

        // Once InputAck trims 64 bytes, admission succeeds again at exact next_offset!
        buf.advance_confirmed(1_064);
        assert_eq!(buf.total_bytes(), two_mib - 64);
        assert_eq!(buf.record(b"X".to_vec()), Ok(1_000 + two_mib as u64));
        assert_eq!(buf.next_offset(), 1_000 + two_mib as u64 + 1);

        // 2. 1.5 MiB retained input migrates via bounded binary frames (`<= 32 KiB`), NEVER
        //    exceeding the 4 MiB QUIC RPC frame limit (`R5-A1`), with tiny JSON Stream header!
        let mut large_buf = overlay_wired::UnconfirmedInputBuffer::new();
        large_buf.reset_for_new_writer(500);
        let payload_1_5_mib: Vec<u8> = (0..(1536 * 1024)).map(|i| (i % 251) as u8).collect();
        for chunk in payload_1_5_mib.chunks(64 * 1024) {
            assert!(large_buf.record(chunk.to_vec()).is_ok());
        }
        assert_eq!(large_buf.total_bytes(), payload_1_5_mib.len());

        let hdr = SessionQuicRpcRequest::Stream {
            hello_wire: vec![0u8; 128],
            grant_id: "g-mig".into(),
            grant_sig_b64: "sig".into(),
            grant_nonce: "nonce".into(),
            resume_lease: None,
            is_migration: false,
            last_output_generation: 3,
            last_barrier_seq: 2,
        };
        let hdr_json = serde_json::to_vec(&hdr).unwrap();
        assert!(
            hdr_json.len() < 16 * 1024,
            "JSON Stream header must stay tiny without decimal Vec<u8> pending_input bloat; len={}",
            hdr_json.len()
        );

        let sid = uuid::Uuid::new_v4();
        let replay_frames = overlay_wired::build_migration_replay_frames(
            &large_buf.snapshot_unconfirmed(),
            1,
            sid,
            3,
        );
        assert_eq!(
            replay_frames.len(),
            48,
            "1.5 MiB coalesced into 32 KiB binary replay frames should be exactly 48 frames"
        );
        let mut expected_off = 500u64;
        let mut reassembled = Vec::with_capacity(payload_1_5_mib.len());
        for frame in &replay_frames {
            assert_eq!(frame.kind, SessionStreamFrameKind::Input);
            let encoded = frame.encode().unwrap();
            assert!(
                encoded.len() <= 32 * 1024 + 64,
                "each binary replay frame must stay <= 32 KiB + header, got {}",
                encoded.len()
            );
            assert!(
                encoded.len() < 4 * 1024 * 1024,
                "frame must stay far below 4 MiB QUIC RPC limit"
            );
            let (so, raw) =
                overlay_wired::decode_migration_replay_input_payload(&frame.payload).unwrap();
            let part = overlay_wired::validate_and_trim_migration_replay_slice(
                so,
                raw,
                &mut expected_off,
            )
            .unwrap();
            reassembled.extend_from_slice(&part);
        }
        assert_eq!(
            reassembled, payload_1_5_mib,
            "all 1.5 MiB retained bytes must reconstruct bit-for-bit across bounded binary replay"
        );
        assert_eq!(expected_off, 500 + payload_1_5_mib.len() as u64);

        // 3. Strict offset continuity rejects unexpected forward gaps with explicit error (`Board A F6`)!
        let mut target_off = 500u64;
        let gap_err = overlay_wired::validate_and_trim_migration_replay_slice(
            510,
            b"skipped-10-bytes",
            &mut target_off,
        )
        .unwrap_err();
        assert!(
            gap_err.contains("migration_input_offset_gap"),
            "gap must fail explicitly; got {gap_err}"
        );
        assert_eq!(target_off, 500);

        // 4. Failed migration dial / header write explicitly reschedules retry with backoff (`R5-A1`)!
        let mut retry = overlay_wired::MigrationRetryState::default();
        let t0 = tokio::time::Instant::now();
        retry.on_attempt_failed(2, "QUIC peer connect timed out".into(), t0);
        assert_eq!(retry.pending_target_gen, Some(2));
        assert_eq!(retry.failed_attempts, 1);
        assert!(retry.next_retry_at.is_some_and(|dl| dl > t0));
        assert_eq!(
            retry.last_error.as_deref(),
            Some("QUIC peer connect timed out")
        );
        retry.on_attempt_failed(2, "write migration stream header failed".into(), t0);
        assert_eq!(retry.failed_attempts, 2);
        retry.on_attempt_succeeded();
        assert_eq!(retry.pending_target_gen, None);
        assert_eq!(retry.failed_attempts, 0);
        assert!(retry.next_retry_at.is_none());
    }

    #[cfg(all(unix, feature = "ssh-server", any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn quic_stream_ipc_eof_without_authoritative_exit_emits_explicit_error_not_session_exited()
    {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL, RemoteSessionGrant,
            sign_remote_session_grant_proof,
        };
        use meshharbor_id::ObjectId;
        use ring::signature::KeyPair as _;
        use std::net::Ipv4Addr;
        use tunnel_core::localapi::session_stream::{
            SessionStreamError, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamRole,
        };
        use tunnel_core::session_carrier::SessionStreamClass;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let tenant = ObjectId::new();
        let node_a = ObjectId::new();
        let node_b = ObjectId::new();

        // Ensure primary_hub is initialized for target QUIC stream authz (`Board A N4`).
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };
        let prev_tenant = primary.session_stream.local_tenant_id();
        primary.session_stream.set_local_tenant_id(Some(tenant.to_hex()));
        primary.session_stream.set_remote_ssh_enabled(true);
        primary
            .session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: node_a,
                ssh_allowed: true,
            });

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_str =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref())
                .unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        primary
            .session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-quic-f9".into(),
                tenant_id: tenant,
                principal_id: "user-quic-f9".into(),
                public_key: pub_str,
                expires_at_ms: now_ms + 120_000,
                resume_allowed: true,
                one_command: false,
            });

        let sock_path = tmp.path().join("mock-quic-f9.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid_uuid = uuid::Uuid::new_v4();
        let sid = meshharbor_node_core::pty_resume::SessionId(*sid_uuid.as_bytes());
        let inc = uuid::Uuid::new_v4();
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: tenant.to_hex(),
            agent_id: node_b.to_hex(),
            principal: "user-quic-f9".into(),
            grant_id: Some("g-quic-f9".into()),
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        let host_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                    ipc_min: 1,
                    ipc_max: 2,
                    build: "test".into(),
                    descriptor_json: serde_json::to_vec(&desc).unwrap(),
                    seal: [0u8; 32],
                    state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                    s2c_head: 0,
                    c2s_next: 0,
                    attached: false,
                    child_pid: None,
                    exit_status: None,
                    persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                    scope_unit: None,
                    job_name: None,
                    host_incarnation: Some(inc),
                    host_pid: Some(std::process::id()),
                },
            );
            hello.write_to(&mut sock).await.unwrap();
            let _ = meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock)
                .await
                .unwrap();
            let _ = meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock)
                .await
                .unwrap();
            let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                outcome: meshharbor_node_core::session::ControlOutcome::ObserverAttached {
                    output_generation: 1,
                    head_offset: 0,
                },
                snapshot: None,
                host_incarnation: inc,
                confirmed_input_offset: 0,
                active_binding_id: None,
            };
            meshharbor_node_core::pty_resume::frame::write_raw_frame(
                &mut sock,
                crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                &serde_json::to_vec(&resp).unwrap(),
            )
            .await
            .unwrap();
            let out_ev = crate::ssh_pty_host::SessionHostEventPush::OutputChunk {
                start_offset: 0,
                bytes: b"quic-pre-eof".to_vec(),
                output_generation: 1,
            };
            meshharbor_node_core::pty_resume::frame::write_raw_frame(
                &mut sock,
                crate::ssh_pty_host::IPC_SESSION_EVENT_PUSH,
                &serde_json::to_vec(&out_ev).unwrap(),
            )
            .await
            .unwrap();
            // Drop IPC socket abruptly WITHOUT sending `Exited` (`Board A F9`)!
            drop(sock);
        });

        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start B");
        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let peer_lease = rt_a.dialer().get_or_dial_peer(&node_b.to_hex()).await.unwrap();
        let io = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap();
        let (mut send, mut recv) = io.into_parts();
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Observer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            uuid::Uuid::new_v4(),
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let proof = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-quic-f9",
            node_a,
            tenant,
            "stream",
            "nonce-quic-f9",
        )
        .unwrap();
        let hdr = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame.encode().unwrap(),
            grant_id: proof.grant_id,
            grant_sig_b64: proof.grant_sig_b64,
            grant_nonce: proof.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(&mut send, &serde_json::to_vec(&hdr).unwrap())
            .await
            .unwrap();

        let mut saw_eof_error = false;
        let mut saw_close_reason = None;
        while let Ok(Ok(Some(raw))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv),
        )
        .await
        {
            let frame = SessionStreamFrame::decode(&raw).unwrap();
            match frame.kind {
                SessionStreamFrameKind::Error => {
                    let err: SessionStreamError = serde_json::from_slice(&frame.payload).unwrap();
                    if let SessionStreamError::InvalidPayload { detail } = err
                        && detail == IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL
                    {
                        saw_eof_error = true;
                    }
                }
                SessionStreamFrameKind::Close => {
                    saw_close_reason = Some(String::from_utf8_lossy(&frame.payload).into_owned());
                    break;
                }
                _ => {}
            }
        }
        assert!(
            saw_eof_error,
            "QUIC stream IPC EOF without prior Exited MUST emit explicit Error({IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL})"
        );
        assert_eq!(
            saw_close_reason.as_deref(),
            Some("incomplete_final_output_delivery"),
            "QUIC stream IPC EOF without Exited MUST NEVER emit clean session_exited"
        );

        pump_ab.abort();
        pump_ba.abort();
        drop(peer_lease);
        drop(rt_a);
        drop(rt_b);
        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);
        primary.session_stream.revoke_remote_session_grant("g-quic-f9");
        primary.session_stream.set_local_tenant_id(prev_tenant);
        let _ = host_task.await;
    }

    #[cfg(all(unix, feature = "ssh-server", any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn binary_replay_waits_for_temporary_shared_broker_memory_pressure_on_empty_queue() {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, PendingInputEnqueueError, PendingInputQueue, RemoteSessionGrant,
            sign_remote_session_grant_proof,
        };
        use meshharbor_id::ObjectId;
        use ring::signature::KeyPair as _;
        use std::net::Ipv4Addr;
        use std::sync::Mutex as StdMutex;
        use tunnel_core::localapi::session_stream::{
            SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello, SessionStreamRole,
        };
        use tunnel_core::session_carrier::SessionStreamClass;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let tenant = ObjectId::new();
        let node_a = ObjectId::new();
        let node_b = ObjectId::new();

        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };
        let prev_tenant = primary.session_stream.local_tenant_id();
        primary.session_stream.set_local_tenant_id(Some(tenant.to_hex()));
        primary.session_stream.set_remote_ssh_enabled(true);
        primary
            .session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: node_a,
                ssh_allowed: true,
            });

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_str =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref())
                .unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        primary
            .session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-r6-a1".into(),
                tenant_id: tenant,
                principal_id: "user-r6-a1".into(),
                public_key: pub_str,
                expires_at_ms: now_ms + 120_000,
                resume_allowed: true,
                one_command: false,
            });

        let sock_path = tmp.path().join("mock-host-r6-a1.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid_uuid = uuid::Uuid::new_v4();
        let sid = meshharbor_node_core::pty_resume::SessionId(*sid_uuid.as_bytes());
        let inc = uuid::Uuid::new_v4();
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: tenant.to_hex(),
            agent_id: node_b.to_hex(),
            principal: "user-r6-a1".into(),
            grant_id: Some("g-r6-a1".into()),
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };

        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        // Verify oversize single chunk still produces `PendingInputEnqueueError::OversizedPayload`.
        {
            let mut q = PendingInputQueue::new(sid_uuid, 0);
            let too_big = vec![b'Z'; broker.envelope().max_input_queue_bytes_per_session + 1];
            assert!(matches!(
                q.enqueue(too_big, std::time::Instant::now()),
                Err(PendingInputEnqueueError::OversizedPayload { .. })
            ));
        }

        // Simulate old migrated stream holding almost the ENTIRE session input-memory ceiling!
        let max_sess_input = broker.envelope().max_input_queue_bytes_per_session as u64;
        let held_by_old_stream = max_sess_input.saturating_sub(4_096);
        broker
            .reserve_input_queue(sid_uuid, held_by_old_stream)
            .expect("reserve simulated old stream input ceiling");

        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        let received_bytes: Arc<StdMutex<Vec<u8>>> = Arc::new(StdMutex::new(Vec::new()));
        let recv_srv = Arc::clone(&received_bytes);
        let host_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                    ipc_min: 1,
                    ipc_max: 2,
                    build: "test".into(),
                    descriptor_json: serde_json::to_vec(&desc).unwrap(),
                    seal: [0u8; 32],
                    state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                    s2c_head: 0,
                    c2s_next: 0,
                    attached: false,
                    child_pid: None,
                    exit_status: None,
                    persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                    scope_unit: None,
                    job_name: None,
                    host_incarnation: Some(inc),
                    host_pid: Some(std::process::id()),
                },
            );
            hello.write_to(&mut sock).await.unwrap();
            let lease = meshharbor_node_core::session::WriterLease {
                writer_id: uuid::Uuid::new_v4(),
                writer_gen: 1,
                binding_gen: 1,
                binding_id: uuid::Uuid::new_v4(),
                principal_id: "user-r6-a1".into(),
                device_label: Some("quic".into()),
                input_stream_id: uuid::Uuid::new_v4(),
                capability_token: meshharbor_node_core::session::OpaqueRevocableToken::new("tok"),
            };
            let mut written_offset = 0u64;
            while let Ok(Some((tag, body))) =
                meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock).await
            {
                match tag {
                    crate::ssh_pty_host::IPC_SESSION_SUBSCRIBE_EVENTS => {}
                    crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ => {
                        let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                            outcome: meshharbor_node_core::session::ControlOutcome::Granted {
                                lease: lease.clone(),
                            },
                            snapshot: None,
                            host_incarnation: inc,
                            confirmed_input_offset: written_offset,
                            active_binding_id: Some(lease.binding_id),
                        };
                        let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                            &mut sock,
                            crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                            &serde_json::to_vec(&resp).unwrap(),
                        )
                        .await;
                    }
                    crate::ssh_pty_host::IPC_SESSION_INPUT_REQ => {
                        let frame: meshharbor_node_core::session::InputFrame =
                            serde_json::from_slice(&body).unwrap();
                        recv_srv.lock().unwrap().extend_from_slice(&frame.bytes);
                        written_offset = written_offset.saturating_add(frame.bytes.len() as u64);
                        let ack = crate::ssh_pty_host::SessionInputIpcResponse::Ack {
                            ack: meshharbor_node_core::session::InputAck {
                                input_stream_id: frame.input_stream_id,
                                written_offset,
                            },
                            pty_commit_ms: 0.5,
                        };
                        let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                            &mut sock,
                            crate::ssh_pty_host::IPC_SESSION_INPUT_ACK,
                            &serde_json::to_vec(&ack).unwrap(),
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        });

        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start B");
        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let peer_lease = rt_a.dialer().get_or_dial_peer(&node_b.to_hex()).await.unwrap();
        let io = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap();
        let (mut send, mut recv) = io.into_parts();
        let stream_id = uuid::Uuid::new_v4();
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id,
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let proof = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-r6-a1",
            node_a,
            tenant,
            "stream",
            "nonce-r6-a1",
        )
        .unwrap();
        let hdr = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame.encode().unwrap(),
            grant_id: proof.grant_id,
            grant_sig_b64: proof.grant_sig_b64,
            grant_nonce: proof.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(&mut send, &serde_json::to_vec(&hdr).unwrap())
            .await
            .unwrap();

        // Wait for Ready + LeaseGrant before sending the 32-KiB binary replay frame!
        let mut got_lease = false;
        while !got_lease {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut recv),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::Control {
                got_lease = true;
            }
        }

        // Send 32-KiB binary replay frame on an EMPTY replacement queue while the simulated
        // old stream still holds almost the entire session input-memory ceiling!
        let expected_payload: Vec<u8> = (0..(32 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let replay_frames = overlay_wired::build_migration_replay_frames(
            &[QuicPendingInputSlice {
                start_offset: 0,
                bytes: expected_payload.clone(),
            }],
            1,
            stream_id,
            1,
        );
        assert_eq!(replay_frames.len(), 1);
        overlay_wired::write_quic_len_frame(&mut send, &replay_frames[0].encode().unwrap())
            .await
            .unwrap();

        // Simulated old stream holds broker capacity PAST the 5-second non-broker backpressure
        // deadline (`5_300 ms > INPUT_BACKPRESSURE_MAX_WAIT = 5s`) before releasing (`Board A R6-A1`)!
        let release_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(5_300)).await;
            crate::ssh_persist::resource_broker().release_input_queue(sid_uuid, held_by_old_stream);
        });

        // Replacement stream MUST NOT emit Error or Close even after >5s of shared broker
        // exhaustion — it must stay parked under genuine backpressure, admit the 32-KiB replay
        // chunk once capacity frees, and return InputAck(32768) with zero loss!
        let mut acked_offset = 0u64;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(9);
        while tokio::time::Instant::now() < deadline && acked_offset < expected_payload.len() as u64
        {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(8),
                overlay_wired::read_quic_len_frame(&mut recv),
            )
            .await
            .expect("timed out waiting for InputAck after old stream released memory past 5s")
            .unwrap()
            .expect("replacement stream closed unexpectedly under >5s temporary broker exhaustion");
            let frame = SessionStreamFrame::decode(&raw).unwrap();
            match frame.kind {
                SessionStreamFrameKind::InputAck => {
                    let (off, _, _) = frame.decode_input_ack().unwrap();
                    acked_offset = acked_offset.max(off);
                }
                SessionStreamFrameKind::Error => {
                    panic!(
                        "temporary broker exhaustion MUST NOT emit Error: {}",
                        String::from_utf8_lossy(&frame.payload)
                    );
                }
                SessionStreamFrameKind::Close => {
                    panic!(
                        "temporary broker exhaustion MUST NOT close stream: {}",
                        String::from_utf8_lossy(&frame.payload)
                    );
                }
                _ => {}
            }
        }
        let _ = release_task.await;
        assert_eq!(acked_offset, expected_payload.len() as u64);
        assert_eq!(
            *received_bytes.lock().unwrap(),
            expected_payload,
            "all 32 KiB replayed bytes must arrive intact with zero loss"
        );

        let _ = send.finish();
        pump_ab.abort();
        pump_ba.abort();
        drop(peer_lease);
        drop(rt_a);
        drop(rt_b);
        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);
        primary.session_stream.revoke_remote_session_grant("g-r6-a1");
        primary.session_stream.set_local_tenant_id(prev_tenant);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), host_task).await;
    }

    #[cfg(all(unix, feature = "ssh-server", any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn remote_session_preserves_tenant_and_grant_and_revocation_closes_quic_stream_and_host() {
        use crate::ssh_persist::handoff::LocalCallerAuth;
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, RemoteSessionGrant, sign_remote_session_grant_proof,
        };
        use crate::ssh_pty_host::{HOST_IPC_MAX_V2, HostBootstrapMeta};
        use meshharbor_id::ObjectId;
        use meshharbor_node_core::pty_resume::ipc::{HostState, IpcFrame, SpawnSpec};
        use meshharbor_node_core::pty_resume::{
            DEFAULT_RING_BYTES, RunAsDescriptor, SessionId, SessionMode, now_unix_ms,
        };
        use ring::signature::KeyPair as _;
        use std::net::Ipv4Addr;
        use tunnel_core::localapi::session_stream::{
            SessionStreamError, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamRole,
        };
        use tunnel_core::session_carrier::SessionStreamClass;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let tenant = ObjectId::new();
        let node_a = ObjectId::new();
        let node_b = ObjectId::new();

        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };
        let prev_tenant = primary.session_stream.local_tenant_id();
        primary.session_stream.set_local_tenant_id(Some(tenant.to_hex()));
        primary.session_stream.set_remote_ssh_enabled(true);
        primary
            .session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: node_a,
                ssh_allowed: true,
            });

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_str =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref())
                .unwrap();
        let now_ms = now_unix_ms();
        primary
            .session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-r6-a2-revoke".into(),
                tenant_id: tenant,
                principal_id: "user-r6-a2".into(),
                public_key: pub_str,
                expires_at_ms: now_ms + 120_000,
                resume_allowed: true,
                one_command: false,
            });

        // 1. Build remote session descriptor using the production open builder and assert real
        //    `org_id == tenant.to_hex()` and `grant_id == Some("g-r6-a2-revoke")` (`Board A R6-A2`)!
        let sid = SessionId::generate();
        let sid_uuid = uuid::Uuid::from_bytes(sid.0);
        let open_proof = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-r6-a2-revoke",
            node_a,
            tenant,
            "open",
            "nonce-open-r6a2",
        )
        .unwrap();
        let remote_open_ctx = RemoteQuicCallerContext {
            local_tenant_id: tenant,
            peer_tenant_id: tenant,
            peer_agent_id: node_a,
            action: "open".into(),
            grant_id: open_proof.grant_id.clone(),
            grant_sig_b64: open_proof.grant_sig_b64.clone(),
            grant_nonce: open_proof.grant_nonce.clone(),
        };
        let caller = LocalCallerAuth {
            principal_id: "user-r6-a2".into(),
            account_epoch: primary.session_stream.account_epoch(),
        };
        let desc = crate::local_http_api::build_session_descriptor_for_open(
            sid,
            node_b.to_hex(),
            &caller,
            Some(&remote_open_ctx),
            RunAsDescriptor::Daemon,
            now_ms,
        );
        assert_eq!(
            desc.org_id,
            tenant.to_hex(),
            "remote-opened descriptor MUST preserve real tenant org_id (NEVER \"local\")"
        );
        assert_eq!(
            desc.grant_id.as_deref(),
            Some("g-r6-a2-revoke"),
            "remote-opened descriptor MUST preserve real grant_id (NEVER None)"
        );

        // 2. Spawn a REAL live `ssh_pty_host` process/task with that exact descriptor!
        crate::ssh_persist::init_state_dir(tmp.path()).unwrap();
        let sessions_dir = crate::ssh_persist::sessions_dir_for(&crate::ssh_persist::state_dir());
        std::fs::create_dir_all(&sessions_dir).unwrap();
        let sock_path = sessions_dir.join(format!("{}.sock", sid.to_hex()));
        let endpoint = sock_path.to_string_lossy().into_owned();
        let desc_json = serde_json::to_vec(&desc).unwrap();
        let host_incarnation = uuid::Uuid::new_v4();
        let meta = HostBootstrapMeta {
            endpoint: endpoint.clone(),
            descriptor_json: desc_json.clone(),
            seal: [0u8; 32],
            scope_unit: None,
            job_name: None,
            allowed_uid: Some(unsafe { libc::geteuid() }),
            allowed_sid: None,
            resume_secret: Some([0x42u8; 32]),
            sessions_dir: Some(sessions_dir),
            v2_ttl: None,
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: Some(host_incarnation),
            windows_staging_fallback: None,
            record_opt_out: true,
            recording_dir: None,
            local_recording_blob_budget_bytes: 0,
            recording_session_cap_bytes: None,
        };
        let host_task = tokio::spawn(async move {
            let _ = crate::ssh_pty_host::run_host_for_test(meta).await;
        });
        let mut ipc_stream = loop {
            if let Ok(s) = tokio::net::UnixStream::connect(&sock_path).await {
                break s;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        };
        let hello_ipc = match IpcFrame::read_from(&mut ipc_stream).await.unwrap() {
            Some(IpcFrame::HostHello(h)) => h,
            other => panic!("expected HostHello, got {other:?}"),
        };
        assert_eq!(hello_ipc.state, HostState::AwaitingSpawn);
        let spec = SpawnSpec {
            mode: SessionMode::Pty,
            command: Some("/bin/sh -c 'sleep 30'".into()),
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            run_as: RunAsDescriptor::Daemon,
            env: Vec::new(),
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        IpcFrame::Spawn(spec).write_to(&mut ipc_stream).await.unwrap();
        let child_pid = match IpcFrame::read_from(&mut ipc_stream).await.unwrap() {
            Some(IpcFrame::Spawned(s)) => Some(s.child_pid),
            other => panic!("expected Spawned, got {other:?}"),
        };
        drop(ipc_stream);

        let actual_inc = hello_ipc.host_incarnation.unwrap_or(host_incarnation);
        let session_meta = crate::ssh_persist::catalog_ops::build_session_metadata(
            &desc,
            &hello_ipc.persist,
            false,
            DEFAULT_RING_BYTES as u32,
            &crate::ssh_persist::SpawnV2Options::default(),
            None,
        );
        crate::ssh_persist::register_test_session_entry(crate::ssh_persist::SessionEntry {
            sid,
            host_incarnation: actual_inc,
            endpoint,
            descriptor: desc.clone(),
            descriptor_json: desc_json,
            seal: [0u8; 32],
            persist: hello_ipc.persist.clone(),
            persistence_caps: crate::ssh_persist::fallback_persistence_caps(&hello_ipc.persist),
            host_supports_resize_px: true,
            host_supports_v2: hello_ipc.ipc_max >= HOST_IPC_MAX_V2,
            scope_unit: None,
            job_name: None,
            child_pid,
            attached: false,
            attach_gen: 0,
            last_detached_ms: now_ms,
            revoking: false,
            failed_revoke: false,
            meta: session_meta,
        });

        // 3. Establish an active remote QUIC Writer stream to that live session!
        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start B");
        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let peer_lease = rt_a.dialer().get_or_dial_peer(&node_b.to_hex()).await.unwrap();
        let io = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap();
        let (mut send, mut recv) = io.into_parts();
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: actual_inc,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            uuid::Uuid::new_v4(),
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let stream_proof = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-r6-a2-revoke",
            node_a,
            tenant,
            "stream",
            "nonce-stream-r6a2",
        )
        .unwrap();
        let hdr = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame.encode().unwrap(),
            grant_id: stream_proof.grant_id,
            grant_sig_b64: stream_proof.grant_sig_b64,
            grant_nonce: stream_proof.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(&mut send, &serde_json::to_vec(&hdr).unwrap())
            .await
            .unwrap();

        let mut got_lease = false;
        while !got_lease {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut recv),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::Control {
                got_lease = true;
            }
        }

        // 4. Fire admin tenant-scoped principal revocation (`rc:ssh.revoke`) using BOTH
        //    `org_runtime_key = node_b.to_hex()` AND `tenant_id = tenant.to_hex()`!
        let (killed_persist, _) = crate::signaling::apply_ssh_revoke_for_org(
            &node_b.to_hex(),
            &tenant.to_hex(),
            "principal",
            Some("user-r6-a2"),
            None,
            Some("admin_principal_revoked"),
        )
        .await;

        // 5. Verify BOTH:
        //    (a) Active remote QUIC stream IMMEDIATELY closes with `session_grant_revoked`!
        let mut saw_revoked_err = false;
        let mut saw_revoked_close = false;
        while let Ok(Ok(Some(raw))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv),
        )
        .await
        {
            let frame = SessionStreamFrame::decode(&raw).unwrap();
            match frame.kind {
                SessionStreamFrameKind::Error => {
                    if let Ok(SessionStreamError::InvalidPayload { detail }) =
                        serde_json::from_slice::<SessionStreamError>(&frame.payload)
                        && detail.contains("session_grant_revoked")
                    {
                        saw_revoked_err = true;
                    }
                }
                SessionStreamFrameKind::Close => {
                    let reason = String::from_utf8_lossy(&frame.payload);
                    if reason == "session_grant_revoked" {
                        saw_revoked_close = true;
                    }
                    break;
                }
                _ => {}
            }
        }
        assert!(
            saw_revoked_err,
            "active remote QUIC stream MUST receive explicit Error(session_grant_revoked) immediately on revocation"
        );
        assert!(
            saw_revoked_close,
            "active remote QUIC stream MUST close with session_grant_revoked immediately on revocation"
        );

        //    (b) Matching live host session is terminated & removed from registry!
        assert_eq!(
            killed_persist, 1,
            "principal revocation MUST terminate the matching remote-opened host session"
        );
        assert!(
            crate::ssh_persist::lookup_session_entry_by_uuid(sid_uuid).is_none(),
            "revoked remote host session must be removed from live registry"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(4), host_task)
                .await
                .is_ok(),
            "revoked ssh-pty-host must exit cleanly"
        );

        let _ = send.finish();
        pump_ab.abort();
        pump_ba.abort();
        drop(peer_lease);
        drop(rt_a);
        drop(rt_b);
        crate::ssh_persist::resource_broker().release_session(sid_uuid);
        primary.session_stream.set_local_tenant_id(prev_tenant);
    }

    #[cfg(all(unix, feature = "ssh-server", any(feature = "overlay-l3", feature = "overlay-netstack")))]
    #[tokio::test]
    async fn active_remote_quic_stream_migrates_after_short_grant_expiry_and_revocations_block_and_close()
    {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, RemoteSessionGrant, sign_remote_session_grant_proof,
        };
        use meshharbor_id::ObjectId;
        use std::net::Ipv4Addr;
        use std::sync::Mutex as StdMutex;
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamError, SessionStreamFrame, SessionStreamFrameKind,
            SessionStreamHello, SessionStreamRole,
        };
        use tunnel_core::session_carrier::SessionStreamClass;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let tenant = ObjectId::new();
        let node_a = ObjectId::new();
        let node_b = ObjectId::new();

        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_a.to_hex()));
        primary.session_stream.set_remote_ssh_enabled(true);
        primary
            .session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: node_a,
                ssh_allowed: true,
            });
        let epoch = primary.session_stream.account_epoch();

        // Mock live ssh-pty-host accepting multiple concurrent/migrated IPC connections cleanly.
        let sock_path = tmp.path().join("mock-host-r7-a3.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid_uuid = uuid::Uuid::new_v4();
        let sid = meshharbor_node_core::pty_resume::SessionId(*sid_uuid.as_bytes());
        let inc = uuid::Uuid::new_v4();
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: tenant.to_hex(),
            agent_id: node_b.to_hex(),
            principal: "user-r7-a3".into(),
            grant_id: None,
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        let received_bytes: Arc<StdMutex<Vec<u8>>> = Arc::new(StdMutex::new(Vec::new()));
        let recv_srv = Arc::clone(&received_bytes);
        let desc_srv = desc.clone();
        let host_task = tokio::spawn(async move {
            let shared_written_offset = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let next_binding_gen = Arc::new(std::sync::atomic::AtomicU64::new(1));
            let writer_id = uuid::Uuid::new_v4();
            let input_stream_id = uuid::Uuid::new_v4();
            while let Ok((mut sock, _)) = listener.accept().await {
                let desc_c = desc_srv.clone();
                let recv_c = Arc::clone(&recv_srv);
                let off_c = Arc::clone(&shared_written_offset);
                let bgen_c = Arc::clone(&next_binding_gen);
                tokio::spawn(async move {
                    let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                        meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                            ipc_min: 1,
                            ipc_max: 2,
                            build: "test".into(),
                            descriptor_json: serde_json::to_vec(&desc_c).unwrap(),
                            seal: [0u8; 32],
                            state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                            s2c_head: 0,
                            c2s_next: 0,
                            attached: false,
                            child_pid: None,
                            exit_status: None,
                            persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                            scope_unit: None,
                            job_name: None,
                            host_incarnation: Some(inc),
                            host_pid: Some(std::process::id()),
                        },
                    );
                    if hello.write_to(&mut sock).await.is_err() {
                        return;
                    }
                    let mut prepared_bid: Option<uuid::Uuid> = None;
                    while let Ok(Some((tag, body))) =
                        meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock).await
                    {
                        match tag {
                            crate::ssh_pty_host::IPC_SESSION_SUBSCRIBE_EVENTS => {}
                            crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ => {
                                let req: crate::ssh_pty_host::SessionControlIpcRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let cur_off =
                                    off_c.load(std::sync::atomic::Ordering::Acquire);
                                let (outcome, active_bid) = match req.request.intent {
                                    meshharbor_node_core::session::SessionControlIntent::PrepareReconnect {
                                        expected_writer_gen,
                                        ..
                                    } => {
                                        let bid = uuid::Uuid::new_v4();
                                        prepared_bid = Some(bid);
                                        (
                                            meshharbor_node_core::session::ControlOutcome::PreparedReconnect {
                                                writer_gen: expected_writer_gen,
                                                prepared_binding_id: bid,
                                                expires_at_unix_ms: u64::MAX,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    meshharbor_node_core::session::SessionControlIntent::CommitReconnect {
                                        expected_writer_gen,
                                        prepared_binding_id,
                                        ..
                                    } => {
                                        let bg = bgen_c
                                            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                                        let lease = meshharbor_node_core::session::WriterLease {
                                            writer_id,
                                            writer_gen: expected_writer_gen,
                                            binding_gen: bg,
                                            binding_id: prepared_bid.unwrap_or(prepared_binding_id),
                                            principal_id: "user-r7-a3".into(),
                                            device_label: Some("quic".into()),
                                            input_stream_id,
                                            capability_token:
                                                meshharbor_node_core::session::OpaqueRevocableToken::new(
                                                    "tok",
                                                ),
                                        };
                                        let bid = lease.binding_id;
                                        (
                                            meshharbor_node_core::session::ControlOutcome::Granted {
                                                lease,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    meshharbor_node_core::session::SessionControlIntent::Attach {
                                        ..
                                    } => {
                                        let bg = bgen_c
                                            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                                        let lease = meshharbor_node_core::session::WriterLease {
                                            writer_id,
                                            writer_gen: 1,
                                            binding_gen: bg,
                                            binding_id: uuid::Uuid::new_v4(),
                                            principal_id: "user-r7-a3".into(),
                                            device_label: Some("quic".into()),
                                            input_stream_id,
                                            capability_token:
                                                meshharbor_node_core::session::OpaqueRevocableToken::new(
                                                    "tok",
                                                ),
                                        };
                                        let bid = lease.binding_id;
                                        (
                                            meshharbor_node_core::session::ControlOutcome::Granted {
                                                lease,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    _ => (
                                        meshharbor_node_core::session::ControlOutcome::Ok,
                                        None,
                                    ),
                                };
                                let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                                    outcome,
                                    snapshot: None,
                                    host_incarnation: inc,
                                    confirmed_input_offset: cur_off,
                                    active_binding_id: active_bid,
                                };
                                let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                                    &mut sock,
                                    crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                                    &serde_json::to_vec(&resp).unwrap(),
                                )
                                .await;
                            }
                            crate::ssh_pty_host::IPC_SESSION_INPUT_REQ => {
                                let frame: meshharbor_node_core::session::InputFrame =
                                    serde_json::from_slice(&body).unwrap();
                                recv_c.lock().unwrap().extend_from_slice(&frame.bytes);
                                let next_off = off_c.fetch_add(
                                    frame.bytes.len() as u64,
                                    std::sync::atomic::Ordering::AcqRel,
                                ) + frame.bytes.len() as u64;
                                let ack = crate::ssh_pty_host::SessionInputIpcResponse::Ack {
                                    ack: meshharbor_node_core::session::InputAck {
                                        input_stream_id: frame.input_stream_id,
                                        written_offset: next_off,
                                    },
                                    pty_commit_ms: 0.4,
                                };
                                let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                                    &mut sock,
                                    crate::ssh_pty_host::IPC_SESSION_INPUT_ACK,
                                    &serde_json::to_vec(&ack).unwrap(),
                                )
                                .await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start B");
        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        // Helper to prepare+bind a short-lived server grant and open a live QUIC stream.
        let open_stream_with_short_grant =
            |grant_id: &'static str, ttl_ms: u64, stream_id: uuid::Uuid| {
                let primary_c = Arc::clone(&primary);
                let dialer = rt_a.dialer();
                async move {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let exp = now_ms + ttl_ms;
                    let (prep_id, pub_str) = primary_c
                        .session_stream
                        .prepare_outbound_session_grant(epoch, "user-r7-a3", now_ms)
                        .unwrap();
                    primary_c
                        .session_stream
                        .bind_prepared_outbound_session_grant(
                            epoch,
                            "user-r7-a3",
                            prep_id,
                            &node_b.to_hex(),
                            grant_id,
                            exp,
                            now_ms,
                        )
                        .unwrap();
                    primary_c
                        .session_stream
                        .register_remote_session_grant(RemoteSessionGrant {
                            grant_id: grant_id.into(),
                            tenant_id: tenant,
                            principal_id: "user-r7-a3".into(),
                            public_key: pub_str,
                            expires_at_ms: exp,
                            resume_allowed: true,
                            one_command: false,
                        });
                    let (initial_proof, owned_grant) = primary_c
                        .session_stream
                        .acquire_stream_outbound_grant_and_proof(
                            epoch,
                            "user-r7-a3",
                            &node_b.to_hex(),
                        )
                        .unwrap();
                    let peer_lease = dialer.get_or_dial_peer(&node_b.to_hex()).await.unwrap();
                    let io = SessionStreamClass::Input
                        .open_bi(peer_lease.conn())
                        .await
                        .unwrap();
                    let (mut send, mut recv) = io.into_parts();
                    let hello = SessionStreamHello {
                        agent_id: node_b.to_hex(),
                        session_id: sid_uuid,
                        host_incarnation: inc,
                        role: SessionStreamRole::Writer,
                        initial_credit_bytes: 65_536,
                        handoff_binding_id: None,
                    };
                    let hello_frame = SessionStreamFrame::new(
                        SessionStreamFrameKind::Hello,
                        epoch,
                        stream_id,
                        1,
                        serde_json::to_vec(&hello).unwrap(),
                    );
                    let hdr = SessionQuicRpcRequest::Stream {
                        hello_wire: hello_frame.encode().unwrap(),
                        grant_id: initial_proof.grant_id,
                        grant_sig_b64: initial_proof.grant_sig_b64,
                        grant_nonce: initial_proof.grant_nonce,
                        resume_lease: None,
                        is_migration: false,
                        last_output_generation: 1,
                        last_barrier_seq: 0,
                    };
                    overlay_wired::write_quic_len_frame(
                        &mut send,
                        &serde_json::to_vec(&hdr).unwrap(),
                    )
                    .await
                    .unwrap();
                    let mut lease_out: Option<QuicResumeLease> = None;
                    while lease_out.is_none() {
                        let raw = tokio::time::timeout(
                            std::time::Duration::from_secs(3),
                            overlay_wired::read_quic_len_frame(&mut recv),
                        )
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                        let f = SessionStreamFrame::decode(&raw).unwrap();
                        if f.kind == SessionStreamFrameKind::Control
                            && let Ok(SessionStreamControl::LeaseGrant {
                                writer_gen,
                                binding_gen,
                                binding_id,
                                ..
                            }) = serde_json::from_slice::<SessionStreamControl>(&f.payload)
                        {
                            lease_out = Some(QuicResumeLease {
                                writer_gen,
                                binding_gen,
                                binding_id,
                            });
                        }
                    }
                    (
                        peer_lease,
                        send,
                        recv,
                        hello_frame,
                        owned_grant,
                        lease_out.unwrap(),
                    )
                }
            };

        // 1. Establish stream with short-lived server grant (2.5s TTL, simulating 60s expiry).
        let stream_id_1 = uuid::Uuid::new_v4();
        let (peer_lease_1, mut send_1, recv_1, hello_frame_1, owned_grant_1, lease_1) =
            open_stream_with_short_grant("g-r7-a3-short", 2_500, stream_id_1).await;

        // Wait until the initial admission grant has EXPIRED on BOTH origin cache and target!
        tokio::time::sleep(std::time::Duration::from_millis(2_700)).await;

        // 2. Verify brand-new non-migration Open, Control, and Stream FAIL CLOSED (`403`)!
        assert_eq!(
            primary
                .session_stream
                .acquire_and_sign_remote_grant_proof(
                    epoch,
                    "user-r7-a3",
                    &node_b.to_hex(),
                    "open",
                    None,
                )
                .unwrap_err()
                .0,
            "remote_session_grant_required",
            "expired admission grant MUST NOT authorize fresh Open/Control/Stream from outbound cache"
        );
        // Even with a forged/re-signed proof against the expired grant, target QUIC Open, Control,
        // and fresh Stream MUST reject with 403 / Error!
        let expired_open_proof = sign_remote_session_grant_proof(
            &ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .unwrap()
                .as_ref(),
            "g-r7-a3-short",
            node_a,
            tenant,
            "open",
            "nonce-expired-open",
        )
        .unwrap();
        let (st_open, body_open) = rt_a
            .dialer()
            .rpc_open(
                &node_b.to_hex(),
                serde_json::json!({ "agent_id": node_b.to_hex(), "command": "echo nope" }),
                expired_open_proof.clone(),
            )
            .await;
        assert_eq!(st_open, StatusCode::FORBIDDEN, "{body_open}");
        let (st_ctrl, body_ctrl) = rt_a
            .dialer()
            .rpc_control(
                &node_b.to_hex(),
                serde_json::json!({
                    "agent_id": node_b.to_hex(),
                    "session_id": sid_uuid,
                    "host_incarnation": inc,
                    "action": "query_status",
                }),
                expired_open_proof,
            )
            .await;
        assert_eq!(st_ctrl, StatusCode::FORBIDDEN, "{body_ctrl}");

        // Fresh non-migration Stream (`is_migration: false`) MUST also fail closed after expiry!
        {
            let fresh_io = SessionStreamClass::Input
                .open_bi(peer_lease_1.conn())
                .await
                .unwrap();
            let (mut f_send, mut f_recv) = fresh_io.into_parts();
            let fresh_hello = SessionStreamFrame::new(
                SessionStreamFrameKind::Hello,
                epoch,
                uuid::Uuid::new_v4(),
                1,
                hello_frame_1.payload.clone(),
            );
            let bad_proof = owned_grant_1
                .sign_migration_proof(&primary.session_stream, fresh_hello.stream_id, sid_uuid)
                .unwrap();
            let fresh_hdr = SessionQuicRpcRequest::Stream {
                hello_wire: fresh_hello.encode().unwrap(),
                grant_id: bad_proof.grant_id,
                grant_sig_b64: bad_proof.grant_sig_b64,
                grant_nonce: bad_proof.grant_nonce,
                resume_lease: None,
                is_migration: false,
                last_output_generation: 1,
                last_barrier_seq: 0,
            };
            overlay_wired::write_quic_len_frame(
                &mut f_send,
                &serde_json::to_vec(&fresh_hdr).unwrap(),
            )
            .await
            .unwrap();
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut f_recv),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            assert_eq!(
                f.kind,
                SessionStreamFrameKind::Error,
                "brand-new non-migration Stream after grant expiry MUST fail closed"
            );
            let _ = f_send.finish();
        }

        // 3. Migrating the ALREADY-ACTIVE stream (`stream_id_1`) AFTER initial grant expiry SUCCEEDS!
        let mig_proof_1 = owned_grant_1
            .sign_migration_proof(&primary.session_stream, stream_id_1, sid_uuid)
            .expect("stream-owned grant must sign migration proof after admission cache expiry");
        let mig_io = SessionStreamClass::Input
            .open_bi(peer_lease_1.conn())
            .await
            .unwrap();
        let (mut send_mig, mut recv_mig) = mig_io.into_parts();
        let mig_hdr = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame_1.encode().unwrap(),
            grant_id: mig_proof_1.grant_id,
            grant_sig_b64: mig_proof_1.grant_sig_b64,
            grant_nonce: mig_proof_1.grant_nonce,
            resume_lease: Some(lease_1),
            is_migration: true,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(
            &mut send_mig,
            &serde_json::to_vec(&mig_hdr).unwrap(),
        )
        .await
        .unwrap();
        let mut saw_mig_ready = false;
        let mut saw_mig_lease = false;
        while !(saw_mig_ready && saw_mig_lease) {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut recv_mig),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            match f.kind {
                SessionStreamFrameKind::Ready => saw_mig_ready = true,
                SessionStreamFrameKind::Control => saw_mig_lease = true,
                SessionStreamFrameKind::Error => {
                    panic!(
                        "active stream migration past 60s grant expiry MUST succeed, got Error: {}",
                        String::from_utf8_lossy(&f.payload)
                    );
                }
                _ => {}
            }
        }
        // Close old stream S1 (make-before-break teardown) and verify S2 delivers input losslessly!
        let _ = send_1.finish();
        drop(recv_1);
        let input_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            epoch,
            stream_id_1,
            1,
            b"migrated-past-60s".to_vec(),
        );
        overlay_wired::write_quic_len_frame(&mut send_mig, &input_frame.encode().unwrap())
            .await
            .unwrap();
        let ack_raw = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv_mig),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let ack_f = SessionStreamFrame::decode(&ack_raw).unwrap();
        assert_eq!(ack_f.kind, SessionStreamFrameKind::InputAck);
        assert_eq!(*received_bytes.lock().unwrap(), b"migrated-past-60s");

        // 4. Revoking the grant (`revoke_remote_session_grant`) IMMEDIATELY closes the active
        //    migrated stream AND blocks any further migration!
        primary
            .session_stream
            .revoke_remote_session_grant("g-r7-a3-short");
        let mut saw_revoked_close = false;
        while let Ok(Ok(Some(raw))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv_mig),
        )
        .await
        {
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::Close
                && String::from_utf8_lossy(&f.payload) == "session_grant_revoked"
            {
                saw_revoked_close = true;
                break;
            }
        }
        assert!(
            saw_revoked_close,
            "revoke_remote_session_grant MUST immediately close the active migrated stream"
        );
        let blocked_mig_proof = owned_grant_1
            .sign_migration_proof(&primary.session_stream, stream_id_1, sid_uuid)
            .unwrap();
        {
            let blk_io = SessionStreamClass::Input
                .open_bi(peer_lease_1.conn())
                .await
                .unwrap();
            let (mut b_send, mut b_recv) = blk_io.into_parts();
            let blk_hdr = SessionQuicRpcRequest::Stream {
                hello_wire: hello_frame_1.encode().unwrap(),
                grant_id: blocked_mig_proof.grant_id,
                grant_sig_b64: blocked_mig_proof.grant_sig_b64,
                grant_nonce: blocked_mig_proof.grant_nonce,
                resume_lease: Some(lease_1),
                is_migration: true,
                last_output_generation: 1,
                last_barrier_seq: 0,
            };
            overlay_wired::write_quic_len_frame(&mut b_send, &serde_json::to_vec(&blk_hdr).unwrap())
                .await
                .unwrap();
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut b_recv),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            assert_eq!(f.kind, SessionStreamFrameKind::Error);
            if let Ok(SessionStreamError::InvalidPayload { detail }) =
                serde_json::from_slice::<SessionStreamError>(&f.payload)
            {
                assert!(detail.contains("session_grant_revoked"), "{detail}");
            } else {
                panic!("expected Error(session_grant_revoked)");
            }
            let _ = b_send.finish();
        }
        let _ = send_mig.finish();

        // 5. Principal revocation (`revoke_remote_session_grants_for_principal`) IMMEDIATELY
        //    closes active stream AND blocks migration!
        let stream_id_2 = uuid::Uuid::new_v4();
        let (peer_lease_2, mut send_2, mut recv_2, hello_frame_2, owned_grant_2, lease_2) =
            open_stream_with_short_grant("g-r7-a3-principal", 60_000, stream_id_2).await;
        primary
            .session_stream
            .revoke_remote_session_grants_for_principal(tenant, "user-r7-a3");
        let mut saw_principal_close = false;
        while let Ok(Ok(Some(raw))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv_2),
        )
        .await
        {
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::Close
                && String::from_utf8_lossy(&f.payload) == "session_grant_revoked"
            {
                saw_principal_close = true;
                break;
            }
        }
        assert!(
            saw_principal_close,
            "revoke_remote_session_grants_for_principal MUST immediately close active stream"
        );
        {
            let blk_io = SessionStreamClass::Input
                .open_bi(peer_lease_2.conn())
                .await
                .unwrap();
            let (mut b_send, mut b_recv) = blk_io.into_parts();
            let p_mig = owned_grant_2
                .sign_migration_proof(&primary.session_stream, stream_id_2, sid_uuid)
                .unwrap();
            let blk_hdr = SessionQuicRpcRequest::Stream {
                hello_wire: hello_frame_2.encode().unwrap(),
                grant_id: p_mig.grant_id,
                grant_sig_b64: p_mig.grant_sig_b64,
                grant_nonce: p_mig.grant_nonce,
                resume_lease: Some(lease_2),
                is_migration: true,
                last_output_generation: 1,
                last_barrier_seq: 0,
            };
            overlay_wired::write_quic_len_frame(&mut b_send, &serde_json::to_vec(&blk_hdr).unwrap())
                .await
                .unwrap();
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut b_recv),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            assert_eq!(
                f.kind,
                SessionStreamFrameKind::Error,
                "principal revocation MUST block stream migration"
            );
            let _ = b_send.finish();
        }
        let _ = send_2.finish();

        // 6. Tenant teardown (`clear_remote_session_grants_for_tenant`) IMMEDIATELY closes
        //    active stream AND blocks migration!
        let stream_id_3 = uuid::Uuid::new_v4();
        let (peer_lease_3, mut send_3, mut recv_3, hello_frame_3, owned_grant_3, lease_3) =
            open_stream_with_short_grant("g-r7-a3-tenant", 60_000, stream_id_3).await;
        primary
            .session_stream
            .clear_remote_session_grants_for_tenant(tenant);
        let mut saw_tenant_close = false;
        while let Ok(Ok(Some(raw))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv_3),
        )
        .await
        {
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::Close
                && String::from_utf8_lossy(&f.payload) == "session_grant_revoked"
            {
                saw_tenant_close = true;
                break;
            }
        }
        assert!(
            saw_tenant_close,
            "clear_remote_session_grants_for_tenant MUST immediately close active stream"
        );
        {
            let blk_io = SessionStreamClass::Input
                .open_bi(peer_lease_3.conn())
                .await
                .unwrap();
            let (mut b_send, mut b_recv) = blk_io.into_parts();
            let t_mig = owned_grant_3
                .sign_migration_proof(&primary.session_stream, stream_id_3, sid_uuid)
                .unwrap();
            let blk_hdr = SessionQuicRpcRequest::Stream {
                hello_wire: hello_frame_3.encode().unwrap(),
                grant_id: t_mig.grant_id,
                grant_sig_b64: t_mig.grant_sig_b64,
                grant_nonce: t_mig.grant_nonce,
                resume_lease: Some(lease_3),
                is_migration: true,
                last_output_generation: 1,
                last_barrier_seq: 0,
            };
            overlay_wired::write_quic_len_frame(&mut b_send, &serde_json::to_vec(&blk_hdr).unwrap())
                .await
                .unwrap();
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut b_recv),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            assert_eq!(
                f.kind,
                SessionStreamFrameKind::Error,
                "tenant teardown MUST block stream migration"
            );
            let _ = b_send.finish();
        }
        let _ = send_3.finish();

        pump_ab.abort();
        pump_ba.abort();
        host_task.abort();
        drop(peer_lease_1);
        drop(peer_lease_2);
        drop(peer_lease_3);
        drop(rt_a);
        drop(rt_b);
        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    fn spawn_custom_test_quic_server<F, Fut>(
        demux: Arc<tunnel_core::overlay::service_udp_demux::ServiceUdpDemux>,
        on_stream: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: Fn(
                tunnel_core::session_carrier::SessionQuicSendStream,
                tunnel_core::session_carrier::SessionQuicRecvStream,
            ) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        use bytes::Bytes;
        use std::collections::HashMap;
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        use tokio::sync::mpsc;
        use tunnel_core::overlay::service_udp_demux::{DemuxIngressDatagram, SESSION_QUIC_UDP_PORT};
        use tunnel_core::session_carrier::DemuxQuicSessionEndpoint;

        let on_stream = Arc::new(on_stream);
        let mut ingress_rx = demux
            .register_service(SESSION_QUIC_UDP_PORT, 256)
            .expect("register mock QUIC server port");
        tokio::spawn(async move {
            struct MockPeer {
                tx: mpsc::Sender<DemuxIngressDatagram>,
                cert_fp: String,
                _ep: tunnel_core::session_carrier::SessionQuicEndpoint,
                _pump: Box<dyn std::any::Any + Send>,
            }
            let mut peers: HashMap<(meshharbor_id::ObjectId, meshharbor_id::ObjectId, u64, u16), MockPeer> =
                HashMap::new();
            let local_pseudo = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                SESSION_QUIC_UDP_PORT,
            ));
            let plan = SessionCarrierHub::new(SessionCarrierKind::DirectUdp).current_transport_plan();
            while let Some(dgram) = ingress_rx.recv().await {
                let key = (
                    dgram.binding.tenant_id,
                    dgram.binding.peer_agent_id,
                    dgram.binding.overlay_peer_epoch,
                    dgram.remote_port,
                );
                if !peers.contains_key(&key) {
                    let (tx, rx) = mpsc::channel(128);
                    let peer_pseudo = SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::LOCALHOST,
                        dgram.remote_port.max(1),
                    ));
                    let (ep, cert_fp, pump) = DemuxQuicSessionEndpoint::build_server_over_demux(
                        local_pseudo,
                        peer_pseudo,
                        dgram.reply_tx.clone(),
                        rx,
                        &plan,
                    )
                    .expect("build mock QUIC server endpoint");
                    let ep_acc = ep.clone();
                    let handler = Arc::clone(&on_stream);
                    tokio::spawn(async move {
                        while let Some(inc) = ep_acc.accept().await {
                            let h = Arc::clone(&handler);
                            if let Ok(conn) = inc.await {
                                tokio::spawn(async move {
                                    while let Ok((s, r)) = conn.accept_bi().await {
                                        let h2 = Arc::clone(&h);
                                        tokio::spawn(async move {
                                            h2(s, r).await;
                                        });
                                    }
                                });
                            }
                        }
                    });
                    peers.insert(
                        key,
                        MockPeer {
                            tx,
                            cert_fp,
                            _ep: ep,
                            _pump: Box::new(pump),
                        },
                    );
                }
                if let Some(p) = peers.get(&key) {
                    if dgram.payload.starts_with(overlay_wired::MAGIC_CERT_HELLO) {
                        let mut reply = Vec::with_capacity(
                            overlay_wired::MAGIC_CERT_REPLY.len() + p.cert_fp.len(),
                        );
                        reply.extend_from_slice(overlay_wired::MAGIC_CERT_REPLY);
                        reply.extend_from_slice(p.cert_fp.as_bytes());
                        let _ = dgram.reply_tx.try_send(Bytes::from(reply));
                    } else {
                        let _ = p.tx.try_send(dgram);
                    }
                }
            }
        })
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn broker_stalled_stream_cleans_up_immediately_on_stream_close_over_shared_connection() {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, RemoteSessionGrant, sign_remote_session_grant_proof,
        };
        use ring::signature::KeyPair as _;
        use std::net::Ipv4Addr;
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamRole,
        };
        use tunnel_core::session_carrier::SessionStreamClass;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_b.to_hex()));
        primary.session_stream.set_remote_ssh_enabled(true);
        primary
            .session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: node_a,
                ssh_allowed: true,
            });

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_key =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref()).unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        primary
            .session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-r8-stalled-close".into(),
                tenant_id: tenant,
                principal_id: "user-r8-stall".into(),
                public_key: pub_key,
                expires_at_ms: now_ms + 60_000,
                resume_allowed: true,
                one_command: false,
            });

        let sock_path = tmp.path().join("r8-stalled-close.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid = meshharbor_node_core::pty_resume::SessionId::generate();
        let inc = uuid::Uuid::new_v4();
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: tenant.to_hex(),
            agent_id: node_b.to_hex(),
            grant_id: Some("g-r8-stalled-close".into()),
            principal: "user-r8-stall".into(),
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        let sid_uuid = uuid::Uuid::from_bytes(sid.0);
        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        let disconnect_count = Arc::new(AtomicUsize::new(0));
        let received_bytes: Arc<StdMutex<Vec<u8>>> = Arc::new(StdMutex::new(Vec::new()));
        let disc_srv = Arc::clone(&disconnect_count);
        let recv_srv = Arc::clone(&received_bytes);
        let desc_srv = desc.clone();
        let host_task = tokio::spawn(async move {
            let writer_id = uuid::Uuid::new_v4();
            let input_stream_id = uuid::Uuid::new_v4();
            while let Ok((mut sock, _)) = listener.accept().await {
                let desc_c = desc_srv.clone();
                let disc_c = Arc::clone(&disc_srv);
                let recv_c = Arc::clone(&recv_srv);
                tokio::spawn(async move {
                    let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                        meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                            ipc_min: 1,
                            ipc_max: 2,
                            build: "test".into(),
                            descriptor_json: serde_json::to_vec(&desc_c).unwrap(),
                            seal: [0u8; 32],
                            state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                            s2c_head: 0,
                            c2s_next: 0,
                            attached: false,
                            child_pid: None,
                            exit_status: None,
                            persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                            scope_unit: None,
                            job_name: None,
                            host_incarnation: Some(inc),
                            host_pid: Some(std::process::id()),
                        },
                    );
                    if hello.write_to(&mut sock).await.is_err() {
                        return;
                    }
                    while let Ok(Some((tag, body))) =
                        meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock).await
                    {
                        match tag {
                            crate::ssh_pty_host::IPC_SESSION_SUBSCRIBE_EVENTS => {}
                            crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ => {
                                let req: crate::ssh_pty_host::SessionControlIpcRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let (outcome, active_bid) = match req.request.intent {
                                    meshharbor_node_core::session::SessionControlIntent::Attach {
                                        ..
                                    } => {
                                        let lease = meshharbor_node_core::session::WriterLease {
                                            writer_id,
                                            writer_gen: 1,
                                            binding_gen: 1,
                                            binding_id: uuid::Uuid::new_v4(),
                                            principal_id: "user-r8-stall".into(),
                                            device_label: Some("quic".into()),
                                            input_stream_id,
                                            capability_token:
                                                meshharbor_node_core::session::OpaqueRevocableToken::new(
                                                    "tok",
                                                ),
                                        };
                                        let bid = lease.binding_id;
                                        (
                                            meshharbor_node_core::session::ControlOutcome::Granted {
                                                lease,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    meshharbor_node_core::session::SessionControlIntent::Disconnect {
                                        ..
                                    } => {
                                        disc_c.fetch_add(1, Ordering::SeqCst);
                                        (meshharbor_node_core::session::ControlOutcome::Ok, None)
                                    }
                                    _ => (meshharbor_node_core::session::ControlOutcome::Ok, None),
                                };
                                let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                                    outcome,
                                    snapshot: None,
                                    host_incarnation: inc,
                                    confirmed_input_offset: 0,
                                    active_binding_id: active_bid,
                                };
                                let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                                    &mut sock,
                                    crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                                    &serde_json::to_vec(&resp).unwrap(),
                                )
                                .await;
                            }
                            crate::ssh_pty_host::IPC_SESSION_INPUT_REQ => {
                                let frame: meshharbor_node_core::session::InputFrame =
                                    serde_json::from_slice(&body).unwrap();
                                recv_c.lock().unwrap().extend_from_slice(&frame.bytes);
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start B");
        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let peer_lease = rt_a.dialer().get_or_dial_peer(&node_b.to_hex()).await.unwrap();

        // Stream 1 (Writer) + Stream 2 (Observer keeping shared QUIC connection alive!)
        let stream_id_1 = uuid::Uuid::new_v4();
        let (mut send_1, mut recv_1) = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap()
            .into_parts();
        let hello_1 = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame_1 = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id_1,
            1,
            serde_json::to_vec(&hello_1).unwrap(),
        );
        let proof_1 = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-r8-stalled-close",
            node_a,
            tenant,
            "stream",
            "nonce-r8-s1",
        )
        .unwrap();
        let hdr_1 = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame_1.encode().unwrap(),
            grant_id: proof_1.grant_id,
            grant_sig_b64: proof_1.grant_sig_b64,
            grant_nonce: proof_1.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(&mut send_1, &serde_json::to_vec(&hdr_1).unwrap())
            .await
            .unwrap();
        let mut saw_lease_1 = false;
        while !saw_lease_1 {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut recv_1),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::Control {
                saw_lease_1 = true;
            }
        }

        let stream_id_2 = uuid::Uuid::new_v4();
        let (mut send_2, mut recv_2) = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap()
            .into_parts();
        let hello_2 = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Observer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame_2 = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id_2,
            1,
            serde_json::to_vec(&hello_2).unwrap(),
        );
        let proof_2 = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-r8-stalled-close",
            node_a,
            tenant,
            "stream",
            "nonce-r8-s2",
        )
        .unwrap();
        let hdr_2 = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame_2.encode().unwrap(),
            grant_id: proof_2.grant_id,
            grant_sig_b64: proof_2.grant_sig_b64,
            grant_nonce: proof_2.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(&mut send_2, &serde_json::to_vec(&hdr_2).unwrap())
            .await
            .unwrap();
        let raw_r2 = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv_2),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(
            SessionStreamFrame::decode(&raw_r2).unwrap().kind,
            SessionStreamFrameKind::Ready
        );

        // Exhaust session input-memory broker ceiling so stream 1 stalls indefinitely on `BrokerMemoryExhausted`!
        let max_sess_input = broker.envelope().max_input_queue_bytes_per_session as u64;
        let held_by_other = max_sess_input.saturating_sub(1_024);
        broker
            .reserve_input_queue(sid_uuid, held_by_other)
            .expect("reserve shared session input memory");

        let stalled_payload = vec![b'X'; 4_096];
        let input_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            stream_id_1,
            1,
            stalled_payload,
        );
        overlay_wired::write_quic_len_frame(&mut send_1, &input_frame.encode().unwrap())
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(
            received_bytes.lock().unwrap().is_empty(),
            "input must be stalled behind broker pressure before stream close"
        );

        // Close ONLY stream 1 while stream 2 keeps the shared QUIC connection alive!
        let _ = send_1.finish();
        drop(send_1);
        drop(recv_1);

        // Stream 1 MUST clean up promptly WITHOUT waiting for broker pressure to clear!
        let cleanup_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < cleanup_deadline {
            let auth_released = !primary.session_stream.is_active_remote_stream_still_authorized(
                stream_id_1,
                sid_uuid,
                tenant,
                "user-r8-stall",
                "g-r8-stalled-close",
                Some("g-r8-stalled-close"),
            );
            if disconnect_count.load(Ordering::SeqCst) >= 1 && auth_released {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            disconnect_count.load(Ordering::SeqCst) >= 1,
            "stalled closed stream MUST promptly send writer Disconnect while shared QUIC connection stays alive"
        );
        assert!(
            !primary.session_stream.is_active_remote_stream_still_authorized(
                stream_id_1,
                sid_uuid,
                tenant,
                "user-r8-stall",
                "g-r8-stalled-close",
                Some("g-r8-stalled-close"),
            ),
            "stalled closed stream MUST promptly release ActiveRemoteStreamAuth"
        );

        // Release broker pressure and confirm parked input was cancelled (NEVER dispatched)!
        broker.release_input_queue(sid_uuid, held_by_other);
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            received_bytes.lock().unwrap().is_empty(),
            "parked input from closed stalled stream MUST NEVER be dispatched after capacity frees"
        );

        // Stream 2 on the SAME shared QUIC connection MUST remain alive & responsive!
        let ping_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            1,
            stream_id_2,
            1,
            serde_json::to_vec(&SessionStreamControl::Ping { seq: 42 }).unwrap(),
        );
        overlay_wired::write_quic_len_frame(&mut send_2, &ping_frame.encode().unwrap())
            .await
            .unwrap();
        let pong_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            overlay_wired::read_quic_len_frame(&mut recv_2),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let pong_f = SessionStreamFrame::decode(&pong_raw).unwrap();
        assert_eq!(pong_f.kind, SessionStreamFrameKind::Control);
        assert_eq!(
            serde_json::from_slice::<SessionStreamControl>(&pong_f.payload).unwrap(),
            SessionStreamControl::Pong { seq: 42 }
        );

        let _ = send_2.finish();
        pump_ab.abort();
        pump_ba.abort();
        host_task.abort();
        drop(peer_lease);
        drop(rt_a);
        drop(rt_b);
        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn mixed_revision_migration_interoperates_in_both_directions() {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, RemoteSessionGrant, sign_remote_session_grant_proof,
        };
        use futures::{SinkExt, StreamExt};
        use ring::signature::KeyPair as _;
        use std::net::Ipv4Addr;
        use std::sync::Mutex as StdMutex;
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tunnel_core::localapi::PeerInfo;
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamReady, SessionStreamRole,
        };
        use tunnel_core::session_carrier::SessionStreamClass;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_b.to_hex()));
        primary.session_stream.set_remote_ssh_enabled(true);
        primary
            .session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: node_a,
                ssh_allowed: true,
            });

        let rng = ring::rand::SystemRandom::new();
        let pkcs8_1 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp_1 = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8_1.as_ref()).unwrap();
        let pub_1 =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp_1.public_key().as_ref())
                .unwrap();
        let pkcs8_2 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp_2 = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8_2.as_ref()).unwrap();
        let pub_2 =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp_2.public_key().as_ref())
                .unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        primary
            .session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-mix-old-1".into(),
                tenant_id: tenant,
                principal_id: "user-mix".into(),
                public_key: pub_1,
                expires_at_ms: now_ms + 60_000,
                resume_allowed: true,
                one_command: false,
            });
        primary
            .session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-mix-old-2".into(),
                tenant_id: tenant,
                principal_id: "user-mix".into(),
                public_key: pub_2,
                expires_at_ms: now_ms + 60_000,
                resume_allowed: true,
                one_command: false,
            });

        // Direction 1: Old-origin (`is_migration: false` omitted on wire, `resume_lease: Some(...)`,
        // standard `"stream"` admission proof with freshly rotated grant!) -> New-target!
        let sock_path = tmp.path().join("r8-mix-dir1.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid = meshharbor_node_core::pty_resume::SessionId::generate();
        let sid_uuid = uuid::Uuid::from_bytes(sid.0);
        let inc = uuid::Uuid::new_v4();
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: tenant.to_hex(),
            agent_id: node_b.to_hex(),
            grant_id: Some("g-mix-old-1".into()),
            principal: "user-mix".into(),
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );
        let desc_srv = desc.clone();
        let host_task = tokio::spawn(async move {
            let off = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let bgen = Arc::new(std::sync::atomic::AtomicU64::new(1));
            let writer_id = uuid::Uuid::new_v4();
            let input_stream_id = uuid::Uuid::new_v4();
            while let Ok((mut sock, _)) = listener.accept().await {
                let desc_c = desc_srv.clone();
                let off_c = Arc::clone(&off);
                let bgen_c = Arc::clone(&bgen);
                tokio::spawn(async move {
                    let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                        meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                            ipc_min: 1,
                            ipc_max: 2,
                            build: "test".into(),
                            descriptor_json: serde_json::to_vec(&desc_c).unwrap(),
                            seal: [0u8; 32],
                            state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                            s2c_head: 0,
                            c2s_next: 0,
                            attached: false,
                            child_pid: None,
                            exit_status: None,
                            persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                            scope_unit: None,
                            job_name: None,
                            host_incarnation: Some(inc),
                            host_pid: Some(std::process::id()),
                        },
                    );
                    if hello.write_to(&mut sock).await.is_err() {
                        return;
                    }
                    let mut prep_bid: Option<uuid::Uuid> = None;
                    while let Ok(Some((tag, body))) =
                        meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock).await
                    {
                        match tag {
                            crate::ssh_pty_host::IPC_SESSION_SUBSCRIBE_EVENTS => {}
                            crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ => {
                                let req: crate::ssh_pty_host::SessionControlIpcRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let cur_off = off_c.load(std::sync::atomic::Ordering::Acquire);
                                let (outcome, active_bid) = match req.request.intent {
                                    meshharbor_node_core::session::SessionControlIntent::PrepareReconnect {
                                        expected_writer_gen,
                                        ..
                                    } => {
                                        let bid = uuid::Uuid::new_v4();
                                        prep_bid = Some(bid);
                                        (
                                            meshharbor_node_core::session::ControlOutcome::PreparedReconnect {
                                                writer_gen: expected_writer_gen,
                                                prepared_binding_id: bid,
                                                expires_at_unix_ms: u64::MAX,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    meshharbor_node_core::session::SessionControlIntent::CommitReconnect {
                                        expected_writer_gen,
                                        prepared_binding_id,
                                        ..
                                    } => {
                                        let bg = bgen_c
                                            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                                        let lease = meshharbor_node_core::session::WriterLease {
                                            writer_id,
                                            writer_gen: expected_writer_gen,
                                            binding_gen: bg,
                                            binding_id: prep_bid.unwrap_or(prepared_binding_id),
                                            principal_id: "user-mix".into(),
                                            device_label: Some("legacy".into()),
                                            input_stream_id,
                                            capability_token:
                                                meshharbor_node_core::session::OpaqueRevocableToken::new(
                                                    "tok",
                                                ),
                                        };
                                        let bid = lease.binding_id;
                                        (
                                            meshharbor_node_core::session::ControlOutcome::Granted {
                                                lease,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    meshharbor_node_core::session::SessionControlIntent::Attach {
                                        ..
                                    } => {
                                        let bg = bgen_c
                                            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                                        let lease = meshharbor_node_core::session::WriterLease {
                                            writer_id,
                                            writer_gen: 1,
                                            binding_gen: bg,
                                            binding_id: uuid::Uuid::new_v4(),
                                            principal_id: "user-mix".into(),
                                            device_label: Some("legacy".into()),
                                            input_stream_id,
                                            capability_token:
                                                meshharbor_node_core::session::OpaqueRevocableToken::new(
                                                    "tok",
                                                ),
                                        };
                                        let bid = lease.binding_id;
                                        (
                                            meshharbor_node_core::session::ControlOutcome::Granted {
                                                lease,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    _ => (meshharbor_node_core::session::ControlOutcome::Ok, None),
                                };
                                let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                                    outcome,
                                    snapshot: None,
                                    host_incarnation: inc,
                                    confirmed_input_offset: cur_off,
                                    active_binding_id: active_bid,
                                };
                                let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                                    &mut sock,
                                    crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                                    &serde_json::to_vec(&resp).unwrap(),
                                )
                                .await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start B");
        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let peer_lease = rt_a.dialer().get_or_dial_peer(&node_b.to_hex()).await.unwrap();
        let stream_id = uuid::Uuid::new_v4();
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id,
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let (mut send_old, mut recv_old) = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap()
            .into_parts();
        let p1 = sign_remote_session_grant_proof(
            pkcs8_1.as_ref(),
            "g-mix-old-1",
            node_a,
            tenant,
            "stream",
            "nonce-mix-1",
        )
        .unwrap();
        let hdr_init = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame.encode().unwrap(),
            grant_id: p1.grant_id,
            grant_sig_b64: p1.grant_sig_b64,
            grant_nonce: p1.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        let init_json = serde_json::to_string(&hdr_init).unwrap();
        assert!(
            !init_json.contains("is_migration"),
            "is_migration: false MUST be omitted on wire for legacy compatibility"
        );
        overlay_wired::write_quic_len_frame(&mut send_old, init_json.as_bytes())
            .await
            .unwrap();
        let mut init_lease = None;
        let mut saw_ready_flag = false;
        while init_lease.is_none() {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut recv_old),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            if f.kind == SessionStreamFrameKind::Ready {
                saw_ready_flag = (f.flags & READY_FRAME_FLAG_STREAM_MIGRATION_PROOF) != 0;
            } else if f.kind == SessionStreamFrameKind::Control
                && let Ok(SessionStreamControl::LeaseGrant {
                    writer_gen,
                    binding_gen,
                    binding_id,
                    ..
                }) = serde_json::from_slice::<SessionStreamControl>(&f.payload)
            {
                init_lease = Some(QuicResumeLease {
                    writer_gen,
                    binding_gen,
                    binding_id,
                });
            }
        }
        assert!(
            saw_ready_flag,
            "new target Ready frame MUST advertise READY_FRAME_FLAG_STREAM_MIGRATION_PROOF"
        );

        // Old-origin opens replacement stream with `resume_lease: Some(...)`, `is_migration` omitted,
        // and standard `"stream"` proof using freshly rotated grant `g-mix-old-2`!
        let (mut send_rep, mut recv_rep) = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap()
            .into_parts();
        let p2 = sign_remote_session_grant_proof(
            pkcs8_2.as_ref(),
            "g-mix-old-2",
            node_a,
            tenant,
            "stream",
            "nonce-mix-2",
        )
        .unwrap();
        let hdr_legacy_mig = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame.encode().unwrap(),
            grant_id: p2.grant_id,
            grant_sig_b64: p2.grant_sig_b64,
            grant_nonce: p2.grant_nonce,
            resume_lease: init_lease,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        let legacy_mig_json = serde_json::to_string(&hdr_legacy_mig).unwrap();
        assert!(!legacy_mig_json.contains("is_migration"));
        overlay_wired::write_quic_len_frame(&mut send_rep, legacy_mig_json.as_bytes())
            .await
            .unwrap();
        let mut rep_ready = false;
        let mut rep_lease = false;
        while !(rep_ready && rep_lease) {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut recv_rep),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let f = SessionStreamFrame::decode(&raw).unwrap();
            match f.kind {
                SessionStreamFrameKind::Ready => rep_ready = true,
                SessionStreamFrameKind::Control => rep_lease = true,
                SessionStreamFrameKind::Error => {
                    panic!(
                        "new target MUST accept legacy origin migration with standard stream proof: {}",
                        String::from_utf8_lossy(&f.payload)
                    );
                }
                _ => {}
            }
        }
        let _ = send_old.finish();
        let _ = send_rep.finish();
        drop(send_old);
        drop(recv_old);
        drop(send_rep);
        drop(recv_rep);
        pump_ab.abort();
        pump_ba.abort();
        host_task.abort();
        drop(peer_lease);
        drop(rt_a);
        drop(rt_b);
        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);

        // Direction 2: New-origin (`proxy_ws_stream`) -> Old-target (legacy Ready with flags == 0
        // that REJECTS `is_migration: true` and accepts standard `"stream"` proof)!
        let (_tx_orig, rx_orig) = tokio::sync::watch::channel(empty_view());
        let rt_orig =
            SessionTransportRuntime::start_for_overlay_with_tenant(rx_orig, tenant, false)
                .expect("start origin");
        let demux_orig = rt_orig.demux();
        let demux_legacy = tunnel_core::overlay::service_udp_demux::ServiceUdpDemux::new(64);
        demux_orig.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_legacy.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let d_o1 = Arc::clone(&demux_orig);
        let d_l1 = Arc::clone(&demux_legacy);
        let p_ol = tokio::spawn(async move {
            while let Some(out) = d_o1.next_verified_outbound().await {
                let _ = d_l1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let d_o2 = Arc::clone(&demux_orig);
        let d_l2 = Arc::clone(&demux_legacy);
        let p_lo = tokio::spawn(async move {
            while let Some(out) = d_l2.next_verified_outbound().await {
                let _ = d_o2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let saw_legacy_mig_raw: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let saw_legacy_mig_srv = Arc::clone(&saw_legacy_mig_raw);
        let legacy_server = spawn_custom_test_quic_server(Arc::clone(&demux_legacy), move |mut s, mut r| {
            let saw_c = Arc::clone(&saw_legacy_mig_srv);
            async move {
                let Ok(Ok(Some(raw_hdr))) = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    overlay_wired::read_quic_len_frame(&mut r),
                )
                .await else {
                    return;
                };
                let raw_str = String::from_utf8_lossy(&raw_hdr).into_owned();
                let req: SessionQuicRpcRequest = serde_json::from_slice(&raw_hdr).unwrap();
                let SessionQuicRpcRequest::Stream {
                    hello_wire,
                    resume_lease,
                    is_migration,
                    ..
                } = req
                else {
                    return;
                };
                let hf = SessionStreamFrame::decode(&hello_wire).unwrap();
                if resume_lease.is_some() {
                    assert!(
                        !is_migration,
                        "new origin MUST send is_migration=false to legacy target"
                    );
                    *saw_c.lock().unwrap() = Some(raw_str);
                }
                let ready_payload = serde_json::to_vec(&SessionStreamReady {
                    initial_offset: 0,
                    granted_credit_bytes: 65_536,
                })
                .unwrap();
                // Legacy target emits Ready with flags == 0 (no migration proof flag!)
                let ready_frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Ready,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    ready_payload,
                );
                let _ = overlay_wired::write_quic_len_frame(&mut s, &ready_frame.encode().unwrap())
                    .await;
                let lg = SessionStreamFrame::new(
                    SessionStreamFrameKind::Control,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    serde_json::to_vec(&SessionStreamControl::LeaseGrant {
                        writer_gen: 1,
                        binding_gen: if resume_lease.is_some() { 2 } else { 1 },
                        binding_id: uuid::Uuid::new_v4(),
                        confirmed_input_offset: 0,
                    })
                    .unwrap(),
                );
                let _ = overlay_wired::write_quic_len_frame(&mut s, &lg.encode().unwrap()).await;
                let _ = overlay_wired::read_quic_len_frame(&mut r).await;
            }
        });

        let epoch_orig = primary.on_account_transition("user-mix", "dir2");
        primary
            .session_stream
            .set_local_agent_id(Some(node_a.to_hex()));
        let (prep_id, _) = primary
            .session_stream
            .prepare_outbound_session_grant(epoch_orig, "user-mix", now_ms)
            .unwrap();
        primary
            .session_stream
            .bind_prepared_outbound_session_grant(
                epoch_orig,
                "user-mix",
                prep_id,
                &node_b.to_hex(),
                "g-mix-dir2",
                now_ms + 60_000,
                now_ms,
            )
            .unwrap();

        let (ws_a, ws_b) = tokio::io::duplex(64 * 1024);
        let mut client_ws = WebSocketStream::from_raw_socket(ws_a, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(ws_b, Role::Server, None).await;
        let hello_dir2 = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame_dir2 = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            epoch_orig,
            uuid::Uuid::new_v4(),
            1,
            serde_json::to_vec(&hello_dir2).unwrap(),
        );
        let dialer_orig = rt_orig.dialer();
        let hub_orig = Arc::clone(&primary.session_stream);
        let mut epoch_rx = primary.session_stream.subscribe_account_epoch();
        let proxy_task = tokio::spawn(async move {
            dialer_orig
                .proxy_ws_stream(
                    &mut server_ws,
                    &hello_frame_dir2,
                    &hello_dir2,
                    &hub_orig,
                    &mut epoch_rx,
                )
                .await
        });

        // Wait for initial Ready + LeaseGrant on client WS so `target_supports_stream_migration_proof` is observed as false.
        let mut got_init_lg = false;
        while !got_init_lg {
            let msg = match tokio::time::timeout(std::time::Duration::from_secs(3), client_ws.next())
                .await
                .unwrap()
            {
                Some(Ok(m)) => m,
                other => {
                    let pres = proxy_task.await;
                    panic!("client_ws failed before initial LeaseGrant: {other:?}; proxy={pres:?}");
                }
            };
            if let Message::Binary(raw) = msg {
                let f = SessionStreamFrame::decode(raw.as_ref()).unwrap();
                if f.kind == SessionStreamFrameKind::Control {
                    got_init_lg = true;
                }
            }
        }

        // Trigger a genuine carrier migration through `SessionCarrierSupervisor`
        // (`DirectUdp -> OrgRelayUdp` failover when only org relay is reachable)!
        let relay_view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.1".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![serde_json::from_value::<PeerInfo>(serde_json::json!({
                "node_id": "peer-mix",
                "name": "peer-mix",
                "org": "primary",
                "overlay_ip": "100.64.0.2",
                "online": true,
                "connection": "relay",
                "relay_kind": "org",
                "rtt_ms": 22,
                "last_seen_ms": 1
            }))
            .unwrap()],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        for _ in 0..4 {
            let _ = rt_orig.carrier_hub().evaluate_overlay_view(&relay_view);
        }
        assert!(
            rt_orig.carrier_hub().migration_gen() >= 1,
            "carrier supervisor must trigger migration_gen >= 1"
        );

        let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
        while tokio::time::Instant::now() < wait_deadline {
            if saw_legacy_mig_raw.lock().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let observed = saw_legacy_mig_raw
            .lock()
            .unwrap()
            .clone()
            .expect("legacy target MUST receive negotiated legacy migration header");
        assert!(
            !observed.contains("is_migration"),
            "new origin MUST omit is_migration when migrating to legacy target: {observed}"
        );

        let _ = client_ws.send(Message::Close(None)).await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), proxy_task).await;
        legacy_server.abort();
        p_ol.abort();
        p_lo.abort();
        drop(rt_orig);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn account_transition_cancels_in_flight_migration_immediately() {
        use futures::{SinkExt, StreamExt};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tunnel_core::localapi::PeerInfo;
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamReady, SessionStreamRole,
        };

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_a.to_hex()));

        let (_tx_orig, rx_orig) = tokio::sync::watch::channel(empty_view());
        let rt_orig =
            SessionTransportRuntime::start_for_overlay_with_tenant(rx_orig, tenant, false)
                .expect("start origin");
        let demux_orig = rt_orig.demux();
        let demux_srv = tunnel_core::overlay::service_udp_demux::ServiceUdpDemux::new(64);
        demux_orig.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_srv.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let d_o1 = Arc::clone(&demux_orig);
        let d_s1 = Arc::clone(&demux_srv);
        let p_os = tokio::spawn(async move {
            while let Some(out) = d_o1.next_verified_outbound().await {
                let _ = d_s1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let d_o2 = Arc::clone(&demux_orig);
        let d_s2 = Arc::clone(&demux_srv);
        let p_so = tokio::spawn(async move {
            while let Some(out) = d_s2.next_verified_outbound().await {
                let _ = d_o2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let mig_stream_arrived = Arc::new(tokio::sync::Notify::new());
        let mig_stream_closed = Arc::new(AtomicBool::new(false));
        let mig_replay_inputs = Arc::new(AtomicUsize::new(0));
        let arrived_srv = Arc::clone(&mig_stream_arrived);
        let closed_srv = Arc::clone(&mig_stream_closed);
        let replay_srv = Arc::clone(&mig_replay_inputs);
        let slow_server = spawn_custom_test_quic_server(Arc::clone(&demux_srv), move |mut s, mut r| {
            let arrived_c = Arc::clone(&arrived_srv);
            let closed_c = Arc::clone(&closed_srv);
            let replay_c = Arc::clone(&replay_srv);
            async move {
                let Ok(Ok(Some(raw_hdr))) = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    overlay_wired::read_quic_len_frame(&mut r),
                )
                .await else {
                    return;
                };
                let req: SessionQuicRpcRequest = serde_json::from_slice(&raw_hdr).unwrap();
                let SessionQuicRpcRequest::Stream {
                    hello_wire,
                    resume_lease,
                    ..
                } = req
                else {
                    return;
                };
                let hf = SessionStreamFrame::decode(&hello_wire).unwrap();
                if resume_lease.is_some() {
                    // Hold migration handshake open (stalling before Ready) and verify prompt
                    // cancellation on account switch with ZERO replay Input frames!
                    arrived_c.notify_one();
                    loop {
                        match overlay_wired::read_quic_len_frame(&mut r).await {
                            Ok(Some(raw)) => {
                                if let Ok(f) = SessionStreamFrame::decode(&raw)
                                    && f.kind == SessionStreamFrameKind::Input
                                {
                                    replay_c.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                            Ok(None) | Err(_) => {
                                closed_c.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                    let _ = s.finish();
                    return;
                }
                let ready_payload = serde_json::to_vec(&SessionStreamReady {
                    initial_offset: 0,
                    granted_credit_bytes: 65_536,
                })
                .unwrap();
                let mut ready_frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Ready,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    ready_payload,
                );
                ready_frame.flags |= READY_FRAME_FLAG_STREAM_MIGRATION_PROOF;
                let _ = overlay_wired::write_quic_len_frame(&mut s, &ready_frame.encode().unwrap())
                    .await;
                let lg = SessionStreamFrame::new(
                    SessionStreamFrameKind::Control,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    serde_json::to_vec(&SessionStreamControl::LeaseGrant {
                        writer_gen: 1,
                        binding_gen: 1,
                        binding_id: uuid::Uuid::new_v4(),
                        confirmed_input_offset: 0,
                    })
                    .unwrap(),
                );
                let _ = overlay_wired::write_quic_len_frame(&mut s, &lg.encode().unwrap()).await;
                // Drain initial input without ACKing so retained input stays non-empty.
                while let Ok(Some(_)) = overlay_wired::read_quic_len_frame(&mut r).await {}
            }
        });

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let epoch_1 = primary.on_account_transition("user-r8-cancel", "init");
        let (prep_id, _) = primary
            .session_stream
            .prepare_outbound_session_grant(epoch_1, "user-r8-cancel", now_ms)
            .unwrap();
        primary
            .session_stream
            .bind_prepared_outbound_session_grant(
                epoch_1,
                "user-r8-cancel",
                prep_id,
                &node_b.to_hex(),
                "g-r8-cancel",
                now_ms + 60_000,
                now_ms,
            )
            .unwrap();

        let (ws_a, ws_b) = tokio::io::duplex(64 * 1024);
        let mut client_ws = WebSocketStream::from_raw_socket(ws_a, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(ws_b, Role::Server, None).await;
        let stream_id = uuid::Uuid::new_v4();
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: uuid::Uuid::new_v4(),
            host_incarnation: uuid::Uuid::new_v4(),
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            epoch_1,
            stream_id,
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let dialer = rt_orig.dialer();
        let hub_orig = Arc::clone(&primary.session_stream);
        let mut epoch_rx = primary.session_stream.subscribe_account_epoch();
        let proxy_task = tokio::spawn(async move {
            dialer
                .proxy_ws_stream(
                    &mut server_ws,
                    &hello_frame,
                    &hello,
                    &hub_orig,
                    &mut epoch_rx,
                )
                .await
        });

        // Await initial Ready + LeaseGrant.
        let mut got_lg = false;
        while !got_lg {
            let msg = match tokio::time::timeout(std::time::Duration::from_secs(3), client_ws.next())
                .await
                .unwrap()
            {
                Some(Ok(m)) => m,
                other => {
                    let pres = proxy_task.await;
                    panic!("client_ws failed before initial LeaseGrant: {other:?}; proxy={pres:?}");
                }
            };
            if let Message::Binary(raw) = msg
                && SessionStreamFrame::decode(raw.as_ref()).unwrap().kind
                    == SessionStreamFrameKind::Control
            {
                got_lg = true;
            }
        }

        // Send unconfirmed input so `unconfirmed_input` holds retained bytes.
        let retained_in = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            epoch_1,
            stream_id,
            1,
            b"secret-retained-input-must-not-replay".to_vec(),
        );
        client_ws
            .send(Message::Binary(retained_in.encode().unwrap().into()))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Trigger migration (`DirectUdp -> OrgRelayUdp` failover) and wait until the
        // replacement stream is actively awaiting Ready!
        let relay_view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.1".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![serde_json::from_value::<PeerInfo>(serde_json::json!({
                "node_id": "peer-cancel",
                "name": "peer-cancel",
                "org": "primary",
                "overlay_ip": "100.64.0.2",
                "online": true,
                "connection": "relay",
                "relay_kind": "org",
                "rtt_ms": 22,
                "last_seen_ms": 1
            }))
            .unwrap()],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        for _ in 0..4 {
            let _ = rt_orig.carrier_hub().evaluate_overlay_view(&relay_view);
        }
        assert!(
            rt_orig.carrier_hub().migration_gen() >= 1,
            "carrier supervisor must trigger migration_gen >= 1"
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            mig_stream_arrived.notified(),
        )
        .await
        .expect("replacement migration stream must arrive at target");

        // Switch account while migration handshake is in flight -> proxy MUST cancel immediately
        // (well below the 4s migration handshake timeout!), close the replacement stream, and
        // transmit ZERO replay input frames!
        let started_cancel = std::time::Instant::now();
        let _epoch_2 = primary.on_account_transition("user-other", "logout_during_migration");
        tokio::time::timeout(std::time::Duration::from_secs(1), proxy_task)
            .await
            .expect(
                "account transition MUST cancel in-flight migration promptly (<1s, NOT 4s timeout)",
            )
            .unwrap()
            .unwrap();
        assert!(
            started_cancel.elapsed() < std::time::Duration::from_secs(1),
            "in-flight migration cancellation must not wait for handshake timeout"
        );

        let close_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < close_deadline
            && !mig_stream_closed.load(Ordering::SeqCst)
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            mig_stream_closed.load(Ordering::SeqCst),
            "cancelled in-flight migration MUST drop/close its replacement QUIC stream"
        );
        assert_eq!(
            mig_replay_inputs.load(Ordering::SeqCst),
            0,
            "cancelled in-flight migration MUST transmit ZERO retained replay input frames"
        );

        slow_server.abort();
        p_os.abort();
        p_so.abort();
        drop(rt_orig);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn saturated_channel_receive_side_only_reset_cleans_up_stalled_stream_immediately() {
        use crate::ssh_persist::local_stream::{
            AuthorizedRemotePeer, RemoteSessionGrant, sign_remote_session_grant_proof,
        };
        use ring::signature::KeyPair as _;
        use std::net::Ipv4Addr;
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamRole,
        };
        use tunnel_core::session_carrier::SessionStreamClass;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_b.to_hex()));
        primary.session_stream.set_remote_ssh_enabled(true);
        primary
            .session_stream
            .upsert_authorized_remote_peer(AuthorizedRemotePeer {
                tenant_id: tenant,
                peer_agent_id: node_a,
                ssh_allowed: true,
            });

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_key =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref()).unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        primary
            .session_stream
            .register_remote_session_grant(RemoteSessionGrant {
                grant_id: "g-r9-sat-reset".into(),
                tenant_id: tenant,
                principal_id: "user-r9-sat".into(),
                public_key: pub_key,
                expires_at_ms: now_ms + 60_000,
                resume_allowed: true,
                one_command: false,
            });

        let sock_path = tmp.path().join("r9-sat-reset.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid = meshharbor_node_core::pty_resume::SessionId::generate();
        let sid_uuid = uuid::Uuid::from_bytes(sid.0);
        let inc = uuid::Uuid::new_v4();
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: tenant.to_hex(),
            agent_id: node_b.to_hex(),
            grant_id: Some("g-r9-sat-reset".into()),
            principal: "user-r9-sat".into(),
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        let disconnect_count = Arc::new(AtomicUsize::new(0));
        let received_bytes: Arc<StdMutex<Vec<u8>>> = Arc::new(StdMutex::new(Vec::new()));
        let disc_srv = Arc::clone(&disconnect_count);
        let recv_srv = Arc::clone(&received_bytes);
        let desc_srv = desc.clone();
        let host_task = tokio::spawn(async move {
            let writer_id = uuid::Uuid::new_v4();
            let input_stream_id = uuid::Uuid::new_v4();
            while let Ok((mut sock, _)) = listener.accept().await {
                let desc_c = desc_srv.clone();
                let disc_c = Arc::clone(&disc_srv);
                let recv_c = Arc::clone(&recv_srv);
                tokio::spawn(async move {
                    let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                        meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                            ipc_min: 1,
                            ipc_max: 2,
                            build: "test".into(),
                            descriptor_json: serde_json::to_vec(&desc_c).unwrap(),
                            seal: [0u8; 32],
                            state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                            s2c_head: 0,
                            c2s_next: 0,
                            attached: false,
                            child_pid: None,
                            exit_status: None,
                            persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                            scope_unit: None,
                            job_name: None,
                            host_incarnation: Some(inc),
                            host_pid: Some(std::process::id()),
                        },
                    );
                    if hello.write_to(&mut sock).await.is_err() {
                        return;
                    }
                    while let Ok(Some((tag, body))) =
                        meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock).await
                    {
                        match tag {
                            crate::ssh_pty_host::IPC_SESSION_SUBSCRIBE_EVENTS => {}
                            crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ => {
                                let req: crate::ssh_pty_host::SessionControlIpcRequest =
                                    serde_json::from_slice(&body).unwrap();
                                let (outcome, active_bid) = match req.request.intent {
                                    meshharbor_node_core::session::SessionControlIntent::Attach {
                                        ..
                                    } => {
                                        let lease = meshharbor_node_core::session::WriterLease {
                                            writer_id,
                                            writer_gen: 1,
                                            binding_gen: 1,
                                            binding_id: uuid::Uuid::new_v4(),
                                            principal_id: "user-r9-sat".into(),
                                            device_label: Some("quic".into()),
                                            input_stream_id,
                                            capability_token:
                                                meshharbor_node_core::session::OpaqueRevocableToken::new(
                                                    "tok",
                                                ),
                                        };
                                        let bid = lease.binding_id;
                                        (
                                            meshharbor_node_core::session::ControlOutcome::Granted {
                                                lease,
                                            },
                                            Some(bid),
                                        )
                                    }
                                    meshharbor_node_core::session::SessionControlIntent::Disconnect {
                                        ..
                                    } => {
                                        disc_c.fetch_add(1, Ordering::SeqCst);
                                        (meshharbor_node_core::session::ControlOutcome::Ok, None)
                                    }
                                    _ => (meshharbor_node_core::session::ControlOutcome::Ok, None),
                                };
                                let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                                    outcome,
                                    snapshot: None,
                                    host_incarnation: inc,
                                    confirmed_input_offset: 0,
                                    active_binding_id: active_bid,
                                };
                                let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                                    &mut sock,
                                    crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                                    &serde_json::to_vec(&resp).unwrap(),
                                )
                                .await;
                            }
                            crate::ssh_pty_host::IPC_SESSION_INPUT_REQ => {
                                let frame: meshharbor_node_core::session::InputFrame =
                                    serde_json::from_slice(&body).unwrap();
                                recv_c.lock().unwrap().extend_from_slice(&frame.bytes);
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let (_tx_b, rx_b) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let rt_b = SessionTransportRuntime::start_for_overlay_with_tenant(rx_b, tenant, false)
            .expect("start B");
        let demux_a = rt_a.demux();
        let demux_b = rt_b.demux();
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let pump_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let pump_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let peer_lease = rt_a.dialer().get_or_dial_peer(&node_b.to_hex()).await.unwrap();

        // Stream 1 (Writer) + Stream 2 (Observer keeping shared QUIC connection alive)
        let stream_id_1 = uuid::Uuid::new_v4();
        let (mut send_1, mut recv_1) = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap()
            .into_parts();
        let hello_1 = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame_1 = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id_1,
            1,
            serde_json::to_vec(&hello_1).unwrap(),
        );
        let proof_1 = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-r9-sat-reset",
            node_a,
            tenant,
            "stream",
            "nonce-r9-sat-1",
        )
        .unwrap();
        let hdr_1 = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame_1.encode().unwrap(),
            grant_id: proof_1.grant_id,
            grant_sig_b64: proof_1.grant_sig_b64,
            grant_nonce: proof_1.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(&mut send_1, &serde_json::to_vec(&hdr_1).unwrap())
            .await
            .unwrap();
        let mut saw_lease_1 = false;
        while !saw_lease_1 {
            let raw = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                overlay_wired::read_quic_len_frame(&mut recv_1),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            if SessionStreamFrame::decode(&raw).unwrap().kind == SessionStreamFrameKind::Control {
                saw_lease_1 = true;
            }
        }

        let stream_id_2 = uuid::Uuid::new_v4();
        let (mut send_2, mut recv_2) = SessionStreamClass::Input
            .open_bi(peer_lease.conn())
            .await
            .unwrap()
            .into_parts();
        let hello_2 = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Observer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame_2 = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id_2,
            1,
            serde_json::to_vec(&hello_2).unwrap(),
        );
        let proof_2 = sign_remote_session_grant_proof(
            pkcs8.as_ref(),
            "g-r9-sat-reset",
            node_a,
            tenant,
            "stream",
            "nonce-r9-sat-2",
        )
        .unwrap();
        let hdr_2 = SessionQuicRpcRequest::Stream {
            hello_wire: hello_frame_2.encode().unwrap(),
            grant_id: proof_2.grant_id,
            grant_sig_b64: proof_2.grant_sig_b64,
            grant_nonce: proof_2.grant_nonce,
            resume_lease: None,
            is_migration: false,
            last_output_generation: 1,
            last_barrier_seq: 0,
        };
        overlay_wired::write_quic_len_frame(&mut send_2, &serde_json::to_vec(&hdr_2).unwrap())
            .await
            .unwrap();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            overlay_wired::read_quic_len_frame(&mut recv_2),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();

        // Exhaust shared session input memory so frame #1 stalls `stalled_input` and frames
        // #2..#135 completely saturate the 128-slot `quic_in_tx` channel!
        let max_sess_input = broker.envelope().max_input_queue_bytes_per_session as u64;
        let held_by_other = max_sess_input.saturating_sub(1_024);
        broker
            .reserve_input_queue(sid_uuid, held_by_other)
            .expect("reserve shared session input memory");

        let stall_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            stream_id_1,
            1,
            vec![b'A'; 4_096],
        )
        .encode()
        .unwrap();
        overlay_wired::write_quic_len_frame(&mut send_1, &stall_frame)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let tiny_fill = SessionStreamFrame::new(
            SessionStreamFrameKind::Input,
            1,
            stream_id_1,
            1,
            b"f".to_vec(),
        )
        .encode()
        .unwrap();
        for _ in 0..134 {
            overlay_wired::write_quic_len_frame(&mut send_1, &tiny_fill)
                .await
                .unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(received_bytes.lock().unwrap().is_empty());

        // Reset ONLY the sending half (`RESET_STREAM`) while EXPLICITLY KEEPING `recv_1` alive!
        // Neither `send.stopped()` nor `conn.closed()` fires; ONLY `recv.received_reset()` detects it!
        send_1.reset(0u32.into()).unwrap();

        let cleanup_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < cleanup_deadline {
            let auth_released = !primary.session_stream.is_active_remote_stream_still_authorized(
                stream_id_1,
                sid_uuid,
                tenant,
                "user-r9-sat",
                "g-r9-sat-reset",
                Some("g-r9-sat-reset"),
            );
            if disconnect_count.load(Ordering::SeqCst) >= 1 && auth_released {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            disconnect_count.load(Ordering::SeqCst) >= 1,
            "receive-side-only reset behind saturated channel MUST trigger writer Disconnect"
        );
        assert!(
            !primary.session_stream.is_active_remote_stream_still_authorized(
                stream_id_1,
                sid_uuid,
                tenant,
                "user-r9-sat",
                "g-r9-sat-reset",
                Some("g-r9-sat-reset"),
            ),
            "receive-side-only reset behind saturated channel MUST release ActiveRemoteStreamAuth"
        );

        // Keep `recv_1` alive until AFTER confirming cleanup AND confirming no parked input dispatches!
        broker.release_input_queue(sid_uuid, held_by_other);
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(
            received_bytes.lock().unwrap().is_empty(),
            "parked input MUST NEVER dispatch after receive-side-only reset"
        );
        drop(recv_1);

        // Stream 2 on the shared connection remains alive.
        let ping_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            1,
            stream_id_2,
            1,
            serde_json::to_vec(&SessionStreamControl::Ping { seq: 99 }).unwrap(),
        );
        overlay_wired::write_quic_len_frame(&mut send_2, &ping_frame.encode().unwrap())
            .await
            .unwrap();
        let pong_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            overlay_wired::read_quic_len_frame(&mut recv_2),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<SessionStreamControl>(
                &SessionStreamFrame::decode(&pong_raw).unwrap().payload
            )
            .unwrap(),
            SessionStreamControl::Pong { seq: 99 }
        );

        let _ = send_2.finish();
        pump_ab.abort();
        pump_ba.abort();
        host_task.abort();
        drop(peer_lease);
        drop(rt_a);
        drop(rt_b);
        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn migration_probes_and_caches_unadvertised_migration_proof_target_87c82a733() {
        use crate::ssh_persist::local_stream::verify_remote_stream_migration_signature;
        use futures::{SinkExt, StreamExt};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tunnel_core::localapi::PeerInfo;
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamError, SessionStreamFrame, SessionStreamFrameKind,
            SessionStreamHello, SessionStreamReady, SessionStreamRole,
        };

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_a.to_hex()));

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let epoch_1 = primary.on_account_transition("user-r9-base", "init");
        let (prep_id, pub_str) = primary
            .session_stream
            .prepare_outbound_session_grant(epoch_1, "user-r9-base", now_ms)
            .unwrap();
        primary
            .session_stream
            .bind_prepared_outbound_session_grant(
                epoch_1,
                "user-r9-base",
                prep_id,
                &node_b.to_hex(),
                "g-r9-base",
                now_ms + 60_000,
                now_ms,
            )
            .unwrap();

        let (_tx_orig, rx_orig) = tokio::sync::watch::channel(empty_view());
        let rt_orig =
            SessionTransportRuntime::start_for_overlay_with_tenant(rx_orig, tenant, false)
                .expect("start origin");
        let demux_orig = rt_orig.demux();
        let demux_target = tunnel_core::overlay::service_udp_demux::ServiceUdpDemux::new(64);
        demux_orig.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_target.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let d_o1 = Arc::clone(&demux_orig);
        let d_t1 = Arc::clone(&demux_target);
        let p_ot = tokio::spawn(async move {
            while let Some(out) = d_o1.next_verified_outbound().await {
                let _ = d_t1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let d_o2 = Arc::clone(&demux_orig);
        let d_t2 = Arc::clone(&demux_target);
        let p_to = tokio::spawn(async move {
            while let Some(out) = d_t2.next_verified_outbound().await {
                let _ = d_o2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        // Simulate exact `87c82a733` target behavior:
        // - Emits Ready with `flags == 0` (NO `READY_FRAME_FLAG_STREAM_MIGRATION_PROOF`!)
        // - For ANY `resume_lease.is_some()`, STRICTLY verifies `"stream_migrate"` signature and
        //   returns `SessionStreamFrameKind::Error` on ordinary `"stream"` admission proofs!
        let rejected_legacy_attempts = Arc::new(AtomicUsize::new(0));
        let accepted_migration_proofs = Arc::new(AtomicUsize::new(0));
        let rej_srv = Arc::clone(&rejected_legacy_attempts);
        let acc_srv = Arc::clone(&accepted_migration_proofs);
        let pub_srv = pub_str.clone();
        let baseline_server =
            spawn_custom_test_quic_server(Arc::clone(&demux_target), move |mut s, mut r| {
                let rej_c = Arc::clone(&rej_srv);
                let acc_c = Arc::clone(&acc_srv);
                let pub_c = pub_srv.clone();
                async move {
                    let Ok(Ok(Some(raw_hdr))) = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        overlay_wired::read_quic_len_frame(&mut r),
                    )
                    .await else {
                        return;
                    };
                    let req: SessionQuicRpcRequest = serde_json::from_slice(&raw_hdr).unwrap();
                    let SessionQuicRpcRequest::Stream {
                        hello_wire,
                        grant_id,
                        grant_sig_b64,
                        grant_nonce,
                        resume_lease,
                        ..
                    } = req
                    else {
                        return;
                    };
                    let hf = SessionStreamFrame::decode(&hello_wire).unwrap();
                    let hello: SessionStreamHello = serde_json::from_slice(&hf.payload).unwrap();
                    if resume_lease.is_some() {
                        if verify_remote_stream_migration_signature(
                            &pub_c,
                            &grant_sig_b64,
                            &grant_id,
                            node_a,
                            tenant,
                            hf.stream_id,
                            hello.session_id,
                            &grant_nonce,
                        )
                        .is_err()
                        {
                            rej_c.fetch_add(1, Ordering::SeqCst);
                            let err_payload = serde_json::to_vec(
                                &SessionStreamError::InvalidPayload {
                                    detail: "Ed25519 remote stream migration signature verification failed".into(),
                                },
                            )
                            .unwrap();
                            let ef = SessionStreamFrame::new(
                                SessionStreamFrameKind::Error,
                                hf.account_epoch,
                                hf.stream_id,
                                1,
                                err_payload,
                            );
                            let _ =
                                overlay_wired::write_quic_len_frame(&mut s, &ef.encode().unwrap())
                                    .await;
                            let _ = s.finish();
                            return;
                        }
                        acc_c.fetch_add(1, Ordering::SeqCst);
                    }
                    let ready_payload = serde_json::to_vec(&SessionStreamReady {
                        initial_offset: 0,
                        granted_credit_bytes: 65_536,
                    })
                    .unwrap();
                    // Exact `87c82a733` behavior: flags == 0!
                    let ready_frame = SessionStreamFrame::new(
                        SessionStreamFrameKind::Ready,
                        hf.account_epoch,
                        hf.stream_id,
                        1,
                        ready_payload,
                    );
                    let _ =
                        overlay_wired::write_quic_len_frame(&mut s, &ready_frame.encode().unwrap())
                            .await;
                    let lg = SessionStreamFrame::new(
                        SessionStreamFrameKind::Control,
                        hf.account_epoch,
                        hf.stream_id,
                        1,
                        serde_json::to_vec(&SessionStreamControl::LeaseGrant {
                            writer_gen: 1,
                            binding_gen: if resume_lease.is_some() { 2 } else { 1 },
                            binding_id: uuid::Uuid::new_v4(),
                            confirmed_input_offset: 0,
                        })
                        .unwrap(),
                    );
                    let _ = overlay_wired::write_quic_len_frame(&mut s, &lg.encode().unwrap()).await;
                    while let Ok(Some(_)) = overlay_wired::read_quic_len_frame(&mut r).await {}
                }
            });

        let (ws_a, ws_b) = tokio::io::duplex(64 * 1024);
        let mut client_ws = WebSocketStream::from_raw_socket(ws_a, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(ws_b, Role::Server, None).await;
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: uuid::Uuid::new_v4(),
            host_incarnation: uuid::Uuid::new_v4(),
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            epoch_1,
            uuid::Uuid::new_v4(),
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let dialer_orig = rt_orig.dialer();
        let hub_orig = Arc::clone(&primary.session_stream);
        let mut epoch_rx = primary.session_stream.subscribe_account_epoch();
        let proxy_task = tokio::spawn(async move {
            dialer_orig
                .proxy_ws_stream(
                    &mut server_ws,
                    &hello_frame,
                    &hello,
                    &hub_orig,
                    &mut epoch_rx,
                )
                .await
        });

        // Await initial Ready (flags==0) + LeaseGrant.
        let mut got_lg = false;
        while !got_lg {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), client_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Message::Binary(raw) = msg
                && SessionStreamFrame::decode(raw.as_ref()).unwrap().kind
                    == SessionStreamFrameKind::Control
            {
                got_lg = true;
            }
        }

        // Migration #1 (`DirectUdp -> OrgRelayUdp`): even though initial admission grant is
        // unexpired AND Ready had flags==0, origin probes fallback `"stream_migrate"`, succeeds
        // immediately, and caches `MigrationProof`!
        let relay_view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.1".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![serde_json::from_value::<PeerInfo>(serde_json::json!({
                "node_id": "peer-87c",
                "name": "peer-87c",
                "org": "primary",
                "overlay_ip": "100.64.0.2",
                "online": true,
                "connection": "relay",
                "relay_kind": "org",
                "rtt_ms": 22,
                "last_seen_ms": 1
            }))
            .unwrap()],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        for _ in 0..4 {
            let _ = rt_orig.carrier_hub().evaluate_overlay_view(&relay_view);
        }
        let d1 = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
        while tokio::time::Instant::now() < d1 && accepted_migration_proofs.load(Ordering::SeqCst) < 1
        {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(
            accepted_migration_proofs.load(Ordering::SeqCst),
            1,
            "origin MUST automatically probe & succeed against unflagged 87c82a733 target"
        );
        let rejects_after_mig1 = rejected_legacy_attempts.load(Ordering::SeqCst);
        assert_eq!(rejects_after_mig1, 1);

        // Migration #2 (`OrgRelayUdp -> TurnUdp`): MUST reuse cached `MigrationProof` directly
        // with ZERO additional legacy rejections!
        let gen2 = rt_orig
            .carrier_hub()
            .force_test_migration(SessionCarrierKind::TurnUdp);
        assert!(gen2 >= 2);
        let d2 = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
        while tokio::time::Instant::now() < d2 && accepted_migration_proofs.load(Ordering::SeqCst) < 2
        {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(accepted_migration_proofs.load(Ordering::SeqCst), 2);
        assert_eq!(
            rejected_legacy_attempts.load(Ordering::SeqCst),
            rejects_after_mig1,
            "second migration MUST use cached MigrationProof without repeating failed legacy probe"
        );

        let _ = client_ws.send(Message::Close(None)).await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), proxy_task).await;
        baseline_server.abort();
        p_ot.abort();
        p_to.abort();
        drop(rt_orig);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn cancelled_dials_clean_up_router_sinks_and_never_exhaust_client_port_pool() {
        use bytes::Bytes;
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tunnel_core::overlay::service_udp_demux::SESSION_QUIC_UDP_PORT;

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();

        let (_tx_a, rx_a) = tokio::sync::watch::channel(empty_view());
        let rt_a = SessionTransportRuntime::start_for_overlay_with_tenant(rx_a, tenant, false)
            .expect("start A");
        let demux_a = rt_a.demux();
        let demux_b = tunnel_core::overlay::service_udp_demux::ServiceUdpDemux::new(64);
        demux_a.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_b.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));

        // Responder that answers cert probes with a valid-format fingerprint, then drops QUIC
        // Initial packets so `connect_enforcing_safety` stays parked AFTER `quic_sinks.insert`!
        let quic_packet_seen = Arc::new(tokio::sync::Notify::new());
        let quic_seen_srv = Arc::clone(&quic_packet_seen);
        let allow_real_server = Arc::new(AtomicBool::new(false));
        let allow_srv = Arc::clone(&allow_real_server);
        let mut b_in = demux_b.register_service(SESSION_QUIC_UDP_PORT, 256).unwrap();
        let fake_fp = "a".repeat(64);
        let blackhole_responder = tokio::spawn(async move {
            while let Some(dgram) = b_in.recv().await {
                if allow_srv.load(Ordering::Acquire) {
                    break;
                }
                if dgram.payload.starts_with(overlay_wired::MAGIC_CERT_HELLO) {
                    let mut reply = Vec::with_capacity(
                        overlay_wired::MAGIC_CERT_REPLY.len() + fake_fp.len(),
                    );
                    reply.extend_from_slice(overlay_wired::MAGIC_CERT_REPLY);
                    reply.extend_from_slice(fake_fp.as_bytes());
                    let _ = dgram.reply_tx.try_send(Bytes::from(reply));
                } else {
                    quic_seen_srv.notify_one();
                }
            }
        });

        let da1 = Arc::clone(&demux_a);
        let db1 = Arc::clone(&demux_b);
        let p_ab = tokio::spawn(async move {
            while let Some(out) = da1.next_verified_outbound().await {
                let _ = db1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let da2 = Arc::clone(&demux_a);
        let db2 = Arc::clone(&demux_b);
        let p_ba = tokio::spawn(async move {
            while let Some(out) = db2.next_verified_outbound().await {
                let _ = da2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let dialer = rt_a.dialer();
        // Cancel 12 consecutive dials strictly AFTER `quic_sinks.insert` + QUIC Initial send
        // (strictly > 8-port `SESSION_QUIC_CLIENT_PORT_POOL`!) -> ZERO leaked sinks or waiters!
        for _ in 0..12 {
            let d = Arc::clone(&dialer);
            let target_hex = node_b.to_hex();
            let dial_fut = d.get_or_dial_peer(&target_hex);
            tokio::select! {
                _ = dial_fut => panic!("blackholed QUIC handshake should not succeed"),
                _ = quic_packet_seen.notified() => {}
            }
            assert_eq!(
                dialer.router_counts(),
                (0, 0),
                "cancelled dial MUST immediately remove provisional quic_sinks and cert_waiters"
            );
        }

        // Now bring up a real QUIC server on `demux_b` -> 13th dial MUST succeed cleanly!
        allow_real_server.store(true, Ordering::Release);
        blackhole_responder.abort();
        let _ = blackhole_responder.await;
        demux_b.unregister_service(SESSION_QUIC_UDP_PORT);
        let real_srv = spawn_custom_test_quic_server(Arc::clone(&demux_b), |_s, _r| async {});
        let lease = dialer
            .get_or_dial_peer(&node_b.to_hex())
            .await
            .expect("13th dial after 12 cancellations MUST succeed without port exhaustion");
        drop(lease);
        real_srv.abort();
        p_ab.abort();
        p_ba.abort();
        drop(rt_a);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn account_transition_cancels_backpressured_ws_cutover_promptly() {
        use futures::StreamExt;
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tunnel_core::localapi::PeerInfo;
        use tunnel_core::localapi::session_stream::{
            SessionStreamControl, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamReady, SessionStreamRole,
        };

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_a.to_hex()));

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let epoch_1 = primary.on_account_transition("user-r9-cutover", "init");
        let (prep_id, _) = primary
            .session_stream
            .prepare_outbound_session_grant(epoch_1, "user-r9-cutover", now_ms)
            .unwrap();
        primary
            .session_stream
            .bind_prepared_outbound_session_grant(
                epoch_1,
                "user-r9-cutover",
                prep_id,
                &node_b.to_hex(),
                "g-r9-cutover",
                now_ms + 60_000,
                now_ms,
            )
            .unwrap();

        let (_tx_orig, rx_orig) = tokio::sync::watch::channel(empty_view());
        let rt_orig =
            SessionTransportRuntime::start_for_overlay_with_tenant(rx_orig, tenant, false)
                .expect("start origin");
        let demux_orig = rt_orig.demux();
        let demux_srv = tunnel_core::overlay::service_udp_demux::ServiceUdpDemux::new(64);
        demux_orig.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_srv.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let d_o1 = Arc::clone(&demux_orig);
        let d_s1 = Arc::clone(&demux_srv);
        let p_os = tokio::spawn(async move {
            while let Some(out) = d_o1.next_verified_outbound().await {
                let _ = d_s1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let d_o2 = Arc::clone(&demux_orig);
        let d_s2 = Arc::clone(&demux_srv);
        let p_so = tokio::spawn(async move {
            while let Some(out) = d_s2.next_verified_outbound().await {
                let _ = d_o2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let mig_cutover_started = Arc::new(tokio::sync::Notify::new());
        let mig_stream_closed = Arc::new(AtomicBool::new(false));
        let started_srv = Arc::clone(&mig_cutover_started);
        let closed_srv = Arc::clone(&mig_stream_closed);
        let srv = spawn_custom_test_quic_server(Arc::clone(&demux_srv), move |mut s, mut r| {
            let started_c = Arc::clone(&started_srv);
            let closed_c = Arc::clone(&closed_srv);
            async move {
                let Ok(Ok(Some(raw_hdr))) = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    overlay_wired::read_quic_len_frame(&mut r),
                )
                .await else {
                    return;
                };
                let req: SessionQuicRpcRequest = serde_json::from_slice(&raw_hdr).unwrap();
                let SessionQuicRpcRequest::Stream {
                    hello_wire,
                    resume_lease,
                    ..
                } = req
                else {
                    return;
                };
                let hf = SessionStreamFrame::decode(&hello_wire).unwrap();
                let ready_payload = serde_json::to_vec(&SessionStreamReady {
                    initial_offset: 0,
                    granted_credit_bytes: 65_536,
                })
                .unwrap();
                let mut ready_frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Ready,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    ready_payload,
                );
                ready_frame.flags |= READY_FRAME_FLAG_STREAM_MIGRATION_PROOF;
                let _ = overlay_wired::write_quic_len_frame(&mut s, &ready_frame.encode().unwrap())
                    .await;
                if resume_lease.is_some() {
                    // Emit a large 16 KiB Output frame BEFORE LeaseGrant so `promoted_frames`
                    // exceeds the tiny 256-byte duplex buffer and blocks `ws.send()` inside
                    // `apply_migrated_cutover`!
                    let big_out = SessionStreamFrame::output(
                        hf.account_epoch,
                        hf.stream_id,
                        1,
                        0,
                        &vec![b'Q'; 16 * 1024],
                    );
                    let _ =
                        overlay_wired::write_quic_len_frame(&mut s, &big_out.encode().unwrap())
                            .await;
                }
                let lg = SessionStreamFrame::new(
                    SessionStreamFrameKind::Control,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    serde_json::to_vec(&SessionStreamControl::LeaseGrant {
                        writer_gen: 1,
                        binding_gen: if resume_lease.is_some() { 2 } else { 1 },
                        binding_id: uuid::Uuid::new_v4(),
                        confirmed_input_offset: 0,
                    })
                    .unwrap(),
                );
                let _ = overlay_wired::write_quic_len_frame(&mut s, &lg.encode().unwrap()).await;
                if resume_lease.is_some() {
                    started_c.notify_one();
                    while let Ok(Some(_)) = overlay_wired::read_quic_len_frame(&mut r).await {}
                    closed_c.store(true, Ordering::SeqCst);
                } else {
                    while let Ok(Some(_)) = overlay_wired::read_quic_len_frame(&mut r).await {}
                }
            }
        });

        // Tiny 256-byte duplex channel so pausing reads on `client_ws` immediately backpressures
        // `apply_migrated_cutover`'s `ws.send`!
        let (ws_a, ws_b) = tokio::io::duplex(256);
        let mut client_ws = WebSocketStream::from_raw_socket(ws_a, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(ws_b, Role::Server, None).await;
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: uuid::Uuid::new_v4(),
            host_incarnation: uuid::Uuid::new_v4(),
            role: SessionStreamRole::Writer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            epoch_1,
            uuid::Uuid::new_v4(),
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let dialer = rt_orig.dialer();
        let hub_orig = Arc::clone(&primary.session_stream);
        let mut epoch_rx = primary.session_stream.subscribe_account_epoch();
        let proxy_task = tokio::spawn(async move {
            dialer
                .proxy_ws_stream(
                    &mut server_ws,
                    &hello_frame,
                    &hello,
                    &hub_orig,
                    &mut epoch_rx,
                )
                .await
        });

        // Drain initial Ready + LeaseGrant, then STOP reading `client_ws` to stall WS writes!
        let mut got_lg = false;
        while !got_lg {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), client_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Message::Binary(raw) = msg
                && SessionStreamFrame::decode(raw.as_ref()).unwrap().kind
                    == SessionStreamFrameKind::Control
            {
                got_lg = true;
            }
        }

        // Trigger migration -> enters `apply_migrated_cutover` and parks on backpressured `ws.send`!
        let relay_view = OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.1".into()),
            self_ip6: None,
            overlay_socks5_port: None,
            peers: vec![serde_json::from_value::<PeerInfo>(serde_json::json!({
                "node_id": "peer-cutover",
                "name": "peer-cutover",
                "org": "primary",
                "overlay_ip": "100.64.0.2",
                "online": true,
                "connection": "relay",
                "relay_kind": "org",
                "rtt_ms": 22,
                "last_seen_ms": 1
            }))
            .unwrap()],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };
        for _ in 0..4 {
            let _ = rt_orig.carrier_hub().evaluate_overlay_view(&relay_view);
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            mig_cutover_started.notified(),
        )
        .await
        .expect("migration cutover must start");
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        // Fire account transition while `client_ws` is still unread/backpressured!
        // Assert replacement QUIC stream closes STRICTLY BEFORE `proxy_task` finishes its
        // 500ms bounded `ws.close(None)` (proving release-before-WS-close ordering — Board A R10 P2)!
        let _epoch_2 = primary.on_account_transition("user-r9-other", "switch_during_cutover");
        let closed_before_ws_close = tokio::time::Instant::now();
        let pre_close_dl = closed_before_ws_close + std::time::Duration::from_millis(350);
        while tokio::time::Instant::now() < pre_close_dl
            && !mig_stream_closed.load(Ordering::SeqCst)
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            mig_stream_closed.load(Ordering::SeqCst),
            "cancelled cutover MUST close/release replacement QUIC stream BEFORE bounded 500ms WS close completes"
        );
        assert!(
            !proxy_task.is_finished()
                || closed_before_ws_close.elapsed() < std::time::Duration::from_millis(450),
            "replacement stream closure must be observed while WS close is still blocked or faster than 500ms timeout"
        );

        tokio::time::timeout(std::time::Duration::from_secs(2), proxy_task)
            .await
            .expect("account transition MUST cancel backpressured WS cutover promptly")
            .unwrap()
            .unwrap();

        drop(client_ws);
        srv.abort();
        p_os.abort();
        p_so.abort();
        drop(rt_orig);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn observer_migration_keeps_unknown_until_post_expiry_probe_on_87c82a733() {
        use crate::ssh_persist::local_stream::verify_remote_stream_migration_signature;
        use futures::{SinkExt, StreamExt};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tunnel_core::localapi::session_stream::{
            SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello, SessionStreamReady,
            SessionStreamRole,
        };

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_a.to_hex()));

        // Short 2_350 ms grant (2_000 ms cache margin + 350 ms usable window) so Migration #1
        // runs BEFORE expiry with ordinary `"stream"` proof and Migration #2 runs AFTER expiry
        // proving Observer did NOT prematurely lock into `LegacyStreamProof` (`Board C R10-P1`)!
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let epoch_1 = primary.on_account_transition("user-r10-obs", "init");
        let (prep_id, pub_str) = primary
            .session_stream
            .prepare_outbound_session_grant(epoch_1, "user-r10-obs", now_ms)
            .unwrap();
        primary
            .session_stream
            .bind_prepared_outbound_session_grant(
                epoch_1,
                "user-r10-obs",
                prep_id,
                &node_b.to_hex(),
                "g-r10-obs",
                now_ms + 2_350,
                now_ms,
            )
            .unwrap();

        let (_tx_orig, rx_orig) = tokio::sync::watch::channel(empty_view());
        let rt_orig =
            SessionTransportRuntime::start_for_overlay_with_tenant(rx_orig, tenant, false)
                .expect("start origin");
        let demux_orig = rt_orig.demux();
        let demux_target = tunnel_core::overlay::service_udp_demux::ServiceUdpDemux::new(64);
        demux_orig.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_target.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let d_o1 = Arc::clone(&demux_orig);
        let d_t1 = Arc::clone(&demux_target);
        let p_ot = tokio::spawn(async move {
            while let Some(out) = d_o1.next_verified_outbound().await {
                let _ = d_t1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let d_o2 = Arc::clone(&demux_orig);
        let d_t2 = Arc::clone(&demux_target);
        let p_to = tokio::spawn(async move {
            while let Some(out) = d_t2.next_verified_outbound().await {
                let _ = d_o2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let ordinary_stream_opens = Arc::new(AtomicUsize::new(0));
        let migration_proof_opens = Arc::new(AtomicUsize::new(0));
        let ord_srv = Arc::clone(&ordinary_stream_opens);
        let mig_srv = Arc::clone(&migration_proof_opens);
        let pub_srv = pub_str.clone();
        // Exact `87c82a733` target: Ready omits capability flag (`flags == 0`); accepts
        // `is_migration: false` + `resume_lease: None` via `"stream"`, AND accepts
        // `is_migration: true` via `"stream_migrate"` after admission grant expires!
        let srv = spawn_custom_test_quic_server(Arc::clone(&demux_target), move |mut s, mut r| {
            let ord_c = Arc::clone(&ord_srv);
            let mig_c = Arc::clone(&mig_srv);
            let pub_c = pub_srv.clone();
            async move {
                let Ok(Ok(Some(raw_hdr))) = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    overlay_wired::read_quic_len_frame(&mut r),
                )
                .await else {
                    return;
                };
                let req: SessionQuicRpcRequest = serde_json::from_slice(&raw_hdr).unwrap();
                let SessionQuicRpcRequest::Stream {
                    hello_wire,
                    grant_id,
                    grant_sig_b64,
                    grant_nonce,
                    resume_lease,
                    is_migration,
                    ..
                } = req
                else {
                    return;
                };
                assert!(resume_lease.is_none(), "observer stream has resume_lease=None");
                let hf = SessionStreamFrame::decode(&hello_wire).unwrap();
                let hello: SessionStreamHello = serde_json::from_slice(&hf.payload).unwrap();
                if is_migration {
                    verify_remote_stream_migration_signature(
                        &pub_c,
                        &grant_sig_b64,
                        &grant_id,
                        node_a,
                        tenant,
                        hf.stream_id,
                        hello.session_id,
                        &grant_nonce,
                    )
                    .expect("observer post-expiry migration MUST present valid stream_migrate proof");
                    mig_c.fetch_add(1, Ordering::SeqCst);
                } else {
                    ord_c.fetch_add(1, Ordering::SeqCst);
                }
                let ready_payload = serde_json::to_vec(&SessionStreamReady {
                    initial_offset: 0,
                    granted_credit_bytes: 65_536,
                })
                .unwrap();
                // Exact `87c82a733`: flags == 0!
                let ready_frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Ready,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    ready_payload,
                );
                let _ = overlay_wired::write_quic_len_frame(&mut s, &ready_frame.encode().unwrap())
                    .await;
                while let Ok(Some(_)) = overlay_wired::read_quic_len_frame(&mut r).await {}
            }
        });

        let (ws_a, ws_b) = tokio::io::duplex(64 * 1024);
        let mut client_ws = WebSocketStream::from_raw_socket(ws_a, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(ws_b, Role::Server, None).await;
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: uuid::Uuid::new_v4(),
            host_incarnation: uuid::Uuid::new_v4(),
            role: SessionStreamRole::Observer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            epoch_1,
            uuid::Uuid::new_v4(),
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let dialer = rt_orig.dialer();
        let hub_orig = Arc::clone(&primary.session_stream);
        let mut epoch_rx = primary.session_stream.subscribe_account_epoch();
        let proxy_task = tokio::spawn(async move {
            dialer
                .proxy_ws_stream(
                    &mut server_ws,
                    &hello_frame,
                    &hello,
                    &hub_orig,
                    &mut epoch_rx,
                )
                .await
        });

        // Wait for initial Ready on Observer stream.
        let msg = tokio::time::timeout(std::time::Duration::from_secs(3), client_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(msg, Message::Binary(_)));
        assert_eq!(ordinary_stream_opens.load(Ordering::SeqCst), 1);

        // Migration #1 BEFORE admission grant expires: Observer sends ordinary `"stream"` proof
        // with `resume_lease: None`, succeeds, and MUST preserve `Unknown` (NOT `LegacyStreamProof`)!
        let _ = rt_orig
            .carrier_hub()
            .force_test_migration(SessionCarrierKind::OrgRelayUdp);
        let d1 = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < d1 && ordinary_stream_opens.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            ordinary_stream_opens.load(Ordering::SeqCst),
            2,
            "observer pre-expiry migration #1 must succeed via ordinary stream proof"
        );

        // Wait past the 2_350 ms grant expiry so ordinary admission proof is expired!
        tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;

        // Migration #2 AFTER admission grant expiry: because Migration #1 kept `Unknown`,
        // Observer MUST automatically fall back to `"stream_migrate"` and succeed!
        let _ = rt_orig
            .carrier_hub()
            .force_test_migration(SessionCarrierKind::TurnUdp);
        let d2 = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < d2 && migration_proof_opens.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            migration_proof_opens.load(Ordering::SeqCst),
            1,
            "observer post-expiry migration #2 MUST succeed via stream_migrate fallback"
        );

        let _ = client_ws.send(Message::Close(None)).await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), proxy_task).await;
        srv.abort();
        p_ot.abort();
        p_to.abort();
        drop(rt_orig);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }

    #[cfg(all(
        unix,
        feature = "ssh-server",
        any(feature = "overlay-l3", feature = "overlay-netstack")
    ))]
    #[tokio::test]
    async fn account_transition_cancels_backpressured_quic_write_and_resets_stream() {
        use futures::{SinkExt, StreamExt};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tunnel_core::localapi::session_stream::{
            SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello, SessionStreamReady,
            SessionStreamRole,
        };

        let empty_view = || OverlayView {
            path_trials: None,
            self_ip: None,
            self_ip6: None,
            overlay_socks5_port: None,
            peers: Vec::new(),
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            derp_inbound_drops: None,
            services: Vec::new(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let primary = match crate::local_http_api::primary_hub() {
            Some(h) => h,
            None => {
                let h = crate::local_http_api::test_hub_for_crate(tmp.path());
                crate::local_http_api::set_primary_hub(Arc::clone(&h));
                h
            }
        };

        let tenant = meshharbor_id::ObjectId::new();
        let node_a = meshharbor_id::ObjectId::new();
        let node_b = meshharbor_id::ObjectId::new();
        let prev_tenant = primary.session_stream.local_tenant_id();
        let prev_agent = primary.session_stream.local_agent_id();
        primary
            .session_stream
            .set_local_tenant_id(Some(tenant.to_hex()));
        primary
            .session_stream
            .set_local_agent_id(Some(node_a.to_hex()));

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let epoch_1 = primary.on_account_transition("user-r10-qwrite", "init");
        let (prep_id, _) = primary
            .session_stream
            .prepare_outbound_session_grant(epoch_1, "user-r10-qwrite", now_ms)
            .unwrap();
        primary
            .session_stream
            .bind_prepared_outbound_session_grant(
                epoch_1,
                "user-r10-qwrite",
                prep_id,
                &node_b.to_hex(),
                "g-r10-qwrite",
                now_ms + 60_000,
                now_ms,
            )
            .unwrap();

        let (_tx_orig, rx_orig) = tokio::sync::watch::channel(empty_view());
        let rt_orig =
            SessionTransportRuntime::start_for_overlay_with_tenant(rx_orig, tenant, false)
                .expect("start origin");
        let demux_orig = rt_orig.demux();
        let demux_srv = tunnel_core::overlay::service_udp_demux::ServiceUdpDemux::new(64);
        demux_orig.upsert_active_peer(tenant, node_b, Ipv4Addr::new(100, 64, 0, 2));
        demux_srv.upsert_active_peer(tenant, node_a, Ipv4Addr::new(100, 64, 0, 1));
        let d_o1 = Arc::clone(&demux_orig);
        let d_s1 = Arc::clone(&demux_srv);
        let p_os = tokio::spawn(async move {
            while let Some(out) = d_o1.next_verified_outbound().await {
                let _ = d_s1.dispatch_ingress(
                    tenant,
                    node_a,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });
        let d_o2 = Arc::clone(&demux_orig);
        let d_s2 = Arc::clone(&demux_srv);
        let p_so = tokio::spawn(async move {
            while let Some(out) = d_s2.next_verified_outbound().await {
                let _ = d_o2.dispatch_ingress(
                    tenant,
                    node_b,
                    out.remote_port,
                    out.binding.local_service_port,
                    out.is_v6,
                    out.payload,
                );
            }
        });

        let saw_reset_stream = Arc::new(AtomicBool::new(false));
        let reset_srv = Arc::clone(&saw_reset_stream);
        // Server reads initial header, emits Ready, and intentionally NEVER reads further bytes
        // from `r` so Quinn's stream flow-control window saturates and `write_quic_len_frame`
        // blocks inside `write_all`; meanwhile `r.received_reset()` observes `RESET_STREAM`!
        let srv = spawn_custom_test_quic_server(Arc::clone(&demux_srv), move |mut s, mut r| {
            let reset_c = Arc::clone(&reset_srv);
            async move {
                let Ok(Ok(Some(raw_hdr))) = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    overlay_wired::read_quic_len_frame(&mut r),
                )
                .await else {
                    return;
                };
                let SessionQuicRpcRequest::Stream { hello_wire, .. } =
                    serde_json::from_slice(&raw_hdr).unwrap()
                else {
                    return;
                };
                let hf = SessionStreamFrame::decode(&hello_wire).unwrap();
                let ready_payload = serde_json::to_vec(&SessionStreamReady {
                    initial_offset: 0,
                    granted_credit_bytes: 65_536,
                })
                .unwrap();
                let ready_frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Ready,
                    hf.account_epoch,
                    hf.stream_id,
                    1,
                    ready_payload,
                );
                let _ = overlay_wired::write_quic_len_frame(&mut s, &ready_frame.encode().unwrap())
                    .await;
                // Do NOT read further frames from `r`; only observe `RESET_STREAM`!
                if let Ok(Some(_code)) = r.received_reset().await {
                    reset_c.store(true, Ordering::SeqCst);
                }
            }
        });

        let (ws_a, ws_b) = tokio::io::duplex(512 * 1024);
        let mut client_ws = WebSocketStream::from_raw_socket(ws_a, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(ws_b, Role::Server, None).await;
        let stream_id = uuid::Uuid::new_v4();
        // Observer role (`tracked_lease == None`) bypasses the 2 MiB writer retention cap so we
        // saturate the underlying QUIC send window directly (`Board A R10-P1`)!
        let hello = SessionStreamHello {
            agent_id: node_b.to_hex(),
            session_id: uuid::Uuid::new_v4(),
            host_incarnation: uuid::Uuid::new_v4(),
            role: SessionStreamRole::Observer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            epoch_1,
            stream_id,
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        let dialer = rt_orig.dialer();
        let hub_orig = Arc::clone(&primary.session_stream);
        let mut epoch_rx = primary.session_stream.subscribe_account_epoch();
        let proxy_task = tokio::spawn(async move {
            dialer
                .proxy_ws_stream(
                    &mut server_ws,
                    &hello_frame,
                    &hello,
                    &hub_orig,
                    &mut epoch_rx,
                )
                .await
        });

        let msg = tokio::time::timeout(std::time::Duration::from_secs(3), client_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(msg, Message::Binary(_)));

        // Flood large binary frames until the QUIC stream send window is completely saturated
        // and `proxy_task` parks inside `write_quic_len_frame_cancellable`!
        let big_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Control,
            epoch_1,
            stream_id,
            1,
            vec![b'Z'; 128 * 1024],
        )
        .encode()
        .unwrap();
        let feeder = tokio::spawn(async move {
            for _ in 0..48 {
                if client_ws
                    .send(Message::Binary(big_frame.clone().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            client_ws
        });
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        assert!(
            !proxy_task.is_finished(),
            "proxy_task must remain blocked in backpressured QUIC write before transition"
        );

        // Fire account transition -> MUST immediately cancel the blocked QUIC write, send
        // `RESET_STREAM` (never resume partial frame!), and exit promptly!
        let _epoch_2 = primary.on_account_transition("user-r10-other", "switch_during_quic_write");
        tokio::time::timeout(std::time::Duration::from_secs(2), proxy_task)
            .await
            .expect("account transition MUST cancel backpressured QUIC write promptly")
            .unwrap()
            .unwrap();

        let reset_dl = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < reset_dl && !saw_reset_stream.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            saw_reset_stream.load(Ordering::SeqCst),
            "cancelled backpressured QUIC write MUST reset stream via RESET_STREAM"
        );

        feeder.abort();
        srv.abort();
        p_os.abort();
        p_so.abort();
        drop(rt_orig);
        primary.session_stream.set_local_tenant_id(prev_tenant);
        primary.session_stream.set_local_agent_id(prev_agent);
    }
}
