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
    CarrierSignalHook, CarrierStreamSignal, LocalSessionStreamHub,
};

/// Sole authoritative migration owner token for the daemon's `SessionCarrierSupervisor`.
pub const SESSION_CARRIER_OWNER_TOKEN: u64 = 1;

/// Dedicated internal overlay UDP reply port used by outbound session QUIC clients.
pub const SESSION_QUIC_CLIENT_PORT: u16 = 19095;

/// Alternating internal overlay UDP reply port used for zero-crosstalk make-before-break
/// QUIC carrier migration (`Board A F6`).
pub const SESSION_QUIC_MIGRATION_CLIENT_PORT: u16 = 19096;

/// Authenticated remote peer + caller identity context propagated from `ServiceUdpDemux`
/// `PeerBinding` into target-daemon session Open/Control/Stream handlers (`Board A N4`, `Board C #1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteQuicCallerContext {
    pub local_tenant_id: meshharbor_id::ObjectId,
    pub peer_tenant_id: meshharbor_id::ObjectId,
    pub peer_agent_id: meshharbor_id::ObjectId,
    pub caller_principal_id: String,
}

/// Authoritative writer lease coordinates forwarded during make-before-break QUIC
/// stream migration (`Board A F6`, `F13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicResumeLease {
    pub writer_gen: u64,
    pub binding_gen: u64,
    pub binding_id: uuid::Uuid,
}

/// Wire RPC request header written as the first length-prefixed frame on every accepted
/// session QUIC bidirectional stream (`Board A F6`, `N4`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionQuicRpcRequest {
    Open {
        body_json: serde_json::Value,
        #[serde(default)]
        caller_principal_id: String,
    },
    Control {
        body_json: serde_json::Value,
        #[serde(default)]
        caller_principal_id: String,
    },
    Stream {
        hello_wire: Vec<u8>,
        #[serde(default)]
        caller_principal_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_lease: Option<QuicResumeLease>,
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
            let _ = self.migration_tx.send(next_applied);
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
    caller_principal_id: String,
) -> (StatusCode, serde_json::Value) {
    if let Some(obj) = body_json.as_object_mut() {
        obj.remove("account_epoch");
    }
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        if let Some(dialer) = overlay_wired::primary_dialer() {
            return dialer
                .rpc_open(target_agent_id, body_json, caller_principal_id)
                .await;
        }
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let _ = (body_json, caller_principal_id);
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
    caller_principal_id: String,
) -> (StatusCode, serde_json::Value) {
    if let Some(obj) = body_json.as_object_mut() {
        obj.remove("account_epoch");
    }
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        if let Some(dialer) = overlay_wired::primary_dialer() {
            return dialer
                .rpc_control(target_agent_id, body_json, caller_principal_id)
                .await;
        }
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let _ = (body_json, caller_principal_id);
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
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use futures::{SinkExt, StreamExt};
    use meshharbor_id::ObjectId;
    use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_util::sync::CancellationToken;
    use tunnel_core::localapi::session_stream::{
        DEFAULT_INITIAL_CREDIT_BYTES, HostStreamFlowController, MAX_HOST_PENDING_OUTPUT_BYTES,
        SessionStreamControl, SessionStreamError, SessionStreamFrame, SessionStreamFrameKind,
        SessionStreamHello, SessionStreamReady, SessionStreamRole,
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
    const MAGIC_CERT_HELLO: &[u8; 6] = b"\x00MHSQ\x01";
    const MAGIC_CERT_REPLY: &[u8; 6] = b"\x00MHSQ\x02";
    const MAX_QUIC_RPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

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

    /// RAII lease holding one active stream on a [`ManagedPeerConnection`].
    /// While `active_streams > 0`, carrier migration keeps the superseded endpoint alive
    /// so live streams can finish make-before-break handover without disconnection (`Board A F6`).
    struct PeerStreamLease {
        managed: Arc<ManagedPeerConnection>,
    }

    impl PeerStreamLease {
        fn acquire(managed: Arc<ManagedPeerConnection>) -> Self {
            managed.active_streams.fetch_add(1, Ordering::AcqRel);
            Self { managed }
        }

        fn conn(&self) -> &SessionQuicConnection {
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

        async fn get_or_dial_peer(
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

            // Pick a client UDP port not currently occupied by an active draining connection
            // for this peer so make-before-break migration has zero UDP crosstalk (`Board A F6`).
            let preferred_port = if active_migration_gen.is_multiple_of(2) {
                SESSION_QUIC_CLIENT_PORT
            } else {
                SESSION_QUIC_MIGRATION_CLIENT_PORT
            };
            let alt_port = if preferred_port == SESSION_QUIC_CLIENT_PORT {
                SESSION_QUIC_MIGRATION_CLIENT_PORT
            } else {
                SESSION_QUIC_CLIENT_PORT
            };

            // Fast path: reuse an existing open QUIC connection matching active epoch & migration_gen.
            let mut occupied_port: Option<u16> = None;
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
                    occupied_port = Some(existing.client_port);
                    if existing.active_streams.load(Ordering::Acquire) == 0 {
                        if let Some(old) = pool.remove(&target_oid) {
                            old.mark_retired_and_close_if_idle(b"carrier_or_epoch_migrated");
                        }
                        occupied_port = None;
                    }
                }
            }
            {
                let mut draining = self.draining_peers.lock().await;
                draining.retain(|p| {
                    p.close_if_retired_and_idle(b"carrier_migrated_drained");
                    !p.closed.load(Ordering::Acquire)
                });
                if occupied_port.is_none() {
                    occupied_port = draining
                        .iter()
                        .find(|p| p.peer_oid == target_oid && !p.closed.load(Ordering::Acquire))
                        .map(|p| p.client_port);
                }
            }
            let client_port = if occupied_port == Some(preferred_port) {
                alt_port
            } else {
                preferred_port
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
            //    and dial 1-RTT QUIC (`OperationSafety::Mutating`).
            let dial_token = self.next_dial_token.fetch_add(1, Ordering::AcqRel).max(1);
            let sink_key = (target_oid, peer_epoch, client_port);
            let (peer_in_tx, peer_in_rx) = mpsc::channel(128);
            {
                let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                r.quic_sinks.insert(sink_key, (dial_token, peer_in_tx));
            }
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
                    remove_sink_if_token_matches(&self.router, sink_key, dial_token);
                    return Err(format!("failed creating outbound QUIC endpoint: {e}"));
                }
            };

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
                    endpoint.close(0u32.into(), b"connect_failed");
                    remove_sink_if_token_matches(&self.router, sink_key, dial_token);
                    return Err(format!("QUIC peer connect failed: {e}"));
                }
                Err(_) => {
                    endpoint.close(0u32.into(), b"connect_timeout");
                    remove_sink_if_token_matches(&self.router, sink_key, dial_token);
                    return Err("QUIC peer connect timed out".to_string());
                }
            };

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

            let mut pool = self.outbound_peers.lock().await;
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

        /// Execute a remote `Open` RPC over an authenticated QUIC `Control` stream.
        pub async fn rpc_open(
            &self,
            target_agent_id: &str,
            body_json: serde_json::Value,
            caller_principal_id: String,
        ) -> (StatusCode, serde_json::Value) {
            self.execute_unary_rpc(
                target_agent_id,
                SessionQuicRpcRequest::Open {
                    body_json,
                    caller_principal_id,
                },
            )
            .await
        }

        /// Execute a remote `Control` RPC over an authenticated QUIC `Control` stream.
        pub async fn rpc_control(
            &self,
            target_agent_id: &str,
            body_json: serde_json::Value,
            caller_principal_id: String,
        ) -> (StatusCode, serde_json::Value) {
            self.execute_unary_rpc(
                target_agent_id,
                SessionQuicRpcRequest::Control {
                    body_json,
                    caller_principal_id,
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

        /// Proxy a local WebSocket interactive session stream bidirectionally over a
        /// prioritized authenticated QUIC `Stream` RPC to `hello.agent_id`, enforcing
        /// dial-time account-epoch fencing (`Board A F7`) and make-before-break carrier
        /// migration preserving writer lease bindings & confirmed offsets (`Board A F6`).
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
            // Capture initiating account epoch STRICTLY BEFORE dialing or forwarding Hello (`Board A F7`)!
            let expected_epoch = hello_frame.account_epoch;
            if *epoch_rx.borrow() != expected_epoch {
                let _ = ws.close(None).await;
                return Err(
                    "account_epoch_changed: account transitioned before dialing remote peer".into(),
                );
            }
            let caller_principal_id = hub.active_principal_id();
            if caller_principal_id.is_empty() {
                let _ = ws.close(None).await;
                return Err(
                    "remote_principal_required: local active principal is empty".into(),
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
                                let _ = ws.close(None).await;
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
                let _ = ws.close(None).await;
                return Err(
                    "account_epoch_changed: account transitioned before forwarding stream Hello"
                        .into(),
                );
            }

            let (mut send, recv) = stream_io.into_parts();
            let header = SessionQuicRpcRequest::Stream {
                hello_wire: hello_wire.clone(),
                caller_principal_id: caller_principal_id.clone(),
                resume_lease: None,
            };
            let header_bytes =
                serde_json::to_vec(&header).map_err(|e| format!("encode stream header: {e}"))?;
            write_quic_len_frame(&mut send, &header_bytes)
                .await
                .map_err(|e| format!("remote_target_unreachable: send stream hello: {e}"))?;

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

            loop {
                tokio::select! {
                    biased;
                    changed = epoch_rx.changed() => {
                        if changed.is_err() || *epoch_rx.borrow() != expected_epoch {
                            let _ = send.finish();
                            let _ = ws.close(None).await;
                            break;
                        }
                    }
                    mig_changed = mig_rx.changed() => {
                        if mig_changed.is_ok() {
                            let target_gen = mig_rx.borrow().migration_gen;
                            if target_gen > peer_lease.migration_gen() {
                                // Make-before-break migration (`Board A F6`): dial replacement QUIC
                                // connection & open replacement stream carrying `tracked_lease` BEFORE
                                // retiring the active stream or endpoint!
                                if let Ok(new_peer_lease) =
                                    self.get_or_dial_peer(&hello.agent_id).await
                                    && let Ok(new_io) =
                                        SessionStreamClass::Input.open_bi(new_peer_lease.conn()).await
                                {
                                    let (mut new_send, new_recv) = new_io.into_parts();
                                    let mig_hdr = SessionQuicRpcRequest::Stream {
                                        hello_wire: hello_wire.clone(),
                                        caller_principal_id: caller_principal_id.clone(),
                                        resume_lease: tracked_lease,
                                    };
                                    if let Ok(hdr_bytes) = serde_json::to_vec(&mig_hdr)
                                        && write_quic_len_frame(&mut new_send, &hdr_bytes).await.is_ok()
                                    {
                                        let (mut new_rx, new_reader) = spawn_quic_reader(new_recv);
                                        // Wait for replacement `Ready` (and optional `LeaseGrant` / initial frames).
                                        let mut promoted_frames: Vec<Vec<u8>> = Vec::new();
                                        let mut ready_ok = false;
                                        let mig_deadline =
                                            tokio::time::Instant::now() + Duration::from_secs(4);
                                        while tokio::time::Instant::now() < mig_deadline {
                                            let rem = mig_deadline
                                                .saturating_duration_since(tokio::time::Instant::now());
                                            match tokio::time::timeout(rem, new_rx.recv()).await {
                                                Ok(Some(Ok(Some(raw)))) => {
                                                    if let Ok(f) = SessionStreamFrame::decode(&raw) {
                                                        match f.kind {
                                                            SessionStreamFrameKind::Ready => {
                                                                ready_ok = true;
                                                                if tracked_lease.is_none() {
                                                                    break;
                                                                }
                                                            }
                                                            SessionStreamFrameKind::Control => {
                                                                if let Ok(
                                                                    SessionStreamControl::LeaseGrant {
                                                                        writer_gen,
                                                                        binding_gen,
                                                                        binding_id,
                                                                        ..
                                                                    },
                                                                ) = serde_json::from_slice::<
                                                                    SessionStreamControl,
                                                                >(
                                                                    &f.payload
                                                                ) {
                                                                    tracked_lease =
                                                                        Some(QuicResumeLease {
                                                                            writer_gen,
                                                                            binding_gen,
                                                                            binding_id,
                                                                        });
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
                                                                break;
                                                            }
                                                            _ => {
                                                                promoted_frames.push(raw);
                                                                if ready_ok && tracked_lease.is_none()
                                                                {
                                                                    break;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                        if ready_ok {
                                            let mut ws_ok = true;
                                            for raw in promoted_frames {
                                                if ws.send(Message::Binary(raw.into())).await.is_err()
                                                {
                                                    ws_ok = false;
                                                    break;
                                                }
                                            }
                                            if !ws_ok {
                                                new_reader.abort();
                                                let _ = new_send.finish();
                                                break;
                                            }
                                            // Atomically cut over to the replacement stream, then
                                            // cleanly retire the old stream & release `old_lease`!
                                            let mut old_send = std::mem::replace(&mut send, new_send);
                                            let old_reader =
                                                std::mem::replace(&mut reader_handle, new_reader);
                                            quic_in_rx = new_rx;
                                            let old_peer_lease =
                                                std::mem::replace(&mut peer_lease, new_peer_lease);
                                            old_reader.abort();
                                            let close = SessionStreamFrame::new(
                                                SessionStreamFrameKind::Close,
                                                hello_frame.account_epoch,
                                                hello_frame.stream_id,
                                                0,
                                                b"carrier_migrated".to_vec(),
                                            );
                                            let _ = write_session_frame_quic(&mut old_send, &close)
                                                .await;
                                            let _ = old_send.finish();
                                            drop(old_peer_lease);
                                        } else {
                                            new_reader.abort();
                                            let _ = new_send.finish();
                                        }
                                    }
                                }
                            }
                        }
                    }
                    maybe_remote = quic_in_rx.recv() => {
                        match maybe_remote {
                            Some(Ok(Some(raw))) => {
                                if let Ok(frame) = SessionStreamFrame::decode(&raw) {
                                    if frame.kind == SessionStreamFrameKind::InputAck
                                        && let Ok((written_offset, _pty_ms, _sched_ms)) =
                                            frame.decode_input_ack()
                                    {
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
                                            ..
                                        }) = serde_json::from_slice::<SessionStreamControl>(
                                            &frame.payload,
                                        )
                                    {
                                        tracked_lease = Some(QuicResumeLease {
                                            writer_gen,
                                            binding_gen,
                                            binding_id,
                                        });
                                    }
                                }
                                if ws.send(Message::Binary(raw.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(None)) | None => {
                                let _ = ws.close(None).await;
                                break;
                            }
                            Some(Err(_)) => {
                                let _ = ws.close(None).await;
                                break;
                            }
                        }
                    }
                    maybe_ws = ws.next() => {
                        match maybe_ws {
                            Some(Ok(Message::Binary(raw))) => {
                                if let Ok(frame) = SessionStreamFrame::decode(raw.as_ref()) {
                                    if frame.kind == SessionStreamFrameKind::Input {
                                        self.carrier_hub.note_input_dispatched(frame.payload.len().max(1) as u64);
                                    }
                                }
                                if write_quic_len_frame(&mut send, raw.as_ref()).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Ping(p))) => {
                                let _ = ws.send(Message::Pong(p)).await;
                            }
                            Some(Ok(Message::Pong(_))) => {}
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                                let _ = send.finish();
                                break;
                            }
                            Some(Ok(_)) => {}
                        }
                    }
                }
            }
            reader_handle.abort();
            Ok(())
        }
    }

    async fn write_quic_len_frame(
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

    async fn read_quic_len_frame(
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
                caller_principal_id,
            } => {
                let remote_ctx = RemoteQuicCallerContext {
                    local_tenant_id,
                    peer_tenant_id,
                    peer_agent_id,
                    caller_principal_id,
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
                caller_principal_id,
            } => {
                let remote_ctx = RemoteQuicCallerContext {
                    local_tenant_id,
                    peer_tenant_id,
                    peer_agent_id,
                    caller_principal_id,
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
                caller_principal_id,
                resume_lease,
            } => {
                let remote_ctx = RemoteQuicCallerContext {
                    local_tenant_id,
                    peer_tenant_id,
                    peer_agent_id,
                    caller_principal_id,
                };
                handle_accepted_quic_session_stream(
                    send,
                    recv,
                    conn,
                    hello_wire,
                    remote_ctx,
                    resume_lease,
                    carrier_hub,
                )
                .await;
            }
        }
    }

    #[cfg(not(feature = "ssh-server"))]
    async fn handle_accepted_quic_session_stream(
        mut send: SessionQuicSendStream,
        _recv: SessionQuicRecvStream,
        _conn: SessionQuicConnection,
        hello_wire: Vec<u8>,
        _remote_ctx: RemoteQuicCallerContext,
        _resume_lease: Option<QuicResumeLease>,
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
    async fn handle_accepted_quic_session_stream(
        mut send: SessionQuicSendStream,
        mut recv: SessionQuicRecvStream,
        conn: SessionQuicConnection,
        hello_wire: Vec<u8>,
        remote_ctx: RemoteQuicCallerContext,
        resume_lease: Option<QuicResumeLease>,
        carrier_hub: Arc<SessionCarrierHub>,
    ) {
        use crate::ssh_persist::local_stream::{
            AbortHandleOnDrop, PendingInputQueue, build_lease_grant_frame,
            dispatch_next_pending_input, parse_process_signal, send_ipc_control,
            send_ipc_notify_policy, should_accept_promoted_lease,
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
        let mut flow = HostStreamFlowController::new(
            hello_frame.account_epoch,
            hello_frame.stream_id,
            initial_credits,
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

        // Enforce explicit remote peer + principal authorization BEFORE attaching (`Board A N4`)!
        if remote_ctx.peer_tenant_id != remote_ctx.local_tenant_id {
            send_quic_error(&mut send, &flow, "remote_tenant_mismatch".into()).await;
            let _ = send.finish();
            return;
        }
        let caller_principal = remote_ctx.caller_principal_id.trim().to_string();
        if caller_principal.is_empty() {
            send_quic_error(&mut send, &flow, "remote_principal_required".into()).await;
            let _ = send.finish();
            return;
        }
        let primary_hub = crate::local_http_api::primary_hub();
        if let Some(ref hub) = primary_hub {
            if !hub.session_stream.remote_ssh_enabled() {
                send_quic_error(&mut send, &flow, "remote_ssh_disabled".into()).await;
                let _ = send.finish();
                return;
            }
            if let Some(local_tid) = hub.session_stream.local_tenant_id()
                && !local_tid.eq_ignore_ascii_case(&remote_ctx.peer_tenant_id.to_hex())
            {
                send_quic_error(&mut send, &flow, "remote_tenant_mismatch".into()).await;
                let _ = send.finish();
                return;
            }
            if !hub
                .session_stream
                .is_remote_principal_authorized(&caller_principal)
            {
                send_quic_error(&mut send, &flow, "remote_principal_forbidden".into()).await;
                let _ = send.finish();
                return;
            }
        }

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
        if !entry.descriptor.principal.is_empty() && entry.descriptor.principal != caller_principal {
            send_quic_error(
                &mut send,
                &flow,
                "remote_session_forbidden: caller principal does not match session owner".into(),
            )
            .await;
            let _ = send.finish();
            return;
        }

        let broker = crate::ssh_persist::resource_broker();
        let viewer_queue_bytes = (MAX_HOST_PENDING_OUTPUT_BYTES as u64)
            .min(broker.envelope().per_viewer_output_queue_bytes as u64);
        let viewer_id = hello_frame.stream_id;
        if let Err(e) = broker.admit_viewer(hello.session_id, viewer_id, viewer_queue_bytes) {
            send_quic_error(
                &mut send,
                &flow,
                format!("viewer admission limit reached: {e}"),
            )
            .await;
            let _ = send.finish();
            return;
        }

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
        let allow_write = matches!(hello.role, SessionStreamRole::Writer);

        // Subscribe BEFORE capturing initial snapshot (zero output gap).
        let sub_body = serde_json::to_vec(&SessionSubscribeEventsRequest {
            include_output: true,
            include_snapshot: false,
            include_directory_events: false,
        })
        .unwrap_or_default();
        if write_raw_frame(&mut ipc_wr, IPC_SESSION_SUBSCRIBE_EVENTS, &sub_body)
            .await
            .is_err()
        {
            broker.release_viewer(hello.session_id, viewer_id);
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
                broker.release_viewer(hello.session_id, viewer_id);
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
                broker.release_viewer(hello.session_id, viewer_id);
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
                    broker.release_viewer(hello.session_id, viewer_id);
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
                    broker.release_viewer(hello.session_id, viewer_id);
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
        let ready_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Ready,
            flow.account_epoch(),
            flow.stream_id(),
            flow.output_generation(),
            ready_payload,
        );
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
            }
            broker.release_viewer(hello.session_id, viewer_id);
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
                            input_queue.reset_for_lease(new_off);
                            if let Some(lg) = build_lease_grant_frame(&flow, &lease, new_off) {
                                let _ = write_session_frame_quic(&mut send, &lg).await;
                            }
                            active_lease = Some(lease);
                            owns_writer_lease = true;
                        }
                    }
                    SessionHostEventPush::Exited { .. } => {
                        host_exited = true;
                        exit_drain_deadline =
                            Some(tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE);
                    }
                    _ => {}
                }
            }
        }

        let (quic_in_tx, mut quic_in_rx) = mpsc::channel::<Result<Option<Vec<u8>>, String>>(128);
        let quic_reader_handle = tokio::spawn(async move {
            loop {
                match read_quic_len_frame(&mut recv).await {
                    Ok(Some(raw)) => {
                        if quic_in_tx.send(Ok(Some(raw))).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = quic_in_tx.send(Ok(None)).await;
                        break;
                    }
                    Err(e) => {
                        let _ = quic_in_tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });
        let _quic_reader_guard = AbortHandleOnDrop(quic_reader_handle);

        let mut retry_tick = tokio::time::interval(Duration::from_millis(25));
        retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Stalled input payload awaiting retained-input queue headroom (`Board A F1`):
        // while `Some`, pauses reading client frames for genuine ingress backpressure,
        // or fails closed with explicit `Error` if deadline expires — NEVER silently drops!
        let mut stalled_input: Option<(Vec<u8>, Instant, tokio::time::Instant)> = None;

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

                // Close cleanly ONLY once host exited AND all buffered output/barriers have drained (`Board A F9`)!
                if host_exited
                    && !resync_pending
                    && flow.pending_output_bytes() == 0
                    && !flow.is_output_paused()
                {
                    let close = SessionStreamFrame::new(
                        SessionStreamFrameKind::Close,
                        flow.account_epoch(),
                        flow.stream_id(),
                        flow.output_generation(),
                        b"session_exited".to_vec(),
                    );
                    let _ = write_session_frame_quic(&mut send, &close).await;
                    break;
                }

                carrier_hub.observe_stream_signal(CarrierStreamSignal::AppBackpressure {
                    session_id: hello.session_id,
                    credits_zero: flow.remaining_credit_bytes() == 0,
                    quiescence_pending,
                });

                let stalled_deadline = stalled_input.as_ref().map(|(_, _, dl)| *dl);

                tokio::select! {
                    biased;
                    _ = async {
                        match exit_drain_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    }, if exit_drain_deadline.is_some() => {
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
                        if let Some(ref lease) = active_lease && !quiescence_pending {
                            if let Some((payload, recv_at, dl)) = stalled_input.take() {
                                if input_queue.enqueue(payload.clone(), recv_at).is_err() {
                                    stalled_input = Some((payload, recv_at, dl));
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
                            // Never abandon downstream output drain on upstream IPC EOF (`Board A F9`)!
                            ipc_eof = true;
                            host_exited = true;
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
                                                input_queue.reset_for_lease(new_off);
                                                if let Some(lg) =
                                                    build_lease_grant_frame(&flow, &lease, new_off)
                                                {
                                                    let _ =
                                                        write_session_frame_quic(&mut send, &lg)
                                                            .await;
                                                }
                                                active_lease = Some(lease);
                                                owns_writer_lease = true;
                                            }
                                        }
                                        SessionHostEventPush::Exited { .. } => {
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
                                    if let Some(ref lease) = active_lease && !quiescence_pending {
                                        if let Some((payload, recv_at, dl)) = stalled_input.take() {
                                            if input_queue.enqueue(payload.clone(), recv_at).is_err()
                                            {
                                                stalled_input = Some((payload, recv_at, dl));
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
                                let payload = frame.payload;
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
                                    Err(err_detail) => {
                                        // NEVER silently discard rejected input (`Board A F1`)!
                                        // If queue is empty, single payload exceeds cap -> explicit Error + close;
                                        // otherwise hold payload and pause client ingress reads (genuine backpressure)!
                                        if !input_queue.has_in_flight() && !input_queue.has_queued()
                                        {
                                            send_quic_error(&mut send, &flow, err_detail).await;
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
                                        stalled_input = Some((
                                            payload,
                                            now_t,
                                            tokio::time::Instant::now()
                                                + INPUT_BACKPRESSURE_MAX_WAIT,
                                        ));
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

        // Cleanly send writer `Disconnect` on QUIC writer stream teardown (`Board A F13`)!
        // Note: if this stream was already migrated to a newer `binding_gen`/`binding_id`,
        // `SessionArbiter::handle_disconnect` safely treats the stale triple as a no-op!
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
        }
        broker.release_viewer(hello.session_id, viewer_id);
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
            let mut client_ingress_rx = demux
                .register_service(SESSION_QUIC_CLIENT_PORT, 256)
                .map_err(|e| format!("register SESSION_QUIC_CLIENT_PORT failed: {e}"))?;
            let mut mig_client_ingress_rx = demux
                .register_service(SESSION_QUIC_MIGRATION_CLIENT_PORT, 256)
                .map_err(|e| format!("register SESSION_QUIC_MIGRATION_CLIENT_PORT failed: {e}"))?;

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
                        maybe_dgram = client_ingress_rx.recv() => {
                            let Some(dgram) = maybe_dgram else {
                                break;
                            };
                            route_client_dgram(&cli_router, dgram);
                        }
                        maybe_dgram = mig_client_ingress_rx.recv() => {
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
            self.demux.unregister_service(SESSION_QUIC_CLIENT_PORT);
            self.demux
                .unregister_service(SESSION_QUIC_MIGRATION_CLIENT_PORT);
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
            "user-alice".to_string(),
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
            "user-alice".to_string(),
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
                "user-alice".to_string(),
            ),
            dialer.rpc_control(
                &b_hex,
                serde_json::json!({
                    "agent_id": b_hex,
                    "session_id": uuid::Uuid::new_v4(),
                    "host_incarnation": uuid::Uuid::new_v4(),
                    "action": "query_status",
                }),
                "user-alice".to_string(),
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
                "user-alice".to_string(),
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
        assert!(!demux_a.registered_ports().contains(&SESSION_QUIC_CLIENT_PORT));
        assert!(!demux_a.registered_ports().contains(&SESSION_QUIC_MIGRATION_CLIENT_PORT));
    }
}
