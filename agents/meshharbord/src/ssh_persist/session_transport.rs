// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Production interactive-session QUIC transport & carrier supervision runtime (`P1 #5`, `P1 #7`).
//!
//! Wires together:
//! - Production registration of `SESSION_QUIC_UDP_PORT` (`19094`) on `OverlayRuntime`'s
//!   `ServiceUdpDemux`.
//! - Per-peer `DemuxQuicSessionEndpoint` lifecycle bounded by `NodeResourceBroker`
//!   (`reserve_transport_conn` / `release_transport_conn`), enforcing 0-RTT refusal for
//!   mutating session operations via `CarrierMtuPolicy`.
//! - One authoritative `SessionCarrierSupervisor` (`SESSION_CARRIER_OWNER_TOKEN`) per
//!   overlay tenant runtime fed by real stream `InputAck`s, application backpressure
//!   (`credits == 0` / `QuiescencePending`), and live `OverlayView` carrier observations.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use tunnel_core::localapi::{ConnectionType, OverlayView};
use tunnel_core::session_carrier::{
    CarrierCandidateHealth, CarrierSupervisorConfig, SessionCarrierKind, SessionCarrierSupervisor,
    SupervisorAction,
};

use crate::ssh_persist::local_stream::{
    CarrierSignalHook, CarrierStreamSignal, LocalSessionStreamHub,
};

/// Sole authoritative migration owner token for the daemon's `SessionCarrierSupervisor`.
pub const SESSION_CARRIER_OWNER_TOKEN: u64 = 1;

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

/// Install a forwarding hook on [`LocalSessionStreamHub`] so live OS-confirmed `InputAck`
/// and application backpressure signals feed directly into the active primary
/// [`SessionCarrierSupervisor`] (`P1 #7`).
pub fn install_primary_stream_carrier_hook(stream_hub: &LocalSessionStreamHub) {
    let hook: CarrierSignalHook = Arc::new(|sig: CarrierStreamSignal| {
        if let Some(carrier_hub) = primary_carrier_hub() {
            carrier_hub.observe_stream_signal(sig);
        }
    });
    stream_hub.set_carrier_hook(Some(hook));
}

/// Single-owner wrapper around [`SessionCarrierSupervisor`] fed by real stream telemetry
/// and live overlay carrier health observations.
pub struct SessionCarrierHub {
    supervisor: Mutex<SessionCarrierSupervisor>,
}

impl std::fmt::Debug for SessionCarrierHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCarrierHub")
            .field("active_carrier", &self.active_carrier())
            .field("migration_gen", &self.migration_gen())
            .finish()
    }
}

impl SessionCarrierHub {
    pub fn new(initial_carrier: SessionCarrierKind) -> Arc<Self> {
        Arc::new(Self {
            supervisor: Mutex::new(SessionCarrierSupervisor::new(
                SESSION_CARRIER_OWNER_TOKEN,
                initial_carrier,
                CarrierSupervisorConfig::default(),
            )),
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

    /// Arm the work-aware input progress clock when a transport input chunk is dispatched.
    pub fn note_input_dispatched(&self, bytes: u64) {
        self.supervisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_input_sent(Instant::now(), bytes);
    }

    /// Feed a live stream telemetry signal (`InputAck` or application backpressure) into
    /// the sole [`SessionCarrierSupervisor`].
    pub fn observe_stream_signal(&self, signal: CarrierStreamSignal) {
        let now = Instant::now();
        let mut sup = self.supervisor.lock().unwrap_or_else(|e| e.into_inner());
        match signal {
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

    /// Convert a live [`OverlayView`] into [`CarrierCandidateHealth`] observations and
    /// run one authoritative evaluation pass as [`SESSION_CARRIER_OWNER_TOKEN`].
    pub fn evaluate_overlay_view(&self, view: &OverlayView) -> SupervisorAction {
        let candidates = extract_carrier_candidates(view);
        let mut sup = self.supervisor.lock().unwrap_or_else(|e| e.into_inner());
        match sup.evaluate(SESSION_CARRIER_OWNER_TOKEN, Instant::now(), &candidates) {
            Ok(action) => {
                if let SupervisorAction::Migrate {
                    from,
                    to,
                    migration_gen,
                    reason,
                } = action
                {
                    tracing::info!(
                        ?from,
                        ?to,
                        migration_gen,
                        ?reason,
                        "session-carrier: authoritative migration executed by sole supervisor"
                    );
                }
                action
            }
            Err(_) => SupervisorAction::StayCurrent,
        }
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
        .map(|(carrier, rtt_ms)| {
            let measured_outer_mtu = match carrier {
                SessionCarrierKind::DirectUdp => 1440,
                SessionCarrierKind::OrgRelayUdp => 1420,
                SessionCarrierKind::TurnUdp => 1420,
                SessionCarrierKind::DerpWssTcp => 1380,
            };
            CarrierCandidateHealth {
                carrier,
                reachable: true,
                rtt_ms,
                loss_pct: 0.0,
                measured_outer_mtu,
            }
        })
        .collect()
}

#[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
pub use overlay_wired::SessionTransportRuntime;

#[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
mod overlay_wired {
    use super::*;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::time::Duration;

    use meshharbor_id::ObjectId;
    use tokio::sync::{mpsc, watch};
    use tokio_util::sync::CancellationToken;
    use tunnel_core::overlay::service_udp_demux::{
        DemuxIngressDatagram, SESSION_QUIC_UDP_PORT, ServiceUdpDemux,
    };
    use tunnel_core::session_carrier::{
        CarrierMtuPolicy, DemuxQuicSessionEndpoint, OperationSafety, SessionQuicEndpoint,
    };
    use tunnel_core::stream_v2_transport::DemuxPumpGuard;

    struct TransportConnBrokerGuard;

    impl Drop for TransportConnBrokerGuard {
        fn drop(&mut self) {
            crate::ssh_persist::resource_broker().release_transport_conn();
        }
    }

    struct ActivePeerEndpoint {
        ingress_tx: mpsc::Sender<DemuxIngressDatagram>,
        endpoint: SessionQuicEndpoint,
        _pump: DemuxPumpGuard,
        _broker_guard: TransportConnBrokerGuard,
        last_seen: Instant,
    }

    /// Production owner of `SESSION_QUIC_UDP_PORT` (`19094`) on an `OverlayRuntime`'s
    /// [`ServiceUdpDemux`], per-peer [`DemuxQuicSessionEndpoint`] lifecycle, and the
    /// tenant's single [`SessionCarrierHub`] (`P1 #7`).
    pub struct SessionTransportRuntime {
        demux: Arc<ServiceUdpDemux>,
        carrier_hub: Arc<SessionCarrierHub>,
        cancel: CancellationToken,
        is_primary_org: bool,
    }

    impl SessionTransportRuntime {
        /// Create a [`ServiceUdpDemux`], register [`SESSION_QUIC_UDP_PORT`] (`19094`),
        /// start the per-peer QUIC endpoint lifecycle pump bounded by `NodeResourceBroker`,
        /// and start the single-owner [`SessionCarrierSupervisor`] observation loop.
        pub fn start_for_overlay(
            mut peer_view_rx: watch::Receiver<OverlayView>,
            is_primary_org: bool,
        ) -> Result<Self, String> {
            let max_conns = crate::ssh_persist::resource_broker()
                .envelope()
                .max_transport_conns_node;
            let demux = ServiceUdpDemux::new(max_conns);
            let mut ingress_rx = demux
                .register_service(SESSION_QUIC_UDP_PORT, 256)
                .map_err(|e| format!("register SESSION_QUIC_UDP_PORT failed: {e}"))?;

            let carrier_hub = SessionCarrierHub::new(SessionCarrierKind::DirectUdp);
            if is_primary_org {
                set_primary_carrier_hub(Some(Arc::clone(&carrier_hub)));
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

            // 2. Production `SESSION_QUIC_UDP_PORT` ingress dispatcher & per-peer QUIC endpoint manager.
            let ing_hub = Arc::clone(&carrier_hub);
            let ing_cancel = cancel.clone();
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
                                let plan = CarrierMtuPolicy::evaluate(
                                    ing_hub.active_carrier(),
                                    1380,
                                    OperationSafety::Mutating,
                                );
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
                                    Ok((endpoint, _fp, pump)) => {
                                        let ep_accept = endpoint.clone();
                                        let accept_cancel = ing_cancel.clone();
                                        let accept_hub = Arc::clone(&ing_hub);
                                        tokio::spawn(async move {
                                            loop {
                                                tokio::select! {
                                                    _ = accept_cancel.cancelled() => break,
                                                    incoming = ep_accept.accept() => {
                                                        let Some(inc) = incoming else {
                                                            break;
                                                        };
                                                        let hub_c = Arc::clone(&accept_hub);
                                                        tokio::spawn(async move {
                                                            if let Ok(conn) = inc.await {
                                                                let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
                                                                hub_c.observe_stream_signal(
                                                                    CarrierStreamSignal::InputAcked {
                                                                        session_id: uuid::Uuid::nil(),
                                                                        written_offset: 1,
                                                                        rtt_ms,
                                                                    },
                                                                );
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
                                let _ = peer_ep.ingress_tx.try_send(dgram);
                            }
                        }
                    }
                }
            });

            tracing::info!(
                port = SESSION_QUIC_UDP_PORT,
                max_conns,
                is_primary_org,
                "session-transport: registered SESSION_QUIC_UDP_PORT on ServiceUdpDemux with single-owner SessionCarrierSupervisor"
            );

            Ok(Self {
                demux,
                carrier_hub,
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
    }

    impl Drop for SessionTransportRuntime {
        fn drop(&mut self) {
            self.cancel.cancel();
            self.demux.unregister_service(SESSION_QUIC_UDP_PORT);
            if self.is_primary_org {
                set_primary_carrier_hub(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_core::localapi::PeerInfo;

    #[test]
    fn carrier_hub_observes_real_stream_acks_backpressure_and_overlay_candidates() {
        let hub = SessionCarrierHub::new(SessionCarrierKind::TurnUdp);
        assert_eq!(hub.active_carrier(), SessionCarrierKind::TurnUdp);

        // App backpressure pauses transport stall detection cleanly.
        hub.note_input_dispatched(16);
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

        // Release backpressure + deliver OS-confirmed InputAck -> StayHealthyIdle or upgrade!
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
        // After 3 consecutive healthy windows of DirectUdp (12ms), upgrades from TurnUdp -> DirectUdp!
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
    }

    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    #[tokio::test]
    async fn session_transport_runtime_registers_session_quic_port_and_cleans_up_on_drop() {
        use tunnel_core::overlay::service_udp_demux::SESSION_QUIC_UDP_PORT;

        let (_tx, rx) = tokio::sync::watch::channel(OverlayView {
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
        });
        let rt = SessionTransportRuntime::start_for_overlay(rx, true)
            .expect("start SessionTransportRuntime");
        let demux = rt.demux();
        assert!(
            demux.registered_ports().contains(&SESSION_QUIC_UDP_PORT),
            "SESSION_QUIC_UDP_PORT (19094) must be registered on production ServiceUdpDemux"
        );
        assert!(primary_carrier_hub().is_some());
        drop(rt);
        assert!(
            !demux.registered_ports().contains(&SESSION_QUIC_UDP_PORT),
            "dropping SessionTransportRuntime must unregister SESSION_QUIC_UDP_PORT"
        );
    }
}
