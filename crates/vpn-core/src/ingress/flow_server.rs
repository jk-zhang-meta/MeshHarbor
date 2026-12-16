//! `MeshFlowServer` (`MHVF1` TCP + UDP listener bound on the MeshHarbor overlay IP).
//!
//! Serves BOTH:
//! - **Exit egress**: authenticates `user_token` + `cred_rev`, resolves `TargetAddr::Domain`
//!   at the Exit, dials outbound TCP/UDP, and terminates live flows on revocation.
//! - **Entry -> Exit relay**: authenticates `user_token` + `cred_rev` + `target_exit_id`
//!   in `allowed_exit_ids`, then dials the Exit's `MHVF1` over the overlay!

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};

use crate::flow_proto::{
    MHVF_MAX_UDP_PAYLOAD, MHVF_UDP_IDLE_TIMEOUT, MhvfChainHeader, MhvfCmd, MhvfRejectionError,
    MhvfRequest, MhvfResponse, MhvfStatus, MhvfUdpFrameReader, NodeAuthTable,
    encode_mhvf_udp_frame, mhvf_client_handshake_udp,
};
use crate::ingress::{
    DispatchedTcpStream, INGRESS_HANDSHAKE_TIMEOUT, INGRESS_MAX_CONCURRENT_CONNS, IngressRouter,
    IngressServerHandle, mhvf_client_handshake_tcp_dispatched,
    relay_dispatched_tcp_with_quota, relay_dispatched_tcp_with_revocation,
};
use crate::quota::{ActiveFlowPermit, NodeCarrierMeter};
use crate::topology::MAX_TRANSIT_CHAIN_HOPS;
use crate::types::CancelToken;

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

pub struct MeshFlowServer;

impl MeshFlowServer {
    pub async fn start(
        listen_addr: SocketAddr,
        auth_table: Arc<NodeAuthTable>,
        router: Arc<IngressRouter>,
    ) -> Result<IngressServerHandle> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("bind MeshFlowServer MHVF1 on {listen_addr}"))?;
        let local_addr = listener.local_addr()?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());
        let cancel = CancelToken::new();

        let sf = Arc::clone(&stop_flag);
        let sn = Arc::clone(&stop_notify);
        let cancel_loop = cancel.clone();
        let conn_sem = Arc::new(Semaphore::new(INGRESS_MAX_CONCURRENT_CONNS));
        let task = tokio::spawn(async move {
            let mut children = tokio::task::JoinSet::new();
            while !sf.load(Ordering::Relaxed) {
                while children.try_join_next().is_some() {}
                let permit = tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    _ = sn.notified() => break,
                    _ = children.join_next(), if !children.is_empty() => continue,
                    res = Arc::clone(&conn_sem).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    _ = sn.notified() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let auth = Arc::clone(&auth_table);
                                let rt = Arc::clone(&router);
                                let cancel_conn = cancel_loop.clone();
                                children.spawn(async move {
                                    let _permit = permit;
                                    tokio::select! {
                                        biased;
                                        _ = cancel_conn.cancelled() => {}
                                        res = handle_mhvf_connection(stream, peer.ip(), auth, rt) => {
                                            if let Err(e) = res {
                                                tracing::debug!(
                                                    peer = %peer,
                                                    error = %e,
                                                    "MeshFlowServer connection ended with error"
                                                );
                                            }
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::debug!(%e, "MeshFlowServer accept error");
                            }
                        }
                    }
                }
            }
            children.abort_all();
            while children.join_next().await.is_some() {}
        });

        Ok(IngressServerHandle::new(
            local_addr,
            stop_flag,
            stop_notify,
            cancel,
            None,
            vec![task],
        ))
    }
}

async fn handle_mhvf_connection(
    stream: TcpStream,
    client_ip: IpAddr,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
) -> Result<()> {
    serve_mhvf_stream(stream, client_ip, auth_table, router).await
}

/// Serve a single `MHVF1` TCP/UDP flow over any `AsyncRead + AsyncWrite` stream
/// (used by both OS `TcpListener` sockets and userspace overlay netstack `NsTcpStream`!).
pub async fn serve_mhvf_stream<S>(
    stream: S,
    client_ip: IpAddr,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_mhvf_stream_bound(stream, client_ip, auth_table, router, None, false).await
}

/// Serve a hop-0 `MHVF1` `ChainTcp`/`ChainUdp` stream handed off from a public Entry
/// protocol (`Hysteria2` / `VLESS-REALITY` / `SS2022`), bound strictly to the authenticated
/// outer `user_id` and `hop_index == 0` (rejecting all non-chain commands).
pub async fn serve_mhvf_stream_chain_only<S>(
    stream: S,
    client_ip: IpAddr,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    expected_outer_user_id: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_mhvf_stream_chain_only_with_permit(
        stream,
        client_ip,
        auth_table,
        router,
        expected_outer_user_id,
        None,
    )
    .await
}

/// Variant of [`serve_mhvf_stream_chain_only`] that shares an already-acquired outer
/// [`ActiveFlowPermit`] from a public Entry listener (`VLESS-REALITY`, `Hysteria2`, `SS2022`)
/// so hop-0 chain handoff never acquires a second concurrent flow permit for the same flow.
pub async fn serve_mhvf_stream_chain_only_with_permit<S>(
    mut stream: S,
    client_ip: IpAddr,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    expected_outer_user_id: String,
    pre_admitted_permit: Option<Arc<ActiveFlowPermit>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let req = match tokio::time::timeout(
        INGRESS_HANDSHAKE_TIMEOUT,
        MhvfRequest::read_from(&mut stream),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let resp = MhvfResponse::err(MhvfStatus::Unsupported, e.to_string()).encode();
            let _ = stream.write_all(&resp).await;
            let _ = stream.flush().await;
            return Err(e);
        }
        Err(_) => {
            return Err(anyhow::anyhow!("MHVF1 pre-auth handshake timeout"));
        }
    };

    if !req.cmd.is_chain() {
        let _ = stream
            .write_all(
                &MhvfResponse::err(
                    MhvfStatus::Unauthorized,
                    "local entry chain handoff accepts ChainTcp/ChainUdp only",
                )
                .encode(),
            )
            .await;
        let _ = stream.flush().await;
        return Ok(());
    }

    handle_chain_request(
        stream,
        client_ip,
        req,
        auth_table,
        router,
        Some(expected_outer_user_id),
        true,
        pre_admitted_permit,
    )
    .await
}

/// Serve a single `MHVF1` TCP/UDP flow with optional outer-user binding and hop-0
/// chain-only restriction (used when public Entry protocols hand off a `ChainTcp`/`ChainUdp`
/// stream to hop-0's local MHVF handler).
pub async fn serve_mhvf_stream_bound<S>(
    mut stream: S,
    client_ip: IpAddr,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    expected_outer_user_id: Option<String>,
    chain_hop0_only: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let req = match tokio::time::timeout(
        INGRESS_HANDSHAKE_TIMEOUT,
        MhvfRequest::read_from(&mut stream),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let resp = MhvfResponse::err(MhvfStatus::Unsupported, e.to_string()).encode();
            let _ = stream.write_all(&resp).await;
            let _ = stream.flush().await;
            return Err(e);
        }
        Err(_) => {
            return Err(anyhow::anyhow!("MHVF1 pre-auth handshake timeout"));
        }
    };

    if chain_hop0_only && !req.cmd.is_chain() {
        let _ = stream
            .write_all(
                &MhvfResponse::err(
                    MhvfStatus::Unauthorized,
                    "local entry chain handoff accepts ChainTcp/ChainUdp only",
                )
                .encode(),
            )
            .await;
        let _ = stream.flush().await;
        return Ok(());
    }

    if req.cmd.is_chain() {
        return handle_chain_request(
            stream,
            client_ip,
            req,
            auth_table,
            router,
            expected_outer_user_id,
            chain_hop0_only,
            None,
        )
        .await;
    }

    // Cryptographically distinguish Entry-relayed MHVF1 connections (arriving from an
    // authorized Entry node's WireGuard overlay IP) from direct client connections.
    let from_authorized_entry = match auth_table
        .is_authorized_entry_ip_for_token(&req.user_token, client_ip)
    {
        Some(allowed) => allowed,
        None => router.is_authorized_entry_ip(client_ip),
    };

    let (required_exit, require_direct) = match req.cmd {
        MhvfCmd::TransitTcp | MhvfCmd::TransitUdp => {
            if router.is_entry() {
                let target_is_self = router.exit_node_id().is_some()
                    && req.target_exit_id.as_deref() == router.exit_node_id();
                (
                    req.target_exit_id.as_deref(),
                    target_is_self && !from_authorized_entry,
                )
            } else {
                // Exit-only node cannot allow TransitTcp/Udp to bypass allow_direct_exit!
                (
                    req.target_exit_id
                        .as_deref()
                        .or_else(|| router.exit_node_id()),
                    !from_authorized_entry,
                )
            }
        }
        MhvfCmd::TcpDial | MhvfCmd::UdpAssoc => {
            if router.exit_node_id().is_some() {
                (router.exit_node_id(), !from_authorized_entry)
            } else {
                (None, false)
            }
        }
        MhvfCmd::ChainTcp | MhvfCmd::ChainUdp => unreachable!("handled above"),
    };

    let (user, mut revoke) = match auth_table.authenticate_mhvf(
        &req.user_token,
        req.cred_rev,
        required_exit,
        require_direct,
    ) {
        Ok(pair) => pair,
        Err(status) => {
            let msg = match status {
                MhvfStatus::Unauthorized
                    if require_direct
                        && auth_table.is_direct_exit_blocked(
                            &req.user_token,
                            req.cred_rev,
                            required_exit,
                        ) =>
                {
                    "direct exit access disabled; connect via an authorized entry node"
                }
                MhvfStatus::Unauthorized => "unauthorized token or stale cred_rev",
                MhvfStatus::ExitDenied => "target exit not granted",
                MhvfStatus::QuotaExceeded => "monthly traffic quota exceeded",
                MhvfStatus::DeviceLimitExceeded => "simultaneous device/IP limit exceeded",
                MhvfStatus::Suspended => "account is suspended",
                MhvfStatus::FlowLimitExceeded => "concurrent flow limit exceeded",
                MhvfStatus::DialFailed if auth_table.is_carrier_hard_exhausted() => {
                    "node carrier traffic quota hard-exhausted"
                }
                _ => "rejected",
            };
            tracing::debug!(
                peer = %client_ip,
                cmd = ?req.cmd,
                ?status,
                require_direct,
                from_authorized_entry,
                msg,
                "MeshFlowServer rejected MHVF1 request"
            );
            let _ = stream.write_all(&MhvfResponse::err(status, msg).encode()).await;
            let _ = stream.flush().await;
            return Ok(());
        }
    };

    let mut permit = match auth_table.check_and_acquire_flow(&user.user_id, Some(client_ip)) {
        Ok(p) => p,
        Err(reason) => {
            tracing::debug!(
                peer = %client_ip,
                user_id = %user.user_id,
                reason = %reason,
                "MeshFlowServer rejected flow due to quota/limit"
            );
            let _ = stream
                .write_all(&MhvfResponse::err(reason.to_mhvf_status(), reason.to_string()).encode())
                .await;
            let _ = stream.flush().await;
            return Ok(());
        }
    };
    // Single-boundary billing: non-local TransitTcp/TransitUdp forwarding does not bill
    // traffic bytes at the intermediate Entry/Both hop; the final Exit bills once.
    if req.cmd.is_transit() && router.exit_node_id() != req.target_exit_id.as_deref() {
        permit.set_billable(false);
    }

    match req.cmd {
        MhvfCmd::TcpDial | MhvfCmd::TransitTcp => {
            let mut outbound = match router
                .dispatch_tcp_checked_dispatched(
                    &user,
                    req.target_exit_id.as_deref(),
                    &req.target,
                    require_direct,
                )
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(
                        peer = %client_ip,
                        user_id = %user.user_id,
                        target = %req.target.host_port_string(),
                        error = %e,
                        "MeshFlowServer TCP dispatch failed"
                    );
                    let _ = stream
                        .write_all(&MhvfResponse::err(MhvfStatus::DialFailed, e.to_string()).encode())
                        .await;
                    let _ = stream.flush().await;
                    return Ok(());
                }
            };
            stream.write_all(&MhvfResponse::ok().encode()).await?;
            stream.flush().await?;
            relay_dispatched_tcp_with_quota(
                &mut stream,
                &mut outbound,
                &mut revoke,
                &permit,
                Some(auth_table.carrier_meter().as_ref()),
            )
            .await;
        }
        MhvfCmd::UdpAssoc | MhvfCmd::TransitUdp => {
            let udp = match router
                .dispatch_udp_checked(
                    &user,
                    req.target_exit_id.as_deref(),
                    &req.target,
                    require_direct,
                )
                .await
            {
                Ok(u) => u,
                Err(e) => {
                    tracing::debug!(
                        peer = %client_ip,
                        user_id = %user.user_id,
                        target = %req.target.host_port_string(),
                        error = %e,
                        "MeshFlowServer UDP dispatch failed"
                    );
                    let _ = stream
                        .write_all(&MhvfResponse::err(MhvfStatus::DialFailed, e.to_string()).encode())
                        .await;
                    let _ = stream.flush().await;
                    return Ok(());
                }
            };
            stream.write_all(&MhvfResponse::ok().encode()).await?;
            stream.flush().await?;
            relay_mhvf_udp(
                stream,
                udp,
                &mut revoke,
                Some(&permit),
                Some(auth_table.carrier_meter().as_ref()),
            )
            .await;
        }
        MhvfCmd::ChainTcp | MhvfCmd::ChainUdp => unreachable!("handled above"),
    }

    Ok(())
}

async fn send_mhvf_err<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: MhvfStatus,
    msg: impl Into<String>,
) {
    let _ = stream
        .write_all(&MhvfResponse::err(status, msg).encode())
        .await;
    let _ = stream.flush().await;
}

/// Bidirectionally relay framed `MHVF1` UDP datagrams without cross-direction `select!`
/// cancellation hazards:
/// - Upstream and downstream run as two independent persistent directional loops (so an
///   opposite-direction datagram NEVER cancels a mid-frame `read` or `write`),
/// - Upstream decoding uses a persistent cancel-safe [`MhvfUdpFrameReader`], and
/// - A single outer `tokio::select!` coordinates clean termination on EOF/error, live
///   revocation, or true bidirectional idle expiry.
async fn relay_mhvf_udp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    udp: Box<dyn crate::outbounds::OutboundUdpSocket>,
    revoke: &mut crate::flow_proto::FlowRevokeWatch,
    permit: Option<&ActiveFlowPermit>,
    carrier: Option<&NodeCarrierMeter>,
) {
    relay_mhvf_udp_with_idle_timeout(
        stream,
        udp,
        revoke,
        permit,
        carrier,
        MHVF_UDP_IDLE_TIMEOUT,
    )
    .await;
}

async fn relay_mhvf_udp_with_idle_timeout<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    udp: Box<dyn crate::outbounds::OutboundUdpSocket>,
    revoke: &mut crate::flow_proto::FlowRevokeWatch,
    permit: Option<&ActiveFlowPermit>,
    carrier: Option<&NodeCarrierMeter>,
    idle_timeout: Duration,
) {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut frame_reader = MhvfUdpFrameReader::new(rd);
    let udp: Arc<dyn crate::outbounds::OutboundUdpSocket> = Arc::from(udp);
    let started = Instant::now();
    let last_activity_ms = AtomicU64::new(0);

    let upstream = async {
        loop {
            if let Some(cm) = carrier {
                if cm.is_carrier_hard_exhausted() {
                    break;
                }
            }
            let (dst, payload) = match frame_reader.read_frame().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            if let Some(p) = permit {
                if !p.consume_tx(payload.len()).await {
                    break;
                }
            }
            if udp.send_to(&payload, &dst).await.is_err() {
                break;
            }
            if let Some(cm) = carrier {
                if !cm.record_carrier_bytes(payload.len() as u64, 0) {
                    break;
                }
            }
        }
    };

    let downstream = async {
        let mut rbuf = vec![0u8; MHVF_MAX_UDP_PAYLOAD + 64];
        loop {
            if let Some(cm) = carrier {
                if cm.is_carrier_hard_exhausted() {
                    break;
                }
            }
            let (n, src) = match udp.recv_from(&mut rbuf).await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            let clamped = n.min(MHVF_MAX_UDP_PAYLOAD);
            if let Some(p) = permit {
                if !p.consume_rx(clamped).await {
                    break;
                }
            }
            if let Ok(frame) = encode_mhvf_udp_frame(&src, &rbuf[..clamped]) {
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
                let _ = wr.flush().await;
                if let Some(cm) = carrier {
                    if !cm.record_carrier_bytes(0, clamped as u64) {
                        break;
                    }
                }
            }
        }
    };

    let idle_watchdog = async {
        loop {
            let now_ms = started.elapsed().as_millis() as u64;
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let elapsed = Duration::from_millis(now_ms.saturating_sub(last_ms));
            if elapsed >= idle_timeout {
                break;
            }
            tokio::time::sleep(idle_timeout - elapsed).await;
        }
    };

    tokio::select! {
        _ = revoke.cancelled() => {
            tracing::debug!("terminating active MHVF1 UDP flow due to live revocation");
        }
        _ = idle_watchdog => {}
        _ = upstream => {}
        _ = downstream => {}
    }
}

/// Execute one hop of an explicit multi-hop `ChainTcp` / `ChainUdp` flow:
/// 1. Validate `hop_index` bounds (intermediate hops `0..4`, final exit `1..=4`).
/// 2. Look up compiled `VpnCompiledTransitRoute` matching `(route_id, policy_rev, hop_index, my_node_id, target_exit_id)`.
/// 3. Verify `expected_prev_overlay_ip` strictly against authenticated peer overlay IP (fail-closed).
/// 4. Authenticate user + `cred_rev` + `target_exit_id` + forwarding eligibility + quota/device/flow limits.
/// 5. Bind route + user into `FlowRevokeWatch` for instant mid-flow revocation.
/// 6. If `is_final_exit`: egress locally (billable = true).
/// 7. Else: dial `next_overlay_addr` strictly via verified overlay transport, send `ChainTcp`/`ChainUdp`
///    with `hop_index + 1`, wait for downstream `Ok` BEFORE sending `Ok` upstream, then relay with
///    live revocation watch (billable = false on intermediate hops).
#[allow(clippy::too_many_arguments)]
async fn handle_chain_request<S>(
    mut stream: S,
    client_ip: IpAddr,
    req: MhvfRequest,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    expected_outer_user_id: Option<String>,
    chain_hop0_only: bool,
    pre_admitted_permit: Option<Arc<ActiveFlowPermit>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(chain) = req.chain.clone() else {
        send_mhvf_err(&mut stream, MhvfStatus::Unsupported, "missing chain header").await;
        return Ok(());
    };
    let Some(target_exit_id) = req.target_exit_id.clone() else {
        send_mhvf_err(&mut stream, MhvfStatus::Unsupported, "missing target_exit_id").await;
        return Ok(());
    };

    if chain.hop_index > MAX_TRANSIT_CHAIN_HOPS as u8 {
        send_mhvf_err(
            &mut stream,
            MhvfStatus::Unsupported,
            format!("chain hop_index {} exceeds max {}", chain.hop_index, MAX_TRANSIT_CHAIN_HOPS),
        )
        .await;
        return Ok(());
    }
    if chain_hop0_only && chain.hop_index != 0 {
        send_mhvf_err(
            &mut stream,
            MhvfStatus::Unauthorized,
            "local entry chain handoff requires hop_index == 0",
        )
        .await;
        return Ok(());
    }

    let my_node_id = router.self_node_id();
    let route = if auth_table.has_transit_routes_table() {
        auth_table.lookup_transit_route(
            &chain.route_id,
            chain.policy_rev,
            chain.hop_index,
            my_node_id,
            &target_exit_id,
        )
    } else {
        router.lookup_transit_route(
            &chain.route_id,
            chain.policy_rev,
            chain.hop_index,
            my_node_id,
            &target_exit_id,
        )
    };
    let Some(route) = route else {
        send_mhvf_err(
            &mut stream,
            MhvfStatus::ExitDenied,
            "unknown, unauthorized, or expired transit chain route",
        )
        .await;
        return Ok(());
    };

    // Enforce hop_index / role invariants against compiled route row
    if route.is_final_exit {
        if !router.is_exit()
            || router.exit_node_id() != Some(target_exit_id.as_str())
            || chain.hop_index == 0
            || chain.hop_index > MAX_TRANSIT_CHAIN_HOPS as u8
        {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::ExitDenied,
                "invalid final exit chain route state",
            )
            .await;
            return Ok(());
        }
        if route.expected_prev_overlay_ip.is_none() {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::Unauthorized,
                "final exit chain route missing expected predecessor overlay IP",
            )
            .await;
            return Ok(());
        }
    } else {
        if !router.is_entry()
            || chain.hop_index >= MAX_TRANSIT_CHAIN_HOPS as u8
            || route.exit_node_id == my_node_id
            || route.next_overlay_addr.is_none()
        {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::ExitDenied,
                "invalid intermediate chain hop state or max hop depth exceeded",
            )
            .await;
            return Ok(());
        }
        if chain.hop_index > 0 && route.expected_prev_overlay_ip.is_none() {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::Unauthorized,
                "non-initial chain hop missing expected predecessor overlay IP",
            )
            .await;
            return Ok(());
        }
    }

    // Fail-closed predecessor overlay IP verification for hops 1..N and final Exit
    if let Some(ref expected_prev) = route.expected_prev_overlay_ip {
        let Ok(expected_ip) = expected_prev.trim().parse::<IpAddr>() else {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::Unauthorized,
                "invalid compiled expected_prev_overlay_ip",
            )
            .await;
            return Ok(());
        };
        if canonical_ip(client_ip) != canonical_ip(expected_ip) {
            tracing::debug!(
                peer = %client_ip,
                expected = %expected_ip,
                route_id = %chain.route_id,
                hop_index = chain.hop_index,
                "MeshFlowServer rejected chain request: predecessor overlay IP mismatch"
            );
            send_mhvf_err(
                &mut stream,
                MhvfStatus::Unauthorized,
                "chain predecessor overlay IP mismatch",
            )
            .await;
            return Ok(());
        }
    }

    // Authenticate user + cred_rev + exit grant
    let (user, mut revoke) = match auth_table.authenticate_mhvf(
        &req.user_token,
        req.cred_rev,
        Some(target_exit_id.as_str()),
        false,
    ) {
        Ok(pair) => pair,
        Err(status) => {
            let msg = match status {
                MhvfStatus::Unauthorized => "unauthorized token or stale cred_rev",
                MhvfStatus::ExitDenied => "target exit not granted",
                MhvfStatus::QuotaExceeded => "monthly traffic quota exceeded",
                MhvfStatus::DeviceLimitExceeded => "simultaneous device/IP limit exceeded",
                MhvfStatus::Suspended => "account is suspended",
                MhvfStatus::FlowLimitExceeded => "concurrent flow limit exceeded",
                MhvfStatus::DialFailed if auth_table.is_carrier_hard_exhausted() => {
                    "node carrier traffic quota hard-exhausted"
                }
                _ => "rejected",
            };
            send_mhvf_err(&mut stream, status, msg).await;
            return Ok(());
        }
    };

    if let Some(ref outer_uid) = expected_outer_user_id {
        if user.user_id != *outer_uid {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::Unauthorized,
                "chain inner user does not match authenticated outer user",
            )
            .await;
            return Ok(());
        }
    }

    if !route.is_final_exit && !auth_table.user_can_forward(&user.user_id) {
        send_mhvf_err(
            &mut stream,
            MhvfStatus::Unauthorized,
            "user is not authorized to forward transit chains on this node",
        )
        .await;
        return Ok(());
    }

    // Bind compiled route generation into live FlowRevokeWatch so route deletion or
    // policy_rev change terminates active flows immediately on every participating node!
    revoke.bind_chain_route(
        chain.route_id.clone(),
        chain.policy_rev,
        chain.hop_index,
        my_node_id.to_string(),
        target_exit_id.clone(),
    );

    // If an outer public Entry listener (VLESS-REALITY / Hysteria2 / SS2022) already
    // admitted this exact user's flow and holds the single ActiveFlowPermit across the
    // duplex stream, reuse that admission without acquiring a second flow slot or
    // double-pacing the token bucket.
    let (_outer_permit_guard, owned_permit) = if let Some(outer_permit) = pre_admitted_permit {
        if outer_permit.user_id() != user.user_id {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::Unauthorized,
                "pre-admitted outer permit user mismatch",
            )
            .await;
            return Ok(());
        }
        if route.is_final_exit {
            send_mhvf_err(
                &mut stream,
                MhvfStatus::ExitDenied,
                "pre-admitted local chain handoff cannot terminate as final exit",
            )
            .await;
            return Ok(());
        }
        (Some(outer_permit), None)
    } else {
        let tracked_ip = if chain.hop_index == 0 {
            Some(client_ip)
        } else {
            None
        };
        let mut permit = match auth_table.check_and_acquire_flow(&user.user_id, tracked_ip) {
            Ok(p) => p,
            Err(reason) => {
                send_mhvf_err(&mut stream, reason.to_mhvf_status(), reason.to_string()).await;
                return Ok(());
            }
        };
        // Single-boundary billing: ONLY the final Exit bills traffic bytes!
        permit.set_billable(route.is_final_exit);
        (None, Some(permit))
    };

    if route.is_final_exit {
        let permit = owned_permit.as_ref().expect("final exit always owns flow permit");
        match req.cmd {
            MhvfCmd::ChainTcp => {
                let mut outbound = match router.dial_local_egress_tcp_raw(&req.target).await {
                    Ok(s) => DispatchedTcpStream::Tcp(s),
                    Err(e) => {
                        send_mhvf_err(&mut stream, MhvfStatus::DialFailed, e.to_string()).await;
                        return Ok(());
                    }
                };
                stream.write_all(&MhvfResponse::ok().encode()).await?;
                stream.flush().await?;
                relay_dispatched_tcp_with_quota(
                    &mut stream,
                    &mut outbound,
                    &mut revoke,
                    permit,
                    Some(auth_table.carrier_meter().as_ref()),
                )
                .await;
            }
            MhvfCmd::ChainUdp => {
                let udp = match router.open_local_egress_udp(&req.target).await {
                    Ok(u) => u,
                    Err(e) => {
                        send_mhvf_err(&mut stream, MhvfStatus::DialFailed, e.to_string()).await;
                        return Ok(());
                    }
                };
                stream.write_all(&MhvfResponse::ok().encode()).await?;
                stream.flush().await?;
                relay_mhvf_udp(
                    stream,
                    udp,
                    &mut revoke,
                    Some(permit),
                    Some(auth_table.carrier_meter().as_ref()),
                )
                .await;
            }
            _ => unreachable!(),
        }
        return Ok(());
    }

    // Intermediate hop: dial next_overlay_addr STRICTLY over verified overlay transport!
    let Some(next_addr_str) = route.next_overlay_addr.as_deref() else {
        send_mhvf_err(
            &mut stream,
            MhvfStatus::DialFailed,
            "compiled transit route missing next_overlay_addr",
        )
        .await;
        return Ok(());
    };
    let Ok(next_addr) = next_addr_str.trim().parse::<SocketAddr>() else {
        send_mhvf_err(
            &mut stream,
            MhvfStatus::DialFailed,
            format!("invalid compiled next_overlay_addr '{next_addr_str}'"),
        )
        .await;
        return Ok(());
    };
    let next_stream = match router.dial_verified_overlay_tcp_dispatched(next_addr).await {
        Ok(s) => s,
        Err(e) => {
            send_mhvf_err(&mut stream, MhvfStatus::DialFailed, e.to_string()).await;
            return Ok(());
        }
    };

    let next_req = MhvfRequest {
        cmd: req.cmd,
        cred_rev: req.cred_rev,
        user_token: req.user_token,
        target_exit_id: Some(target_exit_id),
        chain: Some(MhvfChainHeader {
            route_id: chain.route_id,
            policy_rev: chain.policy_rev,
            hop_index: chain.hop_index + 1,
        }),
        target: req.target,
    };

    match req.cmd {
        MhvfCmd::ChainTcp => {
            // Wait for downstream `Ok` BEFORE returning `Ok` upstream!
            let mut downstream =
                match mhvf_client_handshake_tcp_dispatched(next_stream, &next_req).await {
                    Ok(s) => s,
                    Err(e) => {
                        if let Some(rej) = e.downcast_ref::<MhvfRejectionError>() {
                            send_mhvf_err(&mut stream, rej.status, rej.message.clone()).await;
                        } else {
                            send_mhvf_err(&mut stream, MhvfStatus::DialFailed, e.to_string()).await;
                        }
                        return Ok(());
                    }
                };
            if !revoke.is_valid() {
                send_mhvf_err(
                    &mut stream,
                    MhvfStatus::Unauthorized,
                    "revoked before chain established",
                )
                .await;
                return Ok(());
            }
            stream.write_all(&MhvfResponse::ok().encode()).await?;
            stream.flush().await?;
            if let Some(ref permit) = owned_permit {
                // Direct MHVF1 intermediate hop (including hop-0 via MHVF1 and hops 1..N):
                // meter independent physical carrier bytes even though user `permit.billable == false`!
                relay_dispatched_tcp_with_quota(
                    &mut stream,
                    &mut downstream,
                    &mut revoke,
                    permit,
                    Some(auth_table.carrier_meter().as_ref()),
                )
                .await;
            } else {
                // In-memory duplex handoff from outer public Entry listener (VLESS/Hy2/SS2022),
                // which already accounts the exact physical bytes once on the outer stream.
                relay_dispatched_tcp_with_revocation(&mut stream, &mut downstream, &mut revoke)
                    .await;
            }
        }
        MhvfCmd::ChainUdp => {
            // Wait for downstream `Ok` BEFORE returning `Ok` upstream!
            let downstream_udp =
                match mhvf_client_handshake_udp(next_stream.into_outbound_stream(), &next_req).await
                {
                    Ok(u) => u,
                    Err(e) => {
                        if let Some(rej) = e.downcast_ref::<MhvfRejectionError>() {
                            send_mhvf_err(&mut stream, rej.status, rej.message.clone()).await;
                        } else {
                            send_mhvf_err(&mut stream, MhvfStatus::DialFailed, e.to_string()).await;
                        }
                        return Ok(());
                    }
                };
            if !revoke.is_valid() {
                send_mhvf_err(
                    &mut stream,
                    MhvfStatus::Unauthorized,
                    "revoked before chain UDP established",
                )
                .await;
                return Ok(());
            }
            stream.write_all(&MhvfResponse::ok().encode()).await?;
            stream.flush().await?;
            let carrier_ref = owned_permit
                .as_ref()
                .map(|_| auth_table.carrier_meter().as_ref());
            relay_mhvf_udp(
                stream,
                downstream_udp,
                &mut revoke,
                owned_permit.as_ref(),
                carrier_ref,
            )
            .await;
        }
        _ => unreachable!(),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_proto::{UserVpnGrant, mhvf_client_handshake_tcp, now_unix_ms};
    use crate::ingress::IngressNodeRole;
    use crate::outbounds::Outbound;
    use crate::outbounds::mesh_exit::{
        MeshExitOutbound, MeshFlowDialConfig, MeshFlowRouteMode, NullOverlayBridge,
    };
    use crate::types::{NoopSocketBinder, TargetAddr};
    use parking_lot::RwLock;
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn mhvf1_two_hop_entry_to_exit_tcp_udp_and_dual_layer_rbac_revocation() {
        // 1. Target TCP echo server + UDP echo server (representing Internet destinations)
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        // 2. Exit Node MHVF1 server (`exit-jp`) with DNS override for logical domain!
        let exit_auth = NodeAuthTable::new();
        let entry_auth = NodeAuthTable::new();

        let token = [0x42u8; 32];
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert("exit-jp".to_string());
        let grant = UserVpnGrant {
            user_id: "alice".into(),
            credential_rev: 10,
            allowed_exit_ids: allowed_exits,
            allow_direct_exit: true,
            expires_at_ms: now_unix_ms() + 120_000,
            vless_uuid: None,
            ss2022_user_psk: None,
            hy2_auth_token: None,
        };
        exit_auth.upsert_with_raw_token(&token, grant.clone());
        entry_auth.upsert_with_raw_token(&token, grant);

        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-jp".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        exit_router.set_dns_override("echo.fake-domain.test", IpAddr::V4(Ipv4Addr::LOCALHOST));

        let exit_srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&exit_auth),
            exit_router,
        )
        .await
        .unwrap();

        // 3. Entry Node MHVF1 relay pointing to Exit (`exit-jp`)
        let mut exit_map = HashMap::new();
        exit_map.insert("exit-jp".to_string(), exit_srv.local_addr());
        let entry_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "entry-hk".into(),
                exit_endpoints: Arc::new(RwLock::new(exit_map)),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let entry_srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&entry_auth),
            entry_router,
        )
        .await
        .unwrap();

        // 4. Client -> Entry -> Exit 2-hop TCP with logical domain!
        let ob_2hop = MeshExitOutbound::with_flow_config(
            "JP via Entry".into(),
            Some("exit-jp".into()),
            Arc::new(NullOverlayBridge),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::TransitEntry {
                    entry_addr: entry_srv.local_addr(),
                    target_exit_id: "exit-jp".into(),
                },
                user_token: Some(token),
                cred_rev: 10,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );

        let mut tcp_s = ob_2hop
            .dial_tcp(&TargetAddr::Domain(
                "echo.fake-domain.test".into(),
                tcp_echo_port,
            ))
            .await
            .unwrap();
        tcp_s.write_all(b"two-hop-tcp-ok").await.unwrap();
        let mut reply = [0u8; 14];
        tcp_s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"two-hop-tcp-ok");

        // 5. Client -> Entry -> Exit 2-hop UDP with logical domain!
        let udp_target = TargetAddr::Domain("echo.fake-domain.test".into(), udp_echo_port);
        let udp_s = ob_2hop.dial_udp(&udp_target).await.unwrap();
        udp_s.send_to(b"two-hop-udp-ok", &udp_target).await.unwrap();
        let mut ubuf = [0u8; 64];
        let (n, _) = udp_s.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..n], b"two-hop-udp-ok");

        // 6. RBAC: ungranted exit_id rejected by Entry!
        let ob_denied = MeshExitOutbound::with_flow_config(
            "US Denied".into(),
            Some("exit-us".into()),
            Arc::new(NullOverlayBridge),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::TransitEntry {
                    entry_addr: entry_srv.local_addr(),
                    target_exit_id: "exit-us".into(),
                },
                user_token: Some(token),
                cred_rev: 10,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );
        let err = ob_denied
            .dial_tcp(&TargetAddr::Domain(
                "echo.fake-domain.test".into(),
                tcp_echo_port,
            ))
            .await
            .err()
            .expect("ungranted exit must fail");
        assert!(err.to_string().contains("ExitDenied"));

        // 7. RBAC: unauthorized token rejected!
        let ob_bad_tok = MeshExitOutbound::with_flow_config(
            "BadTok".into(),
            Some("exit-jp".into()),
            Arc::new(NullOverlayBridge),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::DirectExit {
                    exit_addr: exit_srv.local_addr(),
                },
                user_token: Some([0x99u8; 32]),
                cred_rev: 10,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );
        let err = ob_bad_tok
            .dial_tcp(&TargetAddr::Domain(
                "echo.fake-domain.test".into(),
                tcp_echo_port,
            ))
            .await
            .err()
            .expect("bad token must fail");
        assert!(err.to_string().contains("Unauthorized"));

        // 8. Live revocation immediately terminates the active TCP stream `tcp_s`!
        entry_auth.revoke_user("alice");
        exit_auth.revoke_user("alice");
        let mut eof_buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_secs(2), tcp_s.read(&mut eof_buf))
            .await
            .expect("active flow must terminate promptly after revocation");
        assert!(matches!(res, Ok(0) | Err(_)));

        entry_srv.stop().await;
        exit_srv.stop().await;
    }

    #[tokio::test]
    async fn mhvf1_quota_cutoff_usage_deltas_and_anti_abuse_status_codes() {
        use crate::quota::UserQuotaLimits;

        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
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
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        let auth = NodeAuthTable::new();
        let token = [0x88u8; 32];
        let mut exits = HashSet::new();
        exits.insert("exit-quota".to_string());
        auth.upsert_with_raw_token_and_limits(
            &token,
            UserVpnGrant {
                user_id: "user-quota".into(),
                credential_rev: 1,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
            UserQuotaLimits {
                remaining_quota_bytes: Some(500),
                max_concurrent_flows: Some(2),
                ..Default::default()
            },
        );

        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-quota".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("quota.test", IpAddr::V4(Ipv4Addr::LOCALHOST));

        let srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            router,
        )
        .await
        .unwrap();

        let ob = MeshExitOutbound::with_flow_config(
            "QuotaExit".into(),
            Some("exit-quota".into()),
            Arc::new(NullOverlayBridge),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::DirectExit {
                    exit_addr: srv.local_addr(),
                },
                user_token: Some(token),
                cred_rev: 1,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );

        // 1. Open 1 TCP flow (100B echo -> 100 TX + 100 RX = 200B used) + 1 UDP flow (50B echo -> 50 TX + 50 RX = 100B used).
        let mut tcp1 = ob
            .dial_tcp(&TargetAddr::Domain("quota.test".into(), tcp_echo_port))
            .await
            .unwrap();
        let payload100 = vec![0x41u8; 100];
        tcp1.write_all(&payload100).await.unwrap();
        let mut r100 = vec![0u8; 100];
        tcp1.read_exact(&mut r100).await.unwrap();
        assert_eq!(r100, payload100);

        let udp_target = TargetAddr::Domain("quota.test".into(), udp_echo_port);
        let udp1 = ob.dial_udp(&udp_target).await.unwrap();
        let payload50 = vec![0x42u8; 50];
        udp1.send_to(&payload50, &udp_target).await.unwrap();
        let mut ur = [0u8; 128];
        let (n, _) = udp1.recv_from(&mut ur).await.unwrap();
        assert_eq!(&ur[..n], &payload50[..]);

        // 2. Third simultaneous flow exceeds max_concurrent_flows = 2 -> FlowLimitExceeded!
        let err_flow = ob
            .dial_tcp(&TargetAddr::Domain("quota.test".into(), tcp_echo_port))
            .await
            .err()
            .expect("3rd concurrent flow must fail with FlowLimitExceeded");
        assert!(
            err_flow.to_string().contains("FlowLimitExceeded"),
            "expected FlowLimitExceeded, got {err_flow}"
        );

        // 3. Verify exact byte accounting in drain_usage_deltas() (150 TX, 150 RX, 127.0.0.1 IP)!
        let deltas = auth.drain_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].user_id, "user-quota");
        assert_eq!(deltas[0].tx_bytes, 150);
        assert_eq!(deltas[0].rx_bytes, 150);
        assert_eq!(deltas[0].active_client_ips, vec!["127.0.0.1".to_string()]);
        assert_eq!(deltas[0].active_flows, 2);
        // Zero-delta drain returns empty!
        assert!(auth.drain_usage_deltas().is_empty());

        // 4. Burn remaining 200B quota over tcp1 -> active flow terminates immediately & new flow gets QuotaExceeded!
        let burst = vec![0x43u8; 250];
        let _ = tcp1.write_all(&burst).await;
        let mut eof_buf = [0u8; 64];
        let read_res = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match tcp1.read(&mut eof_buf).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => continue,
                }
            }
        })
        .await
        .expect("active TCP flow must terminate promptly on local quota exhaustion");
        assert!(read_res);

        let err_quota = ob
            .dial_tcp(&TargetAddr::Domain("quota.test".into(), tcp_echo_port))
            .await
            .err()
            .expect("flow after quota exhaustion must fail");
        assert!(
            err_quota.to_string().contains("QuotaExceeded"),
            "expected QuotaExceeded, got {err_quota}"
        );

        // 5. Suspend account -> new flow gets Suspended!
        auth.set_user_limits(
            "user-quota",
            UserQuotaLimits {
                suspended: true,
                ..Default::default()
            },
        );
        let err_susp = ob
            .dial_tcp(&TargetAddr::Domain("quota.test".into(), tcp_echo_port))
            .await
            .err()
            .expect("suspended account must fail");
        assert!(
            err_susp.to_string().contains("Suspended"),
            "expected Suspended, got {err_susp}"
        );

        srv.stop().await;
    }

    #[tokio::test]
    async fn two_hop_entry_only_vless_hysteria2_ss2022_to_exit_only_mhvf1_and_fail_closed() {
        use crate::flow_proto::{
            derive_hy2_auth_token, derive_ss2022_user_psk, derive_vless_uuid,
        };
        use crate::ingress::hysteria2::{Hysteria2Server, Hysteria2ServerConfig};
        use crate::ingress::reality::{VlessRealityServer, VlessRealityServerConfig};
        use crate::ingress::ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig};
        use crate::outbounds::hysteria2::Hysteria2Outbound;
        use crate::outbounds::shadowsocks::{ShadowsocksOutbound, SsCipherKind};
        use crate::outbounds::vless::VlessOutbound;
        use crate::subscription::RealityConfig;
        use crate::types::{OverlayTcpDialer, OutboundStream};
        use base64::Engine as _;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use uuid::Uuid;
        use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

        // 1. Local TCP + UDP echo servers behind Exit
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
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
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();

        // 2. Exit-only node (`exit-hk`): allow_direct_exit = false, authorized_entry_ips = [127.0.0.1]
        let token = [0x61u8; 32];
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert("exit-hk".to_string());

        let exit_auth = NodeAuthTable::new();
        let exit_grant = UserVpnGrant {
            user_id: "twohop-user".into(),
            credential_rev: 5,
            allowed_exit_ids: allowed_exits.clone(),
            allow_direct_exit: false, // Entry-only transit MUST work even when direct exit is disabled!
            expires_at_ms: now_unix_ms() + 60_000,
            vless_uuid: Some(derive_vless_uuid(&token)),
            ss2022_user_psk: Some(derive_ss2022_user_psk(&token)),
            hy2_auth_token: Some(derive_hy2_auth_token(&token)),
        };
        exit_auth.upsert_with_raw_token(&token, exit_grant.clone());
        exit_auth.set_user_authorized_entry_ips("twohop-user", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-hk".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        exit_router.set_dns_override("twohop.target.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let exit_mhvf = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&exit_auth),
            exit_router,
        )
        .await
        .unwrap();

        // 3. Entry-only node (`IngressNodeRole::Entry`) with a userspace OverlayTcpDialer mapping
        //    virtual overlay addr 100.65.0.3:18448 -> exit_mhvf.local_addr() (Bug #6a + Bug #5!)
        let virtual_exit_overlay_addr: SocketAddr = "100.65.0.3:18448".parse().unwrap();
        let ungranted_exit_overlay_addr: SocketAddr = "100.65.0.99:18448".parse().unwrap();
        let mut exit_map = HashMap::new();
        exit_map.insert("exit-hk".to_string(), virtual_exit_overlay_addr);
        exit_map.insert("exit-us-ungranted".to_string(), ungranted_exit_overlay_addr);

        struct EntryMockOverlayDialer {
            expected: SocketAddr,
            actual: SocketAddr,
            dials: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for EntryMockOverlayDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                addr == self.expected
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                timeout: Duration,
            ) -> anyhow::Result<OutboundStream> {
                assert_eq!(addr, self.expected);
                self.dials.fetch_add(1, Ordering::SeqCst);
                let tcp = tokio::time::timeout(timeout, TcpStream::connect(self.actual)).await??;
                Ok(Box::new(tcp))
            }
        }
        let overlay_dialer = Arc::new(EntryMockOverlayDialer {
            expected: virtual_exit_overlay_addr,
            actual: exit_mhvf.local_addr(),
            dials: AtomicUsize::new(0),
        });

        let entry_auth = NodeAuthTable::new();
        entry_auth.upsert_with_raw_token(&token, exit_grant);

        let entry_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "entry-hk".into(),
                exit_endpoints: Arc::new(RwLock::new(exit_map)),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        entry_router.set_overlay_dialer(Some(overlay_dialer.clone()));

        // Start ALL THREE public protocols on Entry-only node with default_exit_id: None
        let priv_bytes = [0x42u8; 32];
        let srv_pub = X25519PublicKey::from(&X25519StaticSecret::from(priv_bytes));
        let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub.as_bytes());
        let short_id = [0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0];
        let reality_srv = VlessRealityServer::start(
            VlessRealityServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                server_private_key: priv_bytes,
                allowed_short_ids: vec![short_id],
                dest_sni: "www.apple.com".into(),
                fallback_addr: decoy_addr,
                default_exit_id: None,
            },
            Arc::clone(&entry_auth),
            Arc::clone(&entry_router),
        )
        .await
        .unwrap();

        let hy2_srv = Hysteria2Server::start(
            Hysteria2ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                sni: "localhost".into(),
                cert_der: None,
                key_der: None,
                salamander_password: Some("entry-sal-pw".into()),
                default_exit_id: None,
            },
            Arc::clone(&entry_auth),
            Arc::clone(&entry_router),
        )
        .await
        .unwrap();

        let server_ipsk = vec![0x9Au8; 32];
        let ss_srv = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk: server_ipsk.clone(),
                default_exit_id: None,
                enable_udp: true,
            },
            Arc::clone(&entry_auth),
            Arc::clone(&entry_router),
        )
        .await
        .unwrap();

        let b64 = base64::engine::general_purpose::STANDARD;
        let vless_ob: Arc<dyn Outbound> = Arc::new(
            VlessOutbound::new(
                "entry-vless".into(),
                "127.0.0.1".into(),
                reality_srv.local_addr().port(),
                &Uuid::from_bytes(derive_vless_uuid(&token)).to_string(),
                None,
                true,
                Some("www.apple.com".into()),
                false,
                vec![],
                "tcp".into(),
                None,
                None,
                Some(RealityConfig {
                    public_key: pub_b64,
                    short_id: "11223344".into(),
                    server_name: "www.apple.com".into(),
                    fingerprint: None,
                }),
                true,
                Arc::new(NoopSocketBinder),
                vec![],
            )
            .unwrap(),
        );
        let hy2_ob: Arc<dyn Outbound> = Arc::new(
            Hysteria2Outbound::new(
                "entry-hy2".into(),
                "127.0.0.1".into(),
                hy2_srv.local_addr().port(),
                derive_hy2_auth_token(&token),
                Some("localhost".into()),
                true,
                Some("salamander".into()),
                Some("entry-sal-pw".into()),
                Some(100),
                Some(100),
                vec![],
                Arc::new(NoopSocketBinder),
                vec![],
            )
            .unwrap(),
        );
        let ss_ob: Arc<dyn Outbound> = Arc::new(
            ShadowsocksOutbound::new(
                "entry-ss2022".into(),
                "127.0.0.1".into(),
                ss_srv.local_addr().port(),
                "2022-blake3-aes-256-gcm",
                format!(
                    "{}:{}",
                    b64.encode(&server_ipsk),
                    b64.encode(derive_ss2022_user_psk(&token))
                ),
                true,
                Arc::new(NoopSocketBinder),
                vec![],
            )
            .unwrap(),
        );

        // 4. ALL THREE protocols succeed 2-hop TCP AND UDP via ViaEntryOutbound -> Entry-only -> OverlayTcpDialer -> Exit-only MHVF1!
        for (label, entry_ob) in [
            ("vless-reality", Arc::clone(&vless_ob)),
            ("hysteria2", Arc::clone(&hy2_ob)),
            ("ss2022", Arc::clone(&ss_ob)),
        ] {
            let twohop = MeshExitOutbound::with_flow_config(
                format!("2hop-{label}"),
                Some("exit-hk".into()),
                Arc::new(NullOverlayBridge),
                Arc::new(NoopSocketBinder),
                vec![],
                Some(MeshFlowDialConfig {
                    mode: MeshFlowRouteMode::ViaEntryOutbound {
                        entry_outbound: entry_ob,
                        exit_overlay_addr: virtual_exit_overlay_addr,
                    },
                    user_token: Some(token),
                    cred_rev: 5,
                    supports_ipv6: false,
                    prefer_flow_mode: true,
                }),
            );

            let mut tcp_s = twohop
                .dial_tcp(&TargetAddr::Domain("twohop.target.test".into(), tcp_port))
                .await
                .unwrap_or_else(|e| panic!("2-hop TCP failed for {label}: {e}"));
            let msg = format!("tcp-2hop-{label}");
            tcp_s.write_all(msg.as_bytes()).await.unwrap();
            tcp_s.flush().await.unwrap();
            let mut resp = vec![0u8; msg.len()];
            tcp_s.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, msg.as_bytes(), "2-hop TCP echo mismatch for {label}");

            let udp_target = TargetAddr::Domain("twohop.target.test".into(), udp_port);
            let udp_s = twohop
                .dial_udp(&udp_target)
                .await
                .unwrap_or_else(|e| panic!("2-hop UDP failed for {label}: {e}"));
            let umsg = format!("udp-2hop-{label}");
            udp_s.send_to(umsg.as_bytes(), &udp_target).await.unwrap();
            let mut ubuf = [0u8; 64];
            let (n, _) = udp_s.recv_from(&mut ubuf).await.unwrap();
            assert_eq!(&ubuf[..n], umsg.as_bytes(), "2-hop UDP echo mismatch for {label}");
        }
        // 3 protocols * (1 TCP + 1 UDP) = 6 dials through the Entry's OverlayTcpDialer!
        assert_eq!(overlay_dialer.dials.load(Ordering::SeqCst), 6);

        // 5. Entry-only MUST still fail-closed on arbitrary non-exit targets AND ungranted exits!
        for bad_target in [
            TargetAddr::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port)),
            TargetAddr::Domain("twohop.target.test".into(), tcp_port),
            TargetAddr::Socket(ungranted_exit_overlay_addr),
        ] {
            // Hysteria2 returns explicit error on dial_tcp when Entry rejects
            assert!(
                hy2_ob.dial_tcp(&bad_target).await.is_err(),
                "Entry-only Hysteria2 must fail-closed for {bad_target:?}"
            );
            // VLESS closes stream before VLESS response / echo
            if let Ok(mut vs) = vless_ob.dial_tcp(&bad_target).await {
                let _ = vs.write_all(b"probe").await;
                let mut b = [0u8; 16];
                let r = vs.read(&mut b).await;
                assert!(
                    matches!(r, Ok(0) | Err(_)),
                    "Entry-only VLESS must fail-closed for {bad_target:?}"
                );
            }
            // SS2022 closes stream before returning any payload
            if let Ok(mut ss) = ss_ob.dial_tcp(&bad_target).await {
                let _ = ss.write_all(b"probe").await;
                let mut b = [0u8; 16];
                let r = ss.read(&mut b).await;
                assert!(
                    matches!(r, Ok(0) | Err(_)),
                    "Entry-only SS2022 must fail-closed for {bad_target:?}"
                );
            }
        }

        reality_srv.stop().await;
        hy2_srv.stop().await;
        ss_srv.stop().await;
        exit_mhvf.stop().await;
    }

    #[tokio::test]
    async fn allow_direct_exit_false_enforced_across_all_four_exit_listeners() {
        use crate::flow_proto::{
            derive_hy2_auth_token, derive_ss2022_user_psk, derive_vless_uuid,
            mhvf_client_handshake_tcp,
        };
        use crate::ingress::hysteria2::{Hysteria2Server, Hysteria2ServerConfig};
        use crate::ingress::reality::{VlessRealityServer, VlessRealityServerConfig};
        use crate::ingress::ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig};
        use crate::outbounds::hysteria2::Hysteria2Outbound;
        use crate::outbounds::shadowsocks::{ShadowsocksOutbound, SsCipherKind};
        use crate::outbounds::vless::VlessOutbound;
        use crate::subscription::RealityConfig;
        use base64::Engine as _;
        use uuid::Uuid;
        use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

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
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();

        let token = [0x71u8; 32];
        let authorized_entry_ip: IpAddr = "100.65.0.2".parse().unwrap();
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert("exit-strict".to_string());

        let auth = NodeAuthTable::new();
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "strict-user".into(),
                credential_rev: 2,
                allowed_exit_ids: allowed_exits,
                allow_direct_exit: false,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: Some(derive_vless_uuid(&token)),
                ss2022_user_psk: Some(derive_ss2022_user_psk(&token)),
                hy2_auth_token: Some(derive_hy2_auth_token(&token)),
            },
        );
        // Only 100.65.0.2 is an authorized Entry; 127.0.0.1 is a direct client!
        auth.set_user_authorized_entry_ips("strict-user", [authorized_entry_ip]);

        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-strict".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("strict.target.test", IpAddr::V4(Ipv4Addr::LOCALHOST));

        let mhvf_srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&auth),
            Arc::clone(&router),
        )
        .await
        .unwrap();

        let priv_bytes = [0x47u8; 32];
        let srv_pub = X25519PublicKey::from(&X25519StaticSecret::from(priv_bytes));
        let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub.as_bytes());
        let short_id = [0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0];
        let reality_srv = VlessRealityServer::start(
            VlessRealityServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                server_private_key: priv_bytes,
                allowed_short_ids: vec![short_id],
                dest_sni: "www.apple.com".into(),
                fallback_addr: decoy_addr,
                default_exit_id: None,
            },
            Arc::clone(&auth),
            Arc::clone(&router),
        )
        .await
        .unwrap();

        let hy2_srv = Hysteria2Server::start(
            Hysteria2ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                sni: "localhost".into(),
                cert_der: None,
                key_der: None,
                salamander_password: None,
                default_exit_id: None,
            },
            Arc::clone(&auth),
            Arc::clone(&router),
        )
        .await
        .unwrap();

        let server_ipsk = vec![0xD3u8; 32];
        let ss_srv = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk: server_ipsk.clone(),
                default_exit_id: None,
                enable_udp: true,
            },
            Arc::clone(&auth),
            Arc::clone(&router),
        )
        .await
        .unwrap();

        let target = TargetAddr::Domain("strict.target.test".into(), tcp_port);

        // 1. Direct MHVF1 TcpDial from non-Entry IP (127.0.0.1) -> REJECTED with Unauthorized!
        let direct_mhvf = MeshExitOutbound::with_flow_config(
            "DirectMhvf".into(),
            Some("exit-strict".into()),
            Arc::new(NullOverlayBridge),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::DirectExit {
                    exit_addr: mhvf_srv.local_addr(),
                },
                user_token: Some(token),
                cred_rev: 2,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );
        let err = direct_mhvf.dial_tcp(&target).await.err().expect("direct MHVF1 must be rejected");
        assert!(
            err.to_string().contains("Unauthorized")
                && err.to_string().contains("direct exit access disabled"),
            "unexpected MHVF1 error: {err}"
        );

        // 2. Spoofed MHVF1 TransitTcp to Exit-only from non-Entry IP -> ALSO REJECTED!
        let spoof_transit = MeshExitOutbound::with_flow_config(
            "SpoofTransit".into(),
            Some("exit-strict".into()),
            Arc::new(NullOverlayBridge),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::TransitEntry {
                    entry_addr: mhvf_srv.local_addr(),
                    target_exit_id: "exit-strict".into(),
                },
                user_token: Some(token),
                cred_rev: 2,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );
        assert!(
            spoof_transit.dial_tcp(&target).await.is_err(),
            "spoofed TransitTcp to Exit-only must be rejected"
        );

        // 3. Direct VLESS-REALITY to Exit -> REJECTED!
        let vless_cli = VlessOutbound::new(
            "direct-vless".into(),
            "127.0.0.1".into(),
            reality_srv.local_addr().port(),
            &Uuid::from_bytes(derive_vless_uuid(&token)).to_string(),
            None,
            true,
            Some("www.apple.com".into()),
            false,
            vec![],
            "tcp".into(),
            None,
            None,
            Some(RealityConfig {
                public_key: pub_b64,
                short_id: "aabbccdd".into(),
                server_name: "www.apple.com".into(),
                fingerprint: None,
            }),
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();
        if let Ok(mut vs) = vless_cli.dial_tcp(&target).await {
            let _ = vs.write_all(b"direct-denied").await;
            let mut b = [0u8; 16];
            let r = vs.read(&mut b).await;
            assert!(matches!(r, Ok(0) | Err(_)), "direct VLESS must be rejected on allow_direct_exit=false");
        }

        // 4. Direct Hysteria2 to Exit -> REJECTED (HTTP 404)!
        let hy2_cli = Hysteria2Outbound::new(
            "direct-hy2".into(),
            "127.0.0.1".into(),
            hy2_srv.local_addr().port(),
            derive_hy2_auth_token(&token),
            Some("localhost".into()),
            true,
            None,
            None,
            None,
            None,
            vec![],
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();
        assert!(
            hy2_cli.dial_tcp(&target).await.is_err(),
            "direct Hysteria2 must be rejected on allow_direct_exit=false"
        );

        // 5. Direct Shadowsocks-2022 to Exit -> REJECTED!
        let b64 = base64::engine::general_purpose::STANDARD;
        let ss_cli = ShadowsocksOutbound::new(
            "direct-ss2022".into(),
            "127.0.0.1".into(),
            ss_srv.local_addr().port(),
            "2022-blake3-aes-256-gcm",
            format!(
                "{}:{}",
                b64.encode(&server_ipsk),
                b64.encode(derive_ss2022_user_psk(&token))
            ),
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();
        if let Ok(mut ss) = ss_cli.dial_tcp(&target).await {
            let _ = ss.write_all(b"direct-denied").await;
            let mut b = [0u8; 16];
            let r = ss.read(&mut b).await;
            assert!(matches!(r, Ok(0) | Err(_)), "direct SS2022 must be rejected on allow_direct_exit=false");
        }

        // 6. Entry-relayed MHVF1 from authorized Entry IP (100.65.0.2) -> ALLOWED!
        let (client_io, server_io) = tokio::io::duplex(8192);
        let auth_srv = Arc::clone(&auth);
        let router_srv = Arc::clone(&router);
        let srv_task = tokio::spawn(async move {
            serve_mhvf_stream(server_io, authorized_entry_ip, auth_srv, router_srv).await
        });
        let req = MhvfRequest {
            cmd: MhvfCmd::TcpDial,
            cred_rev: 2,
            user_token: token,
            target_exit_id: None,
            chain: None,
            target: target.clone(),
        };
        let mut relayed = mhvf_client_handshake_tcp(Box::new(client_io), &req)
            .await
            .expect("MHVF1 from authorized Entry IP must succeed even when allow_direct_exit=false");
        relayed.write_all(b"via-entry-allowed").await.unwrap();
        relayed.flush().await.unwrap();
        let mut rbuf = [0u8; 17];
        relayed.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"via-entry-allowed");
        drop(relayed);
        let _ = srv_task.await;

        mhvf_srv.stop().await;
        reality_srv.stop().await;
        hy2_srv.stop().await;
        ss_srv.stop().await;
    }

    #[tokio::test]
    async fn four_hop_chain_tcp_udp_predecessor_check_rbac_single_billing_and_mid_flow_revocation() {
        use crate::ingress::ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig};
        use crate::outbounds::shadowsocks::{ShadowsocksOutbound, SsCipherKind};
        use crate::topology::{VpnCompiledTransitRoute, compute_transit_route_id};
        use crate::types::OverlayTcpDialer;
        use base64::Engine as _;

        // 1. Target TCP + UDP echo servers representing Internet destinations
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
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
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        // 2. Build 4 intermediate hops + final Exit (`hop0 -> hop1 -> hop2 -> hop3 -> exit`)
        let tenant_id = "tid-4hop";
        let policy_rev = 11u64;
        let hop_ids = vec![
            "hop0-gz".to_string(),
            "hop1-hk".to_string(),
            "hop2-sg".to_string(),
            "hop3-jp".to_string(),
        ];
        let exit_id = "exit-tokyo";
        let route_id = compute_transit_route_id(tenant_id, policy_rev, &hop_ids, exit_id);

        let token = [0xC4u8; 32];
        let user_psk = crate::flow_proto::derive_ss2022_user_psk(&token);
        let mut allowed_exits = HashSet::new();
        allowed_exits.insert(exit_id.to_string());
        let grant = UserVpnGrant {
            user_id: "alice-chain".into(),
            credential_rev: 5,
            allowed_exit_ids: allowed_exits,
            allow_direct_exit: false,
            expires_at_ms: now_unix_ms() + 120_000,
            vless_uuid: None,
            ss2022_user_psk: Some(user_psk),
            hy2_auth_token: None,
        };

        let hop0_auth = NodeAuthTable::new();
        let hop1_auth = NodeAuthTable::new();
        let hop2_auth = NodeAuthTable::new();
        let hop3_auth = NodeAuthTable::new();
        let exit_auth = NodeAuthTable::new();
        for a in [&hop0_auth, &hop1_auth, &hop2_auth, &hop3_auth, &exit_auth] {
            a.upsert_with_raw_token(&token, grant.clone());
        }

        let r0 = VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 0,
            hop_node_id: "hop0-gz".into(),
            expected_prev_overlay_ip: None,
            next_node_id: "hop1-hk".into(),
            next_overlay_addr: Some("100.64.0.11:18443".into()),
            is_final_exit: false,
        };
        let r1 = VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 1,
            hop_node_id: "hop1-hk".into(),
            expected_prev_overlay_ip: Some("100.64.0.10".into()),
            next_node_id: "hop2-sg".into(),
            next_overlay_addr: Some("100.64.0.12:18443".into()),
            is_final_exit: false,
        };
        let r2 = VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 2,
            hop_node_id: "hop2-sg".into(),
            expected_prev_overlay_ip: Some("100.64.0.11".into()),
            next_node_id: "hop3-jp".into(),
            next_overlay_addr: Some("100.64.0.13:18443".into()),
            is_final_exit: false,
        };
        let r3 = VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 3,
            hop_node_id: "hop3-jp".into(),
            expected_prev_overlay_ip: Some("100.64.0.12".into()),
            next_node_id: exit_id.into(),
            next_overlay_addr: Some("100.64.0.20:18443".into()),
            is_final_exit: false,
        };
        let r_exit = VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 4,
            hop_node_id: exit_id.into(),
            expected_prev_overlay_ip: Some("100.64.0.13".into()),
            next_node_id: String::new(),
            next_overlay_addr: None,
            is_final_exit: true,
        };

        hop0_auth.set_transit_routes(vec![r0]);
        hop1_auth.set_transit_routes(vec![r1]);
        hop2_auth.set_transit_routes(vec![r2.clone()]);
        hop3_auth.set_transit_routes(vec![r3]);
        exit_auth.set_transit_routes(vec![r_exit]);

        // In-process overlay fabric routing 100.64.0.X:18443 to each node's `serve_mhvf_stream`
        // while preserving the caller's exact authenticated overlay source IP!
        struct InProcessMeshFabric {
            nodes: RwLock<HashMap<SocketAddr, (Arc<NodeAuthTable>, Arc<IngressRouter>)>>,
        }
        struct NodeOverlayDialer {
            src_ip: IpAddr,
            fabric: Arc<InProcessMeshFabric>,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for NodeOverlayDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                self.fabric.nodes.read().contains_key(&addr)
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<crate::types::OutboundStream> {
                let Some((auth, router)) = self.fabric.nodes.read().get(&addr).cloned() else {
                    anyhow::bail!("no mock overlay node at {addr}");
                };
                let (cli, srv) = tokio::io::duplex(64 * 1024);
                let src_ip = self.src_ip;
                tokio::spawn(async move {
                    let _ = serve_mhvf_stream(srv, src_ip, auth, router).await;
                });
                Ok(Box::new(cli))
            }
        }

        let fabric = Arc::new(InProcessMeshFabric {
            nodes: RwLock::new(HashMap::new()),
        });

        let mk_entry_router = |id: &str, src_ip: &str| {
            let r = IngressRouter::with_loopback_egress(
                IngressNodeRole::Entry {
                    node_id: id.into(),
                    exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
                },
                Arc::new(NoopSocketBinder),
                vec![],
                true,
            );
            r.set_overlay_dialer(Some(Arc::new(NodeOverlayDialer {
                src_ip: src_ip.parse().unwrap(),
                fabric: Arc::clone(&fabric),
            })));
            r
        };
        let hop0_router = mk_entry_router("hop0-gz", "100.64.0.10");
        let hop1_router = mk_entry_router("hop1-hk", "100.64.0.11");
        let hop2_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Hybrid {
                node_id: "hop2-sg".into(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        hop2_router.set_overlay_dialer(Some(Arc::new(NodeOverlayDialer {
            src_ip: "100.64.0.12".parse().unwrap(),
            fabric: Arc::clone(&fabric),
        })));
        let hop3_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Hybrid {
                node_id: "hop3-jp".into(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        hop3_router.set_overlay_dialer(Some(Arc::new(NodeOverlayDialer {
            src_ip: "100.64.0.13".parse().unwrap(),
            fabric: Arc::clone(&fabric),
        })));
        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: exit_id.into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        exit_router.set_dns_override("chain4.test", IpAddr::V4(Ipv4Addr::LOCALHOST));

        {
            let mut g = fabric.nodes.write();
            g.insert(
                "100.64.0.10:18443".parse().unwrap(),
                (Arc::clone(&hop0_auth), Arc::clone(&hop0_router)),
            );
            g.insert(
                "100.64.0.11:18443".parse().unwrap(),
                (Arc::clone(&hop1_auth), Arc::clone(&hop1_router)),
            );
            g.insert(
                "100.64.0.12:18443".parse().unwrap(),
                (Arc::clone(&hop2_auth), Arc::clone(&hop2_router)),
            );
            g.insert(
                "100.64.0.13:18443".parse().unwrap(),
                (Arc::clone(&hop3_auth), Arc::clone(&hop3_router)),
            );
            g.insert(
                "100.64.0.20:18443".parse().unwrap(),
                (Arc::clone(&exit_auth), Arc::clone(&exit_router)),
            );
        }

        // Enable public Entry hop-0 chain handoff on hop0 via Shadowsocks-2022!
        hop0_router.set_local_chain_mhvf(
            "100.64.0.10:18443".parse().unwrap(),
            Arc::clone(&hop0_auth),
        );
        let server_ipsk = vec![0xA1u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD;
        let ss_hop0 = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk: server_ipsk.clone(),
                default_exit_id: None,
                enable_udp: true,
            },
            Arc::clone(&hop0_auth),
            Arc::clone(&hop0_router),
        )
        .await
        .unwrap();

        // Non-overlay public IP next-hop MUST fail closed!
        assert!(
            hop0_router
                .dial_verified_overlay_tcp_dispatched("203.0.113.5:18443".parse().unwrap())
                .await
                .is_err(),
            "non-overlay public IP next-hop must be rejected fail-closed"
        );

        // Build client OverlayBridge pointing to the in-process fabric
        struct ClientFabricOverlay {
            dialer: Arc<dyn OverlayTcpDialer>,
        }
        impl crate::types::OverlayBridge for ClientFabricOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<crate::types::ExitNodeCandidate> {
                vec![crate::types::ExitNodeCandidate {
                    node_id: "exit-tokyo".into(),
                    name: "hyonix-tokyo".into(),
                    overlay_ip: "100.64.0.20".into(),
                    online: true,
                    rtt_ms: None,
                }]
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                Some(Arc::clone(&self.dialer))
            }
        }
        let client_overlay: crate::types::SharedOverlayBridge = Arc::new(ClientFabricOverlay {
            dialer: Arc::new(NodeOverlayDialer {
                src_ip: "100.64.0.200".parse().unwrap(),
                fabric: Arc::clone(&fabric),
            }),
        });

        // 3. 4-hop ChainTcp AND ChainUdp via direct MHVF to hop0 overlay!
        let ob_4hop = MeshExitOutbound::with_flow_config(
            "4-Hop Direct MHVF".into(),
            Some(exit_id.into()),
            Arc::clone(&client_overlay),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::ChainTransit {
                    entry_outbound: None,
                    hop0_overlay_addr: "100.64.0.10:18443".parse().unwrap(),
                    route_id: route_id.clone(),
                    policy_rev,
                    target_exit_id: exit_id.into(),
                },
                user_token: Some(token),
                cred_rev: 5,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );

        let mut tcp_s = ob_4hop
            .dial_tcp(&TargetAddr::Domain("chain4.test".into(), tcp_echo_port))
            .await
            .expect("4-hop ChainTcp must succeed");
        tcp_s.write_all(b"four-hop-tcp-echo").await.unwrap();
        tcp_s.flush().await.unwrap();
        let mut rbuf = [0u8; 17];
        tcp_s.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"four-hop-tcp-echo");

        let udp_target = TargetAddr::Domain("chain4.test".into(), udp_echo_port);
        let udp_s = ob_4hop
            .dial_udp(&udp_target)
            .await
            .expect("4-hop ChainUdp must succeed");
        udp_s.send_to(b"four-hop-udp-echo", &udp_target).await.unwrap();
        let mut ubuf = [0u8; 64];
        let (un, _) = udp_s.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..un], b"four-hop-udp-echo");
        drop(udp_s);

        // 4. Public Entry (SS2022) -> hop0 local chain duplex -> hop1 -> hop2 -> hop3 -> Exit!
        let ss_entry_ob: Arc<dyn Outbound> = Arc::new(
            ShadowsocksOutbound::new(
                "ss2022-hop0".into(),
                "127.0.0.1".into(),
                ss_hop0.local_addr().port(),
                "2022-blake3-aes-256-gcm",
                format!("{}:{}", b64.encode(&server_ipsk), b64.encode(user_psk)),
                true,
                Arc::new(NoopSocketBinder),
                vec![],
            )
            .unwrap(),
        );
        let ob_4hop_public = MeshExitOutbound::with_flow_config(
            "4-Hop Via SS2022".into(),
            Some(exit_id.into()),
            Arc::clone(&client_overlay),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::ChainTransit {
                    entry_outbound: Some(ss_entry_ob),
                    hop0_overlay_addr: "100.64.0.10:18443".parse().unwrap(),
                    route_id: route_id.clone(),
                    policy_rev,
                    target_exit_id: exit_id.into(),
                },
                user_token: Some(token),
                cred_rev: 5,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );
        let mut pub_s = ob_4hop_public
            .dial_tcp(&TargetAddr::Domain("chain4.test".into(), tcp_echo_port))
            .await
            .expect("4-hop ChainTcp via public SS2022 Entry must succeed");
        pub_s.write_all(b"public-entry-4hop").await.unwrap();
        pub_s.flush().await.unwrap();
        let mut pbuf = [0u8; 17];
        pub_s.read_exact(&mut pbuf).await.unwrap();
        assert_eq!(&pbuf, b"public-entry-4hop");
        drop(pub_s);

        // 5. Mid-flow revocation: removing compiled route on intermediate hop2 IMMEDIATELY
        //    terminates the live 4-hop TCP flow `tcp_s`!
        hop2_auth.set_transit_routes(vec![]);
        let mut eof = [0u8; 8];
        let term = tokio::time::timeout(Duration::from_secs(2), tcp_s.read(&mut eof))
            .await
            .expect("active 4-hop flow must terminate immediately when intermediate route is revoked");
        assert!(matches!(term, Ok(0) | Err(_)));
        drop(tcp_s);
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 6. Single-boundary billing: intermediate hops (hop0..hop3) MUST bill 0 bytes,
        //    while final Exit bills the user traffic ONCE!
        for (label, auth) in [
            ("hop0", &hop0_auth),
            ("hop1", &hop1_auth),
            ("hop2", &hop2_auth),
            ("hop3", &hop3_auth),
        ] {
            let total_bytes: u64 = auth
                .drain_usage_deltas()
                .into_iter()
                .map(|d| d.tx_bytes + d.rx_bytes)
                .sum();
            assert_eq!(
                total_bytes, 0,
                "intermediate {label} must NOT bill forwarded bytes (single-boundary billing)"
            );
        }
        let exit_billed: u64 = exit_auth
            .drain_usage_deltas()
            .into_iter()
            .map(|d| d.tx_bytes + d.rx_bytes)
            .sum();
        assert!(
            exit_billed >= 34,
            "final Exit must record billable bytes once, got {exit_billed}"
        );

        // Restore hop2 route for predecessor & unauthorized-hop rejection checks.
        hop2_auth.set_transit_routes(vec![r2]);

        // 7. Wrong predecessor overlay IP rejection: dialing hop2 directly from 100.64.0.99
        //    instead of expected 100.64.0.11 MUST fail with Unauthorized!
        let (bad_cli, bad_srv) = tokio::io::duplex(8192);
        let h2a = Arc::clone(&hop2_auth);
        let h2r = Arc::clone(&hop2_router);
        let bad_task = tokio::spawn(async move {
            serve_mhvf_stream(bad_srv, "100.64.0.99".parse().unwrap(), h2a, h2r).await
        });
        let bad_req = MhvfRequest {
            cmd: MhvfCmd::ChainTcp,
            cred_rev: 5,
            user_token: token,
            target_exit_id: Some(exit_id.into()),
            chain: Some(MhvfChainHeader {
                route_id: route_id.clone(),
                policy_rev,
                hop_index: 2,
            }),
            target: TargetAddr::Domain("chain4.test".into(), tcp_echo_port),
        };
        let pred_err = mhvf_client_handshake_tcp(Box::new(bad_cli), &bad_req)
            .await
            .err()
            .expect("wrong predecessor IP must be rejected");
        assert!(
            pred_err.to_string().contains("Unauthorized")
                && pred_err.to_string().contains("predecessor"),
            "unexpected predecessor error: {pred_err}"
        );
        let _ = bad_task.await;

        // 8. Unauthorized intermediate hop rejection: revoking user on hop2 causes hop0
        //    chain dial to fail with Unauthorized propagated cleanly upstream!
        hop2_auth.revoke_user("alice-chain");
        let unauth_err = ob_4hop
            .dial_tcp(&TargetAddr::Domain("chain4.test".into(), tcp_echo_port))
            .await
            .err()
            .expect("unauthorized intermediate hop must reject chain dial");
        assert!(
            unauth_err.to_string().contains("Unauthorized"),
            "expected Unauthorized propagated from hop2, got: {unauth_err}"
        );

        ss_hop0.stop().await;
    }

    #[tokio::test]
    async fn mhvf1_four_hop_chain_udp_heavy_concurrent_bidirectional_zero_desync() {
        use crate::topology::{VpnCompiledTransitRoute, compute_transit_route_id};
        use crate::types::OverlayTcpDialer;

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        let token = [0x63u8; 32];
        let token_hash = crate::flow_proto::hash_user_token(&token);
        let exit_id = "exit-udp4";
        let policy_rev = 11u64;
        let hops = vec![
            "u-hop0".to_string(),
            "u-hop1".to_string(),
            "u-hop2".to_string(),
            "u-hop3".to_string(),
        ];
        let route_id = compute_transit_route_id("tenant-udp", policy_rev, &hops, exit_id);

        let grant = UserVpnGrant {
            user_id: "udp-stress-user".into(),
            credential_rev: 2,
            allowed_exit_ids: HashSet::from([exit_id.to_string()]),
            allow_direct_exit: false,
            expires_at_ms: now_unix_ms() + 60_000,
            vless_uuid: None,
            ss2022_user_psk: None,
            hy2_auth_token: None,
        };

        let mk_auth = |can_fwd: bool| {
            let t = NodeAuthTable::new();
            t.replace_all(vec![(
                token_hash,
                can_fwd.then_some(token),
                grant.clone(),
            )]);
            t
        };

        let hop0_auth = mk_auth(true);
        let hop1_auth = mk_auth(true);
        let hop2_auth = mk_auth(true);
        let hop3_auth = mk_auth(true);
        let exit_auth = mk_auth(false);

        hop0_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 0,
            hop_node_id: "u-hop0".into(),
            expected_prev_overlay_ip: None,
            next_node_id: "u-hop1".into(),
            next_overlay_addr: Some("100.64.10.11:18443".into()),
            is_final_exit: false,
        }]);
        hop1_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 1,
            hop_node_id: "u-hop1".into(),
            expected_prev_overlay_ip: Some("100.64.10.10".into()),
            next_node_id: "u-hop2".into(),
            next_overlay_addr: Some("100.64.10.12:18443".into()),
            is_final_exit: false,
        }]);
        hop2_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 2,
            hop_node_id: "u-hop2".into(),
            expected_prev_overlay_ip: Some("100.64.10.11".into()),
            next_node_id: "u-hop3".into(),
            next_overlay_addr: Some("100.64.10.13:18443".into()),
            is_final_exit: false,
        }]);
        hop3_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 3,
            hop_node_id: "u-hop3".into(),
            expected_prev_overlay_ip: Some("100.64.10.12".into()),
            next_node_id: exit_id.into(),
            next_overlay_addr: Some("100.64.10.20:18443".into()),
            is_final_exit: false,
        }]);
        exit_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 4,
            hop_node_id: exit_id.into(),
            expected_prev_overlay_ip: Some("100.64.10.13".into()),
            next_node_id: String::new(),
            next_overlay_addr: None,
            is_final_exit: true,
        }]);

        struct UdpFabric {
            nodes: RwLock<HashMap<SocketAddr, (Arc<NodeAuthTable>, Arc<IngressRouter>)>>,
        }
        struct UdpNodeDialer {
            src_ip: IpAddr,
            fabric: Arc<UdpFabric>,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for UdpNodeDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                self.fabric.nodes.read().contains_key(&addr)
            }
            async fn dial_overlay_tcp(
                &self,
                addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<crate::types::OutboundStream> {
                let (auth, router) = self
                    .fabric
                    .nodes
                    .read()
                    .get(&addr)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("missing node {addr}"))?;
                // Deliberately small duplex buffer (256 B) to force split reads/writes across
                // frame boundaries under concurrent bidirectional UDP traffic!
                let (cli, srv) = tokio::io::duplex(256);
                let src_ip = self.src_ip;
                tokio::spawn(async move {
                    let _ = serve_mhvf_stream(srv, src_ip, auth, router).await;
                });
                Ok(Box::new(cli))
            }
        }

        let fabric = Arc::new(UdpFabric {
            nodes: RwLock::new(HashMap::new()),
        });
        let mk_entry = |id: &str, ip: &str| {
            let r = IngressRouter::with_loopback_egress(
                IngressNodeRole::Entry {
                    node_id: id.into(),
                    exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
                },
                Arc::new(NoopSocketBinder),
                vec![],
                true,
            );
            r.set_overlay_dialer(Some(Arc::new(UdpNodeDialer {
                src_ip: ip.parse().unwrap(),
                fabric: Arc::clone(&fabric),
            })));
            r
        };
        let r0 = mk_entry("u-hop0", "100.64.10.10");
        let r1 = mk_entry("u-hop1", "100.64.10.11");
        let r2 = mk_entry("u-hop2", "100.64.10.12");
        let r3 = mk_entry("u-hop3", "100.64.10.13");
        let rex = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: exit_id.into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        {
            let mut g = fabric.nodes.write();
            g.insert("100.64.10.10:18443".parse().unwrap(), (hop0_auth, r0));
            g.insert("100.64.10.11:18443".parse().unwrap(), (hop1_auth, r1));
            g.insert("100.64.10.12:18443".parse().unwrap(), (hop2_auth, r2));
            g.insert("100.64.10.13:18443".parse().unwrap(), (hop3_auth, r3));
            g.insert("100.64.10.20:18443".parse().unwrap(), (exit_auth, rex));
        }

        struct ClientOverlay(Arc<dyn OverlayTcpDialer>);
        impl crate::types::OverlayBridge for ClientOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
                crate::types::is_mesh_overlay_ip(ip)
            }
            fn list_approved_exit_nodes(&self) -> Vec<crate::types::ExitNodeCandidate> {
                vec![]
            }
            fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
                Some(Arc::clone(&self.0))
            }
        }

        let ob = MeshExitOutbound::with_flow_config(
            "4-Hop UDP Stress".into(),
            Some(exit_id.into()),
            Arc::new(ClientOverlay(Arc::new(UdpNodeDialer {
                src_ip: "100.64.10.200".parse().unwrap(),
                fabric: Arc::clone(&fabric),
            }))),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::ChainTransit {
                    entry_outbound: None,
                    hop0_overlay_addr: "100.64.10.10:18443".parse().unwrap(),
                    route_id,
                    policy_rev,
                    target_exit_id: exit_id.into(),
                },
                user_token: Some(token),
                cred_rev: 2,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );

        let target = TargetAddr::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_echo_port));
        let udp: Arc<dyn crate::outbounds::OutboundUdpSocket> =
            Arc::from(ob.dial_udp(&target).await.expect("4-hop ChainUdp dial"));

        const PACKET_COUNT: usize = 160;
        let expected: Vec<Vec<u8>> = (0..PACKET_COUNT)
            .map(|seq| {
                let len = 8 + ((seq * 53) % 900);
                let mut p = vec![0u8; len];
                p[0..4].copy_from_slice(&(seq as u32).to_be_bytes());
                for (i, b) in p[4..].iter_mut().enumerate() {
                    *b = ((seq + i * 7) & 0xFF) as u8;
                }
                p
            })
            .collect();

        let udp_tx = Arc::clone(&udp);
        let expected_tx = expected.clone();
        let target_tx = target.clone();
        let sender = tokio::spawn(async move {
            for payload in expected_tx {
                udp_tx.send_to(&payload, &target_tx).await.unwrap();
                // Yield periodically so replies stream back concurrently while sends are in flight.
                tokio::task::yield_now().await;
            }
        });

        let mut received = HashMap::<u32, Vec<u8>>::with_capacity(PACKET_COUNT);
        let mut rbuf = vec![0u8; 2048];
        let recv_res = tokio::time::timeout(Duration::from_secs(10), async {
            while received.len() < PACKET_COUNT {
                let (n, _) = udp.recv_from(&mut rbuf).await.expect("no framing desync");
                assert!(n >= 4, "received truncated UDP frame of {n} bytes");
                let seq = u32::from_be_bytes(rbuf[0..4].try_into().unwrap());
                assert_eq!(
                    &rbuf[..n],
                    expected[seq as usize].as_slice(),
                    "payload mismatch on packet {seq} (framing desync!)"
                );
                received.insert(seq, rbuf[..n].to_vec());
            }
        })
        .await;
        sender.await.unwrap();
        assert!(
            recv_res.is_ok(),
            "expected all {PACKET_COUNT} concurrent bidirectional UDP packets through 4-hop ChainUdp, received {}",
            received.len()
        );
    }

    #[tokio::test]
    async fn public_ss2022_hop0_chain_respects_max_concurrent_flows_one_without_double_permit() {
        use crate::ingress::ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig};
        use crate::outbounds::shadowsocks::{ShadowsocksOutbound, SsCipherKind};
        use crate::quota::UserQuotaLimits;
        use crate::topology::{VpnCompiledTransitRoute, compute_transit_route_id};
        use crate::types::OverlayTcpDialer;
        use base64::Engine as _;

        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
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

        let token = [0x44u8; 32];
        let token_hash = crate::flow_proto::hash_user_token(&token);
        let user_psk = crate::flow_proto::derive_ss2022_user_psk(&token);
        let exit_id = "exit-flow1";
        let policy_rev = 3u64;
        let route_id = compute_transit_route_id(
            "tenant-flow1",
            policy_rev,
            &["hop0-flow1".to_string()],
            exit_id,
        );

        let grant = UserVpnGrant {
            user_id: "user-flow1".into(),
            credential_rev: 1,
            allowed_exit_ids: HashSet::from([exit_id.to_string()]),
            allow_direct_exit: false,
            expires_at_ms: now_unix_ms() + 60_000,
            vless_uuid: None,
            ss2022_user_psk: Some(user_psk),
            hy2_auth_token: None,
        };
        let strict_one_flow = UserQuotaLimits {
            max_concurrent_flows: Some(1),
            ..Default::default()
        };

        let hop0_auth = NodeAuthTable::new();
        hop0_auth.replace_all_with_limits_and_entries(vec![(
            token_hash,
            Some(token),
            grant.clone(),
            strict_one_flow.clone(),
            HashSet::new(),
        )]);
        hop0_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 0,
            hop_node_id: "hop0-flow1".into(),
            expected_prev_overlay_ip: None,
            next_node_id: exit_id.into(),
            next_overlay_addr: Some("100.64.20.20:18443".into()),
            is_final_exit: false,
        }]);

        let exit_auth = NodeAuthTable::new();
        exit_auth.replace_all_with_limits_and_entries(vec![(
            token_hash,
            None,
            grant,
            strict_one_flow,
            HashSet::from(["100.64.20.10".parse().unwrap()]),
        )]);
        exit_auth.set_transit_routes(vec![VpnCompiledTransitRoute {
            route_id: route_id.clone(),
            policy_rev,
            exit_node_id: exit_id.into(),
            hop_index: 1,
            hop_node_id: exit_id.into(),
            expected_prev_overlay_ip: Some("100.64.20.10".into()),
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

        struct DirectExitDialer {
            auth: Arc<NodeAuthTable>,
            router: Arc<IngressRouter>,
        }
        #[async_trait::async_trait]
        impl OverlayTcpDialer for DirectExitDialer {
            fn handles_addr(&self, addr: SocketAddr) -> bool {
                addr == "100.64.20.20:18443".parse::<SocketAddr>().unwrap()
            }
            async fn dial_overlay_tcp(
                &self,
                _addr: SocketAddr,
                _timeout: Duration,
            ) -> Result<crate::types::OutboundStream> {
                let (cli, srv) = tokio::io::duplex(32 * 1024);
                let auth = Arc::clone(&self.auth);
                let router = Arc::clone(&self.router);
                tokio::spawn(async move {
                    let _ = serve_mhvf_stream(srv, "100.64.20.10".parse().unwrap(), auth, router).await;
                });
                Ok(Box::new(cli))
            }
        }

        let hop0_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "hop0-flow1".into(),
                exit_endpoints: Arc::new(RwLock::new(HashMap::new())),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        hop0_router.set_overlay_dialer(Some(Arc::new(DirectExitDialer {
            auth: Arc::clone(&exit_auth),
            router: Arc::clone(&exit_router),
        })));
        hop0_router.set_local_chain_mhvf(
            "100.64.20.10:18443".parse().unwrap(),
            Arc::clone(&hop0_auth),
        );

        let server_ipsk = vec![0xB7u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD;
        let ss_hop0 = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk: server_ipsk.clone(),
                default_exit_id: None,
                enable_udp: false,
            },
            Arc::clone(&hop0_auth),
            Arc::clone(&hop0_router),
        )
        .await
        .unwrap();

        let ss_entry_ob: Arc<dyn Outbound> = Arc::new(
            ShadowsocksOutbound::new(
                "ss2022-flow1".into(),
                "127.0.0.1".into(),
                ss_hop0.local_addr().port(),
                "2022-blake3-aes-256-gcm",
                format!("{}:{}", b64.encode(&server_ipsk), b64.encode(user_psk)),
                true,
                Arc::new(NoopSocketBinder),
                vec![],
            )
            .unwrap(),
        );
        let chain_ob = MeshExitOutbound::with_flow_config(
            "Public-SS2022-Chain".into(),
            Some(exit_id.into()),
            Arc::new(NullOverlayBridge),
            Arc::new(NoopSocketBinder),
            vec![],
            Some(MeshFlowDialConfig {
                mode: MeshFlowRouteMode::ChainTransit {
                    entry_outbound: Some(ss_entry_ob),
                    hop0_overlay_addr: "100.64.20.10:18443".parse().unwrap(),
                    route_id,
                    policy_rev,
                    target_exit_id: exit_id.into(),
                },
                user_token: Some(token),
                cred_rev: 1,
                supports_ipv6: false,
                prefer_flow_mode: true,
            }),
        );

        let dst = TargetAddr::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_echo_port));

        // 1st concurrent flow MUST succeed even with max_concurrent_flows == 1!
        let mut flow1 = chain_ob
            .dial_tcp(&dst)
            .await
            .expect("1st public SS2022 hop-0 chain flow must succeed with max_concurrent_flows=1");
        flow1.write_all(b"single-slot-ok").await.unwrap();
        flow1.flush().await.unwrap();
        let mut rbuf = [0u8; 14];
        flow1.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"single-slot-ok");

        // 2nd concurrent flow while 1st is open MUST be rejected!
        let second_res = chain_ob.dial_tcp(&dst).await;
        assert!(
            second_res.is_err(),
            "2nd concurrent flow must be rejected when max_concurrent_flows=1"
        );

        // Once 1st flow closes, a subsequent flow succeeds cleanly.
        drop(flow1);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut flow3 = chain_ob
            .dial_tcp(&dst)
            .await
            .expect("flow after 1st closes must succeed");
        flow3.write_all(b"slot-reused").await.unwrap();
        flow3.flush().await.unwrap();
        let mut rbuf3 = [0u8; 11];
        flow3.read_exact(&mut rbuf3).await.unwrap();
        assert_eq!(&rbuf3, b"slot-reused");
        drop(flow3);

        ss_hop0.stop().await;
    }

    #[tokio::test]
    async fn relay_mhvf_udp_keeps_unidirectional_stream_alive_and_expires_when_idle() {
        // P1-10: Verify that a multi-hop MHVF UDP relay continuously transmitting upstream
        // without receiving downstream replies stays alive well past the idle timeout,
        // still delivers a late downstream reply, and terminates promptly once truly idle!
        let auth = NodeAuthTable::new();
        let token = [0x5Au8; 32];
        let hash = crate::flow_proto::hash_user_token(&token);
        auth.replace_all(vec![(
            hash,
            Some(token),
            UserVpnGrant {
                user_id: "u-uni-udp".into(),
                credential_rev: 1,
                allowed_exit_ids: HashSet::from(["exit-uni".to_string()]),
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        )]);

        let (mut client_stream, relay_up_stream) = tokio::io::duplex(4096);
        let (relay_down_stream, mut exit_stream) = tokio::io::duplex(4096);

        let dst = TargetAddr::Socket("203.0.113.42:9000".parse().unwrap());
        let hs_req = MhvfRequest {
            cmd: MhvfCmd::UdpAssoc,
            cred_rev: 1,
            user_token: token,
            target_exit_id: None,
            chain: None,
            target: dst.clone(),
        };
        let exit_dst = dst.clone();
        let exit_task = tokio::spawn(async move {
            let _req = MhvfRequest::read_from(&mut exit_stream).await.unwrap();
            exit_stream
                .write_all(&MhvfResponse::ok().encode())
                .await
                .unwrap();
            exit_stream.flush().await.unwrap();

            let (rd, mut wr) = tokio::io::split(exit_stream);
            let mut fr = MhvfUdpFrameReader::new(rd);
            // Receive 8 continuous upstream packets with ZERO replies!
            for i in 0..8u8 {
                let (_t, data) = fr.read_frame().await.expect("upstream datagram");
                assert_eq!(data, vec![i]);
            }
            // Only after 200ms+ of unidirectional upstream traffic, send 1 late reply.
            let reply_frame = encode_mhvf_udp_frame(&exit_dst, b"late-reply").unwrap();
            wr.write_all(&reply_frame).await.unwrap();
            wr.flush().await.unwrap();
            // Keep stream open so relay expires via idle_watchdog.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let downstream_udp = mhvf_client_handshake_udp(Box::new(relay_down_stream), &hs_req)
            .await
            .expect("downstream MHVF UDP handshake");
        let (_, mut revoke) = auth
            .authenticate_mhvf(&token, 1, None, false)
            .expect("auth should succeed");

        let idle_timeout = Duration::from_millis(80);
        let relay_task = tokio::spawn(async move {
            relay_mhvf_udp_with_idle_timeout(
                relay_up_stream,
                downstream_udp,
                &mut revoke,
                None,
                None,
                idle_timeout,
            )
            .await;
        });

        // Send 8 packets spaced 30 ms apart (240 ms total = 3x idle_timeout) with 0 replies!
        let (cli_rd, mut cli_wr) = tokio::io::split(&mut client_stream);
        let mut cli_fr = MhvfUdpFrameReader::new(cli_rd);
        for i in 0..8u8 {
            let frame = encode_mhvf_udp_frame(&dst, &[i]).unwrap();
            cli_wr.write_all(&frame).await.unwrap();
            cli_wr.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        // Late downstream reply MUST still arrive!
        let (_, reply) = tokio::time::timeout(Duration::from_millis(300), cli_fr.read_frame())
            .await
            .expect("late reply after unidirectional burst must not time out")
            .expect("relay must still be alive");
        assert_eq!(reply, b"late-reply");

        // Now go truly idle (no upstream or downstream): relay MUST terminate after ~80 ms.
        tokio::time::timeout(Duration::from_millis(400), relay_task)
            .await
            .expect("truly idle UDP relay must exit via bidirectional watchdog")
            .unwrap();
        exit_task.abort();
    }

    #[tokio::test]
    async fn entry_relay_meters_physical_carrier_bytes_without_user_double_billing_and_trips_local_hard_breaker() {
        use crate::flow_proto::{MhvfCmd, MhvfRequest, MhvfStatus};
        use crate::topology::CarrierBillingMode;

        // 1. Target TCP echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let token = [0x77u8; 32];
        let exit_auth = NodeAuthTable::new();
        let entry_auth = NodeAuthTable::new();
        let grant = UserVpnGrant {
            user_id: "u-carrier".to_string(),
            credential_rev: 1,
            allowed_exit_ids: HashSet::from(["exit-1".to_string()]),
            allow_direct_exit: true,
            expires_at_ms: now_unix_ms() + 120_000,
            vless_uuid: None,
            ss2022_user_psk: None,
            hy2_auth_token: None,
        };
        exit_auth.upsert_with_raw_token(&token, grant.clone());
        entry_auth.upsert_with_raw_token(&token, grant);

        // Set VPS-local hard breaker on Entry: Bidirectional2x with 16_384 remaining bytes
        // (1st 2 KiB roundtrip = 2*(2048+2048) = 8_192 billed -> healthy;
        //  2nd 3 KiB roundtrip = +2*(3072+3072) = +12_288 -> exceeds 16_384 -> trips locally!).
        entry_auth.update_carrier_quota(CarrierBillingMode::Bidirectional2x, Some(16_384), false);
        exit_auth.update_carrier_quota(CarrierBillingMode::SingleLegBidirectional, None, false);

        // 2. Exit MeshFlowServer
        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-1".to_string(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let exit_srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&exit_auth),
            exit_router,
        )
        .await
        .unwrap();
        let exit_addr = exit_srv.local_addr();

        // 3. Entry-only MeshFlowServer relaying TransitTcp -> Exit
        let entry_endpoints = Arc::new(RwLock::new(HashMap::from([(
            "exit-1".to_string(),
            exit_addr,
        )])));
        let entry_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "entry-1".to_string(),
                exit_endpoints: entry_endpoints,
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let entry_srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&entry_auth),
            entry_router,
        )
        .await
        .unwrap();
        let entry_addr = entry_srv.local_addr();

        // Flow 1: 2 KiB roundtrip through Entry -> Exit -> Echo
        let req1 = MhvfRequest {
            cmd: MhvfCmd::TransitTcp,
            cred_rev: 1,
            user_token: token,
            target: TargetAddr::Socket(echo_addr),
            target_exit_id: Some("exit-1".to_string()),
            chain: None,
        };
        let raw1 = tokio::net::TcpStream::connect(entry_addr).await.unwrap();
        let mut s1 = mhvf_client_handshake_tcp(Box::new(raw1), &req1)
            .await
            .expect("first Entry transit handshake should succeed");
        let p1 = vec![0x33u8; 2048];
        s1.write_all(&p1).await.unwrap();
        let mut r1 = vec![0u8; 2048];
        s1.read_exact(&mut r1).await.unwrap();
        assert_eq!(r1, p1);
        drop(s1);
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Entry MUST have ZERO user billing deltas, yet EXACT non-zero physical carrier bytes!
        assert!(
            entry_auth.drain_usage_deltas().is_empty(),
            "Entry relay must NOT double-bill user quota"
        );
        let entry_carrier_1 = entry_auth
            .drain_carrier_delta()
            .expect("Entry relay MUST meter physical carrier bytes independently of user billing");
        assert_eq!(entry_carrier_1, (2048, 2048));
        assert!(!entry_auth.is_carrier_hard_exhausted());

        // Exit MUST have BOTH user usage delta AND physical carrier delta!
        let exit_user_deltas = exit_auth.drain_usage_deltas();
        assert_eq!(exit_user_deltas.len(), 1);
        assert_eq!(exit_user_deltas[0].tx_bytes, 2048);
        assert_eq!(exit_user_deltas[0].rx_bytes, 2048);
        assert_eq!(exit_auth.drain_carrier_delta(), Some((2048, 2048)));

        // Flow 2: 3 KiB burst pushes Entry past 16_384 Bidirectional2x hard remaining limit!
        let raw2 = tokio::net::TcpStream::connect(entry_addr).await.unwrap();
        let mut s2 = mhvf_client_handshake_tcp(Box::new(raw2), &req1)
            .await
            .expect("second Entry transit handshake should still be admitted");
        let p2 = vec![0x44u8; 3072];
        let _ = s2.write_all(&p2).await;
        let mut r2 = vec![0u8; 3072];
        let _ = s2.read_exact(&mut r2).await;
        drop(s2);
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(
            entry_auth.is_carrier_hard_exhausted(),
            "VPS-local 95% carrier hard circuit breaker MUST trip immediately on burst"
        );
        assert!(entry_auth.drain_carrier_delta().is_some());

        // Flow 3: New flow to exhausted Entry MUST be rejected immediately with DialFailed
        // (NOT user QuotaExceeded, so clients fail over cleanly to another node!).
        let raw3 = tokio::net::TcpStream::connect(entry_addr).await.unwrap();
        let err = mhvf_client_handshake_tcp(Box::new(raw3), &req1)
            .await
            .err()
            .expect("hard-exhausted Entry must reject new flows");
        let rej = err
            .downcast_ref::<crate::flow_proto::MhvfRejectionError>()
            .expect("error must preserve MhvfRejectionError status");
        assert_eq!(rej.status, MhvfStatus::DialFailed);
        assert!(
            !rej.status.is_auth_or_quota_denial(),
            "node carrier exhaustion must NOT suppress client failover as a user quota denial"
        );

        entry_srv.stop().await;
        exit_srv.stop().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn ingress_router_transit_and_chain_traverse_fabric_dialer_fail_closed_and_fallback() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use crate::types::{FabricHardExhaustedError, FabricTransitDialer};

        // 1. Local TCP echo target behind Exit
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let token = [0x6Bu8; 32];
        let exit_auth = NodeAuthTable::new();
        exit_auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u-fabric".into(),
                allowed_exit_ids: ["exit-1".into()].into_iter().collect(),
                allow_direct_exit: true,
                credential_rev: 1,
                expires_at_ms: 0,
                vless_uuid: None,
                hy2_auth_token: None,
                ss2022_user_psk: None,
            },
        );
        exit_auth.set_transit_routes(vec![crate::topology::VpnCompiledTransitRoute {
            route_id: "chain-fab".into(),
            policy_rev: 1,
            hop_index: 1,
            hop_node_id: "exit-1".into(),
            next_node_id: String::new(),
            next_overlay_addr: None,
            expected_prev_overlay_ip: Some("127.0.0.1".into()),
            exit_node_id: "exit-1".into(),
            is_final_exit: true,
        }]);
        let exit_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-1".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        let exit_srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&exit_auth),
            Arc::clone(&exit_router),
        )
        .await
        .unwrap();
        let exit_addr = exit_srv.local_addr();

        // 2. Mock local `fabricd` loopback splice proxy listening on its own ephemeral TCP port
        let fabric_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fabric_listen_addr = fabric_listener.local_addr().unwrap();
        let fabric_conns = Arc::new(AtomicUsize::new(0));
        let fabric_bytes = Arc::new(AtomicUsize::new(0));
        let fc = Arc::clone(&fabric_conns);
        let fb = Arc::clone(&fabric_bytes);
        let fabric_proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = fabric_listener.accept().await else {
                    break;
                };
                fc.fetch_add(1, Ordering::SeqCst);
                let fb_c = Arc::clone(&fb);
                tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(exit_addr).await {
                        if let Ok((a, b)) =
                            tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await
                        {
                            fb_c.fetch_add((a + b) as usize, Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        struct MockFabricDialer {
            routed_targets: Vec<SocketAddr>,
            fabric_listen_addr: SocketAddr,
            hard_exhausted: AtomicBool,
            transient_down: AtomicBool,
        }

        #[async_trait::async_trait]
        impl FabricTransitDialer for MockFabricDialer {
            async fn dial_fabric_tcp(
                &self,
                target_addr: SocketAddr,
                timeout: Duration,
            ) -> Result<Option<TcpStream>> {
                if self.hard_exhausted.load(Ordering::SeqCst) {
                    return Err(anyhow::Error::new(FabricHardExhaustedError(
                        "95% carrier hard limit reached".into(),
                    )));
                }
                if self.transient_down.load(Ordering::SeqCst) {
                    return Err(anyhow::anyhow!("fabricd UDS restarting"));
                }
                if self.routed_targets.contains(&target_addr) {
                    let tcp = tokio::time::timeout(
                        timeout,
                        TcpStream::connect(self.fabric_listen_addr),
                    )
                    .await??;
                    return Ok(Some(tcp));
                }
                Ok(None)
            }
        }

        // Virtual 100.64.x.x next-hop for multi-hop ChainTcp (so `is_mesh_overlay_ip` is true
        // and `dial_verified_overlay_tcp_dispatched` routes it straight through `fabricd`!)
        let chain_overlay_exit: SocketAddr = "100.64.99.2:18443".parse().unwrap();
        let mock_dialer = Arc::new(MockFabricDialer {
            routed_targets: vec![exit_addr, chain_overlay_exit],
            fabric_listen_addr,
            hard_exhausted: AtomicBool::new(false),
            transient_down: AtomicBool::new(false),
        });

        // 3. Entry MeshFlowServer with `FabricTransitDialer` attached
        let entry_auth = NodeAuthTable::new();
        entry_auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u-fabric".into(),
                allowed_exit_ids: ["exit-1".into()].into_iter().collect(),
                allow_direct_exit: false,
                credential_rev: 1,
                expires_at_ms: 0,
                vless_uuid: None,
                hy2_auth_token: None,
                ss2022_user_psk: None,
            },
        );
        entry_auth.set_transit_routes(vec![crate::topology::VpnCompiledTransitRoute {
            route_id: "chain-fab".into(),
            policy_rev: 1,
            hop_index: 0,
            hop_node_id: "entry-1".into(),
            next_node_id: "exit-1".into(),
            next_overlay_addr: Some(chain_overlay_exit.to_string()),
            expected_prev_overlay_ip: None,
            exit_node_id: "exit-1".into(),
            is_final_exit: false,
        }]);
        let exit_map = Arc::new(parking_lot::RwLock::new(
            [("exit-1".to_string(), exit_addr)].into_iter().collect(),
        ));
        let entry_router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Entry {
                node_id: "entry-1".into(),
                exit_endpoints: exit_map,
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        entry_router.set_fabric_transit_dialer(Some(Arc::clone(&mock_dialer) as Arc<dyn FabricTransitDialer>));
        let entry_srv = MeshFlowServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&entry_auth),
            Arc::clone(&entry_router),
        )
        .await
        .unwrap();
        let entry_addr = entry_srv.local_addr();

        // A. TransitTcp Entry -> Exit traverses mock `fabricd` loopback listener!
        let transit_req = MhvfRequest {
            cmd: MhvfCmd::TransitTcp,
            cred_rev: 1,
            user_token: token,
            target: TargetAddr::Socket(echo_addr),
            target_exit_id: Some("exit-1".into()),
            chain: None,
        };
        let raw = TcpStream::connect(entry_addr).await.unwrap();
        let mut s = mhvf_client_handshake_tcp(Box::new(raw), &transit_req)
            .await
            .expect("Entry->Exit TransitTcp through fabricd should succeed");
        s.write_all(b"fabric-transit-ok").await.unwrap();
        let mut got = [0u8; 17];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"fabric-transit-ok");
        drop(s);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(fabric_conns.load(Ordering::SeqCst), 1);
        assert!(fabric_bytes.load(Ordering::SeqCst) >= 34);

        // B. Multi-hop ChainTcp (targeting 100.64.99.2:18443) traverses mock `fabricd`!
        let chain_req = MhvfRequest {
            cmd: MhvfCmd::ChainTcp,
            cred_rev: 1,
            user_token: token,
            target: TargetAddr::Socket(echo_addr),
            target_exit_id: Some("exit-1".into()),
            chain: Some(MhvfChainHeader {
                route_id: "chain-fab".into(),
                policy_rev: 1,
                hop_index: 0,
            }),
        };
        let raw_chain = TcpStream::connect(entry_addr).await.unwrap();
        let mut sc = mhvf_client_handshake_tcp(Box::new(raw_chain), &chain_req)
            .await
            .expect("ChainTcp through fabricd should succeed");
        sc.write_all(b"fabric-chain-ok").await.unwrap();
        let mut got_c = [0u8; 15];
        sc.read_exact(&mut got_c).await.unwrap();
        assert_eq!(&got_c, b"fabric-chain-ok");
        drop(sc);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(fabric_conns.load(Ordering::SeqCst), 2);

        // C. Hard-exhausted breaker MUST fail closed (NEVER bypass directly to Exit!)
        mock_dialer.hard_exhausted.store(true, Ordering::SeqCst);
        let raw_exh = TcpStream::connect(entry_addr).await.unwrap();
        let err = mhvf_client_handshake_tcp(Box::new(raw_exh), &transit_req)
            .await
            .err()
            .expect("hard-exhausted fabricd MUST fail closed without bypassing to Exit");
        let rej = err
            .downcast_ref::<MhvfRejectionError>()
            .expect("expected MhvfRejectionError");
        assert_eq!(rej.status, MhvfStatus::DialFailed);
        assert!(
            rej.message.contains("hard-exhausted"),
            "rejection should explain hard-exhausted breaker: {}",
            rej.message
        );
        assert_eq!(fabric_conns.load(Ordering::SeqCst), 2);

        // D. Transient `fabricd` outage (NOT hard-exhausted) falls back cleanly to direct Exit!
        mock_dialer.hard_exhausted.store(false, Ordering::SeqCst);
        mock_dialer.transient_down.store(true, Ordering::SeqCst);
        let raw_fb = TcpStream::connect(entry_addr).await.unwrap();
        let mut sfb = mhvf_client_handshake_tcp(Box::new(raw_fb), &transit_req)
            .await
            .expect("transient fabricd failure must fall back cleanly to direct Exit");
        sfb.write_all(b"direct-fallback").await.unwrap();
        let mut got_fb = [0u8; 15];
        sfb.read_exact(&mut got_fb).await.unwrap();
        assert_eq!(&got_fb, b"direct-fallback");
        drop(sfb);
        assert_eq!(
            fabric_conns.load(Ordering::SeqCst),
            2,
            "fallback flow must have bypassed down fabricd directly to Exit"
        );

        entry_srv.stop().await;
        exit_srv.stop().await;
        fabric_proxy_task.abort();
        echo_task.abort();
    }
}
