//! Pure-Rust **Hysteria2** QUIC + HTTP/3 ingress server (`Hysteria2Server`).
//!
//! - Uses `quinn` with `rustls-ring` (`alpn = ["h3"]`) and optional **Salamander**
//!   BLAKE2b-256 UDP packet obfuscation.
//! - Authenticates HTTP/3 `POST https://hysteria/auth` (`Hysteria-Auth` header) against
//!   [`NodeAuthTable`], responding `233` (`Hysteria-UDP: true`) on success or `404` on failure.
//! - Handles `0x401` TCP streams and fragmented QUIC Datagram UDP relay -> Exit egress
//!   or Entry -> Exit `MHVF1`, terminating active connections immediately on revocation!

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use parking_lot::Mutex as SyncMutex;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, Endpoint, EndpointConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc};

use crate::flow_proto::{AuthenticatedUser, FlowRevokeWatch, NodeAuthTable};
use crate::ingress::{IngressRouter, IngressServerHandle, relay_tcp_with_quota};
use crate::outbounds::hysteria2::{
    HY2_AUTH_SUCCESS_STATUS, HY2_TCP_REQUEST_ID, ProtectedHy2UdpSocket, QuicBiStream,
    SalamanderObfuscator, decode_hy2_udp_datagram, decode_qpack_response_headers,
    encode_hy2_udp_datagrams, encode_quic_varint, qpack_encode_literal, read_quic_varint,
};
use crate::types::TargetAddr;

#[derive(Debug, Clone)]
pub struct Hysteria2ServerConfig {
    pub listen_addr: SocketAddr,
    pub sni: String,
    pub cert_der: Option<Vec<u8>>,
    pub key_der: Option<Vec<u8>>,
    pub salamander_password: Option<String>,
    pub default_exit_id: Option<String>,
}

pub struct Hysteria2Server;

impl Hysteria2Server {
    pub async fn start(
        cfg: Hysteria2ServerConfig,
        auth_table: Arc<NodeAuthTable>,
        router: Arc<IngressRouter>,
    ) -> Result<IngressServerHandle> {
        let (cert_der, key_der) = match (cfg.cert_der.clone(), cfg.key_der.clone()) {
            (Some(c), Some(k)) => (
                CertificateDer::from(c),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k)),
            ),
            _ => {
                let host = if cfg.sni.trim().is_empty() {
                    "localhost".to_string()
                } else {
                    cfg.sni.clone()
                };
                let cert = rcgen::generate_simple_self_signed(vec![host])
                    .context("generate self-signed Hysteria2 TLS cert")?;
                (
                    CertificateDer::from(cert.cert.der().to_vec()),
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
                )
            }
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("configure Hysteria2 TLS 1.3")?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .context("load Hysteria2 server certificate")?;
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];

        let qsc = QuicServerConfig::try_from(srv_tls).context("build QuicServerConfig")?;
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        transport.datagram_receive_buffer_size(Some(512 * 1024));
        transport.datagram_send_buffer_size(512 * 1024);

        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        srv_cfg.transport_config(Arc::new(transport));

        let udp = Arc::new(
            UdpSocket::bind(cfg.listen_addr)
                .await
                .with_context(|| format!("bind Hysteria2Server UDP on {}", cfg.listen_addr))?,
        );
        let local_addr = udp.local_addr()?;
        let salamander = cfg
            .salamander_password
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|pw| SalamanderObfuscator::new(pw.as_bytes().to_vec()));

        let abstract_sock = Arc::new(ProtectedHy2UdpSocket {
            sock: udp,
            local_addr,
            salamander,
        });
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(srv_cfg),
            abstract_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .context("create Hysteria2 QUIC server endpoint")?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());
        let default_exit_id = cfg.default_exit_id.clone();

        let sf = Arc::clone(&stop_flag);
        let sn = Arc::clone(&stop_notify);
        let task = tokio::spawn(async move {
            while !sf.load(Ordering::Relaxed) {
                tokio::select! {
                    _ = sn.notified() => break,
                    incoming = endpoint.accept() => {
                        let Some(inc) = incoming else { break };
                        let auth = Arc::clone(&auth_table);
                        let rt = Arc::clone(&router);
                        let exit_id = default_exit_id.clone();
                        tokio::spawn(async move {
                            let peer = inc.remote_address();
                            match inc.await {
                                Ok(conn) => {
                                    if let Err(e) =
                                        handle_hy2_connection(conn, auth, rt, exit_id).await
                                    {
                                        tracing::debug!(
                                            %peer,
                                            error = %e,
                                            "Hysteria2Server connection ended with error"
                                        );
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!(
                                        %peer,
                                        error = %e,
                                        "Hysteria2Server QUIC handshake failed"
                                    );
                                }
                            }
                        });
                    }
                }
            }
            endpoint.close(0u32.into(), b"server-stop");
        });

        Ok(IngressServerHandle::new(
            local_addr,
            stop_flag,
            stop_notify,
            vec![task],
        ))
    }
}

fn build_h3_status_frame(status: &str, udp_enabled: bool) -> Result<Vec<u8>> {
    let mut qpack = vec![0x00, 0x00];
    qpack_encode_literal(":status", status, &mut qpack);
    if udp_enabled {
        qpack_encode_literal("hysteria-udp", "true", &mut qpack);
    }
    let mut resp = Vec::with_capacity(16 + qpack.len());
    encode_quic_varint(0x01, &mut resp)?;
    encode_quic_varint(qpack.len() as u64, &mut resp)?;
    resp.extend_from_slice(&qpack);
    Ok(resp)
}

async fn handle_hy2_connection(
    conn: Connection,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    default_exit_id: Option<String>,
) -> Result<()> {
    // 1. Accept HTTP/3 auth bidirectional stream
    let (mut auth_send, mut auth_recv) = conn
        .accept_bi()
        .await
        .context("accept Hysteria2 H3 auth stream")?;
    let frame_type = read_quic_varint(&mut auth_recv).await?;
    if frame_type != 0x01 {
        conn.close(0u32.into(), b"invalid-h3");
        return Ok(());
    }
    let frame_len = read_quic_varint(&mut auth_recv).await? as usize;
    if frame_len > 16384 {
        conn.close(0u32.into(), b"oversized-auth");
        return Ok(());
    }
    let mut hbuf = vec![0u8; frame_len];
    auth_recv.read_exact(&mut hbuf).await?;
    let (_st, hdrs) = decode_qpack_response_headers(&hbuf)?;
    let auth_token = hdrs.get("hysteria-auth").map(String::as_str).unwrap_or("");

    let initial_exit = if router.is_exit_only() {
        default_exit_id.as_deref().or_else(|| router.node_id())
    } else {
        default_exit_id.as_deref()
    };
    let initial_require_direct = router.is_exit_only();
    let (user, mut revoke) = match auth_table.authenticate_hy2_token_checked(
        auth_token,
        initial_exit,
        initial_require_direct,
    ) {
        Ok(pair) => pair,
        Err(status) => {
            tracing::debug!(
                peer = %conn.remote_address(),
                ?status,
                require_direct = initial_require_direct,
                "Hysteria2Server H3 auth rejected"
            );
            // Masquerade as HTTP 404 on unauthorized/suspended/quota-exceeded token
            let resp = build_h3_status_frame("404", false)?;
            let _ = auth_send.write_all(&resp).await;
            let _ = auth_send.finish();
            conn.close(0u32.into(), b"unauthorized");
            return Ok(());
        }
    };

    let client_ip = conn.remote_address().ip();
    let _device_guard = match auth_table
        .quota()
        .register_device_connection(&user.user_id, client_ip)
    {
        Ok(g) => g,
        Err(_) => {
            let resp = build_h3_status_frame("404", false)?;
            let _ = auth_send.write_all(&resp).await;
            let _ = auth_send.finish();
            conn.close(0u32.into(), b"device-limit");
            return Ok(());
        }
    };

    let ok_frame = build_h3_status_frame(HY2_AUTH_SUCCESS_STATUS, true)?;
    auth_send.write_all(&ok_frame).await?;
    let _ = auth_send.finish();

    // 2. Spawn live revocation watcher that closes the entire QUIC connection on revoke!
    let conn_rev = conn.clone();
    let mut revoke_conn = revoke.clone();
    let rev_task = tokio::spawn(async move {
        revoke_conn.cancelled().await;
        conn_rev.close(0u32.into(), b"revoked");
    });

    // 3. Spawn QUIC Datagram UDP relay task
    let conn_udp = conn.clone();
    let user_udp = user.clone();
    let auth_udp = Arc::clone(&auth_table);
    let rt_udp = Arc::clone(&router);
    let exit_udp = default_exit_id.clone();
    let mut revoke_udp = revoke.clone();
    let udp_task = tokio::spawn(async move {
        run_hy2_udp_loop(
            conn_udp,
            client_ip,
            user_udp,
            auth_udp,
            rt_udp,
            exit_udp,
            &mut revoke_udp,
        )
        .await;
    });

    // 4. Accept Hysteria2 `0x401` TCP streams
    loop {
        tokio::select! {
            _ = revoke.cancelled() => break,
            bi = conn.accept_bi() => {
                let Ok((send, recv)) = bi else { break };
                let u = user.clone();
                let auth_t = Arc::clone(&auth_table);
                let rt = Arc::clone(&router);
                let ex = default_exit_id.clone();
                let rev = revoke.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_hy2_tcp_stream(send, recv, client_ip, u, auth_t, rt, ex, rev).await
                    {
                        tracing::debug!(
                            peer = %client_ip,
                            error = %e,
                            "Hysteria2Server TCP stream ended with error"
                        );
                    }
                });
            }
        }
    }

    rev_task.abort();
    udp_task.abort();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_hy2_tcp_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    client_ip: IpAddr,
    user: AuthenticatedUser,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    default_exit_id: Option<String>,
    mut revoke: FlowRevokeWatch,
) -> Result<()> {
    let req_id = read_quic_varint(&mut recv).await?;
    if req_id != HY2_TCP_REQUEST_ID {
        return Ok(());
    }
    let addr_len = read_quic_varint(&mut recv).await? as usize;
    if addr_len == 0 || addr_len > 512 {
        return Ok(());
    }
    let mut addr_buf = vec![0u8; addr_len];
    recv.read_exact(&mut addr_buf).await?;
    let addr_str = std::str::from_utf8(&addr_buf).map_err(|_| anyhow!("invalid UTF-8 hy2 addr"))?;
    let target = TargetAddr::parse_host_port(addr_str)?;

    let pad_len = read_quic_varint(&mut recv).await? as usize;
    if pad_len > 0 && pad_len <= 4096 {
        let mut pad = vec![0u8; pad_len];
        recv.read_exact(&mut pad).await?;
    }

    let (effective_exit, require_direct) = match router.resolve_public_flow_policy(
        &user,
        default_exit_id.as_deref(),
        &target,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::debug!(
                peer = %client_ip,
                user_id = %user.user_id,
                target = %target.host_port_string(),
                error = %e,
                "Hysteria2Server TCP stream denied by policy"
            );
            let msg = e.to_string();
            let mb = msg.as_bytes();
            let mut resp = vec![0x01u8];
            let _ = encode_quic_varint(mb.len() as u64, &mut resp);
            resp.extend_from_slice(mb);
            resp.push(0x00);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
    };
    revoke.narrow_scope(effective_exit, require_direct);
    if !revoke.is_valid() {
        let msg = "direct exit access disabled; connect via an authorized entry node";
        let mb = msg.as_bytes();
        let mut resp = vec![0x01u8];
        let _ = encode_quic_varint(mb.len() as u64, &mut resp);
        resp.extend_from_slice(mb);
        resp.push(0x00);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    }

    let mut permit = match auth_table.check_and_acquire_flow(&user.user_id, Some(client_ip)) {
        Ok(p) => p,
        Err(reason) => {
            tracing::debug!(
                peer = %client_ip,
                user_id = %user.user_id,
                reason = %reason,
                "Hysteria2Server TCP stream rejected by quota/limit"
            );
            let msg = reason.to_string();
            let mb = msg.as_bytes();
            let mut resp = vec![0x01u8];
            let _ = encode_quic_varint(mb.len() as u64, &mut resp);
            resp.extend_from_slice(mb);
            resp.push(0x00);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
    };
    if router.is_public_flow_transit(&user, default_exit_id.as_deref(), &target) {
        permit.set_billable(false);
    }
    let permit = Arc::new(permit);

    let mut outbound = match router
        .dispatch_tcp_checked_with_peer_and_permit(
            &user,
            default_exit_id.as_deref(),
            &target,
            require_direct,
            Some(client_ip),
            Some(Arc::clone(&permit)),
        )
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(
                peer = %client_ip,
                user_id = %user.user_id,
                target = %target.host_port_string(),
                error = %e,
                "Hysteria2Server TCP dispatch failed"
            );
            let msg = e.to_string();
            let mb = msg.as_bytes();
            let mut resp = vec![0x01u8];
            let _ = encode_quic_varint(mb.len() as u64, &mut resp);
            resp.extend_from_slice(mb);
            resp.push(0x00); // pad_len = 0
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
    };

    // TCPResponse OK: [status=0x00, msg_len=0, pad_len=0]
    send.write_all(&[0x00, 0x00, 0x00]).await?;
    let mut client_stream = QuicBiStream { send, recv };
    relay_tcp_with_quota(&mut client_stream, &mut outbound, &mut revoke, &permit).await;
    Ok(())
}

struct ServerFragBuf {
    frag_count: u8,
    received: u8,
    addr: TargetAddr,
    parts: Vec<Option<Vec<u8>>>,
}

#[allow(clippy::too_many_arguments)]
async fn run_hy2_udp_loop(
    conn: Connection,
    client_ip: IpAddr,
    user: AuthenticatedUser,
    auth_table: Arc<NodeAuthTable>,
    router: Arc<IngressRouter>,
    default_exit_id: Option<String>,
    revoke: &mut FlowRevokeWatch,
) {
    let sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<(Vec<u8>, TargetAddr)>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let reassembly: SyncMutex<HashMap<(u32, u16), ServerFragBuf>> = SyncMutex::new(HashMap::new());

    loop {
        let raw = tokio::select! {
            _ = revoke.cancelled() => break,
            d = conn.read_datagram() => match d {
                Ok(b) => b,
                Err(_) => break,
            }
        };

        let Ok(frame) = decode_hy2_udp_datagram(&raw) else {
            continue;
        };

        let (payload, target) = if frame.frag_count == 1 {
            (frame.data, frame.addr)
        } else {
            let assembled = {
                let mut map = reassembly.lock();
                if map.len() > 128 {
                    map.clear();
                }
                let entry = map
                    .entry((frame.session_id, frame.packet_id))
                    .or_insert_with(|| ServerFragBuf {
                        frag_count: frame.frag_count,
                        received: 0,
                        addr: frame.addr.clone(),
                        parts: vec![None; frame.frag_count as usize],
                    });
                let idx = frame.frag_id as usize;
                if idx < entry.parts.len() && entry.parts[idx].is_none() {
                    entry.parts[idx] = Some(frame.data);
                    entry.received += 1;
                }
                if entry.received == entry.frag_count {
                    let done = map.remove(&(frame.session_id, frame.packet_id)).unwrap();
                    let mut combined = Vec::new();
                    for p in done.parts.into_iter().flatten() {
                        combined.extend_from_slice(&p);
                    }
                    Some((combined, done.addr))
                } else {
                    None
                }
            };
            match assembled {
                Some(pair) => pair,
                None => continue,
            }
        };

        let tx = {
            let mut map = sessions.lock().await;
            if let Some(existing) = map.get(&frame.session_id) {
                if !existing.is_closed() {
                    Some(existing.clone())
                } else {
                    map.remove(&frame.session_id);
                    spawn_hy2_udp_session(
                        frame.session_id,
                        client_ip,
                        &target,
                        &conn,
                        &user,
                        &auth_table,
                        &router,
                        default_exit_id.clone(),
                        revoke.clone(),
                        &mut map,
                    )
                }
            } else {
                spawn_hy2_udp_session(
                    frame.session_id,
                    client_ip,
                    &target,
                    &conn,
                    &user,
                    &auth_table,
                    &router,
                    default_exit_id.clone(),
                    revoke.clone(),
                    &mut map,
                )
            }
        };
        if let Some(tx) = tx {
            let _ = tx.try_send((payload, target));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_hy2_udp_session(
    session_id: u32,
    client_ip: IpAddr,
    initial_target: &TargetAddr,
    conn: &Connection,
    user: &AuthenticatedUser,
    auth_table: &Arc<NodeAuthTable>,
    router: &Arc<IngressRouter>,
    default_exit_id: Option<String>,
    mut revoke: FlowRevokeWatch,
    map: &mut HashMap<u32, mpsc::Sender<(Vec<u8>, TargetAddr)>>,
) -> Option<mpsc::Sender<(Vec<u8>, TargetAddr)>> {
    let permit = auth_table
        .check_and_acquire_flow(&user.user_id, Some(client_ip))
        .ok()?;
    let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(32);
    map.insert(session_id, tx.clone());
    let conn = conn.clone();
    let user = user.clone();
    let router = Arc::clone(router);
    let init_target = initial_target.clone();

    tokio::spawn(async move {
        let (effective_exit, require_direct) = match router.resolve_public_flow_policy(
            &user,
            default_exit_id.as_deref(),
            &init_target,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                tracing::debug!(
                    peer = %client_ip,
                    user_id = %user.user_id,
                    target = %init_target.host_port_string(),
                    error = %e,
                    "Hysteria2Server UDP session denied by policy"
                );
                return;
            }
        };
        revoke.narrow_scope(effective_exit, require_direct);
        if !revoke.is_valid() {
            return;
        }
        let udp = match router
            .dispatch_udp_checked(
                &user,
                default_exit_id.as_deref(),
                &init_target,
                require_direct,
            )
            .await
        {
            Ok(u) => u,
            Err(e) => {
                tracing::debug!(
                    peer = %client_ip,
                    user_id = %user.user_id,
                    target = %init_target.host_port_string(),
                    error = %e,
                    "Hysteria2Server UDP dispatch failed"
                );
                return;
            }
        };
        let packet_id = AtomicU16::new(0);
        let mut rbuf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = revoke.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(60)) => break,
                msg = rx.recv() => {
                    let Some((data, dst)) = msg else { break };
                    if !permit.consume_tx(data.len()).await {
                        break;
                    }
                    if udp.send_to(&data, &dst).await.is_err() {
                        break;
                    }
                }
                res = udp.recv_from(&mut rbuf) => {
                    match res {
                        Ok((n, src)) => {
                            if !permit.consume_rx(n).await {
                                break;
                            }
                            let pid = packet_id.fetch_add(1, Ordering::Relaxed);
                            let max_dgram = conn.max_datagram_size().unwrap_or(1200);
                            if let Ok(dgrams) = encode_hy2_udp_datagrams(session_id, pid, &src, &rbuf[..n], max_dgram) {
                                for d in dgrams {
                                    if conn.send_datagram(Bytes::from(d)).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Some(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_proto::{UserVpnGrant, derive_hy2_auth_token, now_unix_ms};
    use crate::ingress::IngressNodeRole;
    use crate::outbounds::Outbound;
    use crate::outbounds::hysteria2::Hysteria2Outbound;
    use crate::types::{NoopSocketBinder, TargetAddr};
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hysteria2_server_client_h3_233_auth_salamander_tcp_and_udp_loopback() {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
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

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        });

        let token = [0x77u8; 32];
        let hy2_pw = derive_hy2_auth_token(&token);
        let auth = NodeAuthTable::new();
        let mut exits = HashSet::new();
        exits.insert("exit-de".to_string());
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "carol".into(),
                credential_rev: 2,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );

        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-de".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("hy2-dest.test", IpAddr::V4(Ipv4Addr::LOCALHOST));

        let srv = Hysteria2Server::start(
            Hysteria2ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                sni: "localhost".into(),
                cert_der: None,
                key_der: None,
                salamander_password: Some("salamander-key".into()),
                default_exit_id: None,
            },
            Arc::clone(&auth),
            router,
        )
        .await
        .unwrap();

        // 1. Authorized client -> 233 auth + TCP + UDP loopback
        let cli = Hysteria2Outbound::new(
            "hy2-cli".into(),
            "127.0.0.1".into(),
            srv.local_addr().port(),
            hy2_pw,
            Some("localhost".into()),
            true,
            Some("salamander".into()),
            Some("salamander-key".into()),
            Some(100),
            Some(100),
            vec![],
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();

        let mut s = cli
            .dial_tcp(&TargetAddr::Domain("hy2-dest.test".into(), tcp_port))
            .await
            .unwrap();
        s.write_all(b"hy2-srv-tcp").await.unwrap();
        s.flush().await.unwrap();
        let mut r = [0u8; 11];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"hy2-srv-tcp");

        let udp_target = TargetAddr::Domain("hy2-dest.test".into(), udp_port);
        let u = cli.dial_udp(&udp_target).await.unwrap();
        u.send_to(b"hy2-srv-udp", &udp_target).await.unwrap();
        let mut ur = [0u8; 64];
        let (n, _) = u.recv_from(&mut ur).await.unwrap();
        assert_eq!(&ur[..n], b"hy2-srv-udp");

        // 2. Unauthorized client -> rejected (404, NOT 233!)
        let bad_cli = Hysteria2Outbound::new(
            "hy2-bad".into(),
            "127.0.0.1".into(),
            srv.local_addr().port(),
            "wrong-token".into(),
            Some("localhost".into()),
            true,
            Some("salamander".into()),
            Some("salamander-key".into()),
            None,
            None,
            vec![],
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();
        assert!(
            bad_cli
                .dial_tcp(&TargetAddr::Domain("hy2-dest.test".into(), tcp_port))
                .await
                .is_err()
        );

        srv.stop().await;
    }
}
