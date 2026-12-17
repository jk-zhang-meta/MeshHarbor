// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Gateway proxy for exposed MeshHarbor services (`SplitTun` v2 data plane).
//!
//! Receives authenticated `ServiceTcpAccept` streams and `ServiceUdpPacket`
//! datagrams from `tunnel_core::overlay::split_tun::SplitTun` (after fail-closed
//! `allowed_source_ips` verification), dials local targets directly on the
//! gateway:
//! * [`ServiceTargetWire::Loopback`] → `<bind_ip|127.0.0.1>:<port>`
//! * [`ServiceTargetWire::UnixSocket`] (Unix) → local Unix domain socket
//! * [`ServiceTargetWire::Lan`] → gateway-local TCP/UDP + LAN DNS resolution
//!
//! Actively cancels existing TCP splices and UDP NAT sessions whenever a
//! service is removed, retargeted, or a client's overlay IP is revoked from
//! `allowed_source_ips`.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use meshharbor_remote_control::signaling::{ServiceProto, ServiceTargetWire};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use tunnel_core::overlay::runtime::ServiceProxySink;
use tunnel_core::overlay::split_tun::{
    ServiceInterceptKey, ServiceInterceptTable, ServiceTcpAccept, ServiceUdpMux, ServiceUdpPacket,
    resolve_loopback_addr,
};

const PROXY_MAX_UDP_SESSIONS: usize = 512;
const PROXY_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

struct ActiveTcpSession {
    service_id: String,
    key: ServiceInterceptKey,
    src_v4: Ipv4Addr,
    target: ServiceTargetWire,
    cancel: Arc<Notify>,
    task: JoinHandle<()>,
}

/// Construct a reusable [`ServiceProxySink`] callback for `OverlayRuntime::with_service_proxy_sink`.
pub fn service_proxy_sink() -> ServiceProxySink {
    Arc::new(|tcp_rx, udp_rx, raw_out_tx, rules_rx| {
        tokio::spawn(run_service_proxy(tcp_rx, udp_rx, raw_out_tx, rules_rx))
    })
}

/// Gateway proxy actor serving Service VIP TCP streams and UDP datagrams until
/// channels close or the runtime aborts this task.
pub async fn run_service_proxy(
    tcp_rx: mpsc::Receiver<ServiceTcpAccept>,
    udp_rx: mpsc::Receiver<ServiceUdpPacket>,
    raw_out_tx: mpsc::Sender<Vec<u8>>,
    rules_rx: watch::Receiver<ServiceInterceptTable>,
) {
    let udp_mux = ServiceUdpMux::new(raw_out_tx, PROXY_MAX_UDP_SESSIONS, PROXY_UDP_IDLE_TIMEOUT);
    run_service_proxy_with_mux(tcp_rx, udp_rx, udp_mux, rules_rx).await;
}

async fn run_service_proxy_with_mux(
    mut tcp_rx: mpsc::Receiver<ServiceTcpAccept>,
    mut udp_rx: mpsc::Receiver<ServiceUdpPacket>,
    udp_mux: Arc<ServiceUdpMux>,
    mut rules_rx: watch::Receiver<ServiceInterceptTable>,
) {
    let sessions: Arc<Mutex<HashMap<u64, ActiveTcpSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut next_conn_id: u64 = 1;
    let mut tcp_open = true;
    let mut udp_open = true;

    loop {
        if !tcp_open && !udp_open {
            break;
        }
        tokio::select! {
            maybe_accept = tcp_rx.recv(), if tcp_open => {
                match maybe_accept {
                    Some(accept) => {
                        let key = ServiceInterceptKey {
                            vip_v4: accept.vip_v4,
                            proto: ServiceProto::Tcp,
                            listen_port: accept.listen_port,
                        };
                        let still_allowed = rules_rx
                            .borrow()
                            .get(&key)
                            .is_some_and(|r| {
                                r.allowed_source_ips.contains(&accept.src_v4)
                                    && r.target == accept.target
                            });
                        if !still_allowed {
                            debug!(
                                vip = %accept.vip_v4,
                                port = accept.listen_port,
                                src = %accept.src_v4,
                                "service-proxy: rejected TCP stream revoked before dial"
                            );
                            continue;
                        }

                        let conn_id = next_conn_id;
                        next_conn_id = next_conn_id.wrapping_add(1);
                        let cancel = Arc::new(Notify::new());
                        let cancel_task = cancel.clone();
                        let sessions_ref = sessions.clone();
                        let svc_id = accept.rule.service_id.clone();
                        let svc_id_map = svc_id.clone();
                        let src_v4 = accept.src_v4;
                        let target = accept.target.clone();

                        let task = tokio::spawn(async move {
                            tokio::select! {
                                _ = cancel_task.notified() => {
                                    debug!(service_id = %svc_id, %src_v4, "service-proxy: active TCP session cancelled");
                                }
                                res = proxy_tcp_accept(accept) => {
                                    if let Err(e) = res {
                                        debug!(service_id = %svc_id, %src_v4, %e, "service-proxy: TCP session ended");
                                    }
                                }
                            }
                            sessions_ref.lock().await.remove(&conn_id);
                        });

                        let mut guard = sessions.lock().await;
                        guard.retain(|_, s| !s.task.is_finished());
                        guard.insert(
                            conn_id,
                            ActiveTcpSession {
                                service_id: svc_id_map,
                                key,
                                src_v4,
                                target,
                                cancel,
                                task,
                            },
                        );
                    }
                    None => tcp_open = false,
                }
            }
            maybe_udp = udp_rx.recv(), if udp_open => {
                match maybe_udp {
                    Some(pkt) => {
                        let key = ServiceInterceptKey {
                            vip_v4: pkt.vip_v4,
                            proto: ServiceProto::Udp,
                            listen_port: pkt.listen_port,
                        };
                        let still_allowed = rules_rx
                            .borrow()
                            .get(&key)
                            .is_some_and(|r| {
                                r.allowed_source_ips.contains(&pkt.src_v4)
                                    && r.target == pkt.rule.target
                            });
                        if still_allowed {
                            if let Err(e) = validate_udp_target(&pkt.rule.target) {
                                warn!(
                                    service = %pkt.rule.name,
                                    vip = %pkt.vip_v4,
                                    port = pkt.listen_port,
                                    %e,
                                    "service-proxy: rejected unsupported UDP target"
                                );
                            } else {
                                udp_mux.dispatch(pkt).await;
                            }
                        }
                    }
                    None => udp_open = false,
                }
            }
            changed = rules_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let latest = rules_rx.borrow_and_update().clone();
                cancel_revoked_tcp(&sessions, &latest).await;
                udp_mux.sync_rules(&latest).await;
            }
        }
    }

    let mut guard = sessions.lock().await;
    for (_, sess) in guard.drain() {
        sess.cancel.notify_waiters();
        sess.task.abort();
    }
}

async fn cancel_revoked_tcp(
    sessions: &Arc<Mutex<HashMap<u64, ActiveTcpSession>>>,
    rules: &ServiceInterceptTable,
) {
    let mut guard = sessions.lock().await;
    guard.retain(|_, sess| {
        if sess.task.is_finished() {
            return false;
        }
        let still_permitted = rules.get(&sess.key).is_some_and(|rule| {
            (sess.service_id.is_empty() || rule.service_id == sess.service_id)
                && rule.target == sess.target
                && rule.allowed_source_ips.contains(&sess.src_v4)
        });
        if !still_permitted {
            sess.cancel.notify_waiters();
            sess.task.abort();
        }
        still_permitted
    });
}

fn validate_udp_target(target: &ServiceTargetWire) -> io::Result<()> {
    match target {
        ServiceTargetWire::UnixSocket { .. } => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unix_socket target is not valid for UDP",
        )),
        ServiceTargetWire::Loopback { port, bind_ip } => {
            resolve_loopback_addr(bind_ip.as_deref(), *port).map(|_| ())
        }
        ServiceTargetWire::Lan { .. } => Ok(()),
    }
}

async fn proxy_tcp_accept(accept: ServiceTcpAccept) -> io::Result<()> {
    let svc_name = accept.rule.name;
    let target = accept.target;
    let client = accept.stream;

    match target {
        ServiceTargetWire::Loopback { port, bind_ip } => {
            let addr = resolve_loopback_addr(bind_ip.as_deref(), port)?;
            let backend = tokio::time::timeout(TCP_DIAL_TIMEOUT, TcpStream::connect(addr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "loopback dial timed out"))??;
            tunnel_core::tcp_perf::tune_tcp_stream(&backend, false);
            splice_bidirectional(client, backend, &svc_name).await
        }
        ServiceTargetWire::Lan { host, port } => {
            let backend = tokio::time::timeout(
                TCP_DIAL_TIMEOUT,
                TcpStream::connect((host.as_str(), port)),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "lan dial timed out"))??;
            tunnel_core::tcp_perf::tune_tcp_stream(&backend, false);
            splice_bidirectional(client, backend, &svc_name).await
        }
        ServiceTargetWire::UnixSocket { path } => {
            #[cfg(unix)]
            {
                let backend = tokio::time::timeout(
                    TCP_DIAL_TIMEOUT,
                    tokio::net::UnixStream::connect(&path),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "unix socket dial timed out"))??;
                splice_bidirectional(client, backend, &svc_name).await
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unix_socket service target is unsupported on this OS",
                ))
            }
        }
    }
}

async fn splice_bidirectional<B>(
    mut client: tunnel_core::overlay::split_tun::ServiceTcpStream,
    mut backend: B,
    svc_name: &str,
) -> io::Result<()>
where
    B: AsyncRead + AsyncWrite + Unpin,
{
    match tunnel_core::tcp_perf::copy_bidirectional_adaptive(&mut client, &mut backend).await {
        Ok((from_client, from_backend)) => {
            debug!(
                service = %svc_name,
                from_client,
                from_backend,
                "service-proxy: TCP splice finished"
            );
            let _ = client.shutdown().await;
            let _ = backend.shutdown().await;
            Ok(())
        }
        Err(e) => {
            warn!(service = %svc_name, %e, "service-proxy: TCP splice error");
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tunnel_core::overlay::netstack::Netstack;
    use tunnel_core::overlay::split_tun::{ServiceInterceptRule, SplitTun};
    use tunnel_core::overlay::tun::TunIo;

    struct DummyTun(mpsc::Sender<Vec<u8>>);

    #[async_trait::async_trait]
    impl TunIo for DummyTun {
        async fn read_packet(&self) -> io::Result<Vec<u8>> {
            std::future::pending().await
        }
        async fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
            let _ = self.0.send(packet.to_vec()).await;
            Ok(())
        }
    }

    fn tcp_rule(
        vip_v4: Ipv4Addr,
        listen_port: u16,
        target: ServiceTargetWire,
        allowed: &[Ipv4Addr],
    ) -> ServiceInterceptRule {
        ServiceInterceptRule {
            service_id: "svc-test-1".into(),
            name: "test-svc".into(),
            vip_v4,
            listen_port,
            proto: ServiceProto::Tcp,
            target,
            allowed_source_ips: allowed.iter().copied().collect(),
            revision: 1,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_tcp_roundtrip_and_active_cancellation_on_revocation() {
        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 20);
        let listen_port = 5432;

        // Long-lived TCP echo server holding connections open until peer closes.
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = backend_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let (os_tx, _os_rx) = mpsc::channel(16);
        let split = SplitTun::wrap_services(Arc::new(DummyTun(os_tx)), gateway_ip, 10, 1280);
        let tcp_rx = split.take_service_tcp_rx().await.unwrap();
        let udp_rx = split.take_service_udp_rx().await.unwrap();
        let raw_out_tx = split.raw_out_tx();

        let key = ServiceInterceptKey {
            vip_v4: vip,
            proto: ServiceProto::Tcp,
            listen_port,
        };
        let mut table = ServiceInterceptTable::new();
        table.insert(
            key,
            tcp_rule(
                vip,
                listen_port,
                ServiceTargetWire::Loopback {
                    port: backend_port,
                    bind_ip: None,
                },
                &[client_ip],
            ),
        );
        split.set_service_rules(table.clone());
        let (rules_tx, rules_rx) = watch::channel(table);
        let proxy_task = tokio::spawn(run_service_proxy(tcp_rx, udp_rx, raw_out_tx, rules_rx));

        let client_ns = Netstack::start(client_ip, 10, 1280);
        let c_tun = client_ns.tun.clone();
        let s_tun = split.clone();
        let pump_a = tokio::spawn(async move {
            while let Ok(pkt) = c_tun.read_packet().await {
                let _ = s_tun.write_packet(&pkt).await;
            }
        });
        let c_tun2 = client_ns.tun.clone();
        let s_tun2 = split.clone();
        let pump_b = tokio::spawn(async move {
            while let Ok(pkt) = s_tun2.read_packet().await {
                let _ = c_tun2.write_packet(&pkt).await;
            }
        });

        // Open TCP session & echo payload while authorized.
        let mut conn = client_ns
            .handle
            .connect(SocketAddr::from((vip, listen_port)))
            .await
            .unwrap();
        conn.write_all(b"ping-loopback").await.unwrap();
        let mut buf = vec![0u8; b"ping-loopback".len()];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-loopback");

        // Revoke `client_ip` while connection stays open; verify active cancellation tears it down!
        let mut revoked_table = ServiceInterceptTable::new();
        revoked_table.insert(
            key,
            tcp_rule(
                vip,
                listen_port,
                ServiceTargetWire::Loopback {
                    port: backend_port,
                    bind_ip: None,
                },
                &[],
            ),
        );
        split.set_service_rules(revoked_table.clone());
        rules_tx.send(revoked_table).unwrap();

        let mut after_revoke = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut after_revoke))
            .await
            .expect("revoked TCP splice must terminate promptly");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "client stream must observe EOF or reset on revocation, got {res:?}"
        );

        proxy_task.abort();
        pump_a.abort();
        pump_b.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_udp_roundtrip_and_active_cancellation_on_revocation() {
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 30);
        let listen_port = 5353;

        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = backend.recv_from(&mut buf).await {
                let mut reply = b"udp-ok:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = backend.send_to(&reply, peer).await;
            }
        });

        let (_tcp_tx, tcp_rx) = mpsc::channel(8);
        let (udp_tx, udp_rx) = mpsc::channel(8);
        let (raw_out_tx, mut raw_out_rx) = mpsc::channel(16);
        let mux = ServiceUdpMux::new(raw_out_tx, 16, Duration::from_secs(30));

        let key = ServiceInterceptKey {
            vip_v4: vip,
            proto: ServiceProto::Udp,
            listen_port,
        };
        let rule = ServiceInterceptRule {
            service_id: "svc-udp-1".into(),
            name: "udp-test".into(),
            vip_v4: vip,
            listen_port,
            proto: ServiceProto::Udp,
            target: ServiceTargetWire::Loopback {
                port: backend_port,
                bind_ip: None,
            },
            allowed_source_ips: [client_ip].into_iter().collect(),
            revision: 1,
        };
        let mut table = ServiceInterceptTable::new();
        table.insert(key, rule.clone());
        let (rules_tx, rules_rx) = watch::channel(table);
        let proxy_task = tokio::spawn(run_service_proxy_with_mux(
            tcp_rx,
            udp_rx,
            mux.clone(),
            rules_rx,
        ));

        udp_tx
            .send(ServiceUdpPacket {
                rule,
                vip_v4: vip,
                listen_port,
                src_v4: client_ip,
                src_port: 49152,
                is_v6: false,
                payload: b"hello-udp".to_vec(),
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(3), raw_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt[0] >> 4, 4);
        assert_eq!(&pkt[12..16], &vip.octets());
        assert_eq!(&pkt[16..20], &client_ip.octets());
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        assert_eq!(u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]), listen_port);
        assert_eq!(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]), 49152);
        assert_eq!(&pkt[ihl + 8..], b"udp-ok:hello-udp");
        assert_eq!(mux.session_count().await, 1);

        // Revoking `client_ip` cancels active UDP NAT sessions immediately.
        rules_tx.send(ServiceInterceptTable::new()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mux.session_count().await, 0);

        proxy_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unix_socket_tcp_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("backend.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                }
            }
        });

        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 40);
        let listen_port = 6379;

        let (os_tx, _os_rx) = mpsc::channel(8);
        let split = SplitTun::wrap_services(Arc::new(DummyTun(os_tx)), gateway_ip, 10, 1280);
        let tcp_rx = split.take_service_tcp_rx().await.unwrap();
        let udp_rx = split.take_service_udp_rx().await.unwrap();
        let raw_out_tx = split.raw_out_tx();

        let key = ServiceInterceptKey {
            vip_v4: vip,
            proto: ServiceProto::Tcp,
            listen_port,
        };
        let mut table = ServiceInterceptTable::new();
        table.insert(
            key,
            tcp_rule(
                vip,
                listen_port,
                ServiceTargetWire::UnixSocket {
                    path: sock_path.to_string_lossy().to_string(),
                },
                &[client_ip],
            ),
        );
        split.set_service_rules(table.clone());
        let (_rules_tx, rules_rx) = watch::channel(table);
        let proxy_task = tokio::spawn(run_service_proxy(tcp_rx, udp_rx, raw_out_tx, rules_rx));

        let client_ns = Netstack::start(client_ip, 10, 1280);
        let c_tun = client_ns.tun.clone();
        let s_tun = split.clone();
        let pump_a = tokio::spawn(async move {
            while let Ok(pkt) = c_tun.read_packet().await {
                let _ = s_tun.write_packet(&pkt).await;
            }
        });
        let c_tun2 = client_ns.tun.clone();
        let s_tun2 = split.clone();
        let pump_b = tokio::spawn(async move {
            while let Ok(pkt) = s_tun2.read_packet().await {
                let _ = c_tun2.write_packet(&pkt).await;
            }
        });

        let mut conn = client_ns
            .handle
            .connect(SocketAddr::from((vip, listen_port)))
            .await
            .unwrap();
        conn.write_all(b"unix-ping").await.unwrap();
        conn.shutdown().await.unwrap();
        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"unix-ping");

        proxy_task.abort();
        pump_a.abort();
        pump_b.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_tcp_respects_explicit_bind_ip_v4_and_v6() {
        let gateway_ip = Ipv4Addr::new(100, 64, 0, 1);
        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip_v4 = Ipv4Addr::new(100, 64, 250, 21);
        let vip_v6 = Ipv4Addr::new(100, 64, 250, 22);

        // Backend bound explicitly on 127.0.0.2 (NOT 127.0.0.1!)
        let b4 = TcpListener::bind("127.0.0.2:0").await.unwrap();
        let port_v4 = b4.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = b4.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let mut out = b"b4:".to_vec();
                        out.extend_from_slice(&buf[..n]);
                        let _ = s.write_all(&out).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        // Backend bound explicitly on [::1] (IPv6 loopback!)
        let b6 = TcpListener::bind("[::1]:0").await.unwrap();
        let port_v6 = b6.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = b6.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let mut out = b"b6:".to_vec();
                        out.extend_from_slice(&buf[..n]);
                        let _ = s.write_all(&out).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        let (os_tx, _os_rx) = mpsc::channel(16);
        let split = SplitTun::wrap_services(Arc::new(DummyTun(os_tx)), gateway_ip, 10, 1280);
        let tcp_rx = split.take_service_tcp_rx().await.unwrap();
        let udp_rx = split.take_service_udp_rx().await.unwrap();
        let raw_out_tx = split.raw_out_tx();

        let mut table = ServiceInterceptTable::new();
        table.insert(
            ServiceInterceptKey {
                vip_v4,
                proto: ServiceProto::Tcp,
                listen_port: 8080,
            },
            tcp_rule(
                vip_v4,
                8080,
                ServiceTargetWire::Loopback {
                    port: port_v4,
                    bind_ip: Some("127.0.0.2".into()),
                },
                &[client_ip],
            ),
        );
        table.insert(
            ServiceInterceptKey {
                vip_v4: vip_v6,
                proto: ServiceProto::Tcp,
                listen_port: 8081,
            },
            tcp_rule(
                vip_v6,
                8081,
                ServiceTargetWire::Loopback {
                    port: port_v6,
                    bind_ip: Some("::1".into()),
                },
                &[client_ip],
            ),
        );
        split.set_service_rules(table.clone());
        let (_rules_tx, rules_rx) = watch::channel(table);
        let proxy_task = tokio::spawn(run_service_proxy(tcp_rx, udp_rx, raw_out_tx, rules_rx));

        let client_ns = Netstack::start(client_ip, 10, 1280);
        let c_tun = client_ns.tun.clone();
        let s_tun = split.clone();
        let pump_a = tokio::spawn(async move {
            while let Ok(pkt) = c_tun.read_packet().await {
                let _ = s_tun.write_packet(&pkt).await;
            }
        });
        let c_tun2 = client_ns.tun.clone();
        let s_tun2 = split.clone();
        let pump_b = tokio::spawn(async move {
            while let Ok(pkt) = s_tun2.read_packet().await {
                let _ = c_tun2.write_packet(&pkt).await;
            }
        });

        let mut s4 = client_ns
            .handle
            .connect(SocketAddr::from((vip_v4, 8080)))
            .await
            .unwrap();
        s4.write_all(b"ping").await.unwrap();
        s4.shutdown().await.unwrap();
        let mut out4 = Vec::new();
        s4.read_to_end(&mut out4).await.unwrap();
        assert_eq!(out4, b"b4:ping");

        let mut s6 = client_ns
            .handle
            .connect(SocketAddr::from((vip_v6, 8081)))
            .await
            .unwrap();
        s6.write_all(b"ping6").await.unwrap();
        s6.shutdown().await.unwrap();
        let mut out6 = Vec::new();
        s6.read_to_end(&mut out6).await.unwrap();
        assert_eq!(out6, b"b6:ping6");

        proxy_task.abort();
        pump_a.abort();
        pump_b.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unix_socket_udp_is_rejected_with_error() {
        let err = validate_udp_target(&ServiceTargetWire::UnixSocket {
            path: "/tmp/backend.sock".into(),
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let non_loopback_err = resolve_loopback_addr(Some("10.0.0.1"), 8080).unwrap_err();
        assert_eq!(non_loopback_err.kind(), io::ErrorKind::InvalidInput);

        let client_ip = Ipv4Addr::new(100, 64, 0, 10);
        let vip = Ipv4Addr::new(100, 64, 250, 31);
        let listen_port = 5353;
        let (_tcp_tx, tcp_rx) = mpsc::channel(4);
        let (udp_tx, udp_rx) = mpsc::channel(4);
        let (raw_out_tx, mut raw_out_rx) = mpsc::channel(4);
        let mux = ServiceUdpMux::new(raw_out_tx, 8, Duration::from_secs(30));
        let key = ServiceInterceptKey {
            vip_v4: vip,
            proto: ServiceProto::Udp,
            listen_port,
        };
        let rule = ServiceInterceptRule {
            service_id: "svc-udp-unix".into(),
            name: "udp-unix".into(),
            vip_v4: vip,
            listen_port,
            proto: ServiceProto::Udp,
            target: ServiceTargetWire::UnixSocket {
                path: "/tmp/backend.sock".into(),
            },
            allowed_source_ips: [client_ip].into_iter().collect(),
            revision: 1,
        };
        let mut table = ServiceInterceptTable::new();
        table.insert(key, rule.clone());
        let (_rules_tx, rules_rx) = watch::channel(table);
        let proxy_task = tokio::spawn(run_service_proxy_with_mux(
            tcp_rx,
            udp_rx,
            mux.clone(),
            rules_rx,
        ));
        udp_tx
            .send(ServiceUdpPacket {
                rule,
                vip_v4: vip,
                listen_port,
                src_v4: client_ip,
                src_port: 49153,
                is_v6: false,
                payload: b"hello".to_vec(),
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mux.session_count().await, 0);
        assert!(raw_out_rx.try_recv().is_err());
        proxy_task.abort();
    }
}
