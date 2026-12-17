// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! #2187 — the control WS and DERP dial through `tunnel_core::ctl_dns`.
//!
//! `connect_async(url)` resolves the URL's host on every attempt through the OS
//! resolver, and with an exit's DNS steer in force that means through the exit.
//! An exit whose DNS stops answering while its carrier stays up is never torn
//! down, so a control WS that dropped could not reconnect at all: every attempt
//! waited out the resolver and failed, and the device stayed offline for as long
//! as the exit's DNS did.
//!
//! [`connect`] dials the remembered address instead and hands the URL itself to
//! the handshake, so TLS still verifies the server's NAME (SNI and certificate)
//! and the `Host` header is unchanged. Only where the address comes from moves.

use std::net::IpAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{self, handshake::client::Response, http::Uri};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, client_async_tls_with_config, connect_async,
};

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// One address's TCP connect; the caller's own timeout bounds the whole dial.
const PER_ADDR_CONNECT: Duration = Duration::from_secs(10);
/// Bounded budget for dialing a local `fabricd` loopback proxy AND completing
/// its TLS/WebSocket handshake before invalidating and falling back directly.
const FABRIC_PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// `connect_async`, with the host's address from `ctl_dns`. An address literal,
/// or a name nothing knows, takes `connect_async`'s own path unchanged.
pub async fn connect(url: &str) -> Result<(Ws, Response), tungstenite::Error> {
    let Some((host, port)) = host_port(url) else {
        // fr-134: allowed — the WS dial helper itself.
        return connect_async(url).await;
    };
    if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        // fr-134: allowed — the WS dial helper itself.
        return connect_async(url).await;
    }
    let hostport = tunnel_core::ctl_dns::hostport(&host, port);
    let addrs = tunnel_core::ctl_dns::resolve(&hostport).await;
    if addrs.is_empty() {
        // fr-134: allowed — the WS dial helper itself.
        return connect_async(url).await;
    }
    let mut last = None;
    for addr in &addrs {
        match tokio::time::timeout(PER_ADDR_CONNECT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                // fr-134: allowed — the WS dial helper itself.
                let done = client_async_tls_with_config(url, stream, None, None).await;
                // An HTTP answer (a 401, say) proves the address; anything else
                // may be a server that moved, so look again behind the caller.
                if let Err(e) = &done
                    && !matches!(e, tungstenite::Error::Http(_))
                {
                    tunnel_core::ctl_dns::distrust(&hostport);
                }
                return done;
            }
            Ok(Err(e)) => last = Some(e),
            Err(_) => {
                last = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connect to {addr} timed out"),
                ))
            }
        }
    }
    // Every remembered address failed: the next attempt gets a fresh look.
    tunnel_core::ctl_dns::distrust(&hostport);
    Err(tungstenite::Error::Io(last.unwrap_or_else(|| {
        std::io::Error::other("no address to dial")
    })))
}

/// FR-128 — the same handshake through a management entry: TCP to `entry`, then TLS and the
/// WebSocket exactly as `url` says (SNI, the certificate check, `Host`), as if dialed directly.
/// The entry forwards the bytes to the centre unread.
pub async fn connect_via(
    url: &str,
    entry: std::net::SocketAddr,
) -> Result<(Ws, Response), tungstenite::Error> {
    let stream = match tokio::time::timeout(PER_ADDR_CONNECT, TcpStream::connect(entry)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(tungstenite::Error::Io(e)),
        Err(_) => {
            return Err(tungstenite::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("connect to entry {entry} timed out"),
            )));
        }
    };
    // fr-134: allowed — the WS dial helper itself.
    client_async_tls_with_config(url, stream, None, None).await
}

/// FR-134 — dial a centre WebSocket (such as central `/derp`) along the management path ladder:
/// the control socket's active entry first, then configured/pushed entries, and direct only when
/// allowed or as a last resort when every entry fails.
pub async fn connect_centre(url: &str) -> Result<(Ws, Response), tungstenite::Error> {
    use meshharbor_node_core::management_path as mp;
    let local = mp::local_entries();
    let (order, _) = mp::candidates_for_url(url, &local);
    let mut last: Option<tungstenite::Error> = None;
    for candidate in order {
        let res = match candidate {
            mp::Candidate::Direct => connect(url).await,
            mp::Candidate::Entry(entry) => connect_via(url, entry).await,
        };
        match res {
            Ok(ok) => return Ok(ok),
            Err(e @ tungstenite::Error::Http(_)) => return Err(e),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        tungstenite::Error::Io(std::io::Error::other("no management path candidate"))
    }))
}

fn canonical_sock_addr(sa: std::net::SocketAddr) -> std::net::SocketAddr {
    match sa.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| std::net::SocketAddr::new(IpAddr::V4(v4), sa.port()))
            .unwrap_or(sa),
        IpAddr::V4(_) => sa,
    }
}

/// Resolve `url`'s target host:port strictly through `ctl_dns` (or IP literal)
/// and return the canonical `SocketAddr` ONLY when exactly one unique IP
/// resolves (preserving full multi-IP failover when `addrs.len() != 1`).
pub(crate) async fn resolve_single_canonical_addr(url: &str) -> Option<std::net::SocketAddr> {
    let (host, port) = host_port(url)?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some(canonical_sock_addr(std::net::SocketAddr::new(ip, port)));
    }
    let hostport = tunnel_core::ctl_dns::hostport(&host, port);
    let mut addrs: Vec<std::net::SocketAddr> = tunnel_core::ctl_dns::resolve(&hostport)
        .await
        .into_iter()
        .map(canonical_sock_addr)
        .collect();
    addrs.dedup();
    if addrs.len() == 1 {
        addrs.into_iter().next()
    } else {
        None
    }
}

/// Like [`connect`], optionally dialing through a local `fabricd` TCP `splice`
/// loopback listener when `url` resolves to a unique canonical IP matching an
/// active managed route from `lookup`.
///
/// Passes the original `url` unchanged to `client_async_tls_with_config`, so
/// TLS SNI, certificate verification, and the HTTP `Host` header remain exact.
/// Any loopback connect or non-HTTP handshake error invalidates the stale
/// route entry and falls back immediately to direct [`connect`].
pub async fn connect_with_fabric_lookup<F, Inv>(
    url: &str,
    lookup: F,
    invalidate: Inv,
) -> Result<(Ws, Response), tungstenite::Error>
where
    F: Fn(std::net::SocketAddr) -> Option<(String, std::net::SocketAddr)>,
    Inv: Fn(&str, std::net::SocketAddr),
{
    if let Some(target) = resolve_single_canonical_addr(url).await
        && let Some((route_id, local_listen)) = lookup(target)
    {
        let via_fabric = async {
            let stream = TcpStream::connect(local_listen)
                .await
                .map_err(tungstenite::Error::Io)?;
            let _ = stream.set_nodelay(true);
            // fr-134: allowed — the WS dial helper itself.
            client_async_tls_with_config(url, stream, None, None).await
        };
        match tokio::time::timeout(FABRIC_PROXY_HANDSHAKE_TIMEOUT, via_fabric).await {
            Ok(Ok(ok)) => return Ok(ok),
            Ok(Err(e @ tungstenite::Error::Http(_))) => return Err(e),
            Ok(Err(e)) => {
                tracing::debug!(
                    route_id = %route_id,
                    local_listen = %local_listen,
                    %target,
                    error = %e,
                    "ws_connect: fabricd loopback dial/handshake failed; falling back to direct connect"
                );
                invalidate(&route_id, local_listen);
            }
            Err(_) => {
                tracing::debug!(
                    route_id = %route_id,
                    local_listen = %local_listen,
                    %target,
                    timeout = ?FABRIC_PROXY_HANDSHAKE_TIMEOUT,
                    "ws_connect: fabricd loopback dial/handshake timed out; falling back to direct connect"
                );
                invalidate(&route_id, local_listen);
            }
        }
    }
    connect(url).await
}

/// FR-134 — like [`connect_centre`], using `lookup`/`invalidate` on the
/// `Direct` leg while preserving zone management entries first when required.
pub async fn connect_centre_with_fabric_lookup<F, Inv>(
    url: &str,
    lookup: F,
    invalidate: Inv,
) -> Result<(Ws, Response), tungstenite::Error>
where
    F: Fn(std::net::SocketAddr) -> Option<(String, std::net::SocketAddr)>,
    Inv: Fn(&str, std::net::SocketAddr),
{
    use meshharbor_node_core::management_path as mp;
    let local = mp::local_entries();
    let (order, _) = mp::candidates_for_url(url, &local);
    let mut last: Option<tungstenite::Error> = None;
    for candidate in order {
        let res = match candidate {
            mp::Candidate::Direct => connect_with_fabric_lookup(url, &lookup, &invalidate).await,
            mp::Candidate::Entry(entry) => connect_via(url, entry).await,
        };
        match res {
            Ok(ok) => return Ok(ok),
            Err(e @ tungstenite::Error::Http(_)) => return Err(e),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        tungstenite::Error::Io(std::io::Error::other("no management path candidate"))
    }))
}

/// Host and port of a `ws(s)://` URL, the scheme's default port when it has none.
pub(crate) fn host_port(url: &str) -> Option<(String, u16)> {
    let uri: Uri = url.parse().ok()?;
    let host = uri.host()?.to_string();
    let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
        Some("wss") | Some("https") => 443,
        _ => 80,
    });
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn host_port_reads_the_url() {
        assert_eq!(
            host_port("wss://meshharbor.itachi.fans/ws?token=x&role=agent&tid=y"),
            Some(("meshharbor.itachi.fans".into(), 443))
        );
        assert_eq!(
            host_port("ws://relay.example:8080/derp"),
            Some(("relay.example".into(), 8080))
        );
        assert_eq!(host_port("not a url"), None);
    }

    /// #2187 — the field case in one process: a name the resolver can never
    /// answer (`.invalid`, RFC 2606), remembered from before. The dial goes to
    /// the remembered address and the handshake still carries the NAME, which
    /// the server sees in its `Host` header.
    #[tokio::test]
    // tungstenite's handshake `Callback` fixes the closure's error type.
    #[allow(clippy::result_large_err)]
    async fn a_remembered_name_connects_when_the_resolver_cannot_answer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let host_seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let seen = std::sync::Arc::clone(&host_seen);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let cb = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                if let Some(h) = req.headers().get("host") {
                    *seen.lock().unwrap() = h.to_str().unwrap_or("").to_string();
                }
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, cb)
                .await
                .unwrap();
            ws.send(Message::Text("hello".into())).await.unwrap();
        });

        let hostport = format!("ctl-dns-2187.invalid:{}", local.port());
        tunnel_core::ctl_dns::remember(&hostport, &[local]);
        let url = format!("ws://{hostport}/ws");
        let (mut ws, _) = tokio::time::timeout(Duration::from_secs(10), connect(&url))
            .await
            .expect("must not wait on the resolver")
            .expect("connects to the remembered address");
        let first = ws.next().await.unwrap().unwrap();
        assert_eq!(first, Message::Text("hello".into()));
        assert_eq!(*host_seen.lock().unwrap(), hostport, "Host keeps the name");
    }

    /// Outbound `/derp` via `connect_with_fabric_lookup` dials the local
    /// `fabricd` loopback listener while preserving the original `Host` header,
    /// and immediately invalidates + falls back to direct when the loopback
    /// proxy is dead.
    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn connect_with_fabric_lookup_preserves_host_and_falls_back_on_dead_proxy() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Real backend WebSocket server capturing Host header.
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let host_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = std::sync::Arc::clone(&host_seen);
        let backend_task = tokio::spawn(async move {
            while let Ok((stream, _)) = backend.accept().await {
                let seen = std::sync::Arc::clone(&seen);
                tokio::spawn(async move {
                    let cb = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                              resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        if let Some(h) = req.headers().get("host") {
                            seen.lock()
                                .unwrap()
                                .push(h.to_str().unwrap_or("").to_string());
                        }
                        Ok(resp)
                    };
                    if let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await {
                        let _ = ws.send(Message::Text("via-ok".into())).await;
                    }
                });
            }
        });

        // Local TCP forwarder mimicking `fabricd` `splice` loopback listener.
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let proxy_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits = std::sync::Arc::clone(&proxy_hits);
        let proxy_task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = proxy.accept().await {
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut out) = TcpStream::connect(backend_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                    }
                });
            }
        });

        let hostport = format!("derp-fabric-test.invalid:{}", backend_addr.port());
        tunnel_core::ctl_dns::remember(&hostport, &[backend_addr]);
        let url = format!("ws://{hostport}/derp");

        // 1. Active loopback proxy: traffic goes through proxy AND Host preserves original name.
        let invalidated = std::sync::Arc::new(AtomicUsize::new(0));
        let inv_a = std::sync::Arc::clone(&invalidated);
        let (mut ws, _) = connect_with_fabric_lookup(
            &url,
            |target| {
                assert_eq!(target, backend_addr);
                Some(("mh-derp-112233445566".into(), proxy_addr))
            },
            move |_, _| {
                inv_a.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .expect("connect through local fabricd proxy");
        assert_eq!(ws.next().await.unwrap().unwrap(), Message::Text("via-ok".into()));
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
        assert_eq!(invalidated.load(Ordering::SeqCst), 0);
        assert_eq!(host_seen.lock().unwrap().last().unwrap(), &hostport);

        // 2. Dead loopback proxy: invalidates stale route and succeeds immediately via direct fallback!
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let inv_b = std::sync::Arc::clone(&invalidated);
        let (mut ws2, _) = connect_with_fabric_lookup(
            &url,
            |_| Some(("mh-derp-112233445566".into(), dead_addr)),
            move |route_id, addr| {
                assert_eq!(route_id, "mh-derp-112233445566");
                assert_eq!(addr, dead_addr);
                inv_b.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .expect("dead fabricd proxy must fall back immediately to direct connect");
        assert_eq!(ws2.next().await.unwrap().unwrap(), Message::Text("via-ok".into()));
        assert_eq!(invalidated.load(Ordering::SeqCst), 1);
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

        proxy_task.abort();
        backend_task.abort();
    }

    /// A loopback `fabricd` proxy that accepts TCP but stalls the TLS/WebSocket
    /// handshake forever must time out within `FABRIC_PROXY_HANDSHAKE_TIMEOUT`,
    /// invalidate the route, and fall back promptly to direct connect.
    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn connect_with_fabric_lookup_falls_back_promptly_when_proxy_stalls_handshake() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let host_seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let seen = std::sync::Arc::clone(&host_seen);
        let backend_task = tokio::spawn(async move {
            let (stream, _) = backend.accept().await.unwrap();
            let cb = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                if let Some(h) = req.headers().get("host") {
                    *seen.lock().unwrap() = h.to_str().unwrap_or("").to_string();
                }
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, cb)
                .await
                .unwrap();
            ws.send(Message::Text("direct-fallback-ok".into()))
                .await
                .unwrap();
        });

        // Stalling proxy: accepts TCP and holds the stream open forever without replying.
        let stalled_proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_proxy.local_addr().unwrap();
        let stalled_accepts = std::sync::Arc::new(AtomicUsize::new(0));
        let accepts = std::sync::Arc::clone(&stalled_accepts);
        let stalled_task = tokio::spawn(async move {
            let mut parked = Vec::new();
            while let Ok((stream, _)) = stalled_proxy.accept().await {
                accepts.fetch_add(1, Ordering::SeqCst);
                parked.push(stream);
            }
        });

        let hostport = format!("derp-fabric-stall.invalid:{}", backend_addr.port());
        tunnel_core::ctl_dns::remember(&hostport, &[backend_addr]);
        let url = format!("ws://{hostport}/derp");

        let invalidated = std::sync::Arc::new(AtomicUsize::new(0));
        let inv = std::sync::Arc::clone(&invalidated);
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(7),
            connect_with_fabric_lookup(
                &url,
                |target| {
                    assert_eq!(target, backend_addr);
                    Some(("mh-derp-deadbeefcafe".into(), stalled_addr))
                },
                move |route_id, addr| {
                    assert_eq!(route_id, "mh-derp-deadbeefcafe");
                    assert_eq!(addr, stalled_addr);
                    inv.fetch_add(1, Ordering::SeqCst);
                },
            ),
        )
        .await
        .expect("stalled fabricd proxy must time out well before PER_ADDR_CONNECT / DERP timeout")
        .expect("direct fallback must succeed after stalled proxy times out");

        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Text("direct-fallback-ok".into())
        );
        assert_eq!(
            stalled_accepts.load(Ordering::SeqCst),
            1,
            "stalled proxy must have accepted TCP before handshake timed out"
        );
        assert_eq!(
            invalidated.load(Ordering::SeqCst),
            1,
            "stalled proxy timeout must invalidate the fabricd route"
        );
        assert_eq!(*host_seen.lock().unwrap(), hostport);

        stalled_task.abort();
        backend_task.abort();
    }
}
