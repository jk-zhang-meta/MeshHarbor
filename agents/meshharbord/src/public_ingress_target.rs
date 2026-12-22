// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Public Ingress v7.21 — Target-Side Reverse-Tunnel Acceptor & Shared Relay Stream.
//!
//! When a forwarding edge node receives public traffic for a route owned by a
//! *different* tenant (`cross_tenant = true`), the control plane never merges
//! tenant overlays; instead it sends [`ServerMsg::PublicIngressAccept`] to the
//! route's target device naming the exact authorized [`ServiceTargetWire`].
//!
//! Security & Containment Invariants (Fail-Closed):
//! 1. Refuses immediately if the daemon is in `ReceiveOnly` containment,
//!    `ephemeral`, `is_guest_only`, `unenrolled`, or `primary_retired`.
//! 2. Validates `ServiceTargetWire` strictly before dialing anything:
//!    - `Loopback`: port > 0; `bind_ip` (if set) MUST be a loopback `IpAddr`.
//!    - `UnixSocket`: Unix only; non-empty absolute path without `\0`.
//!    - `Lan`: port > 0; valid non-empty host.
//! 3. Bounded concurrency (`MAX_CONCURRENT_ACCEPTS = 64`) prevents FD exhaustion.
//! 4. Direct edge TLS ALWAYS verifies the edge server's public CA certificate
//!    against `ServerName::try_from(host)` using `rustls_native_certs` — never
//!    disables certificate verification.
//! 5. Falls back automatically to the control-plane WebSocket relay when direct
//!    TLS to the edge is unavailable, disabled, fails, or times out.
//! 6. Never logs `stream_token` or `agent_token`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, bail};
use bytes::Bytes;
use futures::{Sink, Stream};
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::signaling::ServiceTargetWire;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::{self, Message as WsMessage};
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};

/// Maximum concurrent cross-tenant reverse-tunnel sessions accepted by one target device.
const MAX_CONCURRENT_ACCEPTS: usize = 64;

/// Combined deadline for the entire Direct-TLS attempt (TCP connect + TLS
/// handshake + HTTP/1.1 `101` upgrade), leaving >= 11s inside the edge's 15s
/// `CROSS_TENANT_DIAL_TIMEOUT` for fallback WS + edge relay attach.
const DIRECT_TLS_TOTAL_TIMEOUT: Duration = Duration::from_millis(3500);
/// Maximum HTTP response header bytes buffered while reading `101 Switching Protocols`.
const MAX_UPGRADE_RESP_HEADER_BYTES: usize = 8 * 1024;
/// Control-plane WebSocket relay dial timeout.
const FALLBACK_WS_TIMEOUT: Duration = Duration::from_secs(6);
/// Local target service dial timeout.
const LOCAL_TARGET_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Bidirectional splice buffer size per direction.
const SPLICE_BUF_BYTES: usize = 64 * 1024;
/// Maximum payload bytes packed into a single WebSocket binary frame.
const WS_MAX_FRAME_CHUNK: usize = 64 * 1024;

const TUNNEL_UPGRADE_PROTOCOL: &str = "mh-ingress-tunnel";
const HDR_STREAM_TOKEN: &str = "x-meshharbor-stream-token";

/// Global bounded concurrency limiter for target-side reverse-tunnel accepts.
fn accept_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_ACCEPTS)))
}

// ────────────────────────────────────────────────────────────────────────────
// Fail-Closed Containment Policy & Target Validation
// ────────────────────────────────────────────────────────────────────────────

/// Local daemon containment & identity flags checked before accepting any
/// `ServerMsg::PublicIngressAccept`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TargetAcceptPolicy {
    pub is_receive_only: bool,
    pub is_ephemeral: bool,
    pub is_guest: bool,
    pub is_primary_retired: bool,
    pub is_unenrolled: bool,
}

/// Fail-closed check of local daemon containment/identity state.
pub fn validate_accept_policy(policy: TargetAcceptPolicy) -> Result<(), &'static str> {
    if policy.is_receive_only {
        return Err("receive_only_contained");
    }
    if policy.is_ephemeral {
        return Err("ephemeral_device_refused");
    }
    if policy.is_guest {
        return Err("guest_enrollment_refused");
    }
    if policy.is_primary_retired {
        return Err("primary_runtime_retired");
    }
    if policy.is_unenrolled {
        return Err("unenrolled_worker_refused");
    }
    Ok(())
}

/// Sanitized, validated local backend target ready to dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedTarget {
    Loopback(SocketAddr),
    #[cfg(unix)]
    UnixSocket(PathBuf),
    Lan {
        host: String,
        port: u16,
    },
}

/// Validate a server-authorized [`ServiceTargetWire`] fail-closed before dialing.
pub fn validate_service_target(target: &ServiceTargetWire) -> Result<ValidatedTarget, &'static str> {
    match target {
        ServiceTargetWire::Loopback { port, bind_ip } => {
            if *port == 0 {
                return Err("loopback_port_zero");
            }
            let ip = match bind_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => {
                    let parsed: IpAddr = raw.parse().map_err(|_| "invalid_loopback_bind_ip")?;
                    let canonical = parsed.to_canonical();
                    if !canonical.is_loopback() {
                        return Err("non_loopback_bind_ip");
                    }
                    canonical
                }
                None => IpAddr::V4(Ipv4Addr::LOCALHOST),
            };
            Ok(ValidatedTarget::Loopback(SocketAddr::new(ip, *port)))
        }
        ServiceTargetWire::UnixSocket { path } => {
            #[cfg(unix)]
            {
                let trimmed = path.trim();
                if trimmed.is_empty() || trimmed.as_bytes().contains(&0) {
                    return Err("invalid_unix_socket_path");
                }
                if !Path::new(trimmed).is_absolute() {
                    return Err("relative_unix_socket_path");
                }
                Ok(ValidatedTarget::UnixSocket(PathBuf::from(trimmed)))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err("unix_socket_unsupported_platform")
            }
        }
        ServiceTargetWire::Lan { host, port } => {
            if *port == 0 {
                return Err("lan_port_zero");
            }
            let trimmed = host.trim();
            if trimmed.is_empty()
                || trimmed.len() > 255
                || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err("invalid_lan_host");
            }
            Ok(ValidatedTarget::Lan {
                host: trimmed.to_string(),
                port: *port,
            })
        }
    }
}

fn validate_stream_id(stream_id: &str) -> Result<(), &'static str> {
    if stream_id.is_empty()
        || stream_id.len() > 128
        || !stream_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid_stream_id");
    }
    Ok(())
}

fn validate_stream_token(token: &str) -> Result<(), &'static str> {
    if token.is_empty()
        || token.len() > 512
        || token.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid_stream_token");
    }
    Ok(())
}

fn validate_tls_host(host: &str) -> Option<&str> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return None;
    }
    Some(trimmed)
}

// ────────────────────────────────────────────────────────────────────────────
// PrefixedIo & WsByteStream (AsyncRead + AsyncWrite adapters)
// ────────────────────────────────────────────────────────────────────────────

/// Async IO wrapper that yields any already-buffered prefix bytes read past
/// `\r\n\r\n` during HTTP/1.1 `101 Switching Protocols` before reading from `inner`.
pub struct PrefixedIo<T> {
    prefix: Bytes,
    inner: T,
}

impl<T> PrefixedIo<T> {
    pub fn new(inner: T, prefix: Bytes) -> Self {
        Self { prefix, inner }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Type alias for a control-plane relay WebSocket byte stream.
pub(crate) type RelayWsByteStream = WsByteStream<MaybeTlsStream<TcpStream>>;

/// Full-duplex `AsyncRead + AsyncWrite` byte stream tunneled over WebSocket
/// `Message::Binary` frames. Shared by both the Edge (`PublicIngressUseRelay`)
/// and Target (`fallback_ws_url`) fallback paths.
pub struct WsByteStream<S = MaybeTlsStream<TcpStream>> {
    ws: WebSocketStream<S>,
    read_buf: Bytes,
    read_eof: bool,
    write_closed: bool,
}

impl<S> WsByteStream<S> {
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: Bytes::new(),
            read_eof: false,
            write_closed: false,
        }
    }
}

fn ws_err_to_io(err: tungstenite::Error) -> io::Error {
    match err {
        tungstenite::Error::Io(e) => e,
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            io::Error::new(io::ErrorKind::UnexpectedEof, "websocket closed")
        }
        other => io::Error::other(other.to_string()),
    }
}

impl<S> AsyncRead for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    WsMessage::Binary(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        let mut bytes = Bytes::from(data);
                        let n = bytes.len().min(buf.remaining());
                        buf.put_slice(&bytes.split_to(n));
                        self.read_buf = bytes;
                        return Poll::Ready(Ok(()));
                    }
                    WsMessage::Close(_) => {
                        self.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    WsMessage::Ping(_)
                    | WsMessage::Pong(_)
                    | WsMessage::Text(_)
                    | WsMessage::Frame(_) => continue,
                },
                Poll::Ready(Some(Err(err))) => {
                    if matches!(
                        err,
                        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed
                    ) {
                        self.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(ws_err_to_io(err)));
                }
            }
        }
    }
}

impl<S> AsyncWrite for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(ws_err_to_io(err))),
            Poll::Ready(Ok(())) => {}
        }

        let n = buf.len().min(WS_MAX_FRAME_CHUNK);
        let payload = Bytes::copy_from_slice(&buf[..n]);
        if let Err(err) = Pin::new(&mut self.ws).start_send(WsMessage::Binary(payload)) {
            return Poll::Ready(Err(ws_err_to_io(err)));
        }
        // Best-effort non-blocking flush nudge; if the underlying transport
        // reports Pending, the frame is already queued in tungstenite's write
        // buffer and will be drained on the subsequent poll_flush / poll_ready.
        match Pin::new(&mut self.ws).poll_flush(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(ws_err_to_io(err))),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(ws_err_to_io)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_closed = true;
        match Pin::new(&mut self.ws).poll_close(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(
                tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed,
            )) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(ws_err_to_io(err))),
        }
    }
}

/// Dial a control-plane WebSocket relay URL with `Authorization: Bearer <agent_token>`
/// (and optional `X-MeshHarbor-Stream-Token`), using strict native-root rustls
/// verification for `wss://` URLs.
pub(crate) async fn connect_relay_ws(
    ws_url: &str,
    agent_token: &str,
    stream_token: Option<&str>,
    tls_config: Arc<rustls::ClientConfig>,
) -> anyhow::Result<RelayWsByteStream> {
    let trimmed = ws_url.trim();
    if trimmed.is_empty() {
        bail!("empty relay WebSocket URL");
    }
    let mut req = trimmed
        .into_client_request()
        .context("build relay WebSocket client request")?;
    if !agent_token.trim().is_empty() {
        let auth_val = HeaderValue::from_str(&format!("Bearer {}", agent_token.trim()))
            .context("encode Authorization header")?;
        req.headers_mut().insert(AUTHORIZATION, auth_val);
    }
    if let Some(tok) = stream_token.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(hv) = HeaderValue::from_str(tok) {
            req.headers_mut()
                .insert(HeaderName::from_static(HDR_STREAM_TOKEN), hv);
        }
    }

    let connector = Connector::Rustls(tls_config);
    let (ws, _resp) = tokio::time::timeout(
        FALLBACK_WS_TIMEOUT,
        tokio_tungstenite::connect_async_tls_with_config(req, None, true, Some(connector)),
    )
    .await
    .context("relay WebSocket connect timed out")?
    .context("relay WebSocket handshake failed")?;

    Ok(WsByteStream::new(ws))
}

// ────────────────────────────────────────────────────────────────────────────
// Outbound Direct TLS Upgrade & Local Target Dial
// ────────────────────────────────────────────────────────────────────────────

enum RemoteTunnelIo {
    DirectTls(Box<PrefixedIo<tokio_rustls::client::TlsStream<TcpStream>>>),
    WsRelay(RelayWsByteStream),
}

impl AsyncRead for RemoteTunnelIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RemoteTunnelIo::DirectTls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            RemoteTunnelIo::WsRelay(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RemoteTunnelIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            RemoteTunnelIo::DirectTls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            RemoteTunnelIo::WsRelay(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RemoteTunnelIo::DirectTls(s) => Pin::new(&mut **s).poll_flush(cx),
            RemoteTunnelIo::WsRelay(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RemoteTunnelIo::DirectTls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            RemoteTunnelIo::WsRelay(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

enum LocalTargetIo {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for LocalTargetIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LocalTargetIo::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            LocalTargetIo::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LocalTargetIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            LocalTargetIo::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            LocalTargetIo::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LocalTargetIo::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            LocalTargetIo::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LocalTargetIo::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            LocalTargetIo::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn verify_upgrade_101_response(header_bytes: &[u8]) -> anyhow::Result<()> {
    let head_str = std::str::from_utf8(header_bytes)
        .context("non-UTF8 HTTP upgrade response from edge")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let prefix = "HTTP/1.1 101";
    let valid_status = status_line.starts_with(prefix)
        && (status_line.len() == prefix.len() || status_line.as_bytes()[prefix.len()] == b' ');
    if !valid_status {
        bail!("edge rejected tunnel upgrade with status line: {status_line}");
    }

    let mut has_connection_upgrade = false;
    let mut has_matching_upgrade = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            bail!("malformed HTTP header in edge 101 response");
        };
        let name_trimmed = name.trim();
        let value_trimmed = value.trim();
        if name_trimmed.eq_ignore_ascii_case("connection") {
            if value_trimmed
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection_upgrade = true;
            }
        } else if name_trimmed.eq_ignore_ascii_case("upgrade") {
            if value_trimmed.eq_ignore_ascii_case(TUNNEL_UPGRADE_PROTOCOL) {
                has_matching_upgrade = true;
            } else {
                bail!("edge 101 response has mismatched Upgrade header: {value_trimmed}");
            }
        }
    }

    if !has_connection_upgrade {
        bail!("edge 101 response missing Connection: upgrade header");
    }
    if !has_matching_upgrade {
        bail!("edge 101 response missing Upgrade: {TUNNEL_UPGRADE_PROTOCOL} header");
    }
    Ok(())
}

/// Dial an edge node directly over verified TLS (`rustls_native_certs` /
/// `ServerName::try_from(host)`), perform `POST /_mh_ingress_tunnel/{stream_id}`
/// with `Upgrade: mh-ingress-tunnel` and `X-MeshHarbor-Stream-Token`, verify
/// `HTTP/1.1 101` + `Connection: upgrade` + `Upgrade: mh-ingress-tunnel`, and
/// return a [`PrefixedIo`] preserving any early bytes read past `\r\n\r\n`.
pub(crate) async fn dial_direct_tls_tunnel(
    host: &str,
    port: u16,
    stream_id: &str,
    stream_token: &str,
    tls_config: Arc<rustls::ClientConfig>,
) -> anyhow::Result<PrefixedIo<tokio_rustls::client::TlsStream<TcpStream>>> {
    if port == 0 {
        bail!("edge_tls_port is 0");
    }
    let host = validate_tls_host(host).ok_or_else(|| anyhow::anyhow!("invalid edge_tls_host"))?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow::anyhow!("invalid TLS ServerName for edge_tls_host"))?;

    tokio::time::timeout(DIRECT_TLS_TOTAL_TIMEOUT, async {
        let tcp = TcpStream::connect((host, port))
            .await
            .context("direct edge TCP connect failed")?;
        tunnel_core::tcp_perf::tune_tcp_stream(&tcp, true);
        let _ = tcp.set_nodelay(true);

        let connector = TlsConnector::from(tls_config);
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .context("direct edge TLS handshake failed")?;

        let upgrade_req = format!(
            "POST /_mh_ingress_tunnel/{stream_id} HTTP/1.1\r\n\
             Host: {host}:{port}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: {TUNNEL_UPGRADE_PROTOCOL}\r\n\
             X-MeshHarbor-Stream-Token: {stream_token}\r\n\
             Content-Length: 0\r\n\r\n"
        );

        tls.write_all(upgrade_req.as_bytes())
            .await
            .context("write edge upgrade request")?;
        tls.flush().await.context("flush edge upgrade request")?;

        let mut resp_buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 1024];
        loop {
            let n = tls
                .read(&mut chunk)
                .await
                .context("read edge upgrade response")?;
            if n == 0 {
                bail!("unexpected EOF reading edge upgrade response");
            }
            resp_buf.extend_from_slice(&chunk[..n]);
            if let Some(header_end) = find_header_end(&resp_buf) {
                verify_upgrade_101_response(&resp_buf[..header_end])?;
                let leftover = Bytes::copy_from_slice(&resp_buf[header_end..]);
                return Ok::<_, anyhow::Error>(PrefixedIo::new(tls, leftover));
            }
            if resp_buf.len() > MAX_UPGRADE_RESP_HEADER_BYTES {
                bail!("edge upgrade response headers exceeded 8 KiB");
            }
        }
    })
    .await
    .context("direct edge TLS tunnel attempt timed out")?
}

async fn dial_local_target(target: &ValidatedTarget) -> anyhow::Result<LocalTargetIo> {
    tokio::time::timeout(LOCAL_TARGET_DIAL_TIMEOUT, async {
        match target {
            ValidatedTarget::Loopback(addr) => {
                let s = TcpStream::connect(*addr)
                    .await
                    .with_context(|| format!("connect loopback target {addr}"))?;
                tunnel_core::tcp_perf::tune_tcp_stream(&s, true);
                let _ = s.set_nodelay(true);
                Ok(LocalTargetIo::Tcp(s))
            }
            ValidatedTarget::Lan { host, port } => {
                let s = TcpStream::connect((host.as_str(), *port))
                    .await
                    .with_context(|| format!("connect LAN target {host}:{port}"))?;
                tunnel_core::tcp_perf::tune_tcp_stream(&s, true);
                let _ = s.set_nodelay(true);
                Ok(LocalTargetIo::Tcp(s))
            }
            #[cfg(unix)]
            ValidatedTarget::UnixSocket(path) => {
                let s = tokio::net::UnixStream::connect(path)
                    .await
                    .with_context(|| format!("connect Unix socket {}", path.display()))?;
                Ok(LocalTargetIo::Unix(s))
            }
        }
    })
    .await
    .context("local target dial timed out")?
}

// ────────────────────────────────────────────────────────────────────────────
// Entry Points (`spawn_accept` & `handle_accept`)
// ────────────────────────────────────────────────────────────────────────────

/// Wire parameters delivered by [`ServerMsg::PublicIngressAccept`] plus the
/// live enrollment agent token for optional control-plane relay fallback.
pub struct PublicIngressAcceptParams {
    pub stream_id: String,
    pub route_id: ObjectId,
    pub target: ServiceTargetWire,
    pub edge_tls_host: Option<String>,
    pub edge_tls_port: u16,
    pub stream_token: String,
    pub fallback_ws_url: String,
    pub agent_token: String,
}

/// Fail-closed pre-flight validation + bounded semaphore acquisition, then
/// spawn the reverse-tunnel session asynchronously so signaling stays non-blocking.
pub fn spawn_accept(params: PublicIngressAcceptParams, policy: TargetAcceptPolicy) {
    if let Err(reason) = validate_accept_policy(policy) {
        warn!(
            stream_id = %params.stream_id,
            route_id = %params.route_id,
            reason,
            "public_ingress_target: refusing PublicIngressAccept (fail-closed policy)"
        );
        return;
    }
    if let Err(reason) = validate_stream_id(&params.stream_id) {
        warn!(
            route_id = %params.route_id,
            reason,
            "public_ingress_target: refusing PublicIngressAccept (invalid stream_id)"
        );
        return;
    }
    if let Err(reason) = validate_stream_token(&params.stream_token) {
        warn!(
            stream_id = %params.stream_id,
            route_id = %params.route_id,
            reason,
            "public_ingress_target: refusing PublicIngressAccept (invalid stream_token)"
        );
        return;
    }
    let validated_target = match validate_service_target(&params.target) {
        Ok(t) => t,
        Err(reason) => {
            warn!(
                stream_id = %params.stream_id,
                route_id = %params.route_id,
                reason,
                "public_ingress_target: refusing PublicIngressAccept (invalid target)"
            );
            return;
        }
    };
    let permit = match Arc::clone(accept_semaphore()).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            warn!(
                stream_id = %params.stream_id,
                route_id = %params.route_id,
                limit = MAX_CONCURRENT_ACCEPTS,
                "public_ingress_target: concurrency limit reached; refusing PublicIngressAccept"
            );
            return;
        }
    };

    tokio::spawn(async move {
        let _permit: OwnedSemaphorePermit = permit;
        let tls_cfg = crate::public_ingress::tls_config_strict();
        if let Err(e) = handle_accept_validated(params, validated_target, tls_cfg).await {
            debug!(%e, "public_ingress_target: reverse-tunnel session ended with error");
        }
    });
}

/// Synchronous-guard + async reverse-tunnel execution (directly callable from tests).
pub async fn handle_accept(
    params: PublicIngressAcceptParams,
    policy: TargetAcceptPolicy,
) -> anyhow::Result<()> {
    handle_accept_with_tls(params, policy, crate::public_ingress::tls_config_strict()).await
}

pub(crate) async fn handle_accept_with_tls(
    params: PublicIngressAcceptParams,
    policy: TargetAcceptPolicy,
    tls_config: Arc<rustls::ClientConfig>,
) -> anyhow::Result<()> {
    if let Err(reason) = validate_accept_policy(policy) {
        bail!("refused by target policy: {reason}");
    }
    if let Err(reason) = validate_stream_id(&params.stream_id) {
        bail!("invalid stream_id: {reason}");
    }
    if let Err(reason) = validate_stream_token(&params.stream_token) {
        bail!("invalid stream_token: {reason}");
    }
    let validated_target = validate_service_target(&params.target)
        .map_err(|reason| anyhow::anyhow!("invalid target: {reason}"))?;
    let _permit = Arc::clone(accept_semaphore())
        .try_acquire_owned()
        .map_err(|_| anyhow::anyhow!("concurrency limit ({MAX_CONCURRENT_ACCEPTS}) reached"))?;

    handle_accept_validated(params, validated_target, tls_config).await
}

async fn handle_accept_validated(
    params: PublicIngressAcceptParams,
    target: ValidatedTarget,
    tls_config: Arc<rustls::ClientConfig>,
) -> anyhow::Result<()> {
    let stream_id = &params.stream_id;
    let route_id = params.route_id;

    // 1. Outbound transport ladder: Direct verified TLS to edge first -> WS relay fallback.
    let mut remote_io_opt: Option<(RemoteTunnelIo, &'static str)> = None;

    if let Some(raw_host) = params.edge_tls_host.as_deref()
        && let Some(host) = validate_tls_host(raw_host)
        && params.edge_tls_port > 0
    {
        match dial_direct_tls_tunnel(
            host,
            params.edge_tls_port,
            stream_id,
            &params.stream_token,
            Arc::clone(&tls_config),
        )
        .await
        {
            Ok(tls_io) => {
                remote_io_opt = Some((RemoteTunnelIo::DirectTls(Box::new(tls_io)), "direct_tls"));
            }
            Err(err) => {
                debug!(
                    %stream_id,
                    %route_id,
                    edge_host = host,
                    edge_port = params.edge_tls_port,
                    error = %err,
                    "public_ingress_target: direct TLS tunnel failed; falling back to WS relay"
                );
            }
        }
    }

    let (mut remote_io, transport) = match remote_io_opt {
        Some(pair) => pair,
        None => {
            if params.fallback_ws_url.trim().is_empty() {
                bail!("direct TLS unavailable/failed and fallback_ws_url is empty");
            }
            let ws_io = connect_relay_ws(
                &params.fallback_ws_url,
                &params.agent_token,
                Some(&params.stream_token),
                tls_config,
            )
            .await
            .context("fallback control-plane WS relay connect failed")?;
            (RemoteTunnelIo::WsRelay(ws_io), "ws_relay")
        }
    };

    // 2. Dial local authorized service target.
    let mut local_io = match dial_local_target(&target).await {
        Ok(io) => io,
        Err(err) => {
            warn!(
                %stream_id,
                %route_id,
                transport,
                error = %err,
                "public_ingress_target: local target dial failed; closing reverse tunnel"
            );
            let _ = remote_io.shutdown().await;
            return Err(err);
        }
    };

    info!(
        %stream_id,
        %route_id,
        transport,
        "public_ingress_target: cross-tenant reverse tunnel spliced"
    );

    // 3. Full-duplex bidirectional splice with clean shutdown.
    let splice_res = tokio::io::copy_bidirectional_with_sizes(
        &mut remote_io,
        &mut local_io,
        SPLICE_BUF_BYTES,
        SPLICE_BUF_BYTES,
    )
    .await;

    let _ = remote_io.shutdown().await;
    let _ = local_io.shutdown().await;

    match splice_res {
        Ok((from_remote, from_local)) => {
            debug!(
                %stream_id,
                %route_id,
                transport,
                bytes_in = from_remote,
                bytes_out = from_local,
                "public_ingress_target: reverse tunnel closed cleanly"
            );
            Ok(())
        }
        Err(err) => {
            debug!(
                %stream_id,
                %route_id,
                transport,
                error = %err,
                "public_ingress_target: reverse tunnel ended"
            );
            Ok(())
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Unit Tests
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn fail_closed_policy_rejects_receive_only_ephemeral_guest_retired_unenrolled() {
        assert!(validate_accept_policy(TargetAcceptPolicy::default()).is_ok());

        assert_eq!(
            validate_accept_policy(TargetAcceptPolicy {
                is_receive_only: true,
                ..Default::default()
            }),
            Err("receive_only_contained")
        );
        assert_eq!(
            validate_accept_policy(TargetAcceptPolicy {
                is_ephemeral: true,
                ..Default::default()
            }),
            Err("ephemeral_device_refused")
        );
        assert_eq!(
            validate_accept_policy(TargetAcceptPolicy {
                is_guest: true,
                ..Default::default()
            }),
            Err("guest_enrollment_refused")
        );
        assert_eq!(
            validate_accept_policy(TargetAcceptPolicy {
                is_primary_retired: true,
                ..Default::default()
            }),
            Err("primary_runtime_retired")
        );
        assert_eq!(
            validate_accept_policy(TargetAcceptPolicy {
                is_unenrolled: true,
                ..Default::default()
            }),
            Err("unenrolled_worker_refused")
        );
    }

    #[test]
    fn target_validation_enforces_loopback_and_safe_targets() {
        // Default loopback -> 127.0.0.1
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Loopback {
                port: 8080,
                bind_ip: None,
            }),
            Ok(ValidatedTarget::Loopback("127.0.0.1:8080".parse().unwrap()))
        );
        // Explicit IPv6 loopback -> ::1
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Loopback {
                port: 3000,
                bind_ip: Some("::1".into()),
            }),
            Ok(ValidatedTarget::Loopback("[::1]:3000".parse().unwrap()))
        );
        // Non-loopback bind_ip MUST be rejected!
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Loopback {
                port: 8080,
                bind_ip: Some("192.168.1.10".into()),
            }),
            Err("non_loopback_bind_ip")
        );
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Loopback {
                port: 8080,
                bind_ip: Some("0.0.0.0".into()),
            }),
            Err("non_loopback_bind_ip")
        );
        // Port 0 rejected
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Loopback {
                port: 0,
                bind_ip: None,
            }),
            Err("loopback_port_zero")
        );
        // Valid LAN target
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Lan {
                host: "10.0.0.5".into(),
                port: 9000,
            }),
            Ok(ValidatedTarget::Lan {
                host: "10.0.0.5".into(),
                port: 9000,
            })
        );
        // LAN port 0 / empty host rejected
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Lan {
                host: "10.0.0.5".into(),
                port: 0,
            }),
            Err("lan_port_zero")
        );
        assert_eq!(
            validate_service_target(&ServiceTargetWire::Lan {
                host: "   ".into(),
                port: 80,
            }),
            Err("invalid_lan_host")
        );

        #[cfg(unix)]
        {
            assert_eq!(
                validate_service_target(&ServiceTargetWire::UnixSocket {
                    path: "/var/run/app.sock".into(),
                }),
                Ok(ValidatedTarget::UnixSocket(PathBuf::from(
                    "/var/run/app.sock"
                )))
            );
            assert_eq!(
                validate_service_target(&ServiceTargetWire::UnixSocket {
                    path: "relative/app.sock".into(),
                }),
                Err("relative_unix_socket_path")
            );
            assert_eq!(
                validate_service_target(&ServiceTargetWire::UnixSocket {
                    path: "/tmp/bad\0path".into(),
                }),
                Err("invalid_unix_socket_path")
            );
        }
    }

    #[tokio::test]
    async fn handle_accept_fails_closed_before_dialing_when_contained() {
        let params = PublicIngressAcceptParams {
            stream_id: "stream-blocked".into(),
            route_id: ObjectId::new(),
            target: ServiceTargetWire::Loopback {
                port: 8080,
                bind_ip: None,
            },
            edge_tls_host: None,
            edge_tls_port: 0,
            stream_token: "12345.sig".into(),
            fallback_ws_url: "ws://127.0.0.1:1/unused".into(),
            agent_token: "tok".into(),
        };
        let err = handle_accept(
            params,
            TargetAcceptPolicy {
                is_receive_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("receive_only_contained"));
    }

    #[tokio::test]
    async fn prefixed_io_delivers_leftover_bytes_before_underlying_stream() {
        let (mut client, server) = tokio::io::duplex(256);
        client.write_all(b"world!").await.unwrap();
        client.shutdown().await.unwrap();

        let mut prefixed = PrefixedIo::new(server, Bytes::from_static(b"hello "));
        let mut out = Vec::new();
        prefixed.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world!");
    }

    #[tokio::test]
    async fn ws_byte_stream_bidirectional_round_trip_and_partial_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut srv_stream = WsByteStream::new(ws);

            let mut buf = [0u8; 7];
            let mut received = Vec::new();
            while received.len() < 26 {
                let n = srv_stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&buf[..n]);
            }
            assert_eq!(received, b"abcdefghijklmnopqrstuvwxyz");

            // Echo back reversed in two writes + flush + clean shutdown.
            let rev: Vec<u8> = received.into_iter().rev().collect();
            srv_stream.write_all(&rev[..10]).await.unwrap();
            srv_stream.write_all(&rev[10..]).await.unwrap();
            srv_stream.flush().await.unwrap();
            srv_stream.shutdown().await.unwrap();
        });

        let url = format!("ws://{addr}/relay");
        let mut cli_stream = connect_relay_ws(
            &url,
            "agent-secret-token",
            Some("stream-tok-1"),
            crate::public_ingress::tls_config_strict(),
        )
        .await
        .expect("connect WS relay");

        cli_stream
            .write_all(b"abcdefghijklmnopqrstuvwxyz")
            .await
            .unwrap();
        cli_stream.flush().await.unwrap();

        // Read with a tiny 5-byte buffer to exercise `read_buf` remainder slicing.
        let mut out = Vec::new();
        let mut small = [0u8; 5];
        loop {
            let n = cli_stream.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&small[..n]);
        }
        assert_eq!(out, b"zyxwvutsrqponmlkjihgfedcba");
        cli_stream.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn handle_accept_falls_back_to_ws_relay_and_splices_local_target() {
        // 1. Local backend TCP echo server on loopback.
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        let local_task = tokio::spawn(async move {
            let (mut sock, _) = local_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"LOCAL:").await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // 2. Mock control-plane WS relay verifying `Authorization: Bearer` header.
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let seen_auth = Arc::new(std::sync::Mutex::new(None::<String>));
        let seen_auth_srv = Arc::clone(&seen_auth);
        let relay_task = tokio::spawn(async move {
            let (tcp, _) = relay_listener.accept().await.unwrap();
            let cb = |req: &tungstenite::handshake::server::Request,
                      resp: tungstenite::handshake::server::Response| {
                if let Some(v) = req.headers().get(AUTHORIZATION) {
                    *seen_auth_srv.lock().unwrap() = v.to_str().ok().map(ToString::to_string);
                }
                Ok(resp)
            };
            let ws = tokio_tungstenite::accept_hdr_async(tcp, cb).await.unwrap();
            let mut io = WsByteStream::new(ws);
            io.write_all(b"ping-from-edge").await.unwrap();
            io.flush().await.unwrap();
            let mut reply = Vec::new();
            io.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"LOCAL:ping-from-edge");
        });

        // 3. Deliberately dead direct-TLS port -> must automatically fall back to WS relay!
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };

        let params = PublicIngressAcceptParams {
            stream_id: "fallback-stream-1".into(),
            route_id: ObjectId::new(),
            target: ServiceTargetWire::Loopback {
                port: local_port,
                bind_ip: None,
            },
            edge_tls_host: Some("127.0.0.1".into()),
            edge_tls_port: dead_port,
            stream_token: "9999999999999.sig".into(),
            fallback_ws_url: format!("ws://{relay_addr}/api/public-ingress/relay/fallback-stream-1"),
            agent_token: "live-agent-jwt-xyz".into(),
        };

        handle_accept(params, TargetAcceptPolicy::default())
            .await
            .expect("fallback WS relay splice should succeed");

        local_task.await.unwrap();
        relay_task.await.unwrap();
        assert_eq!(
            seen_auth.lock().unwrap().as_deref(),
            Some("Bearer live-agent-jwt-xyz")
        );
    }

    #[test]
    fn upgrade_101_validation_enforces_http11_connection_and_protocol() {
        // Valid responses
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: mh-ingress-tunnel\r\n\r\n"
        ).is_ok());
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101\r\nconnection: keep-alive, upgrade\r\nupgrade: MH-Ingress-Tunnel\r\nServer: edge\r\n\r\n"
        ).is_ok());

        // Reject HTTP/1.0 101, non-101, malformed status line
        assert!(verify_upgrade_101_response(
            b"HTTP/1.0 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: mh-ingress-tunnel\r\n\r\n"
        ).is_err());
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 1010 Weird\r\nConnection: Upgrade\r\nUpgrade: mh-ingress-tunnel\r\n\r\n"
        ).is_err());
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: mh-ingress-tunnel\r\n\r\n"
        ).is_err());

        // Reject missing Connection: upgrade
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: mh-ingress-tunnel\r\n\r\n"
        ).is_err());
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive\r\nUpgrade: mh-ingress-tunnel\r\n\r\n"
        ).is_err());

        // Reject missing or mismatched Upgrade header
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n"
        ).is_err());
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        ).is_err());
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: mh-ingress-tunnel\r\nUpgrade: websocket\r\n\r\n"
        ).is_err());
        assert!(verify_upgrade_101_response(
            b"HTTP/1.1 101 Switching Protocols\r\nBrokenHeaderWithoutColon\r\nConnection: Upgrade\r\nUpgrade: mh-ingress-tunnel\r\n\r\n"
        ).is_err());
    }

    fn make_self_signed_tls_pair() -> (tokio_rustls::TlsAcceptor, Arc<rustls::ClientConfig>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut cli_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        (
            tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg)),
            Arc::new(cli_cfg),
        )
    }

    #[tokio::test]
    async fn direct_tls_mismatched_101_upgrade_rejects_and_falls_back_to_ws_relay() {
        let (tls_acceptor, tls_client_cfg) = make_self_signed_tls_pair();

        // 1. Mock TLS edge returning HTTP/1.1 101 with mismatched `Upgrade: websocket`.
        let bad_edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_edge_port = bad_edge_listener.local_addr().unwrap().port();
        let bad_edge_task = tokio::spawn(async move {
            let (tcp, _) = bad_edge_listener.accept().await.unwrap();
            let mut tls = tls_acceptor.accept(tcp).await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = tls.read(&mut req_buf).await.unwrap();
            tls.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
            let _ = tls.flush().await;
        });

        // 2. Local backend echo server.
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        let local_task = tokio::spawn(async move {
            let (mut sock, _) = local_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"OK:").await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // 3. Fallback WS relay server.
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (tcp, _) = relay_listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut io = WsByteStream::new(ws);
            io.write_all(b"via-fallback").await.unwrap();
            io.flush().await.unwrap();
            let mut reply = Vec::new();
            io.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"OK:via-fallback");
        });

        let params = PublicIngressAcceptParams {
            stream_id: "mismatch-101-stream".into(),
            route_id: ObjectId::new(),
            target: ServiceTargetWire::Loopback {
                port: local_port,
                bind_ip: None,
            },
            edge_tls_host: Some("localhost".into()),
            edge_tls_port: bad_edge_port,
            stream_token: "9999999999999.sig".into(),
            fallback_ws_url: format!("ws://{relay_addr}/relay/mismatch-101-stream"),
            agent_token: "tok".into(),
        };

        handle_accept_with_tls(params, TargetAcceptPolicy::default(), tls_client_cfg)
            .await
            .expect("mismatched 101 must be rejected and fall back cleanly to WS relay");

        bad_edge_task.await.unwrap();
        local_task.await.unwrap();
        relay_task.await.unwrap();
    }

    #[tokio::test]
    async fn direct_tls_combined_timeout_budget_enforced_and_falls_back_to_ws_relay() {
        assert_eq!(DIRECT_TLS_TOTAL_TIMEOUT, Duration::from_millis(3500));
        assert_eq!(FALLBACK_WS_TIMEOUT, Duration::from_secs(6));
        assert!(DIRECT_TLS_TOTAL_TIMEOUT + FALLBACK_WS_TIMEOUT <= Duration::from_secs(10));

        let (tls_acceptor, tls_client_cfg) = make_self_signed_tls_pair();

        // Mock TLS edge: delays 2.0s before completing TLS handshake, then stalls forever
        // on the HTTP upgrade read. With per-stage 4s timeouts this would take >=6s; with
        // the single combined 3.5s deadline it must abort around 3.5s and fall back to WS!
        let slow_edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_edge_port = slow_edge_listener.local_addr().unwrap().port();
        let _slow_edge_task = tokio::spawn(async move {
            let (tcp, _) = slow_edge_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            if let Ok(mut tls) = tls_acceptor.accept(tcp).await {
                let mut req_buf = [0u8; 1024];
                let _ = tls.read(&mut req_buf).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        let local_task = tokio::spawn(async move {
            let (mut sock, _) = local_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"FAST:").await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (tcp, _) = relay_listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut io = WsByteStream::new(ws);
            io.write_all(b"timeout-fallback").await.unwrap();
            io.flush().await.unwrap();
            let mut reply = Vec::new();
            io.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"FAST:timeout-fallback");
        });

        let params = PublicIngressAcceptParams {
            stream_id: "combined-timeout-stream".into(),
            route_id: ObjectId::new(),
            target: ServiceTargetWire::Loopback {
                port: local_port,
                bind_ip: None,
            },
            edge_tls_host: Some("localhost".into()),
            edge_tls_port: slow_edge_port,
            stream_token: "9999999999999.sig".into(),
            fallback_ws_url: format!("ws://{relay_addr}/relay/combined-timeout-stream"),
            agent_token: "tok".into(),
        };

        let start = std::time::Instant::now();
        handle_accept_with_tls(params, TargetAcceptPolicy::default(), tls_client_cfg)
            .await
            .expect("combined 3.5s direct-TLS timeout must fall back to WS relay");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(3400) && elapsed < Duration::from_millis(5000),
            "expected combined ~3.5s direct-TLS timeout + fast WS fallback, got {elapsed:?}"
        );

        local_task.await.unwrap();
        relay_task.await.unwrap();
    }
}
