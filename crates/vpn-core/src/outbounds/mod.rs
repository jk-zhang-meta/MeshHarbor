//! Pure-Rust outbound transport implementations.
//!
//! Every outbound enforces fail-closed socket binding ([`SocketBinder`]) BEFORE
//! `connect()` / `bind()`, exposes an explicit [`TransportCaps`] capability matrix,
//! and avoids any `webrtc` dependency.

pub mod direct;
pub mod mesh_exit;

#[cfg(any(feature = "client-outbounds", feature = "ingress-servers"))]
pub mod hysteria2;
#[cfg(any(feature = "client-outbounds", feature = "ingress-servers"))]
pub mod shadowsocks;
#[cfg(feature = "client-outbounds")]
pub mod socks_http;
#[cfg(feature = "client-outbounds")]
pub mod trojan;
#[cfg(any(feature = "client-outbounds", feature = "ingress-servers"))]
pub mod vless;
#[cfg(feature = "client-outbounds")]
pub mod wireguard;

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HOST, HeaderValue};
use tokio_tungstenite::{WebSocketStream, client_async};

use crate::subscription::{OutboundConfig, OutboundProtocol};
pub use crate::types::{AsyncStream, OutboundStream, TargetAddr, TransportCaps};
use crate::types::{MemoryProfile, SharedOverlayBridge, SharedSocketBinder};

/// Object-safe outbound UDP relay socket.
#[async_trait]
pub trait OutboundUdpSocket: Send + Sync + 'static {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)>;
}

/// Core outbound transport trait implemented by Direct, MeshExit (`MHVF1` + L3),
/// Shadowsocks (AEAD + SIP022 EIH), Trojan, VLESS/XTLS-REALITY, Hysteria2,
/// WireGuard, SOCKS5, and HTTP CONNECT.
#[async_trait]
pub trait Outbound: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn kind(&self) -> &'static str;

    /// Explicit transport capability matrix honored by routing & smart path selection.
    fn capabilities(&self) -> TransportCaps;

    fn supports_ipv6(&self) -> bool {
        self.capabilities().ipv6
    }

    fn supports_udp(&self) -> bool {
        self.capabilities().udp
    }

    /// Optional L3 overlay exit-node selector if this outbound is a MeshHarbor Exit Node.
    fn mesh_exit_selector(&self) -> Option<&str> {
        None
    }

    /// Optional live RTT hint (e.g. from MeshHarbor netmap exit node candidate).
    fn cached_rtt_ms(&self) -> Option<u32> {
        None
    }

    /// Notify outbound to rebind/reset underlying sockets on network interface change.
    async fn rebind(&self, _low_power: bool) {}

    /// Tear down cached background actors/sessions cleanly on `VpnEngine::stop()` (P0-5).
    async fn shutdown(&self) {}

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream>;

    /// Open a short-lived TCP stream exclusively for latency probing.
    /// Pooled transports (e.g., Hysteria2) override this with an isolated ephemeral
    /// connection closed immediately when the probe stream drops so probes never leave
    /// idle keepalive sessions running.
    async fn dial_tcp_probe(&self, target: &TargetAddr) -> Result<OutboundStream> {
        self.dial_tcp(target).await
    }

    async fn dial_udp(&self, target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>>;
}

/// Construct a concrete `Arc<dyn Outbound>` from a parsed [`OutboundConfig`].
pub fn build_outbound(
    cfg: &OutboundConfig,
    overlay: Option<SharedOverlayBridge>,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    memory_profile: MemoryProfile,
) -> Result<Arc<dyn Outbound>> {
    match &cfg.protocol {
        OutboundProtocol::MeshFlowExit {
            exit_node_id,
            overlay_ip,
            flow_port,
            user_token_hex,
            cred_rev,
            supports_ipv6,
            prefer_flow_mode,
        } => {
            let mut token = [0u8; 32];
            let has_token = if let Some(h) = user_token_hex {
                if let Ok(raw) = hex::decode(h.trim()) {
                    if raw.len() == 32 {
                        token.copy_from_slice(&raw);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            let flow_addr = overlay_ip
                .as_deref()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .map(|ip| std::net::SocketAddr::new(ip, *flow_port));
            let flow_cfg = flow_addr.map(|addr| mesh_exit::MeshFlowDialConfig {
                mode: mesh_exit::MeshFlowRouteMode::DirectExit { exit_addr: addr },
                user_token: if has_token { Some(token) } else { None },
                cred_rev: *cred_rev,
                supports_ipv6: *supports_ipv6,
                prefer_flow_mode: *prefer_flow_mode,
            });
            let ov = overlay.unwrap_or_else(|| Arc::new(mesh_exit::NullOverlayBridge));
            Ok(Arc::new(mesh_exit::MeshExitOutbound::with_flow_config(
                cfg.name.clone(),
                Some(exit_node_id.clone()),
                ov,
                binder,
                domestic_dns,
                flow_cfg,
            )))
        }
        #[cfg(feature = "client-outbounds")]
        OutboundProtocol::Shadowsocks {
            server,
            port,
            cipher,
            password,
            udp,
        } => Ok(Arc::new(shadowsocks::ShadowsocksOutbound::new(
            cfg.name.clone(),
            server.clone(),
            *port,
            cipher,
            password.clone(),
            *udp,
            binder,
            domestic_dns,
        )?)),
        #[cfg(feature = "client-outbounds")]
        OutboundProtocol::Trojan {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            alpn,
            network,
            ws_path,
            ws_host,
            udp,
        } => Ok(Arc::new(trojan::TrojanOutbound::new(
            cfg.name.clone(),
            server.clone(),
            *port,
            password.clone(),
            sni.clone(),
            *skip_cert_verify,
            alpn.clone(),
            network.clone(),
            ws_path.clone(),
            ws_host.clone(),
            *udp,
            binder,
            domestic_dns,
        )?)),
        #[cfg(feature = "client-outbounds")]
        OutboundProtocol::Vless {
            server,
            port,
            uuid,
            flow,
            tls,
            sni,
            skip_cert_verify,
            alpn,
            network,
            ws_path,
            ws_host,
            reality,
            udp,
        } => Ok(Arc::new(vless::VlessOutbound::new(
            cfg.name.clone(),
            server.clone(),
            *port,
            uuid,
            flow.clone(),
            *tls,
            sni.clone(),
            *skip_cert_verify,
            alpn.clone(),
            network.clone(),
            ws_path.clone(),
            ws_host.clone(),
            reality.clone(),
            *udp,
            binder,
            domestic_dns,
        )?)),
        #[cfg(feature = "client-outbounds")]
        OutboundProtocol::Hysteria2 {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            obfs,
            obfs_password,
            up_mbps,
            down_mbps,
            alpn,
        } => Ok(Arc::new(hysteria2::Hysteria2Outbound::new(
            cfg.name.clone(),
            server.clone(),
            *port,
            password.clone(),
            sni.clone(),
            *skip_cert_verify,
            obfs.clone(),
            obfs_password.clone(),
            *up_mbps,
            *down_mbps,
            alpn.clone(),
            binder,
            domestic_dns,
        )?)),
        #[cfg(feature = "client-outbounds")]
        OutboundProtocol::Wireguard {
            server,
            port,
            private_key,
            peer_public_key,
            preshared_key,
            local_ip,
            local_ipv6,
            mtu,
            reserved,
            keepalive_secs,
        } => Ok(Arc::new(wireguard::WireguardOutbound::new(
            cfg.name.clone(),
            server.clone(),
            *port,
            private_key,
            peer_public_key,
            preshared_key.as_deref(),
            local_ip,
            local_ipv6.as_deref(),
            *mtu,
            *reserved,
            *keepalive_secs,
            memory_profile,
            binder,
            domestic_dns,
        )?)),
        #[cfg(feature = "client-outbounds")]
        OutboundProtocol::Socks5 {
            server,
            port,
            username,
            password,
            tls,
            sni,
            skip_cert_verify,
            udp,
        } => Ok(Arc::new(socks_http::Socks5Outbound::new(
            cfg.name.clone(),
            server.clone(),
            *port,
            username.clone(),
            password.clone(),
            *tls,
            sni.clone(),
            *skip_cert_verify,
            *udp,
            binder,
            domestic_dns,
        ))),
        #[cfg(feature = "client-outbounds")]
        OutboundProtocol::Http {
            server,
            port,
            username,
            password,
            tls,
            sni,
            skip_cert_verify,
        } => Ok(Arc::new(socks_http::HttpConnectOutbound::new(
            cfg.name.clone(),
            server.clone(),
            *port,
            username.clone(),
            password.clone(),
            *tls,
            sni.clone(),
            *skip_cert_verify,
            binder,
            domestic_dns,
        ))),
        #[cfg(not(feature = "client-outbounds"))]
        _ => {
            let _ = (binder, domestic_dns, memory_profile);
            anyhow::bail!(
                "outbound '{}' requires the `client-outbounds` cargo feature",
                cfg.name
            )
        }
    }
}

pub fn build_mesh_exit_outbound(
    name: String,
    node_id: Option<String>,
    overlay: SharedOverlayBridge,
    binder: SharedSocketBinder,
    remote_dns: Vec<String>,
) -> Arc<dyn Outbound> {
    Arc::new(mesh_exit::MeshExitOutbound::new(
        name, node_id, overlay, binder, remote_dns,
    ))
}

// ────────────────────── Shared TLS & WebSocket Helpers ──────────────────────

#[derive(Debug)]
struct InsecureSkipVerify {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for InsecureSkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn shared_webpki_root_store() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(root_store)
    }))
}

pub fn build_rustls_client_config(
    alpn: &[Vec<u8>],
    skip_cert_verify: bool,
    tls13_only: bool,
) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = if tls13_only {
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("configure TLS 1.3 only")?
    } else {
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .context("configure safe default TLS versions")?
    };

    let mut cfg = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerify { provider }))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(shared_webpki_root_store())
            .with_no_client_auth()
    };

    // Explicitly forbid 0-RTT early data to prevent replay across outbounds.
    cfg.enable_early_data = false;
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.to_vec();
    }
    Ok(cfg)
}

pub fn server_name_from_host(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host.trim().to_string())
        .map_err(|_| anyhow!("invalid TLS SNI / server name '{host}'"))
}

/// Stream wrapper that yields any already-buffered prefix bytes before delegating
/// reads to the inner `AsyncRead + AsyncWrite` stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let rem = &self.prefix[self.offset..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.offset += n;
            if self.offset >= self.prefix.len() {
                self.prefix.clear();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Adapter exposing a `WebSocketStream<S>` as a raw `AsyncRead + AsyncWrite` byte stream.
pub struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    read_buf: VecDeque<u8>,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsByteStream<S> {
    pub async fn upgrade(
        stream: S,
        host_header: &str,
        path: &str,
        is_tls: bool,
    ) -> Result<Self> {
        let scheme = if is_tls { "wss" } else { "ws" };
        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let uri = format!("{scheme}://{host_header}{clean_path}");
        let mut req = uri
            .into_client_request()
            .context("build WebSocket upgrade request")?;
        req.headers_mut().insert(
            HOST,
            HeaderValue::from_str(host_header).context("invalid WebSocket Host header")?,
        );
        let (ws, _resp) = client_async(req, stream)
            .await
            .context("WebSocket upgrade handshake failed")?;
        Ok(Self {
            ws,
            read_buf: VecDeque::new(),
            eof: false,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = copy_vecdeque_to_readbuf(&mut self.read_buf, buf);
            if n > 0 {
                return Poll::Ready(Ok(()));
            }
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match self.ws.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if data.is_empty() {
                        continue;
                    }
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        self.read_buf.extend(&data[n..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    let data = text.as_bytes();
                    if data.is_empty() {
                        continue;
                    }
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        self.read_buf.extend(&data[n..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
                    continue;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.ws.poll_ready_unpin(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(Ok(())) => {}
        }
        let chunk_len = buf.len().min(32 * 1024);
        let msg = Message::Binary(bytes::Bytes::copy_from_slice(&buf[..chunk_len]));
        if let Err(e) = self.ws.start_send_unpin(msg) {
            return Poll::Ready(Err(io::Error::other(e)));
        }
        let _ = self.ws.poll_flush_unpin(cx);
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.ws.poll_flush_unpin(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.ws.poll_close_unpin(cx).map_err(io::Error::other)
    }
}

/// Efficient slice-based copy from a `VecDeque<u8>` into a `tokio::io::ReadBuf`
/// (replaces per-byte `pop_front` loops on the hot stream path).
pub(crate) fn copy_vecdeque_to_readbuf(src: &mut VecDeque<u8>, dst: &mut ReadBuf<'_>) -> usize {
    let want = src.len().min(dst.remaining());
    if want == 0 {
        return 0;
    }
    let (a, b) = src.as_slices();
    let from_a = want.min(a.len());
    dst.put_slice(&a[..from_a]);
    let rem = want - from_a;
    if rem > 0 {
        dst.put_slice(&b[..rem]);
    }
    src.drain(..want);
    want
}
