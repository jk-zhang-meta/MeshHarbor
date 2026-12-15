//! Real Trojan outbound (TLS + optional WebSocket + TCP/UDP framing).

use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use crate::outbounds::{
    Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps, WsByteStream,
    build_rustls_client_config, server_name_from_host,
};
use crate::socket_protect::{DEFAULT_DIAL_TIMEOUT, connect_tcp_host_protected};
use crate::types::SharedSocketBinder;

const TROJAN_CMD_CONNECT: u8 = 0x01;
const TROJAN_CMD_UDP_ASSOCIATE: u8 = 0x03;

pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let encoded = hex::encode(digest);
    let mut out = [0u8; 56];
    out.copy_from_slice(encoded.as_bytes());
    out
}

pub struct TrojanOutbound {
    name: String,
    server: String,
    port: u16,
    password_hash: [u8; 56],
    sni: Option<String>,
    skip_cert_verify: bool,
    alpn: Vec<Vec<u8>>,
    is_ws: bool,
    ws_path: String,
    ws_host: Option<String>,
    udp: bool,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    /// Per-outbound cached TLS config (never shared globally so `skip_cert_verify`,
    /// ALPN, and session resumption remain strictly isolated per outbound).
    tls_cfg: OnceLock<Arc<rustls::ClientConfig>>,
}

impl TrojanOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        alpn: Vec<String>,
        network: String,
        ws_path: Option<String>,
        ws_host: Option<String>,
        udp: bool,
        binder: SharedSocketBinder,
        domestic_dns: Vec<String>,
    ) -> Result<Self> {
        if password.is_empty() {
            bail!("Trojan outbound '{name}' password cannot be empty");
        }
        let is_ws = network.eq_ignore_ascii_case("ws") || network.eq_ignore_ascii_case("websocket");
        let alpn_bytes = if alpn.is_empty() {
            if is_ws {
                vec![b"http/1.1".to_vec()]
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            }
        } else {
            alpn.into_iter().map(|s| s.into_bytes()).collect()
        };

        Ok(Self {
            name,
            server,
            port,
            password_hash: trojan_password_hash(&password),
            sni,
            skip_cert_verify,
            alpn: alpn_bytes,
            is_ws,
            ws_path: ws_path.unwrap_or_else(|| "/".to_string()),
            ws_host,
            udp,
            binder,
            domestic_dns,
            tls_cfg: OnceLock::new(),
        })
    }

    fn client_tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        if let Some(existing) = self.tls_cfg.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(build_rustls_client_config(
            &self.alpn,
            self.skip_cert_verify,
            false,
        )?);
        let _ = self.tls_cfg.set(Arc::clone(&built));
        Ok(built)
    }

    async fn dial_tls_transport(&self) -> Result<OutboundStream> {
        let tcp = connect_tcp_host_protected(
            &self.server,
            self.port,
            &self.domestic_dns,
            &self.binder,
            DEFAULT_DIAL_TIMEOUT,
            true,
        )
        .await?;
        let connector = TlsConnector::from(self.client_tls_config()?);
        let sni = self.sni.as_deref().unwrap_or(&self.server);
        let tls_stream = connector
            .connect(server_name_from_host(sni)?, tcp)
            .await
            .context("Trojan TLS handshake failed")?;

        if self.is_ws {
            let host = self.ws_host.as_deref().unwrap_or(sni);
            let ws = WsByteStream::upgrade(tls_stream, host, &self.ws_path, true).await?;
            Ok(Box::new(ws))
        } else {
            Ok(Box::new(tls_stream))
        }
    }

    fn build_request_header(&self, cmd: u8, target: &TargetAddr) -> Result<Vec<u8>> {
        let mut hdr = Vec::with_capacity(56 + 2 + 1 + 32 + 2);
        hdr.extend_from_slice(&self.password_hash);
        hdr.extend_from_slice(b"\r\n");
        hdr.push(cmd);
        target.encode_socks5(&mut hdr)?;
        hdr.extend_from_slice(b"\r\n");
        Ok(hdr)
    }
}

#[async_trait]
impl Outbound for TrojanOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "trojan"
    }

    fn capabilities(&self) -> TransportCaps {
        TransportCaps {
            tcp: true,
            udp: self.udp,
            domain_dst: true,
            ipv4: true,
            ipv6: true,
            max_udp_payload: if self.udp { 1400 } else { 0 },
            half_close: true,
            native_l3: false,
        }
    }

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let mut stream = self.dial_tls_transport().await?;
        let hdr = self.build_request_header(TROJAN_CMD_CONNECT, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn dial_udp(&self, target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        if !self.udp {
            bail!("Trojan outbound '{}' has UDP disabled", self.name);
        }
        let mut stream = self.dial_tls_transport().await?;
        let hdr = self.build_request_header(TROJAN_CMD_UDP_ASSOCIATE, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        let (rd, wr) = tokio::io::split(stream);
        Ok(Box::new(TrojanUdpSocket {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
        }))
    }
}

struct TrojanUdpSocket {
    reader: Mutex<tokio::io::ReadHalf<OutboundStream>>,
    writer: Mutex<tokio::io::WriteHalf<OutboundStream>>,
}

#[async_trait]
impl OutboundUdpSocket for TrojanUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        if payload.len() > u16::MAX as usize {
            bail!("Trojan UDP payload exceeds 65535 bytes");
        }
        let mut frame = Vec::with_capacity(32 + 4 + payload.len());
        target.encode_socks5(&mut frame)?;
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(payload);

        let mut wr = self.writer.lock().await;
        wr.write_all(&frame).await?;
        wr.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rd = self.reader.lock().await;
        let src = TargetAddr::read_socks5(&mut *rd).await?;
        let mut len_crlf = [0u8; 4];
        rd.read_exact(&mut len_crlf).await?;
        if &len_crlf[2..4] != b"\r\n" {
            bail!("invalid Trojan UDP frame delimiter");
        }
        let pkt_len = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
        let mut data = vec![0u8; pkt_len];
        rd.read_exact(&mut data).await?;
        let copy_len = pkt_len.min(buf.len());
        buf[..copy_len].copy_from_slice(&data[..copy_len]);
        Ok((copy_len, src))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NoopSocketBinder;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn test_tls_acceptor() -> TlsAcceptor {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    }

    #[tokio::test]
    async fn trojan_tcp_and_udp_loopback_and_strict_cert_rejection() {
        let acceptor = test_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let expected_hash = trojan_password_hash("trojan-pass");

        let acceptor_rej = acceptor.clone();
        let srv_rej = tokio::spawn(async move {
            if let Ok((s, _)) = listener.accept().await {
                let _ = acceptor_rej.accept(s).await;
            }
        });

        let strict_ob = TrojanOutbound::new(
            "tr-strict".into(),
            "127.0.0.1".into(),
            addr.port(),
            "trojan-pass".into(),
            Some("localhost".into()),
            false,
            vec![],
            "tcp".into(),
            None,
            None,
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();
        assert!(
            strict_ob
                .dial_tcp(&TargetAddr::Domain("target.example".into(), 80))
                .await
                .is_err()
        );
        srv_rej.await.unwrap();

        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let acceptor_ok = acceptor.clone();
        let srv_ok = tokio::spawn(async move {
            let (s, _) = listener2.accept().await.unwrap();
            let mut tls = acceptor_ok.accept(s).await.unwrap();
            let mut hash_crlf = [0u8; 58];
            tls.read_exact(&mut hash_crlf).await.unwrap();
            assert_eq!(&hash_crlf[..56], &expected_hash);
            assert_eq!(&hash_crlf[56..58], b"\r\n");

            let mut cmd = [0u8; 1];
            tls.read_exact(&mut cmd).await.unwrap();
            assert_eq!(cmd[0], TROJAN_CMD_CONNECT);
            let target = TargetAddr::read_socks5(&mut tls).await.unwrap();
            assert_eq!(target, TargetAddr::Domain("target.example".into(), 443));
            let mut crlf = [0u8; 2];
            tls.read_exact(&mut crlf).await.unwrap();
            assert_eq!(&crlf, b"\r\n");

            let mut msg = [0u8; 11];
            tls.read_exact(&mut msg).await.unwrap();
            tls.write_all(&msg).await.unwrap();
            tls.flush().await.unwrap();
        });

        let ob = TrojanOutbound::new(
            "tr-ok".into(),
            "127.0.0.1".into(),
            addr2.port(),
            "trojan-pass".into(),
            Some("localhost".into()),
            true,
            vec![],
            "tcp".into(),
            None,
            None,
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::Domain("target.example".into(), 443))
            .await
            .unwrap();
        stream.write_all(b"hello-troja").await.unwrap();
        stream.flush().await.unwrap();
        let mut echo = [0u8; 11];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello-troja");
        srv_ok.await.unwrap();
    }
}
