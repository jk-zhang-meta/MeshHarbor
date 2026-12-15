//! Real SOCKS5 (RFC 1928 + RFC 1929 username/password + UDP ASSOCIATE) and
//! HTTP CONNECT (with optional Basic auth & TLS) outbounds.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio_rustls::TlsConnector;

use crate::outbounds::{
    Outbound, OutboundStream, OutboundUdpSocket, PrefixedStream, TargetAddr, TransportCaps,
    build_rustls_client_config, server_name_from_host,
};
use crate::socket_protect::{
    DEFAULT_DIAL_TIMEOUT, bind_udp_protected, connect_tcp_host_protected, resolve_host_protected,
    unspecified_for,
};
use crate::types::SharedSocketBinder;

pub struct Socks5Outbound {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: bool,
    sni: Option<String>,
    skip_cert_verify: bool,
    udp: bool,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    tls_cfg: OnceLock<Arc<rustls::ClientConfig>>,
}

impl Socks5Outbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        udp: bool,
        binder: SharedSocketBinder,
        domestic_dns: Vec<String>,
    ) -> Self {
        Self {
            name,
            server,
            port,
            username,
            password,
            tls,
            sni,
            skip_cert_verify,
            udp,
            binder,
            domestic_dns,
            tls_cfg: OnceLock::new(),
        }
    }

    fn client_tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        if let Some(existing) = self.tls_cfg.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(build_rustls_client_config(&[], self.skip_cert_verify, false)?);
        let _ = self.tls_cfg.set(Arc::clone(&built));
        Ok(built)
    }

    async fn dial_transport(&self) -> Result<OutboundStream> {
        let tcp = connect_tcp_host_protected(
            &self.server,
            self.port,
            &self.domestic_dns,
            &self.binder,
            DEFAULT_DIAL_TIMEOUT,
            true,
        )
        .await?;
        if self.tls {
            let connector = TlsConnector::from(self.client_tls_config()?);
            let sni = self.sni.as_deref().unwrap_or(&self.server);
            let tls_stream = connector
                .connect(server_name_from_host(sni)?, tcp)
                .await
                .context("SOCKS5 TLS handshake failed")?;
            Ok(Box::new(tls_stream))
        } else {
            Ok(Box::new(tcp))
        }
    }

    async fn handshake(&self, stream: &mut OutboundStream) -> Result<()> {
        let has_auth = self.username.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        stream.flush().await?;

        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            bail!("SOCKS5 server returned invalid version 0x{:02x}", resp[0]);
        }
        match resp[1] {
            0x00 => Ok(()),
            0x02 => {
                let user = self.username.as_deref().unwrap_or("");
                let pass = self.password.as_deref().unwrap_or("");
                if user.len() > 255 || pass.len() > 255 {
                    bail!("SOCKS5 username/password exceeds 255 bytes");
                }
                let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
                auth_req.push(0x01);
                auth_req.push(user.len() as u8);
                auth_req.extend_from_slice(user.as_bytes());
                auth_req.push(pass.len() as u8);
                auth_req.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth_req).await?;
                stream.flush().await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                    bail!("SOCKS5 username/password authentication rejected");
                }
                Ok(())
            }
            0xFF => bail!("SOCKS5 server rejected all authentication methods"),
            m => bail!("SOCKS5 server selected unsupported auth method 0x{m:02x}"),
        }
    }
}

#[async_trait]
impl Outbound for Socks5Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "socks5"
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
        tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, async {
            let mut stream = self.dial_transport().await?;
            self.handshake(&mut stream).await?;

            let mut req = Vec::with_capacity(32);
            req.extend_from_slice(&[0x05, 0x01, 0x00]);
            target.encode_socks5(&mut req)?;
            stream.write_all(&req).await?;
            stream.flush().await?;

            let mut hdr = [0u8; 3];
            stream.read_exact(&mut hdr).await?;
            if hdr[0] != 0x05 {
                bail!("SOCKS5 CONNECT reply invalid version");
            }
            if hdr[1] != 0x00 {
                bail!("SOCKS5 CONNECT failed with reply code 0x{:02x}", hdr[1]);
            }
            let _bound = TargetAddr::read_socks5(&mut stream).await?;
            Ok(stream)
        })
        .await
        .map_err(|_| anyhow!("SOCKS5 TCP dial/handshake timed out"))?
    }

    async fn dial_udp(&self, _target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        if !self.udp {
            bail!("SOCKS5 outbound '{}' has UDP disabled", self.name);
        }
        let (ctrl, relay_addr) = tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, async {
            let mut ctrl = self.dial_transport().await?;
            self.handshake(&mut ctrl).await?;

            let req = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            ctrl.write_all(&req).await?;
            ctrl.flush().await?;

            let mut hdr = [0u8; 3];
            ctrl.read_exact(&mut hdr).await?;
            if hdr[0] != 0x05 || hdr[1] != 0x00 {
                bail!("SOCKS5 UDP ASSOCIATE rejected (reply=0x{:02x})", hdr[1]);
            }
            let bound = TargetAddr::read_socks5(&mut ctrl).await?;
            let mut relay_addr = match bound {
                TargetAddr::Socket(sa) => sa,
                TargetAddr::Domain(h, p) => {
                    let addrs =
                        resolve_host_protected(&h, p, &self.domestic_dns, &self.binder, true)
                            .await?;
                    *addrs
                        .first()
                        .ok_or_else(|| anyhow!("cannot resolve SOCKS5 UDP relay host '{h}'"))?
                }
            };
            if relay_addr.ip().is_unspecified() {
                let server_addrs = resolve_host_protected(
                    &self.server,
                    relay_addr.port(),
                    &self.domestic_dns,
                    &self.binder,
                    true,
                )
                .await?;
                if let Some(&sa) = server_addrs.first() {
                    relay_addr = SocketAddr::new(sa.ip(), relay_addr.port());
                }
            }
            Ok::<(OutboundStream, SocketAddr), anyhow::Error>((ctrl, relay_addr))
        })
        .await
        .map_err(|_| anyhow!("SOCKS5 UDP ASSOCIATE dial/handshake timed out"))??;

        let udp = Arc::new(bind_udp_protected(unspecified_for(relay_addr), &self.binder)?);
        Ok(Box::new(Socks5UdpSocket {
            _ctrl: tokio::sync::Mutex::new(ctrl),
            udp,
            relay_addr,
        }))
    }
}

struct Socks5UdpSocket {
    _ctrl: tokio::sync::Mutex<OutboundStream>,
    udp: Arc<UdpSocket>,
    relay_addr: SocketAddr,
}

#[async_trait]
impl OutboundUdpSocket for Socks5UdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut pkt = Vec::with_capacity(3 + 32 + payload.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
        target.encode_socks5(&mut pkt)?;
        pkt.extend_from_slice(payload);
        self.udp.send_to(&pkt, self.relay_addr).await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = vec![0u8; buf.len() + 280];
        let (n, _) = self.udp.recv_from(&mut raw).await?;
        if n < 4 || raw[2] != 0x00 {
            bail!("invalid or fragmented SOCKS5 UDP datagram");
        }
        let (src, addr_len) = TargetAddr::decode_socks5(&raw[3..n])?;
        let data = &raw[3 + addr_len..n];
        let copy_len = data.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&data[..copy_len]);
        Ok((copy_len, src))
    }
}

pub struct HttpConnectOutbound {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: bool,
    sni: Option<String>,
    skip_cert_verify: bool,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    tls_cfg: OnceLock<Arc<rustls::ClientConfig>>,
}

impl HttpConnectOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        binder: SharedSocketBinder,
        domestic_dns: Vec<String>,
    ) -> Self {
        Self {
            name,
            server,
            port,
            username,
            password,
            tls,
            sni,
            skip_cert_verify,
            binder,
            domestic_dns,
            tls_cfg: OnceLock::new(),
        }
    }

    fn client_tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        if let Some(existing) = self.tls_cfg.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(build_rustls_client_config(&[], self.skip_cert_verify, false)?);
        let _ = self.tls_cfg.set(Arc::clone(&built));
        Ok(built)
    }
}

#[async_trait]
impl Outbound for HttpConnectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "http"
    }

    fn capabilities(&self) -> TransportCaps {
        TransportCaps {
            tcp: true,
            udp: false,
            domain_dst: true,
            ipv4: true,
            ipv6: true,
            max_udp_payload: 0,
            half_close: true,
            native_l3: false,
        }
    }

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, async {
            let tcp = connect_tcp_host_protected(
                &self.server,
                self.port,
                &self.domestic_dns,
                &self.binder,
                DEFAULT_DIAL_TIMEOUT,
                true,
            )
            .await?;

            let mut stream: OutboundStream = if self.tls {
                let connector = TlsConnector::from(self.client_tls_config()?);
                let sni = self.sni.as_deref().unwrap_or(&self.server);
                let tls_stream = connector
                    .connect(server_name_from_host(sni)?, tcp)
                    .await
                    .context("HTTPS proxy TLS handshake failed")?;
                Box::new(tls_stream)
            } else {
                Box::new(tcp)
            };

            let authority = target.host_port_string();
            let mut req = format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
            );
            if let Some(ref user) = self.username {
                let pass = self.password.as_deref().unwrap_or("");
                let cred =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
            }
            req.push_str("\r\n");

            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let mut buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 256];
            let header_end = loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("HTTP proxy closed connection before sending CONNECT response");
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 8192 {
                    bail!("HTTP CONNECT response header exceeded 8 KiB");
                }
            };

            let status_line = std::str::from_utf8(&buf[..header_end])
                .context("non-UTF8 HTTP CONNECT response")?
                .lines()
                .next()
                .unwrap_or("");
            let status_code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if status_code != 200 {
                bail!("HTTP CONNECT rejected: '{status_line}'");
            }

            let leftover = buf[header_end..].to_vec();
            if leftover.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(PrefixedStream::new(leftover, stream)))
            }
        })
        .await
        .map_err(|_| anyhow!("HTTP CONNECT dial/handshake timed out"))?
    }

    async fn dial_udp(&self, _target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        bail!("HTTP CONNECT outbound '{}' does not support UDP", self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NoopSocketBinder;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_auth_connect_loopback_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut m = [0u8; 4];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02, 0x00, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap();
            let mut u = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"alice");
            assert_eq!(p, b"secret");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 3];
            s.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x01, 0x00]);
            let dst = TargetAddr::read_socks5(&mut s).await.unwrap();
            assert_eq!(dst, TargetAddr::Domain("example.com".into(), 443));

            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                .await
                .unwrap();

            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let ob = Socks5Outbound::new(
            "s5".into(),
            "127.0.0.1".into(),
            proxy_addr.port(),
            Some("alice".into()),
            Some("secret".into()),
            false,
            None,
            false,
            true,
            Arc::new(NoopSocketBinder),
            vec![],
        );

        let mut stream = ob
            .dial_tcp(&TargetAddr::Domain("example.com".into(), 443))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut resp = [0u8; 5];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_auth_loopback_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = s.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("CONNECT example.com:80 HTTP/1.1\r\n"));
            assert!(req.contains("Proxy-Authorization: Basic dTpw\r\n"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nPONG")
                .await
                .unwrap();
        });

        let ob = HttpConnectOutbound::new(
            "http".into(),
            "127.0.0.1".into(),
            proxy_addr.port(),
            Some("u".into()),
            Some("p".into()),
            false,
            None,
            false,
            Arc::new(NoopSocketBinder),
            vec![],
        );
        let mut stream = ob
            .dial_tcp(&TargetAddr::Domain("example.com".into(), 80))
            .await
            .unwrap();
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"PONG");
        server.await.unwrap();
    }
}
