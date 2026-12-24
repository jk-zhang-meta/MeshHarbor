//! Real VLESS v0 outbound over TCP, TLS, WebSocket, and **XTLS-REALITY**.
//!
//! Also exposes `pub(crate)` TLS 1.3 REALITY primitives (`Tls13CipherSuite`,
//! `TrafficCipher`, `RealityTlsStream`, `build_reality_temp_cert`, `read_tls_record`)
//! shared with `crate::ingress::reality::VlessRealityServer`.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::outbounds::{
    Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps, WsByteStream,
    build_rustls_client_config, server_name_from_host,
};
use crate::socket_protect::{DEFAULT_DIAL_TIMEOUT, connect_tcp_host_protected};
use crate::subscription::{RealityConfig, decode_b64_flexible};
use crate::types::SharedSocketBinder;

pub(crate) const VLESS_VERSION: u8 = 0x00;
pub(crate) const VLESS_CMD_TCP: u8 = 0x01;
pub(crate) const VLESS_CMD_UDP: u8 = 0x02;
const VLESS_ATYP_IPV4: u8 = 0x01;
const VLESS_ATYP_DOMAIN: u8 = 0x02;
const VLESS_ATYP_IPV6: u8 = 0x03;

pub(crate) const TLS_CS_AES_128_GCM_SHA256: u16 = 0x1301;
pub(crate) const TLS_CS_AES_256_GCM_SHA384: u16 = 0x1302;
pub(crate) const TLS_CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// Validated XTLS-REALITY client parameters (fail-closed at parse/build time).
#[derive(Debug, Clone)]
pub struct ValidatedRealityParams {
    pub server_public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: String,
}

impl ValidatedRealityParams {
    pub fn validate(cfg: &RealityConfig) -> Result<Self> {
        let sni = cfg.server_name.trim();
        if sni.is_empty() || sni.len() > 253 || sni.parse::<IpAddr>().is_ok() {
            bail!("REALITY requires a valid non-empty domain server_name (SNI)");
        }

        let pk_bytes = decode_b64_flexible(cfg.public_key.trim())
            .context("REALITY public_key must be valid base64/base64url")?;
        if pk_bytes.len() != 32 {
            bail!(
                "REALITY public_key must decode to exactly 32 bytes (got {})",
                pk_bytes.len()
            );
        }
        if pk_bytes.iter().all(|&b| b == 0) {
            bail!("REALITY public_key cannot be all zeros");
        }
        let mut server_public_key = [0u8; 32];
        server_public_key.copy_from_slice(&pk_bytes);

        let sid_hex = cfg.short_id.trim();
        if sid_hex.len() > 16 || sid_hex.len() % 2 != 0 {
            bail!(
                "REALITY short_id must be even-length hex <= 16 chars (got len {})",
                sid_hex.len()
            );
        }
        let sid_raw = hex::decode(sid_hex).context("REALITY short_id must be valid hex")?;
        let mut short_id = [0u8; 8];
        short_id[..sid_raw.len()].copy_from_slice(&sid_raw);

        Ok(Self {
            server_public_key,
            short_id,
            server_name: sni.to_string(),
        })
    }
}

pub fn encode_vless_request_header(
    uuid: &[u8; 16],
    flow: Option<&str>,
    cmd: u8,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    let mut addons = Vec::new();
    if let Some(f) = flow.filter(|s| !s.is_empty()) {
        let fb = f.as_bytes();
        if fb.len() <= 127 {
            addons.push(0x0A);
            addons.push(fb.len() as u8);
            addons.extend_from_slice(fb);
        }
    }
    if addons.len() > 255 {
        bail!("VLESS addons exceed 255 bytes");
    }

    let mut out = Vec::with_capacity(32 + addons.len());
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid);
    out.push(addons.len() as u8);
    out.extend_from_slice(&addons);
    out.push(cmd);
    out.extend_from_slice(&target.port().to_be_bytes());

    match target {
        TargetAddr::Socket(SocketAddr::V4(v4)) => {
            out.push(VLESS_ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
        }
        TargetAddr::Domain(host, _) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                bail!("invalid VLESS domain length {}", hb.len());
            }
            out.push(VLESS_ATYP_DOMAIN);
            out.push(hb.len() as u8);
            out.extend_from_slice(hb);
        }
        TargetAddr::Socket(SocketAddr::V6(v6)) => {
            out.push(VLESS_ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    Ok(out)
}

pub fn decode_vless_request_header(buf: &[u8]) -> Result<([u8; 16], u8, TargetAddr, usize)> {
    if buf.len() < 1 + 16 + 1 + 1 + 2 + 1 {
        bail!("truncated VLESS request header");
    }
    if buf[0] != VLESS_VERSION {
        bail!("unsupported VLESS version 0x{:02x}", buf[0]);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[1..17]);
    let addons_len = buf[17] as usize;
    let mut pos = 18 + addons_len;
    if pos + 4 > buf.len() {
        bail!("truncated VLESS addons/command");
    }
    let cmd = buf[pos];
    let port = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
    let atyp = buf[pos + 3];
    pos += 4;

    let target = match atyp {
        VLESS_ATYP_IPV4 => {
            if pos + 4 > buf.len() {
                bail!("truncated VLESS IPv4");
            }
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            pos += 4;
            TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port))
        }
        VLESS_ATYP_DOMAIN => {
            if pos >= buf.len() {
                bail!("truncated VLESS domain len");
            }
            let dlen = buf[pos] as usize;
            pos += 1;
            if pos + dlen > buf.len() {
                bail!("truncated VLESS domain");
            }
            let host = std::str::from_utf8(&buf[pos..pos + dlen])
                .map_err(|_| anyhow!("invalid UTF-8 VLESS domain"))?
                .to_string();
            pos += dlen;
            TargetAddr::Domain(host, port)
        }
        VLESS_ATYP_IPV6 => {
            if pos + 16 > buf.len() {
                bail!("truncated VLESS IPv6");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            TargetAddr::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        other => bail!("unknown VLESS ATYP 0x{other:02x}"),
    };

    Ok((uuid, cmd, target, pos))
}

/// Async reader for a VLESS v0 request header directly from an encrypted stream.
#[cfg(feature = "ingress-servers")]
pub(crate) async fn read_vless_request_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<([u8; 16], u8, TargetAddr)> {
    let mut head = [0u8; 18];
    reader.read_exact(&mut head).await?;
    if head[0] != VLESS_VERSION {
        bail!("unsupported VLESS version 0x{:02x}", head[0]);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&head[1..17]);
    let addons_len = head[17] as usize;
    if addons_len > 0 {
        let mut skip = vec![0u8; addons_len];
        reader.read_exact(&mut skip).await?;
    }
    let mut cpa = [0u8; 4];
    reader.read_exact(&mut cpa).await?;
    let cmd = cpa[0];
    let port = u16::from_be_bytes([cpa[1], cpa[2]]);
    let atyp = cpa[3];
    let target = match atyp {
        VLESS_ATYP_IPV4 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await?;
            TargetAddr::Socket(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                port,
            ))
        }
        VLESS_ATYP_DOMAIN => {
            let mut lb = [0u8; 1];
            reader.read_exact(&mut lb).await?;
            let mut db = vec![0u8; lb[0] as usize];
            reader.read_exact(&mut db).await?;
            let host = String::from_utf8(db).map_err(|_| anyhow!("invalid UTF-8 VLESS domain"))?;
            TargetAddr::Domain(host, port)
        }
        VLESS_ATYP_IPV6 => {
            let mut b = [0u8; 16];
            reader.read_exact(&mut b).await?;
            TargetAddr::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(b)), port))
        }
        other => bail!("unknown VLESS ATYP 0x{other:02x}"),
    };
    Ok((uuid, cmd, target))
}

pub struct VlessOutbound {
    name: String,
    server: String,
    port: u16,
    uuid: [u8; 16],
    flow: Option<String>,
    tls: bool,
    sni: Option<String>,
    skip_cert_verify: bool,
    alpn: Vec<Vec<u8>>,
    is_ws: bool,
    ws_path: String,
    ws_host: Option<String>,
    reality: Option<ValidatedRealityParams>,
    udp: bool,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    /// Per-outbound cached TLS config for standard non-Reality TLS (strictly isolated per outbound).
    tls_cfg: OnceLock<Arc<rustls::ClientConfig>>,
}

impl VlessOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        uuid_str: &str,
        flow: Option<String>,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        alpn: Vec<String>,
        network: String,
        ws_path: Option<String>,
        ws_host: Option<String>,
        reality: Option<RealityConfig>,
        udp: bool,
        binder: SharedSocketBinder,
        domestic_dns: Vec<String>,
    ) -> Result<Self> {
        let parsed_uuid = Uuid::parse_str(uuid_str.trim())
            .with_context(|| format!("invalid VLESS UUID '{uuid_str}' in outbound '{name}'"))?;
        let validated_reality = reality
            .as_ref()
            .map(ValidatedRealityParams::validate)
            .transpose()?;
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
            uuid: *parsed_uuid.as_bytes(),
            flow,
            tls: tls || validated_reality.is_some(),
            sni,
            skip_cert_verify,
            alpn: alpn_bytes,
            is_ws,
            ws_path: ws_path.unwrap_or_else(|| "/".to_string()),
            ws_host,
            reality: validated_reality,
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

        let stream: OutboundStream = if let Some(ref reality) = self.reality {
            let reality_stream = reality_tls13_handshake(tcp, reality).await?;
            Box::new(reality_stream)
        } else if self.tls {
            let connector = TlsConnector::from(self.client_tls_config()?);
            let sni = self.sni.as_deref().unwrap_or(&self.server);
            let tls_stream = connector
                .connect(server_name_from_host(sni)?, tcp)
                .await
                .context("VLESS TLS handshake failed")?;
            Box::new(tls_stream)
        } else {
            Box::new(tcp)
        };

        if self.is_ws {
            let sni = self.sni.as_deref().unwrap_or(&self.server);
            let host = self.ws_host.as_deref().unwrap_or(sni);
            let ws = WsByteStream::upgrade(stream, host, &self.ws_path, self.tls).await?;
            Ok(Box::new(ws))
        } else {
            Ok(stream)
        }
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        if self.reality.is_some() {
            "vless-reality"
        } else {
            "vless"
        }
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
        let mut stream = self.dial_transport().await?;
        let hdr =
            encode_vless_request_header(&self.uuid, self.flow.as_deref(), VLESS_CMD_TCP, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(Box::new(VlessRespStripStream::new(stream)))
    }

    async fn dial_udp(&self, target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        if !self.udp {
            bail!("VLESS outbound '{}' has UDP disabled", self.name);
        }
        let mut stream = self.dial_transport().await?;
        let hdr = encode_vless_request_header(&self.uuid, None, VLESS_CMD_UDP, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        let wrapped: OutboundStream = Box::new(VlessRespStripStream::new(stream));
        let (rd, wr) = tokio::io::split(wrapped);
        Ok(Box::new(VlessUdpSocket {
            target: target.clone(),
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
        }))
    }
}

struct VlessRespStripStream<S> {
    inner: S,
    resp_stripped: bool,
    hdr_buf: [u8; 2],
    hdr_pos: usize,
    skip_addons: usize,
}

impl<S> VlessRespStripStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            resp_stripped: false,
            hdr_buf: [0u8; 2],
            hdr_pos: 0,
            skip_addons: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessRespStripStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.resp_stripped {
            if this.hdr_pos < 2 {
                let mut rb = ReadBuf::new(&mut this.hdr_buf[this.hdr_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        this.hdr_pos += n;
                        if this.hdr_pos == 2 {
                            if this.hdr_buf[0] != VLESS_VERSION {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "invalid VLESS response version 0x{:02x}",
                                        this.hdr_buf[0]
                                    ),
                                )));
                            }
                            this.skip_addons = this.hdr_buf[1] as usize;
                            if this.skip_addons == 0 {
                                this.resp_stripped = true;
                            }
                        }
                    }
                }
            } else if this.skip_addons > 0 {
                let mut discard = [0u8; 256];
                let want = this.skip_addons.min(discard.len());
                let mut rb = ReadBuf::new(&mut discard[..want]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF while reading VLESS response addons",
                            )));
                        }
                        this.skip_addons -= n;
                        if this.skip_addons == 0 {
                            this.resp_stripped = true;
                        }
                    }
                }
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessRespStripStream<S> {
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

struct VlessUdpSocket {
    target: TargetAddr,
    reader: Mutex<tokio::io::ReadHalf<OutboundStream>>,
    writer: Mutex<tokio::io::WriteHalf<OutboundStream>>,
}

#[async_trait]
impl OutboundUdpSocket for VlessUdpSocket {
    async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> Result<usize> {
        if payload.len() > u16::MAX as usize {
            bail!("VLESS UDP datagram exceeds 65535 bytes");
        }
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        let mut wr = self.writer.lock().await;
        wr.write_all(&frame).await?;
        wr.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rd = self.reader.lock().await;
        let mut len_be = [0u8; 2];
        rd.read_exact(&mut len_be).await?;
        let plen = u16::from_be_bytes(len_be) as usize;
        let mut data = vec![0u8; plen];
        rd.read_exact(&mut data).await?;
        let n = plen.min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, self.target.clone()))
    }
}

// ─────────────────────────── XTLS-REALITY TLS 1.3 ───────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tls13CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13CipherSuite {
    pub(crate) fn from_u16(v: u16) -> Result<Self> {
        match v {
            TLS_CS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            TLS_CS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            TLS_CS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
        }
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub(crate) fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => Sha256::digest(data).to_vec(),
            Self::Aes256GcmSha384 => Sha384::digest(data).to_vec(),
        }
    }

    pub(crate) fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
                prk.to_vec()
            }
            Self::Aes256GcmSha384 => {
                let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
                prk.to_vec()
            }
        }
    }

    pub(crate) fn hkdf_expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>> {
        let mut hkdf_label = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
        hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
        hkdf_label.push((6 + label.len()) as u8);
        hkdf_label.extend_from_slice(b"tls13 ");
        hkdf_label.extend_from_slice(label);
        hkdf_label.push(context.len() as u8);
        hkdf_label.extend_from_slice(context);

        let mut okm = vec![0u8; out_len];
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let hk = Hkdf::<Sha256>::from_prk(secret)
                    .map_err(|_| anyhow!("invalid SHA-256 PRK length"))?;
                hk.expand(&hkdf_label, &mut okm)
                    .map_err(|_| anyhow!("TLS 1.3 HKDF-SHA256 expand failed"))?;
            }
            Self::Aes256GcmSha384 => {
                let hk = Hkdf::<Sha384>::from_prk(secret)
                    .map_err(|_| anyhow!("invalid SHA-384 PRK length"))?;
                hk.expand(&hkdf_label, &mut okm)
                    .map_err(|_| anyhow!("TLS 1.3 HKDF-SHA384 expand failed"))?;
            }
        }
        Ok(okm)
    }

    pub(crate) fn derive_secret(
        self,
        secret: &[u8],
        label: &[u8],
        transcript_hash: &[u8],
    ) -> Result<Vec<u8>> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.hash_len())
    }

    pub(crate) fn hmac_verify_data(self, key: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                    .map_err(|_| anyhow!("HMAC-SHA256 key error"))?;
                mac.update(transcript_hash);
                Ok(mac.finalize().into_bytes().to_vec())
            }
            Self::Aes256GcmSha384 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
                    .map_err(|_| anyhow!("HMAC-SHA384 key error"))?;
                mac.update(transcript_hash);
                Ok(mac.finalize().into_bytes().to_vec())
            }
        }
    }
}

enum ExpandedTls13Aead {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

pub(crate) struct TrafficCipher {
    aead: ExpandedTls13Aead,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    pub(crate) fn from_traffic_secret(suite: Tls13CipherSuite, secret: &[u8]) -> Result<Self> {
        let key = suite.hkdf_expand_label(secret, b"key", &[], suite.key_len())?;
        let iv_vec = suite.hkdf_expand_label(secret, b"iv", &[], 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        let aead = match suite {
            Tls13CipherSuite::Aes128GcmSha256 => ExpandedTls13Aead::Aes128Gcm(Box::new(
                Aes128Gcm::new_from_slice(&key)
                    .map_err(|_| anyhow!("invalid TLS 1.3 AES-128-GCM key"))?,
            )),
            Tls13CipherSuite::Aes256GcmSha384 => ExpandedTls13Aead::Aes256Gcm(Box::new(
                Aes256Gcm::new_from_slice(&key)
                    .map_err(|_| anyhow!("invalid TLS 1.3 AES-256-GCM key"))?,
            )),
            Tls13CipherSuite::ChaCha20Poly1305Sha256 => {
                ExpandedTls13Aead::ChaCha20Poly1305(Box::new(
                    ChaCha20Poly1305::new_from_slice(&key)
                        .map_err(|_| anyhow!("invalid TLS 1.3 ChaCha20-Poly1305 key"))?,
                ))
            }
        };
        Ok(Self { aead, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        nonce
    }

    /// Encrypt one TLS 1.3 record directly into `out` in-place using the pre-expanded AEAD
    /// cipher (zero intermediate `inner` or `ct` Vec allocations!).
    pub(crate) fn encrypt_record_into(
        &mut self,
        content_type: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let ct_len = plaintext.len() + 1 + 16;
        let aad = [
            0x17u8,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xFF) as u8,
            (ct_len & 0xFF) as u8,
        ];
        out.clear();
        out.reserve(5 + ct_len);
        out.extend_from_slice(&aad);
        let payload_start = out.len();
        out.extend_from_slice(plaintext);
        out.push(content_type);

        let nonce = self.next_nonce();
        let mut tag_bytes = [0u8; 16];
        match &self.aead {
            ExpandedTls13Aead::Aes128Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(
                        Nonce::from_slice(&nonce),
                        &aad,
                        &mut out[payload_start..],
                    )
                    .map_err(|_| anyhow!("TLS 1.3 AES-128-GCM encrypt failed"))?;
                tag_bytes.copy_from_slice(tag.as_slice());
            }
            ExpandedTls13Aead::Aes256Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(
                        Nonce::from_slice(&nonce),
                        &aad,
                        &mut out[payload_start..],
                    )
                    .map_err(|_| anyhow!("TLS 1.3 AES-256-GCM encrypt failed"))?;
                tag_bytes.copy_from_slice(tag.as_slice());
            }
            ExpandedTls13Aead::ChaCha20Poly1305(c) => {
                let tag = c
                    .encrypt_in_place_detached(
                        chacha20poly1305::Nonce::from_slice(&nonce),
                        &aad,
                        &mut out[payload_start..],
                    )
                    .map_err(|_| anyhow!("TLS 1.3 ChaCha20-Poly1305 encrypt failed"))?;
                tag_bytes.copy_from_slice(tag.as_slice());
            }
        }
        out.extend_from_slice(&tag_bytes);
        Ok(())
    }

    pub(crate) fn encrypt_record(&mut self, content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut rec = Vec::with_capacity(5 + plaintext.len() + 17);
        self.encrypt_record_into(content_type, plaintext, &mut rec)?;
        Ok(rec)
    }

    /// Decrypt one TLS 1.3 record body in-place using the pre-expanded AEAD cipher,
    /// returning `(inner_content_type, plain_len)` so `buf[..plain_len]` holds the plaintext.
    pub(crate) fn decrypt_record_in_place(
        &mut self,
        header: [u8; 5],
        buf: &mut [u8],
    ) -> Result<(u8, usize)> {
        if buf.len() < 16 {
            bail!("TLS 1.3 record ciphertext shorter than 16-byte AEAD tag");
        }
        let body_len = buf.len() - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&buf[body_len..]);
        let nonce = self.next_nonce();
        match &self.aead {
            ExpandedTls13Aead::Aes128Gcm(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    &header,
                    &mut buf[..body_len],
                    aes_gcm::Tag::from_slice(&tag),
                )
                .map_err(|_| anyhow!("TLS 1.3 AES-128-GCM decrypt failed"))?,
            ExpandedTls13Aead::Aes256Gcm(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    &header,
                    &mut buf[..body_len],
                    aes_gcm::Tag::from_slice(&tag),
                )
                .map_err(|_| anyhow!("TLS 1.3 AES-256-GCM decrypt failed"))?,
            ExpandedTls13Aead::ChaCha20Poly1305(c) => c
                .decrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    &header,
                    &mut buf[..body_len],
                    chacha20poly1305::Tag::from_slice(&tag),
                )
                .map_err(|_| anyhow!("TLS 1.3 ChaCha20-Poly1305 decrypt failed"))?,
        }
        let mut end = body_len;
        while end > 0 && buf[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            bail!("TLS 1.3 record missing inner content type");
        }
        let ct = buf[end - 1];
        Ok((ct, end - 1))
    }

    pub(crate) fn decrypt_record(
        &mut self,
        header: [u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Vec<u8>)> {
        let mut buf = ciphertext.to_vec();
        let (ct, plain_len) = self.decrypt_record_in_place(header, &mut buf)?;
        buf.truncate(plain_len);
        Ok((ct, buf))
    }
}

pub fn derive_reality_auth_key(
    shared_secret: &[u8; 32],
    client_random_prefix: &[u8],
) -> Result<[u8; 32]> {
    if shared_secret.iter().all(|&b| b == 0) {
        bail!("REALITY X25519 shared secret is all-zero (low-order point rejected)");
    }
    let hk = Hkdf::<Sha256>::new(Some(client_random_prefix), shared_secret);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| anyhow!("REALITY HKDF-SHA256 expand failed"))?;
    Ok(auth_key)
}

#[cfg(any(test, feature = "ingress-servers"))]
pub(crate) fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let l = body.len();
    if l < 128 {
        out.push(l as u8);
    } else if l < 256 {
        out.push(0x81);
        out.push(l as u8);
    } else {
        out.push(0x82);
        out.push((l >> 8) as u8);
        out.push((l & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    out
}

/// Build a valid RFC 5280 v3 X.509 DER temporary Ed25519 leaf certificate whose
/// signature carries the REALITY proof `HMAC-SHA512(auth_key, ed25519_pubkey)`.
#[cfg(any(test, feature = "ingress-servers"))]
pub(crate) fn build_reality_temp_cert(ed_pubkey: &[u8; 32], hmac_sig: &[u8; 64]) -> Vec<u8> {
    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
    let ed25519_alg_id = der_wrap(0x30, ED25519_OID);

    // version: [0] EXPLICIT INTEGER 2 (X.509 v3)
    let version = der_wrap(0xA0, &der_wrap(0x02, &[0x02]));

    // serialNumber: strictly positive 8-byte minimal DER INTEGER (MSB=0, non-zero first byte)
    let mut serial = [0u8; 8];
    serial.copy_from_slice(&ed_pubkey[..8]);
    serial[0] = (serial[0] & 0x7F).max(0x01);
    let serial_tlv = der_wrap(0x02, &serial);

    // issuer & subject: CN=REALITY (non-empty RFC 5280 RDNSequence)
    let mut cn_attr = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    cn_attr.extend_from_slice(&der_wrap(0x0C, b"REALITY"));
    let name_tlv = der_wrap(0x30, &der_wrap(0x31, &der_wrap(0x30, &cn_attr)));

    // validity: UTCTime 2024-01-01..2049-12-31 UTC (valid RFC 5280 §4.1.2.5.1)
    let mut validity_body = der_wrap(0x17, b"240101000000Z");
    validity_body.extend_from_slice(&der_wrap(0x17, b"491231235959Z"));
    let validity_tlv = der_wrap(0x30, &validity_body);

    // subjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier(Ed25519), BIT STRING(0x00 || pubkey) }
    let mut pk_bits = Vec::with_capacity(33);
    pk_bits.push(0x00);
    pk_bits.extend_from_slice(ed_pubkey);
    let mut spki_body = Vec::with_capacity(ed25519_alg_id.len() + 35);
    spki_body.extend_from_slice(&ed25519_alg_id);
    spki_body.extend_from_slice(&der_wrap(0x03, &pk_bits));
    let spki_tlv = der_wrap(0x30, &spki_body);

    let mut tbs_body = Vec::with_capacity(192);
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial_tlv);
    tbs_body.extend_from_slice(&ed25519_alg_id);
    tbs_body.extend_from_slice(&name_tlv);
    tbs_body.extend_from_slice(&validity_tlv);
    tbs_body.extend_from_slice(&name_tlv);
    tbs_body.extend_from_slice(&spki_tlv);
    let tbs = der_wrap(0x30, &tbs_body);

    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(hmac_sig);
    let sig_tlv = der_wrap(0x03, &sig_bits);

    let mut cert_inner = Vec::with_capacity(tbs.len() + ed25519_alg_id.len() + sig_tlv.len());
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&ed25519_alg_id);
    cert_inner.extend_from_slice(&sig_tlv);
    der_wrap(0x30, &cert_inner)
}

pub fn build_reality_client_hello(
    params: &ValidatedRealityParams,
) -> Result<(Vec<u8>, [u8; 32], X25519StaticSecret)> {
    let mut eph_seed = [0u8; 32];
    rand::rng().fill_bytes(&mut eph_seed);
    let client_eph_secret = X25519StaticSecret::from(eph_seed);
    let client_eph_pub = X25519PublicKey::from(&client_eph_secret);

    let server_pub = X25519PublicKey::from(params.server_public_key);
    let shared = client_eph_secret.diffie_hellman(&server_pub);

    let mut client_random = [0u8; 32];
    rand::rng().fill_bytes(&mut client_random);
    let auth_key = derive_reality_auth_key(shared.as_bytes(), &client_random[..20])?;

    let mut exts = Vec::with_capacity(256);

    // 1. SNI (0x0000)
    let sni_b = params.server_name.as_bytes();
    let sni_list_len = 1 + 2 + sni_b.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_b);

    // 2. supported_groups (0x000A): X25519 (0x001D)
    exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D]);

    // 3. signature_algorithms (0x000D)
    exts.extend_from_slice(&[
        0x00, 0x0D, 0x00, 0x08, 0x00, 0x06, 0x08, 0x07, 0x04, 0x03, 0x08, 0x04,
    ]);

    // 4. supported_versions (0x002B): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 5. key_share (0x0033): X25519 (0x001D, 32B)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20]);
    exts.extend_from_slice(client_eph_pub.as_bytes());

    let mut ch_body = Vec::with_capacity(64 + exts.len());
    ch_body.extend_from_slice(&[0x03, 0x03]);
    ch_body.extend_from_slice(&client_random);
    ch_body.push(32u8);
    let sid_offset_in_hs = 4 + ch_body.len();
    ch_body.extend_from_slice(&[0u8; 32]);
    ch_body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    ch_body.extend_from_slice(&[0x01, 0x00]);
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + ch_body.len());
    hs.push(0x01);
    let len = ch_body.len();
    hs.push(((len >> 16) & 0xFF) as u8);
    hs.push(((len >> 8) & 0xFF) as u8);
    hs.push((len & 0xFF) as u8);
    hs.extend_from_slice(&ch_body);

    let now_u32 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut sid_plain = [0u8; 16];
    sid_plain[0] = 1;
    sid_plain[1] = 8;
    sid_plain[2] = 0;
    sid_plain[3] = 0;
    sid_plain[4..8].copy_from_slice(&now_u32.to_be_bytes());
    sid_plain[8..16].copy_from_slice(&params.short_id);

    let aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
    let enc_sid = aead
        .encrypt(
            Nonce::from_slice(&client_random[20..32]),
            Payload {
                msg: &sid_plain,
                aad: &hs,
            },
        )
        .map_err(|_| anyhow!("REALITY SessionID AES-256-GCM encryption failed"))?;
    debug_assert_eq!(enc_sid.len(), 32);

    hs[sid_offset_in_hs..sid_offset_in_hs + 32].copy_from_slice(&enc_sid);
    Ok((hs, auth_key, client_eph_secret))
}

pub fn verify_reality_cert_hmac(cert_der: &[u8], auth_key: &[u8; 32]) -> Result<VerifyingKey> {
    let (cert_body, _) = parse_der_tlv(cert_der, 0x30).context("X.509 outer SEQUENCE")?;
    let (tbs, rest) = parse_der_tlv(cert_body, 0x30).context("X.509 tbsCertificate")?;
    let (_sig_alg, rest2) = parse_der_tlv(rest, 0x30).context("X.509 signatureAlgorithm")?;
    let (sig_bits, _) = parse_der_tlv(rest2, 0x03).context("X.509 signatureValue BIT STRING")?;
    if sig_bits.len() != 65 || sig_bits[0] != 0x00 {
        bail!(
            "REALITY certificate signature is not a 64-byte Ed25519/HMAC signature (len={})",
            sig_bits.len()
        );
    }
    let cert_sig = &sig_bits[1..65];

    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
    let mut cur = tbs;
    if cur.first() == Some(&0xA0) {
        let (_, rest) = parse_der_tlv(cur, 0xA0).context("X.509 tbsCertificate.version")?;
        cur = rest;
    }
    let (_, cur) = parse_der_tlv(cur, 0x02).context("X.509 tbsCertificate.serialNumber")?;
    let (_, cur) = parse_der_tlv(cur, 0x30).context("X.509 tbsCertificate.signature")?;
    let (_, cur) = parse_der_tlv(cur, 0x30).context("X.509 tbsCertificate.issuer")?;
    let (_, cur) = parse_der_tlv(cur, 0x30).context("X.509 tbsCertificate.validity")?;
    let (_, cur) = parse_der_tlv(cur, 0x30).context("X.509 tbsCertificate.subject")?;
    let (spki, _) =
        parse_der_tlv(cur, 0x30).context("X.509 tbsCertificate.subjectPublicKeyInfo")?;
    let (spki_alg, after_alg) =
        parse_der_tlv(spki, 0x30).context("X.509 SubjectPublicKeyInfo.algorithm")?;
    if spki_alg != ED25519_OID {
        bail!(
            "REALITY server cert SubjectPublicKeyInfo is not Ed25519 (fallback/MITM rejected)"
        );
    }
    let (pk_bits, _) =
        parse_der_tlv(after_alg, 0x03).context("Ed25519 SubjectPublicKey BIT STRING")?;
    if pk_bits.len() != 33 || pk_bits[0] != 0x00 {
        bail!("invalid Ed25519 public key length in REALITY cert");
    }
    let pubkey_bytes: [u8; 32] = pk_bits[1..33].try_into().unwrap();

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key)
        .map_err(|_| anyhow!("HMAC-SHA512 init failed"))?;
    mac.update(&pubkey_bytes);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(cert_sig)) {
        bail!(
            "REALITY server certificate HMAC-SHA512 verification failed (MITM or non-REALITY fallback rejected)"
        );
    }

    VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|e| anyhow!("invalid Ed25519 verifying key: {e}"))
}

fn parse_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        bail!(
            "DER tag mismatch: expected 0x{expected_tag:02x}, got {:?}",
            input.first()
        );
    }
    let first_len = input[1];
    let (len, hdr_len) = if (first_len & 0x80) == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            bail!("invalid DER length encoding");
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    if hdr_len + len > input.len() {
        bail!("DER length exceeds buffer");
    }
    Ok((&input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
}

pub(crate) async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        bail!("TLS record exceeds maximum length ({len})");
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((hdr, payload))
}

fn parse_server_hello(hs: &[u8]) -> Result<(Tls13CipherSuite, [u8; 32])> {
    if hs.len() < 4 + 34 || hs[0] != 0x02 {
        bail!("expected TLS ServerHello (0x02)");
    }
    let mut pos = 4 + 2 + 32;
    if pos >= hs.len() {
        bail!("truncated ServerHello");
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 3 > hs.len() {
        bail!("truncated ServerHello cipher suite");
    }
    let cs = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    let suite = Tls13CipherSuite::from_u16(cs)?;
    pos += 3;
    if pos + 2 > hs.len() {
        bail!("ServerHello missing extensions");
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());

    let mut saw_tls13 = false;
    let mut server_x25519: Option<[u8; 32]> = None;

    while pos + 4 <= ext_end {
        let et = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let el = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + el > ext_end {
            bail!("truncated ServerHello extension");
        }
        let data = &hs[pos..pos + el];
        if et == 0x002B && data == [0x03, 0x04] {
            saw_tls13 = true;
        } else if et == 0x0033 && data.len() == 36 && data[0..4] == [0x00, 0x1D, 0x00, 0x20] {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&data[4..36]);
            server_x25519 = Some(pk);
        }
        pos += el;
    }

    if !saw_tls13 {
        bail!("REALITY server did not negotiate TLS 1.3");
    }
    let pk =
        server_x25519.ok_or_else(|| anyhow!("REALITY ServerHello missing X25519 key_share"))?;
    Ok((suite, pk))
}

pub async fn reality_tls13_handshake<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    params: &ValidatedRealityParams,
) -> Result<RealityTlsStream<S>> {
    let (ch_hs, auth_key, client_eph_secret) = build_reality_client_hello(params)?;
    let mut transcript = Vec::with_capacity(4096);
    transcript.extend_from_slice(&ch_hs);

    let mut rec = Vec::with_capacity(5 + ch_hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(ch_hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&ch_hs);
    stream.write_all(&rec).await?;
    stream.flush().await?;

    let (sh_hdr, sh_payload) = read_tls_record(&mut stream).await?;
    if sh_hdr[0] != 0x16 {
        bail!(
            "expected Handshake record for ServerHello (got 0x{:02x})",
            sh_hdr[0]
        );
    }
    let (suite, server_eph_pub) = parse_server_hello(&sh_payload)?;
    transcript.extend_from_slice(&sh_payload);

    let hs_shared = client_eph_secret.diffie_hellman(&X25519PublicKey::from(server_eph_pub));
    if hs_shared.as_bytes().iter().all(|&b| b == 0) {
        bail!("server sent low-order X25519 key_share");
    }
    let zero_key = vec![0u8; suite.hash_len()];
    let empty_hash = suite.hash(&[]);
    let early_secret = suite.hkdf_extract(&zero_key, &zero_key);
    let derived_early = suite.derive_secret(&early_secret, b"derived", &empty_hash)?;
    let hs_secret = suite.hkdf_extract(&derived_early, hs_shared.as_bytes());

    let ch_sh_hash = suite.hash(&transcript);
    let c_hs_secret = suite.derive_secret(&hs_secret, b"c hs traffic", &ch_sh_hash)?;
    let s_hs_secret = suite.derive_secret(&hs_secret, b"s hs traffic", &ch_sh_hash)?;

    let mut c_hs_cipher = TrafficCipher::from_traffic_secret(suite, &c_hs_secret)?;
    let mut s_hs_cipher = TrafficCipher::from_traffic_secret(suite, &s_hs_secret)?;

    let mut hs_buf: Vec<u8> = Vec::new();
    let mut cert_verifying_key: Option<VerifyingKey> = None;
    let mut cert_verify_ok = false;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        let (hdr, payload) = read_tls_record(&mut stream).await?;
        match hdr[0] {
            0x14 => continue,
            0x15 => bail!("TLS alert received during REALITY handshake"),
            0x17 => {
                let (inner_ct, plain) = s_hs_cipher.decrypt_record(hdr, &payload)?;
                if inner_ct == 0x15 {
                    bail!("encrypted TLS alert during REALITY handshake");
                }
                if inner_ct != 0x16 {
                    bail!("unexpected TLS inner content type 0x{inner_ct:02x} during handshake");
                }
                hs_buf.extend_from_slice(&plain);
            }
            other => bail!("unexpected TLS record type 0x{other:02x} during handshake"),
        }

        loop {
            if hs_buf.len() < 4 {
                break;
            }
            let msg_type = hs_buf[0];
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() < 4 + msg_len {
                break;
            }
            let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
            let body = &msg[4..];

            match msg_type {
                0x08 => {
                    transcript.extend_from_slice(&msg);
                }
                0x0B => {
                    if body.is_empty() {
                        bail!("empty Certificate message");
                    }
                    let ctx_len = body[0] as usize;
                    let list_start = 1 + ctx_len;
                    if list_start + 6 > body.len() {
                        bail!("truncated TLS 1.3 Certificate list");
                    }
                    let cert_len = ((body[list_start + 3] as usize) << 16)
                        | ((body[list_start + 4] as usize) << 8)
                        | (body[list_start + 5] as usize);
                    let cert_start = list_start + 6;
                    if cert_start + cert_len > body.len() {
                        bail!("truncated leaf certificate in Certificate message");
                    }
                    let leaf_der = &body[cert_start..cert_start + cert_len];
                    cert_verifying_key = Some(verify_reality_cert_hmac(leaf_der, &auth_key)?);
                    transcript.extend_from_slice(&msg);
                }
                0x0F => {
                    let vk = cert_verifying_key.as_ref().ok_or_else(|| {
                        anyhow!("CertificateVerify arrived before verified REALITY Certificate")
                    })?;
                    if body.len() < 4 {
                        bail!("truncated CertificateVerify");
                    }
                    let scheme = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    if scheme != 0x0807 || sig_len != 64 || body.len() < 4 + sig_len {
                        bail!("REALITY CertificateVerify must use Ed25519 (0x0807, 64B sig)");
                    }
                    let sig = Signature::from_slice(&body[4..4 + 64])
                        .map_err(|e| anyhow!("invalid Ed25519 signature bytes: {e}"))?;
                    let th = suite.hash(&transcript);
                    let mut signed_content = Vec::with_capacity(64 + 34 + th.len());
                    signed_content.extend_from_slice(&[0x20u8; 64]);
                    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    signed_content.extend_from_slice(&th);
                    vk.verify_strict(&signed_content, &sig).map_err(|_| {
                        anyhow!("REALITY CertificateVerify Ed25519 signature verification failed")
                    })?;
                    cert_verify_ok = true;
                    transcript.extend_from_slice(&msg);
                }
                0x14 => {
                    if !cert_verify_ok {
                        bail!(
                            "Server Finished received without verified REALITY CertificateVerify"
                        );
                    }
                    let finished_key =
                        suite.hkdf_expand_label(&s_hs_secret, b"finished", &[], suite.hash_len())?;
                    let th = suite.hash(&transcript);
                    let expected_mac = suite.hmac_verify_data(&finished_key, &th)?;
                    if !bool::from(expected_mac.as_slice().ct_eq(body)) {
                        bail!("TLS 1.3 Server Finished MAC mismatch");
                    }
                    transcript.extend_from_slice(&msg);
                    server_finished_ok = true;
                    break;
                }
                _ => {
                    transcript.extend_from_slice(&msg);
                }
            }
        }
    }

    let sf_hash = suite.hash(&transcript);
    let derived_hs = suite.derive_secret(&hs_secret, b"derived", &empty_hash)?;
    let master_secret = suite.hkdf_extract(&derived_hs, &zero_key);
    let c_ap_secret = suite.derive_secret(&master_secret, b"c ap traffic", &sf_hash)?;
    let s_ap_secret = suite.derive_secret(&master_secret, b"s ap traffic", &sf_hash)?;

    let c_fin_key = suite.hkdf_expand_label(&c_hs_secret, b"finished", &[], suite.hash_len())?;
    let c_fin_mac = suite.hmac_verify_data(&c_fin_key, &sf_hash)?;
    let mut c_fin_msg = Vec::with_capacity(4 + c_fin_mac.len());
    c_fin_msg.push(0x14);
    c_fin_msg.push(0);
    c_fin_msg.push(0);
    c_fin_msg.push(c_fin_mac.len() as u8);
    c_fin_msg.extend_from_slice(&c_fin_mac);

    let enc_c_fin = c_hs_cipher.encrypt_record(0x16, &c_fin_msg)?;
    stream.write_all(&enc_c_fin).await?;
    stream.flush().await?;

    let tx_cipher = TrafficCipher::from_traffic_secret(suite, &c_ap_secret)?;
    let rx_cipher = TrafficCipher::from_traffic_secret(suite, &s_ap_secret)?;

    Ok(RealityTlsStream::new(stream, tx_cipher, rx_cipher))
}

enum RecReadState {
    Header { buf: [u8; 5], pos: usize },
    Body { hdr: [u8; 5], target_len: usize, pos: usize },
}

pub struct RealityTlsStream<S> {
    inner: S,
    tx: TrafficCipher,
    rx: TrafficCipher,
    tx_pending: Vec<u8>,
    tx_pending_pos: usize,
    rx_body_buf: Vec<u8>,
    rx_state: RecReadState,
    rx_plain: VecDeque<u8>,
    eof: bool,
}

impl<S> RealityTlsStream<S> {
    pub(crate) fn new(inner: S, tx: TrafficCipher, rx: TrafficCipher) -> Self {
        Self {
            inner,
            tx,
            rx,
            tx_pending: Vec::new(),
            tx_pending_pos: 0,
            rx_body_buf: Vec::new(),
            rx_state: RecReadState::Header {
                buf: [0u8; 5],
                pos: 0,
            },
            rx_plain: VecDeque::new(),
            eof: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.rx_plain.is_empty() {
                let n = crate::outbounds::copy_vecdeque_to_readbuf(&mut this.rx_plain, out);
                if n > 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match &mut this.rx_state {
                RecReadState::Header { buf, pos } => {
                    while *pos < 5 {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let hdr = *buf;
                    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    if len > 18432 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS 1.3 record too large",
                        )));
                    }
                    this.rx_body_buf.resize(len, 0);
                    this.rx_state = RecReadState::Body {
                        hdr,
                        target_len: len,
                        pos: 0,
                    };
                }
                RecReadState::Body {
                    hdr,
                    target_len,
                    pos,
                } => {
                    let target = *target_len;
                    while *pos < target {
                        let mut rb = ReadBuf::new(&mut this.rx_body_buf[*pos..target]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated TLS 1.3 record body",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let rec_hdr = *hdr;
                    this.rx_state = RecReadState::Header {
                        buf: [0u8; 5],
                        pos: 0,
                    };

                    if rec_hdr[0] == 0x14 {
                        continue;
                    }
                    if rec_hdr[0] != 0x17 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let (inner_ct, plain_len) = this
                        .rx
                        .decrypt_record_in_place(rec_hdr, &mut this.rx_body_buf[..target])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    match inner_ct {
                        0x17 => this.rx_plain.extend(&this.rx_body_buf[..plain_len]),
                        0x16 => continue,
                        0x15 => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        _ => continue,
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.tx_pending_pos < this.tx_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.tx_pending[this.tx_pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "REALITY stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pending_pos += n,
            }
        }
        this.tx_pending.clear();
        this.tx_pending_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(16384)];
        this.tx
            .encrypt_record_into(0x17, chunk, &mut this.tx_pending)
            .map_err(io::Error::other)?;

        while this.tx_pending_pos < this.tx_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.tx_pending[this.tx_pending_pos..])
            {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.tx_pending_pos += n,
            }
        }
        if this.tx_pending_pos >= this.tx_pending.len() {
            this.tx_pending.clear();
            this.tx_pending_pos = 0;
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pending_pos < this.tx_pending.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.tx_pending[this.tx_pending_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "REALITY flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pending_pos += n,
            }
        }
        this.tx_pending.clear();
        this.tx_pending_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NoopSocketBinder;
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};
    use tokio::net::TcpListener;

    #[test]
    fn reality_param_validation_fails_closed() {
        assert!(ValidatedRealityParams::validate(&RealityConfig {
            public_key: "AAAA".into(),
            short_id: "0102".into(),
            server_name: "www.apple.com".into(),
            fingerprint: None,
        })
        .is_err());

        let zero_pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert!(ValidatedRealityParams::validate(&RealityConfig {
            public_key: zero_pk,
            short_id: "0102".into(),
            server_name: "www.apple.com".into(),
            fingerprint: None,
        })
        .is_err());

        let good_pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        assert!(ValidatedRealityParams::validate(&RealityConfig {
            public_key: good_pk.clone(),
            short_id: "abc".into(),
            server_name: "www.apple.com".into(),
            fingerprint: None,
        })
        .is_err());

        assert!(ValidatedRealityParams::validate(&RealityConfig {
            public_key: good_pk,
            short_id: "abcd".into(),
            server_name: "".into(),
            fingerprint: None,
        })
        .is_err());
    }

    #[test]
    fn vless_header_roundtrip() {
        let uuid = *Uuid::new_v4().as_bytes();
        let target = TargetAddr::Domain("api.github.com".into(), 443);
        let wire =
            encode_vless_request_header(&uuid, Some("xtls-rprx-vision"), VLESS_CMD_TCP, &target)
                .unwrap();
        let (u2, cmd, t2, consumed) = decode_vless_request_header(&wire).unwrap();
        assert_eq!(u2, uuid);
        assert_eq!(cmd, VLESS_CMD_TCP);
        assert_eq!(t2, target);
        assert_eq!(consumed, wire.len());
    }

    #[tokio::test]
    async fn vless_reality_full_tls13_handshake_and_mitm_rejection() {
        let server_static = X25519StaticSecret::from([0x11u8; 32]);
        let server_pub = X25519PublicKey::from(&server_static);
        let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pub.as_bytes());
        let expected_sid = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00];
        let uuid = Uuid::new_v4();

        async fn run_case(
            server_static: X25519StaticSecret,
            pub_b64: String,
            expected_sid: [u8; 8],
            uuid: Uuid,
            tamper_cert_hmac: bool,
        ) -> Result<()> {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let (_hdr, ch_hs) = read_tls_record(&mut s).await.unwrap();
                let client_random: [u8; 32] = ch_hs[6..38].try_into().unwrap();
                let enc_sid = ch_hs[39..71].to_vec();
                let client_eph_pub_bytes: [u8; 32] =
                    ch_hs[ch_hs.len() - 32..].try_into().unwrap();
                let client_eph_pub = X25519PublicKey::from(client_eph_pub_bytes);
                let shared = server_static.diffie_hellman(&client_eph_pub);
                let auth_key =
                    derive_reality_auth_key(shared.as_bytes(), &client_random[..20]).unwrap();

                let mut aad_ch = ch_hs.clone();
                aad_ch[39..71].fill(0);
                let aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
                let plain_sid = aead
                    .decrypt(
                        Nonce::from_slice(&client_random[20..32]),
                        Payload {
                            msg: &enc_sid,
                            aad: &aad_ch,
                        },
                    )
                    .unwrap();
                assert_eq!(&plain_sid[8..16], &expected_sid);

                let srv_eph = X25519StaticSecret::from([0x22u8; 32]);
                let srv_eph_pub = X25519PublicKey::from(&srv_eph);
                let suite = Tls13CipherSuite::Aes128GcmSha256;

                let mut sh_exts = Vec::new();
                sh_exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
                sh_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20]);
                sh_exts.extend_from_slice(srv_eph_pub.as_bytes());

                let mut sh_body = Vec::new();
                sh_body.extend_from_slice(&[0x03, 0x03]);
                sh_body.extend_from_slice(&[0x55u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&enc_sid);
                sh_body.extend_from_slice(&TLS_CS_AES_128_GCM_SHA256.to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);

                let mut sh_hs = vec![0x02, 0, (sh_body.len() >> 8) as u8, sh_body.len() as u8];
                sh_hs.extend_from_slice(&sh_body);
                let mut rec = vec![0x16, 0x03, 0x03, (sh_hs.len() >> 8) as u8, sh_hs.len() as u8];
                rec.extend_from_slice(&sh_hs);
                s.write_all(&rec).await.unwrap();

                let mut transcript = Vec::new();
                transcript.extend_from_slice(&ch_hs);
                transcript.extend_from_slice(&sh_hs);

                let hs_shared = srv_eph.diffie_hellman(&client_eph_pub);
                let zero_key = vec![0u8; 32];
                let empty_hash = suite.hash(&[]);
                let early = suite.hkdf_extract(&zero_key, &zero_key);
                let d1 = suite.derive_secret(&early, b"derived", &empty_hash).unwrap();
                let hs_secret = suite.hkdf_extract(&d1, hs_shared.as_bytes());
                let th1 = suite.hash(&transcript);
                let c_hs_sec = suite.derive_secret(&hs_secret, b"c hs traffic", &th1).unwrap();
                let s_hs_sec = suite.derive_secret(&hs_secret, b"s hs traffic", &th1).unwrap();
                let mut s_hs_c = TrafficCipher::from_traffic_secret(suite, &s_hs_sec).unwrap();
                let mut c_hs_c = TrafficCipher::from_traffic_secret(suite, &c_hs_sec).unwrap();

                let ee = vec![0x08, 0, 0, 2, 0, 0];
                transcript.extend_from_slice(&ee);

                let ed_sign = SigningKey::from_bytes(&[0x77u8; 32]);
                let ed_pub = ed_sign.verifying_key().to_bytes();
                let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
                mac.update(&ed_pub);
                let mut hmac_sig: [u8; 64] = mac.finalize().into_bytes().into();
                if tamper_cert_hmac {
                    hmac_sig[0] ^= 0xFF;
                }
                let cert_der = build_reality_temp_cert(&ed_pub, &hmac_sig);
                let mut cert_body = vec![0x00];
                let entry_len = 3 + cert_der.len() + 2;
                cert_body.extend_from_slice(&[0, (entry_len >> 8) as u8, entry_len as u8]);
                cert_body.extend_from_slice(&[0, (cert_der.len() >> 8) as u8, cert_der.len() as u8]);
                cert_body.extend_from_slice(&cert_der);
                cert_body.extend_from_slice(&[0x00, 0x00]);
                let mut cert_msg =
                    vec![0x0B, 0, (cert_body.len() >> 8) as u8, cert_body.len() as u8];
                cert_msg.extend_from_slice(&cert_body);
                transcript.extend_from_slice(&cert_msg);

                let th_cv = suite.hash(&transcript);
                let mut to_sign = vec![0x20u8; 64];
                to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                to_sign.extend_from_slice(&th_cv);
                let sig = ed_sign.sign(&to_sign).to_bytes();
                let mut cv_msg = vec![0x0F, 0, 0, 68, 0x08, 0x07, 0x00, 0x40];
                cv_msg.extend_from_slice(&sig);
                transcript.extend_from_slice(&cv_msg);

                let sf_key = suite.hkdf_expand_label(&s_hs_sec, b"finished", &[], 32).unwrap();
                let th_sf = suite.hash(&transcript);
                let sf_mac = suite.hmac_verify_data(&sf_key, &th_sf).unwrap();
                let mut sf_msg = vec![0x14, 0, 0, 32];
                sf_msg.extend_from_slice(&sf_mac);
                transcript.extend_from_slice(&sf_msg);

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_msg);
                flight.extend_from_slice(&sf_msg);
                let enc_flight = s_hs_c.encrypt_record(0x16, &flight).unwrap();
                s.write_all(&enc_flight).await.unwrap();
                s.flush().await.unwrap();

                if tamper_cert_hmac {
                    return;
                }

                let (cf_hdr, cf_body) = read_tls_record(&mut s).await.unwrap();
                let (ct, _) = c_hs_c.decrypt_record(cf_hdr, &cf_body).unwrap();
                assert_eq!(ct, 0x16);

                let sf_hash = suite.hash(&transcript);
                let d2 = suite.derive_secret(&hs_secret, b"derived", &empty_hash).unwrap();
                let master = suite.hkdf_extract(&d2, &zero_key);
                let c_ap = suite.derive_secret(&master, b"c ap traffic", &sf_hash).unwrap();
                let s_ap = suite.derive_secret(&master, b"s ap traffic", &sf_hash).unwrap();
                let mut srv_stream = RealityTlsStream::new(
                    s,
                    TrafficCipher::from_traffic_secret(suite, &s_ap).unwrap(),
                    TrafficCipher::from_traffic_secret(suite, &c_ap).unwrap(),
                );

                let mut buf = [0u8; 128];
                let n = srv_stream.read(&mut buf).await.unwrap();
                let (got_uuid, cmd, dst, consumed) = decode_vless_request_header(&buf[..n]).unwrap();
                assert_eq!(got_uuid, *uuid.as_bytes());
                assert_eq!(cmd, VLESS_CMD_TCP);
                assert_eq!(dst, TargetAddr::Domain("openai.com".into(), 443));

                let mut payload = buf[consumed..n].to_vec();
                while payload.len() < 12 {
                    let mut tmp = [0u8; 32];
                    let m = srv_stream.read(&mut tmp).await.unwrap();
                    payload.extend_from_slice(&tmp[..m]);
                }
                assert_eq!(&payload[..12], b"hello-realty");

                let mut reply = vec![0x00, 0x00];
                reply.extend_from_slice(&payload[..12]);
                srv_stream.write_all(&reply).await.unwrap();
                srv_stream.flush().await.unwrap();
            });

            let ob = VlessOutbound::new(
                "vless-reality".into(),
                "127.0.0.1".into(),
                addr.port(),
                &uuid.to_string(),
                None,
                true,
                Some("www.microsoft.com".into()),
                false,
                vec![],
                "tcp".into(),
                None,
                None,
                Some(RealityConfig {
                    public_key: pub_b64,
                    short_id: "deadbeef".into(),
                    server_name: "www.microsoft.com".into(),
                    fingerprint: Some("chrome".into()),
                }),
                true,
                Arc::new(NoopSocketBinder),
                vec![],
            )?;

            let mut stream = ob
                .dial_tcp(&TargetAddr::Domain("openai.com".into(), 443))
                .await?;
            stream.write_all(b"hello-realty").await?;
            stream.flush().await?;
            let mut echo = [0u8; 12];
            stream.read_exact(&mut echo).await?;
            assert_eq!(&echo, b"hello-realty");
            srv.await.unwrap();
            Ok(())
        }

        run_case(server_static.clone(), pub_b64.clone(), expected_sid, uuid, false)
            .await
            .unwrap();

        let err = run_case(server_static, pub_b64, expected_sid, uuid, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HMAC-SHA512"));
    }

    #[test]
    fn reality_temp_cert_is_valid_rfc5280_v3_der_and_verifies_hmac() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let auth_key = [0x99u8; 32];
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
        mac.update(&pk);
        let hmac_sig: [u8; 64] = mac.finalize().into_bytes().into();

        let der = build_reality_temp_cert(&pk, &hmac_sig);
        let (cert_body, trail) = parse_der_tlv(&der, 0x30).unwrap();
        assert!(trail.is_empty());
        let (tbs, rest) = parse_der_tlv(cert_body, 0x30).unwrap();
        let (sig_alg, rest) = parse_der_tlv(rest, 0x30).unwrap();
        let (sig_bits, rest) = parse_der_tlv(rest, 0x03).unwrap();
        assert!(rest.is_empty());
        assert_eq!(sig_alg, &[0x06, 0x03, 0x2B, 0x65, 0x70]);
        assert_eq!(sig_bits.len(), 65);

        let (ver, cur) = parse_der_tlv(tbs, 0xA0).unwrap();
        assert_eq!(ver, &[0x02, 0x01, 0x02]);
        let (serial, cur) = parse_der_tlv(cur, 0x02).unwrap();
        assert_eq!(serial.len(), 8);
        assert!(serial[0] > 0 && serial[0] < 0x80, "positive minimal DER serial");
        let (tbs_sig_alg, cur) = parse_der_tlv(cur, 0x30).unwrap();
        assert_eq!(tbs_sig_alg, sig_alg);
        let (issuer, cur) = parse_der_tlv(cur, 0x30).unwrap();
        assert!(!issuer.is_empty());
        let (validity, cur) = parse_der_tlv(cur, 0x30).unwrap();
        let (not_before, rem) = parse_der_tlv(validity, 0x17).unwrap();
        let (not_after, rem) = parse_der_tlv(rem, 0x17).unwrap();
        assert!(rem.is_empty());
        assert_eq!(not_before, b"240101000000Z");
        assert_eq!(not_after, b"491231235959Z");
        let (subject, cur) = parse_der_tlv(cur, 0x30).unwrap();
        assert_eq!(subject, issuer);
        let (_spki, rem) = parse_der_tlv(cur, 0x30).unwrap();
        assert!(rem.is_empty());

        let vk = verify_reality_cert_hmac(&der, &auth_key).unwrap();
        assert_eq!(vk.to_bytes(), pk);

        let mut bad_key = auth_key;
        bad_key[0] ^= 0xFF;
        assert!(verify_reality_cert_hmac(&der, &bad_key).is_err());
    }
}
