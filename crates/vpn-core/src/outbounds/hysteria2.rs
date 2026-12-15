//! Real Hysteria2 outbound over `quinn` (`rustls-ring`) + shared QUIC/H3/Salamander primitives.

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use bytes::Bytes;
use parking_lot::Mutex as SyncMutex;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, TransportConfig};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};

use crate::outbounds::{
    Outbound, OutboundStream, OutboundUdpSocket, TargetAddr, TransportCaps,
    build_rustls_client_config,
};
use crate::socket_protect::{
    DEFAULT_DIAL_TIMEOUT, bind_udp_protected, resolve_host_protected, unspecified_for,
};
use crate::types::SharedSocketBinder;

type Blake2b256 = Blake2b<U32>;

pub(crate) const HY2_TCP_REQUEST_ID: u64 = 0x401;
pub(crate) const HY2_AUTH_SUCCESS_STATUS: &str = "233";
const SALAMANDER_SALT_LEN: usize = 8;

/// Hysteria2 Salamander UDP payload obfuscator:
/// `obfuscate(P)` = `salt(8B) || (P XOR repeating BLAKE2b-256(password || salt))`.
#[derive(Debug, Clone)]
pub struct SalamanderObfuscator {
    password: Vec<u8>,
}

impl SalamanderObfuscator {
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            password: password.into(),
        }
    }

    fn keystream(&self, salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(&self.password);
        h.update(salt);
        h.finalize().into()
    }

    pub fn obfuscate(&self, plain: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        let ks = self.keystream(&salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plain.len());
        out.extend_from_slice(&salt);
        for (i, &b) in plain.iter().enumerate() {
            out.push(b ^ ks[i % 32]);
        }
        out
    }

    pub fn deobfuscate(&self, raw: &[u8]) -> Option<Vec<u8>> {
        if raw.len() < SALAMANDER_SALT_LEN {
            return None;
        }
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        salt.copy_from_slice(&raw[..SALAMANDER_SALT_LEN]);
        let ks = self.keystream(&salt);
        let payload = &raw[SALAMANDER_SALT_LEN..];
        let mut out = Vec::with_capacity(payload.len());
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ ks[i % 32]);
        }
        Some(out)
    }
}

/// `quinn::AsyncUdpSocket` backed by a `tokio::net::UdpSocket` with optional
/// Salamander BLAKE2b UDP obfuscation (shared by client outbound and ingress server).
#[derive(Debug)]
pub(crate) struct ProtectedHy2UdpSocket {
    pub(crate) sock: Arc<UdpSocket>,
    pub(crate) local_addr: SocketAddr,
    pub(crate) salamander: Option<SalamanderObfuscator>,
}

#[derive(Debug)]
struct Hy2UdpPoller {
    sock: Arc<UdpSocket>,
}

impl quinn::UdpPoller for Hy2UdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.sock.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for ProtectedHy2UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Hy2UdpPoller {
            sock: Arc::clone(&self.sock),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if let Some(ref obfs) = self.salamander {
            let encoded = obfs.obfuscate(transmit.contents);
            self.sock.try_send_to(&encoded, transmit.destination)?;
        } else {
            self.sock
                .try_send_to(transmit.contents, transmit.destination)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut raw_buf = [0u8; 2048];
        let mut rb = ReadBuf::new(&mut raw_buf);
        loop {
            rb.clear();
            match self.sock.poll_recv_from(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(src)) => {
                    let received = rb.filled();
                    if let Some(ref obfs) = self.salamander {
                        let Some(plain) = obfs.deobfuscate(received) else {
                            continue;
                        };
                        let n = plain.len().min(bufs[0].len());
                        bufs[0][..n].copy_from_slice(&plain[..n]);
                        meta[0] = RecvMeta {
                            addr: src,
                            len: n,
                            stride: n,
                            ecn: None,
                            dst_ip: None,
                        };
                        return Poll::Ready(Ok(1));
                    } else {
                        let n = received.len().min(bufs[0].len());
                        bufs[0][..n].copy_from_slice(&received[..n]);
                        meta[0] = RecvMeta {
                            addr: src,
                            len: n,
                            stride: n,
                            ecn: None,
                            dst_ip: None,
                        };
                        return Poll::Ready(Ok(1));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

pub fn encode_quic_varint(val: u64, out: &mut Vec<u8>) -> Result<()> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 62) {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        bail!("QUIC varint overflow: {val}");
    }
    Ok(())
}

pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize)> {
    if buf.is_empty() {
        bail!("empty QUIC varint");
    }
    let prefix = buf[0] >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        bail!("truncated QUIC varint (need {len}, have {})", buf.len());
    }
    let mut val = (buf[0] & 0x3F) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Ok((val, len))
}

pub(crate) async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut val = (first[0] & 0x3F) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        r.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

fn qpack_encode_int(mut value: usize, prefix_bits: u8, first_byte_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(first_byte_mask | (value as u8));
    } else {
        out.push(first_byte_mask | (max_prefix as u8));
        value -= max_prefix;
        while value >= 128 {
            out.push(((value & 0x7F) | 0x80) as u8);
            value >>= 7;
        }
        out.push(value as u8);
    }
}

fn qpack_decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize)> {
    if buf.is_empty() {
        bail!("truncated QPACK int");
    }
    let mask = ((1usize << prefix_bits) - 1) as u8;
    let mut val = (buf[0] & mask) as usize;
    if val < mask as usize {
        return Ok((val, 1));
    }
    let mut m = 0usize;
    let mut pos = 1usize;
    loop {
        if pos >= buf.len() {
            bail!("truncated QPACK varint continuation");
        }
        let b = buf[pos];
        pos += 1;
        val = val
            .checked_add(((b & 0x7F) as usize) << m)
            .ok_or_else(|| anyhow!("QPACK int overflow"))?;
        if (b & 0x80) == 0 {
            break;
        }
        m += 7;
        if m > 28 {
            bail!("QPACK int too large");
        }
    }
    Ok((val, pos))
}

pub(crate) fn qpack_encode_literal(name: &str, value: &str, out: &mut Vec<u8>) {
    let nb = name.as_bytes();
    let vb = value.as_bytes();
    qpack_encode_int(nb.len(), 3, 0x20, out);
    out.extend_from_slice(nb);
    qpack_encode_int(vb.len(), 7, 0x00, out);
    out.extend_from_slice(vb);
}

pub fn build_h3_auth_request_frame(password: &str, cc_rx_bps: u64) -> Result<Vec<u8>> {
    let mut qpack = Vec::with_capacity(256);
    qpack.push(0x00);
    qpack.push(0x00);
    qpack_encode_literal(":method", "POST", &mut qpack);
    qpack_encode_literal(":scheme", "https", &mut qpack);
    qpack_encode_literal(":authority", "hysteria", &mut qpack);
    qpack_encode_literal(":path", "/auth", &mut qpack);
    qpack_encode_literal("hysteria-auth", password, &mut qpack);
    qpack_encode_literal("hysteria-cc-rx", &cc_rx_bps.to_string(), &mut qpack);

    let mut pad_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut pad_bytes);
    let pad_hex = hex::encode(pad_bytes);
    qpack_encode_literal("hysteria-padding", &pad_hex, &mut qpack);

    let mut frame = Vec::with_capacity(16 + qpack.len());
    encode_quic_varint(0x01, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

pub fn decode_qpack_response_headers(block: &[u8]) -> Result<(String, HashMap<String, String>)> {
    if block.len() < 2 {
        bail!("truncated QPACK header block");
    }
    let (_ric, n1) = qpack_decode_int(block, 8)?;
    let (_db, n2) = qpack_decode_int(&block[n1..], 7)?;
    let mut pos = n1 + n2;
    let mut status = String::new();
    let mut headers = HashMap::new();

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            let is_static = (b & 0x40) != 0;
            let (idx, used) = qpack_decode_int(&block[pos..], 6)?;
            pos += used;
            if is_static {
                let s = match idx {
                    24 => Some("103"),
                    25 => Some("200"),
                    26 => Some("304"),
                    27 => Some("404"),
                    28 => Some("503"),
                    63 => Some("100"),
                    64 => Some("204"),
                    65 => Some("206"),
                    66 => Some("302"),
                    67 => Some("400"),
                    68 => Some("403"),
                    69 => Some("421"),
                    70 => Some("425"),
                    71 => Some("500"),
                    _ => None,
                };
                if let Some(code) = s {
                    status = code.to_string();
                }
            }
        } else if (b & 0xC0) == 0x40 {
            let is_static = (b & 0x10) != 0;
            let (idx, used) = qpack_decode_int(&block[pos..], 4)?;
            pos += used;
            let (val, v_used) = decode_qpack_string(&block[pos..], 7)?;
            pos += v_used;
            if is_static && matches!(idx, 24..=28 | 63..=71) {
                status = val;
            }
        } else if (b & 0xE0) == 0x20 {
            let (name, n_used) = decode_qpack_string(&block[pos..], 3)?;
            pos += n_used;
            let (val, v_used) = decode_qpack_string(&block[pos..], 7)?;
            pos += v_used;
            let lname = name.to_ascii_lowercase();
            if lname == ":status" {
                status = val;
            } else {
                headers.insert(lname, val);
            }
        } else {
            break;
        }
    }

    Ok((status, headers))
}

fn decode_qpack_string(buf: &[u8], prefix_bits: u8) -> Result<(String, usize)> {
    if buf.is_empty() {
        bail!("truncated QPACK string");
    }
    let huffman_bit = 1u8 << prefix_bits;
    let is_huffman = (buf[0] & huffman_bit) != 0;
    let (len, used) = qpack_decode_int(buf, prefix_bits)?;
    if used + len > buf.len() {
        bail!("truncated QPACK string payload");
    }
    let raw = &buf[used..used + len];
    if is_huffman {
        let decoded = hpack_huffman_decode(raw)?;
        Ok((String::from_utf8_lossy(&decoded).into_owned(), used + len))
    } else {
        Ok((String::from_utf8_lossy(raw).into_owned(), used + len))
    }
}

fn hpack_huffman_decode(input: &[u8]) -> Result<Vec<u8>> {
    static TABLE: &[(u8, u32, u8)] = &[
        (b'0', 0x0, 5),
        (b'1', 0x1, 5),
        (b'2', 0x2, 5),
        (b'a', 0x3, 5),
        (b'c', 0x4, 5),
        (b'e', 0x5, 5),
        (b'i', 0x6, 5),
        (b'o', 0x7, 5),
        (b's', 0x8, 5),
        (b't', 0x9, 5),
        (b' ', 0x14, 6),
        (b'%', 0x15, 6),
        (b'-', 0x16, 6),
        (b'.', 0x17, 6),
        (b'/', 0x18, 6),
        (b'3', 0x19, 6),
        (b'4', 0x1a, 6),
        (b'5', 0x1b, 6),
        (b'6', 0x1c, 6),
        (b'7', 0x1d, 6),
        (b'8', 0x1e, 6),
        (b'9', 0x1f, 6),
        (b'=', 0x20, 6),
        (b'A', 0x21, 6),
        (b'_', 0x22, 6),
        (b'b', 0x23, 6),
        (b'd', 0x24, 6),
        (b'f', 0x25, 6),
        (b'g', 0x26, 6),
        (b'h', 0x27, 6),
        (b'l', 0x28, 6),
        (b'm', 0x29, 6),
        (b'n', 0x2a, 6),
        (b'p', 0x2b, 6),
        (b'r', 0x2c, 6),
        (b'u', 0x2d, 6),
        (b':', 0x5c, 7),
        (b'B', 0x5d, 7),
        (b'C', 0x5e, 7),
        (b'D', 0x5f, 7),
        (b'E', 0x60, 7),
        (b'F', 0x61, 7),
        (b'G', 0x62, 7),
        (b'H', 0x63, 7),
        (b'I', 0x64, 7),
        (b'J', 0x65, 7),
        (b'K', 0x66, 7),
        (b'L', 0x67, 7),
        (b'M', 0x68, 7),
        (b'N', 0x69, 7),
        (b'O', 0x6a, 7),
        (b'P', 0x6b, 7),
        (b'Q', 0x6c, 7),
        (b'R', 0x6d, 7),
        (b'S', 0x6e, 7),
        (b'T', 0x6f, 7),
        (b'U', 0x70, 7),
        (b'V', 0x71, 7),
        (b'W', 0x72, 7),
        (b'Y', 0x73, 7),
        (b'j', 0x74, 7),
        (b'k', 0x75, 7),
        (b'q', 0x76, 7),
        (b'v', 0x77, 7),
        (b'w', 0x78, 7),
        (b'x', 0x79, 7),
        (b'y', 0x7a, 7),
        (b'z', 0x7b, 7),
    ];

    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;

    for &byte in input {
        acc = (acc << 8) | (byte as u64);
        bits += 8;
        'consume: while bits >= 5 {
            for &(ch, code, len) in TABLE {
                if bits >= len {
                    let top = ((acc >> (bits - len)) & ((1u64 << len) - 1)) as u32;
                    if top == code {
                        out.push(ch);
                        bits -= len;
                        continue 'consume;
                    }
                }
            }
            break;
        }
    }
    Ok(out)
}

pub fn encode_hy2_tcp_request(target: &TargetAddr) -> Result<Vec<u8>> {
    let addr_str = target.host_port_string();
    let addr_bytes = addr_str.as_bytes();
    let pad_len = 16usize;
    let mut pad = [0u8; 16];
    rand::rng().fill_bytes(&mut pad);

    let mut out = Vec::with_capacity(16 + addr_bytes.len() + pad_len);
    encode_quic_varint(HY2_TCP_REQUEST_ID, &mut out)?;
    encode_quic_varint(addr_bytes.len() as u64, &mut out)?;
    out.extend_from_slice(addr_bytes);
    encode_quic_varint(pad_len as u64, &mut out)?;
    out.extend_from_slice(&pad);
    Ok(out)
}

pub fn encode_hy2_udp_datagrams(
    session_id: u32,
    packet_id: u16,
    target: &TargetAddr,
    payload: &[u8],
    max_dgram: usize,
) -> Result<Vec<Vec<u8>>> {
    let addr_str = target.host_port_string();
    let addr_bytes = addr_str.as_bytes();
    let mut addr_hdr = Vec::with_capacity(4 + addr_bytes.len());
    encode_quic_varint(addr_bytes.len() as u64, &mut addr_hdr)?;
    addr_hdr.extend_from_slice(addr_bytes);

    let overhead = 4 + 2 + 1 + 1 + addr_hdr.len();
    if max_dgram <= overhead + 1 {
        bail!("QUIC max datagram size ({max_dgram}) too small for Hysteria2 UDP header");
    }
    let chunk_cap = max_dgram - overhead;
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(chunk_cap).collect()
    };
    if chunks.len() > 255 {
        bail!("Hysteria2 UDP payload requires > 255 fragments");
    }
    let frag_count = chunks.len() as u8;

    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut msg = Vec::with_capacity(overhead + chunk.len());
        msg.extend_from_slice(&session_id.to_be_bytes());
        msg.extend_from_slice(&packet_id.to_be_bytes());
        msg.push(idx as u8);
        msg.push(frag_count);
        msg.extend_from_slice(&addr_hdr);
        msg.extend_from_slice(chunk);
        out.push(msg);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Hy2UdpFrame {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: TargetAddr,
    pub data: Vec<u8>,
}

pub fn decode_hy2_udp_datagram(raw: &[u8]) -> Result<Hy2UdpFrame> {
    if raw.len() < 9 {
        bail!("truncated Hysteria2 UDP datagram");
    }
    let session_id = u32::from_be_bytes(raw[0..4].try_into().unwrap());
    let packet_id = u16::from_be_bytes(raw[4..6].try_into().unwrap());
    let frag_id = raw[6];
    let frag_count = raw[7];
    if frag_count == 0 || frag_id >= frag_count {
        bail!("invalid Hysteria2 UDP fragment header ({frag_id}/{frag_count})");
    }
    let (addr_len, consumed) = decode_quic_varint(&raw[8..])?;
    let addr_start = 8 + consumed;
    let addr_end = addr_start + addr_len as usize;
    if addr_end > raw.len() {
        bail!("truncated Hysteria2 UDP addr");
    }
    let addr_str = std::str::from_utf8(&raw[addr_start..addr_end])
        .map_err(|_| anyhow!("invalid UTF-8 Hysteria2 UDP addr"))?;
    let addr = TargetAddr::parse_host_port(addr_str)?;
    Ok(Hy2UdpFrame {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        data: raw[addr_end..].to_vec(),
    })
}

type UdpDemuxMap = Arc<SyncMutex<HashMap<u32, mpsc::Sender<Hy2UdpFrame>>>>;

struct Hy2Session {
    endpoint: Endpoint,
    conn: Connection,
    udp_enabled: bool,
    udp_demux: UdpDemuxMap,
    demux_task: tokio::task::JoinHandle<()>,
}

impl Drop for Hy2Session {
    fn drop(&mut self) {
        self.demux_task.abort();
        self.udp_demux.lock().clear();
    }
}

pub struct Hysteria2Outbound {
    name: String,
    server: String,
    port: u16,
    password: String,
    sni: Option<String>,
    skip_cert_verify: bool,
    salamander: Option<SalamanderObfuscator>,
    down_bps: u64,
    alpn: Vec<Vec<u8>>,
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    session: Mutex<Option<Hy2Session>>,
    next_udp_session: AtomicU32,
}

impl Hysteria2Outbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        obfs: Option<String>,
        obfs_password: Option<String>,
        _up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        alpn: Vec<String>,
        binder: SharedSocketBinder,
        domestic_dns: Vec<String>,
    ) -> Result<Self> {
        if password.is_empty() {
            bail!("Hysteria2 outbound '{name}' password cannot be empty");
        }
        let salamander = match obfs.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("salamander") => {
                let pw = obfs_password
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!("Hysteria2 '{name}' salamander obfs missing obfs-password")
                    })?;
                Some(SalamanderObfuscator::new(pw.into_bytes()))
            }
            Some(other) => bail!("unsupported Hysteria2 obfs '{other}'"),
            None => None,
        };
        let alpn_bytes = if alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            alpn.into_iter().map(|s| s.into_bytes()).collect()
        };
        let down_bps = down_mbps.unwrap_or(100) as u64 * 1_000_000 / 8;

        Ok(Self {
            name,
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            salamander,
            down_bps,
            alpn: alpn_bytes,
            binder,
            domestic_dns,
            session: Mutex::new(None),
            next_udp_session: AtomicU32::new(1),
        })
    }

    async fn get_or_connect(&self) -> Result<(Connection, bool, UdpDemuxMap)> {
        let mut guard = self.session.lock().await;
        if let Some(ref s) = *guard {
            if s.conn.close_reason().is_none() {
                return Ok((s.conn.clone(), s.udp_enabled, Arc::clone(&s.udp_demux)));
            }
        }

        let addrs = resolve_host_protected(
            &self.server,
            self.port,
            &self.domestic_dns,
            &self.binder,
            true,
        )
        .await?;
        let remote = *addrs
            .first()
            .ok_or_else(|| anyhow!("failed to resolve Hysteria2 server '{}'", self.server))?;

        let udp = Arc::new(bind_udp_protected(unspecified_for(remote), &self.binder)?);
        let local_addr = udp.local_addr()?;
        let abstract_sock = Arc::new(ProtectedHy2UdpSocket {
            sock: udp,
            local_addr,
            salamander: self.salamander.clone(),
        });

        let tls_cfg = build_rustls_client_config(&self.alpn, self.skip_cert_verify, true)?;
        let qcc = QuicClientConfig::try_from(tls_cfg)
            .context("build quinn QuicClientConfig for Hysteria2")?;
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.datagram_receive_buffer_size(Some(256 * 1024));
        transport.datagram_send_buffer_size(256 * 1024);

        let mut client_cfg = ClientConfig::new(Arc::new(qcc));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            abstract_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .context("create Hysteria2 QUIC endpoint")?;
        endpoint.set_default_client_config(client_cfg);

        let sni = self.sni.as_deref().unwrap_or(&self.server);
        let conn = tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, endpoint.connect(remote, sni)?)
            .await
            .map_err(|_| anyhow!("Hysteria2 QUIC connect timed out"))?
            .context("Hysteria2 QUIC handshake failed")?;

        if let Ok(mut ctrl) = conn.open_uni().await {
            let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
        }

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .context("open Hysteria2 H3 auth stream")?;
        let auth_frame = build_h3_auth_request_frame(&self.password, self.down_bps)?;
        send.write_all(&auth_frame).await?;
        let _ = send.finish();

        let frame_type = read_quic_varint(&mut recv).await?;
        if frame_type != 0x01 {
            bail!("Hysteria2 auth expected H3 HEADERS frame (0x01), got 0x{frame_type:x}");
        }
        let frame_len = read_quic_varint(&mut recv).await? as usize;
        if frame_len > 16384 {
            bail!("Hysteria2 auth response frame too large ({frame_len})");
        }
        let mut hblock = vec![0u8; frame_len];
        recv.read_exact(&mut hblock).await?;
        let (status, headers) = decode_qpack_response_headers(&hblock)?;
        if status != HY2_AUTH_SUCCESS_STATUS {
            conn.close(0u32.into(), b"auth-failed");
            bail!("Hysteria2 auth rejected (expected status 233, got '{status}')");
        }
        let udp_enabled = headers
            .get("hysteria-udp")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);

        // Single per-connection QUIC datagram demuxer (eliminates competing read_datagram()
        // calls across concurrent Hy2UdpSocket sessions — Codex P0-6).
        let udp_demux: UdpDemuxMap = Arc::new(SyncMutex::new(HashMap::new()));
        let demux_map_bg = Arc::clone(&udp_demux);
        let conn_bg = conn.clone();
        let demux_task = tokio::spawn(async move {
            while let Ok(raw) = conn_bg.read_datagram().await {
                if let Ok(frame) = decode_hy2_udp_datagram(&raw) {
                    let tx_opt = demux_map_bg.lock().get(&frame.session_id).cloned();
                    if let Some(tx) = tx_opt {
                        let _ = tx.try_send(frame);
                    }
                }
            }
            demux_map_bg.lock().clear();
        });

        *guard = Some(Hy2Session {
            endpoint,
            conn: conn.clone(),
            udp_enabled,
            udp_demux: Arc::clone(&udp_demux),
            demux_task,
        });
        Ok((conn, udp_enabled, udp_demux))
    }
}

pub(crate) struct QuicBiStream {
    pub(crate) send: quinn::SendStream,
    pub(crate) recv: quinn::RecvStream,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(io::Error::from)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(io::Error::from)
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "hysteria2"
    }

    fn capabilities(&self) -> TransportCaps {
        TransportCaps {
            tcp: true,
            udp: true,
            domain_dst: true,
            ipv4: true,
            ipv6: true,
            max_udp_payload: 1200,
            half_close: true,
            native_l3: false,
        }
    }

    async fn rebind(&self, _low_power: bool) {
        self.shutdown().await;
    }

    async fn shutdown(&self) {
        let mut g = self.session.lock().await;
        if let Some(s) = g.take() {
            s.conn.close(0u32.into(), b"shutdown");
            s.endpoint.close(0u32.into(), b"shutdown");
        }
    }

    async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
        let (conn, _, _) = self.get_or_connect().await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .context("open Hysteria2 TCP stream")?;
        let req = encode_hy2_tcp_request(target)?;
        send.write_all(&req).await?;

        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await?;
        let msg_len = read_quic_varint(&mut recv).await? as usize;
        let mut msg_bytes = vec![0u8; msg_len.min(1024)];
        if msg_len > 0 {
            recv.read_exact(&mut msg_bytes).await?;
        }
        let pad_len = read_quic_varint(&mut recv).await? as usize;
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len.min(4096)];
            recv.read_exact(&mut pad).await?;
        }
        if status[0] != 0x00 {
            let msg = String::from_utf8_lossy(&msg_bytes);
            bail!(
                "Hysteria2 TCP dial rejected (status=0x{:02x}): {msg}",
                status[0]
            );
        }

        Ok(Box::new(QuicBiStream { send, recv }))
    }

    async fn dial_udp(&self, _target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
        let (conn, udp_enabled, udp_demux) = self.get_or_connect().await?;
        if !udp_enabled {
            bail!("Hysteria2 server reported UDP disabled");
        }
        let session_id = self.next_udp_session.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        udp_demux.lock().insert(session_id, tx);
        Ok(Box::new(Hy2UdpSocket {
            conn,
            session_id,
            packet_id: AtomicU16::new(0),
            rx: Mutex::new(rx),
            udp_demux,
            reassembly: SyncMutex::new(HashMap::new()),
        }))
    }
}

struct FragBuffer {
    frag_count: u8,
    received: u8,
    addr: TargetAddr,
    parts: Vec<Option<Vec<u8>>>,
}

struct Hy2UdpSocket {
    conn: Connection,
    session_id: u32,
    packet_id: AtomicU16,
    rx: Mutex<mpsc::Receiver<Hy2UdpFrame>>,
    udp_demux: UdpDemuxMap,
    reassembly: SyncMutex<HashMap<u16, FragBuffer>>,
}

impl Drop for Hy2UdpSocket {
    fn drop(&mut self) {
        self.udp_demux.lock().remove(&self.session_id);
    }
}

#[async_trait]
impl OutboundUdpSocket for Hy2UdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
        let dgrams = encode_hy2_udp_datagrams(self.session_id, pid, target, payload, max_dgram)?;
        for d in dgrams {
            self.conn
                .send_datagram(Bytes::from(d))
                .map_err(|e| anyhow!("Hysteria2 send_datagram failed: {e}"))?;
        }
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            let frame = rx
                .recv()
                .await
                .ok_or_else(|| anyhow!("Hysteria2 UDP session closed"))?;
            if frame.frag_count == 1 {
                let n = frame.data.len().min(buf.len());
                buf[..n].copy_from_slice(&frame.data[..n]);
                return Ok((n, frame.addr));
            }

            let assembled = {
                let mut map = self.reassembly.lock();
                if map.len() > 64 {
                    map.clear();
                }
                let entry = map.entry(frame.packet_id).or_insert_with(|| FragBuffer {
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
                    let done = map.remove(&frame.packet_id).unwrap();
                    let mut combined = Vec::new();
                    for part in done.parts.into_iter().flatten() {
                        combined.extend_from_slice(&part);
                    }
                    Some((combined, done.addr))
                } else {
                    None
                }
            };

            if let Some((data, addr)) = assembled {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                return Ok((n, addr));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NoopSocketBinder;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn salamander_blake2b_roundtrip_and_short_packet_rejection() {
        let obfs = SalamanderObfuscator::new(b"salamander-secret".to_vec());
        let plain = b"quic-initial-packet-bytes-0123456789";
        let wire1 = obfs.obfuscate(plain);
        let wire2 = obfs.obfuscate(plain);
        assert_eq!(wire1.len(), plain.len() + SALAMANDER_SALT_LEN);
        assert_ne!(wire1, wire2);
        assert_eq!(obfs.deobfuscate(&wire1).as_deref(), Some(plain.as_slice()));
        assert_eq!(obfs.deobfuscate(&wire2).as_deref(), Some(plain.as_slice()));
        let wrong = SalamanderObfuscator::new(b"other".to_vec());
        assert_ne!(wrong.deobfuscate(&wire1).as_deref(), Some(plain.as_slice()));
        assert!(obfs.deobfuscate(&[1, 2, 3]).is_none());
    }

    #[test]
    fn hy2_varint_and_udp_fragmentation_roundtrip() {
        for v in [0u64, 63, 64, 0x401, 16383, 16384, 1_000_000] {
            let mut buf = Vec::new();
            encode_quic_varint(v, &mut buf).unwrap();
            let (dec, used) = decode_quic_varint(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(used, buf.len());
        }

        let big_payload = vec![0xABu8; 2500];
        let target = TargetAddr::Domain("dns.google".into(), 53);
        let dgrams = encode_hy2_udp_datagrams(42, 7, &target, &big_payload, 1000).unwrap();
        assert_eq!(dgrams.len(), 3);
        let mut reassembled = Vec::new();
        for (i, d) in dgrams.iter().enumerate() {
            let f = decode_hy2_udp_datagram(d).unwrap();
            assert_eq!(f.session_id, 42);
            assert_eq!(f.packet_id, 7);
            assert_eq!(f.frag_id as usize, i);
            assert_eq!(f.frag_count, 3);
            assert_eq!(f.addr, target);
            reassembled.extend_from_slice(&f.data);
        }
        assert_eq!(reassembled, big_payload);
    }

    #[tokio::test]
    async fn hysteria2_quic_salamander_h3_auth_and_tcp_udp_roundtrip() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsc = QuicServerConfig::try_from(srv_tls).unwrap();
        let mut srv_transport = TransportConfig::default();
        srv_transport.datagram_receive_buffer_size(Some(256 * 1024));
        srv_transport.datagram_send_buffer_size(256 * 1024);
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
        srv_cfg.transport_config(Arc::new(srv_transport));

        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_udp.local_addr().unwrap();
        let srv_abstract = Arc::new(ProtectedHy2UdpSocket {
            sock: srv_udp,
            local_addr: srv_addr,
            salamander: Some(SalamanderObfuscator::new(b"obfs-pw".to_vec())),
        });
        let srv_ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(srv_cfg),
            srv_abstract,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();

        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();

            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let ft = read_quic_varint(&mut recv).await.unwrap();
            assert_eq!(ft, 0x01);
            let flen = read_quic_varint(&mut recv).await.unwrap() as usize;
            let mut hbuf = vec![0u8; flen];
            recv.read_exact(&mut hbuf).await.unwrap();
            let (_st, hdrs) = decode_qpack_response_headers(&hbuf).unwrap();
            assert_eq!(hdrs.get("hysteria-auth").map(String::as_str), Some("hy2-pass"));

            let mut qpack = vec![0x00, 0x00];
            qpack_encode_literal(":status", "233", &mut qpack);
            qpack_encode_literal("hysteria-udp", "true", &mut qpack);
            let mut resp = Vec::new();
            encode_quic_varint(0x01, &mut resp).unwrap();
            encode_quic_varint(qpack.len() as u64, &mut resp).unwrap();
            resp.extend_from_slice(&qpack);
            send.write_all(&resp).await.unwrap();
            let _ = send.finish();

            let (mut tsend, mut trecv) = conn.accept_bi().await.unwrap();
            let req_id = read_quic_varint(&mut trecv).await.unwrap();
            assert_eq!(req_id, HY2_TCP_REQUEST_ID);
            let alen = read_quic_varint(&mut trecv).await.unwrap() as usize;
            let mut abuf = vec![0u8; alen];
            trecv.read_exact(&mut abuf).await.unwrap();
            assert_eq!(std::str::from_utf8(&abuf).unwrap(), "example.org:443");
            let plen = read_quic_varint(&mut trecv).await.unwrap() as usize;
            let mut pbuf = vec![0u8; plen];
            trecv.read_exact(&mut pbuf).await.unwrap();

            tsend.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
            let mut data = [0u8; 9];
            trecv.read_exact(&mut data).await.unwrap();
            tsend.write_all(&data).await.unwrap();
            let _ = tsend.finish();

            let dgram = conn.read_datagram().await.unwrap();
            conn.send_datagram(dgram).unwrap();

            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let ob = Hysteria2Outbound::new(
            "hy2-test".into(),
            "127.0.0.1".into(),
            srv_addr.port(),
            "hy2-pass".into(),
            Some("localhost".into()),
            true,
            Some("salamander".into()),
            Some("obfs-pw".into()),
            Some(50),
            Some(100),
            vec![],
            Arc::new(NoopSocketBinder),
            vec![],
        )
        .unwrap();

        let mut stream = ob
            .dial_tcp(&TargetAddr::Domain("example.org".into(), 443))
            .await
            .unwrap();
        stream.write_all(b"hy2-hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut echo = [0u8; 9];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hy2-hello");

        let udp = ob
            .dial_udp(&TargetAddr::Domain("1.1.1.1".into(), 53))
            .await
            .unwrap();
        udp.send_to(b"udp-ping", &TargetAddr::Domain("1.1.1.1".into(), 53))
            .await
            .unwrap();
        let mut ubuf = [0u8; 64];
        let (n, src) = udp.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..n], b"udp-ping");
        assert_eq!(src, TargetAddr::Socket("1.1.1.1:53".parse().unwrap()));

        srv_task.await.unwrap();
    }
}
