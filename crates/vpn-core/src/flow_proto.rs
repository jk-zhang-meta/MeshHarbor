//! Compact binary protocol **`MHVF1`** (`MeshHarbor VPN Flow v1`) + Rev-Fenced
//! **`NodeAuthTable`** with active flow cancellation on revocation.
//!
//! Resolves Codex P0 #1 & #2:
//! - Preserves logical domain targets (`TargetAddr::Domain`) end-to-end across
//!   Fake-IP -> MeshHarbor overlay (`100.64.x.x:<flow_port>`) -> Exit Node, AND
//!   2-hop `Client -> Entry -> MHVF1 over Mesh WG -> Exit`.
//! - Enforces dual-layer RBAC (`user_token`, monotonic `cred_rev` fencing, per-user
//!   `allowed_exit_ids`, `allow_direct_exit`, and expiry) on Entry AND Exit nodes,
//!   immediately rejecting new flows AND cancelling active flows on revocation!
//!
//! ## Wire Format (`MHVF1`)
//!
//! ### Request Frame
//! ```text
//! [magic: b"MHVF" (4B)]
//! [ver: 1u8 (1B)]
//! [cmd: u8 (1=TcpDial, 2=UdpAssoc, 3=TransitTcp, 4=TransitUdp)]
//! [cred_rev: u64 BE (8B)]
//! [user_token: [u8; 32] (32B)]
//! [target_exit_len: u8 (0 for TcpDial/UdpAssoc; 1..=255 for TransitTcp/TransitUdp)]
//! [target_exit_id: target_exit_len bytes UTF-8]
//! [dst_type: u8 (1=Ipv4, 2=Ipv6, 3=Domain)]
//! [dst: 4B | 16B | (1B len + len bytes)]
//! [port: u16 BE (2B)]
//! ```
//!
//! ### Response Frame
//! ```text
//! [status: u8 (0=Ok, 1=Unauthorized, 2=ExitDenied, 3=DialFailed, 4=Unsupported,
//!              5=QuotaExceeded, 6=DeviceLimitExceeded, 7=Suspended, 8=FlowLimitExceeded)]
//! [msg_len: u16 BE (2B)]
//! [msg: msg_len bytes UTF-8]
//! ```
//!
//! ### UDP Framing (after `Ok` on `UdpAssoc` / `TransitUdp`)
//! ```text
//! [len: u16 BE (body length = addr_bytes + payload.len())]
//! [dst_type: u8 (1=Ipv4, 2=Ipv6, 3=Domain)]
//! [dst: 4B | 16B | (1B len + len bytes)]
//! [port: u16 BE (2B)]
//! [payload: <= 1400 bytes]
//! ```

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, watch};

use crate::outbounds::{OutboundStream, OutboundUdpSocket};
use crate::quota::{
    AccountQuotaEnforcer, ActiveFlowPermit, FlowRejectReason, NodeCarrierMeter, UserQuotaLimits,
    UserUsageDelta,
};
use crate::topology::{CarrierBillingMode, MAX_TRANSIT_CHAIN_HOPS, VpnCompiledTransitRoute};
use crate::types::TargetAddr;

pub const MHVF_MAGIC: [u8; 4] = *b"MHVF";
pub const MHVF_VERSION: u8 = 1;
pub const DEFAULT_MHVF_PORT: u16 = 18443;
/// Bounded safe UDP payload MTU inside `MHVF1` framing.
pub const MHVF_MAX_UDP_PAYLOAD: usize = 1400;
/// Idle expiry for `MHVF1` UDP associations.
pub const MHVF_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const DST_TYPE_IPV4: u8 = 1;
const DST_TYPE_IPV6: u8 = 2;
const DST_TYPE_DOMAIN: u8 = 3;

const MAX_RESPONSE_MSG_LEN: usize = 1024;
const MAX_UDP_FRAME_BODY: usize = 1 + 1 + 255 + 2 + MHVF_MAX_UDP_PAYLOAD;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MhvfCmd {
    TcpDial = 1,
    UdpAssoc = 2,
    TransitTcp = 3,
    TransitUdp = 4,
    /// Negotiated multi-hop explicit chain TCP dial (`1..=4` hops -> Exit).
    ChainTcp = 5,
    /// Negotiated multi-hop explicit chain UDP association (`1..=4` hops -> Exit).
    ChainUdp = 6,
}

impl MhvfCmd {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::TcpDial),
            2 => Ok(Self::UdpAssoc),
            3 => Ok(Self::TransitTcp),
            4 => Ok(Self::TransitUdp),
            5 => Ok(Self::ChainTcp),
            6 => Ok(Self::ChainUdp),
            other => bail!("unsupported MHVF1 command {other}"),
        }
    }

    pub fn is_udp(self) -> bool {
        matches!(self, Self::UdpAssoc | Self::TransitUdp | Self::ChainUdp)
    }

    pub fn is_transit(self) -> bool {
        matches!(self, Self::TransitTcp | Self::TransitUdp)
    }

    pub fn is_chain(self) -> bool {
        matches!(self, Self::ChainTcp | Self::ChainUdp)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MhvfStatus {
    Ok = 0,
    Unauthorized = 1,
    ExitDenied = 2,
    DialFailed = 3,
    Unsupported = 4,
    QuotaExceeded = 5,
    DeviceLimitExceeded = 6,
    Suspended = 7,
    FlowLimitExceeded = 8,
}

impl MhvfStatus {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Unauthorized),
            2 => Ok(Self::ExitDenied),
            3 => Ok(Self::DialFailed),
            4 => Ok(Self::Unsupported),
            5 => Ok(Self::QuotaExceeded),
            6 => Ok(Self::DeviceLimitExceeded),
            7 => Ok(Self::Suspended),
            8 => Ok(Self::FlowLimitExceeded),
            other => bail!("unknown MHVF1 status {other}"),
        }
    }

    /// Returns `true` for authorization, policy, or quota denials that MUST NOT be
    /// retried as transient transport failures during smart-route failover.
    pub fn is_auth_or_quota_denial(self) -> bool {
        matches!(
            self,
            Self::Unauthorized
                | Self::ExitDenied
                | Self::QuotaExceeded
                | Self::DeviceLimitExceeded
                | Self::Suspended
                | Self::FlowLimitExceeded
        )
    }
}

/// Typed `MHVF1` rejection error preserving exact [`MhvfStatus`] across hop-by-hop
/// chain forwarding and smart-route failover decisions.
#[derive(Debug, Clone)]
pub struct MhvfRejectionError {
    pub status: MhvfStatus,
    pub message: String,
    pub is_udp: bool,
}

impl std::fmt::Display for MhvfRejectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = if self.is_udp { "UDP assoc" } else { "TCP dial" };
        write!(
            f,
            "MHVF1 {kind} rejected ({:?}): {}",
            self.status, self.message
        )
    }
}

impl std::error::Error for MhvfRejectionError {}

/// Multi-hop chain routing header carried exclusively by `MhvfCmd::ChainTcp` / `ChainUdp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhvfChainHeader {
    pub route_id: String,
    pub policy_rev: u64,
    pub hop_index: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhvfRequest {
    pub cmd: MhvfCmd,
    pub cred_rev: u64,
    pub user_token: [u8; 32],
    pub target_exit_id: Option<String>,
    pub chain: Option<MhvfChainHeader>,
    pub target: TargetAddr,
}

impl MhvfRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.cmd.is_chain() {
            let chain = self
                .chain
                .as_ref()
                .ok_or_else(|| anyhow!("MHVF1 chain command requires MhvfChainHeader"))?;
            let route_bytes = chain.route_id.as_bytes();
            if route_bytes.is_empty() || route_bytes.len() > 128 {
                bail!("MHVF1 chain route_id length must be 1..=128");
            }
            if chain.hop_index > MAX_TRANSIT_CHAIN_HOPS as u8 {
                bail!(
                    "MHVF1 chain hop_index {} exceeds max {}",
                    chain.hop_index,
                    MAX_TRANSIT_CHAIN_HOPS
                );
            }
            let exit_bytes = self
                .target_exit_id
                .as_deref()
                .map(str::as_bytes)
                .ok_or_else(|| anyhow!("MHVF1 chain command requires target_exit_id"))?;
            if exit_bytes.is_empty() || exit_bytes.len() > 255 {
                bail!("MHVF1 chain target_exit_id length must be 1..=255");
            }

            // Wire format:
            // [magic "MHVF"][ver 1][cmd 5|6][cred_rev u64][user_token 32B]
            // [route_id_len u8][route_id][policy_rev u64][hop_index u8]
            // [target_exit_len u8][target_exit_id][target]
            let mut out = Vec::with_capacity(80 + route_bytes.len() + exit_bytes.len());
            out.extend_from_slice(&MHVF_MAGIC);
            out.push(MHVF_VERSION);
            out.push(self.cmd as u8);
            out.extend_from_slice(&self.cred_rev.to_be_bytes());
            out.extend_from_slice(&self.user_token);
            out.push(route_bytes.len() as u8);
            out.extend_from_slice(route_bytes);
            out.extend_from_slice(&chain.policy_rev.to_be_bytes());
            out.push(chain.hop_index);
            out.push(exit_bytes.len() as u8);
            out.extend_from_slice(exit_bytes);
            encode_mhvf_target(&self.target, &mut out)?;
            return Ok(out);
        }

        if self.chain.is_some() {
            bail!("MHVF1 non-chain command must not carry MhvfChainHeader");
        }
        let exit_bytes = match (&self.target_exit_id, self.cmd.is_transit()) {
            (Some(id), true) => {
                let b = id.as_bytes();
                if b.is_empty() || b.len() > 255 {
                    bail!("MHVF1 transit target_exit_id length must be 1..=255");
                }
                b
            }
            (None, true) => bail!("MHVF1 transit command requires target_exit_id"),
            (Some(id), false) if !id.is_empty() => {
                bail!("MHVF1 non-transit command must not carry target_exit_id")
            }
            (_, false) => &[],
        };

        let mut out = Vec::with_capacity(64 + exit_bytes.len());
        out.extend_from_slice(&MHVF_MAGIC);
        out.push(MHVF_VERSION);
        out.push(self.cmd as u8);
        out.extend_from_slice(&self.cred_rev.to_be_bytes());
        out.extend_from_slice(&self.user_token);
        out.push(exit_bytes.len() as u8);
        out.extend_from_slice(exit_bytes);
        encode_mhvf_target(&self.target, &mut out)?;
        Ok(out)
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut fixed = [0u8; 4 + 1 + 1 + 8 + 32];
        reader.read_exact(&mut fixed).await?;
        if fixed[0..4] != MHVF_MAGIC {
            bail!("invalid MHVF1 magic");
        }
        if fixed[4] != MHVF_VERSION {
            bail!("unsupported MHVF1 version {}", fixed[4]);
        }
        let cmd = MhvfCmd::from_u8(fixed[5])?;
        let cred_rev = u64::from_be_bytes(fixed[6..14].try_into().unwrap());
        let mut user_token = [0u8; 32];
        user_token.copy_from_slice(&fixed[14..46]);

        if cmd.is_chain() {
            let mut rlen_b = [0u8; 1];
            reader.read_exact(&mut rlen_b).await?;
            let rlen = rlen_b[0] as usize;
            if rlen == 0 || rlen > 128 {
                bail!("invalid MHVF1 chain route_id length {rlen}");
            }
            let mut rbuf = vec![0u8; rlen];
            reader.read_exact(&mut rbuf).await?;
            let route_id = String::from_utf8(rbuf)
                .map_err(|_| anyhow!("invalid UTF-8 MHVF1 chain route_id"))?;

            let mut meta = [0u8; 8 + 1 + 1];
            reader.read_exact(&mut meta).await?;
            let policy_rev = u64::from_be_bytes(meta[0..8].try_into().unwrap());
            let hop_index = meta[8];
            let exit_len = meta[9] as usize;
            if exit_len == 0 {
                bail!("MHVF1 chain request missing target_exit_id");
            }
            let mut ebuf = vec![0u8; exit_len];
            reader.read_exact(&mut ebuf).await?;
            let target_exit_id = String::from_utf8(ebuf)
                .map_err(|_| anyhow!("invalid UTF-8 MHVF1 chain target_exit_id"))?;
            let target = read_mhvf_target(reader).await?;
            return Ok(Self {
                cmd,
                cred_rev,
                user_token,
                target_exit_id: Some(target_exit_id),
                chain: Some(MhvfChainHeader {
                    route_id,
                    policy_rev,
                    hop_index,
                }),
                target,
            });
        }

        let mut exit_len_b = [0u8; 1];
        reader.read_exact(&mut exit_len_b).await?;
        let exit_len = exit_len_b[0] as usize;

        let target_exit_id = if exit_len > 0 {
            let mut ebuf = vec![0u8; exit_len];
            reader.read_exact(&mut ebuf).await?;
            let s = String::from_utf8(ebuf)
                .map_err(|_| anyhow!("invalid UTF-8 MHVF1 target_exit_id"))?;
            Some(s)
        } else {
            None
        };

        if cmd.is_transit() && target_exit_id.is_none() {
            bail!("MHVF1 transit request missing target_exit_id");
        }
        if !cmd.is_transit() && target_exit_id.is_some() {
            bail!("MHVF1 non-transit request carries unexpected target_exit_id");
        }

        let target = read_mhvf_target(reader).await?;
        Ok(Self {
            cmd,
            cred_rev,
            user_token,
            target_exit_id,
            chain: None,
            target,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhvfResponse {
    pub status: MhvfStatus,
    pub message: String,
}

impl MhvfResponse {
    pub fn ok() -> Self {
        Self {
            status: MhvfStatus::Ok,
            message: String::new(),
        }
    }

    pub fn err(status: MhvfStatus, msg: impl Into<String>) -> Self {
        let mut message = msg.into();
        if message.len() > MAX_RESPONSE_MSG_LEN {
            message.truncate(MAX_RESPONSE_MSG_LEN);
        }
        Self { status, message }
    }

    pub fn encode(&self) -> Vec<u8> {
        let msg = self.message.as_bytes();
        let len = msg.len().min(MAX_RESPONSE_MSG_LEN);
        let mut out = Vec::with_capacity(3 + len);
        out.push(self.status as u8);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&msg[..len]);
        out
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 3];
        reader.read_exact(&mut hdr).await?;
        let status = MhvfStatus::from_u8(hdr[0])?;
        let msg_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        if msg_len > MAX_RESPONSE_MSG_LEN {
            bail!("MHVF1 response message exceeds max length ({msg_len})");
        }
        let mut msg_buf = vec![0u8; msg_len];
        if msg_len > 0 {
            reader.read_exact(&mut msg_buf).await?;
        }
        Ok(Self {
            status,
            message: String::from_utf8_lossy(&msg_buf).into_owned(),
        })
    }
}

pub fn encode_mhvf_target(target: &TargetAddr, out: &mut Vec<u8>) -> Result<()> {
    match target {
        TargetAddr::Socket(SocketAddr::V4(v4)) => {
            out.push(DST_TYPE_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Socket(SocketAddr::V6(v6)) => {
            out.push(DST_TYPE_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                bail!("invalid MHVF1 domain length {}", hb.len());
            }
            out.push(DST_TYPE_DOMAIN);
            out.push(hb.len() as u8);
            out.extend_from_slice(hb);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

pub fn decode_mhvf_target(buf: &[u8]) -> Result<(TargetAddr, usize)> {
    if buf.is_empty() {
        bail!("truncated MHVF1 target");
    }
    match buf[0] {
        DST_TYPE_IPV4 => {
            if buf.len() < 7 {
                bail!("truncated MHVF1 IPv4 target");
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        DST_TYPE_IPV6 => {
            if buf.len() < 19 {
                bail!("truncated MHVF1 IPv6 target");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                TargetAddr::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)),
                19,
            ))
        }
        DST_TYPE_DOMAIN => {
            if buf.len() < 2 {
                bail!("truncated MHVF1 domain length");
            }
            let dlen = buf[1] as usize;
            if dlen == 0 || buf.len() < 2 + dlen + 2 {
                bail!("truncated MHVF1 domain target");
            }
            let host = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| anyhow!("invalid UTF-8 MHVF1 domain"))?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
            Ok((TargetAddr::Domain(host, port), 2 + dlen + 2))
        }
        other => bail!("unsupported MHVF1 dst_type {other}"),
    }
}

pub async fn read_mhvf_target<R: AsyncRead + Unpin>(reader: &mut R) -> Result<TargetAddr> {
    let mut dt = [0u8; 1];
    reader.read_exact(&mut dt).await?;
    match dt[0] {
        DST_TYPE_IPV4 => {
            let mut b = [0u8; 6];
            reader.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        DST_TYPE_IPV6 => {
            let mut b = [0u8; 18];
            reader.read_exact(&mut b).await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::Socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(oct)),
                port,
            )))
        }
        DST_TYPE_DOMAIN => {
            let mut lb = [0u8; 1];
            reader.read_exact(&mut lb).await?;
            let dlen = lb[0] as usize;
            if dlen == 0 {
                bail!("empty MHVF1 domain");
            }
            let mut b = vec![0u8; dlen + 2];
            reader.read_exact(&mut b).await?;
            let host = String::from_utf8(b[..dlen].to_vec())
                .map_err(|_| anyhow!("invalid UTF-8 MHVF1 domain"))?;
            let port = u16::from_be_bytes([b[dlen], b[dlen + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        other => bail!("unsupported MHVF1 dst_type {other}"),
    }
}

/// Encode one framed `MHVF1` UDP datagram: `[len u16 BE | dst_type | dst | port | payload]`.
pub fn encode_mhvf_udp_frame(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MHVF_MAX_UDP_PAYLOAD {
        bail!(
            "MHVF1 UDP datagram payload {} exceeds safe MTU limit {}",
            payload.len(),
            MHVF_MAX_UDP_PAYLOAD
        );
    }
    let mut body = Vec::with_capacity(32 + payload.len());
    encode_mhvf_target(target, &mut body)?;
    body.extend_from_slice(payload);
    if body.len() > u16::MAX as usize {
        bail!("MHVF1 UDP frame overflow");
    }
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Cancel-safe stateful reader for framed `MHVF1` UDP datagrams.
///
/// Retains partial 2-byte length prefixes and partial frame bodies across
/// cancelled `.await` points so a caller polling [`Self::read_frame`] inside
/// `tokio::select!` (or with a timeout) NEVER loses bytes or desynchronizes framing.
pub struct MhvfUdpFrameReader<R> {
    reader: R,
    len_buf: [u8; 2],
    len_pos: usize,
    body_buf: Vec<u8>,
    body_pos: usize,
    body_target_len: Option<usize>,
}

impl<R: AsyncRead + Unpin> MhvfUdpFrameReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            len_buf: [0u8; 2],
            len_pos: 0,
            body_buf: Vec::new(),
            body_pos: 0,
            body_target_len: None,
        }
    }

    pub async fn read_frame(&mut self) -> Result<(TargetAddr, Vec<u8>)> {
        while self.body_target_len.is_none() {
            let n = self.reader.read(&mut self.len_buf[self.len_pos..]).await?;
            if n == 0 {
                bail!("unexpected EOF reading MHVF1 UDP frame length");
            }
            self.len_pos += n;
            if self.len_pos == 2 {
                let body_len = u16::from_be_bytes(self.len_buf) as usize;
                if body_len == 0 || body_len > MAX_UDP_FRAME_BODY {
                    self.len_pos = 0;
                    bail!("invalid MHVF1 UDP frame length {body_len}");
                }
                self.body_buf.resize(body_len, 0);
                self.body_pos = 0;
                self.body_target_len = Some(body_len);
            }
        }

        let body_len = self.body_target_len.unwrap();
        while self.body_pos < body_len {
            let n = self
                .reader
                .read(&mut self.body_buf[self.body_pos..body_len])
                .await?;
            if n == 0 {
                bail!("unexpected EOF reading MHVF1 UDP frame body");
            }
            self.body_pos += n;
        }

        // Reset frame state before decoding so a parse error leaves no stale body cursor.
        self.len_pos = 0;
        self.body_pos = 0;
        self.body_target_len = None;

        let (target, consumed) = decode_mhvf_target(&self.body_buf[..body_len])?;
        let payload = self.body_buf[consumed..body_len].to_vec();
        if payload.len() > MHVF_MAX_UDP_PAYLOAD {
            bail!(
                "MHVF1 UDP payload {} exceeds limit {}",
                payload.len(),
                MHVF_MAX_UDP_PAYLOAD
            );
        }
        Ok((target, payload))
    }
}

/// Read one framed `MHVF1` UDP datagram from an async stream.
pub async fn read_mhvf_udp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(TargetAddr, Vec<u8>)> {
    let mut len_be = [0u8; 2];
    reader.read_exact(&mut len_be).await?;
    let body_len = u16::from_be_bytes(len_be) as usize;
    if body_len == 0 || body_len > MAX_UDP_FRAME_BODY {
        bail!("invalid MHVF1 UDP frame length {body_len}");
    }
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await?;
    let (target, consumed) = decode_mhvf_target(&body)?;
    let payload = body[consumed..].to_vec();
    if payload.len() > MHVF_MAX_UDP_PAYLOAD {
        bail!(
            "MHVF1 UDP payload {} exceeds limit {}",
            payload.len(),
            MHVF_MAX_UDP_PAYLOAD
        );
    }
    Ok((target, payload))
}

// ─────────────────────── MHVF1 Client Stream / UDP Helpers ───────────────────────

/// Perform an `MHVF1` TCP handshake over any concrete `AsyncRead + AsyncWrite + Unpin` stream,
/// preserving concrete socket types (such as `tokio::net::TcpStream` for Linux zero-copy `splice`).
pub async fn mhvf_client_handshake_tcp_stream<S>(mut stream: S, req: &MhvfRequest) -> Result<S>
where
    S: AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if req.cmd.is_udp() {
        bail!("mhvf_client_handshake_tcp requires a TCP command");
    }
    let wire = req.encode()?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    let resp = MhvfResponse::read_from(&mut stream).await?;
    if resp.status != MhvfStatus::Ok {
        return Err(anyhow::Error::new(MhvfRejectionError {
            status: resp.status,
            message: resp.message,
            is_udp: false,
        }));
    }
    Ok(stream)
}

/// Perform an `MHVF1` TCP handshake over an already-connected overlay or transit stream.
pub async fn mhvf_client_handshake_tcp(
    stream: OutboundStream,
    req: &MhvfRequest,
) -> Result<OutboundStream> {
    mhvf_client_handshake_tcp_stream(stream, req).await
}

/// Perform an `MHVF1` UDP handshake over an already-connected stream and return an
/// [`OutboundUdpSocket`] implementing framed UDP transport with bounded MTU & idle expiry.
pub async fn mhvf_client_handshake_udp(
    mut stream: OutboundStream,
    req: &MhvfRequest,
) -> Result<Box<dyn OutboundUdpSocket>> {
    if !req.cmd.is_udp() {
        bail!("mhvf_client_handshake_udp requires a UDP command");
    }
    let wire = req.encode()?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    let resp = MhvfResponse::read_from(&mut stream).await?;
    if resp.status != MhvfStatus::Ok {
        return Err(anyhow::Error::new(MhvfRejectionError {
            status: resp.status,
            message: resp.message,
            is_udp: true,
        }));
    }
    let (rd, wr) = tokio::io::split(stream);
    Ok(Box::new(MhvfUdpSocket {
        reader: Mutex::new(MhvfUdpFrameReader::new(rd)),
        writer: Mutex::new(wr),
    }))
}

struct MhvfUdpSocket {
    reader: Mutex<MhvfUdpFrameReader<tokio::io::ReadHalf<OutboundStream>>>,
    writer: Mutex<tokio::io::WriteHalf<OutboundStream>>,
}

#[async_trait]
impl OutboundUdpSocket for MhvfUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize> {
        let frame = encode_mhvf_udp_frame(target, payload)?;
        let mut wr = self.writer.lock().await;
        wr.write_all(&frame).await?;
        wr.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rd = self.reader.lock().await;
        // P1-10: Do NOT apply a receive-only timeout here — callers (such as
        // `flow_server::relay_mhvf_udp` and `tun_loop`) enforce true bidirectional
        // idle watchdogs so active unidirectional UDP streams stay alive cleanly.
        let (src, data) = rd.read_frame().await?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, src))
    }
}

// ─────────────────────── Rev-Fenced NodeAuthTable ───────────────────────

/// Hash a 32-byte `user_token` to its canonical `SHA-256` lookup key.
pub fn hash_user_token(token: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// Deterministically derive a 16-byte VLESS UUID from a user's 32-byte VPN token.
pub fn derive_vless_uuid(token: &[u8; 32]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"mhvf1-vless-uuid");
    h.update(token);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Deterministically derive a 32-byte Shadowsocks-2022 user PSK (`uPSK`) from a 32-byte VPN token.
pub fn derive_ss2022_user_psk(token: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("meshharbor vpn ss2022 upsk", token)
}

/// Compute the 16-byte SIP022 EIH user identity hash: `BLAKE3(uPSK)[0..16]`.
pub fn compute_ss2022_eih_hash(user_psk: &[u8]) -> [u8; 16] {
    let h = blake3::hash(user_psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

/// Deterministically derive a Hysteria2 auth token string from a 32-byte VPN token.
pub fn derive_hy2_auth_token(token: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"mhvf1-hy2-auth");
    h.update(token);
    hex::encode(h.finalize())
}

fn hash_str_token(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Per-user authorization grant synced to Entry and Exit nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserVpnGrant {
    pub user_id: String,
    pub credential_rev: u64,
    pub allowed_exit_ids: HashSet<String>,
    pub allow_direct_exit: bool,
    /// Unix epoch milliseconds (`0` = no expiry).
    pub expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_uuid: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss2022_user_psk: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_auth_token: Option<String>,
}

/// Result of authenticating a flow against [`NodeAuthTable`].
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: String,
    pub token_hash: [u8; 32],
    pub credential_rev: u64,
    pub allowed_exit_ids: HashSet<String>,
    pub allow_direct_exit: bool,
    /// Raw user token when known (for Entry -> Exit MHVF1 forwarding).
    pub raw_user_token: Option<[u8; 32]>,
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

/// Lookup key for a compiled per-node transit chain route inside [`NodeAuthTable`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TransitRouteKey {
    route_id: String,
    policy_rev: u64,
    hop_index: u8,
    hop_node_id: String,
    exit_node_id: String,
}

#[derive(Default, Clone)]
struct AuthSnapshot {
    table_version: u64,
    /// Monotonic per-user minimum credential revision fence (prevents rollback replay).
    min_rev_by_user: HashMap<String, u64>,
    by_token_hash: HashMap<[u8; 32], UserVpnGrant>,
    raw_token_by_hash: HashMap<[u8; 32], [u8; 32]>,
    /// Primary (today's) raw relay token per user on Entry/Both nodes so overlap-day
    /// VLESS/Hysteria2/SS2022 clients can still relay Entry -> Exit MHVF1 flows without
    /// ever exposing raw tokens on Exit-only nodes.
    raw_token_by_user: HashMap<String, [u8; 32]>,
    /// Active primary grant per `user_id` for long-lived `FlowRevokeWatch` continuity
    /// across daily token rotation (still strictly enforces `credential_rev`, exits,
    /// `allow_direct_exit`, `expires_at_ms`, quota, and immediate revocation).
    by_user_id: HashMap<String, UserVpnGrant>,
    by_vless_uuid: HashMap<[u8; 16], [u8; 32]>,
    by_ss2022_eih: HashMap<[u8; 16], [u8; 32]>,
    by_hy2_hash: HashMap<[u8; 32], [u8; 32]>,
    /// Per-user server-authoritative canonical overlay IPs of Entry nodes granted to that
    /// user (strictly revision-fenced by `min_rev_by_user`, never polluted by rejected stale
    /// rows) (`P1-R3-3`).
    canonical_entry_ips_by_user: HashMap<String, HashSet<IpAddr>>,
    /// Effective per-user Entry IPs (canonical overlay IPs + any currently active fast-lane
    /// `100.126.x.y` peer IPs) evaluated on the lock-free admission hot path.
    authorized_entry_ips_by_user: HashMap<String, HashSet<IpAddr>>,
    /// Set `true` when populated via `replace_all_with_limits_and_entries` so an empty
    /// per-user entry set strictly denies all non-direct peers instead of falling back.
    has_per_user_entry_ips: bool,
    /// Per-user entry/transit forwarding eligibility on this node (`false` when a `Both`
    /// node is granted to the user ONLY as an Exit, never as an Entry/hop).
    can_forward_by_user: HashMap<String, bool>,
    /// Compiled server-authorized multi-hop transit routes for this node.
    transit_routes: HashMap<TransitRouteKey, VpnCompiledTransitRoute>,
    /// `true` once `set_transit_routes` has been called (enabling fail-closed revocation).
    has_transit_routes_table: bool,
    /// Trusted HarborFabric / Entry transit relay IPs (overlay + public IPs of active
    /// tenant Entry/Both nodes) allowed to deliver L4-forwarded public ingress traffic
    /// to an Exit for users with `allow_direct_exit == false` who hold an Entry grant.
    transit_relay_ips: HashSet<IpAddr>,
}

impl AuthSnapshot {
    fn rebuild_secondary_indexes(&mut self) {
        self.by_vless_uuid.clear();
        self.by_ss2022_eih.clear();
        self.by_hy2_hash.clear();
        self.by_user_id.clear();
        for (&token_hash, grant) in &self.by_token_hash {
            let has_raw = self.raw_token_by_hash.contains_key(&token_hash);
            match self.by_user_id.get(&grant.user_id) {
                Some(existing)
                    if existing.credential_rev > grant.credential_rev
                        || (existing.credential_rev == grant.credential_rev && !has_raw) => {}
                _ => {
                    self.by_user_id.insert(grant.user_id.clone(), grant.clone());
                }
            }
            if let Some(uuid) = grant.vless_uuid {
                let overwrite = self
                    .by_vless_uuid
                    .get(&uuid)
                    .is_none_or(|prev_h| has_raw && !self.raw_token_by_hash.contains_key(prev_h));
                if overwrite {
                    self.by_vless_uuid.insert(uuid, token_hash);
                }
            }
            if let Some(upsk) = grant.ss2022_user_psk {
                let eih = compute_ss2022_eih_hash(&upsk);
                let overwrite = self
                    .by_ss2022_eih
                    .get(&eih)
                    .is_none_or(|prev_h| has_raw && !self.raw_token_by_hash.contains_key(prev_h));
                if overwrite {
                    self.by_ss2022_eih.insert(eih, token_hash);
                }
            }
            if let Some(ref hy2) = grant.hy2_auth_token {
                let h = hash_str_token(hy2);
                let overwrite = self
                    .by_hy2_hash
                    .get(&h)
                    .is_none_or(|prev_h| has_raw && !self.raw_token_by_hash.contains_key(prev_h));
                if overwrite {
                    self.by_hy2_hash.insert(h, token_hash);
                }
            }
        }
    }

    fn validate_grant_constraints<'a>(
        &self,
        grant: &'a UserVpnGrant,
        cred_rev: u64,
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
        now_ms: i64,
    ) -> Result<&'a UserVpnGrant, MhvfStatus> {
        if let Some(&min_rev) = self.min_rev_by_user.get(&grant.user_id)
            && (cred_rev < min_rev || grant.credential_rev < min_rev)
        {
            return Err(MhvfStatus::Unauthorized);
        }
        if cred_rev < grant.credential_rev {
            return Err(MhvfStatus::Unauthorized);
        }
        if grant.expires_at_ms > 0 && now_ms >= grant.expires_at_ms {
            return Err(MhvfStatus::Unauthorized);
        }
        if let Some(exit_id) = required_exit_id
            && !grant.allowed_exit_ids.contains(exit_id)
        {
            return Err(MhvfStatus::ExitDenied);
        }
        if require_direct_exit && !grant.allow_direct_exit {
            return Err(MhvfStatus::Unauthorized);
        }
        Ok(grant)
    }

    fn is_grant_valid(
        &self,
        token_hash: &[u8; 32],
        cred_rev: u64,
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
        now_ms: i64,
    ) -> Result<&UserVpnGrant, MhvfStatus> {
        let Some(grant) = self.by_token_hash.get(token_hash) else {
            return Err(MhvfStatus::Unauthorized);
        };
        self.validate_grant_constraints(
            grant,
            cred_rev,
            required_exit_id,
            require_direct_exit,
            now_ms,
        )
    }

    fn is_active_flow_valid(
        &self,
        token_hash: &[u8; 32],
        user_id: &str,
        cred_rev: u64,
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
        now_ms: i64,
    ) -> Result<&UserVpnGrant, MhvfStatus> {
        let grant = self
            .by_token_hash
            .get(token_hash)
            .or_else(|| self.by_user_id.get(user_id))
            .ok_or(MhvfStatus::Unauthorized)?;
        self.validate_grant_constraints(
            grant,
            cred_rev,
            required_exit_id,
            require_direct_exit,
            now_ms,
        )
    }

    fn is_authorized_public_transit_peer(&self, user_id: &str, peer_ip: IpAddr) -> bool {
        let norm = canonical_ip(peer_ip);
        if let Some(allowed) = self.authorized_entry_ips_by_user.get(user_id) {
            if allowed.contains(&norm) {
                return true;
            }
            if allowed.is_empty() {
                return false;
            }
            return self.transit_relay_ips.contains(&norm);
        }
        if self.has_per_user_entry_ips {
            return false;
        }
        self.transit_relay_ips.contains(&norm)
    }
}

/// Rev-fenced, lock-free-read authorization table (`ArcSwap` + `watch` cancellation)
/// deployed on Entry and Exit nodes, with an embedded zero-overhead
/// [`AccountQuotaEnforcer`] for Xboard-style speed limit, traffic quota, device limit,
/// concurrent flow cap, suspend/expiry, and usage accounting.
pub struct NodeAuthTable {
    snapshot: ArcSwap<AuthSnapshot>,
    write_lock: parking_lot::Mutex<()>,
    rev_tx: Arc<watch::Sender<u64>>,
    notify_seq: Arc<AtomicU64>,
    quota: Arc<AccountQuotaEnforcer>,
    carrier: Arc<NodeCarrierMeter>,
}

impl NodeAuthTable {
    pub fn new() -> Arc<Self> {
        let (rev_tx, _) = watch::channel(0u64);
        let rev_tx = Arc::new(rev_tx);
        let notify_seq = Arc::new(AtomicU64::new(0));
        let hook_tx = Arc::clone(&rev_tx);
        let hook_seq = Arc::clone(&notify_seq);
        let quota = AccountQuotaEnforcer::with_exhaustion_hook(Arc::new(move |_user_id| {
            let seq = hook_seq.fetch_add(1, Ordering::AcqRel).saturating_add(1);
            let _ = hook_tx.send(seq);
        }));
        let carrier_tx = Arc::clone(&rev_tx);
        let carrier_seq = Arc::clone(&notify_seq);
        let carrier = NodeCarrierMeter::with_hard_exhausted_hook(Arc::new(move || {
            let seq = carrier_seq.fetch_add(1, Ordering::AcqRel).saturating_add(1);
            let _ = carrier_tx.send(seq);
        }));
        Arc::new(Self {
            snapshot: ArcSwap::from_pointee(AuthSnapshot::default()),
            write_lock: parking_lot::Mutex::new(()),
            rev_tx,
            notify_seq,
            quota,
            carrier,
        })
    }

    #[inline]
    fn wake_watchers(&self) {
        let seq = self
            .notify_seq
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let _ = self.rev_tx.send(seq);
    }

    /// Access the embedded [`AccountQuotaEnforcer`].
    pub fn quota(&self) -> &Arc<AccountQuotaEnforcer> {
        &self.quota
    }

    /// Anchor authorization and expiry checks to the central server's UTC timestamp
    /// using this node's local monotonic clock (`Instant`), preventing wall-clock drift
    /// from causing premature rejection or overdue flow survival.
    pub fn sync_server_clock(&self, server_now_ms: i64) {
        self.quota.sync_server_clock(server_now_ms);
    }

    /// Effective current UTC Unix timestamp in milliseconds, derived from the
    /// server-clock monotonic anchor when synced (falling back to local wall clock).
    #[inline]
    pub fn effective_now_ms(&self) -> i64 {
        self.quota.effective_now_ms()
    }

    /// Access the independent Entry + Exit physical [`NodeCarrierMeter`].
    pub fn carrier_meter(&self) -> &Arc<NodeCarrierMeter> {
        &self.carrier
    }

    /// Update node-level physical carrier quota policy pushed via `VpnNodeAuthTable`.
    pub fn update_carrier_quota(
        &self,
        billing_mode: CarrierBillingMode,
        hard_remaining_bytes: Option<u64>,
        hard_exhausted: bool,
    ) {
        self.carrier
            .update_carrier_quota(billing_mode, hard_remaining_bytes, hard_exhausted);
        if self.carrier.is_carrier_hard_exhausted() {
            self.wake_watchers();
        }
    }

    /// Returns `true` immediately when this VPS has hit its physical carrier hard limit.
    #[inline]
    pub fn is_carrier_hard_exhausted(&self) -> bool {
        self.carrier.is_carrier_hard_exhausted()
    }

    /// Record physical carrier `(uplink, downlink)` bytes forwarded by this Entry or Exit node.
    #[inline]
    pub fn record_carrier_bytes(&self, uplink: u64, downlink: u64) -> bool {
        self.carrier.record_carrier_bytes(uplink, downlink)
    }

    /// Atomically drain non-zero physical `(uplink_bytes, downlink_bytes)` delta since last drain.
    pub fn drain_carrier_delta(&self) -> Option<(u64, u64)> {
        self.carrier.drain_carrier_delta()
    }

    pub fn table_version(&self) -> u64 {
        self.snapshot.load().table_version
    }

    /// Insert or update a user grant keyed by `SHA256(user_token)`.
    /// Respects monotonic per-user revision fencing.
    pub fn upsert_grant(&self, token_hash: [u8; 32], grant: UserVpnGrant) {
        self.upsert_grant_inner(token_hash, None, grant, None);
    }

    /// Insert or update a user grant alongside Xboard [`UserQuotaLimits`].
    /// Respects monotonic per-user revision fencing for both grant and limits.
    pub fn upsert_grant_with_limits(
        &self,
        token_hash: [u8; 32],
        grant: UserVpnGrant,
        limits: UserQuotaLimits,
    ) {
        self.upsert_grant_inner(token_hash, None, grant, Some(limits));
    }

    /// Convenience helper that hashes `user_token`, auto-populates derived VLESS UUID,
    /// Shadowsocks-2022 `uPSK`, and Hysteria2 auth token when omitted, and caches the
    /// raw token for Entry -> Exit `MHVF1` relay forwarding.
    pub fn upsert_with_raw_token(&self, user_token: &[u8; 32], mut grant: UserVpnGrant) {
        if grant.vless_uuid.is_none() {
            grant.vless_uuid = Some(derive_vless_uuid(user_token));
        }
        if grant.ss2022_user_psk.is_none() {
            grant.ss2022_user_psk = Some(derive_ss2022_user_psk(user_token));
        }
        if grant.hy2_auth_token.is_none() {
            grant.hy2_auth_token = Some(derive_hy2_auth_token(user_token));
        }
        let token_hash = hash_user_token(user_token);
        self.upsert_grant_inner(token_hash, Some(*user_token), grant, None);
    }

    /// Convenience helper combining [`Self::upsert_with_raw_token`] with Xboard [`UserQuotaLimits`].
    /// Respects monotonic per-user revision fencing for both grant and limits.
    pub fn upsert_with_raw_token_and_limits(
        &self,
        user_token: &[u8; 32],
        mut grant: UserVpnGrant,
        limits: UserQuotaLimits,
    ) {
        if grant.vless_uuid.is_none() {
            grant.vless_uuid = Some(derive_vless_uuid(user_token));
        }
        if grant.ss2022_user_psk.is_none() {
            grant.ss2022_user_psk = Some(derive_ss2022_user_psk(user_token));
        }
        if grant.hy2_auth_token.is_none() {
            grant.hy2_auth_token = Some(derive_hy2_auth_token(user_token));
        }
        let token_hash = hash_user_token(user_token);
        self.upsert_grant_inner(token_hash, Some(*user_token), grant, Some(limits));
    }

    /// Update Xboard [`UserQuotaLimits`] for `user_id` live; immediately wakes
    /// active flow watchers so suspension, quota exhaustion, shortened expiry
    /// deadlines, and lowered `max_concurrent_flows` take effect immediately.
    pub fn set_user_limits(&self, user_id: impl Into<String>, limits: UserQuotaLimits) {
        let _ = self.quota.set_user_limits(user_id, limits);
        self.wake_watchers();
    }

    /// Enforce all per-account Xboard anti-abuse checks and acquire an RAII [`ActiveFlowPermit`].
    pub fn check_and_acquire_flow(
        &self,
        user_id: &str,
        client_ip: Option<IpAddr>,
    ) -> std::result::Result<ActiveFlowPermit, FlowRejectReason> {
        self.quota.check_and_acquire_flow(user_id, client_ip)
    }

    /// Atomically drain non-zero per-user TX/RX usage deltas (for periodic 30 s server reporting).
    pub fn drain_usage_deltas(&self) -> Vec<UserUsageDelta> {
        self.quota.drain_usage_deltas()
    }

    fn upsert_grant_inner(
        &self,
        token_hash: [u8; 32],
        raw_token: Option<[u8; 32]>,
        grant: UserVpnGrant,
        limits: Option<UserQuotaLimits>,
    ) {
        let _g = self.write_lock.lock();
        let mut next = (**self.snapshot.load()).clone();
        let cur_min = next
            .min_rev_by_user
            .get(&grant.user_id)
            .copied()
            .unwrap_or(0);
        if grant.credential_rev < cur_min {
            // Stale revision rejected by monotonic fence!
            return;
        }
        if let Some(lim) = limits {
            self.quota.set_user_limits(grant.user_id.clone(), lim);
        }
        next.min_rev_by_user
            .insert(grant.user_id.clone(), grant.credential_rev);
        let uid = grant.user_id.clone();
        next.by_token_hash.insert(token_hash, grant);
        if let Some(raw) = raw_token {
            next.raw_token_by_hash.insert(token_hash, raw);
            next.raw_token_by_user.insert(uid, raw);
        }
        next.rebuild_secondary_indexes();
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Atomically replace the table from a control-plane sync snapshot while preserving
    /// monotonic per-user `credential_rev` fences and waking all active flow watchers.
    pub fn replace_all(&self, entries: Vec<([u8; 32], Option<[u8; 32]>, UserVpnGrant)>) {
        self.replace_all_inner(
            entries
                .into_iter()
                .map(|(h, r, g)| (h, r, g, None, None))
                .collect(),
            false,
            |canonical| canonical.clone(),
        );
    }

    /// Atomically replace the table AND update per-user Xboard [`UserQuotaLimits`]
    /// from a control-plane `VpnNodeAuthTable` sync snapshot while preserving monotonic
    /// `credential_rev` fences and undrained usage counters.
    pub fn replace_all_with_limits(
        &self,
        entries: Vec<([u8; 32], Option<[u8; 32]>, UserVpnGrant, UserQuotaLimits)>,
    ) {
        self.replace_all_inner(
            entries
                .into_iter()
                .map(|(h, r, g, l)| (h, r, g, Some(l), None))
                .collect(),
            false,
            |canonical| canonical.clone(),
        );
    }

    /// Atomically replace the table, Xboard [`UserQuotaLimits`], AND per-user
    /// `authorized_entry_ips` (overlay IPs of Entry nodes granted to each user)
    /// so Exit nodes can cryptographically distinguish Entry-relayed `MHVF1` flows
    /// from direct client connections when `allow_direct_exit == false`.
    pub fn replace_all_with_limits_and_entries(
        &self,
        entries: Vec<(
            [u8; 32],
            Option<[u8; 32]>,
            UserVpnGrant,
            UserQuotaLimits,
            HashSet<IpAddr>,
        )>,
    ) {
        self.replace_all_inner(
            entries
                .into_iter()
                .map(|(h, r, g, l, eips)| (h, r, g, Some(l), Some(eips)))
                .collect(),
            true,
            |canonical| canonical.clone(),
        );
    }

    /// Atomically replace the table, Xboard [`UserQuotaLimits`], AND per-user canonical
    /// Entry overlay IPs while running `expand_entry_ips` (e.g. live `mh-kwg0` fast-lane
    /// peer IP resolution) INSIDE `self.write_lock` ONLY over revision-accepted and
    /// preserved canonical Entry IPs (`P1-R3-2`, `P1-R3-3`).
    #[allow(clippy::type_complexity)]
    pub fn replace_all_with_limits_and_expanded_entries<F>(
        &self,
        entries: Vec<(
            [u8; 32],
            Option<[u8; 32]>,
            UserVpnGrant,
            UserQuotaLimits,
            HashSet<IpAddr>,
        )>,
        expand_entry_ips: F,
    ) where
        F: Fn(&HashSet<IpAddr>) -> HashSet<IpAddr>,
    {
        self.replace_all_inner(
            entries
                .into_iter()
                .map(|(h, r, g, l, eips)| (h, r, g, Some(l), Some(eips)))
                .collect(),
            true,
            expand_entry_ips,
        );
    }

    /// Replace the server-compiled multi-hop [`VpnCompiledTransitRoute`] table on this
    /// node atomically and wake all active [`FlowRevokeWatch`] listeners so flows using
    /// removed or superseded routes terminate immediately!
    pub fn set_transit_routes(&self, routes: Vec<VpnCompiledTransitRoute>) {
        let _g = self.write_lock.lock();
        let mut next = (**self.snapshot.load()).clone();
        let mut map = HashMap::with_capacity(routes.len());
        for r in routes {
            let key = TransitRouteKey {
                route_id: r.route_id.clone(),
                policy_rev: r.policy_rev,
                hop_index: r.hop_index,
                hop_node_id: r.hop_node_id.clone(),
                exit_node_id: r.exit_node_id.clone(),
            };
            map.insert(key, r);
        }
        next.transit_routes = map;
        next.has_transit_routes_table = true;
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Look up a compiled multi-hop transit route matching `(route_id, policy_rev,
    /// hop_index, hop_node_id, exit_node_id)`.
    pub fn lookup_transit_route(
        &self,
        route_id: &str,
        policy_rev: u64,
        hop_index: u8,
        hop_node_id: &str,
        exit_node_id: &str,
    ) -> Option<VpnCompiledTransitRoute> {
        let snap = self.snapshot.load();
        let key = TransitRouteKey {
            route_id: route_id.to_string(),
            policy_rev,
            hop_index,
            hop_node_id: hop_node_id.to_string(),
            exit_node_id: exit_node_id.to_string(),
        };
        snap.transit_routes.get(&key).cloned()
    }

    /// Whether `set_transit_routes` has been configured on this [`NodeAuthTable`].
    pub fn has_transit_routes_table(&self) -> bool {
        self.snapshot.load().has_transit_routes_table
    }

    /// Whether this node currently holds any compiled hop-0 (`hop_index == 0`, non-final)
    /// transit routes for `hop_node_id`.
    pub fn has_hop0_chain_routes(&self, hop_node_id: &str) -> bool {
        let snap = self.snapshot.load();
        snap.transit_routes
            .values()
            .any(|r| r.hop_index == 0 && !r.is_final_exit && r.hop_node_id == hop_node_id)
    }

    /// Whether `user_id` is authorized to forward transit/chain traffic through this node.
    /// Defaults to `true` unless the node auth sync explicitly scoped this user as exit-only
    /// (e.g. a `Both` node where the user has no Entry grant and therefore no `relay_token_hex`).
    pub fn user_can_forward(&self, user_id: &str) -> bool {
        let snap = self.snapshot.load();
        snap.can_forward_by_user
            .get(user_id)
            .copied()
            .unwrap_or(true)
    }

    /// Configure trusted HarborFabric / Entry transit relay IPs (overlay + public IPs
    /// of active tenant Entry/Both nodes) for L4-forwarded public ingress flows.
    pub fn set_transit_relay_ips(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let _g = self.write_lock.lock();
        let mut next = (**self.snapshot.load()).clone();
        next.transit_relay_ips = ips.into_iter().map(canonical_ip).collect();
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Returns `true` when `peer_ip` is an authorized Entry or managed HarborFabric
    /// transit relay IP for `user_id` on a public ingress listener (SS2022/REALITY/Hy2).
    pub fn is_authorized_public_transit_peer(&self, user_id: &str, peer_ip: IpAddr) -> bool {
        self.snapshot
            .load()
            .is_authorized_public_transit_peer(user_id, peer_ip)
    }

    /// Configure the authorized Entry node overlay IPs for a single user (useful for tests).
    pub fn set_user_authorized_entry_ips(
        &self,
        user_id: impl Into<String>,
        ips: impl IntoIterator<Item = IpAddr>,
    ) {
        let _g = self.write_lock.lock();
        let mut next = (**self.snapshot.load()).clone();
        let norm: HashSet<IpAddr> = ips.into_iter().map(canonical_ip).collect();
        let uid = user_id.into();
        next.canonical_entry_ips_by_user
            .insert(uid.clone(), norm.clone());
        next.authorized_entry_ips_by_user.insert(uid, norm);
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Atomically recompute and refresh per-user `authorized_entry_ips` INSIDE
    /// `self.write_lock` strictly from the revision-fenced `canonical_entry_ips_by_user`
    /// stored in the current snapshot (never touching grants, `min_rev_by_user`,
    /// `revoke_user_exit` revocations, quotas, or transit routes) (`P1-R3-2`, `P1-R3-3`).
    /// Returns `true` iff the effective per-user entry IP map changed.
    pub fn refresh_authorized_entry_ips_from_canonical<F>(&self, expand_entry_ips: F) -> bool
    where
        F: Fn(&HashSet<IpAddr>) -> HashSet<IpAddr>,
    {
        let _g = self.write_lock.lock();
        let prev = self.snapshot.load();
        if !prev.has_per_user_entry_ips || prev.canonical_entry_ips_by_user.is_empty() {
            return false;
        }
        let next_map: HashMap<String, HashSet<IpAddr>> = prev
            .canonical_entry_ips_by_user
            .iter()
            .map(|(uid, canonical_ips)| {
                (
                    uid.clone(),
                    expand_entry_ips(canonical_ips)
                        .into_iter()
                        .map(canonical_ip)
                        .collect(),
                )
            })
            .collect();
        if prev.authorized_entry_ips_by_user == next_map {
            return false;
        }
        let mut next = (**prev).clone();
        next.authorized_entry_ips_by_user = next_map;
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
        true
    }

    /// Atomically refresh per-user `authorized_entry_ips` (e.g. when `mh-kwg0` fast-lane
    /// peer availability changes) WITHOUT modifying user grants, `min_rev_by_user`,
    /// `revoke_user_exit` revocations, quotas, or transit routes (`P1-R2-5`).
    /// Returns `true` iff the effective per-user entry IP map changed.
    pub fn replace_authorized_entry_ips_by_user(
        &self,
        entry_ips_by_user: HashMap<String, HashSet<IpAddr>>,
    ) -> bool {
        let _g = self.write_lock.lock();
        let prev = self.snapshot.load();
        if !prev.has_per_user_entry_ips {
            return false;
        }
        let next_map: HashMap<String, HashSet<IpAddr>> = entry_ips_by_user
            .into_iter()
            .map(|(uid, ips)| (uid, ips.into_iter().map(canonical_ip).collect()))
            .collect();
        if prev.authorized_entry_ips_by_user == next_map {
            return false;
        }
        let mut next = (**prev).clone();
        next.authorized_entry_ips_by_user = next_map;
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
        true
    }

    /// Check whether `peer_ip` is an authorized Entry node overlay IP for the user
    /// identified by `user_token`.
    /// Returns `Some(bool)` when per-user Entry IP metadata is configured, or `None`
    /// when callers should fall back to router-level `authorized_entry_ips`.
    pub fn is_authorized_entry_ip_for_token(
        &self,
        user_token: &[u8; 32],
        peer_ip: IpAddr,
    ) -> Option<bool> {
        let token_hash = hash_user_token(user_token);
        let snap = self.snapshot.load();
        let grant = snap.by_token_hash.get(&token_hash)?;
        let norm = canonical_ip(peer_ip);
        if let Some(allowed) = snap.authorized_entry_ips_by_user.get(&grant.user_id) {
            return Some(allowed.contains(&norm));
        }
        if snap.has_per_user_entry_ips {
            return Some(false);
        }
        None
    }

    /// Returns `true` if `user_token` + `cred_rev` is otherwise valid on `required_exit_id`
    /// and ONLY failed because `allow_direct_exit == false`.
    pub fn is_direct_exit_blocked(
        &self,
        user_token: &[u8; 32],
        cred_rev: u64,
        required_exit_id: Option<&str>,
    ) -> bool {
        let token_hash = hash_user_token(user_token);
        let now = self.effective_now_ms();
        let snap = self.snapshot.load();
        match snap.is_grant_valid(&token_hash, cred_rev, required_exit_id, false, now) {
            Ok(grant) => !grant.allow_direct_exit,
            Err(_) => false,
        }
    }

    fn replace_all_inner<F>(
        &self,
        entries: Vec<(
            [u8; 32],
            Option<[u8; 32]>,
            UserVpnGrant,
            Option<UserQuotaLimits>,
            Option<HashSet<IpAddr>>,
        )>,
        has_per_user_entry_ips: bool,
        expand_entry_ips: F,
    ) where
        F: Fn(&HashSet<IpAddr>) -> HashSet<IpAddr>,
    {
        let _g = self.write_lock.lock();
        let prev = self.snapshot.load();
        let mut next = AuthSnapshot {
            table_version: prev.table_version.saturating_add(1),
            min_rev_by_user: prev.min_rev_by_user.clone(),
            by_token_hash: HashMap::with_capacity(entries.len()),
            raw_token_by_hash: HashMap::new(),
            raw_token_by_user: HashMap::new(),
            by_user_id: HashMap::new(),
            by_vless_uuid: HashMap::new(),
            by_ss2022_eih: HashMap::new(),
            by_hy2_hash: HashMap::new(),
            canonical_entry_ips_by_user: HashMap::new(),
            authorized_entry_ips_by_user: HashMap::new(),
            has_per_user_entry_ips,
            can_forward_by_user: HashMap::new(),
            transit_routes: prev.transit_routes.clone(),
            has_transit_routes_table: prev.has_transit_routes_table,
            transit_relay_ips: prev.transit_relay_ips.clone(),
        };

        let mut stale_users: HashSet<String> = HashSet::new();
        let mut fresh_users: HashSet<String> = HashSet::new();
        let mut accepted_rev_by_user: HashMap<String, u64> = HashMap::new();

        for (token_hash, raw_token, grant, limits, entry_ips) in entries {
            let min_rev = next
                .min_rev_by_user
                .get(&grant.user_id)
                .copied()
                .unwrap_or(0);
            if grant.credential_rev < min_rev {
                stale_users.insert(grant.user_id);
                continue;
            }
            fresh_users.insert(grant.user_id.clone());
            let prev_batch_rev = accepted_rev_by_user.insert(
                grant.user_id.clone(),
                grant.credential_rev,
            );
            if let Some(lim) = limits {
                self.quota.set_user_limits(grant.user_id.clone(), lim);
            }
            if let Some(eips) = entry_ips {
                let norm: HashSet<IpAddr> = eips.into_iter().map(canonical_ip).collect();
                let entry_set = next
                    .canonical_entry_ips_by_user
                    .entry(grant.user_id.clone())
                    .or_default();
                if prev_batch_rev.is_some_and(|r| grant.credential_rev > r) {
                    entry_set.clear();
                }
                entry_set.extend(norm);
            }
            if has_per_user_entry_ips {
                // On `replace_all_with_limits_and_entries` (populated from `VpnNodeAuthTablePayload`),
                // `raw_token.is_some()` holds iff the server granted `can_use_as_entry` on this node.
                // Merge with `|=`: the current-day row carries `raw_token`, while overlap rows pass
                // `None` and must not clear `true`.
                let entry_flag = next
                    .can_forward_by_user
                    .entry(grant.user_id.clone())
                    .or_insert(false);
                if raw_token.is_some() {
                    *entry_flag = true;
                }
            }
            next.min_rev_by_user
                .insert(grant.user_id.clone(), grant.credential_rev);
            let uid = grant.user_id.clone();
            next.by_token_hash.insert(token_hash, grant);
            if let Some(raw) = raw_token {
                next.raw_token_by_hash.insert(token_hash, raw);
                next.raw_token_by_user.insert(uid, raw);
            }
        }

        // Preserve newer active entries from `prev` when an out-of-order delayed refresh
        // arrives carrying a stale `credential_rev < min_rev` for a user (never affects
        // genuine user removal or `revoke_user`, where either `uid` is absent from
        // `stale_users` or `prev` already holds no active entries for `uid`).
        for uid in stale_users {
            if fresh_users.contains(&uid) {
                continue;
            }
            let min_rev = next.min_rev_by_user.get(&uid).copied().unwrap_or(0);
            for (&h, g) in &prev.by_token_hash {
                if g.user_id == uid && g.credential_rev >= min_rev {
                    next.by_token_hash.insert(h, g.clone());
                    if let Some(&raw) = prev.raw_token_by_hash.get(&h) {
                        next.raw_token_by_hash.insert(h, raw);
                    }
                }
            }
            if let Some(&raw) = prev.raw_token_by_user.get(&uid) {
                next.raw_token_by_user.insert(uid.clone(), raw);
            }
            if let Some(cips) = prev.canonical_entry_ips_by_user.get(&uid) {
                next.canonical_entry_ips_by_user
                    .insert(uid.clone(), cips.clone());
            } else if let Some(eips) = prev.authorized_entry_ips_by_user.get(&uid) {
                next.authorized_entry_ips_by_user
                    .insert(uid.clone(), eips.clone());
            }
            if has_per_user_entry_ips
                && let Some(&can_fwd) = prev.can_forward_by_user.get(&uid)
            {
                next.can_forward_by_user.insert(uid, can_fwd);
            }
        }
        // Derive effective `authorized_entry_ips_by_user` INSIDE `self.write_lock` strictly
        // from revision-accepted & preserved `canonical_entry_ips_by_user` (`P1-R3-2`, `P1-R3-3`).
        for (uid, canonical_ips) in &next.canonical_entry_ips_by_user {
            let expanded: HashSet<IpAddr> = expand_entry_ips(canonical_ips)
                .into_iter()
                .map(canonical_ip)
                .collect();
            next.authorized_entry_ips_by_user
                .insert(uid.clone(), expanded);
        }
        next.rebuild_secondary_indexes();
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Immediately revoke all tokens for `user_id`, advance the monotonic rev fence,
    /// and cancel all active flows belonging to `user_id`!
    pub fn revoke_user(&self, user_id: &str) {
        let _g = self.write_lock.lock();
        let mut next = (**self.snapshot.load()).clone();
        let mut max_rev = next.min_rev_by_user.get(user_id).copied().unwrap_or(0);
        let removed_hashes: Vec<[u8; 32]> = next
            .by_token_hash
            .iter()
            .filter(|(_, g)| g.user_id == user_id)
            .map(|(&h, g)| {
                max_rev = max_rev.max(g.credential_rev);
                h
            })
            .collect();
        for h in removed_hashes {
            next.by_token_hash.remove(&h);
            next.raw_token_by_hash.remove(&h);
        }
        next.raw_token_by_user.remove(user_id);
        next.canonical_entry_ips_by_user.remove(user_id);
        next.authorized_entry_ips_by_user.remove(user_id);
        next.min_rev_by_user
            .insert(user_id.to_string(), max_rev.saturating_add(1));
        next.rebuild_secondary_indexes();
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Immediately revoke `exit_id` for a specific `user_id` and cancel active flows
    /// targeting `(user_id, exit_id)`.
    pub fn revoke_user_exit(&self, user_id: &str, exit_id: &str) {
        let _g = self.write_lock.lock();
        let mut next = (**self.snapshot.load()).clone();
        for grant in next.by_token_hash.values_mut() {
            if grant.user_id == user_id {
                grant.allowed_exit_ids.remove(exit_id);
            }
        }
        next.rebuild_secondary_indexes();
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Immediately revoke `exit_id` for all users and cancel active flows to it.
    pub fn revoke_exit_globally(&self, exit_id: &str) {
        let _g = self.write_lock.lock();
        let mut next = (**self.snapshot.load()).clone();
        for grant in next.by_token_hash.values_mut() {
            grant.allowed_exit_ids.remove(exit_id);
        }
        next.rebuild_secondary_indexes();
        next.table_version = next.table_version.saturating_add(1);
        self.snapshot.store(Arc::new(next));
        self.wake_watchers();
    }

    /// Authenticate an `MHVF1` request and return an active [`FlowRevokeWatch`].
    pub fn authenticate_mhvf(
        self: &Arc<Self>,
        user_token: &[u8; 32],
        cred_rev: u64,
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        if self.carrier.is_carrier_hard_exhausted() {
            return Err(MhvfStatus::DialFailed);
        }
        let token_hash = hash_user_token(user_token);
        let now = self.effective_now_ms();
        let snap = self.snapshot.load();
        let grant = snap.is_grant_valid(
            &token_hash,
            cred_rev,
            required_exit_id,
            require_direct_exit,
            now,
        )?;
        if let Err(reason) = self.quota.check_user_allowed(&grant.user_id, now) {
            return Err(reason.to_mhvf_status());
        }
        let user = AuthenticatedUser {
            user_id: grant.user_id.clone(),
            token_hash,
            credential_rev: cred_rev,
            allowed_exit_ids: grant.allowed_exit_ids.clone(),
            allow_direct_exit: grant.allow_direct_exit,
            raw_user_token: Some(*user_token),
        };
        let watch = FlowRevokeWatch {
            table: Arc::clone(self),
            rx: self.rev_tx.subscribe(),
            token_hash,
            user_id: grant.user_id.clone(),
            cred_rev,
            required_exit_id: required_exit_id.map(str::to_string),
            require_direct_exit,
            required_chain_route: None,
            evicted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        Ok((user, watch))
    }

    /// Authenticate a VLESS UUID against the rev-fenced table.
    pub fn authenticate_vless_uuid(
        self: &Arc<Self>,
        uuid: &[u8; 16],
        required_exit_id: Option<&str>,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        self.authenticate_vless_uuid_checked(uuid, required_exit_id, false)
    }

    /// Authenticate a VLESS UUID enforcing `require_direct_exit` for direct Exit connections.
    pub fn authenticate_vless_uuid_checked(
        self: &Arc<Self>,
        uuid: &[u8; 16],
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        let snap = self.snapshot.load();
        let Some(&token_hash) = snap.by_vless_uuid.get(uuid) else {
            return Err(MhvfStatus::Unauthorized);
        };
        self.authenticate_by_hash_with_peer(
            &snap,
            token_hash,
            required_exit_id,
            require_direct_exit,
            None,
        )
    }

    /// Authenticate a VLESS UUID from `peer_ip`, waiving `require_direct_exit` ONLY when
    /// `peer_ip` is an authorized Entry/HarborFabric transit relay for that user.
    pub fn authenticate_vless_uuid_for_peer(
        self: &Arc<Self>,
        uuid: &[u8; 16],
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
        peer_ip: IpAddr,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        let snap = self.snapshot.load();
        let Some(&token_hash) = snap.by_vless_uuid.get(uuid) else {
            return Err(MhvfStatus::Unauthorized);
        };
        self.authenticate_by_hash_with_peer(
            &snap,
            token_hash,
            required_exit_id,
            require_direct_exit,
            Some(peer_ip),
        )
    }

    /// Authenticate a Hysteria2 `Hysteria-Auth` token against the rev-fenced table.
    pub fn authenticate_hy2_token(
        self: &Arc<Self>,
        auth_token: &str,
        required_exit_id: Option<&str>,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        self.authenticate_hy2_token_checked(auth_token, required_exit_id, false)
    }

    /// Authenticate a Hysteria2 token enforcing `require_direct_exit` for direct Exit connections.
    pub fn authenticate_hy2_token_checked(
        self: &Arc<Self>,
        auth_token: &str,
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        let snap = self.snapshot.load();
        let h = hash_str_token(auth_token);
        let Some(&token_hash) = snap.by_hy2_hash.get(&h) else {
            return Err(MhvfStatus::Unauthorized);
        };
        self.authenticate_by_hash_with_peer(
            &snap,
            token_hash,
            required_exit_id,
            require_direct_exit,
            None,
        )
    }

    /// Authenticate a Hysteria2 token from `peer_ip`, waiving `require_direct_exit` ONLY when
    /// `peer_ip` is an authorized Entry/HarborFabric transit relay for that user.
    pub fn authenticate_hy2_token_for_peer(
        self: &Arc<Self>,
        auth_token: &str,
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
        peer_ip: IpAddr,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        let snap = self.snapshot.load();
        let h = hash_str_token(auth_token);
        let Some(&token_hash) = snap.by_hy2_hash.get(&h) else {
            return Err(MhvfStatus::Unauthorized);
        };
        self.authenticate_by_hash_with_peer(
            &snap,
            token_hash,
            required_exit_id,
            require_direct_exit,
            Some(peer_ip),
        )
    }

    /// Authenticate a Shadowsocks-2022 multi-user EIH identity hash (`BLAKE3(uPSK)[0..16]`).
    /// Returns `(AuthenticatedUser, user_psk, FlowRevokeWatch)`.
    pub fn authenticate_ss2022_eih(
        self: &Arc<Self>,
        eih_hash: &[u8; 16],
        required_exit_id: Option<&str>,
    ) -> std::result::Result<(AuthenticatedUser, [u8; 32], FlowRevokeWatch), MhvfStatus> {
        self.authenticate_ss2022_eih_checked(eih_hash, required_exit_id, false)
    }

    /// Authenticate a Shadowsocks-2022 EIH hash enforcing `require_direct_exit` for direct Exit connections.
    pub fn authenticate_ss2022_eih_checked(
        self: &Arc<Self>,
        eih_hash: &[u8; 16],
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
    ) -> std::result::Result<(AuthenticatedUser, [u8; 32], FlowRevokeWatch), MhvfStatus> {
        let snap = self.snapshot.load();
        let Some(&token_hash) = snap.by_ss2022_eih.get(eih_hash) else {
            return Err(MhvfStatus::Unauthorized);
        };
        let (user, watch) = self.authenticate_by_hash_with_peer(
            &snap,
            token_hash,
            required_exit_id,
            require_direct_exit,
            None,
        )?;
        let upsk = snap
            .by_token_hash
            .get(&token_hash)
            .and_then(|g| g.ss2022_user_psk)
            .ok_or(MhvfStatus::Unauthorized)?;
        Ok((user, upsk, watch))
    }

    /// Authenticate a Shadowsocks-2022 EIH hash from `peer_ip`, waiving `require_direct_exit`
    /// ONLY when `peer_ip` is an authorized Entry/HarborFabric transit relay for that user.
    pub fn authenticate_ss2022_eih_for_peer(
        self: &Arc<Self>,
        eih_hash: &[u8; 16],
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
        peer_ip: IpAddr,
    ) -> std::result::Result<(AuthenticatedUser, [u8; 32], FlowRevokeWatch), MhvfStatus> {
        let snap = self.snapshot.load();
        let Some(&token_hash) = snap.by_ss2022_eih.get(eih_hash) else {
            return Err(MhvfStatus::Unauthorized);
        };
        let (user, watch) = self.authenticate_by_hash_with_peer(
            &snap,
            token_hash,
            required_exit_id,
            require_direct_exit,
            Some(peer_ip),
        )?;
        let upsk = snap
            .by_token_hash
            .get(&token_hash)
            .and_then(|g| g.ss2022_user_psk)
            .ok_or(MhvfStatus::Unauthorized)?;
        Ok((user, upsk, watch))
    }

    fn authenticate_by_hash_with_peer(
        self: &Arc<Self>,
        snap: &AuthSnapshot,
        token_hash: [u8; 32],
        required_exit_id: Option<&str>,
        require_direct_exit: bool,
        peer_ip: Option<IpAddr>,
    ) -> std::result::Result<(AuthenticatedUser, FlowRevokeWatch), MhvfStatus> {
        if self.carrier.is_carrier_hard_exhausted() {
            return Err(MhvfStatus::DialFailed);
        }
        let Some(existing) = snap.by_token_hash.get(&token_hash) else {
            return Err(MhvfStatus::Unauthorized);
        };
        let effective_require_direct = if require_direct_exit {
            !peer_ip
                .is_some_and(|ip| snap.is_authorized_public_transit_peer(&existing.user_id, ip))
        } else {
            false
        };
        let cred_rev = existing.credential_rev;
        let now = self.effective_now_ms();
        let grant = snap.is_grant_valid(
            &token_hash,
            cred_rev,
            required_exit_id,
            effective_require_direct,
            now,
        )?;
        if let Err(reason) = self.quota.check_user_allowed(&grant.user_id, now) {
            return Err(reason.to_mhvf_status());
        }
        let user = AuthenticatedUser {
            user_id: grant.user_id.clone(),
            token_hash,
            credential_rev: cred_rev,
            allowed_exit_ids: grant.allowed_exit_ids.clone(),
            allow_direct_exit: grant.allow_direct_exit,
            raw_user_token: snap
                .raw_token_by_hash
                .get(&token_hash)
                .or_else(|| snap.raw_token_by_user.get(&grant.user_id))
                .copied(),
        };
        let watch = FlowRevokeWatch {
            table: Arc::clone(self),
            rx: self.rev_tx.subscribe(),
            token_hash,
            user_id: grant.user_id.clone(),
            cred_rev,
            required_exit_id: required_exit_id.map(str::to_string),
            require_direct_exit: effective_require_direct,
            required_chain_route: None,
            evicted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        Ok((user, watch))
    }
}

/// Active-flow revocation watcher. Calling [`FlowRevokeWatch::cancelled`] resolves
/// immediately when the user, their credential rev, their target exit grant is revoked,
/// their account is suspended / quota exhausted / expired, their flow is evicted by a
/// lowered `max_concurrent_flows`, or their earliest `expires_at_ms` deadline elapses.
#[derive(Clone)]
pub struct FlowRevokeWatch {
    table: Arc<NodeAuthTable>,
    rx: watch::Receiver<u64>,
    token_hash: [u8; 32],
    user_id: String,
    cred_rev: u64,
    required_exit_id: Option<String>,
    require_direct_exit: bool,
    required_chain_route: Option<TransitRouteKey>,
    evicted: Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for FlowRevokeWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowRevokeWatch")
            .field("cred_rev", &self.cred_rev)
            .field("required_exit_id", &self.required_exit_id)
            .field("require_direct_exit", &self.require_direct_exit)
            .field("has_chain_route", &self.required_chain_route.is_some())
            .finish()
    }
}

impl FlowRevokeWatch {
    /// Narrow this watcher to enforce a specific resolved exit ID and/or direct-exit
    /// requirement (e.g. after inspecting a stream target on a Hybrid/Entry ingress node).
    pub fn narrow_scope(&mut self, required_exit_id: Option<String>, require_direct_exit: bool) {
        if required_exit_id.is_some() {
            self.required_exit_id = required_exit_id;
        }
        if require_direct_exit {
            self.require_direct_exit = true;
        }
    }

    /// Bind this watcher to a compiled multi-hop transit route so deleting or advancing
    /// the policy revision immediately terminates active flows using the old route.
    pub fn bind_chain_route(
        &mut self,
        route_id: String,
        policy_rev: u64,
        hop_index: u8,
        hop_node_id: String,
        exit_node_id: String,
    ) {
        self.required_chain_route = Some(TransitRouteKey {
            route_id,
            policy_rev,
            hop_index,
            hop_node_id,
            exit_node_id,
        });
    }

    /// Return the earliest positive Unix-ms expiry deadline across the active grant
    /// (`UserVpnGrant.expires_at_ms`) and per-account quota limits (`account_expires_at_ms`).
    fn earliest_expiry_ms(&self) -> Option<i64> {
        let snap = self.table.snapshot.load();
        let grant_exp = snap
            .by_token_hash
            .get(&self.token_hash)
            .or_else(|| snap.by_user_id.get(&self.user_id))
            .map(|g| g.expires_at_ms)
            .filter(|&ms| ms > 0);
        let acct_exp = self.table.quota.account_expires_at_ms(&self.user_id);
        match (grant_exp, acct_exp) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        if self.evicted.load(Ordering::Acquire) {
            return false;
        }
        if self.table.is_carrier_hard_exhausted() {
            return false;
        }
        let now = self.table.effective_now_ms();
        let snap = self.table.snapshot.load();
        let Ok(grant) = snap.is_active_flow_valid(
            &self.token_hash,
            &self.user_id,
            self.cred_rev,
            self.required_exit_id.as_deref(),
            self.require_direct_exit,
            now,
        ) else {
            return false;
        };
        if let Some(ref key) = self.required_chain_route {
            if snap.has_transit_routes_table && !snap.transit_routes.contains_key(key) {
                return false;
            }
        }
        if self.table.quota.check_user_allowed(&grant.user_id, now).is_err() {
            return false;
        }
        if self.table.quota.try_claim_excess_flow_eviction(&grant.user_id) {
            self.evicted.store(true, Ordering::Release);
            return false;
        }
        true
    }

    /// Resolves as soon as this flow's authorization is revoked, suspended,
    /// quota-exhausted, evicted by a lowered `max_concurrent_flows`, or reaches
    /// its earliest `expires_at_ms` deadline — even when completely idle.
    pub async fn cancelled(&mut self) {
        const MAX_SLEEP_CHUNK_MS: u64 = 86_400_000;
        loop {
            if !self.is_valid() {
                return;
            }
            if let Some(deadline_ms) = self.earliest_expiry_ms() {
                let now_ms = self.table.effective_now_ms();
                if now_ms >= deadline_ms {
                    return;
                }
                let remaining_ms = (deadline_ms - now_ms) as u64;
                let sleep_until = tokio::time::Instant::now()
                    + std::time::Duration::from_millis(remaining_ms.min(MAX_SLEEP_CHUNK_MS));
                tokio::select! {
                    changed = self.rx.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep_until(sleep_until) => {}
                }
            } else if self.rx.changed().await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn mhvf1_request_response_and_udp_frame_roundtrip() {
        let token = [0xABu8; 32];
        let req = MhvfRequest {
            cmd: MhvfCmd::TransitTcp,
            cred_rev: 42,
            user_token: token,
            target_exit_id: Some("exit-tokyo-01".to_string()),
            chain: None,
            target: TargetAddr::Domain("api.anthropic.com".to_string(), 443),
        };
        let wire = req.encode().unwrap();
        let mut cursor = std::io::Cursor::new(wire);
        let decoded = MhvfRequest::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded, req);

        let resp = MhvfResponse::err(MhvfStatus::ExitDenied, "exit not granted");
        let rwire = resp.encode();
        let mut rcur = std::io::Cursor::new(rwire);
        let rdec = MhvfResponse::read_from(&mut rcur).await.unwrap();
        assert_eq!(rdec, resp);

        for (code, st) in [
            (5u8, MhvfStatus::QuotaExceeded),
            (6u8, MhvfStatus::DeviceLimitExceeded),
            (7u8, MhvfStatus::Suspended),
            (8u8, MhvfStatus::FlowLimitExceeded),
        ] {
            assert_eq!(MhvfStatus::from_u8(code).unwrap(), st);
            let r = MhvfResponse::err(st, "limit");
            let mut c = std::io::Cursor::new(r.encode());
            assert_eq!(MhvfResponse::read_from(&mut c).await.unwrap(), r);
        }

        let uframe =
            encode_mhvf_udp_frame(&TargetAddr::Domain("dns.google".into(), 53), b"hello-udp")
                .unwrap();
        let mut ucur = std::io::Cursor::new(uframe);
        let (utarget, upayload) = read_mhvf_udp_frame(&mut ucur).await.unwrap();
        assert_eq!(utarget, TargetAddr::Domain("dns.google".into(), 53));
        assert_eq!(upayload, b"hello-udp");

        // Oversized UDP datagram (>1400B) MUST be rejected
        assert!(
            encode_mhvf_udp_frame(
                &TargetAddr::Domain("dns.google".into(), 53),
                &vec![0u8; MHVF_MAX_UDP_PAYLOAD + 1],
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn node_auth_table_rev_fencing_and_active_flow_cancellation() {
        let table = NodeAuthTable::new();
        let token = [0x11u8; 32];
        let mut exits = HashSet::new();
        exits.insert("exit-hk".to_string());
        exits.insert("exit-jp".to_string());

        table.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "user-alice".into(),
                credential_rev: 5,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );

        // Stale cred_rev < 5 rejected!
        assert_eq!(
            table
                .authenticate_mhvf(&token, 4, Some("exit-hk"), false)
                .unwrap_err(),
            MhvfStatus::Unauthorized
        );
        // Ungranted exit rejected with ExitDenied!
        assert_eq!(
            table
                .authenticate_mhvf(&token, 5, Some("exit-us"), false)
                .unwrap_err(),
            MhvfStatus::ExitDenied
        );
        // Valid grant succeeds and yields live watcher
        let (_u, mut watch_hk) = table
            .authenticate_mhvf(&token, 5, Some("exit-hk"), false)
            .unwrap();
        let (_u2, mut watch_jp) = table
            .authenticate_mhvf(&token, 5, Some("exit-jp"), false)
            .unwrap();
        assert!(watch_hk.is_valid());
        assert!(watch_jp.is_valid());

        // Revoking ONLY exit-hk cancels watch_hk immediately while watch_jp remains valid!
        let hk_task = tokio::spawn(async move {
            watch_hk.cancelled().await;
            true
        });
        table.revoke_user_exit("user-alice", "exit-hk");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), hk_task)
                .await
                .unwrap()
                .unwrap()
        );
        assert!(watch_jp.is_valid());

        // Revoking user-alice cancels watch_jp immediately AND prevents stale rev re-insertion!
        let jp_task = tokio::spawn(async move {
            watch_jp.cancelled().await;
            true
        });
        table.revoke_user("user-alice");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), jp_task)
                .await
                .unwrap()
                .unwrap()
        );
        assert_eq!(
            table
                .authenticate_mhvf(&token, 5, Some("exit-jp"), false)
                .unwrap_err(),
            MhvfStatus::Unauthorized
        );
    }

    #[tokio::test]
    async fn replace_all_preserves_newer_credential_rev_on_stale_out_of_order_table() {
        let table = NodeAuthTable::new();
        let tok_v1 = [0x11u8; 32];
        let tok_v2 = [0x22u8; 32];
        let h1 = hash_user_token(&tok_v1);
        let h2 = hash_user_token(&tok_v2);
        let exits: HashSet<String> = ["exit-hk".to_string()].into_iter().collect();
        let exp = now_unix_ms() + 60_000;

        let g2 = UserVpnGrant {
            user_id: "user-bob".into(),
            credential_rev: 2,
            allowed_exit_ids: exits.clone(),
            allow_direct_exit: true,
            expires_at_ms: exp,
            vless_uuid: Some(derive_vless_uuid(&tok_v2)),
            ss2022_user_psk: Some(derive_ss2022_user_psk(&tok_v2)),
            hy2_auth_token: Some(derive_hy2_auth_token(&tok_v2)),
        };
        table.replace_all_with_limits_and_entries(vec![(
            h2,
            Some(tok_v2),
            g2,
            UserQuotaLimits::default(),
            HashSet::new(),
        )]);

        let (_, watch_v2) = table
            .authenticate_mhvf(&tok_v2, 2, Some("exit-hk"), false)
            .expect("rev 2 must authenticate");
        assert!(watch_v2.is_valid());

        // Delayed out-of-order snapshot carrying rev 1 arrives after rev 2 was installed.
        let g1 = UserVpnGrant {
            user_id: "user-bob".into(),
            credential_rev: 1,
            allowed_exit_ids: exits,
            allow_direct_exit: true,
            expires_at_ms: exp,
            vless_uuid: Some(derive_vless_uuid(&tok_v1)),
            ss2022_user_psk: Some(derive_ss2022_user_psk(&tok_v1)),
            hy2_auth_token: Some(derive_hy2_auth_token(&tok_v1)),
        };
        table.replace_all_with_limits_and_entries(vec![(
            h1,
            Some(tok_v1),
            g1,
            UserQuotaLimits::default(),
            HashSet::new(),
        )]);

        // Rev 1 MUST stay rejected, while Rev 2 MUST remain usable and active watch stays valid!
        assert_eq!(
            table
                .authenticate_mhvf(&tok_v1, 1, Some("exit-hk"), false)
                .unwrap_err(),
            MhvfStatus::Unauthorized
        );
        let (u2, _) = table
            .authenticate_mhvf(&tok_v2, 2, Some("exit-hk"), false)
            .expect("rev 2 must survive delayed rev 1 replacement");
        assert_eq!(u2.user_id, "user-bob");
        assert!(table.user_can_forward("user-bob"));
        let (vless_u2, _) = table
            .authenticate_vless_uuid(&derive_vless_uuid(&tok_v2), Some("exit-hk"))
            .expect("rev 2 VLESS must remain valid");
        assert_eq!(vless_u2.raw_user_token, Some(tok_v2));
        assert!(watch_v2.is_valid());

        // Genuine authoritative removal (user omitted completely) still revokes immediately!
        table.replace_all_with_limits_and_entries(vec![]);
        assert!(!watch_v2.is_valid());
        assert_eq!(
            table
                .authenticate_mhvf(&tok_v2, 2, Some("exit-hk"), false)
                .unwrap_err(),
            MhvfStatus::Unauthorized
        );
    }

    #[tokio::test]
    async fn active_flow_survives_daily_token_rollover_but_cancels_on_rev_or_exit_revoke() {
        let table = NodeAuthTable::new();
        let day0_tok = [0xA1u8; 32];
        let day2_tok = [0xA3u8; 32];
        let day2_rev2_tok = [0xB3u8; 32];
        let exits: HashSet<String> = ["exit-jp".to_string()].into_iter().collect();
        let exp = now_unix_ms() + 120_000;

        // Flow opens on day 0 at cred_rev = 1.
        table.replace_all(vec![(
            hash_user_token(&day0_tok),
            Some(day0_tok),
            UserVpnGrant {
                user_id: "user-long".into(),
                credential_rev: 1,
                allowed_exit_ids: exits.clone(),
                allow_direct_exit: true,
                expires_at_ms: exp,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        )]);
        let (_, watch) = table
            .authenticate_mhvf(&day0_tok, 1, Some("exit-jp"), true)
            .expect("day 0 auth");
        assert!(watch.is_valid());

        // Day 2 arrives: day0_tok rotates out of `by_token_hash`, replaced by day2_tok at SAME cred_rev=1.
        table.replace_all(vec![(
            hash_user_token(&day2_tok),
            Some(day2_tok),
            UserVpnGrant {
                user_id: "user-long".into(),
                credential_rev: 1,
                allowed_exit_ids: exits.clone(),
                allow_direct_exit: true,
                expires_at_ms: exp,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        )]);
        // New dials with expired day0_tok are rejected, but the ALREADY-OPEN flow stays valid!
        assert_eq!(
            table
                .authenticate_mhvf(&day0_tok, 1, Some("exit-jp"), true)
                .unwrap_err(),
            MhvfStatus::Unauthorized
        );
        assert!(watch.is_valid());

        // Bumping cred_rev to 2 cancels the active flow immediately!
        table.replace_all(vec![(
            hash_user_token(&day2_rev2_tok),
            Some(day2_rev2_tok),
            UserVpnGrant {
                user_id: "user-long".into(),
                credential_rev: 2,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: exp,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        )]);
        assert!(!watch.is_valid());
    }

    #[tokio::test]
    async fn mhvf1_chain_tcp_and_udp_wire_roundtrip_preserves_legacy_cmds() {
        // Legacy commands 1..=4 remain byte-for-byte compatible.
        let legacy = MhvfRequest {
            cmd: MhvfCmd::TcpDial,
            cred_rev: 9,
            user_token: [0x22u8; 32],
            target_exit_id: None,
            chain: None,
            target: TargetAddr::Domain("example.com".into(), 443),
        };
        let lwire = legacy.encode().unwrap();
        assert_eq!(&lwire[0..4], b"MHVF");
        assert_eq!(lwire[4], 1);
        assert_eq!(lwire[5], 1); // TcpDial == 1
        assert_eq!(
            MhvfRequest::read_from(&mut std::io::Cursor::new(lwire))
                .await
                .unwrap(),
            legacy
        );

        // New ChainTcp (5) and ChainUdp (6) frames roundtrip cleanly.
        for (cmd, expected_code, hop_idx) in [
            (MhvfCmd::ChainTcp, 5u8, 0u8),
            (MhvfCmd::ChainUdp, 6u8, 4u8),
        ] {
            let req = MhvfRequest {
                cmd,
                cred_rev: 17,
                user_token: [0x7Eu8; 32],
                target_exit_id: Some("exit-tokyo-01".into()),
                chain: Some(MhvfChainHeader {
                    route_id: "0123456789abcdef0123456789abcdef".into(),
                    policy_rev: 99,
                    hop_index: hop_idx,
                }),
                target: TargetAddr::Domain("api.openai.com".into(), 443),
            };
            let wire = req.encode().unwrap();
            assert_eq!(&wire[0..4], b"MHVF");
            assert_eq!(wire[4], 1);
            assert_eq!(wire[5], expected_code);
            let decoded = MhvfRequest::read_from(&mut std::io::Cursor::new(wire))
                .await
                .unwrap();
            assert_eq!(decoded, req);
        }

        // hop_index > 4 is rejected on encode and decode.
        let bad_hop = MhvfRequest {
            cmd: MhvfCmd::ChainTcp,
            cred_rev: 1,
            user_token: [0x11u8; 32],
            target_exit_id: Some("exit-1".into()),
            chain: Some(MhvfChainHeader {
                route_id: "route-1".into(),
                policy_rev: 1,
                hop_index: 5,
            }),
            target: TargetAddr::Domain("example.com".into(), 443),
        };
        assert!(bad_hop.encode().is_err());
    }

    #[tokio::test]
    async fn mhvf_udp_frame_reader_is_cancel_safe_across_partial_writes() {
        let (mut writer, reader) = tokio::io::duplex(256);
        let (rd, wr) = tokio::io::split(Box::new(reader) as OutboundStream);
        let sock = MhvfUdpSocket {
            reader: Mutex::new(MhvfUdpFrameReader::new(rd)),
            writer: Mutex::new(wr),
        };

        let target1 = TargetAddr::Domain("udp-cancel.test".into(), 5353);
        let frame1 = encode_mhvf_udp_frame(&target1, b"first-datagram-payload").unwrap();
        let target2 = TargetAddr::Socket("203.0.113.7:443".parse().unwrap());
        let frame2 = encode_mhvf_udp_frame(&target2, b"second-frame").unwrap();

        // Write ONLY 1 byte of the 2-byte length prefix, then cancel recv_from via timeout.
        writer.write_all(&frame1[..1]).await.unwrap();
        let mut out = [0u8; 128];
        assert!(
            tokio::time::timeout(Duration::from_millis(25), sock.recv_from(&mut out))
                .await
                .is_err(),
            "recv_from should time out/cancel while waiting for 2nd length byte"
        );

        // Write the 2nd length byte + half of the body, then cancel recv_from again!
        let mid = 2 + (frame1.len() - 2) / 2;
        writer.write_all(&frame1[1..mid]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(25), sock.recv_from(&mut out))
                .await
                .is_err(),
            "recv_from should time out/cancel mid-body without losing buffered bytes"
        );

        // Now write the rest of frame1 AND all of frame2 back-to-back.
        writer.write_all(&frame1[mid..]).await.unwrap();
        writer.write_all(&frame2).await.unwrap();

        let (n1, got_t1) = sock.recv_from(&mut out).await.unwrap();
        assert_eq!(got_t1, target1);
        assert_eq!(&out[..n1], b"first-datagram-payload");

        let (n2, got_t2) = sock.recv_from(&mut out).await.unwrap();
        assert_eq!(got_t2, target2);
        assert_eq!(&out[..n2], b"second-frame");
    }

    #[test]
    fn public_transit_relay_peer_enforces_entry_grant_and_blocks_direct_bypass() {
        let auth = NodeAuthTable::new();
        let mut exits = HashSet::new();
        exits.insert("exit-houston".to_string());

        let token_transit = [0x11u8; 32];
        let token_zero_entry = [0x22u8; 32];
        let upsk_transit = derive_ss2022_user_psk(&token_transit);
        let eih_transit = compute_ss2022_eih_hash(&upsk_transit);
        let uuid_transit = derive_vless_uuid(&token_transit);
        let upsk_zero = derive_ss2022_user_psk(&token_zero_entry);
        let eih_zero = compute_ss2022_eih_hash(&upsk_zero);

        let entry_ip: IpAddr = "100.65.72.12".parse().unwrap();
        let relay_ip: IpAddr = "38.240.55.68".parse().unwrap();
        let attacker_ip: IpAddr = "198.51.100.9".parse().unwrap();

        let mut granted_entries = HashSet::new();
        granted_entries.insert(entry_ip);

        auth.replace_all_with_limits_and_entries(vec![
            (
                hash_user_token(&token_transit),
                None,
                UserVpnGrant {
                    user_id: "zhida".into(),
                    credential_rev: 1,
                    allowed_exit_ids: exits.clone(),
                    allow_direct_exit: false,
                    expires_at_ms: now_unix_ms() + 60_000,
                    vless_uuid: Some(uuid_transit),
                    ss2022_user_psk: Some(upsk_transit),
                    hy2_auth_token: None,
                },
                crate::quota::UserQuotaLimits::default(),
                granted_entries,
            ),
            (
                hash_user_token(&token_zero_entry),
                None,
                UserVpnGrant {
                    user_id: "no-entry-user".into(),
                    credential_rev: 1,
                    allowed_exit_ids: exits,
                    allow_direct_exit: false,
                    expires_at_ms: now_unix_ms() + 60_000,
                    vless_uuid: None,
                    ss2022_user_psk: Some(upsk_zero),
                    hy2_auth_token: None,
                },
                crate::quota::UserQuotaLimits::default(),
                HashSet::new(),
            ),
        ]);
        auth.set_transit_relay_ips([relay_ip]);

        // 1. Authorized HarborFabric transit relay IP succeeds for user with Entry grant
        assert!(auth.is_authorized_public_transit_peer("zhida", relay_ip));
        assert!(auth.is_authorized_public_transit_peer("zhida", entry_ip));
        assert!(
            auth.authenticate_ss2022_eih_for_peer(&eih_transit, Some("exit-houston"), true, relay_ip)
                .is_ok()
        );
        assert!(
            auth.authenticate_vless_uuid_for_peer(&uuid_transit, Some("exit-houston"), true, relay_ip)
                .is_ok()
        );

        // 2. Unentitled Exit still fails closed even via trusted transit relay IP
        assert_eq!(
            auth.authenticate_ss2022_eih_for_peer(&eih_transit, Some("exit-sg"), true, relay_ip)
                .unwrap_err(),
            MhvfStatus::ExitDenied
        );

        // 3. Direct public IP bypassing Entry MUST fail closed when allow_direct_exit == false
        assert!(!auth.is_authorized_public_transit_peer("zhida", attacker_ip));
        assert_eq!(
            auth.authenticate_ss2022_eih_for_peer(
                &eih_transit,
                Some("exit-houston"),
                true,
                attacker_ip,
            )
            .unwrap_err(),
            MhvfStatus::Unauthorized
        );

        // 4. User with ZERO entry grants and allow_direct_exit == false MUST fail closed even via relay IP
        assert!(!auth.is_authorized_public_transit_peer("no-entry-user", relay_ip));
        assert_eq!(
            auth.authenticate_ss2022_eih_for_peer(&eih_zero, Some("exit-houston"), true, relay_ip)
                .unwrap_err(),
            MhvfStatus::Unauthorized
        );
    }

    #[tokio::test]
    async fn idle_flow_revoke_watch_wakes_and_cancels_at_expires_at_ms() {
        let auth = NodeAuthTable::new();
        let token = [0xA1u8; 32];
        let upsk = derive_ss2022_user_psk(&token);
        let eih = compute_ss2022_eih_hash(&upsk);
        let uuid = derive_vless_uuid(&token);
        let exits: HashSet<String> = ["exit-tyo".to_string()].into_iter().collect();

        // Case 1: Completely idle SS2022 flow wakes & cancels right when grant.expires_at_ms elapses.
        let deadline_grant = now_unix_ms() + 120;
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "idle-exp-user".into(),
                credential_rev: 1,
                allowed_exit_ids: exits.clone(),
                allow_direct_exit: true,
                expires_at_ms: deadline_grant,
                vless_uuid: Some(uuid),
                ss2022_user_psk: Some(upsk),
                hy2_auth_token: None,
            },
        );
        let (_u, _psk, mut ss_watch) = auth
            .authenticate_ss2022_eih(&eih, Some("exit-tyo"))
            .unwrap();
        assert!(ss_watch.is_valid());
        let started = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(2), ss_watch.cancelled())
            .await
            .expect("idle SS2022 flow must cancel automatically at grant.expires_at_ms");
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "should wait until expiry rather than cancelling immediately"
        );
        assert!(!ss_watch.is_valid());

        // Case 2: Completely idle VLESS-REALITY flow wakes & cancels when account_expires_at_ms
        // is shortened dynamically via set_user_limits (even while grant.expires_at_ms is far away).
        let token2 = [0xA2u8; 32];
        let uuid2 = derive_vless_uuid(&token2);
        auth.upsert_with_raw_token_and_limits(
            &token2,
            UserVpnGrant {
                user_id: "idle-sub-exp-user".into(),
                credential_rev: 1,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 3_600_000,
                vless_uuid: Some(uuid2),
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
            UserQuotaLimits::default(),
        );
        let (_u2, mut vless_watch) = auth
            .authenticate_vless_uuid(&uuid2, Some("exit-tyo"))
            .unwrap();
        assert!(vless_watch.is_valid());
        let watch_task = tokio::spawn(async move {
            vless_watch.cancelled().await;
            vless_watch.is_valid()
        });
        // Shorten subscription expiry to +100ms while flow is completely idle!
        auth.set_user_limits(
            "idle-sub-exp-user",
            UserQuotaLimits {
                account_expires_at_ms: Some(now_unix_ms() + 100),
                ..Default::default()
            },
        );
        let still_valid = tokio::time::timeout(Duration::from_secs(2), watch_task)
            .await
            .expect("idle VLESS flow must wake and cancel at shortened account_expires_at_ms")
            .unwrap();
        assert!(!still_valid);
    }

    #[tokio::test]
    async fn idle_flow_expiry_uses_monotonic_server_clock_anchor_despite_wall_clock_skew() {
        let auth = NodeAuthTable::new();
        // Simulate server UTC being 25 years behind this host's local wall clock (year 2001 vs 2026):
        // without monotonic server-clock anchoring, local wall clock would falsely reject immediately!
        let skewed_server_now = 1_000_000_000_000i64;
        auth.sync_server_clock(skewed_server_now);
        let uuid = [0x99u8; 16];
        let exits: HashSet<String> = ["exit-sg".to_string()].into_iter().collect();
        auth.upsert_with_raw_token_and_limits(
            &[0x9Au8; 32],
            UserVpnGrant {
                user_id: "skewed-clock-user".into(),
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                credential_rev: 1,
                expires_at_ms: skewed_server_now + 120,
                vless_uuid: Some(uuid),
                hy2_auth_token: None,
                ss2022_user_psk: None,
            },
            UserQuotaLimits {
                account_expires_at_ms: Some(skewed_server_now + 120),
                ..Default::default()
            },
        );
        let (_u, mut watch) = auth
            .authenticate_vless_uuid(&uuid, Some("exit-sg"))
            .expect("flow must authenticate against monotonic server clock despite 25y wall-clock skew");
        assert!(watch.is_valid());
        let permit = auth
            .quota()
            .check_and_acquire_flow("skewed-clock-user", None)
            .expect("quota enforcer must share the same monotonic server clock anchor");
        assert!(permit.is_flow_allowed());
        let t0 = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(2), watch.cancelled())
            .await
            .expect("idle flow must cancel automatically ~120ms later on monotonic clock");
        assert!(t0.elapsed() >= Duration::from_millis(80));
        assert!(!watch.is_valid());
        assert!(!permit.is_flow_allowed());
    }

    #[tokio::test]
    async fn lowering_max_concurrent_flows_evicts_excess_active_watchers_and_preserves_allowed_flows()
    {
        let auth = NodeAuthTable::new();
        let token = [0xB1u8; 32];
        let exits: HashSet<String> = ["exit-tyo".to_string()].into_iter().collect();
        auth.upsert_with_raw_token_and_limits(
            &token,
            UserVpnGrant {
                user_id: "flow-cap-user".into(),
                credential_rev: 1,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
            UserQuotaLimits {
                max_concurrent_flows: Some(5),
                ..Default::default()
            },
        );

        let mut permits = Vec::new();
        let mut cancel_rxs = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let (user, mut watch) = auth
                .authenticate_mhvf(&token, 1, Some("exit-tyo"), false)
                .unwrap();
            let permit = auth.check_and_acquire_flow(&user.user_id, None).unwrap();
            permits.push(permit);
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            cancel_rxs.push(rx);
            tasks.push(tokio::spawn(async move {
                watch.cancelled().await;
                let _ = tx.send(());
            }));
        }

        // 6th flow rejected while at cap 5
        assert_eq!(
            auth.check_and_acquire_flow("flow-cap-user", None).unwrap_err(),
            FlowRejectReason::FlowLimitExceeded
        );

        // Lower max_concurrent_flows from 5 -> 2: exactly 3 active watchers must cancel immediately!
        auth.set_user_limits(
            "flow-cap-user",
            UserQuotaLimits {
                max_concurrent_flows: Some(2),
                ..Default::default()
            },
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut cancelled_indices = Vec::new();
        let mut alive_indices = Vec::new();
        for (i, rx) in cancel_rxs.iter_mut().enumerate() {
            if rx.try_recv().is_ok() {
                cancelled_indices.push(i);
            } else {
                alive_indices.push(i);
            }
        }
        assert_eq!(
            cancelled_indices.len(),
            3,
            "lowering max_concurrent_flows from 5 to 2 must terminate exactly 3 excess flows"
        );
        assert_eq!(alive_indices.len(), 2, "2 flows within limit must stay alive");

        // Drop evicted permits so active_flows settles at 2, then suspend user -> remaining 2 cancel!
        for idx in cancelled_indices.into_iter().rev() {
            permits.remove(idx);
        }
        auth.set_user_limits(
            "flow-cap-user",
            UserQuotaLimits {
                max_concurrent_flows: Some(2),
                suspended: true,
                ..Default::default()
            },
        );
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("suspended user must cancel all remaining active flows")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn mid_flow_speed_limit_and_quota_cutoff_enforce_deterministically() {
        let auth = NodeAuthTable::new();
        let token = [0xC1u8; 32];
        let exits: HashSet<String> = ["exit-tyo".to_string()].into_iter().collect();
        auth.upsert_with_raw_token_and_limits(
            &token,
            UserVpnGrant {
                user_id: "paced-quota-user".into(),
                credential_rev: 1,
                allowed_exit_ids: exits,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
            UserQuotaLimits {
                // 1 Mbps = 125_000 B/s, burst = 16 KiB (16_384 B)
                speed_limit_mbps: Some(1),
                remaining_quota_bytes: Some(40_000),
                ..Default::default()
            },
        );

        let (user, mut sibling_watch) = auth
            .authenticate_mhvf(&token, 1, Some("exit-tyo"), false)
            .unwrap();
        let permit = auth.check_and_acquire_flow(&user.user_id, None).unwrap();
        let sibling_task = tokio::spawn(async move {
            sibling_watch.cancelled().await;
            true
        });

        // 1. Speed limit pacing: consuming burst (16_384) + extra 12_500 B at 125_000 B/s
        //    must pace by ~100ms!
        let start = std::time::Instant::now();
        let (p1, ex1) = permit.reserve_tx(16_384).await;
        assert_eq!(p1, 16_384);
        assert!(!ex1);
        let (p2, ex2) = permit.reserve_tx(12_500).await;
        assert_eq!(p2, 12_500);
        assert!(!ex2);
        assert!(
            start.elapsed() >= Duration::from_millis(75),
            "1 Mbps token bucket must pace post-burst traffic (~100ms), elapsed={:?}",
            start.elapsed()
        );

        // 2. Remaining quota is 40_000 - 28_884 = 11_116 B: requesting 32 KiB permits exact
        //    11_116 B prefix, sets exhausted=true, and notifying immediately kills sibling flows!
        let (p3, ex3) = permit.reserve_tx(32 * 1024).await;
        assert_eq!(p3, 11_116);
        assert!(ex3);
        permit.notify_quota_exhausted();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), sibling_task)
                .await
                .expect("mid-flow quota cutoff must wake and cancel all sibling active flows")
                .unwrap()
        );
        assert_eq!(
            auth.check_and_acquire_flow(&user.user_id, None).unwrap_err(),
            FlowRejectReason::QuotaExceeded
        );
    }

    #[test]
    fn p1_r3_3_canonical_entry_ips_respect_credential_rev_fence_across_refresh() {
        let auth = NodeAuthTable::new();
        let tok_v2 = [0x22u8; 32];
        let tok_v1 = [0x11u8; 32];
        let ip_a: IpAddr = "100.65.10.5".parse().unwrap();
        let ip_a_kwg: IpAddr = "100.126.10.5".parse().unwrap();
        let ip_b: IpAddr = "100.65.20.9".parse().unwrap();
        let ip_b_kwg: IpAddr = "100.126.20.9".parse().unwrap();
        let exits: HashSet<String> = ["exit-hk".to_string()].into_iter().collect();

        // 1. Apply rev 2 with canonical entry IP A.
        auth.replace_all_with_limits_and_expanded_entries(
            vec![(
                hash_user_token(&tok_v2),
                None,
                UserVpnGrant {
                    user_id: "alice".into(),
                    credential_rev: 2,
                    allowed_exit_ids: exits.clone(),
                    allow_direct_exit: false,
                    expires_at_ms: 0,
                    vless_uuid: None,
                    ss2022_user_psk: None,
                    hy2_auth_token: None,
                },
                UserQuotaLimits::default(),
                [ip_a].into_iter().collect(),
            )],
            |c| c.clone(),
        );
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_a), Some(true));
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_b), Some(false));

        // 2. Apply stale rev 1 with canonical entry IP B -> rejected by revision fence;
        //    canonical cache MUST preserve rev 2's IP A!
        auth.replace_all_with_limits_and_expanded_entries(
            vec![(
                hash_user_token(&tok_v1),
                None,
                UserVpnGrant {
                    user_id: "alice".into(),
                    credential_rev: 1,
                    allowed_exit_ids: exits,
                    allow_direct_exit: false,
                    expires_at_ms: 0,
                    vless_uuid: None,
                    ss2022_user_psk: None,
                    hy2_auth_token: None,
                },
                UserQuotaLimits::default(),
                [ip_b].into_iter().collect(),
            )],
            |c| c.clone(),
        );
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_a), Some(true));
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_b), Some(false));

        // 3. Subsequent peer refresh expands ONLY rev 2's canonical IP A -> {A, A_kwg},
        //    and NEVER regresses to rejected rev 1's IP B or B_kwg!
        assert!(auth.refresh_authorized_entry_ips_from_canonical(|canonical| {
            let mut out = canonical.clone();
            if canonical.contains(&ip_a) {
                out.insert(ip_a_kwg);
            }
            if canonical.contains(&ip_b) {
                out.insert(ip_b_kwg);
            }
            out
        }));
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_a), Some(true));
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_a_kwg), Some(true));
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_b), Some(false));
        assert_eq!(auth.is_authorized_entry_ip_for_token(&tok_v2, ip_b_kwg), Some(false));
    }
}
