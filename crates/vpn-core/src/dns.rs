//! Real RFC 1035 DNS wire codec + Split-DNS & Fake-IP engine.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use parking_lot::{Mutex, RwLock};

use crate::fake_ip::FakeIpPool;
use crate::rules::{RuleActionRef, RuleEngine};
use crate::socket_protect::{bind_udp_protected, parse_dns_server_addr, unspecified_for};
use crate::types::{Ipv6Policy, SharedOverlayBridge, SharedSocketBinder};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;

pub const QCLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;

const UPSTREAM_DNS_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_CACHE_DEFAULT_CAPACITY: usize = 256;
const DNS_CACHE_MAX_TTL_SECS: u32 = 3600;
const DNS_CACHE_NEGATIVE_MAX_TTL_SECS: u32 = 60;
const QTYPE_OPT: u16 = 41;

#[derive(Debug, Clone)]
pub struct ParsedDnsQuery {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

pub fn decode_dns_name(packet: &[u8], start_offset: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut offset = start_offset;
    let mut jumped = false;
    let mut next_offset = start_offset;
    let mut jumps = 0u8;

    loop {
        if offset >= packet.len() {
            bail!("truncated DNS name at offset {offset}");
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                bail!("truncated DNS compression pointer");
            }
            jumps += 1;
            if jumps > 16 {
                bail!("DNS compression pointer loop detected");
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if ptr >= packet.len() {
                bail!("DNS compression pointer out of bounds: {ptr}");
            }
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            bail!("invalid DNS label prefix 0x{len:02x}");
        }
        let label_len = len as usize;
        offset += 1;
        if offset + label_len > packet.len() {
            bail!("truncated DNS label");
        }
        let label = std::str::from_utf8(&packet[offset..offset + label_len])
            .map_err(|_| anyhow::anyhow!("non-UTF8 DNS label"))?;
        labels.push(label.to_ascii_lowercase());
        offset += label_len;
        if labels.len() > 128 {
            bail!("DNS name exceeds max label count");
        }
    }

    Ok((labels.join("."), next_offset))
}

pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<()> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            bail!("invalid DNS label length in '{name}'");
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

pub fn parse_dns_query(packet: &[u8]) -> Result<ParsedDnsQuery> {
    if packet.len() < 12 {
        bail!("DNS packet shorter than 12-byte header");
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        bail!("DNS query has QDCOUNT=0");
    }
    let (qname, after_name) = decode_dns_name(packet, 12)?;
    if after_name + 4 > packet.len() {
        bail!("truncated DNS question QTYPE/QCLASS");
    }
    let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
    Ok(ParsedDnsQuery {
        id,
        flags,
        qname,
        qtype,
        qclass,
        question_end: after_name + 4,
    })
}

pub fn build_dns_query(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name(domain, &mut buf)?;
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(buf)
}

pub fn parse_dns_response_ips(packet: &[u8]) -> Result<Vec<IpAddr>> {
    if packet.len() < 12 {
        bail!("DNS response too short");
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(packet, pos)?;
        pos = next + 4;
        if pos > packet.len() {
            bail!("truncated question in DNS response");
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            bail!("truncated answer header in DNS response");
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let _rclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            bail!("truncated answer RDATA in DNS response");
        }
        if rtype == QTYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            );
            ips.push(IpAddr::V4(ip));
        } else if rtype == QTYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[rdata_start..rdata_end]);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos = rdata_end;
    }

    Ok(ips)
}

fn response_flags(query_flags: u16, rcode: u8) -> u16 {
    let rd = query_flags & 0x0100;
    let opcode = query_flags & 0x7800;
    0x8000 | opcode | rd | 0x0080 | (rcode as u16 & 0x000F)
}

pub fn build_empty_response(query: &[u8], parsed: Option<&ParsedDnsQuery>, rcode: u8) -> Vec<u8> {
    if let Some(q) = parsed {
        let mut resp = Vec::with_capacity(q.question_end);
        resp.extend_from_slice(&q.id.to_be_bytes());
        resp.extend_from_slice(&response_flags(q.flags, rcode).to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&query[12..q.question_end]);
        return resp;
    }
    let id = if query.len() >= 2 {
        u16::from_be_bytes([query[0], query[1]])
    } else {
        0
    };
    let mut resp = Vec::with_capacity(12);
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&response_flags(0, rcode).to_be_bytes());
    resp.extend_from_slice(&[0u8; 8]);
    resp
}

pub fn build_a_response(query: &[u8], parsed: &ParsedDnsQuery, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut resp = Vec::with_capacity(parsed.question_end + 16);
    resp.extend_from_slice(&parsed.id.to_be_bytes());
    resp.extend_from_slice(&response_flags(parsed.flags, RCODE_NOERROR).to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..parsed.question_end]);
    resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
    resp.extend_from_slice(&QTYPE_A.to_be_bytes());
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    resp
}

pub fn build_aaaa_response(
    query: &[u8],
    parsed: &ParsedDnsQuery,
    ip: Ipv6Addr,
    ttl: u32,
) -> Vec<u8> {
    let mut resp = Vec::with_capacity(parsed.question_end + 28);
    resp.extend_from_slice(&parsed.id.to_be_bytes());
    resp.extend_from_slice(&response_flags(parsed.flags, RCODE_NOERROR).to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..parsed.question_end]);
    resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
    resp.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&16u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    resp
}

pub async fn forward_dns_wire_protected(
    query_wire: &[u8],
    server: SocketAddr,
    binder: &SharedSocketBinder,
) -> Result<Vec<u8>> {
    let sock = bind_udp_protected(unspecified_for(server), binder)?;
    sock.send_to(query_wire, server).await?;
    let expected_txid = if query_wire.len() >= 2 {
        Some([query_wire[0], query_wire[1]])
    } else {
        None
    };
    let deadline = tokio::time::Instant::now() + UPSTREAM_DNS_TIMEOUT;
    let mut buf = vec![0u8; 4096];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("DNS query to {server} timed out");
        }
        let (n, from) = tokio::time::timeout(rem, sock.recv_from(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("DNS query to {server} timed out"))??;
        // Validate upstream source IP + port and matching TXID to prevent off-path poisoning.
        if from != server || n < 12 {
            continue;
        }
        if let Some(txid) = expected_txid {
            if buf[0] != txid[0] || buf[1] != txid[1] {
                continue;
            }
        }
        buf.truncate(n);
        return Ok(buf);
    }
}

pub async fn query_upstream_protected(
    domain: &str,
    server: SocketAddr,
    binder: &SharedSocketBinder,
    include_aaaa: bool,
) -> Result<Vec<IpAddr>> {
    let id: u16 = rand::random();
    let q_a = build_dns_query(id, domain, QTYPE_A)?;
    let resp_a = forward_dns_wire_protected(&q_a, server, binder).await?;
    let mut ips = parse_dns_response_ips(&resp_a)?;

    if include_aaaa && ips.is_empty() {
        let q_aaaa = build_dns_query(id.wrapping_add(1), domain, QTYPE_AAAA)?;
        if let Ok(resp_aaaa) = forward_dns_wire_protected(&q_aaaa, server, binder).await {
            if let Ok(v6s) = parse_dns_response_ips(&resp_aaaa) {
                ips.extend(v6s);
            }
        }
    }

    Ok(ips)
}

#[derive(Clone)]
pub struct SplitDnsConfig {
    pub enable_fake_ip: bool,
    pub ipv6_policy: Ipv6Policy,
    pub outbound_supports_ipv6: bool,
    pub domestic_dns: Vec<SocketAddr>,
    pub remote_dns: Vec<SocketAddr>,
    pub rules: Arc<RuleEngine>,
    /// Optional policy-group resolver callback to distinguish template groups whose
    /// current selection is `DIRECT` (e.g. `🧭 国内优先`) or `REJECT` (e.g. `🛡 广告拦截`).
    pub direct_target_names: Vec<String>,
    pub reject_target_names: Vec<String>,
}

/// Unified, immutable routing + DNS + IPv6 snapshot shared across `VpnEngine`,
/// `tun_loop`, `local_proxy`, and `SplitDnsEngine` via `RwLock<Arc<RoutingSnapshot>>`.
/// Reading on the packet or DNS hot path is a single `Arc::clone` (0 heap allocations!).
#[derive(Clone)]
pub struct RoutingSnapshot {
    pub generation: u64,
    pub enable_fake_ip: bool,
    pub ipv6_policy: Ipv6Policy,
    pub outbound_supports_ipv6: bool,
    pub active_group: Arc<str>,
    pub active_outbound: Option<Arc<str>>,
    pub domestic_dns: Arc<[SocketAddr]>,
    pub remote_dns: Arc<[SocketAddr]>,
    pub rules: Arc<RuleEngine>,
    pub direct_target_names: Arc<[Arc<str>]>,
    pub reject_target_names: Arc<[Arc<str>]>,
    pub low_power: bool,
}

impl RoutingSnapshot {
    pub fn from_split_dns_config(cfg: SplitDnsConfig, generation: u64) -> Self {
        Self {
            generation,
            enable_fake_ip: cfg.enable_fake_ip,
            ipv6_policy: cfg.ipv6_policy,
            outbound_supports_ipv6: cfg.outbound_supports_ipv6,
            active_group: Arc::from(cfg.rules.active_group()),
            active_outbound: None,
            domestic_dns: Arc::from(cfg.domestic_dns.into_boxed_slice()),
            remote_dns: Arc::from(cfg.remote_dns.into_boxed_slice()),
            rules: cfg.rules,
            direct_target_names: cfg
                .direct_target_names
                .into_iter()
                .map(Arc::<str>::from)
                .collect::<Vec<_>>()
                .into(),
            reject_target_names: cfg
                .reject_target_names
                .into_iter()
                .map(Arc::<str>::from)
                .collect::<Vec<_>>()
                .into(),
            low_power: false,
        }
    }

    pub fn for_tun(
        ipv6_policy: Ipv6Policy,
        outbound_supports_ipv6: bool,
        active_group: impl Into<Arc<str>>,
        active_outbound: Option<String>,
        rules: Arc<RuleEngine>,
        low_power: bool,
    ) -> Self {
        Self {
            generation: 1,
            enable_fake_ip: true,
            ipv6_policy,
            outbound_supports_ipv6,
            active_group: active_group.into(),
            active_outbound: active_outbound.map(Arc::<str>::from),
            domestic_dns: Arc::from([]),
            remote_dns: Arc::from([]),
            rules,
            direct_target_names: Arc::from([]),
            reject_target_names: Arc::from([]),
            low_power,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DnsCacheScope {
    Domestic,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    qname: Arc<str>,
    qtype: u16,
    qclass: u16,
    scope: DnsCacheScope,
    net_gen: u64,
    cache_epoch: u64,
}

struct DnsCacheEntry {
    wire: Vec<u8>,
    /// `(byte_offset_of_ttl, original_ttl_secs)` for every non-OPT RR in `wire`.
    ttl_offsets: Vec<(usize, u32)>,
    inserted_at: Instant,
    expires_at: Instant,
    last_used_seq: u64,
}

struct DnsLruCache {
    entries: HashMap<DnsCacheKey, DnsCacheEntry>,
    max_entries: usize,
    access_seq: u64,
}

impl DnsLruCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(16),
            access_seq: 0,
        }
    }

    fn get(&mut self, key: &DnsCacheKey, req_txid: u16, now: Instant) -> Option<Vec<u8>> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|e| now >= e.expires_at);
        if expired {
            self.entries.remove(key);
            return None;
        }
        let entry = self.entries.get_mut(key)?;
        self.access_seq = self.access_seq.wrapping_add(1);
        entry.last_used_seq = self.access_seq;

        let elapsed_secs = now.saturating_duration_since(entry.inserted_at).as_secs() as u32;
        let mut wire = entry.wire.clone();
        wire[0..2].copy_from_slice(&req_txid.to_be_bytes());
        for &(off, orig_ttl) in &entry.ttl_offsets {
            if off + 4 <= wire.len() {
                let remaining = orig_ttl.saturating_sub(elapsed_secs);
                wire[off..off + 4].copy_from_slice(&remaining.to_be_bytes());
            }
        }
        Some(wire)
    }

    fn insert(&mut self, key: DnsCacheKey, resp: &[u8], now: Instant) {
        let Some((cache_ttl, ttl_offsets)) = parse_cacheable_dns_response(resp) else {
            return;
        };
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.entries.retain(|_, v| now < v.expires_at);
            if self.entries.len() >= self.max_entries {
                if let Some(lru_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.last_used_seq)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&lru_key);
                }
            }
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        self.entries.insert(
            key,
            DnsCacheEntry {
                wire: resp.to_vec(),
                ttl_offsets,
                inserted_at: now,
                expires_at: now + Duration::from_secs(cache_ttl as u64),
                last_used_seq: self.access_seq,
            },
        );
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn purge_idle(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
    }
}

/// Inspect an upstream DNS response wire packet and extract `(effective_ttl_secs, ttl_offsets)`
/// if and only if it is safe to cache:
/// - `QR == 1`, `TC == 0` (never caches truncated responses!)
/// - `RCODE == NOERROR` or `NXDOMAIN` (never caches `SERVFAIL` / `FORMERR` / `REFUSED`!)
/// - Non-zero minimum TTL across cacheable RRs (never caches 0-TTL records!)
fn parse_cacheable_dns_response(resp: &[u8]) -> Option<(u32, Vec<(usize, u32)>)> {
    if resp.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let is_response = (flags & 0x8000) != 0;
    let is_truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;
    if !is_response || is_truncated || (rcode != RCODE_NOERROR && rcode != RCODE_NXDOMAIN) {
        return None;
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let nscount = u16::from_be_bytes([resp[8], resp[9]]) as usize;
    let arcount = u16::from_be_bytes([resp[10], resp[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(resp, pos).ok()?;
        pos = next + 4;
        if pos > resp.len() {
            return None;
        }
    }

    let mut ttl_offsets = Vec::with_capacity(ancount + nscount);
    let mut min_answer_ttl: Option<u32> = None;
    let mut min_auth_ttl: Option<u32> = None;

    let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
    for idx in 0..total_rrs {
        let (_, next) = decode_dns_name(resp, pos).ok()?;
        if next + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let ttl_off = next + 4;
        let ttl = u32::from_be_bytes([
            resp[ttl_off],
            resp[ttl_off + 1],
            resp[ttl_off + 2],
            resp[ttl_off + 3],
        ]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_end = next + 10 + rdlen;
        if rdata_end > resp.len() {
            return None;
        }
        if rtype != QTYPE_OPT {
            ttl_offsets.push((ttl_off, ttl));
            if idx < ancount {
                min_answer_ttl = Some(min_answer_ttl.map_or(ttl, |cur| cur.min(ttl)));
            } else if idx < ancount + nscount {
                min_auth_ttl = Some(min_auth_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
        }
        pos = rdata_end;
    }

    let effective_ttl = if rcode == RCODE_NOERROR {
        if let Some(ans_ttl) = min_answer_ttl {
            ans_ttl.min(DNS_CACHE_MAX_TTL_SECS)
        } else {
            // NODATA positive response with SOA authority record
            min_auth_ttl?.min(DNS_CACHE_NEGATIVE_MAX_TTL_SECS)
        }
    } else {
        // NXDOMAIN negative caching only when Authority SOA provides a positive TTL
        min_auth_ttl?.min(DNS_CACHE_NEGATIVE_MAX_TTL_SECS)
    };

    if effective_ttl == 0 || ttl_offsets.is_empty() {
        return None;
    }
    Some((effective_ttl, ttl_offsets))
}

pub struct SplitDnsEngine {
    overlay: SharedOverlayBridge,
    binder: SharedSocketBinder,
    fake_ip: Arc<FakeIpPool>,
    snapshot: Arc<RwLock<Arc<RoutingSnapshot>>>,
    network_gen: AtomicU64,
    cache_epoch: AtomicU64,
    cache: Mutex<DnsLruCache>,
}

impl SplitDnsEngine {
    pub fn new(
        overlay: SharedOverlayBridge,
        binder: SharedSocketBinder,
        fake_ip: Arc<FakeIpPool>,
        cfg: SplitDnsConfig,
    ) -> Arc<Self> {
        let snap = Arc::new(RwLock::new(Arc::new(
            RoutingSnapshot::from_split_dns_config(cfg, 1),
        )));
        Self::new_with_snapshot(overlay, binder, fake_ip, snap, DNS_CACHE_DEFAULT_CAPACITY)
    }

    pub fn new_with_snapshot(
        overlay: SharedOverlayBridge,
        binder: SharedSocketBinder,
        fake_ip: Arc<FakeIpPool>,
        snapshot: Arc<RwLock<Arc<RoutingSnapshot>>>,
        cache_capacity: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            overlay,
            binder,
            fake_ip,
            snapshot,
            network_gen: AtomicU64::new(1),
            cache_epoch: AtomicU64::new(1),
            cache: Mutex::new(DnsLruCache::new(cache_capacity)),
        })
    }

    pub fn update_config(&self, cfg: SplitDnsConfig) {
        let next_gen = self.snapshot.read().generation.wrapping_add(1).max(1);
        *self.snapshot.write() = Arc::new(RoutingSnapshot::from_split_dns_config(cfg, next_gen));
        self.flush_cache();
    }

    /// Flush all cached upstream DNS responses and advance `cache_epoch` atomically under
    /// the cache lock so stale in-flight queries can never repopulate the cache (P1-9).
    pub fn flush_cache(&self) {
        let mut cache = self.cache.lock();
        self.cache_epoch.fetch_add(1, Ordering::SeqCst);
        cache.clear();
    }

    /// Bump the network generation & cache epoch and flush cached DNS responses on
    /// interface rebind (Wi-Fi <-> cellular handover).
    pub fn bump_network_generation(&self) {
        let mut cache = self.cache.lock();
        self.network_gen.fetch_add(1, Ordering::SeqCst);
        self.cache_epoch.fetch_add(1, Ordering::SeqCst);
        cache.clear();
    }

    /// Release retained DNS cache capacity and advance `cache_epoch` when the VPN engine
    /// is stopped/OFF so in-flight workers can never repopulate the cache after stop (P1-9).
    pub fn purge_idle_state(&self) {
        let mut cache = self.cache.lock();
        self.cache_epoch.fetch_add(1, Ordering::SeqCst);
        cache.purge_idle();
    }

    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.cache.lock().entries.len()
    }

    pub fn parse_dns_list(raw: &[String]) -> Vec<SocketAddr> {
        raw.iter()
            .filter_map(|s| parse_dns_server_addr(s))
            .collect()
    }

    pub async fn handle_query(&self, query_wire: &[u8]) -> Vec<u8> {
        self.handle_query_at(query_wire, Instant::now()).await
    }

    pub(crate) async fn handle_query_at(&self, query_wire: &[u8], now: Instant) -> Vec<u8> {
        let parsed = match parse_dns_query(query_wire) {
            Ok(q) => q,
            Err(_) => return build_empty_response(query_wire, None, RCODE_FORMERR),
        };

        // 1. MeshHarbor Split-DNS FIRST
        if let Some(mesh_ip) = self.overlay.resolve_mesh_dns(&parsed.qname) {
            return match (parsed.qtype, mesh_ip) {
                (QTYPE_A, IpAddr::V4(v4)) => build_a_response(query_wire, &parsed, v4, 5),
                (QTYPE_AAAA, IpAddr::V6(v6)) => build_aaaa_response(query_wire, &parsed, v6, 5),
                _ => build_empty_response(query_wire, Some(&parsed), RCODE_NOERROR),
            };
        }

        // Capture cache_epoch & network_gen BEFORE reading the routing snapshot so any
        // concurrent config update + flush_cache() invalidates this in-flight query (P1-9).
        let cache_epoch = self.cache_epoch.load(Ordering::SeqCst);
        let net_gen = self.network_gen.load(Ordering::SeqCst);

        // Single atomic Arc::clone — ZERO Vec/String clones per DNS query!
        let snap = Arc::clone(&*self.snapshot.read());
        let action = match snap.rules.evaluate_dns_domain_ref(&parsed.qname) {
            RuleActionRef::Target(t)
                if snap.reject_target_names.iter().any(|x| x.as_ref() == t) =>
            {
                RuleActionRef::Reject
            }
            RuleActionRef::Target(t)
                if snap.direct_target_names.iter().any(|x| x.as_ref() == t) =>
            {
                RuleActionRef::Direct
            }
            other => other,
        };

        match action {
            RuleActionRef::Reject => {
                build_empty_response(query_wire, Some(&parsed), RCODE_NXDOMAIN)
            }
            RuleActionRef::Direct => {
                if parsed.qtype == QTYPE_AAAA
                    && snap.ipv6_policy == Ipv6Policy::BlockOnV4Only
                    && !snap.outbound_supports_ipv6
                {
                    return build_empty_response(query_wire, Some(&parsed), RCODE_NOERROR);
                }
                self.forward_cached(
                    query_wire,
                    &parsed,
                    &snap.domestic_dns,
                    DnsCacheScope::Domestic,
                    net_gen,
                    cache_epoch,
                    now,
                )
                .await
            }
            RuleActionRef::Target(_) => {
                let block_v6 = snap.ipv6_policy == Ipv6Policy::BlockOnV4Only
                    && !snap.outbound_supports_ipv6;

                if snap.enable_fake_ip {
                    match parsed.qtype {
                        QTYPE_A => match self.fake_ip.allocate(&parsed.qname) {
                            Ok(ip) => build_a_response(query_wire, &parsed, ip, 1),
                            Err(e) => {
                                tracing::warn!(domain = %parsed.qname, %e, "Fake-IP allocation failed");
                                build_empty_response(query_wire, Some(&parsed), RCODE_SERVFAIL)
                            }
                        },
                        QTYPE_AAAA | QTYPE_HTTPS | QTYPE_SVCB => {
                            build_empty_response(query_wire, Some(&parsed), RCODE_NOERROR)
                        }
                        _ => {
                            self.forward_cached(
                                query_wire,
                                &parsed,
                                &snap.remote_dns,
                                DnsCacheScope::Remote,
                                net_gen,
                                cache_epoch,
                                now,
                            )
                            .await
                        }
                    }
                } else {
                    if parsed.qtype == QTYPE_AAAA && block_v6 {
                        return build_empty_response(query_wire, Some(&parsed), RCODE_NOERROR);
                    }
                    self.forward_cached(
                        query_wire,
                        &parsed,
                        &snap.remote_dns,
                        DnsCacheScope::Remote,
                        net_gen,
                        cache_epoch,
                        now,
                    )
                    .await
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_cached(
        &self,
        query_wire: &[u8],
        parsed: &ParsedDnsQuery,
        servers: &[SocketAddr],
        scope: DnsCacheScope,
        net_gen: u64,
        cache_epoch: u64,
        now: Instant,
    ) -> Vec<u8> {
        let key = DnsCacheKey {
            qname: Arc::from(parsed.qname.as_str()),
            qtype: parsed.qtype,
            qclass: parsed.qclass,
            scope,
            net_gen,
            cache_epoch,
        };
        if let Some(hit) = self.cache.lock().get(&key, parsed.id, now) {
            return hit;
        }
        let resp = self.forward_to_servers(query_wire, parsed, servers).await;
        // Validate BOTH cache_epoch and network_gen WHILE holding the cache lock so a
        // concurrent flush_cache / purge_idle_state / rebind can NEVER be undone by an
        // in-flight response (P1-9).
        let mut cache = self.cache.lock();
        if self.cache_epoch.load(Ordering::Acquire) == cache_epoch
            && self.network_gen.load(Ordering::Acquire) == net_gen
        {
            cache.insert(key, &resp, now);
        }
        resp
    }

    async fn forward_to_servers(
        &self,
        query_wire: &[u8],
        parsed: &ParsedDnsQuery,
        servers: &[SocketAddr],
    ) -> Vec<u8> {
        for &server in servers {
            match forward_dns_wire_protected(query_wire, server, &self.binder).await {
                Ok(resp) if resp.len() >= 12 => return resp,
                Ok(_) => {}
                Err(e) => {
                    tracing::debug!(%server, domain = %parsed.qname, %e, "upstream DNS forward failed");
                }
            }
        }
        build_empty_response(query_wire, Some(parsed), RCODE_SERVFAIL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ExitNodeCandidate, NoopSocketBinder, OverlayBridge, RouteMode};

    struct TestOverlay;
    impl OverlayBridge for TestOverlay {
        fn send_overlay_packet(&self, _packet: &[u8], _exit: Option<&str>) -> bool {
            true
        }
        fn resolve_mesh_dns(&self, fqdn: &str) -> Option<IpAddr> {
            if fqdn == "gpu-box.mesh.local" {
                Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42)))
            } else {
                None
            }
        }
        fn is_overlay_or_service_ip(&self, _ip: IpAddr) -> bool {
            false
        }
        fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
            vec![]
        }
    }

    #[tokio::test]
    async fn split_dns_mesh_adblock_fake_ip_and_domestic_forward() {
        let domestic_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let domestic_addr = domestic_sock.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((n, src)) = domestic_sock.recv_from(&mut buf).await {
                let q = parse_dns_query(&buf[..n]).unwrap();
                let resp = build_a_response(&buf[..n], &q, Ipv4Addr::new(114, 114, 114, 114), 60);
                let _ = domestic_sock.send_to(&resp, src).await;
            }
        });

        let fake_ip = FakeIpPool::new(64);
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Rule,
            "Proxy".to_string(),
            true,
            &[],
            &[],
        ));
        let dns = SplitDnsEngine::new(
            Arc::new(TestOverlay),
            Arc::new(NoopSocketBinder),
            fake_ip.clone(),
            SplitDnsConfig {
                enable_fake_ip: true,
                ipv6_policy: Ipv6Policy::BlockOnV4Only,
                outbound_supports_ipv6: false,
                domestic_dns: vec![domestic_addr],
                remote_dns: vec![],
                rules,
                direct_target_names: vec![],
                reject_target_names: vec![],
            },
        );

        let q_mesh = build_dns_query(0x1111, "gpu-box.mesh.local", QTYPE_A).unwrap();
        let r_mesh = dns.handle_query(&q_mesh).await;
        assert_eq!(
            parse_dns_response_ips(&r_mesh).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42))]
        );

        let q_ad = build_dns_query(0x2222, "ads.doubleclick.net", QTYPE_A).unwrap();
        let r_ad = dns.handle_query(&q_ad).await;
        assert_eq!(r_ad[3] & 0x0F, RCODE_NXDOMAIN);

        let q_proxy = build_dns_query(0x3333, "api.openai.com", QTYPE_A).unwrap();
        let r_proxy = dns.handle_query(&q_proxy).await;
        let ips = parse_dns_response_ips(&r_proxy).unwrap();
        assert_eq!(ips.len(), 1);
        match ips[0] {
            IpAddr::V4(v4) => {
                assert!(crate::fake_ip::is_fake_ip_v4(v4));
                assert_eq!(fake_ip.lookup(v4).as_deref(), Some("api.openai.com"));
            }
            _ => panic!("expected IPv4 Fake-IP"),
        }

        let q_v6 = build_dns_query(0x4444, "api.openai.com", QTYPE_AAAA).unwrap();
        let r_v6 = dns.handle_query(&q_v6).await;
        assert_eq!(r_v6[3] & 0x0F, RCODE_NOERROR);
        assert!(parse_dns_response_ips(&r_v6).unwrap().is_empty());

        let q_cn = build_dns_query(0x5555, "www.qq.com", QTYPE_A).unwrap();
        let r_cn = dns.handle_query(&q_cn).await;
        assert_eq!(
            parse_dns_response_ips(&r_cn).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
        );

        server_task.await.unwrap();
    }

    fn extract_first_answer_ttl(resp: &[u8]) -> Option<u32> {
        if resp.len() < 12 {
            return None;
        }
        let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
        let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
        if ancount == 0 {
            return None;
        }
        let mut pos = 12usize;
        for _ in 0..qdcount {
            let (_, next) = decode_dns_name(resp, pos).ok()?;
            pos = next + 4;
        }
        let (_, next) = decode_dns_name(resp, pos).ok()?;
        if next + 8 > resp.len() {
            return None;
        }
        Some(u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]))
    }

    #[tokio::test]
    async fn dns_cache_ttl_aging_txid_rewrite_excludes_errors_and_flushes_on_policy_and_rebind() {
        use std::sync::atomic::AtomicUsize;

        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&upstream_hits);

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, src)) = upstream.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let q = parse_dns_query(&buf[..n]).unwrap();
                let resp = match q.qname.as_str() {
                    "servfail.cn" => build_empty_response(&buf[..n], Some(&q), RCODE_SERVFAIL),
                    "truncated.cn" => {
                        let mut r = build_a_response(&buf[..n], &q, Ipv4Addr::new(1, 2, 3, 4), 60);
                        r[2] |= 0x02; // set TC=1 truncated bit
                        r
                    }
                    "zerottl.cn" => build_a_response(&buf[..n], &q, Ipv4Addr::new(1, 2, 3, 5), 0),
                    _ => build_a_response(&buf[..n], &q, Ipv4Addr::new(223, 5, 5, 5), 60),
                };
                let _ = upstream.send_to(&resp, src).await;
            }
        });

        let fake_ip = FakeIpPool::new(64);
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Direct,
            "Proxy".to_string(),
            false,
            &[],
            &[],
        ));
        let base_cfg = SplitDnsConfig {
            enable_fake_ip: false,
            ipv6_policy: Ipv6Policy::AllowDirect,
            outbound_supports_ipv6: true,
            domestic_dns: vec![upstream_addr],
            remote_dns: vec![],
            rules: Arc::clone(&rules),
            direct_target_names: vec![],
            reject_target_names: vec![],
        };
        let dns = SplitDnsEngine::new(
            Arc::new(TestOverlay),
            Arc::new(NoopSocketBinder),
            fake_ip,
            base_cfg.clone(),
        );

        let t0 = Instant::now();
        // 1. First query populates cache (hits = 1, TTL = 60, TXID = 0x1111)
        let q1 = build_dns_query(0x1111, "cached.cn", QTYPE_A).unwrap();
        let r1 = dns.handle_query_at(&q1, t0).await;
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
        assert_eq!(u16::from_be_bytes([r1[0], r1[1]]), 0x1111);
        assert_eq!(extract_first_answer_ttl(&r1), Some(60));
        assert_eq!(dns.cache_len(), 1);

        // 2. Second query at t0 + 25s with DIFFERENT TXID = 0x2222 hits cache,
        //    rewrites TXID, and ages TTL to 60 - 25 = 35!
        let q2 = build_dns_query(0x2222, "cached.cn", QTYPE_A).unwrap();
        let r2 = dns.handle_query_at(&q2, t0 + Duration::from_secs(25)).await;
        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            1,
            "cached DNS hit must not touch upstream"
        );
        assert_eq!(u16::from_be_bytes([r2[0], r2[1]]), 0x2222);
        assert_eq!(extract_first_answer_ttl(&r2), Some(35));

        // 3. Query after TTL expiry (t0 + 61s) misses cache and re-queries upstream (hits = 2)
        let q3 = build_dns_query(0x3333, "cached.cn", QTYPE_A).unwrap();
        let r3 = dns.handle_query_at(&q3, t0 + Duration::from_secs(61)).await;
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);
        assert_eq!(extract_first_answer_ttl(&r3), Some(60));

        // 4. SERVFAIL, truncated (TC=1), and 0-TTL responses MUST NEVER be cached!
        for domain in ["servfail.cn", "truncated.cn", "zerottl.cn"] {
            let qa = build_dns_query(0x4001, domain, QTYPE_A).unwrap();
            let qb = build_dns_query(0x4002, domain, QTYPE_A).unwrap();
            let before = upstream_hits.load(Ordering::SeqCst);
            let _ = dns.handle_query_at(&qa, t0 + Duration::from_secs(62)).await;
            let _ = dns.handle_query_at(&qb, t0 + Duration::from_secs(62)).await;
            assert_eq!(
                upstream_hits.load(Ordering::SeqCst),
                before + 2,
                "{domain} must never be cached"
            );
        }

        // 5. Policy config update (`update_config`) flushes cache immediately
        assert_eq!(dns.cache_len(), 1);
        dns.update_config(base_cfg);
        assert_eq!(dns.cache_len(), 0);
        let hits_before = upstream_hits.load(Ordering::SeqCst);
        let _ = dns.handle_query_at(&q1, t0 + Duration::from_secs(63)).await;
        assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before + 1);

        // 6. Network rebind (`bump_network_generation`) flushes cache immediately
        assert_eq!(dns.cache_len(), 1);
        dns.bump_network_generation();
        assert_eq!(dns.cache_len(), 0);
        let hits_before_rebind = upstream_hits.load(Ordering::SeqCst);
        let _ = dns.handle_query_at(&q2, t0 + Duration::from_secs(64)).await;
        assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_rebind + 1);

        // 7. Idle purge clears cache cleanly
        dns.purge_idle_state();
        assert_eq!(dns.cache_len(), 0);

        srv_task.abort();
    }

    #[tokio::test]
    async fn inflight_dns_response_cannot_repopulate_cache_after_flush_or_purge() {
        // P1-9 regression test: a slow upstream response that started BEFORE `flush_cache()`
        // or `purge_idle_state()` MUST NOT be inserted into the cache once it finishes!
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, src)) = upstream.recv_from(&mut buf).await {
                let _ = arrived_tx.send(());
                let _ = release_rx.await;
                if let Ok(parsed) = parse_dns_query(&buf[..n]) {
                    let resp = build_a_response(&buf[..n], &parsed, Ipv4Addr::new(93, 184, 216, 34), 120);
                    let _ = upstream.send_to(&resp, src).await;
                }
            }
        });

        let fake_ip = FakeIpPool::new(64);
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Direct,
            "Proxy".to_string(),
            false,
            &[],
            &[],
        ));
        let cfg = SplitDnsConfig {
            enable_fake_ip: false,
            ipv6_policy: Ipv6Policy::AllowDirect,
            outbound_supports_ipv6: true,
            domestic_dns: vec![upstream_addr],
            remote_dns: vec![],
            rules,
            direct_target_names: vec![],
            reject_target_names: vec![],
        };
        let dns = SplitDnsEngine::new(
            Arc::new(TestOverlay),
            Arc::new(NoopSocketBinder),
            fake_ip,
            cfg,
        );

        let q = build_dns_query(0x5555, "slow-inflight.cn", QTYPE_A).unwrap();
        let dns_bg = Arc::clone(&dns);
        let q_bg = q.clone();
        let inflight = tokio::spawn(async move { dns_bg.handle_query(&q_bg).await });

        // Wait until the upstream actually received the query, then flush + purge!
        arrived_rx.await.unwrap();
        dns.flush_cache();
        dns.purge_idle_state();
        assert_eq!(dns.cache_len(), 0);

        // Release the delayed upstream response; it may be returned to caller,
        // but cache_epoch mismatch MUST prevent repopulating the cache!
        let _ = release_tx.send(());
        let resp = inflight.await.unwrap();
        assert_eq!(
            parse_dns_response_ips(&resp).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
        assert_eq!(
            dns.cache_len(),
            0,
            "stale in-flight DNS response MUST NOT repopulate cache after flush/purge"
        );
        srv_task.abort();
    }
}
