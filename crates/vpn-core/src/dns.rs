//! Real RFC 1035 DNS wire codec + Split-DNS & Fake-IP engine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use parking_lot::RwLock;

use crate::fake_ip::FakeIpPool;
use crate::rules::{RuleAction, RuleEngine};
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
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(UPSTREAM_DNS_TIMEOUT, sock.recv_from(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("DNS query to {server} timed out"))??;
    buf.truncate(n);
    Ok(buf)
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

pub struct SplitDnsEngine {
    overlay: SharedOverlayBridge,
    binder: SharedSocketBinder,
    fake_ip: Arc<FakeIpPool>,
    cfg: RwLock<SplitDnsConfig>,
}

impl SplitDnsEngine {
    pub fn new(
        overlay: SharedOverlayBridge,
        binder: SharedSocketBinder,
        fake_ip: Arc<FakeIpPool>,
        cfg: SplitDnsConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            overlay,
            binder,
            fake_ip,
            cfg: RwLock::new(cfg),
        })
    }

    pub fn update_config(&self, cfg: SplitDnsConfig) {
        *self.cfg.write() = cfg;
    }

    pub fn parse_dns_list(raw: &[String]) -> Vec<SocketAddr> {
        raw.iter()
            .filter_map(|s| parse_dns_server_addr(s))
            .collect()
    }

    pub async fn handle_query(&self, query_wire: &[u8]) -> Vec<u8> {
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

        let cfg = self.cfg.read().clone();
        let action = match cfg.rules.evaluate_dns_domain(&parsed.qname) {
            RuleAction::Target(ref t) if cfg.reject_target_names.iter().any(|x| x == t) => {
                RuleAction::Reject
            }
            RuleAction::Target(ref t) if cfg.direct_target_names.iter().any(|x| x == t) => {
                RuleAction::Direct
            }
            other => other,
        };

        match action {
            RuleAction::Reject => {
                build_empty_response(query_wire, Some(&parsed), RCODE_NXDOMAIN)
            }
            RuleAction::Direct => {
                if parsed.qtype == QTYPE_AAAA
                    && cfg.ipv6_policy == Ipv6Policy::BlockOnV4Only
                    && !cfg.outbound_supports_ipv6
                {
                    return build_empty_response(query_wire, Some(&parsed), RCODE_NOERROR);
                }
                self.forward_to_servers(query_wire, &parsed, &cfg.domestic_dns)
                    .await
            }
            RuleAction::Target(_) => {
                let block_v6 = cfg.ipv6_policy == Ipv6Policy::BlockOnV4Only
                    && !cfg.outbound_supports_ipv6;

                if cfg.enable_fake_ip {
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
                            self.forward_to_servers(query_wire, &parsed, &cfg.remote_dns)
                                .await
                        }
                    }
                } else {
                    if parsed.qtype == QTYPE_AAAA && block_v6 {
                        return build_empty_response(query_wire, Some(&parsed), RCODE_NOERROR);
                    }
                    self.forward_to_servers(query_wire, &parsed, &cfg.remote_dns)
                        .await
                }
            }
        }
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
}
