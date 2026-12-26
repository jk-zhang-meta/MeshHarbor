// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure-Rust Wake-on-LAN (IEEE WoL Magic Packet) Builder, Safe UDP Broadcast Sender,
//! and Same-Subnet Relay Peer Selector.
//!
//! Compiles cleanly across all `meshharbor-vpn-core` feature sets (including minimal
//! OpenWrt `--no-default-features` builds).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};

use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

/// Exact IEEE Wake-on-LAN magic packet size (`6x 0xFF + 16x 6-byte MAC`).
pub const WOL_MAGIC_PACKET_LEN: usize = 102;
/// Standard Wake-on-LAN UDP port (Discard / RFC 863).
pub const WOL_DEFAULT_PORT: u16 = 9;
/// Alternate Wake-on-LAN UDP port (Echo / RFC 862).
pub const WOL_ALT_PORT: u16 = 7;

/// Parse an Ethernet MAC address in colon (`aa:bb:cc:dd:ee:ff`), hyphen
/// (`aa-bb-cc-dd-ee-ff`), or bare 12-hex (`aabbccddeeff`) form.
///
/// Rejects mixed separators, wrong lengths, non-hex characters, all-zero
/// (`00:00:00:00:00:00`), broadcast (`ff:ff:ff:ff:ff:ff`), and multicast MACs.
pub fn parse_mac_address(raw: &str) -> Result<[u8; 6]> {
    let trimmed = raw.trim();
    let hex_chars: String = if trimmed.len() == 12 {
        if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid bare hex MAC address: {raw:?}");
        }
        trimmed.to_string()
    } else if trimmed.len() == 17 {
        let sep = trimmed.as_bytes()[2];
        if sep != b':' && sep != b'-' {
            bail!("MAC separator must be ':' or '-': {raw:?}");
        }
        let sep_char = sep as char;
        let parts: Vec<&str> = trimmed.split(sep_char).collect();
        if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit())) {
            bail!("invalid separated MAC address: {raw:?}");
        }
        parts.concat()
    } else {
        bail!("MAC address must be 12 bare hex digits or 17 separated characters: {raw:?}");
    };

    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex_chars[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid hex byte in MAC: {raw:?}"))?;
    }

    if mac == [0; 6] {
        bail!("all-zero MAC 00:00:00:00:00:00 cannot be woken");
    }
    if mac == [0xFF; 6] {
        bail!("broadcast MAC ff:ff:ff:ff:ff:ff cannot be woken");
    }
    if (mac[0] & 0x01) != 0 {
        bail!("multicast MAC {} cannot be woken", format_mac_address(mac));
    }

    Ok(mac)
}

/// Format a 6-byte MAC address as canonical lowercase `aa:bb:cc:dd:ee:ff`.
pub fn format_mac_address(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Build a 102-byte IEEE Wake-on-LAN magic packet (`6x 0xFF` followed by `16x mac`).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; WOL_MAGIC_PACKET_LEN] {
    let mut pkt = [0u8; WOL_MAGIC_PACKET_LEN];
    pkt[0..6].fill(0xFF);
    for i in 0..16 {
        let start = 6 + i * 6;
        pkt[start..start + 6].copy_from_slice(&mac);
    }
    pkt
}

/// Parse a MAC string and build its 102-byte WoL magic packet.
pub fn build_magic_packet_str(mac: &str) -> Result<[u8; WOL_MAGIC_PACKET_LEN]> {
    let bytes = parse_mac_address(mac)?;
    Ok(build_magic_packet(bytes))
}

/// Validate that a WoL target port is one of the standard ports (`9` or `7`).
pub fn validate_wol_port(port: u16) -> Result<()> {
    if port != WOL_DEFAULT_PORT && port != WOL_ALT_PORT {
        bail!("WoL UDP port must be {WOL_DEFAULT_PORT} or {WOL_ALT_PORT}, got {port}");
    }
    Ok(())
}

/// Send a Wake-on-LAN magic packet over UDP broadcast to `broadcast_addr:port`
/// (strictly restricted to standard WoL ports `9` or `7`).
pub fn send_wol_magic_packet(
    mac: [u8; 6],
    broadcast_addr: Ipv4Addr,
    port: u16,
) -> Result<usize> {
    validate_wol_port(port)?;
    let target = SocketAddr::V4(SocketAddrV4::new(broadcast_addr, port));
    send_wol_magic_packet_to(mac, target, false)
}

/// Send a Wake-on-LAN magic packet to an explicit `SocketAddr`.
///
/// Non-standard ports are rejected fail-closed unless `allow_loopback_test_port`
/// is `true` AND `target.ip().is_loopback()`.
pub fn send_wol_magic_packet_to(
    mac: [u8; 6],
    target: SocketAddr,
    allow_loopback_test_port: bool,
) -> Result<usize> {
    let port_allowed = target.port() == WOL_DEFAULT_PORT
        || target.port() == WOL_ALT_PORT
        || (allow_loopback_test_port && target.ip().is_loopback() && target.port() != 0);
    if !port_allowed {
        bail!(
            "refusing to send WoL magic packet to non-standard target {target} (ports 9/7 only)"
        );
    }
    let packet = build_magic_packet(mac);
    let bind_addr: SocketAddr = match target {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    };
    let sock = UdpSocket::bind(bind_addr).context("bind ephemeral UDP socket for WoL")?;
    if matches!(target, SocketAddr::V4(_)) {
        sock.set_broadcast(true)
            .context("enable SO_BROADCAST on WoL UDP socket")?;
    }
    let sent = sock
        .send_to(&packet, target)
        .with_context(|| format!("send WoL magic packet to {target}"))?;
    Ok(sent)
}

/// Async wrapper sending a Wake-on-LAN magic packet via `tokio::net::UdpSocket`.
pub async fn send_wol_magic_packet_async(
    mac: [u8; 6],
    target: SocketAddr,
    allow_loopback_test_port: bool,
) -> Result<usize> {
    let port_allowed = target.port() == WOL_DEFAULT_PORT
        || target.port() == WOL_ALT_PORT
        || (allow_loopback_test_port && target.ip().is_loopback() && target.port() != 0);
    if !port_allowed {
        bail!(
            "refusing to send WoL magic packet to non-standard target {target} (ports 9/7 only)"
        );
    }
    let packet = build_magic_packet(mac);
    let bind_addr: SocketAddr = match target {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    };
    let sock = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .context("bind async UDP socket for WoL")?;
    if matches!(target, SocketAddr::V4(_)) {
        sock.set_broadcast(true)
            .context("enable SO_BROADCAST on async WoL UDP socket")?;
    }
    let sent = sock
        .send_to(&packet, target)
        .await
        .with_context(|| format!("send async WoL magic packet to {target}"))?;
    Ok(sent)
}

/// Candidate online peer that may relay a WoL magic packet on a shared LAN subnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WolRelayPeer {
    pub peer_id: String,
    pub name: String,
    pub os: String,
    pub is_router: bool,
    pub online: bool,
    pub always_on: bool,
    /// Advertised LAN CIDRs (e.g. `["192.168.1.0/24"]` or host interface `"192.168.1.1/24"`).
    pub lan_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
}

/// Ranked same-subnet WoL relay peer selected by [`select_wol_relay_peers`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedWolRelay {
    pub peer_id: String,
    pub name: String,
    pub matched_subnet: String,
    pub broadcast_addr: Ipv4Addr,
    /// `0` = online router, `1` = always-on Linux, `2` = other Linux, `3` = other always-on, `4` = other online LAN peer.
    pub priority_tier: u8,
}

fn is_contained_in_v4_range(net: Ipv4Net, range_net: Ipv4Addr, range_prefix: u8) -> bool {
    if net.prefix_len() < range_prefix {
        return false;
    }
    let mask = if range_prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - range_prefix)
    };
    let base = u32::from(range_net) & mask;
    (u32::from(net.network()) & mask) == base && (u32::from(net.broadcast()) & mask) == base
}

fn is_eligible_lan_v4_net(net: Ipv4Net) -> bool {
    // Reject degenerate /0..=/7 or /31../32, loopback (127/8), link-local (169.254/16),
    // multicast (224/4), MeshHarbor overlay CGNAT (100.64.0.0/10), and supernets that
    // spill outside RFC 1918 private space (e.g., 192.168.0.0/15 encompasses 192.169/16!).
    if net.prefix_len() < 8 || net.prefix_len() >= 31 {
        return false;
    }
    is_contained_in_v4_range(net, Ipv4Addr::new(10, 0, 0, 0), 8)
        || is_contained_in_v4_range(net, Ipv4Addr::new(172, 16, 0, 0), 12)
        || is_contained_in_v4_range(net, Ipv4Addr::new(192, 168, 0, 0), 16)
}

fn parse_lan_v4_cidr(raw: &str) -> Option<Ipv4Net> {
    let net = raw.trim().parse::<Ipv4Net>().ok()?.trunc();
    is_eligible_lan_v4_net(net).then_some(net)
}

fn os_is_linux_family(os: &str) -> bool {
    let lower = os.trim().to_ascii_lowercase();
    lower.contains("linux") || lower.contains("openwrt") || lower.contains("ubuntu") || lower.contains("debian")
}

fn compute_priority_tier(peer: &WolRelayPeer) -> u8 {
    if peer.is_router {
        0
    } else if peer.always_on && os_is_linux_family(&peer.os) {
        1
    } else if os_is_linux_family(&peer.os) {
        2
    } else if peer.always_on {
        3
    } else {
        4
    }
}

/// Select and rank online same-subnet peers capable of relaying a Wake-on-LAN
/// magic packet to a sleeping/powered-off target machine.
///
/// Priority order:
/// 1. Online routers (`is_router == true`, e.g., OpenWrt gateways) on the same LAN subnet.
/// 2. Always-on Linux peers (`always_on == true`, Linux OS) on the same LAN subnet.
/// 3. Other online Linux peers -> other always-on peers -> other online same-subnet peers.
///
/// Ties within a tier break by lowest `rtt_ms`, then lexicographical `peer_id`.
pub fn select_wol_relay_peers(
    target_subnet_cidrs: &[String],
    online_peers: &[WolRelayPeer],
) -> Vec<SelectedWolRelay> {
    let target_nets: Vec<Ipv4Net> = target_subnet_cidrs
        .iter()
        .filter_map(|s| parse_lan_v4_cidr(s))
        .collect();
    if target_nets.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<(u8, u32, String, SelectedWolRelay)> = Vec::new();
    for peer in online_peers {
        if !peer.online {
            continue;
        }
        // Require exact matching normalized LAN subnet (equal network address AND
        // prefix length) so overlapping CIDRs never emit a wrong broadcast address.
        let mut best_match: Option<Ipv4Net> = None;
        for peer_cidr in &peer.lan_subnets {
            let Some(pnet) = parse_lan_v4_cidr(peer_cidr) else {
                continue;
            };
            for &tnet in &target_nets {
                if pnet.network() == tnet.network()
                    && pnet.prefix_len() == tnet.prefix_len()
                    && best_match.is_none_or(|cur| {
                        (pnet.prefix_len(), std::cmp::Reverse(pnet.network()))
                            > (cur.prefix_len(), std::cmp::Reverse(cur.network()))
                    })
                {
                    best_match = Some(pnet);
                }
            }
        }

        if let Some(matched) = best_match {
            let tier = compute_priority_tier(peer);
            let rtt = peer.rtt_ms.unwrap_or(u32::MAX);
            candidates.push((
                tier,
                rtt,
                peer.peer_id.clone(),
                SelectedWolRelay {
                    peer_id: peer.peer_id.clone(),
                    name: peer.name.clone(),
                    matched_subnet: matched.to_string(),
                    broadcast_addr: matched.broadcast(),
                    priority_tier: tier,
                },
            ));
        }
    }

    candidates.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    candidates.into_iter().map(|(_, _, _, sel)| sel).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_colon_hyphen_and_bare_hex_mac_and_rejects_invalid() {
        let expected = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        assert_eq!(parse_mac_address("aa:bb:cc:dd:ee:ff").unwrap(), expected);
        assert_eq!(parse_mac_address("AA-BB-CC-DD-EE-FF").unwrap(), expected);
        assert_eq!(parse_mac_address("aabbccddeeff").unwrap(), expected);
        assert_eq!(format_mac_address(expected), "aa:bb:cc:dd:ee:ff");

        assert!(parse_mac_address("aa:bb-cc:dd:ee:ff").is_err());
        assert!(parse_mac_address("00:00:00:00:00:00").is_err());
        assert!(parse_mac_address("ff:ff:ff:ff:ff:ff").is_err());
        assert!(parse_mac_address("01:00:5e:00:00:01").is_err());
        assert!(parse_mac_address("zz:bb:cc:dd:ee:ff").is_err());
        assert!(parse_mac_address("aa:bb:cc").is_err());
    }

    #[test]
    fn builds_exact_102_byte_ieee_wol_magic_packet() {
        let mac = [0x10, 0x22, 0x33, 0x44, 0x55, 0x66];
        let pkt = build_magic_packet(mac);
        assert_eq!(pkt.len(), WOL_MAGIC_PACKET_LEN);
        assert_eq!(&pkt[0..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }
        assert_eq!(build_magic_packet_str("10-22-33-44-55-66").unwrap(), pkt);
    }

    #[test]
    fn sends_wol_magic_packet_over_loopback_udp_and_rejects_nonstandard_remote_port() {
        let mac = parse_mac_address("de:ad:be:ef:01:02").unwrap();
        // Remote non-standard port MUST be rejected fail-closed even if allow_loopback_test_port=true.
        let bad_remote: SocketAddr = "192.168.1.255:12345".parse().unwrap();
        assert!(send_wol_magic_packet_to(mac, bad_remote, true).is_err());
        assert!(send_wol_magic_packet(mac, Ipv4Addr::BROADCAST, 80).is_err());

        // Real loopback UDP roundtrip verification.
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind loopback receiver");
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let addr = receiver.local_addr().unwrap();

        let sent = send_wol_magic_packet_to(mac, addr, true).expect("send loopback WoL");
        assert_eq!(sent, WOL_MAGIC_PACKET_LEN);

        let mut buf = [0u8; 256];
        let (n, _) = receiver.recv_from(&mut buf).expect("recv WoL packet");
        assert_eq!(n, WOL_MAGIC_PACKET_LEN);
        assert_eq!(&buf[..n], &build_magic_packet(mac));
    }

    #[test]
    fn selects_same_subnet_relays_prioritizing_routers_then_always_on_linux() {
        let target_subnets = vec![
            "100.64.0.15/10".to_string(), // overlay CGNAT -> MUST be ignored!
            "192.168.31.42/24".to_string(),
        ];
        let peers = vec![
            WolRelayPeer {
                peer_id: "p-offline-router".into(),
                name: "OfflineRouter".into(),
                os: "openwrt".into(),
                is_router: true,
                online: false,
                always_on: true,
                lan_subnets: vec!["192.168.31.1/24".into()],
                rtt_ms: Some(1),
            },
            WolRelayPeer {
                peer_id: "p-win".into(),
                name: "Surface".into(),
                os: "windows".into(),
                is_router: false,
                online: true,
                always_on: false,
                lan_subnets: vec!["192.168.31.88/24".into()],
                rtt_ms: Some(2),
            },
            WolRelayPeer {
                peer_id: "p-linux-server".into(),
                name: "HomeLinux".into(),
                os: "linux".into(),
                is_router: false,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.10/24".into()],
                rtt_ms: Some(5),
            },
            WolRelayPeer {
                peer_id: "p-router-slow".into(),
                name: "XiaoQiang".into(),
                os: "openwrt".into(),
                is_router: true,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.1/24".into()],
                rtt_ms: Some(12),
            },
            WolRelayPeer {
                peer_id: "p-router-fast".into(),
                name: "home-router".into(),
                os: "openwrt".into(),
                is_router: true,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.1/24".into()],
                rtt_ms: Some(4),
            },
            WolRelayPeer {
                peer_id: "p-other-lan-router".into(),
                name: "OfficeRouter".into(),
                os: "openwrt".into(),
                is_router: true,
                online: true,
                always_on: true,
                lan_subnets: vec!["100.64.0.99/10".into(), "192.168.50.1/24".into()],
                rtt_ms: Some(1),
            },
        ];

        let selected = select_wol_relay_peers(&target_subnets, &peers);
        let ids: Vec<&str> = selected.iter().map(|s| s.peer_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["p-router-fast", "p-router-slow", "p-linux-server", "p-win"]
        );
        assert_eq!(selected[0].priority_tier, 0);
        assert_eq!(selected[0].matched_subnet, "192.168.31.0/24");
        assert_eq!(selected[0].broadcast_addr, Ipv4Addr::new(192, 168, 31, 255));
        assert_eq!(selected[2].priority_tier, 1);
        assert_eq!(selected[3].priority_tier, 4);
    }

    #[test]
    fn rejects_overlapping_cidrs_with_mismatched_prefix_or_network() {
        let target_24 = vec!["192.168.31.42/24".to_string()];
        let target_16 = vec!["192.168.31.42/16".to_string()];

        let peers = vec![
            WolRelayPeer {
                peer_id: "p-supernet-16".into(),
                name: "Supernet16".into(),
                os: "openwrt".into(),
                is_router: true,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.0.1/16".into()],
                rtt_ms: Some(1),
            },
            WolRelayPeer {
                peer_id: "p-subnet-25".into(),
                name: "Subnet25".into(),
                os: "linux".into(),
                is_router: false,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.1/25".into()],
                rtt_ms: Some(1),
            },
            WolRelayPeer {
                peer_id: "p-exact-24".into(),
                name: "Exact24".into(),
                os: "linux".into(),
                is_router: false,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.200/24".into()],
                rtt_ms: Some(5),
            },
            WolRelayPeer {
                peer_id: "p-bare-ip".into(),
                name: "BareIp".into(),
                os: "linux".into(),
                is_router: true,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.1".into()],
                rtt_ms: Some(1),
            },
        ];

        // Target /24 must ONLY match p-exact-24, NEVER /16 supernet or /25 narrower subnet!
        let sel_24 = select_wol_relay_peers(&target_24, &peers);
        assert_eq!(sel_24.len(), 1);
        assert_eq!(sel_24[0].peer_id, "p-exact-24");
        assert_eq!(sel_24[0].matched_subnet, "192.168.31.0/24");
        assert_eq!(sel_24[0].broadcast_addr, Ipv4Addr::new(192, 168, 31, 255));

        // Target /16 must ONLY match p-supernet-16, NEVER /24 or /25 subnets!
        let sel_16 = select_wol_relay_peers(&target_16, &peers);
        assert_eq!(sel_16.len(), 1);
        assert_eq!(sel_16[0].peer_id, "p-supernet-16");
        assert_eq!(sel_16[0].matched_subnet, "192.168.0.0/16");
        assert_eq!(sel_16[0].broadcast_addr, Ipv4Addr::new(192, 168, 255, 255));
    }

    #[test]
    fn rejects_supernets_extending_outside_single_rfc1918_private_block() {
        // 192.168.0.0/15 covers 192.168.0.0..=192.169.255.255 (spills into public space!).
        assert!(parse_lan_v4_cidr("192.168.0.0/15").is_none());
        assert!(parse_lan_v4_cidr("192.168.1.5/15").is_none());
        // 172.16.0.0/11 truncates to 172.0.0.0/11 (spills outside 172.16/12).
        assert!(parse_lan_v4_cidr("172.16.0.0/11").is_none());
        // 10.0.0.0/7 covers 10.0.0.0..=11.255.255.255.
        assert!(parse_lan_v4_cidr("10.0.0.0/7").is_none());
        // CGNAT overlay & loopback & public rejected.
        assert!(parse_lan_v4_cidr("100.64.0.0/10").is_none());
        assert!(parse_lan_v4_cidr("127.0.0.0/8").is_none());
        assert!(parse_lan_v4_cidr("8.8.8.0/24").is_none());

        // Exact RFC 1918 boundary blocks and proper subsets are accepted.
        assert!(parse_lan_v4_cidr("192.168.0.0/16").is_some());
        assert!(parse_lan_v4_cidr("172.16.0.0/12").is_some());
        assert!(parse_lan_v4_cidr("10.0.0.0/8").is_some());
        assert!(parse_lan_v4_cidr("192.168.1.1/24").is_some());

        // End-to-end relay selection must return empty for 192.168.0.0/15 even if peer advertises it.
        let peers = vec![WolRelayPeer {
            peer_id: "p-bad-supernet".into(),
            name: "BadSupernet".into(),
            os: "openwrt".into(),
            is_router: true,
            online: true,
            always_on: true,
            lan_subnets: vec!["192.168.0.1/15".into()],
            rtt_ms: Some(1),
        }];
        assert!(select_wol_relay_peers(&["192.168.0.50/15".into()], &peers).is_empty());
    }
}
