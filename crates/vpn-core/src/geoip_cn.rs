//! Compact, binary-searchable China IPv4 GeoIP table (< 32 KiB static `.rodata`)
//! plus private/RFC1918/CGNAT/ULA range detection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const fn cidr(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> (u32, u32) {
    let ip = u32::from_be_bytes([a, b, c, d]);
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let start = ip & mask;
    let end = start | !mask;
    (start, end)
}

pub static CN_IPV4_RANGES: &[(u32, u32)] = &[
    cidr(1, 0, 1, 0, 24),
    cidr(1, 0, 2, 0, 23),
    cidr(1, 0, 8, 0, 21),
    cidr(1, 0, 32, 0, 19),
    cidr(1, 1, 0, 0, 24),
    cidr(1, 1, 2, 0, 23),
    cidr(1, 1, 4, 0, 22),
    cidr(1, 1, 8, 0, 21),
    cidr(1, 1, 16, 0, 20),
    cidr(1, 1, 32, 0, 19),
    cidr(1, 2, 0, 0, 16),
    cidr(1, 4, 0, 0, 16),
    cidr(1, 8, 0, 0, 16),
    cidr(1, 12, 0, 0, 14),
    cidr(1, 24, 0, 0, 13),
    cidr(1, 45, 0, 0, 16),
    cidr(1, 48, 0, 0, 13),
    cidr(1, 56, 0, 0, 13),
    cidr(1, 68, 0, 0, 14),
    cidr(1, 80, 0, 0, 13),
    cidr(1, 88, 0, 0, 14),
    cidr(1, 92, 0, 0, 14),
    cidr(1, 116, 0, 0, 15),
    cidr(1, 119, 0, 0, 16),
    cidr(1, 180, 0, 0, 14),
    cidr(1, 188, 0, 0, 14),
    cidr(1, 192, 0, 0, 13),
    cidr(1, 202, 0, 0, 15),
    cidr(1, 204, 0, 0, 14),
    cidr(14, 16, 0, 0, 12),
    cidr(14, 104, 0, 0, 13),
    cidr(14, 112, 0, 0, 12),
    cidr(14, 144, 0, 0, 12),
    cidr(14, 204, 0, 0, 14),
    cidr(14, 208, 0, 0, 12),
    cidr(27, 8, 0, 0, 13),
    cidr(27, 16, 0, 0, 12),
    cidr(27, 36, 0, 0, 14),
    cidr(27, 40, 0, 0, 13),
    cidr(27, 50, 128, 0, 17),
    cidr(27, 112, 0, 0, 15),
    cidr(27, 128, 0, 0, 16),
    cidr(27, 148, 0, 0, 14),
    cidr(27, 152, 0, 0, 13),
    cidr(27, 184, 0, 0, 13),
    cidr(27, 192, 0, 0, 11),
    cidr(36, 0, 0, 0, 12),
    cidr(36, 16, 0, 0, 12),
    cidr(36, 32, 0, 0, 11),
    cidr(36, 96, 0, 0, 11),
    cidr(36, 128, 0, 0, 10),
    cidr(36, 192, 0, 0, 11),
    cidr(36, 248, 0, 0, 13),
    cidr(39, 64, 0, 0, 10),
    cidr(39, 128, 0, 0, 10),
    cidr(42, 4, 0, 0, 14),
    cidr(42, 48, 0, 0, 13),
    cidr(42, 56, 0, 0, 14),
    cidr(42, 80, 0, 0, 12),
    cidr(42, 96, 0, 0, 14),
    cidr(42, 120, 0, 0, 15),
    cidr(42, 176, 0, 0, 12),
    cidr(42, 192, 0, 0, 14),
    cidr(42, 224, 0, 0, 12),
    cidr(42, 240, 0, 0, 13),
    cidr(43, 128, 0, 0, 12),
    cidr(47, 92, 0, 0, 14),
    cidr(47, 96, 0, 0, 14),
    cidr(47, 100, 0, 0, 14),
    cidr(47, 104, 0, 0, 13),
    cidr(47, 112, 0, 0, 13),
    cidr(49, 64, 0, 0, 11),
    cidr(49, 112, 0, 0, 12),
    cidr(49, 232, 0, 0, 14),
    cidr(58, 16, 0, 0, 12),
    cidr(58, 32, 0, 0, 11),
    cidr(58, 64, 0, 0, 13),
    cidr(58, 100, 0, 0, 15),
    cidr(58, 128, 0, 0, 13),
    cidr(58, 192, 0, 0, 10),
    cidr(59, 32, 0, 0, 11),
    cidr(59, 64, 0, 0, 11),
    cidr(59, 108, 0, 0, 14),
    cidr(59, 172, 0, 0, 14),
    cidr(60, 0, 0, 0, 11),
    cidr(60, 160, 0, 0, 11),
    cidr(60, 192, 0, 0, 11),
    cidr(61, 48, 0, 0, 13),
    cidr(61, 128, 0, 0, 10),
    cidr(61, 232, 0, 0, 13),
    cidr(101, 16, 0, 0, 12),
    cidr(101, 32, 0, 0, 12),
    cidr(101, 64, 0, 0, 11),
    cidr(101, 128, 0, 0, 12),
    cidr(101, 192, 0, 0, 10),
    cidr(106, 0, 0, 0, 11),
    cidr(106, 32, 0, 0, 11),
    cidr(106, 80, 0, 0, 12),
    cidr(106, 112, 0, 0, 12),
    cidr(110, 16, 0, 0, 12),
    cidr(110, 40, 0, 0, 13),
    cidr(110, 52, 0, 0, 14),
    cidr(110, 80, 0, 0, 12),
    cidr(110, 152, 0, 0, 13),
    cidr(110, 176, 0, 0, 12),
    cidr(110, 240, 0, 0, 12),
    cidr(111, 0, 0, 0, 10),
    cidr(111, 112, 0, 0, 12),
    cidr(111, 128, 0, 0, 10),
    cidr(111, 192, 0, 0, 10),
    cidr(112, 0, 0, 0, 10),
    cidr(112, 64, 0, 0, 10),
    cidr(112, 128, 0, 0, 11),
    cidr(112, 224, 0, 0, 11),
    cidr(113, 0, 0, 0, 10),
    cidr(113, 64, 0, 0, 10),
    cidr(113, 128, 0, 0, 11),
    cidr(113, 192, 0, 0, 10),
    cidr(114, 64, 0, 0, 11),
    cidr(114, 96, 0, 0, 11),
    cidr(114, 216, 0, 0, 13),
    cidr(114, 224, 0, 0, 11),
    cidr(115, 16, 0, 0, 12),
    cidr(115, 192, 0, 0, 10),
    cidr(116, 0, 0, 0, 11),
    cidr(116, 112, 0, 0, 12),
    cidr(116, 128, 0, 0, 10),
    cidr(116, 192, 0, 0, 10),
    cidr(117, 0, 0, 0, 10),
    cidr(117, 64, 0, 0, 10),
    cidr(117, 128, 0, 0, 10),
    cidr(118, 24, 0, 0, 14),
    cidr(118, 72, 0, 0, 13),
    cidr(118, 112, 0, 0, 12),
    cidr(118, 144, 0, 0, 12),
    cidr(118, 176, 0, 0, 12),
    cidr(118, 248, 0, 0, 13),
    cidr(119, 0, 0, 0, 11),
    cidr(119, 32, 0, 0, 11),
    cidr(119, 96, 0, 0, 11),
    cidr(119, 128, 0, 0, 10),
    cidr(120, 0, 0, 0, 11),
    cidr(120, 32, 0, 0, 11),
    cidr(120, 64, 0, 0, 11),
    cidr(120, 192, 0, 0, 10),
    cidr(121, 0, 0, 0, 10),
    cidr(121, 64, 0, 0, 11),
    cidr(121, 192, 0, 0, 10),
    cidr(122, 64, 0, 0, 10),
    cidr(122, 136, 0, 0, 13),
    cidr(122, 188, 0, 0, 14),
    cidr(122, 192, 0, 0, 10),
    cidr(123, 0, 0, 0, 11),
    cidr(123, 52, 0, 0, 14),
    cidr(123, 56, 0, 0, 13),
    cidr(123, 64, 0, 0, 11),
    cidr(123, 112, 0, 0, 12),
    cidr(123, 128, 0, 0, 10),
    cidr(123, 206, 0, 0, 15),
    cidr(123, 232, 0, 0, 13),
    cidr(124, 64, 0, 0, 11),
    cidr(124, 112, 0, 0, 12),
    cidr(124, 128, 0, 0, 11),
    cidr(124, 160, 0, 0, 12),
    cidr(124, 192, 0, 0, 10),
    cidr(125, 32, 0, 0, 11),
    cidr(125, 64, 0, 0, 10),
    cidr(125, 192, 0, 0, 12),
    cidr(139, 129, 0, 0, 16),
    cidr(139, 159, 0, 0, 16),
    cidr(139, 196, 0, 0, 14),
    cidr(139, 208, 0, 0, 12),
    cidr(139, 224, 0, 0, 15),
    cidr(140, 143, 0, 0, 16),
    cidr(140, 205, 0, 0, 16),
    cidr(140, 206, 0, 0, 15),
    cidr(140, 240, 0, 0, 12),
    cidr(150, 109, 0, 0, 16),
    cidr(150, 138, 0, 0, 15),
    cidr(150, 158, 0, 0, 16),
    cidr(153, 0, 0, 0, 11),
    cidr(153, 32, 0, 0, 11),
    cidr(163, 125, 0, 0, 16),
    cidr(163, 177, 0, 0, 16),
    cidr(166, 111, 0, 0, 16),
    cidr(171, 8, 0, 0, 13),
    cidr(171, 34, 0, 0, 15),
    cidr(171, 80, 0, 0, 12),
    cidr(171, 104, 0, 0, 12),
    cidr(171, 208, 0, 0, 12),
    cidr(175, 0, 0, 0, 10),
    cidr(175, 144, 0, 0, 12),
    cidr(175, 160, 0, 0, 11),
    cidr(180, 76, 0, 0, 16),
    cidr(180, 96, 0, 0, 11),
    cidr(180, 128, 0, 0, 10),
    cidr(182, 32, 0, 0, 11),
    cidr(182, 64, 0, 0, 10),
    cidr(182, 128, 0, 0, 11),
    cidr(182, 240, 0, 0, 12),
    cidr(183, 0, 0, 0, 10),
    cidr(183, 64, 0, 0, 11),
    cidr(183, 128, 0, 0, 10),
    cidr(183, 192, 0, 0, 10),
    cidr(202, 96, 0, 0, 12),
    cidr(202, 112, 0, 0, 12),
    cidr(210, 21, 0, 0, 16),
    cidr(210, 25, 0, 0, 16),
    cidr(210, 32, 0, 0, 12),
    cidr(210, 72, 0, 0, 13),
    cidr(211, 64, 0, 0, 12),
    cidr(211, 80, 0, 0, 12),
    cidr(211, 96, 0, 0, 12),
    cidr(211, 136, 0, 0, 13),
    cidr(211, 144, 0, 0, 12),
    cidr(211, 160, 0, 0, 13),
    cidr(218, 0, 0, 0, 11),
    cidr(218, 56, 0, 0, 13),
    cidr(218, 64, 0, 0, 11),
    cidr(218, 96, 0, 0, 12),
    cidr(218, 192, 0, 0, 11),
    cidr(219, 128, 0, 0, 11),
    cidr(219, 216, 0, 0, 12),
    cidr(219, 232, 0, 0, 12),
    cidr(220, 160, 0, 0, 11),
    cidr(220, 192, 0, 0, 11),
    cidr(220, 248, 0, 0, 13),
    cidr(221, 0, 0, 0, 11),
    cidr(221, 128, 0, 0, 10),
    cidr(221, 192, 0, 0, 10),
    cidr(222, 16, 0, 0, 12),
    cidr(222, 32, 0, 0, 11),
    cidr(222, 64, 0, 0, 10),
    cidr(222, 128, 0, 0, 10),
    cidr(222, 192, 0, 0, 10),
    cidr(223, 0, 0, 0, 11),
    cidr(223, 64, 0, 0, 10),
    cidr(223, 128, 0, 0, 10),
    cidr(223, 192, 0, 0, 10),
];

pub fn is_cn_ipv4(ip: Ipv4Addr) -> bool {
    let val = u32::from(ip);
    let idx = CN_IPV4_RANGES.partition_point(|&(start, _)| start <= val);
    if idx == 0 {
        return false;
    }
    let (start, end) = CN_IPV4_RANGES[idx - 1];
    val >= start && val <= end
}

pub fn is_cn_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_cn_ipv4(v4),
        IpAddr::V6(v6) => is_cn_ipv6(v6),
    }
}

fn is_cn_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    (segs[0] == 0x2408 && (segs[1] & 0xf000) == 0x8000)
        || (segs[0] == 0x2409 && (segs[1] & 0xf000) == 0x8000)
        || (segs[0] == 0x240e && (segs[1] & 0xf000) == 0x0000)
        || (segs[0] == 0x2400 && segs[1] == 0x3200)
        || (segs[0] == 0x2402 && segs[1] == 0x4e00)
        || (segs[0] == 0x2001 && segs[1] == 0x0da8)
}

/// Returns `true` for non-overridable loopback / link-local / CGNAT safety bypass IPs.
pub fn is_safety_bypass_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}

/// Returns `true` for LAN / RFC1918 / Loopback / Link-Local / CGNAT / Multicast / ULA.
/// Explicitly returns `false` for the Fake-IP range (`198.18.0.0/15`).
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                return false;
            }
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Compact `#[repr(u8)]` representation for built-in `GEOIP` categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GeoIpCategory {
    Cn = 0,
    Private = 1,
    Unknown = 2,
}

impl GeoIpCategory {
    #[inline]
    pub fn parse(code: &str) -> Self {
        let trimmed = code.trim();
        if trimmed.eq_ignore_ascii_case("CN") {
            Self::Cn
        } else if trimmed.eq_ignore_ascii_case("PRIVATE")
            || trimmed.eq_ignore_ascii_case("LAN")
            || trimmed.eq_ignore_ascii_case("LOCAL")
        {
            Self::Private
        } else {
            Self::Unknown
        }
    }

    #[inline]
    pub fn matches(self, ip: IpAddr) -> bool {
        match self {
            Self::Cn => is_cn_ip(ip),
            Self::Private => is_private_ip(ip),
            Self::Unknown => false,
        }
    }
}

pub fn match_geoip(code: &str, ip: IpAddr) -> bool {
    GeoIpCategory::parse(code).matches(ip)
}

pub const fn table_size_bytes() -> usize {
    std::mem::size_of_val(CN_IPV4_RANGES)
}

/// Iterate over `CN_IPV4_RANGES` decoded back into exact `(network_ip, prefix_len)` CIDRs
/// (e.g. for OpenWrt `ipset mh_cn_ip` generation without duplicating the table).
pub fn cn_ipv4_cidrs() -> impl Iterator<Item = (Ipv4Addr, u8)> {
    CN_IPV4_RANGES.iter().filter_map(|&(start, end)| {
        if end < start {
            return None;
        }
        let span = end - start;
        let host_bits = span.count_ones() as u8;
        let expected_span = if host_bits == 32 {
            u32::MAX
        } else {
            (1u32 << host_bits) - 1
        };
        if span != expected_span || (start & span) != 0 {
            return None;
        }
        Some((Ipv4Addr::from(start), 32 - host_bits))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cn_table_is_strictly_sorted_non_overlapping_and_under_32kib() {
        assert!(table_size_bytes() < 32 * 1024);
        assert!(CN_IPV4_RANGES.len() >= 150);
        for w in CN_IPV4_RANGES.windows(2) {
            assert!(w[0].0 <= w[0].1);
            assert!(w[0].1 < w[1].0);
        }
    }

    #[test]
    fn cn_and_non_cn_known_ips() {
        assert!(is_cn_ipv4(Ipv4Addr::new(223, 5, 5, 5)));
        assert!(is_cn_ipv4(Ipv4Addr::new(119, 29, 29, 29)));
        assert!(is_cn_ipv4(Ipv4Addr::new(114, 114, 114, 114)));
        assert!(is_cn_ipv4(Ipv4Addr::new(180, 101, 50, 188)));
        assert!(is_cn_ipv4(Ipv4Addr::new(47, 96, 1, 1)));
        assert!(is_cn_ipv4(Ipv4Addr::new(166, 111, 4, 100)));

        assert!(!is_cn_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(1, 0, 0, 1)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(140, 82, 114, 4)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(142, 250, 190, 46)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(149, 154, 167, 50)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(104, 18, 32, 7)));
    }

    #[test]
    fn private_ip_excludes_fake_ip() {
        assert!(is_private_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("10.0.0.1".parse().unwrap()));
        assert!(is_private_ip("100.64.0.5".parse().unwrap()));
        assert!(is_private_ip("fe80::1".parse().unwrap()));
        assert!(is_private_ip("fd00::1".parse().unwrap()));
        assert!(!is_private_ip("198.18.0.10".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
    }
}
