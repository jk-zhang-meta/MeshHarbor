// SPDX-License-Identifier: MPL-2.0
//! Keep a third-party mesh VPN's addresses out of a remote-desktop session's
//! ICE host candidates.
//!
//! Field 2026-11-11 (V0027, Surface controlled ↔ MacBook browser on one LAN,
//! both running Tailscale): in 3 of 5 sessions the FIRST selected pair was
//! `host <-> prflx` on the two hosts' Tailscale addresses, and media only
//! moved to `srflx` and then to the LAN `host` pair 0.5–1.5 s later — two
//! pair switches per session, and the first frames carried inside somebody
//! else's WireGuard tunnel (DERP-relayed whenever Tailscale itself is).
//!
//! Why this is not a CIDR rule: `100.64.0.0/10` is real CGNAT space that ISPs,
//! LTE modems and cloud VPCs hand out on a physical NIC, so stripping the `/10`
//! would remove a legitimate host candidate (the same caveat as the overlay
//! interface-name rule in `peer.rs`). And it cannot be an interface-NAME rule
//! in `webrtc-ice`: on Windows `webrtc-util` reports every interface name as
//! `""`, so the `SettingEngine` interface filter never sees "Tailscale" there.
//!
//! So the interface is identified HERE, from `if-addrs` (which carries the
//! Windows FriendlyName), and only its ADDRESSES go into the `SettingEngine`
//! IP filter. An interface is Tailscale's when either
//! - its name contains `tailscale` (Windows `Tailscale`, Linux `tailscale0`), or
//! - it carries an address in Tailscale's fixed ULA `fd7a:115c:a1e0::/48`
//!   (also on macOS, whose kernel-named `utunN` says nothing about its owner).
//!
//! Our own overlay interface is never matched (`peer::is_overlay_iface`), and
//! the overlay's own ULA (`fd72:6f6f:6d6c::/48`) is a different prefix.
//!
//! Default OFF (opt-in: `MESHHARBORD_ICE_SKIP_TAILSCALE_HOST=1`/`true`/`yes`/`on`).
//! Field A/B 2026-11-11, interleaved 3 vs 3 on that same LAN: ON removed the
//! Tailscale pair every time (0/3 first pairs on it vs 3/3 OFF), but ttff got
//! WORSE (1.24–1.52 s ON vs 0.85–0.90 s OFF): the next pair the browser
//! nominates is srflx or relay, not the LAN host pair, which arrives late in
//! both arms. Until the LAN pair is first, the Tailscale pair is the faster
//! start, so the skip stays opt-in.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tunnel_core::env::node_env;
use webrtc::ice::agent::agent_config::IpFilterFn;

use crate::rc_overlay::RcOverlay;

/// Tailscale's ULA, assigned on every OS next to the node's `100.x` address.
const TAILSCALE_ULA: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0);
const TAILSCALE_ULA_PREFIX: u32 = 48;

/// RFC 2544 benchmarking block (`198.18.0.0/15`, daily Clash/Mihomo FakeIP TUN)
/// and RFC 5737 documentation block (`192.0.2.0/24`, surgical Game-Boost Meta TUN
/// `192.0.2.1/30` + `198.51.100.0/24` + `203.0.113.0/24`) — never routable by
/// remote WebRTC peers.
fn in_fakeip_cidr(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            (a == 198 && (b == 18 || b == 19)) || v4.is_documentation()
        }
        IpAddr::V6(_) => false,
    }
}

/// Foreign VPN / proxy TUN adapter name tokens (lowercased). Never applied to
/// MeshHarbor's own overlay adapter (`peer::is_overlay_iface`) or physical NICs.
const FOREIGN_VPN_NAME_TOKENS: &[&str] = &[
    "tailscale",
    "zerotier",
    "cloudflarewarp",
    "warp",
    "clash",
    "mihomo",
    "sing-box",
    "singbox",
    "flclash",
    "wireguard",
    "openvpn",
    "anyconnect",
    "cisco",
    "globalprotect",
    "pan-gp",
    "checkpoint",
    "fortinet",
    "nordlynx",
    "mullvad",
    "proton",
];

fn is_foreign_vpn_iface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if FOREIGN_VPN_NAME_TOKENS.iter().any(|tok| lower.contains(tok)) {
        return true;
    }
    // ZeroTier interfaces on Linux/Windows/macOS (`zt...` >= 6 chars) or
    // third-party WireGuard (`wg0`..`wg99`) — never matches physical eth/en/wlan.
    (lower.starts_with("zt") && lower.len() >= 6 && lower[2..].bytes().all(|b| b.is_ascii_alphanumeric()))
        || (lower.starts_with("wg") && lower.len() >= 3 && lower[2..].bytes().all(|b| b.is_ascii_digit()))
}

fn in_tailscale_ula(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            let mask = u128::MAX << (128 - TAILSCALE_ULA_PREFIX);
            (u128::from(*v6) & mask) == (u128::from(TAILSCALE_ULA) & mask)
        }
        IpAddr::V4(_) => false,
    }
}

/// `MESHHARBORD_ICE_SKIP_TAILSCALE_HOST`: default off; only `1`/`true`/`yes`/`on` turn it on.
pub fn parse_skip_enabled(raw: Option<&str>) -> bool {
    matches!(
        raw.map(str::trim),
        Some(v) if v == "1"
            || v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("yes")
            || v.eq_ignore_ascii_case("on")
    )
}

pub fn skip_enabled_from_env() -> bool {
    let val = node_env("ICE_SKIP_FOREIGN_VPN_HOST")
        .or_else(|| node_env("ICE_SKIP_TAILSCALE_HOST"))
        .or_else(|| std::env::var("MESHHARBOR_ICE_SKIP_TAILSCALE_HOST").ok());
    parse_skip_enabled(val.as_deref())
}

/// Every address of every Tailscale interface in `ifaces` (`(name, ip)` rows,
/// one per address, as `if-addrs` lists them).
pub fn tailscale_ips<I>(ifaces: I) -> HashSet<IpAddr>
where
    I: IntoIterator<Item = (String, IpAddr)>,
{
    let mut by_iface: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for (name, ip) in ifaces {
        by_iface.entry(name).or_default().push(ip);
    }
    let mut out = HashSet::new();
    for (name, ips) in by_iface {
        if crate::peer::is_overlay_iface(&name) {
            continue;
        }
        let named = name.to_ascii_lowercase().contains("tailscale");
        if named || ips.iter().any(in_tailscale_ula) {
            out.extend(ips);
        }
    }
    out
}

/// Broadened foreign-VPN / proxy TUN address detector covering Tailscale,
/// ZeroTier, Cloudflare WARP, Clash/Mihomo/Sing-box FakeIP (`198.18.0.0/15`),
/// third-party WireGuard (`wg*`), OpenVPN, AnyConnect, GlobalProtect,
/// CheckPoint, Fortinet, NordLynx, Mullvad, and Proton while NEVER touching
/// MeshHarbor's own overlay adapter or ISP CGNAT on physical NICs.
pub fn foreign_vpn_ips<I>(ifaces: I) -> HashSet<IpAddr>
where
    I: IntoIterator<Item = (String, IpAddr)>,
{
    let mut by_iface: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for (name, ip) in ifaces {
        by_iface.entry(name).or_default().push(ip);
    }
    let mut out = HashSet::new();
    for (name, ips) in by_iface {
        if crate::peer::is_overlay_iface(&name) {
            continue;
        }
        if is_foreign_vpn_iface_name(&name)
            || ips.iter().any(in_tailscale_ula)
            || ips.iter().any(in_fakeip_cidr)
        {
            out.extend(ips);
        }
    }
    out
}

/// Extract non-routable FakeIP (`198.18.0.0/15`) addresses (always skipped on
/// non-overlay adapters because remote WebRTC peers can never reach them).
pub fn fakeip_ips<I>(ifaces: I) -> HashSet<IpAddr>
where
    I: IntoIterator<Item = (String, IpAddr)>,
{
    ifaces
        .into_iter()
        .filter(|(name, ip)| !crate::peer::is_overlay_iface(name) && in_fakeip_cidr(ip))
        .map(|(_, ip)| ip)
        .collect()
}

/// This host's foreign-VPN / non-routable FakeIP addresses to leave out of ICE
/// host candidates. Always skips unroutable FakeIP (`198.18.0.0/15`); skips
/// all foreign VPNs (Tailscale/ZeroTier/WARP/WireGuard/corp VPN) when
/// `ICE_SKIP_FOREIGN_VPN_HOST` or `ICE_SKIP_TAILSCALE_HOST` is enabled.
pub fn host_ips_to_skip() -> HashSet<IpAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return HashSet::new();
    };
    let rows: Vec<(String, IpAddr)> = ifaces
        .into_iter()
        .map(|i| {
            let ip = i.ip();
            (i.name, ip)
        })
        .collect();
    if skip_enabled_from_env() {
        foreign_vpn_ips(rows)
    } else {
        fakeip_ips(rows)
    }
}

/// Validate that a candidate IPv4 is not in FakeIP space (for tests/helpers).
#[allow(dead_code)]
pub fn is_fakeip_v4(ip: Ipv4Addr) -> bool {
    in_fakeip_cidr(&IpAddr::V4(ip))
}

/// The session's `SettingEngine` IP filter: the overlay rule from
/// [`RcOverlay::keeps_local`] (only when the device keeps RC off the overlay)
/// AND not one of `skip`. `None` when neither applies, so no filter is
/// installed, exactly as before.
pub fn local_ip_filter(rc_overlay: &RcOverlay, skip: HashSet<IpAddr>) -> Option<IpFilterFn> {
    if rc_overlay.allow && skip.is_empty() && !rc_overlay.zone_strict {
        return None;
    }
    let keep = rc_overlay.clone();
    Some(Box::new(move |ip: IpAddr| {
        keep.keeps_local(ip) && !skip.contains(&ip)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn row(name: &str, ip: &str) -> (String, IpAddr) {
        (name.to_string(), ip.parse().unwrap())
    }

    #[test]
    fn windows_friendly_name_tailscale_is_skipped_and_lan_kept() {
        let s = tailscale_ips(vec![
            row("Tailscale", "100.101.102.103"),
            row("Tailscale", "fd7a:115c:a1e0::aa"),
            row("Wi-Fi", "192.168.1.50"),
        ]);
        assert_eq!(s.len(), 2);
        assert!(s.contains(&"100.101.102.103".parse().unwrap()));
        assert!(!s.contains(&"192.168.1.50".parse().unwrap()));
    }

    #[test]
    fn linux_tailscale0_is_skipped() {
        let s = tailscale_ips(vec![
            row("tailscale0", "100.90.1.2"),
            row("eth0", "10.0.0.5"),
        ]);
        assert_eq!(s, HashSet::from(["100.90.1.2".parse().unwrap()]));
    }

    #[test]
    fn macos_utun_is_identified_by_the_tailscale_ula_only() {
        let s = tailscale_ips(vec![
            row("utun4", "100.90.1.2"),
            row("utun4", "fd7a:115c:a1e0:ab12::1"),
            // Another VPN's utun with a CGNAT address but no Tailscale ULA: kept.
            row("utun2", "100.70.0.5"),
            row("en0", "192.168.1.10"),
        ]);
        assert_eq!(
            s,
            HashSet::from([
                "100.90.1.2".parse().unwrap(),
                "fd7a:115c:a1e0:ab12::1".parse().unwrap()
            ])
        );
    }

    #[test]
    fn isp_cgnat_address_on_a_physical_nic_is_kept() {
        let s = tailscale_ips(vec![
            row("Ethernet", "100.72.3.4"),
            row("wlan0", "100.100.9.9"),
        ]);
        assert!(s.is_empty(), "{s:?}");
    }

    #[test]
    fn our_overlay_interface_is_never_skipped() {
        let s = tailscale_ips(vec![
            row("MeshHarbor", "100.64.0.7"),
            // Even a (hypothetical) Tailscale-prefix address on our own adapter.
            row("MeshHarbor", "fd7a:115c:a1e0::7"),
            row("meshharbor0", "100.64.0.8"),
        ]);
        assert!(s.is_empty(), "{s:?}");
    }

    #[test]
    fn the_overlay_mesh_ula_is_not_tailscale() {
        assert!(!in_tailscale_ula(&"fd72:6f6f:6d6c::1".parse().unwrap()));
        assert!(in_tailscale_ula(&"fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!in_tailscale_ula(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    }

    #[test]
    fn switch_defaults_off_and_only_explicit_values_turn_it_on() {
        assert!(!parse_skip_enabled(None));
        assert!(!parse_skip_enabled(Some("")));
        assert!(!parse_skip_enabled(Some("0")));
        assert!(!parse_skip_enabled(Some("garbage")));
        for on in ["1", "true", "ON", " yes "] {
            assert!(parse_skip_enabled(Some(on)), "{on}");
        }
    }

    #[test]
    fn filter_is_absent_when_overlay_is_allowed_and_nothing_to_skip() {
        let allow = RcOverlay {
            allow: true,
            v4_nets: Vec::new(),
            ..Default::default()
        };
        assert!(local_ip_filter(&allow, HashSet::new()).is_none());
    }

    #[test]
    fn filter_drops_only_the_skipped_addresses_when_overlay_is_allowed() {
        let allow = RcOverlay {
            allow: true,
            v4_nets: Vec::new(),
            ..Default::default()
        };
        let ts: IpAddr = "100.101.102.103".parse().unwrap();
        let f = local_ip_filter(&allow, HashSet::from([ts])).expect("filter");
        assert!(!f(ts));
        assert!(f("192.168.1.50".parse().unwrap()));
        assert!(
            f("100.72.3.4".parse().unwrap()),
            "other CGNAT addresses stay"
        );
    }

    #[test]
    fn filter_keeps_the_overlay_rule_and_adds_the_skip_set() {
        let off = RcOverlay {
            allow: false,
            v4_nets: vec![(Ipv4Addr::new(100, 64, 0, 0), 24)],
            ..Default::default()
        };
        let ts: IpAddr = "100.101.102.103".parse().unwrap();
        let f = local_ip_filter(&off, HashSet::from([ts])).expect("filter");
        assert!(
            !f("100.64.0.9".parse().unwrap()),
            "overlay block still filtered"
        );
        assert!(!f(ts), "tailscale address filtered");
        assert!(f("192.168.1.50".parse().unwrap()));
    }

    #[test]
    fn foreign_vpn_ips_filters_fakeip_zerotier_warp_clash_wg_and_keeps_meshharbor_and_cgnat() {
        let skipped = foreign_vpn_ips(vec![
            row("utun6", "198.18.0.1"),
            row("Mihomo", "198.19.1.2"),
            row("ztxyz1234", "10.147.20.5"),
            row("CloudflareWARP", "172.16.0.2"),
            row("wg0", "10.8.0.2"),
            row("Tailscale", "100.101.102.103"),
            row("MeshHarbor", "100.64.0.7"),
            row("eth0", "100.72.3.4"),
            row("en0", "192.168.1.10"),
        ]);
        for bad in [
            "198.18.0.1",
            "198.19.1.2",
            "10.147.20.5",
            "172.16.0.2",
            "10.8.0.2",
            "100.101.102.103",
        ] {
            assert!(
                skipped.contains(&bad.parse().unwrap()),
                "foreign VPN/FakeIP {bad} must be skipped"
            );
        }
        for good in ["100.64.0.7", "100.72.3.4", "192.168.1.10"] {
            assert!(
                !skipped.contains(&good.parse().unwrap()),
                "MeshHarbor/LAN/ISP-CGNAT {good} must be kept"
            );
        }
        assert!(is_fakeip_v4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fakeip_v4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(is_fakeip_v4(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!is_fakeip_v4(Ipv4Addr::new(198, 20, 0, 1)));
        let surgical = fakeip_ips(vec![
            row("Meta", "192.0.2.1"),
            row("eth5", "192.0.2.1"),
            row("eth1", "192.168.31.137"),
        ]);
        assert!(surgical.contains(&"192.0.2.1".parse().unwrap()));
        assert!(!surgical.contains(&"192.168.31.137".parse().unwrap()));
    }
}
