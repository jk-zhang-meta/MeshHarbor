// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Unified `RoutePlanner` for loop-free VPN/TUN + HarborFabric/WireGuard
//! + Dual-Stack IPv4/IPv6 coexistence.
//!
//! Key invariants (Codex P0 #10 / PRD §2.3 & M18):
//! - Computes the exact exclusion set for TUN mode:
//!   - ONLY the exact MeshHarbor assigned overlay CIDR(s) (NEVER blindly excluding all of
//!     `100.64.0.0/10` when overlapping ISP CGNAT!).
//!   - Active HarborFabric / WireGuard relay / TURN / DERP endpoint IPs (`/32` & `/128`).
//!   - Control-plane API/WS resolved IPs (`/32` & `/128`).
//!   - Bootstrap DNS resolver IPs (`/32` & `/128`).
//!   - Explicit loopback, link-local, multicast, and requested LAN CIDRs.
//! - Dual-stack IPv4 & IPv6 support with incremental [`RouteDelta`] computation when relay
//!   endpoints change dynamically.
//! - Pre-existing route & proxy snapshot capture ([`PreExistingRouteSnapshot`]) so disabling
//!   VPN cleanly restores the host's prior configuration.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

const BLANKET_CGNAT_CIDR: &str = "100.64.0.0/10";
const CGNAT_NET_V4: u32 = u32::from_be_bytes([100, 64, 0, 0]);
const CGNAT_MASK_V4: u32 = !0u32 << (32 - 10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePlannerInput {
    /// Exact overlay CIDR(s) assigned to this node/tenant by MeshHarbor (e.g. `100.64.12.0/24`
    /// or `100.64.12.5/32`). Required explicitly — `RoutePlanner` NEVER falls back to blanket
    /// `100.64.0.0/10` when unassigned.
    #[serde(default)]
    pub assigned_overlay_cidrs: Vec<String>,
    /// Detected local WAN / ISP interface subnets (used to detect ISP CGNAT overlap in `100.64.0.0/10`).
    #[serde(default)]
    pub isp_wan_cidrs: Vec<String>,
    /// Active HarborFabric / WireGuard / TURN / DERP relay endpoint IPs.
    #[serde(default)]
    pub relay_endpoint_ips: Vec<IpAddr>,
    /// Control-plane server IPs (API & WS signaling).
    #[serde(default)]
    pub control_plane_ips: Vec<IpAddr>,
    /// Bootstrap DNS resolver IPs.
    #[serde(default)]
    pub dns_bootstrap_ips: Vec<IpAddr>,
    /// Optional explicit LAN / private bypass CIDRs (e.g. RFC1918 or router subnet).
    #[serde(default)]
    pub extra_lan_exclusions: Vec<String>,
    /// Whether IPv6 TUN exclusions should also be planned (defaults to `true` in both Rust
    /// [`Default`] and serde deserialization).
    #[serde(default = "default_true")]
    pub ipv6_enabled: bool,
    /// When `true` (daily dual-stack Fake-IP TUN using `fc00::/16`), exclude the exact
    /// complement `fc00::/7 \ fc00::/16` (`fd00::/8` + `fc01::/16..fc80::/9`) instead of
    /// blanket `fc00::/7`, so Mihomo's own IPv6 Fake-IP pool stays captured by TUN while
    /// all other ULA space (including MeshHarbor `fd72:6f6f:6d6c::/48`) remains excluded.
    #[serde(default)]
    pub preserve_ipv6_fake_ip_fc00_16: bool,
}

impl Default for RoutePlannerInput {
    fn default() -> Self {
        Self {
            assigned_overlay_cidrs: Vec::new(),
            isp_wan_cidrs: Vec::new(),
            relay_endpoint_ips: Vec::new(),
            control_plane_ips: Vec::new(),
            dns_bootstrap_ips: Vec::new(),
            extra_lan_exclusions: Vec::new(),
            ipv6_enabled: default_true(),
            preserve_ipv6_fake_ip_fc00_16: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedRouteExclusions {
    pub ipv4_cidrs: Vec<String>,
    pub ipv6_cidrs: Vec<String>,
    pub overlay_cidrs: Vec<String>,
    pub cgnat_overlap_detected: bool,
}

impl PlannedRouteExclusions {
    /// Flat ordered list suitable for Mihomo `tun.route-exclude-address`.
    pub fn combined_cidrs(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.ipv4_cidrs.len() + self.ipv6_cidrs.len());
        out.extend(self.ipv4_cidrs.iter().cloned());
        out.extend(self.ipv6_cidrs.iter().cloned());
        out
    }

    /// Compute minimal incremental route delta from `previous` -> `self`.
    pub fn diff_from(&self, previous: &Self) -> RouteDelta {
        let prev_v4: BTreeSet<&str> = previous.ipv4_cidrs.iter().map(String::as_str).collect();
        let next_v4: BTreeSet<&str> = self.ipv4_cidrs.iter().map(String::as_str).collect();
        let prev_v6: BTreeSet<&str> = previous.ipv6_cidrs.iter().map(String::as_str).collect();
        let next_v6: BTreeSet<&str> = self.ipv6_cidrs.iter().map(String::as_str).collect();

        RouteDelta {
            add_ipv4: next_v4.difference(&prev_v4).map(|s| (*s).to_string()).collect(),
            remove_ipv4: prev_v4.difference(&next_v4).map(|s| (*s).to_string()).collect(),
            add_ipv6: next_v6.difference(&prev_v6).map(|s| (*s).to_string()).collect(),
            remove_ipv6: prev_v6.difference(&next_v6).map(|s| (*s).to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDelta {
    pub add_ipv4: Vec<String>,
    pub remove_ipv4: Vec<String>,
    pub add_ipv6: Vec<String>,
    pub remove_ipv6: Vec<String>,
}

impl RouteDelta {
    pub fn is_empty(&self) -> bool {
        self.add_ipv4.is_empty()
            && self.remove_ipv4.is_empty()
            && self.add_ipv6.is_empty()
            && self.remove_ipv6.is_empty()
    }
}

/// Snapshot of host routing & proxy state captured immediately before MeshHarbor mutates
/// system proxy or TUN routes, so disable/rollback restores exact pre-existing host state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreExistingRouteSnapshot {
    pub captured_at_ms: u64,
    pub default_gateway_v4: Option<String>,
    pub default_gateway_v6: Option<String>,
    pub default_interface: Option<String>,
    pub dns_servers: Vec<String>,
    pub system_proxy_enabled: bool,
    pub system_proxy_server: Option<String>,
    pub system_proxy_bypass: Option<String>,
}

pub struct RoutePlanner;

impl RoutePlanner {
    pub fn plan(input: &RoutePlannerInput) -> PlannedRouteExclusions {
        let mut v4 = BTreeSet::<String>::new();
        let mut v6 = BTreeSet::<String>::new();
        let mut overlay = BTreeSet::<String>::new();

        // Mandatory local/link-local safety exclusions.
        v4.insert("127.0.0.0/8".to_string());
        v4.insert("169.254.0.0/16".to_string());
        v4.insert("224.0.0.0/4".to_string());

        if input.ipv6_enabled {
            v6.insert("::1/128".to_string());
            v6.insert("fe80::/10".to_string());
            if input.preserve_ipv6_fake_ip_fc00_16 {
                // Exact binary complement of `fc00::/16` inside `fc00::/7`:
                // leaves Mihomo's daily Fake-IPv6 pool `fc00::/16` captured by TUN
                // while excluding every other ULA address (including `fd00::/8`).
                for cidr in [
                    "fd00::/8",
                    "fc80::/9",
                    "fc40::/10",
                    "fc20::/11",
                    "fc10::/12",
                    "fc08::/13",
                    "fc04::/14",
                    "fc02::/15",
                    "fc01::/16",
                ] {
                    v6.insert(cidr.to_string());
                }
            } else {
                v6.insert("fc00::/7".to_string());
            }
            v6.insert("ff00::/8".to_string());
        }

        // Detect whether the host's ISP WAN sits inside RFC 6598 CGNAT (`100.64.0.0/10`).
        let cgnat_overlap_detected = input
            .isp_wan_cidrs
            .iter()
            .any(|c| cidr_overlaps_cgnat(c));

        // 1. Exact assigned MeshHarbor overlay CIDRs ONLY. Never emit a blanket
        //    `100.64.0.0/10` fallback when unassigned or when ISP CGNAT overlaps.
        for raw in &input.assigned_overlay_cidrs {
            if let Some((canon, is_v6)) = canonicalize_cidr(raw) {
                if !is_v6 && canon == BLANKET_CGNAT_CIDR {
                    continue;
                }
                overlay.insert(canon.clone());
                if is_v6 {
                    if input.ipv6_enabled {
                        v6.insert(canon);
                    }
                } else {
                    v4.insert(canon);
                }
            }
        }

        // 2. Active HarborFabric / WireGuard relay endpoints + Control Plane + Bootstrap DNS.
        for ip in input
            .relay_endpoint_ips
            .iter()
            .chain(input.control_plane_ips.iter())
            .chain(input.dns_bootstrap_ips.iter())
        {
            if ip.is_unspecified() {
                continue;
            }
            match ip {
                IpAddr::V4(addr) => {
                    v4.insert(format!("{addr}/32"));
                }
                IpAddr::V6(addr) if input.ipv6_enabled => {
                    v6.insert(format!("{addr}/128"));
                }
                IpAddr::V6(_) => {}
            }
        }

        // 3. Explicit LAN bypass CIDRs (never allowing blanket `100.64.0.0/10`).
        for raw in &input.extra_lan_exclusions {
            if let Some((canon, is_v6)) = canonicalize_cidr(raw) {
                if !is_v6 && canon == BLANKET_CGNAT_CIDR {
                    continue;
                }
                if is_v6 {
                    if input.ipv6_enabled {
                        v6.insert(canon);
                    }
                } else {
                    v4.insert(canon);
                }
            }
        }

        PlannedRouteExclusions {
            ipv4_cidrs: v4.into_iter().collect(),
            ipv6_cidrs: v6.into_iter().collect(),
            overlay_cidrs: overlay.into_iter().collect(),
            cgnat_overlap_detected,
        }
    }
}

/// Canonicalize a CIDR or bare IP (`1.2.3.4` -> `1.2.3.4/32`, `100.64.12.5/24` -> `100.64.12.0/24`).
pub fn canonicalize_cidr(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => Some((format!("{v4}/32"), false)),
            IpAddr::V6(v6) => Some((format!("{v6}/128"), true)),
        };
    }
    let (ip_str, prefix_str) = trimmed.split_once('/')?;
    let prefix: u8 = prefix_str.parse().ok()?;
    match ip_str.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let net = Ipv4Addr::from(u32::from(v4) & mask);
            Some((format!("{net}/{prefix}"), false))
        }
        IpAddr::V6(v6) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            let net = Ipv6Addr::from(u128::from(v6) & mask);
            Some((format!("{net}/{prefix}"), true))
        }
        _ => None,
    }
}

fn cidr_overlaps_cgnat(raw: &str) -> bool {
    let trimmed = raw.trim();
    let (ip, prefix) = if let Ok(IpAddr::V4(v4)) = trimmed.parse::<IpAddr>() {
        (v4, 32u8)
    } else if let Some((ip_str, p_str)) = trimmed.split_once('/') {
        match (ip_str.parse::<IpAddr>(), p_str.parse::<u8>()) {
            (Ok(IpAddr::V4(v4)), Ok(p)) if p <= 32 => (v4, p),
            _ => return false,
        }
    } else {
        return false;
    };
    let min_prefix = prefix.min(10);
    let mask = if min_prefix == 0 {
        0
    } else {
        !0u32 << (32 - min_prefix)
    };
    (u32::from(ip) & mask) == (CGNAT_NET_V4 & mask) && (CGNAT_NET_V4 & CGNAT_MASK_V4) == CGNAT_NET_V4
}

const fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_overlay_cidr_prevents_blind_cgnat_exclusion_when_isp_uses_cgnat() {
        let plan = RoutePlanner::plan(&RoutePlannerInput {
            assigned_overlay_cidrs: vec!["100.64.20.7/24".into()],
            isp_wan_cidrs: vec!["100.100.0.0/16".into()],
            relay_endpoint_ips: vec![
                "203.0.113.10".parse().unwrap(),
                "2001:db8::10".parse().unwrap(),
            ],
            control_plane_ips: vec!["198.51.100.20".parse().unwrap()],
            dns_bootstrap_ips: vec!["1.1.1.1".parse().unwrap()],
            extra_lan_exclusions: vec!["100.64.0.0/10".into(), "192.168.0.0/16".into()],
            ipv6_enabled: true,
            preserve_ipv6_fake_ip_fc00_16: false,
        });

        assert!(plan.cgnat_overlap_detected);
        assert_eq!(plan.overlay_cidrs, vec!["100.64.20.0/24".to_string()]);
        assert!(plan.ipv4_cidrs.contains(&"100.64.20.0/24".to_string()));
        assert!(
            !plan.ipv4_cidrs.contains(&"100.64.0.0/10".to_string()),
            "MUST NOT blindly exclude entire 100.64.0.0/10 on ISP CGNAT"
        );
        assert!(plan.ipv4_cidrs.contains(&"203.0.113.10/32".to_string()));
        assert!(plan.ipv4_cidrs.contains(&"198.51.100.20/32".to_string()));
        assert!(plan.ipv4_cidrs.contains(&"1.1.1.1/32".to_string()));
        assert!(plan.ipv6_cidrs.contains(&"2001:db8::10/128".to_string()));
    }

    #[test]
    fn daily_fake_ip_v6_preserves_fc00_16_while_excluding_all_other_ula() {
        let plan = RoutePlanner::plan(&RoutePlannerInput {
            assigned_overlay_cidrs: vec!["100.65.72.0/22".into()],
            ipv6_enabled: true,
            preserve_ipv6_fake_ip_fc00_16: true,
            ..Default::default()
        });
        assert!(!plan.ipv6_cidrs.contains(&"fc00::/7".to_string()));
        assert!(!plan.ipv6_cidrs.contains(&"fc00::/16".to_string()));
        assert!(plan.ipv6_cidrs.contains(&"fd00::/8".to_string()));
        assert!(plan.ipv6_cidrs.contains(&"fc01::/16".to_string()));
        assert!(plan.ipv6_cidrs.contains(&"fc80::/9".to_string()));
        assert!(plan.ipv4_cidrs.contains(&"100.65.72.0/22".to_string()));
    }

    #[test]
    fn computes_incremental_delta_for_dynamic_relay_change() {
        let p1 = RoutePlanner::plan(&RoutePlannerInput {
            assigned_overlay_cidrs: vec!["100.64.1.0/24".into()],
            relay_endpoint_ips: vec!["203.0.113.1".parse().unwrap()],
            ..Default::default()
        });
        let p2 = RoutePlanner::plan(&RoutePlannerInput {
            assigned_overlay_cidrs: vec!["100.64.1.0/24".into()],
            relay_endpoint_ips: vec!["203.0.113.2".parse().unwrap()],
            ..Default::default()
        });
        let delta = p2.diff_from(&p1);
        assert_eq!(delta.add_ipv4, vec!["203.0.113.2/32".to_string()]);
        assert_eq!(delta.remove_ipv4, vec!["203.0.113.1/32".to_string()]);
    }

    #[test]
    fn unassigned_overlay_never_falls_back_to_blanket_cgnat_and_default_matches_serde() {
        let rust_default = RoutePlannerInput::default();
        let json_default: RoutePlannerInput = serde_json::from_str("{}").unwrap();
        assert_eq!(rust_default, json_default);
        assert!(rust_default.ipv6_enabled);

        let p_rust = RoutePlanner::plan(&rust_default);
        let p_json = RoutePlanner::plan(&json_default);
        assert_eq!(p_rust, p_json);
        assert!(p_rust.overlay_cidrs.is_empty());
        assert!(
            !p_rust.ipv4_cidrs.contains(&"100.64.0.0/10".to_string()),
            "unassigned overlay MUST NOT produce blanket 100.64.0.0/10 exclusion"
        );
        assert!(p_rust.ipv6_cidrs.contains(&"::1/128".to_string()));
    }
}
