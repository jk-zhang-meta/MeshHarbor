// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! OpenWrt / Linux Router `Mix` Transparent LAN Gateway controller.
//!
//! Architecture:
//! - TCP: `LinuxRedirectTcpServer` (`127.0.0.1:7892` / `0.0.0.0:7892`) fed by
//!   idempotent `iptables -t nat` chain `mh_vpn_tcp` (`REDIRECT --to-ports 7892`).
//! - UDP: `LinuxTproxyUdpServer` (`127.0.0.1:7893`) fed by idempotent
//!   `iptables -t mangle` chain `mh_vpn_udp` (`TPROXY --on-ip 127.0.0.1 --on-port 7893
//!   --tproxy-mark 0x1ed4/0x1ed4`) + `ip rule fwmark 0x1ed4 lookup 100` +
//!   `ip route replace local 0.0.0.0/0 dev lo table 100`.
//! - DNS: `LocalDnsServer` (`127.0.0.1:1053` / `0.0.0.0:1053`) fed by `mh_vpn_dns`
//!   redirecting non-local `:53` queries to `:1053`, preserving OpenWrt's existing
//!   `dnsmasq` for LAN DHCP leases and `.lan` hostnames.
//! - Loop prevention: all outbound sockets created by `meshharbord` carry
//!   `SO_MARK 0x1ed8` (`UnixMarkBinder`), which all `mh_vpn_*` chains `RETURN` early.
//! - Hard safety bypasses: loopback, RFC1918, `100.64.0.0/10` overlay CGNAT,
//!   multicast/broadcast, control-plane & Entry/Exit transport IPs, and optional
//!   `ipset mh_cn_ip` CN bypass (matching `meshharbor_vpn_core::geoip_cn`).
//! - `AvailabilityFirst` recovery (Codex P0): writes `/tmp/meshharbor/gateway-reconcile.sh`
//!   (called by `boot.sh` on `fw3` reload even when `meshharbord` is already running) and
//!   `/tmp/meshharbor/gateway-cleanup.sh` (called on stop, crash, OOM-kill, and uninstall).

use std::fmt::Write as _;
use std::net::IpAddr;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;

pub const REDIRECT_TCP_PORT: u16 = 7892;
pub const TPROXY_UDP_PORT: u16 = 7893;
pub const DEFAULT_DNS_PORT: u16 = 1053;
pub const TPROXY_FWMARK: u32 = 0x1ed4;
pub const TPROXY_ROUTE_TABLE: u32 = 100;
pub const BYPASS_SO_MARK: u32 = 0x1ed8;

pub const RECONCILE_SCRIPT_PATH: &str = "/tmp/meshharbor/gateway-reconcile.sh";
pub const CLEANUP_SCRIPT_PATH: &str = "/tmp/meshharbor/gateway-cleanup.sh";

/// Compact China IPv4 CIDR table mirrored from `meshharbor_vpn_core::geoip_cn`
/// for kernel-level `ipset mh_cn_ip` fast-path bypass on OpenWrt routers.
pub const CN_IPV4_CIDRS: &[&str] = &[
    "1.0.1.0/24",
    "1.0.2.0/23",
    "1.0.8.0/21",
    "1.0.32.0/19",
    "1.1.0.0/24",
    "1.1.2.0/23",
    "1.1.4.0/22",
    "1.1.8.0/21",
    "1.1.16.0/20",
    "1.1.32.0/19",
    "1.2.0.0/16",
    "1.4.0.0/16",
    "1.8.0.0/16",
    "1.12.0.0/14",
    "1.24.0.0/13",
    "1.45.0.0/16",
    "1.48.0.0/13",
    "1.56.0.0/13",
    "1.68.0.0/14",
    "1.80.0.0/13",
    "1.88.0.0/14",
    "1.92.0.0/14",
    "1.116.0.0/15",
    "1.119.0.0/16",
    "1.180.0.0/14",
    "1.188.0.0/14",
    "1.192.0.0/13",
    "1.202.0.0/15",
    "1.204.0.0/14",
    "14.16.0.0/12",
    "14.104.0.0/13",
    "14.112.0.0/12",
    "14.144.0.0/12",
    "14.204.0.0/14",
    "14.208.0.0/12",
    "27.8.0.0/13",
    "27.16.0.0/12",
    "27.36.0.0/14",
    "27.40.0.0/13",
    "27.50.128.0/17",
    "27.112.0.0/15",
    "27.128.0.0/16",
    "27.148.0.0/14",
    "27.152.0.0/13",
    "27.184.0.0/13",
    "27.192.0.0/11",
    "36.0.0.0/12",
    "36.16.0.0/12",
    "36.32.0.0/11",
    "36.96.0.0/11",
    "36.128.0.0/10",
    "36.192.0.0/11",
    "36.248.0.0/13",
    "39.64.0.0/10",
    "39.128.0.0/10",
    "42.4.0.0/14",
    "42.48.0.0/13",
    "42.56.0.0/14",
    "42.80.0.0/12",
    "42.96.0.0/14",
    "42.120.0.0/15",
    "42.176.0.0/12",
    "42.192.0.0/14",
    "42.224.0.0/12",
    "42.240.0.0/13",
    "43.128.0.0/12",
    "47.92.0.0/14",
    "47.96.0.0/14",
    "47.100.0.0/14",
    "47.104.0.0/13",
    "47.112.0.0/13",
    "49.64.0.0/11",
    "49.112.0.0/12",
    "49.232.0.0/14",
    "58.16.0.0/12",
    "58.32.0.0/11",
    "58.64.0.0/13",
    "58.100.0.0/15",
    "58.128.0.0/13",
    "58.192.0.0/10",
    "59.32.0.0/11",
    "59.64.0.0/11",
    "59.108.0.0/14",
    "59.172.0.0/14",
    "60.0.0.0/11",
    "60.160.0.0/11",
    "60.192.0.0/11",
    "61.48.0.0/13",
    "61.128.0.0/10",
    "61.232.0.0/13",
    "101.16.0.0/12",
    "101.32.0.0/12",
    "101.64.0.0/11",
    "101.128.0.0/12",
    "101.192.0.0/10",
    "106.0.0.0/11",
    "106.32.0.0/11",
    "106.80.0.0/12",
    "106.112.0.0/12",
    "110.16.0.0/12",
    "110.40.0.0/13",
    "110.52.0.0/14",
    "110.80.0.0/12",
    "110.152.0.0/13",
    "110.176.0.0/12",
    "110.240.0.0/12",
    "111.0.0.0/10",
    "111.112.0.0/12",
    "111.128.0.0/10",
    "111.192.0.0/10",
    "112.0.0.0/10",
    "112.64.0.0/10",
    "112.128.0.0/11",
    "112.224.0.0/11",
    "113.0.0.0/10",
    "113.64.0.0/10",
    "113.128.0.0/11",
    "113.192.0.0/10",
    "114.64.0.0/11",
    "114.96.0.0/11",
    "114.216.0.0/13",
    "114.224.0.0/11",
    "115.16.0.0/12",
    "115.192.0.0/10",
    "116.0.0.0/11",
    "116.112.0.0/12",
    "116.128.0.0/10",
    "116.192.0.0/10",
    "117.0.0.0/10",
    "117.64.0.0/10",
    "117.128.0.0/10",
    "118.24.0.0/14",
    "118.72.0.0/13",
    "118.112.0.0/12",
    "118.144.0.0/12",
    "118.176.0.0/12",
    "118.248.0.0/13",
    "119.0.0.0/11",
    "119.32.0.0/11",
    "119.96.0.0/11",
    "119.128.0.0/10",
    "120.0.0.0/11",
    "120.32.0.0/11",
    "120.64.0.0/11",
    "120.192.0.0/10",
    "121.0.0.0/10",
    "121.64.0.0/11",
    "121.192.0.0/10",
    "122.64.0.0/10",
    "122.136.0.0/13",
    "122.188.0.0/14",
    "122.192.0.0/10",
    "123.0.0.0/11",
    "123.52.0.0/14",
    "123.56.0.0/13",
    "123.64.0.0/11",
    "123.112.0.0/12",
    "123.128.0.0/10",
    "123.206.0.0/15",
    "123.232.0.0/13",
    "124.64.0.0/11",
    "124.112.0.0/12",
    "124.128.0.0/11",
    "124.160.0.0/12",
    "124.192.0.0/10",
    "125.32.0.0/11",
    "125.64.0.0/10",
    "125.192.0.0/12",
    "139.129.0.0/16",
    "139.159.0.0/16",
    "139.196.0.0/14",
    "139.208.0.0/12",
    "139.224.0.0/15",
    "140.143.0.0/16",
    "140.205.0.0/16",
    "140.206.0.0/15",
    "140.240.0.0/12",
    "150.109.0.0/16",
    "150.138.0.0/15",
    "150.158.0.0/16",
    "153.0.0.0/11",
    "153.32.0.0/11",
    "163.125.0.0/16",
    "163.177.0.0/16",
    "166.111.0.0/16",
    "171.8.0.0/13",
    "171.34.0.0/15",
    "171.80.0.0/12",
    "171.104.0.0/12",
    "171.208.0.0/12",
    "175.0.0.0/10",
    "175.144.0.0/12",
    "175.160.0.0/11",
    "180.76.0.0/16",
    "180.96.0.0/11",
    "180.128.0.0/10",
    "182.32.0.0/11",
    "182.64.0.0/10",
    "182.128.0.0/11",
    "182.240.0.0/12",
    "183.0.0.0/10",
    "183.64.0.0/11",
    "183.128.0.0/10",
    "183.192.0.0/10",
    "202.96.0.0/12",
    "202.112.0.0/12",
    "210.21.0.0/16",
    "210.25.0.0/16",
    "210.32.0.0/12",
    "210.72.0.0/13",
    "211.64.0.0/12",
    "211.80.0.0/12",
    "211.96.0.0/12",
    "211.136.0.0/13",
    "211.144.0.0/12",
    "211.160.0.0/13",
    "218.0.0.0/11",
    "218.56.0.0/13",
    "218.64.0.0/11",
    "218.96.0.0/12",
    "218.192.0.0/11",
    "219.128.0.0/11",
    "219.216.0.0/12",
    "219.232.0.0/12",
    "220.160.0.0/11",
    "220.192.0.0/11",
    "220.248.0.0/13",
    "221.0.0.0/11",
    "221.128.0.0/10",
    "221.192.0.0/10",
    "222.16.0.0/12",
    "222.32.0.0/11",
    "222.64.0.0/10",
    "222.128.0.0/10",
    "222.192.0.0/10",
    "223.0.0.0/11",
    "223.64.0.0/10",
    "223.128.0.0/10",
    "223.192.0.0/10",
];

/// Hard non-overridable local/overlay bypass CIDRs.
/// Deliberately EXCLUDES Fake-IP `198.18.0.0/15` so Fake-IP flows are intercepted!
pub const HARD_BYPASS_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtMixConfig {
    pub tcp_redirect_port: u16,
    pub udp_tproxy_port: u16,
    pub dns_port: u16,
    pub cn_bypass: bool,
    pub availability_first: bool,
    pub bypass_ips: Vec<IpAddr>,
}

impl Default for OpenWrtMixConfig {
    fn default() -> Self {
        Self {
            tcp_redirect_port: REDIRECT_TCP_PORT,
            udp_tproxy_port: TPROXY_UDP_PORT,
            dns_port: DEFAULT_DNS_PORT,
            cn_bypass: true,
            availability_first: true,
            bypass_ips: Vec::new(),
        }
    }
}

/// Detect whether this host is an OpenWrt router environment.
pub fn is_openwrt_host() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/etc/openwrt_release").exists() || Path::new("/sbin/fw3").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Render an idempotent POSIX `/bin/sh` cleanup script that flushes all
/// `mh_vpn_*` iptables chains, policy routing rules, and `mh_cn_ip` ipset so
/// household LAN Internet recovers immediately.
pub fn render_cleanup_script() -> String {
    format!(
        r#"#!/bin/sh
# MeshHarbor Smart VPN Router Mix firewall cleanup (idempotent).
set -u
if command -v iptables >/dev/null 2>&1; then
    while iptables -t nat -D PREROUTING -j mh_vpn_tcp 2>/dev/null; do :; done
    while iptables -t nat -D PREROUTING -j mh_vpn_dns 2>/dev/null; do :; done
    while iptables -t mangle -D PREROUTING -j mh_vpn_udp 2>/dev/null; do :; done
    iptables -t nat -F mh_vpn_tcp 2>/dev/null || true
    iptables -t nat -X mh_vpn_tcp 2>/dev/null || true
    iptables -t nat -F mh_vpn_dns 2>/dev/null || true
    iptables -t nat -X mh_vpn_dns 2>/dev/null || true
    iptables -t mangle -F mh_vpn_udp 2>/dev/null || true
    iptables -t mangle -X mh_vpn_udp 2>/dev/null || true
fi
if command -v ip >/dev/null 2>&1; then
    while ip rule del fwmark 0x{fwmark:x} table {table} 2>/dev/null; do :; done
    ip route flush table {table} 2>/dev/null || true
fi
if command -v ipset >/dev/null 2>&1; then
    ipset destroy mh_cn_ip 2>/dev/null || true
fi
exit 0
"#,
        fwmark = TPROXY_FWMARK,
        table = TPROXY_ROUTE_TABLE,
    )
}

/// Render an idempotent POSIX `/bin/sh` reconcile script written to
/// `/tmp/meshharbor/gateway-reconcile.sh` and re-invoked on OpenWrt `fw3` reloads.
pub fn render_reconcile_script(cfg: &OpenWrtMixConfig) -> String {
    let mut s = String::with_capacity(8192);
    let _ = writeln!(s, "#!/bin/sh");
    let _ = writeln!(
        s,
        "# MeshHarbor Smart VPN Router Mix firewall reconciler (idempotent)."
    );
    let _ = writeln!(s, "set -u");
    let _ = writeln!(s, "CLEANUP=\"{CLEANUP_SCRIPT_PATH}\"");

    // AvailabilityFirst guard: if meshharbord died or was OOM-killed and fw3 triggers
    // boot.sh, immediately flush all transparent rules so household Internet never blackholes.
    if cfg.availability_first {
        let _ = writeln!(
            s,
            "if ! pidof meshharbord >/dev/null 2>&1; then\n    [ -x \"$CLEANUP\" ] && \"$CLEANUP\"\n    exit 0\nfi"
        );
    }

    let _ = writeln!(
        s,
        "command -v iptables >/dev/null 2>&1 || exit 0\ncommand -v ip >/dev/null 2>&1 || exit 0"
    );

    // Optional ipset mh_cn_ip for fast CN bypass
    if cfg.cn_bypass {
        let _ = writeln!(s, "HAS_CN_IPSET=0");
        let _ = writeln!(s, "if command -v ipset >/dev/null 2>&1; then");
        let _ = writeln!(
            s,
            "    if ipset create mh_cn_ip hash:net -exist 2>/dev/null && ipset flush mh_cn_ip 2>/dev/null; then"
        );
        let _ = writeln!(s, "        ipset restore -! <<'MH_CN_EOF'");
        for cidr in CN_IPV4_CIDRS {
            let _ = writeln!(s, "add mh_cn_ip {cidr}");
        }
        let _ = writeln!(s, "MH_CN_EOF");
        let _ = writeln!(s, "        HAS_CN_IPSET=1");
        let _ = writeln!(s, "    fi");
        let _ = writeln!(s, "fi");
    }

    // 1. TCP REDIRECT chain (nat/PREROUTING)
    let _ = writeln!(s, "iptables -t nat -N mh_vpn_tcp 2>/dev/null || true");
    let _ = writeln!(s, "iptables -t nat -F mh_vpn_tcp");
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_tcp -m mark --mark 0x{:x} -j RETURN",
        BYPASS_SO_MARK
    );
    for cidr in HARD_BYPASS_CIDRS {
        let _ = writeln!(s, "iptables -t nat -A mh_vpn_tcp -d {cidr} -j RETURN");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V4(v4) = ip {
            let _ = writeln!(s, "iptables -t nat -A mh_vpn_tcp -d {v4}/32 -j RETURN");
        }
    }
    if cfg.cn_bypass {
        let _ = writeln!(
            s,
            "if [ \"$HAS_CN_IPSET\" = 1 ]; then\n    iptables -t nat -A mh_vpn_tcp -m set --match-set mh_cn_ip dst -j RETURN\nfi"
        );
    }
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_tcp -p tcp -j REDIRECT --to-ports {}",
        cfg.tcp_redirect_port
    );
    let _ = writeln!(
        s,
        "iptables -t nat -C PREROUTING -j mh_vpn_tcp 2>/dev/null || iptables -t nat -A PREROUTING -j mh_vpn_tcp"
    );

    // 2. UDP TPROXY chain (mangle/PREROUTING) + policy routing table 100
    let _ = writeln!(
        s,
        "ip rule del fwmark 0x{:x} table {} 2>/dev/null || true",
        TPROXY_FWMARK, TPROXY_ROUTE_TABLE
    );
    let _ = writeln!(
        s,
        "ip rule add fwmark 0x{:x} lookup {}",
        TPROXY_FWMARK, TPROXY_ROUTE_TABLE
    );
    let _ = writeln!(
        s,
        "ip route replace local 0.0.0.0/0 dev lo table {}",
        TPROXY_ROUTE_TABLE
    );
    let _ = writeln!(s, "iptables -t mangle -N mh_vpn_udp 2>/dev/null || true");
    let _ = writeln!(s, "iptables -t mangle -F mh_vpn_udp");
    let _ = writeln!(
        s,
        "iptables -t mangle -A mh_vpn_udp -m mark --mark 0x{:x} -j RETURN",
        BYPASS_SO_MARK
    );
    // Non-local DNS (:53) is handled by mh_vpn_dns; skip it in TPROXY UDP.
    let _ = writeln!(
        s,
        "iptables -t mangle -A mh_vpn_udp -p udp --dport 53 -j RETURN"
    );
    for cidr in HARD_BYPASS_CIDRS {
        let _ = writeln!(s, "iptables -t mangle -A mh_vpn_udp -d {cidr} -j RETURN");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V4(v4) = ip {
            let _ = writeln!(s, "iptables -t mangle -A mh_vpn_udp -d {v4}/32 -j RETURN");
        }
    }
    if cfg.cn_bypass {
        let _ = writeln!(
            s,
            "if [ \"$HAS_CN_IPSET\" = 1 ]; then\n    iptables -t mangle -A mh_vpn_udp -m set --match-set mh_cn_ip dst -j RETURN\nfi"
        );
    }
    let _ = writeln!(
        s,
        "iptables -t mangle -A mh_vpn_udp -p udp -j TPROXY --on-ip 127.0.0.1 --on-port {} --tproxy-mark 0x{:x}/0x{:x}",
        cfg.udp_tproxy_port, TPROXY_FWMARK, TPROXY_FWMARK
    );
    let _ = writeln!(
        s,
        "iptables -t mangle -C PREROUTING -j mh_vpn_udp 2>/dev/null || iptables -t mangle -A PREROUTING -j mh_vpn_udp"
    );

    // 3. DNS hijack for non-local :53 -> :dns_port (preserves dnsmasq on router LAN IP)
    let _ = writeln!(s, "iptables -t nat -N mh_vpn_dns 2>/dev/null || true");
    let _ = writeln!(s, "iptables -t nat -F mh_vpn_dns");
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_dns -m mark --mark 0x{:x} -j RETURN",
        BYPASS_SO_MARK
    );
    let _ = writeln!(s, "iptables -t nat -A mh_vpn_dns -d 127.0.0.0/8 -j RETURN");
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_dns -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true"
    );
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_dns -p udp --dport 53 -j REDIRECT --to-ports {}",
        cfg.dns_port
    );
    let _ = writeln!(
        s,
        "iptables -t nat -A mh_vpn_dns -p tcp --dport 53 -j REDIRECT --to-ports {}",
        cfg.dns_port
    );
    let _ = writeln!(
        s,
        "iptables -t nat -C PREROUTING -j mh_vpn_dns 2>/dev/null || iptables -t nat -I PREROUTING 1 -j mh_vpn_dns"
    );
    let _ = writeln!(s, "exit 0");
    s
}

/// Write an executable POSIX shell script atomically (`0700`).
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
fn write_executable_script(path: &Path, content: &str) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create script parent {}", parent.display()))?;
    }
    let tmp = path.with_extension("sh.tmp");
    std::fs::write(&tmp, content.as_bytes())
        .with_context(|| format!("write temp script {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))?;
    std::fs::rename(&tmp, path).with_context(|| format!("install script {}", path.display()))?;
    Ok(())
}

/// Synchronous crash-recovery hook called by [`crate::purge_exit_routes`].
/// Executes `/tmp/meshharbor/gateway-cleanup.sh` if present so no stale `mh_vpn_*`
/// iptables rules survive an unclean daemon exit.
pub fn purge_firewall_rules() {
    #[cfg(target_os = "linux")]
    {
        let cleanup = Path::new(CLEANUP_SCRIPT_PATH);
        if cleanup.is_file() {
            let _ = std::process::Command::new("/bin/sh")
                .arg(cleanup)
                .status();
            let _ = std::fs::remove_file(RECONCILE_SCRIPT_PATH);
            let _ = std::fs::remove_file(CLEANUP_SCRIPT_PATH);
        }
    }
}

/// Live OpenWrt / Linux Router `Mix` gateway controller holding the transparent
/// TCP REDIRECT, UDP TPROXY, and local DNS handles + installed firewall scripts.
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub struct OpenWrtMixController {
    cfg: OpenWrtMixConfig,
    redirect_tcp: Option<meshharbor_vpn_core::local_proxy::LocalServerHandle>,
    tproxy_udp: Option<meshharbor_vpn_core::local_proxy::LocalServerHandle>,
    local_dns: Option<meshharbor_vpn_core::local_proxy::LocalDnsHandle>,
    reconcile_path: std::path::PathBuf,
    cleanup_path: std::path::PathBuf,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl OpenWrtMixController {
    pub async fn start(
        cfg: OpenWrtMixConfig,
        engine: &meshharbor_vpn_core::VpnEngine,
    ) -> anyhow::Result<Self> {
        use anyhow::Context;
        use meshharbor_vpn_core::local_proxy::{
            LocalDnsServer,
            linux_transparent::{LinuxRedirectTcpServer, LinuxTproxyUdpServer},
        };
        use std::net::{Ipv4Addr, SocketAddr};

        let deps = engine.local_proxy_deps();
        let tcp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.tcp_redirect_port);
        let udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.udp_tproxy_port);
        let dns_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.dns_port);

        let redirect_tcp = LinuxRedirectTcpServer::start(tcp_addr, deps.clone())
            .await
            .context("start LinuxRedirectTcpServer")?;
        let tproxy_udp = match LinuxTproxyUdpServer::start(udp_addr, deps).await {
            Ok(h) => Some(h),
            Err(e) => {
                tracing::warn!(%e, "openwrt_mix: LinuxTproxyUdpServer unavailable (CAP_NET_ADMIN required?); continuing TCP+DNS");
                None
            }
        };
        let local_dns = LocalDnsServer::start(dns_addr, engine.dns())
            .await
            .context("start LocalDnsServer for router_mix")?;

        let reconcile_path = std::path::PathBuf::from(RECONCILE_SCRIPT_PATH);
        let cleanup_path = std::path::PathBuf::from(CLEANUP_SCRIPT_PATH);

        let ctrl = Self {
            cfg,
            redirect_tcp: Some(redirect_tcp),
            tproxy_udp,
            local_dns: Some(local_dns),
            reconcile_path,
            cleanup_path,
        };
        ctrl.apply_firewall()?;
        Ok(ctrl)
    }

    pub fn update_firewall(&mut self, cfg: OpenWrtMixConfig) -> anyhow::Result<()> {
        self.cfg = cfg;
        self.apply_firewall()
    }

    fn apply_firewall(&self) -> anyhow::Result<()> {
        let cleanup_script = render_cleanup_script();
        let reconcile_script = render_reconcile_script(&self.cfg);
        write_executable_script(&self.cleanup_path, &cleanup_script)?;
        write_executable_script(&self.reconcile_path, &reconcile_script)?;

        let status = std::process::Command::new("/bin/sh")
            .arg(&self.reconcile_path)
            .status();
        match status {
            Ok(st) if st.success() => {
                tracing::info!(
                    tcp_port = self.cfg.tcp_redirect_port,
                    udp_port = self.cfg.udp_tproxy_port,
                    dns_port = self.cfg.dns_port,
                    cn_bypass = self.cfg.cn_bypass,
                    "openwrt_mix: applied transparent firewall chains"
                );
                Ok(())
            }
            Ok(st) => {
                if self.cfg.availability_first {
                    let _ = std::process::Command::new("/bin/sh")
                        .arg(&self.cleanup_path)
                        .status();
                }
                anyhow::bail!("gateway-reconcile.sh exited with {st}")
            }
            Err(e) => {
                if self.cfg.availability_first {
                    let _ = std::process::Command::new("/bin/sh")
                        .arg(&self.cleanup_path)
                        .status();
                }
                Err(anyhow::anyhow!("failed to execute gateway-reconcile.sh: {e}"))
            }
        }
    }

    pub fn stop(mut self) {
        if self.cleanup_path.is_file() {
            let _ = std::process::Command::new("/bin/sh")
                .arg(&self.cleanup_path)
                .status();
        }
        let _ = std::fs::remove_file(&self.reconcile_path);
        let _ = std::fs::remove_file(&self.cleanup_path);
        if let Some(h) = self.redirect_tcp.take() {
            h.stop();
        }
        if let Some(h) = self.tproxy_udp.take() {
            h.stop();
        }
        if let Some(h) = self.local_dns.take() {
            h.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn reconcile_and_cleanup_scripts_contain_required_chains_and_safety_bypasses() {
        let cfg = OpenWrtMixConfig {
            tcp_redirect_port: 7892,
            udp_tproxy_port: 7893,
            dns_port: 1053,
            cn_bypass: true,
            availability_first: true,
            bypass_ips: vec!["203.0.113.10".parse().unwrap()],
        };
        let rec = render_reconcile_script(&cfg);
        assert!(rec.contains("mh_vpn_tcp"));
        assert!(rec.contains("mh_vpn_udp"));
        assert!(rec.contains("mh_vpn_dns"));
        assert!(rec.contains("REDIRECT --to-ports 7892"));
        assert!(rec.contains("TPROXY --on-ip 127.0.0.1 --on-port 7893 --tproxy-mark 0x1ed4/0x1ed4"));
        assert!(rec.contains("ip rule add fwmark 0x1ed4 lookup 100"));
        assert!(rec.contains("--mark 0x1ed8 -j RETURN"));
        assert!(rec.contains("100.64.0.0/10"));
        assert!(rec.contains("192.168.0.0/16"));
        assert!(rec.contains("203.0.113.10/32"));
        assert!(rec.contains("ipset create mh_cn_ip hash:net -exist"));
        assert!(rec.contains("pidof meshharbord"));
        // Fake-IP range MUST NOT be bypassed!
        assert!(!rec.contains("198.18.0.0/15"));

        let clean = render_cleanup_script();
        assert!(clean.contains("iptables -t nat -X mh_vpn_tcp"));
        assert!(clean.contains("iptables -t mangle -X mh_vpn_udp"));
        assert!(clean.contains("iptables -t nat -X mh_vpn_dns"));
        assert!(clean.contains("ip rule del fwmark 0x1ed4 table 100"));
        assert!(clean.contains("ip route flush table 100"));
    }

    #[cfg(feature = "vpn-client")]
    #[test]
    fn cn_ipset_table_matches_vpn_core_geoip_cn() {
        assert!(CN_IPV4_CIDRS.len() >= 150);
        for raw in CN_IPV4_CIDRS {
            let net: ipnet::Ipv4Net = raw.parse().expect("valid IPv4 CIDR");
            assert!(
                meshharbor_vpn_core::geoip_cn::is_cn_ipv4(net.network()),
                "CIDR {raw} network IP should match vpn_core::geoip_cn::is_cn_ipv4"
            );
        }
        // Verify public overseas IPs are NOT in CN_IPV4_CIDRS
        for overseas in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(198, 18, 0, 1),
        ] {
            let covered = CN_IPV4_CIDRS.iter().any(|raw| {
                let net: ipnet::Ipv4Net = raw.parse().unwrap();
                net.contains(&overseas)
            });
            assert!(!covered, "{overseas} must not be in CN_IPV4_CIDRS");
        }
    }
}
