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
pub const FIREWALL_LOCK_DIR: &str = "/tmp/meshharbor/gateway-fw.lock";
pub const NFT_TABLE_NAME: &str = "mh_vpn_mix";
pub const NFT_STAGED_PATH: &str = "/tmp/meshharbor/gateway-staged.nft";

/// Result of running `nft -c -f <staged.nft>` preflight validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftPreflightOutcome {
    /// `nft -c -f` accepted the staged nftables ruleset with exit code 0.
    Validated,
    /// `nft` binary is not installed on this host (legacy `fw3`/iptables router or dev box).
    SkippedNoNftBinary,
}

/// Render an atomic `fw4`/`nftables` ruleset for OpenWrt `router_mix` preflight validation
/// (`nft -c -f <staged.nft>`) and future fw4 native application.
///
/// Safety invariants:
/// - Installs `SO_MARK 0x1ed8` loop-prevention, loopback/RFC1918/LAN/overlay (`100.64.0.0/10`),
///   DHCP (UDP 67/68), and SSH (`tcp dport 22`) management exemptions FIRST.
/// - Deliberately EXCLUDES Fake-IP `198.18.0.0/15` from bypass so Fake-IP flows intercept cleanly.
pub fn render_nftables_rules(cfg: &OpenWrtMixConfig) -> String {
    let mut s = String::with_capacity(4096);
    let _ = writeln!(s, "# MeshHarbor Smart VPN Router Mix nftables ruleset (fw4 preflight)");
    let _ = writeln!(s, "table ip {NFT_TABLE_NAME} {{");

    if cfg.cn_bypass {
        let mut cidrs = cn_ipv4_cidrs().peekable();
        if cidrs.peek().is_some() {
            let _ = writeln!(s, "    set mh_cn_ip {{");
            let _ = writeln!(s, "        type ipv4_addr");
            let _ = writeln!(s, "        flags interval");
            let _ = writeln!(s, "        auto-merge");
            let _ = write!(s, "        elements = {{ ");
            let mut first = true;
            for (net, prefix) in cidrs {
                if !first {
                    let _ = write!(s, ", ");
                }
                let _ = write!(s, "{net}/{prefix}");
                first = false;
            }
            let _ = writeln!(s, " }}");
            let _ = writeln!(s, "    }}");
        }
    }

    // 1. NAT PREROUTING (DNS hijack + TCP REDIRECT)
    let _ = writeln!(s, "    chain prerouting_nat {{");
    let _ = writeln!(s, "        type nat hook prerouting priority dstnat; policy accept;");
    let _ = writeln!(s, "        meta mark 0x{BYPASS_SO_MARK:x} return");
    let _ = writeln!(s, "        fib daddr type local return");
    let _ = writeln!(s, "        udp sport {{ 67, 68 }} udp dport {{ 67, 68 }} return");
    let _ = writeln!(s, "        tcp dport 22 return");
    let _ = writeln!(s, "        udp dport 53 redirect to :{}", cfg.dns_port);
    let _ = writeln!(s, "        tcp dport 53 redirect to :{}", cfg.dns_port);
    for cidr in HARD_BYPASS_CIDRS {
        let _ = writeln!(s, "        ip daddr {cidr} return");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V4(v4) = ip {
            let _ = writeln!(s, "        ip daddr {v4}/32 return");
        }
    }
    if cfg.cn_bypass && cn_ipv4_cidrs().next().is_some() {
        let _ = writeln!(s, "        ip daddr @mh_cn_ip return");
    }
    let _ = writeln!(s, "        meta l4proto tcp redirect to :{}", cfg.tcp_redirect_port);
    let _ = writeln!(s, "    }}");

    // 2. MANGLE PREROUTING (UDP TPROXY)
    let _ = writeln!(s, "    chain prerouting_mangle {{");
    let _ = writeln!(s, "        type filter hook prerouting priority mangle; policy accept;");
    let _ = writeln!(s, "        meta mark 0x{BYPASS_SO_MARK:x} return");
    let _ = writeln!(s, "        fib daddr type local return");
    let _ = writeln!(s, "        udp dport 53 return");
    let _ = writeln!(s, "        udp sport {{ 67, 68 }} udp dport {{ 67, 68 }} return");
    for cidr in HARD_BYPASS_CIDRS {
        let _ = writeln!(s, "        ip daddr {cidr} return");
    }
    for ip in &cfg.bypass_ips {
        if let IpAddr::V4(v4) = ip {
            let _ = writeln!(s, "        ip daddr {v4}/32 return");
        }
    }
    if cfg.cn_bypass && cn_ipv4_cidrs().next().is_some() {
        let _ = writeln!(s, "        ip daddr @mh_cn_ip return");
    }
    let _ = writeln!(
        s,
        "        meta l4proto udp tproxy ip to 127.0.0.1:{} meta mark set 0x{TPROXY_FWMARK:x}",
        cfg.udp_tproxy_port
    );
    let _ = writeln!(s, "    }}");
    let _ = writeln!(s, "}}");
    s
}

/// Stage `nft_script` atomically inside `stage_dir` and validate with `<nft_bin> -c -f <staged.nft>`.
/// Always fails closed if `<nft_bin>` exits non-zero or cannot be executed.
#[cfg(any(target_os = "linux", test))]
pub fn preflight_validate_nftables_with_bin(
    nft_bin: &Path,
    nft_script: &str,
    stage_dir: &Path,
) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write as _;

    std::fs::create_dir_all(stage_dir)
        .with_context(|| format!("create nft staging dir {}", stage_dir.display()))?;
    let staged_tmp = stage_dir.join(format!("staged.{}.nft.tmp", std::process::id()));
    let staged_path = stage_dir.join("staged.nft");
    {
        let mut f = std::fs::File::create(&staged_tmp)
            .with_context(|| format!("create {}", staged_tmp.display()))?;
        f.write_all(nft_script.as_bytes())
            .with_context(|| format!("write {}", staged_tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync {}", staged_tmp.display()))?;
    }
    std::fs::rename(&staged_tmp, &staged_path).with_context(|| {
        let _ = std::fs::remove_file(&staged_tmp);
        format!(
            "atomic rename {} -> {}",
            staged_tmp.display(),
            staged_path.display()
        )
    })?;

    let output = std::process::Command::new(nft_bin)
        .arg("-c")
        .arg("-f")
        .arg(&staged_path)
        .output()
        .with_context(|| format!("execute {} -c -f {}", nft_bin.display(), staged_path.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = format!("{} {}", stderr.trim(), stdout.trim());
        anyhow::bail!(
            "nft -c -f rejected staged firewall rules (exit {:?}): {}",
            output.status.code(),
            detail.trim()
        );
    }
    Ok(())
}

/// Preflight-validate rendered `nftables` rules using the host's `nft` binary (`nft -c -f`).
/// Returns `Ok(NftPreflightOutcome::SkippedNoNftBinary)` when `nft` is absent on the host,
/// `Ok(NftPreflightOutcome::Validated)` when `nft -c -f` succeeds, or `Err(_)` fail-closed
/// whenever `nft -c -f` rejects the ruleset.
#[cfg(any(target_os = "linux", test))]
pub fn preflight_validate_nftables_rules(
    cfg: &OpenWrtMixConfig,
    stage_dir: &Path,
) -> anyhow::Result<NftPreflightOutcome> {
    let nft_bin = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
        .iter()
        .map(Path::new)
        .find(|p| p.is_file());
    let Some(bin) = nft_bin else {
        return Ok(NftPreflightOutcome::SkippedNoNftBinary);
    };
    let script = render_nftables_rules(cfg);
    preflight_validate_nftables_with_bin(bin, &script, stage_dir)?;
    Ok(NftPreflightOutcome::Validated)
}

/// Iterate China IPv4 CIDRs directly from `meshharbor_vpn_core::geoip_cn::CN_IPV4_RANGES`
/// (single source of truth — zero duplicated CIDR tables).
#[cfg(feature = "vpn-client")]
pub fn cn_ipv4_cidrs() -> impl Iterator<Item = (std::net::Ipv4Addr, u8)> {
    meshharbor_vpn_core::geoip_cn::cn_ipv4_cidrs()
}

#[cfg(not(feature = "vpn-client"))]
pub fn cn_ipv4_cidrs() -> impl Iterator<Item = (std::net::Ipv4Addr, u8)> {
    std::iter::empty()
}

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
///
/// Hardened for CodexAudit-4 `P0-3`:
/// - Serializes against concurrent `fw3` reload / `gateway-reconcile.sh` via atomic lockdir.
/// - Distinguishes already-absent (`ENOENT` / no chain / bad rule) from operational errors.
/// - Retries transient lock/busy failures instead of treating failure as success.
/// - Verifies postcondition absence of all `mh_vpn_*` jumps/chains and fwmark rules
///   before exiting `0` (so recovery scripts are NEVER deleted after partial cleanup!).
pub fn render_cleanup_script() -> String {
    format!(
        r#"#!/bin/sh
# MeshHarbor Smart VPN Router Mix firewall cleanup (idempotent, postcondition-verified).
set -u
LOCK_DIR="{lock_dir}"
mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
LOCK_HELD=0
_i=0
while [ "$_i" -lt 40 ]; do
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" >"$LOCK_DIR/pid" 2>/dev/null || true
        LOCK_HELD=1
        break
    fi
    if [ -f "$LOCK_DIR/pid" ]; then
        _holder=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
        if [ -n "$_holder" ] && ! kill -0 "$_holder" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            continue
        fi
    fi
    sleep 1 2>/dev/null || true
    _i=$((_i + 1))
done
if [ "$LOCK_HELD" -ne 1 ]; then
    echo "meshharbor cleanup: timed out waiting for firewall lock $LOCK_DIR" >&2
    exit 1
fi
trap 'rm -rf "$LOCK_DIR" 2>/dev/null || true' EXIT INT TERM

RC=0

is_absent_err() {{
    printf '%s' "$1" | grep -qiE 'no chain/target/match|does not exist|doesn.t exist|bad rule|no such file|not found|enoent|cannot delete|no such process|set with the given name does not exist'
}}

is_busy_err() {{
    printf '%s' "$1" | grep -qiE 'xtables lock|resource temporarily unavailable|another app is currently holding|try again|ebusy|device or resource busy'
}}

run_cmd_retry() {{
    _tries=0
    _out=""
    _st=1
    while [ "$_tries" -lt 4 ]; do
        _out=$("$@" 2>&1)
        _st=$?
        if [ "$_st" -eq 0 ]; then
            return 0
        fi
        if is_absent_err "$_out"; then
            return 2
        fi
        if is_busy_err "$_out"; then
            _tries=$((_tries + 1))
            sleep 1 2>/dev/null || true
            continue
        fi
        printf '%s\n' "$_out" >&2
        return 1
    done
    printf '%s\n' "$_out" >&2
    return 1
}}

if command -v iptables >/dev/null 2>&1; then
    _del_jump_all() {{
        _tbl="$1"
        _chn="$2"
        _n=0
        while [ "$_n" -lt 16 ]; do
            run_cmd_retry iptables -t "$_tbl" -D PREROUTING -j "$_chn"
            _r=$?
            if [ "$_r" -eq 0 ]; then
                _n=$((_n + 1))
                continue
            elif [ "$_r" -eq 2 ]; then
                return 0
            else
                RC=1
                return 1
            fi
        done
    }}
    _del_jump_all nat mh_vpn_tcp
    _del_jump_all nat mh_vpn_dns
    _del_jump_all mangle mh_vpn_udp

    run_cmd_retry iptables -t nat -F mh_vpn_tcp; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -X mh_vpn_tcp; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -F mh_vpn_dns; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t nat -X mh_vpn_dns; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t mangle -F mh_vpn_udp; [ $? -eq 1 ] && RC=1
    run_cmd_retry iptables -t mangle -X mh_vpn_udp; [ $? -eq 1 ] && RC=1

    # Postcondition verification: none of our jumps or chains may remain installed.
    if iptables -t nat -C PREROUTING -j mh_vpn_tcp 2>/dev/null; then RC=1; fi
    if iptables -t nat -C PREROUTING -j mh_vpn_dns 2>/dev/null; then RC=1; fi
    if iptables -t mangle -C PREROUTING -j mh_vpn_udp 2>/dev/null; then RC=1; fi
    if iptables -t nat -S mh_vpn_tcp >/dev/null 2>&1; then RC=1; fi
    if iptables -t nat -S mh_vpn_dns >/dev/null 2>&1; then RC=1; fi
    if iptables -t mangle -S mh_vpn_udp >/dev/null 2>&1; then RC=1; fi
fi

if command -v ip >/dev/null 2>&1; then
    _n=0
    while [ "$_n" -lt 16 ]; do
        run_cmd_retry ip rule del fwmark 0x{fwmark:x} table {table}
        _r=$?
        if [ "$_r" -eq 0 ]; then
            _n=$((_n + 1))
            continue
        elif [ "$_r" -eq 2 ]; then
            break
        else
            RC=1
            break
        fi
    done
    run_cmd_retry ip route flush table {table}; [ $? -eq 1 ] && RC=1

    # Postcondition verification: our fwmark policy rule must be absent.
    if ip rule show 2>/dev/null | grep -qiE 'fwmark 0x{fwmark:x}.*(lookup|table) {table}\b'; then
        RC=1
    fi
fi

if command -v ipset >/dev/null 2>&1; then
    run_cmd_retry ipset destroy mh_cn_ip; [ $? -eq 1 ] && RC=1
fi

exit "$RC"
"#,
        lock_dir = FIREWALL_LOCK_DIR,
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
        "# MeshHarbor Smart VPN Router Mix firewall reconciler (idempotent, lock-serialized)."
    );
    let _ = writeln!(s, "set -eu");
    let _ = writeln!(s, "CLEANUP=\"{CLEANUP_SCRIPT_PATH}\"");
    let _ = writeln!(s, "RECONCILE=\"{RECONCILE_SCRIPT_PATH}\"");
    let _ = writeln!(s, "LOCK_DIR=\"{FIREWALL_LOCK_DIR}\"");

    // AvailabilityFirst guard: if meshharbord died or was OOM-killed and fw3 triggers
    // boot.sh, immediately flush all transparent rules so household Internet never blackholes.
    if cfg.availability_first {
        let _ = writeln!(
            s,
            "if ! pidof meshharbord >/dev/null 2>&1; then\n    if [ -x \"$CLEANUP\" ]; then\n        \"$CLEANUP\"\n        exit $?\n    fi\n    exit 0\nfi"
        );
    }

    // Fail explicitly if required firewall utilities are absent (P0-3).
    let _ = writeln!(
        s,
        "command -v iptables >/dev/null 2>&1 || {{ echo 'iptables not found' >&2; exit 1; }}\ncommand -v ip >/dev/null 2>&1 || {{ echo 'ip not found' >&2; exit 1; }}"
    );

    // Serialize against concurrent teardown / fw3 reload via shared lockdir (P0-3).
    let _ = writeln!(
        s,
        r#"mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
LOCK_HELD=0
_i=0
while [ "$_i" -lt 40 ]; do
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" >"$LOCK_DIR/pid" 2>/dev/null || true
        LOCK_HELD=1
        break
    fi
    if [ -f "$LOCK_DIR/pid" ]; then
        _holder=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
        if [ -n "$_holder" ] && ! kill -0 "$_holder" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            continue
        fi
    fi
    sleep 1 2>/dev/null || true
    _i=$((_i + 1))
done
if [ "$LOCK_HELD" -ne 1 ]; then
    echo "meshharbor reconcile: timed out waiting for firewall lock $LOCK_DIR" >&2
    exit 1
fi
trap 'rm -rf "$LOCK_DIR" 2>/dev/null || true' EXIT INT TERM
# If teardown removed this script while we waited for the lock, exit cleanly without re-installing.
if [ ! -e "$RECONCILE" ]; then
    exit 0
fi"#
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
        for (net, prefix) in cn_ipv4_cidrs() {
            let _ = writeln!(s, "add mh_cn_ip {net}/{prefix}");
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
/// iptables rules survive an unclean daemon exit; preserves scripts if cleanup fails (P0-3).
pub fn purge_firewall_rules() {
    #[cfg(target_os = "linux")]
    {
        let cleanup = Path::new(CLEANUP_SCRIPT_PATH);
        if cleanup.is_file() {
            let ok = std::process::Command::new("/bin/sh")
                .arg(cleanup)
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                let _ = std::fs::remove_file(RECONCILE_SCRIPT_PATH);
                let _ = std::fs::remove_file(CLEANUP_SCRIPT_PATH);
            }
        }
    }
}

/// Execute firewall script apply synchronously (MUST be called from `spawn_blocking`,
/// NEVER while holding an async state mutex!).
///
/// Preflight-validates rendered `nftables` rules (`nft -c -f`) whenever `nft` is installed
/// on fw4-capable hosts BEFORE applying live firewall rules.
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub fn apply_firewall_blocking(cfg: &OpenWrtMixConfig) -> anyhow::Result<()> {
    let stage_dir = Path::new(NFT_STAGED_PATH)
        .parent()
        .unwrap_or_else(|| Path::new("/tmp/meshharbor"));
    if Path::new("/sbin/fw4").exists() {
        preflight_validate_nftables_rules(cfg, stage_dir)?;
    }

    let reconcile_path = Path::new(RECONCILE_SCRIPT_PATH);
    let cleanup_path = Path::new(CLEANUP_SCRIPT_PATH);
    let cleanup_script = render_cleanup_script();
    let reconcile_script = render_reconcile_script(cfg);
    write_executable_script(cleanup_path, &cleanup_script)?;
    write_executable_script(reconcile_path, &reconcile_script)?;

    let status = std::process::Command::new("/bin/sh")
        .arg(reconcile_path)
        .status();
    match status {
        Ok(st) if st.success() => {
            tracing::info!(
                tcp_port = cfg.tcp_redirect_port,
                udp_port = cfg.udp_tproxy_port,
                dns_port = cfg.dns_port,
                cn_bypass = cfg.cn_bypass,
                "openwrt_mix: applied transparent firewall chains"
            );
            Ok(())
        }
        Ok(st) => {
            if cfg.availability_first {
                let _ = std::process::Command::new("/bin/sh")
                    .arg(cleanup_path)
                    .status();
            }
            anyhow::bail!("gateway-reconcile.sh exited with {st}")
        }
        Err(e) => {
            if cfg.availability_first {
                let _ = std::process::Command::new("/bin/sh")
                    .arg(cleanup_path)
                    .status();
            }
            Err(anyhow::anyhow!("failed to execute gateway-reconcile.sh: {e}"))
        }
    }
}

/// Execute firewall cleanup synchronously (MUST be called from `spawn_blocking`).
/// Retries transient busy failures and preserves script files until postcondition-verified
/// cleanup actually exits `0` so retries remain idempotent (P0-3).
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub fn teardown_firewall_blocking() -> anyhow::Result<()> {
    let reconcile_path = Path::new(RECONCILE_SCRIPT_PATH);
    let cleanup_path = Path::new(CLEANUP_SCRIPT_PATH);
    // Ensure a fresh postcondition-verified cleanup script exists even if only reconcile existed.
    if !cleanup_path.is_file() && reconcile_path.is_file() {
        let _ = write_executable_script(cleanup_path, &render_cleanup_script());
    }
    if cleanup_path.is_file() {
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 0..3 {
            match std::process::Command::new("/bin/sh")
                .arg(cleanup_path)
                .status()
            {
                Ok(status) if status.success() => {
                    last_err = None;
                    break;
                }
                Ok(status) => {
                    last_err = Some(anyhow::anyhow!(
                        "gateway-cleanup.sh exited with {status} (attempt {})",
                        attempt + 1
                    ));
                }
                Err(e) => {
                    last_err = Some(anyhow::anyhow!(
                        "failed to execute gateway-cleanup.sh: {e} (attempt {})",
                        attempt + 1
                    ));
                }
            }
            if attempt < 2 {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        if let Some(err) = last_err {
            return Err(err);
        }
    }
    // Only remove recovery scripts AFTER postcondition-verified cleanup succeeded!
    let _ = std::fs::remove_file(reconcile_path);
    let _ = std::fs::remove_file(cleanup_path);
    Ok(())
}

/// Desired firewall operation queued onto the serialized [`OpenWrtFirewallWorker`].
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
#[derive(Debug, Clone)]
pub enum OpenWrtFirewallTarget {
    Apply(OpenWrtMixConfig),
    Teardown,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirewallTargetKind {
    Apply,
    Teardown,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl OpenWrtFirewallTarget {
    fn kind(&self) -> FirewallTargetKind {
        match self {
            Self::Apply(_) => FirewallTargetKind::Apply,
            Self::Teardown => FirewallTargetKind::Teardown,
        }
    }
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
struct FirewallWorkerInner {
    generation: u64,
    lifecycle_epoch: u64,
    desired: Option<OpenWrtFirewallTarget>,
    waiters: Vec<(
        u64,
        FirewallTargetKind,
        tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    )>,
    worker_task: Option<tokio::task::JoinHandle<()>>,
}

/// Serialized background firewall reconciler (`CodexDesign-4` P1.9 + `CodexAudit-4` P0-2):
/// - Never runs blocking `iptables`/`ipset`/`ip` subprocesses while holding the async state mutex.
/// - Tags every waiter with its requested target kind (`Apply` vs `Teardown`) so a `Teardown`
///   waiter is NEVER satisfied by a superseding `Apply` result!
/// - Fences fire-and-forget topology refreshes against `lifecycle_epoch` and active teardowns.
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub struct OpenWrtFirewallWorker {
    inner: std::sync::Arc<std::sync::Mutex<FirewallWorkerInner>>,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl OpenWrtFirewallWorker {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(FirewallWorkerInner {
                generation: 0,
                lifecycle_epoch: 0,
                desired: None,
                waiters: Vec::new(),
                worker_task: None,
            })),
            notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn ensure_started(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.worker_task
            .as_ref()
            .is_some_and(|t| !t.is_finished())
        {
            return;
        }
        let inner = std::sync::Arc::clone(&self.inner);
        let notify = std::sync::Arc::clone(&self.notify);
        let handle = tokio::spawn(async move {
            let mut last_completed_gen: u64 = 0;
            loop {
                let job = {
                    let g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.generation > last_completed_gen {
                        g.desired.clone().map(|target| (g.generation, target))
                    } else {
                        None
                    }
                };
                let Some((job_gen, target)) = job else {
                    notify.notified().await;
                    continue;
                };
                let completed_kind = target.kind();

                let res = tokio::task::spawn_blocking(move || match target {
                    OpenWrtFirewallTarget::Apply(cfg) => apply_firewall_blocking(&cfg),
                    OpenWrtFirewallTarget::Teardown => teardown_firewall_blocking(),
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("openwrt firewall worker panicked: {e}")));

                let to_notify: Vec<(
                    FirewallTargetKind,
                    tokio::sync::oneshot::Sender<anyhow::Result<()>>,
                )> = {
                    let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.generation > job_gen {
                        // A newer desired update arrived while this subprocess ran; fence stale
                        // completion and immediately coalesce onto the newer generation!
                        continue;
                    }
                    last_completed_gen = job_gen;
                    let mut ready = Vec::new();
                    let mut pending = Vec::new();
                    for (wgen, wkind, tx) in g.waiters.drain(..) {
                        if wgen <= job_gen {
                            ready.push((wkind, tx));
                        } else {
                            pending.push((wgen, wkind, tx));
                        }
                    }
                    g.waiters = pending;
                    ready
                };

                match res {
                    Ok(()) => {
                        for (wkind, tx) in to_notify {
                            if wkind == completed_kind {
                                let _ = tx.send(Ok(()));
                            } else {
                                // P0-2: NEVER satisfy a Teardown waiter with an Apply result (or vice versa)!
                                let _ = tx.send(Err(anyhow::anyhow!(
                                    "openwrt firewall {:?} superseded by {:?}",
                                    wkind,
                                    completed_kind
                                )));
                            }
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        for (_wkind, tx) in to_notify {
                            let _ = tx.send(Err(anyhow::anyhow!("{msg}")));
                        }
                    }
                }
            }
        });
        g.worker_task = Some(handle);
    }

    /// Enqueue a desired firewall target at `lifecycle_epoch` and wait until a matching
    /// target at or after its generation completes (P0-2).
    pub async fn apply_and_wait_for_epoch(
        &self,
        lifecycle_epoch: u64,
        target: OpenWrtFirewallTarget,
    ) -> anyhow::Result<()> {
        self.ensure_started();
        let kind = target.kind();
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.lifecycle_epoch = g.lifecycle_epoch.max(lifecycle_epoch);
            g.generation = g.generation.wrapping_add(1).max(1);
            let generation = g.generation;
            g.desired = Some(target);
            g.waiters.push((generation, kind, tx));
        }
        self.notify.notify_one();
        rx.await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("openwrt firewall worker stopped")))
    }

    /// Fire-and-forget coalesced `Apply` refresh (e.g. topology bypass IP refresh) fenced by
    /// `lifecycle_epoch` and rejected whenever a `Teardown` is pending (P0-2).
    pub fn enqueue_apply_for_epoch(&self, expected_epoch: u64, cfg: OpenWrtMixConfig) -> bool {
        let accepted = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.lifecycle_epoch != expected_epoch
                || matches!(g.desired, Some(OpenWrtFirewallTarget::Teardown))
            {
                false
            } else {
                g.generation = g.generation.wrapping_add(1).max(1);
                g.desired = Some(OpenWrtFirewallTarget::Apply(cfg));
                true
            }
        };
        if accepted {
            self.ensure_started();
            self.notify.notify_one();
        }
        accepted
    }

    /// Explicitly stop the background worker task (called during manager shutdown / Drop).
    pub fn stop_worker(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = g.worker_task.take() {
            t.abort();
        }
    }
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl Drop for OpenWrtFirewallWorker {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

/// Live OpenWrt / Linux Router `Mix` gateway async listeners (`REDIRECT` TCP, `TPROXY` UDP,
/// and `LocalDnsServer`). Firewall subprocess execution is decoupled onto [`OpenWrtFirewallWorker`].
#[cfg(all(target_os = "linux", feature = "vpn-client"))]
pub struct OpenWrtMixController {
    tcp_redirect_port: u16,
    udp_tproxy_port: u16,
    dns_port: u16,
    redirect_tcp: Option<meshharbor_vpn_core::local_proxy::LocalServerHandle>,
    tproxy_udp: Option<meshharbor_vpn_core::local_proxy::LocalServerHandle>,
    local_dns: Option<meshharbor_vpn_core::local_proxy::LocalDnsHandle>,
}

#[cfg(all(target_os = "linux", feature = "vpn-client"))]
impl OpenWrtMixController {
    /// Returns `true` if the effective listener ports match `cfg` and all owned listeners are
    /// still alive, allowing unchanged reloads to preserve established LAN sessions (P1-4).
    pub fn matches_listener_ports(&self, cfg: &OpenWrtMixConfig) -> bool {
        let ports_match = self.tcp_redirect_port == cfg.tcp_redirect_port
            && self.udp_tproxy_port == cfg.udp_tproxy_port
            && self.dns_port == cfg.dns_port;
        let tcp_alive = self.redirect_tcp.as_ref().is_some_and(|h| !h.is_finished());
        let udp_alive = self.tproxy_udp.as_ref().is_none_or(|h| !h.is_finished());
        let dns_alive = self.local_dns.as_ref().is_some_and(|h| !h.is_finished());
        ports_match && tcp_alive && udp_alive && dns_alive
    }

    pub async fn start_listeners(
        cfg: &OpenWrtMixConfig,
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
        // Explicit rollback guard on partial startup failure so bound TCP/UDP listeners are
        // stopped & joined cleanly instead of leaking occupied ports (P1-3).
        let local_dns = match LocalDnsServer::start(dns_addr, engine.dns())
            .await
            .context("start LocalDnsServer for router_mix")
        {
            Ok(h) => h,
            Err(e) => {
                redirect_tcp.stop_and_wait().await;
                if let Some(u) = tproxy_udp {
                    u.stop_and_wait().await;
                }
                return Err(e);
            }
        };

        Ok(Self {
            tcp_redirect_port: cfg.tcp_redirect_port,
            udp_tproxy_port: cfg.udp_tproxy_port,
            dns_port: cfg.dns_port,
            redirect_tcp: Some(redirect_tcp),
            tproxy_udp,
            local_dns: Some(local_dns),
        })
    }

    pub async fn stop_listeners(mut self) {
        if let Some(h) = self.redirect_tcp.take() {
            h.stop_and_wait().await;
        }
        if let Some(h) = self.tproxy_udp.take() {
            h.stop_and_wait().await;
        }
        if let Some(h) = self.local_dns.take() {
            h.stop_and_wait().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "vpn-client")]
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
        // P0-3: Cleanup script distinguishes already-absent errors from operational failures,
        // retries transient busy errors, and verifies postcondition absence before exit 0.
        assert!(clean.contains("is_absent_err"));
        assert!(clean.contains("is_busy_err"));
        assert!(clean.contains("iptables -t nat -S mh_vpn_tcp"));
        assert!(clean.contains("ip rule show"));
        assert!(clean.contains("exit \"$RC\""));
        assert!(rec.contains("exit 1"));
    }

    #[cfg(all(target_os = "linux", feature = "vpn-client"))]
    #[test]
    fn firewall_worker_rejects_stale_epoch_or_teardown_collision() {
        let worker = OpenWrtFirewallWorker::new();
        {
            let mut g = worker.inner.lock().unwrap();
            g.lifecycle_epoch = 5;
            g.desired = Some(OpenWrtFirewallTarget::Teardown);
        }
        // Stale epoch Apply MUST be rejected (P0-2)
        assert!(!worker.enqueue_apply_for_epoch(4, OpenWrtMixConfig::default()));
        // Same epoch Apply while Teardown is desired MUST ALSO be rejected (P0-2)
        assert!(!worker.enqueue_apply_for_epoch(5, OpenWrtMixConfig::default()));
    }

    #[cfg(feature = "vpn-client")]
    #[test]
    fn cn_ipset_table_matches_vpn_core_geoip_cn() {
        let cidrs: Vec<(Ipv4Addr, u8)> = cn_ipv4_cidrs().collect();
        assert_eq!(cidrs.len(), meshharbor_vpn_core::geoip_cn::CN_IPV4_RANGES.len());
        assert!(cidrs.len() >= 150);
        for (net_ip, prefix) in &cidrs {
            let net = ipnet::Ipv4Net::new(*net_ip, *prefix).expect("valid IPv4 CIDR");
            assert!(
                meshharbor_vpn_core::geoip_cn::is_cn_ipv4(net.network()),
                "CIDR {net} network IP should match vpn_core::geoip_cn::is_cn_ipv4"
            );
        }
        // Verify public overseas IPs are NOT in cn_ipv4_cidrs()
        for overseas in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(198, 18, 0, 1),
        ] {
            let covered = cidrs.iter().any(|&(net_ip, prefix)| {
                let net = ipnet::Ipv4Net::new(net_ip, prefix).unwrap();
                net.contains(&overseas)
            });
            assert!(!covered, "{overseas} must not be in cn_ipv4_cidrs");
        }
    }

    #[test]
    fn nftables_ruleset_contains_management_exemptions_and_preflight_validates_fail_closed() {
        let cfg = OpenWrtMixConfig {
            tcp_redirect_port: 7892,
            udp_tproxy_port: 7893,
            dns_port: 1053,
            cn_bypass: false,
            availability_first: true,
            bypass_ips: vec!["203.0.113.55".parse().unwrap()],
        };
        let nft = render_nftables_rules(&cfg);
        assert!(nft.contains("table ip mh_vpn_mix"));
        assert!(nft.contains("meta mark 0x1ed8 return"));
        assert!(nft.contains("fib daddr type local return"));
        assert!(nft.contains("tcp dport 22 return"));
        assert!(nft.contains("ip daddr 100.64.0.0/10 return"));
        assert!(nft.contains("ip daddr 203.0.113.55/32 return"));
        assert!(nft.contains("redirect to :7892"));
        assert!(nft.contains("tproxy ip to 127.0.0.1:7893 meta mark set 0x1ed4"));
        // Fake-IP 198.18.0.0/15 MUST NOT be bypassed!
        assert!(!nft.contains("198.18.0.0/15"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let stage_dir = tmp.path().join("stage");

            let fake_nft_ok = tmp.path().join("fake-nft-ok.sh");
            std::fs::write(
                &fake_nft_ok,
                "#!/bin/sh\n[ \"$1\" = \"-c\" ] && [ \"$2\" = \"-f\" ] && [ -f \"$3\" ] && exit 0\nexit 2\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake_nft_ok, std::fs::Permissions::from_mode(0o755)).unwrap();
            preflight_validate_nftables_with_bin(&fake_nft_ok, &nft, &stage_dir)
                .expect("valid staged nft script must pass nft -c -f");
            assert!(stage_dir.join("staged.nft").is_file());

            let fake_nft_bad = tmp.path().join("fake-nft-bad.sh");
            std::fs::write(
                &fake_nft_bad,
                "#!/bin/sh\necho 'Error: syntax error, unexpected junk' >&2\nexit 1\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake_nft_bad, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let err = preflight_validate_nftables_with_bin(&fake_nft_bad, "invalid nft", &stage_dir)
                .expect_err("invalid nft script MUST fail closed");
            assert!(err.to_string().contains("syntax error"));
        }
    }
}
