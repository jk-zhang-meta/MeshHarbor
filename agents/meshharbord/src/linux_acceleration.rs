// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Capability-driven Linux kernel network acceleration probing and safe
//! module loading (`tun`, `tcp_bbr`, `sch_fq`).
//!
//! Compiles on all platforms with no-op stubs off-Linux so callers (`main.rs`,
//! `overlay_supervision.rs`) need no platform `#[cfg]` boilerplate.
//!
//! Safety boundaries:
//! - Never silently rewrites global WAN qdisc or global
//!   `net.ipv4.tcp_congestion_control` from inside the daemon (per-socket
//!   `TCP_CONGESTION=bbr` and `SO_*BUFFORCE` handle owned sockets cleanly;
//!   host-level sysctls belong in `scripts/install.sh`).
//! - Every `modprobe` attempt is guarded by a process-wide [`std::sync::Once`]
//!   and bounded by a short timeout so missing `/lib/modules` (WSL2, minimal
//!   containers) never causes repeated spawns or >2 s startup delays.

use std::sync::Once;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

/// Snapshot of Linux kernel networking capabilities relevant to MeshHarbor's
/// data plane. On non-Linux targets all fields remain at their defaults.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KernelCapabilities {
    pub tun_device_present: bool,
    pub has_cap_net_admin: bool,
    pub bbr_available: bool,
    pub tcp_congestion_control: Option<String>,
    pub default_qdisc: Option<String>,
    pub rmem_max: Option<u64>,
    pub wmem_max: Option<u64>,
    pub tcp_rmem_max: Option<u64>,
    pub tcp_wmem_max: Option<u64>,
    pub wireguard_kmod_present: bool,
    pub is_constrained: bool,
}

/// Physical RAM threshold (`<= 512 MiB`) below which a Linux host is treated as
/// constrained (matching `tunnel_core::env::is_constrained_memory_host`).
pub const CONSTRAINED_RAM_KIB: u64 = 512 * 1024;

/// Non-decreasing target floor helper: returns `max(current, floor)` so we
/// never lower an already higher administrator-configured sysctl limit.
pub fn non_decreasing_u64(current: Option<u64>, floor: u64) -> u64 {
    current.map_or(floor, |cur| cur.max(floor))
}

/// Non-decreasing TCP `min default max` helper: keeps `4096 262144` for the
/// first two fields and preserves any existing `max` above `floor_max`.
pub fn non_decreasing_tcp_mem(current_max: Option<u64>, floor_max: u64) -> (u64, u64, u64) {
    (4096, 262144, non_decreasing_u64(current_max, floor_max))
}

/// Parse `/proc/sys/net/ipv4/tcp_available_congestion_control` and return
/// whether `bbr` is available for per-socket `TCP_CONGESTION`.
pub fn parse_available_cc_has_bbr(text: &str) -> bool {
    text.split_ascii_whitespace().any(|tok| tok == "bbr")
}

/// Parse a single-string sysctl value (e.g. `tcp_congestion_control`,
/// `default_qdisc`), returning `None` if empty.
pub fn parse_trimmed_sysctl(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Parse a single-integer sysctl value (e.g. `rmem_max`, `wmem_max`).
pub fn parse_u64_sysctl(text: &str) -> Option<u64> {
    text.split_ascii_whitespace().next()?.parse::<u64>().ok()
}

/// Parse the 3rd (`max`) value of a 3-tuple sysctl like `tcp_rmem` / `tcp_wmem`
/// (`min default max`).
pub fn parse_tcp_mem_max(text: &str) -> Option<u64> {
    text.split_ascii_whitespace().nth(2)?.parse::<u64>().ok()
}

/// Parse `/proc/meminfo` and return `true` when `MemTotal` is `<= 512 MiB`.
pub fn parse_meminfo_is_constrained(meminfo: &str) -> bool {
    meminfo
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("MemTotal:")?;
            rest.split_ascii_whitespace().next()?.parse::<u64>().ok()
        })
        .is_some_and(|kb| kb > 0 && kb <= CONSTRAINED_RAM_KIB)
}

/// Return `true` if `/proc/modules` text lists kernel module `module_name`.
pub fn parse_proc_modules_has(proc_modules: &str, module_name: &str) -> bool {
    proc_modules
        .lines()
        .any(|line| line.split_ascii_whitespace().next() == Some(module_name))
}

/// Pure constructor for [`KernelCapabilities`] from pre-read `/proc` texts so
/// capability parsing is unit-tested deterministically on every platform.
#[allow(clippy::too_many_arguments)]
pub fn parse_capabilities_from_inputs(
    tun_device_present: bool,
    has_cap_net_admin: bool,
    available_cc: Option<&str>,
    current_cc: Option<&str>,
    default_qdisc: Option<&str>,
    rmem_max: Option<&str>,
    wmem_max: Option<&str>,
    tcp_rmem: Option<&str>,
    tcp_wmem: Option<&str>,
    wireguard_sysfs_present: bool,
    proc_modules: Option<&str>,
    is_constrained: bool,
) -> KernelCapabilities {
    KernelCapabilities {
        tun_device_present,
        has_cap_net_admin,
        bbr_available: available_cc.is_some_and(parse_available_cc_has_bbr),
        tcp_congestion_control: current_cc.and_then(parse_trimmed_sysctl),
        default_qdisc: default_qdisc.and_then(parse_trimmed_sysctl),
        rmem_max: rmem_max.and_then(parse_u64_sysctl),
        wmem_max: wmem_max.and_then(parse_u64_sysctl),
        tcp_rmem_max: tcp_rmem.and_then(parse_tcp_mem_max),
        tcp_wmem_max: tcp_wmem.and_then(parse_tcp_mem_max),
        wireguard_kmod_present: wireguard_sysfs_present
            || proc_modules.is_some_and(|m| parse_proc_modules_has(m, "wireguard")),
        is_constrained,
    }
}

/// Core `Once`-guarded TUN bring-up logic, parameterized for deterministic unit
/// testing:
/// - Returns `true` immediately if `/dev/net/tun` already exists (never calls
///   `load_tun_module`).
/// - Returns `false` without calling `load_tun_module` when unprivileged.
/// - Otherwise invokes `load_tun_module` at most once across the lifetime of
///   `once`, then re-checks `tun_exists()`.
pub(crate) fn try_ensure_tun_device_with<FExists, FLoad>(
    once: &Once,
    has_privilege: bool,
    mut tun_exists: FExists,
    mut load_tun_module: FLoad,
) -> bool
where
    FExists: FnMut() -> bool,
    FLoad: FnMut(),
{
    if tun_exists() {
        return true;
    }
    if !has_privilege {
        return false;
    }
    once.call_once(|| {
        load_tun_module();
    });
    tun_exists()
}

/// On Linux, when this process holds `CAP_NET_ADMIN` / root (`euid == 0`) and
/// `/dev/net/tun` is missing, attempt ONE bounded `modprobe -q tun` (guarded by
/// a process-wide [`Once`]) and re-check `/dev/net/tun`.
///
/// On non-Linux targets this is a compile-time no-op returning `false`.
pub fn try_ensure_tun_device() -> bool {
    #[cfg(target_os = "linux")]
    {
        static TUN_MODPROBE_ONCE: Once = Once::new();
        let privileged = linux::process_has_net_admin_or_root();
        try_ensure_tun_device_with(
            &TUN_MODPROBE_ONCE,
            privileged,
            || std::path::Path::new("/dev/net/tun").exists(),
            || {
                let loaded =
                    linux::run_modprobe_bounded("tun", std::time::Duration::from_millis(800));
                tracing::debug!(
                    module = "tun",
                    loaded,
                    tun_present = std::path::Path::new("/dev/net/tun").exists(),
                    "linux_accel: best-effort modprobe tun finished"
                );
            },
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Detect Linux kernel network capabilities without mutating host state.
/// On non-Linux targets returns [`KernelCapabilities::default()`].
pub fn detect_capabilities() -> KernelCapabilities {
    #[cfg(target_os = "linux")]
    {
        linux::detect_capabilities_live()
    }
    #[cfg(not(target_os = "linux"))]
    {
        KernelCapabilities::default()
    }
}

/// Run once at `meshharbord` startup on Linux:
/// - detects [`KernelCapabilities`],
/// - on non-constrained, privileged hosts best-effort loads `tcp_bbr` and
///   `sch_fq` via bounded `modprobe -q` (each behind a [`Once`] guard, total
///   worst-case <2 s, non-fatal),
/// - logs a single concise structured `INFO linux_accel: ...` capability line.
///
/// Never modifies global WAN qdisc or global `net.ipv4.tcp_congestion_control`.
/// On non-Linux targets this is a no-op returning [`KernelCapabilities::default()`].
pub fn detect_and_apply_startup() -> KernelCapabilities {
    #[cfg(target_os = "linux")]
    {
        static STARTUP_CAPS: OnceLock<KernelCapabilities> = OnceLock::new();
        STARTUP_CAPS
            .get_or_init(linux::detect_and_apply_startup_once)
            .clone()
    }
    #[cfg(not(target_os = "linux"))]
    {
        KernelCapabilities::default()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::Once;
    use std::time::{Duration, Instant};

    use super::{
        KernelCapabilities, parse_available_cc_has_bbr, parse_capabilities_from_inputs,
        parse_meminfo_is_constrained, parse_proc_modules_has,
    };

    const MODPROBE_TIMEOUT: Duration = Duration::from_millis(800);

    pub(super) fn process_has_net_admin_or_root() -> bool {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let is_root = || unsafe { libc::geteuid() == 0 };
        if is_root() {
            return true;
        }
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| crate::overlay_supervision::cap_eff_has_net_admin(&s))
            .unwrap_or(false)
    }

    fn process_has_cap_net_admin() -> bool {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let is_root = || unsafe { libc::geteuid() == 0 };
        match std::fs::read_to_string("/proc/self/status") {
            Ok(status) => {
                crate::overlay_supervision::cap_eff_has_net_admin(&status).unwrap_or_else(is_root)
            }
            Err(_) => is_root(),
        }
    }

    fn is_constrained_linux_host() -> bool {
        if let Some(v) = tunnel_core::env::node_env("OVERLAY_NETSTACK_LOW_MEM") {
            let t = v.trim();
            if t.eq_ignore_ascii_case("1")
                || t.eq_ignore_ascii_case("true")
                || t.eq_ignore_ascii_case("yes")
                || t.eq_ignore_ascii_case("on")
            {
                return true;
            }
            if t.eq_ignore_ascii_case("0")
                || t.eq_ignore_ascii_case("false")
                || t.eq_ignore_ascii_case("no")
                || t.eq_ignore_ascii_case("off")
            {
                return false;
            }
        }
        if cfg!(target_env = "musl") {
            return true;
        }
        std::fs::read_to_string("/proc/meminfo")
            .ok()
            .is_some_and(|m| parse_meminfo_is_constrained(&m))
    }

    pub(super) fn detect_capabilities_live() -> KernelCapabilities {
        let read = |path: &str| std::fs::read_to_string(path).ok();
        let available_cc = read("/proc/sys/net/ipv4/tcp_available_congestion_control");
        let current_cc = read("/proc/sys/net/ipv4/tcp_congestion_control");
        let default_qdisc = read("/proc/sys/net/core/default_qdisc");
        let rmem_max = read("/proc/sys/net/core/rmem_max");
        let wmem_max = read("/proc/sys/net/core/wmem_max");
        let tcp_rmem = read("/proc/sys/net/ipv4/tcp_rmem");
        let tcp_wmem = read("/proc/sys/net/ipv4/tcp_wmem");
        let proc_modules = read("/proc/modules");
        parse_capabilities_from_inputs(
            Path::new("/dev/net/tun").exists(),
            process_has_cap_net_admin(),
            available_cc.as_deref(),
            current_cc.as_deref(),
            default_qdisc.as_deref(),
            rmem_max.as_deref(),
            wmem_max.as_deref(),
            tcp_rmem.as_deref(),
            tcp_wmem.as_deref(),
            Path::new("/sys/module/wireguard").exists(),
            proc_modules.as_deref(),
            is_constrained_linux_host(),
        )
    }

    fn sch_fq_present(default_qdisc: Option<&str>) -> bool {
        if default_qdisc == Some("fq") || Path::new("/sys/module/sch_fq").exists() {
            return true;
        }
        std::fs::read_to_string("/proc/modules")
            .ok()
            .is_some_and(|m| parse_proc_modules_has(&m, "sch_fq"))
    }

    pub(super) fn run_modprobe_bounded(module: &str, timeout: Duration) -> bool {
        let mut spawned = None;
        for bin in ["modprobe", "/sbin/modprobe", "/usr/sbin/modprobe"] {
            match Command::new(bin)
                .args(["-q", module])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => {
                    spawned = Some(child);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return false,
            }
        }
        let Some(mut child) = spawned else {
            return false;
        };
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        }
    }

    pub(super) fn detect_and_apply_startup_once() -> KernelCapabilities {
        let mut caps = detect_capabilities_live();
        if !caps.is_constrained && caps.has_cap_net_admin {
            static BBR_ONCE: Once = Once::new();
            static FQ_ONCE: Once = Once::new();

            if !caps.bbr_available {
                let mut tried_bbr = false;
                BBR_ONCE.call_once(|| {
                    tried_bbr = run_modprobe_bounded("tcp_bbr", MODPROBE_TIMEOUT);
                });
                if tried_bbr
                    && let Ok(avail) =
                        std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
                {
                    caps.bbr_available = parse_available_cc_has_bbr(&avail);
                }
            }

            if !sch_fq_present(caps.default_qdisc.as_deref()) {
                FQ_ONCE.call_once(|| {
                    let _ = run_modprobe_bounded("sch_fq", MODPROBE_TIMEOUT);
                });
            }
        }

        tracing::info!(
            tun = caps.tun_device_present,
            cap_net_admin = caps.has_cap_net_admin,
            bbr = caps.bbr_available,
            cc = caps.tcp_congestion_control.as_deref().unwrap_or("unknown"),
            qdisc = caps.default_qdisc.as_deref().unwrap_or("unknown"),
            rmem_max = caps.rmem_max.unwrap_or(0),
            wmem_max = caps.wmem_max.unwrap_or(0),
            tcp_rmem_max = caps.tcp_rmem_max.unwrap_or(0),
            tcp_wmem_max = caps.tcp_wmem_max.unwrap_or(0),
            wireguard_kmod = caps.wireguard_kmod_present,
            constrained = caps.is_constrained,
            "linux_accel: kernel network capabilities"
        );
        caps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn parses_kernel_capabilities_cleanly() {
        let caps = parse_capabilities_from_inputs(
            true,
            true,
            Some("reno cubic bbr\n"),
            Some("cubic\n"),
            Some("fq_codel\n"),
            Some("134217728\n"),
            Some("16777216\n"),
            Some("4096\t131072\t134217728\n"),
            Some("4096 262144 33554432\n"),
            false,
            Some("tun 65536 2 - Live 0x0\nwireguard 114688 0 - Live 0x0\n"),
            false,
        );
        assert!(caps.tun_device_present);
        assert!(caps.has_cap_net_admin);
        assert!(caps.bbr_available);
        assert_eq!(caps.tcp_congestion_control.as_deref(), Some("cubic"));
        assert_eq!(caps.default_qdisc.as_deref(), Some("fq_codel"));
        assert_eq!(caps.rmem_max, Some(134_217_728));
        assert_eq!(caps.wmem_max, Some(16_777_216));
        assert_eq!(caps.tcp_rmem_max, Some(134_217_728));
        assert_eq!(caps.tcp_wmem_max, Some(33_554_432));
        assert!(caps.wireguard_kmod_present);
        assert!(!caps.is_constrained);

        // Missing or malformed procfs texts degrade cleanly to None/false.
        let empty = parse_capabilities_from_inputs(
            false,
            false,
            Some("reno cubic\n"),
            Some("   \n"),
            None,
            Some("not-a-number"),
            None,
            Some("4096 131072"),
            None,
            false,
            Some("bbr_other 16384 0 - Live 0x0\n"),
            true,
        );
        assert!(!empty.tun_device_present);
        assert!(!empty.has_cap_net_admin);
        assert!(!empty.bbr_available);
        assert_eq!(empty.tcp_congestion_control, None);
        assert_eq!(empty.default_qdisc, None);
        assert_eq!(empty.rmem_max, None);
        assert_eq!(empty.tcp_rmem_max, None);
        assert!(!empty.wireguard_kmod_present);
        assert!(empty.is_constrained);
    }

    #[test]
    fn meminfo_constrained_threshold_matches_512_mib() {
        assert!(parse_meminfo_is_constrained("MemTotal:       262144 kB\n"));
        assert!(parse_meminfo_is_constrained("MemTotal:       524288 kB\n"));
        assert!(!parse_meminfo_is_constrained("MemTotal:       524289 kB\n"));
        assert!(!parse_meminfo_is_constrained(
            "MemTotal:     16384000 kB\n"
        ));
        assert!(!parse_meminfo_is_constrained("MemTotal:            0 kB\n"));
        assert!(!parse_meminfo_is_constrained(""));
    }

    #[test]
    fn non_decreasing_helpers_never_lower_admin_limits() {
        // Raises small defaults to target floor.
        assert_eq!(non_decreasing_u64(Some(212_992), 16_777_216), 16_777_216);
        assert_eq!(non_decreasing_u64(None, 16_777_216), 16_777_216);
        // Preserves already-higher admin limit (e.g. houston-host 128 MiB).
        assert_eq!(
            non_decreasing_u64(Some(134_217_728), 16_777_216),
            134_217_728
        );
        assert_eq!(
            non_decreasing_tcp_mem(Some(6_291_456), 33_554_432),
            (4096, 262_144, 33_554_432)
        );
        assert_eq!(
            non_decreasing_tcp_mem(Some(134_217_728), 33_554_432),
            (4096, 262_144, 134_217_728)
        );
    }

    #[test]
    fn ensure_tun_device_once_guard_runs_modprobe_at_most_once() {
        // 1. Missing /dev/net/tun on privileged host (e.g. WSL2 without /lib/modules):
        // loader is invoked ONCE even across repeated probes.
        let once_fail = Once::new();
        let calls = AtomicUsize::new(0);
        for _ in 0..5 {
            assert!(!try_ensure_tun_device_with(
                &once_fail,
                true,
                || false,
                || {
                    calls.fetch_add(1, Ordering::Relaxed);
                }
            ));
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // 2. When /dev/net/tun already exists, loader is never called.
        let once_present = Once::new();
        let calls_present = AtomicUsize::new(0);
        assert!(try_ensure_tun_device_with(
            &once_present,
            true,
            || true,
            || {
                calls_present.fetch_add(1, Ordering::Relaxed);
            }
        ));
        assert_eq!(calls_present.load(Ordering::Relaxed), 0);

        // 3. When unprivileged, loader is never called.
        let once_unpriv = Once::new();
        let calls_unpriv = AtomicUsize::new(0);
        assert!(!try_ensure_tun_device_with(
            &once_unpriv,
            false,
            || false,
            || {
                calls_unpriv.fetch_add(1, Ordering::Relaxed);
            }
        ));
        assert_eq!(calls_unpriv.load(Ordering::Relaxed), 0);

        // 4. When loader creates /dev/net/tun, re-check immediately returns true.
        let once_ok = Once::new();
        let dev_created = AtomicBool::new(false);
        let calls_ok = AtomicUsize::new(0);
        assert!(try_ensure_tun_device_with(
            &once_ok,
            true,
            || dev_created.load(Ordering::Relaxed),
            || {
                calls_ok.fetch_add(1, Ordering::Relaxed);
                dev_created.store(true, Ordering::Relaxed);
            }
        ));
        assert_eq!(calls_ok.load(Ordering::Relaxed), 1);
    }
}
