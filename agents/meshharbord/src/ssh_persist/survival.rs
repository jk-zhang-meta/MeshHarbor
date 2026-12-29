// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Truthful 5-axis [`PersistenceCapabilities`] probing across Linux, macOS, and Windows.
//!
//! Guarantees:
//! - `survives_host_crash` and `survives_reboot` are ALWAYS [`SurvivalAxis::No`].
//! - Linux verifies actual cgroup/scope placement + IPC readiness after `systemd-run --scope`
//!   before reporting `Verified`, checks `KillMode=process`, and distinguishes system vs user linger.
//! - macOS preserves `AbandonProcessGroup` verification and LaunchDaemon vs LaunchAgent logout axis.
//! - Windows verifies escape specifically from the daemon's parent job handle (NOT naive
//!   `!IsProcessInJob`), distinguishes Session 0 SYSTEM vs interactive desktop token, and
//!   honestly marks `survives_package_upgrade = Degraded` on staging fallback.

use meshharbor_node_core::session::{PersistenceCapabilities, SurvivalAxis};

/// Measured Linux survival inputs (pure data for deterministic cross-platform testing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSurvivalInputs {
    pub in_container: bool,
    pub systemd_present: bool,
    pub planned_scope_unit: Option<String>,
    pub host_cgroup_text: Option<String>,
    pub daemon_cgroup_text: Option<String>,
    pub ipc_ready: bool,
    pub systemd_kill_mode_process: Option<bool>,
    pub is_root_daemon: bool,
    pub user_linger_enabled: Option<bool>,
}

/// Evaluate truthful 5-axis [`PersistenceCapabilities`] on Linux.
pub fn assess_linux_survival(inputs: &LinuxSurvivalInputs) -> PersistenceCapabilities {
    if inputs.in_container {
        return PersistenceCapabilities::new(
            SurvivalAxis::degraded("container"),
            SurvivalAxis::degraded("container"),
            SurvivalAxis::degraded("container"),
        );
    }

    let (daemon_restart, package_upgrade) = if !inputs.ipc_ready {
        (
            SurvivalAxis::degraded("host_ipc_unverified"),
            SurvivalAxis::degraded("host_ipc_unverified"),
        )
    } else if inputs.systemd_present {
        match (&inputs.planned_scope_unit, &inputs.host_cgroup_text) {
            (Some(unit), Some(host_cg)) => {
                let in_target_scope = host_cg.contains(unit.as_str());
                let distinct_from_daemon = inputs
                    .daemon_cgroup_text
                    .as_deref()
                    .map(|dcg| dcg.trim() != host_cg.trim())
                    .unwrap_or(true);
                if in_target_scope && distinct_from_daemon {
                    let upgrade_axis = if inputs.systemd_kill_mode_process == Some(false) {
                        SurvivalAxis::degraded("systemd_kill_mode_not_process")
                    } else {
                        SurvivalAxis::Verified
                    };
                    (SurvivalAxis::Verified, upgrade_axis)
                } else {
                    (
                        SurvivalAxis::degraded("cgroup_escape_unverified"),
                        SurvivalAxis::degraded("cgroup_escape_unverified"),
                    )
                }
            }
            (Some(_), None) => (
                SurvivalAxis::degraded("cgroup_read_failed"),
                SurvivalAxis::degraded("cgroup_read_failed"),
            ),
            (None, _) => (
                SurvivalAxis::degraded("systemd_same_cgroup"),
                SurvivalAxis::degraded("systemd_same_cgroup"),
            ),
        }
    } else {
        // Non-systemd Linux using setsid outside daemon process group.
        (SurvivalAxis::Verified, SurvivalAxis::Verified)
    };

    let user_logout = if inputs.is_root_daemon {
        SurvivalAxis::Verified
    } else {
        match inputs.user_linger_enabled {
            Some(true) => SurvivalAxis::Verified,
            Some(false) => SurvivalAxis::degraded("systemd_user_linger_disabled"),
            None => SurvivalAxis::unknown("user_linger_unverified"),
        }
    };

    PersistenceCapabilities::new(daemon_restart, package_upgrade, user_logout)
}

/// Measured macOS survival inputs (pure data for cross-platform testing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsSurvivalInputs {
    pub abandon_process_group: Option<bool>,
    /// True only when the queried launchd job explicitly reports `pid = <daemon_pid>`
    /// (and `ppid == 1`), proving that launchd job actually supervises THIS daemon (`Board A P2-B`).
    pub supervisor_pid_verified: bool,
    pub ipc_ready: bool,
    pub is_root_launch_daemon: bool,
}

/// Evaluate truthful 5-axis [`PersistenceCapabilities`] on macOS.
pub fn assess_macos_survival(inputs: &MacOsSurvivalInputs) -> PersistenceCapabilities {
    let (daemon_restart, package_upgrade) = if !inputs.ipc_ready {
        (
            SurvivalAxis::degraded("host_ipc_unverified"),
            SurvivalAxis::degraded("host_ipc_unverified"),
        )
    } else if !inputs.supervisor_pid_verified {
        (
            SurvivalAxis::unknown("launchd_supervisor_pid_unmatched"),
            SurvivalAxis::unknown("launchd_supervisor_pid_unmatched"),
        )
    } else {
        match inputs.abandon_process_group {
            Some(true) => (SurvivalAxis::Verified, SurvivalAxis::Verified),
            Some(false) => (
                SurvivalAxis::degraded("launchd_abandon_process_group_missing"),
                SurvivalAxis::degraded("launchd_abandon_process_group_missing"),
            ),
            None => (
                SurvivalAxis::unknown("launchd_effective_job_unverified"),
                SurvivalAxis::unknown("launchd_effective_job_unverified"),
            ),
        }
    };

    let user_logout = if inputs.is_root_launch_daemon {
        SurvivalAxis::Verified
    } else {
        SurvivalAxis::degraded("macos_launch_agent_session_bound")
    };

    PersistenceCapabilities::new(daemon_restart, package_upgrade, user_logout)
}

/// Result of checking whether a spawned Windows `ssh-pty-host` escaped the daemon's parent job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsParentJobEscape {
    /// Daemon itself is not inside any Job Object, so no daemon job can terminate the child.
    DaemonNotInJob,
    /// Verified specifically that the child is NOT a member of the daemon's parent job handle.
    EscapedParentJob,
    /// Child remained inside the daemon's parent job (e.g., breakaway disallowed or unescaped).
    TrappedInParentJob,
    /// Could not positively verify job membership.
    Unverified,
}

/// Measured Windows survival inputs (pure data for cross-platform testing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSurvivalInputs {
    pub parent_job_escape: WindowsParentJobEscape,
    pub breakaway_flag_succeeded: bool,
    pub staging_fallback_used: bool,
    pub ipc_ready: bool,
    pub is_local_system: bool,
    pub win_session_id: Option<u32>,
}

/// Evaluate truthful 5-axis [`PersistenceCapabilities`] on Windows.
pub fn assess_windows_survival(inputs: &WindowsSurvivalInputs) -> PersistenceCapabilities {
    let daemon_restart = if !inputs.ipc_ready {
        SurvivalAxis::degraded("host_ipc_unverified")
    } else {
        match inputs.parent_job_escape {
            WindowsParentJobEscape::DaemonNotInJob | WindowsParentJobEscape::EscapedParentJob => {
                if inputs.breakaway_flag_succeeded
                    || inputs.parent_job_escape == WindowsParentJobEscape::DaemonNotInJob
                {
                    SurvivalAxis::Verified
                } else {
                    SurvivalAxis::degraded("windows_job_breakaway_failed")
                }
            }
            WindowsParentJobEscape::TrappedInParentJob => {
                SurvivalAxis::degraded("windows_child_trapped_in_daemon_job")
            }
            WindowsParentJobEscape::Unverified => {
                if inputs.breakaway_flag_succeeded {
                    SurvivalAxis::unknown("windows_parent_job_escape_unverified")
                } else {
                    SurvivalAxis::degraded("windows_job_breakaway_failed")
                }
            }
        }
    };

    // Package upgrade requires BOTH daemon-restart survival AND binary staged outside MSI install dir!
    let package_upgrade = if inputs.staging_fallback_used {
        SurvivalAxis::degraded("windows_host_binary_staging_fallback")
    } else {
        daemon_restart.clone()
    };

    // Distinguish Session 0 SYSTEM service vs interactive desktop user token!
    let user_logout = match (inputs.is_local_system, inputs.win_session_id) {
        (true, Some(0)) => SurvivalAxis::Verified,
        (true, Some(_)) => SurvivalAxis::degraded("windows_system_in_interactive_session"),
        (false, _) => SurvivalAxis::degraded("windows_interactive_desktop_token"),
        (true, None) => SurvivalAxis::unknown("windows_session_id_unavailable"),
    };

    PersistenceCapabilities::new(daemon_restart, package_upgrade, user_logout)
}

/// Probe whether `child_pid` escaped the daemon's own parent Job Object on Windows.
///
/// Deliberately checks against the **daemon's own job** (via `IsProcessInJob` with an
/// explicit parent job handle or `QueryInformationJobObject(NULL, JobObjectBasicProcessIdList)`
/// for the calling daemon's current job), NEVER naive `!IsProcessInJob(child, NULL)`!
#[cfg(windows)]
pub fn probe_windows_parent_job_escape(
    child_pid: u32,
    breakaway_flag_succeeded: bool,
) -> WindowsParentJobEscape {
    use windows_sys::Win32::System::JobObjects::{
        IsProcessInJob, JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicProcessIdList,
        QueryInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut daemon_in_job: i32 = 0;
    // SAFETY: `GetCurrentProcess()` pseudo-handle is always valid; `daemon_in_job` is valid out param.
    let ok = unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut daemon_in_job) };
    if ok == 0 {
        return WindowsParentJobEscape::Unverified;
    }
    if daemon_in_job == 0 {
        return WindowsParentJobEscape::DaemonNotInJob;
    }
    if !breakaway_flag_succeeded {
        return WindowsParentJobEscape::TrappedInParentJob;
    }

    // Daemon IS in a Job Object: query the daemon's OWN job PID list (`hJob = NULL`
    // queries the calling process's associated job per Win32 documentation).
    let mut cap_pids = 64usize;
    for _ in 0..4 {
        let header_size = std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
        let extra = cap_pids.saturating_mul(std::mem::size_of::<usize>());
        let buf_len = header_size.saturating_add(extra);
        let mut buf = vec![0u8; buf_len];
        let mut returned: u32 = 0;
        // SAFETY: `buf` is aligned/sized to hold `JOBOBJECT_BASIC_PROCESS_ID_LIST` + trailing PIDs.
        let qok = unsafe {
            QueryInformationJobObject(
                std::ptr::null_mut(),
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut returned,
            )
        };
        if qok != 0 && (returned as usize) >= header_size {
            // SAFETY: buffer populated by `QueryInformationJobObject(JobObjectBasicProcessIdList)`.
            let list = unsafe { &*(buf.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST) };
            let count = (list.NumberOfProcessIdsInList as usize).min(cap_pids);
            let pids_ptr = std::ptr::addr_of!(list.ProcessIdList) as *const usize;
            // SAFETY: `count` PIDs fit within `buf`.
            let pids = unsafe { std::slice::from_raw_parts(pids_ptr, count) };
            let still_in_daemon_job = pids.iter().any(|&p| p == child_pid as usize);
            if still_in_daemon_job {
                return WindowsParentJobEscape::TrappedInParentJob;
            }
            if list.NumberOfAssignedProcesses <= list.NumberOfProcessIdsInList {
                return WindowsParentJobEscape::EscapedParentJob;
            }
        }
        cap_pids = cap_pids.saturating_mul(4);
    }
    WindowsParentJobEscape::Unverified
}

/// Probe Windows Session 0 SYSTEM vs interactive desktop token identity.
#[cfg(windows)]
pub fn probe_windows_token_session() -> (bool, Option<u32>) {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    let is_system = crate::win_identity::process_is_local_system();
    let mut session_id: u32 = 0;
    // SAFETY: `GetCurrentProcessId` is infallible; `session_id` is valid out pointer.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
    (is_system, (ok != 0).then_some(session_id))
}

/// Live OS-level Linux survival probe for a spawned or running `ssh-pty-host`.
#[cfg(target_os = "linux")]
pub fn probe_linux_live_survival(
    planned_scope_unit: Option<String>,
    host_pid: Option<u32>,
    ipc_ready: bool,
) -> PersistenceCapabilities {
    use std::path::Path;

    let in_container = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
    let systemd_present = Path::new("/run/systemd/system").exists();
    let daemon_cgroup_text = std::fs::read_to_string("/proc/self/cgroup").ok();
    let host_cgroup_text = host_pid
        .and_then(|pid| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok());

    let units = [
        "/usr/lib/systemd/system/meshharbord.service",
        "/etc/systemd/system/meshharbord.service",
        "/usr/lib/systemd/user/meshharbor.service",
    ];
    let mut systemd_kill_mode_process = None;
    for u in units {
        if let Ok(content) = std::fs::read_to_string(u) {
            systemd_kill_mode_process = Some(content.contains("KillMode=process"));
            if systemd_kill_mode_process == Some(true) {
                break;
            }
        }
    }

    let is_root_daemon = unsafe { libc::geteuid() } == 0;
    let user_linger_enabled = if is_root_daemon {
        Some(true)
    } else {
        std::env::var("USER")
            .ok()
            .filter(|u| !u.is_empty() && !u.contains('/'))
            .map(|user| Path::new("/var/lib/systemd/linger").join(user).exists())
    };

    assess_linux_survival(&LinuxSurvivalInputs {
        in_container,
        systemd_present,
        planned_scope_unit,
        host_cgroup_text,
        daemon_cgroup_text,
        ipc_ready,
        systemd_kill_mode_process,
        is_root_daemon,
        user_linger_enabled,
    })
}

/// Parse a boolean `<key>...</key><true/>|<false/>` entry from an Apple XML plist,
/// ignoring XML comments and rejecting `<false/>` honestly (`P2 #7`).
pub fn parse_macos_plist_bool(plist_xml: &str, key: &str) -> Option<bool> {
    // Strip XML comments (`<!-- ... -->`) first so commented keys never match.
    let mut cleaned = String::with_capacity(plist_xml.len());
    let mut rest = plist_xml;
    while let Some(start) = rest.find("<!--") {
        cleaned.push_str(&rest[..start]);
        if let Some(end) = rest[start + 4..].find("-->") {
            rest = &rest[start + 4 + end + 3..];
        } else {
            rest = "";
            break;
        }
    }
    cleaned.push_str(rest);

    let key_tag = format!("<key>{key}</key>");
    let mut search = cleaned.as_str();
    while let Some(pos) = search.find(&key_tag) {
        let after = search[pos + key_tag.len()..].trim_start();
        if let Some(tail) = after.strip_prefix("<true") {
            let t = tail.trim_start();
            if t.starts_with("/>") {
                return Some(true);
            }
        }
        if let Some(tail) = after.strip_prefix("<false") {
            let t = tail.trim_start();
            if t.starts_with("/>") {
                return Some(false);
            }
        }
        search = &search[pos + key_tag.len()..];
    }
    None
}

/// Parse the effective `AbandonProcessGroup` setting from live `launchctl print` output
/// for the loaded macOS launchd job (`Board A P2-B`).
///
/// Returns `None` (leading to `SurvivalAxis::Unknown`) when `launchctl print` does not
/// confirm a loaded job or does not report an effective `abandon process group` property,
/// ensuring edited or unloaded plists on disk never fabricate a `Verified` claim.
pub fn parse_macos_launchctl_abandon_process_group(output: &str) -> Option<bool> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("could not find service") || lower.contains("bad request") {
        return None;
    }
    for line in trimmed.lines() {
        let l = line.trim().to_ascii_lowercase();
        if let Some(rest) = l.strip_prefix("abandon process group") {
            let rhs = rest.trim().strip_prefix('=')?.trim();
            if rhs == "1" || rhs == "true" || rhs == "yes" {
                return Some(true);
            }
            if rhs == "0" || rhs == "false" || rhs == "no" {
                return Some(false);
            }
        }
        if l.starts_with("properties") && l.contains("abandon process group") {
            return Some(true);
        }
    }
    None
}

/// Extract the top-level `pid = <u32>` reported by `launchctl print` for a loaded job.
pub fn parse_macos_launchctl_pid(output: &str) -> Option<u32> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("could not find service") || lower.contains("bad request") {
        return None;
    }
    for line in trimmed.lines() {
        let l = line.trim().to_ascii_lowercase();
        if let Some(rest) = l.strip_prefix("pid") {
            let Some(rhs) = rest.trim().strip_prefix('=') else {
                continue;
            };
            if let Ok(pid) = rhs.trim().parse::<u32>() {
                return Some(pid);
            }
        }
    }
    None
}

/// Verify both that the queried `launchctl print` job actually supervises `expected_pid`
/// (with `parent_pid == Some(1)` when provided) AND extract its effective `AbandonProcessGroup`
/// setting (`Board A P2-B`).
///
/// Returns `(supervisor_pid_verified, abandon_process_group)`: if `parent_pid` is not `1`
/// (launchd) or `launchctl print` does not report `pid = expected_pid`, returns `(false, None)`
/// so callers report `SurvivalAxis::unknown("launchd_supervisor_pid_unmatched")`.
pub fn parse_macos_launchctl_supervised_abandon_process_group(
    output: &str,
    expected_pid: u32,
    parent_pid: Option<u32>,
) -> (bool, Option<bool>) {
    if parent_pid.is_some_and(|ppid| ppid != 1) {
        return (false, None);
    }
    let Some(reported_pid) = parse_macos_launchctl_pid(output) else {
        return (false, None);
    };
    if reported_pid != expected_pid {
        return (false, None);
    }
    (true, parse_macos_launchctl_abandon_process_group(output))
}

/// Live OS-level macOS survival probe querying the effective loaded `launchd` job
/// (`launchctl print`) and verifying `ppid == 1` + exact `pid = <daemon_pid>` match
/// before claiming `AbandonProcessGroup = true` (`Board A P2-B`).
#[cfg(target_os = "macos")]
pub fn probe_macos_live_survival(ipc_ready: bool) -> PersistenceCapabilities {
    let uid = unsafe { libc::geteuid() };
    let ppid = unsafe { libc::getppid() } as u32;
    let self_pid = std::process::id();
    let is_root_launch_daemon = uid == 0;
    let domain_target = if is_root_launch_daemon {
        "system/fans.itachi.meshharbor.daemon".to_string()
    } else {
        format!("gui/{uid}/fans.itachi.meshharbor.agent")
    };
    let (supervisor_pid_verified, abandon) = std::process::Command::new("/bin/launchctl")
        .args(["print", &domain_target])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            parse_macos_launchctl_supervised_abandon_process_group(&stdout, self_pid, Some(ppid))
        })
        .unwrap_or((false, None));
    assess_macos_survival(&MacOsSurvivalInputs {
        abandon_process_group: abandon,
        supervisor_pid_verified,
        ipc_ready,
        is_root_launch_daemon,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_survival_verifies_scope_cgroup_and_ipc_readiness() {
        let verified = assess_linux_survival(&LinuxSurvivalInputs {
            in_container: false,
            systemd_present: true,
            planned_scope_unit: Some("meshharbor-ssh-abcd1234.scope".into()),
            host_cgroup_text: Some("0::/system.slice/meshharbor-ssh-abcd1234.scope\n".into()),
            daemon_cgroup_text: Some("0::/system.slice/meshharbord.service\n".into()),
            ipc_ready: true,
            systemd_kill_mode_process: Some(true),
            is_root_daemon: true,
            user_linger_enabled: Some(true),
        });
        assert_eq!(verified.survives_daemon_restart, SurvivalAxis::Verified);
        assert_eq!(verified.survives_package_upgrade, SurvivalAxis::Verified);
        assert_eq!(verified.survives_user_logout, SurvivalAxis::Verified);
        assert_eq!(verified.survives_host_crash, SurvivalAxis::No);
        assert_eq!(verified.survives_reboot, SurvivalAxis::No);

        // Same cgroup as daemon -> degraded even if systemd-run returned 0.
        let unescaped = assess_linux_survival(&LinuxSurvivalInputs {
            in_container: false,
            systemd_present: true,
            planned_scope_unit: Some("meshharbor-ssh-abcd1234.scope".into()),
            host_cgroup_text: Some("0::/system.slice/meshharbord.service\n".into()),
            daemon_cgroup_text: Some("0::/system.slice/meshharbord.service\n".into()),
            ipc_ready: true,
            systemd_kill_mode_process: Some(true),
            is_root_daemon: false,
            user_linger_enabled: Some(false),
        });
        assert!(matches!(
            unescaped.survives_daemon_restart,
            SurvivalAxis::Degraded { .. }
        ));
        assert!(matches!(
            unescaped.survives_user_logout,
            SurvivalAxis::Degraded { .. }
        ));
        assert_eq!(unescaped.survives_host_crash, SurvivalAxis::No);
        assert_eq!(unescaped.survives_reboot, SurvivalAxis::No);
    }

    #[test]
    fn macos_survival_respects_abandon_process_group_and_root_vs_agent() {
        let root_ok = assess_macos_survival(&MacOsSurvivalInputs {
            abandon_process_group: Some(true),
            supervisor_pid_verified: true,
            ipc_ready: true,
            is_root_launch_daemon: true,
        });
        assert_eq!(root_ok.survives_daemon_restart, SurvivalAxis::Verified);
        assert_eq!(root_ok.survives_package_upgrade, SurvivalAxis::Verified);
        assert_eq!(root_ok.survives_user_logout, SurvivalAxis::Verified);
        assert_eq!(root_ok.survives_host_crash, SurvivalAxis::No);
        assert_eq!(root_ok.survives_reboot, SurvivalAxis::No);

        let user_agent = assess_macos_survival(&MacOsSurvivalInputs {
            abandon_process_group: Some(true),
            supervisor_pid_verified: true,
            ipc_ready: true,
            is_root_launch_daemon: false,
        });
        assert_eq!(user_agent.survives_daemon_restart, SurvivalAxis::Verified);
        assert!(matches!(
            user_agent.survives_user_logout,
            SurvivalAxis::Degraded { .. }
        ));

        // Unmatched launchd supervisor PID must report Unknown even if job claims AbandonProcessGroup!
        let unmatched = assess_macos_survival(&MacOsSurvivalInputs {
            abandon_process_group: Some(true),
            supervisor_pid_verified: false,
            ipc_ready: true,
            is_root_launch_daemon: true,
        });
        assert_eq!(
            unmatched.survives_daemon_restart,
            SurvivalAxis::unknown("launchd_supervisor_pid_unmatched")
        );
        assert_eq!(
            unmatched.survives_package_upgrade,
            SurvivalAxis::unknown("launchd_supervisor_pid_unmatched")
        );
    }

    #[test]
    fn windows_survival_checks_parent_job_escape_session0_system_and_staging_fallback() {
        // Session 0 SYSTEM + verified parent job escape + staged binary -> all 3 live axes Verified!
        let ideal = assess_windows_survival(&WindowsSurvivalInputs {
            parent_job_escape: WindowsParentJobEscape::EscapedParentJob,
            breakaway_flag_succeeded: true,
            staging_fallback_used: false,
            ipc_ready: true,
            is_local_system: true,
            win_session_id: Some(0),
        });
        assert_eq!(ideal.survives_daemon_restart, SurvivalAxis::Verified);
        assert_eq!(ideal.survives_package_upgrade, SurvivalAxis::Verified);
        assert_eq!(ideal.survives_user_logout, SurvivalAxis::Verified);
        assert_eq!(ideal.survives_host_crash, SurvivalAxis::No);
        assert_eq!(ideal.survives_reboot, SurvivalAxis::No);

        // Staging fallback honestly marks `survives_package_upgrade = Degraded` even if restart survival works!
        let fallback = assess_windows_survival(&WindowsSurvivalInputs {
            parent_job_escape: WindowsParentJobEscape::EscapedParentJob,
            breakaway_flag_succeeded: true,
            staging_fallback_used: true,
            ipc_ready: true,
            is_local_system: false,
            win_session_id: Some(1),
        });
        assert_eq!(fallback.survives_daemon_restart, SurvivalAxis::Verified);
        assert_eq!(
            fallback.survives_package_upgrade,
            SurvivalAxis::degraded("windows_host_binary_staging_fallback")
        );
        assert_eq!(
            fallback.survives_user_logout,
            SurvivalAxis::degraded("windows_interactive_desktop_token")
        );

        // Trapped in parent job honestly marks daemon_restart & package_upgrade Degraded.
        let trapped = assess_windows_survival(&WindowsSurvivalInputs {
            parent_job_escape: WindowsParentJobEscape::TrappedInParentJob,
            breakaway_flag_succeeded: false,
            staging_fallback_used: false,
            ipc_ready: true,
            is_local_system: true,
            win_session_id: Some(0),
        });
        assert!(matches!(
            trapped.survives_daemon_restart,
            SurvivalAxis::Degraded { .. }
        ));
        assert!(matches!(
            trapped.survives_package_upgrade,
            SurvivalAxis::Degraded { .. }
        ));
    }

    #[test]
    fn macos_plist_bool_parser_distinguishes_true_false_and_comments() {
        let plist_true = r#"
            <plist version="1.0"><dict>
                <key>Label</key><string>fans.itachi.meshharbor.daemon</string>
                <key>AbandonProcessGroup</key>
                <true/>
            </dict></plist>
        "#;
        assert_eq!(parse_macos_plist_bool(plist_true, "AbandonProcessGroup"), Some(true));

        let plist_false = r#"
            <plist version="1.0"><dict>
                <key>AbandonProcessGroup</key>
                <false />
            </dict></plist>
        "#;
        assert_eq!(parse_macos_plist_bool(plist_false, "AbandonProcessGroup"), Some(false));

        let plist_commented = r#"
            <plist version="1.0"><dict>
                <!-- <key>AbandonProcessGroup</key><true/> -->
                <key>KeepAlive</key><true/>
            </dict></plist>
        "#;
        assert_eq!(parse_macos_plist_bool(plist_commented, "AbandonProcessGroup"), None);
    }

    #[test]
    fn macos_launchctl_print_parser_verifies_effective_loaded_job_or_reports_unknown() {
        let loaded_true = r#"
            system/fans.itachi.meshharbor.daemon = {
                active count = 1
                state = running
                pid = 4242
                abandon process group = 1
            }
        "#;
        assert_eq!(
            parse_macos_launchctl_abandon_process_group(loaded_true),
            Some(true)
        );

        let loaded_false = r#"
            gui/501/fans.itachi.meshharbor.agent = {
                state = running
                abandon process group = 0
            }
        "#;
        assert_eq!(
            parse_macos_launchctl_abandon_process_group(loaded_false),
            Some(false)
        );

        let unloaded = "Could not find service \"fans.itachi.meshharbor.daemon\" in domain for system";
        assert_eq!(parse_macos_launchctl_abandon_process_group(unloaded), None);
        let (sup_ok, ab) = parse_macos_launchctl_supervised_abandon_process_group(unloaded, 4242, Some(1));
        assert!(!sup_ok);
        assert_eq!(ab, None);
        let unknown_caps = assess_macos_survival(&MacOsSurvivalInputs {
            abandon_process_group: ab,
            supervisor_pid_verified: sup_ok,
            ipc_ready: true,
            is_root_launch_daemon: true,
        });
        assert_eq!(
            unknown_caps.survives_daemon_restart,
            SurvivalAxis::unknown("launchd_supervisor_pid_unmatched")
        );

        // Matching PID + ppid == 1 verifies actual launchd supervision (`Board A P2-B`).
        assert_eq!(
            parse_macos_launchctl_supervised_abandon_process_group(loaded_true, 4242, Some(1)),
            (true, Some(true))
        );
        // Different PID or non-launchd ppid (e.g. launched manually from shell) MUST NOT verify!
        assert_eq!(
            parse_macos_launchctl_supervised_abandon_process_group(loaded_true, 9999, Some(1)),
            (false, None)
        );
        assert_eq!(
            parse_macos_launchctl_supervised_abandon_process_group(loaded_true, 4242, Some(500)),
            (false, None)
        );
        // Loaded job without any reported PID cannot prove it supervises us.
        assert_eq!(
            parse_macos_launchctl_supervised_abandon_process_group(loaded_false, 4242, Some(1)),
            (false, None)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_live_survival_probe_with_none_pid_never_substitutes_daemon_cgroup() {
        // Without a host PID, we cannot verify scope placement when systemd is present;
        // verify specifically that passing None does not silently copy /proc/self/cgroup
        // into a Verified scope match.
        let caps = probe_linux_live_survival(
            Some("meshharbor-ssh-nonexistent-unit.scope".into()),
            None,
            true,
        );
        if std::path::Path::new("/run/systemd/system").exists()
            && !std::path::Path::new("/.dockerenv").exists()
            && !std::path::Path::new("/run/.containerenv").exists()
        {
            assert_eq!(
                caps.survives_daemon_restart,
                SurvivalAxis::degraded("cgroup_read_failed")
            );
        }
        assert_eq!(caps.survives_host_crash, SurvivalAxis::No);
        assert_eq!(caps.survives_reboot, SurvivalAxis::No);
    }
}
