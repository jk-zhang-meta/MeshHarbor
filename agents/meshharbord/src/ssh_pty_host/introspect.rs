// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-dotfile OS metadata introspection for `ssh-pty-host`.
//!
//! Reads live foreground process name, command line, and working directory
//! directly from the OS without requiring any user shell dotfiles, then merges
//! passively sniffed OSC 7 / OSC 0 / OSC 2 / OSC 133 hints from
//! [`VtV2TerminalEngine`].

#[cfg(feature = "ssh-server")]
use meshharbor_node_core::pty_resume::v2::terminal::TerminalMetadataHints;

/// Live OS-introspected process metadata for a running PTY session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessMetadata {
    pub cwd: Option<String>,
    pub shell_cwd: Option<String>,
    pub fg_cwd: Option<String>,
    pub fg_process: Option<String>,
    pub fg_cmdline: Option<String>,
}

/// Sanitize a process name, path, or command line string: strip control chars
/// and bound length.
pub fn sanitize_meta_str(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(max_len));
    for ch in trimmed.chars() {
        if ch.is_control() {
            if ch == '\t' {
                out.push(' ');
            }
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    let final_str = out.trim().to_string();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

/// Parse `(pgrp, tpgid)` from Linux `/proc/<pid>/stat` contents.
///
/// Correctly handles process names (`comm`) containing spaces or closing
/// parentheses by anchoring on the LAST `") "` delimiter.
pub fn parse_proc_stat_pgrp_tpgid(stat: &str) -> Option<(u32, Option<u32>)> {
    let (_, rest) = stat.rsplit_once(") ")?;
    let mut fields = rest.split_ascii_whitespace();
    let _state = fields.next()?; // field 3
    let _ppid = fields.next()?; // field 4
    let pgrp = fields.next()?.parse::<i64>().ok()?; // field 5
    let _session = fields.next()?; // field 6
    let _tty_nr = fields.next()?; // field 7
    let tpgid = fields.next()?.parse::<i64>().ok()?; // field 8

    let pgrp_u32 = u32::try_from(pgrp).ok().filter(|&v| v > 0)?;
    let tpgid_u32 = u32::try_from(tpgid).ok().filter(|&v| v > 0);
    Some((pgrp_u32, tpgid_u32))
}

/// Format Linux `/proc/<pid>/cmdline` (NUL-separated argv) into a compact,
/// sanitized single-line command summary.
pub fn format_proc_cmdline(raw: &[u8], max_len: usize) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let parts: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if parts.is_empty() {
        return None;
    }
    sanitize_meta_str(&parts.join(" "), max_len)
}

/// Merge OS-introspected [`ProcessMetadata`] with passive terminal OSC hints.
///
/// Returns `(cwd, fg_process, fg_cmdline, title)`.
#[cfg(feature = "ssh-server")]
pub fn merge_metadata_with_osc(
    os: &ProcessMetadata,
    hints: &TerminalMetadataHints,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    // Prefer live OS foreground CWD -> OSC 7 hint -> shell CWD so CWD stays
    // accurate both with zero dotfiles (Linux/macOS) and on ConPTY (Windows).
    let cwd = os
        .fg_cwd
        .clone()
        .or_else(|| hints.cwd.clone())
        .or_else(|| os.shell_cwd.clone())
        .or_else(|| os.cwd.clone());
    (
        cwd,
        os.fg_process.clone(),
        os.fg_cmdline.clone(),
        hints.title.clone(),
    )
}

/// Interpret a raw `proc_pidinfo` return value cleanly: negative error (`EPERM`/`ESRCH`),
/// `0` (denied / unavailable), or truncated struct returns `None` (`unknown`) without error.
pub fn interpret_proc_pidinfo_return(ret: i32, expected_size: usize) -> Option<usize> {
    if ret <= 0 {
        return None;
    }
    let got = ret as usize;
    (got == expected_size).then_some(got)
}

/// Query OS-level CWD, foreground process name, and command line for `child_pid`.
pub fn introspect_pty_child(child_pid: u32) -> ProcessMetadata {
    if child_pid == 0 {
        return ProcessMetadata::default();
    }
    #[cfg(target_os = "linux")]
    {
        linux::introspect(child_pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::introspect(child_pid)
    }
    #[cfg(windows)]
    {
        windows::introspect(child_pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = child_pid;
        ProcessMetadata::default()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashSet, VecDeque};
    use std::fs;
    use std::path::Path;

    use super::{
        ProcessMetadata, format_proc_cmdline, parse_proc_stat_pgrp_tpgid, sanitize_meta_str,
    };

    const MAX_TREE_NODES: usize = 64;
    const MAX_TREE_DEPTH: usize = 6;

    fn read_pid_cwd(pid: u32) -> Option<String> {
        let path = fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
        sanitize_meta_str(&path.to_string_lossy(), 1024)
    }

    fn read_pid_comm(pid: u32) -> Option<String> {
        let raw = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        sanitize_meta_str(&raw, 128)
    }

    fn read_pid_cmdline(pid: u32) -> Option<String> {
        let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        format_proc_cmdline(&raw, 256)
    }

    fn read_direct_children(pid: u32) -> Vec<u32> {
        let mut children = Vec::new();
        let task_dir = format!("/proc/{pid}/task");
        let Ok(entries) = fs::read_dir(&task_dir) else {
            return children;
        };
        for ent in entries.flatten() {
            let children_path = ent.path().join("children");
            if let Ok(raw) = fs::read_to_string(children_path) {
                for tok in raw.split_ascii_whitespace() {
                    if let Ok(cpid) = tok.parse::<u32>()
                        && cpid > 0
                    {
                        children.push(cpid);
                    }
                }
            }
        }
        children
    }

    fn resolve_fg_pid(shell_pid: u32) -> u32 {
        let shell_stat = fs::read_to_string(format!("/proc/{shell_pid}/stat")).ok();
        let tpgid = shell_stat
            .as_deref()
            .and_then(parse_proc_stat_pgrp_tpgid)
            .and_then(|(_, tpgid)| tpgid);

        let mut best_fg: Option<(usize, u32)> = None;
        let mut best_any_child: Option<(usize, u32)> = None;
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(shell_pid);
        queue.push_back((0usize, shell_pid));

        while let Some((depth, pid)) = queue.pop_front() {
            if visited.len() >= MAX_TREE_NODES || depth >= MAX_TREE_DEPTH {
                continue;
            }
            for child in read_direct_children(pid) {
                if !visited.insert(child) {
                    continue;
                }
                let next_depth = depth + 1;
                best_any_child = Some((next_depth, child));
                if let Some(target_pgrp) = tpgid
                    && let Ok(cstat) = fs::read_to_string(format!("/proc/{child}/stat"))
                    && let Some((child_pgrp, _)) = parse_proc_stat_pgrp_tpgid(&cstat)
                    && child_pgrp == target_pgrp
                {
                    best_fg = Some((next_depth, child));
                }
                queue.push_back((next_depth, child));
            }
        }

        if let Some((_, fg_pid)) = best_fg {
            return fg_pid;
        }
        if let Some(tp) = tpgid
            && tp != shell_pid
            && Path::new(&format!("/proc/{tp}")).is_dir()
        {
            return tp;
        }
        if let Some((_, child_pid)) = best_any_child {
            return child_pid;
        }
        shell_pid
    }

    pub(super) fn introspect(shell_pid: u32) -> ProcessMetadata {
        let shell_cwd = read_pid_cwd(shell_pid);
        let fg_pid = resolve_fg_pid(shell_pid);
        let fg_cwd = if fg_pid == shell_pid {
            shell_cwd.clone()
        } else {
            read_pid_cwd(fg_pid)
        };
        let fg_process = read_pid_comm(fg_pid).or_else(|| read_pid_comm(shell_pid));
        let fg_cmdline = read_pid_cmdline(fg_pid).or_else(|| read_pid_cmdline(shell_pid));
        let cwd = fg_cwd.clone().or_else(|| shell_cwd.clone());
        ProcessMetadata {
            cwd,
            shell_cwd,
            fg_cwd,
            fg_process,
            fg_cmdline,
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::CStr;
    use std::mem::size_of;

    use super::{ProcessMetadata, sanitize_meta_str};

    const PROC_PIDTBSDINFO: libc::c_int = 3;
    const PROC_PIDVNODEPATHINFO: libc::c_int = 9;
    const MAXPATHLEN: usize = 1024;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcBsdInfo {
        pbi_flags: u32,
        pbi_status: u32,
        pbi_xstatus: u32,
        pbi_pid: u32,
        pbi_ppid: u32,
        pbi_uid: libc::uid_t,
        pbi_gid: libc::gid_t,
        pbi_ruid: libc::uid_t,
        pbi_rgid: libc::gid_t,
        pbi_svuid: libc::uid_t,
        pbi_svgid: libc::gid_t,
        rfu_1: u32,
        pbi_comm: [libc::c_char; 16],
        pbi_name: [libc::c_char; 32],
        pbi_nfiles: u32,
        pbi_pgid: u32,
        pbi_pjobc: u32,
        e_tdev: u32,
        e_tpgid: u32,
        pbi_nice: i32,
        pbi_start_tvsec: u64,
        pbi_start_tvusec: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VnodeInfoPath {
        _vip_vi: [u8; 152],
        vip_path: [libc::c_char; MAXPATHLEN],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcVnodePathInfo {
        pvi_cdir: VnodeInfoPath,
        pvi_rdir: VnodeInfoPath,
    }

    unsafe extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    fn read_bsd_info(pid: u32) -> Option<ProcBsdInfo> {
        let mut info = std::mem::MaybeUninit::<ProcBsdInfo>::zeroed();
        let ret = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size_of::<ProcBsdInfo>() as libc::c_int,
            )
        };
        if super::interpret_proc_pidinfo_return(ret, size_of::<ProcBsdInfo>()).is_some() {
            Some(unsafe { info.assume_init() })
        } else {
            None
        }
    }

    fn read_cwd(pid: u32) -> Option<String> {
        let mut info = std::mem::MaybeUninit::<ProcVnodePathInfo>::zeroed();
        let ret = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                PROC_PIDVNODEPATHINFO,
                0,
                info.as_mut_ptr().cast(),
                size_of::<ProcVnodePathInfo>() as libc::c_int,
            )
        };
        if super::interpret_proc_pidinfo_return(ret, size_of::<ProcVnodePathInfo>()).is_none() {
            return None;
        }
        let info = unsafe { info.assume_init() };
        let cstr = unsafe { CStr::from_ptr(info.pvi_cdir.vip_path.as_ptr()) };
        sanitize_meta_str(&cstr.to_string_lossy(), 1024)
    }

    fn comm_from_bsd(info: &ProcBsdInfo) -> Option<String> {
        let name_c = unsafe { CStr::from_ptr(info.pbi_name.as_ptr()) };
        let s = name_c.to_string_lossy();
        if !s.trim().is_empty() {
            return sanitize_meta_str(&s, 128);
        }
        let comm_c = unsafe { CStr::from_ptr(info.pbi_comm.as_ptr()) };
        sanitize_meta_str(&comm_c.to_string_lossy(), 128)
    }

    pub(super) fn introspect(shell_pid: u32) -> ProcessMetadata {
        let shell_info = read_bsd_info(shell_pid);
        let shell_cwd = read_cwd(shell_pid);
        let fg_pid = shell_info
            .as_ref()
            .map(|i| i.e_tpgid)
            .filter(|&p| p > 0)
            .unwrap_or(shell_pid);
        let fg_info = if fg_pid == shell_pid {
            shell_info
        } else {
            read_bsd_info(fg_pid).or(shell_info)
        };
        let fg_cwd = if fg_pid == shell_pid {
            shell_cwd.clone()
        } else {
            read_cwd(fg_pid).or_else(|| shell_cwd.clone())
        };
        let fg_process = fg_info.as_ref().and_then(comm_from_bsd);
        let cwd = fg_cwd.clone().or_else(|| shell_cwd.clone());
        ProcessMetadata {
            cwd,
            shell_cwd,
            fg_cwd,
            fg_process,
            fg_cmdline: None,
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::collections::{HashMap, HashSet, VecDeque};

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    use super::{ProcessMetadata, sanitize_meta_str};

    pub(super) fn introspect(shell_pid: u32) -> ProcessMetadata {
        // Safe process-tree snapshot via Toolhelp32 (no fragile PEB reads).
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return ProcessMetadata::default();
        }
        let mut by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut names: HashMap<u32, String> = HashMap::new();

        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = unsafe { Process32FirstW(snap, &mut entry) } != 0;
        while ok {
            let pid = entry.th32ProcessID;
            let ppid = entry.th32ParentProcessID;
            let nul = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            if let Some(name) =
                sanitize_meta_str(&String::from_utf16_lossy(&entry.szExeFile[..nul]), 128)
            {
                names.insert(pid, name);
            }
            by_parent.entry(ppid).or_default().push(pid);
            ok = unsafe { Process32NextW(snap, &mut entry) } != 0;
        }
        unsafe { CloseHandle(snap) };

        // Walk descendants of `shell_pid` to find the deepest active foreground child.
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(shell_pid);
        queue.push_back((0usize, shell_pid));
        let mut best_pid = shell_pid;
        while let Some((depth, pid)) = queue.pop_front() {
            if depth >= 6 || visited.len() >= 64 {
                continue;
            }
            if let Some(children) = by_parent.get(&pid) {
                for &child in children {
                    if visited.insert(child) {
                        best_pid = child;
                        queue.push_back((depth + 1, child));
                    }
                }
            }
        }

        ProcessMetadata {
            cwd: None,
            shell_cwd: None,
            fg_cwd: None,
            fg_process: names.get(&best_pid).cloned().or_else(|| names.get(&shell_pid).cloned()),
            fg_cmdline: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_proc_pidinfo_denial_returns_none_unknown_cleanly() {
        assert_eq!(interpret_proc_pidinfo_return(-1, 136), None);
        assert_eq!(interpret_proc_pidinfo_return(0, 136), None);
        assert_eq!(interpret_proc_pidinfo_return(64, 136), None);
        assert_eq!(interpret_proc_pidinfo_return(136, 136), Some(136));
    }

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
        let stat = "12345 (my (weird) proc) S 100 200 100 34816 999 4194304 0 0";
        assert_eq!(parse_proc_stat_pgrp_tpgid(stat), Some((200, Some(999))));

        let no_tty = "42 (kworker/0:1) I 2 42 0 0 -1 0";
        assert_eq!(parse_proc_stat_pgrp_tpgid(no_tty), Some((42, None)));
    }

    #[test]
    fn format_proc_cmdline_joins_nul_args_and_strips_controls() {
        let raw = b"python3\0-m\0http.server\08000\0";
        assert_eq!(
            format_proc_cmdline(raw, 256).as_deref(),
            Some("python3 -m http.server 8000")
        );
        assert_eq!(format_proc_cmdline(b"", 256), None);
    }

    #[cfg(feature = "ssh-server")]
    #[test]
    fn merge_metadata_prefers_os_cwd_and_falls_back_to_osc7() {
        let os_with_cwd = ProcessMetadata {
            cwd: Some("/workspace/app".into()),
            shell_cwd: Some("/home/alice".into()),
            fg_cwd: Some("/workspace/app".into()),
            fg_process: Some("cargo".into()),
            fg_cmdline: Some("cargo test".into()),
        };
        let hints = TerminalMetadataHints {
            cwd: Some("/osc7/path".into()),
            title: Some("build".into()),
            shell_integration: None,
            last_command_exit_code: None,
        };
        let (cwd, fg, cmd, title) = merge_metadata_with_osc(&os_with_cwd, &hints);
        assert_eq!(cwd.as_deref(), Some("/workspace/app"));
        assert_eq!(fg.as_deref(), Some("cargo"));
        assert_eq!(cmd.as_deref(), Some("cargo test"));
        assert_eq!(title.as_deref(), Some("build"));

        // On Windows (where OS cwd is None), OSC 7 hint provides CWD cleanly.
        let os_no_cwd = ProcessMetadata {
            fg_process: Some("pwsh.exe".into()),
            ..Default::default()
        };
        let (cwd2, fg2, _, title2) = merge_metadata_with_osc(&os_no_cwd, &hints);
        assert_eq!(cwd2.as_deref(), Some("/osc7/path"));
        assert_eq!(fg2.as_deref(), Some("pwsh.exe"));
        assert_eq!(title2.as_deref(), Some("build"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_proc_introspect_reads_real_cwd_comm_and_cmdline() {
        let tmp = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(tmp.path()).unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .current_dir(&canonical)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sh child");

        // Give sh a moment to fork `sleep 30`.
        std::thread::sleep(std::time::Duration::from_millis(80));
        let meta = introspect_pty_child(child.id());
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(
            meta.cwd.as_deref(),
            Some(canonical.to_string_lossy().as_ref()),
            "expected live /proc cwd to match tempdir: {meta:?}"
        );
        assert!(
            matches!(meta.fg_process.as_deref(), Some("sleep" | "sh")),
            "expected fg_process sleep or sh, got {:?}",
            meta.fg_process
        );
        assert!(
            meta.fg_cmdline.as_deref().is_some_and(|c| !c.is_empty()),
            "expected non-empty fg_cmdline: {meta:?}"
        );
    }
}
