// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — Resumable interactive SSH client selection and lifecycle commands.

pub mod client;
pub mod escape;
pub mod overlay;
pub mod store;

use std::io::IsTerminal;

use anyhow::Result;

/// Whether `mh ssh <device> [args...]` should use the built-in resumable
/// `russh`+`crossterm` client or delegate byte-for-byte to system OpenSSH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    /// Built-in resumable interactive PTY (`mh ssh <dev>` or `mh ssh <dev> -t <cmd>`).
    BuiltinPty { command: Option<String> },
    /// Delegate to system OpenSSH unchanged (`-L/-R/-D/-W/-J/-N/-A/-X/-o`,
    /// `--no-resume`, non-TTY piped exec, etc.).
    OpenSsh,
}

/// Forwarding specifications supported natively on the shared `russh` session
/// handle alongside `meshharbor-pty@v1` (re-establishing `-L`/`-R` listeners cleanly
/// across reconnects).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeForwardSpec {
    Local {
        bind_addr: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    Remote {
        bind_addr: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    Dynamic {
        bind_addr: String,
        bind_port: u16,
    },
    AgentForward,
}

/// Parsed built-in PTY + port-forwarding execution plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinPtyPlan {
    pub command: Option<String>,
    pub forwards: Vec<ResumeForwardSpec>,
}

/// Parameters for launching built-in resumable PTY with optional forwarding specs.
pub struct BuiltinPtyOptions {
    pub device: String,
    pub requested_user: Option<String>,
    pub address: String,
    pub port: u16,
    pub socks_port: Option<u16>,
    pub host_pubkey: String,
    pub session_key: russh::keys::ssh_key::PrivateKey,
    pub command: Option<String>,
    pub ephemeral: bool,
    pub resume_allowed: bool,
    pub forwards: Vec<ResumeForwardSpec>,
    pub tenant_id: Option<String>,
    pub user_id: Option<String>,
    pub agent_id: Option<String>,
    pub name: Option<String>,
    pub tags: Vec<String>,
    pub ttl: Option<meshharbor_node_core::pty_resume::v2::types::SessionTtl>,
    pub carrier: Option<meshharbor_node_core::pty_resume::v2::types::CarrierKind>,
    pub detach: bool,
    pub notify: Option<bool>,
    pub no_record: bool,
    pub cjk_width: crate::ui_kit::width::CjkWidthMode,
    pub force_legacy_compat: bool,
}

/// Launch built-in resumable SSH PTY alongside any requested `-L`/`-R`/`-D`/`-A`
/// forwarding tunnels on the shared `russh` session handle.
pub async fn run_builtin_pty(opts: BuiltinPtyOptions) -> Result<i32> {
    client::run_open_with_forwards(
        client::OpenParams {
            device: opts.device,
            requested_user: opts.requested_user,
            address: opts.address,
            port: opts.port,
            socks_port: opts.socks_port,
            host_pubkey: opts.host_pubkey,
            session_key: opts.session_key,
            command: opts.command,
            ephemeral: opts.ephemeral,
            resume_allowed: opts.resume_allowed,
            name: opts.name,
            tags: opts.tags,
            ttl: opts.ttl,
            carrier: opts.carrier,
            detach: opts.detach,
            notify: opts.notify,
            no_record: opts.no_record,
            cjk_width: opts.cjk_width,
            force_legacy_compat: opts.force_legacy_compat,
        },
        opts.forwards,
        opts.tenant_id,
        opts.user_id,
        opts.agent_id,
    )
    .await
}

/// Decide whether built-in resumable mode applies for `args` while preserving
/// existing callers that delegate forwarding/exec invocations to system OpenSSH.
pub fn decide_route(args: &[String], no_resume: bool, stdin_is_tty: bool) -> RouteDecision {
    if no_resume || env_disabled() || !stdin_is_tty {
        return RouteDecision::OpenSsh;
    }
    if args.is_empty() {
        return RouteDecision::BuiltinPty { command: None };
    }
    // Support `mh ssh <dev> -t <cmd...>` for interactive command PTYs.
    if args[0] == "-t" && args.len() >= 2 && !args[1].starts_with('-') {
        let cmd = args[1..].join(" ");
        return RouteDecision::BuiltinPty { command: Some(cmd) };
    }
    // Any other OpenSSH flag (`-L -R -D -W -J -N -A -X -o ...`) or plain
    // non-interactive remote command keeps system OpenSSH unchanged.
    RouteDecision::OpenSsh
}

/// Parse built-in resumable SSH arguments including `-t <cmd>`, `-L`, `-R`, `-D`,
/// and `-A` forwarding flags. Returns `None` when built-in resumable mode does not
/// apply (`no_resume`, non-TTY, or unsupported OpenSSH flags like `-N`/`-W`/`-J`).
pub fn parse_builtin_route(
    args: &[String],
    no_resume: bool,
    stdin_is_tty: bool,
) -> Option<BuiltinPtyPlan> {
    if no_resume || env_disabled() || !stdin_is_tty {
        return None;
    }
    let mut forwards = Vec::new();
    let mut force_tty = false;
    let mut cmd_parts = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if !cmd_parts.is_empty() {
            cmd_parts.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "-t" => force_tty = true,
            "-A" => forwards.push(ResumeForwardSpec::AgentForward),
            "-L" => {
                let spec = args.get(i + 1)?;
                forwards.push(parse_port_forward(spec, false)?);
                i += 1;
            }
            "-R" => {
                let spec = args.get(i + 1)?;
                forwards.push(parse_port_forward(spec, true)?);
                i += 1;
            }
            "-D" => {
                let spec = args.get(i + 1)?;
                forwards.push(parse_dynamic_forward(spec)?);
                i += 1;
            }
            s if s.starts_with('-') => return None,
            s => {
                if !force_tty {
                    return None;
                }
                cmd_parts.push(s.to_string());
            }
        }
        i += 1;
    }
    let command = if cmd_parts.is_empty() {
        None
    } else {
        Some(cmd_parts.join(" "))
    };
    if command.is_some() && !force_tty {
        return None;
    }
    Some(BuiltinPtyPlan { command, forwards })
}

fn strip_ipv6_brackets(s: &str) -> String {
    s.strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(s)
        .to_string()
}

fn split_host_tokens(raw: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.checked_sub(1)?;
                cur.push(ch);
            }
            ':' if bracket_depth == 0 => {
                tokens.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if bracket_depth != 0 {
        return None;
    }
    tokens.push(cur);
    Some(tokens)
}

fn parse_port_forward(spec: &str, remote: bool) -> Option<ResumeForwardSpec> {
    let parts = split_host_tokens(spec)?;
    let (bind_addr, bind_port, target_host, target_port) = match parts.as_slice() {
        [bp, th, tp] => (
            "127.0.0.1".to_string(),
            bp.parse::<u16>().ok()?,
            strip_ipv6_brackets(th),
            tp.parse::<u16>().ok()?,
        ),
        [ba, bp, th, tp] => (
            if ba.is_empty() || ba == "*" {
                "0.0.0.0".to_string()
            } else {
                strip_ipv6_brackets(ba)
            },
            bp.parse::<u16>().ok()?,
            strip_ipv6_brackets(th),
            tp.parse::<u16>().ok()?,
        ),
        _ => return None,
    };
    if target_host.is_empty() || target_port == 0 {
        return None;
    }
    if remote {
        Some(ResumeForwardSpec::Remote {
            bind_addr,
            bind_port,
            target_host,
            target_port,
        })
    } else {
        Some(ResumeForwardSpec::Local {
            bind_addr,
            bind_port,
            target_host,
            target_port,
        })
    }
}

fn parse_dynamic_forward(spec: &str) -> Option<ResumeForwardSpec> {
    let parts = split_host_tokens(spec)?;
    let (bind_addr, bind_port) = match parts.as_slice() {
        [bp] => ("127.0.0.1".to_string(), bp.parse::<u16>().ok()?),
        [ba, bp] => (
            if ba.is_empty() || ba == "*" {
                "0.0.0.0".to_string()
            } else {
                strip_ipv6_brackets(ba)
            },
            bp.parse::<u16>().ok()?,
        ),
        _ => return None,
    };
    if bind_port == 0 {
        return None;
    }
    Some(ResumeForwardSpec::Dynamic {
        bind_addr,
        bind_port,
    })
}

pub fn stdin_is_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn env_disabled() -> bool {
    if let Ok(v) = std::env::var("MESHHARBOR_SSH_RESUME") {
        let t = v.trim();
        return t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("off");
    }
    false
}

/// Print saved local resumable SSH sessions for `device`.
pub fn print_sessions(device: &str) -> Result<i32> {
    let sessions = store::list_for_device(device);
    let zh = overlay::prefers_zh();
    if sessions.is_empty() {
        if zh {
            println!("设备 {device} 当前没有可恢复的本地 SSH 会话记录。");
        } else {
            println!("No saved resumable SSH sessions for {device}.");
        }
        return Ok(0);
    }
    let now = meshharbor_node_core::pty_resume::now_unix_ms();
    if zh {
        println!(
            "设备 {device} 的可恢复 SSH 会话（使用 `mh ssh {device} --resume <ID>` 重新接回）："
        );
    } else {
        println!(
            "Saved resumable SSH sessions for {device} (use `mh ssh {device} --resume <ID>`):"
        );
    }
    for s in sessions {
        let exp_str = if s.deadline_ms == u64::MAX
            || matches!(
                s.ttl,
                Some(meshharbor_node_core::pty_resume::v2::types::SessionTtl::Forever)
            )
        {
            "forever".to_string()
        } else {
            format!("{}m", s.deadline_ms.saturating_sub(now) / 60_000)
        };
        println!(
            "  {}  addr={}:{}  rx={}B  expires_in={}",
            s.sid.short_hex(),
            s.address,
            s.port,
            s.last_rx,
            exp_str
        );
    }
    Ok(0)
}

/// Emit a non-intrusive dim hint if detached sessions already exist for `device`.
pub fn hint_detached_sessions(device: &str) {
    let sessions = store::list_for_device(device);
    if sessions.is_empty() {
        return;
    }
    let zh = overlay::prefers_zh();
    let newest = &sessions[0];
    if zh {
        eprintln!(
            "\x1b[2m提示: 检测到 {} 个已挂起的 {} SSH 会话（最新 {}）。可随时运行 `mh ssh {} --resume` 接回。\x1b[0m",
            sessions.len(),
            device,
            newest.sid.short_hex(),
            device
        );
    } else {
        eprintln!(
            "\x1b[2mHint: {} detached SSH session(s) on {} (latest {}). Run `mh ssh {} --resume` to reattach.\x1b[0m",
            sessions.len(),
            device,
            newest.sid.short_hex(),
            device
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr141_route_selection_preserves_openssh_forwarding() {
        assert_eq!(
            decide_route(&[], false, true),
            RouteDecision::BuiltinPty { command: None }
        );
        assert_eq!(
            decide_route(&["-t".into(), "htop".into()], false, true),
            RouteDecision::BuiltinPty {
                command: Some("htop".into())
            }
        );
        assert_eq!(decide_route(&[], true, true), RouteDecision::OpenSsh);
        assert_eq!(decide_route(&[], false, false), RouteDecision::OpenSsh);
        assert_eq!(
            decide_route(&["-L".into(), "8080:127.0.0.1:80".into()], false, true),
            RouteDecision::OpenSsh
        );
        assert_eq!(
            decide_route(&["uptime".into()], false, true),
            RouteDecision::OpenSsh
        );
    }

    #[test]
    fn fr141_parse_builtin_route_handles_forwards_and_t() {
        let plan = parse_builtin_route(
            &[
                "-A".into(),
                "-L".into(),
                "8080:127.0.0.1:80".into(),
                "-R".into(),
                "[::1]:9000:localhost:3000".into(),
                "-D".into(),
                "1080".into(),
                "-t".into(),
                "htop".into(),
            ],
            false,
            true,
        )
        .expect("should parse combined -A -L -R -D -t");
        assert_eq!(plan.command.as_deref(), Some("htop"));
        assert_eq!(
            plan.forwards,
            vec![
                ResumeForwardSpec::AgentForward,
                ResumeForwardSpec::Local {
                    bind_addr: "127.0.0.1".into(),
                    bind_port: 8080,
                    target_host: "127.0.0.1".into(),
                    target_port: 80,
                },
                ResumeForwardSpec::Remote {
                    bind_addr: "::1".into(),
                    bind_port: 9000,
                    target_host: "localhost".into(),
                    target_port: 3000,
                },
                ResumeForwardSpec::Dynamic {
                    bind_addr: "127.0.0.1".into(),
                    bind_port: 1080,
                },
            ]
        );
        assert!(parse_builtin_route(&["-N".into()], false, true).is_none());
        assert!(parse_builtin_route(&["uptime".into()], false, true).is_none());
    }
}
