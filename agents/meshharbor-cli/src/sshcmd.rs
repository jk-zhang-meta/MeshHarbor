// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh ssh <device> [args…]` — open an SSH session to another device in
//! this org over the overlay (P6b).
//!
//! ## Why this execs the system `ssh` instead of embedding a client
//!
//! What meshharbor adds is *discovery, authorization and host-key distribution*:
//! which device, may you, where does it live, and what key will answer. Once
//! those are known, the remaining problem — terminal raw mode, window resize,
//! escape sequences, agent forwarding, `scp`, everything a user expects — is
//! one OpenSSH already solves better than a second implementation would.
//!
//! So this mints a single-session identity, asks the daemon for a grant, drops
//! the pieces into a private temp directory, and hands off. The user's own
//! `ssh` does the session. OS-TUN nodes dial directly; a netstack-only node
//! feeds its byte stream through the daemon's existing loopback SOCKS front.
//!
//! ## Host-key verification is the point
//!
//! The grant carries the target's host public key (P6a). We write it to a
//! throwaway `known_hosts` and run with `StrictHostKeyChecking=yes`, so a
//! mismatch is a hard failure rather than a prompt. **If the server has no key
//! for the device we refuse to connect** rather than falling back to
//! trust-on-first-use — a client that cannot verify should say so, not quietly
//! accept whatever answers.

//! ## SSH v2 amendment: built-in durable SSH (`meshharbor-pty@v2` / `v1`)
//!
//! Interactive shells (`mh ssh <device>`, `mh ssh <user>@<device>`, and
//! `mh ssh [user@]<device> -t <cmd>`) ALWAYS create a NEW durable session via
//! the built-in `russh` + `crossterm` client (`crate::ssh_resume`) speaking
//! `meshharbor-pty@v2` (falling back to `v1` on legacy targets) so sessions
//! survive Wi-Fi drops, DERP failover, and target `meshharbord` restarts/updates
//! with a non-corrupting top-row recovery banner. Resuming is always explicit
//! (`mh ssh resume`, `mh ssh attach`, `mh ssh watch`). Non-interactive exec,
//! unsupported OpenSSH flags (`-W/-J/-N/-X/-o`), and `--no-resume` use the
//! system OpenSSH exec path below. File transfer is served by `mh cp` (`crate::cpcmd`).

#[path = "ssh_sessions/mod.rs"]
pub mod ssh_sessions;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};

use crate::localclient;

/// Default username presented to the target when no `<user>@` prefix is given.
pub(crate) const SSH_USER: &str = "meshharbor";

/// Parsed `mh ssh` target (`[user@]<device>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget<'a> {
    pub requested_user: Option<&'a str>,
    pub device: &'a str,
}

/// Split `[user@]<device>` into optional requested SSH username and device selector.
///
/// Supports:
/// - `devbox` -> `(None, "devbox")`
/// - `root@devbox` -> `(Some("root"), "devbox")`
/// - `alice@corp@devbox` -> `(Some("alice@corp"), "devbox")`
/// - `owner/devbox` -> `(None, "owner/devbox")`
/// - `root@owner/devbox` -> `(Some("root"), "owner/devbox")`
/// - `alice@example.org/devbox` -> `(None, "alice@example.org/devbox")` (email qualifier)
/// - `root@alice@example.org/devbox` -> `(Some("root"), "alice@example.org/devbox")`
///
/// Rejects empty user/device, leading `-`, `/`, whitespace, or control
/// characters in `user` to prevent option/arg injection.
pub fn parse_ssh_target(raw: &str) -> Result<SshTarget<'_>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("SSH target cannot be empty");
    }
    let (requested_user, raw_device) = if let Some((qual, dev_after_slash)) = trimmed.split_once('/')
        && !qual.is_empty()
        && !dev_after_slash.is_empty()
        && !dev_after_slash.contains('/')
        && !dev_after_slash.contains('@')
    {
        // Qualified `<qualifier>/<device>` target: distinguish
        // `alice@example.org/dev` (email qualifier, no OS user) from
        // `root@owner/dev` or `root@alice@example.org/dev`.
        if let Some((first_user, rest_qual)) = qual.split_once('@') {
            if rest_qual.contains('@') {
                // `root@alice@example.org/dev`: explicit OS user + email qualifier.
                let dev_slice = &trimmed[first_user.len() + 1..];
                (Some(first_user), dev_slice)
            } else if rest_qual.contains('.') && !first_user.is_empty() {
                // `alice@example.org/dev`: email-qualified owner without OS user prefix.
                (None, trimmed)
            } else {
                // `root@owner/dev`: OS user prefix + owner/tenant qualifier.
                let dev_slice = &trimmed[first_user.len() + 1..];
                (Some(first_user), dev_slice)
            }
        } else {
            (None, trimmed)
        }
    } else {
        match trimmed.rsplit_once('@') {
            Some((user, dev)) => (Some(user), dev),
            None => (None, trimmed),
        }
    };
    if let Some(user) = requested_user {
        if user.is_empty() {
            bail!("empty username before `@` in SSH target {raw:?}");
        }
        if raw_device.is_empty() {
            bail!("missing device after `@` in SSH target {raw:?}");
        }
        if user.starts_with('-')
            || user
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/')
        {
            bail!("invalid SSH username {user:?} in target {raw:?}");
        }
    }
    let device = if let Some(inner) = raw_device.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && inner.parse::<std::net::Ipv6Addr>().is_ok()
    {
        inner
    } else {
        raw_device
    };
    Ok(SshTarget {
        requested_user,
        device,
    })
}

/// Decide whether `mh ssh [user@]<device> [args...]` uses the built-in durable
/// SSH v2 PTY path.
///
/// Crucially, BOTH `mh ssh B` AND `mh ssh user@B` route through built-in
/// durable SSH v2 (preserving `requested_user` for authentication and
/// reconnects) — never skipping durability simply because `<user>@` was given!
pub fn should_use_builtin_durable_route(
    _target: &SshTarget<'_>,
    args: &[String],
    no_resume: bool,
    stdin_is_tty: bool,
) -> Option<crate::ssh_resume::BuiltinPtyPlan> {
    crate::ssh_resume::parse_builtin_route(args, no_resume, stdin_is_tty)
}

pub async fn run(device: &str, session_secs: u64, args: &[String]) -> Result<i32> {
    run_v2(
        device,
        session_secs,
        args,
        false,
        ssh_sessions::SshCreateOptions::default(),
    )
    .await
}

pub async fn run_with_options(
    device: &str,
    session_secs: u64,
    args: &[String],
    no_resume: bool,
    ephemeral: bool,
) -> Result<i32> {
    run_v2(
        device,
        session_secs,
        args,
        no_resume,
        ssh_sessions::SshCreateOptions {
            ephemeral,
            ..Default::default()
        },
    )
    .await
}

/// Primary durable SSH entrypoint supporting `--name`, `--tag`, `--ttl`, `--ephemeral`,
/// `--carrier`, `--title-status`, `--detach`, `--notify`/`--no-notify`, and `--no-record`
/// on BOTH `mh ssh B` and `mh ssh user@B`.
///
/// Invariant:
/// - Non-interactive OpenSSH routing (`mh ssh B 'cmd'`, piped stdin/stdout, `-W/-J/-N/-X/-o`)
///   remains 100% preserved through the untouched lossless OpenSSH byte-pipe path.
/// - Interactive TTY invocations run a capability probe BEFORE any mutating `Open`
///   (routing pre-upgrade daemons through isolated `legacy_compat` with explicit disclosure)
///   and ALWAYS create a fresh durable session.
pub async fn run_durable_open(
    device: &str,
    session_secs: u64,
    args: &[String],
    open_opts: crate::ssh_session::SessionOpenOptions,
) -> Result<i32> {
    // Board C P1 #21: explicitly validate and reject contradictory lifecycle options
    // BEFORE creating any remote session!
    if open_opts.detach && open_opts.ephemeral {
        bail!("--detach cannot be combined with --ephemeral (detached sessions require persistence)");
    }

    let parsed = parse_ssh_target(device)?;
    let builtin_plan = should_use_builtin_durable_route(
        &parsed,
        args,
        open_opts.no_resume,
        crate::ssh_resume::stdin_is_tty(),
    );
    if open_opts.detach && builtin_plan.is_none() {
        bail!(
            "--detach requires a durable interactive TTY session and cannot be combined with non-interactive OpenSSH pipe flags"
        );
    }

    let mut force_legacy_compat = false;
    if builtin_plan.is_some() {
        // Board C P1 #22: execute read-only TARGET peer capability probe strictly
        // BEFORE any mutating `Open` and select the corresponding adapter!
        let cap = crate::legacy_compat::probe_peer_capabilities(parsed.device).await;
        if let crate::legacy_compat::OpenRouteSelection::LegacyCompat { disclosure } =
            crate::legacy_compat::select_route_before_open(&cap)
        {
            if open_opts.no_record {
                bail!(
                    "--no-record cannot be guaranteed on pre-upgrade legacy target `{}` — upgrade the target daemon or omit --no-record",
                    parsed.device
                );
            }
            force_legacy_compat = true;
            eprintln!("{disclosure}");
        }
    }
    if open_opts.title_status {
        // Explicit opt-in for advisory OSC 2 window title updates; default stays OFF
        // so normal attached sessions emit zero unsolicited in-band bytes.
        // SAFETY: CLI top-level single-session invocation prior to spawning PTY loop.
        unsafe {
            std::env::set_var("MESHHARBOR_SSH_TITLE_STATUS", "1");
        }
    }
    let mut create_opts = ssh_sessions::SshCreateOptions::from_raw_flags(
        open_opts.name,
        open_opts.tags,
        open_opts.ttl.as_deref(),
        open_opts.ephemeral,
        open_opts.carrier.as_deref(),
    )?;
    create_opts.detach = open_opts.detach;
    create_opts.notify = open_opts.notify;
    create_opts.no_record = open_opts.no_record;
    create_opts.cjk_width = open_opts.cjk_width;
    create_opts.force_legacy_compat = force_legacy_compat;
    run_open_impl(device, session_secs, args, open_opts.no_resume, create_opts).await
}

/// Primary SSH v2 entrypoint supporting `--name`, `--tag`, `--ttl`, `--ephemeral`,
/// and `--carrier` on BOTH `mh ssh B` and `mh ssh user@B`.
///
/// Invariant: ALWAYS creates a NEW durable session; NEVER silently auto-resumes
/// an existing detached session.
pub async fn run_v2(
    device: &str,
    session_secs: u64,
    args: &[String],
    no_resume: bool,
    create_opts: ssh_sessions::SshCreateOptions,
) -> Result<i32> {
    run_open_impl(device, session_secs, args, no_resume, create_opts).await
}

async fn run_open_impl(
    device: &str,
    session_secs: u64,
    args: &[String],
    no_resume: bool,
    create_opts: ssh_sessions::SshCreateOptions,
) -> Result<i32> {
    let parsed = parse_ssh_target(device)?;
    if let Some(plan) = should_use_builtin_durable_route(
        &parsed,
        args,
        no_resume,
        crate::ssh_resume::stdin_is_tty(),
    ) {
        let target = localclient::ssh_target(parsed.device).await?;
        let node = target.node.clone();
        let key = mint_session_key().context("minting a session key")?;
        let public_openssh = key
            .public_key()
            .to_openssh()
            .context("encoding the session public key")?;
        let grant = localclient::ssh_session_for_user(
            &node,
            &public_openssh,
            session_secs,
            parsed.requested_user,
        )
        .await?;
        if let Some(err) = grant.error {
            bail!("{err}");
        }
        if let Some(bridge) = grant.shared_bridge {
            let Some(host_pubkey) = grant.host_pubkey else {
                bail!(
                    "{} has not published an SSH host key, so this connection cannot be \
                     verified.\nRefusing rather than trusting it on first use.",
                    parsed.device
                );
            };
            crate::ssh_config::record_verified_host_key(
                &bridge.device_id,
                parsed.device,
                None,
                crate::ssh_config::DEFAULT_SSH_PORT,
                &host_pubkey,
            );
            let (force_tty, bridge_args) = match plan.command {
                Some(cmd) => (true, vec![cmd]),
                None => (false, Vec::new()),
            };
            return crate::share_sshcmd::run_bridge(
                &host_pubkey,
                bridge,
                key,
                parsed.requested_user,
                force_tty,
                &bridge_args,
            )
            .await;
        }
        let socks_port = target.require_overlay_socks()?;
        let (address, port) = match (grant.address, grant.port) {
            (Some(a), Some(p)) => (a, p),
            _ => bail!("the server did not say where to dial and gave no reason"),
        };
        let Some(host_pubkey) = grant.host_pubkey else {
            bail!(
                "{} has not published an SSH host key, so this connection cannot be \
                 verified.\nRefusing rather than trusting it on first use. The device needs \
                 an agent that has had SSH enabled at least once (rc.444+).",
                parsed.device
            );
        };
        crate::ssh_config::record_verified_host_key(
            &node,
            parsed.device,
            Some(&address),
            port,
            &host_pubkey,
        );
        return crate::ssh_resume::run_builtin_pty(crate::ssh_resume::BuiltinPtyOptions {
            device: parsed.device.to_string(),
            requested_user: parsed.requested_user.map(str::to_string),
            address,
            port,
            socks_port,
            host_pubkey,
            session_key: key,
            command: plan.command,
            ephemeral: create_opts.ephemeral,
            resume_allowed: grant.resume,
            forwards: plan.forwards,
            tenant_id: None,
            user_id: None,
            agent_id: Some(node),
            name: create_opts.name,
            tags: create_opts.tags,
            ttl: create_opts.ttl,
            carrier: create_opts.carrier,
            detach: create_opts.detach,
            notify: create_opts.notify,
            no_record: create_opts.no_record,
            cjk_width: create_opts.cjk_width,
            force_legacy_compat: create_opts.force_legacy_compat,
        })
        .await;
    }

    match ObtainedSsh::obtain_with_user(parsed.device, session_secs, parsed.requested_user).await? {
        ObtainedSsh::Shared {
            host_pubkey,
            bridge,
            key,
        } => {
            crate::share_sshcmd::run_bridge(
                &host_pubkey,
                bridge,
                key,
                parsed.requested_user,
                false,
                args,
            )
            .await
        }
        ObtainedSsh::Overlay(grant) => {
            let ssh_user = parsed.requested_user.unwrap_or(SSH_USER);
            let mut cmd = tokio::process::Command::new("ssh");
            cmd.args(grant.client_options_for_args(args))
                .arg("-p")
                .arg(grant.ssh_port.to_string())
                .arg(format!("{ssh_user}@{}", grant.ssh_address))
                .args(args);
            grant.launch("ssh", cmd).await
        }
    }
}

enum ObtainedSsh {
    Overlay(Grant),
    Shared {
        host_pubkey: String,
        bridge: tunnel_core::localapi::LocalSharedSshBridge,
        key: ssh_key::PrivateKey,
    },
}

impl ObtainedSsh {
    async fn obtain_with_user(
        device: &str,
        session_secs: u64,
        requested_user: Option<&str>,
    ) -> Result<Self> {
        let target = localclient::ssh_target(device).await?;
        let node = target.node.clone();
        let key = mint_session_key().context("minting a session key")?;
        let public_openssh = key
            .public_key()
            .to_openssh()
            .context("encoding the session public key")?;
        let grant = localclient::ssh_session_for_user(
            &node,
            &public_openssh,
            session_secs,
            requested_user,
        )
        .await?;
        if let Some(err) = grant.error {
            bail!("{err}");
        }
        let Some(host_pubkey) = grant.host_pubkey else {
            bail!(
                "{device} has not published an SSH host key, so this connection cannot be \
                 verified.\nRefusing rather than trusting it on first use. The device needs \
                 an agent that has had SSH enabled at least once (rc.444+)."
            );
        };
        if let Some(bridge) = grant.shared_bridge {
            crate::ssh_config::record_verified_host_key(
                &bridge.device_id,
                device,
                None,
                crate::ssh_config::DEFAULT_SSH_PORT,
                &host_pubkey,
            );
            return Ok(Self::Shared {
                host_pubkey,
                bridge,
                key,
            });
        }
        let socks_port = target.require_overlay_socks()?;
        let (address, port) = match (grant.address, grant.port) {
            (Some(a), Some(p)) => (a, p),
            _ => bail!("the server did not say where to dial and gave no reason"),
        };
        crate::ssh_config::record_verified_host_key(
            &node,
            device,
            Some(&address),
            port,
            &host_pubkey,
        );
        let front = if socks_port.is_some() {
            Some(tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?)
        } else {
            None
        };
        let (ssh_address, ssh_port) = match &front {
            Some(listener) => ("127.0.0.1".to_string(), listener.local_addr()?.port()),
            None => (address.clone(), port),
        };
        let dir = PrivateDir::new().context("creating a private directory for the session")?;
        write_private(
            &dir.path().join("id"),
            key.to_openssh(ssh_key::LineEnding::LF)?.as_bytes(),
        )
        .context("writing the session key")?;
        write_private(
            &dir.path().join("known_hosts"),
            format!("[{ssh_address}]:{ssh_port} {host_pubkey}\n").as_bytes(),
        )
        .context("writing known_hosts")?;
        let (mux_socket, mux_persist_secs) =
            resolve_mux_socket(&node, requested_user.unwrap_or(SSH_USER), session_secs);
        Ok(Self::Overlay(Grant {
            dir,
            ssh_address,
            ssh_port,
            front,
            socks_port,
            address,
            port,
            mux_socket,
            mux_persist_secs,
        }))
    }
}

/// One connection's worth of grant: a single-use identity, the place to dial,
/// and the host key that must answer, written where only this user can read
/// them. Dropping it removes the key.
struct Grant {
    dir: PrivateDir,
    ssh_address: String,
    ssh_port: u16,
    /// A netstack-only node: the loopback listener this client dials, bridged
    /// through the daemon's SOCKS front to `address:port`.
    front: Option<tokio::net::TcpListener>,
    socks_port: Option<u16>,
    address: String,
    port: u16,
    /// Unix-only ControlMaster socket path (skipped on Windows OpenSSH).
    mux_socket: Option<PathBuf>,
    mux_persist_secs: u64,
}

impl Grant {
    fn client_options_for_args(&self, user_args: &[String]) -> Vec<std::ffi::OsString> {
        let include_mux = !user_overrides_mux(user_args);
        self.build_client_options(include_mux)
    }

    fn build_client_options(&self, include_mux: bool) -> Vec<std::ffi::OsString> {
        let kh = self.dir.path().join("known_hosts");
        let mut opts: Vec<std::ffi::OsString> = vec![
            // The grant supplies this session's settings. Ignore ambient config,
            // including system Includes that the current user cannot read.
            "-F".into(),
            "none".into(),
            "-i".into(),
            self.dir.path().join("id").into_os_string(),
            "-o".into(),
            format!("UserKnownHostsFile={}", kh.display()).into(),
            // Verify, never prompt: we just wrote the expected key.
            "-o".into(),
            "StrictHostKeyChecking=yes".into(),
            // Offer ONLY our session key. Without this, ssh also tries every key
            // in the agent and ~/.ssh, and a device with an authorized_keys entry
            // could authenticate a session the grant never covered.
            "-o".into(),
            "IdentitiesOnly=yes".into(),
            "-o".into(),
            "IdentityAgent=none".into(),
            // A grant authenticates exactly one key; a password prompt could only
            // ever be a wrong turn, so there is never one.
            "-o".into(),
            "PasswordAuthentication=no".into(),
            "-o".into(),
            "KbdInteractiveAuthentication=no".into(),
        ];
        if include_mux && let Some(sock) = &self.mux_socket {
            opts.extend([
                "-o".into(),
                "ControlMaster=auto".into(),
                "-o".into(),
                format!("ControlPersist={}s", self.mux_persist_secs).into(),
                "-o".into(),
                format!("ControlPath={}", sock.display()).into(),
            ]);
        }
        opts
    }

    /// Run `cmd` and the bridge it may need; answer the client's exit code.
    async fn launch(self, program: &str, mut cmd: tokio::process::Command) -> Result<i32> {
        let child = cmd.kill_on_drop(true).spawn();
        let mut child = match child {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!(
                    "no `{program}` client found on this machine. MeshHarbor uses the system \
                     OpenSSH client for the session itself.\nInstall it (Windows: \
                     `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`; \
                     Linux/macOS: your distribution's openssh-client)."
                );
            }
            Err(e) => return Err(anyhow!("could not start {program}: {e}")),
        };
        let Self {
            dir,
            front,
            socks_port,
            address,
            port,
            ..
        } = self;
        let has_bridge = front.is_some() && socks_port.is_some();
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let bridge_guard = BridgeGuard(cancel_tx);
        let bridge = async {
            match (front, socks_port) {
                (Some(front), Some(socks)) => {
                    socks_bridge(front, socks, &address, port, BridgeCancel(cancel_rx)).await
                }
                _ => std::future::pending::<Result<()>>().await,
            }
        };
        let mut bridge_fut = std::pin::pin!(bridge);
        let status = tokio::select! {
            status = child.wait() => {
                drop(bridge_guard);
                if has_bridge {
                    let _ = bridge_fut.await;
                }
                status.with_context(|| format!("waiting for {program}"))?
            }
            result = &mut bridge_fut => {
                if let Err(error) = result {
                    let _ = child.kill().await;
                    return Err(error);
                }
                child.wait().await.with_context(|| format!("waiting for {program} after bridge closed"))?
            }
        };

        // `dir` drops here, taking the key with it.
        drop(dir);
        Ok(status
            .code()
            .unwrap_or(if status.success() { 0 } else { 1 }))
    }
}

fn user_overrides_mux(args: &[String]) -> bool {
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--" {
            break;
        }
        if arg == "-S" || arg.starts_with("-S") || arg == "-O" || arg.starts_with("-O") {
            return true;
        }
        if arg == "-o" {
            if let Some(val) = it.next() {
                let lc = val.to_ascii_lowercase();
                if lc.starts_with("controlmaster")
                    || lc.starts_with("controlpath")
                    || lc.starts_with("controlpersist")
                {
                    return true;
                }
            }
        } else if let Some(rest) = arg.strip_prefix("-o") {
            let lc = rest.to_ascii_lowercase();
            if lc.starts_with("controlmaster")
                || lc.starts_with("controlpath")
                || lc.starts_with("controlpersist")
            {
                return true;
            }
        }
    }
    false
}

fn mux_enabled_by_env() -> bool {
    if let Ok(v) = std::env::var("MESHHARBOR_SSH_MUX") {
        let t = v.trim();
        return !(t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("off"));
    }
    true
}

#[cfg(unix)]
fn default_mux_dir() -> Option<PathBuf> {
    if let Ok(override_dir) = std::env::var("MESHHARBOR_SSH_MUX_DIR")
        && !override_dir.trim().is_empty()
    {
        return Some(PathBuf::from(override_dir.trim()));
    }
    directories::BaseDirs::new().map(|b| b.home_dir().join(".cache").join("meshharbor").join("ssh-mux"))
}

#[cfg(unix)]
fn resolve_mux_socket(
    device_id: &str,
    requested_user: &str,
    session_secs: u64,
) -> (Option<PathBuf>, u64) {
    if !mux_enabled_by_env() {
        return (None, 0);
    }
    let Some(dir) = default_mux_dir() else {
        return (None, 0);
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    resolve_mux_socket_in(&dir, device_id, requested_user, session_secs, now_secs)
}

#[cfg(not(unix))]
fn resolve_mux_socket(
    _device_id: &str,
    _requested_user: &str,
    _session_secs: u64,
) -> (Option<PathBuf>, u64) {
    (None, 0)
}

#[cfg(unix)]
fn resolve_mux_socket_in(
    dir: &Path,
    device_id: &str,
    requested_user: &str,
    session_secs: u64,
    now_secs: u64,
) -> (Option<PathBuf>, u64) {
    use std::os::unix::fs::PermissionsExt;

    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return (None, 0);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::create_dir_all(dir).is_err() {
                return (None, 0);
            }
        }
        Err(_) => return (None, 0),
    }
    if std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).is_err() {
        return (None, 0);
    }

    prune_expired_mux_sockets(dir, now_secs);

    let effective_session_secs = if session_secs == 0 {
        12 * 3600
    } else {
        session_secs.min(12 * 3600)
    };
    let persist_secs = effective_session_secs.min(120).max(1);
    let bucket = now_secs / persist_secs;
    let bucket_expires = (bucket + 1).saturating_mul(persist_secs);

    let mut hasher = Sha256::new();
    hasher.update(device_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(requested_user.as_bytes());
    hasher.update(b"\0");
    hasher.update(bucket.to_le_bytes());
    let digest = hasher.finalize();
    let tag = hex::encode(&digest[..8]);

    let sock_path = dir.join(format!("m-{bucket_expires}-{tag}.sock"));
    if sock_path.as_os_str().len() > 96 {
        return (None, 0);
    }
    (Some(sock_path), persist_secs)
}

#[cfg(unix)]
fn prune_expired_mux_sockets(dir: &Path, now_secs: u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix("m-")
            && let Some((exp_str, _)) = rest.split_once('-')
            && let Ok(exp) = exp_str.parse::<u64>()
            && exp <= now_secs
        {
            let _ = std::fs::remove_file(ent.path());
        }
    }
}

/// `device:path` → `Some(("device", "path"))`, by OpenSSH's own rule plus
/// MeshHarbor qualified cross-tenant device selectors (`owner/device:path` and
/// `<24-hex-tid>/<24-hex-aid>:path`). A leading colon, absolute/relative local
/// path (`./x:y`, `../x:y`, `/x:y`, `~/x:y`), backslash path, multi-slash path,
/// or Windows drive (`C:\x`, `C:/x`) stays local. `[addr]:path` names a device
/// by its overlay IPv6 address.
pub(crate) fn remote_part(arg: &str) -> Option<(&str, &str)> {
    if let Some(rest) = arg.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        return after.strip_prefix(':').map(|path| (inside, path));
    }
    let colon = arg.find(':')?;
    let before = &arg[..colon];
    if before.is_empty() || before.contains('\\') {
        return None;
    }
    if cfg!(windows) && before.len() == 1 && before.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    if before.contains('/') {
        if before.starts_with('/') || before.starts_with('.') || before.starts_with('~') {
            return None;
        }
        let (left, right) = before.split_once('/')?;
        if left.is_empty()
            || right.is_empty()
            || right.contains('/')
            || left == "."
            || left == ".."
            || right == "."
            || right == ".."
            || left
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return None;
        }
    }
    Some((before, &arg[colon + 1..]))
}

/// `~/x` → `x`, `~` → `` (the home directory). The device's SFTP server
/// starts in the account's home, so a relative path IS home-relative there,
/// and this works against a server with no `expand-path` extension too.
pub(crate) fn home_relative(path: &str) -> String {
    if path == "~" {
        return String::new();
    }
    path.strip_prefix("~/").unwrap_or(path).to_string()
}

#[derive(Clone)]
struct BridgeCancel(tokio::sync::watch::Receiver<bool>);

impl BridgeCancel {
    async fn cancelled(&mut self) {
        if *self.0.borrow() {
            return;
        }
        let _ = self.0.changed().await;
    }
}

struct BridgeGuard(tokio::sync::watch::Sender<bool>);

impl Drop for BridgeGuard {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

enum BridgeConnError {
    Handshake(anyhow::Error),
    Io,
}

/// Multi-connection loopback->SOCKS5 bridge bounded by session lifetime
/// cancellation (`cancel`). Supports OpenSSH `ControlMaster`, `ProxyJump`,
/// `-D`/`-W`, and reconnects over netstack SOCKS5 without dropping the
/// listener after the first connection. Never falls back to an OS route.
async fn socks_bridge(
    listener: tokio::net::TcpListener,
    socks_port: u16,
    address: &str,
    port: u16,
    mut cancel: BridgeCancel,
) -> Result<()> {
    let mut tasks: tokio::task::JoinSet<std::result::Result<(), BridgeConnError>> =
        tokio::task::JoinSet::new();
    let target_addr = address.to_string();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                let (mut client, _) = accept_res.context("accepting local SSH client")?;
                tunnel_core::tcp_perf::tune_tcp_stream(&client, true);
                let socks_port = socks_port;
                let addr = target_addr.clone();
                let mut conn_cancel = cancel.clone();
                tasks.spawn(async move {
                    let dial_fut = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                        let mut stream = tokio::net::TcpStream::connect((
                            std::net::Ipv4Addr::LOCALHOST,
                            socks_port,
                        ))
                        .await
                        .context("connecting to the daemon's overlay SOCKS5 front")?;
                        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
                        tunnel_core::socks5::client_connect(&mut stream, &addr, port).await?;
                        Ok::<_, anyhow::Error>(stream)
                    });
                    let mut upstream = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => return Ok(()),
                        res = dial_fut => match res {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(e)) => return Err(BridgeConnError::Handshake(e)),
                            Err(_) => return Err(BridgeConnError::Handshake(anyhow!(
                                "overlay SOCKS5 connection timed out"
                            ))),
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => Ok(()),
                        res = tunnel_core::tcp_perf::copy_bidirectional_tcp_zero_copy(&mut client, &mut upstream) => {
                            if res.is_err() {
                                Err(BridgeConnError::Io)
                            } else {
                                Ok(())
                            }
                        }
                    }
                });
            }
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(Err(BridgeConnError::Handshake(err))) = joined
                    && tasks.is_empty()
                {
                    drop(listener);
                    tasks.abort_all();
                    return Err(err);
                }
            }
        }
    }

    drop(listener);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

/// `mh proxy [--grant] <host> [port]` — a stdio↔TCP pipe for OpenSSH's
/// `ProxyCommand` (and VS Code Remote-SSH / JetBrains / `git` / `rsync`).
///
/// ```text
/// Host *.mh
///   ProxyCommand mh proxy %h %p
///   Port 2222
/// ```
///
/// `%h` arrives as `corplap-3`, `corplap-3.mh`, `corplap-3.meshharbor`, or a
/// MagicDNS name; the lookup strips owned suffixes before matching. `Port 2222`
/// is meshharbor SSH's default intercept port (`2222` is also the default when
/// `[port]` is omitted).
///
/// Without `--grant`, this is TRANSPORT AND NAME RESOLUTION ONLY (keys you
/// already manage in `ssh_authorized_keys` or an OS `sshd`). With `--grant`,
/// `mh proxy` looks up your local `ssh-ed25519` key (in `ssh-agent` or
/// `~/.ssh/id_ed25519.pub`), obtains a MeshHarbor grant via the daemon, records
/// the verified host key, and proxies the authorized session.
///
/// A literal overlay IP passes straight through.
pub async fn proxy(host: &str, port: u16) -> Result<()> {
    proxy_with_options(host, port, false, false).await
}

pub async fn proxy_with_grant(host: &str, port: u16, grant: bool) -> Result<()> {
    proxy_with_options(host, port, grant, false).await
}

pub async fn proxy_with_options(
    host: &str,
    port: u16,
    grant: bool,
    no_stream_v2: bool,
) -> Result<()> {
    if grant {
        return proxy_grant(host, no_stream_v2).await;
    }

    // An address is already an answer. Only a NAME needs the daemon, so a
    // proxy to a literal address keeps working when the daemon is busy.
    let literal = host.parse::<std::net::IpAddr>().ok();
    let addr = if literal.is_some() {
        host.to_string()
    } else {
        match localclient::resolve_overlay_ip(host).await? {
            Some(ip) => ip,
            None => bail!(
                "no device named {host:?} on this mesh (or it has no overlay address). \
                 A device is matched by its bare name, as <name>.mh, <name>.meshharbor, \
                 or by its MagicDNS name; `mh peers` lists what is reachable."
            ),
        }
    };

    // T11 — a netstack node installs no OS route to the overlay, so an OS
    // connect to a mesh address leaves by the default route and times out
    // (os error 110: every `ProxyCommand mh proxy` on a netstack node failed).
    // Ask the daemon for its SOCKS5 front exactly as `mh ssh` does, for every
    // overlay destination. A non-overlay literal (an advertised subnet, or the
    // `HostName` trap below) keeps the OS route and never asks the daemon.
    let overlay_dst = literal.is_none_or(is_overlay_address);
    let socks = if overlay_dst {
        match localclient::overlay_socks_port().await {
            Ok(p) => p,
            // A literal keeps working when the daemon cannot be asked: it is
            // the old behaviour, and right for an OS-TUN node.
            Err(_) if literal.is_some() => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    if no_stream_v2 {
        let sock = dial(&addr, port, socks).await.with_context(|| {
            let hint = match literal {
                Some(ip) if !is_overlay_address(ip) => HOSTNAME_BEFORE_PERCENT_H,
                _ => "",
            };
            format!("connecting to {addr}:{port}{hint}")
        })?;
        // Nagle would add up to 40 ms to every keystroke of an interactive
        // session riding this pipe; enable TCP_NODELAY + per-socket tuning.
        tunnel_core::tcp_perf::tune_tcp_stream(&sock, true);
        return pump(sock, tokio::io::stdin(), tokio::io::stdout()).await;
    }

    let cfg = crate::ssh_config::ProxyResilienceConfig {
        enable_stream_v2: true,
        ..Default::default()
    };
    let hint = match literal {
        Some(ip) if !is_overlay_address(ip) => HOSTNAME_BEFORE_PERCENT_H,
        _ => "",
    };
    let target = format!("{addr}:{port}");
    let dial_cfg = cfg.clone();
    let dial_addr = addr.clone();
    crate::ssh_config::pump_resumable_proxy_stdio(
        &target,
        tokio::io::stdin(),
        tokio::io::stdout(),
        &cfg,
        move |_attempt| {
            let addr = dial_addr.clone();
            let cfg = dial_cfg.clone();
            async move {
                crate::ssh_config::dial_proxy_target_with_retry(&addr, port, socks, &cfg)
                    .await
                    .map_err(|e| std::io::Error::other(format!("connecting to {addr}:{port}{hint}: {e}")))
            }
        },
    )
    .await?;
    Ok(())
}

async fn proxy_grant(host: &str, no_stream_v2: bool) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && !is_overlay_address(ip)
    {
        bail!("cannot obtain a MeshHarbor grant for {ip}{HOSTNAME_BEFORE_PERCENT_H}");
    }

    let public_openssh = discover_local_ed25519_pubkey().await?;
    let target = localclient::strip_mesh_suffix(host).await;
    let resolved = localclient::ssh_target(&target).await?;
    let node = resolved.node.clone();
    let grant = localclient::ssh_session(&node, &public_openssh, 0).await?;
    if let Some(err) = grant.error {
        bail!("{err}");
    }
    let Some(host_pubkey) = grant.host_pubkey else {
        bail!(
            "{target} has not published an SSH host key, so this connection cannot be \
             verified.\nRefusing rather than trusting it on first use."
        );
    };
    if let Some(bridge) = grant.shared_bridge {
        crate::ssh_config::record_verified_host_key(
            &bridge.device_id,
            &target,
            None,
            crate::ssh_config::DEFAULT_SSH_PORT,
            &host_pubkey,
        );
        let (addr, _guard) =
            crate::share_sshcmd::open_bridge_listener(&host_pubkey, bridge, &public_openssh, 0)
                .await?;
        let sock = tokio::net::TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to shared SSH bridge on {addr}"))?;
        tunnel_core::tcp_perf::tune_tcp_stream(&sock, true);
        return pump(sock, tokio::io::stdin(), tokio::io::stdout()).await;
    }
    let socks_port = resolved.require_overlay_socks()?;
    let (address, grant_port) = match (grant.address, grant.port) {
        (Some(a), Some(p)) => (a, p),
        _ => bail!("the server did not say where to dial and gave no reason"),
    };
    crate::ssh_config::record_verified_host_key(
        &node,
        &target,
        Some(&address),
        grant_port,
        &host_pubkey,
    );

    if no_stream_v2 {
        let sock = dial(&address, grant_port, socks_port)
            .await
            .with_context(|| format!("connecting to {address}:{grant_port}"))?;
        tunnel_core::tcp_perf::tune_tcp_stream(&sock, true);
        return pump(sock, tokio::io::stdin(), tokio::io::stdout()).await;
    }

    let cfg = crate::ssh_config::ProxyResilienceConfig {
        enable_stream_v2: true,
        ..Default::default()
    };
    let target_addr = format!("{address}:{grant_port}");
    let dial_cfg = cfg.clone();
    let dial_addr = address.clone();
    crate::ssh_config::pump_resumable_proxy_stdio(
        &target_addr,
        tokio::io::stdin(),
        tokio::io::stdout(),
        &cfg,
        move |_attempt| {
            let addr = dial_addr.clone();
            let cfg = dial_cfg.clone();
            async move {
                crate::ssh_config::dial_proxy_target_with_retry(&addr, grant_port, socks_port, &cfg)
                    .await
                    .map_err(|e| {
                        std::io::Error::other(format!("connecting to {addr}:{grant_port}: {e}"))
                    })
            }
        },
    )
    .await?;
    Ok(())
}

async fn discover_local_ed25519_pubkey() -> Result<String> {
    if let Ok(env_pk) = std::env::var("MESHHARBOR_PROXY_PUBKEY")
        && let Some(valid) = crate::ssh_config::validate_openssh_pubkey(&env_pk)
        && valid.starts_with("ssh-ed25519 ")
    {
        return Ok(valid);
    }

    if let Ok(out) = tokio::process::Command::new("ssh-add").arg("-L").output().await
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(valid) = crate::ssh_config::validate_openssh_pubkey(line)
                && valid.starts_with("ssh-ed25519 ")
            {
                return Ok(valid);
            }
        }
    }

    if let Some(base) = directories::BaseDirs::new() {
        let pub_path = base.home_dir().join(".ssh").join("id_ed25519.pub");
        if let Ok(text) = tokio::fs::read_to_string(&pub_path).await {
            for line in text.lines() {
                if let Some(valid) = crate::ssh_config::validate_openssh_pubkey(line)
                    && valid.starts_with("ssh-ed25519 ")
                {
                    return Ok(valid);
                }
            }
        }
    }

    bail!(
        "`mh proxy --grant` requires a local ssh-ed25519 public key (in ssh-agent or \
         ~/.ssh/id_ed25519.pub) so OpenSSH can authenticate the grant; run \
         `ssh-keygen -t ed25519` or use `mh ssh` directly"
    )
}

/// Reach `addr:port` for [`proxy`]: through the daemon's overlay SOCKS5 front
/// when it has one (netstack mode), else by the OS route (OS TUN). Like
/// [`socks_bridge`], a SOCKS failure never falls back to an OS route — on a
/// netstack node that route leads off the mesh.
async fn dial(addr: &str, port: u16, socks: Option<u16>) -> Result<tokio::net::TcpStream> {
    use tokio::net::TcpStream;
    let Some(socks_port) = socks else {
        let stream = TcpStream::connect((addr, port)).await?;
        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
        return Ok(stream);
    };
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, socks_port))
            .await
            .context("connecting to the daemon's overlay SOCKS5 front")?;
        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
        tunnel_core::socks5::client_connect(&mut stream, addr, port).await?;
        Ok::<_, anyhow::Error>(stream)
    })
    .await
    .context("overlay SOCKS5 connection timed out")?
}

/// Appended to a failed connect when `%h` was an address the mesh does not
/// own. The trap it names cost a field session several minutes (#1573):
/// OpenSSH applies a `HostName` line BEFORE substituting `%h`, so an existing
/// `Host zeus / HostName <public ip>` block hands the ProxyCommand the PUBLIC
/// address. What surfaces is a bare `actively refused` / `timed out` that
/// names no host and reads exactly like a broken overlay.
const HOSTNAME_BEFORE_PERCENT_H: &str = " (not a mesh overlay address — if you \
     meant a device by name, check ssh_config for a `HostName` line: OpenSSH \
     substitutes it into %h before running the ProxyCommand, so the name \
     never reached meshharbor)";

/// Whether `ip` lies in the overlay's own space: IPv4 `100.64.0.0/10`, which
/// every tenant's block is carved from, or the derived IPv6
/// `fd72:6f6f:6d6c::/48`. Only ever used to decide whether a failed connect
/// deserves [`HOSTNAME_BEFORE_PERCENT_H`] — never to refuse an address, since
/// a literal outside the overlay can be legitimate (an advertised subnet).
fn is_overlay_address(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd72 && s[1] == 0x6f6f && s[2] == 0x6d6c
        }
    }
}

/// Splice `input`→socket→`output` until the PEER closes.
///
/// Split out from [`proxy`] so the EOF semantics below are testable without a
/// real stdin — they are the whole substance of this function, and they are
/// easy to get wrong in a way no interactive session reveals.
///
/// ⚠️ **Input EOF half-closes; it does NOT end the proxy.** The obvious
/// `select!` over both directions — first one to finish wins — looks right and
/// breaks every non-interactive use: `scp`, `rsync` and `ssh host cmd` all
/// close stdin immediately, so the proxy would tear the connection down before
/// the peer's first byte arrived. (Caught in the field on rc.447: piping
/// `echo |` into the proxy returned an empty banner instead of the target's
/// `SSH-2.0-…`.) Correct behaviour is netcat's: on input EOF send FIN and keep
/// draining, then exit when the peer closes.
/// Copy `reader` → `writer` in sized chunks, flushing after each write so
/// short binary frames without newlines (such as OpenSSH KEX/handshake
/// packets) never stall inside buffered sinks like `tokio::io::stdout()`.
async fn copy_flushing<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf_cap: usize,
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = vec![0u8; buf_cap.max(1)];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            writer.flush().await?;
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        total += n as u64;
    }
}

async fn pump<I, O>(sock: tokio::net::TcpStream, mut input: I, mut output: O) -> Result<()>
where
    I: tokio::io::AsyncRead + Unpin + Send + 'static,
    O: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let buf_cap = tunnel_core::tcp_perf::adaptive_copy_buf_size();
    let (mut sr, mut sw) = sock.into_split();

    let up = tokio::spawn(async move {
        // Errors here are the ordinary way a session ends (the peer resets, we
        // are killed mid-write); the downstream copy is what decides the exit
        // status, so nothing is gained by surfacing them twice.
        let _ = copy_flushing(&mut input, &mut sw, buf_cap).await;
        let _ = sw.shutdown().await;
    });

    let r = copy_flushing(&mut sr, &mut output, buf_cap)
        .await
        .context("peer → output");
    let _ = output.flush().await;
    // The uploader may still be parked on a read that will never complete
    // (an interactive stdin nobody is typing into). The session is over.
    up.abort();
    r?;
    Ok(())
}

pub(crate) fn mint_session_key() -> Result<ssh_key::PrivateKey> {
    use ssh_key::private::{Ed25519Keypair, PrivateKey};
    // Seeded from the OS CSPRNG and constructed from the bytes rather than an
    // RNG-generic API, for the same reason the agent's host-key mint does it
    // this way: no need to agree with anyone about `rand_core` generations.
    let seed: [u8; 32] = rand::random();
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    key.set_comment("meshharbor-session");
    Ok(key)
}

/// A directory only the current user can enter, removed on drop.
pub(crate) struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self> {
        Self::named("meshharbor-ssh")
    }

    /// FR-90 P3-9-2b — one whose name starts `prefix-`, for `meshharbor
    /// connect`'s files too.
    pub(crate) fn named(prefix: &str) -> Result<Self> {
        // Name from the OS CSPRNG, not the pid or the clock: a predictable
        // name in a shared /tmp is how someone pre-creates the path.
        let nonce: u128 = rand::random();
        let dir = std::env::temp_dir().join(format!("{prefix}-{nonce:032x}"));
        // Sets 0700 on Unix and a protected single-ACE owner-only DACL on
        // Windows (stripping inherited %TEMP% ACEs that OpenSSH rejects).
        meshharbor_node_core::pty_resume::proof::create_private_dir_exclusive(&dir)?;
        Ok(Self(dir))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        // Best effort: a leftover key in a 0700 dir is bad, but panicking in
        // a destructor while the user is reading their session output is
        // worse. The key is single-use and already expired by now anyway.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write owner-only. On Unix the mode is set BEFORE any bytes land (`0600 | O_NOFOLLOW`);
/// on Windows the file is created with `CREATE_NEW` and a protected owner-only
/// `SECURITY_DESCRIPTOR` (stripping inherited `%TEMP%` ACEs that Win32-OpenSSH
/// rejects as `UNPROTECTED PRIVATE KEY FILE`).
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    meshharbor_node_core::pty_resume::proof::create_private_file_exclusive(path, bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn netstack_bridge_keeps_the_reply_after_client_eof() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = front.local_addr().unwrap();
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let bridge_guard = BridgeGuard(cancel_tx);
        let bridge = socks_bridge(
            front,
            socks_port,
            "100.64.0.9",
            2222,
            BridgeCancel(cancel_rx),
        );
        let server = async {
            let (mut stream, _) = socks.accept().await.unwrap();
            assert_eq!(
                tunnel_core::socks5::accept_connect(&mut stream)
                    .await
                    .unwrap(),
                ("100.64.0.9".into(), 2222)
            );
            tunnel_core::socks5::reply(&mut stream, tunnel_core::socks5::REP_SUCCESS).await;
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"request");
            stream.write_all(b"SSH-reply").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let client = async {
            let mut stream = TcpStream::connect(local).await.unwrap();
            stream.write_all(b"request").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"SSH-reply");
            drop(bridge_guard);
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (bridge, (), ()) = tokio::join!(bridge, server, client);
            bridge.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn netstack_bridge_supports_multiple_concurrent_and_sequential_connections() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = front.local_addr().unwrap();
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let bridge_guard = BridgeGuard(cancel_tx);

        let server = async {
            for _ in 0..3u8 {
                let (mut stream, _) = socks.accept().await.unwrap();
                assert_eq!(
                    tunnel_core::socks5::accept_connect(&mut stream)
                        .await
                        .unwrap(),
                    ("100.64.0.9".into(), 2222)
                );
                tunnel_core::socks5::reply(&mut stream, tunnel_core::socks5::REP_SUCCESS).await;
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    stream.read_to_end(&mut buf).await.unwrap();
                    assert_eq!(buf.len(), 1);
                    let upper = buf[0].to_ascii_uppercase();
                    stream.write_all(&[upper]).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
        };

        let clients = async {
            // 2 concurrent connections (e.g. ProxyJump + ControlMaster)
            let mut c1 = TcpStream::connect(local).await.unwrap();
            let mut c2 = TcpStream::connect(local).await.unwrap();
            c1.write_all(b"a").await.unwrap();
            c1.shutdown().await.unwrap();
            c2.write_all(b"b").await.unwrap();
            c2.shutdown().await.unwrap();
            let mut r1 = Vec::new();
            let mut r2 = Vec::new();
            c1.read_to_end(&mut r1).await.unwrap();
            c2.read_to_end(&mut r2).await.unwrap();
            assert_eq!(r1, b"A");
            assert_eq!(r2, b"B");

            // 1 sequential reconnect on the same bridge
            let mut c3 = TcpStream::connect(local).await.unwrap();
            c3.write_all(b"c").await.unwrap();
            c3.shutdown().await.unwrap();
            let mut r3 = Vec::new();
            c3.read_to_end(&mut r3).await.unwrap();
            assert_eq!(r3, b"C");

            drop(bridge_guard);
        };

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (bridge, (), ()) = tokio::join!(
                socks_bridge(front, socks_port, "100.64.0.9", 2222, BridgeCancel(cancel_rx)),
                server,
                clients
            );
            bridge.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn netstack_bridge_does_not_dial_the_os_target_after_socks_rejection() {
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        };
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = trap.local_addr().unwrap().port();
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = front.local_addr().unwrap();
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let server = async {
                let (mut stream, _) = socks.accept().await.unwrap();
                assert_eq!(
                    tunnel_core::socks5::accept_connect(&mut stream)
                        .await
                        .unwrap(),
                    ("127.0.0.1".into(), target)
                );
                tunnel_core::socks5::reply(&mut stream, tunnel_core::socks5::REP_GENERAL_FAILURE)
                    .await;
            };
            let client = async {
                let mut stream = TcpStream::connect(local).await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let (bridge, (), ()) = tokio::join!(
                socks_bridge(
                    front,
                    socks_port,
                    "127.0.0.1",
                    target,
                    BridgeCancel(cancel_rx)
                ),
                server,
                client
            );
            assert!(bridge.is_err());
        })
        .await
        .unwrap();
        assert_eq!(
            trap.into_std().unwrap().accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn cancelling_the_netstack_bridge_closes_all_owned_sockets() {
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = front.local_addr().unwrap();
            let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socks_port = socks.local_addr().unwrap().port();
            let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let bridge = tokio::spawn(async move {
                socks_bridge(
                    front,
                    socks_port,
                    "100.64.0.9",
                    2222,
                    BridgeCancel(cancel_rx),
                )
                .await
            });
            let mut client = TcpStream::connect(local).await.unwrap();
            let (mut upstream, _) = socks.accept().await.unwrap();
            let mut greeting = [0; 3];
            upstream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            bridge.abort();
            assert!(bridge.await.unwrap_err().is_cancelled());
            assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(TcpStream::connect(local).await.is_err());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn t11_proxy_dial_on_a_netstack_node_goes_through_the_socks_front() {
        // T11: on a netstack node `mh proxy` dialled the overlay address by the
        // OS route, which does not exist there, so every `ProxyCommand mh
        // proxy` timed out. With the daemon's front known, the dial must ask
        // the front for the overlay target and carry bytes over it.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let server = async {
                let (mut s, _) = socks.accept().await.unwrap();
                assert_eq!(
                    tunnel_core::socks5::accept_connect(&mut s).await.unwrap(),
                    ("100.64.0.9".into(), 2222)
                );
                tunnel_core::socks5::reply(&mut s, tunnel_core::socks5::REP_SUCCESS).await;
                s.write_all(b"SSH-2.0-t11\r\n").await.unwrap();
            };
            let (mut stream, ()) = tokio::join!(
                async { dial("100.64.0.9", 2222, Some(socks_port)).await.unwrap() },
                server
            );
            let mut banner = [0u8; 13];
            stream.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-2.0-t11\r\n");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn t11_proxy_dial_never_falls_back_to_the_os_route_after_a_socks_refusal() {
        use tokio::net::TcpListener;
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = trap.local_addr().unwrap().port();
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let server = async {
                let (mut s, _) = socks.accept().await.unwrap();
                let _ = tunnel_core::socks5::accept_connect(&mut s).await.unwrap();
                tunnel_core::socks5::reply(&mut s, tunnel_core::socks5::REP_GENERAL_FAILURE).await;
            };
            let (res, ()) = tokio::join!(dial("127.0.0.1", target, Some(socks_port)), server);
            assert!(res.is_err(), "a refused SOCKS CONNECT must fail the dial");
        })
        .await
        .unwrap();
        assert_eq!(
            trap.into_std().unwrap().accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the OS route must not be tried after the front refused"
        );
    }

    #[tokio::test]
    async fn proxy_reports_an_unknown_name_instead_of_dialling_something() {
        // The failure this prevents: treating an unresolvable name as a
        // hostname and letting the OS resolver find SOMETHING — a LAN box, a
        // search-domain match, a wildcard DNS answer. A mesh name that is not
        // on the mesh must be an error, not a different destination.
        //
        // No daemon is running under test, so this exercises the same refusal
        // path a live-but-unknown name takes: it must fail, and never reach a
        // connect() to an OS-resolved host.
        let err = proxy("definitely-not-a-device-9f3a", 22)
            .await
            .expect_err("an unknown name must not resolve to anything");
        let msg = format!("{err:#}");
        assert!(
            !msg.contains("Name or service not known") && !msg.contains("nodename nor servname"),
            "the OS resolver must never see a mesh name: {msg}"
        );
    }

    #[tokio::test]
    async fn already_closed_input_still_delivers_the_peers_reply() {
        // The rc.447 bug, in one test. `scp`, `rsync` and `ssh host cmd` all
        // present an input that is EOF straight away; a proxy that treats
        // "input finished" as "session finished" tears the connection down
        // before the peer's banner arrives and the tool sees an empty stream.
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // Speak first, like a real sshd, and only then close.
            s.write_all(b"SSH-2.0-MeshHarborTest\r\n").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let input = std::io::Cursor::new(Vec::new()); // EOF immediately
        let mut out: Vec<u8> = Vec::new();
        pump(sock, input, &mut out).await.unwrap();

        assert_eq!(
            String::from_utf8_lossy(&out),
            "SSH-2.0-MeshHarborTest\r\n",
            "input EOF must half-close, not abandon the peer's reply"
        );
    }

    #[tokio::test]
    async fn input_reaches_the_peer_and_eof_is_seen_as_eof() {
        // The other half: the peer must actually receive what we sent AND see
        // a clean FIN, or an `scp` upload would hang waiting for more.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            // Returns only on EOF — so this hanging means no FIN was sent.
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(b"ack").await.unwrap();
            s.shutdown().await.unwrap();
            got
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let mut out: Vec<u8> = Vec::new();
        pump(sock, std::io::Cursor::new(b"hello".to_vec()), &mut out)
            .await
            .unwrap();

        assert_eq!(echo.await.unwrap(), b"hello", "the peer must receive input");
        assert_eq!(&out, b"ack", "and its answer must reach the output");
    }

    #[tokio::test]
    async fn pump_flushes_short_binary_frame_to_buffered_output_without_eof() {
        // Regression test for P0 #6: `tokio::io::stdout()` wraps Rust's
        // line-buffered `std::io::Stdout` (`LineWriter`). A short binary SSH
        // handshake/KEX frame without a newline or EOF must be flushed to the
        // buffered sink immediately instead of stalling while the socket stays
        // open waiting for the client's reply.
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, duplex};
        use tokio::net::{TcpListener, TcpStream};

        const BINARY_FRAME: [u8; 17] = [
            0x00, 0x00, 0x00, 0x0c, 0x06, 0x14, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07,
        ];
        const CLIENT_REPLY: [u8; 5] = [0x15, 0x00, 0x01, 0x02, 0x03];

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let peer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // Send a 17-byte binary frame with no newline and keep the socket
            // open until the client replies (exact SSH handshake flow).
            s.write_all(&BINARY_FRAME).await.unwrap();
            let mut reply = [0u8; CLIENT_REPLY.len()];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, CLIENT_REPLY);
            s.shutdown().await.unwrap();
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let (mut in_w, in_r) = duplex(4096);
        let (out_w, mut out_r) = duplex(4096);
        let buffered_out = BufWriter::with_capacity(4096, out_w);

        let pump_task = tokio::spawn(async move { pump(sock, in_r, buffered_out).await });

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut got = [0u8; BINARY_FRAME.len()];
            out_r.read_exact(&mut got).await.unwrap();
            assert_eq!(
                got, BINARY_FRAME,
                "17-byte binary frame must arrive immediately without closing the socket"
            );

            // Socket is still open; send binary reply back to unblock peer EOF.
            in_w.write_all(&CLIENT_REPLY).await.unwrap();
            peer.await.unwrap();
            pump_task.await.unwrap().unwrap();
        })
        .await
        .expect("short binary frame must not stall in buffered output");
    }

    /// A loopback port nothing listens on: bound to learn a free number, then
    /// released, so a connect to it is REFUSED at once.
    ///
    /// ⚠️ Not a fixed "surely closed" port. These tests used `:9` (discard),
    /// and under WSL a connect to `127.0.0.1:9` is not refused — it hangs
    /// until the SYN-retry budget runs out, ~134 s per test, while a
    /// just-freed ephemeral port is refused in single-digit ms (measured).
    async fn refusing_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn proxy_takes_a_literal_address_without_asking_the_daemon() {
        // Nothing listens on the port, so this fails at CONNECT — which is
        // the point: it got past resolution without a daemon, proving an
        // address short-circuits the lookup.
        let port = refusing_port().await;
        let err = proxy("127.0.0.1", port)
            .await
            .expect_err("nothing listens on the freed port");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("connecting to 127.0.0.1:{port}")),
            "a literal address must go straight to connect, got: {msg}"
        );
    }

    #[tokio::test]
    async fn a_failed_connect_to_a_non_mesh_literal_names_the_hostname_trap() {
        // #1573: `Host zeus / HostName <public ip>` hands the ProxyCommand the
        // PUBLIC address, and the bare connect error named no host at all —
        // it read as a broken overlay for several minutes in the field.
        let err = proxy("127.0.0.1", refusing_port().await)
            .await
            .expect_err("nothing listens on the freed port");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("`HostName` line"),
            "a non-mesh literal must point at the HostName trap, got: {msg}"
        );
    }

    #[test]
    fn overlay_space_is_the_cgnat_slash_ten_and_the_derived_ula() {
        let yes = [
            "100.64.0.1",
            "100.65.4.2", // a carved tenant block
            "100.127.255.254",
            "fd72:6f6f:6d6c::6441:402",
        ];
        let no = [
            "100.63.255.255",
            "100.128.0.1",
            "203.0.113.7",
            "127.0.0.1",
            "192.168.1.10",
            "fd72:6f6f:6d6d::1",
            "::1",
        ];
        for a in yes {
            assert!(is_overlay_address(a.parse().unwrap()), "{a} is overlay");
        }
        for a in no {
            assert!(!is_overlay_address(a.parse().unwrap()), "{a} is not");
        }
    }

    #[test]
    fn a_session_key_is_ed25519_and_parses_as_a_client_would() {
        let key = mint_session_key().unwrap();
        let line = key.public_key().to_openssh().unwrap();
        assert!(line.starts_with("ssh-ed25519 "), "got {line}");
        let parsed = ssh_key::PublicKey::from_openssh(&line).unwrap();
        assert_eq!(parsed.key_data(), key.public_key().key_data());
    }

    #[test]
    fn every_session_key_is_distinct() {
        // The grant is bound to this key and single-use; reuse across
        // sessions would turn a captured public key into a replay target.
        let a = mint_session_key()
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap();
        let b = mint_session_key()
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn the_private_dir_is_owner_only_and_vanishes() {
        let path;
        {
            let d = PrivateDir::new().unwrap();
            path = d.path().to_path_buf();
            assert!(path.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o700, "temp dir must be owner-only");
            }
        }
        assert!(
            !path.exists(),
            "the key directory must not outlive the session"
        );
    }

    #[test]
    fn a_written_key_is_not_readable_by_anyone_else() {
        let d = PrivateDir::new().unwrap();
        let p = d.path().join("id");
        write_private(&p, b"secret").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "ssh refuses a loose key, and rightly");
        }
        // create_new: a pre-existing path is an error, never a silent
        // overwrite of something we did not create.
        assert!(write_private(&p, b"again").is_err());
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_ssh_target_supports_user_at_device_and_rejects_injection() {
        assert_eq!(
            parse_ssh_target("devbox").unwrap(),
            SshTarget {
                requested_user: None,
                device: "devbox",
            }
        );
        assert_eq!(
            parse_ssh_target("alice@devbox").unwrap(),
            SshTarget {
                requested_user: Some("alice"),
                device: "devbox",
            }
        );
        assert_eq!(
            parse_ssh_target("alice@corp.example@Office PC").unwrap(),
            SshTarget {
                requested_user: Some("alice@corp.example"),
                device: "Office PC",
            }
        );
        assert_eq!(
            parse_ssh_target("alice@[fd72:6f6f:6d6c::1]").unwrap(),
            SshTarget {
                requested_user: Some("alice"),
                device: "fd72:6f6f:6d6c::1",
            }
        );
        assert_eq!(
            parse_ssh_target("chentaocao/cs9242a").unwrap(),
            SshTarget {
                requested_user: None,
                device: "chentaocao/cs9242a",
            }
        );
        assert_eq!(
            parse_ssh_target("root@chentaocao/cs9242a").unwrap(),
            SshTarget {
                requested_user: Some("root"),
                device: "chentaocao/cs9242a",
            }
        );
        assert_eq!(
            parse_ssh_target("alice@example.org/cs9242a").unwrap(),
            SshTarget {
                requested_user: None,
                device: "alice@example.org/cs9242a",
            }
        );
        assert_eq!(
            parse_ssh_target("root@alice@example.org/cs9242a").unwrap(),
            SshTarget {
                requested_user: Some("root"),
                device: "alice@example.org/cs9242a",
            }
        );
        for bad in [
            "",
            "   ",
            "@devbox",
            "alice@",
            "-oProxyCommand=evil@devbox",
            "alice bob@devbox",
            "alice\n@devbox",
            "alice/bob@devbox",
        ] {
            assert!(parse_ssh_target(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[cfg(unix)]
    #[test]
    fn mux_socket_pool_is_keyed_private_and_prunes_expired_buckets() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let mux_dir = tmp.path().join("ssh-mux");

        std::fs::create_dir_all(&mux_dir).unwrap();
        let expired = mux_dir.join("m-100-deadbeefdeadbeef.sock");
        let live = mux_dir.join("m-9999999999-cafebabecafebabe.sock");
        std::fs::write(&expired, b"").unwrap();
        std::fs::write(&live, b"").unwrap();

        let (p_alice_1, ttl_1) = resolve_mux_socket_in(&mux_dir, "dev1", "alice", 0, 1_000);
        let (p_alice_2, _) = resolve_mux_socket_in(&mux_dir, "dev1", "alice", 0, 1_050);
        let (p_bob, _) = resolve_mux_socket_in(&mux_dir, "dev1", "bob", 0, 1_000);
        let (p_other_dev, _) = resolve_mux_socket_in(&mux_dir, "dev2", "alice", 0, 1_000);
        let (p_next_bucket, _) = resolve_mux_socket_in(&mux_dir, "dev1", "alice", 0, 1_200);
        let (p_short_ttl, ttl_short) = resolve_mux_socket_in(&mux_dir, "dev1", "alice", 30, 1_000);

        assert_eq!(ttl_1, 120);
        assert_eq!(ttl_short, 30);
        assert!(p_alice_1.is_some());
        assert_eq!(p_alice_1, p_alice_2, "same bucket + user + device shares socket");
        assert_ne!(p_alice_1, p_bob, "different user must not share mux socket");
        assert_ne!(p_alice_1, p_other_dev, "different device must not share mux socket");
        assert_ne!(p_alice_1, p_next_bucket, "new expiry bucket must rotate mux socket");
        assert!(p_short_ttl.is_some());
        assert!(!expired.exists(), "expired mux socket must be pruned");
        assert!(live.exists(), "unexpired mux socket must stay");
        let mode = std::fs::metadata(&mux_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn remote_part_reads_operands_by_openssh_rules() {
        assert_eq!(remote_part("box:/tmp/x"), Some(("box", "/tmp/x")));
        assert_eq!(remote_part("box:"), Some(("box", "")));
        assert_eq!(
            remote_part("chentaocao/cs9242a:/tmp/x"),
            Some(("chentaocao/cs9242a", "/tmp/x"))
        );
        assert_eq!(
            remote_part("6b2124830c89c89734166720/6b2127850c89c89734166727:/tmp/x"),
            Some((
                "6b2124830c89c89734166720/6b2127850c89c89734166727",
                "/tmp/x"
            ))
        );
        assert_eq!(remote_part("./a:b"), None, "a relative path with colon is local");
        assert_eq!(remote_part("../a:b"), None);
        assert_eq!(remote_part("/abs/a:b"), None);
        assert_eq!(remote_part("~/a:b"), None);
        assert_eq!(remote_part("a/b/c:d"), None);
        assert_eq!(remote_part(":x"), None);
        assert_eq!(remote_part("plain.txt"), None);
        assert_eq!(remote_part("[2001:db8::5]:/x"), Some(("2001:db8::5", "/x")));
        #[cfg(windows)]
        assert_eq!(remote_part(r"C:\Users\me\a.txt"), None, "a drive is local");
    }

    #[test]
    fn user_overrides_mux_detects_explicit_control_flags() {
        assert!(!user_overrides_mux(&args(&["-v", "uptime"])));
        assert!(user_overrides_mux(&args(&["-S", "none"])));
        assert!(user_overrides_mux(&args(&["-o", "ControlMaster=no"])));
        assert!(user_overrides_mux(&args(&["-oControlPath=none"])));
    }

    #[test]
    fn user_at_device_routes_through_builtin_durable_ssh_v2() {
        let bare = parse_ssh_target("gpu-box").unwrap();
        let with_user = parse_ssh_target("alice@gpu-box").unwrap();
        assert!(
            should_use_builtin_durable_route(&bare, &[], false, true).is_some(),
            "mh ssh B must use built-in durable SSH v2"
        );
        assert!(
            should_use_builtin_durable_route(&with_user, &[], false, true).is_some(),
            "mh ssh user@B must ALSO use built-in durable SSH v2 (regression guard)"
        );
        assert!(
            should_use_builtin_durable_route(&with_user, &args(&["-t", "htop"]), false, true)
                .is_some(),
            "mh ssh user@B -t htop must use built-in durable SSH v2"
        );
        assert!(
            should_use_builtin_durable_route(&with_user, &[], true, true).is_none(),
            "--no-resume must bypass built-in durable SSH"
        );
        assert!(
            should_use_builtin_durable_route(&with_user, &[], false, false).is_none(),
            "non-TTY stdin must use classic OpenSSH"
        );
    }
}
