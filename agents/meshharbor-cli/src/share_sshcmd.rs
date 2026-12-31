// SPDX-License-Identifier: MPL-2.0
//! Isolated single-device SSH bridge runner for cross-account device shares.
//!
//! Invoked transparently by `mh ssh <device>` and `mh proxy --grant <device>`
//! whenever the local daemon's `SshSession` response carries a server-minted
//! single-use `LocalSharedSshBridge` ticket. Never performs overlay routing,
//! enrollment, or arbitrary TCP forwarding.

use anyhow::{Context, Result, bail};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tunnel_core::localapi::{LocalSharedSshBridge, LocalSshBridgeKind};

const RETURN_CONTEXT_ENV: &str = "MESHHARBOR_RETURN_CONTEXT";
const RETURN_SERVER_ENV: &str = "MESHHARBOR_RETURN_SERVER";

/// Drop guard that aborts the background shared-SSH bridge transport task.
pub(crate) struct BridgeTransportGuard(tokio::task::JoinHandle<Result<tunnel_core::driver::SessionOutcome>>);

impl Drop for BridgeTransportGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn validate_host_pubkey(host_pubkey: &str) -> Result<ssh_key::PublicKey> {
    if host_pubkey.len() > 1024 || host_pubkey.chars().any(char::is_control) {
        bail!("Invalid SSH host key");
    }
    let host = ssh_key::PublicKey::from_openssh(host_pubkey)
        .map_err(|_| anyhow::anyhow!("Invalid SSH host key"))?;
    if host.algorithm() != ssh_key::Algorithm::Ed25519 {
        bail!("device SSH host key is not Ed25519");
    }
    Ok(host)
}

fn validate_share_account(account: &str) -> Result<&str> {
    let trimmed = account.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        bail!("server returned an invalid shared SSH account name");
    }
    Ok(trimmed)
}

/// Start the isolated single-device SSH WebSocket + WebRTC carrier (share or
/// superadmin bridge) and return its loopback listener address (`127.0.0.1:<ephemeral>`).
pub(crate) async fn open_bridge_listener(
    host_pubkey: &str,
    bridge: LocalSharedSshBridge,
    public_key: &str,
    session_secs: u64,
) -> Result<(SocketAddr, BridgeTransportGuard)> {
    let _ = validate_host_pubkey(host_pubkey)?;
    let agent = meshharbor_id::ObjectId::parse_str(&bridge.device_id)
        .context("server returned an invalid bridge device ID")?;
    let target = match bridge.kind {
        LocalSshBridgeKind::Share => {
            let share_id = meshharbor_id::ObjectId::parse_str(&bridge.share_id)
                .context("server returned an invalid share ID")?;
            crate::forward::BridgeWsTarget::Share { share_id }
        }
        LocalSshBridgeKind::Superadmin => {
            let tid_raw = bridge
                .target_tenant_id
                .as_deref()
                .context("server omitted target_tenant_id for superadmin SSH bridge")?;
            let target_tenant_id = meshharbor_id::ObjectId::parse_str(tid_raw)
                .context("server returned an invalid target_tenant_id for superadmin SSH bridge")?;
            crate::forward::BridgeWsTarget::Superadmin {
                device_id: agent,
                target_tenant_id,
            }
        }
    };
    let (ready, rx) = tokio::sync::oneshot::channel();
    let ready = Arc::new(Mutex::new(Some(ready)));
    let hook: tunnel_core::driver::ListeningHook = Arc::new(move |addr| {
        if let Some(tx) = ready.lock().expect("SSH bridge ready mutex").take() {
            let _ = tx.send(addr);
        }
    });
    let public = public_key.to_owned();
    let mut transport = BridgeTransportGuard(tokio::spawn(async move {
        crate::forward::run_shared_ssh_transport(
            bridge.server_url,
            bridge.token,
            target,
            public,
            session_secs,
            agent,
            hook,
        )
        .await
    }));
    let addr = tokio::select! {
        ready = tokio::time::timeout(Duration::from_secs(20), rx) => {
            ready
                .context("SSH bridge tunnel setup timeout")?
                .context("SSH bridge listener never became ready")?
        }
        result = &mut transport.0 => {
            let _ = result.context("SSH bridge transport task")??;
            bail!("SSH bridge transport ended before it was ready");
        }
    };
    if addr.ip() != std::net::Ipv4Addr::LOCALHOST || addr.port() == 0 {
        bail!("Unexpected SSH bridge listener address");
    }
    Ok((addr, transport))
}

/// Run an interactive or command SSH session over an isolated cross-account
/// share or cross-tenant superadmin bridge ticket using a fresh ephemeral
/// Ed25519 key and pinned system `ssh`.
pub(crate) async fn run_bridge(
    host_pubkey: &str,
    bridge: LocalSharedSshBridge,
    key: ssh_key::PrivateKey,
    requested_user: Option<&str>,
    force_tty: bool,
    args: &[String],
) -> Result<i32> {
    let account = match bridge.kind {
        LocalSshBridgeKind::Share => {
            let acc = validate_share_account(&bridge.account)?.to_owned();
            if let Some(user) = requested_user
                && user != acc
            {
                bail!(
                    "this shared device is restricted to account `{acc}`; omit `{user}@` or use `{acc}@<device>`"
                );
            }
            acc
        }
        LocalSshBridgeKind::Superadmin => {
            if !bridge.account.trim().is_empty() {
                let acc = validate_share_account(&bridge.account)?.to_owned();
                if let Some(user) = requested_user
                    && user != acc
                {
                    bail!(
                        "this bridge session is bound to account `{acc}`; omit `{user}@` or use `{acc}@<device>`"
                    );
                }
                acc
            } else {
                let desired = requested_user.unwrap_or(crate::sshcmd::SSH_USER);
                validate_share_account(desired)?.to_owned()
            }
        }
    };
    let host = validate_host_pubkey(host_pubkey)?;
    let public = key.public_key().to_openssh()?;
    // Pass 0 for `session_secs`: the server already clamped and signed the
    // authorized session duration into the single-use bridge ticket.
    let (addr, mut transport) =
        open_bridge_listener(host_pubkey, bridge, &public, 0).await?;
    let dir = pinned_files(key, &host, addr.port())?;
    let mut child = pinned_command(&dir, addr.port(), &account, force_tty, args)
        .spawn()
        .context("starting the SSH client (embedded server requires no OS SSH service)")?;
    let status = tokio::select! {
        status = child.wait() => status.context("waiting for SSH client")?,
        outcome = &mut transport.0 => {
            let _ = outcome;
            tokio::time::timeout(Duration::from_secs(2), child.wait())
                .await
                .context("shared SSH carrier ended")?
                .context("waiting for SSH after carrier close")?
        }
    };
    Ok(status.code().unwrap_or(1))
}

fn pinned_files(
    key: ssh_key::PrivateKey,
    host: &ssh_key::PublicKey,
    port: u16,
) -> Result<crate::sshcmd::PrivateDir> {
    let dir = crate::sshcmd::PrivateDir::named("meshharbor-share-ssh")?;
    crate::sshcmd::write_private(
        &dir.path().join("id"),
        key.to_openssh(ssh_key::LineEnding::LF)?.as_bytes(),
    )?;
    crate::sshcmd::write_private(
        &dir.path().join("known_hosts"),
        format!("[127.0.0.1]:{port} {}\n", host.to_openssh()?).as_bytes(),
    )?;
    Ok(dir)
}

fn pinned_command(
    dir: &crate::sshcmd::PrivateDir,
    port: u16,
    account: &str,
    force_tty: bool,
    args: &[String],
) -> tokio::process::Command {
    let ssh_config_null = if cfg!(windows) { "none" } else { "/dev/null" };
    let mut child = tokio::process::Command::new("ssh");
    child
        // Use constant relative filenames so ssh cannot interpret a temporary
        // path containing spaces or expansion sequences as configuration.
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env_remove("SSH_AUTH_SOCK")
        .env_remove(RETURN_CONTEXT_ENV)
        .env_remove(RETURN_SERVER_ENV)
        .args(["-F", ssh_config_null])
        .args(["-i", "./id"])
        .args(["-o", "UserKnownHostsFile=./known_hosts"])
        .args(["-o", "ControlMaster=no"])
        .args(["-o", "ControlPath=none"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ForwardX11=no"])
        .args(["-o", "PreferredAuthentications=publickey"])
        .args(["-o", "AddKeysToAgent=no"])
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("IdentityAgent=none")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-p")
        .arg(port.to_string());
    if force_tty {
        child.arg("-t");
    }
    child
        .arg("--")
        .arg(format!("{account}@127.0.0.1"))
        .args(args)
        .kill_on_drop(true);
    child
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_bridge_uses_only_pinned_files_and_cleans_up() {
        let key = crate::sshcmd::mint_session_key().unwrap();
        let host = crate::sshcmd::mint_session_key().unwrap();
        let dir = pinned_files(key, host.public_key(), 12345).unwrap();
        let path = dir.path().to_owned();
        let pin = std::fs::read_to_string(path.join("known_hosts")).unwrap();
        assert_eq!(
            pin,
            format!(
                "[127.0.0.1]:12345 {}\n",
                host.public_key().to_openssh().unwrap()
            )
        );
        assert!(path.join("id").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in [&path, &path.join("id"), &path.join("known_hosts")] {
                assert_eq!(
                    std::fs::metadata(file).unwrap().permissions().mode() & 0o077,
                    0
                );
            }
        }
        let child = pinned_command(&dir, 12345, "root", false, &["-o".into(), "ignored".into()]);
        let cmd = child.as_std();
        assert_eq!(cmd.get_current_dir(), Some(path.as_path()));
        for removed in ["SSH_AUTH_SOCK", RETURN_SERVER_ENV, RETURN_CONTEXT_ENV] {
            assert!(
                cmd.get_envs()
                    .any(|(name, v)| name == std::ffi::OsStr::new(removed) && v.is_none())
            );
        }
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert!(args.ends_with(&["--", "root@127.0.0.1", "-o", "ignored"]));

        let tty_child = pinned_command(&dir, 12345, "root", true, &["top".into()]);
        let tty_args: Vec<_> = tty_child
            .as_std()
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert!(tty_args.ends_with(&["-t", "--", "root@127.0.0.1", "top"]));
        for option in [
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=./known_hosts",
            "IdentityAgent=none",
            "IdentitiesOnly=yes",
            "PreferredAuthentications=publickey",
            "AddKeysToAgent=no",
            "ClearAllForwardings=yes",
            "ControlPath=none",
            "ForwardAgent=no",
        ] {
            assert!(args.contains(&option));
        }
        drop(child);
        drop(dir);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn shared_bridge_rejects_invalid_host_pins_and_mismatched_account() {
        let key = crate::sshcmd::mint_session_key().unwrap();
        let public = key.public_key().to_openssh().unwrap();
        let mk_bridge = |account: &str| LocalSharedSshBridge {
            kind: LocalSshBridgeKind::Share,
            server_url: "https://example.invalid".into(),
            share_id: meshharbor_id::ObjectId::new().to_hex(),
            device_id: meshharbor_id::ObjectId::new().to_hex(),
            target_tenant_id: None,
            account: account.into(),
            token: "tok".into(),
        };
        for bad in [
            String::new(),
            "ssh-ed25519 invalid".into(),
            format!("{public}\n{public}"),
        ] {
            assert!(
                run_bridge(&bad, mk_bridge("root"), key.clone(), None, false, &[])
                    .await
                    .is_err()
            );
        }
        let err = run_bridge(&public, mk_bridge("root"), key.clone(), Some("alice"), false, &[])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("restricted to account `root`"));
    }
}
