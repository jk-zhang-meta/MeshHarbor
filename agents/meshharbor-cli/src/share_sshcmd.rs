// SPDX-License-Identifier: MPL-2.0
//! Cross-account single-device SSH. Uses an approved user's access JWT, not an
//! enrollment/tenant credential, and verifies the device's actual SSH host key.
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
#[derive(Deserialize)]
struct Device {
    id: String,
    host_pubkey: String,
}
struct Task<T>(tokio::task::JoinHandle<T>);
impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}
/// SSH is a shell with the chosen local OS account's capabilities, NOT a network
/// or filesystem sandbox. The product bridge grants no overlay/LAN/transit role.
pub async fn run(
    server: &str,
    share: &str,
    token_file: PathBuf,
    session_secs: u64,
    args: &[String],
) -> Result<i32> {
    let share =
        meshharbor_id::ObjectId::parse_str(share).context("share must be an exact grant ID")?;
    let bytes = std::fs::metadata(&token_file)
        .context("access-token file metadata")?
        .len();
    if bytes == 0 || bytes > 16 * 1024 {
        bail!("access-token file must contain one bounded access JWT");
    }
    let token = std::fs::read_to_string(&token_file).context("reading access-token file")?;
    let token = token.trim().to_owned();
    if token.is_empty() {
        bail!("access-token file is empty");
    }
    run_with_token(server, &share.to_hex(), token, session_secs, args).await
}
/// In-memory Access credential from native login or the backwards-compatible file.
/// The JWT still has general account API authority; transport grants only this share.
pub(crate) async fn run_with_token(
    server: &str,
    share: &str,
    token: String,
    session_secs: u64,
    args: &[String],
) -> Result<i32> {
    let key = crate::sshcmd::mint_session_key()?;
    run_with_session_key(server, share, token, key, session_secs, args).await
}

/// Runs the shared-device SSH transport and system `ssh` client using a
/// caller-minted ephemeral Ed25519 session key (so browser-approved native
/// grants can bind the key before the WebSocket handshake).
pub(crate) async fn run_with_session_key(
    server: &str,
    share: &str,
    token: String,
    key: ssh_key::PrivateKey,
    session_secs: u64,
    args: &[String],
) -> Result<i32> {
    let share =
        meshharbor_id::ObjectId::parse_str(share).context("share must be an exact grant ID")?;
    let server = crate::native_auth::legacy_server_base(server)?;
    let http = crate::native_auth::http_client(&server)?;
    let r = http
        .get(format!(
            "{}/api/device-shares/{share}/ssh",
            server.trim_end_matches('/')
        ))
        .bearer_auth(&token)
        .send()
        .await
        .context("shared SSH device lookup")?;
    if !r.status().is_success() {
        bail!(
            "shared SSH device authorization failed (HTTP {})",
            r.status()
        );
    }
    let device: Device = crate::native_auth::bounded_json(r).await?;
    let agent = meshharbor_id::ObjectId::parse_str(&device.id)
        .context("server returned an invalid device ID")?;
    let public = key.public_key().to_openssh()?;
    run_pinned(&device.host_pubkey, key, args, move |hook| {
        crate::forward::run_shared_ssh_transport(
            server,
            token,
            share,
            public,
            session_secs,
            agent,
            hook,
        )
    })
    .await
}

/// Only the carrier differs between an explicit share and an approved return
/// connection. Both use one fresh key and one pinned loopback SSH process.
pub(crate) async fn run_pinned<F, Fut>(
    host_pubkey: &str,
    key: ssh_key::PrivateKey,
    args: &[String],
    connect: F,
) -> Result<i32>
where
    F: FnOnce(tunnel_core::driver::ListeningHook) -> Fut,
    Fut: std::future::Future<Output = Result<tunnel_core::driver::SessionOutcome>> + Send + 'static,
{
    if host_pubkey.len() > 1024 || host_pubkey.chars().any(char::is_control) {
        bail!("Invalid SSH host key");
    }
    let host = ssh_key::PublicKey::from_openssh(host_pubkey)
        .map_err(|_| anyhow::anyhow!("Invalid SSH host key"))?;
    if host.algorithm() != ssh_key::Algorithm::Ed25519 {
        bail!("device SSH host key is not Ed25519");
    }
    let (ready, rx) = tokio::sync::oneshot::channel();
    let ready = Arc::new(Mutex::new(Some(ready)));
    let hook: tunnel_core::driver::ListeningHook = Arc::new(move |addr| {
        if let Some(tx) = ready.lock().expect("share SSH ready mutex").take() {
            let _ = tx.send(addr);
        }
    });
    let mut transport = Task(tokio::spawn(connect(hook)));
    let addr = tokio::select! {
        ready=tokio::time::timeout(Duration::from_secs(20),rx)=>ready.context("shared SSH tunnel setup timeout")?.context("shared SSH listener never became ready")?,
        result=&mut transport.0=>{let _=result.context("shared SSH transport task")??;bail!("shared SSH transport ended before it was ready");}
    };
    if addr.ip() != std::net::Ipv4Addr::LOCALHOST || addr.port() == 0 {
        bail!("Unexpected shared SSH listener address");
    }
    let dir = pinned_files(key, &host, addr.port())?;
    let mut child = pinned_command(&dir, addr.port(), args)
        .spawn()
        .context("starting the SSH client (embedded server requires no OS SSH service)")?;
    let status = tokio::select! {
        status=child.wait()=>status.context("waiting for SSH client")?,
        outcome=&mut transport.0=>{
            let _=outcome;
            tokio::time::timeout(Duration::from_secs(2),child.wait()).await.context("shared SSH carrier ended")?.context("waiting for SSH after carrier close")?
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
        .env_remove(crate::return_ssh::CONTEXT_ENV)
        .env_remove(crate::return_ssh::SERVER_ENV)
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
        .arg(port.to_string())
        .arg("--")
        .arg("meshharbor@127.0.0.1")
        .args(args)
        .kill_on_drop(true);
    child
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_ssh_uses_only_pinned_files_removes_context_and_cleans_up() {
        let key = crate::sshcmd::mint_session_key().unwrap();
        let host = crate::sshcmd::mint_session_key().unwrap();
        let dir = pinned_files(key, host.public_key(), 12345).unwrap();
        let path = dir.path().to_owned();
        let pin = std::fs::read_to_string(path.join("known_hosts")).unwrap();
        assert!(
            pin == format!(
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
        let child = pinned_command(&dir, 12345, &["-o".into(), "ignored".into()]);
        let cmd = child.as_std();
        assert_eq!(cmd.get_current_dir(), Some(path.as_path()));
        for removed in [
            "SSH_AUTH_SOCK",
            crate::return_ssh::SERVER_ENV,
            crate::return_ssh::CONTEXT_ENV,
        ] {
            assert!(
                cmd.get_envs()
                    .any(|(name, v)| name == std::ffi::OsStr::new(removed) && v.is_none())
            );
        }
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert!(args.ends_with(&["--", "meshharbor@127.0.0.1", "-o", "ignored"]));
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
    async fn return_ssh_rejects_invalid_host_pins_before_starting_the_carrier() {
        let key = crate::sshcmd::mint_session_key().unwrap();
        let public = key.public_key().to_openssh().unwrap();
        for bad in [
            String::new(),
            "ssh-ed25519 invalid".into(),
            format!("{public}\n{public}"),
        ] {
            assert!(
                run_pinned(&bad, key.clone(), &[], |_| async {
                    panic!("unexpected carrier")
                })
                .await
                .is_err()
            );
        }
    }
}
