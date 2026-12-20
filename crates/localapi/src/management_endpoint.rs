// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Trusted LocalAPI selection for explicit local management consent.
//! Never use a daemon's self-reported mode, a refusal string or the caller's
//! socket override as evidence that it is the system service.

use super::Client;
use std::io;
use std::time::Duration;

impl Client {
    /// Only the installed service's fixed endpoint, verified on this open
    /// connection. Elevated approval must never fall back to user discovery.
    pub async fn connect_verified_system() -> io::Result<Self> {
        #[cfg(unix)]
        {
            verified_system_unix(&super::system_socket_path()).await
        }
        #[cfg(windows)]
        {
            windows_management(true).await.map(|(client, _)| client)
        }
    }

    /// The desktop can also manage its own personal daemon. The flag is true
    /// only on an OS-verified system peer, including a root-served person
    /// socket. Only that peer may prompt an explicit system approval.
    pub async fn connect_management() -> io::Result<(Self, bool)> {
        #[cfg(unix)]
        {
            let uid = super::own_uid().ok_or_else(untrusted)?;
            if uid == 0 {
                return Self::connect_verified_system()
                    .await
                    .map(|client| (client, true));
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let path = super::person_socket_path(uid);
                match unix_desktop_peer(&path, uid, true).await {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) => {}
                    result => return result,
                }
            }
            unix_desktop_peer(&super::user_socket_path(), uid, false).await
        }
        #[cfg(windows)]
        windows_management(false).await
    }
}

fn untrusted() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unverified MeshHarbor management endpoint",
    )
}

#[cfg(unix)]
async fn verified_system_unix(path: &std::path::Path) -> io::Result<Client> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    // The installer owns the system directory. A symlink, a writable parent
    // or another user's socket cannot be the installed endpoint. The kernel
    // peer check below remains authoritative after connection.
    let dir = std::fs::symlink_metadata(path.parent().ok_or_else(untrusted)?)?;
    if !super::root_only_dir(dir.is_dir(), dir.is_symlink(), dir.uid(), dir.mode()) {
        return Err(untrusted());
    }
    let socket = std::fs::symlink_metadata(path)?;
    if !socket.file_type().is_socket() || socket.uid() != 0 {
        return Err(untrusted());
    }
    tokio::time::timeout(
        Duration::from_secs(2),
        super::connect_unix_served_by_root(path.to_owned()),
    )
    .await?
}

#[cfg(unix)]
async fn unix_desktop_peer(
    path: &std::path::Path,
    uid: u32,
    fixed_person: bool,
) -> io::Result<(Client, bool)> {
    let stream = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::UnixStream::connect(path),
    )
    .await??;
    let peer = stream.peer_cred()?.uid();
    // On Linux the user and person sockets can have the same name.
    // Only a fixed, root-served person socket can lead to elevation.
    let system = fixed_person && peer == 0;
    if !system && (uid == 0 || peer != uid) {
        return Err(untrusted());
    }
    Ok((Client::new(Box::new(stream)), system))
}

#[cfg(any(windows, test))]
fn pipe_authority(peer_sid: Option<&str>, permitted_user: Option<&str>) -> io::Result<bool> {
    match peer_sid {
        Some("S-1-5-18") => Ok(true),
        Some(sid) if !sid.is_empty() && Some(sid) == permitted_user => Ok(false),
        _ => Err(untrusted()),
    }
}

#[cfg(windows)]
async fn windows_management(system_only: bool) -> io::Result<(Client, bool)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

    // Tokio opens with SECURITY_IDENTIFICATION. Use the fixed machine pipe,
    // never MESHHARBOR_LOCALAPI_PIPE, and verify the live server before any
    // request or credentials leave this process.
    let pipe = tokio::time::timeout(
        Duration::from_secs(2),
        super::open_windows_at(super::LOCALAPI_PIPE_NAME),
    )
    .await??;
    let mut pid = 0u32;
    // SAFETY: the open pipe owns the handle and the PID output is writable.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as _, &mut pid) } == 0 || pid == 0
    {
        return Err(untrusted());
    }
    let peer = super::process_token(pid).ok_or_else(untrusted)?;
    let caller = if system_only {
        None
    } else {
        super::process_token(std::process::id())
            .filter(|caller| !caller.service && caller.elevated == Some(false))
    };
    let system = pipe_authority(
        peer.sid.as_deref(),
        caller.as_ref().and_then(|caller| caller.sid.as_deref()),
    )?;
    Ok((Client::new(Box::new(pipe)), system))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_endpoint_limited_to_system_or_exact_unelevated_user() {
        const USER: &str = "S-1-5-21-1001";
        assert!(pipe_authority(Some("S-1-5-18"), None).unwrap());
        assert!(!pipe_authority(Some(USER), Some(USER)).unwrap());
        for unverified in [
            None,
            Some(""),
            Some("S-1-5-19"),
            Some("S-1-5-20"),
            Some("S-1-5-21-1002"),
        ] {
            assert!(pipe_authority(unverified, None).is_err());
            assert!(pipe_authority(unverified, Some(USER)).is_err());
        }
        assert!(pipe_authority(Some(USER), None).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn management_endpoint_ignores_parallel_personal_daemon_and_refuses_unverified_service() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("mh-mgmt-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let system = dir.join("system.sock");
        let personal = dir.join("personal.sock");
        let listener = UnixListener::bind(&personal).unwrap();

        assert!(verified_system_unix(&system).await.is_err());
        symlink(&personal, &system).unwrap();
        assert!(verified_system_unix(&system).await.is_err());
        std::fs::remove_file(&system).unwrap();

        let machine = UnixListener::bind(&system).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o720)).unwrap();
        assert!(verified_system_unix(&system).await.is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if super::super::own_uid() == Some(0) {
            let _client = verified_system_unix(&system).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), machine.accept())
                .await
                .unwrap()
                .unwrap();
        } else {
            assert!(verified_system_unix(&system).await.is_err());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );

        drop((listener, machine));
        std::fs::remove_file(personal).unwrap();
        std::fs::remove_file(system).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
