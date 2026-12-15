//! SFTP file drop, directory listing, and download over passwordless MeshHarbor SSH grants
//! (`mh-sftp@meshharbor.net` with fallback to standard `sftp`).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, Packet, StatusCode, Version};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::control::ControlPlane;
use crate::error::{MobileError, Result};
use crate::overlay::OverlayEngine;
use crate::ssh::{PinnedHostKeyHandler, connect_authenticated_ssh, wait_subsystem_accepted};
use crate::types::{AccountProfile, SharedSocketProtector};

/// Preferred MeshHarbor extended SFTP subsystem name.
pub const MH_SFTP_SUBSYSTEM: &str = "mh-sftp@meshharbor.net";

/// Standard SFTP fallback subsystem name.
pub const STD_SFTP_SUBSYSTEM: &str = "sftp";

const POSIX_RENAME_EXT: &str = "posix-rename@openssh.com";
const FSYNC_EXT: &str = "fsync@openssh.com";
const HASH_FILE_EXT: &str = "hash-file@meshharbor.net";

/// Streaming chunk size (64 KiB — keeps iOS/Android memory footprint minimal).
const SFTP_CHUNK_SIZE: usize = 64 * 1024;
const SFTP_OP_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone, Deserialize)]
pub struct SftpUploadParams {
    pub agent_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub local_path: String,
    /// Optional explicit destination path; defaults to target's `Downloads/<basename>` (Taildrop-style).
    #[serde(default)]
    pub remote_path: Option<String>,
    /// Explicit confirmation required to replace an existing remote file (defaults to `false`).
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub two_factor_code: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpUploadResult {
    pub remote_path: String,
    pub bytes_written: u64,
    pub sha256: String,
    pub subsystem: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SftpListDirParams {
    pub agent_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default, alias = "remote_path")]
    pub path: Option<String>,
    #[serde(default)]
    pub two_factor_code: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpDirEntry {
    pub name: String,
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub mode: Option<u32>,
    pub mtime: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpListDirResult {
    pub path: String,
    pub entries: Vec<SftpDirEntry>,
    pub subsystem: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SftpDownloadParams {
    pub agent_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub remote_path: String,
    pub local_path: String,
    #[serde(default)]
    pub two_factor_code: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpDownloadResult {
    pub remote_path: String,
    pub local_path: String,
    pub bytes_read: u64,
    pub sha256: String,
    pub subsystem: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct SftpCapabilities {
    has_posix_rename: bool,
    has_fsync: bool,
    has_hash_file: bool,
}

impl SftpCapabilities {
    fn from_version(version: &Version) -> Self {
        Self {
            has_posix_rename: version
                .extensions
                .get(POSIX_RENAME_EXT)
                .is_some_and(|v| v == "1"),
            has_fsync: version
                .extensions
                .get(FSYNC_EXT)
                .is_some_and(|v| v == "1"),
            has_hash_file: version
                .extensions
                .get(HASH_FILE_EXT)
                .is_some_and(|v| v == "1"),
        }
    }
}

struct ConnectedSftp {
    raw: RawSftpSession,
    caps: SftpCapabilities,
    subsystem: String,
    handle: russh::client::Handle<PinnedHostKeyHandler>,
}

impl ConnectedSftp {
    async fn open(
        control: &Arc<ControlPlane>,
        overlay: &OverlayEngine,
        protector: &SharedSocketProtector,
        account: &AccountProfile,
        agent_id: &str,
        tenant_id: Option<&str>,
        two_factor_code: Option<String>,
        requested_account: Option<String>,
    ) -> Result<Self> {
        let auth = connect_authenticated_ssh(
            control,
            overlay,
            protector,
            account,
            agent_id,
            tenant_id,
            0,
            two_factor_code,
            requested_account,
        )
        .await?;

        // Try MeshHarbor's `mh-sftp@meshharbor.net` subsystem first, then fall back to `sftp`.
        let mut channel = auth
            .handle
            .channel_open_session()
            .await
            .map_err(|e| MobileError::Sftp(format!("opening SSH channel for SFTP: {e}")))?;

        let mh_ok = match channel.request_subsystem(true, MH_SFTP_SUBSYSTEM).await {
            Ok(()) => wait_subsystem_accepted(&mut channel, Duration::from_secs(5)).await,
            Err(_) => false,
        };

        let (raw, caps, subsystem) = if mh_ok {
            let raw = RawSftpSession::new(channel.into_stream());
            raw.set_timeout(SFTP_OP_TIMEOUT_SECS).await;
            match raw.init().await {
                Ok(version) => (
                    raw,
                    SftpCapabilities::from_version(&version),
                    MH_SFTP_SUBSYSTEM.to_string(),
                ),
                Err(_) => {
                    let (fb, fb_caps) = open_fallback_sftp(&auth.handle).await?;
                    (fb, fb_caps, STD_SFTP_SUBSYSTEM.to_string())
                }
            }
        } else {
            drop(channel);
            let (fb, fb_caps) = open_fallback_sftp(&auth.handle).await?;
            (fb, fb_caps, STD_SFTP_SUBSYSTEM.to_string())
        };

        Ok(Self {
            raw,
            caps,
            subsystem,
            handle: auth.handle,
        })
    }

    async fn close(self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "done", "en")
            .await;
    }
}

async fn open_fallback_sftp(
    handle: &russh::client::Handle<PinnedHostKeyHandler>,
) -> Result<(RawSftpSession, SftpCapabilities)> {
    let mut ch = handle
        .channel_open_session()
        .await
        .map_err(|e| MobileError::Sftp(format!("opening fallback SFTP SSH channel: {e}")))?;
    ch.request_subsystem(true, STD_SFTP_SUBSYSTEM)
        .await
        .map_err(|e| MobileError::Sftp(format!("requesting sftp subsystem: {e}")))?;
    if !wait_subsystem_accepted(&mut ch, Duration::from_secs(5)).await {
        return Err(MobileError::Sftp(
            "target rejected both mh-sftp@meshharbor.net and sftp subsystems".into(),
        ));
    }
    let raw = RawSftpSession::new(ch.into_stream());
    raw.set_timeout(SFTP_OP_TIMEOUT_SECS).await;
    let version = raw
        .init()
        .await
        .map_err(|e| MobileError::Sftp(format!("SFTP init failed: {e}")))?;
    Ok((raw, SftpCapabilities::from_version(&version)))
}

/// Sanitize a local filename for Taildrop-style drop uploads (no path separators or `..`).
pub fn sanitize_drop_filename(local_path: &Path) -> Result<String> {
    let name = local_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .ok_or_else(|| MobileError::InvalidArgument("local_path has no valid filename".into()))?;
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(MobileError::InvalidArgument(
            "filename contains forbidden path separator".into(),
        ));
    }
    Ok(name.to_string())
}

fn join_remote(dir: &str, name: &str) -> String {
    let clean = dir.trim_end_matches('/');
    if clean.is_empty() {
        format!("/{name}")
    } else {
        format!("{clean}/{name}")
    }
}

/// Build a unique sibling temporary upload path (`<parent>/.mh-upload-<uuid8>.part`)
/// next to `dest_path` so uploads NEVER truncate or partially overwrite an existing remote file.
pub fn sibling_temp_upload_path(dest_path: &str, token: &str) -> String {
    let trimmed = dest_path.trim();
    let uses_backslash = trimmed.contains('\\') && !trimmed.contains('/');
    let sep = if uses_backslash { '\\' } else { '/' };
    let temp_name = format!(".mh-upload-{token}.part");
    match trimmed.rfind(sep) {
        Some(0) => format!("{sep}{temp_name}"),
        Some(idx) => {
            let parent = &trimmed[..idx];
            format!("{parent}{sep}{temp_name}")
        }
        None => temp_name,
    }
}

fn is_not_found_sftp_err(err: &SftpError) -> bool {
    matches!(err, SftpError::Status(s) if s.status_code == StatusCode::NoSuchFile)
}

async fn remote_entry_attrs(
    raw: &RawSftpSession,
    path: &str,
) -> Result<Option<FileAttributes>> {
    match raw.lstat(path).await {
        Ok(attrs) => Ok(Some(attrs.attrs)),
        Err(e) if is_not_found_sftp_err(&e) => Ok(None),
        Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {
            match raw.stat(path).await {
                Ok(attrs) => Ok(Some(attrs.attrs)),
                Err(e) if is_not_found_sftp_err(&e) => Ok(None),
                Err(e) => Err(MobileError::Sftp(format!("checking remote '{path}': {e}"))),
            }
        }
        Err(e) => Err(MobileError::Sftp(format!("checking remote '{path}': {e}"))),
    }
}

async fn posix_rename(
    raw: &RawSftpSession,
    old: &str,
    new: &str,
) -> std::result::Result<(), SftpError> {
    let old_len = u32::try_from(old.len())
        .map_err(|_| SftpError::UnexpectedBehavior("old path exceeds u32".into()))?;
    let new_len = u32::try_from(new.len())
        .map_err(|_| SftpError::UnexpectedBehavior("new path exceeds u32".into()))?;
    let mut payload = Vec::with_capacity(8 + old.len() + new.len());
    payload.extend_from_slice(&old_len.to_be_bytes());
    payload.extend_from_slice(old.as_bytes());
    payload.extend_from_slice(&new_len.to_be_bytes());
    payload.extend_from_slice(new.as_bytes());
    match raw.extended(POSIX_RENAME_EXT, payload).await? {
        Packet::Status(s) if s.status_code == StatusCode::Ok => Ok(()),
        Packet::Status(s) => Err(SftpError::Status(s)),
        other => Err(SftpError::UnexpectedBehavior(format!(
            "unexpected reply to {POSIX_RENAME_EXT}: {other:?}"
        ))),
    }
}

async fn verify_remote_hash_file(
    raw: &RawSftpSession,
    path: &str,
    length: u64,
) -> std::result::Result<Option<String>, SftpError> {
    let path_len = u32::try_from(path.len())
        .map_err(|_| SftpError::UnexpectedBehavior("hash path exceeds u32".into()))?;
    let mut payload = Vec::with_capacity(4 + path.len() + 16);
    payload.extend_from_slice(&path_len.to_be_bytes());
    payload.extend_from_slice(path.as_bytes());
    payload.extend_from_slice(&0u64.to_be_bytes());
    payload.extend_from_slice(&length.to_be_bytes());
    match raw.extended(HASH_FILE_EXT, payload).await {
        Ok(Packet::ExtendedReply(reply)) if reply.data.len() == 32 => {
            Ok(Some(hex::encode(reply.data)))
        }
        Ok(Packet::Status(s)) if s.status_code == StatusCode::OpUnsupported => Ok(None),
        Ok(Packet::Status(s)) => Err(SftpError::Status(s)),
        Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => Ok(None),
        Err(e) => Err(e),
        Ok(other) => Err(SftpError::UnexpectedBehavior(format!(
            "unexpected reply to {HASH_FILE_EXT}: {other:?}"
        ))),
    }
}

fn remote_exists_conflict(dest: &str) -> MobileError {
    MobileError::Sftp(format!(
        "remote file already exists: {dest} (pass overwrite=true to replace)"
    ))
}

async fn upload_via_raw_session(
    raw: &RawSftpSession,
    caps: SftpCapabilities,
    subsystem: String,
    local_file: &mut File,
    file_name: &str,
    explicit_remote_path: Option<&str>,
    overwrite: bool,
) -> Result<SftpUploadResult> {
    let remote_dest = match explicit_remote_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(".") | Some("./") => join_remote(".", file_name),
        Some(explicit) => explicit.to_string(),
        None => {
            // Taildrop-style default: `<home>/Downloads/<filename>` (creating `Downloads` if possible,
            // falling back to `<home>/<filename>` if `Downloads` cannot be accessed).
            let home = raw
                .realpath(".")
                .await
                .ok()
                .and_then(|n| n.files.into_iter().next().map(|f| f.filename))
                .unwrap_or_else(|| ".".to_string());
            let downloads = join_remote(&home, "Downloads");
            let drop_dir = if raw.stat(&downloads).await.is_ok() {
                downloads
            } else if raw
                .mkdir(&downloads, FileAttributes::empty())
                .await
                .is_ok()
            {
                downloads
            } else {
                home
            };
            join_remote(&drop_dir, file_name)
        }
    };

    // Fail closed before touching any remote path when destination is a directory
    // or already exists without explicit `overwrite=true`.
    if let Some(existing) = remote_entry_attrs(raw, &remote_dest).await? {
        if existing.is_dir() {
            return Err(MobileError::Sftp(format!(
                "remote destination '{remote_dest}' is a directory"
            )));
        }
        if !overwrite {
            return Err(remote_exists_conflict(&remote_dest));
        }
    }

    // Stream into a unique sibling temporary file created exclusively (`CREATE | EXCLUDE | WRITE`).
    let mut opened_temp: Option<(String, String)> = None;
    let mut last_open_err: Option<SftpError> = None;
    for _ in 0..3 {
        let uuid_hex = Uuid::new_v4().simple().to_string();
        let candidate = sibling_temp_upload_path(&remote_dest, &uuid_hex[..8]);
        match raw
            .open(
                &candidate,
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
        {
            Ok(h) => {
                opened_temp = Some((candidate, h.handle));
                break;
            }
            Err(e) => {
                last_open_err = Some(e);
            }
        }
    }
    let (temp_path, remote_handle) = match opened_temp {
        Some(pair) => pair,
        None => {
            let err_msg = last_open_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown open error".into());
            return Err(MobileError::Sftp(format!(
                "opening temporary upload file for '{remote_dest}': {err_msg}"
            )));
        }
    };

    let mut buf = vec![0u8; SFTP_CHUNK_SIZE];
    let mut offset: u64 = 0;
    let mut hasher = Sha256::new();

    let write_loop: Result<()> = async {
        loop {
            let n = local_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            raw.write(&remote_handle, offset, buf[..n].to_vec())
                .await
                .map_err(|e| {
                    MobileError::Sftp(format!(
                        "writing remote temp '{temp_path}' at {offset}: {e}"
                    ))
                })?;
            offset = offset.saturating_add(n as u64);
        }
        if caps.has_fsync {
            match raw.fsync(&remote_handle).await {
                Ok(_) => {}
                Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {}
                Err(e) => {
                    return Err(MobileError::Sftp(format!(
                        "flushing remote temp '{temp_path}': {e}"
                    )));
                }
            }
        }
        Ok(())
    }
    .await;

    let close_res = raw.close(&remote_handle).await;
    if let Err(e) = write_loop {
        let _ = raw.remove(&temp_path).await;
        return Err(e);
    }
    if let Err(e) = close_res {
        let _ = raw.remove(&temp_path).await;
        return Err(MobileError::Sftp(format!(
            "closing remote temp '{temp_path}': {e}"
        )));
    }

    let local_sha256 = hex::encode(hasher.finalize());

    // Verify complete staged write (byte count + optional remote SHA-256) BEFORE touching `remote_dest`.
    match raw.stat(&temp_path).await {
        Ok(st) => {
            if let Some(remote_size) = st.attrs.size
                && remote_size != offset
            {
                let _ = raw.remove(&temp_path).await;
                return Err(MobileError::Sftp(format!(
                    "upload verification failed for '{remote_dest}': expected {offset} bytes, remote temp has {remote_size}"
                )));
            }
        }
        Err(e) => {
            let _ = raw.remove(&temp_path).await;
            return Err(MobileError::Sftp(format!(
                "verifying remote temp '{temp_path}': {e}"
            )));
        }
    }
    if caps.has_hash_file && offset > 0 {
        match verify_remote_hash_file(raw, &temp_path, offset).await {
            Ok(Some(remote_hash)) if !remote_hash.eq_ignore_ascii_case(&local_sha256) => {
                let _ = raw.remove(&temp_path).await;
                return Err(MobileError::Sftp(format!(
                    "upload SHA-256 mismatch for '{remote_dest}': local {local_sha256}, remote {remote_hash}"
                )));
            }
            Ok(_) => {}
            Err(e) => {
                let _ = raw.remove(&temp_path).await;
                return Err(MobileError::Sftp(format!(
                    "verifying SHA-256 of remote temp '{temp_path}': {e}"
                )));
            }
        }
    }

    // Commit staged temp file into `remote_dest`.
    if !overwrite {
        // Standard SFTP v3 RENAME fails if `remote_dest` appeared concurrently, preventing silent clobber.
        if let Err(rename_err) = raw.rename(&temp_path, &remote_dest).await {
            let _ = raw.remove(&temp_path).await;
            if matches!(remote_entry_attrs(raw, &remote_dest).await, Ok(Some(_))) {
                return Err(remote_exists_conflict(&remote_dest));
            }
            return Err(MobileError::Sftp(format!(
                "committing upload '{temp_path}' -> '{remote_dest}': {rename_err}"
            )));
        }
    } else {
        // Explicit overwrite: require atomic replacement (`posix-rename@openssh.com` or server-supported
        // atomic `rename`). NEVER delete `remote_dest` prior to rename so a failed replacement can
        // never destroy the existing remote file.
        let mut committed = false;
        let mut last_err: Option<SftpError> = None;
        if caps.has_posix_rename {
            match posix_rename(raw, &temp_path, &remote_dest).await {
                Ok(()) => committed = true,
                Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {}
                Err(e) => last_err = Some(e),
            }
        }
        if !committed {
            match raw.rename(&temp_path, &remote_dest).await {
                Ok(_) => committed = true,
                Err(e) => last_err = Some(e),
            }
        }
        if !committed {
            let _ = raw.remove(&temp_path).await;
            match remote_entry_attrs(raw, &remote_dest).await {
                Ok(Some(existing)) if existing.is_dir() => {
                    return Err(MobileError::Sftp(format!(
                        "remote destination '{remote_dest}' is a directory"
                    )));
                }
                Ok(Some(_)) => {
                    let err_msg = last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "atomic rename rejected".into());
                    return Err(MobileError::Sftp(format!(
                        "remote SFTP server does not support atomic replacement; original file preserved ('{remote_dest}': {err_msg})"
                    )));
                }
                _ => {
                    let err_msg = last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "rename failed".into());
                    return Err(MobileError::Sftp(format!(
                        "committing upload '{temp_path}' -> '{remote_dest}': {err_msg}"
                    )));
                }
            }
        }
    }

    Ok(SftpUploadResult {
        remote_path: remote_dest,
        bytes_written: offset,
        sha256: local_sha256,
        subsystem,
    })
}

/// Upload a local mobile file to a MeshHarbor peer's `Downloads/` drop folder (or explicit `remote_path`).
///
/// Validates and opens the local file first, refuses to clobber existing remote files unless
/// `overwrite == true`, streams into a unique sibling `.mh-upload-<uuid8>.part` temporary file,
/// verifies completion, and atomically promotes to `remote_path`.
pub async fn upload_file(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    params: SftpUploadParams,
) -> Result<SftpUploadResult> {
    let local = PathBuf::from(params.local_path.trim());
    // Validate AND open local source file FIRST — before connecting or touching any remote file.
    let mut local_file = File::open(&local).map_err(|e| {
        MobileError::InvalidArgument(format!("cannot open local file '{}': {e}", local.display()))
    })?;
    let meta = local_file.metadata().map_err(|e| {
        MobileError::InvalidArgument(format!("cannot read local file '{}': {e}", local.display()))
    })?;
    if !meta.is_file() {
        return Err(MobileError::InvalidArgument(format!(
            "'{}' is not a regular file",
            local.display()
        )));
    }
    let file_name = sanitize_drop_filename(&local)?;

    let sftp = ConnectedSftp::open(
        control,
        overlay,
        protector,
        account,
        &params.agent_id,
        params.tenant_id.as_deref(),
        params.two_factor_code,
        params.account,
    )
    .await?;

    let subsystem = sftp.subsystem.clone();
    let res = upload_via_raw_session(
        &sftp.raw,
        sftp.caps,
        subsystem,
        &mut local_file,
        &file_name,
        params.remote_path.as_deref(),
        params.overwrite,
    )
    .await;

    sftp.close().await;
    res
}

/// List entries in a remote directory on a MeshHarbor peer over SFTP.
pub async fn list_dir(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    params: SftpListDirParams,
) -> Result<SftpListDirResult> {
    let sftp = ConnectedSftp::open(
        control,
        overlay,
        protector,
        account,
        &params.agent_id,
        params.tenant_id.as_deref(),
        params.two_factor_code,
        params.account,
    )
    .await?;

    let subsystem = sftp.subsystem.clone();
    let res = async {
        let requested = params
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".");
        let resolved = sftp
            .raw
            .realpath(requested)
            .await
            .ok()
            .and_then(|n| n.files.into_iter().next().map(|f| f.filename))
            .unwrap_or_else(|| requested.to_string());

        let dir_handle = sftp
            .raw
            .opendir(&resolved)
            .await
            .map_err(|e| MobileError::Sftp(format!("opendir '{resolved}': {e}")))?
            .handle;

        let mut entries = Vec::new();
        loop {
            match sftp.raw.readdir(&dir_handle).await {
                Ok(name_pkt) => {
                    for f in name_pkt.files {
                        if f.filename == "." || f.filename == ".." {
                            continue;
                        }
                        let kind = if f.attrs.is_symlink() {
                            "symlink"
                        } else if f.attrs.is_dir() {
                            "dir"
                        } else {
                            "file"
                        };
                        let full_path = join_remote(&resolved, &f.filename);
                        entries.push(SftpDirEntry {
                            name: f.filename,
                            path: full_path,
                            kind,
                            size: f.attrs.size.unwrap_or(0),
                            mode: f.attrs.permissions,
                            mtime: f.attrs.mtime,
                        });
                    }
                }
                Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => break,
                Err(e) => {
                    let _ = sftp.raw.close(&dir_handle).await;
                    return Err(MobileError::Sftp(format!("readdir '{resolved}': {e}")));
                }
            }
        }
        let _ = sftp.raw.close(&dir_handle).await;

        entries.sort_by(|a, b| {
            let a_dir = a.kind == "dir";
            let b_dir = b.kind == "dir";
            b_dir.cmp(&a_dir).then_with(|| a.name.cmp(&b.name))
        });

        Ok(SftpListDirResult {
            path: resolved,
            entries,
            subsystem,
        })
    }
    .await;

    sftp.close().await;
    res
}

/// Download a remote file from a MeshHarbor peer to `local_path` (atomic write via sibling temp file).
pub async fn download_file(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    params: SftpDownloadParams,
) -> Result<SftpDownloadResult> {
    let remote_path = params.remote_path.trim().to_string();
    let local_path = PathBuf::from(params.local_path.trim());
    if remote_path.is_empty() || local_path.as_os_str().is_empty() {
        return Err(MobileError::InvalidArgument(
            "remote_path and local_path are required".into(),
        ));
    }
    if let Some(parent) = local_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let sftp = ConnectedSftp::open(
        control,
        overlay,
        protector,
        account,
        &params.agent_id,
        params.tenant_id.as_deref(),
        params.two_factor_code,
        params.account,
    )
    .await?;

    let subsystem = sftp.subsystem.clone();
    let res = async {
        let remote_handle = sftp
            .raw
            .open(&remote_path, OpenFlags::READ, FileAttributes::empty())
            .await
            .map_err(|e| MobileError::Sftp(format!("opening remote '{remote_path}': {e}")))?
            .handle;

        let tmp_path = local_path.with_file_name(format!(
            ".{}.dl-{}",
            local_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file"),
            Uuid::new_v4().simple()
        ));

        let mut out_file = File::create(&tmp_path)?;
        let mut offset: u64 = 0;
        let mut hasher = Sha256::new();

        let dl_loop: Result<()> = async {
            loop {
                match sftp
                    .raw
                    .read(&remote_handle, offset, SFTP_CHUNK_SIZE as u32)
                    .await
                {
                    Ok(chunk) => {
                        if chunk.data.is_empty() {
                            break;
                        }
                        hasher.update(&chunk.data);
                        out_file.write_all(&chunk.data)?;
                        offset = offset.saturating_add(chunk.data.len() as u64);
                    }
                    Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => break,
                    Err(e) => {
                        return Err(MobileError::Sftp(format!(
                            "reading remote '{remote_path}' at {offset}: {e}"
                        )));
                    }
                }
            }
            out_file.sync_all()?;
            Ok(())
        }
        .await;

        let _ = sftp.raw.close(&remote_handle).await;
        if let Err(e) = dl_loop {
            drop(out_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        drop(out_file);
        fs::rename(&tmp_path, &local_path)?;

        Ok(SftpDownloadResult {
            remote_path,
            local_path: local_path.to_string_lossy().to_string(),
            bytes_read: offset,
            sha256: hex::encode(hasher.finalize()),
            subsystem,
        })
    }
    .await;

    sftp.close().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::SeekFrom;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use russh_sftp::protocol::{Attrs, Handle, Name, Status};
    use tempfile::TempDir;
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};

    #[derive(Default)]
    struct MockSftpOpts {
        advertise_posix_rename: bool,
        advertise_hash_file: bool,
        fail_writes_after: Option<usize>,
    }

    struct MockSftpServer {
        root: PathBuf,
        opts: MockSftpOpts,
        next_handle: u64,
        handles: HashMap<String, tokio::fs::File>,
        write_calls: Arc<AtomicUsize>,
    }

    impl MockSftpServer {
        fn new(root: PathBuf, opts: MockSftpOpts) -> Self {
            Self {
                root,
                opts,
                next_handle: 0,
                handles: HashMap::new(),
                write_calls: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn resolve(&self, path: &str) -> PathBuf {
            let trimmed = path.trim_start_matches('/');
            if trimmed.is_empty() || trimmed == "." {
                self.root.clone()
            } else {
                self.root.join(trimmed)
            }
        }

        fn map_err(err: std::io::Error) -> StatusCode {
            match err.kind() {
                std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
                std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
                _ => StatusCode::Failure,
            }
        }

        fn ok_status(id: u32) -> Status {
            Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: "en".to_string(),
            }
        }

        fn attrs_from_meta(meta: &std::fs::Metadata) -> FileAttributes {
            let mut attrs = FileAttributes::empty();
            attrs.size = Some(meta.len());
            let mode = if meta.is_dir() { 0o040755 } else { 0o100644 };
            attrs.permissions = Some(mode);
            attrs
        }
    }

    impl russh_sftp::server::Handler for MockSftpServer {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> std::result::Result<Version, Self::Error> {
            let mut v = Version::new();
            if self.opts.advertise_posix_rename {
                v.extensions
                    .insert(POSIX_RENAME_EXT.to_string(), "1".to_string());
            }
            if self.opts.advertise_hash_file {
                v.extensions
                    .insert(HASH_FILE_EXT.to_string(), "1".to_string());
            }
            Ok(v)
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: OpenFlags,
            _attrs: FileAttributes,
        ) -> std::result::Result<Handle, Self::Error> {
            let full = self.resolve(&filename);
            let opts: std::fs::OpenOptions = pflags.into();
            let file = tokio::fs::OpenOptions::from(opts)
                .open(&full)
                .await
                .map_err(Self::map_err)?;
            self.next_handle += 1;
            let handle = format!("h{}", self.next_handle);
            self.handles.insert(handle.clone(), file);
            Ok(Handle { id, handle })
        }

        async fn close(
            &mut self,
            id: u32,
            handle: String,
        ) -> std::result::Result<Status, Self::Error> {
            let mut f = self.handles.remove(&handle).ok_or(StatusCode::Failure)?;
            f.flush().await.map_err(Self::map_err)?;
            Ok(Self::ok_status(id))
        }

        async fn write(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            data: Vec<u8>,
        ) -> std::result::Result<Status, Self::Error> {
            if let Some(after) = self.opts.fail_writes_after
                && self.write_calls.fetch_add(1, Ordering::SeqCst) >= after
            {
                return Err(StatusCode::Failure);
            }
            let f = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
            f.seek(SeekFrom::Start(offset))
                .await
                .map_err(Self::map_err)?;
            f.write_all(&data).await.map_err(Self::map_err)?;
            Ok(Self::ok_status(id))
        }

        async fn stat(&mut self, id: u32, path: String) -> std::result::Result<Attrs, Self::Error> {
            let meta = tokio::fs::metadata(self.resolve(&path))
                .await
                .map_err(Self::map_err)?;
            Ok(Attrs {
                id,
                attrs: Self::attrs_from_meta(&meta),
            })
        }

        async fn lstat(&mut self, id: u32, path: String) -> std::result::Result<Attrs, Self::Error> {
            let meta = tokio::fs::symlink_metadata(self.resolve(&path))
                .await
                .map_err(Self::map_err)?;
            Ok(Attrs {
                id,
                attrs: Self::attrs_from_meta(&meta),
            })
        }

        async fn remove(
            &mut self,
            id: u32,
            filename: String,
        ) -> std::result::Result<Status, Self::Error> {
            tokio::fs::remove_file(self.resolve(&filename))
                .await
                .map_err(Self::map_err)?;
            Ok(Self::ok_status(id))
        }

        async fn rename(
            &mut self,
            id: u32,
            oldpath: String,
            newpath: String,
        ) -> std::result::Result<Status, Self::Error> {
            let from = self.resolve(&oldpath);
            let to = self.resolve(&newpath);
            // Standard SFTP v3 rejects renaming over an existing destination.
            if tokio::fs::symlink_metadata(&to).await.is_ok() {
                return Err(StatusCode::Failure);
            }
            tokio::fs::rename(from, to).await.map_err(Self::map_err)?;
            Ok(Self::ok_status(id))
        }

        async fn realpath(
            &mut self,
            id: u32,
            path: String,
        ) -> std::result::Result<Name, Self::Error> {
            let _ = path;
            Ok(Name {
                id,
                files: vec![russh_sftp::protocol::File::dummy("/")],
            })
        }

        async fn extended(
            &mut self,
            id: u32,
            request: String,
            data: Vec<u8>,
        ) -> std::result::Result<Packet, Self::Error> {
            if request == POSIX_RENAME_EXT && self.opts.advertise_posix_rename {
                if data.len() < 8 {
                    return Err(StatusCode::BadMessage);
                }
                let old_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
                if data.len() < 4 + old_len + 4 {
                    return Err(StatusCode::BadMessage);
                }
                let old_path = std::str::from_utf8(&data[4..4 + old_len])
                    .map_err(|_| StatusCode::BadMessage)?;
                let new_off = 4 + old_len;
                let new_len = u32::from_be_bytes([
                    data[new_off],
                    data[new_off + 1],
                    data[new_off + 2],
                    data[new_off + 3],
                ]) as usize;
                if data.len() < new_off + 4 + new_len {
                    return Err(StatusCode::BadMessage);
                }
                let new_path = std::str::from_utf8(&data[new_off + 4..new_off + 4 + new_len])
                    .map_err(|_| StatusCode::BadMessage)?;
                let from = self.resolve(old_path);
                let to = self.resolve(new_path);
                if tokio::fs::metadata(&to).await.is_ok_and(|m| m.is_dir()) {
                    return Err(StatusCode::Failure);
                }
                tokio::fs::rename(from, to).await.map_err(Self::map_err)?;
                return Ok(Packet::Status(Self::ok_status(id)));
            }
            if request == HASH_FILE_EXT && self.opts.advertise_hash_file {
                if data.len() < 20 {
                    return Err(StatusCode::BadMessage);
                }
                let path_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
                if data.len() < 4 + path_len + 16 {
                    return Err(StatusCode::BadMessage);
                }
                let path = std::str::from_utf8(&data[4..4 + path_len])
                    .map_err(|_| StatusCode::BadMessage)?;
                let bytes = tokio::fs::read(self.resolve(path))
                    .await
                    .map_err(Self::map_err)?;
                let digest = Sha256::digest(&bytes).to_vec();
                return Ok(Packet::ExtendedReply(
                    russh_sftp::protocol::ExtendedReply { id, data: digest },
                ));
            }
            Err(StatusCode::OpUnsupported)
        }
    }

    async fn connect_mock_sftp(
        root: PathBuf,
        opts: MockSftpOpts,
    ) -> (RawSftpSession, SftpCapabilities) {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let handler = MockSftpServer::new(root, opts);
        tokio::spawn(async move {
            russh_sftp::server::run(server_io, handler).await;
        });
        let raw = RawSftpSession::new(client_io);
        raw.set_timeout(15).await;
        let version = raw.init().await.expect("mock SFTP init");
        let caps = SftpCapabilities::from_version(&version);
        (raw, caps)
    }

    fn list_part_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".mh-upload-") && name.ends_with(".part"))
            .collect()
    }

    #[test]
    fn sanitize_drop_filename_blocks_traversal_and_keeps_basename() {
        assert_eq!(
            sanitize_drop_filename(Path::new("/storage/emulated/0/DCIM/photo.jpg")).unwrap(),
            "photo.jpg"
        );
        assert!(sanitize_drop_filename(Path::new("..")).is_err());
        assert!(sanitize_drop_filename(Path::new(".")).is_err());
        assert!(sanitize_drop_filename(Path::new("")).is_err());
    }

    #[test]
    fn join_remote_normalizes_slashes() {
        assert_eq!(
            join_remote("/home/alice/", "Downloads"),
            "/home/alice/Downloads"
        );
        assert_eq!(join_remote("/", "file.txt"), "/file.txt");
    }

    #[test]
    fn sibling_temp_upload_path_builds_unique_sibling_across_platforms() {
        assert_eq!(
            sibling_temp_upload_path("/home/alice/report.pdf", "1234abcd"),
            "/home/alice/.mh-upload-1234abcd.part"
        );
        assert_eq!(
            sibling_temp_upload_path("/report.pdf", "deadbeef"),
            "/.mh-upload-deadbeef.part"
        );
        assert_eq!(
            sibling_temp_upload_path("report.pdf", "cafebabe"),
            ".mh-upload-cafebabe.part"
        );
        assert_eq!(
            sibling_temp_upload_path(r"C:\Users\alice\report.pdf", "00112233"),
            r"C:\Users\alice\.mh-upload-00112233.part"
        );
    }

    #[test]
    fn sftp_upload_params_defaults_overwrite_to_false() {
        let p: SftpUploadParams = serde_json::from_value(serde_json::json!({
            "agent_id": "agent-1",
            "local_path": "/tmp/a.txt"
        }))
        .unwrap();
        assert!(!p.overwrite);
    }

    #[tokio::test]
    async fn upload_refuses_overwrite_by_default_and_preserves_existing_file() {
        let remote_dir = TempDir::new().unwrap();
        let local_dir = TempDir::new().unwrap();
        let existing_remote = remote_dir.path().join("important.txt");
        fs::write(&existing_remote, b"original-precious-data").unwrap();
        let local_src = local_dir.path().join("important.txt");
        fs::write(&local_src, b"replacement-payload").unwrap();

        let (raw, caps) = connect_mock_sftp(
            remote_dir.path().to_path_buf(),
            MockSftpOpts {
                advertise_posix_rename: true,
                advertise_hash_file: true,
                fail_writes_after: None,
            },
        )
        .await;

        let mut f = File::open(&local_src).unwrap();
        let err = upload_via_raw_session(
            &raw,
            caps,
            MH_SFTP_SUBSYSTEM.to_string(),
            &mut f,
            "important.txt",
            Some("/important.txt"),
            false,
        )
        .await
        .expect_err("default overwrite=false must reject existing remote file");

        assert!(
            err.to_string().contains("remote file already exists"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read(&existing_remote).unwrap(), b"original-precious-data");
        assert!(list_part_files(remote_dir.path()).is_empty());
    }

    #[tokio::test]
    async fn upload_overwrite_true_replaces_atomically_and_preserves_original_when_unsupported() {
        // 1. Server advertising `posix-rename@openssh.com`: atomic overwrite succeeds cleanly.
        {
            let remote_dir = TempDir::new().unwrap();
            let local_dir = TempDir::new().unwrap();
            let existing_remote = remote_dir.path().join("doc.bin");
            fs::write(&existing_remote, b"old-version").unwrap();
            let local_src = local_dir.path().join("doc.bin");
            let new_bytes = vec![0xABu8; 100 * 1024];
            fs::write(&local_src, &new_bytes).unwrap();

            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_posix_rename: true,
                    advertise_hash_file: true,
                    fail_writes_after: None,
                },
            )
            .await;

            let mut f = File::open(&local_src).unwrap();
            let res = upload_via_raw_session(
                &raw,
                caps,
                MH_SFTP_SUBSYSTEM.to_string(),
                &mut f,
                "doc.bin",
                Some("/doc.bin"),
                true,
            )
            .await
            .expect("explicit overwrite=true should succeed with posix-rename");

            assert_eq!(res.bytes_written, new_bytes.len() as u64);
            assert_eq!(res.sha256, hex::encode(Sha256::digest(&new_bytes)));
            assert_eq!(fs::read(&existing_remote).unwrap(), new_bytes);
            assert!(list_part_files(remote_dir.path()).is_empty());
        }

        // 2. Server WITHOUT atomic replace support (SFTP v3 rejecting rename over existing):
        //    MUST fail closed, remove ONLY the temp `.part` file, and preserve original untouched!
        {
            let remote_dir = TempDir::new().unwrap();
            let local_dir = TempDir::new().unwrap();
            let existing_remote = remote_dir.path().join("doc.bin");
            fs::write(&existing_remote, b"old-precious-version").unwrap();
            let local_src = local_dir.path().join("doc.bin");
            fs::write(&local_src, vec![0xCDu8; 80 * 1024]).unwrap();

            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_posix_rename: false,
                    advertise_hash_file: false,
                    fail_writes_after: None,
                },
            )
            .await;

            let mut f = File::open(&local_src).unwrap();
            let err = upload_via_raw_session(
                &raw,
                caps,
                STD_SFTP_SUBSYSTEM.to_string(),
                &mut f,
                "doc.bin",
                Some("/doc.bin"),
                true,
            )
            .await
            .expect_err("non-atomic overwrite must fail closed instead of deleting original");

            assert!(
                err.to_string()
                    .contains("remote SFTP server does not support atomic replacement; original file preserved"),
                "unexpected error: {err}"
            );
            assert_eq!(fs::read(&existing_remote).unwrap(), b"old-precious-version");
            assert!(
                list_part_files(remote_dir.path()).is_empty(),
                "failed non-atomic overwrite must remove temporary .part file"
            );
        }

        // 3. Explicit dot-relative destinations (`"."` and `"./file"`) stay in `.` and never fall back to `Downloads/`.
        {
            let remote_dir = TempDir::new().unwrap();
            let local_dir = TempDir::new().unwrap();
            fs::create_dir(remote_dir.path().join("Downloads")).unwrap();
            let local_src = local_dir.path().join("note.txt");
            fs::write(&local_src, b"dot-dir-payload").unwrap();

            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts::default(),
            )
            .await;

            let mut f = File::open(&local_src).unwrap();
            let res = upload_via_raw_session(
                &raw,
                caps,
                STD_SFTP_SUBSYSTEM.to_string(),
                &mut f,
                "note.txt",
                Some("./note.txt"),
                false,
            )
            .await
            .expect("explicit ./note.txt upload must succeed in root dir");

            assert_eq!(res.remote_path, "./note.txt");
            assert_eq!(
                fs::read(remote_dir.path().join("note.txt")).unwrap(),
                b"dot-dir-payload"
            );
            assert!(!remote_dir.path().join("Downloads/note.txt").exists());
            assert!(list_part_files(remote_dir.path()).is_empty());
        }
    }

    #[tokio::test]
    async fn upload_mid_stream_failure_cleans_temp_and_preserves_existing_file() {
        let remote_dir = TempDir::new().unwrap();
        let local_dir = TempDir::new().unwrap();
        let existing_remote = remote_dir.path().join("archive.tar");
        fs::write(&existing_remote, b"untouched-original-bytes").unwrap();
        let local_src = local_dir.path().join("archive.tar");
        // > 2 chunks so the second write fails mid-transfer.
        fs::write(&local_src, vec![0x5Au8; 150 * 1024]).unwrap();

        let (raw, caps) = connect_mock_sftp(
            remote_dir.path().to_path_buf(),
            MockSftpOpts {
                advertise_posix_rename: true,
                advertise_hash_file: false,
                fail_writes_after: Some(1),
            },
        )
        .await;

        let mut f = File::open(&local_src).unwrap();
        let err = upload_via_raw_session(
            &raw,
            caps,
            STD_SFTP_SUBSYSTEM.to_string(),
            &mut f,
            "archive.tar",
            Some("/archive.tar"),
            true,
        )
        .await
        .expect_err("mid-upload write error must fail");

        assert!(err.to_string().contains("writing remote temp"), "{err}");
        assert_eq!(
            fs::read(&existing_remote).unwrap(),
            b"untouched-original-bytes"
        );
        assert!(
            list_part_files(remote_dir.path()).is_empty(),
            "failed upload must remove temporary sibling .part file"
        );
    }

    #[tokio::test]
    async fn upload_rejects_remote_directory_destination_even_when_overwrite_true() {
        let remote_dir = TempDir::new().unwrap();
        let local_dir = TempDir::new().unwrap();
        let target_dir = remote_dir.path().join("folder");
        fs::create_dir(&target_dir).unwrap();
        let local_src = local_dir.path().join("folder");
        fs::write(&local_src, b"not-a-dir").unwrap();

        let (raw, caps) = connect_mock_sftp(
            remote_dir.path().to_path_buf(),
            MockSftpOpts::default(),
        )
        .await;

        let mut f = File::open(&local_src).unwrap();
        let err = upload_via_raw_session(
            &raw,
            caps,
            STD_SFTP_SUBSYSTEM.to_string(),
            &mut f,
            "folder",
            Some("/folder"),
            true,
        )
        .await
        .expect_err("uploading file onto a directory must fail");

        assert!(err.to_string().contains("is a directory"), "{err}");
        assert!(target_dir.is_dir());
        assert!(list_part_files(remote_dir.path()).is_empty());
    }
}
