//! SFTP file drop, directory listing, and download over passwordless MeshHarbor SSH grants
//! (`mh-sftp@meshharbor.net` with fallback to standard `sftp`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::stream::{FuturesOrdered, StreamExt};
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
/// Default bounded in-flight pipelined SFTP requests (8 x 64 KiB = 512 KiB BDP window).
pub const DEFAULT_MOBILE_PIPELINE_DEPTH: usize = 8;
/// Maximum allowed in-flight pipelined SFTP requests on mobile devices (1 MiB window).
pub const MAX_MOBILE_PIPELINE_DEPTH: usize = 16;
/// Periodic durable checkpoint interval during resumable mobile downloads (2 MiB).
const MOBILE_DOWNLOAD_CHECKPOINT_BYTES: u64 = 2 * 1024 * 1024;
/// Default bounded transient reconnect retries for mobile SFTP transfers.
const DEFAULT_MOBILE_RETRIES: usize = 3;
const MOBILE_RETRY_BACKOFF_MS: &[u64] = &[500, 1_500, 4_000];
const SFTP_OP_TIMEOUT_SECS: u64 = 60;

fn default_true() -> bool {
    true
}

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
    /// Enable deterministic `.stage` prefix-verified resume across disconnects (defaults to `true`).
    #[serde(default = "default_true")]
    pub resumable: bool,
    /// Bounded in-flight pipelined SFTP write requests (default `8`, clamped `1..=16`).
    #[serde(default)]
    pub max_inflight: Option<usize>,
    #[serde(default)]
    pub two_factor_code: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpUploadResult {
    pub remote_path: String,
    pub bytes_written: u64,
    #[serde(default)]
    pub resumed_from: u64,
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
    /// Enable deterministic `.stage` prefix-verified resume across disconnects (defaults to `true`).
    #[serde(default = "default_true")]
    pub resumable: bool,
    /// Bounded in-flight pipelined SFTP read requests (default `8`, clamped `1..=16`).
    #[serde(default)]
    pub max_inflight: Option<usize>,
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
    #[serde(default)]
    pub resumed_from: u64,
    pub sha256: String,
    pub subsystem: String,
}

/// Cooperative cancellation handle for mobile SFTP uploads and downloads.
#[derive(Debug, Clone, Default)]
pub struct SftpCancelToken {
    cancelled: Arc<AtomicBool>,
}

impl SftpCancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Durable checkpoint sidecar for resumable mobile SFTP downloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MobileDownloadStageMeta {
    remote_path: String,
    remote_size: u64,
    remote_mtime: Option<u32>,
    verified_offset: u64,
    prefix_sha256: String,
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

/// Deterministic sibling staging path (`<parent>/.mh-stage-<tag16>.part`) derived from
/// `(dest_path, total_size, head_tag)` so interrupted mobile uploads resume instead of
/// restarting from byte 0.
pub fn deterministic_remote_stage_path(dest_path: &str, fingerprint: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"mh-mobile-upload-stage-v1\0");
    h.update(dest_path.as_bytes());
    h.update(b"\0");
    h.update(fingerprint.as_bytes());
    let tag = &hex::encode(h.finalize())[..16];
    let trimmed = dest_path.trim();
    let uses_backslash = trimmed.contains('\\') && !trimmed.contains('/');
    let sep = if uses_backslash { '\\' } else { '/' };
    let stage_name = format!(".mh-stage-{tag}.part");
    match trimmed.rfind(sep) {
        Some(0) => format!("{sep}{stage_name}"),
        Some(idx) => format!("{}{sep}{stage_name}", &trimmed[..idx]),
        None => stage_name,
    }
}

/// Deterministic local staging data + metadata sidecar paths next to `local_path`.
pub fn deterministic_local_download_stage_paths(
    local_path: &Path,
    remote_path: &str,
) -> (PathBuf, PathBuf) {
    let mut h = Sha256::new();
    h.update(b"mh-mobile-download-stage-v1\0");
    h.update(remote_path.as_bytes());
    h.update(b"\0");
    h.update(local_path.to_string_lossy().as_bytes());
    let tag = &hex::encode(h.finalize())[..16];
    let base = local_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let part = local_path.with_file_name(format!(".{base}.mh-stage-{tag}.part"));
    let meta = local_path.with_file_name(format!(".{base}.mh-stage-{tag}.meta.json"));
    (part, meta)
}

fn clamp_pipeline_depth(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(DEFAULT_MOBILE_PIPELINE_DEPTH)
        .clamp(1, MAX_MOBILE_PIPELINE_DEPTH)
}

fn is_transient_mobile_sftp_err(err: &MobileError) -> bool {
    match err {
        MobileError::Timeout(_) | MobileError::Network(_) | MobileError::Io(_) => true,
        MobileError::Sftp(msg) | MobileError::Ssh(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("timeout")
                || lower.contains("timed out")
                || lower.contains("eof")
                || lower.contains("closed")
                || lower.contains("broken pipe")
                || lower.contains("connection reset")
                || lower.contains("disconnected")
                || lower.contains("channel")
        }
        _ => false,
    }
}

/// Compute a lightweight local file fingerprint (`size:head64k_sha256`) without reading the
/// whole file into memory, leaving the cursor reset at offset 0.
fn local_upload_fingerprint(local_file: &mut File, total_size: u64) -> Result<String> {
    local_file.seek(SeekFrom::Start(0))?;
    let mut head = vec![0u8; total_size.min(SFTP_CHUNK_SIZE as u64) as usize];
    let mut read_so_far = 0usize;
    while read_so_far < head.len() {
        let n = local_file.read(&mut head[read_so_far..])?;
        if n == 0 {
            break;
        }
        read_so_far += n;
    }
    local_file.seek(SeekFrom::Start(0))?;
    let head_hex = hex::encode(Sha256::digest(&head[..read_so_far]));
    Ok(format!("{total_size}:{}", &head_hex[..16]))
}

/// Hash the first `len` bytes of `file` sequentially, returning `(hex_digest, running_hasher)`
/// with the file cursor positioned at `len`.
fn hash_local_file_prefix(file: &mut File, len: u64) -> Result<(String, Sha256)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; SFTP_CHUNK_SIZE];
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            return Err(MobileError::Sftp(format!(
                "local file ended early while verifying prefix ({remaining} bytes short)"
            )));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let hex_digest = hex::encode(hasher.clone().finalize());
    Ok((hex_digest, hasher))
}

fn compare_local_prefix_bytes(
    local_file: &mut File,
    local_buf: &mut [u8],
    hasher: &mut Sha256,
    remote_slice: &[u8],
) -> Result<bool> {
    let mut pos = 0usize;
    while pos < remote_slice.len() {
        let step = (remote_slice.len() - pos).min(local_buf.len());
        match local_file.read_exact(&mut local_buf[..step]) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        if local_buf[..step] != remote_slice[pos..pos + step] {
            return Ok(false);
        }
        hasher.update(&remote_slice[pos..pos + step]);
        pos += step;
    }
    Ok(true)
}

/// Stream-verify `[0, length)` of an already-open remote SFTP handle against the local
/// staging file using bounded pipelined reads (`pipeline_depth`), returning the running
/// SHA-256 state over `[0, length)` on exact match or `Ok(None)` on any mismatch/short read.
async fn verify_live_remote_prefix_against_local(
    raw: &RawSftpSession,
    remote_handle: &str,
    local_file: &mut File,
    length: u64,
    pipeline_depth: usize,
) -> Result<Option<Sha256>> {
    local_file.seek(SeekFrom::Start(0))?;
    if length == 0 {
        return Ok(Some(Sha256::new()));
    }

    let mut hasher = Sha256::new();
    let mut verified: u64 = 0;
    let mut next_req_offset: u64 = 0;
    let mut inflight = FuturesOrdered::new();
    let mut local_buf = vec![0u8; SFTP_CHUNK_SIZE];

    while next_req_offset < length || !inflight.is_empty() {
        while next_req_offset < length && inflight.len() < pipeline_depth {
            let want = (length - next_req_offset).min(SFTP_CHUNK_SIZE as u64) as u32;
            let req_off = next_req_offset;
            next_req_offset = next_req_offset.saturating_add(u64::from(want));
            inflight.push_back(async move {
                match raw.read(remote_handle, req_off, want).await {
                    Ok(chunk) => Ok((req_off, chunk.data)),
                    Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => {
                        Ok((req_off, Vec::new()))
                    }
                    Err(e) => Err(MobileError::Sftp(format!(
                        "verifying remote prefix at {req_off}: {e}"
                    ))),
                }
            });
        }

        if let Some(chunk_res) = inflight.next().await {
            let (req_off, data) = chunk_res?;
            if data.is_empty() {
                return Ok(None);
            }
            // Handle servers that cap single read replies below `SFTP_CHUNK_SIZE`:
            // synchronously read and compare any gap `[verified, req_off)` before `data`.
            while verified < req_off {
                let gap_want = (req_off - verified).min(SFTP_CHUNK_SIZE as u64) as u32;
                let gap_data = match raw.read(remote_handle, verified, gap_want).await {
                    Ok(chunk) => chunk.data,
                    Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => {
                        return Ok(None);
                    }
                    Err(e) => {
                        return Err(MobileError::Sftp(format!(
                            "verifying remote prefix gap at {verified}: {e}"
                        )));
                    }
                };
                if gap_data.is_empty() {
                    return Ok(None);
                }
                let usable = gap_data.len().min((req_off - verified) as usize);
                if !compare_local_prefix_bytes(
                    local_file,
                    &mut local_buf,
                    &mut hasher,
                    &gap_data[..usable],
                )? {
                    return Ok(None);
                }
                verified = verified.saturating_add(usable as u64);
            }
            if req_off != verified {
                return Ok(None);
            }
            let usable = data.len().min((length - verified) as usize);
            if !compare_local_prefix_bytes(
                local_file,
                &mut local_buf,
                &mut hasher,
                &data[..usable],
            )? {
                return Ok(None);
            }
            verified = verified.saturating_add(usable as u64);
        }
    }

    // If the trailing pipelined reply was shorter than requested, finish `[verified, length)`.
    while verified < length {
        let want = (length - verified).min(SFTP_CHUNK_SIZE as u64) as u32;
        let data = match raw.read(remote_handle, verified, want).await {
            Ok(chunk) => chunk.data,
            Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => return Ok(None),
            Err(e) => {
                return Err(MobileError::Sftp(format!(
                    "verifying remote prefix tail at {verified}: {e}"
                )));
            }
        };
        if data.is_empty() {
            return Ok(None);
        }
        let usable = data.len().min((length - verified) as usize);
        if !compare_local_prefix_bytes(
            local_file,
            &mut local_buf,
            &mut hasher,
            &data[..usable],
        )? {
            return Ok(None);
        }
        verified = verified.saturating_add(usable as u64);
    }

    Ok(Some(hasher))
}

/// Compute remote SHA-256 of `[0, length)` using 1-RTT `hash-file@meshharbor.net` when
/// supported, or bounded pipelined SFTP reads as a fallback on standard SFTP servers.
async fn hash_remote_prefix_pipelined(
    raw: &RawSftpSession,
    caps: SftpCapabilities,
    path: &str,
    length: u64,
    pipeline_depth: usize,
) -> std::result::Result<String, SftpError> {
    if length == 0 {
        return Ok(hex::encode(Sha256::new().finalize()));
    }
    if caps.has_hash_file
        && let Ok(Some(digest)) = verify_remote_hash_file(raw, path, length).await
    {
        return Ok(digest);
    }

    let handle = raw
        .open(path, OpenFlags::READ, FileAttributes::empty())
        .await?
        .handle;
    let handle_ref = handle.as_str();
    let res = async {
        let mut inflight = FuturesOrdered::new();
        let mut next_offset: u64 = 0;
        let mut hasher = Sha256::new();
        let mut hashed: u64 = 0;

        while next_offset < length || !inflight.is_empty() {
            while next_offset < length && inflight.len() < pipeline_depth {
                let want = (length - next_offset).min(SFTP_CHUNK_SIZE as u64) as u32;
                let req_off = next_offset;
                next_offset = next_offset.saturating_add(u64::from(want));
                inflight.push_back(async move {
                    let data = raw.read(handle_ref, req_off, want).await?;
                    Ok::<(u64, Vec<u8>), SftpError>((req_off, data.data))
                });
            }
            if let Some(chunk_res) = inflight.next().await {
                let (_off, data) = chunk_res?;
                if data.is_empty() {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "remote '{path}' truncated during prefix hash at {hashed}/{length}"
                    )));
                }
                hasher.update(&data);
                hashed = hashed.saturating_add(data.len() as u64);
            }
        }
        if hashed != length {
            return Err(SftpError::UnexpectedBehavior(format!(
                "remote '{path}' prefix hash short read ({hashed}/{length})"
            )));
        }
        Ok(hex::encode(hasher.finalize()))
    }
    .await;
    let _ = raw.close(&handle).await;
    res
}

fn write_download_stage_meta(meta_path: &Path, meta: &MobileDownloadStageMeta) -> Result<()> {
    let bytes = serde_json::to_vec(meta)?;
    let tmp = meta_path.with_extension("meta.tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, meta_path)?;
    Ok(())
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

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn upload_via_raw_session(
    raw: &RawSftpSession,
    caps: SftpCapabilities,
    subsystem: String,
    local_file: &mut File,
    file_name: &str,
    explicit_remote_path: Option<&str>,
    overwrite: bool,
) -> Result<SftpUploadResult> {
    upload_via_raw_session_opts(
        raw,
        caps,
        subsystem,
        local_file,
        file_name,
        explicit_remote_path,
        overwrite,
        false,
        DEFAULT_MOBILE_PIPELINE_DEPTH,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn upload_via_raw_session_opts(
    raw: &RawSftpSession,
    caps: SftpCapabilities,
    subsystem: String,
    local_file: &mut File,
    file_name: &str,
    explicit_remote_path: Option<&str>,
    overwrite: bool,
    resumable: bool,
    pipeline_depth: usize,
    cancel: Option<&SftpCancelToken>,
) -> Result<SftpUploadResult> {
    let pipeline_depth = pipeline_depth.clamp(1, MAX_MOBILE_PIPELINE_DEPTH);
    let total_size = local_file.metadata()?.len();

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

    // Determine staging path & verified resume offset.
    let (temp_path, remote_handle, mut resume_offset, mut hasher) = if resumable {
        let fp = local_upload_fingerprint(local_file, total_size)?;
        let stage_path = deterministic_remote_stage_path(&remote_dest, &fp);
        let mut verified_resume: u64 = 0;
        let mut running_hasher = Sha256::new();

        if let Some(st) = remote_entry_attrs(raw, &stage_path).await?
            && !st.is_dir()
            && !st.is_symlink()
        {
            let remote_len = st.size.unwrap_or(0).min(total_size);
            if remote_len > 0 {
                let (local_prefix_sha, prefix_hasher) =
                    hash_local_file_prefix(local_file, remote_len)?;
                match hash_remote_prefix_pipelined(raw, caps, &stage_path, remote_len, pipeline_depth)
                    .await
                {
                    Ok(remote_prefix_sha)
                        if remote_prefix_sha.eq_ignore_ascii_case(&local_prefix_sha) =>
                    {
                        verified_resume = remote_len;
                        running_hasher = prefix_hasher;
                    }
                    Ok(_) => {
                        // Prefix mismatch — discard stale stage and restart cleanly from 0.
                        let _ = raw.remove(&stage_path).await;
                        local_file.seek(SeekFrom::Start(0))?;
                    }
                    Err(_) => {
                        local_file.seek(SeekFrom::Start(0))?;
                    }
                }
            }
        } else {
            local_file.seek(SeekFrom::Start(0))?;
        }

        let open_flags = if verified_resume > 0 {
            OpenFlags::CREATE | OpenFlags::WRITE
        } else {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        };
        let handle = raw
            .open(&stage_path, open_flags, FileAttributes::empty())
            .await
            .map_err(|e| {
                MobileError::Sftp(format!(
                    "opening resumable stage file '{stage_path}' for '{remote_dest}': {e}"
                ))
            })?
            .handle;
        (stage_path, handle, verified_resume, running_hasher)
    } else {
        local_file.seek(SeekFrom::Start(0))?;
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
        (temp_path, remote_handle, 0u64, Sha256::new())
    };

    local_file.seek(SeekFrom::Start(resume_offset))?;
    let mut offset: u64 = resume_offset;

    // Bounded in-flight pipelined SFTP writes (`pipeline_depth` chunks concurrent on wire).
    let write_loop: Result<()> = async {
        let mut inflight = FuturesOrdered::new();
        let mut eof = false;

        while !eof || !inflight.is_empty() {
            if cancel.is_some_and(SftpCancelToken::is_cancelled) {
                // Drain in-flight writes before returning Cancelled so remote `.stage`
                // stays clean and resumable!
                while let Some(res) = inflight.next().await {
                    let _ = res;
                }
                return Err(MobileError::Sftp("SFTP upload cancelled".into()));
            }
            while !eof && inflight.len() < pipeline_depth {
                if cancel.is_some_and(SftpCancelToken::is_cancelled) {
                    break;
                }
                let mut chunk = vec![0u8; SFTP_CHUNK_SIZE];
                let n = local_file.read(&mut chunk)?;
                if n == 0 {
                    eof = true;
                    break;
                }
                chunk.truncate(n);
                hasher.update(&chunk);
                let write_off = offset;
                offset = offset.saturating_add(n as u64);
                let handle_ref = remote_handle.as_str();
                let temp_ref = temp_path.as_str();
                inflight.push_back(async move {
                    raw.write(handle_ref, write_off, chunk)
                        .await
                        .map_err(|e| {
                            MobileError::Sftp(format!(
                                "writing remote temp '{temp_ref}' at {write_off}: {e}"
                            ))
                        })
                        .map(|_| ())
                });
            }
            if let Some(res) = inflight.next().await {
                res?;
            }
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
        // Non-resumable single-shot uploads remove temp immediately; resumable uploads
        // PRESERVE `.stage` on cancellation or transient write failures so reconnects
        // resume directly from the verified prefix!
        if !resumable {
            let _ = raw.remove(&temp_path).await;
        }
        return Err(e);
    }
    if let Err(e) = close_res {
        if !resumable {
            let _ = raw.remove(&temp_path).await;
        }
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
            if !resumable {
                let _ = raw.remove(&temp_path).await;
            }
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
                if !resumable {
                    let _ = raw.remove(&temp_path).await;
                }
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

    if resume_offset > offset {
        resume_offset = offset;
    }

    Ok(SftpUploadResult {
        remote_path: remote_dest,
        bytes_written: offset,
        resumed_from: resume_offset,
        sha256: local_sha256,
        subsystem,
    })
}

/// Upload a local mobile file to a MeshHarbor peer's `Downloads/` drop folder (or explicit `remote_path`).
///
/// Validates and opens the local file first, refuses to clobber existing remote files unless
/// `overwrite == true`, streams via bounded in-flight pipelined writes into a sibling staging file
/// (deterministic & resumable across transient reconnects by default), verifies completion, and
/// atomically promotes to `remote_path`.
pub async fn upload_file(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    params: SftpUploadParams,
) -> Result<SftpUploadResult> {
    upload_file_cancellable(control, overlay, protector, account, params, None).await
}

/// Cancellable variant of [`upload_file`].
pub async fn upload_file_cancellable(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    params: SftpUploadParams,
    cancel: Option<&SftpCancelToken>,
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
    let pipeline_depth = clamp_pipeline_depth(params.max_inflight);
    let max_attempts = if params.resumable {
        DEFAULT_MOBILE_RETRIES
    } else {
        0
    };

    let mut last_err: Option<MobileError> = None;
    for attempt in 0..=max_attempts {
        if cancel.is_some_and(SftpCancelToken::is_cancelled) {
            return Err(MobileError::Sftp("SFTP upload cancelled".into()));
        }
        if attempt > 0 {
            let backoff_ms = MOBILE_RETRY_BACKOFF_MS
                .get((attempt - 1).min(MOBILE_RETRY_BACKOFF_MS.len() - 1))
                .copied()
                .unwrap_or(4_000);
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
        let sftp = match ConnectedSftp::open(
            control,
            overlay,
            protector,
            account,
            &params.agent_id,
            params.tenant_id.as_deref(),
            params.two_factor_code.clone(),
            params.account.clone(),
        )
        .await
        {
            Ok(s) => s,
            Err(e) if attempt < max_attempts && is_transient_mobile_sftp_err(&e) => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };

        let subsystem = sftp.subsystem.clone();
        let res = upload_via_raw_session_opts(
            &sftp.raw,
            sftp.caps,
            subsystem,
            &mut local_file,
            &file_name,
            params.remote_path.as_deref(),
            params.overwrite,
            params.resumable,
            pipeline_depth,
            cancel,
        )
        .await;
        sftp.close().await;

        match res {
            Ok(ok) => return Ok(ok),
            Err(e) if attempt < max_attempts && is_transient_mobile_sftp_err(&e) => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    Err(last_err.unwrap_or_else(|| MobileError::Sftp("SFTP upload failed".into())))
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

#[allow(clippy::too_many_arguments)]
async fn download_via_raw_session_opts(
    raw: &RawSftpSession,
    caps: SftpCapabilities,
    subsystem: String,
    remote_path: &str,
    local_path: &Path,
    resumable: bool,
    pipeline_depth: usize,
    cancel: Option<&SftpCancelToken>,
) -> Result<SftpDownloadResult> {
    let pipeline_depth = pipeline_depth.clamp(1, MAX_MOBILE_PIPELINE_DEPTH);
    let remote_attrs = raw
        .stat(remote_path)
        .await
        .map_err(|e| MobileError::Sftp(format!("stat remote '{remote_path}': {e}")))?
        .attrs;
    if remote_attrs.is_dir() {
        return Err(MobileError::Sftp(format!(
            "remote path '{remote_path}' is a directory"
        )));
    }
    let remote_size = remote_attrs.size;
    let remote_mtime = remote_attrs.mtime;

    let remote_handle = raw
        .open(remote_path, OpenFlags::READ, FileAttributes::empty())
        .await
        .map_err(|e| MobileError::Sftp(format!("opening remote '{remote_path}': {e}")))?
        .handle;

    let (stage_part, stage_meta) = if resumable {
        deterministic_local_download_stage_paths(local_path, remote_path)
    } else {
        let tmp = local_path.with_file_name(format!(
            ".{}.dl-{}",
            local_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file"),
            Uuid::new_v4().simple()
        ));
        let meta = tmp.with_extension("meta.json");
        (tmp, meta)
    };

    // Attempt prefix-verified resume when a matching deterministic local `.part` + `.meta` exists.
    let mut resume_offset: u64 = 0;
    let mut hasher = Sha256::new();
    let mut out_file = if resumable && stage_part.exists() {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&stage_part)?;
        let part_len = f.metadata()?.len();
        let can_try_resume = remote_size.is_none_or(|sz| part_len <= sz) && part_len > 0;
        let meta_matches = fs::read(&stage_meta)
            .ok()
            .and_then(|b| serde_json::from_slice::<MobileDownloadStageMeta>(&b).ok())
            .is_some_and(|m| {
                m.remote_path == remote_path
                    && remote_size.is_none_or(|sz| m.remote_size == sz)
                    && (m.remote_mtime.is_none() || m.remote_mtime == remote_mtime)
            });

        if can_try_resume && (meta_matches || !stage_meta.exists()) {
            let verified_hasher = if caps.has_hash_file {
                let (local_sha, prefix_hasher) = hash_local_file_prefix(&mut f, part_len)?;
                match verify_remote_hash_file(raw, remote_path, part_len).await {
                    Ok(Some(h)) if h.eq_ignore_ascii_case(&local_sha) => Some(prefix_hasher),
                    Ok(Some(_)) => None,
                    Ok(None) => verify_live_remote_prefix_against_local(
                        raw,
                        &remote_handle,
                        &mut f,
                        part_len,
                        pipeline_depth,
                    )
                    .await
                    .ok()
                    .flatten(),
                    Err(_) => None,
                }
            } else {
                // Without `hash-file@meshharbor.net`, NEVER trust local `.meta.json` alone
                // (a replaced remote file with identical size + mtime would silently corrupt
                // the resumed output). Stream-verify the live remote prefix over the
                // already-open `remote_handle` against the local `.stage` prefix bytes.
                verify_live_remote_prefix_against_local(
                    raw,
                    &remote_handle,
                    &mut f,
                    part_len,
                    pipeline_depth,
                )
                .await
                .ok()
                .flatten()
            };
            if let Some(prefix_hasher) = verified_hasher {
                resume_offset = part_len;
                hasher = prefix_hasher;
                f.seek(SeekFrom::Start(resume_offset))?;
                f
            } else {
                let _ = fs::remove_file(&stage_meta);
                f.set_len(0)?;
                f.seek(SeekFrom::Start(0))?;
                f
            }
        } else {
            let _ = fs::remove_file(&stage_meta);
            f.set_len(0)?;
            f.seek(SeekFrom::Start(0))?;
            f
        }
    } else {
        File::create(&stage_part)?
    };

    let mut offset: u64 = resume_offset;
    let mut last_checkpoint: u64 = resume_offset;

    let dl_loop: Result<()> = async {
        let mut inflight = FuturesOrdered::new();
        let mut next_req_offset: u64 = resume_offset;
        let mut reached_eof = remote_size.is_some_and(|sz| next_req_offset >= sz);

        while !reached_eof || !inflight.is_empty() {
            if cancel.is_some_and(SftpCancelToken::is_cancelled) {
                break;
            }
            while !reached_eof && inflight.len() < pipeline_depth {
                if cancel.is_some_and(SftpCancelToken::is_cancelled) {
                    break;
                }
                let want = match remote_size {
                    Some(sz) => {
                        if next_req_offset >= sz {
                            reached_eof = true;
                            break;
                        }
                        (sz - next_req_offset).min(SFTP_CHUNK_SIZE as u64) as u32
                    }
                    None => SFTP_CHUNK_SIZE as u32,
                };
                let req_off = next_req_offset;
                next_req_offset = next_req_offset.saturating_add(u64::from(want));
                let handle_ref = remote_handle.as_str();
                inflight.push_back(async move {
                    match raw.read(handle_ref, req_off, want).await {
                        Ok(chunk) => Ok((req_off, chunk.data)),
                        Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => {
                            Ok((req_off, Vec::new()))
                        }
                        Err(e) => Err(MobileError::Sftp(format!(
                            "reading remote '{remote_path}' at {req_off}: {e}"
                        ))),
                    }
                });
            }

            if let Some(chunk_res) = inflight.next().await {
                let (req_off, data) = chunk_res?;
                if data.is_empty() {
                    break;
                }
                if req_off != offset {
                    return Err(MobileError::Sftp(format!(
                        "non-contiguous SFTP read response for '{remote_path}': expected {offset}, got {req_off}"
                    )));
                }
                hasher.update(&data);
                out_file.write_all(&data)?;
                offset = offset.saturating_add(data.len() as u64);

                if resumable && offset.saturating_sub(last_checkpoint) >= MOBILE_DOWNLOAD_CHECKPOINT_BYTES {
                    out_file.sync_all()?;
                    let _ = write_download_stage_meta(
                        &stage_meta,
                        &MobileDownloadStageMeta {
                            remote_path: remote_path.to_string(),
                            remote_size: remote_size.unwrap_or(offset),
                            remote_mtime,
                            verified_offset: offset,
                            prefix_sha256: hex::encode(hasher.clone().finalize()),
                        },
                    );
                    last_checkpoint = offset;
                }

                if (data.len() as usize) < SFTP_CHUNK_SIZE
                    && remote_size.is_none_or(|sz| offset >= sz)
                {
                    reached_eof = true;
                }
            }
        }

        if cancel.is_some_and(SftpCancelToken::is_cancelled) {
            out_file.sync_all()?;
            if resumable {
                let _ = write_download_stage_meta(
                    &stage_meta,
                    &MobileDownloadStageMeta {
                        remote_path: remote_path.to_string(),
                        remote_size: remote_size.unwrap_or(offset),
                        remote_mtime,
                        verified_offset: offset,
                        prefix_sha256: hex::encode(hasher.clone().finalize()),
                    },
                );
            }
            return Err(MobileError::Sftp("SFTP download cancelled".into()));
        }

        if let Some(sz) = remote_size
            && offset != sz
        {
            return Err(MobileError::Sftp(format!(
                "short download for '{remote_path}': received {offset}/{sz} bytes"
            )));
        }

        out_file.sync_all()?;
        Ok(())
    }
    .await;

    let _ = raw.close(&remote_handle).await;
    if let Err(e) = dl_loop {
        if resumable && offset > 0 {
            let _ = out_file.sync_all();
            let _ = write_download_stage_meta(
                &stage_meta,
                &MobileDownloadStageMeta {
                    remote_path: remote_path.to_string(),
                    remote_size: remote_size.unwrap_or(offset),
                    remote_mtime,
                    verified_offset: offset,
                    prefix_sha256: hex::encode(hasher.clone().finalize()),
                },
            );
        }
        drop(out_file);
        if !resumable {
            let _ = fs::remove_file(&stage_part);
            let _ = fs::remove_file(&stage_meta);
        }
        return Err(e);
    }
    drop(out_file);
    fs::rename(&stage_part, local_path)?;
    let _ = fs::remove_file(&stage_meta);

    Ok(SftpDownloadResult {
        remote_path: remote_path.to_string(),
        local_path: local_path.to_string_lossy().to_string(),
        bytes_read: offset,
        resumed_from: resume_offset,
        sha256: hex::encode(hasher.finalize()),
        subsystem,
    })
}

/// Download a remote file from a MeshHarbor peer to `local_path` using bounded in-flight
/// pipelined reads, deterministic `.stage` prefix-verified resume across disconnects, and
/// atomic sibling rename.
pub async fn download_file(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    params: SftpDownloadParams,
) -> Result<SftpDownloadResult> {
    download_file_cancellable(control, overlay, protector, account, params, None).await
}

/// Cancellable variant of [`download_file`].
pub async fn download_file_cancellable(
    control: &Arc<ControlPlane>,
    overlay: &OverlayEngine,
    protector: &SharedSocketProtector,
    account: &AccountProfile,
    params: SftpDownloadParams,
    cancel: Option<&SftpCancelToken>,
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

    let pipeline_depth = clamp_pipeline_depth(params.max_inflight);
    let max_attempts = if params.resumable {
        DEFAULT_MOBILE_RETRIES
    } else {
        0
    };

    let mut last_err: Option<MobileError> = None;
    for attempt in 0..=max_attempts {
        if cancel.is_some_and(SftpCancelToken::is_cancelled) {
            return Err(MobileError::Sftp("SFTP download cancelled".into()));
        }
        if attempt > 0 {
            let backoff_ms = MOBILE_RETRY_BACKOFF_MS
                .get((attempt - 1).min(MOBILE_RETRY_BACKOFF_MS.len() - 1))
                .copied()
                .unwrap_or(4_000);
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
        let sftp = match ConnectedSftp::open(
            control,
            overlay,
            protector,
            account,
            &params.agent_id,
            params.tenant_id.as_deref(),
            params.two_factor_code.clone(),
            params.account.clone(),
        )
        .await
        {
            Ok(s) => s,
            Err(e) if attempt < max_attempts && is_transient_mobile_sftp_err(&e) => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };

        let subsystem = sftp.subsystem.clone();
        let res = download_via_raw_session_opts(
            &sftp.raw,
            sftp.caps,
            subsystem,
            &remote_path,
            &local_path,
            params.resumable,
            pipeline_depth,
            cancel,
        )
        .await;
        sftp.close().await;

        match res {
            Ok(ok) => return Ok(ok),
            Err(e) if attempt < max_attempts && is_transient_mobile_sftp_err(&e) => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    Err(last_err.unwrap_or_else(|| MobileError::Sftp("SFTP download failed".into())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::SeekFrom;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use russh_sftp::protocol::{Attrs, Data, Handle, Name, Status};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

    #[derive(Default)]
    struct MockSftpOpts {
        advertise_posix_rename: bool,
        advertise_hash_file: bool,
        fail_writes_after: Option<usize>,
        fail_reads_after: Option<usize>,
        fixed_mtime: Option<u32>,
        max_read_len: Option<usize>,
    }

    struct MockSftpServer {
        root: PathBuf,
        opts: MockSftpOpts,
        next_handle: u64,
        handles: HashMap<String, tokio::fs::File>,
        write_calls: Arc<AtomicUsize>,
        read_calls: Arc<AtomicUsize>,
    }

    impl MockSftpServer {
        fn new(root: PathBuf, opts: MockSftpOpts) -> Self {
            Self {
                root,
                opts,
                next_handle: 0,
                handles: HashMap::new(),
                write_calls: Arc::new(AtomicUsize::new(0)),
                read_calls: Arc::new(AtomicUsize::new(0)),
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

        fn attrs_from_meta(&self, meta: &std::fs::Metadata) -> FileAttributes {
            let mut attrs = FileAttributes::empty();
            attrs.size = Some(meta.len());
            let mode = if meta.is_dir() { 0o040755 } else { 0o100644 };
            attrs.permissions = Some(mode);
            attrs.mtime = self.opts.fixed_mtime;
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

        async fn read(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            len: u32,
        ) -> std::result::Result<Data, Self::Error> {
            if let Some(after) = self.opts.fail_reads_after
                && self.read_calls.fetch_add(1, Ordering::SeqCst) >= after
            {
                return Err(StatusCode::Failure);
            }
            let f = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
            f.seek(SeekFrom::Start(offset))
                .await
                .map_err(Self::map_err)?;
            let capped_len = match self.opts.max_read_len {
                Some(cap) => (len as usize).min(cap),
                None => len as usize,
            };
            let mut buf = vec![0u8; capped_len];
            let mut filled = 0usize;
            while filled < buf.len() {
                let n = f.read(&mut buf[filled..]).await.map_err(Self::map_err)?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                return Err(StatusCode::Eof);
            }
            buf.truncate(filled);
            Ok(Data { id, data: buf })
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
                attrs: self.attrs_from_meta(&meta),
            })
        }

        async fn lstat(&mut self, id: u32, path: String) -> std::result::Result<Attrs, Self::Error> {
            let meta = tokio::fs::symlink_metadata(self.resolve(&path))
                .await
                .map_err(Self::map_err)?;
            Ok(Attrs {
                id,
                attrs: self.attrs_from_meta(&meta),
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
                let off_start = 4 + path_len;
                let off = u64::from_be_bytes(data[off_start..off_start + 8].try_into().unwrap())
                    as usize;
                let len = u64::from_be_bytes(
                    data[off_start + 8..off_start + 16].try_into().unwrap(),
                ) as usize;
                let bytes = tokio::fs::read(self.resolve(path))
                    .await
                    .map_err(Self::map_err)?;
                let end = off.checked_add(len).ok_or(StatusCode::BadMessage)?;
                if end > bytes.len() {
                    return Err(StatusCode::Eof);
                }
                let digest = Sha256::digest(&bytes[off..end]).to_vec();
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
                ..Default::default()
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
                    ..Default::default()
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
                    ..Default::default()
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
                ..Default::default()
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

    #[tokio::test]
    async fn pipelined_resumable_upload_preserves_stage_and_resumes_only_remaining_bytes() {
        let remote_dir = TempDir::new().unwrap();
        let local_dir = TempDir::new().unwrap();
        let local_src = local_dir.path().join("video.bin");
        // 10 chunks (640 KiB) so pipelining + mid-transfer failure + resume are exercised.
        let mut payload = Vec::with_capacity(10 * SFTP_CHUNK_SIZE);
        for i in 0..(10 * SFTP_CHUNK_SIZE) {
            payload.push(((i * 31) % 251) as u8);
        }
        fs::write(&local_src, &payload).unwrap();

        // Attempt 1: fail after 3 writes -> must preserve deterministic `.mh-stage-*.part`.
        {
            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_posix_rename: true,
                    advertise_hash_file: true,
                    fail_writes_after: Some(3),
                    fail_reads_after: None,
                    ..Default::default()
                },
            )
            .await;
            let mut f = File::open(&local_src).unwrap();
            let err = upload_via_raw_session_opts(
                &raw,
                caps,
                MH_SFTP_SUBSYSTEM.to_string(),
                &mut f,
                "video.bin",
                Some("/video.bin"),
                true,
                true,
                4,
                None,
            )
            .await
            .expect_err("mid-stream failure should interrupt attempt 1");
            assert!(err.to_string().contains("writing remote temp"), "{err}");
        }

        // Verify `.mh-stage-*.part` is preserved on remote!
        let stages: Vec<String> = fs::read_dir(remote_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".mh-stage-") && n.ends_with(".part"))
            .collect();
        assert_eq!(stages.len(), 1, "resumable upload MUST preserve .stage file");
        let staged_len = fs::metadata(remote_dir.path().join(&stages[0]))
            .unwrap()
            .len();
        assert_eq!(staged_len, (3 * SFTP_CHUNK_SIZE) as u64);

        // Attempt 2: reconnect on healthy mock SFTP -> resumes from exact 3-chunk prefix!
        let (raw2, caps2) = connect_mock_sftp(
            remote_dir.path().to_path_buf(),
            MockSftpOpts {
                advertise_posix_rename: true,
                advertise_hash_file: true,
                fail_writes_after: None,
                fail_reads_after: None,
                ..Default::default()
            },
        )
        .await;
        let mut f2 = File::open(&local_src).unwrap();
        let res = upload_via_raw_session_opts(
            &raw2,
            caps2,
            MH_SFTP_SUBSYSTEM.to_string(),
            &mut f2,
            "video.bin",
            Some("/video.bin"),
            true,
            true,
            8,
            None,
        )
        .await
        .expect("attempt 2 must resume and complete byte-exact");

        assert_eq!(res.resumed_from, (3 * SFTP_CHUNK_SIZE) as u64);
        assert_eq!(res.bytes_written, payload.len() as u64);
        assert_eq!(res.sha256, hex::encode(Sha256::digest(&payload)));
        assert_eq!(fs::read(remote_dir.path().join("video.bin")).unwrap(), payload);
    }

    #[tokio::test]
    async fn pipelined_resumable_download_preserves_stage_on_interrupt_and_resumes_cleanly() {
        let remote_dir = TempDir::new().unwrap();
        let local_dir = TempDir::new().unwrap();
        let mut payload = Vec::with_capacity(9 * SFTP_CHUNK_SIZE + 1234);
        for i in 0..(9 * SFTP_CHUNK_SIZE + 1234) {
            payload.push(((i * 17) % 247) as u8);
        }
        fs::write(remote_dir.path().join("dataset.bin"), &payload).unwrap();
        let local_dst = local_dir.path().join("dataset.bin");

        // Attempt 1: fail reads after 4 chunks -> preserves local `.part` + `.meta.json`.
        {
            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_posix_rename: true,
                    advertise_hash_file: true,
                    fail_writes_after: None,
                    fail_reads_after: Some(4),
                    ..Default::default()
                },
            )
            .await;
            let err = download_via_raw_session_opts(
                &raw,
                caps,
                MH_SFTP_SUBSYSTEM.to_string(),
                "/dataset.bin",
                &local_dst,
                true,
                4,
                None,
            )
            .await
            .expect_err("mid-download read failure should interrupt attempt 1");
            assert!(err.to_string().contains("reading remote"), "{err}");
        }

        let (stage_part, stage_meta) =
            deterministic_local_download_stage_paths(&local_dst, "/dataset.bin");
        assert!(stage_part.exists(), "local stage .part must be preserved");
        assert!(stage_meta.exists(), "local stage .meta.json must be preserved");
        assert!(!local_dst.exists(), "final dst must not exist yet");

        // Attempt 2: cancelled immediately via SftpCancelToken -> still preserves stage!
        {
            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_posix_rename: true,
                    advertise_hash_file: true,
                    fail_writes_after: None,
                    fail_reads_after: None,
                    ..Default::default()
                },
            )
            .await;
            let cancel = SftpCancelToken::new();
            cancel.cancel();
            let err = download_via_raw_session_opts(
                &raw,
                caps,
                MH_SFTP_SUBSYSTEM.to_string(),
                "/dataset.bin",
                &local_dst,
                true,
                8,
                Some(&cancel),
            )
            .await
            .expect_err("cancelled download must return Cancelled");
            assert!(err.to_string().contains("cancelled"), "{err:?}");
            assert!(stage_part.exists(), "cancelled download must preserve .part");
        }

        // Attempt 3: healthy reconnect -> resumes from 4 chunks and commits byte-exact!
        let (raw3, caps3) = connect_mock_sftp(
            remote_dir.path().to_path_buf(),
            MockSftpOpts {
                advertise_posix_rename: true,
                advertise_hash_file: true,
                fail_writes_after: None,
                fail_reads_after: None,
                ..Default::default()
            },
        )
        .await;
        let res = download_via_raw_session_opts(
            &raw3,
            caps3,
            MH_SFTP_SUBSYSTEM.to_string(),
            "/dataset.bin",
            &local_dst,
            true,
            8,
            None,
        )
        .await
        .expect("attempt 3 must resume and complete byte-exact");

        assert_eq!(res.resumed_from, (4 * SFTP_CHUNK_SIZE) as u64);
        assert_eq!(res.bytes_read, payload.len() as u64);
        assert_eq!(res.sha256, hex::encode(Sha256::digest(&payload)));
        assert_eq!(fs::read(&local_dst).unwrap(), payload);
        assert!(!stage_part.exists(), "committed download removes stage part");
        assert!(!stage_meta.exists(), "committed download removes stage meta");
    }

    #[tokio::test]
    async fn download_without_hash_file_detects_replaced_remote_with_identical_size_and_mtime() {
        let remote_dir = TempDir::new().unwrap();
        let local_dir = TempDir::new().unwrap();
        let total_len = 8 * SFTP_CHUNK_SIZE + 777;
        let payload_v1: Vec<u8> = (0..total_len).map(|i| ((i * 19 + 3) % 251) as u8).collect();
        let mut payload_v2: Vec<u8> = (0..total_len).map(|i| ((i * 19 + 3) % 251) as u8).collect();
        // Flip a single byte inside the already-downloaded prefix (chunk 2) AND alter the tail,
        // while keeping exact same file size and exact same remote mtime!
        payload_v2[2 * SFTP_CHUNK_SIZE + 123] ^= 0xFF;
        payload_v2[total_len - 1] ^= 0x55;
        assert_eq!(payload_v1.len(), payload_v2.len());

        let remote_file = remote_dir.path().join("report.bin");
        fs::write(&remote_file, &payload_v1).unwrap();
        let local_dst = local_dir.path().join("report.bin");
        let shared_mtime = Some(1_735_000_000u32);

        // Attempt 1 (standard SFTP without hash-file): fail after 4 chunks, leaving valid local
        // `.part` and `.meta.json` whose `(remote_size, remote_mtime, prefix_sha256)` all match.
        {
            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_posix_rename: false,
                    advertise_hash_file: false,
                    fail_reads_after: Some(4),
                    fixed_mtime: shared_mtime,
                    ..Default::default()
                },
            )
            .await;
            assert!(!caps.has_hash_file);
            let err = download_via_raw_session_opts(
                &raw,
                caps,
                STD_SFTP_SUBSYSTEM.to_string(),
                "/report.bin",
                &local_dst,
                true,
                4,
                None,
            )
            .await
            .expect_err("attempt 1 should fail after 4 chunks");
            assert!(err.to_string().contains("reading remote"), "{err}");
        }

        let (stage_part, stage_meta) =
            deterministic_local_download_stage_paths(&local_dst, "/report.bin");
        assert_eq!(
            fs::metadata(&stage_part).unwrap().len(),
            (4 * SFTP_CHUNK_SIZE) as u64
        );
        assert!(stage_meta.exists());

        // Replace the remote file with `payload_v2` having IDENTICAL size and IDENTICAL mtime!
        fs::write(&remote_file, &payload_v2).unwrap();

        // Attempt 2: MUST stream-verify live remote prefix, detect the mismatch, restart cleanly
        // from offset 0 (`resumed_from == 0`), and produce byte-exact `payload_v2`!
        {
            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_posix_rename: false,
                    advertise_hash_file: false,
                    fixed_mtime: shared_mtime,
                    ..Default::default()
                },
            )
            .await;
            let res = download_via_raw_session_opts(
                &raw,
                caps,
                STD_SFTP_SUBSYSTEM.to_string(),
                "/report.bin",
                &local_dst,
                true,
                4,
                None,
            )
            .await
            .expect("replaced remote file must cleanly restart from offset 0");

            assert_eq!(
                res.resumed_from, 0,
                "replaced remote file with identical size + mtime MUST restart from offset 0"
            );
            assert_eq!(res.bytes_read, payload_v2.len() as u64);
            assert_eq!(res.sha256, hex::encode(Sha256::digest(&payload_v2)));
            assert_eq!(fs::read(&local_dst).unwrap(), payload_v2);
            assert!(!stage_part.exists());
            assert!(!stage_meta.exists());
        }
    }

    #[tokio::test]
    async fn download_without_hash_file_resumes_when_live_prefix_matches_and_handles_short_reads() {
        let remote_dir = TempDir::new().unwrap();
        let local_dir = TempDir::new().unwrap();
        let total_len = 6 * SFTP_CHUNK_SIZE + 512;
        let payload: Vec<u8> = (0..total_len).map(|i| ((i * 29 + 7) % 241) as u8).collect();
        fs::write(remote_dir.path().join("blob.bin"), &payload).unwrap();
        let local_dst = local_dir.path().join("blob.bin");
        let shared_mtime = Some(1_735_000_123u32);

        // Attempt 1 fails after 3 chunks without hash-file extension.
        {
            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_hash_file: false,
                    fail_reads_after: Some(3),
                    fixed_mtime: shared_mtime,
                    ..Default::default()
                },
            )
            .await;
            let _ = download_via_raw_session_opts(
                &raw,
                caps,
                STD_SFTP_SUBSYSTEM.to_string(),
                "/blob.bin",
                &local_dst,
                true,
                3,
                None,
            )
            .await
            .expect_err("attempt 1 fails after 3 chunks");
        }

        // Verify live prefix helper handles servers capping read responses below 64 KiB (24 KiB).
        {
            let (raw, _) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_hash_file: false,
                    max_read_len: Some(24 * 1024),
                    ..Default::default()
                },
            )
            .await;
            let (stage_part, _) =
                deterministic_local_download_stage_paths(&local_dst, "/blob.bin");
            let mut local_f = File::open(&stage_part).unwrap();
            let handle = raw
                .open("/blob.bin", OpenFlags::READ, FileAttributes::empty())
                .await
                .unwrap()
                .handle;
            let verified = verify_live_remote_prefix_against_local(
                &raw,
                &handle,
                &mut local_f,
                (3 * SFTP_CHUNK_SIZE) as u64,
                4,
            )
            .await
            .unwrap()
            .expect("short-read SFTP server must still verify identical prefix");
            assert_eq!(
                hex::encode(verified.finalize()),
                hex::encode(Sha256::digest(&payload[..3 * SFTP_CHUNK_SIZE]))
            );
            let _ = raw.close(&handle).await;
        }

        // Attempt 2 resumes cleanly from 3 chunks when live remote bytes match.
        {
            let (raw, caps) = connect_mock_sftp(
                remote_dir.path().to_path_buf(),
                MockSftpOpts {
                    advertise_hash_file: false,
                    fixed_mtime: shared_mtime,
                    ..Default::default()
                },
            )
            .await;
            let res = download_via_raw_session_opts(
                &raw,
                caps,
                STD_SFTP_SUBSYSTEM.to_string(),
                "/blob.bin",
                &local_dst,
                true,
                4,
                None,
            )
            .await
            .expect("matching live prefix must resume cleanly");
            assert_eq!(res.resumed_from, (3 * SFTP_CHUNK_SIZE) as u64);
            assert_eq!(res.bytes_read, payload.len() as u64);
            assert_eq!(res.sha256, hex::encode(Sha256::digest(&payload)));
            assert_eq!(fs::read(&local_dst).unwrap(), payload);
        }
    }
}
