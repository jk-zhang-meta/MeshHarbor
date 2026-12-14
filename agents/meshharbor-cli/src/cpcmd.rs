// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh cp <src> <dst>` — resumable, disconnect-tolerant CLI file copy over
//! MeshHarbor SSH/SFTP grants.
//!
//! Security and reliability guarantees:
//! - Pins the resolved target device identity (`node_id`) and SSH host public
//!   key across every reconnect attempt so a display-name collision or MITM
//!   host-key swap can never redirect a resumed transfer.
//! - Holds exclusive staging locks (OS `File::try_lock` locally; token-bound
//!   `CREATE|EXCLUDE` lock file remotely) so concurrent `mh cp` runs cannot
//!   corrupt each other's `.part` files.
//! - Creates/opens staging files with `0600` private permissions and `O_NOFOLLOW`
//!   (locally) / `lstat`+`fstat` regular-file verification (remotely).
//! - Verifies the full SHA-256 of any resumed prefix before appending, verifies
//!   source immutability across retries, and commits atomically via
//!   `posix-rename@openssh.com` (or safe backup-swap fallback) while preserving
//!   existing destination permissions.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use rand::RngCore;
use russh::keys::ssh_key::{PrivateKey, PublicKey};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, Packet, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

#[path = "cp/mod.rs"]
pub mod cp;
pub use cp::args::{CpCliArgs, ProgressMode};
pub use cp::run_args;

use crate::localclient;
use crate::sshcmd::{home_relative, mint_session_key, remote_part};

const SSH_USER: &str = "meshharbor";
const MH_SFTP_SUBSYSTEM: &str = "mh-sftp@meshharbor.net";
const CHUNK_SIZE: usize = 64 * 1024;
const MAX_LIMITS_CHUNK_SIZE: u64 = 256 * 1024;
const DEFAULT_CONCURRENCY: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const SFTP_OP_TIMEOUT_SECS: u64 = 20;
const MAX_META_BYTES: u64 = 4096;
const META_CHECKPOINT_INTERVAL: u64 = 1024 * 1024;
pub(crate) const RETRY_BACKOFF_MS: &[u64] = &[250, 500, 1000, 2000, 4000, 5000];
const POSIX_RENAME_EXT: &str = "posix-rename@openssh.com";
const STATVFS_EXT: &str = "statvfs@openssh.com";
const HASH_FILE_EXT: &str = "hash-file@meshharbor.net";
const HASH_HANDLE_EXT: &str = "hash-handle@meshharbor.net";
pub(crate) const COMMIT_HANDLE_EXT: &str = "commit-handle@meshharbor.net";
const WRITE_DEFLATE_EXT: &str = "write-deflate@meshharbor.net";
const READ_DEFLATE_EXT: &str = "read-deflate@meshharbor.net";

/// Parsed options for `mh cp`.
#[derive(Debug, Clone)]
pub struct CpOptions {
    pub src: String,
    pub dst: String,
    pub session_secs: u64,
    pub max_retries: usize,
    pub quiet: bool,
}

/// Direction and endpoints of a single `mh cp` transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpPlan {
    Upload {
        device: String,
        local_src: PathBuf,
        remote_dst: String,
    },
    Download {
        device: String,
        remote_src: String,
        local_dst: PathBuf,
    },
}

impl CpPlan {
    pub fn parse(src: &str, dst: &str) -> Result<Self> {
        let src_remote = remote_part(src);
        let dst_remote = remote_part(dst);
        match (src_remote, dst_remote) {
            (Some(_), Some(_)) => bail!(
                "`mh cp` copies between this machine and ONE device; both operands name a remote device. \
                 Copy through this machine in two steps."
            ),
            (None, None) => bail!(
                "no operand names a remote device. Write the remote side as `<device>:<path>`, \
                 e.g. `mh cp file.bin build-box:/tmp/` or `mh cp build-box:/tmp/file.bin .`"
            ),
            (None, Some((dev, rpath))) => {
                if dev.contains('@') {
                    bail!(
                        "{dst:?}: write `<device>:<path>` without a user — the account \
                         comes from the device's SSH policy"
                    );
                }
                Ok(Self::Upload {
                    device: dev.to_string(),
                    local_src: PathBuf::from(src),
                    remote_dst: home_relative(rpath),
                })
            }
            (Some((dev, rpath)), None) => {
                if dev.contains('@') {
                    bail!(
                        "{src:?}: write `<device>:<path>` without a user — the account \
                         comes from the device's SSH policy"
                    );
                }
                Ok(Self::Download {
                    device: dev.to_string(),
                    remote_src: home_relative(rpath),
                    local_dst: PathBuf::from(dst),
                })
            }
        }
    }
}

/// Outcome summary of a completed transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpOutcome {
    pub bytes: u64,
    pub resumed_from: u64,
    pub reconnects: usize,
    pub sha256_hex: String,
}

/// Connection failure classification for retry control.
#[derive(Debug)]
pub enum ConnectFailure {
    Transient(anyhow::Error),
    Fatal(anyhow::Error),
}

/// Thin SFTP client built directly on [`RawSftpSession`] so we have access to
/// `lstat`, `fstat`, `setstat`, `open` with `FileAttributes` (0600 mode),
/// `fsync@openssh.com`, atomic `posix-rename@openssh.com`, and
/// `hash-file@meshharbor.net` for 1-RTT server-side SHA-256 verification.
pub struct SftpClient {
    raw: RawSftpSession,
    pub(crate) has_posix_rename: bool,
    pub(crate) has_fsync: bool,
    pub(crate) has_hash_file: bool,
    pub(crate) has_hash_handle: bool,
    pub(crate) has_commit_handle: bool,
    pub(crate) has_statvfs: bool,
    pub(crate) has_write_deflate: bool,
    pub(crate) has_read_deflate: bool,
    pub(crate) max_read_len: usize,
    pub(crate) max_write_len: usize,
    pub(crate) max_open_handles: Option<u64>,
    pub(crate) op_timeout_secs: u64,
}

impl SftpClient {
    pub async fn init<S>(stream: S, timeout_secs: Option<u64>) -> std::result::Result<Self, SftpError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let raw = RawSftpSession::new(stream);
        let op_timeout_secs = timeout_secs.unwrap_or(SFTP_OP_TIMEOUT_SECS).max(1);
        raw.set_timeout(op_timeout_secs).await;
        let version = raw.init().await?;
        let has_posix_rename = version
            .extensions
            .get(POSIX_RENAME_EXT)
            .is_some_and(|v| v == "1");
        let has_fsync = version
            .extensions
            .get("fsync@openssh.com")
            .is_some_and(|v| v == "1");
        let has_hash_file = version
            .extensions
            .get(HASH_FILE_EXT)
            .is_some_and(|v| v == "1");
        let has_hash_handle = version
            .extensions
            .get(HASH_HANDLE_EXT)
            .is_some_and(|v| v == "1");
        let has_commit_handle = version
            .extensions
            .get(COMMIT_HANDLE_EXT)
            .is_some_and(|v| v == "1");
        let has_statvfs = version
            .extensions
            .get(STATVFS_EXT)
            .is_some_and(|v| v == "1" || v == "2");
        let has_write_deflate = version
            .extensions
            .get(WRITE_DEFLATE_EXT)
            .is_some_and(|v| v == "1");
        let has_read_deflate = version
            .extensions
            .get(READ_DEFLATE_EXT)
            .is_some_and(|v| v == "1");
        let mut max_read_len = CHUNK_SIZE;
        let mut max_write_len = CHUNK_SIZE;
        let mut max_open_handles = None;
        if version
            .extensions
            .get("limits@openssh.com")
            .is_some_and(|v| v == "1")
            && let Ok(limits) = raw.limits().await
        {
            // Never exceed a server's advertised positive request limit, even
            // when it is smaller than 4096 bytes; cap up to 256 KiB.
            if limits.max_read_len > 0 {
                max_read_len = (limits.max_read_len.min(MAX_LIMITS_CHUNK_SIZE) as usize).max(1);
            }
            if limits.max_write_len > 0 {
                max_write_len = (limits.max_write_len.min(MAX_LIMITS_CHUNK_SIZE) as usize).max(1);
            }
            if limits.max_open_handles > 0 {
                max_open_handles = Some(limits.max_open_handles);
            }
        }
        // Raise the inner session timeout ceiling once so concurrent operations
        // on one SFTP session never mutate shared timeout state; each operation
        // enforces its own independent `tokio::time::timeout`.
        raw.set_timeout(op_timeout_secs.max(300)).await;
        Ok(Self {
            raw,
            has_posix_rename,
            has_fsync,
            has_hash_file,
            has_hash_handle,
            has_commit_handle,
            has_statvfs,
            has_write_deflate,
            has_read_deflate,
            max_read_len,
            max_write_len,
            max_open_handles,
            op_timeout_secs,
        })
    }

    async fn run_with_timeout<T, F>(
        &self,
        secs: u64,
        fut: F,
    ) -> std::result::Result<T, SftpError>
    where
        F: std::future::Future<Output = std::result::Result<T, SftpError>>,
    {
        match tokio::time::timeout(Duration::from_secs(secs.max(1)), fut).await {
            Ok(res) => res,
            Err(_) => Err(SftpError::Timeout),
        }
    }

    pub async fn realpath(&self, path: &str) -> std::result::Result<String, SftpError> {
        let name = self
            .run_with_timeout(self.op_timeout_secs, self.raw.realpath(path))
            .await?;
        name.files
            .into_iter()
            .next()
            .map(|f| f.filename)
            .ok_or_else(|| SftpError::UnexpectedBehavior("empty realpath reply".into()))
    }

    pub async fn stat(&self, path: &str) -> std::result::Result<FileAttributes, SftpError> {
        Ok(self
            .run_with_timeout(self.op_timeout_secs, self.raw.stat(path))
            .await?
            .attrs)
    }

    pub async fn lstat(&self, path: &str) -> std::result::Result<FileAttributes, SftpError> {
        Ok(self
            .run_with_timeout(self.op_timeout_secs, self.raw.lstat(path))
            .await?
            .attrs)
    }

    pub async fn fstat(&self, handle: &str) -> std::result::Result<FileAttributes, SftpError> {
        Ok(self
            .run_with_timeout(self.op_timeout_secs, self.raw.fstat(handle))
            .await?
            .attrs)
    }

    pub async fn setstat(
        &self,
        path: &str,
        attrs: FileAttributes,
    ) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(self.op_timeout_secs, self.raw.setstat(path, attrs))
            .await
            .map(|_| ())
    }

    pub async fn fsetstat(
        &self,
        handle: &str,
        attrs: FileAttributes,
    ) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(self.op_timeout_secs, self.raw.fsetstat(handle, attrs))
            .await
            .map(|_| ())
    }

    pub async fn open(
        &self,
        path: &str,
        flags: OpenFlags,
        attrs: FileAttributes,
    ) -> std::result::Result<String, SftpError> {
        Ok(self
            .run_with_timeout(self.op_timeout_secs, self.raw.open(path, flags, attrs))
            .await?
            .handle)
    }

    pub async fn opendir(&self, path: &str) -> std::result::Result<String, SftpError> {
        Ok(self
            .run_with_timeout(self.op_timeout_secs, self.raw.opendir(path))
            .await?
            .handle)
    }

    pub async fn readdir(
        &self,
        handle: &str,
    ) -> std::result::Result<Vec<russh_sftp::protocol::File>, SftpError> {
        Ok(self
            .run_with_timeout(self.op_timeout_secs, self.raw.readdir(handle))
            .await?
            .files)
    }

    pub async fn readlink(&self, path: &str) -> std::result::Result<String, SftpError> {
        let name = self
            .run_with_timeout(self.op_timeout_secs, self.raw.readlink(path))
            .await?;
        name.files
            .into_iter()
            .next()
            .map(|f| f.filename)
            .ok_or_else(|| SftpError::UnexpectedBehavior("empty readlink reply".into()))
    }

    pub async fn symlink(&self, target: &str, linkpath: &str) -> std::result::Result<(), SftpError> {
        // OpenSSH & MeshHarbor wire order passes `(target, linkpath)`.
        self.run_with_timeout(
            self.op_timeout_secs,
            self.raw.symlink(target, linkpath),
        )
        .await
        .map(|_| ())
    }

    pub async fn read_chunk(
        &self,
        handle: &str,
        offset: u64,
        len: u32,
    ) -> std::result::Result<Vec<u8>, SftpError> {
        match self
            .run_with_timeout(self.op_timeout_secs, self.raw.read(handle, offset, len))
            .await
        {
            Ok(data) => Ok(data.data),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    pub async fn write_chunk(
        &self,
        handle: &str,
        offset: u64,
        data: Vec<u8>,
    ) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(
            self.op_timeout_secs,
            self.raw.write(handle, offset, data),
        )
        .await
        .map(|_| ())
    }

    pub async fn write_deflate_chunk(
        &self,
        handle: &str,
        offset: u64,
        raw_len: u32,
        compressed: Vec<u8>,
    ) -> std::result::Result<(), SftpError> {
        let h_len = u32::try_from(handle.len())
            .map_err(|_| SftpError::UnexpectedBehavior("handle exceeds u32".into()))?;
        let c_len = u32::try_from(compressed.len())
            .map_err(|_| SftpError::UnexpectedBehavior("compressed chunk exceeds u32".into()))?;
        let mut payload = Vec::with_capacity(20 + handle.len() + compressed.len());
        payload.extend_from_slice(&h_len.to_be_bytes());
        payload.extend_from_slice(handle.as_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&raw_len.to_be_bytes());
        payload.extend_from_slice(&c_len.to_be_bytes());
        payload.extend_from_slice(&compressed);
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(WRITE_DEFLATE_EXT, payload),
            )
            .await?
        {
            Packet::Status(s) if s.status_code == StatusCode::Ok => Ok(()),
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {WRITE_DEFLATE_EXT}: {other:?}"
            ))),
        }
    }

    pub async fn read_deflate_chunk(
        &self,
        handle: &str,
        offset: u64,
        len: u32,
    ) -> std::result::Result<Vec<u8>, SftpError> {
        let h_len = u32::try_from(handle.len())
            .map_err(|_| SftpError::UnexpectedBehavior("handle exceeds u32".into()))?;
        let mut payload = Vec::with_capacity(16 + handle.len());
        payload.extend_from_slice(&h_len.to_be_bytes());
        payload.extend_from_slice(handle.as_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&len.to_be_bytes());
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(READ_DEFLATE_EXT, payload),
            )
            .await
        {
            Ok(Packet::ExtendedReply(reply)) => {
                if reply.data.len() < 5 {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "truncated reply from {READ_DEFLATE_EXT}"
                    )));
                }
                let raw_len =
                    u32::from_be_bytes([reply.data[0], reply.data[1], reply.data[2], reply.data[3]])
                        as usize;
                let compressed_flag = reply.data[4];
                let body = &reply.data[5..];
                if compressed_flag == 0 {
                    if body.len() != raw_len {
                        return Err(SftpError::UnexpectedBehavior(format!(
                            "{READ_DEFLATE_EXT} raw len mismatch: expected {raw_len}, got {}",
                            body.len()
                        )));
                    }
                    Ok(body.to_vec())
                } else {
                    cp::pipeline::inflate_chunk_bounded(body, raw_len).map_err(|e| {
                        SftpError::IO(format!("{READ_DEFLATE_EXT} inflate failed: {e}"))
                    })
                }
            }
            Ok(Packet::Status(s)) if s.status_code == StatusCode::Eof => Ok(Vec::new()),
            Ok(Packet::Status(s)) => Err(SftpError::Status(s)),
            Ok(other) => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {READ_DEFLATE_EXT}: {other:?}"
            ))),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    pub async fn statvfs(
        &self,
        path: &str,
    ) -> std::result::Result<Option<russh_sftp::extensions::Statvfs>, SftpError> {
        if !self.has_statvfs {
            return Ok(None);
        }
        match self
            .run_with_timeout(self.op_timeout_secs, self.raw.statvfs(path))
            .await
        {
            Ok(sv) => Ok(Some(sv)),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn fsync(&self, handle: &str) -> std::result::Result<(), SftpError> {
        if !self.has_fsync {
            return Ok(());
        }
        match self
            .run_with_timeout(self.op_timeout_secs, self.raw.fsync(handle))
            .await
        {
            Ok(_) => Ok(()),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn close_handle(&self, handle: &str) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(self.op_timeout_secs, self.raw.close(handle))
            .await
            .map(|_| ())
    }

    pub async fn rename(&self, old: &str, new: &str) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(self.op_timeout_secs, self.raw.rename(old, new))
            .await
            .map(|_| ())
    }

    pub async fn posix_rename(&self, old: &str, new: &str) -> std::result::Result<(), SftpError> {
        let mut payload = Vec::with_capacity(8 + old.len() + new.len());
        let old_len = u32::try_from(old.len())
            .map_err(|_| SftpError::UnexpectedBehavior("old path exceeds u32".into()))?;
        let new_len = u32::try_from(new.len())
            .map_err(|_| SftpError::UnexpectedBehavior("new path exceeds u32".into()))?;
        payload.extend_from_slice(&old_len.to_be_bytes());
        payload.extend_from_slice(old.as_bytes());
        payload.extend_from_slice(&new_len.to_be_bytes());
        payload.extend_from_slice(new.as_bytes());
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(POSIX_RENAME_EXT, payload),
            )
            .await?
        {
            Packet::Status(s) if s.status_code == StatusCode::Ok => Ok(()),
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {POSIX_RENAME_EXT}: {other:?}"
            ))),
        }
    }

    /// Ask a MeshHarbor SFTP server to compute SHA-256 of `[offset, offset+length)`
    /// on disk in a single 32-byte round trip (`hash-file@meshharbor.net`).
    pub async fn hash_file(
        &self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<String, SftpError> {
        let base_timeout = self.op_timeout_secs.max(1);
        let hash_timeout_secs = base_timeout
            .saturating_add(length / (4 * 1024 * 1024))
            .clamp(base_timeout, 300);
        let path_len = u32::try_from(path.len())
            .map_err(|_| SftpError::UnexpectedBehavior("hash path exceeds u32".into()))?;
        let mut payload = Vec::with_capacity(4 + path.len() + 16);
        payload.extend_from_slice(&path_len.to_be_bytes());
        payload.extend_from_slice(path.as_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&length.to_be_bytes());
        match self
            .run_with_timeout(
                hash_timeout_secs,
                self.raw.extended(HASH_FILE_EXT, payload),
            )
            .await?
        {
            Packet::ExtendedReply(reply) if reply.data.len() == 32 => Ok(hex::encode(reply.data)),
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {HASH_FILE_EXT}: {other:?}"
            ))),
        }
    }

    /// Ask a MeshHarbor SFTP server to compute SHA-256 of `[offset, offset+length)`
    /// directly through an ALREADY-OPEN SFTP file handle (`hash-handle@meshharbor.net`),
    /// avoiding any pathname lookup TOCTOU.
    pub async fn hash_handle(
        &self,
        handle: &str,
        offset: u64,
        length: u64,
    ) -> std::result::Result<String, SftpError> {
        let base_timeout = self.op_timeout_secs.max(1);
        let hash_timeout_secs = base_timeout
            .saturating_add(length / (4 * 1024 * 1024))
            .clamp(base_timeout, 300);
        let h_len = u32::try_from(handle.len())
            .map_err(|_| SftpError::UnexpectedBehavior("handle exceeds u32".into()))?;
        let mut payload = Vec::with_capacity(4 + handle.len() + 16);
        payload.extend_from_slice(&h_len.to_be_bytes());
        payload.extend_from_slice(handle.as_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&length.to_be_bytes());
        match self
            .run_with_timeout(
                hash_timeout_secs,
                self.raw.extended(HASH_HANDLE_EXT, payload),
            )
            .await?
        {
            Packet::ExtendedReply(reply) if reply.data.len() == 32 => Ok(hex::encode(reply.data)),
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {HASH_HANDLE_EXT}: {other:?}"
            ))),
        }
    }

    /// Ask a MeshHarbor SFTP server to commit an ALREADY-OPEN verified staging
    /// file handle atomically onto `dest_path` (`commit-handle@meshharbor.net`)
    /// without closing first. On `Ok(())`, the server has consumed/closed `handle`.
    pub async fn commit_handle(
        &self,
        handle: &str,
        dest_path: &str,
    ) -> std::result::Result<(), SftpError> {
        let h_len = u32::try_from(handle.len())
            .map_err(|_| SftpError::UnexpectedBehavior("handle exceeds u32".into()))?;
        let d_len = u32::try_from(dest_path.len())
            .map_err(|_| SftpError::UnexpectedBehavior("dest path exceeds u32".into()))?;
        let mut payload = Vec::with_capacity(8 + handle.len() + dest_path.len());
        payload.extend_from_slice(&h_len.to_be_bytes());
        payload.extend_from_slice(handle.as_bytes());
        payload.extend_from_slice(&d_len.to_be_bytes());
        payload.extend_from_slice(dest_path.as_bytes());
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(COMMIT_HANDLE_EXT, payload),
            )
            .await?
        {
            Packet::Status(s) if s.status_code == StatusCode::Ok => Ok(()),
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {COMMIT_HANDLE_EXT}: {other:?}"
            ))),
        }
    }

    pub async fn remove(&self, path: &str) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(self.op_timeout_secs, self.raw.remove(path))
            .await
            .map(|_| ())
    }

    pub async fn mkdir(
        &self,
        path: &str,
        attrs: FileAttributes,
    ) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(self.op_timeout_secs, self.raw.mkdir(path, attrs))
            .await
            .map(|_| ())
    }

    pub async fn rmdir(&self, path: &str) -> std::result::Result<(), SftpError> {
        self.run_with_timeout(self.op_timeout_secs, self.raw.rmdir(path))
            .await
            .map(|_| ())
    }

    pub fn close_session(&self) -> std::result::Result<(), SftpError> {
        self.raw.close_session()
    }
}

/// Live SFTP session + handle guard (dropping the guard closes the SSH transport).
pub struct ConnectedSftp {
    pub sftp: SftpClient,
    _keepalive: Option<Box<dyn Send + Sync>>,
}

impl ConnectedSftp {
    pub fn new(sftp: SftpClient, keepalive: Option<Box<dyn Send + Sync>>) -> Self {
        Self {
            sftp,
            _keepalive: keepalive,
        }
    }
}

/// Seam abstracting SFTP session establishment so real-transport fault-injection
/// tests can inject disconnects mid-stream without needing a MeshHarbor server.
#[async_trait]
pub trait SftpConnector: Send {
    fn target_scope(&self) -> &str {
        "default"
    }

    fn pinned_node_id(&self) -> Option<&str> {
        None
    }

    fn pinned_host_pubkey_openssh(&self) -> Option<String> {
        None
    }

    async fn connect(&mut self) -> std::result::Result<ConnectedSftp, ConnectFailure>;
}

trait OverlayStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> OverlayStream for T {}

struct PinnedHostKey {
    expected: PublicKey,
    mismatch: Arc<AtomicBool>,
}

impl russh::client::Handler for PinnedHostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKey) -> std::result::Result<bool, Self::Error> {
        let ok = key.key_data() == self.expected.key_data();
        if !ok {
            self.mismatch.store(true, Ordering::SeqCst);
        }
        Ok(ok)
    }
}

async fn dial_target(
    address: &str,
    port: u16,
    socks_port: Option<u16>,
) -> Result<Box<dyn OverlayStream>> {
    match socks_port {
        Some(socks) => {
            let mut stream =
                tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, socks))
                    .await
                    .context("connecting to local daemon overlay SOCKS5 front")?;
            tunnel_core::socks5::client_connect(&mut stream, address, port).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as Box<dyn OverlayStream>)
        }
        None => {
            let stream = tokio::net::TcpStream::connect((address, port))
                .await
                .with_context(|| format!("connecting to {address}:{port}"))?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as Box<dyn OverlayStream>)
        }
    }
}

fn is_fatal_grant_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("denied")
        || lower.contains("declined")
        || lower.contains("not enabled")
        || lower.contains("not permitted")
        || lower.contains("forbidden")
        || lower.contains("unauthorized")
        || lower.contains("revoked")
        || lower.contains("disabled")
        || lower.contains("ambiguous")
        || lower.contains("no device named")
        || lower.contains("not found")
        || lower.contains("has not published an ssh host key")
}

pub(crate) struct MeshHarborSftpConnector {
    device: String,
    session_secs: u64,
    /// Pinned resolved device ID (`node_id`) after first successful verification
    /// so retries never re-resolve a mutable display name onto a different host.
    pinned_node: Option<String>,
    /// Pinned SSH host public key across every reconnect attempt.
    pinned_host_key: Option<PublicKey>,
}

impl MeshHarborSftpConnector {
    pub(crate) fn new(device: String, session_secs: u64) -> Self {
        Self {
            device,
            session_secs,
            pinned_node: None,
            pinned_host_key: None,
        }
    }

    pub(crate) fn with_pinned(
        device: String,
        session_secs: u64,
        pinned_node: Option<String>,
        pinned_host_pubkey_openssh: Option<String>,
    ) -> Result<Self> {
        let pinned_host_key = match pinned_host_pubkey_openssh {
            Some(ref s) => Some(
                PublicKey::from_openssh(s.trim())
                    .context("parsing pinned SSH host public key from job journal")?,
            ),
            None => None,
        };
        Ok(Self {
            device,
            session_secs,
            pinned_node,
            pinned_host_key,
        })
    }
}

async fn wait_subsystem_accepted(channel: &mut russh::Channel<russh::client::Msg>) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, channel.wait()).await {
            Ok(Some(russh::ChannelMsg::Success)) => return true,
            Ok(Some(russh::ChannelMsg::Failure))
            | Ok(Some(russh::ChannelMsg::Close))
            | Ok(Some(russh::ChannelMsg::Eof))
            | Ok(None)
            | Err(_) => return false,
            _ => continue,
        }
    }
    false
}

#[async_trait]
impl SftpConnector for MeshHarborSftpConnector {
    fn target_scope(&self) -> &str {
        self.pinned_node.as_deref().unwrap_or(&self.device)
    }

    fn pinned_node_id(&self) -> Option<&str> {
        self.pinned_node.as_deref()
    }

    fn pinned_host_pubkey_openssh(&self) -> Option<String> {
        self.pinned_host_key
            .as_ref()
            .and_then(|k| k.to_openssh().ok())
    }

    async fn connect(&mut self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
        let (node, socks_port) = if let Some(ref pinned) = self.pinned_node {
            let socks = localclient::overlay_socks_port().await.map_err(|e| {
                let msg = e.to_string();
                if is_fatal_grant_error(&msg) {
                    ConnectFailure::Fatal(e)
                } else {
                    ConnectFailure::Transient(e)
                }
            })?;
            (pinned.clone(), socks)
        } else {
            let (resolved_node, socks) = localclient::ssh_target(&self.device).await.map_err(|e| {
                let msg = e.to_string();
                if is_fatal_grant_error(&msg) {
                    ConnectFailure::Fatal(e)
                } else {
                    ConnectFailure::Transient(e)
                }
            })?;
            // Pin the resolved immutable node ID immediately — BEFORE dialing —
            // so even an initial setup retry can never re-resolve a display name
            // onto a different device.
            self.pinned_node = Some(resolved_node.clone());
            (resolved_node, socks)
        };

        let key: PrivateKey = mint_session_key()
            .context("minting a session key")
            .map_err(ConnectFailure::Fatal)?;
        let public_openssh = key
            .public_key()
            .to_openssh()
            .context("encoding the session public key")
            .map_err(ConnectFailure::Fatal)?;

        let grant = localclient::ssh_session(&node, &public_openssh, self.session_secs)
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if is_fatal_grant_error(&msg) {
                    ConnectFailure::Fatal(e)
                } else {
                    ConnectFailure::Transient(e)
                }
            })?;

        if let Some(err) = grant.error {
            let e = anyhow!("{err}");
            if is_fatal_grant_error(&err) {
                return Err(ConnectFailure::Fatal(e));
            }
            return Err(ConnectFailure::Transient(e));
        }

        let (address, port) = match (grant.address, grant.port) {
            (Some(a), Some(p)) => (a, p),
            _ => {
                return Err(ConnectFailure::Fatal(anyhow!(
                    "the server did not say where to dial and gave no reason"
                )));
            }
        };

        let Some(host_pubkey) = grant.host_pubkey else {
            return Err(ConnectFailure::Fatal(anyhow!(
                "{} has not published an SSH host key, so this connection cannot be verified.",
                self.device
            )));
        };

        let expected_host_key = PublicKey::from_openssh(host_pubkey.trim())
            .context("parsing target SSH host public key")
            .map_err(ConnectFailure::Fatal)?;

        if let Some(ref pinned_key) = self.pinned_host_key {
            if expected_host_key.key_data() != pinned_key.key_data() {
                return Err(ConnectFailure::Fatal(anyhow!(
                    "HOST KEY CHANGED across reconnect — refusing to resume transfer on {}",
                    self.device
                )));
            }
        } else {
            // Pin the authoritative grant host public key BEFORE dialing so a
            // transient initial dial/handshake retry cannot accept a different key.
            self.pinned_host_key = Some(expected_host_key.clone());
        }

        let mismatch = Arc::new(AtomicBool::new(false));
        let setup_fut = async {
            let stream = dial_target(&address, port, socks_port)
                .await
                .map_err(ConnectFailure::Transient)?;

            let handler = PinnedHostKey {
                expected: expected_host_key.clone(),
                mismatch: mismatch.clone(),
            };
            let config = Arc::new(russh::client::Config {
                // Keepalives detect dead peers within ~30s while allowing long
                // whole-file `hash-file@meshharbor.net` requests (up to 300s)
                // on slow disks to finish without dropping a live SSH session.
                keepalive_interval: Some(Duration::from_secs(10)),
                keepalive_max: 3,
                inactivity_timeout: Some(Duration::from_secs(330)),
                ..Default::default()
            });
            let mut handle = match russh::client::connect_stream(config, stream, handler).await {
                Ok(h) => h,
                Err(_) if mismatch.load(Ordering::SeqCst) => {
                    return Err(ConnectFailure::Fatal(anyhow!(
                        "HOST KEY MISMATCH — refusing to connect (pinned key verification failed)"
                    )));
                }
                Err(e) => {
                    return Err(ConnectFailure::Transient(anyhow!(
                        "SSH handshake failed: {e}"
                    )));
                }
            };

            let hash = handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let auth = handle
                .authenticate_publickey(
                    SSH_USER,
                    russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
                .map_err(|e| ConnectFailure::Transient(anyhow!("SSH publickey auth: {e}")))?;
            if !auth.success() {
                return Err(ConnectFailure::Fatal(anyhow!(
                    "SSH authentication rejected by target"
                )));
            }

            let mut channel = handle
                .channel_open_session()
                .await
                .map_err(|e| ConnectFailure::Transient(anyhow!("open SSH channel: {e}")))?;
            let mh_accepted = match channel.request_subsystem(true, MH_SFTP_SUBSYSTEM).await {
                Ok(()) => wait_subsystem_accepted(&mut channel).await,
                Err(_) => false,
            };

            let sftp = if mh_accepted {
                match SftpClient::init(channel.into_stream(), Some(SFTP_OP_TIMEOUT_SECS)).await {
                    Ok(s) => s,
                    Err(_) => {
                        let fallback = handle.channel_open_session().await.map_err(|e| {
                            ConnectFailure::Transient(anyhow!("open fallback SSH channel: {e}"))
                        })?;
                        fallback.request_subsystem(true, "sftp").await.map_err(|e| {
                            ConnectFailure::Transient(anyhow!("request sftp subsystem: {e}"))
                        })?;
                        SftpClient::init(fallback.into_stream(), Some(SFTP_OP_TIMEOUT_SECS))
                            .await
                            .map_err(|e| {
                                ConnectFailure::Transient(anyhow!("initialize SFTP session: {e}"))
                            })?
                    }
                }
            } else {
                drop(channel);
                let fallback = handle.channel_open_session().await.map_err(|e| {
                    ConnectFailure::Transient(anyhow!("open fallback SSH channel: {e}"))
                })?;
                fallback.request_subsystem(true, "sftp").await.map_err(|e| {
                    ConnectFailure::Transient(anyhow!("request sftp subsystem: {e}"))
                })?;
                SftpClient::init(fallback.into_stream(), Some(SFTP_OP_TIMEOUT_SECS))
                    .await
                    .map_err(|e| {
                        ConnectFailure::Transient(anyhow!("initialize SFTP session: {e}"))
                    })?
            };

            Ok(ConnectedSftp::new(sftp, Some(Box::new(handle))))
        };

        let connected = match tokio::time::timeout(CONNECT_TIMEOUT, setup_fut).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(ConnectFailure::Transient(anyhow!(
                    "SSH/SFTP session setup timed out after {}s",
                    CONNECT_TIMEOUT.as_secs()
                )));
            }
        };

        Ok(connected)
    }
}

/// Execute `mh cp` (legacy options wrapper around [`run_args`]).
pub async fn run(opts: CpOptions) -> Result<i32> {
    let args = CpCliArgs {
        paths: vec![opts.src, opts.dst],
        session_secs: opts.session_secs,
        max_retries: opts.max_retries,
        quiet: opts.quiet,
        literal: true,
        ..Default::default()
    };
    run_args(args).await
}

/// Classify whether an SFTP error is an identifiable transient transport drop.
/// Permanent storage / filesystem errors (including `StatusCode::Failure` such
/// as ENOSPC, EROFS, EDQUOT, EISDIR) are NEVER retried so we never loop
/// re-minting grants on deterministic errors.
pub(crate) fn is_transient_sftp_err(err: &SftpError) -> bool {
    match err {
        SftpError::IO(_) | SftpError::Timeout => true,
        SftpError::Status(s) => matches!(
            s.status_code,
            StatusCode::ConnectionLost | StatusCode::NoConnection
        ),
        SftpError::UnexpectedBehavior(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("session closed")
                || lower.contains("recv none message")
                || lower.contains("senderror:")
                || lower.contains("recverror:")
                || lower.contains("channel closed")
        }
        _ => false,
    }
}

pub(crate) fn is_not_found_sftp_err(err: &SftpError) -> bool {
    matches!(err, SftpError::Status(s) if s.status_code == StatusCode::NoSuchFile)
}

pub(crate) fn part_tag(kind: &str, scope: &str, a: &str, b: &str) -> String {
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update(b"\0");
    h.update(scope.as_bytes());
    h.update(b"\0");
    h.update(a.as_bytes());
    h.update(b"\0");
    h.update(b.as_bytes());
    hex::encode(&h.finalize()[..8])
}

pub(crate) fn generate_run_id() -> String {
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub(crate) fn remote_join(dir: &str, name: &str) -> String {
    if dir.is_empty() || dir == "." {
        name.to_string()
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub(crate) fn remote_parent_and_name(path: &str) -> (&str, &str) {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((parent, name)) => (parent, name),
        None => ("", trimmed),
    }
}

fn remote_stage_dir_path(remote_dst: &str, tag: &str, run_id: &str) -> String {
    let (parent, _) = remote_parent_and_name(remote_dst);
    remote_join(parent, &format!(".meshharbor-cp-{tag}-{run_id}.stage"))
}

fn remote_part_path(remote_dst: &str, tag: &str, run_id: &str) -> String {
    remote_join(&remote_stage_dir_path(remote_dst, tag, run_id), "data.part")
}

pub(crate) fn local_stage_dir_path(local_dst: &Path, tag: &str) -> PathBuf {
    let parent = local_dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(format!(".meshharbor-cp-{tag}.stage"))
}

#[cfg(test)]
fn local_part_path(local_dst: &Path, tag: &str) -> PathBuf {
    local_stage_dir_path(local_dst, tag).join("data.part")
}

#[cfg(test)]
fn local_meta_path(part: &Path) -> PathBuf {
    PathBuf::from(format!("{}.meta", part.display()))
}

/// Pinned handle to a verified private per-transfer local staging directory
/// (`0700` owned by `geteuid()` on Unix; owner-verified protected-DACL directory
/// held open without `FILE_SHARE_DELETE` on Windows). All opens, truncations,
/// metadata updates, unlinks, and atomic commits operate relative to this pinned
/// directory so a writable parent can never redirect staging operations.
pub(crate) struct PinnedStageDir {
    #[cfg(unix)]
    fd: libc::c_int,
    #[cfg(windows)]
    handle: std::fs::File,
    pub(crate) path: PathBuf,
}

#[cfg(unix)]
impl Drop for PinnedStageDir {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

impl PinnedStageDir {
    /// Open or create a private file strictly INSIDE this pinned staging
    /// directory (`openat(..., O_NOFOLLOW | O_CLOEXEC, 0o600)` on Unix;
    /// owner-verified + final-path-verified handle on Windows), WITHOUT
    /// truncating before validation.
    pub(crate) fn open_private_file(
        &self,
        leaf: &str,
        read: bool,
        write: bool,
        create: bool,
    ) -> Result<std::fs::File> {
        if leaf.is_empty()
            || leaf == "."
            || leaf == ".."
            || leaf.bytes().any(|b| b == 0 || b == b'/' || b == b'\\')
        {
            bail!("invalid staging leaf name {leaf:?}");
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            use std::os::unix::io::FromRawFd;
            let c_leaf = CString::new(leaf).map_err(|_| anyhow!("NUL in staging leaf"))?;
            let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
            flags |= match (read, write) {
                (true, true) => libc::O_RDWR,
                (false, true) => libc::O_WRONLY,
                _ => libc::O_RDONLY,
            };
            if create {
                flags |= libc::O_CREAT;
            }
            let fd = unsafe { libc::openat(self.fd, c_leaf.as_ptr(), flags, 0o600 as libc::c_uint) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "opening pinned local staging file {}",
                        self.path.join(leaf).display()
                    )
                });
            }
            let f = unsafe { std::fs::File::from_raw_fd(fd) };
            let meta = f
                .metadata()
                .with_context(|| format!("fstat pinned staging file {leaf}"))?;
            if !meta.is_file() {
                bail!(
                    "local staging path {} is not a regular file",
                    self.path.join(leaf).display()
                );
            }
            let my_uid = unsafe { libc::geteuid() };
            if meta.uid() != my_uid {
                bail!(
                    "refusing local staging file {} owned by uid {} (expected {})",
                    self.path.join(leaf).display(),
                    meta.uid(),
                    my_uid
                );
            }
            if meta.nlink() != 1 {
                bail!(
                    "refusing multiply-linked local staging file {} (nlink={})",
                    self.path.join(leaf).display(),
                    meta.nlink()
                );
            }
            if write {
                f.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .with_context(|| {
                        format!("tightening permissions on {}", self.path.join(leaf).display())
                    })?;
            }
            Ok(f)
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let full = self.path.join(leaf);
            let f = open_local_private_no_follow(&full, read, write, create)?;
            let stage_canon = windows_final_path_of_handle(self.handle.as_raw_handle(), &self.path)?;
            let file_canon = windows_final_path_of_handle(f.as_raw_handle(), &full)?;
            let file_parent = file_canon
                .parent()
                .ok_or_else(|| anyhow!("resolved staging handle {} has no parent", file_canon.display()))?;
            if file_parent.as_os_str() != stage_canon.as_os_str() {
                bail!(
                    "refusing local staging file {} outside pinned stage dir {}",
                    file_canon.display(),
                    stage_canon.display()
                );
            }
            Ok(f)
        }
        #[cfg(not(any(unix, windows)))]
        {
            open_local_private_no_follow(&self.path.join(leaf), read, write, create)
        }
    }

    /// Unlink one entry strictly INSIDE this pinned staging directory without
    /// traversing parent directories by pathname.
    fn unlink_leaf(&self, leaf: &str) {
        if leaf.is_empty()
            || leaf == "."
            || leaf == ".."
            || leaf.bytes().any(|b| b == 0 || b == b'/' || b == b'\\')
        {
            return;
        }
        #[cfg(unix)]
        {
            if let Ok(c_leaf) = std::ffi::CString::new(leaf) {
                unsafe {
                    libc::unlinkat(self.fd, c_leaf.as_ptr(), 0);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(self.path.join(leaf));
        }
    }
}

/// Create (or verify) and PIN a private `0700` (Unix) / owner-only protected
/// DACL (Windows, held without `FILE_SHARE_DELETE`) per-transfer staging
/// directory inside the destination's parent.
pub(crate) fn open_local_private_stage_dir_pinned(stage_dir: &Path) -> Result<PinnedStageDir> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        if let Err(e) = builder.create(stage_dir)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(anyhow!(e).context(format!(
                "creating private local stage dir {}",
                stage_dir.display()
            )));
        }
        let c_dir = CString::new(stage_dir.as_os_str().as_bytes())
            .map_err(|_| anyhow!("NUL in stage dir path"))?;
        let fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("verifying local stage dir {}", stage_dir.display())
            });
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err)
                .with_context(|| format!("fstat local stage dir {}", stage_dir.display()));
        }
        let my_uid = unsafe { libc::geteuid() };
        if st.st_uid != my_uid {
            unsafe { libc::close(fd) };
            bail!(
                "refusing local stage dir {} owned by uid {} (expected {})",
                stage_dir.display(),
                st.st_uid,
                my_uid
            );
        }
        if (st.st_mode & 0o077) != 0 {
            unsafe { libc::close(fd) };
            bail!(
                "refusing overly permissive local stage dir {} (mode {:04o})",
                stage_dir.display(),
                st.st_mode & 0o7777
            );
        }
        Ok(PinnedStageDir {
            fd,
            path: stage_dir.to_path_buf(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::MetadataExt;
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        // Intentionally OMIT FILE_SHARE_DELETE so no other process can move or
        // replace `stage_dir` while we hold it pinned across open/verify/commit.
        const FILE_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;
        const OPEN_EXISTING: u32 = 3;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                lpFileName: *const u16,
                dwDesiredAccess: u32,
                dwShareMode: u32,
                lpSecurityAttributes: *const core::ffi::c_void,
                dwCreationDisposition: u32,
                dwFlagsAndAttributes: u32,
                hTemplateFile: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
        }
        create_windows_private_stage_dir_if_absent(stage_dir)?;
        let pw: Vec<u16> = stage_dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let h = unsafe {
            CreateFileW(
                pw.as_ptr(),
                FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ_WRITE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        let invalid = (-1isize) as *mut core::ffi::c_void;
        if h.is_null() || h == invalid {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("opening local stage dir {}", stage_dir.display())
            });
        }
        let f = unsafe { std::fs::File::from_raw_handle(h) };
        let meta = f.metadata()?;
        if !meta.is_dir() {
            bail!("local stage path {} is not a directory", stage_dir.display());
        }
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            bail!("refusing reparse-point local stage dir {}", stage_dir.display());
        }
        // Verify current-user ownership BEFORE updating DACL so a foreign-owned
        // pre-created stage dir is always refused!
        verify_windows_handle_owner_is_current_user(f.as_raw_handle(), stage_dir)?;
        restrict_windows_handle_private_dacl(f.as_raw_handle(), stage_dir, true)?;
        Ok(PinnedStageDir {
            handle: f,
            path: stage_dir.to_path_buf(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(stage_dir)?;
        Ok(PinnedStageDir {
            path: stage_dir.to_path_buf(),
        })
    }
}

#[cfg(test)]
fn ensure_local_private_stage_dir(stage_dir: &Path) -> Result<()> {
    open_local_private_stage_dir_pinned(stage_dir).map(|_| ())
}

/// Stable per-user lock directory (`0700` on Unix) holding non-unlinked OS lock
/// inodes so concurrent `mh cp` runs never suffer the Unix `flock` unlink race
/// AND never leave `.lock` clutter in user destination folders.
pub(crate) fn local_lock_path(tag: &str) -> Result<PathBuf> {
    #[cfg(unix)]
    let dir_name = {
        let uid = unsafe { libc::geteuid() };
        format!("meshharbor-cp-locks-{uid}")
    };
    #[cfg(not(unix))]
    let dir_name = "meshharbor-cp-locks".to_string();

    let lock_dir = std::env::temp_dir().join(dir_name);
    if let Err(e) = std::fs::create_dir(&lock_dir)
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(anyhow!(e).context(format!("creating lock dir {}", lock_dir.display())));
    }
    let meta = std::fs::symlink_metadata(&lock_dir)
        .with_context(|| format!("stat lock dir {}", lock_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("refusing non-directory lock root {}", lock_dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            bail!(
                "refusing lock dir {} owned by uid {} (expected {})",
                lock_dir.display(),
                meta.uid(),
                my_uid
            );
        }
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("tightening permissions on {}", lock_dir.display()))?;
    }
    Ok(lock_dir.join(format!("{tag}.lock")))
}

/// Validate one normal filename component according to Windows rules (including
/// forbidden characters, trailing dot/space, and complete reserved device names
/// including superscript digits `COM¹..³` / `LPT¹..³`).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn validate_windows_basename(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        bail!("unsafe remote file name {name:?}");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        bail!("unsafe remote file name {name:?} (trailing dot/space)");
    }
    if name.chars().any(|c| {
        let u = c as u32;
        u == 0
            || u < 0x20
            || u == 0x7f
            || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
    }) {
        bail!("unsafe remote file name {name:?} (forbidden character)");
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) || {
        // Windows also reserves COM¹/COM²/COM³ and LPT¹/LPT²/LPT³ (U+00B9, U+00B2, U+00B3).
        let mut chars = stem.chars();
        let prefix: String = (&mut chars).take(3).collect::<String>().to_ascii_uppercase();
        let rest: Vec<char> = chars.collect();
        (prefix == "COM" || prefix == "LPT")
            && rest.len() == 1
            && matches!(rest[0], '\u{00B9}' | '\u{00B2}' | '\u{00B3}')
    };
    if reserved {
        bail!("unsafe remote file name {name:?} (reserved device name)");
    }
    Ok(())
}

/// Validate one normal filename component according to destination platform rules:
/// - On Unix: reject empty, `.`, `..`, `/`, and `\0` (preserving legal POSIX names such as colons).
/// - On Windows: enforce full Windows component and reserved device-name rules.
pub(crate) fn validate_safe_basename(name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        validate_windows_basename(name)
    }
    #[cfg(not(windows))]
    {
        if name.is_empty() || name == "." || name == ".." {
            bail!("unsafe remote file name {name:?}");
        }
        if name.bytes().any(|b| b == 0 || b == b'/') {
            bail!("unsafe remote file name {name:?} (forbidden character)");
        }
        Ok(())
    }
}

/// Open a local staging file (`.part`, `.meta`, `.lock`) WITHOUT truncating
/// before validation and WITHOUT following symlinks. Verifies regular file type,
/// current-user ownership, single link (`nlink == 1` on Unix so a hardlink to an
/// unrelated file can never be truncated), and explicitly tightens mode to `0600`
/// on Unix whenever opened for writing.
pub(crate) fn open_local_private_no_follow(
    path: &Path,
    read: bool,
    write: bool,
    create: bool,
) -> Result<std::fs::File> {
    if let Ok(sm) = std::fs::symlink_metadata(path)
        && (sm.file_type().is_symlink() || !sm.is_file())
    {
        bail!("refusing non-regular local staging path {}", path.display());
    }
    #[cfg(windows)]
    let f = {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const DELETE: u32 = 0x0001_0000;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
        const OPEN_EXISTING: u32 = 3;
        const OPEN_ALWAYS: u32 = 4;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        #[repr(C)]
        struct SecurityAttributes {
            n_length: u32,
            lp_security_descriptor: *mut core::ffi::c_void,
            b_inherit_handle: i32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                lpFileName: *const u16,
                dwDesiredAccess: u32,
                dwShareMode: u32,
                lpSecurityAttributes: *const SecurityAttributes,
                dwCreationDisposition: u32,
                dwFlagsAndAttributes: u32,
                hTemplateFile: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
            fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        }
        let mut mode = READ_CONTROL;
        if read {
            mode |= GENERIC_READ;
        }
        if write {
            mode |= GENERIC_WRITE | WRITE_DAC | DELETE;
        }
        // Exclusive sharing (`0`) for writable staging handles so no other
        // process can read, write, move, or delete the file while open.
        let share_mode = if write { 0 } else { FILE_SHARE_ALL };
        // NEVER truncate on open: use OPEN_ALWAYS (never CREATE_ALWAYS) so an
        // existing foreign-owned file is rejected without erasing its bytes!
        let disposition = if create { OPEN_ALWAYS } else { OPEN_EXISTING };
        // Provide explicit `O:{TokenUser}D:P(A;;FA;;;{TokenUser})` when creating
        // so even an elevated token whose default `TokenOwner` is a group
        // (e.g. `BUILTIN\Administrators`) creates files owned by `TokenUser`.
        let sd = if create {
            build_windows_owner_private_sd(path, false)?
        } else {
            core::ptr::null_mut()
        };
        let sa = SecurityAttributes {
            n_length: core::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let pw: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let h = unsafe {
            CreateFileW(
                pw.as_ptr(),
                mode,
                share_mode,
                if create { &sa } else { core::ptr::null() },
                disposition,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        let open_err = std::io::Error::last_os_error();
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        let invalid = (-1isize) as *mut core::ffi::c_void;
        if h.is_null() || h == invalid {
            return Err(open_err)
                .with_context(|| format!("opening local staging file {}", path.display()));
        }
        unsafe { std::fs::File::from_raw_handle(h) }
    };
    #[cfg(not(windows))]
    let f = {
        let mut opts = std::fs::OpenOptions::new();
        // NEVER enable truncate(true) here: callers must call `set_len` ONLY AFTER
        // ownership, regular-file, and nlink validation succeed.
        opts.read(read).write(write).create(create);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(path)
            .with_context(|| format!("opening local staging file {}", path.display()))?
    };
    let meta = f
        .metadata()
        .with_context(|| format!("fstat local staging file {}", path.display()))?;
    if !meta.is_file() {
        bail!("local staging path {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            bail!(
                "refusing local staging file {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                my_uid
            );
        }
        if meta.nlink() != 1 {
            bail!(
                "refusing multiply-linked local staging file {} (nlink={})",
                path.display(),
                meta.nlink()
            );
        }
        if write {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("tightening permissions on {}", path.display()))?;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        #[derive(Default)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct ByHandleFileInformation {
            file_attributes: u32,
            creation_time: FileTime,
            last_access_time: FileTime,
            last_write_time: FileTime,
            volume_serial_number: u32,
            file_size_high: u32,
            file_size_low: u32,
            number_of_links: u32,
            file_index_high: u32,
            file_index_low: u32,
        }
        unsafe extern "system" {
            fn GetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                lpFileInformation: *mut ByHandleFileInformation,
            ) -> i32;
        }
        let mut info = ByHandleFileInformation::default();
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
            bail!(
                "GetFileInformationByHandle failed for local staging file {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        if (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("refusing reparse-point local staging file {}", path.display());
        }
        if info.number_of_links > 1 {
            bail!(
                "refusing multiply-linked local staging file {} (nlink={})",
                path.display(),
                info.number_of_links
            );
        }
        // Verify current-user ownership on EVERY staging file handle (read or
        // write) BEFORE applying a DACL or trusting its bytes, so a pre-created
        // foreign-owned file can never retain foreign ownership after publication.
        verify_windows_handle_owner_is_current_user(f.as_raw_handle(), path)?;
        if write {
            restrict_windows_handle_private_dacl(f.as_raw_handle(), path, false)?;
        }
    }
    Ok(f)
}

#[cfg(windows)]
fn windows_final_path_of_handle(handle: *mut core::ffi::c_void, label: &Path) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFinalPathNameByHandleW(
            hFile: *mut core::ffi::c_void,
            lpszFilePath: *mut u16,
            cchFilePath: u32,
            dwFlags: u32,
        ) -> u32;
    }
    let mut cur_buf = vec![0u16; 32768];
    let cur_len = unsafe {
        GetFinalPathNameByHandleW(handle, cur_buf.as_mut_ptr(), cur_buf.len() as u32, 0)
    };
    if cur_len == 0 || (cur_len as usize) >= cur_buf.len() {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!("resolving canonical handle path for {}", label.display())
        });
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(
        &cur_buf[..cur_len as usize],
    )))
}

#[cfg(windows)]
fn query_windows_current_user_token_buf(
    path: &Path,
) -> Result<(Vec<u8>, *mut core::ffi::c_void)> {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn CloseHandle(hObject: *mut core::ffi::c_void) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            ProcessHandle: *mut core::ffi::c_void,
            DesiredAccess: u32,
            TokenHandle: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            TokenHandle: *mut core::ffi::c_void,
            TokenInformationClass: u32,
            TokenInformation: *mut core::ffi::c_void,
            TokenInformationLength: u32,
            ReturnLength: *mut u32,
        ) -> i32;
    }
    let mut token: *mut core::ffi::c_void = core::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        bail!(
            "OpenProcessToken failed securing {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TOKEN_USER_CLASS, core::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe { CloseHandle(token) };
        bail!(
            "GetTokenInformation size query failed securing {}",
            path.display()
        );
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        bail!(
            "GetTokenInformation failed securing {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    let sid = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
    if sid.is_null() {
        bail!("null current user SID securing {}", path.display());
    }
    Ok((buf, sid))
}

#[cfg(windows)]
fn verify_windows_handle_owner_is_current_user(
    handle: *mut core::ffi::c_void,
    path: &Path,
) -> Result<()> {
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: *mut core::ffi::c_void,
            ObjectType: u32,
            SecurityInfo: u32,
            ppsidOwner: *mut *mut core::ffi::c_void,
            ppsidGroup: *mut *mut core::ffi::c_void,
            ppDacl: *mut *mut core::ffi::c_void,
            ppSacl: *mut *mut core::ffi::c_void,
            ppSecurityDescriptor: *mut *mut core::ffi::c_void,
        ) -> u32;
        fn EqualSid(pSid1: *mut core::ffi::c_void, pSid2: *mut core::ffi::c_void) -> i32;
    }
    let (_tok_buf, cur_sid) = query_windows_current_user_token_buf(path)?;
    let mut owner_sid: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut sd,
        )
    };
    let owned = status == 0 && !owner_sid.is_null() && unsafe { EqualSid(owner_sid, cur_sid) != 0 };
    if !sd.is_null() {
        unsafe { LocalFree(sd) };
    }
    if status != 0 {
        bail!(
            "GetSecurityInfo owner check failed for {} (win32 error {})",
            path.display(),
            status
        );
    }
    if !owned {
        bail!(
            "refusing local staging path {} not owned by current Windows user",
            path.display()
        );
    }
    Ok(())
}

#[cfg(windows)]
fn build_windows_owner_private_sd(path: &Path, is_dir: bool) -> Result<*mut core::ffi::c_void> {
    const SDDL_REVISION_1: u32 = 1;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertSidToStringSidW(
            Sid: *mut core::ffi::c_void,
            StringSid: *mut *mut u16,
        ) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
        ) -> i32;
    }
    let (_tok_buf, cur_sid) = query_windows_current_user_token_buf(path)?;
    let mut sid_w: *mut u16 = core::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(cur_sid, &mut sid_w) } == 0 || sid_w.is_null() {
        bail!(
            "ConvertSidToStringSidW failed creating {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    let sid_str = unsafe {
        let mut len = 0usize;
        while *sid_w.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(core::slice::from_raw_parts(sid_w, len));
        LocalFree(sid_w.cast());
        s
    };
    // Explicit `O:{sid_str}` ensures newly created objects are owned by
    // `TokenUser` even when the token's default `TokenOwner` is a group
    // (e.g. elevated `BUILTIN\Administrators`). Directories MUST include
    // `OICI` so children inherit owner full control instead of receiving
    // an empty DACL (`ERROR_ACCESS_DENIED`).
    let ace_flags = if is_dir { "OICI" } else { "" };
    let sddl: Vec<u16> = format!("O:{sid_str}D:P(A;{ace_flags};FA;;;{sid_str})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            core::ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        bail!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed creating {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(sd)
}

#[cfg(windows)]
fn create_windows_private_stage_dir_if_absent(stage_dir: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut core::ffi::c_void,
        b_inherit_handle: i32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateDirectoryW(
            lpPathName: *const u16,
            lpSecurityAttributes: *const SecurityAttributes,
        ) -> i32;
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    let sd = build_windows_owner_private_sd(stage_dir, true)?;
    let sa = SecurityAttributes {
        n_length: core::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    let pw: Vec<u16> = stage_dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe { CreateDirectoryW(pw.as_ptr(), &sa) };
    let err = std::io::Error::last_os_error();
    unsafe { LocalFree(sd) };
    if ok == 0 && err.raw_os_error() != Some(ERROR_ALREADY_EXISTS) {
        return Err(anyhow!(err).context(format!(
            "creating private local stage dir {}",
            stage_dir.display()
        )));
    }
    Ok(())
}

/// Apply a protected owner-only DACL (`D:P(A;[OICI];FA;;;{current_user_sid})`)
/// to an opened Windows staging handle so a broadly accessible parent directory
/// cannot expose in-flight downloaded bytes to other local accounts.
#[cfg(windows)]
fn restrict_windows_handle_private_dacl(
    handle: *mut core::ffi::c_void,
    path: &Path,
    is_dir: bool,
) -> Result<()> {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn CloseHandle(hObject: *mut core::ffi::c_void) -> i32;
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            ProcessHandle: *mut core::ffi::c_void,
            DesiredAccess: u32,
            TokenHandle: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            TokenHandle: *mut core::ffi::c_void,
            TokenInformationClass: u32,
            TokenInformation: *mut core::ffi::c_void,
            TokenInformationLength: u32,
            ReturnLength: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(
            Sid: *mut core::ffi::c_void,
            StringSid: *mut *mut u16,
        ) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            pSecurityDescriptor: *mut core::ffi::c_void,
            lpbDaclPresent: *mut i32,
            pDacl: *mut *mut core::ffi::c_void,
            lpbDaclDefaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut core::ffi::c_void,
            ObjectType: u32,
            SecurityInfo: u32,
            psidOwner: *mut core::ffi::c_void,
            psidGroup: *mut core::ffi::c_void,
            pDacl: *mut core::ffi::c_void,
            pSacl: *mut core::ffi::c_void,
        ) -> u32;
    }

    let mut token: *mut core::ffi::c_void = core::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        bail!(
            "OpenProcessToken failed securing {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TOKEN_USER_CLASS, core::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe { CloseHandle(token) };
        bail!("GetTokenInformation size query failed securing {}", path.display());
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        bail!(
            "GetTokenInformation failed securing {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    let user_sid = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
    let mut sid_w: *mut u16 = core::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user_sid, &mut sid_w) } == 0 || sid_w.is_null() {
        bail!(
            "ConvertSidToStringSidW failed securing {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    let sid_str = unsafe {
        let mut len = 0usize;
        while *sid_w.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(core::slice::from_raw_parts(sid_w, len));
        LocalFree(sid_w.cast());
        s
    };
    let ace_flags = if is_dir { "OICI" } else { "" };
    let sddl: Vec<u16> = format!("D:P(A;{ace_flags};FA;;;{sid_str})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            core::ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        bail!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed securing {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut core::ffi::c_void = core::ptr::null_mut();
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    let status = if got_dacl != 0 && dacl_present != 0 {
        unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
            )
        }
    } else {
        1
    };
    unsafe { LocalFree(sd) };
    if status != 0 {
        bail!(
            "SetSecurityInfo failed securing {} (win32 error {})",
            path.display(),
            status
        );
    }
    Ok(())
}

/// Read the process umask without racing concurrent file creations.
/// On Linux reads `Umask:` from `/proc/self/status`; on other Unix platforms
/// caches the umask once via `OnceLock`.
#[cfg(unix)]
fn process_umask() -> u32 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Umask:")
                    && let Ok(mask) = u32::from_str_radix(rest.trim(), 8)
                {
                    return mask & 0o777;
                }
            }
        }
    }
    static CACHED_UMASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *CACHED_UMASK.get_or_init(|| unsafe {
        let m = libc::umask(0o022);
        libc::umask(m);
        u32::from(m) & 0o777
    })
}

/// Exclusive OS file lock guarding a local `.part` + `.meta` pair against
/// concurrent `mh cp` processes targeting the same destination.
/// Intentionally keeps the lock inode intact on drop to eliminate the classic
/// Unix `flock` unlink/inode race.
pub(crate) struct LocalLockGuard {
    _file: std::fs::File,
}

impl LocalLockGuard {
    pub(crate) fn acquire(lock_path: &Path) -> Result<Self> {
        let file = open_local_private_no_follow(lock_path, true, true, true)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {
                bail!(
                    "another `mh cp` process is already transferring to this destination (lock: {})",
                    lock_path.display()
                );
            }
            Err(std::fs::TryLockError::Error(e)) => {
                Err(anyhow!(e).context(format!("locking {}", lock_path.display())))
            }
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct DownloadMeta {
    pub(crate) remote_size: u64,
    pub(crate) remote_mtime: Option<u32>,
    #[serde(default)]
    pub(crate) prefix_bytes: u64,
    #[serde(default)]
    pub(crate) prefix_sha256: String,
}

fn read_bounded_meta_in_stage(stage: &PinnedStageDir, leaf: &str) -> Option<DownloadMeta> {
    let f = stage.open_private_file(leaf, true, false, false).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_META_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_META_BYTES {
        return None;
    }
    serde_json::from_slice::<DownloadMeta>(&buf).ok()
}

fn write_private_meta_in_stage(
    stage: &PinnedStageDir,
    leaf: &str,
    meta: &DownloadMeta,
) -> Result<()> {
    let bytes = serde_json::to_vec(meta).context("serializing download meta")?;
    let mut f = stage.open_private_file(leaf, false, true, true)?;
    f.set_len(0)
        .with_context(|| format!("truncating {}", stage.path.join(leaf).display()))?;
    f.seek(SeekFrom::Start(0))
        .with_context(|| format!("seeking {}", stage.path.join(leaf).display()))?;
    f.write_all(&bytes)
        .with_context(|| format!("writing {}", stage.path.join(leaf).display()))?;
    f.sync_all()
        .with_context(|| format!("fsync {}", stage.path.join(leaf).display()))?;
    Ok(())
}

/// Stream-hash `[0, prefix_len)` directly through an ALREADY-OPEN local handle.
fn hash_handle_prefix(
    f: &mut std::fs::File,
    prefix_len: u64,
    label: &Path,
) -> Result<(String, Sha256)> {
    f.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut remaining = prefix_len;
    while remaining > 0 {
        let want = remaining.min(CHUNK_SIZE as u64) as usize;
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            bail!(
                "local file {} ended early while hashing prefix ({} bytes left)",
                label.display(),
                remaining
            );
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let hex_digest = hex::encode(hasher.clone().finalize());
    Ok((hex_digest, hasher))
}

pub(crate) fn hash_file_sha256(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("opening {} for SHA-256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Stream-hash `[0, prefix_len)` of a local file, returning `(hex_digest, running_hasher)`.
fn hash_local_prefix(path: &Path, prefix_len: u64, private_no_follow: bool) -> Result<(String, Sha256)> {
    let mut f = if private_no_follow {
        open_local_private_no_follow(path, true, false, false)?
    } else {
        std::fs::File::open(path)
            .with_context(|| format!("opening {} for prefix hash", path.display()))?
    };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut remaining = prefix_len;
    while remaining > 0 {
        let want = remaining.min(CHUNK_SIZE as u64) as usize;
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            bail!(
                "local file {} ended early while hashing prefix ({} bytes left)",
                path.display(),
                remaining
            );
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let hex_digest = hex::encode(hasher.clone().finalize());
    Ok((hex_digest, hasher))
}

/// Compute SHA-256 of `[offset, offset+len)` on the remote SFTP server.
/// Uses the 1-RTT `hash-file@meshharbor.net` extension with a per-call timeout
/// (never mutating shared SFTP session timeout state), falling back seamlessly to
/// pipelined streaming SFTP reads on `OpUnsupported` OR `Timeout`.
pub(crate) async fn hash_remote_range(
    sftp: &SftpClient,
    path: &str,
    offset: u64,
    len: u64,
) -> std::result::Result<String, SftpError> {
    if sftp.has_hash_file {
        match sftp.hash_file(path, offset, len).await {
            Ok(hex_sha) => return Ok(hex_sha),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {}
            Err(SftpError::Timeout) => {}
            Err(e) => return Err(e),
        }
    }
    let handle = sftp
        .open(path, OpenFlags::READ, FileAttributes::empty())
        .await?;
    let res = hash_remote_handle_range(sftp, &handle, path, offset, len).await;
    let _ = sftp.close_handle(&handle).await;
    res
}

pub(crate) async fn hash_remote_handle_range(
    sftp: &SftpClient,
    handle: &str,
    label: &str,
    start_offset: u64,
    len: u64,
) -> std::result::Result<String, SftpError> {
    cp::pipeline::hash_remote_handle_pipelined(
        sftp,
        handle,
        label,
        start_offset,
        len,
        DEFAULT_CONCURRENCY,
    )
    .await
}

pub(crate) fn is_remote_regular(attrs: &FileAttributes) -> bool {
    !attrs.is_symlink() && !attrs.is_dir() && (attrs.permissions.is_none() || attrs.is_regular())
}

fn emit_progress(quiet: bool, label: &str, done: u64, total: u64, started: Instant) {
    if quiet {
        return;
    }
    let pct = if total == 0 {
        100.0
    } else {
        (done as f64 / total as f64) * 100.0
    };
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let mbps = (done as f64 / (1024.0 * 1024.0)) / elapsed;
    let _ = write!(
        std::io::stderr(),
        "\r{label}: {done}/{total} bytes ({pct:.1}%, {mbps:.1} MiB/s)   "
    );
    if done >= total {
        let _ = writeln!(std::io::stderr());
    }
    let _ = std::io::stderr().flush();
}

/// Validate a local basename before joining it onto a remote directory so a
/// Unix filename containing `\` or traversal segments can never escape a
/// Windows remote target directory.
pub(crate) fn validate_remote_upload_leaf(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        bail!("unsafe upload leaf name {name:?}");
    }
    if name.bytes().any(|b| b == 0 || b == b'/' || b == b'\\') {
        bail!("unsafe upload leaf name {name:?} (path separator)");
    }
    Ok(())
}

fn system_time_to_sftp_secs(t: SystemTime) -> Option<u32> {
    t.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u32::try_from(d.as_secs()).ok())
}

pub(crate) struct UploadFileState {
    pub scope: String,
    pub run_id: String,
    pub local_src: PathBuf,
    pub local_name: String,
    pub total_size: u64,
    pub initial_mtime: Option<SystemTime>,
    pub local_atime: Option<SystemTime>,
    pub local_mode: Option<u32>,
    pub preserve: bool,
    pub compress: bool,
    pub verify: bool,
    pub concurrency: usize,
    pub bw: Option<Arc<cp::pipeline::BandwidthLimiter>>,
    pub remote_dst_raw: String,
    pub initial_resumed_from: Option<u64>,
    pub active_remote_part: Option<String>,
    pub active_remote_uid: Option<u32>,
    pub known_contiguous_offset: Option<u64>,
    pub computed_sha256: Option<String>,
    pub resumed_from_journal: bool,
}

/// Resumable SFTP upload with per-invocation staging isolation, end-to-end
/// whole-file & prefix SHA-256 verification, source-immutability checking,
/// transport-only auto-reconnect, and fail-closed atomic commit.
pub async fn upload_with_connector<C: SftpConnector>(
    connector: &mut C,
    local_src: &Path,
    remote_dst_raw: &str,
    max_retries: usize,
    quiet: bool,
    backoff_ms: &[u64],
) -> Result<CpOutcome> {
    let local_meta = tokio::fs::metadata(local_src)
        .await
        .with_context(|| format!("stat local source {}", local_src.display()))?;
    if !local_meta.is_file() {
        bail!(
            "local source {} is not a regular file",
            local_src.display()
        );
    }
    let total_size = local_meta.len();
    let initial_mtime = local_meta.modified().ok();
    let local_atime = local_meta.accessed().ok();
    #[cfg(unix)]
    let local_mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(local_meta.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let local_mode: Option<u32> = None;

    let local_name = local_src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("local path {} has no file name", local_src.display()))?
        .to_string();

    let mut state = UploadFileState {
        scope: String::new(),
        run_id: generate_run_id(),
        local_src: local_src.to_path_buf(),
        local_name,
        total_size,
        initial_mtime,
        local_atime,
        local_mode,
        preserve: false,
        compress: false,
        verify: false,
        concurrency: DEFAULT_CONCURRENCY,
        bw: None,
        remote_dst_raw: remote_dst_raw.to_string(),
        initial_resumed_from: None,
        active_remote_part: None,
        active_remote_uid: None,
        known_contiguous_offset: None,
        computed_sha256: None,
        resumed_from_journal: false,
    };

    let mut reconnects = 0usize;
    let started = Instant::now();

    for attempt in 0..=max_retries {
        if attempt > 0 {
            let delay = backoff_ms
                .get((attempt - 1).min(backoff_ms.len().saturating_sub(1)))
                .copied()
                .unwrap_or(5000);
            if !quiet {
                eprintln!(
                    "\nreconnecting upload (attempt {attempt}/{max_retries}) in {delay}ms..."
                );
            }
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            reconnects += 1;
        }

        let conn = match connector.connect().await {
            Ok(c) => c,
            Err(ConnectFailure::Fatal(e)) => return Err(e),
            Err(ConnectFailure::Transient(e)) => {
                if attempt >= max_retries {
                    return Err(e.context("upload failed after maximum reconnect attempts"));
                }
                continue;
            }
        };
        state.scope = connector.target_scope().to_string();

        match upload_file_over_session(&conn.sftp, &mut state, None).await {
            Ok((bytes, sha256_hex)) => {
                let _ = conn.sftp.close_session();
                emit_progress(quiet, "upload", bytes, bytes, started);
                return Ok(CpOutcome {
                    bytes,
                    resumed_from: state.initial_resumed_from.unwrap_or(0),
                    reconnects,
                    sha256_hex,
                });
            }
            Err(TransferAttemptErr::Fatal(e)) => {
                if let Some(ref part) = state.active_remote_part {
                    safe_cleanup_remote_stage(&conn.sftp, part, state.active_remote_uid).await;
                }
                let _ = conn.sftp.close_session();
                return Err(e);
            }
            Err(TransferAttemptErr::Transient(e)) => {
                let _ = conn.sftp.close_session();
                if attempt >= max_retries {
                    if let Some(ref part) = state.active_remote_part
                        && let Ok(clean_conn) = connector.connect().await
                    {
                        safe_cleanup_remote_stage(
                            &clean_conn.sftp,
                            part,
                            state.active_remote_uid,
                        )
                        .await;
                        let _ = clean_conn.sftp.close_session();
                    }
                    return Err(e.context("upload interrupted and exceeded max retries"));
                }
            }
        }
    }

    bail!("upload exceeded max retries")
}

#[derive(Debug)]
pub(crate) enum TransferAttemptErr {
    Transient(anyhow::Error),
    Fatal(anyhow::Error),
}

pub(crate) fn classify_sftp(err: SftpError, ctx: &str) -> TransferAttemptErr {
    if is_transient_sftp_err(&err) {
        TransferAttemptErr::Transient(anyhow!("{ctx}: {err}"))
    } else {
        TransferAttemptErr::Fatal(anyhow!("{ctx}: {err}"))
    }
}

pub(crate) fn private_remote_attrs() -> FileAttributes {
    FileAttributes {
        permissions: Some(0o600),
        ..FileAttributes::empty()
    }
}

pub(crate) fn private_remote_dir_attrs() -> FileAttributes {
    FileAttributes {
        permissions: Some(0o700),
        ..FileAttributes::empty()
    }
}

pub(crate) fn is_remote_private_dir(meta: &FileAttributes, expected_uid: Option<u32>) -> bool {
    if !meta.is_dir() || meta.is_symlink() {
        return false;
    }
    if let Some(uid) = expected_uid
        && meta.uid != Some(uid)
    {
        return false;
    }
    // On POSIX servers (and MeshHarbor's Windows builtin SFTP which masks
    // verified protected owner-only DACLs to 0700), require no group/other bits.
    if let Some(perms) = meta.permissions
        && (perms & 0o077) != 0
    {
        return false;
    }
    true
}

/// Returns `true` iff `parent_meta` proves NO other unprivileged user can
/// unlink or rename our private staging directory inside this parent:
/// - Real non-symlink directory with reported POSIX permissions & UID.
/// - EITHER owned by `expected_uid` with no group/other write (`(perms & 0o022) == 0`),
/// - OR sticky (`(perms & 0o1000) != 0`) AND owned by `root` (`uid == 0`) or
///   `expected_uid` (per POSIX `rename(2)`, the owner of a sticky directory CAN
///   rename entries inside it, so foreign-owned sticky dirs are NOT swap-safe!).
pub(crate) fn is_remote_parent_swap_safe(parent_meta: &FileAttributes, expected_uid: Option<u32>) -> bool {
    if !parent_meta.is_dir() || parent_meta.is_symlink() {
        return false;
    }
    let (Some(perms), Some(puid)) = (parent_meta.permissions, parent_meta.uid) else {
        return false;
    };
    if (perms & 0o1000) != 0 && (puid == 0 || expected_uid == Some(puid)) {
        return true;
    }
    expected_uid == Some(puid) && (perms & 0o022) == 0
}

pub(crate) async fn resolve_remote_parent_canon(sftp: &SftpClient, parent: &str) -> Option<String> {
    let query = if parent.is_empty() { "." } else { parent };
    // Verify via OS-level `stat` that `query` genuinely resolves to an existing
    // directory (preventing any server from lexically collapsing `missing/..`)
    // before accepting `realpath(query)`.
    let meta = sftp.stat(query).await.ok()?;
    if !meta.is_dir() {
        return None;
    }
    match sftp.realpath(query).await {
        Ok(canon) if !canon.is_empty() => Some(canon),
        _ => None,
    }
}

/// Remove `remote_part` and its private `0700` parent staging directory ONLY
/// when BOTH:
/// 1. `sftp.realpath` succeeds and the canonical parent directory of `stage_dir`
///    is swap-safe (root/owner-sticky or private to `expected_uid`), AND
/// 2. `stage_dir` and `remote_part` beneath that exact canonical parent still
///    have expected type, owner UID, and private directory permissions.
/// When `realpath` fails or the parent is NOT swap-safe, refuses pathname
/// `remove` and fails closed.
pub(crate) async fn safe_cleanup_remote_stage(
    sftp: &SftpClient,
    remote_part: &str,
    expected_uid: Option<u32>,
) {
    let (stage_dir_raw, part_leaf) = remote_parent_and_name(remote_part);
    if stage_dir_raw.is_empty() || stage_dir_raw == "/" || part_leaf.is_empty() {
        return;
    }
    let (stage_parent_raw, stage_leaf) = remote_parent_and_name(stage_dir_raw);
    if stage_leaf.is_empty() {
        return;
    }
    let Some(canon_parent) = resolve_remote_parent_canon(sftp, stage_parent_raw).await else {
        return;
    };
    let Ok(parent_meta) = sftp.lstat(&canon_parent).await else {
        return;
    };
    if !is_remote_parent_swap_safe(&parent_meta, expected_uid) {
        return;
    }
    // Reconstruct both `stage_dir` and `part` strictly beneath `canon_parent`
    // so removal operates through the EXACT canonical parent we verified!
    let canon_stage_dir = remote_join(&canon_parent, stage_leaf);
    let canon_part = remote_join(&canon_stage_dir, part_leaf);
    let Ok(dmeta) = sftp.lstat(&canon_stage_dir).await else {
        return;
    };
    if !is_remote_private_dir(&dmeta, expected_uid) {
        return;
    }
    if let Ok(pmeta) = sftp.lstat(&canon_part).await
        && is_remote_regular(&pmeta)
        && (expected_uid.is_none() || pmeta.uid == expected_uid)
    {
        let _ = sftp.remove(&canon_part).await;
    }
    let _ = sftp.rmdir(&canon_stage_dir).await;
}

/// Commit `remote_part -> remote_dst` atomically via `posix-rename@openssh.com`
/// (or non-replacing `rename` when destination does not exist).
/// NEVER moves an existing destination aside: if the destination already exists
/// and the server does not support atomic `posix-rename@openssh.com`, fails
/// closed leaving the original destination completely intact.
pub(crate) async fn commit_remote_atomic(
    sftp: &SftpClient,
    remote_part: &str,
    remote_dst: &str,
) -> std::result::Result<(), TransferAttemptErr> {
    if sftp.has_posix_rename {
        match sftp.posix_rename(remote_part, remote_dst).await {
            Ok(()) => return Ok(()),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {}
            Err(e) => return Err(classify_sftp(e, "posix-rename remote partial into place")),
        }
    }

    match sftp.rename(remote_part, remote_dst).await {
        Ok(()) => Ok(()),
        Err(SftpError::Status(s)) if s.status_code == StatusCode::Failure => {
            let existing = sftp
                .lstat(remote_dst)
                .await
                .map_err(|e| classify_sftp(e, "lstat existing remote destination"))?;
            if existing.is_dir() {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote destination {remote_dst} is a directory"
                )));
            }
            // Try posix-rename once even if unadvertised; otherwise FAIL CLOSED
            // rather than moving the user's destination aside.
            match sftp.posix_rename(remote_part, remote_dst).await {
                Ok(()) => Ok(()),
                Err(SftpError::Status(ps)) if ps.status_code == StatusCode::OpUnsupported => {
                    Err(TransferAttemptErr::Fatal(anyhow!(
                        "remote destination {remote_dst} already exists and server does not support \
                         atomic posix-rename@openssh.com; refusing non-atomic overwrite (original destination left intact)"
                    )))
                }
                Err(e) => Err(classify_sftp(e, "posix-rename remote partial into place")),
            }
        }
        Err(e) => Err(classify_sftp(e, "rename remote partial into place")),
    }
}

async fn truncate_verified_remote_handle(
    sftp: &SftpClient,
    handle: &str,
    remote_part: &str,
    expected_uid: Option<u32>,
    target_size: u64,
    context: &str,
) -> std::result::Result<(), TransferAttemptErr> {
    sftp.fsetstat(
        handle,
        FileAttributes {
            size: Some(target_size),
            ..FileAttributes::empty()
        },
    )
    .await
    .map_err(|e| classify_sftp(e, context))?;

    let trunc_meta = sftp
        .fstat(handle)
        .await
        .map_err(|e| classify_sftp(e, "fstat truncated remote partial"))?;
    if !is_remote_regular(&trunc_meta)
        || trunc_meta.size != Some(target_size)
        || (expected_uid.is_some() && trunc_meta.uid != expected_uid)
    {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote partial {remote_part} failed in-place truncation verification"
        )));
    }
    Ok(())
}

async fn hash_verified_remote_handle_or_path(
    sftp: &SftpClient,
    handle: &str,
    remote_part: &str,
    parent_swap_safe: bool,
    len: u64,
    ctx: &str,
) -> std::result::Result<String, TransferAttemptErr> {
    if sftp.has_hash_handle {
        sftp.hash_handle(handle, 0, len)
            .await
            .map_err(|e| classify_sftp(e, ctx))
    } else if sftp.has_hash_file && parent_swap_safe {
        hash_remote_range(sftp, remote_part, 0, len)
            .await
            .map_err(|e| classify_sftp(e, ctx))
    } else {
        hash_remote_handle_range(sftp, handle, remote_part, 0, len)
            .await
            .map_err(|e| classify_sftp(e, ctx))
    }
}

pub(crate) async fn upload_file_over_session(
    sftp: &SftpClient,
    state: &mut UploadFileState,
    progress: Option<(&cp::progress::ProgressTracker, usize)>,
) -> std::result::Result<(u64, String), TransferAttemptErr> {
    let remote_dst_raw = state.remote_dst_raw.as_str();
    let local_name = state.local_name.as_str();
    let total_size = state.total_size;

    // 1. Resolve final remote path (preserve `/` root; append validated local_name for dirs).
    let remote_dst = if remote_dst_raw == "/" {
        validate_remote_upload_leaf(local_name).map_err(TransferAttemptErr::Fatal)?;
        format!("/{local_name}")
    } else if remote_dst_raw.is_empty() || remote_dst_raw.ends_with('/') {
        validate_remote_upload_leaf(local_name).map_err(TransferAttemptErr::Fatal)?;
        remote_join(remote_dst_raw.trim_end_matches('/'), local_name)
    } else {
        match sftp.stat(remote_dst_raw).await {
            Ok(meta) if meta.is_dir() => {
                validate_remote_upload_leaf(local_name).map_err(TransferAttemptErr::Fatal)?;
                remote_join(remote_dst_raw, local_name)
            }
            Ok(_) => remote_dst_raw.to_string(),
            Err(ref e) if is_not_found_sftp_err(e) => remote_dst_raw.to_string(),
            Err(e) => return Err(classify_sftp(e, "stat remote destination")),
        }
    };

    // Canonicalize the destination's parent directory via SFTP `realpath` and
    // reconstruct `remote_dst`, `remote_stage_dir`, and `remote_part` strictly
    // beneath `canon_parent`. Always fail closed if `realpath` fails or returns
    // empty so neither staging nor commit can ever traverse a retargetable
    // uncanonicalized ancestor path!
    let (remote_parent_raw, dst_leaf) = {
        let (p, n) = remote_parent_and_name(&remote_dst);
        (p.to_string(), n.to_string())
    };
    if dst_leaf.is_empty() {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote destination {remote_dst:?} has empty file name"
        )));
    }
    let Some(canon_parent) = resolve_remote_parent_canon(sftp, &remote_parent_raw).await else {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "refusing remote staging: server failed to canonicalize destination parent \
             {remote_parent_raw:?} via SFTP realpath"
        )));
    };
    let remote_dst = remote_join(&canon_parent, &dst_leaf);
    let tag = part_tag(
        "up",
        &state.scope,
        &state.local_src.to_string_lossy(),
        &remote_dst,
    );

    // Preflight remote free space when `statvfs@openssh.com` is advertised.
    if sftp.has_statvfs && total_size > state.known_contiguous_offset.unwrap_or(0) {
        if let Ok(Some(vfs)) = sftp.statvfs(&canon_parent).await {
            let unit = vfs.fragment_size.max(vfs.block_size);
            if vfs.blocks > 0 && unit > 0 {
                let avail_bytes = (vfs.blocks_avail as u128).saturating_mul(unit as u128);
                let needed =
                    total_size.saturating_sub(state.known_contiguous_offset.unwrap_or(0)) as u128;
                if avail_bytes < needed {
                    return Err(TransferAttemptErr::Fatal(anyhow!(
                        "insufficient remote free space in {canon_parent}: need {needed} bytes, available {avail_bytes} bytes"
                    )));
                }
            }
        }
    }

    // On reconnect inside a replaceable parent (`!parent_swap_safe`, allowed
    // only when the server supports handle-bound `commit-handle@meshharbor.net`),
    // NEVER reopen or truncate an existing `data.part` by pathname because a
    // peer could have swapped in another transfer's stage under the same UID!
    // Rotate to a fresh exclusive `run_id` instead.
    if state.active_remote_part.is_some() {
        let still_swap_safe = sftp
            .lstat(&canon_parent)
            .await
            .ok()
            .is_some_and(|pm| is_remote_parent_swap_safe(&pm, state.active_remote_uid));
        if !still_swap_safe {
            state.run_id = generate_run_id();
            state.active_remote_part = None;
            state.known_contiguous_offset = None;
        }
    }

    let mut remote_stage_dir = remote_stage_dir_path(&remote_dst, &tag, &state.run_id);
    let mut remote_part = remote_part_path(&remote_dst, &tag, &state.run_id);

    // 2. Create or verify the private `0700` staging directory, then verify
    //    parent swap-safety when the server lacks `commit-handle@meshharbor.net`
    //    before opening `data.part` inside it.
    if state.active_remote_part.as_deref() != Some(remote_part.as_str()) {
        if let Some(ref existing_part) = state.active_remote_part
            && state.resumed_from_journal
        {
            // Journal may point to a stage created in a prior process under a
            // previous `local_src` spelling/canonical path: honor it if present,
            // else reset cleanly if already removed.
            let (existing_stage_dir, _) = remote_parent_and_name(existing_part);
            match sftp.lstat(existing_stage_dir).await {
                Ok(dmeta) if is_remote_private_dir(&dmeta, state.active_remote_uid) => {
                    if state.active_remote_uid.is_none() {
                        state.active_remote_uid = dmeta.uid;
                    }
                    remote_stage_dir = existing_stage_dir.to_string();
                    remote_part = existing_part.clone();
                }
                Ok(_) => {
                    state.active_remote_part = None;
                    state.active_remote_uid = None;
                    state.known_contiguous_offset = None;
                }
                Err(ref e) if is_not_found_sftp_err(e) => {
                    state.active_remote_part = None;
                    state.active_remote_uid = None;
                    state.known_contiguous_offset = None;
                }
                Err(e) => {
                    return Err(classify_sftp(e, "lstat journaled remote staging directory"));
                }
            }
        }
        if state.active_remote_part.as_deref() != Some(remote_part.as_str()) {
            sftp.mkdir(&remote_stage_dir, private_remote_dir_attrs())
                .await
                .map_err(|e| classify_sftp(e, "create private remote staging directory"))?;
            let dmeta = sftp
                .lstat(&remote_stage_dir)
                .await
                .map_err(|e| classify_sftp(e, "lstat newly created remote staging directory"))?;
            if !is_remote_private_dir(&dmeta, None) {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote staging directory {remote_stage_dir} is not a private 0700 directory"
                )));
            }
            state.active_remote_uid = dmeta.uid;
        }
    } else {
        match sftp.lstat(&remote_stage_dir).await {
            Ok(dmeta) => {
                if !is_remote_private_dir(&dmeta, state.active_remote_uid) {
                    state.active_remote_part = None;
                    state.active_remote_uid = None;
                    return Err(TransferAttemptErr::Fatal(anyhow!(
                        "remote staging directory {remote_stage_dir} changed type, owner, or permissions across reconnect"
                    )));
                }
                if state.active_remote_uid.is_none() {
                    state.active_remote_uid = dmeta.uid;
                }
            }
            Err(ref e) if state.resumed_from_journal && is_not_found_sftp_err(e) => {
                state.active_remote_part = None;
                state.active_remote_uid = None;
                state.known_contiguous_offset = None;
                sftp.mkdir(&remote_stage_dir, private_remote_dir_attrs())
                    .await
                    .map_err(|ce| classify_sftp(ce, "recreate private remote staging directory"))?;
                let dmeta = sftp
                    .lstat(&remote_stage_dir)
                    .await
                    .map_err(|ce| classify_sftp(ce, "lstat remote staging directory"))?;
                if !is_remote_private_dir(&dmeta, None) {
                    return Err(TransferAttemptErr::Fatal(anyhow!(
                        "remote staging directory {remote_stage_dir} is not a private 0700 directory"
                    )));
                }
                state.active_remote_uid = dmeta.uid;
            }
            Err(e) => {
                return Err(classify_sftp(e, "lstat remote staging directory on resume"));
            }
        }
    }

    let parent_swap_safe = sftp
        .lstat(&canon_parent)
        .await
        .ok()
        .is_some_and(|pm| is_remote_parent_swap_safe(&pm, state.active_remote_uid));
    if !sftp.has_commit_handle && !parent_swap_safe {
        let _ = sftp.rmdir(&remote_stage_dir).await;
        state.active_remote_part = None;
        state.active_remote_uid = None;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "refusing unsafe remote staging in non-sticky shared writable directory \
             {canon_parent} without server support for handle-bound {COMMIT_HANDLE_EXT}"
        )));
    }

    let mut resume_offset: u64 = 0;
    let mut stream_hasher = Sha256::new();
    let handle = match sftp
        .open(
            &remote_part,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
            private_remote_attrs(),
        )
        .await
    {
        Ok(h) => {
            state.active_remote_part = Some(remote_part.clone());
            let fmeta = sftp
                .fstat(&h)
                .await
                .map_err(|e| classify_sftp(e, "fstat newly created remote partial"))?;
            if !is_remote_regular(&fmeta)
                || (state.active_remote_uid.is_some() && fmeta.uid != state.active_remote_uid)
            {
                let _ = sftp.close_handle(&h).await;
                state.active_remote_part = None;
                state.active_remote_uid = None;
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote partial {remote_part} is not a regular file owned by uploader"
                )));
            }
            if state.active_remote_uid.is_none() {
                state.active_remote_uid = fmeta.uid;
            }
            state.known_contiguous_offset = Some(0);
            h
        }
        Err(SftpError::Status(s)) if s.status_code == StatusCode::Failure => {
            if state.active_remote_part.as_deref() != Some(remote_part.as_str()) {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote staging path {remote_part} already exists and was not created by this upload"
                )));
            }
            let lmeta = sftp
                .lstat(&remote_part)
                .await
                .map_err(|e| classify_sftp(e, "lstat existing remote partial"))?;
            if !is_remote_regular(&lmeta) {
                state.active_remote_part = None;
                state.active_remote_uid = None;
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "refusing non-regular remote staging file {remote_part}"
                )));
            }
            let h = sftp
                .open(
                    &remote_part,
                    OpenFlags::READ | OpenFlags::WRITE,
                    private_remote_attrs(),
                )
                .await
                .map_err(|e| classify_sftp(e, "reopen remote partial for resume"))?;
            let fmeta = match sftp.fstat(&h).await {
                Ok(m) => m,
                Err(e) => {
                    let _ = sftp.close_handle(&h).await;
                    return Err(classify_sftp(e, "fstat resumed remote partial"));
                }
            };
            if !is_remote_regular(&fmeta)
                || (state.active_remote_uid.is_some() && fmeta.uid != state.active_remote_uid)
            {
                let _ = sftp.close_handle(&h).await;
                state.active_remote_part = None;
                state.active_remote_uid = None;
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "remote partial {remote_part} changed type or owner across reconnect"
                )));
            }

            let server_size = fmeta.size.unwrap_or(0);
            let target_rlen = match state.known_contiguous_offset {
                Some(contig) => server_size.min(contig),
                None => server_size,
            };
            // Truncate back any out-of-order pipelined tail beyond our verified
            // contiguous checkpoint before hashing the prefix.
            if server_size > target_rlen
                && let Err(e) = truncate_verified_remote_handle(
                    sftp,
                    &h,
                    &remote_part,
                    state.active_remote_uid,
                    target_rlen,
                    "truncate out-of-order pipelined tail to contiguous checkpoint",
                )
                .await
            {
                let _ = sftp.close_handle(&h).await;
                if matches!(e, TransferAttemptErr::Fatal(_)) {
                    state.active_remote_part = None;
                    state.active_remote_uid = None;
                }
                return Err(e);
            }

            let rlen = target_rlen;
            let mut valid_resume = false;
            if rlen > 0 && rlen <= total_size {
                let remote_prefix_sha = match hash_verified_remote_handle_or_path(
                    sftp,
                    &h,
                    &remote_part,
                    parent_swap_safe,
                    rlen,
                    "verify remote partial SHA-256",
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = sftp.close_handle(&h).await;
                        return Err(e);
                    }
                };
                let fmeta2 = match sftp.fstat(&h).await {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = sftp.close_handle(&h).await;
                        return Err(classify_sftp(e, "re-fstat resumed remote partial"));
                    }
                };
                let (local_prefix_sha, local_prefix_hasher) =
                    hash_local_prefix(&state.local_src, rlen, false)
                        .map_err(TransferAttemptErr::Fatal)?;
                if fmeta2.size == Some(rlen)
                    && (state.active_remote_uid.is_none() || fmeta2.uid == state.active_remote_uid)
                    && remote_prefix_sha == local_prefix_sha
                {
                    resume_offset = rlen;
                    stream_hasher = local_prefix_hasher;
                    state.known_contiguous_offset = Some(rlen);
                    valid_resume = true;
                }
            }
            if valid_resume {
                h
            } else {
                if let Err(e) = truncate_verified_remote_handle(
                    sftp,
                    &h,
                    &remote_part,
                    state.active_remote_uid,
                    0,
                    "truncate corrupt remote partial via handle",
                )
                .await
                {
                    let _ = sftp.close_handle(&h).await;
                    if matches!(e, TransferAttemptErr::Fatal(_)) {
                        state.active_remote_part = None;
                        state.active_remote_uid = None;
                    }
                    return Err(e);
                }
                state.known_contiguous_offset = Some(0);
                h
            }
        }
        Err(e) => return Err(classify_sftp(e, "create remote partial exclusively")),
    };

    let was_uninitialized_resume = state.initial_resumed_from.is_none();
    if was_uninitialized_resume {
        state.initial_resumed_from = Some(resume_offset);
    }
    if resume_offset > 0
        && let Some((prog, slot)) = progress
    {
        if was_uninitialized_resume && state.resumed_from_journal {
            prog.add_resumed_bytes(resume_offset);
        }
        prog.advance_worker(slot, 0, resume_offset);
    }

    // 3. Stream remaining bytes from local_src starting at resume_offset via
    //    pipelined async SFTP writes (single local disk read on fresh uploads!).
    let mut local_file = tokio::fs::File::open(&state.local_src)
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("open local source: {e}")))?;
    if resume_offset > 0 {
        local_file
            .seek(SeekFrom::Start(resume_offset))
            .await
            .map_err(|e| TransferAttemptErr::Fatal(anyhow!("seek local source: {e}")))?;
    }

    let use_compress = state.compress
        && !cp::filters::is_already_compressed_path(&state.local_src.to_string_lossy());
    let (stream_hasher, contiguous_acked, pipe_res) = cp::pipeline::pipelined_upload_range(
        sftp,
        &handle,
        &mut local_file,
        resume_offset,
        total_size,
        stream_hasher,
        state.concurrency,
        use_compress,
        state.bw.as_ref(),
        progress,
    )
    .await;
    state.known_contiguous_offset = Some(contiguous_acked);
    if let Err(err) = pipe_res {
        let _ = sftp.close_handle(&handle).await;
        return Err(err);
    }

    // 4. Set permissions (and `-p` timestamps) BEFORE closing via handle-bound
    //    `fsetstat` (never chmod/utime by mutable pathname!), then fsync.
    let target_perms = if state.preserve {
        state.local_mode.or(Some(0o644))
    } else {
        match sftp.lstat(&remote_dst).await {
            Ok(existing) => {
                if existing.is_dir() {
                    let _ = sftp.close_handle(&handle).await;
                    return Err(TransferAttemptErr::Fatal(anyhow!(
                        "remote destination {remote_dst} is a directory"
                    )));
                }
                if existing.is_symlink() {
                    state.local_mode.or(Some(0o644))
                } else {
                    existing.permissions.map(|p| p & 0o777)
                }
            }
            Err(ref e) if is_not_found_sftp_err(e) => state.local_mode.or(Some(0o644)),
            Err(e) => {
                let _ = sftp.close_handle(&handle).await;
                return Err(classify_sftp(e, "lstat remote destination"));
            }
        }
    };
    let (preserve_atime, preserve_mtime) = if state.preserve {
        (
            state.local_atime.and_then(system_time_to_sftp_secs),
            state.initial_mtime.and_then(system_time_to_sftp_secs),
        )
    } else {
        (None, None)
    };
    if target_perms.is_some() || preserve_atime.is_some() || preserve_mtime.is_some() {
        match sftp
            .fsetstat(
                &handle,
                FileAttributes {
                    permissions: target_perms,
                    atime: preserve_atime,
                    mtime: preserve_mtime,
                    ..FileAttributes::empty()
                },
            )
            .await
        {
            Ok(()) => {}
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {}
            Err(e) => {
                let _ = sftp.close_handle(&handle).await;
                return Err(classify_sftp(e, "fsetstat attributes on remote partial"));
            }
        }
    }
    if let Err(e) = sftp.fsync(&handle).await {
        let _ = sftp.close_handle(&handle).await;
        return Err(classify_sftp(e, "fsync remote partial"));
    }

    // 5. Verify source immutability + exact whole-file remote staged SHA-256
    //    BEFORE closing/committing the handle.
    let combined_sha = hex::encode(stream_hasher.finalize());
    if let Some(ref prev_sha) = state.computed_sha256
        && *prev_sha != combined_sha
    {
        let _ = sftp.close_handle(&handle).await;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "local source file {} changed across upload retries — aborted without committing",
            state.local_src.display()
        )));
    }
    let after_local = tokio::fs::metadata(&state.local_src)
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("re-stat local source: {e}")))?;
    if after_local.len() != total_size
        || (state.initial_mtime.is_some() && after_local.modified().ok() != state.initial_mtime)
    {
        let _ = sftp.close_handle(&handle).await;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "local source file {} changed during upload — aborted without committing partial data",
            state.local_src.display()
        )));
    }
    state.computed_sha256 = Some(combined_sha.clone());

    let handle_meta = match sftp.fstat(&handle).await {
        Ok(m) => m,
        Err(e) => {
            let _ = sftp.close_handle(&handle).await;
            return Err(classify_sftp(e, "fstat completed remote partial"));
        }
    };
    if !is_remote_regular(&handle_meta)
        || handle_meta.size != Some(total_size)
        || (state.active_remote_uid.is_some() && handle_meta.uid != state.active_remote_uid)
    {
        let _ = sftp.close_handle(&handle).await;
        state.active_remote_part = None;
        state.active_remote_uid = None;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote partial handle metadata mismatch after upload: expected size={total_size}, got {:?}",
            handle_meta.size
        )));
    }
    let remote_staged_sha = match hash_verified_remote_handle_or_path(
        sftp,
        &handle,
        &remote_part,
        parent_swap_safe,
        total_size,
        "verify remote staged whole-file SHA-256",
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            let _ = sftp.close_handle(&handle).await;
            return Err(e);
        }
    };
    if remote_staged_sha != combined_sha {
        let _ = sftp
            .fsetstat(
                &handle,
                FileAttributes {
                    size: Some(0),
                    ..FileAttributes::empty()
                },
            )
            .await;
        let _ = sftp.close_handle(&handle).await;
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote staged SHA-256 mismatch before commit: expected {combined_sha}, got {remote_staged_sha}"
        )));
    }

    // 6. Commit atomically into destination.
    if sftp.has_commit_handle {
        if let Err(e) = sftp.commit_handle(&handle, &remote_dst).await {
            let _ = sftp.close_handle(&handle).await;
            return Err(classify_sftp(e, "handle-bound commit remote partial into place"));
        }
    } else {
        let parent_still_safe = sftp
            .lstat(&canon_parent)
            .await
            .ok()
            .is_some_and(|pm| is_remote_parent_swap_safe(&pm, state.active_remote_uid));
        if !parent_still_safe {
            let _ = sftp
                .fsetstat(
                    &handle,
                    FileAttributes {
                        size: Some(0),
                        ..FileAttributes::empty()
                    },
                )
                .await;
            let _ = sftp.close_handle(&handle).await;
            state.active_remote_part = None;
            state.active_remote_uid = None;
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "remote destination parent {canon_parent} is no longer swap-safe before commit"
            )));
        }
        sftp.close_handle(&handle)
            .await
            .map_err(|e| classify_sftp(e, "close remote partial"))?;

        let final_meta = sftp
            .lstat(&remote_part)
            .await
            .map_err(|e| classify_sftp(e, "lstat completed remote partial"))?;
        if !is_remote_regular(&final_meta)
            || final_meta.size != Some(total_size)
            || (state.active_remote_uid.is_some() && final_meta.uid != state.active_remote_uid)
        {
            state.active_remote_part = None;
            state.active_remote_uid = None;
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "remote partial metadata mismatch after upload: expected size={total_size}, got {:?}",
                final_meta.size
            )));
        }
        commit_remote_atomic(sftp, &remote_part, &remote_dst).await?;
    }
    let _ = sftp.rmdir(&remote_stage_dir).await;

    if state.verify {
        let post_sha = hash_remote_range(sftp, &remote_dst, 0, total_size)
            .await
            .map_err(|e| classify_sftp(e, "post-commit --verify on remote destination"))?;
        if post_sha != combined_sha {
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "post-commit --verify SHA-256 mismatch on {remote_dst}: expected {combined_sha}, got {post_sha}"
            )));
        }
    }

    Ok((total_size, combined_sha))
}

/// Hash an already-open, validated local file handle from offset 0 to EOF
/// without closing and reopening by pathname (prevents swap TOCTOU).
fn hash_handle_sha256(f: &mut std::fs::File) -> Result<(u64, String)> {
    f.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Commit `part_leaf` inside `pinned_stage` -> `local_dst` atomically in ONE OS
/// operation using the already-pinned stage directory handle (ZERO reopen of
/// `stage_dir`!) and the already-open verified `part_file` handle, optionally
/// preserving mode and `(atime, mtime)` before atomic rename.
pub(crate) fn commit_local_atomic_with_opts(
    part_file: std::fs::File,
    pinned_stage: &PinnedStageDir,
    part_leaf: &str,
    local_dst: &Path,
    remote_perms: Option<u32>,
    preserve_mode: bool,
    preserve_times: Option<(Option<SystemTime>, Option<SystemTime>)>,
) -> Result<()> {
    let local_part = pinned_stage.path.join(part_leaf);
    if let Ok(dst_meta) = std::fs::symlink_metadata(local_dst)
        && dst_meta.is_dir()
    {
        bail!("local destination {} is a directory", local_dst.display());
    }

    if let Some((atime, mtime)) = preserve_times
        && (atime.is_some() || mtime.is_some())
    {
        let mut ft = std::fs::FileTimes::new();
        if let Some(a) = atime {
            ft = ft.set_accessed(a);
        }
        if let Some(m) = mtime {
            ft = ft.set_modified(m);
        }
        part_file.set_times(ft).with_context(|| {
            format!(
                "setting destination timestamps on {}",
                local_part.display()
            )
        })?;
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let final_mode = if preserve_mode && let Some(rp) = remote_perms {
            rp & 0o777
        } else {
            match std::fs::symlink_metadata(local_dst) {
                Ok(existing) if !existing.file_type().is_symlink() && existing.is_file() => {
                    existing.permissions().mode() & 0o777
                }
                _ => {
                    // Respect local process umask for newly created destinations so
                    // a restrictive umask (e.g. 0077) is never bypassed by remote mode.
                    let base = if remote_perms.is_some_and(|p| (p & 0o111) != 0) {
                        0o777
                    } else {
                        0o666
                    };
                    base & !process_umask()
                }
            }
        };
        let part_meta = part_file
            .metadata()
            .with_context(|| format!("fstat {}", local_part.display()))?;
        let expected_id = (part_meta.dev(), part_meta.ino());
        part_file
            .set_permissions(std::fs::Permissions::from_mode(final_mode))
            .with_context(|| {
                format!(
                    "setting destination permissions {:04o} on {}",
                    final_mode,
                    local_part.display()
                )
            })?;
        // Keep `part_file` OPEN across `renameat` + post-rename `fstatat` so the
        // kernel cannot recycle `expected_id` (`(dev, ino)`), and operate
        // directly on the SAME pinned `0700` `pinned_stage.fd` (zero reopen!).
        let dst_parent = local_dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dst_name = local_dst
            .file_name()
            .ok_or_else(|| anyhow!("local_dst has no filename"))?;
        let c_parent = CString::new(dst_parent.as_os_str().as_bytes())
            .map_err(|_| anyhow!("NUL in parent path"))?;
        let c_part = CString::new(part_leaf.as_bytes()).map_err(|_| anyhow!("NUL in part name"))?;
        let c_dst = CString::new(dst_name.as_bytes()).map_err(|_| anyhow!("NUL in dst name"))?;
        struct FdGuard(libc::c_int);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
        let stage_fd = pinned_stage.fd;
        let dir_fd = unsafe {
            libc::open(
                c_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("pinning destination dir {}", dst_parent.display()));
        }
        let _guard = FdGuard(dir_fd);
        let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                stage_fd,
                c_part.as_ptr(),
                &mut st_before,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("fstatat {}", local_part.display()));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st_before.st_dev as u64, st_before.st_ino as u64) != expected_id {
            bail!(
                "local staging file {} was replaced before atomic commit",
                local_part.display()
            );
        }
        if unsafe { libc::renameat(stage_fd, c_part.as_ptr(), dir_fd, c_dst.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "atomic renameat {} -> {}",
                    local_part.display(),
                    local_dst.display()
                )
            });
        }
        let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(dir_fd, c_dst.as_ptr(), &mut st_after, libc::AT_SYMLINK_NOFOLLOW)
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("post-commit fstatat {}", local_dst.display()));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st_after.st_dev as u64, st_after.st_ino as u64) != expected_id {
            bail!(
                "destination {} does not match verified staging inode after commit",
                local_dst.display()
            );
        }
        drop(part_file);
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::AsRawHandle;
        let _ = remote_perms;
        // Rename THROUGH the already-open verified handle (held with exclusive
        // `share_mode(0)`) via `SetFileInformationByHandle(FileRenameInfo)`.
        // Verify the open handle still sits inside our pinned stage directory
        // handle (held without FILE_SHARE_DELETE) AND build the verbatim target
        // path from canonicalized `local_dst.parent()`.
        const FILE_RENAME_INFO_CLASS: i32 = 3;
        unsafe extern "system" {
            fn SetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                FileInformationClass: i32,
                lpFileInformation: *const core::ffi::c_void,
                dwBufferSize: u32,
            ) -> i32;
        }
        let dst_name = local_dst
            .file_name()
            .ok_or_else(|| anyhow!("local_dst has no filename"))?;
        let dst_parent = local_dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_dst_parent = std::fs::canonicalize(dst_parent)
            .with_context(|| format!("canonicalizing destination dir {}", dst_parent.display()))?;
        let canon_stage_dir =
            windows_final_path_of_handle(pinned_stage.handle.as_raw_handle(), &pinned_stage.path)?;
        let handle_path = windows_final_path_of_handle(part_file.as_raw_handle(), &local_part)?;
        let handle_parent = handle_path
            .parent()
            .ok_or_else(|| anyhow!("resolved handle path {} has no parent", handle_path.display()))?;
        if handle_parent.as_os_str() != canon_stage_dir.as_os_str() {
            bail!(
                "refusing commit: open staging handle moved from {} to {}",
                canon_stage_dir.display(),
                handle_parent.display()
            );
        }
        let dst_abs = canon_dst_parent.join(dst_name);
        let dst_w: Vec<u16> = dst_abs.as_os_str().encode_wide().collect();
        let name_bytes = dst_w
            .len()
            .checked_mul(2)
            .ok_or_else(|| anyhow!("destination path too long"))?;
        #[repr(C)]
        struct FileRenameInfo {
            replace_if_exists: u8,
            root_directory: *mut core::ffi::c_void,
            file_name_length: u32,
            file_name: [u16; 1],
        }
        let name_offset = core::mem::offset_of!(FileRenameInfo, file_name);
        let total_size = name_offset + name_bytes + 2;
        let mut aligned = vec![0u64; total_size.div_ceil(8)];
        let base_ptr = aligned.as_mut_ptr().cast::<u8>();
        unsafe {
            let hdr = base_ptr.cast::<FileRenameInfo>();
            core::ptr::addr_of_mut!((*hdr).replace_if_exists).write(1);
            core::ptr::addr_of_mut!((*hdr).root_directory).write(core::ptr::null_mut());
            core::ptr::addr_of_mut!((*hdr).file_name_length).write(name_bytes as u32);
            core::ptr::copy_nonoverlapping(
                dst_w.as_ptr().cast::<u8>(),
                base_ptr.add(name_offset),
                name_bytes,
            );
        }
        let ok = unsafe {
            SetFileInformationByHandle(
                part_file.as_raw_handle(),
                FILE_RENAME_INFO_CLASS,
                base_ptr.cast(),
                total_size as u32,
            )
        };
        drop(part_file);
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "handle-bound FileRenameInfo {} -> {}",
                    local_part.display(),
                    local_dst.display()
                )
            });
        }
    }

    Ok(())
}

pub(crate) struct DownloadFileState {
    pub remote_src: String,
    pub local_dst: PathBuf,
    pub local_stage_dir: PathBuf,
    pub pinned_stage: PinnedStageDir,
    pub _local_lock: LocalLockGuard,
    pub preserve: bool,
    pub compress: bool,
    pub verify: bool,
    pub concurrency: usize,
    pub bw: Option<Arc<cp::pipeline::BandwidthLimiter>>,
    pub initial_resumed_from: Option<u64>,
}

/// Resumable SFTP download with full-prefix & whole-source SHA-256 verification,
/// remote-mutation detection, stable non-unlinked exclusive local lock,
/// transport-only auto-reconnect, and single-syscall atomic commit.
pub async fn download_with_connector<C: SftpConnector>(
    connector: &mut C,
    remote_src: &str,
    local_dst_raw: &Path,
    max_retries: usize,
    quiet: bool,
    backoff_ms: &[u64],
) -> Result<CpOutcome> {
    let remote_name = remote_parent_and_name(remote_src).1;
    let dst_is_dir = local_dst_raw.is_dir()
        || local_dst_raw
            .to_str()
            .is_some_and(|s| s.ends_with('/') || s.ends_with('\\'));
    if dst_is_dir {
        validate_safe_basename(remote_name)?;
    } else if remote_name.is_empty() {
        bail!("remote source path {remote_src:?} must name a file");
    }
    let local_dst = if dst_is_dir {
        local_dst_raw.join(remote_name)
    } else {
        local_dst_raw.to_path_buf()
    };

    if let Some(parent) = local_dst.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create parent dir {}", parent.display()))?;
    }

    let scope = connector.target_scope().to_string();
    let tag = part_tag("dn", &scope, remote_src, &local_dst.to_string_lossy());
    let local_stage_dir = local_stage_dir_path(&local_dst, &tag);
    let pinned_stage = open_local_private_stage_dir_pinned(&local_stage_dir)?;
    let lock_file = local_lock_path(&tag)?;
    let local_lock = LocalLockGuard::acquire(&lock_file)?;

    let mut state = DownloadFileState {
        remote_src: remote_src.to_string(),
        local_dst,
        local_stage_dir: local_stage_dir.clone(),
        pinned_stage,
        _local_lock: local_lock,
        preserve: false,
        compress: false,
        verify: false,
        concurrency: DEFAULT_CONCURRENCY,
        bw: None,
        initial_resumed_from: None,
    };

    let mut reconnects = 0usize;
    let started = Instant::now();

    for attempt in 0..=max_retries {
        if attempt > 0 {
            let delay = backoff_ms
                .get((attempt - 1).min(backoff_ms.len().saturating_sub(1)))
                .copied()
                .unwrap_or(5000);
            if !quiet {
                eprintln!(
                    "\nreconnecting download (attempt {attempt}/{max_retries}) in {delay}ms..."
                );
            }
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            reconnects += 1;
        }

        let conn = match connector.connect().await {
            Ok(c) => c,
            Err(ConnectFailure::Fatal(e)) => return Err(e),
            Err(ConnectFailure::Transient(e)) => {
                if attempt >= max_retries {
                    return Err(e.context("download failed after maximum reconnect attempts"));
                }
                continue;
            }
        };

        match download_file_over_session(&conn.sftp, &mut state, None).await {
            Ok((total_size, sha256_hex)) => {
                let _ = conn.sftp.close_session();
                let resumed_from = state.initial_resumed_from.unwrap_or(0);
                // Drop the pinned stage directory handle before removing the
                // now-empty directory (required on Windows where an open dir
                // handle without FILE_SHARE_DELETE prevents RemoveDirectoryW).
                drop(state);
                let _ = tokio::fs::remove_dir(&local_stage_dir).await;
                emit_progress(quiet, "download", total_size, total_size, started);
                return Ok(CpOutcome {
                    bytes: total_size,
                    resumed_from,
                    reconnects,
                    sha256_hex,
                });
            }
            Err(TransferAttemptErr::Fatal(e)) => {
                let _ = conn.sftp.close_session();
                return Err(e);
            }
            Err(TransferAttemptErr::Transient(e)) => {
                let _ = conn.sftp.close_session();
                if attempt >= max_retries {
                    return Err(e.context("download interrupted and exceeded max retries"));
                }
            }
        }
    }

    bail!("download exceeded max retries")
}

pub(crate) async fn download_file_over_session(
    sftp: &SftpClient,
    state: &mut DownloadFileState,
    progress: Option<(&cp::progress::ProgressTracker, usize)>,
) -> std::result::Result<(u64, String), TransferAttemptErr> {
    const PART_LEAF: &str = "data.part";
    const META_LEAF: &str = "data.part.meta";
    let pinned_stage = &state.pinned_stage;
    let remote_src = state.remote_src.as_str();
    let local_part_label = pinned_stage.path.join(PART_LEAF);

    let rmeta = sftp
        .stat(remote_src)
        .await
        .map_err(|e| classify_sftp(e, "stat remote source"))?;
    if rmeta.is_dir() {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "remote source {remote_src:?} is a directory (use `-r` to copy directories)"
        )));
    }
    let total_size = rmeta
        .size
        .ok_or_else(|| TransferAttemptErr::Fatal(anyhow!("remote source size unknown")))?;

    // Open `data.part` ONCE strictly inside the pinned private stage directory
    // WITHOUT pre-validation truncation. Inspect, hash any existing prefix,
    // truncate/seek, write, verify whole-file SHA-256, and commit ALL through
    // this exact single handle!
    let mut std_local = pinned_stage
        .open_private_file(PART_LEAF, true, true, true)
        .map_err(TransferAttemptErr::Fatal)?;
    let plen = std_local
        .metadata()
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("fstat local partial: {e}")))?
        .len();

    let mut resume_offset: u64 = 0;
    let mut running_hasher = Sha256::new();
    if plen > 0
        && let Some(saved) = read_bounded_meta_in_stage(pinned_stage, META_LEAF)
        && saved.remote_size == total_size
        && saved.remote_mtime == rmeta.mtime
        && saved.prefix_bytes > 0
        && saved.prefix_bytes <= plen
        && saved.prefix_bytes <= total_size
        && !saved.prefix_sha256.is_empty()
    {
        let candidate_len = saved.prefix_bytes;
        if let Ok((local_prefix_sha, prefix_hasher)) =
            hash_handle_prefix(&mut std_local, candidate_len, &local_part_label)
            && local_prefix_sha == saved.prefix_sha256
        {
            let remote_prefix_sha = hash_remote_range(sftp, remote_src, 0, candidate_len)
                .await
                .map_err(|e| classify_sftp(e, "verify remote prefix SHA-256 on resume"))?;
            if remote_prefix_sha == local_prefix_sha {
                resume_offset = candidate_len;
                running_hasher = prefix_hasher;
            }
        }
    }

    let was_uninitialized_resume = state.initial_resumed_from.is_none();
    if was_uninitialized_resume {
        state.initial_resumed_from = Some(resume_offset);
    }
    if resume_offset > 0
        && let Some((prog, slot)) = progress
    {
        if was_uninitialized_resume {
            prog.add_resumed_bytes(resume_offset);
        }
        prog.advance_worker(slot, 0, resume_offset);
    }

    std_local
        .set_len(resume_offset)
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("truncate local partial: {e}")))?;
    std_local
        .seek(SeekFrom::Start(resume_offset))
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("seek local partial: {e}")))?;
    let mut local_file = tokio::fs::File::from_std(std_local);

    let checkpoint = |bytes: u64, hasher: &Sha256| -> Result<()> {
        let meta = DownloadMeta {
            remote_size: total_size,
            remote_mtime: rmeta.mtime,
            prefix_bytes: bytes,
            prefix_sha256: if bytes > 0 {
                hex::encode(hasher.clone().finalize())
            } else {
                String::new()
            },
        };
        write_private_meta_in_stage(pinned_stage, META_LEAF, &meta)
    };
    checkpoint(resume_offset, &running_hasher).map_err(TransferAttemptErr::Fatal)?;

    let remote_handle = sftp
        .open(remote_src, OpenFlags::READ, FileAttributes::empty())
        .await
        .map_err(|e| classify_sftp(e, "open remote source"))?;

    let use_compress = state.compress && !cp::filters::is_already_compressed_path(remote_src);
    let (_write_cursor, running_hasher, pipe_res) = cp::pipeline::pipelined_download_range(
        sftp,
        &remote_handle,
        &mut local_file,
        resume_offset,
        total_size,
        running_hasher,
        state.concurrency,
        use_compress,
        state.bw.as_ref(),
        progress,
        META_CHECKPOINT_INTERVAL,
        |bytes, h| checkpoint(bytes, h),
    )
    .await;
    if let Err(err) = pipe_res {
        let _ = sftp.close_handle(&remote_handle).await;
        return Err(err);
    }

    // Probe 1 byte past `total_size` and fstat the retained remote handle to
    // detect remote growth during download.
    let trailing_probe = sftp
        .read_chunk(&remote_handle, total_size, 1)
        .await
        .map_err(|e| {
            let _ = sftp.close_handle(&remote_handle);
            classify_sftp(e, "check EOF past remote source size")
        })?;
    let remote_fmeta = sftp.fstat(&remote_handle).await.ok();
    let _ = sftp.close_handle(&remote_handle).await;
    if !trailing_probe.is_empty()
        || remote_fmeta
            .as_ref()
            .and_then(|m| m.size)
            .is_some_and(|sz| sz != total_size)
    {
        drop(local_file);
        pinned_stage.unlink_leaf(PART_LEAF);
        pinned_stage.unlink_leaf(META_LEAF);
        return Err(TransferAttemptErr::Transient(anyhow!(
            "remote file grew during download; restarting cleanly"
        )));
    }

    local_file
        .flush()
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("flush local partial: {e}")))?;
    local_file
        .sync_all()
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("fsync local partial: {e}")))?;
    let mut std_part = local_file.into_std().await;
    let (final_local_len, disk_sha) =
        hash_handle_sha256(&mut std_part).map_err(TransferAttemptErr::Fatal)?;
    if final_local_len != total_size {
        drop(std_part);
        return Err(TransferAttemptErr::Transient(anyhow!(
            "local partial size mismatch: expected {total_size}, got {final_local_len}"
        )));
    }

    let expected_sha = hex::encode(running_hasher.finalize());
    if disk_sha != expected_sha {
        drop(std_part);
        pinned_stage.unlink_leaf(PART_LEAF);
        pinned_stage.unlink_leaf(META_LEAF);
        return Err(TransferAttemptErr::Transient(anyhow!(
            "local partial SHA-256 verification failed before commit; restarting cleanly"
        )));
    }

    // Verify whole-source SHA-256 against the remote file AND re-stat after
    // hashing so neither an interior edit nor remote growth can commit stale bytes.
    let remote_whole_sha = hash_remote_range(sftp, remote_src, 0, total_size)
        .await
        .map_err(|e| classify_sftp(e, "verify remote whole-file SHA-256 before commit"))?;
    let after_remote_meta = sftp
        .stat(remote_src)
        .await
        .map_err(|e| classify_sftp(e, "re-stat remote source after whole-file hash"))?;
    if remote_whole_sha != disk_sha
        || after_remote_meta.size != Some(total_size)
        || after_remote_meta.mtime != rmeta.mtime
    {
        drop(std_part);
        pinned_stage.unlink_leaf(PART_LEAF);
        pinned_stage.unlink_leaf(META_LEAF);
        return Err(TransferAttemptErr::Transient(anyhow!(
            "remote file changed during download (SHA-256/size mismatch); restarting cleanly"
        )));
    }

    let preserve_times = if state.preserve {
        let to_sys = |secs: u32| Some(UNIX_EPOCH + Duration::from_secs(u64::from(secs)));
        Some((rmeta.atime.and_then(to_sys), rmeta.mtime.and_then(to_sys)))
    } else {
        None
    };

    commit_local_atomic_with_opts(
        std_part,
        pinned_stage,
        PART_LEAF,
        &state.local_dst,
        rmeta.permissions,
        state.preserve,
        preserve_times,
    )
    .map_err(TransferAttemptErr::Fatal)?;
    pinned_stage.unlink_leaf(META_LEAF);

    if state.verify {
        let verified_sha = hash_file_sha256(&state.local_dst).map_err(TransferAttemptErr::Fatal)?;
        if verified_sha != disk_sha {
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "post-commit --verify SHA-256 mismatch on {}: expected {disk_sha}, got {verified_sha}",
                state.local_dst.display()
            )));
        }
    }

    Ok((total_size, disk_sha))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use russh_sftp::protocol::{Attrs, Data, File, Handle, Name, Status, Version};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::AsyncReadExt;

    #[test]
    fn parse_upload_and_download_plans() {
        let up = CpPlan::parse("./local.bin", "gpu-box:/tmp/out.bin").unwrap();
        assert_eq!(
            up,
            CpPlan::Upload {
                device: "gpu-box".into(),
                local_src: PathBuf::from("./local.bin"),
                remote_dst: "/tmp/out.bin".into(),
            }
        );

        let dn = CpPlan::parse("gpu-box:~/logs/a.txt", "./a.txt").unwrap();
        assert_eq!(
            dn,
            CpPlan::Download {
                device: "gpu-box".into(),
                remote_src: "logs/a.txt".into(),
                local_dst: PathBuf::from("./a.txt"),
            }
        );

        assert!(CpPlan::parse("a.txt", "b.txt").is_err());
        assert!(CpPlan::parse("box1:a", "box2:b").is_err());
        assert!(CpPlan::parse("root@box1:a", "b").is_err());
    }

    #[test]
    fn validate_safe_basename_rejects_traversal_and_reserved() {
        assert!(validate_safe_basename("report.tar.gz").is_ok());
        assert!(validate_safe_basename("..").is_err());
        assert!(validate_safe_basename(".").is_err());
        assert!(validate_safe_basename("").is_err());
        assert!(validate_safe_basename("bad\0name").is_err());
        assert!(validate_safe_basename("a/b.txt").is_err());
        #[cfg(unix)]
        {
            // Legal POSIX filename containing a colon must be accepted on Unix.
            assert!(validate_safe_basename("log:2026-11-29.txt").is_ok());
        }
        // Windows validator blocks forbidden chars, trailing dot/space, AND all
        // reserved device names including superscript digits COM¹..³ / LPT¹..³.
        assert!(validate_windows_basename("report.tar.gz").is_ok());
        assert!(validate_windows_basename("a\\b.txt").is_err());
        assert!(validate_windows_basename("C:evil.txt").is_err());
        assert!(validate_windows_basename("CON.txt").is_err());
        assert!(validate_windows_basename("nul").is_err());
        assert!(validate_windows_basename("LPT1").is_err());
        assert!(validate_windows_basename("COM\u{00B9}.txt").is_err());
        assert!(validate_windows_basename("COM\u{00B2}").is_err());
        assert!(validate_windows_basename("COM\u{00B3}.log").is_err());
        assert!(validate_windows_basename("LPT\u{00B9}").is_err());
        assert!(validate_windows_basename("LPT\u{00B2}.bin").is_err());
        assert!(validate_windows_basename("LPT\u{00B3}").is_err());
        assert!(validate_windows_basename("trailing.").is_err());
    }

    #[derive(Clone, Default)]
    struct TestSftpOptions {
        advertise_posix_rename: bool,
        advertise_hash_file: bool,
        advertise_handle_ops: bool,
        advertise_statvfs: bool,
        advertise_deflate: bool,
        limits_override: Option<(u64, u64)>,
        statvfs_override: Option<(u64, u64, u64)>,
        read_cap_per_call: Option<usize>,
        fail_writes_with_failure: bool,
        fail_writes_after: Option<usize>,
        fail_symlink_op_unsupported: bool,
    }

    /// Real in-process SFTP v3 server rooted in a temp directory for
    /// fault-injection tests (mirrors `meshharbord sftp-server`).
    struct TestSftpFs {
        root: PathBuf,
        handles: HashMap<String, (tokio::fs::File, PathBuf)>,
        dir_handles: HashMap<String, Option<Vec<File>>>,
        next: u64,
        opts: TestSftpOptions,
        posix_rename_calls: Arc<AtomicUsize>,
        hash_file_calls: Arc<AtomicUsize>,
        commit_handle_calls: Arc<AtomicUsize>,
        remove_calls: Arc<AtomicUsize>,
        deflate_calls: Arc<AtomicUsize>,
        write_calls: Arc<AtomicUsize>,
        modes: Arc<std::sync::Mutex<HashMap<PathBuf, u32>>>,
    }

    impl TestSftpFs {
        #[allow(clippy::too_many_arguments)]
        fn new(
            root: PathBuf,
            opts: TestSftpOptions,
            posix_rename_calls: Arc<AtomicUsize>,
            hash_file_calls: Arc<AtomicUsize>,
            commit_handle_calls: Arc<AtomicUsize>,
            remove_calls: Arc<AtomicUsize>,
            deflate_calls: Arc<AtomicUsize>,
            write_calls: Arc<AtomicUsize>,
            modes: Arc<std::sync::Mutex<HashMap<PathBuf, u32>>>,
        ) -> Self {
            Self {
                root,
                handles: HashMap::new(),
                dir_handles: HashMap::new(),
                next: 0,
                opts,
                posix_rename_calls,
                hash_file_calls,
                commit_handle_calls,
                remove_calls,
                deflate_calls,
                write_calls,
                modes,
            }
        }

        fn attrs_for(&self, full: &Path, meta: &std::fs::Metadata) -> FileAttributes {
            #[allow(unused_mut)]
            let mut attrs = FileAttributes::from(meta);
            #[cfg(not(unix))]
            {
                let ftype = if meta.file_type().is_symlink() {
                    0o120000
                } else if meta.is_dir() {
                    0o040000
                } else {
                    0o100000
                };
                let default_mode = if meta.is_dir() { 0o755 } else { 0o644 };
                let mode = self
                    .modes
                    .lock()
                    .unwrap()
                    .get(full)
                    .copied()
                    .unwrap_or(default_mode);
                attrs.permissions = Some(ftype | (mode & 0o7777));
            }
            #[cfg(unix)]
            let _ = full;
            attrs
        }

        fn apply_attrs_times(file: &std::fs::File, attrs: &FileAttributes) -> Result<(), StatusCode> {
            if attrs.atime.is_none() && attrs.mtime.is_none() {
                return Ok(());
            }
            let mut ft = std::fs::FileTimes::new();
            if let Some(a) = attrs.atime {
                ft = ft.set_accessed(UNIX_EPOCH + Duration::from_secs(u64::from(a)));
            }
            if let Some(m) = attrs.mtime {
                ft = ft.set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(m)));
            }
            file.set_times(ft).map_err(Self::map_err)
        }

        fn resolve(&self, p: &str) -> PathBuf {
            let clean = p.trim_start_matches('/');
            self.root.join(clean)
        }

        fn ok_status(id: u32) -> Status {
            Status {
                id,
                status_code: StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            }
        }

        fn map_err(e: std::io::Error) -> StatusCode {
            match e.kind() {
                std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
                std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
                _ => StatusCode::Failure,
            }
        }
    }

    fn decode_two_sftp_strings(mut buf: &[u8]) -> Option<(String, String)> {
        if buf.len() < 4 {
            return None;
        }
        let l1 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        buf = &buf[4..];
        if buf.len() < l1 + 4 {
            return None;
        }
        let s1 = std::str::from_utf8(&buf[..l1]).ok()?.to_string();
        buf = &buf[l1..];
        let l2 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        buf = &buf[4..];
        if buf.len() != l2 {
            return None;
        }
        let s2 = std::str::from_utf8(&buf[..l2]).ok()?.to_string();
        Some((s1, s2))
    }

    fn decode_hash_file_req(buf: &[u8]) -> Option<(String, u64, u64)> {
        if buf.len() < 4 {
            return None;
        }
        let plen = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if buf.len() != 4 + plen + 16 {
            return None;
        }
        let path = std::str::from_utf8(&buf[4..4 + plen]).ok()?.to_string();
        let off = u64::from_be_bytes(buf[4 + plen..4 + plen + 8].try_into().ok()?);
        let len = u64::from_be_bytes(buf[4 + plen + 8..4 + plen + 16].try_into().ok()?);
        Some((path, off, len))
    }

    fn decode_write_deflate_req(mut buf: &[u8]) -> Option<(String, u64, u32, &[u8])> {
        if buf.len() < 4 {
            return None;
        }
        let h_len = u32::from_be_bytes(buf[..4].try_into().ok()?) as usize;
        buf = &buf[4..];
        if buf.len() < h_len + 20 {
            return None;
        }
        let handle = std::str::from_utf8(&buf[..h_len]).ok()?.to_string();
        buf = &buf[h_len..];
        let offset = u64::from_be_bytes(buf[..8].try_into().ok()?);
        let raw_len = u32::from_be_bytes(buf[8..12].try_into().ok()?);
        let c_len = u32::from_be_bytes(buf[12..16].try_into().ok()?) as usize;
        buf = &buf[16..];
        if buf.len() != c_len {
            return None;
        }
        Some((handle, offset, raw_len, buf))
    }

    fn decode_read_deflate_req(mut buf: &[u8]) -> Option<(String, u64, u32)> {
        if buf.len() < 4 {
            return None;
        }
        let h_len = u32::from_be_bytes(buf[..4].try_into().ok()?) as usize;
        buf = &buf[4..];
        if buf.len() != h_len + 12 {
            return None;
        }
        let handle = std::str::from_utf8(&buf[..h_len]).ok()?.to_string();
        buf = &buf[h_len..];
        let offset = u64::from_be_bytes(buf[..8].try_into().ok()?);
        let len = u32::from_be_bytes(buf[8..12].try_into().ok()?);
        Some((handle, offset, len))
    }

    fn decode_one_sftp_string(buf: &[u8]) -> Option<String> {
        if buf.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if buf.len() != 4 + len {
            return None;
        }
        std::str::from_utf8(&buf[4..]).ok().map(str::to_string)
    }

    impl russh_sftp::server::Handler for TestSftpFs {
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
            if self.opts.advertise_handle_ops {
                v.extensions
                    .insert(HASH_HANDLE_EXT.to_string(), "1".to_string());
                v.extensions
                    .insert(COMMIT_HANDLE_EXT.to_string(), "1".to_string());
            }
            if self.opts.advertise_statvfs {
                v.extensions
                    .insert(STATVFS_EXT.to_string(), "2".to_string());
            }
            if self.opts.advertise_deflate {
                v.extensions
                    .insert(WRITE_DEFLATE_EXT.to_string(), "1".to_string());
                v.extensions
                    .insert(READ_DEFLATE_EXT.to_string(), "1".to_string());
            }
            if self.opts.limits_override.is_some() {
                v.extensions
                    .insert("limits@openssh.com".to_string(), "1".to_string());
            }
            Ok(v)
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: OpenFlags,
            attrs: FileAttributes,
        ) -> std::result::Result<Handle, Self::Error> {
            let full = self.resolve(&filename);
            let opts: std::fs::OpenOptions = pflags.into();
            let file = tokio::fs::OpenOptions::from(opts)
                .open(&full)
                .await
                .map_err(Self::map_err)?;
            if let Some(perms) = attrs.permissions {
                self.modes
                    .lock()
                    .unwrap()
                    .entry(full.clone())
                    .or_insert(perms & 0o7777);
            }
            self.next += 1;
            let handle = self.next.to_string();
            self.handles.insert(handle.clone(), (file, full));
            Ok(Handle { id, handle })
        }

        async fn close(
            &mut self,
            id: u32,
            handle: String,
        ) -> std::result::Result<Status, Self::Error> {
            if self.dir_handles.remove(&handle).is_some() {
                return Ok(Self::ok_status(id));
            }
            let Some((mut f, _)) = self.handles.remove(&handle) else {
                return Err(StatusCode::Failure);
            };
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
            if let Some((max_r, _)) = self.opts.limits_override
                && u64::from(len) > max_r
            {
                return Err(StatusCode::BadMessage);
            }
            let (f, _) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
            f.seek(SeekFrom::Start(offset))
                .await
                .map_err(Self::map_err)?;
            let cap = (len as usize)
                .min(256 * 1024)
                .min(self.opts.read_cap_per_call.unwrap_or(usize::MAX));
            let mut data = vec![0u8; cap.max(1)];
            let n = f.read(&mut data[..cap]).await.map_err(Self::map_err)?;
            if n == 0 {
                return Err(StatusCode::Eof);
            }
            data.truncate(n);
            Ok(Data { id, data })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            data: Vec<u8>,
        ) -> std::result::Result<Status, Self::Error> {
            if self.opts.fail_writes_with_failure {
                return Err(StatusCode::Failure);
            }
            if let Some(after) = self.opts.fail_writes_after
                && self.write_calls.fetch_add(1, Ordering::SeqCst) >= after
            {
                return Err(StatusCode::Failure);
            }
            if let Some((_, max_w)) = self.opts.limits_override
                && data.len() as u64 > max_w
            {
                return Err(StatusCode::BadMessage);
            }
            let (f, _) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
            f.seek(SeekFrom::Start(offset))
                .await
                .map_err(Self::map_err)?;
            f.write_all(&data).await.map_err(Self::map_err)?;
            Ok(Self::ok_status(id))
        }

        async fn stat(&mut self, id: u32, path: String) -> std::result::Result<Attrs, Self::Error> {
            let full = self.resolve(&path);
            let meta = tokio::fs::metadata(&full).await.map_err(Self::map_err)?;
            Ok(Attrs {
                id,
                attrs: self.attrs_for(&full, &meta),
            })
        }

        async fn lstat(
            &mut self,
            id: u32,
            path: String,
        ) -> std::result::Result<Attrs, Self::Error> {
            let full = self.resolve(&path);
            let meta = tokio::fs::symlink_metadata(&full)
                .await
                .map_err(Self::map_err)?;
            Ok(Attrs {
                id,
                attrs: self.attrs_for(&full, &meta),
            })
        }

        async fn fstat(
            &mut self,
            id: u32,
            handle: String,
        ) -> std::result::Result<Attrs, Self::Error> {
            let (f, full) = self.handles.get(&handle).ok_or(StatusCode::Failure)?;
            let meta = f.metadata().await.map_err(Self::map_err)?;
            Ok(Attrs {
                id,
                attrs: self.attrs_for(full, &meta),
            })
        }

        async fn setstat(
            &mut self,
            id: u32,
            path: String,
            attrs: FileAttributes,
        ) -> std::result::Result<Status, Self::Error> {
            let full = self.resolve(&path);
            if let Some(perms) = attrs.permissions {
                self.modes
                    .lock()
                    .unwrap()
                    .insert(full.clone(), perms & 0o7777);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&full, std::fs::Permissions::from_mode(perms & 0o777))
                        .map_err(Self::map_err)?;
                }
            }
            if attrs.atime.is_some() || attrs.mtime.is_some() {
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&full)
                    .or_else(|_| std::fs::File::open(&full))
                    .map_err(Self::map_err)?;
                Self::apply_attrs_times(&f, &attrs)?;
            }
            Ok(Self::ok_status(id))
        }

        async fn fsetstat(
            &mut self,
            id: u32,
            handle: String,
            attrs: FileAttributes,
        ) -> std::result::Result<Status, Self::Error> {
            let (f, full) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
            if let Some(size) = attrs.size {
                f.set_len(size).await.map_err(Self::map_err)?;
            }
            if let Some(perms) = attrs.permissions {
                self.modes
                    .lock()
                    .unwrap()
                    .insert(full.clone(), perms & 0o7777);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    f.set_permissions(std::fs::Permissions::from_mode(perms & 0o777))
                        .await
                        .map_err(Self::map_err)?;
                }
            }
            if attrs.atime.is_some() || attrs.mtime.is_some() {
                let cloned = f.try_clone().await.map_err(Self::map_err)?;
                let std_f = cloned.into_std().await;
                Self::apply_attrs_times(&std_f, &attrs)?;
            }
            Ok(Self::ok_status(id))
        }

        async fn opendir(
            &mut self,
            id: u32,
            path: String,
        ) -> std::result::Result<Handle, Self::Error> {
            let full = self.resolve(&path);
            let rd = std::fs::read_dir(&full).map_err(Self::map_err)?;
            let mut entries = Vec::new();
            if let Ok(dmeta) = std::fs::symlink_metadata(&full) {
                entries.push(File::new(".", self.attrs_for(&full, &dmeta)));
                entries.push(File::new("..", self.attrs_for(&full, &dmeta)));
            }
            for item in rd.flatten() {
                if let Ok(meta) = std::fs::symlink_metadata(item.path()) {
                    let name = item.file_name().to_string_lossy().into_owned();
                    entries.push(File::new(name, self.attrs_for(&item.path(), &meta)));
                }
            }
            self.next += 1;
            let handle = format!("d{}", self.next);
            self.dir_handles.insert(handle.clone(), Some(entries));
            Ok(Handle { id, handle })
        }

        async fn readdir(
            &mut self,
            id: u32,
            handle: String,
        ) -> std::result::Result<Name, Self::Error> {
            let Some(slot) = self.dir_handles.get_mut(&handle) else {
                return Err(StatusCode::Failure);
            };
            match slot.take() {
                Some(files) if !files.is_empty() => Ok(Name { id, files }),
                _ => Err(StatusCode::Eof),
            }
        }

        async fn readlink(
            &mut self,
            id: u32,
            path: String,
        ) -> std::result::Result<Name, Self::Error> {
            let full = self.resolve(&path);
            let target = tokio::fs::read_link(&full).await.map_err(Self::map_err)?;
            Ok(Name {
                id,
                files: vec![File::dummy(target.to_string_lossy().into_owned())],
            })
        }

        async fn symlink(
            &mut self,
            id: u32,
            linkpath: String,
            targetpath: String,
        ) -> std::result::Result<Status, Self::Error> {
            if self.opts.fail_symlink_op_unsupported {
                return Err(StatusCode::OpUnsupported);
            }
            #[cfg(unix)]
            {
                // OpenSSH / MeshHarbor wire order passes `(target, linkpath)`.
                let link_full = self.resolve(&targetpath);
                tokio::fs::symlink(&linkpath, &link_full)
                    .await
                    .map_err(Self::map_err)?;
                Ok(Self::ok_status(id))
            }
            #[cfg(not(unix))]
            {
                let _ = (id, linkpath, targetpath);
                Err(StatusCode::OpUnsupported)
            }
        }

        async fn remove(
            &mut self,
            id: u32,
            filename: String,
        ) -> std::result::Result<Status, Self::Error> {
            self.remove_calls.fetch_add(1, Ordering::SeqCst);
            let full = self.resolve(&filename);
            tokio::fs::remove_file(&full)
                .await
                .map_err(Self::map_err)?;
            self.modes.lock().unwrap().remove(&full);
            Ok(Self::ok_status(id))
        }

        async fn mkdir(
            &mut self,
            id: u32,
            path: String,
            attrs: FileAttributes,
        ) -> std::result::Result<Status, Self::Error> {
            let full = self.resolve(&path);
            let mode = attrs.permissions.map_or(0o755, |m| m & 0o7777);
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = std::fs::DirBuilder::new();
                b.mode(mode);
                b
            };
            #[cfg(not(unix))]
            let builder = std::fs::DirBuilder::new();
            builder.create(&full).map_err(Self::map_err)?;
            self.modes.lock().unwrap().insert(full, mode);
            Ok(Self::ok_status(id))
        }

        async fn rmdir(
            &mut self,
            id: u32,
            path: String,
        ) -> std::result::Result<Status, Self::Error> {
            tokio::fs::remove_dir(self.resolve(&path))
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
            if tokio::fs::symlink_metadata(&to).await.is_ok() {
                return Err(StatusCode::Failure);
            }
            tokio::fs::rename(from, to).await.map_err(Self::map_err)?;
            Ok(Self::ok_status(id))
        }

        async fn extended(
            &mut self,
            id: u32,
            request: String,
            data: Vec<u8>,
        ) -> std::result::Result<Packet, Self::Error> {
            if request == "limits@openssh.com"
                && let Some((max_r, max_w)) = self.opts.limits_override
            {
                let mut reply = Vec::with_capacity(32);
                reply.extend_from_slice(&262_144u64.to_be_bytes());
                reply.extend_from_slice(&max_r.to_be_bytes());
                reply.extend_from_slice(&max_w.to_be_bytes());
                reply.extend_from_slice(&1024u64.to_be_bytes());
                return Ok(Packet::ExtendedReply(
                    russh_sftp::protocol::ExtendedReply { id, data: reply },
                ));
            }
            if request == STATVFS_EXT && self.opts.advertise_statvfs {
                let path = decode_one_sftp_string(&data).ok_or(StatusCode::BadMessage)?;
                let _ = self.resolve(&path);
                let (frag, blocks, bavail) =
                    self.opts.statvfs_override.unwrap_or((4096, 1_000_000, 900_000));
                let mut reply = Vec::with_capacity(88);
                for v in [
                    frag, frag, blocks, bavail, bavail, 1_000_000, 900_000, 900_000, 1, 0, 255,
                ] {
                    reply.extend_from_slice(&v.to_be_bytes());
                }
                return Ok(Packet::ExtendedReply(
                    russh_sftp::protocol::ExtendedReply { id, data: reply },
                ));
            }
            if request == WRITE_DEFLATE_EXT && self.opts.advertise_deflate {
                if self.opts.fail_writes_with_failure {
                    return Err(StatusCode::Failure);
                }
                if let Some(after) = self.opts.fail_writes_after
                    && self.write_calls.fetch_add(1, Ordering::SeqCst) >= after
                {
                    return Err(StatusCode::Failure);
                }
                let (handle, off, raw_len, compressed) =
                    decode_write_deflate_req(&data).ok_or(StatusCode::BadMessage)?;
                let mut decoder = flate2::read::DeflateDecoder::new(compressed);
                let mut raw = Vec::new();
                std::io::Read::read_to_end(&mut decoder, &mut raw)
                    .map_err(|_| StatusCode::BadMessage)?;
                if raw.len() != raw_len as usize {
                    return Err(StatusCode::BadMessage);
                }
                let (f, _) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
                f.seek(SeekFrom::Start(off)).await.map_err(Self::map_err)?;
                f.write_all(&raw).await.map_err(Self::map_err)?;
                self.deflate_calls.fetch_add(1, Ordering::SeqCst);
                return Ok(Packet::Status(Self::ok_status(id)));
            }
            if request == READ_DEFLATE_EXT && self.opts.advertise_deflate {
                let (handle, off, want_u32) =
                    decode_read_deflate_req(&data).ok_or(StatusCode::BadMessage)?;
                let len = (want_u32 as usize)
                    .min(256 * 1024)
                    .min(self.opts.read_cap_per_call.unwrap_or(usize::MAX));
                let (f, _) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
                f.seek(SeekFrom::Start(off)).await.map_err(Self::map_err)?;
                let mut raw = vec![0u8; len];
                let n = f.read(&mut raw).await.map_err(Self::map_err)?;
                if n == 0 {
                    return Err(StatusCode::Eof);
                }
                raw.truncate(n);
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
                std::io::Write::write_all(&mut enc, &raw).map_err(|_| StatusCode::Failure)?;
                let comp = enc.finish().map_err(|_| StatusCode::Failure)?;
                self.deflate_calls.fetch_add(1, Ordering::SeqCst);
                let mut reply = Vec::with_capacity(5 + comp.len().min(n));
                reply.extend_from_slice(&(n as u32).to_be_bytes());
                if comp.len() < n {
                    reply.push(1);
                    reply.extend_from_slice(&comp);
                } else {
                    reply.push(0);
                    reply.extend_from_slice(&raw);
                }
                return Ok(Packet::ExtendedReply(
                    russh_sftp::protocol::ExtendedReply { id, data: reply },
                ));
            }
            if request == POSIX_RENAME_EXT && self.opts.advertise_posix_rename {
                let (old, new) = decode_two_sftp_strings(&data).ok_or(StatusCode::BadMessage)?;
                let from = self.resolve(&old);
                let to = self.resolve(&new);
                if tokio::fs::symlink_metadata(&to)
                    .await
                    .is_ok_and(|m| m.is_dir())
                {
                    return Err(StatusCode::Failure);
                }
                self.posix_rename_calls.fetch_add(1, Ordering::SeqCst);
                tokio::fs::rename(from, to).await.map_err(Self::map_err)?;
                return Ok(Packet::Status(Self::ok_status(id)));
            }
            if request == HASH_FILE_EXT && self.opts.advertise_hash_file {
                let (path, off, len) = decode_hash_file_req(&data).ok_or(StatusCode::BadMessage)?;
                let full = self.resolve(&path);
                let bytes = tokio::fs::read(&full).await.map_err(Self::map_err)?;
                let end = off.checked_add(len).ok_or(StatusCode::Failure)? as usize;
                if end > bytes.len() {
                    return Err(StatusCode::Failure);
                }
                self.hash_file_calls.fetch_add(1, Ordering::SeqCst);
                let digest = Sha256::digest(&bytes[off as usize..end]).to_vec();
                return Ok(Packet::ExtendedReply(
                    russh_sftp::protocol::ExtendedReply { id, data: digest },
                ));
            }
            if request == HASH_HANDLE_EXT && self.opts.advertise_handle_ops {
                let (handle, off, len) =
                    decode_hash_file_req(&data).ok_or(StatusCode::BadMessage)?;
                let (f, _) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
                f.flush().await.map_err(Self::map_err)?;
                f.seek(SeekFrom::Start(off)).await.map_err(Self::map_err)?;
                let mut buf = vec![0u8; len as usize];
                f.read_exact(&mut buf).await.map_err(Self::map_err)?;
                self.hash_file_calls.fetch_add(1, Ordering::SeqCst);
                let digest = Sha256::digest(&buf).to_vec();
                return Ok(Packet::ExtendedReply(
                    russh_sftp::protocol::ExtendedReply { id, data: digest },
                ));
            }
            if request == COMMIT_HANDLE_EXT && self.opts.advertise_handle_ops {
                let (handle, dest) = decode_two_sftp_strings(&data).ok_or(StatusCode::BadMessage)?;
                let (mut f, src_full) = self.handles.remove(&handle).ok_or(StatusCode::Failure)?;
                f.flush().await.map_err(Self::map_err)?;
                let dst_full = self.resolve(&dest);
                if tokio::fs::symlink_metadata(&dst_full)
                    .await
                    .is_ok_and(|m| m.is_dir())
                {
                    return Err(StatusCode::Failure);
                }
                self.commit_handle_calls.fetch_add(1, Ordering::SeqCst);
                tokio::fs::rename(&src_full, &dst_full)
                    .await
                    .map_err(Self::map_err)?;
                drop(f);
                return Ok(Packet::Status(Self::ok_status(id)));
            }
            Err(StatusCode::OpUnsupported)
        }

        async fn realpath(
            &mut self,
            id: u32,
            path: String,
        ) -> std::result::Result<Name, Self::Error> {
            Ok(Name {
                id,
                files: vec![File::dummy(path)],
            })
        }
    }

    /// Fault-injecting connector: cuts the real bidirectional SFTP pipe after a
    /// configured byte budget per attempt to prove multi-drop resume integrity.
    pub(crate) struct FaultySftpConnector {
        pub(crate) remote_root: PathBuf,
        pub(crate) attempt_byte_caps: Vec<Option<usize>>,
        pub(crate) attempt_idx: Arc<AtomicUsize>,
        pub(crate) advertise_posix_rename: bool,
        pub(crate) advertise_hash_file: bool,
        pub(crate) advertise_handle_ops: bool,
        pub(crate) advertise_statvfs: bool,
        pub(crate) advertise_deflate: bool,
        pub(crate) limits_override: Option<(u64, u64)>,
        pub(crate) statvfs_override: Option<(u64, u64, u64)>,
        pub(crate) read_cap_per_call: Option<usize>,
        pub(crate) posix_rename_calls: Arc<AtomicUsize>,
        pub(crate) hash_file_calls: Arc<AtomicUsize>,
        pub(crate) commit_handle_calls: Arc<AtomicUsize>,
        pub(crate) remove_calls: Arc<AtomicUsize>,
        pub(crate) deflate_calls: Arc<AtomicUsize>,
        pub(crate) write_calls: Arc<AtomicUsize>,
        pub(crate) fail_writes_with_failure: bool,
        pub(crate) fail_writes_after: Option<usize>,
        pub(crate) fail_symlink_op_unsupported: bool,
        pub(crate) modes: Arc<std::sync::Mutex<HashMap<PathBuf, u32>>>,
        pub(crate) on_attempt_start: Option<Box<dyn Fn(usize, &Path) + Send + Sync>>,
    }

    impl FaultySftpConnector {
        pub(crate) fn new(remote_root: PathBuf, attempt_byte_caps: Vec<Option<usize>>) -> Self {
            Self {
                remote_root,
                attempt_byte_caps,
                attempt_idx: Arc::new(AtomicUsize::new(0)),
                advertise_posix_rename: true,
                advertise_hash_file: true,
                advertise_handle_ops: false,
                advertise_statvfs: false,
                advertise_deflate: false,
                limits_override: None,
                statvfs_override: None,
                read_cap_per_call: None,
                posix_rename_calls: Arc::new(AtomicUsize::new(0)),
                hash_file_calls: Arc::new(AtomicUsize::new(0)),
                commit_handle_calls: Arc::new(AtomicUsize::new(0)),
                remove_calls: Arc::new(AtomicUsize::new(0)),
                deflate_calls: Arc::new(AtomicUsize::new(0)),
                write_calls: Arc::new(AtomicUsize::new(0)),
                fail_writes_with_failure: false,
                fail_writes_after: None,
                fail_symlink_op_unsupported: false,
                modes: Arc::new(std::sync::Mutex::new(HashMap::new())),
                on_attempt_start: None,
            }
        }
    }

    #[async_trait]
    impl SftpConnector for FaultySftpConnector {
        fn target_scope(&self) -> &str {
            self.remote_root.to_str().unwrap_or("default")
        }

        async fn connect(&mut self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
            let idx = self.attempt_idx.fetch_add(1, Ordering::SeqCst);
            if let Some(ref hook) = self.on_attempt_start {
                hook(idx, &self.remote_root);
            }
            let cap = self.attempt_byte_caps.get(idx).copied().flatten();
            let (client_stream, proxy_a) = tokio::io::duplex(256 * 1024);
            let (proxy_b, server_stream) = tokio::io::duplex(256 * 1024);

            let root = self.remote_root.clone();
            let opts = TestSftpOptions {
                advertise_posix_rename: self.advertise_posix_rename,
                advertise_hash_file: self.advertise_hash_file,
                advertise_handle_ops: self.advertise_handle_ops,
                advertise_statvfs: self.advertise_statvfs,
                advertise_deflate: self.advertise_deflate,
                limits_override: self.limits_override,
                statvfs_override: self.statvfs_override,
                read_cap_per_call: self.read_cap_per_call,
                fail_writes_with_failure: self.fail_writes_with_failure,
                fail_writes_after: self.fail_writes_after,
                fail_symlink_op_unsupported: self.fail_symlink_op_unsupported,
            };
            let calls = self.posix_rename_calls.clone();
            let hash_calls = self.hash_file_calls.clone();
            let commit_calls = self.commit_handle_calls.clone();
            let remove_calls = self.remove_calls.clone();
            let deflate_calls = self.deflate_calls.clone();
            let write_calls = self.write_calls.clone();
            let modes = self.modes.clone();
            tokio::spawn(async move {
                russh_sftp::server::run(
                    server_stream,
                    TestSftpFs::new(
                        root,
                        opts,
                        calls,
                        hash_calls,
                        commit_calls,
                        remove_calls,
                        deflate_calls,
                        write_calls,
                        modes,
                    ),
                )
                .await;
            });

            // Bidirectional proxy that forcibly drops both halves once `cap`
            // payload bytes cross in either direction.
            tokio::spawn(async move {
                let (mut a_rd, mut a_wr) = tokio::io::split(proxy_a);
                let (mut b_rd, mut b_wr) = tokio::io::split(proxy_b);
                let forwarded = Arc::new(AtomicUsize::new(0));
                let f1 = forwarded.clone();
                let t1 = tokio::spawn(async move {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        let Ok(n) = a_rd.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        if let Some(limit) = cap {
                            let prev = f1.fetch_add(n, Ordering::SeqCst);
                            if prev >= limit {
                                break;
                            }
                            let allow = (limit - prev).min(n);
                            if b_wr.write_all(&buf[..allow]).await.is_err() {
                                break;
                            }
                            if allow < n {
                                break;
                            }
                        } else if b_wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = b_wr.shutdown().await;
                });
                let f2 = forwarded.clone();
                let t2 = tokio::spawn(async move {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        let Ok(n) = b_rd.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        if let Some(limit) = cap {
                            let prev = f2.fetch_add(n, Ordering::SeqCst);
                            if prev >= limit {
                                break;
                            }
                            let allow = (limit - prev).min(n);
                            if a_wr.write_all(&buf[..allow]).await.is_err() {
                                break;
                            }
                            if allow < n {
                                break;
                            }
                        } else if a_wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = a_wr.shutdown().await;
                });
                tokio::select! {
                    _ = t1 => {}
                    _ = t2 => {}
                }
            });

            let sftp = SftpClient::init(client_stream, Some(5))
                .await
                .map_err(|e| ConnectFailure::Transient(anyhow!("test sftp init: {e}")))?;
            Ok(ConnectedSftp::new(sftp, None))
        }
    }

    fn make_pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut x: u32 = (seed as u32).wrapping_mul(0x9E37_79B9) ^ 0xA5A5_5A5A;
        for b in &mut out {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8;
        }
        out
    }

    #[tokio::test]
    async fn upload_resumes_across_two_mid_stream_sftp_drops_with_exact_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let local_src = tmp.path().join("payload.bin");
        let payload = make_pattern_bytes(900 * 1024, 7);
        tokio::fs::write(&local_src, &payload).await.unwrap();
        let expected_sha = hex::encode(Sha256::digest(&payload));

        let mut connector =
            FaultySftpConnector::new(remote_root.clone(), vec![Some(260 * 1024), Some(420 * 1024), None]);
        let hash_calls = connector.hash_file_calls.clone();

        let outcome =
            upload_with_connector(&mut connector, &local_src, "/payload.bin", 5, true, &[10, 10])
                .await
                .expect("upload should recover and complete");

        assert_eq!(outcome.bytes, payload.len() as u64);
        assert_eq!(outcome.sha256_hex, expected_sha);
        assert_eq!(outcome.reconnects, 2);
        assert!(
            hash_calls.load(Ordering::SeqCst) >= 2,
            "should use hash-file@meshharbor.net for resume + whole-file verification"
        );

        let landed = tokio::fs::read(remote_root.join("payload.bin")).await.unwrap();
        assert_eq!(landed, payload);

        let leftover: Vec<_> = std::fs::read_dir(&remote_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".part") || n.ends_with(".lock")
            })
            .collect();
        assert!(leftover.is_empty(), "leftover staging/lock files: {leftover:?}");
    }

    #[tokio::test]
    async fn download_resumes_across_two_mid_stream_sftp_drops_with_exact_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(950 * 1024, 42);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        tokio::fs::write(remote_root.join("archive.bin"), &payload)
            .await
            .unwrap();

        let local_dst = tmp.path().join("downloaded.bin");
        let mut connector =
            FaultySftpConnector::new(remote_root.clone(), vec![Some(300 * 1024), Some(450 * 1024), None]);

        let outcome =
            download_with_connector(&mut connector, "/archive.bin", &local_dst, 5, true, &[10, 10])
                .await
                .expect("download should recover and complete");

        assert_eq!(outcome.bytes, payload.len() as u64);
        assert_eq!(outcome.sha256_hex, expected_sha);
        assert_eq!(outcome.reconnects, 2);

        let landed = tokio::fs::read(&local_dst).await.unwrap();
        assert_eq!(landed, payload);

        let leftover: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".part") || n.ends_with(".meta") || n.ends_with(".lock")
            })
            .collect();
        assert!(leftover.is_empty(), "leftover staging files: {leftover:?}");
    }

    #[tokio::test]
    async fn download_detects_corrupt_interior_partial_and_restarts_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(320 * 1024, 99);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let remote_path = remote_root.join("clean.bin");
        tokio::fs::write(&remote_path, &payload).await.unwrap();
        let rmeta = std::fs::metadata(&remote_path).unwrap();
        let rm_attrs = FileAttributes::from(&rmeta);

        // Pre-populate a partial whose HEAD and TAIL match `payload`, but whose
        // INTERIOR (byte 40_000) was corrupted after meta was recorded.
        let local_dst = tmp.path().join("clean.bin");
        let tag = part_tag("dn", "default", "/clean.bin", &local_dst.to_string_lossy());
        let part = local_part_path(&local_dst, &tag);
        ensure_local_private_stage_dir(part.parent().unwrap()).unwrap();
        let meta_file = local_meta_path(&part);
        let prefix_len = 160 * 1024usize;
        let clean_prefix_sha = hex::encode(Sha256::digest(&payload[..prefix_len]));
        let mut corrupt_prefix = payload[..prefix_len].to_vec();
        corrupt_prefix[40_000] ^= 0xFF;
        {
            use std::io::Write;
            let mut pf = open_local_private_no_follow(&part, true, true, true).unwrap();
            pf.write_all(&corrupt_prefix).unwrap();
        }
        let meta = DownloadMeta {
            remote_size: payload.len() as u64,
            remote_mtime: rm_attrs.mtime,
            prefix_bytes: prefix_len as u64,
            prefix_sha256: clean_prefix_sha,
        };
        {
            use std::io::Write;
            let mut mf = open_local_private_no_follow(&meta_file, true, true, true).unwrap();
            mf.write_all(&serde_json::to_vec(&meta).unwrap()).unwrap();
        }

        let mut connector = FaultySftpConnector::new(remote_root, vec![None]);
        let outcome =
            download_with_connector(&mut connector, "/clean.bin", &local_dst, 2, true, &[10])
                .await
                .expect("download should discard interior-corrupted partial and finish cleanly");

        assert_eq!(outcome.resumed_from, 0, "interior-corrupted partial must NOT be resumed");
        assert_eq!(outcome.sha256_hex, expected_sha);
        assert_eq!(tokio::fs::read(&local_dst).await.unwrap(), payload);
    }

    #[tokio::test]
    async fn download_detects_same_size_same_mtime_interior_remote_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let original = make_pattern_bytes(320 * 1024, 17);
        let mut mutated = original.clone();
        // Flip an interior byte outside head (4 KiB) and tail (64 KiB) with identical size!
        mutated[40_000] ^= 0x5A;
        let mutated_sha = hex::encode(Sha256::digest(&mutated));
        let remote_path = remote_root.join("mut.bin");
        tokio::fs::write(&remote_path, &mutated).await.unwrap();
        let rmeta = std::fs::metadata(&remote_path).unwrap();
        let rm_attrs = FileAttributes::from(&rmeta);

        // Local partial matches ORIGINAL prefix (head & tail identical to mutated!)
        // and carries the SAME remote_size and remote_mtime.
        let local_dst = tmp.path().join("mut.bin");
        let tag = part_tag("dn", "default", "/mut.bin", &local_dst.to_string_lossy());
        let part = local_part_path(&local_dst, &tag);
        ensure_local_private_stage_dir(part.parent().unwrap()).unwrap();
        let meta_file = local_meta_path(&part);
        let prefix_len = 160 * 1024usize;
        {
            use std::io::Write;
            let mut pf = open_local_private_no_follow(&part, true, true, true).unwrap();
            pf.write_all(&original[..prefix_len]).unwrap();
        }
        let meta = DownloadMeta {
            remote_size: mutated.len() as u64,
            remote_mtime: rm_attrs.mtime,
            prefix_bytes: prefix_len as u64,
            prefix_sha256: hex::encode(Sha256::digest(&original[..prefix_len])),
        };
        {
            use std::io::Write;
            let mut mf = open_local_private_no_follow(&meta_file, true, true, true).unwrap();
            mf.write_all(&serde_json::to_vec(&meta).unwrap()).unwrap();
        }

        let mut connector = FaultySftpConnector::new(remote_root, vec![None]);
        let outcome =
            download_with_connector(&mut connector, "/mut.bin", &local_dst, 2, true, &[10])
                .await
                .expect("download must reject stale prefix via remote SHA-256 and download clean file");

        assert_eq!(outcome.resumed_from, 0);
        assert_eq!(outcome.sha256_hex, mutated_sha);
        assert_eq!(tokio::fs::read(&local_dst).await.unwrap(), mutated);
    }

    #[tokio::test]
    async fn upload_detects_corrupt_interior_remote_partial_on_reconnect_and_restarts_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(300 * 1024, 55);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("up.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // Cut attempt 0 mid-upload, then corrupt an interior byte of the remote `.part`
        // right before attempt 1 connects!
        let mut connector =
            FaultySftpConnector::new(remote_root.clone(), vec![Some(160 * 1024), None]);
        connector.on_attempt_start = Some(Box::new(|attempt, root| {
            if attempt == 1 {
                for entry in std::fs::read_dir(root).unwrap().flatten() {
                    let p = entry.path();
                    let candidate = if p.is_dir()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.ends_with(".stage"))
                    {
                        p.join("data.part")
                    } else if p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".part"))
                    {
                        p
                    } else {
                        continue;
                    };
                    if candidate.is_file() {
                        let mut data = std::fs::read(&candidate).unwrap();
                        if data.len() > 32_000 {
                            data[32_000] ^= 0xAA;
                            std::fs::write(&candidate, data).unwrap();
                        }
                    }
                }
            }
        }));

        let outcome = upload_with_connector(&mut connector, &local_src, "/up.bin", 3, true, &[10])
            .await
            .expect("upload should detect interior corruption and re-upload cleanly");

        assert_eq!(outcome.sha256_hex, expected_sha);
        assert_eq!(tokio::fs::read(remote_root.join("up.bin")).await.unwrap(), payload);
    }

    #[tokio::test]
    async fn upload_to_root_slash_and_fail_closed_without_atomic_posix_rename() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        // Pre-existing destination at /rootfile.bin
        tokio::fs::write(remote_root.join("rootfile.bin"), b"old-content")
            .await
            .unwrap();

        let local_src = tmp.path().join("rootfile.bin");
        let payload = make_pattern_bytes(64 * 1024, 13);
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // Case 1: server supports posix-rename@openssh.com -> atomic overwrite succeeds
        let mut connector = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        let posix_calls = connector.posix_rename_calls.clone();
        let outcome = upload_with_connector(&mut connector, &local_src, "/", 2, true, &[10])
            .await
            .expect("upload to `/` should preserve leading slash and overwrite atomically");
        assert_eq!(outcome.bytes, payload.len() as u64);
        assert_eq!(posix_calls.load(Ordering::SeqCst), 1, "must use posix-rename@openssh.com");
        assert_eq!(
            tokio::fs::read(remote_root.join("rootfile.bin")).await.unwrap(),
            payload
        );

        // Case 2: legacy server WITHOUT posix-rename MUST fail closed leaving original intact!
        let payload2 = make_pattern_bytes(64 * 1024, 29);
        tokio::fs::write(&local_src, &payload2).await.unwrap();
        let mut legacy_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        legacy_conn.advertise_posix_rename = false;
        let err = upload_with_connector(&mut legacy_conn, &local_src, "/rootfile.bin", 2, true, &[10])
            .await
            .expect_err("legacy server without posix-rename must fail closed on overwrite");
        assert!(
            err.to_string().contains("original destination left intact"),
            "unexpected error: {err}"
        );
        assert_eq!(
            tokio::fs::read(remote_root.join("rootfile.bin")).await.unwrap(),
            payload,
            "original destination bytes must remain untouched"
        );
    }

    #[tokio::test]
    async fn sftp_client_honors_sub_4096_advertised_limits_and_does_not_retry_permanent_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(10 * 1024, 61);
        let local_src = tmp.path().join("small.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // Server enforces strict 512-byte write and 1024-byte read limits.
        let mut connector = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        connector.limits_override = Some((1024, 512));
        connector.advertise_hash_file = false; // also exercises streaming fallback under 1024-byte read limit!
        let outcome = upload_with_connector(&mut connector, &local_src, "/small.bin", 1, true, &[10])
            .await
            .expect("upload must respect <4096 advertised SFTP limits");
        assert_eq!(outcome.bytes, payload.len() as u64);
        assert_eq!(tokio::fs::read(remote_root.join("small.bin")).await.unwrap(), payload);

        // Permanent StatusCode::Failure (e.g. ENOSPC/EROFS) must NOT retry!
        let mut fail_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None, None]);
        fail_conn.fail_writes_with_failure = true;
        let attempts = fail_conn.attempt_idx.clone();
        let err = upload_with_connector(&mut fail_conn, &local_src, "/fail.bin", 3, true, &[1])
            .await
            .expect_err("permanent SFTP Failure must fail immediately");
        assert!(err.to_string().contains("SFTP write"), "unexpected err: {err}");
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "permanent StatusCode::Failure must never trigger reconnect retries"
        );
    }

    #[cfg(unix)]
    #[test]
    fn local_staging_rejects_hardlink_without_truncating_and_tightens_perms_to_0600() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim.txt");
        let link = tmp.path().join("hardlinked.part");
        std::fs::write(&victim, b"precious-data").unwrap();
        std::fs::hard_link(&victim, &link).unwrap();

        let err = open_local_private_no_follow(&link, false, true, true).unwrap_err();
        assert!(err.to_string().contains("multiply-linked"), "got: {err}");
        // Victim data MUST still be untouched (no pre-validation truncate)!
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious-data");

        // Existing 0644 partial must be tightened to 0600 on open for write.
        let loose = tmp.path().join("loose.part");
        std::fs::write(&loose, b"partial").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        let f = open_local_private_no_follow(&loose, false, true, true).unwrap();
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn download_rejects_dangerous_remote_basename_into_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();
        let mut connector = FaultySftpConnector::new(remote_root, vec![None]);

        let err = download_with_connector(&mut connector, "/..", tmp.path(), 0, true, &[10])
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("unsafe remote file name"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r3_upload_rejects_backslash_leaf_and_does_not_copy_symlink_0777_mode() {
        use std::os::unix::fs::PermissionsExt;
        assert!(validate_remote_upload_leaf("dir\\escape.txt").is_err());
        assert!(validate_remote_upload_leaf("..").is_err());
        assert!(validate_remote_upload_leaf("ok-file.bin").is_ok());

        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();
        let target_real = remote_root.join("real.txt");
        tokio::fs::write(&target_real, b"old").await.unwrap();
        let dst_link = remote_root.join("dest.bin");
        std::os::unix::fs::symlink(&target_real, &dst_link).unwrap();

        let local_src = tmp.path().join("secret.bin");
        let payload = b"confidential-payload";
        tokio::fs::write(&local_src, payload).await.unwrap();
        std::fs::set_permissions(&local_src, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mut connector = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        upload_with_connector(&mut connector, &local_src, "/dest.bin", 1, true, &[10])
            .await
            .expect("upload replacing symlink must succeed");
        let landed_meta = std::fs::symlink_metadata(&dst_link).unwrap();
        assert!(!landed_meta.file_type().is_symlink());
        assert_eq!(
            landed_meta.permissions().mode() & 0o777,
            0o600,
            "must preserve local 0600 mode instead of copying symlink 0777 mode"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r6_corrupt_resume_uses_handle_truncation_and_nonsticky_parent_requires_handle_commit() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();
        // World-writable NON-STICKY parent directory (0o777 without sticky bit 0o1000).
        let shared = remote_root.join("shared");
        tokio::fs::create_dir_all(&shared).await.unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();

        let local_src = tmp.path().join("payload.bin");
        let payload = make_pattern_bytes(220 * 1024, 83);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // 0. Foreign-owned sticky dir MUST be rejected as non-swap-safe, while
        //    root-owned sticky dir (`/tmp` 01777) and owner-private dir pass!
        let mut foreign_sticky = FileAttributes::empty();
        foreign_sticky.permissions = Some(0o041777);
        foreign_sticky.uid = Some(1001);
        assert!(
            !is_remote_parent_swap_safe(&foreign_sticky, Some(1000)),
            "foreign-owned sticky directory allows owner to rename entries and must NOT be swap-safe"
        );
        let mut root_sticky = FileAttributes::empty();
        root_sticky.permissions = Some(0o041777);
        root_sticky.uid = Some(0);
        assert!(is_remote_parent_swap_safe(&root_sticky, Some(1000)));

        // 1. Without `commit-handle@meshharbor.net`, uploading into a non-sticky
        //    0777 parent MUST fail closed rather than risking stage-dir swap.
        let mut legacy = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        let err = upload_with_connector(&mut legacy, &local_src, "/shared/out.bin", 0, true, &[1])
            .await
            .expect_err("non-sticky 0777 parent without commit-handle must fail closed");
        assert!(
            err.to_string().contains("non-sticky shared writable"),
            "unexpected error: {err}"
        );
        assert_eq!(
            legacy.remove_calls.load(Ordering::SeqCst),
            0,
            "must never call pathname remove inside non-sticky shared parent"
        );

        // 2. With `commit-handle@meshharbor.net` + `hash-handle@meshharbor.net`:
        //    - In a replaceable non-sticky 0777 parent, reconnect rotates to a
        //      fresh exclusive run_id (never reopens/truncates a possibly swapped
        //      same-UID file!) and commits via handle-bound commit-handle.
        let mut modern_shared =
            FaultySftpConnector::new(remote_root.clone(), vec![Some(140 * 1024), None]);
        modern_shared.advertise_handle_ops = true;
        let commit_calls = modern_shared.commit_handle_calls.clone();
        let remove_calls = modern_shared.remove_calls.clone();
        let outcome =
            upload_with_connector(&mut modern_shared, &local_src, "/shared/out.bin", 2, true, &[10])
                .await
                .expect("handle-bound upload in shared dir must rotate cleanly and commit");
        assert_eq!(outcome.sha256_hex, expected_sha);
        assert_eq!(commit_calls.load(Ordering::SeqCst), 1);
        assert_eq!(remove_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tokio::fs::read(shared.join("out.bin")).await.unwrap(), payload);

        // 3. In a swap-safe private parent (`remote_root`), corrupt resume
        //    truncates in place via handle-bound `fsetstat(size=0)` with ZERO
        //    pathname `remove` calls!
        let mut modern_priv =
            FaultySftpConnector::new(remote_root.clone(), vec![Some(140 * 1024), None]);
        modern_priv.advertise_handle_ops = true;
        let priv_remove_calls = modern_priv.remove_calls.clone();
        modern_priv.on_attempt_start = Some(Box::new(|attempt, root| {
            if attempt == 1 {
                for entry in std::fs::read_dir(root).unwrap().flatten() {
                    let p = entry.path().join("data.part");
                    if p.is_file() {
                        let mut data = std::fs::read(&p).unwrap();
                        if data.len() > 16_384 {
                            data[16_384] ^= 0xFF;
                            std::fs::write(&p, data).unwrap();
                        }
                    }
                }
            }
        }));
        let outcome2 =
            upload_with_connector(&mut modern_priv, &local_src, "/priv-out.bin", 2, true, &[10])
                .await
                .expect("corrupt resume in swap-safe parent must truncate via handle and commit");
        assert_eq!(outcome2.sha256_hex, expected_sha);
        assert_eq!(
            priv_remove_calls.load(Ordering::SeqCst),
            0,
            "corrupt resume must truncate via fsetstat, never pathname remove"
        );
        assert_eq!(tokio::fs::read(remote_root.join("priv-out.bin")).await.unwrap(), payload);
    }

    #[tokio::test]
    async fn pipelined_short_reads_and_256k_limits_upload_and_download() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let src = tmp.path().join("big.bin");
        let payload = make_pattern_bytes(600 * 1024 + 137, 19);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        tokio::fs::write(&src, &payload).await.unwrap();

        let mut up_conn = FaultySftpConnector::new(
            remote_root.clone(),
            vec![Some(200 * 1024), None],
        );
        up_conn.limits_override = Some((256 * 1024, 256 * 1024));
        up_conn.read_cap_per_call = Some(13_107);
        let probe = up_conn.connect().await.unwrap();
        assert_eq!(probe.sftp.max_read_len, 256 * 1024);
        assert_eq!(probe.sftp.max_write_len, 256 * 1024);
        let _ = probe.sftp.close_session();
        up_conn.attempt_idx.store(0, Ordering::SeqCst);

        let up_out = upload_with_connector(&mut up_conn, &src, "/big.bin", 3, true, &[10])
            .await
            .expect("256 KiB pipelined upload must resume cleanly");
        assert_eq!(up_out.sha256_hex, expected_sha);

        let dst = tmp.path().join("downloaded.bin");
        let mut dn_conn = FaultySftpConnector::new(
            remote_root.clone(),
            vec![Some(190 * 1024), None],
        );
        dn_conn.limits_override = Some((256 * 1024, 256 * 1024));
        dn_conn.read_cap_per_call = Some(13_107);
        let dn_out = download_with_connector(&mut dn_conn, "/big.bin", &dst, 3, true, &[10])
            .await
            .expect("pipelined download with short reads must reassemble cleanly");
        assert_eq!(dn_out.sha256_hex, expected_sha);
        assert_eq!(tokio::fs::read(&dst).await.unwrap(), payload);
    }

    #[tokio::test]
    async fn adaptive_compression_deflate_bypass_and_op_unsupported_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        // 1. Compressible file uses write-deflate & read-deflate.
        let text_src = tmp.path().join("logs.txt");
        let text_payload = vec![b'A'; 128 * 1024];
        let text_sha = hex::encode(Sha256::digest(&text_payload));
        tokio::fs::write(&text_src, &text_payload).await.unwrap();

        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        up_conn.advertise_deflate = true;
        let up_deflates = up_conn.deflate_calls.clone();
        let sess = up_conn.connect().await.unwrap();
        assert!(sess.sftp.has_write_deflate);
        assert!(sess.sftp.has_read_deflate);

        let mut up_state = UploadFileState {
            scope: up_conn.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: text_src.clone(),
            local_name: "logs.txt".into(),
            total_size: text_payload.len() as u64,
            initial_mtime: None,
            local_atime: None,
            local_mode: Some(0o644),
            preserve: false,
            compress: true,
            verify: true,
            concurrency: 8,
            bw: None,
            remote_dst_raw: "/logs.txt".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        let (up_bytes, up_sha) = upload_file_over_session(&sess.sftp, &mut up_state, None)
            .await
            .map_err(|e| match e {
                TransferAttemptErr::Fatal(a) | TransferAttemptErr::Transient(a) => a,
            })
            .unwrap();
        assert_eq!(up_bytes, text_payload.len() as u64);
        assert_eq!(up_sha, text_sha);
        assert!(
            up_deflates.load(Ordering::SeqCst) > 0,
            "compressible .txt upload must use write-deflate"
        );

        // Download with compress=true uses read-deflate.
        let prev_deflates = up_deflates.load(Ordering::SeqCst);
        let dn_dst = tmp.path().join("logs-dn.txt");
        let dn_stage_dir = local_stage_dir_path(&dn_dst, "t1");
        let dn_pinned = open_local_private_stage_dir_pinned(&dn_stage_dir).unwrap();
        let dn_lock = LocalLockGuard::acquire(&local_lock_path("t1").unwrap()).unwrap();
        let mut dn_state = DownloadFileState {
            remote_src: "/logs.txt".into(),
            local_dst: dn_dst.clone(),
            local_stage_dir: dn_stage_dir.clone(),
            pinned_stage: dn_pinned,
            _local_lock: dn_lock,
            preserve: false,
            compress: true,
            verify: true,
            concurrency: 8,
            bw: None,
            initial_resumed_from: None,
        };
        let (dn_bytes, dn_sha) = download_file_over_session(&sess.sftp, &mut dn_state, None)
            .await
            .map_err(|e| match e {
                TransferAttemptErr::Fatal(a) | TransferAttemptErr::Transient(a) => a,
            })
            .unwrap();
        drop(dn_state);
        let _ = tokio::fs::remove_dir(&dn_stage_dir).await;
        assert_eq!(dn_bytes, text_payload.len() as u64);
        assert_eq!(dn_sha, text_sha);
        assert!(
            up_deflates.load(Ordering::SeqCst) > prev_deflates,
            "compressible .txt download must use read-deflate"
        );

        // 2. Already-compressed / ML weight extensions bypass deflate completely.
        let bypass_before = up_deflates.load(Ordering::SeqCst);
        for name in ["model.safetensors", "backup.tar.gz"] {
            let p = tmp.path().join(name);
            let data = vec![b'B'; 64 * 1024];
            tokio::fs::write(&p, &data).await.unwrap();
            let mut st = UploadFileState {
                scope: up_conn.target_scope().to_string(),
                run_id: generate_run_id(),
                local_src: p,
                local_name: name.into(),
                total_size: data.len() as u64,
                initial_mtime: None,
                local_atime: None,
                local_mode: Some(0o644),
                preserve: false,
                compress: true,
                verify: false,
                concurrency: 4,
                bw: None,
                remote_dst_raw: format!("/{name}"),
                initial_resumed_from: None,
                active_remote_part: None,
                active_remote_uid: None,
                known_contiguous_offset: None,
                computed_sha256: None,
                resumed_from_journal: false,
            };
            upload_file_over_session(&sess.sftp, &mut st, None)
                .await
                .map_err(|e| match e {
                    TransferAttemptErr::Fatal(a) | TransferAttemptErr::Transient(a) => a,
                })
                .unwrap();
        }
        assert_eq!(
            up_deflates.load(Ordering::SeqCst),
            bypass_before,
            ".safetensors and .tar.gz must bypass deflate"
        );
        let _ = sess.sftp.close_session();

        // 3. Legacy server without deflate extensions falls back cleanly when compress=true.
        let mut legacy = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        legacy.advertise_deflate = false;
        let lsess = legacy.connect().await.unwrap();
        assert!(!lsess.sftp.has_write_deflate);
        let mut st = UploadFileState {
            scope: legacy.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: text_src,
            local_name: "logs.txt".into(),
            total_size: text_payload.len() as u64,
            initial_mtime: None,
            local_atime: None,
            local_mode: Some(0o644),
            preserve: false,
            compress: true,
            verify: false,
            concurrency: 4,
            bw: None,
            remote_dst_raw: "/logs-legacy.txt".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        let (lb, lsha) = upload_file_over_session(&lsess.sftp, &mut st, None)
            .await
            .map_err(|e| match e {
                TransferAttemptErr::Fatal(a) | TransferAttemptErr::Transient(a) => a,
            })
            .unwrap();
        assert_eq!(lb, text_payload.len() as u64);
        assert_eq!(lsha, text_sha);
        let _ = lsess.sftp.close_session();
    }

    #[tokio::test]
    async fn statvfs_preflight_rejects_insufficient_remote_space() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let src = tmp.path().join("too-big.bin");
        let payload = make_pattern_bytes(32 * 1024, 5);
        tokio::fs::write(&src, &payload).await.unwrap();

        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn.advertise_statvfs = true;
        conn.statvfs_override = Some((4096, 100, 1)); // Only 4096 B free!
        let sess = conn.connect().await.unwrap();
        let mut st = UploadFileState {
            scope: conn.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: src,
            local_name: "too-big.bin".into(),
            total_size: payload.len() as u64,
            initial_mtime: None,
            local_atime: None,
            local_mode: Some(0o644),
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 4,
            bw: None,
            remote_dst_raw: "/too-big.bin".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        let err = match upload_file_over_session(&sess.sftp, &mut st, None).await {
            Err(TransferAttemptErr::Fatal(e)) => e,
            other => panic!("expected fatal statvfs preflight error, got {other:?}"),
        };
        assert!(
            err.to_string().contains("insufficient remote free space"),
            "unexpected error: {err}"
        );
        assert!(!remote_root.join("too-big.bin").exists());
        let _ = sess.sftp.close_session();
    }

    #[tokio::test]
    async fn preserve_mode_and_timestamps_on_upload_and_download() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let src = tmp.path().join("script.sh");
        let payload = b"#!/bin/sh\necho hi\n".to_vec();
        tokio::fs::write(&src, &payload).await.unwrap();
        let mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_456);
        let atime = UNIX_EPOCH + Duration::from_secs(1_700_000_123);
        let f = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
        f.set_times(
            std::fs::FileTimes::new()
                .set_accessed(atime)
                .set_modified(mtime),
        )
        .unwrap();
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o751)).unwrap();
        }

        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        let sess = conn.connect().await.unwrap();
        let mut up_state = UploadFileState {
            scope: conn.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: src.clone(),
            local_name: "script.sh".into(),
            total_size: payload.len() as u64,
            initial_mtime: Some(mtime),
            local_atime: Some(atime),
            local_mode: Some(0o751),
            preserve: true,
            compress: false,
            verify: false,
            concurrency: 4,
            bw: None,
            remote_dst_raw: "/script.sh".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        upload_file_over_session(&sess.sftp, &mut up_state, None)
            .await
            .map_err(|e| match e {
                TransferAttemptErr::Fatal(a) | TransferAttemptErr::Transient(a) => a,
            })
            .unwrap();

        let rmeta = std::fs::metadata(remote_root.join("script.sh")).unwrap();
        assert_eq!(rmeta.modified().unwrap(), mtime);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(rmeta.permissions().mode() & 0o777, 0o751);
        }

        // Now download with preserve=true into a fresh local path.
        let dn_dst = tmp.path().join("dn-script.sh");
        let dn_stage = local_stage_dir_path(&dn_dst, "pres");
        let dn_pinned = open_local_private_stage_dir_pinned(&dn_stage).unwrap();
        let dn_lock = LocalLockGuard::acquire(&local_lock_path("pres").unwrap()).unwrap();
        let mut dn_state = DownloadFileState {
            remote_src: "/script.sh".into(),
            local_dst: dn_dst.clone(),
            local_stage_dir: dn_stage.clone(),
            pinned_stage: dn_pinned,
            _local_lock: dn_lock,
            preserve: true,
            compress: false,
            verify: false,
            concurrency: 4,
            bw: None,
            initial_resumed_from: None,
        };
        download_file_over_session(&sess.sftp, &mut dn_state, None)
            .await
            .map_err(|e| match e {
                TransferAttemptErr::Fatal(a) | TransferAttemptErr::Transient(a) => a,
            })
            .unwrap();
        drop(dn_state);
        let _ = tokio::fs::remove_dir(&dn_stage).await;

        let lmeta = std::fs::metadata(&dn_dst).unwrap();
        assert_eq!(lmeta.modified().unwrap(), mtime);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(lmeta.permissions().mode() & 0o777, 0o751);
        }
        let _ = sess.sftp.close_session();
    }

    #[tokio::test]
    async fn single_grant_jobs_4_multifile_upload_and_download_with_drop_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_tree");
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(src_dir.join("sub")).await.unwrap();
        tokio::fs::create_dir_all(remote_root.join("uploaded"))
            .await
            .unwrap();

        let mut expected = Vec::new();
        for i in 0..5 {
            let rel = if i < 3 {
                format!("f{i}.bin")
            } else {
                format!("sub/f{i}.bin")
            };
            let p = src_dir.join(&rel);
            let data = make_pattern_bytes(48 * 1024 + i * 111, (i + 10) as u8);
            tokio::fs::write(&p, &data).await.unwrap();
            expected.push((rel, data));
        }

        // 1. Clean batch upload uses ONE single SFTP session/grant (`attempt_idx == 1`).
        let args = CpCliArgs {
            recursive: true,
            jobs: 4,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let srcs = vec![cp::endpoint::Endpoint::Local {
            path: src_dir.clone(),
            raw: src_dir.to_string_lossy().into_owned(),
        }];
        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        cp::sync::run_local_to_remote_with_connector(
            &args,
            &mut up_conn,
            &srcs,
            "/uploaded/",
            true,
            &cp::filters::FilterSet::default(),
            cp::walker::WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: false,
                unsafe_links: false,
                max_depth: None,
            },
            cp::sync::SyncPolicy {
                sync: false,
                update: false,
                checksum: false,
                ignore_existing: false,
                modify_window: 1.0,
            },
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            up_conn.attempt_idx.load(Ordering::SeqCst),
            1,
            "single-grant -j 4 upload must use only 1 SFTP connection"
        );
        for (rel, data) in &expected {
            let landed = remote_root.join("uploaded/src_tree").join(rel);
            assert_eq!(tokio::fs::read(&landed).await.unwrap(), *data);
        }

        // 2. Download directory with `-j 4` and simulated mid-batch drop recovers cleanly.
        let dn_dir = tmp.path().join("dn_tree");
        tokio::fs::create_dir_all(&dn_dir).await.unwrap();
        let mut dn_conn = FaultySftpConnector::new(
            remote_root.clone(),
            vec![Some(110 * 1024), None],
        );
        let r_srcs = vec![cp::endpoint::Endpoint::Remote(
            cp::endpoint::RemoteEndpoint {
                user: None,
                device: "box1".into(),
                path: "/uploaded/src_tree".into(),
                raw_path: "/uploaded/src_tree".into(),
            },
        )];
        cp::sync::run_remote_to_local_with_connector(
            &args,
            &mut dn_conn,
            &r_srcs,
            &dn_dir,
            true,
            &cp::filters::FilterSet::default(),
            cp::walker::WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: false,
                unsafe_links: false,
                max_depth: None,
            },
            cp::sync::SyncPolicy {
                sync: false,
                update: false,
                checksum: false,
                ignore_existing: false,
                modify_window: 1.0,
            },
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(dn_conn.attempt_idx.load(Ordering::SeqCst) >= 2);
        for (rel, data) in &expected {
            let landed = dn_dir.join("src_tree").join(rel);
            assert_eq!(tokio::fs::read(&landed).await.unwrap(), *data);
        }
    }

    #[tokio::test]
    async fn zero_local_disk_r2r_transfer_and_drop_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let src_root = tmp.path().join("devA");
        let dst_root = tmp.path().join("devB");
        tokio::fs::create_dir_all(&src_root).await.unwrap();
        tokio::fs::create_dir_all(dst_root.join("out")).await.unwrap();

        let payload = make_pattern_bytes(240 * 1024 + 55, 77);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        tokio::fs::write(src_root.join("ckpt.bin"), &payload)
            .await
            .unwrap();

        let mut src_conn = FaultySftpConnector::new(src_root.clone(), vec![None, None]);
        let mut dst_conn = FaultySftpConnector::new(dst_root.clone(), vec![Some(100 * 1024), None]);
        dst_conn.advertise_handle_ops = true;

        let out = cp::r2r::r2r_with_connectors(
            &mut src_conn,
            &mut dst_conn,
            "/ckpt.bin",
            "/out/ckpt.bin",
            true,
            false,
            true,
            8,
            None,
            4,
            true,
            &[10],
        )
        .await
        .expect("r2r transfer must recover across mid-stream drop");

        // Ensure `/out` exists first! Wait — if `/out` didn't exist, let's test `/ckpt-out.bin` too!
        assert_eq!(out.sha256_hex, expected_sha);
        assert_eq!(
            tokio::fs::read(dst_root.join("out/ckpt.bin")).await.unwrap(),
            payload
        );
    }

    #[tokio::test]
    async fn remote_ops_ls_stat_tree_hash_mkdir_mv_rm() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        let sess = conn.connect().await.unwrap();

        // mkdir -p
        let mk = cp::remote_ops::mkdir_with_client(
            &sess.sftp,
            &["/a/b/c".into()],
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(mk.len(), 3);
        assert!(remote_root.join("a/b/c").is_dir());

        let data = b"hello-remote-ops".to_vec();
        let expected_sha = hex::encode(Sha256::digest(&data));
        tokio::fs::write(remote_root.join("a/b/file.txt"), &data)
            .await
            .unwrap();

        // ls -r
        let entries = cp::remote_ops::ls_with_client(
            &sess.sftp,
            &["/a".into()],
            false,
            true,
            None,
            &cp::filters::FilterSet::default(),
        )
        .await
        .unwrap();
        assert!(entries.iter().any(|e| e.path == "/a/b/file.txt"));

        // stat --checksum
        let stats = cp::remote_ops::stat_with_client(
            &sess.sftp,
            &["/a/b/file.txt".into()],
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(stats[0].size, Some(data.len() as u64));
        assert_eq!(stats[0].sha256.as_deref(), Some(expected_sha.as_str()));

        // tree
        let trees = cp::remote_ops::tree_with_client(
            &sess.sftp,
            &["/a".into()],
            false,
            None,
            &cp::filters::FilterSet::default(),
        )
        .await
        .unwrap();
        assert_eq!(trees[0].name, "/a");
        assert!(!trees[0].children.is_empty());

        // hash
        let hashes = cp::remote_ops::hash_with_client(
            &sess.sftp,
            &["/a/b/file.txt".into()],
            false,
            false,
            &cp::filters::FilterSet::default(),
        )
        .await
        .unwrap();
        assert_eq!(hashes[0].sha256, expected_sha);

        // mv
        cp::remote_ops::mv_with_client(
            &sess.sftp,
            &["/a/b/file.txt".into()],
            "/a/b/moved.txt",
            false,
            false,
            false,
            false,
        )
        .await
        .unwrap();
        assert!(!remote_root.join("a/b/file.txt").exists());
        assert!(remote_root.join("a/b/moved.txt").is_file());

        // rm -n (dry-run leaves intact), then rm -r removes whole `/a`
        cp::remote_ops::rm_with_client(&sess.sftp, &["/a".into()], false, true, true)
            .await
            .unwrap();
        assert!(remote_root.join("a/b/moved.txt").exists());

        cp::remote_ops::rm_with_client(&sess.sftp, &["/a".into()], false, true, false)
            .await
            .unwrap();
        assert!(!remote_root.join("a").exists());
        let _ = sess.sftp.close_session();
    }

    #[tokio::test]
    async fn sync_incremental_checksum_dry_run_filters_glob_and_fail_closed_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&src_dir).await.unwrap();
        tokio::fs::create_dir_all(remote_root.join("dst")).await.unwrap();

        tokio::fs::write(src_dir.join("a.bin"), b"alpha-data").await.unwrap();
        tokio::fs::write(src_dir.join("skip.tmp"), b"ignored").await.unwrap();
        tokio::fs::write(src_dir.join("keep.tmp"), b"rescued").await.unwrap();

        // Pre-populate destination with matching-size-different-bytes `a.bin` (same mtime)
        // AND an extraneous `stale.bin`.
        let stale = remote_root.join("dst/stale.bin");
        tokio::fs::write(&stale, b"delete-me").await.unwrap();
        let dst_a = remote_root.join("dst/a.bin");
        tokio::fs::write(&dst_a, b"ALPHA-XXXX").await.unwrap();
        let same_t = std::fs::metadata(src_dir.join("a.bin")).unwrap().modified().unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dst_a)
            .unwrap()
            .set_modified(same_t)
            .unwrap();

        let filters = cp::filters::FilterSet::new(vec!["keep.tmp".into()], vec!["*.tmp".into()]);
        let srcs = vec![cp::endpoint::Endpoint::Local {
            path: src_dir.clone(),
            raw: src_dir.to_string_lossy().into_owned(),
        }];

        // 1. Dry-run leaves destination untouched!
        let mut dry_args = CpCliArgs {
            recursive: true,
            sync: true,
            checksum: true,
            delete: true,
            dry_run: true,
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None, None]);
        cp::sync::run_local_to_remote_with_connector(
            &dry_args,
            &mut conn,
            &srcs,
            "/dst",
            false,
            &filters,
            cp::walker::WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: false,
                unsafe_links: false,
                max_depth: None,
            },
            cp::sync::SyncPolicy {
                sync: true,
                update: false,
                checksum: true,
                ignore_existing: false,
                modify_window: 1.0,
            },
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(tokio::fs::read(&dst_a).await.unwrap(), b"ALPHA-XXXX");
        assert!(stale.exists());

        // 2. Real `--sync --checksum --delete`: updates same-size-same-mtime `a.bin`
        //    via SHA-256 comparison, skips `skip.tmp`, rescues `keep.tmp`, deletes `stale.bin`.
        dry_args.dry_run = false;
        cp::sync::run_local_to_remote_with_connector(
            &dry_args,
            &mut conn,
            &srcs,
            "/dst",
            false,
            &filters,
            cp::walker::WalkOptions {
                recursive: true,
                copy_links: false,
                preserve_links: false,
                unsafe_links: false,
                max_depth: None,
            },
            cp::sync::SyncPolicy {
                sync: true,
                update: false,
                checksum: true,
                ignore_existing: false,
                modify_window: 1.0,
            },
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(tokio::fs::read(&dst_a).await.unwrap(), b"alpha-data");
        assert!(remote_root.join("dst/keep.tmp").is_file());
        assert!(!remote_root.join("dst/skip.tmp").exists());
        assert!(!stale.exists(), "--delete must remove extraneous destination files after sync");

        // 3. Remote glob download (`/dst/*.bin`) downloads only `a.bin`!
        let glob_dst = tmp.path().join("glob_out");
        tokio::fs::create_dir_all(&glob_dst).await.unwrap();
        let glob_args = CpCliArgs {
            quiet: true,
            progress: ProgressMode::None,
            ..Default::default()
        };
        let r_glob = vec![cp::endpoint::Endpoint::Remote(
            cp::endpoint::RemoteEndpoint {
                user: None,
                device: "box".into(),
                path: "/dst/*.bin".into(),
                raw_path: "/dst/*.bin".into(),
            },
        )];
        cp::sync::run_remote_to_local_with_connector(
            &glob_args,
            &mut conn,
            &r_glob,
            &glob_dst,
            true,
            &cp::filters::FilterSet::default(),
            cp::walker::WalkOptions {
                recursive: false,
                copy_links: false,
                preserve_links: false,
                unsafe_links: false,
                max_depth: None,
            },
            cp::sync::SyncPolicy {
                sync: false,
                update: false,
                checksum: false,
                ignore_existing: false,
                modify_window: 1.0,
            },
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(tokio::fs::read(glob_dst.join("a.bin")).await.unwrap(), b"alpha-data");
        assert!(!glob_dst.join("keep.tmp").exists());
    }
}
