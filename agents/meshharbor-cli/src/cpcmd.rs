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
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

#[path = "cp/mod.rs"]
pub mod cp;
pub use cp::args::{CpCliArgs, ProgressMode};
use cp::pipeline::FastSha256;
pub use cp::run_args;

use crate::localclient;
use crate::sshcmd::{home_relative, mint_session_key, remote_part};

const SSH_USER: &str = "meshharbor";
const MH_SFTP_SUBSYSTEM: &str = "mh-sftp@meshharbor.net";
const CHUNK_SIZE: usize = 64 * 1024;
const MAX_LIMITS_CHUNK_SIZE: u64 = 256 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const SFTP_OP_TIMEOUT_SECS: u64 = 20;
const MAX_META_BYTES: u64 = 4096;
pub(crate) const RETRY_BACKOFF_MS: &[u64] = &[250, 500, 1000, 2000, 4000, 5000];
const POSIX_RENAME_EXT: &str = "posix-rename@openssh.com";
const STATVFS_EXT: &str = "statvfs@openssh.com";
const HASH_FILE_EXT: &str = "hash-file@meshharbor.net";
const HASH_HANDLE_EXT: &str = "hash-handle@meshharbor.net";
pub(crate) const CHUNK_TREE_EXT: &str = "chunk-tree@meshharbor.net";
pub(crate) const COMMIT_HANDLE_EXT: &str = "commit-handle@meshharbor.net";
const WRITE_DEFLATE_EXT: &str = "write-deflate@meshharbor.net";
const READ_DEFLATE_EXT: &str = "read-deflate@meshharbor.net";
pub(crate) const BULK_CHANNEL_EXT: &str = "bulk-channel@meshharbor.net";
pub(crate) const BULK_CHANNEL_V2_EXT: &str = "bulk-channel-v2@meshharbor.net";
pub(crate) const BULK_CHANNEL_V3_EXT: &str = cp::bulk_v3_wire::BULK_CHANNEL_V3_EXT;

/// Ephemeral direct kernel-overlay bulk TCP offer returned by
/// `bulk-channel@meshharbor.net` (v1) or `bulk-channel-v2@meshharbor.net` (v2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BulkChannelOffer {
    pub(crate) port: u16,
    pub(crate) token: [u8; 32],
    pub(crate) transfer_len: u64,
    /// Explicit destination IP returned by `bulk-channel-v2@meshharbor.net`
    /// (`100.126.x.y` fast-lane IPv4). `None` for v1 offers (uses `peer_overlay_ip`).
    pub(crate) connect_ip: Option<std::net::IpAddr>,
}

fn canonical_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
    }
}

fn is_mesh_overlay_ip(ip: std::net::IpAddr) -> bool {
    match canonical_ip(ip) {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg[0] == 0xfd72 && seg[1] == 0x6f6f && seg[2] == 0x6d6c
        }
    }
}

/// Strictly validates that `ip` is a host address in MeshHarbor's non-overlapping
/// kernel WireGuard fast-lane subnet (`100.126.0.0/16`, excluding `.0.0`/`.255.255`).
pub(crate) fn is_valid_kwg_fastlane_ip(ip: std::net::IpAddr) -> bool {
    match canonical_ip(ip) {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100
                && o[1] == 126
                && !((o[2] == 0 && o[3] == 0) || (o[2] == 255 && o[3] == 255))
        }
        std::net::IpAddr::V6(_) => false,
    }
}

/// Derive the expected deterministic `100.126.<c>.<d>` kernel WireGuard
/// fast-lane IPv4 from a MeshHarbor overlay IP (IPv4 or derived overlay ULA).
pub(crate) fn derive_expected_kwg_ip(overlay_ip: std::net::IpAddr) -> Option<std::net::IpAddr> {
    let v4 = match canonical_ip(overlay_ip) {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            if seg[0] == 0xfd72
                && seg[1] == 0x6f6f
                && seg[2] == 0x6d6c
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let hi = seg[6].to_be_bytes();
                let lo = seg[7].to_be_bytes();
                std::net::Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1])
            } else {
                return None;
            }
        }
    };
    meshharbor_remote_control::signaling::derive_kwg_ipv4(v4).map(std::net::IpAddr::V4)
}

/// Validate a Linux kernel WireGuard fast-lane interface name reported by the
/// local daemon (`<= 15` ASCII bytes, never colliding with `meshharbor0`).
pub(crate) fn is_valid_kwg_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.eq_ignore_ascii_case("meshharbor0")
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate the local daemon-confirmed `(kwg_ifname, kwg_local_ip, kwg_peer_ip)`
/// tuple from `Response::SshSession` against the granted `peer_overlay_ip`.
/// Returns `None` unless the local daemon explicitly confirmed an active, routed
/// fast-lane entry for THIS specific peer.
pub(crate) fn validate_grant_kwg_endpoint(
    peer_overlay_ip: Option<std::net::IpAddr>,
    kwg_ifname: Option<&str>,
    kwg_local_ip: Option<&str>,
    kwg_peer_ip: Option<&str>,
) -> Option<(String, std::net::IpAddr, std::net::IpAddr)> {
    let ifname = kwg_ifname.map(str::trim).filter(|n| is_valid_kwg_ifname(n))?;
    let local_ip = kwg_local_ip
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        .map(canonical_ip)?;
    let peer_ip = kwg_peer_ip
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        .map(canonical_ip)?;
    if !is_valid_kwg_fastlane_ip(local_ip)
        || local_ip == peer_ip
        || !validate_bulk_v2_peer_ip(peer_overlay_ip, peer_ip)
    {
        return None;
    }
    Some((ifname.to_owned(), local_ip, peer_ip))
}

/// Strictly validates that the server-offered `bulk-channel-v2` connect IP
/// matches the deterministic fast-lane address `derive_kwg_ipv4(peer_overlay_ip)`.
/// Rejects arbitrary or cross-peer `100.126.x.y` addresses so a server cannot
/// redirect `mh cp` onto another peer's socket or any non-fast-lane destination.
pub(crate) fn validate_bulk_v2_peer_ip(
    peer_overlay_ip: Option<std::net::IpAddr>,
    offered_ip: std::net::IpAddr,
) -> bool {
    let Some(peer_ov) = peer_overlay_ip.map(canonical_ip) else {
        return false;
    };
    let offered = canonical_ip(offered_ip);
    if let Some(expected_kwg) = derive_expected_kwg_ip(peer_ov) {
        return is_valid_kwg_fastlane_ip(offered) && offered == expected_kwg;
    }
    #[cfg(test)]
    if peer_ov.is_loopback() && offered.is_loopback() {
        return true;
    }
    false
}

/// Result of a `read-deflate@meshharbor.net` SFTP read including on-wire size
/// metadata for the runtime compressibility circuit breaker.
pub(crate) struct ReadDeflateChunk {
    pub(crate) data: Vec<u8>,
    pub(crate) wire_len: usize,
    pub(crate) was_compressed: bool,
}

/// Detect whether this CPU exposes hardware-accelerated AES-GCM instructions
/// (`aes` + `pclmulqdq` on x86/x86_64; `aes` + `pmull` on aarch64).
pub(crate) fn has_hw_aes_gcm() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Ordered SSH symmetric cipher preference for bulk SFTP transfers.
/// Places AES-256-GCM / AES-128-GCM ahead of ChaCha20-Poly1305 when hardware
/// AES-GCM acceleration is available; keeps ChaCha20-Poly1305 first otherwise.
pub(crate) fn preferred_bulk_ciphers_for(
    hw_aes_gcm: bool,
) -> std::borrow::Cow<'static, [russh::cipher::Name]> {
    const HW_AES_FIRST: &[russh::cipher::Name] = &[
        russh::cipher::AES_256_GCM,
        russh::cipher::AES_128_GCM,
        russh::cipher::CHACHA20_POLY1305,
        russh::cipher::AES_256_CTR,
        russh::cipher::AES_192_CTR,
        russh::cipher::AES_128_CTR,
    ];
    const CHACHA_FIRST: &[russh::cipher::Name] = &[
        russh::cipher::CHACHA20_POLY1305,
        russh::cipher::AES_256_GCM,
        russh::cipher::AES_128_GCM,
        russh::cipher::AES_256_CTR,
        russh::cipher::AES_192_CTR,
        russh::cipher::AES_128_CTR,
    ];
    if hw_aes_gcm {
        std::borrow::Cow::Borrowed(HW_AES_FIRST)
    } else {
        std::borrow::Cow::Borrowed(CHACHA_FIRST)
    }
}

pub(crate) fn preferred_bulk_ciphers() -> std::borrow::Cow<'static, [russh::cipher::Name]> {
    preferred_bulk_ciphers_for(has_hw_aes_gcm())
}

/// Construct the bulk-transfer `russh::client::Config` (16 MiB window / 65,535
/// max packet / 128 channel buffer on normal hosts; 2 MiB / 32,768 / 64 on
/// constrained hosts) while preserving RFC 4253 1 GiB / 1h rekey limits.
///
/// **CRITICAL (`russh 0.62.7` pre-auth keepalive livelock)**: `keepalive_interval`
/// MUST remain `None` here! In `russh 0.62.7`, firing `keepalive_timer` prior to
/// `EncryptedState::Authenticated` leaves `sent_keepalive == false` and never
/// resets the `Sleep` future, spinning at 100% CPU forever during slow handshakes.
/// Keepalives are instead driven strictly **post-auth** via [`PostAuthKeepaliveGuard`].
pub(crate) fn build_ssh_client_config(constrained: bool) -> russh::client::Config {
    let mut preferred = russh::Preferred::default();
    preferred.cipher = preferred_bulk_ciphers();
    russh::client::Config {
        window_size: if constrained {
            2 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        },
        maximum_packet_size: if constrained { 32_768 } else { 65_535 },
        channel_buffer_size: if constrained { 64 } else { 128 },
        preferred,
        nodelay: true,
        keepalive_interval: None,
        keepalive_max: 3,
        inactivity_timeout: Some(Duration::from_secs(330)),
        ..Default::default()
    }
}

/// Owns the authenticated `russh::client::Handle` and drives post-auth keepalive
/// pings every 10s (3 missed replies -> disconnect), avoiding `russh 0.62.7`'s
/// pre-auth `keepalive_interval` 100% CPU livelock.
struct PostAuthKeepaliveGuard<H: russh::client::Handler + 'static> {
    _handle: Arc<russh::client::Handle<H>>,
    ping_task: tokio::task::JoinHandle<()>,
}

impl<H: russh::client::Handler + 'static> PostAuthKeepaliveGuard<H> {
    fn spawn(handle: russh::client::Handle<H>) -> Self {
        let shared = Arc::new(handle);
        let task_handle = Arc::clone(&shared);
        let ping_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            let mut missed: u8 = 0;
            loop {
                tick.tick().await;
                match tokio::time::timeout(Duration::from_secs(10), task_handle.send_ping()).await {
                    Ok(Ok(())) => missed = 0,
                    Ok(Err(_)) => break,
                    Err(_) => {
                        missed = missed.saturating_add(1);
                        if missed >= 3 {
                            let _ = task_handle
                                .disconnect(
                                    russh::Disconnect::ConnectionLost,
                                    "post-auth keepalive timeout",
                                    "en",
                                )
                                .await;
                            break;
                        }
                    }
                }
            }
        });
        Self {
            _handle: shared,
            ping_task,
        }
    }
}

impl<H: russh::client::Handler + 'static> Drop for PostAuthKeepaliveGuard<H> {
    fn drop(&mut self) {
        self.ping_task.abort();
    }
}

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
                if has_disallowed_cp_user_prefix(dev) {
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
                if has_disallowed_cp_user_prefix(dev) {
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

/// Allow email-qualified cross-tenant targets (`alice@example.org/device`) in
/// `mh cp`, while still rejecting SSH `user@device` prefixes.
fn has_disallowed_cp_user_prefix(dev: &str) -> bool {
    if !dev.contains('@') {
        return false;
    }
    if let Some((qual, rest)) = dev.split_once('/')
        && !rest.is_empty()
        && !rest.contains('/')
        && !rest.contains('@')
        && let Some((local_part, domain)) = qual.split_once('@')
        && !local_part.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
    {
        return false;
    }
    true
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
    pub(crate) has_chunk_tree: bool,
    pub(crate) has_commit_handle: bool,
    pub(crate) has_statvfs: bool,
    pub(crate) has_write_deflate: bool,
    pub(crate) has_read_deflate: bool,
    pub(crate) has_bulk_channel: bool,
    pub(crate) has_bulk_channel_v2: bool,
    pub(crate) has_bulk_channel_v3: bool,
    pub(crate) peer_overlay_ip: Option<std::net::IpAddr>,
    pub(crate) local_kwg_ifname: Option<String>,
    pub(crate) local_kwg_ip: Option<std::net::IpAddr>,
    pub(crate) expected_peer_kwg_ip: Option<std::net::IpAddr>,
    pub(crate) bulk_v3_max_lanes: Option<u8>,
    pub(crate) bulk_v3_session_ref: Option<String>,
    pub(crate) bulk_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    pub(crate) bulk_v2_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    pub(crate) bulk_v3_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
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
        let has_chunk_tree = version
            .extensions
            .get(CHUNK_TREE_EXT)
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
        let has_bulk_channel = version
            .extensions
            .get(BULK_CHANNEL_EXT)
            .is_some_and(|v| v == "1");
        let has_bulk_channel_v2 = version
            .extensions
            .get(BULK_CHANNEL_V2_EXT)
            .is_some_and(|v| v == "1");
        let has_bulk_channel_v3 = version
            .extensions
            .get(BULK_CHANNEL_V3_EXT)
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
            has_chunk_tree,
            has_commit_handle,
            has_statvfs,
            has_write_deflate,
            has_read_deflate,
            has_bulk_channel,
            has_bulk_channel_v2,
            has_bulk_channel_v3,
            peer_overlay_ip: None,
            local_kwg_ifname: None,
            local_kwg_ip: None,
            expected_peer_kwg_ip: None,
            bulk_v3_max_lanes: None,
            bulk_v3_session_ref: None,
            bulk_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
            bulk_v2_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
            bulk_v3_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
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
        self.read_deflate_chunk_meta(handle, offset, len)
            .await
            .map(|c| c.data)
    }

    pub(crate) async fn read_deflate_chunk_meta(
        &self,
        handle: &str,
        offset: u64,
        len: u32,
    ) -> std::result::Result<ReadDeflateChunk, SftpError> {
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
                    Ok(ReadDeflateChunk {
                        data: body.to_vec(),
                        wire_len: raw_len,
                        was_compressed: false,
                    })
                } else {
                    let wire_len = body.len();
                    let data = cp::pipeline::inflate_chunk_bounded_async(body.to_vec(), raw_len)
                        .await
                        .map_err(|e| {
                            SftpError::IO(format!("{READ_DEFLATE_EXT} inflate failed: {e}"))
                        })?;
                    Ok(ReadDeflateChunk {
                        data,
                        wire_len,
                        was_compressed: true,
                    })
                }
            }
            Ok(Packet::Status(s)) if s.status_code == StatusCode::Eof => Ok(ReadDeflateChunk {
                data: Vec::new(),
                wire_len: 0,
                was_compressed: false,
            }),
            Ok(Packet::Status(s)) => Err(SftpError::Status(s)),
            Ok(other) => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {READ_DEFLATE_EXT}: {other:?}"
            ))),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => Ok(ReadDeflateChunk {
                data: Vec::new(),
                wire_len: 0,
                was_compressed: false,
            }),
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

    pub(crate) fn can_use_bulk_channel_v3(&self) -> bool {
        self.has_bulk_channel_v3
            && self.bulk_v3_session_ref.is_some()
            && cp::bulk_v3_wire::bulk_v3_enabled()
            && !self.bulk_v3_disabled.load(Ordering::Relaxed)
    }

    pub(crate) fn can_use_bulk_channel_v2(&self) -> bool {
        self.has_bulk_channel_v2
            && self.peer_overlay_ip.is_some()
            && self.local_kwg_ifname.is_some()
            && self.local_kwg_ip.is_some()
            && self.expected_peer_kwg_ip.is_some()
            && !self.bulk_v2_disabled.load(Ordering::Relaxed)
    }

    pub(crate) fn can_use_bulk_channel_v1(&self) -> bool {
        self.has_bulk_channel
            && self.peer_overlay_ip.is_some()
            && !self.bulk_disabled.load(Ordering::Relaxed)
    }

    pub(crate) fn can_use_bulk_channel(&self) -> bool {
        self.can_use_bulk_channel_v3()
            || self.can_use_bulk_channel_v2()
            || self.can_use_bulk_channel_v1()
    }

    pub(crate) async fn chunk_tree_file(
        &self,
        path: &str,
        chunk_size: u32,
        max_len: u64,
    ) -> std::result::Result<Vec<[u8; 32]>, SftpError> {
        if !self.has_chunk_tree {
            return Err(SftpError::Status(russh_sftp::protocol::Status {
                id: 0,
                status_code: StatusCode::OpUnsupported,
                error_message: "chunk-tree not advertised".into(),
                language_tag: "en-US".into(),
            }));
        }
        let path_bytes = path.as_bytes();
        let path_len = u32::try_from(path_bytes.len())
            .map_err(|_| SftpError::UnexpectedBehavior("chunk-tree path exceeds u32".into()))?;
        let mut req = Vec::with_capacity(4 + path_bytes.len() + 12);
        req.extend_from_slice(&path_len.to_be_bytes());
        req.extend_from_slice(path_bytes);
        req.extend_from_slice(&chunk_size.to_be_bytes());
        req.extend_from_slice(&max_len.to_be_bytes());
        let timeout_secs = self.op_timeout_secs.max(120);
        match self
            .run_with_timeout(timeout_secs, self.raw.extended(CHUNK_TREE_EXT, req))
            .await?
        {
            Packet::ExtendedReply(reply) => {
                if reply.data.len() < 8 {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "short {CHUNK_TREE_EXT} reply ({} bytes)",
                        reply.data.len()
                    )));
                }
                let count = u32::from_be_bytes(reply.data[4..8].try_into().unwrap()) as usize;
                let expected_bytes = 8usize
                    .checked_add(count.saturating_mul(32))
                    .ok_or_else(|| SftpError::UnexpectedBehavior("chunk-tree overflow".into()))?;
                if reply.data.len() != expected_bytes {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "malformed {CHUNK_TREE_EXT} reply: expected {expected_bytes} bytes, got {}",
                        reply.data.len()
                    )));
                }
                let mut hashes = Vec::with_capacity(count);
                for chunk in reply.data[8..].chunks_exact(32) {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(chunk);
                    hashes.push(h);
                }
                Ok(hashes)
            }
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {CHUNK_TREE_EXT}: {other:?}"
            ))),
        }
    }

    pub(crate) async fn arm_bulk_channel_v3(
        &self,
        req: &cp::bulk_v3_wire::BulkV3ArmRequest,
    ) -> std::result::Result<cp::bulk_v3_wire::BulkV3ArmReply, SftpError> {
        if !self.has_bulk_channel_v3 {
            return Err(SftpError::Status(russh_sftp::protocol::Status {
                id: 0,
                status_code: StatusCode::OpUnsupported,
                error_message: "bulk-channel-v3 not advertised".into(),
                language_tag: "en-US".into(),
            }));
        }
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(BULK_CHANNEL_V3_EXT, req.encode()),
            )
            .await?
        {
            Packet::ExtendedReply(reply) => {
                cp::bulk_v3_wire::BulkV3ArmReply::decode(&reply.data).ok_or_else(|| {
                    SftpError::UnexpectedBehavior(format!(
                        "invalid {BULK_CHANNEL_V3_EXT} ARM reply ({} bytes)",
                        reply.data.len()
                    ))
                })
            }
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {BULK_CHANNEL_V3_EXT}: {other:?}"
            ))),
        }
    }

    pub(crate) async fn cancel_bulk_channel_v3(
        &self,
        transfer_generation: u64,
    ) -> std::result::Result<(), SftpError> {
        if !self.has_bulk_channel_v3 {
            return Ok(());
        }
        let payload = cp::bulk_v3_wire::encode_bulk_v3_cancel_req(transfer_generation).to_vec();
        // P1-2: Validate the returned SFTP `Packet::Status` — `russh-sftp` returns
        // application-level failures (e.g. `StatusCode::Failure` on undrained writes)
        // as `Ok(Packet::Status(s))`, so NEVER silently discard non-Ok statuses!
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(BULK_CHANNEL_V3_EXT, payload),
            )
            .await?
        {
            Packet::Status(s) if s.status_code == StatusCode::Ok => Ok(()),
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {BULK_CHANNEL_V3_EXT} CANCEL: {other:?}"
            ))),
        }
    }

    pub(crate) async fn open_bulk_channel(
        &self,
        op: u8,
        handle: &str,
        offset: u64,
        len: u64,
    ) -> std::result::Result<BulkChannelOffer, SftpError> {
        if !self.has_bulk_channel {
            return Err(SftpError::Status(russh_sftp::protocol::Status {
                id: 0,
                status_code: StatusCode::OpUnsupported,
                error_message: "bulk-channel not advertised".into(),
                language_tag: "en-US".into(),
            }));
        }
        let h_len = u32::try_from(handle.len())
            .map_err(|_| SftpError::UnexpectedBehavior("handle too long for bulk-channel".into()))?;
        let mut payload = Vec::with_capacity(21 + handle.len());
        payload.push(op);
        payload.extend_from_slice(&h_len.to_be_bytes());
        payload.extend_from_slice(handle.as_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&len.to_be_bytes());
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(BULK_CHANNEL_EXT, payload),
            )
            .await?
        {
            Packet::ExtendedReply(reply) => {
                if reply.data.len() != 42 {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "invalid {BULK_CHANNEL_EXT} reply length: {}",
                        reply.data.len()
                    )));
                }
                let port = u16::from_be_bytes([reply.data[0], reply.data[1]]);
                if port == 0 {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "invalid {BULK_CHANNEL_EXT} reply port 0"
                    )));
                }
                let mut token = [0u8; 32];
                token.copy_from_slice(&reply.data[2..34]);
                let transfer_len =
                    u64::from_be_bytes(reply.data[34..42].try_into().expect("8 bytes"));
                Ok(BulkChannelOffer {
                    port,
                    token,
                    transfer_len,
                    connect_ip: None,
                })
            }
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {BULK_CHANNEL_EXT}: {other:?}"
            ))),
        }
    }

    pub(crate) async fn open_bulk_channel_v2(
        &self,
        op: u8,
        handle: &str,
        offset: u64,
        len: u64,
    ) -> std::result::Result<BulkChannelOffer, SftpError> {
        if !self.has_bulk_channel_v2 {
            return Err(SftpError::Status(russh_sftp::protocol::Status {
                id: 0,
                status_code: StatusCode::OpUnsupported,
                error_message: "bulk-channel-v2 not advertised".into(),
                language_tag: "en-US".into(),
            }));
        }
        let h_len = u32::try_from(handle.len()).map_err(|_| {
            SftpError::UnexpectedBehavior("handle too long for bulk-channel-v2".into())
        })?;
        let mut payload = Vec::with_capacity(21 + handle.len());
        payload.push(op);
        payload.extend_from_slice(&h_len.to_be_bytes());
        payload.extend_from_slice(handle.as_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&len.to_be_bytes());
        match self
            .run_with_timeout(
                self.op_timeout_secs,
                self.raw.extended(BULK_CHANNEL_V2_EXT, payload),
            )
            .await?
        {
            Packet::ExtendedReply(reply) => {
                if reply.data.len() < 43 {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "invalid {BULK_CHANNEL_V2_EXT} reply length: {}",
                        reply.data.len()
                    )));
                }
                let port = u16::from_be_bytes([reply.data[0], reply.data[1]]);
                if port == 0 {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "invalid {BULK_CHANNEL_V2_EXT} reply port 0"
                    )));
                }
                let mut token = [0u8; 32];
                token.copy_from_slice(&reply.data[2..34]);
                let transfer_len =
                    u64::from_be_bytes(reply.data[34..42].try_into().expect("8 bytes"));
                let raw_ip = match reply.data[42] {
                    4 if reply.data.len() == 47 => std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        reply.data[43],
                        reply.data[44],
                        reply.data[45],
                        reply.data[46],
                    )),
                    6 if reply.data.len() == 59 => {
                        let octets: [u8; 16] = reply.data[43..59].try_into().expect("16 bytes");
                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
                    }
                    ver => {
                        return Err(SftpError::UnexpectedBehavior(format!(
                            "invalid {BULK_CHANNEL_V2_EXT} reply ip_ver={ver} len={}",
                            reply.data.len()
                        )));
                    }
                };
                let connect_ip = canonical_ip(raw_ip);
                if !validate_bulk_v2_peer_ip(self.peer_overlay_ip, connect_ip)
                    || self.expected_peer_kwg_ip != Some(connect_ip)
                {
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "rejected mismatched fast-lane IP {connect_ip} in {BULK_CHANNEL_V2_EXT} reply for peer {:?} (expected {:?})",
                        self.peer_overlay_ip, self.expected_peer_kwg_ip
                    )));
                }
                Ok(BulkChannelOffer {
                    port,
                    token,
                    transfer_len,
                    connect_ip: Some(connect_ip),
                })
            }
            Packet::Status(s) => Err(SftpError::Status(s)),
            other => Err(SftpError::UnexpectedBehavior(format!(
                "unexpected reply to {BULK_CHANNEL_V2_EXT}: {other:?}"
            ))),
        }
    }

    pub fn close_session(&self) -> std::result::Result<(), SftpError> {
        self.raw.close_session()
    }
}

/// Live SFTP session + handle guard (dropping the guard closes the SSH transport).
pub struct ConnectedSftp {
    pub sftp: SftpClient,
    pub peer_overlay_ip: Option<std::net::IpAddr>,
    _keepalive: Option<Box<dyn Send + Sync>>,
    _bridge_guard: Option<crate::share_sshcmd::BridgeTransportGuard>,
}

impl ConnectedSftp {
    pub fn new(sftp: SftpClient, keepalive: Option<Box<dyn Send + Sync>>) -> Self {
        let peer_overlay_ip = sftp.peer_overlay_ip;
        Self {
            sftp,
            peer_overlay_ip,
            _keepalive: keepalive,
            _bridge_guard: None,
        }
    }

    pub(crate) fn with_bridge_guard(
        mut self,
        guard: crate::share_sshcmd::BridgeTransportGuard,
    ) -> Self {
        self._bridge_guard = Some(guard);
        self
    }

    pub fn with_peer_overlay_ip(mut self, ip: Option<std::net::IpAddr>) -> Self {
        self.peer_overlay_ip = ip;
        self.sftp.peer_overlay_ip = ip;
        self
    }

    pub fn with_local_kwg_endpoint(
        mut self,
        endpoint: Option<(String, std::net::IpAddr, std::net::IpAddr)>,
    ) -> Self {
        match endpoint {
            Some((ifname, local_ip, peer_ip)) => {
                self.sftp.local_kwg_ifname = Some(ifname);
                self.sftp.local_kwg_ip = Some(local_ip);
                self.sftp.expected_peer_kwg_ip = Some(peer_ip);
            }
            None => {
                self.sftp.local_kwg_ifname = None;
                self.sftp.local_kwg_ip = None;
                self.sftp.expected_peer_kwg_ip = None;
            }
        }
        self
    }

    pub(crate) fn with_bulk_disabled(
        mut self,
        flag: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    ) -> Self {
        self.sftp.bulk_disabled = flag;
        self
    }

    pub(crate) fn with_bulk_v2_disabled(
        mut self,
        flag: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    ) -> Self {
        self.sftp.bulk_v2_disabled = flag;
        self
    }

    pub(crate) fn with_bulk_v3_grant(
        mut self,
        allowed: bool,
        max_lanes: Option<u8>,
        session_ref: Option<String>,
        disabled_flag: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    ) -> Self {
        if allowed && session_ref.is_some() {
            self.sftp.bulk_v3_max_lanes = max_lanes;
            self.sftp.bulk_v3_session_ref = session_ref;
        } else {
            self.sftp.bulk_v3_max_lanes = None;
            self.sftp.bulk_v3_session_ref = None;
        }
        self.sftp.bulk_v3_disabled = disabled_flag;
        self
    }
}

/// Seam abstracting SFTP session establishment so real-transport fault-injection
/// tests can inject disconnects mid-stream without needing a MeshHarbor server.
#[async_trait]
pub trait SftpConnector: Send + Sync {
    fn target_scope(&self) -> &str {
        "default"
    }

    fn pinned_node_id(&self) -> Option<&str> {
        None
    }

    fn pinned_host_pubkey_openssh(&self) -> Option<String> {
        None
    }

    fn pinned_transport_name(&self) -> Option<&'static str> {
        None
    }

    /// Whether this connector supports opening additional independent sessions
    /// concurrently via [`Self::connect_extra`] using already-pinned target identity.
    fn supports_concurrent_extra(&self) -> bool {
        false
    }

    /// Optional hard cap on total simultaneous SFTP sessions for this
    /// connector (e.g., `Some(1)` for isolated SuperadminBridge transfers).
    fn max_sessions(&self) -> Option<usize> {
        None
    }

    async fn connect(&mut self) -> std::result::Result<ConnectedSftp, ConnectFailure>;

    async fn connect_extra(&self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
        Err(ConnectFailure::Fatal(anyhow!(
            "concurrent extra sessions unsupported by this connector"
        )))
    }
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
            tunnel_core::tcp_perf::tune_tcp_stream(&stream, false);
            Ok(Box::new(stream) as Box<dyn OverlayStream>)
        }
        None => {
            let stream = tokio::net::TcpStream::connect((address, port))
                .await
                .with_context(|| format!("connecting to {address}:{port}"))?;
            tunnel_core::tcp_perf::tune_tcp_stream(&stream, false);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpTransportMode {
    Overlay,
    SuperadminBridge,
}

pub(crate) struct MeshHarborSftpConnector {
    device: String,
    session_secs: u64,
    /// Pinned resolved device ID (`node_id`) after first successful verification
    /// so retries never re-resolve a mutable display name onto a different host.
    pinned_node: Option<String>,
    /// Pinned transport mode (`Overlay` vs `SuperadminBridge`). Never downgraded
    /// from `SuperadminBridge` to `Overlay` across reconnects.
    pinned_transport: Option<CpTransportMode>,
    /// Pinned SSH host public key across every reconnect attempt.
    pinned_host_key: Option<PublicKey>,
    /// Shared TTL-decaying session-scoped circuit breaker toggled if direct kernel-overlay
    /// bulk TCP dials fail (e.g., strict host firewall), automatically probing recovery after cooldown.
    bulk_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    /// Independent TTL-decaying circuit breaker for kernel WireGuard fast-lane (`bulk-channel-v2`,
    /// `100.126.x.y`) so a v2 failure falls back cleanly to v1 (`100.65.x.y`) and probes recovery later.
    bulk_v2_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    /// Independent TTL-decaying circuit breaker for HarborFabric split-TCP trunk (`bulk-channel-v3`)
    /// toggled ONLY on authorized transport-unavailability errors and auto-healing after cooldown.
    bulk_v3_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
}

impl MeshHarborSftpConnector {
    pub(crate) fn new(device: String, session_secs: u64) -> Self {
        Self {
            device,
            session_secs,
            pinned_node: None,
            pinned_transport: None,
            pinned_host_key: None,
            bulk_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
            bulk_v2_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
            bulk_v3_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
        }
    }

    pub(crate) fn with_pinned(
        device: String,
        session_secs: u64,
        pinned_node: Option<String>,
        pinned_host_pubkey_openssh: Option<String>,
        pinned_transport: Option<&str>,
    ) -> Result<Self> {
        let pinned_host_key = match pinned_host_pubkey_openssh {
            Some(ref s) => Some(
                PublicKey::from_openssh(s.trim())
                    .context("parsing pinned SSH host public key from job journal")?,
            ),
            None => None,
        };
        let pinned_transport = match pinned_transport {
            Some("superadmin_bridge") => Some(CpTransportMode::SuperadminBridge),
            Some("overlay") => Some(CpTransportMode::Overlay),
            _ => None,
        };
        Ok(Self {
            device,
            session_secs,
            pinned_node,
            pinned_transport,
            pinned_host_key,
            bulk_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
            bulk_v2_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
            bulk_v3_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn establish_sftp_session(
        address: &str,
        port: u16,
        socks_port: Option<u16>,
        grant_kwg: (Option<String>, Option<String>, Option<String>),
        grant_bulk_v3: (bool, Option<u8>, Option<String>),
        key: PrivateKey,
        expected_host_key: PublicKey,
        bulk_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
        bulk_v2_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
        bulk_v3_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
    ) -> std::result::Result<ConnectedSftp, ConnectFailure> {
        let mismatch = Arc::new(AtomicBool::new(false));
        let peer_overlay_ip = if socks_port.is_none() {
            address
                .parse::<std::net::IpAddr>()
                .ok()
                .map(canonical_ip)
                .filter(|ip| is_mesh_overlay_ip(*ip))
        } else {
            None
        };
        let local_kwg_endpoint = if socks_port.is_none() {
            validate_grant_kwg_endpoint(
                peer_overlay_ip,
                grant_kwg.0.as_deref(),
                grant_kwg.1.as_deref(),
                grant_kwg.2.as_deref(),
            )
        } else {
            None
        };
        let setup_fut = async {
            let stream = dial_target(address, port, socks_port)
                .await
                .map_err(ConnectFailure::Transient)?;

            let handler = PinnedHostKey {
                expected: expected_host_key.clone(),
                mismatch: mismatch.clone(),
            };
            let config = Arc::new(build_ssh_client_config(cp::args::is_constrained_host()));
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

            Ok(ConnectedSftp::new(sftp, Some(Box::new(PostAuthKeepaliveGuard::spawn(handle))))
                .with_peer_overlay_ip(peer_overlay_ip)
                .with_local_kwg_endpoint(local_kwg_endpoint)
                .with_bulk_disabled(bulk_disabled)
                .with_bulk_v2_disabled(bulk_v2_disabled)
                .with_bulk_v3_grant(
                    grant_bulk_v3.0,
                    grant_bulk_v3.1,
                    grant_bulk_v3.2,
                    bulk_v3_disabled,
                ))
        };

        match tokio::time::timeout(CONNECT_TIMEOUT, setup_fut).await {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(ConnectFailure::Transient(anyhow!(
                "SSH/SFTP session setup timed out after {}s",
                CONNECT_TIMEOUT.as_secs()
            ))),
        }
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

    fn pinned_transport_name(&self) -> Option<&'static str> {
        match self.pinned_transport {
            Some(CpTransportMode::SuperadminBridge) => Some("superadmin_bridge"),
            Some(CpTransportMode::Overlay) => Some("overlay"),
            None => None,
        }
    }

    fn supports_concurrent_extra(&self) -> bool {
        self.pinned_node.is_some()
            && self.pinned_host_key.is_some()
            && self.pinned_transport != Some(CpTransportMode::SuperadminBridge)
    }

    fn max_sessions(&self) -> Option<usize> {
        (self.pinned_transport == Some(CpTransportMode::SuperadminBridge)).then_some(1)
    }

    async fn connect(&mut self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
        let (node, deferred_target) = if let Some(ref pinned) = self.pinned_node {
            (pinned.clone(), None)
        } else {
            let target = localclient::ssh_target(&self.device).await.map_err(|e| {
                let msg = e.to_string();
                if is_fatal_grant_error(&msg) {
                    ConnectFailure::Fatal(e)
                } else {
                    ConnectFailure::Transient(e)
                }
            })?;
            let resolved_node = target.node.clone();
            // Pin the resolved selector immediately; for cross-tenant targets
            // that pass verbatim to the server, we overwrite this with the
            // server-attested immutable `<tenant_id>/<device_id>` below before
            // dialing any transport. Overlay SOCKS validation is deferred until
            // after `ssh_session` tells us whether this target rides an
            // isolated Superadmin Bridge vs the same-org overlay.
            self.pinned_node = Some(resolved_node.clone());
            (resolved_node, Some(target))
        };

        let validated = self
            .obtain_validated_grant(&node, self.pinned_transport, self.pinned_host_key.as_ref())
            .await?;

        // Commit immutable target identity, transport mode, and host public key
        // BEFORE any network dial (bridge listener, overlay SOCKS, or SSH
        // handshake) so a transient dial failure on attempt 1 can NEVER drift
        // onto a renamed host, accept a different host key, or downgrade
        // SuperadminBridge to Overlay on retry.
        match &validated {
            ValidatedGrant::SuperadminBridge {
                expected_host_key,
                immutable_node,
                ..
            } => {
                if !immutable_node.is_empty() {
                    self.pinned_node = Some(immutable_node.clone());
                }
                if self.pinned_transport.is_none() {
                    self.pinned_transport = Some(CpTransportMode::SuperadminBridge);
                }
                if self.pinned_host_key.is_none() {
                    self.pinned_host_key = Some(expected_host_key.clone());
                }
            }
            ValidatedGrant::Overlay {
                expected_host_key, ..
            } => {
                if self.pinned_transport.is_none() {
                    self.pinned_transport = Some(CpTransportMode::Overlay);
                }
                if self.pinned_host_key.is_none() {
                    self.pinned_host_key = Some(expected_host_key.clone());
                }
            }
        }

        self.dial_validated_grant(validated, deferred_target.as_ref())
            .await
    }

    async fn connect_extra(&self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
        let Some(ref node) = self.pinned_node else {
            return Err(ConnectFailure::Fatal(anyhow!(
                "connect_extra called before primary target identity was pinned"
            )));
        };
        let Some(ref pinned_key) = self.pinned_host_key else {
            return Err(ConnectFailure::Fatal(anyhow!(
                "connect_extra called before host public key was pinned"
            )));
        };
        if self.pinned_transport == Some(CpTransportMode::SuperadminBridge) {
            return Err(ConnectFailure::Fatal(anyhow!(
                "superadmin bridge SFTP concurrency is capped to 1 session"
            )));
        }
        let validated = self
            .obtain_validated_grant(node, self.pinned_transport, Some(pinned_key))
            .await?;
        self.dial_validated_grant(validated, None).await
    }
}

enum ValidatedGrant {
    SuperadminBridge {
        key: PrivateKey,
        public_openssh: String,
        host_pubkey: String,
        expected_host_key: PublicKey,
        bridge: tunnel_core::localapi::LocalSharedSshBridge,
        immutable_node: String,
    },
    Overlay {
        key: PrivateKey,
        expected_host_key: PublicKey,
        address: String,
        port: u16,
        kwg: (Option<String>, Option<String>, Option<String>),
        bulk_v3: (bool, Option<u8>, Option<String>),
    },
}

impl MeshHarborSftpConnector {
    async fn obtain_validated_grant(
        &self,
        node: &str,
        pinned_transport: Option<CpTransportMode>,
        pinned_host_key: Option<&PublicKey>,
    ) -> std::result::Result<ValidatedGrant, ConnectFailure> {
        let key: PrivateKey = mint_session_key()
            .context("minting a session key")
            .map_err(ConnectFailure::Fatal)?;
        let public_openssh = key
            .public_key()
            .to_openssh()
            .context("encoding the session public key")
            .map_err(ConnectFailure::Fatal)?;

        let grant = localclient::ssh_session(node, &public_openssh, self.session_secs)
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

        let Some(host_pubkey) = grant.host_pubkey else {
            return Err(ConnectFailure::Fatal(anyhow!(
                "{} has not published an SSH host key, so this connection cannot be verified.",
                self.device
            )));
        };

        let expected_host_key = PublicKey::from_openssh(host_pubkey.trim())
            .context("parsing target SSH host public key")
            .map_err(ConnectFailure::Fatal)?;
        if let Some(pinned_key) = pinned_host_key
            && expected_host_key.key_data() != pinned_key.key_data()
        {
            return Err(ConnectFailure::Fatal(anyhow!(
                "HOST KEY CHANGED across reconnect — refusing to resume transfer on {}",
                self.device
            )));
        }

        if let Some(bridge) = grant.shared_bridge {
            match bridge.kind {
                tunnel_core::localapi::LocalSshBridgeKind::Share => {
                    return Err(ConnectFailure::Fatal(anyhow!(
                        "{} is a cross-account shared device; `mh cp` over SFTP is not supported on shared devices (use Web/Desktop Files or `mh ssh`)",
                        self.device
                    )));
                }
                tunnel_core::localapi::LocalSshBridgeKind::Superadmin => {
                    if pinned_transport == Some(CpTransportMode::Overlay) {
                        return Err(ConnectFailure::Fatal(anyhow!(
                            "transport changed from overlay to superadmin bridge on {} — refusing",
                            self.device
                        )));
                    }
                    let immutable_node = match bridge
                        .target_tenant_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(tid) if !bridge.device_id.trim().is_empty() => {
                            format!("{tid}/{}", bridge.device_id.trim())
                        }
                        _ => bridge.device_id.trim().to_string(),
                    };
                    return Ok(ValidatedGrant::SuperadminBridge {
                        key,
                        public_openssh,
                        host_pubkey,
                        expected_host_key,
                        bridge,
                        immutable_node,
                    });
                }
            }
        }

        // NEVER silently downgrade a pinned SuperadminBridge transfer to Overlay.
        if pinned_transport == Some(CpTransportMode::SuperadminBridge) {
            return Err(ConnectFailure::Fatal(anyhow!(
                "refusing to downgrade pinned superadmin bridge transport to overlay on {}",
                self.device
            )));
        }

        let (address, port) = match (grant.address, grant.port) {
            (Some(a), Some(p)) => (a, p),
            _ => {
                return Err(ConnectFailure::Fatal(anyhow!(
                    "the server did not say where to dial and gave no reason"
                )));
            }
        };

        Ok(ValidatedGrant::Overlay {
            key,
            expected_host_key,
            address,
            port,
            kwg: (grant.kwg_ifname, grant.kwg_local_ip, grant.kwg_peer_ip),
            bulk_v3: (
                grant.bulk_v3_allowed,
                grant.bulk_v3_max_lanes,
                grant.bulk_v3_session_ref,
            ),
        })
    }

    async fn dial_validated_grant(
        &self,
        validated: ValidatedGrant,
        deferred_target: Option<&localclient::SshTarget>,
    ) -> std::result::Result<ConnectedSftp, ConnectFailure> {
        match validated {
            ValidatedGrant::SuperadminBridge {
                key,
                public_openssh,
                host_pubkey,
                expected_host_key,
                bridge,
                ..
            } => {
                let (addr, bridge_guard) = crate::share_sshcmd::open_bridge_listener(
                    &host_pubkey,
                    bridge,
                    &public_openssh,
                    0,
                )
                .await
                .map_err(ConnectFailure::Transient)?;
                let conn = Self::establish_sftp_session(
                    "127.0.0.1",
                    addr.port(),
                    None,
                    (None, None, None),
                    (false, None, None),
                    key,
                    expected_host_key,
                    self.bulk_disabled.clone(),
                    self.bulk_v2_disabled.clone(),
                    self.bulk_v3_disabled.clone(),
                )
                .await
                .map_err(|failure| match failure {
                    ConnectFailure::Transient(e)
                        if e.to_string().contains("request sftp subsystem")
                            || e.to_string().contains("initialize SFTP session") =>
                    {
                        ConnectFailure::Fatal(anyhow!(
                            "{} refused SFTP over the isolated superadmin bridge — upgrade the target MeshHarbor agent to 9.6.0+ ({e})",
                            self.device
                        ))
                    }
                    other => other,
                })?;
                Ok(conn.with_bridge_guard(bridge_guard))
            }
            ValidatedGrant::Overlay {
                key,
                expected_host_key,
                address,
                port,
                kwg,
                bulk_v3,
            } => {
                let socks_port = if let Some(target) = deferred_target {
                    target.require_overlay_socks()
                } else {
                    localclient::overlay_socks_port().await
                }
                .map_err(|e| {
                    let msg = e.to_string();
                    if is_fatal_grant_error(&msg) {
                        ConnectFailure::Fatal(e)
                    } else {
                        ConnectFailure::Transient(e)
                    }
                })?;

                Self::establish_sftp_session(
                    &address,
                    port,
                    socks_port,
                    kwg,
                    bulk_v3,
                    key,
                    expected_host_key,
                    self.bulk_disabled.clone(),
                    self.bulk_v2_disabled.clone(),
                    self.bulk_v3_disabled.clone(),
                )
                .await
            }
        }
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
    let mut h = FastSha256::new();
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
    } else if dir.ends_with('/') || dir.ends_with('\\') {
        format!("{dir}{name}")
    } else if dir.contains('\\') && !dir.contains('/') {
        format!("{dir}\\{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Split a remote path (Unix `/` or Windows `\`, including drive roots `C:\file.bin`
/// and mixed separators) into `(parent, leaf_name)`.
pub(crate) fn remote_parent_and_name(path: &str) -> (&str, &str) {
    // Preserve bare root `/` or Windows drive root `C:\` / `C:/`.
    let trimmed = if path == "/" {
        return ("/", "");
    } else if path.len() == 3
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
        && matches!(path.as_bytes()[2], b'/' | b'\\')
    {
        return (path, "");
    } else {
        path.trim_end_matches(['/', '\\'])
    };
    if trimmed.is_empty() {
        return (if path.starts_with('/') { "/" } else { "" }, "");
    }
    match trimmed.rfind(['/', '\\']) {
        Some(0) => {
            let sep = &trimmed[..1];
            (sep, &trimmed[1..])
        }
        Some(idx) => {
            let parent = &trimmed[..idx];
            let name = &trimmed[idx + 1..];
            // Windows drive root (`C:\file.bin` -> parent `"C:\\"`, name `"file.bin"`).
            if parent.len() == 2
                && parent.as_bytes()[0].is_ascii_alphabetic()
                && parent.as_bytes()[1] == b':'
            {
                (&trimmed[..=idx], name)
            } else {
                (parent, name)
            }
        }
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
#[derive(Clone)]
pub(crate) struct LocalLockGuard {
    file: Arc<tokio::sync::Mutex<std::fs::File>>,
}

impl LocalLockGuard {
    // A running spawn_blocking cannot be cancelled. Hold the destination lock
    // until the write finishes and refuse a retry that could race its rename.
    fn begin_checkpoint(&self) -> Result<tokio::sync::OwnedMutexGuard<std::fs::File>> {
        Arc::clone(&self.file)
            .try_lock_owned()
            .map_err(|_| anyhow!("previous download checkpoint is still writing"))
    }

    pub(crate) fn acquire(lock_path: &Path) -> Result<Self> {
        let file = open_local_private_no_follow(lock_path, true, true, true)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                file: Arc::new(tokio::sync::Mutex::new(file)),
            }),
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

/// Atomically write + `sync_all()` + rename a private metadata/intent file inside
/// `stage` and `fsync` the stage directory so crashes never leave a truncated sidecar
/// (P1-1 / P1-7).
pub(crate) fn write_private_atomic_in_stage(
    stage: &PinnedStageDir,
    leaf: &str,
    bytes: &[u8],
) -> Result<()> {
    let tmp_leaf = format!(".{leaf}.tmp.{:016x}", rand::random::<u64>());
    let mut f = stage.open_private_file(&tmp_leaf, false, true, true)?;
    let write_res = (|| -> Result<()> {
        f.write_all(bytes)
            .with_context(|| format!("writing {}", stage.path.join(&tmp_leaf).display()))?;
        f.sync_all()
            .with_context(|| format!("fsync {}", stage.path.join(&tmp_leaf).display()))?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        stage.unlink_leaf(&tmp_leaf);
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let c_tmp = CString::new(tmp_leaf.as_bytes()).map_err(|_| anyhow!("NUL in tmp leaf"))?;
        let c_dst = CString::new(leaf.as_bytes()).map_err(|_| anyhow!("NUL in target leaf"))?;
        if unsafe { libc::renameat(stage.fd, c_tmp.as_ptr(), stage.fd, c_dst.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            stage.unlink_leaf(&tmp_leaf);
            return Err(err).with_context(|| {
                format!(
                    "atomic renameat {} -> {}",
                    stage.path.join(&tmp_leaf).display(),
                    stage.path.join(leaf).display()
                )
            });
        }
        if unsafe { libc::fsync(stage.fd) } != 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw != libc::EINVAL
                && raw != libc::EROFS
                && raw != libc::EOPNOTSUPP
                && raw != libc::ENOSYS
            {
                return Err(err)
                    .with_context(|| format!("fsync stage dir {}", stage.path.display()));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let tmp_path = stage.path.join(&tmp_leaf);
        let final_path = stage.path.join(leaf);
        if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
            stage.unlink_leaf(&tmp_leaf);
            return Err(e).with_context(|| {
                format!("atomic rename {} -> {}", tmp_path.display(), final_path.display())
            });
        }
    }
    Ok(())
}

fn write_private_meta_in_stage(
    stage: &PinnedStageDir,
    leaf: &str,
    meta: &DownloadMeta,
) -> Result<()> {
    let bytes = serde_json::to_vec(meta).context("serializing download meta")?;
    write_private_atomic_in_stage(stage, leaf, &bytes)
}

/// Offload synchronous metadata file write + `sync_all()` onto Tokio's blocking
/// pool so async worker threads are never blocked by disk fsync latency.
pub(crate) async fn write_private_meta_in_stage_async(
    lock: &LocalLockGuard,
    stage: Arc<PinnedStageDir>,
    leaf: &'static str,
    meta: DownloadMeta,
) -> Result<()> {
    let checkpoint = lock.begin_checkpoint()?;
    tokio::task::spawn_blocking(move || {
        let _checkpoint = checkpoint;
        write_private_meta_in_stage(&stage, leaf, &meta)
    })
        .await
        .map_err(|e| anyhow!("join download meta checkpoint task: {e}"))?
}

/// Stream-hash `[0, prefix_len)` directly through an ALREADY-OPEN local handle.
fn hash_handle_prefix(
    f: &mut std::fs::File,
    prefix_len: u64,
    label: &Path,
) -> Result<(String, FastSha256)> {
    f.seek(SeekFrom::Start(0))?;
    let mut hasher = FastSha256::new();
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
    let mut hasher = FastSha256::new();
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

/// Pinned local source file identity (`dev`/`ino`/`len`/`mtime`) used to guarantee
/// prefix hashing, streaming, and pre-commit verification operate on the exact same
/// unmodified inode (P1-9).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PinnedLocalIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: Option<SystemTime>,
}

impl PinnedLocalIdentity {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (dev, ino) = (0u64, 0u64);
        Self {
            dev,
            ino,
            len: meta.len(),
            mtime: meta.modified().ok(),
        }
    }
}

/// Stream-hash `[0, prefix_len)` directly from an already-open pinned local file handle,
/// returning `(hex_digest, running_hasher)` with zero path-reopen TOCTOU (P1-9).
fn hash_open_file_prefix(
    f: &mut std::fs::File,
    path: &Path,
    prefix_len: u64,
) -> Result<(String, FastSha256)> {
    f.seek(SeekFrom::Start(0))
        .with_context(|| format!("seeking pinned local file {} to 0", path.display()))?;
    let mut hasher = FastSha256::new();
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
/// (never mutating shared SFTP session timeout state), falling back to pipelined
/// streaming SFTP reads ONLY on `StatusCode::OpUnsupported` (legacy servers).
///
/// **CRITICAL**: NEVER fall back from `SftpError::Timeout` to re-downloading the
/// entire file over SFTP! Propagate `Timeout` as a transient error so callers can
/// retry or use 4 MiB BLAKE3 `chunk-tree@meshharbor.net` verification without
/// wiping/re-downloading a 99%-complete file.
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
        cp::args::default_concurrency(),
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
    pub streams: cp::args::StreamsSpec,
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
    let ledger = cp::ledger::open_default_cp_ledger().ok();
    upload_with_connector_and_ledger(
        connector,
        local_src,
        remote_dst_raw,
        max_retries,
        quiet,
        backoff_ms,
        ledger.as_ref(),
    )
    .await
}

pub(crate) async fn upload_with_connector_and_ledger<C: SftpConnector>(
    connector: &mut C,
    local_src: &Path,
    remote_dst_raw: &str,
    max_retries: usize,
    quiet: bool,
    backoff_ms: &[u64],
    ledger: Option<&meshharbor_node_core::transfer_v2::TransferLedger>,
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

    let mtime_ns = initial_mtime
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    let src_canonical = local_src.to_string_lossy().to_string();
    let src_fingerprint = cp::ledger::compute_src_fingerprint(&src_canonical, total_size, mtime_ns);
    let scope_for_lookup = connector.target_scope().to_string();
    let lookup_key = cp::ledger::build_lookup_key(
        meshharbor_node_core::transfer_v2::TransferDirection::Upload,
        &scope_for_lookup,
        "default",
        src_fingerprint.clone(),
        remote_dst_raw,
    );
    let resumed_record = ledger.and_then(|l| l.find_resumable(&lookup_key).ok().flatten());
    let transfer_id = resumed_record
        .as_ref()
        .map(|r| r.transfer_id)
        .unwrap_or_else(meshharbor_node_core::transfer_v2::TransferId::generate);

    let mut state = UploadFileState {
        scope: scope_for_lookup.clone(),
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
        concurrency: cp::args::default_concurrency(),
        streams: cp::args::StreamsSpec::Auto,
        bw: None,
        remote_dst_raw: remote_dst_raw.to_string(),
        initial_resumed_from: None,
        active_remote_part: resumed_record.as_ref().and_then(|r| r.stage_path.clone()),
        active_remote_uid: None,
        known_contiguous_offset: resumed_record
            .as_ref()
            .filter(|r| r.bytes_completed > 0)
            .map(|r| r.bytes_completed),
        computed_sha256: None,
        resumed_from_journal: resumed_record
            .as_ref()
            .is_some_and(|r| r.stage_path.is_some()),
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
                    if let Some(ref l) = ledger {
                        let _ = cp::ledger::persist_paused_transfer(
                            l,
                            transfer_id,
                            meshharbor_node_core::transfer_v2::TransferDirection::Upload,
                            &scope_for_lookup,
                            "default",
                            &src_canonical,
                            &src_fingerprint,
                            remote_dst_raw,
                            state.active_remote_part.clone(),
                            total_size,
                            [0u8; 32],
                            Vec::new(),
                            state.known_contiguous_offset.unwrap_or(0),
                            Some(e.to_string()),
                        );
                    }
                    return Err(e.context(format!(
                        "upload paused after maximum reconnect attempts (resume with: mh cp resume {})",
                        transfer_id.short_hex()
                    )));
                }
                continue;
            }
        };
        state.scope = connector.target_scope().to_string();

        match upload_file_over_session(&conn.sftp, &mut state, None).await {
            Ok((bytes, sha256_hex)) => {
                let _ = conn.sftp.close_session();
                if let Some(ref l) = ledger {
                    let _ = cp::ledger::mark_transfer_committed(l, &transfer_id, bytes);
                }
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
                    // NEVER delete remote `.stage` on retry exhaustion! Persist `Paused`
                    // state in Client A's `TransferLedger` so repeat `mh cp` or
                    // `mh cp resume <id>` continues directly from the preserved `.stage`.
                    if let Some(ref l) = ledger {
                        let _ = cp::ledger::persist_paused_transfer(
                            l,
                            transfer_id,
                            meshharbor_node_core::transfer_v2::TransferDirection::Upload,
                            &state.scope,
                            "default",
                            &src_canonical,
                            &src_fingerprint,
                            remote_dst_raw,
                            state.active_remote_part.clone(),
                            total_size,
                            [0u8; 32],
                            Vec::new(),
                            state.known_contiguous_offset.unwrap_or(0),
                            Some(e.to_string()),
                        );
                    }
                    return Err(e.context(format!(
                        "upload paused after exceeding max retries; remote .stage preserved (resume with: mh cp resume {})",
                        transfer_id.short_hex()
                    )));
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
    upload_file_over_session_with_checkpoint(sftp, state, progress, |_, _, _| async { Ok(()) })
        .await
}

pub(crate) async fn upload_file_over_session_with_checkpoint<F, Fut>(
    sftp: &SftpClient,
    state: &mut UploadFileState,
    progress: Option<(&cp::progress::ProgressTracker, usize)>,
    mut on_checkpoint: F,
) -> std::result::Result<(u64, String), TransferAttemptErr>
where
    F: FnMut(String, Option<u32>, u64) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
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
    // On cross-process resume (`resumed_from_journal == true`), `active_remote_uid`
    // starts `None` until we inspect the private `0700` staging directory's UID.
    if let Some(ref existing_part) = state.active_remote_part {
        let mut expected_uid = state.active_remote_uid;
        if expected_uid.is_none() && state.resumed_from_journal {
            let (existing_stage_dir, _) = remote_parent_and_name(existing_part);
            if let Ok(dmeta) = sftp.lstat(existing_stage_dir).await
                && is_remote_private_dir(&dmeta, None)
            {
                expected_uid = dmeta.uid;
            }
        }
        let still_swap_safe = sftp
            .lstat(&canon_parent)
            .await
            .ok()
            .is_some_and(|pm| is_remote_parent_swap_safe(&pm, expected_uid));
        if !still_swap_safe {
            state.run_id = generate_run_id();
            state.active_remote_part = None;
            state.known_contiguous_offset = None;
        } else if state.active_remote_uid.is_none() {
            state.active_remote_uid = expected_uid;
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

    // P1-9: Open the local source file ONCE before prefix verification and streaming,
    // pinning its `(dev, ino, len, mtime)` handle identity so prefix hashing, streaming,
    // and pre-commit verification operate strictly on the exact same unmodified inode!
    let mut local_file = tokio::fs::File::open(&state.local_src)
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("open local source: {e}")))?;
    let opened_local_meta = local_file
        .metadata()
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("fstat local source: {e}")))?;
    if !opened_local_meta.is_file() {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "local source {} is no longer a regular file",
            state.local_src.display()
        )));
    }
    let pinned_local_id = PinnedLocalIdentity::from_metadata(&opened_local_meta);
    if pinned_local_id.len != total_size
        || (state.initial_mtime.is_some() && pinned_local_id.mtime != state.initial_mtime)
    {
        return Err(TransferAttemptErr::Fatal(anyhow!(
            "local source file {} changed before upload started — aborted",
            state.local_src.display()
        )));
    }

    let mut resume_offset: u64 = 0;
    let mut stream_hasher = FastSha256::new();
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

            let mut rlen = target_rlen;
            let mut valid_resume = false;
            if rlen > 0 && rlen <= total_size {
                // Fast-path 4 MiB BLAKE3 chunk-tree verification when peer advertises
                // `chunk-tree@meshharbor.net` (avoids slow single-hash O(N) timeouts and
                // pinpoints the exact largest verified chunk prefix if any tail diverged).
                if sftp.has_chunk_tree
                    && parent_swap_safe
                    && rlen >= meshharbor_node_core::transfer_v2::TRANSFER_CHUNK_SIZE as u64
                    && let Ok(remote_chunks) = sftp
                        .chunk_tree_file(
                            &remote_part,
                            meshharbor_node_core::transfer_v2::TRANSFER_CHUNK_SIZE as u32,
                            rlen,
                        )
                        .await
                {
                    let local_path_for_tree = state.local_src.clone();
                    if let Ok(Ok(local_manifest)) = tokio::task::spawn_blocking(move || {
                        cp::ledger::compute_local_chunk_tree(&local_path_for_tree, false)
                    })
                    .await
                    {
                        let (_bm, chunk_contiguous) =
                            cp::ledger::diff_chunk_tree_hashes(&local_manifest, &remote_chunks);
                        let verified_prefix = chunk_contiguous.min(rlen);
                        if verified_prefix < rlen {
                            // Truncate back to the exact verified 4 MiB chunk boundary rather
                            // than throwing away the whole file!
                            if truncate_verified_remote_handle(
                                sftp,
                                &h,
                                &remote_part,
                                state.active_remote_uid,
                                verified_prefix,
                                "truncate diverged remote tail to verified BLAKE3 chunk boundary",
                            )
                            .await
                            .is_ok()
                            {
                                rlen = verified_prefix;
                            }
                        }
                    }
                }
            }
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
                // P1-9: Hash `[0..rlen)` directly from the pinned open `local_file` handle
                // (never reopening `state.local_src` by mutable pathname!).
                let mut prefix_std = local_file
                    .try_clone()
                    .await
                    .map_err(|e| TransferAttemptErr::Fatal(anyhow!("clone pinned local source: {e}")))?
                    .into_std()
                    .await;
                let local_src_display = state.local_src.clone();
                let (local_prefix_sha, local_prefix_hasher) = tokio::task::spawn_blocking(move || {
                    hash_open_file_prefix(&mut prefix_std, &local_src_display, rlen)
                })
                .await
                .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join local prefix hash: {e}")))?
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

    // Persist remote staging path + verified initial offset BEFORE streaming starts
    // so an abrupt process kill mid-upload leaves a durable journal entry and `--resume`
    // reuses the existing staging dir instead of failing `mkdir`.
    if let Err(e) =
        on_checkpoint(remote_part.clone(), state.active_remote_uid, resume_offset).await
    {
        let _ = sftp.close_handle(&handle).await;
        return Err(TransferAttemptErr::Fatal(e));
    }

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

    // 3. Resolve target attributes BEFORE streaming so V3 receives the real destination
    //    path & attributes for §4.5 Step 6–12 commit-intent + atomic rename (P0-1)!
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

    // Seek our pinned `local_file` FD to `resume_offset` and stream remaining bytes!
    local_file
        .seek(SeekFrom::Start(resume_offset))
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("seek pinned local source: {e}")))?;

    let use_compress = state.compress
        && !cp::filters::is_already_compressed_path(&state.local_src.to_string_lossy());
    let cp_part = remote_part.clone();
    let cp_uid = state.active_remote_uid;
    let mut bulk_upload_cp = |acked: u64| on_checkpoint(cp_part.clone(), cp_uid, acked);

    // P0-1 + P1-9: Pass real commit target + pre-END pinned-handle identity verifier to V3!
    let v3_commit_target = Some(cp::bulk_v3_client::V3UploadCommitTarget {
        dest_path: remote_dst.clone(),
        mode: target_perms.unwrap_or(0),
        mtime_secs: preserve_mtime.map(u64::from).unwrap_or(0),
    });
    let verify_fd = local_file
        .try_clone()
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("clone pinned local source for verify: {e}")))?
        .into_std()
        .await;
    let verify_src_path = state.local_src.clone();
    let verify_expected_id = pinned_local_id.clone();
    let v3_pre_end_verify: cp::bulk_v3_client::PreEndSourceVerifyFn = Arc::new(move || {
        let fd_meta = verify_fd
            .metadata()
            .map_err(|e| format!("re-fstat pinned local source failed: {e}"))?;
        let fd_id = PinnedLocalIdentity::from_metadata(&fd_meta);
        if fd_id != verify_expected_id {
            return Err(format!(
                "pinned local source file {} changed during upload — aborted before END",
                verify_src_path.display()
            ));
        }
        let path_meta = std::fs::metadata(&verify_src_path)
            .map_err(|e| format!("re-stat local source path failed: {e}"))?;
        let path_id = PinnedLocalIdentity::from_metadata(&path_meta);
        if path_id != verify_expected_id {
            return Err(format!(
                "local source file {} was replaced or modified during upload — aborted before END",
                verify_src_path.display()
            ));
        }
        Ok(())
    });

    let mut v3_committed = false;
    let (stream_hasher, contiguous_acked, pipe_res) = match cp::pipeline::bulk_upload_range(
        sftp,
        &handle,
        &mut local_file,
        resume_offset,
        total_size,
        stream_hasher,
        state.streams,
        use_compress,
        state.bw.as_ref(),
        v3_commit_target,
        Some(v3_pre_end_verify),
        &mut v3_committed,
        progress,
        &mut bulk_upload_cp,
    )
    .await
    {
        cp::pipeline::BulkAttemptOutcome::Ran(res) => res,
        cp::pipeline::BulkAttemptOutcome::FallbackToSftp(returned_hasher) => {
            cp::pipeline::pipelined_upload_range(
                sftp,
                &handle,
                &mut local_file,
                resume_offset,
                total_size,
                returned_hasher,
                state.concurrency,
                use_compress,
                state.bw.as_ref(),
                progress,
            )
            .await
        }
    };
    state.known_contiguous_offset = Some(contiguous_acked);
    if let Err(err) = pipe_res {
        let _ = sftp.close_handle(&handle).await;
        return Err(err);
    }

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
    state.computed_sha256 = Some(combined_sha.clone());

    if v3_committed {
        // Destination Upload Transfer Owner already executed §4.5 Steps 6–12 (fchmod/futimens,
        // complete synchronized commit-intent record, staging `sync_all`, pinned-FD atomic
        // rename + parent-dir fsync, and durable `"committed"` intent update) after verifying
        // pinned staging FD size & whole-file SHA-256 against `END`. Now that `DURABLE(COMMITTED)`
        // has reached the client, close handle, remove committed intent sidecar, and remove stage dir.
        let _ = sftp.close_handle(&handle).await;
        let _ = sftp
            .remove(&format!("{remote_stage_dir}/.mh-v3-commit.intent"))
            .await;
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
        return Ok((total_size, combined_sha));
    }

    // 4. Non-V3 paths (V2/V1/SFTP): set handle-bound permissions/timestamps and fsync.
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
    // When the server advertises `commit-handle@meshharbor.net`, `commit-handle`
    // performs the single authoritative `sync_all()` + atomic rename + parent-dir
    // sync on the open handle; skip the redundant separate pre-commit `fsync`.
    if !sftp.has_commit_handle
        && let Err(e) = sftp.fsync(&handle).await
    {
        let _ = sftp.close_handle(&handle).await;
        return Err(classify_sftp(e, "fsync remote partial"));
    }

    // 5. P1-9 + Perf #2: Overlap independent remote staged SHA-256 verification CONCURRENTLY
    //    with pinned local handle identity (`dev`/`ino`/`len`/`mtime`) + whole-file SHA-256
    //    revalidation via `tokio::try_join!` BEFORE committing!
    let verify_local_fd = local_file
        .try_clone()
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("clone local source for pre-commit verify: {e}")))?
        .into_std()
        .await;
    let verify_local_path = state.local_src.clone();
    let expected_pinned_id = pinned_local_id.clone();
    let expected_combined_sha = combined_sha.clone();
    let local_verify_fut = async move {
        tokio::task::spawn_blocking(move || -> std::result::Result<(), TransferAttemptErr> {
            let mut f = verify_local_fd;
            let fd_meta = f
                .metadata()
                .map_err(|e| TransferAttemptErr::Fatal(anyhow!("re-fstat pinned local source: {e}")))?;
            let path_meta = std::fs::metadata(&verify_local_path)
                .map_err(|e| TransferAttemptErr::Fatal(anyhow!("re-stat local source: {e}")))?;
            if PinnedLocalIdentity::from_metadata(&fd_meta) != expected_pinned_id
                || PinnedLocalIdentity::from_metadata(&path_meta) != expected_pinned_id
            {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "local source file {} changed during upload — aborted without committing partial data",
                    verify_local_path.display()
                )));
            }
            let (fd_len, fd_sha) = hash_handle_sha256(&mut f).map_err(TransferAttemptErr::Fatal)?;
            if fd_len != total_size || fd_sha != expected_combined_sha {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "pinned local source {} contents changed during upload — aborted without committing",
                    verify_local_path.display()
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join local pre-commit verify: {e}")))?
    };

    let remote_verify_fut = async {
        let handle_meta = sftp
            .fstat(&handle)
            .await
            .map_err(|e| classify_sftp(e, "fstat completed remote partial"))?;
        if !is_remote_regular(&handle_meta)
            || handle_meta.size != Some(total_size)
            || (state.active_remote_uid.is_some() && handle_meta.uid != state.active_remote_uid)
        {
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "remote partial handle metadata mismatch after upload: expected size={total_size}, got {:?}",
                handle_meta.size
            )));
        }
        let remote_staged_sha = hash_verified_remote_handle_or_path(
            sftp,
            &handle,
            &remote_part,
            parent_swap_safe,
            total_size,
            "verify remote staged whole-file SHA-256",
        )
        .await?;
        Ok::<String, TransferAttemptErr>(remote_staged_sha)
    };

    let ((), remote_staged_sha) = match tokio::try_join!(local_verify_fut, remote_verify_fut) {
        Ok(pair) => pair,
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
    const READBACK_BUF_SIZE: usize = 256 * 1024;
    f.seek(SeekFrom::Start(0))?;
    let mut hasher = FastSha256::new();
    let mut buf = vec![0u8; READBACK_BUF_SIZE];
    let mut total = 0u64;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok((total, hex::encode(hasher.finalize())))
}

const LOCAL_COMMIT_INTENT_LEAF: &str = ".mh-local-commit.intent";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct LocalCommitIntentRecord {
    status: String,
    staging_path: String,
    destination_path: String,
    file_length: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    whole_sha256: Option<String>,
    staging_dev: u64,
    staging_ino: u64,
    orig_dest_existed: bool,
    orig_dest_dev: u64,
    orig_dest_ino: u64,
    orig_dest_size: u64,
    #[serde(default)]
    orig_dest_mtime_secs: i64,
    #[serde(default)]
    orig_dest_mtime_nanos: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalIntentReconcileOutcome {
    /// Destination already matches the staged `(dev, ino, file_length, whole_sha256)`.
    /// Destination parent directory was `fsync`'d and the stale intent record was cleaned up.
    AlreadyCommitted { size: u64, sha256: String },
    /// Destination still matches the exact original pre-commit state, so retrying is safe.
    SafeToRetry,
    /// Destination diverged concurrently or intent is corrupt/mismatched: fail closed and
    /// preserve `.mh-local-commit.intent` without overwriting the destination!
    OutcomeUnknown(String),
}

fn metadata_mtime_parts(meta: &std::fs::Metadata) -> (i64, u32) {
    match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                (-(d.as_secs() as i64), d.subsec_nanos())
            }
        },
        Err(_) => (0, 0),
    }
}

fn fsync_local_dest_parent(local_dst: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let dst_parent = local_dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let c_parent = CString::new(dst_parent.as_os_str().as_bytes())
            .map_err(|_| anyhow!("NUL in destination parent path"))?;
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
        let rc = unsafe { libc::fsync(dir_fd) };
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(dir_fd);
        }
        if rc != 0 {
            let raw = err.raw_os_error().unwrap_or(0);
            if raw != libc::EINVAL
                && raw != libc::EROFS
                && raw != libc::EOPNOTSUPP
                && raw != libc::ENOSYS
            {
                return Err(err).with_context(|| {
                    format!(
                        "fsync destination parent directory {} during intent reconciliation",
                        dst_parent.display()
                    )
                });
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = local_dst;
    }
    Ok(())
}

/// Inspect and reconcile any pre-existing `.mh-local-commit.intent` inside `stage` BEFORE
/// creating/overwriting staging files or retrying an atomic local commit (P1-7).
pub(crate) fn reconcile_local_commit_intent(
    stage: &PinnedStageDir,
    expected_dst: &Path,
) -> Result<Option<LocalIntentReconcileOutcome>> {
    let f = match stage.open_private_file(LOCAL_COMMIT_INTENT_LEAF, true, false, false) {
        Ok(f) => f,
        Err(e) => {
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(None);
            }
            return Err(e);
        }
    };
    let mut buf = Vec::new();
    f.take(MAX_META_BYTES + 1)
        .read_to_end(&mut buf)
        .context("reading local commit-intent record")?;
    if buf.len() as u64 > MAX_META_BYTES {
        return Ok(Some(LocalIntentReconcileOutcome::OutcomeUnknown(
            "local commit-intent record exceeds size limit".into(),
        )));
    }
    let intent: LocalCommitIntentRecord = match serde_json::from_slice(&buf) {
        Ok(rec) => rec,
        Err(e) => {
            return Ok(Some(LocalIntentReconcileOutcome::OutcomeUnknown(format!(
                "corrupt local commit-intent record: {e}"
            ))));
        }
    };
    let expected_dst_str = expected_dst.to_string_lossy();
    if intent.destination_path != expected_dst_str {
        return Ok(Some(LocalIntentReconcileOutcome::OutcomeUnknown(format!(
            "commit-intent destination mismatch (intent={}, expected={expected_dst_str})",
            intent.destination_path
        ))));
    }

    match std::fs::symlink_metadata(expected_dst) {
        Ok(m) => {
            #[cfg(unix)]
            let (dest_dev, dest_ino) = {
                use std::os::unix::fs::MetadataExt;
                (m.dev(), m.ino())
            };
            #[cfg(not(unix))]
            let (dest_dev, dest_ino) = (0u64, 0u64);
            let (dest_mtime_secs, dest_mtime_nanos) = metadata_mtime_parts(&m);

            // Strict `(dev, ino, file_length, whole_sha256)` check for already-committed rename!
            #[cfg(unix)]
            let inode_matches =
                dest_dev == intent.staging_dev && dest_ino == intent.staging_ino;
            #[cfg(not(unix))]
            let inode_matches = true;
            if !m.file_type().is_symlink()
                && m.is_file()
                && inode_matches
                && m.len() == intent.file_length
                && let Some(ref expected_sha) = intent.whole_sha256
                && !expected_sha.is_empty()
                && hash_file_sha256(expected_dst)
                    .is_ok_and(|actual_sha| actual_sha == *expected_sha)
            {
                fsync_local_dest_parent(expected_dst)?;
                stage.unlink_leaf(LOCAL_COMMIT_INTENT_LEAF);
                #[cfg(unix)]
                {
                    let _ = unsafe { libc::fsync(stage.fd) };
                }
                return Ok(Some(LocalIntentReconcileOutcome::AlreadyCommitted {
                    size: intent.file_length,
                    sha256: expected_sha.clone(),
                }));
            }

            if intent.status == "committed" {
                return Ok(Some(LocalIntentReconcileOutcome::OutcomeUnknown(
                    "destination changed after prior local commit; refusing silent overwrite"
                        .into(),
                )));
            }

            // Still matches exact pre-commit destination -> rename never landed; safe to retry!
            let orig_matches = intent.orig_dest_existed
                && dest_dev == intent.orig_dest_dev
                && dest_ino == intent.orig_dest_ino
                && m.len() == intent.orig_dest_size
                && dest_mtime_secs == intent.orig_dest_mtime_secs
                && dest_mtime_nanos == intent.orig_dest_mtime_nanos;
            if orig_matches {
                return Ok(Some(LocalIntentReconcileOutcome::SafeToRetry));
            }
            Ok(Some(LocalIntentReconcileOutcome::OutcomeUnknown(
                "destination was modified concurrently during uncertain local commit; refusing overwrite"
                    .into(),
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if intent.status == "committed" {
                return Ok(Some(LocalIntentReconcileOutcome::OutcomeUnknown(
                    "destination was removed after prior local commit; refusing silent overwrite"
                        .into(),
                )));
            }
            if !intent.orig_dest_existed {
                Ok(Some(LocalIntentReconcileOutcome::SafeToRetry))
            } else {
                Ok(Some(LocalIntentReconcileOutcome::OutcomeUnknown(
                    "pre-existing destination disappeared during uncertain local commit".into(),
                )))
            }
        }
        Err(e) => Err(e).with_context(|| {
            format!(
                "inspecting destination {} during commit-intent reconciliation",
                expected_dst.display()
            )
        }),
    }
}

/// Commit `part_leaf` inside `pinned_stage` -> `local_dst` atomically in ONE OS
/// operation using the already-pinned stage directory handle (ZERO reopen of
/// `stage_dir`!) and the already-open verified `part_file` handle, enforcing §4.5
/// durability: handle-bound attributes -> `sync_all()` -> atomic commit-intent ->
/// pinned-FD atomic rename -> destination parent-directory `fsync` -> intent cleanup.
pub(crate) fn commit_local_atomic_with_opts(
    part_file: std::fs::File,
    pinned_stage: &PinnedStageDir,
    part_leaf: &str,
    local_dst: &Path,
    remote_perms: Option<u32>,
    preserve_mode: bool,
    preserve_times: Option<(Option<SystemTime>, Option<SystemTime>)>,
) -> Result<()> {
    commit_local_atomic_with_intent(
        part_file,
        pinned_stage,
        part_leaf,
        local_dst,
        remote_perms,
        preserve_mode,
        preserve_times,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_local_atomic_with_intent(
    part_file: std::fs::File,
    pinned_stage: &PinnedStageDir,
    part_leaf: &str,
    local_dst: &Path,
    remote_perms: Option<u32>,
    preserve_mode: bool,
    preserve_times: Option<(Option<SystemTime>, Option<SystemTime>)>,
    expected_sha256: Option<&str>,
) -> Result<()> {
    let local_part = pinned_stage.path.join(part_leaf);
    // P1-7: Reconcile any pre-existing commit-intent BEFORE overwriting it!
    match reconcile_local_commit_intent(pinned_stage, local_dst)? {
        Some(LocalIntentReconcileOutcome::AlreadyCommitted { .. }) => {
            drop(part_file);
            return Ok(());
        }
        Some(LocalIntentReconcileOutcome::OutcomeUnknown(why)) => {
            bail!(
                "uncertain prior local commit for {}: {why}",
                local_dst.display()
            );
        }
        Some(LocalIntentReconcileOutcome::SafeToRetry) | None => {}
    }
    if let Ok(dst_meta) = std::fs::symlink_metadata(local_dst)
        && dst_meta.is_dir()
    {
        bail!("local destination {} is a directory", local_dst.display());
    }

    // §4.5 Step 6: Apply handle-bound final attributes (mode + timestamps) BEFORE final `sync_all()`!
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
    let (expected_id, part_len) = {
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
        part_file
            .set_permissions(std::fs::Permissions::from_mode(final_mode))
            .with_context(|| {
                format!(
                    "setting destination permissions {:04o} on {}",
                    final_mode,
                    local_part.display()
                )
            })?;
        ((part_meta.dev(), part_meta.ino()), part_meta.len())
    };
    #[cfg(not(unix))]
    let (expected_id, part_len) = {
        let part_meta = part_file
            .metadata()
            .with_context(|| format!("fstat {}", local_part.display()))?;
        ((0u64, 0u64), part_meta.len())
    };

    // §4.5 Step 7: Persist complete `sync_all()`-flushed commit-intent record BEFORE rename (P1-7).
    let (
        orig_dest_existed,
        orig_dest_dev,
        orig_dest_ino,
        orig_dest_size,
        orig_dest_mtime_secs,
        orig_dest_mtime_nanos,
    ) = match std::fs::symlink_metadata(local_dst) {
        Ok(m) => {
            #[cfg(unix)]
            let (d, i) = {
                use std::os::unix::fs::MetadataExt;
                (m.dev(), m.ino())
            };
            #[cfg(not(unix))]
            let (d, i) = (0u64, 0u64);
            let (ms, mn) = metadata_mtime_parts(&m);
            (true, d, i, m.len(), ms, mn)
        }
        Err(_) => (false, 0, 0, 0, 0, 0),
    };
    let intent_rec = LocalCommitIntentRecord {
        status: "pending".to_owned(),
        staging_path: local_part.to_string_lossy().into_owned(),
        destination_path: local_dst.to_string_lossy().into_owned(),
        file_length: part_len,
        whole_sha256: expected_sha256.map(str::to_owned),
        staging_dev: expected_id.0,
        staging_ino: expected_id.1,
        orig_dest_existed,
        orig_dest_dev,
        orig_dest_ino,
        orig_dest_size,
        orig_dest_mtime_secs,
        orig_dest_mtime_nanos,
    };
    let intent_bytes =
        serde_json::to_vec(&intent_rec).context("serializing local commit-intent record")?;
    write_private_atomic_in_stage(pinned_stage, LOCAL_COMMIT_INTENT_LEAF, &intent_bytes)?;

    // §4.5 Step 8: Synchronize pinned staging file AFTER applying final attributes & writing intent!
    part_file
        .sync_all()
        .with_context(|| format!("post-attribute sync_all {}", local_part.display()))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // Keep `part_file` OPEN across `renameat` + post-rename `fstatat` + parent `fsync` so the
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
        // §4.5 Step 10: Synchronize destination parent directory BEFORE removing commit-intent!
        // Tolerate only non-fsyncable filesystems (EINVAL/EROFS/EOPNOTSUPP/ENOSYS); propagate real
        // I/O errors while preserving `.mh-local-commit.intent`!
        if unsafe { libc::fsync(dir_fd) } != 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw != libc::EINVAL
                && raw != libc::EROFS
                && raw != libc::EOPNOTSUPP
                && raw != libc::ENOSYS
            {
                return Err(err).with_context(|| {
                    format!(
                        "fsync destination parent directory {} after rename",
                        dst_parent.display()
                    )
                });
            }
        }
        drop(part_file);
        // §4.5 Step 11: Clean up commit-intent ONLY AFTER atomic rename + parent-dir fsync succeed!
        pinned_stage.unlink_leaf(LOCAL_COMMIT_INTENT_LEAF);
        let _ = unsafe { libc::fsync(stage_fd) };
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
        pinned_stage.unlink_leaf(LOCAL_COMMIT_INTENT_LEAF);
    }

    Ok(())
}

pub(crate) struct DownloadFileState {
    pub remote_src: String,
    pub local_dst: PathBuf,
    pub local_stage_dir: PathBuf,
    pub pinned_stage: Arc<PinnedStageDir>,
    pub _local_lock: LocalLockGuard,
    pub preserve: bool,
    pub compress: bool,
    pub verify: bool,
    pub concurrency: usize,
    pub streams: cp::args::StreamsSpec,
    pub bw: Option<Arc<cp::pipeline::BandwidthLimiter>>,
    pub initial_resumed_from: Option<u64>,
    pub durable_offset: u64,
}

/// Open up to `desired_total_streams - 1` additional independent SFTP sessions
/// concurrently for parallel ranged downloads. Any failure opening an extra
/// session falls back gracefully to the sessions already established (at least 1).
pub(crate) async fn open_extra_download_sessions<C: SftpConnector>(
    connector: &mut C,
    desired_total_streams: usize,
) -> Vec<ConnectedSftp> {
    let desired_total_streams = connector
        .max_sessions()
        .map_or(desired_total_streams, |cap| desired_total_streams.min(cap));
    let extra_needed = desired_total_streams.saturating_sub(1);
    if extra_needed == 0 {
        return Vec::new();
    }
    if connector.supports_concurrent_extra() {
        let results =
            futures::future::join_all((0..extra_needed).map(|_| connector.connect_extra())).await;
        return results.into_iter().filter_map(Result::ok).collect();
    }
    let mut extras = Vec::with_capacity(extra_needed);
    for _ in 0..extra_needed {
        match connector.connect().await {
            Ok(c) => extras.push(c),
            Err(_) => break,
        }
    }
    extras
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
    download_with_connector_opts(
        connector,
        remote_src,
        local_dst_raw,
        cp::args::StreamsSpec::Auto,
        false,
        false,
        cp::args::default_concurrency(),
        None,
        max_retries,
        quiet,
        backoff_ms,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn download_with_connector_opts<C: SftpConnector>(
    connector: &mut C,
    remote_src: &str,
    local_dst_raw: &Path,
    streams: cp::args::StreamsSpec,
    compress: bool,
    verify: bool,
    concurrency: usize,
    bw: Option<Arc<cp::pipeline::BandwidthLimiter>>,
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
    let pinned_stage = Arc::new(open_local_private_stage_dir_pinned(&local_stage_dir)?);
    let lock_file = local_lock_path(&tag)?;
    let local_lock = LocalLockGuard::acquire(&lock_file)?;

    let mut state = DownloadFileState {
        remote_src: remote_src.to_string(),
        local_dst,
        local_stage_dir: local_stage_dir.clone(),
        pinned_stage,
        _local_lock: local_lock,
        preserve: false,
        compress,
        verify,
        concurrency: concurrency.clamp(1, 64),
        streams,
        bw,
        initial_resumed_from: None,
        durable_offset: 0,
    };

    let mut reconnects = 0usize;
    let started = Instant::now();
    let constrained = cp::args::is_constrained_host();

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

        let mut extra_conns = Vec::new();
        let will_compress = compress && !cp::filters::is_already_compressed_path(remote_src);
        let bulk_active = conn.sftp.can_use_bulk_channel() && !will_compress && state.bw.is_none();
        if !constrained
            && streams != cp::args::StreamsSpec::Fixed(1)
            && !bulk_active
            && let Ok(meta) = conn.sftp.stat(remote_src).await
            && !meta.is_dir()
            && let Some(file_size) = meta.size
        {
            let desired = streams.resolve_download_streams_with_concurrency(
                file_size,
                constrained,
                state.concurrency,
            );
            if desired > 1 {
                let remaining = file_size.saturating_sub(state.durable_offset);
                let useful = remaining
                    .div_ceil(cp::pipeline::MULTISTREAM_EXTENT_BYTES)
                    .max(1) as usize;
                let target = desired.min(useful);
                if target > 1 {
                    extra_conns = open_extra_download_sessions(connector, target).await;
                }
            }
        }

        let mut sftp_refs: Vec<&SftpClient> = Vec::with_capacity(1 + extra_conns.len());
        sftp_refs.push(&conn.sftp);
        for extra in &extra_conns {
            sftp_refs.push(&extra.sftp);
        }

        let attempt_res = download_file_over_sessions(&sftp_refs, &mut state, None).await;
        for extra in &extra_conns {
            let _ = extra.sftp.close_session();
        }
        let _ = conn.sftp.close_session();

        match attempt_res {
            Ok((total_size, sha256_hex)) => {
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
                return Err(e);
            }
            Err(TransferAttemptErr::Transient(e)) => {
                if attempt >= max_retries {
                    return Err(e.context("download interrupted and exceeded max retries"));
                }
            }
        }
    }

    bail!("download exceeded max retries")
}

#[cfg(test)]
pub(crate) async fn download_file_over_session(
    sftp: &SftpClient,
    state: &mut DownloadFileState,
    progress: Option<(&cp::progress::ProgressTracker, usize)>,
) -> std::result::Result<(u64, String), TransferAttemptErr> {
    download_file_over_sessions_with_cancel(&[sftp], state, progress, None).await
}

pub(crate) async fn download_file_over_sessions(
    sftps: &[&SftpClient],
    state: &mut DownloadFileState,
    progress: Option<(&cp::progress::ProgressTracker, usize)>,
) -> std::result::Result<(u64, String), TransferAttemptErr> {
    download_file_over_sessions_with_cancel(sftps, state, progress, None).await
}

pub(crate) async fn download_file_over_sessions_with_cancel(
    sftps: &[&SftpClient],
    state: &mut DownloadFileState,
    progress: Option<(&cp::progress::ProgressTracker, usize)>,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(u64, String), TransferAttemptErr> {
    const PART_LEAF: &str = "data.part";
    const META_LEAF: &str = "data.part.meta";
    let primary = *sftps
        .first()
        .ok_or_else(|| TransferAttemptErr::Fatal(anyhow!("no SFTP session provided")))?;
    // The previous attempt may have timed out while its fsync was in progress.
    drop(
        state
            ._local_lock
            .begin_checkpoint()
            .map_err(TransferAttemptErr::Transient)?,
    );
    let pinned_stage = state.pinned_stage.clone();
    let remote_src = state.remote_src.as_str();
    let local_part_label = pinned_stage.path.join(PART_LEAF);

    let rmeta = primary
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

    // P1-7: Reconcile any pre-existing `.mh-local-commit.intent` BEFORE opening/modifying
    // `data.part` or overwriting destination!
    let stage_for_intent = pinned_stage.clone();
    let dst_for_intent = state.local_dst.clone();
    let prior_intent = tokio::task::spawn_blocking(move || {
        reconcile_local_commit_intent(&stage_for_intent, &dst_for_intent)
    })
    .await
    .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join local commit-intent reconcile: {e}")))?
    .map_err(TransferAttemptErr::Fatal)?;
    match prior_intent {
        Some(LocalIntentReconcileOutcome::AlreadyCommitted { size, sha256 }) => {
            if size != total_size {
                return Err(TransferAttemptErr::Fatal(anyhow!(
                    "prior local commit-intent already committed {} bytes for {}, but remote source is now {} bytes; refusing silent overwrite",
                    size,
                    state.local_dst.display(),
                    total_size
                )));
            }
            if primary.has_hash_file {
                let remote_whole = hash_remote_range(primary, remote_src, 0, total_size)
                    .await
                    .map_err(|e| {
                        classify_sftp(e, "verify remote SHA-256 against reconciled local commit")
                    })?;
                if remote_whole != sha256 {
                    return Err(TransferAttemptErr::Fatal(anyhow!(
                        "prior local commit-intent committed SHA-256 {sha256} for {}, but remote source is now {remote_whole}; refusing silent overwrite",
                        state.local_dst.display()
                    )));
                }
            }
            pinned_stage.unlink_leaf(PART_LEAF);
            pinned_stage.unlink_leaf(META_LEAF);
            state.durable_offset = size;
            return Ok((size, sha256));
        }
        Some(LocalIntentReconcileOutcome::OutcomeUnknown(why)) => {
            return Err(TransferAttemptErr::Fatal(anyhow!(
                "uncertain prior local commit for {}: {why}",
                state.local_dst.display()
            )));
        }
        Some(LocalIntentReconcileOutcome::SafeToRetry) | None => {}
    }

    // Open `data.part` ONCE strictly inside the pinned private stage directory
    // WITHOUT pre-validation truncation. Inspect, hash any existing prefix on
    // resume, truncate/seek, write, verify whole-file SHA-256, and commit ALL
    // through this exact single handle!
    let stage_for_open = pinned_stage.clone();
    let (mut std_local, plen, saved_meta) = tokio::task::spawn_blocking(move || {
        let f = stage_for_open.open_private_file(PART_LEAF, true, true, true)?;
        let plen = f
            .metadata()
            .map_err(|e| anyhow!("fstat local partial: {e}"))?
            .len();
        let saved = if plen > 0 {
            read_bounded_meta_in_stage(&stage_for_open, META_LEAF)
        } else {
            None
        };
        Ok::<_, anyhow::Error>((f, plen, saved))
    })
    .await
    .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join open local partial: {e}")))?
    .map_err(TransferAttemptErr::Fatal)?;

    let mut resume_offset: u64 = 0;
    let mut running_hasher = FastSha256::new();
    if plen > 0
        && let Some(saved) = saved_meta
        && saved.remote_size == total_size
        && saved.remote_mtime == rmeta.mtime
        && saved.prefix_bytes > 0
        && saved.prefix_bytes <= plen
        && saved.prefix_bytes <= total_size
        && !saved.prefix_sha256.is_empty()
    {
        let candidate_len = saved.prefix_bytes;
        let label_for_hash = local_part_label.clone();
        let (returned_file, prefix_res) = tokio::task::spawn_blocking(move || {
            let mut f = std_local;
            let res = hash_handle_prefix(&mut f, candidate_len, &label_for_hash);
            (f, res)
        })
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join prefix hash task: {e}")))?;
        std_local = returned_file;
        if let Ok((local_prefix_sha, prefix_hasher)) = prefix_res
            && local_prefix_sha == saved.prefix_sha256
        {
            let remote_prefix_sha = hash_remote_range(primary, remote_src, 0, candidate_len)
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
    state.durable_offset = resume_offset;
    if resume_offset > 0
        && let Some((prog, slot)) = progress
    {
        if was_uninitialized_resume {
            prog.add_resumed_bytes(resume_offset);
        }
        prog.advance_worker(slot, 0, resume_offset);
    }

    let std_local = tokio::task::spawn_blocking(move || -> Result<std::fs::File> {
        let mut f = std_local;
        f.set_len(resume_offset).context("truncate local partial")?;
        f.seek(SeekFrom::Start(resume_offset))
            .context("seek local partial")?;
        Ok(f)
    })
    .await
    .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join truncate local partial: {e}")))?
    .map_err(TransferAttemptErr::Fatal)?;

    let initial_meta = DownloadMeta {
        remote_size: total_size,
        remote_mtime: rmeta.mtime,
        prefix_bytes: resume_offset,
        prefix_sha256: if resume_offset > 0 {
            hex::encode(running_hasher.clone().finalize())
        } else {
            String::new()
        },
    };
    write_private_meta_in_stage_async(
        &state._local_lock,
        pinned_stage.clone(),
        META_LEAF,
        initial_meta,
    )
    .await
    .map_err(TransferAttemptErr::Fatal)?;

    let primary_handle = primary
        .open(remote_src, OpenFlags::READ, FileAttributes::empty())
        .await
        .map_err(|e| classify_sftp(e, "open remote source"))?;

    let use_compress = state.compress && !cp::filters::is_already_compressed_path(remote_src);
    let remaining = total_size.saturating_sub(resume_offset);
    let max_useful_streams = remaining
        .div_ceil(cp::pipeline::MULTISTREAM_EXTENT_BYTES)
        .max(1) as usize;
    let want_streams = sftps
        .len()
        .min(max_useful_streams)
        .min(state.concurrency.max(1));

    let mut open_sftps: Vec<&SftpClient> = Vec::with_capacity(want_streams);
    let mut open_handles: Vec<String> = Vec::with_capacity(want_streams);
    open_sftps.push(primary);
    open_handles.push(primary_handle);

    if want_streams > 1 {
        for &sec_sftp in &sftps[1..want_streams] {
            if let Ok(h) = sec_sftp
                .open(remote_src, OpenFlags::READ, FileAttributes::empty())
                .await
            {
                open_sftps.push(sec_sftp);
                open_handles.push(h);
            }
        }
    }

    let rmeta_mtime = rmeta.mtime;
    let stage_for_cp = pinned_stage.clone();
    let lock_for_cp = state._local_lock.clone();
    let checkpoint_fn = move |bytes: u64, prefix_sha256: String| {
        let stage_c = stage_for_cp.clone();
        let lock = lock_for_cp.clone();
        async move {
            let meta = DownloadMeta {
                remote_size: total_size,
                remote_mtime: rmeta_mtime,
                prefix_bytes: bytes,
                prefix_sha256,
            };
            write_private_meta_in_stage_async(&lock, stage_c, META_LEAF, meta).await
        }
    };

    let (offsets, running_hasher, std_part) = if open_sftps.len() >= 2 {
        let file_arc = Arc::new(std_local);
        let (offsets, running_hasher, pipe_res) = cp::pipeline::pipelined_download_multistream(
            &open_sftps,
            &open_handles,
            file_arc.clone(),
            resume_offset,
            total_size,
            running_hasher,
            state.concurrency,
            use_compress,
            state.bw.as_ref(),
            progress,
            cp::pipeline::CheckpointPolicy::default(),
            cancel,
            checkpoint_fn,
        )
        .await;
        state.durable_offset = offsets.durable_offset;

        if let Err(err) = pipe_res {
            for (sec_sftp, sec_h) in open_sftps.iter().zip(open_handles.iter()) {
                let _ = sec_sftp.close_handle(sec_h).await;
            }
            return Err(err);
        }

        let std_part = Arc::try_unwrap(file_arc).map_err(|_| {
            TransferAttemptErr::Fatal(anyhow!("multi-stream local file handle still shared at EOF"))
        })?;
        // Mandatory EOF durability sync before verification & atomic commit!
        let std_part = tokio::task::spawn_blocking(move || -> Result<std::fs::File> {
            std_part.sync_all().context("fsync local partial")?;
            Ok(std_part)
        })
        .await
        .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join EOF fsync: {e}")))?
        .map_err(TransferAttemptErr::Fatal)?;
        (offsets, running_hasher, std_part)
    } else {
        let mut local_file = tokio::fs::File::from_std(std_local);
        let mut checkpoint_fn = checkpoint_fn;
        let (offsets, running_hasher, pipe_res) = match cp::pipeline::bulk_download_range(
            primary,
            &open_handles[0],
            &mut local_file,
            resume_offset,
            total_size,
            running_hasher,
            state.streams,
            use_compress,
            state.bw.as_ref(),
            progress,
            cp::pipeline::CheckpointPolicy::default(),
            cancel,
            &mut checkpoint_fn,
        )
        .await
        {
            cp::pipeline::BulkAttemptOutcome::Ran(res) => res,
            cp::pipeline::BulkAttemptOutcome::FallbackToSftp(returned_hasher) => {
                cp::pipeline::pipelined_download_range(
                    primary,
                    &open_handles[0],
                    &mut local_file,
                    resume_offset,
                    total_size,
                    returned_hasher,
                    state.concurrency,
                    use_compress,
                    state.bw.as_ref(),
                    progress,
                    cp::pipeline::CheckpointPolicy::default(),
                    cancel,
                    checkpoint_fn,
                )
                .await
            }
        };
        state.durable_offset = offsets.durable_offset;
        if let Err(err) = pipe_res {
            let _ = primary.close_handle(&open_handles[0]).await;
            return Err(err);
        }

        // Mandatory EOF durability sync before verification & atomic commit!
        local_file
            .flush()
            .await
            .map_err(|e| TransferAttemptErr::Fatal(anyhow!("flush local partial: {e}")))?;
        local_file
            .sync_all()
            .await
            .map_err(|e| TransferAttemptErr::Fatal(anyhow!("fsync local partial: {e}")))?;
        let std_part = local_file.into_std().await;
        (offsets, running_hasher, std_part)
    };

    // Select the first live SFTP session/handle (so even if stream 0 dropped
    // mid-transfer while secondary streams stole and completed all extents,
    // post-EOF verification completes in one attempt without reconnecting).
    let mut live_idx: Option<usize> = None;
    let mut trailing_probe = Vec::new();
    let mut last_probe_err: Option<SftpError> = None;
    for (idx, (sftp, h)) in open_sftps.iter().zip(open_handles.iter()).enumerate() {
        match sftp.read_chunk(h, total_size, 1).await {
            Ok(b) => {
                live_idx = Some(idx);
                trailing_probe = b;
                break;
            }
            Err(e) if is_transient_sftp_err(&e) => {
                let _ = sftp.close_handle(h).await;
                last_probe_err = Some(e);
            }
            Err(e) => {
                for (cs, ch) in open_sftps.iter().zip(open_handles.iter()) {
                    let _ = cs.close_handle(ch).await;
                }
                return Err(classify_sftp(e, "check EOF past remote source size"));
            }
        }
    }
    let Some(live_idx) = live_idx else {
        return Err(classify_sftp(
            last_probe_err.unwrap_or(SftpError::Timeout),
            "check EOF past remote source size",
        ));
    };
    for (idx, (sftp, h)) in open_sftps.iter().zip(open_handles.iter()).enumerate() {
        if idx != live_idx {
            let _ = sftp.close_handle(h).await;
        }
    }
    let live_sftp = open_sftps[live_idx];
    let live_handle = &open_handles[live_idx];

    let remote_fmeta = live_sftp.fstat(live_handle).await.ok();
    if !trailing_probe.is_empty()
        || remote_fmeta
            .as_ref()
            .and_then(|m| m.size)
            .is_some_and(|sz| sz != total_size)
    {
        let _ = live_sftp.close_handle(live_handle).await;
        drop(std_part);
        pinned_stage.unlink_leaf(PART_LEAF);
        pinned_stage.unlink_leaf(META_LEAF);
        state.durable_offset = 0;
        return Err(TransferAttemptErr::Transient(anyhow!(
            "remote file grew during download; restarting cleanly"
        )));
    }

    if offsets.verified_contiguous_offset != total_size {
        let _ = live_sftp.close_handle(live_handle).await;
        drop(std_part);
        return Err(TransferAttemptErr::Transient(anyhow!(
            "local partial verified offset mismatch: expected {total_size}, got verified={}",
            offsets.verified_contiguous_offset
        )));
    }

    let streamed_sha = hex::encode(running_hasher.finalize());

    // Perf #2: Overlap independent remote whole-file SHA-256 verification CONCURRENTLY with
    // pinned on-disk `.part` SHA-256 verification (`tokio::try_join!`) so local disk hashing
    // adds zero wall-clock latency while rejecting both same-second remote rewrites AND
    // post-wire staged-file mutations fail-closed!
    let _ = live_sftp.close_handle(live_handle).await;
    let remote_verify_fut = async {
        let remote_whole_sha = hash_remote_range(live_sftp, remote_src, 0, total_size)
            .await
            .map_err(|e| classify_sftp(e, "verify remote whole-file SHA-256 before commit"))?;
        let after_remote_meta = live_sftp
            .stat(remote_src)
            .await
            .map_err(|e| classify_sftp(e, "re-stat remote source after whole-file hash"))?;
        Ok::<(String, FileAttributes), TransferAttemptErr>((remote_whole_sha, after_remote_meta))
    };
    let local_hash_fut = async move {
        tokio::task::spawn_blocking(
            move || -> std::result::Result<(std::fs::File, u64, String), TransferAttemptErr> {
                let mut std_part = std_part;
                let (final_local_len, disk_sha) =
                    hash_handle_sha256(&mut std_part).map_err(TransferAttemptErr::Fatal)?;
                Ok((std_part, final_local_len, disk_sha))
            },
        )
        .await
        .map_err(|e| {
            TransferAttemptErr::Fatal(anyhow!("join pre-commit local partial SHA-256: {e}"))
        })?
    };

    let ((remote_whole_sha, after_remote_meta), (std_part, final_local_len, disk_sha)) =
        tokio::try_join!(remote_verify_fut, local_hash_fut)?;

    if remote_whole_sha != streamed_sha
        || after_remote_meta.size != Some(total_size)
        || after_remote_meta.mtime != rmeta.mtime
    {
        drop(std_part);
        pinned_stage.unlink_leaf(PART_LEAF);
        pinned_stage.unlink_leaf(META_LEAF);
        state.durable_offset = 0;
        return Err(TransferAttemptErr::Transient(anyhow!(
            "remote file changed during download (SHA-256/size mismatch); restarting cleanly"
        )));
    }

    let verified_offset = offsets.verified_contiguous_offset;
    if final_local_len != total_size {
        drop(std_part);
        pinned_stage.unlink_leaf(PART_LEAF);
        pinned_stage.unlink_leaf(META_LEAF);
        state.durable_offset = 0;
        return Err(TransferAttemptErr::Transient(anyhow!(
            "local partial size mismatch: expected {total_size}, got len={final_local_len}, verified={verified_offset}"
        )));
    }
    if disk_sha != remote_whole_sha || disk_sha != streamed_sha {
        drop(std_part);
        pinned_stage.unlink_leaf(PART_LEAF);
        pinned_stage.unlink_leaf(META_LEAF);
        state.durable_offset = 0;
        return Err(TransferAttemptErr::Transient(anyhow!(
            "local partial SHA-256 verification failed before commit; restarting cleanly"
        )));
    }

    let preserve_times = if state.preserve {
        let to_sys = |secs: u32| Some(UNIX_EPOCH + Duration::from_secs(u64::from(secs)));
        Some((rmeta.atime.and_then(to_sys), rmeta.mtime.and_then(to_sys)))
    } else {
        None
    };

    let stage_for_commit = pinned_stage.clone();
    let dst_for_commit = state.local_dst.clone();
    let preserve = state.preserve;
    let rmeta_perms = rmeta.permissions;
    let disk_sha = match tokio::task::spawn_blocking(
        move || -> std::result::Result<String, TransferAttemptErr> {
            commit_local_atomic_with_intent(
                std_part,
                &stage_for_commit,
                PART_LEAF,
                &dst_for_commit,
                rmeta_perms,
                preserve,
                preserve_times,
                Some(disk_sha.as_str()),
            )
            .map_err(TransferAttemptErr::Fatal)?;
            Ok(disk_sha)
        },
    )
    .await
    .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join atomic local commit: {e}")))? {
        Ok(sha) => sha,
        Err(TransferAttemptErr::Transient(e)) => {
            state.durable_offset = 0;
            return Err(TransferAttemptErr::Transient(e));
        }
        Err(TransferAttemptErr::Fatal(e)) => return Err(TransferAttemptErr::Fatal(e)),
    };
    pinned_stage.unlink_leaf(META_LEAF);
    state.durable_offset = total_size;

    // Explicit post-commit disk readback when `--verify` is requested!
    if state.verify {
        let verify_dst = state.local_dst.clone();
        let verified_sha = tokio::task::spawn_blocking(move || hash_file_sha256(&verify_dst))
            .await
            .map_err(|e| TransferAttemptErr::Fatal(anyhow!("join post-commit --verify: {e}")))?
            .map_err(TransferAttemptErr::Fatal)?;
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
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use tokio::io::AsyncReadExt;

    const FSYNC_EXT: &str = "fsync@openssh.com";

    #[test]
    fn pending_download_checkpoint_retains_exclusive_destination_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transfer.lock");
        let owner = LocalLockGuard::acquire(&path).unwrap();
        let writer = owner.begin_checkpoint().unwrap();
        assert!(
            owner.begin_checkpoint().is_err(),
            "same-process retry raced pending write"
        );
        drop(owner);
        assert!(
            LocalLockGuard::acquire(&path).is_err(),
            "next process raced pending write"
        );
        drop(writer);
        LocalLockGuard::acquire(&path).unwrap();
    }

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
        advertise_fsync: bool,
        advertise_statvfs: bool,
        advertise_deflate: bool,
        advertise_bulk_channel: bool,
        advertise_bulk_channel_v2: bool,
        bulk_port_override: Option<u16>,
        bulk_v2_port_override: Option<u16>,
        bulk_v2_ip_override: Option<std::net::IpAddr>,
        bulk_v2_stall_before_first_byte: bool,
        bulk_v2_stall_ack: bool,
        bulk_drop_after_bytes: Option<usize>,
        bulk_drop_on_offset: Option<(u64, usize)>,
        on_bulk_open: Option<Arc<dyn Fn(u8, u64, u64, &Path) + Send + Sync>>,
        on_bulk_done: Option<Arc<dyn Fn(u8, u64, u64, &Path) + Send + Sync>>,
        on_hash_file: Option<Arc<dyn Fn(&Path) + Send + Sync>>,
        #[allow(clippy::type_complexity)]
        on_fstat: Option<Arc<dyn Fn(&Path) + Send + Sync>>,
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
        fsync_calls: Arc<AtomicUsize>,
        remove_calls: Arc<AtomicUsize>,
        deflate_calls: Arc<AtomicUsize>,
        write_calls: Arc<AtomicUsize>,
        bulk_calls: Arc<AtomicUsize>,
        bulk_v2_calls: Arc<AtomicUsize>,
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
            fsync_calls: Arc<AtomicUsize>,
            remove_calls: Arc<AtomicUsize>,
            deflate_calls: Arc<AtomicUsize>,
            write_calls: Arc<AtomicUsize>,
            bulk_calls: Arc<AtomicUsize>,
            bulk_v2_calls: Arc<AtomicUsize>,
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
                fsync_calls,
                remove_calls,
                deflate_calls,
                write_calls,
                bulk_calls,
                bulk_v2_calls,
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
            if self.opts.advertise_fsync {
                v.extensions.insert(FSYNC_EXT.to_string(), "1".to_string());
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
            if self.opts.advertise_bulk_channel {
                v.extensions
                    .insert(BULK_CHANNEL_EXT.to_string(), "1".to_string());
            }
            if self.opts.advertise_bulk_channel_v2 {
                v.extensions
                    .insert(BULK_CHANNEL_V2_EXT.to_string(), "1".to_string());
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
            if let Some(ref hook) = self.opts.on_fstat {
                hook(full);
            }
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
                if let Some(ref hook) = self.opts.on_hash_file {
                    hook(&full);
                }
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
            if request == FSYNC_EXT && self.opts.advertise_fsync {
                let handle = decode_one_sftp_string(&data).ok_or(StatusCode::BadMessage)?;
                let (f, _) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
                f.flush().await.map_err(Self::map_err)?;
                f.sync_all().await.map_err(Self::map_err)?;
                self.fsync_calls.fetch_add(1, Ordering::SeqCst);
                return Ok(Packet::Status(Self::ok_status(id)));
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
            if (request == BULK_CHANNEL_EXT && self.opts.advertise_bulk_channel)
                || (request == BULK_CHANNEL_V2_EXT && self.opts.advertise_bulk_channel_v2)
            {
                let is_v2 = request == BULK_CHANNEL_V2_EXT;
                if data.len() < 21 {
                    return Err(StatusCode::BadMessage);
                }
                let op = data[0];
                let h_len = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
                if data.len() != 21 + h_len {
                    return Err(StatusCode::BadMessage);
                }
                let handle = std::str::from_utf8(&data[5..5 + h_len])
                    .map_err(|_| StatusCode::BadMessage)?
                    .to_string();
                let offset = u64::from_be_bytes(data[5 + h_len..13 + h_len].try_into().unwrap());
                let len = u64::from_be_bytes(data[13 + h_len..21 + h_len].try_into().unwrap());
                let (f, _) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
                let std_file = Arc::new(
                    f.try_clone()
                        .await
                        .map_err(Self::map_err)?
                        .into_std()
                        .await,
                );
                let transfer_len = if op == 0 {
                    let sz = std_file.metadata().map_err(Self::map_err)?.len();
                    let avail = sz.saturating_sub(offset);
                    if avail == 0 {
                        return Err(StatusCode::Eof);
                    }
                    len.min(avail)
                } else {
                    len
                };
                if is_v2 {
                    self.bulk_v2_calls.fetch_add(1, Ordering::SeqCst);
                } else {
                    self.bulk_calls.fetch_add(1, Ordering::SeqCst);
                }
                let mut token = [0u8; 32];
                rand::rng().fill_bytes(&mut token);
                let reply_ip = self
                    .opts
                    .bulk_v2_ip_override
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                let encode_reply = |port: u16| -> Vec<u8> {
                    let mut reply = Vec::with_capacity(if is_v2 { 59 } else { 42 });
                    reply.extend_from_slice(&port.to_be_bytes());
                    reply.extend_from_slice(&token);
                    reply.extend_from_slice(&transfer_len.to_be_bytes());
                    if is_v2 {
                        match reply_ip {
                            std::net::IpAddr::V4(v4) => {
                                reply.push(4);
                                reply.extend_from_slice(&v4.octets());
                            }
                            std::net::IpAddr::V6(v6) => {
                                reply.push(6);
                                reply.extend_from_slice(&v6.octets());
                            }
                        }
                    }
                    reply
                };
                let port_override = if is_v2 {
                    self.opts.bulk_v2_port_override
                } else {
                    self.opts.bulk_port_override
                };
                if let Some(override_port) = port_override {
                    return Ok(Packet::ExtendedReply(
                        russh_sftp::protocol::ExtendedReply {
                            id,
                            data: encode_reply(override_port),
                        },
                    ));
                }
                let listener = if is_v2 {
                    #[cfg(target_os = "linux")]
                    {
                        let sock = tokio::net::TcpSocket::new_v4().map_err(Self::map_err)?;
                        sock.bind_device(Some(b"lo")).map_err(Self::map_err)?;
                        sock.bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
                            .map_err(Self::map_err)?;
                        sock.listen(16).map_err(Self::map_err)?
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        tokio::net::TcpListener::bind("127.0.0.1:0")
                            .await
                            .map_err(Self::map_err)?
                    }
                } else {
                    tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .map_err(Self::map_err)?
                };
                let port = listener.local_addr().map_err(Self::map_err)?.port();
                let drop_after = self.opts.bulk_drop_after_bytes.or_else(|| {
                    self.opts
                        .bulk_drop_on_offset
                        .and_then(|(min_off, cap)| (offset >= min_off).then_some(cap))
                });
                let full_path_for_hooks = self
                    .handles
                    .get(&handle)
                    .map(|(_, p)| p.clone())
                    .unwrap_or_default();
                if let Some(ref hook) = self.opts.on_bulk_open {
                    hook(op, offset, transfer_len, &full_path_for_hooks);
                }
                let on_bulk_done = self.opts.on_bulk_done.clone();
                let stall_v2_first_byte = is_v2 && self.opts.bulk_v2_stall_before_first_byte;
                let stall_v2_ack = is_v2 && self.opts.bulk_v2_stall_ack;
                tokio::spawn(async move {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return;
                    };
                    drop(listener);
                    let mut got_tok = [0u8; 32];
                    if sock.read_exact(&mut got_tok).await.is_err() || got_tok != token {
                        return;
                    }
                    if stall_v2_first_byte {
                        // Hold socket open silently without emitting any payload/ACK byte
                        // to exercise the short first-data timeout & v2-only fallback.
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return;
                    }
                    let mut hasher = Sha256::new();
                    if op == 0 {
                        let mut sent = 0u64;
                        let mut buf = vec![0u8; 64 * 1024];
                        while sent < transfer_len {
                            let mut want = (transfer_len - sent).min(buf.len() as u64) as usize;
                            if let Some(cap) = drop_after {
                                let rem_cap = (cap as u64).saturating_sub(sent);
                                if rem_cap == 0 {
                                    return;
                                }
                                want = want.min(rem_cap as usize);
                            }
                            let f_c = std_file.clone();
                            let pos = offset + sent;
                            let mut chunk = std::mem::take(&mut buf);
                            let (returned_buf, read_res) = tokio::task::spawn_blocking(move || {
                                #[cfg(unix)]
                                let res = {
                                    use std::os::unix::fs::FileExt as _;
                                    f_c.read_at(&mut chunk[..want], pos)
                                };
                                #[cfg(windows)]
                                let res = {
                                    use std::os::windows::fs::FileExt as _;
                                    f_c.seek_read(&mut chunk[..want], pos)
                                };
                                (chunk, res)
                            })
                            .await
                            .unwrap();
                            buf = returned_buf;
                            let Ok(n) = read_res else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            hasher.update(&buf[..n]);
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                            sent += n as u64;
                        }
                        let digest = hasher.finalize();
                        if let Some(ref hook) = on_bulk_done {
                            hook(op, offset, transfer_len, &full_path_for_hooks);
                        }
                        let mut trailer = [0u8; 41];
                        trailer[0] = 0;
                        trailer[1..9].copy_from_slice(&sent.to_be_bytes());
                        trailer[9..41].copy_from_slice(digest.as_slice());
                        let _ = sock.write_all(&trailer).await;
                        let _ = sock.flush().await;
                        let _ = sock.shutdown().await;
                    } else {
                        let mut written = 0u64;
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut status = 0u8;
                        while written < transfer_len {
                            let mut want = (transfer_len - written).min(buf.len() as u64) as usize;
                            if let Some(cap) = drop_after {
                                let rem_cap = (cap as u64).saturating_sub(written);
                                if rem_cap == 0 {
                                    return;
                                }
                                want = want.min(rem_cap as usize);
                            }
                            match sock.read(&mut buf[..want]).await {
                                Ok(0) => {
                                    status = 1;
                                    break;
                                }
                                Ok(n) => {
                                    hasher.update(&buf[..n]);
                                    let f_c = std_file.clone();
                                    let pos = offset + written;
                                    let chunk = std::mem::take(&mut buf);
                                    let (returned_buf, write_res) =
                                        tokio::task::spawn_blocking(move || {
                                            #[cfg(unix)]
                                            let res = {
                                                use std::os::unix::fs::FileExt as _;
                                                f_c.write_all_at(&chunk[..n], pos)
                                            };
                                            #[cfg(windows)]
                                            let res = {
                                                use std::os::windows::fs::FileExt as _;
                                                let mut slice = &chunk[..n];
                                                let mut off = pos;
                                                let mut out = Ok(());
                                                while !slice.is_empty() {
                                                    match f_c.seek_write(slice, off) {
                                                        Ok(0) => {
                                                            out = Err(std::io::Error::new(
                                                                std::io::ErrorKind::WriteZero,
                                                                "write zero",
                                                            ));
                                                            break;
                                                        }
                                                        Ok(w) => {
                                                            slice = &slice[w..];
                                                            off += w as u64;
                                                        }
                                                        Err(e) => {
                                                            out = Err(e);
                                                            break;
                                                        }
                                                    }
                                                }
                                                out
                                            };
                                            (chunk, res)
                                        })
                                        .await
                                        .unwrap();
                                    buf = returned_buf;
                                    if write_res.is_err() {
                                        status = 2;
                                        break;
                                    }
                                    written += n as u64;
                                }
                                Err(_) => {
                                    status = 1;
                                    break;
                                }
                            }
                        }
                        if stall_v2_ack {
                            // Hold socket open silently after draining payload without sending ACK.
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        let digest = hasher.finalize();
                        if let Some(ref hook) = on_bulk_done {
                            hook(op, offset, transfer_len, &full_path_for_hooks);
                        }
                        let mut ack = [0u8; 41];
                        ack[0] = status;
                        ack[1..9].copy_from_slice(&written.to_be_bytes());
                        ack[9..41].copy_from_slice(digest.as_slice());
                        let _ = sock.write_all(&ack).await;
                        let _ = sock.flush().await;
                        let _ = sock.shutdown().await;
                    }
                });
                return Ok(Packet::ExtendedReply(
                    russh_sftp::protocol::ExtendedReply {
                        id,
                        data: encode_reply(port),
                    },
                ));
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
        pub(crate) advertise_fsync: bool,
        pub(crate) advertise_statvfs: bool,
        pub(crate) advertise_deflate: bool,
        pub(crate) advertise_bulk_channel: bool,
        pub(crate) advertise_bulk_channel_v2: bool,
        pub(crate) bulk_port_override: Option<u16>,
        pub(crate) bulk_v2_port_override: Option<u16>,
        pub(crate) bulk_v2_ip_override: Option<std::net::IpAddr>,
        pub(crate) local_kwg_ifname_override: Option<Option<String>>,
        pub(crate) local_kwg_ip_override: Option<std::net::IpAddr>,
        pub(crate) bulk_v2_stall_before_first_byte: bool,
        pub(crate) bulk_v2_stall_ack: bool,
        pub(crate) bulk_drop_after_bytes: Vec<Option<usize>>,
        pub(crate) bulk_drop_on_offset: Vec<Option<(u64, usize)>>,
        pub(crate) on_bulk_open: Option<Arc<dyn Fn(u8, u64, u64, &Path) + Send + Sync>>,
        pub(crate) on_bulk_done: Option<Arc<dyn Fn(u8, u64, u64, &Path) + Send + Sync>>,
        pub(crate) on_hash_file: Option<Arc<dyn Fn(&Path) + Send + Sync>>,
        #[allow(clippy::type_complexity)]
        pub(crate) on_fstat: Option<Arc<dyn Fn(&Path) + Send + Sync>>,
        pub(crate) bulk_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
        pub(crate) bulk_v2_disabled: Arc<cp::carrier_breaker::CarrierCircuitBreaker>,
        pub(crate) connect_delay_ms: u64,
        pub(crate) limits_override: Option<(u64, u64)>,
        pub(crate) statvfs_override: Option<(u64, u64, u64)>,
        pub(crate) read_cap_per_call: Option<usize>,
        pub(crate) posix_rename_calls: Arc<AtomicUsize>,
        pub(crate) hash_file_calls: Arc<AtomicUsize>,
        pub(crate) commit_handle_calls: Arc<AtomicUsize>,
        pub(crate) fsync_calls: Arc<AtomicUsize>,
        pub(crate) remove_calls: Arc<AtomicUsize>,
        pub(crate) deflate_calls: Arc<AtomicUsize>,
        pub(crate) write_calls: Arc<AtomicUsize>,
        pub(crate) bulk_calls: Arc<AtomicUsize>,
        pub(crate) bulk_v2_calls: Arc<AtomicUsize>,
        pub(crate) fail_writes_with_failure: bool,
        pub(crate) fail_writes_after: Option<usize>,
        pub(crate) fail_symlink_op_unsupported: bool,
        pub(crate) fail_connect_from_attempt: Option<usize>,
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
                advertise_fsync: false,
                advertise_statvfs: false,
                advertise_deflate: false,
                advertise_bulk_channel: false,
                advertise_bulk_channel_v2: false,
                bulk_port_override: None,
                bulk_v2_port_override: None,
                bulk_v2_ip_override: None,
                local_kwg_ifname_override: None,
                local_kwg_ip_override: None,
                bulk_v2_stall_before_first_byte: false,
                bulk_v2_stall_ack: false,
                bulk_drop_after_bytes: Vec::new(),
                bulk_drop_on_offset: Vec::new(),
                on_bulk_open: None,
                on_bulk_done: None,
                on_hash_file: None,
                on_fstat: None,
                bulk_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
                bulk_v2_disabled: Arc::new(cp::carrier_breaker::CarrierCircuitBreaker::new()),
                connect_delay_ms: 0,
                limits_override: None,
                statvfs_override: None,
                read_cap_per_call: None,
                posix_rename_calls: Arc::new(AtomicUsize::new(0)),
                hash_file_calls: Arc::new(AtomicUsize::new(0)),
                commit_handle_calls: Arc::new(AtomicUsize::new(0)),
                fsync_calls: Arc::new(AtomicUsize::new(0)),
                remove_calls: Arc::new(AtomicUsize::new(0)),
                deflate_calls: Arc::new(AtomicUsize::new(0)),
                write_calls: Arc::new(AtomicUsize::new(0)),
                bulk_calls: Arc::new(AtomicUsize::new(0)),
                bulk_v2_calls: Arc::new(AtomicUsize::new(0)),
                fail_writes_with_failure: false,
                fail_writes_after: None,
                fail_symlink_op_unsupported: false,
                fail_connect_from_attempt: None,
                modes: Arc::new(std::sync::Mutex::new(HashMap::new())),
                on_attempt_start: None,
            }
        }

        async fn connect_shared(&self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
            if self.connect_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.connect_delay_ms)).await;
            }
            let idx = self.attempt_idx.fetch_add(1, Ordering::SeqCst);
            if let Some(limit) = self.fail_connect_from_attempt
                && idx >= limit
            {
                return Err(ConnectFailure::Transient(anyhow!(
                    "injected connection limit at attempt {idx}"
                )));
            }
            if let Some(ref hook) = self.on_attempt_start {
                hook(idx, &self.remote_root);
            }
            let cap = self.attempt_byte_caps.get(idx).copied().flatten();
            let bulk_drop = self.bulk_drop_after_bytes.get(idx).copied().flatten();
            let bulk_drop_on_offset = self.bulk_drop_on_offset.get(idx).copied().flatten();
            let (client_stream, proxy_a) = tokio::io::duplex(256 * 1024);
            let (proxy_b, server_stream) = tokio::io::duplex(256 * 1024);

            let root = self.remote_root.clone();
            let opts = TestSftpOptions {
                advertise_posix_rename: self.advertise_posix_rename,
                advertise_hash_file: self.advertise_hash_file,
                advertise_handle_ops: self.advertise_handle_ops,
                advertise_fsync: self.advertise_fsync,
                advertise_statvfs: self.advertise_statvfs,
                advertise_deflate: self.advertise_deflate,
                advertise_bulk_channel: self.advertise_bulk_channel,
                advertise_bulk_channel_v2: self.advertise_bulk_channel_v2,
                bulk_port_override: self.bulk_port_override,
                bulk_v2_port_override: self.bulk_v2_port_override,
                bulk_v2_ip_override: self.bulk_v2_ip_override,
                bulk_v2_stall_before_first_byte: self.bulk_v2_stall_before_first_byte,
                bulk_v2_stall_ack: self.bulk_v2_stall_ack,
                bulk_drop_after_bytes: bulk_drop,
                bulk_drop_on_offset,
                on_bulk_open: self.on_bulk_open.clone(),
                on_bulk_done: self.on_bulk_done.clone(),
                on_hash_file: self.on_hash_file.clone(),
                on_fstat: self.on_fstat.clone(),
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
            let fsync_calls = self.fsync_calls.clone();
            let remove_calls = self.remove_calls.clone();
            let deflate_calls = self.deflate_calls.clone();
            let write_calls = self.write_calls.clone();
            let bulk_calls = self.bulk_calls.clone();
            let bulk_v2_calls = self.bulk_v2_calls.clone();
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
                        fsync_calls,
                        remove_calls,
                        deflate_calls,
                        write_calls,
                        bulk_calls,
                        bulk_v2_calls,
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
            let mut conn = ConnectedSftp::new(sftp, None)
                .with_bulk_disabled(self.bulk_disabled.clone())
                .with_bulk_v2_disabled(self.bulk_v2_disabled.clone());
            if self.advertise_bulk_channel || self.advertise_bulk_channel_v2 {
                conn = conn.with_peer_overlay_ip(Some(std::net::IpAddr::V4(
                    std::net::Ipv4Addr::LOCALHOST,
                )));
            }
            if self.advertise_bulk_channel_v2 {
                let default_ifname = if cfg!(target_os = "linux") {
                    "lo".to_owned()
                } else {
                    "lo0".to_owned()
                };
                let ifname_opt = match &self.local_kwg_ifname_override {
                    Some(opt) => opt.clone(),
                    None => Some(default_ifname),
                };
                if let Some(ifname) = ifname_opt {
                    conn = conn.with_local_kwg_endpoint(Some((
                        ifname,
                        self.local_kwg_ip_override
                            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    )));
                }
            }
            Ok(conn)
        }
    }

    #[async_trait]
    impl SftpConnector for FaultySftpConnector {
        fn target_scope(&self) -> &str {
            self.remote_root.to_str().unwrap_or("default")
        }

        fn supports_concurrent_extra(&self) -> bool {
            true
        }

        async fn connect(&mut self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
            self.connect_shared().await
        }

        async fn connect_extra(&self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
            self.connect_shared().await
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
            streams: cp::args::StreamsSpec::Auto,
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
        let dn_pinned = Arc::new(open_local_private_stage_dir_pinned(&dn_stage_dir).unwrap());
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
            streams: cp::args::StreamsSpec::Auto,
            bw: None,
            initial_resumed_from: None,
            durable_offset: 0,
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
                streams: cp::args::StreamsSpec::Auto,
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
            streams: cp::args::StreamsSpec::Auto,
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
            streams: cp::args::StreamsSpec::Auto,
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
            streams: cp::args::StreamsSpec::Auto,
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
        let dn_pinned = Arc::new(open_local_private_stage_dir_pinned(&dn_stage).unwrap());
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
            streams: cp::args::StreamsSpec::Auto,
            bw: None,
            initial_resumed_from: None,
            durable_offset: 0,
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

    #[test]
    fn ssh_client_config_scales_for_constrained_and_prefers_hw_aes_gcm() {
        let normal = build_ssh_client_config(false);
        assert_eq!(normal.window_size, 16 * 1024 * 1024);
        assert_eq!(normal.maximum_packet_size, 65_535);
        assert_eq!(normal.channel_buffer_size, 128);
        assert_eq!(normal.limits.rekey_write_limit, 1024 * 1024 * 1024);
        assert_eq!(normal.limits.rekey_read_limit, 1024 * 1024 * 1024);
        assert_eq!(normal.limits.rekey_time_limit, Duration::from_secs(3600));

        let constrained = build_ssh_client_config(true);
        assert_eq!(constrained.window_size, 2 * 1024 * 1024);
        assert_eq!(constrained.maximum_packet_size, 32_768);
        assert_eq!(constrained.channel_buffer_size, 64);
        assert_eq!(constrained.limits.rekey_write_limit, 1024 * 1024 * 1024);

        let hw_ciphers = preferred_bulk_ciphers_for(true);
        assert_eq!(
            &hw_ciphers[..3],
            &[
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_128_GCM,
                russh::cipher::CHACHA20_POLY1305,
            ]
        );
        let sw_ciphers = preferred_bulk_ciphers_for(false);
        assert_eq!(
            &sw_ciphers[..3],
            &[
                russh::cipher::CHACHA20_POLY1305,
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_128_GCM,
            ]
        );
    }

    #[tokio::test]
    async fn upload_skips_precommit_fsync_when_commit_handle_advertised_and_keeps_it_when_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();
        let src = tmp.path().join("payload.bin");
        let payload = vec![0x5Au8; 256 * 1024];
        tokio::fs::write(&src, &payload).await.unwrap();

        // 1. Server advertises both `commit-handle@meshharbor.net` and `fsync@openssh.com`:
        //    upload must skip the redundant pre-commit `fsync` round-trip.
        let mut conn_with_commit = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn_with_commit.advertise_handle_ops = true;
        conn_with_commit.advertise_fsync = true;
        let out1 = upload_with_connector(&mut conn_with_commit, &src, "/with_commit.bin", 0, true, &[])
            .await
            .unwrap();
        assert_eq!(out1.bytes, payload.len() as u64);
        assert_eq!(conn_with_commit.commit_handle_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            conn_with_commit.fsync_calls.load(Ordering::SeqCst),
            0,
            "must skip redundant pre-commit fsync@openssh.com when commit-handle is advertised"
        );

        // 2. Server advertises `fsync@openssh.com` WITHOUT `commit-handle@meshharbor.net`:
        //    upload must keep calling `fsync@openssh.com` before close+rename.
        let mut conn_no_commit = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn_no_commit.advertise_handle_ops = false;
        conn_no_commit.advertise_fsync = true;
        let out2 = upload_with_connector(&mut conn_no_commit, &src, "/no_commit.bin", 0, true, &[])
            .await
            .unwrap();
        assert_eq!(out2.bytes, payload.len() as u64);
        assert_eq!(conn_no_commit.commit_handle_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            conn_no_commit.fsync_calls.load(Ordering::SeqCst),
            1,
            "must preserve pre-commit fsync@openssh.com when commit-handle is absent"
        );
    }

    #[tokio::test]
    async fn download_checkpoint_failure_preserves_durable_offset_and_cancels_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();
        let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| ((i * 73) % 251) as u8).collect();
        tokio::fs::write(remote_root.join("big.bin"), &payload).await.unwrap();

        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        let connected = conn.connect().await.unwrap();
        let handle = connected
            .sftp
            .open("/big.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();

        // 1. Checkpoint callback fails on the 2nd checkpoint -> `durable_offset` must stay at the 1st!
        let part1 = tmp.path().join("part1.bin");
        let mut f1 = tokio::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&part1)
            .await
            .unwrap();
        let policy = cp::pipeline::CheckpointPolicy {
            early_bytes: 256 * 1024,
            steady_bytes: 256 * 1024,
            steady_interval: Duration::from_secs(60),
        };
        let cp_calls = Arc::new(AtomicUsize::new(0));
        let cp_calls_c = cp_calls.clone();
        let (offsets, _hasher, res) = cp::pipeline::pipelined_download_range(
            &connected.sftp,
            &handle,
            &mut f1,
            0,
            payload.len() as u64,
            FastSha256::new(),
            8,
            false,
            None,
            None,
            policy,
            None,
            move |_bytes, _sha| {
                let n = cp_calls_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Ok(())
                    } else {
                        Err(anyhow!("injected metadata persistence failure"))
                    }
                }
            },
        )
        .await;
        assert!(res.is_err(), "checkpoint persistence failure must fail transfer");
        assert!(offsets.durable_offset >= 256 * 1024);
        assert!(
            offsets.durable_offset < offsets.verified_contiguous_offset,
            "failed checkpoint must NEVER advance durable_offset (durable={} verified={})",
            offsets.durable_offset,
            offsets.verified_contiguous_offset
        );
        let _ = connected.sftp.close_handle(&handle).await;
        let _ = connected.sftp.close_session();

        // 2. Cancellation triggers best-effort final checkpoint and stops promptly.
        let connected2 = conn.connect().await.unwrap();
        let handle2 = connected2
            .sftp
            .open("/big.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();
        let part2 = tmp.path().join("part2.bin");
        let mut f2 = tokio::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&part2)
            .await
            .unwrap();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_c = cancel.clone();
        let persisted = Arc::new(AtomicU64::new(0));
        let persisted_c = persisted.clone();
        let (offsets2, _hasher2, res2) = cp::pipeline::pipelined_download_range(
            &connected2.sftp,
            &handle2,
            &mut f2,
            0,
            payload.len() as u64,
            FastSha256::new(),
            4,
            false,
            None,
            None,
            cp::pipeline::CheckpointPolicy {
                early_bytes: 128 * 1024,
                steady_bytes: 16 * 1024 * 1024,
                steady_interval: Duration::from_secs(60),
            },
            Some(&cancel),
            move |bytes, _sha| {
                persisted_c.store(bytes, Ordering::SeqCst);
                // Cancel right after the early checkpoint fires.
                cancel_c.store(true, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await;
        assert!(res2.is_err(), "cancelled download must return error");
        assert!(offsets2.durable_offset >= 128 * 1024);
        assert_eq!(offsets2.durable_offset, persisted.load(Ordering::SeqCst));
        let _ = connected2.sftp.close_handle(&handle2).await;
        let _ = connected2.sftp.close_session();
    }

    #[tokio::test]
    async fn multistream_ranged_download_work_stealing_drop_recovery_bwlimit_resume_and_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        // Build a 10 MiB deterministic file (>= 8 MiB threshold for explicit `--streams 4`).
        let file_size: usize = 10 * 1024 * 1024;
        let mut payload = vec![0u8; file_size];
        let mut state: u64 = 0xD1B5_4A32_D192_ED03;
        for (idx, chunk) in payload.chunks_mut(4096).enumerate() {
            if idx % 3 == 0 {
                // Compressible segment
                chunk.fill((idx % 251) as u8);
            } else {
                // Pseudo-random incompressible segment
                for b in chunk.iter_mut() {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    *b = (state >> 56) as u8;
                }
            }
        }
        let expected_sha = hex::encode(Sha256::digest(&payload));
        tokio::fs::write(remote_root.join("large.bin"), &payload).await.unwrap();

        // Case A: 4-stream ranged download where stream #1 drops mid-transfer ->
        // surviving streams steal remaining 4 MiB extents and finish with 0 reconnects!
        let dst_a = tmp.path().join("out_a.bin");
        let mut conn_a = FaultySftpConnector::new(
            remote_root.clone(),
            vec![None, Some(96 * 1024), None, None],
        );
        conn_a.advertise_handle_ops = true;
        conn_a.advertise_deflate = true;
        let out_a = download_with_connector_opts(
            &mut conn_a,
            "/large.bin",
            &dst_a,
            cp::args::StreamsSpec::Fixed(4),
            true,
            true, // `--verify` post-commit disk readback!
            16,
            None,
            2,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(out_a.bytes, file_size as u64);
        assert_eq!(out_a.sha256_hex, expected_sha);
        assert_eq!(out_a.reconnects, 0, "work-stealing should finish without outer reconnect");
        assert!(
            conn_a.attempt_idx.load(Ordering::SeqCst) >= 3,
            "expected multiple parallel streams to open (got {})",
            conn_a.attempt_idx.load(Ordering::SeqCst)
        );
        assert_eq!(tokio::fs::read(&dst_a).await.unwrap(), payload);

        // Case B: Stream #0 (the primary stream!) drops after reading one chunk ->
        // surviving secondary streams finish stealing all extents AND live-session
        // failover completes EOF verification with 0 outer reconnects!
        let dst_b = tmp.path().join("out_b.bin");
        let mut conn_b = FaultySftpConnector::new(
            remote_root.clone(),
            vec![Some(192 * 1024), None, None, None],
        );
        conn_b.advertise_handle_ops = true;
        let out_b = download_with_connector_opts(
            &mut conn_b,
            "/large.bin",
            &dst_b,
            cp::args::StreamsSpec::Fixed(4),
            false,
            false,
            16,
            None,
            2,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(out_b.bytes, file_size as u64);
        assert_eq!(out_b.sha256_hex, expected_sha);
        assert_eq!(out_b.reconnects, 0, "primary stream drop must fail over seamlessly");
        assert_eq!(tokio::fs::read(&dst_b).await.unwrap(), payload);

        // Case C: Shared `--bwlimit` across 4 streams finishes byte-exact.
        let dst_c = tmp.path().join("out_c.bin");
        let mut conn_c = FaultySftpConnector::new(remote_root.clone(), vec![None; 4]);
        let bw = Some(Arc::new(cp::pipeline::BandwidthLimiter::new(
            512 * 1024 * 1024,
        )));
        let out_c = download_with_connector_opts(
            &mut conn_c,
            "/large.bin",
            &dst_c,
            cp::args::StreamsSpec::Fixed(4),
            false,
            false,
            16,
            bw,
            1,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(out_c.bytes, file_size as u64);
        assert_eq!(out_c.sha256_hex, expected_sha);

        // Case D: Resume compatibility with v7.1 `data.part` + `data.part.meta`
        // (`durable_offset` = 2 MiB) in multi-stream mode!
        let dst_d = tmp.path().join("out_d.bin");
        let mut conn_d = FaultySftpConnector::new(remote_root.clone(), vec![None; 4]);
        let scope_d = conn_d.target_scope().to_string();
        let tag_d = part_tag("dn", &scope_d, "/large.bin", &dst_d.to_string_lossy());
        let stage_d = local_stage_dir_path(&dst_d, &tag_d);
        let pinned_d = open_local_private_stage_dir_pinned(&stage_d).unwrap();
        let prefix_len: usize = 2 * 1024 * 1024;
        {
            let mut pf = pinned_d.open_private_file("data.part", true, true, true).unwrap();
            // Write valid 2 MiB prefix PLUS 64 KiB of uncheckpointed dirty garbage tail
            // to prove multi-stream resume truncates to `durable_offset` (`prefix_bytes`)!
            pf.write_all(&payload[..prefix_len]).unwrap();
            pf.write_all(&vec![0xEEu8; 64 * 1024]).unwrap();
            pf.sync_all().unwrap();
        }
        let remote_mtime = std::fs::metadata(remote_root.join("large.bin"))
            .unwrap()
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| u32::try_from(d.as_secs()).ok());
        write_private_meta_in_stage(
            &pinned_d,
            "data.part.meta",
            &DownloadMeta {
                remote_size: file_size as u64,
                remote_mtime,
                prefix_bytes: prefix_len as u64,
                prefix_sha256: hex::encode(Sha256::digest(&payload[..prefix_len])),
            },
        )
        .unwrap();
        drop(pinned_d);

        let out_d = download_with_connector_opts(
            &mut conn_d,
            "/large.bin",
            &dst_d,
            cp::args::StreamsSpec::Fixed(4),
            false,
            true,
            16,
            None,
            1,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(out_d.bytes, file_size as u64);
        assert_eq!(out_d.resumed_from, prefix_len as u64);
        assert_eq!(out_d.sha256_hex, expected_sha);
        assert_eq!(tokio::fs::read(&dst_d).await.unwrap(), payload);

        // Case E: Extra connections fail (e.g. server session limit) -> graceful fallback to 1 stream!
        let dst_e = tmp.path().join("out_e.bin");
        let mut conn_e = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn_e.fail_connect_from_attempt = Some(1);
        let out_e = download_with_connector_opts(
            &mut conn_e,
            "/large.bin",
            &dst_e,
            cp::args::StreamsSpec::Fixed(4),
            false,
            false,
            16,
            None,
            0,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(out_e.bytes, file_size as u64);
        assert_eq!(out_e.sha256_hex, expected_sha);
        assert_eq!(tokio::fs::read(&dst_e).await.unwrap(), payload);
    }

    fn test_anchor_bytes_type<T>(_anchor: &T, val: T) -> T {
        val
    }

    async fn test_read_sftp_packet<R: tokio::io::AsyncRead + Unpin>(
        input: &mut R,
    ) -> Option<russh_sftp::protocol::Packet> {
        let len = input.read_u32().await.ok()? as usize;
        if len == 0 || len > 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; len];
        input.read_exact(&mut buf).await.ok()?;
        let anchor = russh_sftp::ser::to_bytes(&0u8).ok()?;
        let mut bytes = test_anchor_bytes_type(&anchor, buf.into());
        russh_sftp::protocol::Packet::try_from(&mut bytes).ok()
    }

    async fn test_write_sftp_packet<W: tokio::io::AsyncWrite + Unpin>(
        output: &mut W,
        pkt: russh_sftp::protocol::Packet,
    ) -> bool {
        let Ok(anchor) = russh_sftp::ser::to_bytes(&0u8) else {
            return false;
        };
        let Ok(bytes) = TryFrom::try_from(pkt) else {
            return false;
        };
        let bytes = test_anchor_bytes_type(&anchor, bytes);
        output.write_all(&bytes).await.is_ok() && output.flush().await.is_ok()
    }

    fn test_sftp_version_with_limits(
        max_read: u64,
        advertise_hash_handle: bool,
    ) -> russh_sftp::protocol::Packet {
        let mut ver = Version::new();
        ver.extensions
            .insert(russh_sftp::extensions::LIMITS.to_string(), "1".to_string());
        if advertise_hash_handle {
            ver.extensions
                .insert(HASH_HANDLE_EXT.to_string(), "1".to_string());
        }
        let _ = max_read;
        russh_sftp::protocol::Packet::Version(ver)
    }

    #[tokio::test]
    async fn reorder_cap_delayed_short_first_chunk_completes_without_truncation_for_download_stdout_and_hash() {
        use russh_sftp::extensions::LimitsExtension;
        use russh_sftp::protocol::Packet;

        // 5 MiB deterministic payload with a 4 MiB (CONSTRAINED_MAX_REORDER_BYTES) reorder cap.
        let file_size: usize = 5 * 1024 * 1024;
        let payload: Arc<Vec<u8>> = Arc::new(
            (0..file_size)
                .map(|i| ((i.wrapping_mul(131) ^ (i >> 9)) & 0xff) as u8)
                .collect(),
        );
        let expected_sha = hex::encode(Sha256::digest(&*payload));

        let spawn_delayed_short_server = |payload: Arc<Vec<u8>>| {
            let delayed_triggered = Arc::new(AtomicBool::new(false));
            let gap_dispatched = Arc::new(AtomicBool::new(false));
            let dt = delayed_triggered.clone();
            let gd = gap_dispatched.clone();
            let (client_io, mut server_io) = tokio::io::duplex(2 * 1024 * 1024);
            tokio::spawn(async move {
                let mut delayed_first: Option<(u32, u32)> = None;
                let mut ooo_bytes_sent: usize = 0;
                while let Some(pkt) = test_read_sftp_packet(&mut server_io).await {
                    match pkt {
                        Packet::Init(_) => {
                            if !test_write_sftp_packet(
                                &mut server_io,
                                test_sftp_version_with_limits(256 * 1024, false),
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Packet::Extended(ext) if ext.request == russh_sftp::extensions::LIMITS => {
                            let lim = LimitsExtension {
                                max_packet_len: 512 * 1024,
                                max_read_len: 256 * 1024,
                                max_write_len: 256 * 1024,
                                max_open_handles: 64,
                            };
                            let data = russh_sftp::ser::to_bytes(&lim).unwrap().to_vec();
                            let rep = Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                                id: ext.id,
                                data,
                            });
                            if !test_write_sftp_packet(&mut server_io, rep).await {
                                break;
                            }
                        }
                        Packet::Stat(req) => {
                            let attrs = FileAttributes {
                                size: Some(payload.len() as u64),
                                permissions: Some(0o100644),
                                mtime: Some(1_700_000_000),
                                ..FileAttributes::empty()
                            };
                            if !test_write_sftp_packet(
                                &mut server_io,
                                Packet::Attrs(Attrs { id: req.id, attrs }),
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Packet::Open(req) => {
                            if !test_write_sftp_packet(
                                &mut server_io,
                                Packet::Handle(Handle {
                                    id: req.id,
                                    handle: "h1".into(),
                                }),
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Packet::Close(req) => {
                            let _ = test_write_sftp_packet(
                                &mut server_io,
                                Packet::Status(Status {
                                    id: req.id,
                                    status_code: StatusCode::Ok,
                                    error_message: "Ok".into(),
                                    language_tag: "en-US".into(),
                                }),
                            )
                            .await;
                        }
                        Packet::Read(req) => {
                            let off = req.offset as usize;
                            let want = req.len as usize;
                            // Hold the first chunk at offset 0 until >= 4 MiB of later chunks
                            // have filled the client's 4 MiB reorder buffer, then reply SHORT (64 KiB)!
                            if off == 0 && !dt.load(Ordering::SeqCst) && delayed_first.is_none() {
                                delayed_first = Some((req.id, req.len));
                                continue;
                            }
                            if off == 64 * 1024 && dt.load(Ordering::SeqCst) {
                                gd.store(true, Ordering::SeqCst);
                            }
                            if off >= payload.len() {
                                let _ = test_write_sftp_packet(
                                    &mut server_io,
                                    Packet::Status(Status {
                                        id: req.id,
                                        status_code: StatusCode::Eof,
                                        error_message: "EOF".into(),
                                        language_tag: "en-US".into(),
                                    }),
                                )
                                .await;
                                continue;
                            }
                            let end = off.saturating_add(want).min(payload.len());
                            let data = payload[off..end].to_vec();
                            if delayed_first.is_some() {
                                ooo_bytes_sent += data.len();
                            }
                            if !test_write_sftp_packet(
                                &mut server_io,
                                Packet::Data(Data { id: req.id, data }),
                            )
                            .await
                            {
                                break;
                            }
                            if ooo_bytes_sent >= cp::pipeline::CONSTRAINED_MAX_REORDER_BYTES
                                && let Some((first_id, _)) = delayed_first.take()
                            {
                                dt.store(true, Ordering::SeqCst);
                                let short_first = payload[..64 * 1024].to_vec();
                                if !test_write_sftp_packet(
                                    &mut server_io,
                                    Packet::Data(Data {
                                        id: first_id,
                                        data: short_first,
                                    }),
                                )
                                .await
                                {
                                    break;
                                }
                            }
                        }
                        other => {
                            let id = other.get_request_id();
                            let _ = test_write_sftp_packet(
                                &mut server_io,
                                Packet::Status(Status {
                                    id,
                                    status_code: StatusCode::OpUnsupported,
                                    error_message: "unsupported".into(),
                                    language_tag: "en-US".into(),
                                }),
                            )
                            .await;
                        }
                    }
                }
            });
            (client_io, delayed_triggered, gap_dispatched)
        };

        // 1. Pipelined file download (`pipelined_download_range`)
        let tmp = tempfile::tempdir().unwrap();
        let (io1, dt1, gd1) = spawn_delayed_short_server(payload.clone());
        let sftp1 = SftpClient::init(io1, Some(10)).await.unwrap();
        let h1 = sftp1
            .open("/big.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();
        let dl_path = tmp.path().join("dl.part");
        let mut dl_file = tokio::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&dl_path)
            .await
            .unwrap();
        let (offsets, hasher, res) = cp::pipeline::with_test_reorder_cap(
            cp::pipeline::CONSTRAINED_MAX_REORDER_BYTES,
            cp::pipeline::pipelined_download_range(
                &sftp1,
                &h1,
                &mut dl_file,
                0,
                file_size as u64,
                FastSha256::new(),
                32,
                false,
                None,
                None,
                cp::pipeline::CheckpointPolicy::default(),
                None,
                |_bytes, _sha| async { Ok(()) },
            ),
        )
        .await;
        res.expect("pipelined_download_range must not truncate under full 4 MiB reorder cap");
        assert!(dt1.load(Ordering::SeqCst), "delayed short first chunk must have triggered");
        assert!(gd1.load(Ordering::SeqCst), "cursor gap at 64 KiB must have dispatched while reorder buffer was full");
        assert_eq!(offsets.verified_contiguous_offset, file_size as u64);
        assert_eq!(hex::encode(hasher.finalize()), expected_sha);
        drop(dl_file);
        assert_eq!(tokio::fs::read(&dl_path).await.unwrap(), *payload);
        let _ = sftp1.close_handle(&h1).await;

        // 2. Stdout streaming (`download_writer_over_session`)
        let (io2, dt2, gd2) = spawn_delayed_short_server(payload.clone());
        let sftp2 = SftpClient::init(io2, Some(10)).await.unwrap();
        let mut out_buf = Vec::new();
        let progress = cp::progress::ProgressTracker::new(cp::args::ProgressMode::None, 1, file_size as u64);
        let (stdout_len, stdout_sha) = cp::pipeline::with_test_reorder_cap(
            cp::pipeline::CONSTRAINED_MAX_REORDER_BYTES,
            cp::sync::download_writer_over_session(
                &sftp2,
                "/big.bin",
                false,
                32,
                None,
                &progress,
                &mut out_buf,
            ),
        )
        .await
        .expect("stdout stream must not truncate under full 4 MiB reorder cap");
        assert!(dt2.load(Ordering::SeqCst));
        assert!(gd2.load(Ordering::SeqCst));
        assert_eq!(stdout_len, file_size as u64);
        assert_eq!(stdout_sha, expected_sha);
        assert_eq!(out_buf, *payload);

        // 3. Fallback streaming hash (`hash_remote_handle_pipelined`)
        let (io3, dt3, gd3) = spawn_delayed_short_server(payload.clone());
        let sftp3 = SftpClient::init(io3, Some(10)).await.unwrap();
        let h3 = sftp3
            .open("/big.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();
        let fallback_sha = cp::pipeline::with_test_reorder_cap(
            cp::pipeline::CONSTRAINED_MAX_REORDER_BYTES,
            cp::pipeline::hash_remote_handle_pipelined(
                &sftp3,
                &h3,
                "/big.bin",
                0,
                file_size as u64,
                32,
            ),
        )
        .await
        .expect("fallback hash must not truncate under full 4 MiB reorder cap");
        assert!(dt3.load(Ordering::SeqCst));
        assert!(gd3.load(Ordering::SeqCst));
        assert_eq!(fallback_sha, expected_sha);
        let _ = sftp3.close_handle(&h3).await;
    }

    #[tokio::test]
    async fn multistream_out_of_order_chunk_b_before_a_worker_drop_never_overwrites_verified_bytes() {
        use russh_sftp::extensions::LimitsExtension;
        use russh_sftp::protocol::Packet;

        // Single 4 MiB extent with 256 KiB chunks:
        // Stream #0 receives chunk B [256K..512K) BEFORE chunk A [0..256K), writes chunk B
        // to disk and marks it in both ext_tracker and coord tracker, then drops when chunk C
        // [512K..768K) is requested (leaving chunk A missing!).
        // Replacement Stream #1 steals ONLY unwritten gaps [0..256K) and [512K..4M) and MUST
        // NEVER request or overwrite [256K..512K)!
        let file_size: usize = 4 * 1024 * 1024;
        let payload_v1: Arc<Vec<u8>> = Arc::new(
            (0..file_size)
                .map(|i| ((i.wrapping_mul(97) ^ (i >> 8)) & 0xff) as u8)
                .collect(),
        );
        let expected_sha = hex::encode(Sha256::digest(&*payload_v1));

        let stream0_dropped_after_b = Arc::new(AtomicBool::new(false));
        let stream1_touched_chunk_b = Arc::new(AtomicBool::new(false));

        // Stream #0 server: serves [256K..512K) immediately while holding [0..256K), then
        // drops the instant [512K..768K) arrives (proving [256K..512K) pwrite + mark_acked finished!).
        let (c0, mut s0) = tokio::io::duplex(1024 * 1024);
        let p0 = payload_v1.clone();
        let dropped_flag = stream0_dropped_after_b.clone();
        tokio::spawn(async move {
            let mut held_a = false;
            let mut served_b = false;
            while let Some(pkt) = test_read_sftp_packet(&mut s0).await {
                match pkt {
                    Packet::Init(_) => {
                        if !test_write_sftp_packet(&mut s0, test_sftp_version_with_limits(256 * 1024, false)).await {
                            break;
                        }
                    }
                    Packet::Extended(ext) if ext.request == russh_sftp::extensions::LIMITS => {
                        let lim = LimitsExtension {
                            max_packet_len: 512 * 1024,
                            max_read_len: 256 * 1024,
                            max_write_len: 256 * 1024,
                            max_open_handles: 64,
                        };
                        let rep = Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                            id: ext.id,
                            data: russh_sftp::ser::to_bytes(&lim).unwrap().to_vec(),
                        });
                        if !test_write_sftp_packet(&mut s0, rep).await {
                            break;
                        }
                    }
                    Packet::Open(req) => {
                        if !test_write_sftp_packet(
                            &mut s0,
                            Packet::Handle(Handle {
                                id: req.id,
                                handle: "h0".into(),
                            }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Read(req) => {
                        if req.offset == 0 && !held_a {
                            held_a = true;
                            continue;
                        }
                        if req.offset == 256 * 1024 && !served_b {
                            served_b = true;
                            let end = (req.offset as usize + req.len as usize).min(p0.len());
                            let data = p0[req.offset as usize..end].to_vec();
                            if !test_write_sftp_packet(
                                &mut s0,
                                Packet::Data(Data { id: req.id, data }),
                            )
                            .await
                            {
                                break;
                            }
                            continue;
                        }
                        if served_b {
                            // Stream #0 already wrote & acked chunk B [256K..512K) and now issued
                            // its next pipelined read while chunk A [0..256K) is still missing -> drop!
                            dropped_flag.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    Packet::Close(req) => {
                        let _ = test_write_sftp_packet(
                            &mut s0,
                            Packet::Status(Status {
                                id: req.id,
                                status_code: StatusCode::Ok,
                                error_message: "Ok".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                    other => {
                        let _ = test_write_sftp_packet(
                            &mut s0,
                            Packet::Status(Status {
                                id: other.get_request_id(),
                                status_code: StatusCode::OpUnsupported,
                                error_message: "unsupported".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                }
            }
            drop(s0);
        });

        // Stream #1 server (replacement worker): poisons [256K..512K) with 0xEE if EVER
        // requested again, proving NO byte in [256K..512K) is ever re-fetched or overwritten!
        let (c1, mut s1) = tokio::io::duplex(1024 * 1024);
        let p1 = payload_v1.clone();
        let touched_b = stream1_touched_chunk_b.clone();
        tokio::spawn(async move {
            while let Some(pkt) = test_read_sftp_packet(&mut s1).await {
                match pkt {
                    Packet::Init(_) => {
                        if !test_write_sftp_packet(&mut s1, test_sftp_version_with_limits(256 * 1024, false)).await {
                            break;
                        }
                    }
                    Packet::Extended(ext) if ext.request == russh_sftp::extensions::LIMITS => {
                        let lim = LimitsExtension {
                            max_packet_len: 512 * 1024,
                            max_read_len: 256 * 1024,
                            max_write_len: 256 * 1024,
                            max_open_handles: 64,
                        };
                        let rep = Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                            id: ext.id,
                            data: russh_sftp::ser::to_bytes(&lim).unwrap().to_vec(),
                        });
                        if !test_write_sftp_packet(&mut s1, rep).await {
                            break;
                        }
                    }
                    Packet::Open(req) => {
                        if !test_write_sftp_packet(
                            &mut s1,
                            Packet::Handle(Handle {
                                id: req.id,
                                handle: "h1".into(),
                            }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Read(req) => {
                        let start = req.offset as usize;
                        let end = start.saturating_add(req.len as usize).min(p1.len());
                        let data = if start < 512 * 1024 && end > 256 * 1024 {
                            touched_b.store(true, Ordering::SeqCst);
                            vec![0xEE; end - start]
                        } else {
                            p1[start..end].to_vec()
                        };
                        if !test_write_sftp_packet(
                            &mut s1,
                            Packet::Data(Data { id: req.id, data }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Close(req) => {
                        let _ = test_write_sftp_packet(
                            &mut s1,
                            Packet::Status(Status {
                                id: req.id,
                                status_code: StatusCode::Ok,
                                error_message: "Ok".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                    other => {
                        let _ = test_write_sftp_packet(
                            &mut s1,
                            Packet::Status(Status {
                                id: other.get_request_id(),
                                status_code: StatusCode::OpUnsupported,
                                error_message: "unsupported".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                }
            }
        });

        let sftp0 = SftpClient::init(c0, Some(10)).await.unwrap();
        let sftp1 = SftpClient::init(c1, Some(10)).await.unwrap();
        let h0 = sftp0
            .open("/target.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();
        let h1 = sftp1
            .open("/target.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let part_path = tmp.path().join("data.part");
        let std_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&part_path)
            .unwrap();
        let file_arc = Arc::new(std_file);

        // concurrency = 4 across 2 streams => 2 requests/stream so Stream #0 issues
        // [0..256K) and [256K..512K) concurrently!
        let (offsets, hasher, res) = cp::pipeline::pipelined_download_multistream(
            &[&sftp0, &sftp1],
            &[h0, h1],
            file_arc.clone(),
            0,
            file_size as u64,
            FastSha256::new(),
            4,
            false,
            None,
            None,
            cp::pipeline::CheckpointPolicy::default(),
            None,
            |_bytes, _sha| async { Ok(()) },
        )
        .await;

        res.expect("replacement worker must cleanly finish unwritten gaps after stream #0 drop");
        assert!(
            stream0_dropped_after_b.load(Ordering::SeqCst),
            "test must have exercised out-of-order chunk B write + stream #0 drop before chunk A"
        );
        assert!(
            !stream1_touched_chunk_b.load(Ordering::SeqCst),
            "replacement worker MUST NEVER re-fetch or overwrite already-written chunk B [256K..512K)"
        );
        assert_eq!(offsets.verified_contiguous_offset, file_size as u64);

        let streamed_sha = hex::encode(hasher.finalize());
        drop(file_arc);
        let disk_sha = hash_file_sha256(&part_path).unwrap();
        assert_eq!(
            streamed_sha, disk_sha,
            "final disk SHA-256 MUST always match streaming digest"
        );
        assert_eq!(disk_sha, expected_sha);
        assert_eq!(std::fs::read(&part_path).unwrap(), *payload_v1);
    }

    #[tokio::test]
    async fn download_without_hash_file_detects_atomic_replacement_and_resets_durable_offset() {
        use russh_sftp::extensions::LimitsExtension;
        use russh_sftp::protocol::Packet;

        // Reproduces P1 #5 + P2 #10:
        // Server does NOT advertise `hash-file@meshharbor.net` (even if it advertises
        // `hash-handle@meshharbor.net`!). Mid-download, remote pathname `/target.bin` is
        // atomically replaced with a DIFFERENT file of the EXACT SAME size and mtime.
        // Final verification MUST call `hash_remote_range()` (opening a fresh handle on
        // pathname `/target.bin` rather than hashing the stale unlinked handle!), catch
        // the mismatch, discard the partial, AND reset `state.durable_offset = 0`!
        let file_size: usize = 512 * 1024;
        let v1_bytes: Arc<Vec<u8>> = Arc::new(vec![0xAA; file_size]);
        let v2_bytes: Arc<Vec<u8>> = Arc::new(vec![0xBB; file_size]);
        let v2_sha = hex::encode(Sha256::digest(&*v2_bytes));
        let fixed_mtime = 1_700_000_123u32;

        let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);
        let v1_c = v1_bytes.clone();
        let v2_c = v2_bytes.clone();
        tokio::spawn(async move {
            let mut open_count = 0usize;
            let mut handle_data: HashMap<String, Arc<Vec<u8>>> = HashMap::new();
            while let Some(pkt) = test_read_sftp_packet(&mut server_io).await {
                match pkt {
                    Packet::Init(_) => {
                        // Advertise `hash-handle` WITHOUT `hash-file` to prove stale handle is NOT used!
                        if !test_write_sftp_packet(
                            &mut server_io,
                            test_sftp_version_with_limits(256 * 1024, true),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Extended(ext) if ext.request == russh_sftp::extensions::LIMITS => {
                        let lim = LimitsExtension {
                            max_packet_len: 512 * 1024,
                            max_read_len: 256 * 1024,
                            max_write_len: 256 * 1024,
                            max_open_handles: 64,
                        };
                        let rep = Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                            id: ext.id,
                            data: russh_sftp::ser::to_bytes(&lim).unwrap().to_vec(),
                        });
                        if !test_write_sftp_packet(&mut server_io, rep).await {
                            break;
                        }
                    }
                    Packet::Extended(ext) if ext.request == HASH_HANDLE_EXT => {
                        // If the client mistakenly called `hash-handle` on stale handle "h1",
                        // this would return v1's SHA-256 and silently approve stale data!
                        let hlen = u32::from_be_bytes(ext.data[..4].try_into().unwrap()) as usize;
                        let h = std::str::from_utf8(&ext.data[4..4 + hlen]).unwrap();
                        let data = handle_data.get(h).unwrap();
                        let digest = Sha256::digest(data.as_slice()).to_vec();
                        let rep = Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                            id: ext.id,
                            data: digest,
                        });
                        if !test_write_sftp_packet(&mut server_io, rep).await {
                            break;
                        }
                    }
                    Packet::Stat(russh_sftp::protocol::Stat { id, .. })
                    | Packet::Lstat(russh_sftp::protocol::Lstat { id, .. }) => {
                        let attrs = FileAttributes {
                            size: Some(file_size as u64),
                            permissions: Some(0o100644),
                            mtime: Some(fixed_mtime),
                            ..FileAttributes::empty()
                        };
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Attrs(Attrs { id, attrs }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Fstat(req) => {
                        let attrs = FileAttributes {
                            size: Some(file_size as u64),
                            permissions: Some(0o100644),
                            mtime: Some(fixed_mtime),
                            ..FileAttributes::empty()
                        };
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Attrs(Attrs { id: req.id, attrs }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Open(req) => {
                        open_count += 1;
                        let h = format!("h{open_count}");
                        // First open binds to v1; immediately afterward, pathname `/target.bin`
                        // is atomically replaced with v2 (same size, same mtime), so any fresh
                        // pathname open (`open_count >= 2`) sees v2!
                        let data = if open_count == 1 {
                            v1_c.clone()
                        } else {
                            v2_c.clone()
                        };
                        handle_data.insert(h.clone(), data);
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Handle(Handle { id: req.id, handle: h }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Read(req) => {
                        let Some(data) = handle_data.get(&req.handle) else {
                            let _ = test_write_sftp_packet(
                                &mut server_io,
                                Packet::Status(Status {
                                    id: req.id,
                                    status_code: StatusCode::Failure,
                                    error_message: "bad handle".into(),
                                    language_tag: "en-US".into(),
                                }),
                            )
                            .await;
                            continue;
                        };
                        let off = req.offset as usize;
                        if off >= data.len() {
                            let _ = test_write_sftp_packet(
                                &mut server_io,
                                Packet::Status(Status {
                                    id: req.id,
                                    status_code: StatusCode::Eof,
                                    error_message: "EOF".into(),
                                    language_tag: "en-US".into(),
                                }),
                            )
                            .await;
                            continue;
                        }
                        let end = off.saturating_add(req.len as usize).min(data.len());
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Data(Data {
                                id: req.id,
                                data: data[off..end].to_vec(),
                            }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Close(req) => {
                        handle_data.remove(&req.handle);
                        let _ = test_write_sftp_packet(
                            &mut server_io,
                            Packet::Status(Status {
                                id: req.id,
                                status_code: StatusCode::Ok,
                                error_message: "Ok".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                    other => {
                        let _ = test_write_sftp_packet(
                            &mut server_io,
                            Packet::Status(Status {
                                id: other.get_request_id(),
                                status_code: StatusCode::OpUnsupported,
                                error_message: "unsupported".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                }
            }
        });

        let sftp = SftpClient::init(client_io, Some(10)).await.unwrap();
        assert!(!sftp.has_hash_file);
        assert!(sftp.has_hash_handle);

        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("target.bin");
        let tag = part_tag("dn", "test-scope", "/target.bin", &dst.to_string_lossy());
        let stage_dir = local_stage_dir_path(&dst, &tag);
        let pinned_stage = open_local_private_stage_dir_pinned(&stage_dir).unwrap();
        let local_lock = LocalLockGuard::acquire(&stage_dir.join("transfer.lock")).unwrap();
        let mut st = DownloadFileState {
            remote_src: "/target.bin".into(),
            local_dst: dst.clone(),
            local_stage_dir: stage_dir.clone(),
            pinned_stage: Arc::new(pinned_stage),
            _local_lock: local_lock,
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 8,
            streams: cp::args::StreamsSpec::Auto,
            bw: None,
            initial_resumed_from: None,
            durable_offset: 0,
        };

        // Attempt 1: downloads v1 through handle h1, then verifies pathname via `hash_remote_range()`
        // -> catches atomic replacement to v2, discards partial, AND resets `durable_offset` to 0!
        let err1 = download_file_over_session(&sftp, &mut st, None)
            .await
            .expect_err("atomic same-size/same-mtime replacement must be rejected");
        assert!(matches!(err1, TransferAttemptErr::Transient(_)));
        assert_eq!(
            st.durable_offset, 0,
            "source mutation discard MUST reset durable_offset to 0 (no stale nonzero offset)"
        );
        assert!(!dst.exists(), "stale v1 bytes must NEVER be committed");

        // Attempt 2: cleanly downloads and commits fresh v2!
        let (bytes2, sha2) = download_file_over_session(&sftp, &mut st, None)
            .await
            .expect("retry after source mutation must succeed with fresh v2");
        assert_eq!(bytes2, file_size as u64);
        assert_eq!(sha2, v2_sha);
        assert_eq!(st.durable_offset, file_size as u64);
        assert_eq!(std::fs::read(&dst).unwrap(), *v2_bytes);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_refuses_to_commit_after_same_size_staged_part_mutation() {
        use russh_sftp::extensions::LimitsExtension;
        use russh_sftp::protocol::Packet;

        let file_size: usize = 512 * 1024;
        let payload: Arc<Vec<u8>> = Arc::new(make_pattern_bytes(file_size, 42));
        let expected_sha = hex::encode(Sha256::digest(&*payload));
        let fixed_mtime = 1_700_000_456u32;

        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("target.bin");
        let sentinel = b"EXISTING-DEST-MUST-NOT-BE-REPLACED";
        std::fs::write(&dst, sentinel).unwrap();

        let tag = part_tag("dn", "test-scope", "/target.bin", &dst.to_string_lossy());
        let stage_dir = local_stage_dir_path(&dst, &tag);
        let pinned_stage = open_local_private_stage_dir_pinned(&stage_dir).unwrap();
        let local_lock = LocalLockGuard::acquire(&stage_dir.join("transfer.lock")).unwrap();
        let part_path = stage_dir.join("data.part");
        let meta_path = stage_dir.join("data.part.meta");

        let mutated_once = Arc::new(AtomicBool::new(false));
        let mutated_srv = mutated_once.clone();
        let part_path_srv = part_path.clone();
        let payload_srv = payload.clone();

        let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);
        tokio::spawn(async move {
            let mut open_count = 0usize;
            while let Some(pkt) = test_read_sftp_packet(&mut server_io).await {
                match pkt {
                    Packet::Init(_) => {
                        if !test_write_sftp_packet(
                            &mut server_io,
                            test_sftp_version_with_limits(256 * 1024, false),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Extended(ext) if ext.request == russh_sftp::extensions::LIMITS => {
                        let lim = LimitsExtension {
                            max_packet_len: 512 * 1024,
                            max_read_len: 256 * 1024,
                            max_write_len: 256 * 1024,
                            max_open_handles: 64,
                        };
                        let rep = Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                            id: ext.id,
                            data: russh_sftp::ser::to_bytes(&lim).unwrap().to_vec(),
                        });
                        if !test_write_sftp_packet(&mut server_io, rep).await {
                            break;
                        }
                    }
                    Packet::Stat(russh_sftp::protocol::Stat { id, .. })
                    | Packet::Lstat(russh_sftp::protocol::Lstat { id, .. }) => {
                        let attrs = FileAttributes {
                            size: Some(file_size as u64),
                            permissions: Some(0o100644),
                            mtime: Some(fixed_mtime),
                            ..FileAttributes::empty()
                        };
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Attrs(Attrs { id, attrs }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Fstat(req) => {
                        let attrs = FileAttributes {
                            size: Some(file_size as u64),
                            permissions: Some(0o100644),
                            mtime: Some(fixed_mtime),
                            ..FileAttributes::empty()
                        };
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Attrs(Attrs { id: req.id, attrs }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Open(req) => {
                        open_count += 1;
                        let h = format!("h{open_count}");
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Handle(Handle {
                                id: req.id,
                                handle: h,
                            }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Read(req) => {
                        let off = req.offset as usize;
                        if off >= payload_srv.len() {
                            // Post-EOF trailing probe arrives strictly after the
                            // client flushed and synced `data.part` and computed
                            // its in-memory streaming SHA-256. Mutate 1 byte
                            // in-place (preserving exact size & inode) once!
                            if !mutated_srv.swap(true, Ordering::SeqCst) {
                                use std::io::{Read, Seek, SeekFrom, Write};
                                let mut f = std::fs::OpenOptions::new()
                                    .read(true)
                                    .write(true)
                                    .open(&part_path_srv)
                                    .expect("open staged data.part for 1-byte mutation");
                                let orig_len = f.metadata().unwrap().len();
                                assert_eq!(orig_len, payload_srv.len() as u64);
                                let flip_off = 300 * 1024u64;
                                f.seek(SeekFrom::Start(flip_off)).unwrap();
                                let mut b = [0u8; 1];
                                f.read_exact(&mut b).unwrap();
                                b[0] ^= 0xFF;
                                f.seek(SeekFrom::Start(flip_off)).unwrap();
                                f.write_all(&b).unwrap();
                                f.sync_all().unwrap();
                                assert_eq!(f.metadata().unwrap().len(), orig_len);
                            }
                            let _ = test_write_sftp_packet(
                                &mut server_io,
                                Packet::Status(Status {
                                    id: req.id,
                                    status_code: StatusCode::Eof,
                                    error_message: "EOF".into(),
                                    language_tag: "en-US".into(),
                                }),
                            )
                            .await;
                            continue;
                        }
                        let end = off.saturating_add(req.len as usize).min(payload_srv.len());
                        if !test_write_sftp_packet(
                            &mut server_io,
                            Packet::Data(Data {
                                id: req.id,
                                data: payload_srv[off..end].to_vec(),
                            }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Packet::Close(req) => {
                        let _ = test_write_sftp_packet(
                            &mut server_io,
                            Packet::Status(Status {
                                id: req.id,
                                status_code: StatusCode::Ok,
                                error_message: "Ok".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                    other => {
                        let _ = test_write_sftp_packet(
                            &mut server_io,
                            Packet::Status(Status {
                                id: other.get_request_id(),
                                status_code: StatusCode::OpUnsupported,
                                error_message: "unsupported".into(),
                                language_tag: "en-US".into(),
                            }),
                        )
                        .await;
                    }
                }
            }
        });

        let sftp = SftpClient::init(client_io, Some(10)).await.unwrap();
        let mut st = DownloadFileState {
            remote_src: "/target.bin".into(),
            local_dst: dst.clone(),
            local_stage_dir: stage_dir.clone(),
            pinned_stage: Arc::new(pinned_stage),
            _local_lock: local_lock,
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 8,
            streams: cp::args::StreamsSpec::Auto,
            bw: None,
            initial_resumed_from: None,
            durable_offset: 0,
        };

        // Attempt 1: 1-byte same-size in-place mutation of `data.part` before
        // final verify/commit MUST refuse to commit and preserve `dst` untouched.
        let err1 = download_file_over_session(&sftp, &mut st, None)
            .await
            .expect_err("same-size 1-byte staged .part mutation MUST refuse to commit");
        assert!(
            mutated_once.load(Ordering::SeqCst),
            "test server hook must have mutated data.part"
        );
        assert!(
            matches!(err1, TransferAttemptErr::Transient(_)),
            "expected Transient retryable error, got {err1:?}"
        );
        assert_eq!(
            st.durable_offset, 0,
            "failed pre-commit readback MUST reset durable_offset to 0"
        );
        assert_eq!(
            std::fs::read(&dst).unwrap(),
            sentinel,
            "corrupted staged .part MUST NEVER replace existing destination"
        );
        assert!(!part_path.exists(), "corrupted data.part must be unlinked");
        assert!(!meta_path.exists(), "stale data.part.meta must be unlinked");

        // Attempt 2: clean retry without local mutation must succeed and commit exact bytes.
        let (bytes2, sha2) = download_file_over_session(&sftp, &mut st, None)
            .await
            .expect("clean retry after staged-file corruption must succeed");
        assert_eq!(bytes2, file_size as u64);
        assert_eq!(sha2, expected_sha);
        assert_eq!(st.durable_offset, file_size as u64);
        assert_eq!(std::fs::read(&dst).unwrap(), *payload);
    }

    #[tokio::test]
    async fn bulk_channel_end_to_end_upload_download_resume_and_firewall_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(1_200_000, 0x5A);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // 1. Upload via direct bulk TCP channel with mid-stream drop + resume.
        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        up_conn.advertise_handle_ops = true;
        up_conn.advertise_bulk_channel = true;
        up_conn.bulk_drop_after_bytes = vec![Some(300 * 1024), None];
        let up_out = upload_with_connector(&mut up_conn, &local_src, "/bulk.bin", 3, true, &[0])
            .await
            .unwrap();
        assert_eq!(up_out.bytes, payload.len() as u64);
        assert_eq!(up_out.sha256_hex, expected_sha);
        assert_eq!(up_out.reconnects, 1);
        assert!(up_conn.bulk_calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(tokio::fs::read(remote_root.join("bulk.bin")).await.unwrap(), payload);

        // 2. Download via direct bulk TCP channel with mid-stream drop + resume,
        //    proving `--streams auto` opens ZERO extra SSH sessions when bulk is active.
        let dl_dst = tmp.path().join("dl.bin");
        let mut dl_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        dl_conn.advertise_handle_ops = true;
        dl_conn.advertise_bulk_channel = true;
        dl_conn.bulk_drop_after_bytes = vec![Some(350 * 1024), None];
        let dl_out = download_with_connector(&mut dl_conn, "/bulk.bin", &dl_dst, 3, true, &[0])
            .await
            .unwrap();
        assert_eq!(dl_out.bytes, payload.len() as u64);
        assert_eq!(dl_out.sha256_hex, expected_sha);
        assert_eq!(dl_out.reconnects, 1);
        assert_eq!(dl_out.resumed_from, 0);
        assert_eq!(
            dl_conn.attempt_idx.load(Ordering::SeqCst),
            2,
            "--streams auto with bulk-channel active must open 1 session per attempt (no extra streams)"
        );
        assert!(dl_conn.bulk_calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(tokio::fs::read(&dl_dst).await.unwrap(), payload);

        // 3. Strict host firewall (connection refused on bulk port) sets `bulk_disabled = true`
        //    and silently falls back to pipelined SFTP with ZERO errors/reconnects!
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let fb_dst = tmp.path().join("fallback.bin");
        let mut fb_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        fb_conn.advertise_handle_ops = true;
        fb_conn.advertise_bulk_channel = true;
        fb_conn.bulk_port_override = Some(closed_port);
        let fb_out = download_with_connector(&mut fb_conn, "/bulk.bin", &fb_dst, 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(fb_out.bytes, payload.len() as u64);
        assert_eq!(fb_out.sha256_hex, expected_sha);
        assert_eq!(fb_out.reconnects, 0);
        assert!(
            fb_conn.bulk_disabled.load(Ordering::SeqCst),
            "connect-refused bulk channel must latch bulk_disabled for the session"
        );
        assert_eq!(fb_conn.bulk_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tokio::fs::read(&fb_dst).await.unwrap(), payload);

        // Subsequent upload on the same connector skips bulk immediately (0 additional bulk_calls).
        let up_fb = upload_with_connector(&mut fb_conn, &local_src, "/bulk_fb.bin", 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(up_fb.bytes, payload.len() as u64);
        assert_eq!(up_fb.sha256_hex, expected_sha);
        assert_eq!(fb_conn.bulk_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn open_extra_download_sessions_dials_concurrently() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let mut conn = FaultySftpConnector::new(remote_root, vec![None; 4]);
        conn.connect_delay_ms = 120;
        let started = Instant::now();
        let extras = open_extra_download_sessions(&mut conn, 4).await;
        let elapsed = started.elapsed();
        assert_eq!(extras.len(), 3);
        assert!(
            elapsed < Duration::from_millis(300),
            "expected 3 concurrent 120ms dials to finish concurrently (<300ms), took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn bulk_channel_excludes_bwlimit_transfers_and_falls_back_to_paced_sftp() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(256 * 1024, 0x33);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("bw_src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();
        tokio::fs::write(remote_root.join("bw_remote.bin"), &payload)
            .await
            .unwrap();

        let bw = Arc::new(cp::pipeline::BandwidthLimiter::new(50 * 1024 * 1024));

        // 1. Download with `--bwlimit` active MUST skip bulk-channel (`bulk_calls == 0`)
        //    and complete cleanly via paced SFTP without tripping bulk idle timeouts.
        let dl_dst = tmp.path().join("bw_dl.bin");
        let mut dl_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        dl_conn.advertise_handle_ops = true;
        dl_conn.advertise_bulk_channel = true;
        let dl_out = download_with_connector_opts(
            &mut dl_conn,
            "/bw_remote.bin",
            &dl_dst,
            cp::args::StreamsSpec::Fixed(1),
            false,
            false,
            8,
            Some(bw.clone()),
            0,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(dl_out.bytes, payload.len() as u64);
        assert_eq!(dl_out.sha256_hex, expected_sha);
        assert_eq!(
            dl_conn.bulk_calls.load(Ordering::SeqCst),
            0,
            "download with bwlimit must fall back to paced SFTP without opening bulk channel"
        );
        assert!(!dl_conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(tokio::fs::read(&dl_dst).await.unwrap(), payload);

        // 2. Upload with `--bwlimit` active MUST also skip bulk-channel (`bulk_calls == 0`)
        //    and complete cleanly via paced SFTP.
        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        up_conn.advertise_handle_ops = true;
        up_conn.advertise_bulk_channel = true;
        let conn_sess = up_conn.connect().await.unwrap();
        let local_meta = tokio::fs::metadata(&local_src).await.unwrap();
        let mut up_state = UploadFileState {
            scope: up_conn.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: local_src.clone(),
            local_name: "bw_src.bin".into(),
            total_size: local_meta.len(),
            initial_mtime: local_meta.modified().ok(),
            local_atime: local_meta.accessed().ok(),
            local_mode: Some(0o644),
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 8,
            streams: cp::args::StreamsSpec::Auto,
            bw: Some(bw),
            remote_dst_raw: "/bw_uploaded.bin".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        let (up_bytes, up_sha) =
            upload_file_over_session(&conn_sess.sftp, &mut up_state, None)
                .await
                .unwrap();
        assert_eq!(up_bytes, payload.len() as u64);
        assert_eq!(up_sha, expected_sha);
        assert_eq!(
            up_conn.bulk_calls.load(Ordering::SeqCst),
            0,
            "upload with bwlimit must fall back to paced SFTP without opening bulk channel"
        );
        assert!(!up_conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(
            tokio::fs::read(remote_root.join("bw_uploaded.bin"))
                .await
                .unwrap(),
            payload
        );
    }

    #[test]
    fn kwg_fastlane_ip_validation_restricts_to_non_overlapping_100_126_subnet() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        assert!(is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(100, 126, 0, 1))));
        assert!(is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(100, 126, 42, 99))));
        assert!(is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(100, 126, 255, 254))));
        assert!(is_valid_kwg_fastlane_ip(IpAddr::V6(
            Ipv4Addr::new(100, 126, 1, 2).to_ipv6_mapped()
        )));
        assert!(!is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(100, 126, 0, 0))));
        assert!(!is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(100, 126, 255, 255))));
        assert!(!is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(100, 65, 0, 1))));
        assert!(!is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(100, 127, 0, 1))));
        assert!(!is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_valid_kwg_fastlane_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(!is_valid_kwg_fastlane_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[tokio::test]
    async fn bulk_channel_v2_prefers_fastlane_and_silently_falls_back_v2_to_v1_to_sftp() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(512 * 1024, 0x76);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("v2_src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // 1. Both v2 and v1 advertised -> v2 takes priority for upload & download; v1 untouched.
        let mut v2_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        v2_conn.advertise_handle_ops = true;
        v2_conn.advertise_bulk_channel = true;
        v2_conn.advertise_bulk_channel_v2 = true;
        let up_out = upload_with_connector(&mut v2_conn, &local_src, "/v2.bin", 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(up_out.bytes, payload.len() as u64);
        assert_eq!(up_out.sha256_hex, expected_sha);
        assert_eq!(v2_conn.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(v2_conn.bulk_calls.load(Ordering::SeqCst), 0);

        let v2_dl = tmp.path().join("v2_dl.bin");
        let dl_out = download_with_connector(&mut v2_conn, "/v2.bin", &v2_dl, 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(dl_out.bytes, payload.len() as u64);
        assert_eq!(dl_out.sha256_hex, expected_sha);
        assert_eq!(v2_conn.bulk_v2_calls.load(Ordering::SeqCst), 2);
        assert_eq!(v2_conn.bulk_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tokio::fs::read(&v2_dl).await.unwrap(), payload);

        // 2. v2 blocked (connection refused) -> silently disables v2 ONLY and falls back inline to v1.
        let closed_v2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_v2_port = closed_v2.local_addr().unwrap().port();
        drop(closed_v2);

        let fb_v1_dst = tmp.path().join("fb_v1.bin");
        let mut fb_v1 = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        fb_v1.advertise_handle_ops = true;
        fb_v1.advertise_bulk_channel = true;
        fb_v1.advertise_bulk_channel_v2 = true;
        fb_v1.bulk_v2_port_override = Some(closed_v2_port);
        let fb_v1_out = download_with_connector(&mut fb_v1, "/v2.bin", &fb_v1_dst, 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(fb_v1_out.bytes, payload.len() as u64);
        assert_eq!(fb_v1_out.sha256_hex, expected_sha);
        assert_eq!(fb_v1_out.reconnects, 0);
        assert!(fb_v1.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(!fb_v1.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(fb_v1.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fb_v1.bulk_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tokio::fs::read(&fb_v1_dst).await.unwrap(), payload);

        // 3. v2 replies with spoofed non-fast-lane IP -> rejected cleanly, falls back inline to v1.
        let mut spoof_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        spoof_conn.advertise_handle_ops = true;
        spoof_conn.advertise_bulk_channel = true;
        spoof_conn.advertise_bulk_channel_v2 = true;
        spoof_conn.bulk_v2_ip_override =
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 99)));
        let spoof_out = upload_with_connector(&mut spoof_conn, &local_src, "/spoof_fb.bin", 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(spoof_out.bytes, payload.len() as u64);
        assert_eq!(spoof_out.sha256_hex, expected_sha);
        assert_eq!(spoof_out.reconnects, 0);
        assert!(spoof_conn.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(!spoof_conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(spoof_conn.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(spoof_conn.bulk_calls.load(Ordering::SeqCst), 1);

        // 4. Both v2 and v1 blocked -> falls back cleanly all the way to pipelined SFTP with 0 reconnects.
        let closed_v1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_v1_port = closed_v1.local_addr().unwrap().port();
        drop(closed_v1);

        let fb_sftp_dst = tmp.path().join("fb_sftp.bin");
        let mut fb_all = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        fb_all.advertise_handle_ops = true;
        fb_all.advertise_bulk_channel = true;
        fb_all.advertise_bulk_channel_v2 = true;
        fb_all.bulk_v2_port_override = Some(closed_v2_port);
        fb_all.bulk_port_override = Some(closed_v1_port);
        let fb_all_out = download_with_connector(&mut fb_all, "/v2.bin", &fb_sftp_dst, 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(fb_all_out.bytes, payload.len() as u64);
        assert_eq!(fb_all_out.sha256_hex, expected_sha);
        assert_eq!(fb_all_out.reconnects, 0);
        assert!(fb_all.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(fb_all.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(fb_all.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fb_all.bulk_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tokio::fs::read(&fb_sftp_dst).await.unwrap(), payload);
    }

    #[test]
    fn validate_bulk_v2_peer_ip_requires_exact_derived_peer_kwg_ip() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let peer_v4 = IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8));
        // Exact derived fast-lane IP is accepted.
        assert!(validate_bulk_v2_peer_ip(
            Some(peer_v4),
            IpAddr::V4(Ipv4Addr::new(100, 126, 0, 8))
        ));
        // Derived MeshHarbor overlay IPv6 (`fd72:6f6f:6d6c::6441:0008` == 100.65.0.8) also maps to 100.126.0.8.
        let peer_v6 = IpAddr::V6("fd72:6f6f:6d6c::6441:8".parse::<Ipv6Addr>().unwrap());
        assert!(validate_bulk_v2_peer_ip(
            Some(peer_v6),
            IpAddr::V4(Ipv4Addr::new(100, 126, 0, 8))
        ));
        // Different peer's `100.126.x.y` MUST BE REJECTED!
        assert!(!validate_bulk_v2_peer_ip(
            Some(peer_v4),
            IpAddr::V4(Ipv4Addr::new(100, 126, 0, 99))
        ));
        // Loopback, public IP, regular overlay IP, or missing peer IP MUST BE REJECTED!
        assert!(!validate_bulk_v2_peer_ip(
            Some(peer_v4),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
        assert!(!validate_bulk_v2_peer_ip(
            Some(peer_v4),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        ));
        assert!(!validate_bulk_v2_peer_ip(Some(peer_v4), peer_v4));
        assert!(!validate_bulk_v2_peer_ip(
            None,
            IpAddr::V4(Ipv4Addr::new(100, 126, 0, 8))
        ));
    }

    #[tokio::test]
    async fn bulk_channel_v2_unbindable_local_kwg_ip_trips_v2_only_without_opening_v2_listener() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(256 * 1024, 0x39);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // Assign an unbindable local 100.126.x.y IP (not present on any local interface).
        // Client MUST fail bind locally, trip ONLY bulk_v2_disabled, skip bulk-channel-v2 RPC
        // (`bulk_v2_calls == 0`), never dial out default route, and finish over v1 with 0 reconnects!
        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn.advertise_handle_ops = true;
        conn.advertise_bulk_channel = true;
        conn.advertise_bulk_channel_v2 = true;
        conn.local_kwg_ip_override =
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 126, 254, 254)));

        let out = upload_with_connector(&mut conn, &local_src, "/unbindable.bin", 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(out.bytes, payload.len() as u64);
        assert_eq!(out.sha256_hex, expected_sha);
        assert_eq!(out.reconnects, 0);
        assert!(conn.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(!conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(
            conn.bulk_v2_calls.load(Ordering::SeqCst),
            0,
            "unbindable local mh-kwg0 IP must short-circuit before calling open_bulk_channel_v2"
        );
        assert_eq!(conn.bulk_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn bulk_channel_v2_stalled_first_byte_and_stalled_ack_trip_v2_only_and_recover_over_v1() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(256 * 1024, 0x5A);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let remote_file = remote_root.join("stall_dl.bin");
        tokio::fs::write(&remote_file, &payload).await.unwrap();
        let local_src = tmp.path().join("stall_up.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // 1. Download: v2 accepts TCP + 32-byte token, then stalls silently before first payload byte.
        //    Must time out cleanly at short first-data timeout (150ms, NOT 60s), trip ONLY
        //    `bulk_v2_disabled`, and fall straight through inline to v1 with 0 reconnects!
        let dl_dst = tmp.path().join("stall_dl_out.bin");
        let mut dl_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        dl_conn.advertise_handle_ops = true;
        dl_conn.advertise_bulk_channel = true;
        dl_conn.advertise_bulk_channel_v2 = true;
        dl_conn.bulk_v2_stall_before_first_byte = true;

        let t_dl = std::time::Instant::now();
        let dl_out = cp::pipeline::with_test_bulk_v2_first_data_timeout(
            Duration::from_millis(150),
            download_with_connector(&mut dl_conn, "/stall_dl.bin", &dl_dst, 0, true, &[0]),
        )
        .await
        .unwrap();
        assert!(
            t_dl.elapsed() < Duration::from_millis(1500),
            "stalled v2 download must fail over at 150ms first-data timeout (below 2.5s connect timeout); took {:?}",
            t_dl.elapsed()
        );
        assert_eq!(dl_out.bytes, payload.len() as u64);
        assert_eq!(dl_out.sha256_hex, expected_sha);
        assert_eq!(dl_out.reconnects, 0);
        assert!(dl_conn.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(!dl_conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(dl_conn.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dl_conn.bulk_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tokio::fs::read(&dl_dst).await.unwrap(), payload);

        // 2. Upload: v2 drains payload, then stalls silently before sending the 41-byte ACK.
        //    Must time out at short first-data timeout, trip ONLY `bulk_v2_disabled`, and
        //    verify/resume cleanly over v1 on retry without retrying dead v2!
        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        up_conn.advertise_handle_ops = true;
        up_conn.advertise_bulk_channel = true;
        up_conn.advertise_bulk_channel_v2 = true;
        up_conn.bulk_v2_stall_ack = true;

        let t_up = std::time::Instant::now();
        let up_out = cp::pipeline::with_test_bulk_v2_first_data_timeout(
            Duration::from_millis(150),
            upload_with_connector(&mut up_conn, &local_src, "/stall_up_out.bin", 3, true, &[0]),
        )
        .await
        .unwrap();
        assert!(
            t_up.elapsed() < Duration::from_millis(1500),
            "stalled v2 upload ACK must fail over at 150ms first-data timeout (below 2.5s connect timeout); took {:?}",
            t_up.elapsed()
        );
        assert_eq!(up_out.bytes, payload.len() as u64);
        assert_eq!(up_out.sha256_hex, expected_sha);
        assert!(up_conn.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(!up_conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(
            up_conn.bulk_v2_calls.load(Ordering::SeqCst),
            1,
            "stalled v2 upload must not burn subsequent reconnect attempts on dead v2"
        );
        assert_eq!(
            tokio::fs::read(remote_root.join("stall_up_out.bin"))
                .await
                .unwrap(),
            payload
        );

        // 3. Upload where server accepts TCP + verifies token, then stalls WITHOUT reading or
        //    ACKing payload (buffered client writes -> uncertain delivery -> drop v2 socket,
        //    trip ONLY `bulk_v2_disabled`, verified resume completes byte-exact over v1!).
        let mut up_stall_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        up_stall_conn.advertise_handle_ops = true;
        up_stall_conn.advertise_bulk_channel = true;
        up_stall_conn.advertise_bulk_channel_v2 = true;
        up_stall_conn.bulk_v2_stall_before_first_byte = true;

        let t_up_stall = std::time::Instant::now();
        let up_stall_out = cp::pipeline::with_test_bulk_v2_first_data_timeout(
            Duration::from_millis(150),
            upload_with_connector(&mut up_stall_conn, &local_src, "/stall_up_noread.bin", 3, true, &[0]),
        )
        .await
        .unwrap();
        assert!(
            t_up_stall.elapsed() < Duration::from_millis(1500),
            "stalled v2 upload without server read must fail over at short timeout; took {:?}",
            t_up_stall.elapsed()
        );
        assert_eq!(up_stall_out.bytes, payload.len() as u64);
        assert_eq!(up_stall_out.sha256_hex, expected_sha);
        assert!(up_stall_conn.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(!up_stall_conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(up_stall_conn.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(up_stall_conn.bulk_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            tokio::fs::read(remote_root.join("stall_up_noread.bin"))
                .await
                .unwrap(),
            payload
        );
    }

    #[test]
    fn validate_grant_kwg_endpoint_requires_daemon_confirmed_ifname_and_matching_ips() {
        use std::net::{IpAddr, Ipv4Addr};

        let peer_ov = Some(IpAddr::V4(Ipv4Addr::new(100, 65, 0, 8)));
        // Valid daemon-confirmed tuple passes.
        assert_eq!(
            validate_grant_kwg_endpoint(
                peer_ov,
                Some("mh-kwg0"),
                Some("100.126.0.7"),
                Some("100.126.0.8"),
            ),
            Some((
                "mh-kwg0".to_owned(),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 7)),
                IpAddr::V4(Ipv4Addr::new(100, 126, 0, 8)),
            ))
        );
        // Missing any field (local daemon reports peer KWG inactive) -> None!
        assert_eq!(
            validate_grant_kwg_endpoint(peer_ov, None, Some("100.126.0.7"), Some("100.126.0.8")),
            None
        );
        assert_eq!(
            validate_grant_kwg_endpoint(peer_ov, Some("mh-kwg0"), None, Some("100.126.0.8")),
            None
        );
        assert_eq!(
            validate_grant_kwg_endpoint(peer_ov, Some("mh-kwg0"), Some("100.126.0.7"), None),
            None
        );
        // Invalid ifname (`meshharbor0` or > 15 chars) -> None!
        assert_eq!(
            validate_grant_kwg_endpoint(
                peer_ov,
                Some("meshharbor0"),
                Some("100.126.0.7"),
                Some("100.126.0.8"),
            ),
            None
        );
        assert_eq!(
            validate_grant_kwg_endpoint(
                peer_ov,
                Some("mh-kwg-too-long-16"),
                Some("100.126.0.7"),
                Some("100.126.0.8"),
            ),
            None
        );
        // Mismatched peer KWG IP or local == peer -> None!
        assert_eq!(
            validate_grant_kwg_endpoint(
                peer_ov,
                Some("mh-kwg0"),
                Some("100.126.0.7"),
                Some("100.126.0.99"),
            ),
            None
        );
        assert_eq!(
            validate_grant_kwg_endpoint(
                peer_ov,
                Some("mh-kwg0"),
                Some("100.126.0.8"),
                Some("100.126.0.8"),
            ),
            None
        );
    }

    #[tokio::test]
    async fn bulk_channel_v2_skips_when_local_daemon_omits_kwg_or_device_bind_fails_on_linux() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(256 * 1024, 0x62);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("src_p16.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // Case A: Local daemon reports peer KWG inactive (`kwg_ifname = None`).
        // Client MUST skip v2 completely (`bulk_v2_calls == 0`) and finish over v1.
        let mut inactive_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        inactive_conn.advertise_handle_ops = true;
        inactive_conn.advertise_bulk_channel = true;
        inactive_conn.advertise_bulk_channel_v2 = true;
        inactive_conn.local_kwg_ifname_override = Some(None);

        let out_a = upload_with_connector(&mut inactive_conn, &local_src, "/p16_a.bin", 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(out_a.bytes, payload.len() as u64);
        assert_eq!(out_a.sha256_hex, expected_sha);
        assert_eq!(out_a.reconnects, 0);
        assert_eq!(inactive_conn.bulk_v2_calls.load(Ordering::SeqCst), 0);
        assert_eq!(inactive_conn.bulk_calls.load(Ordering::SeqCst), 1);

        // Case B (Linux): Non-existent kernel WG device (`mh-kwg-noexist0`) fails `SO_BINDTODEVICE`
        // with ENODEV -> trips ONLY `bulk_v2_disabled`, opens ZERO v2 listeners, never dials out
        // the default gateway, and completes over v1 with 0 reconnects!
        #[cfg(target_os = "linux")]
        {
            let mut missing_dev = FaultySftpConnector::new(remote_root.clone(), vec![None]);
            missing_dev.advertise_handle_ops = true;
            missing_dev.advertise_bulk_channel = true;
            missing_dev.advertise_bulk_channel_v2 = true;
            missing_dev.local_kwg_ifname_override = Some(Some("mh-kwg-noexist0".into()));

            let out_b =
                upload_with_connector(&mut missing_dev, &local_src, "/p16_b.bin", 0, true, &[0])
                    .await
                    .unwrap();
            assert_eq!(out_b.bytes, payload.len() as u64);
            assert_eq!(out_b.sha256_hex, expected_sha);
            assert_eq!(out_b.reconnects, 0);
            assert!(missing_dev.bulk_v2_disabled.load(Ordering::SeqCst));
            assert!(!missing_dev.bulk_disabled.load(Ordering::SeqCst));
            assert_eq!(
                missing_dev.bulk_v2_calls.load(Ordering::SeqCst),
                0,
                "failed SO_BINDTODEVICE must abort v2 before opening a v2 listener or dialing"
            );
            assert_eq!(missing_dev.bulk_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn bulk_transfer_verifies_independent_staged_hash_by_default_and_post_commit_on_verify() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(1_200_000, 0xA7);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("fast_src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // 1. Default fresh bulk-channel-v2 upload (`verify = false`):
        //    ALWAYS runs independent remote staged `.part` SHA-256 verification before commit (`hash_file_calls == 1`).
        let mut up_fast = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        up_fast.advertise_handle_ops = true;
        up_fast.advertise_bulk_channel = true;
        up_fast.advertise_bulk_channel_v2 = true;
        let out_up_fast = upload_with_connector(&mut up_fast, &local_src, "/fast.bin", 0, true, &[0])
            .await
            .unwrap();
        assert_eq!(out_up_fast.bytes, payload.len() as u64);
        assert_eq!(out_up_fast.sha256_hex, expected_sha);
        assert_eq!(up_fast.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            up_fast.hash_file_calls.load(Ordering::SeqCst),
            1,
            "fresh bulk upload must always verify independent remote staged SHA-256 before commit"
        );
        assert_eq!(tokio::fs::read(remote_root.join("fast.bin")).await.unwrap(), payload);

        // 2. Default fresh bulk-channel-v2 download (`verify = false`):
        //    ALWAYS runs independent remote whole-file hash + local staged `.part` disk hash (`hash_file_calls == 1`).
        let dl_fast_dst = tmp.path().join("fast_dl.bin");
        let mut dl_fast = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        dl_fast.advertise_handle_ops = true;
        dl_fast.advertise_bulk_channel = true;
        dl_fast.advertise_bulk_channel_v2 = true;
        let out_dl_fast = download_with_connector_opts(
            &mut dl_fast,
            "/fast.bin",
            &dl_fast_dst,
            cp::args::StreamsSpec::Fixed(1),
            false,
            false,
            8,
            None,
            0,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(out_dl_fast.bytes, payload.len() as u64);
        assert_eq!(out_dl_fast.sha256_hex, expected_sha);
        assert_eq!(dl_fast.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            dl_fast.hash_file_calls.load(Ordering::SeqCst),
            1,
            "fresh bulk download must always verify independent remote whole-file SHA-256 before commit"
        );
        assert_eq!(tokio::fs::read(&dl_fast_dst).await.unwrap(), payload);

        // 3. Explicit `--verify` on bulk upload MUST perform BOTH pre-commit staged hash
        //    and post-commit destination hash (`hash_file_calls >= 2`).
        let mut up_ver = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        up_ver.advertise_handle_ops = true;
        up_ver.advertise_bulk_channel = true;
        up_ver.advertise_bulk_channel_v2 = true;
        let sess = up_ver.connect().await.unwrap();
        let meta = tokio::fs::metadata(&local_src).await.unwrap();
        let mut st_ver = UploadFileState {
            scope: up_ver.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: local_src.clone(),
            local_name: "fast_src.bin".into(),
            total_size: meta.len(),
            initial_mtime: meta.modified().ok(),
            local_atime: meta.accessed().ok(),
            local_mode: Some(0o644),
            preserve: false,
            compress: false,
            verify: true,
            concurrency: 8,
            streams: cp::args::StreamsSpec::Fixed(1),
            bw: None,
            remote_dst_raw: "/fast_verified.bin".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        let (vb, vsha) = upload_file_over_session(&sess.sftp, &mut st_ver, None)
            .await
            .unwrap();
        assert_eq!(vb, payload.len() as u64);
        assert_eq!(vsha, expected_sha);
        assert_eq!(up_ver.bulk_v2_calls.load(Ordering::SeqCst), 1);
        assert!(
            up_ver.hash_file_calls.load(Ordering::SeqCst) >= 2,
            "explicit --verify bulk upload must re-read & verify remote file (got {})",
            up_ver.hash_file_calls.load(Ordering::SeqCst)
        );
        let _ = sess.sftp.close_session();

        // 4. Explicit `--verify` on bulk download MUST re-hash remote + local files (`hash_file_calls >= 1`).
        let dl_ver_dst = tmp.path().join("fast_dl_ver.bin");
        let mut dl_ver = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        dl_ver.advertise_handle_ops = true;
        dl_ver.advertise_bulk_channel = true;
        dl_ver.advertise_bulk_channel_v2 = true;
        let out_dl_ver = download_with_connector_opts(
            &mut dl_ver,
            "/fast.bin",
            &dl_ver_dst,
            cp::args::StreamsSpec::Fixed(1),
            false,
            true,
            8,
            None,
            0,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(out_dl_ver.bytes, payload.len() as u64);
        assert_eq!(out_dl_ver.sha256_hex, expected_sha);
        assert!(
            dl_ver.hash_file_calls.load(Ordering::SeqCst) >= 1,
            "explicit --verify bulk download must re-hash remote file"
        );
        assert_eq!(tokio::fs::read(&dl_ver_dst).await.unwrap(), payload);

        // 5. Resumed bulk upload (`start_offset > 0`, `verify = false`) MUST still perform
        //    full-file staged SHA-256 verification (`hash_file_calls >= 1`).
        let mut up_res = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        up_res.advertise_handle_ops = true;
        up_res.advertise_bulk_channel = true;
        up_res.bulk_drop_after_bytes = vec![Some(300 * 1024), None];
        let out_res = upload_with_connector(&mut up_res, &local_src, "/fast_resumed.bin", 3, true, &[0])
            .await
            .unwrap();
        assert_eq!(out_res.bytes, payload.len() as u64);
        assert_eq!(out_res.sha256_hex, expected_sha);
        assert_eq!(out_res.reconnects, 1);
        assert!(
            up_res.hash_file_calls.load(Ordering::SeqCst) >= 2,
            "resumed bulk upload must verify both resume prefix and full staged file"
        );
    }

    #[tokio::test]
    async fn multistream_bulk_v2_upload_download_and_v1_fallback_verify_byte_exact_over_single_session()
    {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        // 8 MiB file satisfies `EXPLICIT_STREAMS_MIN_SIZE` (8 MiB) -> 4 parallel bulk TCP streams!
        let payload = make_pattern_bytes(8 * 1024 * 1024, 0x4D);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("ms_src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // 1. Multi-stream bulk-channel-v2 upload (4 streams over 1 single SFTP session!).
        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        up_conn.advertise_handle_ops = true;
        up_conn.advertise_bulk_channel = true;
        up_conn.advertise_bulk_channel_v2 = true;
        let sess = up_conn.connect().await.unwrap();
        let meta = tokio::fs::metadata(&local_src).await.unwrap();
        let mut up_state = UploadFileState {
            scope: up_conn.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: local_src.clone(),
            local_name: "ms_src.bin".into(),
            total_size: meta.len(),
            initial_mtime: meta.modified().ok(),
            local_atime: meta.accessed().ok(),
            local_mode: Some(0o644),
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 16,
            streams: cp::args::StreamsSpec::Fixed(4),
            bw: None,
            remote_dst_raw: "/ms_bulk.bin".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        let (up_bytes, up_sha) = upload_file_over_session(&sess.sftp, &mut up_state, None)
            .await
            .unwrap();
        let _ = sess.sftp.close_session();
        assert_eq!(up_bytes, payload.len() as u64);
        assert_eq!(up_sha, expected_sha);
        assert_eq!(up_conn.attempt_idx.load(Ordering::SeqCst), 1);
        assert_eq!(up_conn.bulk_v2_calls.load(Ordering::SeqCst), 4);
        assert_eq!(up_conn.bulk_calls.load(Ordering::SeqCst), 0);
        assert_eq!(up_conn.hash_file_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            tokio::fs::read(remote_root.join("ms_bulk.bin")).await.unwrap(),
            payload
        );

        // 2. Multi-stream bulk-channel-v2 download (4 streams over 1 single SFTP session!).
        let dl_dst = tmp.path().join("ms_dl.bin");
        let mut dl_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        dl_conn.advertise_handle_ops = true;
        dl_conn.advertise_bulk_channel = true;
        dl_conn.advertise_bulk_channel_v2 = true;
        let dl_out = download_with_connector_opts(
            &mut dl_conn,
            "/ms_bulk.bin",
            &dl_dst,
            cp::args::StreamsSpec::Fixed(4),
            false,
            false,
            16,
            None,
            0,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(dl_out.bytes, payload.len() as u64);
        assert_eq!(dl_out.sha256_hex, expected_sha);
        assert_eq!(
            dl_conn.attempt_idx.load(Ordering::SeqCst),
            1,
            "multi-stream bulk-channel download must reuse 1 SSH session without extra SSH grants"
        );
        assert_eq!(dl_conn.bulk_v2_calls.load(Ordering::SeqCst), 4);
        assert_eq!(dl_conn.bulk_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dl_conn.hash_file_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tokio::fs::read(&dl_dst).await.unwrap(), payload);

        // 3. Multi-stream v2 blocked -> cleanly trips v2 only and falls back inline to 4-stream v1!
        let closed_v2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_v2_port = closed_v2.local_addr().unwrap().port();
        drop(closed_v2);

        let fb_dst = tmp.path().join("ms_fb_v1.bin");
        let mut fb_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        fb_conn.advertise_handle_ops = true;
        fb_conn.advertise_bulk_channel = true;
        fb_conn.advertise_bulk_channel_v2 = true;
        fb_conn.bulk_v2_port_override = Some(closed_v2_port);
        let fb_out = download_with_connector_opts(
            &mut fb_conn,
            "/ms_bulk.bin",
            &fb_dst,
            cp::args::StreamsSpec::Fixed(4),
            false,
            false,
            16,
            None,
            0,
            true,
            &[0],
        )
        .await
        .unwrap();
        assert_eq!(fb_out.bytes, payload.len() as u64);
        assert_eq!(fb_out.sha256_hex, expected_sha);
        assert_eq!(fb_out.reconnects, 0);
        assert!(fb_conn.bulk_v2_disabled.load(Ordering::SeqCst));
        assert!(!fb_conn.bulk_disabled.load(Ordering::SeqCst));
        assert_eq!(fb_conn.bulk_calls.load(Ordering::SeqCst), 4);
        assert_eq!(tokio::fs::read(&fb_dst).await.unwrap(), payload);
    }

    #[tokio::test]
    async fn fresh_bulk_v2_download_rejects_same_size_same_mtime_remote_rewrite_without_committing_mixed_bytes()
    {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let file_size = 8 * 1024 * 1024usize;
        let v1 = make_pattern_bytes(file_size, 0x11);
        let v2 = make_pattern_bytes(file_size, 0x99);
        let v2_sha = hex::encode(Sha256::digest(&v2));
        let remote_file = remote_root.join("rewrite.bin");
        tokio::fs::write(&remote_file, &v1).await.unwrap();
        let fixed_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_777);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&remote_file)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();

        let local_dst = tmp.path().join("rewrite_dst.bin");
        let sentinel = b"EXISTING-DEST-MUST-STAY-INTACT";
        tokio::fs::write(&local_dst, sentinel).await.unwrap();

        // 8 MiB file partitioned into 8 x 1 MiB chunks across 2 streams (`verify = false`,
        // `bulk-channel-v2`). Rewrite remote file in-place to `v2` (SAME size, SAME mtime!)
        // right as chunk 0 finishes -> chunk 0 carries `v1` while later chunks carry `v2`,
        // each with a valid per-chunk 41-byte trailer! Independent `hash_remote_range` MUST
        // catch the mixed v1+v2 download and refuse to commit!
        let v2_arc = Arc::new(v2.clone());
        let rewritten_once = Arc::new(AtomicBool::new(false));
        let rewritten_c = rewritten_once.clone();
        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        conn.advertise_handle_ops = true;
        conn.advertise_bulk_channel = true;
        conn.advertise_bulk_channel_v2 = true;
        conn.on_bulk_done = Some(Arc::new(move |op, offset, _len, path| {
            if op == 0 && offset == 0 && !rewritten_c.swap(true, Ordering::SeqCst) {
                std::fs::write(path, &*v2_arc).unwrap();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_modified(fixed_mtime)
                    .unwrap();
            }
        }));

        let tag = part_tag("dn", conn.target_scope(), "/rewrite.bin", &local_dst.to_string_lossy());
        let stage_dir = local_stage_dir_path(&local_dst, &tag);
        let pinned_stage = open_local_private_stage_dir_pinned(&stage_dir).unwrap();
        let local_lock = LocalLockGuard::acquire(&stage_dir.join("transfer.lock")).unwrap();
        let mut st = DownloadFileState {
            remote_src: "/rewrite.bin".into(),
            local_dst: local_dst.clone(),
            local_stage_dir: stage_dir.clone(),
            pinned_stage: Arc::new(pinned_stage),
            _local_lock: local_lock,
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 16,
            streams: cp::args::StreamsSpec::Fixed(2),
            bw: None,
            initial_resumed_from: None,
            durable_offset: 0,
        };

        cp::pipeline::with_test_multistream_bulk_chunk_bytes(1024 * 1024, async {
            // Attempt 1: MUST fail-closed as Transient and NEVER replace sentinel with mixed bytes!
            let sess1 = conn.connect().await.unwrap();
            let err1 = download_file_over_session(&sess1.sftp, &mut st, None)
                .await
                .expect_err("mixed v1+v2 bulk download with identical size & mtime must be rejected");
            let _ = sess1.sftp.close_session();
            assert!(matches!(err1, TransferAttemptErr::Transient(_)), "expected Transient, got {err1:?}");
            assert!(rewritten_once.load(Ordering::SeqCst));
            assert_eq!(st.durable_offset, 0);
            assert_eq!(
                tokio::fs::read(&local_dst).await.unwrap(),
                sentinel,
                "destination must NEVER be overwritten with mixed source versions"
            );

            // Attempt 2: cleanly downloads and commits pure v2!
            let sess2 = conn.connect().await.unwrap();
            let (bytes2, sha2) = download_file_over_session(&sess2.sftp, &mut st, None)
                .await
                .expect("retry after source rewrite must commit clean v2");
            let _ = sess2.sftp.close_session();
            assert_eq!(bytes2, file_size as u64);
            assert_eq!(sha2, v2_sha);
            assert_eq!(tokio::fs::read(&local_dst).await.unwrap(), v2);
        })
        .await;
    }

    #[tokio::test]
    async fn fresh_bulk_v2_upload_and_download_refuse_to_commit_mutated_staged_part_without_verify()
    {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(512 * 1024, 0x5A);
        let remote_src = remote_root.join("staged_src.bin");
        tokio::fs::write(&remote_src, &payload).await.unwrap();

        // Part A: Fresh bulk-channel-v2 download (`verify = false`) with 1-byte same-size
        // mutation of local staged `data.part` right before pre-commit disk hash!
        let dl_dst = tmp.path().join("staged_dl_dst.bin");
        let dl_sentinel = b"DL-DEST-MUST-NOT-BE-REPLACED";
        tokio::fs::write(&dl_dst, dl_sentinel).await.unwrap();

        let mut dl_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        dl_conn.advertise_handle_ops = true;
        dl_conn.advertise_bulk_channel = true;
        dl_conn.advertise_bulk_channel_v2 = true;
        let tag = part_tag("dn", dl_conn.target_scope(), "/staged_src.bin", &dl_dst.to_string_lossy());
        let stage_dir = local_stage_dir_path(&dl_dst, &tag);
        let part_path = stage_dir.join("data.part");
        let mutated_dl = Arc::new(AtomicBool::new(false));
        let mutated_dl_c = mutated_dl.clone();
        let part_path_c = part_path.clone();
        // Mutate local staged `.part` right after wire transfer + sync completes (`on_fstat`),
        // strictly BEFORE overlapped `tokio::try_join!(remote_verify_fut, local_hash_fut)` starts!
        dl_conn.on_fstat = Some(Arc::new(move |_| {
            if !mutated_dl_c.swap(true, Ordering::SeqCst) {
                let mut data = std::fs::read(&part_path_c).unwrap();
                data[123] ^= 0xFF;
                std::fs::write(&part_path_c, &data).unwrap();
            }
        }));

        let pinned_stage = open_local_private_stage_dir_pinned(&stage_dir).unwrap();
        let local_lock = LocalLockGuard::acquire(&stage_dir.join("transfer.lock")).unwrap();
        let mut dl_st = DownloadFileState {
            remote_src: "/staged_src.bin".into(),
            local_dst: dl_dst.clone(),
            local_stage_dir: stage_dir.clone(),
            pinned_stage: Arc::new(pinned_stage),
            _local_lock: local_lock,
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 8,
            streams: cp::args::StreamsSpec::Fixed(1),
            bw: None,
            initial_resumed_from: None,
            durable_offset: 0,
        };
        let dl_sess = dl_conn.connect().await.unwrap();
        let dl_err = download_file_over_session(&dl_sess.sftp, &mut dl_st, None)
            .await
            .expect_err("mutated local staged .part must be rejected even on fresh bulk-v2 without --verify");
        let _ = dl_sess.sftp.close_session();
        assert!(matches!(dl_err, TransferAttemptErr::Transient(_)));
        assert!(mutated_dl.load(Ordering::SeqCst));
        assert_eq!(tokio::fs::read(&dl_dst).await.unwrap(), dl_sentinel);

        // Part B: Fresh bulk-channel-v2 upload (`verify = false`) with 1-byte same-size
        // mutation of remote staged `.part` AFTER wire SHA-256 ACK was computed!
        let local_src = tmp.path().join("staged_up_src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();
        let remote_dst_file = remote_root.join("staged_up_dst.bin");
        let up_sentinel = b"UP-DEST-MUST-NOT-BE-REPLACED";
        tokio::fs::write(&remote_dst_file, up_sentinel).await.unwrap();

        let mutated_up = Arc::new(AtomicBool::new(false));
        let mutated_up_c = mutated_up.clone();
        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        up_conn.advertise_handle_ops = true;
        up_conn.advertise_bulk_channel = true;
        up_conn.advertise_bulk_channel_v2 = true;
        up_conn.on_bulk_done = Some(Arc::new(move |op, _off, _len, staged_path| {
            if op == 1 && !mutated_up_c.swap(true, Ordering::SeqCst) {
                let mut data = std::fs::read(staged_path).unwrap();
                data[456] ^= 0xFF;
                std::fs::write(staged_path, &data).unwrap();
            }
        }));
        let up_sess = up_conn.connect().await.unwrap();
        let meta = tokio::fs::metadata(&local_src).await.unwrap();
        let mut up_st = UploadFileState {
            scope: up_conn.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: local_src.clone(),
            local_name: "staged_up_src.bin".into(),
            total_size: meta.len(),
            initial_mtime: meta.modified().ok(),
            local_atime: meta.accessed().ok(),
            local_mode: Some(0o644),
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 8,
            streams: cp::args::StreamsSpec::Fixed(1),
            bw: None,
            remote_dst_raw: "/staged_up_dst.bin".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };
        let up_err = upload_file_over_session(&up_sess.sftp, &mut up_st, None)
            .await
            .expect_err("mutated remote staged .part must be rejected even on fresh bulk-v2 without --verify");
        let _ = up_sess.sftp.close_session();
        assert!(matches!(up_err, TransferAttemptErr::Fatal(_)));
        assert!(mutated_up.load(Ordering::SeqCst));
        assert_eq!(tokio::fs::read(&remote_dst_file).await.unwrap(), up_sentinel);
    }

    #[tokio::test]
    async fn single_stream_bulk_download_propagates_async_writer_flush_io_error_as_fatal() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        // Exactly 1 chunk (`BULK_MIN_BYTES = 64 KiB`): without `writer_file.flush().await`,
        // Tokio's async `File::write_all` returns `Ok(())` and silently drops the `EBADF`!
        let payload = make_pattern_bytes(64 * 1024, 0x3C);
        tokio::fs::write(remote_root.join("single_chunk.bin"), &payload)
            .await
            .unwrap();

        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn.advertise_handle_ops = true;
        conn.advertise_bulk_channel = true;
        conn.advertise_bulk_channel_v2 = true;
        let sess = conn.connect().await.unwrap();
        let rh = sess
            .sftp
            .open("/single_chunk.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();

        // Read-only FD triggers an async EBADF on `writer_file.flush().await`!
        let ro_path = tmp.path().join("readonly_part.bin");
        tokio::fs::write(&ro_path, b"").await.unwrap();
        let mut ro_file = tokio::fs::File::open(&ro_path).await.unwrap();

        let mut cp_fn = |_off: u64, _sha: String| async { Ok(()) };
        let outcome = cp::pipeline::bulk_download_range(
            &sess.sftp,
            &rh,
            &mut ro_file,
            0,
            payload.len() as u64,
            cp::pipeline::FastSha256::new(),
            cp::args::StreamsSpec::Fixed(1),
            false,
            None,
            None,
            cp::pipeline::CheckpointPolicy::default(),
            None,
            &mut cp_fn,
        )
        .await;
        let _ = sess.sftp.close_handle(&rh).await;
        let _ = sess.sftp.close_session();

        match outcome {
            cp::pipeline::BulkAttemptOutcome::Ran((_, _, Err(TransferAttemptErr::Fatal(err)))) => {
                assert!(
                    err.to_string().contains("write local partial"),
                    "expected fatal disk write error, got: {err:#}"
                );
            }
            cp::pipeline::BulkAttemptOutcome::Ran((_, _, other)) => {
                panic!("expected Fatal I/O error from writer_file.flush().await, got: {other:?}");
            }
            cp::pipeline::BulkAttemptOutcome::FallbackToSftp(_) => {
                panic!("unexpected SFTP fallback instead of Fatal disk error");
            }
        }
    }

    #[tokio::test]
    async fn single_stream_bulk_download_emits_incremental_durable_checkpoints() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        let payload = make_pattern_bytes(2 * 1024 * 1024, 0x6E);
        tokio::fs::write(remote_root.join("cp_single.bin"), &payload)
            .await
            .unwrap();

        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn.advertise_handle_ops = true;
        conn.advertise_bulk_channel = true;
        conn.advertise_bulk_channel_v2 = true;
        let sess = conn.connect().await.unwrap();
        let rh = sess
            .sftp
            .open("/cp_single.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();

        let part_path = tmp.path().join("cp_single.part");
        let mut part_file = tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&part_path)
            .await
            .unwrap();

        let recorded = Arc::new(std::sync::Mutex::new(Vec::<(u64, String, u64)>::new()));
        let recorded_c = recorded.clone();
        let part_path_c = part_path.clone();
        let mut cp_fn = move |off: u64, sha: String| {
            let rec = recorded_c.clone();
            let pp = part_path_c.clone();
            async move {
                let disk_len = std::fs::metadata(&pp)?.len();
                rec.lock().unwrap().push((off, sha, disk_len));
                Ok(())
            }
        };

        let policy = cp::pipeline::CheckpointPolicy {
            early_bytes: 256 * 1024,
            steady_bytes: 512 * 1024,
            steady_interval: Duration::from_secs(60),
        };
        let outcome = cp::pipeline::bulk_download_range(
            &sess.sftp,
            &rh,
            &mut part_file,
            0,
            payload.len() as u64,
            cp::pipeline::FastSha256::new(),
            cp::args::StreamsSpec::Fixed(1),
            false,
            None,
            None,
            policy,
            None,
            &mut cp_fn,
        )
        .await;
        let _ = sess.sftp.close_handle(&rh).await;
        let _ = sess.sftp.close_session();

        let (offsets, _hasher, res) = match outcome {
            cp::pipeline::BulkAttemptOutcome::Ran(r) => r,
            cp::pipeline::BulkAttemptOutcome::FallbackToSftp(_) => {
                panic!("expected bulk-channel-v2 download to run");
            }
        };
        res.expect("single-stream bulk download succeeded");
        assert!(offsets.durable_offset >= 1_536 * 1024);

        let cps = recorded.lock().unwrap();
        assert!(
            cps.len() >= 3,
            "expected at least 3 incremental durable checkpoints during 2 MiB download, got {:?}",
            cps
        );
        assert_eq!(
            cps[0].0,
            256 * 1024,
            "per-read() checkpoint evaluation must fire the 256 KiB early checkpoint immediately without waiting for 512 KiB coalescing buffer"
        );
        let mut prev_off = 0u64;
        for (off, sha, disk_len) in cps.iter() {
            assert!(*off > prev_off, "checkpoints must advance monotonically");
            assert!(
                *disk_len >= *off,
                "on-disk .part ({disk_len}) must be flushed & synced BEFORE checkpoint ({off})"
            );
            assert_eq!(
                *sha,
                hex::encode(Sha256::digest(&payload[..(*off as usize)])),
                "checkpoint digest must match exact prefix SHA-256 at offset {off}"
            );
            prev_off = *off;
        }
    }

    #[tokio::test]
    async fn multistream_bulk_download_and_upload_interrupted_midway_resume_from_contiguous_prefix()
    {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        // 14 MiB file partitioned into 14 x 1 MiB ordered work-queue chunks across 4 streams
        // so after dropping at 5 MiB the remaining 9 MiB still satisfies `EXPLICIT_STREAMS_MIN_SIZE`
        // (8 MiB) and resumes in multi-stream mode without ever re-transferring `[0..5 MiB)`.
        let payload = make_pattern_bytes(14 * 1024 * 1024, 0xC3);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("ms_resume_src.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // Part A: Multi-stream bulk-channel-v2 UPLOAD interrupted at chunk 5 (offset >= 5 MiB).
        let up_ranges = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let up_ranges_c = up_ranges.clone();
        let mut up_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
        up_conn.advertise_handle_ops = true;
        up_conn.advertise_bulk_channel = true;
        up_conn.advertise_bulk_channel_v2 = true;
        up_conn.bulk_drop_on_offset = vec![Some((5 * 1024 * 1024, 128 * 1024)), None];
        up_conn.on_bulk_open = Some(Arc::new(move |op, off, len, _| {
            if op == 1 {
                up_ranges_c.lock().unwrap().push((off, len));
            }
        }));

        let meta = tokio::fs::metadata(&local_src).await.unwrap();
        let mut up_st = UploadFileState {
            scope: up_conn.target_scope().to_string(),
            run_id: generate_run_id(),
            local_src: local_src.clone(),
            local_name: "ms_resume_src.bin".into(),
            total_size: meta.len(),
            initial_mtime: meta.modified().ok(),
            local_atime: meta.accessed().ok(),
            local_mode: Some(0o644),
            preserve: false,
            compress: false,
            verify: false,
            concurrency: 16,
            streams: cp::args::StreamsSpec::Fixed(4),
            bw: None,
            remote_dst_raw: "/ms_resume.bin".into(),
            initial_resumed_from: None,
            active_remote_part: None,
            active_remote_uid: None,
            known_contiguous_offset: None,
            computed_sha256: None,
            resumed_from_journal: false,
        };

        cp::pipeline::with_test_multistream_bulk_chunk_bytes(1024 * 1024, async {
            // Upload Attempt 1: record incremental upload checkpoints as contiguous chunks
            // complete during transfer (NOT only on return), then simulate abrupt crash!
            let up_cps = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<u32>, u64)>::new()));
            let up_cps_c = up_cps.clone();
            let sess1 = up_conn.connect().await.unwrap();
            let err1 = upload_file_over_session_with_checkpoint(
                &sess1.sftp,
                &mut up_st,
                None,
                move |part, uid, acked| {
                    let rec = up_cps_c.clone();
                    async move {
                        rec.lock().unwrap().push((part, uid, acked));
                        Ok(())
                    }
                },
            )
            .await
            .expect_err("attempt 1 must fail transiently on injected chunk-5 drop");
            let _ = sess1.sftp.close_session();
            assert!(matches!(err1, TransferAttemptErr::Transient(_)));
            let preserved_up = up_st.known_contiguous_offset.unwrap_or(0);
            assert!(
                preserved_up >= 4 * 1024 * 1024 && preserved_up < payload.len() as u64,
                "multi-stream upload must preserve contiguous prefix >= 4 MiB, got {preserved_up}"
            );
            let (journal_part, journal_uid, journal_acked) = {
                let cps = up_cps.lock().unwrap();
                assert!(
                    cps.len() >= 2,
                    "multi-stream upload must persist staging path and incremental contiguous checkpoints during transfer, got {:?}",
                    *cps
                );
                assert_eq!(cps[0].2, 0, "initial checkpoint must persist staging path before transfer");
                let last = cps.last().unwrap().clone();
                assert_eq!(
                    last.2, preserved_up,
                    "last incremental upload checkpoint must match verified contiguous prefix"
                );
                last
            };

            // Simulate abrupt CLI kill & `--resume`: discard in-memory `up_st` and rebuild a
            // fresh `UploadFileState` purely from the incrementally persisted journal checkpoint!
            let mut resumed_up_st = UploadFileState {
                scope: up_conn.target_scope().to_string(),
                run_id: up_st.run_id.clone(),
                local_src: local_src.clone(),
                local_name: "ms_resume_src.bin".into(),
                total_size: meta.len(),
                initial_mtime: meta.modified().ok(),
                local_atime: meta.accessed().ok(),
                local_mode: Some(0o644),
                preserve: false,
                compress: false,
                verify: false,
                concurrency: 16,
                streams: cp::args::StreamsSpec::Fixed(4),
                bw: None,
                remote_dst_raw: "/ms_resume.bin".into(),
                initial_resumed_from: None,
                active_remote_part: Some(journal_part),
                active_remote_uid: journal_uid,
                known_contiguous_offset: Some(journal_acked),
                computed_sha256: None,
                resumed_from_journal: true,
            };

            // Upload Attempt 2: MUST reuse existing staging dir (no mkdir error) and resume
            // strictly from `preserved_up` (NEVER re-uploading `[0..preserved_up)`)!
            up_ranges.lock().unwrap().clear();
            let sess2 = up_conn.connect().await.unwrap();
            let (up_bytes, up_sha) = upload_file_over_session(&sess2.sftp, &mut resumed_up_st, None)
                .await
                .expect("upload attempt 2 must resume cleanly from incremental journal checkpoint");
            let _ = sess2.sftp.close_session();
            assert_eq!(up_bytes, payload.len() as u64);
            assert_eq!(up_sha, expected_sha);
            {
                let ranges = up_ranges.lock().unwrap();
                assert!(
                    ranges.len() >= 2,
                    "resumed 9 MiB upload should run multi-stream chunks, got {:?}",
                    *ranges
                );
                assert!(
                    ranges.iter().all(|(off, _)| *off >= preserved_up),
                    "resumed upload must never re-transfer prefix < {preserved_up}: {:?}",
                    *ranges
                );
                let total_sent: u64 = ranges.iter().map(|(_, len)| *len).sum();
                assert_eq!(
                    total_sent,
                    payload.len() as u64 - preserved_up,
                    "resumed upload must transfer exact remaining bytes"
                );
            }
            assert_eq!(
                tokio::fs::read(remote_root.join("ms_resume.bin"))
                    .await
                    .unwrap(),
                payload
            );

            // Part B: Multi-stream bulk-channel-v2 DOWNLOAD interrupted at chunk 5 (offset >= 5 MiB).
            let dl_ranges = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
            let dl_ranges_c = dl_ranges.clone();
            let dl_dst = tmp.path().join("ms_resume_dl.bin");
            let mut dl_conn = FaultySftpConnector::new(remote_root.clone(), vec![None, None]);
            dl_conn.advertise_handle_ops = true;
            dl_conn.advertise_bulk_channel = true;
            dl_conn.advertise_bulk_channel_v2 = true;
            dl_conn.bulk_drop_on_offset = vec![Some((5 * 1024 * 1024, 128 * 1024)), None];
            dl_conn.on_bulk_open = Some(Arc::new(move |op, off, len, _| {
                if op == 0 {
                    dl_ranges_c.lock().unwrap().push((off, len));
                }
            }));

            let tag = part_tag(
                "dn",
                dl_conn.target_scope(),
                "/ms_resume.bin",
                &dl_dst.to_string_lossy(),
            );
            let stage_dir = local_stage_dir_path(&dl_dst, &tag);
            let pinned_stage = open_local_private_stage_dir_pinned(&stage_dir).unwrap();
            let local_lock = LocalLockGuard::acquire(&stage_dir.join("transfer.lock")).unwrap();
            let mut dl_st = DownloadFileState {
                remote_src: "/ms_resume.bin".into(),
                local_dst: dl_dst.clone(),
                local_stage_dir: stage_dir.clone(),
                pinned_stage: Arc::new(pinned_stage),
                _local_lock: local_lock,
                preserve: false,
                compress: false,
                verify: false,
                concurrency: 16,
                streams: cp::args::StreamsSpec::Fixed(4),
                bw: None,
                initial_resumed_from: None,
                durable_offset: 0,
            };

            // Download Attempt 1: drops on chunk 5 -> MUST durably checkpoint contiguous prefix >= 4 MiB!
            let dl_sess1 = dl_conn.connect().await.unwrap();
            let dl_err1 = download_file_over_session(&dl_sess1.sftp, &mut dl_st, None)
                .await
                .expect_err("download attempt 1 must fail transiently on injected chunk-5 drop");
            let _ = dl_sess1.sftp.close_session();
            assert!(matches!(dl_err1, TransferAttemptErr::Transient(_)));
            let preserved_dl = dl_st.durable_offset;
            assert!(
                preserved_dl >= 4 * 1024 * 1024 && preserved_dl < payload.len() as u64,
                "multi-stream download must durably checkpoint contiguous prefix >= 4 MiB, got {preserved_dl}"
            );

            // Download Attempt 2: MUST resume strictly from `preserved_dl` (NEVER re-downloading `[0..preserved_dl)`)!
            dl_ranges.lock().unwrap().clear();
            let dl_sess2 = dl_conn.connect().await.unwrap();
            let (dl_bytes, dl_sha) = download_file_over_session(&dl_sess2.sftp, &mut dl_st, None)
                .await
                .expect("download attempt 2 must resume cleanly to completion");
            let _ = dl_sess2.sftp.close_session();
            assert_eq!(dl_bytes, payload.len() as u64);
            assert_eq!(dl_sha, expected_sha);
            {
                let ranges = dl_ranges.lock().unwrap();
                assert!(
                    ranges.len() >= 2,
                    "resumed 9 MiB download should run multi-stream chunks, got {:?}",
                    *ranges
                );
                assert!(
                    ranges.iter().all(|(off, _)| *off >= preserved_dl),
                    "resumed download must never re-transfer prefix < {preserved_dl}: {:?}",
                    *ranges
                );
                let total_recv: u64 = ranges.iter().map(|(_, len)| *len).sum();
                assert_eq!(
                    total_recv,
                    payload.len() as u64 - preserved_dl,
                    "resumed download must transfer exact remaining bytes"
                );
            }
            assert_eq!(tokio::fs::read(&dl_dst).await.unwrap(), payload);
        })
        .await;
    }

    #[tokio::test]
    async fn multistream_bulk_download_persists_eof_checkpoint_before_returning() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();

        // 8 MiB across 2 x 4 MiB chunks: even when chunk 1 finishes before chunk 0 and both
        // fold together at EOF, `bulk_download_range` MUST sync + persist the EOF checkpoint!
        let payload = make_pattern_bytes(8 * 1024 * 1024, 0x7B);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        tokio::fs::write(remote_root.join("eof_cp.bin"), &payload)
            .await
            .unwrap();

        let mut conn = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn.advertise_handle_ops = true;
        conn.advertise_bulk_channel = true;
        conn.advertise_bulk_channel_v2 = true;
        let sess = conn.connect().await.unwrap();
        let rh = sess
            .sftp
            .open("/eof_cp.bin", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap();

        let part_path = tmp.path().join("eof_cp.part");
        let mut part_file = tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&part_path)
            .await
            .unwrap();

        let recorded = Arc::new(std::sync::Mutex::new(Vec::<(u64, String)>::new()));
        let recorded_c = recorded.clone();
        let mut cp_fn = move |off: u64, sha: String| {
            let rec = recorded_c.clone();
            async move {
                rec.lock().unwrap().push((off, sha));
                Ok(())
            }
        };

        let outcome = cp::pipeline::with_test_multistream_bulk_chunk_bytes(4 * 1024 * 1024, async {
            cp::pipeline::bulk_download_range(
                &sess.sftp,
                &rh,
                &mut part_file,
                0,
                payload.len() as u64,
                cp::pipeline::FastSha256::new(),
                cp::args::StreamsSpec::Fixed(2),
                false,
                None,
                None,
                cp::pipeline::CheckpointPolicy::default(),
                None,
                &mut cp_fn,
            )
            .await
        })
        .await;
        let _ = sess.sftp.close_handle(&rh).await;
        let _ = sess.sftp.close_session();

        let (offsets, _hasher, res) = match outcome {
            cp::pipeline::BulkAttemptOutcome::Ran(r) => r,
            cp::pipeline::BulkAttemptOutcome::FallbackToSftp(_) => {
                panic!("expected multi-stream bulk download to run");
            }
        };
        res.expect("multi-stream bulk download succeeded");
        assert_eq!(offsets.durable_offset, payload.len() as u64);
        let cps = recorded.lock().unwrap();
        assert_eq!(
            cps.last().cloned(),
            Some((payload.len() as u64, expected_sha)),
            "multi-stream bulk download must persist EOF checkpoint before returning, got {:?}",
            *cps
        );
    }

    #[test]
    fn write_private_meta_atomic_and_commit_local_intent_durability() {
        const META_LEAF: &str = "data.part.meta";
        const PART_LEAF: &str = "data.part";
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("final-local.bin");
        let stage_dir = dir.path().join(".mh-stage-p17");
        let pinned = open_local_private_stage_dir_pinned(&stage_dir).unwrap();

        // 1. P1-1: Atomic metadata write + overwrite leaves zero leftover `.tmp.*` files!
        let m1 = DownloadMeta {
            remote_size: 4096,
            remote_mtime: Some(1_700_000_000),
            prefix_bytes: 1024,
            prefix_sha256: "aa".repeat(32),
        };
        write_private_meta_in_stage(&pinned, META_LEAF, &m1).unwrap();
        assert_eq!(read_bounded_meta_in_stage(&pinned, META_LEAF), Some(m1));
        let m2 = DownloadMeta {
            remote_size: 4096,
            remote_mtime: Some(1_700_000_000),
            prefix_bytes: 4096,
            prefix_sha256: "bb".repeat(32),
        };
        write_private_meta_in_stage(&pinned, META_LEAF, &m2).unwrap();
        assert_eq!(read_bounded_meta_in_stage(&pinned, META_LEAF), Some(m2));
        for entry in std::fs::read_dir(&stage_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".tmp."), "atomic meta write leaked temp file: {name}");
        }

        // 2. P1-7: Local download commit applies final mode + mtime BEFORE sync_all,
        //    persists commit-intent, renames atomically, fsyncs parent dir, and cleans intent!
        let mut part = pinned.open_private_file(PART_LEAF, true, true, true).unwrap();
        let data = b"durable local download payload v7.9.0";
        part.write_all(data).unwrap();
        let expected_sha = hex::encode(ring::digest::digest(&ring::digest::SHA256, data).as_ref());
        let want_mtime = UNIX_EPOCH + Duration::from_secs(1_720_000_000);

        commit_local_atomic_with_intent(
            part,
            &pinned,
            PART_LEAF,
            &dst,
            Some(0o640),
            true,
            Some((None, Some(want_mtime))),
            Some(&expected_sha),
        )
        .unwrap();

        assert_eq!(std::fs::read(&dst).unwrap(), data);
        let meta = std::fs::metadata(&dst).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o640);
        }
        assert_eq!(
            meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            1_720_000_000
        );
        assert!(
            !stage_dir.join(LOCAL_COMMIT_INTENT_LEAF).exists(),
            "local commit-intent must be cleaned up after atomic rename + parent dir fsync"
        );
    }

    #[tokio::test]
    async fn cancel_bulk_channel_v3_returns_err_on_non_ok_sftp_status() {
        use russh_sftp::protocol::{Packet, Status, StatusCode, Version};

        // P1-2: Verify `cancel_bulk_channel_v3` inspects the returned `Packet::Status` and
        // returns `Err(SftpError::Status(Failure))` when the server fails to drain writes!
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let init = test_read_sftp_packet(&mut srv_io).await.unwrap();
            assert!(matches!(init, Packet::Init(_)));
            let mut exts = std::collections::HashMap::new();
            exts.insert(BULK_CHANNEL_V3_EXT.to_owned(), "1".to_owned());
            assert!(
                test_write_sftp_packet(
                    &mut srv_io,
                    Packet::Version(Version {
                        version: 3,
                        extensions: exts,
                    }),
                )
                .await
            );

            // First CANCEL -> server replies StatusCode::Failure (e.g. write drain timeout)
            let p1 = test_read_sftp_packet(&mut srv_io).await.unwrap();
            let id1 = p1.get_request_id();
            assert!(
                test_write_sftp_packet(
                    &mut srv_io,
                    Packet::Status(Status {
                        id: id1,
                        status_code: StatusCode::Failure,
                        error_message: "write drain timeout".into(),
                        language_tag: "en-US".into(),
                    }),
                )
                .await
            );

            // Second CANCEL -> server replies StatusCode::Ok
            let p2 = test_read_sftp_packet(&mut srv_io).await.unwrap();
            let id2 = p2.get_request_id();
            assert!(
                test_write_sftp_packet(
                    &mut srv_io,
                    Packet::Status(Status {
                        id: id2,
                        status_code: StatusCode::Ok,
                        error_message: String::new(),
                        language_tag: "en-US".into(),
                    }),
                )
                .await
            );
        });

        let client = SftpClient::init(cli_io, Some(10)).await.unwrap();
        assert!(client.has_bulk_channel_v3);
        let err = client
            .cancel_bulk_channel_v3(77)
            .await
            .expect_err("non-Ok SFTP status on V3 CANCEL MUST return Err");
        assert!(
            matches!(err, SftpError::Status(ref s) if s.status_code == StatusCode::Failure),
            "expected SftpError::Status(Failure), got {err:?}"
        );
        client
            .cancel_bulk_channel_v3(77)
            .await
            .expect("Ok SFTP status on V3 CANCEL must succeed");
        srv.await.unwrap();
    }

    #[test]
    fn reconcile_local_commit_intent_handles_idempotent_recovery_and_modified_dest_fail_closed() {
        const PART_LEAF: &str = "data.part";
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("target-reconcile.bin");
        let stage_dir = dir.path().join(".mh-stage-p17-rec");
        let pinned = open_local_private_stage_dir_pinned(&stage_dir).unwrap();

        // Case 1: Crash AFTER atomic rename, BEFORE `.mh-local-commit.intent` cleanup ->
        // `reconcile_local_commit_intent` verifies exact `(dev, ino, len, whole_sha256)`,
        // fsyncs parent dir, cleans intent, and returns `AlreadyCommitted`!
        let payload = b"already-committed-v79-payload";
        let sha = hex::encode(ring::digest::digest(&ring::digest::SHA256, payload).as_ref());
        let mut part = pinned.open_private_file(PART_LEAF, true, true, true).unwrap();
        part.write_all(payload).unwrap();
        part.sync_all().unwrap();
        #[cfg(unix)]
        let (s_dev, s_ino) = {
            use std::os::unix::fs::MetadataExt;
            let m = part.metadata().unwrap();
            (m.dev(), m.ino())
        };
        #[cfg(not(unix))]
        let (s_dev, s_ino) = (0u64, 0u64);
        drop(part);
        let intent1 = LocalCommitIntentRecord {
            status: "pending".into(),
            staging_path: stage_dir.join(PART_LEAF).to_string_lossy().into_owned(),
            destination_path: dst.to_string_lossy().into_owned(),
            file_length: payload.len() as u64,
            whole_sha256: Some(sha.clone()),
            staging_dev: s_dev,
            staging_ino: s_ino,
            orig_dest_existed: false,
            orig_dest_dev: 0,
            orig_dest_ino: 0,
            orig_dest_size: 0,
            orig_dest_mtime_secs: 0,
            orig_dest_mtime_nanos: 0,
        };
        write_private_atomic_in_stage(
            &pinned,
            LOCAL_COMMIT_INTENT_LEAF,
            &serde_json::to_vec(&intent1).unwrap(),
        )
        .unwrap();
        std::fs::rename(stage_dir.join(PART_LEAF), &dst).unwrap();

        let rec1 = reconcile_local_commit_intent(&pinned, &dst).unwrap().unwrap();
        assert_eq!(
            rec1,
            LocalIntentReconcileOutcome::AlreadyCommitted {
                size: payload.len() as u64,
                sha256: sha.clone(),
            }
        );
        assert!(
            !stage_dir.join(LOCAL_COMMIT_INTENT_LEAF).exists(),
            "reconciled AlreadyCommitted must clean up intent"
        );

        // Case 2: Pending intent where destination is replaced concurrently by another writer ->
        // MUST fail closed with `OutcomeUnknown`, preserve intent, AND refuse overwrite!
        let orig_meta = std::fs::symlink_metadata(&dst).unwrap();
        #[cfg(unix)]
        let (o_dev, o_ino) = {
            use std::os::unix::fs::MetadataExt;
            (orig_meta.dev(), orig_meta.ino())
        };
        #[cfg(not(unix))]
        let (o_dev, o_ino) = (0u64, 0u64);
        let (o_ms, o_mn) = metadata_mtime_parts(&orig_meta);

        let mut part2 = pinned.open_private_file(PART_LEAF, true, true, true).unwrap();
        part2.write_all(b"retry-new-version").unwrap();
        part2.sync_all().unwrap();
        #[cfg(unix)]
        let (s2_dev, s2_ino) = {
            use std::os::unix::fs::MetadataExt;
            let m = part2.metadata().unwrap();
            (m.dev(), m.ino())
        };
        #[cfg(not(unix))]
        let (s2_dev, s2_ino) = (0u64, 0u64);
        let intent2 = LocalCommitIntentRecord {
            status: "pending".into(),
            staging_path: stage_dir.join(PART_LEAF).to_string_lossy().into_owned(),
            destination_path: dst.to_string_lossy().into_owned(),
            file_length: 17,
            whole_sha256: Some(hex::encode(
                ring::digest::digest(&ring::digest::SHA256, b"retry-new-version").as_ref(),
            )),
            staging_dev: s2_dev,
            staging_ino: s2_ino,
            orig_dest_existed: true,
            orig_dest_dev: o_dev,
            orig_dest_ino: o_ino,
            orig_dest_size: orig_meta.len(),
            orig_dest_mtime_secs: o_ms,
            orig_dest_mtime_nanos: o_mn,
        };
        write_private_atomic_in_stage(
            &pinned,
            LOCAL_COMMIT_INTENT_LEAF,
            &serde_json::to_vec(&intent2).unwrap(),
        )
        .unwrap();

        // While destination still matches exact original pre-commit state -> SafeToRetry!
        assert_eq!(
            reconcile_local_commit_intent(&pinned, &dst).unwrap(),
            Some(LocalIntentReconcileOutcome::SafeToRetry)
        );

        // Now another writer replaces `dst` concurrently!
        let concurrent_tmp = dir.path().join("concurrent.tmp");
        std::fs::write(&concurrent_tmp, b"concurrent-third-party-write").unwrap();
        std::fs::rename(&concurrent_tmp, &dst).unwrap();

        let rec_unknown = reconcile_local_commit_intent(&pinned, &dst).unwrap().unwrap();
        assert!(
            matches!(rec_unknown, LocalIntentReconcileOutcome::OutcomeUnknown(_)),
            "concurrently modified destination MUST fail closed with OutcomeUnknown, got {rec_unknown:?}"
        );
        assert!(
            stage_dir.join(LOCAL_COMMIT_INTENT_LEAF).exists(),
            "OutcomeUnknown MUST preserve .mh-local-commit.intent"
        );
        // Attempting `commit_local_atomic_with_intent` MUST refuse to overwrite!
        let commit_err = commit_local_atomic_with_intent(
            part2,
            &pinned,
            PART_LEAF,
            &dst,
            None,
            false,
            None,
            None,
        );
        assert!(
            commit_err.is_err(),
            "commit_local_atomic_with_intent MUST refuse to overwrite concurrently modified destination"
        );
        assert_eq!(std::fs::read(&dst).unwrap(), b"concurrent-third-party-write");
    }

    #[test]
    fn ssh_client_config_disables_pre_auth_keepalive_livelock() {
        assert!(
            build_ssh_client_config(false).keepalive_interval.is_none(),
            "russh 0.62.7 pre-auth keepalive_interval MUST be None on normal hosts"
        );
        assert!(
            build_ssh_client_config(true).keepalive_interval.is_none(),
            "russh 0.62.7 pre-auth keepalive_interval MUST be None on constrained hosts"
        );
    }

    #[test]
    fn remote_parent_and_name_handles_unix_and_windows_paths() {
        assert_eq!(remote_parent_and_name("/tmp/foo.bin"), ("/tmp", "foo.bin"));
        assert_eq!(remote_parent_and_name("/foo.bin"), ("/", "foo.bin"));
        assert_eq!(remote_parent_and_name("foo.bin"), ("", "foo.bin"));
        assert_eq!(
            remote_parent_and_name(r"C:\Users\alice\data.bin"),
            (r"C:\Users\alice", "data.bin")
        );
        assert_eq!(
            remote_parent_and_name(r"C:\data.bin"),
            (r"C:\", "data.bin")
        );
        assert_eq!(
            remote_parent_and_name(r"C:\Users\alice\sub\"),
            (r"C:\Users\alice", "sub")
        );
        assert_eq!(remote_join(r"C:\", "data.bin"), r"C:\data.bin");
        assert_eq!(remote_join(r"C:\Users\alice", "data.bin"), r"C:\Users\alice\data.bin");
    }

    #[tokio::test]
    async fn upload_retry_exhaustion_preserves_remote_stage_and_auto_resumes_on_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let remote_root = tmp.path().join("remote");
        tokio::fs::create_dir_all(&remote_root).await.unwrap();
        let ledger =
            meshharbor_node_core::transfer_v2::TransferLedger::open(tmp.path().join("ledger"))
                .unwrap();

        let payload = make_pattern_bytes(384 * 1024, 0x7D);
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let local_src = tmp.path().join("big.bin");
        tokio::fs::write(&local_src, &payload).await.unwrap();

        // Run 1: drop mid-upload with max_retries = 0 -> MUST NOT delete remote `.stage`,
        // MUST persist `TransferState::Paused` in the ledger!
        let mut conn1 = FaultySftpConnector::new(remote_root.clone(), vec![Some(140 * 1024)]);
        conn1.advertise_handle_ops = true;
        let err = upload_with_connector_and_ledger(
            &mut conn1,
            &local_src,
            "/big.bin",
            0,
            true,
            &[0],
            Some(&ledger),
        )
        .await
        .expect_err("attempt 1 must pause on retry exhaustion");
        assert!(
            err.to_string().contains("preserved"),
            "error should report preserved stage: {err}"
        );

        let paused = ledger.list_transfers(false).unwrap();
        assert_eq!(paused.len(), 1);
        assert_eq!(
            paused[0].state,
            meshharbor_node_core::transfer_v2::TransferState::Paused
        );
        let stage_part = paused[0]
            .stage_path
            .as_ref()
            .expect("stage_path must be persisted");
        let local_stage_file = remote_root.join(stage_part.trim_start_matches('/'));
        assert!(
            local_stage_file.exists(),
            "remote .stage/data.part MUST be preserved on retry exhaustion!"
        );
        assert!(
            std::fs::metadata(&local_stage_file).unwrap().len() > 0,
            "preserved stage must contain uploaded bytes"
        );

        // Run 2: repeat exact same upload -> auto-resumes from preserved `.stage` and commits!
        let mut conn2 = FaultySftpConnector::new(remote_root.clone(), vec![None]);
        conn2.advertise_handle_ops = true;
        let out = upload_with_connector_and_ledger(
            &mut conn2,
            &local_src,
            "/big.bin",
            0,
            true,
            &[0],
            Some(&ledger),
        )
        .await
        .expect("run 2 must auto-resume from preserved stage");
        assert!(
            out.resumed_from > 0,
            "repeat upload MUST resume from preserved bytes (got resumed_from={})",
            out.resumed_from
        );
        assert_eq!(out.bytes, payload.len() as u64);
        assert_eq!(out.sha256_hex, expected_sha);
        assert_eq!(
            tokio::fs::read(remote_root.join("big.bin")).await.unwrap(),
            payload
        );
        assert_eq!(
            ledger
                .get_transfer(&paused[0].transfer_id)
                .unwrap()
                .unwrap()
                .state,
            meshharbor_node_core::transfer_v2::TransferState::Committed
        );
    }

    #[tokio::test]
    async fn open_extra_download_sessions_respects_max_sessions_cap() {
        struct SingleSessionConnector {
            connect_calls: usize,
        }

        #[async_trait]
        impl SftpConnector for SingleSessionConnector {
            fn supports_concurrent_extra(&self) -> bool {
                false
            }

            fn max_sessions(&self) -> Option<usize> {
                Some(1)
            }

            async fn connect(&mut self) -> std::result::Result<ConnectedSftp, ConnectFailure> {
                self.connect_calls += 1;
                Err(ConnectFailure::Fatal(anyhow!(
                    "max_sessions(1) must prevent extra connect calls"
                )))
            }
        }

        let mut connector = SingleSessionConnector { connect_calls: 0 };
        let extras = open_extra_download_sessions(&mut connector, 4).await;
        assert!(extras.is_empty());
        assert_eq!(
            connector.connect_calls, 0,
            "superadmin bridge single-session cap must never fall back to serial connect()"
        );
    }
}
