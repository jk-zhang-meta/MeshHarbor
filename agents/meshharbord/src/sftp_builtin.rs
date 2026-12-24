// SPDX-License-Identifier: MPL-2.0
//! MeshHarbor — the SFTP server a device runs when its OS has none.
//!
//! MeshHarbor SSH serves the `sftp` subsystem by handing the channel to
//! OpenSSH's own `sftp-server`, started as the session's account
//! (`ssh.rs`, `docs/meshharbor-ssh.md` § File transfer). A minimal Debian,
//! Ubuntu or Fedora image ships no `sftp-server` at all, and modern `scp`
//! speaks SFTP, so on those devices every `scp` and `sftp` failed — with a bare
//! "Connection closed" (field, 2026-11-20: three of the four WSL distros).
//!
//! This is the fallback, shipped inside the daemon's own binary:
//! `meshharbord sftp-server` speaks SFTP v3 on stdin/stdout. The daemon starts
//! it **exactly where it would start OpenSSH's**: a child process, under the
//! session's account (`apply_run_as_at_home` on Unix; the console user's token
//! on Windows), in that account's home. So the privilege story is unchanged —
//! every open, read and write is the account's own, checked by the kernel; this
//! process never runs as root/SYSTEM on a session's behalf unless the session
//! itself is root/SYSTEM, which is what OpenSSH's server would have been too.
//!
//! The OS's `sftp-server` stays first wherever it exists: it is the reference
//! implementation, and it is what every device served before this.
//!
//! Paths: Unix paths pass through. On Windows a path is `/C:/dir/file` (the
//! form OpenSSH for Windows uses, and what `realpath` answers), `C:/dir/file`
//! or relative to the home directory; `/` lists the drives.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use bytes::Bytes;
use rand::RngCore as _;
use russh_sftp::extensions::{self, LimitsExtension, Statvfs};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, Status, StatusCode, Version,
};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The hidden subcommand: `meshharbord sftp-server` (optionally `--read-only`).
pub const SUBCOMMAND: &str = "sftp-server";
const READ_ONLY_FLAG: &str = "--read-only";
/// Sanitized environment variable carrying this host's local OS-TUN overlay IP
/// for [`BULK_CHANNEL_EXT`] ephemeral listeners (never public/LAN/unspecified).
pub const ENV_BULK_BIND_IP: &str = "MESHHARBOR_SFTP_BULK_BIND_IP";
/// Sanitized environment variable carrying the authenticated SSH peer's overlay IP
/// allowed to connect to [`BULK_CHANNEL_EXT`] listeners.
pub const ENV_BULK_PEER_IP: &str = "MESHHARBOR_SFTP_BULK_PEER_IP";
/// Sanitized environment variable carrying this host's local Linux kernel WireGuard
/// fast-lane interface name (e.g. `mh-kwg0`) for `SO_BINDTODEVICE` on
/// [`BULK_CHANNEL_V2_EXT`] listeners so accepted server sockets never reroute off KWG.
pub const ENV_BULK_KWG_IFNAME: &str = "MESHHARBOR_SFTP_BULK_KWG_IFNAME";
/// Sanitized environment variable carrying this host's local Linux kernel WireGuard
/// fast-lane (`mh-kwg0`, `100.126.x.y`) IP for [`BULK_CHANNEL_V2_EXT`] listeners.
pub const ENV_BULK_KWG_BIND_IP: &str = "MESHHARBOR_SFTP_BULK_KWG_BIND_IP";
/// Sanitized environment variable carrying the authenticated SSH peer's kernel
/// WireGuard fast-lane (`100.126.x.y`) IP allowed to connect to [`BULK_CHANNEL_V2_EXT`].
pub const ENV_BULK_KWG_PEER_IP: &str = "MESHHARBOR_SFTP_BULK_KWG_PEER_IP";

/// OpenSSH's extension for `~` paths. Modern `scp` needs it for `host:~/x`.
const EXPAND_PATH: &str = "expand-path@openssh.com";
/// OpenSSH's extension for atomic POSIX rename (replaces destination without
/// an intermediate unlink window).
const POSIX_RENAME: &str = "posix-rename@openssh.com";
/// MeshHarbor's extension for server-side SHA-256 hashing of `[offset, offset+len)`
/// so `mh cp` verifies resumed prefixes and whole files in O(1) bandwidth.
const HASH_FILE_EXT: &str = "hash-file@meshharbor.net";
/// MeshHarbor's handle-bound SHA-256 extension (`string handle || u64 offset || u64 len`)
/// so `mh cp` hashes an open staged file descriptor directly without pathname TOCTOU.
const HASH_HANDLE_EXT: &str = "hash-handle@meshharbor.net";
/// MeshHarbor v2 4 MiB BLAKE3 chunk-tree extension (`string path || u32 chunk_size || u64 max_len`)
/// returning `[u32 chunk_size][u32 count][32*count blake3 hashes]` for sparse/O(chunk) resume.
const CHUNK_TREE_EXT: &str = "chunk-tree@meshharbor.net";
/// Environment override for Receiver B's durable transfer ledger directory.
pub const ENV_RECEIVER_TRANSFER_LEDGER_DIR: &str = "MESHHARBORD_TRANSFER_LEDGER_DIR";

/// Build the sanitized `ENV_BULK_*` environment variable pairs for spawned SFTP child
/// processes (including Windows `console_user` SFTP sessions).
pub fn bulk_env_vars_for_child(
    bind_ip: Option<std::net::IpAddr>,
    peer_ip: Option<std::net::IpAddr>,
    kwg_ifname: Option<&str>,
    kwg_bind_ip: Option<std::net::IpAddr>,
    kwg_peer_ip: Option<std::net::IpAddr>,
) -> Vec<(&'static str, String)> {
    let mut vars = Vec::with_capacity(5);
    if let (Some(b), Some(p)) = (bind_ip, peer_ip) {
        vars.push((ENV_BULK_BIND_IP, b.to_string()));
        vars.push((ENV_BULK_PEER_IP, p.to_string()));
    }
    if let (Some(ifn), Some(kb), Some(kp)) = (kwg_ifname, kwg_bind_ip, kwg_peer_ip)
        && !ifn.trim().is_empty()
    {
        vars.push((ENV_BULK_KWG_IFNAME, ifn.trim().to_string()));
        vars.push((ENV_BULK_KWG_BIND_IP, kb.to_string()));
        vars.push((ENV_BULK_KWG_PEER_IP, kp.to_string()));
    }
    vars
}

/// Default directory for Receiver B's durable [`meshharbor_node_core::transfer_v2::TransferLedger`].
pub fn default_receiver_transfer_ledger_dir() -> PathBuf {
    if let Ok(custom) = std::env::var(ENV_RECEIVER_TRANSFER_LEDGER_DIR)
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    #[cfg(windows)]
    {
        std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("MeshHarbor")
            .join("transfer-ledger")
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_STATE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("meshharbor")
            .join("transfer-ledger")
    }
}

/// Open Receiver B's durable `TransferLedger` for committed receipt idempotency & orphan `.stage` GC.
pub fn open_receiver_transfer_ledger()
-> Result<meshharbor_node_core::transfer_v2::TransferLedger, meshharbor_node_core::transfer_v2::TransferError>
{
    meshharbor_node_core::transfer_v2::TransferLedger::open(default_receiver_transfer_ledger_dir())
}

/// Persist a durable [`meshharbor_node_core::transfer_v2::CommittedReceipt`] on Receiver B
/// so post-commit reconnects return [`meshharbor_node_core::transfer_v2::CommitCheck::AlreadyCommitted`].
pub fn record_receiver_committed(
    ledger: &meshharbor_node_core::transfer_v2::TransferLedger,
    transfer_id: meshharbor_node_core::transfer_v2::TransferId,
    dest_path: &Path,
    root_blake3: [u8; 32],
    total_size: u64,
    committed_at_ms: u64,
) -> Result<(), meshharbor_node_core::transfer_v2::TransferError> {
    ledger.record_committed(meshharbor_node_core::transfer_v2::CommittedReceipt {
        transfer_id,
        dest_path: dest_path.to_string_lossy().into_owned(),
        root_blake3,
        total_size,
        committed_at_ms,
    })
}

/// Check idempotently whether Receiver B already committed `transfer_id`.
pub fn check_receiver_committed(
    ledger: &meshharbor_node_core::transfer_v2::TransferLedger,
    transfer_id: &meshharbor_node_core::transfer_v2::TransferId,
) -> Result<meshharbor_node_core::transfer_v2::CommitCheck, meshharbor_node_core::transfer_v2::TransferError>
{
    ledger.check_committed(transfer_id)
}

/// Sweep unreferenced orphan `.meshharbor-cp-*.stage` directories in `dir` older than
/// `max_age_secs` (default 7d) using Receiver B's `TransferLedger`, NEVER deleting `.stage`
/// directories referenced by active or fresh paused transfers.
pub fn gc_receiver_orphan_stages_in_dir(
    ledger: &meshharbor_node_core::transfer_v2::TransferLedger,
    dir: &Path,
    now_ms: u64,
    max_age_secs: u64,
) -> std::io::Result<usize> {
    let mut candidates: Vec<(PathBuf, u64)> = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.starts_with(".meshharbor-cp-") && name_str.ends_with(".stage")) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let mtime_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        candidates.push((path, mtime_ms));
    }
    let victims = ledger
        .gc_orphan_stages(&candidates, now_ms, max_age_secs)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut removed = 0usize;
    for v in victims {
        if std::fs::remove_dir_all(&v).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}
/// MeshHarbor's handle-bound atomic commit extension (`string handle || string dest_path`)
/// so `mh cp` commits an open verified staging handle directly into place without
/// closing first or exposing a stage-directory replacement window.
const COMMIT_HANDLE_EXT: &str = "commit-handle@meshharbor.net";
/// MeshHarbor's compressed write extension (`string handle || u64 offset || u32 raw_len || u32 comp_len || bytes`).
const WRITE_DEFLATE_EXT: &str = "write-deflate@meshharbor.net";
/// MeshHarbor's compressed read extension (`string handle || u64 offset || u32 len`).
const READ_DEFLATE_EXT: &str = "read-deflate@meshharbor.net";
/// MeshHarbor's direct kernel-overlay bulk data channel extension (`u8 op || string handle || u64 offset || u64 len`).
const BULK_CHANNEL_EXT: &str = "bulk-channel@meshharbor.net";
/// MeshHarbor v7.6 kernel WireGuard fast-lane (`mh-kwg0`, `100.126.x.y`) bulk data
/// channel extension. Reply carries explicit `(ip_ver, ip_bytes)` after `transfer_len`.
const BULK_CHANNEL_V2_EXT: &str = "bulk-channel-v2@meshharbor.net";
/// MeshHarbor v7.9.0 HarborFabric split-TCP trunk bulk data channel extension.
/// Advertised ONLY while the revocable SSH parent broker authorizes V3 for this session.
const BULK_CHANNEL_V3_EXT: &str =
    meshharbor_cli::cpcmd::cp::bulk_v3_wire::BULK_CHANNEL_V3_EXT;

const BULK_OP_DOWNLOAD: u8 = 0;
const BULK_OP_UPLOAD: u8 = 1;
const BULK_STATUS_OK: u8 = 0;
const BULK_STATUS_SHORT: u8 = 1;
const BULK_STATUS_IO_ERR: u8 = 2;
const BULK_TOKEN_LEN: usize = 32;
const BULK_CHUNK_SIZE: usize = 512 * 1024;
const CONSTRAINED_BULK_CHUNK_SIZE: usize = 64 * 1024;
const BULK_ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);
const BULK_TOKEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Short first-payload-byte timeout for `bulk-channel-v2` uploads so an accepted
/// fast-lane socket that stalls before sending any payload never holds the file
/// range lock for 60 s and blocks an inline v1 fallback.
const BULK_V2_UPLOAD_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(5);
const BULK_IO_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const BULK_MAX_REJECTED_PEERS: usize = 4;
const BULK_MAX_CONCURRENT_CHANNELS: usize = 8;
/// Maximum uncompressed chunk size accepted by `write-deflate@meshharbor.net`
/// (matches `MAX_WRITE` advertised in `limits@openssh.com`) to prevent zip-bomb OOM.
const MAX_DEFLATE_RAW_LEN: u32 = MAX_WRITE;

/// Maximum SFTP packet payload advertised via `limits@openssh.com`.
const MAX_PACKET_LEN: u64 = 512 * 1024;
/// Hard ceiling on a single incoming SFTP frame length to bound per-packet allocation.
const MAX_WIRE_PACKET_LEN: usize = 1024 * 1024;
/// The most one READ answers (256 KiB).
const MAX_READ: u32 = 256 * 1024;
/// The most one WRITE accepts (256 KiB advertised in `limits@openssh.com`).
const MAX_WRITE: u32 = 256 * 1024;

/// Open handles one session may hold: a misbehaving client cannot make this
/// process hold every file descriptor it can get.
const MAX_HANDLES: usize = 1024;

/// Entries per READDIR answer.
const READDIR_BATCH: usize = 128;

/// Maximum concurrent in-flight SFTP requests dispatched per session (pipelining depth).
const MAX_INFLIGHT: usize = 64;
/// Constrained/router host cap on concurrent in-flight SFTP requests.
const CONSTRAINED_MAX_INFLIGHT: usize = 16;
/// Blocking I/O thread pool ceiling for normal hosts.
const MAX_BLOCKING_THREADS: usize = 16;
/// Blocking I/O thread pool ceiling for constrained/router hosts.
const CONSTRAINED_MAX_BLOCKING_THREADS: usize = 4;

fn is_constrained_host() -> bool {
    static CONSTRAINED: OnceLock<bool> = OnceLock::new();
    *CONSTRAINED.get_or_init(|| {
        for var in [
            "MESHHARBOR_CONSTRAINED",
            "MESHHARBORD_CONSTRAINED",
            "MESHHARBORD_CONSTRAINED_LOGS",
        ] {
            if std::env::var(var)
                .ok()
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            {
                return true;
            }
        }
        if cfg!(feature = "router") || cfg!(all(target_os = "linux", target_env = "musl")) {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo")
                && let Some(kb) = meminfo.lines().find_map(|line| {
                    let rest = line.strip_prefix("MemTotal:")?;
                    rest.split_whitespace().next()?.parse::<u64>().ok()
                })
                && kb <= 512 * 1024
            {
                return true;
            }
        }
        false
    })
}

fn sftp_max_inflight(constrained: bool) -> usize {
    if constrained {
        CONSTRAINED_MAX_INFLIGHT
    } else {
        MAX_INFLIGHT
    }
}

fn sftp_max_blocking_threads(constrained: bool) -> usize {
    if constrained {
        CONSTRAINED_MAX_BLOCKING_THREADS
    } else {
        MAX_BLOCKING_THREADS
    }
}

/// Canonicalize an [`IpAddr`], unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
/// into [`IpAddr::V4`].
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Returns `true` iff `ip` is inside MeshHarbor's overlay address space:
/// CGNAT `100.64.0.0/10` (IPv4) or MeshHarbor's ULA `fd72:6f6f:6d6c::/48` (IPv6).
/// Never accepts `0.0.0.0`, `::`, loopback, LAN, or public Internet addresses.
pub(crate) fn is_valid_overlay_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg[0] == 0xfd72 && seg[1] == 0x6f6f && seg[2] == 0x6d6c
        }
    }
}

/// Validate a production `(bind_ip, peer_ip)` pair for [`BULK_CHANNEL_EXT`]:
/// both must be valid MeshHarbor overlay IPs of the same address family.
pub(crate) fn validate_overlay_bulk_pair(bind_ip: IpAddr, peer_ip: IpAddr) -> Option<(IpAddr, IpAddr)> {
    let bind = canonical_ip(bind_ip);
    let peer = canonical_ip(peer_ip);
    if bind.is_ipv4() != peer.is_ipv4() {
        return None;
    }
    if is_valid_overlay_ip(bind) && is_valid_overlay_ip(peer) {
        Some((bind, peer))
    } else {
        None
    }
}

/// Returns `true` iff `ip` is a valid IPv4 host address inside MeshHarbor's
/// non-overlapping kernel WireGuard fast-lane subnet (`100.126.0.0/16`, excluding
/// `.0.0` and `.255.255`).
pub(crate) fn is_valid_kwg_fastlane_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => meshharbor_remote_control::signaling::is_valid_kwg_ipv4(v4),
        IpAddr::V6(_) => false,
    }
}

/// Validate a production `(bind_ip, peer_ip)` pair for [`BULK_CHANNEL_V2_EXT`]:
/// both must be valid distinct `100.126.x.y` fast-lane IPv4 addresses.
pub(crate) fn validate_kwg_bulk_pair(bind_ip: IpAddr, peer_ip: IpAddr) -> Option<(IpAddr, IpAddr)> {
    let bind = canonical_ip(bind_ip);
    let peer = canonical_ip(peer_ip);
    if bind != peer && is_valid_kwg_fastlane_ip(bind) && is_valid_kwg_fastlane_ip(peer) {
        Some((bind, peer))
    } else {
        None
    }
}

fn validated_bulk_pair(opts: &ServeOptions) -> Option<(IpAddr, IpAddr)> {
    let (bind_raw, peer_raw) = (opts.bulk_bind_ip?, opts.bulk_peer_ip?);
    if let Some(pair) = validate_overlay_bulk_pair(bind_raw, peer_raw) {
        return Some(pair);
    }
    #[cfg(test)]
    {
        let bind = canonical_ip(bind_raw);
        let peer = canonical_ip(peer_raw);
        if bind.is_ipv4() == peer.is_ipv4() && bind.is_loopback() && peer.is_loopback() {
            return Some((bind, peer));
        }
    }
    None
}

fn is_valid_bulk_kwg_ifname(name: &str) -> bool {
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

fn validated_kwg_bulk_endpoint(opts: &ServeOptions) -> Option<(Option<String>, IpAddr, IpAddr)> {
    let (bind_raw, peer_raw) = (opts.bulk_kwg_bind_ip?, opts.bulk_kwg_peer_ip?);
    let ifname = match opts.bulk_kwg_ifname.as_deref().map(str::trim) {
        Some(n) if is_valid_bulk_kwg_ifname(n) => Some(n.to_owned()),
        Some(_) => return None,
        None => {
            // On Linux, require explicit interface name for `SO_BINDTODEVICE`
            // so accepted server sockets can never reroute off `mh-kwg0`.
            #[cfg(target_os = "linux")]
            {
                return None;
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        }
    };
    if let Some((b, p)) = validate_kwg_bulk_pair(bind_raw, peer_raw) {
        return Some((ifname, b, p));
    }
    #[cfg(test)]
    {
        let bind = canonical_ip(bind_raw);
        let peer = canonical_ip(peer_raw);
        if bind.is_ipv4() == peer.is_ipv4() && bind.is_loopback() && peer.is_loopback() {
            return Some((ifname, bind, peer));
        }
    }
    None
}

fn bulk_ips_from_env() -> Option<(IpAddr, IpAddr)> {
    let bind_s = std::env::var(ENV_BULK_BIND_IP).ok()?;
    let peer_s = std::env::var(ENV_BULK_PEER_IP).ok()?;
    let bind_ip: IpAddr = bind_s.trim().parse().ok()?;
    let peer_ip: IpAddr = peer_s.trim().parse().ok()?;
    validate_overlay_bulk_pair(bind_ip, peer_ip)
}

fn bulk_kwg_endpoint_from_env() -> Option<(Option<String>, IpAddr, IpAddr)> {
    let bind_s = std::env::var(ENV_BULK_KWG_BIND_IP).ok()?;
    let peer_s = std::env::var(ENV_BULK_KWG_PEER_IP).ok()?;
    let bind_ip: IpAddr = bind_s.trim().parse().ok()?;
    let peer_ip: IpAddr = peer_s.trim().parse().ok()?;
    let (b, p) = validate_kwg_bulk_pair(bind_ip, peer_ip)?;
    let ifname = match std::env::var(ENV_BULK_KWG_IFNAME).ok() {
        Some(raw) => {
            let trimmed = raw.trim();
            if !is_valid_bulk_kwg_ifname(trimmed) {
                return None;
            }
            Some(trimmed.to_owned())
        }
        None => {
            #[cfg(target_os = "linux")]
            {
                return None;
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        }
    };
    Some((ifname, b, p))
}

/// Options controlling `meshharbord sftp-server` execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServeOptions {
    pub read_only: bool,
    pub bulk_bind_ip: Option<IpAddr>,
    pub bulk_peer_ip: Option<IpAddr>,
    pub bulk_kwg_ifname: Option<String>,
    pub bulk_kwg_bind_ip: Option<IpAddr>,
    pub bulk_kwg_peer_ip: Option<IpAddr>,
    /// MeshHarbor v7.9.0 — optional `(broker_loopback_addr, ephemeral_secret, max_lanes)`
    /// provided exclusively by the revocable SSH parent broker (NEVER `fabricd` credentials).
    pub bulk_v3_broker: Option<(SocketAddr, String, u8)>,
}

/// Parse `<exe> sftp-server [--read-only]` from argv. Returns `None` for any
/// other invocation so malformed or unrelated flags never enter SFTP mode.
pub fn parse_args<I, S>(args: I) -> Option<ServeOptions>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut it = args.into_iter().skip(1);
    if it.next()?.as_ref() != OsStr::new(SUBCOMMAND) {
        return None;
    }
    let mut read_only = false;
    for arg in it {
        if arg.as_ref() == OsStr::new(READ_ONLY_FLAG) && !read_only {
            read_only = true;
        } else {
            return None;
        }
    }
    Some(ServeOptions {
        read_only,
        bulk_bind_ip: None,
        bulk_peer_ip: None,
        bulk_kwg_ifname: None,
        bulk_kwg_bind_ip: None,
        bulk_kwg_peer_ip: None,
        bulk_v3_broker: None,
    })
}

/// `true` when argv asks for `meshharbord sftp-server [--read-only]`. Read off
/// argv, not through clap: none of the daemon's startup belongs to this process.
pub fn requested() -> bool {
    parse_args(std::env::args_os()).is_some()
}

/// Serve SFTP on stdin/stdout and exit, when [`requested`]. Nothing is
/// written anywhere else: stdout is the protocol, and no logger is installed,
/// so no line can corrupt it.
pub fn exit_if_requested() {
    let Some(mut opts) = parse_args(std::env::args_os()) else {
        return;
    };
    if let Some((bind_ip, peer_ip)) = bulk_ips_from_env() {
        opts.bulk_bind_ip = Some(bind_ip);
        opts.bulk_peer_ip = Some(peer_ip);
    }
    if let Some((kwg_ifname, kwg_bind_ip, kwg_peer_ip)) = bulk_kwg_endpoint_from_env() {
        opts.bulk_kwg_ifname = kwg_ifname;
        opts.bulk_kwg_bind_ip = Some(kwg_bind_ip);
        opts.bulk_kwg_peer_ip = Some(kwg_peer_ip);
    }
    if let Some(broker_client) = crate::bulk_v3_broker::DestBrokerClient::from_env() {
        opts.bulk_v3_broker = Some(broker_client.into_tuple());
    }
    let max_blocking = sftp_max_blocking_threads(is_constrained_host());
    let code = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(max_blocking)
        .build()
    {
        Ok(rt) => {
            rt.block_on(serve_with_options(
                tokio::io::stdin(),
                tokio::io::stdout(),
                opts,
            ));
            // Drop the runtime cleanly with a bounded grace so completed disk
            // writes/fsyncs flush while a parked stdin reader can never hang exit.
            rt.shutdown_timeout(std::time::Duration::from_millis(250));
            0
        }
        Err(e) => {
            eprintln!("meshharbord sftp-server: {e}");
            1
        }
    };
    std::process::exit(code);
}

/// Serve one SFTP session over `input`/`output` until the client goes away.
pub async fn serve<R, W>(input: R, output: W)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_with_options(input, output, ServeOptions::default()).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpKind {
    Read { start: u64, end: u64 },
    Write { start: u64, end: u64 },
    Barrier,
}

impl OpKind {
    fn conflicts_with(self, earlier: OpKind) -> bool {
        match (self, earlier) {
            (OpKind::Barrier, _) | (_, OpKind::Barrier) => true,
            (OpKind::Read { .. }, OpKind::Read { .. }) => false,
            (OpKind::Read { start: a0, end: a1 }, OpKind::Write { start: b0, end: b1 })
            | (OpKind::Write { start: a0, end: a1 }, OpKind::Read { start: b0, end: b1 })
            | (OpKind::Write { start: a0, end: a1 }, OpKind::Write { start: b0, end: b1 }) => {
                a0 < b1 && b0 < a1
            }
        }
    }
}

/// Per-handle operation scheduler that permits concurrent disjoint `pread`/`pwrite`
/// execution while enforcing wire arrival order on overlapping ranges and
/// handle-level barriers (`fstat`, `fsetstat`, `fsync`, `hash-handle`, `close`, `commit-handle`).
struct HandleIoSync {
    active: std::sync::Mutex<Vec<(u64, OpKind)>>,
    next_seq: AtomicU64,
    notify: tokio::sync::Notify,
}

impl HandleIoSync {
    fn new() -> Self {
        Self {
            active: std::sync::Mutex::new(Vec::new()),
            next_seq: AtomicU64::new(1),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn reserve(self: &Arc<Self>, kind: OpKind) -> OpGuard {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((seq, kind));
        OpGuard {
            sync: self.clone(),
            seq,
            kind,
        }
    }
}

struct OpGuard {
    sync: Arc<HandleIoSync>,
    seq: u64,
    kind: OpKind,
}

impl OpGuard {
    async fn wait_turn(&self) {
        loop {
            let notified = self.sync.notify.notified();
            let blocked = {
                let guard = self.sync.active.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .iter()
                    .any(|&(other_seq, other_kind)| {
                        other_seq < self.seq && self.kind.conflicts_with(other_kind)
                    })
            };
            if !blocked {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for OpGuard {
    fn drop(&mut self) {
        {
            let mut guard = self.sync.active.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|&(seq, _)| seq != self.seq);
        }
        self.sync.notify.notify_waiters();
    }
}

/// Strict FIFO ticket gate for metadata / namespace / directory operations so
/// pipelined control requests (e.g., `MKDIR` then `OPEN`) never reorder while
/// independent data-plane `pread`/`pwrite` operations run freely in parallel.
struct MetaGate {
    next_ticket: AtomicU64,
    queue: std::sync::Mutex<VecDeque<u64>>,
    notify: tokio::sync::Notify,
}

impl MetaGate {
    fn new() -> Self {
        Self {
            next_ticket: AtomicU64::new(0),
            queue: std::sync::Mutex::new(VecDeque::new()),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn reserve(self: &Arc<Self>) -> MetaGuard {
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        self.queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(ticket);
        MetaGuard {
            gate: self.clone(),
            ticket,
        }
    }
}

struct MetaGuard {
    gate: Arc<MetaGate>,
    ticket: u64,
}

impl MetaGuard {
    async fn wait_turn(&self) {
        loop {
            let notified = self.gate.notify.notified();
            {
                let queue = self.gate.queue.lock().unwrap_or_else(|e| e.into_inner());
                if queue.front() == Some(&self.ticket) {
                    return;
                }
            }
            notified.await;
        }
    }
}

impl Drop for MetaGuard {
    fn drop(&mut self) {
        {
            let mut queue = self.gate.queue.lock().unwrap_or_else(|e| e.into_inner());
            if queue.front() == Some(&self.ticket) {
                queue.pop_front();
            } else {
                queue.retain(|&t| t != self.ticket);
            }
        }
        self.gate.notify.notify_waiters();
    }
}

struct OpenFile {
    std_file: Arc<std::fs::File>,
    readable: bool,
    writable: bool,
    append_only: bool,
    path: PathBuf,
    io_sync: Arc<HandleIoSync>,
    /// Pre-accept cancellation tokens for pending `bulk-channel[@v2]@meshharbor.net`
    /// listeners waiting in `listener.accept()`. Cancelled immediately when a
    /// regular SFTP op or conflicting fallback bulk request arrives on this handle
    /// so `HandleIoSync` releases with zero stall.
    pending_bulk_accepts: std::sync::Mutex<Vec<(u64, OpKind, tokio_util::sync::CancellationToken)>>,
    next_bulk_accept_id: AtomicU64,
    /// Used ONLY for `append_only` writes on Windows; all positioned `pread`/`pwrite`/hash
    /// operations use lock-free `std::os::windows::fs::FileExt::{seek_read, seek_write}`!
    #[cfg(windows)]
    win_append_lock: tokio::sync::Mutex<()>,
}

struct PendingBulkAcceptGuard {
    file: Arc<OpenFile>,
    id: u64,
    token: tokio_util::sync::CancellationToken,
    removed: bool,
}

impl PendingBulkAcceptGuard {
    fn token(&self) -> &tokio_util::sync::CancellationToken {
        &self.token
    }

    /// Disarm once `listener.accept()` succeeded for the authenticated peer IP
    /// so subsequent ops on the handle never cancel an active in-flight transfer.
    fn disarm(mut self) {
        self.remove_entry();
    }

    fn remove_entry(&mut self) {
        if !self.removed {
            self.removed = true;
            let mut guard = self
                .file
                .pending_bulk_accepts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|(id, _, _)| *id != self.id);
        }
    }
}

impl Drop for PendingBulkAcceptGuard {
    fn drop(&mut self) {
        self.remove_entry();
    }
}

impl OpenFile {
    fn register_pending_bulk_accept(
        self: &Arc<Self>,
        kind: OpKind,
        parent_cancel: &tokio_util::sync::CancellationToken,
    ) -> PendingBulkAcceptGuard {
        let id = self.next_bulk_accept_id.fetch_add(1, Ordering::Relaxed);
        let token = parent_cancel.child_token();
        self.pending_bulk_accepts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id, kind, token.clone()));
        PendingBulkAcceptGuard {
            file: self.clone(),
            id,
            token,
            removed: false,
        }
    }

    fn cancel_pending_bulk_accepts(&self) {
        let tokens: Vec<_> = {
            let mut guard = self
                .pending_bulk_accepts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for (_, _, tok) in tokens {
            tok.cancel();
        }
    }

    /// Cancel only pre-accept bulk listeners whose range conflicts with `incoming`
    /// (e.g. a v2 -> v1 fallback on the same handle/range) without interrupting
    /// disjoint parallel ranges on the same handle.
    fn cancel_pending_bulk_accepts_conflicting(&self, incoming: OpKind) {
        let mut cancelled = Vec::new();
        {
            let mut guard = self
                .pending_bulk_accepts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut keep = Vec::with_capacity(guard.len());
            for (id, existing_kind, tok) in guard.drain(..) {
                let overlaps = match (incoming, existing_kind) {
                    (OpKind::Read { start: a0, end: a1 }, OpKind::Read { start: b0, end: b1 }) => {
                        a0 < b1 && b0 < a1
                    }
                    _ => incoming.conflicts_with(existing_kind),
                };
                if overlaps {
                    cancelled.push(tok);
                } else {
                    keep.push((id, existing_kind, tok));
                }
            }
            *guard = keep;
        }
        for tok in cancelled {
            tok.cancel();
        }
    }
}

enum DirStream {
    #[cfg(windows)]
    Drives(Vec<File>),
    ReadDir {
        prefix: Vec<File>,
        rd: tokio::fs::ReadDir,
    },
}

#[derive(Clone)]
enum Entry {
    File(Arc<OpenFile>),
    /// A directory stream served lazily in bounded `READDIR_BATCH` chunks.
    Dir(Arc<tokio::sync::Mutex<DirStream>>),
}

struct HandleTable {
    handles: HashMap<String, Entry>,
    next: u64,
}

impl HandleTable {
    fn new() -> Self {
        Self {
            handles: HashMap::new(),
            next: 0,
        }
    }

    fn insert(&mut self, entry: Entry) -> Result<String, StatusCode> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure);
        }
        self.next += 1;
        let handle = self.next.to_string();
        self.handles.insert(handle.clone(), entry);
        Ok(handle)
    }

    fn get_file(&self, handle: &str) -> Result<Arc<OpenFile>, StatusCode> {
        match self.handles.get(handle) {
            Some(Entry::File(f)) => Ok(f.clone()),
            _ => Err(StatusCode::Failure),
        }
    }

    fn get_dir(&self, handle: &str) -> Result<Arc<tokio::sync::Mutex<DirStream>>, StatusCode> {
        match self.handles.get(handle) {
            Some(Entry::Dir(d)) => Ok(d.clone()),
            _ => Err(StatusCode::Failure),
        }
    }
}

/// Serve one SFTP session with explicit [`ServeOptions`] and concurrent
/// pipelined request dispatch (up to [`MAX_INFLIGHT`] concurrent workers).
pub async fn serve_with_options<R, W>(mut input: R, mut output: W, opts: ServeOptions)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let bulk_pair = validated_bulk_pair(&opts);
    let bulk_kwg_endpoint = validated_kwg_bulk_endpoint(&opts);
    let bulk_v3_broker = opts
        .bulk_v3_broker
        .clone()
        .map(|(addr, secret, max_lanes)| {
            crate::bulk_v3_broker::DestBrokerClient::new(addr, secret, max_lanes)
        });
    let v3_registry = Arc::new(crate::sftp_bulk_v3::BulkV3OwnerRegistry::new());
    let session_cancel = tokio_util::sync::CancellationToken::new();
    let bulk_sem = Arc::new(tokio::sync::Semaphore::new(BULK_MAX_CONCURRENT_CHANNELS));
    let table = Arc::new(tokio::sync::Mutex::new(HandleTable::new()));
    let meta_gate = Arc::new(MetaGate::new());
    let max_inflight = sftp_max_inflight(is_constrained_host());
    let sem = Arc::new(tokio::sync::Semaphore::new(max_inflight));
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<Bytes>(max_inflight * 2);

    let writer = tokio::spawn(async move {
        while let Some(first) = reply_rx.recv().await {
            if output.write_all(&first).await.is_err() {
                break;
            }
            while let Ok(more) = reply_rx.try_recv() {
                if output.write_all(&more).await.is_err() {
                    return;
                }
            }
            if output.flush().await.is_err() {
                break;
            }
        }
    });

    let mut tasks = tokio::task::JoinSet::new();

    loop {
        let raw = match read_sftp_packet(&mut input).await {
            Ok(bytes) => bytes,
            Err(ReadFrameError::Eof) => break,
            Err(ReadFrameError::TooLarge) => {
                let _ = send_packet(&reply_tx, Packet::error(0, StatusCode::BadMessage)).await;
                break;
            }
        };

        let mut buf = raw;
        let packet = match Packet::try_from(&mut buf) {
            Ok(p) => p,
            Err(_) => {
                if send_packet(&reply_tx, Packet::error(0, StatusCode::BadMessage))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
        };

        if matches!(packet, Packet::Init(_)) {
            let has_bulk_v3 = if let Some(ref broker) = bulk_v3_broker
                && broker.max_lanes > 0
                && meshharbor_cli::cpcmd::cp::bulk_v3_wire::bulk_v3_enabled()
            {
                crate::sftp_bulk_v3::check_broker_authorized(broker)
                    .await
                    .is_ok()
            } else {
                false
            };
            let reply = Packet::Version(build_version(
                opts.read_only,
                bulk_pair.is_some(),
                bulk_kwg_endpoint.is_some(),
                has_bulk_v3,
            ));
            if send_packet(&reply_tx, reply).await.is_err() {
                break;
            }
            continue;
        }

        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        while tasks.try_join_next().is_some() {}

        let table_c = table.clone();
        let meta_c = meta_gate.clone();
        let tx = reply_tx.clone();

        // Reserve handle I/O ordering & FIFO metadata tickets synchronously on
        // arrival order BEFORE spawning worker tasks so pipelined sequences
        // can never overtake conflicting operations.
        let id = packet.get_request_id();
        match packet {
            Packet::Read(req) => {
                let end = req
                    .offset
                    .saturating_add(u64::from(req.len.min(MAX_READ)));
                let entry_res = {
                    let guard = table_c.lock().await;
                    guard.get_file(&req.handle)
                };
                match entry_res {
                    Ok(file_entry) => {
                        file_entry.cancel_pending_bulk_accepts();
                        let op_guard = file_entry.io_sync.reserve(OpKind::Read {
                            start: req.offset,
                            end,
                        });
                        tasks.spawn(async move {
                            let _permit = permit;
                            op_guard.wait_turn().await;
                            let resp = match pread_file(&file_entry, req.id, req.offset, req.len).await {
                                Ok(data) => data.into(),
                                Err(code) => Packet::error(req.id, code),
                            };
                            let _ = send_packet(&tx, resp).await;
                        });
                    }
                    Err(code) => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Packet::Write(req) => {
                if opts.read_only {
                    drop(permit);
                    if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let entry_res = {
                    let guard = table_c.lock().await;
                    guard.get_file(&req.handle)
                };
                match entry_res {
                    Ok(file_entry) => {
                        if is_file_entry_v3_write_owned(
                            &file_entry,
                            &v3_registry,
                            bulk_v3_broker.as_ref(),
                        )
                        .await
                        {
                            drop(permit);
                            if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        file_entry.cancel_pending_bulk_accepts();
                        let kind = if file_entry.append_only {
                            OpKind::Barrier
                        } else {
                            OpKind::Write {
                                start: req.offset,
                                end: req.offset.saturating_add(req.data.len() as u64),
                            }
                        };
                        let op_guard = file_entry.io_sync.reserve(kind);
                        let reg_w = Arc::clone(&v3_registry);
                        let broker_w = bulk_v3_broker.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            op_guard.wait_turn().await;
                            let resp = if is_file_entry_v3_write_owned(
                                &file_entry,
                                &reg_w,
                                broker_w.as_ref(),
                            )
                            .await
                            {
                                Packet::error(req.id, StatusCode::PermissionDenied)
                            } else {
                                match pwrite_file(&file_entry, req.id, req.offset, req.data).await {
                                    Ok(st) => st.into(),
                                    Err(code) => Packet::error(req.id, code),
                                }
                            };
                            let _ = send_packet(&tx, resp).await;
                        });
                    }
                    Err(code) => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Packet::Fstat(req) => {
                let entry_res = {
                    let guard = table_c.lock().await;
                    guard.get_file(&req.handle)
                };
                match entry_res {
                    Ok(file_entry) => {
                        let op_guard = file_entry.io_sync.reserve(OpKind::Barrier);
                        tasks.spawn(async move {
                            let _permit = permit;
                            op_guard.wait_turn().await;
                            let resp = match attrs_of_open_file(&file_entry).await {
                                Ok(attrs) => Attrs { id: req.id, attrs }.into(),
                                Err(code) => Packet::error(req.id, code),
                            };
                            let _ = send_packet(&tx, resp).await;
                        });
                    }
                    Err(code) => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Packet::FSetStat(req) => {
                if opts.read_only {
                    drop(permit);
                    if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let entry_res = {
                    let guard = table_c.lock().await;
                    guard.get_file(&req.handle)
                };
                match entry_res {
                    Ok(file_entry) => {
                        if is_file_entry_v3_write_owned(
                            &file_entry,
                            &v3_registry,
                            bulk_v3_broker.as_ref(),
                        )
                        .await
                        {
                            drop(permit);
                            if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        let op_guard = file_entry.io_sync.reserve(OpKind::Barrier);
                        let reg_fs = Arc::clone(&v3_registry);
                        let broker_fs = bulk_v3_broker.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            op_guard.wait_turn().await;
                            let resp = if is_file_entry_v3_write_owned(
                                &file_entry,
                                &reg_fs,
                                broker_fs.as_ref(),
                            )
                            .await
                            {
                                Packet::error(req.id, StatusCode::PermissionDenied)
                            } else {
                                match fsetstat_file(&file_entry, req.attrs).await {
                                    Ok(()) => ok(req.id).into(),
                                    Err(code) => Packet::error(req.id, code),
                                }
                            };
                            let _ = send_packet(&tx, resp).await;
                        });
                    }
                    Err(code) => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Packet::Close(req) => {
                let removed_file = {
                    let mut guard = table_c.lock().await;
                    if matches!(guard.handles.get(&req.handle), Some(Entry::File(_))) {
                        match guard.handles.remove(&req.handle) {
                            Some(Entry::File(f)) => Some(f),
                            _ => None,
                        }
                    } else {
                        None
                    }
                };
                if let Some(file_entry) = removed_file {
                    file_entry.cancel_pending_bulk_accepts();
                    let op_guard = file_entry.io_sync.reserve(OpKind::Barrier);
                    let meta_guard = meta_c.reserve();
                    tasks.spawn(async move {
                        let _permit = permit;
                        meta_guard.wait_turn().await;
                        op_guard.wait_turn().await;
                        drop(file_entry);
                        let _ = send_packet(&tx, ok(req.id).into()).await;
                    });
                } else {
                    // Directory handles (and handles whose OPEN/OPENDIR is still
                    // queued in MetaGate) must pass through MetaGate FIFO order
                    // before removing from `table_c`, so pipelined `OPENDIR` +
                    // `READDIR` + `CLOSE` never races or drops the handle early.
                    let meta_guard = meta_c.reserve();
                    tasks.spawn(async move {
                        let _permit = permit;
                        meta_guard.wait_turn().await;
                        let removed = {
                            let mut guard = table_c.lock().await;
                            guard.handles.remove(&req.handle)
                        };
                        let resp = match removed {
                            Some(Entry::Dir(dir)) => {
                                drop(dir);
                                ok(req.id).into()
                            }
                            Some(Entry::File(file_entry)) => {
                                file_entry.cancel_pending_bulk_accepts();
                                let op_guard = file_entry.io_sync.reserve(OpKind::Barrier);
                                op_guard.wait_turn().await;
                                drop(file_entry);
                                ok(req.id).into()
                            }
                            None => Packet::error(req.id, StatusCode::Failure),
                        };
                        let _ = send_packet(&tx, resp).await;
                    });
                }
            }
            Packet::Extended(ref ext) if ext.request == extensions::LIMITS => {
                drop(permit);
                let resp = match limits_reply(id) {
                    Ok(pkt) => pkt,
                    Err(code) => Packet::error(id, code),
                };
                if send_packet(&tx, resp).await.is_err() {
                    break;
                }
            }
            Packet::Extended(ref ext) if ext.request == extensions::FSYNC => {
                match first_string(&ext.data) {
                    Some(handle) => {
                        let entry_res = {
                            let guard = table_c.lock().await;
                            guard.get_file(&handle)
                        };
                        match entry_res {
                            Ok(file_entry) => {
                                file_entry.cancel_pending_bulk_accepts();
                                let op_guard = file_entry.io_sync.reserve(OpKind::Barrier);
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    op_guard.wait_turn().await;
                                    let resp = match fsync_file(&file_entry).await {
                                        Ok(()) => ok(id).into(),
                                        Err(code) => Packet::error(id, code),
                                    };
                                    let _ = send_packet(&tx, resp).await;
                                });
                            }
                            Err(code) => {
                                drop(permit);
                                if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Packet::Extended(ref ext) if ext.request == HASH_HANDLE_EXT => {
                match decode_hash_file_req(&ext.data) {
                    Some((handle, offset, length)) => {
                        let entry_res = {
                            let guard = table_c.lock().await;
                            guard.get_file(&handle)
                        };
                        match entry_res {
                            Ok(file_entry) => {
                                let op_guard = file_entry.io_sync.reserve(OpKind::Barrier);
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    op_guard.wait_turn().await;
                                    let resp = match hash_open_file(&file_entry, offset, length).await {
                                        Ok(digest) => Packet::ExtendedReply(
                                            russh_sftp::protocol::ExtendedReply { id, data: digest },
                                        ),
                                        Err(code) => Packet::error(id, code),
                                    };
                                    let _ = send_packet(&tx, resp).await;
                                });
                            }
                            Err(code) => {
                                drop(permit);
                                if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Packet::Extended(ref ext) if ext.request == COMMIT_HANDLE_EXT => {
                if opts.read_only {
                    drop(permit);
                    if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                match two_strings(&ext.data) {
                    Some((handle, dest_path)) => {
                        let entry_res = {
                            let guard = table_c.lock().await;
                            guard.get_file(&handle)
                        };
                        match entry_res {
                            Ok(file_entry) => {
                                if is_file_entry_v3_write_owned(
                                    &file_entry,
                                    &v3_registry,
                                    bulk_v3_broker.as_ref(),
                                )
                                .await
                                {
                                    drop(permit);
                                    if send_packet(
                                        &tx,
                                        Packet::error(id, StatusCode::PermissionDenied),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                let op_guard = file_entry.io_sync.reserve(OpKind::Barrier);
                                let meta_guard = meta_c.reserve();
                                let reg_cm = Arc::clone(&v3_registry);
                                let broker_cm = bulk_v3_broker.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    meta_guard.wait_turn().await;
                                    op_guard.wait_turn().await;
                                    let resp = if is_file_entry_v3_write_owned(
                                        &file_entry,
                                        &reg_cm,
                                        broker_cm.as_ref(),
                                    )
                                    .await
                                    {
                                        Packet::error(id, StatusCode::PermissionDenied)
                                    } else {
                                        let res = commit_open_entry(&file_entry, &dest_path).await;
                                        match res {
                                            Ok(()) => {
                                                let mut guard = table_c.lock().await;
                                                guard.handles.remove(&handle);
                                                ok(id).into()
                                            }
                                            Err(code) => Packet::error(id, code),
                                        }
                                    };
                                    let _ = send_packet(&tx, resp).await;
                                });
                            }
                            Err(code) => {
                                drop(permit);
                                if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Packet::Extended(ref ext) if ext.request == WRITE_DEFLATE_EXT => {
                if opts.read_only {
                    drop(permit);
                    if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                match decode_write_deflate_req(&ext.data) {
                    Some((handle, offset, raw_len, compressed))
                        if raw_len <= MAX_DEFLATE_RAW_LEN =>
                    {
                        let entry_res = {
                            let guard = table_c.lock().await;
                            guard.get_file(&handle)
                        };
                        match entry_res {
                            Ok(file_entry) => {
                                if is_file_entry_v3_write_owned(
                                    &file_entry,
                                    &v3_registry,
                                    bulk_v3_broker.as_ref(),
                                )
                                .await
                                {
                                    drop(permit);
                                    if send_packet(
                                        &tx,
                                        Packet::error(id, StatusCode::PermissionDenied),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                if !file_entry.append_only
                                    && offset.checked_add(u64::from(raw_len)).is_none()
                                {
                                    drop(permit);
                                    if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                let kind = if file_entry.append_only {
                                    OpKind::Barrier
                                } else {
                                    OpKind::Write {
                                        start: offset,
                                        end: offset.saturating_add(u64::from(raw_len)),
                                    }
                                };
                                file_entry.cancel_pending_bulk_accepts();
                                let op_guard = file_entry.io_sync.reserve(kind);
                                let compressed = compressed.to_vec();
                                let reg_wd = Arc::clone(&v3_registry);
                                let broker_wd = bulk_v3_broker.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    let raw = match tokio::task::spawn_blocking(move || {
                                        inflate_deflate_bounded(&compressed, raw_len as usize)
                                    })
                                    .await
                                    {
                                        Ok(Ok(data)) => data,
                                        Ok(Err(code)) => {
                                            drop(op_guard);
                                            let _ = send_packet(&tx, Packet::error(id, code)).await;
                                            return;
                                        }
                                        Err(_) => {
                                            drop(op_guard);
                                            let _ = send_packet(
                                                &tx,
                                                Packet::error(id, StatusCode::Failure),
                                            )
                                            .await;
                                            return;
                                        }
                                    };
                                    op_guard.wait_turn().await;
                                    let resp = if is_file_entry_v3_write_owned(
                                        &file_entry,
                                        &reg_wd,
                                        broker_wd.as_ref(),
                                    )
                                    .await
                                    {
                                        Packet::error(id, StatusCode::PermissionDenied)
                                    } else {
                                        match pwrite_file(&file_entry, id, offset, raw).await {
                                            Ok(st) => st.into(),
                                            Err(code) => Packet::error(id, code),
                                        }
                                    };
                                    let _ = send_packet(&tx, resp).await;
                                });
                            }
                            Err(code) => {
                                drop(permit);
                                if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Packet::Extended(ref ext) if ext.request == READ_DEFLATE_EXT => {
                match decode_read_deflate_req(&ext.data) {
                    Some((handle, offset, len)) => {
                        let entry_res = {
                            let guard = table_c.lock().await;
                            guard.get_file(&handle)
                        };
                        match entry_res {
                            Ok(file_entry) => {
                                file_entry.cancel_pending_bulk_accepts();
                                let end =
                                    offset.saturating_add(u64::from(len.min(MAX_READ)));
                                let op_guard = file_entry
                                    .io_sync
                                    .reserve(OpKind::Read { start: offset, end });
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    op_guard.wait_turn().await;
                                    let read_res = pread_file(&file_entry, id, offset, len).await;
                                    drop(op_guard);
                                    let resp = match read_res {
                                        Ok(data) => match tokio::task::spawn_blocking(move || {
                                            encode_read_deflate_reply(&data.data)
                                        })
                                        .await
                                        {
                                            Ok(Ok(reply)) => Packet::ExtendedReply(
                                                russh_sftp::protocol::ExtendedReply {
                                                    id,
                                                    data: reply,
                                                },
                                            ),
                                            Ok(Err(code)) => Packet::error(id, code),
                                            Err(_) => Packet::error(id, StatusCode::Failure),
                                        },
                                        Err(code) => Packet::error(id, code),
                                    };
                                    let _ = send_packet(&tx, resp).await;
                                });
                            }
                            Err(code) => {
                                drop(permit);
                                if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Packet::Extended(ref ext) if ext.request == BULK_CHANNEL_V3_EXT => {
                use meshharbor_cli::cpcmd::cp::bulk_v3_wire::{
                    BULK_V3_OP_DOWNLOAD, BULK_V3_OP_UPLOAD, BulkV3ArmRequest,
                    bulk_v3_enabled, decode_bulk_v3_cancel_req,
                };
                let Some(broker) = bulk_v3_broker.as_ref().filter(|b| b.max_lanes > 0) else {
                    drop(permit);
                    if send_packet(&tx, Packet::error(id, StatusCode::OpUnsupported))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                if !bulk_v3_enabled() {
                    drop(permit);
                    if send_packet(&tx, Packet::error(id, StatusCode::OpUnsupported))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                if let Some(cancel_gen) = decode_bulk_v3_cancel_req(&ext.data) {
                    let reg_c = Arc::clone(&v3_registry);
                    tasks.spawn(async move {
                        let _permit = permit;
                        let resp = match reg_c.cancel_generation_and_wait(cancel_gen).await {
                            Ok(_) => ok(id).into(),
                            Err(code) => Packet::error(id, code),
                        };
                        let _ = send_packet(&tx, resp).await;
                    });
                    continue;
                }
                match BulkV3ArmRequest::decode(&ext.data) {
                    Some(arm_req) => {
                        if arm_req.op == BULK_V3_OP_UPLOAD && opts.read_only {
                            drop(permit);
                            if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        let entry_res = {
                            let guard = table_c.lock().await;
                            guard.get_file(&arm_req.handle)
                        };
                        match entry_res {
                            Ok(file_entry) => {
                                if arm_req.op == BULK_V3_OP_UPLOAD
                                    && (!file_entry.writable || file_entry.append_only)
                                {
                                    drop(permit);
                                    if send_packet(
                                        &tx,
                                        Packet::error(id, StatusCode::PermissionDenied),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                if arm_req.op == BULK_V3_OP_DOWNLOAD && !file_entry.readable {
                                    drop(permit);
                                    if send_packet(
                                        &tx,
                                        Packet::error(id, StatusCode::PermissionDenied),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                let broker_c = broker.clone();
                                let reg_c = Arc::clone(&v3_registry);
                                let cancel_c = session_cancel.clone();
                                let constrained = is_constrained_host();
                                let std_file = Arc::clone(&file_entry.std_file);
                                let file_path = file_entry.path.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    let resp = match crate::sftp_bulk_v3::arm_bulk_v3_transfer(
                                        crate::sftp_bulk_v3::ArmTransferContext {
                                            req: arm_req,
                                            std_file,
                                            file_path,
                                            broker: broker_c,
                                            registry: reg_c,
                                            session_cancel: cancel_c,
                                            constrained,
                                            commit_fn: Arc::new(commit_open_handle_atomic_v3),
                                        },
                                    )
                                    .await
                                    {
                                        Ok(reply) => Packet::ExtendedReply(
                                            russh_sftp::protocol::ExtendedReply {
                                                id,
                                                data: reply.encode(),
                                            },
                                        ),
                                        Err(code) => Packet::error(id, code),
                                    };
                                    let _ = send_packet(&tx, resp).await;
                                });
                            }
                            Err(code) => {
                                drop(permit);
                                if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Packet::Extended(ref ext)
                if ext.request == BULK_CHANNEL_EXT || ext.request == BULK_CHANNEL_V2_EXT =>
            {
                let is_v2 = ext.request == BULK_CHANNEL_V2_EXT;
                let selected = if is_v2 {
                    bulk_kwg_endpoint
                        .as_ref()
                        .map(|(ifn, b, p)| (ifn.clone(), *b, *p))
                } else {
                    bulk_pair.map(|(b, p)| (None, b, p))
                };
                let Some((bind_device, bind_ip, expected_peer_ip)) = selected else {
                    drop(permit);
                    if send_packet(&tx, Packet::error(id, StatusCode::OpUnsupported))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                match decode_bulk_channel_req(&ext.data) {
                    Some((op, handle, offset, len))
                        if len > 0
                            && (op == BULK_OP_DOWNLOAD || op == BULK_OP_UPLOAD)
                            && offset.checked_add(len).is_some() =>
                    {
                        if op == BULK_OP_UPLOAD && opts.read_only {
                            drop(permit);
                            if send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        let entry_res = {
                            let guard = table_c.lock().await;
                            guard.get_file(&handle)
                        };
                        match entry_res {
                            Ok(file_entry) => {
                                if op == BULK_OP_UPLOAD
                                    && (!file_entry.writable
                                        || file_entry.append_only
                                        || is_file_entry_v3_write_owned(
                                            &file_entry,
                                            &v3_registry,
                                            bulk_v3_broker.as_ref(),
                                        )
                                        .await)
                                {
                                    drop(permit);
                                    if send_packet(
                                        &tx,
                                        Packet::error(id, StatusCode::PermissionDenied),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                if op == BULK_OP_DOWNLOAD && !file_entry.readable {
                                    drop(permit);
                                    if send_packet(
                                        &tx,
                                        Packet::error(id, StatusCode::PermissionDenied),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                let Ok(bulk_permit) = bulk_sem.clone().try_acquire_owned() else {
                                    drop(permit);
                                    if send_packet(&tx, Packet::error(id, StatusCode::Failure))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                };
                                let kind = if op == BULK_OP_DOWNLOAD {
                                    OpKind::Read {
                                        start: offset,
                                        end: offset.saturating_add(len),
                                    }
                                } else {
                                    OpKind::Write {
                                        start: offset,
                                        end: offset.saturating_add(len),
                                    }
                                };
                                // If an earlier pre-accept bulk channel (e.g., failed v2) is still
                                // waiting on an overlapping range, cancel it immediately so a v1
                                // fallback binds without stalling on BULK_ACCEPT_TIMEOUT.
                                file_entry.cancel_pending_bulk_accepts_conflicting(kind);
                                let op_guard = file_entry.io_sync.reserve(kind);
                                let accept_guard =
                                    file_entry.register_pending_bulk_accept(kind, &session_cancel);
                                let cancel = session_cancel.clone();
                                let reg_bk = Arc::clone(&v3_registry);
                                let broker_bk = bulk_v3_broker.clone();
                                tasks.spawn(async move {
                                    run_bulk_channel_task(
                                        id,
                                        op,
                                        is_v2,
                                        file_entry,
                                        offset,
                                        len,
                                        bind_device,
                                        bind_ip,
                                        expected_peer_ip,
                                        op_guard,
                                        accept_guard,
                                        permit,
                                        bulk_permit,
                                        cancel,
                                        reg_bk,
                                        broker_bk,
                                        tx,
                                    )
                                    .await;
                                });
                            }
                            Err(code) => {
                                drop(permit);
                                if send_packet(&tx, Packet::error(id, code)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {
                        drop(permit);
                        if send_packet(&tx, Packet::error(id, StatusCode::BadMessage))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            other => {
                let meta_guard = meta_c.reserve();
                let reg_m = Arc::clone(&v3_registry);
                let broker_m = bulk_v3_broker.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    meta_guard.wait_turn().await;
                    let resp = process_meta_packet(
                        &table_c,
                        &reg_m,
                        broker_m.as_ref(),
                        opts.read_only,
                        other,
                    )
                    .await;
                    let _ = send_packet(&tx, resp).await;
                });
            }
        }
    }

    session_cancel.cancel();
    v3_registry.cancel_all_and_wait().await;
    while tasks.join_next().await.is_some() {}
    drop(reply_tx);
    let _ = writer.await;
}

enum ReadFrameError {
    Eof,
    TooLarge,
}

async fn read_sftp_packet<R: tokio::io::AsyncRead + Unpin>(
    input: &mut R,
) -> Result<Bytes, ReadFrameError> {
    let length = match input.read_u32().await {
        Ok(n) => n as usize,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(ReadFrameError::Eof),
        Err(_) => return Err(ReadFrameError::Eof),
    };
    if length == 0 || length > MAX_WIRE_PACKET_LEN {
        return Err(ReadFrameError::TooLarge);
    }
    let mut buf = vec![0u8; length];
    if input.read_exact(&mut buf).await.is_err() {
        return Err(ReadFrameError::Eof);
    }
    Ok(Bytes::from(buf))
}

async fn send_packet(
    tx: &tokio::sync::mpsc::Sender<Bytes>,
    packet: Packet,
) -> Result<(), ()> {
    let bytes = Bytes::try_from(packet).map_err(|_| ())?;
    tx.send(bytes).await.map_err(|_| ())
}

fn build_version(
    read_only: bool,
    has_bulk_channel: bool,
    has_bulk_channel_v2: bool,
    has_bulk_channel_v3: bool,
) -> Version {
    let mut v = Version::new();
    v.extensions
        .insert(EXPAND_PATH.to_string(), "1".to_string());
    if !read_only {
        v.extensions
            .insert(POSIX_RENAME.to_string(), "1".to_string());
        v.extensions
            .insert(COMMIT_HANDLE_EXT.to_string(), "1".to_string());
        v.extensions
            .insert(WRITE_DEFLATE_EXT.to_string(), "1".to_string());
    }
    if has_bulk_channel {
        v.extensions
            .insert(BULK_CHANNEL_EXT.to_string(), "1".to_string());
    }
    if has_bulk_channel_v2 {
        v.extensions
            .insert(BULK_CHANNEL_V2_EXT.to_string(), "1".to_string());
    }
    if has_bulk_channel_v3 {
        v.extensions
            .insert(BULK_CHANNEL_V3_EXT.to_string(), "1".to_string());
    }
    v.extensions
        .insert(HASH_FILE_EXT.to_string(), "1".to_string());
    v.extensions
        .insert(HASH_HANDLE_EXT.to_string(), "1".to_string());
    v.extensions
        .insert(CHUNK_TREE_EXT.to_string(), "1".to_string());
    v.extensions
        .insert(READ_DEFLATE_EXT.to_string(), "1".to_string());
    v.extensions
        .insert(extensions::LIMITS.to_string(), "1".to_string());
    v.extensions
        .insert(extensions::FSYNC.to_string(), "1".to_string());
    v.extensions
        .insert(extensions::STATVFS.to_string(), "2".to_string());
    v
}

fn limits_reply(id: u32) -> Result<Packet, StatusCode> {
    let payload = russh_sftp::ser::to_bytes(&LimitsExtension {
        max_packet_len: MAX_PACKET_LEN,
        max_read_len: u64::from(MAX_READ),
        max_write_len: u64::from(MAX_WRITE),
        max_open_handles: MAX_HANDLES as u64,
    })
    .map_err(|_| StatusCode::Failure)?
    .to_vec();
    Ok(Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
        id,
        data: payload,
    }))
}

#[cfg(unix)]
async fn statvfs_of(path: &Path) -> Result<Statvfs, StatusCode> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<Statvfs, StatusCode> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(p.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
        if rc != 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        let mut flags = 0u64;
        if (vfs.f_flag as u64 & libc::ST_RDONLY as u64) != 0 {
            flags |= 1;
        }
        if (vfs.f_flag as u64 & libc::ST_NOSUID as u64) != 0 {
            flags |= 2;
        }
        Ok(Statvfs {
            block_size: vfs.f_bsize as u64,
            fragment_size: vfs.f_frsize as u64,
            blocks: vfs.f_blocks as u64,
            blocks_free: vfs.f_bfree as u64,
            blocks_avail: vfs.f_bavail as u64,
            inodes: vfs.f_files as u64,
            inodes_free: vfs.f_ffree as u64,
            inodes_avail: vfs.f_favail as u64,
            fs_id: vfs.f_fsid as u64,
            flags,
            name_max: vfs.f_namemax as u64,
        })
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

#[cfg(windows)]
async fn statvfs_of(path: &Path) -> Result<Statvfs, StatusCode> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<Statvfs, StatusCode> {
        use std::os::windows::ffi::OsStrExt;
        unsafe extern "system" {
            fn GetDiskFreeSpaceExW(
                lpDirectoryName: *const u16,
                lpFreeBytesAvailableToCaller: *mut u64,
                lpTotalNumberOfBytes: *mut u64,
                lpTotalNumberOfFreeBytes: *mut u64,
            ) -> i32;
        }
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut free_avail = 0u64;
        let mut total_bytes = 0u64;
        let mut total_free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok == 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        const BLOCK_SIZE: u64 = 4096;
        Ok(Statvfs {
            block_size: BLOCK_SIZE,
            fragment_size: BLOCK_SIZE,
            blocks: total_bytes / BLOCK_SIZE,
            blocks_free: total_free / BLOCK_SIZE,
            blocks_avail: free_avail / BLOCK_SIZE,
            inodes: 0,
            inodes_free: 0,
            inodes_avail: 0,
            fs_id: 0,
            flags: 0,
            name_max: 255,
        })
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

#[cfg(not(any(unix, windows)))]
async fn statvfs_of(_path: &Path) -> Result<Statvfs, StatusCode> {
    Err(StatusCode::OpUnsupported)
}

fn is_mutating_open_flags(pflags: OpenFlags) -> bool {
    pflags.intersects(
        OpenFlags::WRITE
            | OpenFlags::APPEND
            | OpenFlags::CREATE
            | OpenFlags::TRUNCATE
            | OpenFlags::EXCLUDE,
    )
}

async fn open_file_entry(
    filename: String,
    pflags: OpenFlags,
    attrs: FileAttributes,
    read_only: bool,
) -> Result<Arc<OpenFile>, StatusCode> {
    if read_only && is_mutating_open_flags(pflags) {
        return Err(StatusCode::PermissionDenied);
    }
    let path = path_of(&filename)?;
    let abs_path = if path.is_absolute() {
        path.clone()
    } else {
        std::env::current_dir()
            .map(|d| d.join(&path))
            .unwrap_or_else(|_| path.clone())
    };
    let readable = pflags.contains(OpenFlags::READ);
    let append_only = pflags.contains(OpenFlags::APPEND);
    let writable = pflags.contains(OpenFlags::WRITE) && !append_only;
    tokio::task::spawn_blocking(move || -> Result<Arc<OpenFile>, StatusCode> {
        #[allow(unused_mut)]
        let mut opts: std::fs::OpenOptions = pflags.into();
        #[cfg(unix)]
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode & 0o7777);
        }
        #[cfg(windows)]
        let std_file = if pflags.contains(OpenFlags::CREATE)
            && attrs.permissions.is_some_and(|m| (m & 0o077) == 0)
        {
            open_windows_private_dacl_file(&path, pflags).map_err(status_of)?
        } else if pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::APPEND)
            || pflags.contains(OpenFlags::TRUNCATE)
        {
            use std::os::windows::fs::OpenOptionsExt;
            const GENERIC_READ: u32 = 0x8000_0000;
            const GENERIC_WRITE: u32 = 0x4000_0000;
            const FILE_APPEND_DATA: u32 = 0x0000_0004;
            const FILE_WRITE_EA: u32 = 0x0000_0010;
            const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
            const DELETE: u32 = 0x0001_0000;
            const READ_CONTROL: u32 = 0x0002_0000;
            const WRITE_DAC: u32 = 0x0004_0000;
            const SYNCHRONIZE: u32 = 0x0010_0000;
            let mut mode = if append_only && !pflags.contains(OpenFlags::TRUNCATE) {
                FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
                    | READ_CONTROL
                    | SYNCHRONIZE
                    | WRITE_DAC
            } else {
                GENERIC_WRITE | READ_CONTROL | WRITE_DAC | DELETE
            };
            if pflags.contains(OpenFlags::READ) {
                mode |= GENERIC_READ;
            }
            let mut dac_opts: std::fs::OpenOptions = pflags.into();
            dac_opts.access_mode(mode);
            match dac_opts.open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    opts.open(&path).map_err(status_of)?
                }
                Err(e) => return Err(status_of(e)),
            }
        } else {
            opts.open(&path).map_err(status_of)?
        };
        #[cfg(not(windows))]
        let std_file = {
            #[cfg(not(unix))]
            let _ = &attrs;
            opts.open(&path).map_err(status_of)?
        };
        Ok(Arc::new(OpenFile {
            std_file: Arc::new(std_file),
            readable,
            writable,
            append_only,
            path: abs_path,
            io_sync: Arc::new(HandleIoSync::new()),
            pending_bulk_accepts: std::sync::Mutex::new(Vec::new()),
            next_bulk_accept_id: AtomicU64::new(1),
            #[cfg(windows)]
            win_append_lock: tokio::sync::Mutex::new(()),
        }))
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

async fn pread_file(
    entry: &OpenFile,
    id: u32,
    offset: u64,
    len: u32,
) -> Result<Data, StatusCode> {
    let want = len.min(MAX_READ) as usize;
    #[cfg(unix)]
    {
        let std_file = entry.std_file.clone();
        tokio::task::spawn_blocking(move || -> Result<Data, StatusCode> {
            use std::os::unix::fs::FileExt;
            let mut data = vec![0u8; want];
            let mut filled = 0usize;
            while filled < want {
                let pos = offset
                    .checked_add(filled as u64)
                    .ok_or(StatusCode::BadMessage)?;
                match std_file.read_at(&mut data[filled..], pos) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(status_of(e)),
                }
            }
            if filled == 0 && !data.is_empty() {
                return Err(StatusCode::Eof);
            }
            data.truncate(filled);
            Ok(Data { id, data })
        })
        .await
        .map_err(|_| StatusCode::Failure)?
    }
    #[cfg(windows)]
    {
        // Lock-free positioned read via `FileExt::seek_read` (no `win_io_lock` mutex bottleneck!).
        let std_file = entry.std_file.clone();
        tokio::task::spawn_blocking(move || -> Result<Data, StatusCode> {
            use std::os::windows::fs::FileExt;
            let mut data = vec![0u8; want];
            let mut filled = 0usize;
            while filled < want {
                let pos = offset
                    .checked_add(filled as u64)
                    .ok_or(StatusCode::BadMessage)?;
                match std_file.seek_read(&mut data[filled..], pos) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(status_of(e)),
                }
            }
            if filled == 0 && !data.is_empty() {
                return Err(StatusCode::Eof);
            }
            data.truncate(filled);
            Ok(Data { id, data })
        })
        .await
        .map_err(|_| StatusCode::Failure)?
    }
}

async fn pwrite_file(
    entry: &OpenFile,
    id: u32,
    offset: u64,
    data: Vec<u8>,
) -> Result<Status, StatusCode> {
    if entry.append_only {
        #[cfg(windows)]
        let _io = entry.win_append_lock.lock().await;
        let std_file = entry.std_file.clone();
        tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = &*std_file;
            f.seek(SeekFrom::End(0)).map_err(status_of)?;
            f.write_all(&data).map_err(status_of)?;
            Ok(())
        })
        .await
        .map_err(|_| StatusCode::Failure)??;
        return Ok(ok(id));
    }
    #[cfg(unix)]
    {
        let std_file = entry.std_file.clone();
        tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
            use std::os::unix::fs::FileExt;
            if offset.checked_add(data.len() as u64).is_none() {
                return Err(StatusCode::BadMessage);
            }
            std_file.write_all_at(&data, offset).map_err(status_of)
        })
        .await
        .map_err(|_| StatusCode::Failure)??;
        Ok(ok(id))
    }
    #[cfg(windows)]
    {
        // Lock-free positioned write via `FileExt::seek_write` (no `win_io_lock` mutex bottleneck!).
        let std_file = entry.std_file.clone();
        tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
            use std::os::windows::fs::FileExt;
            if offset.checked_add(data.len() as u64).is_none() {
                return Err(StatusCode::BadMessage);
            }
            let mut slice = data.as_slice();
            let mut pos = offset;
            while !slice.is_empty() {
                match std_file.seek_write(slice, pos) {
                    Ok(0) => return Err(StatusCode::Failure),
                    Ok(n) => {
                        slice = &slice[n..];
                        pos = pos.saturating_add(n as u64);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(status_of(e)),
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| StatusCode::Failure)??;
        Ok(ok(id))
    }
}

async fn fsync_file(entry: &OpenFile) -> Result<(), StatusCode> {
    let std_file = entry.std_file.clone();
    tokio::task::spawn_blocking(move || std_file.sync_all().map_err(status_of))
        .await
        .map_err(|_| StatusCode::Failure)?
}

async fn attrs_of_open_file(entry: &OpenFile) -> Result<FileAttributes, StatusCode> {
    let std_file = entry.std_file.clone();
    tokio::task::spawn_blocking(move || -> Result<FileAttributes, StatusCode> {
        let meta = std_file.metadata().map_err(status_of)?;
        #[allow(unused_mut)]
        let mut attrs = attrs_of(&meta);
        #[cfg(windows)]
        if windows_handle_has_owner_only_protected_dacl(&std_file)
            && let Some(ref mut perms) = attrs.permissions
        {
            *perms &= !0o077;
        }
        Ok(attrs)
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

async fn fsetstat_file(entry: &OpenFile, attrs: FileAttributes) -> Result<(), StatusCode> {
    let std_file = entry.std_file.clone();
    tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
        if let Some(size) = attrs.size {
            std_file.set_len(size).map_err(status_of)?;
        }
        if let Some(mode) = attrs.permissions {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std_file
                    .set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))
                    .map_err(status_of)?;
            }
            #[cfg(windows)]
            {
                if (mode & 0o077) == 0 {
                    restrict_windows_sftp_handle_private_dacl(&std_file).map_err(status_of)?;
                }
                let mut perms = std_file.metadata().map_err(status_of)?.permissions();
                perms.set_readonly(mode & 0o200 == 0);
                std_file.set_permissions(perms).map_err(status_of)?;
            }
        }
        if attrs.atime.is_some() || attrs.mtime.is_some() {
            let at = |s: u32| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s.into());
            let mut times = std::fs::FileTimes::new();
            if let Some(a) = attrs.atime {
                times = times.set_accessed(at(a));
            }
            if let Some(m) = attrs.mtime {
                times = times.set_modified(at(m));
            }
            std_file.set_times(times).map_err(status_of)?;
        }
        Ok(())
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

async fn hash_open_file(
    entry: &OpenFile,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, StatusCode> {
    let std_file = entry.std_file.clone();
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, StatusCode> {
        let meta = std_file.metadata().map_err(status_of)?;
        if !meta.is_file() {
            return Err(StatusCode::Failure);
        }
        let end = offset.checked_add(length).ok_or(StatusCode::BadMessage)?;
        if end > meta.len() {
            return Err(StatusCode::Eof);
        }
        // Always hash the actual pinned file descriptor directly (256 KiB sequential
        // positioned readback) rather than trusting any write-only digest cache.
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = vec![0u8; 256 * 1024];
        let mut rem = length;
        let mut cur = offset;
        while rem > 0 {
            let want = rem.min(buf.len() as u64) as usize;
            #[cfg(unix)]
            let n = {
                use std::os::unix::fs::FileExt;
                loop {
                    match std_file.read_at(&mut buf[..want], cur) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(status_of(e)),
                    }
                }
            };
            #[cfg(windows)]
            let n = {
                use std::os::windows::fs::FileExt;
                loop {
                    match std_file.seek_read(&mut buf[..want], cur) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(status_of(e)),
                    }
                }
            };
            #[cfg(not(any(unix, windows)))]
            let n = {
                use std::io::{Read, Seek};
                let mut f = &*std_file;
                f.seek(std::io::SeekFrom::Start(cur)).map_err(status_of)?;
                f.read(&mut buf[..want]).map_err(status_of)?
            };
            if n == 0 {
                return Err(StatusCode::Eof);
            }
            ctx.update(&buf[..n]);
            rem -= n as u64;
            cur += n as u64;
        }
        Ok(ctx.finish().as_ref().to_vec())
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

async fn commit_open_entry(entry: &OpenFile, dest_path: &str) -> Result<(), StatusCode> {
    let dst = path_of(dest_path)?;
    let cloned = entry.std_file.try_clone().map_err(status_of)?;
    let src_path = entry.path.clone();
    tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
        cloned.sync_all().map_err(status_of)?;
        commit_open_handle_atomic(cloned, &src_path, &dst)
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

async fn is_identity_v3_write_owned(
    id: &crate::sftp_bulk_v3::ActualFileIdentity,
    reg: &crate::sftp_bulk_v3::BulkV3OwnerRegistry,
    broker: Option<&crate::bulk_v3_broker::DestBrokerClient>,
) -> bool {
    if reg.is_write_owned(id) {
        return true;
    }
    let Some(broker) = broker else {
        return false;
    };
    match broker
        .call(crate::bulk_v3_broker::DestBrokerCmd::IsFileWriteOwned {
            file_key: id.broker_key(),
        })
        .await
    {
        Ok(crate::bulk_v3_broker::DestBrokerResponse::FileWriteOwned { owned }) => owned,
        // Fail closed when parent file-guard broker is configured but unreachable so
        // cross-session ordinary SFTP writes can never race past an active V3 owner (P0-2).
        Ok(_) | Err(_) => true,
    }
}

async fn is_file_entry_v3_write_owned(
    entry: &OpenFile,
    reg: &crate::sftp_bulk_v3::BulkV3OwnerRegistry,
    broker: Option<&crate::bulk_v3_broker::DestBrokerClient>,
) -> bool {
    match crate::sftp_bulk_v3::ActualFileIdentity::from_handle(&entry.std_file, &entry.path) {
        Ok(id) => is_identity_v3_write_owned(&id, reg, broker).await,
        Err(_) => false,
    }
}

async fn is_path_v3_write_owned(
    raw_path: &str,
    reg: &crate::sftp_bulk_v3::BulkV3OwnerRegistry,
    broker: Option<&crate::bulk_v3_broker::DestBrokerClient>,
) -> bool {
    let Some(id) = path_of(raw_path)
        .ok()
        .and_then(|p| crate::sftp_bulk_v3::ActualFileIdentity::from_path_no_follow(&p))
    else {
        return false;
    };
    is_identity_v3_write_owned(&id, reg, broker).await
}

async fn process_meta_packet(
    table: &Arc<tokio::sync::Mutex<HandleTable>>,
    v3_registry: &Arc<crate::sftp_bulk_v3::BulkV3OwnerRegistry>,
    v3_broker: Option<&crate::bulk_v3_broker::DestBrokerClient>,
    read_only: bool,
    packet: Packet,
) -> Packet {
    let id = packet.get_request_id();
    let res: Result<Packet, StatusCode> = async {
        match packet {
            Packet::Open(req) => {
                {
                    let guard = table.lock().await;
                    if guard.handles.len() >= MAX_HANDLES {
                        return Err(StatusCode::Failure);
                    }
                }
                if req.pflags.intersects(OpenFlags::WRITE | OpenFlags::TRUNCATE)
                    && is_path_v3_write_owned(&req.filename, v3_registry, v3_broker).await
                {
                    return Err(StatusCode::PermissionDenied);
                }
                let entry = open_file_entry(req.filename, req.pflags, req.attrs, read_only).await?;
                let handle = table.lock().await.insert(Entry::File(entry))?;
                Ok(Handle { id: req.id, handle }.into())
            }
            Packet::Lstat(req) => {
                let attrs = stat_target(&req.path, false).await?;
                Ok(Attrs { id: req.id, attrs }.into())
            }
            Packet::Stat(req) => {
                let attrs = stat_target(&req.path, true).await?;
                Ok(Attrs { id: req.id, attrs }.into())
            }
            Packet::SetStat(req) => {
                if read_only {
                    return Err(StatusCode::PermissionDenied);
                }
                if is_path_v3_write_owned(&req.path, v3_registry, v3_broker).await {
                    return Err(StatusCode::PermissionDenied);
                }
                let p = path_of(&req.path)?;
                set_attrs(&p, &req.attrs).await?;
                Ok(ok(req.id).into())
            }
            Packet::OpenDir(req) => {
                {
                    let guard = table.lock().await;
                    if guard.handles.len() >= MAX_HANDLES {
                        return Err(StatusCode::Failure);
                    }
                }
                let stream = open_dir_stream(&req.path).await?;
                let handle = table
                    .lock()
                    .await
                    .insert(Entry::Dir(Arc::new(tokio::sync::Mutex::new(stream))))?;
                Ok(Handle { id: req.id, handle }.into())
            }
            Packet::ReadDir(req) => {
                let dir = table.lock().await.get_dir(&req.handle)?;
                let mut stream = dir.lock().await;
                let files = read_dir_batch(&mut stream).await?;
                Ok(Name { id: req.id, files }.into())
            }
            Packet::Remove(req) => {
                if read_only {
                    return Err(StatusCode::PermissionDenied);
                }
                if is_path_v3_write_owned(&req.filename, v3_registry, v3_broker).await {
                    return Err(StatusCode::PermissionDenied);
                }
                tokio::fs::remove_file(path_of(&req.filename)?)
                    .await
                    .map_err(status_of)?;
                Ok(ok(req.id).into())
            }
            Packet::MkDir(req) => {
                if read_only {
                    return Err(StatusCode::PermissionDenied);
                }
                mkdir_impl(&req.path, &req.attrs).await?;
                Ok(ok(req.id).into())
            }
            Packet::RmDir(req) => {
                if read_only {
                    return Err(StatusCode::PermissionDenied);
                }
                tokio::fs::remove_dir(path_of(&req.path)?)
                    .await
                    .map_err(status_of)?;
                Ok(ok(req.id).into())
            }
            Packet::RealPath(req) => {
                let resolved = match target(&req.path) {
                    Target::Drives => "/".to_string(),
                    Target::Path(p) => client_path(&resolve(&p).map_err(status_of)?),
                };
                Ok(name_of(req.id, resolved).into())
            }
            Packet::Rename(req) => {
                if read_only {
                    return Err(StatusCode::PermissionDenied);
                }
                if is_path_v3_write_owned(&req.oldpath, v3_registry, v3_broker).await
                    || is_path_v3_write_owned(&req.newpath, v3_registry, v3_broker).await
                {
                    return Err(StatusCode::PermissionDenied);
                }
                rename_noreplace_impl(&req.oldpath, &req.newpath).await?;
                Ok(ok(req.id).into())
            }
            Packet::ReadLink(req) => {
                let tgt = tokio::fs::read_link(path_of(&req.path)?)
                    .await
                    .map_err(status_of)?;
                Ok(name_of(req.id, client_path(&tgt)).into())
            }
            Packet::Symlink(req) => {
                if read_only {
                    return Err(StatusCode::PermissionDenied);
                }
                symlink_impl(&req.linkpath, &req.targetpath).await?;
                Ok(ok(req.id).into())
            }
            Packet::Extended(req) => match req.request.as_str() {
                EXPAND_PATH => {
                    let path = first_string(&req.data).ok_or(StatusCode::BadMessage)?;
                    let expanded = expand(&path)?;
                    let resolved = resolve(&expanded).map_err(status_of)?;
                    Ok(Packet::Name(name_of(req.id, client_path(&resolved))))
                }
                POSIX_RENAME => {
                    if read_only {
                        return Err(StatusCode::PermissionDenied);
                    }
                    let (oldpath, newpath) =
                        two_strings(&req.data).ok_or(StatusCode::BadMessage)?;
                    if is_path_v3_write_owned(&oldpath, v3_registry, v3_broker).await
                        || is_path_v3_write_owned(&newpath, v3_registry, v3_broker).await
                    {
                        return Err(StatusCode::PermissionDenied);
                    }
                    posix_rename_impl(&oldpath, &newpath).await?;
                    Ok(Packet::Status(ok(req.id)))
                }
                HASH_FILE_EXT => {
                    let (raw_path, offset, length) =
                        decode_hash_file_req(&req.data).ok_or(StatusCode::BadMessage)?;
                    let digest = hash_file_path(&raw_path, offset, length).await?;
                    Ok(Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                        id: req.id,
                        data: digest,
                    }))
                }
                CHUNK_TREE_EXT => {
                    let (raw_path, chunk_size, max_len) =
                        decode_chunk_tree_req(&req.data).ok_or(StatusCode::BadMessage)?;
                    let data = chunk_tree_file_path(&raw_path, chunk_size, max_len).await?;
                    Ok(Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                        id: req.id,
                        data,
                    }))
                }
                extensions::STATVFS => {
                    let raw_path = first_string(&req.data).ok_or(StatusCode::BadMessage)?;
                    let path = path_of(&raw_path)?;
                    let stat = statvfs_of(&path).await?;
                    let bytes = russh_sftp::ser::to_bytes(&stat)
                        .map_err(|_| StatusCode::Failure)?
                        .to_vec();
                    Ok(Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply {
                        id: req.id,
                        data: bytes,
                    }))
                }
                _ => Err(StatusCode::OpUnsupported),
            },
            _ => Err(StatusCode::BadMessage),
        }
    }
    .await;
    match res {
        Ok(pkt) => pkt,
        Err(code) => Packet::error(id, code),
    }
}

async fn stat_target(path: &str, follow_symlinks: bool) -> Result<FileAttributes, StatusCode> {
    match target(path) {
        #[cfg(windows)]
        Target::Drives => Ok(root_attrs()),
        #[cfg(not(windows))]
        Target::Drives => Err(StatusCode::NoSuchFile),
        Target::Path(p) => attrs_of_path(&p, follow_symlinks).await,
    }
}

async fn open_dir_stream(path: &str) -> Result<DirStream, StatusCode> {
    match target(path) {
        #[cfg(windows)]
        Target::Drives => {
            let mut files = drive_list();
            files.reverse();
            Ok(DirStream::Drives(files))
        }
        #[cfg(not(windows))]
        Target::Drives => Err(StatusCode::NoSuchFile),
        Target::Path(dir) => {
            let rd = tokio::fs::read_dir(&dir).await.map_err(status_of)?;
            let mut prefix = Vec::new();
            for dot in ["..", "."] {
                if let Ok(meta) = tokio::fs::metadata(dir.join(dot)).await {
                    prefix.push(File::new(dot, attrs_of(&meta)));
                }
            }
            Ok(DirStream::ReadDir { prefix, rd })
        }
    }
}

async fn read_dir_batch(stream: &mut DirStream) -> Result<Vec<File>, StatusCode> {
    let mut files = Vec::with_capacity(READDIR_BATCH);
    match stream {
        #[cfg(windows)]
        DirStream::Drives(rest) => {
            let take = rest.len().min(READDIR_BATCH);
            for _ in 0..take {
                if let Some(f) = rest.pop() {
                    files.push(f);
                }
            }
        }
        DirStream::ReadDir { prefix, rd } => {
            while files.len() < READDIR_BATCH {
                if let Some(dot) = prefix.pop() {
                    files.push(dot);
                    continue;
                }
                match rd.next_entry().await.map_err(status_of)? {
                    Some(entry) => {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        match tokio::fs::symlink_metadata(entry.path()).await {
                            Ok(meta) => files.push(File::new(name, attrs_of(&meta))),
                            Err(_) => files.push(File::new(name, FileAttributes::empty())),
                        }
                    }
                    None => break,
                }
            }
        }
    }
    if files.is_empty() {
        return Err(StatusCode::Eof);
    }
    Ok(files)
}

async fn mkdir_impl(path: &str, attrs: &FileAttributes) -> Result<(), StatusCode> {
    let path = path_of(path)?;
    #[cfg(windows)]
    if attrs.permissions.is_some_and(|m| (m & 0o077) == 0) {
        tokio::task::spawn_blocking(move || create_windows_private_dacl_dir(&path))
            .await
            .map_err(|_| StatusCode::Failure)?
            .map_err(status_of)?;
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(attrs.permissions.map_or(0o777, |m| m & 0o7777));
    }
    #[cfg(not(unix))]
    let _ = attrs;
    builder.create(&path).map_err(status_of)?;
    Ok(())
}

async fn rename_noreplace_impl(oldpath: &str, newpath: &str) -> Result<(), StatusCode> {
    let (from, to) = (path_of(oldpath)?, path_of(newpath)?);
    tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let c_from =
                CString::new(from.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
            let c_to =
                CString::new(to.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
            // RENAME_NOREPLACE = 1 on Linux
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    c_from.as_ptr(),
                    libc::AT_FDCWD,
                    c_to.as_ptr(),
                    1u32,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOSYS) || err.raw_os_error() == Some(libc::EINVAL)
            {
                return Err(StatusCode::OpUnsupported);
            }
            Err(status_of(err))
        }
        #[cfg(target_os = "macos")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            unsafe extern "C" {
                fn renamex_np(
                    from: *const libc::c_char,
                    to: *const libc::c_char,
                    flags: libc::c_uint,
                ) -> libc::c_int;
            }
            const RENAME_EXCL: libc::c_uint = 0x0000_0004;
            let c_from =
                CString::new(from.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
            let c_to =
                CString::new(to.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
            let rc = unsafe { renamex_np(c_from.as_ptr(), c_to.as_ptr(), RENAME_EXCL) };
            if rc == 0 {
                return Ok(());
            }
            Err(status_of(std::io::Error::last_os_error()))
        }
        #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
        {
            let _ = (&from, &to);
            Err(StatusCode::OpUnsupported)
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            unsafe extern "system" {
                fn MoveFileExW(
                    lpExistingFileName: *const u16,
                    lpNewFileName: *const u16,
                    dwFlags: u32,
                ) -> i32;
            }
            let src_w: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
            let dst_w: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
            let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
            if ok != 0 {
                Ok(())
            } else {
                Err(status_of(std::io::Error::last_os_error()))
            }
        }
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

async fn posix_rename_impl(oldpath: &str, newpath: &str) -> Result<(), StatusCode> {
    let (from, to) = (path_of(oldpath)?, path_of(newpath)?);
    #[cfg(windows)]
    if let (Ok(sm), Ok(dm)) = (
        tokio::fs::symlink_metadata(&from).await,
        tokio::fs::symlink_metadata(&to).await,
    ) && !sm.is_dir()
        && dm.is_dir()
    {
        return Err(StatusCode::Failure);
    }
    tokio::fs::rename(&from, &to).await.map_err(status_of)
}

async fn symlink_impl(linkpath: &str, targetpath: &str) -> Result<(), StatusCode> {
    #[cfg(unix)]
    {
        tokio::fs::symlink(path_of(linkpath)?, path_of(targetpath)?)
            .await
            .map_err(status_of)
    }
    #[cfg(not(unix))]
    {
        let _ = (linkpath, targetpath);
        Err(StatusCode::OpUnsupported)
    }
}

/// Compute a 4 MiB BLAKE3 chunk-tree for `[0, min(file_len, max_len))` using
/// `meshharbor_node_core::transfer_v2::ChunkTreeManifest` (O(chunk) RAM, zero 300s hash stalls).
async fn chunk_tree_file_path(
    raw_path: &str,
    chunk_size: u32,
    max_len: u64,
) -> Result<Vec<u8>, StatusCode> {
    let path = path_of(raw_path)?;
    let cs = chunk_size.clamp(
        64 * 1024,
        meshharbor_node_core::transfer_v2::TRANSFER_CHUNK_SIZE as u32,
    );
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, StatusCode> {
        use std::io::Read;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&path).map_err(status_of)?;
        let meta = file.metadata().map_err(status_of)?;
        if !meta.is_file() {
            return Err(StatusCode::Failure);
        }
        let limit = if max_len == 0 {
            meta.len()
        } else {
            meta.len().min(max_len)
        };
        let cs_usize = cs as usize;
        let mut buf = vec![0u8; cs_usize];
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut remaining = limit;
        while remaining > 0 {
            let want = remaining.min(cs_usize as u64) as usize;
            let mut filled = 0usize;
            while filled < want {
                match file.read(&mut buf[filled..want]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(status_of(e)),
                }
            }
            if filled == 0 {
                break;
            }
            let chunk_manifest = meshharbor_node_core::transfer_v2::ChunkTreeManifest::compute_for_bytes(
                &buf[..filled],
                cs,
                0,
                0,
                false,
            );
            if let Some(h) = chunk_manifest.chunk_hashes.first() {
                hashes.push(*h);
            }
            remaining -= filled as u64;
        }
        let count = u32::try_from(hashes.len()).map_err(|_| StatusCode::Failure)?;
        let mut out = Vec::with_capacity(8 + hashes.len() * 32);
        out.extend_from_slice(&cs.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for h in hashes {
            out.extend_from_slice(&h);
        }
        Ok(out)
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

async fn hash_file_path(raw_path: &str, offset: u64, length: u64) -> Result<Vec<u8>, StatusCode> {
    let path = path_of(raw_path)?;
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, StatusCode> {
        use std::io::{Read, Seek, SeekFrom};
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NONBLOCK);
        }
        let mut f = opts.open(&path).map_err(status_of)?;
        let meta = f.metadata().map_err(status_of)?;
        if !meta.is_file() {
            return Err(StatusCode::Failure);
        }
        let end = offset.checked_add(length).ok_or(StatusCode::BadMessage)?;
        if end > meta.len() {
            return Err(StatusCode::Eof);
        }
        if offset > 0 {
            f.seek(SeekFrom::Start(offset)).map_err(status_of)?;
        }
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = vec![0u8; 256 * 1024];
        let mut rem = length;
        while rem > 0 {
            let want = rem.min(buf.len() as u64) as usize;
            let n = loop {
                match f.read(&mut buf[..want]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(status_of(e)),
                }
            };
            if n == 0 {
                return Err(StatusCode::Eof);
            }
            ctx.update(&buf[..n]);
            rem -= n as u64;
        }
        Ok(ctx.finish().as_ref().to_vec())
    })
    .await
    .map_err(|_| StatusCode::Failure)?
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

fn status_of(e: std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        std::io::ErrorKind::UnexpectedEof => StatusCode::Eof,
        _ => StatusCode::Failure,
    }
}

/// The attributes of `meta`, with the file type right for a symlink (the
/// crate's conversion calls everything that is not a directory "regular").
fn attrs_of(meta: &std::fs::Metadata) -> FileAttributes {
    let mut attrs = FileAttributes::from(meta);
    if meta.file_type().is_symlink() {
        attrs.set_regular(false);
        attrs.set_symlink(true);
    }
    attrs
}

/// The directory attributes `/` answers on Windows, where it is the drive list.
#[cfg(windows)]
fn root_attrs() -> FileAttributes {
    let mut attrs = FileAttributes::empty();
    attrs.permissions = Some(0o555);
    attrs.set_dir(true);
    attrs
}

/// What a client's path names on this machine.
enum Target {
    Path(PathBuf),
    /// Windows' `/`: the drive list.
    #[cfg_attr(not(windows), allow(dead_code))]
    Drives,
}

#[cfg(not(windows))]
fn target(path: &str) -> Target {
    Target::Path(if path.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(path)
    })
}

#[cfg(windows)]
fn target(path: &str) -> Target {
    let p = path.replace('\\', "/");
    if p == "/" {
        return Target::Drives;
    }
    // `/C:/x` → `C:/x`; `/C:` → `C:/`.
    let p = match p.as_bytes() {
        [b'/', d, b':', ..] if d.is_ascii_alphabetic() => p[1..].to_string(),
        _ => p,
    };
    let p = if p.len() == 2 && p.ends_with(':') {
        format!("{p}/")
    } else {
        p
    };
    if p.is_empty() {
        return Target::Path(PathBuf::from("."));
    }
    Target::Path(PathBuf::from(p.replace('/', "\\")))
}

fn path_of(path: &str) -> Result<PathBuf, StatusCode> {
    match target(path) {
        Target::Path(p) => Ok(p),
        Target::Drives => Err(StatusCode::PermissionDenied),
    }
}

/// A path as a client should see it: `/`-separated, and on Windows
/// `/C:/dir` with no `\\?\` prefix.
fn client_path(p: &Path) -> String {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy().replace('\\', "/");
        let s = s.strip_prefix("//?/").unwrap_or(&s).to_string();
        if s.len() >= 2 && s.as_bytes()[1] == b':' {
            return format!("/{s}");
        }
        s
    }
    #[cfg(not(windows))]
    {
        p.to_string_lossy().into_owned()
    }
}

/// Canonicalize `p` against the working directory (the account's home),
/// matching OpenSSH `sftp-server` `REALPATH` semantics:
/// - If `p` exists, returns `std::fs::canonicalize(p)`.
/// - If `p` does not exist yet (e.g. a file about to be uploaded), allows ONLY
///   a single non-existent normal leaf whose parent directory ACTUALLY exists
///   and canonicalizes via `std::fs::canonicalize(parent)` — NEVER lexically
///   collapses `missing/..` into an unrelated existing directory!
fn resolve(p: &Path) -> std::io::Result<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    // On Windows, `CreateFileW` / `GetFullPathNameW` (used by `std::fs::canonicalize`)
    // lexically collapses `missing\..` before touching the filesystem. Verify that
    // every prefix immediately preceding a `..` component exists as a directory
    // so `REALPATH` matches POSIX / OpenSSH semantics on Windows too.
    #[cfg(windows)]
    {
        let mut prefix = PathBuf::new();
        for comp in abs.components() {
            match comp {
                Component::ParentDir => {
                    let meta = std::fs::metadata(&prefix)?;
                    if !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::NotADirectory,
                            "path component before '..' is not a directory",
                        ));
                    }
                    prefix.push(comp.as_os_str());
                }
                other => prefix.push(other.as_os_str()),
            }
        }
    }
    match std::fs::canonicalize(&abs) {
        Ok(c) => Ok(c),
        Err(orig_err) => {
            if orig_err.kind() == std::io::ErrorKind::NotFound
                && let Some(Component::Normal(leaf)) = abs.components().next_back()
                && let Some(parent) = abs.parent()
                && !parent.as_os_str().is_empty()
                && let Ok(canon_parent) = std::fs::canonicalize(parent)
            {
                let candidate = canon_parent.join(leaf);
                // Only synthesize a path when the leaf itself does NOT exist
                // (never mask a dangling/looping symlink or permission error).
                if matches!(
                    std::fs::symlink_metadata(&candidate),
                    Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Ok(candidate);
                }
            }
            Err(orig_err)
        }
    }
}

/// The account's home: where `~` points. The daemon starts this process there.
fn home() -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    let var = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let var = std::env::var_os("HOME");
    match var {
        Some(h) if !h.is_empty() => Ok(PathBuf::from(h)),
        _ => std::env::current_dir(),
    }
}

/// `~` and `~/x` against the home directory; `~user` is not this account's to
/// answer and is refused.
fn expand(path: &str) -> Result<PathBuf, StatusCode> {
    if path == "~" {
        return home().map_err(status_of);
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return Ok(home().map_err(status_of)?.join(rest));
    }
    if path.starts_with('~') {
        return Err(StatusCode::NoSuchFile);
    }
    path_of(path)
}

fn name_of(id: u32, path: String) -> Name {
    Name {
        id,
        files: vec![File::dummy(path)],
    }
}

/// The one string an extended request carries (`string path`).
fn first_string(data: &[u8]) -> Option<String> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let bytes = data.get(4..4 + len)?;
    String::from_utf8(bytes.to_vec()).ok()
}

/// Two length-prefixed strings an extended request carries (`string a, string b`).
fn two_strings(data: &[u8]) -> Option<(String, String)> {
    let len1 = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let end1 = 4usize.checked_add(len1)?;
    let s1 = String::from_utf8(data.get(4..end1)?.to_vec()).ok()?;
    let rem = data.get(end1..)?;
    let len2 = u32::from_be_bytes(rem.get(..4)?.try_into().ok()?) as usize;
    let end2 = 4usize.checked_add(len2)?;
    let s2 = String::from_utf8(rem.get(4..end2)?.to_vec()).ok()?;
    Some((s1, s2))
}

/// Decode `chunk-tree@meshharbor.net` request: `string path || u32 chunk_size || u64 max_len`.
fn decode_chunk_tree_req(data: &[u8]) -> Option<(String, u32, u64)> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(len)?;
    let path = String::from_utf8(data.get(4..end)?.to_vec()).ok()?;
    let rem = data.get(end..)?;
    if rem.len() != 12 {
        return None;
    }
    let chunk_size = u32::from_be_bytes(rem[0..4].try_into().ok()?);
    let max_len = u64::from_be_bytes(rem[4..12].try_into().ok()?);
    Some((path, chunk_size, max_len))
}

/// Decode `hash-file@meshharbor.net` request: `string path || u64 offset || u64 length`.
fn decode_hash_file_req(data: &[u8]) -> Option<(String, u64, u64)> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(len)?;
    let path = String::from_utf8(data.get(4..end)?.to_vec()).ok()?;
    let rem = data.get(end..)?;
    if rem.len() != 16 {
        return None;
    }
    let offset = u64::from_be_bytes(rem[..8].try_into().ok()?);
    let length = u64::from_be_bytes(rem[8..16].try_into().ok()?);
    Some((path, offset, length))
}

/// Decode `write-deflate@meshharbor.net` request:
/// `string handle || u64 offset || u32 raw_len || u32 comp_len || compressed_bytes`.
fn decode_write_deflate_req(data: &[u8]) -> Option<(String, u64, u32, &[u8])> {
    let h_len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let h_end = 4usize.checked_add(h_len)?;
    let handle = std::str::from_utf8(data.get(4..h_end)?).ok()?.to_string();
    let rem = data.get(h_end..)?;
    if rem.len() < 16 {
        return None;
    }
    let offset = u64::from_be_bytes(rem[..8].try_into().ok()?);
    let raw_len = u32::from_be_bytes(rem[8..12].try_into().ok()?);
    let c_len = u32::from_be_bytes(rem[12..16].try_into().ok()?) as usize;
    let compressed = rem.get(16..)?;
    if compressed.len() != c_len {
        return None;
    }
    Some((handle, offset, raw_len, compressed))
}

/// Decode `read-deflate@meshharbor.net` request:
/// `string handle || u64 offset || u32 len`.
fn decode_read_deflate_req(data: &[u8]) -> Option<(String, u64, u32)> {
    let h_len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let h_end = 4usize.checked_add(h_len)?;
    let handle = std::str::from_utf8(data.get(4..h_end)?).ok()?.to_string();
    let rem = data.get(h_end..)?;
    if rem.len() != 12 {
        return None;
    }
    let offset = u64::from_be_bytes(rem[..8].try_into().ok()?);
    let len = u32::from_be_bytes(rem[8..12].try_into().ok()?);
    Some((handle, offset, len))
}

/// Inflate raw-deflate bytes with a strict ceiling of `expected_len` bytes to
/// prevent zip-bomb OOM (`expected_len` must already be bounded by `MAX_DEFLATE_RAW_LEN`).
fn inflate_deflate_bounded(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>, StatusCode> {
    use std::io::Read as _;
    if expected_len > MAX_DEFLATE_RAW_LEN as usize {
        return Err(StatusCode::BadMessage);
    }
    let dec = flate2::read::DeflateDecoder::new(compressed);
    let mut out = Vec::with_capacity(expected_len);
    dec.take((expected_len as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| StatusCode::BadMessage)?;
    if out.len() != expected_len {
        return Err(StatusCode::BadMessage);
    }
    Ok(out)
}

/// Encode `read-deflate@meshharbor.net` reply payload:
/// `u32 raw_len || u8 compressed_flag (0|1) || body`.
fn encode_read_deflate_reply(raw: &[u8]) -> Result<Vec<u8>, StatusCode> {
    use std::io::Write as _;
    let raw_len = u32::try_from(raw.len()).map_err(|_| StatusCode::Failure)?;
    let comp = if raw.len() >= 128 {
        let mut enc = flate2::write::DeflateEncoder::new(
            Vec::with_capacity(raw.len()),
            flate2::Compression::fast(),
        );
        enc.write_all(raw).map_err(|_| StatusCode::Failure)?;
        let c = enc.finish().map_err(|_| StatusCode::Failure)?;
        (c.len() < raw.len()).then_some(c)
    } else {
        None
    };
    let mut reply = Vec::with_capacity(5 + comp.as_ref().map_or(raw.len(), Vec::len));
    reply.extend_from_slice(&raw_len.to_be_bytes());
    match comp {
        Some(c) => {
            reply.push(1);
            reply.extend_from_slice(&c);
        }
        None => {
            reply.push(0);
            reply.extend_from_slice(raw);
        }
    }
    Ok(reply)
}

/// Decode `bulk-channel@meshharbor.net` request:
/// `u8 op (0=Download, 1=Upload) || u32 handle_len || handle_bytes || u64 offset || u64 len`.
fn decode_bulk_channel_req(data: &[u8]) -> Option<(u8, String, u64, u64)> {
    let op = *data.first()?;
    let h_len = u32::from_be_bytes(data.get(1..5)?.try_into().ok()?) as usize;
    let h_end = 5usize.checked_add(h_len)?;
    let handle = std::str::from_utf8(data.get(5..h_end)?).ok()?.to_string();
    let rem = data.get(h_end..)?;
    if rem.len() != 16 {
        return None;
    }
    let offset = u64::from_be_bytes(rem[..8].try_into().ok()?);
    let len = u64::from_be_bytes(rem[8..16].try_into().ok()?);
    Some((op, handle, offset, len))
}

async fn read_file_chunk_at(
    entry: &OpenFile,
    offset: u64,
    want: usize,
    mut buf: Vec<u8>,
) -> (Vec<u8>, std::io::Result<usize>) {
    if buf.len() < want {
        buf.resize(want, 0);
    }
    #[cfg(unix)]
    {
        let std_file = entry.std_file.clone();
        match tokio::task::spawn_blocking(move || {
            use std::os::unix::fs::FileExt as _;
            let mut filled = 0usize;
            while filled < want {
                let Some(pos) = offset.checked_add(filled as u64) else {
                    return (
                        buf,
                        Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "offset overflow",
                        )),
                    );
                };
                match std_file.read_at(&mut buf[filled..want], pos) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return (buf, Err(e)),
                }
            }
            (buf, Ok(filled))
        })
        .await
        {
            Ok(pair) => pair,
            Err(e) => (Vec::new(), Err(std::io::Error::other(e))),
        }
    }
    #[cfg(windows)]
    {
        let std_file = entry.std_file.clone();
        match tokio::task::spawn_blocking(move || {
            use std::os::windows::fs::FileExt as _;
            let mut filled = 0usize;
            while filled < want {
                let Some(pos) = offset.checked_add(filled as u64) else {
                    return (
                        buf,
                        Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "offset overflow",
                        )),
                    );
                };
                match std_file.seek_read(&mut buf[filled..want], pos) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return (buf, Err(e)),
                }
            }
            (buf, Ok(filled))
        })
        .await
        {
            Ok(pair) => pair,
            Err(e) => (Vec::new(), Err(std::io::Error::other(e))),
        }
    }
}

async fn write_file_chunk_at(
    entry: &OpenFile,
    offset: u64,
    len: usize,
    buf: Vec<u8>,
) -> (Vec<u8>, std::io::Result<()>) {
    #[cfg(unix)]
    {
        let std_file = entry.std_file.clone();
        match tokio::task::spawn_blocking(move || {
            use std::os::unix::fs::FileExt as _;
            if offset.checked_add(len as u64).is_none() {
                return (
                    buf,
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "offset overflow",
                    )),
                );
            }
            let res = std_file.write_all_at(&buf[..len], offset);
            (buf, res)
        })
        .await
        {
            Ok(pair) => pair,
            Err(e) => (Vec::new(), Err(std::io::Error::other(e))),
        }
    }
    #[cfg(windows)]
    {
        let std_file = entry.std_file.clone();
        match tokio::task::spawn_blocking(move || {
            use std::os::windows::fs::FileExt as _;
            let mut written = 0usize;
            while written < len {
                let Some(pos) = offset.checked_add(written as u64) else {
                    return (
                        buf,
                        Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "offset overflow",
                        )),
                    );
                };
                match std_file.seek_write(&buf[written..len], pos) {
                    Ok(0) => {
                        return (
                            buf,
                            Err(std::io::Error::new(
                                std::io::ErrorKind::WriteZero,
                                "failed to write whole buffer",
                            )),
                        );
                    }
                    Ok(n) => written += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return (buf, Err(e)),
                }
            }
            (buf, Ok(()))
        })
        .await
        {
            Ok(pair) => pair,
            Err(e) => (Vec::new(), Err(std::io::Error::other(e))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_bulk_channel_task(
    id: u32,
    op: u8,
    include_bind_ip_in_reply: bool,
    file_entry: Arc<OpenFile>,
    offset: u64,
    len: u64,
    bind_device: Option<String>,
    bind_ip: IpAddr,
    expected_peer_ip: IpAddr,
    op_guard: OpGuard,
    accept_guard: PendingBulkAcceptGuard,
    permit: tokio::sync::OwnedSemaphorePermit,
    _bulk_permit: tokio::sync::OwnedSemaphorePermit,
    cancel: tokio_util::sync::CancellationToken,
    v3_registry: Arc<crate::sftp_bulk_v3::BulkV3OwnerRegistry>,
    v3_broker: Option<crate::bulk_v3_broker::DestBrokerClient>,
    tx: tokio::sync::mpsc::Sender<Bytes>,
) {
    tokio::select! {
        biased;
        _ = accept_guard.token().cancelled() => {
            drop(permit);
            if !cancel.is_cancelled() {
                let _ = send_packet(&tx, Packet::error(id, StatusCode::Failure)).await;
            }
            return;
        }
        _ = op_guard.wait_turn() => {}
    }

    if accept_guard.token().is_cancelled() {
        drop(permit);
        if !cancel.is_cancelled() {
            let _ = send_packet(&tx, Packet::error(id, StatusCode::Failure)).await;
        }
        return;
    }

    if op == BULK_OP_UPLOAD
        && is_file_entry_v3_write_owned(&file_entry, &v3_registry, v3_broker.as_ref()).await
    {
        drop(permit);
        let _ = send_packet(&tx, Packet::error(id, StatusCode::PermissionDenied)).await;
        return;
    }

    let transfer_len = if op == BULK_OP_DOWNLOAD {
        let std_file = file_entry.std_file.clone();
        let size_res = tokio::task::spawn_blocking(move || -> Result<u64, StatusCode> {
            let meta = std_file.metadata().map_err(status_of)?;
            if !meta.is_file() {
                return Err(StatusCode::Failure);
            }
            Ok(meta.len())
        })
        .await
        .map_err(|_| StatusCode::Failure)
        .and_then(|r| r);
        let file_size = match size_res {
            Ok(sz) => sz,
            Err(code) => {
                drop(permit);
                let _ = send_packet(&tx, Packet::error(id, code)).await;
                return;
            }
        };
        let avail = file_size.saturating_sub(offset);
        if avail == 0 {
            drop(permit);
            let _ = send_packet(&tx, Packet::error(id, StatusCode::Eof)).await;
            return;
        }
        len.min(avail)
    } else {
        len
    };

    let bind_res: std::io::Result<tokio::net::TcpListener> = if include_bind_ip_in_reply {
        #[cfg(target_os = "linux")]
        {
            match (bind_device.as_deref(), canonical_ip(bind_ip)) {
                (Some(ifname), IpAddr::V4(v4)) => (|| -> std::io::Result<tokio::net::TcpListener> {
                    let sock = tokio::net::TcpSocket::new_v4()?;
                    // Bind the v2 listener directly to `mh-kwg0` (`SO_BINDTODEVICE`)
                    // so accepted download/upload sockets inherit `sk_bound_dev_if`
                    // and can never reroute payload off `mh-kwg0` if a peer `/32`
                    // disappears mid-transfer.
                    sock.bind_device(Some(ifname.as_bytes()))?;
                    sock.bind(SocketAddr::new(IpAddr::V4(v4), 0))?;
                    sock.listen(4)
                })(),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "bulk-channel-v2 requires IPv4 bind address and KWG interface name on Linux",
                )),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = bind_device;
            tokio::net::TcpListener::bind(SocketAddr::new(bind_ip, 0)).await
        }
    } else {
        tokio::net::TcpListener::bind(SocketAddr::new(bind_ip, 0)).await
    };
    let listener = match bind_res {
        Ok(l) => l,
        Err(e) => {
            drop(permit);
            let _ = send_packet(&tx, Packet::error(id, status_of(e))).await;
            return;
        }
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            drop(permit);
            let _ = send_packet(&tx, Packet::error(id, status_of(e))).await;
            return;
        }
    };

    let mut token = [0u8; BULK_TOKEN_LEN];
    rand::rng().fill_bytes(&mut token);

    let mut reply = Vec::with_capacity(2 + BULK_TOKEN_LEN + 8 + if include_bind_ip_in_reply { 17 } else { 0 });
    reply.extend_from_slice(&port.to_be_bytes());
    reply.extend_from_slice(&token);
    reply.extend_from_slice(&transfer_len.to_be_bytes());
    if include_bind_ip_in_reply {
        match canonical_ip(bind_ip) {
            IpAddr::V4(v4) => {
                reply.push(4);
                reply.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                reply.push(6);
                reply.extend_from_slice(&v6.octets());
            }
        }
    }

    let reply_sent = send_packet(
        &tx,
        Packet::ExtendedReply(russh_sftp::protocol::ExtendedReply { id, data: reply }),
    )
    .await
    .is_ok();
    // Release SFTP pipelining slot as soon as the ExtendedReply is queued;
    // `_bulk_permit` and `op_guard` stay held for the bulk TCP lifetime.
    drop(permit);
    if !reply_sent {
        return;
    }

    let expected_peer = canonical_ip(expected_peer_ip);
    let accept_deadline = tokio::time::Instant::now() + BULK_ACCEPT_TIMEOUT;
    let mut rejected = 0usize;
    let mut stream = loop {
        let accepted = tokio::select! {
            biased;
            _ = accept_guard.token().cancelled() => return,
            res = tokio::time::timeout_at(accept_deadline, listener.accept()) => res,
        };
        match accepted {
            Ok(Ok((conn, peer_addr))) => {
                if canonical_ip(peer_addr.ip()) != expected_peer {
                    drop(conn);
                    rejected += 1;
                    if rejected >= BULK_MAX_REJECTED_PEERS {
                        return;
                    }
                    continue;
                }
                drop(listener);
                break conn;
            }
            _ => return,
        }
    };
    let mut accept_guard = Some(accept_guard);
    let accept_token = accept_guard
        .as_ref()
        .expect("accept guard present")
        .token()
        .clone();
    // Keep `accept_guard` armed through token verification (and for v2 uploads,
    // until the FIRST payload byte arrives) so an accepted-but-stalled zero-byte
    // v2 upload is immediately cancelled when an inline v1 fallback arrives on
    // the same range, instead of blocking v1 for 60 s.
    let mut got_token = [0u8; BULK_TOKEN_LEN];
    let token_ok = tokio::select! {
        biased;
        _ = accept_token.cancelled() => false,
        res = tokio::time::timeout(BULK_TOKEN_TIMEOUT, stream.read_exact(&mut got_token)) => {
            res.is_ok_and(|r| r.is_ok())
        }
    };
    if !token_ok || !bool::from(got_token.ct_eq(&token)) {
        return;
    }
    if op == BULK_OP_DOWNLOAD || !include_bind_ip_in_reply {
        if let Some(g) = accept_guard.take() {
            g.disarm();
        }
    }

    tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);

    let chunk_size = if is_constrained_host() {
        CONSTRAINED_BULK_CHUNK_SIZE
    } else {
        BULK_CHUNK_SIZE
    };
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);

    if op == BULK_OP_DOWNLOAD {
        // Bounded 2-slot double-buffered prefetch reader overlapping disk `pread`
        // with SHA-256 + TCP `write_all` (3 recycled buffers = <= 1.5 MiB).
        let (read_tx, mut read_rx) =
            tokio::sync::mpsc::channel::<std::io::Result<(Vec<u8>, usize)>>(2);
        let (free_tx, mut free_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(3);
        for _ in 0..3 {
            let _ = free_tx.try_send(vec![0u8; chunk_size]);
        }
        let reader_entry = file_entry.clone();
        let reader_cancel = cancel.clone();
        let reader_handle = tokio::spawn(async move {
            let mut read_pos: u64 = 0;
            while read_pos < transfer_len {
                if reader_cancel.is_cancelled() {
                    break;
                }
                let Some(buf) = free_rx.recv().await else {
                    break;
                };
                let want = (transfer_len - read_pos).min(chunk_size as u64) as usize;
                let (returned_buf, read_res) =
                    read_file_chunk_at(&reader_entry, offset + read_pos, want, buf).await;
                match read_res {
                    Ok(0) => {
                        let _ = read_tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "file shrank before transfer_len",
                            )))
                            .await;
                        break;
                    }
                    Ok(n) => {
                        read_pos += n as u64;
                        if read_tx.send(Ok((returned_buf, n))).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = read_tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });

        let mut sent: u64 = 0;
        while sent < transfer_len {
            let next_chunk = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    drop(read_rx);
                    drop(free_tx);
                    let _ = reader_handle.await;
                    return;
                }
                item = read_rx.recv() => item,
            };
            let Some(Ok((buf, n))) = next_chunk else {
                // Close stream without appending a trailer onto truncated body.
                drop(read_rx);
                drop(free_tx);
                let _ = reader_handle.await;
                return;
            };
            hasher.update(&buf[..n]);
            let wrote = tokio::select! {
                biased;
                _ = cancel.cancelled() => false,
                res = tokio::time::timeout(BULK_IO_IDLE_TIMEOUT, stream.write_all(&buf[..n])) => {
                    res.is_ok_and(|r| r.is_ok())
                }
            };
            if !wrote {
                drop(read_rx);
                drop(free_tx);
                let _ = reader_handle.await;
                return;
            }
            sent += n as u64;
            let _ = free_tx.try_send(buf);
        }
        drop(read_rx);
        drop(free_tx);
        let _ = reader_handle.await;

        let digest = hasher.finish();
        let mut trailer = [0u8; 41];
        trailer[0] = BULK_STATUS_OK;
        trailer[1..9].copy_from_slice(&sent.to_be_bytes());
        trailer[9..41].copy_from_slice(digest.as_ref());
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {},
            _ = tokio::time::timeout(BULK_IO_IDLE_TIMEOUT, async {
                if stream.write_all(&trailer).await.is_ok() {
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
            }) => {}
        };
    } else {
        // Bounded 2-slot double-buffered coalescing upload receiver: accumulate
        // short TCP reads into full `chunk_size` (512 KiB) buffers before handing
        // off to the background sequential `pwrite` task so network reads + SHA-256
        // overlap cleanly with disk writes.
        let (write_tx, mut write_rx) = tokio::sync::mpsc::channel::<(u64, usize, Vec<u8>)>(2);
        let (free_tx, mut free_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(3);
        for _ in 0..3 {
            let _ = free_tx.try_send(vec![0u8; chunk_size]);
        }
        let writer_entry = file_entry.clone();
        let writer_handle: tokio::task::JoinHandle<Result<u64, u64>> = tokio::spawn(async move {
            let mut disk_written: u64 = 0;
            while let Some((write_off, len, buf)) = write_rx.recv().await {
                let (returned_buf, write_res) =
                    write_file_chunk_at(&writer_entry, write_off, len, buf).await;
                if write_res.is_err() {
                    return Err(disk_written);
                }
                disk_written += len as u64;
                let _ = free_tx.try_send(returned_buf);
            }
            Ok(disk_written)
        });

        let mut received: u64 = 0;
        let mut status = BULK_STATUS_OK;
        let mut cur_buf = free_rx.recv().await.expect("pre-seeded upload buffer");
        let mut filled = 0usize;
        let mut chunk_write_offset = offset;

        while received < transfer_len {
            let want = (transfer_len - received).min((chunk_size - filled) as u64) as usize;
            let read_res = if include_bind_ip_in_reply && received == 0 {
                // Before the first v2 upload payload byte arrives: enforce the
                // short 5 s first-byte timeout AND honor `accept_guard` so an
                // inline v1 fallback immediately releases the range lock.
                tokio::select! {
                    biased;
                    _ = accept_token.cancelled() => {
                        drop(write_tx);
                        let _ = writer_handle.await;
                        return;
                    }
                    res = tokio::time::timeout(
                        BULK_V2_UPLOAD_FIRST_BYTE_TIMEOUT,
                        stream.read(&mut cur_buf[filled..filled + want]),
                    ) => res,
                }
            } else {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        drop(write_tx);
                        let _ = writer_handle.await;
                        return;
                    }
                    res = tokio::time::timeout(
                        BULK_IO_IDLE_TIMEOUT,
                        stream.read(&mut cur_buf[filled..filled + want]),
                    ) => res,
                }
            };
            match read_res {
                Ok(Ok(0)) => {
                    if include_bind_ip_in_reply && received == 0 {
                        // Client closed v2 upload cleanly before sending any payload;
                        // release range lock immediately without sending a short ACK.
                        drop(write_tx);
                        let _ = writer_handle.await;
                        return;
                    }
                    status = BULK_STATUS_SHORT;
                    break;
                }
                Ok(Ok(n)) => {
                    if let Some(g) = accept_guard.take() {
                        g.disarm();
                    }
                    hasher.update(&cur_buf[filled..filled + n]);
                    filled += n;
                    received += n as u64;

                    if filled == chunk_size || received == transfer_len {
                        let send_off = chunk_write_offset;
                        let send_len = filled;
                        chunk_write_offset += send_len as u64;
                        filled = 0;
                        if write_tx.send((send_off, send_len, cur_buf)).await.is_err() {
                            status = BULK_STATUS_IO_ERR;
                            cur_buf = Vec::new();
                            break;
                        }
                        if received < transfer_len {
                            match free_rx.recv().await {
                                Some(b) => cur_buf = b,
                                None => {
                                    status = BULK_STATUS_IO_ERR;
                                    cur_buf = Vec::new();
                                    break;
                                }
                            }
                        } else {
                            cur_buf = Vec::new();
                        }
                    }
                }
                Ok(Err(_)) | Err(_) => {
                    if include_bind_ip_in_reply && received == 0 {
                        // Timed out or errored before first payload byte arrived;
                        // drop stream & release range lock immediately.
                        drop(write_tx);
                        let _ = writer_handle.await;
                        return;
                    }
                    status = BULK_STATUS_SHORT;
                    break;
                }
            }
        }
        if filled > 0
            && status != BULK_STATUS_IO_ERR
            && write_tx
                .send((chunk_write_offset, filled, cur_buf))
                .await
                .is_err()
        {
            status = BULK_STATUS_IO_ERR;
        }
        drop(write_tx);
        let written = match writer_handle.await {
            Ok(Ok(disk_written)) => disk_written,
            Ok(Err(disk_written)) => {
                status = BULK_STATUS_IO_ERR;
                disk_written
            }
            Err(_) => {
                status = BULK_STATUS_IO_ERR;
                0
            }
        };

        let digest = hasher.finish();
        let mut ack = [0u8; 41];
        ack[0] = status;
        ack[1..9].copy_from_slice(&written.to_be_bytes());
        ack[9..41].copy_from_slice(digest.as_ref());
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {},
            _ = tokio::time::timeout(Duration::from_secs(10), async {
                if stream.write_all(&ack).await.is_ok() {
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
            }) => {}
        };
    }
}

#[cfg(windows)]
fn drive_list() -> Vec<File> {
    (b'A'..=b'Z')
        .map(|d| format!("{}:", d as char))
        .filter(|d| Path::new(&format!("{d}\\")).exists())
        .map(|d| File::new(d, root_attrs()))
        .collect()
}

async fn set_attrs(path: &Path, attrs: &FileAttributes) -> Result<(), StatusCode> {
    if let Some(size) = attrs.size {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(status_of)?;
        f.set_len(size).map_err(status_of)?;
    }
    if let Some(mode) = attrs.permissions {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))
                .map_err(status_of)?;
        }
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(path).map_err(status_of)?.permissions();
            perms.set_readonly(mode & 0o200 == 0);
            std::fs::set_permissions(path, perms).map_err(status_of)?;
        }
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        let meta = std::fs::metadata(path).map_err(status_of)?;
        // A directory's times on Windows need a handle this cannot open; the
        // file's own (what `scp -p` sets) is what matters.
        if !(cfg!(windows) && meta.is_dir()) {
            let at = |s: u32| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s.into());
            let mut times = std::fs::FileTimes::new();
            if let Some(a) = attrs.atime {
                times = times.set_accessed(at(a));
            }
            if let Some(m) = attrs.mtime {
                times = times.set_modified(at(m));
            }
            let f = std::fs::OpenOptions::new()
                .write(cfg!(windows))
                .read(!cfg!(windows))
                .open(path)
                .map_err(status_of)?;
            f.set_times(times).map_err(status_of)?;
        }
    }
    // uid/gid: this process is the session's own account and cannot give a
    // file away; OpenSSH's server refuses the same request for the same reason.
    Ok(())
}

/// Read `FileAttributes` for `path`, reflecting real NTFS protected owner-only
/// DACLs as `0700`/`0600`-masked mode bits on Windows instead of `russh_sftp`'s
/// synthetic `0777`/`0555`.
async fn attrs_of_path(path: &Path, follow_symlinks: bool) -> Result<FileAttributes, StatusCode> {
    #[cfg(windows)]
    {
        let p = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<FileAttributes, StatusCode> {
            let meta = if follow_symlinks {
                std::fs::metadata(&p)
            } else {
                std::fs::symlink_metadata(&p)
            }
            .map_err(status_of)?;
            let mut attrs = attrs_of(&meta);
            if !meta.file_type().is_symlink()
                && windows_path_has_owner_only_protected_dacl(&p, follow_symlinks)
                && let Some(ref mut perms) = attrs.permissions
            {
                *perms &= !0o077;
            }
            Ok(attrs)
        })
        .await
        .map_err(|_| StatusCode::Failure)?
    }
    #[cfg(not(windows))]
    {
        let meta = if follow_symlinks {
            tokio::fs::metadata(path).await
        } else {
            tokio::fs::symlink_metadata(path).await
        }
        .map_err(status_of)?;
        Ok(attrs_of(&meta))
    }
}

/// Commit an already-open, verified staging file handle atomically onto `dst`
/// without closing the handle first:
/// - Unix: pins the private `0700` stage directory owned by `geteuid()`, verifies
///   `(dev, ino)` matches the still-open handle before AND after `renameat`, so
///   even in a non-sticky shared parent no other user can substitute the committed
///   file.
/// - Windows: verifies current-user ownership, single link, and non-reparse type
///   on the open handle, then renames directly through the open handle via
///   `SetFileInformationByHandle(FileRenameInfo)`.
fn commit_open_handle_atomic(
    file: std::fs::File,
    src_path: &Path,
    dst: &Path,
) -> Result<(), StatusCode> {
    commit_open_handle_atomic_v3(file, src_path, dst, &|| Ok(())).map_err(|e| match e {
        crate::sftp_bulk_v3::CommitError::RevokedBeforeRename => StatusCode::PermissionDenied,
        crate::sftp_bulk_v3::CommitError::RenameFailed(c)
        | crate::sftp_bulk_v3::CommitError::ParentSyncFailed(c) => c,
    })
}

/// Handle-bound atomic commit distinguishing pre-rename revocation fence refusal,
/// rename errors, and post-rename destination parent-directory `fsync` failures so V3
/// never reports `COMMITTED` after a failed parent-directory sync and enforces a synchronous
/// revocation/deadline fence on the exact line before rename (P0-1 / P0-3).
fn commit_open_handle_atomic_v3(
    file: std::fs::File,
    src_path: &Path,
    dst: &Path,
    pre_rename_fence: &crate::sftp_bulk_v3::PreRenameSyncFence,
) -> Result<(), crate::sftp_bulk_v3::CommitError> {
    use crate::sftp_bulk_v3::CommitError;
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|e| CommitError::RenameFailed(status_of(e)))?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(CommitError::RenameFailed(StatusCode::Failure));
        }
        let expected_id = (meta.dev(), meta.ino());
        let stage_dir = src_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(CommitError::RenameFailed(StatusCode::Failure))?;
        let src_leaf = src_path
            .file_name()
            .ok_or(CommitError::RenameFailed(StatusCode::Failure))?;
        let dst_parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dst_leaf = dst
            .file_name()
            .ok_or(CommitError::RenameFailed(StatusCode::Failure))?;
        let c_stage = CString::new(stage_dir.as_os_str().as_bytes())
            .map_err(|_| CommitError::RenameFailed(StatusCode::BadMessage))?;
        let c_src = CString::new(src_leaf.as_bytes())
            .map_err(|_| CommitError::RenameFailed(StatusCode::BadMessage))?;
        let c_dst_parent = CString::new(dst_parent.as_os_str().as_bytes())
            .map_err(|_| CommitError::RenameFailed(StatusCode::BadMessage))?;
        let c_dst = CString::new(dst_leaf.as_bytes())
            .map_err(|_| CommitError::RenameFailed(StatusCode::BadMessage))?;

        struct FdGuard(libc::c_int);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0);
                }
            }
        }

        let stage_fd = unsafe {
            libc::open(
                c_stage.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if stage_fd < 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        let _stage_guard = FdGuard(stage_fd);
        let mut stage_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(stage_fd, &mut stage_st) } != 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        let my_uid = unsafe { libc::geteuid() };
        if stage_st.st_uid != my_uid || (stage_st.st_mode & 0o077) != 0 {
            return Err(CommitError::RenameFailed(StatusCode::PermissionDenied));
        }

        // Pin the destination directory strictly as `stage_fd`'s own parent (`..`)
        // AND confirm `dst_parent` resolves to that exact same `(dev, ino)`
        // without following a symlink on the parent leaf, so a retargeted
        // ancestor symlink can NEVER redirect commit into a different directory!
        let c_dotdot = CString::new("..").unwrap();
        let stage_parent_fd = unsafe {
            libc::openat(
                stage_fd,
                c_dotdot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if stage_parent_fd < 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        let _stage_parent_guard = FdGuard(stage_parent_fd);
        let mut stage_parent_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(stage_parent_fd, &mut stage_parent_st) } != 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }

        let dst_check_fd = unsafe {
            libc::open(
                c_dst_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dst_check_fd < 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        let _dst_check_guard = FdGuard(dst_check_fd);
        let mut dst_check_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dst_check_fd, &mut dst_check_st) } != 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        if (dst_check_st.st_dev, dst_check_st.st_ino)
            != (stage_parent_st.st_dev, stage_parent_st.st_ino)
        {
            return Err(CommitError::RenameFailed(StatusCode::PermissionDenied));
        }
        let dst_fd = stage_parent_fd;

        // Refuse replacing an existing directory with a regular file.
        let mut dst_existing: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dst_fd,
                c_dst.as_ptr(),
                &mut dst_existing,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (dst_existing.st_mode & libc::S_IFMT) == libc::S_IFDIR
        {
            return Err(CommitError::RenameFailed(StatusCode::Failure));
        }

        // Verify the entry inside our pinned 0700 stage_fd is the EXACT open inode.
        let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                stage_fd,
                c_src.as_ptr(),
                &mut st_before,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st_before.st_dev as u64, st_before.st_ino as u64) != expected_id {
            return Err(CommitError::RenameFailed(StatusCode::Failure));
        }

        // P0-3: Synchronous revocation + containment + monotonic lease-deadline fence
        // inside the blocking thread IMMEDIATELY before `renameat`!
        pre_rename_fence().map_err(|_| CommitError::RevokedBeforeRename)?;

        if unsafe { libc::renameat(stage_fd, c_src.as_ptr(), dst_fd, c_dst.as_ptr()) } != 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }

        let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dst_fd,
                c_dst.as_ptr(),
                &mut st_after,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st_after.st_dev as u64, st_after.st_ino as u64) != expected_id {
            return Err(CommitError::RenameFailed(StatusCode::Failure));
        }
        // Parent directory fsync so the atomic rename entry is durable alongside
        // the file's own `sync_all()`. Tolerate only non-fsyncable filesystems
        // (EINVAL / EROFS / EOPNOTSUPP / ENOSYS); propagate real I/O errors as
        // `ParentSyncFailed` so V3 NEVER misclassifies this as `COMMITTED`!
        if unsafe { libc::fsync(dst_fd) } != 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw != libc::EINVAL
                && raw != libc::EROFS
                && raw != libc::EOPNOTSUPP
                && raw != libc::ENOSYS
            {
                return Err(CommitError::ParentSyncFailed(status_of(err)));
            }
        }
        drop(file);
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::AsRawHandle;
        let _ = src_path;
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
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_RENAME_INFO_CLASS: i32 = 3;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                lpFileInformation: *mut ByHandleFileInformation,
            ) -> i32;
            fn SetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                FileInformationClass: i32,
                lpFileInformation: *const core::ffi::c_void,
                dwBufferSize: u32,
            ) -> i32;
        }
        let mut info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        if (info.file_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0
            || info.number_of_links != 1
        {
            return Err(CommitError::RenameFailed(StatusCode::Failure));
        }
        if !windows_handle_owned_by_current_user(&file) {
            return Err(CommitError::RenameFailed(StatusCode::PermissionDenied));
        }
        if std::fs::symlink_metadata(dst).is_ok_and(|m| m.is_dir()) {
            return Err(CommitError::RenameFailed(StatusCode::Failure));
        }
        let dst_name = dst
            .file_name()
            .ok_or(CommitError::RenameFailed(StatusCode::BadMessage))?;
        let dst_parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_dst_parent = std::fs::canonicalize(dst_parent)
            .map_err(|e| CommitError::RenameFailed(status_of(e)))?;
        // Verify the open handle's grandparent directory (parent of its private
        // stage directory) matches `canon_dst_parent` case-sensitively so a
        // retargeted ancestor cannot redirect commit into a different directory.
        let mut hbuf = vec![0u16; 32768];
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFinalPathNameByHandleW(
                hFile: *mut core::ffi::c_void,
                lpszFilePath: *mut u16,
                cchFilePath: u32,
                dwFlags: u32,
            ) -> u32;
        }
        let hlen = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                hbuf.as_mut_ptr(),
                hbuf.len() as u32,
                0,
            )
        };
        if hlen == 0 || (hlen as usize) >= hbuf.len() {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        use std::os::windows::ffi::OsStringExt;
        let handle_final = PathBuf::from(std::ffi::OsString::from_wide(
            &hbuf[..hlen as usize],
        ));
        let stage_parent = handle_final
            .parent()
            .and_then(|p| p.parent())
            .ok_or(CommitError::RenameFailed(StatusCode::PermissionDenied))?;
        if stage_parent.as_os_str() != canon_dst_parent.as_os_str() {
            return Err(CommitError::RenameFailed(StatusCode::PermissionDenied));
        }
        let dst_abs = stage_parent.join(dst_name);
        let dst_w: Vec<u16> = dst_abs.as_os_str().encode_wide().collect();
        let name_bytes = dst_w
            .len()
            .checked_mul(2)
            .ok_or(CommitError::RenameFailed(StatusCode::BadMessage))?;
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
        // P0-3: Synchronous revocation + containment + monotonic lease-deadline fence
        // inside the blocking thread IMMEDIATELY before `SetFileInformationByHandle`!
        pre_rename_fence().map_err(|_| CommitError::RevokedBeforeRename)?;

        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FILE_RENAME_INFO_CLASS,
                base_ptr.cast(),
                total_size as u32,
            )
        };
        drop(file);
        if ok == 0 {
            return Err(CommitError::RenameFailed(status_of(
                std::io::Error::last_os_error(),
            )));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, src_path, dst, pre_rename_fence);
        Err(CommitError::RenameFailed(StatusCode::OpUnsupported))
    }
}

#[cfg(windows)]
fn build_windows_owner_private_sddl(inherit_for_dir: bool) -> std::io::Result<Vec<u16>> {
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
    }

    let mut token: *mut core::ffi::c_void = core::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TOKEN_USER_CLASS, core::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe { CloseHandle(token) };
        return Err(std::io::Error::other("GetTokenInformation size query failed"));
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
        return Err(std::io::Error::last_os_error());
    }
    let user_sid = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
    let mut sid_w: *mut u16 = core::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user_sid, &mut sid_w) } == 0 || sid_w.is_null() {
        return Err(std::io::Error::last_os_error());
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
    // Include explicit `O:{sid}` alongside `D:P(...)` so even under a token
    // whose default `TokenOwner` is a group (e.g. elevated `BUILTIN\Administrators`),
    // newly created private staging dirs/files are owned by `TokenUser` itself.
    // Directories MUST include `OICI` so children inherit owner full control
    // instead of receiving an empty DACL (`ERROR_ACCESS_DENIED`).
    let ace_flags = if inherit_for_dir { "OICI" } else { "" };
    Ok(format!("O:{sid_str}D:P(A;{ace_flags};FA;;;{sid_str})")
        .encode_utf16()
        .chain(Some(0))
        .collect())
}

#[cfg(windows)]
fn create_windows_private_dacl_dir(path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const SDDL_REVISION_1: u32 = 1;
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
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
        ) -> i32;
    }
    let sddl = build_windows_owner_private_sddl(true)?;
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
        return Err(std::io::Error::last_os_error());
    }
    let sa = SecurityAttributes {
        n_length: core::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe { CreateDirectoryW(path_w.as_ptr(), &sa) };
    let err = std::io::Error::last_os_error();
    unsafe { LocalFree(sd) };
    if ok == 0 {
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
fn open_windows_private_dacl_file(path: &Path, pflags: OpenFlags) -> std::io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    const SDDL_REVISION_1: u32 = 1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;
    const FILE_WRITE_EA: u32 = 0x0000_0010;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    const DELETE: u32 = 0x0001_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const CREATE_NEW: u32 = 1;
    const OPEN_ALWAYS: u32 = 4;
    const ERROR_ALREADY_EXISTS: i32 = 183;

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
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
        ) -> i32;
    }

    let sddl = build_windows_owner_private_sddl(false)?;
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
        return Err(std::io::Error::last_os_error());
    }
    let sa = SecurityAttributes {
        n_length: core::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    let readable = pflags.contains(OpenFlags::READ);
    let append_only = pflags.contains(OpenFlags::APPEND);
    let writable = pflags.contains(OpenFlags::WRITE) && !append_only;
    let mut desired_access = READ_CONTROL | WRITE_DAC;
    if pflags.contains(OpenFlags::READ) {
        desired_access |= GENERIC_READ;
    }
    if append_only && !pflags.contains(OpenFlags::TRUNCATE) {
        desired_access |= FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
    } else if pflags.contains(OpenFlags::WRITE)
        || pflags.contains(OpenFlags::APPEND)
        || pflags.contains(OpenFlags::TRUNCATE)
        || pflags.contains(OpenFlags::CREATE)
    {
        desired_access |= GENERIC_WRITE | DELETE;
    }
    // NEVER pass CREATE_ALWAYS here: truncating on open would erase an
    // existing foreign-owned file BEFORE we verify ownership! Use OPEN_ALWAYS
    // and truncate via `file.set_len(0)` strictly AFTER verifying ownership.
    let disposition = if pflags.contains(OpenFlags::EXCLUDE) {
        CREATE_NEW
    } else {
        OPEN_ALWAYS
    };
    let share_mode = if pflags.contains(OpenFlags::EXCLUDE) {
        FILE_SHARE_READ_WRITE
    } else {
        FILE_SHARE_ALL
    };
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            desired_access,
            share_mode,
            &sa,
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    let last_err = std::io::Error::last_os_error();
    unsafe { LocalFree(sd) };
    let invalid = (-1isize) as *mut core::ffi::c_void;
    if handle.is_null() || handle == invalid {
        return Err(last_err);
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    if last_err.raw_os_error() == Some(ERROR_ALREADY_EXISTS) {
        if !windows_handle_owned_by_current_user(&file) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "existing private target file is not owned by current user",
            ));
        }
        restrict_windows_sftp_handle_private_dacl(&file)?;
        if pflags.contains(OpenFlags::TRUNCATE) {
            file.set_len(0)?;
        }
    }
    Ok(file)
}

#[cfg(windows)]
fn query_windows_current_user_token_buf() -> std::io::Result<(Vec<u8>, *mut core::ffi::c_void)> {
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
        return Err(std::io::Error::last_os_error());
    }
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TOKEN_USER_CLASS, core::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe { CloseHandle(token) };
        return Err(std::io::Error::other("GetTokenInformation size query failed"));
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
        return Err(std::io::Error::last_os_error());
    }
    let sid = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
    if sid.is_null() {
        return Err(std::io::Error::other("null current user SID"));
    }
    Ok((buf, sid))
}

#[cfg(windows)]
fn windows_handle_owned_by_current_user(file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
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
    let Ok((_tok_buf, cur_sid)) = query_windows_current_user_token_buf() else {
        return false;
    };
    let mut owner_sid: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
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
    owned
}

#[cfg(windows)]
fn windows_handle_has_owner_only_protected_dacl(file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }
    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }
    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }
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
        fn GetSecurityDescriptorControl(
            pSecurityDescriptor: *mut core::ffi::c_void,
            pControl: *mut u16,
            lpdwRevision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            pAcl: *mut core::ffi::c_void,
            pAclInformation: *mut core::ffi::c_void,
            nAclInformationLength: u32,
            dwAclInformationClass: u32,
        ) -> i32;
        fn GetAce(
            pAcl: *mut core::ffi::c_void,
            dwAceIndex: u32,
            pAce: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn EqualSid(pSid1: *mut core::ffi::c_void, pSid2: *mut core::ffi::c_void) -> i32;
    }

    let Ok((_tok_buf, cur_sid)) = query_windows_current_user_token_buf() else {
        return false;
    };
    let mut owner_sid: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut dacl: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            core::ptr::null_mut(),
            &mut dacl,
            core::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        return false;
    }
    let mut result = false;
    let mut control: u16 = 0;
    let mut rev: u32 = 0;
    if !owner_sid.is_null()
        && !dacl.is_null()
        && unsafe { EqualSid(owner_sid, cur_sid) != 0 }
        && unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) != 0 }
        && (control & SE_DACL_PRESENT) != 0
        && (control & SE_DACL_PROTECTED) != 0
    {
        let mut acl_info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut AclSizeInformation).cast(),
                core::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            ) != 0
        } {
            let mut all_owner_only = true;
            for idx in 0..acl_info.ace_count {
                let mut ace_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
                if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    all_owner_only = false;
                    break;
                }
                let hdr = unsafe { &*(ace_ptr as *const AceHeader) };
                match hdr.ace_type {
                    ACCESS_DENIED_ACE_TYPE => {}
                    ACCESS_ALLOWED_ACE_TYPE => {
                        if (hdr.ace_size as usize) < core::mem::size_of::<AccessAllowedAce>() {
                            all_owner_only = false;
                            break;
                        }
                        let ace = ace_ptr as *const AccessAllowedAce;
                        let sid_ptr =
                            unsafe { core::ptr::addr_of!((*ace).sid_start) as *mut core::ffi::c_void };
                        if unsafe { EqualSid(sid_ptr, cur_sid) } == 0 {
                            all_owner_only = false;
                            break;
                        }
                    }
                    _ => {
                        all_owner_only = false;
                        break;
                    }
                }
            }
            result = all_owner_only;
        }
    }
    unsafe { LocalFree(sd) };
    result
}

#[cfg(windows)]
fn windows_path_has_owner_only_protected_dacl(path: &Path, follow_symlinks: bool) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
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
    let flags = if follow_symlinks {
        FILE_FLAG_BACKUP_SEMANTICS
    } else {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    };
    let pw: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let h = unsafe {
        CreateFileW(
            pw.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_ALL,
            core::ptr::null(),
            OPEN_EXISTING,
            flags,
            core::ptr::null_mut(),
        )
    };
    let invalid = (-1isize) as *mut core::ffi::c_void;
    if h.is_null() || h == invalid {
        return false;
    }
    let file = unsafe { std::fs::File::from_raw_handle(h) };
    windows_handle_has_owner_only_protected_dacl(&file)
}

#[cfg(windows)]
fn restrict_windows_sftp_handle_private_dacl(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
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

    let sddl = build_windows_owner_private_sddl(false)?;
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
        return Err(std::io::Error::last_os_error());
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
                file.as_raw_handle(),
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
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Entry points for the `sftp-server` subcommand.
#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::client::SftpSession;

    /// A server on one end of a pipe, the crate's client on the other.
    async fn session() -> SftpSession {
        let (client, server) = tokio::io::duplex(1 << 20);
        let (r, w) = tokio::io::split(server);
        tokio::spawn(serve(r, w));
        SftpSession::new(client).await.expect("sftp handshake")
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "mh-sftp-builtin-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn p(path: &Path) -> String {
        client_path(path)
    }

    #[tokio::test]
    async fn a_file_goes_up_and_comes_back_byte_for_byte() {
        let dir = tmp("roundtrip");
        let sftp = session().await;
        // Larger than one READ and one WRITE, and not a multiple of either.
        let body: Vec<u8> = (0..(3 * MAX_READ as usize + 12_345))
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let path = p(&dir.join("payload.bin"));
        let mut f = sftp.create(path.clone()).await.unwrap();
        f.write_all(&body).await.unwrap();
        f.shutdown().await.unwrap();
        drop(f);
        assert_eq!(std::fs::read(dir.join("payload.bin")).unwrap(), body);

        let mut back = Vec::new();
        let mut f = sftp.open(path.clone()).await.unwrap();
        f.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, body);
        assert_eq!(
            sftp.metadata(path).await.unwrap().size,
            Some(body.len() as u64)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn listing_mkdir_rename_and_remove_do_what_they_say() {
        let dir = tmp("ops");
        let sftp = session().await;
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        sftp.create_dir(p(&dir.join("sub"))).await.unwrap();
        assert!(dir.join("sub").is_dir());

        let names: Vec<String> = sftp
            .read_dir(p(&dir))
            .await
            .unwrap()
            .map(|e| e.file_name())
            .collect();
        assert!(names.contains(&"a.txt".to_string()), "{names:?}");
        assert!(names.contains(&"sub".to_string()), "{names:?}");

        sftp.rename(p(&dir.join("a.txt")), p(&dir.join("b.txt")))
            .await
            .unwrap();
        assert!(dir.join("b.txt").is_file() && !dir.join("a.txt").exists());
        // v3 rename never replaces an existing file.
        std::fs::write(dir.join("c.txt"), b"c").unwrap();
        assert!(
            sftp.rename(p(&dir.join("b.txt")), p(&dir.join("c.txt")))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(dir.join("c.txt")).unwrap(), b"c");

        sftp.remove_file(p(&dir.join("b.txt"))).await.unwrap();
        sftp.remove_dir(p(&dir.join("sub"))).await.unwrap();
        assert!(!dir.join("b.txt").exists() && !dir.join("sub").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn posix_rename_extension_overwrites_atomically_and_refuses_dir() {
        let dir = tmp("posix-rename");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(POSIX_RENAME).map(String::as_str),
            Some("1"),
            "sftp_builtin must advertise posix-rename@openssh.com"
        );

        let src = dir.join("new.bin");
        let dst = dir.join("existing.bin");
        let sub = dir.join("subdir");
        std::fs::write(&src, b"new-payload").unwrap();
        std::fs::write(&dst, b"old-payload").unwrap();
        std::fs::create_dir(&sub).unwrap();

        let encode_pair = |old: &Path, new: &Path| {
            let old_s = p(old);
            let new_s = p(new);
            let mut buf = Vec::new();
            buf.extend_from_slice(&(old_s.len() as u32).to_be_bytes());
            buf.extend_from_slice(old_s.as_bytes());
            buf.extend_from_slice(&(new_s.len() as u32).to_be_bytes());
            buf.extend_from_slice(new_s.as_bytes());
            buf
        };

        // Atomic overwrite of existing regular file succeeds.
        let reply = raw
            .extended(POSIX_RENAME, encode_pair(&src, &dst))
            .await
            .unwrap();
        assert!(
            matches!(reply, Packet::Status(s) if s.status_code == StatusCode::Ok),
            "posix-rename over existing file must succeed"
        );
        assert!(!src.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"new-payload");

        // Attempting to overwrite a directory with a file must be refused without deleting it.
        let reply2 = raw
            .extended(POSIX_RENAME, encode_pair(&dst, &sub))
            .await
            .unwrap();
        assert!(
            matches!(reply2, Packet::Status(ref s) if s.status_code == StatusCode::Failure),
            "posix-rename file over directory must return StatusCode::Failure, got {reply2:?}"
        );
        assert!(sub.is_dir());
        assert_eq!(std::fs::read(&dst).unwrap(), b"new-payload");

        // Replacing an empty directory with another directory MUST succeed under POSIX rename!
        #[cfg(unix)]
        {
            let src_dir = dir.join("src_dir");
            let dst_empty_dir = dir.join("dst_empty_dir");
            std::fs::create_dir(&src_dir).unwrap();
            std::fs::write(src_dir.join("inside.txt"), b"ok").unwrap();
            std::fs::create_dir(&dst_empty_dir).unwrap();
            let reply3 = raw
                .extended(POSIX_RENAME, encode_pair(&src_dir, &dst_empty_dir))
                .await
                .unwrap();
            assert!(
                matches!(reply3, Packet::Status(ref s) if s.status_code == StatusCode::Ok),
                "posix-rename dir over empty dir must succeed, got {reply3:?}"
            );
            assert!(!src_dir.exists());
            assert_eq!(std::fs::read(dst_empty_dir.join("inside.txt")).unwrap(), b"ok");
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn hash_file_extension_computes_exact_prefix_and_whole_file_sha256() {
        let dir = tmp("hash-file");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(HASH_FILE_EXT).map(String::as_str),
            Some("1"),
            "sftp_builtin must advertise hash-file@meshharbor.net"
        );

        let file_path = dir.join("sample.bin");
        let body: Vec<u8> = (0..200_000usize).map(|i| ((i * 73 + 11) % 251) as u8).collect();
        std::fs::write(&file_path, &body).unwrap();

        let encode_hash = |target: &Path, off: u64, len: u64| {
            let s = p(target);
            let mut buf = Vec::with_capacity(4 + s.len() + 16);
            buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.extend_from_slice(&off.to_be_bytes());
            buf.extend_from_slice(&len.to_be_bytes());
            buf
        };

        // 1. Prefix hash [0..77_777)
        let r1 = raw
            .extended(HASH_FILE_EXT, encode_hash(&file_path, 0, 77_777))
            .await
            .unwrap();
        let expected_prefix = ring::digest::digest(&ring::digest::SHA256, &body[..77_777]);
        assert!(
            matches!(r1, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_prefix.as_ref()),
            "prefix SHA-256 mismatch: {r1:?}"
        );

        // 2. Whole-file hash
        let r2 = raw
            .extended(HASH_FILE_EXT, encode_hash(&file_path, 0, body.len() as u64))
            .await
            .unwrap();
        let expected_whole = ring::digest::digest(&ring::digest::SHA256, &body);
        assert!(
            matches!(r2, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_whole.as_ref()),
            "whole-file SHA-256 mismatch: {r2:?}"
        );

        // 3. Out-of-range length returns StatusCode::Eof
        let r3 = raw
            .extended(HASH_FILE_EXT, encode_hash(&file_path, 0, body.len() as u64 + 1))
            .await
            .unwrap();
        assert!(
            matches!(r3, Packet::Status(ref s) if s.status_code == StatusCode::Eof),
            "out-of-range hash must return Eof, got {r3:?}"
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_missing_file_is_no_such_file_not_a_hang() {
        let dir = tmp("missing");
        let sftp = session().await;
        let opened = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sftp.open(p(&dir.join("nope"))),
        )
        .await
        .expect("the server answers a missing file instead of hanging");
        assert!(opened.is_err(), "opening a missing file must fail");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r3_v3_rename_no_replace_and_hash_rejects_fifo_and_streaming_readdir() {
        use russh_sftp::protocol::Packet;
        let dir = tmp("r3-sftp");
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        std::fs::write(&a, b"aaa").unwrap();
        std::fs::write(&b, b"bbb").unwrap();

        // Create > READDIR_BATCH files to exercise lazy multi-batch streaming readdir.
        let many_dir = dir.join("many");
        std::fs::create_dir_all(&many_dir).unwrap();
        for i in 0..(READDIR_BATCH + 25) {
            std::fs::write(many_dir.join(format!("f-{i:03}.txt")), b"x").unwrap();
        }

        // Create FIFO with no writer to verify HASH_FILE_EXT uses O_NONBLOCK.
        let fifo = dir.join("nowriter.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let (client, server) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(server);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(client);
        raw.init().await.unwrap();

        // 1. SFTP v3 rename MUST NOT overwrite existing `b.txt`.
        let rename_res = raw.rename(p(&a), p(&b)).await;
        assert!(rename_res.is_err(), "v3 rename must refuse overwriting existing file");
        assert_eq!(std::fs::read(&b).unwrap(), b"bbb");

        // 2. HASH_FILE_EXT on FIFO must fail immediately without blocking.
        let s = p(&fifo);
        let mut req = Vec::with_capacity(4 + s.len() + 16);
        req.extend_from_slice(&(s.len() as u32).to_be_bytes());
        req.extend_from_slice(s.as_bytes());
        req.extend_from_slice(&0u64.to_be_bytes());
        req.extend_from_slice(&1u64.to_be_bytes());
        let hres = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            raw.extended(HASH_FILE_EXT, req),
        )
        .await
        .expect("HASH_FILE_EXT on FIFO must not block")
        .unwrap();
        assert!(
            matches!(hres, Packet::Status(ref st) if st.status_code != StatusCode::Ok),
            "HASH_FILE_EXT on FIFO must return error status, got {hres:?}"
        );

        // 3. Streaming readdir yields all files across multiple batches.
        let dh = raw.opendir(p(&many_dir)).await.unwrap().handle;
        let mut names = Vec::new();
        let mut batches = 0usize;
        loop {
            match raw.readdir(&dh).await {
                Ok(batch) => {
                    batches += 1;
                    for f in batch.files {
                        names.push(f.filename);
                    }
                }
                Err(russh_sftp::client::error::Error::Status(s))
                    if s.status_code == StatusCode::Eof =>
                {
                    break;
                }
                Err(e) => panic!("unexpected readdir err: {e}"),
            }
        }
        raw.close(&dh).await.unwrap();
        assert!(batches >= 2, "expected >=2 readdir batches, got {batches}");
        assert!(
            names.iter().filter(|n| n.starts_with("f-")).count() == READDIR_BATCH + 25,
            "expected all {} entries, got {}",
            READDIR_BATCH + 25,
            names.len()
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn realpath_resolves_a_path_that_does_not_exist_yet_lexically() {
        let dir = tmp("realpath");
        let canon = std::fs::canonicalize(&dir).unwrap();
        // Existing intermediate dir `x` + `..` + non-existent leaf resolves cleanly.
        std::fs::create_dir(dir.join("x")).unwrap();
        let p = resolve(&dir.join("x").join("..").join("new.bin")).unwrap();
        assert_eq!(p, canon.join("new.bin"));
        // Missing intermediate dir before `..` MUST NOT be lexically collapsed!
        assert!(resolve(&dir.join("missing").join("..")).is_err());
        assert!(resolve(&dir.join("missing").join("..").join("new.bin")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tilde_is_this_accounts_home_and_no_one_elses() {
        let h = home().unwrap();
        assert_eq!(expand("~").unwrap(), h);
        assert_eq!(expand("~/a/b").unwrap(), h.join("a/b"));
        assert!(expand("~root/x").is_err());
    }

    #[test]
    fn the_subcommand_is_the_whole_argv_or_nothing() {
        // The test binary's own argv is not `sftp-server`.
        assert!(!requested());
    }

    #[test]
    fn an_extended_requests_one_string_is_read_by_its_length() {
        let mut data = 5u32.to_be_bytes().to_vec();
        data.extend_from_slice(b"~/abc-trailing");
        assert_eq!(first_string(&data).as_deref(), Some("~/abc"));
        assert_eq!(first_string(&[0, 0, 0, 9, b'x']), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_take_the_openssh_for_windows_form() {
        assert!(matches!(target("/"), Target::Drives));
        assert!(matches!(target("/C:/Users"), Target::Path(p) if p == Path::new(r"C:\Users")));
        assert!(matches!(target("C:/Users"), Target::Path(p) if p == Path::new(r"C:\Users")));
        assert!(matches!(target("/C:"), Target::Path(p) if p == Path::new(r"C:\")));
        assert_eq!(client_path(Path::new(r"\\?\C:\Users\x")), "/C:/Users/x");
    }

    #[tokio::test]
    async fn r4_open_at_handle_limit_refuses_without_truncating_existing_file() {
        let dir = tmp("handle_limit_trunc");
        let victim = dir.join("victim.bin");
        let original = b"precious-untouched-payload-1234567890";
        std::fs::write(&victim, original).unwrap();
        let seed = dir.join("seed.bin");
        std::fs::write(&seed, b"x").unwrap();

        let (client, server) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(server);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(client);
        raw.init().await.unwrap();
        let mut held = Vec::with_capacity(MAX_HANDLES);
        for _ in 0..MAX_HANDLES {
            let h = raw
                .open(
                    seed.to_string_lossy().into_owned(),
                    OpenFlags::READ,
                    FileAttributes::empty(),
                )
                .await
                .expect("open within MAX_HANDLES");
            held.push(h.handle);
        }

        // At capacity: OPEN with CREATE|TRUNCATE|WRITE MUST fail AND MUST NOT truncate `victim`!
        let err = raw
            .open(
                victim.to_string_lossy().into_owned(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .expect_err("OPEN beyond MAX_HANDLES must fail");
        assert!(
            format!("{err:?}").contains("Failure"),
            "expected Failure status at handle limit, got {err:?}"
        );
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            original,
            "victim file must NOT be truncated when OPEN fails at handle limit"
        );

        for h in held {
            let _ = raw.close(&h).await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn r6_append_flag_never_overwrites_existing_bytes_and_handle_extensions_work() {
        let dir = tmp("r6-append-and-commit");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(HASH_HANDLE_EXT).map(String::as_str),
            Some("1")
        );
        assert_eq!(
            ver.extensions.get(COMMIT_HANDLE_EXT).map(String::as_str),
            Some("1")
        );

        // 1. Open with WRITE | APPEND and write at offset 0 -> MUST append, NOT overwrite!
        let log_path = dir.join("append.log");
        std::fs::write(&log_path, b"HEAD:").unwrap();
        let ah = raw
            .open(
                p(&log_path),
                OpenFlags::WRITE | OpenFlags::APPEND,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        raw.write(&ah, 0, b"TAIL".to_vec()).await.unwrap();
        raw.close(&ah).await.unwrap();
        assert_eq!(
            std::fs::read(&log_path).unwrap(),
            b"HEAD:TAIL",
            "APPEND open must append to EOF even when client passes offset=0"
        );

        // 2. HASH_HANDLE_EXT + COMMIT_HANDLE_EXT from private 0700 stage dir succeed.
        let stage_dir = dir.join(".stage-private");
        let mut dir_attrs = FileAttributes::empty();
        dir_attrs.permissions = Some(0o700);
        raw.mkdir(p(&stage_dir), dir_attrs).await.unwrap();
        let part = stage_dir.join("data.part");
        let dst = dir.join("final.bin");
        std::fs::write(&dst, b"old-destination").unwrap();

        let mut file_attrs = FileAttributes::empty();
        file_attrs.permissions = Some(0o600);
        let sh = raw
            .open(
                p(&part),
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
                file_attrs,
            )
            .await
            .unwrap()
            .handle;
        let payload = b"verified-handle-bound-payload-0123456789";
        raw.write(&sh, 0, payload.to_vec()).await.unwrap();

        let mut hash_req = Vec::new();
        hash_req.extend_from_slice(&(sh.len() as u32).to_be_bytes());
        hash_req.extend_from_slice(sh.as_bytes());
        hash_req.extend_from_slice(&0u64.to_be_bytes());
        hash_req.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        let hreply = raw.extended(HASH_HANDLE_EXT, hash_req).await.unwrap();
        let expected_sha = ring::digest::digest(&ring::digest::SHA256, payload);
        assert!(
            matches!(hreply, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_sha.as_ref()),
            "HASH_HANDLE_EXT mismatch: {hreply:?}"
        );

        let dst_s = p(&dst);
        let mut commit_req = Vec::new();
        commit_req.extend_from_slice(&(sh.len() as u32).to_be_bytes());
        commit_req.extend_from_slice(sh.as_bytes());
        commit_req.extend_from_slice(&(dst_s.len() as u32).to_be_bytes());
        commit_req.extend_from_slice(dst_s.as_bytes());
        let creply = raw.extended(COMMIT_HANDLE_EXT, commit_req).await.unwrap();
        assert!(
            matches!(creply, Packet::Status(ref st) if st.status_code == StatusCode::Ok),
            "COMMIT_HANDLE_EXT must succeed from 0700 stage dir, got {creply:?}"
        );
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert!(!part.exists());

        // 3. On Unix, COMMIT_HANDLE_EXT MUST refuse an open handle inside a non-0700 dir.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let loose_dir = dir.join("loose-stage");
            std::fs::create_dir(&loose_dir).unwrap();
            std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let loose_part = loose_dir.join("data.part");
            let lh = raw
                .open(
                    p(&loose_part),
                    OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
                    FileAttributes::empty(),
                )
                .await
                .unwrap()
                .handle;
            raw.write(&lh, 0, b"nope".to_vec()).await.unwrap();
            let dst2 = p(&dir.join("never.bin"));
            let mut req2 = Vec::new();
            req2.extend_from_slice(&(lh.len() as u32).to_be_bytes());
            req2.extend_from_slice(lh.as_bytes());
            req2.extend_from_slice(&(dst2.len() as u32).to_be_bytes());
            req2.extend_from_slice(dst2.as_bytes());
            let r2 = raw.extended(COMMIT_HANDLE_EXT, req2).await.unwrap();
            assert!(
                matches!(r2, Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied),
                "COMMIT_HANDLE_EXT must refuse non-0700 stage dir, got {r2:?}"
            );
            raw.close(&lh).await.unwrap();
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parse_args_recognizes_read_only_and_rejects_unknown_flags() {
        assert_eq!(
            parse_args(["meshharbord", "sftp-server"]),
            Some(ServeOptions {
                read_only: false,
                ..Default::default()
            })
        );
        assert_eq!(
            parse_args(["meshharbord", "sftp-server", "--read-only"]),
            Some(ServeOptions {
                read_only: true,
                ..Default::default()
            })
        );
        assert_eq!(
            parse_args(["meshharbord", "sftp-server", "--read-only", "--read-only"]),
            None
        );
        assert_eq!(parse_args(["meshharbord", "sftp-server", "--bogus"]), None);
        assert_eq!(parse_args(["meshharbord", "run"]), None);
    }

    #[tokio::test]
    async fn openssh_limits_fsync_statvfs_extensions_work() {
        let dir = tmp("openssh-exts");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));

        let session = russh_sftp::client::SftpSession::new(a).await.unwrap();
        let dir_s = p(&dir);

        // fsync@openssh.com syncs an open writable file to disk.
        let target_file = dir.join("synced.bin");
        let mut f = session
            .create(p(&target_file))
            .await
            .unwrap();
        use tokio::io::AsyncWriteExt;
        f.write_all(b"synced-payload").await.unwrap();
        f.sync_all().await.unwrap();
        drop(f);
        assert_eq!(std::fs::read(&target_file).unwrap(), b"synced-payload");

        // limits@openssh.com and statvfs@openssh.com v2 work cleanly.
        let (a2, b2) = tokio::io::duplex(64 * 1024);
        let (r2, w2) = tokio::io::split(b2);
        tokio::spawn(serve(r2, w2));
        let raw = russh_sftp::client::RawSftpSession::new(a2);
        let ver = raw.init().await.unwrap();
        assert_eq!(ver.extensions.get(extensions::LIMITS).map(String::as_str), Some("1"));
        assert_eq!(ver.extensions.get(extensions::FSYNC).map(String::as_str), Some("1"));
        assert_eq!(ver.extensions.get(extensions::STATVFS).map(String::as_str), Some("2"));
        let lim = raw.limits().await.unwrap();
        assert_eq!(lim.max_packet_len, MAX_PACKET_LEN);
        assert_eq!(lim.max_read_len, u64::from(MAX_READ));
        assert_eq!(lim.max_write_len, u64::from(MAX_WRITE));
        assert_eq!(lim.max_open_handles, MAX_HANDLES as u64);
        let vfs = raw.statvfs(&dir_s).await.unwrap();
        assert!(vfs.block_size > 0);
        assert!(vfs.fragment_size > 0);
        assert!(vfs.blocks > 0);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn read_only_mode_permits_reads_and_blocks_all_mutations() {
        let dir = tmp("read-only");
        let existing = dir.join("existing.txt");
        std::fs::write(&existing, b"immutable-content").unwrap();
        let existing_dir = dir.join("subdir");
        std::fs::create_dir(&existing_dir).unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve_with_options(
            r,
            w,
            ServeOptions {
                read_only: true,
                ..Default::default()
            },
        ));

        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert!(!ver.extensions.contains_key(POSIX_RENAME));
        assert!(!ver.extensions.contains_key(COMMIT_HANDLE_EXT));

        // Reads and stat queries succeed.
        let rh = raw
            .open(p(&existing), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;
        let data = raw.read(&rh, 0, 64).await.unwrap().data;
        assert_eq!(data, b"immutable-content");

        // All mutating opens and ops fail with PermissionDenied.
        fn is_denied<T: std::fmt::Debug>(res: Result<T, russh_sftp::client::error::Error>) {
            let msg = format!("{res:?}");
            assert!(msg.contains("PermissionDenied"), "expected PermissionDenied, got {msg}");
        }
        is_denied(raw.write(&rh, 0, b"nope".to_vec()).await);
        is_denied(raw.fsetstat(&rh, FileAttributes::empty()).await);
        is_denied(raw.open(p(&dir.join("new.txt")), OpenFlags::CREATE | OpenFlags::WRITE, FileAttributes::empty()).await);
        is_denied(raw.open(p(&existing), OpenFlags::WRITE | OpenFlags::TRUNCATE, FileAttributes::empty()).await);
        is_denied(raw.open(p(&existing), OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ, FileAttributes::empty()).await);
        is_denied(raw.remove(p(&existing)).await);
        is_denied(raw.rename(p(&existing), p(&dir.join("moved.txt"))).await);
        is_denied(raw.mkdir(p(&dir.join("newdir")), FileAttributes::empty()).await);
        is_denied(raw.rmdir(p(&existing_dir)).await);
        is_denied(raw.setstat(p(&existing), FileAttributes::empty()).await);
        #[cfg(unix)]
        is_denied(raw.symlink(p(&existing), p(&dir.join("sym"))).await);

        let posix_pkt = raw
            .extended(POSIX_RENAME, {
                let (a, b) = (p(&existing), p(&dir.join("moved2.txt")));
                let mut v = Vec::new();
                v.extend_from_slice(&(a.len() as u32).to_be_bytes());
                v.extend_from_slice(a.as_bytes());
                v.extend_from_slice(&(b.len() as u32).to_be_bytes());
                v.extend_from_slice(b.as_bytes());
                v
            })
            .await
            .unwrap();
        assert!(matches!(posix_pkt, Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied));

        let commit_pkt = raw
            .extended(COMMIT_HANDLE_EXT, {
                let dst = p(&dir.join("committed.txt"));
                let mut v = Vec::new();
                v.extend_from_slice(&(rh.len() as u32).to_be_bytes());
                v.extend_from_slice(rh.as_bytes());
                v.extend_from_slice(&(dst.len() as u32).to_be_bytes());
                v.extend_from_slice(dst.as_bytes());
                v
            })
            .await
            .unwrap();
        assert!(matches!(commit_pkt, Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied));

        raw.close(&rh).await.unwrap();
        assert_eq!(std::fs::read(&existing).unwrap(), b"immutable-content");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn pipelined_concurrent_writes_reads_and_close_order_succeed() {
        let dir = tmp("pipelined-io");
        let file = dir.join("big.bin");
        let (a, b) = tokio::io::duplex(256 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));

        let raw = Arc::new(russh_sftp::client::RawSftpSession::new(a));
        raw.init().await.unwrap();

        let wh = raw
            .open(
                p(&file),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;

        // Dispatch 24 concurrent 64 KiB disjoint writes simultaneously.
        let chunk_size = 64 * 1024usize;
        let chunks = 24usize;
        let mut write_futs = Vec::with_capacity(chunks);
        for idx in 0..chunks {
            let r_c = raw.clone();
            let h_c = wh.clone();
            let payload = vec![(idx as u8).wrapping_add(1); chunk_size];
            write_futs.push(tokio::spawn(async move {
                r_c.write(&h_c, (idx * chunk_size) as u64, payload)
                    .await
                    .unwrap();
            }));
        }
        for f in write_futs {
            f.await.unwrap();
        }
        raw.fsync(&wh).await.unwrap();

        // Dispatch 24 concurrent reads in parallel.
        let mut read_futs = Vec::with_capacity(chunks);
        for idx in 0..chunks {
            let r_c = raw.clone();
            let h_c = wh.clone();
            read_futs.push(tokio::spawn(async move {
                let d = r_c
                    .read(&h_c, (idx * chunk_size) as u64, chunk_size as u32)
                    .await
                    .unwrap()
                    .data;
                (idx, d)
            }));
        }
        for f in read_futs {
            let (idx, d) = f.await.unwrap();
            assert_eq!(d.len(), chunk_size);
            assert!(d.iter().all(|&b| b == (idx as u8).wrapping_add(1)));
        }

        raw.close(&wh).await.unwrap();
        let disk = std::fs::read(&file).unwrap();
        assert_eq!(disk.len(), chunks * chunk_size);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn encode_write_deflate(handle: &str, offset: u64, raw_len: u32, comp: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(20 + handle.len() + comp.len());
        buf.extend_from_slice(&(handle.len() as u32).to_be_bytes());
        buf.extend_from_slice(handle.as_bytes());
        buf.extend_from_slice(&offset.to_be_bytes());
        buf.extend_from_slice(&raw_len.to_be_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_be_bytes());
        buf.extend_from_slice(comp);
        buf
    }

    fn encode_read_deflate(handle: &str, offset: u64, len: u32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + handle.len());
        buf.extend_from_slice(&(handle.len() as u32).to_be_bytes());
        buf.extend_from_slice(handle.as_bytes());
        buf.extend_from_slice(&offset.to_be_bytes());
        buf.extend_from_slice(&len.to_be_bytes());
        buf
    }

    #[tokio::test]
    async fn pipelined_opendir_readdir_and_immediate_close_succeeds_deterministically() {
        use russh_sftp::protocol::{Close, Init, OpenDir, ReadDir};

        let dir = tmp("pipelined-dir");
        std::fs::write(dir.join("alpha.txt"), b"1").unwrap();
        std::fs::write(dir.join("beta.txt"), b"2").unwrap();

        // 1. Repeatedly pipeline READDIR + immediate CLOSE (via tokio::join!)
        // and verify use-after-close still fails afterwards.
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        raw.init().await.unwrap();

        for iter in 0..40 {
            let dh = raw.opendir(p(&dir)).await.unwrap().handle;
            let (rd_res, close_res) = tokio::join!(raw.readdir(&dh), raw.close(&dh));
            let name = rd_res.unwrap_or_else(|e| {
                panic!("pipelined READDIR before CLOSE failed on iter {iter}: {e:?}")
            });
            let names: Vec<String> = name.files.into_iter().map(|f| f.filename).collect();
            assert!(names.contains(&"alpha.txt".to_string()), "{names:?}");
            assert!(names.contains(&"beta.txt".to_string()), "{names:?}");
            close_res.expect("CLOSE after READDIR must succeed");
            let post_close = raw.readdir(&dh).await;
            assert!(
                post_close.is_err(),
                "READDIR after CLOSE must fail on iter {iter}"
            );
        }

        // 2. Single-write blind wire pipeline: [OPENDIR, READDIR("1"), CLOSE("1")]
        // sent back-to-back before awaiting any reply.
        let (mut client_rw, server_rw) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server_rw);
        tokio::spawn(serve(sr, sw));

        let init_bytes = Bytes::try_from(Packet::Init(Init {
            version: 3,
            extensions: HashMap::new(),
        }))
        .unwrap();
        client_rw.write_all(&init_bytes).await.unwrap();
        client_rw.flush().await.unwrap();
        let ver_raw = read_sftp_packet(&mut client_rw).await.ok().unwrap();
        assert!(matches!(
            Packet::try_from(&mut ver_raw.clone()).unwrap(),
            Packet::Version(_)
        ));

        let mut batch = Vec::new();
        for pkt in [
            Packet::OpenDir(OpenDir {
                id: 10,
                path: p(&dir),
            }),
            Packet::ReadDir(ReadDir {
                id: 11,
                handle: "1".to_string(),
            }),
            Packet::Close(Close {
                id: 12,
                handle: "1".to_string(),
            }),
        ] {
            batch.extend_from_slice(&Bytes::try_from(pkt).unwrap());
        }
        client_rw.write_all(&batch).await.unwrap();
        client_rw.flush().await.unwrap();

        let mut replies = HashMap::new();
        for _ in 0..3 {
            let raw_pkt = read_sftp_packet(&mut client_rw).await.ok().unwrap();
            let mut cursor = raw_pkt;
            let pkt = Packet::try_from(&mut cursor).unwrap();
            let rid = match &pkt {
                Packet::Handle(h) => h.id,
                Packet::Name(n) => n.id,
                Packet::Status(s) => s.id,
                other => panic!("unexpected reply packet: {other:?}"),
            };
            replies.insert(rid, pkt);
        }
        assert!(matches!(
            replies.get(&10),
            Some(Packet::Handle(h)) if h.handle == "1"
        ));
        match replies.get(&11) {
            Some(Packet::Name(n)) => {
                let names: Vec<&str> = n.files.iter().map(|f| f.filename.as_str()).collect();
                assert!(names.contains(&"alpha.txt"), "{names:?}");
                assert!(names.contains(&"beta.txt"), "{names:?}");
            }
            other => panic!("expected Name for pipelined READDIR, got {other:?}"),
        }
        assert!(matches!(
            replies.get(&12),
            Some(Packet::Status(st)) if st.status_code == StatusCode::Ok
        ));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn write_deflate_and_read_deflate_roundtrip_and_incompressible_fallback() {
        use std::io::Write as _;

        let dir = tmp("deflate-roundtrip");
        let file_comp = dir.join("comp.bin");
        let file_incomp = dir.join("incomp.bin");

        let (a, b) = tokio::io::duplex(512 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));

        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(WRITE_DEFLATE_EXT).map(String::as_str),
            Some("1")
        );
        assert_eq!(
            ver.extensions.get(READ_DEFLATE_EXT).map(String::as_str),
            Some("1")
        );

        // 1. Compressible 128 KiB payload via write-deflate + read-deflate (compressed_flag == 1).
        let payload: Vec<u8> = (0..(128 * 1024usize))
            .map(|i| b"MESHHARBOR-DEFLATE-BLOCK-0123456789\n"[i % 36])
            .collect();
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&payload).unwrap();
        let comp = enc.finish().unwrap();
        assert!(comp.len() < payload.len() / 4);

        let wh = raw
            .open(
                p(&file_comp),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let w_rep = raw
            .extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&wh, 0, payload.len() as u32, &comp),
            )
            .await
            .unwrap();
        assert!(matches!(
            w_rep,
            Packet::Status(ref st) if st.status_code == StatusCode::Ok
        ));
        raw.fsync(&wh).await.unwrap();
        assert_eq!(std::fs::read(&file_comp).unwrap(), payload);

        let r_rep = raw
            .extended(
                READ_DEFLATE_EXT,
                encode_read_deflate(&wh, 0, payload.len() as u32),
            )
            .await
            .unwrap();
        match r_rep {
            Packet::ExtendedReply(er) => {
                assert!(er.data.len() > 5);
                let raw_len = u32::from_be_bytes(er.data[..4].try_into().unwrap()) as usize;
                assert_eq!(raw_len, payload.len());
                assert_eq!(er.data[4], 1, "compressible payload must set compressed flag");
                let restored = inflate_deflate_bounded(&er.data[5..], raw_len).unwrap();
                assert_eq!(restored, payload);
            }
            other => panic!("expected ExtendedReply, got {other:?}"),
        }

        // Reading at EOF returns StatusCode::Eof.
        let eof_rep = raw
            .extended(
                READ_DEFLATE_EXT,
                encode_read_deflate(&wh, payload.len() as u64, 1024),
            )
            .await
            .unwrap();
        assert!(matches!(
            eof_rep,
            Packet::Status(ref st) if st.status_code == StatusCode::Eof
        ));
        raw.close(&wh).await.unwrap();

        // 2. High-entropy incompressible payload uses raw fallback (compressed_flag == 0).
        let mut x = 0x1357_9BDFu32;
        let incomp: Vec<u8> = (0..(16 * 1024usize))
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        std::fs::write(&file_incomp, &incomp).unwrap();
        let rh = raw
            .open(p(&file_incomp), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;
        let r2 = raw
            .extended(
                READ_DEFLATE_EXT,
                encode_read_deflate(&rh, 0, incomp.len() as u32),
            )
            .await
            .unwrap();
        match r2 {
            Packet::ExtendedReply(er) => {
                let raw_len = u32::from_be_bytes(er.data[..4].try_into().unwrap()) as usize;
                assert_eq!(raw_len, incomp.len());
                assert_eq!(er.data[4], 0, "incompressible payload must bypass deflate");
                assert_eq!(&er.data[5..], incomp.as_slice());
            }
            other => panic!("expected ExtendedReply, got {other:?}"),
        }
        raw.close(&rh).await.unwrap();

        // 3. Pipelined overlapping write-deflate -> write-deflate -> read-deflate -> close
        // respects HandleIoSync wire arrival order.
        let file_sync = dir.join("sync.bin");
        let sh = raw
            .open(
                p(&file_sync),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let first_buf = vec![b'A'; 32 * 1024];
        let second_buf = vec![b'B'; 32 * 1024];
        let mut e1 = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        e1.write_all(&first_buf).unwrap();
        let c1 = e1.finish().unwrap();
        let mut e2 = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        e2.write_all(&second_buf).unwrap();
        let c2 = e2.finish().unwrap();

        let (w1, w2, r3, c4) = tokio::join!(
            raw.extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&sh, 0, first_buf.len() as u32, &c1),
            ),
            raw.extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&sh, 0, second_buf.len() as u32, &c2),
            ),
            raw.extended(
                READ_DEFLATE_EXT,
                encode_read_deflate(&sh, 0, second_buf.len() as u32),
            ),
            raw.close(&sh),
        );
        assert!(matches!(
            w1.unwrap(),
            Packet::Status(ref st) if st.status_code == StatusCode::Ok
        ));
        assert!(matches!(
            w2.unwrap(),
            Packet::Status(ref st) if st.status_code == StatusCode::Ok
        ));
        match r3.unwrap() {
            Packet::ExtendedReply(er) => {
                let raw_len = u32::from_be_bytes(er.data[..4].try_into().unwrap()) as usize;
                assert_eq!(raw_len, second_buf.len());
                assert_eq!(er.data[4], 1);
                assert_eq!(
                    inflate_deflate_bounded(&er.data[5..], raw_len).unwrap(),
                    second_buf
                );
            }
            other => panic!("expected ExtendedReply from pipelined read-deflate, got {other:?}"),
        }
        c4.unwrap();
        assert_eq!(std::fs::read(&file_sync).unwrap(), second_buf);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn write_deflate_rejects_zip_bombs_and_corrupt_payloads() {
        use std::io::Write as _;

        let dir = tmp("deflate-zipbomb");
        let file = dir.join("target.bin");
        std::fs::write(&file, b"untouched").unwrap();

        let (a, b) = tokio::io::duplex(256 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));

        let raw = russh_sftp::client::RawSftpSession::new(a);
        raw.init().await.unwrap();
        let h = raw
            .open(
                p(&file),
                OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;

        // 1. Declared raw_len exceeding MAX_DEFLATE_RAW_LEN is rejected before allocation.
        let mut small_enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        small_enc.write_all(b"hi").unwrap();
        let small_comp = small_enc.finish().unwrap();
        let over_cap = raw
            .extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&h, 0, MAX_DEFLATE_RAW_LEN + 1, &small_comp),
            )
            .await
            .unwrap();
        assert!(matches!(
            over_cap,
            Packet::Status(ref st) if st.status_code == StatusCode::BadMessage
        ));

        // 2. Zip bomb: compressed stream expands to 512 KiB, but claims raw_len == 64.
        let bomb_plain = vec![0u8; 512 * 1024];
        let mut bomb_enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        bomb_enc.write_all(&bomb_plain).unwrap();
        let bomb_comp = bomb_enc.finish().unwrap();
        let bomb_rep = raw
            .extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&h, 0, 64, &bomb_comp),
            )
            .await
            .unwrap();
        assert!(matches!(
            bomb_rep,
            Packet::Status(ref st) if st.status_code == StatusCode::BadMessage
        ));

        // 3. Under-sized stream: claims raw_len == 1000, expands only to 2 bytes.
        let under_rep = raw
            .extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&h, 0, 1000, &small_comp),
            )
            .await
            .unwrap();
        assert!(matches!(
            under_rep,
            Packet::Status(ref st) if st.status_code == StatusCode::BadMessage
        ));

        // 4. Corrupt deflate bytes.
        let bad_rep = raw
            .extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&h, 0, 16, &[0xff, 0x00, 0xaa, 0x55]),
            )
            .await
            .unwrap();
        assert!(matches!(
            bad_rep,
            Packet::Status(ref st) if st.status_code == StatusCode::BadMessage
        ));

        raw.close(&h).await.unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"untouched");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn read_only_mode_allows_read_deflate_and_rejects_write_deflate() {
        use std::io::Write as _;

        let dir = tmp("deflate-readonly");
        let file = dir.join("ro.txt");
        let content = vec![b'Z'; 4096];
        std::fs::write(&file, &content).unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve_with_options(
            r,
            w,
            ServeOptions {
                read_only: true,
                ..Default::default()
            },
        ));

        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert!(
            !ver.extensions.contains_key(WRITE_DEFLATE_EXT),
            "read-only mode must not advertise write-deflate"
        );
        assert_eq!(
            ver.extensions.get(READ_DEFLATE_EXT).map(String::as_str),
            Some("1"),
            "read-only mode must still advertise read-deflate"
        );

        let rh = raw
            .open(p(&file), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;

        // read-deflate succeeds in read-only mode.
        let r_rep = raw
            .extended(
                READ_DEFLATE_EXT,
                encode_read_deflate(&rh, 0, content.len() as u32),
            )
            .await
            .unwrap();
        match r_rep {
            Packet::ExtendedReply(er) => {
                let raw_len = u32::from_be_bytes(er.data[..4].try_into().unwrap()) as usize;
                assert_eq!(raw_len, content.len());
                assert_eq!(er.data[4], 1);
                assert_eq!(
                    inflate_deflate_bounded(&er.data[5..], raw_len).unwrap(),
                    content
                );
            }
            other => panic!("expected ExtendedReply from read-deflate, got {other:?}"),
        }

        // write-deflate MUST be rejected with PermissionDenied in read-only mode.
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"overwrite!").unwrap();
        let comp = enc.finish().unwrap();
        let w_rep = raw
            .extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&rh, 0, 10, &comp),
            )
            .await
            .unwrap();
        assert!(matches!(
            w_rep,
            Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied
        ));

        raw.close(&rh).await.unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), content);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn constrained_scaling_limits_match_v72_spec() {
        assert_eq!(sftp_max_inflight(false), 64);
        assert_eq!(sftp_max_inflight(true), 16);
        assert_eq!(sftp_max_blocking_threads(false), 16);
        assert_eq!(sftp_max_blocking_threads(true), 4);
    }

    #[tokio::test]
    async fn hash_handle_reads_pinned_fd_directly_and_catches_external_staged_mutation() {
        use std::io::{Seek as _, SeekFrom, Write as _};

        let dir = tmp("direct-fd-hash-handle");
        let (a, b) = tokio::io::duplex(512 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));

        let raw = Arc::new(russh_sftp::client::RawSftpSession::new(a));
        raw.init().await.unwrap();

        let encode_hash_handle = |handle: &str, off: u64, len: u64| {
            let mut req = Vec::with_capacity(20 + handle.len());
            req.extend_from_slice(&(handle.len() as u32).to_be_bytes());
            req.extend_from_slice(handle.as_bytes());
            req.extend_from_slice(&off.to_be_bytes());
            req.extend_from_slice(&len.to_be_bytes());
            req
        };

        // 1. Fresh sequential upload (mixing plain WRITE and WRITE_DEFLATE) hashes accurately.
        let seq_path = dir.join("seq.bin");
        let seq_h = raw
            .open(
                p(&seq_path),
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let part1 = vec![b'A'; 64 * 1024];
        let part2 = vec![b'B'; 64 * 1024];
        let part3 = vec![b'C'; 32 * 1024 + 17];
        let mut full = Vec::with_capacity(part1.len() + part2.len() + part3.len());
        full.extend_from_slice(&part1);
        full.extend_from_slice(&part2);
        full.extend_from_slice(&part3);

        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&part2).unwrap();
        let part2_comp = enc.finish().unwrap();

        let (w1, w2, w3) = tokio::join!(
            raw.write(&seq_h, 0, part1.clone()),
            raw.extended(
                WRITE_DEFLATE_EXT,
                encode_write_deflate(&seq_h, part1.len() as u64, part2.len() as u32, &part2_comp),
            ),
            raw.write(&seq_h, (part1.len() + part2.len()) as u64, part3.clone()),
        );
        w1.unwrap();
        assert!(matches!(
            w2.unwrap(),
            Packet::Status(ref st) if st.status_code == StatusCode::Ok
        ));
        w3.unwrap();

        let expected_seq = ring::digest::digest(&ring::digest::SHA256, &full);
        let rep = raw
            .extended(HASH_HANDLE_EXT, encode_hash_handle(&seq_h, 0, full.len() as u64))
            .await
            .unwrap();
        assert!(
            matches!(rep, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_seq.as_ref()),
            "sequential upload SHA-256 mismatch: {rep:?}"
        );

        // 2. External concurrent / second-fd write mutating bytes in-place (same size, nlink == 1)
        //    MUST ALWAYS be caught by `hash-handle@meshharbor.net` before commit!
        {
            let mut ext_f = std::fs::OpenOptions::new()
                .write(true)
                .open(&seq_path)
                .unwrap();
            ext_f.seek(SeekFrom::Start(4096)).unwrap();
            ext_f.write_all(b"TAMPERED-EXT-FD!").unwrap();
            ext_f.sync_all().unwrap();
        }
        let mut tampered = full.clone();
        tampered[4096..4096 + 16].copy_from_slice(b"TAMPERED-EXT-FD!");
        let expected_tampered = ring::digest::digest(&ring::digest::SHA256, &tampered);
        assert_ne!(expected_tampered.as_ref(), expected_seq.as_ref());

        let rep_after_tamper = raw
            .extended(HASH_HANDLE_EXT, encode_hash_handle(&seq_h, 0, full.len() as u64))
            .await
            .unwrap();
        assert!(
            matches!(
                rep_after_tamper,
                Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_tampered.as_ref()
            ),
            "hash-handle MUST detect external second-fd modification to staged file: {rep_after_tamper:?}"
        );

        // 3. Truncating via fsetstat(size) hashes the exact truncated on-disk bytes.
        let trunc_len = 50_000u64;
        raw.fsetstat(
            &seq_h,
            FileAttributes {
                size: Some(trunc_len),
                ..FileAttributes::empty()
            },
        )
        .await
        .unwrap();
        let rep_trunc = raw
            .extended(HASH_HANDLE_EXT, encode_hash_handle(&seq_h, 0, trunc_len))
            .await
            .unwrap();
        let expected_trunc = ring::digest::digest(&ring::digest::SHA256, &tampered[..trunc_len as usize]);
        assert!(
            matches!(rep_trunc, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_trunc.as_ref()),
            "truncated SHA-256 mismatch: {rep_trunc:?}"
        );
        raw.close(&seq_h).await.unwrap();

        // 4. Out-of-order writes hash accurately from the pinned fd.
        let ooo_path = dir.join("ooo.bin");
        let ooo_h = raw
            .open(
                p(&ooo_path),
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        raw.write(&ooo_h, 8192, vec![0x22; 8192]).await.unwrap();
        raw.write(&ooo_h, 0, vec![0x11; 8192]).await.unwrap();
        let mut expected_ooo_bytes = vec![0x11; 8192];
        expected_ooo_bytes.extend_from_slice(&vec![0x22; 8192]);
        let expected_ooo = ring::digest::digest(&ring::digest::SHA256, &expected_ooo_bytes);
        let rep_ooo = raw
            .extended(HASH_HANDLE_EXT, encode_hash_handle(&ooo_h, 0, 16384))
            .await
            .unwrap();
        assert!(
            matches!(rep_ooo, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_ooo.as_ref()),
            "out-of-order SHA-256 mismatch: {rep_ooo:?}"
        );
        raw.close(&ooo_h).await.unwrap();

        // 5. Resumed non-empty file hashes accurately from the pinned fd.
        let res_path = dir.join("resumed.bin");
        std::fs::write(&res_path, b"PREFIX-").unwrap();
        let res_h = raw
            .open(
                p(&res_path),
                OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        raw.write(&res_h, 7, b"SUFFIX".to_vec()).await.unwrap();
        let expected_res = ring::digest::digest(&ring::digest::SHA256, b"PREFIX-SUFFIX");
        let rep_res = raw
            .extended(HASH_HANDLE_EXT, encode_hash_handle(&res_h, 0, 13))
            .await
            .unwrap();
        assert!(
            matches!(rep_res, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_res.as_ref()),
            "resumed SHA-256 mismatch: {rep_res:?}"
        );
        raw.close(&res_h).await.unwrap();

        std::fs::remove_dir_all(dir).unwrap();
    }

    fn encode_bulk_req(op: u8, handle: &str, offset: u64, len: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(21 + handle.len());
        out.push(op);
        out.extend_from_slice(&(handle.len() as u32).to_be_bytes());
        out.extend_from_slice(handle.as_bytes());
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out
    }

    fn parse_bulk_reply(data: &[u8]) -> (u16, [u8; 32], u64) {
        assert_eq!(data.len(), 42);
        let port = u16::from_be_bytes([data[0], data[1]]);
        let mut token = [0u8; 32];
        token.copy_from_slice(&data[2..34]);
        let transfer_len = u64::from_be_bytes(data[34..42].try_into().unwrap());
        (port, token, transfer_len)
    }

    #[test]
    fn bulk_overlay_ip_validation_enforces_cgnat_ula_and_same_family() {
        let ov4_a: IpAddr = "100.65.72.1".parse().unwrap();
        let ov4_b: IpAddr = "100.127.255.254".parse().unwrap();
        let ov4_mapped: IpAddr = "::ffff:100.65.72.9".parse().unwrap();
        let ov6_a: IpAddr = "fd72:6f6f:6d6c::6441:4801".parse().unwrap();
        let ov6_b: IpAddr = "fd72:6f6f:6d6c::6441:4802".parse().unwrap();

        assert_eq!(
            validate_overlay_bulk_pair(ov4_a, ov4_b),
            Some((ov4_a, ov4_b))
        );
        assert_eq!(
            validate_overlay_bulk_pair(ov4_a, ov4_mapped),
            Some((ov4_a, "100.65.72.9".parse().unwrap()))
        );
        assert_eq!(
            validate_overlay_bulk_pair(ov6_a, ov6_b),
            Some((ov6_a, ov6_b))
        );

        // Family mismatch rejected.
        assert_eq!(validate_overlay_bulk_pair(ov4_a, ov6_b), None);
        // Unspecified, loopback, LAN, public, wrong ULA rejected.
        for bad in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "::1",
            "192.168.1.10",
            "10.0.0.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "fd00::1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!is_valid_overlay_ip(ip), "must reject {bad}");
            assert_eq!(validate_overlay_bulk_pair(ip, ov4_b), None);
            assert_eq!(validate_overlay_bulk_pair(ov4_a, ip), None);
        }
    }

    #[tokio::test]
    async fn bulk_channel_download_upload_security_and_cancel() {
        let dir = tmp("bulk-channel");
        let src_path = dir.join("source.bin");
        let dst_path = dir.join("uploaded.bin");
        let mut payload = vec![0u8; 1_200_000];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8;
        }
        std::fs::write(&src_path, &payload).unwrap();

        // 1. Without bulk IPs configured, extension is NOT advertised and returns OpUnsupported.
        let (a0, b0) = tokio::io::duplex(64 * 1024);
        let (r0, w0) = tokio::io::split(b0);
        tokio::spawn(serve_with_options(r0, w0, ServeOptions::default()));
        let raw0 = russh_sftp::client::RawSftpSession::new(a0);
        let ver0 = raw0.init().await.unwrap();
        assert!(!ver0.extensions.contains_key(BULK_CHANNEL_EXT));
        let h0 = raw0
            .open(p(&src_path), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;
        let rep0 = raw0
            .extended(BULK_CHANNEL_EXT, encode_bulk_req(BULK_OP_DOWNLOAD, &h0, 0, 1024))
            .await
            .unwrap();
        assert!(matches!(
            rep0,
            Packet::Status(ref st) if st.status_code == StatusCode::OpUnsupported
        ));
        drop(raw0);

        // 2. With loopback test pair configured, bulk-channel is advertised and streams
        //    both Download and Upload with exact SHA-256 trailers & HandleIoSync ordering.
        let loop_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        let server_task = tokio::spawn(serve_with_options(
            r,
            w,
            ServeOptions {
                read_only: false,
                bulk_bind_ip: Some(loop_ip),
                bulk_peer_ip: Some(loop_ip),
                ..Default::default()
            },
        ));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(BULK_CHANNEL_EXT).map(String::as_str),
            Some("1")
        );

        // 2a. Download with range clamped to file size (requesting past EOF clamps transfer_len).
        let rh = raw
            .open(p(&src_path), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;
        let offset = 12345u64;
        let expected_slice = &payload[offset as usize..];
        let rep_dl = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_DOWNLOAD, &rh, offset, payload.len() as u64 * 2),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er_dl) = rep_dl else {
            panic!("expected ExtendedReply for download, got {rep_dl:?}");
        };
        let (port, token, transfer_len) = parse_bulk_reply(&er_dl.data);
        assert_eq!(transfer_len, expected_slice.len() as u64);

        let mut sock = tokio::net::TcpStream::connect((loop_ip, port))
            .await
            .unwrap();
        sock.write_all(&token).await.unwrap();
        let mut got = vec![0u8; transfer_len as usize];
        sock.read_exact(&mut got).await.unwrap();
        let mut trailer = [0u8; 41];
        sock.read_exact(&mut trailer).await.unwrap();
        assert_eq!(trailer[0], BULK_STATUS_OK);
        assert_eq!(
            u64::from_be_bytes(trailer[1..9].try_into().unwrap()),
            transfer_len
        );
        let expect_sha = ring::digest::digest(&ring::digest::SHA256, expected_slice);
        assert_eq!(&trailer[9..41], expect_sha.as_ref());
        assert_eq!(got, expected_slice);

        // 2b. Wrong token is rejected immediately with 0 bytes returned.
        let rep_bad = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_DOWNLOAD, &rh, 0, 4096),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er_bad) = rep_bad else {
            panic!("expected ExtendedReply, got {rep_bad:?}");
        };
        let (bad_port, mut wrong_token, _) = parse_bulk_reply(&er_bad.data);
        wrong_token[0] ^= 0xff;
        let mut bad_sock = tokio::net::TcpStream::connect((loop_ip, bad_port))
            .await
            .unwrap();
        bad_sock.write_all(&wrong_token).await.unwrap();
        let mut probe = Vec::new();
        bad_sock.read_to_end(&mut probe).await.unwrap();
        assert!(probe.is_empty(), "wrong token must close without sending data");

        // 2c. Upload on read-only handle is rejected with PermissionDenied.
        let rep_ro_up = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &rh, 0, 4096),
            )
            .await
            .unwrap();
        assert!(matches!(
            rep_ro_up,
            Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied
        ));
        raw.close(&rh).await.unwrap();

        // 2d. Append-only handle rejects bulk upload with PermissionDenied.
        let app_path = dir.join("append.bin");
        let ah = raw
            .open(
                p(&app_path),
                OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::APPEND,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let rep_app = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &ah, 0, 4096),
            )
            .await
            .unwrap();
        assert!(matches!(
            rep_app,
            Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied
        ));
        raw.close(&ah).await.unwrap();

        // 2e. Bulk upload + HandleIoSync ordering: immediate hash-handle sees exact uploaded bytes.
        let wh = raw
            .open(
                p(&dst_path),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let rep_up = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &wh, 0, payload.len() as u64),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er_up) = rep_up else {
            panic!("expected ExtendedReply for upload, got {rep_up:?}");
        };
        let (up_port, up_token, up_len) = parse_bulk_reply(&er_up.data);
        assert_eq!(up_len, payload.len() as u64);
        let mut up_sock = tokio::net::TcpStream::connect((loop_ip, up_port))
            .await
            .unwrap();
        up_sock.write_all(&up_token).await.unwrap();
        up_sock.write_all(&payload).await.unwrap();
        up_sock.shutdown().await.unwrap();
        let mut ack = [0u8; 41];
        up_sock.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], BULK_STATUS_OK);
        assert_eq!(
            u64::from_be_bytes(ack[1..9].try_into().unwrap()),
            payload.len() as u64
        );
        let whole_sha = ring::digest::digest(&ring::digest::SHA256, &payload);
        assert_eq!(&ack[9..41], whole_sha.as_ref());

        // Verify disk contents & hash-handle match byte-for-byte.
        let mut hh_req = Vec::new();
        hh_req.extend_from_slice(&(wh.len() as u32).to_be_bytes());
        hh_req.extend_from_slice(wh.as_bytes());
        hh_req.extend_from_slice(&0u64.to_be_bytes());
        hh_req.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        let hh_rep = raw.extended(HASH_HANDLE_EXT, hh_req).await.unwrap();
        assert!(matches!(
            hh_rep,
            Packet::ExtendedReply(ref er) if er.data.as_slice() == whole_sha.as_ref()
        ));

        // 2f. Unaccepted listener tears down promptly when SFTP session disconnects.
        let rep_orphan = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_DOWNLOAD, &wh, 0, 4096),
            )
            .await
            .unwrap();
        assert!(matches!(rep_orphan, Packet::ExtendedReply(_)));
        drop(raw);
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("disconnecting SFTP must cancel pending bulk listeners immediately")
            .unwrap();

        // 3. Read-only session rejects bulk Upload with PermissionDenied while permitting Download.
        let (ar, br) = tokio::io::duplex(64 * 1024);
        let (rr, wr) = tokio::io::split(br);
        tokio::spawn(serve_with_options(
            rr,
            wr,
            ServeOptions {
                read_only: true,
                bulk_bind_ip: Some(loop_ip),
                bulk_peer_ip: Some(loop_ip),
                ..Default::default()
            },
        ));
        let raw_ro = russh_sftp::client::RawSftpSession::new(ar);
        let ver_ro = raw_ro.init().await.unwrap();
        assert_eq!(
            ver_ro.extensions.get(BULK_CHANNEL_EXT).map(String::as_str),
            Some("1")
        );
        let h_ro = raw_ro
            .open(p(&src_path), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;
        let rep_ro_deny = raw_ro
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &h_ro, 0, 1024),
            )
            .await
            .unwrap();
        assert!(matches!(
            rep_ro_deny,
            Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied
        ));
        let rep_ro_dl = raw_ro
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_DOWNLOAD, &h_ro, 0, 1024),
            )
            .await
            .unwrap();
        assert!(matches!(rep_ro_dl, Packet::ExtendedReply(_)));
        drop(raw_ro);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn bulk_channel_fallback_sftp_op_cancels_pre_accept_listener_without_stall() {
        let dir = tmp("bulk-fallback-cancel");
        let file_path = dir.join("fallback.bin");
        let loop_ip: IpAddr = "127.0.0.1".parse().unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve_with_options(
            r,
            w,
            ServeOptions {
                read_only: false,
                bulk_bind_ip: Some(loop_ip),
                bulk_peer_ip: Some(loop_ip),
                ..Default::default()
            },
        ));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        raw.init().await.unwrap();

        // 1. Open writable handle, start a bulk upload without connecting to its TCP port
        //    (simulating firewall DROP), then immediately fall back to regular SFTP Write
        //    on the same overlapping range: must complete immediately (<1s), not stall 5s!
        let wh = raw
            .open(
                p(&file_path),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let rep_up = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &wh, 0, 65_536),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er_up) = rep_up else {
            panic!("expected ExtendedReply for bulk upload, got {rep_up:?}");
        };
        let (up_port, _, _) = parse_bulk_reply(&er_up.data);

        let fallback_payload = b"immediate-sftp-write-after-firewall-drop".to_vec();
        let started_w = std::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(1),
            raw.write(&wh, 0, fallback_payload.clone()),
        )
        .await
        .expect("fallback SFTP Write must cancel pending bulk accept immediately without stalling")
        .unwrap();
        assert!(
            started_w.elapsed() < Duration::from_secs(1),
            "fallback SFTP Write took {:?}, expected immediate release",
            started_w.elapsed()
        );
        // The cancelled pre-accept listener must no longer accept TCP connections.
        assert!(
            tokio::net::TcpStream::connect((loop_ip, up_port))
                .await
                .is_err(),
            "cancelled bulk upload listener must be closed"
        );

        // 2. Same check for bulk download followed by immediate SFTP Read + Close on same handle.
        let rep_dl = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_DOWNLOAD, &wh, 0, fallback_payload.len() as u64),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er_dl) = rep_dl else {
            panic!("expected ExtendedReply for bulk download, got {rep_dl:?}");
        };
        let (dl_port, _, _) = parse_bulk_reply(&er_dl.data);

        let started_r = std::time::Instant::now();
        let got = tokio::time::timeout(
            Duration::from_secs(1),
            raw.read(&wh, 0, fallback_payload.len() as u32),
        )
        .await
        .expect("fallback SFTP Read must cancel pending bulk accept immediately without stalling")
        .unwrap()
        .data;
        assert_eq!(got, fallback_payload);
        assert!(started_r.elapsed() < Duration::from_secs(1));
        assert!(
            tokio::net::TcpStream::connect((loop_ip, dl_port))
                .await
                .is_err(),
            "cancelled bulk download listener must be closed"
        );

        // 3. Unaccepted bulk upload followed immediately by Close must also finish immediately (<1s).
        let rep_up2 = raw
            .extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &wh, 0, 4096),
            )
            .await
            .unwrap();
        assert!(matches!(rep_up2, Packet::ExtendedReply(_)));
        tokio::time::timeout(Duration::from_secs(1), raw.close(&wh))
            .await
            .expect("Close must cancel pending pre-accept bulk listener immediately")
            .unwrap();

        drop(raw);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn kwg_bulk_pair_validation_enforces_distinct_100_126_ipv4() {
        let a: IpAddr = "100.126.0.7".parse().unwrap();
        let b: IpAddr = "100.126.0.8".parse().unwrap();
        let ov: IpAddr = "100.65.0.7".parse().unwrap();
        let vip: IpAddr = "100.127.0.1".parse().unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let pub_ip: IpAddr = "203.0.113.10".parse().unwrap();

        assert_eq!(validate_kwg_bulk_pair(a, b), Some((a, b)));
        assert_eq!(validate_kwg_bulk_pair(a, a), None);
        assert_eq!(validate_kwg_bulk_pair(ov, b), None);
        assert_eq!(validate_kwg_bulk_pair(a, vip), None);
        assert_eq!(validate_kwg_bulk_pair(lo, lo), None);
        assert_eq!(validate_kwg_bulk_pair(pub_ip, b), None);
    }

    #[tokio::test]
    async fn bulk_channel_v2_roundtrip_carries_explicit_ip_and_cancels_on_v1_fallback() {
        let dir = tmp("bulk-v2-roundtrip");
        let src_path = dir.join("src.bin");
        let dst_path = dir.join("dst.bin");
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 37 + 13) % 251) as u8).collect();
        std::fs::write(&src_path, &payload).unwrap();

        let loop_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let kwg_ifname = if cfg!(target_os = "linux") {
            Some("lo".to_owned())
        } else {
            None
        };
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        let server_task = tokio::spawn(serve_with_options(
            r,
            w,
            ServeOptions {
                read_only: false,
                bulk_bind_ip: Some(loop_ip),
                bulk_peer_ip: Some(loop_ip),
                bulk_kwg_ifname: kwg_ifname,
                bulk_kwg_bind_ip: Some(loop_ip),
                bulk_kwg_peer_ip: Some(loop_ip),
                ..Default::default()
            },
        ));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(ver.extensions.get(BULK_CHANNEL_EXT).map(String::as_str), Some("1"));
        assert_eq!(ver.extensions.get(BULK_CHANNEL_V2_EXT).map(String::as_str), Some("1"));

        // 1. Download over v2 and verify exact 47-byte reply format (`port || token || len || 4 || ip`).
        let rh = raw
            .open(p(&src_path), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;
        let rep = raw
            .extended(
                BULK_CHANNEL_V2_EXT,
                encode_bulk_req(BULK_OP_DOWNLOAD, &rh, 0, payload.len() as u64),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er) = rep else {
            panic!("expected ExtendedReply for v2 download, got {rep:?}");
        };
        assert_eq!(er.data.len(), 47);
        let port = u16::from_be_bytes([er.data[0], er.data[1]]);
        let mut token = [0u8; 32];
        token.copy_from_slice(&er.data[2..34]);
        let transfer_len = u64::from_be_bytes(er.data[34..42].try_into().unwrap());
        assert_eq!(transfer_len, payload.len() as u64);
        assert_eq!(er.data[42], 4);
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(
            er.data[43],
            er.data[44],
            er.data[45],
            er.data[46],
        ));
        assert_eq!(ip, loop_ip);

        let mut stream = {
            #[cfg(target_os = "linux")]
            {
                let sock = tokio::net::TcpSocket::new_v4().unwrap();
                sock.bind_device(Some(b"lo")).unwrap();
                sock.bind(SocketAddr::new(loop_ip, 0)).unwrap();
                sock.connect(SocketAddr::new(ip, port)).await.unwrap()
            }
            #[cfg(not(target_os = "linux"))]
            {
                tokio::net::TcpStream::connect((ip, port)).await.unwrap()
            }
        };
        stream.write_all(&token).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await.unwrap();
        let mut trailer = [0u8; 41];
        stream.read_exact(&mut trailer).await.unwrap();
        assert_eq!(trailer[0], BULK_STATUS_OK);
        assert_eq!(got, payload);
        raw.close(&rh).await.unwrap();

        // 2. Unaccepted v2 upload followed immediately by v1 fallback on the same handle/range
        //    must cancel the pre-accept v2 listener immediately (<1s) and let v1 upload succeed!
        let wh = raw
            .open(
                p(&dst_path),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let rep_v2 = raw
            .extended(
                BULK_CHANNEL_V2_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &wh, 0, payload.len() as u64),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er_v2) = rep_v2 else {
            panic!("expected ExtendedReply for v2 upload");
        };
        assert_eq!(er_v2.data.len(), 47);

        let started = std::time::Instant::now();
        let rep_v1 = tokio::time::timeout(
            Duration::from_secs(1),
            raw.extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &wh, 0, payload.len() as u64),
            ),
        )
        .await
        .expect("v1 fallback after unaccepted v2 must not stall")
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        let Packet::ExtendedReply(er_v1) = rep_v1 else {
            panic!("expected ExtendedReply for v1 upload fallback");
        };
        assert_eq!(er_v1.data.len(), 42);
        let (v1_port, v1_tok, v1_len) = parse_bulk_reply(&er_v1.data);
        assert_eq!(v1_len, payload.len() as u64);
        let mut up_stream = tokio::net::TcpStream::connect((loop_ip, v1_port)).await.unwrap();
        up_stream.write_all(&v1_tok).await.unwrap();
        up_stream.write_all(&payload).await.unwrap();
        up_stream.shutdown().await.unwrap();
        let mut ack = [0u8; 41];
        up_stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], BULK_STATUS_OK);
        raw.close(&wh).await.unwrap();
        assert_eq!(std::fs::read(&dst_path).unwrap(), payload);

        // 3. Accepted & token-verified zero-byte v2 upload stalled before first payload byte
        //    must STILL be cancelled immediately (<1s, NOT 60s) when an inline v1 fallback
        //    requests the exact same handle/range!
        let dst2_path = dir.join("dst_accepted_stall.bin");
        let wh2 = raw
            .open(
                p(&dst2_path),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        let rep_v2_acc = raw
            .extended(
                BULK_CHANNEL_V2_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &wh2, 0, payload.len() as u64),
            )
            .await
            .unwrap();
        let Packet::ExtendedReply(er_v2_acc) = rep_v2_acc else {
            panic!("expected ExtendedReply for accepted v2 upload");
        };
        let (v2_acc_port, v2_acc_tok, v2_acc_len) = parse_bulk_reply(&er_v2_acc.data[..42]);
        assert_eq!(v2_acc_len, payload.len() as u64);

        // Connect TCP AND send the valid 32-byte token so server accepts & verifies token,
        // then hold the socket open silently without writing any payload bytes!
        let mut stalled_v2_sock = {
            #[cfg(target_os = "linux")]
            {
                let sock = tokio::net::TcpSocket::new_v4().unwrap();
                sock.bind_device(Some(b"lo")).unwrap();
                sock.bind(SocketAddr::new(loop_ip, 0)).unwrap();
                sock.connect(SocketAddr::new(loop_ip, v2_acc_port)).await.unwrap()
            }
            #[cfg(not(target_os = "linux"))]
            {
                tokio::net::TcpStream::connect((loop_ip, v2_acc_port))
                    .await
                    .unwrap()
            }
        };
        stalled_v2_sock.write_all(&v2_acc_tok).await.unwrap();
        stalled_v2_sock.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let started_v1 = std::time::Instant::now();
        let rep_v1_after_acc = tokio::time::timeout(
            Duration::from_secs(1),
            raw.extended(
                BULK_CHANNEL_EXT,
                encode_bulk_req(BULK_OP_UPLOAD, &wh2, 0, payload.len() as u64),
            ),
        )
        .await
        .expect("v1 fallback after accepted zero-byte v2 upload must not stall behind range lock")
        .unwrap();
        assert!(started_v1.elapsed() < Duration::from_secs(1));
        let Packet::ExtendedReply(er_v1_after_acc) = rep_v1_after_acc else {
            panic!("expected ExtendedReply for v1 upload fallback");
        };
        let (v1_port2, v1_tok2, v1_len2) = parse_bulk_reply(&er_v1_after_acc.data);
        assert_eq!(v1_len2, payload.len() as u64);
        let mut up_stream2 = tokio::net::TcpStream::connect((loop_ip, v1_port2))
            .await
            .unwrap();
        up_stream2.write_all(&v1_tok2).await.unwrap();
        up_stream2.write_all(&payload).await.unwrap();
        up_stream2.shutdown().await.unwrap();
        let mut ack2 = [0u8; 41];
        up_stream2.read_exact(&mut ack2).await.unwrap();
        assert_eq!(ack2[0], BULK_STATUS_OK);
        drop(stalled_v2_sock);
        raw.close(&wh2).await.unwrap();
        assert_eq!(std::fs::read(&dst2_path).unwrap(), payload);

        drop(raw);
        let _ = server_task.await;

        // 4. On Linux, server-side v2 MUST refuse advertising without `bulk_kwg_ifname`
        //    and MUST fail `open_bulk_channel_v2` cleanly when `SO_BINDTODEVICE` fails
        //    (e.g. missing `mh-kwg-noexist0`) so the client silently falls back to v1!
        #[cfg(target_os = "linux")]
        {
            let (an, bn) = tokio::io::duplex(64 * 1024);
            let (rn, wn) = tokio::io::split(bn);
            let srv_no_if = tokio::spawn(serve_with_options(
                rn,
                wn,
                ServeOptions {
                    read_only: false,
                    bulk_bind_ip: Some(loop_ip),
                    bulk_peer_ip: Some(loop_ip),
                    bulk_kwg_ifname: None,
                    bulk_kwg_bind_ip: Some(loop_ip),
                    bulk_kwg_peer_ip: Some(loop_ip),
                    ..Default::default()
                },
            ));
            let raw_no_if = russh_sftp::client::RawSftpSession::new(an);
            let ver_no_if = raw_no_if.init().await.unwrap();
            assert_eq!(
                ver_no_if.extensions.get(BULK_CHANNEL_EXT).map(String::as_str),
                Some("1")
            );
            assert!(
                !ver_no_if.extensions.contains_key(BULK_CHANNEL_V2_EXT),
                "server must not advertise bulk-channel-v2 on Linux without bulk_kwg_ifname"
            );
            drop(raw_no_if);
            let _ = srv_no_if.await;

            let (ab, bb) = tokio::io::duplex(64 * 1024);
            let (rb, wb) = tokio::io::split(bb);
            let srv_bad_if = tokio::spawn(serve_with_options(
                rb,
                wb,
                ServeOptions {
                    read_only: false,
                    bulk_bind_ip: Some(loop_ip),
                    bulk_peer_ip: Some(loop_ip),
                    bulk_kwg_ifname: Some("mh-kwg-noexist0".into()),
                    bulk_kwg_bind_ip: Some(loop_ip),
                    bulk_kwg_peer_ip: Some(loop_ip),
                    ..Default::default()
                },
            ));
            let raw_bad_if = russh_sftp::client::RawSftpSession::new(ab);
            let _ = raw_bad_if.init().await.unwrap();
            let rh_bad = raw_bad_if
                .open(p(&src_path), OpenFlags::READ, FileAttributes::empty())
                .await
                .unwrap()
                .handle;
            let rep_bad = raw_bad_if
                .extended(
                    BULK_CHANNEL_V2_EXT,
                    encode_bulk_req(BULK_OP_DOWNLOAD, &rh_bad, 0, payload.len() as u64),
                )
                .await
                .unwrap();
            assert!(
                matches!(rep_bad, Packet::Status(ref st) if st.status_code != StatusCode::Ok),
                "SO_BINDTODEVICE failure on missing KWG device must fail open_bulk_channel_v2 cleanly; got {rep_bad:?}"
            );
            raw_bad_if.close(&rh_bad).await.unwrap();
            drop(raw_bad_if);
            let _ = srv_bad_if.await;
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn bulk_v3_extension_advertised_only_when_parent_broker_authorized_and_not_contained() {
        use crate::bulk_v3_broker::{
            DestTrunkAcceptorHub, clear_receive_only_containment, engage_receive_only_containment,
            lock_test_containment, spawn_dest_parent_broker,
        };
        use meshharbor_remote_control::signaling::{BULK_V3_MAX_LEASE_TTL_SECS, BulkV3Grant};

        let _guard = lock_test_containment().await;
        clear_receive_only_containment();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let grant = BulkV3Grant {
            tenant_id: "org-sftp-v3".into(),
            source_device_id: "src".into(),
            destination_device_id: "dst".into(),
            source_node_id: Some("hyonix-hk".into()),
            destination_node_id: Some("hyonix-la".into()),
            service_tag: "mh.cp.v3".into(),
            max_lanes: 4,
            policy_epoch: 1,
            issued_at_unix: now - 1,
            expires_at_unix: now + 25,
            lease_ttl_secs: BULK_V3_MAX_LEASE_TTL_SECS,
            grant_token: "grant-tok".into(),
        };

        let hub = Arc::new(DestTrunkAcceptorHub::new_default().with_test_trunk_capable(true));
        let cancel = tokio_util::sync::CancellationToken::new();
        let handle = spawn_dest_parent_broker(
            hub,
            "ssh-grant-sftp-v3".into(),
            grant,
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("broker started");

        // 1. Authorized parent broker -> SFTP advertises bulk-channel-v3@meshharbor.net
        {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let (r, w) = tokio::io::split(b);
            let srv = tokio::spawn(serve_with_options(
                r,
                w,
                ServeOptions {
                    bulk_v3_broker: Some((handle.addr, handle.secret.clone(), handle.max_lanes)),
                    ..Default::default()
                },
            ));
            let raw = russh_sftp::client::RawSftpSession::new(a);
            let ver = raw.init().await.unwrap();
            assert_eq!(
                ver.extensions.get(BULK_CHANNEL_V3_EXT).map(String::as_str),
                Some("1")
            );
            drop(raw);
            let _ = srv.await;
        }

        // 2. ReceiveOnly containment active -> SFTP MUST NOT advertise bulk-channel-v3@meshharbor.net!
        engage_receive_only_containment();
        {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let (r, w) = tokio::io::split(b);
            let srv = tokio::spawn(serve_with_options(
                r,
                w,
                ServeOptions {
                    bulk_v3_broker: Some((handle.addr, handle.secret.clone(), handle.max_lanes)),
                    ..Default::default()
                },
            ));
            let raw = russh_sftp::client::RawSftpSession::new(a);
            let ver = raw.init().await.unwrap();
            assert!(
                !ver.extensions.contains_key(BULK_CHANNEL_V3_EXT),
                "contained host must NEVER advertise bulk-channel-v3@meshharbor.net"
            );
            drop(raw);
            let _ = srv.await;
        }
        clear_receive_only_containment();
        cancel.cancel();
    }

    #[tokio::test]
    async fn v3_active_write_owner_blocks_ordinary_sftp_mutations_until_released() {
        use crate::sftp_bulk_v3::{ActualFileIdentity, BulkV3OwnerRegistry};
        use russh_sftp::protocol::{FileAttributes, Open, Remove, Rename, SetStat};

        let dir = tempfile::tempdir().unwrap();
        let stage_path = dir.path().join("v3-owned.part");
        let rename_dst = dir.path().join("should-not-rename.bin");
        std::fs::write(&stage_path, b"initial-staging-bytes").unwrap();
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&stage_path)
                .unwrap(),
        );
        let id = ActualFileIdentity::from_handle(&std_file, &stage_path).unwrap();
        let reg = Arc::new(BulkV3OwnerRegistry::new());
        let cancel = tokio_util::sync::CancellationToken::new();

        // Claim exclusive V3 write ownership on `stage_path`!
        let guard = reg.try_claim_write(id.clone(), 42, cancel).unwrap();
        assert!(reg.is_write_owned(&id));

        let table = Arc::new(tokio::sync::Mutex::new(HandleTable::new()));
        let path_str = client_path(&stage_path);
        let dst_str = client_path(&rename_dst);

        // Open(WRITE) on active V3-owned staging inode -> PermissionDenied
        let open_resp = process_meta_packet(
            &table,
            &reg,
            None,
            false,
            Packet::Open(Open {
                id: 1,
                filename: path_str.clone(),
                pflags: OpenFlags::WRITE,
                attrs: FileAttributes::empty(),
            }),
        )
        .await;
        assert!(matches!(
            open_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        // SetStat on active V3-owned staging inode -> PermissionDenied
        let setstat_resp = process_meta_packet(
            &table,
            &reg,
            None,
            false,
            Packet::SetStat(SetStat {
                id: 2,
                path: path_str.clone(),
                attrs: FileAttributes {
                    size: Some(0),
                    ..FileAttributes::empty()
                },
            }),
        )
        .await;
        assert!(matches!(
            setstat_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        // Remove on active V3-owned staging inode -> PermissionDenied
        let remove_resp = process_meta_packet(
            &table,
            &reg,
            None,
            false,
            Packet::Remove(Remove {
                id: 3,
                filename: path_str.clone(),
            }),
        )
        .await;
        assert!(matches!(
            remove_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        // Rename on active V3-owned staging inode -> PermissionDenied
        let rename_resp = process_meta_packet(
            &table,
            &reg,
            None,
            false,
            Packet::Rename(Rename {
                id: 4,
                oldpath: path_str.clone(),
                newpath: dst_str,
            }),
        )
        .await;
        assert!(matches!(
            rename_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        // Handle-based guard helper matches active V3 write ownership (blocking Write/FSetStat/CommitHandle/V2)
        let open_entry = OpenFile {
            std_file: Arc::clone(&std_file),
            path: stage_path.clone(),
            readable: true,
            writable: true,
            append_only: false,
            io_sync: Arc::new(HandleIoSync::new()),
            #[cfg(windows)]
            win_io_lock: tokio::sync::Mutex::new(()),
            pending_bulk_accepts: std::sync::Mutex::new(Vec::new()),
            next_bulk_accept_id: std::sync::atomic::AtomicU64::new(0),
        };
        assert!(is_file_entry_v3_write_owned(&open_entry, &reg, None).await);
        assert_eq!(std::fs::read(&stage_path).unwrap(), b"initial-staging-bytes");

        // Releasing V3 write ownership restores normal SFTP operations cleanly!
        drop(guard);
        assert!(!is_file_entry_v3_write_owned(&open_entry, &reg, None).await);
        let ok_setstat = process_meta_packet(
            &table,
            &reg,
            None,
            false,
            Packet::SetStat(SetStat {
                id: 5,
                path: path_str,
                attrs: FileAttributes {
                    size: Some(7),
                    ..FileAttributes::empty()
                },
            }),
        )
        .await;
        assert!(matches!(ok_setstat, Packet::Status(s) if s.status_code == StatusCode::Ok));
        assert_eq!(std::fs::read(&stage_path).unwrap(), b"initial");
    }

    #[tokio::test]
    async fn cross_session_v3_write_owner_blocks_ordinary_sftp_mutations_via_daemon_file_guard() {
        use crate::bulk_v3_broker::{
            DestBrokerClient, DestBrokerCmd, DestBrokerResponse, DestTrunkAcceptorHub,
            clear_receive_only_containment, lock_test_containment, spawn_dest_file_guard_broker,
            spawn_dest_parent_broker,
        };
        use crate::sftp_bulk_v3::{ActualFileIdentity, BulkV3OwnerRegistry};
        use meshharbor_remote_control::signaling::{BULK_V3_MAX_LEASE_TTL_SECS, BulkV3Grant};
        use russh_sftp::protocol::{FileAttributes, Open, Remove, Rename, SetStat};

        // P0-2: Session A claims daemon-wide V3 write ownership on `stage_path` via its parent
        // broker; an INDEPENDENT non-V3 SFTP Session B (with empty local `BulkV3OwnerRegistry`
        // and a read-only file-guard broker `max_lanes = 0`) MUST be blocked from mutating
        // `stage_path` until Session A releases ownership, AND MUST NOT advertise V3!
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        let dir = tempfile::tempdir().unwrap();
        let stage_path = dir.path().join("cross-session.part");
        let rename_dst = dir.path().join("cross-session-renamed.bin");
        std::fs::write(&stage_path, b"session-a-v3-staging").unwrap();
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&stage_path)
                .unwrap(),
        );
        let id = ActualFileIdentity::from_handle(&std_file, &stage_path).unwrap();
        let file_key = id.broker_key();

        let hub = Arc::new(DestTrunkAcceptorHub::new_default());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let grant_a = BulkV3Grant {
            tenant_id: "org-p02".into(),
            source_device_id: "dev-a".into(),
            destination_device_id: "dev-dst".into(),
            source_node_id: Some("hyonix-hk".into()),
            destination_node_id: Some("hyonix-la".into()),
            service_tag: "mh.cp.v3".into(),
            max_lanes: 4,
            policy_epoch: 1,
            issued_at_unix: now - 1,
            expires_at_unix: now + 25,
            lease_ttl_secs: BULK_V3_MAX_LEASE_TTL_SECS,
            grant_token: "grant-a-tok".into(),
        };
        let cancel_a = tokio_util::sync::CancellationToken::new();
        let broker_a = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-p02-a".into(),
            grant_a,
            cancel_a.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("session A broker spawned");
        let cli_a = DestBrokerClient::new(broker_a.addr, broker_a.secret.clone(), broker_a.max_lanes);

        // Session B is a non-V3 built-in SFTP session using the read-only file-guard broker!
        let cancel_b = tokio_util::sync::CancellationToken::new();
        let guard_b = spawn_dest_file_guard_broker(Arc::clone(&hub), cancel_b.clone())
            .await
            .unwrap();
        assert_eq!(guard_b.max_lanes, 0);
        let cli_b = DestBrokerClient::new(guard_b.addr, guard_b.secret.clone(), guard_b.max_lanes);

        // Confirm Session B does NOT advertise `bulk-channel-v3@meshharbor.net`.
        {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let (r, w) = tokio::io::split(b);
            let srv = tokio::spawn(serve_with_options(
                r,
                w,
                ServeOptions {
                    bulk_v3_broker: Some((guard_b.addr, guard_b.secret.clone(), guard_b.max_lanes)),
                    ..Default::default()
                },
            ));
            let raw = russh_sftp::client::RawSftpSession::new(a);
            let ver = raw.init().await.unwrap();
            assert!(!ver.extensions.contains_key(BULK_CHANNEL_V3_EXT));
            drop(raw);
            let _ = srv.await;
        }

        // Session A acquires exclusive daemon-wide write ownership on `stage_path`!
        let gen_a = match cli_a
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: file_key.clone(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: true,
                generation,
                ..
            } => generation,
            other => panic!("expected Session A acquire ok, got {other:?}"),
        };

        // Session B has an EMPTY local `BulkV3OwnerRegistry` — cross-session guard MUST reject!
        let reg_b = Arc::new(BulkV3OwnerRegistry::new());
        let table_b = Arc::new(tokio::sync::Mutex::new(HandleTable::new()));
        let path_str = client_path(&stage_path);
        let dst_str = client_path(&rename_dst);

        let open_resp = process_meta_packet(
            &table_b,
            &reg_b,
            Some(&cli_b),
            false,
            Packet::Open(Open {
                id: 11,
                filename: path_str.clone(),
                pflags: OpenFlags::WRITE,
                attrs: FileAttributes::empty(),
            }),
        )
        .await;
        assert!(matches!(
            open_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        let setstat_resp = process_meta_packet(
            &table_b,
            &reg_b,
            Some(&cli_b),
            false,
            Packet::SetStat(SetStat {
                id: 12,
                path: path_str.clone(),
                attrs: FileAttributes {
                    size: Some(0),
                    ..FileAttributes::empty()
                },
            }),
        )
        .await;
        assert!(matches!(
            setstat_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        let remove_resp = process_meta_packet(
            &table_b,
            &reg_b,
            Some(&cli_b),
            false,
            Packet::Remove(Remove {
                id: 13,
                filename: path_str.clone(),
            }),
        )
        .await;
        assert!(matches!(
            remove_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        let rename_resp = process_meta_packet(
            &table_b,
            &reg_b,
            Some(&cli_b),
            false,
            Packet::Rename(Rename {
                id: 14,
                oldpath: path_str.clone(),
                newpath: dst_str,
            }),
        )
        .await;
        assert!(matches!(
            rename_resp,
            Packet::Status(s) if s.status_code == StatusCode::PermissionDenied
        ));

        let open_entry_b = OpenFile {
            std_file: Arc::clone(&std_file),
            path: stage_path.clone(),
            readable: true,
            writable: true,
            append_only: false,
            io_sync: Arc::new(HandleIoSync::new()),
            #[cfg(windows)]
            win_io_lock: tokio::sync::Mutex::new(()),
            pending_bulk_accepts: std::sync::Mutex::new(Vec::new()),
            next_bulk_accept_id: std::sync::atomic::AtomicU64::new(0),
        };
        assert!(is_file_entry_v3_write_owned(&open_entry_b, &reg_b, Some(&cli_b)).await);

        // Once Session A releases daemon write ownership, Session B can mutate normally again!
        cli_a
            .call(DestBrokerCmd::ReleaseFileOwner {
                file_key,
                generation: gen_a,
            })
            .await
            .unwrap();
        assert!(!is_file_entry_v3_write_owned(&open_entry_b, &reg_b, Some(&cli_b)).await);
        let ok_resp = process_meta_packet(
            &table_b,
            &reg_b,
            Some(&cli_b),
            false,
            Packet::SetStat(SetStat {
                id: 15,
                path: path_str,
                attrs: FileAttributes {
                    size: Some(9),
                    ..FileAttributes::empty()
                },
            }),
        )
        .await;
        assert!(matches!(ok_resp, Packet::Status(s) if s.status_code == StatusCode::Ok));
        assert_eq!(std::fs::read(&stage_path).unwrap(), b"session-a");

        broker_a.mark_child_exited();
        guard_b.mark_child_exited();
        cancel_a.cancel();
        cancel_b.cancel();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bulk_v3_extension_withheld_when_local_fabricd_unavailable_or_trunk_disabled() {
        use crate::bulk_v3_broker::{
            DestTrunkAcceptorHub, clear_receive_only_containment, lock_test_containment,
            spawn_dest_parent_broker,
        };
        use crate::vpn::fabric_client::FabricClientConfig;
        use meshharbor_remote_control::signaling::{BULK_V3_MAX_LEASE_TTL_SECS, BulkV3Grant};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let grant = BulkV3Grant {
            tenant_id: "org-cap-gate".into(),
            source_device_id: "src".into(),
            destination_device_id: "dst".into(),
            source_node_id: Some("hyonix-hk".into()),
            destination_node_id: Some("MacBook-Pro.local".into()),
            service_tag: "mh.cp.v3".into(),
            max_lanes: 4,
            policy_epoch: 1,
            issued_at_unix: now - 1,
            expires_at_unix: now + 25,
            lease_ttl_secs: BULK_V3_MAX_LEASE_TTL_SECS,
            grant_token: "grant-tok-cap".into(),
        };

        // 1. Non-Fabric host (missing fabricd socket) -> MUST NOT advertise bulk-channel-v3!
        let dir = tempfile::tempdir().unwrap();
        let missing_sock = dir.path().join("no-fabricd.sock");
        let hub_missing = Arc::new(DestTrunkAcceptorHub::with_fabric_config(FabricClientConfig {
            socket_path: missing_sock,
            ..Default::default()
        }));
        let cancel1 = tokio_util::sync::CancellationToken::new();
        let h1 = spawn_dest_parent_broker(
            hub_missing,
            "ssh-cap-1".into(),
            grant.clone(),
            cancel1.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("broker spawned");
        {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let (r, w) = tokio::io::split(b);
            let srv = tokio::spawn(serve_with_options(
                r,
                w,
                ServeOptions {
                    bulk_v3_broker: Some((h1.addr, h1.secret.clone(), h1.max_lanes)),
                    ..Default::default()
                },
            ));
            let raw = russh_sftp::client::RawSftpSession::new(a);
            let ver = raw.init().await.unwrap();
            assert!(
                !ver.extensions.contains_key(BULK_CHANNEL_V3_EXT),
                "non-Fabric host without fabricd MUST NOT advertise bulk-channel-v3"
            );
            drop(raw);
            let _ = srv.await;
        }
        h1.mark_child_exited();
        cancel1.cancel();

        // 2 & 3. Local mock fabricd with `trunk_enabled = false` (withheld) vs `true` (advertised)!
        for (trunk_enabled, expect_advertised) in [(false, false), (true, true)] {
            let sock = dir
                .path()
                .join(format!("mock-fabric-cap-{trunk_enabled}.sock"));
            let listener = UnixListener::bind(&sock).unwrap();
            let mock_srv = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.starts_with("GET /v1/health") {
                        r#"{"status":"ok","node_id":"houston-host","version":"1.0.0","protocol":"v1","kernel_fastpath":true,"active_businesses":1,"active_routes":0}"#.to_owned()
                    } else if req.starts_with("POST /v1/businesses/register") {
                        r#"{"lease_id":"lease-cap","ttl_secs":60}"#.to_owned()
                    } else {
                        format!(
                            r#"{{"trunk_enabled":{trunk_enabled},"allow_transit":false,"allow_passthrough":false,"enable_ktls":false,"enable_metered_ktls":false,"trunk_port":51823,"data_attach_endpoint":"unix:///run/harbor-fabric/trunk-data.sock","max_lanes":8,"max_hops":4,"snapshot_generation":1,"snapshot_complete":true,"local":{{"aes":true,"vaes":false,"avx512f":false,"sha_ni":true,"tx_checksum":true,"ktls_aes_tx_rx":false,"ktls_chacha_tx_rx":false,"ktls_rekey":false,"metered_ktls_qualified":false,"capability_generation":1}},"supported_modes":["e2e_tls13"],"supported_ciphers":["aes_128_gcm"]}}"#
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });

            let hub = Arc::new(DestTrunkAcceptorHub::with_fabric_config(FabricClientConfig {
                socket_path: sock,
                ..Default::default()
            }));
            let cancel = tokio_util::sync::CancellationToken::new();
            let h = spawn_dest_parent_broker(
                hub,
                format!("ssh-cap-{trunk_enabled}"),
                grant.clone(),
                cancel.clone(),
                None,
            )
            .await
            .unwrap()
            .expect("broker spawned");

            let (a, b) = tokio::io::duplex(64 * 1024);
            let (r, w) = tokio::io::split(b);
            let srv = tokio::spawn(serve_with_options(
                r,
                w,
                ServeOptions {
                    bulk_v3_broker: Some((h.addr, h.secret.clone(), h.max_lanes)),
                    ..Default::default()
                },
            ));
            let raw = russh_sftp::client::RawSftpSession::new(a);
            let ver = raw.init().await.unwrap();
            assert_eq!(
                ver.extensions.contains_key(BULK_CHANNEL_V3_EXT),
                expect_advertised,
                "trunk_enabled={trunk_enabled}: unexpected bulk-channel-v3 advertisement"
            );
            drop(raw);
            let _ = srv.await;
            h.mark_child_exited();
            cancel.cancel();
            mock_srv.abort();
        }
    }

    #[tokio::test]
    async fn chunk_tree_extension_and_receiver_committed_receipt_idempotency_and_gc() {
        let dir = tmp("chunk-tree-ledger");
        let blob_path = dir.join("blob.bin");
        let mut payload = vec![0u8; 160 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 19) % 251) as u8;
        }
        std::fs::write(&blob_path, &payload).unwrap();

        let (a, b) = tokio::io::duplex(256 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(CHUNK_TREE_EXT).map(String::as_str),
            Some("1")
        );

        let path_s = p(&blob_path);
        let cs = 64 * 1024u32;
        let mut req = Vec::new();
        req.extend_from_slice(&(path_s.len() as u32).to_be_bytes());
        req.extend_from_slice(path_s.as_bytes());
        req.extend_from_slice(&cs.to_be_bytes());
        req.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        let rep = raw.extended(CHUNK_TREE_EXT, req).await.unwrap();
        let Packet::ExtendedReply(er) = rep else {
            panic!("expected ExtendedReply for chunk-tree, got {rep:?}");
        };
        assert_eq!(u32::from_be_bytes(er.data[0..4].try_into().unwrap()), cs);
        let count = u32::from_be_bytes(er.data[4..8].try_into().unwrap()) as usize;
        assert_eq!(count, 3);
        let expected_manifest =
            meshharbor_node_core::transfer_v2::ChunkTreeManifest::compute_for_bytes(
                &payload, cs, 0, 0o644, false,
            );
        for (idx, exp_hash) in expected_manifest.chunk_hashes.iter().enumerate() {
            assert_eq!(&er.data[8 + idx * 32..8 + (idx + 1) * 32], exp_hash);
        }

        // Receiver B TransferLedger: CommittedReceipt idempotency + orphan .stage GC!
        let ledger =
            meshharbor_node_core::transfer_v2::TransferLedger::open(dir.join("ledger")).unwrap();
        let tid = meshharbor_node_core::transfer_v2::TransferId::generate();
        assert_eq!(
            check_receiver_committed(&ledger, &tid).unwrap(),
            meshharbor_node_core::transfer_v2::CommitCheck::NotCommitted
        );
        record_receiver_committed(
            &ledger,
            tid,
            &blob_path,
            expected_manifest.root_blake3,
            payload.len() as u64,
            1_000,
        )
        .unwrap();
        match check_receiver_committed(&ledger, &tid).unwrap() {
            meshharbor_node_core::transfer_v2::CommitCheck::AlreadyCommitted(rcpt) => {
                assert_eq!(rcpt.transfer_id, tid);
                assert_eq!(rcpt.root_blake3, expected_manifest.root_blake3);
                assert_eq!(rcpt.total_size, payload.len() as u64);
            }
            other => panic!("expected AlreadyCommitted, got {other:?}"),
        }

        // Orphan .stage GC protects active/paused stage and removes expired unreferenced orphan.
        let stage_dir = dir.join("stages");
        std::fs::create_dir_all(&stage_dir).unwrap();
        let active_stage = stage_dir.join(".meshharbor-cp-active.stage");
        let orphan_stage = stage_dir.join(".meshharbor-cp-orphan.stage");
        std::fs::create_dir_all(&active_stage).unwrap();
        std::fs::create_dir_all(&orphan_stage).unwrap();
        let active_tid = meshharbor_node_core::transfer_v2::TransferId::generate();
        ledger
            .upsert_transfer(meshharbor_node_core::transfer_v2::TransferRecord {
                transfer_id: active_tid,
                direction: meshharbor_node_core::transfer_v2::TransferDirection::Upload,
                state: meshharbor_node_core::transfer_v2::TransferState::Running,
                node_id: "node-a".into(),
                tenant_id: "org-1".into(),
                src_path: "/src".into(),
                src_fingerprint: "fp".into(),
                dest_path: "/dst".into(),
                stage_path: Some(active_stage.to_string_lossy().into_owned()),
                total_size: 1000,
                chunk_size: cs,
                root_blake3: [0u8; 32],
                bitmap_bytes: Vec::new(),
                bytes_completed: 0,
                created_ms: 1_000,
                updated_ms: 1_000,
                error: None,
            })
            .unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + (meshharbor_node_core::transfer_v2::DEFAULT_ORPHAN_STAGE_GC_SECS + 60) * 1000;
        let swept = gc_receiver_orphan_stages_in_dir(
            &ledger,
            &stage_dir,
            now_ms,
            meshharbor_node_core::transfer_v2::DEFAULT_ORPHAN_STAGE_GC_SECS,
        )
        .unwrap();
        assert_eq!(swept, 1);
        assert!(active_stage.exists(), "active stage MUST be protected");
        assert!(!orphan_stage.exists(), "expired orphan stage MUST be swept");

        // Verify bulk_env_vars_for_child helper emits all 5 ENV_BULK_* vars cleanly.
        let env_vars = bulk_env_vars_for_child(
            Some("100.65.0.1".parse().unwrap()),
            Some("100.65.0.2".parse().unwrap()),
            Some("mh-kwg0"),
            Some("100.126.0.1".parse().unwrap()),
            Some("100.126.0.2".parse().unwrap()),
        );
        assert_eq!(env_vars.len(), 5);
    }
}
