// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-config OpenSSH integration (`mh ssh-config enable|sync|status|disable`).
//!
//! Manages an isolated `~/.ssh/meshharbor/config` and
//! `~/.ssh/meshharbor/known_hosts` pair and wires it into the top of
//! `~/.ssh/config` via an idempotent `# BEGIN MeshHarbor managed include` block.
//!
//! Security invariants:
//! - Never writes long-lived private keys or `IdentityFile` directives.
//! - Uses `StrictHostKeyChecking yes` with verified host keys in
//!   `~/.ssh/meshharbor/known_hosts` (never TOFU).
//! - Sets `HostName <device>` inside each managed block so OpenSSH's
//!   `HostName`-before-`%h` rule cannot hijack `%h` with a public IP from a
//!   lower user `Host` block.
//! - Validates every hostname alias, executable path, and OpenSSH public key
//!   against config/known_hosts injection (`\n`, `*`, `?`, `!`, `%`, etc.).
//! - Writes all files atomically via sibling temp + `sync_all` + `rename` with
//!   `0o700` directories and `0o600` files, refusing symlinks in managed paths.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tunnel_core::localapi::DeviceRowLite;
use tunnel_core::stream_v2_transport::{
    ClientProbeOutcome, STREAM_PROTO_VERSION, StreamFrame, StreamId, StreamKind,
    StreamV2BridgeConfig, StreamV2Client, derive_resume_token_hash, generate_candidate_id,
    generate_resume_secret, probe_stream_v2_client,
};

pub const BEGIN_MARKER: &str = "# BEGIN MeshHarbor managed include";
pub const END_MARKER: &str = "# END MeshHarbor managed include";
pub const DEFAULT_SSH_PORT: u16 = 2222;
const SSH_USER: &str = "meshharbor";

/// Resolved filesystem paths used by `mh ssh-config`.
#[derive(Debug, Clone)]
pub struct SshConfigPaths {
    pub ssh_dir: PathBuf,
    pub user_config: PathBuf,
    pub managed_dir: PathBuf,
    pub managed_config: PathBuf,
    pub managed_known_hosts: PathBuf,
    pub mux_dir: PathBuf,
    pub host_key_cache: PathBuf,
    pub mh_exe: PathBuf,
    /// When `true` (normal user home), emit `~`-prefixed paths in SSH config
    /// (`~/.ssh/meshharbor/config`, `~/.ssh/meshharbor/known_hosts`,
    /// `~/.cache/meshharbor/ssh-mux/c-%C`). When `false` (custom root/tests),
    /// emit concrete paths under `ssh_dir` / `mux_dir`.
    pub use_tilde_paths: bool,
}

impl SshConfigPaths {
    pub fn default_paths() -> Result<Self> {
        let base = directories::BaseDirs::new()
            .context("could not resolve the current user's home directory")?;
        let home = base.home_dir();
        let ssh_dir = home.join(".ssh");
        let managed_dir = ssh_dir.join("meshharbor");
        let cache_base = home.join(".cache").join("meshharbor");
        let mux_dir = cache_base.join("ssh-mux");
        let mh_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mh"));
        Ok(Self {
            user_config: ssh_dir.join("config"),
            ssh_dir,
            managed_config: managed_dir.join("config"),
            managed_known_hosts: managed_dir.join("known_hosts"),
            managed_dir,
            mux_dir,
            host_key_cache: cache_base.join("ssh-host-keys.json"),
            mh_exe,
            use_tilde_paths: true,
        })
    }

    #[cfg(test)]
    pub(crate) fn in_root(root: &Path, mh_exe: PathBuf) -> Self {
        let ssh_dir = root.join(".ssh");
        let managed_dir = ssh_dir.join("meshharbor");
        let cache_base = root.join(".cache").join("meshharbor");
        Self {
            user_config: ssh_dir.join("config"),
            ssh_dir,
            managed_config: managed_dir.join("config"),
            managed_known_hosts: managed_dir.join("known_hosts"),
            managed_dir,
            mux_dir: cache_base.join("ssh-mux"),
            host_key_cache: cache_base.join("ssh-host-keys.json"),
            mh_exe,
            use_tilde_paths: false,
        }
    }

    fn include_directive(&self) -> Result<String> {
        if self.use_tilde_paths {
            Ok("Include ~/.ssh/meshharbor/config".to_string())
        } else {
            Ok(format!(
                "Include {}",
                format_ssh_config_path(&self.managed_config)?
            ))
        }
    }

    fn known_hosts_directive_value(&self) -> Result<String> {
        if self.use_tilde_paths {
            Ok("~/.ssh/meshharbor/known_hosts".to_string())
        } else {
            format_ssh_config_path(&self.managed_known_hosts)
        }
    }

    fn control_path_directive_value(&self) -> Result<String> {
        if self.use_tilde_paths {
            Ok("~/.cache/meshharbor/ssh-mux/c-%C".to_string())
        } else {
            let p = self.mux_dir.join("c-%C");
            let s = p
                .to_str()
                .context("ControlPath contains non-UTF-8 characters")?;
            if s.bytes().any(|b| b.is_ascii_control() || matches!(b, b'\r' | b'\n')) {
                bail!("ControlPath contains control characters");
            }
            if s.bytes().any(|b| b.is_ascii_whitespace()) {
                Ok(format!("\"{}\"", s.replace('"', "")))
            } else {
                Ok(s.to_string())
            }
        }
    }
}

/// Device metadata projected into `~/.ssh/meshharbor/config` and `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncDevice {
    pub id: String,
    pub name: String,
    pub magic_dns_name: Option<String>,
    pub magic_dns_fqdn: Option<String>,
    pub overlay_ip: Option<String>,
    pub ssh_port: Option<u16>,
    pub host_pubkey: Option<String>,
    pub is_shared: bool,
    pub share_id: Option<String>,
    pub share_owner: Option<String>,
    pub share_account: Option<String>,
}

impl SyncDevice {
    pub fn from_device_row(row: &DeviceRowLite) -> Option<Self> {
        if row.kind != "agent" || row.is_self {
            return None;
        }
        if row.is_shared && !row.share_ssh {
            return None;
        }
        Some(Self {
            id: row.id.clone(),
            name: row.name.clone(),
            magic_dns_name: row.magic_dns_name.clone(),
            magic_dns_fqdn: row.magic_dns_fqdn.clone(),
            overlay_ip: row.overlay_ip.clone(),
            ssh_port: None,
            host_pubkey: None,
            is_shared: row.is_shared,
            share_id: row.share_id.clone(),
            share_owner: row.share_owner.clone(),
            share_account: row.share_account.clone(),
        })
    }
}

/// Status snapshot returned by [`inspect_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfigStatus {
    pub enabled: bool,
    pub user_config_path: PathBuf,
    pub managed_config_path: PathBuf,
    pub known_hosts_path: PathBuf,
    pub managed_hosts: usize,
    pub known_hosts_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct HostKeyCache {
    #[serde(default)]
    by_device: BTreeMap<String, CachedHostKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedHostKey {
    device_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    overlay_ip: Option<String>,
    port: u16,
    host_pubkey: String,
    updated_at_ms: u64,
}

/// `mh ssh-config enable` — prepends the managed `Include` block to
/// `~/.ssh/config` idempotently and runs `sync`.
pub async fn enable() -> Result<()> {
    let paths = SshConfigPaths::default_paths()?;
    enable_in_paths(&paths)?;
    sync_in_paths(&paths).await?;
    Ok(())
}

/// `mh ssh-config sync` — queries local daemon devices and updates
/// `~/.ssh/meshharbor/config` and `~/.ssh/meshharbor/known_hosts`.
pub async fn sync() -> Result<()> {
    let paths = SshConfigPaths::default_paths()?;
    sync_in_paths(&paths).await
}

/// `mh ssh-config disable` — removes the managed `Include` block from
/// `~/.ssh/config` and cleans `~/.ssh/meshharbor/`.
pub fn disable() -> Result<()> {
    let paths = SshConfigPaths::default_paths()?;
    disable_in_paths(&paths)
}

/// `mh ssh-config status` — prints whether integration is enabled, managed host
/// count, verified key count, and managed file paths.
pub fn status() -> Result<()> {
    let paths = SshConfigPaths::default_paths()?;
    let st = inspect_status(&paths)?;
    println!(
        "status:       {}",
        if st.enabled { "enabled" } else { "disabled" }
    );
    println!("hosts:        {}", st.managed_hosts);
    println!("known_hosts:  {}", st.known_hosts_entries);
    println!("ssh_config:   {}", st.user_config_path.display());
    println!("managed_cfg:  {}", st.managed_config_path.display());
    println!("known_hosts_file: {}", st.known_hosts_path.display());
    Ok(())
}

/// Best-effort hook called when `mh ssh` or `mh proxy --grant` receives a
/// server-verified `host_pubkey`. Updates the private host-key cache and, if
/// `ssh-config` has been initialized, refreshes `~/.ssh/meshharbor/known_hosts`.
pub fn record_verified_host_key(
    device_id: &str,
    name: &str,
    overlay_ip: Option<&str>,
    port: u16,
    host_pubkey: &str,
) {
    let Ok(paths) = SshConfigPaths::default_paths() else {
        return;
    };
    let _ = record_verified_host_key_in(&paths, device_id, name, overlay_ip, port, host_pubkey);
}

pub(crate) fn record_verified_host_key_in(
    paths: &SshConfigPaths,
    device_id: &str,
    name: &str,
    overlay_ip: Option<&str>,
    port: u16,
    host_pubkey: &str,
) -> Result<()> {
    let Some(canonical_key) = validate_openssh_pubkey(host_pubkey) else {
        bail!("invalid OpenSSH host public key");
    };
    let cache_dir = paths
        .host_key_cache
        .parent()
        .context("host key cache path has no parent")?;
    ensure_private_dir(cache_dir)?;

    let mut cache = load_host_key_cache(&paths.host_key_cache);
    let key_id = normalize_cache_key(device_id, name, overlay_ip);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    cache.by_device.insert(
        key_id.clone(),
        CachedHostKey {
            device_id: key_id,
            name: name.trim().to_string(),
            overlay_ip: overlay_ip
                .and_then(|ip| ip.trim().parse::<IpAddr>().ok())
                .map(|ip| ip.to_string()),
            port: if port == 0 { DEFAULT_SSH_PORT } else { port },
            host_pubkey: canonical_key.clone(),
            updated_at_ms: now_ms,
        },
    );
    let encoded = serde_json::to_vec_pretty(&cache)?;
    write_private_atomic(&paths.host_key_cache, &encoded, false)?;

    // Only update `~/.ssh/meshharbor/known_hosts` if the managed directory already exists
    // (i.e. the user initialized `mh ssh-config`), never silently touching `~/.ssh` otherwise.
    if paths.managed_dir.is_dir() && paths.managed_known_hosts.exists() {
        let existing_kh = std::fs::read_to_string(&paths.managed_known_hosts).unwrap_or_default();
        let merged = upsert_known_hosts_line(
            &existing_kh,
            name,
            overlay_ip,
            if port == 0 { DEFAULT_SSH_PORT } else { port },
            &canonical_key,
        );
        write_private_atomic(&paths.managed_known_hosts, merged.as_bytes(), true)?;
    }
    Ok(())
}

pub(crate) fn enable_in_paths(paths: &SshConfigPaths) -> Result<()> {
    ensure_private_dir(&paths.ssh_dir)?;
    ensure_private_dir(&paths.managed_dir)?;
    #[cfg(unix)]
    ensure_private_dir(&paths.mux_dir)?;

    if !paths.managed_config.exists() {
        write_private_atomic(
            &paths.managed_config,
            b"# Managed by `mh ssh-config` - run `mh ssh-config sync` to populate.\n",
            true,
        )?;
    }
    if !paths.managed_known_hosts.exists() {
        write_private_atomic(&paths.managed_known_hosts, b"", true)?;
    }

    let existing = match std::fs::read_to_string(&paths.user_config) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", paths.user_config.display())),
    };
    let include_line = paths.include_directive()?;
    let updated = upsert_managed_include(&existing, &include_line)?;
    if updated != existing || !paths.user_config.exists() {
        write_private_atomic(&paths.user_config, updated.as_bytes(), false)?;
    }
    Ok(())
}

async fn sync_in_paths(paths: &SshConfigPaths) -> Result<()> {
    let rows = crate::localclient::list_sync_devices().await?;
    let devices: Vec<SyncDevice> = rows
        .iter()
        .filter_map(SyncDevice::from_device_row)
        .collect();
    let (host_count, key_count) = sync_with_devices(paths, &devices)?;
    println!(
        "Synced {host_count} device(s) ({key_count} verified host key(s)) to {}",
        paths.managed_config.display()
    );
    Ok(())
}

pub(crate) fn sync_with_devices(
    paths: &SshConfigPaths,
    devices: &[SyncDevice],
) -> Result<(usize, usize)> {
    ensure_private_dir(&paths.ssh_dir)?;
    ensure_private_dir(&paths.managed_dir)?;
    #[cfg(unix)]
    ensure_private_dir(&paths.mux_dir)?;

    let cache = load_host_key_cache(&paths.host_key_cache);
    let existing_kh = std::fs::read_to_string(&paths.managed_known_hosts).unwrap_or_default();
    let existing_kh_map = parse_known_hosts_map(&existing_kh);

    let enriched: Vec<SyncDevice> = devices
        .iter()
        .map(|d| {
            let mut copy = d.clone();
            let cached = lookup_cached_host_entry(&cache, &existing_kh_map, d);
            if copy
                .host_pubkey
                .as_deref()
                .and_then(validate_openssh_pubkey)
                .is_none()
                && let Some((ref key, _)) = cached
            {
                copy.host_pubkey = Some(key.clone());
            }
            if copy.ssh_port.filter(|&p| p > 0).is_none()
                && let Some((_, Some(port))) = cached
            {
                copy.ssh_port = Some(port);
            }
            copy
        })
        .collect();

    let (config_text, host_count) =
        render_ssh_config(paths, &enriched, cfg!(unix))?;
    let (known_hosts_text, key_count) = render_known_hosts(&enriched)?;

    write_private_atomic(&paths.managed_config, config_text.as_bytes(), true)?;
    write_private_atomic(&paths.managed_known_hosts, known_hosts_text.as_bytes(), true)?;
    Ok((host_count, key_count))
}

pub(crate) fn disable_in_paths(paths: &SshConfigPaths) -> Result<()> {
    match std::fs::read_to_string(&paths.user_config) {
        Ok(existing) => {
            let cleaned = remove_managed_include(&existing)?;
            if cleaned != existing {
                write_private_atomic(&paths.user_config, cleaned.as_bytes(), false)?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("reading {}", paths.user_config.display()));
        }
    }

    for managed_file in [&paths.managed_config, &paths.managed_known_hosts] {
        match std::fs::symlink_metadata(managed_file) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to delete symlinked file {}",
                        managed_file.display()
                    );
                }
                std::fs::remove_file(managed_file)
                    .with_context(|| format!("removing {}", managed_file.display()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("inspecting {}", managed_file.display()));
            }
        }
    }
    if paths.managed_dir.is_dir() {
        let _ = std::fs::remove_dir(&paths.managed_dir);
    }
    println!(
        "Disabled MeshHarbor SSH config integration ({})",
        paths.user_config.display()
    );
    Ok(())
}

pub(crate) fn inspect_status(paths: &SshConfigPaths) -> Result<SshConfigStatus> {
    let user_cfg = match std::fs::read_to_string(&paths.user_config) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", paths.user_config.display())),
    };
    let has_include = has_managed_include(&user_cfg);
    let managed_cfg = std::fs::read_to_string(&paths.managed_config).unwrap_or_default();
    let managed_hosts = managed_cfg
        .lines()
        .filter(|l| l.trim_start().starts_with("Host "))
        .count();
    let known_hosts = std::fs::read_to_string(&paths.managed_known_hosts).unwrap_or_default();
    let known_hosts_entries = known_hosts
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count();

    Ok(SshConfigStatus {
        enabled: has_include && paths.managed_config.exists(),
        user_config_path: paths.user_config.clone(),
        managed_config_path: paths.managed_config.clone(),
        known_hosts_path: paths.managed_known_hosts.clone(),
        managed_hosts,
        known_hosts_entries,
    })
}

/// Validates an SSH Host / HostName token against SSH config injection.
///
/// Only bare safe hostname characters `[A-Za-z0-9._-]` are permitted, never
/// starting with `-` or `.`, never ending with `.`, and never containing
/// whitespace, newlines, control chars, wildcards (`*`, `?`, `!`), `%`, `#`,
/// quotes, or `..`.
pub fn is_safe_ssh_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validates and canonicalizes an OpenSSH public key (`<algo> <base64>`),
/// rejecting embedded newlines, control characters, or unparseable blobs.
pub fn validate_openssh_pubkey(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let parsed = ssh_key::PublicKey::from_openssh(raw.trim()).ok()?;
    let encoded = parsed.to_openssh().ok()?;
    let mut parts = encoded.split_whitespace();
    let algo = parts.next()?;
    let blob = parts.next()?;
    if algo.bytes().any(|b| b.is_ascii_control()) || blob.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    Some(format!("{algo} {blob}"))
}

fn format_ssh_config_path(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .context("path contains non-UTF-8 characters")?;
    if s.is_empty() || s.bytes().any(|b| b.is_ascii_control()) {
        bail!("path contains control characters or is empty");
    }
    if s.contains('"') {
        bail!("path contains unsupported quote character");
    }
    if s.bytes().any(|b| b.is_ascii_whitespace()) {
        Ok(format!("\"{s}\""))
    } else {
        Ok(s.to_string())
    }
}

/// Formats `ProxyCommand <mh_exe> proxy %h %p`, escaping `%` as `%%` for
/// OpenSSH percent-expansion and quoting paths containing spaces cleanly.
pub(crate) fn format_proxy_command(mh_exe: &Path) -> Result<String> {
    format_proxy_command_with_flags(mh_exe, false)
}

fn format_proxy_command_with_flags(mh_exe: &Path, grant: bool) -> Result<String> {
    let raw = mh_exe
        .to_str()
        .context("executable path contains non-UTF-8 characters")?;
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control()) {
        bail!("executable path contains control characters or is empty");
    }
    let pct_escaped = raw.replace('%', "%%");
    let unquoted_safe = pct_escaped
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'\\' | b':' | b'.' | b'_' | b'-' | b'%'));
    let exe_token = if unquoted_safe {
        pct_escaped
    } else {
        if cfg!(windows) {
            if pct_escaped.contains('"') {
                bail!("executable path contains unsupported quote character");
            }
            format!("\"{pct_escaped}\"")
        } else {
            let escaped = pct_escaped
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('$', "\\$")
                .replace('`', "\\`");
            format!("\"{escaped}\"")
        }
    };
    if grant {
        Ok(format!("ProxyCommand {exe_token} proxy --grant %h %p"))
    } else {
        Ok(format!("ProxyCommand {exe_token} proxy %h %p"))
    }
}

pub(crate) fn has_managed_include(existing: &str) -> bool {
    let lines: Vec<&str> = existing.lines().collect();
    let Some(begin_idx) = lines.iter().position(|l| l.trim() == BEGIN_MARKER) else {
        return false;
    };
    lines[begin_idx + 1..]
        .iter()
        .any(|l| l.trim() == END_MARKER)
}

/// Idempotently prepends `# BEGIN MeshHarbor managed include` ... `# END ...`
/// at the top of `~/.ssh/config`, preserving all user configuration intact.
pub fn upsert_managed_include(existing: &str, include_line: &str) -> Result<String> {
    if include_line.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0') {
        bail!("managed Include line contains invalid characters");
    }
    let eol = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let canonical_block = format!("{BEGIN_MARKER}{eol}{include_line}{eol}{END_MARKER}");
    let normalized = existing.replace("\r\n", "\n");
    let expected_prefix = format!("{BEGIN_MARKER}\n{include_line}\n{END_MARKER}\n");
    if normalized == format!("{BEGIN_MARKER}\n{include_line}\n{END_MARKER}")
        || (normalized.starts_with(&expected_prefix)
            && normalized[expected_prefix.len()..]
                .lines()
                .all(|l| l.trim() != BEGIN_MARKER && l.trim() != END_MARKER))
    {
        return Ok(existing.to_string());
    }

    let stripped = remove_managed_include(existing)?;
    let trimmed_start = stripped.trim_start_matches(['\r', '\n']);
    if trimmed_start.is_empty() {
        Ok(format!("{canonical_block}{eol}"))
    } else {
        Ok(format!("{canonical_block}{eol}{eol}{trimmed_start}"))
    }
}

/// Removes all `# BEGIN MeshHarbor managed include` ... `# END ...` blocks
/// from `~/.ssh/config` while preserving all surrounding user config untouched.
pub fn remove_managed_include(existing: &str) -> Result<String> {
    let eol = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut kept = Vec::new();
    let mut in_block = false;
    let mut just_closed_block = false;
    let lines: Vec<&str> = existing.lines().collect();

    for line in lines {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            if in_block {
                bail!("nested MeshHarbor managed include block in ~/.ssh/config");
            }
            in_block = true;
            just_closed_block = false;
            continue;
        }
        if trimmed == END_MARKER {
            if !in_block {
                bail!("unexpected MeshHarbor managed include end marker without begin marker");
            }
            in_block = false;
            just_closed_block = true;
            continue;
        }
        if in_block {
            continue;
        }
        if just_closed_block && trimmed.is_empty() {
            just_closed_block = false;
            continue;
        }
        just_closed_block = false;
        kept.push(line);
    }

    if in_block {
        bail!("incomplete MeshHarbor managed include block in ~/.ssh/config (missing end marker)");
    }

    if kept.is_empty() {
        return Ok(String::new());
    }
    let mut out = kept.join(eol);
    if existing.ends_with('\n') {
        out.push_str(eol);
    }
    Ok(out)
}

fn collect_device_aliases(
    device: &SyncDevice,
    claimed: &mut BTreeSet<String>,
) -> Option<(String, Vec<String>)> {
    if device.is_shared {
        return collect_shared_device_aliases(device, claimed);
    }

    let mut aliases = Vec::new();
    let mut push_unique = |tok: &str| {
        if is_safe_ssh_token(tok) && claimed.insert(tok.to_ascii_lowercase()) {
            aliases.push(tok.to_string());
        }
    };

    let raw_name = device.name.trim();
    let raw_magic = device.magic_dns_name.as_deref().map(str::trim).unwrap_or("");
    // Reject explicitly malicious device names outright rather than masking
    // them under a secondary alias.
    if contains_injection_hazard(raw_name) || contains_injection_hazard(raw_magic) {
        return None;
    }

    let primary = if is_safe_ssh_token(raw_name) {
        Some(raw_name.to_string())
    } else if is_safe_ssh_token(raw_magic) {
        Some(raw_magic.to_string())
    } else {
        None
    }?;

    push_unique(&primary);
    if !primary.to_ascii_lowercase().ends_with(".mh") {
        push_unique(&format!("{primary}.mh"));
    }
    if !raw_magic.is_empty() && is_safe_ssh_token(raw_magic) {
        push_unique(raw_magic);
        if !raw_magic.to_ascii_lowercase().ends_with(".mh") {
            push_unique(&format!("{raw_magic}.mh"));
        }
    }
    if let Some(fqdn) = device.magic_dns_fqdn.as_deref().map(str::trim)
        && !contains_injection_hazard(fqdn)
    {
        push_unique(fqdn);
    }

    if aliases.is_empty() {
        return None;
    }
    Some((primary, aliases))
}

/// Shared cross-account devices NEVER receive bare host aliases (e.g. `Host github.com`
/// or `Host devbox`) or `<name>.mh`, so an external sharer can never shadow an
/// internet domain or any of the recipient's own-org devices in `~/.ssh/config`.
/// Every shared entry uses `HostName <share_id>` and a globally unique
/// `*.shared.mh` alias.
fn collect_shared_device_aliases(
    device: &SyncDevice,
    claimed: &mut BTreeSet<String>,
) -> Option<(String, Vec<String>)> {
    let raw_name = device.name.trim();
    if contains_injection_hazard(raw_name) {
        return None;
    }
    let canonical_target = device
        .share_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_safe_ssh_token(s))
        .or_else(|| {
            let id = device.id.trim();
            (!id.is_empty() && is_safe_ssh_token(id)).then_some(id)
        })?
        .to_string();

    let mut aliases = Vec::new();
    let mut try_claim = |tok: String, out: &mut Vec<String>| -> bool {
        if is_safe_ssh_token(&tok) && claimed.insert(tok.to_ascii_lowercase()) {
            out.push(tok);
            true
        } else {
            false
        }
    };

    if is_safe_ssh_token(raw_name) {
        let base = raw_name
            .strip_suffix(".shared.mh")
            .or_else(|| raw_name.strip_suffix(".mh"))
            .unwrap_or(raw_name);
        if !base.is_empty() && is_safe_ssh_token(base) {
            if !try_claim(format!("{base}.shared.mh"), &mut aliases) {
                if let Some(owner) = device
                    .share_owner
                    .as_deref()
                    .map(str::trim)
                    .filter(|o| !o.is_empty() && !o.contains('@') && is_safe_ssh_token(o))
                {
                    let _ = try_claim(format!("{base}.{owner}.shared.mh"), &mut aliases);
                }
            }
        }
    }
    if aliases.is_empty() {
        let _ = try_claim(format!("{canonical_target}.shared.mh"), &mut aliases);
    }
    if aliases.is_empty() {
        return None;
    }
    Some((canonical_target, aliases))
}

fn sorted_devices<'a>(devices: &'a [SyncDevice]) -> Vec<&'a SyncDevice> {
    let mut sorted: Vec<&SyncDevice> = devices.iter().collect();
    // Always emit own-org devices before cross-account shared devices so
    // same-org aliases win first-match in OpenSSH and claim the global set first.
    sorted.sort_by(|a, b| {
        a.is_shared
            .cmp(&b.is_shared)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.share_id.cmp(&b.share_id))
            .then_with(|| a.id.cmp(&b.id))
    });
    sorted
}

fn contains_injection_hazard(raw: &str) -> bool {
    raw.bytes().any(|b| {
        b.is_ascii_control()
            || matches!(
                b,
                b'\r' | b'\n' | b'*' | b'?' | b'!' | b'%' | b'#' | b'"' | b'\'' | b';' | b'='
            )
    })
}

/// Renders `~/.ssh/meshharbor/config` from `devices`. Never emits private keys.
pub fn render_ssh_config(
    paths: &SshConfigPaths,
    devices: &[SyncDevice],
    include_control_master: bool,
) -> Result<(String, usize)> {
    let proxy_cmd = format_proxy_command(&paths.mh_exe)?;
    let shared_proxy_cmd = format_proxy_command_with_flags(&paths.mh_exe, true)?;
    let known_hosts_val = paths.known_hosts_directive_value()?;
    let control_path_val = if include_control_master {
        Some(paths.control_path_directive_value()?)
    } else {
        None
    };

    let mut out = String::from(
        "# Managed by `mh ssh-config` — do not edit by hand.\n\
         # Re-run `mh ssh-config sync` after adding or renaming devices.\n",
    );

    let sorted = sorted_devices(devices);
    let mut claimed = BTreeSet::new();

    let mut count = 0usize;
    for dev in sorted {
        let Some((primary, aliases)) = collect_device_aliases(dev, &mut claimed) else {
            continue;
        };
        let port = dev.ssh_port.filter(|&p| p > 0).unwrap_or(DEFAULT_SSH_PORT);
        let user = dev
            .share_account
            .as_deref()
            .filter(|a| dev.is_shared && is_safe_ssh_token(a))
            .unwrap_or(SSH_USER);
        let effective_proxy = if dev.is_shared {
            &shared_proxy_cmd
        } else {
            &proxy_cmd
        };
        out.push('\n');
        out.push_str(&format!("Host {}\n", aliases.join(" ")));
        // Setting HostName explicitly prevents OpenSSH's HostName-before-%h
        // trap even if a lower user config block sets HostName <public-ip>.
        out.push_str(&format!("  HostName {primary}\n"));
        out.push_str(&format!("  Port {port}\n"));
        out.push_str(&format!("  User {user}\n"));
        out.push_str(&format!("  {effective_proxy}\n"));
        out.push_str("  StrictHostKeyChecking yes\n");
        out.push_str(&format!("  UserKnownHostsFile {known_hosts_val}\n"));
        out.push_str("  ServerAliveInterval 15\n");
        out.push_str("  ServerAliveCountMax 3\n");
        if !dev.is_shared
            && let Some(cp) = control_path_val.as_deref()
        {
            out.push_str("  ControlMaster auto\n");
            out.push_str("  ControlPersist 120s\n");
            out.push_str(&format!("  ControlPath {cp}\n"));
        }
        count += 1;
    }

    Ok((out, count))
}

fn format_known_hosts_token(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Renders `~/.ssh/meshharbor/known_hosts` strictly from validated OpenSSH
/// device host public keys.
pub fn render_known_hosts(devices: &[SyncDevice]) -> Result<(String, usize)> {
    let mut out = String::from("# Managed by `mh ssh-config` — verified MeshHarbor device host keys.\n");
    let sorted = sorted_devices(devices);
    let mut claimed = BTreeSet::new();

    let mut count = 0usize;
    for dev in sorted {
        let Some((primary, aliases)) = collect_device_aliases(dev, &mut claimed) else {
            continue;
        };
        let Some(pubkey) = dev.host_pubkey.as_deref().and_then(validate_openssh_pubkey) else {
            continue;
        };
        let port = dev.ssh_port.filter(|&p| p > 0).unwrap_or(DEFAULT_SSH_PORT);
        let mut tokens: Vec<String> = Vec::new();
        let primary_tok = format_known_hosts_token(&primary, port);
        tokens.push(primary_tok);
        for a in &aliases {
            let tok = format_known_hosts_token(a, port);
            if !tokens.contains(&tok) {
                tokens.push(tok);
            }
        }
        if !dev.is_shared
            && let Some(ip) = dev
                .overlay_ip
                .as_deref()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            let ip_tok = format_known_hosts_token(&ip.to_string(), port);
            if !tokens.contains(&ip_tok) {
                tokens.push(ip_tok);
            }
        }
        out.push_str(&format!("{} {pubkey}\n", tokens.join(",")));
        count += 1;
    }
    Ok((out, count))
}

fn upsert_known_hosts_line(
    existing: &str,
    name: &str,
    overlay_ip: Option<&str>,
    port: u16,
    canonical_pubkey: &str,
) -> String {
    let mut tokens = Vec::new();
    let trimmed_name = name.trim();
    if is_safe_ssh_token(trimmed_name) {
        tokens.push(format_known_hosts_token(trimmed_name, port));
        if !trimmed_name.to_ascii_lowercase().ends_with(".mh") {
            tokens.push(format_known_hosts_token(&format!("{trimmed_name}.mh"), port));
        }
    }
    if let Some(ip) = overlay_ip.and_then(|s| s.trim().parse::<IpAddr>().ok()) {
        let tok = format_known_hosts_token(&ip.to_string(), port);
        if !tokens.contains(&tok) {
            tokens.push(tok);
        }
    }
    if tokens.is_empty() {
        return existing.to_string();
    }

    let token_set: BTreeSet<&str> = tokens.iter().map(String::as_str).collect();
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                return true;
            }
            let Some(hosts_col) = t.split_whitespace().next() else {
                return false;
            };
            !hosts_col.split(',').any(|h| token_set.contains(h))
        })
        .map(ToString::to_string)
        .collect();
    if lines.is_empty() {
        lines.push("# Managed by `mh ssh-config` — verified MeshHarbor device host keys.".into());
    }
    lines.push(format!("{} {canonical_pubkey}", tokens.join(",")));
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn parse_known_hosts_map(content: &str) -> BTreeMap<String, (String, Option<u16>)> {
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.split_whitespace();
        let Some(hosts_col) = parts.next() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        if rest.len() < 2 {
            continue;
        }
        let Some(key) = validate_openssh_pubkey(&rest.join(" ")) else {
            continue;
        };
        for h in hosts_col.split(',') {
            let (bare_raw, port) = split_known_hosts_host_port(h);
            let bare = bare_raw.to_ascii_lowercase();
            if !bare.is_empty() {
                map.insert(bare, (key.clone(), port));
            }
        }
    }
    map
}

fn split_known_hosts_host_port(tok: &str) -> (&str, Option<u16>) {
    if let Some(rest) = tok.strip_prefix('[')
        && let Some((host, port_str)) = rest.split_once("]:")
    {
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0);
        return (host, port);
    }
    (tok, None)
}

fn normalize_cache_key(device_id: &str, name: &str, overlay_ip: Option<&str>) -> String {
    let id = device_id.trim();
    if !id.is_empty() {
        return id.to_ascii_lowercase();
    }
    let n = name.trim();
    if !n.is_empty() {
        return format!("name:{}", n.to_ascii_lowercase());
    }
    format!(
        "ip:{}",
        overlay_ip.unwrap_or_default().trim().to_ascii_lowercase()
    )
}

fn load_host_key_cache(path: &Path) -> HostKeyCache {
    let Ok(bytes) = std::fs::read(path) else {
        return HostKeyCache::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn lookup_cached_host_entry(
    cache: &HostKeyCache,
    kh_map: &BTreeMap<String, (String, Option<u16>)>,
    dev: &SyncDevice,
) -> Option<(String, Option<u16>)> {
    let id_key = dev.id.trim().to_ascii_lowercase();
    if !id_key.is_empty()
        && let Some(entry) = cache.by_device.get(&id_key)
        && let Some(valid) = validate_openssh_pubkey(&entry.host_pubkey)
    {
        return Some((valid, (entry.port > 0).then_some(entry.port)));
    }
    // Cross-account shared devices MUST NEVER fall back to bare-name or IP
    // cache entries, preventing a same-named org host key from being misbound.
    if dev.is_shared {
        return None;
    }
    for candidate in std::iter::once(dev.name.as_str())
        .chain(dev.magic_dns_name.as_deref())
        .chain(dev.overlay_ip.as_deref())
    {
        let lc = candidate.trim().to_ascii_lowercase();
        if lc.is_empty() {
            continue;
        }
        if let Some(entry) = cache.by_device.values().find(|e| {
            e.name.eq_ignore_ascii_case(&lc)
                || e.overlay_ip
                    .as_deref()
                    .is_some_and(|ip| ip.eq_ignore_ascii_case(&lc))
        }) && let Some(valid) = validate_openssh_pubkey(&entry.host_pubkey)
        {
            return Some((valid, (entry.port > 0).then_some(entry.port)));
        }
        if let Some((valid, port)) = kh_map.get(&lc) {
            return Some((valid.clone(), *port));
        }
    }
    None
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to use symlinked directory {}", dir.display());
            }
            if !meta.is_dir() {
                bail!("{} exists and is not a directory", dir.display());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating directory {}", dir.display()))?;
        }
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", dir.display())),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting permissions on {}", dir.display()))?;
    }
    Ok(())
}

fn write_private_atomic(path: &Path, bytes: &[u8], refuse_target_symlink: bool) -> Result<()> {
    if refuse_target_symlink {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing to write through symlink {}", path.display());
            }
            Ok(_) | Err(_) => {}
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", path.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let nonce: u64 = rand::random();
    let tmp = parent.join(format!(".{file_name}.tmp.{nonce:016x}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> Result<()> {
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("creating temp file {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

// ────────────────────────────────────────────────────────────────────────────
// Resumable `mh proxy` (`meshharbor-stream@v2` + bounded dial retry + raw fallback)
// ────────────────────────────────────────────────────────────────────────────

/// Tuning for resilient `mh proxy` connections supporting OpenSSH
/// `ControlMaster`, VS Code Remote-SSH, JetBrains, `git`, and `rsync`.
#[derive(Debug, Clone)]
pub struct ProxyResilienceConfig {
    /// Bounded timeout for each underlying TCP / SOCKS5 connect attempt.
    pub connect_timeout: Duration,
    /// Maximum initial dial attempts on transient overlay/network blips.
    pub max_dial_attempts: u32,
    /// Initial retry backoff for transient dial errors.
    pub dial_backoff_min: Duration,
    /// Maximum retry backoff for transient dial errors.
    pub dial_backoff_max: Duration,
    /// Attempt `meshharbor-stream@v2` framing with automatic raw-byte fallback
    /// against legacy OpenSSH servers.
    pub enable_stream_v2: bool,
    /// Timeout waiting for `STREAM_V2_ACK_MAGIC` before seamlessly falling back
    /// to raw OpenSSH stdio passthrough.
    pub stream_v2_probe_timeout: Duration,
    /// Underlying `stream_v2` replay/keepalive/reconnect bridge tuning.
    pub bridge_config: StreamV2BridgeConfig,
}

impl Default for ProxyResilienceConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            max_dial_attempts: 4,
            dial_backoff_min: Duration::from_millis(200),
            dial_backoff_max: Duration::from_secs(3),
            enable_stream_v2: true,
            stream_v2_probe_timeout: Duration::from_millis(1500),
            bridge_config: StreamV2BridgeConfig::default(),
        }
    }
}

/// Mode actually negotiated by [`pump_resumable_proxy_stdio`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyNegotiatedMode {
    /// Active `meshharbor-stream@v2` resumable session surviving carrier drops.
    StreamV2,
    /// Backward-compatible raw byte passthrough (older peer / direct sshd).
    LegacyRaw,
}

/// Dial an overlay/target TCP endpoint (direct OS-TUN or local netstack SOCKS5)
/// with a strict per-attempt `connect_timeout` and bounded exponential backoff.
pub async fn dial_proxy_target_with_retry(
    addr: &str,
    port: u16,
    socks_port: Option<u16>,
    cfg: &ProxyResilienceConfig,
) -> Result<tokio::net::TcpStream> {
    let attempts = cfg.max_dial_attempts.max(1);
    let mut backoff = cfg.dial_backoff_min;
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 1..=attempts {
        let res = tokio::time::timeout(cfg.connect_timeout, async {
            if let Some(sp) = socks_port {
                let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", sp))
                    .await
                    .with_context(|| format!("connecting to local overlay SOCKS5 127.0.0.1:{sp}"))?;
                tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
                tunnel_core::socks5::client_connect(&mut stream, addr, port)
                    .await
                    .with_context(|| format!("SOCKS5 CONNECT to {addr}:{port}"))?;
                Ok::<_, anyhow::Error>(stream)
            } else {
                let stream = tokio::net::TcpStream::connect((addr, port))
                    .await
                    .with_context(|| format!("connecting directly to {addr}:{port}"))?;
                tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
                Ok::<_, anyhow::Error>(stream)
            }
        })
        .await;

        match res {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(anyhow!(
                    "proxy connect to {addr}:{port} timed out after {:?}",
                    cfg.connect_timeout
                ));
            }
        }
        if attempt < attempts {
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(cfg.dial_backoff_max);
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("failed to dial {addr}:{port}")))
}

/// Bridge OpenSSH stdio `(stdin_rx, stdout_tx)` over a `dial_carrier` supplier
/// using `meshharbor-stream@v2` when the peer supports it, automatically
/// falling back to lossless raw-byte passthrough against legacy OpenSSH peers
/// (preserving every byte of an early `SSH-2.0-...` banner).
///
/// When `StreamV2` is negotiated, transient overlay blips and carrier switches
/// reattach seamlessly via `StreamV2Client` so OpenSSH `ControlMaster`, VS Code
/// Remote-SSH, JetBrains, `git`, and `rsync` remain uninterrupted.
pub async fn pump_resumable_proxy_stdio<R, W, C, Dial, DialFut>(
    target: &str,
    mut stdin_rx: R,
    mut stdout_tx: W,
    cfg: &ProxyResilienceConfig,
    mut dial_carrier: Dial,
) -> Result<ProxyNegotiatedMode>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Dial: FnMut(u32) -> DialFut,
    DialFut: Future<Output = Result<C, std::io::Error>>,
{
    let initial = dial_carrier(0)
        .await
        .with_context(|| format!("initial proxy dial for {target}"))?;

    if !cfg.enable_stream_v2 {
        let mut raw = initial;
        copy_stdio_bidirectional(&mut stdin_rx, &mut stdout_tx, &mut raw).await?;
        return Ok(ProxyNegotiatedMode::LegacyRaw);
    }

    // Probe the peer with `STREAM_V2_MAGIC + Open` first. If the peer is a
    // legacy sshd that sends `SSH-2.0-...` directly (or doesn't echo
    // `STREAM_V2_ACK_MAGIC`), fall back transparently to raw passthrough
    // keeping every received byte intact!
    let probe_stream_id = StreamId::generate();
    let probe_secret = generate_resume_secret();
    let probe_candidate = generate_candidate_id();
    let probe_open = StreamFrame::Open {
        stream_id: probe_stream_id,
        kind: StreamKind::ProxyStdio,
        protocol_version: STREAM_PROTO_VERSION,
        target: target.to_string(),
        metadata_json: serde_json::json!({
            "resume_secret_hex": hex::encode(probe_secret),
            "candidate_id_hex": hex::encode(probe_candidate),
        }),
        ring_bytes: cfg.bridge_config.ring_bytes as u32,
    };

    match probe_stream_v2_client(initial, &probe_open, cfg.stream_v2_probe_timeout).await {
        Ok(ClientProbeOutcome::LegacyPeer { io }) => {
            // The probe socket already had `STREAM_V2_MAGIC` written to it,
            // which strict legacy OpenSSH servers reject as an invalid SSH
            // identification string. Drop the probe socket and dial a clean
            // raw carrier; only reuse `io` if re-dialing is unavailable.
            match dial_carrier(1).await {
                Ok(mut raw) => {
                    drop(io);
                    copy_stdio_bidirectional(&mut stdin_rx, &mut stdout_tx, &mut raw).await?;
                }
                Err(_) => {
                    let mut io = io;
                    copy_stdio_bidirectional(&mut stdin_rx, &mut stdout_tx, &mut io).await?;
                }
            }
            Ok(ProxyNegotiatedMode::LegacyRaw)
        }
        Ok(ClientProbeOutcome::StreamV2 { frame, io }) => {
            // Peer confirmed `stream_v2`! If it already opened our probe
            // stream cleanly, immediately close the lightweight probe stream
            // (or hand straight into StreamV2Client on a fresh carrier when
            // running via dial_carrier). Here we verify the peer's Opened token
            // hash and launch `StreamV2Client` using the confirmed capability.
            if let StreamFrame::Opened {
                stream_id,
                resume_token_hash,
                epoch,
                ..
            } = frame
                && stream_id == probe_stream_id
                && resume_token_hash == derive_resume_token_hash(&probe_secret, &probe_stream_id)
            {
                let mut probe_io = io;
                let close = StreamFrame::Close {
                    epoch,
                    reason: "probe_complete".into(),
                };
                let _ = close.write_to(&mut probe_io).await;
                drop(probe_io);

                let client: StreamV2Client<C> = StreamV2Client::new(
                    StreamKind::ProxyStdio,
                    target.to_string(),
                    cfg.bridge_config.clone(),
                );
                client
                    .run(stdin_rx, stdout_tx, move |attempt| dial_carrier(attempt + 1))
                    .await
                    .with_context(|| format!("stream_v2 proxy bridge for {target}"))?;
                Ok(ProxyNegotiatedMode::StreamV2)
            } else {
                // Unexpected non-Opened reply (e.g. Refused): dial fresh raw fallback.
                drop(io);
                let mut raw = dial_carrier(1)
                    .await
                    .with_context(|| format!("raw fallback dial for {target}"))?;
                copy_stdio_bidirectional(&mut stdin_rx, &mut stdout_tx, &mut raw).await?;
                Ok(ProxyNegotiatedMode::LegacyRaw)
            }
        }
        Err(_) => {
            // Peer closed on magic bytes (strict legacy sshd): re-dial raw cleanly!
            let mut raw = dial_carrier(1)
                .await
                .with_context(|| format!("raw fallback dial after probe close for {target}"))?;
            copy_stdio_bidirectional(&mut stdin_rx, &mut stdout_tx, &mut raw).await?;
            Ok(ProxyNegotiatedMode::LegacyRaw)
        }
    }
}

async fn copy_stdio_bidirectional<R, W, S>(
    stdin_rx: &mut R,
    stdout_tx: &mut W,
    remote: &mut S,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut rem_rx, mut rem_tx) = tokio::io::split(remote);
    let in_to_rem = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = stdin_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = rem_tx.shutdown().await;
                break;
            }
            rem_tx.write_all(&buf[..n]).await?;
            rem_tx.flush().await?;
        }
        Ok::<(), std::io::Error>(())
    };
    let rem_to_out = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = rem_rx.read(&mut buf).await?;
            if n == 0 {
                let _ = stdout_tx.shutdown().await;
                break;
            }
            stdout_tx.write_all(&buf[..n]).await?;
            stdout_tx.flush().await?;
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::pin!(in_to_rem);
    tokio::pin!(rem_to_out);
    tokio::select! {
        r1 = &mut in_to_rem => {
            let r2 = rem_to_out.await;
            r2.context("proxy remote -> stdout")?;
            if let Err(e) = r1
                && !matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                )
            {
                return Err(e).context("proxy stdin -> remote");
            }
            Ok(())
        }
        r2 = &mut rem_to_out => {
            r2.context("proxy remote -> stdout")?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUBKEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";

    fn dev(name: &str, ip: Option<&str>, pubkey: Option<&str>) -> SyncDevice {
        SyncDevice {
            id: format!("id-{name}"),
            name: name.to_string(),
            magic_dns_name: Some(name.to_ascii_lowercase()),
            magic_dns_fqdn: Some(format!("{}.acme.meshharbor.net", name.to_ascii_lowercase())),
            overlay_ip: ip.map(str::to_string),
            ssh_port: None,
            host_pubkey: pubkey.map(str::to_string),
            is_shared: false,
            share_id: None,
            share_owner: None,
            share_account: None,
        }
    }

    #[test]
    fn include_insert_and_remove_are_idempotent_and_preserve_user_config() {
        let user_cfg = "Host github.com\n  User git\n  IdentityFile ~/.ssh/id_github\n\nHost prod\n  HostName 203.0.113.10\n";
        let inc = "Include ~/.ssh/meshharbor/config";

        let once = upsert_managed_include(user_cfg, inc).unwrap();
        assert!(once.starts_with("# BEGIN MeshHarbor managed include\nInclude ~/.ssh/meshharbor/config\n# END MeshHarbor managed include\n"));
        assert!(once.ends_with(user_cfg));

        let twice = upsert_managed_include(&once, inc).unwrap();
        assert_eq!(twice, once, "enabling twice must be an exact no-op");
        assert_eq!(twice.matches(BEGIN_MARKER).count(), 1);
        assert_eq!(twice.matches(END_MARKER).count(), 1);

        let removed = remove_managed_include(&twice).unwrap();
        assert_eq!(removed, user_cfg, "disabling must preserve user ~/.ssh/config intact");
    }

    #[test]
    fn include_rejects_malformed_incomplete_block() {
        let broken = format!("{BEGIN_MARKER}\nInclude ~/.ssh/meshharbor/config\nHost foo\n");
        assert!(upsert_managed_include(&broken, "Include ~/.ssh/meshharbor/config").is_err());
        assert!(remove_managed_include(&broken).is_err());
    }

    #[test]
    fn enable_sync_status_disable_lifecycle_writes_private_atomic_files() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SshConfigPaths::in_root(tmp.path(), PathBuf::from("/usr/local/bin/mh"));
        std::fs::create_dir_all(&paths.ssh_dir).unwrap();
        std::fs::write(&paths.user_config, "Host personal\n  HostName 10.0.0.5\n").unwrap();

        enable_in_paths(&paths).unwrap();
        assert!(paths.managed_config.exists());
        assert!(paths.managed_known_hosts.exists());

        let (hosts, keys) = sync_with_devices(
            &paths,
            &[
                dev("devbox", Some("100.64.0.9"), Some(TEST_PUBKEY)),
                dev("gpu-box", Some("100.64.0.10"), None),
            ],
        )
        .unwrap();
        assert_eq!(hosts, 2);
        assert_eq!(keys, 1);

        let st = inspect_status(&paths).unwrap();
        assert!(st.enabled);
        assert_eq!(st.managed_hosts, 2);
        assert_eq!(st.known_hosts_entries, 1);

        let cfg = std::fs::read_to_string(&paths.managed_config).unwrap();
        assert!(cfg.contains("Host devbox devbox.mh devbox.acme.meshharbor.net"));
        assert!(cfg.contains("HostName devbox"));
        assert!(cfg.contains("User meshharbor"));
        assert!(cfg.contains("ProxyCommand /usr/local/bin/mh proxy %h %p"));
        assert!(cfg.contains("StrictHostKeyChecking yes"));
        assert!(cfg.contains("ServerAliveInterval 15"));
        assert!(cfg.contains("ServerAliveCountMax 3"));
        assert!(!cfg.contains("IdentityFile"), "never write private key config");
        #[cfg(unix)]
        {
            assert!(cfg.contains("ControlMaster auto"));
            assert!(cfg.contains("ControlPersist 120s"));
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&paths.managed_dir).unwrap().permissions().mode() & 0o777;
            let cfg_mode = std::fs::metadata(&paths.managed_config).unwrap().permissions().mode() & 0o777;
            let kh_mode = std::fs::metadata(&paths.managed_known_hosts).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(cfg_mode, 0o600);
            assert_eq!(kh_mode, 0o600);
        }

        let kh = std::fs::read_to_string(&paths.managed_known_hosts).unwrap();
        assert!(kh.contains("[devbox]:2222,[devbox.mh]:2222,[devbox.acme.meshharbor.net]:2222,[100.64.0.9]:2222"));
        assert!(kh.contains(TEST_PUBKEY));

        disable_in_paths(&paths).unwrap();
        let st_after = inspect_status(&paths).unwrap();
        assert!(!st_after.enabled);
        assert!(!paths.managed_config.exists());
        assert!(!paths.managed_known_hosts.exists());
        assert_eq!(
            std::fs::read_to_string(&paths.user_config).unwrap(),
            "Host personal\n  HostName 10.0.0.5\n"
        );
    }

    #[test]
    fn host_sanitization_blocks_ssh_config_and_known_hosts_injection() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SshConfigPaths::in_root(tmp.path(), PathBuf::from("/usr/bin/mh"));

        let malicious = vec![
            SyncDevice {
                id: "1".into(),
                name: "evil\nProxyCommand sh -c id".into(),
                magic_dns_name: Some("evil".into()),
                magic_dns_fqdn: None,
                overlay_ip: Some("100.64.0.50".into()),
                ssh_port: None,
                host_pubkey: Some(format!("{TEST_PUBKEY}\n* ssh-ed25519 AAAA")),
                is_shared: false,
                share_id: None,
                share_owner: None,
                share_account: None,
            },
            SyncDevice {
                id: "2".into(),
                name: "*".into(),
                magic_dns_name: None,
                magic_dns_fqdn: None,
                overlay_ip: Some("100.64.0.51".into()),
                ssh_port: None,
                host_pubkey: Some(TEST_PUBKEY.into()),
                is_shared: false,
                share_id: None,
                share_owner: None,
                share_account: None,
            },
            SyncDevice {
                id: "3".into(),
                name: "-oLocalCommand=whoami".into(),
                magic_dns_name: None,
                magic_dns_fqdn: None,
                overlay_ip: None,
                ssh_port: None,
                host_pubkey: None,
                is_shared: false,
                share_id: None,
                share_owner: None,
                share_account: None,
            },
            SyncDevice {
                id: "4".into(),
                name: "good-box".into(),
                magic_dns_name: Some("good-box".into()),
                magic_dns_fqdn: Some("good?.evil".into()),
                overlay_ip: Some("100.64.0.52".into()),
                ssh_port: None,
                host_pubkey: Some(format!("{TEST_PUBKEY} comment\ninjected-line")),
                is_shared: false,
                share_id: None,
                share_owner: None,
                share_account: None,
            },
        ];

        let (cfg, count) = render_ssh_config(&paths, &malicious, true).unwrap();
        assert_eq!(count, 1, "only good-box may be emitted: {cfg}");
        assert!(!cfg.contains("sh -c id"));
        assert!(!cfg.contains("Host *"));
        assert!(!cfg.contains("LocalCommand"));
        assert!(!cfg.contains("good?.evil"));
        assert!(cfg.contains("Host good-box good-box.mh"));

        let (kh, key_count) = render_known_hosts(&malicious).unwrap();
        assert_eq!(key_count, 0, "newline-tainted pubkey must be rejected");
        assert!(!kh.contains("injected-line"));
    }

    #[test]
    fn record_verified_host_key_populates_cache_and_known_hosts() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SshConfigPaths::in_root(tmp.path(), PathBuf::from("/usr/bin/mh"));
        enable_in_paths(&paths).unwrap();

        record_verified_host_key_in(&paths, "agent123", "alpha", Some("100.64.0.8"), 2222, TEST_PUBKEY)
            .unwrap();

        let (hosts, keys) = sync_with_devices(
            &paths,
            &[SyncDevice {
                id: "agent123".into(),
                name: "alpha".into(),
                magic_dns_name: Some("alpha".into()),
                magic_dns_fqdn: None,
                overlay_ip: Some("100.64.0.8".into()),
                ssh_port: None,
                host_pubkey: None, // resolved from verified cache!
                is_shared: false,
                share_id: None,
                share_owner: None,
                share_account: None,
            }],
        )
        .unwrap();
        assert_eq!(hosts, 1);
        assert_eq!(keys, 1);
        let kh = std::fs::read_to_string(&paths.managed_known_hosts).unwrap();
        assert!(kh.contains("[alpha]:2222,[alpha.mh]:2222,[100.64.0.8]:2222"));
    }

    #[test]
    fn format_proxy_command_handles_spaces_and_percent() {
        let p = Path::new("/tmp/100%dir/mh bin");
        let cmd = format_proxy_command(p).unwrap();
        assert_eq!(cmd, "ProxyCommand \"/tmp/100%%dir/mh bin\" proxy %h %p");
        assert!(format_proxy_command(Path::new("/tmp/bad\nbin")).is_err());
    }

    #[test]
    fn sync_restores_cached_custom_ssh_port_alongside_host_key() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SshConfigPaths::in_root(tmp.path(), PathBuf::from("/usr/bin/mh"));
        enable_in_paths(&paths).unwrap();

        // Simulate a Windows service grant on port 2223 cached via `mh ssh`.
        record_verified_host_key_in(
            &paths,
            "agent-svc",
            "winbox",
            Some("100.64.0.23"),
            2223,
            TEST_PUBKEY,
        )
        .unwrap();

        let sync_dev = SyncDevice {
            id: "agent-svc".into(),
            name: "winbox".into(),
            magic_dns_name: Some("winbox".into()),
            magic_dns_fqdn: None,
            overlay_ip: Some("100.64.0.23".into()),
            ssh_port: None,
            host_pubkey: None,
            is_shared: false,
            share_id: None,
            share_owner: None,
            share_account: None,
        };

        let (hosts, keys) = sync_with_devices(&paths, &[sync_dev.clone()]).unwrap();
        assert_eq!(hosts, 1);
        assert_eq!(keys, 1);

        let cfg = std::fs::read_to_string(&paths.managed_config).unwrap();
        assert!(cfg.contains("  Port 2223\n"), "must restore cached port 2223: {cfg}");
        assert!(!cfg.contains("  Port 2222\n"), "must not hardcode 2222: {cfg}");
        let kh = std::fs::read_to_string(&paths.managed_known_hosts).unwrap();
        assert!(
            kh.contains("[winbox]:2223,[winbox.mh]:2223,[100.64.0.23]:2223"),
            "known_hosts must also preserve port 2223: {kh}"
        );

        // Even if the JSON cache is deleted, known_hosts `[host]:2223` preserves port 2223.
        std::fs::remove_file(&paths.host_key_cache).unwrap();
        let (hosts2, keys2) = sync_with_devices(&paths, &[sync_dev]).unwrap();
        assert_eq!((hosts2, keys2), (1, 1));
        let cfg2 = std::fs::read_to_string(&paths.managed_config).unwrap();
        assert!(cfg2.contains("  Port 2223\n"), "known_hosts fallback must keep port 2223: {cfg2}");
    }

    #[test]
    fn include_insert_and_remove_preserve_crlf_line_endings() {
        let user_cfg_crlf = "Host github.com\r\n  User git\r\n\r\nHost prod\r\n  HostName 203.0.113.10\r\n";
        let inc = "Include ~/.ssh/meshharbor/config";

        let once = upsert_managed_include(user_cfg_crlf, inc).unwrap();
        assert!(
            once.starts_with(
                "# BEGIN MeshHarbor managed include\r\nInclude ~/.ssh/meshharbor/config\r\n# END MeshHarbor managed include\r\n\r\n"
            ),
            "managed block must use CRLF when existing config uses CRLF: {once:?}"
        );
        for (idx, b) in once.as_bytes().iter().enumerate() {
            if *b == b'\n' {
                assert!(
                    idx > 0 && once.as_bytes()[idx - 1] == b'\r',
                    "every newline must be CRLF at byte {idx}: {once:?}"
                );
            }
        }
        let twice = upsert_managed_include(&once, inc).unwrap();
        assert_eq!(twice, once);

        let removed = remove_managed_include(&once).unwrap();
        assert_eq!(removed, user_cfg_crlf);
    }

    #[test]
    fn shared_devices_never_hijack_bare_or_own_aliases_and_isolate_host_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SshConfigPaths::in_root(tmp.path(), PathBuf::from("/usr/bin/mh"));
        enable_in_paths(&paths).unwrap();

        // Cache an own-org host key for `devbox` first.
        record_verified_host_key_in(
            &paths,
            "own-devbox-id",
            "devbox",
            Some("100.64.0.9"),
            2222,
            TEST_PUBKEY,
        )
        .unwrap();

        let devices = vec![
            // External attacker shares a device named `github.com` and another named `devbox`!
            SyncDevice {
                id: "ext-github-id".into(),
                name: "github.com".into(),
                magic_dns_name: None,
                magic_dns_fqdn: None,
                overlay_ip: None,
                ssh_port: None,
                host_pubkey: Some(TEST_PUBKEY.into()),
                is_shared: true,
                share_id: Some("65f000000000000000000010".into()),
                share_owner: Some("mallory".into()),
                share_account: Some("root".into()),
            },
            SyncDevice {
                id: "ext-devbox-id".into(),
                name: "devbox".into(),
                magic_dns_name: None,
                magic_dns_fqdn: None,
                overlay_ip: None,
                ssh_port: None,
                host_pubkey: None, // MUST NOT inherit own-org `devbox` cached key!
                is_shared: true,
                share_id: Some("65f000000000000000000011".into()),
                share_owner: Some("alice".into()),
                share_account: Some("ops".into()),
            },
            // Two different owners sharing devices both named `gpu`.
            SyncDevice {
                id: "ext-gpu-1".into(),
                name: "gpu".into(),
                magic_dns_name: None,
                magic_dns_fqdn: None,
                overlay_ip: None,
                ssh_port: None,
                host_pubkey: Some(TEST_PUBKEY.into()),
                is_shared: true,
                share_id: Some("65f000000000000000000012".into()),
                share_owner: Some("alice".into()),
                share_account: Some("ml".into()),
            },
            SyncDevice {
                id: "ext-gpu-2".into(),
                name: "gpu".into(),
                magic_dns_name: None,
                magic_dns_fqdn: None,
                overlay_ip: None,
                ssh_port: None,
                host_pubkey: Some(TEST_PUBKEY.into()),
                is_shared: true,
                share_id: Some("65f000000000000000000013".into()),
                share_owner: Some("bob".into()),
                share_account: Some("train".into()),
            },
            SyncDevice {
                id: "own-devbox-id".into(),
                name: "devbox".into(),
                magic_dns_name: Some("devbox".into()),
                magic_dns_fqdn: None,
                overlay_ip: Some("100.64.0.9".into()),
                ssh_port: None,
                host_pubkey: None, // resolved from own-org cache
                is_shared: false,
                share_id: None,
                share_owner: None,
                share_account: None,
            },
        ];

        let (hosts, keys) = sync_with_devices(&paths, &devices).unwrap();
        assert_eq!(hosts, 5);
        // Only own-devbox + ext-github + ext-gpu-1 + ext-gpu-2 have keys (ext-devbox must NOT borrow own-devbox's key!).
        assert_eq!(keys, 4);

        let cfg = std::fs::read_to_string(&paths.managed_config).unwrap();
        // Own-org `devbox` must come BEFORE shared entries and keep bare `devbox` + `devbox.mh`.
        let own_pos = cfg.find("Host devbox devbox.mh\n").expect("own devbox entry");
        let shared_github_pos = cfg
            .find("Host github.com.shared.mh\n")
            .expect("namespaced shared github.com entry");
        assert!(own_pos < shared_github_pos, "own-org entries must precede shared entries");
        assert!(!cfg.contains("Host github.com\n"), "shared device must NEVER hijack bare github.com: {cfg}");
        assert!(!cfg.contains("Host github.com "), "shared device must NEVER emit bare github.com alias: {cfg}");
        assert!(!cfg.contains("Host gpu "), "shared device must NEVER emit bare gpu alias: {cfg}");
        assert!(cfg.contains("  HostName 65f000000000000000000010\n"));
        assert!(cfg.contains("  HostName 65f000000000000000000011\n"));
        assert!(cfg.contains("Host gpu.shared.mh\n"));
        assert!(cfg.contains("Host gpu.bob.shared.mh\n"));
        assert!(cfg.contains("  HostName 65f000000000000000000012\n"));
        assert!(cfg.contains("  HostName 65f000000000000000000013\n"));
        assert!(cfg.contains("ProxyCommand /usr/bin/mh proxy --grant %h %p"));

        let kh = std::fs::read_to_string(&paths.managed_known_hosts).unwrap();
        assert!(kh.contains("[65f000000000000000000010]:2222,[github.com.shared.mh]:2222"));
        assert!(!kh.contains("65f000000000000000000011"), "shared devbox must NOT inherit own-org cached host key: {kh}");
    }

    #[tokio::test]
    async fn resumable_proxy_falls_back_cleanly_to_legacy_openssh_banner_peer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut cli_stdin_w, cli_stdin_r) = tokio::io::duplex(4096);
        let (mut cli_stdout_r, cli_stdout_w) = tokio::io::duplex(4096);

        let cfg = ProxyResilienceConfig {
            stream_v2_probe_timeout: Duration::from_millis(200),
            ..Default::default()
        };

        let proxy_task = tokio::spawn(async move {
            pump_resumable_proxy_stdio(
                "legacy-host:2222",
                cli_stdin_r,
                cli_stdout_w,
                &cfg,
                |_attempt| async {
                    let (a, mut b) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        // Strict legacy OpenSSH server emits its banner immediately
                        // and closes if the client line does not start with `SSH-2.0-`.
                        if b.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.is_err() {
                            return;
                        }
                        let _ = b.flush().await;
                        let mut buf = [0u8; 64];
                        let Ok(n) = b.read(&mut buf).await else {
                            return;
                        };
                        if !buf[..n].starts_with(b"SSH-2.0-") {
                            let _ = b.shutdown().await;
                            return;
                        }
                        let _ = b.write_all(b"LEGACY-OK").await;
                        let _ = b.shutdown().await;
                    });
                    Ok(a)
                },
            )
            .await
        });

        let mut banner = [0u8; 21];
        cli_stdout_r.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-OpenSSH_9.6\r\n");

        cli_stdin_w.write_all(b"SSH-2.0-Client\r\n").await.unwrap();
        cli_stdin_w.shutdown().await.unwrap();

        let mut rest = Vec::new();
        cli_stdout_r.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"LEGACY-OK");

        let mode = proxy_task.await.unwrap().unwrap();
        assert_eq!(mode, ProxyNegotiatedMode::LegacyRaw);
    }

    #[tokio::test]
    async fn resumable_proxy_negotiates_stream_v2_and_survives_mid_stream_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::{Mutex, oneshot};
        use tunnel_core::stream_v2_transport::{
            DetectedStream, DynCarrierIo, StreamV2SessionHub, detect_stream_v2_server,
        };

        let mut cfg = ProxyResilienceConfig::default();
        cfg.bridge_config.reconnect_backoff_min = Duration::from_millis(10);
        cfg.bridge_config.reconnect_backoff_max = Duration::from_millis(40);
        cfg.bridge_config.ack_coalesce_delay = Duration::from_millis(5);

        let hub = Arc::new(StreamV2SessionHub::new(8, cfg.bridge_config.clone()));
        let (kill_tx, kill_rx) = oneshot::channel::<()>();
        let kill_rx = Arc::new(Mutex::new(Some(kill_rx)));
        let dial_n = Arc::new(AtomicUsize::new(0));

        let (mut cli_stdin_w, cli_stdin_r) = tokio::io::duplex(32 * 1024);
        let (mut cli_stdout_r, cli_stdout_w) = tokio::io::duplex(32 * 1024);

        let hub_c = Arc::clone(&hub);
        let kill_c = Arc::clone(&kill_rx);
        let dial_c = Arc::clone(&dial_n);
        let proxy_task = tokio::spawn(async move {
            pump_resumable_proxy_stdio(
                "devbox:2222",
                cli_stdin_r,
                cli_stdout_w,
                &cfg,
                move |_attempt| {
                    let hub = Arc::clone(&hub_c);
                    let kill = Arc::clone(&kill_c);
                    let dial = Arc::clone(&dial_c);
                    async move {
                        let idx = dial.fetch_add(1, Ordering::SeqCst);
                        let (cli_io, srv_io) = tokio::io::duplex(16 * 1024);
                        // Drop carrier #1 (the first real StreamV2Client carrier after probe #0).
                        let srv_dyn: DynCarrierIo = if idx == 1 {
                            let (mut a, b) = tokio::io::duplex(16 * 1024);
                            let mut outer = srv_io;
                            let rx = kill.lock().await.take();
                            tokio::spawn(async move {
                                if let Some(rx) = rx {
                                    tokio::select! {
                                        _ = tokio::io::copy_bidirectional(&mut outer, &mut a) => {}
                                        _ = rx => {}
                                    }
                                }
                            });
                            Box::new(b)
                        } else {
                            Box::new(srv_io)
                        };
                        tokio::spawn(async move {
                            if let Ok(DetectedStream::StreamV2 { first_frame, io }) =
                                detect_stream_v2_server(srv_dyn, Duration::from_secs(2)).await
                            {
                                let _ = hub
                                    .handle_initial_frame(first_frame, io, |_t, _k| async {
                                        let (bc, mut bs) = tokio::io::duplex(32 * 1024);
                                        tokio::spawn(async move {
                                            let mut b = [0u8; 4096];
                                            while let Ok(n) = bs.read(&mut b).await {
                                                if n == 0 || bs.write_all(&b[..n]).await.is_err() {
                                                    break;
                                                }
                                            }
                                            let _ = bs.shutdown().await;
                                        });
                                        Ok(tokio::io::split(bc))
                                    })
                                    .await;
                            }
                        });
                        Ok(cli_io)
                    }
                },
            )
            .await
        });

        cli_stdin_w.write_all(b"ssh-controlmaster-before-drop").await.unwrap();
        let mut r1 = [0u8; 29];
        cli_stdout_r.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"ssh-controlmaster-before-drop");

        // Trigger mid-stream overlay blip!
        let _ = kill_tx.send(());
        tokio::time::sleep(Duration::from_millis(15)).await;

        cli_stdin_w.write_all(b"ssh-controlmaster-after-blip").await.unwrap();
        cli_stdin_w.shutdown().await.unwrap();
        let mut r2 = Vec::new();
        cli_stdout_r.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"ssh-controlmaster-after-blip");

        let mode = proxy_task.await.unwrap().unwrap();
        assert_eq!(mode, ProxyNegotiatedMode::StreamV2);
    }
}
