// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor-supervised Xray-core compatibility engine sidecar.
//!
//! Launches and supervises a host-installed `xray` binary strictly for protocol
//! compatibility (`VLESS + xtls-rprx-vision + REALITY` and optional multi-user
//! `Shadowsocks-2022` SIP023 EIH inbounds) with ZERO dependency on Xboard or
//! `xboard-node`.
//!
//! Feature-gated out of lean OpenWrt `router` builds (`#[cfg(all(feature = "vpn-client",
//! not(feature = "router")))]`) so the 11.6 MB router flash budget pays zero overhead.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, Notify};

/// Environment variable pointing to an explicit `xray` executable path.
pub const ENV_MESHHARBOR_XRAY_BIN: &str = "MESHHARBOR_XRAY_BIN";

/// Default filesystem search order when [`ENV_MESHHARBOR_XRAY_BIN`] is unset.
pub const DEFAULT_XRAY_SEARCH_PATHS: &[&str] = &[
    "/usr/local/bin/xray",
    "/usr/bin/xray",
    "/opt/xray/xray",
];

const DEFAULT_XRAY_VISION_FLOW: &str = "xtls-rprx-vision";
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const DEFAULT_HEALTHY_RESET_WINDOW: Duration = Duration::from_secs(60);
const STATS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(3);

/// Stable per-user protocol credentials granted to one [`VpnCellSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrayAuthorizedUser {
    /// Stable MeshHarbor user identifier (encoded into Xray's `email` stats tag).
    pub user_id: String,
    /// Stable VLESS UUID (hyphenated or 32-hex) for `vless` Vision + REALITY cells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_uuid: Option<String>,
    /// Optional VLESS flow override (defaults to `"xtls-rprx-vision"` on Vision cells).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_flow: Option<String>,
    /// Base64-encoded SIP023 user PSK (`uPSK`) for `shadowsocks` 2022 multi-user EIH cells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss2022_user_psk_b64: Option<String>,
}

/// Supported compatibility inbound protocol for one MeshHarbor VPN matrix cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum XrayInboundProtocol {
    /// `VLESS + xtls-rprx-vision + REALITY` inbound.
    VlessRealityVision {
        dest: String,
        server_names: Vec<String>,
        private_key: String,
        short_ids: Vec<String>,
        #[serde(default)]
        xver: u8,
    },
    /// Multi-user `Shadowsocks-2022` (`2022-blake3-aes-256-gcm` / `2022-blake3-aes-128-gcm`)
    /// inbound using SIP023 `clients` EIH.
    Shadowsocks2022 {
        method: String,
        server_psk_b64: String,
        #[serde(default = "default_ss_network")]
        network: String,
    },
}

fn default_ss_network() -> String {
    "tcp,udp".to_string()
}

/// Logical MeshHarbor VPN cell specification rendered into one deterministic Xray inbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnCellSpec {
    pub cell_id: String,
    #[serde(default = "default_listen_ip")]
    pub listen_ip: String,
    pub listen_port: u16,
    #[serde(default)]
    pub tag: String,
    pub protocol: XrayInboundProtocol,
    #[serde(default)]
    pub users: Vec<XrayAuthorizedUser>,
}

fn default_listen_ip() -> String {
    "0.0.0.0".to_string()
}

impl VpnCellSpec {
    fn resolved_tag(&self) -> String {
        let trimmed = self.tag.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
        let proto_slug = match &self.protocol {
            XrayInboundProtocol::VlessRealityVision { .. } => "vless-reality",
            XrayInboundProtocol::Shadowsocks2022 { .. } => "ss2022",
        };
        format!("cell-{}-{proto_slug}-{}", self.cell_id.trim(), self.listen_port)
    }
}

/// Deterministic output of [`render_xray_config_json`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedXrayConfig {
    pub json: String,
    pub sha256: String,
    pub cell_count: usize,
    pub user_count: usize,
}

/// Runtime configuration for [`XraySidecarManager`].
#[derive(Debug, Clone)]
pub struct XraySidecarConfig {
    /// Explicit `xray` binary path; when `None`, auto-discovers via [`discover_xray_binary`].
    pub binary_path: Option<PathBuf>,
    /// Working directory where `xray-config.json` is atomically staged & swapped.
    pub work_dir: PathBuf,
    /// Optional loopback gRPC/Stats API listen address (e.g. `127.0.0.1:10085`).
    pub api_listen: Option<SocketAddr>,
    /// Xray log level (`"none"`, `"error"`, `"warning"`, `"info"`).
    pub log_level: String,
    /// Initial crash restart backoff (injectable for fast unit tests).
    pub initial_backoff: Duration,
    /// Maximum exponential crash restart backoff.
    pub max_backoff: Duration,
    /// Continuous healthy runtime window before resetting consecutive crash streak.
    pub healthy_reset_window: Duration,
}

impl XraySidecarConfig {
    pub fn new(work_dir: PathBuf) -> Self {
        Self {
            binary_path: None,
            work_dir,
            api_listen: None,
            log_level: "warning".to_string(),
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            healthy_reset_window: DEFAULT_HEALTHY_RESET_WINDOW,
        }
    }
}

/// Result of [`XraySidecarManager::apply_cells`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrayApplyResult {
    pub config_path: PathBuf,
    pub config_sha256: String,
    pub cell_count: usize,
    pub user_count: usize,
    pub reloaded: bool,
    pub running: bool,
}

/// Live health & supervision snapshot returned by [`XraySidecarManager::snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XraySidecarStatus {
    pub running: bool,
    pub binary_path: Option<String>,
    pub config_path: String,
    pub config_sha256: Option<String>,
    pub cell_count: usize,
    pub user_count: usize,
    pub reloads: u64,
    pub restarts: u64,
    pub consecutive_crashes: u32,
    pub last_error: Option<String>,
}

/// Per-cell, per-user traffic sample parsed from Xray's local `StatsService`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrayUserUsageSample {
    pub cell_id: String,
    pub user_id: String,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
}

/// Pure, testable `xray` binary discovery helper.
///
/// Checks `env_override` first (if non-empty), then `search_paths` in order.
/// Returns the first existing regular file (and executable on Unix).
pub fn discover_xray_binary_from(
    env_override: Option<&str>,
    search_paths: &[&str],
) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(search_paths.len() + 1);
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(PathBuf::from(raw));
    }
    for &p in search_paths {
        candidates.push(PathBuf::from(p));
    }
    candidates.into_iter().find(|p| is_usable_executable(p))
}

/// Auto-discover an installed `xray` binary (`MESHHARBOR_XRAY_BIN`,
/// `/usr/local/bin/xray`, `/usr/bin/xray`, `/opt/xray/xray`).
pub fn discover_xray_binary() -> Option<PathBuf> {
    let env_val = std::env::var(ENV_MESHHARBOR_XRAY_BIN).ok();
    discover_xray_binary_from(env_val.as_deref(), DEFAULT_XRAY_SEARCH_PATHS)
}

fn is_usable_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn decode_psk_len(b64_raw: &str) -> Result<usize> {
    let trimmed = b64_raw.trim();
    if trimmed.is_empty() {
        bail!("empty base64 PSK");
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .context("invalid base64 PSK")?;
    Ok(bytes.len())
}

fn expected_ss2022_key_len(method: &str) -> Result<usize> {
    match method.trim().to_ascii_lowercase().as_str() {
        "2022-blake3-aes-128-gcm" => Ok(16),
        "2022-blake3-aes-256-gcm" => Ok(32),
        other => bail!(
            "unsupported Xray multi-user SS2022 method {other:?} (expected 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm)"
        ),
    }
}

fn format_user_email(cell_id: &str, user_id: &str) -> String {
    format!("{}|{}", cell_id.trim(), user_id.trim())
}

/// Deterministically render a complete Xray-core JSON configuration from MeshHarbor
/// [`VpnCellSpec`] definitions and authorized stable user credentials.
///
/// Cells and users are canonically sorted before emission so identical logical state
/// ALWAYS yields byte-identical JSON and an identical SHA-256 digest (zero spurious reloads).
pub fn render_xray_config_json(
    cells: &[VpnCellSpec],
    api_listen: Option<SocketAddr>,
    log_level: &str,
) -> Result<RenderedXrayConfig> {
    let mut sorted_cells: Vec<&VpnCellSpec> = cells.iter().collect();
    sorted_cells.sort_by(|a, b| {
        a.cell_id
            .cmp(&b.cell_id)
            .then_with(|| a.listen_port.cmp(&b.listen_port))
            .then_with(|| a.resolved_tag().cmp(&b.resolved_tag()))
    });

    let mut inbounds: Vec<serde_json::Value> = Vec::with_capacity(sorted_cells.len() + 1);
    let mut seen_tags = std::collections::HashSet::new();
    let mut seen_ports = std::collections::HashSet::new();
    let mut total_user_bindings = 0usize;

    if let Some(api_addr) = api_listen {
        if !api_addr.ip().is_loopback() {
            bail!(
                "Xray Stats API listen address {api_addr} must be loopback (127.0.0.1 / ::1)"
            );
        }
        inbounds.push(serde_json::json!({
            "tag": "mh-api-in",
            "listen": api_addr.ip().to_string(),
            "port": api_addr.port(),
            "protocol": "dokodemo-door",
            "settings": {
                "address": api_addr.ip().to_string()
            }
        }));
    }

    for cell in &sorted_cells {
        let cell_id = cell.cell_id.trim();
        if cell_id.is_empty() || cell_id.contains('|') || cell_id.contains(">>>") {
            bail!("invalid VpnCellSpec.cell_id {cell_id:?}");
        }
        if cell.listen_port == 0 {
            bail!("VpnCellSpec '{cell_id}' listen_port must be 1..=65535");
        }
        let listen_ip = cell.listen_ip.trim();
        if listen_ip.is_empty() {
            bail!("VpnCellSpec '{cell_id}' listen_ip must not be empty");
        }
        let tag = cell.resolved_tag();
        if !seen_tags.insert(tag.clone()) {
            bail!("duplicate Xray inbound tag '{tag}'");
        }
        let port_key = (listen_ip.to_string(), cell.listen_port);
        if !seen_ports.insert(port_key) {
            bail!(
                "duplicate Xray inbound listen socket {listen_ip}:{}",
                cell.listen_port
            );
        }

        let mut sorted_users: Vec<&XrayAuthorizedUser> = cell.users.iter().collect();
        sorted_users.sort_by(|a, b| a.user_id.cmp(&b.user_id));
        let mut seen_users = std::collections::HashSet::new();

        match &cell.protocol {
            XrayInboundProtocol::VlessRealityVision {
                dest,
                server_names,
                private_key,
                short_ids,
                xver,
            } => {
                let dest_clean = dest.trim();
                let priv_clean = private_key.trim();
                if dest_clean.is_empty() {
                    bail!("VpnCellSpec '{cell_id}' VLESS-REALITY dest must not be empty");
                }
                if priv_clean.is_empty() {
                    bail!("VpnCellSpec '{cell_id}' VLESS-REALITY private_key must not be empty");
                }
                let mut clean_snis: Vec<String> = server_names
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                clean_snis.sort();
                clean_snis.dedup();
                if clean_snis.is_empty() {
                    bail!("VpnCellSpec '{cell_id}' VLESS-REALITY requires at least one server_name");
                }
                let mut clean_sids: Vec<String> = short_ids
                    .iter()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .collect();
                clean_sids.sort();
                clean_sids.dedup();
                if clean_sids.is_empty() {
                    clean_sids.push(String::new());
                }

                let mut clients = Vec::with_capacity(sorted_users.len());
                for u in sorted_users {
                    let uid = u.user_id.trim();
                    if uid.is_empty() || !seen_users.insert(uid.to_string()) {
                        continue;
                    }
                    let Some(uuid_str) = u.vless_uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    let flow = u
                        .vless_flow
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(DEFAULT_XRAY_VISION_FLOW);
                    clients.push(serde_json::json!({
                        "id": uuid_str,
                        "flow": flow,
                        "email": format_user_email(cell_id, uid),
                        "level": 0,
                    }));
                    total_user_bindings += 1;
                }

                inbounds.push(serde_json::json!({
                    "tag": tag,
                    "listen": listen_ip,
                    "port": cell.listen_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": clients,
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "show": false,
                            "dest": dest_clean,
                            "xver": xver,
                            "serverNames": clean_snis,
                            "privateKey": priv_clean,
                            "shortIds": clean_sids,
                        }
                    },
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic"],
                        "routeOnly": true,
                    }
                }));
            }
            XrayInboundProtocol::Shadowsocks2022 {
                method,
                server_psk_b64,
                network,
            } => {
                let req_len = expected_ss2022_key_len(method)?;
                let srv_len = decode_psk_len(server_psk_b64)
                    .with_context(|| format!("VpnCellSpec '{cell_id}' invalid server_psk_b64"))?;
                if srv_len != req_len {
                    bail!(
                        "VpnCellSpec '{cell_id}' server_psk_b64 decoded to {srv_len} bytes, expected {req_len} for {method}"
                    );
                }
                let net_clean = if network.trim().is_empty() {
                    "tcp,udp"
                } else {
                    network.trim()
                };

                let mut clients = Vec::with_capacity(sorted_users.len());
                for u in sorted_users {
                    let uid = u.user_id.trim();
                    if uid.is_empty() || !seen_users.insert(uid.to_string()) {
                        continue;
                    }
                    let Some(upsk_b64) = u
                        .ss2022_user_psk_b64
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let u_len = decode_psk_len(upsk_b64).with_context(|| {
                        format!("VpnCellSpec '{cell_id}' user '{uid}' invalid ss2022_user_psk_b64")
                    })?;
                    if u_len != req_len {
                        bail!(
                            "VpnCellSpec '{cell_id}' user '{uid}' ss2022_user_psk_b64 decoded to {u_len} bytes, expected {req_len} for {method}"
                        );
                    }
                    clients.push(serde_json::json!({
                        "password": upsk_b64,
                        "email": format_user_email(cell_id, uid),
                        "level": 0,
                    }));
                    total_user_bindings += 1;
                }

                inbounds.push(serde_json::json!({
                    "tag": tag,
                    "listen": listen_ip,
                    "port": cell.listen_port,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": method.trim().to_ascii_lowercase(),
                        "password": server_psk_b64.trim(),
                        "network": net_clean,
                        "clients": clients,
                    },
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic"],
                        "routeOnly": true,
                    }
                }));
            }
        }
    }

    let clean_level = match log_level.trim().to_ascii_lowercase().as_str() {
        "none" => "none",
        "error" => "error",
        "info" => "info",
        "debug" => "debug",
        _ => "warning",
    };

    let mut root = serde_json::Map::new();
    root.insert("log".to_string(), serde_json::json!({ "loglevel": clean_level }));
    root.insert("stats".to_string(), serde_json::json!({}));
    root.insert(
        "policy".to_string(),
        serde_json::json!({
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true
                }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true
            }
        }),
    );

    if api_listen.is_some() {
        root.insert(
            "api".to_string(),
            serde_json::json!({
                "tag": "mh-api",
                "services": ["StatsService"]
            }),
        );
        root.insert(
            "routing".to_string(),
            serde_json::json!({
                "domainStrategy": "AsIs",
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["mh-api-in"],
                        "outboundTag": "mh-api"
                    }
                ]
            }),
        );
    }

    root.insert("inbounds".to_string(), serde_json::Value::Array(inbounds));
    root.insert(
        "outbounds".to_string(),
        serde_json::json!([
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ]),
    );

    let json = serde_json::to_string_pretty(&serde_json::Value::Object(root))
        .context("serialize deterministic Xray JSON config")?;
    let sha256 = hex::encode(Sha256::digest(json.as_bytes()));

    Ok(RenderedXrayConfig {
        json,
        sha256,
        cell_count: sorted_cells.len(),
        user_count: total_user_bindings,
    })
}

/// Parse JSON output from `xray api statsquery --server=<addr> -pattern user>>>` into
/// deterministic per-`(cell_id, user_id)` directional byte deltas.
pub fn parse_xray_stats_json(raw: &str) -> Result<Vec<XrayUserUsageSample>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: serde_json::Value =
        serde_json::from_str(trimmed).context("parse Xray statsquery JSON response")?;
    let stats_arr = val
        .get("stat")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut by_key: BTreeMap<(String, String), (u64, u64)> = BTreeMap::new();
    for item in stats_arr {
        let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let bytes = match item.get("value") {
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
            _ => 0,
        };
        // Xray stat key format: `user>>><cell_id>|<user_id>>>>traffic>>>uplink|downlink`
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() != 4 || parts[0] != "user" || parts[2] != "traffic" {
            continue;
        }
        let (cell_id, user_id) = match parts[1].split_once('|') {
            Some((c, u)) if !c.is_empty() && !u.is_empty() => (c.to_string(), u.to_string()),
            _ => ("default".to_string(), parts[1].to_string()),
        };
        let entry = by_key.entry((cell_id, user_id)).or_insert((0, 0));
        match parts[3] {
            "uplink" => entry.0 = entry.0.saturating_add(bytes),
            "downlink" => entry.1 = entry.1.saturating_add(bytes),
            _ => {}
        }
    }

    Ok(by_key
        .into_iter()
        .map(|((cell_id, user_id), (uplink_bytes, downlink_bytes))| XrayUserUsageSample {
            cell_id,
            user_id,
            uplink_bytes,
            downlink_bytes,
        })
        .collect())
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Atomically write `content` to `dest` via sibling temp file + `fsync` + `rename`.
pub fn write_file_atomic_fsync(dest: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent directory {}", parent.display()))?;
    }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("xray-config.json");
    let tmp_path = dest.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp_path)
            .with_context(|| format!("create staging file {}", tmp_path.display()))?;
        f.write_all(content)
            .with_context(|| format!("write staging file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync staging file {}", tmp_path.display()))?;
    }
    std::fs::rename(&tmp_path, dest).with_context(|| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("atomic rename {} -> {}", tmp_path.display(), dest.display())
    })?;
    #[cfg(unix)]
    if let Some(parent) = dest.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

struct XraySidecarState {
    binary_path: Option<PathBuf>,
    config_sha256: Option<String>,
    cell_count: usize,
    user_count: usize,
    last_error: Option<String>,
    supervisor_task: Option<tokio::task::JoinHandle<()>>,
}

/// MeshHarbor-supervised Xray-core sidecar process manager.
///
/// Owns deterministic config rendering, atomic `fsync` + `rename` config swaps,
/// graceful reload on cell/credential updates, proactive `child.wait()` crash watchdog
/// with bounded exponential backoff, and per-user Stats API usage collection.
pub struct XraySidecarManager {
    cfg: XraySidecarConfig,
    config_path: PathBuf,
    apply_lock: AsyncMutex<()>,
    state: Mutex<XraySidecarState>,
    running: AtomicBool,
    stopped: AtomicBool,
    reloads: AtomicU64,
    restarts: AtomicU64,
    consecutive_crashes: AtomicU32,
    reload_notify: Notify,
    stop_notify: Notify,
}

impl XraySidecarManager {
    pub fn new(cfg: XraySidecarConfig) -> Arc<Self> {
        let config_path = cfg.work_dir.join("xray-config.json");
        let resolved_bin = cfg
            .binary_path
            .clone()
            .filter(|p| is_usable_executable(p))
            .or_else(discover_xray_binary);
        Arc::new(Self {
            cfg,
            config_path,
            apply_lock: AsyncMutex::new(()),
            state: Mutex::new(XraySidecarState {
                binary_path: resolved_bin,
                config_sha256: None,
                cell_count: 0,
                user_count: 0,
                last_error: None,
                supervisor_task: None,
            }),
            running: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            reloads: AtomicU64::new(0),
            restarts: AtomicU64::new(0),
            consecutive_crashes: AtomicU32::new(0),
            reload_notify: Notify::new(),
            stop_notify: Notify::new(),
        })
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Re-run binary resolution (respecting explicit `cfg.binary_path` first).
    fn resolve_binary(&self) -> Option<PathBuf> {
        let found = self
            .cfg
            .binary_path
            .clone()
            .filter(|p| is_usable_executable(p))
            .or_else(discover_xray_binary);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.binary_path = found.clone();
        found
    }

    /// Atomically render, swap, and apply `cells` to the supervised `xray` sidecar.
    ///
    /// - Identical logical config (`sha256` unchanged while supervisor is live) is a zero-churn no-op.
    /// - Empty `cells` stops any running child cleanly after writing the empty config.
    /// - Updated non-empty `cells` atomically swaps `xray-config.json` and triggers a clean reload.
    pub async fn apply_cells(self: &Arc<Self>, cells: Vec<VpnCellSpec>) -> Result<XrayApplyResult> {
        let _guard = self.apply_lock.lock().await;
        let rendered = render_xray_config_json(&cells, self.cfg.api_listen, &self.cfg.log_level)?;

        if cells.is_empty() {
            write_file_atomic_fsync(&self.config_path, rendered.json.as_bytes())?;
            self.stop_supervisor_locked().await;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.config_sha256 = Some(rendered.sha256.clone());
            st.cell_count = 0;
            st.user_count = 0;
            st.last_error = None;
            return Ok(XrayApplyResult {
                config_path: self.config_path.clone(),
                config_sha256: rendered.sha256,
                cell_count: 0,
                user_count: 0,
                reloaded: false,
                running: false,
            });
        }

        let Some(binary_path) = self.resolve_binary() else {
            let msg = format!(
                "xray binary not found (checked {ENV_MESHHARBOR_XRAY_BIN} and {:?})",
                DEFAULT_XRAY_SEARCH_PATHS
            );
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .last_error = Some(msg.clone());
            bail!("{msg}");
        };

        let (already_same, supervisor_live) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let same = st.config_sha256.as_deref() == Some(rendered.sha256.as_str());
            let live = st
                .supervisor_task
                .as_ref()
                .is_some_and(|h| !h.is_finished());
            (same, live)
        };

        if already_same && supervisor_live {
            return Ok(XrayApplyResult {
                config_path: self.config_path.clone(),
                config_sha256: rendered.sha256,
                cell_count: rendered.cell_count,
                user_count: rendered.user_count,
                reloaded: false,
                running: self.running.load(Ordering::Acquire),
            });
        }

        write_file_atomic_fsync(&self.config_path, rendered.json.as_bytes())?;

        let reloaded = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.config_sha256 = Some(rendered.sha256.clone());
            st.cell_count = rendered.cell_count;
            st.user_count = rendered.user_count;
            st.last_error = None;
            if supervisor_live {
                self.reload_notify.notify_one();
                true
            } else {
                self.stopped.store(false, Ordering::Release);
                let mgr = Arc::clone(self);
                let bin = binary_path;
                st.supervisor_task = Some(tokio::spawn(async move {
                    mgr.supervise_loop(bin).await;
                }));
                false
            }
        };

        Ok(XrayApplyResult {
            config_path: self.config_path.clone(),
            config_sha256: rendered.sha256,
            cell_count: rendered.cell_count,
            user_count: rendered.user_count,
            reloaded,
            running: self.running.load(Ordering::Acquire),
        })
    }

    async fn supervise_loop(self: Arc<Self>, binary_path: PathBuf) {
        let initial_backoff = self.cfg.initial_backoff.max(Duration::from_millis(10));
        let max_backoff = self.cfg.max_backoff.max(initial_backoff);
        let healthy_window = self.cfg.healthy_reset_window;

        loop {
            if self.stopped.load(Ordering::Acquire) {
                self.running.store(false, Ordering::Release);
                return;
            }

            let mut cmd = Command::new(&binary_path);
            cmd.arg("run")
                .arg("-c")
                .arg(&self.config_path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let msg = format!("failed to spawn xray {}: {e}", binary_path.display());
                    tracing::warn!(error = %msg, "xray_sidecar: spawn failed");
                    self.running.store(false, Ordering::Release);
                    self.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .last_error = Some(msg);
                    let streak = self
                        .consecutive_crashes
                        .fetch_add(1, Ordering::AcqRel)
                        .saturating_add(1);
                    let backoff = compute_bounded_backoff(initial_backoff, max_backoff, streak);
                    tokio::select! {
                        biased;
                        _ = self.stop_notify.notified() => return,
                        _ = self.reload_notify.notified() => {
                            self.reloads.fetch_add(1, Ordering::AcqRel);
                            continue;
                        }
                        _ = tokio::time::sleep(backoff) => continue,
                    }
                }
            };

            if let Some(stdout) = child.stdout.take() {
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        tracing::debug!(target: "xray_sidecar", "{line}");
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        tracing::debug!(target: "xray_sidecar", "{line}");
                    }
                });
            }

            let started_at = Instant::now();
            self.running.store(true, Ordering::Release);
            tracing::info!(
                binary = %binary_path.display(),
                config = %self.config_path.display(),
                "xray_sidecar: child process started"
            );

            enum ExitKind {
                Stop,
                Reload,
                Crashed(String),
            }

            let exit_kind = tokio::select! {
                biased;
                _ = self.stop_notify.notified() => ExitKind::Stop,
                _ = self.reload_notify.notified() => ExitKind::Reload,
                wait_res = child.wait() => match wait_res {
                    Ok(status) => ExitKind::Crashed(format!("xray exited unexpectedly with {status}")),
                    Err(e) => ExitKind::Crashed(format!("xray wait error: {e}")),
                }
            };

            self.running.store(false, Ordering::Release);

            match exit_kind {
                ExitKind::Stop => {
                    terminate_child_cleanly(&mut child).await;
                    return;
                }
                ExitKind::Reload => {
                    terminate_child_cleanly(&mut child).await;
                    self.reloads.fetch_add(1, Ordering::AcqRel);
                    self.consecutive_crashes.store(0, Ordering::Release);
                    tracing::info!("xray_sidecar: reloaded child cleanly with swapped config");
                    continue;
                }
                ExitKind::Crashed(reason) => {
                    tracing::warn!(reason = %reason, "xray_sidecar: watchdog detected unexpected exit");
                    self.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .last_error = Some(reason);
                    self.restarts.fetch_add(1, Ordering::AcqRel);
                    let streak = if started_at.elapsed() >= healthy_window {
                        self.consecutive_crashes.store(1, Ordering::Release);
                        1
                    } else {
                        self.consecutive_crashes
                            .fetch_add(1, Ordering::AcqRel)
                            .saturating_add(1)
                    };
                    let backoff = compute_bounded_backoff(initial_backoff, max_backoff, streak);
                    tokio::select! {
                        biased;
                        _ = self.stop_notify.notified() => return,
                        _ = self.reload_notify.notified() => {
                            self.reloads.fetch_add(1, Ordering::AcqRel);
                            self.consecutive_crashes.store(0, Ordering::Release);
                            continue;
                        }
                        _ = tokio::time::sleep(backoff) => continue,
                    }
                }
            }
        }
    }

    async fn stop_supervisor_locked(&self) {
        self.stopped.store(true, Ordering::Release);
        self.stop_notify.notify_waiters();
        let task = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .supervisor_task
            .take();
        if let Some(mut handle) = task {
            if tokio::time::timeout(STOP_GRACE_TIMEOUT + Duration::from_secs(1), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
        self.running.store(false, Ordering::Release);
    }

    /// Gracefully stop the supervised `xray` child and supervisor task.
    pub async fn stop(&self) {
        let _guard = self.apply_lock.lock().await;
        self.stop_supervisor_locked().await;
    }

    /// Query Xray's local `StatsService` (`xray api statsquery`) and return per-`(cell_id, user_id)`
    /// directional usage counters. Returns empty when `api_listen` is not configured.
    pub async fn collect_usage_stats(&self, reset: bool) -> Result<Vec<XrayUserUsageSample>> {
        let Some(api_addr) = self.cfg.api_listen else {
            return Ok(Vec::new());
        };
        let Some(bin) = self.resolve_binary() else {
            bail!("xray binary unavailable for statsquery");
        };
        let mut cmd = Command::new(&bin);
        cmd.arg("api")
            .arg("statsquery")
            .arg(format!("--server={api_addr}"))
            .arg("-pattern")
            .arg("user>>>")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if reset {
            cmd.arg("-reset");
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("spawn {} api statsquery", bin.display()))?;
        let out = tokio::time::timeout(STATS_QUERY_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| anyhow!("xray api statsquery timed out after {STATS_QUERY_TIMEOUT:?}"))?
            .context("wait for xray api statsquery")?;
        if !out.status.success() {
            let err_text = String::from_utf8_lossy(&out.stderr);
            bail!(
                "xray api statsquery failed ({}): {}",
                out.status,
                err_text.trim()
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_xray_stats_json(&stdout)
    }

    /// Return a lock-safe diagnostic snapshot of the sidecar supervisor.
    pub fn snapshot(&self) -> XraySidecarStatus {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        XraySidecarStatus {
            running: self.running.load(Ordering::Acquire),
            binary_path: st.binary_path.as_ref().map(|p| p.display().to_string()),
            config_path: self.config_path.display().to_string(),
            config_sha256: st.config_sha256.clone(),
            cell_count: st.cell_count,
            user_count: st.user_count,
            reloads: self.reloads.load(Ordering::Acquire),
            restarts: self.restarts.load(Ordering::Acquire),
            consecutive_crashes: self.consecutive_crashes.load(Ordering::Acquire),
            last_error: st.last_error.clone(),
        }
    }
}

/// Convert raw per-user traffic samples into a `(cell_id, user_id) -> (up, down)` map.
pub fn aggregate_usage_samples(
    samples: &[XrayUserUsageSample],
) -> HashMap<(String, String), (u64, u64)> {
    let mut out = HashMap::with_capacity(samples.len());
    for s in samples {
        let entry = out
            .entry((s.cell_id.clone(), s.user_id.clone()))
            .or_insert((0u64, 0u64));
        entry.0 = entry.0.saturating_add(s.uplink_bytes);
        entry.1 = entry.1.saturating_add(s.downlink_bytes);
    }
    out
}

fn compute_bounded_backoff(initial: Duration, max: Duration, streak: u32) -> Duration {
    let shift = streak.saturating_sub(1).min(6);
    initial.saturating_mul(1u32 << shift).min(max)
}

async fn terminate_child_cleanly(child: &mut tokio::process::Child) {
    let _ = child.start_kill();
    let _ = tokio::time::timeout(STOP_GRACE_TIMEOUT, child.wait()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vless_cell(users: Vec<XrayAuthorizedUser>) -> VpnCellSpec {
        VpnCellSpec {
            cell_id: "gz-fra".into(),
            listen_ip: "0.0.0.0".into(),
            listen_port: 14443,
            tag: String::new(),
            protocol: XrayInboundProtocol::VlessRealityVision {
                dest: "www.cloudflare.com:443".into(),
                server_names: vec!["www.cloudflare.com".into(), "cloudflare.com".into()],
                private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                short_ids: vec!["0123456789abcdef".into()],
                xver: 0,
            },
            users,
        }
    }

    fn sample_ss2022_cell(users: Vec<XrayAuthorizedUser>) -> VpnCellSpec {
        let b64 = base64::engine::general_purpose::STANDARD;
        VpnCellSpec {
            cell_id: "gz-hk".into(),
            listen_ip: "0.0.0.0".into(),
            listen_port: 18388,
            tag: String::new(),
            protocol: XrayInboundProtocol::Shadowsocks2022 {
                method: "2022-blake3-aes-256-gcm".into(),
                server_psk_b64: b64.encode([0xA1u8; 32]),
                network: "tcp,udp".into(),
            },
            users,
        }
    }

    #[test]
    fn xray_config_generation_is_deterministic_for_vless_vision_and_ss2022_eih() {
        let b64 = base64::engine::general_purpose::STANDARD;
        let u_alice = XrayAuthorizedUser {
            user_id: "alice".into(),
            vless_uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            vless_flow: None,
            ss2022_user_psk_b64: Some(b64.encode([0x11u8; 32])),
        };
        let u_bob = XrayAuthorizedUser {
            user_id: "bob".into(),
            vless_uuid: Some("66666666-7777-8888-9999-aaaaaaaaaaaa".into()),
            vless_flow: Some("xtls-rprx-vision".into()),
            ss2022_user_psk_b64: Some(b64.encode([0x22u8; 32])),
        };

        let r1 = render_xray_config_json(
            &[
                sample_vless_cell(vec![u_bob.clone(), u_alice.clone()]),
                sample_ss2022_cell(vec![u_bob.clone(), u_alice.clone()]),
            ],
            Some("127.0.0.1:10085".parse().unwrap()),
            "warning",
        )
        .unwrap();

        let r2 = render_xray_config_json(
            &[
                sample_ss2022_cell(vec![u_alice.clone(), u_bob.clone()]),
                sample_vless_cell(vec![u_alice, u_bob]),
            ],
            Some("127.0.0.1:10085".parse().unwrap()),
            "warning",
        )
        .unwrap();

        assert_eq!(r1.json, r2.json, "JSON output must be order-independent and deterministic");
        assert_eq!(r1.sha256, r2.sha256);
        assert_eq!(r1.cell_count, 2);
        assert_eq!(r1.user_count, 4);

        let parsed: serde_json::Value = serde_json::from_str(&r1.json).unwrap();
        assert_eq!(parsed["api"]["services"][0], "StatsService");
        assert_eq!(parsed["policy"]["levels"]["0"]["statsUserUplink"], true);
        let inbounds = parsed["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3); // api + gz-fra vless + gz-hk ss2022

        let vless = inbounds.iter().find(|i| i["protocol"] == "vless").unwrap();
        assert_eq!(vless["settings"]["clients"][0]["flow"], "xtls-rprx-vision");
        assert_eq!(vless["settings"]["clients"][0]["email"], "gz-fra|alice");
        assert_eq!(vless["streamSettings"]["security"], "reality");

        let ss = inbounds.iter().find(|i| i["protocol"] == "shadowsocks").unwrap();
        assert_eq!(ss["settings"]["method"], "2022-blake3-aes-256-gcm");
        assert_eq!(ss["settings"]["clients"].as_array().unwrap().len(), 2);
        assert_eq!(ss["settings"]["clients"][0]["email"], "gz-hk|alice");
    }

    #[test]
    fn xray_config_rejects_invalid_ss2022_key_len_and_non_loopback_api() {
        let bad_ss = VpnCellSpec {
            cell_id: "bad-cell".into(),
            listen_ip: "0.0.0.0".into(),
            listen_port: 18388,
            tag: String::new(),
            protocol: XrayInboundProtocol::Shadowsocks2022 {
                method: "2022-blake3-aes-256-gcm".into(),
                server_psk_b64: base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]),
                network: "tcp,udp".into(),
            },
            users: vec![],
        };
        assert!(render_xray_config_json(&[bad_ss], None, "warning").is_err());

        let ok_cell = sample_vless_cell(vec![]);
        assert!(
            render_xray_config_json(&[ok_cell], Some("0.0.0.0:10085".parse().unwrap()), "warning")
                .is_err(),
            "non-loopback Xray Stats API listen address must be rejected"
        );
    }

    #[test]
    fn xray_stats_parser_aggregates_per_cell_user_counters() {
        let raw = r#"{
            "stat": [
                {"name": "user>>>gz-fra|alice>>>traffic>>>uplink", "value": "1024"},
                {"name": "user>>>gz-fra|alice>>>traffic>>>downlink", "value": 4096},
                {"name": "user>>>gz-hk|bob>>>traffic>>>downlink", "value": 512},
                {"name": "inbound>>>cell-gz-fra>>>traffic>>>uplink", "value": 99999}
            ]
        }"#;
        let samples = parse_xray_stats_json(raw).unwrap();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].cell_id, "gz-fra");
        assert_eq!(samples[0].user_id, "alice");
        assert_eq!(samples[0].uplink_bytes, 1024);
        assert_eq!(samples[0].downlink_bytes, 4096);
        assert_eq!(samples[1].cell_id, "gz-hk");
        assert_eq!(samples[1].user_id, "bob");
        assert_eq!(samples[1].uplink_bytes, 0);
        assert_eq!(samples[1].downlink_bytes, 512);
    }

    #[cfg(unix)]
    #[test]
    fn xray_binary_discovery_prefers_env_override() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let fake_env = tmp.path().join("custom-xray");
        let fake_fallback = tmp.path().join("fallback-xray");
        std::fs::write(&fake_env, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&fake_fallback, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_env, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&fake_fallback, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env_str = fake_env.to_string_lossy().to_string();
        let fb_str = fake_fallback.to_string_lossy().to_string();
        let chosen = discover_xray_binary_from(Some(&env_str), &[&fb_str]);
        assert_eq!(chosen, Some(fake_env));

        let chosen_fb = discover_xray_binary_from(Some("/nonexistent/xray"), &[&fb_str]);
        assert_eq!(chosen_fb, Some(fake_fallback));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn xray_sidecar_supervises_atomic_reload_and_crash_restart_watchdog() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let fake_xray = tmp.path().join("fake-xray.sh");
        let marker_starts = tmp.path().join("starts.log");
        let crash_once_flag = tmp.path().join("crash-once.flag");
        std::fs::write(&crash_once_flag, "1").unwrap();

        // Stub xray script:
        // - If invoked with `api statsquery`, prints deterministic JSON stats.
        // - If invoked with `run -c <cfg>`, logs start + exits 1 on first start (simulating crash),
        //   then sleeps until terminated on subsequent starts.
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "api" ]; then
    printf '{{"stat":[{{"name":"user>>>gz-fra|alice>>>traffic>>>uplink","value":2048}},{{"name":"user>>>gz-fra|alice>>>traffic>>>downlink","value":8192}}]}}\n'
    exit 0
fi
printf 'start\n' >> "{starts}"
if [ -f "{flag}" ]; then
    rm -f "{flag}"
    exit 1
fi
trap 'exit 0' TERM INT
sleep 30
"#,
            starts = marker_starts.display(),
            flag = crash_once_flag.display(),
        );
        std::fs::write(&fake_xray, script).unwrap();
        std::fs::set_permissions(&fake_xray, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = XraySidecarConfig::new(tmp.path().join("work"));
        cfg.binary_path = Some(fake_xray);
        cfg.api_listen = Some("127.0.0.1:10085".parse().unwrap());
        cfg.initial_backoff = Duration::from_millis(25);
        cfg.max_backoff = Duration::from_millis(100);
        let mgr = XraySidecarManager::new(cfg);

        let user1 = XrayAuthorizedUser {
            user_id: "alice".into(),
            vless_uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            vless_flow: None,
            ss2022_user_psk_b64: None,
        };
        let res1 = mgr
            .apply_cells(vec![sample_vless_cell(vec![user1.clone()])])
            .await
            .unwrap();
        assert!(!res1.reloaded);
        assert!(mgr.config_path().is_file());

        // Wait for the initial crash + automatic watchdog restart!
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let snap = mgr.snapshot();
                if snap.restarts >= 1 && snap.running {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("watchdog must detect initial crash and restart xray cleanly");

        // Re-applying identical cells MUST be a zero-churn no-op!
        let res_noop = mgr
            .apply_cells(vec![sample_vless_cell(vec![user1.clone()])])
            .await
            .unwrap();
        assert!(!res_noop.reloaded);
        assert_eq!(res_noop.config_sha256, res1.config_sha256);

        // Adding a second user swaps config atomically and triggers reload!
        let user2 = XrayAuthorizedUser {
            user_id: "bob".into(),
            vless_uuid: Some("66666666-7777-8888-9999-aaaaaaaaaaaa".into()),
            vless_flow: None,
            ss2022_user_psk_b64: None,
        };
        let res_reload = mgr
            .apply_cells(vec![sample_vless_cell(vec![user1, user2])])
            .await
            .unwrap();
        assert!(res_reload.reloaded);
        assert_ne!(res_reload.config_sha256, res1.config_sha256);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let snap = mgr.snapshot();
                if snap.reloads >= 1 && snap.running {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("sidecar must complete graceful reload");

        let stats = mgr.collect_usage_stats(true).await.unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].uplink_bytes, 2048);
        assert_eq!(stats[0].downlink_bytes, 8192);

        mgr.stop().await;
        assert!(!mgr.snapshot().running);
    }
}
