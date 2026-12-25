// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-dependency interactive numbered terminal menu (`mh router`, `mh menu`, `mh vpn menu`)
//! for OpenWrt BusyBox SSH and headless Linux/macOS terminals.
//!
//! Uses only Rust stdlib stdin/stdout + existing LocalAPI operations (`localclient` / `vpncmd`)
//! — zero TUI framework, zero Python/Bash/`jq`, zero extra crates!

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tunnel_core::localapi::{
    LocalVpnApplyReq, LocalVpnProbeItem, LocalVpnStatus, LocalVpnSubscriptionsView,
    LocalVpnWebUiReq, NodeStatus,
};

use crate::{localclient, vpncmd};

const DASH: &str = "—";
const GROUP_FINAL: &str = "🐟 漏网之鱼";
const ENV_ROUTER_LKG_PATH: &str = "MESHHARBOR_ROUTER_LKG_PATH";
const ENV_MIHOMO_CONFIG_PATH: &str = "MESHHARBOR_MIHOMO_CONFIG";
const ENV_MIHOMO_BIN_PATH: &str = "MESHHARBOR_MIHOMO_BIN";

/// Default bounded confirmation window (60s) for risky router gateway modes (`tun` / `router_mix`).
pub const RISKY_MODE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);

/// Outcome of reading a single interactive prompt line with a bounded deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineReadResult {
    Line(String),
    Eof,
    TimedOut,
}

/// Non-blocking line reader backed by a dedicated OS reader thread + async channel so
/// interactive prompts can enforce a real bounded deadline (`tokio::time::timeout`)
/// without blocking forever on silent/dropped SSH stdin or starving the Tokio runtime.
pub struct AsyncTimedLineReader {
    rx: tokio::sync::mpsc::UnboundedReceiver<io::Result<Option<String>>>,
}

impl AsyncTimedLineReader {
    pub fn from_stdin() -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::thread::Builder::new()
            .name("mh-router-stdin".to_string())
            .spawn(move || {
                let stdin = io::stdin();
                loop {
                    let mut line = String::new();
                    match stdin.read_line(&mut line) {
                        Ok(0) => {
                            let _ = tx.send(Ok(None));
                            break;
                        }
                        Ok(_) => {
                            if tx.send(Ok(Some(line.trim().to_string()))).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
            })
            .expect("spawn router menu stdin reader thread");
        Self { rx }
    }

    pub fn from_buf_read<R: BufRead + Send + 'static>(mut reader: R) -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::thread::Builder::new()
            .name("mh-router-input".to_string())
            .spawn(move || loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Ok(None));
                        break;
                    }
                    Ok(_) => {
                        if tx.send(Ok(Some(line.trim().to_string()))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            })
            .expect("spawn router menu input reader thread");
        Self { rx }
    }

    pub async fn read_line(&mut self) -> io::Result<Option<String>> {
        match self.rx.recv().await {
            Some(res) => res,
            None => Ok(None),
        }
    }

    pub async fn read_line_with_timeout(&mut self, timeout: Duration) -> io::Result<LineReadResult> {
        if timeout.is_zero() {
            return match self.rx.try_recv() {
                Ok(Ok(Some(line))) => Ok(LineReadResult::Line(line)),
                Ok(Ok(None)) | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    Ok(LineReadResult::Eof)
                }
                Ok(Err(e)) => Err(e),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Ok(LineReadResult::TimedOut),
            };
        }
        match tokio::time::timeout(timeout, self.rx.recv()).await {
            Ok(Some(Ok(Some(line)))) => Ok(LineReadResult::Line(line)),
            Ok(Some(Ok(None))) | Ok(None) => Ok(LineReadResult::Eof),
            Ok(Some(Err(e))) => Err(e),
            Err(_) => Ok(LineReadResult::TimedOut),
        }
    }
}

/// Non-interactive scripted action supported by `mh router --action <...>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum RouterMenuAction {
    /// Print status, desired/applied/LKG revisions, exit IP, Mihomo health, and warnings.
    Status,
    /// Run preflight validation (`mihomo -t`, `nft -c -f`, `🐟 漏网之鱼`-only `tls-fallback`).
    Validate,
    /// Restore Last-Known-Good (LKG) router configuration state.
    Rollback,
    /// Toggle transparent proxy / gateway mode on or off transactionally.
    Toggle,
}

/// CLI arguments shared by `mh router`, `mh menu`, and `mh vpn menu`.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct RouterMenuArgs {
    /// Run one non-interactive scripted action (`status|validate|rollback|toggle`) and exit.
    #[arg(long, value_enum)]
    pub action: Option<RouterMenuAction>,
    /// Emit machine-readable JSON (used with `--action`).
    #[arg(long)]
    pub json: bool,
    /// Disable ANSI color codes (also honored automatically when `NO_COLOR` is set).
    #[arg(long)]
    pub no_color: bool,
    /// Override target gateway mode when toggling (`off|proxy|tun|router-mix`).
    #[arg(long)]
    pub transport: Option<String>,
    /// Override Last-Known-Good (LKG) state file path.
    #[arg(long)]
    pub lkg_path: Option<PathBuf>,
}

/// Persisted Last-Known-Good (LKG) router gateway snapshot (`fsync` + `rename` atomic).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterLkgSnapshot {
    pub saved_at_unix_ms: u64,
    pub applied_rev: u64,
    pub enabled: bool,
    pub gateway_mode: String,
    pub route_mode: String,
    pub listen_port: Option<u16>,
    pub allow_lan: bool,
    pub system_proxy: bool,
    pub template_preset: String,
    pub cn_bypass: bool,
    pub adblock_enabled: bool,
    pub ipv6_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_rules: Option<Vec<String>>,
}

impl RouterLkgSnapshot {
    pub fn from_status(st: &LocalVpnStatus) -> Self {
        let listen_port = st
            .listen_addr
            .as_deref()
            .and_then(|s| s.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .filter(|&p| p > 0);
        let gateway_mode = if st.gateway_mode.trim().is_empty() {
            "off".to_string()
        } else {
            st.gateway_mode.clone()
        };
        let enabled = st.running && gateway_mode != "off";
        Self {
            saved_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            applied_rev: st.applied_rev,
            enabled,
            gateway_mode,
            route_mode: if st.route_mode.trim().is_empty() {
                "rule".to_string()
            } else {
                st.route_mode.clone()
            },
            listen_port,
            allow_lan: st.allow_lan,
            system_proxy: st.system_proxy_enabled,
            template_preset: if st.template_preset.trim().is_empty() {
                "xboard".to_string()
            } else {
                st.template_preset.clone()
            },
            cn_bypass: st.cn_bypass,
            adblock_enabled: st.adblock_enabled,
            ipv6_policy: if st.ipv6_policy.trim().is_empty() {
                "prefer_ipv4".to_string()
            } else {
                st.ipv6_policy.clone()
            },
            custom_rules: st.custom_rules.clone(),
        }
    }

    pub fn to_apply_req(&self) -> LocalVpnApplyReq {
        LocalVpnApplyReq {
            enabled: Some(self.enabled),
            gateway_mode: Some(self.gateway_mode.clone()),
            route_mode: Some(self.route_mode.clone()),
            listen_port: self.listen_port,
            allow_lan: Some(self.allow_lan),
            system_proxy: Some(self.system_proxy),
            template_preset: Some(self.template_preset.clone()),
            custom_rules: self.custom_rules.clone(),
            cn_bypass: Some(self.cn_bypass),
            adblock_enabled: Some(self.adblock_enabled),
            ipv6_policy: Some(self.ipv6_policy.clone()),
            ..Default::default()
        }
    }
}

/// Structured preflight validation result (`mihomo -t`, `nft -c -f`, `tls-fallback` invariant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightCheckReport {
    pub ok: bool,
    pub tls_fallback_ok: bool,
    pub rules_ok: bool,
    pub mihomo_t_status: String,
    pub nft_check_status: String,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// Pure, testable backend seam decoupling menu UX from live daemon LocalAPI & host binaries.
#[async_trait]
pub trait RouterMenuBackend: Send + Sync {
    async fn node_status(&self) -> Result<Option<NodeStatus>>;
    async fn vpn_status(&self) -> Result<LocalVpnStatus>;
    async fn vpn_apply(&self, req: LocalVpnApplyReq) -> Result<LocalVpnStatus>;
    /// Apply a risky gateway mode (`tun` / `router_mix`) while arming a daemon-side
    /// rollback watchdog (`deadline`, default 60s) so dropped SSH sessions auto-revert to LKG.
    async fn vpn_apply_with_rollback_deadline(
        &self,
        req: LocalVpnApplyReq,
        deadline: Duration,
    ) -> Result<LocalVpnStatus> {
        let _ = deadline;
        self.vpn_apply(req).await
    }
    /// Explicitly confirm a pending risky gateway change, disarming the daemon-side
    /// rollback watchdog and committing the active state into daemon LKG.
    async fn vpn_confirm_apply(&self) -> Result<LocalVpnStatus> {
        self.vpn_status().await
    }
    async fn vpn_select_group(&self, group: String, target: String) -> Result<LocalVpnStatus>;
    async fn vpn_probe(&self, group: String) -> Result<Vec<LocalVpnProbeItem>>;
    async fn vpn_sync_core(&self) -> Result<LocalVpnStatus>;
    async fn vpn_subscriptions_list(&self) -> Result<LocalVpnSubscriptionsView>;
    async fn vpn_subscription_sync(
        &self,
        profile_id: Option<String>,
    ) -> Result<LocalVpnSubscriptionsView>;
    async fn vpn_subscription_select(&self, profile_id: String) -> Result<LocalVpnSubscriptionsView>;
    async fn vpn_subscription_upsert(
        &self,
        id: Option<String>,
        name: String,
        url: String,
        enabled: bool,
        update_interval_hours: u32,
    ) -> Result<LocalVpnSubscriptionsView>;
    async fn vpn_subscription_remove(&self, profile_id: String) -> Result<LocalVpnSubscriptionsView>;
    async fn vpn_web_ui_configure(&self, req: LocalVpnWebUiReq) -> Result<LocalVpnStatus>;
    async fn validate_config(&self, status: &LocalVpnStatus) -> Result<PreflightCheckReport>;
    async fn save_lkg(&self, status: &LocalVpnStatus) -> Result<()>;
    async fn load_lkg(&self) -> Result<Option<RouterLkgSnapshot>>;
    async fn rollback_lkg(&self) -> Result<LocalVpnStatus>;
    async fn probe_exit_ip(&self, status: &LocalVpnStatus) -> Result<Option<String>>;
}

/// Default production backend backed strictly by `meshharbord`'s LocalAPI + atomic LKG file.
pub struct LocalApiRouterBackend {
    lkg_path: PathBuf,
}

impl LocalApiRouterBackend {
    pub fn new(lkg_override: Option<PathBuf>) -> Self {
        let lkg_path = lkg_override.unwrap_or_else(default_lkg_path);
        Self { lkg_path }
    }
}

pub fn default_lkg_path() -> PathBuf {
    if let Ok(raw) = std::env::var(ENV_ROUTER_LKG_PATH) {
        let t = raw.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    if let Some(dirs) = directories::ProjectDirs::from("net", "MeshHarbor", "meshharbor") {
        return dirs.data_local_dir().join("vpn").join("router-lkg.json");
    }
    PathBuf::from("/tmp/meshharbor/router-lkg.json")
}

static LKG_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn save_lkg_atomic(path: &Path, snap: &RouterLkgSnapshot) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create LKG parent directory {}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(snap).context("serialize RouterLkgSnapshot")?;
    let seq = LKG_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(
        ".router-lkg.json.tmp.{}.{seq}",
        std::process::id()
    ));
    {
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("create LKG temp file {}", tmp.display()))?;
        f.write_all(&bytes)
            .with_context(|| format!("write LKG temp file {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync LKG temp file {}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("atomic rename {} -> {}", tmp.display(), path.display())
    })?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn load_lkg_file(path: &Path) -> Option<RouterLkgSnapshot> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        if trimmed.starts_with('"')
            && let Ok(parsed) = serde_json::from_str::<String>(trimmed)
        {
            return parsed;
        }
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

fn split_yaml_mapping_line(trimmed: &str) -> Option<(String, &str)> {
    if trimmed.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                let rest = trimmed[idx + 1..].trim_start();
                let val = rest.strip_prefix(':')?.trim();
                return Some((unquote_yaml_scalar(&trimmed[..=idx]), val));
            }
        }
        return None;
    }
    if trimmed.starts_with('\'') {
        let end = trimmed[1..].find('\'')? + 1;
        let rest = trimmed[end + 1..].trim_start();
        let val = rest.strip_prefix(':')?.trim();
        return Some((unquote_yaml_scalar(&trimmed[..=end]), val));
    }
    let (k, v) = trimmed.split_once(':')?;
    Some((k.trim().to_string(), v.trim()))
}

/// Strictly verify the `tls-fallback` single-profile invariant on a Mihomo YAML file:
/// when smart routing is enabled, `tls-fallback.profiles` MUST contain ONLY
/// `"🐟 漏网之鱼"` with `mode: direct-race-proxies`. Any stray profile is rejected!
pub fn verify_mihomo_tls_fallback_yaml(
    yaml: &str,
    smart_routing_enabled: bool,
) -> Result<(), String> {
    let mut in_tf = false;
    let mut saw_tf = false;
    let mut enable_val: Option<String> = None;
    let mut lvl1_indent: Option<usize> = None;
    let mut in_profiles = false;
    let mut profile_indent: Option<usize> = None;
    let mut current_profile: Option<String> = None;
    let mut profiles: BTreeMap<String, Option<String>> = BTreeMap::new();

    for raw_line in yaml.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            if let Some((key, val)) = split_yaml_mapping_line(trimmed) {
                if key == "tls-fallback" {
                    if saw_tf {
                        return Err("duplicate `tls-fallback` section".into());
                    }
                    saw_tf = true;
                    in_tf = true;
                    in_profiles = false;
                    lvl1_indent = None;
                    profile_indent = None;
                    current_profile = None;
                    if !val.is_empty() && val != "{}" {
                        return Err(format!("malformed `tls-fallback` value: {val}"));
                    }
                    continue;
                } else if in_tf {
                    in_tf = false;
                    in_profiles = false;
                    current_profile = None;
                }
            } else if in_tf {
                in_tf = false;
                in_profiles = false;
                current_profile = None;
            }
            continue;
        }
        if !in_tf {
            continue;
        }
        let base_lvl1 = *lvl1_indent.get_or_insert(indent);
        if indent == base_lvl1 {
            in_profiles = false;
            profile_indent = None;
            current_profile = None;
            if let Some((key, val)) = split_yaml_mapping_line(trimmed) {
                match key.as_str() {
                    "enable" => enable_val = Some(unquote_yaml_scalar(val)),
                    "profiles" => {
                        in_profiles = val != "{}";
                    }
                    _ => {}
                }
            }
            continue;
        }
        if in_profiles && indent > base_lvl1 {
            let p_indent = *profile_indent.get_or_insert(indent);
            if indent == p_indent {
                current_profile = None;
                if let Some((prof_name, val)) = split_yaml_mapping_line(trimmed) {
                    if profiles.contains_key(&prof_name) {
                        return Err(format!("duplicate `tls-fallback` profile `{prof_name}`"));
                    }
                    profiles.insert(prof_name.clone(), None);
                    if val.is_empty() {
                        current_profile = Some(prof_name);
                    }
                }
            } else if indent > p_indent
                && let Some(ref prof_name) = current_profile
                && let Some((k, v)) = split_yaml_mapping_line(trimmed)
                && k == "mode"
            {
                profiles.insert(prof_name.clone(), Some(unquote_yaml_scalar(v)));
            }
        }
    }

    if !smart_routing_enabled {
        if saw_tf {
            return Err("unexpected `tls-fallback` block in single/none routing mode".into());
        }
        return Ok(());
    }
    if !saw_tf {
        return Err("missing `tls-fallback` block for smart routing".into());
    }
    if enable_val.as_deref() != Some("true") {
        return Err(format!(
            "`tls-fallback.enable` must be true, got {:?}",
            enable_val
        ));
    }
    let stray: Vec<&str> = profiles
        .keys()
        .map(String::as_str)
        .filter(|k| *k != GROUP_FINAL)
        .collect();
    if profiles.len() != 1 || !stray.is_empty() {
        return Err(format!(
            "`tls-fallback.profiles` must contain ONLY `{GROUP_FINAL}`, found stray: {stray:?}"
        ));
    }
    if profiles.get(GROUP_FINAL).and_then(|v| v.as_deref()) != Some("direct-race-proxies") {
        return Err(format!(
            "`tls-fallback.profiles[{GROUP_FINAL}].mode` must be `direct-race-proxies`"
        ));
    }
    Ok(())
}

fn discover_mihomo_config_and_bin() -> (Option<PathBuf>, Option<PathBuf>) {
    let cfg_candidates: Vec<PathBuf> = [
        std::env::var(ENV_MIHOMO_CONFIG_PATH).ok().map(PathBuf::from),
        directories::ProjectDirs::from("net", "MeshHarbor", "meshharbor")
            .map(|d| d.data_local_dir().join("vpn").join("mihomo").join("config.yaml")),
        Some(PathBuf::from("/etc/meshharbor/vpn/mihomo/config.yaml")),
        Some(PathBuf::from("/data/meshharbor/vpn/mihomo/config.yaml")),
        Some(PathBuf::from("/tmp/meshharbor/mihomo/config.yaml")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let cfg = cfg_candidates.into_iter().find(|p| p.is_file());

    let bin_candidates: Vec<PathBuf> = [
        std::env::var(ENV_MIHOMO_BIN_PATH).ok().map(PathBuf::from),
        directories::ProjectDirs::from("net", "MeshHarbor", "meshharbor")
            .map(|d| d.data_local_dir().join("vpn").join("mihomo").join("mihomo")),
        Some(PathBuf::from("/etc/meshharbor/vpn/mihomo/mihomo")),
        Some(PathBuf::from("/data/meshharbor/vpn/mihomo/mihomo")),
        Some(PathBuf::from("/usr/local/bin/mihomo")),
        Some(PathBuf::from("/usr/bin/mihomo")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let bin = bin_candidates.into_iter().find(|p| p.is_file());
    (cfg, bin)
}

fn run_preflight_validation_host(status: &LocalVpnStatus) -> PreflightCheckReport {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    // 1. Validate custom rules syntax.
    let mut rules_ok = true;
    if let Some(ref rules) = status.custom_rules {
        for r in rules {
            if let Err(e) = vpncmd::normalize_custom_rule(r) {
                rules_ok = false;
                errors.push(format!("invalid custom rule `{r}`: {e}"));
            }
        }
    }

    let smart_enabled = !matches!(
        status.template_preset.trim().to_ascii_lowercase().as_str(),
        "none" | "minimal" | "single"
    );

    // 2. Check rendered Mihomo YAML for single-profile `tls-fallback` invariant and run `mihomo -t`.
    let (cfg_opt, bin_opt) = discover_mihomo_config_and_bin();
    let mut tls_fallback_ok = true;
    if let Some(ref cfg_path) = cfg_opt {
        match std::fs::read_to_string(cfg_path) {
            Ok(yaml) => {
                if let Err(e) = verify_mihomo_tls_fallback_yaml(&yaml, smart_enabled) {
                    tls_fallback_ok = false;
                    errors.push(format!("{} failed tls-fallback check: {e}", cfg_path.display()));
                }
            }
            Err(e) => {
                tls_fallback_ok = false;
                errors.push(format!("failed to read {}: {e}", cfg_path.display()));
            }
        }
    } else if smart_enabled && status.running && !status.tls_fallback_enabled {
        warnings.push("Mihomo config.yaml not found locally; smart routing running without tls-fallback".into());
    }

    let mihomo_t_status = match (bin_opt, cfg_opt) {
        (Some(bin), Some(cfg)) => {
            let home_dir = cfg.parent().unwrap_or_else(|| Path::new("/tmp"));
            match Command::new(&bin)
                .arg("-t")
                .arg("-d")
                .arg(home_dir)
                .arg("-f")
                .arg(&cfg)
                .output()
            {
                Ok(out) if out.status.success() => "passed".to_string(),
                Ok(out) => {
                    let detail = format!(
                        "{} {}",
                        String::from_utf8_lossy(&out.stdout).trim(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                    let msg = format!("mihomo -t failed: {}", detail.trim());
                    errors.push(msg.clone());
                    msg
                }
                Err(e) => {
                    let msg = format!("failed to run mihomo -t: {e}");
                    errors.push(msg.clone());
                    msg
                }
            }
        }
        (None, _) => {
            warnings.push("mihomo core binary not found; skipped `mihomo -t`".into());
            "skipped (mihomo not installed)".to_string()
        }
        (Some(_), None) => {
            warnings.push("Mihomo config.yaml not generated yet; skipped `mihomo -t`".into());
            "skipped (no config.yaml)".to_string()
        }
    };

    // 3. Check staged OpenWrt nftables ruleset via `nft -c -f` if `nft` and staged file exist.
    let nft_check_status = {
        #[cfg(target_os = "linux")]
        {
            let nft_bin = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
                .iter()
                .map(Path::new)
                .find(|p| p.is_file());
            let staged_nft = Path::new("/tmp/meshharbor/gateway-staged.nft");
            match (nft_bin, staged_nft.is_file()) {
                (Some(bin), true) => match Command::new(bin).arg("-c").arg("-f").arg(staged_nft).output() {
                    Ok(out) if out.status.success() => "passed".to_string(),
                    Ok(out) => {
                        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        let msg = format!("nft -c -f failed: {detail}");
                        errors.push(msg.clone());
                        msg
                    }
                    Err(e) => {
                        let msg = format!("failed to execute nft -c -f: {e}");
                        errors.push(msg.clone());
                        msg
                    }
                },
                (None, _) => {
                    warnings.push("nft binary not found; skipped `nft -c -f`".into());
                    "skipped (nft unavailable)".to_string()
                }
                (Some(_), false) => "skipped (no staged nft ruleset)".to_string(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            "skipped (non-linux host)".to_string()
        }
    };

    PreflightCheckReport {
        ok: errors.is_empty(),
        tls_fallback_ok,
        rules_ok,
        mihomo_t_status,
        nft_check_status,
        warnings,
        errors,
    }
}

fn is_public_non_management_ip(ip: IpAddr, management_ips: &[IpAddr]) -> bool {
    let canon = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    };
    if management_ips.iter().any(|&m| m == canon) {
        return false;
    }
    match canon {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            let fakeip = o[0] == 198 && (o[1] & 0xFE) == 18;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || cgnat
                || fakeip)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let ula = (s[0] & 0xfe00) == 0xfc00;
            let ll = (s[0] & 0xffc0) == 0xfe80;
            !(v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() || ula || ll)
        }
    }
}

#[async_trait]
impl RouterMenuBackend for LocalApiRouterBackend {
    async fn node_status(&self) -> Result<Option<NodeStatus>> {
        Ok(localclient::node_status_raw().await.ok())
    }

    async fn vpn_status(&self) -> Result<LocalVpnStatus> {
        localclient::vpn_status_raw().await
    }

    async fn vpn_apply(&self, req: LocalVpnApplyReq) -> Result<LocalVpnStatus> {
        localclient::vpn_apply_raw(req).await
    }

    async fn vpn_apply_with_rollback_deadline(
        &self,
        mut req: LocalVpnApplyReq,
        deadline: Duration,
    ) -> Result<LocalVpnStatus> {
        let secs = deadline.as_secs().clamp(1, 600);
        let raw_mode = req.gateway_mode.clone();
        if let Some(ref mode) = raw_mode
            && matches!(mode.as_str(), "tun" | "router_mix" | "router-mix")
        {
            req.gateway_mode = Some(format!("{mode};rollback={secs}"));
        }
        match localclient::vpn_apply_raw(req.clone()).await {
            Ok(status) => Ok(status),
            Err(e) if raw_mode.is_some() && e.to_string().contains("invalid gateway_mode") => {
                // Graceful fallback for older daemons that do not yet recognize `;rollback=<secs>`.
                req.gateway_mode = raw_mode;
                localclient::vpn_apply_raw(req).await
            }
            Err(e) => Err(e),
        }
    }

    async fn vpn_confirm_apply(&self) -> Result<LocalVpnStatus> {
        localclient::vpn_apply_raw(LocalVpnApplyReq::default()).await
    }

    async fn vpn_select_group(&self, group: String, target: String) -> Result<LocalVpnStatus> {
        localclient::vpn_select_group_raw(group, target).await
    }

    async fn vpn_probe(&self, group: String) -> Result<Vec<LocalVpnProbeItem>> {
        localclient::vpn_probe_raw(group).await
    }

    async fn vpn_sync_core(&self) -> Result<LocalVpnStatus> {
        vpncmd::vpn_sync_core_raw().await
    }

    async fn vpn_subscriptions_list(&self) -> Result<LocalVpnSubscriptionsView> {
        localclient::vpn_subscriptions_list_raw().await
    }

    async fn vpn_subscription_sync(
        &self,
        profile_id: Option<String>,
    ) -> Result<LocalVpnSubscriptionsView> {
        localclient::vpn_subscription_sync_raw(profile_id).await
    }

    async fn vpn_subscription_select(&self, profile_id: String) -> Result<LocalVpnSubscriptionsView> {
        localclient::vpn_subscription_select_raw(profile_id).await
    }

    async fn vpn_subscription_upsert(
        &self,
        id: Option<String>,
        name: String,
        url: String,
        enabled: bool,
        update_interval_hours: u32,
    ) -> Result<LocalVpnSubscriptionsView> {
        localclient::vpn_subscription_upsert_raw(id, name, url, enabled, update_interval_hours)
            .await
    }

    async fn vpn_subscription_remove(&self, profile_id: String) -> Result<LocalVpnSubscriptionsView> {
        localclient::vpn_subscription_remove_raw(profile_id).await
    }

    async fn vpn_web_ui_configure(&self, req: LocalVpnWebUiReq) -> Result<LocalVpnStatus> {
        localclient::vpn_web_ui_configure_raw(req).await
    }

    async fn validate_config(&self, status: &LocalVpnStatus) -> Result<PreflightCheckReport> {
        Ok(run_preflight_validation_host(status))
    }

    async fn save_lkg(&self, status: &LocalVpnStatus) -> Result<()> {
        let snap = RouterLkgSnapshot::from_status(status);
        save_lkg_atomic(&self.lkg_path, &snap)
    }

    async fn load_lkg(&self) -> Result<Option<RouterLkgSnapshot>> {
        Ok(load_lkg_file(&self.lkg_path))
    }

    async fn rollback_lkg(&self) -> Result<LocalVpnStatus> {
        let req = match load_lkg_file(&self.lkg_path) {
            Some(snap) => snap.to_apply_req(),
            None => LocalVpnApplyReq {
                enabled: Some(false),
                gateway_mode: Some("off".to_string()),
                ..Default::default()
            },
        };
        localclient::vpn_apply_raw(req).await
    }

    async fn probe_exit_ip(&self, status: &LocalVpnStatus) -> Result<Option<String>> {
        if !status.running {
            return Ok(None);
        }
        let Some(listen) = status.listen_addr.as_deref() else {
            return Ok(None);
        };
        let normalized = listen
            .replace("0.0.0.0:", "127.0.0.1:")
            .replace("[::]:", "127.0.0.1:");
        let proxy_url = format!("http://{normalized}");
        let client = meshharbor_node_core::http_client::builder()
            .timeout(Duration::from_secs(4))
            .proxy(reqwest::Proxy::all(&proxy_url)?)
            .build()?;

        for url in ["https://api.ipify.org", "https://ifconfig.me/ip"] {
            if let Ok(resp) = client.get(url).send().await
                && resp.status().is_success()
                && let Ok(body) = resp.text().await
                && let Ok(ip) = body.trim().parse::<IpAddr>()
                && is_public_non_management_ip(ip, &[])
            {
                return Ok(Some(ip.to_string()));
            }
        }
        Ok(None)
    }
}

/// Entrypoint invoked by `mh router`, `mh menu`, and `mh vpn menu`.
pub async fn run(args: RouterMenuArgs) -> Result<()> {
    let backend = LocalApiRouterBackend::new(args.lkg_path.clone());
    let use_color = !args.no_color && std::env::var_os("NO_COLOR").is_none();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    if let Some(action) = args.action {
        return run_action_with_io(
            &backend,
            action,
            args.transport.as_deref(),
            args.json,
            &mut out,
        )
        .await;
    }

    let mut input = AsyncTimedLineReader::from_stdin();
    run_interactive_timed(&backend, &mut input, &mut out, use_color, RISKY_MODE_CONFIRM_TIMEOUT)
        .await
}

/// Non-interactive scripted executor (`--action status|validate|rollback|toggle`).
pub async fn run_action_with_io<W: Write>(
    backend: &dyn RouterMenuBackend,
    action: RouterMenuAction,
    transport_override: Option<&str>,
    json: bool,
    w: &mut W,
) -> Result<()> {
    match action {
        RouterMenuAction::Status => {
            let node = backend.node_status().await.ok().flatten();
            let vpn = backend.vpn_status().await?;
            let lkg = backend.load_lkg().await.ok().flatten();
            let exit_ip = backend.probe_exit_ip(&vpn).await.ok().flatten();
            if json {
                writeln!(
                    w,
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "node": node,
                        "vpn": vpn,
                        "lkg": lkg,
                        "exit_ip": exit_ip,
                    }))?
                )?;
            } else {
                write_status_diagnostics(w, node.as_ref(), &vpn, lkg.as_ref(), exit_ip.as_deref())?;
            }
            Ok(())
        }
        RouterMenuAction::Validate => {
            let vpn = backend.vpn_status().await?;
            let report = backend.validate_config(&vpn).await?;
            if json {
                writeln!(w, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write_preflight_report(w, &report)?;
            }
            if !report.ok {
                bail!("preflight validation failed ({} error(s))", report.errors.len());
            }
            Ok(())
        }
        RouterMenuAction::Rollback => {
            let restored = backend.rollback_lkg().await?;
            if json {
                writeln!(w, "{}", serde_json::to_string_pretty(&restored)?)?;
            } else {
                writeln!(
                    w,
                    "Restored Last-Known-Good state: mode={} route={} running={} (rev {})",
                    restored.gateway_mode,
                    restored.route_mode,
                    restored.running,
                    restored.applied_rev
                )?;
            }
            Ok(())
        }
        RouterMenuAction::Toggle => {
            let cur = backend.vpn_status().await?;
            let preflight = backend.validate_config(&cur).await?;
            if !preflight.ok {
                bail!(
                    "refusing toggle: preflight validation failed: {}",
                    preflight.errors.join("; ")
                );
            }
            backend.save_lkg(&cur).await?;
            let target_mode = if let Some(raw) = transport_override {
                vpncmd::normalize_transport(raw)?
            } else if cur.running && cur.gateway_mode != "off" {
                "off".to_string()
            } else {
                "router_mix".to_string()
            };
            let enable = target_mode != "off";
            let next = match backend
                .vpn_apply(LocalVpnApplyReq {
                    enabled: Some(enable),
                    gateway_mode: Some(target_mode.clone()),
                    ..Default::default()
                })
                .await
            {
                Ok(st) => st,
                Err(e) => {
                    let _ = backend.rollback_lkg().await;
                    return Err(anyhow!(
                        "toggle to {target_mode} failed ({e}); restored LKG state"
                    ));
                }
            };
            if json {
                writeln!(w, "{}", serde_json::to_string_pretty(&next)?)?;
            } else {
                writeln!(
                    w,
                    "Gateway toggled -> mode={} running={} listen={}",
                    next.gateway_mode,
                    next.running,
                    next.listen_addr.as_deref().unwrap_or(DASH)
                )?;
            }
            Ok(())
        }
    }
}

enum MenuLineInput<'a, R: BufRead> {
    Buffered(&'a mut R),
    Timed(&'a mut AsyncTimedLineReader),
}

impl<R: BufRead> MenuLineInput<'_, R> {
    async fn read_prompt<W: Write>(&mut self, w: &mut W, prompt: &str) -> Result<Option<String>> {
        write!(w, "{prompt}")?;
        w.flush()?;
        match self {
            Self::Buffered(reader) => {
                let mut line = String::new();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    Ok(None)
                } else {
                    Ok(Some(line.trim().to_string()))
                }
            }
            Self::Timed(timed) => Ok(timed.read_line().await?),
        }
    }

    async fn read_prompt_with_timeout<W: Write>(
        &mut self,
        w: &mut W,
        prompt: &str,
        timeout: Duration,
    ) -> Result<LineReadResult> {
        write!(w, "{prompt}")?;
        w.flush()?;
        match self {
            Self::Buffered(reader) => {
                let mut line = String::new();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    Ok(LineReadResult::Eof)
                } else {
                    Ok(LineReadResult::Line(line.trim().to_string()))
                }
            }
            Self::Timed(timed) => Ok(timed.read_line_with_timeout(timeout).await?),
        }
    }
}

fn extract_group_list(status: &LocalVpnStatus) -> Vec<(String, String, Vec<String>)> {
    let Some(groups) = status.groups.get("groups").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(groups.len());
    for g in groups {
        let Some(name) = g.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let selected = g
            .get("selected")
            .and_then(|v| v.as_str())
            .unwrap_or(DASH)
            .to_string();
        let members = g
            .get("members")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| {
                        m.get("name")
                            .and_then(|v| v.as_str())
                            .or_else(|| m.as_str())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push((name.to_string(), selected, members));
    }
    out
}

fn write_status_diagnostics<W: Write>(
    w: &mut W,
    node: Option<&NodeStatus>,
    vpn: &LocalVpnStatus,
    lkg: Option<&RouterLkgSnapshot>,
    exit_ip: Option<&str>,
) -> Result<()> {
    writeln!(w, "\n=== Status & Diagnostics ===")?;
    if let Some(n) = node {
        writeln!(w, "Node:           {} ({})", n.name, n.node_id)?;
        writeln!(
            w,
            "Overlay IP:     {}",
            n.overlay_ip.as_deref().unwrap_or(DASH)
        )?;
    }
    writeln!(
        w,
        "State:          {} (gateway={}, route={})",
        if vpn.running { "running" } else { "stopped" },
        if vpn.gateway_mode.is_empty() {
            "off"
        } else {
            vpn.gateway_mode.as_str()
        },
        if vpn.route_mode.is_empty() {
            "rule"
        } else {
            vpn.route_mode.as_str()
        }
    )?;
    let lkg_label = match lkg {
        Some(s) => format!("rev {} ({}/{})", s.applied_rev, s.gateway_mode, s.route_mode),
        None => "none saved".to_string(),
    };
    writeln!(
        w,
        "Revisions:      applied_rev={} apply_state={} lkg={}",
        vpn.applied_rev,
        if vpn.apply_state.is_empty() {
            "idle"
        } else {
            vpn.apply_state.as_str()
        },
        lkg_label
    )?;
    writeln!(
        w,
        "Exit IP:        {}",
        exit_ip.unwrap_or("unverified / stopped")
    )?;
    writeln!(
        w,
        "Core Engine:    {} (tls-fallback={})",
        vpncmd::format_core_label(vpn),
        if vpn.tls_fallback_enabled { "on" } else { "off" }
    )?;
    writeln!(
        w,
        "Listen / LAN:   {} (allow_lan={}, cn_bypass={}, adblock={}, ipv6={})",
        vpn.listen_addr.as_deref().unwrap_or(DASH),
        vpn.allow_lan,
        vpn.cn_bypass,
        vpn.adblock_enabled,
        if vpn.ipv6_policy.is_empty() {
            "prefer_ipv4"
        } else {
            vpn.ipv6_policy.as_str()
        }
    )?;
    writeln!(
        w,
        "Profile:        {} ({} active rules)",
        if vpn.template_preset.is_empty() {
            "xboard"
        } else {
            vpn.template_preset.as_str()
        },
        vpn.active_rules.len()
    )?;
    if let Some(sub_id) = vpn.active_subscription_id.as_deref() {
        let prof_name = vpn
            .active_profile_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("MeshHarbor VPN");
        writeln!(
            w,
            "Subscription:   {prof_name} ({sub_id}, rev {}, {} nodes)",
            vpn.subscription_revision, vpn.subscription_node_count
        )?;
    }
    if let Some(ref ui) = vpn.subscription_userinfo {
        writeln!(
            w,
            "Traffic Quota:  {}",
            vpncmd::format_subscription_userinfo(ui)
        )?;
    }
    if let Some(err) = vpn.subscription_last_error.as_deref() {
        writeln!(w, "Sub Sync Err:   {err}")?;
    }
    if vpn.web_ui_enabled {
        let urls = if vpn.web_ui_urls.is_empty() {
            vpn.web_ui_listen.as_deref().unwrap_or(DASH).to_string()
        } else {
            vpn.web_ui_urls.join(", ")
        };
        writeln!(
            w,
            "Local Web UI:   {urls} (auth={})",
            if vpn.web_ui_auth_required {
                "secret"
            } else {
                "lan-only"
            }
        )?;
    } else {
        writeln!(w, "Local Web UI:   off")?;
    }
    if let Some(err) = vpn.apply_error.as_deref().or(vpn.last_error.as_deref()) {
        writeln!(w, "Warning/Error:  {err}")?;
    }
    Ok(())
}

fn write_preflight_report<W: Write>(w: &mut W, rep: &PreflightCheckReport) -> Result<()> {
    writeln!(w, "\n=== Preflight Validation ===")?;
    writeln!(
        w,
        "Overall:        {}",
        if rep.ok { "PASS" } else { "FAIL" }
    )?;
    writeln!(
        w,
        "tls-fallback:   {} (🐟 漏网之鱼-only check)",
        if rep.tls_fallback_ok { "PASS" } else { "FAIL" }
    )?;
    writeln!(
        w,
        "Custom rules:   {}",
        if rep.rules_ok { "PASS" } else { "FAIL" }
    )?;
    writeln!(w, "mihomo -t:      {}", rep.mihomo_t_status)?;
    writeln!(w, "nft -c -f:      {}", rep.nft_check_status)?;
    for warn in &rep.warnings {
        writeln!(w, "  [warn] {warn}")?;
    }
    for err in &rep.errors {
        writeln!(w, "  [FAIL] {err}")?;
    }
    Ok(())
}

/// Interactive zero-dependency numbered loop over arbitrary `BufRead` + `Write` streams.
pub async fn run_interactive_with_io<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    reader: &mut R,
    w: &mut W,
    use_color: bool,
) -> Result<()> {
    let mut input = MenuLineInput::Buffered(reader);
    run_interactive_loop(backend, &mut input, w, use_color, RISKY_MODE_CONFIRM_TIMEOUT).await
}

/// Interactive numbered loop using [`AsyncTimedLineReader`] with a real bounded confirmation
/// timeout (`confirm_timeout`, production default 60s) and daemon-side rollback watchdog.
pub async fn run_interactive_timed<W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut AsyncTimedLineReader,
    w: &mut W,
    use_color: bool,
    confirm_timeout: Duration,
) -> Result<()> {
    let mut wrapped: MenuLineInput<'_, io::Empty> = MenuLineInput::Timed(input);
    run_interactive_loop(backend, &mut wrapped, w, use_color, confirm_timeout).await
}

async fn run_interactive_loop<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    use_color: bool,
    confirm_timeout: Duration,
) -> Result<()> {
    let (bold, reset, cyan, green, yellow) = if use_color {
        ("\x1b[1m", "\x1b[0m", "\x1b[36m", "\x1b[32m", "\x1b[33m")
    } else {
        ("", "", "", "", "")
    };

    loop {
        let status = backend.vpn_status().await.unwrap_or_default();
        let lkg = backend.load_lkg().await.ok().flatten();
        let state_badge = if status.running {
            format!("{green}running{reset}")
        } else {
            format!("{yellow}stopped{reset}")
        };
        writeln!(w)?;
        writeln!(w, "{bold}{cyan}MeshHarbor VPN & Router{reset}")?;
        writeln!(w, "─────────────────────────────")?;
        let sub_summary = match status.active_subscription_id.as_deref() {
            Some(id) => {
                let label = status
                    .active_profile_name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("MeshHarbor VPN");
                format!("{label} ({id}, {} nodes)", status.subscription_node_count)
            }
            None => "MeshHarbor VPN (auto)".to_string(),
        };
        writeln!(
            w,
            "State: {state_badge} | Mode: {} / {} | Rev: {} | LKG: {}",
            if status.gateway_mode.is_empty() {
                "off"
            } else {
                status.gateway_mode.as_str()
            },
            if status.route_mode.is_empty() {
                "rule"
            } else {
                status.route_mode.as_str()
            },
            status.applied_rev,
            lkg.as_ref()
                .map(|s| format!("rev {}", s.applied_rev))
                .unwrap_or_else(|| "none".to_string())
        )?;
        writeln!(w, "Subscription: {sub_summary}")?;
        if status.web_ui_enabled {
            let web_label = if status.web_ui_urls.is_empty() {
                status.web_ui_listen.as_deref().unwrap_or(DASH).to_string()
            } else {
                status.web_ui_urls.join("  ")
            };
            writeln!(w, "Local Web UI: {web_label}")?;
        }
        writeln!(w, "─────────────────────────────")?;
        writeln!(w, "1  Status & Diagnostics")?;
        writeln!(w, "2  Toggle Transparent Proxy / Gateway Mode (Off / Proxy / TUN / RouterMix)")?;
        writeln!(w, "3  Switch Routing Mode (Rule / Global / Direct)")?;
        writeln!(w, "4  Subscriptions & Exit Profile Management")?;
        writeln!(w, "5  Proxy Groups & Live Latency Test")?;
        writeln!(w, "6  DNS / LAN Bypass / Firewall / Local Web Panel")?;
        writeln!(w, "7  Sync Subscriptions & Rules")?;
        writeln!(w, "8  Preflight Validate Config (-t, nft -c -f, tls-fallback)")?;
        writeln!(w, "9  Restore Last-Known-Good (LKG) State")?;
        writeln!(w, "0  Exit")?;

        let Some(choice) = input.read_prompt(w, "\nSelect [0-9]: ").await? else {
            return Ok(());
        };
        match choice.as_str() {
            "0" | "q" | "quit" | "exit" => {
                writeln!(w, "Bye.")?;
                return Ok(());
            }
            "1" => {
                let node = backend.node_status().await.ok().flatten();
                let vpn = backend.vpn_status().await?;
                let lkg = backend.load_lkg().await.ok().flatten();
                let exit_ip = backend.probe_exit_ip(&vpn).await.ok().flatten();
                write_status_diagnostics(w, node.as_ref(), &vpn, lkg.as_ref(), exit_ip.as_deref())?;
            }
            "2" => {
                let cur = backend.vpn_status().await?;
                let preflight = backend.validate_config(&cur).await?;
                if !preflight.ok {
                    write_preflight_report(w, &preflight)?;
                    writeln!(w, "Aborted: fix preflight errors before changing gateway mode.")?;
                    continue;
                }
                writeln!(w, "Select gateway mode: [0] off  [1] proxy  [2] tun  [3] router-mix")?;
                let Some(sel) = input.read_prompt(w, "Mode [0-3]: ").await? else {
                    return Ok(());
                };
                let target_mode = match sel.as_str() {
                    "0" | "off" => "off",
                    "1" | "proxy" => "proxy",
                    "2" | "tun" => "tun",
                    "3" | "router-mix" | "router_mix" => "router_mix",
                    other => {
                        writeln!(w, "Unknown mode {other:?}; cancelled.")?;
                        continue;
                    }
                };
                let is_risky = matches!(target_mode, "tun" | "router_mix");
                backend.save_lkg(&cur).await?;
                let req = LocalVpnApplyReq {
                    enabled: Some(target_mode != "off"),
                    gateway_mode: Some(target_mode.to_string()),
                    ..Default::default()
                };
                let apply_res = if is_risky {
                    backend
                        .vpn_apply_with_rollback_deadline(req, confirm_timeout)
                        .await
                } else {
                    backend.vpn_apply(req).await
                };
                match apply_res {
                    Ok(next) => {
                        writeln!(
                            w,
                            "Applied gateway_mode={} (running={}).",
                            next.gateway_mode, next.running
                        )?;
                        if is_risky {
                            let secs = confirm_timeout.as_secs().max(1);
                            let prompt = format!(
                                "Confirm change within {secs}s? [y/N] (empty/n/timeout rolls back to LKG): "
                            );
                            match input
                                .read_prompt_with_timeout(w, &prompt, confirm_timeout)
                                .await?
                            {
                                LineReadResult::Line(ref ans)
                                    if ans.eq_ignore_ascii_case("y")
                                        || ans.eq_ignore_ascii_case("yes") =>
                                {
                                    let confirmed = backend.vpn_confirm_apply().await?;
                                    backend.save_lkg(&confirmed).await?;
                                    writeln!(w, "Change confirmed and committed to LKG.")?;
                                }
                                LineReadResult::TimedOut => {
                                    writeln!(w)?;
                                    let rb = backend.rollback_lkg().await?;
                                    writeln!(
                                        w,
                                        "Confirmation timed out after {secs}s — automatically rolled back to LKG (mode={}).",
                                        rb.gateway_mode
                                    )?;
                                }
                                LineReadResult::Eof => {
                                    writeln!(w)?;
                                    let rb = backend.rollback_lkg().await?;
                                    writeln!(
                                        w,
                                        "Input closed before confirmation — automatically rolled back to LKG (mode={}).",
                                        rb.gateway_mode
                                    )?;
                                    return Ok(());
                                }
                                LineReadResult::Line(_) => {
                                    let rb = backend.rollback_lkg().await?;
                                    writeln!(
                                        w,
                                        "Unconfirmed — automatically rolled back to LKG (mode={}).",
                                        rb.gateway_mode
                                    )?;
                                }
                            }
                        } else {
                            backend.save_lkg(&next).await?;
                        }
                    }
                    Err(e) => {
                        writeln!(w, "Apply failed: {e}. Restoring LKG...")?;
                        let _ = backend.rollback_lkg().await;
                    }
                }
            }
            "3" => {
                writeln!(w, "Select routing mode: [1] rule  [2] global  [3] direct")?;
                let Some(sel) = input.read_prompt(w, "Route mode [1-3]: ").await? else {
                    return Ok(());
                };
                let mode = match sel.as_str() {
                    "1" | "rule" => "rule",
                    "2" | "global" => "global",
                    "3" | "direct" => "direct",
                    other => {
                        writeln!(w, "Unknown route mode {other:?}; cancelled.")?;
                        continue;
                    }
                };
                let next = backend
                    .vpn_apply(LocalVpnApplyReq {
                        route_mode: Some(mode.to_string()),
                        ..Default::default()
                    })
                    .await?;
                writeln!(w, "Route mode updated -> {}", next.route_mode)?;
            }
            "4" => {
                if !run_subscriptions_submenu(backend, input, w).await? {
                    return Ok(());
                }
            }
            "5" => {
                let groups = extract_group_list(&status);
                if groups.is_empty() {
                    writeln!(w, "No policy groups loaded.")?;
                    continue;
                }
                for (idx, (name, selected, members)) in groups.iter().enumerate() {
                    writeln!(
                        w,
                        "  [{}] {name} -> {selected} ({} members)",
                        idx + 1,
                        members.len()
                    )?;
                }
                let Some(pick) =
                    input.read_prompt(w, "Group number to probe (Enter to cancel): ").await?
                else {
                    return Ok(());
                };
                if pick.is_empty() {
                    continue;
                }
                let gname = pick
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|idx| groups.get(idx).map(|(n, _, _)| n.clone()))
                    .unwrap_or(pick);
                let items = backend.vpn_probe(gname.clone()).await?;
                write!(w, "{}", vpncmd::format_vpn_probe(&gname, &items))?;
            }
            "6" => {
                let cur = backend.vpn_status().await?;
                writeln!(
                    w,
                    "Current: allow_lan={} cn_bypass={} adblock={} ipv6={} web_ui={}",
                    cur.allow_lan,
                    cur.cn_bypass,
                    cur.adblock_enabled,
                    cur.ipv6_policy,
                    if cur.web_ui_enabled { "on" } else { "off" }
                )?;
                writeln!(
                    w,
                    "[1] Toggle allow_lan  [2] Toggle cn_bypass  [3] Toggle adblock  [4] Set IPv6 policy  [5] Configure Local LAN Web Panel"
                )?;
                let Some(sel) = input.read_prompt(w, "Setting [1-5]: ").await? else {
                    return Ok(());
                };
                if sel == "5" {
                    if !run_web_ui_submenu(backend, input, w).await? {
                        return Ok(());
                    }
                    continue;
                }
                let req = match sel.as_str() {
                    "1" => LocalVpnApplyReq {
                        allow_lan: Some(!cur.allow_lan),
                        ..Default::default()
                    },
                    "2" => LocalVpnApplyReq {
                        cn_bypass: Some(!cur.cn_bypass),
                        ..Default::default()
                    },
                    "3" => LocalVpnApplyReq {
                        adblock_enabled: Some(!cur.adblock_enabled),
                        ..Default::default()
                    },
                    "4" => {
                        writeln!(w, "IPv6 policy: prefer_ipv4 | dual_stack | disable")?;
                        let Some(pol) = input.read_prompt(w, "Policy: ").await? else {
                            return Ok(());
                        };
                        match vpncmd::normalize_ipv6_policy(&pol) {
                            Ok(norm) => LocalVpnApplyReq {
                                ipv6_policy: Some(norm),
                                ..Default::default()
                            },
                            Err(e) => {
                                writeln!(w, "Invalid IPv6 policy: {e}")?;
                                continue;
                            }
                        }
                    }
                    other => {
                        writeln!(w, "Unknown setting {other:?}; cancelled.")?;
                        continue;
                    }
                };
                let preflight = backend.validate_config(&cur).await?;
                if !preflight.ok {
                    write_preflight_report(w, &preflight)?;
                    writeln!(w, "Refused unsafe apply: preflight validation failed.")?;
                    continue;
                }
                backend.save_lkg(&cur).await?;
                let next = backend.vpn_apply(req).await?;
                backend.save_lkg(&next).await?;
                writeln!(
                    w,
                    "Updated settings: allow_lan={} cn_bypass={} adblock={} ipv6={}",
                    next.allow_lan, next.cn_bypass, next.adblock_enabled, next.ipv6_policy
                )?;
            }
            "7" => {
                writeln!(w, "Syncing MeshHarbor VPN subscriptions and routing rules...")?;
                match backend.vpn_subscription_sync(None).await {
                    Ok(sub_view) => {
                        writeln!(
                            w,
                            "Synced subscriptions: active={} ({}, rev {}).",
                            sub_view.applied_profile_name,
                            sub_view.active_subscription_id,
                            sub_view.applied_revision
                        )?;
                    }
                    Err(e) => {
                        writeln!(w, "Subscription sync warning: {e}")?;
                    }
                }
                let next = backend
                    .vpn_apply(LocalVpnApplyReq {
                        force_template_sync: Some(true),
                        ..Default::default()
                    })
                    .await?;
                writeln!(
                    w,
                    "Synced template={} ({} active rules).",
                    next.template_preset,
                    next.active_rules.len()
                )?;
                let sync_core =
                    input.read_prompt(w, "Also check/sync Mihomo core binary? [y/N]: ").await?;
                if sync_core
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("y") || s.eq_ignore_ascii_case("yes"))
                {
                    let c = backend.vpn_sync_core().await?;
                    writeln!(w, "Core synced: {}", vpncmd::format_core_label(&c))?;
                }
            }
            "8" => {
                let vpn = backend.vpn_status().await?;
                let rep = backend.validate_config(&vpn).await?;
                write_preflight_report(w, &rep)?;
            }
            "9" => {
                let restored = backend.rollback_lkg().await?;
                writeln!(
                    w,
                    "Restored Last-Known-Good state: mode={} route={} running={} (rev {})",
                    restored.gateway_mode,
                    restored.route_mode,
                    restored.running,
                    restored.applied_rev
                )?;
            }
            "w" | "web" => {
                if !run_web_ui_submenu(backend, input, w).await? {
                    return Ok(());
                }
            }
            other => {
                writeln!(w, "Invalid selection {other:?}; please choose 0-9.")?;
            }
        }
    }
}

/// Interactive Subscriptions & Exit Profile submenu (`mh vpn menu` / `mh router` option 4).
/// Returns `Ok(false)` on EOF so the outer loop exits cleanly.
async fn run_subscriptions_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
) -> Result<bool> {
    loop {
        let view = match backend.vpn_subscriptions_list().await {
            Ok(v) => v,
            Err(e) => {
                writeln!(w, "Unable to read subscriptions: {e}")?;
                return Ok(true);
            }
        };
        writeln!(w)?;
        write!(w, "{}", vpncmd::format_vpn_subscription_info(&view))?;
        writeln!(w, "─────────────────────────────")?;
        writeln!(w, "1  Switch Active Subscription Profile")?;
        writeln!(w, "2  Add External Subscription (Name + URL)")?;
        writeln!(w, "3  Refresh / Sync Subscriptions")?;
        writeln!(w, "4  Enable / Disable External Subscription")?;
        writeln!(w, "5  Remove External Subscription")?;
        writeln!(w, "6  Switch Routing Template (Smart / Single / Custom)")?;
        writeln!(w, "7  Select Node in Policy Group & Probe Latency")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nSubscriptions [0-7]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let mut candidates: Vec<(String, String)> =
                    vec![("auto".to_string(), "MeshHarbor VPN (assigned)".to_string())];
                for c in &view.custom_subscriptions {
                    if c.enabled {
                        candidates.push((c.id.clone(), format!("{} ({} nodes)", c.name, c.node_count)));
                    }
                }
                writeln!(w, "Available active profiles:")?;
                for (idx, (id, label)) in candidates.iter().enumerate() {
                    let active = if view.active_subscription_id == *id {
                        " *"
                    } else {
                        ""
                    };
                    writeln!(w, "  [{}] {id} — {label}{active}", idx + 1)?;
                }
                let Some(pick) = input.read_prompt(w, "Profile number or ID (Enter to cancel): ").await? else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let target_id = pick
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|idx| candidates.get(idx).map(|(id, _)| id.clone()))
                    .unwrap_or(pick);
                match backend.vpn_subscription_select(target_id.clone()).await {
                    Ok(updated) => writeln!(
                        w,
                        "Active subscription switched -> {} ({}).",
                        updated.applied_profile_name, updated.active_subscription_id
                    )?,
                    Err(e) => writeln!(w, "Switch failed: {e}")?,
                }
            }
            "2" => {
                let Some(name) = input.read_prompt(w, "Subscription name: ").await? else {
                    return Ok(false);
                };
                if name.is_empty() {
                    writeln!(w, "Cancelled.")?;
                    continue;
                }
                let Some(url) = input.read_prompt(w, "Subscription URL (https://...): ").await? else {
                    return Ok(false);
                };
                if url.is_empty() {
                    writeln!(w, "Cancelled.")?;
                    continue;
                }
                let Some(int_raw) =
                    input.read_prompt(w, "Auto-refresh interval hours [12]: ").await?
                else {
                    return Ok(false);
                };
                let interval = if int_raw.is_empty() {
                    12u32
                } else {
                    match int_raw.parse::<u32>() {
                        Ok(h) if (1..=168).contains(&h) => h,
                        _ => {
                            writeln!(w, "Invalid interval {int_raw:?}; expected 1..=168.")?;
                            continue;
                        }
                    }
                };
                match backend
                    .vpn_subscription_upsert(None, name, url, true, interval)
                    .await
                {
                    Ok(updated) => {
                        writeln!(
                            w,
                            "Saved external subscription ({} total custom profiles).",
                            updated.custom_subscriptions.len()
                        )?;
                    }
                    Err(e) => writeln!(w, "Add failed: {e}")?,
                }
            }
            "3" => {
                let Some(target) =
                    input.read_prompt(w, "Profile ID to refresh (Enter for all): ").await?
                else {
                    return Ok(false);
                };
                let opt = (!target.is_empty()).then_some(target);
                match backend.vpn_subscription_sync(opt).await {
                    Ok(updated) => writeln!(
                        w,
                        "Subscriptions synced (rev {}, active={}).",
                        updated.applied_revision, updated.active_subscription_id
                    )?,
                    Err(e) => writeln!(w, "Sync failed: {e}")?,
                }
            }
            "4" => {
                if view.custom_subscriptions.is_empty() {
                    writeln!(w, "No custom external subscriptions configured.")?;
                    continue;
                }
                for (idx, c) in view.custom_subscriptions.iter().enumerate() {
                    writeln!(
                        w,
                        "  [{}] {} ({}) — {}",
                        idx + 1,
                        c.name,
                        c.id,
                        if c.enabled { "enabled" } else { "disabled" }
                    )?;
                }
                let Some(pick) =
                    input.read_prompt(w, "Pick number or ID to toggle (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let matched = pick
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|idx| view.custom_subscriptions.get(idx))
                    .or_else(|| view.custom_subscriptions.iter().find(|c| c.id == pick));
                let Some(c) = matched else {
                    writeln!(w, "Subscription {pick:?} not found.")?;
                    continue;
                };
                let next_enabled = !c.enabled;
                match backend
                    .vpn_subscription_upsert(
                        Some(c.id.clone()),
                        c.name.clone(),
                        c.url.clone(),
                        next_enabled,
                        c.update_interval_hours,
                    )
                    .await
                {
                    Ok(_) => writeln!(
                        w,
                        "Updated {} -> {}.",
                        c.id,
                        if next_enabled { "enabled" } else { "disabled" }
                    )?,
                    Err(e) => writeln!(w, "Update failed: {e}")?,
                }
            }
            "5" => {
                if view.custom_subscriptions.is_empty() {
                    writeln!(w, "No custom external subscriptions configured.")?;
                    continue;
                }
                for (idx, c) in view.custom_subscriptions.iter().enumerate() {
                    writeln!(w, "  [{}] {} ({})", idx + 1, c.name, c.id)?;
                }
                let Some(pick) =
                    input.read_prompt(w, "Pick number or ID to remove (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let target_id = pick
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|idx| view.custom_subscriptions.get(idx).map(|c| c.id.clone()))
                    .unwrap_or(pick);
                match backend.vpn_subscription_remove(target_id.clone()).await {
                    Ok(_) => writeln!(w, "Removed subscription `{target_id}`.")?,
                    Err(e) => writeln!(w, "Remove failed: {e}")?,
                }
            }
            "6" => {
                writeln!(
                    w,
                    "Routing Template: [1] Smart Groups (xboard)  [2] Single/Minimal (none)  [3] Custom slug"
                )?;
                let Some(sel) = input.read_prompt(w, "Choice [1-3]: ").await? else {
                    return Ok(false);
                };
                let preset_res = match sel.as_str() {
                    "1" => Ok("xboard".to_string()),
                    "2" => Ok("none".to_string()),
                    "3" => {
                        let Some(slug) = input.read_prompt(w, "Custom template slug: ").await? else {
                            return Ok(false);
                        };
                        vpncmd::normalize_template_preset(&slug)
                    }
                    other => {
                        writeln!(w, "Unknown option {other:?}; cancelled.")?;
                        continue;
                    }
                };
                match preset_res {
                    Ok(norm) => match backend
                        .vpn_apply(LocalVpnApplyReq {
                            template_preset: Some(norm),
                            force_template_sync: Some(true),
                            ..Default::default()
                        })
                        .await
                    {
                        Ok(st) => writeln!(w, "Switched routing template -> {}", st.template_preset)?,
                        Err(e) => writeln!(w, "Template switch failed: {e}")?,
                    },
                    Err(e) => writeln!(w, "Invalid template: {e}")?,
                }
            }
            "7" => {
                let status = backend.vpn_status().await.unwrap_or_default();
                let groups = extract_group_list(&status);
                if groups.is_empty() {
                    writeln!(w, "No policy groups loaded.")?;
                    continue;
                }
                for (idx, (name, selected, members)) in groups.iter().enumerate() {
                    writeln!(
                        w,
                        "  [{}] {name} -> {selected} ({} members)",
                        idx + 1,
                        members.len()
                    )?;
                }
                let Some(g_pick) =
                    input.read_prompt(w, "Group number [1] (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if g_pick.is_empty() {
                    continue;
                }
                let Some((gname, current, members)) = g_pick
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|idx| groups.get(idx))
                    .or_else(|| groups.iter().find(|(n, _, _)| n == &g_pick))
                else {
                    writeln!(w, "Group {g_pick:?} not found.")?;
                    continue;
                };
                writeln!(w, "Group {gname} (current: {current}):")?;
                for (idx, m) in members.iter().enumerate() {
                    writeln!(w, "  [{}] {m}", idx + 1)?;
                }
                writeln!(w, "  [p] Probe latency across this group")?;
                let Some(pick) =
                    input.read_prompt(w, "Pick member number, name, or `p` to probe: ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                if pick.eq_ignore_ascii_case("p") || pick.eq_ignore_ascii_case("probe") {
                    match backend.vpn_probe(gname.clone()).await {
                        Ok(items) => write!(w, "{}", vpncmd::format_vpn_probe(gname, &items))?,
                        Err(e) => writeln!(w, "Probe failed: {e}")?,
                    }
                    continue;
                }
                let chosen = pick
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|idx| members.get(idx).cloned())
                    .unwrap_or(pick);
                match backend.vpn_select_group(gname.clone(), chosen.clone()).await {
                    Ok(_) => writeln!(w, "Selected `{chosen}` in `{gname}`.")?,
                    Err(e) => writeln!(w, "Select failed: {e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-7.")?,
        }
    }
}

/// Interactive Local LAN Web Management Panel configuration submenu (`6 -> 5` or `w`).
async fn run_web_ui_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
) -> Result<bool> {
    loop {
        let st = backend.vpn_status().await?;
        writeln!(w)?;
        writeln!(w, "=== Local LAN Web Management Panel ===")?;
        write!(w, "{}", vpncmd::format_vpn_web_status(&st))?;
        writeln!(w, "─────────────────────────────")?;
        writeln!(
            w,
            "1  {} Local Web Panel",
            if st.web_ui_enabled { "Disable" } else { "Enable" }
        )?;
        writeln!(w, "2  Change Port (1024..=65535)")?;
        writeln!(w, "3  Set LAN Access (on / off)")?;
        writeln!(w, "4  Set Access Secret")?;
        writeln!(w, "5  Clear Access Secret")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nLocal Web Panel [0-5]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let next_en = !st.web_ui_enabled;
                match backend
                    .vpn_web_ui_configure(LocalVpnWebUiReq {
                        enabled: Some(next_en),
                        ..Default::default()
                    })
                    .await
                {
                    Ok(updated) => writeln!(
                        w,
                        "Local Web Panel -> {} ({})",
                        if updated.web_ui_enabled { "running" } else { "stopped" },
                        updated.web_ui_urls.join(", ")
                    )?,
                    Err(e) => writeln!(w, "Update failed: {e}")?,
                }
            }
            "2" => {
                let Some(raw) = input.read_prompt(w, "Port [19090]: ").await? else {
                    return Ok(false);
                };
                if raw.is_empty() {
                    continue;
                }
                match raw.parse::<u16>() {
                    Ok(p) if p >= 1024 => match backend
                        .vpn_web_ui_configure(LocalVpnWebUiReq {
                            port: Some(p),
                            ..Default::default()
                        })
                        .await
                    {
                        Ok(updated) => writeln!(
                            w,
                            "Local Web Panel port updated -> {}",
                            updated.web_ui_listen.as_deref().unwrap_or(DASH)
                        )?,
                        Err(e) => writeln!(w, "Port update failed: {e}")?,
                    },
                    _ => writeln!(w, "Invalid port {raw:?}; expected 1024..=65535.")?,
                }
            }
            "3" => {
                let Some(raw) = input.read_prompt(w, "Allow LAN access [on/off]: ").await? else {
                    return Ok(false);
                };
                match vpncmd::parse_on_off_flag(&raw) {
                    Ok(lan) => match backend
                        .vpn_web_ui_configure(LocalVpnWebUiReq {
                            allow_lan: Some(lan),
                            ..Default::default()
                        })
                        .await
                    {
                        Ok(updated) => writeln!(
                            w,
                            "Local Web Panel LAN access -> {} ({})",
                            if lan { "on" } else { "off" },
                            updated.web_ui_urls.join(", ")
                        )?,
                        Err(e) => writeln!(w, "Update failed: {e}")?,
                    },
                    Err(e) => writeln!(w, "{e}")?,
                }
            }
            "4" => {
                let Some(sec) = input.read_prompt(w, "New access secret (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if sec.is_empty() {
                    continue;
                }
                match backend
                    .vpn_web_ui_configure(LocalVpnWebUiReq {
                        secret: Some(sec),
                        ..Default::default()
                    })
                    .await
                {
                    Ok(_) => writeln!(w, "Access secret configured (stored with 0600 permissions).")?,
                    Err(e) => writeln!(w, "Update failed: {e}")?,
                }
            }
            "5" => {
                match backend
                    .vpn_web_ui_configure(LocalVpnWebUiReq {
                        secret: Some(String::new()),
                        ..Default::default()
                    })
                    .await
                {
                    Ok(_) => writeln!(w, "Access secret cleared.")?,
                    Err(e) => writeln!(w, "Clear failed: {e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-5.")?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::Mutex;

    struct MockRouterBackend {
        status: Mutex<LocalVpnStatus>,
        subscriptions: Mutex<LocalVpnSubscriptionsView>,
        lkg: Mutex<Option<RouterLkgSnapshot>>,
        preflight_ok: Mutex<bool>,
        applied_reqs: Mutex<Vec<LocalVpnApplyReq>>,
        rollback_deadlines: Mutex<Vec<Duration>>,
        confirm_calls: AtomicU64,
        rollbacks: AtomicU64,
    }

    impl MockRouterBackend {
        fn new(initial: LocalVpnStatus) -> Self {
            Self {
                status: Mutex::new(initial),
                subscriptions: Mutex::new(LocalVpnSubscriptionsView {
                    active_subscription_id: "auto".into(),
                    applied_profile_name: "MeshHarbor VPN".into(),
                    applied_revision: 12,
                    prefs_revision: 1,
                    auto_profile: Some(tunnel_core::localapi::LocalVpnAutoProfileSummary {
                        subscription_id: "sub-auto".into(),
                        label: "MeshHarbor VPN".into(),
                        revision: 12,
                        allowed: true,
                        userinfo: Some(tunnel_core::localapi::LocalVpnSubscriptionUserinfo {
                            upload: 512 * 1024,
                            download: 1536 * 1024,
                            total: 50 * 1024 * 1024,
                            expire: 1_893_456_000,
                        }),
                        node_count: 21,
                        confirmed_ip_group_count: 7,
                        ..Default::default()
                    }),
                    custom_subscriptions: vec![],
                    last_sync_error: None,
                }),
                lkg: Mutex::new(None),
                preflight_ok: Mutex::new(true),
                applied_reqs: Mutex::new(Vec::new()),
                rollback_deadlines: Mutex::new(Vec::new()),
                confirm_calls: AtomicU64::new(0),
                rollbacks: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl RouterMenuBackend for MockRouterBackend {
        async fn node_status(&self) -> Result<Option<NodeStatus>> {
            Ok(None)
        }

        async fn vpn_status(&self) -> Result<LocalVpnStatus> {
            Ok(self.status.lock().unwrap().clone())
        }

        async fn vpn_apply(&self, req: LocalVpnApplyReq) -> Result<LocalVpnStatus> {
            self.applied_reqs.lock().unwrap().push(req.clone());
            let mut st = self.status.lock().unwrap();
            if let Some(en) = req.enabled {
                st.running = en;
            }
            if let Some(gm) = req.gateway_mode {
                st.gateway_mode = gm;
            }
            if let Some(rm) = req.route_mode {
                st.route_mode = rm;
            }
            if let Some(lan) = req.allow_lan {
                st.allow_lan = lan;
            }
            if let Some(cn) = req.cn_bypass {
                st.cn_bypass = cn;
            }
            if let Some(ad) = req.adblock_enabled {
                st.adblock_enabled = ad;
            }
            if let Some(v6) = req.ipv6_policy {
                st.ipv6_policy = v6;
            }
            if let Some(tpl) = req.template_preset {
                st.template_preset = tpl;
            }
            Ok(st.clone())
        }

        async fn vpn_apply_with_rollback_deadline(
            &self,
            req: LocalVpnApplyReq,
            deadline: Duration,
        ) -> Result<LocalVpnStatus> {
            self.rollback_deadlines.lock().unwrap().push(deadline);
            let mut next = self.vpn_apply(req).await?;
            next.apply_state = "pending_confirm".into();
            self.status.lock().unwrap().apply_state = "pending_confirm".into();
            Ok(next)
        }

        async fn vpn_confirm_apply(&self) -> Result<LocalVpnStatus> {
            self.confirm_calls.fetch_add(1, Ordering::SeqCst);
            let mut st = self.status.lock().unwrap();
            st.apply_state = "applied".into();
            Ok(st.clone())
        }

        async fn vpn_select_group(&self, group: String, target: String) -> Result<LocalVpnStatus> {
            let mut st = self.status.lock().unwrap();
            if let Some(arr) = st.groups.get_mut("groups").and_then(|v| v.as_array_mut()) {
                for g in arr {
                    if g.get("name").and_then(|v| v.as_str()) == Some(group.as_str()) {
                        g["selected"] = serde_json::Value::String(target.clone());
                    }
                }
            }
            Ok(st.clone())
        }

        async fn vpn_probe(&self, _group: String) -> Result<Vec<LocalVpnProbeItem>> {
            Ok(vec![
                LocalVpnProbeItem {
                    target: "HK-BGP-01".into(),
                    rtt_ms: Some(18),
                    ok: true,
                    error: None,
                },
                LocalVpnProbeItem {
                    target: "DE-FRA-01".into(),
                    rtt_ms: Some(142),
                    ok: true,
                    error: None,
                },
            ])
        }

        async fn vpn_sync_core(&self) -> Result<LocalVpnStatus> {
            Ok(self.status.lock().unwrap().clone())
        }

        async fn vpn_subscriptions_list(&self) -> Result<LocalVpnSubscriptionsView> {
            Ok(self.subscriptions.lock().unwrap().clone())
        }

        async fn vpn_subscription_sync(
            &self,
            _profile_id: Option<String>,
        ) -> Result<LocalVpnSubscriptionsView> {
            let mut s = self.subscriptions.lock().unwrap();
            s.applied_revision += 1;
            Ok(s.clone())
        }

        async fn vpn_subscription_select(
            &self,
            profile_id: String,
        ) -> Result<LocalVpnSubscriptionsView> {
            let mut s = self.subscriptions.lock().unwrap();
            let name = if profile_id == "auto" {
                "MeshHarbor VPN".to_string()
            } else {
                s.custom_subscriptions
                    .iter()
                    .find(|c| c.id == profile_id && c.enabled)
                    .map(|c| c.name.clone())
                    .ok_or_else(|| anyhow!("profile {profile_id} not found or disabled"))?
            };
            s.active_subscription_id = profile_id;
            s.applied_profile_name = name;
            s.prefs_revision += 1;
            Ok(s.clone())
        }

        async fn vpn_subscription_upsert(
            &self,
            id: Option<String>,
            name: String,
            url: String,
            enabled: bool,
            update_interval_hours: u32,
        ) -> Result<LocalVpnSubscriptionsView> {
            let mut s = self.subscriptions.lock().unwrap();
            let pid = id.unwrap_or_else(|| format!("ext-{}", s.custom_subscriptions.len() + 1));
            if let Some(existing) = s.custom_subscriptions.iter_mut().find(|c| c.id == pid) {
                existing.name = name;
                existing.url = url;
                existing.enabled = enabled;
                existing.update_interval_hours = update_interval_hours;
            } else {
                s.custom_subscriptions
                    .push(tunnel_core::localapi::LocalVpnCustomSubscriptionSummary {
                        id: pid,
                        name,
                        url,
                        enabled,
                        update_interval_hours,
                        node_count: 6,
                        ..Default::default()
                    });
            }
            s.prefs_revision += 1;
            Ok(s.clone())
        }

        async fn vpn_subscription_remove(
            &self,
            profile_id: String,
        ) -> Result<LocalVpnSubscriptionsView> {
            let mut s = self.subscriptions.lock().unwrap();
            s.custom_subscriptions.retain(|c| c.id != profile_id);
            if s.active_subscription_id == profile_id {
                s.active_subscription_id = "auto".into();
                s.applied_profile_name = "MeshHarbor VPN".into();
            }
            s.prefs_revision += 1;
            Ok(s.clone())
        }

        async fn vpn_web_ui_configure(&self, req: LocalVpnWebUiReq) -> Result<LocalVpnStatus> {
            let mut st = self.status.lock().unwrap();
            if let Some(en) = req.enabled {
                st.web_ui_enabled = en;
            }
            let prev_port = st
                .web_ui_listen
                .as_deref()
                .and_then(|s| s.rsplit_once(':'))
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .unwrap_or(19090);
            let prev_lan = st
                .web_ui_listen
                .as_deref()
                .map(|s| s.starts_with("0.0.0.0:"))
                .unwrap_or(true);
            let port = req.port.unwrap_or(prev_port);
            let allow_lan = req.allow_lan.unwrap_or(prev_lan);
            if st.web_ui_enabled {
                let host = if allow_lan { "0.0.0.0" } else { "127.0.0.1" };
                st.web_ui_listen = Some(format!("{host}:{port}"));
                st.web_ui_urls = if allow_lan {
                    vec![
                        format!("http://192.168.1.1:{port}/"),
                        format!("http://127.0.0.1:{port}/"),
                    ]
                } else {
                    vec![format!("http://127.0.0.1:{port}/")]
                };
            } else {
                st.web_ui_listen = None;
                st.web_ui_urls.clear();
            }
            if let Some(sec) = req.secret {
                st.web_ui_auth_required = !sec.trim().is_empty();
            }
            Ok(st.clone())
        }

        async fn validate_config(&self, _status: &LocalVpnStatus) -> Result<PreflightCheckReport> {
            let ok = *self.preflight_ok.lock().unwrap();
            Ok(PreflightCheckReport {
                ok,
                tls_fallback_ok: ok,
                rules_ok: true,
                mihomo_t_status: if ok {
                    "passed".into()
                } else {
                    "failed: stray profile".into()
                },
                nft_check_status: "passed".into(),
                warnings: vec![],
                errors: if ok {
                    vec![]
                } else {
                    vec!["tls-fallback stray profile".into()]
                },
            })
        }

        async fn save_lkg(&self, status: &LocalVpnStatus) -> Result<()> {
            *self.lkg.lock().unwrap() = Some(RouterLkgSnapshot::from_status(status));
            Ok(())
        }

        async fn load_lkg(&self) -> Result<Option<RouterLkgSnapshot>> {
            Ok(self.lkg.lock().unwrap().clone())
        }

        async fn rollback_lkg(&self) -> Result<LocalVpnStatus> {
            self.rollbacks.fetch_add(1, Ordering::SeqCst);
            let lkg = self.lkg.lock().unwrap().clone();
            let mut st = self.status.lock().unwrap();
            if let Some(snap) = lkg {
                st.running = snap.enabled;
                st.gateway_mode = snap.gateway_mode;
                st.route_mode = snap.route_mode;
                st.applied_rev = snap.applied_rev;
                st.apply_state = "rolled_back".into();
            } else {
                st.running = false;
                st.gateway_mode = "off".into();
            }
            Ok(st.clone())
        }

        async fn probe_exit_ip(&self, status: &LocalVpnStatus) -> Result<Option<String>> {
            Ok(status.running.then(|| "198.51.100.42".to_string()))
        }
    }

    fn sample_vpn_status() -> LocalVpnStatus {
        LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            listen_addr: Some("127.0.0.1:7890".into()),
            allow_lan: true,
            template_preset: "xboard".into(),
            cn_bypass: true,
            adblock_enabled: true,
            ipv6_policy: "prefer_ipv4".into(),
            applied_rev: 7,
            apply_state: "applied".into(),
            core_engine: Some("mihomo".into()),
            core_version: Some("v1.19.0-itachi-tls-fallback".into()),
            core_installed: true,
            tls_fallback_enabled: true,
            groups: serde_json::json!({
                "groups": [
                    {
                        "name": "🚀 节点选择",
                        "type": "select",
                        "selected": "HK-BGP-01",
                        "members": [{"name": "HK-BGP-01"}, {"name": "DE-FRA-01"}]
                    }
                ]
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn scripted_interactive_menu_navigation_rollback_and_probe() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        // Script:
        // 1 -> Status & Diagnostics
        // 2 -> Toggle to router_mix (3), decline confirm ("n") -> MUST auto-rollback to LKG ("proxy")!
        // 3 -> Switch route mode to global (2)
        // 5 -> Probe group 1
        // 8 -> Preflight validate
        // 9 -> Restore LKG
        // 0 -> Exit
        let input = "1\n2\n3\nn\n3\n2\n5\n1\n8\n9\n0\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        run_interactive_with_io(&backend, &mut reader, &mut out, false)
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();

        assert!(rendered.contains("=== Status & Diagnostics ==="));
        assert!(rendered.contains("198.51.100.42"));
        assert!(rendered.contains("automatically rolled back to LKG"));
        assert!(rendered.contains("Route mode updated -> global"));
        assert!(rendered.contains("HK-BGP-01"));
        assert!(rendered.contains("18ms"));
        assert!(rendered.contains("Overall:        PASS"));
        assert!(rendered.contains("Restored Last-Known-Good state"));
        assert_eq!(backend.rollbacks.load(Ordering::SeqCst), 2);
        assert_eq!(backend.status.lock().unwrap().gateway_mode, "proxy");
    }

    #[tokio::test]
    async fn non_interactive_actions_status_validate_toggle_and_rollback() {
        let backend = MockRouterBackend::new(sample_vpn_status());

        // 1. --action status --json
        let mut buf = Vec::new();
        run_action_with_io(&backend, RouterMenuAction::Status, None, true, &mut buf)
            .await
            .unwrap();
        let status_json: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(status_json["exit_ip"], "198.51.100.42");
        assert_eq!(status_json["vpn"]["applied_rev"], 7);

        // 2. --action validate fails closed when preflight fails
        *backend.preflight_ok.lock().unwrap() = false;
        buf.clear();
        assert!(
            run_action_with_io(&backend, RouterMenuAction::Validate, None, false, &mut buf)
                .await
                .is_err()
        );
        // Toggle MUST also refuse when preflight fails!
        assert!(
            run_action_with_io(&backend, RouterMenuAction::Toggle, None, false, &mut buf)
                .await
                .is_err()
        );

        // 3. Passing preflight allows toggle -> off, then rollback restores LKG ("proxy")!
        *backend.preflight_ok.lock().unwrap() = true;
        buf.clear();
        run_action_with_io(&backend, RouterMenuAction::Toggle, None, false, &mut buf)
            .await
            .unwrap();
        assert_eq!(backend.status.lock().unwrap().gateway_mode, "off");

        buf.clear();
        run_action_with_io(&backend, RouterMenuAction::Rollback, None, false, &mut buf)
            .await
            .unwrap();
        assert_eq!(backend.status.lock().unwrap().gateway_mode, "proxy");
    }

    #[test]
    fn tls_fallback_yaml_check_enforces_single_final_profile() {
        let valid_yaml = r#"
tls-fallback:
  "enable": true
  "profiles":
    "🐟 漏网之鱼":
      "mode": "direct-race-proxies"
"#;
        verify_mihomo_tls_fallback_yaml(valid_yaml, true).unwrap();

        let stray_yaml = r#"
tls-fallback:
  enable: true
  profiles:
    "🐟 漏网之鱼":
      mode: direct-race-proxies
    "OpenAI · ChatGPT":
      mode: direct-race-proxies
"#;
        let err = verify_mihomo_tls_fallback_yaml(stray_yaml, true).unwrap_err();
        assert!(err.contains("OpenAI"));

        // LKG atomic roundtrip test
        let tmp = tempfile::tempdir().unwrap();
        let lkg_path = tmp.path().join("router-lkg.json");
        let snap = RouterLkgSnapshot::from_status(&sample_vpn_status());
        save_lkg_atomic(&lkg_path, &snap).unwrap();
        let loaded = load_lkg_file(&lkg_path).unwrap();
        assert_eq!(loaded, snap);
    }

    struct ChannelBufReader {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }

    impl ChannelBufReader {
        fn new() -> (std::sync::mpsc::Sender<Vec<u8>>, Self) {
            let (tx, rx) = std::sync::mpsc::channel();
            (
                tx,
                Self {
                    rx,
                    buf: Vec::new(),
                    pos: 0,
                },
            )
        }
    }

    impl io::Read for ChannelBufReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let avail = self.fill_buf()?;
            if avail.is_empty() {
                return Ok(0);
            }
            let n = avail.len().min(out.len());
            out[..n].copy_from_slice(&avail[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for ChannelBufReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
                match self.rx.recv() {
                    Ok(chunk) => self.buf = chunk,
                    Err(_) => return Ok(&[]),
                }
            }
            Ok(&self.buf[self.pos..])
        }

        fn consume(&mut self, amt: usize) {
            self.pos = (self.pos + amt).min(self.buf.len());
        }
    }

    #[tokio::test]
    async fn risky_mode_confirm_times_out_within_bounded_deadline_and_rolls_back() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        let (tx, ch_reader) = ChannelBufReader::new();
        let mut input = AsyncTimedLineReader::from_buf_read(ch_reader);
        let mut out = Vec::new();

        // Select option 2 -> router_mix (3), then DO NOT send any confirmation bytes
        // (simulating a silent/frozen SSH terminal)! After the bounded 80ms timeout expires
        // and rolls back, send "0\n" to exit cleanly.
        tx.send(b"2\n3\n".to_vec()).unwrap();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(b"0\n".to_vec());
        });

        let started = std::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            run_interactive_timed(&backend, &mut input, &mut out, false, Duration::from_millis(80)),
        )
        .await
        .expect("bounded confirmation timeout must never block indefinitely")
        .unwrap();
        feeder.await.unwrap();

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timed menu must finish promptly after bounded timeout"
        );
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Confirmation timed out"), "{rendered}");
        assert!(rendered.contains("automatically rolled back to LKG"), "{rendered}");
        assert_eq!(
            *backend.rollback_deadlines.lock().unwrap(),
            vec![Duration::from_millis(80)]
        );
        assert_eq!(
            backend.confirm_calls.load(Ordering::SeqCst),
            0,
            "timed-out prompt MUST NOT call explicit confirm"
        );
        assert_eq!(backend.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(backend.status.lock().unwrap().gateway_mode, "proxy");
    }

    #[tokio::test]
    async fn risky_mode_confirm_within_deadline_calls_explicit_confirm_and_commits_lkg() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        let (tx, ch_reader) = ChannelBufReader::new();
        let mut input = AsyncTimedLineReader::from_buf_read(ch_reader);
        let mut out = Vec::new();

        // Select option 2 -> tun (2), then confirm with "y" before the 300ms deadline, then exit.
        tx.send(b"2\n2\n".to_vec()).unwrap();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = tx.send(b"y\n0\n".to_vec());
        });

        tokio::time::timeout(
            Duration::from_secs(2),
            run_interactive_timed(&backend, &mut input, &mut out, false, Duration::from_millis(300)),
        )
        .await
        .expect("confirmed interactive flow must complete promptly")
        .unwrap();
        feeder.await.unwrap();

        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Change confirmed and committed to LKG."), "{rendered}");
        assert_eq!(
            *backend.rollback_deadlines.lock().unwrap(),
            vec![Duration::from_millis(300)]
        );
        assert_eq!(backend.confirm_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(backend.status.lock().unwrap().gateway_mode, "tun");
        assert_eq!(backend.status.lock().unwrap().apply_state, "applied");
    }

    #[tokio::test]
    async fn interactive_subscriptions_submenu_adds_switches_refreshes_and_removes_profiles() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        // Script:
        // 4 -> Enter Subscriptions submenu
        //   2 -> Add external subscription ("Airport A", "https://airport.example.com/sub", default 12h)
        //   1 -> Switch active profile -> pick 2 (`ext-1`)
        //   3 -> Refresh all (empty Enter)
        //   5 -> Remove profile -> pick 1 (`ext-1`) -> automatically resets active to `auto`
        //   0 -> Back to main menu
        // 0 -> Exit
        let input = "4\n2\nAirport A\nhttps://airport.example.com/sub\n\n1\n2\n3\n\n5\n1\n0\n0\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        run_interactive_with_io(&backend, &mut reader, &mut out, false)
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();

        assert!(rendered.contains("=== MeshHarbor VPN Subscriptions ==="), "{rendered}");
        assert!(rendered.contains("21 nodes, 7 confirmed exit-IP groups"), "{rendered}");
        assert!(rendered.contains("Saved external subscription (1 total custom profiles)."), "{rendered}");
        assert!(rendered.contains("Active subscription switched -> Airport A (ext-1)."), "{rendered}");
        assert!(rendered.contains("Subscriptions synced (rev 13, active=ext-1)."), "{rendered}");
        assert!(rendered.contains("Removed subscription `ext-1`."), "{rendered}");
        assert!(!rendered.contains("v1") && !rendered.contains("v2"), "no v1/v2 labels allowed: {rendered}");

        let final_subs = backend.subscriptions.lock().unwrap().clone();
        assert_eq!(final_subs.active_subscription_id, "auto");
        assert!(final_subs.custom_subscriptions.is_empty());
    }

    #[tokio::test]
    async fn interactive_local_web_panel_submenu_configures_enable_port_secret_and_clear() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        // Script:
        // 6 -> Settings -> 5 -> Local LAN Web Panel submenu
        //   1 -> Enable Web Panel
        //   2 -> Set port 19191
        //   4 -> Set secret "lan-pass"
        //   5 -> Clear secret
        //   0 -> Back
        // 0 -> Exit
        let input = "6\n5\n1\n2\n19191\n4\nlan-pass\n5\n0\n0\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        run_interactive_with_io(&backend, &mut reader, &mut out, false)
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();

        assert!(rendered.contains("=== Local LAN Web Management Panel ==="), "{rendered}");
        assert!(rendered.contains("http://192.168.1.1:19090/"), "{rendered}");
        assert!(rendered.contains("Local Web Panel port updated -> 0.0.0.0:19191"), "{rendered}");
        assert!(rendered.contains("Access secret configured"), "{rendered}");
        assert!(!rendered.contains("lan-pass"), "secret must never be echoed back in menu output");
        assert!(rendered.contains("Access secret cleared."), "{rendered}");
        assert!(!rendered.contains("v1") && !rendered.contains("v2"), "no v1/v2 labels allowed");

        let st = backend.status.lock().unwrap().clone();
        assert!(st.web_ui_enabled);
        assert_eq!(st.web_ui_listen.as_deref(), Some("0.0.0.0:19191"));
        assert!(!st.web_ui_auth_required);
    }
}
