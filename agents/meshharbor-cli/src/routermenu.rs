// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Unified zero-dependency interactive terminal menu (`mh menu`, `mh router`,
//! `mh router-menu`, `mh vpn menu`) for OpenWrt BusyBox SSH, Linux, macOS,
//! and Windows PowerShell terminals.
//!
//! Thin interactive frontend delegating directly to typed `meshharbor-cli`,
//! LocalAPI pipe/socket, and LocalAPI HTTP operations across 7 clean sections:
//!   1. Status
//!   2. VPN & Game Boost
//!   3. Devices & Remote Ops
//!   4. GPU Monitor (`mh nvitop`)
//!   5. Services & Tunnels
//!   6. Sharing & Invitations
//!   7. Service & Upgrade
//!
//! Uses only Rust stdlib stdin/stdout + existing CLI deps — zero extra crates,
//! graceful degradation when the daemon is offline, and automatic ASCII /
//! `NO_COLOR` / 80-column narrow terminal fallback.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufRead, IsTerminal as _, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use clap::Parser as _;
use serde::{Deserialize, Serialize};
use tunnel_core::localapi::{
    self, DeviceRowLite, EditInviteFeaturesResult, InvitationsInfo, JoinInviteResult,
    LeaveInviteOutcome, LocalVpnActionResult, LocalVpnApplyReq, LocalVpnProbeItem, LocalVpnStatus,
    LocalVpnSubscriptionsView, LocalVpnWebUiReq, NodeStatus, PublicIngressExposeParams,
    ServiceExposeParams, ServiceTargetWire, ServiceView, UpdateStatusInfo,
};

use crate::clipcmd::{self, ClipboardHistoryResponse};
use crate::forward::{self, LocalForwardItem, LocalForwardsResponse};
use crate::local_http::{
    LocalHttpClient, is_hex_object_id, read_bounded_body, redact_secrets, resolve_device_id,
    terminal_ascii_only, terminal_supports_color,
};
use crate::quick_drop::{self, QuickDropSendResponse};
use crate::routercmd::{
    self, LanClientRule, LanPolicyResponse, RouterSubcommand, ShellCrashMigrationPreview,
    ShellcrashPreviewRequest,
};
use crate::servicecmd;
use crate::vpncmd::{
    self, VpnAppRule, VpnAppRulesPayload, VpnGameBoostConfig, VpnGameBoostFecMode,
};
use crate::wolcmd;
use crate::localclient;

const DASH: &str = "—";
const GROUP_FINAL: &str = "🐟 漏网之鱼";
const ENV_ROUTER_LKG_PATH: &str = "MESHHARBOR_ROUTER_LKG_PATH";
const ENV_MIHOMO_CONFIG_PATH: &str = "MESHHARBOR_MIHOMO_CONFIG";
const ENV_MIHOMO_BIN_PATH: &str = "MESHHARBOR_MIHOMO_BIN";

/// Default bounded confirmation window (60s) for risky router gateway modes (`tun` / `router_mix`).
pub const RISKY_MODE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);

/// Terminal rendering capabilities (`NO_COLOR`, dumb/BusyBox ASCII fallback, 80x24 bounds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermStyle {
    pub use_color: bool,
    pub ascii: bool,
    pub width: usize,
    pub height: usize,
}

impl TermStyle {
    pub fn detect(no_color: bool, force_ascii: bool) -> Self {
        let tty_size = if io::stdout().is_terminal() {
            crossterm::terminal::size().ok()
        } else {
            None
        };
        let width = std::env::var("COLUMNS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .or_else(|| tty_size.map(|(c, _)| c as usize))
            .unwrap_or(80)
            .clamp(40, 120);
        let height = std::env::var("LINES")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .or_else(|| tty_size.map(|(_, r)| r as usize))
            .unwrap_or(24)
            .clamp(16, 60);
        Self {
            use_color: terminal_supports_color(no_color),
            ascii: force_ascii || terminal_ascii_only(),
            width,
            height,
        }
    }

    pub fn plain_ascii(width: usize) -> Self {
        Self {
            use_color: false,
            ascii: true,
            width: width.clamp(40, 120),
            height: 24,
        }
    }

    /// Maximum device rows per page in Section 3 so the full screen (header, optional tag
    /// filter, page footer, divider, 9 menu controls, and prompt) stays within `self.height`
    /// (<= 24 lines on a standard 80x24 BusyBox SSH terminal).
    pub fn device_page_size(&self, has_tag_filter: bool) -> usize {
        // Fixed overhead: 2 header + optional 1 tag + 1 page bar + 1 rule + 9 menu items + 2 prompt = 15..16 lines.
        let overhead = 15 + usize::from(has_tag_filter);
        self.height.saturating_sub(overhead).clamp(3, 15)
    }

    pub fn dash(&self) -> &'static str {
        if self.ascii { "-" } else { DASH }
    }

    pub fn rule(&self) -> String {
        let len = self.width.saturating_sub(2).clamp(32, 68);
        if self.ascii {
            "-".repeat(len)
        } else {
            "─".repeat(len)
        }
    }

    pub fn clip(&self, s: &str) -> String {
        use unicode_width::UnicodeWidthChar as _;
        let max = self.width;
        let total_w: usize = s.chars().map(|c| c.width().unwrap_or(0)).sum();
        if total_w <= max {
            return s.to_string();
        }
        let ellipsis = if self.ascii { '~' } else { '…' };
        let ellipsis_w = ellipsis.width().unwrap_or(1);
        let budget = max.saturating_sub(ellipsis_w);
        let mut used = 0usize;
        let mut cut = String::new();
        for c in s.chars() {
            let cw = c.width().unwrap_or(0);
            if used + cw > budget {
                break;
            }
            cut.push(c);
            used += cw;
        }
        cut.push(ellipsis);
        cut
    }

    fn colors(&self) -> (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str) {
        if self.use_color {
            ("\x1b[1m", "\x1b[0m", "\x1b[36m", "\x1b[32m", "\x1b[33m", "\x1b[31m")
        } else {
            ("", "", "", "", "", "")
        }
    }
}

/// Measured filesystem headroom for OpenWrt flash vs `/tmp` RAM tmpfs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMountInfo {
    pub mount: String,
    pub avail_kb: u64,
    pub total_kb: u64,
}

/// OpenWrt flash vs `/tmp` RAM headroom snapshot shown in Status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageHeadroom {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash: Option<StorageMountInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmp_ram: Option<StorageMountInfo>,
}

/// Parse GNU or BusyBox `df -k <path>` output (handles wrapped 2-line entries cleanly).
pub fn parse_df_k_output(stdout: &str, mount_label: &str) -> Option<StorageMountInfo> {
    let mut tokens: Vec<&str> = Vec::new();
    for line in stdout.lines().skip(1) {
        let t = line.trim();
        if !t.is_empty() {
            tokens.extend(t.split_whitespace());
        }
    }
    // Standard `df -k` columns after header: Filesystem, 1K-blocks, Used, Available, Use%, Mounted-on
    if tokens.len() < 4 {
        return None;
    }
    let total_kb = tokens[1].parse::<u64>().ok()?;
    let avail_kb = tokens[3].parse::<u64>().ok()?;
    let mount = tokens
        .get(5)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or(mount_label)
        .to_string();
    Some(StorageMountInfo {
        mount,
        avail_kb,
        total_kb,
    })
}

fn probe_df_mount(path: &str) -> Option<StorageMountInfo> {
    #[cfg(unix)]
    {
        if !Path::new(path).exists() {
            return None;
        }
        let out = Command::new("df").arg("-k").arg(path).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_df_k_output(&stdout, path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Probe flash (`/data` or `/`) and `/tmp` RAM headroom without any unsafe code.
pub fn probe_storage_headroom() -> StorageHeadroom {
    let flash = probe_df_mount("/data").or_else(|| probe_df_mount("/"));
    let tmp_ram = probe_df_mount("/tmp");
    StorageHeadroom { flash, tmp_ram }
}

fn format_mount_headroom(m: &StorageMountInfo) -> String {
    format!(
        "{} free / {} ({})",
        vpncmd::format_bytes(m.avail_kb.saturating_mul(1024)),
        vpncmd::format_bytes(m.total_kb.saturating_mul(1024)),
        m.mount
    )
}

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

/// Non-interactive scripted action supported by `mh menu --action <...>` / `mh router --action <...>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum RouterMenuAction {
    /// Print status, desired/applied/LKG revisions, exit IP, Mihomo health, and headroom.
    Status,
    /// Run preflight validation (`mihomo -t`, `nft -c -f`, `🐟 漏网之鱼`-only `tls-fallback`).
    Validate,
    /// Restore Last-Known-Good (LKG) router configuration state.
    Rollback,
    /// Toggle transparent proxy / gateway mode on or off transactionally.
    Toggle,
}

/// CLI arguments shared by `mh menu`, `mh router`, `mh router-menu`, and `mh vpn menu`.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct RouterMenuArgs {
    /// Router-specific subcommand (`lan-policy`, `shellcrash-preview`).
    #[command(subcommand)]
    pub subcommand: Option<RouterSubcommand>,
    /// Run one non-interactive scripted action (`status|validate|rollback|toggle`) and exit.
    #[arg(long, value_enum)]
    pub action: Option<RouterMenuAction>,
    /// Emit machine-readable JSON (used with `--action`).
    #[arg(long)]
    pub json: bool,
    /// Disable ANSI color codes (also honored automatically when `NO_COLOR` is set).
    #[arg(long)]
    pub no_color: bool,
    /// Force pure 7-bit ASCII borders and badges (auto-enabled on dumb/non-UTF8 terminals).
    #[arg(long)]
    pub ascii: bool,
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

/// Pure, testable backend seam decoupling the 7-section interactive menu from
/// live daemon LocalAPI, LocalHTTP, and host binaries.
#[async_trait]
pub trait RouterMenuBackend: Send + Sync {
    async fn node_status(&self) -> Result<Option<NodeStatus>>;
    async fn vpn_status(&self) -> Result<LocalVpnStatus>;
    async fn vpn_apply(&self, req: LocalVpnApplyReq) -> Result<LocalVpnStatus>;
    async fn vpn_apply_with_rollback_deadline(
        &self,
        req: LocalVpnApplyReq,
        deadline: Duration,
    ) -> Result<LocalVpnStatus> {
        let _ = deadline;
        self.vpn_apply(req).await
    }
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
    async fn rollback_lkg(&self) -> Result<RollbackOutcome>;
    async fn probe_exit_ip(&self, status: &LocalVpnStatus) -> Result<Option<String>>;

    // ---- Section 1: Storage headroom ----
    async fn storage_headroom(&self) -> StorageHeadroom {
        StorageHeadroom::default()
    }

    // ---- Section 2: App Split Tunneling, Game Boost, Router LAN Policy & Maintenance ----
    async fn vpn_app_rules_get(&self) -> Result<VpnAppRulesPayload> {
        bail!("app-rules endpoint unavailable in this backend")
    }
    async fn vpn_app_rules_put(&self, _payload: VpnAppRulesPayload) -> Result<VpnAppRulesPayload> {
        bail!("app-rules endpoint unavailable in this backend")
    }
    async fn vpn_game_boost_get(&self) -> Result<VpnGameBoostConfig> {
        bail!("game-boost endpoint unavailable in this backend")
    }
    async fn vpn_game_boost_put(&self, _cfg: VpnGameBoostConfig) -> Result<VpnGameBoostConfig> {
        bail!("game-boost endpoint unavailable in this backend")
    }
    async fn router_lan_policy_get(&self) -> Result<LanPolicyResponse> {
        bail!("router lan-policy endpoint unavailable in this backend")
    }
    async fn router_lan_policy_put(
        &self,
        _rules: Vec<LanClientRule>,
    ) -> Result<LanPolicyResponse> {
        bail!("router lan-policy endpoint unavailable in this backend")
    }
    async fn router_shellcrash_preview(
        &self,
        _others: Option<PathBuf>,
        _rules: Option<PathBuf>,
    ) -> Result<ShellCrashMigrationPreview> {
        bail!("shellcrash-preview endpoint unavailable in this backend")
    }
    async fn vpn_flush_fakeip(&self) -> Result<LocalVpnActionResult> {
        Ok(LocalVpnActionResult {
            ok: true,
            status: "flushed".into(),
            detail: Some("flushed fake-ip cache".into()),
            core_restarted: false,
        })
    }
    async fn vpn_update_geodata(&self) -> Result<LocalVpnActionResult> {
        Ok(LocalVpnActionResult {
            ok: true,
            status: "updated".into(),
            detail: Some("updated geodata".into()),
            core_restarted: false,
        })
    }
    async fn vpn_restart_core(&self) -> Result<LocalVpnActionResult> {
        Ok(LocalVpnActionResult {
            ok: true,
            status: "restarted".into(),
            detail: Some("restarted core".into()),
            core_restarted: true,
        })
    }

    // ---- Section 3: Devices & Remote Ops ----
    async fn list_devices(
        &self,
        _tag: Option<String>,
        _query: Option<String>,
    ) -> Result<Vec<DeviceRowLite>> {
        Ok(Vec::new())
    }
    async fn launch_ssh(&self, _device: String) -> Result<()> {
        bail!("SSH launch not configured in this backend")
    }
    async fn launch_cp(&self, _src: String, _dst: String) -> Result<()> {
        bail!("CP launch not configured in this backend")
    }
    async fn quick_drop_send(
        &self,
        _device: String,
        _file_or_text: String,
        _force_text: bool,
    ) -> Result<QuickDropSendResponse> {
        bail!("quick-drop endpoint unavailable in this backend")
    }
    async fn clipboard_history(&self) -> Result<ClipboardHistoryResponse> {
        bail!("clipboard endpoint unavailable in this backend")
    }
    async fn clipboard_push(&self, _text: String) -> Result<()> {
        bail!("clipboard endpoint unavailable in this backend")
    }
    async fn clipboard_apply(&self, _item_id: String) -> Result<()> {
        bail!("clipboard endpoint unavailable in this backend")
    }
    async fn forwards_list(&self) -> Result<LocalForwardsResponse> {
        bail!("forwards endpoint unavailable in this backend")
    }
    async fn forwards_add(
        &self,
        _device: String,
        _remote_port: u16,
        _local_port: u16,
        _name: Option<String>,
    ) -> Result<LocalForwardItem> {
        bail!("forwards endpoint unavailable in this backend")
    }
    async fn forwards_rm(&self, _id: String) -> Result<()> {
        bail!("forwards endpoint unavailable in this backend")
    }
    async fn wol_wake(
        &self,
        _device: String,
        _mac: Option<String>,
        _broadcast: Option<String>,
        _port: u16,
        _local: bool,
    ) -> Result<String> {
        bail!("wake-on-lan endpoint unavailable in this backend")
    }
    async fn tail_local_logs(&self, _lines: usize) -> Result<String> {
        bail!("logs endpoint unavailable in this backend")
    }

    // ---- Section 4: GPU Monitor ----
    async fn launch_nvitop(&self) -> Result<()> {
        bail!("nvitop launch not configured in this backend")
    }

    // ---- Section 5: Public Services ----
    async fn service_list(&self) -> Result<Vec<ServiceView>> {
        Ok(Vec::new())
    }
    async fn service_expose_public(
        &self,
        _target: String,
        _name: String,
        _slug: Option<String>,
        _access: String,
        _password: Option<String>,
    ) -> Result<String> {
        bail!("public service expose unavailable in this backend")
    }
    async fn service_expose_private(
        &self,
        _target: String,
        _name: String,
        _port: Option<u16>,
    ) -> Result<String> {
        bail!("service expose unavailable in this backend")
    }
    async fn service_remove(&self, _name: String) -> Result<bool> {
        bail!("service remove unavailable in this backend")
    }

    // ---- Section 6: Sharing & Invitations ----
    async fn invitations_list(&self) -> Result<InvitationsInfo> {
        Ok(InvitationsInfo::default())
    }
    async fn join_invite(&self, _code: String) -> Result<JoinInviteResult> {
        bail!("join invite unavailable in this backend")
    }
    async fn edit_invite_features(
        &self,
        _invite_id: String,
        _features: serde_json::Value,
        _expected_revision: Option<u32>,
    ) -> Result<EditInviteFeaturesResult> {
        bail!("edit invite features unavailable in this backend")
    }
    async fn leave_invite(
        &self,
        _invite_id: Option<String>,
        _all: bool,
    ) -> Result<LeaveInviteOutcome> {
        bail!("leave invite unavailable in this backend")
    }

    // ---- Section 7: Service & Upgrade ----
    async fn update_status(&self) -> Result<UpdateStatusInfo> {
        bail!("update status unavailable in this backend")
    }
    async fn check_update(&self) -> Result<UpdateStatusInfo> {
        bail!("update check unavailable in this backend")
    }
    async fn apply_update(&self) -> Result<UpdateStatusInfo> {
        bail!("update apply unavailable in this backend")
    }
    async fn restart_daemon(&self, _reason: String) -> Result<String> {
        bail!("daemon restart unavailable in this backend")
    }
}

/// Default production backend backed strictly by `meshharbord`'s LocalAPI + LocalHTTP + atomic LKG file.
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

/// Structured outcome of [`RouterMenuBackend::rollback_lkg`] distinguishing
/// genuine LKG snapshot restoration from emergency fallback to `mode=off`.
#[derive(Debug, Clone, Serialize)]
pub struct RollbackOutcome {
    pub status: LocalVpnStatus,
    pub restored_from_snapshot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

impl RollbackOutcome {
    pub fn summary(&self) -> String {
        if self.restored_from_snapshot {
            format!(
                "automatically rolled back to LKG snapshot (mode={} route={} running={} rev={})",
                self.status.gateway_mode,
                self.status.route_mode,
                self.status.running,
                self.status.applied_rev
            )
        } else {
            let reason = self
                .fallback_reason
                .as_deref()
                .unwrap_or("LKG snapshot unavailable");
            format!(
                "LKG snapshot was NOT restored ({reason}); applied emergency fallback (mode={} running={})",
                self.status.gateway_mode, self.status.running
            )
        }
    }
}

pub fn load_lkg_file_checked(path: &Path) -> std::result::Result<RouterLkgSnapshot, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "LKG snapshot file missing".to_string()
        } else {
            format!("LKG snapshot unreadable: {e}")
        }
    })?;
    serde_json::from_str(&raw).map_err(|e| format!("LKG snapshot malformed: {e}"))
}

pub fn load_lkg_file(path: &Path) -> Option<RouterLkgSnapshot> {
    load_lkg_file_checked(path).ok()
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
    if let Some(after_quote) = trimmed.strip_prefix('\'') {
        let end = after_quote.find('\'')? + 1;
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
        Some(PathBuf::from("/tmp/meshharbor/mihomo/mihomo")),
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
    if management_ips.contains(&canon) {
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

#[derive(Debug, clap::Parser)]
struct MenuCpParser {
    #[command(flatten)]
    args: crate::cpcmd::CpCliArgs,
}

fn is_risky_gateway_mode(mode: Option<&str>) -> bool {
    matches!(
        mode.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("tun" | "router_mix" | "router-mix")
    )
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
            && is_risky_gateway_mode(Some(mode))
        {
            req.gateway_mode = Some(format!("{mode};rollback={secs}"));
        }
        match localclient::vpn_apply_raw(req).await {
            Ok(status) => Ok(status),
            Err(e)
                if is_risky_gateway_mode(raw_mode.as_deref())
                    && e.to_string().contains("invalid gateway_mode") =>
            {
                bail!(
                    "refusing risky gateway activation without rollback protection: \
                     local meshharbord does not support rollback watchdog deadlines \
                     (upgrade meshharbord before enabling tun/router_mix)"
                );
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

    async fn rollback_lkg(&self) -> Result<RollbackOutcome> {
        let (req, restored_from_snapshot, fallback_reason) =
            match load_lkg_file_checked(&self.lkg_path) {
                Ok(snap) => (snap.to_apply_req(), true, None),
                Err(reason) => (
                    LocalVpnApplyReq {
                        enabled: Some(false),
                        gateway_mode: Some("off".to_string()),
                        ..Default::default()
                    },
                    false,
                    Some(reason),
                ),
            };
        let status = localclient::vpn_apply_raw(req).await?;
        Ok(RollbackOutcome {
            status,
            restored_from_snapshot,
            fallback_reason,
        })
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
            .redirect(reqwest::redirect::Policy::none())
            .proxy(reqwest::Proxy::all(&proxy_url)?)
            .build()?;

        for url in ["https://api.ipify.org", "https://ifconfig.me/ip"] {
            if let Ok(resp) = client.get(url).send().await
                && resp.status().is_success()
                && let Ok(bytes) = read_bounded_body(resp, 1024, "exit IP probe").await
                && let Ok(body) = std::str::from_utf8(&bytes)
                && let Ok(ip) = body.trim().parse::<IpAddr>()
                && is_public_non_management_ip(ip, &[])
            {
                return Ok(Some(ip.to_string()));
            }
        }
        Ok(None)
    }

    async fn storage_headroom(&self) -> StorageHeadroom {
        probe_storage_headroom()
    }

    async fn vpn_app_rules_get(&self) -> Result<VpnAppRulesPayload> {
        let client = LocalHttpClient::discover().await?;
        vpncmd::vpn_app_rules_get_raw(&client).await
    }

    async fn vpn_app_rules_put(&self, payload: VpnAppRulesPayload) -> Result<VpnAppRulesPayload> {
        let client = LocalHttpClient::discover().await?;
        vpncmd::vpn_app_rules_put_raw(&client, &payload).await
    }

    async fn vpn_game_boost_get(&self) -> Result<VpnGameBoostConfig> {
        let client = LocalHttpClient::discover().await?;
        vpncmd::vpn_game_boost_get_raw(&client).await
    }

    async fn vpn_game_boost_put(&self, cfg: VpnGameBoostConfig) -> Result<VpnGameBoostConfig> {
        let client = LocalHttpClient::discover().await?;
        vpncmd::vpn_game_boost_put_raw(&client, &cfg).await
    }

    async fn router_lan_policy_get(&self) -> Result<LanPolicyResponse> {
        let client = LocalHttpClient::discover().await?;
        routercmd::lan_policy_get_raw(&client).await
    }

    async fn router_lan_policy_put(
        &self,
        rules: Vec<LanClientRule>,
    ) -> Result<LanPolicyResponse> {
        let client = LocalHttpClient::discover().await?;
        routercmd::lan_policy_put_raw(&client, &rules).await
    }

    async fn router_shellcrash_preview(
        &self,
        others: Option<PathBuf>,
        rules: Option<PathBuf>,
    ) -> Result<ShellCrashMigrationPreview> {
        let others_yaml = match others.as_deref() {
            Some(p) => Some(routercmd::read_optional_yaml_readonly(p)?),
            None => None,
        };
        let rules_yaml = match rules.as_deref() {
            Some(p) => Some(routercmd::read_optional_yaml_readonly(p)?),
            None => None,
        };
        let client = LocalHttpClient::discover().await?;
        routercmd::shellcrash_preview_raw(
            &client,
            &ShellcrashPreviewRequest {
                others_yaml,
                rules_yaml,
                user_yaml: None,
            },
        )
        .await
    }

    async fn vpn_flush_fakeip(&self) -> Result<LocalVpnActionResult> {
        vpncmd::vpn_flush_fakeip_raw().await
    }

    async fn vpn_update_geodata(&self) -> Result<LocalVpnActionResult> {
        vpncmd::vpn_update_geodata_raw().await
    }

    async fn vpn_restart_core(&self) -> Result<LocalVpnActionResult> {
        vpncmd::vpn_restart_core_raw().await
    }

    async fn list_devices(
        &self,
        tag: Option<String>,
        query: Option<String>,
    ) -> Result<Vec<DeviceRowLite>> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        let org = localclient::resolve_default_org(&mut client, None).await;
        let q = localapi::DevicesQuery {
            page: 1,
            per_page: 100,
            q: query.filter(|s| !s.trim().is_empty()),
            tag: tag.filter(|s| !s.trim().is_empty()),
            ..Default::default()
        };
        let page = client
            .devices(&org, &q)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        Ok(page.items)
    }

    async fn launch_ssh(&self, device: String) -> Result<()> {
        let opts = crate::sshcmd::ssh_sessions::SshCreateOptions::default();
        let code = crate::sshcmd::run_v2(&device, 0, &[], false, opts).await?;
        if code != 0 {
            bail!("SSH exited with status {code}");
        }
        Ok(())
    }

    async fn launch_cp(&self, src: String, dst: String) -> Result<()> {
        let parsed = MenuCpParser::try_parse_from(["cp", &src, &dst])
            .map_err(|e| anyhow!("invalid cp arguments: {e}"))?;
        let code = crate::cpcmd::run_args(parsed.args).await?;
        if code != 0 {
            bail!("file transfer exited with status {code}");
        }
        Ok(())
    }

    async fn quick_drop_send(
        &self,
        device: String,
        file_or_text: String,
        force_text: bool,
    ) -> Result<QuickDropSendResponse> {
        let target_id = crate::local_http::resolve_device_id(&device).await?;
        let req = quick_drop::build_send_request(target_id, &file_or_text, force_text)?;
        let client = LocalHttpClient::discover().await?;
        quick_drop::send_quick_drop(&client, &req).await
    }

    async fn clipboard_history(&self) -> Result<ClipboardHistoryResponse> {
        let client = LocalHttpClient::discover().await?;
        clipcmd::fetch_history(&client).await
    }

    async fn clipboard_push(&self, text: String) -> Result<()> {
        let req = clipcmd::build_push_text_request(text.as_bytes())?;
        let client = LocalHttpClient::discover().await?;
        let ack = clipcmd::push_clipboard(&client, &req).await?;
        ack.ensure_ok("clipboard push")?;
        Ok(())
    }

    async fn clipboard_apply(&self, item_id: String) -> Result<()> {
        let client = LocalHttpClient::discover().await?;
        let (_id, ack) = clipcmd::apply_clipboard_id_or_prefix(&client, &item_id).await?;
        ack.ensure_ok("clipboard pull")?;
        Ok(())
    }

    async fn forwards_list(&self) -> Result<LocalForwardsResponse> {
        let client = LocalHttpClient::discover().await?;
        forward::list_local_forwards(&client).await
    }

    async fn forwards_add(
        &self,
        device: String,
        remote_port: u16,
        local_port: u16,
        name: Option<String>,
    ) -> Result<LocalForwardItem> {
        let target_id = crate::local_http::resolve_device_id(&device).await?;
        let req = forward::build_local_forward_create_req(
            target_id,
            &device,
            "127.0.0.1",
            remote_port,
            local_port,
            name.as_deref(),
        )?;
        let client = LocalHttpClient::discover().await?;
        forward::add_local_forward(&client, &req).await
    }

    async fn forwards_rm(&self, id: String) -> Result<()> {
        let client = LocalHttpClient::discover().await?;
        let _ = forward::remove_local_forward_by_id_or_prefix(&client, &id).await?;
        Ok(())
    }

    async fn wol_wake(
        &self,
        device: String,
        mac: Option<String>,
        broadcast: Option<String>,
        port: u16,
        local: bool,
    ) -> Result<String> {
        let args = wolcmd::WolArgs {
            device: device.clone(),
            mac,
            broadcast,
            port,
            local,
            json: false,
        };
        if local {
            let req = wolcmd::build_local_wol_request(&args)?;
            let client = LocalHttpClient::discover().await?;
            let mut resp = wolcmd::send_local_wol(&client, &req).await?;
            wolcmd::sanitize_local_wol_response(&mut resp);
            if !resp.ok {
                let detail = resp
                    .error
                    .as_deref()
                    .or(resp.message.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(redact_secrets)
                    .unwrap_or_else(|| "local daemon reported Wake-on-LAN failure".to_string());
                bail!("Wake-on-LAN (local) failed: {detail}");
            }
            Ok(wolcmd::format_local_wol_response(&resp))
        } else {
            let req = wolcmd::build_server_wol_request(&args)?;
            let client = wolcmd::ServerWolClient::discover().await?;
            let candidate = resolve_device_id(&device).await?;
            let aid = if is_hex_object_id(&candidate) {
                candidate
            } else {
                client.resolve_agent_id(&device).await?
            };
            let mut resp = client.trigger_wol(&aid, &req).await?;
            wolcmd::sanitize_server_wol_response(&mut resp);
            if !resp.ok {
                let detail = resp
                    .error
                    .as_deref()
                    .or(resp.message.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(redact_secrets)
                    .unwrap_or_else(|| "server reported Wake-on-LAN relay failure".to_string());
                bail!("Wake-on-LAN ({device}) failed: {detail}");
            }
            Ok(wolcmd::format_server_wol_response(&device, &resp))
        }
    }

    async fn tail_local_logs(&self, lines: usize) -> Result<String> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        let (path, _size, content) = client
            .tail_log("daemon", Some(32 * 1024))
            .await
            .map_err(localclient::daemon_err)?;
        let all: Vec<&str> = content.lines().collect();
        let tail = all[all.len().saturating_sub(lines)..].join("\n");
        Ok(format!("{path}\n{tail}"))
    }

    async fn launch_nvitop(&self) -> Result<()> {
        let watch = io::stdin().is_terminal() && io::stdout().is_terminal();
        crate::nvitop::run(crate::nvitop::NvitopArgs {
            subcommand: None,
            hosts: Vec::new(),
            cached: false,
            watch,
            interval: 1.0,
            org: None,
            json: false,
            lang: None,
        })
        .await
    }

    async fn service_list(&self) -> Result<Vec<ServiceView>> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        let list = client.service_list().await.map_err(localclient::daemon_err)?;
        Ok(list.services)
    }

    async fn service_expose_public(
        &self,
        target: String,
        name: String,
        slug: Option<String>,
        access: String,
        password: Option<String>,
    ) -> Result<String> {
        let parsed = servicecmd::parse_expose_target(&target, None)?;
        let wire_target = match parsed.target_kind {
            "loopback" => ServiceTargetWire::Loopback {
                port: parsed.target_port.unwrap_or(parsed.listen_port),
                bind_ip: parsed.target_host,
            },
            "lan" => ServiceTargetWire::Lan {
                host: parsed.target_host.unwrap_or_else(|| "127.0.0.1".into()),
                port: parsed.target_port.unwrap_or(parsed.listen_port),
            },
            other => bail!("public ingress does not support target kind {other:?}"),
        };
        let eff_slug = slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name.trim())
            .to_string();
        let params = PublicIngressExposeParams {
            service_name: name.trim().to_string(),
            display_name: name.trim().to_string(),
            slug: eff_slug,
            custom_domain: None,
            target: wire_target,
            listen_port: parsed.listen_port,
            edge: None,
            upstream_scheme: "http".into(),
            strip_prefix: true,
            access_mode: access,
            password,
            ip_allowlist: Vec::new(),
            rate_limit_rpm: localapi::DEFAULT_PUBLIC_INGRESS_RATE_LIMIT_RPM,
            expires_in_secs: None,
        };
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        let exposed = client
            .public_ingress_expose(params)
            .await
            .map_err(localclient::daemon_err)?;
        Ok(format!(
            "Exposed `{}` publicly at {} (access={}, VIP {}:{})",
            exposed.slug, exposed.public_url, exposed.access_mode, exposed.vip_v4, exposed.listen_port
        ))
    }

    async fn service_expose_private(
        &self,
        target: String,
        name: String,
        port: Option<u16>,
    ) -> Result<String> {
        let parsed = servicecmd::parse_expose_target(&target, port)?;
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        let exposed = client
            .service_expose(ServiceExposeParams {
                name: name.trim().to_string(),
                proto: "tcp".into(),
                listen_port: parsed.listen_port,
                target_kind: parsed.target_kind.to_string(),
                target_host: parsed.target_host,
                target_port: parsed.target_port,
                target_path: parsed.target_path,
            })
            .await
            .map_err(localclient::daemon_err)?;
        Ok(format!(
            "Exposed `{}` at {}:{} (VIP {})",
            exposed.name, exposed.fqdn, exposed.listen_port, exposed.vip_v4
        ))
    }

    async fn service_remove(&self, name: String) -> Result<bool> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        let res = client
            .service_remove(name.trim())
            .await
            .map_err(localclient::daemon_err)?;
        Ok(res.removed)
    }

    async fn invitations_list(&self) -> Result<InvitationsInfo> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        client
            .invitations_list()
            .await
            .map_err(localclient::daemon_err)
    }

    async fn join_invite(&self, code: String) -> Result<JoinInviteResult> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        client
            .join_invite(code.trim(), None, None, None)
            .await
            .map_err(localclient::daemon_err)
    }

    async fn edit_invite_features(
        &self,
        invite_id: String,
        features: serde_json::Value,
        expected_revision: Option<u32>,
    ) -> Result<EditInviteFeaturesResult> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        client
            .edit_invite_features(&invite_id, features, expected_revision)
            .await
            .map_err(localclient::daemon_err)
    }

    async fn leave_invite(
        &self,
        invite_id: Option<String>,
        all: bool,
    ) -> Result<LeaveInviteOutcome> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        client
            .leave_invite(invite_id.as_deref(), all)
            .await
            .map_err(localclient::daemon_err)
    }

    async fn update_status(&self) -> Result<UpdateStatusInfo> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        client.update_status().await.map_err(localclient::daemon_err)
    }

    async fn check_update(&self) -> Result<UpdateStatusInfo> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        client.check_update().await.map_err(localclient::daemon_err)
    }

    async fn apply_update(&self) -> Result<UpdateStatusInfo> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        client.apply_update().await.map_err(localclient::daemon_err)
    }

    async fn restart_daemon(&self, reason: String) -> Result<String> {
        let mut client = localapi::connect().await.map_err(localclient::daemon_err)?;
        let ans = client
            .restart_daemon(&reason)
            .await
            .map_err(localclient::daemon_err)?;
        match ans {
            localapi::RestartAnswer::Accepted { supervisor, .. } => {
                Ok(format!("Daemon restart accepted ({supervisor})."))
            }
            localapi::RestartAnswer::Refused(why) => bail!("restart refused: {why}"),
            localapi::RestartAnswer::Unsupported(why) => bail!("restart unsupported: {why}"),
        }
    }
}

/// Entrypoint invoked by `mh menu`, `mh router`, `mh router-menu`, and `mh vpn menu`.
pub async fn run(args: RouterMenuArgs) -> Result<()> {
    if let Some(sub) = args.subcommand {
        if args.action.is_some() {
            bail!("--action cannot be combined with a router subcommand");
        }
        return routercmd::run_subcommand(sub).await;
    }

    let backend = LocalApiRouterBackend::new(args.lkg_path.clone());
    let style = TermStyle::detect(args.no_color, args.ascii);
    let mut out = io::stdout();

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

    // Use direct stdin line reads so child interactive tools (`mh ssh`, `mh nvitop`)
    // retain exclusive TTY ownership without a background thread stealing keystrokes,
    // while risky router gateway confirmations still spawn a scoped bounded timer.
    let mut input: MenuLineInput<'_, io::Empty> = MenuLineInput::DirectStdin;
    run_interactive_loop(
        &backend,
        &mut input,
        &mut out,
        style,
        RISKY_MODE_CONFIRM_TIMEOUT,
    )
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
    let style = TermStyle::detect(true, false);
    match action {
        RouterMenuAction::Status => {
            let node = backend.node_status().await.ok().flatten();
            let vpn = backend.vpn_status().await?;
            let lkg = backend.load_lkg().await.ok().flatten();
            let exit_ip = backend.probe_exit_ip(&vpn).await.ok().flatten();
            let headroom = backend.storage_headroom().await;
            if json {
                writeln!(
                    w,
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "node": node,
                        "vpn": vpn,
                        "lkg": lkg,
                        "exit_ip": exit_ip,
                        "storage_headroom": headroom,
                    }))?
                )?;
            } else {
                write_status_diagnostics(
                    w,
                    node.as_ref(),
                    Some(&vpn),
                    lkg.as_ref(),
                    exit_ip.as_deref(),
                    &headroom,
                    style,
                )?;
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
            let outcome = backend.rollback_lkg().await?;
            if json {
                writeln!(w, "{}", serde_json::to_string_pretty(&outcome)?)?;
            } else {
                writeln!(w, "Rollback result: {}", outcome.summary())?;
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
            let target_mode = if let Some(raw) = transport_override {
                vpncmd::normalize_transport(raw)?
            } else if cur.running && cur.gateway_mode != "off" {
                "off".to_string()
            } else {
                // Non-interactive toggle defaults to safe non-destructive `proxy` mode
                // rather than unguarded `router_mix`/`tun` activation.
                "proxy".to_string()
            };
            let enable = target_mode != "off";
            if enable && is_risky_gateway_mode(Some(target_mode.as_str())) {
                bail!(
                    "refusing unguarded non-interactive activation of risky gateway mode '{target_mode}'; run interactive 'mh menu' to confirm within the rollback deadline"
                );
            }
            backend.save_lkg(&cur).await?;
            let next = match backend
                .vpn_apply(LocalVpnApplyReq {
                    enabled: Some(enable),
                    gateway_mode: Some(target_mode.clone()),
                    ..Default::default()
                })
                .await
            {
                Ok(st) => st,
                Err(e) => match backend.rollback_lkg().await {
                    Ok(rb) => {
                        return Err(anyhow!(
                            "toggle to {target_mode} failed ({e}); {}",
                            rb.summary()
                        ));
                    }
                    Err(rb_err) => {
                        return Err(anyhow!(
                            "toggle to {target_mode} failed ({e}); LKG rollback ALSO FAILED ({rb_err})"
                        ));
                    }
                },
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
    DirectStdin,
    #[cfg(test)]
    DetachedTest {
        reader: &'a mut R,
        force_confirm_timeout: bool,
    },
}

impl<R: BufRead> MenuLineInput<'_, R> {
    /// Whether a confirmation timeout leaves a detached stdin reader thread behind,
    /// requiring the interactive session to exit cleanly after rollback so no
    /// background reader can steal subsequent menu keystrokes.
    fn exits_on_confirm_timeout(&self) -> bool {
        match self {
            Self::DirectStdin => true,
            #[cfg(test)]
            Self::DetachedTest { .. } => true,
            Self::Buffered(_) | Self::Timed(_) => false,
        }
    }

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
            Self::DirectStdin => {
                let mut line = String::new();
                let n = io::stdin().read_line(&mut line)?;
                if n == 0 {
                    Ok(None)
                } else {
                    Ok(Some(line.trim().to_string()))
                }
            }
            #[cfg(test)]
            Self::DetachedTest { reader, .. } => {
                let mut line = String::new();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    Ok(None)
                } else {
                    Ok(Some(line.trim().to_string()))
                }
            }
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
            Self::DirectStdin => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let _ = std::thread::Builder::new()
                    .name("mh-menu-confirm-stdin".into())
                    .spawn(move || {
                        let mut line = String::new();
                        let res = io::stdin().read_line(&mut line).map(|n| {
                            if n == 0 {
                                None
                            } else {
                                Some(line.trim().to_string())
                            }
                        });
                        let _ = tx.send(res);
                    });
                match tokio::time::timeout(timeout, rx).await {
                    Ok(Ok(Ok(Some(s)))) => Ok(LineReadResult::Line(s)),
                    Ok(Ok(Ok(None))) | Ok(Err(_)) => Ok(LineReadResult::Eof),
                    Ok(Ok(Err(e))) => Err(e.into()),
                    Err(_) => Ok(LineReadResult::TimedOut),
                }
            }
            #[cfg(test)]
            Self::DetachedTest {
                reader,
                force_confirm_timeout,
            } => {
                if *force_confirm_timeout {
                    return Ok(LineReadResult::TimedOut);
                }
                let mut line = String::new();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    Ok(LineReadResult::Eof)
                } else {
                    Ok(LineReadResult::Line(line.trim().to_string()))
                }
            }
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
            .unwrap_or("-")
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
    vpn: Option<&LocalVpnStatus>,
    lkg: Option<&RouterLkgSnapshot>,
    exit_ip: Option<&str>,
    headroom: &StorageHeadroom,
    style: TermStyle,
) -> Result<()> {
    let dash = style.dash();
    writeln!(w, "\n=== Status ===")?;
    match node {
        Some(n) => {
            writeln!(
                w,
                "Daemon:         online ({}, id={}, ver={})",
                if n.name.is_empty() { dash } else { n.name.as_str() },
                if n.node_id.is_empty() { dash } else { n.node_id.as_str() },
                n.version
            )?;
            writeln!(
                w,
                "Mesh VIP:       {} (server={})",
                n.overlay_ip.as_deref().unwrap_or(dash),
                if n.connected { "connected" } else { "disconnected" }
            )?;
        }
        None => {
            writeln!(w, "Daemon:         OFFLINE (local meshharbord unreachable)")?;
        }
    }
    if let Some(ref f) = headroom.flash {
        writeln!(w, "Flash Headroom: {}", format_mount_headroom(f))?;
    }
    if let Some(ref t) = headroom.tmp_ram {
        writeln!(w, "/tmp RAM Space: {}", format_mount_headroom(t))?;
    }
    let Some(vpn) = vpn else {
        writeln!(w, "VPN State:      unavailable (daemon offline)")?;
        return Ok(());
    };
    writeln!(
        w,
        "VPN State:      {} (gateway={}, route={})",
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
        vpn.listen_addr.as_deref().unwrap_or(dash),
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
            vpn.web_ui_listen.as_deref().unwrap_or(dash).to_string()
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
        "tls-fallback:   {} (single final-group invariant)",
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
    let style = TermStyle {
        use_color,
        ascii: false,
        width: 80,
        height: 24,
    };
    let mut input = MenuLineInput::Buffered(reader);
    run_interactive_loop(backend, &mut input, w, style, RISKY_MODE_CONFIRM_TIMEOUT).await
}

/// Interactive loop with explicit [`TermStyle`] (useful for BusyBox `80x24` / ASCII / `NO_COLOR` tests).
pub async fn run_interactive_with_style<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    reader: &mut R,
    w: &mut W,
    style: TermStyle,
) -> Result<()> {
    let mut input = MenuLineInput::Buffered(reader);
    run_interactive_loop(backend, &mut input, w, style, RISKY_MODE_CONFIRM_TIMEOUT).await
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
    let style = TermStyle {
        use_color,
        ascii: false,
        width: 80,
        height: 24,
    };
    let mut wrapped: MenuLineInput<'_, io::Empty> = MenuLineInput::Timed(input);
    run_interactive_loop(backend, &mut wrapped, w, style, confirm_timeout).await
}

async fn run_interactive_loop<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
    confirm_timeout: Duration,
) -> Result<()> {
    let (bold, reset, cyan, green, yellow, red) = style.colors();
    let rule = style.rule();
    let dash = style.dash();

    loop {
        let node = backend.node_status().await.ok().flatten();
        let vpn_res = backend.vpn_status().await;
        let daemon_online = node.is_some() || vpn_res.is_ok();
        let vpn_opt = vpn_res.ok();
        let lkg = backend.load_lkg().await.ok().flatten();

        writeln!(w)?;
        writeln!(w, "{bold}{cyan}MeshHarbor Terminal Menu{reset}")?;
        writeln!(w, "{rule}")?;
        if daemon_online {
            let host_str = node
                .as_ref()
                .map(|n| {
                    let vip = n.overlay_ip.as_deref().unwrap_or(dash);
                    format!("{} ({vip})", if n.name.is_empty() { "local" } else { n.name.as_str() })
                })
                .unwrap_or_else(|| "online".to_string());
            let vpn_line = match vpn_opt.as_ref() {
                Some(st) => {
                    let badge = if st.running {
                        format!("{green}running{reset}")
                    } else {
                        format!("{yellow}stopped{reset}")
                    };
                    format!(
                        "VPN: {badge} | {}/{} | rev {} | LKG: {}",
                        if st.gateway_mode.is_empty() { "off" } else { st.gateway_mode.as_str() },
                        if st.route_mode.is_empty() { "rule" } else { st.route_mode.as_str() },
                        st.applied_rev,
                        lkg.as_ref()
                            .map(|s| format!("rev {}", s.applied_rev))
                            .unwrap_or_else(|| "none".to_string())
                    )
                }
                None => format!("VPN: {yellow}unavailable{reset}"),
            };
            writeln!(w, "{}", style.clip(&format!("Host: {host_str}")))?;
            writeln!(w, "{vpn_line}")?;
            if let Some(st) = vpn_opt.as_ref()
                && st.web_ui_enabled
            {
                let web_label = if st.web_ui_urls.is_empty() {
                    st.web_ui_listen.as_deref().unwrap_or(dash).to_string()
                } else {
                    st.web_ui_urls[0].clone()
                };
                writeln!(w, "{}", style.clip(&format!("Panel: {web_label}")))?;
            }
        } else {
            writeln!(
                w,
                "Daemon: {red}OFFLINE{reset} (meshharbord not reachable; start service for live ops)"
            )?;
        }
        writeln!(w, "{rule}")?;
        writeln!(w, "1  Status (Daemon / VIP / VPN / Exit IP / Flash & /tmp RAM)")?;
        writeln!(w, "2  VPN & Game Boost (Modes / Groups / Subs / Rules / Game / LAN)")?;
        writeln!(w, "3  Devices & Remote Ops (Tags / SSH / CP / Drop / Clip / Fwd / WoL)")?;
        writeln!(w, "4  GPU Monitor (mh nvitop)")?;
        writeln!(w, "5  Services & Tunnels (Public Services + Private Forwards)")?;
        writeln!(w, "6  Sharing & Invitations")?;
        writeln!(w, "7  Service & Upgrade (Update / Restart / :19090 LAN Panel)")?;
        writeln!(w, "0  Exit")?;

        let Some(choice) = input.read_prompt(w, "\nSelect [0-7]: ").await? else {
            return Ok(());
        };
        let keep_running = match choice.as_str() {
            "0" | "q" | "quit" | "exit" => {
                writeln!(w, "Bye.")?;
                return Ok(());
            }
            "1" => run_status_section(backend, input, w, style).await?,
            "2" => run_vpn_section(backend, input, w, style, confirm_timeout).await?,
            "3" => run_devices_section(backend, input, w, style).await?,
            "4" => {
                if let Err(e) = backend.launch_nvitop().await {
                    writeln!(w, "GPU Monitor unavailable: {e}")?;
                }
                true
            }
            "5" => run_services_section(backend, input, w, style).await?,
            "6" => run_sharing_section(backend, input, w, style).await?,
            "7" => run_service_upgrade_section(backend, input, w, style).await?,
            other => {
                writeln!(w, "Invalid selection {other:?}; please choose 0-7.")?;
                true
            }
        };
        if !keep_running {
            return Ok(());
        }
    }
}

/// Section 1: Status (live daemon, mesh VIP, VPN running/mode/exit IP, OpenWrt flash vs `/tmp` RAM).
async fn run_status_section<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        let node = backend.node_status().await.ok().flatten();
        let vpn = backend.vpn_status().await.ok();
        let lkg = backend.load_lkg().await.ok().flatten();
        let exit_ip = match vpn.as_ref() {
            Some(v) => backend.probe_exit_ip(v).await.ok().flatten(),
            None => None,
        };
        let headroom = backend.storage_headroom().await;
        write_status_diagnostics(
            w,
            node.as_ref(),
            vpn.as_ref(),
            lkg.as_ref(),
            exit_ip.as_deref(),
            &headroom,
            style,
        )?;
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Refresh Status")?;
        writeln!(w, "2  Preflight Validate VPN Config (-t, nft -c -f, tls-fallback)")?;
        writeln!(w, "3  Restore Last-Known-Good (LKG) State")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nStatus [0-3]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => continue,
            "2" => match backend.vpn_status().await {
                Ok(v) => match backend.validate_config(&v).await {
                    Ok(rep) => write_preflight_report(w, &rep)?,
                    Err(e) => writeln!(w, "Preflight failed: {e}")?,
                },
                Err(e) => writeln!(w, "VPN status unavailable: {e}")?,
            },
            "3" => match backend.rollback_lkg().await {
                Ok(rb) => writeln!(w, "Rollback result: {}", rb.summary())?,
                Err(e) => writeln!(w, "Rollback failed: {e}")?,
            },
            other => writeln!(w, "Invalid selection {other:?}; choose 0-3.")?,
        }
    }
}

/// Section 2: VPN & Game Boost (Modes, Groups, Templates, Subs, App Rules, Game Boost, Router LAN & ShellCrash Preview, Maintenance).
async fn run_vpn_section<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
    confirm_timeout: Duration,
) -> Result<bool> {
    loop {
        let status = match backend.vpn_status().await {
            Ok(s) => s,
            Err(e) => {
                writeln!(
                    w,
                    "{}",
                    style.clip(&format!("VPN unavailable (daemon offline): {e}"))
                )?;
                return Ok(true);
            }
        };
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
        writeln!(w, "\n=== VPN & Game Boost ===")?;
        writeln!(
            w,
            "State: {} | Mode: {}/{} | Template: {} | Sub: {sub_summary}",
            if status.running { "running" } else { "stopped" },
            if status.gateway_mode.is_empty() { "off" } else { status.gateway_mode.as_str() },
            if status.route_mode.is_empty() { "rule" } else { status.route_mode.as_str() },
            if status.template_preset.is_empty() { "xboard" } else { status.template_preset.as_str() }
        )?;
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1   {} VPN", if status.running { "Stop" } else { "Start" })?;
        writeln!(w, "2   Gateway Mode (Off / Proxy / TUN / RouterMix w/ 60s LKG confirm)")?;
        writeln!(w, "3   Route Mode (Rule / Global / Direct)")?;
        writeln!(w, "4   Proxy Groups, Node Selection & Live RTT Probe")?;
        writeln!(w, "5   Switch Routing Template (Smart / Single / Custom)")?;
        writeln!(w, "6   Subscriptions (Official + External URLs + Sync)")?;
        writeln!(w, "7   App Split Tunneling Rules (PROCESS-NAME)")?;
        writeln!(w, "8   Game Boost (Presets / Region / FEC / Telemetry)")?;
        writeln!(w, "9   Router LAN Per-MAC Policy & ShellCrash Read-Only Preview")?;
        writeln!(w, "10  Maintenance (Sync Core / Flush Fake-IP / GeoData / Restart / LAN)")?;
        writeln!(w, "0   Back")?;

        let Some(choice) = input.read_prompt(w, "\nVPN & Game Boost [0-10]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let enable = !status.running;
                if enable {
                    let target_mode = if status.gateway_mode.trim().is_empty()
                        || status.gateway_mode.eq_ignore_ascii_case("off")
                    {
                        "proxy"
                    } else if status.gateway_mode.eq_ignore_ascii_case("router-mix") {
                        "router_mix"
                    } else {
                        status.gateway_mode.as_str()
                    };
                    if is_risky_gateway_mode(Some(target_mode)) {
                        if !apply_gateway_mode_guarded(
                            backend,
                            input,
                            w,
                            &status,
                            target_mode,
                            confirm_timeout,
                            true,
                        )
                        .await?
                        {
                            return Ok(false);
                        }
                        continue;
                    }
                    match backend
                        .vpn_apply(LocalVpnApplyReq {
                            enabled: Some(true),
                            gateway_mode: Some(target_mode.to_string()),
                            ..Default::default()
                        })
                        .await
                    {
                        Ok(next) => writeln!(
                            w,
                            "VPN -> {} (mode={}).",
                            if next.running { "running" } else { "stopped" },
                            next.gateway_mode
                        )?,
                        Err(e) => writeln!(w, "Toggle failed: {e}")?,
                    }
                } else {
                    match backend
                        .vpn_apply(LocalVpnApplyReq {
                            enabled: Some(false),
                            gateway_mode: Some("off".to_string()),
                            ..Default::default()
                        })
                        .await
                    {
                        Ok(next) => writeln!(
                            w,
                            "VPN -> {} (mode={}).",
                            if next.running { "running" } else { "stopped" },
                            next.gateway_mode
                        )?,
                        Err(e) => writeln!(w, "Toggle failed: {e}")?,
                    }
                }
            }
            "2" => {
                if !run_gateway_mode_flow(backend, input, w, confirm_timeout).await? {
                    return Ok(false);
                }
            }
            "3" => {
                writeln!(w, "Select routing mode: [1] rule  [2] global  [3] direct")?;
                let Some(sel) = input.read_prompt(w, "Route mode [1-3]: ").await? else {
                    return Ok(false);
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
                match backend
                    .vpn_apply(LocalVpnApplyReq {
                        route_mode: Some(mode.to_string()),
                        ..Default::default()
                    })
                    .await
                {
                    Ok(next) => writeln!(w, "Route mode updated -> {}", next.route_mode)?,
                    Err(e) => writeln!(w, "Route mode update failed: {e}")?,
                }
            }
            "4" => {
                if !run_groups_and_probe_flow(backend, input, w, &status).await? {
                    return Ok(false);
                }
            }
            "5" => {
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
            "6" => {
                if !run_subscriptions_submenu(backend, input, w, style).await? {
                    return Ok(false);
                }
            }
            "7" => {
                if !run_app_rules_submenu(backend, input, w, style).await? {
                    return Ok(false);
                }
            }
            "8" => {
                if !run_game_boost_submenu(backend, input, w, style).await? {
                    return Ok(false);
                }
            }
            "9" => {
                if !run_router_lan_policy_submenu(backend, input, w, style).await? {
                    return Ok(false);
                }
            }
            "10" => {
                if !run_vpn_maintenance_submenu(backend, input, w, style).await? {
                    return Ok(false);
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-10.")?,
        }
    }
}

async fn run_gateway_mode_flow<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    confirm_timeout: Duration,
) -> Result<bool> {
    let cur = backend.vpn_status().await?;
    let preflight = backend.validate_config(&cur).await?;
    if !preflight.ok {
        write_preflight_report(w, &preflight)?;
        writeln!(w, "Aborted: fix preflight errors before changing gateway mode.")?;
        return Ok(true);
    }
    writeln!(w, "Select gateway mode: [0] off  [1] proxy  [2] tun  [3] router-mix")?;
    let Some(sel) = input.read_prompt(w, "Mode [0-3]: ").await? else {
        return Ok(false);
    };
    let target_mode = match sel.as_str() {
        "0" | "off" => "off",
        "1" | "proxy" => "proxy",
        "2" | "tun" => "tun",
        "3" | "router-mix" | "router_mix" => "router_mix",
        other => {
            writeln!(w, "Unknown mode {other:?}; cancelled.")?;
            return Ok(true);
        }
    };
    apply_gateway_mode_guarded(backend, input, w, &cur, target_mode, confirm_timeout, false).await
}

/// Apply a gateway mode with mandatory preflight, LKG snapshot, daemon rollback watchdog,
/// and bounded operator confirmation for risky modes (`tun` / `router_mix`).
async fn apply_gateway_mode_guarded<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    cur: &LocalVpnStatus,
    target_mode: &str,
    confirm_timeout: Duration,
    run_preflight: bool,
) -> Result<bool> {
    if run_preflight {
        let preflight = backend.validate_config(cur).await?;
        if !preflight.ok {
            write_preflight_report(w, &preflight)?;
            writeln!(w, "Aborted: fix preflight errors before activating gateway mode.")?;
            return Ok(true);
        }
    }
    let is_risky = is_risky_gateway_mode(Some(target_mode));
    backend.save_lkg(cur).await?;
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
                        if ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") =>
                    {
                        let confirmed = backend.vpn_confirm_apply().await?;
                        backend.save_lkg(&confirmed).await?;
                        writeln!(w, "Change confirmed and committed to LKG.")?;
                    }
                    LineReadResult::TimedOut => {
                        writeln!(w)?;
                        let rb = backend.rollback_lkg().await?;
                        if input.exits_on_confirm_timeout() {
                            writeln!(
                                w,
                                "Confirmation timed out after {secs}s -- {}. Exiting interactive menu.",
                                rb.summary()
                            )?;
                            return Ok(false);
                        }
                        writeln!(
                            w,
                            "Confirmation timed out after {secs}s -- {}.",
                            rb.summary()
                        )?;
                    }
                    LineReadResult::Eof => {
                        writeln!(w)?;
                        let rb = backend.rollback_lkg().await?;
                        writeln!(
                            w,
                            "Input closed before confirmation -- {}.",
                            rb.summary()
                        )?;
                        return Ok(false);
                    }
                    LineReadResult::Line(_) => {
                        let rb = backend.rollback_lkg().await?;
                        writeln!(w, "Unconfirmed -- {}.", rb.summary())?;
                    }
                }
            } else {
                backend.save_lkg(&next).await?;
            }
        }
        Err(e) => {
            writeln!(w, "Apply failed: {e}. Restoring LKG...")?;
            match backend.rollback_lkg().await {
                Ok(rb) => {
                    writeln!(w, "Rollback result: {}.", rb.summary())?;
                }
                Err(rb_err) => {
                    writeln!(w, "ERROR: LKG rollback failed: {rb_err}")?;
                }
            }
        }
    }
    Ok(true)
}

async fn run_groups_and_probe_flow<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    status: &LocalVpnStatus,
) -> Result<bool> {
    let groups = extract_group_list(status);
    if groups.is_empty() {
        writeln!(w, "No policy groups loaded.")?;
        return Ok(true);
    }
    for (idx, (name, selected, members)) in groups.iter().enumerate() {
        writeln!(
            w,
            "  [{}] {name} -> {selected} ({} members)",
            idx + 1,
            members.len()
        )?;
    }
    let Some(g_pick) = input.read_prompt(w, "Group number or name (Enter to cancel): ").await? else {
        return Ok(false);
    };
    if g_pick.is_empty() {
        return Ok(true);
    }
    let Some((gname, current, members)) = g_pick
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|idx| groups.get(idx))
        .or_else(|| groups.iter().find(|(n, _, _)| n == &g_pick))
    else {
        writeln!(w, "Group {g_pick:?} not found.")?;
        return Ok(true);
    };
    writeln!(w, "Group {gname} (current: {current}):")?;
    for (idx, m) in members.iter().enumerate() {
        writeln!(w, "  [{}] {m}", idx + 1)?;
    }
    writeln!(w, "  [p] Probe live RTT across this group")?;
    let Some(pick) =
        input.read_prompt(w, "Pick member number, name, or `p` to probe: ").await?
    else {
        return Ok(false);
    };
    if pick.is_empty() {
        return Ok(true);
    }
    if pick.eq_ignore_ascii_case("p") || pick.eq_ignore_ascii_case("probe") {
        match backend.vpn_probe(gname.clone()).await {
            Ok(items) => write!(w, "{}", vpncmd::format_vpn_probe(gname, &items))?,
            Err(e) => writeln!(w, "Probe failed: {e}")?,
        }
        return Ok(true);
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
    Ok(true)
}

async fn run_subscriptions_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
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
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Switch Active Subscription Profile")?;
        writeln!(w, "2  Add External Subscription (Name + URL)")?;
        writeln!(w, "3  Refresh / Sync Subscriptions")?;
        writeln!(w, "4  Enable / Disable External Subscription")?;
        writeln!(w, "5  Remove External Subscription")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nSubscriptions [0-5]: ").await? else {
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
                for (idx, (id, label)) in candidates.iter().enumerate() {
                    let active = if view.active_subscription_id == *id { " *" } else { "" };
                    writeln!(w, "  [{}] {id} - {label}{active}", idx + 1)?;
                }
                let Some(pick) =
                    input.read_prompt(w, "Profile number or ID (Enter to cancel): ").await?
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
                    .and_then(|idx| candidates.get(idx).map(|(id, _)| id.clone()))
                    .unwrap_or(pick);
                match backend.vpn_subscription_select(target_id).await {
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
                    continue;
                }
                let Some(url) = input.read_prompt(w, "Subscription URL (https://...): ").await? else {
                    return Ok(false);
                };
                if url.is_empty() {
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
                    Ok(updated) => writeln!(
                        w,
                        "Saved external subscription ({} total custom profiles).",
                        updated.custom_subscriptions.len()
                    )?,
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
                        "  [{}] {} ({}) - {}",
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
            other => writeln!(w, "Invalid selection {other:?}; choose 0-5.")?,
        }
    }
}

async fn run_game_boost_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        let mut cfg = match backend.vpn_game_boost_get().await {
            Ok(c) => c,
            Err(e) => {
                writeln!(w, "Game Boost unavailable: {e}")?;
                return Ok(true);
            }
        };
        writeln!(w, "\n=== Game Boost (Accelerator & UDP FEC) ===")?;
        write!(w, "{}", vpncmd::format_game_boost_status(&cfg))?;
        writeln!(w, "{}", style.rule())?;
        writeln!(
            w,
            "1  {} Game Boost",
            if cfg.enabled { "Disable" } else { "Enable" }
        )?;
        writeln!(w, "2  Select Preset (cs2/valorant/apex/lol/steam/overwatch/discord/epic/custom)")?;
        writeln!(w, "3  Select Region (auto/hk/jp/sg/us_west/eu)")?;
        writeln!(w, "4  Set HarborFabric UDP FEC Mode (off / dual / xor4)")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nGame Boost [0-4]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                cfg.enabled = !cfg.enabled;
                match backend.vpn_game_boost_put(cfg).await {
                    Ok(u) => writeln!(
                        w,
                        "Game Boost -> {} (preset={}, region={}, fec={}).",
                        if u.enabled { "enabled" } else { "disabled" },
                        u.active_preset_id,
                        u.region,
                        u.fec_mode.unwrap_or_default().display_label()
                    )?,
                    Err(e) => writeln!(w, "Update failed: {e}")?,
                }
            }
            "2" => {
                let Some(raw) = input
                    .read_prompt(
                        w,
                        "Preset (cs2|valorant|apex|lol|steam|overwatch|discord|epic|custom): ",
                    )
                    .await?
                else {
                    return Ok(false);
                };
                if raw.is_empty() {
                    continue;
                }
                match vpncmd::normalize_game_boost_preset(&raw) {
                    Ok(preset) => {
                        cfg.active_preset_id = preset;
                        match backend.vpn_game_boost_put(cfg).await {
                            Ok(u) => writeln!(w, "Game Boost preset -> {}.", u.active_preset_id)?,
                            Err(e) => writeln!(w, "Save failed: {e}")?,
                        }
                    }
                    Err(e) => writeln!(w, "{e}")?,
                }
            }
            "3" => {
                let Some(raw) = input
                    .read_prompt(w, "Region (auto|hk|jp|sg|us_west|eu): ")
                    .await?
                else {
                    return Ok(false);
                };
                if raw.is_empty() {
                    continue;
                }
                match vpncmd::normalize_game_boost_region(&raw) {
                    Ok(region) => {
                        cfg.region = region;
                        match backend.vpn_game_boost_put(cfg).await {
                            Ok(u) => writeln!(w, "Game Boost region -> {}.", u.region)?,
                            Err(e) => writeln!(w, "Save failed: {e}")?,
                        }
                    }
                    Err(e) => writeln!(w, "{e}")?,
                }
            }
            "4" => {
                let Some(raw) = input.read_prompt(w, "FEC mode (off|dual|xor4): ").await? else {
                    return Ok(false);
                };
                if raw.is_empty() {
                    continue;
                }
                match vpncmd::parse_game_boost_fec(&raw) {
                    Ok(fec) => {
                        cfg.fec_mode = Some(fec);
                        match backend.vpn_game_boost_put(cfg).await {
                            Ok(u) => writeln!(
                                w,
                                "Game Boost FEC -> {}.",
                                u.fec_mode.unwrap_or(VpnGameBoostFecMode::Off).display_label()
                            )?,
                            Err(e) => writeln!(w, "Save failed: {e}")?,
                        }
                    }
                    Err(e) => writeln!(w, "{e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-4.")?,
        }
    }
}

async fn run_router_lan_policy_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        writeln!(w, "\n=== Router LAN Per-MAC Policy & ShellCrash Preview ===")?;
        let mut current = match backend.router_lan_policy_get().await {
            Ok(p) => {
                write!(w, "{}", routercmd::format_lan_policy(&p))?;
                Some(p)
            }
            Err(e) => {
                writeln!(w, "Router LAN policy unavailable: {e}")?;
                None
            }
        };
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Add / Update LAN Client MAC Rule (Proxy/Direct/Group/Game NAT-A)")?;
        writeln!(w, "2  Remove LAN Client Rule")?;
        writeln!(w, "3  ShellCrash Read-Only Migration Preview (live CrashCore untouched)")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nRouter LAN [0-3]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let Some(snapshot) = current.take() else {
                    writeln!(
                        w,
                        "Cannot add or update LAN client rules: failed to load current LAN policy snapshot."
                    )?;
                    continue;
                };
                let Some(mac) =
                    input.read_prompt(w, "Client MAC (aa:bb:cc:dd:ee:ff, Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if mac.is_empty() {
                    continue;
                }
                let Some(label) = input.read_prompt(w, "Label (optional): ").await? else {
                    return Ok(false);
                };
                let Some(kind) = input
                    .read_prompt(w, "Kind [other|phone|tv|ps5|switch|xbox|steam_deck|pc|iot]: ")
                    .await?
                else {
                    return Ok(false);
                };
                let Some(action) = input
                    .read_prompt(w, "Action (proxy|direct|group:<NAME>|game-nat-a): ")
                    .await?
                else {
                    return Ok(false);
                };
                let region = if action.eq_ignore_ascii_case("game-nat-a")
                    || action.eq_ignore_ascii_case("game_nat_a")
                    || action.eq_ignore_ascii_case("game")
                {
                    let Some(reg) = input.read_prompt(w, "Region [auto|hk|jp|sg|us_west|eu]: ").await?
                    else {
                        return Ok(false);
                    };
                    if reg.is_empty() {
                        Some("auto".to_string())
                    } else {
                        Some(reg)
                    }
                } else {
                    None
                };
                let eff_kind = if kind.is_empty() { "other" } else { kind.as_str() };
                match routercmd::build_lan_client_rule(
                    &mac,
                    &action,
                    None,
                    (!label.is_empty()).then_some(label.as_str()),
                    eff_kind,
                    None,
                    region.as_deref(),
                    None,
                    false,
                ) {
                    Ok(rule) => {
                        let mut rules = snapshot.rules;
                        if let Some(ex) = rules
                            .iter_mut()
                            .find(|r| r.mac.eq_ignore_ascii_case(&rule.mac))
                        {
                            *ex = rule;
                        } else {
                            rules.push(rule);
                        }
                        match backend.router_lan_policy_put(rules).await {
                            Ok(updated) => writeln!(
                                w,
                                "Saved LAN client rule ({} active, nat_cone_mode={}).",
                                updated.active_rule_count,
                                if updated.nat_cone_mode.is_empty() {
                                    "none"
                                } else {
                                    updated.nat_cone_mode.as_str()
                                }
                            )?,
                            Err(e) => writeln!(w, "Save failed: {e}")?,
                        }
                    }
                    Err(e) => writeln!(w, "Invalid LAN rule: {e}")?,
                }
            }
            "2" => {
                let Some(mut cur) = current else {
                    writeln!(
                        w,
                        "Cannot remove LAN client rules: failed to load current LAN policy snapshot."
                    )?;
                    continue;
                };
                if cur.rules.is_empty() {
                    writeln!(w, "No LAN policy rules to remove.")?;
                    continue;
                }
                let Some(target) =
                    input.read_prompt(w, "MAC address or exact label to remove: ").await?
                else {
                    return Ok(false);
                };
                if target.is_empty() {
                    continue;
                }
                if let Err(e) = routercmd::remove_lan_client_rule(&mut cur.rules, &target) {
                    writeln!(w, "{e}")?;
                    continue;
                }
                match backend.router_lan_policy_put(cur.rules).await {
                    Ok(_) => writeln!(w, "Removed LAN rule `{target}`.")?,
                    Err(e) => writeln!(w, "Remove failed: {e}")?,
                }
            }
            "3" => {
                let Some(others_raw) = input
                    .read_prompt(w, "ShellCrash others.yaml path (Enter = auto-detect read-only): ")
                    .await?
                else {
                    return Ok(false);
                };
                let Some(rules_raw) = input
                    .read_prompt(w, "ShellCrash rules.yaml path (Enter = auto-detect read-only): ")
                    .await?
                else {
                    return Ok(false);
                };
                let others = (!others_raw.is_empty()).then(|| PathBuf::from(others_raw));
                let rules = (!rules_raw.is_empty()).then(|| PathBuf::from(rules_raw));
                match backend.router_shellcrash_preview(others, rules).await {
                    Ok(preview) if preview.read_only => {
                        write!(w, "\n{}", routercmd::format_shellcrash_preview(&preview))?;
                    }
                    Ok(_) => {
                        writeln!(
                            w,
                            "Refused ShellCrash preview: daemon did not confirm read_only=true."
                        )?;
                    }
                    Err(e) => writeln!(w, "ShellCrash read-only preview unavailable: {e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-3.")?,
        }
    }
}

async fn run_app_rules_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        let mut payload = match backend.vpn_app_rules_get().await {
            Ok(p) => p,
            Err(e) => {
                writeln!(w, "App Split Tunneling unavailable: {e}")?;
                return Ok(true);
            }
        };
        writeln!(w, "\n=== App Split Tunneling Rules ===")?;
        write!(w, "{}", vpncmd::format_app_rules(&payload.rules))?;
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Add / Update App Rule")?;
        writeln!(w, "2  Remove App Rule")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nApp Rules [0-2]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let Some(proc_name) =
                    input.read_prompt(w, "Process name (e.g. WeChat.exe, Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if proc_name.is_empty() {
                    continue;
                }
                let Some(act) =
                    input.read_prompt(w, "Action [DIRECT / PROXY / REJECT / Group]: ").await?
                else {
                    return Ok(false);
                };
                match vpncmd::normalize_app_rule_input(&proc_name, &act, None) {
                    Ok((p, a, d)) => {
                        if let Some(ex) = payload
                            .rules
                            .iter_mut()
                            .find(|r| r.process_name.eq_ignore_ascii_case(&p))
                        {
                            ex.action = a;
                            ex.enabled = true;
                        } else {
                            payload.rules.push(VpnAppRule {
                                id: crate::local_http::generate_client_uuid(),
                                process_name: p,
                                display_name: d,
                                action: a,
                                enabled: true,
                            });
                        }
                        match backend.vpn_app_rules_put(payload).await {
                            Ok(_) => writeln!(w, "Saved app split-tunneling rule.")?,
                            Err(e) => writeln!(w, "Save failed: {e}")?,
                        }
                    }
                    Err(e) => writeln!(w, "Invalid rule: {e}")?,
                }
            }
            "2" => {
                if payload.rules.is_empty() {
                    writeln!(w, "No app rules configured.")?;
                    continue;
                }
                let Some(target) =
                    input.read_prompt(w, "Rule ID or process name to remove: ").await?
                else {
                    return Ok(false);
                };
                if target.is_empty() {
                    continue;
                }
                let before = payload.rules.len();
                payload
                    .rules
                    .retain(|r| r.id != target && !r.process_name.eq_ignore_ascii_case(&target));
                if payload.rules.len() == before {
                    writeln!(w, "App rule {target:?} not found.")?;
                    continue;
                }
                match backend.vpn_app_rules_put(payload).await {
                    Ok(_) => writeln!(w, "Removed app rule `{target}`.")?,
                    Err(e) => writeln!(w, "Remove failed: {e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-2.")?,
        }
    }
}

async fn run_vpn_maintenance_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        let cur = backend.vpn_status().await?;
        writeln!(w, "\n=== VPN Maintenance & Settings ===")?;
        writeln!(
            w,
            "allow_lan={} cn_bypass={} adblock={} ipv6={}",
            cur.allow_lan, cur.cn_bypass, cur.adblock_enabled, cur.ipv6_policy
        )?;
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Sync Mihomo Core Binary")?;
        writeln!(w, "2  Flush Fake-IP DNS Cache")?;
        writeln!(w, "3  Update GeoIP / GeoSite GeoData")?;
        writeln!(w, "4  Restart Mihomo Core")?;
        writeln!(w, "5  Toggle allow_lan / cn_bypass / adblock / IPv6")?;
        writeln!(w, "6  Restore Last-Known-Good (LKG) State")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nMaintenance [0-6]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => match backend.vpn_sync_core().await {
                Ok(c) => writeln!(w, "Core synced: {}", vpncmd::format_core_label(&c))?,
                Err(e) => writeln!(w, "Sync Core failed: {e}")?,
            },
            "2" => match backend.vpn_flush_fakeip().await {
                Ok(r) => writeln!(
                    w,
                    "Flush Fake-IP: {}",
                    r.detail.as_deref().unwrap_or(if r.ok { "ok" } else { "failed" })
                )?,
                Err(e) => writeln!(w, "Flush Fake-IP failed: {e}")?,
            },
            "3" => match backend.vpn_update_geodata().await {
                Ok(r) => writeln!(
                    w,
                    "Update GeoData: {}",
                    r.detail.as_deref().unwrap_or(if r.ok { "ok" } else { "failed" })
                )?,
                Err(e) => writeln!(w, "Update GeoData failed: {e}")?,
            },
            "4" => match backend.vpn_restart_core().await {
                Ok(r) => writeln!(
                    w,
                    "Restart Core: {}",
                    r.detail.as_deref().unwrap_or(if r.ok { "ok" } else { "failed" })
                )?,
                Err(e) => writeln!(w, "Restart Core failed: {e}")?,
            },
            "5" => {
                writeln!(w, "[1] allow_lan  [2] cn_bypass  [3] adblock  [4] ipv6")?;
                let Some(sel) = input.read_prompt(w, "Toggle [1-4]: ").await? else {
                    return Ok(false);
                };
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
                        let Some(pol) =
                            input.read_prompt(w, "IPv6 (prefer_ipv4|dual_stack|disable): ").await?
                        else {
                            return Ok(false);
                        };
                        match vpncmd::normalize_ipv6_policy(&pol) {
                            Ok(norm) => LocalVpnApplyReq {
                                ipv6_policy: Some(norm),
                                ..Default::default()
                            },
                            Err(e) => {
                                writeln!(w, "{e}")?;
                                continue;
                            }
                        }
                    }
                    _ => continue,
                };
                backend.save_lkg(&cur).await?;
                match backend.vpn_apply(req).await {
                    Ok(next) => {
                        backend.save_lkg(&next).await?;
                        writeln!(
                            w,
                            "Updated: allow_lan={} cn_bypass={} adblock={} ipv6={}",
                            next.allow_lan, next.cn_bypass, next.adblock_enabled, next.ipv6_policy
                        )?;
                    }
                    Err(e) => writeln!(w, "Update failed: {e}")?,
                }
            }
            "6" => match backend.rollback_lkg().await {
                Ok(rb) => writeln!(w, "Rollback result: {}", rb.summary())?,
                Err(e) => writeln!(w, "Rollback failed: {e}")?,
            },
            other => writeln!(w, "Invalid selection {other:?}; choose 0-6.")?,
        }
    }
}

/// Section 3: Devices & Remote Ops (Tag filter, SSH, CP, Quick Drop, Universal Clipboard, Forwards, Logs).
async fn run_devices_section<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    let mut active_tag: Option<String> = None;
    let mut page: usize = 0;
    loop {
        let (devices, list_err) = match backend.list_devices(active_tag.clone(), None).await {
            Ok(d) => (d, None),
            Err(e) => (Vec::new(), Some(redact_secrets(&e.to_string()))),
        };
        let page_size = style.device_page_size(active_tag.is_some());
        let total_pages = devices.len().div_ceil(page_size).max(1);
        if page >= total_pages {
            page = total_pages.saturating_sub(1);
        }
        writeln!(w, "\n=== Devices & Remote Ops ===")?;
        if let Some(ref tag) = active_tag {
            writeln!(w, "{}", style.clip(&format!("Filter tag: #{tag}")))?;
        }
        if let Some(ref err) = list_err {
            writeln!(
                w,
                "{}",
                style.clip(&format!("(device list unavailable: {err})"))
            )?;
        } else if devices.is_empty() {
            writeln!(w, "(no matching devices visible)")?;
        } else {
            let start = page * page_size;
            let end = (start + page_size).min(devices.len());
            for (offset, d) in devices[start..end].iter().enumerate() {
                let idx = start + offset;
                let st = if d.is_online {
                    if style.ascii { "+" } else { "●" }
                } else if style.ascii {
                    "-"
                } else {
                    "○"
                };
                let label = d
                    .display_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(d.name.as_str());
                let ip = d.overlay_ip.as_deref().unwrap_or(style.dash());
                let tags = if d.tags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", d.tags.join(","))
                };
                let shared = if d.is_shared { " (shared)" } else { "" };
                writeln!(
                    w,
                    "{}",
                    style.clip(&format!(
                        "  [{}] {st} {label} ({}) {ip}{tags}{shared}",
                        idx + 1,
                        d.os
                    ))
                )?;
            }
            if total_pages > 1 {
                writeln!(
                    w,
                    "{}",
                    style.clip(&format!(
                        "  Page {}/{} ({} devices; 'n' next, 'p' prev)",
                        page + 1,
                        total_pages,
                        devices.len()
                    ))
                )?;
            }
        }
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Filter Devices by Tag (blank clears filter)")?;
        writeln!(w, "2  Launch SSH (`mh ssh <device>`)")?;
        writeln!(w, "3  Copy Files (`mh cp <src> <dst>`)")?;
        writeln!(w, "4  Quick Drop File / Text (`mh drop`)")?;
        writeln!(w, "5  Universal Clipboard (Broadcast Push / Pull / History)")?;
        writeln!(w, "6  Private Mesh Port Forwards (`mh forward`)")?;
        writeln!(w, "7  Wake-on-LAN (`mh wol <device>`)")?;
        writeln!(w, "8  Tail Local Daemon Logs")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nDevices & Ops [0-8]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "n" | "next" => {
                if page + 1 < total_pages {
                    page += 1;
                }
            }
            "p" | "prev" => {
                page = page.saturating_sub(1);
            }
            "1" => {
                let Some(t) = input.read_prompt(w, "Tag filter (Enter to clear): ").await? else {
                    return Ok(false);
                };
                let clean = t.trim().trim_start_matches('#').to_string();
                active_tag = (!clean.is_empty()).then_some(clean);
                page = 0;
            }
            "2" => {
                let Some(pick) =
                    input.read_prompt(w, "Device number or name (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let dev = pick_device_selector(&devices, &pick);
                if let Err(e) = backend.launch_ssh(dev).await {
                    writeln!(w, "SSH failed: {e}")?;
                }
            }
            "3" => {
                let Some(src) = input.read_prompt(w, "Source path (e.g. ./file or host:/path): ").await?
                else {
                    return Ok(false);
                };
                if src.is_empty() {
                    continue;
                }
                let Some(dst) =
                    input.read_prompt(w, "Destination path (e.g. host:/tmp/ or ./): ").await?
                else {
                    return Ok(false);
                };
                if dst.is_empty() {
                    continue;
                }
                if let Err(e) = backend.launch_cp(src, dst).await {
                    writeln!(w, "Copy failed: {e}")?;
                }
            }
            "4" => {
                let Some(pick) =
                    input.read_prompt(w, "Target device number or name (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let dev = pick_device_selector(&devices, &pick);
                let Some(kind_ans) = input.read_prompt(w, "Kind: [1] File  [2] Text: ").await? else {
                    return Ok(false);
                };
                let force_text = kind_ans == "2" || kind_ans.eq_ignore_ascii_case("text");
                let prompt = if force_text {
                    "Text snippet to send: "
                } else {
                    "Local file path: "
                };
                let Some(payload) = input.read_prompt(w, prompt).await? else {
                    return Ok(false);
                };
                if payload.is_empty() {
                    continue;
                }
                match backend.quick_drop_send(dev.clone(), payload, force_text).await {
                    Ok(resp) => writeln!(
                        w,
                        "{}",
                        quick_drop::format_drop_status(
                            &dev,
                            if force_text { "text" } else { "file" },
                            &resp
                        )
                    )?,
                    Err(e) => writeln!(w, "Quick Drop failed: {e}")?,
                }
            }
            "5" => {
                if !run_clipboard_submenu(backend, input, w, style).await? {
                    return Ok(false);
                }
            }
            "6" => {
                if !run_forwards_submenu(backend, input, w, style, &devices).await? {
                    return Ok(false);
                }
            }
            "7" => {
                let Some(pick) =
                    input.read_prompt(w, "Target device number, name, or MAC (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let dev = pick_device_selector(&devices, &pick);
                let Some(mode_raw) = input
                    .read_prompt(w, "Route: [1] Same-subnet server relay (default)  [2] Local daemon broadcast: ")
                    .await?
                else {
                    return Ok(false);
                };
                let local = mode_raw == "2" || mode_raw.eq_ignore_ascii_case("local");
                let Some(mac_raw) = input
                    .read_prompt(w, "MAC override (aa:bb:cc:dd:ee:ff, optional): ")
                    .await?
                else {
                    return Ok(false);
                };
                let mac = (!mac_raw.is_empty()).then_some(mac_raw);
                let broadcast = if local {
                    let Some(b_raw) = input
                        .read_prompt(w, "Broadcast IPv4 [255.255.255.255]: ")
                        .await?
                    else {
                        return Ok(false);
                    };
                    (!b_raw.is_empty()).then_some(b_raw)
                } else {
                    None
                };
                match backend.wol_wake(dev, mac, broadcast, 9, local).await {
                    Ok(msg) => write!(w, "{msg}")?,
                    Err(e) => writeln!(w, "Wake-on-LAN failed: {e}")?,
                }
            }
            "8" => match backend.tail_local_logs(30).await {
                Ok(text) => writeln!(w, "\n{text}")?,
                Err(e) => writeln!(w, "Unable to read logs: {e}")?,
            },
            other => writeln!(w, "Invalid selection {other:?}; choose 0-8.")?,
        }
    }
}

fn pick_device_selector(devices: &[DeviceRowLite], raw: &str) -> String {
    raw.parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|idx| devices.get(idx))
        .map(|d| {
            if !d.name.is_empty() {
                d.name.clone()
            } else {
                d.id.clone()
            }
        })
        .unwrap_or_else(|| raw.to_string())
}

async fn run_clipboard_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        writeln!(w, "\n=== Universal Encrypted Clipboard ===")?;
        match backend.clipboard_history().await {
            Ok(hist) => {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                write!(w, "{}", clipcmd::format_clipboard_history(&hist.items, now_ms))?;
            }
            Err(e) => writeln!(w, "Clipboard history unavailable: {e}")?,
        }
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Push Text (broadcast to all online devices)")?;
        writeln!(w, "2  Pull Latest Item to Local Clipboard")?;
        writeln!(w, "3  Pull Specific Item by ID")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nClipboard [0-3]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let Some(text) = input.read_prompt(w, "Text to broadcast (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if text.is_empty() {
                    continue;
                }
                match backend.clipboard_push(text).await {
                    Ok(()) => writeln!(w, "Broadcast clipboard text to all online devices.")?,
                    Err(e) => writeln!(w, "Clipboard push failed: {e}")?,
                }
            }
            "2" => match backend.clipboard_history().await {
                Ok(hist) => match clipcmd::pick_latest_item(&hist.items) {
                    Some(latest) => match backend.clipboard_apply(latest.id.clone()).await {
                        Ok(()) => writeln!(w, "Applied clipboard item {}.", latest.id)?,
                        Err(e) => writeln!(w, "Apply failed: {e}")?,
                    },
                    None => writeln!(w, "Clipboard history is empty.")?,
                },
                Err(e) => writeln!(w, "Unable to read clipboard history: {e}")?,
            },
            "3" => {
                let Some(id) = input.read_prompt(w, "Clipboard item ID: ").await? else {
                    return Ok(false);
                };
                if id.is_empty() {
                    continue;
                }
                match backend.clipboard_apply(id.clone()).await {
                    Ok(()) => writeln!(w, "Applied clipboard item {id}.")?,
                    Err(e) => writeln!(w, "Apply failed: {e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-3.")?,
        }
    }
}

async fn run_forwards_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
    devices: &[DeviceRowLite],
) -> Result<bool> {
    loop {
        writeln!(w, "\n=== Private Mesh Port Forwards (127.0.0.1) ===")?;
        match backend.forwards_list().await {
            Ok(list) => write!(w, "{}", forward::format_forwards_list(&list.forwards))?,
            Err(e) => writeln!(w, "Forwards unavailable: {e}")?,
        }
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Add Private Forward")?;
        writeln!(w, "2  Remove Forward by ID")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nForwards [0-2]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let Some(pick) =
                    input.read_prompt(w, "Target device number or name (Enter to cancel): ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let dev = pick_device_selector(devices, &pick);
                let Some(rport_raw) = input.read_prompt(w, "Remote port (1..=65535): ").await? else {
                    return Ok(false);
                };
                let Some(rport) = rport_raw.parse::<u16>().ok().filter(|&p| p > 0) else {
                    writeln!(w, "Invalid remote port {rport_raw:?}.")?;
                    continue;
                };
                let Some(lport_raw) =
                    input.read_prompt(w, "Local 127.0.0.1 port [0 = auto]: ").await?
                else {
                    return Ok(false);
                };
                let lport = if lport_raw.is_empty() {
                    0u16
                } else {
                    match lport_raw.parse::<u16>() {
                        Ok(p) => p,
                        Err(_) => {
                            writeln!(w, "Invalid local port {lport_raw:?}.")?;
                            continue;
                        }
                    }
                };
                let Some(name_raw) = input.read_prompt(w, "Bookmark name (optional): ").await? else {
                    return Ok(false);
                };
                let name = (!name_raw.is_empty()).then_some(name_raw);
                match backend.forwards_add(dev, rport, lport, name).await {
                    Ok(item) => writeln!(
                        w,
                        "Added forward {} ({}) -> 127.0.0.1:{} ({})",
                        item.id,
                        item.name,
                        item.local_port,
                        forward::validated_loopback_open_url(item.local_port)
                    )?,
                    Err(e) => writeln!(w, "Add forward failed: {e}")?,
                }
            }
            "2" => {
                let Some(id) = input.read_prompt(w, "Forward ID to remove: ").await? else {
                    return Ok(false);
                };
                if id.is_empty() {
                    continue;
                }
                match backend.forwards_rm(id.clone()).await {
                    Ok(()) => writeln!(w, "Removed forward {id}.")?,
                    Err(e) => writeln!(w, "Remove failed: {e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-2.")?,
        }
    }
}

/// Section 5: Services & Tunnels (Public Services + Private Forwards).
async fn run_services_section<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        writeln!(w, "\n=== Services & Tunnels ===")?;
        let services = backend.service_list().await.unwrap_or_default();
        writeln!(w, "Public & Published Services:")?;
        if services.is_empty() {
            writeln!(w, "  (no published services)")?;
        } else {
            for (idx, s) in services.iter().enumerate() {
                writeln!(
                    w,
                    "{}",
                    style.clip(&format!(
                        "  [{}] {}  {}:{}  VIP {} ({})  {}",
                        idx + 1,
                        s.name,
                        s.fqdn,
                        s.listen_port,
                        s.vip_v4,
                        s.proto,
                        if s.healthy { "healthy" } else { "degraded" }
                    ))
                )?;
            }
        }
        let forwards = backend
            .forwards_list()
            .await
            .map(|r| r.forwards)
            .unwrap_or_default();
        writeln!(w, "Private Mesh Forwards (127.0.0.1):")?;
        if forwards.is_empty() {
            writeln!(w, "  (no active private forwards)")?;
        } else {
            for f in &forwards {
                writeln!(
                    w,
                    "{}",
                    style.clip(&format!(
                        "  - {} ({}) 127.0.0.1:{} -> {}:{}{}",
                        f.id,
                        f.name,
                        f.local_port,
                        f.target_device_name,
                        f.remote_port,
                        if f.active { "" } else { " [stopped]" }
                    ))
                )?;
            }
        }
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Expose Public HTTPS Ingress Route")?;
        writeln!(w, "2  Expose Private Mesh Service")?;
        writeln!(w, "3  Remove Published Service")?;
        writeln!(w, "4  Manage Private Mesh Port Forwards (127.0.0.1)")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nServices & Tunnels [0-4]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let Some(target) =
                    input.read_prompt(w, "Local/LAN target (e.g. 8080 or 192.168.1.10:80): ").await?
                else {
                    return Ok(false);
                };
                if target.is_empty() {
                    continue;
                }
                let Some(name) = input.read_prompt(w, "Service name: ").await? else {
                    return Ok(false);
                };
                if name.is_empty() {
                    continue;
                }
                let Some(slug_raw) = input.read_prompt(w, "URL slug [same as name]: ").await? else {
                    return Ok(false);
                };
                let Some(access_raw) =
                    input.read_prompt(w, "Access gate [public|password|account, default account]: ").await?
                else {
                    return Ok(false);
                };
                let access = if access_raw.is_empty() {
                    "account".to_string()
                } else {
                    access_raw.to_ascii_lowercase()
                };
                let password = if access == "password" {
                    let Some(pw) = input.read_prompt(w, "Access passphrase: ").await? else {
                        return Ok(false);
                    };
                    if pw.is_empty() {
                        writeln!(w, "Password access requires a non-empty passphrase.")?;
                        continue;
                    }
                    Some(pw)
                } else {
                    None
                };
                let slug = (!slug_raw.is_empty()).then_some(slug_raw);
                match backend
                    .service_expose_public(target, name, slug, access, password)
                    .await
                {
                    Ok(msg) => writeln!(w, "{msg}")?,
                    Err(e) => writeln!(w, "Expose failed: {e}")?,
                }
            }
            "2" => {
                let Some(target) = input.read_prompt(w, "Target (e.g. 5432 or 127.0.0.1:5432): ").await?
                else {
                    return Ok(false);
                };
                if target.is_empty() {
                    continue;
                }
                let Some(name) = input.read_prompt(w, "Service name: ").await? else {
                    return Ok(false);
                };
                if name.is_empty() {
                    continue;
                }
                match backend.service_expose_private(target, name, None).await {
                    Ok(msg) => writeln!(w, "{msg}")?,
                    Err(e) => writeln!(w, "Expose failed: {e}")?,
                }
            }
            "3" => {
                let Some(pick) =
                    input.read_prompt(w, "Service number or name to remove: ").await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let name = pick
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|idx| services.get(idx).map(|s| s.name.clone()))
                    .unwrap_or(pick);
                match backend.service_remove(name.clone()).await {
                    Ok(true) => writeln!(w, "Removed service `{name}`.")?,
                    Ok(false) => writeln!(w, "Service `{name}` not found.")?,
                    Err(e) => writeln!(w, "Remove failed: {e}")?,
                }
            }
            "4" => {
                let devices = backend.list_devices(None, None).await.unwrap_or_default();
                if !run_forwards_submenu(backend, input, w, style, &devices).await? {
                    return Ok(false);
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-4.")?,
        }
    }
}

/// Section 6: Sharing & Invitations.
async fn run_sharing_section<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        writeln!(w, "\n=== Sharing & Invitations ===")?;
        let shared_devices: Vec<DeviceRowLite> = backend
            .list_devices(None, None)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|d| d.is_shared)
            .collect();
        if shared_devices.is_empty() {
            writeln!(w, "Received device shares: (none)")?;
        } else {
            writeln!(w, "Received device shares:")?;
            for d in &shared_devices {
                let owner = d.share_owner.as_deref().unwrap_or("owner");
                writeln!(
                    w,
                    "  - {} (from {owner}, ssh={})",
                    d.name,
                    if d.share_ssh { "yes" } else { "no" }
                )?;
            }
        }
        let invites = backend.invitations_list().await.unwrap_or_default();
        if invites.grants.is_empty() {
            writeln!(w, "Temporary invitations:  (none)")?;
        } else {
            writeln!(w, "Temporary invitations:")?;
            for (idx, g) in invites.grants.iter().enumerate() {
                writeln!(
                    w,
                    "  [{}] {}  inviter={}  org={}  rev={}",
                    idx + 1,
                    g.invite_id,
                    if g.inviter.is_empty() { style.dash() } else { g.inviter.as_str() },
                    if g.org.is_empty() { style.dash() } else { g.org.as_str() },
                    g.features_revision
                )?;
            }
        }
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Join Temporary Invitation by Code")?;
        writeln!(w, "2  Toggle Allowed Features on Active Invitation")?;
        writeln!(w, "3  Leave / Revoke Invitation")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nSharing & Invites [0-3]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => {
                let Some(code) = input.read_prompt(w, "Invite code (Enter to cancel): ").await? else {
                    return Ok(false);
                };
                if code.is_empty() {
                    continue;
                }
                match backend.join_invite(code).await {
                    Ok(res) => writeln!(
                        w,
                        "Joined invitation {} (org={}, inviter={}).",
                        res.invite_id, res.org, res.inviter
                    )?,
                    Err(e) => writeln!(w, "Join failed: {e}")?,
                }
            }
            "2" => {
                if invites.grants.is_empty() {
                    writeln!(w, "No active temporary invitations.")?;
                    continue;
                }
                let Some(pick) =
                    input.read_prompt(w, "Invitation number or ID (Enter to cancel): ").await?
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
                    .and_then(|idx| invites.grants.get(idx))
                    .or_else(|| invites.grants.iter().find(|g| g.invite_id == pick));
                let Some(grant) = matched else {
                    writeln!(w, "Invitation {pick:?} not found.")?;
                    continue;
                };
                let Some(ctrl) = input.read_prompt(w, "Allow remote input control? [y/N]: ").await?
                else {
                    return Ok(false);
                };
                let Some(files) = input.read_prompt(w, "Allow file transfer? [y/N]: ").await? else {
                    return Ok(false);
                };
                let allow_ctrl = ctrl.eq_ignore_ascii_case("y") || ctrl.eq_ignore_ascii_case("yes");
                let allow_files =
                    files.eq_ignore_ascii_case("y") || files.eq_ignore_ascii_case("yes");
                let features = serde_json::json!({
                    "remote_desktop_view": true,
                    "remote_desktop_control": allow_ctrl,
                    "files": allow_files,
                    "ssh": false
                });
                match backend
                    .edit_invite_features(
                        grant.invite_id.clone(),
                        features,
                        Some(grant.features_revision),
                    )
                    .await
                {
                    Ok(res) => writeln!(
                        w,
                        "Updated features for {} (rev {}): {}",
                        res.invite_id, res.features_revision, res.features
                    )?,
                    Err(e) => writeln!(w, "Feature update failed: {e}")?,
                }
            }
            "3" => {
                if invites.grants.is_empty() {
                    writeln!(w, "No active temporary invitations.")?;
                    continue;
                }
                let Some(pick) = input
                    .read_prompt(w, "Invitation number, ID, or `all` (Enter to cancel): ")
                    .await?
                else {
                    return Ok(false);
                };
                if pick.is_empty() {
                    continue;
                }
                let (id_opt, all) = if pick.eq_ignore_ascii_case("all") {
                    (None, true)
                } else {
                    let id = pick
                        .parse::<usize>()
                        .ok()
                        .and_then(|n| n.checked_sub(1))
                        .and_then(|idx| invites.grants.get(idx).map(|g| g.invite_id.clone()))
                        .unwrap_or(pick);
                    (Some(id), false)
                };
                match backend.leave_invite(id_opt, all).await {
                    Ok(out) => writeln!(w, "Left {} invitation(s).", out.left)?,
                    Err(e) => writeln!(w, "Leave failed: {e}")?,
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-3.")?,
        }
    }
}

/// Section 7: Service & Upgrade (signed updates, daemon restart, `:19090` LAN MetaCubeXD panel).
async fn run_service_upgrade_section<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        writeln!(w, "\n=== Service & Upgrade ===")?;
        match backend.update_status().await {
            Ok(upd) => writeln!(
                w,
                "Version: {}  Latest: {}  Stage: {}",
                upd.current,
                upd.latest.as_deref().unwrap_or(style.dash()),
                upd.stage
            )?,
            Err(_) => writeln!(w, "Update status: unavailable (daemon offline)")?,
        }
        if let Ok(st) = backend.vpn_status().await {
            writeln!(
                w,
                "LAN Panel (:19090): {} ({})",
                if st.web_ui_enabled { "running" } else { "stopped" },
                st.web_ui_listen.as_deref().unwrap_or(style.dash())
            )?;
        }
        writeln!(w, "{}", style.rule())?;
        writeln!(w, "1  Check for Signed Update")?;
        writeln!(w, "2  Apply Signed Update")?;
        writeln!(w, "3  Restart Local Daemon")?;
        writeln!(w, "4  Configure :19090 LAN MetaCubeXD Panel")?;
        writeln!(w, "0  Back")?;

        let Some(choice) = input.read_prompt(w, "\nService & Upgrade [0-4]: ").await? else {
            return Ok(false);
        };
        match choice.as_str() {
            "0" | "b" | "back" => return Ok(true),
            "1" => match backend.check_update().await {
                Ok(upd) => writeln!(
                    w,
                    "Update check: current={} latest={} available={} stage={}",
                    upd.current,
                    upd.latest.as_deref().unwrap_or(style.dash()),
                    upd.update_available,
                    upd.stage
                )?,
                Err(e) => writeln!(w, "Update check failed: {e}")?,
            },
            "2" => {
                let Some(ans) = input.read_prompt(w, "Apply signed update now? [y/N]: ").await?
                else {
                    return Ok(false);
                };
                if ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
                    match backend.apply_update().await {
                        Ok(upd) => writeln!(
                            w,
                            "Update apply -> stage={} ({})",
                            upd.stage,
                            upd.message.as_deref().unwrap_or("in progress")
                        )?,
                        Err(e) => writeln!(w, "Update apply failed: {e}")?,
                    }
                } else {
                    writeln!(w, "Cancelled.")?;
                }
            }
            "3" => {
                let Some(ans) = input.read_prompt(w, "Restart meshharbord daemon now? [y/N]: ").await?
                else {
                    return Ok(false);
                };
                if ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
                    match backend.restart_daemon("mh menu restart".into()).await {
                        Ok(msg) => writeln!(w, "{msg}")?,
                        Err(e) => writeln!(w, "Restart failed: {e}")?,
                    }
                } else {
                    writeln!(w, "Cancelled.")?;
                }
            }
            "4" => {
                if !run_web_ui_submenu(backend, input, w, style).await? {
                    return Ok(false);
                }
            }
            other => writeln!(w, "Invalid selection {other:?}; choose 0-4.")?,
        }
    }
}

/// Interactive Local LAN Web Management Panel configuration submenu (`:19090` MetaCubeXD).
async fn run_web_ui_submenu<R: BufRead, W: Write>(
    backend: &dyn RouterMenuBackend,
    input: &mut MenuLineInput<'_, R>,
    w: &mut W,
    style: TermStyle,
) -> Result<bool> {
    loop {
        let st = match backend.vpn_status().await {
            Ok(s) => s,
            Err(e) => {
                writeln!(w, "Local LAN Web Panel unavailable: {e}")?;
                return Ok(true);
            }
        };
        writeln!(w)?;
        writeln!(w, "=== Local LAN Web Management Panel ===")?;
        write!(w, "{}", vpncmd::format_vpn_web_status(&st))?;
        writeln!(w, "{}", style.rule())?;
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
                            updated.web_ui_listen.as_deref().unwrap_or(style.dash())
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
        offline: Mutex<bool>,
        status: Mutex<LocalVpnStatus>,
        subscriptions: Mutex<LocalVpnSubscriptionsView>,
        app_rules: Mutex<VpnAppRulesPayload>,
        game_boost: Mutex<VpnGameBoostConfig>,
        lan_policy: Mutex<LanPolicyResponse>,
        lan_policy_get_fails: Mutex<bool>,
        lan_policy_puts: AtomicU64,
        rollback_unsupported: Mutex<bool>,
        fail_apply: Mutex<Option<String>>,
        fail_rollback: Mutex<Option<String>>,
        devices_list_fails: Mutex<bool>,
        custom_devices: Mutex<Option<Vec<DeviceRowLite>>>,
        forwards: Mutex<Vec<LocalForwardItem>>,
        services: Mutex<Vec<ServiceView>>,
        invites: Mutex<InvitationsInfo>,
        lkg: Mutex<Option<RouterLkgSnapshot>>,
        preflight_ok: Mutex<bool>,
        applied_reqs: Mutex<Vec<LocalVpnApplyReq>>,
        rollback_deadlines: Mutex<Vec<Duration>>,
        confirm_calls: AtomicU64,
        rollbacks: AtomicU64,
        nvitop_launches: AtomicU64,
        ssh_launches: Mutex<Vec<String>>,
        clip_pushes: Mutex<Vec<String>>,
        wol_calls: Mutex<Vec<(String, bool)>>,
        shellcrash_previews: AtomicU64,
    }

    impl MockRouterBackend {
        fn new(initial: LocalVpnStatus) -> Self {
            Self {
                offline: Mutex::new(false),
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
                app_rules: Mutex::new(VpnAppRulesPayload::default()),
                game_boost: Mutex::new(VpnGameBoostConfig::default()),
                lan_policy: Mutex::new(LanPolicyResponse {
                    rules: Vec::new(),
                    full_cone_supported: false,
                    nat_cone_mode: "none".into(),
                    active_rule_count: 0,
                    ..Default::default()
                }),
                lan_policy_get_fails: Mutex::new(false),
                lan_policy_puts: AtomicU64::new(0),
                rollback_unsupported: Mutex::new(false),
                fail_apply: Mutex::new(None),
                fail_rollback: Mutex::new(None),
                devices_list_fails: Mutex::new(false),
                custom_devices: Mutex::new(None),
                forwards: Mutex::new(Vec::new()),
                services: Mutex::new(vec![ServiceView {
                    service_id: "svc-1".into(),
                    name: "jupyter".into(),
                    fqdn: "jupyter.svc.mesh".into(),
                    vip_v4: "100.127.0.1".into(),
                    vip_v6: None,
                    listen_port: 8888,
                    proto: "tcp".into(),
                    healthy: true,
                    gateway_count: 1,
                    is_local_gateway: true,
                    revision: 1,
                }]),
                invites: Mutex::new(InvitationsInfo {
                    own_account: true,
                    grants: vec![localapi::InvitationGrantSummary {
                        agent_id: "507f1f77bcf86cd799439011".into(),
                        invite_id: "inv-42".into(),
                        inviter: "alice".into(),
                        org: "lab".into(),
                        access_until_ms: 1_900_000_000_000,
                        features: None,
                        features_revision: 2,
                        revocation_pending: false,
                    }],
                }),
                lkg: Mutex::new(None),
                preflight_ok: Mutex::new(true),
                applied_reqs: Mutex::new(Vec::new()),
                rollback_deadlines: Mutex::new(Vec::new()),
                confirm_calls: AtomicU64::new(0),
                rollbacks: AtomicU64::new(0),
                nvitop_launches: AtomicU64::new(0),
                ssh_launches: Mutex::new(Vec::new()),
                clip_pushes: Mutex::new(Vec::new()),
                wol_calls: Mutex::new(Vec::new()),
                shellcrash_previews: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl RouterMenuBackend for MockRouterBackend {
        async fn node_status(&self) -> Result<Option<NodeStatus>> {
            if *self.offline.lock().unwrap() {
                return Ok(None);
            }
            let st: NodeStatus = serde_json::from_value(serde_json::json!({
                "node_id": "507f1f77bcf86cd799439011",
                "name": "home-router",
                "version": "8.0.0",
                "mode": "service",
                "connected": true,
                "overlay_ip": "100.64.0.9"
            }))
            .unwrap();
            Ok(Some(st))
        }

        async fn vpn_status(&self) -> Result<LocalVpnStatus> {
            if *self.offline.lock().unwrap() {
                bail!("meshharbor daemon not running");
            }
            Ok(self.status.lock().unwrap().clone())
        }

        async fn vpn_apply(&self, req: LocalVpnApplyReq) -> Result<LocalVpnStatus> {
            self.applied_reqs.lock().unwrap().push(req.clone());
            if let Some(msg) = self.fail_apply.lock().unwrap().clone() {
                bail!("{msg}");
            }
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
            if *self.rollback_unsupported.lock().unwrap() {
                bail!(
                    "refusing risky gateway activation without rollback protection: \
                     local meshharbord does not support rollback watchdog deadlines"
                );
            }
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
                mihomo_t_status: if ok { "passed".into() } else { "failed: stray profile".into() },
                nft_check_status: "passed".into(),
                warnings: vec![],
                errors: if ok { vec![] } else { vec!["tls-fallback stray profile".into()] },
            })
        }

        async fn save_lkg(&self, status: &LocalVpnStatus) -> Result<()> {
            *self.lkg.lock().unwrap() = Some(RouterLkgSnapshot::from_status(status));
            Ok(())
        }

        async fn load_lkg(&self) -> Result<Option<RouterLkgSnapshot>> {
            Ok(self.lkg.lock().unwrap().clone())
        }

        async fn rollback_lkg(&self) -> Result<RollbackOutcome> {
            self.rollbacks.fetch_add(1, Ordering::SeqCst);
            if let Some(msg) = self.fail_rollback.lock().unwrap().clone() {
                bail!("{msg}");
            }
            let lkg = self.lkg.lock().unwrap().clone();
            let mut st = self.status.lock().unwrap();
            if let Some(snap) = lkg {
                st.running = snap.enabled;
                st.gateway_mode = snap.gateway_mode;
                st.route_mode = snap.route_mode;
                st.applied_rev = snap.applied_rev;
                st.apply_state = "rolled_back".into();
                Ok(RollbackOutcome {
                    status: st.clone(),
                    restored_from_snapshot: true,
                    fallback_reason: None,
                })
            } else {
                st.running = false;
                st.gateway_mode = "off".into();
                Ok(RollbackOutcome {
                    status: st.clone(),
                    restored_from_snapshot: false,
                    fallback_reason: Some("LKG snapshot file missing".into()),
                })
            }
        }

        async fn probe_exit_ip(&self, status: &LocalVpnStatus) -> Result<Option<String>> {
            Ok(status.running.then(|| "198.51.100.42".to_string()))
        }

        async fn storage_headroom(&self) -> StorageHeadroom {
            StorageHeadroom {
                flash: Some(StorageMountInfo {
                    mount: "/data".into(),
                    avail_kb: 14 * 1024,
                    total_kb: 26 * 1024,
                }),
                tmp_ram: Some(StorageMountInfo {
                    mount: "/tmp".into(),
                    avail_kb: 180 * 1024,
                    total_kb: 256 * 1024,
                }),
            }
        }

        async fn vpn_app_rules_get(&self) -> Result<VpnAppRulesPayload> {
            Ok(self.app_rules.lock().unwrap().clone())
        }

        async fn vpn_app_rules_put(&self, payload: VpnAppRulesPayload) -> Result<VpnAppRulesPayload> {
            *self.app_rules.lock().unwrap() = payload.clone();
            Ok(payload)
        }

        async fn vpn_game_boost_get(&self) -> Result<VpnGameBoostConfig> {
            Ok(self.game_boost.lock().unwrap().clone())
        }

        async fn vpn_game_boost_put(&self, cfg: VpnGameBoostConfig) -> Result<VpnGameBoostConfig> {
            *self.game_boost.lock().unwrap() = cfg.clone();
            Ok(cfg)
        }

        async fn router_lan_policy_get(&self) -> Result<LanPolicyResponse> {
            if *self.lan_policy_get_fails.lock().unwrap() {
                bail!("router LAN policy endpoint temporarily unavailable");
            }
            Ok(self.lan_policy.lock().unwrap().clone())
        }

        async fn router_lan_policy_put(
            &self,
            rules: Vec<LanClientRule>,
        ) -> Result<LanPolicyResponse> {
            self.lan_policy_puts.fetch_add(1, Ordering::SeqCst);
            let active = rules.iter().filter(|r| r.enabled).count();
            let has_game = rules
                .iter()
                .any(|r| r.enabled && matches!(r.action, routercmd::LanPolicyActionWire::GameNatA { .. }));
            let resp = LanPolicyResponse {
                rules,
                full_cone_supported: false,
                nat_cone_mode: if has_game {
                    "persistent_snat_fallback".into()
                } else {
                    "none".into()
                },
                active_rule_count: active,
                ..Default::default()
            };
            *self.lan_policy.lock().unwrap() = resp.clone();
            Ok(resp)
        }

        async fn router_shellcrash_preview(
            &self,
            _others: Option<PathBuf>,
            _rules: Option<PathBuf>,
        ) -> Result<ShellCrashMigrationPreview> {
            self.shellcrash_previews.fetch_add(1, Ordering::SeqCst);
            Ok(ShellCrashMigrationPreview {
                read_only: true,
                tls_fallback: None,
                dns: None,
                hosts: vec![],
                custom_rules: vec!["DOMAIN-SUFFIX,corp.local,DIRECT".into()],
                warnings: vec![],
                preview_yaml: "rules:\n  - DOMAIN-SUFFIX,corp.local,DIRECT\n".into(),
            })
        }

        async fn wol_wake(
            &self,
            device: String,
            _mac: Option<String>,
            _broadcast: Option<String>,
            _port: u16,
            local: bool,
        ) -> Result<String> {
            self.wol_calls.lock().unwrap().push((device.clone(), local));
            Ok(format!("Wake-on-LAN ({device}): dispatched\n"))
        }

        async fn list_devices(
            &self,
            tag: Option<String>,
            _query: Option<String>,
        ) -> Result<Vec<DeviceRowLite>> {
            if *self.devices_list_fails.lock().unwrap() {
                bail!("local daemon RPC unreachable");
            }
            let all = if let Some(ref custom) = *self.custom_devices.lock().unwrap() {
                custom.clone()
            } else {
                vec![
                    DeviceRowLite {
                        kind: "agent".into(),
                        id: "507f1f77bcf86cd799439011".into(),
                        name: "siat63".into(),
                        os: "linux".into(),
                        is_online: true,
                        overlay_ip: Some("100.64.0.2".into()),
                        tags: vec!["gpu".into(), "lab".into()],
                        ..Default::default()
                    },
                    DeviceRowLite {
                        kind: "agent".into(),
                        id: "507f1f77bcf86cd799439012".into(),
                        name: "partner-box".into(),
                        os: "macos".into(),
                        is_online: true,
                        is_shared: true,
                        share_owner: Some("bob".into()),
                        share_ssh: true,
                        ..Default::default()
                    },
                ]
            };
            Ok(match tag {
                Some(t) => all
                    .into_iter()
                    .filter(|d| d.tags.iter().any(|x| x.eq_ignore_ascii_case(&t)))
                    .collect(),
                None => all,
            })
        }

        async fn launch_ssh(&self, device: String) -> Result<()> {
            self.ssh_launches.lock().unwrap().push(device);
            Ok(())
        }

        async fn quick_drop_send(
            &self,
            _device: String,
            _file_or_text: String,
            _force_text: bool,
        ) -> Result<QuickDropSendResponse> {
            Ok(QuickDropSendResponse {
                transfer_id: "qd-7".into(),
                status: "completed".into(),
                bytes_total: 12,
                bytes_sent: Some(12),
                error: None,
            })
        }

        async fn clipboard_history(&self) -> Result<ClipboardHistoryResponse> {
            Ok(ClipboardHistoryResponse {
                items: vec![clipcmd::ClipboardHistoryItem {
                    id: "clip-1".into(),
                    source_device_id: "507f1f77bcf86cd799439011".into(),
                    source_device_name: "macbook".into(),
                    kind: "text".into(),
                    preview: "uptime".into(),
                    size_bytes: 6,
                    sha256: "abc".into(),
                    created_at_ms: 1735200000000,
                }],
            })
        }

        async fn clipboard_push(&self, text: String) -> Result<()> {
            self.clip_pushes.lock().unwrap().push(text);
            Ok(())
        }

        async fn clipboard_apply(&self, _item_id: String) -> Result<()> {
            Ok(())
        }

        async fn forwards_list(&self) -> Result<LocalForwardsResponse> {
            Ok(LocalForwardsResponse {
                forwards: self.forwards.lock().unwrap().clone(),
            })
        }

        async fn forwards_add(
            &self,
            device: String,
            remote_port: u16,
            local_port: u16,
            name: Option<String>,
        ) -> Result<LocalForwardItem> {
            let lp = if local_port == 0 { 18888 } else { local_port };
            let item = LocalForwardItem {
                id: "fwd-1".into(),
                name: name.unwrap_or_else(|| format!("{device}:{remote_port}")),
                target_device_id: "507f1f77bcf86cd799439011".into(),
                target_device_name: device,
                remote_host: "127.0.0.1".into(),
                remote_port,
                local_port: lp,
                active: true,
                open_url: format!("http://127.0.0.1:{lp}"),
                transport: None,
                last_error: None,
            };
            self.forwards.lock().unwrap().push(item.clone());
            Ok(item)
        }

        async fn forwards_rm(&self, id: String) -> Result<()> {
            self.forwards.lock().unwrap().retain(|f| f.id != id);
            Ok(())
        }

        async fn launch_nvitop(&self) -> Result<()> {
            self.nvitop_launches.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn service_list(&self) -> Result<Vec<ServiceView>> {
            Ok(self.services.lock().unwrap().clone())
        }

        async fn service_remove(&self, name: String) -> Result<bool> {
            let mut s = self.services.lock().unwrap();
            let before = s.len();
            s.retain(|v| v.name != name);
            Ok(s.len() < before)
        }

        async fn invitations_list(&self) -> Result<InvitationsInfo> {
            Ok(self.invites.lock().unwrap().clone())
        }

        async fn join_invite(&self, code: String) -> Result<JoinInviteResult> {
            Ok(JoinInviteResult {
                agent_id: "507f1f77bcf86cd799439099".into(),
                invite_id: format!("inv-{code}"),
                inviter: "owner".into(),
                org: "demo".into(),
                access_until_ms: 1_900_000_000_000,
                attached: false,
                restart_triggered: false,
                restart_needed: false,
            })
        }

        async fn edit_invite_features(
            &self,
            invite_id: String,
            features: serde_json::Value,
            _expected_revision: Option<u32>,
        ) -> Result<EditInviteFeaturesResult> {
            Ok(EditInviteFeaturesResult {
                invite_id,
                features: features.to_string(),
                features_revision: 3,
                revocation_pending: false,
                enrollment_removed: false,
                cleanup_pending: false,
                restart_triggered: false,
                restart_needed: false,
                message: "updated".into(),
            })
        }

        async fn leave_invite(
            &self,
            invite_id: Option<String>,
            all: bool,
        ) -> Result<LeaveInviteOutcome> {
            let mut inv = self.invites.lock().unwrap();
            let before = inv.grants.len();
            if all {
                inv.grants.clear();
            } else if let Some(id) = invite_id {
                inv.grants.retain(|g| g.invite_id != id);
            }
            Ok(LeaveInviteOutcome {
                left: before.saturating_sub(inv.grants.len()),
                signed_out: false,
                restart_triggered: false,
                restart_needed: false,
            })
        }

        async fn update_status(&self) -> Result<UpdateStatusInfo> {
            Ok(UpdateStatusInfo {
                current: "8.0.0".into(),
                latest: Some("8.0.0".into()),
                stage: "up_to_date".into(),
                ..Default::default()
            })
        }

        async fn check_update(&self) -> Result<UpdateStatusInfo> {
            self.update_status().await
        }

        async fn apply_update(&self) -> Result<UpdateStatusInfo> {
            Ok(UpdateStatusInfo {
                current: "8.0.0".into(),
                latest: Some("8.1.0".into()),
                stage: "restarting".into(),
                update_available: true,
                message: Some("applying signed release".into()),
                ..Default::default()
            })
        }

        async fn restart_daemon(&self, _reason: String) -> Result<String> {
            Ok("Daemon restart accepted (systemd).".into())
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

    #[test]
    fn df_k_parser_handles_gnu_and_wrapped_busybox_lines() {
        let gnu = "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/ubi0_1 26624 12000 14624 45% /data\n";
        let m = parse_df_k_output(gnu, "/data").unwrap();
        assert_eq!(m.total_kb, 26624);
        assert_eq!(m.avail_kb, 14624);
        assert_eq!(m.mount, "/data");

        let busybox_wrapped = "Filesystem           1K-blocks      Used Available Use% Mounted on\n/dev/mapper/very-long-volume\n                       262144     40960    221184  16% /tmp\n";
        let m2 = parse_df_k_output(busybox_wrapped, "/tmp").unwrap();
        assert_eq!(m2.total_kb, 262144);
        assert_eq!(m2.avail_kb, 221184);
        assert_eq!(m2.mount, "/tmp");
    }

    #[tokio::test]
    async fn unified_seven_section_menu_navigation_and_all_submenus() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        // Walk all 7 final 8.0.0 sections cleanly (ZERO doctor / ZERO auto-switch):
        // 1 (Status): 2 (preflight) -> 0 (back)
        // 2 (VPN & Game Boost):
        //   2 (gateway mode -> 3 router_mix -> n rollback)
        //   3 (route mode -> 2 global)
        //   4 (groups -> 1 -> p probe)
        //   7 (app-rules -> 1 add WeChat.exe DIRECT -> 0 back)
        //   8 (game-boost -> 1 enable -> 2 cs2 -> 3 jp -> 4 xor4 -> 0 back)
        //   9 (router LAN policy -> 1 add aa:bb:cc:dd:ee:01 PS5 ps5 game-nat-a jp
        //       -> 3 shellcrash-preview (default paths) -> 0 back)
        //   0 (back)
        // 3 (Devices & Remote Ops):
        //   1 (tag gpu) -> 2 (ssh 1 -> siat63) -> 4 (drop 1, text, hi)
        //   5 (clip -> 1 push "sync me" -> 0 back)
        //   6 (forwards -> 1 add 1 8888 0 Jupyter -> 0 back)
        //   7 (wol 1 -> 1 server relay -> no mac override)
        //   0 (back)
        // 4 (GPU nvitop)
        // 5 (Services & Tunnels): 3 (remove 1) -> 4 (forwards -> 0 back) -> 0 (back)
        // 6 (Sharing): 1 (join ABC) -> 2 (edit 1, y, n) -> 3 (leave 1) -> 0 (back)
        // 7 (Service & Upgrade): 1 (check) -> 4 (web panel -> 1 enable -> 2 port 19191 -> 4 secret -> 5 clear -> 0) -> 0
        // 0 (Exit)
        let input = concat!(
            "1\n2\n0\n",
            "2\n2\n3\nn\n3\n2\n4\n1\np\n7\n1\nWeChat.exe\nDIRECT\n0\n8\n1\n2\ncs2\n3\njp\n4\nxor4\n0\n9\n1\naa:bb:cc:dd:ee:01\nPS5\nps5\ngame-nat-a\njp\n3\n\n\n0\n0\n",
            "3\n1\ngpu\n2\n1\n4\n1\n2\nhi\n5\n1\nsync me\n0\n6\n1\n1\n8888\n\nJupyter\n0\n7\n1\n1\n\n0\n",
            "4\n",
            "5\n3\n1\n4\n0\n0\n",
            "6\n1\nABC\n2\n1\ny\nn\n3\n1\n0\n",
            "7\n1\n4\n1\n2\n19191\n4\nlan-pass\n5\n0\n0\n",
            "0\n"
        );
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        run_interactive_with_style(&backend, &mut reader, &mut out, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();

        assert!(rendered.contains("MeshHarbor Terminal Menu"), "{rendered}");
        assert!(rendered.contains("14.00 MiB free / 26.00 MiB (/data)"), "{rendered}");
        assert!(rendered.contains("180.00 MiB free / 256.00 MiB (/tmp)"), "{rendered}");
        assert!(rendered.contains("automatically rolled back to LKG"), "{rendered}");
        assert!(rendered.contains("Route mode updated -> global"), "{rendered}");
        assert!(rendered.contains("18ms"), "{rendered}");
        assert!(rendered.contains("WeChat.exe"), "{rendered}");
        assert!(rendered.contains("Game Boost FEC -> xor_parity (k=4)."), "{rendered}");
        assert!(rendered.contains("Saved LAN client rule (1 active, nat_cone_mode=persistent_snat_fallback)."), "{rendered}");
        assert!(rendered.contains("ShellCrash Migration Preview (read_only=true"), "{rendered}");
        assert!(rendered.contains("Quick Drop qd-7 -> siat63"), "{rendered}");
        assert!(rendered.contains("Broadcast clipboard text"), "{rendered}");
        assert!(rendered.contains("http://127.0.0.1:18888"), "{rendered}");
        assert!(rendered.contains("Wake-on-LAN (siat63): dispatched"), "{rendered}");
        assert!(rendered.contains("=== Services & Tunnels ==="), "{rendered}");
        assert!(rendered.contains("Removed service `jupyter`."), "{rendered}");
        assert!(rendered.contains("Joined invitation inv-ABC"), "{rendered}");
        assert!(rendered.contains("Left 1 invitation(s)."), "{rendered}");
        assert!(rendered.contains("Local Web Panel port updated -> 0.0.0.0:19191"), "{rendered}");
        assert!(!rendered.contains("lan-pass"), "secret must never be echoed");
        assert!(!rendered.contains('\x1b'), "NO_COLOR / plain_ascii must emit 0 ANSI codes");
        let lower = rendered.to_ascii_lowercase();
        assert!(
            !lower.contains("doctor") && !lower.contains("auto-switch") && !lower.contains("auto_switch"),
            "menu must have ZERO references to dropped doctor or auto-switch:\n{rendered}"
        );
        let without_core_semver = rendered.replace("v1.19.0", "");
        assert!(
            !without_core_semver.to_ascii_lowercase().contains("v1")
                && !without_core_semver.to_ascii_lowercase().contains("v2"),
            "no v1/v2 feature labels allowed: {without_core_semver}"
        );

        assert_eq!(backend.nvitop_launches.load(Ordering::SeqCst), 1);
        assert_eq!(*backend.ssh_launches.lock().unwrap(), vec!["siat63"]);
        assert_eq!(*backend.clip_pushes.lock().unwrap(), vec!["sync me"]);
        assert_eq!(*backend.wol_calls.lock().unwrap(), vec![("siat63".to_string(), false)]);
        assert_eq!(backend.shellcrash_previews.load(Ordering::SeqCst), 1);
        let gb = backend.game_boost.lock().unwrap().clone();
        assert!(gb.enabled);
        assert_eq!(gb.active_preset_id, "cs2");
        assert_eq!(gb.region, "jp");
        assert_eq!(gb.fec_mode, Some(VpnGameBoostFecMode::XorParity { group_size: 4 }));
        assert_eq!(backend.lan_policy.lock().unwrap().rules.len(), 1);
        assert_eq!(backend.app_rules.lock().unwrap().rules.len(), 1);
        assert_eq!(backend.forwards.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn graceful_offline_degradation_and_busybox_ascii_output() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        *backend.offline.lock().unwrap() = true;

        // Open Section 1 (Status), Section 2 (VPN -> degrades gracefully), then Exit.
        let input = "1\n0\n2\n0\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        run_interactive_with_style(&backend, &mut reader, &mut out, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Daemon: OFFLINE"), "{rendered}");
        assert!(rendered.contains("VPN unavailable"), "{rendered}");
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.is_ascii(), "BusyBox ASCII mode must emit pure ASCII: {rendered}");
        let lower = rendered.to_ascii_lowercase();
        assert!(
            !lower.contains("doctor") && !lower.contains("auto-switch"),
            "offline menu must have zero doctor/auto-switch references: {rendered}"
        );
        // Verify rendered menu lines stay strictly within 80 columns for BusyBox 80x24 SSH
        // (strip prompt prefixes since a real TTY echoes newline after user input).
        for line in rendered.lines() {
            let effective = line
                .strip_prefix("Select [0-7]: ")
                .or_else(|| line.strip_prefix("Status [0-3]: "))
                .unwrap_or(line);
            assert!(
                effective.chars().count() <= 80,
                "80x24 line exceeded 80 columns ({}): {effective}",
                effective.chars().count()
            );
        }
    }

    #[tokio::test]
    async fn non_interactive_actions_status_validate_toggle_and_rollback() {
        let backend = MockRouterBackend::new(sample_vpn_status());

        let mut buf = Vec::new();
        run_action_with_io(&backend, RouterMenuAction::Status, None, true, &mut buf)
            .await
            .unwrap();
        let status_json: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(status_json["exit_ip"], "198.51.100.42");
        assert_eq!(status_json["vpn"]["applied_rev"], 7);
        assert_eq!(status_json["storage_headroom"]["flash"]["mount"], "/data");

        *backend.preflight_ok.lock().unwrap() = false;
        buf.clear();
        assert!(
            run_action_with_io(&backend, RouterMenuAction::Validate, None, false, &mut buf)
                .await
                .is_err()
        );
        assert!(
            run_action_with_io(&backend, RouterMenuAction::Toggle, None, false, &mut buf)
                .await
                .is_err()
        );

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

        // P1-01: Non-interactive Toggle from stopped defaults to safe `proxy`, and explicitly
        // rejects unguarded risky `router_mix`/`tun` activation!
        {
            let mut st = backend.status.lock().unwrap();
            st.running = false;
            st.gateway_mode = "off".into();
        }
        buf.clear();
        assert!(
            run_action_with_io(
                &backend,
                RouterMenuAction::Toggle,
                Some("router_mix"),
                false,
                &mut buf
            )
            .await
            .is_err(),
            "non-interactive toggle must refuse unguarded router_mix"
        );
        assert!(
            run_action_with_io(
                &backend,
                RouterMenuAction::Toggle,
                Some("tun"),
                false,
                &mut buf
            )
            .await
            .is_err(),
            "non-interactive toggle must refuse unguarded tun"
        );
        buf.clear();
        run_action_with_io(&backend, RouterMenuAction::Toggle, None, false, &mut buf)
            .await
            .unwrap();
        assert_eq!(
            backend.status.lock().unwrap().gateway_mode,
            "proxy",
            "non-interactive toggle from stopped must default to safe proxy mode"
        );

        // P1-02: Missing/corrupt LKG snapshot reports emergency fallback (NEVER claims LKG restored),
        // and rollback failure surfaces explicit error on both non-interactive and interactive paths.
        let tmp = tempfile::tempdir().unwrap();
        let bad_lkg = tmp.path().join("corrupt-lkg.json");
        std::fs::write(&bad_lkg, b"{not json").unwrap();
        assert!(load_lkg_file_checked(&bad_lkg).is_err());
        assert!(load_lkg_file_checked(&tmp.path().join("missing.json")).is_err());

        *backend.lkg.lock().unwrap() = None;
        buf.clear();
        run_action_with_io(&backend, RouterMenuAction::Rollback, None, false, &mut buf)
            .await
            .unwrap();
        let out_missing = String::from_utf8_lossy(&buf);
        assert!(out_missing.contains("NOT restored"));
        assert!(out_missing.contains("emergency fallback"));

        *backend.fail_apply.lock().unwrap() = Some("apply boom".into());
        *backend.fail_rollback.lock().unwrap() = Some("rollback boom".into());
        buf.clear();
        let err = run_action_with_io(&backend, RouterMenuAction::Toggle, None, false, &mut buf)
            .await
            .expect_err("failed apply + failed rollback must return error");
        let err_msg = err.to_string();
        assert!(err_msg.contains("LKG rollback ALSO FAILED"));
        assert!(!err_msg.contains("restored Last-Known-Good"));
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

        // Enter Section 2 (VPN) -> Option 2 (Gateway Mode) -> 3 (router_mix), then go silent!
        tx.send(b"2\n2\n3\n".to_vec()).unwrap();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(b"0\n0\n".to_vec());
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

        assert!(started.elapsed() < Duration::from_secs(2));
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Confirmation timed out"), "{rendered}");
        assert!(rendered.contains("automatically rolled back to LKG"), "{rendered}");
        assert_eq!(
            *backend.rollback_deadlines.lock().unwrap(),
            vec![Duration::from_millis(80)]
        );
        assert_eq!(backend.confirm_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(backend.status.lock().unwrap().gateway_mode, "proxy");
    }

    #[tokio::test]
    async fn risky_mode_confirm_within_deadline_calls_explicit_confirm_and_commits_lkg() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        let (tx, ch_reader) = ChannelBufReader::new();
        let mut input = AsyncTimedLineReader::from_buf_read(ch_reader);
        let mut out = Vec::new();

        // Enter Section 2 (VPN) -> Option 2 (Gateway Mode) -> 2 (tun), then confirm within deadline.
        tx.send(b"2\n2\n2\n".to_vec()).unwrap();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = tx.send(b"y\n0\n0\n".to_vec());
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
        // Section 2 (VPN) -> 6 (Subscriptions) -> add -> switch -> sync -> remove -> back -> back -> exit
        let input = "2\n6\n2\nAirport A\nhttps://airport.example.com/sub\n\n1\n2\n3\n\n5\n1\n0\n0\n0\n";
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
    async fn starting_stopped_risky_vpn_routes_through_guarded_rollback_and_refuses_unsupported() {
        // 1. Stopped VPN with retained `router_mix` started via Option 1 -> MUST use rollback watchdog & roll back on `n`.
        let mut st = sample_vpn_status();
        st.running = false;
        st.gateway_mode = "router_mix".into();
        let backend = MockRouterBackend::new(st);

        let input = "2\n1\nn\n0\n0\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        run_interactive_with_style(&backend, &mut reader, &mut out, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Confirm change within"), "{rendered}");
        assert!(rendered.contains("automatically rolled back to LKG"), "{rendered}");
        assert_eq!(backend.rollback_deadlines.lock().unwrap().len(), 1);
        assert_eq!(backend.rollbacks.load(Ordering::SeqCst), 1);
        assert!(!backend.status.lock().unwrap().running);

        // 2. When rollback watchdog is unsupported, risky `tun` start MUST be refused without calling plain `vpn_apply`.
        let mut st2 = sample_vpn_status();
        st2.running = false;
        st2.gateway_mode = "tun".into();
        let backend2 = MockRouterBackend::new(st2);
        *backend2.rollback_unsupported.lock().unwrap() = true;

        let input2 = "2\n1\n0\n0\n";
        let mut reader2 = Cursor::new(input2.as_bytes());
        let mut out2 = Vec::new();
        run_interactive_with_style(&backend2, &mut reader2, &mut out2, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered2 = String::from_utf8(out2).unwrap();
        assert!(rendered2.contains("refusing risky gateway activation"), "{rendered2}");
        assert!(
            backend2.applied_reqs.lock().unwrap().is_empty(),
            "must NOT fall back to unguarded vpn_apply"
        );
        assert!(!backend2.status.lock().unwrap().running);
    }

    #[tokio::test]
    async fn lan_policy_menu_aborts_on_get_failure_and_rejects_ambiguous_label() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        *backend.lan_policy_get_fails.lock().unwrap() = true;

        // Enter Section 2 -> 9 (LAN policy) -> 1 (Add) -> MUST abort without calling PUT!
        let input = "2\n9\n1\n0\n0\n0\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        run_interactive_with_style(&backend, &mut reader, &mut out, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("failed to load current LAN policy snapshot"), "{rendered}");
        assert_eq!(backend.lan_policy_puts.load(Ordering::SeqCst), 0);

        // Seed two rules with the same label "Console"; menu Remove MUST reject ambiguous label without mutating!
        *backend.lan_policy_get_fails.lock().unwrap() = false;
        backend.lan_policy.lock().unwrap().rules = vec![
            routercmd::build_lan_client_rule(
                "aa:bb:cc:dd:ee:01",
                "proxy",
                None,
                Some("Console"),
                "ps5",
                None,
                None,
                None,
                false,
            )
            .unwrap(),
            routercmd::build_lan_client_rule(
                "aa:bb:cc:dd:ee:02",
                "proxy",
                None,
                Some("Console"),
                "switch",
                None,
                None,
                None,
                false,
            )
            .unwrap(),
        ];
        let input2 = "2\n9\n2\nConsole\n0\n0\n0\n";
        let mut reader2 = Cursor::new(input2.as_bytes());
        let mut out2 = Vec::new();
        run_interactive_with_style(&backend, &mut reader2, &mut out2, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered2 = String::from_utf8(out2).unwrap();
        assert!(rendered2.contains("matches 2 LAN rules"), "{rendered2}");
        assert_eq!(backend.lan_policy_puts.load(Ordering::SeqCst), 0);
        assert_eq!(backend.lan_policy.lock().unwrap().rules.len(), 2);
    }

    #[tokio::test]
    async fn confirm_timeout_with_detached_stdin_exits_cleanly_after_rollback() {
        let backend = MockRouterBackend::new(sample_vpn_status());
        // Include an extra "1\n" after "2\n2\n3\n": if the loop did not exit on detached timeout,
        // it would prompt again and consume "1\n".
        let raw = b"2\n2\n3\n1\n";
        let mut cursor = Cursor::new(raw.as_slice());
        let mut input = MenuLineInput::DetachedTest {
            reader: &mut cursor,
            force_confirm_timeout: true,
        };
        let mut out = Vec::new();
        run_interactive_loop(
            &backend,
            &mut input,
            &mut out,
            TermStyle::plain_ascii(80),
            Duration::from_millis(50),
        )
        .await
        .unwrap();

        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Exiting interactive menu"), "{rendered}");
        assert_eq!(backend.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(backend.status.lock().unwrap().gateway_mode, "proxy");
        // Verify trailing "1\n" was NOT consumed after timeout exit!
        assert_eq!(cursor.position() as usize, "2\n2\n3\n".len());
    }

    #[tokio::test]
    async fn devices_section_paginates_within_24_rows_and_distinguishes_errors_from_empty() {
        // 1. Unavailable device list error must NOT appear as "(no matching devices visible)"
        let backend = MockRouterBackend::new(sample_vpn_status());
        *backend.devices_list_fails.lock().unwrap() = true;
        let mut reader = Cursor::new(b"3\n0\n0\n".as_slice());
        let mut out = Vec::new();
        run_interactive_with_style(&backend, &mut reader, &mut out, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("device list unavailable"), "{rendered}");
        assert!(!rendered.contains("(no matching devices visible)"), "{rendered}");

        // 2. 20 devices on 80x24 paginate cleanly (<= 24 lines per screen) and support n/p navigation.
        *backend.devices_list_fails.lock().unwrap() = false;
        let many: Vec<DeviceRowLite> = (1..=20)
            .map(|i| DeviceRowLite {
                kind: "agent".into(),
                id: format!("507f1f77bcf86cd7994390{:02x}", i),
                name: format!("node-{i:02}"),
                os: "linux".into(),
                is_online: true,
                overlay_ip: Some(format!("100.64.0.{i}")),
                ..Default::default()
            })
            .collect();
        *backend.custom_devices.lock().unwrap() = Some(many);

        let mut reader2 = Cursor::new(b"3\nn\n0\n0\n".as_slice());
        let mut out2 = Vec::new();
        run_interactive_with_style(&backend, &mut reader2, &mut out2, TermStyle::plain_ascii(80))
            .await
            .unwrap();
        let rendered2 = String::from_utf8(out2).unwrap();
        assert!(rendered2.contains("Page 1/3"), "{rendered2}");
        assert!(rendered2.contains("Page 2/3"), "{rendered2}");
        assert!(rendered2.contains("[1] + node-01"), "{rendered2}");
        assert!(rendered2.contains("[10] + node-10"), "{rendered2}");

        // Count lines of the first Devices screen (from `=== Devices & Remote Ops ===` to first prompt).
        let parts: Vec<&str> = rendered2.split("=== Devices & Remote Ops ===").collect();
        assert!(parts.len() >= 3, "expected two rendered device pages: {rendered2}");
        let page1_lines = parts[1].lines().count() + 1; // +1 for header line itself
        assert!(
            page1_lines <= 24,
            "80x24 devices screen exceeded 24 rows ({page1_lines} lines):\n{}",
            parts[1]
        );
    }
}
