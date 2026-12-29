// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Protocol constants, TTL & orphan-survival policy, session metadata, 1-RTT
//! open/attach payloads, and tiered resource-aware warning evaluator for
//! `meshharbor-pty@v2`.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::pty_resume::{ExitStatusInfo, SessionId, SessionMode};

/// SSH subsystem name negotiated by `mh ssh` v2 clients.
pub const SUBSYSTEM_NAME_V2: &str = "meshharbor-pty@v2";

/// Current `meshharbor-pty@v2` wire protocol version.
pub const PROTO_VERSION_V2: u16 = 2;

/// Default detached session TTL: 7 days.
pub const DEFAULT_DETACH_TTL_SECS: u64 = 7 * 86_400;

/// Default maximum TTL ceiling (`None` means `forever` is allowed).
pub const DEFAULT_MAX_TTL_SECS: Option<u64> = None;

/// Active controller attachment lease duration (30 seconds).
pub const DEFAULT_ATTACH_LEASE_SECS: u64 = 30;

/// Controller attachment lease renewal cadence (10 seconds).
pub const DEFAULT_ATTACH_LEASE_RENEW_SECS: u64 = 10;

/// Client A cross-device detached session warning threshold.
pub const CLIENT_CROSS_DEVICE_DETACHED_WARN: usize = 24;

/// Client A cross-device stale (`>= 24h`) detached session warning threshold.
pub const CLIENT_CROSS_DEVICE_STALE_WARN: usize = 8;

/// Age after which a detached session with no activity is considered stale (24h).
pub const STALE_SESSION_THRESHOLD_MS: u64 = 24 * 3_600 * 1_000;

/// Default dedup interval for repeated advisory warnings (6 hours).
pub const WARNING_DEDUP_WINDOW_MS: u64 = 6 * 3_600 * 1_000;

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const KIB: usize = 1024;

/// Session detached retention policy: either indefinite (`Forever`) or a finite
/// duration in seconds (`DurationSecs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "secs", rename_all = "snake_case")]
pub enum SessionTtl {
    Forever,
    DurationSecs(u64),
}

impl Default for SessionTtl {
    fn default() -> Self {
        Self::DurationSecs(DEFAULT_DETACH_TTL_SECS)
    }
}

impl SessionTtl {
    /// Parse a human TTL specification such as `"forever"`, `"7d"`, `"12h"`,
    /// `"30m"`, `"3600s"`, `"1d12h"`, or bare integer seconds (`"3600"`).
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("empty TTL specification".into());
        }
        let lower = trimmed.to_ascii_lowercase();
        if matches!(lower.as_str(), "forever" | "inf" | "infinite" | "never") {
            return Ok(Self::Forever);
        }
        if let Ok(secs) = lower.parse::<u64>() {
            if secs == 0 {
                return Err("TTL duration must be greater than zero".into());
            }
            return Ok(Self::DurationSecs(secs));
        }

        let bytes = lower.as_bytes();
        let mut idx = 0usize;
        let mut total_secs: u64 = 0;
        while idx < bytes.len() {
            let num_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == num_start || idx >= bytes.len() {
                return Err(format!("invalid TTL duration '{input}'"));
            }
            let num_str = &lower[num_start..idx];
            let val: u64 = num_str
                .parse()
                .map_err(|_| format!("TTL value overflow in '{input}'"))?;
            let unit = bytes[idx] as char;
            idx += 1;
            let mult: u64 = match unit {
                's' => 1,
                'm' => 60,
                'h' => 3_600,
                'd' => 86_400,
                'w' => 7 * 86_400,
                _ => return Err(format!("unknown TTL unit '{unit}' in '{input}'")),
            };
            let part = val
                .checked_mul(mult)
                .ok_or_else(|| format!("TTL duration overflow in '{input}'"))?;
            total_secs = total_secs
                .checked_add(part)
                .ok_or_else(|| format!("TTL duration overflow in '{input}'"))?;
        }
        if total_secs == 0 {
            return Err("TTL duration must be greater than zero".into());
        }
        Ok(Self::DurationSecs(total_secs))
    }

    /// Format into compact human-readable representation (`"forever"`, `"7d"`, `"12h"`, etc.).
    pub fn format_human(&self) -> String {
        match *self {
            Self::Forever => "forever".to_string(),
            Self::DurationSecs(secs) => {
                if secs == 0 {
                    return "0s".to_string();
                }
                if secs.is_multiple_of(86_400) {
                    format!("{}d", secs / 86_400)
                } else if secs.is_multiple_of(3_600) {
                    format!("{}h", secs / 3_600)
                } else if secs.is_multiple_of(60) {
                    format!("{}m", secs / 60)
                } else {
                    format!("{secs}s")
                }
            }
        }
    }

    /// Convert to milliseconds (`None` for [`Self::Forever`]).
    pub const fn to_ms(&self) -> Option<u64> {
        match *self {
            Self::Forever => None,
            Self::DurationSecs(secs) => Some(secs.saturating_mul(1_000)),
        }
    }

    /// Resolve effective TTL from optional caller request, host/user default,
    /// and optional host max TTL ceiling (`None` or `Some(Forever)` means no cap).
    pub fn resolve_effective(
        requested: Option<Self>,
        default_ttl: Self,
        max_ttl_ceiling: Option<Self>,
    ) -> Self {
        let chosen = requested.unwrap_or(default_ttl);
        match max_ttl_ceiling {
            None | Some(Self::Forever) => chosen,
            Some(Self::DurationSecs(max_s)) => match chosen {
                Self::Forever => Self::DurationSecs(max_s),
                Self::DurationSecs(s) => Self::DurationSecs(s.min(max_s)),
            },
        }
    }

    /// Compute orphan survival TTL in milliseconds.
    ///
    /// **Invariant**: An orphaned PTY host (when `meshharbord` crashes or
    /// restarts) ALWAYS inherits the session's remaining detached TTL — never a
    /// hardcoded 10-minute kill timer! `None` means survive indefinitely until
    /// explicit kill, process exit, or host reboot.
    pub const fn orphan_ttl_ms(remaining_detach_ttl_ms: Option<u64>) -> Option<u64> {
        remaining_detach_ttl_ms
    }

    /// Compute remaining detached TTL in milliseconds from `expires_at_ms` and `now_ms`.
    pub const fn remaining_detach_ttl_ms(expires_at_ms: Option<u64>, now_ms: u64) -> Option<u64> {
        match expires_at_ms {
            None => None,
            Some(exp) => Some(exp.saturating_sub(now_ms)),
        }
    }
}

impl fmt::Display for SessionTtl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_human())
    }
}

/// Measured durability guarantee of a session reported truthfully on `Open` and `ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersistenceClass {
    /// Survives both network drops and `meshharbord` restarts/upgrades.
    SurvivesDaemonRestart,
    /// Survives network drops/roaming, but not daemon restart.
    SurvivesNetworkOnly { reason: String },
    /// Non-resumable ephemeral session (never silent; reason surfaced explicitly).
    Ephemeral { reason: String },
}

impl PersistenceClass {
    pub fn wire_label(&self) -> &'static str {
        match self {
            Self::SurvivesDaemonRestart => "durable",
            Self::SurvivesNetworkOnly { .. } => "degraded",
            Self::Ephemeral { .. } => "ephemeral",
        }
    }
}

/// Attachment role requested by `mh ssh resume` / `mh ssh attach`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachRole {
    /// Exclusive interactive read-write controller.
    Controller,
    /// Read-only observer; never renews writer lease or resets detached TTL.
    Watch,
    /// Explicitly supersedes an existing controller.
    Takeover,
}

/// Lifecycle state of a v2 durable session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStateV2 {
    Active,
    Detached,
    Orphaned,
    Exited,
    Terminated,
    Unreachable,
}

impl SessionStateV2 {
    /// True while the remote process/session is still considered alive.
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Active | Self::Detached | Self::Orphaned)
    }

    /// True when the session is live without an active attached controller.
    pub const fn is_detached_like(self) -> bool {
        matches!(self, Self::Detached | Self::Orphaned)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Exited | Self::Terminated)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Detached => "detached",
            Self::Orphaned => "orphaned",
            Self::Exited => "exited",
            Self::Terminated => "terminated",
            Self::Unreachable => "unreachable",
        }
    }
}

/// Transport carrier carrying a v2 session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierKind {
    QuicV2,
    StreamV2Ssh,
    KwgFastLane,
    FabricInteractive,
    ClassicSsh,
}

impl CarrierKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuicV2 => "quic_v2",
            Self::StreamV2Ssh => "stream_v2_ssh",
            Self::KwgFastLane => "kwg_fast_lane",
            Self::FabricInteractive => "fabric_interactive",
            Self::ClassicSsh => "classic_ssh",
        }
    }
}

/// Authoritative per-session metadata synchronized monotonically between Client A
/// and Target B catalogs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMetadataV2 {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub host_agent_id: String,
    pub host_name: String,
    pub org_id: String,
    pub principal: String,
    pub run_as_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_or_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub state: SessionStateV2,
    pub persistence: PersistenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<CarrierKind>,
    pub created_ms: u64,
    pub last_attached_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_detached_ms: Option<u64>,
    pub last_output_ms: u64,
    #[serde(default)]
    pub ttl: SessionTtl,
    /// Absolute expiry timestamp in Unix ms (`None` when `ttl == SessionTtl::Forever`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub attached_clients: u32,
    #[serde(default)]
    pub watcher_clients: u32,
    #[serde(default)]
    pub s2c_head: u64,
    #[serde(default)]
    pub c2s_acked: u64,
    #[serde(default)]
    pub ring_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<ExitStatusInfo>,
    /// Monotonic per-session revision for conflict-free A/B reconciliation.
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub host_key_fp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_request_id: Option<SessionId>,
}

/// 1-RTT capable v2 session creation request (`mh ssh B [--name N] [--ttl ...]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRequestV2 {
    pub mode: SessionMode,
    #[serde(default)]
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub xpixel: u16,
    #[serde(default)]
    pub ypixel: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_request_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<SessionTtl>,
    pub client_nonce: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_carrier: Option<CarrierKind>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_opt_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_enabled: Option<bool>,
}

/// Explicit resume / attach / watch / takeover request for an existing v2 session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachRequestV2 {
    pub session_id: SessionId,
    pub role: AttachRole,
    pub epoch: u64,
    pub candidate_id: [u8; 16],
    pub last_rx: u64,
    #[serde(default)]
    pub last_rx_stderr: u64,
    pub c2s_next: u64,
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub xpixel: u16,
    #[serde(default)]
    pub ypixel: u16,
    pub client_nonce: [u8; 32],
    pub proof: [u8; 32],
}

/// Host memory tier (based on effective RAM under cgroup / job limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostTier {
    /// `>= 8 GiB` effective RAM.
    High,
    /// `1 GiB ..< 8 GiB` effective RAM.
    Standard,
    /// `< 1 GiB` effective RAM (routers / OpenWrt / small VMs).
    Low,
}

impl HostTier {
    pub const fn from_effective_ram_bytes(effective_ram_bytes: u64) -> Self {
        if effective_ram_bytes >= 8 * GIB {
            Self::High
        } else if effective_ram_bytes >= GIB {
            Self::Standard
        } else {
            Self::Low
        }
    }
}

/// Jointly agreed SOTA warning thresholds and buffer sizing per host memory tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWarningThresholds {
    pub tier: HostTier,
    pub user_live_warn: usize,
    pub user_detached_warn: usize,
    pub user_stale_warn: usize,
    pub host_live_warn: usize,
    pub host_detached_warn: usize,
    pub ring_bytes: usize,
    /// Aggregate session memory budget `B = min(effective_ram / 8, tier_ceil)`.
    pub mem_budget_bytes: u64,
    /// Optional opt-in hard caps — strictly `None` (disabled) by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional_user_hard_cap: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional_host_hard_cap: Option<usize>,
    /// Recommended values if an administrator explicitly opts into hard caps.
    pub recommended_user_hard_cap: usize,
    pub recommended_host_hard_cap: usize,
}

impl SessionWarningThresholds {
    pub fn for_effective_ram(effective_ram_bytes: u64) -> Self {
        let tier = HostTier::from_effective_ram_bytes(effective_ram_bytes);
        let eighth = effective_ram_bytes / 8;
        match tier {
            HostTier::High => Self {
                tier,
                user_live_warn: 32,
                user_detached_warn: 16,
                user_stale_warn: 8,
                host_live_warn: 64,
                host_detached_warn: 32,
                ring_bytes: 4 * 1024 * KIB,
                mem_budget_bytes: eighth.min(GIB),
                optional_user_hard_cap: None,
                optional_host_hard_cap: None,
                recommended_user_hard_cap: 64,
                recommended_host_hard_cap: 128,
            },
            HostTier::Standard => Self {
                tier,
                user_live_warn: 16,
                user_detached_warn: 8,
                user_stale_warn: 4,
                host_live_warn: 32,
                host_detached_warn: 16,
                ring_bytes: 1024 * KIB,
                mem_budget_bytes: eighth.min(256 * MIB),
                optional_user_hard_cap: None,
                optional_host_hard_cap: None,
                recommended_user_hard_cap: 32,
                recommended_host_hard_cap: 64,
            },
            HostTier::Low => Self {
                tier,
                user_live_warn: 4,
                user_detached_warn: 2,
                user_stale_warn: 1,
                host_live_warn: 8,
                host_detached_warn: 4,
                ring_bytes: 256 * KIB,
                mem_budget_bytes: eighth.min(64 * MIB),
                optional_user_hard_cap: None,
                optional_host_hard_cap: None,
                recommended_user_hard_cap: 8,
                recommended_host_hard_cap: 16,
            },
        }
    }
}

/// Complete session warning policy (never silently evicts existing sessions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWarningPolicy {
    pub thresholds: SessionWarningThresholds,
    pub mem_warn_pct: u8,
    pub mem_critical_pct: u8,
    pub avail_ram_warn_pct: u8,
    pub avail_ram_critical_pct: u8,
    pub pty_fd_warn_pct: u8,
    pub pty_fd_critical_pct: u8,
    pub stale_threshold_ms: u64,
    pub client_detached_warn: usize,
    pub client_stale_warn: usize,
}

impl SessionWarningPolicy {
    pub fn for_effective_ram(effective_ram_bytes: u64) -> Self {
        Self {
            thresholds: SessionWarningThresholds::for_effective_ram(effective_ram_bytes),
            mem_warn_pct: 80,
            mem_critical_pct: 100,
            avail_ram_warn_pct: 10,
            avail_ram_critical_pct: 5,
            pty_fd_warn_pct: 80,
            pty_fd_critical_pct: 95,
            stale_threshold_ms: STALE_SESSION_THRESHOLD_MS,
            client_detached_warn: CLIENT_CROSS_DEVICE_DETACHED_WARN,
            client_stale_warn: CLIENT_CROSS_DEVICE_STALE_WARN,
        }
    }
}

/// Severity of an advisory session warning (ordered for escalation detection).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WarningSeverity {
    Info,
    Warn,
    Critical,
}

/// Machine-readable warning classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    UserLiveCount,
    UserDetachedCount,
    UserStaleCount,
    HostLiveCount,
    HostDetachedCount,
    MemoryBudget,
    LowAvailableRam,
    PtyFdPressure,
    SessionExpiringSoon,
    ClientCrossDeviceDetached,
    ClientCrossDeviceStale,
    HostRefreshFailed,
    #[serde(other)]
    Other,
}

/// Structured session warning surfaced on `Opened`, `ListSessions`, detach, and periodic ticks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWarning {
    pub code: WarningCode,
    pub severity: WarningSeverity,
    pub dedup_key: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Host resource measurements passed into [`evaluate_host_warnings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostResourceSnapshot {
    pub effective_ram_bytes: u64,
    pub available_ram_bytes: Option<u64>,
    pub session_memory_bytes: u64,
    pub pty_or_fd_used: Option<u64>,
    pub pty_or_fd_limit: Option<u64>,
    pub now_ms: u64,
}

fn is_session_stale(s: &SessionMetadataV2, now_ms: u64, stale_threshold_ms: u64) -> bool {
    if !s.state.is_detached_like() {
        return false;
    }
    let last_active = s
        .last_detached_ms
        .unwrap_or(s.last_attached_ms)
        .max(s.last_output_ms);
    now_ms.saturating_sub(last_active) >= stale_threshold_ms
}

fn is_session_expiring_soon(s: &SessionMetadataV2, now_ms: u64) -> Option<u64> {
    if !s.state.is_live() {
        return None;
    }
    let exp = s.expires_at_ms?;
    let ttl_ms = s.ttl.to_ms()?;
    if exp <= now_ms {
        return Some(0);
    }
    let remaining = exp - now_ms;
    let window = (24 * 3_600 * 1_000u64).min(ttl_ms / 5).max(1);
    if remaining < window {
        Some(remaining)
    } else {
        None
    }
}

/// Evaluate host-side session count, staleness, RAM budget, available RAM,
/// PTY/FD occupancy, and impending-expiry warnings.
///
/// Pure and side-effect-free: NEVER evicts or kills existing sessions.
pub fn evaluate_host_warnings(
    policy: &SessionWarningPolicy,
    sessions: &[SessionMetadataV2],
    principal: Option<&str>,
    resources: &HostResourceSnapshot,
) -> Vec<SessionWarning> {
    let mut warnings = Vec::new();
    let t = &policy.thresholds;

    let mut host_live = 0usize;
    let mut host_detached = 0usize;
    let mut user_live = 0usize;
    let mut user_detached = 0usize;
    let mut user_stale = 0usize;

    for s in sessions {
        if !s.state.is_live() {
            continue;
        }
        host_live += 1;
        if s.state.is_detached_like() {
            host_detached += 1;
        }
        if principal.is_some_and(|p| p == s.principal) {
            user_live += 1;
            if s.state.is_detached_like() {
                user_detached += 1;
                if is_session_stale(s, resources.now_ms, policy.stale_threshold_ms) {
                    user_stale += 1;
                }
            }
        }
        if let Some(remaining_ms) = is_session_expiring_soon(s, resources.now_ms)
            && principal.is_none_or(|p| p == s.principal)
        {
            let rem_mins = remaining_ms / 60_000;
            warnings.push(SessionWarning {
                code: WarningCode::SessionExpiringSoon,
                severity: if remaining_ms < 3_600 * 1_000 {
                    WarningSeverity::Critical
                } else {
                    WarningSeverity::Warn
                },
                dedup_key: format!("expiry:{}", s.session_id.to_hex()),
                message: format!(
                    "session {} on {} expires in ~{}m (use `mh ssh resume {}` or extend TTL)",
                    s.name.as_deref().unwrap_or(&s.session_id.short_hex()),
                    s.host_name,
                    rem_mins,
                    s.session_id.short_hex()
                ),
                session_id: Some(s.session_id),
            });
        }
    }

    if let Some(p) = principal {
        if user_live >= t.user_live_warn {
            warnings.push(SessionWarning {
                code: WarningCode::UserLiveCount,
                severity: WarningSeverity::Warn,
                dedup_key: format!("user_live:{p}"),
                message: format!(
                    "{user_live} live SSH sessions for user {p} (warn threshold {})",
                    t.user_live_warn
                ),
                session_id: None,
            });
        }
        if user_detached >= t.user_detached_warn {
            warnings.push(SessionWarning {
                code: WarningCode::UserDetachedCount,
                severity: WarningSeverity::Warn,
                dedup_key: format!("user_detached:{p}"),
                message: format!(
                    "{user_detached} detached SSH sessions for user {p} (warn threshold {}); run `mh ssh ls` or `mh ssh prune`",
                    t.user_detached_warn
                ),
                session_id: None,
            });
        }
        if user_stale >= t.user_stale_warn {
            warnings.push(SessionWarning {
                code: WarningCode::UserStaleCount,
                severity: WarningSeverity::Warn,
                dedup_key: format!("user_stale:{p}"),
                message: format!(
                    "{user_stale} stale (>24h) detached SSH sessions for user {p} (warn threshold {})",
                    t.user_stale_warn
                ),
                session_id: None,
            });
        }
    }

    if host_live >= t.host_live_warn {
        warnings.push(SessionWarning {
            code: WarningCode::HostLiveCount,
            severity: WarningSeverity::Warn,
            dedup_key: "host_live".into(),
            message: format!(
                "{host_live} total live SSH sessions on host (warn threshold {})",
                t.host_live_warn
            ),
            session_id: None,
        });
    }
    if host_detached >= t.host_detached_warn {
        warnings.push(SessionWarning {
            code: WarningCode::HostDetachedCount,
            severity: WarningSeverity::Warn,
            dedup_key: "host_detached".into(),
            message: format!(
                "{host_detached} total detached SSH sessions on host (warn threshold {})",
                t.host_detached_warn
            ),
            session_id: None,
        });
    }

    // Memory budget M >= 0.8 B (Warn) / M >= B (Critical).
    let budget = t.mem_budget_bytes;
    if budget > 0 {
        let mem = resources.session_memory_bytes;
        let crit_thresh = budget
            .saturating_mul(u64::from(policy.mem_critical_pct))
            / 100;
        let warn_thresh = budget.saturating_mul(u64::from(policy.mem_warn_pct)) / 100;
        if mem >= crit_thresh {
            warnings.push(SessionWarning {
                code: WarningCode::MemoryBudget,
                severity: WarningSeverity::Critical,
                dedup_key: "host_mem_budget".into(),
                message: format!(
                    "SSH session memory {} MiB reached budget {} MiB",
                    mem / MIB,
                    budget / MIB
                ),
                session_id: None,
            });
        } else if mem >= warn_thresh {
            warnings.push(SessionWarning {
                code: WarningCode::MemoryBudget,
                severity: WarningSeverity::Warn,
                dedup_key: "host_mem_budget".into(),
                message: format!(
                    "SSH session memory {} MiB exceeds {}% of {} MiB budget",
                    mem / MIB,
                    policy.mem_warn_pct,
                    budget / MIB
                ),
                session_id: None,
            });
        }
    }

    // Available RAM <= 10% (Warn) / <= 5% (Critical).
    if let Some(avail) = resources.available_ram_bytes
        && resources.effective_ram_bytes > 0
    {
        let avail_pct = avail.saturating_mul(100) / resources.effective_ram_bytes;
        if avail_pct <= u64::from(policy.avail_ram_critical_pct) {
            warnings.push(SessionWarning {
                code: WarningCode::LowAvailableRam,
                severity: WarningSeverity::Critical,
                dedup_key: "host_avail_ram".into(),
                message: format!(
                    "host available RAM critically low ({avail_pct}% remaining)"
                ),
                session_id: None,
            });
        } else if avail_pct <= u64::from(policy.avail_ram_warn_pct) {
            warnings.push(SessionWarning {
                code: WarningCode::LowAvailableRam,
                severity: WarningSeverity::Warn,
                dedup_key: "host_avail_ram".into(),
                message: format!("host available RAM low ({avail_pct}% remaining)"),
                session_id: None,
            });
        }
    }

    // PTY / FD occupancy >= 80% (Warn) / >= 95% (Critical).
    if let (Some(used), Some(limit)) = (resources.pty_or_fd_used, resources.pty_or_fd_limit)
        && limit > 0
    {
        let pct = used.saturating_mul(100) / limit;
        if pct >= u64::from(policy.pty_fd_critical_pct) {
            warnings.push(SessionWarning {
                code: WarningCode::PtyFdPressure,
                severity: WarningSeverity::Critical,
                dedup_key: "host_pty_fd".into(),
                message: format!("host PTY/FD utilization critical ({used}/{limit}, {pct}%)"),
                session_id: None,
            });
        } else if pct >= u64::from(policy.pty_fd_warn_pct) {
            warnings.push(SessionWarning {
                code: WarningCode::PtyFdPressure,
                severity: WarningSeverity::Warn,
                dedup_key: "host_pty_fd".into(),
                message: format!("host PTY/FD utilization high ({used}/{limit}, {pct}%)"),
                session_id: None,
            });
        }
    }

    warnings
}

/// Evaluate Client A cross-device detached/stale counts and expiring-soon warnings.
pub fn evaluate_client_warnings(
    policy: &SessionWarningPolicy,
    sessions: &[SessionMetadataV2],
    now_ms: u64,
) -> Vec<SessionWarning> {
    let mut warnings = Vec::new();
    let mut detached = 0usize;
    let mut stale = 0usize;

    for s in sessions {
        if s.state.is_detached_like() {
            detached += 1;
            if is_session_stale(s, now_ms, policy.stale_threshold_ms) {
                stale += 1;
            }
        }
        if let Some(remaining_ms) = is_session_expiring_soon(s, now_ms) {
            warnings.push(SessionWarning {
                code: WarningCode::SessionExpiringSoon,
                severity: if remaining_ms < 3_600 * 1_000 {
                    WarningSeverity::Critical
                } else {
                    WarningSeverity::Warn
                },
                dedup_key: format!("expiry:{}", s.session_id.to_hex()),
                message: format!(
                    "session {} on {} expires in ~{}m",
                    s.name.as_deref().unwrap_or(&s.session_id.short_hex()),
                    s.host_name,
                    remaining_ms / 60_000
                ),
                session_id: Some(s.session_id),
            });
        }
    }

    if detached >= policy.client_detached_warn {
        warnings.push(SessionWarning {
            code: WarningCode::ClientCrossDeviceDetached,
            severity: WarningSeverity::Warn,
            dedup_key: "client_detached".into(),
            message: format!(
                "{detached} detached SSH sessions across your devices (warn threshold {}); run `mh ssh ls` or `mh ssh prune`",
                policy.client_detached_warn
            ),
            session_id: None,
        });
    }
    if stale >= policy.client_stale_warn {
        warnings.push(SessionWarning {
            code: WarningCode::ClientCrossDeviceStale,
            severity: WarningSeverity::Warn,
            dedup_key: "client_stale".into(),
            message: format!(
                "{stale} stale (>24h) detached SSH sessions across your devices (warn threshold {})",
                policy.client_stale_warn
            ),
            session_id: None,
        });
    }

    warnings
}

/// 6-hour deduplication tracker for piggybacked advisory notices.
///
/// - Always surfaces warnings when `always_show == true` (e.g. `mh ssh ls`).
/// - Suppresses duplicate `dedup_key` within `dedup_window_ms` EXCEPT when:
///   1. severity escalated (`new.severity > last_severity`), OR
///   2. `code == WarningCode::SessionExpiringSoon`.
#[derive(Debug, Clone)]
pub struct WarningDedupTracker {
    dedup_window_ms: u64,
    seen: HashMap<String, (u64, WarningSeverity)>,
}

impl Default for WarningDedupTracker {
    fn default() -> Self {
        Self::new(WARNING_DEDUP_WINDOW_MS)
    }
}

impl WarningDedupTracker {
    pub fn new(dedup_window_ms: u64) -> Self {
        Self {
            dedup_window_ms,
            seen: HashMap::new(),
        }
    }

    pub fn filter_for_notice(
        &mut self,
        warnings: &[SessionWarning],
        now_ms: u64,
        always_show: bool,
    ) -> Vec<SessionWarning> {
        let mut out = Vec::new();
        for w in warnings {
            let emit = if always_show || w.code == WarningCode::SessionExpiringSoon {
                true
            } else {
                match self.seen.get(&w.dedup_key) {
                    None => true,
                    Some(&(last_ms, last_sev)) => {
                        w.severity > last_sev
                            || now_ms.saturating_sub(last_ms) >= self.dedup_window_ms
                    }
                }
            };
            if emit {
                self.seen.insert(w.dedup_key.clone(), (now_ms, w.severity));
                out.push(w.clone());
            }
        }
        out
    }

    pub fn clear(&mut self) {
        self.seen.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(
        host: &str,
        principal: &str,
        state: SessionStateV2,
        ttl: SessionTtl,
        created_ms: u64,
        last_activity_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> SessionMetadataV2 {
        SessionMetadataV2 {
            session_id: SessionId::generate(),
            name: None,
            tags: Vec::new(),
            host_agent_id: format!("agent-{host}"),
            host_name: host.into(),
            org_id: "org-1".into(),
            principal: principal.into(),
            run_as_user: "alice".into(),
            cwd: Some("/home/alice".into()),
            fg_process: Some("bash".into()),
            fg_cmdline: None,
            shell_or_cmd: Some("/bin/bash".into()),
            title: None,
            state,
            persistence: PersistenceClass::SurvivesDaemonRestart,
            carrier: Some(CarrierKind::QuicV2),
            created_ms,
            last_attached_ms: last_activity_ms,
            last_detached_ms: if state.is_detached_like() {
                Some(last_activity_ms)
            } else {
                None
            },
            last_output_ms: last_activity_ms,
            ttl,
            expires_at_ms,
            attached_clients: u32::from(state == SessionStateV2::Active),
            watcher_clients: 0,
            s2c_head: 1024,
            c2s_acked: 64,
            ring_bytes: 1024 * 1024,
            exit_status: None,
            revision: 1,
            host_key_fp: "SHA256:host".into(),
            open_request_id: None,
        }
    }

    #[test]
    fn ttl_parse_format_resolve_and_orphan_inheritance() {
        assert_eq!(SessionTtl::parse("forever").unwrap(), SessionTtl::Forever);
        assert_eq!(SessionTtl::parse("FOREVER").unwrap(), SessionTtl::Forever);
        assert_eq!(
            SessionTtl::parse("7d").unwrap(),
            SessionTtl::DurationSecs(7 * 86_400)
        );
        assert_eq!(
            SessionTtl::parse("12h").unwrap(),
            SessionTtl::DurationSecs(12 * 3_600)
        );
        assert_eq!(
            SessionTtl::parse("30m").unwrap(),
            SessionTtl::DurationSecs(1_800)
        );
        assert_eq!(
            SessionTtl::parse("3600s").unwrap(),
            SessionTtl::DurationSecs(3_600)
        );
        assert_eq!(
            SessionTtl::parse("1d12h").unwrap(),
            SessionTtl::DurationSecs(36 * 3_600)
        );
        assert!(SessionTtl::parse("0s").is_err());
        assert!(SessionTtl::parse("").is_err());
        assert!(SessionTtl::parse("5x").is_err());

        assert_eq!(SessionTtl::Forever.format_human(), "forever");
        assert_eq!(SessionTtl::DurationSecs(7 * 86_400).format_human(), "7d");
        assert_eq!(SessionTtl::DurationSecs(12 * 3_600).format_human(), "12h");
        assert_eq!(SessionTtl::DurationSecs(1_800).format_human(), "30m");

        // Ceiling clamps both Forever and oversized finite durations.
        assert_eq!(
            SessionTtl::resolve_effective(
                Some(SessionTtl::Forever),
                SessionTtl::default(),
                Some(SessionTtl::DurationSecs(86_400))
            ),
            SessionTtl::DurationSecs(86_400)
        );
        // No ceiling preserves Forever.
        assert_eq!(
            SessionTtl::resolve_effective(
                Some(SessionTtl::Forever),
                SessionTtl::default(),
                None
            ),
            SessionTtl::Forever
        );
        // Orphan survival ALWAYS inherits remaining detach TTL (never 10 min!).
        let seven_days_ms = 7 * 86_400 * 1_000u64;
        assert_eq!(SessionTtl::orphan_ttl_ms(Some(seven_days_ms)), Some(seven_days_ms));
        assert_eq!(SessionTtl::orphan_ttl_ms(None), None);
    }

    #[test]
    fn host_tiers_match_agreed_thresholds_and_hard_caps_disabled_by_default() {
        let high = SessionWarningThresholds::for_effective_ram(16 * GIB);
        assert_eq!(high.tier, HostTier::High);
        assert_eq!(
            (
                high.user_live_warn,
                high.user_detached_warn,
                high.user_stale_warn,
                high.host_live_warn,
                high.host_detached_warn
            ),
            (32, 16, 8, 64, 32)
        );
        assert_eq!(high.ring_bytes, 4 * 1024 * 1024);
        assert_eq!(high.mem_budget_bytes, GIB);
        assert_eq!(high.optional_user_hard_cap, None);
        assert_eq!(high.optional_host_hard_cap, None);
        assert_eq!((high.recommended_user_hard_cap, high.recommended_host_hard_cap), (64, 128));

        let std_tier = SessionWarningThresholds::for_effective_ram(4 * GIB);
        assert_eq!(std_tier.tier, HostTier::Standard);
        assert_eq!(
            (
                std_tier.user_live_warn,
                std_tier.user_detached_warn,
                std_tier.user_stale_warn,
                std_tier.host_live_warn,
                std_tier.host_detached_warn
            ),
            (16, 8, 4, 32, 16)
        );
        assert_eq!(std_tier.ring_bytes, 1024 * 1024);
        assert_eq!(std_tier.mem_budget_bytes, 256 * MIB);

        let low = SessionWarningThresholds::for_effective_ram(256 * MIB);
        assert_eq!(low.tier, HostTier::Low);
        assert_eq!(
            (
                low.user_live_warn,
                low.user_detached_warn,
                low.user_stale_warn,
                low.host_live_warn,
                low.host_detached_warn
            ),
            (4, 2, 1, 8, 4)
        );
        assert_eq!(low.ring_bytes, 256 * 1024);
        assert_eq!(low.mem_budget_bytes, 32 * MIB); // min(256/8 = 32 MiB, 64 MiB)
    }

    #[test]
    fn warning_evaluator_and_6h_dedup_with_escalation_and_ls_bypass() {
        let now_ms = 10 * 86_400 * 1_000u64;
        let stale_ts = now_ms - (25 * 3_600 * 1_000);
        let policy = SessionWarningPolicy::for_effective_ram(512 * MIB); // Low tier

        let sessions = vec![
            sample_meta(
                "router",
                "alice",
                SessionStateV2::Detached,
                SessionTtl::DurationSecs(7 * 86_400),
                stale_ts,
                stale_ts,
                Some(now_ms + 30 * 60 * 1_000), // expiring in 30m (< min(24h, 7d/5))
            ),
            sample_meta(
                "router",
                "alice",
                SessionStateV2::Detached,
                SessionTtl::Forever,
                now_ms - 1000,
                now_ms - 1000,
                None,
            ),
        ];

        let warn_res = HostResourceSnapshot {
            effective_ram_bytes: 512 * MIB,
            available_ram_bytes: Some(45 * MIB), // ~8.7% <= 10% (Warn)
            session_memory_bytes: 55 * MIB,      // >= 80% of 64 MiB (Warn)
            pty_or_fd_used: Some(85),
            pty_or_fd_limit: Some(100), // 85% >= 80% (Warn)
            now_ms,
        };
        let w1 = evaluate_host_warnings(&policy, &sessions, Some("alice"), &warn_res);
        assert!(w1.iter().any(|w| w.code == WarningCode::UserDetachedCount));
        assert!(w1.iter().any(|w| w.code == WarningCode::UserStaleCount));
        assert!(w1.iter().any(|w| w.code == WarningCode::MemoryBudget && w.severity == WarningSeverity::Warn));
        assert!(w1.iter().any(|w| w.code == WarningCode::LowAvailableRam && w.severity == WarningSeverity::Warn));
        assert!(w1.iter().any(|w| w.code == WarningCode::PtyFdPressure && w.severity == WarningSeverity::Warn));
        assert!(w1.iter().any(|w| w.code == WarningCode::SessionExpiringSoon));

        // Dedup suppresses repeated non-expiry warnings within 6h.
        let mut dedup = WarningDedupTracker::default();
        let emitted1 = dedup.filter_for_notice(&w1, now_ms, false);
        assert_eq!(emitted1.len(), w1.len());

        let emitted2 = dedup.filter_for_notice(&w1, now_ms + 60_000, false);
        assert_eq!(emitted2.len(), 1);
        assert_eq!(emitted2[0].code, WarningCode::SessionExpiringSoon);

        // `always_show = true` (`mh ssh ls`) ALWAYS surfaces all warnings regardless of dedup.
        let ls_emitted = dedup.filter_for_notice(&w1, now_ms + 120_000, true);
        assert_eq!(ls_emitted.len(), w1.len());

        // Escalation from Warn -> Critical bypasses 6h dedup!
        let crit_res = HostResourceSnapshot {
            effective_ram_bytes: 512 * MIB,
            available_ram_bytes: Some(20 * MIB), // ~3.9% <= 5% (Critical)
            session_memory_bytes: 64 * MIB,      // 100% (Critical)
            pty_or_fd_used: Some(96),
            pty_or_fd_limit: Some(100), // 96% >= 95% (Critical)
            now_ms: now_ms + 180_000,
        };
        let w_crit = evaluate_host_warnings(&policy, &sessions, Some("alice"), &crit_res);
        let escalated = dedup.filter_for_notice(&w_crit, now_ms + 180_000, false);
        assert!(escalated.iter().any(|w| w.code == WarningCode::MemoryBudget && w.severity == WarningSeverity::Critical));
        assert!(escalated.iter().any(|w| w.code == WarningCode::LowAvailableRam && w.severity == WarningSeverity::Critical));
        assert!(escalated.iter().any(|w| w.code == WarningCode::PtyFdPressure && w.severity == WarningSeverity::Critical));

        // Client A cross-device warnings: 24 detached / 8 stale.
        let mut client_sessions = Vec::new();
        for i in 0..24 {
            let ts = if i < 8 { stale_ts } else { now_ms - 1000 };
            client_sessions.push(sample_meta(
                "dev",
                "alice",
                SessionStateV2::Detached,
                SessionTtl::Forever,
                ts,
                ts,
                None,
            ));
        }
        let cw = evaluate_client_warnings(&policy, &client_sessions, now_ms);
        assert!(cw.iter().any(|w| w.code == WarningCode::ClientCrossDeviceDetached));
        assert!(cw.iter().any(|w| w.code == WarningCode::ClientCrossDeviceStale));
    }
}
