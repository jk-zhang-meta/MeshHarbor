// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Managed custom Mihomo child-process supervisor and loopback REST controller client.
//!
//! Security & Reliability Invariants:
//! - Pre-validates every candidate `config.yaml` with `<mihomo> -t -d <home> -f <cfg>`
//!   BEFORE spawning or reloading.
//! - Spawns with `kill_on_drop(true)`, piped stdout/stderr drained asynchronously
//!   (zero pipe buffer deadlock), on Linux enforces `PR_SET_PDEATHSIG(SIGTERM)`
//!   with parent-PID race detection in `pre_exec`, and on Windows mandatorily binds
//!   the child to a Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so
//!   daemon crashes/SIGKILL never orphan `mihomo`.
//! - Uses a dedicated loopback `reqwest::Client` built with `.no_proxy()` so controller
//!   API calls NEVER route through OS system proxy settings!

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, oneshot, watch};
use tunnel_core::localapi::LocalVpnLiveConnection;

pub const DEFAULT_DELAY_TEST_URL: &str = "https://cp.cloudflare.com/generate_204";
const DIRECT_DELAY_FALLBACK_URLS: &[&str] = &[
    "http://connect.rom.miui.com/generate_204",
    "https://www.apple.com/library/test/success.html",
];
const DIRECT_FALLBACK_MAX_TIMEOUT_MS: u32 = 2_500;
const STARTUP_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const VALIDATE_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REPORTED_CONNECTIONS: usize = 100;
const GROUP_PROBE_CONCURRENCY: usize = 6;
const GROUP_PROBE_DEFAULT_DEADLINE: Duration = Duration::from_secs(10);
const GROUP_PROBE_MEMBER_MAX_TIMEOUT: Duration = Duration::from_secs(5);

/// Linux OS-level child lifetime enforcement (`PR_SET_PDEATHSIG = SIGTERM`) with
/// fork-before-prctl parent-PID race closure so abrupt daemon crash/SIGKILL never
/// leaves orphaned `mihomo` processes behind.
#[cfg(target_os = "linux")]
fn configure_linux_pdeathsig(cmd: &mut Command) {
    let parent_pid = unsafe { libc::getpid() };
    // SAFETY: Only async-signal-safe syscalls (`prctl`, `getppid`, `_exit`) and
    // thread-local errno inspection (`last_os_error`) run between `fork` and `exec`.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGTERM as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::_exit(1);
            }
            Ok(())
        });
    }
}

/// Sanitize an optional delay test URL, defaulting to HTTPS Cloudflare 204
/// (`https://cp.cloudflare.com/generate_204`, measured on the 2nd warm HEAD via
/// `unified-delay: true` so RTT stays pure 1-RTT while bypassing residential ISP
/// port-80 RSTs) when omitted or invalid.
///
/// Accepts `http://` or `https://` URLs with a non-empty host, trims surrounding
/// whitespace, and rejects empty strings, values longer than 512 bytes, control
/// characters, or internal whitespace.
pub fn sanitize_delay_test_url(url: Option<&str>) -> &str {
    let Some(raw) = url else {
        return DEFAULT_DELAY_TEST_URL;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return DEFAULT_DELAY_TEST_URL;
    }
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return DEFAULT_DELAY_TEST_URL;
    };
    let host = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");
    if host.is_empty() {
        return DEFAULT_DELAY_TEST_URL;
    }
    trimmed
}

fn is_local_or_test_host(host: &str) -> bool {
    let bare = host
        .trim()
        .trim_matches(&['[', ']'][..])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if bare.is_empty()
        || bare == "localhost"
        || bare.ends_with(".localhost")
        || bare.ends_with(".test")
        || bare.ends_with(".local")
        || bare.ends_with(".invalid")
    {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Subtract small loopback HTTP controller overhead from `http_budget` so Mihomo's
/// internal delay probe times out cleanly before the outer reqwest/RPC deadline.
fn mihomo_query_timeout_ms(http_budget: Duration) -> u32 {
    let overhead = Duration::from_millis(150).min(http_budget / 4);
    http_budget
        .saturating_sub(overhead)
        .max(Duration::from_millis(1))
        .as_millis()
        .min(u32::MAX as u128) as u32
}

fn should_use_direct_delay_fallback(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    !is_local_or_test_host(host)
}

/// RFC 3986 percent-encoder for single URL path segments (handles UTF-8 emojis & spaces).
pub fn percent_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// Percent-encode a query parameter value cleanly.
fn percent_encode_query_value(input: &str) -> String {
    percent_encode_path_segment(input)
}

/// Pre-validate a candidate `config.yaml` via `<mihomo_bin> -t -d <home_dir> -f <config_path>`.
pub async fn validate_mihomo_config(
    binary_path: &Path,
    home_dir: &Path,
    config_path: &Path,
) -> Result<()> {
    let mut cmd = Command::new(binary_path);
    cmd.arg("-t")
        .arg("-d")
        .arg(home_dir)
        .arg("-f")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    configure_linux_pdeathsig(&mut cmd);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to execute {} -t", binary_path.display()))?;

    #[cfg(target_os = "windows")]
    let _win_job = attach_mandatory_win_job(&mut child, "mihomo -t").await?;

    let output = tokio::time::timeout(VALIDATE_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| anyhow!("mihomo -t config validation timed out after {VALIDATE_TIMEOUT:?}"))?
        .with_context(|| format!("failed waiting for {} -t", binary_path.display()))?;

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{}\n{}", stdout.trim(), stderr.trim());
        let snippet = redact_mihomo_validation_snippet(combined.trim());
        bail!(
            "mihomo -t rejected config {} (exit {:?}): {snippet}",
            config_path.display(),
            output.status.code()
        );
    }
    Ok(())
}

/// Redact any leaked ephemeral loopback game credentials (`mhg-*` usernames, `username:` /
/// `password:` / `secret:` YAML fragments) before surfacing `mihomo -t` child error output.
fn redact_mihomo_validation_snippet(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(600));
    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        let redacted = if lower.contains("password:")
            || lower.contains("username:")
            || lower.contains("mhg-")
            || lower.contains("secret:")
        {
            "[REDACTED CREDENTIAL LINE]".to_string()
        } else {
            line.to_string()
        };
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&redacted);
        if out.len() >= 600 {
            break;
        }
    }
    out.chars().take(600).collect()
}

#[derive(Debug, Deserialize)]
struct MihomoVersionResp {
    #[serde(default)]
    version: String,
    #[serde(default)]
    meta: bool,
    #[serde(default)]
    edition: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoDelayHistory {
    #[serde(default)]
    pub delay: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoProxyEntry {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub all: Option<Vec<String>>,
    #[serde(default)]
    pub history: Vec<MihomoDelayHistory>,
}

impl MihomoProxyEntry {
    pub fn latest_rtt_ms(&self) -> Option<u32> {
        self.history
            .iter()
            .rev()
            .find_map(|h| (h.delay > 0).then_some(h.delay))
    }

    pub fn is_group(&self) -> bool {
        self.all.as_ref().is_some_and(|v| !v.is_empty())
    }
}

#[derive(Debug, Clone, Default)]
pub struct MihomoProxiesSnapshot {
    pub proxies: HashMap<String, MihomoProxyEntry>,
}

impl MihomoProxiesSnapshot {
    /// Convert Mihomo's `/proxies` snapshot into the exact `{"groups": [...], "outbounds": [...]}`
    /// JSON contract consumed by LocalAPI, CLI, and Desktop.
    pub fn to_localapi_groups_json(&self, preferred_order: &[String]) -> Value {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut ordered_group_names: Vec<&str> = Vec::new();
        for name in preferred_order {
            if let Some(entry) = self.proxies.get(name.as_str())
                && entry.is_group()
                && seen.insert(name.as_str())
            {
                ordered_group_names.push(name.as_str());
            }
        }
        let mut extras: Vec<&str> = self
            .proxies
            .iter()
            .filter(|(k, v)| v.is_group() && !seen.contains(k.as_str()))
            .map(|(k, _)| k.as_str())
            .collect();
        extras.sort_unstable();
        ordered_group_names.extend(extras);

        let groups_json: Vec<Value> = ordered_group_names
            .into_iter()
            .filter(|name| !super::mihomo_config::is_hidden_internal_outbound(name))
            .filter_map(|name| {
                let entry = self.proxies.get(name)?;
                let kind_str = match entry.kind.to_ascii_lowercase().as_str() {
                    "selector" | "select" => "select",
                    "urltest" | "url-test" => "url-test",
                    "fallback" => "fallback",
                    "loadbalance" | "load-balance" => "load-balance",
                    _ => "select",
                };
                let members: Vec<Value> = entry
                    .all
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|m| !super::mihomo_config::is_hidden_internal_outbound(m))
                    .map(|m| {
                        let rtt = self.proxies.get(m).and_then(MihomoProxyEntry::latest_rtt_ms);
                        json!({
                            "name": m,
                            "rtt_ms": rtt,
                            "error": Value::Null,
                        })
                    })
                    .collect();
                let selected = entry
                    .now
                    .as_deref()
                    .filter(|s| !super::mihomo_config::is_hidden_internal_outbound(s));
                Some(json!({
                    "name": name,
                    "type": kind_str,
                    "selected": selected,
                    "members": members,
                }))
            })
            .collect();

        let mut outbounds: Vec<Value> = self
            .proxies
            .iter()
            .filter(|(k, v)| {
                !v.is_group()
                    && !super::mihomo_config::is_hidden_internal_outbound(k)
                    && !k.eq_ignore_ascii_case("DIRECT")
                    && !k.eq_ignore_ascii_case("REJECT")
                    && !k.eq_ignore_ascii_case("REJECT-DROP")
                    && !k.eq_ignore_ascii_case("PASS")
                    && !k.eq_ignore_ascii_case("COMPATIBLE")
            })
            .map(|(name, v)| {
                json!({
                    "name": name,
                    "type": v.kind,
                    "rtt_ms": v.latest_rtt_ms(),
                })
            })
            .collect();
        outbounds.sort_by(|a, b| {
            a.get("name")
                .and_then(Value::as_str)
                .cmp(&b.get("name").and_then(Value::as_str))
        });

        json!({
            "groups": groups_json,
            "outbounds": outbounds,
        })
    }
}

#[derive(Debug, Deserialize)]
struct MihomoProxiesWire {
    #[serde(default)]
    proxies: HashMap<String, MihomoProxyEntry>,
}

#[derive(Debug, Deserialize)]
struct MihomoConnMetadataWire {
    #[serde(default)]
    network: String,
    #[serde(rename = "type", default)]
    conn_type: String,
    #[serde(rename = "sourceIP", default)]
    source_ip: String,
    #[serde(rename = "sourcePort", default)]
    source_port: Value,
    #[serde(default)]
    host: String,
    #[serde(rename = "sniffHost", default)]
    sniff_host: String,
    #[serde(rename = "destinationIP", default)]
    destination_ip: String,
    #[serde(rename = "destinationPort", default)]
    destination_port: Value,
    #[serde(default)]
    process: String,
    #[serde(rename = "processPath", default)]
    process_path: String,
}

fn wire_port_to_opt_string(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => n.as_u64().filter(|&p| p > 0).map(|p| p.to_string()),
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        _ => None,
    }
}

fn non_empty_trimmed(s: String) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

#[derive(Debug, Deserialize)]
struct MihomoConnItemWire {
    #[serde(default)]
    id: String,
    #[serde(default)]
    metadata: Option<MihomoConnMetadataWire>,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    start: String,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    rule: String,
    #[serde(rename = "rulePayload", default)]
    rule_payload: String,
}

#[derive(Debug, Deserialize)]
struct MihomoConnectionsWire {
    #[serde(rename = "uploadTotal", default)]
    upload_total: u64,
    #[serde(rename = "downloadTotal", default)]
    download_total: u64,
    #[serde(default)]
    connections: Option<Vec<MihomoConnItemWire>>,
}

/// Live traffic & bounded connection snapshot fetched from `GET /connections`.
#[derive(Debug, Clone, Default)]
pub struct MihomoConnectionsSnapshot {
    pub upload_total: u64,
    pub download_total: u64,
    pub active_tcp: u64,
    pub active_udp: u64,
    pub total_active: u64,
    pub truncated: bool,
    pub connections: Vec<LocalVpnLiveConnection>,
}

/// Lightweight untruncated connection byte-counter entry fetched from `GET /connections`
/// for downlink-blackhole detection (omits heavy metadata fields so all active flows are observed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MihomoConnectionCounter {
    pub id: String,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Deserialize)]
struct MihomoConnCounterWire {
    #[serde(default)]
    id: String,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    chains: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MihomoConnCountersWire {
    #[serde(default)]
    connections: Option<Vec<MihomoConnCounterWire>>,
}

fn default_rule_size() -> i64 {
    -1
}

/// Typed compiled routing rule entry returned by Mihomo `GET /rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoRuleEntry {
    #[serde(rename = "type", default)]
    pub rule_type: String,
    #[serde(default)]
    pub payload: String,
    #[serde(default)]
    pub proxy: String,
    #[serde(default = "default_rule_size")]
    pub size: i64,
}

impl MihomoRuleEntry {
    pub fn to_rule_string(&self) -> String {
        let canonical_type: std::borrow::Cow<'_, str> = match self.rule_type.trim() {
            "Domain" => "DOMAIN".into(),
            "DomainSuffix" => "DOMAIN-SUFFIX".into(),
            "DomainKeyword" => "DOMAIN-KEYWORD".into(),
            "DomainRegex" => "DOMAIN-REGEX".into(),
            "DomainWildcard" => "DOMAIN-WILDCARD".into(),
            "GeoSite" => "GEOSITE".into(),
            "GeoIP" => "GEOIP".into(),
            "IPCIDR" => "IP-CIDR".into(),
            "IPCIDR6" => "IP-CIDR6".into(),
            "SrcIPCIDR" => "SRC-IP-CIDR".into(),
            "SrcPort" => "SRC-PORT".into(),
            "DstPort" => "DST-PORT".into(),
            "ProcessName" => "PROCESS-NAME".into(),
            "ProcessPath" => "PROCESS-PATH".into(),
            "RuleSet" => "RULE-SET".into(),
            "Network" => "NETWORK".into(),
            "Match" => "MATCH".into(),
            other => other.to_ascii_uppercase().into(),
        };
        if self.payload.is_empty() {
            format!("{canonical_type},{}", self.proxy)
        } else {
            format!("{canonical_type},{},{}", self.payload, self.proxy)
        }
    }
}

#[derive(Debug, Deserialize)]
struct MihomoRulesWire {
    #[serde(default)]
    rules: Vec<MihomoRuleEntry>,
}

/// Typed rule-provider metadata entry returned by Mihomo `GET /providers/rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoRuleProviderEntry {
    pub name: String,
    pub behavior: String,
    pub format: String,
    pub vehicle_type: String,
    pub rule_count: u64,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
struct MihomoRuleProviderWire {
    #[serde(default)]
    name: String,
    #[serde(default)]
    behavior: String,
    #[serde(default)]
    format: String,
    #[serde(rename = "vehicleType", default)]
    vehicle_type: String,
    #[serde(rename = "ruleCount", default)]
    rule_count: u64,
    #[serde(rename = "updatedAt", default)]
    updated_at: String,
}

#[derive(Debug, Deserialize)]
struct MihomoRuleProvidersWire {
    #[serde(default)]
    providers: HashMap<String, MihomoRuleProviderWire>,
}

#[derive(Debug, Deserialize)]
struct MihomoDelayWire {
    #[serde(default)]
    delay: u32,
}

#[cfg(target_os = "windows")]
struct WinJobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(target_os = "windows")]
unsafe impl Send for WinJobGuard {}
#[cfg(target_os = "windows")]
unsafe impl Sync for WinJobGuard {}

#[cfg(target_os = "windows")]
impl WinJobGuard {
    fn create_and_assign(child_raw_handle: std::os::windows::io::RawHandle) -> Result<Self> {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(anyhow::Error::new(std::io::Error::last_os_error())
                    .context("CreateJobObjectW failed"));
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                let err = std::io::Error::last_os_error();
                CloseHandle(job);
                return Err(anyhow::Error::new(err)
                    .context("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed"));
            }
            if AssignProcessToJobObject(job, child_raw_handle as HANDLE) == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(job);
                return Err(anyhow::Error::new(err).context("AssignProcessToJobObject failed"));
            }
            Ok(Self { handle: job })
        }
    }
}

/// Terminate and reap a newly spawned Mihomo child after a post-spawn startup
/// failure (before `MihomoRuntimeHandle` is constructed) and flush the OS DNS
/// resolver cache when the child was launched with TUN enabled (`R7 P2-01`).
#[cfg(any(target_os = "windows", test))]
async fn cleanup_post_spawn_failure(
    child: &mut Child,
    expected_tun_enabled: bool,
    #[cfg(test)] test_dns_flush_counter: &Arc<std::sync::atomic::AtomicUsize>,
) {
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    if expected_tun_enabled {
        #[cfg(test)]
        {
            test_dns_flush_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        #[cfg(all(target_os = "windows", not(test)))]
        {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_after_tun_stop).await;
        }
    }
}

#[cfg(target_os = "windows")]
async fn attach_mandatory_win_job(child: &mut Child, label: &str) -> Result<WinJobGuard> {
    let assign_res = match child.raw_handle() {
        Some(raw) => WinJobGuard::create_and_assign(raw),
        None => Err(anyhow!("{label} child process handle missing")),
    };
    match assign_res {
        Ok(job) => Ok(job),
        Err(err) => {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            Err(err.context(format!(
                "mandatory Windows Job Object (KILL_ON_JOB_CLOSE) assignment failed for {label}; child terminated"
            )))
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WinJobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

/// Structured telemetry recorded by the proactive `child.wait()` watchdog
/// when a managed Mihomo process exits unexpectedly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MihomoExitEvent {
    pub reason: String,
    pub exit_code: Option<i32>,
    pub pid: Option<u32>,
    pub uptime_ms: u64,
    pub unexpected: bool,
}

/// Callback fired proactively by the `child.wait()` watchdog on unexpected exit.
pub type MihomoExitCallback = Arc<dyn Fn(MihomoExitEvent) + Send + Sync + 'static>;

/// Result of flushing Mihomo connections + Fake-IP DNS cache after an OS roam
/// or sleep/wake event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoamFlushReport {
    pub connections_closed: bool,
    pub fakeip_flushed: bool,
    pub fakeip_unsupported: bool,
}

struct WatchdogState {
    has_child: bool,
    exited: Option<MihomoExitEvent>,
    stopped: bool,
    callback: Option<MihomoExitCallback>,
}

fn spawn_child_watchdog(
    mut child: Child,
    started_at: Instant,
    shared: Arc<std::sync::Mutex<WatchdogState>>,
    exit_tx: watch::Sender<Option<MihomoExitEvent>>,
    stop_rx: oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    let pid = child.id();
    tokio::spawn(async move {
        tokio::pin!(stop_rx);
        tokio::select! {
            res = child.wait() => {
                let uptime_ms = started_at.elapsed().as_millis() as u64;
                let (reason, exit_code) = match res {
                    Ok(status) => (
                        format!("Mihomo exited unexpectedly ({status})"),
                        status.code(),
                    ),
                    Err(err) => (
                        format!("failed to wait on Mihomo child process: {err}"),
                        None,
                    ),
                };
                let (event_opt, cb_opt) = {
                    let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                    st.has_child = false;
                    if st.stopped {
                        (None, None)
                    } else {
                        let ev = MihomoExitEvent {
                            reason,
                            exit_code,
                            pid,
                            uptime_ms,
                            unexpected: true,
                        };
                        st.exited = Some(ev.clone());
                        let cb = st.callback.clone();
                        (Some(ev), cb)
                    }
                };
                if let Some(ev) = event_opt {
                    tracing::warn!(
                        pid = ?ev.pid,
                        exit_code = ?ev.exit_code,
                        uptime_ms = ev.uptime_ms,
                        reason = %ev.reason,
                        "mihomo watchdog: child exited unexpectedly"
                    );
                    let _ = exit_tx.send(Some(ev.clone()));
                    if let Some(cb) = cb_opt {
                        cb(ev);
                    }
                }
            }
            _ = &mut stop_rx => {
                {
                    let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                    st.stopped = true;
                    st.callback = None;
                }
                #[cfg(unix)]
                if let Some(pid) = child.id() {
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGTERM);
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = child.start_kill();
                }

                match tokio::time::timeout(STOP_GRACE_TIMEOUT, child.wait()).await {
                    Ok(_) => {}
                    Err(_) => {
                        tracing::warn!("mihomo: graceful stop timed out; forcing hard kill");
                        let _ = child.kill().await;
                        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    }
                }
                let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                st.has_child = false;
            }
        }
    })
}

/// Flush the Windows OS DNS resolver cache (`dnsapi.dll!DnsFlushResolverCache`)
/// after stopping a TUN-owning Mihomo child or switching incompatible TUN DNS
/// policies (`Daily Fake-IP <-> GameOnly redir-host`, preset domain changes, or
/// `TUN -> non-TUN`) so stale entries never linger (`P1-4`, `P1-08`).
///
/// Under `#[cfg(test)]`, NEVER touches the host OS DNS cache (`P2-05`); instead
/// dispatches through an isolated per-handle observer (or no-op) so parallel unit
/// tests never cross-contaminate global counters or clear the developer's DNS cache.
pub fn flush_os_dns_cache_after_tun_stop() -> bool {
    #[cfg(test)]
    {
        false
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        type DnsFlushFn = unsafe extern "system" fn() -> i32;

        let dll: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
        // SAFETY: NUL-terminated UTF-16 DLL name; module is freed before returning.
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            tracing::warn!("mihomo: LoadLibraryW(dnsapi.dll) failed during TUN teardown DNS flush");
            return false;
        }
        let ok = if let Some(raw_fn) =
            unsafe { GetProcAddress(module, b"DnsFlushResolverCache\0".as_ptr()) }
        {
            // SAFETY: `DnsFlushResolverCache` takes no args and returns BOOL (`i32`).
            let flush_fn: DnsFlushFn = unsafe { std::mem::transmute(raw_fn) };
            let res = unsafe { flush_fn() };
            if res == 0 {
                tracing::warn!("mihomo: DnsFlushResolverCache returned 0 after TUN teardown");
                false
            } else {
                tracing::debug!("mihomo: flushed Windows DNS resolver cache after TUN teardown");
                true
            }
        } else {
            tracing::warn!("mihomo: GetProcAddress(DnsFlushResolverCache) returned null");
            false
        };
        // SAFETY: `module` was returned non-null by `LoadLibraryW`.
        unsafe {
            FreeLibrary(module);
        }
        ok
    }
    #[cfg(all(not(target_os = "windows"), not(test)))]
    {
        false
    }
}

/// Managed running Mihomo process + authenticated loopback controller client.
pub struct MihomoRuntimeHandle {
    binary_path: PathBuf,
    home_dir: PathBuf,
    ctrl_base_url: String,
    ctrl_port: u16,
    ctrl_secret: String,
    version_display: Option<String>,
    http: reqwest::Client,
    started_at: Instant,
    pid: Option<u32>,
    watchdog_state: Arc<std::sync::Mutex<WatchdogState>>,
    exit_rx: watch::Receiver<Option<MihomoExitEvent>>,
    stop_tx: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    watchdog_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    log_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    owns_tun: std::sync::atomic::AtomicBool,
    /// Fingerprint of the currently active TUN DNS ownership/policy (e.g. Daily Fake-IP vs
    /// GameOnly redir-host + active preset domains) so hot-reloading between incompatible DNS
    /// policies also flushes stale Windows DNS cache entries (`P1-08`).
    dns_policy_key: std::sync::Mutex<Option<String>>,
    #[cfg(test)]
    test_dns_flush_counter: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(target_os = "windows")]
    _win_job: Option<WinJobGuard>,
}

impl MihomoRuntimeHandle {
    /// Pre-validate `config_path` with `-t`, spawn Mihomo with a dedicated
    /// proactive `child.wait()` watchdog task, drain stdout/stderr cleanly,
    /// and wait up to 5s for `GET http://127.0.0.1:<ctrl_port>/version` -> `200 OK`.
    pub async fn start(
        binary_path: PathBuf,
        home_dir: PathBuf,
        config_path: PathBuf,
        ctrl_port: u16,
        ctrl_secret: String,
    ) -> Result<Self> {
        Self::start_with_tun_hint(
            binary_path,
            home_dir,
            config_path,
            ctrl_port,
            ctrl_secret,
            false,
        )
        .await
    }

    /// [`Self::start`] with explicit `expected_tun_enabled` hint recorded on the handle
    /// BEFORE waiting for controller readiness so a child that brings up its TUN interface
    /// and then fails controller readiness still flushes stale OS DNS cache entries during
    /// `stop_and_wait()` teardown (`R6 P2-01`).
    pub async fn start_with_tun_hint(
        binary_path: PathBuf,
        home_dir: PathBuf,
        config_path: PathBuf,
        ctrl_port: u16,
        ctrl_secret: String,
        expected_tun_enabled: bool,
    ) -> Result<Self> {
        Self::start_with_exit_callback_and_tun_hint(
            binary_path,
            home_dir,
            config_path,
            ctrl_port,
            ctrl_secret,
            None,
            expected_tun_enabled,
        )
        .await
    }

    /// [`Self::start`] with an optional proactive crash callback invoked the
    /// instant the dedicated `child.wait()` watchdog observes an unexpected exit.
    pub async fn start_with_exit_callback(
        binary_path: PathBuf,
        home_dir: PathBuf,
        config_path: PathBuf,
        ctrl_port: u16,
        ctrl_secret: String,
        on_exit: Option<MihomoExitCallback>,
    ) -> Result<Self> {
        Self::start_with_exit_callback_and_tun_hint(
            binary_path,
            home_dir,
            config_path,
            ctrl_port,
            ctrl_secret,
            on_exit,
            false,
        )
        .await
    }

    async fn start_with_exit_callback_and_tun_hint(
        binary_path: PathBuf,
        home_dir: PathBuf,
        config_path: PathBuf,
        ctrl_port: u16,
        ctrl_secret: String,
        on_exit: Option<MihomoExitCallback>,
        expected_tun_enabled: bool,
    ) -> Result<Self> {
        Self::start_with_exit_callback_and_tun_hint_inner(
            binary_path,
            home_dir,
            config_path,
            ctrl_port,
            ctrl_secret,
            on_exit,
            expected_tun_enabled,
            #[cfg(test)]
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            false,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_exit_callback_and_tun_hint_inner(
        binary_path: PathBuf,
        home_dir: PathBuf,
        config_path: PathBuf,
        ctrl_port: u16,
        ctrl_secret: String,
        on_exit: Option<MihomoExitCallback>,
        expected_tun_enabled: bool,
        #[cfg(test)] test_dns_flush_counter: Arc<std::sync::atomic::AtomicUsize>,
        #[cfg(test)] skip_validate_for_test: bool,
        #[cfg(test)] test_post_spawn_hook: Option<Box<dyn FnOnce() -> Result<()> + Send>>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&home_dir)
            .with_context(|| format!("create Mihomo home dir {}", home_dir.display()))?;

        #[cfg(test)]
        let should_validate = !skip_validate_for_test;
        #[cfg(not(test))]
        let should_validate = true;
        if should_validate {
            validate_mihomo_config(&binary_path, &home_dir, &config_path).await?;
        }

        // Build loopback controller HTTP client BEFORE spawning the child process so
        // HTTP client construction can never fail post-spawn (`R7 P2-01`).
        // Loopback controller client MUST bypass system proxy via FR-135 `builder_with(false)`.
        let http = meshharbor_node_core::http_client::builder_with(false)
            .timeout(Duration::from_secs(6))
            .build()
            .context("build loopback Mihomo controller HTTP client")?;
        let ctrl_base_url = format!("http://127.0.0.1:{ctrl_port}");

        let mut cmd = Command::new(&binary_path);
        #[cfg(test)]
        if !skip_validate_for_test {
            cmd.arg("-d")
                .arg(&home_dir)
                .arg("-f")
                .arg(&config_path);
        }
        #[cfg(not(test))]
        {
            cmd.arg("-d")
                .arg(&home_dir)
                .arg("-f")
                .arg(&config_path);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(target_os = "linux")]
        configure_linux_pdeathsig(&mut cmd);
        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn Mihomo binary {}", binary_path.display()))?;
        let pid = child.id();
        let started_at = Instant::now();

        #[cfg(target_os = "windows")]
        let win_job = match attach_mandatory_win_job(&mut child, "mihomo").await {
            Ok(job) => Some(job),
            Err(err) => {
                cleanup_post_spawn_failure(
                    &mut child,
                    expected_tun_enabled,
                    #[cfg(test)]
                    &test_dns_flush_counter,
                )
                .await;
                return Err(err);
            }
        };

        #[cfg(test)]
        if let Some(hook) = test_post_spawn_hook
            && let Err(err) = hook()
        {
            cleanup_post_spawn_failure(&mut child, expected_tun_enabled, &test_dns_flush_counter)
                .await;
            return Err(err);
        }

        let mut tasks = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            tasks.push(tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(target: "mihomo", "{line}");
                }
            }));
        }
        if let Some(stderr) = child.stderr.take() {
            tasks.push(tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::warn!(target: "mihomo", "{line}");
                }
            }));
        }

        // Spawn the proactive `child.wait()` watchdog immediately so unexpected
        // crashes during OR after startup are detected without waiting for polling.
        let watchdog_state = Arc::new(std::sync::Mutex::new(WatchdogState {
            has_child: true,
            exited: None,
            stopped: false,
            callback: on_exit,
        }));
        let (exit_tx, exit_rx) = watch::channel(None);
        let (stop_tx, stop_rx) = oneshot::channel();
        let watchdog_task = spawn_child_watchdog(
            child,
            started_at,
            Arc::clone(&watchdog_state),
            exit_tx,
            stop_rx,
        );

        let handle = Self {
            binary_path,
            home_dir,
            ctrl_base_url,
            ctrl_port,
            ctrl_secret,
            version_display: None,
            http,
            started_at,
            pid,
            watchdog_state,
            exit_rx,
            stop_tx: std::sync::Mutex::new(Some(stop_tx)),
            watchdog_task: Mutex::new(Some(watchdog_task)),
            log_tasks: Mutex::new(tasks),
            owns_tun: std::sync::atomic::AtomicBool::new(expected_tun_enabled),
            dns_policy_key: std::sync::Mutex::new(None),
            #[cfg(test)]
            test_dns_flush_counter,
            #[cfg(target_os = "windows")]
            _win_job: win_job,
        };

        let version_display = match handle.wait_for_controller_ready().await {
            Ok(v) => v,
            Err(e) => {
                handle.stop_and_wait().await;
                return Err(e);
            }
        };

        Ok(Self {
            version_display,
            ..handle
        })
    }

    /// Install (or replace) the proactive unexpected-exit callback. If the
    /// watchdog already observed an unexpected exit before this call, `cb` is
    /// invoked immediately so there is zero race window after `start()`.
    pub fn set_exit_callback(&self, cb: MihomoExitCallback) {
        let already_exited = {
            let mut st = self
                .watchdog_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if st.stopped {
                return;
            }
            if let Some(ev) = st.exited.clone() {
                Some(ev)
            } else {
                st.callback = Some(cb.clone());
                None
            }
        };
        if let Some(ev) = already_exited {
            cb(ev);
        }
    }

    /// Subscribe to the proactive `child.wait()` watchdog's unexpected-exit watch channel.
    pub fn subscribe_exit(&self) -> watch::Receiver<Option<MihomoExitEvent>> {
        self.exit_rx.clone()
    }

    /// Latest unexpected-exit crash telemetry recorded by the watchdog, if any.
    pub fn last_exit_event(&self) -> Option<MihomoExitEvent> {
        let st = self
            .watchdog_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if st.stopped {
            return None;
        }
        st.exited.clone()
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub fn uptime(&self) -> Duration {
        self.started_at.elapsed()
    }

    async fn wait_for_controller_ready(&self) -> Result<Option<String>> {
        let deadline = Instant::now() + STARTUP_WAIT_TIMEOUT;
        let url = format!("{}/version", self.ctrl_base_url);
        let mut last_err = String::from("controller not ready yet");
        let mut version_ready = false;
        let mut version_display: Option<String> = None;

        while Instant::now() < deadline {
            if let Some(reason) = self.try_check_exited() {
                bail!("Mihomo exited prematurely during startup: {reason}");
            }
            {
                let guard = self
                    .watchdog_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !guard.has_child && guard.exited.is_none() {
                    bail!("Mihomo child process handle missing during startup");
                }
            }

            if !version_ready {
                match self
                    .http
                    .get(&url)
                    .bearer_auth(&self.ctrl_secret)
                    .timeout(Duration::from_millis(800))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        let parsed = resp.json::<MihomoVersionResp>().await.ok();
                        version_display = parsed.and_then(|v| {
                            let ver = v.version.trim();
                            if ver.is_empty() {
                                return None;
                            }
                            if let Some(ed) =
                                v.edition.as_deref().map(str::trim).filter(|s| !s.is_empty())
                            {
                                Some(format!("{ver} ({ed})"))
                            } else if v.meta {
                                Some(format!("{ver} (itachi-tls-fallback)"))
                            } else {
                                Some(ver.to_string())
                            }
                        });
                        version_ready = true;
                    }
                    Ok(resp) => {
                        last_err = format!("HTTP {}", resp.status());
                    }
                    Err(e) => {
                        last_err = e.to_string();
                    }
                }
            }

            // Mihomo's `hub.ApplyConfig` starts the HTTP controller (`applyRoute`) BEFORE
            // `executor.ApplyConfig` finishes `ca.ResetCertificate()` and calls
            // `tunnel.UpdateRulesAndProxies(...)`. Confirm `/proxies` is populated so
            // callers never observe the transient empty-table startup window.
            if version_ready {
                match self.get_proxies().await {
                    Ok(snap) if !snap.proxies.is_empty() => {
                        return Ok(version_display);
                    }
                    Ok(_) => {
                        last_err = "proxies table not populated yet".to_string();
                    }
                    Err(e) => {
                        last_err = format!("GET /proxies: {e}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        bail!(
            "Mihomo controller on {} did not become ready within {:?}: {last_err}",
            self.ctrl_base_url,
            STARTUP_WAIT_TIMEOUT
        )
    }

    pub fn ctrl_port(&self) -> u16 {
        self.ctrl_port
    }

    pub fn ctrl_secret(&self) -> &str {
        &self.ctrl_secret
    }

    pub fn version_display(&self) -> Option<&str> {
        self.version_display.as_deref()
    }

    /// Non-blocking check for unexpected Mihomo child exit recorded by the
    /// proactive `child.wait()` watchdog.
    ///
    /// Returns `Some(reason)` if the child process exited unexpectedly, and
    /// `None` while the child is still running or after an intentional
    /// `stop_and_wait()`.
    pub fn try_check_exited(&self) -> Option<String> {
        let guard = self
            .watchdog_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.stopped {
            return None;
        }
        guard.exited.as_ref().map(|ev| ev.reason.clone())
    }

    /// Authoritative non-blocking liveness check for activation publication (`R4 P1-02`).
    /// Rejects handles that exited unexpectedly, were already stopped (e.g. by a prior
    /// watchdog eviction during hot reload), or have no live child process.
    pub fn check_liveness_for_activation(&self) -> std::result::Result<(), String> {
        let guard = self
            .watchdog_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref ev) = guard.exited {
            return Err(ev.reason.clone());
        }
        if guard.stopped {
            return Err("Mihomo child handle was already stopped during activation".to_string());
        }
        if !guard.has_child {
            return Err("Mihomo child process handle is absent".to_string());
        }
        Ok(())
    }

    pub async fn is_alive(&self) -> bool {
        let guard = self
            .watchdog_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        !guard.stopped && guard.exited.is_none() && guard.has_child
    }

    /// Pre-validate `config_path` with `-t` and hot-reload Mihomo via `PUT /configs?force=true`.
    pub async fn reload_config(&self, config_path: &Path) -> Result<()> {
        validate_mihomo_config(&self.binary_path, &self.home_dir, config_path).await?;
        let url = format!("{}/configs?force=true", self.ctrl_base_url);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(30))
            .json(&json!({ "path": config_path.to_string_lossy() }))
            .send()
            .await
            .context("Mihomo PUT /configs?force=true")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo reload_config returned HTTP {status}: {body}");
        }
        Ok(())
    }

    /// Switch Mihomo routing mode (`rule` | `global` | `direct`) via `PATCH /configs`.
    pub async fn set_mode(&self, mode: &str) -> Result<()> {
        let url = format!("{}/configs", self.ctrl_base_url);
        let resp = self
            .http
            .patch(&url)
            .bearer_auth(&self.ctrl_secret)
            .json(&json!({ "mode": mode }))
            .send()
            .await
            .context("Mihomo PATCH /configs")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo set_mode({mode}) returned HTTP {status}: {body}");
        }
        Ok(())
    }

    /// Select `member` inside selector group `group` via `PUT /proxies/{urlencoded_group}`.
    pub async fn select_proxy(&self, group: &str, member: &str) -> Result<()> {
        if super::mihomo_config::is_hidden_internal_outbound(group)
            || super::mihomo_config::is_hidden_internal_outbound(member)
        {
            bail!("cannot select reserved internal outbound");
        }
        let enc = percent_encode_path_segment(group);
        let url = format!("{}/proxies/{enc}", self.ctrl_base_url);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(&self.ctrl_secret)
            .json(&json!({ "name": member }))
            .send()
            .await
            .with_context(|| format!("Mihomo PUT /proxies/{group}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo select_proxy({group} -> {member}) returned HTTP {status}: {body}");
        }
        Ok(())
    }

    /// Select `member` inside selector group `group` with bounded retries for
    /// transient controller errors right after startup/reload.
    pub async fn select_proxy_with_retry(
        &self,
        group: &str,
        member: &str,
        max_attempts: usize,
        backoff: Duration,
    ) -> Result<()> {
        let attempts = max_attempts.max(1);
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 1..=attempts {
            match self.select_proxy(group, member).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if let Some(reason) = self.try_check_exited() {
                        return Err(e.context(format!("Mihomo exited during select_proxy: {reason}")));
                    }
                    last_err = Some(e);
                    if attempt < attempts && !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("Mihomo select_proxy({group} -> {member}) failed")))
    }

    /// Fetch a single live proxy or selector group entry (e.g. `GLOBAL`) via
    /// `GET /proxies/{urlencoded_name}`.
    pub async fn get_proxy(&self, name: &str) -> Result<MihomoProxyEntry> {
        if super::mihomo_config::is_hidden_internal_outbound(name) {
            bail!("cannot query reserved internal outbound");
        }
        let enc = percent_encode_path_segment(name);
        let url = format!("{}/proxies/{enc}", self.ctrl_base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.ctrl_secret)
            .send()
            .await
            .with_context(|| format!("Mihomo GET /proxies/{name}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo GET /proxies/{name} returned HTTP {status}: {body}");
        }
        if name.eq_ignore_ascii_case("GLOBAL") {
            let mut entry = resp
                .json::<MihomoProxyEntry>()
                .await
                .with_context(|| format!("parse Mihomo /proxies/{name} JSON"))?;
            if let Some(ref mut all) = entry.all {
                all.retain(|m| !super::mihomo_config::is_hidden_internal_outbound(m));
            }
            if entry
                .now
                .as_deref()
                .is_some_and(super::mihomo_config::is_hidden_internal_outbound)
            {
                entry.now = None;
            }
            return Ok(entry);
        }
        resp.json::<MihomoProxyEntry>()
            .await
            .with_context(|| format!("parse Mihomo /proxies/{name} JSON"))
    }

    /// Fetch a single live proxy or selector group entry with bounded retries for
    /// transient controller startup/reload errors.
    pub async fn get_proxy_with_retry(
        &self,
        name: &str,
        max_attempts: usize,
        backoff: Duration,
    ) -> Result<MihomoProxyEntry> {
        let attempts = max_attempts.max(1);
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 1..=attempts {
            match self.get_proxy(name).await {
                Ok(entry) => return Ok(entry),
                Err(e) => {
                    if let Some(reason) = self.try_check_exited() {
                        return Err(e.context(format!("Mihomo exited during get_proxy({name}): {reason}")));
                    }
                    last_err = Some(e);
                    if attempt < attempts && !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("Mihomo GET /proxies/{name} failed")))
    }

    /// Fetch live proxies, groups, current selections, and delay histories via `GET /proxies`.
    pub async fn get_proxies(&self) -> Result<MihomoProxiesSnapshot> {
        let url = format!("{}/proxies", self.ctrl_base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.ctrl_secret)
            .send()
            .await
            .context("Mihomo GET /proxies")?;
        if !resp.status().is_success() {
            bail!("Mihomo GET /proxies returned HTTP {}", resp.status());
        }
        let wire: MihomoProxiesWire = resp.json().await.context("parse Mihomo /proxies JSON")?;
        Ok(MihomoProxiesSnapshot {
            proxies: wire.proxies,
        })
    }

    async fn probe_single_proxy_bounded(
        &self,
        name: &str,
        test_url: Option<&str>,
        query_timeout_ms: u32,
        http_timeout: Duration,
    ) -> Result<Option<u32>> {
        let enc = percent_encode_path_segment(name);
        let effective_url = sanitize_delay_test_url(test_url);
        let enc_url = percent_encode_query_value(effective_url);
        let query_timeout_ms = query_timeout_ms.max(1);
        let url = format!(
            "{}/proxies/{enc}/delay?url={enc_url}&timeout={query_timeout_ms}",
            self.ctrl_base_url
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(http_timeout)
            .send()
            .await
            .with_context(|| format!("Mihomo delay probe for {name}"))?;
        if resp.status().is_success() {
            let wire: MihomoDelayWire = resp.json().await.context("parse Mihomo delay JSON")?;
            return Ok((wire.delay > 0).then_some(wire.delay));
        }
        if matches!(
            resp.status(),
            reqwest::StatusCode::REQUEST_TIMEOUT
                | reqwest::StatusCode::GATEWAY_TIMEOUT
                | reqwest::StatusCode::SERVICE_UNAVAILABLE
        ) {
            return Ok(None);
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("Mihomo delay probe({name}) returned HTTP {status}: {body}")
    }

    /// Probe delay of a single proxy via Mihomo's `GET /proxies/{name}/delay`
    /// with an optional sanitized test URL and bounded timeout (`500..=15_000ms`).
    ///
    /// For `"DIRECT"` ONLY, if the requested non-local/non-test URL fails (e.g.
    /// Cloudflare blocked/reset on China residential ISPs), retries CN-reachable
    /// fallback URLs (`connect.rom.miui.com`, `www.apple.com`) from ONE shared
    /// `deadline = Instant::now() + timeout` and returns the first successful RTT.
    pub async fn probe_proxy_delay(
        &self,
        name: &str,
        url: Option<&str>,
        timeout_ms: u32,
    ) -> Result<Option<u32>> {
        if super::mihomo_config::is_hidden_internal_outbound(name) {
            bail!("cannot probe reserved internal outbound");
        }
        let timeout_ms = timeout_ms.clamp(500, 15_000);
        let timeout = Duration::from_millis(timeout_ms as u64);
        let deadline = Instant::now() + timeout;
        let effective_url = sanitize_delay_test_url(url);

        let fallback_urls: Vec<&str> = if name.eq_ignore_ascii_case("DIRECT")
            && should_use_direct_delay_fallback(effective_url)
        {
            DIRECT_DELAY_FALLBACK_URLS
                .iter()
                .copied()
                .filter(|fb| !fb.eq_ignore_ascii_case(effective_url))
                .collect()
        } else {
            Vec::new()
        };

        if fallback_urls.is_empty() {
            return self
                .probe_single_proxy_bounded(
                    name,
                    Some(effective_url),
                    timeout_ms,
                    Duration::from_millis(timeout_ms as u64 + 2_000),
                )
                .await;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        let primary_budget = remaining
            .min(timeout / 2)
            .max(Duration::from_millis(1_200))
            .min(remaining);
        let primary_query_ms = mihomo_query_timeout_ms(primary_budget);
        let primary = match tokio::time::timeout(
            primary_budget,
            self.probe_single_proxy_bounded(
                name,
                Some(effective_url),
                primary_query_ms,
                primary_budget,
            ),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Ok(None),
        };
        if matches!(primary, Ok(Some(_))) || self.try_check_exited().is_some() {
            return primary;
        }

        let mut saw_timeout = matches!(primary, Ok(None))
            || primary.as_ref().is_err_and(|e| {
                e.chain().any(|c| {
                    c.downcast_ref::<reqwest::Error>()
                        .is_some_and(|re| re.is_timeout())
                })
            });
        let mut last_err = primary.err();

        for (idx, &fallback_url) in fallback_urls.iter().enumerate() {
            if self.try_check_exited().is_some() {
                break;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem < Duration::from_millis(50) {
                saw_timeout = true;
                break;
            }
            let urls_left = (fallback_urls.len() - idx) as u32;
            let share = rem / urls_left;
            let fb_http_timeout = (if share.is_zero() { rem } else { share })
                .min(Duration::from_millis(DIRECT_FALLBACK_MAX_TIMEOUT_MS as u64))
                .min(rem);
            let fb_query_ms = mihomo_query_timeout_ms(fb_http_timeout);
            match tokio::time::timeout(
                fb_http_timeout,
                self.probe_single_proxy_bounded(
                    name,
                    Some(fallback_url),
                    fb_query_ms,
                    fb_http_timeout,
                ),
            )
            .await
            {
                Ok(Ok(Some(rtt))) => return Ok(Some(rtt)),
                Ok(Ok(None)) | Err(_) => saw_timeout = true,
                Ok(Err(e)) => {
                    if e.chain().any(|c| {
                        c.downcast_ref::<reqwest::Error>()
                            .is_some_and(|re| re.is_timeout())
                    }) {
                        saw_timeout = true;
                    } else if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
        }
        if saw_timeout {
            Ok(None)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            Ok(None)
        }
    }

    /// Probe delay of a single proxy or group via `GET /proxies/{name}/delay`.
    pub async fn probe_group_or_proxy(&self, name: &str, timeout_ms: u32) -> Result<Option<u32>> {
        self.probe_proxy_delay(name, None, timeout_ms).await
    }

    /// Probe all members of `group` via Mihomo's batch `GET /group/{group}/delay` endpoint,
    /// falling back to bounded-concurrency per-member probing (`GROUP_PROBE_CONCURRENCY = 6`)
    /// under ONE shared deadline (`GROUP_PROBE_DEFAULT_DEADLINE = 10s`, per-member timeout
    /// `min(5s, remaining)`), returning completed partial results cleanly on deadline expiry.
    pub async fn probe_group_members(
        &self,
        group: &str,
        timeout_ms: u32,
    ) -> Result<Vec<(String, Option<u32>, Option<String>)>> {
        self.probe_group_members_with_url(group, None, timeout_ms)
            .await
    }

    /// Probe all members of `group` using an optional sanitized test URL.
    pub async fn probe_group_members_with_url(
        &self,
        group: &str,
        test_url: Option<&str>,
        timeout_ms: u32,
    ) -> Result<Vec<(String, Option<u32>, Option<String>)>> {
        self.probe_group_members_with_budget(
            group,
            test_url,
            timeout_ms,
            GROUP_PROBE_DEFAULT_DEADLINE,
        )
        .await
    }

    async fn probe_group_members_with_budget(
        &self,
        group: &str,
        test_url: Option<&str>,
        timeout_ms: u32,
        total_budget: Duration,
    ) -> Result<Vec<(String, Option<u32>, Option<String>)>> {
        let deadline = Instant::now() + total_budget;
        let per_member_cap = Duration::from_millis(timeout_ms.clamp(500, 15_000) as u64)
            .min(GROUP_PROBE_MEMBER_MAX_TIMEOUT);
        let effective_url = sanitize_delay_test_url(test_url);

        let batch_remaining = deadline.saturating_duration_since(Instant::now());
        if !batch_remaining.is_zero() {
            let enc = percent_encode_path_segment(group);
            let enc_url = percent_encode_query_value(effective_url);
            let batch_timeout = batch_remaining.min(per_member_cap + Duration::from_millis(1_000));
            let batch_query_ms = batch_timeout
                .as_millis()
                .min(per_member_cap.as_millis())
                .clamp(1, u32::MAX as u128) as u32;
            let url = format!(
                "{}/group/{enc}/delay?url={enc_url}&timeout={batch_query_ms}",
                self.ctrl_base_url
            );
            let resp = tokio::time::timeout(
                batch_timeout,
                self.http
                    .get(&url)
                    .bearer_auth(&self.ctrl_secret)
                    .timeout(batch_timeout)
                    .send(),
            )
            .await;

            if let Ok(Ok(r)) = resp
                && r.status().is_success()
                && let Ok(Ok(mut map)) = tokio::time::timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    r.json::<HashMap<String, u32>>(),
                )
                .await
            {
                if let Some((direct_key, delay)) = map
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("DIRECT"))
                    .map(|(k, &d)| (k.clone(), d))
                    && delay == 0
                    && should_use_direct_delay_fallback(effective_url)
                {
                    let eligible_fallbacks: Vec<&str> = DIRECT_DELAY_FALLBACK_URLS
                        .iter()
                        .copied()
                        .filter(|fb| !fb.eq_ignore_ascii_case(effective_url))
                        .collect();
                    for (idx, &fallback_url) in eligible_fallbacks.iter().enumerate() {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem < Duration::from_millis(200) || self.try_check_exited().is_some() {
                            break;
                        }
                        let urls_left = (eligible_fallbacks.len() - idx) as u32;
                        let share = rem / urls_left;
                        let fb_dur = (if share.is_zero() { rem } else { share })
                            .min(Duration::from_millis(DIRECT_FALLBACK_MAX_TIMEOUT_MS as u64))
                            .min(rem);
                        let fb_ms = mihomo_query_timeout_ms(fb_dur);
                        if let Ok(Ok(Some(rtt))) = tokio::time::timeout(
                            fb_dur,
                            self.probe_single_proxy_bounded(
                                &direct_key,
                                Some(fallback_url),
                                fb_ms,
                                fb_dur,
                            ),
                        )
                        .await
                        {
                            map.insert(direct_key, rtt);
                            break;
                        }
                    }
                }
                let mut out: Vec<(String, Option<u32>, Option<String>)> = map
                    .into_iter()
                    .filter(|(name, _)| !super::mihomo_config::is_hidden_internal_outbound(name))
                    .map(|(name, delay)| {
                        if delay > 0 {
                            (name, Some(delay), None)
                        } else {
                            (name, None, Some("timeout".to_string()))
                        }
                    })
                    .collect();
                out.sort_by(|a, b| a.0.cmp(&b.0));
                return Ok(out);
            }
        }

        // Fallback: enumerate group members and probe concurrently (bounded to 6 in-flight)
        // against the single shared `deadline`, returning completed partial results cleanly.
        let proxies_remaining = deadline.saturating_duration_since(Instant::now());
        if proxies_remaining.is_zero() {
            return Ok(Vec::new());
        }
        let snap = tokio::time::timeout(proxies_remaining, self.get_proxies())
            .await
            .map_err(|_| anyhow!("Mihomo GET /proxies timed out within probe deadline"))??;
        let members = snap
            .proxies
            .get(group)
            .and_then(|g| g.all.clone())
            .ok_or_else(|| anyhow!("Mihomo group '{group}' not found"))?;

        let mut out = Vec::with_capacity(members.len());
        let mut to_probe = Vec::with_capacity(members.len());
        for m in members {
            if super::mihomo_config::is_hidden_internal_outbound(&m) {
                continue;
            }
            if m.eq_ignore_ascii_case("DIRECT") || m.eq_ignore_ascii_case("REJECT") {
                out.push((m, Some(0), None));
            } else {
                to_probe.push(m);
            }
        }

        let mut pending = stream::iter(to_probe.into_iter().map(|member| async move {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let member_timeout = per_member_cap.min(remaining);
            let query_ms = member_timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
            let row = match tokio::time::timeout(
                member_timeout,
                self.probe_single_proxy_bounded(&member, Some(effective_url), query_ms, member_timeout),
            )
            .await
            {
                Ok(Ok(Some(rtt))) => (member, Some(rtt), None),
                Ok(Ok(None)) => (member, None, Some("timeout".to_string())),
                Ok(Err(e)) => (member, None, Some(e.to_string())),
                Err(_) => (member, None, Some("timeout".to_string())),
            };
            Some(row)
        }))
        .buffer_unordered(GROUP_PROBE_CONCURRENCY);

        let deadline_sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
        tokio::pin!(deadline_sleep);
        loop {
            tokio::select! {
                biased;
                _ = &mut deadline_sleep => {
                    break;
                }
                item = pending.next() => {
                    match item {
                        Some(Some(row)) => out.push(row),
                        Some(None) => {}
                        None => break,
                    }
                }
            }
        }

        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Fetch upload/download byte totals and bounded top-100 active connections via `GET /connections`.
    pub async fn get_connections(&self) -> Result<MihomoConnectionsSnapshot> {
        self.get_connections_with_limit(MAX_REPORTED_CONNECTIONS)
            .await
    }

    /// Fetch untruncated `(id, chains, upload, download)` counters across ALL active Mihomo
    /// connections via `GET /connections` for accurate downlink-blackhole detection.
    pub async fn get_connection_counters(&self) -> Result<Vec<MihomoConnectionCounter>> {
        let url = format!("{}/connections", self.ctrl_base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .context("Mihomo GET /connections (counters)")?;
        if !resp.status().is_success() {
            bail!(
                "Mihomo GET /connections (counters) returned HTTP {}",
                resp.status()
            );
        }
        let wire: MihomoConnCountersWire = resp
            .json()
            .await
            .context("parse Mihomo /connections counters JSON")?;
        Ok(wire
            .connections
            .unwrap_or_default()
            .into_iter()
            .map(|c| MihomoConnectionCounter {
                id: c.id,
                chains: c.chains,
                upload: c.upload,
                download: c.download,
            })
            .collect())
    }

    /// Fetch upload/download byte totals and up to `max_connections` active connections via `GET /connections`.
    pub async fn get_connections_with_limit(
        &self,
        max_connections: usize,
    ) -> Result<MihomoConnectionsSnapshot> {
        let url = format!("{}/connections", self.ctrl_base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.ctrl_secret)
            .send()
            .await
            .context("Mihomo GET /connections")?;
        if !resp.status().is_success() {
            bail!("Mihomo GET /connections returned HTTP {}", resp.status());
        }
        let wire: MihomoConnectionsWire = resp
            .json()
            .await
            .context("parse Mihomo /connections JSON")?;

        let raw_conns = wire.connections.unwrap_or_default();
        let limit = max_connections.max(1);
        let total_active = raw_conns.len() as u64;
        let truncated = raw_conns.len() > limit;
        let mut active_tcp = 0u64;
        let mut active_udp = 0u64;
        for c in &raw_conns {
            let net = c
                .metadata
                .as_ref()
                .map(|m| m.network.as_str())
                .unwrap_or("");
            if net.eq_ignore_ascii_case("udp") {
                active_udp += 1;
            } else {
                active_tcp += 1;
            }
        }

        let connections: Vec<LocalVpnLiveConnection> = raw_conns
            .into_iter()
            .take(limit)
            .map(|c| {
                let meta = c.metadata;
                let (
                    host,
                    dst_ip,
                    dst_port,
                    network,
                    process,
                    sniff_host,
                    source_ip,
                    source_port,
                    destination_port,
                    process_path,
                    conn_type,
                ) = match meta {
                    Some(m) => {
                        let port = match &m.destination_port {
                            Value::Number(n) => n.as_u64().unwrap_or(0) as u16,
                            Value::String(s) => s.parse::<u16>().unwrap_or(0),
                            _ => 0,
                        };
                        let dst_port_str = wire_port_to_opt_string(&m.destination_port);
                        let src_port_str = wire_port_to_opt_string(&m.source_port);
                        let proc_path_opt = non_empty_trimmed(m.process_path.clone());
                        let proc_name = if !m.process.is_empty() {
                            m.process
                        } else {
                            m.process_path
                        };
                        (
                            m.host,
                            m.destination_ip,
                            port,
                            m.network,
                            proc_name,
                            non_empty_trimmed(m.sniff_host),
                            non_empty_trimmed(m.source_ip),
                            src_port_str,
                            dst_port_str,
                            proc_path_opt,
                            non_empty_trimmed(m.conn_type),
                        )
                    }
                    None => (
                        String::new(),
                        String::new(),
                        0,
                        String::new(),
                        String::new(),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    ),
                };
                LocalVpnLiveConnection {
                    id: c.id,
                    host,
                    dst_ip,
                    dst_port,
                    network,
                    rule: c.rule,
                    rule_payload: c.rule_payload,
                    chains: c.chains,
                    upload: c.upload,
                    download: c.download,
                    start: c.start,
                    process,
                    sniff_host,
                    source_ip,
                    source_port,
                    destination_port,
                    process_path,
                    conn_type,
                }
            })
            .collect();

        Ok(MihomoConnectionsSnapshot {
            upload_total: wire.upload_total,
            download_total: wire.download_total,
            active_tcp,
            active_udp,
            total_active,
            truncated,
            connections,
        })
    }

    /// Close a specific active connection (`Some(id)`) or all connections (`None`).
    ///
    /// Explicit blank/whitespace IDs (`Some("")` / `Some("   ")`) are rejected fail-closed
    /// instead of silently coercing into close-all (`DELETE /connections`).
    pub async fn close_connection(&self, connection_id: Option<&str>) -> Result<()> {
        let url = match connection_id {
            Some(raw) => {
                let id = raw.trim();
                if id.is_empty() {
                    return Err(anyhow!("connection_id cannot be blank"));
                }
                format!(
                    "{}/connections/{}",
                    self.ctrl_base_url,
                    percent_encode_path_segment(id)
                )
            }
            None => format!("{}/connections", self.ctrl_base_url),
        };
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&self.ctrl_secret)
            .send()
            .await
            .context("Mihomo DELETE /connections")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo close_connection returned HTTP {status}: {body}");
        }
        Ok(())
    }

    /// Close a single active connection by ID (`DELETE /connections/{percent_encoded_id}`)
    /// with a bounded 2s timeout so confirmed downlink-blackhole failover closes ONLY the
    /// stalled `download == 0` flows without dropping healthy LAN/DIRECT connections.
    pub async fn close_connection_by_id(&self, id: &str) -> Result<()> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("connection_id cannot be blank"));
        }
        let url = format!(
            "{}/connections/{}",
            self.ctrl_base_url,
            percent_encode_path_segment(trimmed)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .with_context(|| format!("Mihomo DELETE /connections/{trimmed}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo close_connection_by_id({trimmed}) returned HTTP {status}: {body}");
        }
        Ok(())
    }

    /// Dedicated Fake-IP DNS cache flush (`POST /cache/fakeip/flush` ONLY; NEVER closes connections).
    pub async fn flush_fakeip_cache(&self) -> Result<()> {
        let url = format!("{}/cache/fakeip/flush", self.ctrl_base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .context("Mihomo POST /cache/fakeip/flush")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo flush_fakeip_cache returned HTTP {status}: {body}");
        }
        Ok(())
    }

    /// Refresh GeoIP/GeoSite databases in the running Mihomo core (`POST /configs/geo`,
    /// falling back to `POST /upgrade/geo` on 404/405 for newer Mihomo builds).
    pub async fn update_geodata(&self) -> Result<()> {
        let primary_url = format!("{}/configs/geo", self.ctrl_base_url);
        let resp = self
            .http
            .post(&primary_url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .context("Mihomo POST /configs/geo")?;
        if resp.status().is_success() {
            return Ok(());
        }
        if matches!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED
        ) {
            let fallback_url = format!("{}/upgrade/geo", self.ctrl_base_url);
            let fb_resp = self
                .http
                .post(&fallback_url)
                .bearer_auth(&self.ctrl_secret)
                .timeout(Duration::from_secs(60))
                .send()
                .await
                .context("Mihomo POST /upgrade/geo")?;
            if fb_resp.status().is_success() {
                return Ok(());
            }
            let status = fb_resp.status();
            let body = fb_resp.text().await.unwrap_or_default();
            bail!("Mihomo update_geodata (/upgrade/geo) returned HTTP {status}: {body}");
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("Mihomo update_geodata (/configs/geo) returned HTTP {status}: {body}");
    }

    /// Flush all stale active connections (`DELETE /connections`) and clear the
    /// Mihomo Fake-IP DNS cache (`POST /cache/fakeip/flush`) upon an OS network
    /// change (Wi-Fi <-> 5G roam) or sleep/wake event so client traffic recovers
    /// in <1 s instead of hanging on dead sockets.
    pub async fn flush_connections_on_roam(&self) -> Result<RoamFlushReport> {
        let mut report = RoamFlushReport::default();

        // 1. Immediately tear down all dead sockets bound to the previous uplink.
        let conn_url = format!("{}/connections", self.ctrl_base_url);
        let resp = self
            .http
            .delete(&conn_url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .context("Mihomo roam flush DELETE /connections")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo roam flush DELETE /connections returned HTTP {status}: {body}");
        }
        report.connections_closed = true;

        // 2. Best-effort Fake-IP / DNS cache flush (optional on non-fake-ip setups).
        let fakeip_url = format!("{}/cache/fakeip/flush", self.ctrl_base_url);
        match self
            .http
            .post(&fakeip_url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                report.fakeip_flushed = true;
            }
            Ok(r)
                if matches!(
                    r.status().as_u16(),
                    404 | 405 | 501
                ) =>
            {
                report.fakeip_unsupported = true;
            }
            Ok(r) => {
                tracing::debug!(
                    status = %r.status(),
                    "mihomo roam flush: POST /cache/fakeip/flush returned non-2xx"
                );
            }
            Err(e) => {
                tracing::debug!(%e, "mihomo roam flush: POST /cache/fakeip/flush failed");
            }
        }

        Ok(report)
    }

    /// Fetch active compiled rules from `GET /rules` as typed `{ type, payload, proxy, size }` entries.
    pub async fn get_rules(&self) -> Result<Vec<MihomoRuleEntry>> {
        let url = format!("{}/rules", self.ctrl_base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.ctrl_secret)
            .send()
            .await
            .context("Mihomo GET /rules")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo GET /rules returned HTTP {status}: {body}");
        }
        let wire: MihomoRulesWire = resp.json().await.context("parse Mihomo /rules JSON")?;
        Ok(wire.rules)
    }

    /// Fetch live rule-provider status from `GET /providers/rules` sorted deterministically by `name`.
    pub async fn get_rule_providers(&self) -> Result<Vec<MihomoRuleProviderEntry>> {
        let url = format!("{}/providers/rules", self.ctrl_base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.ctrl_secret)
            .send()
            .await
            .context("Mihomo GET /providers/rules")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo GET /providers/rules returned HTTP {status}: {body}");
        }
        let wire: MihomoRuleProvidersWire = resp
            .json()
            .await
            .context("parse Mihomo /providers/rules JSON")?;
        let mut out: Vec<MihomoRuleProviderEntry> = wire
            .providers
            .into_iter()
            .map(|(key, entry)| MihomoRuleProviderEntry {
                name: if entry.name.trim().is_empty() {
                    key
                } else {
                    entry.name
                },
                behavior: entry.behavior,
                format: entry.format,
                vehicle_type: entry.vehicle_type,
                rule_count: entry.rule_count,
                updated_at: entry.updated_at,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Force-refresh a named rule provider via `PUT /providers/rules/{url_encoded_name}`.
    pub async fn refresh_rule_provider(&self, name: &str) -> Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            bail!("rule provider name cannot be blank");
        }
        let enc = percent_encode_path_segment(trimmed);
        let url = format!("{}/providers/rules/{enc}", self.ctrl_base_url);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(&self.ctrl_secret)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("Mihomo PUT /providers/rules/{trimmed}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Mihomo refresh_rule_provider({trimmed}) returned HTTP {status}: {body}");
        }
        Ok(())
    }

    /// Record whether this managed Mihomo instance currently owns an OS TUN interface.
    /// Returns the previous value so callers can also detect hot-reload TUN -> non-TUN transitions.
    pub fn set_owns_tun(&self, owns: bool) -> bool {
        self.owns_tun
            .swap(owns, std::sync::atomic::Ordering::AcqRel)
    }

    pub fn owns_tun(&self) -> bool {
        self.owns_tun.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Update the active TUN DNS ownership/policy fingerprint (`None` when TUN is disabled) and
    /// flush the OS DNS resolver cache whenever activating TUN for the first time OR transitioning
    /// away from a previously active TUN DNS policy (e.g. `non-TUN -> TUN`,
    /// `Daily Fake-IP <-> GameOnly redir-host`, active Game Boost preset domain change, or
    /// `TUN -> non-TUN`, `P1-08`).
    ///
    /// Returns `true` if a DNS cache flush was triggered.
    pub async fn update_tun_dns_policy(&self, owns_tun: bool, dns_policy_key: Option<String>) -> bool {
        let prev_owns = self.set_owns_tun(owns_tun);
        let next_key = if owns_tun {
            dns_policy_key.or_else(|| Some("tun-default".to_string()))
        } else {
            None
        };
        let prev_key = {
            let mut guard = self
                .dns_policy_key
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *guard, next_key.clone())
        };
        let should_flush = prev_owns != owns_tun || prev_key != next_key;
        if should_flush {
            self.trigger_os_dns_flush().await;
        }
        should_flush
    }

    async fn trigger_os_dns_flush(&self) {
        #[cfg(test)]
        {
            self.test_dns_flush_counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        #[cfg(not(test))]
        {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_after_tun_stop).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn test_dns_flush_count(&self) -> usize {
        self.test_dns_flush_counter
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Gracefully terminate Mihomo (SIGTERM -> 3s wait -> hard kill) and reap child + log tasks.
    /// On Windows, flushes the OS DNS resolver cache after tearing down a TUN-owning child so
    /// stale Fake-IP (`198.18.x.x`) entries never linger after `TerminateProcess`.
    pub async fn stop_and_wait(&self) {
        {
            let mut guard = self
                .watchdog_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.stopped = true;
            guard.has_child = false;
            guard.callback = None;
        }
        if let Some(tx) = self
            .stop_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
        let watchdog = self.watchdog_task.lock().await.take();
        if let Some(task) = watchdog {
            let _ = task.await;
        }
        let tasks = std::mem::take(&mut *self.log_tasks.lock().await);
        for t in tasks {
            t.abort();
        }
        let had_policy = self
            .dns_policy_key
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .is_some();
        if self
            .owns_tun
            .swap(false, std::sync::atomic::Ordering::AcqRel)
            || had_policy
        {
            self.trigger_os_dns_flush().await;
        }
    }

    #[cfg(test)]
    pub(super) fn test_handle_for_controller(
        ctrl_port: u16,
        child: Option<Child>,
    ) -> MihomoRuntimeHandle {
        let http = meshharbor_node_core::http_client::builder_with(false)
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap();
        let started_at = Instant::now();
        let pid = child.as_ref().and_then(Child::id);
        let watchdog_state = Arc::new(std::sync::Mutex::new(WatchdogState {
            has_child: child.is_some(),
            exited: None,
            stopped: false,
            callback: None,
        }));
        let (exit_tx, exit_rx) = watch::channel(None);
        let (stop_tx, stop_rx) = oneshot::channel();
        let watchdog_task = child.map(|ch| {
            spawn_child_watchdog(
                ch,
                started_at,
                Arc::clone(&watchdog_state),
                exit_tx,
                stop_rx,
            )
        });
        MihomoRuntimeHandle {
            binary_path: PathBuf::new(),
            home_dir: PathBuf::new(),
            ctrl_base_url: format!("http://127.0.0.1:{ctrl_port}"),
            ctrl_port,
            ctrl_secret: "test-secret".to_string(),
            version_display: None,
            http,
            started_at,
            pid,
            watchdog_state,
            exit_rx,
            stop_tx: std::sync::Mutex::new(Some(stop_tx)),
            watchdog_task: Mutex::new(watchdog_task),
            log_tasks: Mutex::new(Vec::new()),
            owns_tun: std::sync::atomic::AtomicBool::new(false),
            dns_policy_key: std::sync::Mutex::new(None),
            #[cfg(test)]
            test_dns_flush_counter: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(target_os = "windows")]
            _win_job: None,
        }
    }

    /// Test helper creating a simulated live controller handle (`has_child = true`) so
    /// activation tests exercise the exact unconditional `check_liveness_for_activation()`
    /// production path (`R4 P1-02`).
    #[cfg(test)]
    pub(super) fn test_live_handle_for_controller(ctrl_port: u16) -> MihomoRuntimeHandle {
        let h = Self::test_handle_for_controller(ctrl_port, None);
        h.watchdog_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .has_child = true;
        h
    }

    /// Test helper marking this handle as unexpectedly exited (optionally firing any
    /// attached exit watchdog callback) to exercise post-publication exit detection (`P1-03`).
    #[cfg(test)]
    pub(super) fn test_mark_exited(&self, reason: &str, fire_callback: bool) {
        let ev = MihomoExitEvent {
            reason: reason.to_string(),
            exit_code: Some(1),
            pid: self.pid,
            uptime_ms: 1,
            unexpected: true,
        };
        let cb = {
            let mut wd = self.watchdog_state.lock().unwrap_or_else(|e| e.into_inner());
            wd.has_child = false;
            wd.exited = Some(ev.clone());
            if fire_callback {
                wd.callback.clone()
            } else {
                None
            }
        };
        if let Some(cb) = cb {
            cb(ev);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_handle_for_controller(ctrl_port: u16, child: Option<Child>) -> MihomoRuntimeHandle {
        MihomoRuntimeHandle::test_handle_for_controller(ctrl_port, child)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_pdeathsig_spawns_cleanly_and_try_check_exited_detects_exit() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 0.15; exit 7"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        configure_linux_pdeathsig(&mut cmd);

        let child = cmd
            .spawn()
            .expect("Linux PR_SET_PDEATHSIG pre_exec spawn must succeed");
        let handle = test_handle_for_controller(0, Some(child));

        assert!(
            handle.try_check_exited().is_none(),
            "running child must not report exited"
        );
        assert!(handle.is_alive().await);

        let deadline = Instant::now() + Duration::from_secs(3);
        let reason = loop {
            if let Some(msg) = handle.try_check_exited() {
                break msg;
            }
            assert!(
                Instant::now() < deadline,
                "try_check_exited did not detect child exit within 3s"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(
            reason.contains('7'),
            "exit reason should include exit code 7: {reason}"
        );
        // Subsequent checks stay deterministic and `is_alive()` reports false.
        assert_eq!(handle.try_check_exited().as_deref(), Some(reason.as_str()));
        assert!(!handle.is_alive().await);

        // Also verify validator path (`validate_mihomo_config`) applies `PR_SET_PDEATHSIG` cleanly.
        let tmp = tempfile::tempdir().unwrap();
        let ok_script = tmp.path().join("ok-validator.sh");
        std::fs::write(&ok_script, "#!/bin/sh\nexit 0\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&ok_script).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&ok_script, perms).unwrap();
        }
        let cfg = tmp.path().join("cfg.yaml");
        std::fs::write(&cfg, "mode: rule\n").unwrap();
        validate_mihomo_config(&ok_script, tmp.path(), &cfg)
            .await
            .expect("validate_mihomo_config with PR_SET_PDEATHSIG must succeed");
    }

    #[tokio::test]
    async fn close_connection_rejects_blank_id_without_hitting_controller() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let recorded_req = Arc::clone(&recorded_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if let Some(first_line) = req.lines().next() {
                        recorded_req.lock().await.push(first_line.to_string());
                    }
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });

        let handle = test_handle_for_controller(port, None);
        for blank in ["", "   ", "\t\n "] {
            let err = handle
                .close_connection(Some(blank))
                .await
                .expect_err("blank connection_id must be rejected");
            assert!(
                err.to_string().contains("connection_id cannot be blank"),
                "unexpected error: {err}"
            );
        }
        assert!(
            recorded.lock().await.is_empty(),
            "blank connection_id must NEVER issue DELETE /connections"
        );

        handle
            .close_connection(Some(" conn-77 "))
            .await
            .expect("non-blank id closes one connection");
        handle
            .close_connection_by_id("conn-88/a")
            .await
            .expect("close_connection_by_id percent-encodes and closes single connection");
        assert!(
            handle.close_connection_by_id("   ").await.is_err(),
            "close_connection_by_id must reject blank IDs"
        );
        handle
            .close_connection(None)
            .await
            .expect("None closes all connections");

        let reqs = recorded.lock().await.clone();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].starts_with("DELETE /connections/conn-77 "));
        assert!(reqs[1].starts_with("DELETE /connections/conn-88%2Fa "));
        assert!(reqs[2].starts_with("DELETE /connections "));
        srv.abort();
    }

    #[tokio::test]
    async fn probe_group_members_runs_bounded_concurrently_and_returns_partial_results_on_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let in_flight_srv = Arc::clone(&in_flight);
        let max_in_flight_srv = Arc::clone(&max_in_flight);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let in_flight_req = Arc::clone(&in_flight_srv);
                let max_in_flight_req = Arc::clone(&max_in_flight_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");

                    if path.starts_with("/group/") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if path == "/proxies" {
                        let body = json!({
                            "proxies": {
                                "Auto": {
                                    "name": "Auto",
                                    "type": "URLTest",
                                    "all": [
                                        "DIRECT",
                                        "slow-1",
                                        "slow-2",
                                        "fast-1",
                                        "fast-2",
                                        "slow-3",
                                        "fast-3",
                                        "slow-4",
                                        "fast-4",
                                        "slow-5"
                                    ]
                                }
                            }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if path.starts_with("/proxies/") && path.contains("/delay") {
                        let cur = in_flight_req.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight_req.fetch_max(cur, Ordering::SeqCst);

                        if path.contains("fast-") {
                            tokio::time::sleep(Duration::from_millis(35)).await;
                            in_flight_req.fetch_sub(1, Ordering::SeqCst);
                            let body = r#"{"delay":42}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            in_flight_req.fetch_sub(1, Ordering::SeqCst);
                            let _ = sock
                                .write_all(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let handle = test_handle_for_controller(port, None);
        let started = Instant::now();
        let results = handle
            .probe_group_members_with_budget("Auto", None, 5_000, Duration::from_millis(450))
            .await
            .expect("probe_group_members must return partial results cleanly on deadline");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "shared deadline must bound total runtime; elapsed={elapsed:?}"
        );
        let peak = max_in_flight.load(Ordering::SeqCst);
        assert!(
            peak >= 2,
            "members must be probed concurrently; peak_in_flight={peak}"
        );
        assert!(
            peak <= GROUP_PROBE_CONCURRENCY,
            "concurrency must stay bounded to <= {GROUP_PROBE_CONCURRENCY}; peak_in_flight={peak}"
        );

        let by_name: HashMap<&str, (Option<u32>, Option<&str>)> = results
            .iter()
            .map(|(n, rtt, err)| (n.as_str(), (*rtt, err.as_deref())))
            .collect();
        assert_eq!(by_name.get("DIRECT"), Some(&(Some(0), None)));
        for fast in ["fast-1", "fast-2", "fast-3", "fast-4"] {
            assert_eq!(
                by_name.get(fast),
                Some(&(Some(42), None)),
                "completed fast member {fast} must be preserved in partial results: {results:?}"
            );
        }
        srv.abort();
    }

    #[test]
    fn percent_encode_handles_utf8_emojis_and_spaces() {
        let enc = percent_encode_path_segment("🚀 节点选择");
        assert!(enc.starts_with("%F0%9F%9A%80%20"));
        assert!(!enc.contains(' '));
        assert_eq!(percent_encode_path_segment("abc-123_4.5~"), "abc-123_4.5~");
    }

    #[test]
    fn sanitize_delay_test_url_accepts_http_https_and_rejects_invalid_inputs() {
        assert_eq!(
            DEFAULT_DELAY_TEST_URL,
            "https://cp.cloudflare.com/generate_204"
        );
        assert_eq!(sanitize_delay_test_url(None), DEFAULT_DELAY_TEST_URL);
        assert_eq!(sanitize_delay_test_url(Some("")), DEFAULT_DELAY_TEST_URL);
        assert_eq!(sanitize_delay_test_url(Some("   \t ")), DEFAULT_DELAY_TEST_URL);
        assert_eq!(
            sanitize_delay_test_url(Some("  https://cp.cloudflare.com/generate_204  ")),
            "https://cp.cloudflare.com/generate_204"
        );
        assert_eq!(
            sanitize_delay_test_url(Some("https://www.gstatic.com/generate_204")),
            "https://www.gstatic.com/generate_204"
        );
        assert_eq!(
            sanitize_delay_test_url(Some("ftp://example.com/204")),
            DEFAULT_DELAY_TEST_URL
        );
        assert_eq!(
            sanitize_delay_test_url(Some("javascript:alert(1)")),
            DEFAULT_DELAY_TEST_URL
        );
        assert_eq!(
            sanitize_delay_test_url(Some("http://")),
            DEFAULT_DELAY_TEST_URL
        );
        assert_eq!(
            sanitize_delay_test_url(Some("http:///generate_204")),
            DEFAULT_DELAY_TEST_URL
        );
        assert_eq!(
            sanitize_delay_test_url(Some("http://example.com/with space")),
            DEFAULT_DELAY_TEST_URL
        );
        assert_eq!(
            sanitize_delay_test_url(Some("http://example.com/\nfoo")),
            DEFAULT_DELAY_TEST_URL
        );
        let too_long = format!("http://example.com/{}", "a".repeat(500));
        assert!(too_long.len() > 512);
        assert_eq!(sanitize_delay_test_url(Some(&too_long)), DEFAULT_DELAY_TEST_URL);
        let exact_limit = format!("http://a.co/{}", "b".repeat(512 - "http://a.co/".len()));
        assert_eq!(exact_limit.len(), 512);
        assert_eq!(sanitize_delay_test_url(Some(&exact_limit)), exact_limit);
    }

    #[tokio::test]
    async fn probe_proxy_delay_handles_success_timeout_zero_error_custom_url_and_clamping() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let recorded_req = Arc::clone(&recorded_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    recorded_req.lock().await.push(path.clone());

                    let resp = if path.starts_with("/proxies/ok-node/delay") {
                        let body = r#"{"delay":38}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path.starts_with("/proxies/zero-node/delay") {
                        let body = r#"{"delay":0}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path.starts_with("/proxies/t408/delay") {
                        "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if path.starts_with("/proxies/t503/delay") {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if path.starts_with("/proxies/t504/delay") {
                        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found".to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let handle = test_handle_for_controller(port, None);
        // Default URL (HTTPS Cloudflare 204) + lower-bound clamping (10 -> 500)
        assert_eq!(
            handle.probe_proxy_delay("ok-node", None, 10).await.unwrap(),
            Some(38)
        );
        // Custom URL + upper-bound clamping (99_999 -> 15_000)
        assert_eq!(
            handle
                .probe_proxy_delay("ok-node", Some("http://example.org/204"), 99_999)
                .await
                .unwrap(),
            Some(38)
        );
        // Invalid custom URL falls back to default Cloudflare URL
        assert_eq!(
            handle
                .probe_proxy_delay("ok-node", Some("ftp://bad.invalid"), 5_000)
                .await
                .unwrap(),
            Some(38)
        );
        // delay == 0 and 408/503/504 map cleanly to Ok(None)
        assert_eq!(
            handle
                .probe_proxy_delay("zero-node", None, 5_000)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            handle.probe_proxy_delay("t408", None, 5_000).await.unwrap(),
            None
        );
        assert_eq!(
            handle.probe_proxy_delay("t503", None, 5_000).await.unwrap(),
            None
        );
        assert_eq!(
            handle.probe_proxy_delay("t504", None, 5_000).await.unwrap(),
            None
        );
        // Real HTTP error (404) surfaces as Err
        assert!(
            handle
                .probe_proxy_delay("missing-node", None, 5_000)
                .await
                .is_err()
        );

        let paths = recorded.lock().await.clone();
        let default_enc = percent_encode_query_value(DEFAULT_DELAY_TEST_URL);
        let custom_enc = percent_encode_query_value("http://example.org/204");
        assert!(
            paths[0].contains(&format!("url={default_enc}&timeout=500")),
            "unexpected first query: {}",
            paths[0]
        );
        assert!(
            paths[1].contains(&format!("url={custom_enc}&timeout=15000")),
            "unexpected custom query: {}",
            paths[1]
        );
        assert!(
            paths[2].contains(&format!("url={default_enc}&timeout=5000")),
            "invalid url must fall back to default: {}",
            paths[2]
        );
        srv.abort();
    }

    #[test]
    fn mihomo_proxies_snapshot_converts_to_localapi_groups_schema() {
        let mut map = HashMap::new();
        map.insert(
            "🚀 节点选择".to_string(),
            MihomoProxyEntry {
                name: "🚀 节点选择".into(),
                kind: "Selector".into(),
                now: Some("HK-01".into()),
                all: Some(vec!["♻️ 自动选择".into(), "HK-01".into(), "DIRECT".into()]),
                history: vec![],
            },
        );
        map.insert(
            "HK-01".to_string(),
            MihomoProxyEntry {
                name: "HK-01".into(),
                kind: "Socks5".into(),
                now: None,
                all: None,
                history: vec![MihomoDelayHistory { delay: 37 }],
            },
        );
        let snap = MihomoProxiesSnapshot { proxies: map };
        let val = snap.to_localapi_groups_json(&["🚀 节点选择".into()]);
        let groups = val["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], "🚀 节点选择");
        assert_eq!(groups[0]["type"], "select");
        assert_eq!(groups[0]["selected"], "HK-01");
        assert_eq!(groups[0]["members"][1]["name"], "HK-01");
        assert_eq!(groups[0]["members"][1]["rtt_ms"], 37);
    }

    #[tokio::test]
    async fn real_mihomo_child_lifecycle_controller_api_and_clean_stop_when_present() {
        let gz_path = Path::new(
            "/mnt/c/Users/jesus/.agent-work/runtime/vpn-cores-v1.19.32/mihomo-itachi-v1.19.32-linux-amd64.gz",
        );
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) || !gz_path.is_file() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("mihomo");
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();

        let gz_bytes = std::fs::read(gz_path).unwrap();
        let mut dec = flate2::read::GzDecoder::new(&gz_bytes[..]);
        let mut out = std::fs::File::create(&bin_path).unwrap();
        std::io::copy(&mut dec, &mut out).unwrap();
        drop(out);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&bin_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&bin_path, perms).unwrap();
        }

        // Allocate ephemeral ports for mixed-port and external-controller.
        let mixed_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let ctrl_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let ctrl_secret = "test-ctrl-secret-123".to_string();

        let topo = meshharbor_vpn_core::topology::VpnTopologySnapshot {
            tenant_id: "t-live".into(),
            visible_exits: vec![meshharbor_vpn_core::topology::VpnExitNodeInfo {
                node_id: "exit-hk-live".into(),
                name: "HK-Live-01".into(),
                overlay_ip: "100.64.0.10".into(),
                flow_port: 18443,
                region_code: "HK".into(),
                region_label: None,
                online: true,
                rtt_ms: Some(25),
                supports_ipv6: false,
                direct_endpoints: vec![],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: Default::default(),
            exit_transit_policies: Default::default(),
            user_vpn_token: [0x22u8; 32],
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: Some("CN".into()),
        };

        let rendered = super::super::mihomo_config::render_mihomo_config(
            &super::super::mihomo_config::MihomoConfigInput {
                gateway_mode: "proxy",
                route_mode: "rule",
                listen_port: mixed_port,
                redir_port: super::super::mihomo_config::DEFAULT_REDIR_PORT,
                tproxy_port: super::super::mihomo_config::DEFAULT_TPROXY_PORT,
                dns_port: 1053,
                routing_mark: None,
                allow_lan: false,
                ipv6_policy: "prefer_ipv4",
                cn_bypass: true,
                adblock_enabled: false,
                template_preset: "xboard",
                custom_rules: &[],
                topology: Some(&topo),
                subscription_profile: None,
                template: None,
                bridge_port: 49999,
                bridge_secret: "bridge-secret",
                ctrl_port,
                ctrl_secret: &ctrl_secret,
                extra_exclude_ips: &[],
            },
        );
        assert!(rendered.tls_fallback_enabled);

        // Pre-seed valid local rule-provider cache files under `home_dir/ruleset/*.yaml`
        // matching each provider's declared behavior so Mihomo loads all 50 canonical
        // XBoard rule-providers deterministically from disk without touching GitHub in CI.
        let ruleset_dir = home_dir.join("ruleset");
        std::fs::create_dir_all(&ruleset_dir).unwrap();
        if let Some(obj) = super::super::mihomo_config::default_xboard_rule_providers().as_object()
        {
            for (_name, spec) in obj {
                if let Some(rel_path) = spec.get("path").and_then(|v| v.as_str()) {
                    let clean_rel = rel_path.trim_start_matches("./");
                    let dest = home_dir.join(clean_rel);
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent).unwrap();
                    }
                    let behavior = spec
                        .get("behavior")
                        .and_then(|v| v.as_str())
                        .unwrap_or("classical");
                    let body = match behavior {
                        "domain" => "payload:\n  - '+.example.invalid'\n",
                        "ipcidr" => "payload:\n  - '198.51.100.0/24'\n",
                        _ => "payload:\n  - DOMAIN-SUFFIX,example.invalid\n",
                    };
                    std::fs::write(&dest, body).unwrap();
                }
            }
        }

        let cfg_path = home_dir.join("config.yaml");
        std::fs::write(&cfg_path, &rendered.yaml).unwrap();

        let handle = MihomoRuntimeHandle::start(
            bin_path,
            home_dir,
            cfg_path.clone(),
            ctrl_port,
            ctrl_secret,
        )
        .await
        .expect("real custom Mihomo must start and answer /version");
        assert!(handle.is_alive().await);
        assert!(
            handle
                .version_display()
                .unwrap_or("")
                .contains("v1.19.32"),
            "unexpected version: {:?}",
            handle.version_display()
        );

        let proxies = handle.get_proxies().await.expect("GET /proxies");
        assert!(proxies.proxies.contains_key("🚀 节点选择"));
        assert!(proxies.proxies.contains_key("🐟 漏网之鱼"));
        assert!(proxies.proxies.contains_key("HK-Live-01"));

        handle
            .select_proxy("🚀 节点选择", "HK-Live-01")
            .await
            .expect("PUT /proxies/{group}");
        let proxies_after = handle.get_proxies().await.unwrap();
        assert_eq!(
            proxies_after.proxies["🚀 节点选择"].now.as_deref(),
            Some("HK-Live-01")
        );

        handle.set_mode("global").await.expect("PATCH /configs");
        handle
            .reload_config(&cfg_path)
            .await
            .expect("PUT /configs?force=true");
        let conns = handle.get_connections().await.expect("GET /connections");
        assert_eq!(conns.connections.len(), 0);
        handle
            .close_connection(None)
            .await
            .expect("DELETE /connections");
        let rules = handle.get_rules().await.expect("GET /rules");
        assert!(!rules.is_empty());
        assert!(
            rules
                .iter()
                .any(|r| r.rule_type.eq_ignore_ascii_case("Match") && r.proxy == "🐟 漏网之鱼"),
            "expected terminal MATCH rule targeting 🐟 漏网之鱼"
        );
        let providers = handle
            .get_rule_providers()
            .await
            .expect("GET /providers/rules");
        assert_eq!(
            providers.len(),
            50,
            "expected all 50 canonical XBoard rule-providers in live Mihomo"
        );
        assert!(
            providers.iter().all(|p| p.rule_count >= 1),
            "every pre-seeded canonical rule-provider must load >= 1 rule in live Mihomo: {providers:?}"
        );

        handle.stop_and_wait().await;
        assert!(!handle.is_alive().await);
    }

    #[tokio::test]
    async fn rules_and_rule_providers_api_parses_typed_entries_and_refreshes_encoded_names() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let recorded_req = Arc::clone(&recorded_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    recorded_req.lock().await.push(first_line.clone());

                    let resp = if first_line.starts_with("GET /rules ") {
                        let body = json!({
                            "rules": [
                                {
                                    "index": 0,
                                    "type": "DomainSuffix",
                                    "payload": "itachi.fans",
                                    "proxy": "DIRECT",
                                    "size": -1
                                },
                                {
                                    "index": 1,
                                    "type": "RuleSet",
                                    "payload": "rs-openai",
                                    "proxy": "OpenAI · ChatGPT",
                                    "size": 23
                                }
                            ]
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if first_line.starts_with("GET /providers/rules ") {
                        let body = json!({
                            "providers": {
                                "rs-openai": {
                                    "name": "rs-openai",
                                    "behavior": "Domain",
                                    "format": "YamlRule",
                                    "vehicleType": "HTTP",
                                    "ruleCount": 23,
                                    "updatedAt": "2026-12-16T08:00:00Z"
                                },
                                "cncidr": {
                                    "behavior": "IPCIDR",
                                    "format": "YamlRule",
                                    "vehicleType": "HTTP",
                                    "ruleCount": 4812,
                                    "updatedAt": "2026-12-16T07:55:00Z"
                                }
                            }
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if first_line.starts_with("PUT /providers/rules/rs-openai ")
                        || first_line.starts_with("PUT /providers/rules/my%20set%20%F0%9F%9B%A1 ")
                    {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                            .to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let handle = test_handle_for_controller(port, None);

        // 1. GET /rules -> typed `{ type, payload, proxy, size }`
        let rules = handle.get_rules().await.unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].rule_type, "DomainSuffix");
        assert_eq!(rules[0].payload, "itachi.fans");
        assert_eq!(rules[0].proxy, "DIRECT");
        assert_eq!(rules[0].size, -1);
        assert_eq!(rules[0].to_rule_string(), "DOMAIN-SUFFIX,itachi.fans,DIRECT");
        assert_eq!(rules[1].rule_type, "RuleSet");
        assert_eq!(rules[1].payload, "rs-openai");
        assert_eq!(rules[1].size, 23);
        assert_eq!(
            rules[1].to_rule_string(),
            "RULE-SET,rs-openai,OpenAI · ChatGPT"
        );
        let serialized_rule = serde_json::to_value(&rules[1]).unwrap();
        assert_eq!(serialized_rule["type"], "RuleSet");
        assert_eq!(serialized_rule["size"], 23);

        // 2. GET /providers/rules -> deterministically sorted `{ name, behavior, format, vehicle_type, rule_count, updated_at }`
        let providers = handle.get_rule_providers().await.unwrap();
        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0].name, "cncidr");
        assert_eq!(providers[0].behavior, "IPCIDR");
        assert_eq!(providers[0].vehicle_type, "HTTP");
        assert_eq!(providers[0].rule_count, 4812);
        assert_eq!(providers[1].name, "rs-openai");
        assert_eq!(providers[1].rule_count, 23);
        let serialized_prov = serde_json::to_value(&providers[1]).unwrap();
        assert_eq!(serialized_prov["vehicle_type"], "HTTP");
        assert_eq!(serialized_prov["rule_count"], 23);
        assert_eq!(serialized_prov["updated_at"], "2026-12-16T08:00:00Z");

        // 3. PUT /providers/rules/{encoded}
        handle.refresh_rule_provider("rs-openai").await.unwrap();
        handle.refresh_rule_provider("my set 🛡").await.unwrap();
        assert!(handle.refresh_rule_provider("   ").await.is_err());
        assert!(handle.refresh_rule_provider("missing-set").await.is_err());

        let reqs = recorded.lock().await.clone();
        assert!(reqs.iter().any(|r| r.starts_with("PUT /providers/rules/rs-openai ")));
        assert!(reqs
            .iter()
            .any(|r| r.starts_with("PUT /providers/rules/my%20set%20%F0%9F%9B%A1 ")));
        srv.abort();
    }

    #[tokio::test]
    async fn direct_delay_probe_retries_cn_fallbacks_only_for_non_local_urls() {
        for local in [
            "http://127.0.0.1/generate_204",
            "http://[::1]:8080/generate_204",
            "http://[::ffff:127.0.0.1]/generate_204",
            "http://[::ffff:127.0.0.1]:8080/generate_204",
            "http://[::ffff:7f00:1]/generate_204",
            "https://localhost/generate_204",
            "http://probe.mesh.test/generate_204",
            "https://host.local/generate_204",
            "http://bad.invalid/generate_204",
        ] {
            assert!(
                !should_use_direct_delay_fallback(local),
                "fallback must be disabled for local/test URL: {local}"
            );
        }
        assert!(should_use_direct_delay_fallback(DEFAULT_DELAY_TEST_URL));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded);
        let miui_enc = percent_encode_query_value("http://connect.rom.miui.com/generate_204");
        let apple_enc =
            percent_encode_query_value("https://www.apple.com/library/test/success.html");
        let miui_enc_srv = miui_enc.clone();
        let apple_enc_srv = apple_enc.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let recorded_req = Arc::clone(&recorded_srv);
                let miui_enc_req = miui_enc_srv.clone();
                let apple_enc_req = apple_enc_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    recorded_req.lock().await.push(path.clone());

                    let resp = if path.starts_with("/proxies/DIRECT/delay")
                        && path.contains(&apple_enc_req)
                    {
                        let body = r#"{"delay":23}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if path.starts_with("/proxies/DIRECT/delay")
                        && path.contains(&miui_enc_req)
                    {
                        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 11\r\nConnection: close\r\n\r\nempty reply"
                            .to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let handle = test_handle_for_controller(port, None);

        // 1. DIRECT with default Cloudflare URL fails -> tries MIUI (504) -> succeeds on Apple (23ms).
        let rtt = handle
            .probe_proxy_delay("DIRECT", None, 5_000)
            .await
            .expect("DIRECT fallback must succeed on Apple URL");
        assert_eq!(rtt, Some(23));

        // 2. DIRECT with loopback URL fails -> MUST NOT call external fallback URLs.
        recorded.lock().await.clear();
        let loopback_res = handle
            .probe_proxy_delay("DIRECT", Some("http://127.0.0.1:9999/generate_204"), 5_000)
            .await;
        assert!(loopback_res.is_err());
        assert_eq!(
            recorded.lock().await.len(),
            1,
            "loopback DIRECT probe must issue strictly 1 request with no external fallback"
        );

        // 2b. DIRECT with IPv4-mapped IPv6 loopback URL fails -> MUST NOT call external fallbacks.
        recorded.lock().await.clear();
        let mapped_loopback_res = handle
            .probe_proxy_delay(
                "DIRECT",
                Some("http://[::ffff:127.0.0.1]:9999/generate_204"),
                5_000,
            )
            .await;
        assert!(mapped_loopback_res.is_err());
        assert_eq!(
            recorded.lock().await.len(),
            1,
            "IPv4-mapped IPv6 loopback DIRECT probe must issue strictly 1 request with no external fallback"
        );

        // 3. Non-DIRECT proxy with default Cloudflare URL fails -> MUST NOT call CN fallbacks.
        recorded.lock().await.clear();
        let proxy_res = handle.probe_proxy_delay("hk-exit", None, 5_000).await;
        assert!(proxy_res.is_err());
        assert_eq!(
            recorded.lock().await.len(),
            1,
            "non-DIRECT proxy probe must never retry CN fallback URLs"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn direct_delay_probe_shares_single_deadline_when_primary_stalls() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded);
        let apple_enc =
            percent_encode_query_value("https://www.apple.com/library/test/success.html");
        let apple_enc_srv = apple_enc.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let recorded_req = Arc::clone(&recorded_srv);
                let apple_enc_req = apple_enc_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    recorded_req.lock().await.push(path.clone());

                    if path.starts_with("/proxies/DIRECT/delay") && path.contains(&apple_enc_req) {
                        let body = r#"{"delay":19}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        // Simulate stalled primary Cloudflare and stalled MIUI fallback!
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                });
            }
        });

        let handle = test_handle_for_controller(port, None);
        let started = Instant::now();
        let rtt = handle
            .probe_proxy_delay("DIRECT", None, 2_400)
            .await
            .expect("DIRECT fallback must succeed on Apple within shared deadline");
        let elapsed = started.elapsed();

        assert_eq!(rtt, Some(19));
        assert!(
            elapsed < Duration::from_millis(2_400),
            "DIRECT delay probe with stalled primary+MIUI exceeded 2.4s shared deadline: elapsed={elapsed:?}"
        );

        let reqs = recorded.lock().await.clone();
        assert_eq!(reqs.len(), 3, "expected primary + MIUI + Apple attempts: {reqs:?}");
        // Verify primary query timeout was capped at <= 1200ms minus controller HTTP overhead.
        let primary_timeout_ms: u32 = reqs[0]
            .split("timeout=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .and_then(|s| s.parse().ok())
            .expect("primary request must carry timeout query param");
        assert!(
            primary_timeout_ms < 1_200,
            "primary timeout query param must subtract HTTP overhead below 1200ms cap, got {primary_timeout_ms}"
        );

        srv.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn proactive_child_wait_watchdog_detects_unexpected_exit_and_fires_callback() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();
        let cfg_file = home_dir.join("config.yaml");
        std::fs::write(&cfg_file, "mixed-port: 0\n").unwrap();
        let trigger = tmp.path().join("die.now");
        let fake_bin = tmp.path().join("fake-mihomo-wd.sh");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then exit 0; fi\nwhile [ ! -f \"{}\" ]; do sleep 0.01; done\nexit 17\n",
            trigger.display()
        );
        std::fs::write(&fake_bin, script).unwrap();
        let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms).unwrap();

        let ctrl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_port = ctrl_listener.local_addr().unwrap().port();
        let ctrl_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ctrl_listener.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let body = if path.starts_with("/proxies") {
                    r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#
                } else {
                    r#"{"version":"v-wd","meta":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let (cb_tx, cb_rx) = oneshot::channel::<MihomoExitEvent>();
        let cb_tx = Arc::new(std::sync::Mutex::new(Some(cb_tx)));
        let cb: MihomoExitCallback = Arc::new(move |ev| {
            if let Some(tx) = cb_tx.lock().unwrap().take() {
                let _ = tx.send(ev);
            }
        });

        let handle = MihomoRuntimeHandle::start_with_exit_callback(
            fake_bin,
            home_dir,
            cfg_file,
            ctrl_port,
            "secret-wd".into(),
            Some(cb),
        )
        .await
        .expect("watchdog handle must start");
        let mut watch_rx = handle.subscribe_exit();
        assert!(handle.is_alive().await);
        assert!(watch_rx.borrow().is_none());

        // Trigger crash WITHOUT calling try_check_exited() or is_alive():
        // the background child.wait() watchdog must proactively detect exit and
        // fire BOTH the callback and the watch channel!
        std::fs::write(&trigger, b"crash").unwrap();

        let ev = tokio::time::timeout(Duration::from_secs(2), cb_rx)
            .await
            .expect("watchdog callback must fire proactively")
            .unwrap();
        assert!(ev.unexpected);
        assert_eq!(ev.exit_code, Some(17));
        assert!(ev.reason.contains("Mihomo exited unexpectedly"));

        tokio::time::timeout(Duration::from_secs(1), watch_rx.changed())
            .await
            .expect("exit watch channel must notify")
            .unwrap();
        assert_eq!(watch_rx.borrow().as_ref().unwrap().exit_code, Some(17));
        assert!(!handle.is_alive().await);
        assert!(handle.try_check_exited().is_some());

        ctrl_srv.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn intentional_stop_and_wait_does_not_fire_unexpected_exit_callback() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(&home_dir).unwrap();
        let cfg_file = home_dir.join("config.yaml");
        std::fs::write(&cfg_file, "mixed-port: 0\n").unwrap();
        let fake_bin = tmp.path().join("fake-mihomo-clean.sh");
        std::fs::write(
            &fake_bin,
            "#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then exit 0; fi\nexec sleep 30\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms).unwrap();

        let ctrl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_port = ctrl_listener.local_addr().unwrap().port();
        let ctrl_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ctrl_listener.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let body = if path.starts_with("/proxies") {
                    r#"{"proxies":{"DIRECT":{"name":"DIRECT","type":"Direct"}}}"#
                } else {
                    r#"{"version":"v-clean","meta":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fired_cb = Arc::clone(&fired);
        let handle = MihomoRuntimeHandle::start_with_exit_callback(
            fake_bin,
            home_dir,
            cfg_file,
            ctrl_port,
            "secret-clean".into(),
            Some(Arc::new(move |_| {
                fired_cb.store(true, std::sync::atomic::Ordering::SeqCst);
            })),
        )
        .await
        .unwrap();

        handle.stop_and_wait().await;
        assert!(
            !fired.load(std::sync::atomic::Ordering::SeqCst),
            "intentional stop_and_wait must never trigger unexpected-exit callback"
        );
        assert!(handle.try_check_exited().is_none());
        assert!(!handle.is_alive().await);

        ctrl_srv.abort();
    }

    #[tokio::test]
    async fn flush_connections_on_roam_closes_connections_and_flushes_fakeip_cache() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen);
        let return_404_fakeip = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_srv = Arc::clone(&return_404_fakeip);

        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                seen_srv.lock().await.push(first_line.clone());

                let status = if first_line.starts_with("POST /cache/fakeip/flush ")
                    && flag_srv.load(std::sync::atomic::Ordering::SeqCst)
                {
                    "404 Not Found"
                } else {
                    "204 No Content"
                };
                let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let handle = test_handle_for_controller(port, None);
        let r1 = handle
            .flush_connections_on_roam()
            .await
            .expect("roam flush should succeed");
        assert!(r1.connections_closed);
        assert!(r1.fakeip_flushed);
        assert!(!r1.fakeip_unsupported);

        return_404_fakeip.store(true, std::sync::atomic::Ordering::SeqCst);
        let r2 = handle
            .flush_connections_on_roam()
            .await
            .expect("404 on optional fakeip flush must remain non-fatal");
        assert!(r2.connections_closed);
        assert!(!r2.fakeip_flushed);
        assert!(r2.fakeip_unsupported);

        let reqs = seen.lock().await.clone();
        assert!(reqs[0].starts_with("DELETE /connections "));
        assert!(reqs[1].starts_with("POST /cache/fakeip/flush "));
        assert!(reqs[2].starts_with("DELETE /connections "));
        assert!(reqs[3].starts_with("POST /cache/fakeip/flush "));

        srv.abort();
    }

    #[test]
    fn mihomo_proxies_snapshot_exposes_global_group() {
        let mut map = HashMap::new();
        map.insert(
            "GLOBAL".to_string(),
            MihomoProxyEntry {
                name: "GLOBAL".into(),
                kind: "Selector".into(),
                now: Some("DIRECT".into()),
                all: Some(vec!["DIRECT".into(), "HK-01".into()]),
                history: vec![],
            },
        );
        map.insert(
            "🚀 节点选择".to_string(),
            MihomoProxyEntry {
                name: "🚀 节点选择".into(),
                kind: "Selector".into(),
                now: Some("HK-01".into()),
                all: Some(vec!["HK-01".into(), "DIRECT".into()]),
                history: vec![],
            },
        );
        let snap = MihomoProxiesSnapshot { proxies: map };
        let val = snap.to_localapi_groups_json(&["🚀 节点选择".into()]);
        let groups = val["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["name"], "🚀 节点选择");
        assert_eq!(groups[1]["name"], "GLOBAL");
    }

    #[tokio::test]
    async fn connections_reports_truncation_total_active_and_full_metadata() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = json!({
                    "uploadTotal": 1000,
                    "downloadTotal": 2000,
                    "connections": [
                        {
                            "id": "c1",
                            "upload": 10,
                            "download": 20,
                            "start": "2026-12-25T00:00:00Z",
                            "chains": ["HK-01", "🚀 节点选择"],
                            "rule": "DOMAIN-SUFFIX",
                            "rulePayload": "example.com",
                            "metadata": {
                                "network": "tcp",
                                "type": "HTTP Connect",
                                "sourceIP": "127.0.0.1",
                                "sourcePort": "54321",
                                "host": "example.com",
                                "sniffHost": "sniff.example.com",
                                "destinationIP": "93.184.216.34",
                                "destinationPort": "443",
                                "process": "curl",
                                "processPath": "/usr/bin/curl"
                            }
                        },
                        {
                            "id": "c2",
                            "upload": 1,
                            "download": 2,
                            "start": "2026-12-25T00:00:01Z",
                            "chains": ["DIRECT"],
                            "rule": "MATCH",
                            "rulePayload": "",
                            "metadata": {
                                "network": "udp",
                                "type": "Socks5",
                                "sourceIP": "127.0.0.1",
                                "sourcePort": 54322,
                                "host": "",
                                "destinationIP": "8.8.8.8",
                                "destinationPort": 53
                            }
                        }
                    ]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let handle = test_handle_for_controller(port, None);
        let snap = handle.get_connections_with_limit(1).await.unwrap();
        assert_eq!(snap.total_active, 2);
        assert!(snap.truncated);
        assert_eq!(snap.active_tcp, 1);
        assert_eq!(snap.active_udp, 1);
        assert_eq!(snap.connections.len(), 1);
        let c = &snap.connections[0];
        assert_eq!(c.sniff_host.as_deref(), Some("sniff.example.com"));
        assert_eq!(c.source_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(c.source_port.as_deref(), Some("54321"));
        assert_eq!(c.destination_port.as_deref(), Some("443"));
        assert_eq!(c.process_path.as_deref(), Some("/usr/bin/curl"));
        assert_eq!(c.conn_type.as_deref(), Some("HTTP Connect"));
        srv.abort();
    }

    #[tokio::test]
    async fn dedicated_flush_fakeip_and_update_geodata_endpoints_behave_cleanly() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen);
        let use_upgrade_geo = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_srv = Arc::clone(&use_upgrade_geo);

        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                seen_srv.lock().await.push(first_line.clone());

                let status = if first_line.starts_with("POST /configs/geo ")
                    && flag_srv.load(std::sync::atomic::Ordering::SeqCst)
                {
                    "404 Not Found"
                } else {
                    "204 No Content"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let handle = test_handle_for_controller(port, None);
        handle.flush_fakeip_cache().await.unwrap();
        handle.update_geodata().await.unwrap();

        use_upgrade_geo.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.update_geodata().await.unwrap();

        let reqs = seen.lock().await.clone();
        assert_eq!(reqs.len(), 4);
        assert!(reqs[0].starts_with("POST /cache/fakeip/flush "));
        assert!(!reqs.iter().any(|r| r.starts_with("DELETE /connections")));
        assert!(reqs[1].starts_with("POST /configs/geo "));
        assert!(reqs[2].starts_with("POST /configs/geo "));
        assert!(reqs[3].starts_with("POST /upgrade/geo "));
        srv.abort();
    }

    #[test]
    fn filters_hidden_game_accel_outbound_and_redacts_validation_secrets() {
        let mut snap = MihomoProxiesSnapshot::default();
        snap.proxies.insert(
            "GLOBAL".into(),
            MihomoProxyEntry {
                name: "GLOBAL".into(),
                kind: "Selector".into(),
                now: Some(super::super::mihomo_config::HIDDEN_GAME_ACCEL_OUTBOUND.into()),
                all: Some(vec![
                    "JP-Tokyo-01".into(),
                    super::super::mihomo_config::HIDDEN_GAME_ACCEL_OUTBOUND.into(),
                    "DIRECT".into(),
                ]),
                history: Vec::new(),
            },
        );
        snap.proxies.insert(
            "JP-Tokyo-01".into(),
            MihomoProxyEntry {
                name: "JP-Tokyo-01".into(),
                kind: "Shadowsocks".into(),
                now: None,
                all: None,
                history: vec![MihomoDelayHistory { delay: 35 }],
            },
        );
        snap.proxies.insert(
            super::super::mihomo_config::HIDDEN_GAME_ACCEL_OUTBOUND.into(),
            MihomoProxyEntry {
                name: super::super::mihomo_config::HIDDEN_GAME_ACCEL_OUTBOUND.into(),
                kind: "Socks5".into(),
                now: None,
                all: None,
                history: Vec::new(),
            },
        );
        let projected = snap.to_localapi_groups_json(&["GLOBAL".to_string()]);
        let raw = projected.to_string();
        assert!(
            !raw.contains(super::super::mihomo_config::HIDDEN_GAME_ACCEL_OUTBOUND),
            "hidden outbound must never leak into projected LocalAPI JSON: {raw}"
        );
        assert!(raw.contains("JP-Tokyo-01"));
        assert!(projected["groups"][0]["selected"].is_null());

        let leak = "error parsing proxy\n  username: \"mhg-deadbeef01020304\"\n  password: \"topsecret\"\nok line";
        let clean = redact_mihomo_validation_snippet(leak);
        assert!(!clean.contains("mhg-deadbeef01020304"));
        assert!(!clean.contains("topsecret"));
        assert!(clean.contains("error parsing proxy"));
        assert!(clean.contains("ok line"));
    }

    #[tokio::test]
    async fn stop_and_wait_and_dns_policy_transitions_flush_os_dns_cache_cleanly() {
        // 1. Non-TUN handle (e.g. proxy mode or standby probe) must NOT flush DNS cache on stop.
        let non_tun = test_handle_for_controller(19991, None);
        assert!(!non_tun.owns_tun());
        non_tun.stop_and_wait().await;
        assert_eq!(
            non_tun.test_dns_flush_count(),
            0,
            "stopping non-TUN Mihomo handle must not flush OS DNS cache"
        );

        // 2. TUN-owning handle MUST flush OS DNS cache on:
        //    - First TUN activation (clears pre-existing stale router/OS DNS entries!)
        //    - Daily TUN (fake-ip) -> GameOnly (redir-host)
        //    - GameOnly (dota2 preset) -> GameOnly (cs2 preset)
        //    - GameOnly -> Daily TUN (fake-ip)
        //    - Daily TUN -> non-TUN (proxy)
        //    - Re-enabling TUN
        //    - stop_and_wait (idempotently, once!)
        //    while NOT spuriously flushing when DNS policy fingerprint is unchanged!
        let tun_handle = test_handle_for_controller(19992, None);
        // Non-TUN -> Non-TUN must not flush.
        assert!(!tun_handle.update_tun_dns_policy(false, None).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 0);
        // First TUN activation -> MUST flush pre-existing cached answers (`P1-08`).
        assert!(tun_handle.update_tun_dns_policy(true, Some("daily:hash1".into())).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 1);
        // Same policy reload -> no flush.
        assert!(!tun_handle.update_tun_dns_policy(true, Some("daily:hash1".into())).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 1);
        // Daily TUN -> GameOnly (dota2) -> MUST flush (`P1-08`).
        assert!(tun_handle.update_tun_dns_policy(true, Some("game_only:dota2".into())).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 2);
        // GameOnly preset switch (dota2 -> cs2) -> MUST flush (`P1-08`).
        assert!(tun_handle.update_tun_dns_policy(true, Some("game_only:cs2".into())).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 3);
        // GameOnly -> Daily TUN -> MUST flush (`P1-08`).
        assert!(tun_handle.update_tun_dns_policy(true, Some("daily:hash1".into())).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 4);
        // Daily TUN -> non-TUN (proxy) -> MUST flush.
        assert!(tun_handle.update_tun_dns_policy(false, None).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 5);
        // Re-enable TUN -> MUST flush, and stop_and_wait flushes once and is idempotent.
        assert!(tun_handle.update_tun_dns_policy(true, Some("daily:hash2".into())).await);
        assert_eq!(tun_handle.test_dns_flush_count(), 6);
        assert!(tun_handle.owns_tun());
        tun_handle.stop_and_wait().await;
        assert!(!tun_handle.owns_tun());
        assert_eq!(tun_handle.test_dns_flush_count(), 7);
        tun_handle.stop_and_wait().await;
        assert_eq!(
            tun_handle.test_dns_flush_count(),
            7,
            "repeated stop_and_wait must not double-flush OS DNS cache"
        );

        // 3. R6 P2-01: A handle created with `expected_tun_enabled = true` (e.g. during
        //    `start_with_tun_hint` before controller readiness completes) MUST flush OS DNS
        //    cache when `stop_and_wait()` aborts startup, AND still flush on initial
        //    `update_tun_dns_policy(true, Some(fp))` if startup succeeds!
        let startup_tun_abort = test_handle_for_controller(19993, None);
        startup_tun_abort.set_owns_tun(true);
        startup_tun_abort.stop_and_wait().await;
        assert_eq!(
            startup_tun_abort.test_dns_flush_count(),
            1,
            "aborting a TUN-intended child before controller readiness must flush OS DNS cache (R6 P2-01)"
        );
        let startup_tun_ok = test_handle_for_controller(19994, None);
        startup_tun_ok.set_owns_tun(true);
        assert!(
            startup_tun_ok
                .update_tun_dns_policy(true, Some("daily:first-policy".into()))
                .await,
            "initial policy fingerprint transition None -> Some(fp) must still flush OS DNS cache"
        );
        assert_eq!(startup_tun_ok.test_dns_flush_count(), 1);
    }

    #[tokio::test]
    async fn real_start_post_spawn_and_readiness_failures_flush_dns_when_tun_intended() {
        let dir = tempfile::tempdir().unwrap();
        let home_dir = dir.path().join("home");
        let cfg_path = dir.path().join("config.yaml");
        std::fs::write(&cfg_path, "mixed-port: 0\n").unwrap();

        // Cross-platform benign executable that exits immediately when invoked with no args
        // (Unix `/bin/true`, Windows `cmd.exe` — or `sh` / `cmd.exe` with stdin=null exits cleanly).
        #[cfg(unix)]
        let benign_bin = PathBuf::from("/bin/sh");
        #[cfg(windows)]
        let benign_bin = PathBuf::from("cmd.exe");

        // 1. Post-spawn failure BEFORE `MihomoRuntimeHandle` construction (e.g. mandatory
        //    Windows Job Object assignment failure) with `expected_tun_enabled = true` MUST
        //    terminate child and flush OS DNS cache (`R7 P2-01`).
        let flush_tun_post_spawn = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let res_tun_post = MihomoRuntimeHandle::start_with_exit_callback_and_tun_hint_inner(
            benign_bin.clone(),
            home_dir.clone(),
            cfg_path.clone(),
            19995,
            "sec".into(),
            None,
            true,
            Arc::clone(&flush_tun_post_spawn),
            true,
            Some(Box::new(|| bail!("simulated post-spawn job assignment failure"))),
        )
        .await;
        assert!(res_tun_post.is_err());
        assert_eq!(
            flush_tun_post_spawn.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "post-spawn failure with expected_tun_enabled=true must flush OS DNS cache (R7 P2-01)"
        );

        // 2. Same post-spawn failure with `expected_tun_enabled = false` must NOT flush DNS cache.
        let flush_non_tun_post_spawn = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let res_non_tun_post = MihomoRuntimeHandle::start_with_exit_callback_and_tun_hint_inner(
            benign_bin.clone(),
            home_dir.clone(),
            cfg_path.clone(),
            19996,
            "sec".into(),
            None,
            false,
            Arc::clone(&flush_non_tun_post_spawn),
            true,
            Some(Box::new(|| bail!("simulated post-spawn failure"))),
        )
        .await;
        assert!(res_non_tun_post.is_err());
        assert_eq!(
            flush_non_tun_post_spawn.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "post-spawn failure with expected_tun_enabled=false must not flush OS DNS cache"
        );

        // 3. Real `wait_for_controller_ready()` failure (child exits with stdin=null before
        //    controller becomes ready) with `expected_tun_enabled = true` MUST flush DNS cache.
        let flush_tun_ready = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let res_ready = MihomoRuntimeHandle::start_with_exit_callback_and_tun_hint_inner(
            benign_bin,
            home_dir,
            cfg_path,
            19997,
            "sec".into(),
            None,
            true,
            Arc::clone(&flush_tun_ready),
            true,
            None,
        )
        .await;
        assert!(res_ready.is_err());
        assert_eq!(
            flush_tun_ready.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "real controller-readiness failure with expected_tun_enabled=true must flush OS DNS cache (R7 P2-01)"
        );
    }
}
