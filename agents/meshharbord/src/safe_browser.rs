// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.6.0 — Desktop-Only Safe Isolated Browser Fixed-Exit Proxy Manager.
//!
//! Architectural invariants (Codex-vetted, fail-closed):
//! - **Completely independent of the daily VPN / Mihomo lifecycle**: works even when
//!   daily VPN is OFF, System Proxy is pointed at another region, or TUN is active on
//!   a different Exit.
//! - **Zero fallback**: every session binds strictly to one granted, online Exit node
//!   (and optional granted Entry node) from `VpnRuntimeManager`'s topology snapshot.
//!   Never falls back to `DIRECT` or the daily VPN selector.
//! - **Remote DNS strictly on the pinned Exit**: HTTP `CONNECT` and forward HTTP targets
//!   preserve `TargetAddr::Domain(host, port)` all the way through the pinned `Outbound`
//!   with zero local OS DNS fallback.
//! - **SSRF fail-closed**: blocks loopback, RFC 1918 private, CGNAT `100.64.0.0/10`,
//!   link-local / cloud metadata (`169.254.169.254`), IPv6 ULA/link-local, multicast,
//!   unspecified, and `.local` / `localhost` targets before dialing.
//! - **Anti-TUN-recapture**: pins carrier sockets to the physical underlay interface
//!   (`WindowsInterfaceBinder` on Windows, family-correct `IP_BOUND_IF`/`IPV6_BOUND_IF`
//!   on macOS) and registers carrier IPs in `VpnRuntimeManager`'s TUN exclude set.
//! - **Lease & Revocation**: strict `CancelToken` cancels active streams immediately on
//!   `DELETE`, lease expiration (90 s default TTL), topology exit revocation / credential
//!   rotation, or daemon shutdown.

use std::collections::HashMap;
#[cfg(feature = "vpn-client")]
use std::collections::HashSet;
#[cfg(feature = "vpn-client")]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "vpn-client")]
use anyhow::{Context, Result, anyhow, bail};
#[cfg(feature = "vpn-client")]
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify};

#[cfg(feature = "vpn-client")]
use meshharbor_vpn_core::outbounds::{Outbound, TargetAddr, build_outbound};
#[cfg(feature = "vpn-client")]
use meshharbor_vpn_core::subscription::{OutboundConfig, OutboundProtocol, RealityConfig};
#[cfg(feature = "vpn-client")]
use meshharbor_vpn_core::topology::{
    TransitPolicyMode, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
    VpnTopologySnapshot, region_group_name,
};
#[cfg(feature = "vpn-client")]
use meshharbor_vpn_core::types::{MemoryProfile, NoopSocketBinder, SharedSocketBinder};

/// Default session lease TTL (renewed every 30 s by Desktop so crashes auto-clean).
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(90);
#[cfg(feature = "vpn-client")]
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
#[cfg(feature = "vpn-client")]
const PRE_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(feature = "vpn-client")]
const OUTBOUND_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_EXIT_TIMEOUT: Duration = Duration::from_secs(8);
#[cfg(feature = "vpn-client")]
const MAX_ACTIVE_SESSIONS: usize = 32;

const DEFAULT_PROBE_URLS: &[&str] = &[
    "https://ipinfo.io/json",
    "https://api.ip.sb/geoip",
    "https://api.ipify.org?format=json",
];

/// Process-wide singleton for the primary enrollment's Safe Browser manager so
/// `VpnRuntimeManager` topology pushes & daemon shutdown can revoke sessions cleanly.
static PRIMARY_SAFE_BROWSER: OnceLock<Arc<SafeBrowserSessionManager>> = OnceLock::new();

pub fn set_primary_safe_browser_manager(mgr: Arc<SafeBrowserSessionManager>) {
    let _ = PRIMARY_SAFE_BROWSER.set(mgr);
}

pub fn primary_safe_browser_manager() -> Option<Arc<SafeBrowserSessionManager>> {
    PRIMARY_SAFE_BROWSER.get().cloned()
}

pub async fn shutdown_primary_safe_browser_manager() {
    if let Some(mgr) = primary_safe_browser_manager() {
        mgr.shutdown().await;
    }
}

#[cfg(feature = "vpn-client")]
pub async fn notify_topology_changed(snapshot: &VpnTopologySnapshot) {
    if let Some(mgr) = primary_safe_browser_manager() {
        mgr.revoke_for_topology(snapshot).await;
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Lightweight broadcast cancellation primitive matching `vpn-core::CancelToken`.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.notify.notified();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SafeBrowserError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Internal(String),
}

/// Public exit descriptor returned by `GET /api/local/safe-browser/exits`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SafeBrowserExitInfo {
    pub id: String,
    pub name: String,
    pub region_code: String,
    pub region_label: String,
    pub online: bool,
    pub rtt_ms: Option<u32>,
    pub suggested_timezone: String,
    pub suggested_locale: String,
    pub supports_ipv6: bool,
    pub protocols: Vec<String>,
}

/// Request body for `POST /api/local/safe-browser/sessions`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateSafeBrowserSessionRequest {
    pub profile_id: String,
    pub exit_node_id: String,
    #[serde(default)]
    pub entry_node_id: Option<String>,
    #[serde(default)]
    pub expected_exit_ip: Option<String>,
}

/// Request body for `POST /api/local/safe-browser/sessions/{id}/attach`.
#[derive(Debug, Clone, Deserialize)]
pub struct AttachSafeBrowserPidRequest {
    pub pid: u32,
}

/// Live stats + status snapshot returned by create / get / renew.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeBrowserSessionInfo {
    pub session_id: String,
    pub profile_id: String,
    pub proxy_addr: String,
    pub exit_node_id: String,
    pub exit_name: String,
    pub exit_region: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_node_id: Option<String>,
    pub transport_protocol: String,
    pub suggested_timezone: String,
    pub suggested_locale: String,
    pub credential_revision: u64,
    pub underlay_bound: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_exit_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attached_pid: Option<u32>,
    pub created_at_ms: u64,
    pub lease_expires_at_ms: u64,
    pub active_streams: u64,
    pub total_requests: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_exit_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_exit_city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Live egress verification result returned by `POST /api/local/safe-browser/sessions/{id}/probe-exit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeBrowserProbeExitResult {
    pub ok: bool,
    pub session_id: String,
    pub exit_node_id: String,
    pub exit_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    pub latency_ms: u64,
    pub matches_expected_ip: Option<bool>,
    pub probed_at_ms: u64,
}

/// Suggest an IANA timezone and default BCP-47 locale from an Exit's region code & display name.
pub fn suggest_region_environment(region_code: &str, exit_name: &str) -> (&'static str, &'static str) {
    let code = region_code.trim().to_ascii_uppercase();
    let lower_name = exit_name.to_ascii_lowercase();
    match code.as_str() {
        "JP" => ("Asia/Tokyo", "ja-JP"),
        "HK" => ("Asia/Hong_Kong", "zh-HK"),
        "TW" => ("Asia/Taipei", "zh-TW"),
        "SG" => ("Asia/Singapore", "en-SG"),
        "KR" => ("Asia/Seoul", "ko-KR"),
        "US" => {
            if lower_name.contains("ny")
                || lower_name.contains("new york")
                || lower_name.contains("east")
                || lower_name.contains("virginia")
                || lower_name.contains("miami")
                || lower_name.contains("ashburn")
            {
                ("America/New_York", "en-US")
            } else if lower_name.contains("chicago")
                || lower_name.contains("dallas")
                || lower_name.contains("houston")
                || lower_name.contains("austin")
                || lower_name.contains("texas")
            {
                ("America/Chicago", "en-US")
            } else {
                ("America/Los_Angeles", "en-US")
            }
        }
        "CA" => {
            if lower_name.contains("vancouver") || lower_name.contains("west") {
                ("America/Vancouver", "en-CA")
            } else {
                ("America/Toronto", "en-CA")
            }
        }
        "GB" | "UK" => ("Europe/London", "en-GB"),
        "DE" => ("Europe/Berlin", "de-DE"),
        "FR" => ("Europe/Paris", "fr-FR"),
        "NL" => ("Europe/Amsterdam", "nl-NL"),
        "CH" => ("Europe/Zurich", "de-CH"),
        "ES" => ("Europe/Madrid", "es-ES"),
        "IT" => ("Europe/Rome", "it-IT"),
        "SE" => ("Europe/Stockholm", "sv-SE"),
        "FI" => ("Europe/Helsinki", "fi-FI"),
        "AU" => ("Australia/Sydney", "en-AU"),
        "NZ" => ("Pacific/Auckland", "en-NZ"),
        "IN" => ("Asia/Kolkata", "en-IN"),
        "AE" => ("Asia/Dubai", "en-AE"),
        "BR" => ("America/Sao_Paulo", "pt-BR"),
        "MY" => ("Asia/Kuala_Lumpur", "en-MY"),
        "TH" => ("Asia/Bangkok", "th-TH"),
        "VN" => ("Asia/Ho_Chi_Minh", "vi-VN"),
        "PH" => ("Asia/Manila", "en-PH"),
        "ID" => ("Asia/Jakarta", "id-ID"),
        _ if lower_name.contains("houston")
            || lower_name.contains("dallas")
            || lower_name.contains("chicago") =>
        {
            ("America/Chicago", "en-US")
        }
        _ => ("UTC", "en-US"),
    }
}

/// Validate a session ID path parameter (`sb-<hex>` or safe alphanumeric/dash/underscore).
pub fn validate_session_id(raw: &str) -> Result<String, SafeBrowserError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SafeBrowserError::Validation(
            "invalid safe-browser session_id".into(),
        ));
    }
    Ok(s.to_string())
}

fn validate_nonempty_id(raw: &str, label: &str) -> Result<String, SafeBrowserError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SafeBrowserError::Validation(format!(
            "invalid {label}: must be non-empty without whitespace or control chars"
        )));
    }
    Ok(s.to_string())
}

/// Returns `true` if an IP address is private, loopback, link-local, CGNAT (`100.64.0.0/10`),
/// IPv6 ULA (`fc00::/7`), cloud metadata (`169.254.169.254`), multicast, broadcast, or reserved.
pub fn is_blocked_destination_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(mapped);
            }
            if let Some(compat) = v6.to_ipv4() {
                if !v6.is_loopback() && !v6.is_unspecified() {
                    return is_blocked_ipv4(compat);
                }
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique Local Address fc00::/7 (includes MeshHarbor overlay fd72:6f6f:6d6c::/48)
                || (seg[0] & 0xfe00) == 0xfc00
                // Link-local unicast fe80::/10
                || (seg[0] & 0xffc0) == 0xfe80
                // Site-local deprecated fec0::/10
                || (seg[0] & 0xffc0) == 0xfec0
                // Documentation 2001:db8::/32
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local() // 169.254.0.0/16 (includes cloud metadata 169.254.169.254)
        || v4.is_broadcast() // 255.255.255.255
        || v4.is_unspecified() // 0.0.0.0
        || v4.is_multicast() // 224.0.0.0/4
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT & MeshHarbor overlay
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

/// Fail-closed destination validation for Safe Browser HTTP CONNECT & forward proxy requests.
/// Rejects port 0, private/loopback/link-local/CGNAT/ULA/metadata IPs, and localhost/.local names.
#[cfg(feature = "vpn-client")]
pub fn validate_proxy_target(target: &TargetAddr) -> Result<(), &'static str> {
    if target.port() == 0 {
        return Err("destination port 0 is forbidden");
    }
    match target {
        TargetAddr::Socket(sa) => {
            if is_blocked_destination_ip(sa.ip()) {
                return Err("destination IP is blocked by Safe Browser SSRF policy");
            }
            Ok(())
        }
        TargetAddr::Domain(host, _) => {
            let trimmed = host.trim().trim_end_matches('.');
            if trimmed.is_empty()
                || trimmed.len() > 253
                || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err("invalid destination hostname");
            }
            let unbracketed = trimmed.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = unbracketed.parse::<IpAddr>() {
                if is_blocked_destination_ip(ip) {
                    return Err("destination IP literal is blocked by Safe Browser SSRF policy");
                }
                return Ok(());
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower.ends_with(".localdomain")
                || lower == "metadata.google.internal"
                || lower == "metadata"
            {
                return Err("local/internal hostname is blocked by Safe Browser SSRF policy");
            }
            Ok(())
        }
    }
}

// ───────────────────────── Physical Underlay Socket Binding ─────────────────────────

#[cfg(all(feature = "vpn-client", target_os = "macos"))]
struct MacOsUnderlayBinder {
    if_index: u32,
}

#[cfg(all(feature = "vpn-client", target_os = "macos"))]
impl meshharbor_vpn_core::types::SocketBinder for MacOsUnderlayBinder {
    fn bind_unix_fd(&self, fd: i32) -> bool {
        if fd < 0 || self.if_index == 0 {
            return false;
        }
        // Inspect socket address family via getsockname so IPv4 uses IP_BOUND_IF
        // and IPv6 uses IPV6_BOUND_IF (125 on Darwin) without failing with EINVAL.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let gs = unsafe {
            libc::getsockname(
                fd,
                (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
                &mut len,
            )
        };
        let family = if gs == 0 {
            storage.ss_family as i32
        } else {
            libc::AF_INET
        };
        const DARWIN_IPV6_BOUND_IF: libc::c_int = 125;
        let (level, opt) = if family == libc::AF_INET6 {
            (libc::IPPROTO_IPV6, DARWIN_IPV6_BOUND_IF)
        } else {
            (libc::IPPROTO_IP, libc::IP_BOUND_IF)
        };
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&self.if_index as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        rc == 0
    }
}

/// Detect the active physical (non-TUN / non-MeshHarbor) underlay interface and return
/// a `(SharedSocketBinder, underlay_bound)` pair so carrier sockets bypass daily TUN.
#[cfg(feature = "vpn-client")]
fn build_underlay_socket_binder() -> (SharedSocketBinder, bool) {
    #[cfg(target_os = "windows")]
    {
        if let Some((v4_idx, v6_idx)) = detect_windows_physical_if_indices() {
            if v4_idx != 0 || v6_idx != 0 {
                return (
                    meshharbor_vpn_core::types::WindowsInterfaceBinder::new(v4_idx, v6_idx),
                    true,
                );
            }
        }
        (Arc::new(NoopSocketBinder), false)
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(if_index) = detect_macos_physical_if_index() {
            return (Arc::new(MacOsUnderlayBinder { if_index }), true);
        }
        (Arc::new(NoopSocketBinder), false)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        (Arc::new(NoopSocketBinder), false)
    }
}

#[cfg(all(feature = "vpn-client", target_os = "windows"))]
fn detect_windows_physical_if_indices() -> Option<(u32, u32)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock as ws;

    // 1. Gather non-virtual, non-TUN, operational physical Ethernet/Wi-Fi adapter indices.
    let mut physical_indices: HashSet<u32> = HashSet::new();
    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut len = (buf.len() * 8) as u32;
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(ws::AF_UNSPEC),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 111 {
            size = len;
            continue;
        }
        if rc != 0 {
            break;
        }
        let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cur.is_null() {
            let ad = unsafe { &*cur };
            cur = ad.Next;
            // Physical Ethernet (6) or Wi-Fi (71), OperStatus == IfOperStatusUp (1).
            if (ad.IfType != 6 && ad.IfType != 71) || ad.OperStatus != 1 {
                continue;
            }
            let friendly = wide_ptr_to_string(ad.FriendlyName).to_ascii_lowercase();
            let desc = wide_ptr_to_string(ad.Description).to_ascii_lowercase();
            if crate::net_inventory::is_excluded_virtual_iface(&friendly)
                || desc.contains("wintun")
                || desc.contains("wireguard")
                || desc.contains("mihomo")
                || desc.contains("meta")
                || desc.contains("clash")
                || desc.contains("tap-windows")
                || desc.contains("tailscale")
                || desc.contains("hyper-v virtual")
            {
                continue;
            }
            let v4_idx = unsafe { ad.Anonymous1.Anonymous.IfIndex };
            if v4_idx != 0 {
                physical_indices.insert(v4_idx);
            }
            if ad.Ipv6IfIndex != 0 {
                physical_indices.insert(ad.Ipv6IfIndex);
            }
        }
        break;
    }
    if physical_indices.is_empty() {
        return None;
    }

    // 2. Pick lowest-metric default route (`PrefixLength == 0`) on a physical adapter.
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let rc = unsafe { GetIpForwardTable2(ws::AF_UNSPEC, &mut table) };
    if rc != 0 || table.is_null() {
        let first = *physical_indices.iter().next()?;
        return Some((first, 0));
    }
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let mut best_v4: Option<(u32, u32)> = None; // (metric, if_index)
    let mut best_v6: Option<(u32, u32)> = None;
    for r in rows {
        if r.DestinationPrefix.PrefixLength != 0 || !physical_indices.contains(&r.InterfaceIndex) {
            continue;
        }
        let family = unsafe { r.DestinationPrefix.Prefix.si_family };
        if family == ws::AF_INET {
            if best_v4.is_none_or(|(m, _)| r.Metric < m) {
                best_v4 = Some((r.Metric, r.InterfaceIndex));
            }
        } else if family == ws::AF_INET6 {
            if best_v6.is_none_or(|(m, _)| r.Metric < m) {
                best_v6 = Some((r.Metric, r.InterfaceIndex));
            }
        }
    }
    unsafe { FreeMibTable(table.cast_const().cast()) };

    let v4_idx = best_v4
        .map(|(_, i)| i)
        .or_else(|| physical_indices.iter().copied().next())
        .unwrap_or(0);
    let v6_idx = best_v6.map(|(_, i)| i).unwrap_or(0);
    Some((v4_idx, v6_idx))
}

#[cfg(all(feature = "vpn-client", target_os = "windows"))]
fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 512 {
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

#[cfg(all(feature = "vpn-client", target_os = "macos"))]
fn detect_macos_physical_if_index() -> Option<u32> {
    // Prefer physical LAN interfaces with an active IPv4 address (skips utun/awdl/llw/bridge).
    let physical = crate::net_inventory::collect_physical_lan_interfaces();
    for nic in physical
        .iter()
        .filter(|n| !n.ipv4_cidrs.is_empty())
        .chain(physical.iter())
    {
        if let Ok(cname) = std::ffi::CString::new(nic.iface.as_str()) {
            let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
            if idx != 0 {
                return Some(idx);
            }
        }
    }
    None
}

// ───────────────────────── Loopback Peer Process-Tree Verification ─────────────────────────

/// Verify a loopback peer connection belongs to the attached browser root PID's process tree
/// (or this daemon's own PID for `probe-exit`).
///
/// - When `attached_pid` is `None`: permits loopback connections (startup race / unit tests).
/// - When `attached_pid` is `Some(root_pid)`: checks OS socket-owner table where supported;
///   only denies when an explicit, verified OTHER process outside the root PID tree owns the socket.
#[cfg(feature = "vpn-client")]
fn verify_loopback_peer_allowed(
    peer: SocketAddr,
    local: SocketAddr,
    attached_pid: Option<u32>,
) -> bool {
    if !peer.ip().is_loopback() {
        return false;
    }
    let Some(root_pid) = attached_pid else {
        return true;
    };
    let self_pid = std::process::id();
    if root_pid == self_pid {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(owner_pid) = lookup_windows_loopback_peer_pid(peer, local) {
            if owner_pid == root_pid || owner_pid == self_pid {
                return true;
            }
            return is_windows_descendant_pid(owner_pid, root_pid);
        }
        // Socket may already have transitioned or lookup temporarily unavailable; do not false-block.
        true
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(inode) = lookup_linux_loopback_socket_inode(peer, local) {
            let allowed_pids = collect_linux_subtree_pids(root_pid, self_pid);
            if let Some(matched) = any_linux_pid_owns_socket_inode(&allowed_pids, inode) {
                return matched;
            }
        }
        true
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        // ponytail: macOS loopback peer PID check skips per-accept lsof/proc_pidinfo overhead;
        // add proc_pidinfo fd scan if multi-user macOS loopback isolation is needed.
        let _ = (local, root_pid);
        true
    }
}

#[cfg(all(feature = "vpn-client", target_os = "windows"))]
fn lookup_windows_loopback_peer_pid(peer: SocketAddr, local: SocketAddr) -> Option<u32> {
    let (SocketAddr::V4(peer_v4), SocketAddr::V4(local_v4)) = (peer, local) else {
        return None;
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let want_local_addr = u32::from_ne_bytes(peer_v4.ip().octets());
    let want_local_port = u32::from(peer_v4.port().to_be());
    let want_remote_addr = u32::from_ne_bytes(local_v4.ip().octets());
    let want_remote_port = u32::from(local_v4.port().to_be());

    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == 122 {
            continue;
        }
        if rc != 0 {
            return None;
        }
        let table = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let count = unsafe { (*table).dwNumEntries as usize };
        let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
        for row in rows {
            if row.dwLocalAddr == want_local_addr
                && (row.dwLocalPort & 0xFFFF) == want_local_port
                && row.dwRemoteAddr == want_remote_addr
                && (row.dwRemotePort & 0xFFFF) == want_remote_port
            {
                return Some(row.dwOwningPid);
            }
        }
        return None;
    }
    None
}

#[cfg(all(feature = "vpn-client", target_os = "windows"))]
fn is_windows_descendant_pid(pid: u32, root_pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return true;
    }
    let mut parents: HashMap<u32, u32> = HashMap::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };

    let mut cur = pid;
    for _ in 0..12 {
        if cur == root_pid {
            return true;
        }
        let Some(&parent) = parents.get(&cur) else {
            break;
        };
        if parent == 0 || parent == cur {
            break;
        }
        cur = parent;
    }
    false
}

#[cfg(all(feature = "vpn-client", target_os = "linux"))]
fn lookup_linux_loopback_socket_inode(peer: SocketAddr, local: SocketAddr) -> Option<u64> {
    let (SocketAddr::V4(peer_v4), SocketAddr::V4(local_v4)) = (peer, local) else {
        return None;
    };
    let raw = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let peer_hex = format!(
        "{:08X}:{:04X}",
        u32::from_ne_bytes(peer_v4.ip().octets()),
        peer_v4.port()
    );
    let local_hex = format!(
        "{:08X}:{:04X}",
        u32::from_ne_bytes(local_v4.ip().octets()),
        local_v4.port()
    );
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10 && cols[1] == peer_hex && cols[2] == local_hex {
            return cols[9].parse::<u64>().ok();
        }
    }
    None
}

#[cfg(all(feature = "vpn-client", target_os = "linux"))]
fn collect_linux_subtree_pids(root_pid: u32, self_pid: u32) -> HashSet<u32> {
    let mut allowed = HashSet::new();
    allowed.insert(root_pid);
    allowed.insert(self_pid);
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for e in entries.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Ok(status) = std::fs::read_to_string(e.path().join("status")) {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("PPid:") {
                        if let Ok(ppid) = rest.trim().parse::<u32>() {
                            children.entry(ppid).or_default().push(pid);
                        }
                        break;
                    }
                }
            }
        }
    }
    let mut stack = vec![root_pid];
    while let Some(p) = stack.pop() {
        if let Some(kids) = children.get(&p) {
            for &k in kids {
                if allowed.insert(k) {
                    stack.push(k);
                }
            }
        }
    }
    allowed
}

#[cfg(all(feature = "vpn-client", target_os = "linux"))]
fn any_linux_pid_owns_socket_inode(pids: &HashSet<u32>, inode: u64) -> Option<bool> {
    let needle = format!("socket:[{inode}]");
    let mut inspected_any = false;
    for &pid in pids {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        inspected_any = true;
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && target.to_string_lossy() == needle
            {
                return Some(true);
            }
        }
    }
    inspected_any.then_some(false)
}

// ───────────────────────── Pinned Exit Outbound Builder ─────────────────────────

#[cfg(feature = "vpn-client")]
struct BuiltPinnedOutbound {
    outbound: Arc<dyn Outbound>,
    exit_name: String,
    exit_region: String,
    suggested_timezone: String,
    suggested_locale: String,
    transport_protocol: String,
    credential_revision: u64,
    carrier_exclude_ip: Option<String>,
    underlay_bound: bool,
}

#[cfg(feature = "vpn-client")]
fn build_protocol_outbound(
    name: &str,
    ep: &VpnProtocolEndpoint,
    user_token: [u8; 32],
    binder: SharedSocketBinder,
    domestic_dns: Vec<String>,
    memory_profile: MemoryProfile,
) -> Result<Arc<dyn Outbound>> {
    use base64::Engine as _;
    use meshharbor_vpn_core::flow_proto::{
        derive_hy2_auth_token, derive_ss2022_user_psk, derive_vless_uuid,
    };

    let proto = ep.protocol.trim().to_ascii_lowercase();
    let cfg = match proto.as_str() {
        "vless-reality" | "vless_reality" | "vless" => {
            let uuid = format_uuid_from_16(derive_vless_uuid(&user_token));
            let reality = ep.public_key.as_ref().map(|pk| RealityConfig {
                public_key: pk.clone(),
                short_id: ep.short_id.clone().unwrap_or_default(),
                server_name: ep.sni.clone().unwrap_or_else(|| ep.host.clone()),
                fingerprint: Some("chrome".to_string()),
            });
            OutboundConfig {
                name: name.to_string(),
                protocol: OutboundProtocol::Vless {
                    server: ep.host.clone(),
                    port: ep.port,
                    uuid,
                    flow: None,
                    tls: true,
                    sni: ep.sni.clone(),
                    skip_cert_verify: ep.skip_cert_verify,
                    alpn: ep.alpn.clone(),
                    network: "tcp".to_string(),
                    ws_path: None,
                    ws_host: None,
                    reality,
                    udp: ep.supports_udp,
                },
            }
        }
        "ss2022" | "2022-blake3-aes-256-gcm" => {
            let user_psk = derive_ss2022_user_psk(&user_token);
            let upsk_b64 = base64::engine::general_purpose::STANDARD.encode(user_psk);
            let password = match ep.server_ipsk_b64.as_deref() {
                Some(ipsk) if !ipsk.trim().is_empty() => format!("{}:{upsk_b64}", ipsk.trim()),
                _ => upsk_b64,
            };
            OutboundConfig {
                name: name.to_string(),
                protocol: OutboundProtocol::Shadowsocks {
                    server: ep.host.clone(),
                    port: ep.port,
                    cipher: "2022-blake3-aes-256-gcm".to_string(),
                    password,
                    udp: ep.supports_udp,
                },
            }
        }
        "hysteria2" | "hy2" => OutboundConfig {
            name: name.to_string(),
            protocol: OutboundProtocol::Hysteria2 {
                server: ep.host.clone(),
                port: ep.port,
                password: derive_hy2_auth_token(&user_token),
                sni: ep.sni.clone(),
                skip_cert_verify: ep.skip_cert_verify,
                obfs: ep.obfs.clone(),
                obfs_password: ep.obfs_password.clone(),
                up_mbps: None,
                down_mbps: None,
                alpn: ep.alpn.clone(),
            },
        },
        other => bail!("unsupported Safe Browser transport protocol '{other}'"),
    };
    build_outbound(&cfg, None, binder, domestic_dns, memory_profile)
}

#[cfg(feature = "vpn-client")]
fn format_uuid_from_16(b: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

#[cfg(feature = "vpn-client")]
fn pick_preferred_endpoint<'a>(
    endpoints: &'a [VpnProtocolEndpoint],
    protocol_order: &[String],
) -> Option<&'a VpnProtocolEndpoint> {
    let supported = |ep: &&VpnProtocolEndpoint| -> bool {
        if ep.host.trim().is_empty() || ep.port == 0 {
            return false;
        }
        matches!(
            ep.protocol.trim().to_ascii_lowercase().as_str(),
            "vless-reality" | "vless_reality" | "ss2022" | "2022-blake3-aes-256-gcm" | "hysteria2" | "hy2"
        )
    };
    for pref in protocol_order {
        let norm = pref.trim().to_ascii_lowercase();
        if let Some(ep) = endpoints.iter().find(|ep| {
            supported(ep) && protocols_match(&ep.protocol, &norm)
        }) {
            return Some(ep);
        }
    }
    for default_proto in ["vless-reality", "ss2022", "hysteria2"] {
        if let Some(ep) = endpoints
            .iter()
            .find(|ep| supported(ep) && protocols_match(&ep.protocol, default_proto))
        {
            return Some(ep);
        }
    }
    endpoints.iter().find(supported)
}

#[cfg(feature = "vpn-client")]
fn protocols_match(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> String {
        match s.trim().to_ascii_lowercase().as_str() {
            "vless-reality" | "vless_reality" | "reality" => "vless-reality".to_string(),
            "ss2022" | "shadowsocks2022" | "shadowsocks-2022" | "2022-blake3-aes-256-gcm" => {
                "ss2022".to_string()
            }
            "hysteria2" | "hy2" => "hysteria2".to_string(),
            "mhvf1" => "mhvf1".to_string(),
            other => other.to_string(),
        }
    };
    norm(a) == norm(b)
}

#[cfg(feature = "vpn-client")]
fn extract_literal_carrier_ip(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = trimmed.parse().ok()?;
    if !ip.is_loopback() && !ip.is_unspecified() {
        Some(ip.to_string())
    } else {
        None
    }
}

#[cfg(feature = "vpn-client")]
fn build_pinned_exit_outbound(
    ctx: &crate::vpn::SafeBrowserTopologyContext,
    exit_node_id: &str,
    entry_node_id: Option<&str>,
) -> Result<BuiltPinnedOutbound, SafeBrowserError> {
    use meshharbor_vpn_core::outbounds::mesh_exit::{
        MeshExitOutbound, MeshFlowDialConfig, MeshFlowRouteMode,
    };

    let topo = &ctx.topology;
    let exit: &VpnExitNodeInfo = topo
        .visible_exits
        .iter()
        .find(|e| e.node_id == exit_node_id)
        .ok_or_else(|| {
            SafeBrowserError::Forbidden(format!(
                "Exit node '{exit_node_id}' is not granted in your account topology"
            ))
        })?;
    if !exit.online {
        return Err(SafeBrowserError::Unavailable(format!(
            "Exit node '{}' ({exit_node_id}) is currently offline",
            exit.name
        )));
    }
    if exit.schedule_hint.is_hard_exhausted() {
        return Err(SafeBrowserError::Unavailable(format!(
            "Exit node '{}' ({exit_node_id}) has reached its carrier quota limit",
            exit.name
        )));
    }
    if topo.user_vpn_token.iter().all(|&b| b == 0) {
        return Err(SafeBrowserError::Unavailable(
            "VPN user credential token is not yet synced from server".into(),
        ));
    }

    let policy = topo.effective_transit_policy_for_exit(exit_node_id);
    let (binder, underlay_bound) = build_underlay_socket_binder();
    let (tz, loc) = suggest_region_environment(&exit.region_code, &exit.name);
    let exit_region = if exit.region_code.trim().is_empty() {
        "UNKNOWN".to_string()
    } else {
        exit.region_code.trim().to_ascii_uppercase()
    };

    // Helper to build a 2-hop Entry -> Exit pinned outbound (`ViaEntryOutbound` or `TransitEntry`).
    let build_via_entry = |entry: &VpnEntryNodeInfo| -> Result<BuiltPinnedOutbound, SafeBrowserError> {
        if !entry.online {
            return Err(SafeBrowserError::Unavailable(format!(
                "Entry node '{}' ({}) is offline",
                entry.name, entry.node_id
            )));
        }
        if entry.schedule_hint.is_hard_exhausted() {
            return Err(SafeBrowserError::Unavailable(format!(
                "Entry node '{}' ({}) has reached its carrier quota limit",
                entry.name, entry.node_id
            )));
        }
        let exit_overlay_ip: IpAddr = exit.overlay_ip.trim().parse().map_err(|_| {
            SafeBrowserError::Unavailable(format!(
                "Exit node '{}' lacks a valid overlay IP for entry transit",
                exit.name
            ))
        })?;
        let exit_overlay_addr = SocketAddr::new(exit_overlay_ip, exit.flow_port);

        if let Some(ep) = pick_preferred_endpoint(&entry.endpoints, &policy.protocol_order) {
            let entry_ob = build_protocol_outbound(
                &format!("sb-entry-{}-{}", entry.node_id, ep.protocol),
                ep,
                topo.user_vpn_token,
                Arc::clone(&binder),
                ctx.domestic_dns.clone(),
                ctx.memory_profile,
            )
            .map_err(|e| {
                SafeBrowserError::Unavailable(format!(
                    "failed to build entry transport '{}' for '{}': {e}",
                    ep.protocol, entry.name
                ))
            })?;
            let carrier_exclude_ip = extract_literal_carrier_ip(&ep.host);
            let flow_cfg = MeshFlowDialConfig {
                mode: MeshFlowRouteMode::ViaEntryOutbound {
                    entry_outbound: entry_ob,
                    exit_overlay_addr,
                },
                user_token: Some(topo.user_vpn_token),
                cred_rev: topo.credential_rev,
                supports_ipv6: exit.supports_ipv6,
                prefer_flow_mode: true,
            };
            let ob: Arc<dyn Outbound> = Arc::new(MeshExitOutbound::with_flow_config(
                format!("sb-exit-{}", exit.node_id),
                Some(exit.node_id.clone()),
                Arc::clone(&ctx.overlay_bridge),
                Arc::clone(&binder),
                ctx.domestic_dns.clone(),
                Some(flow_cfg),
            ));
            return Ok(BuiltPinnedOutbound {
                outbound: ob,
                exit_name: exit.name.clone(),
                exit_region: exit_region.clone(),
                suggested_timezone: tz.to_string(),
                suggested_locale: loc.to_string(),
                transport_protocol: format!("entry:{}+mhvf1", ep.protocol),
                credential_revision: topo.credential_rev,
                carrier_exclude_ip,
                underlay_bound,
            });
        }

        // Fallback to overlay `TransitEntry` ONLY when the entry overlay IP is valid & reachable.
        if ctx.overlay_bridge.overlay_tcp_reachable()
            && let Ok(entry_ov_ip) = entry.overlay_ip.trim().parse::<IpAddr>()
        {
            let flow_cfg = MeshFlowDialConfig {
                mode: MeshFlowRouteMode::TransitEntry {
                    entry_addr: SocketAddr::new(entry_ov_ip, entry.flow_port),
                    target_exit_id: exit.node_id.clone(),
                },
                user_token: Some(topo.user_vpn_token),
                cred_rev: topo.credential_rev,
                supports_ipv6: exit.supports_ipv6,
                prefer_flow_mode: true,
            };
            let ob: Arc<dyn Outbound> = Arc::new(MeshExitOutbound::with_flow_config(
                format!("sb-exit-{}", exit.node_id),
                Some(exit.node_id.clone()),
                Arc::clone(&ctx.overlay_bridge),
                Arc::clone(&binder),
                ctx.domestic_dns.clone(),
                Some(flow_cfg),
            ));
            return Ok(BuiltPinnedOutbound {
                outbound: ob,
                exit_name: exit.name.clone(),
                exit_region: exit_region.clone(),
                suggested_timezone: tz.to_string(),
                suggested_locale: loc.to_string(),
                transport_protocol: "entry:mhvf1".to_string(),
                credential_revision: topo.credential_rev,
                carrier_exclude_ip: None,
                underlay_bound,
            });
        }

        Err(SafeBrowserError::Unavailable(format!(
            "Entry node '{}' has no reachable transport endpoint",
            entry.name
        )))
    };

    // 1. Explicit caller-selected Entry node -> strictly honor it (fail closed if ungranted/offline).
    if let Some(eid) = entry_node_id.map(str::trim).filter(|s| !s.is_empty()) {
        let entry = topo
            .granted_entries
            .iter()
            .find(|e| e.node_id == eid)
            .ok_or_else(|| {
                SafeBrowserError::Forbidden(format!(
                    "Entry node '{eid}' is not granted in your account topology"
                ))
            })?;
        return build_via_entry(entry);
    }

    // 2. If Admin transit policy requires PinChain (or forbids direct exit), route via granted entry.
    let allow_direct = topo.allow_direct_exit && policy.mode != TransitPolicyMode::PinChain;
    if !allow_direct {
        let chosen_entry = policy
            .pinned_entries
            .iter()
            .find_map(|pid| {
                topo.granted_entries
                    .iter()
                    .find(|e| e.node_id == *pid && e.online && !e.schedule_hint.is_hard_exhausted())
            })
            .or_else(|| {
                topo.granted_entries
                    .iter()
                    .filter(|e| e.online && !e.schedule_hint.is_hard_exhausted())
                    .min_by_key(|e| e.rtt_ms.unwrap_or(u32::MAX))
            })
            .ok_or_else(|| {
                SafeBrowserError::Unavailable(format!(
                    "Exit '{}' requires an online transit Entry node, but none are available",
                    exit.name
                ))
            })?;
        return build_via_entry(chosen_entry);
    }

    // 3. Direct Exit public multi-protocol endpoint (VLESS-REALITY / SS2022 / Hysteria2).
    if let Some(ep) = pick_preferred_endpoint(&exit.direct_endpoints, &policy.protocol_order) {
        let ob = build_protocol_outbound(
            &format!("sb-exit-{}-{}", exit.node_id, ep.protocol),
            ep,
            topo.user_vpn_token,
            Arc::clone(&binder),
            ctx.domestic_dns.clone(),
            ctx.memory_profile,
        )
        .map_err(|e| {
            SafeBrowserError::Unavailable(format!(
                "failed to build direct transport '{}' for Exit '{}': {e}",
                ep.protocol, exit.name
            ))
        })?;
        return Ok(BuiltPinnedOutbound {
            outbound: ob,
            exit_name: exit.name.clone(),
            exit_region,
            suggested_timezone: tz.to_string(),
            suggested_locale: loc.to_string(),
            transport_protocol: ep.protocol.clone(),
            credential_revision: topo.credential_rev,
            carrier_exclude_ip: extract_literal_carrier_ip(&ep.host),
            underlay_bound,
        });
    }

    // 4. Direct Exit `MHVF1` over MeshHarbor encrypted WireGuard overlay (e.g. residential home exit).
    if ctx.overlay_bridge.overlay_tcp_reachable()
        && let Ok(ov_ip) = exit.overlay_ip.trim().parse::<IpAddr>()
    {
        let flow_cfg = MeshFlowDialConfig {
            mode: MeshFlowRouteMode::DirectExit {
                exit_addr: SocketAddr::new(ov_ip, exit.flow_port),
            },
            user_token: Some(topo.user_vpn_token),
            cred_rev: topo.credential_rev,
            supports_ipv6: exit.supports_ipv6,
            prefer_flow_mode: true,
        };
        let ob: Arc<dyn Outbound> = Arc::new(MeshExitOutbound::with_flow_config(
            format!("sb-exit-{}", exit.node_id),
            Some(exit.node_id.clone()),
            Arc::clone(&ctx.overlay_bridge),
            Arc::clone(&binder),
            ctx.domestic_dns.clone(),
            Some(flow_cfg),
        ));
        return Ok(BuiltPinnedOutbound {
            outbound: ob,
            exit_name: exit.name.clone(),
            exit_region,
            suggested_timezone: tz.to_string(),
            suggested_locale: loc.to_string(),
            transport_protocol: "mhvf1".to_string(),
            credential_revision: topo.credential_rev,
            carrier_exclude_ip: None,
            underlay_bound,
        });
    }

    // 5. Fallback to a granted online Entry node if Exit has no public endpoint and overlay isn't up.
    if policy.mode != TransitPolicyMode::DirectOnly {
        if let Some(entry) = topo
            .granted_entries
            .iter()
            .filter(|e| e.online && !e.schedule_hint.is_hard_exhausted())
            .min_by_key(|e| e.rtt_ms.unwrap_or(u32::MAX))
        {
            return build_via_entry(entry);
        }
    }

    Err(SafeBrowserError::Unavailable(format!(
        "Exit node '{}' has no reachable encrypted transport",
        exit.name
    )))
}

// ───────────────────────── Session Runtime & Loopback Proxy ─────────────────────────

struct SessionTelemetry {
    active_streams: AtomicU64,
    total_requests: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    attached_pid: StdMutex<Option<u32>>,
    verified_exit_ip: StdMutex<Option<String>>,
    verified_exit_country: StdMutex<Option<String>>,
    verified_exit_city: StdMutex<Option<String>>,
    last_error: StdMutex<Option<String>>,
    lease_expires_at_ms: AtomicU64,
}

impl SessionTelemetry {
    #[cfg(feature = "vpn-client")]
    fn new(lease_expires_at_ms: u64) -> Self {
        Self {
            active_streams: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            attached_pid: StdMutex::new(None),
            verified_exit_ip: StdMutex::new(None),
            verified_exit_country: StdMutex::new(None),
            verified_exit_city: StdMutex::new(None),
            last_error: StdMutex::new(None),
            lease_expires_at_ms: AtomicU64::new(lease_expires_at_ms),
        }
    }

    fn set_error(&self, msg: impl Into<String>) {
        let mut g = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(msg.into());
    }
}

#[cfg(feature = "vpn-client")]
struct ActiveStreamGuard {
    counter: Arc<SessionTelemetry>,
}

#[cfg(feature = "vpn-client")]
impl ActiveStreamGuard {
    fn enter(counter: Arc<SessionTelemetry>) -> Self {
        counter.active_streams.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

#[cfg(feature = "vpn-client")]
impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.counter.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ActiveSession {
    session_id: String,
    profile_id: String,
    proxy_addr: SocketAddr,
    exit_node_id: String,
    exit_name: String,
    exit_region: String,
    entry_node_id: Option<String>,
    transport_protocol: String,
    suggested_timezone: String,
    suggested_locale: String,
    credential_revision: u64,
    underlay_bound: bool,
    expected_exit_ip: Option<String>,
    carrier_exclude_ip: Option<String>,
    created_at_ms: u64,
    telemetry: Arc<SessionTelemetry>,
    cancel: CancelToken,
    listener_task: Option<tokio::task::JoinHandle<()>>,
    reaper_task: Option<tokio::task::JoinHandle<()>>,
}

impl ActiveSession {
    fn snapshot(&self) -> SafeBrowserSessionInfo {
        let t = &self.telemetry;
        SafeBrowserSessionInfo {
            session_id: self.session_id.clone(),
            profile_id: self.profile_id.clone(),
            proxy_addr: self.proxy_addr.to_string(),
            exit_node_id: self.exit_node_id.clone(),
            exit_name: self.exit_name.clone(),
            exit_region: self.exit_region.clone(),
            entry_node_id: self.entry_node_id.clone(),
            transport_protocol: self.transport_protocol.clone(),
            suggested_timezone: self.suggested_timezone.clone(),
            suggested_locale: self.suggested_locale.clone(),
            credential_revision: self.credential_revision,
            underlay_bound: self.underlay_bound,
            expected_exit_ip: self.expected_exit_ip.clone(),
            attached_pid: *t.attached_pid.lock().unwrap_or_else(|e| e.into_inner()),
            created_at_ms: self.created_at_ms,
            lease_expires_at_ms: t.lease_expires_at_ms.load(Ordering::Acquire),
            active_streams: t.active_streams.load(Ordering::Relaxed),
            total_requests: t.total_requests.load(Ordering::Relaxed),
            bytes_tx: t.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: t.bytes_rx.load(Ordering::Relaxed),
            verified_exit_ip: t
                .verified_exit_ip
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            verified_exit_country: t
                .verified_exit_country
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            verified_exit_city: t
                .verified_exit_city
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            last_error: t
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    fn stop_tasks(&mut self) {
        self.cancel.cancel();
        if let Some(h) = self.listener_task.take() {
            h.abort();
        }
        if let Some(h) = self.reaper_task.take() {
            h.abort();
        }
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.stop_tasks();
    }
}

/// Independent manager owning all active per-profile Safe Browser proxy sessions.
pub struct SafeBrowserSessionManager {
    lease_ttl: Duration,
    sessions: Arc<Mutex<HashMap<String, ActiveSession>>>,
    carrier_exclude_refs: Arc<StdMutex<HashMap<String, usize>>>,
    shutting_down: AtomicBool,
}

impl SafeBrowserSessionManager {
    pub fn new() -> Arc<Self> {
        Self::with_lease_ttl(DEFAULT_LEASE_TTL)
    }

    pub fn with_lease_ttl(lease_ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            lease_ttl: lease_ttl.max(Duration::from_millis(50)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            carrier_exclude_refs: Arc::new(StdMutex::new(HashMap::new())),
            shutting_down: AtomicBool::new(false),
        })
    }

    /// List superadmin-granted Exit nodes from the daemon's current VPN topology snapshot
    /// (works even when daily VPN is completely OFF).
    pub async fn list_exits(&self) -> Result<Vec<SafeBrowserExitInfo>, SafeBrowserError> {
        #[cfg(feature = "vpn-client")]
        {
            let Some(vpn) = crate::vpn::primary_vpn_manager() else {
                return Ok(Vec::new());
            };
            let Some(ctx) = vpn.safe_browser_topology_snapshot().await else {
                return Ok(Vec::new());
            };
            let mut exits: Vec<SafeBrowserExitInfo> = ctx
                .topology
                .visible_exits
                .iter()
                .map(|ex| {
                    let (tz, loc) = suggest_region_environment(&ex.region_code, &ex.name);
                    let mut protocols: Vec<String> = ex
                        .direct_endpoints
                        .iter()
                        .map(|ep| ep.protocol.clone())
                        .collect();
                    if !ex.overlay_ip.trim().is_empty() && !protocols.iter().any(|p| p == "mhvf1") {
                        protocols.push("mhvf1".to_string());
                    }
                    SafeBrowserExitInfo {
                        id: ex.node_id.clone(),
                        name: ex.name.clone(),
                        region_code: ex.region_code.trim().to_ascii_uppercase(),
                        region_label: region_group_name(
                            &ex.region_code,
                            ex.region_label.as_deref(),
                        ),
                        online: ex.online && !ex.schedule_hint.is_hard_exhausted(),
                        rtt_ms: ex.rtt_ms,
                        suggested_timezone: tz.to_string(),
                        suggested_locale: loc.to_string(),
                        supports_ipv6: ex.supports_ipv6,
                        protocols,
                    }
                })
                .collect();
            exits.sort_by(|a, b| {
                b.online
                    .cmp(&a.online)
                    .then_with(|| a.rtt_ms.unwrap_or(u32::MAX).cmp(&b.rtt_ms.unwrap_or(u32::MAX)))
                    .then_with(|| a.name.cmp(&b.name))
            });
            Ok(exits)
        }
        #[cfg(not(feature = "vpn-client"))]
        {
            Err(SafeBrowserError::Unavailable(
                "Safe Browser requires a daemon compiled with vpn-client".into(),
            ))
        }
    }

    /// Create and bind a dedicated per-profile fixed-Exit loopback proxy session.
    pub async fn create_session(
        self: &Arc<Self>,
        req: CreateSafeBrowserSessionRequest,
    ) -> Result<SafeBrowserSessionInfo, SafeBrowserError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(SafeBrowserError::Unavailable(
                "daemon is shutting down".into(),
            ));
        }
        let profile_id = validate_nonempty_id(&req.profile_id, "profile_id")?;
        let exit_node_id = validate_nonempty_id(&req.exit_node_id, "exit_node_id")?;
        let entry_node_id = match req.entry_node_id.as_deref().map(str::trim) {
            Some("") | None => None,
            Some(eid) => Some(validate_nonempty_id(eid, "entry_node_id")?),
        };
        let expected_exit_ip = match req.expected_exit_ip.as_deref().map(str::trim) {
            Some("") | None => None,
            Some(ip_s) => {
                let parsed: IpAddr = ip_s.parse().map_err(|_| {
                    SafeBrowserError::Validation(format!("invalid expected_exit_ip '{ip_s}'"))
                })?;
                if is_blocked_destination_ip(parsed) {
                    return Err(SafeBrowserError::Validation(
                        "expected_exit_ip must be a public IP address".into(),
                    ));
                }
                Some(parsed.to_string())
            }
        };

        #[cfg(feature = "vpn-client")]
        {
            let vpn = crate::vpn::primary_vpn_manager().ok_or_else(|| {
                SafeBrowserError::Unavailable("VPN runtime manager is unavailable".into())
            })?;
            let ctx = vpn.safe_browser_topology_snapshot().await.ok_or_else(|| {
                SafeBrowserError::Unavailable(
                    "VPN topology is not synced yet; sign in and wait for exit grants".into(),
                )
            })?;
            let built = build_pinned_exit_outbound(&ctx, &exit_node_id, entry_node_id.as_deref())?;
            self.create_session_with_outbound(
                profile_id,
                exit_node_id,
                built.exit_name,
                built.exit_region,
                entry_node_id,
                built.transport_protocol,
                built.suggested_timezone,
                built.suggested_locale,
                built.credential_revision,
                built.underlay_bound,
                expected_exit_ip,
                built.carrier_exclude_ip,
                built.outbound,
            )
            .await
        }
        #[cfg(not(feature = "vpn-client"))]
        {
            let _ = (profile_id, exit_node_id, entry_node_id, expected_exit_ip);
            Err(SafeBrowserError::Unavailable(
                "Safe Browser requires a daemon compiled with vpn-client".into(),
            ))
        }
    }

    /// Spawn a real loopback proxy session wired to an explicit pinned `Outbound`.
    /// Used both by production `create_session` and end-to-end tests.
    #[cfg(feature = "vpn-client")]
    #[allow(clippy::too_many_arguments)]
    pub async fn create_session_with_outbound(
        self: &Arc<Self>,
        profile_id: String,
        exit_node_id: String,
        exit_name: String,
        exit_region: String,
        entry_node_id: Option<String>,
        transport_protocol: String,
        suggested_timezone: String,
        suggested_locale: String,
        credential_revision: u64,
        underlay_bound: bool,
        expected_exit_ip: Option<String>,
        carrier_exclude_ip: Option<String>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<SafeBrowserSessionInfo, SafeBrowserError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(SafeBrowserError::Unavailable(
                "daemon is shutting down".into(),
            ));
        }
        {
            let guard = self.sessions.lock().await;
            if guard.len() >= MAX_ACTIVE_SESSIONS {
                return Err(SafeBrowserError::Conflict(format!(
                    "maximum active Safe Browser sessions ({MAX_ACTIVE_SESSIONS}) reached"
                )));
            }
        }

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| {
                SafeBrowserError::Internal(format!("bind loopback proxy listener failed: {e}"))
            })?;
        let proxy_addr = listener.local_addr().map_err(|e| {
            SafeBrowserError::Internal(format!("read loopback proxy local_addr failed: {e}"))
        })?;

        let mut raw_id = [0u8; 16];
        rand::rng().fill_bytes(&mut raw_id);
        let session_id = format!("sb-{}", hex::encode(raw_id));

        let created_at_ms = now_unix_ms();
        let lease_expires_at_ms =
            created_at_ms.saturating_add(self.lease_ttl.as_millis() as u64);
        let telemetry = Arc::new(SessionTelemetry::new(lease_expires_at_ms));
        let cancel = CancelToken::new();

        if let Some(ref ip) = carrier_exclude_ip {
            self.register_carrier_exclude_ip(ip);
        }

        let listener_task = spawn_loopback_proxy_listener(
            listener,
            proxy_addr,
            outbound,
            Arc::clone(&telemetry),
            cancel.clone(),
        );

        let reaper_task = self.spawn_lease_reaper(session_id.clone(), Arc::clone(&telemetry), cancel.clone());

        let session = ActiveSession {
            session_id: session_id.clone(),
            profile_id,
            proxy_addr,
            exit_node_id,
            exit_name,
            exit_region,
            entry_node_id,
            transport_protocol,
            suggested_timezone,
            suggested_locale,
            credential_revision,
            underlay_bound,
            expected_exit_ip,
            carrier_exclude_ip,
            created_at_ms,
            telemetry,
            cancel,
            listener_task: Some(listener_task),
            reaper_task: Some(reaper_task),
        };
        let info = session.snapshot();

        // Replace any stale session for the same `profile_id` cleanly so a profile never leaks
        // two listeners simultaneously.
        let mut stale_to_drop = Vec::new();
        {
            let mut guard = self.sessions.lock().await;
            let stale_ids: Vec<String> = guard
                .iter()
                .filter(|(_, s)| s.profile_id == info.profile_id)
                .map(|(k, _)| k.clone())
                .collect();
            for sid in stale_ids {
                if let Some(mut old) = guard.remove(&sid) {
                    old.stop_tasks();
                    stale_to_drop.push(old);
                }
            }
            guard.insert(session_id.clone(), session);
        }
        for old in stale_to_drop {
            if let Some(ref ip) = old.carrier_exclude_ip {
                self.unregister_carrier_exclude_ip(ip);
            }
        }

        tracing::info!(
            session_id = %info.session_id,
            profile_id = %info.profile_id,
            exit_node_id = %info.exit_node_id,
            proxy_addr = %info.proxy_addr,
            transport = %info.transport_protocol,
            underlay_bound = info.underlay_bound,
            "safe-browser: pinned fixed-exit proxy session started"
        );
        Ok(info)
    }

    #[cfg(feature = "vpn-client")]
    fn spawn_lease_reaper(
        self: &Arc<Self>,
        session_id: String,
        telemetry: Arc<SessionTelemetry>,
        cancel: CancelToken,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let expires = telemetry.lease_expires_at_ms.load(Ordering::Acquire);
                let now = now_unix_ms();
                if now >= expires {
                    tracing::info!(
                        session_id = %session_id,
                        "safe-browser: session lease expired; tearing down listener"
                    );
                    let _ = mgr.delete_session(&session_id).await;
                    break;
                }
                let wait_ms = (expires - now).min(30_000).max(20);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                }
            }
        })
    }

    /// Bind the launched browser root PID to an active session for loopback peer verification.
    pub async fn attach_pid(
        &self,
        session_id: &str,
        pid: u32,
    ) -> Result<SafeBrowserSessionInfo, SafeBrowserError> {
        let sid = validate_session_id(session_id)?;
        if pid == 0 {
            return Err(SafeBrowserError::Validation("pid must be non-zero".into()));
        }
        let guard = self.sessions.lock().await;
        let session = guard
            .get(&sid)
            .ok_or_else(|| SafeBrowserError::NotFound(format!("session '{sid}' not found")))?;
        {
            let mut slot = session
                .telemetry
                .attached_pid
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *slot = Some(pid);
        }
        Ok(session.snapshot())
    }

    /// Query live status & traffic stats for one session.
    pub async fn get_session(&self, session_id: &str) -> Result<SafeBrowserSessionInfo, SafeBrowserError> {
        let sid = validate_session_id(session_id)?;
        let guard = self.sessions.lock().await;
        let session = guard
            .get(&sid)
            .ok_or_else(|| SafeBrowserError::NotFound(format!("session '{sid}' not found")))?;
        Ok(session.snapshot())
    }

    /// Extend the session's lease TTL (and verify its Exit grant is still active if topology exists).
    pub async fn renew_session(
        &self,
        session_id: &str,
    ) -> Result<SafeBrowserSessionInfo, SafeBrowserError> {
        let sid = validate_session_id(session_id)?;
        let (exit_node_id, cred_rev) = {
            let guard = self.sessions.lock().await;
            let session = guard
                .get(&sid)
                .ok_or_else(|| SafeBrowserError::NotFound(format!("session '{sid}' not found")))?;
            (session.exit_node_id.clone(), session.credential_revision)
        };

        // Re-check live topology grant when primary VPN manager is wired (fail closed on revocation).
        #[cfg(feature = "vpn-client")]
        if let Some(vpn) = crate::vpn::primary_vpn_manager()
            && let Some(ctx) = vpn.safe_browser_topology_snapshot().await
        {
            let still_valid = ctx.topology.visible_exits.iter().any(|ex| {
                ex.node_id == exit_node_id && ex.online && !ex.schedule_hint.is_hard_exhausted()
            }) && (cred_rev == 0 || ctx.topology.credential_rev == cred_rev);
            if !still_valid {
                let _ = self.delete_session(&sid).await;
                return Err(SafeBrowserError::Forbidden(format!(
                    "Exit '{exit_node_id}' is no longer granted/online or credentials rotated; session revoked"
                )));
            }
        }
        let _ = (exit_node_id, cred_rev);

        let guard = self.sessions.lock().await;
        let session = guard
            .get(&sid)
            .ok_or_else(|| SafeBrowserError::NotFound(format!("session '{sid}' not found")))?;
        let next_exp = now_unix_ms().saturating_add(self.lease_ttl.as_millis() as u64);
        session
            .telemetry
            .lease_expires_at_ms
            .store(next_exp, Ordering::Release);
        Ok(session.snapshot())
    }

    /// Immediately revoke, cancel all active streams, close listener, and clean up a session.
    pub async fn delete_session(&self, session_id: &str) -> Result<bool, SafeBrowserError> {
        let sid = validate_session_id(session_id)?;
        let removed = {
            let mut guard = self.sessions.lock().await;
            guard.remove(&sid)
        };
        if let Some(mut session) = removed {
            session.stop_tasks();
            if let Some(ref ip) = session.carrier_exclude_ip {
                self.unregister_carrier_exclude_ip(ip);
            }
            tracing::info!(
                session_id = %sid,
                profile_id = %session.profile_id,
                exit_node_id = %session.exit_node_id,
                "safe-browser: session stopped and cleaned up"
            );
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Execute ONE bounded HTTP(S) GET strictly through this session's own loopback proxy
    /// (zero fallback to direct or system proxy) to verify the live observed egress IP.
    pub async fn probe_exit(
        &self,
        session_id: &str,
    ) -> Result<SafeBrowserProbeExitResult, SafeBrowserError> {
        self.probe_exit_with_urls(session_id, DEFAULT_PROBE_URLS).await
    }

    pub async fn probe_exit_with_urls(
        &self,
        session_id: &str,
        urls: &[&str],
    ) -> Result<SafeBrowserProbeExitResult, SafeBrowserError> {
        let sid = validate_session_id(session_id)?;
        let (proxy_addr, exit_node_id, expected_exit_ip, telemetry) = {
            let guard = self.sessions.lock().await;
            let session = guard
                .get(&sid)
                .ok_or_else(|| SafeBrowserError::NotFound(format!("session '{sid}' not found")))?;
            (
                session.proxy_addr,
                session.exit_node_id.clone(),
                session.expected_exit_ip.clone(),
                Arc::clone(&session.telemetry),
            )
        };

        let proxy = reqwest::Proxy::all(format!("http://{proxy_addr}")).map_err(|e| {
            SafeBrowserError::Internal(format!("configure session proxy client failed: {e}"))
        })?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(PROBE_EXIT_TIMEOUT)
            .build()
            .map_err(|e| SafeBrowserError::Internal(format!("build probe HTTP client failed: {e}")))?;

        let started = tokio::time::Instant::now();
        let mut last_err = String::from("no probe URLs configured");
        for url in urls {
            match client
                .get(*url)
                .header(reqwest::header::ACCEPT, "application/json")
                .header(reqwest::header::USER_AGENT, "MeshHarbor-SafeBrowser-Probe/8.6")
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    let bytes = match resp.bytes().await {
                        Ok(b) if b.len() <= 64 * 1024 => b,
                        Ok(_) => {
                            last_err = "probe response exceeded 64 KiB cap".into();
                            continue;
                        }
                        Err(e) => {
                            last_err = format!("read probe body failed: {e}");
                            continue;
                        }
                    };
                    if let Some((ip, country, city, org)) = parse_ip_probe_json(&bytes) {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        let matches_expected_ip = expected_exit_ip
                            .as_deref()
                            .map(|exp| exp.eq_ignore_ascii_case(&ip));
                        {
                            *telemetry
                                .verified_exit_ip
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = Some(ip.clone());
                            *telemetry
                                .verified_exit_country
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = country.clone();
                            *telemetry
                                .verified_exit_city
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = city.clone();
                        }
                        if matches_expected_ip == Some(false) {
                            let msg = format!(
                                "exit IP mismatch: expected {}, observed {ip}",
                                expected_exit_ip.as_deref().unwrap_or_default()
                            );
                            telemetry.set_error(&msg);
                            return Err(SafeBrowserError::Conflict(msg));
                        }
                        {
                            *telemetry.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        }
                        return Ok(SafeBrowserProbeExitResult {
                            ok: true,
                            session_id: sid,
                            exit_node_id,
                            exit_ip: ip,
                            country,
                            city,
                            org,
                            latency_ms,
                            matches_expected_ip,
                            probed_at_ms: now_unix_ms(),
                        });
                    }
                    last_err = format!("probe endpoint '{url}' did not return a valid IP JSON");
                }
                Ok(resp) => {
                    last_err = format!("probe endpoint '{url}' returned HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = format!("probe via pinned exit failed: {e}");
                }
            }
        }

        telemetry.set_error(&last_err);
        Err(SafeBrowserError::Unavailable(last_err))
    }

    /// Immediately revoke every active session whose Exit was removed, went offline,
    /// became hard-exhausted, or whose credential revision was rotated.
    #[cfg(feature = "vpn-client")]
    pub async fn revoke_for_topology(&self, snapshot: &VpnTopologySnapshot) {
        let valid_exits: HashSet<&str> = snapshot
            .visible_exits
            .iter()
            .filter(|e| e.online && !e.schedule_hint.is_hard_exhausted())
            .map(|e| e.node_id.as_str())
            .collect();
        let valid_entries: HashSet<&str> = snapshot
            .granted_entries
            .iter()
            .filter(|e| e.online && !e.schedule_hint.is_hard_exhausted())
            .map(|e| e.node_id.as_str())
            .collect();

        let mut revoked = Vec::new();
        {
            let mut guard = self.sessions.lock().await;
            let to_revoke: Vec<String> = guard
                .iter()
                .filter(|(_, s)| {
                    let exit_ok = valid_exits.contains(s.exit_node_id.as_str());
                    let entry_ok = s
                        .entry_node_id
                        .as_deref()
                        .is_none_or(|eid| valid_entries.contains(eid));
                    let cred_ok = s.credential_revision == 0
                        || snapshot.credential_rev == 0
                        || s.credential_revision == snapshot.credential_rev;
                    !(exit_ok && entry_ok && cred_ok)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for sid in to_revoke {
                if let Some(mut s) = guard.remove(&sid) {
                    s.stop_tasks();
                    revoked.push(s);
                }
            }
        }
        for s in revoked {
            if let Some(ref ip) = s.carrier_exclude_ip {
                self.unregister_carrier_exclude_ip(ip);
            }
            tracing::warn!(
                session_id = %s.session_id,
                profile_id = %s.profile_id,
                exit_node_id = %s.exit_node_id,
                "safe-browser: revoked active session after topology/grant change"
            );
        }
    }

    /// Tear down all active sessions cleanly during daemon shutdown.
    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        let drained: Vec<ActiveSession> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for mut s in drained {
            s.stop_tasks();
            if let Some(ref ip) = s.carrier_exclude_ip {
                self.unregister_carrier_exclude_ip(ip);
            }
        }
    }

    #[cfg(feature = "vpn-client")]
    fn register_carrier_exclude_ip(&self, ip: &str) {
        let first = {
            let mut map = self
                .carrier_exclude_refs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let count = map.entry(ip.to_string()).or_insert(0);
            *count += 1;
            *count == 1
        };
        #[cfg(feature = "vpn-client")]
        if first && let Some(vpn) = crate::vpn::primary_vpn_manager() {
            vpn.add_extra_tun_exclude_ip(ip.to_string());
        }
        let _ = first;
    }

    fn unregister_carrier_exclude_ip(&self, ip: &str) {
        let removed_last = {
            let mut map = self
                .carrier_exclude_refs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(count) = map.get_mut(ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(ip);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        #[cfg(feature = "vpn-client")]
        if removed_last && let Some(vpn) = crate::vpn::primary_vpn_manager() {
            vpn.remove_extra_tun_exclude_ip(ip);
        }
        let _ = removed_last;
    }
}

fn parse_ip_probe_json(bytes: &[u8]) -> Option<(String, Option<String>, Option<String>, Option<String>)> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let ip_raw = val
        .get("ip")
        .or_else(|| val.get("query"))
        .and_then(|v| v.as_str())?
        .trim();
    let parsed: IpAddr = ip_raw.parse().ok()?;
    let country = val
        .get("country")
        .or_else(|| val.get("country_code"))
        .or_else(|| val.get("countryCode"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let city = val
        .get("city")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let org = val
        .get("org")
        .or_else(|| val.get("organization"))
        .or_else(|| val.get("isp"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Some((parsed.to_string(), country, city, org))
}

// ───────────────────────── Loopback HTTP CONNECT + Forward Proxy ─────────────────────────

#[cfg(feature = "vpn-client")]
fn spawn_loopback_proxy_listener(
    listener: tokio::net::TcpListener,
    local_addr: SocketAddr,
    outbound: Arc<dyn Outbound>,
    telemetry: Arc<SessionTelemetry>,
    cancel: CancelToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let sem = Arc::new(tokio::sync::Semaphore::new(512));
        loop {
            let permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = Arc::clone(&sem).acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };
            let (stream, peer) = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        drop(permit);
                        tracing::debug!(%e, "safe-browser proxy accept error");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                },
            };
            let _ = stream.set_nodelay(true);
            let ob = Arc::clone(&outbound);
            let tel = Arc::clone(&telemetry);
            let cancel_conn = cancel.clone();
            tokio::spawn(async move {
                let _permit = permit;
                tokio::select! {
                    biased;
                    _ = cancel_conn.cancelled() => {}
                    res = handle_proxy_connection(stream, peer, local_addr, ob, tel, cancel_conn.clone()) => {
                        if let Err(e) = res {
                            tracing::debug!(%peer, %e, "safe-browser proxy stream ended");
                        }
                    }
                }
            });
        }
    })
}

#[cfg(feature = "vpn-client")]
async fn handle_proxy_connection(
    mut client: tokio::net::TcpStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    outbound: Arc<dyn Outbound>,
    telemetry: Arc<SessionTelemetry>,
    cancel: CancelToken,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let attached_pid = *telemetry
        .attached_pid
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !verify_loopback_peer_allowed(peer, local_addr, attached_pid) {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        bail!("loopback peer {peer} rejected by Safe Browser PID guard");
    }

    // Read HTTP request header block bounded by MAX_HTTP_HEADER_BYTES and PRE_HEADER_TIMEOUT.
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                )
                .await;
            bail!("HTTP proxy header exceeded {MAX_HTTP_HEADER_BYTES} bytes");
        }
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            res = tokio::time::timeout(PRE_HEADER_TIMEOUT, client.read(&mut chunk)) => {
                match res {
                    Ok(Ok(0)) => return Ok(()),
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n").await;
                        bail!("proxy header read timed out");
                    }
                }
            }
        };
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_bytes = &buf[..header_end];
    let trailing = &buf[header_end + 4..];
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| anyhow!("non-UTF8 HTTP header"))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().ok_or_else(|| anyhow!("empty HTTP request"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or_else(|| anyhow!("missing HTTP method"))?;
    let raw_target = parts.next().ok_or_else(|| anyhow!("missing HTTP target"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    telemetry.total_requests.fetch_add(1, Ordering::Relaxed);

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = match TargetAddr::parse_host_port(raw_target) {
            Ok(t) => t,
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                bail!("invalid CONNECT target '{raw_target}'");
            }
        };
        if let Err(reason) = validate_proxy_target(&target) {
            telemetry.set_error(reason);
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            bail!("CONNECT blocked: {reason}");
        }

        let mut upstream = match dial_pinned_cancellable(&outbound, &target, &cancel).await {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("pinned exit dial failed: {e}");
                telemetry.set_error(&msg);
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(e);
            }
        };

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .context("write 200 Connection Established")?;

        if !trailing.is_empty() {
            upstream.write_all(trailing).await?;
            telemetry
                .bytes_tx
                .fetch_add(trailing.len() as u64, Ordering::Relaxed);
        }

        let _active = ActiveStreamGuard::enter(Arc::clone(&telemetry));
        relay_bidirectional_cancellable(&mut client, &mut upstream, &telemetry, &cancel).await
    } else {
        // Plain HTTP forward proxy (`GET http://host[:port]/path HTTP/1.1`).
        let headers: Vec<&str> = lines.collect();
        let (target, origin_path, host_header_val) = match parse_http_forward_target(raw_target, &headers) {
            Ok(v) => v,
            Err(reason) => {
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                bail!("invalid HTTP forward target: {reason}");
            }
        };
        if let Err(reason) = validate_proxy_target(&target) {
            telemetry.set_error(reason);
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            bail!("HTTP forward blocked: {reason}");
        }

        let mut upstream = match dial_pinned_cancellable(&outbound, &target, &cancel).await {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("pinned exit dial failed: {e}");
                telemetry.set_error(&msg);
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(e);
            }
        };

        // Reconstruct origin-form HTTP/1.1 request, stripping proxy hop-by-hop headers.
        let mut rebuilt = String::with_capacity(head_str.len() + 64);
        rebuilt.push_str(method);
        rebuilt.push(' ');
        rebuilt.push_str(&origin_path);
        rebuilt.push(' ');
        rebuilt.push_str(if version.starts_with("HTTP/") { version } else { "HTTP/1.1" });
        rebuilt.push_str("\r\n");

        let mut saw_host = false;
        for h in headers {
            if h.is_empty() {
                continue;
            }
            let Some((name, _val)) = h.split_once(':') else {
                continue;
            };
            let lname = name.trim().to_ascii_lowercase();
            if matches!(
                lname.as_str(),
                "proxy-connection" | "proxy-authorization" | "connection"
            ) {
                continue;
            }
            if lname == "host" {
                saw_host = true;
            }
            rebuilt.push_str(h);
            rebuilt.push_str("\r\n");
        }
        if !saw_host {
            rebuilt.push_str("Host: ");
            rebuilt.push_str(&host_header_val);
            rebuilt.push_str("\r\n");
        }
        rebuilt.push_str("Connection: close\r\n\r\n");

        upstream.write_all(rebuilt.as_bytes()).await?;
        let mut sent = rebuilt.len() as u64;
        if !trailing.is_empty() {
            upstream.write_all(trailing).await?;
            sent += trailing.len() as u64;
        }
        telemetry.bytes_tx.fetch_add(sent, Ordering::Relaxed);

        let _active = ActiveStreamGuard::enter(Arc::clone(&telemetry));
        relay_bidirectional_cancellable(&mut client, &mut upstream, &telemetry, &cancel).await
    }
}

#[cfg(feature = "vpn-client")]
async fn dial_pinned_cancellable(
    outbound: &Arc<dyn Outbound>,
    target: &TargetAddr,
    cancel: &CancelToken,
) -> Result<meshharbor_vpn_core::outbounds::OutboundStream> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => bail!("session cancelled"),
        res = tokio::time::timeout(OUTBOUND_DIAL_TIMEOUT, outbound.dial_tcp(target)) => {
            match res {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(e)) => Err(e),
                Err(_) => bail!("outbound dial timed out after {OUTBOUND_DIAL_TIMEOUT:?}"),
            }
        }
    }
}

#[cfg(feature = "vpn-client")]
async fn relay_bidirectional_cancellable(
    client: &mut tokio::net::TcpStream,
    upstream: &mut meshharbor_vpn_core::outbounds::OutboundStream,
    telemetry: &SessionTelemetry,
    cancel: &CancelToken,
) -> Result<()> {
    let copy_res = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(()),
        res = tokio::io::copy_bidirectional(client, upstream) => res,
    };
    if let Ok((tx, rx)) = copy_res {
        telemetry.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        telemetry.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    }
    Ok(())
}

#[cfg(feature = "vpn-client")]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(feature = "vpn-client")]
fn parse_http_forward_target(
    raw_target: &str,
    headers: &[&str],
) -> Result<(TargetAddr, String, String), &'static str> {
    if let Some(rest) = raw_target
        .strip_prefix("http://")
        .or_else(|| raw_target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err("userinfo in proxy URL is forbidden");
        }
        let target = parse_authority_with_default_port(authority, 80)?;
        return Ok((target, path.to_string(), authority.to_string()));
    }
    if raw_target.starts_with("https://") || raw_target.starts_with("HTTPS://") {
        return Err("https:// must use HTTP CONNECT tunnel");
    }
    // Origin-form request with Host header.
    let host_hdr = headers
        .iter()
        .find_map(|h| {
            let (k, v) = h.split_once(':')?;
            k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
        })
        .ok_or("missing Host header")?;
    let target = parse_authority_with_default_port(host_hdr, 80)?;
    let path = if raw_target.starts_with('/') {
        raw_target.to_string()
    } else {
        format!("/{raw_target}")
    };
    Ok((target, path, host_hdr.to_string()))
}

#[cfg(feature = "vpn-client")]
fn parse_authority_with_default_port(
    authority: &str,
    default_port: u16,
) -> Result<TargetAddr, &'static str> {
    let a = authority.trim();
    if a.is_empty() {
        return Err("empty authority");
    }
    if a.starts_with('[') {
        if a.contains("]:") {
            return TargetAddr::parse_host_port(a).map_err(|_| "invalid IPv6 authority");
        }
        let host = a.trim_start_matches('[').trim_end_matches(']');
        let ip: Ipv6Addr = host.parse().map_err(|_| "invalid IPv6 literal")?;
        return Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), default_port)));
    }
    if a.contains(':') {
        return TargetAddr::parse_host_port(a).map_err(|_| "invalid host:port authority");
    }
    if let Ok(ip) = a.parse::<IpAddr>() {
        Ok(TargetAddr::Socket(SocketAddr::new(ip, default_port)))
    } else {
        Ok(TargetAddr::Domain(a.to_string(), default_port))
    }
}

// ───────────────────────── Unit & Real Loopback E2E Tests ─────────────────────────

#[cfg(all(test, feature = "vpn-client"))]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use meshharbor_vpn_core::outbounds::{OutboundStream, OutboundUdpSocket};
    use meshharbor_vpn_core::types::TransportCaps;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Recording mock Outbound that captures every `TargetAddr` verbatim (proving
    /// `TargetAddr::Domain` preservation with zero local DNS) and serves an in-memory duplex echo/HTTP responder.
    struct MockPinnedOutbound {
        recorded_targets: Arc<StdMutex<Vec<TargetAddr>>>,
        mode: MockMode,
    }

    #[derive(Clone)]
    enum MockMode {
        /// Echoes `EXITED:<target>:` followed by mirrored client bytes.
        EchoBanner,
        /// Serves a single HTTP/1.1 JSON response (for forward HTTP & `probe-exit` tests).
        HttpJson(String),
        /// Holds the stream open until client/proxy closes it (for cancellation tests).
        HoldOpen(Arc<Notify>),
    }

    #[async_trait]
    impl Outbound for MockPinnedOutbound {
        fn name(&self) -> &str {
            "mock-pinned-exit"
        }
        fn kind(&self) -> &'static str {
            "mock"
        }
        fn capabilities(&self) -> TransportCaps {
            TransportCaps::default()
        }
        async fn dial_tcp(&self, target: &TargetAddr) -> Result<OutboundStream> {
            self.recorded_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(target.clone());
            let (client_side, mut server_side) = tokio::io::duplex(8192);
            let mode = self.mode.clone();
            let target_str = target.host_port_string();
            tokio::spawn(async move {
                match mode {
                    MockMode::EchoBanner => {
                        let _ = server_side
                            .write_all(format!("EXITED:{target_str}\n").as_bytes())
                            .await;
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = server_side.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if server_side.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                    MockMode::HttpJson(body) => {
                        // Consume request headers briefly then send HTTP 200 JSON.
                        let mut req_buf = [0u8; 2048];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(200),
                            server_side.read(&mut req_buf),
                        )
                        .await;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = server_side.write_all(resp.as_bytes()).await;
                        let _ = server_side.shutdown().await;
                    }
                    MockMode::HoldOpen(notify) => {
                        let _ = server_side.write_all(b"READY\n").await;
                        notify.notified().await;
                    }
                }
            });
            Ok(Box::new(client_side))
        }
        async fn dial_udp(&self, _target: &TargetAddr) -> Result<Box<dyn OutboundUdpSocket>> {
            bail!("UDP disabled in Safe Browser mock")
        }
    }

    async fn spawn_test_session(
        mgr: &Arc<SafeBrowserSessionManager>,
        profile_id: &str,
        exit_id: &str,
        expected_exit_ip: Option<String>,
        mode: MockMode,
    ) -> (SafeBrowserSessionInfo, Arc<StdMutex<Vec<TargetAddr>>>) {
        let recorded = Arc::new(StdMutex::new(Vec::new()));
        let ob: Arc<dyn Outbound> = Arc::new(MockPinnedOutbound {
            recorded_targets: Arc::clone(&recorded),
            mode,
        });
        let info = mgr
            .create_session_with_outbound(
                profile_id.into(),
                exit_id.into(),
                "Tokyo Home".into(),
                "JP".into(),
                None,
                "vless-reality".into(),
                "Asia/Tokyo".into(),
                "ja-JP".into(),
                7,
                false,
                expected_exit_ip,
                None,
                ob,
            )
            .await
            .expect("create test session");
        (info, recorded)
    }

    #[tokio::test]
    async fn loopback_proxy_routes_connect_and_forward_http_preserving_domain_target() {
        let mgr = SafeBrowserSessionManager::new();
        let (info, recorded) =
            spawn_test_session(&mgr, "prof-1", "exit-jp-1", None, MockMode::EchoBanner).await;
        let proxy_addr: SocketAddr = info.proxy_addr.parse().unwrap();

        // 1. Real HTTP CONNECT with domain target (NEVER resolved locally!).
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 256];
        let n = s.read(&mut resp).await.unwrap();
        let head = String::from_utf8_lossy(&resp[..n]);
        assert!(head.starts_with("HTTP/1.1 200 Connection Established"), "got: {head}");

        s.write_all(b"hello-claude").await.unwrap();
        let mut echo = vec![0u8; 256];
        let mut total = String::new();
        while !total.contains("hello-claude") {
            let m = tokio::time::timeout(Duration::from_secs(2), s.read(&mut echo))
                .await
                .unwrap()
                .unwrap();
            assert!(m > 0);
            total.push_str(&String::from_utf8_lossy(&echo[..m]));
        }
        assert!(total.contains("EXITED:claude.ai:443"), "got: {total}");
        drop(s);

        // Verify TargetAddr::Domain("claude.ai", 443) reached the pinned outbound verbatim!
        {
            let targets = recorded.lock().unwrap();
            assert_eq!(targets.as_slice(), &[TargetAddr::Domain("claude.ai".into(), 443)]);
        }

        // 2. Real HTTP forward proxy request (`GET http://example.com/hello HTTP/1.1`).
        let (info_http, recorded_http) = spawn_test_session(
            &mgr,
            "prof-http",
            "exit-jp-1",
            None,
            MockMode::HttpJson(r#"{"ok":true,"via":"pinned-exit"}"#.into()),
        )
        .await;
        let http_addr: SocketAddr = info_http.proxy_addr.parse().unwrap();
        let mut hs = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        hs.write_all(
            b"GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        let mut body = String::new();
        hs.read_to_string(&mut body).await.unwrap();
        assert!(body.contains("200 OK"), "got: {body}");
        assert!(body.contains(r#"{"ok":true,"via":"pinned-exit"}"#), "got: {body}");
        {
            let targets = recorded_http.lock().unwrap();
            assert_eq!(
                targets.as_slice(),
                &[TargetAddr::Domain("example.com".into(), 80)]
            );
        }

        let snap = mgr.get_session(&info.session_id).await.unwrap();
        assert!(snap.total_requests >= 1);
        assert!(snap.bytes_tx > 0);
        assert!(snap.bytes_rx > 0);
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn loopback_proxy_rejects_private_loopback_and_metadata_destinations_fail_closed() {
        let mgr = SafeBrowserSessionManager::new();
        let (info, recorded) =
            spawn_test_session(&mgr, "prof-ssrf", "exit-jp-1", None, MockMode::EchoBanner).await;
        let proxy_addr: SocketAddr = info.proxy_addr.parse().unwrap();

        let forbidden_targets = [
            "127.0.0.1:80",
            "169.254.169.254:80",
            "10.0.0.1:443",
            "172.16.0.5:443",
            "192.168.1.1:80",
            "100.64.0.1:18443",
            "[::1]:443",
            "[fe80::1]:80",
            "[fc00::1]:443",
            "[::ffff:127.0.0.1]:80",
            "localhost:8080",
            "metadata.google.internal:80",
            "printer.local:631",
        ];

        for target in forbidden_targets {
            let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "expected 403 Forbidden for {target}, got: {resp}"
            );
        }

        // Also test plain HTTP forward SSRF to cloud metadata.
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");

        // ZERO dials must ever have reached the pinned outbound!
        assert!(
            recorded.lock().unwrap().is_empty(),
            "SSRF targets must never dial outbound"
        );
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn session_delete_and_topology_revocation_cancel_active_streams_immediately() {
        let mgr = SafeBrowserSessionManager::new();
        let hold = Arc::new(Notify::new());
        let (info, _) = spawn_test_session(
            &mgr,
            "prof-cancel",
            "exit-jp-1",
            None,
            MockMode::HoldOpen(Arc::clone(&hold)),
        )
        .await;
        let proxy_addr: SocketAddr = info.proxy_addr.parse().unwrap();

        // Open a streaming CONNECT tunnel that stays idle open.
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(b"CONNECT stream.example.com:443 HTTP/1.1\r\nHost: stream.example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 128];
        let mut seen = String::new();
        while !seen.contains("READY\n") {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }

        // DELETE session -> active stream MUST terminate immediately & listener closes.
        assert!(mgr.delete_session(&info.session_id).await.unwrap());
        let eof = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .expect("active stream must abort immediately on delete");
        assert!(
            matches!(eof, Ok(0) | Err(_)),
            "expected EOF/reset after session delete, got {eof:?}"
        );
        assert!(
            tokio::net::TcpStream::connect(proxy_addr).await.is_err(),
            "revoked listener must not accept new connections"
        );

        // Topology revocation test: start a new session on exit-jp-1, then push topology removing exit-jp-1.
        let (info2, _) = spawn_test_session(
            &mgr,
            "prof-topo",
            "exit-jp-1",
            None,
            MockMode::HoldOpen(Arc::clone(&hold)),
        )
        .await;
        let addr2: SocketAddr = info2.proxy_addr.parse().unwrap();
        let topo = VpnTopologySnapshot {
            visible_exits: vec![], // exit-jp-1 revoked!
            credential_rev: 7,
            ..Default::default()
        };
        mgr.revoke_for_topology(&topo).await;
        assert!(mgr.get_session(&info2.session_id).await.is_err());
        assert!(tokio::net::TcpStream::connect(addr2).await.is_err());
    }

    #[tokio::test]
    async fn lease_expiry_automatically_tears_down_unrenewed_session_listener() {
        let mgr = SafeBrowserSessionManager::with_lease_ttl(Duration::from_millis(120));
        let (info, _) =
            spawn_test_session(&mgr, "prof-lease", "exit-jp-1", None, MockMode::EchoBanner).await;
        let proxy_addr: SocketAddr = info.proxy_addr.parse().unwrap();

        // Renew once at 60ms -> must still be alive at 110ms.
        tokio::time::sleep(Duration::from_millis(60)).await;
        mgr.renew_session(&info.session_id).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(mgr.get_session(&info.session_id).await.is_ok());

        // Stop renewing -> must auto-clean shortly after 120ms TTL.
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(
            mgr.get_session(&info.session_id).await.is_err(),
            "expired session should be reaped automatically"
        );
        assert!(
            tokio::net::TcpStream::connect(proxy_addr).await.is_err(),
            "expired session listener must be closed"
        );
    }

    #[tokio::test]
    async fn probe_exit_routes_through_session_proxy_and_enforces_expected_ip() {
        let mgr = SafeBrowserSessionManager::new();
        let (info, recorded) = spawn_test_session(
            &mgr,
            "prof-probe",
            "exit-jp-1",
            Some("203.0.113.77".into()),
            MockMode::HttpJson(
                r#"{"ip":"203.0.113.77","country":"JP","city":"Tokyo","org":"AS2516 KDDI"}"#.into(),
            ),
        )
        .await;

        let res = mgr
            .probe_exit_with_urls(&info.session_id, &["http://ip-probe.example.test/json"])
            .await
            .expect("probe through pinned proxy should succeed");
        assert!(res.ok);
        assert_eq!(res.exit_ip, "203.0.113.77");
        assert_eq!(res.country.as_deref(), Some("JP"));
        assert_eq!(res.city.as_deref(), Some("Tokyo"));
        assert_eq!(res.matches_expected_ip, Some(true));
        assert_eq!(
            recorded.lock().unwrap().as_slice(),
            &[TargetAddr::Domain("ip-probe.example.test".into(), 80)]
        );

        let snap = mgr.get_session(&info.session_id).await.unwrap();
        assert_eq!(snap.verified_exit_ip.as_deref(), Some("203.0.113.77"));

        // Mismatched expected_exit_ip MUST fail closed with Conflict!
        let (info_bad, _) = spawn_test_session(
            &mgr,
            "prof-probe-mismatch",
            "exit-jp-1",
            Some("198.51.100.1".into()),
            MockMode::HttpJson(r#"{"ip":"203.0.113.77","country":"JP"}"#.into()),
        )
        .await;
        let err = mgr
            .probe_exit_with_urls(&info_bad.session_id, &["http://ip-probe.example.test/json"])
            .await
            .unwrap_err();
        assert!(matches!(err, SafeBrowserError::Conflict(_)), "got: {err:?}");
        mgr.shutdown().await;
    }

    #[test]
    fn region_environment_suggestions_cover_key_exit_regions() {
        assert_eq!(suggest_region_environment("JP", "Tokyo Home"), ("Asia/Tokyo", "ja-JP"));
        assert_eq!(suggest_region_environment("US", "LA Residential"), ("America/Los_Angeles", "en-US"));
        assert_eq!(suggest_region_environment("US", "New York Clean"), ("America/New_York", "en-US"));
        assert_eq!(suggest_region_environment("HK", "HK BGP"), ("Asia/Hong_Kong", "zh-HK"));
        assert_eq!(suggest_region_environment("SG", "SG Direct"), ("Asia/Singapore", "en-SG"));
        assert_eq!(suggest_region_environment("GB", "London"), ("Europe/London", "en-GB"));
    }
}
