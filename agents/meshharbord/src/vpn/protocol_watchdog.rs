// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Network-Aware Automatic Protocol Selection & Downlink-Blackhole Watchdog for Mihomo.
//!
//! Operates **STRICTLY** when the active subscription profile is MeshHarbor's `auto`
//! profile (`subscriptions::AUTO_PROFILE_ID`). User-imported external Clash/Shadowrocket
//! profiles are NEVER inspected or mutated.
//!
//! Lifecycle & Concurrency Invariants:
//! - One cancellable background task bound to a single active Mihomo generation
//!   (`watch::Receiver<bool>` + `Arc<AtomicBool>` `shutting_down` + `MihomoRuntimeHandle::try_check_exited`).
//! - `stop_and_wait()` MUST be awaited BEFORE hot-reloading Mihomo with a new config so an
//!   outgoing `auto` watchdog can NEVER mutate a newly loaded external subscription profile.
//! - `ProtocolSelector` mutex is pure in-memory and NEVER held across `.await`.
//! - All Mihomo selector mutations (`PUT /proxies/{group}`) are serialized with user manual
//!   selections via `selector_write_lock` and fenced by BOTH `manual_selection_epoch` AND
//!   `network_epoch` so automatic switching can NEVER overwrite a newer manual selection or
//!   poison a newly roamed clean network.
//! - Every blackhole failover requires untruncated `/connections` observation + active HTTP
//!   204 confirmation (`3500ms`) + fresh `/connections` re-verification before selectively
//!   closing ONLY still-stalled `download == 0` connection IDs.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use futures::future::join_all;
use meshharbor_vpn_core::is_mesh_overlay_ip;
use meshharbor_vpn_core::protocol_selector::{
    AutoProtocolFailoverEvent, BlackholeTracker, DEFAULT_MULTI_CONN_STALL_THRESHOLD,
    DEFAULT_PROBE_DEBOUNCE, DEFAULT_SINGLE_CONN_STALL_THRESHOLD, NetworkFingerprint,
    ProtocolSelector, ProtocolTraversalTier, ProxyProtocolCandidate, StalledConnectionSample,
    is_non_failover_proxy_name,
};
use meshharbor_vpn_core::templates::GROUP_NODE_SELECT;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tunnel_core::localapi::LocalVpnAutoProtocolStatus;

use super::mihomo_api::{MihomoProxiesSnapshot, MihomoProxyEntry, MihomoRuntimeHandle};
use super::mihomo_config::is_hidden_internal_outbound;
use super::subscriptions::{self, AUTO_PROFILE_ID};

pub const DEFAULT_WATCHDOG_POLL_INTERVAL: Duration = Duration::from_secs(6);
pub const DEFAULT_WATCHDOG_PROBE_TIMEOUT_MS: u32 = 3_500;
pub const DEFAULT_MAX_CONCURRENT_FALLBACK_PROBES: usize = 4;
const CLOSE_BATCH_CONCURRENCY: usize = 8;
const DEFAULT_STARTUP_SETTLE_DELAY: Duration = Duration::from_millis(250);
const CONTROLLER_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SELECTOR_WALK_DEPTH: usize = 8;

/// Tunable parameters for the Mihomo automatic protocol selection watchdog.
#[derive(Debug, Clone)]
pub struct ProtocolWatchdogConfig {
    pub poll_interval: Duration,
    pub probe_timeout_ms: u32,
    pub max_concurrent_fallback_probes: usize,
    pub multi_stall_threshold: Duration,
    pub single_stall_threshold: Duration,
    pub probe_debounce: Duration,
    pub startup_settle_delay: Duration,
}

impl Default for ProtocolWatchdogConfig {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_WATCHDOG_POLL_INTERVAL,
            probe_timeout_ms: DEFAULT_WATCHDOG_PROBE_TIMEOUT_MS,
            max_concurrent_fallback_probes: DEFAULT_MAX_CONCURRENT_FALLBACK_PROBES,
            multi_stall_threshold: DEFAULT_MULTI_CONN_STALL_THRESHOLD,
            single_stall_threshold: DEFAULT_SINGLE_CONN_STALL_THRESHOLD,
            probe_debounce: DEFAULT_PROBE_DEBOUNCE,
            startup_settle_delay: DEFAULT_STARTUP_SETTLE_DELAY,
        }
    }
}

/// Derive a stable, privacy-preserving network identity key from the host's active
/// non-overlay interface subnet prefixes (plus default gateway IP/MAC on Linux) and
/// the default interface token from `netstate` roam summaries.
///
/// Unlike raw `netstate` transition strings (`addrs +1/-1 ifaces=3 (was 3, addrs 4→4)`),
/// different Wi-Fi/cellular networks on the same interface (`wlan0` campus vs `wlan0` home)
/// hash to distinct fingerprints, while returning to the same network reproduces the exact
/// same key. Explicit non-netstate labels (used in unit tests) pass through untouched.
pub fn compute_host_network_fingerprint(summary: &str) -> String {
    let trimmed = summary.trim();
    let is_host_event = trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("boot")
        || trimmed.eq_ignore_ascii_case("sleep-wake")
        || trimmed.eq_ignore_ascii_case("sleep_wake")
        || trimmed.contains("default_moved=")
        || trimmed.contains("v4_default=")
        || trimmed.contains("addrs ");
    if !is_host_event {
        return NetworkFingerprint::from_summary(trimmed).to_string();
    }

    let mut tokens: Vec<String> = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            let ip = iface.addr.ip();
            if is_ignored_fingerprint_ip(ip) {
                continue;
            }
            match iface.addr {
                if_addrs::IfAddr::V4(v4) => {
                    let net_u32 = u32::from(v4.ip) & u32::from(v4.netmask);
                    let net_ip = std::net::Ipv4Addr::from(net_u32);
                    let prefix_len = u32::from(v4.netmask).count_ones();
                    tokens.push(format!(
                        "{}:v4:{}/{}",
                        iface.name.to_ascii_lowercase(),
                        net_ip,
                        prefix_len
                    ));
                }
                if_addrs::IfAddr::V6(v6) => {
                    let segs = v6.ip.segments();
                    tokens.push(format!(
                        "{}:v6:{:x}:{:x}:{:x}:{:x}::/64",
                        iface.name.to_ascii_lowercase(),
                        segs[0],
                        segs[1],
                        segs[2],
                        segs[3]
                    ));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Some(gw_token) = read_linux_default_gateway_token() {
        tokens.push(gw_token);
    }

    if tokens.is_empty() {
        return NetworkFingerprint::from_summary(trimmed).to_string();
    }

    tokens.sort();
    tokens.dedup();
    // Hash strictly the observed host network topology (interface prefixes + default gateway
    // IP/MAC) so boot, sleep-wake, and netstate roams on the SAME network always produce the
    // exact same key without event-label drift.
    let mut hasher = Sha256::new();
    hasher.update(b"mh-net-fp-v2\0");
    for t in &tokens {
        hasher.update(b"\0");
        hasher.update(t.as_bytes());
    }
    let digest = hasher.finalize();
    let short_hex = hex::encode(&digest[..8]);
    NetworkFingerprint::from_summary(&format!("net:{short_hex}")).to_string()
}

fn is_ignored_fingerprint_ip(ip: IpAddr) -> bool {
    if is_mesh_overlay_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let fake_ip = o[0] == 198 && (o[1] & 0xFE) == 18;
            v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || fake_ip
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let link_local = (s[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || link_local
        }
    }
}

#[cfg(target_os = "linux")]
fn read_linux_default_gateway_token() -> Option<String> {
    let route_txt = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String, std::net::Ipv4Addr)> = None;
    for line in route_txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = u32::from_str_radix(cols[1], 16).ok()?;
        let gw_raw = u32::from_str_radix(cols[2], 16).ok()?;
        let flags = u32::from_str_radix(cols[3], 16).ok()?;
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2) with destination 0.0.0.0
        if dest == 0 && (flags & 0x3) == 0x3 && gw_raw != 0 {
            let gw_ip = std::net::Ipv4Addr::from(gw_raw.to_ne_bytes());
            if best.as_ref().is_none_or(|(m, _, _)| metric < *m) {
                best = Some((metric, iface.to_ascii_lowercase(), gw_ip));
            }
        }
    }
    let (_, iface, gw_ip) = best?;
    let gw_ip_str = gw_ip.to_string();
    let gw_mac = std::fs::read_to_string("/proc/net/arp")
        .ok()
        .and_then(|arp| {
            arp.lines().skip(1).find_map(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 6
                    && cols[0] == gw_ip_str
                    && cols[5].eq_ignore_ascii_case(&iface)
                    && cols[3] != "00:00:00:00:00:00"
                {
                    Some(cols[3].to_ascii_lowercase())
                } else {
                    None
                }
            })
        })
        .unwrap_or_default();
    Some(format!("gw:{iface}:{gw_ip_str}:{gw_mac}"))
}

#[derive(Debug, Clone)]
enum WatchdogTrigger {
    Startup {
        seq: u64,
    },
    Roam {
        seq: u64,
        summary: String,
        expected_network_epoch: Option<u64>,
    },
}

/// Cancellable handle owning one generation of the Mihomo auto-protocol watchdog task.
///
/// Calling [`Self::stop_and_wait`] cancels, aborts, and awaits task termination so no
/// in-flight request can outlive a Mihomo hot-reload or profile switch.
pub struct ProtocolWatchdogHandle {
    cancel_tx: watch::Sender<bool>,
    trigger_tx: watch::Sender<WatchdogTrigger>,
    trigger_seq: AtomicU64,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ProtocolWatchdogHandle {
    /// Non-blockingly signal the watchdog that an OS network roam occurred.
    pub fn notify_roam(&self, summary: &str) {
        let seq = self.trigger_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let _ = self.trigger_tx.send_replace(WatchdogTrigger::Roam {
            seq,
            summary: summary.to_string(),
            expected_network_epoch: None,
        });
    }

    /// Epoch-fenced variant of [`Self::notify_roam`] carrying the exact `network_epoch`
    /// assigned when `handle_network_roam` updated `ProtocolSelector`, so a delayed older
    /// notification can NEVER revert a newer network fingerprint.
    pub fn notify_roam_at_epoch(&self, summary: &str, expected_network_epoch: u64) {
        let seq = self.trigger_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let _ = self.trigger_tx.send_replace(WatchdogTrigger::Roam {
            seq,
            summary: summary.to_string(),
            expected_network_epoch: Some(expected_network_epoch),
        });
    }

    /// Synchronously cancel and abort the watchdog task immediately.
    pub fn stop(mut self) {
        let _ = self.cancel_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    /// Cancel, abort, and await task termination before hot-reloading or switching profiles.
    pub async fn stop_and_wait(mut self) {
        let _ = self.cancel_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    #[cfg(test)]
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(|t| t.is_finished())
    }
}

impl Drop for ProtocolWatchdogHandle {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Convert core [`ProtocolSelector`] status into the backwards-compatible LocalAPI DTO.
pub fn to_local_auto_protocol_status(
    selector: &ProtocolSelector,
    active: bool,
) -> LocalVpnAutoProtocolStatus {
    let snap = selector.status_snapshot(active);
    LocalVpnAutoProtocolStatus {
        active: snap.active,
        network_fingerprint: snap.network_fingerprint,
        active_tier: snap.active_tier.map(|t| t.as_str().to_string()),
        switched_from: snap.switched_from,
        switched_to: snap.switched_to,
        last_switch_reason: snap.last_switch_reason,
        switched_at_ms: snap.switched_at_ms,
        active_failover_count: snap.active_failovers.len(),
    }
}

/// Spawn one cancellable background watchdog task bound to `mihomo` if and ONLY if
/// `profile_id == "auto"` and at least one candidate node exists.
///
/// Returns `None` for any external/custom subscription profile so external profiles are
/// guaranteed 100% untouched.
#[allow(clippy::too_many_arguments)]
pub fn spawn_protocol_watchdog(
    profile_id: &str,
    candidates: Vec<ProxyProtocolCandidate>,
    mihomo: Arc<MihomoRuntimeHandle>,
    selector: Arc<StdMutex<ProtocolSelector>>,
    selector_write_lock: Arc<tokio::sync::Mutex<()>>,
    shutting_down: Arc<AtomicBool>,
    config: ProtocolWatchdogConfig,
) -> Option<ProtocolWatchdogHandle> {
    if profile_id != AUTO_PROFILE_ID
        || candidates.is_empty()
        || shutting_down.load(Ordering::Acquire)
    {
        return None;
    }

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let (trigger_tx, mut trigger_rx) = watch::channel(WatchdogTrigger::Startup { seq: 1 });
    let profile_id_owned = profile_id.to_string();

    let task = tokio::spawn(async move {
        let mut tracker = BlackholeTracker::with_thresholds(
            config.multi_stall_threshold,
            config.single_stall_threshold,
            config.probe_debounce,
        );

        if !config.startup_settle_delay.is_zero() {
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(config.startup_settle_delay) => {}
            }
        }

        if is_stopped(&cancel_rx, &shutting_down, &mihomo) {
            return;
        }

        // Run initial startup fast probe immediately.
        let initial_trigger = trigger_rx.borrow_and_update().clone();
        let mut last_handled_seq = match initial_trigger {
            WatchdogTrigger::Startup { seq } => {
                run_startup_or_roam_probe(
                    &profile_id_owned,
                    &candidates,
                    &mihomo,
                    &selector,
                    &selector_write_lock,
                    &mut tracker,
                    &cancel_rx,
                    &shutting_down,
                    &config,
                    None,
                    None,
                )
                .await;
                seq
            }
            WatchdogTrigger::Roam {
                seq,
                summary,
                expected_network_epoch,
            } => {
                run_startup_or_roam_probe(
                    &profile_id_owned,
                    &candidates,
                    &mihomo,
                    &selector,
                    &selector_write_lock,
                    &mut tracker,
                    &cancel_rx,
                    &shutting_down,
                    &config,
                    Some(&summary),
                    expected_network_epoch,
                )
                .await;
                seq
            }
        };

        let mut ticker = tokio::time::interval(config.poll_interval.max(Duration::from_millis(10)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so the steady-state poll starts after `poll_interval`.
        ticker.tick().await;

        loop {
            if is_stopped(&cancel_rx, &shutting_down, &mihomo) {
                break;
            }

            tokio::select! {
                biased;
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                }
                res = trigger_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let trig = trigger_rx.borrow().clone();
                    match trig {
                        WatchdogTrigger::Startup { seq } if seq != last_handled_seq => {
                            last_handled_seq = seq;
                            run_startup_or_roam_probe(
                                &profile_id_owned,
                                &candidates,
                                &mihomo,
                                &selector,
                                &selector_write_lock,
                                &mut tracker,
                                &cancel_rx,
                                &shutting_down,
                                &config,
                                None,
                                None,
                            )
                            .await;
                        }
                        WatchdogTrigger::Roam {
                            seq,
                            summary,
                            expected_network_epoch,
                        } if seq != last_handled_seq => {
                            last_handled_seq = seq;
                            run_startup_or_roam_probe(
                                &profile_id_owned,
                                &candidates,
                                &mihomo,
                                &selector,
                                &selector_write_lock,
                                &mut tracker,
                                &cancel_rx,
                                &shutting_down,
                                &config,
                                Some(&summary),
                                expected_network_epoch,
                            )
                            .await;
                        }
                        _ => {}
                    }
                }
                _ = ticker.tick() => {
                    if is_stopped(&cancel_rx, &shutting_down, &mihomo) {
                        break;
                    }
                    run_blackhole_poll_tick(
                        &profile_id_owned,
                        &candidates,
                        &mihomo,
                        &selector,
                        &selector_write_lock,
                        &mut tracker,
                        &cancel_rx,
                        &shutting_down,
                        &config,
                    )
                    .await;
                }
            }
        }
    });

    Some(ProtocolWatchdogHandle {
        cancel_tx,
        trigger_tx,
        trigger_seq: AtomicU64::new(1),
        task: Some(task),
    })
}

#[inline]
fn is_stopped(
    cancel_rx: &watch::Receiver<bool>,
    shutting_down: &AtomicBool,
    mihomo: &MihomoRuntimeHandle,
) -> bool {
    *cancel_rx.borrow()
        || shutting_down.load(Ordering::Acquire)
        || mihomo.try_check_exited().is_some()
}

#[inline]
fn epochs_match(
    selector: &Arc<StdMutex<ProtocolSelector>>,
    expected_manual_epoch: u64,
    expected_network_epoch: u64,
) -> bool {
    let sel = selector.lock().unwrap_or_else(|e| e.into_inner());
    sel.manual_selection_epoch() == expected_manual_epoch
        && sel.network_epoch() == expected_network_epoch
}

/// Atomically serialize automatic `PUT /proxies/{group}` against concurrent user manual
/// selections via `selector_write_lock`, fencing BOTH `manual_selection_epoch` and
/// `network_epoch` while holding the write lock.
#[allow(clippy::too_many_arguments)]
async fn fenced_select_proxy(
    mihomo: &MihomoRuntimeHandle,
    selector: &Arc<StdMutex<ProtocolSelector>>,
    selector_write_lock: &Arc<tokio::sync::Mutex<()>>,
    cancel_rx: &watch::Receiver<bool>,
    shutting_down: &AtomicBool,
    expected_manual_epoch: u64,
    expected_network_epoch: u64,
    group: &str,
    member: &str,
) -> bool {
    let _write_guard = selector_write_lock.lock().await;
    if is_stopped(cancel_rx, shutting_down, mihomo)
        || !epochs_match(selector, expected_manual_epoch, expected_network_epoch)
    {
        return false;
    }
    mihomo.select_proxy(group, member).await.is_ok()
}

fn is_selector_group(entry: &MihomoProxyEntry) -> bool {
    entry.is_group()
        && matches!(
            entry.kind.trim().to_ascii_lowercase().as_str(),
            "selector" | "select"
        )
}

fn resolve_proxy_leaf(proxies: &MihomoProxiesSnapshot, start: &str) -> Option<String> {
    let mut current = start.trim();
    let mut visited: HashSet<&str> = HashSet::new();
    for _ in 0..MAX_SELECTOR_WALK_DEPTH {
        if current.is_empty() || !visited.insert(current) {
            return None;
        }
        let entry = proxies.proxies.get(current)?;
        if entry.is_group() {
            let next = entry.now.as_deref()?.trim();
            if next.is_empty() || is_hidden_internal_outbound(next) {
                return None;
            }
            current = next;
        } else {
            return Some(current.to_string());
        }
    }
    None
}

fn resolve_effective_leaf_and_selector(
    proxies: &MihomoProxiesSnapshot,
    start_group: &str,
) -> Option<(String, String)> {
    let mut current = start_group;
    let mut last_selector: Option<&str> = None;
    let mut visited: HashSet<&str> = HashSet::new();

    for _ in 0..MAX_SELECTOR_WALK_DEPTH {
        if !visited.insert(current) {
            return None;
        }
        let entry = proxies.proxies.get(current)?;
        if entry.is_group() {
            if is_selector_group(entry) {
                last_selector = Some(current);
            }
            let next = entry.now.as_deref()?.trim();
            if next.is_empty() || is_hidden_internal_outbound(next) {
                return None;
            }
            current = next;
        } else {
            let sel_group = last_selector?;
            return Some((sel_group.to_string(), current.to_string()));
        }
    }
    None
}

/// Discover active `(selector_group, current_leaf)` targets for startup / roam probing,
/// covering `GROUP_NODE_SELECT`, `GLOBAL` (when directly targeting an `auto` leaf in Global
/// mode), and any group currently running on an active failover.
fn discover_active_auto_targets(
    proxies: &MihomoProxiesSnapshot,
    candidate_names: &HashSet<&str>,
    active_failover_groups: &[String],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen_groups: HashSet<String> = HashSet::new();

    let mut push_target = |group: String, leaf: String| {
        if candidate_names.contains(leaf.as_str())
            && !is_non_failover_proxy_name(&leaf)
            && !is_hidden_internal_outbound(&group)
            && seen_groups.insert(group.clone())
        {
            out.push((group, leaf));
        }
    };

    if proxies.proxies.contains_key(GROUP_NODE_SELECT) {
        if let Some((sel_group, leaf)) =
            resolve_effective_leaf_and_selector(proxies, GROUP_NODE_SELECT)
        {
            push_target(sel_group, leaf);
        }
    } else {
        let mut names: Vec<&String> = proxies.proxies.keys().collect();
        names.sort();
        for gname in names {
            if gname.eq_ignore_ascii_case("GLOBAL") || is_hidden_internal_outbound(gname) {
                continue;
            }
            let Some(entry) = proxies.proxies.get(gname.as_str()) else {
                continue;
            };
            if !is_selector_group(entry) {
                continue;
            }
            if let Some((sel_group, leaf)) = resolve_effective_leaf_and_selector(proxies, gname) {
                push_target(sel_group, leaf);
                break;
            }
        }
    }

    // Global mode: walk from `GLOBAL` so both direct leaf selections (`GLOBAL -> leaf`)
    // AND nested automatic groups (`GLOBAL -> URLTest -> leaf`) recover cleanly, while
    // `GLOBAL -> 🚀 节点选择 -> leaf` resolves to `🚀 节点选择` (already deduplicated above).
    if let Some((global_key, _)) = proxies
        .proxies
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("GLOBAL"))
        && let Some((sel_group, leaf)) = resolve_effective_leaf_and_selector(proxies, global_key)
    {
        push_target(sel_group, leaf);
    }

    for gname in active_failover_groups {
        if let Some((sel_group, leaf)) = resolve_effective_leaf_and_selector(proxies, gname) {
            push_target(sel_group, leaf);
        }
    }

    out
}

/// Find selector groups affected by a confirmed blackholed leaf proxy `target_leaf`.
///
/// Includes `GLOBAL` when `GLOBAL` directly selects `target_leaf` OR when `GLOBAL` is the
/// leaf-most `Selector` above a nested automatic (`URLTest`/`Fallback`) group targeting
/// `target_leaf`, while keeping `GLOBAL` untouched when it merely delegates to `🚀 节点选择`.
fn find_affected_selector_groups(
    proxies: &MihomoProxiesSnapshot,
    target_leaf: &str,
) -> (Vec<String>, Vec<String>) {
    let mut direct = Vec::new();
    let mut ancestors = Vec::new();

    for (name, entry) in &proxies.proxies {
        if !is_selector_group(entry) || is_hidden_internal_outbound(name) {
            continue;
        }
        if entry.now.as_deref() == Some(target_leaf) {
            direct.push(name.clone());
        } else if let Some((leaf_selector, leaf)) =
            resolve_effective_leaf_and_selector(proxies, name)
            && leaf == target_leaf
            && (!name.eq_ignore_ascii_case("GLOBAL")
                || leaf_selector.eq_ignore_ascii_case("GLOBAL"))
        {
            ancestors.push(name.clone());
        }
    }
    direct.sort();
    ancestors.sort();
    (direct, ancestors)
}

/// Returns `true` iff walking `start`'s active `now -> now -> ...` chain reaches `descendant`
/// (with `descendant != start`).
fn selector_chain_reaches(
    proxies: &MihomoProxiesSnapshot,
    start: &str,
    descendant: &str,
) -> bool {
    if start == descendant {
        return false;
    }
    let mut current = start;
    let mut visited: HashSet<&str> = HashSet::new();
    for _ in 0..MAX_SELECTOR_WALK_DEPTH {
        if !visited.insert(current) {
            return false;
        }
        let Some(next) = proxies
            .proxies
            .get(current)
            .and_then(|e| e.now.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        if next == descendant {
            return true;
        }
        current = next;
    }
    false
}

/// Pick the minimal leaf-most affected selector group(s) that offer `winner` on EVERY
/// independent affected routing branch:
/// - Suppresses an ancestor `a` ONLY when another selected target `d != a` lies on `a`'s own
///   active `now -> now -> ...` chain (so switching `d` actually repairs `a`).
/// - Independent branches (e.g. `GLOBAL -> URLTest -> A` alongside `GROUP_NODE_SELECT -> A`)
///   BOTH recover cleanly without suppressing each other!
fn select_target_groups_for_winner(
    proxies: &MihomoProxiesSnapshot,
    direct_groups: &[String],
    ancestor_groups: &[String],
    winner: &str,
) -> Vec<String> {
    let group_offers = |gname: &str| -> bool {
        proxies
            .proxies
            .get(gname)
            .and_then(|e| e.all.as_deref())
            .is_some_and(|all| all.iter().any(|m| m == winner))
    };

    let mut offering: Vec<String> = direct_groups
        .iter()
        .chain(ancestor_groups.iter())
        .filter(|g| group_offers(g))
        .cloned()
        .collect();
    offering.sort();
    offering.dedup();

    offering
        .iter()
        .filter(|g| {
            !offering
                .iter()
                .any(|other| other.as_str() != g.as_str() && selector_chain_reaches(proxies, g, other))
        })
        .cloned()
        .collect()
}

/// Extract the leaf proxy name from a Mihomo connection's `chains` array.
fn extract_leaf_proxy_name(chains: &[String], candidate_names: &HashSet<&str>) -> String {
    if let Some(matched) = chains
        .iter()
        .find(|name| candidate_names.contains(name.as_str()))
    {
        return matched.clone();
    }
    chains.first().cloned().unwrap_or_default()
}

/// Probe ALL ranked same-exit / same-city failover candidates in bounded concurrent batches
/// (`batch_size = max_concurrent`, default 4) so 5th/17th+ healthy candidates are never starved
/// while the common case finishes in a single batch of 4 concurrent probes.
#[allow(clippy::too_many_arguments)]
async fn probe_ranked_failover_winner(
    mihomo: &MihomoRuntimeHandle,
    ranked: &[ProxyProtocolCandidate],
    timeout_ms: u32,
    max_concurrent: usize,
    selector: &Arc<StdMutex<ProtocolSelector>>,
    cancel_rx: &watch::Receiver<bool>,
    shutting_down: &AtomicBool,
    expected_manual_epoch: u64,
    expected_network_epoch: u64,
) -> Option<(ProxyProtocolCandidate, u32)> {
    let batch_size = max_concurrent.max(1);
    for batch in ranked.chunks(batch_size) {
        if is_stopped(cancel_rx, shutting_down, mihomo)
            || !epochs_match(selector, expected_manual_epoch, expected_network_epoch)
        {
            return None;
        }
        let futs = batch.iter().map(|cand| async move {
            let res = mihomo
                .probe_proxy_delay(&cand.name, None, timeout_ms)
                .await;
            match res {
                Ok(Some(rtt)) => Some(rtt),
                _ => None,
            }
        });
        let results = join_all(futs).await;
        for (cand, rtt_opt) in batch.iter().zip(results) {
            if let Some(rtt) = rtt_opt {
                return Some((cand.clone(), rtt));
            }
        }
    }
    None
}

/// Execute one startup or network-roam fast-probe cycle.
///
/// Strictly a NO-OP whenever `profile_id != AUTO_PROFILE_ID`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_startup_or_roam_probe(
    profile_id: &str,
    candidates: &[ProxyProtocolCandidate],
    mihomo: &MihomoRuntimeHandle,
    selector: &Arc<StdMutex<ProtocolSelector>>,
    selector_write_lock: &Arc<tokio::sync::Mutex<()>>,
    tracker: &mut BlackholeTracker,
    cancel_rx: &watch::Receiver<bool>,
    shutting_down: &AtomicBool,
    config: &ProtocolWatchdogConfig,
    roam_summary: Option<&str>,
    expected_roam_epoch: Option<u64>,
) {
    if profile_id != AUTO_PROFILE_ID || candidates.is_empty() {
        return;
    }
    if is_stopped(cancel_rx, shutting_down, mihomo) {
        return;
    }

    let is_roam = roam_summary.is_some();
    if let Some(summary) = roam_summary {
        let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(expected_ep) = expected_roam_epoch {
            // Reject delayed/out-of-order roam notifications that predate a newer roam!
            if sel.network_epoch() != expected_ep {
                return;
            }
        } else {
            let fp = compute_host_network_fingerprint(summary);
            let target_fp = NetworkFingerprint::from_summary(&fp);
            if *sel.active_fingerprint() != target_fp {
                sel.on_network_roam(&fp, Instant::now());
            }
        }
        drop(sel);
        tracker.reset();
    }

    // Capture BOTH manual_selection_epoch and network_epoch STRICTLY BEFORE fetching
    // `/proxies` so a concurrent manual selection can NEVER be overwritten using a stale snapshot!
    let (manual_epoch_before, network_epoch_before) = {
        let sel = selector.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(expected_ep) = expected_roam_epoch
            && sel.network_epoch() != expected_ep
        {
            return;
        }
        (sel.manual_selection_epoch(), sel.network_epoch())
    };

    let mut proxies =
        match tokio::time::timeout(CONTROLLER_QUERY_TIMEOUT, mihomo.get_proxies()).await {
            Ok(Ok(snap)) => snap,
            _ => return,
        };
    if is_stopped(cancel_rx, shutting_down, mihomo)
        || !epochs_match(selector, manual_epoch_before, network_epoch_before)
    {
        return;
    }

    let candidate_names: HashSet<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    let candidate_by_name: HashMap<&str, &ProxyProtocolCandidate> =
        candidates.iter().map(|c| (c.name.as_str(), c)).collect();

    let failover_groups = {
        let sel = selector.lock().unwrap_or_else(|e| e.into_inner());
        if sel.manual_selection_epoch() != manual_epoch_before
            || sel.network_epoch() != network_epoch_before
        {
            return;
        }
        sel.active_failover_groups()
    };
    let targets = discover_active_auto_targets(&proxies, &candidate_names, &failover_groups);
    if targets.is_empty() {
        return;
    }

    let mut already_switched_groups: HashSet<String> = HashSet::new();
    for (group_name, current_leaf) in targets {
        if already_switched_groups.contains(&group_name) {
            continue;
        }
        if is_stopped(cancel_rx, shutting_down, mihomo)
            || !epochs_match(selector, manual_epoch_before, network_epoch_before)
        {
            return;
        }
        let now = Instant::now();
        let current_direct_member = proxies
            .proxies
            .get(&group_name)
            .and_then(|e| e.now.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let restore_plan = {
            let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            if sel.manual_selection_epoch() != manual_epoch_before
                || sel.network_epoch() != network_epoch_before
            {
                return;
            }
            sel.ensure_preferred_member(&group_name, current_direct_member.unwrap_or(&current_leaf));
            let resolved_pref_leaf = sel
                .preferred_member(&group_name)
                .filter(|pref| !candidate_names.contains(*pref))
                .and_then(|pref_group| resolve_proxy_leaf(&proxies, pref_group));
            // On an explicit network roam, allow a one-shot active reprobe of the preferred
            // Tier-1 node (or preferred group's underlying leaf) even if two Wi-Fi routers
            // happened to share an identical local subnet (`P1-5`).
            sel.preferred_restore_plan_ex(
                &group_name,
                current_direct_member,
                &current_leaf,
                candidates,
                resolved_pref_leaf.as_deref(),
                is_roam,
                now,
            )
        };

        // 1. If we previously failed over away from user's faster preferred node (or preferred
        //    group such as `♻️ 自动选择`), probe its concrete leaf and seamlessly restore it if healthy.
        let mut failed_restore_name: Option<String> = None;
        if let Some(plan) = restore_plan {
            let offered_in_group = proxies
                .proxies
                .get(&group_name)
                .and_then(|e| e.all.as_deref())
                .is_some_and(|all| all.iter().any(|m| m == &plan.target_member));
            if offered_in_group {
                let probe_res = mihomo
                    .probe_proxy_delay(&plan.probe_candidate.name, None, config.probe_timeout_ms)
                    .await;
                if is_stopped(cancel_rx, shutting_down, mihomo)
                    || !epochs_match(selector, manual_epoch_before, network_epoch_before)
                {
                    return;
                }
                if let Ok(Some(rtt)) = probe_res {
                    // For group-pointing preferred targets (e.g. `♻️ 自动选择`), re-verify the
                    // group still resolves to the probed healthy leaf immediately before restoring
                    // so we never switch to a group whose active member changed mid-probe (`P2-03`).
                    let target_still_verified = if plan.target_member != plan.probe_candidate.name {
                        mihomo
                            .get_proxies()
                            .await
                            .ok()
                            .and_then(|fresh| resolve_proxy_leaf(&fresh, &plan.target_member))
                            .is_some_and(|leaf| leaf == plan.probe_candidate.name)
                    } else {
                        true
                    };
                    if target_still_verified
                        && fenced_select_proxy(
                            mihomo,
                            selector,
                            selector_write_lock,
                            cancel_rx,
                            shutting_down,
                            manual_epoch_before,
                            network_epoch_before,
                            &group_name,
                            &plan.target_member,
                        )
                        .await
                    {
                        // Keep the in-pass `/proxies` snapshot consistent with the live restore
                        // so a later group's failover in this same pass cannot undo this restore (`R4 P2-03`).
                        if let Some(entry) = proxies.proxies.get_mut(&group_name) {
                            entry.now = Some(plan.target_member.clone());
                        }
                        already_switched_groups.insert(group_name.clone());
                        let cur_tier = candidate_by_name
                            .get(current_leaf.as_str())
                            .map(|c| c.tier)
                            .unwrap_or(ProtocolTraversalTier::StealthHighPort);
                        let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
                        if sel.record_healthy_for_epoch(
                            network_epoch_before,
                            &plan.probe_candidate.name,
                            rtt,
                            Instant::now(),
                        ) {
                            sel.record_restore(
                                &group_name,
                                &current_leaf,
                                &plan.target_member,
                                cur_tier,
                                plan.probe_candidate.tier,
                                subscriptions::now_unix_ms(),
                            );
                        }
                        tracing::info!(
                            group = %group_name,
                            from = %current_leaf,
                            to = %plan.target_member,
                            probed_leaf = %plan.probe_candidate.name,
                            rtt_ms = rtt,
                            "auto-protocol: restored preferred target on clean network"
                        );
                        continue;
                    }
                } else {
                    failed_restore_name = Some(plan.probe_candidate.name);
                }
            }
        }

        // 2. Fast-probe the currently active leaf proxy.
        let active_probe = mihomo
            .probe_proxy_delay(&current_leaf, None, config.probe_timeout_ms)
            .await;
        if is_stopped(cancel_rx, shutting_down, mihomo)
            || !epochs_match(selector, manual_epoch_before, network_epoch_before)
        {
            return;
        }
        if let Ok(Some(rtt)) = active_probe {
            let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            let now_ok = Instant::now();
            if sel.record_healthy_for_epoch(network_epoch_before, &current_leaf, rtt, now_ok)
                && let Some(failed_pref) = failed_restore_name
                && failed_pref != current_leaf
            {
                let _ = sel.record_blackhole_for_epoch(network_epoch_before, &failed_pref, now_ok);
            }
            continue;
        }

        // 3. Active leaf proxy failed 204 probe -> rank same-exit / same-city fallbacks and probe in batches.
        let (direct_groups, ancestor_groups) =
            find_affected_selector_groups(&proxies, &current_leaf);
        let ranked_all = {
            let sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            if sel.network_epoch() != network_epoch_before {
                return;
            }
            sel.rank_failover_candidates(&current_leaf, candidates, Instant::now())
        };
        let ranked_selectable: Vec<ProxyProtocolCandidate> = ranked_all
            .into_iter()
            .filter(|c| {
                select_target_groups_for_winner(&proxies, &direct_groups, &ancestor_groups, &c.name)
                    .into_iter()
                    .any(|tg| !already_switched_groups.contains(&tg))
            })
            .collect();

        let Some((winner, winner_rtt)) = probe_ranked_failover_winner(
            mihomo,
            &ranked_selectable,
            config.probe_timeout_ms,
            config.max_concurrent_fallback_probes,
            selector,
            cancel_rx,
            shutting_down,
            manual_epoch_before,
            network_epoch_before,
        )
        .await
        else {
            tracing::debug!(
                group = %group_name,
                proxy = %current_leaf,
                "auto-protocol: startup/roam fallback probes all failed; keeping current selection"
            );
            continue;
        };

        if is_stopped(cancel_rx, shutting_down, mihomo)
            || !epochs_match(selector, manual_epoch_before, network_epoch_before)
        {
            return;
        }

        let mut target_groups = select_target_groups_for_winner(
            &proxies,
            &direct_groups,
            &ancestor_groups,
            &winner.name,
        );
        // Never overwrite a group that already restored or switched earlier in this same
        // probe pass (`R5 P2-01`).
        target_groups.retain(|tg| !already_switched_groups.contains(tg));
        if target_groups.is_empty() {
            continue;
        }
        let from_tier = candidate_by_name
            .get(current_leaf.as_str())
            .map(|c| c.tier)
            .unwrap_or(ProtocolTraversalTier::Fast);
        let reason = if is_roam {
            "network_roam_probe_failed"
        } else {
            "startup_probe_failed"
        };

        let mut switched_any = false;
        for tg in &target_groups {
            {
                let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
                if sel.manual_selection_epoch() != manual_epoch_before
                    || sel.network_epoch() != network_epoch_before
                {
                    return;
                }
                let direct_pref = proxies
                    .proxies
                    .get(tg)
                    .and_then(|e| e.now.as_deref())
                    .unwrap_or(&current_leaf);
                sel.ensure_preferred_member(tg, direct_pref);
            }
            if fenced_select_proxy(
                mihomo,
                selector,
                selector_write_lock,
                cancel_rx,
                shutting_down,
                manual_epoch_before,
                network_epoch_before,
                tg,
                &winner.name,
            )
            .await
            {
                switched_any = true;
                already_switched_groups.insert(tg.clone());
                if let Some(entry) = proxies.proxies.get_mut(tg) {
                    entry.now = Some(winner.name.clone());
                }
                let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
                if sel.network_epoch() == network_epoch_before {
                    let fp = sel.active_fingerprint().to_string();
                    sel.record_failover(AutoProtocolFailoverEvent {
                        group_name: tg.clone(),
                        switched_from: current_leaf.clone(),
                        switched_to: winner.name.clone(),
                        from_tier,
                        to_tier: winner.tier,
                        reason: reason.to_string(),
                        network_fingerprint: fp,
                        switched_at_ms: subscriptions::now_unix_ms(),
                    });
                }
            }
        }
        if switched_any {
            let now_sw = Instant::now();
            let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            let _ = sel.record_blackhole_for_epoch(network_epoch_before, &current_leaf, now_sw);
            let _ = sel.record_healthy_for_epoch(
                network_epoch_before,
                &winner.name,
                winner_rtt,
                now_sw,
            );
            tracing::warn!(
                reason = %reason,
                groups = ?target_groups,
                from = %current_leaf,
                to = %winner.name,
                from_tier = from_tier.as_str(),
                to_tier = winner.tier.as_str(),
                winner_rtt_ms = winner_rtt,
                "auto-protocol: switched away from unreachable proxy on startup/roam"
            );
        }
    }
}

/// Execute one 6-second continuous downlink-blackhole polling tick.
///
/// Strictly a NO-OP whenever `profile_id != AUTO_PROFILE_ID`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_blackhole_poll_tick(
    profile_id: &str,
    candidates: &[ProxyProtocolCandidate],
    mihomo: &MihomoRuntimeHandle,
    selector: &Arc<StdMutex<ProtocolSelector>>,
    selector_write_lock: &Arc<tokio::sync::Mutex<()>>,
    tracker: &mut BlackholeTracker,
    cancel_rx: &watch::Receiver<bool>,
    shutting_down: &AtomicBool,
    config: &ProtocolWatchdogConfig,
) {
    if profile_id != AUTO_PROFILE_ID || candidates.is_empty() {
        return;
    }
    if is_stopped(cancel_rx, shutting_down, mihomo) {
        return;
    }

    let network_epoch_before = selector
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .network_epoch();

    // Fetch untruncated counters across ALL active Mihomo connections so downloading flows
    // or stalled flows beyond connection #200 are never dropped from observation.
    let conns = match tokio::time::timeout(
        CONTROLLER_QUERY_TIMEOUT,
        mihomo.get_connection_counters(),
    )
    .await
    {
        Ok(Ok(list)) => list,
        _ => return,
    };
    if is_stopped(cancel_rx, shutting_down, mihomo) {
        return;
    }

    let candidate_names: HashSet<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    let candidate_by_name: HashMap<&str, &ProxyProtocolCandidate> =
        candidates.iter().map(|c| (c.name.as_str(), c)).collect();

    let samples: Vec<StalledConnectionSample> = conns
        .iter()
        .map(|c| StalledConnectionSample {
            id: c.id.clone(),
            proxy_name: extract_leaf_proxy_name(&c.chains, &candidate_names),
            upload_bytes: c.upload,
            download_bytes: c.download,
        })
        .collect();

    let suspects = tracker.observe(&samples, Instant::now());
    if suspects.is_empty() {
        return;
    }

    for suspect in suspects {
        if is_stopped(cancel_rx, shutting_down, mihomo) {
            return;
        }
        if !candidate_names.contains(suspect.proxy_name.as_str())
            || is_non_failover_proxy_name(&suspect.proxy_name)
        {
            continue;
        }

        // Mandatory active HTTP 204 confirmation probe (prevents false alarms on slow sites).
        let confirm = mihomo
            .probe_proxy_delay(&suspect.proxy_name, None, config.probe_timeout_ms)
            .await;
        if is_stopped(cancel_rx, shutting_down, mihomo) {
            return;
        }

        if let Ok(Some(rtt)) = confirm {
            let now_ok = Instant::now();
            tracker.mark_proxy_healthy(&suspect.proxy_name, now_ok);
            let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            let _ = sel.record_healthy_for_epoch(
                network_epoch_before,
                &suspect.proxy_name,
                rtt,
                now_ok,
            );
            tracing::debug!(
                proxy = %suspect.proxy_name,
                rtt_ms = rtt,
                stalled_conns = suspect.stalled_count,
                "auto-protocol: 204 probe passed on suspect proxy; suppressed false positive"
            );
            continue;
        }

        // Capture `manual_selection_epoch` STRICTLY BEFORE fetching `/proxies` so a manual
        // selection completing during `get_proxies()` can never be overwritten by a stale snapshot!
        let manual_epoch_before = {
            let sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            if sel.network_epoch() != network_epoch_before {
                return;
            }
            sel.manual_selection_epoch()
        };

        // Confirmed blackhole -> inspect fresh `/proxies` to avoid racing a manual user switch.
        let proxies = match tokio::time::timeout(CONTROLLER_QUERY_TIMEOUT, mihomo.get_proxies())
            .await
        {
            Ok(Ok(p)) => p,
            _ => continue,
        };
        if is_stopped(cancel_rx, shutting_down, mihomo)
            || !epochs_match(selector, manual_epoch_before, network_epoch_before)
        {
            return;
        }

        let (direct_groups, ancestor_groups) =
            find_affected_selector_groups(&proxies, &suspect.proxy_name);
        if direct_groups.is_empty() && ancestor_groups.is_empty() {
            continue;
        }

        let ranked_all = {
            let sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            if sel.manual_selection_epoch() != manual_epoch_before
                || sel.network_epoch() != network_epoch_before
            {
                return;
            }
            sel.rank_failover_candidates(&suspect.proxy_name, candidates, Instant::now())
        };
        let ranked_selectable: Vec<ProxyProtocolCandidate> = ranked_all
            .into_iter()
            .filter(|c| {
                !select_target_groups_for_winner(
                    &proxies,
                    &direct_groups,
                    &ancestor_groups,
                    &c.name,
                )
                .is_empty()
            })
            .collect();

        let Some((winner, winner_rtt)) = probe_ranked_failover_winner(
            mihomo,
            &ranked_selectable,
            config.probe_timeout_ms,
            config.max_concurrent_fallback_probes,
            selector,
            cancel_rx,
            shutting_down,
            manual_epoch_before,
            network_epoch_before,
        )
        .await
        else {
            tracing::debug!(
                proxy = %suspect.proxy_name,
                "auto-protocol: all fallback 204 probes failed; keeping current proxy (possible uplink outage)"
            );
            continue;
        };

        if is_stopped(cancel_rx, shutting_down, mihomo)
            || !epochs_match(selector, manual_epoch_before, network_epoch_before)
        {
            return;
        }

        let target_groups = select_target_groups_for_winner(
            &proxies,
            &direct_groups,
            &ancestor_groups,
            &winner.name,
        );
        let from_tier = candidate_by_name
            .get(suspect.proxy_name.as_str())
            .map(|c| c.tier)
            .unwrap_or(ProtocolTraversalTier::Fast);

        let mut switched_groups = Vec::new();
        for tg in &target_groups {
            {
                let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
                if sel.manual_selection_epoch() != manual_epoch_before
                    || sel.network_epoch() != network_epoch_before
                {
                    return;
                }
                let direct_pref = proxies
                    .proxies
                    .get(tg)
                    .and_then(|e| e.now.as_deref())
                    .unwrap_or(&suspect.proxy_name);
                sel.ensure_preferred_member(tg, direct_pref);
            }
            if fenced_select_proxy(
                mihomo,
                selector,
                selector_write_lock,
                cancel_rx,
                shutting_down,
                manual_epoch_before,
                network_epoch_before,
                tg,
                &winner.name,
            )
            .await
            {
                switched_groups.push(tg.clone());
                let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
                if sel.network_epoch() == network_epoch_before {
                    let fp = sel.active_fingerprint().to_string();
                    sel.record_failover(AutoProtocolFailoverEvent {
                        group_name: tg.clone(),
                        switched_from: suspect.proxy_name.clone(),
                        switched_to: winner.name.clone(),
                        from_tier,
                        to_tier: winner.tier,
                        reason: "downlink_blackhole_confirmed".to_string(),
                        network_fingerprint: fp,
                        switched_at_ms: subscriptions::now_unix_ms(),
                    });
                }
            }
        }

        if switched_groups.is_empty() {
            continue;
        }

        let now_sw = Instant::now();
        {
            let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
            let _ = sel.record_blackhole_for_epoch(
                network_epoch_before,
                &suspect.proxy_name,
                now_sw,
            );
            let _ = sel.record_healthy_for_epoch(
                network_epoch_before,
                &winner.name,
                winner_rtt,
                now_sw,
            );
        }

        // Re-verify fresh `/connections` before EVERY concurrent batch of deletions so no
        // connection that recovered (`download > 0`) during probes or an earlier batch is closed!
        let mut closed_count = 0usize;
        for id_chunk in suspect.stalled_connection_ids.chunks(CLOSE_BATCH_CONCURRENCY) {
            if is_stopped(cancel_rx, shutting_down, mihomo) {
                break;
            }
            let still_stalled_batch: Vec<String> = match tokio::time::timeout(
                Duration::from_secs(2),
                mihomo.get_connection_counters(),
            )
            .await
            {
                Ok(Ok(fresh)) => {
                    let chunk_set: HashSet<&str> = id_chunk.iter().map(String::as_str).collect();
                    fresh
                        .into_iter()
                        .filter(|c| {
                            chunk_set.contains(c.id.as_str())
                                && c.download == 0
                                && extract_leaf_proxy_name(&c.chains, &candidate_names)
                                    == suspect.proxy_name
                        })
                        .map(|c| c.id)
                        .collect()
                }
                _ => Vec::new(),
            };
            if still_stalled_batch.is_empty() {
                continue;
            }
            let close_futs = still_stalled_batch.iter().map(|conn_id| async move {
                match mihomo.close_connection_by_id(conn_id).await {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::debug!(
                            conn_id = %conn_id,
                            %e,
                            "auto-protocol: best-effort close of stalled connection failed"
                        );
                        false
                    }
                }
            });
            for ok in join_all(close_futs).await {
                if ok {
                    closed_count += 1;
                }
            }
        }

        tracker.clear_proxy(&suspect.proxy_name);
        tracing::warn!(
            groups = ?switched_groups,
            from = %suspect.proxy_name,
            to = %winner.name,
            from_tier = from_tier.as_str(),
            to_tier = winner.tier.as_str(),
            winner_rtt_ms = winner_rtt,
            stalled_closed = closed_count,
            "auto-protocol: confirmed downlink blackhole; switched protocol and closed stalled flows"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_vpn_core::protocol_selector::classify_protocol_tier;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct MockMihomoState {
        selected_member: String,
        global_selected: Option<String>,
        extra_members: Vec<String>,
        connections_json: serde_json::Value,
        /// Optional replacement `/connections` returned on the 3rd+ call (to test recovered flows!).
        connections_after_probe_json: Option<serde_json::Value>,
        connections_calls: usize,
        delays: HashMap<String, Option<u32>>,
        put_requests: Vec<(String, String)>,
        delete_paths: Vec<String>,
        all_requests: Vec<String>,
    }

    fn percent_decode_simple(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(h) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(v) = u8::from_str_radix(h, 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn start_mock_mihomo(
        state: Arc<StdMutex<MockMihomoState>>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let full_path = parts.next().unwrap_or("");
                    let (path, _query) = full_path.split_once('?').unwrap_or((full_path, ""));
                    let body_str = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                    {
                        let mut g = st.lock().unwrap();
                        g.all_requests.push(format!("{method} {path}"));
                    }

                    if method == "GET" && path == "/connections" {
                        let body = {
                            let mut g = st.lock().unwrap();
                            g.connections_calls += 1;
                            if g.connections_calls >= 3
                                && let Some(ref updated) = g.connections_after_probe_json
                            {
                                updated.to_string()
                            } else {
                                g.connections_json.to_string()
                            }
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }

                    if method == "GET" && path == "/proxies" {
                        let (selected, global_sel, extras) = {
                            let g = st.lock().unwrap();
                            (
                                g.selected_member.clone(),
                                g.global_selected.clone(),
                                g.extra_members.clone(),
                            )
                        };
                        let mut all_members = vec![
                            "Houston(po0-gz)".to_string(),
                            "Houston(gen2)".to_string(),
                            "Tokyo(gen2)".to_string(),
                            "DIRECT".to_string(),
                        ];
                        all_members.extend(extras.clone());

                        let mut proxies_map = serde_json::Map::new();
                        proxies_map.insert(
                            GROUP_NODE_SELECT.to_string(),
                            json!({
                                "name": GROUP_NODE_SELECT,
                                "type": "Selector",
                                "now": selected,
                                "all": all_members,
                            }),
                        );
                        if let Some(gs) = global_sel {
                            let mut global_all = vec![GROUP_NODE_SELECT.to_string()];
                            global_all.extend(all_members.clone());
                            proxies_map.insert(
                                "GLOBAL".to_string(),
                                json!({
                                    "name": "GLOBAL",
                                    "type": "Selector",
                                    "now": gs,
                                    "all": global_all,
                                }),
                            );
                        }
                        for leaf in &all_members {
                            let kind = if leaf == "DIRECT" {
                                "Direct"
                            } else if leaf.contains("po0-gz") {
                                "Shadowsocks"
                            } else {
                                "Vless"
                            };
                            proxies_map.insert(
                                leaf.clone(),
                                json!({ "name": leaf, "type": kind, "history": [] }),
                            );
                        }
                        let body = json!({ "proxies": proxies_map }).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }

                    if method == "GET"
                        && let Some(rest) = path.strip_prefix("/proxies/")
                        && let Some(encoded_name) = rest.strip_suffix("/delay")
                    {
                        let proxy_name = percent_decode_simple(encoded_name);
                        let delay_opt = st
                            .lock()
                            .unwrap()
                            .delays
                            .get(&proxy_name)
                            .copied()
                            .flatten();
                        match delay_opt {
                            Some(delay) => {
                                let body = json!({ "delay": delay }).to_string();
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            }
                            None => {
                                let body = r#"{"message":"An error occurred in the delay test"}"#;
                                let resp = format!(
                                    "HTTP/1.1 504 Gateway Timeout\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            }
                        }
                        return;
                    }

                    if method == "PUT"
                        && let Some(encoded_group) = path.strip_prefix("/proxies/")
                    {
                        let group_name = percent_decode_simple(encoded_group);
                        let target = serde_json::from_str::<serde_json::Value>(body_str)
                            .ok()
                            .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string))
                            .unwrap_or_default();
                        {
                            let mut g = st.lock().unwrap();
                            if group_name == "GLOBAL" {
                                g.global_selected = Some(target.clone());
                            } else {
                                g.selected_member = target.clone();
                            }
                            g.put_requests.push((group_name, target));
                        }
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    if method == "DELETE" && path.starts_with("/connections") {
                        st.lock().unwrap().delete_paths.push(path.to_string());
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        (port, srv)
    }

    fn sample_auto_candidates() -> Vec<ProxyProtocolCandidate> {
        vec![
            ProxyProtocolCandidate {
                name: "Houston(po0-gz)".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston-meteor".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "po0-gz.itachi.fans".into(),
                port: 58120,
                tier: classify_protocol_tier("ss2022", 58120),
                multiplier_ppm: 1_000_000,
            },
            ProxyProtocolCandidate {
                name: "Houston(gen2)".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston-meteor".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "gen2.itachi.fans".into(),
                port: 14443,
                tier: classify_protocol_tier("vless_reality", 14443),
                multiplier_ppm: 1_000_000,
            },
            ProxyProtocolCandidate {
                name: "Tokyo(gen2)".into(),
                exit_id: "exit-tokyo-1".into(),
                exit_name: "tokyo-node".into(),
                verified_exit_ip: Some("45.1.1.1".into()),
                city: "Tokyo".into(),
                server: "gen2.itachi.fans".into(),
                port: 443,
                tier: classify_protocol_tier("vless_reality", 443),
                multiplier_ppm: 800_000,
            },
        ]
    }

    fn stalled_cernet_connections_json() -> serde_json::Value {
        json!({
            "uploadTotal": 1024,
            "downloadTotal": 5000,
            "connections": [
                {
                    "id": "stalled-1",
                    "upload": 517,
                    "download": 0,
                    "chains": ["Houston(po0-gz)", GROUP_NODE_SELECT],
                    "metadata": { "network": "tcp", "host": "api.openai.com", "destinationPort": "443" }
                },
                {
                    "id": "stalled-2",
                    "upload": 420,
                    "download": 0,
                    "chains": ["Houston(po0-gz)", GROUP_NODE_SELECT],
                    "metadata": { "network": "tcp", "host": "github.com", "destinationPort": "443" }
                },
                {
                    "id": "direct-lan-99",
                    "upload": 200,
                    "download": 5000,
                    "chains": ["DIRECT", "🎯 全球直连"],
                    "metadata": { "network": "tcp", "host": "192.168.1.1", "destinationPort": "80" }
                }
            ]
        })
    }

    #[tokio::test]
    async fn cernet_blackhole_confirms_via_204_switches_to_reality_and_closes_only_stalled_conns() {
        let mut delays = HashMap::new();
        delays.insert("Houston(po0-gz)".to_string(), None);
        delays.insert("Houston(gen2)".to_string(), Some(85));
        delays.insert("Tokyo(gen2)".to_string(), Some(35));

        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Houston(po0-gz)".into(),
            connections_json: stalled_cernet_connections_json(),
            delays,
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            poll_interval: Duration::from_millis(25),
            probe_timeout_ms: 1_500,
            max_concurrent_fallback_probes: 4,
            multi_stall_threshold: Duration::from_millis(60),
            single_stall_threshold: Duration::from_millis(120),
            probe_debounce: Duration::from_millis(200),
            startup_settle_delay: Duration::ZERO,
        };
        let candidates = sample_auto_candidates();
        let mut tracker = BlackholeTracker::with_thresholds(
            cfg.multi_stall_threshold,
            cfg.single_stall_threshold,
            cfg.probe_debounce,
        );

        run_blackhole_poll_tick(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
        )
        .await;
        assert!(mock_state.lock().unwrap().put_requests.is_empty());

        tokio::time::sleep(Duration::from_millis(80)).await;
        run_blackhole_poll_tick(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
        )
        .await;

        let st = mock_state.lock().unwrap();
        assert_eq!(
            st.put_requests,
            vec![(GROUP_NODE_SELECT.to_string(), "Houston(gen2)".to_string())],
            "must switch to same-exit VLESS+REALITY Houston(gen2), never Tokyo or DIRECT"
        );
        let mut deleted = st.delete_paths.clone();
        deleted.sort();
        assert_eq!(
            deleted,
            vec!["/connections/stalled-1", "/connections/stalled-2"],
            "must close ONLY the stalled connections and leave direct-lan-99 untouched!"
        );
        drop(st);

        let telemetry = selector.lock().unwrap().status_snapshot(true);
        assert_eq!(telemetry.switched_from.as_deref(), Some("Houston(po0-gz)"));
        assert_eq!(telemetry.switched_to.as_deref(), Some("Houston(gen2)"));
        assert_eq!(
            telemetry.active_tier,
            Some(ProtocolTraversalTier::StealthHighPort)
        );
        assert_eq!(
            telemetry.last_switch_reason.as_deref(),
            Some("downlink_blackhole_confirmed")
        );

        srv.abort();
    }

    #[tokio::test]
    async fn recovered_connection_during_probe_is_never_deleted() {
        let mut delays = HashMap::new();
        delays.insert("Houston(po0-gz)".to_string(), None);
        delays.insert("Houston(gen2)".to_string(), Some(85));

        // On the 3rd `/connections` fetch (re-verification right before deletion),
        // `stalled-2` recovered and received 4096 bytes -> ONLY `stalled-1` may be deleted!
        let after_probe = json!({
            "uploadTotal": 1024,
            "downloadTotal": 9096,
            "connections": [
                {
                    "id": "stalled-1",
                    "upload": 517,
                    "download": 0,
                    "chains": ["Houston(po0-gz)", GROUP_NODE_SELECT]
                },
                {
                    "id": "stalled-2",
                    "upload": 420,
                    "download": 4096,
                    "chains": ["Houston(po0-gz)", GROUP_NODE_SELECT]
                }
            ]
        });

        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Houston(po0-gz)".into(),
            connections_json: stalled_cernet_connections_json(),
            connections_after_probe_json: Some(after_probe),
            delays,
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            poll_interval: Duration::from_millis(25),
            probe_timeout_ms: 1_500,
            max_concurrent_fallback_probes: 4,
            multi_stall_threshold: Duration::from_millis(50),
            single_stall_threshold: Duration::from_millis(100),
            probe_debounce: Duration::from_millis(200),
            startup_settle_delay: Duration::ZERO,
        };
        let candidates = sample_auto_candidates();
        let mut tracker = BlackholeTracker::with_thresholds(
            cfg.multi_stall_threshold,
            cfg.single_stall_threshold,
            cfg.probe_debounce,
        );

        run_blackhole_poll_tick(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(70)).await;
        run_blackhole_poll_tick(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
        )
        .await;

        assert_eq!(
            mock_state.lock().unwrap().delete_paths,
            vec!["/connections/stalled-1"],
            "connection that recovered (download > 0) during probe must NOT be closed"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn fifth_candidate_and_global_mode_selector_both_recover() {
        let mut delays = HashMap::new();
        delays.insert("Houston(po0-gz)".to_string(), None);
        delays.insert("Houston(gen2)".to_string(), None);
        delays.insert("Houston(b1)".to_string(), None);
        delays.insert("Houston(b2)".to_string(), None);
        delays.insert("Houston(b3)".to_string(), None);
        // 5th ranked fallback candidate is healthy on port 443!
        delays.insert("Houston(escape-443)".to_string(), Some(95));

        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Tokyo(gen2)".into(),
            global_selected: Some("Houston(po0-gz)".into()),
            extra_members: vec![
                "Houston(b1)".into(),
                "Houston(b2)".into(),
                "Houston(b3)".into(),
                "Houston(escape-443)".into(),
            ],
            connections_json: json!({ "uploadTotal": 0, "downloadTotal": 0, "connections": [] }),
            delays,
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            probe_timeout_ms: 1_500,
            max_concurrent_fallback_probes: 4,
            startup_settle_delay: Duration::ZERO,
            ..Default::default()
        };

        let mut candidates = sample_auto_candidates();
        for (name, port, mult) in [
            ("Houston(b1)", 14444u16, 1_010_000u32),
            ("Houston(b2)", 14445u16, 1_020_000u32),
            ("Houston(b3)", 14446u16, 1_030_000u32),
            ("Houston(escape-443)", 443u16, 1_100_000u32),
        ] {
            candidates.push(ProxyProtocolCandidate {
                name: name.into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston-meteor".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "gen2.itachi.fans".into(),
                port,
                tier: classify_protocol_tier("vless_reality", port),
                multiplier_ppm: mult,
            });
        }
        let mut tracker = BlackholeTracker::new();

        run_startup_or_roam_probe(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
            None,
            None,
        )
        .await;

        assert_eq!(
            mock_state.lock().unwrap().global_selected.as_deref(),
            Some("Houston(escape-443)"),
            "GLOBAL selector must recover onto the 5th healthy fallback candidate"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn false_alarm_slow_site_204_passes_triggers_zero_switch_and_zero_closes() {
        let mut delays = HashMap::new();
        delays.insert("Houston(po0-gz)".to_string(), Some(42));
        delays.insert("Houston(gen2)".to_string(), Some(85));

        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Houston(po0-gz)".into(),
            connections_json: stalled_cernet_connections_json(),
            delays,
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            poll_interval: Duration::from_millis(25),
            probe_timeout_ms: 1_500,
            max_concurrent_fallback_probes: 4,
            multi_stall_threshold: Duration::from_millis(50),
            single_stall_threshold: Duration::from_millis(100),
            probe_debounce: Duration::from_millis(200),
            startup_settle_delay: Duration::ZERO,
        };
        let candidates = sample_auto_candidates();
        let mut tracker = BlackholeTracker::with_thresholds(
            cfg.multi_stall_threshold,
            cfg.single_stall_threshold,
            cfg.probe_debounce,
        );

        run_blackhole_poll_tick(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(70)).await;
        run_blackhole_poll_tick(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
        )
        .await;

        let st = mock_state.lock().unwrap();
        assert!(
            st.put_requests.is_empty(),
            "healthy 204 confirmation must trigger ZERO switches"
        );
        assert!(
            st.delete_paths.is_empty(),
            "healthy 204 confirmation must close ZERO connections"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn network_roam_to_clean_broadband_restores_tier1_preferred_proxy() {
        let mut delays = HashMap::new();
        delays.insert("Houston(po0-gz)".to_string(), Some(25));
        delays.insert("Houston(gen2)".to_string(), Some(70));

        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Houston(gen2)".into(),
            connections_json: json!({ "uploadTotal": 0, "downloadTotal": 0, "connections": [] }),
            delays,
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        {
            let mut sel = selector.lock().unwrap();
            let t0 = Instant::now();
            sel.on_network_roam("wifi:cernet-campus", t0);
            sel.record_manual_selection(GROUP_NODE_SELECT, "Houston(po0-gz)");
            sel.record_blackhole("Houston(po0-gz)", t0);
            let fp = sel.active_fingerprint().to_string();
            sel.record_failover(AutoProtocolFailoverEvent {
                group_name: GROUP_NODE_SELECT.to_string(),
                switched_from: "Houston(po0-gz)".into(),
                switched_to: "Houston(gen2)".into(),
                from_tier: ProtocolTraversalTier::Fast,
                to_tier: ProtocolTraversalTier::StealthHighPort,
                reason: "downlink_blackhole_confirmed".into(),
                network_fingerprint: fp,
                switched_at_ms: 1_000,
            });
        }
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            startup_settle_delay: Duration::ZERO,
            ..Default::default()
        };
        let candidates = sample_auto_candidates();
        let mut tracker = BlackholeTracker::new();

        run_startup_or_roam_probe(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
            Some("wifi:home-fiber"),
            None,
        )
        .await;

        let st = mock_state.lock().unwrap();
        assert_eq!(
            st.put_requests,
            vec![(
                GROUP_NODE_SELECT.to_string(),
                "Houston(po0-gz)".to_string()
            )],
            "roaming to clean broadband must restore Tier-1 preferred Houston(po0-gz)"
        );
        drop(st);

        let telemetry = selector.lock().unwrap().status_snapshot(true);
        assert_eq!(telemetry.switched_to.as_deref(), Some("Houston(po0-gz)"));
        assert_eq!(telemetry.active_tier, Some(ProtocolTraversalTier::Fast));
        assert_eq!(
            telemetry.last_switch_reason.as_deref(),
            Some("roam_restore_preferred")
        );
        assert!(telemetry.active_failovers.is_empty());

        srv.abort();
    }

    #[tokio::test]
    async fn external_custom_subscription_is_strictly_noop() {
        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Houston(po0-gz)".into(),
            connections_json: stalled_cernet_connections_json(),
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            startup_settle_delay: Duration::ZERO,
            multi_stall_threshold: Duration::ZERO,
            ..Default::default()
        };
        let candidates = sample_auto_candidates();
        let mut tracker = BlackholeTracker::with_thresholds(
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        );

        let spawned = spawn_protocol_watchdog(
            "custom-clash-sub-1",
            candidates.clone(),
            Arc::clone(&mihomo),
            Arc::clone(&selector),
            Arc::clone(&write_lock),
            Arc::clone(&shutting_down),
            cfg.clone(),
        );
        assert!(
            spawned.is_none(),
            "watchdog MUST NOT spawn for external custom subscriptions"
        );

        run_startup_or_roam_probe(
            "custom-clash-sub-1",
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
            Some("wifi:campus"),
            None,
        )
        .await;
        run_blackhole_poll_tick(
            "custom-clash-sub-1",
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
        )
        .await;

        assert!(
            mock_state.lock().unwrap().all_requests.is_empty(),
            "external subscription MUST issue zero HTTP requests to Mihomo"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn watchdog_spawn_roam_trigger_and_clean_stop_and_wait_without_task_leak() {
        let mut delays = HashMap::new();
        delays.insert("Houston(po0-gz)".to_string(), None);
        delays.insert("Houston(gen2)".to_string(), Some(60));

        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Houston(po0-gz)".into(),
            connections_json: json!({ "uploadTotal": 0, "downloadTotal": 0, "connections": [] }),
            delays,
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let cfg = ProtocolWatchdogConfig {
            poll_interval: Duration::from_secs(60),
            probe_timeout_ms: 1_500,
            startup_settle_delay: Duration::ZERO,
            ..Default::default()
        };

        let handle = spawn_protocol_watchdog(
            AUTO_PROFILE_ID,
            sample_auto_candidates(),
            Arc::clone(&mihomo),
            Arc::clone(&selector),
            Arc::clone(&write_lock),
            Arc::clone(&shutting_down),
            cfg,
        )
        .expect("watchdog must spawn for auto profile");

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if mock_state.lock().unwrap().selected_member == "Houston(gen2)" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "startup fast probe did not switch to healthy Houston(gen2)"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        mock_state
            .lock()
            .unwrap()
            .delays
            .insert("Houston(po0-gz)".to_string(), Some(19));
        handle.notify_roam("wifi:home-clean");

        let restore_deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if mock_state.lock().unwrap().selected_member == "Houston(po0-gz)" {
                break;
            }
            assert!(
                Instant::now() < restore_deadline,
                "roam trigger did not restore preferred Houston(po0-gz)"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        handle.stop_and_wait().await;
        let count_after_stop = mock_state.lock().unwrap().all_requests.len();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            mock_state.lock().unwrap().all_requests.len(),
            count_after_stop,
            "stopped watchdog must not send any further requests"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn stale_roam_epoch_is_rejected_and_17th_candidate_recovers() {
        let mut delays = HashMap::new();
        delays.insert("Houston(po0-gz)".to_string(), None);
        let mut extra_members = Vec::new();
        let mut candidates = vec![ProxyProtocolCandidate {
            name: "Houston(po0-gz)".into(),
            exit_id: "exit-houston-1".into(),
            exit_name: "houston-meteor".into(),
            verified_exit_ip: Some("23.133.1.1".into()),
            city: "Houston".into(),
            server: "po0-gz.itachi.fans".into(),
            port: 58120,
            tier: classify_protocol_tier("ss2022", 58120),
            multiplier_ppm: 1_000_000,
        }];
        for idx in 1..=16u16 {
            let name = format!("Houston(dead-{idx:02})");
            delays.insert(name.clone(), None);
            extra_members.push(name.clone());
            candidates.push(ProxyProtocolCandidate {
                name,
                exit_id: "exit-houston-1".into(),
                exit_name: "houston-meteor".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "gen2.itachi.fans".into(),
                port: 14440 + idx,
                tier: classify_protocol_tier("vless_reality", 14440 + idx),
                multiplier_ppm: 1_000_000 + u32::from(idx),
            });
        }
        // 17th fallback candidate is healthy!
        let winner17 = "Houston(healthy-17)".to_string();
        delays.insert(winner17.clone(), Some(77));
        extra_members.push(winner17.clone());
        candidates.push(ProxyProtocolCandidate {
            name: winner17.clone(),
            exit_id: "exit-houston-1".into(),
            exit_name: "houston-meteor".into(),
            verified_exit_ip: Some("23.133.1.1".into()),
            city: "Houston".into(),
            server: "gen2.itachi.fans".into(),
            port: 443,
            tier: classify_protocol_tier("vless_reality", 443),
            multiplier_ppm: 1_500_000,
        });

        let mock_state = Arc::new(StdMutex::new(MockMihomoState {
            selected_member: "Houston(po0-gz)".into(),
            extra_members,
            connections_json: json!({ "uploadTotal": 0, "downloadTotal": 0, "connections": [] }),
            delays,
            ..Default::default()
        }));
        let (port, srv) = start_mock_mihomo(Arc::clone(&mock_state)).await;
        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let selector = Arc::new(StdMutex::new(ProtocolSelector::new()));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            probe_timeout_ms: 1_500,
            max_concurrent_fallback_probes: 4,
            startup_settle_delay: Duration::ZERO,
            ..Default::default()
        };
        let mut tracker = BlackholeTracker::new();

        // 1. Delayed roam notification with stale epoch MUST be rejected without changing active fingerprint!
        let stale_epoch = {
            let mut sel = selector.lock().unwrap();
            let t0 = Instant::now();
            sel.on_network_roam("wifi:net-a", t0);
            let ep_a = sel.network_epoch();
            sel.on_network_roam("wifi:net-b", t0 + Duration::from_secs(1));
            ep_a
        };
        run_startup_or_roam_probe(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
            Some("wifi:net-a"),
            Some(stale_epoch),
        )
        .await;
        assert_eq!(
            selector.lock().unwrap().active_fingerprint().as_str(),
            "wifi:net-b",
            "stale roam notification MUST NOT revert active fingerprint to net-a"
        );
        assert!(
            mock_state.lock().unwrap().all_requests.is_empty(),
            "stale roam notification MUST exit immediately without probing"
        );

        // 2. Current-epoch roam probe MUST traverse past 16 failed candidates and recover onto #17!
        let cur_epoch = selector.lock().unwrap().network_epoch();
        run_startup_or_roam_probe(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &cancel_rx,
            &shutting_down,
            &cfg,
            Some("wifi:net-b"),
            Some(cur_epoch),
        )
        .await;
        assert_eq!(
            mock_state.lock().unwrap().selected_member,
            winner17,
            "17th ranked fallback candidate must never be starved"
        );

        // 3. Verify GLOBAL -> URLTest -> dead SS2022 recovers EVEN WHEN an independent
        //    direct selector (`GROUP_NODE_SELECT -> dead SS2022`) also exists, while a
        //    dependent ancestor (`Parent -> Child -> dead SS2022`) still suppresses `Parent`!
        let mut nested_proxies = HashMap::new();
        nested_proxies.insert(
            "GLOBAL".to_string(),
            MihomoProxyEntry {
                name: "GLOBAL".into(),
                kind: "Selector".into(),
                now: Some("HoustonAuto".into()),
                all: Some(vec!["HoustonAuto".into(), "Houston(gen2)".into()]),
                history: vec![],
            },
        );
        nested_proxies.insert(
            "HoustonAuto".to_string(),
            MihomoProxyEntry {
                name: "HoustonAuto".into(),
                kind: "URLTest".into(),
                now: Some("Houston(po0-gz)".into()),
                all: Some(vec!["Houston(po0-gz)".into()]),
                history: vec![],
            },
        );
        nested_proxies.insert(
            GROUP_NODE_SELECT.to_string(),
            MihomoProxyEntry {
                name: GROUP_NODE_SELECT.into(),
                kind: "Selector".into(),
                now: Some("Houston(po0-gz)".into()),
                all: Some(vec!["Houston(po0-gz)".into(), "Houston(gen2)".into()]),
                history: vec![],
            },
        );
        nested_proxies.insert(
            "Houston(po0-gz)".to_string(),
            MihomoProxyEntry {
                name: "Houston(po0-gz)".into(),
                kind: "Shadowsocks".into(),
                now: None,
                all: None,
                history: vec![],
            },
        );
        nested_proxies.insert(
            "Houston(gen2)".to_string(),
            MihomoProxyEntry {
                name: "Houston(gen2)".into(),
                kind: "Vless".into(),
                now: None,
                all: None,
                history: vec![],
            },
        );
        let snap = MihomoProxiesSnapshot {
            proxies: nested_proxies,
        };
        let cnames: HashSet<&str> = ["Houston(po0-gz)", "Houston(gen2)"].into_iter().collect();
        let targets = discover_active_auto_targets(&snap, &cnames, &[]);
        assert_eq!(
            targets,
            vec![
                (GROUP_NODE_SELECT.to_string(), "Houston(po0-gz)".to_string()),
                ("GLOBAL".to_string(), "Houston(po0-gz)".to_string()),
            ]
        );
        let (direct_g, ancestor_g) = find_affected_selector_groups(&snap, "Houston(po0-gz)");
        let mut selected_targets =
            select_target_groups_for_winner(&snap, &direct_g, &ancestor_g, "Houston(gen2)");
        selected_targets.sort();
        let mut expected_targets = vec!["GLOBAL".to_string(), GROUP_NODE_SELECT.to_string()];
        expected_targets.sort();
        assert_eq!(
            selected_targets, expected_targets,
            "independent nested GLOBAL branch must NOT be suppressed by unrelated direct selector"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn preferred_group_resolving_to_current_leaf_never_blacklists_healthy_active_leaf() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Preferred group `"♻️ 自动选择"` resolves to `"Houston(gen2)"` — the EXACT SAME leaf
        // currently active in `GROUP_NODE_SELECT`. First delay probe (restore probe) returns 504;
        // second delay probe (active probe) succeeds with 42ms -> `"Houston(gen2)"` MUST remain
        // healthy and NOT get blackholed (`R3 P2`).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let probe_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe_calls_srv = Arc::clone(&probe_calls);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let calls = Arc::clone(&probe_calls_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let (status, body) = if first.starts_with("GET /proxies ")
                        || first.starts_with("GET /proxies?")
                    {
                        let snap = serde_json::json!({
                            "proxies": {
                                GROUP_NODE_SELECT: {
                                    "name": GROUP_NODE_SELECT,
                                    "type": "Selector",
                                    "now": "Houston(gen2)",
                                    "all": ["♻️ 自动选择", "Houston(po0-gz)", "Houston(gen2)"]
                                },
                                "♻️ 自动选择": {
                                    "name": "♻️ 自动选择",
                                    "type": "URLTest",
                                    "now": "Houston(gen2)",
                                    "all": ["Houston(po0-gz)", "Houston(gen2)"]
                                },
                                "Houston(po0-gz)": { "name": "Houston(po0-gz)", "type": "Shadowsocks" },
                                "Houston(gen2)": { "name": "Houston(gen2)", "type": "Vless" }
                            }
                        });
                        ("200 OK", snap.to_string())
                    } else if first.contains("/delay") {
                        let k = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if k == 0 {
                            ("504 Gateway Timeout", r#"{"message":"timeout"}"#.to_string())
                        } else {
                            ("200 OK", r#"{"delay":42}"#.to_string())
                        }
                    } else {
                        ("204 No Content", String::new())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let candidates = vec![
            ProxyProtocolCandidate {
                name: "Houston(po0-gz)".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "po0-gz.itachi.fans".into(),
                port: 58120,
                tier: classify_protocol_tier("ss2022", 58120),
                multiplier_ppm: 1_000_000,
            },
            ProxyProtocolCandidate {
                name: "Houston(gen2)".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "gen2.itachi.fans".into(),
                port: 14443,
                tier: classify_protocol_tier("vless_reality", 14443),
                multiplier_ppm: 1_000_000,
            },
        ];
        let selector = Arc::new(std::sync::Mutex::new(ProtocolSelector::new()));
        {
            let mut sel = selector.lock().unwrap();
            sel.ensure_preferred_member(GROUP_NODE_SELECT, "♻️ 自动选择");
            sel.record_failover(
                meshharbor_vpn_core::protocol_selector::AutoProtocolFailoverEvent {
                    group_name: GROUP_NODE_SELECT.into(),
                    switched_from: "Houston(po0-gz)".into(),
                    switched_to: "Houston(gen2)".into(),
                    from_tier: classify_protocol_tier("ss2022", 58120),
                    to_tier: classify_protocol_tier("vless_reality", 14443),
                    reason: "active_probe_failed".into(),
                    network_fingerprint: "boot".into(),
                    switched_at_ms: 1,
                },
            );
        }
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            probe_timeout_ms: 800,
            ..Default::default()
        };
        let mut tracker = BlackholeTracker::default();

        run_startup_or_roam_probe(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &rx,
            &shutting_down,
            &cfg,
            Some("wifi:home"),
            None,
        )
        .await;

        assert!(
            probe_calls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "expected both restore probe and active probe to execute"
        );
        let sel = selector.lock().unwrap();
        assert!(
            !sel.is_in_cooldown("Houston(gen2)", Instant::now()),
            "healthy active leaf must NOT be blackholed when preferred group resolves to the same leaf (R3 P2)"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn later_selector_failover_does_not_undo_earlier_preferred_group_restore_in_same_pass() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let put_log: Arc<std::sync::Mutex<Vec<(String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let put_log_srv = Arc::clone(&put_log);

        // Two selector groups both currently pointing at fallback leaf `Houston(gen2)`:
        // - `🚀 节点选择` previously failed over from preferred group `♻️ 自动选择` (which resolves to
        //   healthy `Houston(po0-gz)`), so it restores back to `♻️ 自动选择`.
        // - `🤖 OpenAI` has preferred `Houston(gen2)` (now dead!) and fails over to `Houston(po0-gz)`
        //   or `Houston(alt)`. Without updating `proxies` after the restore, `find_affected_selector_groups`
        //   would still see `🚀 节点选择 -> Houston(gen2)` and overwrite its fresh `♻️ 自动选择` restore!
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let put_log_srv = Arc::clone(&put_log_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let (status, body) = if method == "GET" && path == "/proxies" {
                        (
                            "200 OK",
                            serde_json::json!({
                                "proxies": {
                                    "🚀 节点选择": {
                                        "type": "Selector",
                                        "now": "Houston(gen2)",
                                        "all": ["♻️ 自动选择", "Houston(po0-gz)", "Houston(gen2)", "Houston(alt)"]
                                    },
                                    "GLOBAL": {
                                        "type": "Selector",
                                        "now": "Houston(gen2)",
                                        "all": ["Houston(gen2)", "Houston(alt)"]
                                    },
                                    "♻️ 自动选择": {
                                        "type": "URLTest",
                                        "now": "Houston(po0-gz)",
                                        "all": ["Houston(po0-gz)", "Houston(gen2)"]
                                    },
                                    "Houston(po0-gz)": { "type": "Shadowsocks" },
                                    "Houston(gen2)": { "type": "Vless" },
                                    "Houston(alt)": { "type": "Hysteria2" }
                                }
                            })
                            .to_string(),
                        )
                    } else if method == "GET" && path.contains("/delay") {
                        if path.contains("gen2") {
                            ("504 Gateway Timeout", r#"{"message":"timeout"}"#.to_string())
                        } else {
                            ("200 OK", r#"{"delay":35}"#.to_string())
                        }
                    } else if method == "PUT" && path.starts_with("/proxies/") {
                        let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                        let chosen = serde_json::from_str::<serde_json::Value>(body_str)
                            .ok()
                            .and_then(|v| v["name"].as_str().map(str::to_string))
                            .unwrap_or_default();
                        let decoded_group = path.trim_start_matches("/proxies/").to_string();
                        put_log_srv.lock().unwrap().push((decoded_group, chosen));
                        ("204 No Content", String::new())
                    } else {
                        ("204 No Content", String::new())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mihomo = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port, None));
        let candidates = vec![
            ProxyProtocolCandidate {
                name: "Houston(po0-gz)".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "po0-gz.itachi.fans".into(),
                port: 58120,
                tier: classify_protocol_tier("ss2022", 58120),
                multiplier_ppm: 1_000_000,
            },
            ProxyProtocolCandidate {
                name: "Houston(gen2)".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "gen2.itachi.fans".into(),
                port: 14443,
                tier: classify_protocol_tier("vless_reality", 14443),
                multiplier_ppm: 1_000_000,
            },
            ProxyProtocolCandidate {
                name: "Houston(alt)".into(),
                exit_id: "exit-houston-1".into(),
                exit_name: "houston".into(),
                verified_exit_ip: Some("23.133.1.1".into()),
                city: "Houston".into(),
                server: "alt.itachi.fans".into(),
                port: 443,
                tier: classify_protocol_tier("hysteria2", 443),
                multiplier_ppm: 1_000_000,
            },
        ];
        let selector = Arc::new(std::sync::Mutex::new(ProtocolSelector::new()));
        {
            let mut sel = selector.lock().unwrap();
            sel.ensure_preferred_member(GROUP_NODE_SELECT, "♻️ 自动选择");
            sel.record_failover(
                meshharbor_vpn_core::protocol_selector::AutoProtocolFailoverEvent {
                    group_name: GROUP_NODE_SELECT.into(),
                    switched_from: "Houston(po0-gz)".into(),
                    switched_to: "Houston(gen2)".into(),
                    from_tier: classify_protocol_tier("ss2022", 58120),
                    to_tier: classify_protocol_tier("vless_reality", 14443),
                    reason: "active_probe_failed".into(),
                    network_fingerprint: "boot".into(),
                    switched_at_ms: 1,
                },
            );
        }
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let cfg = ProtocolWatchdogConfig {
            probe_timeout_ms: 800,
            ..Default::default()
        };
        let mut tracker = BlackholeTracker::default();

        run_startup_or_roam_probe(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo,
            &selector,
            &write_lock,
            &mut tracker,
            &rx,
            &shutting_down,
            &cfg,
            Some("wifi:home"),
            None,
        )
        .await;

        let puts = put_log.lock().unwrap().clone();
        let node_select_enc = "%F0%9F%9A%80%20%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9";
        let node_select_puts: Vec<String> = puts
            .iter()
            .filter(|(g, _)| g == node_select_enc)
            .map(|(_, m)| m.clone())
            .collect();
        assert_eq!(
            node_select_puts,
            vec!["♻️ 自动选择".to_string()],
            "later selector failover for GLOBAL must NOT overwrite 🚀 节点选择's earlier preferred-group restore (R4 P2-03): puts={puts:?}"
        );
        assert!(
            puts.iter()
                .any(|(g, m)| g == "GLOBAL" && m == "Houston(alt)"),
            "GLOBAL must still fail over to Houston(alt): puts={puts:?}"
        );
        srv.abort();

        // R5 P2-01: Even if a later selector (`GLOBAL`) probes the VERY SAME leaf that
        // `🚀 节点选择` just restored to (`Houston(po0-gz)`) and sees a transient failure,
        // `already_switched_groups` must protect `🚀 节点选择` from inner failover target selection!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let put_log2: Arc<std::sync::Mutex<Vec<(String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let put_log2_srv = Arc::clone(&put_log2);
        let po0_probe_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let po0_probe_srv = Arc::clone(&po0_probe_count);
        let srv2 = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener2.accept().await else {
                    break;
                };
                let put_log2_srv = Arc::clone(&put_log2_srv);
                let po0_probe_srv = Arc::clone(&po0_probe_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let (status, body) = if method == "GET" && path == "/proxies" {
                        (
                            "200 OK",
                            serde_json::json!({
                                "proxies": {
                                    "🚀 节点选择": {
                                        "type": "Selector",
                                        "now": "Houston(gen2)",
                                        "all": ["♻️ 自动选择", "Houston(po0-gz)", "Houston(gen2)", "Houston(alt)"]
                                    },
                                    "GLOBAL": {
                                        "type": "Selector",
                                        "now": "Houston(po0-gz)",
                                        "all": ["Houston(po0-gz)", "Houston(alt)"]
                                    },
                                    "♻️ 自动选择": {
                                        "type": "URLTest",
                                        "now": "Houston(po0-gz)",
                                        "all": ["Houston(po0-gz)", "Houston(gen2)"]
                                    },
                                    "Houston(po0-gz)": { "type": "Shadowsocks" },
                                    "Houston(gen2)": { "type": "Vless" },
                                    "Houston(alt)": { "type": "Hysteria2" }
                                }
                            })
                            .to_string(),
                        )
                    } else if method == "GET" && path.contains("/delay") {
                        if path.contains("po0-gz") {
                            // 1st probe (for 🚀 节点选择 restore): succeeds;
                            // 2nd probe (for GLOBAL active check): transient failure!
                            let c = po0_probe_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if c == 0 {
                                ("200 OK", r#"{"delay":30}"#.to_string())
                            } else {
                                ("504 Gateway Timeout", r#"{"message":"transient timeout"}"#.to_string())
                            }
                        } else {
                            ("200 OK", r#"{"delay":45}"#.to_string())
                        }
                    } else if method == "PUT" && path.starts_with("/proxies/") {
                        let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                        let chosen = serde_json::from_str::<serde_json::Value>(body_str)
                            .ok()
                            .and_then(|v| v["name"].as_str().map(str::to_string))
                            .unwrap_or_default();
                        let decoded_group = path.trim_start_matches("/proxies/").to_string();
                        put_log2_srv.lock().unwrap().push((decoded_group, chosen));
                        ("204 No Content", String::new())
                    } else {
                        ("204 No Content", String::new())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        let mihomo2 = Arc::new(MihomoRuntimeHandle::test_handle_for_controller(port2, None));
        let selector2 = Arc::new(std::sync::Mutex::new(ProtocolSelector::new()));
        {
            let mut sel = selector2.lock().unwrap();
            sel.ensure_preferred_member(GROUP_NODE_SELECT, "♻️ 自动选择");
            sel.record_failover(
                meshharbor_vpn_core::protocol_selector::AutoProtocolFailoverEvent {
                    group_name: GROUP_NODE_SELECT.into(),
                    switched_from: "Houston(po0-gz)".into(),
                    switched_to: "Houston(gen2)".into(),
                    from_tier: classify_protocol_tier("ss2022", 58120),
                    to_tier: classify_protocol_tier("vless_reality", 14443),
                    reason: "active_probe_failed".into(),
                    network_fingerprint: "boot".into(),
                    switched_at_ms: 1,
                },
            );
        }
        let mut tracker2 = BlackholeTracker::default();
        run_startup_or_roam_probe(
            AUTO_PROFILE_ID,
            &candidates,
            &mihomo2,
            &selector2,
            &write_lock,
            &mut tracker2,
            &rx,
            &shutting_down,
            &cfg,
            Some("wifi:home2"),
            None,
        )
        .await;
        let puts2 = put_log2.lock().unwrap().clone();
        let node_select_puts2: Vec<String> = puts2
            .iter()
            .filter(|(g, _)| g == node_select_enc)
            .map(|(_, m)| m.clone())
            .collect();
        assert_eq!(
            node_select_puts2,
            vec!["♻️ 自动选择".to_string()],
            "transient probe failure on GLOBAL pointing at restored leaf must NOT overwrite 🚀 节点选择 (R5 P2-01): puts2={puts2:?}"
        );
        assert!(
            puts2.iter().any(|(g, m)| g == "GLOBAL" && m == "Houston(alt)"),
            "GLOBAL must still fail over to Houston(alt): puts2={puts2:?}"
        );
        srv2.abort();
    }
}
