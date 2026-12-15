// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Resilient LocalAPI event-push subscriber (`Request::SubscribeEvents`) for
//! `meshharbor-desktop`.
//!
//! Replaces continuous idle polling across the 8 background desktop watchers
//! (~130 LocalAPI IPC RPCs/min at idle) with ONE dedicated streaming connection:
//! - Receives monotonic [`meshharbor_localapi::EventRevisions`] frames pushed
//!   by `meshharbord`.
//! - Diffs each counter (`status_rev`, `vpn_rev`, `sessions_rev`, `config_rev`,
//!   `update_rev`) and wakes ONLY the affected watcher(s) — zero work when
//!   nothing changed.
//! - Emits `"meshharbor:daemon-events"` to the `"main"` WebView ONLY when
//!   `window_mgr::current_phase() == MainPhase::Visible` (zero IPC when hidden
//!   or evicted).
//! - When connected, hidden/idle watchers park completely on their `Notify`
//!   handles (**0 RPCs/min**), while visible/idle watchers keep a 5-minute
//!   safety-net reconciliation.
//! - Backwards-compatible fallback: when connected to an older daemon without
//!   `SubscribeEvents` (or macOS two-half delegated mode where
//!   `NodeStatus::supports_event_stream == false`), transitions cleanly to
//!   [`EventStreamState::Unsupported`] so watchers fall back to conservative
//!   idle-aware intervals (e.g. 15 s visible, 60 s hidden) while re-checking
//!   periodically in case the daemon upgrades.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshharbor_localapi::{self as localapi, EventRevisions};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Runtime};
use tokio::sync::Notify;

/// Live connection state of the desktop's single LocalAPI event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EventStreamState {
    /// Connecting / reconnecting (daemon down, starting, or restarting).
    Disconnected = 0,
    /// Dedicated `SubscribeEvents` stream is live: idle hidden watchers park
    /// at 0 RPCs/min and refresh solely on pushed revision diffs.
    Connected = 1,
    /// Daemon is reachable but does not support `SubscribeEvents` (older
    /// daemon or macOS delegated mode): watchers use conservative fallback
    /// intervals.
    Unsupported = 2,
}

impl EventStreamState {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Connected,
            2 => Self::Unsupported,
            _ => Self::Disconnected,
        }
    }
}

/// 5-minute safety-net reconciliation while the main window is visible and the
/// event stream is connected.
pub const CONNECTED_VISIBLE_SAFETY: Duration = Duration::from_secs(300);

/// Conservative fallback cadence when connected to a legacy daemon or macOS
/// delegated mode.
pub const FALLBACK_VISIBLE_INTERVAL: Duration = Duration::from_secs(15);
pub const FALLBACK_HIDDEN_INTERVAL: Duration = Duration::from_secs(60);

/// Tighter bounded fallback/reconciliation cadence for safety-critical consent
/// prompts (30 s server `PromptThenEmail` window) — stays within 5 s–8 s even
/// when hidden, disconnected, unsupported, or after a transient IPC error.
pub const CONSENT_FALLBACK_VISIBLE_INTERVAL: Duration = Duration::from_secs(5);
pub const CONSENT_FALLBACK_HIDDEN_INTERVAL: Duration = Duration::from_secs(6);
pub const CONSENT_RECONCILE_MAX_DELAY: Duration = Duration::from_secs(8);

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const UNSUPPORTED_RECHECK_INTERVAL: Duration = Duration::from_secs(60);

const DOMAIN_STATUS: u8 = 1 << 0;
const DOMAIN_VPN: u8 = 1 << 1;
const DOMAIN_SESSIONS: u8 = 1 << 2;
const DOMAIN_CONFIG: u8 = 1 << 3;
const DOMAIN_UPDATE: u8 = 1 << 4;
const DOMAIN_RECONNECTED: u8 = 1 << 5;
const DOMAIN_ALL_RECONNECTED: u8 = DOMAIN_STATUS
    | DOMAIN_VPN
    | DOMAIN_SESSIONS
    | DOMAIN_CONFIG
    | DOMAIN_UPDATE
    | DOMAIN_RECONNECTED;

static STREAM_STATE: AtomicU8 = AtomicU8::new(EventStreamState::Disconnected as u8);
static CONNECTION_GEN: AtomicU64 = AtomicU64::new(0);
static PENDING_FRONTEND_DOMAINS: AtomicU8 = AtomicU8::new(0);
static LAST_REVISIONS: LazyLock<Mutex<EventRevisions>> =
    LazyLock::new(|| Mutex::new(EventRevisions::default()));
static RECONNECT_WAKE: Notify = Notify::const_new();

/// Current state of the LocalAPI event-push stream.
pub fn state() -> EventStreamState {
    EventStreamState::from_u8(STREAM_STATE.load(Ordering::Acquire))
}

/// Strictly monotonic daemon-connection generation bumped whenever the event
/// stream establishes a fresh connection (or detects a daemon replacement),
/// allowing capability caches such as VPN `runtime_unavailable` to invalidate.
pub fn connection_generation() -> u64 {
    CONNECTION_GEN.load(Ordering::Acquire)
}

fn bump_connection_generation() -> u64 {
    CONNECTION_GEN.fetch_add(1, Ordering::AcqRel) + 1
}

/// Returns `true` when the dedicated `SubscribeEvents` stream is currently live.
pub fn is_connected() -> bool {
    state() == EventStreamState::Connected
}

fn set_state(next: EventStreamState) -> EventStreamState {
    EventStreamState::from_u8(STREAM_STATE.swap(next as u8, Ordering::AcqRel))
}

/// Prompt the background event stream task to attempt reconnect immediately
/// (e.g., when the user opens the window or completes a service start/login).
pub fn notify_reconnect() {
    RECONNECT_WAKE.notify_one();
}

/// Which revision counters changed between two consecutive snapshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevisionDiff {
    pub status: bool,
    pub vpn: bool,
    pub sessions: bool,
    pub config: bool,
    pub update: bool,
}

impl RevisionDiff {
    /// Compute the changed fields between `prev` and `next`.
    /// When `prev` is `None`, returns an empty diff because initial connection
    /// already triggers a full startup sync.
    pub fn between(prev: Option<EventRevisions>, next: EventRevisions) -> Self {
        let Some(p) = prev else {
            return Self::default();
        };
        Self {
            status: p.status_rev != next.status_rev,
            vpn: p.vpn_rev != next.vpn_rev,
            sessions: p.sessions_rev != next.sessions_rev,
            config: p.config_rev != next.config_rev,
            update: p.update_rev != next.update_rev,
        }
    }

    pub fn any(self) -> bool {
        self.status || self.vpn || self.sessions || self.config || self.update
    }
}

/// Payload emitted to the visible `"main"` WebView on `"meshharbor:daemon-events"`.
#[derive(Debug, Clone, Serialize)]
pub struct DaemonEventPayload {
    pub status: bool,
    pub vpn: bool,
    pub sessions: bool,
    pub config: bool,
    pub update: bool,
    pub reconnected: bool,
    pub revisions: EventRevisions,
}

fn domain_bits_from_diff(diff: RevisionDiff) -> u8 {
    let mut bits = 0u8;
    if diff.status {
        bits |= DOMAIN_STATUS;
    }
    if diff.vpn {
        bits |= DOMAIN_VPN;
    }
    if diff.sessions {
        bits |= DOMAIN_SESSIONS;
    }
    if diff.config {
        bits |= DOMAIN_CONFIG;
    }
    if diff.update {
        bits |= DOMAIN_UPDATE;
    }
    bits
}

fn payload_from_domain_bits(bits: u8, revisions: EventRevisions) -> DaemonEventPayload {
    DaemonEventPayload {
        status: (bits & DOMAIN_STATUS) != 0,
        vpn: (bits & DOMAIN_VPN) != 0,
        sessions: (bits & DOMAIN_SESSIONS) != 0,
        config: (bits & DOMAIN_CONFIG) != 0,
        update: (bits & DOMAIN_UPDATE) != 0,
        reconnected: (bits & DOMAIN_RECONNECTED) != 0,
        revisions,
    }
}

fn record_frontend_domains(bits: u8) {
    if bits != 0 {
        PENDING_FRONTEND_DOMAINS.fetch_or(bits, Ordering::AcqRel);
    }
}

fn take_pending_frontend_domains() -> u8 {
    PENDING_FRONTEND_DOMAINS.swap(0, Ordering::AcqRel)
}

/// Emit any domain invalidations accumulated while `"main"` was hidden once it
/// returns to `Visible`, so warm-restored views (Settings, Overview, Recordings,
/// VPN) reconcile stale caches while preserving unsaved user drafts.
pub fn flush_pending_to_main<R: Runtime>(app: &AppHandle<R>) {
    if crate::window_mgr::current_phase() != crate::window_mgr::MainPhase::Visible {
        return;
    }
    let bits = take_pending_frontend_domains();
    if bits == 0 {
        return;
    }
    let revisions = *LAST_REVISIONS.lock().unwrap_or_else(|e| e.into_inner());
    let payload = payload_from_domain_bits(bits, revisions);
    let _ = app.emit_to(
        crate::window_mgr::MAIN_LABEL,
        "meshharbor:daemon-events",
        &payload,
    );
}

fn emit_or_queue_frontend_domains<R: Runtime>(
    app: &AppHandle<R>,
    bits: u8,
    revisions: EventRevisions,
) {
    *LAST_REVISIONS.lock().unwrap_or_else(|e| e.into_inner()) = revisions;
    if bits == 0 {
        return;
    }
    if crate::window_mgr::current_phase() == crate::window_mgr::MainPhase::Visible {
        let combined = take_pending_frontend_domains() | bits;
        let payload = payload_from_domain_bits(combined, revisions);
        let _ = app.emit_to(
            crate::window_mgr::MAIN_LABEL,
            "meshharbor:daemon-events",
            &payload,
        );
    } else {
        record_frontend_domains(bits);
    }
}

/// Pure cadence decision shared by all background desktop watchers.
///
/// - Returns `None` when the watcher should **park indefinitely** on its
///   `Notify` channel (**0 RPCs/min**): `Connected` + idle + window hidden.
/// - Returns `Some(d)` for timed wakeups (active work, visible safety-net
///   reconciliation, or legacy/delegated fallback).
/// - If `max_deadline` is `Some(ttl)` (e.g., a transient UI error label that
///   must auto-clear after 60 s), caps any parked or longer sleep to `ttl`.
pub fn next_poll_delay(
    stream_state: EventStreamState,
    window_hidden: bool,
    active: bool,
    active_interval: Duration,
    fallback_visible: Duration,
    fallback_hidden: Duration,
    connected_visible_safety: Duration,
    max_deadline: Option<Duration>,
) -> Option<Duration> {
    let base = match stream_state {
        EventStreamState::Connected => {
            if active {
                Some(active_interval)
            } else if window_hidden {
                None
            } else {
                Some(connected_visible_safety)
            }
        }
        EventStreamState::Unsupported | EventStreamState::Disconnected => {
            if active {
                Some(active_interval)
            } else if window_hidden {
                Some(fallback_hidden)
            } else {
                Some(fallback_visible)
            }
        }
    };
    match (base, max_deadline) {
        (Some(b), Some(cap)) => Some(b.min(cap)),
        (None, Some(cap)) => Some(cap),
        (b, None) => b,
    }
}

/// Park on `wake` forever when `delay` is `None`, or wait up to `delay` while
/// remaining immediately interruptible by `wake`.
pub async fn wait_for_next_tick(delay: Option<Duration>, wake: &Notify) {
    match delay {
        None => wake.notified().await,
        Some(d) => {
            tokio::select! {
                _ = tokio::time::sleep(d) => {}
                _ = wake.notified() => {}
            }
        }
    }
}

/// Deterministic jittered reconnect backoff (`1s -> 2s -> 4s -> 8s -> 15s -> 30s`,
/// with ±25% spread seeded by `(pid, attempt, clock_nanos)` so multiple local
/// clients never stampede a freshly restarted daemon).
pub fn reconnect_backoff(attempt: u32, jitter_seed: u64) -> Duration {
    const LADDER_MS: [u64; 6] = [1_000, 2_000, 4_000, 8_000, 15_000, 30_000];
    let base_ms = LADDER_MS
        .get(attempt as usize)
        .copied()
        .unwrap_or(*LADDER_MS.last().unwrap());
    // Spread in [75%, 125%] of `base_ms`.
    let pct = 75 + (jitter_seed % 51);
    Duration::from_millis(base_ms.saturating_mul(pct) / 100)
}

fn jitter_seed(attempt: u32) -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    nanos ^ pid.wrapping_mul(0x9E37_79B9) ^ (attempt as u64).wrapping_mul(0x517C_C1B7)
}

/// Spawn the single resilient background LocalAPI event-push task.
pub fn spawn<R: Runtime>(app: AppHandle<R>) {
    tauri::async_runtime::spawn(run_event_stream_loop(app));
}

async fn run_event_stream_loop<R: Runtime>(app: AppHandle<R>) {
    let mut attempt: u32 = 0;

    loop {
        let connect_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, localapi::connect()).await;
        let mut client = match connect_res {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                tracing::debug!(error = %e, attempt, "localapi event stream: connect deferred");
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
            Err(_) => {
                tracing::debug!(attempt, "localapi event stream: connect timed out");
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
        };

        // Probe daemon capability via `NodeStatus` on this connection first so
        // older daemons and macOS two-half delegated mode fall back cleanly
        // without generating unknown-verb error noise.
        let status_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.status()).await;
        let supports_stream = match status_res {
            Ok(Ok(status)) => status.supports_event_stream,
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "localapi event stream: status probe failed");
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
            Err(_) => {
                tracing::debug!("localapi event stream: status probe timed out");
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
        };

        if !supports_stream {
            let prev = set_state(EventStreamState::Unsupported);
            if prev != EventStreamState::Unsupported {
                bump_connection_generation();
                crate::tray::invalidate_vpn_runtime_unavailable();
                tracing::info!(
                    "localapi event stream: daemon does not advertise event push (older daemon or macOS delegated mode); using idle-aware fallback polling"
                );
                crate::tray::wake_all_on_stream_transition();
            }
            attempt = 0;
            drop(client);
            tokio::select! {
                _ = tokio::time::sleep(UNSUPPORTED_RECHECK_INTERVAL) => {}
                _ = RECONNECT_WAKE.notified() => {}
            }
            continue;
        }

        // Upgrade this dedicated connection to the bounded `SubscribeEvents` stream.
        let stream_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.into_event_stream()).await;
        let mut stream = match stream_res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Unsupported
                || localapi::is_unknown_verb(&e.to_string()) =>
            {
                let prev = set_state(EventStreamState::Unsupported);
                if prev != EventStreamState::Unsupported {
                    bump_connection_generation();
                    crate::tray::invalidate_vpn_runtime_unavailable();
                    tracing::info!(
                        error = %e,
                        "localapi event stream: unsupported by daemon; using idle-aware fallback polling"
                    );
                    crate::tray::wake_all_on_stream_transition();
                }
                attempt = 0;
                tokio::select! {
                    _ = tokio::time::sleep(UNSUPPORTED_RECHECK_INTERVAL) => {}
                    _ = RECONNECT_WAKE.notified() => {}
                }
                continue;
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "localapi event stream: subscribe rejected; retrying");
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
            Err(_) => {
                tracing::warn!("localapi event stream: subscribe handshake timed out; retrying");
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
        };

        // Stream established!
        attempt = 0;
        let conn_gen = bump_connection_generation();
        set_state(EventStreamState::Connected);
        crate::tray::invalidate_vpn_runtime_unavailable();
        tracing::info!(
            conn_gen,
            "localapi event stream: connected (push-driven idle mode active)"
        );
        // Wake all watchers once so they sync against the live daemon and then
        // park cleanly in Connected state.
        crate::tray::wake_all_on_stream_transition();

        // Consume the initial snapshot delivered during handshake without
        // double-waking native watchers, and broadcast a full frontend domain
        // invalidation so open/warm-restored views reconcile anything missed
        // while disconnected (P1-12).
        let mut last_revs: Option<EventRevisions> = match stream.next().await {
            Ok(Some(initial)) => {
                emit_or_queue_frontend_domains(&app, DOMAIN_ALL_RECONNECTED, initial);
                Some(initial)
            }
            Ok(None) => {
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, "localapi event stream: initial frame read failed");
                on_stream_disconnected();
                sleep_reconnect(&mut attempt).await;
                continue;
            }
        };

        // Push-driven receive loop: stays completely parked at 0 CPU until
        // the daemon writes an updated `EventRevisions` frame.
        loop {
            match stream.next().await {
                Ok(Some(revs)) => {
                    let diff = RevisionDiff::between(last_revs, revs);
                    last_revs = Some(revs);
                    if diff.any() {
                        dispatch_revision_diff(&app, diff, revs);
                    }
                }
                Ok(None) => {
                    tracing::info!("localapi event stream: daemon closed stream (EOF); reconnecting");
                    break;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "localapi event stream: stream error; reconnecting");
                    break;
                }
            }
        }

        on_stream_disconnected();
        sleep_reconnect(&mut attempt).await;
    }
}

fn on_stream_disconnected() {
    let prev = set_state(EventStreamState::Disconnected);
    if prev == EventStreamState::Connected {
        crate::localapi_pool::clear();
        crate::tray::wake_all_on_stream_transition();
    }
}

async fn sleep_reconnect(attempt: &mut u32) {
    let delay = reconnect_backoff(*attempt, jitter_seed(*attempt));
    *attempt = attempt.saturating_add(1);
    tokio::select! {
        _ = tokio::time::sleep(delay) => {}
        _ = RECONNECT_WAKE.notified() => {
            *attempt = 0;
        }
    }
}

fn dispatch_revision_diff<R: Runtime>(
    app: &AppHandle<R>,
    diff: RevisionDiff,
    revisions: EventRevisions,
) {
    if diff.config {
        crate::tray::wake_on_config_event();
    } else {
        if diff.status {
            crate::tray::wake_on_status_event();
        }
        if diff.vpn {
            crate::tray::wake_on_vpn_event();
        }
        if diff.sessions {
            crate::tray::wake_on_sessions_event();
        }
    }
    if diff.update {
        crate::tray::wake_on_update_event();
    }

    // Emit to `"main"` WebView while visible, or record dirty domains while
    // hidden so warm restore reconciles affected views without idle IPC.
    emit_or_queue_frontend_domains(app, domain_bits_from_diff(diff), revisions);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_diff_tracks_only_changed_counters() {
        let r0 = EventRevisions {
            status_rev: 1,
            vpn_rev: 2,
            sessions_rev: 3,
            config_rev: 4,
            update_rev: 5,
        };
        assert!(!RevisionDiff::between(None, r0).any());
        assert!(!RevisionDiff::between(Some(r0), r0).any());

        let r1 = EventRevisions { vpn_rev: 3, ..r0 };
        let d = RevisionDiff::between(Some(r0), r1);
        assert!(d.any());
        assert!(d.vpn);
        assert!(!d.status && !d.sessions && !d.config && !d.update);
    }

    #[test]
    fn next_poll_delay_parks_when_connected_hidden_idle_and_falls_back_cleanly() {
        let active_iv = Duration::from_secs(2);
        let fb_vis = FALLBACK_VISIBLE_INTERVAL;
        let fb_hid = FALLBACK_HIDDEN_INTERVAL;
        let safety = CONNECTED_VISIBLE_SAFETY;

        // Connected + hidden + idle -> completely parked (0 RPCs/min).
        assert_eq!(
            next_poll_delay(
                EventStreamState::Connected,
                true,
                false,
                active_iv,
                fb_vis,
                fb_hid,
                safety,
                None,
            ),
            None
        );

        // Connected + hidden + idle + transient error TTL -> wakes right at TTL.
        assert_eq!(
            next_poll_delay(
                EventStreamState::Connected,
                true,
                false,
                active_iv,
                fb_vis,
                fb_hid,
                safety,
                Some(Duration::from_secs(42)),
            ),
            Some(Duration::from_secs(42))
        );

        // Connected + visible + idle -> 5-minute safety net.
        assert_eq!(
            next_poll_delay(
                EventStreamState::Connected,
                false,
                false,
                active_iv,
                fb_vis,
                fb_hid,
                safety,
                None,
            ),
            Some(safety)
        );

        // Connected + active -> active cadence.
        assert_eq!(
            next_poll_delay(
                EventStreamState::Connected,
                true,
                true,
                active_iv,
                fb_vis,
                fb_hid,
                safety,
                None,
            ),
            Some(active_iv)
        );

        // Unsupported (older daemon / macOS delegated) -> conservative idle-aware fallback.
        assert_eq!(
            next_poll_delay(
                EventStreamState::Unsupported,
                false,
                false,
                active_iv,
                fb_vis,
                fb_hid,
                safety,
                None,
            ),
            Some(fb_vis)
        );
        assert_eq!(
            next_poll_delay(
                EventStreamState::Unsupported,
                true,
                false,
                active_iv,
                fb_vis,
                fb_hid,
                safety,
                None,
            ),
            Some(fb_hid)
        );
    }

    #[test]
    fn reconnect_backoff_grows_bounded_with_jitter() {
        let d0 = reconnect_backoff(0, 0);
        let d0_hi = reconnect_backoff(0, 50);
        assert!(d0 >= Duration::from_millis(750) && d0 <= Duration::from_millis(1250));
        assert!(d0_hi >= Duration::from_millis(750) && d0_hi <= Duration::from_millis(1250));
        assert!(d0 < d0_hi);

        let d_cap = reconnect_backoff(99, 25);
        assert!(d_cap >= Duration::from_millis(22_500) && d_cap <= Duration::from_millis(37_500));
    }

    #[test]
    fn hidden_domain_accumulation_and_reconnect_invalidation_p1_12() {
        let _ = take_pending_frontend_domains();
        record_frontend_domains(domain_bits_from_diff(RevisionDiff {
            config: true,
            ..Default::default()
        }));
        record_frontend_domains(domain_bits_from_diff(RevisionDiff {
            update: true,
            ..Default::default()
        }));
        let drained = take_pending_frontend_domains();
        let payload = payload_from_domain_bits(drained, EventRevisions::default());
        assert!(payload.config);
        assert!(payload.update);
        assert!(!payload.vpn);
        assert!(!payload.reconnected);
        assert_eq!(take_pending_frontend_domains(), 0);

        let full = payload_from_domain_bits(DOMAIN_ALL_RECONNECTED, EventRevisions::default());
        assert!(full.status && full.vpn && full.sessions && full.config && full.update && full.reconnected);
    }

    #[test]
    fn consent_reconciliation_bounds_stay_within_5s_to_8s_p0_4() {
        assert!(CONSENT_FALLBACK_VISIBLE_INTERVAL >= Duration::from_secs(5));
        assert!(CONSENT_FALLBACK_VISIBLE_INTERVAL <= Duration::from_secs(8));
        assert!(CONSENT_FALLBACK_HIDDEN_INTERVAL >= Duration::from_secs(5));
        assert!(CONSENT_FALLBACK_HIDDEN_INTERVAL <= Duration::from_secs(8));
        assert!(CONSENT_RECONCILE_MAX_DELAY >= Duration::from_secs(5));
        assert!(CONSENT_RECONCILE_MAX_DELAY <= Duration::from_secs(8));
    }
}
