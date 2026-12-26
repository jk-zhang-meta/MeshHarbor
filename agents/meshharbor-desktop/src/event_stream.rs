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

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshharbor_localapi::{self as localapi, EventRevisions};
use serde::Serialize;
use serde_json::Value;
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
static HUB_SUBSCRIPTION_GEN: AtomicU64 = AtomicU64::new(0);
static HUB_EVENT_SEQ: AtomicU64 = AtomicU64::new(0);
static PENDING_FRONTEND_DOMAINS: AtomicU8 = AtomicU8::new(0);
static LAST_REVISIONS: LazyLock<Mutex<EventRevisions>> =
    LazyLock::new(|| Mutex::new(EventRevisions::default()));
static RECONNECT_WAKE: Notify = Notify::const_new();

const MAX_EVENT_HUB_RING: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct EventHubEntry {
    pub seq: u64,
    pub topic: String,
    pub hub_gen: u64,
    pub instance_id: u64,
    pub timestamp_ms: u64,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventHubSnapshot {
    pub generation: u64,
    pub latest_seq: u64,
    pub connected: bool,
    pub instance_id: u64,
    pub revisions: EventRevisions,
    pub recent: Vec<EventHubEntry>,
}

static EVENT_HUB_RING: LazyLock<Mutex<VecDeque<EventHubEntry>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_EVENT_HUB_RING)));

struct QueuedLiveEmission {
    #[allow(dead_code)]
    seq: u64,
    emit: Box<dyn FnOnce() + Send + 'static>,
}

/// R5-P1-02: Ordered FIFO emission queue pushed STRICTLY while holding `EVENT_HUB_RING`
/// and drained under `LIVE_EMIT_SERIALIZE_LOCK` (outside `EVENT_HUB_RING`) so live
/// `app.emit_to(...)` delivery is ALWAYS serialized in strict `hub_seq` order without
/// ever blocking ring producers or snapshot readers!
static PENDING_LIVE_EMITS: LazyLock<Mutex<VecDeque<QueuedLiveEmission>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_EVENT_HUB_RING)));
static LIVE_EMIT_SERIALIZE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn drain_live_emissions() {
    let _guard = LIVE_EMIT_SERIALIZE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    loop {
        let next = PENDING_LIVE_EMITS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        let Some(item) = next else {
            break;
        };
        (item.emit)();
    }
}

pub fn current_hub_generation() -> u64 {
    HUB_SUBSCRIPTION_GEN.load(Ordering::Acquire)
}

/// R4-P1-06 + R5-P1-02: Allocate `HUB_EVENT_SEQ`, read `hub_gen`, push into
/// `EVENT_HUB_RING`, and enqueue any live emission into `PENDING_LIVE_EMITS`
/// atomically under `EVENT_HUB_RING` so both ring entries AND live `app.emit_to`
/// publication strictly preserve ascending `hub_seq` order across concurrent threads!
fn enqueue_event_hub_ring<F>(
    topic: &str,
    hub_gen_override: Option<u64>,
    instance_id: u64,
    mut payload: Value,
    build_emit: Option<F>,
) -> (u64, Value)
where
    F: FnOnce(u64, &Value) -> Box<dyn FnOnce() + Send + 'static>,
{
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut ring = EVENT_HUB_RING.lock().unwrap_or_else(|e| e.into_inner());
    let hub_gen = hub_gen_override.unwrap_or_else(current_hub_generation);
    let seq = HUB_EVENT_SEQ.fetch_add(1, Ordering::AcqRel) + 1;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("hub_seq".to_string(), Value::from(seq));
        obj.insert("hub_gen".to_string(), Value::from(hub_gen));
        obj.insert("instance_id".to_string(), Value::from(instance_id));
    }
    ring.push_back(EventHubEntry {
        seq,
        topic: topic.to_string(),
        hub_gen,
        instance_id,
        timestamp_ms: ts,
        payload: payload.clone(),
    });
    while ring.len() > MAX_EVENT_HUB_RING {
        ring.pop_front();
    }
    if let Some(make_emit) = build_emit {
        let emit = make_emit(seq, &payload);
        PENDING_LIVE_EMITS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(QueuedLiveEmission { seq, emit });
    }
    (seq, payload)
}

#[cfg(test)]
fn allocate_and_push_event_hub_ring(
    topic: &str,
    hub_gen: u64,
    instance_id: u64,
    payload: Value,
) -> (u64, Value) {
    enqueue_event_hub_ring::<fn(u64, &Value) -> Box<dyn FnOnce() + Send + 'static>>(
        topic,
        Some(hub_gen),
        instance_id,
        payload,
        None,
    )
}

/// Generation-fenced EventHub subscription & snapshot resync invoked when the
/// `"main"` WebView boots or recreates after Tier 2 eviction.
#[tauri::command]
pub fn cmd_event_hub_subscribe(instance_id: Option<u64>) -> EventHubSnapshot {
    let effective_instance = instance_id.unwrap_or_else(crate::window_mgr::current_instance_id);
    let revisions = *LAST_REVISIONS.lock().unwrap_or_else(|e| e.into_inner());
    // Bump generation INSIDE `EVENT_HUB_RING` lock so every event tagged with an
    // earlier `hub_gen` is guaranteed to be captured in `recent` and every subsequent
    // event carries `>= generation`!
    let (generation, recent) = {
        let ring = EVENT_HUB_RING.lock().unwrap_or_else(|e| e.into_inner());
        let generation = HUB_SUBSCRIPTION_GEN.fetch_add(1, Ordering::AcqRel) + 1;
        let recent: Vec<EventHubEntry> = ring.iter().cloned().collect();
        (generation, recent)
    };
    let latest_seq = recent.last().map(|e| e.seq).unwrap_or(0);
    EventHubSnapshot {
        generation,
        latest_seq,
        connected: is_connected(),
        instance_id: effective_instance,
        revisions,
        recent,
    }
}

fn emit_hub_topic<R: Runtime>(app: &AppHandle<R>, event_name: &str, payload: Value) {
    let instance_id = crate::window_mgr::current_instance_id();
    let should_emit = crate::window_mgr::current_phase() == crate::window_mgr::MainPhase::Visible;
    let app_clone = app.clone();
    let topic_owned = event_name.to_string();
    let _ = enqueue_event_hub_ring(
        event_name,
        None,
        instance_id,
        payload,
        should_emit.then_some(move |_seq, enriched: &Value| {
            let enriched_owned = enriched.clone();
            Box::new(move || {
                if crate::window_mgr::current_phase() == crate::window_mgr::MainPhase::Visible {
                    let _ = app_clone.emit_to(
                        crate::window_mgr::MAIN_LABEL,
                        &topic_owned,
                        &enriched_owned,
                    );
                }
            }) as Box<dyn FnOnce() + Send + 'static>
        }),
    );
    if should_emit {
        drain_live_emissions();
    }
}

pub fn emit_rc_state<R: Runtime>(app: &AppHandle<R>, payload: Value) {
    emit_hub_topic(app, "meshharbor:rc-state", payload);
}

pub fn emit_quickdrop_progress<R: Runtime>(app: &AppHandle<R>, payload: Value) {
    emit_hub_topic(app, "meshharbor:quickdrop-progress", payload);
}

#[allow(dead_code)]
pub fn emit_clipboard_sync<R: Runtime>(app: &AppHandle<R>, payload: Value) {
    emit_hub_topic(app, "meshharbor:clipboard-sync", payload);
}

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
    pub hub_seq: u64,
    pub hub_gen: u64,
    pub instance_id: u64,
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

fn payload_from_domain_bits_with_seq(
    bits: u8,
    revisions: EventRevisions,
    hub_seq: u64,
    hub_gen: u64,
    instance_id: u64,
) -> DaemonEventPayload {
    DaemonEventPayload {
        status: (bits & DOMAIN_STATUS) != 0,
        vpn: (bits & DOMAIN_VPN) != 0,
        sessions: (bits & DOMAIN_SESSIONS) != 0,
        config: (bits & DOMAIN_CONFIG) != 0,
        update: (bits & DOMAIN_UPDATE) != 0,
        reconnected: (bits & DOMAIN_RECONNECTED) != 0,
        hub_seq,
        hub_gen,
        instance_id,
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

/// R4-P1-06 + R5-P1-02: Atomically allocate `HUB_EVENT_SEQ`, push the
/// `DaemonEventPayload` into `EVENT_HUB_RING`, and enqueue any live emission into
/// `PENDING_LIVE_EMITS` under ONE mutex acquisition so BOTH ring entries AND live
/// `app.emit_to` delivery are strictly monotonically ordered across concurrent threads.
fn build_and_push_daemon_event_with_emit<F>(
    bits: u8,
    revisions: EventRevisions,
    build_emit: Option<F>,
) -> DaemonEventPayload
where
    F: FnOnce(&DaemonEventPayload) -> Box<dyn FnOnce() + Send + 'static>,
{
    let instance_id = crate::window_mgr::current_instance_id();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut ring = EVENT_HUB_RING.lock().unwrap_or_else(|e| e.into_inner());
    let hub_gen = current_hub_generation();
    let seq = HUB_EVENT_SEQ.fetch_add(1, Ordering::AcqRel) + 1;
    let payload = payload_from_domain_bits_with_seq(bits, revisions, seq, hub_gen, instance_id);
    if let Ok(val) = serde_json::to_value(&payload) {
        ring.push_back(EventHubEntry {
            seq,
            topic: "meshharbor:daemon-events".to_string(),
            hub_gen,
            instance_id,
            timestamp_ms: ts,
            payload: val,
        });
        while ring.len() > MAX_EVENT_HUB_RING {
            ring.pop_front();
        }
    }
    if let Some(make_emit) = build_emit {
        let emit = make_emit(&payload);
        PENDING_LIVE_EMITS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(QueuedLiveEmission { seq, emit });
    }
    payload
}

#[cfg(test)]
fn build_and_push_daemon_event(bits: u8, revisions: EventRevisions) -> DaemonEventPayload {
    build_and_push_daemon_event_with_emit::<
        fn(&DaemonEventPayload) -> Box<dyn FnOnce() + Send + 'static>,
    >(bits, revisions, None)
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
    let app_clone = app.clone();
    let _ = build_and_push_daemon_event_with_emit(
        bits,
        revisions,
        Some(move |payload: &DaemonEventPayload| {
            let payload_owned = payload.clone();
            Box::new(move || {
                if crate::window_mgr::current_phase() == crate::window_mgr::MainPhase::Visible {
                    let _ = app_clone.emit_to(
                        crate::window_mgr::MAIN_LABEL,
                        "meshharbor:daemon-events",
                        &payload_owned,
                    );
                }
            }) as Box<dyn FnOnce() + Send + 'static>
        }),
    );
    drain_live_emissions();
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
        let app_clone = app.clone();
        let _ = build_and_push_daemon_event_with_emit(
            combined,
            revisions,
            Some(move |payload: &DaemonEventPayload| {
                let payload_owned = payload.clone();
                Box::new(move || {
                    if crate::window_mgr::current_phase() == crate::window_mgr::MainPhase::Visible {
                        let _ = app_clone.emit_to(
                            crate::window_mgr::MAIN_LABEL,
                            "meshharbor:daemon-events",
                            &payload_owned,
                        );
                    }
                }) as Box<dyn FnOnce() + Send + 'static>
            }),
        );
        drain_live_emissions();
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
            Ok(Err(e))
                if e.kind() == std::io::ErrorKind::Unsupported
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
                    tracing::info!(
                        "localapi event stream: daemon closed stream (EOF); reconnecting"
                    );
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
        let payload =
            payload_from_domain_bits_with_seq(drained, EventRevisions::default(), 1, 0, 0);
        assert!(payload.config);
        assert!(payload.update);
        assert!(!payload.vpn);
        assert!(!payload.reconnected);
        assert_eq!(take_pending_frontend_domains(), 0);

        let full = payload_from_domain_bits_with_seq(
            DOMAIN_ALL_RECONNECTED,
            EventRevisions::default(),
            2,
            0,
            0,
        );
        assert!(
            full.status
                && full.vpn
                && full.sessions
                && full.config
                && full.update
                && full.reconnected
        );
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

    #[test]
    fn event_hub_subscribe_bumps_generation_and_bounds_ring_buffer() {
        let s1 = cmd_event_hub_subscribe(Some(7));
        let s2 = cmd_event_hub_subscribe(Some(8));
        assert!(s2.generation > s1.generation);
        assert_eq!(s2.instance_id, 8);
        for i in 0..(MAX_EVENT_HUB_RING + 12) {
            let _ = allocate_and_push_event_hub_ring(
                "meshharbor:rc-state",
                s2.generation,
                8,
                serde_json::json!({"seq": i}),
            );
        }
        let s3 = cmd_event_hub_subscribe(Some(8));
        assert_eq!(s3.recent.len(), MAX_EVENT_HUB_RING);
        assert_eq!(s3.latest_seq, s3.recent.last().map(|e| e.seq).unwrap_or(0));
    }

    #[test]
    fn daemon_events_enter_hub_ring_and_resync_watermark_never_exceeds_recent_r3_p1_07() {
        EVENT_HUB_RING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let empty_snap = cmd_event_hub_subscribe(Some(11));
        assert!(empty_snap.recent.is_empty());
        assert_eq!(empty_snap.latest_seq, 0);

        // Daemon-domain notifications enter EVENT_HUB_RING and drive latest_seq accurately.
        let payload = build_and_push_daemon_event(
            DOMAIN_STATUS | DOMAIN_VPN,
            EventRevisions {
                status_rev: 2,
                vpn_rev: 3,
                ..Default::default()
            },
        );
        let snap = cmd_event_hub_subscribe(Some(11));
        assert!(
            snap.recent
                .iter()
                .any(|e| e.topic == "meshharbor:daemon-events" && e.seq == payload.hub_seq)
        );
        assert_eq!(
            snap.latest_seq,
            snap.recent.last().map(|e| e.seq).unwrap_or(0)
        );
    }

    #[test]
    fn r4_p1_06_concurrent_event_hub_producers_keep_ring_strictly_monotonic() {
        let mut handles = Vec::new();
        for t in 0..8usize {
            handles.push(std::thread::spawn(move || {
                for i in 0..16usize {
                    if (t + i) % 2 == 0 {
                        let _ = allocate_and_push_event_hub_ring(
                            "meshharbor:quickdrop-progress",
                            1,
                            99,
                            serde_json::json!({ "worker": t, "iter": i }),
                        );
                    } else {
                        let _ = build_and_push_daemon_event(
                            DOMAIN_STATUS,
                            EventRevisions {
                                status_rev: (t * 100 + i) as u64,
                                ..Default::default()
                            },
                        );
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let snap = cmd_event_hub_subscribe(Some(99));
        assert_eq!(snap.recent.len(), MAX_EVENT_HUB_RING);
        for win in snap.recent.windows(2) {
            assert!(
                win[0].seq < win[1].seq,
                "EVENT_HUB_RING entries must be strictly monotonically ordered: {} !< {}",
                win[0].seq,
                win[1].seq
            );
        }
        assert_eq!(
            snap.latest_seq,
            snap.recent.last().map(|e| e.seq).unwrap_or(0)
        );
    }

    #[test]
    fn r5_p1_02_concurrent_producers_serialize_live_publication_in_strict_hub_seq_order() {
        use std::sync::{Arc, Barrier};

        // 1. Deterministic preemption test: Producer A acquires `seq = N` and is paused
        // BEFORE calling `drain_live_emissions()`, while Producer B acquires `seq = N + 1`
        // and calls `drain_live_emissions()` FIRST. Publication MUST still emit `N` before `N+1`!
        let emitted = Arc::new(Mutex::new(Vec::<u64>::new()));
        let a_enqueued = Arc::new(Barrier::new(2));
        let b_done = Arc::new(Barrier::new(2));

        let emitted_a = emitted.clone();
        let a_enqueued_t = a_enqueued.clone();
        let b_done_t = b_done.clone();
        let handle_a = std::thread::spawn(move || {
            let (seq_a, _) = enqueue_event_hub_ring(
                "meshharbor:quickdrop-progress",
                Some(1),
                42,
                serde_json::json!({ "producer": "A" }),
                Some(move |seq: u64, _payload: &Value| {
                    let log = emitted_a.clone();
                    Box::new(move || {
                        log.lock().unwrap().push(seq);
                    }) as Box<dyn FnOnce() + Send + 'static>
                }),
            );
            // Signal B that A has released EVENT_HUB_RING, then stall until B finishes draining!
            a_enqueued_t.wait();
            b_done_t.wait();
            drain_live_emissions();
            seq_a
        });

        let emitted_b = emitted.clone();
        let handle_b = std::thread::spawn(move || {
            a_enqueued.wait();
            let payload_b = build_and_push_daemon_event_with_emit(
                DOMAIN_STATUS,
                EventRevisions {
                    status_rev: 77,
                    ..Default::default()
                },
                Some(move |payload: &DaemonEventPayload| {
                    let seq = payload.hub_seq;
                    let log = emitted_b.clone();
                    Box::new(move || {
                        log.lock().unwrap().push(seq);
                    }) as Box<dyn FnOnce() + Send + 'static>
                }),
            );
            // B wins LIVE_EMIT_SERIALIZE_LOCK ahead of A -> MUST drain A's seq_a FIRST!
            drain_live_emissions();
            b_done.wait();
            payload_b.hub_seq
        });

        let seq_a = handle_a.join().unwrap();
        let seq_b = handle_b.join().unwrap();
        assert!(seq_a < seq_b);
        let order = emitted.lock().unwrap().clone();
        assert_eq!(
            order,
            vec![seq_a, seq_b],
            "R5-P1-02: live publication MUST emit seq N strictly before N+1 even when producer N+1 drains first"
        );

        // 2. High-concurrency stress test across 8 threads mixing hub topics and daemon events.
        let stress_log = Arc::new(Mutex::new(Vec::<u64>::new()));
        let mut handles = Vec::new();
        for t in 0..8usize {
            let log = stress_log.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..24usize {
                    let log_inner = log.clone();
                    if (t + i) % 2 == 0 {
                        let _ = enqueue_event_hub_ring(
                            "meshharbor:clipboard-sync",
                            None,
                            42,
                            serde_json::json!({ "worker": t, "iter": i }),
                            Some(move |seq: u64, _val: &Value| {
                                Box::new(move || {
                                    log_inner.lock().unwrap().push(seq);
                                })
                                    as Box<dyn FnOnce() + Send + 'static>
                            }),
                        );
                    } else {
                        let _ = build_and_push_daemon_event_with_emit(
                            DOMAIN_VPN,
                            EventRevisions {
                                vpn_rev: (t * 100 + i) as u64,
                                ..Default::default()
                            },
                            Some(move |payload: &DaemonEventPayload| {
                                let seq = payload.hub_seq;
                                Box::new(move || {
                                    log_inner.lock().unwrap().push(seq);
                                })
                                    as Box<dyn FnOnce() + Send + 'static>
                            }),
                        );
                    }
                    // Yield right between releasing EVENT_HUB_RING and draining to maximize race pressure!
                    std::thread::yield_now();
                    drain_live_emissions();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let published = stress_log.lock().unwrap().clone();
        assert_eq!(published.len(), 8 * 24);
        for win in published.windows(2) {
            assert!(
                win[0] < win[1],
                "R5-P1-02: live published hub_seq must be strictly monotonic: {} !< {}",
                win[0],
                win[1]
            );
        }
    }
}
