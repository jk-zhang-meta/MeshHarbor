// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-93 P5h — a computer going to sleep says so to every viewer first.
//!
//! A sleeping host says nothing, so its viewer saw the picture stop with no
//! reason. Measured on the FR-93 lab (2026-10-15, GNOME 50 per-user, 0.4.136):
//! the viewer dropped 5.6 s into a suspend and showed no reason for the 30 s
//! the computer slept. AC7's rule is "recover within 10 s, or name the reason".
//!
//! So while any remote-control session is live, the daemon holds a logind
//! **delay** inhibitor on `sleep`. logind announces every sleep with
//! `PrepareForSleep(true)` and then waits for its delay inhibitors (up to its
//! `InhibitDelayMaxSec`, 5 s by default). The watcher sends each live
//! session's controller `rc:media-waiting` for `host_sleep` over that
//! session's own control channel, lets go, and the computer sleeps. After the
//! wake the viewer reconnects by itself, and the new session names whatever
//! then holds the picture back (a lock screen: P5b).
//!
//! ⚠️ A *delay* inhibitor, never a *block*: the person at the computer keeps
//! the last word about sleep. Keeping a host awake through a session is
//! FR-55's rule 1, not this.
//! ⚠️ Held only while a session is live, so an idle daemon shows nothing in
//! `systemd-inhibit --list`.
//!
//! The registry is on every platform (every session registers its control
//! channel); the watcher is Linux's, and needs D-Bus (`portal-capture`, which
//! every shipped Linux agent carries through `full`).
//!
//! Kill switch `MESHHARBORD_SLEEP_NOTICE=0`; P2d-2's `MESHHARBORD_MEDIA_WAITING=0`
//! silences it as it does every waiting notice.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use meshharbor_id::ObjectId;
use tokio::sync::{broadcast, watch};
use webrtc::data_channel::RTCDataChannel;

/// Unified cross-platform OS sleep/wake notification broadcast to reconnect,
/// watchdog, and path-probing subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerEvent {
    /// OS signaled imminent suspend/sleep.
    WillSleep,
    /// OS resumed from suspend/sleep; `slept` is the estimated sleep duration.
    DidWake { slept: Duration },
}

/// Minimum duplicate-wake coalescing window so parallel OS detectors (e.g.
/// logind D-Bus + `CLOCK_BOOTTIME` delta, or Windows power callback +
/// interrupt-time delta) produce a single clean wake signal.
const WAKE_DEDUP_WINDOW: Duration = Duration::from_secs(5);

/// Minimum jump between wall/boottime clock and awake-only monotonic clock to
/// count as a real OS suspend/resume (well above NTP/scheduling jitter).
const SLEEP_JUMP_THRESHOLD: Duration = Duration::from_secs(10);

/// Pure duplicate-wake coalescer (deterministic, unit-tested).
#[derive(Debug, Default)]
pub(crate) struct WakeDeduper {
    last_wake: Option<Instant>,
}

impl WakeDeduper {
    pub(crate) fn should_emit(&mut self, event: PowerEvent, now: Instant) -> bool {
        match event {
            PowerEvent::WillSleep => true,
            PowerEvent::DidWake { .. } => {
                if self
                    .last_wake
                    .is_some_and(|prev| now.saturating_duration_since(prev) < WAKE_DEDUP_WINDOW)
                {
                    false
                } else {
                    self.last_wake = Some(now);
                    true
                }
            }
        }
    }
}

/// Pure sleep-jump detector comparing an awake-only clock (pauses during
/// suspend) against a total/wall clock (advances during suspend).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SleepDeltaTracker {
    prev_awake: Duration,
    prev_total: Duration,
}

impl SleepDeltaTracker {
    pub(crate) fn new(awake: Duration, total: Duration) -> Self {
        Self {
            prev_awake: awake,
            prev_total: total,
        }
    }

    /// Observe a new `(awake, total)` sample. Returns `Some(slept)` when the
    /// total clock jumped at least [`SLEEP_JUMP_THRESHOLD`] further than the
    /// awake clock since the previous sample.
    pub(crate) fn observe(&mut self, awake: Duration, total: Duration) -> Option<Duration> {
        let awake_delta = awake.saturating_sub(self.prev_awake);
        let total_delta = total.saturating_sub(self.prev_total);
        self.prev_awake = awake;
        self.prev_total = total;
        let slept = total_delta.saturating_sub(awake_delta);
        (slept >= SLEEP_JUMP_THRESHOLD).then_some(slept)
    }
}

fn power_bus() -> &'static broadcast::Sender<PowerEvent> {
    static TX: OnceLock<broadcast::Sender<PowerEvent>> = OnceLock::new();
    TX.get_or_init(|| broadcast::channel(16).0)
}

fn wake_watch() -> &'static watch::Sender<u64> {
    static TX: OnceLock<watch::Sender<u64>> = OnceLock::new();
    TX.get_or_init(|| watch::channel(0u64).0)
}

fn wake_deduper() -> &'static Mutex<WakeDeduper> {
    static DEDUP: OnceLock<Mutex<WakeDeduper>> = OnceLock::new();
    DEDUP.get_or_init(|| Mutex::new(WakeDeduper::default()))
}

fn mono_base() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// Millis since [`mono_base`] of the last `DidWake` event (0 = never).
static LAST_WAKE_MS: AtomicU64 = AtomicU64::new(0);
/// Monotonic counter of emitted `DidWake` events (fast lock-free read for
/// `std::thread` watchdogs).
static WAKE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Subscribe to all OS [`PowerEvent`] notifications (`WillSleep` & `DidWake`).
pub fn subscribe_power() -> broadcast::Receiver<PowerEvent> {
    power_bus().subscribe()
}

/// Subscribe to a cancel-safe monotonic wake counter that bumps on every OS
/// `DidWake`. Ideal for `tokio::select!` arms resetting reconnect backoff or
/// triggering immediate path re-probes.
pub fn subscribe_wake() -> watch::Receiver<u64> {
    wake_watch().subscribe()
}

/// Monotonic count of OS wake events observed by this process.
pub fn wake_count() -> u64 {
    WAKE_SEQ.load(Ordering::Acquire)
}

/// Elapsed time since the most recent OS `DidWake` event, if any.
pub fn last_wake_elapsed() -> Option<Duration> {
    let ms = LAST_WAKE_MS.load(Ordering::Acquire);
    if ms == 0 {
        return None;
    }
    Some(
        mono_base()
            .elapsed()
            .saturating_sub(Duration::from_millis(ms)),
    )
}

/// Broadcast an OS [`PowerEvent`] process-wide (with duplicate-wake coalescing).
pub fn notify_power_event(event: PowerEvent) {
    let now = Instant::now();
    let emit = wake_deduper()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .should_emit(event, now);
    if !emit {
        return;
    }
    if let PowerEvent::DidWake { slept } = event {
        let ms = (mono_base().elapsed().as_millis() as u64).max(1);
        LAST_WAKE_MS.store(ms, Ordering::Release);
        let seq = WAKE_SEQ.fetch_add(1, Ordering::AcqRel) + 1;
        wake_watch().send_replace(seq);
        tracing::info!(
            slept_secs = slept.as_secs(),
            wake_seq = seq,
            "power: host resumed from sleep; notifying reconnect/watchdog subsystems"
        );
    }
    let _ = power_bus().send(event);
}

/// Announce an imminent daemon restart (e.g., applying a staged self-update)
/// to every live remote-control session over its control DataChannel before
/// tearing down. Bounded by [`SEND_DEADLINE`].
pub async fn notify_target_restarting(to_version: &str) -> usize {
    let payload = serde_json::json!({
        "t": "rc:media-waiting",
        "for": "target_restarting",
        "to_version": to_version,
        "waits_ms": 60_000,
        "hint": format!(
            "This device is restarting to apply MeshHarbor {to_version}. The session will reconnect shortly."
        ),
    })
    .to_string();
    let channels: Vec<ControlDc> = registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .map(|(_, dc)| dc.clone())
        .collect();
    if channels.is_empty() {
        return 0;
    }
    let sends = channels.iter().map(|dc| {
        crate::peer::send_control_notice(
            dc,
            &payload,
            Duration::from_millis(100),
            SEND_DEADLINE,
            Duration::from_secs(1),
        )
    });
    futures::future::join_all(sends)
        .await
        .into_iter()
        .filter(|sent| *sent)
        .count()
}

/// A session's control channel, as the session keeps it: empty until the
/// viewer opens it.
pub type ControlDc = Arc<tokio::sync::Mutex<Option<Arc<RTCDataChannel>>>>;

fn registry() -> &'static Mutex<HashMap<u64, (ObjectId, ControlDc)>> {
    static REGISTRY: OnceLock<Mutex<HashMap<u64, (ObjectId, ControlDc)>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg_attr(
    not(all(target_os = "linux", feature = "portal-capture")),
    allow(dead_code)
)]
fn changed_notify() -> &'static tokio::sync::Notify {
    static NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();
    NOTIFY.get_or_init(tokio::sync::Notify::new)
}

/// A live session's place in the registry. Dropped with the session.
pub struct Registration(u64);

impl Drop for Registration {
    fn drop(&mut self) {
        registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.0);
        changed_notify().notify_one();
        crate::power::notify_change();
        #[cfg(unix)]
        crate::delegate_worker::notify_sessions_changed();
    }
}

/// A remote-control session is live: its controller is told when this
/// computer goes to sleep, for as long as the registration lives.
pub fn register(session: ObjectId, control_dc: ControlDc) -> Registration {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(id, (session, control_dc));
    changed_notify().notify_one();
    crate::power::notify_change();
    #[cfg(unix)]
    crate::delegate_worker::notify_sessions_changed();
    Registration(id)
}

/// How many sessions would be told right now.
pub fn live() -> usize {
    registry().lock().unwrap_or_else(|p| p.into_inner()).len()
}

/// FR-93 P5h kill switch `MESHHARBORD_SLEEP_NOTICE=0`: no inhibitor, no notice,
/// as before P5h.
#[cfg_attr(
    not(all(target_os = "linux", feature = "portal-capture")),
    allow(dead_code)
)]
fn enabled() -> bool {
    tunnel_core::env::flag("SLEEP_NOTICE", true)
}

/// Tell every live session's controller that this computer is going to sleep,
/// each within a bound, all at once. How many it reached.
#[cfg_attr(
    not(all(target_os = "linux", feature = "portal-capture")),
    allow(dead_code)
)]
async fn tell_all() -> usize {
    let Some(payload) = crate::peer::host_sleep_notice() else {
        return 0;
    };
    let channels: Vec<ControlDc> = registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .map(|(_, dc)| dc.clone())
        .collect();
    let sends = channels.iter().map(|dc| {
        crate::peer::send_control_notice(
            dc,
            &payload,
            std::time::Duration::from_millis(100),
            SEND_DEADLINE,
            std::time::Duration::from_secs(1),
        )
    });
    futures::future::join_all(sends)
        .await
        .into_iter()
        .filter(|sent| *sent)
        .count()
}

/// How long one session's notice may take. Well inside logind's 5 s default
/// for a delay inhibitor, so the computer sleeps on time even when a viewer's
/// channel is not open.
#[cfg_attr(
    not(all(target_os = "linux", feature = "portal-capture")),
    allow(dead_code)
)]
const SEND_DEADLINE: std::time::Duration = std::time::Duration::from_millis(1500);

/// Whether the watcher should hold its delay inhibitor, and what to do now:
/// take it, let it go, or leave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(all(target_os = "linux", feature = "portal-capture")),
    allow(dead_code)
)]
enum Lock {
    Take,
    Release,
    Keep,
}

/// [`Lock`] as a pure rule: held exactly while a session is live, and never
/// taken while a sleep is under way. logind refuses an inhibitor for a sleep
/// it is already carrying out (`OperationInProgress`, measured on the FR-93
/// lab), and the next one is taken after the wake.
#[cfg_attr(
    not(all(target_os = "linux", feature = "portal-capture")),
    allow(dead_code)
)]
fn lock_step(live_sessions: usize, held: bool, sleeping: bool) -> Lock {
    match (live_sessions > 0 && !sleeping, held) {
        (true, false) => Lock::Take,
        (false, true) => Lock::Release,
        _ => Lock::Keep,
    }
}

/// Start the unified OS sleep/wake monitor (once per process).
///
/// Always spawns the lightweight cross-platform suspend-delta detector so
/// wake notifications fire on every OS (including non-systemd Linux/OpenWrt,
/// macOS, and Windows Modern Standby), plus the native OS power hook when
/// available (logind D-Bus on Linux, `PowerRegisterSuspendResumeNotification`
/// on Windows, `CLOCK_UPTIME_RAW` delta on macOS).
pub fn start(runtime: tokio::runtime::Handle) {
    #[cfg(all(target_os = "linux", feature = "drm-capture"))]
    crate::capture::seat_guard::set_runtime(runtime.clone());
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    // Always spawn the cross-platform sleep-delta wake detector so every OS
    // (including OpenWrt, Alpine, Docker, macOS, and Windows S0ix) emits
    // unified `PowerEvent::DidWake` signals.
    runtime.spawn(os_wake::watch_sleep_delta());

    #[cfg(target_os = "windows")]
    windows_power::spawn_native_callback();

    #[cfg(all(target_os = "linux", feature = "portal-capture"))]
    {
        if !enabled() {
            tracing::info!("sleep notice off (MESHHARBORD_SLEEP_NOTICE=0, FR-93 P5h)");
            return;
        }
        if !std::path::Path::new("/run/systemd/system").exists() {
            tracing::debug!("sleep notice: systemd absent (/run/systemd/system missing); using clock-delta wake monitor only");
            return;
        }
        runtime.spawn(linux::watch());
    }
}

mod os_wake {
    use super::*;

    /// Sample `(awake_clock, total_clock)` where `awake_clock` pauses during
    /// OS suspend/sleep and `total_clock` continues across suspend/sleep.
    pub(super) fn sample_clocks() -> (Duration, Duration) {
        let awake = crate::watchdog::awake_now();
        let total = total_clock_now();
        (awake, total)
    }

    fn total_clock_now() -> Duration {
        #[cfg(target_os = "linux")]
        {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid writable `timespec`.
            if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut ts) } == 0
                && ts.tv_sec >= 0
                && ts.tv_nsec >= 0
            {
                return Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);
            }
        }
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
    }

    pub(super) async fn watch_sleep_delta() {
        let (awake, total) = sample_clocks();
        let mut tracker = SleepDeltaTracker::new(awake, total);
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let (awake, total) = sample_clocks();
            if let Some(slept) = tracker.observe(awake, total) {
                notify_power_event(PowerEvent::DidWake { slept });
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_power {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::System::Power::{
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
    };

    static LAST_SUSPEND_EPOCH_MS: AtomicU64 = AtomicU64::new(0);

    fn now_epoch_ms() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    unsafe extern "system" fn power_callback(
        _context: *const c_void,
        event_type: u32,
        _setting: *const c_void,
    ) -> u32 {
        match event_type {
            PBT_APMSUSPEND => {
                LAST_SUSPEND_EPOCH_MS.store(now_epoch_ms(), Ordering::Release);
                notify_power_event(PowerEvent::WillSleep);
            }
            PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => {
                let started = LAST_SUSPEND_EPOCH_MS.swap(0, Ordering::AcqRel);
                let slept = if started > 0 {
                    Duration::from_millis(now_epoch_ms().saturating_sub(started))
                } else {
                    Duration::ZERO
                };
                notify_power_event(PowerEvent::DidWake { slept });
            }
            _ => {}
        }
        0
    }

    pub(super) fn spawn_native_callback() {
        // Parameters struct must remain alive for the lifetime of the
        // process-wide registration.
        let params = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(power_callback),
            Context: std::ptr::null_mut(),
        }));
        let mut reg: *mut c_void = std::ptr::null_mut();
        // SAFETY: `params` is leaked for `'static` and `reg` is a valid out-pointer.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                (params as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast::<c_void>(),
                &raw mut reg,
            )
        };
        if status == 0 {
            tracing::info!("power: registered Windows suspend/resume notification callback");
        } else {
            tracing::debug!(
                win32_error = status,
                "power: PowerRegisterSuspendResumeNotification unavailable; using interrupt-time delta monitor"
            );
        }
    }
}

#[cfg(all(target_os = "linux", feature = "portal-capture"))]
mod linux {
    use super::{Lock, changed_notify, live, lock_step, tell_all};
    use futures::StreamExt;
    use std::time::Duration;

    const LOGIND: &str = "org.freedesktop.login1";
    const LOGIND_PATH: &str = "/org/freedesktop/login1";
    const MANAGER: &str = "org.freedesktop.login1.Manager";

    /// Wake fallback while `sleeping == true` in case `PrepareForSleep(false)`
    /// was missed across a suspend/resume.
    const SLEEPING_POLL: Duration = Duration::from_secs(2);

    /// Forever: a watcher that lost logind (a restarted logind, no system bus
    /// yet at boot) tries again a minute later.
    pub(super) async fn watch() {
        loop {
            if let Err(e) = watch_once().await {
                tracing::warn!(%e, "sleep notice: logind unavailable; trying again in 60 s (FR-93 P5h)");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    async fn watch_once() -> anyhow::Result<()> {
        let conn = zbus::Connection::system().await?;
        let manager = zbus::Proxy::new(&conn, LOGIND, LOGIND_PATH, MANAGER).await?;
        let mut stream = manager.receive_signal("PrepareForSleep").await?;
        tracing::info!("sleep notice: watching logind for sleep (FR-93 P5h)");
        let mut lock: Option<zbus::zvariant::OwnedFd> = None;
        // From `PrepareForSleep(true)` to `(false)`: the sleep is under way.
        let mut sleeping = false;
        let mut slept_since: Option<std::time::SystemTime> = None;
        let notify = changed_notify();
        loop {
            // Register notification BEFORE inspecting `live()` so a concurrent
            // `register()` / `Drop` cannot slip through between read and await.
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // A wake whose signal never arrived still ends the sleep: logind's
            // own property says whether one is under way.
            if sleeping
                && manager
                    .get_property::<bool>("PreparingForSleep")
                    .await
                    .is_ok_and(|p| !p)
            {
                sleeping = false;
                let slept = slept_since
                    .take()
                    .and_then(|t| t.elapsed().ok())
                    .unwrap_or_default();
                super::notify_power_event(super::PowerEvent::DidWake { slept });
            }
            match lock_step(live(), lock.is_some(), sleeping) {
                Lock::Take => match take(&manager).await {
                    Ok(fd) => lock = Some(fd),
                    Err(e) => {
                        tracing::warn!(%e, "sleep notice: logind refused a delay inhibitor (FR-93 P5h)")
                    }
                },
                Lock::Release => lock = None,
                Lock::Keep => {}
            }
            tokio::select! {
                _ = notified => {}
                msg = stream.next() => {
                    match msg {
                        Some(sig) => {
                            let Ok(start) = sig.body().deserialize::<bool>() else {
                                continue;
                            };
                            if start {
                                super::notify_power_event(super::PowerEvent::WillSleep);
                                let sessions = live();
                                let told = tell_all().await;
                                tracing::info!(
                                    sessions,
                                    told,
                                    "the computer is going to sleep: viewers told (FR-93 P5h)"
                                );
                                // Let it sleep. After wake, take the inhibitor
                                // again if a session is still live.
                                lock = None;
                                sleeping = true;
                                slept_since = Some(std::time::SystemTime::now());
                            } else {
                                sleeping = false;
                                let slept = slept_since
                                    .take()
                                    .and_then(|t| t.elapsed().ok())
                                    .unwrap_or_default();
                                super::notify_power_event(super::PowerEvent::DidWake { slept });
                                tracing::info!("the computer woke up (FR-93 P5h)");
                            }
                        }
                        None => anyhow::bail!("logind's PrepareForSleep stream ended"),
                    }
                }
                _ = tokio::time::sleep(SLEEPING_POLL), if sleeping => {}
            }
        }
    }

    /// A logind delay inhibitor on sleep, held for as long as its fd is.
    async fn take(manager: &zbus::Proxy<'_>) -> zbus::Result<zbus::zvariant::OwnedFd> {
        manager
            .call_method(
                "Inhibit",
                &(
                    "sleep",
                    "MeshHarbor",
                    "tell remote viewers that this computer is going to sleep",
                    "delay",
                ),
            )
            .await?
            .body()
            .deserialize::<zbus::zvariant::OwnedFd>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FR-93 P5h — the inhibitor is held exactly while a session is live:
    /// taken with the first, let go with the last, and nothing in between.
    /// Never taken while a sleep is under way: logind refuses it then.
    #[test]
    fn the_inhibitor_is_held_exactly_while_a_session_is_live() {
        assert_eq!(lock_step(1, false, false), Lock::Take);
        assert_eq!(lock_step(2, true, false), Lock::Keep);
        assert_eq!(lock_step(0, true, false), Lock::Release);
        assert_eq!(lock_step(0, false, false), Lock::Keep);
        assert_eq!(lock_step(1, false, true), Lock::Keep);
        assert_eq!(lock_step(1, true, true), Lock::Release);
    }

    /// P5h — a session is told for exactly as long as it is registered. By
    /// its own entries: the registry is process-wide, so another test's
    /// sessions may be in it too.
    #[test]
    fn a_session_is_registered_until_it_ends() {
        let listed = |id: u64| registry().lock().unwrap().contains_key(&id);
        let dc: ControlDc = Arc::new(tokio::sync::Mutex::new(None));
        let a = register(ObjectId::new(), dc.clone());
        let b = register(ObjectId::new(), dc);
        let (ida, idb) = (a.0, b.0);
        assert!(listed(ida) && listed(idb));
        assert!(live() >= 2);
        drop(a);
        assert!(!listed(ida) && listed(idb));
        drop(b);
        assert!(!listed(idb));
    }

    /// P5h — the notice is a `host_sleep` wait, with its hint, and it lasts as
    /// long as any host wait (no sleep has a known end).
    #[test]
    fn the_notice_names_the_sleep() {
        let notice = crate::peer::host_sleep_notice().expect("on by default");
        let v: serde_json::Value = serde_json::from_str(&notice).expect("JSON");
        assert_eq!(v["t"], "rc:media-waiting");
        assert_eq!(v["for"], "host_sleep");
        assert_eq!(v["waits_ms"], 3_600_000);
        assert!(
            v["hint"].as_str().unwrap().contains("going to sleep"),
            "{notice}"
        );
    }

    #[test]
    fn wake_deduper_coalesces_duplicate_wakes_and_forwards_distinct_ones() {
        let t0 = Instant::now();
        let mut d = WakeDeduper::default();
        assert!(d.should_emit(PowerEvent::WillSleep, t0));
        assert!(d.should_emit(
            PowerEvent::DidWake {
                slept: Duration::from_secs(90)
            },
            t0
        ));
        assert!(
            !d.should_emit(
                PowerEvent::DidWake {
                    slept: Duration::from_secs(90)
                },
                t0 + Duration::from_secs(2)
            ),
            "second wake detector inside 5 s dedup window must coalesce"
        );
        assert!(
            d.should_emit(
                PowerEvent::DidWake {
                    slept: Duration::from_secs(120)
                },
                t0 + WAKE_DEDUP_WINDOW
            ),
            "distinct wake after dedup window must emit"
        );
    }

    #[test]
    fn sleep_delta_tracker_detects_suspend_and_ignores_normal_jitter() {
        let mut tracker = SleepDeltaTracker::new(Duration::from_secs(100), Duration::from_secs(100));
        // Normal 5 s awake tick with 500 ms wall jitter: not a suspend.
        assert_eq!(
            tracker.observe(Duration::from_secs(105), Duration::from_millis(105_500)),
            None
        );
        // Host sleeps for 90 s: awake advances 5 s, total advances 95 s.
        assert_eq!(
            tracker.observe(Duration::from_secs(110), Duration::from_millis(200_500)),
            Some(Duration::from_secs(90))
        );
    }

    #[test]
    fn power_and_wake_subscriptions_receive_notifications() {
        let mut power_rx = subscribe_power();
        let wake_rx = subscribe_wake();
        let before = *wake_rx.borrow();
        notify_power_event(PowerEvent::WillSleep);
        assert_eq!(power_rx.try_recv().ok(), Some(PowerEvent::WillSleep));
        notify_power_event(PowerEvent::DidWake {
            slept: Duration::from_secs(75),
        });
        assert!(
            wake_count() >= before,
            "wake counter advances monotonically"
        );
        assert!(last_wake_elapsed().is_some());
    }
}
