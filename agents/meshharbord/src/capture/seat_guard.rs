// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-95 P2 — may a capture that a system install switched on by itself read
//! the screen now?
//!
//! DRM reads the scanout below the compositor, so it sees whatever the seat
//! shows: the greeter's password field, the lock screen's unlock dialog
//! (FR-36 measured both). An operator who set `drm_capture` chose that. A
//! system install that captures by ITSELF must read neither, and must never
//! read a person who was not told they are being viewed. So such a capture is
//! **bound** to the person's session that was on screen when it opened, the
//! one told by FR-93 P6g's notice, and reads the scanout only while that
//! session is on screen, unlocked.
//!
//! The seat is watched over logind's D-Bus: a `PropertiesChanged` from logind
//! (a lock, a user switch, the greeter) is acted on as it arrives, and the seat
//! is read again every [`TICK`] all the same, so a missed signal costs a
//! second, not the guard.
//!
//! ⚠️ Fail CLOSED. A reading older than [`STALE`] (the watcher died, logind
//! went away) is `Away`, and so is a seat logind cannot vouch for.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::WaitFor;

/// How often the seat is read again while an automatic capture is active (`LIVE > 0`).
const TICK: Duration = Duration::from_secs(1);

/// A reading this old is no reading: the guard closes.
const STALE: Duration = Duration::from_secs(5);

static RUNTIME: OnceLock<tokio::runtime::Handle> = OnceLock::new();
static WATCHER_SPAWNED: AtomicBool = AtomicBool::new(false);
static REFRESH_LOCK: Mutex<()> = Mutex::new(());

fn watcher_notify() -> &'static Arc<tokio::sync::Notify> {
    static NOTIFY: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();
    NOTIFY.get_or_init(|| Arc::new(tokio::sync::Notify::new()))
}

/// Register the daemon's Tokio runtime so the seat-guard watcher runs as an
/// async task (using async `zbus::Connection::system()` rather than spawning
/// dedicated OS threads or `zbus::blocking`'s pool) and parks with zero
/// wakeups whenever `LIVE == 0`.
pub(crate) fn set_runtime(handle: tokio::runtime::Handle) {
    let _ = RUNTIME.set(handle);
    if LIVE.load(Ordering::Acquire) > 0 {
        ensure_watcher();
    }
}

fn has_systemd() -> bool {
    std::path::Path::new("/run/systemd/system").exists()
}

/// What the guard says about one bound session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Guard {
    /// The bound session is on screen, unlocked: read it.
    Open,
    /// The bound session is on screen, locked: its unlock dialog is.
    Locked,
    /// The bound session is not on screen: the greeter, another person's
    /// session, a text console, or nothing logind vouches for.
    Away,
}

impl Guard {
    /// What the controller is told while the guard is closed: the per-user
    /// arms' `screen_unlock` and `session_away`, in a system install's words.
    pub(crate) fn wait(self) -> Option<WaitFor> {
        match self {
            Guard::Open => None,
            Guard::Locked => Some(WaitFor::GuardLocked),
            Guard::Away => Some(WaitFor::GuardAway),
        }
    }
}

/// The seat's active session, as far as the guard cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnScreen {
    pub id: String,
    /// logind's `Class`: `user` for a person, `greeter`, `lock-screen`, …
    pub class: String,
    /// `LockedHint`, which GNOME and KDE set while their lock screen is up.
    pub locked: bool,
    /// logind's `State` is `closing`: the person logged out, and the session
    /// is still the seat's active one only while its processes end.
    pub closing: bool,
}

/// The guard as a pure function. `on_screen` is the seat's active session,
/// `None` when there is none, or none logind vouches for.
///
/// ⚠️ Matched on the session id, never the user: a second login of the same
/// person is a different session, told nothing.
///
/// ⚠️ A bound session that is `closing` is away. The person logged out, and
/// logind keeps the session as the seat's active one until every process in
/// it has ended, which can take until systemd's stop timeout. Measured on
/// GDM's Xorg autologin (FR-113 AC3, 2026-10-19): its session worker ignored
/// SIGTERM, so the seat showed no greeter for 90 s after the logout, while
/// the X server was already gone. Read as open, that scanout reached the
/// viewer as a black screen with nothing said.
pub(crate) fn guard(bound: &str, on_screen: Option<&OnScreen>) -> Guard {
    match on_screen {
        Some(s) if s.id == bound && s.class == "user" && !s.closing && s.locked => Guard::Locked,
        Some(s) if s.id == bound && s.class == "user" && !s.closing => Guard::Open,
        _ => Guard::Away,
    }
}

struct Seen {
    on_screen: Option<OnScreen>,
    at: Instant,
}

static SEEN: Mutex<Option<Seen>> = Mutex::new(None);

fn store(on_screen: Option<OnScreen>) {
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if seen.as_ref().map(|s| &s.on_screen) != Some(&on_screen) {
        tracing::info!(
            session = on_screen.as_ref().map_or("-", |s| s.id.as_str()),
            class = on_screen.as_ref().map_or("-", |s| s.class.as_str()),
            locked = on_screen.as_ref().is_some_and(|s| s.locked),
            closing = on_screen.as_ref().is_some_and(|s| s.closing),
            "seat guard: on screen now (FR-95 P2)"
        );
    }
    *seen = Some(Seen {
        on_screen,
        at: Instant::now(),
    });
}

/// The seat's active session for background capability queries (keeps a 5 s
/// negative-result cache while `LIVE == 0` so idle probes avoid shelling out
/// repeatedly).
///
/// While an automatic capture is active (`LIVE > 0`), the async watcher keeps
/// [`SEEN`] fresh via logind D-Bus signals + 1 s fallback ticks. When idle
/// (`LIVE == 0`), there is NO background polling loop; instead, callers perform
/// a coalesced, bounded on-demand refresh here so the first reading is fresh
/// without waking every second at idle.
pub(crate) fn on_screen() -> Option<OnScreen> {
    on_screen_with(read_loginctl)
}

/// The seat's active session when opening a real capture (P1-2-03).
///
/// Reuses a fresh POSITIVE cached seat immediately, but bypasses a cached
/// NEGATIVE (`None`) reading with one coalesced fresh lookup so a user who
/// logged in within the 5 s background capability window never gets stuck on
/// a frameless `NoopCapture`.
#[cfg_attr(not(feature = "portal-capture"), allow(dead_code))]
pub(crate) fn on_screen_for_capture() -> Option<OnScreen> {
    on_screen_for_capture_with(read_loginctl)
}

#[cfg_attr(not(feature = "portal-capture"), allow(dead_code))]
fn on_screen_for_capture_with<F>(refresh: F) -> Option<OnScreen>
where
    F: FnOnce() -> Option<OnScreen>,
{
    if let Some(Some(session)) = fresh_seen() {
        return Some(session);
    }
    let requested_at = Instant::now();
    let _guard = REFRESH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    {
        let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = seen.as_ref() {
            if s.on_screen.is_some() && s.at.elapsed() < STALE {
                return s.on_screen.clone();
            }
            if s.at >= requested_at {
                return s.on_screen.clone();
            }
        }
    }
    let reading = refresh();
    store(reading.clone());
    reading
}

fn on_screen_with<F>(refresh: F) -> Option<OnScreen>
where
    F: FnOnce() -> Option<OnScreen>,
{
    if let Some(fresh) = fresh_seen() {
        return fresh;
    }
    if LIVE.load(Ordering::Acquire) == 0 || !WATCHER_SPAWNED.load(Ordering::Acquire) {
        let _guard = REFRESH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(fresh) = fresh_seen() {
            return fresh;
        }
        let reading = refresh();
        store(reading.clone());
        return reading;
    }
    None
}

fn fresh_seen() -> Option<Option<OnScreen>> {
    let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    seen.as_ref()
        .filter(|s| s.at.elapsed() < STALE)
        .map(|s| s.on_screen.clone())
}

/// The guard for `bound`, now.
pub(crate) fn now(bound: &str) -> Guard {
    guard(bound, on_screen().as_ref())
}

/// Automatic captures alive, whatever their guard says. While one is, the
/// input a session opens is the automatic uinput, even during a lock: the
/// alternative there is enigo, whose XTest reaches Xwayland windows behind a
/// lock screen. Measured in the lab: a viewer's first move during a lock,
/// with only [`VIEWING`] to go by, opened enigo.
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// Automatic captures whose guard is open at this moment. Input that a system
/// install switched on by itself (uinput, FR-95 P2) is injected only while
/// one is: a controller who cannot see the screen must not type into it.
static VIEWING: AtomicUsize = AtomicUsize::new(0);

/// Whether an automatic capture is alive (its guard open or not).
pub(crate) fn live() -> bool {
    LIVE.load(Ordering::Relaxed) > 0
}

/// Whether an automatic capture is reading a person's unlocked session now.
pub(crate) fn viewing() -> bool {
    VIEWING.load(Ordering::Relaxed) > 0
}

/// One automatic capture's share of both counts: in [`LIVE`] from creation
/// to drop, in [`VIEWING`] while its guard is open, and in neither after it
/// is dropped.
#[derive(Debug)]
pub(crate) struct ViewingMark(bool);

impl Default for ViewingMark {
    fn default() -> Self {
        let prev = LIVE.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            ensure_watcher();
            watcher_notify().notify_one();
        }
        Self(false)
    }
}

impl ViewingMark {
    pub(crate) fn set(&mut self, open: bool) {
        if open != self.0 {
            self.0 = open;
            if open {
                VIEWING.fetch_add(1, Ordering::Relaxed);
            } else {
                VIEWING.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

impl Drop for ViewingMark {
    fn drop(&mut self) {
        self.set(false);
        if LIVE.fetch_sub(1, Ordering::AcqRel) == 1 {
            // Wake the async watcher so it drops its D-Bus stream immediately
            // and parks with zero idle wakeups.
            watcher_notify().notify_one();
        }
    }
}

/// Start the async watcher task once per process when an automatic capture
/// becomes live (`LIVE > 0`).
fn ensure_watcher() {
    let handle = RUNTIME
        .get()
        .cloned()
        .or_else(|| tokio::runtime::Handle::try_current().ok());
    let Some(handle) = handle else {
        return;
    };
    if WATCHER_SPAWNED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        handle.spawn(watch_async());
    }
}

/// The seat's active session, read with `loginctl`: used for cold-start
/// coalesced on-demand reads and as fallback when logind D-Bus is unavailable.
fn read_loginctl() -> Option<OnScreen> {
    if !has_systemd() {
        return None;
    }
    let out = std::process::Command::new("loginctl")
        .args(["show-seat", "seat0", "-p", "ActiveSession", "--value"])
        .output()
        .ok()?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || id.is_empty() {
        return None;
    }
    let s = crate::keep_busy::logind::show(&id)?;
    Some(OnScreen {
        id: s.id,
        class: s.class,
        locked: s.locked,
        closing: s.state == "closing",
    })
}

async fn watch_async() {
    let notify = watcher_notify();
    loop {
        while LIVE.load(Ordering::Acquire) == 0 {
            notify.notified().await;
        }
        if !has_systemd() {
            store(None);
            while LIVE.load(Ordering::Acquire) > 0 {
                notify.notified().await;
            }
            continue;
        }
        #[cfg(feature = "portal-capture")]
        {
            if let Err(e) = dbus::watch_while_live(notify).await {
                tracing::warn!(
                    %e,
                    "seat guard: logind's bus unavailable; reading the seat with loginctl (FR-95 P2)"
                );
            }
            if LIVE.load(Ordering::Acquire) == 0 {
                continue;
            }
            // Until the bus is back: the same reading while a capture is live.
            for _ in 0..60 {
                if LIVE.load(Ordering::Acquire) == 0 {
                    break;
                }
                if let Ok(reading) = tokio::task::spawn_blocking(read_loginctl).await {
                    store(reading);
                }
                tokio::select! {
                    _ = tokio::time::sleep(TICK) => {}
                    _ = notify.notified() => {}
                }
            }
        }
        #[cfg(not(feature = "portal-capture"))]
        {
            while LIVE.load(Ordering::Acquire) > 0 {
                if let Ok(reading) = tokio::task::spawn_blocking(read_loginctl).await {
                    store(reading);
                }
                tokio::select! {
                    _ = tokio::time::sleep(TICK) => {}
                    _ = notify.notified() => {}
                }
            }
        }
    }
}

#[cfg(feature = "portal-capture")]
mod dbus {
    use super::{LIVE, OnScreen, TICK, store};
    use futures::StreamExt;
    use std::sync::atomic::Ordering;
    use zbus::Connection;
    use zbus::zvariant::{OwnedValue, Value};

    const LOGIND: &str = "org.freedesktop.login1";
    const SEAT0: &str = "/org/freedesktop/login1/seat/seat0";
    const SEAT: &str = "org.freedesktop.login1.Seat";
    const SESSION: &str = "org.freedesktop.login1.Session";
    const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

    pub(super) async fn watch_while_live(notify: &tokio::sync::Notify) -> anyhow::Result<()> {
        let conn = Connection::system().await?;
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .path_namespace("/org/freedesktop/login1")?
            .interface(PROPERTIES)?
            .member("PropertiesChanged")?
            .build();
        let mut signals = zbus::MessageStream::for_match_rule(rule, &conn, None).await?;
        tracing::info!("seat guard: watching logind for locks and switches (FR-95 P2)");
        while LIVE.load(Ordering::Acquire) > 0 {
            store(read(&conn).await?);
            tokio::select! {
                msg = signals.next() => {
                    match msg {
                        Some(Ok(_)) => {}
                        Some(Err(e)) => anyhow::bail!("logind PropertiesChanged error: {e}"),
                        None => anyhow::bail!("logind's PropertiesChanged stream ended"),
                    }
                }
                _ = tokio::time::sleep(TICK) => {}
                _ = notify.notified() => {}
            }
        }
        Ok(())
    }

    /// One `Properties.Get`, uncached: a proxy's property cache is updated by
    /// the same signal that wakes this, so it could still hold the old value.
    async fn get(
        conn: &Connection,
        path: &str,
        iface: &str,
        prop: &str,
    ) -> anyhow::Result<OwnedValue> {
        let reply = conn
            .call_method(Some(LOGIND), path, Some(PROPERTIES), "Get", &(iface, prop))
            .await?;
        Ok(reply.body().deserialize::<OwnedValue>()?)
    }

    async fn read(conn: &Connection) -> anyhow::Result<Option<OnScreen>> {
        // `(so)`: the session's id and its object path; `("", "/")` for none.
        let active = get(conn, SEAT0, SEAT, "ActiveSession").await?;
        let (id, path) = match &*active {
            Value::Structure(s) => match s.fields() {
                [Value::Str(id), Value::ObjectPath(path)] => {
                    (id.as_str().to_string(), path.as_str().to_string())
                }
                other => anyhow::bail!("ActiveSession: unexpected fields {other:?}"),
            },
            other => anyhow::bail!("ActiveSession: not a structure: {other:?}"),
        };
        if id.is_empty() {
            return Ok(None);
        }
        let class = match &*get(conn, &path, SESSION, "Class").await? {
            Value::Str(s) => s.as_str().to_string(),
            other => anyhow::bail!("Class: not a string: {other:?}"),
        };
        let locked = match &*get(conn, &path, SESSION, "LockedHint").await? {
            Value::Bool(b) => *b,
            other => anyhow::bail!("LockedHint: not a boolean: {other:?}"),
        };
        // `online`, `active` or `closing`: only the last tells a logout that
        // is still the seat's active session (see `guard`).
        let closing = match &*get(conn, &path, SESSION, "State").await? {
            Value::Str(s) => s.as_str() == "closing",
            other => anyhow::bail!("State: not a string: {other:?}"),
        };
        Ok(Some(OnScreen {
            id,
            class,
            locked,
            closing,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(id: &str, class: &str, locked: bool) -> OnScreen {
        OnScreen {
            id: id.into(),
            class: class.into(),
            locked,
            closing: false,
        }
    }

    /// FR-95 P2 (AC4) — the screen is read only while the person who was told
    /// is on it, unlocked. Their lock screen, the greeter, someone else's
    /// session and a seat nobody vouches for are all closed.
    #[test]
    fn the_guard_opens_only_on_the_bound_person_unlocked() {
        assert_eq!(guard("3", Some(&s("3", "user", false))), Guard::Open);
        assert_eq!(guard("3", Some(&s("3", "user", true))), Guard::Locked);
        assert_eq!(guard("3", Some(&s("c1", "greeter", false))), Guard::Away);
        assert_eq!(guard("3", Some(&s("7", "user", false))), Guard::Away);
        assert_eq!(guard("3", Some(&s("3", "lock-screen", false))), Guard::Away);
        assert_eq!(guard("3", None), Guard::Away);
    }

    /// FR-113 P4 (AC3) — a logout is away from the moment logind marks the
    /// bound session `closing`, though the seat still names it as its active
    /// session, unlocked, while the session's processes end. Measured on GDM's
    /// Xorg autologin: 90 s of a bare scanout reached the viewer with nothing
    /// said.
    #[test]
    fn a_closing_session_is_away_even_while_still_on_the_seat() {
        let logging_out = OnScreen {
            closing: true,
            ..s("3", "user", false)
        };
        assert_eq!(guard("3", Some(&logging_out)), Guard::Away);
        let locked_and_logging_out = OnScreen {
            closing: true,
            ..s("3", "user", true)
        };
        assert_eq!(guard("3", Some(&locked_and_logging_out)), Guard::Away);
        // The same session before the logout: open, as ever.
        assert_eq!(guard("3", Some(&s("3", "user", false))), Guard::Open);
    }

    /// The controller is told why the picture stopped.
    #[test]
    fn a_closed_guard_names_its_wait() {
        assert_eq!(Guard::Open.wait(), None);
        assert_eq!(Guard::Locked.wait(), Some(WaitFor::GuardLocked));
        assert_eq!(Guard::Away.wait(), Some(WaitFor::GuardAway));
    }

    /// Input follows the counts: the automatic uinput is chosen while any
    /// automatic capture is alive, and injects while one is open. A dropped
    /// mark gives both shares back.
    #[test]
    fn a_viewing_mark_counts_while_alive_and_open_and_never_after_drop() {
        let (live0, view0) = (
            LIVE.load(Ordering::Relaxed),
            VIEWING.load(Ordering::Relaxed),
        );
        let mut a = ViewingMark::default();
        assert_eq!(
            LIVE.load(Ordering::Relaxed),
            live0 + 1,
            "alive from creation"
        );
        assert_eq!(
            VIEWING.load(Ordering::Relaxed),
            view0,
            "a closed guard views nothing"
        );
        a.set(true);
        a.set(true);
        assert_eq!(VIEWING.load(Ordering::Relaxed), view0 + 1);
        a.set(false);
        assert_eq!(VIEWING.load(Ordering::Relaxed), view0);
        assert_eq!(
            LIVE.load(Ordering::Relaxed),
            live0 + 1,
            "still alive while locked"
        );
        a.set(true);
        drop(a);
        assert_eq!(VIEWING.load(Ordering::Relaxed), view0);
        assert_eq!(LIVE.load(Ordering::Relaxed), live0);
    }

    /// Cold-start `on_screen()` while `LIVE == 0` performs a coalesced
    /// on-demand refresh and caches it within `STALE` without starting a
    /// background polling loop.
    #[test]
    fn cold_start_on_screen_refreshes_on_demand_and_caches_within_stale() {
        {
            let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
            *seen = None;
        }
        let calls = AtomicUsize::new(0);
        let first = on_screen_with(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(s("9", "user", false))
        });
        assert_eq!(first, Some(s("9", "user", false)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Second call within STALE uses the cached reading with 0 extra reads.
        let second = on_screen_with(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(s("other", "user", true))
        });
        assert_eq!(second, Some(s("9", "user", false)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// P1-2-03 — A cached negative (`None`) seat reading from a background
    /// capability query (`on_screen_with`) stays cached for background queries
    /// within `STALE`, while `on_screen_for_capture_with` bypasses the negative
    /// cache and performs a fresh lookup so a newly logged-in user gets video.
    #[test]
    fn capture_open_bypasses_cached_negative_seat_while_background_keeps_cache() {
        static TEST_LOCK: Mutex<()> = Mutex::new(());
        let _tl = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
            *seen = None;
        }
        let bg_calls = AtomicUsize::new(0);
        // Background capability query sees empty seat and caches `None`.
        assert_eq!(
            on_screen_with(|| {
                bg_calls.fetch_add(1, Ordering::SeqCst);
                None
            }),
            None
        );
        assert_eq!(bg_calls.load(Ordering::SeqCst), 1);

        // Another background query within STALE reuses cached `None`.
        assert_eq!(
            on_screen_with(|| {
                bg_calls.fetch_add(1, Ordering::SeqCst);
                Some(s("11", "user", false))
            }),
            None
        );
        assert_eq!(bg_calls.load(Ordering::SeqCst), 1);

        // Real capture open bypasses the cached negative reading and discovers
        // the newly logged-in user immediately.
        let cap_calls = AtomicUsize::new(0);
        let opened = on_screen_for_capture_with(|| {
            cap_calls.fetch_add(1, Ordering::SeqCst);
            Some(s("11", "user", false))
        });
        assert_eq!(opened, Some(s("11", "user", false)));
        assert_eq!(cap_calls.load(Ordering::SeqCst), 1);

        // Once positive, subsequent capture opens reuse the fresh positive cache.
        let reused = on_screen_for_capture_with(|| {
            cap_calls.fetch_add(1, Ordering::SeqCst);
            None
        });
        assert_eq!(reused, Some(s("11", "user", false)));
        assert_eq!(cap_calls.load(Ordering::SeqCst), 1);
    }
}
