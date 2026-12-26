// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! P6 (multi-org program) — the InputArbiter: ONE injection worker for all
//! concurrent remote-control sessions.
//!
//! Pre-P6 every session ran its own `InputInjector` on its own tokio task:
//! two typing users interleaved raw `SendInput` streams on the host's ONE
//! modifier plane (A holding Shift turned B's clicks into Shift-clicks),
//! and nothing released a session's held keys when it died mid-chord. The
//! server compensated with the P3 single-INPUT-holder rule.
//!
//! The arbiter replaces that with TeamViewer-style **free-for-all +
//! fencing** (the program's decided default):
//!
//!   * every event flows through one worker thread that owns the single
//!     OS injector — per-session streams are serialized, never interleaved;
//!   * per-session held state (keys + mouse buttons) is tracked from the
//!     event stream; **switching injecting sessions fences modifiers**: the
//!     previous sessions' held modifier keys (HID `0xe0..=0xe7`) are
//!     released before the new session's event injects, so one user's held
//!     Ctrl can never contaminate another's click (the cross-session
//!     generalisation of the #306 text-vs-modifier transition planner);
//!   * **release-all on teardown**: a session's every held key/button is
//!     released when it closes (browser crash, tab kill, watchdog) — the
//!     precise superset of the 2026-08-04 blanket modifier release;
//!   * an **exclusive** mode (single INPUT holder with explicit floor
//!     control) selectable per device via `AccessPolicy.input_mode` and
//!     in-session via the control DC. Floor requests auto-transfer when
//!     the current holder has been input-idle ≥ [`IDLE_TAKEOVER`].
//!
//! The worker also owns the multi-user UX fan-out:
//!   * `rc:control.state` on every session's control DC whenever
//!     membership / mode / holder changes (the viewer's participants rail
//!     + request-control UX), and
//!   * **ghost cursors**: each session's pointer position is rebroadcast
//!     (throttled to ~[`GHOST_MIN_INTERVAL`]) to every OTHER session's
//!     cursor DC as `cursor:peer`, name-tagged.
//!
//! Split for testability: [`ArbiterState`] is a pure state machine
//! (returns *plans* — what to inject / whether to broadcast) with zero
//! DC / OS / tokio types, unit-tested on the default build; the worker
//! layer executes plans against the real injector and the DC stashes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use meshharbor_id::ObjectId;
use webrtc::data_channel::RTCDataChannel;

use super::{Button, InputMsg, TouchPhase, WheelMode};

/// HID usage codes for the 8 modifier keys (L/R Ctrl, Shift, Alt, Meta) —
/// the set the cross-session fence releases.
pub const MODIFIER_CODES: std::ops::RangeInclusive<u32> = 0xe0..=0xe7;

/// Maximum number of HID codes accepted from a viewer `Heartbeat.held_keys`
/// snapshot so malformed payloads cannot loop or allocate excessively.
pub const MAX_HEARTBEAT_HELD_KEYS: usize = 64;

/// Maximum number of distinct keys tracked as simultaneously held per session
/// so a hostile viewer cannot bloat `SessCore.held` with arbitrary key codes.
pub const MAX_TRACKED_HELD_KEYS: usize = 64;

/// Bounded FIFO capacity for stateful input events (`Key`, `KeyText`,
/// `MouseButton`, `MousePress`, `MouseRelease`, `Touch`, `Sas`, `Heartbeat`).
const STATEFUL_QUEUE_CAP: usize = 512;

/// Reserved tail slots inside [`STATEFUL_QUEUE_CAP`] exclusively for release
/// events (`Key { down: false }`, `MouseButton { down: false }`,
/// `MouseRelease`, `Touch { End | Cancel }`) and `Heartbeat`.
const STATEFUL_RELEASE_RESERVE: usize = 64;

/// Strict hard ceiling on `PendingQueues.stateful` so unique release floods
/// cannot cause unbounded memory growth or O(N^2) lock contention.
const STATEFUL_QUEUE_HARD_CAP: usize = STATEFUL_QUEUE_CAP + STATEFUL_RELEASE_RESERVE;

/// Worker wakeup interval while any session holds at least one key or button.
pub const WATCHDOG_POLL_INTERVAL: Duration = Duration::from_millis(150);

/// MeshHarbor 8.0.0 (Codex P0 #17) — authoritative controlled-side input-state
/// lease duration. When a viewer holding keys or mouse buttons stops
/// heartbeating (crash, hang, or link drop) for more than 1500 ms, the arbiter
/// automatically synthesizes release-all for every held key and mouse button.
pub const INPUT_STATE_LEASE: Duration = Duration::from_millis(1_500);

/// Deadman timeout for held-input lease renewal (`INPUT_STATE_LEASE` = 1500 ms).
pub const HELD_HEARTBEAT_TIMEOUT: Duration = INPUT_STATE_LEASE;

/// Deprecated legacy alias kept equal to [`INPUT_STATE_LEASE`]: every session
/// holding any key or mouse button is governed unconditionally by the single
/// authoritative 1500 ms input-state lease.
pub const LEGACY_HOLD_TIMEOUT: Duration = INPUT_STATE_LEASE;

/// A floor request against a holder who has produced no input for this
/// long is auto-granted (walk-away takeover); an ACTIVE holder keeps the
/// floor and the requester is told who has it.
pub const IDLE_TAKEOVER: Duration = Duration::from_secs(2);

/// Per-source ghost-cursor rebroadcast floor (~30 Hz).
pub const GHOST_MIN_INTERVAL: Duration = Duration::from_millis(33);

/// Field diagnostic — ghost-cursor payloads handed to the DC layer since
/// process start (see the log in `ghost_broadcast`).
static GHOSTS_SENT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Input arbitration mode. `Free` (the program's decided default) lets
/// every INPUT-granted session inject, serialized + modifier-fenced;
/// `Exclusive` funnels injection through one floor holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Free,
    Exclusive,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "free" => Some(Mode::Free),
            "exclusive" => Some(Mode::Exclusive),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Free => "free",
            Mode::Exclusive => "exclusive",
        }
    }
}

/// One held thing — a key (HID code) or a mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Held {
    Key(u32),
    Btn(Button),
}

impl Held {
    fn release_msg(&self) -> InputMsg {
        match *self {
            Held::Key(code) => InputMsg::Key {
                code,
                down: false,
                mods: 0,
            },
            // #1945 — never a `MouseButton` up: that carries a position, and
            // every backend moves there first. The (0,0) this used to send
            // was GNOME's Activities hot corner, and the end of the drag.
            Held::Btn(btn) => InputMsg::MouseRelease { btn },
        }
    }
    fn is_modifier(&self) -> bool {
        matches!(*self, Held::Key(code) if MODIFIER_CODES.contains(&code))
    }
}

struct SessCore {
    name: String,
    /// The session's INPUT grant (rail display + a defense-in-depth inject
    /// gate behind the per-DC enforcement).
    can_input: bool,
    /// 0.5.0 — Admin silent monitoring session: hidden from `participants`,
    /// never emits ghost cursors, never seeds/alters `mode`/`holder`, and is
    /// strictly view-only unless holding `admin_takeover`.
    silent: bool,
    /// 0.5.0 — Tenant/org scope on multi-enrolled hosts so admin takeover in
    /// tenant A can never interrupt or notify a controller in tenant B.
    tenant_id: String,
    held: HashSet<Held>,
    last_input: Instant,
    /// Latest accepted input event OR heartbeat from this session (drives the
    /// legacy deadman watchdog without interrupting active holds).
    last_activity: Instant,
    /// Per-session generation fence bumped on `ReleaseHeld`, `Close`,
    /// session replacement, lease timeout, floor-loss, and admin takeover.
    /// Any queued event stamped `< input_gen` is discarded so an older
    /// `KeyDown` can never execute after a release.
    input_gen: u64,
    /// Timestamp of the most recent authoritative `Heartbeat` refreshing this
    /// session's 1500 ms held-input lease (NEVER refreshed by mouse motion).
    last_held_heartbeat: Option<Instant>,
    /// Timestamp when this session transitioned from 0 held inputs (keys OR
    /// mouse buttons) to >=1 held input, anchoring the 1500 ms input-state lease.
    key_hold_since: Option<Instant>,
}

impl SessCore {
    fn held_key_count(&self) -> usize {
        self.held
            .iter()
            .filter(|h| matches!(h, Held::Key(_)))
            .count()
    }

    fn refresh_key_hold_since(&mut self, now: Instant) {
        if !self.held.is_empty() {
            if self.key_hold_since.is_none() {
                self.key_hold_since = Some(now);
            }
        } else {
            self.key_hold_since = None;
        }
    }

    fn clear_held(&mut self) -> Vec<InputMsg> {
        self.key_hold_since = None;
        let r: Vec<InputMsg> = self.held.iter().map(Held::release_msg).collect();
        self.held.clear();
        r
    }
}

/// FR-92 — why a session may not switch keep-busy on or off. (An org's
/// deny is not here: it is device-wide — the strictest of every enrolled
/// org — and the engine itself refuses, with `org_denied`, whoever asks.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepBusyRefusal {
    /// Not a registered session (already closed).
    Unknown,
    /// The session holds no INPUT grant — keep-busy is input.
    NoInput,
    /// Exclusive mode, and another session holds the floor.
    NotFloorHolder,
}

impl KeepBusyRefusal {
    pub fn wire(self) -> &'static str {
        match self {
            KeepBusyRefusal::Unknown => "unknown_session",
            KeepBusyRefusal::NoInput => "no_input_permission",
            KeepBusyRefusal::NotFloorHolder => "not_floor_holder",
        }
    }
}

/// What the worker should do with one event.
#[derive(Debug, PartialEq)]
pub enum EventPlan {
    /// Floor-denied (exclusive mode, not the holder) or no INPUT grant.
    Deny,
    /// Inject `pre` (fence releases) then the event itself.
    Inject { pre: Vec<InputMsg> },
}

/// Pure decision core. All methods take `now` so tests inject time.
pub struct ArbiterState {
    mode: Mode,
    /// Exclusive-mode floor holder.
    holder: Option<ObjectId>,
    /// Which session injected last — the fence trigger edge.
    last_injector: Option<ObjectId>,
    /// Whether the device-policy mode hint was already applied (first
    /// session only; later joins must not stomp an in-session toggle).
    ///
    /// FR-27 — CLEARED when the last session leaves. Before that it was set
    /// once for the life of the daemon, so an in-session toggle outlived every
    /// session that could have justified it: set a device to `exclusive`, let
    /// one viewer flip it to `free`, let everyone disconnect, and the next
    /// session still came up `free` — the device policy silently stopped
    /// applying until the daemon restarted. "Later joins must not stomp a
    /// toggle" is about a LIVE conversation between concurrent viewers; with
    /// nobody left there is no conversation to preserve.
    mode_seeded: bool,
    /// FR-27 — an outstanding exclusive-mode floor request, when the holder
    /// was active and the request could not be auto-granted.
    ///
    /// `request_floor` used to just return `false` and drop it: the holder
    /// never learned anyone had asked, and the requester saw nothing at all,
    /// so "Request control" looked broken unless you happened to click it
    /// during the holder's idle window. Carried in the snapshot so both ends
    /// can render it.
    pending_request: Option<ObjectId>,
    /// 0.5.0 — Silent admin monitoring session that currently took over control.
    /// While `Some(admin_id)`, ONLY `admin_id` may inject input; all regular
    /// controllers are blocked and told via `rc:control.state` (`admin_takeover: true`).
    admin_takeover: Option<ObjectId>,
    sessions: HashMap<ObjectId, SessCore>,
}

/// Broadcast-ready snapshot of the arbiter state.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub mode: Mode,
    pub holder: Option<ObjectId>,
    pub participants: Vec<Participant>,
    /// FR-27 — who is waiting for the floor, if anyone. `None` in free mode
    /// and whenever nothing is outstanding.
    pub pending_request: Option<Participant>,
    /// 0.5.0 — true while an administrator has actively taken over control.
    /// Regular controllers enter view-only mode until cleared.
    pub admin_takeover: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Participant {
    pub session: ObjectId,
    pub name: String,
    pub input: bool,
}

impl Default for ArbiterState {
    fn default() -> Self {
        Self {
            mode: Mode::Free,
            holder: None,
            last_injector: None,
            mode_seeded: false,
            pending_request: None,
            admin_takeover: None,
            sessions: HashMap::new(),
        }
    }
}

impl ArbiterState {
    /// Register a regular session. `mode_hint` = the device's `AccessPolicy.input_mode`
    /// (server-resolved) — applied only while no session has toggled the mode.
    /// In exclusive mode the first INPUT-capable session becomes the holder.
    ///
    /// If `session` already exists, its previous held keys/buttons are released
    /// and its generation fence is advanced BEFORE inserting the replacement;
    /// the returned `Vec<InputMsg>` contains those releases to inject.
    pub fn open(
        &mut self,
        session: ObjectId,
        name: String,
        can_input: bool,
        mode_hint: Option<Mode>,
        now: Instant,
    ) -> Vec<InputMsg> {
        self.open_with_silent(session, name, can_input, false, mode_hint, now)
    }

    /// Register a session, optionally as an admin silent monitor (`silent == true`).
    /// Silent sessions never seed/alter arbitration mode, never claim the normal
    /// exclusive floor, and are omitted from `snapshot().participants`.
    pub fn open_with_silent(
        &mut self,
        session: ObjectId,
        name: String,
        can_input: bool,
        silent: bool,
        mode_hint: Option<Mode>,
        now: Instant,
    ) -> Vec<InputMsg> {
        self.open_with_silent_in_tenant(
            session,
            name,
            can_input,
            silent,
            String::new(),
            mode_hint,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_silent_in_tenant(
        &mut self,
        session: ObjectId,
        name: String,
        can_input: bool,
        silent: bool,
        tenant_id: String,
        mode_hint: Option<Mode>,
        now: Instant,
    ) -> Vec<InputMsg> {
        // P0: If reopening/replacing an existing session_id, release & fence
        // the previous session's held keys and mouse buttons BEFORE inserting
        // the replacement SessCore so nothing can be stranded down on the OS.
        let mut prev_releases = Vec::new();
        let mut min_gen = 0u64;
        if let Some(mut prev) = self.sessions.remove(&session) {
            min_gen = prev.input_gen.saturating_add(1);
            prev_releases = prev.clear_held();
            if self.last_injector == Some(session) {
                self.last_injector = None;
            }
            if self.pending_request == Some(session) && (!can_input || silent) {
                self.pending_request = None;
            }
            if self.admin_takeover == Some(session) && (!silent || !can_input) {
                self.admin_takeover = None;
            }
            if self.holder == Some(session) && (silent || !can_input) {
                self.holder = self
                    .sessions
                    .iter()
                    .filter(|(_, c)| c.can_input && !c.silent)
                    .map(|(id, _)| *id)
                    .min();
            }
        }
        if !silent && !self.mode_seeded {
            if let Some(m) = mode_hint {
                self.mode = m;
            }
            self.mode_seeded = true;
        }
        self.sessions.insert(
            session,
            SessCore {
                name,
                can_input,
                silent,
                tenant_id,
                held: HashSet::new(),
                last_input: now,
                last_activity: now,
                input_gen: min_gen,
                last_held_heartbeat: None,
                key_hold_since: None,
            },
        );
        if !silent && self.mode == Mode::Exclusive && self.holder.is_none() && can_input {
            self.holder = Some(session);
        }
        prev_releases
    }

    pub fn is_silent(&self, session: ObjectId) -> bool {
        self.sessions.get(&session).is_some_and(|s| s.silent)
    }

    /// FR-93 P4c — whether `session` is registered with an input grant.
    pub fn can_input(&self, session: ObjectId) -> bool {
        self.sessions.get(&session).is_some_and(|s| s.can_input)
    }

    /// Deregister a session. Returns the key/button releases to inject
    /// (its whole held set). Reassigns the exclusive holder if it left.
    pub fn close(&mut self, session: ObjectId) -> Vec<InputMsg> {
        self.close_with_impact(session).0
    }

    /// Deregister a session, also returning whether regular sessions need an
    /// `rc:control.state` broadcast (`false` when a passive silent monitor
    /// leaves without ever holding takeover).
    pub fn close_with_impact(&mut self, session: ObjectId) -> (Vec<InputMsg>, bool) {
        let Some(core) = self.sessions.remove(&session) else {
            return (Vec::new(), false);
        };
        if self.last_injector == Some(session) {
            self.last_injector = None;
        }
        if self.pending_request == Some(session) {
            self.pending_request = None;
        }
        let was_takeover = if self.admin_takeover == Some(session) {
            self.admin_takeover = None;
            true
        } else {
            false
        };
        if self.holder == Some(session) {
            // Hand the floor to a remaining non-silent INPUT-capable session —
            // the LOWEST session id, deterministic across viewers.
            self.holder = self
                .sessions
                .iter()
                .filter(|(_, c)| c.can_input && !c.silent)
                .map(|(id, _)| *id)
                .min();
        }
        // FR-27 — with the last regular session gone there is no in-session
        // decision left to preserve, so let the device policy seed the next one.
        if !self.sessions.values().any(|c| !c.silent) {
            self.mode_seeded = false;
            self.pending_request = None;
        }
        let notify_normals = !core.silent || was_takeover;
        (core.held.iter().map(Held::release_msg).collect(), notify_normals)
    }

    /// Release all held inputs and advance the generation fence for `session`.
    fn release_and_fence_session(&mut self, session: ObjectId) -> Vec<InputMsg> {
        self.sessions
            .get_mut(&session)
            .map(|c| {
                c.input_gen = c.input_gen.saturating_add(1);
                c.clear_held()
            })
            .unwrap_or_default()
    }

    /// Release all held inputs and advance the generation fence for every
    /// session other than `keep`.
    fn release_and_fence_others(&mut self, keep: ObjectId) -> Vec<InputMsg> {
        let mut releases = Vec::new();
        for (id, other) in self.sessions.iter_mut() {
            if *id == keep {
                continue;
            }
            releases.extend(other.clear_held());
            other.input_gen = other.input_gen.saturating_add(1);
        }
        releases
    }

    /// Clear every active session's tracked held inputs and advance their
    /// generation fences after the OS backend itself released held state
    /// (e.g. Linux auto-uinput seat lock).
    pub fn clear_all_held_and_fence(&mut self) -> usize {
        let mut cleared = 0usize;
        for core in self.sessions.values_mut() {
            if !core.held.is_empty() {
                cleared += core.held.len();
                let _ = core.clear_held();
            }
            core.input_gen = core.input_gen.saturating_add(1);
        }
        self.last_injector = None;
        cleared
    }

    /// 0.5.0 — Silent admin monitor toggles active control takeover.
    ///
    /// - `active = true`: fences ALL held keys/buttons of every other session
    ///   (so the original controller cannot leave stuck modifiers/drags) and
    ///   grants exclusive input control to `session`.
    /// - `active = false`: releases ALL held keys/buttons of `session` and
    ///   seamlessly returns control to the regular controller(s).
    ///
    /// Returns `(state_changed, releases_to_inject)`.
    pub fn set_admin_takeover(
        &mut self,
        session: ObjectId,
        active: bool,
    ) -> (bool, Vec<InputMsg>) {
        let Some(core) = self.sessions.get(&session) else {
            return (false, Vec::new());
        };
        if !core.silent || !core.can_input {
            return (false, Vec::new());
        }
        let admin_tenant = core.tenant_id.clone();
        if active {
            if self.admin_takeover == Some(session) {
                return (false, Vec::new());
            }
            // Single authoritative owner: refuse if another admin already holds takeover.
            if self.admin_takeover.is_some() {
                return (false, Vec::new());
            }
            // Multi-enrolled host isolation: refuse takeover if any active
            // non-silent session belongs to a DIFFERENT tenant, so an admin in
            // tenant A can never interrupt or notify tenant B's controller.
            if !admin_tenant.is_empty()
                && self.sessions.iter().any(|(id, other)| {
                    *id != session
                        && !other.silent
                        && !other.tenant_id.is_empty()
                        && other.tenant_id != admin_tenant
                })
            {
                return (false, Vec::new());
            }
            let releases = self.release_and_fence_others(session);
            self.admin_takeover = Some(session);
            self.last_injector = None;
            (true, releases)
        } else {
            if self.admin_takeover != Some(session) {
                return (false, Vec::new());
            }
            let releases = self.release_and_fence_session(session);
            self.admin_takeover = None;
            self.last_injector = None;
            (true, releases)
        }
    }

    /// 0.5.0 — When a regular session from a different tenant joins a
    /// multi-enrolled host while an admin from another tenant holds takeover,
    /// immediately release that takeover so tenant A can never block tenant B.
    pub fn revoke_cross_tenant_takeover_for(&mut self, incoming_tenant: &str) -> (bool, Vec<InputMsg>) {
        if incoming_tenant.is_empty() {
            return (false, Vec::new());
        }
        let Some(admin_id) = self.admin_takeover else {
            return (false, Vec::new());
        };
        let foreign = self.sessions.get(&admin_id).is_some_and(|c| {
            !c.tenant_id.is_empty() && c.tenant_id != incoming_tenant
        });
        if !foreign {
            return (false, Vec::new());
        }
        let releases = self.release_and_fence_session(admin_id);
        self.admin_takeover = None;
        self.last_injector = None;
        (true, releases)
    }

    /// Release everything one session holds WITHOUT deregistering it — the
    /// input DC died (browser hiccup) but the session may live on.
    pub fn release_held(&mut self, session: ObjectId) -> Vec<InputMsg> {
        self.release_and_fence_session(session)
    }

    /// Worker-side `ReleaseHeld` with an enqueue-stamped generation floor so
    /// queued events from `< min_gen` are discarded while post-release events
    /// stamped `>= min_gen` remain valid.
    pub fn release_held_at_gen(&mut self, session: ObjectId, min_gen: u64) -> Vec<InputMsg> {
        self.sessions
            .get_mut(&session)
            .map(|c| {
                c.input_gen = c.input_gen.max(min_gen);
                c.clear_held()
            })
            .unwrap_or_default()
    }

    /// MeshHarbor 8.0.0 — immediately revoke `can_input` for `session`, release
    /// every held key and mouse button, advance its generation fence so queued
    /// events cannot execute, and yield the exclusive floor if held.
    pub fn revoke_input_permission(
        &mut self,
        session: ObjectId,
        min_gen: u64,
    ) -> (bool, Vec<InputMsg>) {
        let Some(core) = self.sessions.get_mut(&session) else {
            return (false, Vec::new());
        };
        let was_allowed = core.can_input;
        core.can_input = false;
        core.input_gen = core.input_gen.max(min_gen).saturating_add(1);
        let releases = core.clear_held();
        if self.last_injector == Some(session) {
            self.last_injector = None;
        }
        if self.pending_request == Some(session) {
            self.pending_request = None;
        }
        let mut state_changed = was_allowed;
        if self.admin_takeover == Some(session) {
            self.admin_takeover = None;
            state_changed = true;
        }
        if self.holder == Some(session) {
            self.holder = self
                .sessions
                .iter()
                .filter(|(_, c)| c.can_input && !c.silent)
                .map(|(id, _)| *id)
                .min();
            state_changed = true;
        }
        (state_changed, releases)
    }

    /// Advance a session's minimum accepted event generation.
    pub fn set_session_gen(&mut self, session: ObjectId, min_gen: u64) {
        if let Some(c) = self.sessions.get_mut(&session) {
            c.input_gen = c.input_gen.max(min_gen);
        }
    }

    /// Whether an event stamped with `event_gen` is still current for `session`.
    pub fn accepts_gen(&self, session: ObjectId, event_gen: u64) -> bool {
        self.sessions
            .get(&session)
            .is_some_and(|c| event_gen >= c.input_gen)
    }

    /// Reconcile a session's tracked held keys against a viewer `Heartbeat`.
    ///
    /// - Updates `last_activity = now` for diagnostics.
    /// - When `held_keys` is `Some(viewer_keys)`, refreshes the authoritative
    ///   1500 ms input-state lease (`last_held_heartbeat = Some(now)`) and
    ///   immediately returns `Key { down: false }` releases for any tracked
    ///   key missing from the first [`MAX_HEARTBEAT_HELD_KEYS`] entries.
    ///   Held mouse buttons are untouched by keyboard key reconciliation,
    ///   and remain governed by the same 1500 ms lease.
    pub fn reconcile_heartbeat(
        &mut self,
        session: ObjectId,
        held_keys: Option<&[u32]>,
        now: Instant,
    ) -> Vec<InputMsg> {
        let Some(core) = self.sessions.get_mut(&session) else {
            return Vec::new();
        };
        core.last_activity = now;
        let Some(viewer_keys) = held_keys else {
            return Vec::new();
        };
        core.last_held_heartbeat = Some(now);
        let capped = &viewer_keys[..viewer_keys.len().min(MAX_HEARTBEAT_HELD_KEYS)];
        let stale: Vec<Held> = core
            .held
            .iter()
            .copied()
            .filter(|h| matches!(h, Held::Key(code) if !capped.contains(code)))
            .collect();
        let mut releases = Vec::with_capacity(stale.len());
        for h in stale {
            core.held.remove(&h);
            releases.push(h.release_msg());
        }
        core.refresh_key_hold_since(now);
        releases
    }

    /// True when any active session holds at least one key or mouse button.
    pub fn has_any_held(&self) -> bool {
        self.sessions.values().any(|c| !c.held.is_empty())
    }

    /// Unconditional authoritative deadman watchdog sweep: enforces ONE
    /// [`INPUT_STATE_LEASE`] (1500 ms) for EVERY held key AND EVERY held mouse
    /// button regardless of whether the viewer ever sent heartbeats or continues
    /// sending pointer motion. On expiration, releases the COMPLETE held set
    /// and advances `input_gen` so previously queued presses cannot re-establish
    /// released state.
    pub fn expire_stale_holds(
        &mut self,
        now: Instant,
    ) -> Vec<(ObjectId, &'static str, Vec<InputMsg>)> {
        let mut expired = Vec::new();
        let mut expired_ids = Vec::new();
        for (&sid, core) in self.sessions.iter_mut() {
            if core.held.is_empty() {
                core.key_hold_since = None;
                continue;
            }
            // Anchor strictly to authoritative held-key heartbeat OR the hold's
            // start timestamp — NEVER to `last_activity` / mouse motion!
            let anchor = core
                .last_held_heartbeat
                .into_iter()
                .chain(core.key_hold_since)
                .max()
                .unwrap_or(core.last_input);
            if now.saturating_duration_since(anchor) > INPUT_STATE_LEASE {
                core.input_gen = core.input_gen.saturating_add(1);
                let releases = core.clear_held();
                if !releases.is_empty() {
                    expired_ids.push(sid);
                    expired.push((sid, "held_heartbeat_timeout", releases));
                }
            }
        }
        for sid in expired_ids {
            if self.last_injector == Some(sid) {
                self.last_injector = None;
            }
        }
        expired
    }

    /// Decide one event. Tracks held state, applies the exclusive floor,
    /// and plans cross-session modifier fencing on injector switch.
    pub fn plan(&mut self, session: ObjectId, msg: &InputMsg, now: Instant) -> EventPlan {
        // Heartbeats carry no input; pass them through un-fenced so their
        // timing diagnostics stay honest.
        if matches!(msg, InputMsg::Heartbeat { .. }) {
            return EventPlan::Inject { pre: Vec::new() };
        }
        let Some((can_input, silent, session_tenant)) = self
            .sessions
            .get(&session)
            .map(|c| (c.can_input, c.silent, c.tenant_id.as_str()))
        else {
            return EventPlan::Deny;
        };
        if !can_input {
            return EventPlan::Deny;
        }
        let mut pre = Vec::new();
        if let Some(admin_id) = self.admin_takeover {
            let admin_tenant = self
                .sessions
                .get(&admin_id)
                .map(|c| c.tenant_id.as_str())
                .unwrap_or("");
            let foreign_session =
                !admin_tenant.is_empty() && !session_tenant.is_empty() && admin_tenant != session_tenant;
            if session == admin_id {
                // Multi-enrolled host safety: if a foreign-tenant non-silent
                // session is active, never inject on behalf of this admin.
                if !admin_tenant.is_empty()
                    && self.sessions.iter().any(|(id, other)| {
                        *id != admin_id
                            && !other.silent
                            && !other.tenant_id.is_empty()
                            && other.tenant_id != admin_tenant
                    })
                {
                    return EventPlan::Deny;
                }
            } else if !foreign_session {
                return EventPlan::Deny;
            } else if silent {
                return EventPlan::Deny;
            }
        } else {
            // Passive silent monitor is strictly view-only until it takes over.
            if silent {
                return EventPlan::Deny;
            }
            if self.mode == Mode::Exclusive {
                if self.holder.is_none() {
                    // No holder yet (e.g. mode toggled with none) — first event wins.
                    self.holder = Some(session);
                    pre.extend(self.release_and_fence_others(session));
                }
                if self.holder != Some(session) {
                    return EventPlan::Deny;
                }
            }
        }

        // Bound tracked held keys per session before mutating injector/fence
        // state so a hostile viewer cannot bloat `SessCore.held` or inject
        // untracked keys that could remain stuck down on disconnect.
        if let InputMsg::Key {
            code, down: true, ..
        } = msg
            && let Some(core) = self.sessions.get(&session)
            && !core.held.contains(&Held::Key(*code))
            && core.held_key_count() >= MAX_TRACKED_HELD_KEYS
        {
            return EventPlan::Deny;
        }

        // Fence: the injecting session changed — release every OTHER
        // session's held MODIFIERS so their chords can't contaminate this
        // event (their own eventual key-ups become OS-level no-ops).
        if self.last_injector != Some(session) {
            for (id, core) in self.sessions.iter_mut() {
                if *id == session {
                    continue;
                }
                let mods: Vec<Held> = core
                    .held
                    .iter()
                    .filter(|h| h.is_modifier())
                    .copied()
                    .collect();
                for m in mods {
                    core.held.remove(&m);
                    pre.push(m.release_msg());
                }
                core.refresh_key_hold_since(now);
            }
            self.last_injector = Some(session);
        }

        // Held-state tracking for THIS session.
        if let Some(core) = self.sessions.get_mut(&session) {
            core.last_input = now;
            core.last_activity = now;
            match msg {
                InputMsg::Key { code, down, .. } => {
                    if *down {
                        core.held.insert(Held::Key(*code));
                    } else {
                        core.held.remove(&Held::Key(*code));
                    }
                    core.refresh_key_hold_since(now);
                }
                InputMsg::MouseButton { btn, down, .. } => {
                    if *down {
                        core.held.insert(Held::Btn(*btn));
                    } else {
                        core.held.remove(&Held::Btn(*btn));
                    }
                    core.refresh_key_hold_since(now);
                }
                InputMsg::MouseRelease { btn } => {
                    core.held.remove(&Held::Btn(*btn));
                    core.refresh_key_hold_since(now);
                }
                // FR-109 — relative mode presses where the pointer is. It is
                // held like any press, so a session that ends mid-drag still
                // has its button released.
                InputMsg::MousePress { btn } => {
                    core.held.insert(Held::Btn(*btn));
                    core.refresh_key_hold_since(now);
                }
                _ => {}
            }
        }
        EventPlan::Inject { pre }
    }

    /// Floor request. Returns `(granted, releases)` — on a takeover the
    /// previous holder's held set is released (their chord is over).
    pub fn request_floor(&mut self, session: ObjectId, now: Instant) -> (bool, Vec<InputMsg>) {
        if self.admin_takeover.is_some() || self.is_silent(session) {
            return (false, Vec::new());
        }
        if self.mode == Mode::Free {
            // Nothing to hold in free mode — trivially granted.
            return (true, Vec::new());
        }
        if !self
            .sessions
            .get(&session)
            .map(|c| c.can_input)
            .unwrap_or(false)
        {
            return (false, Vec::new());
        }
        match self.holder {
            None => {
                self.holder = Some(session);
                self.pending_request = None;
                (true, Vec::new())
            }
            Some(h) if h == session => {
                self.pending_request = None;
                (true, Vec::new())
            }
            Some(h) => {
                let idle = self
                    .sessions
                    .get(&h)
                    .map(|c| now.duration_since(c.last_input) >= IDLE_TAKEOVER)
                    .unwrap_or(true);
                if idle {
                    let releases = self.release_and_fence_session(h);
                    self.holder = Some(session);
                    self.pending_request = None;
                    if self.last_injector == Some(h) {
                        self.last_injector = None;
                    }
                    (true, releases)
                } else {
                    // FR-27 — REMEMBER the refusal. Dropping it on the floor
                    // made "Request control" indistinguishable from a dead
                    // button: the holder was never told anyone wanted the
                    // floor, and the requester got no acknowledgement, so the
                    // only way to succeed was to happen to click during the
                    // holder's idle window. The snapshot broadcast that
                    // follows tells both ends.
                    self.pending_request = Some(session);
                    (false, Vec::new())
                }
            }
        }
    }

    /// FR-27 — the holder hands the floor over on request, without waiting for
    /// the idle timer. The courteous half of [`Self::request_floor`]: once you
    /// can SEE that someone is waiting, you need a way to say yes.
    ///
    /// Only the current holder may grant, and only to the session that
    /// actually asked — a stale click after the requester left, or after the
    /// floor moved, must not hand control to whoever asked last.
    pub fn grant_floor(&mut self, holder: ObjectId, to: ObjectId) -> (bool, Vec<InputMsg>) {
        if self.mode != Mode::Exclusive
            || self.holder != Some(holder)
            || self.pending_request != Some(to)
        {
            return (false, Vec::new());
        }
        if !self.sessions.get(&to).map(|c| c.can_input).unwrap_or(false) {
            self.pending_request = None;
            return (false, Vec::new());
        }
        let releases = self.release_and_fence_session(holder);
        self.holder = Some(to);
        self.pending_request = None;
        if self.last_injector == Some(holder) {
            self.last_injector = None;
        }
        (true, releases)
    }

    /// FR-27 — the holder declines, or the requester withdraws. Clearing the
    /// request is what stops a refused chip from sitting on the toolbar
    /// forever; the requester may always ask again.
    pub fn clear_floor_request(&mut self, by: ObjectId) -> bool {
        let mine = self.pending_request == Some(by);
        let im_the_holder = self.holder == Some(by);
        if self.pending_request.is_some() && (mine || im_the_holder) {
            self.pending_request = None;
            return true;
        }
        false
    }

    /// In-session mode toggle (INPUT-granted sessions only). Returns
    /// `(changed, releases)` — flipping to exclusive makes the toggling
    /// session the holder and releases + fences every other session's held
    /// keys/buttons; flipping to free clears the floor.
    pub fn set_mode(&mut self, session: ObjectId, mode: Mode) -> (bool, Vec<InputMsg>) {
        if self.admin_takeover.is_some() || self.is_silent(session) {
            return (false, Vec::new());
        }
        if !self
            .sessions
            .get(&session)
            .map(|c| c.can_input)
            .unwrap_or(false)
        {
            return (false, Vec::new());
        }
        self.mode_seeded = true;
        if self.mode == mode {
            return (false, Vec::new());
        }
        self.mode = mode;
        let releases = match mode {
            Mode::Exclusive => {
                self.holder = Some(session);
                if self.last_injector != Some(session) {
                    self.last_injector = None;
                }
                self.release_and_fence_others(session)
            }
            Mode::Free => {
                self.holder = None;
                Vec::new()
            }
        };
        // Either direction settles the floor, so nothing can still be waiting
        // for it: exclusive just handed it to the toggler, free abolished it.
        self.pending_request = None;
        (true, releases)
    }

    /// FR-92 — is any session holding a mouse button? A keep-busy move
    /// spliced into a controller's drag would drag whatever they hold.
    pub fn any_button_held(&self) -> bool {
        self.sessions
            .values()
            .any(|c| c.held.iter().any(|h| matches!(h, Held::Btn(_))))
    }

    /// FR-92 — may `session` switch keep-busy on or off? The same bar as
    /// injecting: an INPUT grant, and the floor in exclusive mode. Returns
    /// the controller's display name for the `set_by` the host and the
    /// other viewers see.
    pub fn keep_busy_may_set(&self, session: ObjectId) -> Result<String, KeepBusyRefusal> {
        let core = self
            .sessions
            .get(&session)
            .ok_or(KeepBusyRefusal::Unknown)?;
        if !core.can_input || core.silent {
            return Err(KeepBusyRefusal::NoInput);
        }
        if self.admin_takeover.is_some() {
            return Err(KeepBusyRefusal::NotFloorHolder);
        }
        if self.mode == Mode::Exclusive && self.holder.is_some_and(|h| h != session) {
            return Err(KeepBusyRefusal::NotFloorHolder);
        }
        Ok(core.name.clone())
    }

    pub fn snapshot(&self) -> Snapshot {
        let participant = |id: &ObjectId| -> Option<Participant> {
            self.sessions.get(id).and_then(|c| {
                if c.silent {
                    return None;
                }
                Some(Participant {
                    session: *id,
                    name: c.name.clone(),
                    input: c.can_input,
                })
            })
        };
        let mut participants: Vec<Participant> =
            self.sessions.keys().filter_map(participant).collect();
        participants.sort_by_key(|p| p.session);
        Snapshot {
            mode: self.mode,
            holder: self.holder,
            participants,
            // Free mode has no floor, so a leftover request there would render
            // a "waiting for control" chip nobody can act on.
            pending_request: (self.mode == Mode::Exclusive)
                .then(|| self.pending_request.as_ref().and_then(participant))
                .flatten(),
            admin_takeover: self.admin_takeover.is_some(),
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

// ─── Worker layer ───────────────────────────────────────────────────────

type DcStash = Arc<tokio::sync::Mutex<Option<Arc<RTCDataChannel>>>>;

enum Cmd {
    Open {
        session: ObjectId,
        name: String,
        can_input: bool,
        silent: bool,
        tenant_id: String,
        mode_hint: Option<Mode>,
        control: DcStash,
        cursor: DcStash,
        input_gen: u64,
    },
    SetAdminTakeover {
        session: ObjectId,
        active: bool,
    },
    Close {
        session: ObjectId,
        min_gen: u64,
    },
    ReleaseHeld {
        session: ObjectId,
        min_gen: u64,
    },
    /// MeshHarbor 8.0.0 — permission revoked mid-session: immediately release
    /// every held key/button, fence queued input, and drop `can_input`.
    RevokeInput {
        session: ObjectId,
        min_gen: u64,
    },
    /// P6 field fix — a session's control DC just OPENED. Registration
    /// happens at `AgentPeer::new`, before any DC exists, so the join-time
    /// `rc:control.state` broadcast found an empty stash and was dropped:
    /// followers never saw the participants rail (and in exclusive mode
    /// could not render the Request-control button). Re-broadcast now.
    ControlReady {
        session: ObjectId,
    },
    RequestFloor {
        session: ObjectId,
    },
    /// FR-27 — the holder hands the floor to whoever is waiting.
    GrantFloor {
        holder: ObjectId,
        to: ObjectId,
    },
    /// FR-27 — the holder declines, or the requester withdraws.
    ClearFloorRequest {
        session: ObjectId,
    },
    SetMode {
        session: ObjectId,
        mode: Mode,
    },
    /// FR-92 — keep-busy's engine asks the ONE injector to read or move.
    KeepBusy(KbReq),
    /// FR-92 — a controller asked to switch keep-busy on or off; the
    /// arbiter holds the grant and the floor, so it decides.
    KeepBusySet {
        session: ObjectId,
        request: crate::keep_busy::SetRequest,
    },
    /// FR-97 P3e — a controller's `rc:layout.set`. Switching the host's
    /// layout changes what the person at it types, so it takes keep busy's
    /// rule: a session that may type, and in exclusive mode the floor holder.
    /// Before P3e the control arm switched for any session, a view-only one's
    /// included.
    #[cfg(all(
        any(target_os = "windows", target_os = "linux"),
        feature = "enigo-input"
    ))]
    LayoutSet {
        session: ObjectId,
        token: String,
    },
    /// Drain queued input events FIRST and then drop the cached OS
    /// injector (invoked on Linux virtual-desktop teardown so the next VD
    /// generation opens a fresh X11 injector cleanly).
    ResetInjector {
        ack: Option<std::sync::mpsc::SyncSender<()>>,
    },
    /// Linux virtual desktop target activated at `generation` (P1-2-04):
    /// invalidate any cached unpermitted/no-op or stale-generation injector.
    VdTargetActivated {
        generation: u64,
    },
}

struct QueuedEvent {
    session: ObjectId,
    input_gen: u64,
    msg: InputMsg,
}

struct PendingMove {
    input_gen: u64,
    x: f32,
    y: f32,
    mon: u8,
}

struct PendingRel {
    input_gen: u64,
    dx: i32,
    dy: i32,
}

struct PendingWheel {
    input_gen: u64,
    dx: f32,
    dy: f32,
    mode: WheelMode,
}

enum WorkItem {
    Control(Cmd),
    Event(QueuedEvent),
    WatchdogTick,
}

fn is_release_or_heartbeat(msg: &InputMsg) -> bool {
    matches!(
        msg,
        InputMsg::Key { down: false, .. }
            | InputMsg::MouseButton { down: false, .. }
            | InputMsg::MouseRelease { .. }
            | InputMsg::Touch {
                phase: TouchPhase::End | TouchPhase::Cancel,
                ..
            }
            | InputMsg::Heartbeat { .. }
    )
}

#[derive(Default)]
struct PendingQueues {
    control: VecDeque<Cmd>,
    stateful: VecDeque<QueuedEvent>,
    /// Exact count of non-release/non-heartbeat events currently inside
    /// `stateful`, enabling O(1) saturation checks with no scan under floods.
    non_release_count: usize,
    /// Sessions that currently have a `Heartbeat` inside `stateful`.
    queued_heartbeats: HashSet<ObjectId>,
    /// Coalesced latest absolute pointer position per session.
    moves: HashMap<ObjectId, PendingMove>,
    /// Accumulated relative pointer deltas per session.
    rels: HashMap<ObjectId, PendingRel>,
    /// Accumulated wheel deltas per session & matching [`WheelMode`].
    wheels: HashMap<ObjectId, Vec<PendingWheel>>,
    /// Per-session enqueue generation fence, bumped atomically on `Open`,
    /// `ReleaseHeld`, `Close`, and synced on floor-loss / takeover.
    session_gens: HashMap<ObjectId, u64>,
    motion_rr: u8,
    closed: bool,
}

impl PendingQueues {
    fn push_stateful(&mut self, ev: QueuedEvent) {
        if matches!(ev.msg, InputMsg::Heartbeat { .. }) {
            self.queued_heartbeats.insert(ev.session);
        } else if !is_release_or_heartbeat(&ev.msg) {
            self.non_release_count += 1;
        }
        self.stateful.push_back(ev);
    }

    fn pop_stateful(&mut self) -> Option<QueuedEvent> {
        let ev = self.stateful.pop_front()?;
        if matches!(ev.msg, InputMsg::Heartbeat { .. }) {
            self.queued_heartbeats.remove(&ev.session);
        } else if !is_release_or_heartbeat(&ev.msg) {
            self.non_release_count = self.non_release_count.saturating_sub(1);
        }
        Some(ev)
    }

    fn evict_one_non_release(&mut self) -> bool {
        if self.non_release_count == 0 {
            return false;
        }
        if let Some(pos) = self
            .stateful
            .iter()
            .position(|ev| !is_release_or_heartbeat(&ev.msg))
        {
            self.stateful.remove(pos);
            self.non_release_count -= 1;
            return true;
        }
        self.non_release_count = 0;
        false
    }

    /// Seal any pending coalesced motion for `session` into `stateful` ahead
    /// of a button/key/touch boundary so causal ordering (`MousePress ->
    /// MouseRel -> MouseRelease`, `Ctrl↓ -> MouseWheel -> Ctrl↑`) holds,
    /// without ever growing `stateful` past `max_len`.
    fn seal_session_motion(&mut self, session: ObjectId, input_gen: u64, max_len: usize) {
        if self.stateful.len() < max_len
            && let Some(m) = self.moves.remove(&session)
            && m.input_gen == input_gen
        {
            self.push_stateful(QueuedEvent {
                session,
                input_gen: m.input_gen,
                msg: InputMsg::MouseMove {
                    x: m.x,
                    y: m.y,
                    mon: m.mon,
                },
            });
        }
        if self.stateful.len() < max_len
            && let Some(r) = self.rels.remove(&session)
            && r.input_gen == input_gen
            && (r.dx != 0 || r.dy != 0)
        {
            self.push_stateful(QueuedEvent {
                session,
                input_gen: r.input_gen,
                msg: InputMsg::MouseRel { dx: r.dx, dy: r.dy },
            });
        }
        if self.stateful.len() < max_len
            && let Some(mut list) = self.wheels.remove(&session)
        {
            let mut remaining = Vec::new();
            for w in list.drain(..) {
                if w.input_gen != input_gen {
                    continue;
                }
                if self.stateful.len() < max_len {
                    self.push_stateful(QueuedEvent {
                        session,
                        input_gen: w.input_gen,
                        msg: InputMsg::MouseWheel {
                            dx: w.dx,
                            dy: w.dy,
                            mode: w.mode,
                        },
                    });
                } else {
                    remaining.push(w);
                }
            }
            if !remaining.is_empty() {
                self.wheels.insert(session, remaining);
            }
        }
    }

    fn bump_gen_and_clear_motion(&mut self, session: ObjectId) -> u64 {
        let next = {
            let entry = self.session_gens.entry(session).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        self.moves.remove(&session);
        self.rels.remove(&session);
        self.wheels.remove(&session);
        next
    }

    fn enqueue_guaranteed_release_all(&mut self, session: ObjectId) -> u64 {
        let min_gen = self.bump_gen_and_clear_motion(session);
        // Drop stale queued events for this session (< min_gen) and recompute counters accurately.
        self.stateful
            .retain(|ev| ev.session != session || ev.input_gen >= min_gen);
        self.non_release_count = self
            .stateful
            .iter()
            .filter(|ev| !is_release_or_heartbeat(&ev.msg))
            .count();
        self.queued_heartbeats.remove(&session);
        for ev in &self.stateful {
            if ev.session == session && matches!(ev.msg, InputMsg::Heartbeat { .. }) {
                self.queued_heartbeats.insert(session);
                break;
            }
        }
        // Coalesce with any already-queued ReleaseHeld for this session, or append a new one.
        if let Some(existing) = self.control.iter_mut().find_map(|cmd| match cmd {
            Cmd::ReleaseHeld {
                session: s,
                min_gen: g,
            } if *s == session => Some(g),
            _ => None,
        }) {
            *existing = (*existing).max(min_gen);
        } else {
            self.control
                .push_back(Cmd::ReleaseHeld { session, min_gen });
        }
        min_gen
    }

    fn push_event(&mut self, session: ObjectId, msg: InputMsg) {
        let input_gen = self.session_gens.get(&session).copied().unwrap_or(0);
        let press_cap = STATEFUL_QUEUE_CAP - STATEFUL_RELEASE_RESERVE;
        match msg {
            InputMsg::MouseMove { x, y, mon } => {
                self.moves
                    .insert(session, PendingMove { input_gen, x, y, mon });
            }
            InputMsg::MouseRel { dx, dy } => {
                self.rels
                    .entry(session)
                    .and_modify(|p| {
                        if p.input_gen != input_gen {
                            *p = PendingRel { input_gen, dx, dy };
                        } else {
                            p.dx = p.dx.saturating_add(dx);
                            p.dy = p.dy.saturating_add(dy);
                        }
                    })
                    .or_insert(PendingRel { input_gen, dx, dy });
            }
            InputMsg::MouseWheel { dx, dy, mode } => {
                let entry = self.wheels.entry(session).or_default();
                entry.retain(|w| w.input_gen == input_gen);
                if let Some(existing) = entry.iter_mut().find(|w| w.mode == mode) {
                    existing.dx += dx;
                    existing.dy += dy;
                } else {
                    entry.push(PendingWheel {
                        input_gen,
                        dx,
                        dy,
                        mode,
                    });
                }
            }
            InputMsg::Heartbeat { .. } => {
                // O(1) fast path when this session's heartbeat is already at the tail.
                if let Some(back) = self.stateful.back_mut()
                    && back.session == session
                    && matches!(back.msg, InputMsg::Heartbeat { .. })
                {
                    back.input_gen = input_gen;
                    back.msg = msg;
                    return;
                }
                // Keep only the latest heartbeat per session at the tail so
                // ordering relative to prior key events is preserved and
                // heartbeats never consume the reserved release headroom.
                if self.queued_heartbeats.remove(&session)
                    && let Some(pos) = self.stateful.iter().rposition(|ev| {
                        ev.session == session && matches!(ev.msg, InputMsg::Heartbeat { .. })
                    })
                {
                    self.stateful.remove(pos);
                }
                if self.stateful.len() >= STATEFUL_QUEUE_CAP {
                    self.evict_one_non_release();
                }
                if self.stateful.len() < STATEFUL_QUEUE_HARD_CAP {
                    self.push_stateful(QueuedEvent {
                        session,
                        input_gen,
                        msg,
                    });
                }
            }
            other if is_release_or_heartbeat(&other) => {
                // Seal pending motion ahead of release only while below press_cap
                // so motion bursts can never crowd out KeyUp/MouseUp headroom.
                self.seal_session_motion(session, input_gen, press_cap);
                if self.stateful.len() < STATEFUL_QUEUE_CAP {
                    self.push_stateful(QueuedEvent {
                        session,
                        input_gen,
                        msg: other,
                    });
                } else if self.evict_one_non_release() {
                    self.push_stateful(QueuedEvent {
                        session,
                        input_gen,
                        msg: other,
                    });
                } else if self.stateful.len() < STATEFUL_QUEUE_HARD_CAP {
                    let dup_tail = self.stateful.back().is_some_and(|ev| {
                        ev.session == session && ev.input_gen == input_gen && ev.msg == other
                    });
                    if !dup_tail {
                        self.push_stateful(QueuedEvent {
                            session,
                            input_gen,
                            msg: other,
                        });
                    }
                } else {
                    // P1: Hard-cap saturation of release events MUST NEVER silently
                    // drop a release (which could leave a drag or key stuck down).
                    // Enqueue a guaranteed release-all control command and advance
                    // the session generation fence!
                    let min_gen = self.enqueue_guaranteed_release_all(session);
                    tracing::warn!(
                        %session,
                        min_gen,
                        queued = self.stateful.len(),
                        "input arbiter stateful queue hit hard cap on release — enqueued guaranteed release-all and advanced generation fence"
                    );
                }
            }
            other => {
                // Non-release stateful event (KeyDown, KeyText, MouseDown, ...):
                // drop once only the reserved release slots remain.
                if self.stateful.len() < press_cap {
                    self.seal_session_motion(session, input_gen, press_cap - 1);
                    self.push_stateful(QueuedEvent {
                        session,
                        input_gen,
                        msg: other,
                    });
                } else {
                    tracing::debug!(
                        %session,
                        queued = self.stateful.len(),
                        "input arbiter stateful queue saturated — press/text event dropped to preserve release headroom"
                    );
                }
            }
        }
    }

    fn pop_motion(&mut self) -> Option<QueuedEvent> {
        for _ in 0..3 {
            let bucket = self.motion_rr % 3;
            self.motion_rr = (bucket + 1) % 3;
            match bucket {
                0 => {
                    if let Some(&session) = self.moves.keys().next()
                        && let Some(m) = self.moves.remove(&session)
                    {
                        return Some(QueuedEvent {
                            session,
                            input_gen: m.input_gen,
                            msg: InputMsg::MouseMove {
                                x: m.x,
                                y: m.y,
                                mon: m.mon,
                            },
                        });
                    }
                }
                1 => {
                    while let Some(&session) = self.rels.keys().next() {
                        if let Some(r) = self.rels.remove(&session)
                            && (r.dx != 0 || r.dy != 0)
                        {
                            return Some(QueuedEvent {
                                session,
                                input_gen: r.input_gen,
                                msg: InputMsg::MouseRel { dx: r.dx, dy: r.dy },
                            });
                        }
                    }
                }
                _ => {
                    if let Some(&session) = self.wheels.keys().next() {
                        let mut popped = None;
                        let mut empty = false;
                        if let Some(list) = self.wheels.get_mut(&session) {
                            if !list.is_empty() {
                                popped = Some(list.remove(0));
                            }
                            empty = list.is_empty();
                        }
                        if empty {
                            self.wheels.remove(&session);
                        }
                        if let Some(w) = popped {
                            return Some(QueuedEvent {
                                session,
                                input_gen: w.input_gen,
                                msg: InputMsg::MouseWheel {
                                    dx: w.dx,
                                    dy: w.dy,
                                    mode: w.mode,
                                },
                            });
                        }
                    }
                }
            }
        }
        None
    }

    fn pop_next(&mut self) -> Option<WorkItem> {
        if let Some(cmd) = self.control.pop_front() {
            return Some(WorkItem::Control(cmd));
        }
        if let Some(ev) = self.pop_stateful() {
            return Some(WorkItem::Event(ev));
        }
        self.pop_motion().map(WorkItem::Event)
    }

    fn drain_all_events(&mut self) -> Vec<QueuedEvent> {
        let mut out = Vec::with_capacity(
            self.stateful.len() + self.moves.len() + self.rels.len() + self.wheels.len(),
        );
        self.non_release_count = 0;
        self.queued_heartbeats.clear();
        out.extend(self.stateful.drain(..));
        while let Some(ev) = self.pop_motion() {
            out.push(ev);
        }
        out
    }

    fn sync_session_gens(&mut self, state: &ArbiterState) {
        for (&sid, core) in &state.sessions {
            let entry = self.session_gens.entry(sid).or_insert(0);
            if *entry < core.input_gen {
                *entry = core.input_gen;
            }
            if self
                .moves
                .get(&sid)
                .is_some_and(|m| m.input_gen < core.input_gen)
            {
                self.moves.remove(&sid);
            }
            if self
                .rels
                .get(&sid)
                .is_some_and(|r| r.input_gen < core.input_gen)
            {
                self.rels.remove(&sid);
            }
            if let Some(list) = self.wheels.get_mut(&sid) {
                list.retain(|w| w.input_gen >= core.input_gen);
                if list.is_empty() {
                    self.wheels.remove(&sid);
                }
            }
        }
    }

    fn cleanup_closed_session(&mut self, session: ObjectId, min_gen: u64) {
        if self
            .session_gens
            .get(&session)
            .copied()
            .is_some_and(|g| g <= min_gen)
        {
            self.session_gens.remove(&session);
        }
        if self
            .moves
            .get(&session)
            .is_some_and(|m| m.input_gen < min_gen)
        {
            self.moves.remove(&session);
        }
        if self
            .rels
            .get(&session)
            .is_some_and(|r| r.input_gen < min_gen)
        {
            self.rels.remove(&session);
        }
        if let Some(list) = self.wheels.get_mut(&session) {
            list.retain(|w| w.input_gen >= min_gen);
            if list.is_empty() {
                self.wheels.remove(&session);
            }
        }
    }
}

struct ArbiterQueue {
    inner: Mutex<PendingQueues>,
    cvar: Condvar,
}

impl ArbiterQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(PendingQueues::default()),
            cvar: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PendingQueues> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push_control(&self, cmd: Cmd) {
        self.lock().control.push_back(cmd);
        self.cvar.notify_one();
    }

    #[allow(clippy::too_many_arguments)]
    fn push_open(
        &self,
        session: ObjectId,
        name: String,
        can_input: bool,
        silent: bool,
        tenant_id: String,
        mode_hint: Option<Mode>,
        control: DcStash,
        cursor: DcStash,
    ) {
        let mut q = self.lock();
        let input_gen = q.bump_gen_and_clear_motion(session);
        q.control.push_back(Cmd::Open {
            session,
            name,
            can_input,
            silent,
            tenant_id,
            mode_hint,
            control,
            cursor,
            input_gen,
        });
        drop(q);
        self.cvar.notify_one();
    }

    fn push_release_held(&self, session: ObjectId) {
        let mut q = self.lock();
        let min_gen = q.bump_gen_and_clear_motion(session);
        q.control.push_back(Cmd::ReleaseHeld { session, min_gen });
        drop(q);
        self.cvar.notify_one();
    }

    fn push_revoke_input(&self, session: ObjectId) {
        let mut q = self.lock();
        let min_gen = q.bump_gen_and_clear_motion(session);
        q.control.push_back(Cmd::RevokeInput { session, min_gen });
        drop(q);
        self.cvar.notify_one();
    }

    fn push_close(&self, session: ObjectId) {
        let mut q = self.lock();
        let min_gen = q.bump_gen_and_clear_motion(session);
        q.control.push_back(Cmd::Close { session, min_gen });
        drop(q);
        self.cvar.notify_one();
    }

    fn push_event(&self, session: ObjectId, msg: InputMsg) {
        self.lock().push_event(session, msg);
        self.cvar.notify_one();
    }

    fn drain_all_events(&self) -> Vec<QueuedEvent> {
        self.lock().drain_all_events()
    }

    fn sync_session_gens(&self, state: &ArbiterState) {
        self.lock().sync_session_gens(state);
    }

    fn cleanup_closed_session(&self, session: ObjectId, min_gen: u64) {
        self.lock().cleanup_closed_session(session, min_gen);
    }

    fn close(&self) {
        self.lock().closed = true;
        self.cvar.notify_all();
    }
}

struct CachedInjector {
    inner: Box<dyn super::InputInjector + Send>,
    /// Active Linux virtual-desktop generation when this injector was created
    /// (`0` when no virtual desktop was active).
    vd_gen: u64,
}

fn current_vd_generation() -> u64 {
    #[cfg(target_os = "linux")]
    {
        crate::virtual_desktop::current_generation()
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// FR-92 — a keep-busy request, answered on `reply` from the arbiter thread
/// (where the one OS injector lives).
pub struct KbReq {
    pub op: KbOp,
    pub reply: std::sync::mpsc::SyncSender<KbReply>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KbOp {
    /// The cursor, in desktop pixels.
    Locate,
    /// A real-input absolute move to desktop pixel `(x, y)`.
    Move { x: i32, y: i32 },
    /// FR-92 P9 — a real-input absolute move to `(x, y) / NORM_ONE` of the
    /// whole desktop, for a backend with no pixel space of its own (uinput).
    MoveNorm { x: u32, y: u32 },
    /// Is a physical mouse button held?
    Buttons,
}

/// [`KbOp::MoveNorm`]'s unit: `NORM_ONE` is the far edge of the desktop.
/// 2¹⁶ steps is finer than a pixel on any screen uinput's own 0..=32767
/// axis can address.
pub const NORM_ONE: u32 = 1 << 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KbReply {
    Located(i32, i32),
    Moved,
    Buttons(bool),
    /// Refused: a controller is holding a mouse button.
    RemoteButtonHeld,
    /// This backend has no pixel-space read/move.
    Unsupported,
    /// The injector exists but the OS has not granted it (macOS
    /// Accessibility).
    NoPermission,
    Failed(String),
}

/// How long the keep-busy engine waits for the arbiter: the injector
/// thread's own bound plus room for a queue of controller events ahead.
pub const KB_REPLY_TIMEOUT: Duration = Duration::from_millis(500);

struct Sinks {
    control: DcStash,
    cursor: DcStash,
    last_ghost: Instant,
}

struct ArbiterInner {
    queue: Arc<ArbiterQueue>,
}

impl Drop for ArbiterInner {
    fn drop(&mut self) {
        self.queue.close();
    }
}

/// Process-global handle. Cheap to clone; coalescable motion (`MouseMove`,
/// `MouseRel`, `MouseWheel`) is separated from the bounded stateful FIFO (with
/// reserved release headroom), while lifecycle and cleanup commands ride a
/// high-priority control queue with per-session generation fencing so motion
/// floods can never drop `KeyUp` and queued `KeyDown`s can never execute after
/// `ReleaseHeld` or `Close`.
#[derive(Clone)]
pub struct Arbiter {
    inner: Arc<ArbiterInner>,
}

static ARBITER: OnceLock<Arbiter> = OnceLock::new();

/// The global arbiter. First call must happen inside a tokio runtime (the
/// worker captures the handle for DC sends) — peer.rs session setup is.
pub fn global() -> &'static Arbiter {
    ARBITER.get_or_init(|| {
        let queue = Arc::new(ArbiterQueue::new());
        let worker_queue = Arc::clone(&queue);
        let handle = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("input-arbiter".into())
            .spawn(move || worker(worker_queue, handle))
            .expect("spawn input-arbiter worker");
        Arbiter {
            inner: Arc::new(ArbiterInner { queue }),
        }
    })
}

/// Drain any queued input events on the arbiter worker FIRST and then drop
/// the cached OS injector (`EnigoInjector`). Safe to call from any thread
/// (no-op if the arbiter was never initialized). Prevents the control-over-input
/// race where a buffered event would immediately re-open an injector
/// against a dying virtual desktop after reset.
pub fn reset_injector_after_drain() {
    let Some(arb) = ARBITER.get() else {
        return;
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    arb.send_control(Cmd::ResetInjector { ack: Some(tx) });
    let _ = rx.recv_timeout(Duration::from_millis(500));
}

/// Notify the arbiter that a Linux virtual desktop target has activated at
/// `generation`, immediately invalidating any cached unpermitted/no-op or
/// stale-generation injector so a prior startup failure can never poison later
/// sessions (P1-2-04).
pub fn notify_vd_target_activated(generation: u64) {
    let Some(arb) = ARBITER.get() else {
        return;
    };
    arb.send_control(Cmd::VdTargetActivated { generation });
}

impl Arbiter {
    /// Deliver a lifecycle/cleanup command reliably and wake the worker.
    fn send_control(&self, cmd: Cmd) {
        self.inner.queue.push_control(cmd);
    }

    pub fn session_open(
        &self,
        session: ObjectId,
        name: String,
        can_input: bool,
        mode_hint: Option<Mode>,
        control: DcStash,
        cursor: DcStash,
    ) {
        self.session_open_with_silent(session, name, can_input, false, mode_hint, control, cursor);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn session_open_with_silent(
        &self,
        session: ObjectId,
        name: String,
        can_input: bool,
        silent: bool,
        mode_hint: Option<Mode>,
        control: DcStash,
        cursor: DcStash,
    ) {
        self.session_open_with_silent_in_tenant(
            session,
            name,
            can_input,
            silent,
            String::new(),
            mode_hint,
            control,
            cursor,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn session_open_with_silent_in_tenant(
        &self,
        session: ObjectId,
        name: String,
        can_input: bool,
        silent: bool,
        tenant_id: String,
        mode_hint: Option<Mode>,
        control: DcStash,
        cursor: DcStash,
    ) {
        self.inner.queue.push_open(
            session,
            name,
            can_input,
            silent,
            tenant_id,
            mode_hint,
            control,
            cursor,
        );
    }

    /// 0.5.0 — Admin silent monitor requests or releases control takeover.
    pub fn set_admin_takeover(&self, session: ObjectId, active: bool) {
        self.send_control(Cmd::SetAdminTakeover { session, active });
    }
    pub fn session_closed(&self, session: ObjectId) {
        self.inner.queue.push_close(session);
    }
    /// Input DC died mid-session — release this session's held keys/buttons
    /// without removing it from the participants rail.
    pub fn release_held(&self, session: ObjectId) {
        self.inner.queue.push_release_held(session);
    }
    /// MeshHarbor 8.0.0 — input permission revoked mid-session: immediately
    /// synthesize release-all keys & buttons and prevent further injection.
    pub fn revoke_input(&self, session: ObjectId) {
        self.inner.queue.push_revoke_input(session);
    }
    /// MeshHarbor 8.0.0 — session superseded by a replacement session: release
    /// every held key & mouse button of `replaced_session` immediately.
    pub fn session_replaced(&self, replaced_session: ObjectId) {
        self.inner.queue.push_close(replaced_session);
    }
    /// A session's control DC opened — (re)deliver `rc:control.state`.
    pub fn control_ready(&self, session: ObjectId) {
        self.send_control(Cmd::ControlReady { session });
    }
    pub fn event(&self, session: ObjectId, msg: InputMsg) {
        self.inner.queue.push_event(session, msg);
    }
    pub fn request_floor(&self, session: ObjectId) {
        self.send_control(Cmd::RequestFloor { session });
    }
    /// FR-27 — the holder grants the floor to the waiting session.
    pub fn grant_floor(&self, holder: ObjectId, to: ObjectId) {
        self.send_control(Cmd::GrantFloor { holder, to });
    }
    /// FR-27 — the holder declines, or the requester withdraws.
    pub fn clear_floor_request(&self, session: ObjectId) {
        self.send_control(Cmd::ClearFloorRequest { session });
    }
    pub fn set_mode(&self, session: ObjectId, mode: Mode) {
        self.send_control(Cmd::SetMode { session, mode });
    }

    /// FR-92 — run one keep-busy request on the injector and wait (bounded)
    /// for the answer. Called from the keep-busy engine thread, never from
    /// a tokio task.
    pub fn keep_busy(&self, op: KbOp) -> KbReply {
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        self.send_control(Cmd::KeepBusy(KbReq { op, reply }));
        rx.recv_timeout(KB_REPLY_TIMEOUT)
            .unwrap_or_else(|_| KbReply::Failed("input arbiter did not answer".into()))
    }

    /// FR-92 — a controller's `rc:keep-busy.set`.
    pub fn keep_busy_set(&self, session: ObjectId, request: crate::keep_busy::SetRequest) {
        self.send_control(Cmd::KeepBusySet { session, request });
    }

    /// FR-97 P3e — a controller's `rc:layout.set` ([`Cmd::LayoutSet`]).
    #[cfg(all(
        any(target_os = "windows", target_os = "linux"),
        feature = "enigo-input"
    ))]
    pub fn layout_set(&self, session: ObjectId, token: String) {
        self.send_control(Cmd::LayoutSet { session, token });
    }
}

/// FR-97 P3e — [`Cmd::LayoutSet`]'s decision, apart from the worker so a test
/// holds it: `switch` runs only for a session keep busy's rule lets act. A
/// refusal sends nothing: the picker is bound to the reported layout, which did
/// not change, so it snaps back.
#[cfg(any(
    test,
    all(
        any(target_os = "windows", target_os = "linux"),
        feature = "enigo-input"
    )
))]
fn layout_set_if_allowed(
    state: &ArbiterState,
    session: ObjectId,
    token: String,
    switch: impl FnOnce(String),
) {
    match state.keep_busy_may_set(session) {
        Ok(_) => switch(token),
        Err(refusal) => tracing::info!(
            %session,
            refusal = refusal.wire(),
            "layout: a session's switch refused"
        ),
    }
}

/// Tracks OS key/button release messages whose backend injection failed so the
/// worker retries them on subsequent ticks / before new injections until the OS
/// backend acknowledges them (or resets cleanly on lock release).
#[derive(Default)]
struct PendingReleases {
    items: HashSet<Held>,
}

impl PendingReleases {
    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn record_failed(&mut self, msgs: &[InputMsg]) {
        for m in msgs {
            if let Some(h) = held_from_release_msg(m) {
                self.items.insert(h);
            }
        }
    }

    fn take_all(&mut self) -> Vec<InputMsg> {
        self.items.drain().map(|h| h.release_msg()).collect()
    }

    fn clear(&mut self) {
        self.items.clear();
    }
}

fn held_from_release_msg(msg: &InputMsg) -> Option<Held> {
    match *msg {
        InputMsg::Key {
            code, down: false, ..
        } => Some(Held::Key(code)),
        InputMsg::MouseRelease { btn }
        | InputMsg::MouseButton {
            btn, down: false, ..
        } => Some(Held::Btn(btn)),
        _ => None,
    }
}

fn worker(queue: Arc<ArbiterQueue>, handle: tokio::runtime::Handle) {
    worker_with(queue, handle, super::open_default);
}

fn worker_with(
    queue: Arc<ArbiterQueue>,
    handle: tokio::runtime::Handle,
    mut open_injector: impl FnMut() -> Box<dyn super::InputInjector + Send>,
) {
    let mut state = ArbiterState::default();
    let mut sinks: HashMap<ObjectId, Sinks> = HashMap::new();
    // ONE OS injector for the whole process — created lazily so the
    // SystemContext worker-role probe runs at first real use, matching the
    // pre-P6 per-session open timing. Tagged with active VD generation on Linux.
    let mut injector: Option<CachedInjector> = None;
    let mut pending_releases = PendingReleases::default();
    let mut last_watchdog = Instant::now();

    loop {
        let item = {
            let mut q = queue.lock();
            loop {
                if let Some(item) = q.pop_next() {
                    break Some(item);
                }
                if q.closed {
                    break None;
                }
                if state.has_any_held() || !pending_releases.is_empty() {
                    let (guard, timeout_res) = queue
                        .cvar
                        .wait_timeout(q, WATCHDOG_POLL_INTERVAL)
                        .unwrap_or_else(|e| e.into_inner());
                    q = guard;
                    if timeout_res.timed_out() {
                        if let Some(item) = q.pop_next() {
                            break Some(item);
                        }
                        break Some(WorkItem::WatchdogTick);
                    }
                } else {
                    q = queue.cvar.wait(q).unwrap_or_else(|e| e.into_inner());
                }
            }
        };
        let Some(item) = item else {
            break;
        };
        match item {
            WorkItem::Control(cmd) => {
                handle_control(
                    cmd,
                    &queue,
                    &mut state,
                    &mut sinks,
                    &mut injector,
                    &mut pending_releases,
                    &handle,
                    &mut open_injector,
                );
            }
            WorkItem::Event(ev) => {
                handle_event(
                    ev,
                    &mut state,
                    &mut sinks,
                    &mut injector,
                    &mut pending_releases,
                    &handle,
                    &mut open_injector,
                );
            }
            WorkItem::WatchdogTick => {
                run_watchdog(
                    &queue,
                    &mut state,
                    &mut injector,
                    &mut pending_releases,
                    &mut open_injector,
                    Instant::now(),
                );
                last_watchdog = Instant::now();
                continue;
            }
        }
        // Also run the deadman watchdog periodically under continuous input
        // traffic (e.g. another viewer moving their mouse while one viewer froze
        // holding a key) so active sessions cannot starve timeout sweeps.
        if (state.has_any_held() || !pending_releases.is_empty())
            && last_watchdog.elapsed() >= WATCHDOG_POLL_INTERVAL
        {
            run_watchdog(
                &queue,
                &mut state,
                &mut injector,
                &mut pending_releases,
                &mut open_injector,
                Instant::now(),
            );
            last_watchdog = Instant::now();
        }
    }
    tracing::debug!("input arbiter worker exiting (queue closed)");
}

fn flush_pending_releases(
    injector: &mut Option<CachedInjector>,
    pending_releases: &mut PendingReleases,
    open_injector: &mut impl FnMut() -> Box<dyn super::InputInjector + Send>,
) {
    if pending_releases.is_empty() {
        return;
    }
    let to_retry = pending_releases.take_all();
    let still_failed = inject_with_tracking(injector, &to_retry, open_injector);
    if !still_failed.is_empty() {
        pending_releases.record_failed(&still_failed);
    }
}

fn run_watchdog(
    queue: &ArbiterQueue,
    state: &mut ArbiterState,
    injector: &mut Option<CachedInjector>,
    pending_releases: &mut PendingReleases,
    open_injector: &mut impl FnMut() -> Box<dyn super::InputInjector + Send>,
    now: Instant,
) {
    if (state.has_any_held() || !pending_releases.is_empty())
        && injector
            .as_mut()
            .is_some_and(|c| c.inner.poll_lock_release())
    {
        let cleared = state.clear_all_held_and_fence();
        pending_releases.clear();
        queue.sync_session_gens(state);
        tracing::info!(
            cleared,
            "input arbiter: OS backend revoked injection on lock — cleared tracked held state"
        );
        return;
    }
    flush_pending_releases(injector, pending_releases, open_injector);
    let expired = state.expire_stale_holds(now);
    if !expired.is_empty() {
        // P1: Synchronize queue generation fences immediately on lease timeout
        // so previously queued presses or pending motion cannot re-establish
        // released state!
        queue.sync_session_gens(state);
    }
    for (session, reason, releases) in expired {
        tracing::warn!(
            %session,
            reason,
            released = releases.len(),
            "input arbiter: deadman watchdog auto-released stuck held input(s)"
        );
        let failed = inject_with_tracking(injector, &releases, open_injector);
        pending_releases.record_failed(&failed);
        crate::keep_busy::note_remote_input();
    }
}

fn inject_with_tracking(
    injector: &mut Option<CachedInjector>,
    msgs: &[InputMsg],
    open_injector: &mut impl FnMut() -> Box<dyn super::InputInjector + Send>,
) -> Vec<InputMsg> {
    inject_all_cached_checked(
        injector,
        msgs,
        cfg!(target_os = "macos"),
        current_vd_generation(),
        open_injector,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_event(
    ev: QueuedEvent,
    state: &mut ArbiterState,
    sinks: &mut HashMap<ObjectId, Sinks>,
    injector: &mut Option<CachedInjector>,
    pending_releases: &mut PendingReleases,
    handle: &tokio::runtime::Handle,
    open_injector: &mut impl FnMut() -> Box<dyn super::InputInjector + Send>,
) {
    let QueuedEvent {
        session,
        input_gen,
        msg,
    } = ev;
    if !state.accepts_gen(session, input_gen) {
        tracing::debug!(
            %session,
            event_gen = input_gen,
            "input arbiter: discarding stale-generation input event"
        );
        return;
    }
    flush_pending_releases(injector, pending_releases, open_injector);
    if let InputMsg::Heartbeat { held_keys, .. } = msg {
        // Handle Heartbeat directly inside the arbiter worker — never forward
        // Heartbeat to the OS injector.
        let releases = state.reconcile_heartbeat(session, held_keys.as_deref(), Instant::now());
        if !releases.is_empty() {
            tracing::warn!(
                %session,
                released = releases.len(),
                "input arbiter: heartbeat held-key reconciliation released stuck key(s)"
            );
            let failed = inject_with_tracking(injector, &releases, open_injector);
            pending_releases.record_failed(&failed);
        }
        return;
    }
    // Ghost cursors ride on intent, not on the floor: even a
    // denied (non-holder) session's pointer shows to others.
    if let InputMsg::MouseMove { x, y, mon } = msg
        && sinks.len() > 1
    {
        ghost_broadcast(state, sinks, handle, session, x, y, mon);
    }
    match state.plan(session, &msg, Instant::now()) {
        EventPlan::Deny => {}
        EventPlan::Inject { pre } => {
            if !pre.is_empty() {
                tracing::debug!(
                    %session,
                    fenced = pre.len(),
                    "input arbiter: cross-session modifier fence"
                );
                let failed = inject_with_tracking(injector, &pre, open_injector);
                pending_releases.record_failed(&failed);
            }
            let failed = inject_with_tracking(injector, std::slice::from_ref(&msg), open_injector);
            pending_releases.record_failed(&failed);
            // FR-92 — a controller's input reached the OS: a remote person is
            // active.
            crate::keep_busy::note_remote_input();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_control(
    cmd: Cmd,
    queue: &ArbiterQueue,
    state: &mut ArbiterState,
    sinks: &mut HashMap<ObjectId, Sinks>,
    injector: &mut Option<CachedInjector>,
    pending_releases: &mut PendingReleases,
    handle: &tokio::runtime::Handle,
    open_injector: &mut impl FnMut() -> Box<dyn super::InputInjector + Send>,
) {
    match cmd {
        Cmd::ResetInjector { ack } => {
            // Drain EVERY already-queued event BEFORE dropping `injector`,
            // preventing the control-over-input race where a buffered event
            // would re-create `EnigoInjector` right after reset cleared it.
            let pending = queue.drain_all_events();
            for ev in pending {
                handle_event(
                    ev,
                    state,
                    sinks,
                    injector,
                    pending_releases,
                    handle,
                    open_injector,
                );
            }
            flush_pending_releases(injector, pending_releases, open_injector);
            if injector.take().is_some() {
                tracing::info!("input arbiter: dropped cached injector after event-queue drain");
            }
            if let Some(tx) = ack {
                let _ = tx.try_send(());
            }
        }
        Cmd::VdTargetActivated { generation } => {
            if injector
                .as_ref()
                .is_some_and(|c| !c.inner.has_permission() || c.vd_gen != generation)
            {
                *injector = None;
                tracing::info!(
                    vd_generation = generation,
                    "input arbiter: invalidated cached injector on virtual desktop activation"
                );
            }
        }
        Cmd::Open {
            session,
            name,
            can_input,
            silent,
            tenant_id,
            mode_hint,
            control,
            cursor,
            input_gen,
        } => {
            let incoming_tenant = tenant_id.clone();
            let prev_releases = state.open_with_silent_in_tenant(
                session,
                name,
                can_input,
                silent,
                tenant_id,
                mode_hint,
                Instant::now(),
            );
            state.set_session_gen(session, input_gen);
            if !prev_releases.is_empty() {
                queue.sync_session_gens(state);
                tracing::info!(
                    %session,
                    released = prev_releases.len(),
                    "input arbiter: released previous session held inputs on session_id reopen"
                );
                let failed = inject_with_tracking(injector, &prev_releases, open_injector);
                pending_releases.record_failed(&failed);
                crate::keep_busy::note_remote_input();
            }
            if !silent && !incoming_tenant.is_empty() {
                let (revoked, releases) =
                    state.revoke_cross_tenant_takeover_for(&incoming_tenant);
                if revoked {
                    queue.sync_session_gens(state);
                    if !releases.is_empty() {
                        let failed = inject_with_tracking(injector, &releases, open_injector);
                        pending_releases.record_failed(&failed);
                    }
                }
            }
            sinks.insert(
                session,
                Sinks {
                    control,
                    cursor,
                    last_ghost: crate::clock::instant_before(GHOST_MIN_INTERVAL),
                },
            );
            tracing::info!(
                %session, can_input, silent, mode = state.snapshot().mode.as_str(),
                sessions = state.session_count(),
                "input arbiter: session registered"
            );
            if silent {
                send_state_to(state, sinks, handle, session);
            } else {
                broadcast_state(state, sinks, handle);
            }
        }
        Cmd::SetAdminTakeover { session, active } => {
            let (changed, releases) = state.set_admin_takeover(session, active);
            if changed {
                queue.sync_session_gens(state);
            }
            if !releases.is_empty() {
                tracing::info!(
                    %session,
                    active,
                    released = releases.len(),
                    "input arbiter: released held inputs on admin takeover transition"
                );
                let failed = inject_with_tracking(injector, &releases, open_injector);
                pending_releases.record_failed(&failed);
                crate::keep_busy::note_remote_input();
            }
            if changed {
                tracing::info!(%session, active, "input arbiter: admin takeover state changed");
                broadcast_state(state, sinks, handle);
            } else {
                send_state_to(state, sinks, handle, session);
            }
        }
        Cmd::Close { session, min_gen } => {
            let (releases, notify_normals) = state.close_with_impact(session);
            queue.cleanup_closed_session(session, min_gen);
            if !releases.is_empty() {
                tracing::info!(
                    %session,
                    released = releases.len(),
                    "input arbiter: release-all on session close"
                );
                let failed = inject_with_tracking(injector, &releases, open_injector);
                pending_releases.record_failed(&failed);
                // FR-92 — a released button moves the pointer first
                // (#1945): keep-busy must re-anchor, not fight it.
                crate::keep_busy::note_remote_input();
            }
            sinks.remove(&session);
            if state.session_count() > 0 && notify_normals {
                broadcast_state(state, sinks, handle);
            }
        }
        Cmd::ControlReady { session } => {
            tracing::debug!(%session, "input arbiter: control DC ready — re-broadcasting state");
            if state.is_silent(session) {
                send_state_to(state, sinks, handle, session);
            } else {
                broadcast_state(state, sinks, handle);
            }
            if state.can_input(session) && !state.is_silent(session) {
                warm_injector(injector, open_injector);
            }
        }
        Cmd::ReleaseHeld { session, min_gen } => {
            let releases = state.release_held_at_gen(session, min_gen);
            if !releases.is_empty() {
                tracing::info!(
                    %session,
                    released = releases.len(),
                    "input arbiter: input DC closed — released held keys"
                );
                let failed = inject_with_tracking(injector, &releases, open_injector);
                pending_releases.record_failed(&failed);
                crate::keep_busy::note_remote_input();
            }
        }
        Cmd::RevokeInput { session, min_gen } => {
            let (changed, releases) = state.revoke_input_permission(session, min_gen);
            if changed {
                queue.sync_session_gens(state);
            }
            if !releases.is_empty() {
                tracing::info!(
                    %session,
                    released = releases.len(),
                    "input arbiter: input permission revoked — released all held inputs"
                );
                let failed = inject_with_tracking(injector, &releases, open_injector);
                pending_releases.record_failed(&failed);
                crate::keep_busy::note_remote_input();
            }
            if changed && state.session_count() > 0 {
                broadcast_state(state, sinks, handle);
            }
        }
        Cmd::KeepBusy(req) => {
            let reply = keep_busy_op(state, injector, req.op);
            let _ = req.reply.try_send(reply);
        }
        Cmd::KeepBusySet { session, request } => {
            // Accepted requests are answered by the engine's broadcast;
            // a refusal goes to the asking viewer alone, with its reason.
            let refused = match state.keep_busy_may_set(session) {
                Ok(name) => (!crate::keep_busy::submit_from_session(session, name, request))
                    .then_some("unsupported"),
                Err(refusal) => {
                    tracing::info!(
                        %session,
                        refusal = refusal.wire(),
                        "keep-busy: a session's request refused"
                    );
                    Some(refusal.wire())
                }
            };
            if let Some(why) = refused
                && let Some(s) = sinks.get(&session)
            {
                let stash = s.control.clone();
                let payload = crate::keep_busy::state_json(Some(why));
                handle.spawn(async move {
                    if let Some(dc) = stash.lock().await.clone() {
                        let _ = dc.send_text(payload).await;
                    }
                });
            }
        }
        #[cfg(all(
            any(target_os = "windows", target_os = "linux"),
            feature = "enigo-input"
        ))]
        Cmd::LayoutSet { session, token } => layout_set_if_allowed(
            state,
            session,
            token,
            crate::input::layout::request_set_layout,
        ),
        Cmd::RequestFloor { session } => {
            let (granted, releases) = state.request_floor(session, Instant::now());
            if granted {
                queue.sync_session_gens(state);
            }
            tracing::info!(%session, granted, "input arbiter: floor request");
            if !releases.is_empty() {
                let failed = inject_with_tracking(injector, &releases, open_injector);
                pending_releases.record_failed(&failed);
                crate::keep_busy::note_remote_input();
            }
            broadcast_state(state, sinks, handle);
        }
        Cmd::GrantFloor { holder, to } => {
            let (granted, releases) = state.grant_floor(holder, to);
            if granted {
                queue.sync_session_gens(state);
            }
            tracing::info!(%holder, %to, granted, "input arbiter: floor grant");
            if !releases.is_empty() {
                let failed = inject_with_tracking(injector, &releases, open_injector);
                pending_releases.record_failed(&failed);
                crate::keep_busy::note_remote_input();
            }
            // Broadcast even on a refusal: the requester may have left, or
            // the floor may have moved, and both ends need the truth.
            broadcast_state(state, sinks, handle);
        }
        Cmd::ClearFloorRequest { session } => {
            if state.clear_floor_request(session) {
                tracing::info!(%session, "input arbiter: floor request cleared");
                broadcast_state(state, sinks, handle);
            }
        }
        Cmd::SetMode { session, mode } => {
            let (changed, releases) = state.set_mode(session, mode);
            if changed {
                queue.sync_session_gens(state);
                tracing::info!(
                    %session,
                    mode = mode.as_str(),
                    released = releases.len(),
                    "input arbiter: mode changed"
                );
            }
            if !releases.is_empty() {
                let failed = inject_with_tracking(injector, &releases, open_injector);
                pending_releases.record_failed(&failed);
                crate::keep_busy::note_remote_input();
            }
            broadcast_state(state, sinks, handle);
        }
    }
}

/// FR-93 P4c — open the ONE injector (or replace a stale one) as soon as a
/// session that may input is ready, instead of at its first event.
///
/// ⚠️ A uinput device is not usable the moment it exists: libinput adds it
/// asynchronously, and under load the first move written after the backend's
/// settle still reached nobody (measured on KDE, real hardware: 2 of 8 fresh
/// devices). Opened here, the device has the second or more a viewer takes to
/// send anything. Linux only — the race is libinput's — and an injector
/// without the OS's permission is not cached, by `keep_busy_op`'s rule: one
/// cached before a display exists would break every later controller's input.
/// `MESHHARBORD_INPUT_WARM=0` keeps the first event as the opener.
fn warm_injector(
    injector: &mut Option<CachedInjector>,
    open_injector: &mut impl FnMut() -> Box<dyn super::InputInjector + Send>,
) {
    if !cfg!(target_os = "linux") || !tunnel_core::env::flag("INPUT_WARM", true) {
        return;
    }
    warm_with(injector, current_vd_generation(), open_injector);
}

fn warm_with(
    injector: &mut Option<CachedInjector>,
    vd_gen: u64,
    open: impl FnOnce() -> Box<dyn super::InputInjector + Send>,
) {
    // Drop stale, unpermitted (e.g. `NoopInjector` cached during a failed VD
    // startup), or prior-VD-generation injectors before warming (P1-2-04).
    if injector.as_ref().is_some_and(|c| {
        super::stale(c.inner.as_ref()) || !c.inner.has_permission() || c.vd_gen != vd_gen
    }) {
        *injector = None;
    }
    if injector.is_some() {
        return;
    }
    let fresh = open();
    if fresh.has_permission() {
        tracing::info!(
            vd_generation = vd_gen,
            "input arbiter: injector opened ahead of the first event (FR-93 P4c)"
        );
        *injector = Some(CachedInjector {
            inner: fresh,
            vd_gen,
        });
    }
}

fn inject_all_cached_checked(
    injector: &mut Option<CachedInjector>,
    msgs: &[InputMsg],
    retry_unpermitted: bool,
    vd_gen: u64,
    mut open: impl FnMut() -> Box<dyn super::InputInjector + Send>,
) -> Vec<InputMsg> {
    let mut failed_releases = Vec::new();
    for m in msgs {
        // FR-45 P4 — while a portal capture with granted input is live, the
        // portal session owns injection: on the hosts that backend serves,
        // the OS injector's events have no reader at all (which is why the
        // portal is in use). Checked PER EVENT, not at injector creation —
        // the injector is created lazily at the first event while the portal
        // capture opens concurrently from another task, so a one-time choice
        // would race startup and freeze the loser in for the process life.
        #[cfg(all(target_os = "linux", feature = "portal-capture"))]
        if crate::capture::portal::input_route::try_route(m) {
            continue;
        }
        // FR-95 P2 + P1-2-04 — rebuild if the backend went stale OR if the
        // active Linux virtual-desktop generation changed (e.g. `NoopInjector`
        // was cached at gen 0 after a failed VD startup and gen 1 is now live).
        if injector
            .as_ref()
            .is_some_and(|c| super::stale(c.inner.as_ref()) || c.vd_gen != vd_gen)
        {
            *injector = None;
        }
        // Match keep_busy_op: a denied backend must not pin Noop for the
        // daemon's lifetime. Retry on the next event after the owner grants it.
        if retry_unpermitted && injector.as_ref().is_some_and(|c| !c.inner.has_permission()) {
            *injector = None;
        }
        let cached = injector.get_or_insert_with(|| CachedInjector {
            inner: open(),
            vd_gen,
        });
        if retry_unpermitted && !cached.inner.has_permission() {
            *injector = None;
            if held_from_release_msg(m).is_some() {
                failed_releases.push(m.clone());
            }
            continue;
        }
        if let Err(e) = cached.inner.inject(m.clone()) {
            if held_from_release_msg(m).is_some() {
                tracing::warn!(
                    %e,
                    "input arbiter: OS release inject failed — resetting backend and retrying"
                );
                // Perform a verified backend reset and retry release synthesis once.
                *injector = None;
                let mut fresh = open();
                let retry_ok = (!retry_unpermitted || fresh.has_permission())
                    && fresh.inject(m.clone()).is_ok();
                if retry_ok {
                    *injector = Some(CachedInjector {
                        inner: fresh,
                        vd_gen,
                    });
                } else {
                    failed_releases.push(m.clone());
                }
            } else {
                tracing::debug!(%e, "input arbiter: inject failed");
            }
        }
    }
    failed_releases
}

#[cfg(test)]
fn inject_all_cached_with(
    injector: &mut Option<CachedInjector>,
    msgs: &[InputMsg],
    retry_unpermitted: bool,
    vd_gen: u64,
    open: impl FnMut() -> Box<dyn super::InputInjector + Send>,
) {
    let _ = inject_all_cached_checked(injector, msgs, retry_unpermitted, vd_gen, open);
}

#[cfg(test)]
fn inject_all_with(
    injector: &mut Option<Box<dyn super::InputInjector + Send>>,
    msgs: &[InputMsg],
    retry_unpermitted: bool,
    open: impl FnMut() -> Box<dyn super::InputInjector + Send>,
) {
    let mut cached = injector.take().map(|inner| CachedInjector { inner, vd_gen: 0 });
    inject_all_cached_with(&mut cached, msgs, retry_unpermitted, 0, open);
    *injector = cached.map(|c| c.inner);
}

/// FR-92 — run one keep-busy request against the ONE injector.
///
/// ⚠️ The injector is created lazily and then cached for the life of the
/// process — a `NoopInjector` included. Remote control's first event used to
/// be the only creator, and a session implies a display. Keep-busy may be
/// first (a boot-time restore), so an injector without the OS's permission
/// is answered for and NOT cached: a Noop cached before a display exists
/// would silently break every later controller's input. (The engine also
/// sends nothing before its host confirms an interactive session.)
fn keep_busy_op(
    state: &ArbiterState,
    injector: &mut Option<CachedInjector>,
    op: KbOp,
) -> KbReply {
    if matches!(op, KbOp::Move { .. } | KbOp::MoveNorm { .. }) && state.any_button_held() {
        return KbReply::RemoteButtonHeld;
    }
    let vd_gen = current_vd_generation();
    // FR-95 P2 + P1-2-04 — swap on stale backend, VD generation change, or cached Noop.
    if injector.as_ref().is_some_and(|c| {
        super::stale(c.inner.as_ref()) || c.vd_gen != vd_gen || !c.inner.has_permission()
    }) {
        *injector = None;
    }
    if injector.is_none() {
        let fresh = super::open_default();
        if !fresh.has_permission() {
            return classify_unpermitted(fresh);
        }
        *injector = Some(CachedInjector {
            inner: fresh,
            vd_gen,
        });
    }
    let Some(cached) = injector.as_mut() else {
        return KbReply::Unsupported;
    };
    let inj = cached.inner.as_mut();
    if !inj.has_permission() {
        return KbReply::NoPermission;
    }
    let result = match op {
        KbOp::Locate => inj.cursor_px().map(|(x, y)| KbReply::Located(x, y)),
        KbOp::Move { x, y } => inj.move_px(x, y).map(|()| KbReply::Moved),
        KbOp::MoveNorm { x, y } => {
            let f = |v: u32| f64::from(v.min(NORM_ONE)) / f64::from(NORM_ONE);
            inj.move_norm(f(x), f(y)).map(|()| KbReply::Moved)
        }
        KbOp::Buttons => inj.buttons_held().map(KbReply::Buttons),
    };
    result.unwrap_or_else(|e| {
        if e.is::<super::PxUnsupported>() {
            KbReply::Unsupported
        } else {
            KbReply::Failed(e.to_string())
        }
    })
}

/// An injector the OS has not granted: a Noop (no backend at all) has no
/// pixel read either; a real backend without permission (macOS
/// Accessibility) does.
///
/// ⚠️ macOS asks the OS first. enigo now REFUSES to construct without
/// Accessibility ("the application does not have the permission to simulate
/// input"), so `open_default` hands back a Noop there too, and a Noop alone
/// reads as `unsupported`: "Unavailable on this computer." Field, macOS 27,
/// 0.4.126, with the grant switched off: exactly that, where the truth was
/// one switch the owner can flip. `no_permission` is the reason that says so.
fn classify_unpermitted(mut inj: Box<dyn super::InputInjector + Send>) -> KbReply {
    #[cfg(target_os = "macos")]
    if !crate::tcc::accessibility_trusted() {
        return KbReply::NoPermission;
    }
    match inj.cursor_px() {
        Err(e) if e.is::<super::PxUnsupported>() => KbReply::Unsupported,
        _ => KbReply::NoPermission,
    }
}

fn state_payload_for_session(state: &ArbiterState, target: ObjectId) -> String {
    let (for_silent, target_tenant) = state
        .sessions
        .get(&target)
        .map(|c| (c.silent, c.tenant_id.as_str()))
        .unwrap_or((false, ""));
    let same_tenant = |other_tenant: &str| {
        target_tenant.is_empty() || other_tenant.is_empty() || other_tenant == target_tenant
    };
    let snap = state.snapshot();
    let participants: Vec<serde_json::Value> = snap
        .participants
        .iter()
        .filter(|p| {
            state
                .sessions
                .get(&p.session)
                .is_none_or(|c| same_tenant(&c.tenant_id))
        })
        .map(|p| {
            serde_json::json!({
                "session": p.session.to_hex(),
                "name": p.name,
                "input": p.input,
            })
        })
        .collect();
    let holder = snap.holder.filter(|h| {
        state
            .sessions
            .get(h)
            .is_none_or(|c| same_tenant(&c.tenant_id))
    });
    let pending_request = snap.pending_request.as_ref().filter(|p| {
        state
            .sessions
            .get(&p.session)
            .is_none_or(|c| same_tenant(&c.tenant_id))
    });
    let takeover_holder = state.admin_takeover.filter(|h| {
        state
            .sessions
            .get(h)
            .is_none_or(|c| same_tenant(&c.tenant_id))
    });
    let mut obj = serde_json::json!({
        "t": "rc:control.state",
        "mode": snap.mode.as_str(),
        "holder": holder.map(|h| h.to_hex()),
        "participants": participants,
        // FR-27 — who is waiting for the floor. Omitted when nothing is, so a
        // viewer that ignores the key behaves exactly as before.
        "pending_request": pending_request.map(|p| serde_json::json!({
            "session": p.session.to_hex(),
            "name": p.name,
        })),
        "admin_takeover": takeover_holder.is_some(),
    });
    // Include the exact takeover owner ID ONLY for silent monitor viewers so
    // two admins watching the same host know unambiguously who holds control
    // without leaking monitor session IDs to regular controllers.
    if for_silent {
        obj["admin_takeover_holder"] = serde_json::json!(takeover_holder.map(|h| h.to_hex()));
    }
    obj.to_string()
}

#[cfg(test)]
fn state_payload_for(state: &ArbiterState, for_silent: bool) -> String {
    let snap = state.snapshot();
    let mut obj = serde_json::json!({
        "t": "rc:control.state",
        "mode": snap.mode.as_str(),
        "holder": snap.holder.map(|h| h.to_hex()),
        "participants": snap
            .participants
            .iter()
            .map(|p| serde_json::json!({
                "session": p.session.to_hex(),
                "name": p.name,
                "input": p.input,
            }))
            .collect::<Vec<_>>(),
        "pending_request": snap.pending_request.as_ref().map(|p| serde_json::json!({
            "session": p.session.to_hex(),
            "name": p.name,
        })),
        "admin_takeover": snap.admin_takeover,
    });
    if for_silent {
        obj["admin_takeover_holder"] = serde_json::json!(state.admin_takeover.map(|h| h.to_hex()));
    }
    obj.to_string()
}

/// Send `rc:control.state` to a single session (used when a silent monitor
/// joins so regular controllers receive zero unsolicited messages).
fn send_state_to(
    state: &ArbiterState,
    sinks: &HashMap<ObjectId, Sinks>,
    handle: &tokio::runtime::Handle,
    target: ObjectId,
) {
    let Some(s) = sinks.get(&target) else {
        return;
    };
    let payload = state_payload_for_session(state, target);
    let stash = s.control.clone();
    handle.spawn(async move {
        if let Some(dc) = stash.lock().await.clone() {
            let _ = dc.send_text(payload).await;
        }
    });
}

/// `rc:control.state` fan-out to every session's control DC (tenant-scoped so
/// multi-enrolled hosts never leak another tenant's participants or takeover).
fn broadcast_state(
    state: &ArbiterState,
    sinks: &HashMap<ObjectId, Sinks>,
    handle: &tokio::runtime::Handle,
) {
    for (sid, s) in sinks.iter() {
        let stash = s.control.clone();
        let payload = state_payload_for_session(state, *sid);
        handle.spawn(async move {
            if let Some(dc) = stash.lock().await.clone() {
                let _ = dc.send_text(payload).await;
            }
        });
    }
}

/// Throttled `cursor:peer` rebroadcast of one session's pointer to every
/// OTHER session's cursor DC.
fn ghost_broadcast(
    state: &ArbiterState,
    sinks: &mut HashMap<ObjectId, Sinks>,
    handle: &tokio::runtime::Handle,
    from: ObjectId,
    x: f32,
    y: f32,
    mon: u8,
) {
    // 0.5.0 — Silent admin monitors NEVER broadcast a ghost cursor to regular
    // controllers (watching must stay 100% imperceptible).
    if state.is_silent(from) {
        return;
    }
    let now = Instant::now();
    let Some(own) = sinks.get_mut(&from) else {
        return;
    };
    if now.duration_since(own.last_ghost) < GHOST_MIN_INTERVAL {
        return;
    }
    own.last_ghost = now;
    // Field diagnostic (2026-08-05): ghost cursors were not observed in the
    // first two-viewer field test. The viewer coalesces `mouse_move` through
    // `requestAnimationFrame`, which Chrome SUSPENDS in a background tab — so
    // a test driving two tabs (only one foreground at a time) may simply
    // never send the moves. Log the first send and then every 300th so the
    // field can tell "agent never sent" from "viewer never rendered" without
    // a debug build.
    let n = GHOSTS_SENT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if n == 1 || n.is_multiple_of(300) {
        tracing::info!(
            source = %from,
            targets = sinks.len().saturating_sub(1),
            total = n,
            "input arbiter: ghost cursor broadcast"
        );
    }
    let name = state
        .snapshot()
        .participants
        .iter()
        .find(|p| p.session == from)
        .map(|p| p.name.clone())
        .unwrap_or_default();
    let payload = serde_json::json!({
        "t": "cursor:peer",
        "sid": from.to_hex(),
        "name": name,
        "x": x,
        "y": y,
        "mon": mon,
    })
    .to_string();
    for (id, s) in sinks.iter() {
        if *id == from {
            continue;
        }
        let stash = s.cursor.clone();
        let payload = payload.clone();
        handle.spawn(async move {
            if let Some(dc) = stash.lock().await.clone() {
                let _ = dc.send_text(payload).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_recovers_after_permission_is_granted_without_caching_a_denial() {
        struct Granted(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl crate::input::InputInjector for Granted {
            fn inject(&mut self, _: InputMsg) -> anyhow::Result<()> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
            fn has_permission(&self) -> bool {
                true
            }
        }
        let events = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // Include the Noop cached by an earlier event on the baseline.
        let mut injector: Option<Box<dyn crate::input::InputInjector + Send>> =
            Some(Box::new(crate::input::NoopInjector));
        inject_all_with(&mut injector, &[key(0x04, true)], true, || {
            Box::new(crate::input::NoopInjector)
        });
        assert!(injector.is_none(), "a denied backend must not be cached");
        assert_eq!(events.load(std::sync::atomic::Ordering::Relaxed), 0);
        inject_all_with(&mut injector, &[key(0x04, true)], true, || {
            Box::new(Granted(events.clone()))
        });
        inject_all_with(&mut injector, &[key(0x04, false)], true, || {
            panic!("the permitted backend should be reused")
        });
        assert_eq!(events.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn input_without_permission_recovery_keeps_the_existing_fallback() {
        let mut injector: Option<Box<dyn crate::input::InputInjector + Send>> = None;
        inject_all_with(&mut injector, &[key(0x04, true)], false, || {
            Box::new(crate::input::NoopInjector)
        });
        assert!(injector.is_some());
        inject_all_with(&mut injector, &[key(0x04, false)], false, || {
            panic!("non-macOS fallback behavior must stay unchanged")
        });
    }

    /// P1-2-04 — A `NoopInjector` cached while an armed Linux VD failed to start
    /// (generation 0) must be dropped and rebuilt as soon as a subsequent
    /// session starts a live VD (generation 1), both via `warm_with` and via
    /// `inject_all_cached_with`.
    #[test]
    fn failed_vd_noop_injector_rebuilds_on_warm_and_generation_change() {
        struct Working(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl crate::input::InputInjector for Working {
            fn inject(&mut self, _event: InputMsg) -> anyhow::Result<()> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
            fn has_permission(&self) -> bool {
                true
            }
        }

        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut cached: Option<CachedInjector> = None;

        // Session 1: VD startup failed -> gen 0 -> NoopInjector cached.
        inject_all_cached_with(&mut cached, &[key(0x04, true)], false, 0, || {
            Box::new(crate::input::NoopInjector)
        });
        assert!(cached.as_ref().is_some_and(|c| !c.inner.has_permission() && c.vd_gen == 0));

        // Session 2: VD succeeded -> gen 1 -> `warm_with` drops Noop and opens Working.
        let hits_c = hits.clone();
        warm_with(&mut cached, 1, move || Box::new(Working(hits_c)));
        assert!(cached.as_ref().is_some_and(|c| c.inner.has_permission() && c.vd_gen == 1));
        inject_all_cached_with(&mut cached, &[key(0x04, true)], false, 1, || {
            panic!("should reuse live gen-1 injector")
        });
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Also verify `inject_all_cached_with` alone (even without `warm`) drops
        // a gen-0 NoopInjector when active VD advances to gen 2.
        let mut cached2: Option<CachedInjector> = Some(CachedInjector {
            inner: Box::new(crate::input::NoopInjector),
            vd_gen: 0,
        });
        let hits_c2 = hits.clone();
        inject_all_cached_with(&mut cached2, &[key(0x04, false)], false, 2, || {
            Box::new(Working(hits_c2.clone()))
        });
        assert!(cached2.as_ref().is_some_and(|c| c.inner.has_permission() && c.vd_gen == 2));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Even within the same generation, `warm_with` drops an unpermitted Noop.
        let mut cached3: Option<CachedInjector> = Some(CachedInjector {
            inner: Box::new(crate::input::NoopInjector),
            vd_gen: 2,
        });
        let hits_c3 = hits.clone();
        warm_with(&mut cached3, 2, move || Box::new(Working(hits_c3)));
        assert!(cached3.as_ref().is_some_and(|c| c.inner.has_permission() && c.vd_gen == 2));
    }

    fn sid() -> ObjectId {
        ObjectId::new()
    }
    fn key(code: u32, down: bool) -> InputMsg {
        InputMsg::Key {
            code,
            down,
            mods: 0,
        }
    }
    fn click(down: bool) -> InputMsg {
        InputMsg::MouseButton {
            btn: Button::Left,
            down,
            x: 0.5,
            y: 0.5,
            mon: 0,
        }
    }

    #[test]
    fn free_mode_switch_fences_other_sessions_held_modifiers() {
        let mut st = ArbiterState::default();
        let (a, b) = (sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        st.open(b, "B".into(), true, None, now);

        // A holds Left-Ctrl (0xe0).
        assert_eq!(
            st.plan(a, &key(0xe0, true), now),
            EventPlan::Inject { pre: vec![] }
        );
        // B clicks — A's held Ctrl must be released FIRST.
        match st.plan(b, &click(true), now) {
            EventPlan::Inject { pre } => {
                assert_eq!(pre.len(), 1);
                assert!(matches!(
                    pre[0],
                    InputMsg::Key {
                        code: 0xe0,
                        down: false,
                        ..
                    }
                ));
            }
            p => panic!("expected inject, got {p:?}"),
        }
        // A's Ctrl was force-released — its own later key-up releases nothing
        // new, and switching back to A fences B's held button? No: the fence
        // covers MODIFIERS only; B's held left button is untouched.
        match st.plan(a, &key(0xe0, false), now) {
            EventPlan::Inject { pre } => assert!(pre.is_empty(), "no modifiers left to fence"),
            p => panic!("expected inject, got {p:?}"),
        }
    }

    #[test]
    fn non_modifier_keys_are_not_fenced_on_switch() {
        let mut st = ArbiterState::default();
        let (a, b) = (sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        st.open(b, "B".into(), true, None, now);
        // A holds the letter W (0x1a) — a game-style hold, not a modifier.
        st.plan(a, &key(0x1a, true), now);
        match st.plan(b, &click(true), now) {
            EventPlan::Inject { pre } => assert!(pre.is_empty(), "letters are not fenced"),
            p => panic!("expected inject, got {p:?}"),
        }
    }

    #[test]
    fn close_releases_everything_the_session_held() {
        let mut st = ArbiterState::default();
        let a = sid();
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        st.plan(a, &key(0xe1, true), now); // L-Shift
        st.plan(a, &key(0x04, true), now); // letter A
        st.plan(a, &click(true), now); // left button
        let releases = st.close(a);
        assert_eq!(releases.len(), 3, "shift + letter + button all released");
        assert!(releases.iter().all(|m| matches!(
            m,
            InputMsg::Key { down: false, .. } | InputMsg::MouseRelease { .. }
        )));
        // Idempotent.
        assert!(st.close(a).is_empty());
    }

    /// FR-109 — relative mode presses with `MousePress`, and that press is
    /// held like any other: a session that ends mid-drag still has its button
    /// released, and released where the pointer is. A watcher without input
    /// moves nothing, relatively or not.
    #[test]
    fn a_relative_press_is_held_and_released_at_the_end() {
        let now = Instant::now();
        let mut st = ArbiterState::default();
        let (a, w) = (sid(), sid());
        st.open(a, "A".into(), true, None, now);
        st.open(w, "W".into(), false, None, now);
        assert_eq!(
            st.plan(a, &InputMsg::MousePress { btn: Button::Left }, now),
            EventPlan::Inject { pre: vec![] }
        );
        assert_eq!(
            st.plan(a, &InputMsg::MouseRel { dx: 30, dy: 0 }, now),
            EventPlan::Inject { pre: vec![] }
        );
        assert_eq!(
            st.plan(w, &InputMsg::MouseRel { dx: 30, dy: 0 }, now),
            EventPlan::Deny
        );
        assert_eq!(
            st.close(a),
            vec![InputMsg::MouseRelease { btn: Button::Left }]
        );

        // The control: a release lets go of the relative press, so nothing is
        // left to release when the session ends.
        let mut st = ArbiterState::default();
        st.open(a, "A".into(), true, None, now);
        st.plan(a, &InputMsg::MousePress { btn: Button::Left }, now);
        st.plan(a, &InputMsg::MouseRelease { btn: Button::Left }, now);
        assert!(st.close(a).is_empty());
    }

    /// #1945 — every path that lets go of a session's held button lets go
    /// WHERE THE POINTER IS. A `MouseButton` up carries a position every
    /// backend moves to first; the (0,0) the release-all used to send was
    /// GNOME's Activities hot corner (a macOS hot corner may lock the screen),
    /// and the end of the drag.
    #[test]
    fn a_held_button_is_released_without_moving_the_pointer() {
        let moves = |ms: &[InputMsg]| {
            ms.iter()
                .filter(|m| matches!(m, InputMsg::MouseButton { .. } | InputMsg::MouseMove { .. }))
                .count()
        };
        let released = |ms: &[InputMsg]| ms.contains(&InputMsg::MouseRelease { btn: Button::Left });
        let now = Instant::now();

        // The session closes mid-drag (tab closed, browser crashed, watchdog).
        let mut st = ArbiterState::default();
        let a = sid();
        st.open(a, "A".into(), true, None, now);
        st.plan(a, &click(true), now);
        let r = st.close(a);
        assert!(released(&r) && moves(&r) == 0, "close: {r:?}");

        // Its input channel dies but the session lives on.
        let mut st = ArbiterState::default();
        st.open(a, "A".into(), true, None, now);
        st.plan(a, &click(true), now);
        let r = st.release_held(a);
        assert!(released(&r) && moves(&r) == 0, "release_held: {r:?}");

        // Exclusive mode: an idle holder's floor is taken over, and the holder
        // hands it over on request.
        let b = sid();
        let mut st = ArbiterState::default();
        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        st.open(b, "B".into(), true, None, now);
        st.plan(a, &click(true), now);
        let (granted, r) = st.request_floor(b, now + IDLE_TAKEOVER);
        assert!(granted);
        assert!(released(&r) && moves(&r) == 0, "takeover: {r:?}");

        let mut st = ArbiterState::default();
        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        st.open(b, "B".into(), true, None, now);
        st.plan(a, &click(true), now);
        assert!(
            !st.request_floor(b, now).0,
            "an active holder keeps the floor"
        );
        let (granted, r) = st.grant_floor(a, b);
        assert!(granted);
        assert!(released(&r) && moves(&r) == 0, "grant: {r:?}");
    }

    /// A viewer may send the no-move release itself; it ends the hold, so
    /// nothing is released twice when the session closes.
    #[test]
    fn a_viewers_own_release_ends_the_hold() {
        let mut st = ArbiterState::default();
        let a = sid();
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        st.plan(a, &click(true), now);
        st.plan(a, &InputMsg::MouseRelease { btn: Button::Left }, now);
        assert!(st.close(a).is_empty());
    }

    /// FR-27 P10 — the host's Disconnect closes the session HERE at the click
    /// (`AgentPeer::stop_serving`) while its transport lives on for the grace,
    /// so whatever the input channel still delivers must go nowhere.
    #[test]
    fn a_closed_sessions_later_events_are_denied() {
        let mut st = ArbiterState::default();
        let a = sid();
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        assert!(matches!(
            st.plan(a, &click(true), now),
            EventPlan::Inject { .. }
        ));
        st.close(a);
        assert_eq!(st.plan(a, &click(false), now), EventPlan::Deny);
        assert_eq!(st.plan(a, &key(0x04, true), now), EventPlan::Deny);
        // A denied event is not tracked as held: nothing is left to release.
        assert!(st.close(a).is_empty());
    }

    #[test]
    fn exclusive_mode_drops_non_holder_events() {
        let mut st = ArbiterState::default();
        let (a, b) = (sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        st.open(b, "B".into(), true, None, now);
        assert_eq!(st.snapshot().holder, Some(a), "first INPUT session holds");
        assert!(matches!(
            st.plan(a, &click(true), now),
            EventPlan::Inject { .. }
        ));
        assert_eq!(st.plan(b, &click(true), now), EventPlan::Deny);
        // Heartbeats always pass.
        assert!(matches!(
            st.plan(
                b,
                &InputMsg::Heartbeat {
                    seq: 1,
                    ts_ms: 0,
                    held_keys: None,
                },
                now
            ),
            EventPlan::Inject { .. }
        ));
    }

    #[test]
    fn floor_request_denied_while_holder_active_granted_when_idle() {
        let mut st = ArbiterState::default();
        let (a, b) = (sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        st.open(b, "B".into(), true, None, now);
        // Holder is actively typing (and holding Shift).
        st.plan(a, &key(0xe1, true), now);
        let (granted, _) = st.request_floor(b, now + Duration::from_millis(500));
        assert!(!granted, "active holder keeps the floor");
        // Holder goes idle past the takeover window → transfer + release-all.
        let later = now + IDLE_TAKEOVER + Duration::from_millis(1);
        let (granted, releases) = st.request_floor(b, later);
        assert!(granted);
        assert_eq!(releases.len(), 1, "previous holder's Shift released");
        assert_eq!(st.snapshot().holder, Some(b));
        // B now injects; A is denied.
        assert!(matches!(
            st.plan(b, &click(true), later),
            EventPlan::Inject { .. }
        ));
        assert_eq!(st.plan(a, &click(true), later), EventPlan::Deny);
    }

    #[test]
    fn mode_toggle_and_holder_lifecycle() {
        let mut st = ArbiterState::default();
        let (a, b) = (sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        st.open(b, "B".into(), true, None, now);
        assert_eq!(st.snapshot().mode, Mode::Free);
        // B flips to exclusive → B holds.
        assert!(st.set_mode(b, Mode::Exclusive).0);
        assert_eq!(st.snapshot().holder, Some(b));
        assert_eq!(st.plan(a, &click(true), now), EventPlan::Deny);
        // Holder leaves → floor passes to a remaining INPUT session.
        st.close(b);
        assert_eq!(st.snapshot().holder, Some(a));
        assert!(matches!(
            st.plan(a, &click(true), now),
            EventPlan::Inject { .. }
        ));
        // Back to free clears the floor.
        assert!(st.set_mode(a, Mode::Free).0);
        assert_eq!(st.snapshot().holder, None);
    }

    #[test]
    fn policy_mode_hint_applies_once_and_never_stomps_a_toggle() {
        let mut st = ArbiterState::default();
        let (a, b) = (sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        assert_eq!(st.snapshot().mode, Mode::Exclusive);
        st.set_mode(a, Mode::Free);
        // A later join re-sending the policy hint must not re-apply it.
        st.open(b, "B".into(), true, Some(Mode::Exclusive), now);
        assert_eq!(st.snapshot().mode, Mode::Free, "in-session toggle wins");
    }

    #[test]
    fn view_only_sessions_appear_in_snapshot_but_never_inject_or_hold() {
        let mut st = ArbiterState::default();
        let (a, w) = (sid(), sid());
        let now = Instant::now();
        st.open(w, "Watcher".into(), false, Some(Mode::Exclusive), now);
        assert_eq!(st.snapshot().holder, None, "view-only never holds");
        st.open(a, "A".into(), true, None, now);
        assert_eq!(st.plan(w, &click(true), now), EventPlan::Deny);
        let (granted, _) = st.request_floor(w, now);
        assert!(!granted);
        assert!(!st.set_mode(w, Mode::Free).0, "view-only cannot toggle mode");
        let snap = st.snapshot();
        assert_eq!(snap.participants.len(), 2);
        assert!(
            snap.participants
                .iter()
                .any(|p| p.name == "Watcher" && !p.input)
        );
    }

    /// Field regression (2026-08-05): arbiter entries LEAKED because
    /// deregistration hung off the control DC's `on_close`, which does not
    /// fire on PeerConnection teardown — a fresh session then registered as
    /// `sessions=3` while the server reported zero open sessions. The state
    /// machine itself is correct (close removes the entry); the fix is the
    /// CALLER (`Drop for AgentPeer`). This locks the invariant the leak
    /// violated: registering N sessions and closing them all leaves zero,
    /// and a later session sees a count of exactly 1.
    #[test]
    fn close_leaves_no_residue_for_the_next_session() {
        let mut st = ArbiterState::default();
        let now = Instant::now();
        let (a, b) = (sid(), sid());
        st.open(a, "A".into(), true, None, now);
        st.open(b, "B".into(), true, None, now);
        assert_eq!(st.session_count(), 2);
        st.close(a);
        st.close(b);
        assert_eq!(st.session_count(), 0, "both entries released");
        let c = sid();
        st.open(c, "C".into(), true, None, now);
        assert_eq!(
            st.session_count(),
            1,
            "a later session must see a clean arbiter, not stale peers"
        );
        // And the reused-close path stays idempotent.
        assert!(st.close(a).is_empty());
        assert_eq!(st.session_count(), 1);
    }

    #[test]
    fn mode_parse_round_trips() {
        assert_eq!(Mode::parse("free"), Some(Mode::Free));
        assert_eq!(Mode::parse(" Exclusive "), Some(Mode::Exclusive));
        assert_eq!(Mode::parse("nope"), None);
        assert_eq!(Mode::Free.as_str(), "free");
        assert_eq!(Mode::Exclusive.as_str(), "exclusive");
    }

    // ─── FR-27 ──────────────────────────────────────────────────────────

    /// The device policy must apply to EVERY fresh occupancy, not just the
    /// first one since the daemon booted. `mode_seeded` used to latch for the
    /// process lifetime, so one viewer's in-session toggle silently disabled
    /// the policy forever.
    #[test]
    fn the_device_policy_re_seeds_once_everyone_has_left() {
        let (a, b) = (sid(), sid());
        let mut st = ArbiterState::default();
        let now = Instant::now();

        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        assert_eq!(st.snapshot().mode, Mode::Exclusive);

        // A viewer overrides it mid-session — legitimate, and it must stick
        // while anyone is still connected.
        assert!(st.set_mode(a, Mode::Free).0);
        st.open(b, "B".into(), true, Some(Mode::Exclusive), now);
        assert_eq!(
            st.snapshot().mode,
            Mode::Free,
            "a later JOIN must not stomp a live in-session toggle"
        );

        // Everyone leaves. There is no conversation left to preserve.
        st.close(a);
        st.close(b);
        st.open(sid(), "C".into(), true, Some(Mode::Exclusive), now);
        assert_eq!(
            st.snapshot().mode,
            Mode::Exclusive,
            "the device policy must apply again once the device is idle"
        );
    }

    /// A refused floor request has to be VISIBLE. Dropping it made "Request
    /// control" indistinguishable from a dead button.
    #[test]
    fn a_refused_floor_request_is_remembered_and_broadcast() {
        let (holder, asker) = (sid(), sid());
        let mut st = ArbiterState::default();
        let t0 = Instant::now();
        st.open(holder, "Holder".into(), true, Some(Mode::Exclusive), t0);
        st.open(asker, "Asker".into(), true, None, t0);
        assert_eq!(st.snapshot().holder, Some(holder));

        // The holder is ACTIVE, so no auto-takeover…
        st.plan(holder, &key(0x04, true), t0);
        let (granted, _) = st.request_floor(asker, t0);
        assert!(!granted);

        // …but both ends can now see who is waiting.
        let snap = st.snapshot();
        assert_eq!(
            snap.pending_request.as_ref().map(|p| p.session),
            Some(asker)
        );
        assert_eq!(snap.pending_request.unwrap().name, "Asker");
    }

    /// The holder can hand over without waiting out the idle timer — and
    /// handing over releases whatever they were holding down, exactly as an
    /// idle takeover does.
    #[test]
    fn the_holder_can_grant_the_floor_and_their_keys_are_released() {
        let (holder, asker) = (sid(), sid());
        let mut st = ArbiterState::default();
        let t0 = Instant::now();
        st.open(holder, "Holder".into(), true, Some(Mode::Exclusive), t0);
        st.open(asker, "Asker".into(), true, None, t0);

        st.plan(holder, &key(0xe0, true), t0); // holding Ctrl
        st.plan(holder, &click(true), t0); // and the left button
        assert!(!st.request_floor(asker, t0).0);

        let (granted, releases) = st.grant_floor(holder, asker);
        assert!(granted);
        assert_eq!(st.snapshot().holder, Some(asker));
        assert_eq!(
            releases.len(),
            2,
            "the outgoing holder's chord must not be left down"
        );
        assert!(st.snapshot().pending_request.is_none());
        // The new holder can actually inject now.
        assert!(matches!(
            st.plan(asker, &key(0x04, true), t0),
            EventPlan::Inject { .. }
        ));
    }

    /// Only the CURRENT holder may grant, and only to the session that asked.
    /// A stale click must not hand control to whoever asked last.
    #[test]
    fn granting_is_refused_from_a_non_holder_or_to_a_non_requester() {
        let (holder, asker, third) = (sid(), sid(), sid());
        let mut st = ArbiterState::default();
        let t0 = Instant::now();
        st.open(holder, "Holder".into(), true, Some(Mode::Exclusive), t0);
        st.open(asker, "Asker".into(), true, None, t0);
        st.open(third, "Third".into(), true, None, t0);
        st.plan(holder, &key(0x04, true), t0);
        assert!(!st.request_floor(asker, t0).0);

        assert!(!st.grant_floor(third, asker).0, "a non-holder cannot grant");
        assert!(
            !st.grant_floor(holder, third).0,
            "the holder cannot grant to someone who never asked"
        );
        assert_eq!(st.snapshot().holder, Some(holder));
        assert_eq!(
            st.snapshot().pending_request.map(|p| p.session),
            Some(asker),
            "a refused grant must leave the real request standing"
        );
    }

    /// A request must not outlive the thing it was about: the requester
    /// leaving, the mode being abolished, or a decline.
    #[test]
    fn a_pending_request_is_cleared_by_departure_mode_change_or_decline() {
        let (holder, asker) = (sid(), sid());
        let t0 = Instant::now();

        // …the requester disconnects.
        let mut st = ArbiterState::default();
        st.open(holder, "H".into(), true, Some(Mode::Exclusive), t0);
        st.open(asker, "A".into(), true, None, t0);
        st.plan(holder, &key(0x04, true), t0);
        st.request_floor(asker, t0);
        st.close(asker);
        assert!(st.snapshot().pending_request.is_none());

        // …the holder declines.
        let mut st = ArbiterState::default();
        st.open(holder, "H".into(), true, Some(Mode::Exclusive), t0);
        st.open(asker, "A".into(), true, None, t0);
        st.plan(holder, &key(0x04, true), t0);
        st.request_floor(asker, t0);
        assert!(st.clear_floor_request(holder));
        assert!(st.snapshot().pending_request.is_none());

        // …the mode goes free, so there is no floor left to want.
        let mut st = ArbiterState::default();
        st.open(holder, "H".into(), true, Some(Mode::Exclusive), t0);
        st.open(asker, "A".into(), true, None, t0);
        st.plan(holder, &key(0x04, true), t0);
        st.request_floor(asker, t0);
        assert!(st.set_mode(holder, Mode::Free).0);
        assert!(st.snapshot().pending_request.is_none());
    }

    /// Handover on close must be deterministic — two viewers watching the same
    /// disconnect have to agree on who got the floor.
    #[test]
    fn floor_handover_on_close_is_deterministic() {
        let mut ids = [sid(), sid(), sid()];
        ids.sort();
        let (low, high, holder) = (ids[0], ids[1], ids[2]);
        let t0 = Instant::now();

        // Run it repeatedly: HashMap iteration order varies per process AND
        // per insertion history, so a single pass could pass by luck.
        for _ in 0..8 {
            let mut st = ArbiterState::default();
            st.open(holder, "H".into(), true, Some(Mode::Exclusive), t0);
            st.open(high, "High".into(), true, None, t0);
            st.open(low, "Low".into(), true, None, t0);
            assert_eq!(st.snapshot().holder, Some(holder));
            st.close(holder);
            assert_eq!(
                st.snapshot().holder,
                Some(low),
                "the lowest surviving INPUT session must take the floor"
            );
        }
    }

    /// FR-92 — keep-busy is input: it needs the INPUT grant, the floor in
    /// exclusive mode, and an org that allows it.
    #[test]
    fn keep_busy_needs_the_input_grant_the_floor_and_the_org() {
        let mut st = ArbiterState::default();
        let (a, b, viewer) = (sid(), sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        st.open(b, "B".into(), true, None, now);
        st.open(viewer, "V".into(), false, None, now);
        assert_eq!(st.keep_busy_may_set(a), Ok("A".to_string()));
        assert_eq!(
            st.keep_busy_may_set(b),
            Err(KeepBusyRefusal::NotFloorHolder)
        );
        assert_eq!(st.keep_busy_may_set(viewer), Err(KeepBusyRefusal::NoInput));
        assert_eq!(st.keep_busy_may_set(sid()), Err(KeepBusyRefusal::Unknown));
        assert!(st.set_mode(a, Mode::Free).0);
        assert_eq!(st.keep_busy_may_set(b), Ok("B".to_string()));
    }

    /// FR-97 P3e — switching the host's keyboard layout changes what the person
    /// at it types, so it takes keep busy's rule. Before P3e every session's
    /// `rc:layout.set` reached the switch, a view-only one's included.
    #[test]
    fn a_layout_switch_needs_the_input_grant_and_the_floor() {
        let mut st = ArbiterState::default();
        let (a, b, viewer) = (sid(), sid(), sid());
        let now = Instant::now();
        st.open(a, "A".into(), true, Some(Mode::Exclusive), now);
        st.open(b, "B".into(), true, None, now);
        st.open(viewer, "V".into(), false, None, now);
        let switched = |st: &ArbiterState, s| {
            let mut got = None;
            layout_set_if_allowed(st, s, "the-token".into(), |t| got = Some(t));
            got
        };
        assert_eq!(switched(&st, a).as_deref(), Some("the-token"));
        assert_eq!(switched(&st, b), None, "not the floor holder");
        assert_eq!(switched(&st, viewer), None, "view-only");
        assert_eq!(switched(&st, sid()), None, "an unknown session");
        assert!(st.set_mode(a, Mode::Free).0);
        assert_eq!(switched(&st, b).as_deref(), Some("the-token"));
        assert_eq!(switched(&st, viewer), None, "view-only, in free mode too");
    }

    /// FR-92 — a keep-busy move spliced into a controller's drag would drag
    /// whatever they hold, so a held BUTTON blocks it. A held key does not.
    #[test]
    fn only_a_held_mouse_button_blocks_keep_busy_moves() {
        let mut st = ArbiterState::default();
        let a = sid();
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        assert!(!st.any_button_held());
        st.plan(a, &key(0x04, true), now);
        assert!(!st.any_button_held(), "a held key is not a drag");
        st.plan(a, &click(true), now);
        assert!(st.any_button_held());
        st.plan(a, &click(false), now);
        assert!(!st.any_button_held());
        st.plan(a, &click(true), now);
        let _ = st.close(a);
        assert!(!st.any_button_held(), "a closed session holds nothing");
    }

    /// FR-92 — why keep busy cannot run, from an injector the OS has not
    /// granted: no backend at all (a Noop) is `unsupported`; a backend that
    /// can read the pointer but may not move it is `no_permission`. (A Mac
    /// asks the OS first, because its enigo refuses to construct at all
    /// without Accessibility; that branch is field-verified, not reachable
    /// from here.)
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_unpermitted_injector_is_unsupported_only_when_there_is_no_backend() {
        struct Unpermitted;
        impl crate::input::InputInjector for Unpermitted {
            fn inject(&mut self, _event: crate::input::InputMsg) -> anyhow::Result<()> {
                Ok(())
            }
            fn has_permission(&self) -> bool {
                false
            }
            fn cursor_px(&mut self) -> anyhow::Result<(i32, i32)> {
                Ok((10, 10))
            }
        }
        assert!(matches!(
            classify_unpermitted(Box::new(crate::input::NoopInjector)),
            KbReply::Unsupported
        ));
        assert!(matches!(
            classify_unpermitted(Box::new(Unpermitted)),
            KbReply::NoPermission
        ));
    }

    /// An injector that records keep busy's normalised moves — uinput's
    /// shape: no pixel read, no pixel move.
    struct NormOnly(std::sync::Arc<std::sync::Mutex<Vec<(f64, f64)>>>);

    impl crate::input::InputInjector for NormOnly {
        fn inject(&mut self, _event: crate::input::InputMsg) -> anyhow::Result<()> {
            Ok(())
        }
        fn has_permission(&self) -> bool {
            true
        }
        fn move_norm(&mut self, x: f64, y: f64) -> anyhow::Result<()> {
            self.0.lock().unwrap().push((x, y));
            Ok(())
        }
    }

    /// FR-92 P9 — the normalised move takes the same held-button rule as a
    /// pixel move (a GNOME/Wayland drag is still a drag), reaches the
    /// injector as a fraction of the desktop, clamps a value past the far
    /// edge, and a backend without it says so instead of failing.
    #[test]
    fn a_normalised_move_is_blocked_by_a_held_button_and_reaches_the_injector() {
        let moves = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut injector: Option<CachedInjector> = Some(CachedInjector {
            inner: Box::new(NormOnly(moves.clone())),
            vd_gen: current_vd_generation(),
        });
        let mut st = ArbiterState::default();
        let a = sid();
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        let half = KbOp::MoveNorm {
            x: NORM_ONE / 2,
            y: NORM_ONE / 4,
        };
        st.plan(a, &click(true), now);
        assert_eq!(
            keep_busy_op(&st, &mut injector, half),
            KbReply::RemoteButtonHeld
        );
        assert!(moves.lock().unwrap().is_empty(), "nothing reached the OS");
        st.plan(a, &click(false), now);
        assert_eq!(keep_busy_op(&st, &mut injector, half), KbReply::Moved);
        let past = KbOp::MoveNorm {
            x: NORM_ONE * 3,
            y: 0,
        };
        assert_eq!(keep_busy_op(&st, &mut injector, past), KbReply::Moved);
        assert_eq!(*moves.lock().unwrap(), vec![(0.5, 0.25), (1.0, 0.0)]);
        // The pixel ops are not this backend's: unsupported, never "failed".
        assert_eq!(
            keep_busy_op(&st, &mut injector, KbOp::Locate),
            KbReply::Unsupported
        );
        assert_eq!(
            keep_busy_op(&st, &mut injector, KbOp::Move { x: 1, y: 1 }),
            KbReply::Unsupported
        );
    }

    #[tokio::test]
    async fn control_channel_preempts_saturated_event_queue() {
        let queue = Arc::new(ArbiterQueue::new());
        let arbiter = Arbiter {
            inner: Arc::new(ArbiterInner {
                queue: Arc::clone(&queue),
            }),
        };

        let a = sid();
        // Saturate the stateful queue past its press-cap AND flood motion.
        for i in 0..600 {
            arbiter.event(
                a,
                InputMsg::MouseMove {
                    x: (i as f32) / 600.0,
                    y: 0.5,
                    mon: 0,
                },
            );
            arbiter.event(a, key(0x04, true));
        }
        // KeyUp must NEVER be dropped even when stateful press headroom is full.
        arbiter.event(a, key(0x04, false));

        // Control commands (ReleaseHeld / Close) must never drop and must
        // preempt queued events.
        arbiter.release_held(a);
        arbiter.session_closed(a);

        let mut q = queue.lock();
        assert!(matches!(
            q.pop_next(),
            Some(WorkItem::Control(Cmd::ReleaseHeld { session, .. })) if session == a
        ));
        assert!(matches!(
            q.pop_next(),
            Some(WorkItem::Control(Cmd::Close { session, .. })) if session == a
        ));
        // Coalesced motion was cleared by ReleaseHeld/Close, and the KeyUp
        // survived inside the reserved release headroom.
        assert!(q.moves.is_empty());
        assert!(q.stateful.iter().any(|ev| matches!(
            ev.msg,
            InputMsg::Key {
                code: 0x04,
                down: false,
                ..
            }
        )));
    }

    #[test]
    fn silent_admin_watch_is_invisible_and_takeover_fences_and_restores() {
        let mut st = ArbiterState::default();
        let ctrl = sid();
        let admin = sid();
        let now = Instant::now();

        st.open(ctrl, "Alice".into(), true, Some(Mode::Exclusive), now);
        // Silent admin joins: invisible in participants, does not alter holder/mode.
        st.open_with_silent(admin, "Admin".into(), true, true, Some(Mode::Free), now);
        let snap = st.snapshot();
        assert_eq!(snap.mode, Mode::Exclusive);
        assert_eq!(snap.holder, Some(ctrl));
        assert_eq!(snap.participants.len(), 1);
        assert_eq!(snap.participants[0].session, ctrl);
        assert!(!snap.admin_takeover);

        // Passive silent watch cannot inject; regular controller injects normally.
        assert_eq!(st.plan(admin, &click(true), now), EventPlan::Deny);
        assert!(matches!(
            st.plan(ctrl, &click(true), now),
            EventPlan::Inject { .. }
        ));
        assert!(matches!(
            st.plan(
                ctrl,
                &InputMsg::Key {
                    code: 0xe1,
                    down: true,
                    mods: 0,
                },
                now
            ),
            EventPlan::Inject { .. }
        ));

        // Regular session can NEVER trigger admin takeover.
        assert_eq!(st.set_admin_takeover(ctrl, true), (false, Vec::new()));

        // Admin activates takeover: fences controller's held button + Shift key,
        // notifies via snapshot.admin_takeover == true, blocks controller, lets admin inject.
        let (changed, releases) = st.set_admin_takeover(admin, true);
        assert!(changed);
        assert_eq!(releases.len(), 2, "must release both held button and key");
        assert!(st.snapshot().admin_takeover);
        assert_eq!(st.plan(ctrl, &click(true), now), EventPlan::Deny);
        assert!(matches!(
            st.plan(admin, &click(true), now),
            EventPlan::Inject { .. }
        ));

        // Admin releases takeover: releases admin's held button, restores controller.
        let (changed, admin_releases) = st.set_admin_takeover(admin, false);
        assert!(changed);
        assert_eq!(admin_releases.len(), 1);
        assert!(!st.snapshot().admin_takeover);
        assert_eq!(st.plan(admin, &click(true), now), EventPlan::Deny);
        assert!(matches!(
            st.plan(ctrl, &click(true), now),
            EventPlan::Inject { .. }
        ));

        // Passive close of silent monitor does NOT trigger broadcast to normals.
        let (rel, notify_normals) = st.close_with_impact(admin);
        assert!(rel.is_empty());
        assert!(!notify_normals);

        // Closing silent monitor WHILE holding takeover DOES notify normals and clears flag.
        let admin2 = sid();
        st.open_with_silent(admin2, "Admin2".into(), true, true, None, now);
        assert!(st.set_admin_takeover(admin2, true).0);
        assert!(matches!(
            st.plan(admin2, &click(true), now),
            EventPlan::Inject { .. }
        ));
        let (rel2, notify_normals2) = st.close_with_impact(admin2);
        assert_eq!(rel2.len(), 1);
        assert!(notify_normals2);
        assert!(!st.snapshot().admin_takeover);
        assert!(matches!(
            st.plan(ctrl, &click(true), now),
            EventPlan::Inject { .. }
        ));
    }

    #[test]
    fn silent_admin_takeover_enforces_single_owner_and_tenant_isolation() {
        let mut st = ArbiterState::default();
        let ctrl_a = sid();
        let admin_a1 = sid();
        let admin_a2 = sid();
        let now = Instant::now();

        st.open_with_silent_in_tenant(
            ctrl_a,
            "Alice".into(),
            true,
            false,
            "org-a".into(),
            Some(Mode::Exclusive),
            now,
        );
        st.open_with_silent_in_tenant(
            admin_a1,
            "Admin1".into(),
            true,
            true,
            "org-a".into(),
            None,
            now,
        );
        st.open_with_silent_in_tenant(
            admin_a2,
            "Admin2".into(),
            true,
            true,
            "org-a".into(),
            None,
            now,
        );

        // First admin takes over cleanly.
        assert!(st.set_admin_takeover(admin_a1, true).0);

        // Second admin CANNOT steal or release first admin's takeover.
        assert_eq!(st.set_admin_takeover(admin_a2, true), (false, Vec::new()));
        assert_eq!(st.set_admin_takeover(admin_a2, false), (false, Vec::new()));
        assert_eq!(st.plan(admin_a2, &click(true), now), EventPlan::Deny);
        assert!(matches!(
            st.plan(admin_a1, &click(true), now),
            EventPlan::Inject { .. }
        ));

        // Silent monitors see `admin_takeover_holder`; regular controllers NEVER do.
        let silent_json: serde_json::Value =
            serde_json::from_str(&state_payload_for(&st, true)).unwrap();
        let regular_json: serde_json::Value =
            serde_json::from_str(&state_payload_for(&st, false)).unwrap();
        assert_eq!(silent_json["admin_takeover"], true);
        assert_eq!(silent_json["admin_takeover_holder"], admin_a1.to_hex());
        assert_eq!(regular_json["admin_takeover"], true);
        assert!(regular_json.get("admin_takeover_holder").is_none());

        // Release takeover, then open a regular session in a DIFFERENT tenant (`org-b`).
        assert!(st.set_admin_takeover(admin_a1, false).0);
        let ctrl_b = sid();
        st.open_with_silent_in_tenant(
            ctrl_b,
            "Bob".into(),
            true,
            false,
            "org-b".into(),
            None,
            now,
        );

        // Multi-enrolled host isolation: org-a admin MUST NOT take over while
        // an org-b regular controller is active.
        assert_eq!(st.set_admin_takeover(admin_a1, true), (false, Vec::new()));
        assert!(!st.snapshot().admin_takeover);

        // Tenant-scoped control.state payload for org-a silent monitor NEVER
        // leaks org-b's participant (`Bob` / `ctrl_b`).
        let scoped_a: serde_json::Value =
            serde_json::from_str(&state_payload_for_session(&st, admin_a1)).unwrap();
        let names_a: Vec<&str> = scoped_a["participants"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert_eq!(names_a, vec!["Alice"]);

        // Reverse connection order: org-a holds takeover FIRST, then org-b
        // joins AFTERWARD — org-b MUST NOT be blocked by org-a's takeover,
        // org-a's admin stops injecting, and cross-tenant revoke clears it.
        st.close(ctrl_b);
        assert!(st.set_admin_takeover(admin_a1, true).0);
        let ctrl_b2 = sid();
        st.open_with_silent_in_tenant(
            ctrl_b2,
            "Bob2".into(),
            true,
            false,
            "org-b".into(),
            None,
            now,
        );
        assert_eq!(st.plan(admin_a1, &click(true), now), EventPlan::Deny);
        assert!(matches!(
            st.plan(ctrl_b2, &click(true), now),
            EventPlan::Inject { .. }
        ));
        let scoped_b: serde_json::Value =
            serde_json::from_str(&state_payload_for_session(&st, ctrl_b2)).unwrap();
        assert_eq!(scoped_b["admin_takeover"], false);
        assert!(st.revoke_cross_tenant_takeover_for("org-b").0);
        assert!(!st.snapshot().admin_takeover);
    }

    #[tokio::test]
    async fn reset_injector_drains_queued_events_before_dropping_injector() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FakeInjector {
            dropped: Arc<AtomicBool>,
        }
        impl Drop for FakeInjector {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }
        impl super::super::InputInjector for FakeInjector {
            fn inject(&mut self, _msg: InputMsg) -> anyhow::Result<()> {
                Ok(())
            }
            fn has_permission(&self) -> bool {
                true
            }
        }

        let queue = ArbiterQueue::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let mut state = ArbiterState::default();
        let s = sid();
        state.open(s, "Alice".into(), true, None, Instant::now());
        let mut sinks = HashMap::new();
        let mut injector: Option<CachedInjector> = Some(CachedInjector {
            inner: Box::new(FakeInjector {
                dropped: dropped.clone(),
            }),
            vd_gen: current_vd_generation(),
        });
        let handle = tokio::runtime::Handle::current();

        // Buffer an input event BEFORE reset runs.
        queue.push_event(
            s,
            InputMsg::MouseMove {
                x: 0.5,
                y: 0.5,
                mon: 0,
            },
        );
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        let mut pending_releases = PendingReleases::default();
        let mut open = || -> Box<dyn super::super::InputInjector + Send> {
            panic!("reset must drain before dropping and never open a fresh injector")
        };
        handle_control(
            Cmd::ResetInjector { ack: Some(ack_tx) },
            &queue,
            &mut state,
            &mut sinks,
            &mut injector,
            &mut pending_releases,
            &handle,
            &mut open,
        );
        assert!(ack_rx.try_recv().is_ok(), "ack sent after drain + drop");
        assert!(dropped.load(Ordering::SeqCst), "injector dropped");
        assert!(
            injector.is_none(),
            "queued event must be drained before dropping injector so it is never resurrected"
        );
        assert!(queue.lock().pop_next().is_none(), "queue fully drained");
    }

    struct RecordingInjector(Arc<Mutex<Vec<InputMsg>>>);

    impl super::super::InputInjector for RecordingInjector {
        fn inject(&mut self, msg: InputMsg) -> anyhow::Result<()> {
            self.0.lock().unwrap().push(msg);
            Ok(())
        }
        fn has_permission(&self) -> bool {
            true
        }
    }

    fn empty_stash() -> DcStash {
        Arc::new(tokio::sync::Mutex::new(None))
    }

    #[tokio::test]
    async fn motion_flood_coalesces_cleanly_and_never_drops_key_up() {
        let queue = Arc::new(ArbiterQueue::new());
        let recorded = Arc::new(Mutex::new(Vec::<InputMsg>::new()));
        let rec_clone = Arc::clone(&recorded);
        let a = sid();

        // Enqueue 5,000 MouseMoves interleaved with KeyDown + KeyUp, plus
        // MouseRel and MouseWheel bursts BEFORE draining, simulating a stalled
        // OS injector under extreme motion flood.
        queue.push_open(
            a,
            "Alice".into(),
            true,
            false,
            String::new(),
            None,
            empty_stash(),
            empty_stash(),
        );
        for i in 0..5_000u32 {
            if i == 1_000 {
                queue.push_event(a, key(0x04, true));
            }
            if i == 4_000 {
                queue.push_event(a, key(0x04, false));
            }
            queue.push_event(
                a,
                InputMsg::MouseMove {
                    x: (i as f32) / 5_000.0,
                    y: 0.25,
                    mon: 0,
                },
            );
            if i < 10 {
                queue.push_event(a, InputMsg::MouseRel { dx: 2, dy: -3 });
                queue.push_event(
                    a,
                    InputMsg::MouseWheel {
                        dx: 0.0,
                        dy: 10.0,
                        mode: WheelMode::Pixel,
                    },
                );
            }
        }
        // Pending motion before KeyDown/KeyUp is sealed in causal order (1 move
        // + 1 rel + 1 wheel sealed before KeyDown, 1 move sealed before KeyUp),
        // while the trailing 1,000 moves coalesce into 1 entry in `q.moves`.
        {
            let q = queue.lock();
            assert_eq!(q.moves.len(), 1);
            assert!(q.rels.is_empty());
            assert!(q.wheels.is_empty());
            assert_eq!(q.stateful.len(), 6);
        }

        // Now run the real worker thread against the recording injector and
        // close the queue once done.
        let handle = tokio::runtime::Handle::current();
        let wq = Arc::clone(&queue);
        let worker_thread = std::thread::spawn(move || {
            worker_with(wq, handle, move || {
                Box::new(RecordingInjector(Arc::clone(&rec_clone)))
            });
        });
        queue.close();
        worker_thread.join().expect("worker exited cleanly");

        let events = recorded.lock().unwrap();
        assert!(events.contains(&key(0x04, true)), "KeyDown must arrive");
        assert!(events.contains(&key(0x04, false)), "KeyUp must never drop");
        let moves: Vec<&InputMsg> = events
            .iter()
            .filter(|m| matches!(m, InputMsg::MouseMove { .. }))
            .collect();
        assert_eq!(
            moves.len(),
            3,
            "5,000 moves must coalesce into 1 per causal segment"
        );
        assert_eq!(
            moves[2],
            &InputMsg::MouseMove {
                x: 4999.0 / 5_000.0,
                y: 0.25,
                mon: 0,
            }
        );
        assert!(
            events.contains(&InputMsg::MouseRel { dx: 20, dy: -30 }),
            "MouseRel deltas must accumulate"
        );
        assert!(
            events.contains(&InputMsg::MouseWheel {
                dx: 0.0,
                dy: 100.0,
                mode: WheelMode::Pixel,
            }),
            "MouseWheel deltas for matching mode must accumulate"
        );
    }

    #[tokio::test]
    async fn generation_fence_discards_queued_key_down_after_release_held() {
        let queue = Arc::new(ArbiterQueue::new());
        let recorded = Arc::new(Mutex::new(Vec::<InputMsg>::new()));
        let rec_clone = Arc::clone(&recorded);
        let a = sid();

        // Open session, queue KeyDown(A) at gen=1, then queue ReleaseHeld
        // (bumping gen to 2) BEFORE worker processes KeyDown(A).
        queue.push_open(
            a,
            "Alice".into(),
            true,
            false,
            String::new(),
            None,
            empty_stash(),
            empty_stash(),
        );
        queue.push_event(a, key(0x04, true)); // gen = 1 (pre-ReleaseHeld)
        queue.push_release_held(a); // control priority, bumps gen -> 2
        queue.push_event(a, key(0x05, true)); // gen = 2 (post-ReleaseHeld)
        queue.push_event(a, key(0x05, false)); // gen = 2

        let mut state = ArbiterState::default();
        let mut sinks = HashMap::new();
        let mut injector: Option<CachedInjector> = None;
        let mut pending_releases = PendingReleases::default();
        let handle = tokio::runtime::Handle::current();
        let mut open = move || -> Box<dyn super::super::InputInjector + Send> {
            Box::new(RecordingInjector(Arc::clone(&rec_clone)))
        };

        // Drain via pop_next (Control executes BEFORE Stateful — the exact
        // ordering that previously caused KeyDown(0x04) to stick!).
        while let Some(item) = {
            let mut q = queue.lock();
            q.pop_next()
        } {
            match item {
                WorkItem::Control(cmd) => {
                    handle_control(
                        cmd,
                        &queue,
                        &mut state,
                        &mut sinks,
                        &mut injector,
                        &mut pending_releases,
                        &handle,
                        &mut open,
                    );
                }
                WorkItem::Event(ev) => {
                    handle_event(
                        ev,
                        &mut state,
                        &mut sinks,
                        &mut injector,
                        &mut pending_releases,
                        &handle,
                        &mut open,
                    );
                }
                WorkItem::WatchdogTick => {}
            }
        }

        let events = recorded.lock().unwrap();
        assert!(
            !events.contains(&key(0x04, true)),
            "pre-ReleaseHeld KeyDown(0x04) must be fenced and discarded: {events:?}"
        );
        assert_eq!(
            *events,
            vec![key(0x05, true), key(0x05, false)],
            "post-ReleaseHeld events at the new generation must still inject"
        );
        assert!(!state.has_any_held(), "no keys may remain stuck");
    }

    #[tokio::test]
    async fn heartbeat_reconciliation_releases_missing_held_keys_without_forwarding_heartbeat() {
        let queue = Arc::new(ArbiterQueue::new());
        let recorded = Arc::new(Mutex::new(Vec::<InputMsg>::new()));
        let rec_clone = Arc::clone(&recorded);
        let a = sid();

        queue.push_open(
            a,
            "Alice".into(),
            true,
            false,
            String::new(),
            None,
            empty_stash(),
            empty_stash(),
        );
        // Session holds 'a' (0x04), Left Ctrl (0xe0), and Left mouse button.
        queue.push_event(a, key(0x04, true));
        queue.push_event(a, key(0xe0, true));
        queue.push_event(a, InputMsg::MousePress { btn: Button::Left });
        // Viewer reports no keys held -> arbiter immediately heals both keys
        // while keeping the mouse button intact and NEVER forwarding Heartbeat.
        queue.push_event(
            a,
            InputMsg::Heartbeat {
                seq: 1,
                ts_ms: 500,
                held_keys: Some(vec![]),
            },
        );

        let mut state = ArbiterState::default();
        let mut sinks = HashMap::new();
        let mut injector: Option<CachedInjector> = None;
        let mut pending_releases = PendingReleases::default();
        let handle = tokio::runtime::Handle::current();
        let mut open = move || -> Box<dyn super::super::InputInjector + Send> {
            Box::new(RecordingInjector(Arc::clone(&rec_clone)))
        };

        while let Some(item) = {
            let mut q = queue.lock();
            q.pop_next()
        } {
            match item {
                WorkItem::Control(cmd) => {
                    handle_control(
                        cmd,
                        &queue,
                        &mut state,
                        &mut sinks,
                        &mut injector,
                        &mut pending_releases,
                        &handle,
                        &mut open,
                    );
                }
                WorkItem::Event(ev) => {
                    handle_event(
                        ev,
                        &mut state,
                        &mut sinks,
                        &mut injector,
                        &mut pending_releases,
                        &handle,
                        &mut open,
                    );
                }
                WorkItem::WatchdogTick => {}
            }
        }

        let events = recorded.lock().unwrap();
        assert!(
            !events
                .iter()
                .any(|m| matches!(m, InputMsg::Heartbeat { .. })),
            "Heartbeat must never be forwarded to OS injector: {events:?}"
        );
        assert!(
            events.contains(&key(0x04, false)),
            "missing key 0x04 must be released by heartbeat reconciliation: {events:?}"
        );
        assert!(
            events.contains(&key(0xe0, false)),
            "missing modifier 0xe0 must be released by heartbeat reconciliation: {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|m| matches!(m, InputMsg::MouseRelease { .. })),
            "mouse drag button must not be released by keyboard held_keys reconciliation"
        );
        assert!(state.any_button_held(), "button remains held");

        // Cap malformed >64 held_keys entries cleanly: key at index 65 is ignored.
        let now = Instant::now();
        state.plan(a, &key(0x1a, true), now);
        let mut huge = vec![0x04u32; MAX_HEARTBEAT_HELD_KEYS];
        huge.push(0x1a); // index 64 (65th item) -> must be ignored by cap
        let rel = state.reconcile_heartbeat(a, Some(&huge), now);
        assert_eq!(rel, vec![key(0x1a, false)]);
    }

    #[test]
    fn watchdog_expires_upgraded_peer_held_keys_after_1500ms_and_legacy_after_15s() {
        let mut st = ArbiterState::default();
        let upgraded = sid();
        let legacy = sid();
        let t0 = Instant::now();

        st.open(upgraded, "V800".into(), true, None, t0);
        st.open(legacy, "V721".into(), true, None, t0);

        // 1. Upgraded peer reports held_keys heartbeat while holding W (0x1a) AND Left mouse button.
        st.plan(upgraded, &key(0x1a, true), t0);
        st.plan(upgraded, &InputMsg::MousePress { btn: Button::Left }, t0);
        assert!(
            st.reconcile_heartbeat(upgraded, Some(&[0x1a]), t0 + Duration::from_millis(500))
                .is_empty()
        );
        // At 1500 ms after last heartbeat (2000 ms total) -> still within 1500 ms lease.
        assert!(
            st.expire_stale_holds(t0 + Duration::from_millis(2_000))
                .is_empty()
        );
        // Past 1500 ms since last heartbeat with zero activity -> BOTH key AND mouse button auto-released!
        let expired = st.expire_stale_holds(t0 + Duration::from_millis(2_001));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, upgraded);
        assert_eq!(expired[0].1, "held_heartbeat_timeout");
        assert!(expired[0].2.contains(&key(0x1a, false)));
        assert!(expired[0].2.contains(&InputMsg::MouseRelease { btn: Button::Left }));
        assert!(!st.has_any_held());

        // 1b. Permission revocation immediately releases held keys & buttons and blocks future input.
        let t_rev = t0 + Duration::from_secs(5);
        st.plan(upgraded, &key(0xe0, true), t_rev);
        st.plan(upgraded, &InputMsg::MousePress { btn: Button::Right }, t_rev);
        let (changed, rev_rel) = st.revoke_input_permission(upgraded, 1);
        assert!(changed);
        assert!(rev_rel.contains(&key(0xe0, false)));
        assert!(rev_rel.contains(&InputMsg::MouseRelease { btn: Button::Right }));
        assert_eq!(st.plan(upgraded, &key(0x04, true), t_rev), EventPlan::Deny);

        // Re-open upgraded peer for subsequent checks.
        let upgraded = sid();
        st.open(upgraded, "V800-2".into(), true, None, t_rev);
        let _ = st.reconcile_heartbeat(upgraded, Some(&[]), t_rev);

        // 2. Upgraded peer sits idle for 10s with NO held keys, then starts
        // holding W — must NOT be falsely released immediately due to stale
        // `last_held_heartbeat`.
        let t_press = t0 + Duration::from_secs(15);
        st.plan(upgraded, &key(0x1a, true), t_press);
        assert!(
            st.expire_stale_holds(t_press + Duration::from_millis(250))
                .is_empty(),
            "fresh key press after idle spell must anchor watchdog at hold start"
        );
        // Keeping heartbeats arriving every 500ms keeps W held indefinitely.
        for step in 1..=12 {
            let t = t_press + Duration::from_millis(step * 500);
            assert!(st.reconcile_heartbeat(upgraded, Some(&[0x1a]), t).is_empty());
            assert!(st.expire_stale_holds(t).is_empty());
        }
        st.plan(upgraded, &key(0x1a, false), t_press + Duration::from_secs(7));

        // 2b. Upgraded peer holds ONLY a mouse button (no keys) and crashes -> released at 1501 ms!
        let t_btn = t_press + Duration::from_secs(8);
        st.plan(upgraded, &InputMsg::MousePress { btn: Button::Left }, t_btn);
        assert!(st.expire_stale_holds(t_btn + Duration::from_millis(1_500)).is_empty());
        let btn_exp = st.expire_stale_holds(t_btn + Duration::from_millis(1_501));
        assert_eq!(btn_exp.len(), 1);
        assert_eq!(btn_exp[0].2, vec![InputMsg::MouseRelease { btn: Button::Left }]);

        // 3. Session WITHOUT heartbeats holding W + Left button while moving mouse:
        //    unconditional 1500 ms lease expires BOTH key and mouse button — continuing
        //    mouse motion MUST NOT extend held-button or held-key leases past 1500 ms!
        let t_leg = t0 + Duration::from_secs(30);
        st.plan(legacy, &key(0x1a, true), t_leg);
        st.plan(legacy, &InputMsg::MousePress { btn: Button::Left }, t_leg);
        // Continuing mouse motion inside the 1500 ms window does NOT extend the lease.
        st.plan(
            legacy,
            &InputMsg::MouseMove {
                x: 0.4,
                y: 0.4,
                mon: 0,
            },
            t_leg + Duration::from_millis(1_000),
        );
        assert!(
            st.expire_stale_holds(t_leg + Duration::from_millis(1_500))
                .is_empty(),
            "within 1500 ms lease"
        );
        st.plan(
            legacy,
            &InputMsg::MouseMove {
                x: 0.6,
                y: 0.6,
                mon: 0,
            },
            t_leg + Duration::from_millis(1_501),
        );
        let expired_legacy = st.expire_stale_holds(t_leg + Duration::from_millis(1_501));
        assert_eq!(expired_legacy.len(), 1);
        assert_eq!(expired_legacy[0].0, legacy);
        assert_eq!(expired_legacy[0].1, "held_heartbeat_timeout");
        assert!(expired_legacy[0].2.contains(&key(0x1a, false)));
        assert!(
            expired_legacy[0]
                .2
                .contains(&InputMsg::MouseRelease { btn: Button::Left })
        );
        assert!(!st.has_any_held());
    }

    #[test]
    fn stateful_queue_hard_cap_and_held_key_cap_resist_floods() {
        let mut q = PendingQueues::default();
        let a = sid();

        // Pre-fill non-release press capacity, then flood thousands of unique
        // KeyUp, MouseButton(down=false), Touch(Cancel), and Heartbeat events.
        for i in 0..500u32 {
            q.push_event(a, key(0x100 + i, true));
        }
        assert_eq!(q.stateful.len(), STATEFUL_QUEUE_CAP - STATEFUL_RELEASE_RESERVE);
        assert_eq!(q.non_release_count, STATEFUL_QUEUE_CAP - STATEFUL_RELEASE_RESERVE);

        for i in 0..2_000u32 {
            q.push_event(a, key(0x1000 + i, false));
            q.push_event(
                a,
                InputMsg::MouseButton {
                    btn: Button::Left,
                    down: false,
                    x: (i as f32) / 2_000.0,
                    y: 0.5,
                    mon: 0,
                },
            );
            q.push_event(
                a,
                InputMsg::Touch {
                    id: i,
                    phase: TouchPhase::Cancel,
                    x: 0.1,
                    y: 0.2,
                    mon: 0,
                },
            );
            q.push_event(
                a,
                InputMsg::Heartbeat {
                    seq: u64::from(i),
                    ts_ms: u64::from(i),
                    held_keys: Some(vec![]),
                },
            );
            assert!(
                q.stateful.len() <= STATEFUL_QUEUE_HARD_CAP,
                "stateful queue exceeded hard cap: {}",
                q.stateful.len()
            );
        }
        assert!(q.stateful.len() <= STATEFUL_QUEUE_HARD_CAP);
        assert_eq!(q.non_release_count, 0);
        // Hard-cap release saturation MUST enqueue a guaranteed ReleaseHeld control
        // command and advance the session generation fence!
        assert!(
            q.control
                .iter()
                .any(|c| matches!(c, Cmd::ReleaseHeld { session, .. } if *session == a)),
            "hard-cap saturation on release must enqueue guaranteed Cmd::ReleaseHeld"
        );
        assert!(
            q.session_gens.get(&a).copied().unwrap_or(0) > 0,
            "hard-cap saturation on release must advance session generation fence"
        );

        // Drain and confirm counters reset cleanly.
        let _drained = q.drain_all_events();
        assert_eq!(q.non_release_count, 0);
        assert!(q.queued_heartbeats.is_empty());

        // Bound SessCore.held to MAX_TRACKED_HELD_KEYS distinct keys per session.
        let mut st = ArbiterState::default();
        let now = Instant::now();
        st.open(a, "A".into(), true, None, now);
        for i in 0..MAX_TRACKED_HELD_KEYS as u32 {
            assert_eq!(
                st.plan(a, &key(0x100 + i, true), now),
                EventPlan::Inject { pre: vec![] }
            );
        }
        // 65th distinct key is denied so held set cannot grow unbounded or leak untracked OS keys.
        assert_eq!(st.plan(a, &key(0x999, true), now), EventPlan::Deny);
        // Repeat press of an already-held key (auto-repeat) and mouse button still succeed.
        assert_eq!(
            st.plan(a, &key(0x100, true), now),
            EventPlan::Inject { pre: vec![] }
        );
        assert_eq!(
            st.plan(a, &InputMsg::MousePress { btn: Button::Left }, now),
            EventPlan::Inject { pre: vec![] }
        );
        // Releasing one key frees a slot so a new distinct key succeeds again.
        assert_eq!(
            st.plan(a, &key(0x100, false), now),
            EventPlan::Inject { pre: vec![] }
        );
        assert_eq!(
            st.plan(a, &key(0x999, true), now),
            EventPlan::Inject { pre: vec![] }
        );
        assert_eq!(st.close(a).len(), MAX_TRACKED_HELD_KEYS + 1);
    }

    #[tokio::test]
    async fn set_mode_free_to_exclusive_releases_other_viewers_drag_and_fences_queue() {
        let queue = Arc::new(ArbiterQueue::new());
        let recorded = Arc::new(Mutex::new(Vec::<InputMsg>::new()));
        let rec_clone = Arc::clone(&recorded);
        let (a, b) = (sid(), sid());

        let mut state = ArbiterState::default();
        let mut sinks = HashMap::new();
        let mut injector: Option<CachedInjector> = None;
        let mut pending_releases = PendingReleases::default();
        let handle = tokio::runtime::Handle::current();
        let mut open = move || -> Box<dyn super::super::InputInjector + Send> {
            Box::new(RecordingInjector(Arc::clone(&rec_clone)))
        };

        fn drain_all(
            queue: &ArbiterQueue,
            state: &mut ArbiterState,
            sinks: &mut HashMap<ObjectId, Sinks>,
            injector: &mut Option<CachedInjector>,
            pending_releases: &mut PendingReleases,
            handle: &tokio::runtime::Handle,
            open: &mut impl FnMut() -> Box<dyn super::super::InputInjector + Send>,
        ) {
            while let Some(item) = {
                let mut q = queue.lock();
                q.pop_next()
            } {
                match item {
                    WorkItem::Control(cmd) => handle_control(
                        cmd,
                        queue,
                        state,
                        sinks,
                        injector,
                        pending_releases,
                        handle,
                        open,
                    ),
                    WorkItem::Event(ev) => {
                        handle_event(ev, state, sinks, injector, pending_releases, handle, open);
                    }
                    WorkItem::WatchdogTick => {}
                }
            }
        }

        // Open A and B in Free mode; A presses Left button (drag) and key 'a'.
        queue.push_open(
            a,
            "Alice".into(),
            true,
            false,
            String::new(),
            Some(Mode::Free),
            empty_stash(),
            empty_stash(),
        );
        queue.push_open(
            b,
            "Bob".into(),
            true,
            false,
            String::new(),
            None,
            empty_stash(),
            empty_stash(),
        );
        queue.push_event(a, InputMsg::MousePress { btn: Button::Left });
        queue.push_event(a, key(0x04, true));
        drain_all(
            &queue,
            &mut state,
            &mut sinks,
            &mut injector,
            &mut pending_releases,
            &handle,
            &mut open,
        );
        assert!(state.any_button_held());

        // A queues pre-mode-change events BEFORE B switches Free -> Exclusive.
        let a_pre_gen = queue.lock().session_gens.get(&a).copied().unwrap_or(0);
        queue.push_event(a, key(0x05, true));
        queue.push_event(
            a,
            InputMsg::MouseMove {
                x: 0.9,
                y: 0.9,
                mon: 0,
            },
        );
        recorded.lock().unwrap().clear();

        // B switches Free -> Exclusive via control queue (preempts A's queued events).
        queue.push_control(Cmd::SetMode {
            session: b,
            mode: Mode::Exclusive,
        });

        // Process Cmd::SetMode first.
        let first = queue.lock().pop_next().expect("SetMode preempts events");
        match first {
            WorkItem::Control(cmd) => handle_control(
                cmd,
                &queue,
                &mut state,
                &mut sinks,
                &mut injector,
                &mut pending_releases,
                &handle,
                &mut open,
            ),
            _ => panic!("expected Cmd::SetMode"),
        }

        // Immediately on SetMode: A's button & key are released on injector,
        // A's generation fence advanced (fencing pre-mode-change queued events),
        // and A's pending motion was cleared.
        {
            let events = recorded.lock().unwrap();
            assert!(
                events.contains(&InputMsg::MouseRelease { btn: Button::Left }),
                "A's held button must be released immediately: {events:?}"
            );
            assert!(
                events.contains(&key(0x04, false)),
                "A's held key must be released immediately: {events:?}"
            );
        }
        assert!(!state.any_button_held());
        assert!(!state.has_any_held());
        assert!(
            !state.accepts_gen(a, a_pre_gen),
            "A's pre-mode-change generation must be fenced"
        );
        assert!(queue.lock().moves.is_empty());

        // B moves freely; A's remaining pre-mode-change queued event is fenced
        // even if processed now.
        recorded.lock().unwrap().clear();
        queue.push_event(
            b,
            InputMsg::MouseMove {
                x: 0.3,
                y: 0.4,
                mon: 0,
            },
        );
        drain_all(
            &queue,
            &mut state,
            &mut sinks,
            &mut injector,
            &mut pending_releases,
            &handle,
            &mut open,
        );
        let after = recorded.lock().unwrap();
        assert_eq!(
            *after,
            vec![InputMsg::MouseMove {
                x: 0.3,
                y: 0.4,
                mon: 0,
            }],
            "A's pre-mode-change events must be fenced and B must move cleanly"
        );
    }

    #[tokio::test]
    async fn watchdog_polls_lock_release_and_clears_held_state_without_new_events() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct LockableInjector {
            locked: Arc<AtomicBool>,
            polls: Arc<AtomicUsize>,
        }
        impl super::super::InputInjector for LockableInjector {
            fn inject(&mut self, _msg: InputMsg) -> anyhow::Result<()> {
                Ok(())
            }
            fn has_permission(&self) -> bool {
                true
            }
            fn poll_lock_release(&mut self) -> bool {
                self.polls.fetch_add(1, Ordering::SeqCst);
                self.locked.load(Ordering::SeqCst)
            }
        }

        let queue = ArbiterQueue::new();
        let locked = Arc::new(AtomicBool::new(false));
        let polls = Arc::new(AtomicUsize::new(0));
        let mut state = ArbiterState::default();
        let a = sid();
        let t0 = Instant::now();
        state.open(a, "Alice".into(), true, None, t0);
        let a_pre_gen = queue.lock().bump_gen_and_clear_motion(a);
        state.set_session_gen(a, a_pre_gen);

        let mut injector: Option<CachedInjector> = Some(CachedInjector {
            inner: Box::new(LockableInjector {
                locked: Arc::clone(&locked),
                polls: Arc::clone(&polls),
            }),
            vd_gen: current_vd_generation(),
        });
        let mut open = || -> Box<dyn super::super::InputInjector + Send> {
            panic!("should reuse existing injector")
        };

        // Session holds Left Shift; queue a pre-lock event that hasn't drained yet.
        assert_eq!(
            state.plan(a, &key(0xe1, true), t0),
            EventPlan::Inject { pre: vec![] }
        );
        queue.push_event(a, key(0x04, true));
        assert!(state.has_any_held());

        let mut pending_releases = PendingReleases::default();
        // Unlocked watchdog tick: polls backend, returns false, Shift stays held.
        run_watchdog(
            &queue,
            &mut state,
            &mut injector,
            &mut pending_releases,
            &mut open,
            t0,
        );
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert!(state.has_any_held());

        // Seat locks with ZERO incoming events: next watchdog tick clears held
        // state and advances generation fence.
        locked.store(true, Ordering::SeqCst);
        run_watchdog(
            &queue,
            &mut state,
            &mut injector,
            &mut pending_releases,
            &mut open,
            t0,
        );
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert!(!state.has_any_held(), "arbiter must clear held state on lock");
        assert!(
            !state.accepts_gen(a, a_pre_gen),
            "pre-lock queued events must be fenced"
        );
    }

    #[tokio::test]
    async fn reopening_existing_session_id_releases_previous_held_inputs_and_fences() {
        let mut st = ArbiterState::default();
        let a = sid();
        let t0 = Instant::now();
        assert!(st.open(a, "A-v1".into(), true, None, t0).is_empty());
        assert_eq!(st.plan(a, &key(0xe0, true), t0), EventPlan::Inject { pre: vec![] });
        assert_eq!(
            st.plan(a, &InputMsg::MousePress { btn: Button::Left }, t0),
            EventPlan::Inject { pre: vec![] }
        );
        assert!(st.accepts_gen(a, 0));

        // Reopening the exact same session_id MUST release held Ctrl + Left button
        // and advance the session generation fence BEFORE inserting replacement SessCore.
        let rel = st.open(a, "A-v2".into(), true, None, t0 + Duration::from_millis(50));
        assert!(rel.contains(&key(0xe0, false)));
        assert!(rel.contains(&InputMsg::MouseRelease { btn: Button::Left }));
        assert!(!st.has_any_held());
        assert!(
            !st.accepts_gen(a, 0),
            "pre-reopen generation 0 events must be fenced after reopen"
        );
        assert!(st.accepts_gen(a, 1));
    }

    #[tokio::test]
    async fn lease_timeout_advances_generation_fence_and_retries_failed_os_release() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct FlakyReleaseInjector {
            fail_releases: Arc<AtomicBool>,
            injected: Arc<Mutex<Vec<InputMsg>>>,
        }
        impl super::super::InputInjector for FlakyReleaseInjector {
            fn inject(&mut self, msg: InputMsg) -> anyhow::Result<()> {
                if held_from_release_msg(&msg).is_some() && self.fail_releases.load(Ordering::SeqCst) {
                    anyhow::bail!("simulated OS backend release failure");
                }
                self.injected.lock().unwrap().push(msg);
                Ok(())
            }
            fn has_permission(&self) -> bool {
                true
            }
        }

        let queue = ArbiterQueue::new();
        let fail_releases = Arc::new(AtomicBool::new(true));
        let opens = Arc::new(AtomicUsize::new(0));
        let injected = Arc::new(Mutex::new(Vec::<InputMsg>::new()));
        let mut state = ArbiterState::default();
        let mut sinks = HashMap::new();
        let mut injector: Option<CachedInjector> = None;
        let mut pending_releases = PendingReleases::default();
        let handle = tokio::runtime::Handle::current();

        let fail_c = Arc::clone(&fail_releases);
        let opens_c = Arc::clone(&opens);
        let inj_c = Arc::clone(&injected);
        let mut open = move || -> Box<dyn super::super::InputInjector + Send> {
            opens_c.fetch_add(1, Ordering::SeqCst);
            Box::new(FlakyReleaseInjector {
                fail_releases: Arc::clone(&fail_c),
                injected: Arc::clone(&inj_c),
            })
        };

        let a = sid();
        let t0 = Instant::now();
        state.open(a, "Alice".into(), true, None, t0);
        let pre_gen = queue.lock().bump_gen_and_clear_motion(a);
        state.set_session_gen(a, pre_gen);

        // Press Left mouse button and queue a pre-expiry KeyDown.
        assert_eq!(
            state.plan(a, &InputMsg::MousePress { btn: Button::Left }, t0),
            EventPlan::Inject { pre: vec![] }
        );
        queue.push_event(a, key(0x04, true));

        // Watchdog fires at t0 + 1501 ms: lease expires, generation advances,
        // backend release fails & resets once, release stays tracked in pending_releases!
        run_watchdog(
            &queue,
            &mut state,
            &mut injector,
            &mut pending_releases,
            &mut open,
            t0 + Duration::from_millis(1_501),
        );
        assert!(!state.has_any_held());
        assert!(
            !state.accepts_gen(a, pre_gen),
            "lease timeout must advance session generation fence"
        );
        assert!(
            !pending_releases.is_empty(),
            "failed OS release must remain tracked until backend succeeds"
        );
        assert!(
            opens.load(Ordering::SeqCst) >= 2,
            "failed release must trigger backend reset and retry"
        );

        // Pre-timeout queued KeyDown MUST be discarded by generation fence!
        let stale_ev = queue.lock().pop_next().unwrap();
        if let WorkItem::Event(ev) = stale_ev {
            handle_event(
                ev,
                &mut state,
                &mut sinks,
                &mut injector,
                &mut pending_releases,
                &handle,
                &mut open,
            );
        }
        assert!(
            !injected.lock().unwrap().contains(&key(0x04, true)),
            "stale pre-timeout KeyDown must not re-establish held state"
        );

        // Backend recovers -> next watchdog tick flushes pending release cleanly!
        fail_releases.store(false, Ordering::SeqCst);
        run_watchdog(
            &queue,
            &mut state,
            &mut injector,
            &mut pending_releases,
            &mut open,
            t0 + Duration::from_millis(1_700),
        );
        assert!(
            pending_releases.is_empty(),
            "pending OS release must clear once backend injection succeeds"
        );
        assert!(
            injected
                .lock()
                .unwrap()
                .contains(&InputMsg::MouseRelease { btn: Button::Left })
        );
    }

    #[tokio::test]
    async fn motion_sealing_preserves_causal_order_across_button_and_modifier_boundaries() {
        let queue = Arc::new(ArbiterQueue::new());
        let recorded = Arc::new(Mutex::new(Vec::<InputMsg>::new()));
        let rec_clone = Arc::clone(&recorded);
        let a = sid();

        queue.push_open(
            a,
            "Alice".into(),
            true,
            false,
            String::new(),
            None,
            empty_stash(),
            empty_stash(),
        );
        // 1. Relative drag: MousePress -> coalesced MouseRel(+20) -> MouseRelease.
        queue.push_event(a, InputMsg::MousePress { btn: Button::Left });
        queue.push_event(a, InputMsg::MouseRel { dx: 12, dy: -3 });
        queue.push_event(a, InputMsg::MouseRel { dx: 8, dy: 3 });
        queue.push_event(a, InputMsg::MouseRelease { btn: Button::Left });

        // 2. Modifier + Wheel zoom: Ctrl↓ -> coalesced Wheel(+30) -> Ctrl↑.
        queue.push_event(a, key(0xe0, true));
        queue.push_event(
            a,
            InputMsg::MouseWheel {
                dx: 0.0,
                dy: 10.0,
                mode: WheelMode::Pixel,
            },
        );
        queue.push_event(
            a,
            InputMsg::MouseWheel {
                dx: 0.0,
                dy: 20.0,
                mode: WheelMode::Pixel,
            },
        );
        queue.push_event(a, key(0xe0, false));

        let handle = tokio::runtime::Handle::current();
        let wq = Arc::clone(&queue);
        let worker_thread = std::thread::spawn(move || {
            worker_with(wq, handle, move || {
                Box::new(RecordingInjector(Arc::clone(&rec_clone)))
            });
        });
        queue.close();
        worker_thread.join().expect("worker exited cleanly");

        let events = recorded.lock().unwrap();
        assert_eq!(
            *events,
            vec![
                InputMsg::MousePress { btn: Button::Left },
                InputMsg::MouseRel { dx: 20, dy: 0 },
                InputMsg::MouseRelease { btn: Button::Left },
                key(0xe0, true),
                InputMsg::MouseWheel {
                    dx: 0.0,
                    dy: 30.0,
                    mode: WheelMode::Pixel,
                },
                key(0xe0, false),
            ]
        );

        // 3. Backpressure invariant: at press_cap, sealing motion before KeyUp
        // is skipped so motion never consumes reserved release headroom.
        let mut q = PendingQueues::default();
        let press_cap = STATEFUL_QUEUE_CAP - STATEFUL_RELEASE_RESERVE;
        for _ in 0..press_cap {
            q.push_event(a, key(0x04, true));
        }
        assert_eq!(q.stateful.len(), press_cap);
        q.push_event(
            a,
            InputMsg::MouseMove {
                x: 0.5,
                y: 0.5,
                mon: 0,
            },
        );
        q.push_event(a, key(0x04, false));
        assert_eq!(q.moves.len(), 1, "motion must not seal into release reserve");
        assert_eq!(q.stateful.len(), press_cap + 1);
        assert_eq!(q.stateful.back().unwrap().msg, key(0x04, false));
    }

    #[test]
    fn motion_round_robin_wraps_cleanly_at_255() {
        let mut q = PendingQueues::default();
        let a = sid();
        q.motion_rr = 255;

        let seed = |q: &mut PendingQueues| {
            q.push_event(
                a,
                InputMsg::MouseMove {
                    x: 0.25,
                    y: 0.75,
                    mon: 0,
                },
            );
            q.push_event(a, InputMsg::MouseRel { dx: 5, dy: -2 });
            q.push_event(
                a,
                InputMsg::MouseWheel {
                    dx: 0.0,
                    dy: 1.0,
                    mode: WheelMode::Line,
                },
            );
        };
        seed(&mut q);

        // Starting at 255 (255 % 3 == 0): must visit 0 -> 1 -> 2, never 0 -> 0.
        assert!(matches!(
            q.pop_motion().map(|e| e.msg),
            Some(InputMsg::MouseMove { .. })
        ));
        assert_eq!(q.motion_rr, 1);
        assert!(matches!(
            q.pop_motion().map(|e| e.msg),
            Some(InputMsg::MouseRel { .. })
        ));
        assert_eq!(q.motion_rr, 2);
        assert!(matches!(
            q.pop_motion().map(|e| e.msg),
            Some(InputMsg::MouseWheel { .. })
        ));
        assert_eq!(q.motion_rr, 0);

        // Subsequent cycle continues cleanly at bucket 0 -> 1.
        seed(&mut q);
        assert!(matches!(
            q.pop_motion().map(|e| e.msg),
            Some(InputMsg::MouseMove { .. })
        ));
        assert_eq!(q.motion_rr, 1);
    }
}
